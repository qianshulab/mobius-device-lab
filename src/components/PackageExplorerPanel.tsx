import { Code2, Copy, Cpu, FileArchive, FileCode2, FileKey2, FolderSearch, Globe, KeyRound, LoaderCircle, Search, ShieldAlert, Sparkles } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Button, EmptyState, Panel, StatusBadge, Tabs } from "./Ui";
import { api } from "../lib/api";
import { formatBytes } from "../lib/format";
import { generateFridaMethodHook } from "../lib/fridaScripts";
import type { DexSearchHit, DexSearchResult, PackageAnalysis, PackageArchiveListing, PackageEntryPreview, ToastMessage } from "../types";

interface PackageExplorerPanelProps {
  analysis: PackageAnalysis;
  onCopy: (label: string, value: string) => void;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
}

const DEX_PRESETS = [
  { id: "ssl", label: "SSL 校验点" },
  { id: "crypto", label: "加解密与密钥" },
  { id: "webview", label: "WebView 风险" },
  { id: "anti", label: "Root / 反调试" },
  { id: "storage", label: "本地存储与日志" },
] as const;

export default function PackageExplorerPanel({ analysis, onCopy, notify }: PackageExplorerPanelProps) {
  const [mode, setMode] = useState<"archive" | "dex">(analysis.platform === "android" ? "dex" : "archive");
  const [listing, setListing] = useState<PackageArchiveListing>();
  const [listLoading, setListLoading] = useState(false);
  const [category, setCategory] = useState<"all" | "config" | "cert" | "dex" | "native" | "web">("all");
  const [entrySearch, setEntrySearch] = useState("");
  const [selectedEntry, setSelectedEntry] = useState<string>();
  const [preview, setPreview] = useState<PackageEntryPreview>();
  const [previewLoading, setPreviewLoading] = useState(false);
  const [stringsFilter, setStringsFilter] = useState("");

  const [dexQuery, setDexQuery] = useState("");
  const [dexPreset, setDexPreset] = useState<string>("ssl");
  const [dexResult, setDexResult] = useState<DexSearchResult>();
  const [dexLoading, setDexLoading] = useState(false);

  useEffect(() => {
    setListing(undefined);
    setPreview(undefined);
    setSelectedEntry(undefined);
    setDexResult(undefined);
    setMode(analysis.platform === "android" ? "dex" : "archive");
  }, [analysis.path, analysis.platform]);

  const loadArchive = async () => {
    if (analysis.previewOnly || listLoading) return;
    setListLoading(true);
    try {
      const res = await api.listPackageArchiveEntries(analysis.path);
      setListing(res);
    } catch (error) {
      notify("error", "读取包内文件列表失败", error instanceof Error ? error.message : String(error));
    } finally {
      setListLoading(false);
    }
  };

  const openEntry = async (entryPath: string, customFilter?: string) => {
    if (analysis.previewOnly) return;
    setSelectedEntry(entryPath);
    setPreviewLoading(true);
    try {
      const res = await api.readPackageArchiveEntry(analysis.path, entryPath, customFilter ?? stringsFilter);
      setPreview(res);
    } catch (error) {
      notify("error", "读取包内文件失败", error instanceof Error ? error.message : String(error));
    } finally {
      setPreviewLoading(false);
    }
  };

  const runDexSearch = async (override?: { query?: string; preset?: string }) => {
    if (analysis.previewOnly || dexLoading) return;
    const nextPreset = override && "preset" in override ? (override.preset ?? "") : dexPreset;
    const nextQuery = override && "query" in override ? (override.query ?? "") : dexQuery;
    setDexPreset(nextPreset);
    setDexQuery(nextQuery);
    setDexLoading(true);
    try {
      const res = await api.searchPackageDex(analysis.path, nextQuery || undefined, nextPreset || undefined);
      setDexResult(res);
    } catch (error) {
      notify("error", "DEX 字节码检索失败", error instanceof Error ? error.message : String(error));
    } finally {
      setDexLoading(false);
    }
  };

  const copyFridaHookForHit = (hit: DexSearchHit) => {
    const code = generateFridaMethodHook(hit.className, hit.kind === "method" ? hit.member : undefined);
    onCopy("Frida Hook 脚本", code);
  };

  const filteredEntries = useMemo(() => {
    if (!listing) return [];
    const q = entrySearch.trim().toLowerCase();
    return listing.entries.filter((item) => {
      if (category !== "all" && item.category !== category) return false;
      if (!q) return true;
      return item.path.toLowerCase().includes(q);
    }).slice(0, 300);
  }, [category, entrySearch, listing]);

  if (analysis.previewOnly) return null;

  return (
    <Panel
      title={<><FolderSearch size={17} /> 内置离线反分析（DEX 检索 / AXML·BPlist 解码 / Binary Strings）</>}
      action={<Tabs
        value={mode}
        onChange={(next) => {
          setMode(next);
          if (next === "archive" && !listing) void loadArchive();
        }}
        options={[
          ...(analysis.platform === "android" ? [{ id: "dex" as const, label: "DEX 风险与类名检索" }] : []),
          { id: "archive" as const, label: "包内文件树与解码" },
        ]}
      />}
    >
      {mode === "dex" && analysis.platform === "android" ? (
        <div className="pkg-explorer-body">
          <div className="dex-toolbar">
            <div className="dex-presets">
              {DEX_PRESETS.map((item) => (
                <button
                  type="button"
                  key={item.id}
                  className={dexPreset === item.id ? "active" : ""}
                  disabled={dexLoading}
                  onClick={() => void runDexSearch({ preset: item.id, query: dexQuery })}
                >
                  {item.label}
                </button>
              ))}
              <button
                type="button"
                className={dexPreset === "" ? "active" : ""}
                disabled={dexLoading}
                onClick={() => void runDexSearch({ preset: "", query: dexQuery })}
              >
                自由搜索
              </button>
            </div>
            <form className="dex-search-form" onSubmit={(e) => { e.preventDefault(); void runDexSearch({ preset: dexQuery.trim() ? "" : dexPreset, query: dexQuery }); }}>
              <Search size={13} />
              <input value={dexQuery} onChange={(e) => setDexQuery(e.target.value)} placeholder="搜索类名、方法名或字符串（如 AES / Pinning / WebView）" spellCheck={false} />
              <Button type="submit" variant="primary" icon={dexLoading ? <LoaderCircle className="spin" size={13} /> : <Sparkles size={13} />} disabled={dexLoading}>检索 DEX</Button>
            </form>
          </div>

          {!dexResult ? (
            <EmptyState
              icon={<Code2 size={26} />}
              title="内置纯 Rust DEX 035–040 字节码检索引擎（零 Java / JADX 依赖）"
              detail="点击上方安全评估预设（SSL 校验点 / 加解密 / WebView / Root 反调试）或输入关键字，秒级扫完所有 classes*.dex 并一键生成 Frida Hook 脚本。"
              actions={<Button variant="primary" icon={dexLoading ? <LoaderCircle className="spin" size={14} /> : <Sparkles size={14} />} onClick={() => void runDexSearch({ preset: "ssl", query: "" })}>立即扫描 SSL 校验点</Button>}
            />
          ) : (
            <>
              <div className="sandbox-summary-bar">
                <StatusBadge tone="purple">{dexResult.dexFiles.length} 个 DEX</StatusBadge>
                <span>类 {dexResult.totalClasses.toLocaleString()}</span>
                <span>方法 {dexResult.totalMethods.toLocaleString()}</span>
                <span>字符串 {dexResult.totalStrings.toLocaleString()}</span>
                <StatusBadge tone={dexResult.hits.length ? "warning" : "neutral"}>命中 {dexResult.hits.length}{dexResult.truncated ? "+" : ""} 条</StatusBadge>
              </div>
              {dexResult.hits.length ? (
                <div className="dex-hit-list">
                  {dexResult.hits.map((hit, idx) => (
                    <div className="dex-hit-row" key={`${hit.dexFile}-${hit.className}-${hit.member ?? ""}-${idx}`}>
                      <StatusBadge tone={hit.kind === "method" ? "purple" : hit.kind === "string" ? "warning" : "info"}>
                        {hit.kind.toUpperCase()}
                      </StatusBadge>
                      <div className="dex-hit-main">
                        <strong>{hit.className}{hit.member ? ` → ${hit.member}` : ""}</strong>
                        <small>{hit.dexFile} · {hit.matchedRule}</small>
                      </div>
                      <div className="dex-hit-actions">
                        <button type="button" className="copy-control" title="复制类/方法名" onClick={() => onCopy("DEX 符号", hit.member ? `${hit.className}.${hit.member}` : hit.className)}><Copy size={12} /></button>
                        {hit.kind !== "string" && (
                          <Button className="panel-copy-button" variant="ghost" icon={<KeyRound size={12} />} onClick={() => copyFridaHookForHit(hit)}>Frida Hook</Button>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="diff-empty-note">在 {dexResult.dexFiles.length} 个 DEX 中未命中当前条件；可切换其他预设或输入关键字。</div>
              )}
            </>
          )}
        </div>
      ) : (
        <div className="pkg-explorer-body">
          {!listing ? (
            <EmptyState
              icon={<FileArchive size={26} />}
              title="内置压缩包浏览器 + AXML / BPlist / Binary Strings 解码"
              detail="无需安装 apktool / JADX / strings，直接查看解码后的 AndroidManifest.xml、network_security_config.xml、Info.plist、证书文件与 .so/Mach-O 可打印字符串。"
              actions={<Button variant="primary" icon={listLoading ? <LoaderCircle className="spin" size={14} /> : <FolderSearch size={14} />} onClick={() => void loadArchive()}>展开包内文件树</Button>}
            />
          ) : (
            <div className="archive-split">
              <div className="archive-left">
                <div className="archive-filter-bar">
                  <div className="search-input small"><Search size={12} /><input value={entrySearch} onChange={(e) => setEntrySearch(e.target.value)} placeholder={`筛选 ${listing.totalEntries} 个文件`} spellCheck={false} /></div>
                  <div className="archive-cat-pills">
                    <button type="button" className={category === "all" ? "active" : ""} onClick={() => setCategory("all")}>全部</button>
                    <button type="button" className={category === "config" ? "active" : ""} onClick={() => setCategory("config")}>配置 ({listing.configCount})</button>
                    <button type="button" className={category === "cert" ? "active" : ""} onClick={() => setCategory("cert")}>证书 ({listing.certCount})</button>
                    <button type="button" className={category === "dex" ? "active" : ""} onClick={() => setCategory("dex")}>DEX ({listing.dexCount})</button>
                    <button type="button" className={category === "native" ? "active" : ""} onClick={() => setCategory("native")}>Native ({listing.nativeCount})</button>
                    <button type="button" className={category === "web" ? "active" : ""} onClick={() => setCategory("web")}>Web ({listing.webCount})</button>
                  </div>
                </div>
                <div className="archive-entry-list">
                  {filteredEntries.map((item) => (
                    <button
                      type="button"
                      key={item.path}
                      className={`archive-entry-row ${selectedEntry === item.path ? "selected" : ""}`}
                      onClick={() => void openEntry(item.path)}
                    >
                      {item.category === "cert" ? <FileKey2 size={13} /> : item.category === "native" ? <Cpu size={13} /> : item.category === "web" ? <Globe size={13} /> : <FileCode2 size={13} />}
                      <span title={item.path}>{item.path}</span>
                      <small>{formatBytes(item.size)}</small>
                    </button>
                  ))}
                  {!filteredEntries.length && <div className="diff-empty-note">没有匹配的包内文件</div>}
                </div>
              </div>
              <div className="archive-right">
                {previewLoading ? (
                  <div className="system-result-loading"><LoaderCircle className="spin" size={18} />正在解码包内文件…</div>
                ) : !preview ? (
                  <EmptyState icon={<FileCode2 size={24} />} title="选择左侧包内文件实时解码" detail="AXML 自动还原可读 XML；BPlist 自动解码；.so / Mach-O 自动提取 strings（优先列出 Java_ JNI 函数与 URL）。" />
                ) : (
                  <div className="sandbox-preview-body">
                    <div className="sandbox-preview-meta">
                      <code title={preview.entryPath}>{preview.entryPath}</code>
                      <div className="panel-action-cluster">
                        <StatusBadge tone="info">{preview.decoder}</StatusBadge>
                        <Button className="panel-copy-button" variant="ghost" icon={<Copy size={12} />} onClick={() => onCopy(preview.entryPath, preview.content)}>复制</Button>
                      </div>
                    </div>
                    {preview.decoder.includes("Strings") && (
                      <form className="result-filter-bar" onSubmit={(e) => { e.preventDefault(); if (selectedEntry) void openEntry(selectedEntry, stringsFilter); }}>
                        <Search size={12} />
                        <input value={stringsFilter} onChange={(e) => setStringsFilter(e.target.value)} placeholder="按关键词重新过滤二进制 strings（如 Java_ / http / aes / key）后回车" spellCheck={false} />
                        <Button type="submit" variant="ghost">筛选</Button>
                      </form>
                    )}
                    {preview.sensitiveHits.length > 0 && (
                      <div className="sandbox-sensitive-box">
                        <div><ShieldAlert size={13} /><strong>命中 {preview.sensitiveHits.length} 行安全关注线索</strong></div>
                        {preview.sensitiveHits.slice(0, 8).map((line) => <code key={line}>{line}</code>)}
                      </div>
                    )}
                    <pre className="sandbox-code">{preview.content}</pre>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}
