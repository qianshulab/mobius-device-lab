import SparkMD5 from "spark-md5";
import { Binary, Copy, Database, Fingerprint, KeyRound, Link2, LoaderCircle, Lock, Play, Search, ShieldAlert, Table2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Button, EmptyState, InlineNotice, Modal, StatusBadge, Tabs } from "./Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import { chooseSqliteFile } from "../lib/dialog";
import { formatBytes } from "../lib/format";
import type { ActivityItem, Device, SqliteInspection, SqliteTablePreview, ToastMessage } from "../types";

interface SecurityToolboxModalProps {
  activeDevice?: Device;
  onClose: () => void;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

type ToolTab = "codec" | "jwt" | "deeplink" | "sqlite";

function toBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  bytes.forEach((b) => { binary += String.fromCharCode(b); });
  return btoa(binary);
}

function fromBase64Utf8(input: string): string {
  const normalized = input.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

function toHex(input: string): string {
  return Array.from(new TextEncoder().encode(input), (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(input: string): string {
  const clean = input.replace(/[^0-9a-fA-F]/g, "");
  if (clean.length % 2 !== 0) throw new Error("Hex 长度必须为偶数");
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return new TextDecoder().decode(bytes);
}

async function digestHex(algo: "SHA-1" | "SHA-256", input: string): Promise<string> {
  const buf = await crypto.subtle.digest(algo, new TextEncoder().encode(input));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

function parseJwt(token: string) {
  const trimmed = token.trim().replace(/^Bearer\s+/i, "");
  const parts = trimmed.split(".");
  if (parts.length < 2) return null;
  try {
    const header = JSON.parse(fromBase64Utf8(parts[0]));
    const payload = JSON.parse(fromBase64Utf8(parts[1]));
    const warnings: string[] = [];
    if (String(header?.alg ?? "").toLowerCase() === "none") warnings.push("高危：alg 为 none（无签名校验）");
    if (typeof payload?.exp === "number") {
      const expMs = payload.exp * 1000;
      if (expMs < Date.now()) warnings.push(`Token 已于 ${new Date(expMs).toLocaleString("zh-CN")} 过期`);
    }
    return {
      header: JSON.stringify(header, null, 2),
      payload: JSON.stringify(payload, null, 2),
      signature: parts[2] ?? "",
      alg: String(header?.alg ?? "unknown"),
      expText: typeof payload?.exp === "number" ? new Date(payload.exp * 1000).toLocaleString("zh-CN") : undefined,
      iatText: typeof payload?.iat === "number" ? new Date(payload.iat * 1000).toLocaleString("zh-CN") : undefined,
      warnings,
    };
  } catch {
    return null;
  }
}

export default function SecurityToolboxModal({ activeDevice, onClose, notify, record }: SecurityToolboxModalProps) {
  const [tab, setTab] = useState<ToolTab>("codec");

  // Codec & Hash state
  const [codecInput, setCodecInput] = useState("");
  const [codecOutput, setCodecOutput] = useState("");
  const [codecErr, setCodecErr] = useState("");
  const [hashes, setHashes] = useState<{ md5: string; sha1: string; sha256: string }>();

  // JWT state
  const [jwtInput, setJwtInput] = useState("");
  const jwtParsed = useMemo(() => parseJwt(jwtInput), [jwtInput]);

  // DeepLink state
  const [deepLink, setDeepLink] = useState("myapp://webview?url=https%3A%2F%2Fexample.com&debug=true");
  const [deepLinkPkg, setDeepLinkPkg] = useState("");
  const [deepLinkBusy, setDeepLinkBusy] = useState(false);
  const [deepLinkResult, setDeepLinkResult] = useState<string>();

  // Local SQLite Inspector state
  const [dbPath, setDbPath] = useState("");
  const [dbInfo, setDbInfo] = useState<SqliteInspection>();
  const [dbLoading, setDbLoading] = useState(false);
  const [dbTable, setDbTable] = useState<string>();
  const [dbKeyword, setDbKeyword] = useState("");
  const [dbTablePreview, setDbTablePreview] = useState<SqliteTablePreview>();
  const [dbQueryBusy, setDbQueryBusy] = useState(false);

  const androidReady = activeDevice?.platform === "android" && activeDevice.state === "online";

  useEffect(() => {
    if (!codecInput) {
      setHashes(undefined);
      return;
    }
    const md5 = SparkMD5.hash(codecInput);
    let cancelled = false;
    void Promise.all([digestHex("SHA-1", codecInput), digestHex("SHA-256", codecInput)])
      .then(([sha1, sha256]) => {
        if (!cancelled) setHashes({ md5, sha1, sha256 });
      })
      .catch(() => {
        if (!cancelled) setHashes({ md5, sha1: "—", sha256: "—" });
      });
    return () => { cancelled = true; };
  }, [codecInput]);

  const applyCodec = (fn: (s: string) => string) => {
    setCodecErr("");
    try {
      setCodecOutput(fn(codecInput));
    } catch (error) {
      setCodecErr(error instanceof Error ? error.message : String(error));
    }
  };

  const copyText = async (label: string, value: string) => {
    try {
      await writeClipboardText(value);
      notify("success", `${label}已复制`);
    } catch {
      notify("error", "复制失败");
    }
  };

  const parsedDeepLinkParams = useMemo(() => {
    try {
      const idx = deepLink.indexOf("?");
      if (idx < 0) return [];
      const params = new URLSearchParams(deepLink.slice(idx + 1));
      return Array.from(params.entries());
    } catch {
      return [];
    }
  }, [deepLink]);

  const deepLinkAdbCmd = useMemo(() => {
    const uri = deepLink.trim();
    const pkgPart = deepLinkPkg.trim() ? ` ${deepLinkPkg.trim()}` : "";
    return `adb shell am start -W -a android.intent.action.VIEW -d '${uri.replace(/'/g, "'\\''")}'${pkgPart}`;
  }, [deepLink, deepLinkPkg]);

  const fireDeepLink = async () => {
    if (!androidReady || !activeDevice || !deepLink.trim() || deepLinkBusy) return;
    setDeepLinkBusy(true);
    setDeepLinkResult(undefined);
    try {
      const res = await api.testAndroidComponent({
        serial: activeDevice.id,
        kind: "activity",
        action: "android.intent.action.VIEW",
        dataUri: deepLink.trim(),
        ...(deepLinkPkg.trim() ? { component: deepLinkPkg.trim() } : {}),
        extras: [],
      });
      const text = [res.stdout, res.stderr].filter(Boolean).join("\n") || res.message;
      setDeepLinkResult(text);
      notify(res.success ? "success" : "warning", res.success ? "DeepLink 已触发" : "DeepLink 返回异常", activeDevice.name);
      record("发送 DeepLink 测试", `${activeDevice.name} · ${deepLink.trim()}`);
    } catch (error) {
      const msg = error instanceof Error ? error.message : String(error);
      setDeepLinkResult(msg);
      notify("error", "DeepLink 发送失败", msg);
    } finally {
      setDeepLinkBusy(false);
    }
  };

  const openLocalDb = async () => {
    const selected = await chooseSqliteFile();
    if (!selected) return;
    setDbPath(selected);
    setDbLoading(true);
    setDbTablePreview(undefined);
    setDbKeyword("");
    try {
      const res = await api.inspectLocalSqlite(selected, 40);
      setDbInfo(res);
      setDbTable(res.tables[0]?.name);
      notify("success", res.encrypted ? "识别到加密数据库" : "SQLite 数据库已加载", `${res.tables.length} 张表`);
    } catch (error) {
      notify("error", "无法打开 SQLite 文件", error instanceof Error ? error.message : String(error));
    } finally {
      setDbLoading(false);
    }
  };

  const runTableQuery = async (tableName: string, keyword = dbKeyword) => {
    if (!dbPath || !tableName || dbQueryBusy) return;
    setDbTable(tableName);
    setDbQueryBusy(true);
    try {
      const res = await api.queryLocalSqliteTable(dbPath, tableName, keyword || undefined, 200);
      setDbTablePreview(res);
    } catch (error) {
      notify("error", "查询表数据失败", error instanceof Error ? error.message : String(error));
    } finally {
      setDbQueryBusy(false);
    }
  };

  const activeDbTable = dbInfo?.tables.find((t) => t.name === dbTable) ?? dbInfo?.tables[0];
  const displayCols = dbTablePreview && dbTablePreview.tableName === activeDbTable?.name ? dbTablePreview.columns : (activeDbTable?.columns ?? []);
  const displayRows = dbTablePreview && dbTablePreview.tableName === activeDbTable?.name ? dbTablePreview.rows : (activeDbTable?.sampleRows ?? []);

  return (
    <Modal
      title="安全评估随身工具箱"
      subtitle="离线零依赖 · 编解码、Hash、JWT、DeepLink 实测与内置 SQLite3 浏览器"
      width={900}
      onClose={onClose}
      footer={<Button variant="primary" onClick={onClose}>关闭</Button>}
    >
      <div className="sec-toolbox">
        <Tabs
          value={tab}
          onChange={setTab}
          options={[
            { id: "codec", label: "编解码 & Hash" },
            { id: "jwt", label: "JWT 拆解与审计" },
            { id: "deeplink", label: "DeepLink 真机实测" },
            { id: "sqlite", label: "内置 SQLite3 浏览器" },
          ]}
        />

        {tab === "codec" && (
          <div className="toolbox-pane">
            <textarea
              className="toolbox-textarea"
              value={codecInput}
              onChange={(e) => setCodecInput(e.target.value)}
              placeholder="输入任意明文、Base64、URL 编码、Hex 或待计算 Hash 的字符串…"
              rows={4}
              spellCheck={false}
            />
            <div className="toolbox-btn-strip">
              <Button onClick={() => applyCodec(toBase64Utf8)}>Base64 编码</Button>
              <Button onClick={() => applyCodec(fromBase64Utf8)}>Base64 解码</Button>
              <Button onClick={() => applyCodec(encodeURIComponent)}>URL 编码</Button>
              <Button onClick={() => applyCodec(decodeURIComponent)}>URL 解码</Button>
              <Button onClick={() => applyCodec(toHex)}>转 Hex</Button>
              <Button onClick={() => applyCodec(fromHex)}>Hex 解码</Button>
              <Button variant="ghost" onClick={() => { setCodecInput(codecOutput); setCodecOutput(""); }}>结果回填输入</Button>
            </div>
            {codecErr && <InlineNotice tone="danger" title="转换失败">{codecErr}</InlineNotice>}
            {codecOutput && (
              <div className="toolbox-result-box">
                <div><strong><Binary size={13} /> 转换结果</strong><Button variant="ghost" icon={<Copy size={12} />} onClick={() => void copyText("转换结果", codecOutput)}>复制</Button></div>
                <pre>{codecOutput}</pre>
              </div>
            )}
            {hashes && (
              <div className="toolbox-hash-grid">
                <div><span><Fingerprint size={12} /> MD5</span><code>{hashes.md5}</code><button type="button" className="icon-button" onClick={() => void copyText("MD5", hashes.md5)}><Copy size={12} /></button></div>
                <div><span><Fingerprint size={12} /> SHA-1</span><code>{hashes.sha1}</code><button type="button" className="icon-button" onClick={() => void copyText("SHA-1", hashes.sha1)}><Copy size={12} /></button></div>
                <div><span><Fingerprint size={12} /> SHA-256</span><code>{hashes.sha256}</code><button type="button" className="icon-button" onClick={() => void copyText("SHA-256", hashes.sha256)}><Copy size={12} /></button></div>
              </div>
            )}
          </div>
        )}

        {tab === "jwt" && (
          <div className="toolbox-pane">
            <textarea
              className="toolbox-textarea"
              value={jwtInput}
              onChange={(e) => setJwtInput(e.target.value)}
              placeholder="粘贴 JWT（支持带 Bearer 前缀，如 eyJhbGciOiJIUzI1NiIs...）"
              rows={3}
              spellCheck={false}
            />
            {jwtParsed ? (
              <>
                <div className="sandbox-summary-bar">
                  <StatusBadge tone={jwtParsed.alg.toLowerCase() === "none" ? "danger" : "purple"}>alg: {jwtParsed.alg}</StatusBadge>
                  {jwtParsed.iatText && <span>签发：{jwtParsed.iatText}</span>}
                  {jwtParsed.expText && <span>过期：{jwtParsed.expText}</span>}
                </div>
                {jwtParsed.warnings.length > 0 && (
                  <InlineNotice tone="warning" title="JWT 安全提示">{jwtParsed.warnings.join("；")}</InlineNotice>
                )}
                <div className="jwt-split">
                  <div className="toolbox-result-box">
                    <div><strong><KeyRound size={13} /> Header</strong><Button variant="ghost" icon={<Copy size={12} />} onClick={() => void copyText("JWT Header", jwtParsed.header)}>复制</Button></div>
                    <pre>{jwtParsed.header}</pre>
                  </div>
                  <div className="toolbox-result-box">
                    <div><strong><KeyRound size={13} /> Payload</strong><Button variant="ghost" icon={<Copy size={12} />} onClick={() => void copyText("JWT Payload", jwtParsed.payload)}>复制</Button></div>
                    <pre>{jwtParsed.payload}</pre>
                  </div>
                </div>
              </>
            ) : jwtInput.trim() ? (
              <InlineNotice tone="warning" title="无法解析为标准 JWT">请确认输入包含以点号分隔的 Base64URL Header 与 Payload。</InlineNotice>
            ) : null}
          </div>
        )}

        {tab === "deeplink" && (
          <div className="toolbox-pane">
            <div className="deeplink-inputs">
              <input value={deepLink} onChange={(e) => setDeepLink(e.target.value)} placeholder="scheme://host/path?param=value" spellCheck={false} />
              <input value={deepLinkPkg} onChange={(e) => setDeepLinkPkg(e.target.value)} placeholder="可选：显式指定组件（pkg/.Activity）" spellCheck={false} />
            </div>
            {parsedDeepLinkParams.length > 0 && (
              <div className="deeplink-params">
                <span><Link2 size={12} /> 识别到 {parsedDeepLinkParams.length} 个 Query 参数</span>
                <div>
                  {parsedDeepLinkParams.map(([k, v], idx) => (
                    <code key={`${k}-${idx}`}>{k} = {v}</code>
                  ))}
                </div>
              </div>
            )}
            <div className="toolbox-result-box">
              <div>
                <strong>ADB 测试命令</strong>
                <div className="panel-action-cluster">
                  <Button variant="ghost" icon={<Copy size={12} />} onClick={() => void copyText("ADB DeepLink 命令", deepLinkAdbCmd)}>复制命令</Button>
                  <Button variant="primary" icon={deepLinkBusy ? <LoaderCircle className="spin" size={12} /> : <Play size={12} />} disabled={!androidReady || deepLinkBusy || !deepLink.trim()} onClick={() => void fireDeepLink()}>
                    {androidReady ? `发送到 ${activeDevice?.name}` : "需在线 Android 设备"}
                  </Button>
                </div>
              </div>
              <pre>{deepLinkAdbCmd}</pre>
            </div>
            {deepLinkResult && (
              <div className="toolbox-result-box">
                <div><strong>设备执行回显</strong></div>
                <pre>{deepLinkResult}</pre>
              </div>
            )}
          </div>
        )}

        {tab === "sqlite" && (
          <div className="toolbox-pane">
            <div className="sqlite-open-row">
              <Button variant="primary" icon={dbLoading ? <LoaderCircle className="spin" size={14} /> : <Database size={14} />} disabled={dbLoading} onClick={() => void openLocalDb()}>
                选择本地 .db / .sqlite 文件
              </Button>
              {dbInfo && <span className="panel-summary">{dbInfo.sourceLabel} · {formatBytes(dbInfo.fileSize)} · 内置 SQLite {dbInfo.sqliteVersion}</span>}
            </div>
            {!dbInfo ? (
              <EmptyState icon={<Database size={26} />} title="内置 SQLite3 只读浏览器（零宿主依赖）" detail="直接打开从 Android/iOS 导出的 .db / .sqlite 文件，支持全表预览、关键字检索、敏感明文高亮以及 SQLCipher 加密库识别。" />
            ) : dbInfo.encrypted ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <InlineNotice tone="warning" title="检测到加密数据库（疑似 SQLCipher / WCDB）">{dbInfo.encryptionHint}</InlineNotice>
                {dbInfo.headerHex && <div className="sqlite-hex-box"><Lock size={14} /><span>文件头前 32 字节</span><code>{dbInfo.headerHex}</code></div>}
              </div>
            ) : (
              <>
                {dbInfo.sensitiveHits.length > 0 && (
                  <div className="sandbox-sensitive-box">
                    <div><ShieldAlert size={13} /><strong>命中 {dbInfo.sensitiveHits.length} 处疑似敏感明文字段</strong></div>
                    {dbInfo.sensitiveHits.slice(0, 5).map((hit, idx) => (
                      <code key={`${hit.tableName}-${hit.columnName}-${idx}`}>{hit.tableName}.{hit.columnName} = {hit.preview}</code>
                    ))}
                  </div>
                )}
                <div className="sqlite-table-tabs">
                  {dbInfo.tables.map((t) => (
                    <button type="button" key={t.name} className={activeDbTable?.name === t.name ? "active" : ""} onClick={() => void runTableQuery(t.name, dbKeyword)}>
                      <Table2 size={12} /><span>{t.name}</span><em>{t.rowCount}</em>
                    </button>
                  ))}
                </div>
                {activeDbTable && (
                  <>
                    <form className="result-filter-bar" onSubmit={(e) => { e.preventDefault(); void runTableQuery(activeDbTable.name, dbKeyword); }}>
                      <Search size={12} />
                      <input value={dbKeyword} onChange={(e) => setDbKeyword(e.target.value)} placeholder={`在表 ${activeDbTable.name} 中搜索关键字并回车`} spellCheck={false} />
                      <Button type="submit" variant="ghost" disabled={dbQueryBusy}>{dbQueryBusy ? "查询中…" : "查询"}</Button>
                    </form>
                    <div className="sqlite-grid-wrap">
                      <table className="sqlite-grid">
                        <thead><tr>{displayCols.map((c) => <th key={c}>{c}</th>)}</tr></thead>
                        <tbody>
                          {displayRows.map((row, idx) => (
                            <tr key={idx}>{row.map((cell, ci) => <td key={ci} title={cell}>{cell}</td>)}</tr>
                          ))}
                          {!displayRows.length && <tr><td colSpan={Math.max(1, displayCols.length)} className="sqlite-empty-cell">无匹配数据行</td></tr>}
                        </tbody>
                      </table>
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
