import { Copy, Cpu, Globe, KeyRound, Layers, Search, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { Button, Panel, StatusBadge, Tabs } from "./Ui";
import { formatBytes } from "../lib/format";
import type { PackageAnalysis } from "../types";

interface PackageDeepInsightsProps {
  analysis: PackageAnalysis;
  onCopy: (label: string, value: string) => void;
}

type UrlFilter = "all" | "risky" | "bucket" | "internal" | "cleartext";

export default function PackageDeepInsights({ analysis, onCopy }: PackageDeepInsightsProps) {
  const [urlFilter, setUrlFilter] = useState<UrlFilter>("all");
  const [urlSearch, setUrlSearch] = useState("");
  const frameworks = analysis.frameworks ?? [];
  const binaries = analysis.binarySecurity ?? [];
  const clues = analysis.staticClues;

  const filteredUrls = useMemo(() => {
    const list = clues?.urls ?? [];
    const q = urlSearch.trim().toLowerCase();
    return list.filter((item) => {
      if (urlFilter === "risky" && item.kind === "https") return false;
      if (urlFilter !== "all" && urlFilter !== "risky" && item.kind !== urlFilter) return false;
      if (!q) return true;
      return `${item.url} ${item.host} ${item.sourceEntry}`.toLowerCase().includes(q);
    });
  }, [clues?.urls, urlFilter, urlSearch]);

  const riskyUrlCount = (clues?.urls ?? []).filter((u) => u.kind !== "https").length;

  return <>
    {frameworks.length > 0 && <Panel title={<><Layers size={16} /> 跨平台框架与引擎指纹</>} action={<span className="panel-summary">{frameworks.length} 项命中</span>}>
      <div className="framework-list">
        {frameworks.map((fw) => (
          <div className="framework-row" key={fw.name}>
            <div className="framework-head">
              <strong>{fw.name}</strong>
              <StatusBadge tone="purple">{fw.category}</StatusBadge>
            </div>
            <p>{fw.reHint}</p>
            <div className="framework-evidence">
              {fw.evidence.map((ev) => <code key={ev}>{ev}</code>)}
            </div>
          </div>
        ))}
      </div>
    </Panel>}

    {binaries.length > 0 && <Panel title={<><Cpu size={16} /> Native 二进制安全编译体检 (checksec)</>} action={<span className="panel-summary">已检查 {binaries.length} 个二进制</span>}>
      <div className="checksec-table">
        <div className="checksec-head">
          <span>文件 / 架构</span>
          <span>PIE</span>
          <span>{binaries[0].format.startsWith("Mach-O") ? "ARC" : "RELRO"}</span>
          <span>NX</span>
          <span>Canary</span>
          <span>{binaries[0].format.startsWith("Mach-O") ? "FairPlay 加密" : "FORTIFY / Strip"}</span>
        </div>
        {binaries.map((bin) => {
          const isMacho = bin.format.startsWith("Mach-O");
          const shortName = bin.path.split("/").slice(-2).join("/");
          return <div className="checksec-row" key={bin.path}>
            <div className="checksec-name">
              <strong title={bin.path}>{shortName}</strong>
              <small>{bin.format} · {bin.arch ?? "—"} · {formatBytes(bin.sizeBytes)}</small>
            </div>
            <span><StatusBadge tone={bin.pie ? "success" : "danger"}>{bin.pie ? "PIE" : "NO PIE"}</StatusBadge></span>
            <span>
              {isMacho
                ? <StatusBadge tone={bin.arc ? "success" : "warning"}>{bin.arc ? "ARC" : "NO ARC"}</StatusBadge>
                : <StatusBadge tone={bin.relro === "Full" ? "success" : bin.relro === "Partial" ? "warning" : "danger"}>{bin.relro ?? "None"}</StatusBadge>}
            </span>
            <span><StatusBadge tone={bin.nx ? "success" : "danger"}>{bin.nx ? "NX" : "EXEC STACK"}</StatusBadge></span>
            <span><StatusBadge tone={bin.canary ? "success" : "warning"}>{bin.canary ? "Canary" : "No Canary"}</StatusBadge></span>
            <span>
              {isMacho
                ? bin.encrypted === undefined
                  ? <StatusBadge tone="neutral">未知</StatusBadge>
                  : <StatusBadge tone={bin.encrypted ? "warning" : "success"}>{bin.encrypted ? "已加密 (cryptid=1)" : "已脱壳 (cryptid=0)"}</StatusBadge>
                : <span className="checksec-pair">
                    <StatusBadge tone={bin.fortify ? "success" : "neutral"}>{bin.fortify ? "FORTIFY" : "No Fortify"}</StatusBadge>
                    <StatusBadge tone={bin.stripped ? "neutral" : "info"}>{bin.stripped ? "Stripped" : "Symbols"}</StatusBadge>
                  </span>}
            </span>
          </div>;
        })}
      </div>
    </Panel>}

    {clues && (clues.urls.length > 0 || clues.secrets.length > 0) && <Panel
      title={<><Globe size={16} /> 静态资产与硬编码线索</>}
      action={<div className="panel-action-cluster">
        <span className="panel-summary">{clues.urls.length} URL · {clues.domains.length} 域名 · {clues.secrets.length} 敏感线索</span>
        <Button className="panel-copy-button" variant="ghost" icon={<Copy size={12} />} disabled={!filteredUrls.length} onClick={() => onCopy("URL 清单", filteredUrls.map((u) => u.url).join("\n"))}>复制 URL</Button>
      </div>}
    >
      {clues.secrets.length > 0 && <div className="secret-clue-list">
        <div className="secret-clue-banner"><ShieldAlert size={14} /><strong>检测到 {clues.secrets.length} 条高关注硬编码线索（已脱敏展示）</strong></div>
        {clues.secrets.map((sec, idx) => (
          <div className="secret-clue-row" key={`${sec.kind}-${idx}`}>
            <KeyRound size={13} />
            <div>
              <strong>{sec.kind}</strong>
              <code>{sec.maskedValue}</code>
              <small>来源：{sec.sourceEntry}</small>
            </div>
            <StatusBadge tone={sec.severity === "high" ? "danger" : "warning"}>{sec.severity === "high" ? "高危" : "中危"}</StatusBadge>
          </div>
        ))}
      </div>}

      {clues.urls.length > 0 && <>
        <div className="component-toolbar">
          <Tabs value={urlFilter} onChange={setUrlFilter} options={[
            { id: "all", label: `全部 (${clues.urls.length})` },
            { id: "risky", label: `重点关注 (${riskyUrlCount})` },
            { id: "bucket", label: "云存储" },
            { id: "internal", label: "内网" },
            { id: "cleartext", label: "明文 HTTP" },
          ]} />
          <div className="search-input small"><Search size={13} /><input value={urlSearch} onChange={(e) => setUrlSearch(e.target.value)} placeholder="搜索域名或接口路径" /></div>
        </div>
        <div className="static-url-list">
          {filteredUrls.slice(0, 120).map((item) => (
            <div className="static-url-row" key={item.url}>
              <StatusBadge tone={item.kind === "bucket" ? "purple" : item.kind === "internal" ? "danger" : item.kind === "cleartext" ? "warning" : "neutral"}>
                {item.kind === "bucket" ? "BUCKET" : item.kind === "internal" ? "内网" : item.kind === "cleartext" ? "HTTP" : "HTTPS"}
              </StatusBadge>
              <div className="static-url-main">
                <code title={item.url}>{item.url}</code>
                <small>{item.sourceEntry}</small>
              </div>
              <button type="button" className="copy-control" title="复制 URL" onClick={() => onCopy("URL", item.url)}><Copy size={12} /></button>
            </div>
          ))}
        </div>
      </>}
    </Panel>}
  </>;
}
