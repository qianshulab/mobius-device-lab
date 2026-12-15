import { AlertTriangle, CircleStop, Copy, Globe2, LoaderCircle, Play, Radio, RefreshCw, Search, ShieldAlert, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Button, EmptyState, InlineNotice, Panel, StatusBadge, StatusDot, Tabs } from "./Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import { formatBytes } from "../lib/format";
import type { ActivityItem, BuiltinProxyEntry, BuiltinProxySnapshot, Device, ToastMessage } from "../types";

interface BuiltinProxyPanelProps {
  activeDevice?: Device;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

function entryToCurl(entry: BuiltinProxyEntry): string {
  if (entry.protocol !== "HTTP") {
    return `curl -vk '${entry.url}'`;
  }
  const parts = [`curl -X ${entry.method}`];
  for (const line of entry.requestHeaders.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || /^host:/i.test(trimmed) || /^content-length:/i.test(trimmed) || /^proxy-/i.test(trimmed)) continue;
    parts.push(`-H '${trimmed.replace(/'/g, "'\\''")}'`);
  }
  if (entry.requestBody && !entry.requestBody.startsWith("<二进制")) {
    parts.push(`--data-raw '${entry.requestBody.replace(/'/g, "'\\''")}'`);
  }
  parts.push(`'${entry.url.replace(/'/g, "'\\''")}'`);
  return parts.join(" ");
}

export default function BuiltinProxyPanel({ activeDevice, notify, record }: BuiltinProxyPanelProps) {
  const [port, setPort] = useState("8899");
  const [bindAll, setBindAll] = useState(false);
  const [busy, setBusy] = useState(false);
  const [linkingAndroid, setLinkingAndroid] = useState(false);
  const [snapshot, setSnapshot] = useState<BuiltinProxySnapshot>();
  const [filterMode, setFilterMode] = useState<"all" | "http" | "risky">("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<number>();
  const running = !!snapshot?.status.running;
  const androidReady = activeDevice?.platform === "android" && activeDevice.state === "online";

  const pollSnapshot = async () => {
    try {
      const snap = await api.getBuiltinProxySnapshot(250);
      setSnapshot(snap);
    } catch {
      // Ignore transient poll failures.
    }
  };

  useEffect(() => {
    void pollSnapshot();
  }, []);

  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) void pollSnapshot();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [running]);

  const toggleProxy = async () => {
    if (busy) return;
    setBusy(true);
    try {
      if (running) {
        const stopped = await api.stopBuiltinProxy();
        setSnapshot((prev) => ({ status: stopped, hosts: prev?.hosts ?? [], entries: prev?.entries ?? [] }));
        notify("info", "内置流量监听服务已停止");
        record("停止内置流量监听", "端口已释放");
      } else {
        const parsedPort = Number(port);
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          throw new Error("监听端口必须在 1–65535 之间");
        }
        const started = await api.startBuiltinProxy(parsedPort, bindAll);
        setSnapshot((prev) => ({ status: started, hosts: prev?.hosts ?? [], entries: prev?.entries ?? [] }));
        notify("success", "内置零依赖抓包代理已启动", `${started.bindAddress}:${started.port}`);
        record("启动内置流量监听", `${started.bindAddress}:${started.port}`);
        await pollSnapshot();
      }
    } catch (error) {
      notify("error", running ? "停止失败" : "启动内置代理失败", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const linkAndroidDevice = async () => {
    if (!androidReady || !activeDevice || !running || !snapshot?.status.port || linkingAndroid) return;
    setLinkingAndroid(true);
    const p = snapshot.status.port;
    try {
      const mapped = await api.createMapping({
        serial: activeDevice.id,
        direction: "reverse",
        local: `tcp:${p}`,
        remote: `tcp:${p}`,
      });
      if (!mapped.success) throw new Error(mapped.message);
      const proxied = await api.setProxy(activeDevice.id, "127.0.0.1", p);
      if (!proxied.success) throw new Error(proxied.message);
      notify("success", "手机流量已接入 Mobius 内置监听", `USB Reverse + 全局代理 127.0.0.1:${p}`);
      record("Android 接入内置流量监听", `${activeDevice.name} → 127.0.0.1:${p}`);
    } catch (error) {
      notify("error", "一键接入失败", error instanceof Error ? error.message : String(error));
    } finally {
      setLinkingAndroid(false);
    }
  };

  const clearEntries = async () => {
    try {
      await api.clearBuiltinProxyEntries();
      setSelectedId(undefined);
      await pollSnapshot();
    } catch {
      // Ignore
    }
  };

  const entries = snapshot?.entries ?? [];
  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((item) => {
      if (filterMode === "http" && item.protocol !== "HTTP") return false;
      if (filterMode === "risky" && item.riskFlags.length === 0) return false;
      if (!q) return true;
      return `${item.method} ${item.host} ${item.url} ${item.riskFlags.join(" ")}`.toLowerCase().includes(q);
    });
  }, [entries, filterMode, search]);

  const selected = entries.find((e) => e.id === selectedId) ?? filteredEntries[0];

  return (
    <Panel
      className="span-12"
      title={<><Radio size={16} /> Mobius 内置零依赖流量监听代理（无需 Burp / Python / Java）</>}
      action={<div className="panel-action-cluster">
        <StatusDot status={running ? "running" : "muted"} />
        <span className="panel-summary">
          {running && snapshot ? `监听 ${snapshot.status.bindAddress}:${snapshot.status.port} · ${snapshot.status.capturedCount} 条 · ${snapshot.status.uniqueHosts} 主机` : "未启动"}
        </span>
        {snapshot && snapshot.status.riskyCount > 0 && <StatusBadge tone="danger">{snapshot.status.riskyCount} 条风险</StatusBadge>}
        <Button variant="ghost" icon={<RefreshCw size={12} />} onClick={() => void pollSnapshot()}>刷新</Button>
        <Button variant="ghost" icon={<Trash2 size={12} />} disabled={!entries.length} onClick={() => void clearEntries()}>清空</Button>
      </div>}
    >
      <div className="builtin-proxy-controls">
        <label className="builtin-proxy-port">
          <span>端口</span>
          <input value={port} disabled={running} onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" />
        </label>
        <label className="check-row compact-check">
          <input type="checkbox" checked={bindAll} disabled={running} onChange={(e) => setBindAll(e.target.checked)} />
          <span>允许局域网接入 (`0.0.0.0`，供 iOS/鸿蒙真机 Wi-Fi 代理)</span>
        </label>
        <Button variant={running ? "danger" : "primary"} icon={busy ? <LoaderCircle className="spin" size={13} /> : running ? <CircleStop size={13} /> : <Play size={13} />} disabled={busy} onClick={() => void toggleProxy()}>
          {running ? "停止监听" : "一键启动内置代理"}
        </Button>
        {running && androidReady && (
          <Button icon={linkingAndroid ? <LoaderCircle className="spin" size={13} /> : <Globe2 size={13} />} disabled={linkingAndroid} onClick={() => void linkAndroidDevice()}>
            一键导入当前手机流量
          </Button>
        )}
      </div>

      <div className="builtin-proxy-toolbar">
        <Tabs value={filterMode} onChange={setFilterMode} options={[
          { id: "all", label: `全部 (${entries.length})` },
          { id: "http", label: `明文 HTTP (${entries.filter((e) => e.protocol === "HTTP").length})` },
          { id: "risky", label: `风险告警 (${entries.filter((e) => e.riskFlags.length > 0).length})` },
        ]} />
        <div className="search-input small"><Search size={12} /><input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="搜索域名、URL 或风险标记" spellCheck={false} /></div>
      </div>

      {!entries.length ? (
        <div style={{ padding: 14 }}>
          <InlineNotice tone="info" title="零环境实时捕获明文 HTTP 报文与全部 HTTPS 外联域名">
            启动后点击“一键导入当前手机流量”（Android USB）或在 iOS/鸿蒙 Wi-Fi 代理填写电脑 IP:{port}，即可实时捕获全部 HTTP 明文请求/响应、自动标记明文密码/Token 泄露、统计 App 外联 HTTPS 域名并一键复制 `curl` 复现。
          </InlineNotice>
        </div>
      ) : (
        <div className="proxy-capture-split">
          <div className="proxy-capture-list">
            {filteredEntries.map((item) => (
              <button
                type="button"
                key={item.id}
                className={`proxy-capture-row ${selected?.id === item.id ? "selected" : ""} ${item.riskFlags.length ? "risky" : ""}`}
                onClick={() => setSelectedId(item.id)}
              >
                <span className="proxy-row-top">
                  <StatusBadge tone={item.protocol === "HTTP" ? "warning" : "info"}>{item.method}</StatusBadge>
                  <strong title={item.url}>{item.host}</strong>
                  <small>{item.statusCode ?? "—"} · {item.durationMs}ms</small>
                </span>
                <span className="proxy-row-url" title={item.url}>{item.url}</span>
                {item.riskFlags.length > 0 && (
                  <span className="proxy-row-flags"><AlertTriangle size={11} />{item.riskFlags.join(" · ")}</span>
                )}
              </button>
            ))}
            {!filteredEntries.length && <div className="diff-empty-note">当前筛选条件下暂无记录</div>}
          </div>

          <div className="proxy-capture-detail">
            {!selected ? (
              <EmptyState icon={<Radio size={24} />} title="选择左侧流量记录查看详情" detail="支持查看完整请求/响应头、报文体、外联统计及一键复制 curl。" />
            ) : (
              <div className="sandbox-preview-body">
                <div className="sandbox-preview-meta">
                  <code>{selected.method} {selected.url}</code>
                  <div className="panel-action-cluster">
                    <span className="panel-summary">{selected.timestamp} · ↑{formatBytes(selected.requestBytes)} ↓{formatBytes(selected.responseBytes)}</span>
                    <Button className="panel-copy-button" variant="ghost" icon={<Copy size={12} />} onClick={() => void writeClipboardText(entryToCurl(selected)).then(() => notify("success", "curl 复现命令已复制"))}>复制 curl</Button>
                  </div>
                </div>
                {selected.riskFlags.length > 0 && (
                  <div className="sandbox-sensitive-box">
                    <div><ShieldAlert size={13} /><strong>安全风险提示</strong></div>
                    <code>{selected.riskFlags.join("  |  ")}</code>
                  </div>
                )}
                <div className="proxy-detail-sections">
                  <div>
                    <span className="proxy-sec-title">Request Headers</span>
                    <pre className="sandbox-code">{selected.requestHeaders || "—"}</pre>
                  </div>
                  {selected.requestBody && <div>
                    <span className="proxy-sec-title">Request Body</span>
                    <pre className="sandbox-code">{selected.requestBody}</pre>
                  </div>}
                  <div>
                    <span className="proxy-sec-title">Response Headers</span>
                    <pre className="sandbox-code">{selected.responseHeaders || "—"}</pre>
                  </div>
                  {selected.responseBody && <div>
                    <span className="proxy-sec-title">Response Body</span>
                    <pre className="sandbox-code">{selected.responseBody}</pre>
                  </div>}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </Panel>
  );
}
