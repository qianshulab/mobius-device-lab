import { ChevronDown, ChevronRight, Circle, Code2, Copy, Download, Eraser, Filter, History, Play, RotateCcw, Search, ShieldAlert, Smartphone, TerminalSquare, X } from "lucide-react";
import { FormEvent, KeyboardEvent, useEffect, useLayoutEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import { commandKey } from "../lib/format";
import type { Device } from "../types";
import { Button, EmptyState, InlineNotice, Modal, Panel, StatusBadge, StatusDot } from "../components/Ui";

interface OutputEntry {
  id: string;
  command: string;
  output: string;
  error?: string;
  startedAt: string;
  duration?: number;
  running?: boolean;
}

interface ConsoleProps {
  activeDevice?: Device;
  initialCommand?: string;
  notify: (type: "success" | "error" | "info" | "warning", title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: "success" | "warning" | "error" | "running" | "info") => void;
}

interface ConsoleSessionCache {
  command: string;
  entries: OutputEntry[];
  history: string[];
  filter: string;
}

type CommandCategory = "common" | "apps" | "network" | "security";

interface QuickCommandItem {
  label: string;
  command: string;
  mode?: "run" | "fill";
}

const consoleSessions = new Map<string, ConsoleSessionCache>();
const runningDeviceCommands = new Set<string>();

const COMMAND_CATEGORIES: Array<{ id: CommandCategory; label: string; items: QuickCommandItem[] }> = [
  {
    id: "common",
    label: "常用",
    items: [
      { label: "前台 Activity", command: "dumpsys activity top" },
      { label: "设备型号", command: "getprop ro.product.model" },
      { label: "系统版本", command: "getprop ro.build.version.release" },
      { label: "CPU 架构", command: "getprop ro.product.cpu.abi" },
      { label: "磁盘空间", command: "df -h" },
    ],
  },
  {
    id: "apps",
    label: "应用与进程",
    items: [
      { label: "第三方包名", command: "pm list packages -3" },
      { label: "APK 路径", command: "pm list packages -f -3" },
      { label: "进程快照", command: "ps -A" },
      { label: "前台窗口", command: "dumpsys window windows" },
      { label: "查包详情…", command: "dumpsys package ", mode: "fill" },
    ],
  },
  {
    id: "network",
    label: "网络与代理",
    items: [
      { label: "系统代理", command: "settings get global http_proxy" },
      { label: "IPv4 地址", command: "ip -o -4 addr show" },
      { label: "网络路由", command: "ip route" },
      { label: "监听端口", command: "netstat -tulnp" },
    ],
  },
  {
    id: "security",
    label: "安全与证书",
    items: [
      { label: "当前 UID", command: "id" },
      { label: "SELinux", command: "getenforce" },
      { label: "debuggable", command: "getprop ro.debuggable" },
      { label: "系统 CA", command: "ls /system/etc/security/cacerts" },
      { label: "用户 CA", command: "ls /data/misc/user/0/cacerts-added" },
    ],
  },
];

const readOnlyBaseCommand = /^(?:getprop(?:\s+[\w.\-]+)?|pm\s+list(?:\s+[^\s]+)*|ps(?:\s+[^\s]+)*|ip(?:\s+-[a-zA-Z0-9]+)*\s+(?:addr|route|link)(?:\s+[^\s]+)*|netstat(?:\s+-[a-zA-Z]+)*|ss(?:\s+-[a-zA-Z]+)*|df(?:\s+[^\s]+)*|ls(?:\s+[^\s]+)*|id|whoami|uname(?:\s+[^\s]+)*|getenforce|settings\s+get\s+(?:global|secure|system)\s+[\w.\-]+|dumpsys\s+(?:battery|window(?:\s+windows)?|activity\s+(?:activities|top)|meminfo(?:\s+[\w.]+)?|package(?:\s+[\w.]+)?))$/;
const safePipeStage = /^(?:grep|egrep|fgrep|head|tail|wc|sort|uniq|cut|tr)(?:\s+[^\s;|&><`$()]+)*$/;
const forbiddenControlSyntax = /[;&><`$()\n\r]/;

function isSafeReadOnlyCommand(raw: string) {
  const trimmed = raw.trim();
  if (!trimmed || forbiddenControlSyntax.test(trimmed)) return false;
  const stages = trimmed.split("|").map((part) => part.trim());
  if (stages.some((stage) => !stage)) return false;
  if (!readOnlyBaseCommand.test(stages[0])) return false;
  return stages.slice(1).every((stage) => safePipeStage.test(stage));
}

function outputText(entries: OutputEntry[], device: Device) {
  const header = `Mobius Device Console\nDevice: ${device.name} (${device.id})\nExported: ${new Date().toISOString()}\n`;
  return `${header}\n${entries.map((entry) => [
    `[${entry.startedAt}] $ ${entry.command}`,
    entry.output,
    entry.error ? `ERROR: ${entry.error}` : "",
    entry.duration === undefined ? "" : `[${entry.duration} ms]`,
  ].filter(Boolean).join("\n")).join("\n\n")}\n`;
}

export default function ConsolePage({ activeDevice, initialCommand = "", notify, record }: ConsoleProps) {
  const cachedSession = activeDevice ? consoleSessions.get(activeDevice.id) : undefined;
  const [command, setCommand] = useState(initialCommand || cachedSession?.command || "");
  const [entries, setEntries] = useState<OutputEntry[]>(cachedSession?.entries ?? []);
  const [history, setHistory] = useState<string[]>(cachedSession?.history ?? []);
  const [historyIndex, setHistoryIndex] = useState(-1);
  const [running, setRunning] = useState(() => !!activeDevice && runningDeviceCommands.has(activeDevice.id));
  const [filter, setFilter] = useState(cachedSession?.filter ?? "");
  const [category, setCategory] = useState<CommandCategory>("common");
  const [showHistory, setShowHistory] = useState(false);
  const [collapsedEntries, setCollapsedEntries] = useState<Record<string, boolean>>({});
  const [pendingCommand, setPendingCommand] = useState<string>();
  const endRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const latestSession = useRef<ConsoleSessionCache>({ command, entries, history, filter });
  const mountedRef = useRef(false);
  const deviceId = activeDevice?.id ?? "";
  const activeDeviceIdRef = useRef(deviceId);
  activeDeviceIdRef.current = deviceId;

  useEffect(() => { if (initialCommand.trim()) setCommand(initialCommand); }, [initialCommand]);
  useEffect(() => { latestSession.current = { command, entries, history, filter }; }, [command, entries, history, filter]);
  useLayoutEffect(() => {
    mountedRef.current = true;
    return () => { mountedRef.current = false; };
  }, []);
  useLayoutEffect(() => {
    if (!deviceId) {
      setCommand("");
      setEntries([]);
      setHistory([]);
      setFilter("");
      setRunning(false);
      setPendingCommand(undefined);
      setShowHistory(false);
      return;
    }
    const next = consoleSessions.get(deviceId) ?? { command: initialCommand, entries: [], history: [], filter: "" };
    setCommand(initialCommand || next.command);
    setEntries(next.entries);
    setHistory(next.history);
    setFilter(next.filter);
    setRunning(runningDeviceCommands.has(deviceId));
    setPendingCommand(undefined);
    setShowHistory(false);
    setHistoryIndex(-1);
    latestSession.current = next;
    return () => { consoleSessions.set(deviceId, latestSession.current); };
  }, [deviceId]);

  const updateTargetEntries = (targetDeviceId: string, update: (current: OutputEntry[]) => OutputEntry[]) => {
    const base = activeDeviceIdRef.current === targetDeviceId ? latestSession.current : consoleSessions.get(targetDeviceId);
    if (!base) return;
    const next = { ...base, entries: update(base.entries) };
    consoleSessions.set(targetDeviceId, next);
    if (mountedRef.current && activeDeviceIdRef.current === targetDeviceId) {
      latestSession.current = next;
      setEntries(next.entries);
    }
  };

  const copyText = async (label: string, text: string) => {
    try {
      await writeClipboardText(text);
      notify("success", `${label}已复制`);
    } catch (error) {
      notify("error", "复制失败", error instanceof Error ? error.message : String(error));
    }
  };

  const copyAll = async () => {
    if (!activeDevice || !entries.length) return;
    await copyText(`控制台全部输出（${entries.length} 条）`, outputText(entries, activeDevice));
  };

  const exportOutput = () => {
    if (!activeDevice || !entries.length) return;
    const blob = new Blob([outputText(entries, activeDevice)], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `mobius-shell-${new Date().toISOString().replace(/[:.]/g, "-")}.txt`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify("success", "控制台输出已导出", `${entries.length} 条命令记录`);
  };

  const runCommand = async (trimmed: string) => {
    if (!trimmed || !activeDevice || activeDevice.platform !== "android" || runningDeviceCommands.has(activeDevice.id)) return;
    const targetDevice = activeDevice;
    const targetDeviceId = targetDevice.id;
    const id = crypto.randomUUID();
    const started = performance.now();
    const nextEntries = [...entries, { id, command: trimmed, output: "", startedAt: new Date().toLocaleTimeString("zh-CN"), running: true }];
    const nextHistory = [trimmed, ...history.filter((item) => item !== trimmed)].slice(0, 100);
    const startedSession = { command: "", entries: nextEntries, history: nextHistory, filter };
    consoleSessions.set(targetDeviceId, startedSession);
    latestSession.current = startedSession;
    setEntries(nextEntries);
    setHistory(nextHistory);
    setHistoryIndex(-1);
    setCommand("");
    setShowHistory(false);
    runningDeviceCommands.add(targetDeviceId);
    setRunning(true);
    record("开始执行 ADB Shell", `${targetDevice.name} · ${trimmed}`, "info");
    try {
      const result = await api.shell(targetDeviceId, trimmed);
      updateTargetEntries(targetDeviceId, (current) => current.map((entry) => entry.id === id ? { ...entry, output: result.stdout ?? result.message, error: result.success ? result.stderr : result.message, running: false, duration: Math.round(performance.now() - started) } : entry));
      if (!result.success) { notify("error", `${targetDevice.name} 命令失败`, result.message); record("ADB Shell 执行失败", `${targetDevice.name} · ${trimmed}`, "error"); }
      else record("ADB Shell 执行完成", `${targetDevice.name} · ${trimmed}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      updateTargetEntries(targetDeviceId, (current) => current.map((entry) => entry.id === id ? { ...entry, error: message, running: false, duration: Math.round(performance.now() - started) } : entry));
      notify("error", `${targetDevice.name} 命令失败`, message);
      record("ADB Shell 执行失败", `${targetDevice.name} · ${trimmed}`, "error");
    } finally {
      runningDeviceCommands.delete(targetDeviceId);
      if (mountedRef.current && activeDeviceIdRef.current === targetDeviceId) {
        setRunning(false);
        requestAnimationFrame(() => endRef.current?.scrollIntoView({ behavior: "smooth" }));
      }
    }
  };

  const submitCommand = (rawCommand: string) => {
    const trimmed = rawCommand.trim();
    if (!trimmed) return;
    if (!isSafeReadOnlyCommand(trimmed)) setPendingCommand(trimmed);
    else void runCommand(trimmed);
  };

  const execute = (event?: FormEvent) => {
    event?.preventDefault();
    submitCommand(command);
  };

  const handleInputKey = (event: KeyboardEvent<HTMLInputElement>) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "l") {
      event.preventDefault();
      setEntries([]);
      return;
    }
    if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
    event.preventDefault();
    const next = event.key === "ArrowUp" ? Math.min(historyIndex + 1, history.length - 1) : Math.max(historyIndex - 1, -1);
    setHistoryIndex(next);
    setCommand(next < 0 ? "" : history[next]);
  };

  const fillAndFocus = (value: string) => {
    setCommand(value);
    requestAnimationFrame(() => {
      inputRef.current?.focus();
      inputRef.current?.setSelectionRange(value.length, value.length);
    });
  };

  if (!activeDevice) return <div className="page console-page"><div className="page-heading"><div><span className="eyebrow">DEVICE-BOUND TERMINAL</span><h1>控制台</h1><p>高级设备命令与任务输出。</p></div></div><Panel><EmptyState icon={<TerminalSquare size={30} />} title="请先选择设备" detail="每个控制台会话只绑定一台明确的目标设备。" /></Panel></div>;

  if (activeDevice.state !== "online") return <div className="page console-page"><div className="page-heading"><div><span className="eyebrow">DEVICE-BOUND TERMINAL</span><h1>控制台</h1><p>{activeDevice.name}</p></div></div><Panel><EmptyState icon={<ShieldAlert size={30} />} title="设备当前不可操作" detail="请先连接设备并完成调试授权。" /></Panel></div>;

  if (activeDevice.platform !== "android") return <div className="page console-page"><div className="page-heading"><div><span className="eyebrow">DEVICE-BOUND TERMINAL</span><h1>控制台</h1><p>{activeDevice.name}</p></div></div><Panel><EmptyState icon={<Smartphone size={30} />} title="iOS 交互式控制台尚未开放" detail="请使用 iOS 工具页中的固定主机诊断与越狱 SSH 诊断。" /></Panel></div>;

  const trimmedFilter = filter.trim().toLowerCase();
  const visibleEntries = entries.filter((entry) => !trimmedFilter || `${entry.command} ${entry.output} ${entry.error ?? ""}`.toLowerCase().includes(trimmedFilter));
  const currentCategory = COMMAND_CATEGORIES.find((item) => item.id === category) ?? COMMAND_CATEGORIES[0];

  return (
    <div className="page console-page">
      <div className="page-heading">
        <div><span className="eyebrow">DEVICE-BOUND TERMINAL</span><h1>控制台</h1><p>仅在当前 Android 设备上执行 ADB Shell，支持只读管道过滤（如 `ps -A | grep ...`）免弹窗。</p></div>
        <div className="heading-actions"><Button icon={<Download size={15} />} disabled={!entries.length} onClick={exportOutput}>导出</Button><Button icon={<Eraser size={15} />} onClick={() => setEntries([])} disabled={!entries.length}>清屏 ({commandKey()}L)</Button></div>
      </div>

      <div className="terminal-window">
        <header className="terminal-tabs">
          <div className="terminal-tab active"><TerminalSquare size={14} /><span>ADB Shell · {activeDevice.name}</span><StatusDot status={activeDevice.state === "online" ? "success" : "muted"} /></div>
          <div className="terminal-tools">
            <div className="search-input small">
              <Search size={13} />
              <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="按行筛选输出" />
              {filter && <button type="button" className="icon-button" title="清除筛选" onClick={() => setFilter("")}><X size={11} /></button>}
            </div>
            <button type="button" className={`icon-button ${showHistory ? "active-icon" : ""}`} title="历史命令" disabled={!history.length} onClick={() => setShowHistory((v) => !v)}><History size={14} /></button>
            <button type="button" className="icon-button" title="复制全部输出" aria-label="复制全部控制台输出" disabled={!entries.length} onClick={() => void copyAll()}><Copy size={14} /></button>
            <button type="button" className="icon-button" title={`清屏 (${commandKey()}L)`} disabled={!entries.length} onClick={() => setEntries([])}><Eraser size={14} /></button>
          </div>
        </header>
        <div className="terminal-context">
          <div><Smartphone size={14} /><span>目标</span><strong>{activeDevice.name}</strong><code>{activeDevice.id}</code></div>
          <div><ShieldAlert size={14} /><span>权限</span><StatusBadge tone={activeDevice.rooted ? "purple" : "neutral"}>{activeDevice.rooted ? "Root 可用" : "Shell"}</StatusBadge></div>
        </div>

        {showHistory && history.length > 0 && <div className="terminal-history-drawer">
          <div><strong>最近命令（点击填充）</strong><button type="button" className="icon-button" onClick={() => setShowHistory(false)}><X size={12} /></button></div>
          <div>{history.slice(0, 12).map((item) => <button type="button" key={item} onClick={() => { fillAndFocus(item); setShowHistory(false); }}><code>{item}</code></button>)}</div>
        </div>}

        <main className="terminal-output">
          <div className="terminal-welcome"><span>Mobius Device Console</span><small>已锁定 {activeDevice.id} · 只读查询及安全 grep/head/tail/wc 管道直接执行，写入命令弹窗二次确认</small></div>
          {visibleEntries.map((entry) => {
            const lines = entry.output ? entry.output.split(/\r?\n/) : [];
            const filteredLines = trimmedFilter ? lines.filter((line) => line.toLowerCase().includes(trimmedFilter)) : lines;
            const renderedOutput = trimmedFilter ? filteredLines.join("\n") : entry.output;
            const isLong = !trimmedFilter && lines.length > 22;
            const isCollapsed = !!collapsedEntries[entry.id];
            return <div className="terminal-entry" key={entry.id}>
              <div className="terminal-command">
                <span>{activeDevice.rooted ? "#" : "$"}</span>
                <code>{entry.command}</code>
                <div className="terminal-entry-actions">
                  {isLong && <button type="button" onClick={() => setCollapsedEntries((prev) => ({ ...prev, [entry.id]: !prev[entry.id] }))} title={isCollapsed ? "展开输出" : "折叠输出"}>{isCollapsed ? <ChevronRight size={12} /> : <ChevronDown size={12} />}<span>{lines.length} 行</span></button>}
                  <button type="button" onClick={() => void copyText("命令", entry.command)} title="复制命令"><Code2 size={12} /></button>
                  {entry.output && <button type="button" onClick={() => void copyText("命令输出", renderedOutput)} title="复制输出"><Copy size={12} /></button>}
                  <button type="button" disabled={running} onClick={() => submitCommand(entry.command)} title="重新执行"><RotateCcw size={12} /></button>
                </div>
                <time>{entry.startedAt}</time>
              </div>
              {entry.running ? <div className="terminal-running"><Circle className="pulse" size={8} fill="currentColor" />等待设备响应…</div> : <>
                {!isCollapsed && (renderedOutput ? <pre>{renderedOutput}</pre> : trimmedFilter && !entry.error ? <span className="terminal-duration">（命令本身命中筛选词，输出行无直接匹配）</span> : null)}
                {entry.error && <pre className="terminal-error">{entry.error}</pre>}
                <span className="terminal-duration">完成 · {entry.duration} ms{trimmedFilter && lines.length ? ` · 命中 ${filteredLines.length}/${lines.length} 行` : isCollapsed ? ` · 已折叠 ${lines.length} 行` : ""}</span>
              </>}
            </div>;
          })}
          {!visibleEntries.length && filter && <div className="terminal-empty">没有匹配 “{filter}” 的命令或输出</div>}
          <div ref={endRef} />
        </main>

        <div className="terminal-preset-bar">
          <div className="terminal-cat-tabs">
            {COMMAND_CATEGORIES.map((cat) => (
              <button type="button" key={cat.id} className={category === cat.id ? "active" : ""} onClick={() => setCategory(cat.id)}>{cat.label}</button>
            ))}
          </div>
          <div className="terminal-suggestions">
            {currentCategory.items.map((item) => (
              <button type="button" key={item.command} disabled={running} title={item.mode === "fill" ? `填充模板：${item.command}` : `立即执行：${item.command}`} onClick={() => item.mode === "fill" ? fillAndFocus(item.command) : void runCommand(item.command)}>
                {item.label}
              </button>
            ))}
            <button type="button" className="pipe-helper" title="在当前输入后追加 grep 管道" onClick={() => fillAndFocus(command.trim() ? `${command.trim()} | grep -i ` : "ps -A | grep -i ")}><Filter size={10} /> | grep -i</button>
          </div>
        </div>

        <form className="terminal-input" onSubmit={execute}>
          <span className="terminal-prompt">{activeDevice.rooted ? "#" : "$"}</span>
          <input ref={inputRef} value={command} onChange={(e) => setCommand(e.target.value)} onKeyDown={handleInputKey} placeholder={`输入设备 Shell 命令，如 ps -A | grep target（↑↓ 翻历史，${commandKey()}L 清屏）`} autoCapitalize="off" autoCorrect="off" spellCheck={false} disabled={running} />
          <Button type="submit" variant="primary" icon={<Play size={14} fill="currentColor" />} disabled={!command.trim() || running}>{running ? "运行中" : "执行"}</Button>
        </form>
      </div>
      <div className="console-footnote"><Code2 size={14} /><span>只读查询与安全 `| grep / head / tail / wc` 管道免确认直接执行；涉及修改设备的命令仍会弹窗确认。输入不会拼接到本机 Shell。</span></div>
      {pendingCommand && <Modal title="确认执行设备写入命令" subtitle={`目标：${activeDevice.name} · ${activeDevice.id}`} onClose={() => setPendingCommand(undefined)} footer={<><Button onClick={() => setPendingCommand(undefined)}>取消</Button><Button variant="danger" onClick={() => { const next = pendingCommand; setPendingCommand(undefined); void runCommand(next); }}>确认并执行</Button></>}><div className="form-stack"><InlineNotice tone="danger" title="该命令不在只读白名单">它可能修改设备状态、写入文件、停止进程或重启设备。请核对目标与完整命令。</InlineNotice><div className="command-preview"><span>将在设备 Shell 中执行</span><code>{pendingCommand}</code></div></div></Modal>}
    </div>
  );
}
