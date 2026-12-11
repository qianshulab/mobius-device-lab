import { Box, Copy, Cpu, LoaderCircle, Play, ScrollText, Search, TerminalSquare, X } from "lucide-react";
import { FormEvent, useState } from "react";
import { Button, EmptyState, Panel, StatusBadge, StatusDot } from "./Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import type { ActivityItem, Device, ToastMessage } from "../types";

interface HarmonyDebugPanelProps {
  device: Device;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

export default function HarmonyDebugPanel({ device, notify, record }: HarmonyDebugPanelProps) {
  const [busy, setBusy] = useState<string>();
  const [shellInput, setShellInput] = useState("");
  const [filter, setFilter] = useState("");
  const [result, setResult] = useState<{ label: string; command: string; output: string; at: string }>();

  const runAction = async (id: string, label: string, task: () => Promise<{ stdout?: string; stderr?: string; message: string }>, commandLabel: string) => {
    if (busy) return;
    setBusy(id);
    setFilter("");
    record(`HarmonyOS ${label}`, `${device.name} · ${commandLabel}`, "info");
    try {
      const res = await task();
      const text = [res.stdout?.trim(), res.stderr?.trim()].filter(Boolean).join("\n") || res.message;
      setResult({ label, command: commandLabel, output: text, at: new Date().toLocaleTimeString("zh-CN") });
      notify("success", `${label}完成`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setResult({ label, command: commandLabel, output: `ERROR: ${message}`, at: new Date().toLocaleTimeString("zh-CN") });
      notify("error", `${label}失败`, message);
    } finally {
      setBusy(undefined);
    }
  };

  const submitShell = (event: FormEvent) => {
    event.preventDefault();
    const cmd = shellInput.trim();
    if (!cmd) return;
    void runAction("shell", "hdc shell", () => api.runHarmonyShell(device.id, cmd), `hdc -t ${device.id} shell ${cmd}`);
  };

  const lines = result?.output ? result.output.split(/\r?\n/) : [];
  const q = filter.trim().toLowerCase();
  const filteredLines = q ? lines.filter((line) => line.toLowerCase().includes(q)) : lines;

  return <div className="debug-grid">
    <Panel className="span-4" title={<><Cpu size={16} /> 鸿蒙真机 hdc 调试</>}>
      <div className="debug-action-list compact-actions">
        <button disabled={!!busy} onClick={() => void runAction("hilog", "hilog 日志快照", () => api.captureHarmonyHilog(device.id, 300), "hilog -x | tail -n 300")}>
          <span className="quick-icon quick-orange">{busy === "hilog" ? <LoaderCircle className="spin" size={18} /> : <ScrollText size={18} />}</span>
          <span><strong>hilog 日志快照</strong><small>抓取最近 300 行鸿蒙系统日志</small></span>
          <StatusBadge tone="purple">HDC</StatusBadge>
        </button>
        <button disabled={!!busy} onClick={() => void runAction("bm", "已安装 Bundle 列表", async () => { const list = await api.listHarmonyInstalledApps(device.id); return { stdout: list.map((i) => i.bundleName).join("\n"), message: `共 ${list.length} 个应用` }; }, "bm dump -a")}>
          <span className="quick-icon quick-purple">{busy === "bm" ? <LoaderCircle className="spin" size={18} /> : <Box size={18} />}</span>
          <span><strong>已安装 Bundle 列表</strong><small>执行 bm dump -a 列出全部包名</small></span>
          <StatusBadge tone="neutral">BM</StatusBadge>
        </button>
        <button disabled={!!busy} onClick={() => void runAction("param", "系统参数 (param)", () => api.runHarmonyShell(device.id, "param dump"), "param dump")}>
          <span className="quick-icon quick-green">{busy === "param" ? <LoaderCircle className="spin" size={18} /> : <Cpu size={18} />}</span>
          <span><strong>系统参数快照</strong><small>读取设备型号、API 版本与 ABI 属性</small></span>
          <StatusBadge tone="neutral">PARAM</StatusBadge>
        </button>
        <button disabled={!!busy} onClick={() => void runAction("ps", "鸿蒙进程列表", () => api.runHarmonyShell(device.id, "ps -ef"), "ps -ef")}>
          <span className="quick-icon quick-blue">{busy === "ps" ? <LoaderCircle className="spin" size={18} /> : <TerminalSquare size={18} />}</span>
          <span><strong>进程快照</strong><small>查看当前活跃 ArkTS / Native 进程</small></span>
          <StatusBadge tone="neutral">PS</StatusBadge>
        </button>
      </div>
      <form className="harmony-shell-form" onSubmit={submitShell}>
        <input value={shellInput} onChange={(e) => setShellInput(e.target.value)} placeholder="输入 hdc shell 命令，如 aa dump -a" spellCheck={false} />
        <Button type="submit" variant="primary" icon={<Play size={13} />} disabled={!!busy || !shellInput.trim()}>执行</Button>
      </form>
    </Panel>

    <Panel className="span-8 system-result-panel" title={<><TerminalSquare size={16} /> 鸿蒙执行结果</>} action={result && <Button variant="ghost" icon={<Copy size={13} />} onClick={() => void writeClipboardText(filteredLines.join("\n")).then(() => notify("success", "输出已复制")).catch(() => undefined)}>复制</Button>}>
      {!result ? <EmptyState icon={<TerminalSquare size={26} />} title="选择左侧鸿蒙调试动作" detail="通过本机 hdc 与当前 HarmonyOS 设备通信；结果支持按关键字实时过滤。" /> : <div className="system-result">
        <header><div><StatusDot status="success" /><strong>{result.label}</strong><code>{result.command}</code></div><span>{result.at}</span></header>
        <div className="system-result-body">
          <div className="result-filter-bar">
            <Search size={13} />
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="按关键字过滤输出（Bundle 名、PID、标签）" spellCheck={false} />
            {q && <><span>命中 {filteredLines.length} / {lines.length} 行</span><button type="button" className="icon-button" onClick={() => setFilter("")}><X size={12} /></button></>}
          </div>
          <pre>{filteredLines.join("\n") || "没有匹配行。"}</pre>
        </div>
      </div>}
    </Panel>
  </div>;
}
