import { Activity, CircleStop, Code2, Copy, Crosshair, KeyRound, Link2, LoaderCircle, Play, RefreshCw, ShieldAlert, TerminalSquare } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, InlineNotice, Panel, StatusBadge, StatusDot } from "./Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import type { ActivityItem, AndroidFridaEnvironment, Device, FridaServerResult, ToastMessage } from "../types";

interface AndroidFridaPanelProps {
  device: Device;
  rootedAndroid: boolean;
  result?: FridaServerResult;
  busy: boolean;
  onOpenStartDialog: () => void;
  onStop: () => void;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

export default function AndroidFridaPanel({
  device,
  rootedAndroid,
  result,
  busy,
  onOpenStartDialog,
  onStop,
  notify,
  record,
}: AndroidFridaPanelProps) {
  const [env, setEnv] = useState<AndroidFridaEnvironment>();
  const [probing, setProbing] = useState(false);
  const [forwarding, setForwarding] = useState(false);
  const [targetPkg, setTargetPkg] = useState("");
  const [detectingFg, setDetectingFg] = useState(false);
  const androidReady = device.platform === "android" && device.state === "online";

  const refreshEnv = async () => {
    if (!androidReady) {
      setEnv(undefined);
      return;
    }
    setProbing(true);
    try {
      const probed = await api.probeAndroidFridaEnv(device.id);
      setEnv(probed);
    } catch {
      setEnv(undefined);
    } finally {
      setProbing(false);
    }
  };

  useEffect(() => {
    void refreshEnv();
  }, [device.id, device.state, result?.active]);

  const copyCommand = async (label: string, value: string) => {
    try {
      await writeClipboardText(value);
      notify("success", `${label}已复制`, value);
    } catch {
      notify("warning", `无法复制${label}`, value);
    }
  };

  const pickForegroundPkg = async () => {
    if (!androidReady || detectingFg) return;
    setDetectingFg(true);
    try {
      const info = await api.androidForegroundPackage(device.id);
      setTargetPkg(info.packageName);
      notify("success", "已填充前台应用", info.packageName);
    } catch (error) {
      notify("warning", "读取前台应用失败", error instanceof Error ? error.message : String(error));
    } finally {
      setDetectingFg(false);
    }
  };

  const quickForward27042 = async () => {
    if (!androidReady || forwarding) return;
    setForwarding(true);
    try {
      const mapped = await api.createMapping({
        serial: device.id,
        direction: "forward",
        local: "tcp:27042",
        remote: "tcp:27042",
      });
      if (!mapped.success) throw new Error(mapped.message);
      notify("success", "已建立 27042 转发", "本机 127.0.0.1:27042 → 设备 tcp:27042");
      record("建立 Frida 27042 转发", device.name);
      await refreshEnv();
    } catch (error) {
      notify("error", "建立转发失败", error instanceof Error ? error.message : String(error));
    } finally {
      setForwarding(false);
    }
  };

  const activeHost = result?.active ? (result.listenAddress ?? "127.0.0.1") : "127.0.0.1";
  const activePort = result?.active ? (result.hostPort ?? 27042) : (env?.forwardedHostPort ?? 27042);
  const endpoint = `${activeHost}:${activePort}`;
  const pkgPlaceholder = targetPkg.trim() || "<package>";
  const serverRunningAnywhere = !!result?.active || (env?.runningServers.length ?? 0) > 0 || !!env?.port27042Listening;

  const commandTemplates = [
    { label: "列出进程与应用", cmd: `frida-ps -H ${endpoint} -ai` },
    { label: "Spawn 启动注入", cmd: `frida -H ${endpoint} -f ${pkgPlaceholder}` },
    { label: "附加前台应用", cmd: `frida -H ${endpoint} -F` },
    { label: "函数追踪模板", cmd: `frida-trace -H ${endpoint} -i "open*" -f ${pkgPlaceholder}` },
    { label: "Objection 探索", cmd: `objection -N -h ${activeHost} -p ${activePort} -g ${pkgPlaceholder} explore` },
  ];

  return <div className="frida-workspace">
    <div className="frida-env-strip">
      <div className="frida-env-cell">
        <StatusDot status={env?.recommendedFridaArch ? "success" : "muted"} />
        <span>目标架构</span>
        <strong>{env?.deviceAbi ?? device.architecture ?? "—"}</strong>
        {env?.recommendedFridaArch && <StatusBadge tone="purple">{env.recommendedFridaArch}</StatusBadge>}
      </div>
      <div className="frida-env-cell">
        <StatusDot status={env?.hostFridaVersion ? "success" : "warning"} />
        <span>本机 frida CLI</span>
        <strong>{env?.hostFridaVersion ? `v${env.hostFridaVersion}` : "未检测到"}</strong>
        {env?.hostObjectionVersion && <StatusBadge tone="info">objection {env.hostObjectionVersion}</StatusBadge>}
      </div>
      <div className="frida-env-cell">
        <StatusDot status={serverRunningAnywhere ? "running" : "muted"} />
        <span>设备端 Server</span>
        <strong>{result?.active ? `Mobius 托管 · PID ${result.pid ?? "—"}` : env?.runningServers.length ? env.runningServers[0] : env?.port27042Listening ? "27042 监听中" : "未运行"}</strong>
      </div>
      <div className="frida-env-cell">
        <StatusDot status={result?.active || env?.forwardedHostPort ? "success" : "muted"} />
        <span>主机转发</span>
        <strong>{result?.active || env?.forwardedHostPort ? endpoint : "未转发"}</strong>
        {!result?.active && (env?.port27042Listening || (env?.runningServers.length ?? 0) > 0) && !env?.forwardedHostPort && (
          <Button variant="ghost" icon={forwarding ? <LoaderCircle className="spin" size={12} /> : <Link2 size={12} />} onClick={() => void quickForward27042()}>一键转发</Button>
        )}
      </div>
      <Button variant="ghost" icon={<RefreshCw className={probing ? "spin" : ""} size={13} />} disabled={!androidReady || probing} onClick={() => void refreshEnv()}>重测环境</Button>
    </div>

    {!!env?.warnings.length && <InlineNotice tone="warning" title="Frida 环境提示">{env.warnings.join("；")}</InlineNotice>}

    <div className="debug-grid">
      <div className="span-7 network-left-stack">
        <Panel title={<><KeyRound size={16} /> Frida Server 管理</>} action={env?.selinux && <StatusBadge tone={env.selinux.toLowerCase() === "permissive" ? "success" : "neutral"}>SELinux: {env.selinux}</StatusBadge>}>
          <div className="frida-profile-hero">
            <span className="quick-icon quick-purple"><KeyRound size={22} /></span>
            <div>
              <h2>版本化托管启动（需匹配本机 frida 大版本）</h2>
              <p>
                当前设备建议选用 <code>frida-server-{env?.hostFridaVersion ?? "<version>"}-{env?.recommendedFridaArch ?? "android-arm64"}</code>；二进制由你从本机选择，以中性名上传并自动建立回环转发。
              </p>
            </div>
          </div>
          <div className="frida-profile-list">
            <div><StatusDot status={env?.hostFridaVersion?.startsWith("16.") ? "success" : "muted"} /><span><strong>Frida 16.x 兼容槽</strong><small>适配现有 16.x 脚本、objection 与旧客户端</small></span><StatusBadge>16.1.4 / 自定义</StatusBadge></div>
            <div><StatusDot status={env?.hostFridaVersion?.startsWith("17.") ? "success" : "muted"} /><span><strong>Frida 17.x 稳定槽</strong><small>适配新版 Android 15/16 与 17.x 客户端</small></span><StatusBadge tone="purple">17.17.0</StatusBadge></div>
          </div>
          <div className="frida-panel-footer">
            <Button variant="primary" icon={result?.active ? <KeyRound size={14} /> : <Play size={14} />} disabled={!rootedAndroid} onClick={onOpenStartDialog}>{result?.active ? "查看/管理当前会话" : "选择 Server 并启动"}</Button>
            {result?.active && <Button variant="danger" icon={busy ? <LoaderCircle className="spin" size={14} /> : <CircleStop size={14} />} disabled={busy} onClick={onStop}>停止并清理</Button>}
          </div>
        </Panel>

        <Panel title={<><TerminalSquare size={16} /> 动态注入快捷命令生成器</>} action={<Button className="panel-copy-button" variant="ghost" icon={detectingFg ? <LoaderCircle className="spin" size={12} /> : <Crosshair size={12} />} disabled={!androidReady || detectingFg} onClick={() => void pickForegroundPkg()}>读取前台包名</Button>}>
          <div className="frida-cmd-builder">
            <div className="frida-target-row">
              <input value={targetPkg} onChange={(e) => setTargetPkg(e.target.value)} placeholder="输入目标包名（或点右上角读取当前前台应用）" spellCheck={false} />
              <StatusBadge tone={serverRunningAnywhere ? "success" : "neutral"}>{endpoint}</StatusBadge>
            </div>
            <div className="frida-cmd-list">
              {commandTemplates.map((item) => (
                <div className="frida-cmd-row" key={item.label}>
                  <span>{item.label}</span>
                  <code title={item.cmd}>{item.cmd}</code>
                  <button type="button" className="icon-button" title={`复制 ${item.label}`} onClick={() => void copyCommand(item.label, item.cmd)}><Copy size={13} /></button>
                </div>
              ))}
            </div>
          </div>
        </Panel>
      </div>

      <Panel className="span-5" title="当前会话与远端状态">
        <div className="resource-row">
          <div>
            <StatusDot status={result?.active ? "running" : serverRunningAnywhere ? "warning" : "muted"} />
            <span>
              <strong>{result?.active ? `PID ${result.pid ?? "—"}` : env?.runningServers.length ? "检测到外部运行实例" : "未运行"}</strong>
              <small>{result?.active ? `${endpoint} → 设备 ${result.devicePort ?? "—"}` : env?.runningServers.length ? env.runningServers.join(" · ") : "尚未由 Mobius 启动"}</small>
            </span>
          </div>
          <Button variant="ghost" icon={busy ? <LoaderCircle className="spin" size={14} /> : <CircleStop size={14} />} disabled={!result?.active || busy} onClick={onStop}>停止</Button>
        </div>
        {result?.active && <div className="debug-facts">
          <div><Code2 size={14} /><span><strong>{result.remotePath}</strong><small>设备端中性路径</small></span></div>
          <div><Link2 size={14} /><span><strong>{result.mapping?.local ?? `tcp:${result.hostPort ?? "—"}`}</strong><small>ADB Forward → {result.mapping?.remote ?? `tcp:${result.devicePort ?? "—"}`}</small></span></div>
        </div>}
        <div className="debug-policy"><Code2 size={17} /><div><strong>远端中性别名，可完整审计</strong><p>上传名不含工具关键字；界面仍显示真实路径、版本、PID、设备监听端口和主机转发端口。</p></div></div>
        <div className="debug-policy"><Activity size={17} /><div><strong>版本匹配防踩坑</strong><p>本机 <code>frida-tools</code> 与设备端 <code>frida-server</code> 主版本号必须一致，否则附加进程会直接超时或协议报错。</p></div></div>
        <div className="debug-policy"><ShieldAlert size={17} /><div><strong>精确进程归属</strong><p>停止前核验 PID、可执行路径和启动时间，退出应用时只清理由本会话创建的资源。</p></div></div>
      </Panel>
    </div>
  </div>;
}
