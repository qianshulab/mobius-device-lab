import { AlertTriangle, ArrowDownToLine, ArrowRight, ArrowUpFromLine, Cable, Copy, FileKey2, Globe2, KeyRound, LoaderCircle, Network as NetworkIcon, Plus, RefreshCw, RotateCcw, ShieldCheck, Trash2, Unplug, Upload, Usb } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import { chooseCertificateFile } from "../lib/dialog";
import { Button, Field, InlineNotice, Panel, StatusBadge, StatusDot } from "../components/Ui";
import BuiltinProxyPanel from "../components/BuiltinProxyPanel";
import type { ActivityItem, AndroidCaptureHealth, CaCertInfo, CreateIosPortTunnelRequest, Device, HarmonyPortForward, IosPortTunnel, IosPortTunnelDirection, IosPortTunnelTransport, IosSshSession, LocalSubnetInfo, PortMapping, ToastMessage, ToolHealth } from "../types";

interface NetworkProps {
  activeDevice?: Device;
  initialTab?: "mapping" | "proxy";
  defaultProxyHost?: string;
  defaultProxyPort?: string;
  iosSession?: IosSshSession;
  tools?: ToolHealth[];
  onOpenIosFiles?: () => void;
  onOpenToolSettings?: () => void;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

const networkPageCache: {
  mappingDirection: "forward" | "reverse";
  localPort: string;
  remotePort: string;
  proxyHost?: string;
  proxyPort?: string;
  proxyMode?: "reverse" | "lan";
  writeSystemProxy: boolean;
  mappingsByDevice: Map<string, PortMapping[]>;
} = {
  mappingDirection: "forward",
  localPort: "27042",
  remotePort: "27042",
  writeSystemProxy: true,
  mappingsByDevice: new Map(),
};

const MAPPING_PRESETS: Array<{ label: string; direction: "forward" | "reverse"; local: string; remote: string }> = [
  { label: "Frida 27042", direction: "forward", local: "27042", remote: "27042" },
  { label: "Drozer 31415", direction: "forward", local: "31415", remote: "31415" },
  { label: "WebView 9222", direction: "forward", local: "9222", remote: "9222" },
  { label: "JDWP 8700", direction: "forward", local: "8700", remote: "8700" },
  { label: "Burp 8080", direction: "reverse", local: "8080", remote: "8080" },
];

export default function NetworkPage(props: NetworkProps) {
  if (props.activeDevice?.platform === "ios") return <IosNetworkWorkspace {...props} device={props.activeDevice} />;
  if (props.activeDevice?.platform === "harmony") return <HarmonyNetworkWorkspace {...props} device={props.activeDevice} />;
  return <AndroidNetworkWorkspace {...props} />;
}

function AndroidNetworkWorkspace({ activeDevice, defaultProxyHost = "127.0.0.1", defaultProxyPort = "8080", notify, record }: NetworkProps) {
  const [busyDeviceId, setBusyDeviceId] = useState<string>();
  const [mappings, setMappings] = useState<PortMapping[]>(() => activeDevice ? networkPageCache.mappingsByDevice.get(activeDevice.id) ?? [] : []);
  const [mappingsDeviceId, setMappingsDeviceId] = useState(activeDevice?.id ?? "");
  const [mappingDirection, setMappingDirectionState] = useState<"forward" | "reverse">(networkPageCache.mappingDirection);
  const [localPort, setLocalPortState] = useState(networkPageCache.localPort);
  const [remotePort, setRemotePortState] = useState(networkPageCache.remotePort);
  const [proxyHost, setProxyHostState] = useState(networkPageCache.proxyHost ?? (defaultProxyHost === "127.0.0.1" ? "" : defaultProxyHost));
  const [proxyPort, setProxyPortState] = useState(networkPageCache.proxyPort ?? defaultProxyPort);
  const [proxyMode, setProxyModeState] = useState<"reverse" | "lan">(networkPageCache.proxyMode ?? (defaultProxyHost === "127.0.0.1" ? "reverse" : "lan"));
  const [writeSystemProxy, setWriteSystemProxyState] = useState<boolean>(networkPageCache.writeSystemProxy);
  const [liveProxyValue, setLiveProxyValue] = useState<string>();
  const [liveProxyLoading, setLiveProxyLoading] = useState(false);
  const [localSubnets, setLocalSubnets] = useState<LocalSubnetInfo[]>([]);
  const [captureHealth, setCaptureHealth] = useState<AndroidCaptureHealth>();
  const [healthBusy, setHealthBusy] = useState(false);
  const [caCert, setCaCert] = useState<{ path: string; info: CaCertInfo }>();
  const [caBusy, setCaBusy] = useState(false);
  const androidReady = activeDevice?.platform === "android" && activeDevice.state === "online";
  const activeDeviceIdRef = useRef(activeDevice?.id);
  const mappingRequestNumbers = useRef(new Map<string, number>());
  activeDeviceIdRef.current = activeDevice?.id;
  const busy = busyDeviceId === activeDevice?.id;
  const visibleMappings = mappingsDeviceId === activeDevice?.id ? mappings : [];

  const setMappingDirection = (next: "forward" | "reverse") => { networkPageCache.mappingDirection = next; setMappingDirectionState(next); };
  const setLocalPort = (next: string) => { networkPageCache.localPort = next; setLocalPortState(next); };
  const setRemotePort = (next: string) => { networkPageCache.remotePort = next; setRemotePortState(next); };
  const setProxyHost = (next: string) => { networkPageCache.proxyHost = next; setProxyHostState(next); };
  const setProxyPort = (next: string) => { networkPageCache.proxyPort = next; setProxyPortState(next); };
  const setProxyMode = (next: "reverse" | "lan") => { networkPageCache.proxyMode = next; setProxyModeState(next); };
  const setWriteSystemProxy = (next: boolean) => { networkPageCache.writeSystemProxy = next; setWriteSystemProxyState(next); };

  useEffect(() => {
    let active = true;
    void api.localSubnets().then((list) => {
      if (!active) return;
      setLocalSubnets(list);
      if (!networkPageCache.proxyHost && list[0]?.localIp) {
        setProxyHostState((current) => current || list[0].localIp);
      }
    }).catch(() => undefined);
    return () => { active = false; };
  }, []);

  const refreshLiveProxy = async (targetDevice = activeDevice) => {
    if (!targetDevice || targetDevice.platform !== "android" || targetDevice.state !== "online") {
      setLiveProxyValue(undefined);
      return;
    }
    const targetId = targetDevice.id;
    setLiveProxyLoading(true);
    try {
      const result = await api.shell(targetId, "settings get global http_proxy");
      if (activeDeviceIdRef.current !== targetId) return;
      const raw = (result.stdout ?? "").trim();
      setLiveProxyValue(!raw || raw === "null" || raw === ":0" ? "" : raw);
    } catch {
      if (activeDeviceIdRef.current === targetId) setLiveProxyValue(undefined);
    } finally {
      if (activeDeviceIdRef.current === targetId) setLiveProxyLoading(false);
    }
  };

  const refreshMappings = async () => {
    const requestDevice = activeDevice;
    if (!androidReady || !requestDevice) {
      setMappingsDeviceId(requestDevice?.id ?? "");
      setMappings([]);
      return;
    }
    const requestDeviceId = requestDevice.id;
    const requestNumber = (mappingRequestNumbers.current.get(requestDeviceId) ?? 0) + 1;
    mappingRequestNumbers.current.set(requestDeviceId, requestNumber);
    const cached = networkPageCache.mappingsByDevice.get(requestDeviceId);
    if (activeDeviceIdRef.current === requestDeviceId) {
      setMappingsDeviceId(requestDeviceId);
      setMappings(cached ?? []);
    }
    try {
      const current = await api.mappings(requestDeviceId);
      networkPageCache.mappingsByDevice.set(requestDeviceId, current);
      if (activeDeviceIdRef.current !== requestDeviceId || mappingRequestNumbers.current.get(requestDeviceId) !== requestNumber) return;
      setMappingsDeviceId(requestDeviceId);
      setMappings(current);
    } catch {
      if (activeDeviceIdRef.current === requestDeviceId && mappingRequestNumbers.current.get(requestDeviceId) === requestNumber && !cached) {
        setMappingsDeviceId(requestDeviceId);
        setMappings([]);
      }
    }
  };

  useEffect(() => {
    setLiveProxyValue(undefined);
    setCaptureHealth(undefined);
    void refreshMappings();
    void refreshLiveProxy(activeDevice);
  }, [activeDevice?.id, activeDevice?.platform, activeDevice?.state]);

  const runCaptureHealthCheck = async () => {
    if (!activeDevice || !androidReady || healthBusy) return;
    setHealthBusy(true);
    try {
      const port = Number(proxyPort) || 8080;
      const health = await api.inspectAndroidCaptureHealth(activeDevice.id, port);
      setCaptureHealth(health);
      notify(health.hostPortListening ? "success" : "warning", "抓包环境自检完成", `端口 ${port} · ${health.hostPortListening ? "本机监听正常" : "本机未监听"}`);
    } catch (error) {
      notify("error", "抓包自检失败", error instanceof Error ? error.message : String(error));
    } finally {
      setHealthBusy(false);
    }
  };

  const selectCaCert = async () => {
    const selected = await chooseCertificateFile();
    if (!selected) return;
    setCaBusy(true);
    try {
      const info = await api.inspectCaCertFile(selected);
      setCaCert({ path: selected, info });
      notify("success", "CA 证书哈希计算完成", `推荐文件名：${info.recommendedFilename}`);
    } catch (error) {
      notify("error", "无法解析 CA 证书", error instanceof Error ? error.message : String(error));
    } finally {
      setCaBusy(false);
    }
  };

  const pushCaCert = async () => {
    if (!activeDevice || !androidReady || !caCert || caBusy) return;
    setCaBusy(true);
    try {
      const res = await api.pushAndroidCaCert(activeDevice.id, caCert.path);
      if (!res.success) throw new Error(res.message);
      notify("success", "CA 证书已推送到手机", res.message);
      record("推送抓包 CA 证书", `${activeDevice.name} · ${caCert.info.recommendedFilename}`);
    } catch (error) {
      notify("error", "推送 CA 证书失败", error instanceof Error ? error.message : String(error));
    } finally {
      setCaBusy(false);
    }
  };

  const copyEndpoint = async (label: string, value: string) => {
    try {
      await writeClipboardText(value);
      notify("success", `${label}已复制`, value);
    } catch (error) {
      notify("error", "复制失败", error instanceof Error ? error.message : String(error));
    }
  };

  const run = async (task: () => Promise<void>) => {
    const operationDeviceId = activeDevice?.id ?? "";
    setBusyDeviceId(operationDeviceId);
    try { await task(); }
    catch (error) { notify("error", "网络操作失败", error instanceof Error ? error.message : String(error)); }
    finally { setBusyDeviceId((current) => current === operationDeviceId ? undefined : current); }
  };

  const createMapping = () => run(async () => {
    if (!activeDevice || !androidReady) throw new Error("请选择一台在线 Android 设备");
    const localNumber = Number(localPort);
    const remoteNumber = Number(remotePort);
    if (!localNumber || localNumber > 65535 || !remoteNumber || remoteNumber > 65535) throw new Error("请输入有效端口（1–65535）");
    const mapping: PortMapping = { serial: activeDevice.id, direction: mappingDirection, local: `tcp:${localNumber}`, remote: `tcp:${remoteNumber}` };
    const current = await api.mappings(activeDevice.id).catch(() => networkPageCache.mappingsByDevice.get(activeDevice.id) ?? []);
    const alreadyMapped = current.some((item) => item.direction === mapping.direction && item.local === mapping.local && item.remote === mapping.remote);
    if (alreadyMapped) {
      notify("info", "映射已活跃", `${mappingDirection.toUpperCase()} · ${mapping.local} → ${mapping.remote}`);
      networkPageCache.mappingsByDevice.set(activeDevice.id, current);
      if (activeDeviceIdRef.current === activeDevice.id) {
        setMappingsDeviceId(activeDevice.id);
        setMappings(current);
      }
      return;
    }
    const result = await api.createMapping(mapping);
    if (!result.success) throw new Error(result.message);
    notify("success", "端口映射已创建", `${mappingDirection.toUpperCase()} · ${mapping.local} → ${mapping.remote}`);
    record("创建端口映射", `${activeDevice.name} · ${mapping.local} → ${mapping.remote}`);
    await refreshMappings();
  });

  const removeMapping = (mapping: PortMapping) => run(async () => {
    const result = await api.removeMapping(mapping);
    if (!result.success) throw new Error(result.message);
    notify("success", "端口映射已移除", `${mapping.local} → ${mapping.remote}`);
    await refreshMappings();
  });

  const clearAllMappings = () => run(async () => {
    if (!activeDevice || !androidReady || !visibleMappings.length) return;
    let removed = 0;
    for (const mapping of visibleMappings) {
      const res = await api.removeMapping(mapping).catch(() => ({ success: false }));
      if (res.success) removed += 1;
    }
    notify("success", `已清理 ${removed} 条映射`);
    record("清空端口映射", `${activeDevice.name} · 共 ${removed} 条`);
    await refreshMappings();
  });

  const applyProxy = () => run(async () => {
    if (!activeDevice || !androidReady) throw new Error("请选择一台在线 Android 设备");
    const port = Number(proxyPort);
    if (!port || port > 65535) throw new Error("代理端口无效");
    if (proxyMode === "lan" && !proxyHost.trim()) throw new Error("请选择或输入可被设备访问的本机局域网 IP");
    let reverseCreated = false;
    try {
      if (proxyMode === "reverse") {
        const endpoint = `tcp:${port}`;
        const existing = await api.mappings(activeDevice.id).catch(() => []);
        const alreadyMapped = existing.some((mapping) => mapping.direction === "reverse" && mapping.local === endpoint && mapping.remote === endpoint);
        if (!alreadyMapped) {
          const mapped = await api.createMapping({ serial: activeDevice.id, direction: "reverse", local: endpoint, remote: endpoint });
          if (!mapped.success) throw new Error(mapped.message);
          reverseCreated = true;
        }
      }
      if (proxyMode === "reverse" && !writeSystemProxy) {
        notify("success", "USB Reverse 已就绪", `设备 127.0.0.1:${port} → 本机 ${port}（未修改系统 http_proxy）`);
        record("创建代理 Reverse", `${activeDevice.name} · tcp:${port}`);
        await refreshMappings();
        return;
      }
      const targetHost = proxyMode === "reverse" ? "127.0.0.1" : proxyHost.trim();
      const result = await api.setProxy(activeDevice.id, targetHost, port);
      if (!result.success) throw new Error(result.message);
      setLiveProxyValue(`${targetHost}:${port}`);
      notify("success", "抓包代理已启用", proxyMode === "reverse" ? `USB Reverse + 系统代理 127.0.0.1:${port}` : `局域网代理 ${targetHost}:${port}`);
      record("启用 Android 抓包代理", `${activeDevice.name} · ${targetHost}:${port}`);
      await refreshMappings();
    } catch (error) {
      if (reverseCreated) await api.removeMapping({ serial: activeDevice.id, direction: "reverse", local: `tcp:${port}`, remote: `tcp:${port}` }).catch(() => undefined);
      throw error;
    }
  });

  const clearProxy = () => run(async () => {
    if (!activeDevice || !androidReady) throw new Error("请选择一台在线 Android 设备");
    const result = await api.clearProxy(activeDevice.id);
    if (!result.success) throw new Error(result.message);
    setLiveProxyValue("");
    notify("success", "已恢复系统直连", "Android 全局 http_proxy 已清除。");
    record("恢复 Android 系统代理", activeDevice.name);
  });

  const proxyEndpoint = `tcp:${Number(proxyPort) || 0}`;
  const matchingReverse = visibleMappings.find((mapping) => mapping.direction === "reverse" && mapping.local === proxyEndpoint && mapping.remote === proxyEndpoint);
  const drozerMapping = visibleMappings.find((mapping) => mapping.direction === "forward" && mapping.remote === "tcp:31415");

  return <div className="page network-page">
    <div className="page-heading">
      <div><span className="eyebrow">TRAFFIC & PORT FORWARDING</span><h1>网络与抓包</h1><p>抓包代理与 ADB 端口映射同屏联动；右侧实时展示所有活跃映射。</p></div>
      <div className="heading-actions">
        <Button icon={<RefreshCw className={liveProxyLoading ? "spin" : ""} size={14} />} disabled={!androidReady || busy} onClick={() => { void refreshMappings(); void refreshLiveProxy(); }}>刷新状态</Button>
      </div>
    </div>

    <div className="network-live-strip">
      <div className="network-live-item">
        <StatusDot status={!androidReady ? "muted" : liveProxyValue ? "warning" : "success"} />
        <span>系统 http_proxy</span>
        <strong>{!androidReady ? "未连接在线设备" : liveProxyLoading ? "读取中…" : liveProxyValue ? liveProxyValue : "直连（未代理）"}</strong>
        {liveProxyValue && <button type="button" className="icon-button" title="复制当前代理地址" onClick={() => void copyEndpoint("系统代理", liveProxyValue)}><Copy size={13} /></button>}
        {androidReady && <Button variant="ghost" icon={<RotateCcw size={13} />} disabled={busy || !liveProxyValue} onClick={clearProxy}>恢复直连</Button>}
      </div>
      <div className="network-live-item">
        <StatusDot status={visibleMappings.length ? "success" : "muted"} />
        <span>活跃 ADB 映射</span>
        <strong>{visibleMappings.length} 条</strong>
        {drozerMapping && <StatusBadge tone="purple">DROZER {drozerMapping.local}</StatusBadge>}
      </div>
    </div>

    <div className="network-grid">
      <div className="span-5 network-left-stack">
        <Panel title={<><Globe2 size={16} /> 抓包代理</>} action={matchingReverse && proxyMode === "reverse" ? <StatusBadge tone="success">REVERSE 活跃</StatusBadge> : undefined}>
          <div className="form-stack compact-form">
            <div className="proxy-mode-picker">
              <button type="button" className={proxyMode === "reverse" ? "active" : ""} onClick={() => setProxyMode("reverse")}><Cable size={17} /><span><strong>USB 反向隧道</strong><small>推荐 · 无需同局域网</small></span></button>
              <button type="button" className={proxyMode === "lan" ? "active" : ""} onClick={() => setProxyMode("lan")}><NetworkIcon size={17} /><span><strong>局域网直连</strong><small>设备直连本机 IP</small></span></button>
            </div>

            {proxyMode === "lan" && <div className="form-stack compact-form">
              <Field label="本机监听 IP"><input value={proxyHost} onChange={(event) => setProxyHost(event.target.value)} placeholder="192.168.1.10" /></Field>
              {!!localSubnets.length && <div className="preset-row">
                <span>本机 IP</span>
                {localSubnets.map((sub) => (
                  <button type="button" key={sub.localIp} onClick={() => setProxyHost(sub.localIp)} title={sub.interfaceName}>{sub.localIp} ({sub.interfaceName})</button>
                ))}
              </div>}
            </div>}

            <Field label="抓包工具端口"><input value={proxyPort} onChange={(event) => setProxyPort(event.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" placeholder="8080" /></Field>
            <div className="preset-row">
              <span>常用工具</span>
              <button type="button" onClick={() => { setProxyPort("8080"); setWriteSystemProxy(true); }}>Burp 8080</button>
              <button type="button" onClick={() => { setProxyPort("9000"); setWriteSystemProxy(false); }}>Reqable 9000</button>
              <button type="button" onClick={() => { setProxyPort("8888"); setWriteSystemProxy(true); }}>Charles 8888</button>
              <button type="button" onClick={() => { setProxyPort("8081"); setWriteSystemProxy(true); }}>mitm 8081</button>
            </div>

            {proxyMode === "reverse" && <label className="check-row">
              <input type="checkbox" checked={writeSystemProxy} onChange={(event) => setWriteSystemProxy(event.target.checked)} />
              <span>同时写入 Android 全局 `http_proxy`（Burp/Charles 勾选；Reqable 自管 VPN 可取消）</span>
            </label>}

            <div className="button-row proxy-actions">
              <Button variant="primary" icon={busy ? <LoaderCircle className="spin" size={14} /> : proxyMode === "reverse" ? <Cable size={14} /> : <Globe2 size={14} />} disabled={!androidReady || busy} onClick={applyProxy}>
                {proxyMode === "reverse" ? (writeSystemProxy ? "启用 Reverse + 系统代理" : "仅建 Reverse 隧道") : "写入局域网代理"}
              </Button>
              {matchingReverse && proxyMode === "reverse" && <Button variant="ghost" disabled={!androidReady || busy} onClick={() => removeMapping(matchingReverse)}>拆 Reverse</Button>}
            </div>
          </div>
        </Panel>

        <Panel title={<><Plus size={16} /> 新建端口映射</>}>
          <div className="form-stack compact-form">
            <div className="direction-picker">
              <button type="button" className={mappingDirection === "forward" ? "active" : ""} onClick={() => setMappingDirection("forward")}><ArrowDownToLine /><strong>Forward</strong><small>本机 → 设备服务</small></button>
              <button type="button" className={mappingDirection === "reverse" ? "active" : ""} onClick={() => setMappingDirection("reverse")}><ArrowUpFromLine /><strong>Reverse</strong><small>设备 → 本机服务</small></button>
            </div>
            <div className="mapping-fields">
              <Field label={mappingDirection === "forward" ? "本机端口" : "设备端口"}><div className="prefix-input"><span>tcp:</span><input value={localPort} onChange={(event) => setLocalPort(event.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" /></div></Field>
              <ArrowRight size={15} />
              <Field label={mappingDirection === "forward" ? "设备端口" : "本机端口"}><div className="prefix-input"><span>tcp:</span><input value={remotePort} onChange={(event) => setRemotePort(event.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" /></div></Field>
            </div>
            <div className="preset-row">
              <span>逆向预设</span>
              {MAPPING_PRESETS.map((preset) => (
                <button type="button" key={preset.label} onClick={() => { setMappingDirection(preset.direction); setLocalPort(preset.local); setRemotePort(preset.remote); }}>{preset.label}</button>
              ))}
            </div>
            <Button variant="primary" icon={<Plus size={14} />} disabled={!androidReady || busy} onClick={createMapping}>创建映射</Button>
          </div>
        </Panel>
      </div>

      <div className="span-7 network-left-stack">
        <Panel title="活跃 ADB 端口映射" action={<div className="panel-action-cluster">
          {visibleMappings.length > 0 && <Button className="panel-copy-button" variant="ghost" icon={<Trash2 size={12} />} disabled={busy} onClick={clearAllMappings}>清空全部</Button>}
          <button type="button" className="icon-button" aria-label="刷新映射" onClick={() => void refreshMappings()}><RefreshCw size={14} /></button>
        </div>}>
          {visibleMappings.length ? <div className="mapping-list">
            <div className="mapping-head"><span>方向</span><span>监听端</span><span>目标端</span><span>状态</span><span /></div>
            {visibleMappings.map((mapping, index) => {
              const hostAddr = mapping.local.startsWith("tcp:") ? `127.0.0.1:${mapping.local.slice(4)}` : mapping.local;
              return <div className="mapping-row" key={mapping.id ?? `${mapping.direction}-${index}`}>
                <span><StatusBadge tone={mapping.direction === "forward" ? "info" : "purple"}>{mapping.direction.toUpperCase()}</StatusBadge></span>
                <code>{mapping.local}</code>
                <code>{mapping.remote}</code>
                <span className="inline-icon"><StatusDot status="success" /> 活跃</span>
                <span className="row-actions">
                  <button type="button" className="icon-button" onClick={() => void copyEndpoint("监听地址", hostAddr)} title={`复制 ${hostAddr}`} aria-label={`复制 ${hostAddr}`}><Copy size={14} /></button>
                  <button type="button" className="icon-button danger-icon" disabled={busy} onClick={() => removeMapping(mapping)} title="移除"><Trash2 size={14} /></button>
                </span>
              </div>;
            })}
          </div> : <div className="quiet-state">
            <Unplug size={24} />
            <strong>暂无活跃端口映射</strong>
            <span>启用 USB Reverse 抓包或新建映射后，这里会实时同步显示。</span>
          </div>}

          <div className="network-quick-snippets">
            <div className="snippet-row">
              <span>当前等效命令</span>
              <code>{proxyMode === "reverse" ? `adb reverse tcp:${proxyPort || "8080"} tcp:${proxyPort || "8080"}` : `adb shell settings put global http_proxy ${proxyHost || "<本机IP>"}:${proxyPort || "8080"}`}</code>
              <button type="button" className="icon-button" title="复制命令" onClick={() => void copyEndpoint("命令", proxyMode === "reverse" ? `adb reverse tcp:${proxyPort || "8080"} tcp:${proxyPort || "8080"}` : `adb shell settings put global http_proxy ${proxyHost || "127.0.0.1"}:${proxyPort || "8080"}`)}><Copy size={13} /></button>
            </div>
            {drozerMapping && <div className="snippet-row">
              <span>Drozer 连接</span>
              <code>drozer console connect --server 127.0.0.1:{drozerMapping.local.replace(/^tcp:/, "")}</code>
              <button type="button" className="icon-button" title="复制 Drozer 命令" onClick={() => void copyEndpoint("Drozer 命令", `drozer console connect --server 127.0.0.1:${drozerMapping.local.replace(/^tcp:/, "")}`)}><Copy size={13} /></button>
            </div>}
          </div>
        </Panel>

        <Panel title={<><ShieldCheck size={16} /> 抓包排障自检与 CA 证书 (.0) 助手</>} action={<div className="panel-action-cluster">
          <Button className="panel-copy-button" variant="ghost" icon={caBusy ? <LoaderCircle className="spin" size={12} /> : <FileKey2 size={12} />} disabled={caBusy} onClick={() => void selectCaCert()}>计算 CA 哈希 (.0)</Button>
          <Button className="panel-copy-button" variant="primary" icon={healthBusy ? <LoaderCircle className="spin" size={12} /> : <ShieldCheck size={12} />} disabled={!androidReady || healthBusy} onClick={() => void runCaptureHealthCheck()}>一键抓包自检</Button>
        </div>}>
          <div className="ca-health-body">
            {captureHealth ? <>
              <div className="capture-health-grid">
                <div><StatusDot status={captureHealth.hostPortListening ? "success" : "error"} /><span>本机 :{captureHealth.proxyPort}</span><strong>{captureHealth.hostPortListening ? "监听中" : "未监听"}</strong></div>
                <div><StatusDot status={captureHealth.reverseActive ? "success" : "muted"} /><span>ADB Reverse</span><strong>{captureHealth.reverseActive ? "已打通" : "未建"}</strong></div>
                <div><StatusDot status={captureHealth.userCaFiles.length ? "success" : "warning"} /><span>用户 CA</span><strong>{captureHealth.userCaFiles.length} 个</strong></div>
                <div><StatusDot status={captureHealth.apexConscryptPresent ? "warning" : "info"} /><span>系统 CA</span><strong>{captureHealth.systemCaCount} 个{captureHealth.apexConscryptPresent ? " · APEX" : ""}</strong></div>
              </div>
              <ul className="capture-diag-list">
                {captureHealth.diagnosis.map((line) => <li key={line}>{line}</li>)}
              </ul>
            </> : <div className="ca-empty-hint">点击“一键抓包自检”自动核查本机端口监听、ADB Reverse、全局代理、用户/系统 CA 与 Android 14+ APEX 证书状态；也可导入 Burp / Charles / Reqable 的 .der/.pem 证书免 OpenSSL 自动算 `.0` 哈希名并推送手机。</div>}

            {caCert && <div className="ca-cert-card">
              <div>
                <strong>{caCert.info.recommendedFilename}</strong>
                <small>{caCert.info.subject ?? caCert.info.fileName}{caCert.info.pemConverted ? " · DER→PEM 自动转换" : ""}</small>
                {caCert.info.sha256 && <code>SHA-256: {caCert.info.sha256}</code>}
              </div>
              <div className="row-actions">
                <button type="button" className="icon-button" title="复制哈希文件名" onClick={() => void copyEndpoint("证书哈希文件名", caCert.info.recommendedFilename)}><Copy size={13} /></button>
                <Button variant="primary" icon={caBusy ? <LoaderCircle className="spin" size={12} /> : <Upload size={12} />} disabled={!androidReady || caBusy} onClick={() => void pushCaCert()}>推送到手机</Button>
              </div>
            </div>}
          </div>
        </Panel>
      </div>
      <BuiltinProxyPanel activeDevice={activeDevice} notify={notify} record={record} />
    </div>
  </div>;
}

function IosNetworkWorkspace({ device, iosSession, tools = [], onOpenIosFiles, notify, record }: NetworkProps & { device: Device }) {
  const usbDevice = device.transport === "usb" || device.transport === "usbmux";
  const usbTunnelReady = tools.some((tool) => tool.id === "ios" && tool.state === "ready");
  const sshReady = !!iosSession?.connected && !!iosSession.jailbreakConfirmed;
  const [transport, setTransport] = useState<IosPortTunnelTransport>(usbDevice ? "iproxy" : "ssh");
  const [direction, setDirection] = useState<IosPortTunnelDirection>("hostToDevice");
  const [hostPort, setHostPort] = useState("8080");
  const [devicePort, setDevicePort] = useState("8080");
  const [tunnels, setTunnels] = useState<IosPortTunnel[]>([]);
  const [busy, setBusy] = useState<"refresh" | "create" | string>();
  const requestNumber = useRef(0);

  const refreshTunnels = async () => {
    const request = ++requestNumber.current;
    setBusy((current) => current ?? "refresh");
    try {
      const all = await api.listIosPortTunnels();
      if (request !== requestNumber.current) return;
      setTunnels(all.filter((tunnel) => tunnel.udid === device.id || (!!iosSession && tunnel.sessionId === iosSession.sessionId)));
    } catch (error) {
      if (request !== requestNumber.current) return;
      notify("error", "无法读取 iOS 隧道", error instanceof Error ? error.message : String(error));
    } finally {
      if (request === requestNumber.current) setBusy((current) => current === "refresh" ? undefined : current);
    }
  };

  useEffect(() => {
    setTransport(usbDevice ? "iproxy" : "ssh");
    setDirection("hostToDevice");
    setTunnels([]);
    void refreshTunnels();
  }, [device.id, usbDevice, iosSession?.sessionId]);

  const chooseTransport = (next: IosPortTunnelTransport) => {
    if (next === "iproxy") setDirection("hostToDevice");
    setTransport(next);
  };

  const chooseDirection = (next: IosPortTunnelDirection) => {
    if (next === "deviceToHost") setTransport("ssh");
    setDirection(next);
  };

  const applyPreset = (host: number, remote: number, nextTransport: IosPortTunnelTransport = transport) => {
    setHostPort(String(host));
    setDevicePort(String(remote));
    chooseTransport(nextTransport);
  };

  const createTunnel = async () => {
    if (busy) return;
    const parsedHostPort = Number(hostPort);
    const parsedDevicePort = Number(devicePort);
    if (!Number.isInteger(parsedHostPort) || parsedHostPort < 1 || parsedHostPort > 65535 || !Number.isInteger(parsedDevicePort) || parsedDevicePort < 1 || parsedDevicePort > 65535) {
      notify("warning", "端口无效", "本机端口和 iPhone 端口都需在 1–65535 之间。");
      return;
    }
    if (transport === "iproxy" && (!usbDevice || !usbTunnelReady)) {
      notify("warning", "USB 隧道不可用", !usbDevice ? "当前设备不是 USB/usbmux 连接。" : "随包 iOS USB 工具未就绪，请在设置中重新检测。");
      return;
    }
    if (transport === "ssh" && (!sshReady || !iosSession)) {
      notify("warning", "请先连接 iOS SSH", "SSH 隧道会复用当前设备的认证会话。");
      onOpenIosFiles?.();
      return;
    }
    const request: CreateIosPortTunnelRequest = {
      udid: device.id,
      sessionId: transport === "ssh" ? iosSession?.sessionId : undefined,
      transport,
      direction,
      hostPort: parsedHostPort,
      devicePort: parsedDevicePort,
    };
    setBusy("create");
    try {
      const created = await api.createIosPortTunnel(request);
      setTunnels((current) => [...current.filter((item) => item.tunnelId !== created.tunnelId), created]);
      const path = direction === "hostToDevice"
        ? `本机 127.0.0.1:${created.hostPort} → iPhone:${created.devicePort}`
        : `iPhone 127.0.0.1:${created.devicePort} → 本机:${created.hostPort}`;
      notify("success", "iOS 端口隧道已创建", path);
      record("创建 iOS 端口隧道", `${device.name} · ${created.transport.toUpperCase()} · ${path}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      notify("error", "iOS 隧道创建失败", message);
      record("iOS 隧道创建失败", `${device.name} · ${message}`, "error");
    } finally {
      setBusy(undefined);
    }
  };

  const removeTunnel = async (tunnel: IosPortTunnel) => {
    if (busy) return;
    setBusy(tunnel.tunnelId);
    try {
      const result = await api.removeIosPortTunnel(tunnel.tunnelId);
      if (!result.success) throw new Error(result.message);
      setTunnels((current) => current.filter((item) => item.tunnelId !== tunnel.tunnelId));
      notify("success", "iOS 端口隧道已停止", `${tunnel.bindAddress}:${tunnel.direction === "hostToDevice" ? tunnel.hostPort : tunnel.devicePort}`);
      record("停止 iOS 端口隧道", `${device.name} · PID ${tunnel.pid}`);
    } catch (error) {
      notify("error", "无法停止 iOS 隧道", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(undefined);
    }
  };

  const transportReady = transport === "iproxy" ? usbDevice && usbTunnelReady : sshReady;
  const preview = direction === "hostToDevice"
    ? `本机 127.0.0.1:${hostPort || "…"}  →  iPhone 127.0.0.1:${devicePort || "…"}`
    : `iPhone 127.0.0.1:${devicePort || "…"}  →  本机 127.0.0.1:${hostPort || "…"}`;

  return <div className="page network-page ios-network-page">
    <div className="page-heading"><div><span className="eyebrow">IOS PORT TUNNELS</span><h1>iOS 网络</h1><p>封装 USB 与 SSH 隧道；所有监听默认只绑定本机回环地址。</p></div><Button icon={<RefreshCw className={busy === "refresh" ? "spin" : ""} size={14} />} disabled={!!busy} onClick={() => void refreshTunnels()}>刷新隧道</Button></div>
    <div className="ios-network-session-strip">
      <span><StatusDot status={usbDevice && usbTunnelReady ? "success" : "muted"} /><strong>USB 隧道</strong><small>{usbDevice ? usbTunnelReady ? "随包工具可直接创建本机到 iPhone 的映射" : "工具未就绪" : "当前不是 USB 连接"}</small></span>
      <span><StatusDot status={sshReady ? "success" : "warning"} /><strong>SSH 隧道</strong><small>{sshReady && iosSession ? `${iosSession.mode === "usb" ? "USB SSH" : "局域网 SSH"} · ${iosSession.username}@${iosSession.sshHost}:${iosSession.sshPort}` : "连接后支持双向转发"}</small></span>
      {!sshReady && <Button variant="ghost" icon={<KeyRound size={14} />} onClick={onOpenIosFiles}>连接 SSH</Button>}
    </div>
    <div className="network-grid">
      <Panel className="span-4" title={<><Plus size={17} /> 新建 iOS 隧道</>}>
        <div className="form-stack ios-tunnel-form">
          <div className="ios-tunnel-transport">
            <button type="button" className={transport === "iproxy" ? "active" : ""} disabled={!usbDevice} onClick={() => chooseTransport("iproxy")}><Usb size={18} /><span><strong>USB 直连隧道</strong><small>无需 SSH · 本机访问设备</small></span></button>
            <button type="button" className={transport === "ssh" ? "active" : ""} onClick={() => chooseTransport("ssh")}><KeyRound size={18} /><span><strong>SSH 隧道</strong><small>支持两个方向</small></span></button>
          </div>
          <div className="direction-picker"><button type="button" className={direction === "hostToDevice" ? "active" : ""} onClick={() => chooseDirection("hostToDevice")}><ArrowDownToLine /><strong>本机访问 iPhone</strong><small>PC → 设备服务</small></button><button type="button" className={direction === "deviceToHost" ? "active" : ""} onClick={() => chooseDirection("deviceToHost")}><ArrowUpFromLine /><strong>iPhone 访问本机</strong><small>设备 → PC 服务</small></button></div>
          <div className="mapping-fields"><Field label="本机端口"><div className="prefix-input"><span>tcp:</span><input value={hostPort} onChange={(event) => setHostPort(event.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" /></div></Field><ArrowRight size={16} /><Field label="iPhone 端口"><div className="prefix-input"><span>tcp:</span><input value={devicePort} onChange={(event) => setDevicePort(event.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" /></div></Field></div>
          <div className="preset-row"><span>预设</span><button type="button" onClick={() => applyPreset(2222, 22, "iproxy")}>SSH</button><button type="button" onClick={() => applyPreset(27042, 27042)}>Frida</button><button type="button" onClick={() => applyPreset(8080, 8080)}>HTTP 8080</button><button type="button" onClick={() => applyPreset(1234, 1234)}>调试端口</button></div>
          <div className="ios-tunnel-preview"><StatusDot status={transportReady ? "success" : "warning"} /><code>{preview}</code><small>{transport === "iproxy" ? "USB 直连仅支持本机访问 iPhone" : direction === "hostToDevice" ? "SSH -L · 本地转发" : "SSH -R · 远程转发"}</small></div>
          {!usbTunnelReady && transport === "iproxy" && <InlineNotice tone="warning" title="USB 工具未就绪">重新安装或在设置中重新检测随包 go-ios 工具。</InlineNotice>}
          {!sshReady && transport === "ssh" && <InlineNotice tone="warning" title="需要已验证的 SSH 会话">连接一次后即可复用当前账号和认证，不需要再次输入命令。 <button className="text-button" onClick={onOpenIosFiles}>连接 SSH</button></InlineNotice>}
          <Button variant="primary" icon={busy === "create" ? <LoaderCircle className="spin" size={14} /> : transport === "iproxy" ? <Usb size={14} /> : <KeyRound size={14} />} disabled={!transportReady || !!busy} onClick={() => void createTunnel()}>创建隧道</Button>
        </div>
      </Panel>
      <Panel className="span-8" title="Mobius 管理的活跃隧道" action={<StatusBadge tone={tunnels.length ? "success" : "neutral"}>{tunnels.length} 条</StatusBadge>}>
        {tunnels.length ? <div className="mapping-list ios-tunnel-list"><div className="mapping-head"><span>通道</span><span>监听端</span><span>目标端</span><span>状态</span><span /></div>{tunnels.map((tunnel) => {
          const toDevice = tunnel.direction === "hostToDevice";
          const endpoint = `${tunnel.bindAddress}:${toDevice ? tunnel.hostPort : tunnel.devicePort}`;
          return <div className="mapping-row" key={tunnel.tunnelId}><span><StatusBadge tone={tunnel.transport === "iproxy" ? "info" : "purple"}>{tunnel.transport === "iproxy" ? "USB" : toDevice ? "SSH -L" : "SSH -R"}</StatusBadge></span><code>{toDevice ? `${tunnel.bindAddress}:${tunnel.hostPort}` : `iPhone:${tunnel.devicePort}`}</code><code>{toDevice ? `iPhone:${tunnel.devicePort}` : `${tunnel.bindAddress}:${tunnel.hostPort}`}</code><span className="inline-icon"><StatusDot status={tunnel.active ? "success" : "warning"} />{tunnel.active ? "活跃" : "已退出"}</span><span className="row-actions"><button type="button" className="icon-button" onClick={() => void writeClipboardText(endpoint).then(() => notify("success", "隧道地址已复制", endpoint)).catch(() => notify("error", "复制失败"))} title={`复制 ${endpoint}`} aria-label={`复制 ${endpoint}`}><Copy size={14} /></button><button type="button" className="icon-button danger-icon" disabled={!!busy} onClick={() => void removeTunnel(tunnel)} title="停止并移除"><Trash2 size={15} /></button></span></div>;
        })}</div> : <div className="quiet-state large"><Unplug size={25} /><strong>没有由 Mobius 创建的隧道</strong><span>创建后可在这里查看方向、端口、进程和状态；退出应用时会自动清理。</span></div>}
        <div className="ios-tunnel-safety"><AlertTriangle size={14} /><span>仅管理本工具创建的 USB 或 SSH 隧道进程；不会关闭其他会话，也不会自动修改 iOS 系统代理。</span></div>
      </Panel>
      <BuiltinProxyPanel activeDevice={device} notify={notify} record={record} />
    </div>
  </div>;
}

function HarmonyNetworkWorkspace({ device, notify, record }: NetworkProps & { device: Device }) {
  const [forwards, setForwards] = useState<HarmonyPortForward[]>([]);
  const [direction, setDirection] = useState<"forward" | "reverse">("forward");
  const [localPort, setLocalPort] = useState("9222");
  const [remotePort, setRemotePort] = useState("9222");
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const online = device.state === "online";

  const refresh = async () => {
    if (!online) {
      setForwards([]);
      return;
    }
    setLoading(true);
    try {
      const list = await api.listHarmonyPortForwards(device.id);
      setForwards(list);
    } catch (error) {
      notify("error", "读取 hdc 端口映射失败", error instanceof Error ? error.message : String(error));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
  }, [device.id, device.state]);

  const createForward = async () => {
    if (!online || busy) return;
    const localNum = Number(localPort);
    const remoteNum = Number(remotePort);
    if (!localNum || localNum > 65535 || !remoteNum || remoteNum > 65535) {
      notify("warning", "请输入有效端口（1–65535）");
      return;
    }
    setBusy(true);
    try {
      const res = await api.createHarmonyPortForward(device.id, direction, localNum, remoteNum);
      if (!res.success) throw new Error(res.message);
      notify("success", "HarmonyOS 端口映射已创建", res.message);
      record("创建 HarmonyOS hdc 端口映射", `${device.name} · ${direction} tcp:${localNum} ↔ tcp:${remoteNum}`);
      await refresh();
    } catch (error) {
      notify("error", "创建 hdc 映射失败", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const removeForward = async (item: HarmonyPortForward) => {
    if (!online || busy) return;
    setBusy(true);
    try {
      const res = await api.removeHarmonyPortForward(device.id, item.local, item.remote);
      if (!res.success) throw new Error(res.message);
      notify("success", "HarmonyOS 端口映射已移除", `${item.local} → ${item.remote}`);
      await refresh();
    } catch (error) {
      notify("error", "移除 hdc 映射失败", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  };

  const applyPreset = (dir: "forward" | "reverse", lp: string, rp: string) => {
    setDirection(dir);
    setLocalPort(lp);
    setRemotePort(rp);
  };

  return <div className="page network-page">
    <div className="page-heading">
      <div><span className="eyebrow">HARMONYOS · HDC PORT FORWARDING</span><h1>鸿蒙端口转发</h1><p>{device.name} · 通过 `hdc fport / rport` 管理本机与鸿蒙设备之间的 TCP 端口映射。</p></div>
      <div className="heading-actions">
        <Button icon={<RefreshCw className={loading ? "spin" : ""} size={14} />} disabled={!online || loading} onClick={() => void refresh()}>刷新映射</Button>
      </div>
    </div>
    <div className="network-grid">
      <Panel className="span-5" title={<><Plus size={16} /> 新建 hdc 端口映射</>}>
        <div className="form-stack compact-form">
          <div className="direction-picker">
            <button type="button" className={direction === "forward" ? "active" : ""} onClick={() => setDirection("forward")}><ArrowDownToLine /><strong>fport 正向</strong><small>本机 → 设备服务</small></button>
            <button type="button" className={direction === "reverse" ? "active" : ""} onClick={() => setDirection("reverse")}><ArrowUpFromLine /><strong>rport 反向</strong><small>设备 → 本机抓包/服务</small></button>
          </div>
          <div className="mapping-fields">
            <Field label={direction === "forward" ? "本机端口" : "设备端口"}><div className="prefix-input"><span>tcp:</span><input value={localPort} onChange={(e) => setLocalPort(e.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" /></div></Field>
            <ArrowRight size={15} />
            <Field label={direction === "forward" ? "设备端口" : "本机端口"}><div className="prefix-input"><span>tcp:</span><input value={remotePort} onChange={(e) => setRemotePort(e.target.value.replace(/\D/g, "").slice(0, 5))} inputMode="numeric" /></div></Field>
          </div>
          <div className="preset-row">
            <span>常用预设</span>
            <button type="button" onClick={() => applyPreset("forward", "9222", "9222")}>ArkWeb 9222</button>
            <button type="button" onClick={() => applyPreset("forward", "27042", "27042")}>Frida 27042</button>
            <button type="button" onClick={() => applyPreset("reverse", "8080", "8080")}>Burp 8080</button>
            <button type="button" onClick={() => applyPreset("reverse", "8888", "8888")}>Charles 8888</button>
          </div>
          <Button variant="primary" icon={busy ? <LoaderCircle className="spin" size={14} /> : <Plus size={14} />} disabled={!online || busy} onClick={() => void createForward()}>创建映射</Button>
        </div>
      </Panel>
      <Panel className="span-7" title="活跃 hdc 端口映射" action={<StatusBadge tone={forwards.length ? "success" : "neutral"}>{forwards.length} 条</StatusBadge>}>
        {forwards.length ? <div className="mapping-list">
          <div className="mapping-head"><span>方向</span><span>起点</span><span>目标</span><span>类型</span><span /></div>
          {forwards.map((item, idx) => (
            <div className="mapping-row" key={`${item.local}-${item.remote}-${idx}`}>
              <span><StatusBadge tone={item.direction === "reverse" ? "purple" : "info"}>{item.direction === "reverse" ? "RPORT" : "FPORT"}</StatusBadge></span>
              <code>{item.local}</code>
              <code>{item.remote}</code>
              <span className="inline-icon"><StatusDot status="success" />{item.taskType || "Active"}</span>
              <span className="row-actions">
                <button type="button" className="icon-button" title="复制映射" onClick={() => void writeClipboardText(`${item.local} -> ${item.remote}`).then(() => notify("success", "映射信息已复制"))}><Copy size={13} /></button>
                <button type="button" className="icon-button danger-icon" disabled={busy} title="移除映射" onClick={() => void removeForward(item)}><Trash2 size={14} /></button>
              </span>
            </div>
          ))}
        </div> : <div className="quiet-state large"><Unplug size={25} /><strong>当前没有活跃 hdc 端口映射</strong><span>创建 `fport` 或 `rport` 后会在这里实时列出（`hdc fport ls`）。</span></div>}
      </Panel>
      <BuiltinProxyPanel activeDevice={device} notify={notify} record={record} />
    </div>
  </div>;
}
