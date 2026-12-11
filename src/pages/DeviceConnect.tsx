import { ArrowLeft, Cable, Copy, History, KeyRound, Link2, LoaderCircle, RadioTower, RefreshCw, Search, ShieldCheck, Smartphone, Trash2, Wifi } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Button, Field, InlineNotice, Panel, StatusBadge, StatusDot, Tabs } from "../components/Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import type { ActivityItem, Device, DevicePlatform, LocalSubnetInfo, ScanResult, ToastMessage } from "../types";

type ConnectMode = "pair" | "manual" | "legacy";
type DiscoveryPhase = "idle" | "scanning" | "connecting" | "ready" | "empty" | "error";
type EndpointState = "connecting" | "connected" | "failed";

interface DeviceConnectProps {
  initialMode: ConnectMode;
  initialPlatform?: DevicePlatform;
  overlay?: boolean;
  defaultCidr: string;
  defaultPorts: string;
  onBack: () => void;
  onRefreshDevices: () => Promise<void>;
  onRegisterIosEndpoint: (device: Device) => void;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

const PORT_PRESETS = [
  { label: "5555", value: "5555" },
  { label: "5555,5556", value: "5555,5556" },
  { label: "多端口 (5555–5559)", value: "5555,5556,5557,5558,5559" },
];

function privateIpv4(value: string) {
  const parts = value.trim().split(".");
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) return undefined;
  const octets = parts.map(Number);
  if (octets.some((part) => part < 0 || part > 255)) return undefined;
  const [first, second] = octets;
  const allowed = first === 10
    || first === 127
    || (first === 172 && second >= 16 && second <= 31)
    || (first === 192 && second === 168);
  return allowed ? octets.join(".") : undefined;
}

function friendlyDiscoveryError(error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  if (/not an RFC1918|no_private_network|private network/i.test(message)) {
    return "没有识别到可扫描的私有局域网。请确认电脑和手机在同一 Wi-Fi；VPN 或虚拟网卡可能遮蔽真实网卡。";
  }
  if (/cidr_not_local|active local subnet|Requested subnet/i.test(message)) {
    return "指定网段不属于当前活跃的本机局域网，请改选上方自动识别出的网卡网段。";
  }
  if (/scan_already_running|already running/i.test(message)) {
    return "局域网扫描正在进行中，请稍候。";
  }
  return message;
}

export default function DeviceConnect({ initialMode, initialPlatform = "android", overlay = false, defaultCidr, defaultPorts, onBack, onRefreshDevices, onRegisterIosEndpoint, notify, record }: DeviceConnectProps) {
  const [platform, setPlatform] = useState<DevicePlatform>(initialPlatform);
  const [mode, setMode] = useState<ConnectMode>(initialMode);
  const [address, setAddress] = useState("");
  const [pairCode, setPairCode] = useState("");
  const [localSubnets, setLocalSubnets] = useState<LocalSubnetInfo[]>([]);
  const [selectedSubnet, setSelectedSubnet] = useState<string>(defaultCidr || "auto");
  const [customCidr, setCustomCidr] = useState(defaultCidr);
  const [ports, setPorts] = useState(defaultPorts || "5555");
  const [autoConnect, setAutoConnect] = useState(false);
  const [scanResults, setScanResults] = useState<ScanResult[]>([]);
  const [discoveryPhase, setDiscoveryPhase] = useState<DiscoveryPhase>("idle");
  const [discoveryError, setDiscoveryError] = useState("");
  const [lastScannedScope, setLastScannedScope] = useState("");
  const [formError, setFormError] = useState("");
  const [endpointStates, setEndpointStates] = useState<Record<string, EndpointState>>({});
  const [iosName, setIosName] = useState("iPhone SSH");
  const [iosHost, setIosHost] = useState("");
  const [iosPort, setIosPort] = useState("22");
  const [busy, setBusy] = useState(false);
  const discoveryGeneration = useRef(0);
  const componentMounted = useRef(true);
  const [recentAddresses, setRecentAddresses] = useState<string[]>(() => {
    if (typeof localStorage === "undefined") return [];
    try {
      const parsed = JSON.parse(localStorage.getItem("mobius.android.recent-endpoints.v1") ?? "[]");
      return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string").slice(0, 8) : [];
    } catch {
      return [];
    }
  });

  const parsedPorts = useMemo(
    () => ports.split(",").map((part) => Number(part.trim())).filter((port) => Number.isInteger(port) && port > 0 && port <= 65535),
    [ports],
  );

  const saveRecentAddress = (target: string) => {
    setRecentAddresses((current) => {
      const next = [target, ...current.filter((item) => item !== target)].slice(0, 8);
      if (typeof localStorage !== "undefined") localStorage.setItem("mobius.android.recent-endpoints.v1", JSON.stringify(next));
      return next;
    });
  };

  const removeRecentAddress = (target: string) => {
    setRecentAddresses((current) => {
      const next = current.filter((item) => item !== target);
      if (typeof localStorage !== "undefined") localStorage.setItem("mobius.android.recent-endpoints.v1", JSON.stringify(next));
      return next;
    });
  };

  useEffect(() => {
    componentMounted.current = true;
    void api.localSubnets().then((list) => {
      if (!componentMounted.current) return;
      setLocalSubnets(list);
    }).catch(() => undefined);
    return () => { componentMounted.current = false; };
  }, []);

  const run = async (task: () => Promise<void>) => {
    setBusy(true);
    setFormError("");
    try { await task(); }
    catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFormError(message);
      notify("error", "设备连接失败", message);
    }
    finally { setBusy(false); }
  };

  const connect = (overrideTarget?: string) => run(async () => {
    const input = (overrideTarget ?? address).trim();
    const target = mode === "manual" && input && !input.includes(":") ? `${input}:5555` : input;
    if (!target) throw new Error("请输入设备 IP 与端口");
    const result = mode === "pair" && !overrideTarget ? await api.pair(target, pairCode.trim()) : await api.connect(target);
    if (!result.success) throw new Error(result.message);
    if (mode === "manual" || overrideTarget) saveRecentAddress(target);
    notify("success", mode === "pair" && !overrideTarget ? "无线调试已配对" : "ADB 连接成功", result.message);
    record(mode === "pair" && !overrideTarget ? "配对 Android 设备" : "连接 Android 设备", target);
    await onRefreshDevices();
    if (mode === "pair" && !overrideTarget) {
      setPairCode("");
      notify("info", "配对完成", "请切换到“局域网扫描”或“手动连接”连接设备显示的调试端口。");
    } else {
      onBack();
    }
  });

  const connectDiscovered = async (item: ScanResult, refreshAfter = true) => {
    const target = `${item.address}:${item.port}`;
    setEndpointStates((current) => ({ ...current, [target]: "connecting" }));
    try {
      const result = await api.connect(target);
      if (!result.success) throw new Error(result.message);
      setEndpointStates((current) => ({ ...current, [target]: "connected" }));
      saveRecentAddress(target);
      record("连接局域网 Android 设备", target);
      if (refreshAfter) {
        await onRefreshDevices();
        notify("success", "Android 设备已连接", target);
      }
      return true;
    } catch {
      setEndpointStates((current) => ({ ...current, [target]: "failed" }));
      return false;
    }
  };

  const connectSingleDiscovered = async (item: ScanResult) => {
    if (busy) return;
    setBusy(true);
    setDiscoveryError("");
    const connected = await connectDiscovered(item, true);
    if (!connected) {
      setDiscoveryPhase("ready");
      setDiscoveryError(`无法连接 ${item.address}:${item.port}，请确认手机已开启网络调试并允许授权弹窗。`);
    }
    setBusy(false);
  };

  const connectAllAdb = async () => {
    const candidates = scanResults.filter((item) => item.state === "adb" && endpointStates[`${item.address}:${item.port}`] !== "connected");
    if (!candidates.length || busy) return;
    setBusy(true);
    setDiscoveryPhase("connecting");
    let connected = 0;
    for (const item of candidates) {
      if (await connectDiscovered(item, false)) connected += 1;
    }
    if (connected > 0) {
      await onRefreshDevices();
      notify("success", `已连接 ${connected} 台设备`, "可在顶部设备栏或工作台切换目标。");
    } else {
      setDiscoveryError("批量连接未成功，请检查手机端是否弹出 USB/无线调试授权确认。");
    }
    setDiscoveryPhase("ready");
    setBusy(false);
  };

  const scan = async () => {
    if (busy) return;
    const generation = ++discoveryGeneration.current;
    const scanPorts = parsedPorts.length ? parsedPorts : [5555];
    const requestedCidr = selectedSubnet === "auto"
      ? undefined
      : selectedSubnet === "custom"
        ? customCidr.trim() || undefined
        : selectedSubnet;
    if (requestedCidr && (!/^((10\.)|(192\.168\.)|(172\.(1[6-9]|2\d|3[01])\.))/.test(requestedCidr) || !requestedCidr.endsWith("/24"))) {
      setDiscoveryPhase("error");
      setDiscoveryError("自定义网段必须是 RFC1918 私有 /24，例如 192.168.100.0/24。");
      return;
    }
    setBusy(true);
    setDiscoveryPhase("scanning");
    setDiscoveryError("");
    setScanResults([]);
    setEndpointStates({});
    const scopeLabel = `${requestedCidr ?? "自动识别本机私网"} · 端口 ${scanPorts.join(",")}`;
    setLastScannedScope(scopeLabel);
    record("扫描局域网 Android 端点", scopeLabel, "info");
    try {
      const results = await api.scan(requestedCidr, scanPorts);
      if (!componentMounted.current || generation !== discoveryGeneration.current) return;
      setScanResults(results);
      if (!results.length) {
        setDiscoveryPhase("empty");
        notify("info", "未发现开放调试端口的设备", scopeLabel);
        return;
      }

      const adbEndpoints = results.filter((item) => item.state === "adb");
      if (autoConnect && adbEndpoints.length > 0) {
        setDiscoveryPhase("connecting");
        let connected = 0;
        for (const endpoint of adbEndpoints) {
          if (!componentMounted.current || generation !== discoveryGeneration.current) return;
          if (await connectDiscovered(endpoint, false)) connected += 1;
        }
        if (!componentMounted.current || generation !== discoveryGeneration.current) return;
        if (connected > 0) {
          await onRefreshDevices();
          notify("success", `已自动连接 ${connected} 台设备`, "保留在当前页，方便继续连接其他设备。");
        } else {
          setDiscoveryError("发现了 ADB 设备但自动连接失败，请确认手机端调试授权后手动点击连接。");
        }
      } else {
        notify("success", `发现 ${results.length} 个候选端点`, adbEndpoints.length ? `其中 ${adbEndpoints.length} 个已确认 ADB 协议` : "点击右侧按钮可直接尝试连接");
      }
      setDiscoveryPhase("ready");
    } catch (error) {
      if (!componentMounted.current || generation !== discoveryGeneration.current) return;
      const message = friendlyDiscoveryError(error);
      setDiscoveryPhase("error");
      setDiscoveryError(message);
      notify("error", "局域网扫描失败", message);
    } finally {
      if (componentMounted.current && generation === discoveryGeneration.current) setBusy(false);
    }
  };

  const changeMode = (next: ConnectMode) => {
    discoveryGeneration.current += 1;
    setBusy(false);
    setFormError("");
    setMode(next);
  };

  const changePlatform = (next: DevicePlatform) => {
    discoveryGeneration.current += 1;
    setBusy(false);
    setFormError("");
    setPlatform(next);
  };

  const registerIos = () => {
    const host = privateIpv4(iosHost);
    const port = Number(iosPort);
    if (!host) {
      notify("warning", "请输入有效的私网 IP", "只接受 10/8、172.16/12、192.168/16 或 127/8 的 IPv4 地址。");
      return;
    }
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      notify("warning", "请输入有效 SSH 端口");
      return;
    }
    const endpoint = `${host}:${port}`;
    onRegisterIosEndpoint({
      id: `ios-ssh:${endpoint}`,
      name: iosName.trim() || `iPhone ${host}`,
      platform: "ios",
      osVersion: "待检测",
      state: "registered",
      transport: "wifi",
      address: endpoint,
      architecture: "arm64",
      connectionSource: "manual",
    });
    record("登记 iOS SSH 端点", `${iosName.trim() || "iPhone"} · ${endpoint}`, "info");
  };

  const adbCandidateCount = scanResults.filter((item) => item.state === "adb" && endpointStates[`${item.address}:${item.port}`] !== "connected").length;

  return <div className={`page device-connect-page ${overlay ? "device-connect-overlay" : ""}`} role={overlay ? "region" : undefined} aria-label={overlay ? "添加或连接设备" : undefined}>
    <div className="page-heading">
      <div><span className="eyebrow">DEVICE / DISCOVERY & CONNECT</span><h1>添加与扫描设备</h1><p>可控扫描局域网 ADB 端点、Android 11+ 无线配对，或登记越狱 iOS SSH 目标。</p></div>
      <div className="heading-actions">
        <Tabs value={platform} onChange={changePlatform} options={[{ id: "android", label: "Android / ADB" }, { id: "ios", label: "iOS / SSH" }]} />
        <Button icon={<ArrowLeft size={15} />} onClick={onBack}>返回工作台</Button>
      </div>
    </div>

    {platform === "android" ? <>
      <Tabs value={mode} onChange={changeMode} options={[{ id: "legacy", label: "局域网扫描" }, { id: "pair", label: "无线配对" }, { id: "manual", label: "手动连接" }]} />
      <div className="network-grid">
        <Panel className="span-5" title={<>{mode === "legacy" ? <Search size={17} /> : mode === "pair" ? <ShieldCheck size={17} /> : <Cable size={17} />} {mode === "legacy" ? "网段与端口扫描" : mode === "pair" ? "Android 11+ 无线配对" : "手动连接 ADB 端点"}</>}>
          {mode !== "legacy" ? <form className="form-stack" onSubmit={(event) => { event.preventDefault(); if (!busy && address.trim() && (mode !== "pair" || pairCode.length === 6)) void connect(); }}>
            <InlineNotice tone="info" title={mode === "pair" ? "无线调试六位配对码" : "直连已知地址"}>{mode === "pair" ? "打开开发者选项 → 无线调试 → 使用配对码配对设备，输入配对端口和 6 位数字。" : "输入设备 IP（默认补 :5555）或完整 IP:端口。"}</InlineNotice>
            <Field label={mode === "pair" ? "配对地址 (IP:端口)" : "设备地址"}><input autoFocus value={address} onChange={(event) => setAddress(event.target.value)} placeholder={mode === "pair" ? "192.168.1.42:37123" : "192.168.1.42 或 192.168.1.42:5555"} /></Field>
            {mode === "pair" && <Field label="六位配对码"><input value={pairCode} onChange={(event) => setPairCode(event.target.value.replace(/\D/g, "").slice(0, 6))} placeholder="123456" inputMode="numeric" autoComplete="one-time-code" /></Field>}
            {formError && <InlineNotice tone="danger" title="连接未完成">{formError}</InlineNotice>}
            <Button type="submit" variant="primary" icon={busy ? <LoaderCircle className="spin" size={15} /> : <Link2 size={15} />} disabled={busy || !address.trim() || (mode === "pair" && pairCode.length !== 6)}>{mode === "pair" ? "执行配对" : "连接设备"}</Button>
          </form> : <div className="auto-discovery">
            <div className="subnet-picker">
              <span className="field-label">本机私网网段（点击切换扫描目标）</span>
              <div className="subnet-chips">
                <button type="button" className={selectedSubnet === "auto" ? "active" : ""} onClick={() => setSelectedSubnet("auto")}>自动识别全部</button>
                {localSubnets.map((sub) => (
                  <button type="button" key={sub.cidr} className={selectedSubnet === sub.cidr ? "active" : ""} onClick={() => setSelectedSubnet(sub.cidr)} title={`${sub.interfaceName} · 本机 ${sub.localIp}`}>
                    <strong>{sub.cidr}</strong>
                    <small>{sub.interfaceName}</small>
                  </button>
                ))}
                <button type="button" className={selectedSubnet === "custom" ? "active" : ""} onClick={() => setSelectedSubnet("custom")}>自定义 /24</button>
              </div>
              {selectedSubnet === "custom" && <Field label="自定义 RFC1918 /24 网段"><input value={customCidr} onChange={(event) => setCustomCidr(event.target.value)} placeholder="192.168.100.0/24" /></Field>}
            </div>

            <Field label="扫描端口（逗号分隔，最多 16 个）">
              <input value={ports} onChange={(event) => setPorts(event.target.value.replace(/[^\d,]/g, ""))} placeholder="5555" />
            </Field>
            <div className="preset-row">
              <span>常用端口</span>
              {PORT_PRESETS.map((preset) => (
                <button type="button" key={preset.value} onClick={() => setPorts(preset.value)}>{preset.label}</button>
              ))}
            </div>

            <label className="check-row">
              <input type="checkbox" checked={autoConnect} onChange={(event) => setAutoConnect(event.target.checked)} />
              <span>扫描发现 ADB 端点后自动执行 `adb connect`（默认仅列出候选，方便多机逐台选择）</span>
            </label>

            {discoveryError && <InlineNotice tone="danger" title="扫描提示">{discoveryError}</InlineNotice>}
            <Button className="discovery-primary" variant="primary" icon={busy ? <LoaderCircle className="spin" size={15} /> : <Search size={15} />} disabled={busy || !parsedPorts.length} onClick={() => void scan()}>
              {busy ? discoveryPhase === "connecting" ? "正在连接候选设备…" : "正在并发探测网段…" : scanResults.length ? "重新扫描" : "开始扫描局域网"}
            </Button>
          </div>}
        </Panel>

        <Panel className="span-7" title={mode === "legacy" ? "发现的局域网端点" : <><History size={16} /> 最近连接与快捷操作</>} action={mode === "legacy" ? <div className="panel-action-cluster">
          <span className="panel-summary">{lastScannedScope || "未开始扫描"}</span>
          {adbCandidateCount > 0 && <Button className="panel-copy-button" variant="primary" icon={<Link2 size={12} />} disabled={busy} onClick={() => void connectAllAdb()}>连接全部 ADB ({adbCandidateCount})</Button>}
        </div> : undefined}>
          {mode === "legacy" ? scanResults.length ? <div className="scan-list">
            <div className="scan-head"><span>端点</span><span>协议探测</span><span>延迟</span><span>操作</span></div>
            {scanResults.map((item) => {
              const target = `${item.address}:${item.port}`;
              const endpointState = endpointStates[target];
              return <div className="scan-row" key={target}>
                <span><StatusDot status={endpointState === "connecting" ? "running" : endpointState === "failed" ? "error" : endpointState === "connected" || item.state === "adb" ? "success" : "warning"} /><code>{target}</code></span>
                <span><StatusBadge tone={endpointState === "failed" ? "danger" : endpointState === "connected" || item.state === "adb" ? "success" : "warning"}>{endpointState === "connecting" ? "连接中" : endpointState === "connected" ? "已连接" : endpointState === "failed" ? "失败" : item.state === "adb" ? "ADB 协议已确认" : "TCP 开放"}</StatusBadge></span>
                <span>{item.latencyMs} ms</span>
                <span className="row-actions">
                  <button type="button" className="icon-button" title={`复制 ${target}`} onClick={() => void writeClipboardText(target).then(() => notify("success", "地址已复制", target)).catch(() => undefined)}><Copy size={13} /></button>
                  <Button variant="ghost" icon={endpointState === "connecting" ? <LoaderCircle className="spin" size={13} /> : <Link2 size={13} />} disabled={busy || endpointState === "connected"} onClick={() => void connectSingleDiscovered(item)}>{endpointState === "connected" ? "已连" : endpointState === "failed" ? "重试" : "连接"}</Button>
                </span>
              </div>;
            })}
          </div> : <div className="discovery-placeholder">
            <div className="radar">{discoveryPhase === "scanning" ? <LoaderCircle className="spin" size={23} /> : <Wifi size={23} />}<span /></div>
            <h3>{discoveryPhase === "scanning" ? "正在扫描选定私网网段…" : discoveryPhase === "empty" ? "当前范围内未发现开放端口" : "选择网段与端口后点击扫描"}</h3>
            <p>{discoveryPhase === "empty" ? "请确认手机与电脑同处一个 Wi-Fi，且已执行过 adb tcpip 5555 或开启无线调试。" : "支持识别多张物理网卡，不会强行自动跳回工作台，适合多台测试机集中连接。"}</p>
          </div> : <div className="recent-connect-panel">
            {recentAddresses.length ? <div className="recent-connect-list">
              {recentAddresses.map((endpoint) => (
                <div className="recent-connect-row" key={endpoint}>
                  <button type="button" className="recent-fill-btn" onClick={() => { setMode("manual"); setAddress(endpoint); }}>
                    <Smartphone size={14} />
                    <code>{endpoint}</code>
                  </button>
                  <div className="row-actions">
                    <Button variant="ghost" icon={<Link2 size={13} />} disabled={busy} onClick={() => void connect(endpoint)}>直连</Button>
                    <button type="button" className="icon-button danger-icon" title="移除记录" onClick={() => removeRecentAddress(endpoint)}><Trash2 size={13} /></button>
                  </div>
                </div>
              ))}
            </div> : <div className="discovery-placeholder"><Smartphone size={26} /><h3>暂无历史手动端点</h3><p>手动连接成功的设备地址会自动保存在这里，方便下次一键回连。</p></div>}
          </div>}
        </Panel>
      </div>
    </> : <div className="network-grid">
      <Panel className="span-5" title={<><RadioTower size={17} /> 登记局域网 SSH 端点</>}>
        <form className="form-stack" onSubmit={(event) => { event.preventDefault(); if (iosHost.trim() && iosPort) registerIos(); }}>
          <InlineNotice tone="info" title="适用于未被 USB 自动识别的越狱设备">仅保存名称、私网 IP 与端口；凭据只驻留内存，登记后进入文件页或调试页连接 SSH。</InlineNotice>
          <Field label="设备显示名称"><input autoFocus value={iosName} onChange={(event) => setIosName(event.target.value)} placeholder="测试 iPhone" maxLength={80} /></Field>
          <div className="field-row">
            <Field label="设备私网 IP" hint="仅接受 10/8、172.16/12、192.168/16 或 127/8"><input value={iosHost} onChange={(event) => setIosHost(event.target.value.replace(/[^\d.]/g, "").slice(0, 15))} placeholder="192.168.1.42" inputMode="decimal" /></Field>
            <Field label="SSH 端口"><input value={iosPort} onChange={(event) => setIosPort(event.target.value.replace(/\D/g, "").slice(0, 5))} placeholder="22" inputMode="numeric" /></Field>
          </div>
          <Button type="submit" variant="primary" icon={<Link2 size={15} />} disabled={!iosHost.trim() || !iosPort}>登记并连接文件</Button>
        </form>
      </Panel>
      <Panel className="span-7" title="连接说明">
        <div className="connection-guide">
          <div><span>1</span><Smartphone size={19} /><div><strong>登记明确端点</strong><small>Mobius 不扫描 SSH，仅连接你明确填写的实验设备</small></div></div>
          <div><span>2</span><KeyRound size={19} /><div><strong>内存级认证会话</strong><small>密码与私钥路径不写入命令行或设备登记表</small></div></div>
          <div><span>3</span><ShieldCheck size={19} /><div><strong>连接后复用会话</strong><small>文件浏览、端口隧道与 Frida Server 共用同一 SSH 会话</small></div></div>
        </div>
      </Panel>
    </div>}
  </div>;
}
