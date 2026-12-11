import { AppWindow, Copy, Crosshair, Database, FileCheck2, Link2, LoaderCircle, Play, Plus, Radio, RefreshCw, Search, ShieldAlert, ShieldCheck, Smartphone, TerminalSquare, Trash2, Zap } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import AuditReportView from "../components/AuditReportView";
import AndroidSandboxPanel from "../components/AndroidSandboxPanel";
import { Button, EmptyState, Field, InlineNotice, Panel, StatusBadge, StatusDot, Tabs } from "../components/Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import type { ActivityItem, AndroidAuditComponent, AndroidComponentTestKind, AndroidDrozerEnvironment, AndroidIntentExtra, AndroidIntentExtraKind, AndroidSecurityAuditReport, Device, InstalledApp, ToastMessage } from "../types";

interface AndroidAuditProps {
  activeDevice?: Device;
  initialPackage?: string;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

type AuditSubView = "report" | "tester" | "sandbox";
type ComponentFilter = "unprotected" | "exported" | "activity" | "service" | "receiver" | "provider" | "all";

interface TestResultState {
  command: string;
  success: boolean;
  stdout: string;
  stderr?: string;
  durationMs: number;
  at: string;
}

function quoteShellPreview(value: string) {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

function buildCommandPreview(
  kind: AndroidComponentTestKind,
  component: string,
  action: string,
  dataUri: string,
  category: string,
  extras: AndroidIntentExtra[],
  projection: string,
  whereClause: string,
  sortOrder: string,
) {
  const parts: string[] = [];
  if (kind === "providerQuery") {
    parts.push("content query", "--uri", quoteShellPreview(dataUri.trim() || "content://<authority>/"));
    if (projection.trim()) parts.push("--projection", quoteShellPreview(projection.trim()));
    if (whereClause.trim()) parts.push("--where", quoteShellPreview(whereClause.trim()));
    if (sortOrder.trim()) parts.push("--sort", quoteShellPreview(sortOrder.trim()));
    return `adb shell ${parts.join(" ")}`;
  }
  parts.push(kind === "activity" ? "am start -W" : kind === "service" ? "am startservice" : "am broadcast");
  if (component.trim()) parts.push("-n", quoteShellPreview(component.trim()));
  if (action.trim()) parts.push("-a", quoteShellPreview(action.trim()));
  if (dataUri.trim()) parts.push("-d", quoteShellPreview(dataUri.trim()));
  if (category.trim()) parts.push("-c", quoteShellPreview(category.trim()));
  for (const extra of extras) {
    if (!extra.key.trim()) continue;
    const flag = extra.kind === "string" ? "--es" : extra.kind === "int" ? "--ei" : extra.kind === "bool" ? "--ez" : extra.kind === "long" ? "--el" : "--ef";
    parts.push(flag, quoteShellPreview(extra.key.trim()), quoteShellPreview(extra.value.trim()));
  }
  return `adb shell ${parts.join(" ")}`;
}

export default function AndroidAuditWorkspace({ activeDevice, initialPackage = "", notify, record }: AndroidAuditProps) {
  const androidReady = activeDevice?.platform === "android" && activeDevice.state === "online";
  const [subView, setSubView] = useState<AuditSubView>("report");
  const [drozerEnv, setDrozerEnv] = useState<AndroidDrozerEnvironment>();
  const [probingDrozer, setProbingDrozer] = useState(false);
  const [drozerActionBusy, setDrozerActionBusy] = useState(false);

  const [installedApps, setInstalledApps] = useState<InstalledApp[]>([]);
  const [loadingApps, setLoadingApps] = useState(false);
  const [packageInput, setPackageInput] = useState(initialPackage);
  const [probeProviders, setProbeProviders] = useState(true);
  const [report, setReport] = useState<AndroidSecurityAuditReport>();
  const [inspecting, setInspecting] = useState(false);
  const [detectingForeground, setDetectingForeground] = useState(false);
  const [compFilter, setCompFilter] = useState<ComponentFilter>("exported");
  const [compSearch, setCompSearch] = useState("");
  const [selectedCompKey, setSelectedCompKey] = useState<string>();

  // Visual component tester state
  const [testKind, setTestKind] = useState<AndroidComponentTestKind>("activity");
  const [testComponent, setTestComponent] = useState("");
  const [testAction, setTestAction] = useState("");
  const [testDataUri, setTestDataUri] = useState("");
  const [testCategory, setTestCategory] = useState("");
  const [testExtras, setTestExtras] = useState<AndroidIntentExtra[]>([]);
  const [testProjection, setTestProjection] = useState("");
  const [testWhere, setTestWhere] = useState("");
  const [testSort, setTestSort] = useState("");
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TestResultState>();

  const requestSeq = useRef(0);
  const activeDeviceId = activeDevice?.id ?? "";
  const surface = report?.attackSurface;

  const refreshDrozerEnv = async () => {
    if (!activeDevice || activeDevice.platform !== "android") {
      setDrozerEnv(undefined);
      return;
    }
    setProbingDrozer(true);
    try {
      const env = await api.probeAndroidDrozerEnv(activeDevice.id);
      setDrozerEnv(env);
    } catch {
      setDrozerEnv(undefined);
    } finally {
      setProbingDrozer(false);
    }
  };

  useEffect(() => {
    setReport(undefined);
    setSelectedCompKey(undefined);
    setTestResult(undefined);
    void refreshDrozerEnv();
    if (!androidReady || !activeDevice) {
      setInstalledApps([]);
      return;
    }
    let cancelled = false;
    setLoadingApps(true);
    void api.installedApps(activeDevice.id).then((apps) => {
      if (cancelled) return;
      setInstalledApps(apps);
    }).catch(() => {
      if (!cancelled) setInstalledApps([]);
    }).finally(() => {
      if (!cancelled) setLoadingApps(false);
    });
    return () => { cancelled = true; };
  }, [activeDeviceId, androidReady]);

  const runFullAudit = async (targetPkg?: string) => {
    const pkg = (targetPkg ?? packageInput).trim();
    if (!androidReady || !activeDevice || !pkg) {
      if (!pkg) notify("warning", "请先输入或选择包名");
      return;
    }
    const seq = ++requestSeq.current;
    setInspecting(true);
    setPackageInput(pkg);
    record("执行全面 Android 安全审计", `${activeDevice.name} · ${pkg}`, "info");
    try {
      const result = await api.runAndroidSecurityAudit(activeDevice.id, pkg, probeProviders);
      if (requestSeq.current !== seq) return;
      setReport(result);
      setCompFilter(result.attackSurface.unprotectedExported > 0 ? "unprotected" : "exported");
      setSelectedCompKey(undefined);
      notify(
        result.highCount > 0 ? "warning" : "success",
        "全面安全审计完成",
        `${pkg} · 高危 ${result.highCount} / 中危 ${result.mediumCount} / 低危 ${result.lowCount} / 通过 ${result.passCount}`,
      );
      record("Android 安全审计完成", `${pkg} · 高危 ${result.highCount} · 中危 ${result.mediumCount} · 实测 Provider ${result.providerProbes.length}`);
    } catch (error) {
      if (requestSeq.current !== seq) return;
      const message = error instanceof Error ? error.message : String(error);
      notify("error", "全面安全审计失败", message);
      record("Android 安全审计失败", `${pkg} · ${message}`, "error");
    } finally {
      if (requestSeq.current === seq) setInspecting(false);
    }
  };

  useEffect(() => {
    if (initialPackage.trim() && androidReady) {
      setPackageInput(initialPackage.trim());
      void runFullAudit(initialPackage.trim());
    }
  }, [initialPackage, activeDeviceId, androidReady]);

  const detectForegroundAndAudit = async () => {
    if (!androidReady || !activeDevice || detectingForeground || inspecting) return;
    setDetectingForeground(true);
    try {
      const info = await api.androidForegroundPackage(activeDevice.id);
      notify("info", "已识别前台应用", info.activityName ?? info.packageName);
      await runFullAudit(info.packageName);
    } catch (error) {
      notify("error", "读取前台应用失败", error instanceof Error ? error.message : String(error));
    } finally {
      setDetectingForeground(false);
    }
  };

  const launchDrozerAgent = async () => {
    if (!androidReady || !activeDevice || !drozerEnv?.agentPackage || drozerActionBusy) return;
    setDrozerActionBusy(true);
    try {
      const res = await api.launchAndroidApp(activeDevice.id, drozerEnv.agentPackage);
      if (!res.success) throw new Error(res.message);
      notify("success", "已拉起 Drozer Agent", "请在手机屏幕上打开 Agent 里的 Embedded Server 开关，然后点击刷新检测。");
      window.setTimeout(() => void refreshDrozerEnv(), 1500);
    } catch (error) {
      notify("error", "拉起 Drozer Agent 失败", error instanceof Error ? error.message : String(error));
    } finally {
      setDrozerActionBusy(false);
    }
  };

  const forwardDrozerPort = async () => {
    if (!androidReady || !activeDevice || drozerActionBusy) return;
    setDrozerActionBusy(true);
    try {
      const mapped = await api.createMapping({
        serial: activeDevice.id,
        direction: "forward",
        local: "tcp:31415",
        remote: "tcp:31415",
      });
      if (!mapped.success) throw new Error(mapped.message);
      notify("success", "Drozer 31415 端口已转发", "本机可执行 drozer console connect --server 127.0.0.1:31415");
      record("建立 Drozer 31415 转发", activeDevice.name);
      await refreshDrozerEnv();
    } catch (error) {
      notify("error", "建立 31415 转发失败", error instanceof Error ? error.message : String(error));
    } finally {
      setDrozerActionBusy(false);
    }
  };

  const loadComponentIntoTester = (comp: AndroidAuditComponent) => {
    setSelectedCompKey(`${comp.kind}:${comp.name}`);
    setSubView("tester");
    setTestResult(undefined);
    setTestExtras([]);
    setTestProjection("");
    setTestWhere("");
    setTestSort("");
    if (comp.kind === "provider") {
      setTestKind("providerQuery");
      const firstAuthority = comp.authorities?.split(";")[0]?.trim() || "";
      setTestComponent(comp.name);
      setTestAction("");
      setTestCategory("");
      setTestDataUri(firstAuthority ? `content://${firstAuthority}/` : "content://");
      return;
    }
    const kind: AndroidComponentTestKind = comp.kind === "service" ? "service" : comp.kind === "receiver" ? "broadcast" : "activity";
    setTestKind(kind);
    setTestComponent(comp.name);
    setTestAction(comp.actions[0] ?? "");
    setTestCategory(comp.categories[0] ?? "");
    setTestDataUri(comp.schemes[0] ?? "");
  };

  const runComponentTest = async () => {
    if (!androidReady || !activeDevice || testing) return;
    setTesting(true);
    const started = performance.now();
    const previewCmd = buildCommandPreview(testKind, testComponent, testAction, testDataUri, testCategory, testExtras, testProjection, testWhere, testSort);
    record("执行组件测试", `${activeDevice.name} · ${previewCmd}`, "info");
    try {
      const res = await api.testAndroidComponent({
        serial: activeDevice.id,
        kind: testKind,
        component: testComponent.trim() || undefined,
        action: testAction.trim() || undefined,
        dataUri: testDataUri.trim() || undefined,
        category: testCategory.trim() || undefined,
        extras: testExtras.filter((item) => item.key.trim()),
        projection: testProjection.trim() || undefined,
        whereClause: testWhere.trim() || undefined,
        sortOrder: testSort.trim() || undefined,
      });
      const durationMs = Math.round(performance.now() - started);
      setTestResult({
        command: previewCmd,
        success: res.success,
        stdout: res.stdout?.trim() || res.message,
        stderr: res.stderr?.trim() || undefined,
        durationMs,
        at: new Date().toLocaleTimeString("zh-CN"),
      });
      if (res.success) notify("success", "组件测试执行完成", `${durationMs} ms`);
      else notify("warning", "组件测试返回错误", res.stderr?.trim() || res.message);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setTestResult({
        command: previewCmd,
        success: false,
        stdout: "",
        stderr: message,
        durationMs: Math.round(performance.now() - started),
        at: new Date().toLocaleTimeString("zh-CN"),
      });
      notify("error", "组件测试失败", message);
    } finally {
      setTesting(false);
    }
  };

  const copyValue = async (label: string, value: string) => {
    try {
      await writeClipboardText(value);
      notify("success", `${label}已复制`, value.length > 72 ? `${value.slice(0, 72)}…` : value);
    } catch {
      notify("warning", `无法复制${label}`);
    }
  };

  const userApps = useMemo(() => installedApps.filter((app) => !app.system), [installedApps]);
  const filteredComponents = useMemo(() => {
    if (!surface) return [];
    const q = compSearch.trim().toLowerCase();
    return surface.components.filter((comp) => {
      const isUnprotected = comp.exported && !comp.permission && !comp.readPermission && !comp.writePermission;
      if (compFilter === "unprotected" && !isUnprotected) return false;
      if (compFilter === "exported" && !comp.exported) return false;
      if ((compFilter === "activity" || compFilter === "service" || compFilter === "receiver" || compFilter === "provider") && comp.kind !== compFilter) return false;
      if (!q) return true;
      return `${comp.kind} ${comp.name} ${comp.permission ?? ""} ${comp.authorities ?? ""} ${comp.actions.join(" ")} ${comp.schemes.join(" ")}`.toLowerCase().includes(q);
    });
  }, [surface, compFilter, compSearch]);

  const commandPreview = buildCommandPreview(testKind, testComponent, testAction, testDataUri, testCategory, testExtras, testProjection, testWhere, testSort);

  if (!activeDevice || activeDevice.platform !== "android") {
    return <Panel><EmptyState icon={<Smartphone size={28} />} title="需要在线 Android 设备" detail="自动化安全审计与组件暴露面测试仅适用于在线 Android 设备。" /></Panel>;
  }

  return <div className="android-audit-workspace">
    <div className="drozer-env-strip">
      <div className="drozer-env-cells">
        <div className="drozer-env-cell">
          <StatusDot status={drozerEnv?.deviceConnected ? "success" : "error"} />
          <span>设备连接</span>
          <strong>{drozerEnv?.deviceConnected ? activeDevice.name : "未就绪"}</strong>
        </div>
        <div className="drozer-env-cell">
          <StatusDot status={drozerEnv?.adbAuditReady ? "success" : "muted"} />
          <span>免 Agent 审计</span>
          <strong>{drozerEnv?.adbAuditReady ? "内置已就绪" : "等待设备"}</strong>
        </div>
        <div className="drozer-env-cell">
          <StatusDot status={drozerEnv?.agentPortListening ? "success" : drozerEnv?.agentInstalled ? "warning" : "muted"} />
          <span>外部 Drozer Agent</span>
          <strong>{drozerEnv?.agentInstalled ? (drozerEnv.agentPortListening ? `${drozerEnv.agentPackage} · 31415 监听中` : `${drozerEnv.agentPackage} · 未开服务`) : "未安装（不影响内置审计）"}</strong>
        </div>
        <div className="drozer-env-cell">
          <StatusDot status={drozerEnv?.forwardActive ? "success" : "muted"} />
          <span>31415 转发 / CLI</span>
          <strong>{drozerEnv?.forwardActive ? `127.0.0.1:${drozerEnv.forwardHostPort ?? 31415}` : "未转发"}{drozerEnv?.hostDrozerCli ? ` · ${drozerEnv.hostDrozerCli}` : ""}</strong>
        </div>
      </div>
      <div className="drozer-env-actions">
        {drozerEnv?.agentInstalled && !drozerEnv.agentPortListening && (
          <Button variant="ghost" icon={<Play size={12} />} disabled={drozerActionBusy} onClick={() => void launchDrozerAgent()}>拉起 Agent</Button>
        )}
        {drozerEnv?.agentInstalled && !drozerEnv.forwardActive && (
          <Button variant="ghost" icon={<Link2 size={12} />} disabled={drozerActionBusy} onClick={() => void forwardDrozerPort()}>转发 31415</Button>
        )}
        {drozerEnv?.forwardActive && (
          <Button variant="ghost" icon={<Copy size={12} />} onClick={() => void copyValue("Drozer 连接命令", `drozer console connect --server 127.0.0.1:${drozerEnv.forwardHostPort ?? 31415}`)}>复制 drozer 命令</Button>
        )}
        <Button variant="ghost" icon={<RefreshCw className={probingDrozer ? "spin" : ""} size={12} />} disabled={probingDrozer} onClick={() => void refreshDrozerEnv()}>重测环境</Button>
      </div>
    </div>

    <Panel className="audit-target-panel" title={<><FileCheck2 size={16} /> 目标应用选择与一键全面安全审计</>} action={drozerEnv && <span className="panel-summary">{drozerEnv.statusSummary}</span>}>
      <div className="audit-target-bar">
        <div className="audit-pkg-input">
          <Search size={14} />
          <input
            list="mobius-android-packages"
            value={packageInput}
            onChange={(event) => setPackageInput(event.target.value)}
            onKeyDown={(event) => { if (event.key === "Enter") void runFullAudit(); }}
            placeholder={loadingApps ? "正在读取设备已安装应用…" : "输入或选择包名（如 com.example.app）"}
            disabled={!androidReady || inspecting}
            spellCheck={false}
          />
          <datalist id="mobius-android-packages">
            {userApps.map((app) => <option key={app.packageName} value={app.packageName} />)}
            {installedApps.filter((app) => app.system).map((app) => <option key={app.packageName} value={app.packageName} />)}
          </datalist>
        </div>
        <Button icon={detectingForeground ? <LoaderCircle className="spin" size={14} /> : <Crosshair size={14} />} disabled={!androidReady || detectingForeground || inspecting} onClick={() => void detectForegroundAndAudit()}>读取前台应用并审计</Button>
        <Button variant="primary" icon={inspecting ? <LoaderCircle className="spin" size={14} /> : <Zap size={14} />} disabled={!androidReady || inspecting || !packageInput.trim()} onClick={() => void runFullAudit()}>一键全面审计</Button>
      </div>
      <div className="audit-options-row">
        <label className="check-row">
          <input type="checkbox" checked={probeProviders} onChange={(e) => setProbeProviders(e.target.checked)} />
          <span>自动对导出 ContentProvider 执行只读权限可达性实测（仅验证是否返回 SecurityException，不含注入载荷）</span>
        </label>
      </div>
      {userApps.length > 0 && <div className="audit-quick-apps">
        <span>第三方应用</span>
        {userApps.slice(0, 10).map((app) => (
          <button type="button" key={app.packageName} className={surface?.packageName === app.packageName ? "active" : ""} onClick={() => void runFullAudit(app.packageName)}>{app.packageName}</button>
        ))}
      </div>}
    </Panel>

    <Tabs value={subView} onChange={setSubView} options={[
      { id: "report", label: `全面检测结果${report ? ` (高危 ${report.highCount} · 中危 ${report.mediumCount})` : ""}` },
      { id: "tester", label: `组件暴露面与可视化测试${surface ? ` (${surface.components.length})` : ""}` },
      { id: "sandbox", label: "私有沙盒只读速查" },
    ]} />

    {subView === "sandbox" && <AndroidSandboxPanel device={activeDevice} packageName={packageInput} notify={notify} />}

    {subView === "report" && (report ? <AuditReportView report={report} /> : <Panel>
      <EmptyState
        icon={<ShieldCheck size={30} />}
        title="点击“读取前台应用并审计”或选择包名开始"
        detail="Mobius 会自动采集设备基线与 OWASP MASVS 12 项安全检测（debuggable、allowBackup、明文传输、targetSdk、APK 签名版本、四大组件暴露面、ContentProvider 只读权限实测与敏感权限核查），所有结果集中展示，方便直接截图留证。"
      />
    </Panel>)}

    {subView === "tester" && <>
      {surface && !!surface.warnings.length && <InlineNotice tone="warning" title="解析提示">{surface.warnings.join("；")}</InlineNotice>}
      <div className="debug-grid audit-split-grid">
        <Panel className="span-6" title={<><AppWindow size={16} /> 组件暴露面（点击载入右侧测试器）</>} action={surface && <span className="panel-summary">{filteredComponents.length} / {surface.components.length}</span>}>
          {!surface ? <EmptyState icon={<ShieldAlert size={28} />} title="请先选择应用执行审计" detail="审计完成后，所有导出 Activity / Service / Receiver / ContentProvider 会展示在这里，点击任意一行即可载入右侧测试器。" /> : <>
            <div className="component-toolbar">
              <Tabs value={compFilter} onChange={setCompFilter} options={[
                { id: "unprotected", label: `无权限 (${surface.unprotectedExported})` },
                { id: "exported", label: `全部导出 (${surface.exportedActivities + surface.exportedServices + surface.exportedReceivers + surface.exportedProviders})` },
                { id: "provider", label: `Provider (${surface.exportedProviders})` },
                { id: "all", label: `全部 (${surface.components.length})` },
              ]} />
              <div className="search-input small"><Search size={13} /><input value={compSearch} onChange={(event) => setCompSearch(event.target.value)} placeholder="筛选类名 / URI / Authority" /></div>
            </div>
            {filteredComponents.length ? <div className="component-list audit-component-list">
              {filteredComponents.map((comp, idx) => {
                const key = `${comp.kind}:${comp.name}`;
                const unprotected = comp.exported && !comp.permission && !comp.readPermission && !comp.writePermission;
                return <div key={`${key}-${idx}`} className={`component-row audit-comp-row ${selectedCompKey === key ? "selected" : ""}`} role="button" tabIndex={0} onClick={() => loadComponentIntoTester(comp)} onKeyDown={(e) => { if (e.key === "Enter") loadComponentIntoTester(comp); }}>
                  <div className="component-row-main">
                    <div className="component-row-head">
                      <StatusBadge tone={comp.kind === "provider" ? "purple" : comp.exported ? "warning" : "neutral"}>{comp.kind}</StatusBadge>
                      <code title={comp.name}>{comp.name.replace(`${surface.packageName}/`, "")}</code>
                      {unprotected ? <StatusBadge tone="danger">无权限导出</StatusBadge> : comp.exported ? <StatusBadge tone="info">需权限</StatusBadge> : <StatusBadge tone="neutral">内部</StatusBadge>}
                    </div>
                    {(comp.permission || comp.readPermission || comp.writePermission || comp.authorities || comp.schemes.length > 0 || comp.actions.length > 0) && <div className="component-row-meta">
                      {comp.authorities && <span>Authority：<code>{comp.authorities}</code></span>}
                      {comp.schemes.length > 0 && <span>URI：<code>{comp.schemes.join(", ")}</code></span>}
                      {comp.actions.length > 0 && <span>Action：<code>{comp.actions.slice(0, 2).join(", ")}{comp.actions.length > 2 ? ` +${comp.actions.length - 2}` : ""}</code></span>}
                      {comp.permission && <span>权限：<code>{comp.permission}</code></span>}
                      {comp.readPermission && <span>读权限：<code>{comp.readPermission}</code></span>}
                      {comp.writePermission && <span>写权限：<code>{comp.writePermission}</code></span>}
                    </div>}
                  </div>
                  <div className="component-row-actions">
                    <button type="button" className="copy-control" title="载入测试器" onClick={(e) => { e.stopPropagation(); loadComponentIntoTester(comp); }}><Play size={12} /></button>
                    <button type="button" className="copy-control" title="复制完整组件名" onClick={(e) => { e.stopPropagation(); void copyValue("组件名", comp.name); }}><Copy size={12} /></button>
                  </div>
                </div>;
              })}
            </div> : <EmptyState icon={<AppWindow size={24} />} title="当前筛选下无组件" detail="可切换到“全部导出”或“全部”查看其余组件。" />}
          </>}
        </Panel>

        <Panel className="span-6" title={<><TerminalSquare size={16} /> 可视化 Intent / Provider 测试器</>} action={<Button className="panel-copy-button" variant="ghost" icon={<Copy size={12} />} onClick={() => void copyValue("ADB 测试命令", commandPreview)}>复制命令</Button>}>
          <div className="audit-tester-body form-stack compact-form">
            <Tabs value={testKind} onChange={setTestKind} options={[
              { id: "activity", label: "启动 Activity" },
              { id: "service", label: "启动 Service" },
              { id: "broadcast", label: "发 Broadcast" },
              { id: "providerQuery", label: "查 Provider" },
            ]} />

            {testKind === "providerQuery" ? <>
              <Field label="Content URI" hint="例如 content://com.example.app.provider/items">
                <input value={testDataUri} onChange={(e) => setTestDataUri(e.target.value)} placeholder="content://authority/path" spellCheck={false} />
              </Field>
              <div className="field-row">
                <Field label="Projection（可选）"><input value={testProjection} onChange={(e) => setTestProjection(e.target.value)} placeholder="_id:name" spellCheck={false} /></Field>
                <Field label="Sort（可选）"><input value={testSort} onChange={(e) => setTestSort(e.target.value)} placeholder="_id DESC" spellCheck={false} /></Field>
              </div>
              <Field label="Where 筛选条件（可选）"><input value={testWhere} onChange={(e) => setTestWhere(e.target.value)} placeholder="status=1" spellCheck={false} /></Field>
            </> : <>
              <Field label="目标组件（package/class，隐式 Intent 可留空）">
                <input value={testComponent} onChange={(e) => setTestComponent(e.target.value)} placeholder="com.example.app/.TargetActivity" spellCheck={false} />
              </Field>
              <div className="field-row">
                <Field label="Action（可选）"><input value={testAction} onChange={(e) => setTestAction(e.target.value)} placeholder="android.intent.action.VIEW" spellCheck={false} /></Field>
                <Field label="Category（可选）"><input value={testCategory} onChange={(e) => setTestCategory(e.target.value)} placeholder="android.intent.category.BROWSABLE" spellCheck={false} /></Field>
              </div>
              <Field label="Data URI / DeepLink（可选）">
                <input value={testDataUri} onChange={(e) => setTestDataUri(e.target.value)} placeholder="myapp://open?url=https://example.com" spellCheck={false} />
              </Field>

              <div className="audit-extras-box">
                <div className="audit-extras-head">
                  <span className="field-label">Intent Extras（可选）</span>
                  <Button variant="ghost" icon={<Plus size={12} />} onClick={() => setTestExtras((prev) => [...prev, { kind: "string", key: "", value: "" }])}>添加参数</Button>
                </div>
                {testExtras.map((extra, idx) => (
                  <div className="audit-extra-row" key={idx}>
                    <select value={extra.kind} onChange={(e) => setTestExtras((prev) => prev.map((item, i) => i === idx ? { ...item, kind: e.target.value as AndroidIntentExtraKind } : item))}>
                      <option value="string">string (--es)</option>
                      <option value="int">int (--ei)</option>
                      <option value="bool">bool (--ez)</option>
                      <option value="long">long (--el)</option>
                      <option value="float">float (--ef)</option>
                    </select>
                    <input value={extra.key} onChange={(e) => setTestExtras((prev) => prev.map((item, i) => i === idx ? { ...item, key: e.target.value } : item))} placeholder="key" spellCheck={false} />
                    <input value={extra.value} onChange={(e) => setTestExtras((prev) => prev.map((item, i) => i === idx ? { ...item, value: e.target.value } : item))} placeholder="value" spellCheck={false} />
                    <button type="button" className="icon-button danger-icon" onClick={() => setTestExtras((prev) => prev.filter((_, i) => i !== idx))} title="删除参数"><Trash2 size={13} /></button>
                  </div>
                ))}
              </div>
            </>}

            <div className="command-preview">
              <span>实际执行命令预览</span>
              <code>{commandPreview}</code>
            </div>

            <div className="button-row">
              <Button variant="primary" icon={testing ? <LoaderCircle className="spin" size={14} /> : testKind === "providerQuery" ? <Database size={14} /> : testKind === "broadcast" ? <Radio size={14} /> : <Play size={14} />} disabled={!androidReady || testing} onClick={() => void runComponentTest()}>
                {testing ? "正在执行…" : testKind === "providerQuery" ? "查询 ContentProvider" : "发送到当前设备"}
              </Button>
            </div>

            {testResult && <div className="audit-test-result">
              <header>
                <div><StatusDot status={testResult.success ? "success" : "error"} /><strong>{testResult.success ? "执行完成" : "返回错误"}</strong><span>{testResult.at} · {testResult.durationMs} ms</span></div>
                <button type="button" className="icon-button" title="复制结果" onClick={() => void copyValue("测试输出", [testResult.stdout, testResult.stderr].filter(Boolean).join("\n"))}><Copy size={12} /></button>
              </header>
              {testResult.stdout && <pre>{testResult.stdout}</pre>}
              {testResult.stderr && <pre className="system-result-error">{testResult.stderr}</pre>}
            </div>}
          </div>
        </Panel>
      </div>
    </>}
  </div>;
}
