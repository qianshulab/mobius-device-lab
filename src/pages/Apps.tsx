import { AppWindow, ArchiveRestore, Box, Copy, Eraser, FileArchive, FileKey2, Fingerprint, FolderDown, FolderOpen, Info, KeyRound, LoaderCircle, PackageCheck, PackageOpen, Play, RefreshCw, Search, ShieldAlert, ShieldCheck, SlidersHorizontal, Smartphone, Square, TerminalSquare, Trash2, Upload, X } from "lucide-react";
import { DragEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Button, EmptyState, InlineNotice, Modal, Panel, StatusBadge, Tabs } from "../components/Ui";
import { chooseDirectory, choosePackageFile, packageSelectionFromFile } from "../lib/dialog";
import type { SelectedPackageFile } from "../lib/dialog";
import { api, runningInDesktop } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import { formatBytes, isMacPlatform } from "../lib/format";
import PackageDeepInsights from "../components/PackageDeepInsights";
import PackageExplorerPanel from "../components/PackageExplorerPanel";
import PackageDiffView from "../components/PackageDiffView";
import type { ActivityItem, Device, InstalledApp, IosAppCapabilities, IosPackageInstallerId, IosSshSession, PackageAnalysis, PackageComponent, PackageConfigSeverity, PackageProtectionAnalysis, PackageProtectionCategory, PackageProtectionConfidence, ToastMessage } from "../types";

type AppsView = "package" | "installed" | "diff";

const appsPageCache: {
  view?: AppsView;
  lastIntent?: AppsView;
  analysis?: PackageAnalysis;
  appSearch: string;
  installedByDevice: Map<string, InstalledApp[]>;
} = { appSearch: "", installedByDevice: new Map() };

interface AppsProps {
  activeDevice?: Device;
  iosSshReady?: boolean;
  iosSession?: IosSshSession;
  defaultExportDirectory?: string;
  initialView?: AppsView;
  onAuditAndroidPackage?: (packageName: string) => void;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
  record: (title: string, detail: string, status?: ActivityItem["status"]) => void;
}

interface InstallPlan {
  deviceId: string;
  deviceName: string;
  platform: "android" | "ios" | "harmony";
  packagePath: string;
  fileName: string;
  appName: string;
  packageName: string;
  method: "android" | "usb" | "ssh" | "hdc";
  iosSessionId?: string;
  iosInstallerId?: IosPackageInstallerId;
}

interface AndroidMutationPlan {
  action: "clearData" | "uninstall";
  deviceId: string;
  deviceName: string;
  packageName: string;
  appName: string;
}

function riskTone(risk?: string) {
  if (risk === "dangerous") return "danger" as const;
  if (risk === "sensitive") return "warning" as const;
  return "neutral" as const;
}

function PackageIcon({ analysis }: { analysis: PackageAnalysis }) {
  return analysis.iconDataUrl
    ? <img className="package-icon-image" src={analysis.iconDataUrl} alt={`${analysis.appName} 图标`} />
    : <span className={`package-icon-fallback ${analysis.platform}`}><PackageOpen size={30} /></span>;
}

function isCopyableValue(value?: string) {
  const normalized = value?.trim();
  return !!normalized && !["—", "未识别", "等待桌面版解析", "仅桌面版计算"].includes(normalized);
}

function CopyControl({ label, value, onCopy }: { label: string; value?: string; onCopy: (label: string, value: string) => void }) {
  const copyable = isCopyableValue(value);
  return <button type="button" className="copy-control" disabled={!copyable} title={copyable ? `复制${label}` : `${label}暂无可复制的真实值`} aria-label={copyable ? `复制${label}` : `${label}暂无可复制的真实值`} onClick={() => copyable && value && onCopy(label, value)}><Copy size={13} /></button>;
}

const protectionCategoryLabels: Record<PackageProtectionCategory, string> = {
  packer: "壳 / 打包器",
  protector: "应用加固",
  obfuscator: "混淆特征",
  other: "其他特征",
};

const protectionConfidenceLabels: Record<PackageProtectionConfidence, string> = {
  high: "高匹配",
  medium: "中匹配",
  low: "弱匹配",
};

function protectionStatusLabel(status: PackageProtectionAnalysis["status"]) {
  if (status === "detected") return "发现特征";
  if (status === "notDetected") return "未发现已知特征";
  return "无法确定";
}

function protectionTone(status: PackageProtectionAnalysis["status"]) {
  if (status === "detected") return "warning" as const;
  if (status === "notDetected") return "success" as const;
  return "neutral" as const;
}

function packageOsRange(analysis: PackageAnalysis) {
  if (analysis.platform === "ios") {
    return analysis.minOsVersion ? `MinimumOSVersion ${analysis.minOsVersion}` : undefined;
  }
  if (analysis.platform === "harmony") {
    if (!analysis.minOsVersion && !analysis.targetOsVersion) return undefined;
    return `API ${analysis.minOsVersion ?? "—"} → ${analysis.targetOsVersion ?? "—"}`;
  }
  if (!analysis.minOsVersion && !analysis.targetOsVersion) return undefined;
  return `minSdk ${analysis.minOsVersion ?? "—"} / targetSdk ${analysis.targetOsVersion ?? "—"}`;
}

function configSeverityTone(severity: PackageConfigSeverity) {
  if (severity === "danger") return "danger" as const;
  if (severity === "warning") return "warning" as const;
  if (severity === "safe") return "success" as const;
  return "neutral" as const;
}

function configSeverityLabel(severity: PackageConfigSeverity) {
  if (severity === "danger") return "高风险";
  if (severity === "warning") return "需关注";
  if (severity === "safe") return "安全";
  return "信息";
}

function androidComponentProbeCommand(packageName: string, component: PackageComponent): string | undefined {
  if (!packageName || packageName === "未识别") return undefined;
  const fullTarget = `${packageName}/${component.name}`;
  if (component.kind === "activity") return `adb shell am start -n ${fullTarget}`;
  if (component.kind === "service") return `adb shell am startservice -n ${fullTarget}`;
  if (component.kind === "receiver") {
    const action = component.actions?.[0];
    return action ? `adb shell am broadcast -a ${action} -n ${fullTarget}` : `adb shell am broadcast -n ${fullTarget}`;
  }
  if (component.kind === "provider") {
    const authority = component.authorities?.split(";")[0]?.trim();
    return authority ? `adb shell content query --uri content://${authority}/` : undefined;
  }
  return undefined;
}

export default function AppsPage({ activeDevice, iosSshReady = false, iosSession, defaultExportDirectory, initialView = "package", onAuditAndroidPackage, notify, record }: AppsProps) {
  const explicitViewChanged = appsPageCache.lastIntent !== undefined && appsPageCache.lastIntent !== initialView;
  const [view, setViewState] = useState<AppsView>(() => explicitViewChanged ? initialView : appsPageCache.view ?? initialView);
  const [analysis, setAnalysisState] = useState<PackageAnalysis | undefined>(() => appsPageCache.analysis);
  const [analyzing, setAnalyzing] = useState(false);
  const [installPlan, setInstallPlan] = useState<InstallPlan>();
  const [installing, setInstalling] = useState(false);
  const [installed, setInstalled] = useState<InstalledApp[]>(() => activeDevice ? appsPageCache.installedByDevice.get(activeDevice.id) ?? [] : []);
  const [installedLoading, setInstalledLoading] = useState(false);
  const [installedDeviceId, setInstalledDeviceId] = useState(activeDevice?.id ?? "");
  const [appSearch, setAppSearchState] = useState(appsPageCache.appSearch);
  const [appScope, setAppScope] = useState<"all" | "user" | "system">("all");
  const [componentFilter, setComponentFilter] = useState<"exported" | "all">("exported");
  const [componentSearch, setComponentSearch] = useState("");
  const [exporting, setExporting] = useState<string>();
  const [iosCapabilities, setIosCapabilities] = useState<IosAppCapabilities>();
  const [iosCapabilitiesLoading, setIosCapabilitiesLoading] = useState(false);
  const [iosCapabilitiesError, setIosCapabilitiesError] = useState<string>();
  const [iosInstallOverride, setIosInstallOverride] = useState<"usb" | "ssh">();
  const [androidActionBusy, setAndroidActionBusy] = useState<string>();
  const [androidMutationPlan, setAndroidMutationPlan] = useState<AndroidMutationPlan>();
  const [androidMutationBusy, setAndroidMutationBusy] = useState(false);
  const [harmonyUninstallTarget, setHarmonyUninstallTarget] = useState<{ deviceId: string; deviceName: string; bundleName: string }>();
  const [harmonyUninstallBusy, setHarmonyUninstallBusy] = useState(false);
  const [lastExportedPath, setLastExportedPath] = useState<string>();
  const macPlatform = useMemo(isMacPlatform, []);

  const androidReady = activeDevice?.platform === "android" && activeDevice.state === "online";
  const harmonyReady = activeDevice?.platform === "harmony" && activeDevice.state === "online";
  const iosSshVerified = !!activeDevice?.jailbroken || !!iosSession?.jailbreakConfirmed || iosSshReady;
  const iosRootReady = iosSshVerified && iosSession?.connected && iosSession.remoteUid === 0;
  const iosUsbInstallReady = activeDevice?.platform === "ios" && activeDevice.state === "online" && activeDevice.transport === "usbmux" && activeDevice.connectionSource !== "manual";
  const iosSshInstallReady = !!iosRootReady && !!iosCapabilities?.installers.length;
  const iosInstallMethod = iosInstallOverride === "usb" && iosUsbInstallReady ? "usb" : iosInstallOverride === "ssh" && iosSshInstallReady ? "ssh" : iosUsbInstallReady ? "usb" : "ssh";
  const activeDeviceIdRef = useRef(activeDevice?.id);
  const installedRequestRef = useRef(0);
  const analysisRequestRef = useRef(0);
  activeDeviceIdRef.current = activeDevice?.id;
  const setView = (next: AppsView) => { appsPageCache.view = next; setViewState(next); };
  const setAnalysis = (next: PackageAnalysis | undefined) => { appsPageCache.analysis = next; setAnalysisState(next); };
  const setAppSearch = (next: string) => { appsPageCache.appSearch = next; setAppSearchState(next); };

  useEffect(() => {
    appsPageCache.lastIntent = initialView;
    appsPageCache.view = view;
  }, [initialView, view]);

  useEffect(() => () => { analysisRequestRef.current += 1; }, []);

  useEffect(() => {
    setIosInstallOverride(undefined);
  }, [activeDevice?.id]);

  useEffect(() => {
    let cancelled = false;
    if (activeDevice?.platform !== "ios" || !iosRootReady || !iosSession) {
      setIosCapabilities(undefined);
      setIosCapabilitiesError(undefined);
      setIosCapabilitiesLoading(false);
      return;
    }
    setIosCapabilitiesLoading(true);
    setIosCapabilitiesError(undefined);
    void api.iosAppCapabilities(iosSession.sessionId)
      .then((result) => { if (!cancelled) setIosCapabilities(result); })
      .catch((error) => { if (!cancelled) setIosCapabilitiesError(error instanceof Error ? error.message : String(error)); })
      .finally(() => { if (!cancelled) setIosCapabilitiesLoading(false); });
    return () => { cancelled = true; };
  }, [activeDevice?.platform, iosRootReady, iosSession]);

  const loadInstalled = useCallback(async () => {
    const requestDevice = activeDevice;
    const requestNumber = ++installedRequestRef.current;
    const canReadIos = requestDevice?.platform === "ios" && !!iosRootReady && !!iosSession;
    if ((!androidReady && !canReadIos && !harmonyReady) || !requestDevice) {
      setInstalledDeviceId(requestDevice?.id ?? "");
      setInstalled([]);
      setInstalledLoading(false);
      return;
    }
    const requestDeviceId = requestDevice.id;
    const cached = appsPageCache.installedByDevice.get(requestDeviceId);
    setInstalledDeviceId(requestDeviceId);
    setInstalled(cached ?? []);
    setInstalledLoading(true);
    try {
      let result: InstalledApp[];
      if (requestDevice.platform === "ios" && iosSession) {
        const apps = await api.iosInstalledApps(iosSession.sessionId, "all", 300);
        result = apps.map((app) => ({
          packageName: app.bundleId,
          appName: app.displayName,
          versionName: app.versionName,
          versionCode: app.buildVersion,
          system: app.system,
          paths: [app.appPath],
        }));
      } else if (requestDevice.platform === "harmony") {
        const apps = await api.listHarmonyInstalledApps(requestDeviceId);
        result = apps.map((app) => ({
          packageName: app.bundleName,
          system: app.bundleName.startsWith("com.huawei.") || app.bundleName.startsWith("com.ohos."),
        }));
      } else {
        result = await api.installedApps(requestDeviceId);
      }
      appsPageCache.installedByDevice.set(requestDeviceId, result);
      if (activeDeviceIdRef.current !== requestDeviceId || installedRequestRef.current !== requestNumber) return;
      setInstalledDeviceId(requestDeviceId);
      setInstalled(result);
    } catch (error) {
      if (activeDeviceIdRef.current !== requestDeviceId || installedRequestRef.current !== requestNumber) return;
      notify("error", "无法读取应用列表", error instanceof Error ? error.message : String(error));
    } finally {
      if (activeDeviceIdRef.current === requestDeviceId && installedRequestRef.current === requestNumber) setInstalledLoading(false);
    }
  }, [activeDevice, androidReady, harmonyReady, iosRootReady, iosSession, notify]);

  useEffect(() => {
    if (view === "installed") {
      void loadInstalled();
      return;
    }
    installedRequestRef.current += 1;
    setInstalledLoading(false);
  }, [loadInstalled, view]);

  const analyzeSelection = useCallback(async (selection: SelectedPackageFile | null) => {
    if (!selection) return;
    if (installing) {
      notify("warning", "正在安装应用", "请等待当前安装结束后再切换应用包。");
      return;
    }
    if (!/\.(apk|ipa|hap|hsp|app)$/i.test(selection.name)) {
      notify("error", "不支持的文件", "请选择扩展名为 .apk、.ipa、.hap、.hsp 或 .app 的移动应用包。");
      return;
    }
    const requestNumber = ++analysisRequestRef.current;
    setInstallPlan(undefined);
    setAnalysis(undefined);
    setView("package");
    setAnalyzing(true);
    try {
      const result = await api.analyzePackage(selection);
      if (analysisRequestRef.current !== requestNumber) return;
      setAnalysis(result);
      notify("success", "应用包解析完成", `${result.appName} · ${result.packageName}`);
      record("解析移动应用包", `${result.fileName} · MD5 ${result.md5}`);
    } catch (error) {
      if (analysisRequestRef.current !== requestNumber) return;
      notify("error", "无法解析应用包", error instanceof Error ? error.message : String(error));
    } finally {
      if (analysisRequestRef.current === requestNumber) setAnalyzing(false);
    }
  }, [installing, notify, record]);

  const chooseAndAnalyze = async () => analyzeSelection(await choosePackageFile());

  const dropPackage = (event: DragEvent<HTMLButtonElement>) => {
    event.preventDefault();
    const file = event.dataTransfer.files?.[0];
    if (file) void analyzeSelection(packageSelectionFromFile(file));
  };

  useEffect(() => {
    if (!runningInDesktop()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void import("@tauri-apps/api/webview")
      .then(({ getCurrentWebview }) => getCurrentWebview().onDragDropEvent((event) => {
        if (event.payload.type !== "drop") return;
        const path = event.payload.paths.find((candidate) => /\.(apk|ipa|hap|hsp|app)$/i.test(candidate));
        if (path) void analyzeSelection({ path, name: path.split(/[\\/]/).pop() ?? path });
      }))
      .then((release) => { if (disposed) release(); else unlisten = release; })
      .catch(() => undefined);
    return () => { disposed = true; unlisten?.(); };
  }, [analyzeSelection]);

  const canInstall = !!analysis && !analyzing && !installing && !analysis.previewOnly && !!activeDevice && activeDevice.state === "online" && analysis.platform === activeDevice.platform && (analysis.platform === "android" || analysis.platform === "harmony" || iosUsbInstallReady || iosSshInstallReady);

  const prepareInstall = () => {
    if (!analysis || !activeDevice || !canInstall || analyzing) return;
    const method = analysis.platform === "android" ? "android" : analysis.platform === "harmony" ? "hdc" : iosInstallMethod;
    setInstallPlan({
      deviceId: activeDevice.id,
      deviceName: activeDevice.name,
      platform: analysis.platform,
      packagePath: analysis.path,
      fileName: analysis.fileName,
      appName: analysis.appName,
      packageName: analysis.packageName,
      method,
      iosSessionId: method === "ssh" ? iosSession?.sessionId : undefined,
      iosInstallerId: method === "ssh" ? iosCapabilities?.preferredInstaller?.id : undefined,
    });
  };

  const install = async () => {
    const plan = installPlan;
    if (!plan) return;
    const targetChanged = !activeDevice
      || activeDevice.id !== plan.deviceId
      || activeDevice.state !== "online"
      || analysis?.path !== plan.packagePath
      || analysis.platform !== plan.platform
      || (plan.method === "ssh" && iosSession?.sessionId !== plan.iosSessionId);
    if (targetChanged) {
      setInstallPlan(undefined);
      notify("warning", "安装已取消", "确认期间当前设备、SSH 会话或应用包已变化；请在新目标上重新确认。");
      return;
    }
    if (plan.platform === "ios" && plan.method === "ssh" && !plan.iosSessionId) {
      notify("error", "设备端 IPA 安装器不可用", "请先建立 Root SSH 会话，并确认测试机已自行安装 appinst 或 IPA Installer Console。");
      return;
    }
    setInstalling(true);
    try {
      const result = plan.platform === "ios" && plan.method === "ssh" && plan.iosSessionId
        ? await api.installIosPackageSsh(plan.iosSessionId, plan.packagePath, plan.iosInstallerId)
        : await api.installPackage(plan.deviceId, plan.platform, plan.packagePath);
      if (!result.success) throw new Error(result.message);
      notify("success", "应用安装完成", `${plan.appName} → ${plan.deviceName}`);
      record("安装移动应用", `${plan.fileName} → ${plan.deviceName}`);
      setInstallPlan(undefined);
      if (plan.platform === "android" || plan.platform === "harmony" || iosRootReady) await loadInstalled();
    } catch (error) { notify("error", "应用安装失败", error instanceof Error ? error.message : String(error)); }
    finally { setInstalling(false); }
  };

  const exportApp = async (app: InstalledApp) => {
    if (!activeDevice) return;
    const destination = defaultExportDirectory?.trim() || await chooseDirectory(`导出 ${app.packageName}`);
    if (!destination) return;
    setExporting(app.packageName);
    try {
      const result = activeDevice.platform === "ios"
        ? iosSession && app.paths?.[0]
          ? await api.exportIosAppBundle(iosSession.sessionId, app.packageName, app.paths[0], destination)
          : undefined
        : await api.exportAndroidPackage(activeDevice.id, app.packageName, destination);
      if (!result) throw new Error("iOS .app 导出需要已验证的 Root SSH 会话和有效应用路径。");
      if (!result.success) throw new Error(result.message);
      const primaryPath = "localPath" in result ? result.localPath : result.files?.[0] || destination;
      const files = "localPath" in result ? result.localPath : result.files?.join("、") || destination;
      setLastExportedPath(primaryPath);
      notify("success", activeDevice.platform === "ios" ? ".app 分析归档已导出" : "安装包已导出", files);
      record(activeDevice.platform === "ios" ? "导出 iOS .app 分析归档" : "导出 Android 安装包", `${app.packageName} → ${destination}`);
    } catch (error) { notify("error", "导出失败", error instanceof Error ? error.message : String(error)); }
    finally { setExporting(undefined); }
  };

  const revealLocalFile = async (targetPath: string) => {
    try {
      await api.revealLocalPath(targetPath);
    } catch (error) {
      notify("error", "无法打开本机位置", error instanceof Error ? error.message : String(error));
    }
  };

  const confirmHarmonyUninstall = async () => {
    const plan = harmonyUninstallTarget;
    if (!plan || harmonyUninstallBusy) return;
    if (!activeDevice || activeDevice.id !== plan.deviceId || activeDevice.platform !== "harmony" || activeDevice.state !== "online") {
      setHarmonyUninstallTarget(undefined);
      notify("warning", "卸载已取消", "目标设备状态已变化，请重新确认。");
      return;
    }
    setHarmonyUninstallBusy(true);
    try {
      const res = await api.uninstallHarmonyApp(plan.deviceId, plan.bundleName);
      if (!res.success) throw new Error(res.message);
      notify("success", "鸿蒙应用已卸载", `${plan.bundleName} · ${plan.deviceName}`);
      record("卸载 HarmonyOS 应用", `${plan.bundleName} → ${plan.deviceName}`);
      setHarmonyUninstallTarget(undefined);
      await loadInstalled();
    } catch (error) {
      notify("error", "鸿蒙应用卸载失败", error instanceof Error ? error.message : String(error));
    } finally {
      setHarmonyUninstallBusy(false);
    }
  };

  const copyValue = useCallback(async (label: string, value: string) => {
    try {
      await writeClipboardText(value);
      notify("success", `${label}已复制`, value.length > 120 ? `已写入 ${value.length} 个字符` : value);
    } catch (error) {
      notify("error", "复制失败", error instanceof Error ? error.message : String(error));
    }
  }, [notify]);

  const runAndroidQuickAction = async (app: InstalledApp, action: "launch" | "forceStop") => {
    const target = activeDevice;
    if (!target || target.platform !== "android" || target.state !== "online" || androidActionBusy) return;
    const busyKey = `${target.id}:${app.packageName}:${action}`;
    setAndroidActionBusy(busyKey);
    try {
      const result = action === "launch"
        ? await api.launchAndroidApp(target.id, app.packageName)
        : await api.forceStopAndroidApp(target.id, app.packageName);
      if (!result.success || result.serial !== target.id || result.packageName !== app.packageName || result.action !== action) {
        throw new Error("设备返回的应用操作结果与已锁定目标不一致。");
      }
      const title = action === "launch" ? "应用已启动" : "应用已停止";
      notify("success", title, `${app.appName ?? app.packageName} · ${target.name}`);
      record(title, `${app.packageName} → ${target.name}`);
    } catch (error) {
      notify("error", action === "launch" ? "启动失败" : "停止失败", error instanceof Error ? error.message : String(error));
    } finally {
      setAndroidActionBusy((current) => current === busyKey ? undefined : current);
    }
  };

  const prepareAndroidMutation = (app: InstalledApp, action: AndroidMutationPlan["action"]) => {
    const target = activeDevice;
    if (!target || target.platform !== "android" || target.state !== "online" || app.system) return;
    setAndroidMutationPlan({
      action,
      deviceId: target.id,
      deviceName: target.name,
      packageName: app.packageName,
      appName: app.appName ?? app.packageName,
    });
  };

  const handleAndroidMoreAction = (app: InstalledApp, action: string) => {
    if (action === "clearData") prepareAndroidMutation(app, "clearData");
    else if (action === "uninstall") prepareAndroidMutation(app, "uninstall");
  };

  const confirmAndroidMutation = async () => {
    const plan = androidMutationPlan;
    if (!plan || androidMutationBusy) return;
    const cachedTarget = appsPageCache.installedByDevice.get(plan.deviceId)?.find((app) => app.packageName === plan.packageName);
    if (!activeDevice || activeDevice.id !== plan.deviceId || activeDevice.platform !== "android" || activeDevice.state !== "online" || !cachedTarget || cachedTarget.system) {
      setAndroidMutationPlan(undefined);
      notify("warning", "操作已取消", "确认期间设备、应用清单或系统应用状态已变化，请在当前目标上重新确认。");
      return;
    }
    setAndroidMutationBusy(true);
    const expectedAction = plan.action;
    try {
      const result = plan.action === "clearData"
        ? await api.clearAndroidAppData(plan.deviceId, plan.packageName)
        : await api.uninstallAndroidApp(plan.deviceId, plan.packageName);
      if (!result.success || result.serial !== plan.deviceId || result.packageName !== plan.packageName || result.action !== expectedAction) {
        throw new Error("设备返回的应用操作结果与已锁定目标不一致。");
      }
      const title = plan.action === "clearData" ? "应用数据已清除" : "应用已卸载";
      notify("success", title, `${plan.appName} · ${plan.deviceName}`);
      record(title, `${plan.packageName} → ${plan.deviceName}`);
      setAndroidMutationPlan(undefined);
      await loadInstalled();
    } catch (error) {
      notify("error", plan.action === "clearData" ? "清除数据失败" : "卸载失败", error instanceof Error ? error.message : String(error));
    } finally {
      setAndroidMutationBusy(false);
    }
  };

  const visibleInstalled = installedDeviceId === activeDevice?.id ? installed : [];
  const visibleInstalledLoading = installedDeviceId === activeDevice?.id && installedLoading;
  const userAppCount = useMemo(() => visibleInstalled.filter((app) => !app.system).length, [visibleInstalled]);
  const systemAppCount = useMemo(() => visibleInstalled.filter((app) => !!app.system).length, [visibleInstalled]);
  const filteredApps = useMemo(() => visibleInstalled.filter((app) => {
    if (appScope === "user" && app.system) return false;
    if (appScope === "system" && !app.system) return false;
    return `${app.appName ?? ""} ${app.packageName}`.toLowerCase().includes(appSearch.toLowerCase());
  }), [visibleInstalled, appScope, appSearch]);
  const allComponents = analysis?.components ?? [];
  const exportedComponentCount = useMemo(() => allComponents.filter((item) => item.exported === true).length, [allComponents]);
  const filteredComponents = useMemo(() => allComponents.filter((item) => {
    if (componentFilter === "exported" && item.exported !== true) return false;
    const query = componentSearch.trim().toLowerCase();
    if (!query) return true;
    return `${item.kind} ${item.name} ${item.permission ?? ""} ${item.authorities ?? ""} ${(item.actions ?? []).join(" ")} ${(item.schemes ?? []).join(" ")}`.toLowerCase().includes(query);
  }), [allComponents, componentFilter, componentSearch]);
  const installedReady = androidReady || !!iosRootReady || harmonyReady;
  const protection: PackageProtectionAnalysis | undefined = analysis?.platform === "android"
    ? analysis.protection ?? {
      status: "inconclusive",
      engine: "加固特征引擎",
      findings: [],
      warnings: ["解析结果未包含加固特征扫描数据。"],
    }
    : undefined;
  const osRange = analysis ? packageOsRange(analysis) : undefined;

  const copyAnalysisSummary = () => {
    if (!analysis) return;
    const platformLabel = analysis.platform === "android"
      ? "Android APK"
      : analysis.platform === "ios"
        ? "iOS IPA"
        : `HarmonyOS ${analysis.packageFormat ?? "HAP"}`;
    const lines = [
      `应用名称：${analysis.appName}`,
      `包名 / Bundle ID：${analysis.packageName}`,
      `版本名：${analysis.versionName ?? "—"}`,
      `Build：${analysis.versionCode ?? "—"}`,
      `平台：${platformLabel}`,
      `系统范围：${osRange ?? "—"}`,
      `ABI / 架构：${analysis.architectures.join(", ") || "未识别"}`,
      `可调试：${analysis.debuggable === undefined ? "未知" : analysis.debuggable ? "是" : "否"}`,
      `文件名：${analysis.fileName}`,
      `本机路径：${analysis.path}`,
      `文件大小：${formatBytes(analysis.fileSize)} (${analysis.fileSize} bytes)`,
      `MD5：${analysis.md5}`,
      analysis.sha256 ? `SHA-256：${analysis.sha256}` : undefined,
      analysis.signature?.scheme ? `签名方案：${analysis.signature.scheme}` : undefined,
      analysis.signature?.subject ? `证书主体：${analysis.signature.subject}` : undefined,
      analysis.signature?.sha256 ? `证书 SHA-256：${analysis.signature.sha256}` : undefined,
      analysis.signature?.sha1 ? `证书 SHA-1：${analysis.signature.sha1}` : undefined,
      analysis.signature?.md5 ? `证书 MD5：${analysis.signature.md5}` : undefined,
      ...(analysis.configs?.map((item) => `配置 [${item.key}]：${item.value}${item.detail ? ` (${item.detail})` : ""}`) ?? []),
      protection ? `加固特征：${protectionStatusLabel(protection.status)}` : undefined,
      `元数据来源：${analysis.source ?? "内置解析"}${analysis.fallbackUsed ? "（降级解析）" : ""}`,
    ].filter((line): line is string => Boolean(line));
    void copyValue("应用摘要", lines.join("\n"));
  };

  const copySignatureSummary = () => {
    const sig = analysis?.signature;
    if (!sig) return;
    const lines = [
      sig.scheme ? `签名方案：${sig.scheme}` : undefined,
      sig.subject ? `主体 (Subject)：${sig.subject}` : undefined,
      sig.issuer ? `签发者 (Issuer)：${sig.issuer}` : undefined,
      sig.serialNumber ? `序列号：${sig.serialNumber}` : undefined,
      sig.sha256 ? `SHA-256：${sig.sha256}` : undefined,
      sig.sha1 ? `SHA-1：${sig.sha1}` : undefined,
      sig.md5 ? `MD5：${sig.md5}` : undefined,
      sig.validFrom || sig.validUntil ? `有效期：${sig.validFrom ?? "—"} → ${sig.validUntil ?? "—"}` : undefined,
      sig.signatureAlgorithm ? `签名算法：${sig.signatureAlgorithm}` : undefined,
      sig.publicKeyAlgorithm ? `公钥算法：${sig.publicKeyAlgorithm}` : undefined,
      sig.profileType ? `Profile 类型：${sig.profileType}` : undefined,
      sig.distributionType ? `分发类型：${sig.distributionType}` : undefined,
      sig.apl ? `权限等级 (APL)：${sig.apl}` : undefined,
      sig.developerId ? `Developer ID：${sig.developerId}` : undefined,
      sig.allowedAcls?.length ? `Allowed ACLs：${sig.allowedAcls.join(", ")}` : undefined,
    ].filter((line): line is string => Boolean(line));
    void copyValue("签名信息", lines.join("\n"));
  };

  const copyConfigsSummary = () => {
    if (!analysis?.configs?.length) return;
    const text = analysis.configs.map((item) => `[${configSeverityLabel(item.severity)}] ${item.label} (${item.key}): ${item.value}${item.detail ? `\n  ${item.detail}` : ""}`).join("\n");
    void copyValue("安全与清单配置", text);
  };

  const copyAllPermissions = () => {
    if (!analysis?.permissions.length) return;
    const text = analysis.permissions.map((permission, index) => [
      `${index + 1}. ${permission.label ?? permission.name}`,
      `   ${permission.name}`,
      `   关注级别：${permission.risk === "dangerous" ? "高关注" : permission.risk === "sensitive" ? "敏感" : "常规"}`,
      permission.usageDescription ? `   用途说明：${permission.usageDescription}` : undefined,
    ].filter(Boolean).join("\n")).join("\n\n");
    void copyValue("全部权限", text);
  };

  const copyProtectionResult = () => {
    if (!protection) return;
    const findings = protection.findings.flatMap((finding, index) => [
      `${index + 1}. ${finding.name}${finding.vendor ? ` · ${finding.vendor}` : ""}`,
      `   类型：${protectionCategoryLabels[finding.category]} · 置信度：${protectionConfidenceLabels[finding.confidence]}`,
      ...finding.evidence.map((item) => `   依据：${item}`),
    ]);
    const lines = [
      "APK 加固特征识别（启发式）",
      `结论：${protectionStatusLabel(protection.status)}`,
      `引擎：${protection.engine}${protection.engineVersion ? ` ${protection.engineVersion}` : ""}`,
      protection.signatureSetVersion ? `特征库：${protection.signatureSetVersion}` : undefined,
      protection.scannedEntries === undefined ? undefined : `APK 归档条目：${protection.scannedEntries}`,
      ...findings,
      ...protection.warnings.map((warning) => `警告：${warning}`),
      "说明：结果仅表示是否匹配已知特征，不等同于确证应用已加固或未加固。",
    ].filter((line): line is string => Boolean(line));
    void copyValue("加固识别结果", lines.join("\n"));
  };

  const installBlockedReason = analysis?.previewOnly
    ? "浏览器预览只验证选择和摘要；请打开桌面应用完成真实解析与安装。"
    : !activeDevice
      ? "选择在线设备后可安装（鸿蒙包需已连接 hdc 设备）。"
      : analysis?.platform !== activeDevice.platform
        ? "包格式与当前设备平台不匹配。"
        : analysis?.platform === "ios" && iosCapabilitiesLoading && !iosUsbInstallReady
          ? "正在自动探测设备端 IPA 安装能力…"
          : analysis?.platform === "ios" && !iosUsbInstallReady && !iosRootReady
            ? "局域网 iOS 请先在“文件”页建立 Root SSH 会话；USB iOS 也可直接使用 ideviceinstaller。"
            : analysis?.platform === "ios" && !iosUsbInstallReady && !iosSshInstallReady
              ? "测试机未检测到受支持的 appinst / IPA Installer Console；Mobius 不会自动安装设备工具。"
              : "设备当前不在线。";

  return (
    <div className="page apps-page">
      <div className="page-heading">
        <div><span className="eyebrow">APPLICATION WORKBENCH</span><h1>应用</h1><p>APK / IPA / 鸿蒙 HAP·HSP·APP 静态深度体检、checksec、框架指纹、URL 扫描、双包 Diff 与设备安装。</p></div>
        <Button variant="primary" icon={analyzing ? <LoaderCircle className="spin" size={15} /> : <PackageOpen size={15} />} disabled={analyzing || installing} onClick={chooseAndAnalyze}>{analyzing ? "正在解析…" : "选择 APK / IPA / HAP"}</Button>
      </div>
      <Tabs value={view} onChange={setView} options={[{ id: "package", label: "本地包深度解析" }, { id: "diff", label: "双包对比 (Diff)" }, { id: "installed", label: "设备应用与导出" }]} />
      {!runningInDesktop() && <InlineNotice tone="info" title="当前是浏览器界面预览">可以真实选择本机 APK/IPA/HAP，并计算文件摘要；完整清单、签名与配置解析只在 Mobius 桌面应用中执行。</InlineNotice>}
      {activeDevice?.platform === "ios" && iosRootReady && <div className="ios-app-capability-strip">
        <span><StatusBadge tone="success">ROOT SSH</StatusBadge> {iosSession?.mode === "usb" ? "USB 直连" : "LAN SSH"}</span>
        <span><StatusBadge tone={iosCapabilities?.installers.length ? "success" : iosCapabilitiesLoading ? "neutral" : "warning"}>{iosCapabilitiesLoading ? "探测中" : iosCapabilities?.preferredInstaller?.name ?? "无设备安装器"}</StatusBadge> IPA</span>
        <span><StatusBadge tone={iosCapabilities?.listingAvailable ? "success" : "warning"}>{iosCapabilities?.listingAvailable ? "可用" : "待检测"}</StatusBadge> 应用清单</span>
        <span><StatusBadge tone={iosCapabilities?.exportAvailable ? "success" : "warning"}>{iosCapabilities?.exportAvailable ? "可用" : "待检测"}</StatusBadge> .app 导出</span>
      </div>}
      {activeDevice?.platform === "ios" && iosCapabilitiesError && <InlineNotice tone="warning" title="iOS 应用能力探测失败">{iosCapabilitiesError}</InlineNotice>}

      {view === "package" && (analysis ? <div className="package-layout">
        <Panel className="package-summary span-5">
          <div className="package-identity"><PackageIcon analysis={analysis} /><div><span className="eyebrow">{analysis.platform === "android" ? "ANDROID APK" : analysis.platform === "ios" ? "IOS IPA" : `HARMONYOS ${analysis.packageFormat ?? "HAP"}`}</span><div className="package-title-line"><h2>{analysis.appName}</h2><CopyControl label="应用名称" value={analysis.appName} onCopy={copyValue} /></div><div className="package-id-line"><code>{analysis.packageName}</code><CopyControl label="包名" value={analysis.packageName} onCopy={copyValue} /></div><div className="badge-row"><StatusBadge tone={analysis.platform === "android" ? "success" : analysis.platform === "ios" ? "info" : "purple"}>{analysis.packageFormat ?? analysis.platform.toUpperCase()}</StatusBadge>{analysis.debuggable && <StatusBadge tone="danger">DEBUGGABLE</StatusBadge>}{analysis.signature?.schemes?.length ? <StatusBadge tone="info">{analysis.signature.schemes.join(" · ")}</StatusBadge> : null}{protection && <StatusBadge tone={protectionTone(protection.status)}>{protectionStatusLabel(protection.status)}</StatusBadge>}</div></div></div>
          <div className="package-facts">
            <div><span className="fact-label"><span>版本名</span><CopyControl label="版本名" value={analysis.versionName} onCopy={copyValue} /></span><strong>{analysis.versionName ?? "—"}</strong><small>应用展示版本</small></div>
            <div><span className="fact-label"><span>Build</span><CopyControl label="Build" value={analysis.versionCode} onCopy={copyValue} /></span><strong>{analysis.versionCode ?? "—"}</strong><small>内部构建版本</small></div>
            <div><span className="fact-label"><span>系统范围</span><CopyControl label="系统范围" value={osRange} onCopy={copyValue} /></span><strong>{analysis.platform === "android" || analysis.platform === "harmony" ? `${analysis.minOsVersion ?? "—"} → ${analysis.targetOsVersion ?? "—"}` : analysis.minOsVersion ?? "—"}</strong><small>{analysis.platform === "android" ? "minSdk → targetSdk" : analysis.platform === "harmony" ? "minAPI → targetAPI" : "MinimumOSVersion"}</small></div>
            <div><span className="fact-label"><span>文件大小</span><CopyControl label="文件大小" value={`${formatBytes(analysis.fileSize)} (${analysis.fileSize} bytes)`} onCopy={copyValue} /></span><strong>{formatBytes(analysis.fileSize)}</strong><small>{analysis.fileSize.toLocaleString()} bytes</small></div>
            <div><span className="fact-label"><span>ABI / 架构</span><CopyControl label="ABI / 架构" value={analysis.architectures.join(", ")} onCopy={copyValue} /></span><strong>{analysis.architectures.join(" · ") || "未识别"}</strong><small>{analysis.architectures.length} 种 ABI</small></div>
          </div>
          <div className="package-file-details"><div><span>文件名</span><code title={analysis.fileName}>{analysis.fileName}</code><CopyControl label="文件名" value={analysis.fileName} onCopy={copyValue} /></div><div><span>本机路径</span><code title={analysis.path}>{analysis.path}</code><CopyControl label="本机路径" value={analysis.path} onCopy={copyValue} />{runningInDesktop() && !analysis.previewOnly && <button type="button" className="copy-control" title={macPlatform ? "在访达中显示" : "在资源管理器中定位"} aria-label="在文件管理器中定位" onClick={() => void revealLocalFile(analysis.path)}><FolderOpen size={13} /></button>}</div></div>
          <div className="hash-stack">
            <div className="hash-block"><Fingerprint size={16} /><span><small>MD5</small><code>{analysis.md5}</code></span><CopyControl label="MD5" value={analysis.md5} onCopy={copyValue} /></div>
            {analysis.sha256 && <div className="hash-block"><Fingerprint size={16} /><span><small>SHA-256</small><code>{analysis.sha256}</code></span><CopyControl label="SHA-256" value={analysis.sha256} onCopy={copyValue} /></div>}
          </div>
          {analysis.platform === "ios" && iosUsbInstallReady && iosSshInstallReady && <label className="ios-install-method"><span>安装通道</span><select value={iosInstallMethod} onChange={(event) => setIosInstallOverride(event.target.value as "usb" | "ssh")}><option value="usb">USB · ideviceinstaller（默认）</option><option value="ssh">SSH · {iosCapabilities?.preferredInstaller?.name}</option></select></label>}
          {analysis.platform === "ios" && canInstall && !(iosUsbInstallReady && iosSshInstallReady) && <div className="ios-install-auto"><StatusBadge tone="info">AUTO</StatusBadge><span>{iosInstallMethod === "usb" ? "USB · ideviceinstaller" : `SSH · ${iosCapabilities?.preferredInstaller?.name ?? "设备安装器"}`}</span></div>}
          <div className="package-actions"><Button variant="primary" icon={<Upload size={15} />} disabled={!canInstall} onClick={prepareInstall}>安装到当前设备</Button><Button icon={<Copy size={15} />} onClick={copyAnalysisSummary}>复制全部摘要</Button><Button icon={<PackageOpen size={15} />} disabled={analyzing || installing} onClick={chooseAndAnalyze}>换一个包</Button></div>
          {!canInstall && <p className="capability-note"><Info size={14} /> {installBlockedReason}</p>}
        </Panel>
        <div className="package-detail-stack span-7">
          {analysis.signature && <Panel title={<><FileKey2 size={17} /> 签名证书与指纹</>} action={<div className="panel-action-cluster">{analysis.signature.selfSigned && <StatusBadge tone="neutral">自签名</StatusBadge>}{analysis.signature.profileType && <StatusBadge tone={analysis.signature.profileType === "debug" ? "danger" : "success"}>{analysis.signature.profileType.toUpperCase()}</StatusBadge>}<Button className="panel-copy-button" variant="ghost" icon={<Copy size={13} />} onClick={copySignatureSummary}>复制签名</Button></div>}>
            <div className="signature-grid">
              {analysis.signature.scheme && <div><span>签名方案</span><code>{analysis.signature.scheme}</code><CopyControl label="签名方案" value={analysis.signature.scheme} onCopy={copyValue} /></div>}
              {analysis.signature.sha256 && <div><span>SHA-256</span><code>{analysis.signature.sha256}</code><CopyControl label="证书 SHA-256" value={analysis.signature.sha256} onCopy={copyValue} /></div>}
              {analysis.signature.sha1 && <div><span>SHA-1</span><code>{analysis.signature.sha1}</code><CopyControl label="证书 SHA-1" value={analysis.signature.sha1} onCopy={copyValue} /></div>}
              {analysis.signature.md5 && <div><span>MD5</span><code>{analysis.signature.md5}</code><CopyControl label="证书 MD5" value={analysis.signature.md5} onCopy={copyValue} /></div>}
              {analysis.signature.subject && <div><span>主体</span><code>{analysis.signature.subject}</code><CopyControl label="证书主体" value={analysis.signature.subject} onCopy={copyValue} /></div>}
              {analysis.signature.issuer && <div><span>签发者</span><code>{analysis.signature.issuer}</code><CopyControl label="证书签发者" value={analysis.signature.issuer} onCopy={copyValue} /></div>}
              {analysis.signature.serialNumber && <div><span>序列号</span><code>{analysis.signature.serialNumber}</code><CopyControl label="证书序列号" value={analysis.signature.serialNumber} onCopy={copyValue} /></div>}
              {(analysis.signature.validFrom || analysis.signature.validUntil) && <div><span>有效期</span><code>{analysis.signature.validFrom ?? "—"} → {analysis.signature.validUntil ?? "—"}</code><CopyControl label="证书有效期" value={`${analysis.signature.validFrom ?? "—"} → ${analysis.signature.validUntil ?? "—"}`} onCopy={copyValue} /></div>}
              {(analysis.signature.signatureAlgorithm || analysis.signature.publicKeyAlgorithm) && <div><span>算法</span><code>{[analysis.signature.signatureAlgorithm, analysis.signature.publicKeyAlgorithm].filter(Boolean).join(" · ")}</code><CopyControl label="签名算法" value={[analysis.signature.signatureAlgorithm, analysis.signature.publicKeyAlgorithm].filter(Boolean).join(" · ")} onCopy={copyValue} /></div>}
              {analysis.signature.apl && <div><span>Profile / APL</span><code>{`${analysis.signature.apl}${analysis.signature.distributionType ? ` · ${analysis.signature.distributionType}` : ""}${analysis.signature.appFeature ? ` · ${analysis.signature.appFeature}` : ""}`}</code><CopyControl label="Profile 信息" value={`${analysis.signature.apl} / ${analysis.signature.distributionType ?? ""}`} onCopy={copyValue} /></div>}
              {analysis.signature.developerId && <div><span>Developer ID</span><code>{analysis.signature.developerId}</code><CopyControl label="Developer ID" value={analysis.signature.developerId} onCopy={copyValue} /></div>}
              {!!analysis.signature.allowedAcls?.length && <div><span>Allowed ACLs</span><code>{analysis.signature.allowedAcls.join(", ")}</code><CopyControl label="Allowed ACLs" value={analysis.signature.allowedAcls.join("\n")} onCopy={copyValue} /></div>}
            </div>
          </Panel>}

          {!!analysis.configs?.length && <Panel title={<><SlidersHorizontal size={17} /> 安全与清单配置</>} action={<div className="panel-action-cluster"><span className="panel-summary">{analysis.configs.filter((item) => item.severity === "danger" || item.severity === "warning").length} 项关注 / 共 {analysis.configs.length} 项</span><Button className="panel-copy-button" variant="ghost" icon={<Copy size={13} />} onClick={copyConfigsSummary}>复制配置</Button></div>}>
            <div className="config-list">{analysis.configs.map((item) => <div key={item.key} className={`config-row severity-${item.severity}`}>
              <div>
                <span className="config-title"><strong>{item.label}</strong><code>{item.key}</code></span>
                <span className="config-value"><code>{item.value}</code><CopyControl label={item.label} value={item.value} onCopy={copyValue} /></span>
                {item.detail && <small>{item.detail}</small>}
              </div>
              <StatusBadge tone={configSeverityTone(item.severity)}>{configSeverityLabel(item.severity)}</StatusBadge>
            </div>)}</div>
          </Panel>}

          {protection && <Panel className={`protection-panel protection-${protection.status}`} title={<><ShieldAlert size={17} /> 加固特征识别</>} action={<div className="panel-action-cluster"><span className="panel-summary">{protection.findings.length} 项匹配</span><Button className="panel-copy-button" variant="ghost" icon={<Copy size={13} />} onClick={copyProtectionResult}>复制结果</Button></div>}>
            <div className="protection-overview">
              <span className="protection-status-icon">{protection.status === "notDetected" ? <ShieldCheck size={22} /> : protection.status === "detected" ? <ShieldAlert size={22} /> : <Info size={22} />}</span>
              <div><span className="eyebrow">HEURISTIC RESULT</span><strong>{protectionStatusLabel(protection.status)}</strong><small>{protection.status === "detected" ? "匹配到已知的壳、加固或混淆特征" : protection.status === "notDetected" ? "扫描完成，未匹配当前特征库" : "扫描不完整，不能据此判定"}</small></div>
              <StatusBadge tone={protectionTone(protection.status)}>{protectionStatusLabel(protection.status)}</StatusBadge>
            </div>
            <div className="protection-engine"><span><small>识别引擎</small><strong>{protection.engine}{protection.engineVersion ? ` ${protection.engineVersion}` : ""}</strong></span>{protection.signatureSetVersion && <span><small>特征库版本</small><strong>{protection.signatureSetVersion}</strong></span>}<span><small>APK 归档条目</small><strong>{protection.scannedEntries?.toLocaleString() ?? "—"}</strong></span></div>
            {protection.findings.length > 0 && <div className="protection-findings">{protection.findings.map((finding) => <article key={finding.id}>
              <header><div><strong>{finding.name}</strong>{finding.vendor && <small>{finding.vendor}</small>}</div><div><StatusBadge tone={finding.confidence === "high" ? "danger" : finding.confidence === "medium" ? "warning" : "neutral"}>{protectionConfidenceLabels[finding.confidence]}</StatusBadge><StatusBadge tone="purple">{protectionCategoryLabels[finding.category]}</StatusBadge></div></header>
              {finding.evidence.length > 0 && <div className="protection-evidence">{finding.evidence.map((item, index) => <code key={`${finding.id}-${index}`}>{item}</code>)}</div>}
            </article>)}</div>}
            {protection.warnings.length > 0 && <div className="protection-warnings">{protection.warnings.map((warning, index) => <p key={index}><Info size={13} />{warning}</p>)}</div>}
            <div className="heuristic-note"><Info size={14} /><p><strong>这是启发式识别，不是绝对结论。</strong><span>“发现特征”仅表示命中已知特征；“未发现”也不能证明 APK 一定未加固。</span></p></div>
          </Panel>}

          {!!allComponents.length && <Panel title={<><AppWindow size={17} /> 组件与暴露面</>} action={<div className="panel-action-cluster"><span className="panel-summary">{exportedComponentCount} 导出 / {allComponents.length} 总计</span><Button className="panel-copy-button" variant="ghost" icon={<Copy size={13} />} disabled={!filteredComponents.length} onClick={() => void copyValue("组件清单", filteredComponents.map((c) => `[${c.kind}] ${c.name}${c.exported ? " (exported)" : ""}${c.permission ? ` perm=${c.permission}` : ""}${c.schemes?.length ? ` uri=${c.schemes.join(",")}` : ""}`).join("\n"))}>复制当前</Button></div>}>
            <div className="component-toolbar">
              <Tabs value={componentFilter} onChange={setComponentFilter} options={[{ id: "exported", label: `仅导出 (${exportedComponentCount})` }, { id: "all", label: `全部 (${allComponents.length})` }]} />
              <div className="search-input small"><Search size={13} /><input value={componentSearch} onChange={(event) => setComponentSearch(event.target.value)} placeholder="筛选类名 / Scheme / Authority" /></div>
            </div>
            {filteredComponents.length ? <div className="component-list">{filteredComponents.map((component, index) => {
              const probeCmd = analysis.platform === "android" ? androidComponentProbeCommand(analysis.packageName, component) : undefined;
              return <div className="component-row" key={`${component.kind}-${component.name}-${index}`}>
                <div className="component-row-main">
                  <div className="component-row-head">
                    <StatusBadge tone={component.exported ? "warning" : "neutral"}>{component.kind}</StatusBadge>
                    <code title={component.name}>{component.name}</code>
                    {component.exported !== undefined && <StatusBadge tone={component.exported ? "danger" : "neutral"}>{component.exported ? "EXPORTED" : "INTERNAL"}</StatusBadge>}
                  </div>
                  {(component.permission || component.authorities || component.schemes?.length || component.actions?.length) && <div className="component-row-meta">
                    {component.permission && <span>权限：<code>{component.permission}</code></span>}
                    {component.authorities && <span>Authority：<code>{component.authorities}</code></span>}
                    {!!component.schemes?.length && <span>URI：<code>{component.schemes.join(", ")}</code></span>}
                    {!!component.actions?.length && <span>Action：<code>{component.actions.slice(0, 3).join(", ")}{component.actions.length > 3 ? ` +${component.actions.length - 3}` : ""}</code></span>}
                  </div>}
                </div>
                <div className="component-row-actions">
                  <CopyControl label="组件名" value={component.name} onCopy={copyValue} />
                  {probeCmd && <button type="button" className="copy-control" title={`复制探测命令：${probeCmd}`} aria-label={`复制 ${component.name} 的 adb 探测命令`} onClick={() => void copyValue("ADB 探测命令", probeCmd)}><TerminalSquare size={13} /></button>}
                </div>
              </div>;
            })}</div> : <EmptyState icon={<AppWindow size={24} />} title="没有匹配的组件" detail={componentFilter === "exported" && exportedComponentCount === 0 ? "未检测到显式导出的组件；可切换到“全部”查看内部组件。" : "清除筛选词查看全部组件。"} />}
          </Panel>}

          <PackageDeepInsights analysis={analysis} onCopy={copyValue} />

          <PackageExplorerPanel analysis={analysis} onCopy={copyValue} notify={notify} />

          <Panel title={<><ShieldCheck size={17} /> 权限与隐私声明</>} action={<div className="panel-action-cluster"><span className="panel-summary">{analysis.permissions.length} 项</span><Button className="panel-copy-button" variant="ghost" icon={<Copy size={13} />} disabled={!analysis.permissions.length} onClick={copyAllPermissions}>复制全部</Button></div>}>
            {analysis.permissions.length ? <div className="permission-list">{analysis.permissions.map((permission) => <div key={permission.name}><span className={`permission-risk risk-${permission.risk ?? "unknown"}`}><ShieldAlert size={15} /></span><div><strong>{permission.label ?? permission.name.split(".").pop()}</strong><code>{permission.name}</code>{permission.usageDescription && <p>{permission.usageDescription}</p>}</div><StatusBadge tone={riskTone(permission.risk)}>{permission.risk === "dangerous" ? "高关注" : permission.risk === "sensitive" ? "敏感" : "常规"}</StatusBadge></div>)}</div> : <EmptyState icon={<ShieldCheck size={25} />} title="未声明权限" detail="解析器没有从清单中发现权限或隐私用途说明。" />}
          </Panel>

          <Panel title={<><AppWindow size={17} /> 解析来源与格式</>}>
            <div className="component-summary"><div><strong>{analysis.packageFormat ?? (analysis.platform === "android" ? "APK" : analysis.platform === "ios" ? "IPA" : "HAP")}</strong><span>包格式</span></div><div><strong>{analysis.source ?? "内置解析"}</strong><span>元数据来源</span></div><div><strong>{analysis.fallbackUsed ? "降级解析" : "主要解析器"}</strong><span>解析路径</span></div></div>
          </Panel>
          {!!analysis.warnings.length && <InlineNotice tone="warning" title="解析不完整">{analysis.warnings.join("；")}</InlineNotice>}
        </div>
      </div> : <button className="package-dropzone" onClick={chooseAndAnalyze} onDragOver={(event) => event.preventDefault()} onDrop={dropPackage} disabled={analyzing}>
        <span><FileArchive size={34} /></span><h2>{analyzing ? "正在解析包结构、签名与安全配置…" : "点击选择，或拖入 APK / IPA / HAP / HSP / APP"}</h2><p>整个区域均可点击。本地离线解析 Android、iOS 与鸿蒙应用包的基础信息、签名指纹、allowBackup/debuggable 等安全配置、导出组件、权限与加固特征。</p><small>文件不会上传；桌面端只读取你明确选择的文件。</small>
      </button>)}

      {view === "diff" && <PackageDiffView currentAnalysis={analysis} notify={notify} />}

      {view === "installed" && <Panel className="installed-apps-panel" title={<><Smartphone size={17} /> {activeDevice ? `${activeDevice.name} 的应用` : "设备应用"}</>} action={<Button variant="ghost" icon={<RefreshCw className={visibleInstalledLoading ? "spin" : ""} size={14} />} disabled={!installedReady || visibleInstalledLoading} onClick={loadInstalled}>刷新</Button>}>
        {!installedReady ? <EmptyState icon={<ArchiveRestore size={28} />} title={activeDevice?.platform === "ios" ? "请先连接 Root SSH" : "请选择在线设备"} detail={activeDevice?.platform === "ios" ? "验证 SSH 后会自动读取用户与系统 .app 清单，无需再输入命令。" : "读取和导出安装包需要明确的在线目标。"} /> : <>
          {activeDevice?.platform === "ios" && <InlineNotice tone="info" title="iOS 导出边界">导出为 `.app` 开发分析 `tar.gz`，不是可安装 IPA；不处理可执行文件保护状态，不重建签名或描述文件。</InlineNotice>}
          {lastExportedPath && <div className="saved-file-ribbon">
            <span title={lastExportedPath}><strong>最近导出</strong><code>{lastExportedPath.split(/[\\/]/).pop()}</code></span>
            <div className="saved-file-actions">
              <Button variant="ghost" icon={<FolderOpen size={13} />} onClick={() => void revealLocalFile(lastExportedPath)}>{macPlatform ? "访达中显示" : "定位文件"}</Button>
              <button type="button" className="icon-button" title="复制导出路径" onClick={() => void copyValue("导出路径", lastExportedPath)}><Copy size={12} /></button>
              <button type="button" className="icon-button" title="关闭" onClick={() => setLastExportedPath(undefined)}><X size={12} /></button>
            </div>
          </div>}
          <div className="installed-toolbar">
            <Tabs value={appScope} onChange={setAppScope} options={[{ id: "all", label: `全部 ${visibleInstalled.length}` }, { id: "user", label: `用户 ${userAppCount}` }, { id: "system", label: `系统 ${systemAppCount}` }]} />
            <div className="search-input"><Search size={15} /><input value={appSearch} onChange={(event) => setAppSearch(event.target.value)} placeholder="按应用名或包名筛选" /></div>
          </div>
          {filteredApps.length ? <div className="installed-list"><div className="installed-row installed-head"><span>应用</span><span>版本</span><span>类型</span><span>快捷操作</span></div>{filteredApps.map((app) => {
            const targetKey = `${activeDevice?.id ?? ""}:${app.packageName}`;
            const rowBusy = androidActionBusy?.startsWith(`${targetKey}:`) ?? false;
            return <div className="installed-row" key={app.packageName}><span><span className="mini-app-icon"><Box size={16} /></span><span><strong>{app.appName ?? app.packageName}</strong><code title={app.paths?.[0]}>{app.packageName}</code></span></span><span><strong>{app.versionName ?? "—"}</strong><small>Build {app.versionCode ?? "—"}</small></span><span><StatusBadge tone={app.debuggable ? "warning" : "neutral"}>{app.debuggable ? "DEBUGGABLE" : app.system ? "SYSTEM" : "USER"}</StatusBadge></span>{activeDevice?.platform === "android" ? <div className="installed-actions">
              <Button className="app-row-icon" variant="ghost" icon={<Copy size={14} />} disabled={rowBusy || androidMutationBusy} title={`复制 ${app.packageName}`} aria-label={`复制 ${app.packageName}`} onClick={() => void copyValue("包名", app.packageName)} />
              <Button className="app-row-icon" variant="ghost" icon={<KeyRound size={14} />} disabled={rowBusy || androidMutationBusy} title={`复制 Frida 启动命令：frida -U -f ${app.packageName}`} aria-label={`复制 ${app.packageName} 的 Frida 命令`} onClick={() => void copyValue("Frida 命令", `frida -U -f ${app.packageName}`)} />
              {onAuditAndroidPackage && <Button className="app-row-icon" variant="ghost" icon={<ShieldAlert size={14} />} disabled={rowBusy || androidMutationBusy} title={`审计 ${app.packageName} 组件暴露面`} aria-label={`审计 ${app.packageName} 组件暴露面`} onClick={() => onAuditAndroidPackage(app.packageName)} />}
              <Button className="app-row-action" icon={androidActionBusy === `${targetKey}:launch` ? <LoaderCircle className="spin" size={14} /> : <Play size={14} />} disabled={!!androidActionBusy || androidMutationBusy} onClick={() => void runAndroidQuickAction(app, "launch")}>启动</Button>
              <Button className="app-row-action" icon={androidActionBusy === `${targetKey}:forceStop` ? <LoaderCircle className="spin" size={14} /> : <Square size={12} />} disabled={!!androidActionBusy || androidMutationBusy} onClick={() => void runAndroidQuickAction(app, "forceStop")}>停止</Button>
              <Button className="app-row-action" icon={exporting === app.packageName ? <LoaderCircle className="spin" size={14} /> : <FolderDown size={14} />} disabled={!!exporting || !!androidActionBusy || androidMutationBusy} onClick={() => void exportApp(app)}>导出 APK{(app.paths?.length ?? 0) > 1 ? " 组" : ""}</Button>
              <select className="installed-action-select" defaultValue="" disabled={!!exporting || !!androidActionBusy || androidMutationBusy} title={app.system ? "更多操作；系统应用已保护" : "更多应用操作"} aria-label={`更多 ${app.packageName} 操作`} onChange={(event) => { const action = event.currentTarget.value; event.currentTarget.value = ""; handleAndroidMoreAction(app, action); }}>
                <option value="" disabled>更多…</option>
                <option value="clearData" disabled={app.system}>清除应用数据{app.system ? "（系统应用已保护）" : ""}</option>
                <option value="uninstall" disabled={app.system}>卸载应用{app.system ? "（系统应用已保护）" : ""}</option>
              </select>
            </div> : activeDevice?.platform === "harmony" ? <div className="installed-actions">
              <Button className="app-row-icon" variant="ghost" icon={<Copy size={14} />} title={`复制 ${app.packageName}`} aria-label={`复制 ${app.packageName}`} onClick={() => void copyValue("Bundle Name", app.packageName)} />
              <Button className="app-row-action" variant="ghost" icon={<Trash2 size={14} />} disabled={app.system || harmonyUninstallBusy} title={app.system ? "系统预置包已保护" : `卸载 ${app.packageName}`} onClick={() => setHarmonyUninstallTarget({ deviceId: activeDevice.id, deviceName: activeDevice.name, bundleName: app.packageName })}>卸载</Button>
            </div> : <div className="installed-actions"><Button className="app-row-icon" variant="ghost" icon={<Copy size={14} />} disabled={!!exporting} title={`复制 ${app.packageName}`} aria-label={`复制 ${app.packageName}`} onClick={() => void copyValue("Bundle ID", app.packageName)} /><Button className="app-row-icon" variant="ghost" icon={<KeyRound size={14} />} disabled={!!exporting} title={`复制 Frida 启动命令：frida -U -f ${app.packageName}`} aria-label={`复制 ${app.packageName} 的 Frida 命令`} onClick={() => void copyValue("Frida 命令", `frida -U -f ${app.packageName}`)} /><Button icon={exporting === app.packageName ? <LoaderCircle className="spin" size={14} /> : <FolderDown size={14} />} disabled={!!exporting || !iosCapabilities?.exportAvailable} onClick={() => exportApp(app)}>导出 .app</Button></div>}</div>;
          })}</div> : !visibleInstalledLoading && <EmptyState icon={<ArchiveRestore size={25} />} title="未读取到应用" detail={activeDevice?.platform === "ios" ? "确认设备上的 plutil/base64 可用，然后刷新。" : "当前筛选没有匹配项。"} />}
        </>}
      </Panel>}

      {installPlan && <Modal title="安装应用到已确认设备？" subtitle={`${installPlan.fileName} → ${installPlan.deviceName}`} onClose={() => setInstallPlan(undefined)} footer={<><Button onClick={() => setInstallPlan(undefined)}>取消</Button><Button variant="primary" icon={installing ? <LoaderCircle className="spin" size={14} /> : <PackageCheck size={14} />} disabled={installing} onClick={install}>{installing ? "正在安装…" : "确认安装 / 更新"}</Button></>}>
        <div className="install-confirm"><span className={`package-icon-fallback ${installPlan.platform}`}><PackageOpen size={30} /></span><div><strong>{installPlan.appName}</strong><code>{installPlan.packageName}</code><p>{installPlan.platform === "ios" ? `已锁定 ${installPlan.method === "usb" ? "USB ideviceinstaller" : `SSH ${installPlan.iosInstallerId ?? "设备安装器"}`} 通道；签名、信任与 AppSync 兼容性由设备环境决定。` : installPlan.platform === "harmony" ? "将通过 hdc install -r 覆盖安装鸿蒙应用包；调试签名需与设备 UDID 匹配。" : "将使用替换安装模式保留应用数据；设备端仍可能显示系统确认界面。"}</p></div></div><InlineNotice tone="warning" title="目标已锁定">本次只会发送到 {installPlan.deviceName}（{installPlan.deviceId}）。若确认期间设备、应用包或 SSH 会话改变，安装会直接取消。</InlineNotice>
      </Modal>}
      {harmonyUninstallTarget && <Modal title="卸载鸿蒙应用？" subtitle={`${harmonyUninstallTarget.bundleName} → ${harmonyUninstallTarget.deviceName}`} onClose={() => { if (!harmonyUninstallBusy) setHarmonyUninstallTarget(undefined); }} footer={<><Button disabled={harmonyUninstallBusy} onClick={() => setHarmonyUninstallTarget(undefined)}>取消</Button><Button variant="danger" icon={harmonyUninstallBusy ? <LoaderCircle className="spin" size={14} /> : <Trash2 size={14} />} disabled={harmonyUninstallBusy} onClick={() => void confirmHarmonyUninstall()}>{harmonyUninstallBusy ? "正在卸载…" : "确认卸载"}</Button></>}>
        <div className="android-mutation-summary"><span className="mini-app-icon"><Box size={18} /></span><div><strong>{harmonyUninstallTarget.bundleName}</strong><code>hdc -t {harmonyUninstallTarget.deviceId} uninstall</code></div></div>
        <InlineNotice tone="warning" title="目标已锁定">将从已连接的 HarmonyOS 设备移除该应用及其沙盒数据，无法撤销。</InlineNotice>
      </Modal>}
      {androidMutationPlan && <Modal title={androidMutationPlan.action === "clearData" ? "清除这个应用的数据？" : "从设备卸载这个应用？"} subtitle={`${androidMutationPlan.appName} → ${androidMutationPlan.deviceName}`} onClose={() => { if (!androidMutationBusy) setAndroidMutationPlan(undefined); }} footer={<><Button disabled={androidMutationBusy} onClick={() => setAndroidMutationPlan(undefined)}>取消</Button><Button variant="danger" icon={androidMutationBusy ? <LoaderCircle className="spin" size={14} /> : androidMutationPlan.action === "clearData" ? <Eraser size={14} /> : <Trash2 size={14} />} disabled={androidMutationBusy} onClick={() => void confirmAndroidMutation()}>{androidMutationBusy ? "正在处理…" : androidMutationPlan.action === "clearData" ? "确认清除数据" : "确认卸载"}</Button></>}>
        <div className="android-mutation-summary"><span className="mini-app-icon"><Box size={18} /></span><div><strong>{androidMutationPlan.appName}</strong><code>{androidMutationPlan.packageName}</code></div></div>
        <InlineNotice tone="warning" title="目标已锁定">{androidMutationPlan.action === "clearData" ? "将删除该应用在设备上的账号、设置、缓存和其他本地数据，但保留应用本身。" : "将从已锁定设备上移除应用及其数据。"}确认期间如果切换设备或应用状态变化，本次操作会自动取消。系统应用无法使用此操作。</InlineNotice>
      </Modal>}
    </div>
  );
}
