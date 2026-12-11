import { ArrowLeftRight, FileDiff, LoaderCircle, PackageOpen, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { Button, EmptyState, InlineNotice, Panel, StatusBadge } from "./Ui";
import { api } from "../lib/api";
import { choosePackageFile } from "../lib/dialog";
import { formatBytes } from "../lib/format";
import type { PackageAnalysis, ToastMessage } from "../types";

interface PackageDiffViewProps {
  currentAnalysis?: PackageAnalysis;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
}

function diffSets(oldList: string[], newList: string[]) {
  const oldSet = new Set(oldList);
  const newSet = new Set(newList);
  const added = newList.filter((item) => !oldSet.has(item));
  const removed = oldList.filter((item) => !newSet.has(item));
  return { added, removed };
}

export default function PackageDiffView({ currentAnalysis, notify }: PackageDiffViewProps) {
  const [basePkg, setBasePkg] = useState<PackageAnalysis | undefined>(currentAnalysis);
  const [targetPkg, setTargetPkg] = useState<PackageAnalysis | undefined>();
  const [busySlot, setBusySlot] = useState<"base" | "target">();

  const pickPackage = async (slot: "base" | "target") => {
    if (busySlot) return;
    const selected = await choosePackageFile();
    if (!selected) return;
    setBusySlot(slot);
    try {
      const result = await api.analyzePackage(selected);
      if (slot === "base") setBasePkg(result);
      else setTargetPkg(result);
      notify("success", `${slot === "base" ? "旧版本（基线）" : "新版本（目标）"}已载入`, `${result.appName} (${result.versionName ?? "—"})`);
    } catch (error) {
      notify("error", "应用包解析失败", error instanceof Error ? error.message : String(error));
    } finally {
      setBusySlot(undefined);
    }
  };

  const diff = useMemo(() => {
    if (!basePkg || !targetPkg) return undefined;
    const permDiff = diffSets(
      basePkg.permissions.map((p) => p.name),
      targetPkg.permissions.map((p) => p.name),
    );
    const compDiff = diffSets(
      (basePkg.components ?? []).filter((c) => c.exported).map((c) => `[${c.kind}] ${c.name}`),
      (targetPkg.components ?? []).filter((c) => c.exported).map((c) => `[${c.kind}] ${c.name}`),
    );
    const binDiff = diffSets(
      (basePkg.binarySecurity ?? []).map((b) => b.path.split("/").pop() ?? b.path),
      (targetPkg.binarySecurity ?? []).map((b) => b.path.split("/").pop() ?? b.path),
    );
    const fwDiff = diffSets(
      (basePkg.frameworks ?? []).map((f) => f.name),
      (targetPkg.frameworks ?? []).map((f) => f.name),
    );
    const domainDiff = diffSets(
      basePkg.staticClues?.domains ?? [],
      targetPkg.staticClues?.domains ?? [],
    );

    const oldConfigs = new Map((basePkg.configs ?? []).map((c) => [c.key, c]));
    const newConfigs = new Map((targetPkg.configs ?? []).map((c) => [c.key, c]));
    const configKeys = [...new Set([...oldConfigs.keys(), ...newConfigs.keys()])];
    const configChanges = configKeys
      .map((key) => ({ key, oldItem: oldConfigs.get(key), newItem: newConfigs.get(key) }))
      .filter(({ oldItem, newItem }) => oldItem?.value !== newItem?.value);

    const sigChanged = (basePkg.signature?.sha256 ?? "") !== (targetPkg.signature?.sha256 ?? "");
    const sizeDelta = targetPkg.fileSize - basePkg.fileSize;
    return { permDiff, compDiff, binDiff, fwDiff, domainDiff, configChanges, sigChanged, sizeDelta };
  }, [basePkg, targetPkg]);

  return <div className="pkg-diff-workspace">
    <div className="pkg-diff-pickers">
      <Panel title="基线包（旧版本）" action={<Button variant="ghost" icon={busySlot === "base" ? <LoaderCircle className="spin" size={13} /> : <PackageOpen size={13} />} disabled={!!busySlot} onClick={() => void pickPackage("base")}>选择包</Button>}>
        {basePkg ? <div className="diff-pkg-card">
          <strong>{basePkg.appName}</strong>
          <code>{basePkg.packageName}</code>
          <span>v{basePkg.versionName ?? "—"} (Build {basePkg.versionCode ?? "—"}) · {formatBytes(basePkg.fileSize)}</span>
          {basePkg.signature?.sha256 && <small>Cert SHA-256: {basePkg.signature.sha256.slice(0, 29)}…</small>}
        </div> : <div className="diff-pkg-empty"><Button icon={<PackageOpen size={14} />} onClick={() => void pickPackage("base")}>选择旧版本 APK / IPA / HAP</Button></div>}
      </Panel>

      <div className="diff-swap-col">
        <button type="button" className="icon-button" title="交换新旧包" disabled={!basePkg && !targetPkg} onClick={() => { setBasePkg(targetPkg); setTargetPkg(basePkg); }}><ArrowLeftRight size={17} /></button>
      </div>

      <Panel title="对比包（新版本）" action={<Button variant="ghost" icon={busySlot === "target" ? <LoaderCircle className="spin" size={13} /> : <PackageOpen size={13} />} disabled={!!busySlot} onClick={() => void pickPackage("target")}>选择包</Button>}>
        {targetPkg ? <div className="diff-pkg-card">
          <strong>{targetPkg.appName}</strong>
          <code>{targetPkg.packageName}</code>
          <span>v{targetPkg.versionName ?? "—"} (Build {targetPkg.versionCode ?? "—"}) · {formatBytes(targetPkg.fileSize)}</span>
          {targetPkg.signature?.sha256 && <small>Cert SHA-256: {targetPkg.signature.sha256.slice(0, 29)}…</small>}
        </div> : <div className="diff-pkg-empty"><Button variant="primary" icon={<PackageOpen size={14} />} onClick={() => void pickPackage("target")}>选择新版本 APK / IPA / HAP</Button></div>}
      </Panel>
    </div>

    {!diff ? <Panel><EmptyState icon={<FileDiff size={28} />} title="选择两个版本的应用包开始对比" detail="自动对比权限增删、导出组件变化、签名证书是否被替换、安全配置变更、Native 二进制及新增域名，适合版本安全回归与逆向定位新功能。" /></Panel> : <>
      {diff.sigChanged && <InlineNotice tone="danger" title="签名证书指纹发生变化！">旧包与新包的签名 SHA-256 不一致，请重点核查是否被重打包或更换了签名密钥。</InlineNotice>}

      <div className="diff-kpi-row">
        <div className="diff-kpi"><span>体积变化</span><strong>{diff.sizeDelta >= 0 ? "+" : "-"}{formatBytes(Math.abs(diff.sizeDelta))}</strong></div>
        <div className="diff-kpi"><span>签名证书</span><StatusBadge tone={diff.sigChanged ? "danger" : "success"}>{diff.sigChanged ? "已变更" : "一致"}</StatusBadge></div>
        <div className="diff-kpi"><span>权限变化</span><strong>+{diff.permDiff.added.length} / -{diff.permDiff.removed.length}</strong></div>
        <div className="diff-kpi"><span>导出组件</span><strong>+{diff.compDiff.added.length} / -{diff.compDiff.removed.length}</strong></div>
        <div className="diff-kpi"><span>安全配置</span><strong>{diff.configChanges.length} 项变更</strong></div>
        <div className="diff-kpi"><span>新增域名</span><strong>+{diff.domainDiff.added.length}</strong></div>
      </div>

      <div className="debug-grid">
        <Panel className="span-6" title={<><ShieldAlert size={15} /> 安全配置与权限变化</>}>
          <div className="diff-section-list">
            {diff.configChanges.map((item) => (
              <div className="diff-row changed" key={item.key}>
                <StatusBadge tone="warning">配置变更</StatusBadge>
                <div><strong>{item.newItem?.label ?? item.oldItem?.label ?? item.key}</strong><code>{item.oldItem?.value ?? "(无)"} → {item.newItem?.value ?? "(移除)"}</code></div>
              </div>
            ))}
            {diff.permDiff.added.map((perm) => <div className="diff-row added" key={`+p-${perm}`}><StatusBadge tone="danger">+ 权限</StatusBadge><code>{perm}</code></div>)}
            {diff.permDiff.removed.map((perm) => <div className="diff-row removed" key={`-p-${perm}`}><StatusBadge tone="success">- 权限</StatusBadge><code>{perm}</code></div>)}
            {!diff.configChanges.length && !diff.permDiff.added.length && !diff.permDiff.removed.length && <div className="diff-empty-note">安全配置与声明权限无变化。</div>}
          </div>
        </Panel>

        <Panel className="span-6" title="导出组件、二进制与新增域名变化">
          <div className="diff-section-list">
            {diff.fwDiff.added.map((fw) => <div className="diff-row added" key={`+fw-${fw}`}><StatusBadge tone="purple">+ 框架</StatusBadge><code>{fw}</code></div>)}
            {diff.compDiff.added.map((c) => <div className="diff-row added" key={`+c-${c}`}><StatusBadge tone="warning">+ 导出组件</StatusBadge><code>{c}</code></div>)}
            {diff.compDiff.removed.map((c) => <div className="diff-row removed" key={`-c-${c}`}><StatusBadge tone="neutral">- 导出组件</StatusBadge><code>{c}</code></div>)}
            {diff.binDiff.added.map((b) => <div className="diff-row added" key={`+b-${b}`}><StatusBadge tone="info">+ Native</StatusBadge><code>{b}</code></div>)}
            {diff.binDiff.removed.map((b) => <div className="diff-row removed" key={`-b-${b}`}><StatusBadge tone="neutral">- Native</StatusBadge><code>{b}</code></div>)}
            {diff.domainDiff.added.slice(0, 25).map((d) => <div className="diff-row added" key={`+d-${d}`}><StatusBadge tone="info">+ 域名</StatusBadge><code>{d}</code></div>)}
            {!diff.compDiff.added.length && !diff.compDiff.removed.length && !diff.binDiff.added.length && !diff.domainDiff.added.length && <div className="diff-empty-note">导出组件、Native 库与扫描域名无明显变化。</div>}
          </div>
        </Panel>
      </div>
    </>}
  </div>;
}
