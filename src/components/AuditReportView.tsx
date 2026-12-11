import { CheckCircle2, Database, FileText, Info, ShieldAlert, ShieldCheck, Smartphone } from "lucide-react";
import { useMemo, useState } from "react";
import { Panel, StatusBadge, Tabs } from "./Ui";
import type { AndroidSecurityAuditReport, AuditSeverity } from "../types";

interface AuditReportViewProps {
  report: AndroidSecurityAuditReport;
}

type ReportFilter = "all" | "findings" | "passed";

function severityLabel(severity: AuditSeverity) {
  switch (severity) {
    case "high":
      return "高危";
    case "medium":
      return "中危";
    case "low":
      return "低危";
    case "pass":
      return "通过";
    default:
      return "信息";
  }
}

function severityTone(severity: AuditSeverity): "danger" | "warning" | "info" | "success" | "neutral" {
  switch (severity) {
    case "high":
      return "danger";
    case "medium":
      return "warning";
    case "low":
      return "info";
    case "pass":
      return "success";
    default:
      return "neutral";
  }
}

export default function AuditReportView({ report }: AuditReportViewProps) {
  const [filter, setFilter] = useState<ReportFilter>("all");
  const { baseline, attackSurface, checks, providerProbes } = report;

  const visibleChecks = useMemo(() => {
    if (filter === "findings") return checks.filter((c) => c.severity === "high" || c.severity === "medium" || c.severity === "low");
    if (filter === "passed") return checks.filter((c) => c.severity === "pass" || c.severity === "info");
    return checks;
  }, [checks, filter]);

  const overallRisk = report.highCount > 0 ? { label: "存在高危风险", tone: "danger" as const }
    : report.mediumCount > 0 ? { label: "存在中危风险", tone: "warning" as const }
      : report.lowCount > 0 ? { label: "存在低危提示", tone: "info" as const }
        : { label: "基线全部通过", tone: "success" as const };

  return <div className="audit-report-sheet">
    <Panel className="audit-report-banner" title={<><FileText size={16} /> 安全评估检测总览</>} action={<span className="panel-summary">{baseline.auditedAt}</span>}>
      <div className="report-hero-grid">
        <div className="report-meta-block">
          <div className="report-title-row">
            <h2>{attackSurface.packageName}</h2>
            <StatusBadge tone={overallRisk.tone}>{overallRisk.label}</StatusBadge>
          </div>
          <div className="report-meta-facts">
            <span><strong>版本</strong> {attackSurface.versionName ?? "—"} (Build {attackSurface.versionCode ?? "—"})</span>
            <span><strong>SDK</strong> min {attackSurface.minSdk ?? "—"} → target {attackSurface.targetSdk ?? "—"}</span>
            <span><strong>UID</strong> {attackSurface.uid ?? "—"}</span>
            <span><strong>签名</strong> {baseline.apkSigningVersion ?? "未知"}</span>
          </div>
          <div className="report-env-line">
            <Smartphone size={13} />
            <span>
              测试设备：{baseline.model ?? baseline.serial}（Android {baseline.androidVersion ?? "—"} · 补丁 {baseline.securityPatch ?? "—"} · ABI {baseline.abi ?? "—"} · SELinux {baseline.selinux ?? "—"} · {baseline.rooted ? "Root" : "Shell"}）
            </span>
          </div>
        </div>

        <div className="report-score-cards">
          <div className={`report-score high ${report.highCount > 0 ? "nonzero" : ""}`}><strong>{report.highCount}</strong><span>高危</span></div>
          <div className={`report-score medium ${report.mediumCount > 0 ? "nonzero" : ""}`}><strong>{report.mediumCount}</strong><span>中危</span></div>
          <div className={`report-score low ${report.lowCount > 0 ? "nonzero" : ""}`}><strong>{report.lowCount}</strong><span>低危</span></div>
          <div className="report-score pass"><strong>{report.passCount}</strong><span>通过</span></div>
        </div>
      </div>

      <div className="report-surface-summary">
        <span>导出 Activity <strong>{attackSurface.exportedActivities}</strong></span>
        <span>导出 Service <strong>{attackSurface.exportedServices}</strong></span>
        <span>导出 Receiver <strong>{attackSurface.exportedReceivers}</strong></span>
        <span>导出 Provider <strong>{attackSurface.exportedProviders}</strong></span>
        <span className={attackSurface.unprotectedExported > 0 ? "warn-text" : ""}>无权限导出 <strong>{attackSurface.unprotectedExported}</strong></span>
        <span>声明 / 授权权限 <strong>{attackSurface.requestedPermissions.length} / {attackSurface.grantedPermissions.length}</strong></span>
      </div>
    </Panel>

    <Panel title={<><ShieldAlert size={16} /> OWASP MASVS 自动化检测清单</>} action={<Tabs value={filter} onChange={setFilter} options={[
      { id: "all", label: `全部 (${checks.length})` },
      { id: "findings", label: `仅风险 (${report.highCount + report.mediumCount + report.lowCount})` },
      { id: "passed", label: `通过/基线 (${report.passCount + report.infoCount})` },
    ]} />}>
      <div className="report-check-list">
        {visibleChecks.map((check) => (
          <article className={`report-check-row sev-${check.severity}`} key={check.id}>
            <div className="report-check-head">
              <div className="report-check-title">
                {check.severity === "pass" ? <CheckCircle2 size={15} className="sev-icon-pass" /> : check.severity === "info" ? <Info size={15} className="sev-icon-info" /> : <ShieldAlert size={15} className={`sev-icon-${check.severity}`} />}
                <strong>{check.title}</strong>
                <StatusBadge tone="neutral">{check.category}</StatusBadge>
              </div>
              <StatusBadge tone={severityTone(check.severity)}>{severityLabel(check.severity)}</StatusBadge>
            </div>
            <p className="report-check-summary">{check.summary}</p>
            {check.evidence.length > 0 && <div className="report-check-evidence">
              {check.evidence.map((ev, idx) => <code key={`${check.id}-ev-${idx}`}>{ev}</code>)}
            </div>}
            {check.remediation && <div className="report-check-remediation">
              <ShieldCheck size={13} />
              <span><strong>修复建议：</strong>{check.remediation}</span>
            </div>}
          </article>
        ))}
      </div>
    </Panel>

    {providerProbes.length > 0 && <Panel title={<><Database size={16} /> ContentProvider 只读权限访问实测证据</>} action={<span className="panel-summary">实测 {providerProbes.length} 个 Authority（纯只读查询，无注入载荷）</span>}>
      <div className="provider-probe-table">
        <div className="provider-probe-head"><span>Content URI</span><span>访问控制结论</span><span>设备返回证据</span></div>
        {providerProbes.map((probe) => (
          <div className="provider-probe-row" key={probe.authority}>
            <code>content://{probe.authority}/</code>
            <span>
              <StatusBadge tone={probe.outcome === "accessible" ? "danger" : probe.outcome === "blocked" ? "success" : probe.outcome === "empty_or_path_required" ? "warning" : "neutral"}>
                {probe.outcome === "accessible" ? "可直接读取（高危）" : probe.outcome === "blocked" ? "权限已拦截（安全）" : probe.outcome === "empty_or_path_required" ? "未拒权（需复核子路径）" : "查询异常"}
              </StatusBadge>
            </span>
            <code className="probe-detail">{probe.detail}</code>
          </div>
        ))}
      </div>
    </Panel>}
  </div>;
}
