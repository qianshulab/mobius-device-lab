import { Copy, Database, FileCode2, FolderLock, LoaderCircle, RefreshCw, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { Button, EmptyState, InlineNotice, Panel, StatusBadge } from "./Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import { formatBytes } from "../lib/format";
import type { Device, SandboxFilePreview, SandboxListing, ToastMessage } from "../types";

interface AndroidSandboxPanelProps {
  device: Device;
  packageName: string;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
}

export default function AndroidSandboxPanel({ device, packageName, notify }: AndroidSandboxPanelProps) {
  const [listing, setListing] = useState<SandboxListing>();
  const [loadingList, setLoadingList] = useState(false);
  const [preview, setPreview] = useState<SandboxFilePreview>();
  const [loadingFile, setLoadingFile] = useState<string>();
  const [errorText, setErrorText] = useState("");
  const androidReady = device.platform === "android" && device.state === "online";

  const scanSandbox = async () => {
    const pkg = packageName.trim();
    if (!androidReady || !pkg || loadingList) {
      if (!pkg) notify("warning", "请先在上方选择或输入目标包名");
      return;
    }
    setLoadingList(true);
    setErrorText("");
    setPreview(undefined);
    try {
      const res = await api.listAndroidSandbox(device.id, pkg);
      setListing(res);
      notify("success", "沙盒目录读取完成", `${res.entries.length} 项 · 通道 ${res.accessMode}`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setErrorText(message);
      setListing(undefined);
      notify("error", "无法读取私有沙盒", message);
    } finally {
      setLoadingList(false);
    }
  };

  const openFile = async (relativePath: string) => {
    const pkg = listing?.packageName || packageName.trim();
    if (!androidReady || !pkg || loadingFile) return;
    setLoadingFile(relativePath);
    try {
      const res = await api.readAndroidSandboxFile(device.id, pkg, relativePath);
      setPreview(res);
    } catch (error) {
      notify("error", "读取文件失败", error instanceof Error ? error.message : String(error));
    } finally {
      setLoadingFile(undefined);
    }
  };

  return <div className="debug-grid audit-split-grid">
    <Panel className="span-5" title={<><FolderLock size={16} /> 私有沙盒文件与权限核查</>} action={<Button className="panel-copy-button" variant="primary" icon={loadingList ? <LoaderCircle className="spin" size={12} /> : <RefreshCw size={12} />} disabled={!androidReady || !packageName.trim() || loadingList} onClick={() => void scanSandbox()}>扫描沙盒</Button>}>
      {errorText && <div style={{ padding: 11 }}><InlineNotice tone="warning" title="沙盒读取受限">{errorText}</InlineNotice></div>}
      {!listing ? <EmptyState icon={<FolderLock size={26} />} title="只读检查 /data/data/<pkg>" detail="需设备 Root 或目标应用 debuggable。自动扫描 shared_prefs、databases、files 并标出 world-readable 全局可读风险文件。" /> : <>
        <div className="sandbox-summary-bar">
          <StatusBadge tone="purple">通道: {listing.accessMode}</StatusBadge>
          <span>{listing.entries.length} 项文件</span>
          {listing.worldAccessibleCount > 0
            ? <StatusBadge tone="danger">{listing.worldAccessibleCount} 项全局可读/写风险</StatusBadge>
            : <StatusBadge tone="success">权限位正常</StatusBadge>}
        </div>
        <div className="sandbox-file-list">
          {listing.entries.map((entry) => (
            <button
              type="button"
              key={entry.relativePath}
              className={`sandbox-file-row ${preview?.relativePath === entry.relativePath ? "selected" : ""} ${entry.worldReadable || entry.worldWritable ? "risky" : ""}`}
              disabled={entry.kind === "directory" || !!loadingFile}
              onClick={() => void openFile(entry.relativePath)}
            >
              {entry.relativePath.startsWith("databases/") ? <Database size={14} /> : <FileCode2 size={14} />}
              <div>
                <strong>{entry.relativePath}</strong>
                <small><code>{entry.permissions}</code>{entry.sizeBytes !== undefined ? ` · ${formatBytes(entry.sizeBytes)}` : ""}</small>
              </div>
              {loadingFile === entry.relativePath
                ? <LoaderCircle className="spin" size={13} />
                : entry.worldReadable || entry.worldWritable
                  ? <StatusBadge tone="danger">{entry.worldWritable ? "o+w" : "o+r"}</StatusBadge>
                  : null}
            </button>
          ))}
        </div>
      </>}
    </Panel>

    <Panel className="span-7" title={<><FileCode2 size={16} /> 只读内容与敏感键预览</>} action={preview && <Button className="panel-copy-button" variant="ghost" icon={<Copy size={12} />} onClick={() => void writeClipboardText(preview.content).then(() => notify("success", "文件内容已复制")).catch(() => undefined)}>复制内容</Button>}>
      {!preview ? <EmptyState icon={<FileCode2 size={26} />} title="点击左侧文件只读预览" detail="支持 SharedPreferences XML、配置文件原文预览（自动高亮 token/password/secret/session 敏感行），以及 SQLite 数据库表结构查看。" /> : <div className="sandbox-preview-body">
        <div className="sandbox-preview-meta">
          <code>/data/data/{preview.packageName}/{preview.relativePath}</code>
          {preview.truncated && <StatusBadge tone="warning">已截断前 64 KiB</StatusBadge>}
        </div>
        {preview.sensitiveHits.length > 0 && <div className="sandbox-sensitive-box">
          <div><ShieldAlert size={14} /><strong>命中 {preview.sensitiveHits.length} 行疑似敏感明文存储</strong></div>
          {preview.sensitiveHits.map((hit) => <code key={hit}>{hit}</code>)}
        </div>}
        <pre className="sandbox-code">{preview.content || "（文件为空或无可显示文本）"}</pre>
      </div>}
    </Panel>
  </div>;
}
