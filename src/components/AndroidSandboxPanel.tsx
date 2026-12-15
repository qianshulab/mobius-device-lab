import { Copy, Database, FileCode2, FolderLock, LoaderCircle, Lock, RefreshCw, Search, ShieldAlert, Table2 } from "lucide-react";
import { useState } from "react";
import { Button, EmptyState, InlineNotice, Panel, StatusBadge } from "./Ui";
import { api } from "../lib/api";
import { writeClipboardText } from "../lib/clipboard";
import { formatBytes } from "../lib/format";
import type { Device, SandboxFilePreview, SandboxListing, SqliteInspection, ToastMessage } from "../types";

interface AndroidSandboxPanelProps {
  device: Device;
  packageName: string;
  notify: (type: ToastMessage["type"], title: string, detail?: string) => void;
}

function isSqlitePath(path: string) {
  return /\.(db|sqlite|sqlite3|db3)$/i.test(path);
}

export default function AndroidSandboxPanel({ device, packageName, notify }: AndroidSandboxPanelProps) {
  const [listing, setListing] = useState<SandboxListing>();
  const [loadingList, setLoadingList] = useState(false);
  const [preview, setPreview] = useState<SandboxFilePreview>();
  const [sqlitePreview, setSqlitePreview] = useState<SqliteInspection>();
  const [selectedTable, setSelectedTable] = useState<string>();
  const [tableFilter, setTableFilter] = useState("");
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
    setSqlitePreview(undefined);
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
    setTableFilter("");
    try {
      if (isSqlitePath(relativePath)) {
        const db = await api.inspectAndroidSandboxSqlite(device.id, pkg, relativePath);
        setSqlitePreview(db);
        setPreview(undefined);
        setSelectedTable(db.tables[0]?.name);
      } else {
        const res = await api.readAndroidSandboxFile(device.id, pkg, relativePath);
        setPreview(res);
        setSqlitePreview(undefined);
      }
    } catch (error) {
      // Fallback to raw sandbox text reader when base64 transfer is unavailable
      if (isSqlitePath(relativePath)) {
        try {
          const fallback = await api.readAndroidSandboxFile(device.id, pkg, relativePath);
          setPreview(fallback);
          setSqlitePreview(undefined);
          notify("warning", "已回退至文本预览模式", error instanceof Error ? error.message : String(error));
          return;
        } catch {
          // fall through to error toast
        }
      }
      notify("error", "读取文件失败", error instanceof Error ? error.message : String(error));
    } finally {
      setLoadingFile(undefined);
    }
  };

  const activeTable = sqlitePreview?.tables.find((t) => t.name === selectedTable) ?? sqlitePreview?.tables[0];
  const filteredRows = activeTable
    ? activeTable.sampleRows.filter((row) => !tableFilter.trim() || row.some((cell) => cell.toLowerCase().includes(tableFilter.trim().toLowerCase())))
    : [];

  return <div className="debug-grid audit-split-grid">
    <Panel className="span-5" title={<><FolderLock size={16} /> 私有沙盒文件与权限核查</>} action={<Button className="panel-copy-button" variant="primary" icon={loadingList ? <LoaderCircle className="spin" size={12} /> : <RefreshCw size={12} />} disabled={!androidReady || !packageName.trim() || loadingList} onClick={() => void scanSandbox()}>扫描沙盒</Button>}>
      {errorText && <div style={{ padding: 11 }}><InlineNotice tone="warning" title="沙盒读取受限">{errorText}</InlineNotice></div>}
      {!listing ? <EmptyState icon={<FolderLock size={26} />} title="只读检查 /data/data/<pkg>" detail="需设备 Root 或目标应用 debuggable。自动扫描 shared_prefs、databases、files 并标出 world-readable 全局可读风险；点击 .db 自动用内置 SQLite3 可视化解析。" /> : <>
        <div className="sandbox-summary-bar">
          <StatusBadge tone="purple">通道: {listing.accessMode}</StatusBadge>
          <span>{listing.entries.length} 项文件</span>
          {listing.worldAccessibleCount > 0
            ? <StatusBadge tone="danger">{listing.worldAccessibleCount} 项全局可读/写风险</StatusBadge>
            : <StatusBadge tone="success">权限位正常</StatusBadge>}
        </div>
        <div className="sandbox-file-list">
          {listing.entries.map((entry) => {
            const isSelected = preview?.relativePath === entry.relativePath || sqlitePreview?.sourceLabel.includes(entry.relativePath);
            return (
              <button
                type="button"
                key={entry.relativePath}
                className={`sandbox-file-row ${isSelected ? "selected" : ""} ${entry.worldReadable || entry.worldWritable ? "risky" : ""}`}
                disabled={entry.kind === "directory" || !!loadingFile}
                onClick={() => void openFile(entry.relativePath)}
              >
                {entry.relativePath.startsWith("databases/") || isSqlitePath(entry.relativePath) ? <Database size={14} /> : <FileCode2 size={14} />}
                <div>
                  <strong>{entry.relativePath}</strong>
                  <small><code>{entry.permissions}</code>{entry.sizeBytes !== undefined ? ` · ${formatBytes(entry.sizeBytes)}` : ""}</small>
                </div>
                {loadingFile === entry.relativePath
                  ? <LoaderCircle className="spin" size={13} />
                  : entry.worldReadable || entry.worldWritable
                    ? <StatusBadge tone="danger">{entry.worldWritable ? "o+w" : "o+r"}</StatusBadge>
                    : isSqlitePath(entry.relativePath)
                      ? <StatusBadge tone="info">SQLite</StatusBadge>
                      : null}
              </button>
            );
          })}
        </div>
      </>}
    </Panel>

    <Panel
      className="span-7"
      title={<>{sqlitePreview ? <Database size={16} /> : <FileCode2 size={16} />} {sqlitePreview ? "内置 SQLite3 只读浏览器" : "只读内容与敏感键预览"}</>}
      action={preview ? (
        <Button className="panel-copy-button" variant="ghost" icon={<Copy size={12} />} onClick={() => void writeClipboardText(preview.content).then(() => notify("success", "文件内容已复制")).catch(() => undefined)}>复制内容</Button>
      ) : activeTable ? (
        <Button className="panel-copy-button" variant="ghost" icon={<Copy size={12} />} onClick={() => void writeClipboardText([activeTable.columns.join("\t"), ...filteredRows.map((r) => r.join("\t"))].join("\n")).then(() => notify("success", `已复制表 ${activeTable.name} 数据`)).catch(() => undefined)}>复制当前表</Button>
      ) : undefined}
    >
      {sqlitePreview ? (
        <div className="sandbox-preview-body">
          <div className="sandbox-preview-meta">
            <code>{sqlitePreview.sourceLabel}</code>
            <div className="panel-action-cluster">
              <StatusBadge tone={sqlitePreview.encrypted ? "warning" : "success"}>{sqlitePreview.encrypted ? "疑似加密库" : `SQLite ${sqlitePreview.sqliteVersion}`}</StatusBadge>
              <span className="panel-summary">{formatBytes(sqlitePreview.fileSize)}</span>
            </div>
          </div>
          {sqlitePreview.encrypted ? (
            <div style={{ padding: 14, display: "flex", flexDirection: "column", gap: 10 }}>
              <InlineNotice tone="warning" title="检测到非明文 SQLite 头（疑似 SQLCipher / WCDB）">{sqlitePreview.encryptionHint}</InlineNotice>
              {sqlitePreview.headerHex && <div className="sqlite-hex-box"><Lock size={14} /><span>文件头前 32 字节</span><code>{sqlitePreview.headerHex}</code></div>}
            </div>
          ) : (
            <>
              {sqlitePreview.sensitiveHits.length > 0 && (
                <div className="sandbox-sensitive-box">
                  <div><ShieldAlert size={13} /><strong>数据库命中 {sqlitePreview.sensitiveHits.length} 处疑似敏感明文字段</strong></div>
                  {sqlitePreview.sensitiveHits.slice(0, 6).map((hit, i) => (
                    <code key={`${hit.tableName}-${hit.columnName}-${i}`}>{hit.tableName}.{hit.columnName} = {hit.preview}</code>
                  ))}
                </div>
              )}
              <div className="sqlite-table-tabs">
                {sqlitePreview.tables.map((t) => (
                  <button type="button" key={t.name} className={activeTable?.name === t.name ? "active" : ""} onClick={() => setSelectedTable(t.name)}>
                    <Table2 size={12} /><span>{t.name}</span><em>{t.rowCount >= 0 ? t.rowCount : "?"}</em>
                  </button>
                ))}
              </div>
              {activeTable ? (
                <>
                  <div className="result-filter-bar">
                    <Search size={12} />
                    <input value={tableFilter} onChange={(e) => setTableFilter(e.target.value)} placeholder={`筛选表 ${activeTable.name} 的样本数据（共 ${activeTable.rowCount} 行）`} spellCheck={false} />
                  </div>
                  <div className="sqlite-grid-wrap">
                    <table className="sqlite-grid">
                      <thead>
                        <tr>{activeTable.columns.map((col) => <th key={col}>{col}</th>)}</tr>
                      </thead>
                      <tbody>
                        {filteredRows.map((row, rIdx) => (
                          <tr key={rIdx}>{row.map((cell, cIdx) => <td key={cIdx} title={cell}>{cell}</td>)}</tr>
                        ))}
                        {!filteredRows.length && <tr><td colSpan={Math.max(1, activeTable.columns.length)} className="sqlite-empty-cell">表内暂无匹配样本行</td></tr>}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <div className="diff-empty-note">数据库内没有用户表</div>
              )}
            </>
          )}
        </div>
      ) : !preview ? (
        <EmptyState icon={<FileCode2 size={26} />} title="点击左侧文件只读预览" detail="支持 SharedPreferences XML 原文敏感键高亮，点击 .db/.sqlite 文件自动启用内置 SQLite3 引擎免依赖可视浏览全部表与行数据。" />
      ) : (
        <div className="sandbox-preview-body">
          <div className="sandbox-preview-meta">
            <code>/data/data/{preview.packageName}/{preview.relativePath}</code>
            {preview.truncated && <StatusBadge tone="warning">已截断前 64 KiB</StatusBadge>}
          </div>
          {preview.sensitiveHits.length > 0 && <div className="sandbox-sensitive-box">
            <div><ShieldAlert size={14} /><strong>命中 {preview.sensitiveHits.length} 行疑似敏感明文存储</strong></div>
            {preview.sensitiveHits.map((hit) => <code key={hit}>{hit}</code>)}
          </div>}
          <pre className="sandbox-code">{preview.content || "（文件为空或无可显示文本）"}</pre>
        </div>
      )}
    </Panel>
  </div>;
}
