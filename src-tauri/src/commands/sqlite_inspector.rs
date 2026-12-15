use super::{android_audit::validate_sandbox_relative_path, blocking_api, files::run_adb_shell};
use crate::{
    models::{
        ApiError, ApiResult, AppResult, SqliteInspection, SqliteSensitiveHit, SqliteTablePreview,
        SqliteTableSummary,
    },
    runner::run_process,
    validation,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use rusqlite::{types::ValueRef, Connection, OpenFlags};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const MAX_LOCAL_SQLITE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SANDBOX_SQLITE_BYTES: u64 = 12 * 1024 * 1024;
const MAX_CELL_CHARS: usize = 512;
const MAX_TABLES: usize = 120;
const MAX_SENSITIVE_HITS: usize = 80;

static TEMP_DB_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDbFile(PathBuf);

impl Drop for TempDbFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[tauri::command]
pub async fn inspect_local_sqlite(
    path: String,
    max_rows_per_table: Option<usize>,
) -> ApiResult<SqliteInspection> {
    blocking_api(move || {
        let file_path = validation::local_existing_path(&path)?;
        inspect_sqlite_file(
            file_path,
            file_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("database.db"),
            max_rows_per_table.unwrap_or(30).clamp(5, 200),
        )
    })
    .await
}

#[tauri::command]
pub async fn query_local_sqlite_table(
    path: String,
    table_name: String,
    keyword: Option<String>,
    limit: Option<usize>,
) -> ApiResult<SqliteTablePreview> {
    blocking_api(move || {
        let file_path = validation::local_existing_path(&path)?;
        query_sqlite_table_inner(
            file_path,
            &table_name,
            keyword.as_deref(),
            limit.unwrap_or(150).clamp(10, 500),
        )
    })
    .await
}

#[tauri::command]
pub async fn inspect_android_sandbox_sqlite(
    serial: String,
    package_name: String,
    relative_path: String,
) -> ApiResult<SqliteInspection> {
    blocking_api(move || {
        validation::serial(&serial)?;
        validation::package_name(&package_name)?;
        let safe_rel = validate_sandbox_relative_path(&relative_path)?;
        let full_path = format!("/data/data/{package_name}/{safe_rel}");
        let q_full = validation::quote_remote(&full_path);
        let q_rel = validation::quote_remote(&safe_rel);
        let q_pkg = validation::quote_remote(&package_name);

        // Enforce size bound on-device before streaming base64 over ADB stdout.
        let root_body = format!(
            "sz=$(wc -c < {q_full} 2>/dev/null || stat -c %s {q_full} 2>/dev/null); \
if [ -z \"$sz\" ]; then echo __MOBIUS_ERR__:missing; exit 2; fi; \
if [ \"$sz\" -gt {MAX_SANDBOX_SQLITE_BYTES} ]; then echo __MOBIUS_ERR__:too_large:$sz; exit 3; fi; \
base64 {q_full} | tr -d '\\r\\n'"
        );
        let root_cmd = format!(
            "if [ \"$(id -u)\" = 0 ]; then sh -c {}; \
elif command -v su >/dev/null 2>&1; then su -c {}; \
else exit 91; fi",
            validation::quote_remote(&root_body),
            validation::quote_remote(&root_body),
        );

        let root_out = run_process(
            "adb",
            &["-s".into(), serial.clone(), "shell".into(), root_cmd],
            Duration::from_secs(20),
            &[],
        );

        let (access_mode, b64_stdout) = match root_out {
            Ok(out) if out.exit_code == Some(0) && !out.stdout.contains("__MOBIUS_ERR__:") => {
                ("root", out.stdout)
            }
            Ok(out) if out.stdout.contains("__MOBIUS_ERR__:too_large:") => {
                return Err(ApiError::new(
                    "sandbox_db_too_large",
                    "数据库体积超过 12 MiB 在线预览上限，请导出到本机后用内置 SQLite 浏览器打开",
                ));
            }
            _ => {
                let ra_body = format!(
                    "sz=$(wc -c < {q_rel} 2>/dev/null || stat -c %s {q_rel} 2>/dev/null); \
if [ -z \"$sz\" ]; then echo __MOBIUS_ERR__:missing; exit 2; fi; \
if [ \"$sz\" -gt {MAX_SANDBOX_SQLITE_BYTES} ]; then echo __MOBIUS_ERR__:too_large:$sz; exit 3; fi; \
base64 {q_rel} | tr -d '\\r\\n'"
                );
                let ra_cmd = format!("run-as {q_pkg} sh -c {}", validation::quote_remote(&ra_body));
                let ra_out = run_adb_shell(&serial, &ra_cmd, Duration::from_secs(20))?;
                if ra_out.stdout.contains("__MOBIUS_ERR__:too_large:") {
                    return Err(ApiError::new(
                        "sandbox_db_too_large",
                        "数据库体积超过 12 MiB 在线预览上限，请导出到本机后用内置 SQLite 浏览器打开",
                    ));
                }
                ("run-as", ra_out.stdout)
            }
        };

        let clean_b64: String = b64_stdout
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let bytes = BASE64_STANDARD.decode(&clean_b64).map_err(|error| {
            ApiError::new(
                "sandbox_db_decode_failed",
                format!("无法解码沙盒数据库字节流（设备可能缺少 base64 或权限受限）：{error}"),
            )
        })?;
        if bytes.is_empty() {
            return Err(ApiError::new("empty_database", "目标数据库文件为空（0 字节）"));
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TEMP_DB_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = std::env::temp_dir().join(format!(
            "mobius-sandbox-db-{}-{ts}-{seq}.sqlite",
            std::process::id()
        ));
        fs::write(&temp_path, &bytes).map_err(|error| {
            ApiError::new(
                "temp_db_write_failed",
                format!("无法创建本机临时数据库文件：{error}"),
            )
        })?;
        let guard = TempDbFile(temp_path);

        let mut inspection = inspect_sqlite_file(
            &guard.0,
            &format!("/data/data/{package_name}/{safe_rel} ({access_mode})"),
            40,
        )?;
        inspection.warnings.push(format!(
            "已通过 {access_mode} 拉取并在本机内置 SQLite {} 只读解析，未依赖设备端 sqlite3，临时副本已自动销毁。",
            inspection.sqlite_version
        ));
        Ok(inspection)
    })
    .await
}

pub(crate) fn inspect_sqlite_file(
    path: &Path,
    source_label: &str,
    max_rows_per_table: usize,
) -> AppResult<SqliteInspection> {
    let meta = fs::metadata(path).map_err(|error| {
        ApiError::new(
            "sqlite_open_failed",
            format!("无法读取数据库文件信息：{error}"),
        )
    })?;
    let file_size = meta.len();
    if file_size > MAX_LOCAL_SQLITE_BYTES {
        return Err(ApiError::new(
            "sqlite_too_large",
            "数据库文件超过 256 MiB 上限",
        ));
    }

    let mut header = [0u8; 64];
    let header_len = {
        let mut f = fs::File::open(path).map_err(|error| {
            ApiError::new("sqlite_open_failed", format!("无法打开数据库文件：{error}"))
        })?;
        f.read(&mut header).unwrap_or(0)
    };
    let sqlite_version = rusqlite::version().to_string();

    if header_len >= 16 && &header[..16] != SQLITE_MAGIC {
        let hex_preview = header[..header_len.min(32)]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        return Ok(SqliteInspection {
            source_label: source_label.to_string(),
            file_size,
            encrypted: true,
            encryption_hint: Some(
                "文件头不是明文 SQLite format 3，疑似使用 SQLCipher / WCDB / 腾讯 MMKV 或自定义加密存储（可结合 Frida Hook sqlite3_key / SQLiteDatabase 进一步获取密钥）。"
                    .into(),
            ),
            header_hex: Some(hex_preview),
            sqlite_version,
            tables: Vec::new(),
            sensitive_hits: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| {
        ApiError::new(
            "sqlite_open_failed",
            format!("内置 SQLite 无法打开该文件：{error}"),
        )
    })?;

    let mut stmt = conn
        .prepare(
            "SELECT name, type, sql FROM sqlite_master \
             WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' \
             ORDER BY type ASC, name ASC",
        )
        .map_err(|error| {
            ApiError::new(
                "sqlite_schema_failed",
                format!("无法读取 sqlite_master 表结构（可能是加密或损坏数据库）：{error}"),
            )
        })?;

    let raw_tables: Vec<(String, String, Option<String>)> = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(|error| {
            ApiError::new(
                "sqlite_schema_failed",
                format!("无法遍历数据表（可能是 SQLCipher 加密或数据库已损坏）：{error}"),
            )
        })?
        .filter_map(Result::ok)
        .take(MAX_TABLES)
        .collect();

    let mut tables = Vec::with_capacity(raw_tables.len());
    let mut sensitive_hits = Vec::new();
    let mut warnings = Vec::new();

    for (name, kind, sql) in raw_tables {
        let quoted = quote_sqlite_ident(&name);
        let row_count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {quoted}"), [], |row| {
                row.get(0)
            })
            .unwrap_or(-1);

        let (columns, sample_rows) =
            match fetch_table_rows(&conn, &quoted, None, max_rows_per_table) {
                Ok(data) => data,
                Err(err) => {
                    warnings.push(format!("读取表 {name} 样本失败：{err}"));
                    (Vec::new(), Vec::new())
                }
            };

        collect_sensitive_sqlite_hits(&name, &columns, &sample_rows, &mut sensitive_hits);
        tables.push(SqliteTableSummary {
            name,
            kind,
            row_count,
            sql,
            columns,
            sample_rows,
        });
    }

    Ok(SqliteInspection {
        source_label: source_label.to_string(),
        file_size,
        encrypted: false,
        encryption_hint: None,
        header_hex: None,
        sqlite_version,
        tables,
        sensitive_hits,
        warnings,
    })
}

fn query_sqlite_table_inner(
    path: &Path,
    table_name: &str,
    keyword: Option<&str>,
    limit: usize,
) -> AppResult<SqliteTablePreview> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| {
        ApiError::new(
            "sqlite_open_failed",
            format!("内置 SQLite 无法打开该文件：{error}"),
        )
    })?;

    // Strict allowlist lookup against sqlite_master prevents SQL injection.
    let exists: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?1)",
            [table_name],
            |row| row.get(0),
        )
        .unwrap_or(false);
    if !exists {
        return Err(ApiError::new(
            "table_not_found",
            format!("数据表不存在：{table_name}"),
        ));
    }

    let quoted = quote_sqlite_ident(table_name);
    let total_rows: i64 = conn
        .query_row(&format!("SELECT COUNT(*) FROM {quoted}"), [], |row| {
            row.get(0)
        })
        .unwrap_or(0);

    let (columns, rows) = fetch_table_rows(&conn, &quoted, keyword, limit)
        .map_err(|e| ApiError::new("sqlite_query_failed", e))?;
    let matched_rows = rows.len();
    let truncated = (matched_rows as i64) < total_rows && matched_rows >= limit;

    Ok(SqliteTablePreview {
        table_name: table_name.to_string(),
        total_rows,
        matched_rows,
        columns,
        rows,
        truncated,
    })
}

fn fetch_table_rows(
    conn: &Connection,
    quoted_table: &str,
    keyword: Option<&str>,
    limit: usize,
) -> Result<(Vec<String>, Vec<Vec<String>>), String> {
    let needle = keyword
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let sql_limit = if needle.is_some() {
        (limit * 8).min(4000)
    } else {
        limit
    };
    let mut stmt = conn
        .prepare(&format!("SELECT * FROM {quoted_table} LIMIT {sql_limit}"))
        .map_err(|e| e.to_string())?;
    let col_count = stmt.column_count();
    let columns: Vec<String> = (0..col_count)
        .map(|idx| stmt.column_name(idx).unwrap_or("?").to_string())
        .collect();

    let mut rows = Vec::new();
    let mut cursor = stmt.query([]).map_err(|e| e.to_string())?;
    while let Some(row) = cursor.next().map_err(|e| e.to_string())? {
        let mut values = Vec::with_capacity(col_count);
        for idx in 0..col_count {
            let cell = match row.get_ref(idx) {
                Ok(ValueRef::Null) => "NULL".to_string(),
                Ok(ValueRef::Integer(v)) => v.to_string(),
                Ok(ValueRef::Real(v)) => v.to_string(),
                Ok(ValueRef::Text(bytes)) => {
                    let text = String::from_utf8_lossy(bytes);
                    truncate_cell(&text)
                }
                Ok(ValueRef::Blob(bytes)) => format_blob_cell(bytes),
                Err(_) => "<ERR>".to_string(),
            };
            values.push(cell);
        }
        if let Some(ref filter) = needle {
            if !values
                .iter()
                .any(|cell| cell.to_ascii_lowercase().contains(filter))
            {
                continue;
            }
        }
        rows.push(values);
        if rows.len() >= limit {
            break;
        }
    }
    Ok((columns, rows))
}

fn quote_sqlite_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn truncate_cell(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    for _ in 0..MAX_CELL_CHARS {
        let Some(ch) = chars.next() else {
            return out;
        };
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

fn format_blob_cell(bytes: &[u8]) -> String {
    let hex: String = bytes
        .iter()
        .take(12)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("");
    format!(
        "<BLOB {}B: {hex}{}>",
        bytes.len(),
        if bytes.len() > 12 { "…" } else { "" }
    )
}

fn collect_sensitive_sqlite_hits(
    table_name: &str,
    columns: &[String],
    rows: &[Vec<String>],
    hits: &mut Vec<SqliteSensitiveHit>,
) {
    if hits.len() >= MAX_SENSITIVE_HITS {
        return;
    }
    let sensitive_keys = [
        "password",
        "passwd",
        "pwd",
        "token",
        "secret",
        "cookie",
        "session",
        "auth",
        "apikey",
        "api_key",
        "private",
        "credential",
        "jwt",
        "phone",
        "mobile",
        "idcard",
        "id_card",
    ];
    for (col_idx, col_name) in columns.iter().enumerate() {
        let col_lower = col_name.to_ascii_lowercase();
        let col_is_sensitive = sensitive_keys.iter().any(|k| col_lower.contains(k));
        for row in rows {
            if hits.len() >= MAX_SENSITIVE_HITS {
                return;
            }
            let Some(cell) = row.get(col_idx) else {
                continue;
            };
            if cell.is_empty() || cell == "NULL" {
                continue;
            }
            let cell_lower = cell.to_ascii_lowercase();
            let value_is_sensitive = cell_lower.starts_with("eyj")
                || cell_lower.contains("bearer ")
                || cell_lower.contains("access_token")
                || cell_lower.contains("password");
            if col_is_sensitive || value_is_sensitive {
                let preview = if cell.chars().count() > 96 {
                    format!("{}…", cell.chars().take(96).collect::<String>())
                } else {
                    cell.clone()
                };
                hits.push(SqliteSensitiveHit {
                    table_name: table_name.to_string(),
                    column_name: col_name.clone(),
                    preview,
                });
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_unencrypted_sqlite_and_flags_sensitive_columns() {
        let path =
            std::env::temp_dir().join(format!("mobius-sqlite-test-{}.db", std::process::id()));
        let _guard = TempDbFile(path.clone());
        let conn = Connection::open(&path).expect("create test sqlite db");
        conn.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, access_token TEXT);
             INSERT INTO users VALUES (1, 'alice', 'eyJhbGciOiJIUzI1NiJ9.payload.sig');
             INSERT INTO users VALUES (2, 'bob', 'tok_live_987654');",
        )
        .expect("populate test db");
        drop(conn);

        let inspection = inspect_sqlite_file(&path, "users.db", 20).expect("inspect db");
        assert!(!inspection.encrypted);
        assert_eq!(inspection.tables.len(), 1);
        assert_eq!(inspection.tables[0].name, "users");
        assert_eq!(inspection.tables[0].row_count, 2);
        assert_eq!(inspection.tables[0].sample_rows.len(), 2);
        assert!(!inspection.sensitive_hits.is_empty());

        let filtered = query_sqlite_table_inner(&path, "users", Some("alice"), 50)
            .expect("query filtered rows");
        assert_eq!(filtered.matched_rows, 1);
        assert_eq!(filtered.rows[0][1], "alice");
    }

    #[test]
    fn detects_encrypted_sqlcipher_header() {
        let path =
            std::env::temp_dir().join(format!("mobius-sqlcipher-test-{}.db", std::process::id()));
        let _guard = TempDbFile(path.clone());
        let random_header = [0x9Au8; 64];
        fs::write(&path, random_header).expect("write fake encrypted db");

        let inspection = inspect_sqlite_file(&path, "cipher.db", 10).expect("inspect encrypted");
        assert!(inspection.encrypted);
        assert!(inspection.encryption_hint.is_some());
        assert!(inspection.header_hex.is_some());
    }
}
