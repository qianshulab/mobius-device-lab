use super::blocking_api;
use crate::{
    models::{
        ApiError, ApiResult, AppResult, DexSearchHit, DexSearchResult, PackageArchiveEntry,
        PackageArchiveListing, PackageEntryPreview,
    },
    validation,
};
use plist::Value as PlistValue;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufReader, Cursor, Read},
    path::Path,
};
use zip::ZipArchive;

const MAX_LIST_ENTRIES: usize = 20_000;
const MAX_READ_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PREVIEW_CHARS: usize = 128 * 1024;
const MAX_DEX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DEX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_DEX_HITS: usize = 250;

#[tauri::command]
pub async fn list_package_archive_entries(path: String) -> ApiResult<PackageArchiveListing> {
    blocking_api(move || {
        let file_path = validation::local_existing_path(&path)?;
        list_archive_inner(file_path)
    })
    .await
}

#[tauri::command]
pub async fn read_package_archive_entry(
    path: String,
    entry_path: String,
    strings_filter: Option<String>,
) -> ApiResult<PackageEntryPreview> {
    blocking_api(move || {
        let file_path = validation::local_existing_path(&path)?;
        read_archive_entry_inner(file_path, &entry_path, strings_filter.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn search_package_dex(
    path: String,
    query: Option<String>,
    preset: Option<String>,
) -> ApiResult<DexSearchResult> {
    blocking_api(move || {
        let file_path = validation::local_existing_path(&path)?;
        search_dex_inner(file_path, query.as_deref(), preset.as_deref())
    })
    .await
}

fn list_archive_inner(path: &Path) -> AppResult<PackageArchiveListing> {
    let file = File::open(path)
        .map_err(|e| ApiError::new("archive_open_failed", format!("无法打开应用包：{e}")))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|e| ApiError::new("archive_invalid", format!("应用包不是有效的 ZIP 容器：{e}")))?;

    let total_entries = archive.len();
    let truncated = total_entries > MAX_LIST_ENTRIES;
    let mut entries = Vec::with_capacity(total_entries.min(MAX_LIST_ENTRIES));
    let mut dex_count = 0usize;
    let mut native_count = 0usize;
    let mut config_count = 0usize;
    let mut cert_count = 0usize;
    let mut web_count = 0usize;

    for idx in 0..total_entries.min(MAX_LIST_ENTRIES) {
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let category = classify_archive_entry(&name);
        match category {
            "dex" => dex_count += 1,
            "native" => native_count += 1,
            "config" => config_count += 1,
            "cert" => cert_count += 1,
            "web" => web_count += 1,
            _ => {}
        }
        entries.push(PackageArchiveEntry {
            path: name,
            category: category.to_string(),
            size: entry.size(),
            compressed_size: entry.compressed_size(),
        });
    }

    entries.sort_by(|a, b| {
        category_rank(&a.category)
            .cmp(&category_rank(&b.category))
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(PackageArchiveListing {
        total_entries,
        truncated,
        dex_count,
        native_count,
        config_count,
        cert_count,
        web_count,
        entries,
    })
}

fn category_rank(cat: &str) -> u8 {
    match cat {
        "config" => 0,
        "cert" => 1,
        "dex" => 2,
        "native" => 3,
        "web" => 4,
        "resource" => 5,
        _ => 6,
    }
}

fn classify_archive_entry(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".dex") || lower.ends_with(".abc") {
        return "dex";
    }
    if lower.ends_with(".so")
        || lower.ends_with(".dylib")
        || lower.ends_with(".framework")
        || (lower.starts_with("payload/")
            && lower.contains(".app/")
            && !lower.contains('.')
            && !lower.ends_with('/'))
    {
        return "native";
    }
    if lower.ends_with(".rsa")
        || lower.ends_with(".dsa")
        || lower.ends_with(".ec")
        || lower.ends_with(".cer")
        || lower.ends_with(".crt")
        || lower.ends_with(".pem")
        || lower.ends_with(".der")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".bks")
        || lower.ends_with(".jks")
        || lower.ends_with(".p7b")
        || lower.ends_with(".mobileprovision")
    {
        return "cert";
    }
    if lower == "androidmanifest.xml"
        || lower.ends_with(".plist")
        || lower.ends_with(".json")
        || lower.ends_with(".json5")
        || lower.ends_with(".properties")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".ini")
        || lower.ends_with(".cfg")
        || lower.ends_with(".conf")
        || (lower.starts_with("res/xml/") && lower.ends_with(".xml"))
        || lower == "meta-inf/manifest.mf"
    {
        return "config";
    }
    if lower.ends_with(".js")
        || lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".css")
        || lower.ends_with(".wasm")
        || lower.ends_with(".ts")
    {
        return "web";
    }
    if lower.ends_with(".xml")
        || lower.ends_with(".png")
        || lower.ends_with(".webp")
        || lower.ends_with(".jpg")
        || lower.ends_with(".arsc")
    {
        return "resource";
    }
    "other"
}

fn read_archive_entry_inner(
    path: &Path,
    entry_path: &str,
    strings_filter: Option<&str>,
) -> AppResult<PackageEntryPreview> {
    let file = File::open(path)
        .map_err(|e| ApiError::new("archive_open_failed", format!("无法打开应用包：{e}")))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|e| ApiError::new("archive_invalid", format!("无法解析 ZIP 容器：{e}")))?;

    let mut entry = archive.by_name(entry_path).map_err(|_| {
        ApiError::new(
            "archive_entry_not_found",
            format!("应用包中不存在该条目：{entry_path}"),
        )
    })?;
    let size_bytes = entry.size();
    let read_cap = size_bytes.min(MAX_READ_ENTRY_BYTES) as usize;
    let mut raw = Vec::with_capacity(read_cap.min(2 * 1024 * 1024));
    entry
        .by_ref()
        .take(MAX_READ_ENTRY_BYTES)
        .read_to_end(&mut raw)
        .map_err(|e| ApiError::new("archive_read_failed", format!("读取包内条目失败：{e}")))?;

    let (decoder, full_text) = decode_entry_bytes(entry_path, &raw, strings_filter);
    let truncated = full_text.len() > MAX_PREVIEW_CHARS || size_bytes > MAX_READ_ENTRY_BYTES;
    let content = if full_text.len() > MAX_PREVIEW_CHARS {
        full_text
            .chars()
            .take(MAX_PREVIEW_CHARS)
            .collect::<String>()
    } else {
        full_text
    };
    let sensitive_hits = extract_sensitive_lines(&content);

    Ok(PackageEntryPreview {
        entry_path: entry_path.to_string(),
        decoder,
        size_bytes,
        content,
        truncated,
        sensitive_hits,
    })
}

fn decode_entry_bytes(
    entry_path: &str,
    bytes: &[u8],
    strings_filter: Option<&str>,
) -> (String, String) {
    // 1. Android Binary XML (AXML)
    if bytes.len() >= 8 && u16::from_le_bytes([bytes[0], bytes[1]]) == 0x0003 {
        if let Some(xml) = decode_android_binary_xml(bytes) {
            return ("Android Binary XML (内置纯 Rust 解码)".into(), xml);
        }
    }
    // 2. Apple Binary Plist (bplist00)
    if bytes.starts_with(b"bplist00") {
        if let Ok(value) = PlistValue::from_reader(Cursor::new(bytes)) {
            let mut xml_buf = Vec::new();
            if value.to_writer_xml(&mut xml_buf).is_ok() {
                return (
                    "Apple Binary Plist (内置解码)".into(),
                    String::from_utf8_lossy(&xml_buf).into_owned(),
                );
            }
        }
    }
    // 3. Native ELF / Mach-O / DEX / ABC / generic binary -> extract printable strings
    let is_elf = bytes.starts_with(b"\x7fELF");
    let is_macho = bytes.len() >= 4
        && matches!(
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe | 0xbeba_feca
        );
    let is_dex = bytes.starts_with(b"dex\n");
    let lower = entry_path.to_ascii_lowercase();
    let looks_binary = is_elf
        || is_macho
        || is_dex
        || lower.ends_with(".abc")
        || lower.ends_with(".arsc")
        || looks_like_binary(bytes);

    if looks_binary {
        let label = if is_elf {
            "ELF 二进制 Strings 提取"
        } else if is_macho {
            "Mach-O 二进制 Strings 提取"
        } else if is_dex {
            "DEX 字节码 Strings 提取"
        } else {
            "二进制可打印 Strings 提取"
        };
        let extracted = extract_printable_strings(bytes, strings_filter, 2500);
        return (label.into(), extracted);
    }

    // 4. Plain text / JSON / XML / JS / PEM
    let text = String::from_utf8_lossy(bytes).into_owned();
    if lower.ends_with(".json") {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Ok(pretty) = serde_json::to_string_pretty(&parsed) {
                return ("JSON 格式化预览".into(), pretty);
            }
        }
    }
    ("明文预览".into(), text)
}

fn looks_like_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(4096)];
    if sample.contains(&0) {
        return true;
    }
    let ctrl = sample
        .iter()
        .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20))
        .count();
    ctrl * 10 > sample.len()
}

fn extract_printable_strings(bytes: &[u8], filter: Option<&str>, max_lines: usize) -> String {
    let needle = filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut results = Vec::new();
    let mut current = Vec::with_capacity(64);
    let mut seen = BTreeSet::new();

    let flush = |buf: &mut Vec<u8>,
                 out: &mut Vec<String>,
                 seen: &mut BTreeSet<String>,
                 needle: &Option<String>| {
        if buf.len() >= 5 {
            if let Ok(s) = std::str::from_utf8(buf) {
                let trimmed = s.trim();
                if trimmed.len() >= 5 {
                    let matched = match needle {
                        Some(q) => trimmed.to_ascii_lowercase().contains(q),
                        None => true,
                    };
                    if matched && seen.insert(trimmed.to_string()) {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
        buf.clear();
    };

    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            if current.len() < 320 {
                current.push(b);
            }
        } else {
            flush(&mut current, &mut results, &mut seen, &needle);
            if results.len() >= max_lines {
                break;
            }
        }
    }
    if results.len() < max_lines {
        flush(&mut current, &mut results, &mut seen, &needle);
    }

    if results.is_empty() {
        return "（未提取到匹配的可打印字符串）".into();
    }
    // Highlight JNI exported methods & URLs first when no custom filter is set
    if needle.is_none() {
        results.sort_by_key(|s| {
            if s.starts_with("Java_") {
                0u8
            } else if s.contains("://") {
                1u8
            } else {
                2u8
            }
        });
    }
    results.join("\n")
}

fn extract_sensitive_lines(content: &str) -> Vec<String> {
    let keywords = [
        "password",
        "passwd",
        "secret",
        "apikey",
        "api_key",
        "access_key",
        "private_key",
        "begin rsa private",
        "begin private key",
        "bearer ",
        "debuggable=\"true\"",
        "allowbackup=\"true\"",
        "usescleartexttraffic=\"true\"",
        "src=\"user\"",
    ];
    let mut hits = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if hits.len() >= 30 {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if keywords.iter().any(|k| lower.contains(k)) {
            let trimmed = line.trim();
            let preview: String = trimmed.chars().take(120).collect();
            hits.push(format!("L{}: {preview}", idx + 1));
        }
    }
    hits
}

// ============================================================================
// Pure-Rust Android Binary XML (AXML) Decoder (zero aapt2 / Java dependency)
// ============================================================================

const CHUNK_STRING_POOL: u16 = 0x0001;
const CHUNK_XML: u16 = 0x0003;
const CHUNK_START_NS: u16 = 0x0100;
const CHUNK_END_NS: u16 = 0x0101;
const CHUNK_START_TAG: u16 = 0x0102;
const CHUNK_END_TAG: u16 = 0x0103;
const CHUNK_CDATA: u16 = 0x0104;
const CHUNK_RESOURCE_MAP: u16 = 0x0180;

pub(crate) fn decode_android_binary_xml(data: &[u8]) -> Option<String> {
    if data.len() < 8 || read_u16(data, 0)? != CHUNK_XML {
        return None;
    }
    let header_size = read_u16(data, 2)? as usize;
    let file_size = (read_u32(data, 4)? as usize).min(data.len());
    if header_size < 8 || header_size > file_size {
        return None;
    }

    let mut strings: Vec<String> = Vec::new();
    let mut namespaces: Vec<(String, String)> = Vec::new();
    let mut pending_ns: Vec<(String, String)> = Vec::new();
    let mut out = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    let mut indent: usize = 0;
    let mut pos = header_size;

    while pos + 8 <= file_size {
        let chunk_type = read_u16(data, pos)?;
        let chunk_header_size = read_u16(data, pos + 2)? as usize;
        let chunk_size = read_u32(data, pos + 4)? as usize;
        if chunk_size < 8 || pos + chunk_size > file_size {
            break;
        }
        let chunk = &data[pos..pos + chunk_size];

        match chunk_type {
            CHUNK_STRING_POOL => {
                strings = parse_axml_string_pool(chunk)?;
            }
            CHUNK_RESOURCE_MAP => {}
            CHUNK_START_NS if chunk.len() >= 24 => {
                let prefix_idx = read_u32(chunk, 16)? as usize;
                let uri_idx = read_u32(chunk, 20)? as usize;
                let prefix = strings.get(prefix_idx).cloned().unwrap_or_default();
                let uri = strings.get(uri_idx).cloned().unwrap_or_default();
                if !uri.is_empty() {
                    namespaces.push((uri.clone(), prefix.clone()));
                    pending_ns.push((prefix, uri));
                }
            }
            CHUNK_END_NS if chunk.len() >= 24 => {
                let uri_idx = read_u32(chunk, 20)? as usize;
                if let Some(uri) = strings.get(uri_idx) {
                    if let Some(idx) = namespaces.iter().rposition(|(u, _)| u == uri) {
                        namespaces.remove(idx);
                    }
                }
            }
            CHUNK_START_TAG if chunk.len() >= 36 => {
                let ns_idx = read_u32(chunk, 16)?;
                let name_idx = read_u32(chunk, 20)? as usize;
                let attr_start = read_u16(chunk, 24)? as usize;
                let attr_size = read_u16(chunk, 26)? as usize;
                let attr_count = read_u16(chunk, 28)? as usize;

                let tag_name = strings
                    .get(name_idx)
                    .map(String::as_str)
                    .unwrap_or("element");
                let ns_prefix = resolve_ns_prefix(ns_idx, &strings, &namespaces);

                out.push_str(&"  ".repeat(indent));
                out.push('<');
                if let Some(prefix) = ns_prefix {
                    out.push_str(&prefix);
                    out.push(':');
                }
                out.push_str(tag_name);

                for (p, u) in pending_ns.drain(..) {
                    if p.is_empty() {
                        out.push_str(&format!(" xmlns=\"{}\"", escape_xml(&u)));
                    } else {
                        out.push_str(&format!(" xmlns:{p}=\"{}\"", escape_xml(&u)));
                    }
                }

                let base = chunk_header_size.min(16) + attr_start;
                if attr_size >= 20 {
                    for i in 0..attr_count {
                        let a_off = base + i * attr_size;
                        if a_off + 20 > chunk.len() {
                            break;
                        }
                        let a_ns = read_u32(chunk, a_off)?;
                        let a_name_idx = read_u32(chunk, a_off + 4)? as usize;
                        let a_raw_idx = read_u32(chunk, a_off + 8)?;
                        let a_val_type = chunk[a_off + 15];
                        let a_val_data = read_u32(chunk, a_off + 16)?;

                        let a_name = strings
                            .get(a_name_idx)
                            .map(String::as_str)
                            .unwrap_or("attr");
                        let a_prefix = resolve_ns_prefix(a_ns, &strings, &namespaces);
                        let a_val =
                            format_axml_attr_value(a_raw_idx, a_val_type, a_val_data, &strings);

                        if attr_count > 2 {
                            out.push('\n');
                            out.push_str(&"  ".repeat(indent + 1));
                        } else {
                            out.push(' ');
                        }
                        if let Some(prefix) = a_prefix {
                            out.push_str(&prefix);
                            out.push(':');
                        }
                        out.push_str(&format!("{a_name}=\"{}\"", escape_xml(&a_val)));
                    }
                }
                out.push_str(">\n");
                indent = indent.saturating_add(1).min(32);
            }
            CHUNK_END_TAG if chunk.len() >= 24 => {
                indent = indent.saturating_sub(1);
                let ns_idx = read_u32(chunk, 16)?;
                let name_idx = read_u32(chunk, 20)? as usize;
                let tag_name = strings
                    .get(name_idx)
                    .map(String::as_str)
                    .unwrap_or("element");
                let ns_prefix = resolve_ns_prefix(ns_idx, &strings, &namespaces);
                out.push_str(&"  ".repeat(indent));
                out.push_str("</");
                if let Some(prefix) = ns_prefix {
                    out.push_str(&prefix);
                    out.push(':');
                }
                out.push_str(tag_name);
                out.push_str(">\n");
            }
            CHUNK_CDATA if chunk.len() >= 20 => {
                let text_idx = read_u32(chunk, 16)? as usize;
                if let Some(text) = strings.get(text_idx) {
                    if !text.trim().is_empty() {
                        out.push_str(&"  ".repeat(indent));
                        out.push_str(&escape_xml(text));
                        out.push('\n');
                    }
                }
            }
            _ => {}
        }
        pos += chunk_size;
    }

    (out.len() > 45).then_some(out)
}

fn parse_axml_string_pool(chunk: &[u8]) -> Option<Vec<String>> {
    if chunk.len() < 28 {
        return None;
    }
    let string_count = (read_u32(chunk, 8)? as usize).min(200_000);
    let flags = read_u32(chunk, 16)?;
    let strings_start = read_u32(chunk, 20)? as usize;
    let is_utf8 = (flags & (1 << 8)) != 0;

    let mut result = Vec::with_capacity(string_count);
    for idx in 0..string_count {
        let offset_pos = 28 + idx * 4;
        if offset_pos + 4 > chunk.len() {
            break;
        }
        let rel = read_u32(chunk, offset_pos)? as usize;
        let abs = strings_start.checked_add(rel)?;
        if abs >= chunk.len() {
            result.push(String::new());
            continue;
        }
        let text = if is_utf8 {
            read_axml_utf8(&chunk[abs..]).unwrap_or_default()
        } else {
            read_axml_utf16(&chunk[abs..]).unwrap_or_default()
        };
        result.push(text);
    }
    Some(result)
}

fn read_axml_utf8(slice: &[u8]) -> Option<String> {
    let mut p = 0usize;
    // Skip UTF-16 char length (1 or 2 bytes)
    let first = *slice.get(p)?;
    p += if first & 0x80 != 0 { 2 } else { 1 };
    // Read UTF-8 byte length (1 or 2 bytes)
    let b0 = *slice.get(p)?;
    let byte_len = if b0 & 0x80 != 0 {
        let b1 = *slice.get(p + 1)?;
        p += 2;
        (((b0 & 0x7f) as usize) << 8) | (b1 as usize)
    } else {
        p += 1;
        b0 as usize
    };
    let end = p.checked_add(byte_len)?.min(slice.len());
    Some(String::from_utf8_lossy(&slice[p..end]).into_owned())
}

fn read_axml_utf16(slice: &[u8]) -> Option<String> {
    let mut p = 0usize;
    let first = read_u16(slice, p)?;
    let char_len = if first & 0x8000 != 0 {
        let second = read_u16(slice, p + 2)?;
        p += 4;
        (((first & 0x7fff) as usize) << 16) | (second as usize)
    } else {
        p += 2;
        first as usize
    };
    let mut units = Vec::with_capacity(char_len.min(4096));
    for _ in 0..char_len.min(65_536) {
        if p + 2 > slice.len() {
            break;
        }
        units.push(read_u16(slice, p)?);
        p += 2;
    }
    Some(String::from_utf16_lossy(&units))
}

fn resolve_ns_prefix(
    ns_idx: u32,
    strings: &[String],
    namespaces: &[(String, String)],
) -> Option<String> {
    if ns_idx == u32::MAX {
        return None;
    }
    let uri = strings.get(ns_idx as usize)?;
    if uri.is_empty() {
        return None;
    }
    namespaces
        .iter()
        .rev()
        .find(|(u, _)| u == uri)
        .map(|(_, p)| p.clone())
        .filter(|p| !p.is_empty())
        .or_else(|| {
            if uri == "http://schemas.android.com/apk/res/android" {
                Some("android".into())
            } else {
                None
            }
        })
}

fn format_axml_attr_value(raw_idx: u32, val_type: u8, data: u32, strings: &[String]) -> String {
    if raw_idx != u32::MAX {
        if let Some(s) = strings.get(raw_idx as usize) {
            return s.clone();
        }
    }
    match val_type {
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x03 => strings.get(data as usize).cloned().unwrap_or_default(),
        0x04 => format!("{}", f32::from_bits(data)),
        0x10 => format!("{}", data as i32),
        0x11 => format!("0x{data:x}"),
        0x12 => if data != 0 { "true" } else { "false" }.into(),
        0x1c..=0x1f => format!("#{data:08x}"),
        _ => format!("0x{data:x}"),
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

// ============================================================================
// Pure-Rust DEX 035–040 Inspector (zero Java / JADX dependency)
// ============================================================================

pub(crate) struct DexRule {
    label: &'static str,
    patterns: &'static [&'static str],
}

fn rules_for_preset(preset: &str) -> Vec<DexRule> {
    match preset {
        "ssl" => vec![DexRule {
            label: "SSL 信任管理器 / Pinning",
            patterns: &[
                "x509trustmanager",
                "checkservertrusted",
                "hostnameverifier",
                "certificatepinner",
                "onreceivedsslerror",
                "sslcontext",
                "trustmanagerfactory",
                "networksecurityconfig",
            ],
        }],
        "crypto" => vec![DexRule {
            label: "加解密与密钥调用",
            patterns: &[
                "javax/crypto/cipher",
                "secretkeyspec",
                "ivparameterspec",
                "javax/crypto/mac",
                "messagedigest",
                "java/security/keystore",
                "aes/ecb",
                "rsa/ecb",
            ],
        }],
        "webview" => vec![DexRule {
            label: "WebView 暴露与桥接风险",
            patterns: &[
                "addjavascriptinterface",
                "setjavascriptenabled",
                "setallowfileaccess",
                "setallowuniversalaccessfromfileurls",
                "evaluatejavascript",
                "shouldoverrideurlloading",
                "webviewclient",
            ],
        }],
        "anti" => vec![DexRule {
            label: "Root / Frida / 反调试检测",
            patterns: &[
                "rootbeer",
                "magisk",
                "frida",
                "xposed",
                "substrate",
                "tracerpid",
                "isdebuggerconnected",
                "/system/xbin/su",
                "/system/bin/su",
                "test-keys",
            ],
        }],
        "storage" => vec![DexRule {
            label: "本地敏感存储与日志",
            patterns: &[
                "getsharedpreferences",
                "openorcreatedatabase",
                "sqlitedatabase",
                "sqlcipher",
                "clipboardmanager",
                "getexternalstorage",
                "android/util/log",
            ],
        }],
        _ => Vec::new(),
    }
}

fn search_dex_inner(
    path: &Path,
    query: Option<&str>,
    preset: Option<&str>,
) -> AppResult<DexSearchResult> {
    let file = File::open(path)
        .map_err(|e| ApiError::new("archive_open_failed", format!("无法打开应用包：{e}")))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|e| ApiError::new("archive_invalid", format!("无法解析 ZIP 容器：{e}")))?;

    let trimmed_query = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let preset_key = preset.map(str::trim).filter(|s| !s.is_empty());
    let preset_rules = preset_key.map(rules_for_preset).unwrap_or_default();

    let query_label = match (preset_key, trimmed_query.as_deref()) {
        (Some(p), Some(q)) => format!("规则:{p} + 关键字:{q}"),
        (Some(p), None) => format!("安全规则预设: {p}"),
        (None, Some(q)) => format!("关键字: {q}"),
        (None, None) => "全量摘要（前 250 个业务类）".into(),
    };

    let mut dex_names: Vec<String> = (0..archive.len())
        .filter_map(|idx| {
            let entry = archive.by_index(idx).ok()?;
            let name = entry.name().to_string();
            if name.to_ascii_lowercase().ends_with(".dex") {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    dex_names.sort();

    if dex_names.is_empty() {
        return Ok(DexSearchResult {
            dex_files: Vec::new(),
            total_classes: 0,
            total_methods: 0,
            total_strings: 0,
            query_label,
            hits: Vec::new(),
            truncated: false,
            warnings: vec![
                "该应用包未包含 .dex 文件（可能是 IPA / HarmonyOS HAP 或非 APK 归档）。".into(),
            ],
        });
    }

    let mut total_classes = 0usize;
    let mut total_methods = 0usize;
    let mut total_strings = 0usize;
    let mut hits = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();
    let mut total_bytes_read = 0u64;

    for dex_name in &dex_names {
        let Ok(mut entry) = archive.by_name(dex_name) else {
            continue;
        };
        if entry.size() > MAX_DEX_BYTES {
            warnings.push(format!("跳过超大 DEX：{dex_name}（超过 32 MiB）"));
            continue;
        }
        if total_bytes_read + entry.size() > MAX_DEX_TOTAL_BYTES {
            warnings.push("DEX 总大小达到 128 MiB 分析上限，其余 DEX 已跳过。".into());
            break;
        }
        let mut bytes = Vec::with_capacity(entry.size() as usize);
        if entry.read_to_end(&mut bytes).is_err() {
            continue;
        }
        total_bytes_read += bytes.len() as u64;

        match inspect_dex_bytes(
            dex_name,
            &bytes,
            trimmed_query.as_deref(),
            &preset_rules,
            &mut hits,
        ) {
            Some(stats) => {
                total_classes += stats.0;
                total_methods += stats.1;
                total_strings += stats.2;
                if hits.len() >= MAX_DEX_HITS {
                    truncated = true;
                }
            }
            None => warnings.push(format!(
                "{dex_name} 头部校验未通过（可能已加密或非标准 DEX）"
            )),
        }
    }

    Ok(DexSearchResult {
        dex_files: dex_names,
        total_classes,
        total_methods,
        total_strings,
        query_label,
        hits,
        truncated,
        warnings,
    })
}

pub(crate) fn inspect_dex_bytes(
    dex_file: &str,
    data: &[u8],
    query: Option<&str>,
    preset_rules: &[DexRule],
    hits: &mut Vec<DexSearchHit>,
) -> Option<(usize, usize, usize)> {
    if data.len() < 112 || !data.starts_with(b"dex\n") {
        return None;
    }
    let string_ids_size = read_u32(data, 56)? as usize;
    let string_ids_off = read_u32(data, 60)? as usize;
    let type_ids_size = read_u32(data, 64)? as usize;
    let type_ids_off = read_u32(data, 68)? as usize;
    let method_ids_size = read_u32(data, 88)? as usize;
    let method_ids_off = read_u32(data, 92)? as usize;
    let class_defs_size = read_u32(data, 96)? as usize;
    let class_defs_off = read_u32(data, 100)? as usize;

    if string_ids_off + string_ids_size.saturating_mul(4) > data.len()
        || type_ids_off + type_ids_size.saturating_mul(4) > data.len()
    {
        return None;
    }

    let read_dex_string = |str_idx: usize| -> Option<String> {
        if str_idx >= string_ids_size {
            return None;
        }
        let data_off = read_u32(data, string_ids_off + str_idx * 4)? as usize;
        if data_off >= data.len() {
            return None;
        }
        let (_utf16_len, consumed) = read_uleb128(&data[data_off..])?;
        let start = data_off + consumed;
        if start >= data.len() {
            return None;
        }
        let end = data[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|n| start + n)
            .unwrap_or(data.len());
        let slice = &data[start..end.min(start + 512)];
        Some(String::from_utf8_lossy(slice).into_owned())
    };

    let read_type_name = |type_idx: usize| -> Option<String> {
        if type_idx >= type_ids_size {
            return None;
        }
        let desc_idx = read_u32(data, type_ids_off + type_idx * 4)? as usize;
        read_dex_string(desc_idx)
    };

    let match_target = |candidate_lower: &str| -> Option<String> {
        if !preset_rules.is_empty() {
            for rule in preset_rules {
                if let Some(pat) = rule.patterns.iter().find(|p| candidate_lower.contains(**p)) {
                    if let Some(q) = query {
                        if !candidate_lower.contains(q) {
                            continue;
                        }
                    }
                    return Some(format!("{} ({pat})", rule.label));
                }
            }
            return None;
        }
        if let Some(q) = query {
            return candidate_lower.contains(q).then(|| q.to_string());
        }
        None
    };

    let mut seen = BTreeSet::new();

    // 1. Scan class definitions
    for idx in 0..class_defs_size {
        if hits.len() >= MAX_DEX_HITS {
            break;
        }
        let off = class_defs_off + idx * 32;
        if off + 4 > data.len() {
            break;
        }
        let class_idx = read_u32(data, off)? as usize;
        let Some(desc) = read_type_name(class_idx) else {
            continue;
        };
        let java_name = dex_descriptor_to_java(&desc);
        let lower = format!(
            "{} {}",
            desc.to_ascii_lowercase(),
            java_name.to_ascii_lowercase()
        );

        if query.is_none() && preset_rules.is_empty() {
            if !is_noisy_framework_class(&java_name) && seen.insert(format!("c:{java_name}")) {
                hits.push(DexSearchHit {
                    dex_file: dex_file.to_string(),
                    kind: "class".into(),
                    class_name: java_name,
                    member: None,
                    matched_rule: "业务类定义".into(),
                });
            }
            continue;
        }

        if let Some(rule) = match_target(&lower) {
            if seen.insert(format!("c:{java_name}")) {
                hits.push(DexSearchHit {
                    dex_file: dex_file.to_string(),
                    kind: "class".into(),
                    class_name: java_name,
                    member: None,
                    matched_rule: rule,
                });
            }
        }
    }

    // 2. Scan method references (when searching or running preset rules)
    if query.is_some() || !preset_rules.is_empty() {
        for idx in 0..method_ids_size {
            if hits.len() >= MAX_DEX_HITS {
                break;
            }
            let off = method_ids_off + idx * 8;
            if off + 8 > data.len() {
                break;
            }
            let class_idx = read_u16(data, off)? as usize;
            let name_idx = read_u32(data, off + 4)? as usize;
            let Some(class_desc) = read_type_name(class_idx) else {
                continue;
            };
            let Some(method_name) = read_dex_string(name_idx) else {
                continue;
            };
            let java_class = dex_descriptor_to_java(&class_desc);
            let combined = format!(
                "{} {}->{}",
                class_desc.to_ascii_lowercase(),
                java_class.to_ascii_lowercase(),
                method_name.to_ascii_lowercase()
            );
            if let Some(rule) = match_target(&combined) {
                if seen.insert(format!("m:{java_class}::{method_name}")) {
                    hits.push(DexSearchHit {
                        dex_file: dex_file.to_string(),
                        kind: "method".into(),
                        class_name: java_class,
                        member: Some(method_name),
                        matched_rule: rule,
                    });
                }
            }
        }

        // 3. Scan string pool for hardcoded constants / paths / checks
        for idx in 0..string_ids_size {
            if hits.len() >= MAX_DEX_HITS {
                break;
            }
            let Some(s) = read_dex_string(idx) else {
                continue;
            };
            if s.len() < 3 || s.starts_with('L') && s.ends_with(';') {
                continue;
            }
            let lower = s.to_ascii_lowercase();
            if let Some(rule) = match_target(&lower) {
                let preview: String = s.chars().take(120).collect();
                if seen.insert(format!("s:{preview}")) {
                    hits.push(DexSearchHit {
                        dex_file: dex_file.to_string(),
                        kind: "string".into(),
                        class_name: dex_file.to_string(),
                        member: Some(preview),
                        matched_rule: rule,
                    });
                }
            }
        }
    }

    Some((class_defs_size, method_ids_size, string_ids_size))
}

fn dex_descriptor_to_java(desc: &str) -> String {
    let trimmed = desc.trim();
    if let Some(inner) = trimmed.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        return inner.replace('/', ".");
    }
    trimmed.to_string()
}

fn is_noisy_framework_class(name: &str) -> bool {
    name.starts_with("android.")
        || name.starts_with("androidx.")
        || name.starts_with("kotlin.")
        || name.starts_with("kotlinx.")
        || name.starts_with("java.")
        || name.starts_with("javax.")
        || name.starts_with("com.google.android.")
        || name.starts_with("dalvik.")
}

fn read_uleb128(slice: &[u8]) -> Option<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for (idx, &byte) in slice.iter().take(5).enumerate() {
        result |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            return Some((result, idx + 1));
        }
        shift += 7;
    }
    None
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let bytes = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let bytes = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_dex() -> Vec<u8> {
        let strings = [
            "Lcom/demo/security/PinningGuard;",
            "Ljavax/net/ssl/X509TrustManager;",
            "checkServerTrusted",
            "AES/ECB/PKCS5Padding",
        ];
        // Layout:
        // 0..112 header
        // 112..128 string_ids (4 * 4)
        // 128..136 type_ids (2 * 4)
        // 136..144 method_ids (1 * 8)
        // 144..176 class_defs (1 * 32)
        // 176.. string data
        let mut buf = vec![0u8; 176];
        buf[0..8].copy_from_slice(b"dex\n035\0");
        buf[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        buf[60..64].copy_from_slice(&112u32.to_le_bytes());
        buf[64..68].copy_from_slice(&2u32.to_le_bytes());
        buf[68..72].copy_from_slice(&128u32.to_le_bytes());
        buf[88..92].copy_from_slice(&1u32.to_le_bytes());
        buf[92..96].copy_from_slice(&136u32.to_le_bytes());
        buf[96..100].copy_from_slice(&1u32.to_le_bytes());
        buf[100..104].copy_from_slice(&144u32.to_le_bytes());

        // Write string data and patch string_ids
        for (i, s) in strings.iter().enumerate() {
            let off = buf.len() as u32;
            buf[112 + i * 4..116 + i * 4].copy_from_slice(&off.to_le_bytes());
            buf.push(s.len() as u8); // ULEB128 len
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
        }
        // type_ids: 0 -> string 0, 1 -> string 1
        buf[128..132].copy_from_slice(&0u32.to_le_bytes());
        buf[132..136].copy_from_slice(&1u32.to_le_bytes());
        // method_id 0: class_idx=1 (X509TrustManager), proto=0, name_idx=2 (checkServerTrusted)
        buf[136..138].copy_from_slice(&1u16.to_le_bytes());
        buf[140..144].copy_from_slice(&2u32.to_le_bytes());
        // class_def 0: class_idx=0 (PinningGuard)
        buf[144..148].copy_from_slice(&0u32.to_le_bytes());
        buf
    }

    #[test]
    fn parses_synthetic_dex_classes_methods_and_security_presets() {
        let dex = build_synthetic_dex();
        let mut hits = Vec::new();
        let rules = rules_for_preset("ssl");
        let stats = inspect_dex_bytes("classes.dex", &dex, None, &rules, &mut hits)
            .expect("synthetic dex should parse");
        assert_eq!(stats, (1, 1, 4));
        assert!(hits
            .iter()
            .any(|h| h.member.as_deref() == Some("checkServerTrusted")));

        let mut crypto_hits = Vec::new();
        let crypto_rules = rules_for_preset("crypto");
        inspect_dex_bytes("classes.dex", &dex, None, &crypto_rules, &mut crypto_hits)
            .expect("crypto scan should succeed");
        assert!(crypto_hits
            .iter()
            .any(|h| h.member.as_deref() == Some("AES/ECB/PKCS5Padding")));
    }

    #[test]
    fn decodes_synthetic_android_binary_xml() {
        // Minimal AXML: header + UTF-8 string pool ["manifest", "package", "com.demo.app"] + start/end tag
        let strings = ["manifest", "package", "com.demo.app"];
        let mut sp = Vec::new();
        sp.extend_from_slice(&CHUNK_STRING_POOL.to_le_bytes());
        sp.extend_from_slice(&28u16.to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes()); // size placeholder
        sp.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes()); // styleCount
        sp.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8 flag
        let strings_start = 28 + strings.len() * 4;
        sp.extend_from_slice(&(strings_start as u32).to_le_bytes());
        sp.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
        let mut data_block = Vec::new();
        for s in strings {
            sp.extend_from_slice(&(data_block.len() as u32).to_le_bytes());
            data_block.push(s.len() as u8);
            data_block.push(s.len() as u8);
            data_block.extend_from_slice(s.as_bytes());
            data_block.push(0);
        }
        sp.extend_from_slice(&data_block);
        let sp_len = sp.len() as u32;
        sp[4..8].copy_from_slice(&sp_len.to_le_bytes());

        // Start tag <manifest package="com.demo.app">
        let mut start_tag = Vec::new();
        start_tag.extend_from_slice(&CHUNK_START_TAG.to_le_bytes());
        start_tag.extend_from_slice(&16u16.to_le_bytes());
        start_tag.extend_from_slice(&(36u32 + 20).to_le_bytes());
        start_tag.extend_from_slice(&1u32.to_le_bytes()); // line
        start_tag.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
        start_tag.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        start_tag.extend_from_slice(&0u32.to_le_bytes()); // name = manifest
        start_tag.extend_from_slice(&20u16.to_le_bytes()); // attrStart
        start_tag.extend_from_slice(&20u16.to_le_bytes()); // attrSize
        start_tag.extend_from_slice(&1u16.to_le_bytes()); // attrCount
        start_tag.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        start_tag.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        start_tag.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
                                                          // Attr 0: package="com.demo.app"
        start_tag.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        start_tag.extend_from_slice(&1u32.to_le_bytes()); // name = package
        start_tag.extend_from_slice(&2u32.to_le_bytes()); // rawValue = com.demo.app
        start_tag.extend_from_slice(&8u16.to_le_bytes()); // typed value size
        start_tag.push(0); // res0
        start_tag.push(0x03); // TYPE_STRING
        start_tag.extend_from_slice(&2u32.to_le_bytes()); // data

        let mut end_tag = Vec::new();
        end_tag.extend_from_slice(&CHUNK_END_TAG.to_le_bytes());
        end_tag.extend_from_slice(&16u16.to_le_bytes());
        end_tag.extend_from_slice(&24u32.to_le_bytes());
        end_tag.extend_from_slice(&1u32.to_le_bytes());
        end_tag.extend_from_slice(&u32::MAX.to_le_bytes());
        end_tag.extend_from_slice(&u32::MAX.to_le_bytes());
        end_tag.extend_from_slice(&0u32.to_le_bytes());

        let total = (8 + sp.len() + start_tag.len() + end_tag.len()) as u32;
        let mut axml = Vec::new();
        axml.extend_from_slice(&CHUNK_XML.to_le_bytes());
        axml.extend_from_slice(&8u16.to_le_bytes());
        axml.extend_from_slice(&total.to_le_bytes());
        axml.extend_from_slice(&sp);
        axml.extend_from_slice(&start_tag);
        axml.extend_from_slice(&end_tag);

        let decoded = decode_android_binary_xml(&axml).expect("AXML should decode");
        assert!(decoded.contains("<manifest package=\"com.demo.app\">"));
        assert!(decoded.contains("</manifest>"));
    }
}
