use super::{
    binary_security,
    package_signature::{self, HapProfileSummary},
    static_scanner,
};
use crate::models::{
    ApiError, MobilePackageAnalysis, MobilePlatform, PackageComponentInfo, PackageConfigItem,
    PackageConfigSeverity, PackageIcon,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use serde_json::Value as JsonValue;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use zip::ZipArchive;

const MAX_ARCHIVE_ENTRIES: usize = 50_000;
const MAX_JSON_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RESOURCES_INDEX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ICON_BYTES: u64 = 8 * 1024 * 1024;
const MAX_INNER_HAP_BYTES: u64 = 256 * 1024 * 1024;
const RES_TYPE_STRING: u32 = 9;
const RES_TYPE_BOOLEAN: u32 = 12;
const RES_TYPE_MEDIA: u32 = 19;
const RES_TYPE_PROFILE: u32 = 20;

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Default)]
struct ResourceIndex {
    /// Keyed by `(resource_type_code, name)` -> `(qualifier_priority, value)`
    by_name: HashMap<(u32, String), (usize, String)>,
    /// Keyed by `resource_id` -> `(qualifier_priority, value)`
    by_id: HashMap<u32, (usize, String)>,
}

impl ResourceIndex {
    fn insert(&mut self, id: u32, res_type: u32, name: &str, value: String, priority: usize) {
        let key = (res_type, name.to_string());
        match self.by_name.get(&key) {
            Some((existing_priority, _)) if *existing_priority <= priority => {}
            _ => {
                self.by_name.insert(key, (priority, value.clone()));
            }
        }
        match self.by_id.get(&id) {
            Some((existing_priority, _)) if *existing_priority <= priority => {}
            _ => {
                self.by_id.insert(id, (priority, value));
            }
        }
    }

    fn resolve_ref(&self, raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("$string:") {
            return self
                .by_name
                .get(&(RES_TYPE_STRING, rest.to_string()))
                .map(|(_, value)| value.clone());
        }
        if let Some(rest) = trimmed.strip_prefix("$media:") {
            return self
                .by_name
                .get(&(RES_TYPE_MEDIA, rest.to_string()))
                .map(|(_, value)| value.clone());
        }
        if let Some(rest) = trimmed.strip_prefix("$profile:") {
            return self
                .by_name
                .get(&(RES_TYPE_PROFILE, rest.to_string()))
                .map(|(_, value)| value.clone());
        }
        if let Some(rest) = trimmed.strip_prefix("$boolean:") {
            return self
                .by_name
                .get(&(RES_TYPE_BOOLEAN, rest.to_string()))
                .map(|(_, value)| value.clone());
        }
        None
    }

    fn resolve_id(&self, id: u32) -> Option<String> {
        self.by_id.get(&id).map(|(_, value)| value.clone())
    }
}

pub(crate) fn analyze_harmony_package(
    path: PathBuf,
    file_name: String,
    file_size: u64,
    md5: String,
    sha256: String,
    extension: &str,
) -> Result<MobilePackageAnalysis, ApiError> {
    let package_format = extension.to_ascii_uppercase();
    if extension == "app" {
        return analyze_harmony_app_pack(path, file_name, file_size, md5, sha256, package_format);
    }
    analyze_hap_archive(
        &path,
        path.to_string_lossy().into_owned(),
        file_name,
        file_size,
        md5,
        sha256,
        package_format,
        None,
    )
}

fn analyze_harmony_app_pack(
    path: PathBuf,
    file_name: String,
    file_size: u64,
    md5: String,
    sha256: String,
    package_format: String,
) -> Result<MobilePackageAnalysis, ApiError> {
    let outer_signature = package_signature::extract_hap_signature(&path);
    let mut file = File::open(&path)
        .map_err(|error| ApiError::new("invalid_harmony_package", error.to_string()))?;
    let mut archive = ZipArchive::new(&mut file)
        .map_err(|error| ApiError::new("invalid_harmony_package", error.to_string()))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(ApiError::new(
            "archive_too_large",
            "HarmonyOS package contains too many ZIP entries",
        ));
    }

    let outer_pack_info = read_zip_json(&mut archive, "pack.info");
    let preferred_entry = outer_pack_info
        .as_ref()
        .and_then(|json| json.get("packages"))
        .and_then(JsonValue::as_array)
        .and_then(|packages| {
            packages
                .iter()
                .find(|pkg| pkg.get("moduleType").and_then(JsonValue::as_str) == Some("entry"))
                .or_else(|| packages.first())
                .and_then(|pkg| pkg.get("name").and_then(JsonValue::as_str))
                .map(str::to_string)
        });

    let mut inner_hap_name: Option<String> = None;
    let mut inner_hap_size: u64 = 0;
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".hap") || lower.ends_with(".hsp")) {
            continue;
        }
        let is_preferred = preferred_entry
            .as_deref()
            .is_some_and(|wanted| name == wanted || name.ends_with(&format!("/{wanted}")));
        if is_preferred || inner_hap_name.is_none() {
            inner_hap_size = entry.size();
            inner_hap_name = Some(name);
            if is_preferred {
                break;
            }
        }
    }

    if let Some(inner_name) = inner_hap_name {
        if inner_hap_size > 0 && inner_hap_size <= MAX_INNER_HAP_BYTES {
            let mut nonce = [0u8; 8];
            let _ = getrandom::getrandom(&mut nonce);
            let nonce_hex = nonce
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let temp_path = std::env::temp_dir().join(format!("mobius-hap-{nonce_hex}.hap"));
            let _guard = TempFileGuard(temp_path.clone());
            if extract_zip_entry_to_file(&mut archive, &inner_name, &temp_path, MAX_INNER_HAP_BYTES)
                .is_ok()
            {
                let mut result = analyze_hap_archive(
                    &temp_path,
                    path.to_string_lossy().into_owned(),
                    file_name,
                    file_size,
                    md5,
                    sha256,
                    package_format,
                    outer_signature,
                )?;
                result.source = format!("harmonyAppPack({inner_name})");
                return Ok(result);
            }
        }
    }

    // Fallback: parse outer pack.info directly when no extractable inner HAP is available.
    let mut warnings =
        vec!["未在 .app 归档中提取到可解析的内部 .hap 模块，当前基于外层 pack.info 解析。".into()];
    let pack_summary = extract_pack_info_fields(outer_pack_info.as_ref());
    let package_name = pack_summary.bundle_name;
    let version_name = pack_summary.version_name;
    let version_code = pack_summary.version_code;
    let min_api = pack_summary.min_api;
    let target_api = pack_summary.target_api;
    if package_name.is_none() {
        warnings.push("未能从 pack.info 中读取 bundleName。".into());
    }
    let signature = outer_signature.map(|item| item.signature);
    Ok(MobilePackageAnalysis {
        platform: MobilePlatform::Harmony,
        package_format: Some(package_format),
        path: path.to_string_lossy().into_owned(),
        file_name,
        file_size,
        md5,
        sha256: Some(sha256),
        architectures: Vec::new(),
        source: "harmonyPackInfo".into(),
        fallback_used: true,
        package_name,
        display_name: None,
        version_name,
        version_code,
        minimum_os_version: min_api,
        target_sdk_version: target_api,
        debuggable: None,
        permissions: Vec::new(),
        usage_descriptions: BTreeMap::new(),
        icon: None,
        signature,
        configs: Vec::new(),
        components: Vec::new(),
        binary_security: Vec::new(),
        frameworks: Vec::new(),
        static_clues: None,
        protection: None,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn analyze_hap_archive(
    archive_path: &Path,
    display_path: String,
    file_name: String,
    file_size: u64,
    md5: String,
    sha256: String,
    package_format: String,
    outer_signature: Option<package_signature::HapSignatureExtraction>,
) -> Result<MobilePackageAnalysis, ApiError> {
    let mut file = File::open(archive_path)
        .map_err(|error| ApiError::new("invalid_harmony_package", error.to_string()))?;
    let mut archive = ZipArchive::new(&mut file)
        .map_err(|error| ApiError::new("invalid_harmony_package", error.to_string()))?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(ApiError::new(
            "archive_too_large",
            "HarmonyOS package contains too many ZIP entries",
        ));
    }

    let signature_extraction =
        package_signature::extract_hap_signature(archive_path).or(outer_signature);
    let profile_summary = signature_extraction
        .as_ref()
        .map(|item| item.profile.clone())
        .unwrap_or_default();

    let mut warnings = Vec::new();
    let res_index = read_zip_bytes(&mut archive, "resources.index", MAX_RESOURCES_INDEX_BYTES)
        .and_then(|bytes| parse_resources_index(&bytes))
        .unwrap_or_default();

    let module_json = read_zip_json(&mut archive, "module.json");
    let config_json = read_zip_json(&mut archive, "config.json");
    let pack_info = read_zip_json(&mut archive, "pack.info");

    let mut parsed = ParsedHarmonyManifest::default();
    let source;
    let fallback_used;
    if let Some(ref json) = module_json {
        parse_stage_module_json(json, &res_index, &mut parsed);
        source = "harmonyModuleJson".to_string();
        fallback_used = false;
    } else if let Some(ref json) = config_json {
        parse_fa_config_json(json, &res_index, &mut parsed);
        source = "harmonyConfigJson".to_string();
        fallback_used = false;
    } else if let Some(ref json) = pack_info {
        let pack_summary = extract_pack_info_fields(Some(json));
        parsed.bundle_name = pack_summary.bundle_name;
        parsed.version_name = pack_summary.version_name;
        parsed.version_code = pack_summary.version_code;
        parsed.min_api_version = pack_summary.min_api;
        parsed.target_api_version = pack_summary.target_api;
        source = "harmonyPackInfo".to_string();
        fallback_used = true;
        warnings.push("未找到 module.json 或 config.json，已降级使用 pack.info 解析。".into());
    } else {
        source = "harmonyZipFallback".to_string();
        fallback_used = true;
        warnings
            .push("未找到 module.json、config.json 或 pack.info，无法读取完整鸿蒙清单。".into());
    }

    if parsed.bundle_name.is_none() {
        parsed.bundle_name = profile_summary.bundle_name.clone();
    }

    // Scan archive for native ABIs, ArkTS bytecode, AOT files, and network security configs.
    let mut abis = BTreeSet::new();
    let mut abc_files = Vec::new();
    let mut abc_total_bytes = 0u64;
    let mut has_aot = false;
    let mut network_config_paths = Vec::new();
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let name = entry.name().trim_start_matches("./");
        if let Some(rest) = name.strip_prefix("libs/") {
            if let Some((abi, file_part)) = rest.split_once('/') {
                if !abi.is_empty() && file_part.to_ascii_lowercase().ends_with(".so") {
                    abis.insert(abi.to_string());
                }
            }
        }
        if name.to_ascii_lowercase().ends_with(".abc") {
            abc_files.push(name.to_string());
            abc_total_bytes = abc_total_bytes.saturating_add(entry.size());
        }
        if name.starts_with("an/") && entry.size() > 0 {
            has_aot = true;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with("network_config.json")
            || (lower.starts_with("resources/")
                && lower.contains("/profile/")
                && lower.ends_with(".json")
                && lower.contains("network"))
        {
            network_config_paths.push(name.to_string());
        }
    }

    let network_config = network_config_paths
        .iter()
        .find_map(|entry_path| read_zip_json(&mut archive, entry_path))
        .map(|json| analyze_harmony_network_config(&json));

    let icon = extract_harmony_icon(&mut archive, &parsed.icon_hints);

    let effective_debug = parsed.debug.or_else(|| {
        profile_summary
            .profile_type
            .as_deref()
            .map(|value| value.eq_ignore_ascii_case("debug"))
    });

    let configs = build_harmony_configs(
        &parsed,
        &profile_summary,
        signature_extraction
            .as_ref()
            .and_then(|item| item.signature.code_signed),
        network_config.as_ref(),
        &abc_files,
        abc_total_bytes,
        has_aot,
    );

    if parsed.bundle_name.is_none() {
        warnings.push("未能识别鸿蒙应用的 bundleName。".into());
    }

    let binary_security = binary_security::scan_archive_binaries(&mut archive, None);
    let frameworks = static_scanner::fingerprint_archive_frameworks(&mut archive);
    let static_clues = Some(static_scanner::scan_archive_static_assets(
        &mut archive,
        None,
    ));

    Ok(MobilePackageAnalysis {
        platform: MobilePlatform::Harmony,
        package_format: Some(package_format),
        path: display_path,
        file_name,
        file_size,
        md5,
        sha256: Some(sha256),
        architectures: abis.into_iter().collect(),
        source,
        fallback_used,
        package_name: parsed.bundle_name,
        display_name: parsed.display_name,
        version_name: parsed.version_name,
        version_code: parsed.version_code,
        minimum_os_version: parsed.min_api_version,
        target_sdk_version: parsed.target_api_version,
        debuggable: effective_debug,
        permissions: parsed.permissions.into_iter().collect(),
        usage_descriptions: parsed.permission_reasons,
        icon,
        signature: signature_extraction.map(|item| item.signature),
        configs,
        components: parsed.components,
        binary_security,
        frameworks,
        static_clues,
        protection: None,
        warnings,
    })
}

#[derive(Default)]
struct ParsedHarmonyManifest {
    bundle_name: Option<String>,
    display_name: Option<String>,
    version_name: Option<String>,
    version_code: Option<String>,
    min_api_version: Option<String>,
    target_api_version: Option<String>,
    api_release_type: Option<String>,
    vendor: Option<String>,
    bundle_type: Option<String>,
    debug: Option<bool>,
    module_name: Option<String>,
    module_type: Option<String>,
    main_element: Option<String>,
    device_types: Vec<String>,
    delivery_with_install: Option<bool>,
    installation_free: Option<bool>,
    compress_native_libs: Option<bool>,
    extract_native_libs: Option<bool>,
    keep_alive: Option<bool>,
    isolation_mode: Option<String>,
    allow_backup: Option<bool>,
    has_backup_extension: bool,
    backup_extension_name: Option<String>,
    cleartext_permitted_manifest: Option<bool>,
    permissions: BTreeSet<String>,
    permission_reasons: BTreeMap<String, String>,
    icon_hints: Vec<String>,
    components: Vec<PackageComponentInfo>,
}

fn resolve_text(raw: Option<&str>, id: Option<u64>, index: &ResourceIndex) -> Option<String> {
    if let Some(raw_str) = raw {
        if let Some(resolved) = index.resolve_ref(raw_str) {
            if !resolved.trim().is_empty() {
                return Some(resolved);
            }
        }
    }
    if let Some(numeric_id) = id.and_then(|v| u32::try_from(v).ok()) {
        if let Some(resolved) = index.resolve_id(numeric_id) {
            if !resolved.trim().is_empty() {
                return Some(resolved);
            }
        }
    }
    raw.filter(|value| !value.starts_with('$') && !value.trim().is_empty())
        .map(str::to_string)
}

fn push_icon_hint(
    raw: Option<&str>,
    id: Option<u64>,
    index: &ResourceIndex,
    hints: &mut Vec<String>,
) {
    if let Some(raw_str) = raw {
        if let Some(resolved) = index.resolve_ref(raw_str) {
            hints.push(resolved);
        } else if let Some(media_name) = raw_str.strip_prefix("$media:") {
            hints.push(format!("resources/base/media/{media_name}"));
        } else if !raw_str.starts_with('$') && !raw_str.is_empty() {
            hints.push(raw_str.to_string());
        }
    }
    if let Some(numeric_id) = id.and_then(|v| u32::try_from(v).ok()) {
        if let Some(resolved) = index.resolve_id(numeric_id) {
            hints.push(resolved);
        }
    }
}

fn parse_stage_module_json(
    root: &JsonValue,
    index: &ResourceIndex,
    out: &mut ParsedHarmonyManifest,
) {
    if let Some(app) = root.get("app").and_then(JsonValue::as_object) {
        out.bundle_name = app
            .get("bundleName")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.vendor = app
            .get("vendor")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.bundle_type = app
            .get("bundleType")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.version_name = app
            .get("versionName")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.version_code = app.get("versionCode").and_then(json_scalar_string);
        out.min_api_version = app
            .get("minAPIVersion")
            .or_else(|| app.get("compatibleSdkVersion"))
            .and_then(json_scalar_string);
        out.target_api_version = app
            .get("targetAPIVersion")
            .or_else(|| app.get("targetSdkVersion"))
            .and_then(json_scalar_string);
        out.api_release_type = app
            .get("apiReleaseType")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.debug = app.get("debug").and_then(JsonValue::as_bool);
        out.keep_alive = app.get("keepAlive").and_then(JsonValue::as_bool);
        out.display_name = resolve_text(
            app.get("label").and_then(JsonValue::as_str),
            app.get("labelId").and_then(JsonValue::as_u64),
            index,
        );
        push_icon_hint(
            app.get("icon").and_then(JsonValue::as_str),
            app.get("iconId").and_then(JsonValue::as_u64),
            index,
            &mut out.icon_hints,
        );
    }

    if let Some(module) = root.get("module").and_then(JsonValue::as_object) {
        out.module_name = module
            .get("name")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.module_type = module
            .get("type")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.main_element = module
            .get("mainElement")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.delivery_with_install = module
            .get("deliveryWithInstall")
            .and_then(JsonValue::as_bool);
        out.installation_free = module.get("installationFree").and_then(JsonValue::as_bool);
        out.compress_native_libs = module
            .get("compressNativeLibs")
            .and_then(JsonValue::as_bool);
        out.extract_native_libs = module.get("extractNativeLibs").and_then(JsonValue::as_bool);
        out.isolation_mode = module
            .get("isolationMode")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        if let Some(types) = module.get("deviceTypes").and_then(JsonValue::as_array) {
            out.device_types = types
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect();
        }
        if let Some(allow_backup) = module.get("allowBackup").and_then(JsonValue::as_bool) {
            out.allow_backup = Some(allow_backup);
        }
        if let Some(cleartext) = module
            .get("cleartextTraffic")
            .or_else(|| module.get("usesCleartext"))
            .and_then(JsonValue::as_bool)
        {
            out.cleartext_permitted_manifest = Some(cleartext);
        }

        if let Some(permissions) = module
            .get("requestPermissions")
            .and_then(JsonValue::as_array)
        {
            for item in permissions {
                let Some(name) = item.get("name").and_then(JsonValue::as_str) else {
                    continue;
                };
                out.permissions.insert(name.to_string());
                if let Some(reason) = resolve_text(
                    item.get("reason").and_then(JsonValue::as_str),
                    item.get("reasonId").and_then(JsonValue::as_u64),
                    index,
                ) {
                    out.permission_reasons.insert(name.to_string(), reason);
                }
            }
        }

        if let Some(abilities) = module.get("abilities").and_then(JsonValue::as_array) {
            for ability in abilities {
                let Some(name) = ability.get("name").and_then(JsonValue::as_str) else {
                    continue;
                };
                if out.display_name.is_none() {
                    out.display_name = resolve_text(
                        ability.get("label").and_then(JsonValue::as_str),
                        ability.get("labelId").and_then(JsonValue::as_u64),
                        index,
                    );
                }
                push_icon_hint(
                    ability.get("icon").and_then(JsonValue::as_str),
                    ability.get("iconId").and_then(JsonValue::as_u64),
                    index,
                    &mut out.icon_hints,
                );
                let (actions, schemes) = extract_harmony_skills(ability.get("skills"));
                let exported = ability
                    .get("exported")
                    .or_else(|| ability.get("visible"))
                    .and_then(JsonValue::as_bool);
                let permission = ability
                    .get("permissions")
                    .and_then(JsonValue::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(JsonValue::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|s| !s.is_empty());
                out.components.push(PackageComponentInfo {
                    kind: "ability".into(),
                    name: name.to_string(),
                    exported,
                    permission,
                    authorities: None,
                    actions,
                    schemes,
                });
            }
        }

        if let Some(extensions) = module
            .get("extensionAbilities")
            .and_then(JsonValue::as_array)
        {
            for ext in extensions {
                let Some(name) = ext.get("name").and_then(JsonValue::as_str) else {
                    continue;
                };
                let ext_type = ext
                    .get("type")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("extension");
                if ext_type.eq_ignore_ascii_case("backup") {
                    out.has_backup_extension = true;
                    out.backup_extension_name = Some(name.to_string());
                    if let Some(meta_list) = ext.get("metadata").and_then(JsonValue::as_array) {
                        for meta in meta_list {
                            if meta
                                .get("name")
                                .and_then(JsonValue::as_str)
                                .is_some_and(|n| n.eq_ignore_ascii_case("ohos.extension.backup"))
                            {
                                if let Some(val) = meta.get("value").and_then(JsonValue::as_str) {
                                    if val.eq_ignore_ascii_case("true") {
                                        out.allow_backup = Some(true);
                                    } else if val.eq_ignore_ascii_case("false") {
                                        out.allow_backup = Some(false);
                                    }
                                }
                            }
                        }
                    }
                    if out.allow_backup.is_none() {
                        out.allow_backup = Some(true);
                    }
                }
                let (actions, schemes) = extract_harmony_skills(ext.get("skills"));
                let exported = ext
                    .get("exported")
                    .or_else(|| ext.get("visible"))
                    .and_then(JsonValue::as_bool);
                let permission = ext
                    .get("permissions")
                    .and_then(JsonValue::as_array)
                    .map(|list| {
                        list.iter()
                            .filter_map(JsonValue::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|s| !s.is_empty());
                let authorities = ext
                    .get("uri")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string);
                out.components.push(PackageComponentInfo {
                    kind: format!("extension:{ext_type}"),
                    name: name.to_string(),
                    exported,
                    permission,
                    authorities,
                    actions,
                    schemes,
                });
            }
        }
    }
}

fn parse_fa_config_json(root: &JsonValue, index: &ResourceIndex, out: &mut ParsedHarmonyManifest) {
    if let Some(app) = root.get("app").and_then(JsonValue::as_object) {
        out.bundle_name = app
            .get("bundleName")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        out.vendor = app
            .get("vendor")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        if let Some(version) = app.get("version").and_then(JsonValue::as_object) {
            out.version_code = version.get("code").and_then(json_scalar_string);
            out.version_name = version
                .get("name")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
        }
        if let Some(api) = app.get("apiVersion").and_then(JsonValue::as_object) {
            out.min_api_version = api.get("compatible").and_then(json_scalar_string);
            out.target_api_version = api.get("target").and_then(json_scalar_string);
            out.api_release_type = api
                .get("releaseType")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
        }
    }

    if let Some(device_config) = root.get("deviceConfig").and_then(JsonValue::as_object) {
        if let Some(default_cfg) = device_config.get("default").and_then(JsonValue::as_object) {
            out.allow_backup = default_cfg.get("allowBackup").and_then(JsonValue::as_bool);
            out.keep_alive = default_cfg.get("keepAlive").and_then(JsonValue::as_bool);
            if let Some(net) = default_cfg.get("network").and_then(JsonValue::as_object) {
                out.cleartext_permitted_manifest =
                    net.get("cleartextTraffic").and_then(JsonValue::as_bool);
            }
        }
    }

    if let Some(module) = root.get("module").and_then(JsonValue::as_object) {
        out.main_element = module
            .get("mainAbility")
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        if let Some(distro) = module.get("distro").and_then(JsonValue::as_object) {
            out.module_name = distro
                .get("moduleName")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            out.module_type = distro
                .get("moduleType")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            out.delivery_with_install = distro
                .get("deliveryWithInstall")
                .and_then(JsonValue::as_bool);
            out.installation_free = distro.get("installationFree").and_then(JsonValue::as_bool);
        }
        if let Some(types) = module.get("deviceType").and_then(JsonValue::as_array) {
            out.device_types = types
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect();
        }
        if let Some(reqs) = module.get("reqPermissions").and_then(JsonValue::as_array) {
            for item in reqs {
                if let Some(name) = item.get("name").and_then(JsonValue::as_str) {
                    out.permissions.insert(name.to_string());
                    if let Some(reason) =
                        resolve_text(item.get("reason").and_then(JsonValue::as_str), None, index)
                    {
                        out.permission_reasons.insert(name.to_string(), reason);
                    }
                }
            }
        }
        if let Some(abilities) = module.get("abilities").and_then(JsonValue::as_array) {
            for ability in abilities {
                let Some(name) = ability.get("name").and_then(JsonValue::as_str) else {
                    continue;
                };
                if out.display_name.is_none() {
                    out.display_name = resolve_text(
                        ability.get("label").and_then(JsonValue::as_str),
                        ability.get("labelId").and_then(JsonValue::as_u64),
                        index,
                    );
                }
                push_icon_hint(
                    ability.get("icon").and_then(JsonValue::as_str),
                    ability.get("iconId").and_then(JsonValue::as_u64),
                    index,
                    &mut out.icon_hints,
                );
                let (actions, schemes) = extract_harmony_skills(ability.get("skills"));
                let kind = ability
                    .get("type")
                    .and_then(JsonValue::as_str)
                    .map(|t| format!("ability:{t}"))
                    .unwrap_or_else(|| "ability".into());
                out.components.push(PackageComponentInfo {
                    kind,
                    name: name.to_string(),
                    exported: ability.get("visible").and_then(JsonValue::as_bool),
                    permission: None,
                    authorities: ability
                        .get("uri")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string),
                    actions,
                    schemes,
                });
            }
        }
    }
}

fn extract_harmony_skills(skills: Option<&JsonValue>) -> (Vec<String>, Vec<String>) {
    let mut actions = BTreeSet::new();
    let mut schemes = BTreeSet::new();
    if let Some(list) = skills.and_then(JsonValue::as_array) {
        for skill in list {
            if let Some(action_list) = skill.get("actions").and_then(JsonValue::as_array) {
                for action in action_list.iter().filter_map(JsonValue::as_str) {
                    actions.insert(action.to_string());
                }
            }
            if let Some(uris) = skill.get("uris").and_then(JsonValue::as_array) {
                for uri in uris {
                    let scheme = uri.get("scheme").and_then(JsonValue::as_str).unwrap_or("");
                    let host = uri.get("host").and_then(JsonValue::as_str).unwrap_or("");
                    if !scheme.is_empty() {
                        if !host.is_empty() {
                            schemes.insert(format!("{scheme}://{host}"));
                        } else {
                            schemes.insert(format!("{scheme}://"));
                        }
                    }
                }
            }
        }
    }
    (actions.into_iter().collect(), schemes.into_iter().collect())
}

struct HarmonyNetworkConfigSummary {
    cleartext_permitted: Option<bool>,
    trust_user_ca: Option<bool>,
    custom_ca_paths: Vec<String>,
    domain_count: usize,
}

fn analyze_harmony_network_config(root: &JsonValue) -> HarmonyNetworkConfigSummary {
    let net = root.get("network-security-config").unwrap_or(root);
    let base = net.get("base-config").and_then(JsonValue::as_object);
    let cleartext_permitted = base
        .and_then(|cfg| {
            cfg.get("cleartext-permitted")
                .or_else(|| cfg.get("cleartextTrafficPermitted"))
        })
        .and_then(JsonValue::as_bool);
    let mut trust_user_ca = base
        .and_then(|cfg| cfg.get("trust-global-user-ca"))
        .and_then(JsonValue::as_bool);
    let mut custom_ca_paths = Vec::new();
    if let Some(anchors) = base
        .and_then(|cfg| cfg.get("trust-anchors"))
        .and_then(JsonValue::as_array)
    {
        for anchor in anchors {
            if let Some(certs) = anchor.get("certificates").and_then(JsonValue::as_str) {
                custom_ca_paths.push(certs.to_string());
            }
        }
    }
    let domains = net
        .get("domain-config")
        .and_then(JsonValue::as_array)
        .map(|items| {
            for item in items {
                if item
                    .get("trust-global-user-ca")
                    .and_then(JsonValue::as_bool)
                    == Some(true)
                {
                    trust_user_ca = Some(true);
                }
            }
            items.len()
        })
        .unwrap_or(0);

    HarmonyNetworkConfigSummary {
        cleartext_permitted,
        trust_user_ca,
        custom_ca_paths,
        domain_count: domains,
    }
}

fn build_harmony_configs(
    parsed: &ParsedHarmonyManifest,
    profile: &HapProfileSummary,
    code_signed: Option<bool>,
    network_config: Option<&HarmonyNetworkConfigSummary>,
    abc_files: &[String],
    abc_total_bytes: u64,
    has_aot: bool,
) -> Vec<PackageConfigItem> {
    let mut items = Vec::new();

    // 1. debug
    let debug_val = parsed.debug.or_else(|| {
        profile
            .profile_type
            .as_deref()
            .map(|value| value.eq_ignore_ascii_case("debug"))
    });
    items.push(PackageConfigItem {
        key: "debug".into(),
        label: "调试模式 (debug)".into(),
        value: match debug_val {
            Some(true) => "true (可调试)".into(),
            Some(false) => "false (正式发布)".into(),
            None => "未声明".into(),
        },
        severity: match debug_val {
            Some(true) => PackageConfigSeverity::Danger,
            Some(false) => PackageConfigSeverity::Safe,
            None => PackageConfigSeverity::Info,
        },
        detail: profile
            .profile_type
            .as_ref()
            .map(|p| format!("Profile 类型：{p}")),
    });

    // 2. allowBackup / BackupExtensionAbility
    let backup_value = if parsed.has_backup_extension {
        format!(
            "已声明 BackupExtensionAbility{}",
            parsed
                .backup_extension_name
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        )
    } else if let Some(allowed) = parsed.allow_backup {
        if allowed {
            "true (允许备份)".into()
        } else {
            "false (禁止备份)".into()
        }
    } else {
        "未声明备份扩展".into()
    };
    let backup_severity = if parsed.allow_backup == Some(true) || parsed.has_backup_extension {
        PackageConfigSeverity::Warning
    } else if parsed.allow_backup == Some(false) {
        PackageConfigSeverity::Safe
    } else {
        PackageConfigSeverity::Info
    };
    items.push(PackageConfigItem {
        key: "allowBackup".into(),
        label: "应用数据备份 (Backup)".into(),
        value: backup_value,
        severity: backup_severity,
        detail: Some(
            "Stage 模型通过 BackupExtensionAbility 及 ohos.extension.backup 元数据控制备份能力。"
                .into(),
        ),
    });

    // 3. Cleartext / Network Security Config
    let cleartext = network_config
        .and_then(|cfg| cfg.cleartext_permitted)
        .or(parsed.cleartext_permitted_manifest);
    items.push(PackageConfigItem {
        key: "cleartextTraffic".into(),
        label: "明文 HTTP 流量 (cleartext)".into(),
        value: match cleartext {
            Some(true) => "允许明文 HTTP".into(),
            Some(false) => "禁止明文 HTTP".into(),
            None => "默认配置（未显式限制）".into(),
        },
        severity: match cleartext {
            Some(true) => PackageConfigSeverity::Warning,
            Some(false) => PackageConfigSeverity::Safe,
            None => PackageConfigSeverity::Info,
        },
        detail: network_config.map(|cfg| {
            format!(
                "已解析 network_config.json · 域名策略 {} 项{}",
                cfg.domain_count,
                if cfg.trust_user_ca == Some(true) {
                    " · 信任用户 CA"
                } else {
                    ""
                }
            )
        }),
    });

    if let Some(cfg) = network_config {
        if cfg.trust_user_ca.is_some() || !cfg.custom_ca_paths.is_empty() {
            items.push(PackageConfigItem {
                key: "networkSecurityConfig".into(),
                label: "网络安全与证书信任".into(),
                value: if cfg.trust_user_ca == Some(true) {
                    "信任全局用户 CA".into()
                } else if !cfg.custom_ca_paths.is_empty() {
                    format!("自定义 CA ({})", cfg.custom_ca_paths.join(", "))
                } else {
                    "仅系统 CA".into()
                },
                severity: if cfg.trust_user_ca == Some(true) {
                    PackageConfigSeverity::Warning
                } else {
                    PackageConfigSeverity::Info
                },
                detail: Some("抓包/中间人分析时用于确认是否接受用户根证书或固定证书路径。".into()),
            });
        }
    }

    // 4. Privilege Level (APL) & Distribution
    if let Some(apl) = &profile.apl {
        items.push(PackageConfigItem {
            key: "apl".into(),
            label: "权限等级 (APL)".into(),
            value: apl.clone(),
            severity: if apl == "normal" {
                PackageConfigSeverity::Info
            } else {
                PackageConfigSeverity::Warning
            },
            detail: profile
                .distribution_type
                .as_ref()
                .map(|dist| format!("分发类型：{dist}")),
        });
    }

    // 5. CodeSign & ArkTS Bytecode
    if let Some(signed) = code_signed {
        items.push(PackageConfigItem {
            key: "codeSigned".into(),
            label: "HAP 代码签名 (CodeSign)".into(),
            value: if signed {
                "已包含 CodeSign 属性块".into()
            } else {
                "未包含 CodeSign 属性块".into()
            },
            severity: if signed {
                PackageConfigSeverity::Safe
            } else {
                PackageConfigSeverity::Info
            },
            detail: Some("控制 .abc / .so 的 fs-verity 完整性校验。".into()),
        });
    }

    if !abc_files.is_empty() {
        items.push(PackageConfigItem {
            key: "arkTsBytecode".into(),
            label: "ArkTS 字节码 (.abc)".into(),
            value: format!(
                "{} 个文件 ({:.1} KB){}",
                abc_files.len(),
                abc_total_bytes as f64 / 1024.0,
                if has_aot { " · 含 AOT(an/)" } else { "" }
            ),
            severity: PackageConfigSeverity::Info,
            detail: Some(
                abc_files
                    .iter()
                    .take(4)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        });
    }

    if let Some(main_el) = &parsed.main_element {
        items.push(PackageConfigItem {
            key: "mainElement".into(),
            label: "入口组件 (mainElement)".into(),
            value: main_el.clone(),
            severity: PackageConfigSeverity::Info,
            detail: parsed.module_type.as_ref().map(|t| {
                format!(
                    "模块：{} ({t})",
                    parsed.module_name.as_deref().unwrap_or("—")
                )
            }),
        });
    }

    if !parsed.device_types.is_empty() {
        items.push(PackageConfigItem {
            key: "deviceTypes".into(),
            label: "支持设备类型".into(),
            value: parsed.device_types.join(", "),
            severity: PackageConfigSeverity::Info,
            detail: None,
        });
    }

    if let Some(compress) = parsed.compress_native_libs.or(parsed.extract_native_libs) {
        items.push(PackageConfigItem {
            key: "compressNativeLibs".into(),
            label: "原生库压缩 (compressNativeLibs)".into(),
            value: compress.to_string(),
            severity: PackageConfigSeverity::Info,
            detail: None,
        });
    }

    if let Some(free) = parsed.installation_free {
        items.push(PackageConfigItem {
            key: "installationFree".into(),
            label: "免安装元服务 (installationFree)".into(),
            value: free.to_string(),
            severity: PackageConfigSeverity::Info,
            detail: None,
        });
    }

    if let Some(isolation) = &parsed.isolation_mode {
        items.push(PackageConfigItem {
            key: "isolationMode".into(),
            label: "进程隔离模式 (isolationMode)".into(),
            value: isolation.clone(),
            severity: PackageConfigSeverity::Info,
            detail: None,
        });
    }

    items
}

#[derive(Default)]
struct PackInfoSummary {
    bundle_name: Option<String>,
    version_name: Option<String>,
    version_code: Option<String>,
    min_api: Option<String>,
    target_api: Option<String>,
}

fn extract_pack_info_fields(pack_info: Option<&JsonValue>) -> PackInfoSummary {
    let Some(summary) = pack_info
        .and_then(|json| json.get("summary"))
        .and_then(JsonValue::as_object)
    else {
        return PackInfoSummary::default();
    };
    let app = summary.get("app").and_then(JsonValue::as_object);
    let bundle_name = app
        .and_then(|a| a.get("bundleName"))
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let version = app
        .and_then(|a| a.get("version"))
        .and_then(JsonValue::as_object);
    let version_name = version
        .and_then(|v| v.get("name"))
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let version_code = version
        .and_then(|v| v.get("code"))
        .and_then(json_scalar_string);
    let first_module = summary
        .get("modules")
        .and_then(JsonValue::as_array)
        .and_then(|list| list.first())
        .and_then(JsonValue::as_object);
    let api = first_module
        .and_then(|m| m.get("apiVersion"))
        .and_then(JsonValue::as_object);
    let min_api = api
        .and_then(|a| a.get("compatible"))
        .and_then(json_scalar_string);
    let target_api = api
        .and_then(|a| a.get("target"))
        .and_then(json_scalar_string);
    PackInfoSummary {
        bundle_name,
        version_name,
        version_code,
        min_api,
        target_api,
    }
}

fn extract_harmony_icon(
    archive: &mut ZipArchive<&mut File>,
    hints: &[String],
) -> Option<PackageIcon> {
    let mut best_name: Option<(i32, String)> = None;
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let name = entry.name().trim_start_matches("./");
        let lower = name.to_ascii_lowercase();
        let supported = lower.ends_with(".png")
            || lower.ends_with(".webp")
            || lower.ends_with(".jpg")
            || lower.ends_with(".jpeg");
        if !supported || entry.size() == 0 || entry.size() > MAX_ICON_BYTES {
            continue;
        }
        let mut score = 0i32;
        for hint in hints {
            let norm = hint.trim_start_matches("./").to_ascii_lowercase();
            let norm_no_ext = norm
                .strip_suffix(".png")
                .or_else(|| norm.strip_suffix(".webp"))
                .or_else(|| norm.strip_suffix(".jpg"))
                .unwrap_or(&norm);
            if lower == norm || lower.ends_with(&format!("/{norm}")) {
                score = score.max(100);
            } else if lower.contains(norm_no_ext) && !norm_no_ext.is_empty() {
                score = score.max(85);
            }
        }
        if score == 0 && lower.starts_with("resources/") && lower.contains("/media/") {
            if lower.contains("app_icon") || lower.contains("layered_image") {
                score = 65;
            } else if lower.contains("icon") {
                score = 50;
            }
        }
        if score > 0 {
            let candidate = (score, name.to_string());
            let is_better = match best_name.as_ref() {
                Some((best_score, _)) => score > *best_score,
                None => true,
            };
            if is_better {
                best_name = Some(candidate);
            }
        }
    }
    let (_, entry_name) = best_name?;
    let bytes = read_zip_bytes(archive, &entry_name, MAX_ICON_BYTES)?;
    let mime = if entry_name.to_ascii_lowercase().ends_with(".webp") {
        "image/webp"
    } else if entry_name.to_ascii_lowercase().ends_with(".jpg")
        || entry_name.to_ascii_lowercase().ends_with(".jpeg")
    {
        "image/jpeg"
    } else {
        "image/png"
    };
    Some(PackageIcon {
        archive_path: entry_name,
        mime_type: mime.into(),
        size_bytes: bytes.len() as u64,
        data_base64: BASE64_STANDARD.encode(bytes),
    })
}

fn json_scalar_string(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        JsonValue::Number(num) => Some(num.to_string()),
        _ => None,
    }
}

fn read_zip_json(archive: &mut ZipArchive<&mut File>, name: &str) -> Option<JsonValue> {
    let bytes = read_zip_bytes(archive, name, MAX_JSON_BYTES)?;
    serde_json::from_slice(&bytes).ok()
}

fn read_zip_bytes(
    archive: &mut ZipArchive<&mut File>,
    name: &str,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    let mut entry = archive.by_name(name).ok()?;
    if entry.size() > max_bytes {
        return None;
    }
    let mut bytes = Vec::with_capacity(entry.size() as usize);
    entry
        .by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    Some(bytes)
}

fn extract_zip_entry_to_file(
    archive: &mut ZipArchive<&mut File>,
    entry_name: &str,
    destination: &Path,
    max_bytes: u64,
) -> Result<(), ApiError> {
    let mut entry = archive
        .by_name(entry_name)
        .map_err(|error| ApiError::new("invalid_harmony_package", error.to_string()))?;
    if entry.size() > max_bytes {
        return Err(ApiError::new(
            "archive_too_large",
            "Inner HarmonyOS HAP exceeds the extraction limit",
        ));
    }
    let mut out =
        File::create(destination).map_err(|error| ApiError::new("io_error", error.to_string()))?;
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = entry
            .read(&mut buf)
            .map_err(|error| ApiError::new("io_error", error.to_string()))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_bytes {
            return Err(ApiError::new(
                "archive_too_large",
                "Inner HarmonyOS HAP exceeded the decompression safety limit",
            ));
        }
        out.write_all(&buf[..read])
            .map_err(|error| ApiError::new("io_error", error.to_string()))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// OpenHarmony binary `resources.index` parser (Restool v1 & RestoolV2 v2)
// Reference: OpenHarmony global_resource_management & Ylarod/asc-rs (asc-hap)
// ---------------------------------------------------------------------------

fn parse_resources_index(bytes: &[u8]) -> Option<ResourceIndex> {
    if bytes.len() < 136 {
        return None;
    }
    let version_bytes = &bytes[..128];
    let version_end = version_bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(128);
    let version_str = std::str::from_utf8(&version_bytes[..version_end]).ok()?;
    if version_str.starts_with("RestoolV2") {
        parse_resources_index_v2(bytes)
    } else if version_str.starts_with("Restool") {
        parse_resources_index_v1(bytes)
    } else {
        None
    }
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn qualifier_priority(params: &[(u32, u32)]) -> usize {
    if params.is_empty() {
        return 0; // base / default qualifier wins
    }
    let mut score = params.len() * 10;
    for &(key, value) in params {
        // KeyType::LANGUAGE == 0; ASCII two-char code packed in u16 (e.g. 'z'<<8 | 'h' or 'e'<<8 | 'n')
        if key == 0 {
            let b0 = ((value >> 8) & 0xff) as u8;
            let b1 = (value & 0xff) as u8;
            if [b0, b1] == *b"zh" || [b1, b0] == *b"zh" {
                score = score.saturating_sub(8);
            } else if [b0, b1] == *b"en" || [b1, b0] == *b"en" {
                score = score.saturating_sub(5);
            }
        }
    }
    score
}

fn parse_resources_index_v1(bytes: &[u8]) -> Option<ResourceIndex> {
    let mut cursor = 128usize;
    let _file_size = read_le_u32(bytes, cursor)?;
    cursor += 4;
    let key_count = read_le_u32(bytes, cursor)? as usize;
    cursor += 4;
    if key_count > 4096 {
        return None;
    }

    let mut id_sets = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        if bytes.get(cursor..cursor + 4)? != b"KEYS" {
            return None;
        }
        cursor += 4;
        let id_set_offset = read_le_u32(bytes, cursor)? as usize;
        cursor += 4;
        let param_count = read_le_u32(bytes, cursor)? as usize;
        cursor += 4;
        if param_count > 64 {
            return None;
        }
        let mut params = Vec::with_capacity(param_count);
        for _ in 0..param_count {
            let k = read_le_u32(bytes, cursor)?;
            let v = read_le_u32(bytes, cursor + 4)?;
            cursor += 8;
            params.push((k, v));
        }
        id_sets.push((id_set_offset, qualifier_priority(&params)));
    }

    let mut index = ResourceIndex::default();
    let mut total_records = 0usize;
    for (offset, priority) in id_sets {
        let mut pos = offset;
        if bytes.get(pos..pos + 4)? != b"IDSS" {
            continue;
        }
        pos += 4;
        let id_count = read_le_u32(bytes, pos)? as usize;
        pos += 4;
        if id_count > 100_000 {
            continue;
        }
        for _ in 0..id_count {
            if total_records >= 100_000 {
                break;
            }
            total_records += 1;
            let id = read_le_u32(bytes, pos)?;
            let rec_offset = read_le_u32(bytes, pos + 4)? as usize;
            pos += 8;

            let Some(rec_size) = read_le_u32(bytes, rec_offset).map(|s| s as usize) else {
                continue;
            };
            let Some(rec_end) = rec_offset
                .checked_add(4)
                .and_then(|s| s.checked_add(rec_size))
            else {
                continue;
            };
            let Some(rec) = bytes.get(rec_offset + 4..rec_end) else {
                continue;
            };
            if rec.len() < 12 {
                continue;
            }
            let res_type = read_le_u32(rec, 0)?;
            let found_id = read_le_u32(rec, 4)?;
            if found_id != id {
                continue;
            }
            let value_len = read_le_u16(rec, 8)? as usize;
            let Some(value_end) = 10usize.checked_add(value_len) else {
                continue;
            };
            let Some(value_raw) = rec.get(10..value_end) else {
                continue;
            };
            let Some(name_len) = read_le_u16(rec, value_end).map(|l| l as usize) else {
                continue;
            };
            let Some(name_end) = value_end
                .checked_add(2)
                .and_then(|s| s.checked_add(name_len))
            else {
                continue;
            };
            let Some(name_raw) = rec.get(value_end + 2..name_end) else {
                continue;
            };
            let value_trimmed = value_raw.strip_suffix(&[0]).unwrap_or(value_raw);
            let name_trimmed = name_raw.strip_suffix(&[0]).unwrap_or(name_raw);
            if matches!(
                res_type,
                RES_TYPE_STRING | RES_TYPE_MEDIA | RES_TYPE_PROFILE | RES_TYPE_BOOLEAN
            ) {
                let name = String::from_utf8_lossy(name_trimmed);
                let value = String::from_utf8_lossy(value_trimmed).into_owned();
                if !name.is_empty() && !value.is_empty() {
                    index.insert(id, res_type, &name, value, priority);
                }
            }
        }
    }
    Some(index)
}

fn parse_resources_index_v2(bytes: &[u8]) -> Option<ResourceIndex> {
    let mut cursor = 128usize;
    let _file_size = read_le_u32(bytes, cursor)?;
    cursor += 4;
    let key_count = read_le_u32(bytes, cursor)? as usize;
    cursor += 4;
    let data_offset = read_le_u32(bytes, cursor)? as usize;
    cursor += 4;
    if key_count > 4096 || bytes.get(data_offset..data_offset + 4)? != b"DATA" {
        return None;
    }

    let mut config_priorities = HashMap::with_capacity(key_count);
    for _ in 0..key_count {
        if bytes.get(cursor..cursor + 4)? != b"KEYS" {
            return None;
        }
        cursor += 4;
        let config_id = read_le_u32(bytes, cursor)?;
        cursor += 4;
        let param_count = read_le_u32(bytes, cursor)? as usize;
        cursor += 4;
        if param_count > 64 {
            return None;
        }
        let mut params = Vec::with_capacity(param_count);
        for _ in 0..param_count {
            let k = read_le_u32(bytes, cursor)?;
            let v = read_le_u32(bytes, cursor + 4)?;
            cursor += 8;
            params.push((k, v));
        }
        config_priorities.insert(config_id, qualifier_priority(&params));
    }

    if bytes.get(cursor..cursor + 4)? != b"IDSS" {
        return None;
    }
    cursor += 4;
    let _id_block_len = read_le_u32(bytes, cursor)?;
    cursor += 4;
    let type_count = read_le_u32(bytes, cursor)? as usize;
    cursor += 4;
    let _total_id_count = read_le_u32(bytes, cursor)?;
    cursor += 4;
    if type_count > 256 {
        return None;
    }

    let mut index = ResourceIndex::default();
    let mut total_items = 0usize;
    for _ in 0..type_count {
        let res_type = read_le_u32(bytes, cursor)?;
        cursor += 4;
        let _type_block_len = read_le_u32(bytes, cursor)?;
        cursor += 4;
        let item_count = read_le_u32(bytes, cursor)? as usize;
        cursor += 4;
        if item_count > 100_000 {
            return None;
        }
        for _ in 0..item_count {
            if total_items >= 100_000 {
                break;
            }
            total_items += 1;
            let id = read_le_u32(bytes, cursor)?;
            let info_offset = read_le_u32(bytes, cursor + 4)? as usize;
            let name_len = read_le_u32(bytes, cursor + 8)? as usize;
            cursor += 12;
            let name_bytes = bytes.get(cursor..cursor.checked_add(name_len)?)?;
            cursor += name_len;

            if !matches!(
                res_type,
                RES_TYPE_STRING | RES_TYPE_MEDIA | RES_TYPE_PROFILE | RES_TYPE_BOOLEAN
            ) {
                continue;
            }
            let name = String::from_utf8_lossy(name_bytes.strip_suffix(&[0]).unwrap_or(name_bytes));
            if name.is_empty() {
                continue;
            }
            let Some(found_id) = read_le_u32(bytes, info_offset) else {
                continue;
            };
            if found_id != id {
                continue;
            }
            let Some(value_count) = read_le_u32(bytes, info_offset + 8).map(|c| c as usize) else {
                continue;
            };
            let mut row_pos = info_offset + 12;
            for _ in 0..value_count.min(256) {
                let Some(config_id) = read_le_u32(bytes, row_pos) else {
                    break;
                };
                let Some(value_offset) = read_le_u32(bytes, row_pos + 4).map(|v| v as usize) else {
                    break;
                };
                row_pos += 8;
                let priority = config_priorities.get(&config_id).copied().unwrap_or(100);
                let Some(value_len) = read_le_u16(bytes, value_offset).map(|l| l as usize) else {
                    continue;
                };
                let Some(value_bytes) = bytes.get(value_offset + 2..value_offset + 2 + value_len)
                else {
                    continue;
                };
                let value =
                    String::from_utf8_lossy(value_bytes.strip_suffix(&[0]).unwrap_or(value_bytes))
                        .into_owned();
                if !value.is_empty() {
                    index.insert(id, res_type, &name, value, priority);
                }
            }
        }
    }
    Some(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn build_restool_v1_index(entries: &[(u32, u32, &str, &str)]) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        buf[..13].copy_from_slice(b"Restool 4.005");
        let file_size_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes()); // placeholder fileSize
        buf.extend_from_slice(&1u32.to_le_bytes()); // keyCount = 1

        // KEYS entry (base qualifier, paramCount = 0)
        buf.extend_from_slice(b"KEYS");
        let id_set_offset_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes()); // placeholder idSetOffset
        buf.extend_from_slice(&0u32.to_le_bytes()); // paramCount = 0

        let id_set_offset = buf.len() as u32;
        buf[id_set_offset_pos..id_set_offset_pos + 4].copy_from_slice(&id_set_offset.to_le_bytes());
        buf.extend_from_slice(b"IDSS");
        buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());

        let mut rec_offset_positions = Vec::new();
        for &(id, _, _, _) in entries {
            buf.extend_from_slice(&id.to_le_bytes());
            rec_offset_positions.push(buf.len());
            buf.extend_from_slice(&0u32.to_le_bytes());
        }

        for (&(id, res_type, name, value), &offset_pos) in
            entries.iter().zip(rec_offset_positions.iter())
        {
            let rec_offset = buf.len() as u32;
            buf[offset_pos..offset_pos + 4].copy_from_slice(&rec_offset.to_le_bytes());
            let mut val_bytes = value.as_bytes().to_vec();
            val_bytes.push(0);
            let mut name_bytes = name.as_bytes().to_vec();
            name_bytes.push(0);
            let body_len = (4 + 4 + 2 + val_bytes.len() + 2 + name_bytes.len()) as u32;
            buf.extend_from_slice(&body_len.to_le_bytes());
            buf.extend_from_slice(&res_type.to_le_bytes());
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(&(val_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&val_bytes);
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&name_bytes);
        }

        let total = buf.len() as u32;
        buf[file_size_pos..file_size_pos + 4].copy_from_slice(&total.to_le_bytes());
        buf
    }

    fn build_restool_v2_index(entries: &[(u32, u32, &str, &str)]) -> Vec<u8> {
        let mut buf = vec![0u8; 128];
        buf[..15].copy_from_slice(b"RestoolV2 5.001");
        let file_size_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes()); // keyCount = 1
        let data_offset_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());

        // KEYS (configId = 0, paramCount = 0)
        buf.extend_from_slice(b"KEYS");
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());

        // Group by type
        let mut grouped: BTreeMap<u32, Vec<(u32, &str, &str)>> = BTreeMap::new();
        for &(id, res_type, name, value) in entries {
            grouped.entry(res_type).or_default().push((id, name, value));
        }

        buf.extend_from_slice(b"IDSS");
        buf.extend_from_slice(&0u32.to_le_bytes()); // id block length
        buf.extend_from_slice(&(grouped.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());

        let mut info_offset_positions = Vec::new();
        for (res_type, items) in &grouped {
            buf.extend_from_slice(&res_type.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // type block length
            buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
            for &(id, name, value) in items {
                buf.extend_from_slice(&id.to_le_bytes());
                info_offset_positions.push((id, value, buf.len()));
                buf.extend_from_slice(&0u32.to_le_bytes()); // infoOffset placeholder
                buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
                buf.extend_from_slice(name.as_bytes());
            }
        }

        let data_offset = buf.len() as u32;
        buf[data_offset_pos..data_offset_pos + 4].copy_from_slice(&data_offset.to_le_bytes());
        buf.extend_from_slice(b"DATA");
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());

        let mut value_offset_positions = Vec::new();
        for &(id, value, info_pos) in &info_offset_positions {
            let info_offset = buf.len() as u32;
            buf[info_pos..info_pos + 4].copy_from_slice(&info_offset.to_le_bytes());
            buf.extend_from_slice(&id.to_le_bytes());
            buf.extend_from_slice(&20u32.to_le_bytes()); // length
            buf.extend_from_slice(&1u32.to_le_bytes()); // valueCount
            buf.extend_from_slice(&0u32.to_le_bytes()); // configId
            value_offset_positions.push((value, buf.len()));
            buf.extend_from_slice(&0u32.to_le_bytes());
        }

        for (value, val_pos) in value_offset_positions {
            let value_offset = buf.len() as u32;
            buf[val_pos..val_pos + 4].copy_from_slice(&value_offset.to_le_bytes());
            buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
            buf.extend_from_slice(value.as_bytes());
        }

        let total = buf.len() as u32;
        buf[file_size_pos..file_size_pos + 4].copy_from_slice(&total.to_le_bytes());
        buf
    }

    #[test]
    fn parses_restool_v1_and_v2_resources_index() {
        let v1 = build_restool_v1_index(&[
            (0x0100_0001, RES_TYPE_STRING, "app_name", "鸿蒙测试应用"),
            (
                0x0100_0002,
                RES_TYPE_MEDIA,
                "app_icon",
                "resources/base/media/app_icon.png",
            ),
        ]);
        let idx1 = parse_resources_index(&v1).expect("v1 index");
        assert_eq!(
            idx1.resolve_ref("$string:app_name").as_deref(),
            Some("鸿蒙测试应用")
        );
        assert_eq!(
            idx1.resolve_ref("$media:app_icon").as_deref(),
            Some("resources/base/media/app_icon.png")
        );

        let v2 = build_restool_v2_index(&[
            (0x0100_0003, RES_TYPE_STRING, "entry_label", "Stage V2 App"),
            (
                0x0100_0004,
                RES_TYPE_MEDIA,
                "layered_icon",
                "resources/base/media/layered_icon.png",
            ),
        ]);
        let idx2 = parse_resources_index(&v2).expect("v2 index");
        assert_eq!(
            idx2.resolve_ref("$string:entry_label").as_deref(),
            Some("Stage V2 App")
        );
        assert_eq!(
            idx2.resolve_id(0x0100_0004).as_deref(),
            Some("resources/base/media/layered_icon.png")
        );
    }

    #[test]
    fn analyzes_stage_hap_with_resources_network_config_and_components() {
        let index_bytes = build_restool_v1_index(&[
            (0x0100_0001, RES_TYPE_STRING, "app_name", "Mobius Harmony"),
            (0x0100_0002, RES_TYPE_STRING, "cam_reason", "扫描二维码"),
            (
                0x0100_0003,
                RES_TYPE_MEDIA,
                "app_icon",
                "resources/base/media/app_icon.png",
            ),
        ]);
        let module_json = serde_json::json!({
            "app": {
                "bundleName": "com.example.harmony.lab",
                "versionCode": 40001,
                "versionName": "4.0.1",
                "minAPIVersion": 12,
                "targetAPIVersion": 14,
                "debug": true,
                "label": "$string:app_name",
                "icon": "$media:app_icon"
            },
            "module": {
                "name": "entry",
                "type": "entry",
                "mainElement": "EntryAbility",
                "deviceTypes": ["phone", "tablet"],
                "compressNativeLibs": true,
                "requestPermissions": [
                    { "name": "ohos.permission.INTERNET" },
                    { "name": "ohos.permission.CAMERA", "reason": "$string:cam_reason" }
                ],
                "abilities": [
                    {
                        "name": "EntryAbility",
                        "exported": true,
                        "skills": [
                            {
                                "actions": ["action.system.home"],
                                "uris": [{ "scheme": "mobius", "host": "open" }]
                            }
                        ]
                    }
                ],
                "extensionAbilities": [
                    {
                        "name": "EntryBackupAbility",
                        "type": "backup",
                        "exported": false,
                        "metadata": [{ "name": "ohos.extension.backup", "value": "true" }]
                    }
                ]
            }
        });
        let network_cfg = serde_json::json!({
            "network-security-config": {
                "base-config": {
                    "cleartext-permitted": true,
                    "trust-global-user-ca": true
                }
            }
        });

        let temp = std::env::temp_dir().join("mobius-test-stage.hap");
        {
            let file = File::create(&temp).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            let opts = SimpleFileOptions::default();
            zip.start_file("module.json", opts).unwrap();
            zip.write_all(module_json.to_string().as_bytes()).unwrap();
            zip.start_file("resources.index", opts).unwrap();
            zip.write_all(&index_bytes).unwrap();
            zip.start_file("resources/base/media/app_icon.png", opts)
                .unwrap();
            zip.write_all(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])
                .unwrap();
            zip.start_file("resources/base/profile/network_config.json", opts)
                .unwrap();
            zip.write_all(network_cfg.to_string().as_bytes()).unwrap();
            zip.start_file("libs/arm64-v8a/libentry.so", opts).unwrap();
            zip.write_all(b"\x7fELF").unwrap();
            zip.start_file("ets/modules.abc", opts).unwrap();
            zip.write_all(b"PANDA\0\0\0test").unwrap();
            zip.finish().unwrap();
        }

        let size = std::fs::metadata(&temp).unwrap().len();
        let analysis = analyze_harmony_package(
            temp.clone(),
            "mobius-test-stage.hap".into(),
            size,
            "00".into(),
            "11".into(),
            "hap",
        )
        .expect("hap analysis");
        let _ = std::fs::remove_file(&temp);

        assert_eq!(analysis.platform, MobilePlatform::Harmony);
        assert_eq!(analysis.package_format.as_deref(), Some("HAP"));
        assert_eq!(
            analysis.package_name.as_deref(),
            Some("com.example.harmony.lab")
        );
        assert_eq!(analysis.display_name.as_deref(), Some("Mobius Harmony"));
        assert_eq!(analysis.version_name.as_deref(), Some("4.0.1"));
        assert_eq!(analysis.version_code.as_deref(), Some("40001"));
        assert_eq!(analysis.minimum_os_version.as_deref(), Some("12"));
        assert_eq!(analysis.target_sdk_version.as_deref(), Some("14"));
        assert_eq!(analysis.debuggable, Some(true));
        assert_eq!(analysis.architectures, vec!["arm64-v8a"]);
        assert!(analysis.icon.is_some());
        assert_eq!(
            analysis
                .usage_descriptions
                .get("ohos.permission.CAMERA")
                .map(String::as_str),
            Some("扫描二维码")
        );
        assert_eq!(analysis.components.len(), 2);
        assert_eq!(analysis.components[0].schemes, vec!["mobius://open"]);
        assert!(analysis.configs.iter().any(
            |item| item.key == "allowBackup" && item.severity == PackageConfigSeverity::Warning
        ));
        assert!(analysis
            .configs
            .iter()
            .any(|item| item.key == "cleartextTraffic"
                && item.severity == PackageConfigSeverity::Warning));
    }
}
