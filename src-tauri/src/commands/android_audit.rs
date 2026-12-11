use super::{blocking_api, files::run_adb_shell};
use crate::{
    models::{
        AndroidAttackSurface, AndroidAuditComponent, AndroidComponentTestKind,
        AndroidComponentTestRequest, AndroidDrozerEnvironment, AndroidForegroundInfo,
        AndroidIntentExtraKind, AndroidSecurityAuditReport, ApiError, ApiResult, AppResult,
        AuditEnvironmentBaseline, AuditSeverity, OperationResult, ProviderProbeResult,
        SandboxEntry, SandboxFilePreview, SandboxListing, SecurityAuditCheck,
    },
    runner::run_process,
    validation,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const AUDIT_TIMEOUT: Duration = Duration::from_secs(18);
const PROVIDER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROVIDER_PROBES: usize = 12;
const MAX_EXTRAS: usize = 16;
const MAX_FIELD_LEN: usize = 1024;

#[tauri::command]
pub async fn probe_android_drozer_environment(
    serial: String,
) -> ApiResult<AndroidDrozerEnvironment> {
    blocking_api(move || {
        validation::serial(&serial)?;
        let (state_res, device_probe, forwards, host_cli) = thread::scope(|scope| {
            let t_state = scope.spawn(|| {
                run_process(
                    "adb",
                    &["-s".into(), serial.clone(), "get-state".into()],
                    Duration::from_secs(4),
                    &[],
                )
            });
            let t_dev = scope.spawn(|| {
                let cmd = "printf 'DZ_WS=%s\\n' \"$(pm path com.withsecure.dz 2>/dev/null | head -n 1)\"; \
printf 'DZ_MWR=%s\\n' \"$(pm path com.mwr.dz 2>/dev/null | head -n 1)\"; \
printf '===PS===\\n'; ps -A 2>/dev/null || ps 2>/dev/null; \
printf '===TCP===\\n'; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null";
                run_adb_shell(&serial, cmd, Duration::from_secs(8))
            });
            let t_fwd = scope.spawn(|| {
                run_process(
                    "adb",
                    &["-s".into(), serial.clone(), "forward".into(), "--list".into()],
                    Duration::from_secs(4),
                    &[],
                )
            });
            let t_cli = scope.spawn(|| {
                let out =
                    run_process("drozer", &["--version".into()], Duration::from_secs(3), &[]).ok()?;
                if out.exit_code != Some(0) || out.timed_out {
                    return None;
                }
                out.stdout
                    .lines()
                    .chain(out.stderr.lines())
                    .map(str::trim)
                    .find(|l| !l.is_empty())
                    .map(|l| l.chars().take(64).collect::<String>())
            });
            (
                t_state.join().ok().and_then(|r| r.ok()),
                t_dev.join().ok().and_then(|r| r.ok()),
                t_fwd.join().ok().and_then(|r| r.ok()),
                t_cli.join().unwrap_or(None),
            )
        });

        let device_connected = state_res
            .as_ref()
            .is_some_and(|out| out.exit_code == Some(0) && out.stdout.trim() == "device");
        let adb_audit_ready = device_connected;

        let mut agent_package: Option<String> = None;
        let mut agent_running = false;
        let mut agent_port_listening = false;

        if device_connected {
            if let Some(output) = device_probe {
                let mut section = "meta";
                for line in output.stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed == "===PS===" {
                        section = "ps";
                        continue;
                    }
                    if trimmed == "===TCP===" {
                        section = "tcp";
                        continue;
                    }
                    match section {
                        "meta" => {
                            if let Some(val) = trimmed.strip_prefix("DZ_WS=") {
                                if val.trim().starts_with("package:") {
                                    agent_package = Some("com.withsecure.dz".into());
                                }
                            } else if let Some(val) = trimmed.strip_prefix("DZ_MWR=") {
                                if agent_package.is_none() && val.trim().starts_with("package:") {
                                    agent_package = Some("com.mwr.dz".into());
                                }
                            }
                        }
                        "ps" => {
                            if trimmed.contains("com.withsecure.dz") || trimmed.contains("com.mwr.dz")
                            {
                                agent_running = true;
                            }
                        }
                        "tcp" => {
                            // Port 31415 = 0x7AB7, LISTEN = 0A
                            let cols = trimmed.split_whitespace().collect::<Vec<_>>();
                            if cols.len() >= 4 && cols[3] == "0A" {
                                if let Some((_, hex_port)) = cols[1].split_once(':') {
                                    if hex_port.eq_ignore_ascii_case("7AB7") {
                                        agent_port_listening = true;
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        let agent_installed = agent_package.is_some();
        let mut forward_host_port: Option<u16> = None;
        if let Some(fwd) = forwards {
            for line in fwd.stdout.lines() {
                let cols = line.split_whitespace().collect::<Vec<_>>();
                if cols.len() >= 3 && cols[0] == serial && cols[2] == "tcp:31415" {
                    if let Some(port_str) = cols[1].strip_prefix("tcp:") {
                        if let Ok(port) = port_str.parse::<u16>() {
                            forward_host_port = Some(port);
                            break;
                        }
                    }
                }
            }
        }
        let forward_active = forward_host_port.is_some();

        let status_summary = if !device_connected {
            "当前设备未在线或未授权 ADB，请先连接设备。".into()
        } else if agent_installed && agent_port_listening && forward_active {
            format!(
                "内置免 Agent 审计已就绪；外部 Drozer Agent ({}) 已在 31415 监听且本机转发 {} 已打通。",
                agent_package.as_deref().unwrap_or("dz"),
                forward_host_port.unwrap_or(31415)
            )
        } else if agent_installed && agent_port_listening {
            "内置免 Agent 审计已就绪；外部 Drozer Agent 已开启 31415 监听，点击一键转发即可接入 drozer CLI。".into()
        } else if agent_installed {
            "内置免 Agent 审计已就绪；设备已装 Drozer Agent，但未打开应用内的 Embedded Server (31415)。".into()
        } else {
            "内置免 Agent 审计已就绪（直接基于 ADB dumpsys/am/content，无需安装 Drozer Agent 即可执行全面审计与组件测试）。".into()
        };

        Ok(AndroidDrozerEnvironment {
            serial,
            device_connected,
            adb_audit_ready,
            agent_installed,
            agent_package,
            agent_running,
            agent_port_listening,
            forward_active,
            forward_host_port,
            host_drozer_cli: host_cli,
            status_summary,
        })
    })
    .await
}

#[tauri::command]
pub async fn run_android_app_security_audit(
    serial: String,
    package_name: String,
    probe_providers: Option<bool>,
) -> ApiResult<AndroidSecurityAuditReport> {
    blocking_api(move || {
        validation::serial(&serial)?;
        validation::package_name(&package_name)?;
        let do_probe_providers = probe_providers.unwrap_or(true);

        let pkg_cmd = format!(
            "dumpsys package {}",
            validation::quote_remote(&package_name)
        );
        let env_cmd = "printf 'MODEL=%s\\n' \"$(getprop ro.product.model 2>/dev/null)\"; \
printf 'ANDROID=%s\\n' \"$(getprop ro.build.version.release 2>/dev/null)\"; \
printf 'PATCH=%s\\n' \"$(getprop ro.build.version.security_patch 2>/dev/null)\"; \
printf 'ABI=%s\\n' \"$(getprop ro.product.cpu.abi 2>/dev/null)\"; \
printf 'SELINUX=%s\\n' \"$(getenforce 2>/dev/null)\"; \
printf 'UID=%s\\n' \"$(id -u 2>/dev/null)\"; \
if [ -x /system/bin/su ] || [ -x /system/xbin/su ] || [ -x /sbin/su ] || command -v su >/dev/null 2>&1; then printf 'HAS_SU=1\\n'; else printf 'HAS_SU=0\\n'; fi; \
printf 'PROXY=%s\\n' \"$(settings get global http_proxy 2>/dev/null)\"";

        let (pkg_res, env_res) = thread::scope(|scope| {
            let t_pkg = scope.spawn(|| run_adb_shell(&serial, &pkg_cmd, AUDIT_TIMEOUT));
            let t_env = scope.spawn(|| run_adb_shell(&serial, env_cmd, Duration::from_secs(8)));
            (
                t_pkg.join().unwrap_or_else(|_| Err(ApiError::new("audit_panic", "Package dump thread failed"))),
                t_env.join().ok().and_then(|r| r.ok()),
            )
        });
        let pkg_out = pkg_res?;
        let ok_exit = pkg_out.exit_code == Some(0) && !pkg_out.timed_out;
        if !ok_exit && pkg_out.stdout.trim().is_empty() {
            return Err(ApiError::new(
                "dumpsys_package_failed",
                format!(
                    "无法读取应用 {package_name} 的包信息：{}",
                    pkg_out.stderr.trim()
                ),
            ));
        }

        let attack_surface = parse_dumpsys_package_attack_surface(&package_name, &pkg_out.stdout)?;
        let apk_signing_version = extract_apk_signing_version(&pkg_out.stdout);
        let mut baseline = parse_audit_baseline(
            &serial,
            env_res.as_ref().map(|o| o.stdout.as_str()).unwrap_or(""),
        );
        baseline.apk_signing_version = apk_signing_version;

        // Safe read-only access-control verification for exported / candidate ContentProviders
        let mut provider_probes = Vec::new();
        if do_probe_providers {
            let mut candidates: Vec<(String, Option<String>)> = Vec::new();
            let mut seen_auth = BTreeSet::new();
            for comp in &attack_surface.components {
                if comp.kind != "provider" || !comp.exported {
                    continue;
                }
                if let Some(auths) = comp.authorities.as_deref() {
                    for auth in auths.split(';').map(str::trim).filter(|a| !a.is_empty()) {
                        if seen_auth.insert(auth.to_string()) {
                            candidates.push((auth.to_string(), Some(comp.name.clone())));
                        }
                    }
                }
            }
            for (authority, component) in candidates.into_iter().take(MAX_PROVIDER_PROBES) {
                let uri = format!("content://{authority}/");
                let cmd = format!("content query --uri {}", validation::quote_remote(&uri));
                let probe_out = run_process(
                    "adb",
                    &["-s".into(), serial.clone(), "shell".into(), cmd],
                    PROVIDER_PROBE_TIMEOUT,
                    &[],
                );
                let (outcome, detail) = match probe_out {
                    Ok(out) => classify_provider_query_response(&out.stdout, &out.stderr, out.timed_out),
                    Err(err) => ("error".to_string(), err.message),
                };
                provider_probes.push(ProviderProbeResult {
                    authority,
                    component,
                    outcome,
                    detail,
                });
            }
        }

        Ok(build_security_audit_report(
            baseline,
            attack_surface,
            provider_probes,
        ))
    })
    .await
}

#[tauri::command]
pub async fn get_android_foreground_package(serial: String) -> ApiResult<AndroidForegroundInfo> {
    blocking_api(move || {
        validation::serial(&serial)?;
        let output = run_adb_shell(&serial, "dumpsys activity top", AUDIT_TIMEOUT)?;
        parse_foreground_activity(&output.stdout).ok_or_else(|| {
            ApiError::new(
                "foreground_not_found",
                "未能从 dumpsys activity top 中识别到前台应用，请先在设备屏幕打开目标应用",
            )
        })
    })
    .await
}

#[tauri::command]
pub async fn inspect_android_attack_surface(
    serial: String,
    package_name: String,
) -> ApiResult<AndroidAttackSurface> {
    blocking_api(move || {
        validation::serial(&serial)?;
        validation::package_name(&package_name)?;
        let command = format!(
            "dumpsys package {}",
            validation::quote_remote(&package_name)
        );
        let output = run_adb_shell(&serial, &command, AUDIT_TIMEOUT)?;
        let ok_exit = output.exit_code == Some(0) && !output.timed_out;
        if !ok_exit && output.stdout.trim().is_empty() {
            return Err(ApiError::new(
                "dumpsys_package_failed",
                format!(
                    "无法读取应用 {package_name} 的包信息：{}",
                    output.stderr.trim()
                ),
            ));
        }
        parse_dumpsys_package_attack_surface(&package_name, &output.stdout)
    })
    .await
}

#[tauri::command]
pub async fn test_android_component(
    request: AndroidComponentTestRequest,
) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&request.serial)?;
        let command = build_component_test_command(&request)?;
        let output = run_adb_shell(&request.serial, &command, AUDIT_TIMEOUT)?;
        let ok_exit = output.exit_code == Some(0) && !output.timed_out;
        let summary = if ok_exit {
            format!("组件测试命令已执行：{command}")
        } else {
            format!("组件测试返回非零状态：{command}")
        };
        Ok(output.into_operation(summary))
    })
    .await
}

fn validate_single_line_token(value: &str, label: &str, max_len: usize) -> AppResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
        return Err(ApiError::new(
            "invalid_component_argument",
            format!("{label} 不能为空，且不能包含控制字符或超过 {max_len} 字节"),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_component_name(value: &str) -> AppResult<String> {
    let trimmed = validate_single_line_token(value, "组件名", 384)?;
    let Some((pkg, cls)) = trimmed.split_once('/') else {
        return Err(ApiError::new(
            "invalid_component_name",
            "组件名格式应为 <package>/<class>，例如 com.example.app/.MainActivity",
        ));
    };
    validation::package_name(pkg)?;
    if cls.is_empty()
        || !cls
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '$'))
    {
        return Err(ApiError::new(
            "invalid_component_name",
            "组件类名包含不支持的字符",
        ));
    }
    Ok(trimmed)
}

pub(crate) fn build_component_test_command(
    request: &AndroidComponentTestRequest,
) -> AppResult<String> {
    let mut parts: Vec<String> = Vec::new();
    match request.kind {
        AndroidComponentTestKind::ProviderQuery => {
            let raw_uri = request.data_uri.as_deref().unwrap_or("").trim();
            let uri = validate_single_line_token(raw_uri, "Content URI", MAX_FIELD_LEN)?;
            if !uri.starts_with("content://") {
                return Err(ApiError::new(
                    "invalid_content_uri",
                    "Content Provider 查询 URI 必须以 content:// 开头",
                ));
            }
            parts.push("content".into());
            parts.push("query".into());
            parts.push("--uri".into());
            parts.push(validation::quote_remote(&uri));
            if let Some(projection) = request
                .projection
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                let projection = validate_single_line_token(projection, "Projection", 512)?;
                parts.push("--projection".into());
                parts.push(validation::quote_remote(&projection));
            }
            if let Some(where_clause) = request
                .where_clause
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                let where_clause = validate_single_line_token(where_clause, "Where 条件", 512)?;
                parts.push("--where".into());
                parts.push(validation::quote_remote(&where_clause));
            }
            if let Some(sort_order) = request
                .sort_order
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                let sort_order = validate_single_line_token(sort_order, "Sort 排序", 256)?;
                parts.push("--sort".into());
                parts.push(validation::quote_remote(&sort_order));
            }
        }
        AndroidComponentTestKind::Activity
        | AndroidComponentTestKind::Service
        | AndroidComponentTestKind::Broadcast => {
            parts.push("am".into());
            match request.kind {
                AndroidComponentTestKind::Activity => {
                    parts.push("start".into());
                    parts.push("-W".into());
                }
                AndroidComponentTestKind::Service => {
                    parts.push("startservice".into());
                }
                AndroidComponentTestKind::Broadcast => {
                    parts.push("broadcast".into());
                }
                AndroidComponentTestKind::ProviderQuery => unreachable!(),
            }
            let component = request
                .component
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty());
            let action = request
                .action
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty());
            let data_uri = request
                .data_uri
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty());
            if component.is_none() && action.is_none() && data_uri.is_none() {
                return Err(ApiError::new(
                    "missing_intent_target",
                    "请至少填写组件名、Action 或 Data URI 中的一项",
                ));
            }
            if let Some(component) = component {
                let valid = validate_component_name(component)?;
                parts.push("-n".into());
                parts.push(validation::quote_remote(&valid));
            }
            if let Some(action) = action {
                let valid = validate_single_line_token(action, "Action", 256)?;
                parts.push("-a".into());
                parts.push(validation::quote_remote(&valid));
            }
            if let Some(data_uri) = data_uri {
                let valid = validate_single_line_token(data_uri, "Data URI", MAX_FIELD_LEN)?;
                parts.push("-d".into());
                parts.push(validation::quote_remote(&valid));
            }
            if let Some(category) = request
                .category
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                let valid = validate_single_line_token(category, "Category", 256)?;
                parts.push("-c".into());
                parts.push(validation::quote_remote(&valid));
            }
            if request.extras.len() > MAX_EXTRAS {
                return Err(ApiError::new(
                    "too_many_extras",
                    format!("单次 Intent 测试最多支持 {MAX_EXTRAS} 个 Extra 参数"),
                ));
            }
            for extra in &request.extras {
                let key = validate_single_line_token(&extra.key, "Extra Key", 256)?;
                let raw_val = extra.value.trim();
                if raw_val.len() > MAX_FIELD_LEN || raw_val.chars().any(char::is_control) {
                    return Err(ApiError::new(
                        "invalid_extra_value",
                        format!("Extra `{key}` 的值包含控制字符或超长"),
                    ));
                }
                let flag = match extra.kind {
                    AndroidIntentExtraKind::String => "--es",
                    AndroidIntentExtraKind::Int => {
                        raw_val.parse::<i32>().map_err(|_| {
                            ApiError::new(
                                "invalid_extra_value",
                                format!("Extra `{key}` 需要有效的 32 位整数"),
                            )
                        })?;
                        "--ei"
                    }
                    AndroidIntentExtraKind::Long => {
                        raw_val.parse::<i64>().map_err(|_| {
                            ApiError::new(
                                "invalid_extra_value",
                                format!("Extra `{key}` 需要有效的 64 位整数"),
                            )
                        })?;
                        "--el"
                    }
                    AndroidIntentExtraKind::Float => {
                        raw_val
                            .parse::<f32>()
                            .ok()
                            .filter(|v| v.is_finite())
                            .ok_or_else(|| {
                                ApiError::new(
                                    "invalid_extra_value",
                                    format!("Extra `{key}` 需要有效的浮点数"),
                                )
                            })?;
                        "--ef"
                    }
                    AndroidIntentExtraKind::Bool => {
                        if !matches!(raw_val, "true" | "false") {
                            return Err(ApiError::new(
                                "invalid_extra_value",
                                format!("Extra `{key}` 的布尔值必须是 true 或 false"),
                            ));
                        }
                        "--ez"
                    }
                };
                parts.push(flag.into());
                parts.push(validation::quote_remote(&key));
                parts.push(validation::quote_remote(raw_val));
            }
        }
    }
    Ok(parts.join(" "))
}

pub(crate) fn parse_foreground_activity(output: &str) -> Option<AndroidForegroundInfo> {
    let mut fallback_task_pkg: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ACTIVITY ") {
            if let Some(component) = rest.split_whitespace().next() {
                if let Some((pkg, cls)) = component.split_once('/') {
                    if validation::package_name(pkg).is_ok() {
                        let activity = if cls.starts_with('.') {
                            format!("{pkg}{cls}")
                        } else {
                            cls.to_string()
                        };
                        return Some(AndroidForegroundInfo {
                            package_name: pkg.to_string(),
                            activity_name: Some(format!("{pkg}/{activity}")),
                        });
                    }
                }
            }
        } else if fallback_task_pkg.is_none() {
            if let Some(rest) = trimmed.strip_prefix("TASK ") {
                for token in rest.split_whitespace() {
                    if validation::package_name(token).is_ok() {
                        fallback_task_pkg = Some(token.to_string());
                        break;
                    }
                }
            }
        }
    }
    fallback_task_pkg.map(|package_name| AndroidForegroundInfo {
        package_name,
        activity_name: None,
    })
}

#[derive(Default)]
struct ComponentBuilder {
    kind: String,
    name: String,
    exported: Option<bool>,
    has_intent_filter: bool,
    permission: Option<String>,
    read_permission: Option<String>,
    write_permission: Option<String>,
    authorities: Option<String>,
    actions: BTreeSet<String>,
    schemes: BTreeSet<String>,
    categories: BTreeSet<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DumpSection {
    None,
    ActivityResolver,
    ServiceResolver,
    ReceiverResolver,
    ProviderResolver,
    RegisteredProviders,
    ProviderAuthorities,
    Packages,
    RequestedPermissions,
    InstallPermissions,
    RuntimePermissions,
}

fn normalize_component(package_name: &str, raw: &str) -> Option<String> {
    let token = raw.trim().trim_end_matches([':', '}', ']', ',', ';']);
    let (pkg, cls) = token.split_once('/')?;
    if pkg != package_name {
        return None;
    }
    let full_cls = if cls.starts_with('.') {
        format!("{pkg}{cls}")
    } else if !cls.contains('.') {
        format!("{pkg}.{cls}")
    } else {
        cls.to_string()
    };
    Some(format!("{pkg}/{full_cls}"))
}

fn extract_filter_component(line: &str, package_name: &str) -> Option<String> {
    // Examples:
    //   "a1b2c3d com.example.app/.MainActivity filter 9f8e7d"
    //   "a1b2c3d com.example.app/com.example.app.DeepLinkActivity filter 123456"
    for token in line.split_whitespace() {
        if token.starts_with(package_name) && token.contains('/') {
            if let Some(normalized) = normalize_component(package_name, token) {
                return Some(normalized);
            }
        }
    }
    None
}

fn extract_quoted_value(line: &str) -> Option<String> {
    let start = line.find('"')? + 1;
    let rest = &line[start..];
    let end = rest.find('"')?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_field_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let end = rest
        .find(|ch: char| ch.is_whitespace() || matches!(ch, ']' | '}' | ','))
        .unwrap_or(rest.len());
    let value = rest[..end].trim();
    if value.is_empty() || value == "null" {
        None
    } else {
        Some(value)
    }
}

pub(crate) fn parse_dumpsys_package_attack_surface(
    package_name: &str,
    dump: &str,
) -> AppResult<AndroidAttackSurface> {
    if dump.contains("Unable to find package:") || (dump.trim().is_empty()) {
        return Err(ApiError::new(
            "package_not_found",
            format!("设备上未找到应用 {package_name}"),
        ));
    }

    let mut version_name: Option<String> = None;
    let mut version_code: Option<String> = None;
    let mut uid: Option<String> = None;
    let mut min_sdk: Option<String> = None;
    let mut target_sdk: Option<String> = None;
    let mut code_path: Option<String> = None;
    let mut data_dir: Option<String> = None;
    let mut debuggable = false;
    let mut allow_backup = true;
    let mut saw_pkg_flags = false;
    let mut uses_cleartext_traffic = false;
    let mut test_only = false;
    let mut system_app = false;

    let mut components: BTreeMap<(String, String), ComponentBuilder> = BTreeMap::new();
    let mut requested_permissions: BTreeSet<String> = BTreeSet::new();
    let mut granted_permissions: BTreeSet<String> = BTreeSet::new();

    let mut section = DumpSection::None;
    let mut current_component_key: Option<(String, String)> = None;
    let mut current_scheme_header: Option<String> = None;
    let mut in_target_package_block = false;
    let mut current_provider_key: Option<(String, String)> = None;

    for raw_line in dump.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();

        // Top-level section transitions
        if trimmed == "Activity Resolver Table:" {
            section = DumpSection::ActivityResolver;
            current_component_key = None;
            current_scheme_header = None;
            continue;
        }
        if trimmed == "Service Resolver Table:" {
            section = DumpSection::ServiceResolver;
            current_component_key = None;
            current_scheme_header = None;
            continue;
        }
        if trimmed == "Receiver Resolver Table:" {
            section = DumpSection::ReceiverResolver;
            current_component_key = None;
            current_scheme_header = None;
            continue;
        }
        if trimmed == "Provider Resolver Table:" {
            section = DumpSection::ProviderResolver;
            current_component_key = None;
            current_scheme_header = None;
            continue;
        }
        if trimmed == "Registered ContentProviders:" {
            section = DumpSection::RegisteredProviders;
            current_component_key = None;
            current_provider_key = None;
            continue;
        }
        if trimmed == "ContentProvider Authorities:" {
            section = DumpSection::ProviderAuthorities;
            current_component_key = None;
            current_provider_key = None;
            continue;
        }
        if trimmed == "Packages:" {
            section = DumpSection::Packages;
            in_target_package_block = false;
            current_component_key = None;
            continue;
        }
        if indent == 0
            && trimmed.ends_with(':')
            && !matches!(
                trimmed,
                "Activity Resolver Table:"
                    | "Service Resolver Table:"
                    | "Receiver Resolver Table:"
                    | "Provider Resolver Table:"
                    | "Registered ContentProviders:"
                    | "ContentProvider Authorities:"
                    | "Packages:"
            )
        {
            section = DumpSection::None;
            current_component_key = None;
            current_provider_key = None;
            continue;
        }

        match section {
            DumpSection::ActivityResolver
            | DumpSection::ServiceResolver
            | DumpSection::ReceiverResolver
            | DumpSection::ProviderResolver => {
                let kind = match section {
                    DumpSection::ActivityResolver => "activity",
                    DumpSection::ServiceResolver => "service",
                    DumpSection::ReceiverResolver => "receiver",
                    DumpSection::ProviderResolver => "provider",
                    _ => unreachable!(),
                };
                if trimmed == "Schemes:"
                    || trimmed == "Non-Data Actions:"
                    || trimmed == "Full MIME Types:"
                    || trimmed == "Base MIME Types:"
                    || trimmed == "Wild MIME Types:"
                    || trimmed == "MIME Typed Actions:"
                {
                    current_scheme_header = None;
                    current_component_key = None;
                    continue;
                }
                if trimmed.ends_with(':') && !trimmed.contains(' ') && !trimmed.contains('/') {
                    let candidate = trimmed.trim_end_matches(':');
                    if !candidate.contains('.')
                        && candidate
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_'))
                    {
                        current_scheme_header = Some(candidate.to_string());
                    }
                    continue;
                }
                if let Some(comp_name) = extract_filter_component(trimmed, package_name) {
                    let key = (kind.to_string(), comp_name.clone());
                    let entry = components
                        .entry(key.clone())
                        .or_insert_with(|| ComponentBuilder {
                            kind: kind.to_string(),
                            name: comp_name,
                            ..Default::default()
                        });
                    entry.has_intent_filter = true;
                    if let Some(scheme) = current_scheme_header.as_deref() {
                        entry.schemes.insert(format!("{scheme}://"));
                    }
                    if let Some(perm) = extract_field_value(trimmed, "permission=") {
                        entry.permission = Some(perm.to_string());
                    }
                    current_component_key = Some(key);
                    continue;
                }
                if let Some(ref key) = current_component_key {
                    if let Some(entry) = components.get_mut(key) {
                        if trimmed.starts_with("Action:") {
                            if let Some(val) = extract_quoted_value(trimmed) {
                                entry.actions.insert(val);
                            }
                        } else if trimmed.starts_with("Category:") {
                            if let Some(val) = extract_quoted_value(trimmed) {
                                entry.categories.insert(val);
                            }
                        } else if trimmed.starts_with("Scheme:") {
                            if let Some(val) = extract_quoted_value(trimmed) {
                                entry.schemes.insert(format!("{val}://"));
                            }
                        } else if trimmed.starts_with("Authority:") {
                            if let Some(host) = extract_quoted_value(trimmed) {
                                // Combine with existing scheme if possible
                                if let Some(scheme) = current_scheme_header.as_deref() {
                                    entry.schemes.remove(&format!("{scheme}://"));
                                    entry.schemes.insert(format!("{scheme}://{host}"));
                                } else {
                                    entry.schemes.insert(host);
                                }
                            }
                        } else if let Some(perm) = extract_field_value(trimmed, "permission=") {
                            entry.permission = Some(perm.to_string());
                        }
                    }
                }
            }
            DumpSection::RegisteredProviders => {
                // Format:
                //   com.example.app/.MyProvider:
                //     Provider{12345 com.example.app/.MyProvider}
                if trimmed.ends_with(':') {
                    if let Some(comp_name) = normalize_component(package_name, trimmed) {
                        let key = ("provider".to_string(), comp_name.clone());
                        components
                            .entry(key.clone())
                            .or_insert_with(|| ComponentBuilder {
                                kind: "provider".into(),
                                name: comp_name,
                                ..Default::default()
                            });
                        current_provider_key = Some(key);
                    }
                }
            }
            DumpSection::ProviderAuthorities => {
                // Format:
                //   [com.example.app.fileprovider]:
                //     Provider{abc com.example.app/androidx.core.content.FileProvider}
                //       applicationInfo=ApplicationInfo{...}
                if trimmed.starts_with('[') && trimmed.ends_with("]:") {
                    let authority = trimmed
                        .trim_start_matches('[')
                        .trim_end_matches("]:")
                        .to_string();
                    current_scheme_header = Some(authority);
                    continue;
                }
                if trimmed.starts_with("Provider{") {
                    if let Some(comp_name) = extract_filter_component(trimmed, package_name) {
                        let key = ("provider".to_string(), comp_name.clone());
                        let entry =
                            components
                                .entry(key.clone())
                                .or_insert_with(|| ComponentBuilder {
                                    kind: "provider".into(),
                                    name: comp_name,
                                    ..Default::default()
                                });
                        if let Some(authority) = current_scheme_header.as_deref() {
                            if let Some(existing) = entry.authorities.as_mut() {
                                if !existing.split(';').any(|item| item == authority) {
                                    existing.push(';');
                                    existing.push_str(authority);
                                }
                            } else {
                                entry.authorities = Some(authority.to_string());
                            }
                        }
                        current_provider_key = Some(key);
                    }
                    continue;
                }
                if let Some(ref key) = current_provider_key {
                    if let Some(entry) = components.get_mut(key) {
                        if let Some(exp) = extract_field_value(trimmed, "exported=") {
                            if exp == "true" {
                                entry.exported = Some(true);
                            } else if exp == "false" {
                                entry.exported = Some(false);
                            }
                        }
                        if let Some(perm) = extract_field_value(trimmed, "readPermission=") {
                            entry.read_permission = Some(perm.to_string());
                        }
                        if let Some(perm) = extract_field_value(trimmed, "writePermission=") {
                            entry.write_permission = Some(perm.to_string());
                        }
                    }
                }
            }
            DumpSection::Packages => {
                if trimmed.starts_with("Package [") {
                    in_target_package_block =
                        trimmed.starts_with(&format!("Package [{package_name}]"));
                    continue;
                }
                if !in_target_package_block {
                    continue;
                }
                if trimmed == "requested permissions:" {
                    section = DumpSection::RequestedPermissions;
                    continue;
                }
                if trimmed == "install permissions:" {
                    section = DumpSection::InstallPermissions;
                    continue;
                }
                if trimmed == "runtime permissions:" {
                    section = DumpSection::RuntimePermissions;
                    continue;
                }
                if let Some(val) = extract_field_value(trimmed, "userId=")
                    .or_else(|| extract_field_value(trimmed, "appId="))
                {
                    if uid.is_none() {
                        uid = Some(val.to_string());
                    }
                }
                if let Some(val) = extract_field_value(trimmed, "versionCode=") {
                    if version_code.is_none() {
                        version_code = Some(val.to_string());
                    }
                }
                if let Some(val) = extract_field_value(trimmed, "minSdk=") {
                    if min_sdk.is_none() {
                        min_sdk = Some(val.to_string());
                    }
                }
                if let Some(val) = extract_field_value(trimmed, "targetSdk=") {
                    if target_sdk.is_none() {
                        target_sdk = Some(val.to_string());
                    }
                }
                if let Some(rest) = trimmed.strip_prefix("versionName=") {
                    let val = rest.trim();
                    if !val.is_empty() && version_name.is_none() {
                        version_name = Some(val.to_string());
                    }
                }
                if let Some(rest) = trimmed.strip_prefix("codePath=") {
                    let val = rest.trim();
                    if !val.is_empty() && code_path.is_none() {
                        code_path = Some(val.to_string());
                    }
                }
                if let Some(rest) = trimmed.strip_prefix("dataDir=") {
                    let val = rest.trim();
                    if !val.is_empty() && data_dir.is_none() {
                        data_dir = Some(val.to_string());
                    }
                }
                if trimmed.starts_with("pkgFlags=[") || trimmed.starts_with("flags=[") {
                    saw_pkg_flags = true;
                    let flags_content = trimmed
                        .split_once('[')
                        .and_then(|(_, rest)| rest.split_once(']'))
                        .map(|(inside, _)| inside)
                        .unwrap_or("");
                    let tokens = flags_content.split_whitespace().collect::<Vec<_>>();
                    if tokens.contains(&"DEBUGGABLE") {
                        debuggable = true;
                    }
                    allow_backup = tokens.contains(&"ALLOW_BACKUP");
                    if tokens.contains(&"TEST_ONLY") {
                        test_only = true;
                    }
                    if tokens.contains(&"SYSTEM") {
                        system_app = true;
                    }
                }
                if trimmed.starts_with("privateFlags=[") {
                    let flags_content = trimmed
                        .split_once('[')
                        .and_then(|(_, rest)| rest.split_once(']'))
                        .map(|(inside, _)| inside)
                        .unwrap_or("");
                    let tokens = flags_content.split_whitespace().collect::<Vec<_>>();
                    if tokens.contains(&"USES_CLEARTEXT_TRAFFIC") {
                        uses_cleartext_traffic = true;
                    }
                }
            }
            DumpSection::RequestedPermissions
            | DumpSection::InstallPermissions
            | DumpSection::RuntimePermissions => {
                if trimmed.starts_with("Package [") {
                    section = DumpSection::Packages;
                    in_target_package_block =
                        trimmed.starts_with(&format!("Package [{package_name}]"));
                    continue;
                }
                if trimmed == "requested permissions:" {
                    section = DumpSection::RequestedPermissions;
                    continue;
                }
                if trimmed == "install permissions:" {
                    section = DumpSection::InstallPermissions;
                    continue;
                }
                if trimmed == "runtime permissions:" {
                    section = DumpSection::RuntimePermissions;
                    continue;
                }
                if trimmed.starts_with("User ") || trimmed.ends_with(':') {
                    if indent <= 4 {
                        section = DumpSection::Packages;
                    }
                    continue;
                }
                match section {
                    DumpSection::RequestedPermissions => {
                        let perm = trimmed.split(':').next().unwrap_or(trimmed).trim();
                        if perm.contains('.') && !perm.contains(' ') {
                            requested_permissions.insert(perm.to_string());
                        }
                    }
                    DumpSection::InstallPermissions | DumpSection::RuntimePermissions => {
                        if let Some((perm_part, status_part)) = trimmed.split_once(':') {
                            let perm = perm_part.trim();
                            if perm.contains('.') && status_part.contains("granted=true") {
                                granted_permissions.insert(perm.to_string());
                                requested_permissions.insert(perm.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
            DumpSection::None => {}
        }
    }

    if !saw_pkg_flags {
        allow_backup = false;
    }

    let mut exported_activities = 0usize;
    let mut exported_services = 0usize;
    let mut exported_receivers = 0usize;
    let mut exported_providers = 0usize;
    let mut unprotected_exported = 0usize;

    let mut final_components: Vec<AndroidAuditComponent> = components
        .into_values()
        .map(|builder| {
            // Components appearing in Activity/Service/Receiver Resolver Tables have intent filters,
            // which on Android generally exposes them unless explicitly marked exported=false.
            // ContentProviders in dumpsys Registered ContentProviders may be internal (e.g. FileProvider)
            // when exported isn't explicitly true; mark FileProvider/androidx startup providers cautiously.
            let exported = builder.exported.unwrap_or_else(|| {
                if builder.has_intent_filter {
                    true
                } else if builder.kind == "provider" {
                    let lower = builder.name.to_ascii_lowercase();
                    !(lower.contains("fileprovider")
                        || lower.contains("androidx.startup.")
                        || lower.contains("androidx.lifecycle.")
                        || lower.contains("androidx.work.")
                        || lower.contains("firebaseinitprovider"))
                } else {
                    false
                }
            });
            if exported {
                match builder.kind.as_str() {
                    "activity" => exported_activities += 1,
                    "service" => exported_services += 1,
                    "receiver" => exported_receivers += 1,
                    "provider" => exported_providers += 1,
                    _ => {}
                }
                let has_perm = builder.permission.is_some()
                    || builder.read_permission.is_some()
                    || builder.write_permission.is_some();
                if !has_perm {
                    unprotected_exported += 1;
                }
            }
            AndroidAuditComponent {
                kind: builder.kind,
                name: builder.name,
                exported,
                permission: builder.permission,
                read_permission: builder.read_permission,
                write_permission: builder.write_permission,
                authorities: builder.authorities,
                actions: builder.actions.into_iter().collect(),
                schemes: builder.schemes.into_iter().collect(),
                categories: builder.categories.into_iter().collect(),
            }
        })
        .collect();

    // Sort: exported unprotected first, then exported protected, then internal; by kind + name
    final_components.sort_by(|a, b| {
        let rank = |c: &AndroidAuditComponent| -> u8 {
            if c.exported
                && c.permission.is_none()
                && c.read_permission.is_none()
                && c.write_permission.is_none()
            {
                0
            } else if c.exported {
                1
            } else {
                2
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut warnings = Vec::new();
    if final_components.is_empty() {
        warnings.push("dumpsys package 未返回组件 Resolver 条目；该应用可能没有声明导出过滤器或系统精简了输出。".into());
    }
    if !saw_pkg_flags {
        warnings.push("未匹配到 pkgFlags 段，debuggable / allowBackup 标志可能不完整。".into());
    }

    Ok(AndroidAttackSurface {
        package_name: package_name.to_string(),
        version_name,
        version_code,
        uid,
        min_sdk,
        target_sdk,
        code_path,
        data_dir,
        debuggable,
        allow_backup,
        uses_cleartext_traffic,
        test_only,
        system_app,
        exported_activities,
        exported_services,
        exported_receivers,
        exported_providers,
        unprotected_exported,
        components: final_components,
        requested_permissions: requested_permissions.into_iter().collect(),
        granted_permissions: granted_permissions.into_iter().collect(),
        warnings,
    })
}

fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    // Civil date conversion (Howard Hinnant algorithm) without extra chrono dep
    let z = secs.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let day_secs = secs.rem_euclid(86_400);
    let hour = day_secs / 3600;
    let min = (day_secs % 3600) / 60;
    let sec = day_secs % 60;
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn parse_audit_baseline(serial: &str, env_stdout: &str) -> AuditEnvironmentBaseline {
    let mut model = None;
    let mut android_version = None;
    let mut security_patch = None;
    let mut abi = None;
    let mut selinux = None;
    let mut rooted = false;
    let mut http_proxy = None;
    for line in env_stdout.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed
            .strip_prefix("MODEL=")
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            model = Some(v.to_string());
        } else if let Some(v) = trimmed
            .strip_prefix("ANDROID=")
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            android_version = Some(v.to_string());
        } else if let Some(v) = trimmed
            .strip_prefix("PATCH=")
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            security_patch = Some(v.to_string());
        } else if let Some(v) = trimmed
            .strip_prefix("ABI=")
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            abi = Some(v.to_string());
        } else if let Some(v) = trimmed
            .strip_prefix("SELINUX=")
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            selinux = Some(v.to_string());
        } else if trimmed == "UID=0" || trimmed == "HAS_SU=1" {
            rooted = true;
        } else if let Some(v) = trimmed.strip_prefix("PROXY=").map(str::trim) {
            if !v.is_empty() && v != "null" && v != ":0" {
                http_proxy = Some(v.to_string());
            }
        }
    }
    AuditEnvironmentBaseline {
        audited_at: format_utc_now(),
        serial: serial.to_string(),
        model,
        android_version,
        security_patch,
        abi,
        selinux,
        rooted,
        http_proxy,
        apk_signing_version: None,
    }
}

fn extract_apk_signing_version(dump: &str) -> Option<String> {
    for line in dump.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("apkSigningVersion=") {
            let val = rest.split_whitespace().next().unwrap_or("").trim();
            if !val.is_empty() {
                return Some(match val {
                    "1" => "v1 (JAR Signature)".into(),
                    "2" => "v2 (APK Signature Scheme v2)".into(),
                    "3" => "v3 (APK Signature Scheme v3)".into(),
                    "4" => "v4".into(),
                    other => format!("v{other}"),
                });
            }
        }
    }
    None
}

pub(crate) fn classify_provider_query_response(
    stdout: &str,
    stderr: &str,
    timed_out: bool,
) -> (String, String) {
    if timed_out {
        return ("error".into(), "查询超时（5s）".into());
    }
    let combined = format!("{stdout}\n{stderr}");
    let lower = combined.to_ascii_lowercase();
    let snippet: String = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(" | ")
        .chars()
        .take(260)
        .collect();

    if lower.contains("securityexception")
        || lower.contains("permission denial")
        || lower.contains("requires permission")
        || lower.contains("not exported")
    {
        return (
            "blocked".into(),
            if snippet.is_empty() {
                "系统返回权限拒绝（SecurityException）".into()
            } else {
                snippet
            },
        );
    }
    if combined.contains("Row:") {
        return (
            "accessible".into(),
            if snippet.is_empty() {
                "返回数据行（无权限控制）".into()
            } else {
                snippet
            },
        );
    }
    if lower.contains("no result found")
        || lower.contains("unknown uri")
        || lower.contains("unsupportedoperationexception")
        || lower.contains("illegalargumentexception")
    {
        return (
            "empty_or_path_required".into(),
            if snippet.is_empty() {
                "未被权限拦截，但根路径无结果或需要指定子路径".into()
            } else {
                snippet
            },
        );
    }
    (
        "error".into(),
        if snippet.is_empty() {
            "无返回内容".into()
        } else {
            snippet
        },
    )
}

const SENSITIVE_ANDROID_PERMISSIONS: &[(&str, &str)] = &[
    ("android.permission.READ_SMS", "读取短信"),
    ("android.permission.SEND_SMS", "发送短信"),
    ("android.permission.READ_CONTACTS", "读取通讯录"),
    ("android.permission.READ_CALL_LOG", "读取通话记录"),
    ("android.permission.ACCESS_FINE_LOCATION", "精确定位"),
    ("android.permission.ACCESS_BACKGROUND_LOCATION", "后台定位"),
    ("android.permission.CAMERA", "调用摄像头"),
    ("android.permission.RECORD_AUDIO", "录音权限"),
    (
        "android.permission.READ_PHONE_STATE",
        "读取设备标识/通话状态",
    ),
    ("android.permission.READ_EXTERNAL_STORAGE", "读取外部存储"),
    ("android.permission.WRITE_EXTERNAL_STORAGE", "写入外部存储"),
    (
        "android.permission.MANAGE_EXTERNAL_STORAGE",
        "全部文件管理权限",
    ),
    (
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "请求安装未知应用",
    ),
    ("android.permission.SYSTEM_ALERT_WINDOW", "全局悬浮窗"),
    (
        "android.permission.QUERY_ALL_PACKAGES",
        "读取全部已装应用列表",
    ),
    (
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "无障碍服务",
    ),
];

pub(crate) fn build_security_audit_report(
    baseline: AuditEnvironmentBaseline,
    attack_surface: AndroidAttackSurface,
    provider_probes: Vec<ProviderProbeResult>,
) -> AndroidSecurityAuditReport {
    let mut checks: Vec<SecurityAuditCheck> = Vec::new();

    // 1. Debuggable
    checks.push(if attack_surface.debuggable {
        SecurityAuditCheck {
            id: "debuggable".into(),
            category: "MASVS-RESILIENCE".into(),
            title: "应用可调试标志 (android:debuggable)".into(),
            severity: AuditSeverity::High,
            summary: "检测到开启 DEBUGGABLE，攻击者可通过 JDWP / run-as 直接调试进程与访问私有沙盒。".into(),
            evidence: vec!["pkgFlags 包含 DEBUGGABLE".into()],
            remediation: Some("在发布构建的 AndroidManifest.xml / build.gradle 中关闭 debuggable（仅在 debug 构建变体开启）。".into()),
        }
    } else {
        SecurityAuditCheck {
            id: "debuggable".into(),
            category: "MASVS-RESILIENCE".into(),
            title: "应用可调试标志 (android:debuggable)".into(),
            severity: AuditSeverity::Pass,
            summary: "未开启 DEBUGGABLE，符合发布基线。".into(),
            evidence: vec!["pkgFlags 未包含 DEBUGGABLE".into()],
            remediation: None,
        }
    });

    // 2. AllowBackup
    checks.push(if attack_surface.allow_backup {
        SecurityAuditCheck {
            id: "allow_backup".into(),
            category: "MASVS-STORAGE".into(),
            title: "应用数据备份标志 (android:allowBackup)".into(),
            severity: AuditSeverity::Medium,
            summary: "检测到开启 ALLOW_BACKUP，在开启 USB 调试或旧系统环境下可能通过备份导出应用私有数据。".into(),
            evidence: vec!["pkgFlags 包含 ALLOW_BACKUP".into()],
            remediation: Some("在 <application> 中显式设置 android:allowBackup=\"false\"，或配合 dataExtractionRules / fullBackupContent 排除敏感文件。".into()),
        }
    } else {
        SecurityAuditCheck {
            id: "allow_backup".into(),
            category: "MASVS-STORAGE".into(),
            title: "应用数据备份标志 (android:allowBackup)".into(),
            severity: AuditSeverity::Pass,
            summary: "已禁用应用备份（未含 ALLOW_BACKUP）。".into(),
            evidence: vec!["pkgFlags 未包含 ALLOW_BACKUP".into()],
            remediation: None,
        }
    });

    // 3. Cleartext Traffic
    checks.push(if attack_surface.uses_cleartext_traffic {
        SecurityAuditCheck {
            id: "cleartext_traffic".into(),
            category: "MASVS-NETWORK".into(),
            title: "明文 HTTP 流量配置 (usesCleartextTraffic)".into(),
            severity: AuditSeverity::Medium,
            summary: "检测到允许明文网络流量（USES_CLEARTEXT_TRAFFIC），存在中间人窃听与篡改风险。".into(),
            evidence: vec!["privateFlags 包含 USES_CLEARTEXT_TRAFFIC".into()],
            remediation: Some("全链路迁移至 HTTPS，设置 android:usesCleartextTraffic=\"false\" 并在 network_security_config.xml 禁用明文。".into()),
        }
    } else {
        SecurityAuditCheck {
            id: "cleartext_traffic".into(),
            category: "MASVS-NETWORK".into(),
            title: "明文 HTTP 流量配置 (usesCleartextTraffic)".into(),
            severity: AuditSeverity::Pass,
            summary: "未在应用级开启明文 HTTP 流量标志。".into(),
            evidence: vec!["privateFlags 未包含 USES_CLEARTEXT_TRAFFIC".into()],
            remediation: None,
        }
    });

    // 4. targetSdk baseline
    let target_sdk_num = attack_surface
        .target_sdk
        .as_deref()
        .and_then(|s| s.parse::<u32>().ok());
    checks.push(match target_sdk_num {
        Some(sdk) if sdk < 28 => SecurityAuditCheck {
            id: "target_sdk".into(),
            category: "MASVS-PLATFORM".into(),
            title: "目标 API 等级基线 (targetSdk)".into(),
            severity: AuditSeverity::High,
            summary: format!(
                "targetSdk={sdk} 过低，缺少现代 Android 隐式导出限制、明文禁用与存储隔离保护。"
            ),
            evidence: vec![format!(
                "minSdk={} · targetSdk={sdk}",
                attack_surface.min_sdk.as_deref().unwrap_or("—")
            )],
            remediation: Some(
                "升级 targetSdk 至 33+ 并按新规范显式声明所有组件的 android:exported 属性。".into(),
            ),
        },
        Some(sdk) if sdk < 31 => SecurityAuditCheck {
            id: "target_sdk".into(),
            category: "MASVS-PLATFORM".into(),
            title: "目标 API 等级基线 (targetSdk)".into(),
            severity: AuditSeverity::Medium,
            summary: format!(
                "targetSdk={sdk} 低于 Android 12 (API 31)，带有 intent-filter 的组件默认隐式导出。"
            ),
            evidence: vec![format!(
                "minSdk={} · targetSdk={sdk}",
                attack_surface.min_sdk.as_deref().unwrap_or("—")
            )],
            remediation: Some("建议升级 targetSdk ≥ 33，强制审查每个组件的导出边界。".into()),
        },
        Some(sdk) => SecurityAuditCheck {
            id: "target_sdk".into(),
            category: "MASVS-PLATFORM".into(),
            title: "目标 API 等级基线 (targetSdk)".into(),
            severity: AuditSeverity::Pass,
            summary: format!("targetSdk={sdk}，满足 Android 12+ 显式 exported 强制校验基线。"),
            evidence: vec![format!(
                "minSdk={} · targetSdk={sdk}",
                attack_surface.min_sdk.as_deref().unwrap_or("—")
            )],
            remediation: None,
        },
        None => SecurityAuditCheck {
            id: "target_sdk".into(),
            category: "MASVS-PLATFORM".into(),
            title: "目标 API 等级基线 (targetSdk)".into(),
            severity: AuditSeverity::Info,
            summary: "未能从 dumpsys package 中解析 targetSdk。".into(),
            evidence: Vec::new(),
            remediation: None,
        },
    });

    // 5. APK Signing Version
    if let Some(ref sig_ver) = baseline.apk_signing_version {
        let v1_only = sig_ver.starts_with("v1");
        checks.push(SecurityAuditCheck {
            id: "apk_signing".into(),
            category: "MASVS-CODE".into(),
            title: "APK 签名方案版本".into(),
            severity: if v1_only {
                AuditSeverity::Medium
            } else {
                AuditSeverity::Pass
            },
            summary: if v1_only {
                format!("仅使用 {sig_ver} 签名，易受 Janus 等 ZIP 级篡改影响。")
            } else {
                format!("已启用 {sig_ver} 全文件完整性签名保护。")
            },
            evidence: vec![format!("apkSigningVersion={sig_ver}")],
            remediation: v1_only.then(|| "启用 APK Signature Scheme v2/v3 签名。".into()),
        });
    }

    // 6. TestOnly flag
    if attack_surface.test_only {
        checks.push(SecurityAuditCheck {
            id: "test_only".into(),
            category: "MASVS-CODE".into(),
            title: "测试包标志 (android:testOnly)".into(),
            severity: AuditSeverity::Low,
            summary: "检测到 TEST_ONLY 标志，属于测试构架包，不应作为正式版发布。".into(),
            evidence: vec!["pkgFlags 包含 TEST_ONLY".into()],
            remediation: Some("移除 android:testOnly=\"true\" 后重新打包签名。".into()),
        });
    }

    // 7. Exported Activities & DeepLinks
    let non_launcher_exported_activities: Vec<&AndroidAuditComponent> = attack_surface
        .components
        .iter()
        .filter(|c| {
            c.kind == "activity"
                && c.exported
                && !c.categories.iter().any(|cat| cat.ends_with(".LAUNCHER"))
        })
        .collect();
    let unprotected_activities: Vec<&AndroidAuditComponent> = non_launcher_exported_activities
        .iter()
        .copied()
        .filter(|c| c.permission.is_none())
        .collect();
    checks.push(if !unprotected_activities.is_empty() {
        let evidence = unprotected_activities
            .iter()
            .take(12)
            .map(|c| {
                let uris = if c.schemes.is_empty() {
                    String::new()
                } else {
                    format!(" [URI: {}]", c.schemes.join(", "))
                };
                format!("{}{uris}", c.name)
            })
            .collect();
        SecurityAuditCheck {
            id: "exported_activities".into(),
            category: "MASVS-PLATFORM".into(),
            title: "导出 Activity 与 DeepLink 暴露面".into(),
            severity: AuditSeverity::Medium,
            summary: format!(
                "发现 {} 个非启动入口的无权限保护导出 Activity（共 {} 个导出 Activity），需人工核查越权跳转、WebView URL 注入或参数劫持。",
                unprotected_activities.len(),
                attack_surface.exported_activities
            ),
            evidence,
            remediation: Some("非外部调用页面设置 android:exported=\"false\"；必须导出的 DeepLink / WebView 页面严格校验调用方与目标域名白名单。".into()),
        }
    } else {
        SecurityAuditCheck {
            id: "exported_activities".into(),
            category: "MASVS-PLATFORM".into(),
            title: "导出 Activity 与 DeepLink 暴露面".into(),
            severity: AuditSeverity::Pass,
            summary: format!("未发现非入口的无权限导出 Activity（共 {} 个导出 Activity）。", attack_surface.exported_activities),
            evidence: Vec::new(),
            remediation: None,
        }
    });

    // 8. Exported Services
    let unprotected_services: Vec<&AndroidAuditComponent> = attack_surface
        .components
        .iter()
        .filter(|c| c.kind == "service" && c.exported && c.permission.is_none())
        .collect();
    checks.push(if !unprotected_services.is_empty() {
        SecurityAuditCheck {
            id: "exported_services".into(),
            category: "MASVS-PLATFORM".into(),
            title: "导出 Service 暴露面".into(),
            severity: AuditSeverity::High,
            summary: format!("发现 {} 个无权限保护的导出 Service，可能被第三方应用任意拉起或绑定调用。", unprotected_services.len()),
            evidence: unprotected_services.iter().take(10).map(|c| c.name.clone()).collect(),
            remediation: Some("将内部服务设为 android:exported=\"false\"，跨进程服务应使用 signature 级别自定义权限保护。".into()),
        }
    } else {
        SecurityAuditCheck {
            id: "exported_services".into(),
            category: "MASVS-PLATFORM".into(),
            title: "导出 Service 暴露面".into(),
            severity: AuditSeverity::Pass,
            summary: format!("无未受保护的导出 Service（共 {} 个导出 Service）。", attack_surface.exported_services),
            evidence: Vec::new(),
            remediation: None,
        }
    });

    // 9. Exported Receivers
    let unprotected_receivers: Vec<&AndroidAuditComponent> = attack_surface
        .components
        .iter()
        .filter(|c| c.kind == "receiver" && c.exported && c.permission.is_none())
        .collect();
    checks.push(if !unprotected_receivers.is_empty() {
        SecurityAuditCheck {
            id: "exported_receivers".into(),
            category: "MASVS-PLATFORM".into(),
            title: "导出 Broadcast Receiver 暴露面".into(),
            severity: AuditSeverity::Medium,
            summary: format!(
                "发现 {} 个无权限保护的导出广播接收器，第三方应用可伪造广播触发业务逻辑。",
                unprotected_receivers.len()
            ),
            evidence: unprotected_receivers
                .iter()
                .take(10)
                .map(|c| {
                    if c.actions.is_empty() {
                        c.name.clone()
                    } else {
                        format!("{} ({})", c.name, c.actions.join(", "))
                    }
                })
                .collect(),
            remediation: Some(
                "内部广播改用非导出 Receiver 或签名权限，并对传入 Intent Extra 做严格校验。".into(),
            ),
        }
    } else {
        SecurityAuditCheck {
            id: "exported_receivers".into(),
            category: "MASVS-PLATFORM".into(),
            title: "导出 Broadcast Receiver 暴露面".into(),
            severity: AuditSeverity::Pass,
            summary: format!(
                "无未受保护的导出 Receiver（共 {} 个导出 Receiver）。",
                attack_surface.exported_receivers
            ),
            evidence: Vec::new(),
            remediation: None,
        }
    });

    // 10. Exported ContentProviders + Live Read-Only Probe Verification
    let accessible_probes: Vec<&ProviderProbeResult> = provider_probes
        .iter()
        .filter(|p| p.outcome == "accessible")
        .collect();
    let open_path_probes: Vec<&ProviderProbeResult> = provider_probes
        .iter()
        .filter(|p| p.outcome == "empty_or_path_required")
        .collect();
    let unprotected_providers: Vec<&AndroidAuditComponent> = attack_surface
        .components
        .iter()
        .filter(|c| {
            c.kind == "provider"
                && c.exported
                && c.permission.is_none()
                && c.read_permission.is_none()
                && c.write_permission.is_none()
        })
        .collect();
    checks.push(if !accessible_probes.is_empty() {
        SecurityAuditCheck {
            id: "exported_providers".into(),
            category: "MASVS-STORAGE".into(),
            title: "ContentProvider 暴露面与访问控制实测".into(),
            severity: AuditSeverity::High,
            summary: format!(
                "实测发现 {} 个 ContentProvider 允许无权限直接查询返回数据！",
                accessible_probes.len()
            ),
            evidence: accessible_probes
                .iter()
                .map(|p| format!("content://{}/ -> {}", p.authority, p.detail))
                .collect(),
            remediation: Some("立即关闭非必要 ContentProvider 的导出（android:exported=\"false\"），或配置 signature 级别 readPermission / writePermission。".into()),
        }
    } else if !open_path_probes.is_empty() || !unprotected_providers.is_empty() {
        let mut evidence = open_path_probes
            .iter()
            .map(|p| format!("content://{}/ [未拒权] -> {}", p.authority, p.detail))
            .collect::<Vec<_>>();
        if evidence.is_empty() {
            evidence = unprotected_providers
                .iter()
                .take(8)
                .map(|c| {
                    format!(
                        "{} (authority={})",
                        c.name,
                        c.authorities.as_deref().unwrap_or("—")
                    )
                })
                .collect();
        }
        SecurityAuditCheck {
            id: "exported_providers".into(),
            category: "MASVS-STORAGE".into(),
            title: "ContentProvider 暴露面与访问控制实测".into(),
            severity: AuditSeverity::Medium,
            summary: format!(
                "发现 {} 个无显式权限的导出 Provider（其中 {} 个根路径查询未被权限拒绝，需结合反编译子路径复核）。",
                unprotected_providers.len(),
                open_path_probes.len()
            ),
            evidence,
            remediation: Some("确认是否需要对外共享数据；不需要则设置 android:exported=\"false\"。".into()),
        }
    } else {
        SecurityAuditCheck {
            id: "exported_providers".into(),
            category: "MASVS-STORAGE".into(),
            title: "ContentProvider 暴露面与访问控制实测".into(),
            severity: AuditSeverity::Pass,
            summary: if provider_probes.is_empty() {
                "未发现未受保护的导出 ContentProvider。".into()
            } else {
                format!("已对 {} 个 Provider Authority 执行只读权限实测，均返回权限拒绝。", provider_probes.len())
            },
            evidence: provider_probes
                .iter()
                .take(6)
                .map(|p| format!("content://{}/ [{}] {}", p.authority, p.outcome, p.detail))
                .collect(),
            remediation: None,
        }
    });

    // 11. Sensitive / Dangerous Permissions
    let mut sensitive_declared = Vec::new();
    let mut sensitive_granted = Vec::new();
    for (perm, desc) in SENSITIVE_ANDROID_PERMISSIONS {
        let declared = attack_surface
            .requested_permissions
            .iter()
            .any(|p| p == perm);
        let granted = attack_surface.granted_permissions.iter().any(|p| p == perm);
        if granted {
            sensitive_granted.push(format!("{perm}（{desc} · 已授予）"));
        } else if declared {
            sensitive_declared.push(format!("{perm}（{desc} · 已声明）"));
        }
    }
    let total_sensitive = sensitive_granted.len() + sensitive_declared.len();
    checks.push(SecurityAuditCheck {
        id: "sensitive_permissions".into(),
        category: "MASVS-PRIVACY".into(),
        title: "敏感与高危权限核查".into(),
        severity: if sensitive_granted.len() >= 5 || total_sensitive >= 8 {
            AuditSeverity::Medium
        } else if total_sensitive > 0 {
            AuditSeverity::Low
        } else {
            AuditSeverity::Pass
        },
        summary: format!(
            "共声明 {} 项权限（已授予 {} 项），命中 {} 项高关注隐私/敏感权限（其中 {} 项当前已授予）。",
            attack_surface.requested_permissions.len(),
            attack_surface.granted_permissions.len(),
            total_sensitive,
            sensitive_granted.len()
        ),
        evidence: sensitive_granted
            .into_iter()
            .chain(sensitive_declared)
            .collect(),
        remediation: (total_sensitive > 0).then(|| "遵循最小权限原则，移除非业务必需权限并在调用前动态申请。".into()),
    });

    // 12. Device & Runtime Baseline (for Audit Report completeness)
    checks.push(SecurityAuditCheck {
        id: "device_baseline".into(),
        category: "ENV-BASELINE".into(),
        title: "测试环境与设备基线记录".into(),
        severity: AuditSeverity::Info,
        summary: format!(
            "{} · Android {} · SELinux={} · {}",
            baseline.model.as_deref().unwrap_or(&baseline.serial),
            baseline.android_version.as_deref().unwrap_or("—"),
            baseline.selinux.as_deref().unwrap_or("未知"),
            if baseline.rooted {
                "Root 可用"
            } else {
                "标准 Shell"
            }
        ),
        evidence: vec![
            format!("测试时间: {}", baseline.audited_at),
            format!(
                "设备标识: {} (ABI: {})",
                baseline.serial,
                baseline.abi.as_deref().unwrap_or("—")
            ),
            format!(
                "安全补丁: {}",
                baseline.security_patch.as_deref().unwrap_or("—")
            ),
            format!(
                "系统代理: {}",
                baseline.http_proxy.as_deref().unwrap_or("未设置（直连）")
            ),
        ],
        remediation: None,
    });

    let high_count = checks
        .iter()
        .filter(|c| c.severity == AuditSeverity::High)
        .count();
    let medium_count = checks
        .iter()
        .filter(|c| c.severity == AuditSeverity::Medium)
        .count();
    let low_count = checks
        .iter()
        .filter(|c| c.severity == AuditSeverity::Low)
        .count();
    let pass_count = checks
        .iter()
        .filter(|c| c.severity == AuditSeverity::Pass)
        .count();
    let info_count = checks
        .iter()
        .filter(|c| c.severity == AuditSeverity::Info)
        .count();

    AndroidSecurityAuditReport {
        baseline,
        attack_surface,
        high_count,
        medium_count,
        low_count,
        pass_count,
        info_count,
        checks,
        provider_probes,
    }
}

#[tauri::command]
pub async fn list_android_app_sandbox(
    serial: String,
    package_name: String,
) -> ApiResult<SandboxListing> {
    blocking_api(move || {
        validation::serial(&serial)?;
        validation::package_name(&package_name)?;
        let q_pkg = validation::quote_remote(&package_name);
        let inner_ls = format!(
            "for d in shared_prefs databases files; do \
echo \"===DIR:$d===\"; \
ls -la \"/data/data/{package_name}/$d\" 2>/dev/null || ls -la \"$d\" 2>/dev/null; \
done"
        );
        let root_cmd = format!(
            "if [ \"$(id -u)\" = 0 ]; then sh -c {}; \
elif command -v su >/dev/null 2>&1; then su -c {}; \
else exit 91; fi",
            validation::quote_remote(&inner_ls),
            validation::quote_remote(&inner_ls),
        );
        let root_out = run_process(
            "adb",
            &["-s".into(), serial.clone(), "shell".into(), root_cmd],
            Duration::from_secs(10),
            &[],
        );

        let (access_mode, stdout) = match root_out {
            Ok(out) if out.exit_code == Some(0) && out.stdout.contains("===DIR:") => {
                ("root".to_string(), out.stdout)
            }
            _ => {
                let run_as_inner = "for d in shared_prefs databases files; do echo \"===DIR:$d===\"; ls -la \"$d\" 2>/dev/null; done";
                let run_as_cmd = format!(
                    "run-as {q_pkg} sh -c {}",
                    validation::quote_remote(run_as_inner)
                );
                let ra_out = run_adb_shell(&serial, &run_as_cmd, Duration::from_secs(10))?;
                if !ra_out.stdout.contains("===DIR:") {
                    return Err(ApiError::new(
                        "sandbox_access_denied",
                        format!(
                            "无法访问 {package_name} 私有沙盒（需要设备 Root 或目标应用开启 debuggable）：{}",
                            ra_out.stderr.trim()
                        ),
                    ));
                }
                ("run-as".to_string(), ra_out.stdout)
            }
        };

        let entries = parse_sandbox_listing(&stdout);
        let world_accessible_count = entries
            .iter()
            .filter(|e| e.world_readable || e.world_writable)
            .count();
        let mut warnings = Vec::new();
        if entries.is_empty() {
            warnings.push("shared_prefs / databases / files 目录下暂无可读文件。".into());
        }
        Ok(SandboxListing {
            package_name,
            access_mode,
            entries,
            world_accessible_count,
            warnings,
        })
    })
    .await
}

#[tauri::command]
pub async fn read_android_sandbox_file(
    serial: String,
    package_name: String,
    relative_path: String,
) -> ApiResult<SandboxFilePreview> {
    blocking_api(move || {
        validation::serial(&serial)?;
        validation::package_name(&package_name)?;
        let safe_rel = validate_sandbox_relative_path(&relative_path)?;
        let full_path = format!("/data/data/{package_name}/{safe_rel}");
        let q_pkg = validation::quote_remote(&package_name);
        let is_sqlite = safe_rel.to_ascii_lowercase().ends_with(".db")
            || safe_rel.to_ascii_lowercase().ends_with(".sqlite")
            || safe_rel.to_ascii_lowercase().ends_with(".sqlite3");

        let read_body = if is_sqlite {
            format!(
                "if command -v sqlite3 >/dev/null 2>&1; then \
echo '=== SQLITE TABLES ==='; sqlite3 {} '.tables' 2>&1; \
echo '=== SQLITE SCHEMA ==='; sqlite3 {} '.schema' 2>&1 | head -c 49152; \
else echo '[提示] 设备端未安装 sqlite3，显示文件头部可读字符串（可导出到本地用 DB Browser 查看）:'; head -c 16384 {} | tr -cd '\\11\\12\\15\\40-\\176'; fi",
                validation::quote_remote(&full_path),
                validation::quote_remote(&full_path),
                validation::quote_remote(&full_path),
            )
        } else {
            format!("head -c 65536 -- {}", validation::quote_remote(&full_path))
        };

        let root_cmd = format!(
            "if [ \"$(id -u)\" = 0 ]; then sh -c {}; \
elif command -v su >/dev/null 2>&1; then su -c {}; \
else exit 91; fi",
            validation::quote_remote(&read_body),
            validation::quote_remote(&read_body),
        );
        let root_out = run_process(
            "adb",
            &["-s".into(), serial.clone(), "shell".into(), root_cmd],
            Duration::from_secs(10),
            &[],
        );

        let (access_mode, content) = match root_out {
            Ok(out) if out.exit_code == Some(0) => ("root".to_string(), out.stdout),
            _ => {
                let ra_body = if is_sqlite {
                    format!(
                        "if command -v sqlite3 >/dev/null 2>&1; then sqlite3 {} '.tables'; sqlite3 {} '.schema' | head -c 49152; else head -c 16384 {} | tr -cd '\\11\\12\\15\\40-\\176'; fi",
                        validation::quote_remote(&safe_rel),
                        validation::quote_remote(&safe_rel),
                        validation::quote_remote(&safe_rel),
                    )
                } else {
                    format!("head -c 65536 -- {}", validation::quote_remote(&safe_rel))
                };
                let ra_cmd = format!("run-as {q_pkg} sh -c {}", validation::quote_remote(&ra_body));
                let ra_out = run_adb_shell(&serial, &ra_cmd, Duration::from_secs(10))?;
                ("run-as".to_string(), ra_out.stdout)
            }
        };

        let truncated = content.len() >= 65_000;
        let sensitive_hits = detect_sensitive_sandbox_lines(&content);
        Ok(SandboxFilePreview {
            package_name,
            relative_path: safe_rel,
            access_mode,
            content,
            truncated,
            sensitive_hits,
        })
    })
    .await
}

pub(crate) fn validate_sandbox_relative_path(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    let allowed_prefix = trimmed.starts_with("shared_prefs/")
        || trimmed.starts_with("databases/")
        || trimmed.starts_with("files/")
        || trimmed.starts_with("cache/");
    if !allowed_prefix
        || trimmed.len() > 512
        || trimmed.contains("..")
        || trimmed.contains("//")
        || trimmed.chars().any(char::is_control)
    {
        return Err(ApiError::new(
            "invalid_sandbox_path",
            "仅允许只读查看 shared_prefs/、databases/、files/ 或 cache/ 下的文件",
        ));
    }
    Ok(trimmed.to_string())
}

pub(crate) fn parse_sandbox_listing(stdout: &str) -> Vec<SandboxEntry> {
    let mut current_dir = String::new();
    let mut entries = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some(dir) = line
            .strip_prefix("===DIR:")
            .and_then(|rest| rest.strip_suffix("==="))
        {
            current_dir = dir.to_string();
            continue;
        }
        if current_dir.is_empty()
            || line.is_empty()
            || line.starts_with("total ")
            || line.len() < 12
        {
            continue;
        }
        let first = line.as_bytes()[0];
        if !matches!(first, b'-' | b'd' | b'l') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 7 {
            continue;
        }
        let perms = parts[0];
        if perms.len() < 10 {
            continue;
        }
        let name = parts[parts.len() - 1];
        if matches!(name, "." | "..") {
            continue;
        }
        let size_bytes = parts.get(4).and_then(|s| s.parse::<u64>().ok());
        let p_bytes = perms.as_bytes();
        let world_readable = p_bytes[7] == b'r';
        let world_writable = p_bytes[8] == b'w';
        entries.push(SandboxEntry {
            relative_path: format!("{current_dir}/{name}"),
            name: name.to_string(),
            kind: if first == b'd' {
                "directory".into()
            } else if first == b'l' {
                "link".into()
            } else {
                "file".into()
            },
            permissions: perms.to_string(),
            size_bytes,
            world_readable,
            world_writable,
        });
        if entries.len() >= 200 {
            break;
        }
    }
    entries.sort_by(|a, b| {
        let risk = |e: &SandboxEntry| u8::from(!(e.world_readable || e.world_writable));
        risk(a)
            .cmp(&risk(b))
            .then_with(|| a.relative_path.cmp(&b.relative_path))
    });
    entries
}

pub(crate) fn detect_sensitive_sandbox_lines(content: &str) -> Vec<String> {
    const KEYWORDS: &[&str] = &[
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "secret",
        "session",
        "cookie",
        "authorization",
        "bearer",
        "private_key",
        "apikey",
        "api_key",
    ];
    let mut hits = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if KEYWORDS.iter().any(|kw| lower.contains(kw)) {
            let preview: String = trimmed.chars().take(140).collect();
            hits.push(format!("L{}: {preview}", idx + 1));
            if hits.len() >= 24 {
                break;
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AndroidIntentExtra;

    #[test]
    fn parses_foreground_activity_from_dumpsys_top() {
        let sample = r#"
TASK com.target.shop id=42 userId=0
  ACTIVITY com.target.shop/.ui.LoginActivity 9a8b7c6 pid=12345
    Local Activity 112233 State:
"#;
        let info = parse_foreground_activity(sample).expect("foreground activity");
        assert_eq!(info.package_name, "com.target.shop");
        assert_eq!(
            info.activity_name.as_deref(),
            Some("com.target.shop/com.target.shop.ui.LoginActivity")
        );
    }

    #[test]
    fn parses_dumpsys_package_attack_surface() {
        let sample = r#"
Activity Resolver Table:
  Schemes:
      myapp:
        1234abc com.target.shop/.DeepLinkActivity filter 9999aaa
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
          Category: "android.intent.category.BROWSABLE"
          Scheme: "myapp"
          Authority: "pay.target.shop": -1
  Non-Data Actions:
      android.intent.action.MAIN:
        5555def com.target.shop/.MainActivity filter 8888bbb
          Action: "android.intent.action.MAIN"
          Category: "android.intent.category.LAUNCHER"

Service Resolver Table:
  Non-Data Actions:
      com.target.shop.SYNC:
        7777abc com.target.shop/.SyncService filter 1111ccc permission=com.target.shop.PERM_SYNC
          Action: "com.target.shop.SYNC"

Receiver Resolver Table:
  Non-Data Actions:
      com.target.shop.PUSH:
        8888abc com.target.shop/.PushReceiver filter 2222ddd
          Action: "com.target.shop.PUSH"

Registered ContentProviders:
  com.target.shop/.NotesProvider:
    Provider{aaa com.target.shop/.NotesProvider}
  com.target.shop/androidx.core.content.FileProvider:
    Provider{bbb com.target.shop/androidx.core.content.FileProvider}

ContentProvider Authorities:
  [com.target.shop.notes]:
    Provider{aaa com.target.shop/.NotesProvider}
      exported=true
  [com.target.shop.fileprovider]:
    Provider{bbb com.target.shop/androidx.core.content.FileProvider}
      exported=false

Packages:
  Package [com.target.shop] (123456):
    userId=10248
    pkg=Package{999 com.target.shop}
    codePath=/data/app/~~abc/com.target.shop-xyz
    versionCode=420 minSdk=24 targetSdk=34
    versionName=4.2.0
    dataDir=/data/user/0/com.target.shop
    pkgFlags=[ DEBUGGABLE HAS_CODE ALLOW_CLEAR_USER_DATA ALLOW_BACKUP ]
    privateFlags=[ PRIVATE_FLAG_ACTIVITIES_RESIZE_MODE_RESIZEABLE USES_CLEARTEXT_TRAFFIC ]
    requested permissions:
      android.permission.INTERNET
      android.permission.READ_CONTACTS
    install permissions:
      android.permission.INTERNET: granted=true
    runtime permissions:
      android.permission.READ_CONTACTS: granted=false
"#;
        let surface =
            parse_dumpsys_package_attack_surface("com.target.shop", sample).expect("surface");
        assert_eq!(surface.version_name.as_deref(), Some("4.2.0"));
        assert_eq!(surface.version_code.as_deref(), Some("420"));
        assert_eq!(surface.uid.as_deref(), Some("10248"));
        assert_eq!(surface.min_sdk.as_deref(), Some("24"));
        assert_eq!(surface.target_sdk.as_deref(), Some("34"));
        assert!(surface.debuggable);
        assert!(surface.allow_backup);
        assert!(surface.uses_cleartext_traffic);
        assert!(!surface.system_app);
        assert_eq!(surface.exported_activities, 2);
        assert_eq!(surface.exported_services, 1);
        assert_eq!(surface.exported_receivers, 1);
        assert_eq!(surface.exported_providers, 1);
        assert_eq!(surface.unprotected_exported, 4);
        assert!(surface.components.iter().any(|c| c.name
            == "com.target.shop/com.target.shop.DeepLinkActivity"
            && c.schemes.iter().any(|s| s == "myapp://pay.target.shop")));
        assert!(surface.components.iter().any(|c| c.name
            == "com.target.shop/com.target.shop.NotesProvider"
            && c.authorities.as_deref() == Some("com.target.shop.notes")
            && c.exported));
        assert!(surface
            .granted_permissions
            .contains(&"android.permission.INTERNET".to_string()));
    }

    #[test]
    fn builds_safe_quoted_component_test_commands() {
        let activity_req = AndroidComponentTestRequest {
            serial: "emulator-5554".into(),
            kind: AndroidComponentTestKind::Activity,
            component: Some("com.target.shop/.WebActivity".into()),
            action: Some("android.intent.action.VIEW".into()),
            data_uri: Some("myapp://pay?url=https://example.com&x=1".into()),
            category: None,
            extras: vec![
                AndroidIntentExtra {
                    kind: AndroidIntentExtraKind::String,
                    key: "url".into(),
                    value: "https://test.local/it's".into(),
                },
                AndroidIntentExtra {
                    kind: AndroidIntentExtraKind::Bool,
                    key: "debug".into(),
                    value: "true".into(),
                },
            ],
            projection: None,
            where_clause: None,
            sort_order: None,
        };
        let cmd = build_component_test_command(&activity_req).expect("activity cmd");
        assert!(cmd.starts_with("am start -W -n 'com.target.shop/.WebActivity'"));
        assert!(cmd.contains("--es 'url' 'https://test.local/it'\\''s'"));
        assert!(cmd.contains("--ez 'debug' 'true'"));

        let provider_req = AndroidComponentTestRequest {
            serial: "emulator-5554".into(),
            kind: AndroidComponentTestKind::ProviderQuery,
            component: None,
            action: None,
            data_uri: Some("content://com.target.shop.notes/items".into()),
            category: None,
            extras: Vec::new(),
            projection: Some("_id:title".into()),
            where_clause: None,
            sort_order: None,
        };
        let pcmd = build_component_test_command(&provider_req).expect("provider cmd");
        assert_eq!(
            pcmd,
            "content query --uri 'content://com.target.shop.notes/items' --projection '_id:title'"
        );

        let bad_provider = AndroidComponentTestRequest {
            data_uri: Some("http://not-content".into()),
            ..provider_req
        };
        assert!(build_component_test_command(&bad_provider).is_err());
    }

    #[test]
    fn classifies_provider_query_outcomes_and_builds_audit_report() {
        let (outcome_blocked, _) = classify_provider_query_response(
            "",
            "Error while accessing provider: java.lang.SecurityException: Permission Denial",
            false,
        );
        assert_eq!(outcome_blocked, "blocked");

        let (outcome_open, _) =
            classify_provider_query_response("Row: 0 _id=1, token=abc", "", false);
        assert_eq!(outcome_open, "accessible");

        let (outcome_empty, _) = classify_provider_query_response("No result found.", "", false);
        assert_eq!(outcome_empty, "empty_or_path_required");

        let sample_dump = r#"
Packages:
  Package [com.demo.audit] (1):
    userId=10123
    versionCode=10 minSdk=23 targetSdk=29
    versionName=1.0.0
    apkSigningVersion=2
    pkgFlags=[ DEBUGGABLE ALLOW_BACKUP ]
    privateFlags=[ USES_CLEARTEXT_TRAFFIC ]
    requested permissions:
      android.permission.READ_CONTACTS
    runtime permissions:
      android.permission.READ_CONTACTS: granted=true
"#;
        let surface =
            parse_dumpsys_package_attack_surface("com.demo.audit", sample_dump).expect("surface");
        let mut baseline =
            parse_audit_baseline("dev-1", "MODEL=Pixel 8\nANDROID=14\nSELINUX=Enforcing\n");
        baseline.apk_signing_version = extract_apk_signing_version(sample_dump);
        let report = build_security_audit_report(
            baseline,
            surface,
            vec![ProviderProbeResult {
                authority: "com.demo.audit.notes".into(),
                component: Some("com.demo.audit/.NotesProvider".into()),
                outcome: "accessible".into(),
                detail: "Row: 0 _id=1".into(),
            }],
        );
        assert!(report.high_count >= 2); // debuggable + accessible provider
        assert!(report.medium_count >= 3); // allowBackup + cleartext + targetSdk 29
        assert!(report
            .checks
            .iter()
            .any(|c| c.id == "apk_signing" && c.severity == AuditSeverity::Pass));
    }

    #[test]
    fn parses_sandbox_listing_permissions_and_sensitive_keys() {
        let ls_out = "\
===DIR:shared_prefs===
total 16
-rw-rw-r-- 1 u0_a123 u0_a123 412 2026-12-10 12:00 auth.xml
-rw------- 1 u0_a123 u0_a123 128 2026-12-10 12:00 prefs.xml
===DIR:databases===
-rw-rw---- 1 u0_a123 u0_a123 8192 2026-12-10 12:00 app.db
";
        let entries = parse_sandbox_listing(ls_out);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].relative_path, "shared_prefs/auth.xml");
        assert!(entries[0].world_readable);
        assert!(!entries[0].world_writable);
        assert!(validate_sandbox_relative_path("shared_prefs/auth.xml").is_ok());
        assert!(validate_sandbox_relative_path("shared_prefs/../etc/passwd").is_err());

        let xml = "<map>\n  <string name=\"access_token\">eyJhbGciOi...</string>\n  <string name=\"theme\">dark</string>\n</map>";
        let hits = detect_sensitive_sandbox_lines(xml);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("access_token"));
    }
}
