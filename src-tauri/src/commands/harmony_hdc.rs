use super::blocking_api;
use crate::{
    models::{
        ApiError, ApiResult, AppResult, Device, HarmonyInstalledApp, HarmonyPortForward,
        OperationResult,
    },
    runner::{run_checked, run_process},
    validation,
};
use std::time::Duration;

const HDC_TIMEOUT: Duration = Duration::from_secs(8);
const HDC_INSTALL_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) fn list_harmony_devices_inner() -> AppResult<Vec<Device>> {
    let output = run_process("hdc", &["list".into(), "targets".into()], HDC_TIMEOUT, &[])?;
    if output.exit_code != Some(0) || output.timed_out {
        return Err(ApiError::new(
            "hdc_unavailable",
            "HarmonyOS hdc tool is not available",
        ));
    }
    let targets = parse_hdc_targets(&output.stdout);
    let mut devices = Vec::with_capacity(targets.len());
    for connect_key in targets {
        devices.push(enrich_harmony_device(&connect_key));
    }
    Ok(devices)
}

pub(crate) fn parse_hdc_targets(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.eq_ignore_ascii_case("[empty]")
                && !line.starts_with('[')
                && !line.contains(' ')
        })
        .map(str::to_string)
        .collect()
}

fn enrich_harmony_device(connect_key: &str) -> Device {
    let probe_cmd = "echo \"mobius.model=$(param get const.product.model)\"; \
echo \"mobius.os=$(param get const.product.software.version)\"; \
echo \"mobius.api=$(param get const.ohos.apiversion)\"; \
echo \"mobius.abi=$(param get const.product.cpu.abilist)\"";
    let mut model: Option<String> = None;
    let mut os_version: Option<String> = None;
    let mut api_version: Option<String> = None;
    let mut abi: Option<String> = None;

    if let Ok(out) = run_process(
        "hdc",
        &[
            "-t".into(),
            connect_key.to_string(),
            "shell".into(),
            probe_cmd.into(),
        ],
        HDC_TIMEOUT,
        &[],
    ) {
        if out.exit_code == Some(0) {
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if let Some(v) = trimmed
                    .strip_prefix("mobius.model=")
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                {
                    model = Some(v.to_string());
                } else if let Some(v) = trimmed
                    .strip_prefix("mobius.os=")
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                {
                    os_version = Some(v.to_string());
                } else if let Some(v) = trimmed
                    .strip_prefix("mobius.api=")
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                {
                    api_version = Some(v.to_string());
                } else if let Some(v) = trimmed
                    .strip_prefix("mobius.abi=")
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                {
                    abi = Some(v.split(',').next().unwrap_or(v).trim().to_string());
                }
            }
        }
    }

    let transport = if connect_key.contains(':') {
        "wifi"
    } else {
        "usb"
    };
    let display_os = match (os_version, api_version) {
        (Some(os), Some(api)) => format!("{os} (API {api})"),
        (Some(os), None) => os,
        (None, Some(api)) => format!("HarmonyOS API {api}"),
        (None, None) => "HarmonyOS".into(),
    };

    Device {
        id: connect_key.to_string(),
        name: model
            .clone()
            .unwrap_or_else(|| format!("HarmonyOS {connect_key}")),
        platform: "harmony".into(),
        os_version: display_os,
        state: "online".into(),
        transport: transport.into(),
        address: if transport == "wifi" {
            Some(connect_key.to_string())
        } else {
            None
        },
        model,
        architecture: abi,
        rooted: None,
        jailbroken: None,
        product: Some("OpenHarmony / HarmonyOS".into()),
    }
}

pub(crate) fn install_harmony_package_inner(
    connect_key: &str,
    local_path: &str,
) -> AppResult<OperationResult> {
    validation::serial(connect_key)?;
    let path = validation::local_existing_path(local_path)?;
    let out = run_checked(
        "hdc",
        &[
            "-t".into(),
            connect_key.to_string(),
            "install".into(),
            "-r".into(),
            path.to_string_lossy().into_owned(),
        ],
        HDC_INSTALL_TIMEOUT,
    )?;
    Ok(out.into_operation(format!(
        "已通过 hdc 安装鸿蒙应用包：{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("package.hap")
    )))
}

#[tauri::command]
pub async fn list_harmony_installed_apps(
    connect_key: String,
) -> ApiResult<Vec<HarmonyInstalledApp>> {
    blocking_api(move || {
        validation::serial(&connect_key)?;
        let out = run_checked(
            "hdc",
            &[
                "-t".into(),
                connect_key,
                "shell".into(),
                "bm dump -a".into(),
            ],
            HDC_TIMEOUT,
        )?;
        Ok(parse_bm_dump_all(&out.stdout))
    })
    .await
}

pub(crate) fn parse_bm_dump_all(stdout: &str) -> Vec<HarmonyInstalledApp> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.ends_with(':') && !line.contains(' ') && line.contains('.')
        })
        .map(|bundle| HarmonyInstalledApp {
            bundle_name: bundle.to_string(),
        })
        .collect()
}

#[tauri::command]
pub async fn run_harmony_shell(connect_key: String, command: String) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&connect_key)?;
        validation::shell_command(&command)?;
        let out = run_checked(
            "hdc",
            &["-t".into(), connect_key, "shell".into(), command],
            Duration::from_secs(20),
        )?;
        Ok(out.into_operation("HarmonyOS hdc shell 命令已完成"))
    })
    .await
}

#[tauri::command]
pub async fn capture_harmony_hilog(
    connect_key: String,
    max_lines: Option<u32>,
) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&connect_key)?;
        let lines = max_lines.unwrap_or(200).clamp(20, 1000);
        let cmd = format!("hilog -x | tail -n {lines}");
        let out = run_checked(
            "hdc",
            &["-t".into(), connect_key, "shell".into(), cmd],
            Duration::from_secs(12),
        )?;
        Ok(out.into_operation(format!("已采集最近 {lines} 行 HarmonyOS hilog")))
    })
    .await
}

#[tauri::command]
pub async fn uninstall_harmony_app(
    connect_key: String,
    bundle_name: String,
) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&connect_key)?;
        validation::package_name(&bundle_name)?;
        let out = run_checked(
            "hdc",
            &[
                "-t".into(),
                connect_key,
                "uninstall".into(),
                bundle_name.clone(),
            ],
            HDC_INSTALL_TIMEOUT,
        )?;
        Ok(out.into_operation(format!("已卸载鸿蒙应用：{bundle_name}")))
    })
    .await
}

#[tauri::command]
pub async fn list_harmony_port_forwards(connect_key: String) -> ApiResult<Vec<HarmonyPortForward>> {
    blocking_api(move || {
        validation::serial(&connect_key)?;
        let out = run_checked(
            "hdc",
            &[
                "-t".into(),
                connect_key.clone(),
                "fport".into(),
                "ls".into(),
            ],
            HDC_TIMEOUT,
        )?;
        Ok(parse_hdc_fport_ls(&connect_key, &out.stdout))
    })
    .await
}

#[tauri::command]
pub async fn create_harmony_port_forward(
    connect_key: String,
    direction: String,
    local_port: u16,
    remote_port: u16,
) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&connect_key)?;
        if local_port == 0 || remote_port == 0 {
            return Err(ApiError::new(
                "invalid_port",
                "Port numbers must be between 1 and 65535",
            ));
        }
        let subcmd = match direction.trim().to_ascii_lowercase().as_str() {
            "forward" | "fport" => "fport",
            "reverse" | "rport" => "rport",
            _ => {
                return Err(ApiError::new(
                    "invalid_direction",
                    "Direction must be 'forward' or 'reverse'",
                ))
            }
        };
        let local = format!("tcp:{local_port}");
        let remote = format!("tcp:{remote_port}");
        let args = if subcmd == "fport" {
            vec![
                "-t".into(),
                connect_key,
                "fport".into(),
                local.clone(),
                remote.clone(),
            ]
        } else {
            vec![
                "-t".into(),
                connect_key,
                "rport".into(),
                remote.clone(),
                local.clone(),
            ]
        };
        let out = run_checked("hdc", &args, HDC_TIMEOUT)?;
        Ok(out.into_operation(format!("HarmonyOS {subcmd} 已建立：{local} ↔ {remote}")))
    })
    .await
}

#[tauri::command]
pub async fn remove_harmony_port_forward(
    connect_key: String,
    local: String,
    remote: String,
) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&connect_key)?;
        validate_hdc_port_endpoint(&local)?;
        validate_hdc_port_endpoint(&remote)?;
        let out = run_checked(
            "hdc",
            &[
                "-t".into(),
                connect_key,
                "fport".into(),
                "rm".into(),
                local.clone(),
                remote.clone(),
            ],
            HDC_TIMEOUT,
        )?;
        Ok(out.into_operation(format!("已移除 HarmonyOS 端口映射：{local} → {remote}")))
    })
    .await
}

fn validate_hdc_port_endpoint(endpoint: &str) -> AppResult<()> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty()
        || trimmed.len() > 96
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ':' | '_' | '-' | '.' | '/'))
    {
        return Err(ApiError::new(
            "invalid_endpoint",
            "HarmonyOS port endpoint contains unsupported characters",
        ));
    }
    Ok(())
}

pub(crate) fn parse_hdc_fport_ls(connect_key: &str, stdout: &str) -> Vec<HarmonyPortForward> {
    let mut forwards = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("[empty]") {
            continue;
        }
        // Standard hdc fport ls formats:
        //   "123456    tcp:8080 tcp:8080    [Forward]"
        //   "123456    tcp:9222 tcp:9222    [Reverse]"
        // or without leading task id:
        //   "tcp:8080 tcp:8080 [Forward]"
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let task_raw = parts.last().copied().unwrap_or("[Forward]");
        let is_reverse = task_raw.to_ascii_lowercase().contains("reverse");
        let direction = if is_reverse { "reverse" } else { "forward" };
        let endpoints: Vec<&str> = parts
            .iter()
            .copied()
            .filter(|part| part.contains(':') && !part.starts_with('['))
            .collect();
        if endpoints.len() < 2 {
            continue;
        }
        forwards.push(HarmonyPortForward {
            connect_key: connect_key.to_string(),
            direction: direction.to_string(),
            local: endpoints[0].to_string(),
            remote: endpoints[1].to_string(),
            task_type: task_raw.trim_matches(|c| c == '[' || c == ']').to_string(),
        });
    }
    forwards
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hdc_targets_and_bm_dump_output() {
        assert!(parse_hdc_targets("[Empty]\n").is_empty());
        assert_eq!(
            parse_hdc_targets("23E0223456001234\r\n192.168.1.88:5555\n"),
            vec!["23E0223456001234", "192.168.1.88:5555"]
        );

        let bm = "ID:\n\tcom.huawei.hmos.settings\n\tcom.demo.harmony.shop\n";
        let apps = parse_bm_dump_all(bm);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].bundle_name, "com.huawei.hmos.settings");
        assert_eq!(apps[1].bundle_name, "com.demo.harmony.shop");
    }

    #[test]
    fn parses_hdc_fport_ls_lines() {
        assert!(parse_hdc_fport_ls("dev1", "[Empty]\n").is_empty());
        let sample = "\
1024    tcp:27042 tcp:27042    [Forward]\n\
1025    tcp:8080 tcp:8080    [Reverse]\n";
        let list = parse_hdc_fport_ls("dev1", sample);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].direction, "forward");
        assert_eq!(list[0].local, "tcp:27042");
        assert_eq!(list[0].remote, "tcp:27042");
        assert_eq!(list[1].direction, "reverse");
        assert_eq!(list[1].task_type, "Reverse");
    }
}
