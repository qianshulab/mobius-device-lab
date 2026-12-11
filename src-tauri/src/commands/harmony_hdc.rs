use super::blocking_api;
use crate::{
    models::{ApiError, ApiResult, AppResult, Device, HarmonyInstalledApp, OperationResult},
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
}
