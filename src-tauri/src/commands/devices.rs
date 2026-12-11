use super::{blocking_api, harmony_hdc, ios_native};
use crate::{
    models::{
        AndroidDevice, ApiError, ApiResult, AppResult, Device, IosDevice, IosDeviceInfo,
        OperationResult,
    },
    runner::{resolve_tool, run_checked, run_checked_with_stdin},
    validation,
};
use std::{collections::BTreeMap, time::Duration};

const DEVICE_TIMEOUT: Duration = Duration::from_secs(8);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_ANDROID_PROBES: usize = 8;
const ANDROID_DEVICE_PROBE_COMMAND: &str = "echo \"mobius.model=$(getprop ro.product.model)\"; echo \"mobius.release=$(getprop ro.build.version.release)\"; echo \"mobius.abi=$(getprop ro.product.cpu.abi)\"; echo \"mobius.product=$(getprop ro.product.name)\"; if [ \"$(id -u)\" = 0 ] || command -v su >/dev/null 2>&1; then echo mobius.root=1; else echo mobius.root=0; fi";

#[derive(Debug, Default, PartialEq, Eq)]
struct AndroidDeviceProbe {
    model: Option<String>,
    os_version: Option<String>,
    architecture: Option<String>,
    product: Option<String>,
    rooted: Option<bool>,
}

#[tauri::command]
pub async fn list_devices() -> ApiResult<Vec<Device>> {
    blocking_api(|| {
        let (android_result, ios_result, harmony_result) = std::thread::scope(|scope| {
            let android_handle = scope
                .spawn(|| list_android_devices_inner().map(|list| enrich_android_devices(&list)));
            let ios_handle = scope.spawn(list_ios_devices_inner);
            let harmony_handle = scope.spawn(harmony_hdc::list_harmony_devices_inner);
            let android = android_handle.join().unwrap_or_else(|_| {
                Err(ApiError::new(
                    "android_discovery_failed",
                    "Android device discovery worker exited unexpectedly",
                ))
            });
            let ios = ios_handle.join().unwrap_or_else(|_| {
                Err(ApiError::new(
                    "ios_discovery_failed",
                    "iOS device discovery worker exited unexpectedly",
                ))
            });
            let harmony = harmony_handle
                .join()
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default();
            (android, ios, harmony)
        });

        let mut errors = Vec::new();
        let mut devices = Vec::new();
        match android_result {
            Ok(android) => devices.extend(android),
            Err(error) => {
                errors.push(format!("Android: {}", error.message));
            }
        }
        match ios_result {
            Ok(ios) => devices.extend(ios.into_iter().map(|device| Device {
                id: device.udid.clone(),
                name: device.name.unwrap_or_else(|| "iOS Device".into()),
                platform: "ios".into(),
                os_version: device.product_version.unwrap_or_else(|| "Unknown".into()),
                state: "online".into(),
                transport: if device.connection == "network" {
                    "wifi".into()
                } else {
                    "usbmux".into()
                },
                address: None,
                model: device.product_type.clone(),
                architecture: None,
                rooted: None,
                jailbroken: None,
                product: device.product_type,
            })),
            Err(error) => {
                errors.push(format!("iOS: {}", error.message));
            }
        }
        devices.extend(harmony_result);
        if devices.is_empty() && errors.len() == 2 {
            return Err(ApiError::new(
                "device_tools_unavailable",
                "Neither the Android nor iOS device adapter is available",
            )
            .with_details(serde_json::json!({ "warnings": errors })));
        }
        Ok(devices)
    })
    .await
}

#[tauri::command]
pub async fn list_android_devices() -> ApiResult<Vec<AndroidDevice>> {
    blocking_api(list_android_devices_inner).await
}

#[tauri::command]
pub async fn list_ios_devices() -> ApiResult<Vec<IosDevice>> {
    blocking_api(list_ios_devices_inner).await
}

#[tauri::command]
pub async fn get_ios_device_info(udid: String) -> ApiResult<IosDeviceInfo> {
    blocking_api(move || ios_device_info_inner(&udid)).await
}

#[tauri::command]
pub async fn adb_connect(address: String) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::host_port(&address)?;
        let output = run_checked("adb", &["connect".into(), address.clone()], CONNECT_TIMEOUT)?;
        let connected = list_android_devices_inner()?.into_iter().any(|device| {
            device.serial == address
                && matches!(device.state.as_str(), "device" | "recovery" | "sideload")
        });
        if !connected {
            return Err(ApiError::new(
                "adb_connect_failed",
                if output.stdout.is_empty() {
                    "The endpoint did not appear as a usable adb device after connecting"
                        .to_string()
                } else {
                    output.stdout.clone()
                },
            )
            .with_details(serde_json::to_value(&output).unwrap_or_default()));
        }
        Ok(output.into_operation(format!("Connected to {address}")))
    })
    .await
}

#[tauri::command]
pub async fn adb_pair(address: String, code: String) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::host_port(&address)?;
        if code.len() != 6 || !code.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(ApiError::new(
                "invalid_pairing_code",
                "ADB pairing code must contain exactly six digits",
            ));
        }
        // Supplying the secret over stdin keeps it out of the host process list.
        let args = vec!["pair".into(), address.clone()];
        let mut input = code.into_bytes();
        input.push(b'\n');
        let result = run_checked_with_stdin("adb", &args, CONNECT_TIMEOUT, &input);
        input.fill(0);
        let output = result?;
        if !output.stdout.to_ascii_lowercase().contains("success") {
            return Err(ApiError::new(
                "adb_pair_failed",
                if output.stdout.is_empty() {
                    "adb did not confirm pairing".to_string()
                } else {
                    output.stdout.clone()
                },
            )
            .with_details(serde_json::to_value(&output).unwrap_or_default()));
        }
        Ok(output.into_operation(format!("Paired with {address}")))
    })
    .await
}

#[tauri::command]
pub async fn run_device_shell(serial: String, command: String) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&serial)?;
        validation::shell_command(&command)?;
        // The command is sent directly to adb as one argument. No host shell is ever started.
        // This is intentionally an advanced operation: adb executes it in the selected device's shell.
        let args = vec!["-s".into(), serial, "shell".into(), command];
        let output = run_checked("adb", &args, Duration::from_secs(30))?;
        Ok(output.into_operation("Device shell command completed"))
    })
    .await
}

fn list_android_devices_inner() -> AppResult<Vec<AndroidDevice>> {
    let output = run_checked("adb", &["devices".into(), "-l".into()], DEVICE_TIMEOUT)?;
    Ok(parse_adb_devices(&output.stdout))
}

fn parse_adb_devices(output: &str) -> Vec<AndroidDevice> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with("List of devices") && !line.starts_with('*')
        })
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let serial = parts.next()?.to_string();
            let state = parts.next().unwrap_or("unknown").to_string();
            let attributes = parts
                .filter_map(|field| field.split_once(':'))
                .collect::<BTreeMap<_, _>>();
            let connection = if serial.starts_with("emulator-") {
                "emulator"
            } else if serial.contains(':') {
                "network"
            } else {
                "usb"
            };
            Some(AndroidDevice {
                serial,
                state,
                product: attributes.get("product").map(|value| (*value).to_string()),
                model: attributes.get("model").map(|value| (*value).to_string()),
                device: attributes.get("device").map(|value| (*value).to_string()),
                transport_id: attributes
                    .get("transport_id")
                    .map(|value| (*value).to_string()),
                connection: connection.to_string(),
            })
        })
        .collect()
}

fn enrich_android_devices(android: &[AndroidDevice]) -> Vec<Device> {
    if android.len() <= 1 {
        return android.iter().map(enrich_android_device).collect();
    }
    let mut devices = Vec::with_capacity(android.len());
    for chunk in android.chunks(MAX_CONCURRENT_ANDROID_PROBES) {
        std::thread::scope(|scope| {
            let handles = chunk
                .iter()
                .map(|device| scope.spawn(move || enrich_android_device(device)))
                .collect::<Vec<_>>();
            for (handle, device) in handles.into_iter().zip(chunk.iter()) {
                devices.push(
                    handle
                        .join()
                        .unwrap_or_else(|_| android_device_without_probe(device)),
                );
            }
        });
    }
    devices
}

fn enrich_android_device(device: &AndroidDevice) -> Device {
    let probe = if device.state == "device" {
        probe_android_device(&device.serial).unwrap_or_default()
    } else {
        AndroidDeviceProbe::default()
    };
    android_device_from_probe(device, probe)
}

fn android_device_without_probe(device: &AndroidDevice) -> Device {
    android_device_from_probe(device, AndroidDeviceProbe::default())
}

fn android_device_from_probe(device: &AndroidDevice, probe: AndroidDeviceProbe) -> Device {
    let model = probe
        .model
        .or_else(|| device.model.clone())
        .map(|value| value.replace('_', " "));
    let name = model.clone().unwrap_or_else(|| device.serial.clone());
    let state = match device.state.as_str() {
        "device" | "recovery" | "sideload" => "online",
        "unauthorized" => "unauthorized",
        "offline" => "offline",
        _ => "connecting",
    };
    Device {
        id: device.serial.clone(),
        name,
        platform: "android".into(),
        os_version: probe.os_version.unwrap_or_else(|| "Unknown".into()),
        state: state.into(),
        transport: match device.connection.as_str() {
            "network" => "wifi".into(),
            "emulator" => "emulator".into(),
            _ => "usb".into(),
        },
        address: device.serial.contains(':').then_some(device.serial.clone()),
        model,
        architecture: probe.architecture,
        rooted: probe.rooted,
        jailbroken: None,
        product: probe.product.or_else(|| device.product.clone()),
    }
}

fn probe_android_device(serial: &str) -> AppResult<AndroidDeviceProbe> {
    validation::serial(serial)?;
    let output = run_checked(
        "adb",
        &[
            "-s".into(),
            serial.to_string(),
            "shell".into(),
            ANDROID_DEVICE_PROBE_COMMAND.into(),
        ],
        DEVICE_TIMEOUT,
    )?;
    Ok(parse_android_device_probe(&output.stdout))
}

fn parse_android_device_probe(output: &str) -> AndroidDeviceProbe {
    let mut probe = AndroidDeviceProbe::default();
    for line in output.lines() {
        let trimmed = line.trim_end_matches('\r').trim();
        let Some((key, raw_value)) = trimmed.split_once('=') else {
            continue;
        };
        let value = raw_value.trim();
        match key {
            "mobius.model" if !value.is_empty() => probe.model = Some(value.to_string()),
            "mobius.release" if !value.is_empty() => probe.os_version = Some(value.to_string()),
            "mobius.abi" if !value.is_empty() => probe.architecture = Some(value.to_string()),
            "mobius.product" if !value.is_empty() => probe.product = Some(value.to_string()),
            "mobius.root" => {
                probe.rooted = match value {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                };
            }
            _ => {}
        }
    }
    probe
}

fn list_ios_devices_inner() -> AppResult<Vec<IosDevice>> {
    let mut go_ios_error = None;
    if ios_native::available() {
        match ios_native::list_devices(DEVICE_TIMEOUT) {
            Ok(devices) if !devices.is_empty() || resolve_tool("idevice_id").is_err() => {
                return Ok(devices);
            }
            Ok(_) => {}
            Err(error) => go_ios_error = Some(error),
        }
    }

    match list_ios_devices_libimobiledevice() {
        Ok(devices) => Ok(devices),
        Err(fallback) => Err(provider_error(
            "discover iOS devices",
            go_ios_error,
            fallback,
        )),
    }
}

fn list_ios_devices_libimobiledevice() -> AppResult<Vec<IosDevice>> {
    let usb_output = run_checked("idevice_id", &["-l".into()], DEVICE_TIMEOUT)?;
    let network_output = run_checked("idevice_id", &["-n".into()], DEVICE_TIMEOUT).ok();
    let mut connections = BTreeMap::<String, &'static str>::new();
    if let Some(output) = network_output {
        for udid in ios_identifiers(&output.stdout) {
            connections.insert(udid.to_string(), "network");
        }
    }
    for udid in ios_identifiers(&usb_output.stdout) {
        // A device visible through both transports is represented once and USB wins.
        connections.insert(udid.to_string(), "usb");
    }
    let mut devices = Vec::new();
    for (udid, connection) in connections {
        validation::serial(&udid)?;
        match ios_device_info_for_transport(&udid, connection == "network") {
            Ok(info) => devices.push(IosDevice {
                udid: udid.clone(),
                name: info.properties.get("DeviceName").cloned(),
                product_type: info.properties.get("ProductType").cloned(),
                product_version: info.properties.get("ProductVersion").cloned(),
                build_version: info.properties.get("BuildVersion").cloned(),
                connection: connection.to_string(),
            }),
            Err(_) => devices.push(IosDevice {
                udid,
                name: None,
                product_type: None,
                product_version: None,
                build_version: None,
                connection: connection.to_string(),
            }),
        }
    }
    Ok(devices)
}

fn ios_device_info_inner(udid: &str) -> AppResult<IosDeviceInfo> {
    validation::serial(udid)?;
    let go_ios_error = if ios_native::available() {
        match ios_native::device_info(udid, DEVICE_TIMEOUT) {
            Ok(info) => return Ok(info),
            Err(error) => Some(error),
        }
    } else {
        None
    };
    match ios_device_info_for_transport(udid, false) {
        Ok(info) => Ok(info),
        Err(_) => ios_device_info_for_transport(udid, true).map_err(|fallback| {
            provider_error("read iOS device information", go_ios_error, fallback)
        }),
    }
}

fn provider_error(action: &str, primary: Option<ApiError>, fallback: ApiError) -> ApiError {
    let Some(primary) = primary else {
        return fallback;
    };
    ApiError::new(
        "ios_host_providers_failed",
        format!(
            "Unable to {action} with go-ios or libimobiledevice: {}; {}",
            primary.message, fallback.message
        ),
    )
    .with_details(serde_json::json!({
        "goIos": { "code": primary.code, "message": primary.message },
        "libimobiledevice": { "code": fallback.code, "message": fallback.message }
    }))
}

fn ios_device_info_for_transport(udid: &str, network: bool) -> AppResult<IosDeviceInfo> {
    validation::serial(udid)?;
    let mut args = vec!["-u".into(), udid.to_string()];
    if network {
        args.push("-n".into());
    }
    let output = run_checked("ideviceinfo", &args, DEVICE_TIMEOUT)?;
    let properties = output
        .stdout
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .filter(|(key, _)| !key.is_empty())
        .collect();
    Ok(IosDeviceInfo {
        udid: udid.to_string(),
        properties,
    })
}

fn ios_identifiers(output: &str) -> impl Iterator<Item = &str> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{
        ios_identifiers, parse_adb_devices, parse_android_device_probe, AndroidDeviceProbe,
    };

    #[test]
    fn parses_usb_network_and_emulator_devices() {
        let output = "List of devices attached\nemulator-5554 device product:sdk model:Pixel_8 device:emu transport_id:1\n192.168.1.42:5555 unauthorized transport_id:2\nABCDEF offline usb:1-2\n";
        let devices = parse_adb_devices(output);
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].connection, "emulator");
        assert_eq!(devices[0].model.as_deref(), Some("Pixel_8"));
        assert_eq!(devices[1].connection, "network");
        assert_eq!(devices[1].state, "unauthorized");
        assert_eq!(devices[2].connection, "usb");
    }

    #[test]
    fn parses_nonempty_ios_identifiers_without_guessing() {
        assert_eq!(
            ios_identifiers("\n00008020-ABCDEF\n  00008030-123456  \n").collect::<Vec<_>>(),
            vec!["00008020-ABCDEF", "00008030-123456"]
        );
    }

    #[test]
    fn parses_single_shot_android_device_probe_with_crlf_and_missing_fields() {
        let output = "mobius.model=Pixel 8 Pro\r\nmobius.release=15\r\nmobius.abi=arm64-v8a\r\nmobius.product=\r\nmobius.root=1\r\n";
        assert_eq!(
            parse_android_device_probe(output),
            AndroidDeviceProbe {
                model: Some("Pixel 8 Pro".into()),
                os_version: Some("15".into()),
                architecture: Some("arm64-v8a".into()),
                product: None,
                rooted: Some(true),
            }
        );

        let non_root = "mobius.model=Lab=Device\nmobius.root=0\n";
        assert_eq!(
            parse_android_device_probe(non_root),
            AndroidDeviceProbe {
                model: Some("Lab=Device".into()),
                os_version: None,
                architecture: None,
                product: None,
                rooted: Some(false),
            }
        );

        let unknown_root = "mobius.root=unexpected\n";
        assert_eq!(
            parse_android_device_probe(unknown_root),
            AndroidDeviceProbe::default()
        );
    }
}
