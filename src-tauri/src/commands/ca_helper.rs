use super::{blocking_api, files::run_adb_shell};
use crate::{
    models::{AndroidCaptureHealth, ApiError, ApiResult, AppResult, CaCertInfo, OperationResult},
    runner::{run_checked, run_process},
    validation,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_CERT_BYTES: usize = 512 * 1024;

#[tauri::command]
pub async fn inspect_android_capture_health(
    serial: String,
    proxy_port: u16,
) -> ApiResult<AndroidCaptureHealth> {
    blocking_api(move || {
        validation::serial(&serial)?;
        if proxy_port == 0 {
            return Err(ApiError::new("invalid_port", "代理端口必须大于 0"));
        }

        let (host_listening, rev_res, dev_res) = thread::scope(|scope| {
            let t_host = scope.spawn(move || {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, proxy_port));
                TcpStream::connect_timeout(&addr, Duration::from_millis(350)).is_ok()
            });
            let t_rev = scope.spawn(|| {
                run_process(
                    "adb",
                    &[
                        "-s".into(),
                        serial.clone(),
                        "reverse".into(),
                        "--list".into(),
                    ],
                    Duration::from_secs(4),
                    &[],
                )
            });
            let t_dev = scope.spawn(|| {
                let cmd = "printf 'PROXY=%s\\n' \"$(settings get global http_proxy 2>/dev/null)\"; \
printf 'SELINUX=%s\\n' \"$(getenforce 2>/dev/null)\"; \
printf 'UID=%s\\n' \"$(id -u 2>/dev/null)\"; \
if [ -x /system/bin/su ] || [ -x /system/xbin/su ] || [ -x /sbin/su ] || command -v su >/dev/null 2>&1; then printf 'HAS_SU=1\\n'; else printf 'HAS_SU=0\\n'; fi; \
printf 'SYS_CA=%s\\n' \"$(ls /system/etc/security/cacerts 2>/dev/null | wc -l)\"; \
if [ -d /apex/com.android.conscrypt/cacerts ]; then printf 'APEX=1\\n'; else printf 'APEX=0\\n'; fi; \
printf '===USER_CA===\\n'; ls /data/misc/user/0/cacerts-added 2>/dev/null || true";
                run_adb_shell(&serial, cmd, Duration::from_secs(8))
            });
            (
                t_host.join().unwrap_or(false),
                t_rev.join().ok().and_then(|r| r.ok()),
                t_dev.join().ok().and_then(|r| r.ok()),
            )
        });

        let endpoint_tag = format!("tcp:{proxy_port}");
        let reverse_active = rev_res.as_ref().is_some_and(|out| {
            out.stdout.lines().any(|line| {
                let cols = line.split_whitespace().collect::<Vec<_>>();
                cols.len() >= 3 && cols[1] == endpoint_tag && cols[2] == endpoint_tag
            })
        });

        let mut http_proxy: Option<String> = None;
        let mut selinux: Option<String> = None;
        let mut rooted = false;
        let mut system_ca_count = 0usize;
        let mut apex_conscrypt_present = false;
        let mut user_ca_files: Vec<String> = Vec::new();

        if let Some(out) = dev_res {
            let mut in_user_ca = false;
            for line in out.stdout.lines() {
                let trimmed = line.trim();
                if trimmed == "===USER_CA===" {
                    in_user_ca = true;
                    continue;
                }
                if in_user_ca {
                    if !trimmed.is_empty() && !trimmed.contains(' ') {
                        user_ca_files.push(trimmed.to_string());
                    }
                    continue;
                }
                if let Some(v) = trimmed.strip_prefix("PROXY=").map(str::trim) {
                    if !v.is_empty() && v != "null" && v != ":0" {
                        http_proxy = Some(v.to_string());
                    }
                } else if let Some(v) = trimmed
                    .strip_prefix("SELINUX=")
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                {
                    selinux = Some(v.to_string());
                } else if trimmed == "UID=0" || trimmed == "HAS_SU=1" {
                    rooted = true;
                } else if let Some(v) = trimmed.strip_prefix("SYS_CA=").map(str::trim) {
                    system_ca_count = v.parse::<usize>().unwrap_or(0);
                } else if trimmed == "APEX=1" {
                    apex_conscrypt_present = true;
                }
            }
        }

        let mut diagnosis = Vec::new();
        if !host_listening {
            diagnosis.push(format!(
                "本机 127.0.0.1:{proxy_port} 未检测到监听，请先启动 Burp / Reqable / Charles 并确认监听端口。"
            ));
        } else {
            diagnosis.push(format!("本机抓包端口 127.0.0.1:{proxy_port} 正在监听。"));
        }
        if reverse_active {
            diagnosis.push(format!("ADB Reverse tcp:{proxy_port} 隧道已打通。"));
        } else if http_proxy
            .as_deref()
            .is_some_and(|p| p.starts_with("127.0.0.1:"))
        {
            diagnosis.push(format!(
                "设备全局代理指向 {http_proxy:?}，但未检测到对应的 ADB Reverse 隧道，流量会直接断网。"
            ));
        } else {
            diagnosis.push("尚未建立 ADB Reverse 隧道（若使用局域网直连或 Reqable VPN 模式可忽略）。".into());
        }
        if user_ca_files.is_empty() {
            diagnosis.push("未在用户信任区检测到自定义 CA 证书；Android 7+ 目标 App 默认不信任用户 CA，建议将抓包证书装入系统区或通过 Root/Magisk 模块注入。".into());
        } else {
            diagnosis.push(format!(
                "检测到 {} 个用户 CA 证书（{}）；若抓 HTTPS 仍报证书错误，请检查目标 App 的 networkSecurityConfig 或 SSL Pinning。",
                user_ca_files.len(),
                user_ca_files.join(", ")
            ));
        }
        if apex_conscrypt_present {
            diagnosis.push("检测到 Android 14+ APEX Conscrypt 证书目录（/apex/com.android.conscrypt/cacerts），Root 写入系统证书需挂载 tmpfs 覆盖该目录（如 AlwaysTrustUserCerts / Magisk 模块）。".into());
        }

        Ok(AndroidCaptureHealth {
            serial,
            proxy_port,
            host_port_listening: host_listening,
            reverse_active,
            http_proxy,
            system_ca_count,
            apex_conscrypt_present,
            user_ca_files,
            selinux,
            rooted,
            diagnosis,
        })
    })
    .await
}

#[tauri::command]
pub async fn inspect_ca_cert_file(local_path: String) -> ApiResult<CaCertInfo> {
    blocking_api(move || {
        let path = validation::local_existing_path(&local_path)?;
        let raw = read_bounded_cert(path)?;
        let (der, pem_converted) = extract_cert_der(&raw)?;
        build_ca_cert_info(path, &der, pem_converted)
    })
    .await
}

#[tauri::command]
pub async fn push_android_ca_cert(
    serial: String,
    local_path: String,
) -> ApiResult<OperationResult> {
    blocking_api(move || {
        validation::serial(&serial)?;
        let path = validation::local_existing_path(&local_path)?;
        let raw = read_bounded_cert(path)?;
        let (der, pem_converted) = extract_cert_der(&raw)?;
        let info = build_ca_cert_info(path, &der, pem_converted)?;

        // Always produce standard PEM content for Android <hash>.0 cert format
        let pem_text = der_to_pem(&der);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let temp_file = std::env::temp_dir().join(format!(
            "mobius-ca-{}-{}.0",
            std::process::id(),
            stamp
        ));
        fs::write(&temp_file, pem_text.as_bytes()).map_err(|err| {
            ApiError::new("cert_temp_write_failed", format!("无法创建临时 PEM 文件：{err}"))
        })?;

        let remote_dest = format!("/sdcard/Download/{}", info.recommended_filename);
        let push_res = run_checked(
            "adb",
            &[
                "-s".into(),
                serial,
                "push".into(),
                temp_file.to_string_lossy().into_owned(),
                remote_dest.clone(),
            ],
            Duration::from_secs(20),
        );
        let _ = fs::remove_file(&temp_file);
        let out = push_res?;
        Ok(out.into_operation(format!(
            "证书已转换并推送至 {remote_dest}（subject_hash_old = {}）。在手机“设置 → 加密与凭据 → 安装 CA 证书”选择该文件即可安装为用户 CA，或通过 Root 移入系统证书目录。",
            info.subject_hash_old
        )))
    })
    .await
}

fn read_bounded_cert(path: &Path) -> AppResult<Vec<u8>> {
    let meta = fs::metadata(path)
        .map_err(|err| ApiError::new("cert_read_failed", format!("无法读取证书文件：{err}")))?;
    if !meta.is_file() || meta.len() == 0 || meta.len() as usize > MAX_CERT_BYTES {
        return Err(ApiError::new(
            "invalid_cert_file",
            "证书文件必须为非空普通文件且不超过 512 KiB",
        ));
    }
    fs::read(path).map_err(|err| ApiError::new("cert_read_failed", format!("读取证书失败：{err}")))
}

pub(crate) fn extract_cert_der(raw: &[u8]) -> AppResult<(Vec<u8>, bool)> {
    if let Ok(text) = std::str::from_utf8(raw) {
        if let Some(start) = text.find("-----BEGIN CERTIFICATE-----") {
            let body_start = start + "-----BEGIN CERTIFICATE-----".len();
            if let Some(end_rel) = text[body_start..].find("-----END CERTIFICATE-----") {
                let b64: String = text[body_start..body_start + end_rel]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let der = BASE64_STANDARD
                    .decode(b64)
                    .map_err(|_| ApiError::new("invalid_pem_cert", "PEM 证书 Base64 解码失败"))?;
                return Ok((der, false));
            }
        }
    }
    // Raw DER certificate must begin with ASN.1 SEQUENCE (0x30)
    if raw.first().copied() == Some(0x30) {
        return Ok((raw.to_vec(), true));
    }
    Err(ApiError::new(
        "invalid_cert_format",
        "仅支持 X.509 PEM (.pem/.crt/.cer) 或 DER (.der/.cer) 格式证书",
    ))
}

fn der_to_pem(der: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn build_ca_cert_info(path: &Path, der: &[u8], pem_converted: bool) -> AppResult<CaCertInfo> {
    let subject_der = extract_x509_subject_der(der).ok_or_else(|| {
        ApiError::new(
            "invalid_x509_cert",
            "无法解析 X.509 证书中的 Subject 字段（请确认是标准 X.509 CA 证书）",
        )
    })?;
    let hash_old = compute_openssl_subject_hash_old(subject_der);
    let sha256_bytes = Sha256::digest(der);
    let sha256 = sha256_bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let subject_text = extract_common_name_hint(subject_der);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cacert.pem")
        .to_string();

    Ok(CaCertInfo {
        file_name,
        recommended_filename: format!("{hash_old}.0"),
        subject_hash_old: hash_old,
        subject: subject_text,
        sha256: Some(sha256),
        pem_converted,
    })
}

/// Exact OpenSSL `X509_NAME_hash_old` algorithm:
/// MD5 over the DER-encoded Subject Name, taking the first 4 bytes as little-endian u32.
pub(crate) fn compute_openssl_subject_hash_old(subject_der: &[u8]) -> String {
    let digest = Md5::digest(subject_der);
    let val = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    format!("{val:08x}")
}

fn read_der_tlv(data: &[u8], offset: usize) -> Option<(u8, usize, usize, usize)> {
    let tag = *data.get(offset)?;
    let len_byte = *data.get(offset + 1)?;
    let (content_start, content_len) = if (len_byte & 0x80) == 0 {
        (offset + 2, usize::from(len_byte))
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | usize::from(*data.get(offset + 2 + i)?);
        }
        (offset + 2 + count, len)
    };
    let end = content_start.checked_add(content_len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, content_start, end, end))
}

/// Navigates Certificate -> TBSCertificate -> Subject (returns full TLV bytes of Subject SEQUENCE).
pub(crate) fn extract_x509_subject_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, cert_start, cert_end, _) = read_der_tlv(cert_der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs_start, tbs_end, _) = read_der_tlv(cert_der, cert_start)?;
    if tbs_tag != 0x30 || tbs_end > cert_end {
        return None;
    }

    // TBSCertificate fields:
    //   [0] EXPLICIT version (optional, tag 0xA0)
    //   serialNumber (INTEGER)
    //   signature (AlgorithmIdentifier)
    //   issuer (Name)
    //   validity (Validity)
    //   subject (Name SEQUENCE)  <-- target
    let mut cursor = tbs_start;
    let (first_tag, _, _, first_next) = read_der_tlv(cert_der, cursor)?;
    if first_tag == 0xA0 {
        cursor = first_next;
    }
    // Skip serialNumber, signature, issuer, validity (4 fields)
    for _ in 0..4 {
        let (_, _, _, next) = read_der_tlv(cert_der, cursor)?;
        if next > tbs_end {
            return None;
        }
        cursor = next;
    }
    let (subj_tag, _, subj_end, _) = read_der_tlv(cert_der, cursor)?;
    if subj_tag != 0x30 || subj_end > tbs_end {
        return None;
    }
    Some(&cert_der[cursor..subj_end])
}

fn extract_common_name_hint(subject_der: &[u8]) -> Option<String> {
    // Simple UTF-8 / printable string collector for display (CN / O / OU)
    let mut parts = Vec::new();
    let (_, start, end, _) = read_der_tlv(subject_der, 0)?;
    let mut pos = start;
    while pos < end {
        let Ok((set_tag, set_start, _set_end, set_next)) = read_der_tlv(subject_der, pos).ok_or(())
        else {
            break;
        };
        pos = set_next;
        if set_tag != 0x31 {
            continue;
        }
        if let Some((0x30, seq_start, seq_end, _)) = read_der_tlv(subject_der, set_start) {
            if let Some((0x06, oid_start, oid_end, oid_next)) = read_der_tlv(subject_der, seq_start)
            {
                let oid = &subject_der[oid_start..oid_end];
                let key = match oid {
                    [0x55, 0x04, 0x03] => Some("CN"),
                    [0x55, 0x04, 0x0A] => Some("O"),
                    [0x55, 0x04, 0x0B] => Some("OU"),
                    _ => None,
                };
                if let Some(k) = key {
                    if oid_next < seq_end {
                        if let Some((_, val_start, val_end, _)) =
                            read_der_tlv(subject_der, oid_next)
                        {
                            if let Ok(text) = std::str::from_utf8(&subject_der[val_start..val_end])
                            {
                                parts.push(format!("{k}={text}"));
                            }
                        }
                    }
                }
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.push(((body.len() >> 8) & 0xff) as u8);
            out.push((body.len() & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn extracts_x509_subject_and_computes_openssl_hash_old() {
        let cn_oid = der_wrap(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = der_wrap(0x0C, b"PortSwigger CA");
        let mut attr = Vec::new();
        attr.extend_from_slice(&cn_oid);
        attr.extend_from_slice(&cn_val);
        let rdn = der_wrap(0x31, &der_wrap(0x30, &attr));
        let subject = der_wrap(0x30, &rdn);

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&der_wrap(0xA0, &der_wrap(0x02, &[2]))); // v3
        tbs.extend_from_slice(&der_wrap(0x02, &[1])); // serial
        tbs.extend_from_slice(&der_wrap(0x30, &[])); // sig alg
        tbs.extend_from_slice(&subject); // issuer
        tbs.extend_from_slice(&der_wrap(0x30, &[])); // validity
        tbs.extend_from_slice(&subject); // subject

        let cert = der_wrap(0x30, &der_wrap(0x30, &tbs));
        let extracted = extract_x509_subject_der(&cert).expect("subject der");
        assert_eq!(extracted, subject.as_slice());

        let hash = compute_openssl_subject_hash_old(extracted);
        assert_eq!(hash.len(), 8);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(
            extract_common_name_hint(extracted).as_deref(),
            Some("CN=PortSwigger CA")
        );
    }
}
