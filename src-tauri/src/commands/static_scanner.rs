use crate::models::{FrameworkFingerprint, StaticAssetScan, StaticSecretClue, StaticUrlEntry};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek},
};
use zip::ZipArchive;

const MAX_SCAN_TOTAL_BYTES: u64 = 28 * 1024 * 1024;
const MAX_SINGLE_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_URLS: usize = 160;
const MAX_DOMAINS: usize = 120;
const MAX_SECRETS: usize = 40;

pub(crate) fn fingerprint_archive_frameworks<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
) -> Vec<FrameworkFingerprint> {
    let mut names = Vec::with_capacity(archive.len().min(8192));
    for idx in 0..archive.len().min(16384) {
        if let Ok(entry) = archive.by_index(idx) {
            names.push(entry.name().trim_start_matches("./").to_string());
        }
    }
    fingerprint_entry_names(&names)
}

pub(crate) fn fingerprint_entry_names(names: &[String]) -> Vec<FrameworkFingerprint> {
    let mut found = Vec::new();
    let lower_entries: Vec<(&str, String)> = names
        .iter()
        .map(|n| (n.as_str(), n.to_ascii_lowercase()))
        .collect();

    let find_matches = |pred: &dyn Fn(&str) -> bool| -> Vec<String> {
        lower_entries
            .iter()
            .filter(|(_, low)| pred(low))
            .take(4)
            .map(|(orig, _)| (*orig).to_string())
            .collect()
    };

    // Flutter
    let flutter = find_matches(&|l| {
        l.ends_with("/libflutter.so")
            || l.ends_with("/libapp.so")
            || l.contains("flutter.framework/")
            || l.contains("flutter_assets/")
    });
    if !flutter.is_empty() {
        found.push(FrameworkFingerprint {
            name: "Flutter".into(),
            category: "跨平台框架".into(),
            confidence: "high".into(),
            evidence: flutter,
            re_hint: "Dart AOT 逻辑位于 libapp.so / App.framework；建议结合 blutter、reFlutter 或 Frida 拦截 BoringSSL 抓包。".into(),
        });
    }

    // React Native / Hermes
    let rn = find_matches(&|l| {
        l.ends_with("/libhermes.so")
            || l.ends_with("/libreactnativejni.so")
            || l.ends_with("index.android.bundle")
            || l.ends_with("main.jsbundle")
            || l.contains("hermes.framework/")
    });
    if !rn.is_empty() {
        let is_hermes = rn.iter().any(|e| e.to_ascii_lowercase().contains("hermes"));
        found.push(FrameworkFingerprint {
            name: if is_hermes {
                "React Native (Hermes)".into()
            } else {
                "React Native".into()
            },
            category: "跨平台框架".into(),
            confidence: "high".into(),
            evidence: rn,
            re_hint: if is_hermes {
                "业务代码编译为 Hermes 字节码（index.android.bundle / main.jsbundle），建议使用 hermes-dec / hbctool 反编译。".into()
            } else {
                "业务代码位于 JS Bundle（index.android.bundle / main.jsbundle），可直接格式化阅读。".into()
            },
        });
    }

    // Unity (IL2CPP / Mono)
    let unity = find_matches(&|l| {
        l.ends_with("/libil2cpp.so")
            || l.ends_with("global-metadata.dat")
            || l.ends_with("/libmonobdwgc-2.0.so")
            || l.contains("unityframework.framework/")
            || l.ends_with("assembly-csharp.dll")
    });
    if !unity.is_empty() {
        let il2cpp = unity.iter().any(|e| {
            let l = e.to_ascii_lowercase();
            l.contains("il2cpp") || l.contains("global-metadata.dat")
        });
        found.push(FrameworkFingerprint {
            name: if il2cpp {
                "Unity (IL2CPP)".into()
            } else {
                "Unity (Mono)".into()
            },
            category: "游戏引擎".into(),
            confidence: "high".into(),
            evidence: unity,
            re_hint: if il2cpp {
                "建议提取 libil2cpp.so 与 global-metadata.dat，使用 Il2CppDumper / Cpp2IL 还原符号与偏移。".into()
            } else {
                "C# 逻辑位于 Assembly-CSharp.dll，可直接使用 dnSpy / ILSpy 反编译。".into()
            },
        });
    }

    // Unreal Engine
    let unreal = find_matches(&|l| {
        l.ends_with("/libue4.so")
            || l.ends_with("/libunreal.so")
            || l.contains(".pak")
                && lower_entries
                    .iter()
                    .any(|(_, x)| x.ends_with("/libue4.so") || x.ends_with("/libunreal.so"))
    });
    if !unreal.is_empty() {
        found.push(FrameworkFingerprint {
            name: "Unreal Engine".into(),
            category: "游戏引擎".into(),
            confidence: "high".into(),
            evidence: unreal,
            re_hint: "建议针对 libUE4.so / libUnreal.so 定位 GNames/GObjects/GWorld 并配合 Dumper-7 / UE4SS 分析。".into(),
        });
    }

    // HarmonyOS ArkTS / Stage
    let arkts = find_matches(&|l| l.starts_with("ets/") && l.ends_with(".abc"));
    if !arkts.is_empty() {
        found.push(FrameworkFingerprint {
            name: "HarmonyOS ArkTS (ABC)".into(),
            category: "鸿蒙字节码".into(),
            confidence: "high".into(),
            evidence: arkts,
            re_hint: "ArkTS 逻辑位于 ets/*.abc，建议使用 abcde / ark-disasm 反编译分析；原生逻辑位于 libs/<abi>/*.so。".into(),
        });
    }

    // uni-app / DCloud
    let uniapp = find_matches(&|l| {
        l.contains("apps/__uni__")
            || l.ends_with("dcloud_control.xml")
            || l.ends_with("/libweexcore.so")
    });
    if !uniapp.is_empty() {
        found.push(FrameworkFingerprint {
            name: "uni-app / DCloud".into(),
            category: "混合框架".into(),
            confidence: "high".into(),
            evidence: uniapp,
            re_hint: "前端页面与逻辑通常打包在 assets/apps/__UNI__* 目录下的 app-service.js 中。"
                .into(),
        });
    }

    // Cordova / Capacitor / Ionic
    let cordova = find_matches(&|l| {
        l.ends_with("www/cordova.js")
            || l.ends_with("capacitor.config.json")
            || l.contains("assets/public/index.html")
    });
    if !cordova.is_empty() {
        found.push(FrameworkFingerprint {
            name: "Cordova / Capacitor".into(),
            category: "混合框架".into(),
            confidence: "high".into(),
            evidence: cordova,
            re_hint: "核心 Web 资产位于 assets/www 或 assets/public 目录，重点关注 JS Bridge 暴露方法与本地页面加载。".into(),
        });
    }

    // Xamarin / .NET MAUI
    let xamarin =
        find_matches(&|l| l.ends_with("/libmonodroid.so") || l.ends_with("assemblies.blob"));
    if !xamarin.is_empty() {
        found.push(FrameworkFingerprint {
            name: "Xamarin / .NET MAUI".into(),
            category: "跨平台框架".into(),
            confidence: "high".into(),
            evidence: xamarin,
            re_hint: "托管程序集位于 assemblies/*.dll 或 assemblies.blob，可解包后用 ILSpy / dnSpy 查看。".into(),
        });
    }

    // Cocos2d-x / Cocos Creator
    let cocos = find_matches(&|l| {
        l.ends_with("/libcocos2djs.so")
            || l.ends_with("/libcocos2dlua.so")
            || l.ends_with("/libcocos.so")
    });
    if !cocos.is_empty() {
        found.push(FrameworkFingerprint {
            name: "Cocos2d / Cocos Creator".into(),
            category: "游戏引擎".into(),
            confidence: "high".into(),
            evidence: cocos,
            re_hint: "脚本资源常位于 assets/src 或 assets/assets，注意排查 xxtea 加密密钥（常位于 libcocos*.so 中）。".into(),
        });
    }

    found
}

pub(crate) fn scan_archive_static_assets<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    ipa_executable_name: Option<&str>,
) -> StaticAssetScan {
    let mut candidate_entries: Vec<(u8, String, u64)> = Vec::new();
    for idx in 0..archive.len() {
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        if entry.is_dir() || entry.size() == 0 || entry.size() > MAX_SINGLE_ENTRY_BYTES {
            continue;
        }
        let name = entry.name().trim_start_matches("./").to_string();
        let low = name.to_ascii_lowercase();
        let prio = if low == "module.json"
            || low == "config.json"
            || low.ends_with("/info.plist")
            || low.ends_with("network_config.json")
            || low.ends_with("capacitor.config.json")
            || low.ends_with("google-services.json")
        {
            0
        } else if (low.starts_with("assets/")
            || low.starts_with("resources/rawfile/")
            || low.starts_with("res/raw/"))
            && (low.ends_with(".json")
                || low.ends_with(".xml")
                || low.ends_with(".js")
                || low.ends_with(".properties")
                || low.ends_with(".conf")
                || low.ends_with(".txt")
                || low.ends_with(".yml")
                || low.ends_with(".yaml"))
        {
            1
        } else if (low.starts_with("classes") && low.ends_with(".dex"))
            || (low.starts_with("ets/") && low.ends_with(".abc"))
            || ipa_executable_name.is_some_and(|exec| name.ends_with(&format!(".app/{exec}")))
        {
            2
        } else {
            continue;
        };
        candidate_entries.push((prio, name, entry.size()));
    }

    candidate_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));

    let mut scanned_entries = 0usize;
    let mut scanned_bytes = 0u64;
    let mut truncated = false;
    let mut url_map: BTreeMap<String, StaticUrlEntry> = BTreeMap::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();
    let mut secrets: Vec<StaticSecretClue> = Vec::new();
    let mut seen_secrets: BTreeSet<(String, String)> = BTreeSet::new();

    for (_, entry_name, size) in candidate_entries {
        if scanned_bytes.saturating_add(size) > MAX_SCAN_TOTAL_BYTES {
            truncated = true;
            continue;
        }
        let Ok(mut file) = archive.by_name(&entry_name) else {
            continue;
        };
        let mut buf = Vec::with_capacity((size as usize).min(MAX_SINGLE_ENTRY_BYTES as usize));
        if file
            .by_ref()
            .take(MAX_SINGLE_ENTRY_BYTES)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        scanned_entries += 1;
        scanned_bytes = scanned_bytes.saturating_add(buf.len() as u64);

        scan_buffer_for_clues(
            &entry_name,
            &buf,
            &mut url_map,
            &mut domains,
            &mut secrets,
            &mut seen_secrets,
        );
    }

    // Sort URLs: internal/bucket/cleartext first, then https
    let mut urls: Vec<StaticUrlEntry> = url_map.into_values().collect();
    urls.sort_by(|a, b| {
        let rank = |k: &str| match k {
            "bucket" => 0,
            "internal" => 1,
            "cleartext" => 2,
            _ => 3,
        };
        rank(&a.kind)
            .cmp(&rank(&b.kind))
            .then_with(|| a.url.cmp(&b.url))
    });
    urls.truncate(MAX_URLS);

    StaticAssetScan {
        scanned_entries,
        scanned_bytes,
        truncated,
        urls,
        domains: domains.into_iter().take(MAX_DOMAINS).collect(),
        secrets,
    }
}

fn is_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b':'
                | b'/'
                | b'?'
                | b'#'
                | b'['
                | b']'
                | b'@'
                | b'!'
                | b'$'
                | b'&'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'%'
        )
}

fn is_noise_host(host: &str) -> bool {
    let low = host.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "schemas.android.com"
            | "www.w3.org"
            | "ns.adobe.com"
            | "xml.org"
            | "purl.org"
            | "apache.org"
            | "www.apache.org"
            | "javax.xml.org"
            | "example.com"
            | "www.example.com"
            | "schemas.xmlsoap.org"
            | "www.apple.com"
            | "apple.com"
    ) || low.ends_with(".w3.org")
        || low.ends_with(".android.com")
        || low.ends_with(".apache.org")
}

fn is_private_or_local_host(host: &str) -> bool {
    let low = host.to_ascii_lowercase();
    if low == "localhost"
        || low == "127.0.0.1"
        || low == "0.0.0.0"
        || low.ends_with(".local")
        || low.ends_with(".internal")
        || low.ends_with(".lan")
    {
        return true;
    }
    if let Ok(ip) = low.parse::<std::net::Ipv4Addr>() {
        return ip.is_private() || ip.is_loopback();
    }
    false
}

fn is_cloud_bucket_host(host: &str) -> bool {
    let low = host.to_ascii_lowercase();
    low.contains(".aliyuncs.com")
        || low.contains(".myqcloud.com")
        || low.contains(".amazonaws.com")
        || low.contains(".myhuaweicloud.com")
        || low.contains("storage.googleapis.com")
        || low.contains(".blob.core.windows.net")
        || low.contains(".qiniucdn.com")
        || low.contains(".bcebos.com")
}

fn mask_secret(raw: &str) -> String {
    if raw.len() <= 10 {
        return "***".into();
    }
    let head = &raw[..6];
    let tail = &raw[raw.len().saturating_sub(4)..];
    format!("{head}…{tail}")
}

pub(crate) fn scan_buffer_for_clues(
    source_entry: &str,
    buf: &[u8],
    url_map: &mut BTreeMap<String, StaticUrlEntry>,
    domains: &mut BTreeSet<String>,
    secrets: &mut Vec<StaticSecretClue>,
    seen_secrets: &mut BTreeSet<(String, String)>,
) {
    let len = buf.len();
    let mut i = 0usize;
    while i < len {
        // Fast scan for URLs: http:// or https://
        if buf[i] == b'h' && (buf[i..].starts_with(b"https://") || buf[i..].starts_with(b"http://"))
        {
            let start = i;
            let mut end = i + 7;
            while end < len && end - start < 240 && is_url_byte(buf[end]) {
                end += 1;
            }
            if let Ok(raw_url) = std::str::from_utf8(&buf[start..end]) {
                let cleaned = raw_url.trim_end_matches(['.', ',', ';', ')', ']', '}']);
                if let Some((scheme, rest)) = cleaned.split_once("://") {
                    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
                    let host = authority
                        .rsplit('@')
                        .next()
                        .unwrap_or(authority)
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if host.len() >= 3
                        && host.contains('.')
                        && !host.starts_with('.')
                        && !host.ends_with('.')
                        && !is_noise_host(host)
                        && host
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                    {
                        domains.insert(host.to_ascii_lowercase());
                        if url_map.len() < MAX_URLS * 2 && !url_map.contains_key(cleaned) {
                            let kind = if is_cloud_bucket_host(host) {
                                "bucket"
                            } else if is_private_or_local_host(host) {
                                "internal"
                            } else if scheme == "http" {
                                "cleartext"
                            } else {
                                "https"
                            };
                            url_map.insert(
                                cleaned.to_string(),
                                StaticUrlEntry {
                                    url: cleaned.to_string(),
                                    host: host.to_ascii_lowercase(),
                                    scheme: scheme.to_string(),
                                    kind: kind.to_string(),
                                    source_entry: source_entry.to_string(),
                                },
                            );
                        }
                    }
                }
            }
            i = end;
            continue;
        }

        // Fast scan for high-signal hardcoded secret prefixes
        if secrets.len() < MAX_SECRETS {
            if buf[i] == b'-' && buf[i..].starts_with(b"-----BEGIN ") {
                let slice_end = (i + 48).min(len);
                if let Ok(header) = std::str::from_utf8(&buf[i..slice_end]) {
                    if header.contains("PRIVATE KEY-----") {
                        let key_pair = ("PRIVATE_KEY".to_string(), source_entry.to_string());
                        if seen_secrets.insert(key_pair) {
                            secrets.push(StaticSecretClue {
                                kind: "嵌入式私钥 (PEM Private Key)".into(),
                                severity: "high".into(),
                                masked_value: header
                                    .lines()
                                    .next()
                                    .unwrap_or("-----BEGIN PRIVATE KEY-----")
                                    .to_string(),
                                source_entry: source_entry.to_string(),
                            });
                        }
                    }
                }
            } else if buf[i] == b'A'
                && (buf[i..].starts_with(b"AKIA")
                    || buf[i..].starts_with(b"AIza")
                    || buf[i..].starts_with(b"AKID"))
            {
                let prefix = &buf[i..i + 4];
                let mut end = i + 4;
                while end < len
                    && end - i < 48
                    && (buf[end].is_ascii_alphanumeric() || matches!(buf[end], b'_' | b'-'))
                {
                    end += 1;
                }
                let token_len = end - i;
                let matched = match prefix {
                    b"AKIA" if token_len == 20 => Some(("AWS Access Key ID", "high")),
                    b"AIza" if token_len == 39 => Some(("Google / Firebase API Key", "medium")),
                    b"AKID" if (24..=40).contains(&token_len) => {
                        Some(("腾讯云 SecretId (AKID)", "high"))
                    }
                    _ => None,
                };
                if let Some((kind_label, sev)) = matched {
                    if let Ok(tok) = std::str::from_utf8(&buf[i..end]) {
                        let masked = mask_secret(tok);
                        if seen_secrets.insert((kind_label.to_string(), masked.clone())) {
                            secrets.push(StaticSecretClue {
                                kind: kind_label.into(),
                                severity: sev.into(),
                                masked_value: masked,
                                source_entry: source_entry.to_string(),
                            });
                        }
                    }
                }
            } else if buf[i] == b'L' && buf[i..].starts_with(b"LTAI") {
                let mut end = i + 4;
                while end < len && end - i < 32 && buf[end].is_ascii_alphanumeric() {
                    end += 1;
                }
                let token_len = end - i;
                if (16..=26).contains(&token_len) {
                    if let Ok(tok) = std::str::from_utf8(&buf[i..end]) {
                        let masked = mask_secret(tok);
                        if seen_secrets.insert(("阿里云 AccessKey".into(), masked.clone())) {
                            secrets.push(StaticSecretClue {
                                kind: "阿里云 AccessKey ID (LTAI)".into(),
                                severity: "high".into(),
                                masked_value: masked,
                                source_entry: source_entry.to_string(),
                            });
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_flutter_and_arkts_frameworks() {
        let entries = vec![
            "lib/arm64-v8a/libflutter.so".into(),
            "lib/arm64-v8a/libapp.so".into(),
            "ets/modules.abc".into(),
        ];
        let fps = fingerprint_entry_names(&entries);
        assert!(fps.iter().any(|f| f.name == "Flutter"));
        assert!(fps.iter().any(|f| f.name.contains("ArkTS")));
    }

    #[test]
    fn scans_urls_buckets_internal_and_masked_secret_clues() {
        let payload = concat!(
            "api=https://api.shop.example.org/v1/login ",
            "dev=http://192.168.10.22:8080/debug ",
            "oss=https://my-bucket.oss-cn-hangzhou.aliyuncs.com/upload ",
            "noise=http://schemas.android.com/apk/res/android ",
            "aws=AKIAIOSFODNN7EXAMPLE ",
            "ali=LTAI5tAbCdEfGhIjKlMn1234 ",
            "-----BEGIN RSA PRIVATE KEY-----"
        );
        let mut urls = BTreeMap::new();
        let mut domains = BTreeSet::new();
        let mut secrets = Vec::new();
        let mut seen = BTreeSet::new();
        scan_buffer_for_clues(
            "assets/config.json",
            payload.as_bytes(),
            &mut urls,
            &mut domains,
            &mut secrets,
            &mut seen,
        );
        assert!(!domains.contains("schemas.android.com"));
        assert!(urls.values().any(|u| u.kind == "bucket"));
        assert!(urls.values().any(|u| u.kind == "internal"));
        assert!(urls.values().any(|u| u.kind == "https"));
        assert_eq!(secrets.len(), 3);
        assert!(secrets
            .iter()
            .all(|s| !s.masked_value.contains("IOSFODNN7EX")));
    }
}
