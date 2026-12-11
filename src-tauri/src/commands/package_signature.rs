use crate::models::PackageSignatureInfo;
use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use md5::{Digest as _, Md5};
use serde_json::Value as JsonValue;
use sha2::Sha256;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};
use zip::ZipArchive;

const EOCD_MAGIC: &[u8; 4] = b"PK\x05\x06";
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIG_V2_ID: u32 = 0x7109_871a;
const APK_SIG_V3_ID: u32 = 0xf053_68c0;
const APK_SIG_V31_ID: u32 = 0x1b93_ad61;

const HAP_SIG_MAGIC_V2: &[u8; 16] = b"HAP Sig Block 42";
const HAP_SIG_MAGIC_V3: &[u8; 16] = b"<hap sign block>";
const HAP_BLOCK_SIGNATURE_V1: u32 = 0x2000_0000;
const HAP_BLOCK_PROFILE: u32 = 0x2000_0002;
const HAP_BLOCK_PROPERTY: u32 = 0x2000_0003;

const MAX_SIGNING_BLOCK_BYTES: u64 = 16 * 1024 * 1024;
const MAX_V1_SIGNATURE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DER_DEPTH: usize = 32;
const MAX_SIGNING_PAIRS: usize = 256;

#[derive(Debug, Clone, Default)]
pub(crate) struct HapProfileSummary {
    pub profile_type: Option<String>,
    pub distribution_type: Option<String>,
    pub apl: Option<String>,
    pub app_feature: Option<String>,
    pub developer_id: Option<String>,
    pub bundle_name: Option<String>,
    pub allowed_acls: Vec<String>,
    pub embedded_cert_der: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub(crate) struct HapSignatureExtraction {
    pub signature: PackageSignatureInfo,
    pub profile: HapProfileSummary,
}

#[derive(Debug, Clone)]
struct ParsedCertificate {
    subject: Option<String>,
    issuer: Option<String>,
    serial_number: Option<String>,
    sha256: String,
    sha1: String,
    md5: String,
    valid_from: Option<String>,
    valid_until: Option<String>,
    signature_algorithm: Option<String>,
    public_key_algorithm: Option<String>,
    self_signed: Option<bool>,
}

#[derive(Debug, Default)]
struct ParsedPkcs7 {
    certificates: Vec<Vec<u8>>,
    econtent: Option<Vec<u8>>,
}

pub(crate) fn extract_apk_signature(path: &Path) -> Option<PackageSignatureInfo> {
    let mut schemes = Vec::new();
    let mut v1_certs: Vec<Vec<u8>> = Vec::new();
    let mut block_certs: Vec<Vec<u8>> = Vec::new();

    if let Ok(mut file) = File::open(path) {
        if let Ok(mut archive) = ZipArchive::new(&mut file) {
            if let Some(certs) = extract_apk_v1_certs(&mut archive) {
                schemes.push("v1".to_string());
                v1_certs = certs;
            }
        }
    }

    if let Some((block_schemes, certs)) = extract_apk_signing_block_certs(path) {
        schemes.extend(block_schemes);
        block_certs = certs;
    }

    if schemes.is_empty() {
        return None;
    }

    let active_certs = if !block_certs.is_empty() {
        block_certs
    } else {
        v1_certs
    };
    let certificate_count = (!active_certs.is_empty()).then_some(active_certs.len());
    let leaf = select_leaf_certificate(&active_certs);
    let scheme_label = format!("APK Signature Scheme {}", schemes.join(" + "));

    Some(PackageSignatureInfo {
        scheme: Some(scheme_label),
        schemes,
        subject: leaf.as_ref().and_then(|cert| cert.subject.clone()),
        issuer: leaf.as_ref().and_then(|cert| cert.issuer.clone()),
        serial_number: leaf.as_ref().and_then(|cert| cert.serial_number.clone()),
        sha256: leaf.as_ref().map(|cert| cert.sha256.clone()),
        sha1: leaf.as_ref().map(|cert| cert.sha1.clone()),
        md5: leaf.as_ref().map(|cert| cert.md5.clone()),
        valid_from: leaf.as_ref().and_then(|cert| cert.valid_from.clone()),
        valid_until: leaf.as_ref().and_then(|cert| cert.valid_until.clone()),
        signature_algorithm: leaf
            .as_ref()
            .and_then(|cert| cert.signature_algorithm.clone()),
        public_key_algorithm: leaf
            .as_ref()
            .and_then(|cert| cert.public_key_algorithm.clone()),
        certificate_count,
        self_signed: leaf.as_ref().and_then(|cert| cert.self_signed),
        profile_type: None,
        distribution_type: None,
        apl: None,
        app_feature: None,
        developer_id: None,
        allowed_acls: Vec::new(),
        code_signed: None,
    })
}

pub(crate) fn extract_hap_signature(path: &Path) -> Option<HapSignatureExtraction> {
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    let cd_offset = locate_zip_central_directory_offset(&mut file, file_len)?;
    if cd_offset < 32 {
        return None;
    }

    let mut footer = [0u8; 32];
    file.seek(SeekFrom::Start(cd_offset - 32)).ok()?;
    file.read_exact(&mut footer).ok()?;

    let block_count = u32::from_le_bytes(footer[0..4].try_into().ok()?) as usize;
    let total_size = u64::from_le_bytes(footer[4..12].try_into().ok()?);
    let magic = &footer[12..28];
    let version = u32::from_le_bytes(footer[28..32].try_into().ok()?);

    let recognized =
        (magic == HAP_SIG_MAGIC_V2 && version == 2) || (magic == HAP_SIG_MAGIC_V3 && version == 3);
    if !recognized
        || total_size < 32
        || total_size > cd_offset
        || total_size > MAX_SIGNING_BLOCK_BYTES
        || block_count == 0
        || block_count > MAX_SIGNING_PAIRS
    {
        return None;
    }

    let sign_start = cd_offset - total_size;
    let payload_len = (total_size - 32) as usize;
    let header_len = block_count.checked_mul(12)?;
    if header_len > payload_len {
        return None;
    }

    let mut payload = vec![0u8; payload_len];
    file.seek(SeekFrom::Start(sign_start)).ok()?;
    file.read_exact(&mut payload).ok()?;

    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut profile = HapProfileSummary::default();
    let mut code_signed = false;
    let mut has_main_signature = false;

    for index in 0..block_count {
        let base = index * 12;
        let block_type = u32::from_le_bytes(payload[base..base + 4].try_into().ok()?);
        let length = u32::from_le_bytes(payload[base + 4..base + 8].try_into().ok()?) as usize;
        let rel_offset = u32::from_le_bytes(payload[base + 8..base + 12].try_into().ok()?) as usize;
        let end = rel_offset.checked_add(length)?;
        if end > payload.len() {
            continue;
        }
        let block_bytes = &payload[rel_offset..end];
        match block_type {
            HAP_BLOCK_SIGNATURE_V1 => {
                has_main_signature = true;
                if let Some(parsed) = parse_pkcs7_signed_data(block_bytes) {
                    certs.extend(parsed.certificates);
                }
            }
            HAP_BLOCK_PROFILE => {
                if let Some(parsed_profile) = parse_hap_profile_block(block_bytes) {
                    profile = parsed_profile;
                }
            }
            HAP_BLOCK_PROPERTY => {
                code_signed = !block_bytes.is_empty();
            }
            _ => {}
        }
    }

    if certs.is_empty() {
        if let Some(fallback_cert) = profile.embedded_cert_der.clone() {
            certs.push(fallback_cert);
        }
    }

    let mut schemes = vec![format!("HAP v{version}")];
    if code_signed {
        schemes.push("CodeSign".into());
    }
    let scheme_label = if has_main_signature {
        format!(
            "HAP Signing Block v{version}{}",
            if code_signed { " + CodeSign" } else { "" }
        )
    } else {
        format!("HAP Signing Block v{version}")
    };

    let certificate_count = (!certs.is_empty()).then_some(certs.len());
    let leaf = select_leaf_certificate(&certs);
    let signature = PackageSignatureInfo {
        scheme: Some(scheme_label),
        schemes,
        subject: leaf.as_ref().and_then(|cert| cert.subject.clone()),
        issuer: leaf.as_ref().and_then(|cert| cert.issuer.clone()),
        serial_number: leaf.as_ref().and_then(|cert| cert.serial_number.clone()),
        sha256: leaf.as_ref().map(|cert| cert.sha256.clone()),
        sha1: leaf.as_ref().map(|cert| cert.sha1.clone()),
        md5: leaf.as_ref().map(|cert| cert.md5.clone()),
        valid_from: leaf.as_ref().and_then(|cert| cert.valid_from.clone()),
        valid_until: leaf.as_ref().and_then(|cert| cert.valid_until.clone()),
        signature_algorithm: leaf
            .as_ref()
            .and_then(|cert| cert.signature_algorithm.clone()),
        public_key_algorithm: leaf
            .as_ref()
            .and_then(|cert| cert.public_key_algorithm.clone()),
        certificate_count,
        self_signed: leaf.as_ref().and_then(|cert| cert.self_signed),
        profile_type: profile.profile_type.clone(),
        distribution_type: profile.distribution_type.clone(),
        apl: profile.apl.clone(),
        app_feature: profile.app_feature.clone(),
        developer_id: profile.developer_id.clone(),
        allowed_acls: profile.allowed_acls.clone(),
        code_signed: Some(code_signed),
    };

    Some(HapSignatureExtraction { signature, profile })
}

fn parse_hap_profile_block(bytes: &[u8]) -> Option<HapProfileSummary> {
    let trimmed = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .map(|start| &bytes[start..])
        .unwrap_or(bytes);
    let json_bytes = if trimmed.starts_with(b"{") {
        trimmed.to_vec()
    } else {
        parse_pkcs7_signed_data(bytes)?.econtent?
    };
    let value: JsonValue = serde_json::from_slice(&json_bytes).ok()?;
    let root = value.as_object()?;
    let bundle_info = root.get("bundle-info").and_then(JsonValue::as_object);
    let acls = root
        .get("acls")
        .and_then(JsonValue::as_object)
        .and_then(|node| node.get("allowed-acls"))
        .and_then(JsonValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let pem_cert = bundle_info
        .and_then(|info| {
            info.get("distribution-certificate")
                .or_else(|| info.get("development-certificate"))
        })
        .and_then(JsonValue::as_str)
        .and_then(decode_pem_certificate);

    Some(HapProfileSummary {
        profile_type: root
            .get("type")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        distribution_type: root
            .get("app-distribution-type")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        apl: bundle_info
            .and_then(|info| info.get("apl"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        app_feature: bundle_info
            .and_then(|info| info.get("app-feature"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        developer_id: bundle_info
            .and_then(|info| info.get("developer-id"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        bundle_name: bundle_info
            .and_then(|info| info.get("bundle-name"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        allowed_acls: acls,
        embedded_cert_der: pem_cert,
    })
}

fn decode_pem_certificate(pem: &str) -> Option<Vec<u8>> {
    let body = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect::<String>();
    if body.is_empty() {
        return None;
    }
    BASE64_STANDARD.decode(body.as_bytes()).ok()
}

fn extract_apk_v1_certs(archive: &mut ZipArchive<&mut File>) -> Option<Vec<Vec<u8>>> {
    let mut candidate_index = None;
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let name = entry.name();
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && !upper["META-INF/".len()..].contains('/')
            && (upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC"))
            && entry.size() > 0
            && entry.size() <= MAX_V1_SIGNATURE_BYTES
        {
            candidate_index = Some(index);
            break;
        }
    }
    let index = candidate_index?;
    let mut entry = archive.by_index(index).ok()?;
    let mut bytes = Vec::with_capacity(entry.size().min(MAX_V1_SIGNATURE_BYTES) as usize);
    entry
        .by_ref()
        .take(MAX_V1_SIGNATURE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_V1_SIGNATURE_BYTES {
        return None;
    }
    let parsed = parse_pkcs7_signed_data(&bytes);
    Some(parsed.map(|data| data.certificates).unwrap_or_default())
}

fn extract_apk_signing_block_certs(path: &Path) -> Option<(Vec<String>, Vec<Vec<u8>>)> {
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    let cd_offset = locate_zip_central_directory_offset(&mut file, file_len)?;
    if cd_offset < 32 {
        return None;
    }

    let mut footer = [0u8; 24];
    file.seek(SeekFrom::Start(cd_offset - 24)).ok()?;
    file.read_exact(&mut footer).ok()?;
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return None;
    }

    let block_size = u64::from_le_bytes(footer[0..8].try_into().ok()?);
    let total_size = block_size.checked_add(8)?;
    if block_size < 24 || total_size > cd_offset || total_size > MAX_SIGNING_BLOCK_BYTES {
        return None;
    }
    let block_start = cd_offset - total_size;

    let mut leading_size = [0u8; 8];
    file.seek(SeekFrom::Start(block_start)).ok()?;
    file.read_exact(&mut leading_size).ok()?;
    if u64::from_le_bytes(leading_size) != block_size {
        return None;
    }

    let pairs_len = (block_size - 24) as usize;
    let mut pairs = vec![0u8; pairs_len];
    file.read_exact(&mut pairs).ok()?;

    let mut has_v2 = false;
    let mut has_v3 = false;
    let mut has_v31 = false;
    let mut v2_certs = Vec::new();
    let mut v3_certs = Vec::new();
    let mut v31_certs = Vec::new();

    let mut cursor = 0usize;
    let mut pair_count = 0usize;
    while cursor + 12 <= pairs.len() && pair_count < MAX_SIGNING_PAIRS {
        pair_count += 1;
        let pair_len = u64::from_le_bytes(pairs[cursor..cursor + 8].try_into().ok()?) as usize;
        cursor += 8;
        let out_of_bounds = match cursor.checked_add(pair_len) {
            Some(end) => end > pairs.len(),
            None => true,
        };
        if pair_len < 4 || out_of_bounds {
            break;
        }
        let id = u32::from_le_bytes(pairs[cursor..cursor + 4].try_into().ok()?);
        let value = &pairs[cursor + 4..cursor + pair_len];
        cursor += pair_len;
        match id {
            APK_SIG_V2_ID => {
                has_v2 = true;
                if v2_certs.is_empty() {
                    v2_certs = parse_apk_v2_v3_signer_certs(value);
                }
            }
            APK_SIG_V3_ID => {
                has_v3 = true;
                if v3_certs.is_empty() {
                    v3_certs = parse_apk_v2_v3_signer_certs(value);
                }
            }
            APK_SIG_V31_ID => {
                has_v31 = true;
                if v31_certs.is_empty() {
                    v31_certs = parse_apk_v2_v3_signer_certs(value);
                }
            }
            _ => {}
        }
    }

    let mut schemes = Vec::new();
    if has_v2 {
        schemes.push("v2".into());
    }
    if has_v3 {
        schemes.push("v3".into());
    }
    if has_v31 {
        schemes.push("v3.1".into());
    }
    if schemes.is_empty() {
        return None;
    }

    let certs = if !v31_certs.is_empty() {
        v31_certs
    } else if !v3_certs.is_empty() {
        v3_certs
    } else {
        v2_certs
    };
    Some((schemes, certs))
}

/// Parses APK Signature Scheme v2 / v3 / v3.1 block value:
/// length-prefixed `signers` -> `signer` -> `signed_data` -> (`digests`, `certificates`).
fn parse_apk_v2_v3_signer_certs(value: &[u8]) -> Vec<Vec<u8>> {
    let mut reader = SliceCursor::new(value);
    let Some(signers) = reader.len_prefixed_u32() else {
        return Vec::new();
    };
    let mut signers_cursor = SliceCursor::new(signers);
    let Some(first_signer) = signers_cursor.len_prefixed_u32() else {
        return Vec::new();
    };
    let mut signer_cursor = SliceCursor::new(first_signer);
    let Some(signed_data) = signer_cursor.len_prefixed_u32() else {
        return Vec::new();
    };
    let mut signed_cursor = SliceCursor::new(signed_data);
    // Skip digests sequence.
    if signed_cursor.len_prefixed_u32().is_none() {
        return Vec::new();
    }
    let Some(certs_block) = signed_cursor.len_prefixed_u32() else {
        return Vec::new();
    };
    let mut certs_cursor = SliceCursor::new(certs_block);
    let mut out = Vec::new();
    while !certs_cursor.is_empty() && out.len() < 16 {
        let Some(cert) = certs_cursor.len_prefixed_u32() else {
            break;
        };
        if !cert.is_empty() {
            out.push(cert.to_vec());
        }
    }
    out
}

fn locate_zip_central_directory_offset(file: &mut File, file_len: u64) -> Option<u64> {
    if file_len < 22 {
        return None;
    }
    let search_len = file_len.min(65_557);
    let search_start = file_len - search_len;
    file.seek(SeekFrom::Start(search_start)).ok()?;
    let mut tail = vec![0u8; search_len as usize];
    file.read_exact(&mut tail).ok()?;

    let mut pos = tail.len().checked_sub(22)?;
    loop {
        if &tail[pos..pos + 4] == EOCD_MAGIC {
            let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
            if pos + 22 + comment_len == tail.len() {
                let cd_size = u32::from_le_bytes(tail[pos + 12..pos + 16].try_into().ok()?) as u64;
                let cd_offset =
                    u32::from_le_bytes(tail[pos + 16..pos + 20].try_into().ok()?) as u64;
                let eocd_abs = search_start + pos as u64;
                if cd_offset != u32::MAX as u64
                    && cd_offset
                        .checked_add(cd_size)
                        .is_some_and(|end| end <= eocd_abs)
                {
                    return Some(cd_offset);
                }
            }
        }
        if pos == 0 {
            break;
        }
        pos -= 1;
    }
    None
}

struct SliceCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SliceCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn is_empty(&self) -> bool {
        self.offset >= self.bytes.len()
    }

    fn len_prefixed_u32(&mut self) -> Option<&'a [u8]> {
        let len_bytes = self.bytes.get(self.offset..self.offset + 4)?;
        let len = u32::from_le_bytes(len_bytes.try_into().ok()?) as usize;
        self.offset += 4;
        let end = self.offset.checked_add(len)?;
        let slice = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(slice)
    }
}

// ---------------------------------------------------------------------------
// Minimal safe ASN.1 DER / CMS SignedData / X.509 certificate parser
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct DerElement<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
}

fn read_der_element<'a>(input: &'a [u8]) -> Option<(DerElement<'a>, &'a [u8])> {
    let &tag = input.first()?;
    let &first_len = input.get(1)?;
    let (len, header_len) = if first_len < 0x80 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = input.get(2..2 + count)?;
        let mut len = 0usize;
        for &byte in len_bytes {
            len = (len << 8) | byte as usize;
        }
        (len, 2 + count)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((
        DerElement {
            tag,
            raw: &input[..end],
            value: &input[header_len..end],
        },
        &input[end..],
    ))
}

fn read_der_children<'a>(input: &'a [u8]) -> Option<Vec<DerElement<'a>>> {
    let mut rest = input;
    let mut children = Vec::new();
    while !rest.is_empty() {
        if children.len() >= 1024 {
            return None;
        }
        let (element, next) = read_der_element(rest)?;
        children.push(element);
        rest = next;
    }
    Some(children)
}

fn decode_oid(bytes: &[u8]) -> Option<String> {
    let &first = bytes.first()?;
    let mut parts = vec![(first / 40) as u64, (first % 40) as u64];
    let mut value = 0u64;
    let mut in_component = false;
    for &byte in &bytes[1..] {
        value = value.checked_shl(7)?.checked_add((byte & 0x7f) as u64)?;
        in_component = true;
        if byte & 0x80 == 0 {
            parts.push(value);
            value = 0;
            in_component = false;
        }
    }
    if in_component {
        return None;
    }
    Some(
        parts
            .into_iter()
            .map(|part| part.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

fn parse_pkcs7_signed_data(input: &[u8]) -> Option<ParsedPkcs7> {
    let (content_info, _) = read_der_element(input)?;
    if content_info.tag != 0x30 {
        return None;
    }
    let ci_children = read_der_children(content_info.value)?;
    if ci_children.len() < 2 || ci_children[0].tag != 0x06 {
        return None;
    }
    // 1.2.840.113549.1.7.2 = id-signedData
    if decode_oid(ci_children[0].value).as_deref() != Some("1.2.840.113549.1.7.2") {
        return None;
    }
    let signed_wrapper = ci_children[1];
    if signed_wrapper.tag != 0xA0 {
        return None;
    }
    let (signed_data, _) = read_der_element(signed_wrapper.value)?;
    if signed_data.tag != 0x30 {
        return None;
    }
    let sd_children = read_der_children(signed_data.value)?;
    // SignedData: version (0), digestAlgorithms (1), encapContentInfo (2), [0] certificates, ...
    if sd_children.len() < 3 {
        return None;
    }

    let mut result = ParsedPkcs7::default();

    if sd_children[2].tag == 0x30 {
        if let Some(encap_children) = read_der_children(sd_children[2].value) {
            if let Some(econtent_wrapper) = encap_children.iter().find(|child| child.tag == 0xA0) {
                result.econtent = extract_octet_bytes(econtent_wrapper.value, 0);
            }
        }
    }

    if let Some(cert_set) = sd_children.iter().find(|child| child.tag == 0xA0) {
        if let Some(cert_elements) = read_der_children(cert_set.value) {
            for cert in cert_elements {
                if cert.tag == 0x30 {
                    result.certificates.push(cert.raw.to_vec());
                }
            }
        }
    }

    Some(result)
}

fn extract_octet_bytes(input: &[u8], depth: usize) -> Option<Vec<u8>> {
    if depth >= MAX_DER_DEPTH {
        return None;
    }
    let (element, _) = read_der_element(input)?;
    if element.tag == 0x04 {
        return Some(element.value.to_vec());
    }
    if element.tag == 0x24 {
        let mut combined = Vec::new();
        for child in read_der_children(element.value)? {
            if let Some(part) = extract_octet_bytes(child.raw, depth + 1) {
                combined.extend_from_slice(&part);
            }
        }
        return (!combined.is_empty()).then_some(combined);
    }
    None
}

fn select_leaf_certificate(certs: &[Vec<u8>]) -> Option<ParsedCertificate> {
    let parsed = certs
        .iter()
        .filter_map(|der| parse_x509_certificate(der))
        .collect::<Vec<_>>();
    if parsed.is_empty() {
        return None;
    }
    if parsed.len() == 1 {
        return parsed.into_iter().next();
    }
    let issuers = parsed
        .iter()
        .filter_map(|cert| cert.issuer.as_deref())
        .collect::<Vec<_>>();
    parsed
        .iter()
        .find(|cert| {
            cert.subject
                .as_deref()
                .is_some_and(|subject| !issuers.contains(&subject))
        })
        .cloned()
        .or_else(|| parsed.into_iter().next())
}

fn parse_x509_certificate(der: &[u8]) -> Option<ParsedCertificate> {
    let (cert_seq, _) = read_der_element(der)?;
    if cert_seq.tag != 0x30 {
        return None;
    }
    let cert_children = read_der_children(cert_seq.value)?;
    let tbs = cert_children.first()?;
    if tbs.tag != 0x30 {
        return None;
    }
    let tbs_children = read_der_children(tbs.value)?;
    let mut index = 0usize;
    // Optional [0] EXPLICIT version
    if tbs_children.first().is_some_and(|el| el.tag == 0xA0) {
        index += 1;
    }
    let serial_el = tbs_children.get(index)?;
    let sig_alg_el = tbs_children.get(index + 1)?;
    let issuer_el = tbs_children.get(index + 2)?;
    let validity_el = tbs_children.get(index + 3)?;
    let subject_el = tbs_children.get(index + 4)?;
    let spki_el = tbs_children.get(index + 5)?;

    let serial_number = (serial_el.tag == 0x02).then(|| {
        let trimmed = serial_el
            .value
            .iter()
            .skip_while(|&&byte| byte == 0)
            .copied()
            .collect::<Vec<_>>();
        let bytes = if trimmed.is_empty() {
            serial_el.value
        } else {
            trimmed.as_slice()
        };
        bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>()
    });

    let signature_algorithm = parse_algorithm_identifier(sig_alg_el.value);
    let issuer = parse_x509_name(issuer_el.value);
    let (valid_from, valid_until) = parse_x509_validity(validity_el.value);
    let subject = parse_x509_name(subject_el.value);
    let public_key_algorithm = parse_spki_algorithm(spki_el.value);
    let self_signed = match (&subject, &issuer) {
        (Some(s), Some(i)) => Some(s == i),
        _ => None,
    };

    let sha256_bytes = Sha256::digest(der);
    let sha1_bytes = sha1_digest(der);
    let md5_bytes = Md5::digest(der);

    Some(ParsedCertificate {
        subject,
        issuer,
        serial_number,
        sha256: format_colon_hex(&sha256_bytes),
        sha1: format_colon_hex(&sha1_bytes),
        md5: format_colon_hex(&md5_bytes),
        valid_from,
        valid_until,
        signature_algorithm,
        public_key_algorithm,
        self_signed,
    })
}

fn parse_x509_name(input: &[u8]) -> Option<String> {
    let rdns = read_der_children(input)?;
    let mut parts = Vec::new();
    for rdn in rdns {
        if rdn.tag != 0x31 {
            continue;
        }
        let Some(avas) = read_der_children(rdn.value) else {
            continue;
        };
        for ava in avas {
            if ava.tag != 0x30 {
                continue;
            }
            let Some(fields) = read_der_children(ava.value) else {
                continue;
            };
            if fields.len() < 2 || fields[0].tag != 0x06 {
                continue;
            }
            let Some(oid) = decode_oid(fields[0].value) else {
                continue;
            };
            let Some(text) = decode_der_string(fields[1]) else {
                continue;
            };
            let attr = match oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "2.5.4.5" => "SERIALNUMBER",
                "1.2.840.113549.1.9.1" => "E",
                "0.9.2342.19200300.100.1.25" => "DC",
                "0.9.2342.19200300.100.1.1" => "UID",
                other => other,
            };
            parts.push(format!("{attr}={text}"));
        }
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn decode_der_string(element: DerElement<'_>) -> Option<String> {
    match element.tag {
        // UTF8String, PrintableString, TeletexString, IA5String, VisibleString
        0x0C | 0x13 | 0x14 | 0x16 | 0x1A => {
            Some(String::from_utf8_lossy(element.value).trim().to_string())
        }
        // BMPString (UTF-16BE)
        0x1E if element.value.len() % 2 == 0 => {
            let units = element
                .value
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>();
            Some(String::from_utf16_lossy(&units).trim().to_string())
        }
        _ => None,
    }
}

fn parse_x509_validity(input: &[u8]) -> (Option<String>, Option<String>) {
    let Some(children) = read_der_children(input) else {
        return (None, None);
    };
    let not_before = children.first().and_then(|el| decode_der_time(*el));
    let not_after = children.get(1).and_then(|el| decode_der_time(*el));
    (not_before, not_after)
}

fn decode_der_time(element: DerElement<'_>) -> Option<String> {
    let raw = std::str::from_utf8(element.value).ok()?.trim();
    match element.tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 if raw.len() >= 12 => {
            let yy: u32 = raw[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            Some(format!(
                "{year:04}-{}-{} {}:{}:{} UTC",
                &raw[2..4],
                &raw[4..6],
                &raw[6..8],
                &raw[8..10],
                &raw[10..12]
            ))
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if raw.len() >= 14 => Some(format!(
            "{}-{}-{} {}:{}:{} UTC",
            &raw[0..4],
            &raw[4..6],
            &raw[6..8],
            &raw[8..10],
            &raw[10..12],
            &raw[12..14]
        )),
        _ => None,
    }
}

fn parse_algorithm_identifier(input: &[u8]) -> Option<String> {
    let children = read_der_children(input)?;
    let oid_el = children.first()?;
    if oid_el.tag != 0x06 {
        return None;
    }
    let oid = decode_oid(oid_el.value)?;
    let label = match oid.as_str() {
        "1.2.840.113549.1.1.5" => "SHA1withRSA",
        "1.2.840.113549.1.1.11" => "SHA256withRSA",
        "1.2.840.113549.1.1.12" => "SHA384withRSA",
        "1.2.840.113549.1.1.13" => "SHA512withRSA",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.4.1" => "SHA1withECDSA",
        "1.2.840.10045.4.3.2" => "SHA256withECDSA",
        "1.2.840.10045.4.3.3" => "SHA384withECDSA",
        "1.2.840.10045.4.3.4" => "SHA512withECDSA",
        "1.2.840.10040.4.3" => "SHA1withDSA",
        "2.16.840.1.101.3.4.3.2" => "SHA256withDSA",
        "1.3.101.112" => "Ed25519",
        "1.2.156.10197.1.501" => "SM3withSM2",
        _ => return Some(oid),
    };
    Some(label.to_string())
}

fn parse_spki_algorithm(input: &[u8]) -> Option<String> {
    let children = read_der_children(input)?;
    let alg_el = children.first()?;
    if alg_el.tag != 0x30 {
        return None;
    }
    let alg_fields = read_der_children(alg_el.value)?;
    let oid = decode_oid(alg_fields.first()?.value)?;
    match oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            if let Some(bit_string) = children
                .get(1)
                .filter(|el| el.tag == 0x03 && el.value.len() > 1)
            {
                if let Some((rsa_seq, _)) = read_der_element(&bit_string.value[1..]) {
                    if let Some(rsa_fields) = read_der_children(rsa_seq.value) {
                        if let Some(modulus) = rsa_fields.first().filter(|el| el.tag == 0x02) {
                            let significant =
                                modulus.value.iter().skip_while(|&&byte| byte == 0).count();
                            if significant > 0 {
                                return Some(format!("RSA {}-bit", significant * 8));
                            }
                        }
                    }
                }
            }
            Some("RSA".into())
        }
        "1.2.840.10045.2.1" => {
            let curve = alg_fields
                .get(1)
                .filter(|el| el.tag == 0x06)
                .and_then(|el| decode_oid(el.value))
                .map(|curve_oid| match curve_oid.as_str() {
                    "1.2.840.10045.3.1.7" => "P-256",
                    "1.3.132.0.34" => "P-384",
                    "1.3.132.0.35" => "P-521",
                    "1.2.156.10197.1.301" => "SM2",
                    _ => "EC",
                });
            Some(match curve {
                Some(name) if name != "EC" => format!("EC {name}"),
                _ => "EC".into(),
            })
        }
        "1.2.840.10040.4.1" => Some("DSA".into()),
        "1.3.101.112" => Some("Ed25519".into()),
        _ => Some(oid),
    }
}

fn format_colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// FIPS 180-4 SHA-1 used solely to report standard Android/HarmonyOS certificate fingerprints.
pub(crate) fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut digest = [0u8; 20];
    digest[0..4].copy_from_slice(&h0.to_be_bytes());
    digest[4..8].copy_from_slice(&h1.to_be_bytes());
    digest[8..12].copy_from_slice(&h2.to_be_bytes());
    digest[12..16].copy_from_slice(&h3.to_be_bytes());
    digest[16..20].copy_from_slice(&h4.to_be_bytes());
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else if value.len() <= 0xff {
            out.push(0x81);
            out.push(value.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(value);
        out
    }

    fn synthetic_cert_der(cn: &str, org: &str) -> Vec<u8> {
        let build_name = |cn_val: &str, org_val: &str| {
            let cn_ava = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x04, 0x03]), // 2.5.4.3 CN
                    der_tlv(0x0C, cn_val.as_bytes()),
                ]
                .concat(),
            );
            let o_ava = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x04, 0x0A]), // 2.5.4.10 O
                    der_tlv(0x13, org_val.as_bytes()),
                ]
                .concat(),
            );
            der_tlv(
                0x30,
                &[der_tlv(0x31, &cn_ava), der_tlv(0x31, &o_ava)].concat(),
            )
        };

        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x12, 0x34, 0xAB, 0xCD]);
        // 1.2.840.113549.1.1.11 sha256WithRSAEncryption
        let sig_alg = der_tlv(
            0x30,
            &der_tlv(
                0x06,
                &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
            ),
        );
        let issuer = build_name(cn, org);
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"260101000000Z"),
                der_tlv(0x18, b"20360101000000Z"),
            ]
            .concat(),
        );
        let subject = build_name(cn, org);
        // EC P-256 SPKI
        let spki_alg = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]),
                der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]),
            ]
            .concat(),
        );
        let spki = der_tlv(
            0x30,
            &[spki_alg, der_tlv(0x03, &[0x00, 0x04, 0x01])].concat(),
        );

        let tbs = der_tlv(
            0x30,
            &[
                version,
                serial,
                sig_alg.clone(),
                issuer,
                validity,
                subject,
                spki,
            ]
            .concat(),
        );
        der_tlv(0x30, &[tbs, sig_alg, der_tlv(0x03, &[0x00, 0xAA])].concat())
    }

    fn synthetic_pkcs7(cert_der: Option<&[u8]>, econtent: Option<&[u8]>) -> Vec<u8> {
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&der_tlv(0x02, &[0x01])); // version
        sd_body.extend_from_slice(&der_tlv(0x31, &[])); // digestAlgorithms
        let mut encap = der_tlv(
            0x06,
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01],
        );
        if let Some(content) = econtent {
            encap.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x04, content)));
        }
        sd_body.extend_from_slice(&der_tlv(0x30, &encap));
        if let Some(cert) = cert_der {
            sd_body.extend_from_slice(&der_tlv(0xA0, cert));
        }
        sd_body.extend_from_slice(&der_tlv(0x31, &[])); // signerInfos
        let signed_data = der_tlv(0x30, &sd_body);
        der_tlv(
            0x30,
            &[
                der_tlv(
                    0x06,
                    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02],
                ),
                der_tlv(0xA0, &signed_data),
            ]
            .concat(),
        )
    }

    fn inject_before_zip_cd(zip_bytes: &[u8], signing_block: &[u8]) -> Vec<u8> {
        let eocd = zip_bytes
            .windows(4)
            .rposition(|window| window == EOCD_MAGIC)
            .expect("eocd");
        let cd_offset =
            u32::from_le_bytes(zip_bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        let mut out = Vec::with_capacity(zip_bytes.len() + signing_block.len());
        out.extend_from_slice(&zip_bytes[..cd_offset]);
        out.extend_from_slice(signing_block);
        let new_cd_offset = (cd_offset + signing_block.len()) as u32;
        out.extend_from_slice(&zip_bytes[cd_offset..]);
        let new_eocd = eocd + signing_block.len();
        out[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd_offset.to_le_bytes());
        out
    }

    fn minimal_zip_bytes() -> Vec<u8> {
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            zip.start_file("hello.txt", SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"mobius").unwrap();
            zip.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn sha1_matches_nist_vectors() {
        let hex = |bytes: [u8; 20]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(sha1_digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn parses_x509_certificate_metadata_and_fingerprints() {
        let cert_der = synthetic_cert_der("Mobius Lab", "Mobius Org");
        let parsed = parse_x509_certificate(&cert_der).expect("parsed x509");
        assert_eq!(
            parsed.subject.as_deref(),
            Some("CN=Mobius Lab, O=Mobius Org")
        );
        assert_eq!(
            parsed.issuer.as_deref(),
            Some("CN=Mobius Lab, O=Mobius Org")
        );
        assert_eq!(parsed.serial_number.as_deref(), Some("1234ABCD"));
        assert_eq!(parsed.signature_algorithm.as_deref(), Some("SHA256withRSA"));
        assert_eq!(parsed.public_key_algorithm.as_deref(), Some("EC P-256"));
        assert_eq!(
            parsed.valid_from.as_deref(),
            Some("2026-01-01 00:00:00 UTC")
        );
        assert_eq!(
            parsed.valid_until.as_deref(),
            Some("2036-01-01 00:00:00 UTC")
        );
        assert_eq!(parsed.self_signed, Some(true));
        assert_eq!(parsed.sha256.split(':').count(), 32);
        assert_eq!(parsed.sha1.split(':').count(), 20);
        assert_eq!(parsed.md5.split(':').count(), 16);
    }

    #[test]
    fn extracts_apk_v2_signature_block_certificate() {
        let cert_der = synthetic_cert_der("Android Release", "Example Inc");
        let mut cert_list = Vec::new();
        cert_list.extend_from_slice(&(cert_der.len() as u32).to_le_bytes());
        cert_list.extend_from_slice(&cert_der);

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&0u32.to_le_bytes()); // empty digests
        signed_data.extend_from_slice(&(cert_list.len() as u32).to_le_bytes());
        signed_data.extend_from_slice(&cert_list);

        let mut signer = Vec::new();
        signer.extend_from_slice(&(signed_data.len() as u32).to_le_bytes());
        signer.extend_from_slice(&signed_data);

        let mut signers = Vec::new();
        signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
        signers.extend_from_slice(&signer);

        let mut v2_value = Vec::new();
        v2_value.extend_from_slice(&(signers.len() as u32).to_le_bytes());
        v2_value.extend_from_slice(&signers);

        let mut pair = Vec::new();
        pair.extend_from_slice(&((4 + v2_value.len()) as u64).to_le_bytes());
        pair.extend_from_slice(&APK_SIG_V2_ID.to_le_bytes());
        pair.extend_from_slice(&v2_value);

        let block_size = (pair.len() + 24) as u64;
        let mut signing_block = Vec::new();
        signing_block.extend_from_slice(&block_size.to_le_bytes());
        signing_block.extend_from_slice(&pair);
        signing_block.extend_from_slice(&block_size.to_le_bytes());
        signing_block.extend_from_slice(APK_SIG_BLOCK_MAGIC);

        let apk_bytes = inject_before_zip_cd(&minimal_zip_bytes(), &signing_block);
        let temp = std::env::temp_dir().join("mobius-test-apk-v2.apk");
        std::fs::write(&temp, apk_bytes).unwrap();
        let sig = extract_apk_signature(&temp).expect("apk signature");
        let _ = std::fs::remove_file(&temp);

        assert_eq!(sig.schemes, vec!["v2"]);
        assert_eq!(
            sig.subject.as_deref(),
            Some("CN=Android Release, O=Example Inc")
        );
        assert!(sig.sha256.is_some());
        assert!(sig.sha1.is_some());
        assert!(sig.md5.is_some());
    }

    #[test]
    fn extracts_harmony_v3_signing_block_cert_and_p7b_profile() {
        let cert_der = synthetic_cert_der("Harmony App", "Huawei Lab");
        let main_sig = synthetic_pkcs7(Some(&cert_der), None);
        let profile_json = serde_json::json!({
            "type": "debug",
            "app-distribution-type": "none",
            "bundle-info": {
                "developer-id": "dev-12345",
                "bundle-name": "com.example.harmony",
                "apl": "normal",
                "app-feature": "hos_normal_app"
            },
            "acls": {
                "allowed-acls": ["ohos.permission.READ_CONTACTS"]
            }
        });
        let profile_p7b = synthetic_pkcs7(None, Some(profile_json.to_string().as_bytes()));
        let prop_block = b"codesign-marker".to_vec();

        let blocks: Vec<(u32, Vec<u8>)> = vec![
            (HAP_BLOCK_PROPERTY, prop_block),
            (HAP_BLOCK_PROFILE, profile_p7b),
            (HAP_BLOCK_SIGNATURE_V1, main_sig),
        ];
        let header_size = blocks.len() * 12;
        let data_size: usize = blocks.iter().map(|(_, v)| v.len()).sum();
        let total_size = (header_size + data_size + 32) as u64;
        let mut signing_block = Vec::new();
        let mut offset = header_size as u32;
        for (block_type, value) in &blocks {
            signing_block.extend_from_slice(&block_type.to_le_bytes());
            signing_block.extend_from_slice(&(value.len() as u32).to_le_bytes());
            signing_block.extend_from_slice(&offset.to_le_bytes());
            offset += value.len() as u32;
        }
        for (_, value) in &blocks {
            signing_block.extend_from_slice(value);
        }
        signing_block.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
        signing_block.extend_from_slice(&total_size.to_le_bytes());
        signing_block.extend_from_slice(HAP_SIG_MAGIC_V3);
        signing_block.extend_from_slice(&3u32.to_le_bytes());

        let hap_bytes = inject_before_zip_cd(&minimal_zip_bytes(), &signing_block);
        let temp = std::env::temp_dir().join("mobius-test-hap-v3.hap");
        std::fs::write(&temp, hap_bytes).unwrap();
        let extracted = extract_hap_signature(&temp).expect("hap signature");
        let _ = std::fs::remove_file(&temp);

        assert_eq!(extracted.signature.schemes, vec!["HAP v3", "CodeSign"]);
        assert_eq!(
            extracted.signature.subject.as_deref(),
            Some("CN=Harmony App, O=Huawei Lab")
        );
        assert_eq!(extracted.signature.profile_type.as_deref(), Some("debug"));
        assert_eq!(extracted.signature.apl.as_deref(), Some("normal"));
        assert_eq!(
            extracted.signature.developer_id.as_deref(),
            Some("dev-12345")
        );
        assert_eq!(
            extracted.signature.allowed_acls,
            vec!["ohos.permission.READ_CONTACTS"]
        );
        assert_eq!(extracted.signature.code_signed, Some(true));
    }
}
