use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiResult<T> {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
    pub elapsed_ms: u64,
}

impl<T> ApiResult<T> {
    pub fn from_result(result: Result<T, ApiError>, elapsed_ms: u64) -> Self {
        match result {
            Ok(data) => Self {
                ok: true,
                data: Some(data),
                error: None,
                elapsed_ms,
            },
            Err(error) => Self {
                ok: false,
                data: None,
                error: Some(error),
                elapsed_ms,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl ApiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }
}

pub type AppResult<T> = Result<T, ApiError>;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationResult {
    pub success: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolHealth {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub purpose: String,
    pub required: bool,
    pub install_hint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigureToolchainRequest {
    #[serde(default)]
    pub adb_path: Option<String>,
    #[serde(default)]
    pub scrcpy_path: Option<String>,
    #[serde(default)]
    pub frida_path: Option<String>,
    #[serde(default)]
    pub ios_tools_path: Option<String>,
    #[serde(default)]
    pub managed_tools_path: Option<String>,
    #[serde(default)]
    pub clear: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolchainConfiguration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrcpy_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frida_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ios_tools_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_tools_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidDevice {
    pub serial: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_id: Option<String>,
    pub connection: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosDevice {
    pub udid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    pub connection: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub os_version: String,
    pub state: String,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rooted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jailbroken: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosDeviceInfo {
    pub udid: String,
    pub properties: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IosHostDiagnosticKind {
    DeviceInfo,
    Pairing,
    Apps,
    Syslog,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IosHostDiagnosticRequest {
    pub udid: String,
    pub kind: IosHostDiagnosticKind,
    #[serde(default)]
    pub network: bool,
    /// Execution window in milliseconds. Syslog intentionally runs until this
    /// bounded window expires; all other actions must finish within it.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosHostDiagnosticResult {
    pub success: bool,
    pub kind: IosHostDiagnosticKind,
    pub title: String,
    pub source: String,
    pub udid: String,
    pub network: bool,
    pub tool: String,
    pub output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub duration_ms: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IosPortTunnelTransport {
    Iproxy,
    Ssh,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IosPortTunnelDirection {
    HostToDevice,
    DeviceToHost,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateIosPortTunnelRequest {
    pub transport: IosPortTunnelTransport,
    pub direction: IosPortTunnelDirection,
    pub udid: String,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Host-side loopback port. Omit it for an automatically allocated port
    /// when creating a host-to-device tunnel.
    #[serde(default)]
    pub host_port: Option<u16>,
    pub device_port: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoveIosPortTunnelRequest {
    pub tunnel_id: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IosPortTunnel {
    pub tunnel_id: String,
    pub transport: IosPortTunnelTransport,
    pub direction: IosPortTunnelDirection,
    pub udid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub bind_address: String,
    pub host_port: u16,
    pub device_port: u16,
    pub pid: u32,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanEndpoint {
    /// IP or hostname only; the UI renders the port separately.
    pub address: String,
    pub port: u16,
    pub latency_ms: u64,
    pub state: String,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum PortDirection {
    Forward,
    Reverse,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortMappingRequest {
    pub serial: String,
    pub direction: PortDirection,
    pub local: String,
    pub remote: String,
    #[serde(default = "default_true")]
    pub no_rebind: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemovePortMappingRequest {
    pub serial: String,
    pub direction: PortDirection,
    /// Forward: host-side endpoint. Reverse: device-side endpoint.
    pub local: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortMapping {
    pub serial: String,
    pub direction: PortDirection,
    pub local: String,
    pub remote: String,
    /// The endpoint expected by remove_port_mapping.request.local.
    pub remove_endpoint: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScrcpyRequest {
    pub serial: String,
    pub max_size: Option<u32>,
    pub bit_rate: Option<String>,
    #[serde(default)]
    pub turn_screen_off: bool,
    #[serde(default)]
    pub stay_awake: bool,
    #[serde(default)]
    pub no_audio: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AndroidScreenStreamRequest {
    pub serial: String,
    pub max_size: Option<u16>,
    pub bit_rate: Option<u32>,
    pub max_fps: Option<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidScreenStreamResult {
    pub success: bool,
    pub message: String,
    pub session_id: String,
    pub stream_url: String,
    pub serial: String,
    pub codec: String,
    pub transport: String,
    pub max_size: u16,
    pub max_fps: u8,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopAndroidScreenStreamRequest {
    pub serial: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AndroidScreenshotRequest {
    pub serial: String,
    /// When omitted, the screenshot is kept only long enough to populate the clipboard.
    pub destination_directory: Option<String>,
    #[serde(default)]
    pub copy_to_clipboard: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidScreenshotResult {
    pub success: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_path: Option<String>,
    pub copied_to_clipboard: bool,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidScreenFrameResult {
    pub image_data_url: String,
    pub size_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub captured_at_ms: u128,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IosScreenTargetRequest {
    pub udid: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosScreenCapability {
    pub available: bool,
    pub transport: String,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IosScreenshotRequest {
    pub udid: String,
    /// When omitted, the screenshot is kept only long enough to populate the clipboard.
    pub destination_directory: Option<String>,
    #[serde(default)]
    pub copy_to_clipboard: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartAndroidScreenRecordingRequest {
    pub serial: String,
    pub destination_directory: String,
    pub bit_rate: Option<u32>,
    #[serde(default)]
    pub allow_root_fallback: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopAndroidScreenRecordingRequest {
    pub serial: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidScreenRecordingSession {
    pub success: bool,
    pub message: String,
    pub session_id: String,
    pub serial: String,
    pub started_at_ms: u64,
    pub planned_saved_path: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidScreenRecordingResult {
    pub success: bool,
    pub message: String,
    pub saved_path: String,
    pub size_bytes: u64,
    pub duration_seconds: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PullFileRequest {
    pub serial: String,
    pub remote_path: String,
    pub local_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PushFileRequest {
    pub serial: String,
    pub local_path: String,
    pub remote_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteRemoteRequest {
    pub serial: String,
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AndroidProxyRequest {
    pub serial: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadFridaRequest {
    pub serial: String,
    pub platform: Option<MobilePlatform>,
    pub local_path: String,
    pub remote_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartFridaRequest {
    pub serial: String,
    pub platform: Option<MobilePlatform>,
    pub remote_path: Option<String>,
    pub listen_address: Option<String>,
    /// Deprecated compatibility alias. When supplied alone, it selects both ports.
    pub port: Option<u16>,
    pub device_port: Option<u16>,
    pub host_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MobilePlatform {
    Android,
    Ios,
    Harmony,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageIcon {
    pub archive_path: String,
    pub mime_type: String,
    pub data_base64: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageSignatureInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub schemes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_signed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_feature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub developer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_acls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_signed: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageConfigSeverity {
    Danger,
    Warning,
    Safe,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageConfigItem {
    pub key: String,
    pub label: String,
    pub value: String,
    pub severity: PackageConfigSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageComponentInfo {
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorities: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schemes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PackageProtectionStatus {
    Detected,
    NotDetected,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageProtectionCategory {
    Packer,
    Protector,
    Obfuscator,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageProtectionConfidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageProtectionFinding {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    pub category: PackageProtectionCategory,
    pub confidence: PackageProtectionConfidence,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageProtectionAnalysis {
    pub status: PackageProtectionStatus,
    pub engine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
    pub findings: Vec<PackageProtectionFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_entries: Option<u64>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnalyzeMobilePackageRequest {
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MobilePackageAnalysis {
    pub platform: MobilePlatform,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_format: Option<String>,
    pub path: String,
    pub file_name: String,
    pub file_size: u64,
    pub md5: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub architectures: Vec<String>,
    pub source: String,
    pub fallback_used: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_sdk_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debuggable: Option<bool>,
    pub permissions: Vec<String>,
    pub usage_descriptions: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<PackageIcon>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<PackageSignatureInfo>,
    #[serde(default)]
    pub configs: Vec<PackageConfigItem>,
    #[serde(default)]
    pub components: Vec<PackageComponentInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binary_security: Vec<BinaryHardeningInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frameworks: Vec<FrameworkFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_clues: Option<StaticAssetScan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection: Option<PackageProtectionAnalysis>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallMobilePackageRequest {
    pub serial: String,
    pub platform: MobilePlatform,
    pub path: String,
    #[serde(default = "default_true")]
    pub replace: bool,
    #[serde(default)]
    pub grant_permissions: bool,
    #[serde(default)]
    pub downgrade: bool,
    #[serde(default)]
    pub allow_test_packages: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledApp {
    pub package_name: String,
    pub apk_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_code: Option<String>,
    pub system: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AndroidAppTargetRequest {
    pub serial: String,
    pub package_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AndroidAppAction {
    Launch,
    ForceStop,
    ClearData,
    Uninstall,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAppOperationResult {
    pub success: bool,
    pub message: String,
    pub serial: String,
    pub package_name: String,
    pub action: AndroidAppAction,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportAndroidPackageRequest {
    pub serial: String,
    pub package_name: String,
    pub destination: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedAndroidFile {
    pub kind: String,
    pub remote_path: String,
    pub local_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPackageExport {
    pub success: bool,
    pub message: String,
    pub package_name: String,
    pub destination: String,
    pub files: Vec<ExportedAndroidFile>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FridaPortMapping {
    pub direction: String,
    pub local: String,
    pub remote: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FridaServerResult {
    pub success: bool,
    pub message: String,
    pub platform: MobilePlatform,
    pub active: bool,
    pub remote_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapping: Option<FridaPortMapping>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mapping_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum IosSshTransport {
    Usb {
        udid: String,
        device_port: Option<u16>,
        host_port: Option<u16>,
    },
    Lan {
        host: String,
        port: Option<u16>,
    },
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IosSshAuthMode {
    #[default]
    Password,
    PrivateKey,
}

#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub(crate) fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartIosSshSessionRequest {
    pub transport: IosSshTransport,
    #[serde(default)]
    pub auth_mode: IosSshAuthMode,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub private_key_path: Option<String>,
    pub allowed_roots: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosSshTunnelStatus {
    pub active: bool,
    pub pid: u32,
    pub udid: String,
    pub bind_address: String,
    pub host_port: u16,
    pub device_port: u16,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosSshSession {
    pub session_id: String,
    pub mode: String,
    pub connected: bool,
    /// This means only that the user-supplied SSH credentials were accepted.
    pub jailbreak_confirmed: bool,
    pub ssh_host: String,
    pub ssh_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_port: Option<u16>,
    pub username: String,
    pub auth_mode: IosSshAuthMode,
    pub allowed_roots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_system: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<IosSshTunnelStatus>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosSshConnectionResult {
    pub success: bool,
    pub message: String,
    pub connected: bool,
    /// This means only that the user-supplied SSH credentials were accepted.
    pub jailbreak_confirmed: bool,
    pub auth_mode: IosSshAuthMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_system: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_active: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IosSshPathRequest {
    pub session_id: String,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadIosSshFileRequest {
    pub session_id: String,
    pub local_path: String,
    pub remote_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DownloadIosSshFileRequest {
    pub session_id: String,
    pub remote_path: String,
    pub local_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteIosSshRequest {
    pub session_id: String,
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadIosFridaServerRequest {
    pub session_id: String,
    pub local_path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StartIosFridaServerRequest {
    pub session_id: String,
    pub device_port: Option<u16>,
    pub host_port: Option<u16>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StopIosFridaServerRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosFridaServerResult {
    pub success: bool,
    pub message: String,
    pub session_id: String,
    pub active: bool,
    pub remote_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_active: Option<bool>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IosPackageInstallerId {
    Appinst,
    Ipainstaller,
}

impl IosPackageInstallerId {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Appinst => "appinst",
            Self::Ipainstaller => "ipainstaller",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosPackageInstaller {
    pub id: IosPackageInstallerId,
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProbeIosAppCapabilitiesRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosAppCapabilities {
    pub session_id: String,
    pub root_session: bool,
    pub installers: Vec<IosPackageInstaller>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_installer: Option<IosPackageInstaller>,
    pub listing_available: bool,
    pub export_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plutil_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plutil_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base64_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tar_path: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallIosPackageSshRequest {
    pub session_id: String,
    pub path: String,
    pub installer_id: Option<IosPackageInstallerId>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosPackageInstallResult {
    pub success: bool,
    pub message: String,
    pub session_id: String,
    pub installer: IosPackageInstaller,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    pub remote_temporary_path: String,
    pub temporary_file_cleaned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum IosInstalledAppScope {
    #[default]
    All,
    User,
    System,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListIosInstalledAppsRequest {
    pub session_id: String,
    #[serde(default)]
    pub scope: IosInstalledAppScope,
    pub limit: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosInstalledApp {
    pub bundle_id: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    pub app_path: String,
    pub system: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportIosAppBundleRequest {
    pub session_id: String,
    pub bundle_id: String,
    pub app_path: String,
    pub destination: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosAppExportResult {
    pub success: bool,
    pub message: String,
    pub session_id: String,
    pub bundle_id: String,
    pub app_path: String,
    pub local_path: String,
    pub format: String,
    pub size_bytes: u64,
    pub installable: bool,
    pub encryption_status: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IosDiagnosticKind {
    Overview,
    Processes,
    Tools,
    Syslog,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IosDiagnosticRequest {
    pub session_id: String,
    pub kind: IosDiagnosticKind,
    #[serde(default)]
    pub syslog_lines: Option<u16>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IosDiagnosticToolStatus {
    pub id: String,
    pub name: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
    pub purpose: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosDiagnosticResult {
    pub success: bool,
    pub kind: IosDiagnosticKind,
    pub title: String,
    pub output: String,
    pub truncated: bool,
    pub source: String,
    pub tools: Vec<IosDiagnosticToolStatus>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IosDeviceAction {
    Respring,
    Reboot,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrepareIosDeviceActionRequest {
    pub session_id: String,
    pub action: IosDeviceAction,
    pub expected_ssh_host: String,
    pub expected_ssh_port: u16,
    pub expected_username: String,
    #[serde(default)]
    pub expected_server_system: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IosDeviceActionTarget {
    pub ssh_host: String,
    pub ssh_port: u16,
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_system: Option<String>,
    pub host_key_identity: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosDeviceActionConfirmation {
    pub success: bool,
    pub confirmation_id: String,
    pub session_id: String,
    pub action: IosDeviceAction,
    pub target: IosDeviceActionTarget,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IosDeviceActionRequest {
    pub confirmation_id: String,
    pub session_id: String,
    pub action: IosDeviceAction,
    pub expected_ssh_host: String,
    pub expected_ssh_port: u16,
    pub expected_username: String,
    #[serde(default)]
    pub expected_server_system: Option<String>,
    pub expected_host_key_identity: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IosDeviceActionResult {
    pub success: bool,
    pub action: IosDeviceAction,
    pub message: String,
    pub accepted: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalSubnetInfo {
    pub cidr: String,
    pub interface_name: String,
    pub local_ip: String,
    pub primary: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidForegroundInfo {
    pub package_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAuditComponent {
    pub kind: String,
    pub name: String,
    pub exported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_permission: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorities: Option<String>,
    pub actions: Vec<String>,
    pub schemes: Vec<String>,
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAttackSurface {
    pub package_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_sdk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    pub debuggable: bool,
    pub allow_backup: bool,
    pub uses_cleartext_traffic: bool,
    pub test_only: bool,
    pub system_app: bool,
    pub exported_activities: usize,
    pub exported_services: usize,
    pub exported_receivers: usize,
    pub exported_providers: usize,
    pub unprotected_exported: usize,
    pub components: Vec<AndroidAuditComponent>,
    pub requested_permissions: Vec<String>,
    pub granted_permissions: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AndroidComponentTestKind {
    Activity,
    Service,
    Broadcast,
    ProviderQuery,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AndroidIntentExtraKind {
    String,
    Int,
    Bool,
    Long,
    Float,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AndroidIntentExtra {
    pub kind: AndroidIntentExtraKind,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AndroidComponentTestRequest {
    pub serial: String,
    pub kind: AndroidComponentTestKind,
    #[serde(default)]
    pub component: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub data_uri: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub extras: Vec<AndroidIntentExtra>,
    #[serde(default)]
    pub projection: Option<String>,
    #[serde(default)]
    pub where_clause: Option<String>,
    #[serde(default)]
    pub sort_order: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidFridaEnvironment {
    pub serial: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_abi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_frida_arch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux: Option<String>,
    pub rooted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_frida_version: Option<String>,
    pub host_frida_ps_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_objection_version: Option<String>,
    pub running_servers: Vec<String>,
    pub port27042_listening: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_host_port: Option<u16>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidDrozerEnvironment {
    pub serial: String,
    pub device_connected: bool,
    pub adb_audit_ready: bool,
    pub agent_installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_package: Option<String>,
    pub agent_running: bool,
    pub agent_port_listening: bool,
    pub forward_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_host_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_drozer_cli: Option<String>,
    pub status_summary: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    High,
    Medium,
    Low,
    Info,
    Pass,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditCheck {
    pub id: String,
    pub category: String,
    pub title: String,
    pub severity: AuditSeverity,
    pub summary: String,
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProviderProbeResult {
    pub authority: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    pub outcome: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditEnvironmentBaseline {
    pub audited_at: String,
    pub serial: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub android_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_patch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux: Option<String>,
    pub rooted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apk_signing_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidSecurityAuditReport {
    pub baseline: AuditEnvironmentBaseline,
    pub attack_surface: AndroidAttackSurface,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub pass_count: usize,
    pub info_count: usize,
    pub checks: Vec<SecurityAuditCheck>,
    pub provider_probes: Vec<ProviderProbeResult>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BinaryHardeningInfo {
    pub path: String,
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pie: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relro: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nx: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fortify: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripped: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arc: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkFingerprint {
    pub name: String,
    pub category: String,
    pub confidence: String,
    pub evidence: Vec<String>,
    pub re_hint: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StaticUrlEntry {
    pub url: String,
    pub host: String,
    pub scheme: String,
    pub kind: String,
    pub source_entry: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StaticSecretClue {
    pub kind: String,
    pub severity: String,
    pub masked_value: String,
    pub source_entry: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StaticAssetScan {
    pub scanned_entries: usize,
    pub scanned_bytes: u64,
    pub truncated: bool,
    pub urls: Vec<StaticUrlEntry>,
    pub domains: Vec<String>,
    pub secrets: Vec<StaticSecretClue>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CaCertInfo {
    pub file_name: String,
    pub subject_hash_old: String,
    pub recommended_filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub pem_converted: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidCaptureHealth {
    pub serial: String,
    pub proxy_port: u16,
    pub host_port_listening: bool,
    pub reverse_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<String>,
    pub system_ca_count: usize,
    pub apex_conscrypt_present: bool,
    pub user_ca_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selinux: Option<String>,
    pub rooted: bool,
    pub diagnosis: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SandboxEntry {
    pub relative_path: String,
    pub name: String,
    pub kind: String,
    pub permissions: String,
    pub size_bytes: Option<u64>,
    pub world_readable: bool,
    pub world_writable: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SandboxListing {
    pub package_name: String,
    pub access_mode: String,
    pub entries: Vec<SandboxEntry>,
    pub world_accessible_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SandboxFilePreview {
    pub package_name: String,
    pub relative_path: String,
    pub access_mode: String,
    pub content: String,
    pub truncated: bool,
    pub sensitive_hits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HarmonyInstalledApp {
    pub bundle_name: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HarmonyPortForward {
    pub connect_key: String,
    pub direction: String,
    pub local: String,
    pub remote: String,
    pub task_type: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidLogcatSnapshot {
    pub serial: String,
    pub level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub line_count: usize,
    pub output: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SqliteTableSummary {
    pub name: String,
    pub kind: String,
    pub row_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    pub columns: Vec<String>,
    pub sample_rows: Vec<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SqliteSensitiveHit {
    pub table_name: String,
    pub column_name: String,
    pub preview: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SqliteInspection {
    pub source_label: String,
    pub file_size: u64,
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_hex: Option<String>,
    pub sqlite_version: String,
    pub tables: Vec<SqliteTableSummary>,
    pub sensitive_hits: Vec<SqliteSensitiveHit>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SqliteTablePreview {
    pub table_name: String,
    pub total_rows: i64,
    pub matched_rows: usize,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageArchiveEntry {
    pub path: String,
    pub category: String,
    pub size: u64,
    pub compressed_size: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageArchiveListing {
    pub total_entries: usize,
    pub truncated: bool,
    pub dex_count: usize,
    pub native_count: usize,
    pub config_count: usize,
    pub cert_count: usize,
    pub web_count: usize,
    pub entries: Vec<PackageArchiveEntry>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PackageEntryPreview {
    pub entry_path: String,
    pub decoder: String,
    pub size_bytes: u64,
    pub content: String,
    pub truncated: bool,
    pub sensitive_hits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DexSearchHit {
    pub dex_file: String,
    pub kind: String,
    pub class_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    pub matched_rule: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DexSearchResult {
    pub dex_files: Vec<String>,
    pub total_classes: usize,
    pub total_methods: usize,
    pub total_strings: usize,
    pub query_label: String,
    pub hits: Vec<DexSearchHit>,
    pub truncated: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinProxyEntry {
    pub id: u64,
    pub timestamp: String,
    pub protocol: String,
    pub method: String,
    pub host: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub duration_ms: u64,
    pub request_bytes: u64,
    pub response_bytes: u64,
    pub request_headers: String,
    pub request_body: String,
    pub response_headers: String,
    pub response_body: String,
    pub risk_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinProxyStatus {
    pub running: bool,
    pub bind_address: String,
    pub port: u16,
    pub captured_count: usize,
    pub risky_count: usize,
    pub unique_hosts: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BuiltinProxySnapshot {
    pub status: BuiltinProxyStatus,
    pub hosts: Vec<String>,
    pub entries: Vec<BuiltinProxyEntry>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SavedFridaScript {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}
