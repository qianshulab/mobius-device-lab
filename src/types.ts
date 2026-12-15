export type PageKey = "devices" | "apps" | "files" | "network" | "debug" | "settings";
export type DevicePlatform = "android" | "ios" | "harmony";
export type DeviceState = "online" | "offline" | "unauthorized" | "connecting" | "registered";

export interface Device {
  id: string;
  name: string;
  platform: DevicePlatform;
  osVersion: string;
  state: DeviceState;
  transport: "usb" | "wifi" | "emulator" | "usbmux";
  address?: string;
  model?: string;
  architecture?: string;
  battery?: number;
  rooted?: boolean;
  jailbroken?: boolean;
  product?: string;
  /** Frontend-only origin marker used for user-registered LAN SSH endpoints. */
  connectionSource?: "discovered" | "manual";
}

export type ToolState = "ready" | "missing" | "warning";

export interface ToolHealth {
  id: string;
  name: string;
  version?: string;
  state: ToolState;
  path?: string;
  hint?: string;
  source?: "configured" | "bundled" | "sdk" | "path";
  purpose?: string;
  required?: boolean;
  installHint?: string;
}

export interface ToolchainConfiguration {
  adbPath?: string;
  scrcpyPath?: string;
  fridaPath?: string;
  iosToolsPath?: string;
  managedToolsPath?: string;
}

export interface ActivityItem {
  id: string;
  title: string;
  detail: string;
  status: "success" | "warning" | "error" | "running" | "info";
  at: string;
}

export interface OperationResult {
  success: boolean;
  message: string;
  stdout?: string;
  stderr?: string;
  pid?: number;
}

export interface PortMapping {
  id?: string;
  serial: string;
  direction: "forward" | "reverse" | "iproxy";
  local: string;
  remote: string;
  removeEndpoint?: string;
  status?: "active" | "inactive";
  createdAt?: string;
}

export type IosPortTunnelTransport = "iproxy" | "ssh";
export type IosPortTunnelDirection = "hostToDevice" | "deviceToHost";

export interface IosPortTunnel {
  tunnelId: string;
  udid: string;
  sessionId?: string;
  transport: IosPortTunnelTransport;
  direction: IosPortTunnelDirection;
  bindAddress: string;
  hostPort: number;
  devicePort: number;
  pid: number;
  active: boolean;
}

export interface CreateIosPortTunnelRequest {
  udid: string;
  sessionId?: string;
  transport: IosPortTunnelTransport;
  direction: IosPortTunnelDirection;
  hostPort: number;
  devicePort: number;
}

export interface ScanResult {
  address: string;
  port: number;
  latencyMs: number;
  state: "open" | "adb" | "unreachable";
}

export interface RemoteFile {
  name: string;
  path: string;
  kind: "file" | "directory" | "link" | "unknown";
  size?: number;
  modified?: string;
  permissions?: string;
  owner?: string;
  group?: string;
  linkTarget?: string;
}

export interface AppSettings {
  adbPath: string;
  scrcpyPath: string;
  fridaPath: string;
  iosToolsPath: string;
  managedToolsPath: string;
  mediaDirectory: string;
  appExportDirectory: string;
  scanCidr: string;
  scanPort: string;
  proxyHost: string;
  proxyPort: string;
  operationConfirmations: boolean;
  redactLogs: boolean;
  compactMode: boolean;
}

export type PackagePlatform = "android" | "ios" | "harmony";

export interface PackagePermission {
  name: string;
  label?: string;
  description?: string;
  risk?: "normal" | "sensitive" | "dangerous" | "unknown";
  usageDescription?: string;
}

export interface PackageComponent {
  kind: string;
  name: string;
  exported?: boolean;
  permission?: string;
  authorities?: string;
  actions?: string[];
  schemes?: string[];
}

export type PackageConfigSeverity = "danger" | "warning" | "safe" | "info";

export interface PackageConfigItem {
  key: string;
  label: string;
  value: string;
  severity: PackageConfigSeverity;
  detail?: string;
}

export interface PackageSignature {
  scheme?: string;
  schemes?: string[];
  subject?: string;
  issuer?: string;
  serialNumber?: string;
  sha256?: string;
  sha1?: string;
  md5?: string;
  validFrom?: string;
  validUntil?: string;
  signatureAlgorithm?: string;
  publicKeyAlgorithm?: string;
  certificateCount?: number;
  selfSigned?: boolean;
  profileType?: string;
  distributionType?: string;
  apl?: string;
  appFeature?: string;
  developerId?: string;
  allowedAcls?: string[];
  codeSigned?: boolean;
}

export type PackageProtectionStatus = "detected" | "notDetected" | "inconclusive";
export type PackageProtectionCategory = "packer" | "protector" | "obfuscator" | "other";
export type PackageProtectionConfidence = "high" | "medium" | "low";

export interface PackageProtectionFinding {
  id: string;
  name: string;
  vendor?: string;
  category: PackageProtectionCategory;
  confidence: PackageProtectionConfidence;
  evidence: string[];
}

export interface PackageProtectionAnalysis {
  status: PackageProtectionStatus;
  engine: string;
  engineVersion?: string;
  signatureSetVersion?: string;
  findings: PackageProtectionFinding[];
  scannedEntries?: number;
  warnings: string[];
}

export interface PackageAnalysis {
  path: string;
  fileName: string;
  platform: PackagePlatform;
  packageFormat?: string;
  fileSize: number;
  md5: string;
  sha256?: string;
  packageName: string;
  appName: string;
  versionName?: string;
  versionCode?: string;
  minOsVersion?: string;
  targetOsVersion?: string;
  architectures: string[];
  permissions: PackagePermission[];
  configs?: PackageConfigItem[];
  components?: PackageComponent[];
  binarySecurity?: BinaryHardeningInfo[];
  frameworks?: FrameworkFingerprint[];
  staticClues?: StaticAssetScan;
  signature?: PackageSignature;
  protection?: PackageProtectionAnalysis;
  iconDataUrl?: string;
  encrypted?: boolean;
  debuggable?: boolean;
  warnings: string[];
  source?: string;
  fallbackUsed?: boolean;
  previewOnly?: boolean;
}

export interface InstalledApp {
  packageName: string;
  appName?: string;
  versionName?: string;
  versionCode?: string;
  system?: boolean;
  debuggable?: boolean;
  paths?: string[];
}

export type AndroidAppAction = "launch" | "forceStop" | "clearData" | "uninstall";

export interface AndroidAppOperationResult {
  success: boolean;
  message: string;
  serial: string;
  packageName: string;
  action: AndroidAppAction;
}

export type IosPackageInstallerId = "appinst" | "ipainstaller";

export interface IosPackageInstaller {
  id: IosPackageInstallerId;
  name: string;
  path: string;
}

export interface IosAppCapabilities {
  sessionId: string;
  rootSession: boolean;
  installers: IosPackageInstaller[];
  preferredInstaller?: IosPackageInstaller;
  listingAvailable: boolean;
  exportAvailable: boolean;
  plutilPath?: string;
  plutilMode?: "extract" | "key";
  base64Path?: string;
  tarPath?: string;
  warnings: string[];
}

export interface IosInstalledApp {
  bundleId: string;
  displayName: string;
  versionName?: string;
  buildVersion?: string;
  appPath: string;
  system: boolean;
}

export interface IosPackageInstallResult extends OperationResult {
  sessionId: string;
  installer: IosPackageInstaller;
  packageName?: string;
  remoteTemporaryPath: string;
  temporaryFileCleaned: boolean;
  warnings: string[];
}

export interface IosAppExportResult extends OperationResult {
  sessionId: string;
  bundleId: string;
  appPath: string;
  localPath: string;
  format: "analysisTarGz";
  sizeBytes: number;
  installable: false;
  encryptionStatus: "unknown";
  warnings: string[];
}

export interface PackageTransferResult extends OperationResult {
  files?: string[];
}

export interface FridaPortMapping {
  direction: "forward";
  local: string;
  remote: string;
}

export interface FridaServerResult {
  success: boolean;
  message: string;
  platform: PackagePlatform;
  active: boolean;
  remotePath: string;
  pid?: number;
  listenAddress?: string;
  devicePort?: number;
  hostPort?: number;
  mapping?: FridaPortMapping;
  stdout?: string;
  stderr?: string;
}

export interface IosFridaServerResult {
  success: boolean;
  message: string;
  sessionId: string;
  active: boolean;
  remotePath: string;
  pid?: number;
  listenAddress?: string;
  devicePort?: number;
  hostPort?: number;
  tunnelPid?: number;
  tunnelActive?: boolean;
}

export type IosSshTransport =
  | { mode: "usb"; udid: string; devicePort?: number; hostPort?: number }
  | { mode: "lan"; host: string; port?: number };

export type IosSshAuthMode = "password" | "privateKey";

export interface IosSshSessionRequest {
  transport: IosSshTransport;
  authMode: IosSshAuthMode;
  username: string;
  password?: string;
  privateKeyPath?: string;
  allowedRoots: string[];
}

export interface IosSshTunnel {
  active: boolean;
  pid: number;
  udid: string;
  bindAddress: string;
  hostPort: number;
  devicePort: number;
}

export interface IosSshSession {
  sessionId: string;
  mode: "usb" | "lan";
  connected: boolean;
  jailbreakConfirmed: boolean;
  sshHost: string;
  sshPort: number;
  devicePort?: number;
  username: string;
  authMode: IosSshAuthMode;
  allowedRoots: string[];
  serverSystem?: string;
  remoteUid?: number;
  tunnel?: IosSshTunnel;
}

export interface IosSshConnectionTest {
  success: boolean;
  message: string;
  connected?: boolean;
  jailbreakConfirmed?: boolean;
  authMode?: IosSshAuthMode;
  serverSystem?: string;
  remoteUid?: number;
  tunnelActive?: boolean;
}

export type IosDiagnosticKind = "overview" | "processes" | "tools" | "syslog";

export type IosHostDiagnosticKind = "deviceInfo" | "pairing" | "apps" | "syslog";

export interface IosHostDiagnosticResult {
  success: boolean;
  kind: IosHostDiagnosticKind;
  title: string;
  output: string;
  source: string;
  truncated: boolean;
  warnings: string[];
}

export interface IosDiagnosticToolStatus {
  id: string;
  name: string;
  available: boolean;
  path?: string;
  version?: string;
  running?: boolean;
  purpose: string;
}

export interface IosDiagnosticResult {
  success: boolean;
  kind: IosDiagnosticKind;
  title: string;
  output: string;
  truncated: boolean;
  source: string;
  tools: IosDiagnosticToolStatus[];
  warnings: string[];
}

export type IosDeviceAction = "respring" | "reboot";

export interface IosDeviceActionTarget {
  sshHost: string;
  sshPort: number;
  username: string;
  serverSystem?: string;
  hostKeyIdentity: string;
}

export interface IosDeviceActionConfirmation {
  success: boolean;
  confirmationId: string;
  sessionId: string;
  action: IosDeviceAction;
  target: IosDeviceActionTarget;
  expiresInSeconds: number;
}

export interface IosDeviceActionResult {
  success: boolean;
  action: IosDeviceAction;
  message: string;
  accepted: boolean;
}

export interface MediaCaptureResult extends OperationResult {
  savedPath?: string;
  copiedToClipboard?: boolean;
  durationSeconds?: number;
  sizeBytes?: number;
  width?: number;
  height?: number;
  warnings?: string[];
}

export interface AndroidScreenRecordingSession {
  success: boolean;
  message: string;
  sessionId: string;
  serial: string;
  startedAtMs: number;
  plannedSavedPath: string;
  warnings: string[];
}

export interface ScreenFrame {
  imageDataUrl: string;
  sizeBytes: number;
  width: number;
  height: number;
  capturedAtMs: number;
}

export interface AndroidScreenStream {
  success: boolean;
  message: string;
  sessionId: string;
  streamUrl: string;
  serial: string;
  codec: string;
  transport: string;
  maxSize: number;
  maxFps: number;
  width?: number;
  height?: number;
}

export interface IosScreenCapability {
  available: boolean;
  transport: "usb" | "network" | "unavailable";
  message: string;
}


export interface LocalSubnetInfo {
  cidr: string;
  interfaceName: string;
  localIp: string;
  primary: boolean;
}

export interface AndroidForegroundInfo {
  packageName: string;
  activityName?: string;
}

export interface AndroidAuditComponent {
  kind: "activity" | "service" | "receiver" | "provider" | string;
  name: string;
  exported: boolean;
  permission?: string;
  readPermission?: string;
  writePermission?: string;
  authorities?: string;
  actions: string[];
  schemes: string[];
  categories: string[];
}

export interface AndroidAttackSurface {
  packageName: string;
  versionName?: string;
  versionCode?: string;
  uid?: string;
  minSdk?: string;
  targetSdk?: string;
  codePath?: string;
  dataDir?: string;
  debuggable: boolean;
  allowBackup: boolean;
  usesCleartextTraffic: boolean;
  testOnly: boolean;
  systemApp: boolean;
  exportedActivities: number;
  exportedServices: number;
  exportedReceivers: number;
  exportedProviders: number;
  unprotectedExported: number;
  components: AndroidAuditComponent[];
  requestedPermissions: string[];
  grantedPermissions: string[];
  warnings: string[];
}

export type AndroidComponentTestKind = "activity" | "service" | "broadcast" | "providerQuery";
export type AndroidIntentExtraKind = "string" | "int" | "bool" | "long" | "float";

export interface AndroidIntentExtra {
  kind: AndroidIntentExtraKind;
  key: string;
  value: string;
}

export interface AndroidComponentTestRequest {
  serial: string;
  kind: AndroidComponentTestKind;
  component?: string;
  action?: string;
  dataUri?: string;
  category?: string;
  extras: AndroidIntentExtra[];
  projection?: string;
  whereClause?: string;
  sortOrder?: string;
}

export interface AndroidFridaEnvironment {
  serial: string;
  deviceAbi?: string;
  recommendedFridaArch?: string;
  selinux?: string;
  rooted: boolean;
  hostFridaVersion?: string;
  hostFridaPsAvailable: boolean;
  hostObjectionVersion?: string;
  runningServers: string[];
  port27042Listening: boolean;
  forwardedHostPort?: number;
  warnings: string[];
}

export interface AndroidDrozerEnvironment {
  serial: string;
  deviceConnected: boolean;
  adbAuditReady: boolean;
  agentInstalled: boolean;
  agentPackage?: string;
  agentRunning: boolean;
  agentPortListening: boolean;
  forwardActive: boolean;
  forwardHostPort?: number;
  hostDrozerCli?: string;
  statusSummary: string;
}

export type AuditSeverity = "high" | "medium" | "low" | "info" | "pass";

export interface SecurityAuditCheck {
  id: string;
  category: string;
  title: string;
  severity: AuditSeverity;
  summary: string;
  evidence: string[];
  remediation?: string;
}

export interface ProviderProbeResult {
  authority: string;
  component?: string;
  outcome: "blocked" | "accessible" | "empty_or_path_required" | "error" | string;
  detail: string;
}

export interface AuditEnvironmentBaseline {
  auditedAt: string;
  serial: string;
  model?: string;
  androidVersion?: string;
  securityPatch?: string;
  abi?: string;
  selinux?: string;
  rooted: boolean;
  httpProxy?: string;
  apkSigningVersion?: string;
}

export interface AndroidSecurityAuditReport {
  baseline: AuditEnvironmentBaseline;
  attackSurface: AndroidAttackSurface;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  passCount: number;
  infoCount: number;
  checks: SecurityAuditCheck[];
  providerProbes: ProviderProbeResult[];
}

export interface BinaryHardeningInfo {
  path: string;
  format: string;
  arch?: string;
  sizeBytes: number;
  pie?: boolean;
  relro?: string;
  nx?: boolean;
  canary?: boolean;
  fortify?: boolean;
  stripped?: boolean;
  arc?: boolean;
  encrypted?: boolean;
}

export interface FrameworkFingerprint {
  name: string;
  category: string;
  confidence: string;
  evidence: string[];
  reHint: string;
}

export interface StaticUrlEntry {
  url: string;
  host: string;
  scheme: string;
  kind: "bucket" | "internal" | "cleartext" | "https" | string;
  sourceEntry: string;
}

export interface StaticSecretClue {
  kind: string;
  severity: "high" | "medium" | "low" | string;
  maskedValue: string;
  sourceEntry: string;
}

export interface StaticAssetScan {
  scannedEntries: number;
  scannedBytes: number;
  truncated: boolean;
  urls: StaticUrlEntry[];
  domains: string[];
  secrets: StaticSecretClue[];
}

export interface CaCertInfo {
  fileName: string;
  subjectHashOld: string;
  recommendedFilename: string;
  subject?: string;
  sha256?: string;
  pemConverted: boolean;
}

export interface AndroidCaptureHealth {
  serial: string;
  proxyPort: number;
  hostPortListening: boolean;
  reverseActive: boolean;
  httpProxy?: string;
  systemCaCount: number;
  apexConscryptPresent: boolean;
  userCaFiles: string[];
  selinux?: string;
  rooted: boolean;
  diagnosis: string[];
}

export interface SandboxEntry {
  relativePath: string;
  name: string;
  kind: "file" | "directory" | "link" | string;
  permissions: string;
  sizeBytes?: number;
  worldReadable: boolean;
  worldWritable: boolean;
}

export interface SandboxListing {
  packageName: string;
  accessMode: string;
  entries: SandboxEntry[];
  worldAccessibleCount: number;
  warnings: string[];
}

export interface SandboxFilePreview {
  packageName: string;
  relativePath: string;
  accessMode: string;
  content: string;
  truncated: boolean;
  sensitiveHits: string[];
}

export interface HarmonyInstalledApp {
  bundleName: string;
}

export interface HarmonyPortForward {
  connectKey: string;
  direction: "forward" | "reverse" | string;
  local: string;
  remote: string;
  taskType: string;
}

export interface AndroidLogcatSnapshot {
  serial: string;
  level: "V" | "D" | "I" | "W" | "E" | "F" | string;
  packageName?: string;
  pid?: number;
  lineCount: number;
  output: string;
  warnings: string[];
}

export interface SqliteTableSummary {
  name: string;
  kind: string;
  rowCount: number;
  sql?: string;
  columns: string[];
  sampleRows: string[][];
}

export interface SqliteSensitiveHit {
  tableName: string;
  columnName: string;
  preview: string;
}

export interface SqliteInspection {
  sourceLabel: string;
  fileSize: number;
  encrypted: boolean;
  encryptionHint?: string;
  headerHex?: string;
  sqliteVersion: string;
  tables: SqliteTableSummary[];
  sensitiveHits: SqliteSensitiveHit[];
  warnings: string[];
}

export interface SqliteTablePreview {
  tableName: string;
  totalRows: number;
  matchedRows: number;
  columns: string[];
  rows: string[][];
  truncated: boolean;
}

export interface PackageArchiveEntry {
  path: string;
  category: "dex" | "native" | "config" | "cert" | "web" | "resource" | "other" | string;
  size: number;
  compressedSize: number;
}

export interface PackageArchiveListing {
  totalEntries: number;
  truncated: boolean;
  dexCount: number;
  nativeCount: number;
  configCount: number;
  certCount: number;
  webCount: number;
  entries: PackageArchiveEntry[];
}

export interface PackageEntryPreview {
  entryPath: string;
  decoder: string;
  sizeBytes: number;
  content: string;
  truncated: boolean;
  sensitiveHits: string[];
}

export interface DexSearchHit {
  dexFile: string;
  kind: "class" | "method" | "string" | string;
  className: string;
  member?: string;
  matchedRule: string;
}

export interface DexSearchResult {
  dexFiles: string[];
  totalClasses: number;
  totalMethods: number;
  totalStrings: number;
  queryLabel: string;
  hits: DexSearchHit[];
  truncated: boolean;
  warnings: string[];
}

export interface BuiltinProxyEntry {
  id: number;
  timestamp: string;
  protocol: "HTTP" | "HTTPS" | string;
  method: string;
  host: string;
  url: string;
  statusCode?: number;
  durationMs: number;
  requestBytes: number;
  responseBytes: number;
  requestHeaders: string;
  requestBody: string;
  responseHeaders: string;
  responseBody: string;
  riskFlags: string[];
}

export interface BuiltinProxyStatus {
  running: boolean;
  bindAddress: string;
  port: number;
  capturedCount: number;
  riskyCount: number;
  uniqueHosts: number;
}

export interface BuiltinProxySnapshot {
  status: BuiltinProxyStatus;
  hosts: string[];
  entries: BuiltinProxyEntry[];
}

export interface SavedFridaScript {
  name: string;
  path: string;
  sizeBytes: number;
}

export interface ToastMessage {
  id: number;
  type: "success" | "error" | "info" | "warning";
  title: string;
  detail?: string;
}
