# Changelog

## 0.5.0 — Three-platform deep static analysis, Drozer/MASVS audit, CA helper & HarmonyOS hdc

- Added pure-Rust native binary hardening (`checksec`) analysis across Android/HarmonyOS ELF `.so` (`PIE`, `RELRO`, `NX`, `Canary`, `FORTIFY`, `Stripped`) and iOS Mach-O binaries (`PIE`, `ARC`, `NX`, `Canary`, and FairPlay `LC_ENCRYPTION_INFO_64` `cryptid` decryption status).
- Added offline cross-platform framework & engine fingerprinting (Flutter, React Native/Hermes, Unity IL2CPP/Mono, Unreal Engine, HarmonyOS ArkTS `.abc`, uni-app/DCloud, Cordova/Capacitor, Xamarin/.NET MAUI, Cocos2d) plus bounded static URL/domain/bucket and masked hardcoded secret clue scanning for APK, IPA, and HAP/HSP/APP packages.
- Added Dual-Package Diff (`双包对比`) in Apps to compare baseline vs. target builds across signature SHA-256 changes, permissions, exported components, security configurations, frameworks, native libraries, and discovered domains.
- Added built-in agentless Android Security Audit & Drozer-style Component Workspace (`安全审计 / Drozer`): live device + external Drozer Agent (`com.withsecure.dz` / `com.mwr.dz`, port `31415`, forward, CLI) health strip, one-click foreground app audit, 12 OWASP MASVS / baseline automated checks (with read-only ContentProvider access-control verification) in a clean screenshot-ready view, visual Intent/ContentProvider tester (`am` / `content query`), and Root/`run-as` read-only sandbox inspector (`shared_prefs`, `databases`, `files` permissions & sensitive key highlighting).
- Added Android Frida environment & version-matching probe (device ABI → recommended Frida arch, host `frida` / `objection` CLI version, external server & `27042` forward detection) and a target-app Frida/Objection command generator.
- Redesigned Android Network into a single-screen proxy + port-mapping workbench with live `http_proxy` status, auto-detected host LAN IPs, Drozer `31415` preset, 5-point capture health self-check, and pure-Rust OpenSSL `subject_hash_old` (`.0`) CA certificate hash/push helper.
- Added optional HarmonyOS real-device `hdc` integration (`hdc list targets` three-way parallel device discovery, `.hap`/`.hsp` install, `bm dump -a`, `hilog` snapshot, `param dump`, and `hdc shell`), enhanced ADB LAN device scan with local NIC/subnet chips & controllable auto-connect, categorized Shell presets with safe read-only pipeline support, and `React.lazy` route code splitting.

## 0.4.0 — HarmonyOS packages, signature/config analysis & RE workbench upgrades

- Fixed macOS borderless window dragging by switching the titlebar to `data-tauri-drag-region="deep"`, excluding window control clusters from drag handling, preventing brand icon ghost-dragging, and adding titlebar double-click maximize support via `toggleMaximize()`.
- Added offline HarmonyOS package parsing for `.hap`, `.hsp`, and `.app` archives (Stage `module.json`, FA `config.json`, `pack.info`, binary `resources.index` Restool v1 & v2 string/media/profile resolution, native `libs/<abi>/*.so`, ArkTS `ets/*.abc`, AOT `an/`, `network_config.json`, abilities/extension abilities, and HAP Signing Block v2/v3 + `.p7b` provisioning profile extraction).
- Added pure-Rust Android APK Signature Scheme v1/v2/v3/v3.1 certificate extraction and X.509 metadata/fingerprint parsing (SHA-256, SHA-1, MD5, Subject, Issuer, Serial, Validity, algorithms, self-signed flag), plus streaming package SHA-256 alongside MD5, with one-click copy on every field and summary.
- Added structured security & manifest configuration analysis for Android (`debuggable`, `allowBackup`, `usesCleartextTraffic`, `networkSecurityConfig` user CA / cleartext / pin-set inspection, `Application` class / `appComponentFactory`, `sharedUserId`, `testOnly`, `extractNativeLibs`, `requestLegacyExternalStorage`), HarmonyOS (`debug`, `BackupExtensionAbility`, `network_config.json` cleartext & user CA trust, profile/APL/ACLs), and iOS (`NSAppTransportSecurity`, `UIFileSharingEnabled`, `LSApplicationQueriesSchemes`, `CFBundleURLTypes`).
- Added searchable exported-component analysis (Android activities/services/receivers/providers & HarmonyOS abilities/extensions) with one-click ADB probe command copy (`am start` / `startservice` / `broadcast` / `content query`), plus Android installed-app `全部` / `用户` / `系统` scope filters and one-click `frida -U -f <package>` copy.
- Upgraded reverse-engineering and pentest ergonomics across Workbench (copyable device ID/ABI facts strip & quick-jump bar), Network (`Reqable 9000` / `mitm 8081` presets, live Android `http_proxy` check, one-click endpoint copy), Files (RE quick path bookmarks, path copy, inline row copy/download), Debug (output keyword line filter, foreground Activity / proxy & network / SELinux & CA diagnostics, copyable Frida `frida-ps` & spawn commands), and Console (expanded read-only RE presets).
- Parallelized toolchain health checks and Android/iOS device discovery, collapsing per-device Android property/root probes into a single `adb shell` call.

## 0.3.0 — Copy-first package analysis

- Added offline APK/DEX protector, packer, and obfuscator signature detection with the reviewed Detect It Easy 3.21 CLI and rule database bundled for every release target.
- Added three-state protection results (`detected`, `not detected`, and `inconclusive`) so missing tools, partial APK/DEX rule catalogs, non-APK scan contexts, timeouts, truncated output, invalid JSON, and engine failures never become false “not protected” conclusions.
- Redesigned APK/IPA results around copyable application name, package or Bundle ID, version, build, ABI, file name, local path, and MD5 fields, plus one-click summary, permission, and protection-result copying.
- Fixed overlapping package-analysis requests, stale install actions, duplicate iOS privacy entries, and unnecessary installed-app loading outside its tab. Android APK export is now a visible row action, and iOS app rows can copy their Bundle ID directly.
- Kept user-started Android recordings active across page and device navigation until the user stops them or exits the application, with globally serialized start/stop state and the recording device named even after switching targets. Fixed read-only Shell presets to execute immediately, made remote folders open with one click, and kept file-target symbolic links selectable and downloadable.
- Added real APK, browser interaction, full Rust test, lint, and four-platform tool-bundle verification coverage for this release.

## 0.2.0 — Bundled toolchain

- Added verified per-platform bundles for ADB 37.0.0, scrcpy/client Server 4.1, a minimal LGPL FFmpeg 9.0.1 build, and AAPT2 9.4.0-15978811, so installed releases no longer require Android command-line tools on `PATH`.
- Added go-ios 1.3.2-mobius.1 as the primary iOS host adapter for discovery, information, application listing and installation, screenshots, bounded logs, and USB forwarding. The published Mobius patch binds forwarding to loopback; local libimobiledevice and `iproxy` tools remain optional compatibility fallbacks.
- Removed the unused host Frida CLI health dependency. Frida Server remains a user-supplied, device/ABI-specific file managed through the existing version slots and loopback forwarding.
- Added an immutable toolchain lock, archive size and SHA-256 verification, safe extraction, target/architecture checks, native smoke tests, per-file manifests, third-party notices, and a companion source/build-script archive in each Release.
- Added a CGO-free, restricted Mobius SSH/SFTP client to every platform bundle for password/private-key commands, single-file transfers, and loopback-only local/reverse forwarding. It uses pinned Go modules, one-time password delivery, and accept-new host-key pinning with changed-key rejection, so jailbreak workflows no longer require system OpenSSH or `PATH` configuration.
- Windows still requires Apple Mobile Device support for iOS USB; Linux still requires usbmuxd and suitable udev permissions.

This preview remains limited to devices the operator owns or is explicitly authorized to test. Unsigned packages may trigger operating-system trust warnings.

## 0.1.0 — Initial preview

- Added a unified Android/iOS device workbench with compact device switching.
- Added Android ADB discovery, connect/pair, forward/reverse, proxy controls, file management, package management, screenshots, user-stopped recording, and embedded scrcpy streaming.
- Added jailbreak iOS SSH file management, password/private-key sessions, libimobiledevice diagnostics, IPA analysis/install/export, screenshots, managed Frida Server sessions, and loopback-only iproxy/SSH tunnels.
- Added package metadata analysis for APK and IPA files, including identity, version, icon, hashes, and permissions where available.
- Added dependency health checks and configurable tool locations.
- Added Windows, Linux, Intel macOS, and Apple Silicon macOS CI/release pipelines.

This preview is intended for devices the operator owns or is explicitly authorized to test. Release packages produced without platform signing secrets are development builds and may trigger operating-system trust warnings.
