use crate::models::{ApiError, AppResult, ConfigureToolchainRequest, ToolchainConfiguration};
use std::{
    cmp::Reverse,
    collections::HashSet,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
};

const CONFIG_FILE_NAME: &str = "toolchain.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolSource {
    Configured,
    Bundled,
    Sdk,
    Path,
}

impl ToolSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::Bundled => "bundled",
            Self::Sdk => "sdk",
            Self::Path => "path",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedTool {
    pub path: PathBuf,
    pub source: ToolSource,
}

pub(crate) fn bundled_tool_environment(
    program: &str,
    executable: &Path,
) -> Vec<(OsString, OsString)> {
    #[cfg(target_os = "linux")]
    if program == "diec" {
        if let Some(directory) = executable.parent() {
            return vec![(
                OsString::from("LD_LIBRARY_PATH"),
                directory.as_os_str().into(),
            )];
        }
    }
    let _ = (program, executable);
    Vec::new()
}

/// Return the reviewed DIE database only when both Android signature catalogs
/// contain their loader and a substantial rule set. Merely finding an empty
/// `db` directory is not enough: `diec` can still exit successfully and would
/// otherwise turn a broken installation into a false "not detected" result.
pub(crate) fn validate_bundled_die_database(executable: &Path) -> AppResult<PathBuf> {
    let database = executable
        .parent()
        .map(|directory| directory.join("db"))
        .filter(|directory| directory.is_dir())
        .ok_or_else(|| {
            ApiError::new(
                "bundled_die_database_incomplete",
                "The bundled Detect It Easy signature database is unavailable",
            )
        })?;
    let mut directories = vec![database.clone()];
    let mut total_files = 0_usize;
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).map_err(|_| {
            ApiError::new(
                "bundled_die_database_incomplete",
                "The bundled Detect It Easy signature database is unreadable",
            )
        })? {
            let entry = entry.map_err(|_| {
                ApiError::new(
                    "bundled_die_database_incomplete",
                    "The bundled Detect It Easy signature database is unreadable",
                )
            })?;
            let metadata = fs::symlink_metadata(entry.path()).map_err(|_| {
                ApiError::new(
                    "bundled_die_database_incomplete",
                    "The bundled Detect It Easy signature database is unreadable",
                )
            })?;
            if metadata.file_type().is_symlink() {
                return Err(ApiError::new(
                    "bundled_die_database_incomplete",
                    "The bundled Detect It Easy signature database is incomplete",
                ));
            }
            if metadata.is_dir() {
                directories.push(entry.path());
            } else if metadata.is_file() {
                total_files += 1;
            } else {
                return Err(ApiError::new(
                    "bundled_die_database_incomplete",
                    "The bundled Detect It Easy signature database is incomplete",
                ));
            }
        }
    }
    if total_files != 2_047 {
        return Err(ApiError::new(
            "bundled_die_database_incomplete",
            "The bundled Detect It Easy signature database is incomplete",
        ));
    }
    for relative in [
        "info.ini",
        "APK/_init",
        "APK/_APK.0.sg",
        "DEX/_init",
        "DEX/_DEX.0.sg",
    ] {
        let metadata = fs::symlink_metadata(database.join(relative)).map_err(|_| {
            ApiError::new(
                "bundled_die_database_incomplete",
                "The bundled Detect It Easy APK/DEX signature database is incomplete",
            )
        })?;
        if !metadata.file_type().is_file() || metadata.len() == 0 {
            return Err(ApiError::new(
                "bundled_die_database_incomplete",
                "The bundled Detect It Easy APK/DEX signature database is incomplete",
            ));
        }
    }
    for (catalog, expected_rules) in [("APK", 51_usize), ("DEX", 28_usize)] {
        let directory = database.join(catalog);
        let rules = fs::read_dir(directory)
            .map_err(|_| {
                ApiError::new(
                    "bundled_die_database_incomplete",
                    "The bundled Detect It Easy APK/DEX signature database is unreadable",
                )
            })?
            .filter_map(Result::ok)
            .filter(|entry| {
                entry.file_type().is_ok_and(|kind| kind.is_file())
                    && entry.path().extension().is_some_and(|value| value == "sg")
            })
            .count();
        if rules != expected_rules {
            return Err(ApiError::new(
                "bundled_die_database_incomplete",
                "The bundled Detect It Easy APK/DEX signature database is incomplete",
            ));
        }
    }
    Ok(database)
}

#[derive(Debug, Clone, Default)]
struct ResolverState {
    configuration: ToolchainConfiguration,
    bundled_roots: Vec<PathBuf>,
    config_file: Option<PathBuf>,
}

static RESOLVER_STATE: OnceLock<RwLock<ResolverState>> = OnceLock::new();

fn resolver_state() -> &'static RwLock<ResolverState> {
    RESOLVER_STATE.get_or_init(|| RwLock::new(ResolverState::default()))
}

pub(crate) fn initialize(resource_dir: Option<PathBuf>, app_config_dir: Option<PathBuf>) {
    let mut bundled_roots = Vec::new();
    if let Some(resource_dir) = resource_dir.filter(|path| path.is_absolute()) {
        bundled_roots.push(resource_dir.join("resources").join("tools"));
        // Keep the legacy layout as a fallback for older package layouts, but
        // prefer Tauri's actual signed resource tree.
        bundled_roots.push(resource_dir.join("tools"));
    }
    #[cfg(debug_assertions)]
    bundled_roots.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources/tools"));
    deduplicate_paths(&mut bundled_roots);

    let config_file = app_config_dir
        .filter(|path| path.is_absolute())
        .map(|path| path.join(CONFIG_FILE_NAME));
    let configuration = config_file
        .as_deref()
        .and_then(load_configuration)
        .unwrap_or_default();

    match resolver_state().write() {
        Ok(mut state) => {
            state.configuration = configuration;
            state.bundled_roots = bundled_roots;
            state.config_file = config_file;
        }
        Err(_) => eprintln!("Mobius toolchain: resolver lock was poisoned during initialization"),
    }
}

pub(crate) fn configure(request: ConfigureToolchainRequest) -> AppResult<ToolchainConfiguration> {
    let configuration = if request.clear.unwrap_or(false) {
        ToolchainConfiguration::default()
    } else {
        normalize_configuration(ToolchainConfiguration {
            adb_path: request.adb_path,
            scrcpy_path: request.scrcpy_path,
            frida_path: request.frida_path,
            ios_tools_path: request.ios_tools_path,
            managed_tools_path: request.managed_tools_path,
        })?
    };

    let mut state = resolver_state().write().map_err(|_| {
        ApiError::new(
            "toolchain_state_error",
            "Toolchain configuration is temporarily unavailable",
        )
    })?;
    let config_file = state.config_file.as_deref().ok_or_else(|| {
        ApiError::new(
            "toolchain_config_unavailable",
            "The application configuration directory is unavailable",
        )
    })?;
    persist_configuration(config_file, &configuration)?;
    state.configuration = configuration.clone();
    Ok(configuration)
}

pub(crate) fn resolve_tool(program: &str) -> AppResult<ResolvedTool> {
    validate_tool_name(program)?;
    let state = resolver_state().read().map_err(|_| {
        ApiError::new(
            "toolchain_state_error",
            "Toolchain resolver is temporarily unavailable",
        )
    })?;
    let sdk_roots = android_sdk_roots();
    let path_directories = system_path_directories(program);
    resolve_tool_from_sources(
        program,
        &state.configuration,
        &state.bundled_roots,
        &sdk_roots,
        &path_directories,
    )
}

/// Resolve only from the application's reviewed resource roots. This bypasses
/// user configuration, SDK locations and PATH for security-sensitive features
/// that depend on a Mobius-specific patched binary.
pub(crate) fn resolve_bundled_tool(program: &str) -> AppResult<ResolvedTool> {
    validate_tool_name(program)?;
    let state = resolver_state().read().map_err(|_| {
        ApiError::new(
            "toolchain_state_error",
            "Toolchain resolver is temporarily unavailable",
        )
    })?;
    resolve_bundled_tool_from_roots(program, &state.bundled_roots)
}

fn resolve_bundled_tool_from_roots(
    program: &str,
    bundled_roots: &[PathBuf],
) -> AppResult<ResolvedTool> {
    validate_tool_name(program)?;
    let directories = bundled_search_directories(bundled_roots);
    find_in_directories(&directories, program)
        .map(|path| ResolvedTool {
            path,
            source: ToolSource::Bundled,
        })
        .ok_or_else(|| {
            ApiError::new(
                "bundled_tool_not_found",
                format!("Unable to find reviewed bundled {program}"),
            )
        })
}

fn resolve_tool_from_sources(
    program: &str,
    configuration: &ToolchainConfiguration,
    bundled_roots: &[PathBuf],
    sdk_roots: &[PathBuf],
    path_directories: &[PathBuf],
) -> AppResult<ResolvedTool> {
    validate_tool_name(program)?;

    let configured_file_error = configured_file(configuration, program).map(|path| {
        match executable_at(Path::new(path), program) {
            Ok(path) => Ok(ResolvedTool {
                path,
                source: ToolSource::Configured,
            }),
            Err(error) => Err(ApiError::new(
                "configured_tool_unavailable",
                format!(
                    "The configured {program} executable is unavailable: {}",
                    error.message
                ),
            )),
        }
    });
    if let Some(Ok(resolved)) = configured_file_error.as_ref() {
        return Ok(resolved.clone());
    }

    let mut configured_directories = Vec::new();
    if let Some(path) = configuration.managed_tools_path.as_deref() {
        configured_directories.push(PathBuf::from(path));
    }
    if is_ios_tool(program) {
        if let Some(path) = configuration.ios_tools_path.as_deref() {
            configured_directories.push(PathBuf::from(path));
        }
    }
    if let Some(path) = find_in_directories(&configured_directories, program) {
        return Ok(ResolvedTool {
            path,
            source: ToolSource::Configured,
        });
    }

    let bundled_directories = bundled_search_directories(bundled_roots);
    if let Some(path) = find_in_directories(&bundled_directories, program) {
        return Ok(ResolvedTool {
            path,
            source: ToolSource::Bundled,
        });
    }

    // An upgrade from the preview may leave a now-missing explicit path in
    // toolchain.json. A reviewed bundled copy is a safe recovery path, but do
    // not silently substitute an arbitrary SDK/PATH tool for that selection.
    if let Some(Err(error)) = configured_file_error {
        return Err(error);
    }

    let sdk_directories = android_sdk_directories(program, sdk_roots);
    if let Some(path) = find_in_directories(&sdk_directories, program) {
        return Ok(ResolvedTool {
            path,
            source: ToolSource::Sdk,
        });
    }

    if let Some(path) = find_in_directories(path_directories, program) {
        return Ok(ResolvedTool {
            path,
            source: ToolSource::Path,
        });
    }

    Err(ApiError::new(
        "tool_not_found",
        format!(
            "Unable to find {program} in configured, bundled, Android SDK, or system PATH locations"
        ),
    ))
}

fn configured_file<'a>(
    configuration: &'a ToolchainConfiguration,
    program: &str,
) -> Option<&'a str> {
    match program {
        "adb" => configuration.adb_path.as_deref(),
        "scrcpy" => configuration.scrcpy_path.as_deref(),
        "frida" => configuration.frida_path.as_deref(),
        _ => None,
    }
}

fn bundled_search_directories(roots: &[PathBuf]) -> Vec<PathBuf> {
    let target = bundled_target_directory();
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    roots
        .iter()
        .flat_map(|root| {
            [
                root.join(&target),
                root.join(os).join(arch),
                root.join("common"),
                root.clone(),
            ]
        })
        .collect()
}

fn bundled_target_directory() -> String {
    format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
}

fn android_sdk_roots() -> Vec<PathBuf> {
    let mut roots = ["ANDROID_HOME", "ANDROID_SDK_ROOT"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .collect::<Vec<_>>();

    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Library/Android/sdk"));
    }
    #[cfg(target_os = "linux")]
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Android/Sdk"));
    }
    #[cfg(windows)]
    if let Some(local_data) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local_data).join("Android/Sdk"));
    }
    roots.retain(|path| path.is_absolute());
    deduplicate_paths(&mut roots);
    roots
}

fn android_sdk_directories(program: &str, roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut directories = Vec::new();
    for root in roots {
        match program {
            "adb" => directories.push(root.join("platform-tools")),
            "aapt2" => {
                directories.extend(versioned_subdirectories(&root.join("build-tools")));
            }
            "apkanalyzer" => {
                let command_line_tools = root.join("cmdline-tools");
                directories.push(command_line_tools.join("latest/bin"));
                directories.extend(
                    versioned_subdirectories(&command_line_tools)
                        .into_iter()
                        .map(|path| path.join("bin")),
                );
                directories.push(root.join("tools/bin"));
            }
            _ => {}
        }
    }
    directories
}

fn versioned_subdirectories(root: &Path) -> Vec<PathBuf> {
    let mut paths = fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir() && path.file_name().is_some_and(|name| name != "latest"))
        .collect::<Vec<_>>();
    paths.sort_by_key(|path| Reverse(version_path_key(path)));
    paths
}

fn version_path_key(path: &Path) -> Vec<u64> {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .split(|ch: char| !ch.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse().ok())
        .collect()
}

fn system_path_directories(program: &str) -> Vec<PathBuf> {
    let is_open_ssh = matches!(program, "ssh" | "scp");
    let mut directories = Vec::new();

    // If a developer explicitly removes the bundled Mobius helper, prefer an
    // operating-system OpenSSH fallback over an unrelated executable which
    // happens to appear earlier in the GUI process PATH.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if is_open_ssh {
        directories.push(PathBuf::from("/usr/bin"));
    }
    #[cfg(windows)]
    if is_open_ssh {
        if let Some(windows_dir) = std::env::var_os("WINDIR") {
            directories.push(PathBuf::from(windows_dir).join("System32/OpenSSH"));
        }
    }

    directories.extend(
        std::env::var_os("PATH")
            .into_iter()
            .flat_map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
            .filter(|directory| directory.is_absolute())
            .collect::<Vec<_>>(),
    );
    if program == "hdc" {
        directories.extend(harmony_sdk_directories());
    }
    #[cfg(target_os = "macos")]
    {
        directories.extend([
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/local/bin"),
            PathBuf::from("/usr/bin"),
        ]);
        // macOS GUI apps launched from Finder inherit a minimal PATH that omits
        // Homebrew, pyenv, pipx, uv, conda, and user Python script locations
        // where frida/objection/drozer/hdc are commonly installed.
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            directories.extend([
                home.join(".local/bin"),
                home.join(".pyenv/shims"),
                home.join(".cargo/bin"),
                home.join("miniconda3/bin"),
                home.join("anaconda3/bin"),
                home.join("miniforge3/bin"),
            ]);
            for version_dir in versioned_subdirectories(&home.join("Library/Python")) {
                directories.push(version_dir.join("bin"));
            }
        }
        for version_dir in
            versioned_subdirectories(Path::new("/Library/Frameworks/Python.framework/Versions"))
        {
            directories.push(version_dir.join("bin"));
        }
    }
    #[cfg(target_os = "linux")]
    {
        directories.extend([
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/snap/bin"),
        ]);
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            directories.extend([
                home.join(".local/bin"),
                home.join(".pyenv/shims"),
                home.join(".cargo/bin"),
            ]);
        }
    }
    #[cfg(windows)]
    {
        if !is_open_ssh {
            if let Some(windows_dir) = std::env::var_os("WINDIR") {
                directories.push(PathBuf::from(windows_dir).join("System32/OpenSSH"));
            }
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let profile = PathBuf::from(profile);
            directories.extend([
                profile.join(".local").join("bin"),
                profile.join("scoop").join("shims"),
                profile.join(".cargo").join("bin"),
            ]);
        }
        if let Some(local_data) = std::env::var_os("LOCALAPPDATA") {
            let python_root = PathBuf::from(local_data).join("Programs").join("Python");
            for py_dir in versioned_subdirectories(&python_root) {
                directories.push(py_dir.join("Scripts"));
                directories.push(py_dir);
            }
        }
        if let Some(roaming_data) = std::env::var_os("APPDATA") {
            let python_root = PathBuf::from(roaming_data).join("Python");
            for py_dir in versioned_subdirectories(&python_root) {
                directories.push(py_dir.join("Scripts"));
            }
        }
    }
    deduplicate_paths(&mut directories);
    directories
}

fn harmony_sdk_directories() -> Vec<PathBuf> {
    let mut roots = [
        "HDC_HOME",
        "DEVECO_SDK_HOME",
        "OHOS_SDK_HOME",
        "HOS_SDK_HOME",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .map(PathBuf::from)
    .filter(|path| path.is_absolute())
    .collect::<Vec<_>>();

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            roots.push(home.join("Library/OpenHarmony/Sdk"));
            roots.push(home.join("Library/Huawei/Sdk"));
        }
        roots.push(PathBuf::from(
            "/Applications/DevEco-Studio.app/Contents/sdk",
        ));
    }
    #[cfg(target_os = "linux")]
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        roots.push(home.join("OpenHarmony/Sdk"));
        roots.push(home.join("Huawei/Sdk"));
    }
    #[cfg(windows)]
    {
        if let Some(local_data) = std::env::var_os("LOCALAPPDATA") {
            let local_data = PathBuf::from(local_data);
            roots.push(local_data.join("OpenHarmony").join("Sdk"));
            roots.push(local_data.join("Huawei").join("Sdk"));
        }
        if let Some(program_files) = std::env::var_os("ProgramFiles") {
            roots.push(
                PathBuf::from(program_files)
                    .join("Huawei")
                    .join("DevEco Studio")
                    .join("sdk"),
            );
        }
    }

    let mut directories = Vec::new();
    for root in roots {
        directories.push(root.clone());
        directories.push(root.join("toolchains"));
        directories.push(root.join("openharmony").join("toolchains"));
        directories.push(root.join("default").join("openharmony").join("toolchains"));
        for version_dir in versioned_subdirectories(&root) {
            directories.push(version_dir.join("toolchains"));
        }
        for version_dir in versioned_subdirectories(&root.join("openharmony")) {
            directories.push(version_dir.join("toolchains"));
        }
    }
    deduplicate_paths(&mut directories);
    directories
}

fn find_in_directories(directories: &[PathBuf], program: &str) -> Option<PathBuf> {
    directories
        .iter()
        .flat_map(|directory| tool_candidates(directory, program))
        .find_map(|candidate| executable_at(&candidate, program).ok())
}

fn executable_at(path: &Path, program: &str) -> AppResult<PathBuf> {
    if !path.is_absolute() {
        return Err(ApiError::new(
            "unsafe_tool_path",
            format!("The {program} path must be absolute"),
        ));
    }
    let canonical = path.canonicalize().map_err(|error| {
        ApiError::new(
            "tool_path_error",
            format!("Unable to resolve {program}: {error}"),
        )
    })?;
    let metadata = canonical.metadata().map_err(|error| {
        ApiError::new(
            "tool_path_error",
            format!("Unable to inspect {program}: {error}"),
        )
    })?;
    if !metadata.file_type().is_file() {
        return Err(ApiError::new(
            "tool_path_error",
            format!("The resolved {program} path is not a regular file"),
        ));
    }
    reject_unsafe_windows_path(&canonical, program)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(ApiError::new(
                "tool_not_executable",
                format!("Resolved {program} file is not executable"),
            ));
        }
    }
    Ok(canonical)
}

fn normalize_configuration(
    configuration: ToolchainConfiguration,
) -> AppResult<ToolchainConfiguration> {
    Ok(ToolchainConfiguration {
        adb_path: normalize_file(configuration.adb_path, "adbPath")?,
        scrcpy_path: normalize_file(configuration.scrcpy_path, "scrcpyPath")?,
        frida_path: normalize_file(configuration.frida_path, "fridaPath")?,
        ios_tools_path: normalize_directory(configuration.ios_tools_path, "iosToolsPath")?,
        managed_tools_path: normalize_directory(
            configuration.managed_tools_path,
            "managedToolsPath",
        )?,
    })
}

fn normalize_file(value: Option<String>, field: &str) -> AppResult<Option<String>> {
    let Some(value) = non_empty(value) else {
        return Ok(None);
    };
    let path = PathBuf::from(&value);
    let canonical = executable_at(&path, field)?;
    canonical
        .into_os_string()
        .into_string()
        .map(Some)
        .map_err(|_| {
            ApiError::new(
                "invalid_tool_path",
                format!("{field} must be representable as UTF-8"),
            )
        })
}

fn normalize_directory(value: Option<String>, field: &str) -> AppResult<Option<String>> {
    let Some(value) = non_empty(value) else {
        return Ok(None);
    };
    let path = PathBuf::from(&value);
    if !path.is_absolute() {
        return Err(ApiError::new(
            "invalid_tool_directory",
            format!("{field} must be an absolute directory"),
        ));
    }
    let canonical = path.canonicalize().map_err(|error| {
        ApiError::new(
            "invalid_tool_directory",
            format!("Unable to resolve {field}: {error}"),
        )
    })?;
    if !canonical
        .metadata()
        .map(|metadata| metadata.file_type().is_dir())
        .unwrap_or(false)
    {
        return Err(ApiError::new(
            "invalid_tool_directory",
            format!("{field} is not a directory"),
        ));
    }
    reject_unsafe_windows_path(&canonical, field)?;
    canonical
        .into_os_string()
        .into_string()
        .map(Some)
        .map_err(|_| {
            ApiError::new(
                "invalid_tool_directory",
                format!("{field} must be representable as UTF-8"),
            )
        })
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn persist_configuration(path: &Path, configuration: &ToolchainConfiguration) -> AppResult<()> {
    let parent = path.parent().ok_or_else(|| {
        ApiError::new(
            "toolchain_config_error",
            "Toolchain configuration path has no parent directory",
        )
    })?;
    fs::create_dir_all(parent).map_err(|error| {
        ApiError::new(
            "toolchain_config_error",
            format!("Unable to create the configuration directory: {error}"),
        )
    })?;
    let temporary = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(configuration).map_err(|error| {
        ApiError::new(
            "toolchain_config_error",
            format!("Unable to serialize toolchain configuration: {error}"),
        )
    })?;
    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        #[cfg(windows)]
        if path.exists() {
            fs::remove_file(path)?;
        }
        fs::rename(&temporary, path)
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary);
        return Err(ApiError::new(
            "toolchain_config_error",
            format!("Unable to save toolchain configuration: {error}"),
        ));
    }
    Ok(())
}

fn load_configuration(path: &Path) -> Option<ToolchainConfiguration> {
    if !path.is_file() {
        return None;
    }
    let configuration = match fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<ToolchainConfiguration>(&bytes).ok())
    {
        Some(configuration) => configuration,
        None => {
            eprintln!("Mobius toolchain: ignoring an unreadable configuration file");
            return None;
        }
    };
    match normalize_configuration(configuration) {
        Ok(configuration) => Some(configuration),
        Err(error) => {
            eprintln!(
                "Mobius toolchain: ignoring an invalid persisted configuration: {}",
                error.message
            );
            None
        }
    }
}

fn validate_tool_name(program: &str) -> AppResult<()> {
    if program.is_empty()
        || !program
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        return Err(ApiError::new(
            "invalid_tool_name",
            "External tool name contains unsupported characters",
        ));
    }
    Ok(())
}

fn is_ios_tool(program: &str) -> bool {
    matches!(
        program,
        "ios"
            | "idevice_id"
            | "ideviceinfo"
            | "idevicepair"
            | "ideviceinstaller"
            | "idevicescreenshot"
            | "idevicesyslog"
            | "iproxy"
            | "ssh"
            | "scp"
    )
}

fn tool_candidates(directory: &Path, program: &str) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut candidates = vec![
            directory.join(format!("{program}.exe")),
            directory.join(format!("{program}.com")),
        ];
        if program == "diec" {
            candidates.push(directory.join("die").join("diec.exe"));
        }
        candidates
    }
    #[cfg(not(windows))]
    {
        let mut candidates = vec![directory.join(program)];
        if program == "diec" {
            candidates.push(directory.join("die").join("diec"));
        }
        candidates
    }
}

fn deduplicate_paths(paths: &mut Vec<PathBuf>) {
    let mut seen = HashSet::new();
    paths.retain(|path| seen.insert(path.clone()));
}

#[cfg(windows)]
fn reject_unsafe_windows_path(path: &Path, label: &str) -> AppResult<()> {
    if windows_path_uses_unsafe_namespace(&path.to_string_lossy()) {
        return Err(ApiError::new(
            "unsafe_tool_path",
            format!(
                "Refusing to use {label} from a network share or unsupported Windows path namespace"
            ),
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn reject_unsafe_windows_path(_path: &Path, _label: &str) -> AppResult<()> {
    Ok(())
}

/// Windows canonicalization represents an ordinary local path as
/// `\\?\C:\tools\adb.exe`. Accept that verbatim drive form without also
/// accepting UNC shares, device paths, volume GUIDs, or drive-relative paths.
#[cfg(any(windows, test))]
fn windows_path_uses_unsafe_namespace(value: &str) -> bool {
    let normalized = value.replace('/', r"\");
    let Some(verbatim) = normalized.strip_prefix(r"\\?\") else {
        return normalized.starts_with(r"\\");
    };
    let bytes = verbatim.as_bytes();
    !(bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\')
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    struct TempTree(PathBuf);

    impl TempTree {
        fn new() -> Self {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock must be after epoch")
                .as_nanos();
            let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "mobius-toolchain-test-{}-{timestamp}-{sequence}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("temporary test directory must be created");
            Self(path)
        }

        fn directory(&self, relative: &str) -> PathBuf {
            let path = self.0.join(relative);
            fs::create_dir_all(&path).expect("test directory must be created");
            path
        }

        fn executable(&self, relative_dir: &str, program: &str) -> PathBuf {
            let directory = self.directory(relative_dir);
            let path = tool_candidates(&directory, program)
                .into_iter()
                .next()
                .expect("platform must have a tool candidate");
            fs::write(&path, b"test executable").expect("test executable must be created");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = fs::metadata(&path)
                    .expect("test executable metadata must exist")
                    .permissions();
                permissions.set_mode(0o755);
                fs::set_permissions(&path, permissions)
                    .expect("test executable must be executable");
            }
            path.canonicalize().expect("test path must canonicalize")
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exact_configured_file_wins() {
        let tree = TempTree::new();
        let configured = tree.executable("configured", "custom-adb");
        let _path_copy = tree.executable("path", "adb");
        let configuration = ToolchainConfiguration {
            adb_path: Some(configured.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let resolved =
            resolve_tool_from_sources("adb", &configuration, &[], &[], &[tree.0.join("path")])
                .expect("configured adb should resolve");
        assert_eq!(resolved.path, configured);
        assert_eq!(resolved.source, ToolSource::Configured);
    }

    #[test]
    fn configured_directory_precedes_bundled_sdk_and_path() {
        let tree = TempTree::new();
        let configured = tree.executable("managed", "adb");
        let target = bundled_target_directory();
        let _bundled = tree.executable(&format!("bundled/{target}"), "adb");
        let _sdk = tree.executable("sdk/platform-tools", "adb");
        let _path = tree.executable("path", "adb");
        let configuration = ToolchainConfiguration {
            managed_tools_path: Some(tree.0.join("managed").to_string_lossy().into_owned()),
            ..Default::default()
        };
        let resolved = resolve_tool_from_sources(
            "adb",
            &configuration,
            &[tree.0.join("bundled")],
            &[tree.0.join("sdk")],
            &[tree.0.join("path")],
        )
        .expect("managed adb should resolve");
        assert_eq!(resolved.path, configured);
        assert_eq!(resolved.source, ToolSource::Configured);
    }

    #[test]
    fn bundled_die_cli_resolves_from_reviewed_nested_directory() {
        let tree = TempTree::new();
        let target = bundled_target_directory();
        let expected = tree.executable(&format!("bundled/{target}/die"), "diec");
        let resolved = resolve_bundled_tool_from_roots("diec", &[tree.0.join("bundled")])
            .expect("nested bundled diec should resolve");
        assert_eq!(resolved.path, expected);
        assert_eq!(resolved.source, ToolSource::Bundled);
    }

    #[test]
    fn bundled_die_database_requires_complete_apk_and_dex_catalogs() {
        let tree = TempTree::new();
        let die = tree.directory("die");
        let executable = die.join("diec");
        fs::write(&executable, b"test executable").expect("test executable must be created");
        let database = die.join("db");
        fs::create_dir_all(database.join("APK")).expect("APK catalog must be created");
        fs::create_dir_all(database.join("DEX")).expect("DEX catalog must be created");
        for relative in [
            "info.ini",
            "APK/_init",
            "APK/_APK.0.sg",
            "DEX/_init",
            "DEX/_DEX.0.sg",
        ] {
            fs::write(database.join(relative), b"signature data")
                .expect("signature sentinel must be created");
        }
        for index in 0..50 {
            fs::write(
                database.join("APK").join(format!("rule-{index}.sg")),
                b"rule",
            )
            .expect("APK rule must be created");
        }
        for index in 0..27 {
            fs::write(
                database.join("DEX").join(format!("rule-{index}.sg")),
                b"rule",
            )
            .expect("DEX rule must be created");
        }
        let other = database.join("Other");
        fs::create_dir(&other).expect("other catalog must be created");
        for index in 0..1_965 {
            fs::write(other.join(format!("entry-{index}")), b"data")
                .expect("database entry must be created");
        }

        assert_eq!(
            validate_bundled_die_database(&executable).expect("complete database must validate"),
            database
        );
        fs::remove_file(database.join("DEX/_init")).expect("test sentinel must be removed");
        assert_eq!(
            validate_bundled_die_database(&executable)
                .expect_err("partial database must be rejected")
                .code,
            "bundled_die_database_incomplete"
        );
    }

    #[test]
    fn bundled_only_lookup_ignores_a_configured_ios_shadow() {
        let tree = TempTree::new();
        let configured = tree.executable("configured-ios", "ios");
        let target = bundled_target_directory();
        let bundled = tree.executable(&format!("bundled/{target}"), "ios");
        let configuration = ToolchainConfiguration {
            ios_tools_path: Some(tree.0.join("configured-ios").to_string_lossy().into_owned()),
            ..Default::default()
        };

        let ordinary =
            resolve_tool_from_sources("ios", &configuration, &[tree.0.join("bundled")], &[], &[])
                .expect("ordinary iOS commands should honor explicit configuration");
        assert_eq!(ordinary.path, configured);
        assert_eq!(ordinary.source, ToolSource::Configured);

        let safe = resolve_bundled_tool_from_roots("ios", &[tree.0.join("bundled")])
            .expect("security-sensitive forwarding should use the bundled copy");
        assert_eq!(safe.path, bundled);
        assert_eq!(safe.source, ToolSource::Bundled);
    }

    #[test]
    fn bundled_precedes_android_sdk_and_path() {
        let tree = TempTree::new();
        let target = bundled_target_directory();
        let bundled = tree.executable(&format!("bundled/{target}"), "adb");
        let _sdk = tree.executable("sdk/platform-tools", "adb");
        let _path = tree.executable("path", "adb");
        let resolved = resolve_tool_from_sources(
            "adb",
            &ToolchainConfiguration::default(),
            &[tree.0.join("bundled")],
            &[tree.0.join("sdk")],
            &[tree.0.join("path")],
        )
        .expect("bundled adb should resolve");
        assert_eq!(resolved.path, bundled);
        assert_eq!(resolved.source, ToolSource::Bundled);
    }

    #[test]
    fn android_sdk_precedes_path() {
        let tree = TempTree::new();
        let sdk = tree.executable("sdk/platform-tools", "adb");
        let _path = tree.executable("path", "adb");
        let resolved = resolve_tool_from_sources(
            "adb",
            &ToolchainConfiguration::default(),
            &[],
            &[tree.0.join("sdk")],
            &[tree.0.join("path")],
        )
        .expect("SDK adb should resolve");
        assert_eq!(resolved.path, sdk);
        assert_eq!(resolved.source, ToolSource::Sdk);
    }

    #[test]
    fn path_is_the_final_fallback() {
        let tree = TempTree::new();
        let path_tool = tree.executable("path", "scrcpy");
        let resolved = resolve_tool_from_sources(
            "scrcpy",
            &ToolchainConfiguration::default(),
            &[],
            &[],
            &[tree.0.join("path")],
        )
        .expect("PATH scrcpy should resolve");
        assert_eq!(resolved.path, path_tool);
        assert_eq!(resolved.source, ToolSource::Path);
    }

    #[test]
    fn stale_exact_configuration_does_not_silently_fall_back() {
        let tree = TempTree::new();
        let _path_copy = tree.executable("path", "adb");
        let configuration = ToolchainConfiguration {
            adb_path: Some(
                tree.0
                    .join("configured/missing-adb")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ..Default::default()
        };
        let error =
            resolve_tool_from_sources("adb", &configuration, &[], &[], &[tree.0.join("path")])
                .expect_err("a stale exact selection must fail closed");
        assert_eq!(error.code, "configured_tool_unavailable");
    }

    #[test]
    fn bundled_copy_recovers_a_stale_exact_configuration() {
        let tree = TempTree::new();
        let target = bundled_target_directory();
        let bundled = tree.executable(&format!("bundled/{target}"), "adb");
        let configuration = ToolchainConfiguration {
            adb_path: Some(
                tree.0
                    .join("configured/missing-adb")
                    .to_string_lossy()
                    .into_owned(),
            ),
            ..Default::default()
        };
        let resolved =
            resolve_tool_from_sources("adb", &configuration, &[tree.0.join("bundled")], &[], &[])
                .expect("reviewed bundled adb should recover a stale preview path");
        assert_eq!(resolved.path, bundled);
        assert_eq!(resolved.source, ToolSource::Bundled);
    }

    #[test]
    fn relative_configuration_is_rejected() {
        let error = normalize_configuration(ToolchainConfiguration {
            adb_path: Some("relative/adb".into()),
            ..Default::default()
        })
        .expect_err("relative executable path must be rejected");
        assert_eq!(error.code, "unsafe_tool_path");

        let error = normalize_configuration(ToolchainConfiguration {
            managed_tools_path: Some("relative/tools".into()),
            ..Default::default()
        })
        .expect_err("relative tools directory must be rejected");
        assert_eq!(error.code, "invalid_tool_directory");
    }

    #[test]
    fn windows_path_classifier_distinguishes_local_verbatim_paths_from_unc() {
        for local in [
            r"C:\tools\adb.exe",
            r"\\?\C:\tools\adb.exe",
            r"\\?\z:\managed tools\scrcpy.exe",
        ] {
            assert!(
                !windows_path_uses_unsafe_namespace(local),
                "local Windows path was rejected: {local}"
            );
        }

        for unsafe_path in [
            r"\\server\share\adb.exe",
            r"//server/share/adb.exe",
            r"\\?\UNC\server\share\adb.exe",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\adb.exe",
            r"\\?\C:relative\adb.exe",
        ] {
            assert!(
                windows_path_uses_unsafe_namespace(unsafe_path),
                "unsafe Windows namespace was accepted: {unsafe_path}"
            );
        }
    }

    #[test]
    fn unsafe_tool_name_is_rejected() {
        let error =
            resolve_tool_from_sources("../adb", &ToolchainConfiguration::default(), &[], &[], &[])
                .expect_err("unsafe tool name must be rejected");
        assert_eq!(error.code, "invalid_tool_name");
    }
}
