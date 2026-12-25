//! Signed runtime catalog and desktop-entry registry loading and parsing.
//!
//! - **Owner:** `runtime-control` owns read-only parsing and process-local caching of signed startup, desktop, launch, and environment registries.
//! - **Boundary:** Registry TSV lines, `.desktop` files, and external app manifests are untrusted text until field, scope, and template checks succeed.
//! - **Lifecycle:** Installed `/system/registry/system/*` paths are read once into `OnceLock` caches; staging/test callers may pass private paths directly.
//! - **Concurrency:** Immutable `OnceLock` publication after parsing; no mutable shared state is exposed.
//! - **Failure:** Malformed lines, unknown placeholders, or invalid init-scope templates fail closed with `io::ErrorKind::InvalidData` or omit invalid entries.
//! - **Forbidden:** No implicit placeholder resolution, no write-back to signed registry paths, and no silent caching of arbitrary caller paths.
//! - **Evidence:** `runtime-control` unit tests and `env_registry_tests`.

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

pub use rustos_user_abi::application_request::ApplicationRequest;

use crate::config_snapshot::{self, read_config_snapshot};

const DEFAULT_WEIGHT_MICROS: u64 = 100;

pub const DEFAULT_APPLICATIONS_DIR: &str = "/usr/share/applications";
pub const DEFAULT_STARTUP_REGISTRY_PATH: &str = "/system/registry/system/startup-programs.tsv";
pub const DEFAULT_DESKTOP_REGISTRY_PATH: &str = "/system/registry/system/desktop-programs.tsv";
pub const DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH: &str =
    "/system/registry/system/runtime-launch-programs.tsv";
pub const DEFAULT_RUNTIME_ENV_REGISTRY_PATH: &str = "/system/registry/system/runtime-env.tsv";

static STARTUP_REGISTRY_CACHE: OnceLock<Vec<StartupEntry>> = OnceLock::new();
static DESKTOP_REGISTRY_CACHE: OnceLock<Vec<DesktopProgramEntry>> = OnceLock::new();
static RUNTIME_LAUNCH_REGISTRY_CACHE: OnceLock<Vec<DesktopProgramEntry>> = OnceLock::new();
static RUNTIME_ENV_REGISTRY_CACHE: OnceLock<Vec<RuntimeEnvEntry>> = OnceLock::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum StartupMode {
    None,
    Init,
    Session,
    Desktop,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct StartupEntry {
    pub package_id: String,
    pub mode: StartupMode,
    pub desktop_file_id: String,
    pub display_name: String,
    pub exec: String,
    pub runtime_deps: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DesktopProgramEntry {
    pub package_id: String,
    pub desktop_file_id: String,
    pub display_name: String,
    pub exec: String,
    pub startup: StartupMode,
    pub terminal: bool,
    pub autostart_enabled: bool,
    pub weight_micros: u64,
    pub logical_admin: bool,
    pub console_hosted: bool,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub runtime_deps: Vec<String>,
    pub hidden: bool,
    pub no_display: bool,
    /// What the package requested for its application Job; all zero means the
    /// loader's derived defaults. Carried as written: the registry knows no
    /// machine capacity, so only loaderd (which observes it at launch) can grant
    /// or refuse the request.
    pub application_request: ApplicationRequest,
}

impl DesktopProgramEntry {
    /// The exact signed runtime catalog rule for automatic launch custody.
    /// Desktop/session startup is explicit. An ordinary menu entry only
    /// belongs to the automatic policy when it is visible and opts in.
    pub fn runtime_owns_automatic_launch(&self) -> bool {
        matches!(self.startup, StartupMode::Session | StartupMode::Desktop)
            || (self.autostart_enabled && !self.hidden && !self.no_display)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeEnvScope {
    Init,
    Runtime,
}

impl RuntimeEnvScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Runtime => "runtime",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct RuntimeEnvEntry {
    scope: String,
    key: String,
    value: String,
}

/// Read the typed startup registry. The installed path is signed and cached;
/// staging may pass its private output path to validate the same wire.
pub fn load_startup_entries(path: &str) -> Result<Vec<StartupEntry>, std::io::Error> {
    if path == DEFAULT_STARTUP_REGISTRY_PATH {
        cached_startup_registry_entries()
    } else {
        load_startup_registry_entries(path)
    }
}

pub fn load_desktop_program_entries(
    path: &str,
) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    if path == DEFAULT_APPLICATIONS_DIR {
        return cached_desktop_registry_entries();
    }
    load_desktop_entries(path)
}

pub fn load_runtime_launch_program_entries(
    path: &str,
) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    let mut entries = if path == DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH {
        cached_runtime_launch_registry_entries()?
    } else {
        read_desktop_registry_snapshot(path)?
    };
    entries.retain(|entry| {
        entry.startup != StartupMode::None || (entry.autostart_enabled && !entry.hidden)
    });
    Ok(entries)
}

/// Loads the default environment of `scope` as `KEY=VALUE` strings whose
/// values are still templates for the `runtime` scope (see
/// `validate_runtime_env_template`); the caller that owns the launch resolves
/// them. `init` values are literal.
pub fn load_runtime_default_env(
    path: &str,
    scope: RuntimeEnvScope,
) -> Result<Vec<String>, std::io::Error> {
    let entries = if path == DEFAULT_RUNTIME_ENV_REGISTRY_PATH {
        cached_runtime_env_registry_entries()?
    } else {
        load_runtime_env_registry_entries(path)?
    };
    Ok(entries
        .into_iter()
        .filter(|entry| entry.scope == scope.as_str())
        .map(|entry| format!("{}={}", entry.key, entry.value))
        .collect())
}

fn load_desktop_entries(path: &str) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    let read_dir = fs::read_dir(path)?;
    let mut paths = read_dir
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("desktop"))
        .collect::<Vec<_>>();
    paths.sort();

    let mut entries = Vec::new();
    for path in paths {
        let contents = read_config_snapshot(&path)?;
        if let Some(entry) = parse_desktop_program_entry(&contents, &path) {
            entries.push(entry);
        }
    }

    entries.sort_by(|lhs, rhs| {
        lhs.desktop_file_id
            .cmp(&rhs.desktop_file_id)
            .then_with(|| lhs.display_name.cmp(&rhs.display_name))
    });
    Ok(entries)
}

/// Read a typed catalog file without applying any launch or visibility policy.
pub fn read_desktop_registry_snapshot(path: &str) -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    let contents = read_config_snapshot(path)?;
    let mut entries = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = parse_desktop_registry_entry(line).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid desktop registry entry at line {}", line_number + 1),
            )
        })?;
        entries.push(entry);
    }

    entries.sort_by(|lhs, rhs| {
        lhs.desktop_file_id
            .cmp(&rhs.desktop_file_id)
            .then_with(|| lhs.display_name.cmp(&rhs.display_name))
    });
    Ok(entries)
}

fn load_startup_registry_entries(path: &str) -> Result<Vec<StartupEntry>, std::io::Error> {
    let contents = read_config_snapshot(path)?;
    let mut entries = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = parse_startup_registry_entry(line).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid startup registry entry at line {}", line_number + 1),
            )
        })?;
        entries.push(entry);
    }

    entries.sort_by(|lhs, rhs| {
        lhs.mode
            .cmp(&rhs.mode)
            .then_with(|| lhs.desktop_file_id.cmp(&rhs.desktop_file_id))
            .then_with(|| lhs.display_name.cmp(&rhs.display_name))
    });
    Ok(entries)
}

fn cached_startup_registry_entries() -> Result<Vec<StartupEntry>, std::io::Error> {
    if let Some(entries) = STARTUP_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = load_startup_registry_entries(DEFAULT_STARTUP_REGISTRY_PATH)?;
    let _ = STARTUP_REGISTRY_CACHE.set(entries);
    STARTUP_REGISTRY_CACHE
        .get()
        .cloned()
        .ok_or_else(|| std::io::Error::other("startup registry cache initialization failed"))
}

fn cached_desktop_registry_entries() -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    if let Some(entries) = DESKTOP_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = read_desktop_registry_snapshot(DEFAULT_DESKTOP_REGISTRY_PATH)?;
    let _ = DESKTOP_REGISTRY_CACHE.set(entries);
    DESKTOP_REGISTRY_CACHE
        .get()
        .cloned()
        .ok_or_else(|| std::io::Error::other("desktop registry cache initialization failed"))
}

fn cached_runtime_launch_registry_entries() -> Result<Vec<DesktopProgramEntry>, std::io::Error> {
    if let Some(entries) = RUNTIME_LAUNCH_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = read_desktop_registry_snapshot(DEFAULT_RUNTIME_LAUNCH_REGISTRY_PATH)?;
    let _ = RUNTIME_LAUNCH_REGISTRY_CACHE.set(entries);
    RUNTIME_LAUNCH_REGISTRY_CACHE
        .get()
        .cloned()
        .ok_or_else(|| std::io::Error::other("runtime launch registry cache initialization failed"))
}

fn cached_runtime_env_registry_entries() -> Result<Vec<RuntimeEnvEntry>, std::io::Error> {
    if let Some(entries) = RUNTIME_ENV_REGISTRY_CACHE.get() {
        return Ok(entries.clone());
    }
    let entries = load_runtime_env_registry_entries(DEFAULT_RUNTIME_ENV_REGISTRY_PATH)?;
    let _ = RUNTIME_ENV_REGISTRY_CACHE.set(entries);
    RUNTIME_ENV_REGISTRY_CACHE.get().cloned().ok_or_else(|| {
        std::io::Error::other("runtime environment registry cache initialization failed")
    })
}

fn load_runtime_env_registry_entries(path: &str) -> Result<Vec<RuntimeEnvEntry>, std::io::Error> {
    let contents = read_config_snapshot(path)?;
    let mut entries = Vec::new();

    for (line_number, line) in contents.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = parse_runtime_env_registry_entry(line).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "invalid runtime environment registry entry at line {}",
                    line_number + 1
                ),
            )
        })?;
        validate_runtime_env_template(&entry).map_err(|reason| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "invalid runtime environment registry entry at line {}: {reason}",
                    line_number + 1
                ),
            )
        })?;
        entries.push(entry);
    }

    entries.sort();
    Ok(entries)
}

/// Registry values are templates (`session-profile` grammar), resolved per
/// launch by runtimed. A value with an unknown placeholder or stray brace is a
/// registry error, never passed through. The `init` scope is consumed by
/// initd, which has no launch profile to resolve against, so it must be literal.
fn validate_runtime_env_template(entry: &RuntimeEnvEntry) -> Result<(), String> {
    let template = session_profile::Template::parse(&entry.value)
        .map_err(|error| format!("key {}: {error}", entry.key))?;
    if entry.scope == RuntimeEnvScope::Init.as_str() && !template.is_literal() {
        return Err(format!("key {}: placeholders are not allowed in the init scope", entry.key));
    }
    Ok(())
}

fn parse_runtime_env_registry_entry(line: &str) -> Option<RuntimeEnvEntry> {
    let scope = registry_field(line, "scope")?;
    let key = registry_field(line, "key")?;
    let value = registry_field(line, "value")?;
    if !config_snapshot::valid_env_key(key) || value.as_bytes().contains(&0) {
        return None;
    }
    Some(RuntimeEnvEntry {
        scope: scope.to_string(),
        key: key.to_string(),
        value: value.to_string(),
    })
}

pub(crate) fn parse_startup_registry_entry(line: &str) -> Option<StartupEntry> {
    let mut exec = None;
    let mut desktop_file_id = None;
    let mut package_id = None;
    let mut display_name = None;
    let mut mode = None;
    let mut deps = None;

    for token in line.split('\t') {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "exec" if exec.is_none() => exec = Some(value),
            "desktop_id" if desktop_file_id.is_none() => desktop_file_id = Some(value),
            "package_id" if package_id.is_none() => package_id = Some(value),
            "display_name" if display_name.is_none() => display_name = Some(value),
            "mode" if mode.is_none() => mode = Some(value),
            "deps" if deps.is_none() => deps = Some(value),
            _ => {}
        }
    }

    let exec = exec?.to_string();
    let desktop_file_id = desktop_file_id?.to_string();
    let package_id = package_id?.to_string();
    let display_name = display_name?.to_string();
    let mode = parse_startup_mode(mode?)?;
    let runtime_deps = parse_registry_deps(deps?);
    if desktop_file_id.is_empty()
        || package_id.is_empty()
        || display_name.is_empty()
        || exec.is_empty()
    {
        return None;
    }

    Some(StartupEntry {
        package_id,
        mode,
        desktop_file_id,
        display_name,
        exec,
        runtime_deps,
    })
}

pub(crate) fn parse_desktop_registry_entry(line: &str) -> Option<DesktopProgramEntry> {
    let mut desktop_file_id = None;
    let mut package_id = None;
    let mut display_name = None;
    let mut exec = None;
    let mut startup = None;
    let mut weight = None;
    let mut logical_admin = None;
    let mut console_hosted = None;
    let mut terminal = None;
    let mut args = None;
    let mut env = None;
    let mut deps = None;
    let mut autostart_enabled = None;
    let mut hidden = None;
    let mut no_display = None;
    let mut request_processes = None;
    let mut request_threads = None;
    let mut request_memory_pages = None;

    for token in line.split('\t') {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        match key {
            "desktop_id" if desktop_file_id.is_none() => desktop_file_id = Some(value),
            "package_id" if package_id.is_none() => package_id = Some(value),
            "display_name" if display_name.is_none() => display_name = Some(value),
            "exec" if exec.is_none() => exec = Some(value),
            "startup" if startup.is_none() => startup = Some(value),
            "weight" if weight.is_none() => weight = Some(value),
            "logical_admin" if logical_admin.is_none() => logical_admin = Some(value),
            "console_hosted" if console_hosted.is_none() => console_hosted = Some(value),
            "terminal" if terminal.is_none() => terminal = Some(value),
            "args" if args.is_none() => args = Some(value),
            "env" if env.is_none() => env = Some(value),
            "deps" if deps.is_none() => deps = Some(value),
            "autostart_enabled" if autostart_enabled.is_none() => autostart_enabled = Some(value),
            "hidden" if hidden.is_none() => hidden = Some(value),
            "no_display" if no_display.is_none() => no_display = Some(value),
            "request_processes" if request_processes.is_none() => request_processes = Some(value),
            "request_threads" if request_threads.is_none() => request_threads = Some(value),
            "request_memory_pages" if request_memory_pages.is_none() => {
                request_memory_pages = Some(value)
            }
            _ => {}
        }
    }

    let desktop_file_id = desktop_file_id?.to_string();
    let package_id = package_id?.to_string();
    let display_name = display_name?.to_string();
    let exec = exec?.to_string();
    let startup = parse_startup_mode(startup?)?;
    let weight_micros = weight?.parse().ok()?;
    let logical_admin = parse_registry_bool(logical_admin?)?;
    let console_hosted = parse_registry_bool(console_hosted?)?;
    let terminal = parse_registry_bool(terminal?)?;
    let args = parse_registry_list(args?);
    let env = parse_registry_list(env?);
    let runtime_deps = parse_registry_deps(deps?);
    let autostart_enabled = parse_registry_bool(autostart_enabled?)?;
    let hidden = parse_registry_bool(hidden?)?;
    let no_display = parse_registry_bool(no_display?)?;
    // The registry encodes "not requested" as `0`; the fields are mandatory like
    // every other policy field so a truncated line cannot read as "defaults".
    let application_request = ApplicationRequest {
        processes: request_processes?.parse().ok()?,
        threads: request_threads?.parse().ok()?,
        memory_pages_per_process: request_memory_pages?.parse().ok()?,
    };
    if desktop_file_id.is_empty()
        || package_id.is_empty()
        || display_name.is_empty()
        || exec.is_empty()
    {
        return None;
    }

    Some(DesktopProgramEntry {
        package_id,
        desktop_file_id,
        display_name,
        exec,
        startup,
        terminal,
        autostart_enabled,
        weight_micros,
        logical_admin,
        console_hosted,
        args,
        env,
        runtime_deps,
        hidden,
        no_display,
        application_request,
    })
}

pub(crate) fn parse_desktop_program_entry(
    contents: &str,
    path: &Path,
) -> Option<DesktopProgramEntry> {
    let mut in_desktop_entry = false;
    let mut entry_type = None::<&str>;
    let mut hidden = false;
    let mut no_display = false;
    let mut enabled = true;
    let mut only_show_in = None::<&str>;
    let mut not_show_in = None::<&str>;
    let mut display_name = None::<String>;
    let mut exec_tokens = Vec::<String>::new();
    let mut terminal = false;
    let mut startup = StartupMode::None;
    let mut weight_micros = DEFAULT_WEIGHT_MICROS;
    let mut logical_admin = false;
    let mut console_hosted = None::<bool>;
    let mut args = None::<Vec<String>>;
    let mut env = Vec::<String>::new();
    let mut package_id = None::<String>;
    let mut runtime_deps = Vec::<String>::new();
    let mut request_processes = None::<u64>;
    let mut request_threads = None::<u64>;
    let mut request_memory_pages = None::<u64>;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "Type" => entry_type = Some(value),
            "Name" => display_name = Some(value.to_string()),
            "Exec" => exec_tokens = parse_exec_tokens(value),
            "Terminal" => terminal = parse_desktop_bool(value),
            "Hidden" => hidden = parse_desktop_bool(value),
            "NoDisplay" => no_display = parse_desktop_bool(value),
            "X-GNOME-Autostart-enabled" => enabled = parse_desktop_bool(value),
            "OnlyShowIn" => only_show_in = Some(value),
            "NotShowIn" => not_show_in = Some(value),
            "X-RustOS-Startup" => startup = parse_startup_mode(value)?,
            "X-RustOS-WeightMicros" => {
                weight_micros = value.parse().ok().unwrap_or(DEFAULT_WEIGHT_MICROS)
            }
            "X-RustOS-LogicalAdmin" => logical_admin = parse_desktop_bool(value),
            "X-RustOS-ConsoleHosted" => console_hosted = Some(parse_desktop_bool(value)),
            "X-RustOS-Argv" => args = Some(parse_desktop_list(value)),
            "X-RustOS-Env" => env = parse_desktop_list(value),
            "X-RustOS-PackageId" => package_id = Some(value.to_string()),
            "X-RustOS-Deps" => runtime_deps = parse_desktop_deps(value),
            "X-RustOS-RequestProcesses" => request_processes = Some(value.parse().ok()?),
            "X-RustOS-RequestThreads" => request_threads = Some(value.parse().ok()?),
            "X-RustOS-RequestMemoryPagesPerProcess" => {
                request_memory_pages = Some(value.parse().ok()?)
            }
            _ => {}
        }
    }

    if !matches!(entry_type, None | Some("Application")) {
        return None;
    }
    if !desktop_is_visible_to_rustos(only_show_in, not_show_in) {
        return None;
    }
    // Syntax only, as at stage time: a key that is present asks for something,
    // so zero is malformed (omit the key to take the derived default). The
    // entry is dropped as invalid rather than admitted with a different request.
    let application_request =
        ApplicationRequest::new(request_processes, request_threads, request_memory_pages).ok()?;

    let args = match args {
        Some(args) if !args.is_empty() => args,
        _ => exec_tokens.clone(),
    };
    let exec = args
        .first()
        .cloned()
        .or_else(|| exec_tokens.first().cloned())?;
    let desktop_file_id = path.file_name()?.to_str()?.to_string();
    let package_id = package_id.unwrap_or_else(|| fallback_package_id(&desktop_file_id, &exec));
    let display_name =
        display_name.unwrap_or_else(|| fallback_display_name(&desktop_file_id, &exec));

    Some(DesktopProgramEntry {
        package_id,
        desktop_file_id,
        display_name,
        exec,
        startup,
        terminal,
        autostart_enabled: enabled,
        weight_micros,
        logical_admin,
        console_hosted: console_hosted.unwrap_or(terminal),
        args,
        env,
        runtime_deps,
        hidden,
        no_display,
        application_request,
    })
}

fn desktop_is_visible_to_rustos(only_show_in: Option<&str>, not_show_in: Option<&str>) -> bool {
    if let Some(only_show_in) = only_show_in {
        if !desktop_list_contains(only_show_in, "RustOS") {
            return false;
        }
    }
    if let Some(not_show_in) = not_show_in {
        if desktop_list_contains(not_show_in, "RustOS") {
            return false;
        }
    }
    true
}

pub(crate) fn parse_exec_tokens(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote = None::<char>;
    let mut escaped = false;

    for ch in value.trim().chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quote.is_some() => escaped = true,
            '\'' | '"' if quote == Some(ch) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            ch if ch.is_whitespace() && quote.is_none() => {
                push_exec_token(&mut tokens, &mut current);
            }
            _ => current.push(ch),
        }
    }
    push_exec_token(&mut tokens, &mut current);

    tokens
        .into_iter()
        .filter(|token| !token.starts_with('%'))
        .collect()
}

fn push_exec_token(tokens: &mut Vec<String>, current: &mut String) {
    if current.is_empty() {
        return;
    }
    tokens.push(std::mem::take(current));
}

fn parse_startup_mode(value: &str) -> Option<StartupMode> {
    match value {
        "none" => Some(StartupMode::None),
        "init" => Some(StartupMode::Init),
        "session" => Some(StartupMode::Session),
        "desktop" => Some(StartupMode::Desktop),
        _ => None,
    }
}

fn parse_desktop_bool(value: &str) -> bool {
    matches!(value, "1" | "true" | "True" | "yes" | "Yes")
}

fn parse_desktop_list(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split('|')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_desktop_deps(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split(',')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_registry_bool(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn parse_registry_list(value: &str) -> Vec<String> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split('|')
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_registry_deps(value: &str) -> Vec<String> {
    parse_desktop_deps(value)
}

fn registry_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split('\t').find_map(|token| {
        let (candidate, value) = token.split_once('=')?;
        (candidate == key).then_some(value)
    })
}

fn fallback_package_id(desktop_file_id: &str, exec: &str) -> String {
    Path::new(desktop_file_id)
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            Path::new(exec)
                .file_stem()
                .and_then(|value| value.to_str())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or(exec)
        .to_string()
}

fn desktop_list_contains(value: &str, entry: &str) -> bool {
    value
        .split(';')
        .map(str::trim)
        .any(|candidate| !candidate.is_empty() && candidate == entry)
}

fn fallback_display_name(desktop_file_id: &str, exec: &str) -> String {
    Path::new(desktop_file_id)
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .unwrap_or(exec)
        .to_string()
}

