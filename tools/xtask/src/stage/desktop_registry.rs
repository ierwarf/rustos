// SPDX-License-Identifier: MIT
//! Application `.desktop` generation and signed desktop/launch/startup/Windows-DLL registries.
//!
//! - **Owner:** `xtask::stage` owns generation of the signed runtime catalog and registry TSV files.
//! - **Boundary:** Package manifest strings and autostart files are rejected if they contain newlines, tabs, or list separators.
//! - **Lifecycle:** Regenerated during staging before building the early-system closure and boot disk images.
//! - **Concurrency:** Single-threaded staging pass.
//! - **Failure:** Missing startup desktop entries, separator injection, or incomplete automatic-launch coverage fail with `anyhow::Error`.
//! - **Forbidden:** No silently dropping malformed registry fields or skipping catalog coverage verification.
//! - **Evidence:** `tools/xtask/src/stage/tests.rs`.

use anyhow::{Context, anyhow, bail};
use fs_err as fs;
use rustos_user_abi::application_request::ApplicationRequest;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::Result;
use crate::config::Config;
use crate::package_manifest::{
    BuilderKind, DesktopEntrySpec, DesktopLaunchMode, PackageManifest, StartupMode,
};
use crate::util::remove_file_if_exists;
use super::{
    ABI_FUZZ_DESKTOP_ID, ABI_FUZZ_PACKAGE_ID, APPLICATIONS_DIR, DESKTOP_REGISTRY_PATH,
    RUNTIME_LAUNCH_REGISTRY_PATH, STARTUP_REGISTRY_PATH, WINDOWS_DLL_REGISTRY_PATH,
    path_join_unix,
};

pub(super) fn write_application_desktop_files(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
    let applications_dir = config.image_dir.join(APPLICATIONS_DIR);
    fs::create_dir_all(&applications_dir)?;

    for manifest in manifests {
        if !manifest.artifact_path(config).exists()
            || !runtime_launch_enabled_for_manifest(config, manifest)
        {
            continue;
        }

        for (index, entry) in manifest.desktop.entries.iter().enumerate() {
            let desktop_file_id = desktop_file_id(manifest, index);
            let (_image, exec) = entry_runtime_paths(manifest, entry);
            let deps = registry_deps(&manifest.runtime_deps)?;
            let argv = runtime_entry_args(manifest, entry, &exec);
            let desktop_exec_argv = if argv.is_empty() {
                vec![exec.clone()]
            } else {
                argv.clone()
            };
            let content = format!(
                "[Desktop Entry]\nType=Application\nName={name}\nExec={exec_line}\nTerminal={terminal}\nOnlyShowIn=RustOS;\nNoDisplay={no_display}\nX-RustOS-DesktopId={desktop_id}\nX-RustOS-PackageId={package_id}\nX-RustOS-Startup={startup}\nX-RustOS-Deps={deps}\nX-RustOS-WeightMicros={weight}\nX-RustOS-LogicalAdmin={logical_admin}\nX-RustOS-ConsoleHosted={console_hosted}\nX-RustOS-Argv={argv}\nX-RustOS-Env={env}\n{request}",
                name = desktop_value(&entry.display_name)?,
                exec_line = desktop_exec_line(&desktop_exec_argv)?,
                terminal = desktop_bool(entry.console_hosted),
                no_display = desktop_bool(
                    manifest.kind == crate::package_manifest::PackageKind::Service
                        || entry.no_display,
                ),
                desktop_id = desktop_value(&desktop_file_id)?,
                package_id = desktop_value(&manifest.id)?,
                startup = desktop_startup_mode(manifest.startup),
                deps = desktop_value(&deps)?,
                weight = entry.weight_micros,
                logical_admin = desktop_bool(entry.logical_admin),
                console_hosted = desktop_bool(entry.console_hosted),
                argv = desktop_value(&join_registry_list(&argv)?)?,
                env = desktop_value(&join_registry_list(&entry.env)?)?,
                request = desktop_request_lines(&entry_application_request(manifest, entry)?),
            );
            fs::write(applications_dir.join(&desktop_file_id), content)?;
        }
    }

    Ok(())
}

/// The entry's Job request. Syntax was validated with the manifest; the request
/// is carried as written and granted (or refused) by loaderd at launch.
fn entry_application_request(
    manifest: &PackageManifest,
    entry: &crate::package_manifest::DesktopEntrySpec,
) -> Result<ApplicationRequest> {
    entry
        .application_request()
        .with_context(|| format!("package {} desktop entry {:?}", manifest.id, entry.display_name))
}

/// Desktop-file spelling of a request: a key only for a requested dimension, so
/// an absent key means "derived default" and a zero is never written.
fn desktop_request_lines(request: &ApplicationRequest) -> String {
    let mut lines = String::new();
    for (key, value) in [
        ("X-RustOS-RequestProcesses", request.processes),
        ("X-RustOS-RequestThreads", request.threads),
        ("X-RustOS-RequestMemoryPagesPerProcess", request.memory_pages_per_process),
    ] {
        if value != 0 {
            lines.push_str(&format!("{key}={value}\n"));
        }
    }
    lines
}

pub(super) fn write_desktop_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
    let mut lines = Vec::new();
    for manifest in manifests {
        if !runtime_launch_enabled_for_manifest(config, manifest) {
            continue;
        }
        if !manifest.artifact_path(config).exists() {
            continue;
        }
        for (index, entry) in manifest.desktop.entries.iter().enumerate() {
            let desktop_id = desktop_file_id(manifest, index);
            let (image, exec) = entry_runtime_paths(manifest, entry);
            let args = runtime_launch_args(config, manifest, entry, &exec);
            let args = if args.is_empty() {
                String::new()
            } else {
                args.iter()
                    .map(|arg| registry_list_item(arg))
                    .collect::<Result<Vec<_>>>()?
                    .join("|")
            };
            let env = if entry.env.is_empty() {
                String::new()
            } else {
                entry
                    .env
                    .iter()
                    .map(|item| registry_list_item(item))
                    .collect::<Result<Vec<_>>>()?
                    .join("|")
            };
            let launch = match entry.launch {
                DesktopLaunchMode::None => "none",
                DesktopLaunchMode::NewSession => "new-session",
                DesktopLaunchMode::AllSessions => "all-sessions",
            };
            let startup = desktop_startup_mode(manifest.startup);
            let no_display =
                manifest.kind == crate::package_manifest::PackageKind::Service || entry.no_display;
            let autostart_enabled = desktop_autostart_enabled(config, &desktop_id)?;
            let deps = registry_deps(&manifest.runtime_deps)?;
            let request = entry_application_request(manifest, entry)?;
            lines.push(format!(
                "desktop_id={}\tpackage_id={}\tstartup={}\tdisplay_name={}\timage={}\texec={}\tweight={}\tlogical_admin={}\tconsole_hosted={}\tterminal={}\thidden=0\tno_display={}\tautostart_enabled={}\tlaunch={}\tdeps={}\targs={}\tenv={}\trequest_processes={}\trequest_threads={}\trequest_memory_pages={}",
                registry_value(&desktop_id)?,
                registry_value(&manifest.id)?,
                startup,
                registry_value(&entry.display_name)?,
                registry_value(&image)?,
                registry_value(&exec)?,
                entry.weight_micros,
                if entry.logical_admin { 1 } else { 0 },
                if entry.console_hosted { 1 } else { 0 },
                if entry.console_hosted { 1 } else { 0 },
                if no_display { 1 } else { 0 },
                if autostart_enabled { 1 } else { 0 },
                launch,
                deps,
                args,
                env,
                request.processes,
                request.threads,
                request.memory_pages_per_process,
            ));
        }
    }
    write_registry_lines(config.image_dir.join(DESKTOP_REGISTRY_PATH), &lines)
}

pub(super) fn write_runtime_launch_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
    let mut lines = Vec::new();
    for manifest in manifests {
        if !runtime_launch_enabled_for_manifest(config, manifest) {
            continue;
        }
        if !manifest.artifact_path(config).exists() {
            continue;
        }
        for (index, entry) in manifest.desktop.entries.iter().enumerate() {
            let desktop_id = desktop_file_id(manifest, index);
            let autostart_enabled = desktop_autostart_enabled(config, &desktop_id)?;
            let startup_mode = manifest.startup;
            if matches!(startup_mode, StartupMode::None) && !autostart_enabled {
                continue;
            }

            let (image, exec) = entry_runtime_paths(manifest, entry);
            let args = runtime_launch_args(config, manifest, entry, &exec);
            let args = if args.is_empty() {
                String::new()
            } else {
                args.iter()
                    .map(|arg| registry_list_item(arg))
                    .collect::<Result<Vec<_>>>()?
                    .join("|")
            };
            let env = if entry.env.is_empty() {
                String::new()
            } else {
                entry
                    .env
                    .iter()
                    .map(|item| registry_list_item(item))
                    .collect::<Result<Vec<_>>>()?
                    .join("|")
            };
            let launch = match entry.launch {
                DesktopLaunchMode::None => "none",
                DesktopLaunchMode::NewSession => "new-session",
                DesktopLaunchMode::AllSessions => "all-sessions",
            };
            let no_display =
                manifest.kind == crate::package_manifest::PackageKind::Service || entry.no_display;
            let deps = registry_deps(&manifest.runtime_deps)?;
            let request = entry_application_request(manifest, entry)?;
            lines.push(format!(
                "desktop_id={}\tpackage_id={}\tstartup={}\tdisplay_name={}\timage={}\texec={}\tweight={}\tlogical_admin={}\tconsole_hosted={}\tterminal={}\thidden=0\tno_display={}\tautostart_enabled={}\tlaunch={}\tdeps={}\targs={}\tenv={}\trequest_processes={}\trequest_threads={}\trequest_memory_pages={}",
                registry_value(&desktop_id)?,
                registry_value(&manifest.id)?,
                desktop_startup_mode(startup_mode),
                registry_value(&entry.display_name)?,
                registry_value(&image)?,
                registry_value(&exec)?,
                entry.weight_micros,
                if entry.logical_admin { 1 } else { 0 },
                if entry.console_hosted { 1 } else { 0 },
                if entry.console_hosted { 1 } else { 0 },
                if no_display { 1 } else { 0 },
                if autostart_enabled { 1 } else { 0 },
                launch,
                deps,
                args,
                env,
                request.processes,
                request.threads,
                request.memory_pages_per_process,
            ));
        }
    }

    write_registry_lines(config.image_dir.join(RUNTIME_LAUNCH_REGISTRY_PATH), &lines)
}

pub(super) fn apply_configured_autostart_policy(config: &Config) -> Result<()> {
    if config.project.fuzzing.enabled {
        return Ok(());
    }
    remove_file_if_exists(
        &config
            .image_dir
            .join("etc/xdg/autostart")
            .join(ABI_FUZZ_DESKTOP_ID),
    )
}

fn runtime_launch_enabled_for_manifest(config: &Config, manifest: &PackageManifest) -> bool {
    manifest.id != ABI_FUZZ_PACKAGE_ID || config.project.fuzzing.enabled
}

fn entry_runtime_paths(
    manifest: &PackageManifest,
    entry: &DesktopEntrySpec,
) -> (String, String) {
    let raw_image = entry.image.as_deref().unwrap_or(&manifest.install.path);
    let raw_exec = entry.exec.as_deref().unwrap_or(raw_image);
    (
        manifest.runtime_path(raw_image),
        manifest.runtime_path(raw_exec),
    )
}

fn runtime_entry_args(
    manifest: &PackageManifest,
    entry: &DesktopEntrySpec,
    exec: &str,
) -> Vec<String> {
    let raw_image = entry.image.as_deref().unwrap_or(&manifest.install.path);
    let raw_exec = entry.exec.as_deref().unwrap_or(raw_image);
    entry
        .args
        .iter()
        .map(|arg| {
            let trimmed = arg.trim_start_matches('/');
            if trimmed == manifest.install.path.trim_start_matches('/')
                || trimmed == raw_image.trim_start_matches('/')
                || trimmed == raw_exec.trim_start_matches('/')
            {
                exec.to_owned()
            } else {
                arg.clone()
            }
        })
        .collect()
}

fn runtime_launch_args(
    config: &Config,
    manifest: &PackageManifest,
    entry: &DesktopEntrySpec,
    exec: &str,
) -> Vec<String> {
    let mut args = runtime_entry_args(manifest, entry, exec);
    if manifest.id == ABI_FUZZ_PACKAGE_ID {
        if args.is_empty() {
            args.push(exec.to_string());
        }
        if config.project.fuzzing.startup_delay_ms > 0 {
            args.push(format!(
                "--delay-ms={}",
                config.project.fuzzing.startup_delay_ms
            ));
        }
        if config.project.fuzzing.fd_transfer_stress {
            args.push(String::from("--fd-transfer-stress"));
        }
    }
    args
}

fn desktop_file_id(manifest: &PackageManifest, index: usize) -> String {
    if manifest.desktop.entries.len() <= 1 {
        return format!("{}.desktop", manifest.id);
    }
    format!("{}-{}.desktop", manifest.id, index + 1)
}

fn desktop_exec_line(argv: &[String]) -> Result<String> {
    let mut tokens = Vec::with_capacity(argv.len());
    for arg in argv {
        let value = desktop_value(arg)?;
        if value.contains(char::is_whitespace) {
            tokens.push(format!("\"{}\"", value.replace('"', "\\\"")));
        } else {
            tokens.push(value);
        }
    }
    Ok(tokens.join(" "))
}

fn desktop_startup_mode(mode: StartupMode) -> &'static str {
    match mode {
        StartupMode::None => "none",
        StartupMode::Init => "init",
        StartupMode::Session => "session",
        StartupMode::Desktop => "desktop",
    }
}

fn desktop_bool(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn desktop_autostart_enabled(config: &Config, desktop_file_id: &str) -> Result<bool> {
    let path = config
        .image_dir
        .join("etc/xdg/autostart")
        .join(desktop_file_id);
    if !path.is_file() {
        return Ok(false);
    }

    let contents = fs::read_to_string(&path)?;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == "X-GNOME-Autostart-enabled" {
            return Ok(matches!(
                value.trim(),
                "1" | "true" | "True" | "yes" | "Yes"
            ));
        }
    }

    Ok(true)
}

fn desktop_value(value: &str) -> Result<String> {
    if value.contains('\n') || value.contains('\r') {
        bail!("desktop value contains unsupported newline: {value:?}");
    }
    Ok(value.to_owned())
}

pub(super) fn write_startup_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
    let mut lines = Vec::new();
    for manifest in manifests {
        if matches!(manifest.startup, StartupMode::None) || !manifest.artifact_path(config).exists()
        {
            continue;
        }
        let entry = manifest.desktop.entries.first().with_context(|| {
            format!(
                "package {} has startup mode but no desktop entries",
                manifest.id
            )
        })?;
        let (_image, exec) = entry_runtime_paths(manifest, entry);
        let launch = match entry.launch {
            DesktopLaunchMode::None => "none",
            DesktopLaunchMode::NewSession => "new-session",
            DesktopLaunchMode::AllSessions => "all-sessions",
        };
        let mode = match manifest.startup {
            StartupMode::None => "none",
            StartupMode::Init => "init",
            StartupMode::Session => "session",
            StartupMode::Desktop => "desktop",
        };
        let desktop_id = desktop_file_id(manifest, 0);
        let deps = registry_deps(&manifest.runtime_deps)?;
        lines.push(format!(
            "desktop_id={}\tpackage_id={}\tmode={}\tdisplay_name={}\texec={}\tlaunch={}\tdeps={}",
            registry_value(&desktop_id)?,
            registry_value(&manifest.id)?,
            mode,
            registry_value(&entry.display_name)?,
            registry_value(&exec)?,
            launch,
            deps,
        ));
    }
    write_registry_lines(config.image_dir.join(STARTUP_REGISTRY_PATH), &lines)
}

/// Both former sessiond inputs are projections of the same staged manifests.
/// Refuse a projection that disagrees before signing; never promote it to a
/// second runtime launch authority.
pub(super) fn verify_automatic_launch_catalog_coverage(config: &Config) -> Result<()> {
    use runtime_control::{StartupMode, load_startup_entries, read_desktop_registry_snapshot};

    let runtime = config.image_dir.join(RUNTIME_LAUNCH_REGISTRY_PATH);
    let desktop = config.image_dir.join(DESKTOP_REGISTRY_PATH);
    let startup = config.image_dir.join(STARTUP_REGISTRY_PATH);
    let read_programs = |path: &Path| {
        read_desktop_registry_snapshot(path.to_str().context("non-UTF-8 catalog path")?)
            .with_context(|| format!("cannot read {}", path.display()))
    };
    let admitted = read_programs(&runtime)?;
    let mut authority = BTreeMap::new();
    for entry in &admitted {
        if authority.insert(entry.desktop_file_id.as_str(), entry).is_some() {
            bail!("duplicate runtime launch identity: {}", entry.desktop_file_id);
        }
    }
    let check = |id: &str, package: &str, exec: &str, deps: &[String]| -> Result<()> {
        let entry = authority.get(id)
            .filter(|entry| entry.runtime_owns_automatic_launch())
            .with_context(|| format!("automatic launch {id} has no signed runtime policy"))?;
        if entry.package_id != package || entry.exec != exec || entry.runtime_deps != deps {
            bail!("automatic launch {id} disagrees with its signed runtime policy");
        }
        Ok(())
    };
    for entry in read_programs(&desktop)?
        .into_iter()
        .filter(|entry| entry.autostart_enabled && !entry.hidden && !entry.no_display)
    {
        check(&entry.desktop_file_id, &entry.package_id, &entry.exec, &entry.runtime_deps)?;
    }
    for entry in load_startup_entries(startup.to_str().context("non-UTF-8 startup path")?)
        .with_context(|| format!("cannot read {}", startup.display()))?
        .into_iter()
        .filter(|entry| entry.mode == StartupMode::Desktop)
    {
        check(&entry.desktop_file_id, &entry.package_id, &entry.exec, &entry.runtime_deps)?;
    }
    Ok(())
}

pub(super) fn write_windows_dll_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
    let mut lines = Vec::new();
    for manifest in manifests
        .iter()
        .filter(|manifest| manifest.build.builder == BuilderKind::WinsysDllBundle)
    {
        let artifact_dir = manifest.artifact_path(config);
        if !artifact_dir.is_dir() {
            continue;
        }
        let mut entries =
            fs::read_dir(&artifact_dir)?.collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("non-utf8 DLL name in {}", artifact_dir.display()))?;
            // `.drv`/`.cpl` modules (winspool.drv, bthprops.cpl) are ordinary
            // PE imports by name.
            let lower = name.to_ascii_lowercase();
            if !lower.ends_with(".dll") && !lower.ends_with(".drv") && !lower.ends_with(".cpl") {
                continue;
            }
            lines.push(path_join_unix(&manifest.install.path, Path::new(&name))?);
        }
    }
    write_registry_lines(config.image_dir.join(WINDOWS_DLL_REGISTRY_PATH), &lines)
}


pub(super) fn write_registry_lines(path: PathBuf, lines: &[String]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("registry destination has no parent: {}", path.display()))?;
    fs::create_dir_all(parent)?;
    let mut content = String::new();
    for line in lines {
        content.push_str(line);
        content.push('\n');
    }
    fs::write(path, content)?;
    Ok(())
}

pub(super) fn registry_value(value: &str) -> Result<String> {
    if value.contains('\n') || value.contains('\r') || value.contains('\t') {
        bail!("registry value contains unsupported whitespace: {value:?}");
    }
    Ok(value.to_owned())
}

/// An element of a `|`-joined registry list. A literal `|` would split it into
/// two elements when the registry is parsed.
fn registry_list_item(value: &str) -> Result<String> {
    if value.contains('|') {
        bail!("registry list value contains unsupported separator: {value:?}");
    }
    registry_value(value)
}

pub(super) fn join_registry_list(items: &[String]) -> Result<String> {
    Ok(items
        .iter()
        .map(|item| registry_list_item(item))
        .collect::<Result<Vec<_>>>()?
        .join("|"))
}

pub(super) fn registry_deps(deps: &[String]) -> Result<String> {
    deps.iter()
        .map(|value| {
            if value.contains(',') {
                bail!("registry list value contains unsupported separator: {value:?}");
            }
            registry_value(value)
        })
        .collect::<Result<Vec<_>>>()
        .map(|values| values.join(","))
}

