use anyhow::{Context, anyhow, bail};
use fs_err as fs;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use rustos_user_abi::application_request::{ApplicationRequest, ApplicationRequestError};
use serde::Deserialize;
use walkdir::{DirEntry, WalkDir};

use crate::Result;
use crate::config::Config;

pub(crate) const PACKAGE_MANIFEST_NAME: &str = "RUSTOS.package.toml";

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum PackageKind {
    Kernel,
    Service,
    App,
    Compat,
    /// Static files installed into the image as they are, such as fonts and
    /// UI configuration. A data package runs no code.
    Data,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ExecutionDomain {
    Kernel,
    User,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum StartupMode {
    None,
    Init,
    Session,
    Desktop,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum InstallLayout {
    File,
    Directory,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum InstallPartition {
    #[default]
    System,
    Data,
}

fn default_install_layout() -> InstallLayout {
    InstallLayout::File
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum DesktopLaunchMode {
    None,
    NewSession,
    AllSessions,
}

fn default_desktop_launch_mode() -> DesktopLaunchMode {
    DesktopLaunchMode::None
}

fn default_startup_mode() -> StartupMode {
    StartupMode::None
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum BuilderKind {
    KernelRustc,
    CargoKernelBinary,
    MingwCExe,
    CDemo,
    WinsysDllBundle,
    /// Copy `build.source` (a directory in the package) into the image
    /// unchanged. Used by data packages.
    AssetBundle,
    /// Import an already-built application and its adjacent resources.
    PrebuiltApp,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BuildSpec {
    pub(crate) builder: BuilderKind,
    #[serde(default)]
    pub(crate) package: Option<String>,
    #[serde(default)]
    pub(crate) source: Option<String>,
    #[serde(default)]
    pub(crate) extra_args: Vec<String>,
    /// Additional C/assembly translation units, relative to this package.
    /// The C builder tracks these as freshness inputs, not opaque CLI flags.
    #[serde(default)]
    pub(crate) extra_sources: Vec<String>,
    /// Per-package linkage override. Currently understood values:
    /// - `None` / `Some("dynamic")`: link as a dynamic Linux ELF (default).
    /// - `Some("static-pie")`: link as a static PIE with no `PT_INTERP`. Used
    ///   by [seL4-style root tasks](https://docs.sel4.systems) such as
    ///   syscalld and vfsd that must run before the dynamic Linux runtime
    ///   (and the policies it depends on) are available.
    #[serde(default)]
    pub(crate) linkage: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallSpec {
    pub(crate) path: String,
    #[serde(default = "default_install_layout")]
    pub(crate) layout: InstallLayout,
    #[serde(default)]
    pub(crate) partition: InstallPartition,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopEntrySpec {
    pub(crate) display_name: String,
    #[serde(default)]
    pub(crate) image: Option<String>,
    #[serde(default)]
    pub(crate) exec: Option<String>,
    #[serde(default)]
    pub(crate) no_display: bool,
    pub(crate) weight_micros: u64,
    #[serde(default)]
    pub(crate) logical_admin: bool,
    #[serde(default = "default_console_hosted")]
    pub(crate) console_hosted: bool,
    #[serde(default = "default_desktop_launch_mode")]
    pub(crate) launch: DesktopLaunchMode,
    #[serde(default)]
    pub(crate) args: Vec<String>,
    #[serde(default)]
    pub(crate) env: Vec<String>,
    /// What the application says its Job needs (see
    /// `rustos_user_abi::application_request`). Each is optional; an absent
    /// dimension takes the loader's default derived from the capacity observed at
    /// launch. A request is granted exactly or the launch is refused. The build
    /// only checks syntax (non-zero): it cannot know the machine's capacity.
    #[serde(default)]
    pub(crate) request_processes: Option<u64>,
    #[serde(default)]
    pub(crate) request_threads: Option<u64>,
    #[serde(default)]
    pub(crate) request_memory_pages_per_process: Option<u64>,
}

impl DesktopEntrySpec {
    /// The entry's Job request in its wire form (absent dimension = `0`).
    pub(crate) fn application_request(
        &self,
    ) -> std::result::Result<ApplicationRequest, ApplicationRequestError> {
        ApplicationRequest::new(
            self.request_processes,
            self.request_threads,
            self.request_memory_pages_per_process,
        )
    }
}

fn default_console_hosted() -> bool {
    true
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopSection {
    #[serde(default)]
    pub(crate) entries: Vec<DesktopEntrySpec>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageManifest {
    pub(crate) id: String,
    pub(crate) kind: PackageKind,
    pub(crate) execution_domain: ExecutionDomain,
    pub(crate) build: BuildSpec,
    pub(crate) install: InstallSpec,
    #[serde(default = "default_startup_mode")]
    pub(crate) startup: StartupMode,
    #[serde(default)]
    pub(crate) desktop: DesktopSection,
    #[serde(default)]
    pub(crate) runtime_deps: Vec<String>,
    #[serde(skip)]
    pub(crate) manifest_path: PathBuf,
    #[serde(skip)]
    pub(crate) package_root: PathBuf,
}

impl PackageManifest {
    pub(crate) fn artifact_path(&self, config: &Config) -> PathBuf {
        config.artifact_dir.join(&self.install.path)
    }

    /// Host directory tree where this package is staged (`P0` for system
    /// components; `C:` data tree for Ring 3 apps and probes).
    pub(crate) fn stage_path(&self, config: &Config) -> PathBuf {
        match self.install.partition {
            InstallPartition::System => config.image_dir.join(&self.install.path),
            InstallPartition::Data => config.data_image_dir.join(&self.install.path),
        }
    }

    /// Runtime path visible inside RustOS for a path relative to this
    /// package's staged partition (`/...` on P0, `/partitions/C/...` on `C:`).
    pub(crate) fn runtime_path(&self, path: &str) -> String {
        match self.install.partition {
            InstallPartition::System => path.to_owned(),
            InstallPartition::Data => {
                if path.starts_with("/partitions/C/") || path == "/partitions/C" {
                    path.to_owned()
                } else {
                    format!("/partitions/C/{}", path.trim_start_matches('/'))
                }
            }
        }
    }

    pub(crate) fn resolved_source_path(&self) -> Option<PathBuf> {
        self.build
            .source
            .as_ref()
            .map(|source| self.package_root.join(source))
    }
}

pub(crate) fn load_manifests(root_dir: &Path) -> Result<Vec<PackageManifest>> {
    let mut manifest_paths = Vec::new();
    scan_manifest_paths(root_dir, &mut manifest_paths)?;
    manifest_paths.sort();

    let mut manifests = Vec::with_capacity(manifest_paths.len());
    for manifest_path in manifest_paths {
        let text = fs::read_to_string(&manifest_path)?;
        let mut manifest: PackageManifest = toml::from_str(&text)
            .map_err(|err| anyhow!("failed to parse {}: {err}", manifest_path.display()))?;
        manifest.package_root = manifest_path
            .parent()
            .with_context(|| format!("manifest has no parent: {}", manifest_path.display()))?
            .to_path_buf();
        manifest.manifest_path = manifest_path;
        manifests.push(manifest);
    }

    validate_manifests(&manifests)?;
    validate_runtime_deps(&manifests)?;
    manifests.sort_by(|lhs, rhs| lhs.id.cmp(&rhs.id));
    Ok(manifests)
}

pub(crate) fn validate_manifest_text_for_testinfra(text: &str) -> Result<()> {
    let _: PackageManifest =
        toml::from_str(text).map_err(|err| anyhow!("invalid package manifest: {err}"))?;
    Ok(())
}

pub(crate) fn required_manifest<'a>(
    manifests: &'a [PackageManifest],
    id: &str,
) -> Result<&'a PackageManifest> {
    manifests
        .iter()
        .find(|manifest| manifest.id == id)
        .with_context(|| anyhow!("missing package manifest: {id}"))
}

fn scan_manifest_paths(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    out.extend(
        WalkDir::new(dir)
            .into_iter()
            .filter_entry(|entry| !is_skipped_manifest_scan_dir(entry))
            .filter_map(|entry| match entry {
                Ok(entry)
                    if entry.file_type().is_file()
                        && entry.file_name().to_str() == Some(PACKAGE_MANIFEST_NAME) =>
                {
                    Some(Ok(entry.into_path()))
                }
                Ok(_) => None,
                Err(err) => Some(Err(err)),
            })
            .collect::<std::result::Result<Vec<_>, _>>()?,
    );
    Ok(())
}

fn is_skipped_manifest_scan_dir(entry: &DirEntry) -> bool {
    // A linked checkout has a .git file rather than a directory. Its
    // packages belong to that checkout, even if it lives below this one.
    entry.depth() != 0
        && entry.file_type().is_dir()
        && (matches!(entry.file_name().to_str(), Some(".git" | "target" | "build"))
            || entry.path().join(".git").is_file())
}

fn validate_manifests(manifests: &[PackageManifest]) -> Result<()> {
    let mut ids = BTreeSet::new();
    let mut install_paths = BTreeMap::<&str, &Path>::new();

    for manifest in manifests {
        let execution_domain = manifest.execution_domain;
        if manifest.id.trim().is_empty() {
            bail!(
                "package id is empty in {}",
                manifest.manifest_path.display()
            );
        }
        // The id becomes a file name (`<id>.desktop`) and a tab-separated
        // registry field, so it must be a plain token.
        if !manifest
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!(
                "package id {:?} in {} must contain only ASCII letters, digits, '-' and '_'",
                manifest.id,
                manifest.manifest_path.display()
            );
        }
        if !ids.insert(manifest.id.as_str()) {
            bail!("duplicate package id: {}", manifest.id);
        }
        if !is_normal_relative_install_path(&manifest.install.path) {
            bail!(
                "package {} has invalid install path {}",
                manifest.id,
                manifest.install.path
            );
        }
        if let Some(previous) =
            install_paths.insert(&manifest.install.path, &manifest.manifest_path)
        {
            bail!(
                "install path collision for {} between {} and {}",
                manifest.install.path,
                previous.display(),
                manifest.manifest_path.display()
            );
        }

        // Package-relative inputs must stay inside the package: they are
        // joined onto `package_root` and later read, copied or compiled.
        for source in manifest
            .build
            .source
            .iter()
            .chain(manifest.build.extra_sources.iter())
        {
            if !is_normal_relative_install_path(source) {
                bail!(
                    "package {} has build source {} outside its package directory",
                    manifest.id,
                    source
                );
            }
        }

        match manifest.build.builder {
            BuilderKind::KernelRustc | BuilderKind::CargoKernelBinary => {
                if manifest
                    .build
                    .package
                    .as_deref()
                    .unwrap_or_default()
                    .is_empty()
                {
                    bail!(
                        "package {} missing build.package in {}",
                        manifest.id,
                        manifest.manifest_path.display()
                    );
                }
            }
            BuilderKind::CDemo | BuilderKind::MingwCExe => {
                if manifest.resolved_source_path().is_none() {
                    bail!(
                        "package {} missing build.source in {}",
                        manifest.id,
                        manifest.manifest_path.display()
                    );
                }
            }
            BuilderKind::WinsysDllBundle => {
                if manifest.install.layout != InstallLayout::Directory {
                    bail!(
                        "package {} must use install.layout = \"directory\"",
                        manifest.id
                    );
                }
            }
            BuilderKind::PrebuiltApp => {
                if manifest.kind != PackageKind::App {
                    bail!(
                        "package {} uses prebuilt-app, which is only for kind = \"app\"",
                        manifest.id
                    );
                }
                if manifest.install.layout != InstallLayout::Directory {
                    bail!(
                        "package {} prebuilt-app must use install.layout = \"directory\"",
                        manifest.id
                    );
                }
                let source = manifest.build.source.as_deref().unwrap_or_default();
                if !is_normal_relative_install_path(source) {
                    bail!(
                        "package {} prebuilt-app needs a package-relative build.source",
                        manifest.id
                    );
                }
                let prefix = format!("{}/", manifest.install.path);
                for entry in &manifest.desktop.entries {
                    if !entry.image.as_deref().is_some_and(|image| {
                        is_normal_relative_install_path(image) && image.starts_with(&prefix)
                    }) {
                        bail!(
                            "package {} prebuilt-app desktop image must name a file inside its bundle",
                            manifest.id
                        );
                    }
                }
            }
            BuilderKind::AssetBundle => {
                if manifest.install.layout != InstallLayout::Directory {
                    bail!(
                        "package {} must use install.layout = \"directory\"",
                        manifest.id
                    );
                }
                if manifest.resolved_source_path().is_none() {
                    bail!(
                        "package {} missing build.source in {}",
                        manifest.id,
                        manifest.manifest_path.display()
                    );
                }
                if manifest.kind != PackageKind::Data {
                    bail!(
                        "package {} uses the asset-bundle builder, which is only for kind = \"data\"",
                        manifest.id
                    );
                }
            }
        }
        if manifest.kind == PackageKind::Data && manifest.build.builder != BuilderKind::AssetBundle
        {
            bail!(
                "data package {} must use builder = \"asset-bundle\"",
                manifest.id
            );
        }

        match manifest.kind {
            PackageKind::Kernel if execution_domain != ExecutionDomain::Kernel => {
                bail!(
                    "package {} must use execution_domain = \"kernel\"",
                    manifest.id
                );
            }
            PackageKind::Service | PackageKind::App | PackageKind::Compat | PackageKind::Data
                if execution_domain != ExecutionDomain::User =>
            {
                bail!(
                    "package {} must use execution_domain = \"user\"",
                    manifest.id
                );
            }
            _ => {}
        }

        validate_manifest_location(manifest)?;
        validate_install_taxonomy(manifest)?;
        for entry in &manifest.desktop.entries {
            entry.application_request().map_err(|error| {
                anyhow!(
                    "package {} desktop entry {:?}: {error}",
                    manifest.id,
                    entry.display_name
                )
            })?;
        }

        if matches!(
            manifest.startup,
            StartupMode::Init | StartupMode::Session | StartupMode::Desktop
        ) && manifest.desktop.entries.is_empty()
        {
            bail!(
                "package {} uses startup mode {:?} but defines no desktop entries",
                manifest.id,
                manifest.startup
            );
        }
    }

    Ok(())
}

fn validate_runtime_deps(manifests: &[PackageManifest]) -> Result<()> {
    let manifest_by_id = manifests
        .iter()
        .map(|manifest| (manifest.id.as_str(), manifest))
        .collect::<BTreeMap<_, _>>();

    for manifest in manifests {
        for dep in &manifest.runtime_deps {
            if dep == &manifest.id {
                bail!("package {} runtime_deps includes itself", manifest.id);
            }
            if !manifest_by_id.contains_key(dep.as_str()) {
                bail!(
                    "package {} runtime_deps includes missing package {}",
                    manifest.id,
                    dep
                );
            }
        }
    }

    let mut state = BTreeMap::<&str, VisitState>::new();
    let mut stack = Vec::<&str>::new();
    for manifest in manifests {
        detect_runtime_dep_cycle(
            manifest.id.as_str(),
            &manifest_by_id,
            &mut state,
            &mut stack,
        )?;
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VisitState {
    Visiting,
    Visited,
}

fn detect_runtime_dep_cycle<'a>(
    id: &'a str,
    manifest_by_id: &BTreeMap<&'a str, &'a PackageManifest>,
    state: &mut BTreeMap<&'a str, VisitState>,
    stack: &mut Vec<&'a str>,
) -> Result<()> {
    match state.get(id).copied() {
        Some(VisitState::Visited) => return Ok(()),
        Some(VisitState::Visiting) => {
            let start = stack
                .iter()
                .position(|candidate| *candidate == id)
                .unwrap_or(0);
            let mut cycle = stack[start..].to_vec();
            cycle.push(id);
            bail!("runtime_deps cycle detected: {}", cycle.join(" -> "));
        }
        None => {}
    }

    state.insert(id, VisitState::Visiting);
    stack.push(id);

    let manifest = manifest_by_id
        .get(id)
        .with_context(|| format!("runtime dependency graph missing package {id}"))?;
    for dep in &manifest.runtime_deps {
        detect_runtime_dep_cycle(dep.as_str(), manifest_by_id, state, stack)?;
    }

    stack.pop();
    state.insert(id, VisitState::Visited);
    Ok(())
}

fn validate_manifest_location(manifest: &PackageManifest) -> Result<()> {
    let relative = manifest.manifest_path.to_string_lossy().replace('\\', "/");

    let expected_root = match manifest.kind {
        PackageKind::Kernel => "kernel/",
        PackageKind::Service => "services/",
        PackageKind::App => "apps/",
        PackageKind::Compat => "compat/",
        PackageKind::Data => "assets/",
    };

    if relative.contains(&format!("/{expected_root}")) || relative.starts_with(expected_root) {
        return Ok(());
    }

    Err(anyhow!(
        "package {} has kind {:?} but manifest is outside {}: {}",
        manifest.id,
        manifest.kind,
        expected_root,
        manifest.manifest_path.display()
    ))
}

fn is_normal_relative_install_path(path: &str) -> bool {
    !path.is_empty()
        && Path::new(path)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn validate_install_taxonomy(manifest: &PackageManifest) -> Result<()> {
    let path = manifest.install.path.as_str();
    if manifest.install.partition == InstallPartition::Data && manifest.kind != PackageKind::App {
        bail!(
            "package {} ({:?}) must stay on the system partition (only kind = \"app\" may set partition = \"data\")",
            manifest.id,
            manifest.kind
        );
    }

    match manifest.kind {
        PackageKind::Service => {
            if !path.starts_with("services/") {
                bail!(
                    "service {} must install under services/, got {}",
                    manifest.id,
                    path
                );
            }
        }
        PackageKind::App => {
            if !path.starts_with("apps/") {
                bail!("app {} must install under apps/, got {}", manifest.id, path);
            }
        }
        PackageKind::Compat => {
            if !path.starts_with("compat/") {
                bail!(
                    "compat package {} must install under compat/, got {}",
                    manifest.id,
                    path
                );
            }
        }
        PackageKind::Data => {
            if !path.starts_with("assets/") {
                bail!(
                    "data package {} must install under assets/, got {}",
                    manifest.id,
                    path
                );
            }
        }
        PackageKind::Kernel => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_scan_stops_at_nested_worktrees_but_scans_a_linked_root() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join(".tools/worktrees/other");
        for checkout in [root.path(), nested.as_path()] {
            std::fs::create_dir_all(checkout.join("apps/test")).unwrap();
            std::fs::write(checkout.join(".git"), "gitdir: elsewhere\n").unwrap();
            std::fs::write(checkout.join("apps/test").join(PACKAGE_MANIFEST_NAME), "").unwrap();
        }
        let mut paths = Vec::new();
        scan_manifest_paths(root.path(), &mut paths).unwrap();
        assert_eq!(paths, [root.path().join("apps/test").join(PACKAGE_MANIFEST_NAME)]);
    }

    fn manifest(id: &str, runtime_deps: &[&str]) -> PackageManifest {
        PackageManifest {
            id: id.to_string(),
            kind: PackageKind::Service,
            execution_domain: ExecutionDomain::User,
            build: BuildSpec {
                builder: BuilderKind::CargoKernelBinary,
                package: Some(id.to_string()),
                source: None,
                extra_args: Vec::new(),
                extra_sources: Vec::new(),
                linkage: None,
            },
            install: InstallSpec {
                path: format!("services/{id}/{id}.elf"),
                layout: InstallLayout::File,
                partition: InstallPartition::System,
            },
            startup: StartupMode::None,
            desktop: DesktopSection::default(),
            runtime_deps: runtime_deps.iter().map(|dep| dep.to_string()).collect(),
            manifest_path: PathBuf::from(format!("services/{id}/RUSTOS.package.toml")),
            package_root: PathBuf::from(format!("services/{id}")),
        }
    }

    fn validate_deps(manifests: &[PackageManifest]) -> std::result::Result<(), String> {
        validate_runtime_deps(manifests).map_err(|err| err.to_string())
    }

    #[test]
    fn accepts_valid_runtime_dependency_graph() {
        let manifests = vec![
            manifest("runtimed", &[]),
            manifest("uiserver", &["runtimed"]),
        ];

        validate_deps(&manifests).expect("valid runtime deps");
    }

    #[test]
    fn rejects_missing_runtime_dependency_package() {
        let manifests = vec![manifest("uiserver", &["runtimed"])];

        let err = validate_deps(&manifests).expect_err("missing dep");
        assert!(err.contains("uiserver runtime_deps includes missing package runtimed"));
    }

    #[test]
    fn rejects_self_runtime_dependency() {
        let manifests = vec![manifest("uiserver", &["uiserver"])];

        let err = validate_deps(&manifests).expect_err("self dep");
        assert!(err.contains("uiserver runtime_deps includes itself"));
    }

    #[test]
    fn rejects_runtime_dependency_cycle() {
        let manifests = vec![
            manifest("runtimed", &["uiserver"]),
            manifest("uiserver", &["runtimed"]),
        ];

        let err = validate_deps(&manifests).expect_err("cycle");
        assert!(err.contains("runtime_deps cycle detected"));
        assert!(err.contains("runtimed"));
        assert!(err.contains("uiserver"));
    }

    #[test]
    fn build_sources_cannot_escape_the_package() {
        for source in ["../x", "/etc/passwd", "a/../../x"] {
            let text =
                DATA_MANIFEST.replace("source = \"bundle\"", &format!("source = \"{source}\""));
            let err = validate_at(&text, "assets/ui/RUSTOS.package.toml").unwrap_err();
            assert!(err.contains("outside its package directory"), "{err}");
        }
        let text = DATA_MANIFEST.replace("[install]", "extra_sources = [\"../x\"]\n[install]");
        assert!(validate_at(&text, "assets/ui/RUSTOS.package.toml").is_err());
    }

    #[test]
    fn install_paths_must_be_normal_relative_components() {
        assert!(is_normal_relative_install_path("services/initd/initd.elf"));
        assert!(!is_normal_relative_install_path(""));
        assert!(!is_normal_relative_install_path(
            "/services/initd/initd.elf"
        ));
        assert!(!is_normal_relative_install_path(
            "services/../initd/initd.elf"
        ));
        assert!(!is_normal_relative_install_path(
            "./services/initd/initd.elf"
        ));
    }

    #[test]
    fn rejects_retired_boot_metadata() {
        let err = validate_manifest_text_for_testinfra(
            "id = \"example\"\nkind = \"service\"\nexecution_domain = \"user\"\n[build]\nbuilder = \"cargo-kernel-binary\"\n[install]\npath = \"services/example/example.elf\"\n[boot]\npreload = true\nrequired = false\npriority = -1\n",
        )
        .expect_err("retired boot metadata must not be silently ignored");

        assert!(err.to_string().contains("unknown field `boot`"));
    }

    #[test]
    fn rejects_unknown_nested_metadata() {
        let err = validate_manifest_text_for_testinfra(
            "id = \"example\"\nkind = \"service\"\nexecution_domain = \"user\"\n[build]\nbuilder = \"cargo-kernel-binary\"\nunknown = true\n[install]\npath = \"services/example/example.elf\"\n",
        )
        .expect_err("unknown build metadata must not be silently ignored");

        assert!(err.to_string().contains("unknown field `unknown`"));
    }

    #[test]
    fn parses_top_level_startup_and_desktop_visibility() {
        let manifest: PackageManifest = toml::from_str(
            "id = \"example\"\nkind = \"app\"\nexecution_domain = \"user\"\nstartup = \"session\"\n[build]\nbuilder = \"cargo-kernel-binary\"\n[install]\npath = \"apps/example/example.elf\"\n[[desktop.entries]]\ndisplay_name = \"example\"\nweight_micros = 100\nno_display = true\n",
        )
        .expect("valid top-level startup metadata");

        assert_eq!(manifest.startup, StartupMode::Session);
        assert!(manifest.desktop.entries[0].no_display);
    }

    fn validate_at(text: &str, manifest_path: &str) -> std::result::Result<(), String> {
        let mut manifest: PackageManifest = toml::from_str(text).map_err(|err| err.to_string())?;
        manifest.manifest_path = PathBuf::from(manifest_path);
        manifest.package_root = PathBuf::from(manifest_path)
            .parent()
            .expect("manifest has a directory")
            .to_path_buf();
        validate_manifests(&[manifest]).map_err(|err| err.to_string())
    }

    #[test]
    fn prebuilt_apps_require_a_directory_and_an_explicit_bundled_executable() {
        let text = include_str!("../../../apps/chrome/RUSTOS.package.toml.example");
        validate_at(text, "apps/chrome/RUSTOS.package.toml").unwrap();
        for invalid in [
            text.replace("kind = \"app\"", "kind = \"data\""),
            text.replace("layout = \"directory\"", "layout = \"file\""),
            text.replace("source = \"bundle\"", "source = \"../outside\""),
            text.replace(
                "image = \"apps/chrome/chrome\"",
                "image = \"apps/other/other.elf\"",
            ),
        ] {
            assert!(validate_at(&invalid, "apps/chrome/RUSTOS.package.toml").is_err());
        }
    }

    const REQUESTING_MANIFEST: &str = "id = \"example\"\nkind = \"app\"\nexecution_domain = \"user\"\nstartup = \"session\"\n[build]\nbuilder = \"cargo-kernel-binary\"\npackage = \"example\"\n[install]\npath = \"apps/example/example.elf\"\n[[desktop.entries]]\ndisplay_name = \"example\"\nweight_micros = 100\nno_display = true\n";

    #[test]
    fn a_job_request_is_optional_per_dimension_and_parsed_as_written() {
        let none: PackageManifest = toml::from_str(REQUESTING_MANIFEST).unwrap();
        assert_eq!(
            none.desktop.entries[0].application_request(),
            Ok(ApplicationRequest::NONE)
        );
        let text = format!("{REQUESTING_MANIFEST}request_threads = 96\nrequest_processes = 12\n");
        let manifest: PackageManifest = toml::from_str(&text).unwrap();
        assert_eq!(
            manifest.desktop.entries[0].application_request(),
            Ok(ApplicationRequest {
                processes: 12,
                threads: 96,
                memory_pages_per_process: 0
            })
        );
        validate_at(&text, "apps/example/RUSTOS.package.toml").unwrap();
    }

    #[test]
    fn a_zero_request_is_a_stage_time_error_naming_the_key() {
        for (key, line) in [
            ("request_processes", "request_processes = 0\n"),
            ("request_threads", "request_threads = 0\n"),
            (
                "request_memory_pages_per_process",
                "request_memory_pages_per_process = 0\n",
            ),
        ] {
            let text = format!("{REQUESTING_MANIFEST}{line}");
            let err = validate_at(&text, "apps/example/RUSTOS.package.toml").unwrap_err();
            assert!(err.contains(key) && err.contains("non-zero"), "{err}");
        }
    }

    #[test]
    fn stage_time_validation_embeds_no_machine_capacity() {
        // A request far above any plausible task table is still syntactically
        // valid here; only loaderd, which observes the running kernel, can
        // refuse it.
        let text = format!("{REQUESTING_MANIFEST}request_threads = 1000000\n");
        validate_at(&text, "apps/example/RUSTOS.package.toml").unwrap();
    }

    #[test]
    fn a_negative_or_non_numeric_request_is_rejected_by_the_parser() {
        for line in ["request_threads = -1\n", "request_threads = \"many\"\n"] {
            let text = format!("{REQUESTING_MANIFEST}{line}");
            assert!(validate_at(&text, "apps/example/RUSTOS.package.toml").is_err(), "{line}");
        }
    }

    const DATA_MANIFEST: &str = "id = \"ui-assets\"\nkind = \"data\"\nexecution_domain = \"user\"\n[build]\nbuilder = \"asset-bundle\"\nsource = \"bundle\"\n[install]\npath = \"assets/ui\"\nlayout = \"directory\"\n";

    #[test]
    fn a_data_package_installs_a_directory_of_assets() {
        validate_at(DATA_MANIFEST, "assets/ui/RUSTOS.package.toml")
            .expect("a well-formed data package validates");
    }

    #[test]
    fn a_data_package_must_use_the_asset_bundle_builder() {
        let text = DATA_MANIFEST.replace(
            "builder = \"asset-bundle\"\nsource = \"bundle\"",
            "builder = \"cargo-kernel-binary\"\npackage = \"x\"",
        );
        let err = validate_at(&text, "assets/ui/RUSTOS.package.toml").unwrap_err();
        assert!(err.contains("must use builder = \"asset-bundle\""), "{err}");
    }

    #[test]
    fn the_asset_bundle_builder_is_only_for_data_packages() {
        let text = DATA_MANIFEST.replace("kind = \"data\"", "kind = \"service\"");
        let err = validate_at(&text, "services/ui/RUSTOS.package.toml").unwrap_err();
        assert!(err.contains("only for kind"), "{err}");
    }

    #[test]
    fn a_data_package_stays_under_assets() {
        let moved = DATA_MANIFEST.replace("path = \"assets/ui\"", "path = \"services/ui\"");
        let err = validate_at(&moved, "assets/ui/RUSTOS.package.toml").unwrap_err();
        assert!(err.contains("must install under assets/"), "{err}");

        let err = validate_at(DATA_MANIFEST, "services/ui/RUSTOS.package.toml").unwrap_err();
        assert!(err.contains("outside assets/"), "{err}");
    }

    #[test]
    fn a_data_package_needs_a_source_and_a_directory_layout() {
        let no_source = DATA_MANIFEST.replace("source = \"bundle\"\n", "");
        let err = validate_at(&no_source, "assets/ui/RUSTOS.package.toml").unwrap_err();
        assert!(err.contains("missing build.source"), "{err}");

        let file_layout = DATA_MANIFEST.replace("layout = \"directory\"\n", "");
        let err = validate_at(&file_layout, "assets/ui/RUSTOS.package.toml").unwrap_err();
        assert!(err.contains("directory"), "{err}");
    }
}
