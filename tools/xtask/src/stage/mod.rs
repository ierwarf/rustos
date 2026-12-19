use anyhow::{Context, anyhow, bail};
use fs_err as fs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use boot_protocol::{
    EARLY_SYSTEM_ENTRY_BYTES, EARLY_SYSTEM_HEADER_BYTES, EARLY_SYSTEM_MAX_ENTRIES,
    EARLY_SYSTEM_PAYLOAD_ALIGNMENT, EarlySystemEntry, EarlySystemHeader,
};
use rustos_user_abi::application_request::ApplicationRequest;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::Result;
use crate::config::Config;
use crate::package_manifest::{
    BuilderKind, DesktopEntrySpec, DesktopLaunchMode, InstallLayout, PackageManifest, StartupMode,
    load_manifests,
};
use crate::util::{
    command_in_path, copy_or_unpack_firmware, copy_tree_files, copy_with_parent,
    remove_dir_if_exists, remove_file_if_exists, run_command,
};

mod browser_runtime;
mod fat_image;
mod library_cache;
mod runtime_libs;

const APPLICATIONS_DIR: &str = "usr/share/applications";
const EARLY_SYSTEM_IMAGE_PATH: &str = "system/boot/early-system.img";
const EARLY_SYSTEM_IMAGE_SIGNATURE_PATH: &str = "system/boot/early-system.img.sig";
const EARLY_SYSTEM_BOOTSTRAP_PATHS: &[&str] = &[
    "etc/ld.so.cache",
    // Boot cache policy and expected payload hashes must be authenticated,
    // not replaced by the storage provider supplying the library bytes.
    "etc/pagerd/library-cache.conf",
    "lib/x86_64-linux-gnu/libc.so.6",
    "lib/x86_64-linux-gnu/libgcc_s.so.1",
    "lib64/ld-linux-x86-64.so.2",
    // The qualification contract remains a private DVM-volume input, but its
    // executable is trusted evidence code. Keep the exact ELF inside the
    // bootloader-authenticated early-system closure so a driver domain cannot
    // substitute a program that merely fabricates valid phase syscalls.
    "apps/smpqual/smpqual.elf",
    "services/devmgrd/devmgrd.elf",
    "services/initd/initd.elf",
    "services/inputd/inputd.elf",
    "services/loaderd/loaderd.elf",
    "services/pagerd/pagerd.elf",
    "services/netd/netd.elf",
    "services/procd/procd.elf",
    "services/rootd/rootd.elf",
    "services/runtimed/runtimed.elf",
    "services/storaged/storaged.elf",
    "services/syscalld/syscalld.elf",
    // The compositor is a core UI bootstrap dependency, not an ordinary
    // desktop application. Keeping its signed executable in the immutable
    // closure removes DVM-volume cold-read latency without giving ring0 any
    // storage-controller or display-provider authority.
    "services/uiserver/uiserver.elf",
    "services/vfsd/vfsd.elf",
    "system/registry/compat/windows-system-dlls.txt",
    "system/registry/system/desktop-programs.tsv",
    "system/registry/system/linux-runtime-access.tsv",
    "system/registry/system/runtime-env.tsv",
    "system/registry/system/runtime-launch-programs.tsv",
    "system/registry/system/startup-programs.tsv",
];
const DESKTOP_REGISTRY_PATH: &str = "system/registry/system/desktop-programs.tsv";
const RUNTIME_LAUNCH_REGISTRY_PATH: &str = "system/registry/system/runtime-launch-programs.tsv";
const STARTUP_REGISTRY_PATH: &str = "system/registry/system/startup-programs.tsv";
const LINUX_RUNTIME_ACCESS_REGISTRY_PATH: &str = "system/registry/system/linux-runtime-access.tsv";
const RUNTIME_ENV_REGISTRY_PATH: &str = "system/registry/system/runtime-env.tsv";
const WINDOWS_DLL_REGISTRY_PATH: &str = "system/registry/compat/windows-system-dlls.txt";
const LD_SO_CONF_PATH: &str = "etc/ld.so.conf";
const DEFAULT_RUNTIME_LIBRARY_DIRS: &[&str] = &["/lib", "/lib64", "/usr/lib", "/usr/lib64"];
const DEFAULT_RUNTIME_LINKER_FILES: &[&str] =
    &["/etc/ld.so.cache", "/etc/ld.so.preload", "/etc/ld.so.conf"];
const DEFAULT_RUNTIME_LINKER_INCLUDE_DIR: &str = "/etc/ld.so.conf.d";
const DEFAULT_RUNTIME_ASSET_DIRS: &[&str] = &[
    "/usr/lib/locale",
    "/usr/share/locale",
    "/usr/lib/gconv",
    "/usr/lib/x86_64-linux-gnu/gconv",
    "/usr/share/zoneinfo",
    "/usr/share/fonts",
    "/usr/share/fontconfig-cache",
    "/etc/fonts",
    "/etc/ssl",
];
const DEFAULT_RUNTIME_ASSET_FILES: &[&str] = &[
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/localtime",
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    "/system/registry/system/desktop-programs.tsv",
    "/system/registry/system/startup-programs.tsv",
    "/system/registry/system/runtime-launch-programs.tsv",
];
/// Environment for the init scope (services started by initd). initd has no
/// launch profile to resolve against, so this scope is literal-only (the
/// registry loader rejects placeholders here). Nothing in it names a user,
/// profile or session directory: the only init-launched program that needs a
/// session (uiserver) is launched by runtimed and receives the `runtime` scope.
const DEFAULT_INIT_ENV: &[(&str, &str)] = &[("PATH", "/bin:/usr/bin:/usr/local/bin")];
/// Single source of truth for the default environment of every
/// runtimed-launched application. Staged into `runtime-env.tsv`; runtimed's
/// spawn path merges it under per-catalog-entry `env` (entry wins).
///
/// Values are *templates* (`session-profile` grammar), never resolved facts:
/// the image builder cannot know whether the target has a writable persistent
/// volume or which uid a launch runs as. runtimed resolves `{profile_root}`
/// (persistent `/data` when it works, else a verified per-uid TmpFs directory),
/// `{runtime_dir}` (`/run/user/<launch uid>`), `{temp_dir}` and
/// `{wayland_display}` per launch and creates every directory they name
/// (`docs/ai/abi/prebuilt-runtime.md`). `PATH`, `LANG`, `XDG_SESSION_TYPE` and
/// `XDG_CURRENT_DESKTOP` are platform identity strings with no runtime fact.
const DEFAULT_RUNTIME_ENV: &[(&str, &str)] = &[
    ("PATH", "/bin:/usr/bin:/usr/local/bin"),
    ("HOME", "{profile_root}/home"),
    ("XDG_CONFIG_HOME", "{profile_root}/config"),
    ("XDG_CACHE_HOME", "{profile_root}/cache"),
    ("XDG_RUNTIME_DIR", "{runtime_dir}"),
    ("TMPDIR", "{temp_dir}"),
    ("LANG", "C.UTF-8"),
    ("WAYLAND_DISPLAY", "{wayland_display}"),
    ("DBUS_SESSION_BUS_ADDRESS", "unix:path={runtime_dir}/bus"),
    ("XDG_SESSION_TYPE", "wayland"),
    ("XDG_CURRENT_DESKTOP", "RustOS"),
];
const STALE_BUILD_DIRS: &[&str] = &["EFI", "etc", "lib", "lib64", "linux", "SYSTEM"];
const STALE_BUILD_FILES: &[&str] = &[
    "kernel.elf",
    "nucleus.elf",
    "UISERVER.ELF",
    "UISERVER.EXE",
    "SHELL.ELF",
    "EXECSMOKE.ELF",
    "USERDEMO.ELF",
    "USERDEMO.EXE",
    "NvVars",
    "artifacts/boot/BOOTX64.EFI",
    "background.jpg",
    "sonic.gif",
];
const STALE_ROOT_FILES: &[&str] = &["debugcon.log"];
const ABI_FUZZ_PACKAGE_ID: &str = "abifuzz";
const ABI_FUZZ_DESKTOP_ID: &str = "abifuzz.desktop";
const DEFAULT_GRUB_DEV_KEY: &str = "RustOS Dev GRUB <rustos-dev-grub@example.invalid>";
const STAGE_STAMP_VERSION: u32 = 3;
const STAGE_STAMP_FILE: &str = "stage-stamp.json";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct FileMetaStamp {
    len: u64,
    mtime_secs: i64,
    mtime_nanos: i64,
    ctime_secs: i64,
    ctime_nanos: i64,
}

impl FileMetaStamp {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            Self {
                len: meta.len(),
                mtime_secs: meta.mtime(),
                mtime_nanos: meta.mtime_nsec(),
                ctime_secs: meta.ctime(),
                ctime_nanos: meta.ctime_nsec(),
            }
        }
        #[cfg(not(unix))]
        {
            let nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            Self {
                len: meta.len(),
                mtime_secs: (nanos / 1_000_000_000) as i64,
                mtime_nanos: (nanos % 1_000_000_000) as i64,
                ctime_secs: 0,
                ctime_nanos: 0,
            }
        }
    }

    fn capture_optional(path: &Path) -> Result<Option<Self>> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(Some(Self::from_metadata(&meta))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct StageStamp {
    version: u32,
    input_digest: String,
    system_disk: FileMetaStamp,
    esp_disk: FileMetaStamp,
    early_system: FileMetaStamp,
    early_system_sig: FileMetaStamp,
    boot_efi: Option<FileMetaStamp>,
    nucleus_sig: Option<FileMetaStamp>,
    noble_root_present: bool,
}

fn stage_stamp_path(config: &Config) -> PathBuf {
    config.build_dir.join(STAGE_STAMP_FILE)
}

fn hash_str(hasher: &mut Sha256, tag: &str, value: &str) {
    hasher.update(tag.as_bytes());
    hasher.update([0]);
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_bytes(hasher: &mut Sha256, tag: &str, bytes: &[u8]) {
    hasher.update(tag.as_bytes());
    hasher.update([0]);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_meta_stamp(hasher: &mut Sha256, label: &str, meta: &std::fs::Metadata) {
    let stamp = FileMetaStamp::from_metadata(meta);
    let kind = if meta.file_type().is_symlink() {
        "symlink"
    } else if meta.is_dir() {
        "dir"
    } else {
        "file"
    };
    hash_str(
        hasher,
        "meta",
        &format!(
            "{label}:{kind}:{}:{}:{}:{}:{}",
            stamp.len, stamp.mtime_secs, stamp.mtime_nanos, stamp.ctime_secs, stamp.ctime_nanos
        ),
    );
}

fn hash_optional_path_meta(hasher: &mut Sha256, label: &str, path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => hash_meta_stamp(hasher, label, &meta),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            hash_str(hasher, "missing", label);
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn hash_small_file_or_meta(hasher: &mut Sha256, label: &str, path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() && meta.len() <= 256 * 1024 => {
            let bytes = fs::read(path)?;
            hash_bytes(hasher, label, &bytes);
        }
        Ok(meta) => hash_meta_stamp(hasher, label, &meta),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            hash_str(hasher, "missing", label);
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

fn hash_tree_meta(hasher: &mut Sha256, label: &str, root: &Path) -> Result<()> {
    if !root.exists() {
        hash_str(hasher, "missing-tree", label);
        return Ok(());
    }
    if !root.is_dir() {
        return hash_optional_path_meta(hasher, label, root);
    }
    hash_str(hasher, "tree", label);
    let mut entries = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by(|a, b| a.path().cmp(b.path()));
    for entry in entries {
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy();
        let meta = entry.metadata()?;
        hash_meta_stamp(hasher, &format!("{label}/{rel}"), &meta);
        if entry.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                hash_str(hasher, "link", &target.to_string_lossy());
            }
        }
    }
    Ok(())
}

fn compute_stage_fingerprint(config: &Config, manifests: &[PackageManifest]) -> Result<String> {
    let mut hasher = Sha256::new();
    hash_str(&mut hasher, "version", &STAGE_STAMP_VERSION.to_string());
    if let Ok(exe) = std::env::current_exe() {
        hash_optional_path_meta(&mut hasher, "xtask-exe", &exe)?;
    }

    let mut env_vars = BTreeMap::new();
    for (k, v) in std::env::vars_os() {
        let key = k.to_string_lossy();
        if key.starts_with("RUSTOS_") {
            env_vars.insert(key.into_owned(), v.to_string_lossy().into_owned());
        }
    }
    for (k, v) in env_vars {
        hash_str(&mut hasher, "env-k", &k);
        hash_str(&mut hasher, "env-v", &v);
    }

    hash_small_file_or_meta(
        &mut hasher,
        "platform-profile-source",
        &config.root_dir.join(platform_profile::SOURCE_PATH),
    )?;
    hash_str(&mut hasher, "build-dir", &config.build_dir.to_string_lossy());
    hash_str(&mut hasher, "image-dir", &config.image_dir.to_string_lossy());
    hash_str(
        &mut hasher,
        "data-image-dir",
        &config.data_image_dir.to_string_lossy(),
    );
    hash_str(
        &mut hasher,
        "system-disk",
        &config.system_disk_image.to_string_lossy(),
    );
    hash_str(
        &mut hasher,
        "esp-disk",
        &config.esp_disk_image.to_string_lossy(),
    );
    hash_str(
        &mut hasher,
        "fuzz",
        &format!(
            "{}:{}:{}",
            config.project.fuzzing.enabled,
            config.project.fuzzing.fd_transfer_stress,
            config.project.fuzzing.startup_delay_ms
        ),
    );
    hash_str(
        &mut hasher,
        "grub-key",
        config.rustos_grub_signing_key.as_deref().unwrap_or(""),
    );
    hash_str(
        &mut hasher,
        "grub-modules",
        config.rustos_grub_modules.as_deref().unwrap_or(""),
    );
    if let Some(path) = config.rustos_grub_pubkey.as_deref() {
        hash_small_file_or_meta(&mut hasher, "grub-pubkey", path)?;
    }
    if let Some(path) = config.rustos_grub_sbat.as_deref() {
        hash_small_file_or_meta(&mut hasher, "grub-sbat", path)?;
    }
    let gpg_home = config
        .rustos_gpg_home
        .clone()
        .unwrap_or_else(|| config.build_dir.join("dev-grub-gpg"));
    for key_file in ["pubring.kbx", "pubring.gpg"] {
        hash_small_file_or_meta(&mut hasher, &format!("gpg:{key_file}"), &gpg_home.join(key_file))?;
    }
    if config.rustos_grub_pubkey.is_none() {
        hash_small_file_or_meta(&mut hasher, "dev-grub-pub", &config.build_dir.join("dev-grub.pub"))?;
    }
    hash_small_file_or_meta(&mut hasher, "storage-key", &config.storage_epoch_signing_key)?;

    hash_optional_path_meta(&mut hasher, "boot-efi", &config.artifact_boot_efi_path())?;
    hash_optional_path_meta(&mut hasher, "nucleus-elf", &config.artifact_nucleus_elf_path())?;
    hash_optional_path_meta(
        &mut hasher,
        "nucleus-sig",
        &config.artifact_nucleus_signature_path(),
    )?;

    hash_tree_meta(&mut hasher, "overlay", &config.image_asset_overlay_dir)?;
    hash_tree_meta(
        &mut hasher,
        "ui-fonts",
        &config.root_dir.join("assets/ui/bundle/fonts"),
    )?;
    for bundle in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        hash_optional_path_meta(&mut hasher, bundle, Path::new(bundle))?;
    }
    for basename in &config.amdgpu_required_firmware_basenames {
        hash_str(&mut hasher, "amdgpu-name", basename);
        hash_optional_path_meta(
            &mut hasher,
            &format!("fw-bin:{basename}"),
            &config.amdgpu_firmware_dir.join(basename),
        )?;
        hash_optional_path_meta(
            &mut hasher,
            &format!("fw-zst:{basename}"),
            &config.amdgpu_firmware_dir.join(format!("{basename}.zst")),
        )?;
    }

    let mut has_prebuilt_app = false;
    for manifest in manifests {
        hash_small_file_or_meta(
            &mut hasher,
            &format!("manifest:{}", manifest.id),
            &manifest.manifest_path,
        )?;
        let artifact = manifest.artifact_path(config);
        hash_tree_meta(&mut hasher, &format!("artifact:{}", manifest.id), &artifact)?;
        if manifest.build.builder == BuilderKind::PrebuiltApp && artifact.exists() {
            has_prebuilt_app = true;
        }
    }
    if has_prebuilt_app {
        for rel in [
            "tools/xtask/src/stage/noble_runtime.py",
            "tools/xtask/src/stage/noble/lock.json",
            "tools/xtask/src/stage/noble/qt-wayland-plugins.tsv",
        ] {
            hash_small_file_or_meta(&mut hasher, rel, &config.root_dir.join(rel))?;
        }
    }

    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn stale_paths_present(config: &Config) -> bool {
    STALE_BUILD_DIRS
        .iter()
        .chain(STALE_BUILD_FILES.iter())
        .any(|rel| config.build_dir.join(rel).exists())
        || config.image_dir.join("startup.nsh").exists()
        || STALE_ROOT_FILES
            .iter()
            .any(|rel| config.root_dir.join(rel).exists())
}

fn stage_stamp_matches(config: &Config, input_digest: &str) -> Result<bool> {
    if stale_paths_present(config) || !config.image_dir.is_dir() || !config.data_image_dir.is_dir() {
        return Ok(false);
    }
    let stamp_text = match fs::read_to_string(stage_stamp_path(config)) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    let stamp: StageStamp = match serde_json::from_str(&stamp_text) {
        Ok(stamp) => stamp,
        Err(_) => return Ok(false),
    };
    if stamp.version != STAGE_STAMP_VERSION || stamp.input_digest != input_digest {
        return Ok(false);
    }
    Ok(
        FileMetaStamp::capture_optional(&config.system_disk_image)?.as_ref()
            == Some(&stamp.system_disk)
            && FileMetaStamp::capture_optional(&config.esp_disk_image)?.as_ref()
                == Some(&stamp.esp_disk)
            && FileMetaStamp::capture_optional(&config.image_dir.join(EARLY_SYSTEM_IMAGE_PATH))?
                .as_ref()
                == Some(&stamp.early_system)
            && FileMetaStamp::capture_optional(
                &config.image_dir.join(EARLY_SYSTEM_IMAGE_SIGNATURE_PATH),
            )?
            .as_ref()
                == Some(&stamp.early_system_sig)
            && FileMetaStamp::capture_optional(&config.boot_efi_path())? == stamp.boot_efi
            && FileMetaStamp::capture_optional(&config.image_dir.join("nucleus.elf.sig"))?
                == stamp.nucleus_sig
            && config.build_dir.join("runtime-libs/noble/root").is_dir() == stamp.noble_root_present,
    )
}

fn write_stage_stamp(config: &Config, input_digest: String) -> Result<()> {
    let stamp = StageStamp {
        version: STAGE_STAMP_VERSION,
        input_digest,
        system_disk: FileMetaStamp::capture_optional(&config.system_disk_image)?
            .context("missing staged system disk image after write")?,
        esp_disk: FileMetaStamp::capture_optional(&config.esp_disk_image)?
            .context("missing staged ESP disk image after write")?,
        early_system: FileMetaStamp::capture_optional(
            &config.image_dir.join(EARLY_SYSTEM_IMAGE_PATH),
        )?
        .context("missing early-system.img after write")?,
        early_system_sig: FileMetaStamp::capture_optional(
            &config.image_dir.join(EARLY_SYSTEM_IMAGE_SIGNATURE_PATH),
        )?
        .context("missing early-system.img.sig after write")?,
        boot_efi: FileMetaStamp::capture_optional(&config.boot_efi_path())?,
        nucleus_sig: FileMetaStamp::capture_optional(&config.image_dir.join("nucleus.elf.sig"))?,
        noble_root_present: config.build_dir.join("runtime-libs/noble/root").is_dir(),
    };
    let path = stage_stamp_path(config);
    let tmp = config.build_dir.join(format!("{STAGE_STAMP_FILE}.tmp"));
    fs::write(&tmp, serde_json::to_vec(&stamp)?)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

/// Per-phase wall time of a full restage, always printed: a restage is the
/// slow path, and its cost split must be visible without a special flag.
struct StagePhases {
    started: std::time::Instant,
    previous: std::time::Instant,
    steps: Vec<(&'static str, std::time::Duration)>,
}

impl StagePhases {
    fn new() -> Self {
        let now = std::time::Instant::now();
        Self { started: now, previous: now, steps: Vec::new() }
    }

    fn mark(&mut self, name: &'static str) {
        let now = std::time::Instant::now();
        self.steps.push((name, now.duration_since(self.previous)));
        self.previous = now;
    }

    fn report(&self) {
        for (name, elapsed) in &self.steps {
            eprintln!("stage: timing {name}={:.3}s", elapsed.as_secs_f64());
        }
        eprintln!("stage: timing total={:.3}s", self.started.elapsed().as_secs_f64());
    }
}

pub(crate) fn stage(config: &Config) -> Result<()> {
    let manifests = load_manifests(&config.root_dir)?;
    let input_digest = compute_stage_fingerprint(config, &manifests)?;
    if stage_stamp_matches(config, &input_digest)? {
        return Ok(());
    }
    let _ = fs::remove_file(stage_stamp_path(config));
    let mut phases = StagePhases::new();

    remove_dir_if_exists(&config.image_dir)?;
    remove_dir_if_exists(&config.data_image_dir)?;
    fs::create_dir_all(&config.data_image_dir)?;
    cleanup_stale_build_paths(config)?;
    phases.mark("clean");

    stage_image_asset_overlay(&config.image_asset_overlay_dir, &config.image_dir)?;
    let runtime_baseline = runtime_libs::RuntimeBaseline::capture(&config.image_dir)?;
    phases.mark("overlay+baseline");
    apply_configured_autostart_policy(config)?;

    for manifest in &manifests {
        stage_manifest(config, manifest)?;
    }
    phases.mark("manifests");
    // The kernel bootstrap allowlist spawns rootd and its five boot services
    // without loaderd, so their stamps are proven here instead of at spawn.
    crate::native_abi::verify_staged_native_elfs(config, &manifests)?;
    let prebuilt_elfs = runtime_libs::stage_prebuilt_app_runtime_libraries(config, &manifests)?;
    phases.mark("prebuilt-runtime");
    stage_boot_manager(config)?;
    stage_nucleus_signature(config)?;

    let amdgpu_image_firmware_dir = config.amdgpu_image_firmware_dir();
    fs::create_dir_all(&amdgpu_image_firmware_dir)?;
    for basename in &config.amdgpu_required_firmware_basenames {
        let dst = amdgpu_image_firmware_dir.join(basename);
        copy_or_unpack_firmware(&config.amdgpu_firmware_dir, basename, &dst)?;
    }

    write_application_desktop_files(config, &manifests)?;
    write_desktop_registry(config, &manifests)?;
    write_runtime_launch_registry(config, &manifests)?;
    write_startup_registry(config, &manifests)?;
    verify_automatic_launch_catalog_coverage(config)?;
    write_windows_dll_registry(config, &manifests)?;
    write_linux_runtime_access_registry(config)?;
    write_runtime_env_registry(config)?;
    phases.mark("registries");
    for note in browser_runtime::stage_browser_runtime_files(config)? {
        eprintln!("stage: {note}");
    }
    generate_dynamic_linker_cache(&config.image_dir)?;
    materialize_image_file_aliases(&config.image_dir)?;
    phases.mark("ld-cache+aliases");
    runtime_baseline.verify(&config.image_dir)?;
    let library_uses = runtime_libs::verify_relocations_with_data(
        &config.image_dir,
        Some(&config.data_image_dir),
        &prebuilt_elfs,
    )?;
    library_cache::stage_plan(&config.image_dir, &library_uses)?;
    phases.mark("verify-relocations");
    write_early_system_image(config)?;
    phases.mark("early-image");
    write_boot_disks(config)?;
    phases.mark("boot-disks");
    write_stage_stamp(config, input_digest)?;
    phases.report();
    Ok(())
}

fn write_early_system_image(config: &Config) -> Result<()> {
    let signing_key =
        crate::storage_epoch::load_or_create_signing_key(&config.storage_epoch_signing_key)?;
    let image = build_early_system_image(
        &config.image_dir,
        EARLY_SYSTEM_BOOTSTRAP_PATHS,
        signing_key.verifying_key().to_bytes(),
    )?;
    let work_dir = config.build_dir.join("early-system");
    fs::create_dir_all(&work_dir)?;
    let image_path = work_dir.join("early-system.img");
    let signature_path = work_dir.join("early-system.img.sig");
    fs::write(&image_path, image)?;
    sign_detached_for_grub(config, &image_path, &signature_path)?;

    let staged_image = config.image_dir.join(EARLY_SYSTEM_IMAGE_PATH);
    let staged_signature = config.image_dir.join(EARLY_SYSTEM_IMAGE_SIGNATURE_PATH);
    if let Some(parent) = staged_image.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(&image_path, staged_image)?;
    fs::copy(&signature_path, staged_signature)?;
    Ok(())
}

fn build_early_system_image(
    image_dir: &Path,
    paths: &[&str],
    storage_epoch_verifying_key: [u8; 32],
) -> Result<Vec<u8>> {
    if paths.is_empty() || paths.len() > EARLY_SYSTEM_MAX_ENTRIES as usize {
        bail!("early-system allowlist count is outside the fixed ABI bound");
    }
    let mut paths = paths.to_vec();
    paths.sort_unstable();
    if paths.windows(2).any(|pair| pair[0] == pair[1]) {
        bail!("early-system allowlist contains a duplicate path");
    }

    let table_end = EARLY_SYSTEM_HEADER_BYTES
        .checked_add(
            paths
                .len()
                .checked_mul(EARLY_SYSTEM_ENTRY_BYTES)
                .context("early-system table size overflow")?,
        )
        .context("early-system table size overflow")?;
    let payload_offset = align_early_system_offset(table_end as u64)?;
    let mut payload_cursor = payload_offset;
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let source = image_dir.join(path);
        let bytes = fs::read(&source)
            .with_context(|| format!("missing early-system bootstrap file {}", source.display()))?;
        if bytes.is_empty() {
            bail!("early-system bootstrap file is empty: {path}");
        }
        payload_cursor = align_early_system_offset(payload_cursor)?;
        let len = u64::try_from(bytes.len()).context("early-system file is too large")?;
        let end = payload_cursor
            .checked_add(len)
            .context("early-system payload size overflow")?;
        let sha256: [u8; 32] = Sha256::digest(&bytes).into();
        let entry = EarlySystemEntry::new(path.as_bytes(), payload_cursor, len, sha256)
            .with_context(|| format!("invalid early-system path or range: {path}"))?;
        files.push((entry, bytes));
        payload_cursor = end;
    }

    let header = EarlySystemHeader::new(
        u32::try_from(files.len()).context("early-system entry count overflow")?,
        payload_offset,
        payload_cursor,
        storage_epoch_verifying_key,
    )
    .context("early-system header violates the fixed ABI")?;
    let image_len =
        usize::try_from(header.total_bytes).context("early-system image does not fit usize")?;
    let mut image = vec![0_u8; image_len];
    image[..EARLY_SYSTEM_HEADER_BYTES].copy_from_slice(
        &header
            .encode()
            .context("early-system header encoding failed")?,
    );
    for (index, (entry, bytes)) in files.into_iter().enumerate() {
        let record_start = EARLY_SYSTEM_HEADER_BYTES + index * EARLY_SYSTEM_ENTRY_BYTES;
        let record_end = record_start + EARLY_SYSTEM_ENTRY_BYTES;
        image[record_start..record_end].copy_from_slice(
            &entry
                .encode(header)
                .context("early-system entry encoding failed")?,
        );
        let payload_start = usize::try_from(entry.payload_offset)
            .context("early-system payload offset overflow")?;
        let payload_end = payload_start
            .checked_add(bytes.len())
            .context("early-system payload end overflow")?;
        image[payload_start..payload_end].copy_from_slice(&bytes);
    }
    Ok(image)
}

fn align_early_system_offset(value: u64) -> Result<u64> {
    value
        .checked_add(EARLY_SYSTEM_PAYLOAD_ALIGNMENT - 1)
        .map(|value| value / EARLY_SYSTEM_PAYLOAD_ALIGNMENT * EARLY_SYSTEM_PAYLOAD_ALIGNMENT)
        .context("early-system alignment overflow")
}

fn stage_manifest(config: &Config, manifest: &PackageManifest) -> Result<()> {
    let artifact = manifest.artifact_path(config);
    let staged = manifest.stage_path(config);

    match manifest.install.layout {
        InstallLayout::File => {
            if artifact.is_file() {
                copy_with_parent(&artifact, &staged)?;
                return Ok(());
            }
        }
        InstallLayout::Directory => {
            if artifact.is_dir() {
                stage_directory_manifest(&artifact, &staged)?;
                return Ok(());
            }
        }
    }

    Err(anyhow!(
        "missing staged artifact for package {} at {}",
        manifest.id,
        artifact.display()
    ))
}

fn stage_directory_manifest(src_root: &Path, dst_root: &Path) -> Result<()> {
    copy_tree_files(src_root, dst_root)
}

fn stage_boot_manager(config: &Config) -> Result<()> {
    let artifact = config.artifact_boot_efi_path();
    if artifact.is_file() {
        copy_with_parent(&artifact, &config.boot_efi_path())?;
    }
    Ok(())
}

fn stage_nucleus_signature(config: &Config) -> Result<()> {
    let nucleus = config.artifact_nucleus_elf_path();
    let signature = config.artifact_nucleus_signature_path();
    if !nucleus.is_file() {
        return Ok(());
    }

    if !signature.is_file() {
        bail!(
            "missing nucleus signature for {}; run cargo xtask build or set RUSTOS_GRUB_SIGNING_KEY before cargo xtask build-kernel",
            nucleus.display()
        );
    }

    ensure_signature_is_fresh(&nucleus, &signature)?;
    copy_with_parent(&signature, &config.image_dir.join("nucleus.elf.sig"))?;
    Ok(())
}

fn ensure_signature_is_fresh(input: &Path, signature: &Path) -> Result<()> {
    let input_modified = fs::metadata(input)?.modified()?;
    let signature_modified = fs::metadata(signature)?.modified()?;
    if signature_modified < input_modified {
        bail!(
            "stale nucleus signature: {} is older than {}; run cargo xtask build-kernel or cargo xtask build",
            signature.display(),
            input.display()
        );
    }

    Ok(())
}

const DISK_CACHE_PAGE_BYTES: usize = 64 * 1024;
const DISK_CACHE_SLOT_COUNT: usize = 256;

struct DiskCacheSlot {
    page_idx: u64,
    occupied: bool,
    dirty: bool,
    valid_len: usize,
    data: Vec<u8>,
}

impl DiskCacheSlot {
    fn new() -> Self {
        Self {
            page_idx: 0,
            occupied: false,
            dirty: false,
            valid_len: 0,
            data: vec![0_u8; DISK_CACHE_PAGE_BYTES],
        }
    }
}

/// Fixed-size write-back/read-ahead page cache for `fatfs` disk images so
/// sector/FAT/cluster accesses avoid thousands of unbuffered syscalls.
struct CachedDiskIo {
    file: std::fs::File,
    pos: u64,
    len: u64,
    writable: bool,
    slots: Vec<DiskCacheSlot>,
}

impl CachedDiskIo {
    fn new(file: std::fs::File, len: u64, writable: bool) -> Self {
        let slots = (0..DISK_CACHE_SLOT_COUNT)
            .map(|_| DiskCacheSlot::new())
            .collect();
        Self {
            file,
            pos: 0,
            len,
            writable,
            slots,
        }
    }

    fn read_exact_at(file: &std::fs::File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            while !buf.is_empty() {
                let n = file.read_at(buf, offset)?;
                if n == 0 {
                    buf.fill(0);
                    break;
                }
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            while !buf.is_empty() {
                let n = f.read(buf)?;
                if n == 0 {
                    buf.fill(0);
                    break;
                }
                buf = &mut buf[n..];
            }
            Ok(())
        }
    }

    fn write_all_at(file: &std::fs::File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            while !buf.is_empty() {
                let n = file.write_at(buf, offset)?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "failed to write cached disk page",
                    ));
                }
                buf = &buf[n..];
                offset += n as u64;
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(buf)
        }
    }

    fn evict_slot(&mut self, slot_idx: usize) -> std::io::Result<()> {
        let slot = &mut self.slots[slot_idx];
        if slot.occupied && slot.dirty && slot.valid_len > 0 {
            let offset = slot.page_idx * DISK_CACHE_PAGE_BYTES as u64;
            Self::write_all_at(&self.file, &slot.data[..slot.valid_len], offset)?;
            slot.dirty = false;
        }
        slot.occupied = false;
        slot.valid_len = 0;
        Ok(())
    }

    fn ensure_slot(&mut self, page_idx: u64, skip_load: bool) -> std::io::Result<usize> {
        let slot_idx = (page_idx as usize) & (DISK_CACHE_SLOT_COUNT - 1);
        if self.slots[slot_idx].occupied && self.slots[slot_idx].page_idx == page_idx {
            return Ok(slot_idx);
        }
        self.evict_slot(slot_idx)?;
        let page_offset = page_idx * DISK_CACHE_PAGE_BYTES as u64;
        let to_read = self
            .len
            .saturating_sub(page_offset)
            .min(DISK_CACHE_PAGE_BYTES as u64) as usize;
        let slot = &mut self.slots[slot_idx];
        if !skip_load && to_read > 0 {
            Self::read_exact_at(&self.file, &mut slot.data[..to_read], page_offset)?;
        } else {
            slot.data.fill(0);
        }
        slot.page_idx = page_idx;
        slot.occupied = true;
        slot.dirty = false;
        slot.valid_len = to_read;
        Ok(slot_idx)
    }
}

impl Read for CachedDiskIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let max_read = usize::try_from(self.len - self.pos).unwrap_or(usize::MAX);
        let total = buf.len().min(max_read);
        let mut done = 0;
        while done < total {
            let page_idx = self.pos / DISK_CACHE_PAGE_BYTES as u64;
            let in_page = (self.pos % DISK_CACHE_PAGE_BYTES as u64) as usize;
            let slot_idx = self.ensure_slot(page_idx, false)?;
            let avail = self.slots[slot_idx].valid_len.saturating_sub(in_page);
            let n = avail.min(total - done);
            if n == 0 {
                break;
            }
            buf[done..done + n].copy_from_slice(&self.slots[slot_idx].data[in_page..in_page + n]);
            done += n;
            self.pos += n as u64;
        }
        Ok(done)
    }
}

impl Write for CachedDiskIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.writable {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "disk cache opened read-only",
            ));
        }
        let mut done = 0;
        while done < buf.len() {
            let page_idx = self.pos / DISK_CACHE_PAGE_BYTES as u64;
            let in_page = (self.pos % DISK_CACHE_PAGE_BYTES as u64) as usize;
            let n = (DISK_CACHE_PAGE_BYTES - in_page).min(buf.len() - done);
            let full_overwrite = in_page == 0 && n == DISK_CACHE_PAGE_BYTES;
            let slot_idx = self.ensure_slot(page_idx, full_overwrite)?;
            let slot = &mut self.slots[slot_idx];
            slot.data[in_page..in_page + n].copy_from_slice(&buf[done..done + n]);
            slot.valid_len = slot.valid_len.max(in_page + n);
            slot.dirty = true;
            done += n;
            self.pos += n as u64;
            self.len = self.len.max(self.pos);
        }
        Ok(done)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.writable {
            return Ok(());
        }
        let mut dirty_pages = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                (slot.occupied && slot.dirty && slot.valid_len > 0).then_some((slot.page_idx, idx))
            })
            .collect::<Vec<_>>();
        dirty_pages.sort_unstable_by_key(|&(page_idx, _)| page_idx);
        for (page_idx, idx) in dirty_pages {
            let offset = page_idx * DISK_CACHE_PAGE_BYTES as u64;
            let len = self.slots[idx].valid_len;
            Self::write_all_at(&self.file, &self.slots[idx].data[..len], offset)?;
            self.slots[idx].dirty = false;
        }
        self.file.flush()
    }
}

impl Seek for CachedDiskIo {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(off) => i128::from(off),
            SeekFrom::End(off) => i128::from(self.len) + i128::from(off),
            SeekFrom::Current(off) => i128::from(self.pos) + i128::from(off),
        };
        if next < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "negative seek position",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

/// Builds both boot disks: the ESP disk the firmware boots and the system disk
/// GRUB reads the kernel from (the OS disk's P0 content).
fn write_boot_disks(config: &Config) -> Result<()> {
    write_system_disk_image(config)?;
    write_esp_disk_image(config)
}

fn write_esp_disk_image(config: &Config) -> Result<()> {
    crate::disk_image::write_esp_disk(
        &config.esp_disk_image,
        &config.boot_efi_path(),
        &crate::disk_image::DiskSizes::PRODUCT,
    )
    .with_context(|| format!("write ESP disk {}", config.esp_disk_image.display()))
}

/// The system tree as one FAT32 volume that fills the hidden system partition,
/// wrapped in a GPT disk. The volume is built and proven as a raw file first
/// (`fat_image` lays out and verifies whole volumes), then copied into the
/// partition.
fn write_system_disk_image(config: &Config) -> Result<()> {
    let sizes = crate::disk_image::DiskSizes::PRODUCT;
    let files = collect_image_files(&config.image_dir)?;
    let payload_bytes = files
        .iter()
        .map(|file| file.len)
        .try_fold(0_u64, |acc, len| {
            acc.checked_add(len).context("image payload is too large")
        })?;
    // The partition never holds writable state, so the payload only has to fit
    // with room for FAT metadata and cluster slack; `fat_image` reports an
    // exact shortfall if the volume still runs out of clusters.
    if payload_bytes.saturating_add(64 * 1024 * 1024) > sizes.system_bytes {
        bail!(
            "the system tree is {payload_bytes} bytes but the hidden system partition holds {} bytes; \
             raise DiskSizes::PRODUCT.system_bytes (existing OS disks must then be recreated)",
            sizes.system_bytes
        );
    }
    if let Some(parent) = config.system_disk_image.parent() {
        fs::create_dir_all(parent)?;
    }
    let raw_path = config.system_disk_image.with_extension("raw.tmp");
    let result = (|| -> Result<()> {
        let image = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&raw_path)?;
        image.set_len(sizes.system_bytes)?;
        let image = image.into_parts().0;
        // `fatfs` only formats the volume; the tree is laid out by `fat_image`.
        // NullTimeProvider-equivalent: every directory entry carries the zero FAT
        // date (reported by storage-fat as mtime=0), which keeps the image
        // reproducible and lets fontconfig's FcCacheTimeValid accept the
        // pre-generated /usr/share/fontconfig-cache/*.cache-12 files.
        {
            let mut formatted = fatfs::StdIoWrapper::new(CachedDiskIo::new(
                image.try_clone()?,
                sizes.system_bytes,
                true,
            ));
            fatfs::format_volume(
                &mut formatted,
                fatfs::FormatVolumeOptions::new()
                    .fat_type(fatfs::FatType::Fat32)
                    .bytes_per_sector(512)
                    .bytes_per_cluster(32 * 1024)
                    .volume_label(*b"RUSTOS     ")
                    .volume_id(0x5255_5354),
            )?;
            fatfs::Write::flush(&mut formatted)?;
        }
        fat_image::populate(&image, &files)?;
        image.sync_data()?;
        drop(image);
        verify_boot_disk_image_contract(&raw_path, &files)?;
        crate::disk_image::write_system_disk(&config.system_disk_image, &raw_path, &sizes)
    })();
    let _ = fs::remove_file(&raw_path);
    result.with_context(|| format!("write system disk {}", config.system_disk_image.display()))
}

fn verify_boot_disk_image_contract(boot_disk_image: &Path, files: &[ImageFile]) -> Result<()> {
    fat_image::verify(boot_disk_image, files)
}

fn sign_detached_for_grub(config: &Config, input: &Path, signature: &Path) -> Result<()> {
    remove_file_if_exists(signature)?;
    let gpg_home = config
        .rustos_gpg_home
        .clone()
        .unwrap_or_else(|| config.build_dir.join("dev-grub-gpg"));
    let signing_key = config
        .rustos_grub_signing_key
        .clone()
        .unwrap_or_else(|| String::from(DEFAULT_GRUB_DEV_KEY));
    let mut command = Command::new(&config.gpg);
    command
        .arg("--homedir")
        .arg(gpg_home)
        .arg("--batch")
        .arg("--yes")
        .arg("--pinentry-mode")
        .arg("loopback")
        .arg("--local-user")
        .arg(signing_key)
        .arg("--detach-sign")
        .arg("--output")
        .arg(signature)
        .arg(input);
    run_command(&mut command)
}

struct ImageFile {
    source: PathBuf,
    relative: String,
    len: u64,
}

fn collect_image_files(image_dir: &Path) -> Result<Vec<ImageFile>> {
    let mut files = Vec::new();
    for entry in WalkDir::new(image_dir) {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            bail!("unmaterialized image alias would be lost on FAT: {}", entry.path().display());
        }
        if !entry.file_type().is_file() { continue; }
        let path = entry.into_path();
        let relative = path.strip_prefix(image_dir)?.components()
            .map(|component| component.as_os_str().to_str().context("non-UTF8 image file name"))
            .collect::<Result<Vec<_>>>()?.join("/");
        // The loader lives on the ESP disk, never in the system partition.
        if relative.starts_with("EFI/") { continue; }
        let len = fs::metadata(&path)
            .map_err(|err| anyhow!("failed to stat image file {}: {err}", path.display()))?.len();
        files.push(ImageFile { source: path, relative, len });
    }
    files.sort_by(|lhs, rhs| lhs.relative.cmp(&rhs.relative));
    Ok(files)
}

#[cfg(test)]
fn ensure_fat_parent_dirs<D: fatfs::ReadWriteSeek, T: fatfs::TimeProvider>(
    root: &fatfs::Dir<'_, D, T, fatfs::LossyOemCpConverter>,
    path: &str,
) -> Result<()>
where
    D::Error: std::error::Error + Send + Sync + 'static,
{
    let Some((parent, _file_name)) = path.rsplit_once('/') else {
        return Ok(());
    };
    let mut current = String::new();
    for component in parent.split('/') {
        if component.is_empty() {
            continue;
        }
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(component);
        if root.open_dir(current.as_str()).is_ok() {
            continue;
        }
        root.create_dir(current.as_str())?;
    }
    Ok(())
}

fn write_application_desktop_files(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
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

fn write_desktop_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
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

fn write_runtime_launch_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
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

fn apply_configured_autostart_policy(config: &Config) -> Result<()> {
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

fn write_startup_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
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
fn verify_automatic_launch_catalog_coverage(config: &Config) -> Result<()> {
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

fn write_windows_dll_registry(config: &Config, manifests: &[PackageManifest]) -> Result<()> {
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

fn write_linux_runtime_access_registry(config: &Config) -> Result<()> {
    let mut policy = RuntimeAccessRegistry::default();
    for dir in DEFAULT_RUNTIME_LIBRARY_DIRS {
        policy.allow_dir(dir);
    }
    for file in DEFAULT_RUNTIME_LINKER_FILES {
        policy.allow_file(file);
    }
    policy.allow_dir(DEFAULT_RUNTIME_LINKER_INCLUDE_DIR);
    for dir in DEFAULT_RUNTIME_ASSET_DIRS {
        policy.allow_dir(dir);
    }
    for file in DEFAULT_RUNTIME_ASSET_FILES {
        policy.allow_file(file);
    }

    let mut visited = Vec::new();
    load_runtime_linker_config_file(
        &config.image_dir,
        "/etc/ld.so.conf",
        &mut policy,
        &mut visited,
    );

    let mut lines = Vec::new();
    for dir in policy.dirs {
        lines.push(format!("kind=dir\tpath={}", registry_value(&dir)?));
    }
    for file in policy.files {
        lines.push(format!("kind=file\tpath={}", registry_value(&file)?));
    }
    write_registry_lines(
        config.image_dir.join(LINUX_RUNTIME_ACCESS_REGISTRY_PATH),
        &lines,
    )
}

fn write_runtime_env_registry(config: &Config) -> Result<()> {
    let mut lines = Vec::new();
    push_runtime_env_scope(&mut lines, "init", DEFAULT_INIT_ENV)?;
    push_runtime_env_scope(&mut lines, "runtime", DEFAULT_RUNTIME_ENV)?;
    write_registry_lines(config.image_dir.join(RUNTIME_ENV_REGISTRY_PATH), &lines)
}

fn push_runtime_env_scope(
    lines: &mut Vec<String>,
    scope: &str,
    entries: &[(&str, &str)],
) -> Result<()> {
    for (key, value) in entries {
        // A malformed template would otherwise only surface as a failed launch
        // on the target: reject it at build time with the same grammar.
        let template = session_profile::Template::parse(value)
            .map_err(|error| anyhow!("runtime env {scope}/{key}={value:?}: {error}"))?;
        if scope == "init" && !template.is_literal() {
            bail!("runtime env {scope}/{key}={value:?}: placeholders are not allowed in the init scope");
        }
        lines.push(format!(
            "scope={}\tkey={}\tvalue={}",
            registry_value(scope)?,
            registry_value(key)?,
            registry_value(value)?,
        ));
    }
    Ok(())
}

fn write_registry_lines(path: PathBuf, lines: &[String]) -> Result<()> {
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

fn registry_value(value: &str) -> Result<String> {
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

fn join_registry_list(items: &[String]) -> Result<String> {
    Ok(items
        .iter()
        .map(|item| registry_list_item(item))
        .collect::<Result<Vec<_>>>()?
        .join("|"))
}

fn registry_deps(deps: &[String]) -> Result<String> {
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

#[derive(Default)]
struct RuntimeAccessRegistry {
    dirs: Vec<String>,
    files: Vec<String>,
}

impl RuntimeAccessRegistry {
    fn allow_dir(&mut self, path: &str) {
        let Some(path) = normalize_runtime_access_path(path) else {
            return;
        };
        push_unique_string(&mut self.dirs, path);
    }

    fn allow_file(&mut self, path: &str) {
        let Some(path) = normalize_runtime_access_path(path) else {
            return;
        };
        push_unique_string(&mut self.files, path);
    }
}

fn load_runtime_linker_config_file(
    image_dir: &Path,
    path: &str,
    policy: &mut RuntimeAccessRegistry,
    visited: &mut Vec<String>,
) {
    let Some(path) = normalize_runtime_access_path(path) else {
        return;
    };
    if visited.iter().any(|current| current == &path) {
        return;
    }
    visited.push(path.clone());
    policy.allow_file(path.as_str());

    let host_path = image_path_for_absolute(image_dir, path.as_str());
    let Ok(text) = fs::read_to_string(&host_path) else {
        return;
    };
    for raw_line in text.lines() {
        let line = strip_runtime_config_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(include_spec) = parse_runtime_config_include(line) {
            load_runtime_linker_config_include(image_dir, include_spec, policy, visited);
            continue;
        }
        policy.allow_dir(line);
    }
}

fn load_runtime_linker_config_include(
    image_dir: &Path,
    include_spec: &str,
    policy: &mut RuntimeAccessRegistry,
    visited: &mut Vec<String>,
) {
    let Some(include_path) = normalize_runtime_access_path(include_spec) else {
        return;
    };
    if !include_path.contains('*') {
        load_runtime_linker_config_file(image_dir, include_path.as_str(), policy, visited);
        return;
    }

    let (dir, pattern) = split_runtime_include_path(include_path.as_str());
    let host_dir = image_path_for_absolute(image_dir, dir);
    let Ok(entries) = fs::read_dir(&host_dir) else {
        return;
    };
    let mut names = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect::<Vec<_>>();
    names.sort();
    for name in names {
        if !runtime_config_pattern_matches(pattern, name.as_str()) {
            continue;
        }
        let child = if dir == "/" {
            format!("/{name}")
        } else {
            format!("{dir}/{name}")
        };
        load_runtime_linker_config_file(image_dir, child.as_str(), policy, visited);
    }
}

fn image_path_for_absolute(image_dir: &Path, path: &str) -> PathBuf {
    image_dir.join(path.trim_start_matches('/'))
}

fn normalize_runtime_access_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return None;
    }

    let mut components = Vec::new();
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            components.pop();
            continue;
        }
        components.push(component);
    }

    let mut normalized = String::from("/");
    for (index, component) in components.iter().enumerate() {
        if index != 0 {
            normalized.push('/');
        }
        normalized.push_str(component);
    }
    Some(normalized)
}

fn split_runtime_include_path(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("/", path))
}

fn strip_runtime_config_comment(line: &str) -> &str {
    line.split_once('#')
        .map(|(before, _)| before)
        .unwrap_or(line)
}

fn parse_runtime_config_include(line: &str) -> Option<&str> {
    let mut parts = line.split_whitespace();
    let directive = parts.next()?;
    if directive != "include" {
        return None;
    }
    parts.next()
}

fn runtime_config_pattern_matches(pattern: &str, text: &str) -> bool {
    let pattern = pattern.as_bytes();
    let text = text.as_bytes();
    let (mut p, mut t) = (0usize, 0usize);
    let mut star = None;
    let mut retry_t = 0usize;

    while t < text.len() {
        if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
            continue;
        }
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry_t = t;
            continue;
        }
        if let Some(star_index) = star {
            p = star_index + 1;
            retry_t += 1;
            t = retry_t;
            continue;
        }
        return false;
    }

    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn push_unique_string(dest: &mut Vec<String>, value: String) {
    if dest.iter().any(|current| current == &value) {
        return;
    }
    dest.push(value);
}

fn path_join_unix(prefix: &str, suffix: &Path) -> Result<String> {
    let suffix = suffix
        .to_str()
        .with_context(|| format!("non-utf8 relative path: {}", suffix.display()))?
        .replace('\\', "/");
    Ok(format!("{prefix}/{suffix}"))
}

fn cleanup_stale_build_paths(config: &Config) -> Result<()> {
    // Keep staging cleanup bounded to known stale paths; a broad build tree walk
    // makes `cargo xtask stage` slower and can remove still-valid artifacts.
    for relative in STALE_BUILD_DIRS {
        remove_dir_if_exists(&config.build_dir.join(relative))?;
    }

    remove_file_if_exists(&config.image_dir.join("startup.nsh"))?;

    for relative in STALE_BUILD_FILES {
        remove_file_if_exists(&config.build_dir.join(relative))?;
    }

    for relative in STALE_ROOT_FILES {
        remove_file_if_exists(&config.root_dir.join(relative))?;
    }

    Ok(())
}

include!("finalization.rs");

#[cfg(test)]
mod tests {
    #[test]
    fn system_partition_slot_is_fixed_and_large_enough_for_the_system_tree() {
        const MIB: u64 = 1024 * 1024;
        let sizes = crate::disk_image::DiskSizes::PRODUCT;
        // A fixed slot lets a refresh leave `C:` where it is.
        assert_eq!(sizes.system_bytes, 4096 * MIB);
        assert!(sizes.c_bytes >= 4096 * MIB, "Windows installers check C: free space");
        assert!(sizes.esp_bytes >= 64 * MIB, "FAT32 needs a volume of this size");
    }

    use super::{
        EARLY_SYSTEM_BOOTSTRAP_PATHS, ImageFile, build_early_system_image, ensure_fat_parent_dirs,
        registry_deps, verify_boot_disk_image_contract, collect_image_files,
        materialize_image_file_aliases, write_system_disk_image, copy_tree_files, Config,
    };
    use boot_protocol::{
        EARLY_SYSTEM_ENTRY_BYTES, EARLY_SYSTEM_HEADER_BYTES, EarlySystemEntry, EarlySystemHeader,
    };
    use fatfs::{Seek as _, Write as _};
    use std::fs::{self, OpenOptions};
    use std::path::Path;

    #[test]
    fn staged_runtime_env_registry_holds_templates_only() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::from_env().unwrap();
        config.image_dir = temp.path().join("image");
        super::write_runtime_env_registry(&config).unwrap();
        let text = fs::read_to_string(config.image_dir.join(super::RUNTIME_ENV_REGISTRY_PATH)).unwrap();
        let rows: Vec<(&str, &str, &str)> = text
            .lines()
            .map(|line| {
                let mut fields = line.split('\t').map(|field| field.split_once('=').unwrap().1);
                (fields.next().unwrap(), fields.next().unwrap(), fields.next().unwrap())
            })
            .collect();
        // No resolved uid, profile path or volume assumption reaches the image.
        for (scope, key, value) in &rows {
            assert!(!value.contains("/data"), "{scope}/{key}={value}");
            assert!(!value.contains("/partitions"), "{scope}/{key}={value}");
            assert!(!value.contains("/run/user"), "{scope}/{key}={value}");
            assert!(!value.contains("1000"), "{scope}/{key}={value}");
            assert!(!value.contains("/tmp"), "{scope}/{key}={value}");
            assert!(!value.contains("wayland-0"), "{scope}/{key}={value}");
        }
        let get = |scope: &str, key: &str| {
            rows.iter().find(|row| row.0 == scope && row.1 == key).map(|row| row.2)
        };
        assert_eq!(get("runtime", "HOME"), Some("{profile_root}/home"));
        assert_eq!(get("runtime", "XDG_CONFIG_HOME"), Some("{profile_root}/config"));
        assert_eq!(get("runtime", "XDG_CACHE_HOME"), Some("{profile_root}/cache"));
        assert_eq!(get("runtime", "XDG_RUNTIME_DIR"), Some("{runtime_dir}"));
        assert_eq!(get("runtime", "TMPDIR"), Some("{temp_dir}"));
        assert_eq!(get("runtime", "WAYLAND_DISPLAY"), Some("{wayland_display}"));
        assert_eq!(get("runtime", "DBUS_SESSION_BUS_ADDRESS"), Some("unix:path={runtime_dir}/bus"));
        assert!(rows.iter().filter(|row| row.0 == "init").all(|row| !row.2.contains('{')));
    }

    #[test]
    fn default_env_tables_use_only_known_placeholders() {
        for (key, value) in super::DEFAULT_RUNTIME_ENV.iter().chain(super::DEFAULT_INIT_ENV) {
            session_profile::Template::parse(value)
                .unwrap_or_else(|error| panic!("{key}={value}: {error}"));
        }
        // The staging step refuses an unknown placeholder or an init-scope one.
        let mut lines = Vec::new();
        assert!(super::push_runtime_env_scope(&mut lines, "runtime", &[("K", "/run/user/{uid}")]).is_err());
        assert!(super::push_runtime_env_scope(&mut lines, "runtime", &[("K", "{runtime_dir")]).is_err());
        assert!(super::push_runtime_env_scope(&mut lines, "init", &[("K", "{runtime_dir}")]).is_err());
        assert!(lines.is_empty());
    }

    #[test]
    fn every_package_manifest_env_value_is_a_valid_template() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for manifest in crate::package_manifest::load_manifests(&root).unwrap() {
            for entry in &manifest.desktop.entries {
                for item in &entry.env {
                    let (key, value) = item.split_once('=').unwrap_or((item, ""));
                    session_profile::Template::parse(value)
                        .unwrap_or_else(|error| panic!("{}: {key}: {error}", manifest.id));
                }
            }
        }
    }

    #[test]
    fn a_manifest_job_request_round_trips_through_both_registries_to_the_runtime_readers() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::from_env().unwrap();
        config.image_dir = temp.path().join("image");
        config.artifact_dir = temp.path().join("artifacts");
        let mut manifest: crate::package_manifest::PackageManifest = toml::from_str(
            include_str!("../../../../apps/chrome/RUSTOS.package.toml.example"),
        ).unwrap();
        // A session-startup entry is the one the runtime-launch registry keeps.
        manifest.startup = super::StartupMode::Session;
        // The example documents the request as optional; declare one explicitly.
        manifest.desktop.entries[0].request_processes = Some(24);
        manifest.desktop.entries[0].request_threads = Some(144);
        let artifact = manifest.artifact_path(&config);
        std::fs::create_dir_all(&artifact).unwrap();
        std::fs::write(artifact.join("chrome"), b"browser fixture").unwrap();
        let manifests = [manifest];
        super::write_application_desktop_files(&config, &manifests).unwrap();
        super::write_desktop_registry(&config, &manifests).unwrap();
        super::write_runtime_launch_registry(&config, &manifests).unwrap();
        let declared = runtime_control::ApplicationRequest {
            processes: 24,
            threads: 144,
            memory_pages_per_process: 0,
        };
        let applications = config.image_dir.join(super::APPLICATIONS_DIR);
        let from_desktop =
            runtime_control::load_desktop_program_entries(applications.to_str().unwrap()).unwrap();
        assert_eq!(from_desktop.len(), 1);
        assert_eq!(from_desktop[0].application_request, declared);
        let registry = config.image_dir.join(super::RUNTIME_LAUNCH_REGISTRY_PATH);
        let from_registry =
            runtime_control::load_runtime_launch_program_entries(registry.to_str().unwrap())
                .unwrap();
        assert_eq!(from_registry.len(), 1);
        assert_eq!(from_registry[0].application_request, declared);
        // A package that requests nothing is written as zeros / absent keys and
        // reads back as "derived defaults".
        let mut plain = manifests[0].clone();
        plain.desktop.entries[0].request_processes = None;
        plain.desktop.entries[0].request_threads = None;
        let plain = [plain];
        super::write_application_desktop_files(&config, &plain).unwrap();
        super::write_runtime_launch_registry(&config, &plain).unwrap();
        let text = std::fs::read_to_string(applications.join("chrome.desktop")).unwrap();
        assert!(!text.contains("X-RustOS-Request"), "{text}");
        let from_registry =
            runtime_control::load_runtime_launch_program_entries(registry.to_str().unwrap())
                .unwrap();
        assert!(!from_registry[0].application_request.is_declared());
        assert!(std::fs::read_to_string(&registry).unwrap()
            .contains("request_processes=0\trequest_threads=0\trequest_memory_pages=0"));
    }

    #[test]
    fn signed_runtime_catalog_covers_retired_desktop_launch_projections() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::from_env().unwrap();
        config.image_dir = temp.path().join("image");
        config.artifact_dir = temp.path().join("artifacts");
        let template: crate::package_manifest::PackageManifest = toml::from_str(
            include_str!("../../../../apps/chrome/RUSTOS.package.toml.example"),
        ).unwrap();
        let mut desktop = template.clone();
        desktop.id = "desktop-owned".into();
        desktop.startup = super::StartupMode::Desktop;
        let mut autostart = template.clone();
        autostart.id = "autostart-owned".into();
        let mut init = template.clone();
        init.id = "init-owned".into();
        init.startup = super::StartupMode::Init;
        let mut session = template.clone();
        session.id = "session-owned".into();
        session.startup = super::StartupMode::Session;
        let manifests = [desktop, autostart, init, session, template];
        for manifest in &manifests {
            let artifact = manifest.artifact_path(&config);
            std::fs::create_dir_all(&artifact).unwrap();
            std::fs::write(artifact.join("chrome"), b"browser fixture").unwrap();
        }
        let autostart_dir = config.image_dir.join("etc/xdg/autostart");
        std::fs::create_dir_all(&autostart_dir).unwrap();
        std::fs::write(
            autostart_dir.join("autostart-owned.desktop"),
            "[Desktop Entry]\nType=Application\n",
        ).unwrap();
        super::write_desktop_registry(&config, &manifests).unwrap();
        super::write_runtime_launch_registry(&config, &manifests).unwrap();
        super::write_startup_registry(&config, &manifests).unwrap();
        super::verify_automatic_launch_catalog_coverage(&config).unwrap();

        let runtime = config.image_dir.join(super::RUNTIME_LAUNCH_REGISTRY_PATH);
        let original = std::fs::read_to_string(&runtime).unwrap();
        assert!(!original.contains("desktop_id=chrome.desktop"));
        let admitted = runtime_control::load_runtime_launch_program_entries(runtime.to_str().unwrap()).unwrap()
            .into_iter()
            .filter(|entry| entry.runtime_owns_automatic_launch())
            .map(|entry| entry.desktop_file_id)
            .collect::<Vec<_>>();
        assert_eq!(admitted, ["autostart-owned.desktop", "desktop-owned.desktop", "session-owned.desktop"]);
        let startup = config.image_dir.join(super::STARTUP_REGISTRY_PATH);
        let startup = runtime_control::load_startup_entries(startup.to_str().unwrap()).unwrap();
        assert!(startup.iter().any(|entry| entry.mode == runtime_control::StartupMode::Init
            && entry.desktop_file_id == "init-owned.desktop"));
        for id in ["desktop-owned.desktop", "autostart-owned.desktop"] {
            assert!(original.contains(id));
            let missing = original.lines().filter(|line| !line.contains(id))
                .collect::<Vec<_>>().join("\n");
            std::fs::write(&runtime, missing).unwrap();
            let error = super::verify_automatic_launch_catalog_coverage(&config).unwrap_err();
            assert!(error.to_string().contains(id), "{error:#}");
        }
        let mismatched = original.replace("package_id=desktop-owned\t", "package_id=wrong\t");
        assert_ne!(mismatched, original);
        std::fs::write(&runtime, mismatched).unwrap();
        let error = super::verify_automatic_launch_catalog_coverage(&config).unwrap_err();
        assert!(error.to_string().contains("disagrees with its signed runtime policy"), "{error:#}");

        std::fs::write(&runtime, format!("{original}{original}")).unwrap();
        let error = super::verify_automatic_launch_catalog_coverage(&config).unwrap_err();
        assert!(error.to_string().contains("duplicate runtime launch identity"), "{error:#}");
    }

    #[test]
    fn imported_chrome_is_visible_without_any_boot_launch_entry() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::from_env().unwrap();
        config.image_dir = temp.path().join("image");
        config.artifact_dir = temp.path().join("artifacts");
        let manifest: crate::package_manifest::PackageManifest = toml::from_str(
            include_str!("../../../../apps/chrome/RUSTOS.package.toml.example"),
        ).unwrap();
        let artifact = manifest.artifact_path(&config);
        std::fs::create_dir_all(&artifact).unwrap();
        std::fs::write(artifact.join("chrome"), b"browser fixture").unwrap();
        super::stage_manifest(&config, &manifest).unwrap();
        let manifests = [manifest];
        super::write_application_desktop_files(&config, &manifests).unwrap();
        super::write_desktop_registry(&config, &manifests).unwrap();
        super::write_runtime_launch_registry(&config, &manifests).unwrap();
        super::write_startup_registry(&config, &manifests).unwrap();
        let desktop = std::fs::read_to_string(config.image_dir.join(super::DESKTOP_REGISTRY_PATH)).unwrap();
        for field in ["display_name=Google Chrome", "startup=none", "no_display=0", "autostart_enabled=0", "image=apps/chrome/chrome"] {
            assert!(desktop.contains(field), "{desktop}");
        }
        let entry = std::fs::read_to_string(config.image_dir.join(super::APPLICATIONS_DIR).join("chrome.desktop")).unwrap();
        assert!(entry.contains("X-RustOS-Startup=none"));
        assert!(entry.contains("NoDisplay=false"));
        for registry in [super::STARTUP_REGISTRY_PATH, super::RUNTIME_LAUNCH_REGISTRY_PATH] {
            assert!(std::fs::read_to_string(config.image_dir.join(registry)).unwrap().trim().is_empty());
        }
        assert!(!config.image_dir.join("etc/xdg/autostart/chrome.desktop").exists());
        let mut disabled_fuzzer = manifests[0].clone();
        disabled_fuzzer.id = super::ABI_FUZZ_PACKAGE_ID.into();
        config.project.fuzzing.enabled = false;
        super::write_application_desktop_files(&config, &[disabled_fuzzer]).unwrap();
        assert!(!config.image_dir.join(super::APPLICATIONS_DIR).join("abifuzz.desktop").exists());
        assert_eq!(std::fs::read(config.image_dir.join("apps/chrome/chrome")).unwrap(), b"browser fixture");
    }

    #[test]
    fn non_system_apps_stage_onto_c_and_register_under_partitions_c() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let manifests = crate::package_manifest::load_manifests(&root).unwrap();
        let system_only: std::collections::BTreeSet<&str> = ["mesavirgl", "smpqual"].into_iter().collect();
        let app_manifests: Vec<_> = manifests
            .iter()
            .filter(|m| m.kind == crate::package_manifest::PackageKind::App)
            .collect();
        assert!(!app_manifests.is_empty());
        for manifest in &app_manifests {
            let expected = if system_only.contains(manifest.id.as_str()) {
                crate::package_manifest::InstallPartition::System
            } else {
                crate::package_manifest::InstallPartition::Data
            };
            assert_eq!(
                manifest.install.partition,
                expected,
                "package {} must use partition {:?} (system holds only mesavirgl + smpqual)",
                manifest.id,
                expected
            );
        }

        let temp = tempfile::tempdir().unwrap();
        let mut config = crate::config::Config::from_env().unwrap();
        config.image_dir = temp.path().join("image");
        config.data_image_dir = temp.path().join("data-image");
        config.artifact_dir = temp.path().join("artifacts");
        let mut data_app: crate::package_manifest::PackageManifest = toml::from_str(
            include_str!("../../../../apps/execsmoke/RUSTOS.package.toml"),
        )
        .unwrap();
        let artifact = data_app.artifact_path(&config);
        std::fs::create_dir_all(artifact.parent().unwrap()).unwrap();
        std::fs::write(&artifact, b"execsmoke fixture").unwrap();
        data_app.startup = super::StartupMode::Session;
        let list = [data_app.clone()];
        super::stage_manifest(&config, &data_app).unwrap();
        assert!(!config.image_dir.join(&data_app.install.path).exists());
        assert_eq!(
            std::fs::read(config.data_image_dir.join(&data_app.install.path)).unwrap(),
            b"execsmoke fixture"
        );
        super::write_application_desktop_files(&config, &list).unwrap();
        super::write_desktop_registry(&config, &list).unwrap();
        super::write_runtime_launch_registry(&config, &list).unwrap();
        super::write_startup_registry(&config, &list).unwrap();
        let desktop = std::fs::read_to_string(config.image_dir.join(super::DESKTOP_REGISTRY_PATH)).unwrap();
        assert!(desktop.contains("exec=/partitions/C/apps/execsmoke/execsmoke.elf"), "{desktop}");
        assert!(desktop.contains("args=/partitions/C/apps/execsmoke/execsmoke.elf|execve"), "{desktop}");
        let launch = std::fs::read_to_string(config.image_dir.join(super::RUNTIME_LAUNCH_REGISTRY_PATH)).unwrap();
        assert!(launch.contains("exec=/partitions/C/apps/execsmoke/execsmoke.elf"), "{launch}");
        let startup = std::fs::read_to_string(config.image_dir.join(super::STARTUP_REGISTRY_PATH)).unwrap();
        assert!(startup.contains("exec=/partitions/C/apps/execsmoke/execsmoke.elf"), "{startup}");
        let desktop_file = std::fs::read_to_string(config.image_dir.join(super::APPLICATIONS_DIR).join("execsmoke-1.desktop")).unwrap();
        assert!(desktop_file.contains("Exec=/partitions/C/apps/execsmoke/execsmoke.elf execve"), "{desktop_file}");
    }

    #[test]
    fn registry_deps_join_package_ids_with_commas() {
        let deps = vec!["runtimed".to_string(), "sessiond".to_string()];

        assert_eq!(registry_deps(&deps).unwrap(), "runtimed,sessiond");
    }

    #[test]
    fn early_system_image_is_deterministic_sorted_and_bounded() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir_all(root.join("services/a")).unwrap();
        std::fs::create_dir_all(root.join("services/b")).unwrap();
        std::fs::write(root.join("services/a/a.elf"), b"alpha").unwrap();
        std::fs::write(root.join("services/b/b.elf"), b"beta").unwrap();

        let image =
            build_early_system_image(root, &["services/b/b.elf", "services/a/a.elf"], [0x5a; 32])
                .unwrap();
        let header = EarlySystemHeader::decode(&image).unwrap();
        assert_eq!(header.entry_count, 2);
        assert_eq!(header.total_bytes as usize, image.len());
        let first = EarlySystemEntry::decode(
            &image[EARLY_SYSTEM_HEADER_BYTES..EARLY_SYSTEM_HEADER_BYTES + EARLY_SYSTEM_ENTRY_BYTES],
            header,
        )
        .unwrap();
        assert_eq!(first.path_bytes(), Some(b"services/a/a.elf".as_slice()));
        let start = first.payload_offset as usize;
        let end = start + first.payload_len as usize;
        assert_eq!(&image[start..end], b"alpha");
    }

    #[test]
    fn early_system_allowlist_contains_the_minimal_dynamic_runtime_closure() {
        for required in [
            "apps/smpqual/smpqual.elf",
            "etc/ld.so.cache",
            "lib64/ld-linux-x86-64.so.2",
            "lib/x86_64-linux-gnu/libc.so.6",
            "lib/x86_64-linux-gnu/libgcc_s.so.1",
            "services/uiserver/uiserver.elf",
        ] {
            assert!(
                EARLY_SYSTEM_BOOTSTRAP_PATHS.contains(&required),
                "missing early-system dynamic runtime dependency {required}"
            );
        }
    }

    #[test]
    fn registry_list_items_reject_the_list_separator() {
        assert_eq!(
            super::join_registry_list(&["a".into(), "b=c".into()]).unwrap(),
            "a|b=c"
        );
        assert!(super::join_registry_list(&["a|b".into()]).is_err());
    }

    #[test]
    fn registry_deps_allow_empty_dependency_list() {
        let deps = Vec::new();

        assert_eq!(registry_deps(&deps).unwrap(), "");
    }

    #[test]
    fn registry_deps_reject_registry_whitespace() {
        let deps = vec!["bad\tdep".to_string()];

        assert!(registry_deps(&deps).is_err());
    }

    #[test]
    fn registry_deps_rejects_embedded_commas() {
        let deps = vec!["runtimed,sessiond".to_string()];

        assert!(registry_deps(&deps).is_err());
    }

    #[test]
    fn image_aliases_are_materialized_and_survive_fat_serialization() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        let image = temp.path().join("image");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("libfoo.so.1.0"), b"library payload").unwrap();
        symlink("libfoo.so.1.0", source.join("libfoo.so.1")).unwrap();
        copy_tree_files(&source, &image).unwrap();
        assert!(fs::symlink_metadata(source.join("libfoo.so.1")).unwrap().is_symlink());
        assert!(!fs::symlink_metadata(image.join("libfoo.so.1")).unwrap().is_symlink());
        // Model the additional alias introduced after copying by ldconfig.
        symlink("libfoo.so.1.0", image.join("libfoo.so")).unwrap();
        assert!(collect_image_files(&image).is_err(), "never silently omit a verified alias");
        materialize_image_file_aliases(&image).unwrap();
        let files = collect_image_files(&image).unwrap();
        assert_eq!(files.iter().map(|file| file.relative.as_str()).collect::<Vec<_>>(),
            ["libfoo.so", "libfoo.so.1", "libfoo.so.1.0"]);
        let mut config = Config::from_env().unwrap();
        config.image_dir = image;
        config.system_disk_image = temp.path().join("alias-system.img");
        // This reopens the actual FAT volume and compares every alias payload.
        write_system_disk_image(&config).unwrap();
        assert!(!temp.path().join("alias-system.raw.tmp").exists(), "the raw volume is not left behind");
    }

    #[test]
    fn source_and_final_image_reject_escaping_dangling_and_directory_aliases() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir_all(source.join("directory")).unwrap();
        let outside = temp.path().join("outside");
        fs::write(&outside, b"not an image file").unwrap();
        let alias = source.join("alias");
        for target in [outside.as_path(), Path::new("missing"), Path::new("directory")] {
            symlink(target, &alias).unwrap();
            assert!(copy_tree_files(&source, &temp.path().join("dest")).is_err());
            assert!(materialize_image_file_aliases(&source).is_err());
            fs::remove_file(&alias).unwrap();
        }
    }

    #[test]
    fn boot_disk_contract_reopens_every_staged_file() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("rootd.elf");
        let payload = b"rootd bootstrap payload";
        std::fs::write(&source, payload).unwrap();
        let boot_disk = temp.path().join("rustos-system.img");
        let image_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&boot_disk)
            .unwrap();
        image_file.set_len(2 * 1024 * 1024).unwrap();
        let mut image = fatfs::StdIoWrapper::new(image_file);
        fatfs::format_volume(&mut image, fatfs::FormatVolumeOptions::new()).unwrap();
        image.seek(fatfs::SeekFrom::Start(0)).unwrap();
        let fs = fatfs::FileSystem::new(image, fatfs::FsOptions::new()).unwrap();
        {
            let root = fs.root_dir();
            let relative = "services/rootd/rootd.elf";
            ensure_fat_parent_dirs(&root, relative).unwrap();
            let mut staged = root.create_file(relative).unwrap();
            staged.write_all(payload).unwrap();
            staged.flush().unwrap();
        }
        fs.unmount().unwrap();

        verify_boot_disk_image_contract(
            &boot_disk,
            &[ImageFile {
                source,
                relative: "services/rootd/rootd.elf".to_string(),
                len: payload.len() as u64,
            }],
        )
        .unwrap();
    }
}
