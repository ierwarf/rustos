use anyhow::{Context, anyhow, bail};
use fs_err as fs;
use std::path::Path;
use std::process::Command;

use boot_protocol::{
    EARLY_SYSTEM_ENTRY_BYTES, EARLY_SYSTEM_HEADER_BYTES, EARLY_SYSTEM_MAX_ENTRIES,
    EARLY_SYSTEM_PAYLOAD_ALIGNMENT, EarlySystemEntry, EarlySystemHeader,
};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::Result;
use crate::config::Config;
use crate::package_manifest::{InstallLayout, PackageManifest, load_manifests};
use crate::util::{
    command_in_path, copy_or_unpack_firmware, copy_tree_files, copy_with_parent,
    remove_dir_if_exists, remove_file_if_exists, run_command,
};

mod boot_disk;
mod browser_runtime;
mod desktop_registry;
mod fat_image;
mod fingerprint;
mod library_cache;
mod runtime_access;
mod runtime_libs;

use boot_disk::{CachedDiskIo, ImageFile, sign_detached_for_grub, write_boot_disks};
#[cfg(test)]
use boot_disk::{collect_image_files, ensure_fat_parent_dirs, verify_boot_disk_image_contract, write_system_disk_image};
#[cfg(test)]
use desktop_registry::{join_registry_list, registry_deps};
use desktop_registry::{
    apply_configured_autostart_policy, registry_value, verify_automatic_launch_catalog_coverage,
    write_application_desktop_files, write_desktop_registry, write_registry_lines,
    write_runtime_launch_registry, write_startup_registry, write_windows_dll_registry,
};
use fingerprint::{
    compute_stage_fingerprint, stage_stamp_matches, stage_stamp_path, write_stage_stamp,
};
#[cfg(test)]
use runtime_access::push_runtime_env_scope;
use runtime_access::{write_linux_runtime_access_registry, write_runtime_env_registry};
#[cfg(test)]
use crate::package_manifest::StartupMode;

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
const STAGE_STAMP_VERSION: u32 = 4;
const STAGE_STAMP_FILE: &str = "stage-stamp.json";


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
    let work_dir = config
        .image_dir
        .parent()
        .unwrap_or(&config.build_dir)
        .join("early-system");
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
mod tests;
