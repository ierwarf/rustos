// SPDX-License-Identifier: MIT
//! Stage input fingerprinting and stamp persistence.
//!
//! - **Owner:** `xtask::stage` owns the versioned digest that skips redundant staging runs.
//! - **Boundary:** Environment variables, build artifacts, and on-disk stamp JSON are treated as untrusted inputs whose mismatch triggers a full restage.
//! - **Lifecycle:** Stamp is removed before restaging and atomically replaced via temp file + rename only after all staging phases succeed.
//! - **Concurrency:** Single-threaded build-time orchestration on the workspace build directory.
//! - **Failure:** Missing or mismatched stamps return `Ok(false)` to force restaging; I/O errors propagate via `Result`.
//! - **Forbidden:** No skipping restage when stamp version, metadata, or stale-path checks fail.
//! - **Evidence:** `tools/xtask/src/stage/tests.rs`.

use anyhow::Context;
use fs_err as fs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use crate::Result;
use crate::config::Config;
use crate::package_manifest::{BuilderKind, PackageManifest};
use super::{
    EARLY_SYSTEM_IMAGE_PATH, EARLY_SYSTEM_IMAGE_SIGNATURE_PATH, STAGE_STAMP_FILE,
    STAGE_STAMP_VERSION, STALE_BUILD_DIRS, STALE_BUILD_FILES, STALE_ROOT_FILES,
};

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

pub(super) fn stage_stamp_path(config: &Config) -> PathBuf {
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

pub(super) fn compute_stage_fingerprint(config: &Config, manifests: &[PackageManifest]) -> Result<String> {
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

pub(super) fn stage_stamp_matches(config: &Config, input_digest: &str) -> Result<bool> {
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

pub(super) fn write_stage_stamp(config: &Config, input_digest: String) -> Result<()> {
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
