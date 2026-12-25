// SPDX-License-Identifier: MIT
//! Boot disk image writing, cached block I/O, GRUB signing, and image-file inventory.
//!
//! - **Owner:** `xtask::stage` owns ESP and system FAT disk construction and GRUB detached signatures.
//! - **Boundary:** Staged image files and external signing tools are verified before publishing disk images.
//! - **Lifecycle:** Builds into the staging build directory and verifies the written disk contract before returning.
//! - **Concurrency:** Single-threaded staging writer using a bounded in-memory page cache.
//! - **Failure:** Cache flush, signing, or contract-verification failures propagate via `Result` without masking I/O errors.
//! - **Forbidden:** No unbounded cache growth and no unverified boot disk publication.
//! - **Evidence:** `tools/xtask/src/stage/tests.rs`.

use anyhow::{Context, anyhow, bail};
use fs_err as fs;
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

use crate::Result;
use crate::config::Config;
use crate::util::{remove_file_if_exists, run_command};
use super::{DEFAULT_GRUB_DEV_KEY, fat_image};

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
pub(super) struct CachedDiskIo {
    file: std::fs::File,
    pos: u64,
    len: u64,
    writable: bool,
    slots: Vec<DiskCacheSlot>,
}

impl CachedDiskIo {
    pub(super) fn new(file: std::fs::File, len: u64, writable: bool) -> Self {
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
pub(super) fn write_boot_disks(config: &Config) -> Result<()> {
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
pub(super) fn write_system_disk_image(config: &Config) -> Result<()> {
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
        // `fat_image` supplies a fixed, valid FAT mtime independent of host time.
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

pub(super) fn verify_boot_disk_image_contract(boot_disk_image: &Path, files: &[ImageFile]) -> Result<()> {
    fat_image::verify(boot_disk_image, files)
}

pub(super) fn sign_detached_for_grub(config: &Config, input: &Path, signature: &Path) -> Result<()> {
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

pub(super) struct ImageFile {
    pub(super) source: PathBuf,
    pub(super) relative: String,
    pub(super) len: u64,
}

pub(super) fn collect_image_files(image_dir: &Path) -> Result<Vec<ImageFile>> {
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
pub(super) fn ensure_fat_parent_dirs<D: fatfs::ReadWriteSeek, T: fatfs::TimeProvider>(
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

