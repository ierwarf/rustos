//! Multi-mount table submodule: FAT partition discovery, mounting, and drive-letter persistence.
//!
//! - **Owner:** `vfsd` owns mount registration, drive-letter assignment, and
//!   shared block-device wrapping.
//! - **Boundary:** Disk geometry, partition tables, persisted letter books, and
//!   relative paths from mounted filesystems are untrusted.
//! - **Lifecycle:** Memory mounts exist at boot; disk mounts attach after
//!   storage admission and detach cleanly on volume quarantine or reset.
//! - **Concurrency:** `SharedBlockDevice` parks contended waiters across IPC;
//!   `MountTable` itself is serialized by the storage owner gate.
//! - **Failure:** Unreadable or corrupt disks quarantine without fabricating
//!   empty success; letter-book I/O errors are reported explicitly.
//! - **Forbidden:** Spinning across IPC, silent mount replacement, or leaking
//!   stale read-map authorities across remounts.
//! - **Evidence:** `mount_table::tests`, `mount_table::letter_book_tests`, and
//!   `w13_kani_neg_ancestor`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use storage_core::fs::{dos_attrs, FsError, FsOpenOptions, FsVolume};
use storage_core::{
    detect_partitions, fat_volume_id_from_boot_sector, BlockDevice, BlockSlice, PartitionInfo,
};
use storage_fat::{FatVolume, FnPark};

use super::device::{slice_write_batch, SharedBlockDevice};
use super::{
    map_fat_err_to_errno, read_volume_file_to_vec, DataMountStatus, MountEntry, MountTable,
};
use crate::drive_letters::{
    drive_mount_point, is_drive_c_path, LetterBook, VolumeKey, DRIVES_ROOT, DRIVE_C_MOUNT,
    LETTER_BOOK_DIR, LETTER_BOOK_MAX_BYTES, LETTER_BOOK_PATH, LETTER_BOOK_TEMP_PATH,
};
use crate::{map_storage_error, EIO};

impl MountTable {
    /// Mounts the FAT boot disk into this table, keeping every mount already
    /// present (the memory filesystems exist before the disk does).
    pub fn mount_fat_disk_into<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
    ) -> Result<DataMountStatus, i32> {
        self.mount_fat_disk_with_clean_cache(
            shared_dev,
            device_read_only,
            storage_epoch,
            None,
            true,
        )
    }

    /// Mounts every volume of a disk behind the OS disk, each at the letter its
    /// partition owns in the letter book (the whole disk when it has no
    /// partition table). A volume that does not mount keeps its letter
    /// unassigned and reported (`drive_failures`); an unreadable partition
    /// table is the disk's error and assigns nothing.
    pub fn mount_extra_disk<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) -> Result<(), i32> {
        self.mount_extra_disk_with_barrier(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            None,
        )
    }

    pub fn mount_extra_disk_with_barrier<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
    ) -> Result<(), i32> {
        self.mount_extra_disk_with_decoupled_io(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            barrier,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mount_extra_disk_with_decoupled_io<D: BlockDevice + Send + 'static>(
        &mut self,
        mut shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
        write_batch: Option<(storage_fat::WriteBatchFn, usize)>,
    ) -> Result<(), i32> {
        let total_blocks = shared_dev.block_count();
        let partitions = detect_partitions(&mut shared_dev).map_err(map_storage_error)?;
        if partitions.is_empty() {
            self.mount_lettered(
                shared_dev,
                PartitionInfo::unidentified(0, total_blocks),
                device_read_only,
                storage_epoch,
                clean_cache_retire,
                use_local_file_pages,
                false,
                barrier,
                write_batch,
            );
            return Ok(());
        }
        for part in partitions {
            if !self.mount_lettered(
                shared_dev.clone(),
                part,
                device_read_only,
                storage_epoch,
                clean_cache_retire,
                use_local_file_pages,
                false,
                barrier.clone(),
                write_batch.clone(),
            ) {
                break;
            }
        }
        Ok(())
    }

    /// What `part` is known by across boots: its GPT GUID, else the serial of
    /// the FAT volume it holds.
    fn volume_key<D: BlockDevice>(
        dev: &SharedBlockDevice<D>,
        part: &PartitionInfo,
    ) -> Option<VolumeKey> {
        if let Some(guid) = part.guid.filter(|guid| *guid != [0; 16]) {
            return Some(VolumeKey::Gpt(guid));
        }
        let mut slice = BlockSlice::new(dev.clone(), part.start_lba, part.block_count).ok()?;
        let mut sector = vec![0_u8; slice.logical_block_size()];
        slice.read_blocks(0, &mut sector).ok()?;
        fat_volume_id_from_boot_sector(&sector).map(VolumeKey::Serial)
    }

    /// Mounts one FAT volume at the letter its partition owns. `false` once
    /// every letter up to `Y:` is taken.
    #[allow(clippy::too_many_arguments)]
    fn mount_lettered<D: BlockDevice + Send + 'static>(
        &mut self,
        dev: SharedBlockDevice<D>,
        part: PartitionInfo,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        dirty_cache: bool,
        barrier: Option<storage_fat::BarrierFn>,
        write_batch: Option<(storage_fat::WriteBatchFn, usize)>,
    ) -> bool {
        let key = Self::volume_key(&dev, &part);
        let Some(letter) = self.letters.letter_for(key) else {
            return false;
        };
        let park = dev.park();
        let block_size = dev.logical_block_size();
        let sliced_wb =
            slice_write_batch(write_batch.as_ref(), block_size, part.start_lba, part.block_count);
        let mounted = BlockSlice::new(dev, part.start_lba, part.block_count)
            .map_err(map_storage_error)
            .and_then(|slice| {
                FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                    .map(|vol| vol.with_barrier(barrier).with_write_batch(sliced_wb))
                    .map_err(map_fat_err_to_errno)
            });
        match mounted {
            Ok(volume) => {
                volume.configure_clean_cache(clean_cache_retire, use_local_file_pages);
                let volume = Arc::new(volume);
                let id = self.mount(&drive_mount_point(letter), volume.clone(), Some(volume), storage_epoch);
                if let Some(entry) = self.entries.iter_mut().find(|entry| entry.id == id) {
                    entry.dirty_cache = dirty_cache;
                }
                crate::drive_letters::note_lettered_drive(letter, true);
            }
            Err(errno) => self.drive_failures.push((letter, errno)),
        }
        true
    }

    /// Reads the letter book from `C:`. An absent book is an empty one; a book
    /// that exists but cannot be read leaves persistence off for this boot so
    /// the stored assignments are not overwritten. The error is the reason
    /// (`errno`, or `0` for a book that parsed with dropped lines).
    fn load_letter_book(&mut self) -> Option<(i32, usize)> {
        self.letters = LetterBook::new();
        self.letters_storable = false;
        let Some(volume) = self.entries.iter().find(|e| e.mount_point == DRIVE_C_MOUNT).map(|e| e.volume.clone())
        else {
            return None;
        };
        let meta = match volume.metadata(LETTER_BOOK_PATH) {
            Ok(meta) => meta,
            Err(FsError::NotFound) | Err(FsError::NotADirectory) => {
                self.letters_storable = true;
                return None;
            }
            Err(err) => return Some((crate::map_fs_error(err), 0)),
        };
        let Ok(len) = usize::try_from(meta.len) else {
            return Some((crate::EIO, 0));
        };
        if len > LETTER_BOOK_MAX_BYTES {
            return Some((crate::EIO, 0));
        }
        let mut bytes = vec![0_u8; len];
        let mut read = 0;
        while read < len {
            match volume.read_at(LETTER_BOOK_PATH, read as u64, &mut bytes[read..]) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(err) => return Some((crate::map_fs_error(err), 0)),
            }
        }
        bytes.truncate(read);
        let Ok(text) = core::str::from_utf8(&bytes) else {
            // Our own writer never emits it: not a book, so not ours to replace
            // silently. Persistence stays off.
            return Some((crate::EIO, 0));
        };
        let (book, rejected) = LetterBook::parse(text);
        self.letters = book;
        self.letters_storable = true;
        (rejected > 0).then_some((0, rejected))
    }

    /// Writes the letter book back to `C:` when it gained entries. `Ok(false)`:
    /// nothing to store, or storing is off (no writable `C:`, or the stored
    /// book was unreadable). The previous book stays until the new one is
    /// complete.
    pub fn persist_drive_letters(&mut self) -> Result<bool, i32> {
        if !self.letters.is_dirty() || !self.letters_storable || self.data_mount != DataMountStatus::Mounted {
            return Ok(false);
        }
        let Some(volume) = self.entries.iter().find(|e| e.mount_point == DRIVE_C_MOUNT).map(|e| e.volume.clone())
        else {
            return Ok(false);
        };
        if volume.capabilities().read_only {
            return Ok(false);
        }
        let text = self.letters.render();
        let store = || -> Result<(), FsError> {
            match volume.mkdir(LETTER_BOOK_DIR) {
                Ok(()) => {
                    // Best effort: keep the state directory out of Explorer's way.
                    let _ = volume.set_dos_attrs(LETTER_BOOK_DIR, dos_attrs::HIDDEN | dos_attrs::SYSTEM);
                }
                Err(FsError::AlreadyExists) => {}
                Err(err) => return Err(err),
            }
            volume.open_prepare(
                LETTER_BOOK_TEMP_PATH,
                FsOpenOptions { create: true, truncate: true, write: true, ..Default::default() },
            )?;
            let mut written = 0;
            while written < text.len() {
                let (n, _) = volume.write_at(LETTER_BOOK_TEMP_PATH, written as u64, &text.as_bytes()[written..])?;
                if n == 0 {
                    return Err(FsError::NoSpace);
                }
                written += n;
            }
            volume.flush()?;
            volume.rename(LETTER_BOOK_TEMP_PATH, LETTER_BOOK_PATH, true, false)?;
            volume.flush()
        };
        match store() {
            Ok(()) => {
                self.letters.mark_stored();
                Ok(true)
            }
            Err(err) => {
                let _ = volume.unlink(LETTER_BOOK_TEMP_PATH);
                Err(crate::map_fs_error(err))
            }
        }
    }

    /// The letters recorded for partitions found this boot, as `<letter> <key>`
    /// lines joined by `; ` (boot log evidence of what is persisted).
    pub fn drive_letter_report(&self) -> String {
        self.letters.render().lines().skip(1).collect::<Vec<_>>().join("; ")
    }

    /// What was wrong with the stored letter book at the last boot-disk mount:
    /// `(errno, dropped_lines)`. `errno != 0` means it could not be read and
    /// will not be overwritten; `errno == 0` means it was read but had
    /// `dropped_lines` unusable lines.
    pub fn letter_book_notice(&self) -> Option<(i32, usize)> {
        self.letter_notice
    }

    pub fn mount_fat_disk_with_clean_cache<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) -> Result<DataMountStatus, i32> {
        self.mount_fat_disk_with_barrier(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            None,
        )
    }

    pub fn mount_fat_disk_with_barrier<D: BlockDevice + Send + 'static>(
        &mut self,
        shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
    ) -> Result<DataMountStatus, i32> {
        self.mount_fat_disk_with_decoupled_io(
            shared_dev,
            device_read_only,
            storage_epoch,
            clean_cache_retire,
            use_local_file_pages,
            barrier,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mount_fat_disk_with_decoupled_io<D: BlockDevice + Send + 'static>(
        &mut self,
        mut shared_dev: SharedBlockDevice<D>,
        device_read_only: bool,
        storage_epoch: u64,
        clean_cache_retire: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
        barrier: Option<storage_fat::BarrierFn>,
        write_batch: Option<(storage_fat::WriteBatchFn, usize)>,
    ) -> Result<DataMountStatus, i32> {
        let park = shared_dev.park();
        let block_size = shared_dev.logical_block_size();
        let total_blocks = shared_dev.block_count();
        let partitions = detect_partitions(&mut shared_dev).map_err(map_storage_error)?;
        let table = self;
        let mut data = DataMountStatus::NotConfigured;
        if partitions.is_empty() {
            let sliced_wb = slice_write_batch(write_batch.as_ref(), block_size, 0, total_blocks);
            let slice =
                BlockSlice::new(shared_dev, 0, total_blocks).map_err(map_storage_error)?;
            let vol = FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                .map(|vol| vol.with_barrier(barrier).with_write_batch(sliced_wb))
                .map_err(map_fat_err_to_errno)?;
            vol.configure_clean_cache(clean_cache_retire, use_local_file_pages);
            let vol = Arc::new(vol);
            table.mount("/", vol.clone(), Some(vol), storage_epoch);
        } else if partitions.len() == 1 {
            let p0 = partitions[0];
            let sliced_wb =
                slice_write_batch(write_batch.as_ref(), block_size, p0.start_lba, p0.block_count);
            let slice = BlockSlice::new(shared_dev, p0.start_lba, p0.block_count)
                .map_err(map_storage_error)?;
            let vol = FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                .map(|vol| vol.with_barrier(barrier).with_write_batch(sliced_wb))
                .map_err(map_fat_err_to_errno)?;
            vol.configure_clean_cache(clean_cache_retire, use_local_file_pages);
            let vol = Arc::new(vol);
            table.mount("/", vol.clone(), Some(vol), storage_epoch);
        } else {
            let p0 = partitions[0];
            let slice0 = BlockSlice::new(shared_dev.clone(), p0.start_lba, p0.block_count)
                .map_err(map_storage_error)?;
            // Force read-only on partition 0 when a second partition exists for /data.
            let vol0 = FatVolume::new_with_park_and_mode(slice0, park, true)
                .map_err(map_fat_err_to_errno)?;
            vol0.configure_clean_cache(clean_cache_retire, use_local_file_pages);
            let vol0 = Arc::new(vol0);
            table.mount("/", vol0.clone(), Some(vol0), storage_epoch);

            let p1 = partitions[1];
            let extra_dev = shared_dev.clone();
            let sliced_wb =
                slice_write_batch(write_batch.as_ref(), block_size, p1.start_lba, p1.block_count);
            let volume = BlockSlice::new(shared_dev, p1.start_lba, p1.block_count)
                .map_err(map_storage_error)
                .and_then(|slice| FatVolume::new_with_park_and_mode(slice, park, device_read_only)
                    .map(|vol| vol.with_barrier(barrier.clone()).with_write_batch(sliced_wb))
                    .map_err(map_fat_err_to_errno));
            data = match volume {
                Ok(volume) => {
                    volume.configure_clean_cache(clean_cache_retire, use_local_file_pages);
                    if !device_read_only && use_local_file_pages {
                        volume.prewarm_file_pages();
                    }
                    let volume = Arc::new(volume);
                    table.mount(DRIVE_C_MOUNT, volume.clone(), Some(volume), storage_epoch);
                    DataMountStatus::Mounted
                }
                Err(errno) => DataMountStatus::Unavailable(errno),
            };
            // `D:` and later: the remaining partitions of this disk, at the
            // letters their identities own. `C:` is the data volume above and
            // never enters the letter book.
            table.letter_notice = if data == DataMountStatus::Mounted {
                table.load_letter_book()
            } else {
                None
            };
            for part in &partitions[2..] {
                if !table.mount_lettered(
                    extra_dev.clone(),
                    *part,
                    device_read_only,
                    storage_epoch,
                    clean_cache_retire,
                    use_local_file_pages,
                    true,
                    barrier.clone(),
                    write_batch.clone(),
                ) {
                    break;
                }
            }
        }
        table.data_mount = data;
        Ok(data)
    }
}
