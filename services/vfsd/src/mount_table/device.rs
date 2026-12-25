//! Multi-mount table submodule: shared block device wrapper and `ReadMapSupport`.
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
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use storage_core::file_io::{FileReadMap, RangeError, ReadAt};
use storage_core::fs::{FsCreateAttrs, FsError, FsOpenOptions};
use storage_core::{BlockDevice, BlockSlice, BlockWrite, IoResult, WriteBatchError};
use storage_fat::{FatVolume, FnPark, MappedReadOutcome, ParkMutex};

/// Shareable `BlockDevice` wrapper so GPT-partitioned disks can expose multiple
/// `BlockSlice`s over one underlying transport.
/// One device shared by the FAT volumes mounted from its partitions. The lock
/// is held across the device's IPC round trip, so a contended waiter parks
/// (`park`) and the release wakes it; it must never spin.
pub struct SharedBlockDevice<D: BlockDevice> {
    inner: Arc<ParkMutex<D, FnPark>>,
    park: FnPark,
    logical_block_size: usize,
    block_count: u64,
}

impl<D: BlockDevice> Clone for SharedBlockDevice<D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            park: self.park,
            logical_block_size: self.logical_block_size,
            block_count: self.block_count,
        }
    }
}

impl<D: BlockDevice> SharedBlockDevice<D> {
    pub fn new(device: D, park: FnPark) -> Self {
        let logical_block_size = device.logical_block_size();
        let block_count = device.block_count();
        Self {
            inner: Arc::new(ParkMutex::new(device, park)),
            park,
            logical_block_size,
            block_count,
        }
    }

    /// How contended waiters of this device (and of the volumes over it) park.
    pub fn park(&self) -> FnPark {
        self.park
    }
}

impl<D: BlockDevice> BlockDevice for SharedBlockDevice<D> {
    fn independent_reader(&self) -> Option<Box<dyn BlockDevice>> {
        self.inner.lock().independent_reader()
    }

    fn logical_block_size(&self) -> usize {
        self.logical_block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        self.inner.lock().read_blocks(lba, out)
    }

    fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
        self.inner.lock().write_blocks(lba, input)
    }

    fn read_cache_proof(&mut self) -> IoResult<Option<u64>> { self.inner.lock().read_cache_proof() }

    fn write_batch(&mut self, group: &[BlockWrite<'_>]) -> Result<(), WriteBatchError> {
        self.inner.lock().write_batch(group)
    }

    fn max_write_batch_bytes(&self) -> usize {
        self.inner.lock().max_write_batch_bytes()
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.lock().flush()
    }
}

pub trait ReadMapSupport: Send + Sync {
    fn plan_read(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError>;
    fn read_map_is_current(&self, map: &FileReadMap) -> bool;
    fn try_read_map_is_current(&self, map: &FileReadMap) -> Option<bool>;
    fn read_source(
        &self,
        map: Arc<FileReadMap>,
    ) -> Result<Box<dyn ReadAt<Error = RangeError> + Send>, RangeError>;
    fn read_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, RangeError>;
    fn read_mapped_at_tracked(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<MappedReadOutcome, RangeError>;
    fn plan_write_map(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError>;
    fn write_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError>;
    fn write_mapped_at_drained(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError>;
    fn current_cache_proof(&self) -> Result<Option<u64>, RangeError>;
    fn configure_clean_cache(
        &self,
        retire_hook: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    );
    /// Single-lookup open/create returning creation state and parent node id
    /// when the backing volume supports it (FAT).
    fn open_prepare_detailed(
        &self,
        _path: &str,
        _opts: storage_core::fs::FsOpenOptions,
    ) -> Option<Result<storage_fat::FatOpenOutcome, storage_core::fs::FsError>> {
        None
    }
    /// Single-lookup metadata + parent node id when the backing volume
    /// supports it (FAT).
    fn metadata_and_parent(
        &self,
        _path: &str,
    ) -> Option<Result<(storage_core::fs::FsMetadata, u64), storage_core::fs::FsError>> {
        None
    }
    /// Single-lookup rename returning whether the source entry was a directory
    /// when the backing volume supports it (FAT).
    fn rename_detailed(
        &self,
        _src: &str,
        _dst: &str,
        _replace_existing: bool,
        _no_replace: bool,
    ) -> Option<Result<bool, storage_core::fs::FsError>> {
        None
    }
}

impl<D: BlockDevice + Send + 'static> ReadMapSupport for FatVolume<D> {
    fn plan_read(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError> {
        FatVolume::plan_read(self, path, max_map_bytes)
    }

    fn read_map_is_current(&self, map: &FileReadMap) -> bool {
        FatVolume::read_map_is_current(self, map)
    }

    fn try_read_map_is_current(&self, map: &FileReadMap) -> Option<bool> {
        FatVolume::try_read_map_is_current(self, map)
    }

    fn read_source(
        &self,
        map: Arc<FileReadMap>,
    ) -> Result<Box<dyn ReadAt<Error = RangeError> + Send>, RangeError> {
        Ok(Box::new(FatVolume::read_source(self, map)?))
    }

    fn read_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize, RangeError> {
        FatVolume::read_mapped_at(self, map, offset, output)
    }

    fn read_mapped_at_tracked(
        &self,
        map: &FileReadMap,
        offset: u64,
        output: &mut [u8],
    ) -> Result<MappedReadOutcome, RangeError> {
        FatVolume::read_mapped_at_tracked(self, map, offset, output)
    }

    fn plan_write_map(&self, path: &str, max_map_bytes: usize) -> Result<FileReadMap, RangeError> {
        FatVolume::plan_write_map(self, path, max_map_bytes)
    }

    fn write_mapped_at(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError> {
        FatVolume::write_mapped_at(self, map, offset, data)
    }

    fn write_mapped_at_drained(
        &self,
        map: &FileReadMap,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, RangeError> {
        FatVolume::write_mapped_at_drained(self, map, offset, data)
    }

    fn current_cache_proof(&self) -> Result<Option<u64>, RangeError> {
        FatVolume::current_cache_proof(self)
    }

    fn configure_clean_cache(
        &self,
        retire_hook: Option<fn(u64, u64, u64)>,
        use_local_file_pages: bool,
    ) {
        FatVolume::configure_clean_cache(self, retire_hook, use_local_file_pages);
    }

    fn open_prepare_detailed(
        &self,
        path: &str,
        opts: storage_core::fs::FsOpenOptions,
    ) -> Option<Result<storage_fat::FatOpenOutcome, storage_core::fs::FsError>> {
        Some(FatVolume::open_prepare_detailed(self, path, opts))
    }

    fn metadata_and_parent(
        &self,
        path: &str,
    ) -> Option<Result<(storage_core::fs::FsMetadata, u64), storage_core::fs::FsError>> {
        Some(FatVolume::metadata_and_parent(self, path))
    }

    fn rename_detailed(
        &self,
        src: &str,
        dst: &str,
        replace_existing: bool,
        no_replace: bool,
    ) -> Option<Result<bool, storage_core::fs::FsError>> {
        Some(FatVolume::rename_detailed(
            self,
            src,
            dst,
            replace_existing,
            no_replace,
        ))
    }
}


/// Adapts a disk-absolute `WriteBatchFn` to a partition slice by validating
/// every run against `[0, block_count)` and offsetting its LBA by `start_lba`.
pub(super) fn slice_write_batch(
    base: Option<&(storage_fat::WriteBatchFn, usize)>,
    block_size: usize,
    start_lba: u64,
    block_count: u64,
) -> Option<(storage_fat::WriteBatchFn, usize)> {
    let (wb, max_bytes) = base?;
    if start_lba == 0 {
        return Some((wb.clone(), *max_bytes));
    }
    let wb = wb.clone();
    let wrapped: storage_fat::WriteBatchFn = Arc::new(move |group| {
        storage_core::validate_write_batch(block_size, block_count, group)?;
        let mut translated = [BlockWrite { lba: 0, bytes: &[] }; storage_core::MAX_WRITE_RUNS];
        for (out, run) in translated.iter_mut().zip(group) {
            let lba = start_lba
                .checked_add(run.lba)
                .ok_or(storage_core::StorageError::InvalidInput)?;
            *out = BlockWrite { lba, bytes: run.bytes };
        }
        wb(&translated[..group.len()])
    });
    Some((wrapped, *max_bytes))
}
