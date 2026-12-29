//! Pure `vfsd` cursor, drain, geometry-flag, cache-policy, and seek helpers.

use alloc::format;
use rustos_user_abi::syscall::{DvmBlockInfoWire, EARLY_SYSTEM_BROKER_MAX_IO_BYTES};
use storage_core::{IoResult, StorageError};

#[cfg(test)]
use crate::{admit_dvm_block_geometry, ENOSYS, EOPNOTSUPP, ETIMEDOUT};
use crate::{EAGAIN, EINVAL, EIO, ENODEV, ENOENT, ENOTDIR};

pub fn cursor_after_write(previous: u64, start: u64, requested: usize, written: usize) -> Option<u64> {
    if requested == 0 || written == 0 { return Some(previous); }
    start.checked_add(u64::try_from(written).ok()?)
}

#[cfg(test)]
mod write_cursor_tests {
    use super::cursor_after_write;

    #[test]
    fn zero_byte_append_preserves_the_existing_cursor() {
        assert_eq!(cursor_after_write(7, 4096, 0, 0), Some(7));
        assert_eq!(cursor_after_write(7, u64::MAX, 0, 0), Some(7));
        assert_eq!(cursor_after_write(7, 4096, 3, 0), Some(7));
    }

    #[test]
    fn ordinary_writes_advance_and_detect_overflow() {
        assert_eq!(cursor_after_write(7, 4096, 3, 3), Some(4099));
        assert_eq!(cursor_after_write(7, u64::MAX, 1, 1), None);
    }
}


/// Do not start a dirty batch if any page has no known live backing target.
pub fn dirty_drain_targets_known(
    pages: &[rustos_user_abi::syscall::RustosVfsCleanDirtyEntry],
    has_target: impl FnMut(&rustos_user_abi::syscall::RustosVfsCleanDirtyEntry) -> bool,
) -> bool {
    pages.iter().all(has_target)
}

/// A short write cannot settle the requested dirty bytes.
pub fn dirty_drain_exact_write(written: usize, requested: usize) -> Result<(), i32> {
    if written == requested { Ok(()) } else { Err(EIO) }
}

/// Do not change path-addressed media until the dirty snapshot was
/// written and acknowledged. Do not retry a possibly partial mutation here.
#[inline]
pub fn rename_after_dirty_drain(
    drain: impl FnOnce() -> Result<(), i32>,
    rename: impl FnOnce() -> Result<(), i32>,
) -> Result<(), i32> {
    drain()?;
    rename()
}

#[cfg(test)]
mod dirty_drain_tests {
    use super::*;
    use rustos_user_abi::syscall::RustosVfsCleanDirtyEntry;

    #[test]
    fn rename_waits_for_dirty_drain_and_stops_on_uncertain_writeback() {
        use core::cell::Cell;
        let stage = Cell::new(0);
        let failed = rename_after_dirty_drain(
            || { stage.set(1); Err(EIO) },
            || { stage.set(2); Ok(()) },
        );
        assert_eq!(failed, Err(EIO));
        assert_eq!(stage.get(), 1);

        let failed = rename_after_dirty_drain(
            || { stage.set(3); Ok(()) },
            || { assert_eq!(stage.get(), 3); stage.set(4); Err(EAGAIN) },
        );
        assert_eq!(failed, Err(EAGAIN));
        assert_eq!(stage.get(), 4);
    }

    #[test]
    fn dirty_drain_refuses_orphaned_pages_and_short_writes() {
        let a = RustosVfsCleanDirtyEntry { volume: 1, object: 1, ..Default::default() };
        let b = RustosVfsCleanDirtyEntry { object: 2, ..a };
        assert!(dirty_drain_targets_known(&[a], |p| p.object == 1));
        assert!(!dirty_drain_targets_known(&[a, b], |p| p.object == 1));
        assert!(dirty_drain_exact_write(4096, 4096).is_ok());
        assert_eq!(dirty_drain_exact_write(4095, 4096), Err(EIO));
    }
}

/// Whether a snapshot planned against `plan_generation` may still be sealed.
///
/// The bulk read runs with storage released, so a remount can land between the
/// plan and the commit. Sealing a stale image would admit bytes from the
/// previous volume into the current generation's cache, where no invalidation
/// would ever reach them: every cache drop is keyed on the generation change
/// that already happened. The caller re-plans instead, which is a transient
/// condition rather than a failed open.
///
/// This lives here rather than beside the commit because `services/vfsd`'s
/// binary target sets `test = false`, so a `#[test]` in `state_storage.rs`
/// would never execute and would read as coverage while providing none.

/// reply succeeds.
pub fn ui_bootstrap_snapshot_reply_completed(
    request_path: &[u8],
    declared_len: usize,
    expected_path: &[u8],
    reply: i64,
) -> bool {
    reply >= 0
        && request_path
            .get(..declared_len)
            .is_some_and(|path| path == expected_path)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutableSnapshotBacking {
    EarlySystem,
    DvmVolume,
}

impl ExecutableSnapshotBacking {
    pub const fn marker_name(self) -> &'static str {
        match self {
            Self::EarlySystem => "bootstrap",
            Self::DvmVolume => "dvm-volume",
        }
    }
}

pub fn executable_snapshot_marker(
    path: &str,
    file_len: usize,
    backing: ExecutableSnapshotBacking,
    mount_generation: u64,
) -> alloc::string::String {
    format!(
        "vfsd: executable snapshot sealed path={path} bytes={file_len} backing={} mount_generation={mount_generation}",
        backing.marker_name()
    )
}

pub fn validate_dvm_block_range(
    block_size: usize,
    block_count: u64,
    lba: u64,
    len: usize,
) -> IoResult<()> {
    if block_size == 0 || len == 0 || !len.is_multiple_of(block_size) {
        return Err(StorageError::InvalidInput);
    }
    let requested = u64::try_from(len / block_size).map_err(|_| StorageError::InvalidInput)?;
    let end = lba
        .checked_add(requested)
        .ok_or(StorageError::InvalidInput)?;
    if end > block_count {
        return Err(StorageError::InvalidInput);
    }
    Ok(())
}


/// Most disks one transport can describe (the storaged disk selector's range).
pub const MAX_DISKS: u32 = rustos_user_abi::syscall::COMMERCIAL_MAX_STORAGED_DISK_MASK as u32 + 1;

pub(super) const fn disk_count_is_valid(count: u32) -> bool {
    count >= 1 && count <= MAX_DISKS
}

pub fn admit_dvm_block_geometry_with_allowed_flags(
    info: DvmBlockInfoWire,
    response_generation: u64,
    response_capacity_sectors: u64,
    maximum_block_size: usize,
    allowed_flags_mask: u32,
) -> Result<(usize, u64), i32> {
    let block_size = usize::try_from(info.logical_block_size).map_err(|_| EINVAL)?;
    if info.generation != response_generation
        || info.capacity_sectors != response_capacity_sectors
        || info.generation == 0
        || !matches!(block_size, 512 | 1024 | 2048 | 4096)
        || block_size > maximum_block_size
        || info.physical_block_size < info.logical_block_size
        || !info
            .physical_block_size
            .is_multiple_of(info.logical_block_size)
        || info.flags & !allowed_flags_mask != 0
        || !disk_count_is_valid(info.disk_count)
    {
        return Err(EIO);
    }
    let sectors_per_block = (block_size / 512) as u64;
    if !info.capacity_sectors.is_multiple_of(sectors_per_block) {
        return Err(EIO);
    }
    let block_count = info.capacity_sectors / sectors_per_block;
    if block_count == 0 || block_count.checked_mul(block_size as u64).is_none() {
        return Err(EINVAL);
    }
    Ok((block_size, block_count))
}

/// Converts a service-directory lookup result into the VFS storage-backend
/// status. An unpublished storaged endpoint is a retryable lifecycle state,
/// never proof that the requested filesystem path is absent.

/// than collapsing a readiness race into a permanent device fault.
pub const fn storage_io_error_to_linux_errno(error: StorageError) -> i32 {
    match error {
        StorageError::WouldBlock => EAGAIN,
        StorageError::NotPresent => ENODEV,
        StorageError::InvalidInput => EINVAL,
        _ => EIO,
    }
}



pub fn bounded_early_system_chunk(remaining: usize) -> usize {
    remaining.min(EARLY_SYSTEM_BROKER_MAX_IO_BYTES)
}

pub fn cooperative_bulk_yield_state(total_bytes: usize, byte_budget: usize) -> (usize, bool) {
    if byte_budget == 0 || total_bytes < byte_budget {
        (total_bytes, false)
    } else {
        (total_bytes % byte_budget, true)
    }
}

pub fn cacheable_metadata_errno(errno: i32) -> bool {
    matches!(errno, ENOENT | ENOTDIR)
}

/// Immutable DVM file bytes may be retained only within these service-owned
/// bounds. The values are policy, rather than a transport capability: a cache
/// miss must remain a bounded range read through the current storage epoch.
pub const FILE_BYTES_CACHE_MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
pub const FILE_BYTES_CACHE_BUDGET_BYTES: usize = 32 * 1024 * 1024;
/// Entry bounds for the path-keyed metadata caches. Keys are client-chosen, so
/// an unbounded map is a heap-exhaustion lever; a full cache is dropped whole
/// (answers are re-derived from the volume).
pub const METADATA_CACHE_MAX_ENTRIES: usize = 4096;
pub const DIR_ENTRIES_CACHE_MAX_ENTRIES: usize = 256;

/// Returns the exact file size only when the current request demonstrates a
/// complete-file reuse pattern. Header probes, partial sequential reads, and
/// nonzero-offset reads must remain bounded range reads: a `pread` is never
/// authority to transfer bytes the caller did not request across the DVM
/// storage boundary.
pub fn should_materialize_file_cache(
    file_len: u64,
    start: u64,
    request_len: usize,
) -> Option<usize> {
    let file_len = usize::try_from(file_len).ok()?;
    (file_len > 0
        && file_len <= FILE_BYTES_CACHE_MAX_ENTRY_BYTES
        && file_len <= FILE_BYTES_CACHE_BUDGET_BYTES
        && start == 0
        && request_len >= file_len)
        .then_some(file_len)
}


#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeekPositionError {
    InvalidWhence,
    Negative,
    Overflow,
    /// `SEEK_DATA`/`SEEK_HOLE` at or past EOF: `ENXIO`.
    NoSuchPosition,
}

pub fn checked_seek_position(
    cursor: u64,
    len: u64,
    offset: i64,
    whence: u64,
) -> Result<u64, SeekPositionError> {
    // lseek(2) `SEEK_DATA`/`SEEK_HOLE`: vfsd tracks no per-file hole map, and
    // the man page allows the minimal implementation (every file is one data
    // run with the implicit hole at EOF), so tools such as `cp --sparse` see a
    // dense file instead of `EINVAL`. `offset` is absolute; at or past EOF it
    // is `ENXIO`.
    if matches!(whence, 3 | 4) {
        if offset < 0 {
            return Err(SeekPositionError::Negative);
        }
        let offset = offset as u64;
        if offset >= len {
            return Err(SeekPositionError::NoSuchPosition);
        }
        return Ok(if whence == 3 { offset } else { len });
    }
    let base = match whence {
        0 => 0_i128,
        1 => i128::from(cursor),
        2 => i128::from(len),
        _ => return Err(SeekPositionError::InvalidWhence),
    };
    let next = base
        .checked_add(i128::from(offset))
        .ok_or(SeekPositionError::Overflow)?;
    if next < 0 {
        return Err(SeekPositionError::Negative);
    }
    if next > i128::from(i64::MAX) {
        return Err(SeekPositionError::Overflow);
    }
    Ok(next as u64)
}
