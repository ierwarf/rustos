#![no_std]

extern crate alloc;

pub mod block_page_cache;
pub mod bulk_plan;
pub mod checkpoint_batch;
pub mod checkpoint_wire;
pub mod cursor_sync;
pub mod directory;
pub mod drive_letters;
pub mod early_info_cache;
pub mod inotify;
pub mod lifecycle;
pub mod linux_types;
pub mod snapshot_retire;
pub mod locks;
pub mod lookup;
pub mod lru;
pub mod mount_ready;
pub mod mount_table;
pub mod open_billing;
pub mod orphan_reclaim;
pub mod path;
pub mod path_normalize;
pub mod pool_start;
pub mod permissions;
pub mod proc_fs;
pub mod proc_snapshot;
pub mod read_ahead;
pub mod reply_lane;
pub mod shared_frames_io;
pub mod snapshot_budget;
pub mod snapshot_geometry;
pub mod snapshot_pipeline;
pub mod snapshot_sessions;
pub mod snapshot_signal;
pub mod storage_gate;
pub mod sys_render;
pub mod tmpfs;
pub mod tmpfs_span;
pub mod volume_watch_state;
mod snapshot_lease;
#[cfg(test)]
mod fsync_decoupling_tests;
#[cfg(test)]
#[path = "snapshot_cache_host.rs"]
mod snapshot_cache_host;
pub use snapshot_lease::ExecutableSnapshotLease;
pub use snapshot_signal::{SnapshotWorkerAdmission, SnapshotWorkerSignal};

use alloc::collections::{BTreeMap, BTreeSet};
#[cfg(test)]
use alloc::format;
use alloc::vec::Vec;
use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::performance::{WAITSET_MAX_EPOLL_OBJECTS, WAITSET_MAX_GLOBAL_INTERESTS};
#[cfg(test)]
use rustos_user_abi::syscall::EARLY_SYSTEM_BROKER_MAX_IO_BYTES;
use rustos_user_abi::syscall::{
    DvmBlockInfoWire, ServiceCheckpointRecordWire, SERVICE_CHECKPOINT_ABI_VERSION,
    SERVICE_CHECKPOINT_FLAG_TOMBSTONE, WAITSET_MAX_INTERESTS,
};
#[cfg(test)]
use storage_core::IoResult;
use storage_core::StorageError;

pub const ENOENT: i32 = 2;
pub const ENOTDIR: i32 = 20;
pub const ENAMETOOLONG: i32 = 36;
pub const EROFS: i32 = 30;
pub const ELOOP: i32 = 40;
/// Linux `MAXSYMLINKS`: symlink expansions allowed in one path resolution.
pub const SYMLINK_FOLLOW_MAX: usize = 40;

/// Selects the namespace base for an executable snapshot without copying cwd
/// into a kernel or broker-owned process record. The caller is vfsd's endpoint
/// receive owner, which supplies its own PID-indexed cwd entry.
pub fn executable_snapshot_resolution_base<'a>(
    path: &str,
    target_pid: u64,
    dirfd_is_root: bool,
    dirfd_is_at_fdcwd: bool,
    cwd: Option<&'a str>,
) -> Result<&'a str, i32> {
    if path.starts_with('/') {
        return Ok("/");
    }
    if target_pid == 0 && dirfd_is_root {
        return Ok("/");
    }
    if target_pid == 0 || !dirfd_is_at_fdcwd {
        return Err(EINVAL);
    }
    Ok(cwd.unwrap_or("/"))
}

mod policy_helpers;
mod proxy_admission;
use policy_helpers::disk_count_is_valid;
pub use policy_helpers::*;
pub use proxy_admission::*;

const EINTR: i32 = 4;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const ENODEV: i32 = 19;
const ENOSYS: i32 = 38;
const ETIMEDOUT: i32 = 110;


pub fn snapshot_plan_is_current(plan_generation: u64, mount_generation: u64) -> bool {
    plan_generation == mount_generation
}

/// Bounds synchronous-console amplification from cancelled reply bursts.
pub fn reply_failure_diagnostic_due(total: u64) -> bool {
    total == 1 || (total.is_power_of_two() && total.trailing_zeros() % 3 == 0)
}

/// Admits post-bootstrap demotion only after the exact terminal UI snapshot

pub fn admit_dvm_block_geometry(
    info: DvmBlockInfoWire,
    response_generation: u64,
    response_capacity_sectors: u64,
    maximum_block_size: usize,
    expected_flags: u32,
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
        || info.flags != expected_flags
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

pub fn map_storage_error(err: StorageError) -> i32 {
    match err {
        StorageError::NotPresent => ENODEV,
        StorageError::InvalidInput => EINVAL,
        StorageError::Unsupported => EOPNOTSUPP,
        StorageError::WouldBlock => EAGAIN,
        StorageError::Interrupted => EINTR,
        StorageError::Timeout => ETIMEDOUT,
        StorageError::UnexpectedEof | StorageError::WriteZero | StorageError::DeviceFault => EIO,
    }
}

pub fn map_fs_error(err: storage_core::fs::FsError) -> i32 {
    use storage_core::fs::FsError;
    const EACCES: i32 = 13;
    const EBUSY: i32 = 16;
    const EEXIST: i32 = 17;
    const EISDIR: i32 = 21;
    const EFBIG: i32 = 27;
    const ENOSPC: i32 = 28;
    const ENAMETOOLONG: i32 = 36;
    const ENOTEMPTY: i32 = 39;
    const EOPNOTSUPP: i32 = 95;
    match err {
        FsError::NotFound => ENOENT,
        FsError::AlreadyExists => EEXIST,
        FsError::NotADirectory => ENOTDIR,
        FsError::IsADirectory => EISDIR,
        FsError::DirectoryNotEmpty => ENOTEMPTY,
        FsError::NoSpace => ENOSPC,
        FsError::ReadOnly => EROFS,
        FsError::InvalidInput => EINVAL,
        FsError::PermissionDenied => EACCES,
        FsError::SharingViolation | FsError::Busy => EBUSY,
        FsError::Unsupported => EOPNOTSUPP,
        FsError::TooBig => EFBIG,
        FsError::NameTooLong => ENAMETOOLONG,
        FsError::Io(e) => map_storage_error(e),
    }
}
const EOPNOTSUPP: i32 = 95;

pub fn storage_error_from_linux_status(status: i64) -> StorageError {
    let errno = status
        .checked_neg()
        .and_then(|errno| i32::try_from(errno).ok());
    match errno {
        Some(EINTR) => StorageError::Interrupted,
        Some(EAGAIN) => StorageError::WouldBlock,
        Some(EINVAL) => StorageError::InvalidInput,
        Some(ETIMEDOUT) => StorageError::Timeout,
        Some(ENODEV) => StorageError::NotPresent,
        Some(ENOSYS) => StorageError::Unsupported,
        _ => StorageError::DeviceFault,
    }
}


pub const fn storage_service_lookup_errno(endpoint: i64) -> i32 {
    if endpoint == 0 || endpoint == -(ENOENT as i64) {
        EAGAIN
    } else if endpoint < 0 && endpoint >= -(i32::MAX as i64) {
        (-endpoint) as i32
    } else {
        EIO
    }
}

/// Preserves retryable block-backend failures across the FAT adapter rather

pub fn checked_next_generation(current: u64) -> Option<u64> {
    current.checked_add(1).filter(|next| *next != 0)
}

pub const VFSD_CHECKPOINT_HANDLE_TAG: u64 = 0x4844_4c45_0000_0001;
pub const VFSD_CHECKPOINT_PATH_TAG: u64 = 0x4850_4154_0000_0000;
pub const VFSD_OPEN_CHECKPOINT_LEGACY_VERSION: u16 = 1;
/// Version 2 records the requested read size, rather than its EOF-clamped size.
pub const VFSD_OPEN_CHECKPOINT_READ_SIZE_VERSION: u16 = 2;
/// Version 3 stores opaque directory cookies and fingerprints getdents replies.
pub const VFSD_OPEN_CHECKPOINT_VERSION: u16 = 3;
pub const VFSD_OPEN_MUTATION_STAGING: u16 = 0;
pub const VFSD_OPEN_MUTATION_OPEN: u16 = 1;
pub const VFSD_OPEN_MUTATION_READ: u16 = 2;
pub const VFSD_OPEN_MUTATION_LSEEK: u16 = 3;
pub const VFSD_OPEN_MUTATION_GETDENTS: u16 = 4;
pub const VFSD_OPEN_MUTATION_FCNTL: u16 = 5;
pub const VFSD_OPEN_MUTATION_STABLE: u16 = 6;

/// Service-private durable state for one ordinary VFS open description. The
/// wire is exactly one rootd checkpoint value; path bytes are child records.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenDescriptionCheckpointWire {
    pub version: u16,
    pub kind: u16,
    pub last_mutation: u16,
    pub reserved0: u16,
    pub path_len: u32,
    pub refs: u32,
    pub cursor: u64,
    pub len: u64,
    pub status_flags: u64,
    pub content_identity: u64,
    pub last_start: u64,
    pub last_result: u64,
}

const _: () = assert!(core::mem::size_of::<OpenDescriptionCheckpointWire>() == 64);

impl OpenDescriptionCheckpointWire {
    pub fn valid(&self, path_capacity: usize) -> bool {
        matches!(self.version, VFSD_OPEN_CHECKPOINT_LEGACY_VERSION | VFSD_OPEN_CHECKPOINT_READ_SIZE_VERSION | VFSD_OPEN_CHECKPOINT_VERSION)
            && matches!(self.kind, 1..=4)
            && matches!(
                self.last_mutation,
                VFSD_OPEN_MUTATION_STAGING
                    | VFSD_OPEN_MUTATION_OPEN
                    | VFSD_OPEN_MUTATION_READ
                    | VFSD_OPEN_MUTATION_LSEEK
                    | VFSD_OPEN_MUTATION_GETDENTS
                    | VFSD_OPEN_MUTATION_FCNTL
                    | VFSD_OPEN_MUTATION_STABLE
            )
            && self.reserved0 == 0
            && self.path_len != 0
            && self.path_len as usize <= path_capacity
            && self.refs == 1
    }
}

pub fn checkpoint_path_key(remote_id: u64, chunk_index: usize) -> Option<(u64, u64)> {
    let chunk_index = u32::try_from(chunk_index).ok()?;
    Some((remote_id, VFSD_CHECKPOINT_PATH_TAG | u64::from(chunk_index)))
}

pub fn valid_checkpoint_record(record: &ServiceCheckpointRecordWire) -> bool {
    let value_len = record.value_len as usize;
    record.version == SERVICE_CHECKPOINT_ABI_VERSION
        && record.flags & !SERVICE_CHECKPOINT_FLAG_TOMBSTONE == 0
        && (record.key_hi != 0 || record.key_lo != 0)
        && (record.operation_hi != 0 || record.operation_lo != 0)
        && record.revision != 0
        && value_len <= record.value.len()
        && record.value[value_len..].iter().all(|byte| *byte == 0)
        && (record.flags & SERVICE_CHECKPOINT_FLAG_TOMBSTONE == 0 || value_len == 0)
        && (record.parent_hi != record.key_hi || record.parent_lo != record.key_lo)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WaitSetInterestKey {
    pub target_fd: u64,
    pub provider: u16,
    pub object_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitSetInterestRecord {
    pub key: WaitSetInterestKey,
    pub provider_epoch: u64,
    pub events: u32,
    pub data: u64,
}

/// Linux `epoll_ctl` accepts any mask except that `EPOLLEXCLUSIVE` may only be
/// combined with `EPOLLEXCLUSIVE_OK_BITS`.
pub const fn epoll_event_mask_valid(events: u32) -> bool {
    events & linux_abi::EPOLLEXCLUSIVE == 0 || events & !linux_abi::EPOLLEXCLUSIVE_OK_BITS == 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitSetRegistryError {
    Exists,
    NotFound,
    Capacity,
    Overflow,
    /// The requested event mask is not a legal Linux `epoll_ctl` combination.
    Invalid,
}

/// Volatile report state of one interest. It is not checkpointed: a restored
/// interest reports once more, which edge-triggered consumers tolerate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetReportState {
    /// Provider generation of the last report this interest consumed.
    pub edge_generation: u64,
    /// A one-shot interest already reported; `EPOLL_CTL_MOD` re-arms it.
    pub disabled: bool,
}

/// Runtime epoll dispatch in `vfsd` has been retired to Ring0 `EpollHandle`
/// (`kernel/ps/src/user/epoll.rs`); `WaitSetRegistry` remains in `vfsd`'s
/// library surface while `formal/userspace-wait-set/WaitSetRegistry.tla` and
/// its conformance/mutation witnesses are still bound here.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WaitSetRegistry {
    epolls: BTreeMap<u64, WaitSetEpoll>,
    object_interests: BTreeMap<(u16, u64), BTreeSet<WaitSetObjectInterest>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct WaitSetEpoll {
    interests: BTreeMap<WaitSetInterestKey, WaitSetInterestRecord>,
    /// Entries exist only for interests that reported; removing an interest
    /// removes its entry, so the map never outgrows `interests`.
    report: BTreeMap<WaitSetInterestKey, WaitSetReportState>,
    cursor: usize,
}

/// One reverse-index membership. The index makes final-object retirement
/// proportional to exactly the affected registrations rather than every live
/// epoll object. Its cardinality is bounded by
/// `WAITSET_MAX_GLOBAL_INTERESTS`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct WaitSetObjectInterest {
    epoll_token: u64,
    key: WaitSetInterestKey,
}

impl WaitSetRegistry {
    pub fn check_create(&self, token: u64) -> Result<(), WaitSetRegistryError> {
        if token == 0 || self.epolls.contains_key(&token) {
            return Err(WaitSetRegistryError::Exists);
        }
        if self.epolls.len() >= WAITSET_MAX_EPOLL_OBJECTS {
            return Err(WaitSetRegistryError::Capacity);
        }
        Ok(())
    }

    pub fn check_retire(&self, token: u64) -> Result<(), WaitSetRegistryError> {
        if self.epolls.contains_key(&token) {
            Ok(())
        } else {
            Err(WaitSetRegistryError::NotFound)
        }
    }

    pub fn check_add(
        &self,
        token: u64,
        interest: WaitSetInterestRecord,
    ) -> Result<(), WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        if !epoll_event_mask_valid(interest.events) {
            return Err(WaitSetRegistryError::Invalid);
        }
        if epoll.interests.contains_key(&interest.key) {
            return Err(WaitSetRegistryError::Exists);
        }
        if epoll.interests.len() >= WAITSET_MAX_INTERESTS {
            return Err(WaitSetRegistryError::Capacity);
        }
        Ok(())
    }

    pub fn check_modify(
        &self,
        token: u64,
        interest: WaitSetInterestRecord,
    ) -> Result<(), WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        let Some(existing) = epoll.interests.get(&interest.key) else {
            return Err(WaitSetRegistryError::NotFound);
        };
        if existing.events & linux_abi::EPOLLEXCLUSIVE != 0
            || interest.events & linux_abi::EPOLLEXCLUSIVE != 0
            || !epoll_event_mask_valid(interest.events)
        {
            return Err(WaitSetRegistryError::Invalid);
        }
        Ok(())
    }

    pub fn check_delete(
        &self,
        token: u64,
        key: WaitSetInterestKey,
    ) -> Result<(), WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        if epoll.interests.contains_key(&key) {
            Ok(())
        } else {
            Err(WaitSetRegistryError::NotFound)
        }
    }

    pub fn create(&mut self, token: u64) -> Result<(), WaitSetRegistryError> {
        self.insert_epoll(token)
    }

    pub fn restore(&mut self, token: u64) -> Result<(), WaitSetRegistryError> {
        self.insert_epoll(token)
    }

    /// Restores a checkpoint batch as one registry transaction. A malformed
    /// or over-capacity batch leaves the pre-existing registry untouched.
    pub fn restore_all(&mut self, tokens: &[u64]) -> Result<(), WaitSetRegistryError> {
        let mut candidate = self.clone();
        for token in tokens {
            candidate.restore(*token)?;
        }
        *self = candidate;
        Ok(())
    }

    fn insert_epoll(&mut self, token: u64) -> Result<(), WaitSetRegistryError> {
        if token == 0 || self.epolls.contains_key(&token) {
            return Err(WaitSetRegistryError::Exists);
        }
        if self.epolls.len() >= WAITSET_MAX_EPOLL_OBJECTS {
            return Err(WaitSetRegistryError::Capacity);
        }
        self.epolls.insert(
            token,
            WaitSetEpoll {
                interests: BTreeMap::new(),
                report: BTreeMap::new(),
                cursor: 0,
            },
        );
        Ok(())
    }

    fn object_key(key: WaitSetInterestKey) -> (u16, u64) {
        (key.provider, key.object_id)
    }

    fn insert_object_interest(&mut self, token: u64, key: WaitSetInterestKey) {
        let members = self
            .object_interests
            .entry(Self::object_key(key))
            .or_default();
        let inserted = members.insert(WaitSetObjectInterest {
            epoll_token: token,
            key,
        });
        assert!(inserted, "waitset reverse index duplicated a live interest");
        assert!(
            members.len() <= WAITSET_MAX_GLOBAL_INTERESTS,
            "waitset reverse index exceeded global interest capacity"
        );
    }

    fn remove_object_interest(&mut self, token: u64, key: WaitSetInterestKey) {
        let object = Self::object_key(key);
        let remove_bucket = {
            let Some(members) = self.object_interests.get_mut(&object) else {
                debug_assert!(false, "waitset reverse index lacks a live object");
                return;
            };
            assert!(
                members.remove(&WaitSetObjectInterest {
                    epoll_token: token,
                    key,
                }),
                "waitset reverse index lacks a live interest"
            );
            members.is_empty()
        };
        if remove_bucket {
            self.object_interests.remove(&object);
        }
    }

    pub fn retire(&mut self, token: u64) -> Result<(), WaitSetRegistryError> {
        let epoll = self
            .epolls
            .remove(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        for interest in epoll.interests.into_values() {
            self.remove_object_interest(token, interest.key);
        }
        Ok(())
    }

    pub fn add(
        &mut self,
        token: u64,
        interest: WaitSetInterestRecord,
    ) -> Result<(), WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get_mut(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        if !epoll_event_mask_valid(interest.events) {
            return Err(WaitSetRegistryError::Invalid);
        }
        if epoll.interests.contains_key(&interest.key) {
            return Err(WaitSetRegistryError::Exists);
        }
        if epoll.interests.len() >= WAITSET_MAX_INTERESTS {
            return Err(WaitSetRegistryError::Capacity);
        }
        epoll.interests.insert(interest.key, interest);
        self.insert_object_interest(token, interest.key);
        Ok(())
    }

    pub fn modify(
        &mut self,
        token: u64,
        interest: WaitSetInterestRecord,
    ) -> Result<(), WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get_mut(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        let Some(existing) = epoll.interests.get(&interest.key) else {
            return Err(WaitSetRegistryError::NotFound);
        };
        // Linux: an interest added with EPOLLEXCLUSIVE can never be modified,
        // and EPOLLEXCLUSIVE can never be introduced by a modification.
        if existing.events & linux_abi::EPOLLEXCLUSIVE != 0
            || interest.events & linux_abi::EPOLLEXCLUSIVE != 0
            || !epoll_event_mask_valid(interest.events)
        {
            return Err(WaitSetRegistryError::Invalid);
        }
        // Modification re-arms: it clears one-shot and edge history, so the
        // current readiness is reported again.
        epoll.report.remove(&interest.key);
        epoll.interests.insert(interest.key, interest);
        Ok(())
    }

    pub fn delete(
        &mut self,
        token: u64,
        key: WaitSetInterestKey,
    ) -> Result<(), WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get_mut(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        let interest = epoll
            .interests
            .remove(&key)
            .ok_or(WaitSetRegistryError::NotFound)?;
        epoll.report.remove(&key);
        self.remove_object_interest(token, interest.key);
        Ok(())
    }

    /// Removes exactly one provider object from every live epoll object.
    ///
    /// The reverse index owns all work for this turn, so no purge scans the
    /// whole registry or allocates a transient whole-registry work list.
    /// The return value is bounded by `WAITSET_MAX_GLOBAL_INTERESTS`.
    pub fn purge(&mut self, provider: u16, object_id: u64) -> usize {
        let Some(members) = self.object_interests.remove(&(provider, object_id)) else {
            return 0;
        };
        let purged = members.len();
        assert!(
            purged <= WAITSET_MAX_GLOBAL_INTERESTS,
            "waitset purge exceeded global interest capacity"
        );
        for member in members {
            let Some(epoll) = self.epolls.get_mut(&member.epoll_token) else {
                debug_assert!(false, "waitset reverse index references a retired epoll");
                continue;
            };
            let removed = epoll.interests.remove(&member.key).is_some();
            debug_assert!(
                removed,
                "waitset reverse index references a missing interest"
            );
            epoll.report.remove(&member.key);
            if epoll.interests.is_empty() {
                epoll.cursor = 0;
            } else {
                epoll.cursor %= epoll.interests.len();
            }
        }
        purged
    }

    pub fn matching_interests(
        &self,
        provider: u16,
        object_id: u64,
    ) -> Vec<(u64, WaitSetInterestRecord)> {
        let Some(members) = self.object_interests.get(&(provider, object_id)) else {
            return Vec::new();
        };
        assert!(
            members.len() <= WAITSET_MAX_GLOBAL_INTERESTS,
            "waitset reverse index exceeded global interest capacity"
        );
        // `WaitSetObjectInterest` orders token before interest key. Callers
        // can therefore collapse this bounded list into one readiness update
        // per affected epoll without another allocation or global scan.
        let mut matches = Vec::with_capacity(members.len());
        for member in members {
            let Some(epoll) = self.epolls.get(&member.epoll_token) else {
                debug_assert!(false, "waitset reverse index references a retired epoll");
                continue;
            };
            let Some(interest) = epoll.interests.get(&member.key) else {
                debug_assert!(false, "waitset reverse index references a missing interest");
                continue;
            };
            matches.push((member.epoll_token, *interest));
        }
        matches
    }

    pub fn snapshot(
        &mut self,
        token: u64,
        max: usize,
    ) -> Result<Vec<WaitSetInterestRecord>, WaitSetRegistryError> {
        Ok(self
            .snapshot_entries(token, max)?
            .into_iter()
            .map(|(interest, _)| interest)
            .collect())
    }

    /// Consumes one report for an edge-triggered or one-shot interest.
    ///
    /// Returns `true` only for the single caller that owns the report: a
    /// disabled one-shot interest, a stale generation (the edge was already
    /// reported), or a vanished interest returns `false`. Level-triggered
    /// interests always return `true` and keep no state.
    pub fn claim(
        &mut self,
        token: u64,
        key: WaitSetInterestKey,
        generation: u64,
    ) -> Result<bool, WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get_mut(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        let Some(interest) = epoll.interests.get(&key) else {
            return Ok(false);
        };
        let edge = interest.events & linux_abi::EPOLLET != 0;
        let oneshot = interest.events & linux_abi::EPOLLONESHOT != 0;
        if !edge && !oneshot {
            return Ok(true);
        }
        let state = epoll.report.entry(key).or_default();
        if state.disabled || (edge && generation <= state.edge_generation) {
            return Ok(false);
        }
        state.edge_generation = state.edge_generation.max(generation);
        state.disabled = oneshot;
        Ok(true)
    }

    pub fn visit_snapshot_entries(
        &mut self,
        token: u64,
        max: usize,
        mut visit: impl FnMut(usize, WaitSetInterestRecord, WaitSetReportState),
    ) -> Result<usize, WaitSetRegistryError> {
        let epoll = self
            .epolls
            .get_mut(&token)
            .ok_or(WaitSetRegistryError::NotFound)?;
        let count = epoll.interests.len();
        let start = epoll.cursor.min(count.saturating_sub(1));
        let mut written = 0usize;
        for interest in epoll
            .interests
            .values()
            .skip(start)
            .chain(epoll.interests.values().take(start))
            .take(max)
        {
            let report = epoll.report.get(&interest.key).copied().unwrap_or_default();
            visit(written, *interest, report);
            written += 1;
        }
        if count != 0 {
            epoll.cursor = (start + 1) % count;
        }
        Ok(written)
    }

    pub fn snapshot_entries(
        &mut self,
        token: u64,
        max: usize,
    ) -> Result<Vec<(WaitSetInterestRecord, WaitSetReportState)>, WaitSetRegistryError> {
        let mut snapshot = Vec::new();
        self.visit_snapshot_entries(token, max, |_, interest, report| {
            snapshot.push((interest, report));
        })?;
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn relative_exec_snapshot_uses_the_vfsd_owned_cwd() {
        assert_eq!(
            executable_snapshot_resolution_base("./a", 41, false, true, Some("/tmp/exec-test")),
            Ok("/tmp/exec-test")
        );
        assert_eq!(
            executable_snapshot_resolution_base("/bin/a", 0, false, false, None),
            Ok("/")
        );
        assert_eq!(
            executable_snapshot_resolution_base("services/initd/initd.elf", 0, true, false, None),
            Ok("/")
        );
        assert_eq!(
            executable_snapshot_resolution_base("./a", 0, false, true, Some("/tmp")),
            Err(EINVAL)
        );
        assert_eq!(
            executable_snapshot_resolution_base("./a", 41, true, false, Some("/tmp")),
            Err(EINVAL)
        );
    }

    #[test]
    fn a_remount_between_plan_and_commit_forbids_sealing_the_read_image() {
        assert!(snapshot_plan_is_current(7, 7));
        // A remount in either direction invalidates the plan. The generation is
        // a monotonic counter, but the check must not assume the direction:
        // "the mount I planned against" is the property, not "an older mount".
        assert!(!snapshot_plan_is_current(7, 8));
        assert!(!snapshot_plan_is_current(8, 7));
    }

    #[test]
    fn reply_failure_diagnostics_are_first_then_exponentially_rate_limited() {
        let reported = (1..=70)
            .filter(|total| reply_failure_diagnostic_due(*total))
            .collect::<Vec<_>>();
        assert_eq!(reported, [1, 8, 64]);
    }

    #[test]
    fn ui_bootstrap_demotion_requires_successful_terminal_snapshot_reply() {
        let path = b"services/uiserver/uiserver.elf";
        assert!(!ui_bootstrap_snapshot_reply_completed(
            path,
            path.len(),
            path,
            -22
        ));
        assert!(ui_bootstrap_snapshot_reply_completed(
            path,
            path.len(),
            path,
            0
        ));
        assert!(!ui_bootstrap_snapshot_reply_completed(
            path,
            path.len() - 1,
            path,
            0
        ));
    }

    #[test]
    fn executable_snapshot_marker_binds_source_and_mount_identity() {
        assert_eq!(
            executable_snapshot_marker(
                "partitions/C/apps/wayclick/wayclick.elf",
                916_224,
                ExecutableSnapshotBacking::DvmVolume,
                7,
            ),
            "vfsd: executable snapshot sealed path=partitions/C/apps/wayclick/wayclick.elf bytes=916224 backing=dvm-volume mount_generation=7"
        );
    }
    #[test]
    fn dvm_block_range_rejects_empty_overflow_and_end_overrun() {
        assert_eq!(
            validate_dvm_block_range(512, 8, 0, 0),
            Err(StorageError::InvalidInput)
        );
        assert_eq!(
            validate_dvm_block_range(512, u64::MAX, u64::MAX, 512),
            Err(StorageError::InvalidInput)
        );
        assert_eq!(
            validate_dvm_block_range(512, 8, 7, 1024),
            Err(StorageError::InvalidInput)
        );
        assert_eq!(validate_dvm_block_range(512, 8, 6, 1024), Ok(()));
    }

    #[test]
    fn storage_geometry_rejects_provider_overflow_unknown_flags_and_foreign_binding() {
        let valid = DvmBlockInfoWire {
            generation: 7,
            capacity_sectors: 8192,
            logical_block_size: 4096,
            physical_block_size: 4096,
            flags: 1,
            disk_count: 1,
            ..DvmBlockInfoWire::default()
        };
        assert_eq!(
            admit_dvm_block_geometry(valid, 7, 8192, 64 * 1024, 1),
            Ok((4096, 1024))
        );
        assert!(admit_dvm_block_geometry(valid, 8, 8192, 64 * 1024, 1).is_err());
        assert!(admit_dvm_block_geometry(valid, 7, 4096, 64 * 1024, 1).is_err());
        assert!(admit_dvm_block_geometry(
            DvmBlockInfoWire { flags: 0, ..valid },
            7,
            8192,
            64 * 1024,
            1
        )
        .is_err());
        assert!(admit_dvm_block_geometry(
            DvmBlockInfoWire { flags: 3, ..valid },
            7,
            8192,
            64 * 1024,
            1,
        )
        .is_err());

        let overflowing = DvmBlockInfoWire {
            capacity_sectors: u64::MAX - 7,
            ..valid
        };
        assert!(admit_dvm_block_geometry(
            overflowing,
            overflowing.generation,
            overflowing.capacity_sectors,
            64 * 1024,
            1,
        )
        .is_err());
    }

    #[test]
    fn storage_geometry_uses_the_reported_block_size_with_512_byte_capacity_sectors() {
        // The storage DVM reports the block size it read from the device
        // (virtio-blk harness disk: 512; legacy optical media: 2048; native
        // 4Kn disks: 4096). Admission derives the block count from that
        // reported size, never from a constant, and capacity stays in
        // 512-byte protocol sectors.
        for (block_size, sectors_per_block) in [(512_u32, 1_u64), (2048, 4), (4096, 8)] {
            let info = DvmBlockInfoWire {
                generation: 3,
                capacity_sectors: 8192,
                logical_block_size: block_size,
                physical_block_size: block_size,
                flags: 1,
                disk_count: 1,
                ..DvmBlockInfoWire::default()
            };
            assert_eq!(
                admit_dvm_block_geometry(info, 3, 8192, 64 * 1024, 1),
                Ok((block_size as usize, 8192 / sectors_per_block))
            );
            // A capacity that is not a whole number of the reported blocks is
            // a fabricated geometry for that block size.
            if block_size > 512 {
                let ragged = DvmBlockInfoWire {
                    capacity_sectors: 8193,
                    ..info
                };
                assert!(admit_dvm_block_geometry(ragged, 3, 8193, 64 * 1024, 1).is_err());
            }
        }
        // A physical block size smaller than or not a multiple of the logical
        // one is rejected regardless of the logical size.
        let info = DvmBlockInfoWire {
            generation: 3,
            capacity_sectors: 8192,
            logical_block_size: 4096,
            physical_block_size: 512,
            flags: 1,
            disk_count: 1,
            ..DvmBlockInfoWire::default()
        };
        assert!(admit_dvm_block_geometry(info, 3, 8192, 64 * 1024, 1).is_err());
    }

    #[test]
    fn broker_status_preserves_recoverable_storage_failures() {
        assert_eq!(
            storage_error_from_linux_status(-4),
            StorageError::Interrupted
        );
        assert_eq!(
            storage_error_from_linux_status(-11),
            StorageError::WouldBlock
        );
        assert_eq!(
            storage_error_from_linux_status(-19),
            StorageError::NotPresent
        );
        assert_eq!(
            storage_error_from_linux_status(-22),
            StorageError::InvalidInput
        );
        assert_eq!(
            storage_error_from_linux_status(-38),
            StorageError::Unsupported
        );
        assert_eq!(storage_error_from_linux_status(-110), StorageError::Timeout);
        assert_eq!(
            storage_error_from_linux_status(i64::MIN),
            StorageError::DeviceFault
        );
    }

    #[test]
    fn unpublished_storaged_is_retryable_not_a_missing_file() {
        assert_eq!(storage_service_lookup_errno(0), EAGAIN);
        assert_eq!(storage_service_lookup_errno(-(ENOENT as i64)), EAGAIN);
        assert_eq!(storage_service_lookup_errno(-13), 13);
        assert_eq!(storage_service_lookup_errno(i64::MIN), EIO);
    }

    #[test]
    fn bulk_readiness_race_remains_eagain_through_the_fat_adapter() {
        let storage_error = storage_error_from_linux_status(-(EAGAIN as i64));
        assert_eq!(storage_error, StorageError::WouldBlock);
        assert_eq!(storage_io_error_to_linux_errno(storage_error), EAGAIN);
        assert_eq!(
            storage_io_error_to_linux_errno(StorageError::NotPresent),
            ENODEV
        );
        assert_eq!(
            storage_io_error_to_linux_errno(StorageError::DeviceFault),
            EIO
        );
    }

    #[test]
    fn cache_generation_never_saturates_into_false_stability() {
        assert_eq!(checked_next_generation(1), Some(2));
        assert_eq!(checked_next_generation(u64::MAX), None);
    }

    #[test]
    fn early_system_reads_chunk_larger_vfs_buffers_to_the_broker_bound() {
        assert_eq!(bounded_early_system_chunk(1), 1);
        assert_eq!(
            bounded_early_system_chunk(EARLY_SYSTEM_BROKER_MAX_IO_BYTES),
            EARLY_SYSTEM_BROKER_MAX_IO_BYTES
        );
        assert_eq!(
            bounded_early_system_chunk(EARLY_SYSTEM_BROKER_MAX_IO_BYTES * 16),
            EARLY_SYSTEM_BROKER_MAX_IO_BYTES
        );
    }

    #[test]
    fn dvm_elf_header_probes_do_not_materialize_entire_files() {
        assert_eq!(should_materialize_file_cache(913_960, 0, 64), None);
        assert_eq!(should_materialize_file_cache(913_960, 0, 672), None);
        assert_eq!(
            should_materialize_file_cache(913_960, 4_096, 64 * 1024),
            None
        );
    }

    #[test]
    fn dvm_file_cache_requires_a_complete_file_read() {
        assert_eq!(
            should_materialize_file_cache(20 * 1024, 0, 20 * 1024),
            Some(20 * 1024)
        );
        assert_eq!(should_materialize_file_cache(913_960, 0, 64 * 1024), None);
        assert_eq!(
            should_materialize_file_cache(913_960, 0, 913_960),
            Some(913_960)
        );
        assert_eq!(
            should_materialize_file_cache(
                (FILE_BYTES_CACHE_MAX_ENTRY_BYTES + 1) as u64,
                0,
                64 * 1024
            ),
            None
        );
    }

    #[test]
    fn transient_metadata_failures_never_enter_the_negative_cache() {
        assert!(cacheable_metadata_errno(ENOENT));
        assert!(cacheable_metadata_errno(ENOTDIR));
        assert!(!cacheable_metadata_errno(5));
        assert!(!cacheable_metadata_errno(19));
        assert!(!cacheable_metadata_errno(110));
    }

    #[test]
    fn checkpoint_wire_rejects_unknown_or_noncanonical_state() {
        let mut record = ServiceCheckpointRecordWire {
            key_lo: 1,
            operation_lo: 2,
            revision: 1,
            value_len: 1,
            ..ServiceCheckpointRecordWire::default()
        };
        record.value[0] = 7;
        assert!(valid_checkpoint_record(&record));
        record.value[1] = 1;
        assert!(!valid_checkpoint_record(&record));
        record.value[1] = 0;
        record.flags = 2;
        assert!(!valid_checkpoint_record(&record));
    }

    #[test]
    fn open_description_wire_is_one_checkpoint_value_and_strictly_bounded() {
        assert_eq!(
            core::mem::size_of::<OpenDescriptionCheckpointWire>(),
            rustos_user_abi::syscall::SERVICE_CHECKPOINT_VALUE_CAPACITY
        );
        let wire = OpenDescriptionCheckpointWire {
            version: VFSD_OPEN_CHECKPOINT_VERSION,
            kind: 1,
            last_mutation: VFSD_OPEN_MUTATION_OPEN,
            reserved0: 0,
            path_len: 7,
            refs: 1,
            cursor: 0,
            len: 11,
            status_flags: 0,
            content_identity: 9,
            last_start: 0,
            last_result: 0,
        };
        assert!(wire.valid(256));
        assert!(OpenDescriptionCheckpointWire { kind: 4, ..wire }.valid(256));
        assert!(!OpenDescriptionCheckpointWire { kind: 5, ..wire }.valid(256));
        assert!(OpenDescriptionCheckpointWire { version: VFSD_OPEN_CHECKPOINT_LEGACY_VERSION, ..wire }.valid(256));
        assert!(OpenDescriptionCheckpointWire { version: VFSD_OPEN_CHECKPOINT_READ_SIZE_VERSION, ..wire }.valid(256));
        assert!(!OpenDescriptionCheckpointWire { version: 4, ..wire }.valid(256));
        assert!(!OpenDescriptionCheckpointWire { refs: 2, ..wire }.valid(256));
        assert!(!OpenDescriptionCheckpointWire {
            path_len: 257,
            ..wire
        }
        .valid(256));
        assert_ne!(checkpoint_path_key(7, 0), checkpoint_path_key(7, 1));
    }

    #[test]
    fn seek_position_never_wraps_signed_linux_off_t() {
        assert_eq!(checked_seek_position(9, 20, -4, 1), Ok(5));
        assert_eq!(
            checked_seek_position(9, 20, -21, 2),
            Err(SeekPositionError::Negative)
        );
        assert_eq!(
            checked_seek_position(i64::MAX as u64, 0, 1, 1),
            Err(SeekPositionError::Overflow)
        );
        assert_eq!(
            checked_seek_position(0, 0, 0, 99),
            Err(SeekPositionError::InvalidWhence)
        );
    }

    #[test]
    fn seek_data_and_hole_use_the_dense_file_model() {
        // SEEK_DATA/SEEK_HOLE ignore the cursor; offset is absolute.
        assert_eq!(checked_seek_position(500, 100, 10, 3), Ok(10));
        assert_eq!(checked_seek_position(500, 100, 10, 4), Ok(100));
        assert_eq!(checked_seek_position(0, 100, 99, 4), Ok(100));
        // At or past EOF both are ENXIO (including an empty file).
        for whence in [3, 4] {
            assert_eq!(checked_seek_position(0, 100, 100, whence), Err(SeekPositionError::NoSuchPosition));
            assert_eq!(checked_seek_position(0, 0, 0, whence), Err(SeekPositionError::NoSuchPosition));
            assert_eq!(checked_seek_position(0, 100, i64::MAX, whence), Err(SeekPositionError::NoSuchPosition));
            assert_eq!(checked_seek_position(0, 100, -1, whence), Err(SeekPositionError::Negative));
        }
        assert_eq!(checked_seek_position(0, 0, 0, 5), Err(SeekPositionError::InvalidWhence));
    }

    #[test]
    fn cache_hot_bulk_work_has_a_bounded_cooperative_burst() {
        let budget = 64 * 1024;
        assert_eq!(
            cooperative_bulk_yield_state(63 * 1024, budget),
            (63 * 1024, false)
        );
        assert_eq!(cooperative_bulk_yield_state(64 * 1024, budget), (0, true));
        assert_eq!(
            cooperative_bulk_yield_state(65 * 1024, budget),
            (1024, true)
        );
    }

    fn interest(fd: u64, object_id: u64) -> WaitSetInterestRecord {
        WaitSetInterestRecord {
            key: WaitSetInterestKey {
                target_fd: fd,
                provider: 2,
                object_id,
            },
            provider_epoch: 7,
            events: 1,
            data: object_id,
        }
    }

    #[test]
    fn epoll_membership_binds_open_description_and_purges_last_close() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        registry.add(41, interest(5, 101)).unwrap();
        registry.add(41, interest(5, 102)).unwrap();
        assert_eq!(
            registry.snapshot(41, WAITSET_MAX_INTERESTS).unwrap().len(),
            2
        );
        assert_eq!(registry.purge(2, 101), 1);
        assert_eq!(
            registry.snapshot(41, WAITSET_MAX_INTERESTS).unwrap(),
            vec![interest(5, 102)]
        );
    }

    #[test]
    fn epoll_object_cap_admits_the_boundary_and_rejects_one_more_unchanged() {
        let mut registry = WaitSetRegistry::default();
        for token in 1..=WAITSET_MAX_EPOLL_OBJECTS as u64 {
            registry.create(token).unwrap();
        }
        let before = registry.clone();

        assert_eq!(
            registry.create(WAITSET_MAX_EPOLL_OBJECTS as u64 + 1),
            Err(WaitSetRegistryError::Capacity)
        );
        assert_eq!(registry, before);
    }

    #[test]
    fn checkpoint_restore_over_capacity_is_atomic() {
        let mut registry = WaitSetRegistry::default();
        registry.create(900_000).unwrap();
        let before = registry.clone();
        let tokens = (1..=WAITSET_MAX_EPOLL_OBJECTS as u64).collect::<Vec<_>>();

        assert_eq!(
            registry.restore_all(&tokens),
            Err(WaitSetRegistryError::Capacity)
        );
        assert_eq!(registry, before);
    }

    #[test]
    fn purge_exact_object_uses_only_the_bounded_reverse_membership() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        registry.create(42).unwrap();
        registry.add(41, interest(5, 101)).unwrap();
        registry.add(41, interest(5, 102)).unwrap();
        registry.add(42, interest(6, 101)).unwrap();

        assert_eq!(registry.matching_interests(2, 101).len(), 2);
        let purged = registry.purge(2, 101);
        assert_eq!(purged, 2);
        assert!(purged <= WAITSET_MAX_GLOBAL_INTERESTS);
        assert!(registry.matching_interests(2, 101).is_empty());
        assert_eq!(
            registry.snapshot(41, WAITSET_MAX_INTERESTS).unwrap(),
            vec![interest(5, 102)]
        );
        assert!(registry
            .snapshot(42, WAITSET_MAX_INTERESTS)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn epoll_registry_has_one_service_lifetime_until_final_retire() {
        let mut registry = WaitSetRegistry::default();
        registry.create(73).unwrap();
        registry.add(73, interest(8, 301)).unwrap();
        assert!(registry.snapshot(73, 1).is_ok());
        registry.retire(73).unwrap();
        assert!(registry.matching_interests(2, 301).is_empty());
        assert_eq!(
            registry.snapshot(73, 1),
            Err(WaitSetRegistryError::NotFound)
        );
        assert_eq!(registry.retire(73), Err(WaitSetRegistryError::NotFound));
    }

    #[test]
    fn epoll_snapshot_rotates_a_persistently_ready_prefix() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        for object in [101, 102, 103] {
            registry.add(41, interest(object, object)).unwrap();
        }
        let first = registry.snapshot(41, 1).unwrap()[0].key.object_id;
        let second = registry.snapshot(41, 1).unwrap()[0].key.object_id;
        assert_ne!(first, second);
    }

    #[test]
    fn provider_restart_updates_epoch_without_duplicating_registration_identity() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        let original = interest(5, 101);
        registry.add(41, original).unwrap();

        let mut restarted = original;
        restarted.provider_epoch = 8;
        assert_eq!(
            registry.add(41, restarted),
            Err(WaitSetRegistryError::Exists)
        );
        registry.modify(41, restarted).unwrap();
        assert_eq!(registry.snapshot(41, 2).unwrap(), vec![restarted]);
        registry.delete(41, restarted.key).unwrap();
        assert!(registry.snapshot(41, 2).unwrap().is_empty());
        assert!(registry.matching_interests(2, 101).is_empty());
    }
    fn interest_with(fd: u64, object_id: u64, events: u32) -> WaitSetInterestRecord {
        WaitSetInterestRecord {
            events,
            ..interest(fd, object_id)
        }
    }

    #[test]
    fn edge_triggered_report_is_claimed_once_per_generation() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        let edge = interest_with(5, 101, linux_abi::EPOLLIN | linux_abi::EPOLLET);
        registry.add(41, edge).unwrap();
        assert_eq!(registry.claim(41, edge.key, 3), Ok(true));
        // A second waiter that scanned the same generation loses the race.
        assert_eq!(registry.claim(41, edge.key, 3), Ok(false));
        assert_eq!(registry.claim(41, edge.key, 2), Ok(false));
        assert_eq!(registry.claim(41, edge.key, 4), Ok(true));
        let entries = registry.snapshot_entries(41, 1).unwrap();
        assert_eq!(entries[0].1.edge_generation, 4);
        assert!(!entries[0].1.disabled);
    }

    #[test]
    fn oneshot_report_disables_until_modify_rearms() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        let oneshot = interest_with(5, 101, linux_abi::EPOLLIN | linux_abi::EPOLLONESHOT);
        registry.add(41, oneshot).unwrap();
        assert_eq!(registry.claim(41, oneshot.key, 1), Ok(true));
        assert!(registry.snapshot_entries(41, 1).unwrap()[0].1.disabled);
        assert_eq!(registry.claim(41, oneshot.key, 9), Ok(false));
        registry.modify(41, oneshot).unwrap();
        let entries = registry.snapshot_entries(41, 1).unwrap();
        assert_eq!(entries[0].1, WaitSetReportState::default());
        assert_eq!(registry.claim(41, oneshot.key, 1), Ok(true));
    }

    #[test]
    fn level_triggered_claim_keeps_no_state() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        let level = interest(5, 101);
        registry.add(41, level).unwrap();
        assert_eq!(registry.claim(41, level.key, 1), Ok(true));
        assert_eq!(registry.claim(41, level.key, 1), Ok(true));
        assert_eq!(
            registry.snapshot_entries(41, 1).unwrap()[0].1,
            WaitSetReportState::default()
        );
        // A vanished interest is not an error; the claimant just loses.
        let gone = interest(6, 102);
        assert_eq!(registry.claim(41, gone.key, 1), Ok(false));
        assert_eq!(
            registry.claim(99, gone.key, 1),
            Err(WaitSetRegistryError::NotFound)
        );
    }

    #[test]
    fn report_state_dies_with_its_interest() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        let edge = interest_with(5, 101, linux_abi::EPOLLIN | linux_abi::EPOLLET);
        registry.add(41, edge).unwrap();
        assert_eq!(registry.claim(41, edge.key, 5), Ok(true));
        registry.delete(41, edge.key).unwrap();
        registry.add(41, edge).unwrap();
        assert_eq!(registry.claim(41, edge.key, 1), Ok(true));
        assert_eq!(registry.claim(41, edge.key, 2), Ok(true));
        assert_eq!(registry.purge(2, 101), 1);
        registry.add(41, edge).unwrap();
        assert_eq!(registry.claim(41, edge.key, 1), Ok(true));
    }

    #[test]
    fn exclusive_is_add_only_and_restricted_to_wake_bits() {
        let mut registry = WaitSetRegistry::default();
        registry.create(41).unwrap();
        let exclusive = interest_with(5, 101, linux_abi::EPOLLIN | linux_abi::EPOLLEXCLUSIVE);
        registry.add(41, exclusive).unwrap();
        // Immutable once added with EPOLLEXCLUSIVE.
        assert_eq!(
            registry.modify(41, interest(5, 101)),
            Err(WaitSetRegistryError::Invalid)
        );
        // And cannot be introduced by a modification.
        registry.add(41, interest(6, 102)).unwrap();
        assert_eq!(
            registry.modify(41, interest_with(6, 102, linux_abi::EPOLLEXCLUSIVE)),
            Err(WaitSetRegistryError::Invalid)
        );
        // EPOLLONESHOT and EPOLLRDHUP are not in EPOLLEXCLUSIVE_OK_BITS.
        for bad in [linux_abi::EPOLLONESHOT, linux_abi::EPOLLRDHUP, linux_abi::EPOLLPRI] {
            assert_eq!(
                registry.add(
                    41,
                    interest_with(7, 103, linux_abi::EPOLLEXCLUSIVE | linux_abi::EPOLLIN | bad)
                ),
                Err(WaitSetRegistryError::Invalid)
            );
        }
        registry
            .add(
                41,
                interest_with(
                    7,
                    103,
                    linux_abi::EPOLLEXCLUSIVE | linux_abi::EPOLLIN | linux_abi::EPOLLET,
                ),
            )
            .unwrap();
    }
}
