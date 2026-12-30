//! In-kernel advisory file locking (POSIX `F_GETLK`/`F_SETLK`/`F_SETLKW`,
//! OFD `F_OFD_*`, and `flock`) for `KernelVfs` open file descriptions.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::super::{multitask, LINUX_EAGAIN, LINUX_EINTR, LINUX_EINVAL, LINUX_EOVERFLOW};

const F_RDLCK: i16 = 0;
const F_UNLCK: i16 = 2;

const LINUX_EDEADLK: i64 = 35;
const LINUX_ENOLCK: i64 = 37;

const MAX_LOCK_NODES: usize = 1024;
const MAX_LOCKS_PER_NODE: usize = 256;
const MAX_FLOCKS_PER_NODE: usize = 256;
const MAX_WAITERS_PER_NODE: usize = 256;
const MAX_TOTAL_LOCKS: usize = 4096;

pub const LOCK_SH: u32 = 1;
pub const LOCK_EX: u32 = 2;
pub const LOCK_NB: u32 = 4;
pub const LOCK_UN: u32 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockOwner {
    Posix { pid: u64 },
    Ofd { token: u64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileLockRecord {
    pub owner: LockOwner,
    pub pid_for_getlk: i32,
    pub lock_type: i16,
    pub start: u64,
    /// `None` means EOF (to infinity).
    pub end_inclusive: Option<u64>,
}

impl FileLockRecord {
    fn overlaps(&self, other: &Self) -> bool {
        let a_end = self.end_inclusive.unwrap_or(u64::MAX);
        let b_end = other.end_inclusive.unwrap_or(u64::MAX);
        self.start <= b_end && other.start <= a_end
    }

    fn conflicts(&self, other: &Self) -> bool {
        if self.owner == other.owner {
            return false;
        }
        if self.lock_type == F_RDLCK && other.lock_type == F_RDLCK {
            return false;
        }
        self.overlaps(other)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FlockRecord {
    token: u64,
    exclusive: bool,
}

#[derive(Default)]
struct NodeLockState {
    posix_and_ofd: Vec<FileLockRecord>,
    flocks: Vec<FlockRecord>,
    /// Tasks parked waiting for a conflicting lock on this node to release.
    waiters: Vec<u64>,
}

fn wake_tasks(waiters: &[u64]) {
    for &task_id in waiters {
        let _ = multitask::wake_task(task_id);
    }
}

fn drain_node_waiters(state: &mut NodeLockState, out: &mut [u64; 32]) -> usize {
    let mut n = 0usize;
    while n < out.len() {
        let Some(task_id) = state.waiters.pop() else {
            break;
        };
        out[n] = task_id;
        n += 1;
    }
    n
}

fn wake_all_node_waiters(mount_id: u64, node_id: u64) {
    let mut batch = [0_u64; 32];
    loop {
        let (count, retired) = {
            let mut table = LOCK_TABLE.lock();
            let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) else {
                break;
            };
            let count = drain_node_waiters(state, &mut batch);
            let retired = if state.posix_and_ofd.is_empty()
                && state.flocks.is_empty()
                && state.waiters.is_empty()
            {
                let old = table.nodes.remove(&(mount_id, node_id));
                sync_active_nodes(&table);
                old
            } else {
                None
            };
            (count, retired)
        };
        drop(retired);
        if count == 0 {
            break;
        }
        wake_tasks(&batch[..count]);
    }
}

#[derive(Default)]
struct KernelVfsLockTable {
    nodes: BTreeMap<(u64, u64), NodeLockState>,
    total_locks: usize,
}

static LOCK_TABLE: TrackedSpinLock<KernelVfsLockTable, { LockClass::CompatKernelVfsLocks as u8 }> =
    TrackedSpinLock::new(KernelVfsLockTable {
        nodes: BTreeMap::new(),
        total_locks: 0,
    });
static ACTIVE_LOCK_NODES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn sync_active_nodes(table: &KernelVfsLockTable) {
    ACTIVE_LOCK_NODES.store(table.nodes.len(), Ordering::Release);
}

fn ensure_node_mut<'a>(
    table: &'a mut KernelVfsLockTable,
    key: (u64, u64),
) -> Result<&'a mut NodeLockState, i64> {
    if !table.nodes.contains_key(&key) && table.nodes.len() >= MAX_LOCK_NODES {
        return Err(LINUX_ENOLCK);
    }
    Ok(table.nodes.entry(key).or_default())
}

fn try_retire_empty_node(
    table: &mut KernelVfsLockTable,
    key: (u64, u64),
) -> Option<NodeLockState> {
    let empty = table.nodes.get(&key).is_some_and(|state| {
        state.posix_and_ofd.is_empty() && state.flocks.is_empty() && state.waiters.is_empty()
    });
    if empty {
        let old = table.nodes.remove(&key);
        sync_active_nodes(table);
        old
    } else {
        None
    }
}

pub fn normalize_lock_range(
    whence: i16,
    start: i64,
    len: i64,
    cursor: u64,
    file_size: u64,
) -> Result<(u64, Option<u64>), i64> {
    super::lock_range::resolve_lock_range(whence, start, len, cursor, file_size).map_err(|err| {
        match err {
            super::lock_range::LockRangeError::Invalid => LINUX_EINVAL,
            super::lock_range::LockRangeError::Overflow => LINUX_EOVERFLOW,
        }
    })
}

pub fn get_lock(
    mount_id: u64,
    node_id: u64,
    req: FileLockRecord,
) -> Option<FileLockRecord> {
    if ACTIVE_LOCK_NODES.load(Ordering::Acquire) == 0 {
        return None;
    }
    let table = LOCK_TABLE.lock();
    let state = table.nodes.get(&(mount_id, node_id))?;
    state
        .posix_and_ofd
        .iter()
        .find(|existing| existing.conflicts(&req))
        .copied()
}

fn apply_posix_or_ofd_lock_locked(
    table: &mut KernelVfsLockTable,
    key: (u64, u64),
    req: FileLockRecord,
) -> Result<(), i64> {
    let has_node = table.nodes.contains_key(&key);
    if !has_node && table.nodes.len() >= MAX_LOCK_NODES {
        return Err(LINUX_ENOLCK);
    }
    let total_locks = table.total_locks;
    if let Some(state) = table.nodes.get(&key) {
        if state.posix_and_ofd.iter().any(|r| r.conflicts(&req)) {
            return Err(LINUX_EAGAIN);
        }
        if state.posix_and_ofd.len() >= MAX_LOCKS_PER_NODE || total_locks >= MAX_TOTAL_LOCKS {
            return Err(LINUX_ENOLCK);
        }
    } else if total_locks >= MAX_TOTAL_LOCKS {
        return Err(LINUX_ENOLCK);
    }
    let state = table.nodes.entry(key).or_default();
    let before = state.posix_and_ofd.len();
    remove_owner_range(&mut state.posix_and_ofd, req.owner, req.start, req.end_inclusive);
    state.posix_and_ofd.push(req);
    coalesce_owner_locks(&mut state.posix_and_ofd, req.owner);
    let after = state.posix_and_ofd.len();
    if after >= before {
        table.total_locks = table.total_locks.saturating_add(after - before);
    } else {
        table.total_locks = table.total_locks.saturating_sub(before - after);
    }
    sync_active_nodes(table);
    Ok(())
}

fn try_set_lock_once(mount_id: u64, node_id: u64, req: FileLockRecord) -> Result<(), i64> {
    let key = (mount_id, node_id);
    if req.lock_type == F_UNLCK {
        let (removed_any, retired) = {
            let mut table = LOCK_TABLE.lock();
            if let Some(state) = table.nodes.get_mut(&key) {
                let before = state.posix_and_ofd.len();
                remove_owner_range(&mut state.posix_and_ofd, req.owner, req.start, req.end_inclusive);
                let after = state.posix_and_ofd.len();
                if after >= before {
                    table.total_locks = table.total_locks.saturating_add(after - before);
                } else {
                    table.total_locks = table.total_locks.saturating_sub(before - after);
                }
                let removed = after != before || before != 0;
                let retired = try_retire_empty_node(&mut table, key);
                (removed, retired)
            } else {
                (false, None)
            }
        };
        drop(retired);
        if removed_any {
            wake_all_node_waiters(mount_id, node_id);
        }
        return Ok(());
    }

    let mut table = LOCK_TABLE.lock();
    apply_posix_or_ofd_lock_locked(&mut table, key, req)
}

pub fn set_lock(
    mount_id: u64,
    node_id: u64,
    req: FileLockRecord,
    wait: bool,
) -> Result<(), i64> {
    if !wait || req.lock_type == F_UNLCK {
        return try_set_lock_once(mount_id, node_id, req);
    }
    let _ = LINUX_EDEADLK;
    let key = (mount_id, node_id);
    loop {
        if super::super::support::current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
        #[cfg(test)]
        {
            match try_set_lock_once(mount_id, node_id, req) {
                Ok(()) => return Ok(()),
                Err(LINUX_EAGAIN) => {
                    multitask::yield_now();
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        #[cfg(not(test))]
        {
            let task = multitask::current_task_id().ok_or(LINUX_EINTR)?;
            if !multitask::arm_block_current_task() {
                return Err(LINUX_EINTR);
            }
            let attempt = {
                let mut table = LOCK_TABLE.lock();
                match apply_posix_or_ofd_lock_locked(&mut table, key, req) {
                    Ok(()) => {
                        if let Some(state) = table.nodes.get_mut(&key) {
                            state.waiters.retain(|&id| id != task);
                        }
                        Ok(true)
                    }
                    Err(LINUX_EAGAIN) => {
                        let state = ensure_node_mut(&mut table, key)?;
                        if !state.waiters.contains(&task) {
                            if state.waiters.len() >= MAX_WAITERS_PER_NODE {
                                Err(LINUX_ENOLCK)
                            } else {
                                state.waiters.push(task);
                                sync_active_nodes(&table);
                                Ok(false)
                            }
                        } else {
                            sync_active_nodes(&table);
                            Ok(false)
                        }
                    }
                    Err(e) => Err(e),
                }
            };
            match attempt {
                Ok(true) => {
                    let _ = multitask::cancel_block_current_task();
                    return Ok(());
                }
                Err(e) => {
                    let _ = multitask::cancel_block_current_task();
                    return Err(e);
                }
                Ok(false) => {}
            }
            let res = multitask::commit_block_current_task_and_yield();
            let retired = {
                let mut table = LOCK_TABLE.lock();
                if let Some(state) = table.nodes.get_mut(&key) {
                    state.waiters.retain(|&id| id != task);
                }
                try_retire_empty_node(&mut table, key)
            };
            drop(retired);
            if res.is_none() || super::super::support::current_wait_interrupted() {
                let _ = multitask::cancel_block_current_task();
                return Err(LINUX_EINTR);
            }
        }
    }
}

fn try_acquire_flock_locked(
    table: &mut KernelVfsLockTable,
    key: (u64, u64),
    token: u64,
    exclusive: bool,
) -> Result<(), i64> {
    if let Some(state) = table.nodes.get(&key) {
        if state
            .flocks
            .iter()
            .any(|f| f.token != token && (exclusive || f.exclusive))
        {
            return Err(LINUX_EAGAIN);
        }
        let already_present = state.flocks.iter().any(|f| f.token == token);
        if !already_present
            && (state.flocks.len() >= MAX_FLOCKS_PER_NODE || table.total_locks >= MAX_TOTAL_LOCKS)
        {
            return Err(LINUX_ENOLCK);
        }
    } else if table.nodes.len() >= MAX_LOCK_NODES || table.total_locks >= MAX_TOTAL_LOCKS {
        return Err(LINUX_ENOLCK);
    }
    let state = table.nodes.entry(key).or_default();
    if let Some(existing) = state.flocks.iter_mut().find(|f| f.token == token) {
        existing.exclusive = exclusive;
    } else {
        state.flocks.push(FlockRecord { token, exclusive });
        table.total_locks = table.total_locks.saturating_add(1);
    }
    sync_active_nodes(table);
    Ok(())
}

pub fn flock_op(mount_id: u64, node_id: u64, token: u64, operation: u32) -> Result<(), i64> {
    let key = (mount_id, node_id);
    let nonblock = (operation & LOCK_NB) != 0;
    let cmd = operation & !LOCK_NB;
    let exclusive = match cmd {
        LOCK_SH => false,
        LOCK_EX => true,
        LOCK_UN => {
            let (removed, retired) = {
                let mut table = LOCK_TABLE.lock();
                if let Some(state) = table.nodes.get_mut(&key) {
                    let before = state.flocks.len();
                    state.flocks.retain(|f| f.token != token);
                    let after = state.flocks.len();
                    table.total_locks = table.total_locks.saturating_sub(before - after);
                    let removed = after != before;
                    let retired = try_retire_empty_node(&mut table, key);
                    (removed, retired)
                } else {
                    (false, None)
                }
            };
            drop(retired);
            if removed {
                wake_all_node_waiters(mount_id, node_id);
            }
            return Ok(());
        }
        _ => return Err(LINUX_EINVAL),
    };

    loop {
        if nonblock {
            let mut table = LOCK_TABLE.lock();
            return try_acquire_flock_locked(&mut table, key, token, exclusive);
        }
        if super::super::support::current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
        #[cfg(test)]
        {
            let res = {
                let mut table = LOCK_TABLE.lock();
                try_acquire_flock_locked(&mut table, key, token, exclusive)
            };
            match res {
                Ok(()) => return Ok(()),
                Err(LINUX_EAGAIN) => multitask::yield_now(),
                Err(e) => return Err(e),
            }
        }
        #[cfg(not(test))]
        {
            let task = multitask::current_task_id().ok_or(LINUX_EINTR)?;
            if !multitask::arm_block_current_task() {
                return Err(LINUX_EINTR);
            }
            let attempt = {
                let mut table = LOCK_TABLE.lock();
                match try_acquire_flock_locked(&mut table, key, token, exclusive) {
                    Ok(()) => {
                        if let Some(state) = table.nodes.get_mut(&key) {
                            state.waiters.retain(|&id| id != task);
                        }
                        Ok(true)
                    }
                    Err(LINUX_EAGAIN) => {
                        let state = ensure_node_mut(&mut table, key)?;
                        if !state.waiters.contains(&task) {
                            if state.waiters.len() >= MAX_WAITERS_PER_NODE {
                                Err(LINUX_ENOLCK)
                            } else {
                                state.waiters.push(task);
                                sync_active_nodes(&table);
                                Ok(false)
                            }
                        } else {
                            sync_active_nodes(&table);
                            Ok(false)
                        }
                    }
                    Err(e) => Err(e),
                }
            };
            match attempt {
                Ok(true) => {
                    let _ = multitask::cancel_block_current_task();
                    return Ok(());
                }
                Err(e) => {
                    let _ = multitask::cancel_block_current_task();
                    return Err(e);
                }
                Ok(false) => {}
            }
            let res = multitask::commit_block_current_task_and_yield();
            let retired = {
                let mut table = LOCK_TABLE.lock();
                if let Some(state) = table.nodes.get_mut(&key) {
                    state.waiters.retain(|&id| id != task);
                }
                try_retire_empty_node(&mut table, key)
            };
            drop(retired);
            if res.is_none() || super::super::support::current_wait_interrupted() {
                let _ = multitask::cancel_block_current_task();
                return Err(LINUX_EINTR);
            }
        }
    }
}

/// POSIX requirement: closing ANY file descriptor referencing `(mount_id, node_id)`
/// drops all POSIX (`F_SETLK`) locks owned by `pid` on that inode.
pub fn release_posix_locks_for_pid_node(pid: u64, mount_id: u64, node_id: u64) {
    if ACTIVE_LOCK_NODES.load(Ordering::Acquire) == 0 {
        return;
    }
    let key = (mount_id, node_id);
    let (removed, retired) = {
        let mut table = LOCK_TABLE.lock();
        if let Some(state) = table.nodes.get_mut(&key) {
            let before = state.posix_and_ofd.len();
            state
                .posix_and_ofd
                .retain(|r| r.owner != LockOwner::Posix { pid });
            let after = state.posix_and_ofd.len();
            table.total_locks = table.total_locks.saturating_sub(before - after);
            let removed = after != before;
            let retired = try_retire_empty_node(&mut table, key);
            (removed, retired)
        } else {
            (false, None)
        }
    };
    drop(retired);
    if removed {
        wake_all_node_waiters(mount_id, node_id);
    }
}

/// Releases OFD locks and flock locks tied to an open file description when its
/// final reference drops.
pub fn release_description_locks(token: u64, mount_id: u64, node_id: u64) {
    if ACTIVE_LOCK_NODES.load(Ordering::Acquire) == 0 {
        return;
    }
    let key = (mount_id, node_id);
    let (removed, retired) = {
        let mut table = LOCK_TABLE.lock();
        if let Some(state) = table.nodes.get_mut(&key) {
            let before_p = state.posix_and_ofd.len();
            let before_f = state.flocks.len();
            state
                .posix_and_ofd
                .retain(|r| r.owner != LockOwner::Ofd { token });
            state.flocks.retain(|f| f.token != token);
            let delta = (before_p - state.posix_and_ofd.len()) + (before_f - state.flocks.len());
            table.total_locks = table.total_locks.saturating_sub(delta);
            let removed = delta != 0;
            let retired = try_retire_empty_node(&mut table, key);
            (removed, retired)
        } else {
            (false, None)
        }
    };
    drop(retired);
    if removed {
        wake_all_node_waiters(mount_id, node_id);
    }
}

/// Cleans up any POSIX locks left by an exiting process and wakes every task
/// parked on affected nodes outside `LOCK_TABLE`.
pub fn release_all_posix_locks_for_pid(pid: u64) {
    if ACTIVE_LOCK_NODES.load(Ordering::Acquire) == 0 {
        return;
    }
    loop {
        let mut wake_keys = [(0_u64, 0_u64); 32];
        let mut wake_count = 0usize;
        let mut retired: [Option<NodeLockState>; 32] = [const { None }; 32];
        let mut retired_count = 0usize;
        let mut more = false;
        {
            let mut table = LOCK_TABLE.lock();
            let mut remove_keys = [(0_u64, 0_u64); 32];
            let mut remove_count = 0usize;
            let mut total_removed = 0usize;
            for (&key, state) in table.nodes.iter_mut() {
                if !state
                    .posix_and_ofd
                    .iter()
                    .any(|r| r.owner == LockOwner::Posix { pid })
                {
                    continue;
                }
                if wake_count == wake_keys.len() {
                    more = true;
                    break;
                }
                let before = state.posix_and_ofd.len();
                state
                    .posix_and_ofd
                    .retain(|r| r.owner != LockOwner::Posix { pid });
                total_removed += before - state.posix_and_ofd.len();
                wake_keys[wake_count] = key;
                wake_count += 1;
                if state.posix_and_ofd.is_empty()
                    && state.flocks.is_empty()
                    && state.waiters.is_empty()
                {
                    remove_keys[remove_count] = key;
                    remove_count += 1;
                }
            }
            table.total_locks = table.total_locks.saturating_sub(total_removed);
            for &key in &remove_keys[..remove_count] {
                if let Some(old) = table.nodes.remove(&key) {
                    retired[retired_count] = Some(old);
                    retired_count += 1;
                }
            }
            sync_active_nodes(&table);
        }
        drop(retired);
        for &(mount_id, node_id) in &wake_keys[..wake_count] {
            wake_all_node_waiters(mount_id, node_id);
        }
        if !more {
            break;
        }
    }
}

/// Removes `[start, end_inclusive]` for `owner` in-place without allocating a
/// temporary `Vec`.
fn remove_owner_range(
    records: &mut Vec<FileLockRecord>,
    owner: LockOwner,
    start: u64,
    end_inclusive: Option<u64>,
) {
    let rm_end = end_inclusive.unwrap_or(u64::MAX);
    let mut split_tail: Option<FileLockRecord> = None;
    let mut i = 0;
    while i < records.len() {
        let rec = records[i];
        if rec.owner != owner {
            i += 1;
            continue;
        }
        let rec_end = rec.end_inclusive.unwrap_or(u64::MAX);
        if start > rec_end || rm_end < rec.start {
            i += 1;
            continue;
        }
        if rec.start < start && rm_end < rec_end {
            records[i].end_inclusive = Some(start - 1);
            split_tail = Some(FileLockRecord {
                start: rm_end + 1,
                ..rec
            });
            i += 1;
        } else if rec.start < start {
            records[i].end_inclusive = Some(start - 1);
            i += 1;
        } else if rm_end < rec_end {
            records[i].start = rm_end + 1;
            i += 1;
        } else {
            records.swap_remove(i);
        }
    }
    if let Some(tail) = split_tail {
        records.push(tail);
    }
}

/// Coalesces adjacent/overlapping same-type locks for `owner` completely
/// in-place without allocating temporary `Vec`s.
fn coalesce_owner_locks(records: &mut Vec<FileLockRecord>, owner: LockOwner) {
    let mut split = 0;
    for i in 0..records.len() {
        if records[i].owner != owner {
            records.swap(i, split);
            split += 1;
        }
    }
    if records.len() - split <= 1 {
        return;
    }
    records[split..].sort_unstable_by_key(|r| r.start);
    let mut write = split;
    for read in (split + 1)..records.len() {
        let rec = records[read];
        let last = &mut records[write];
        let last_end = last.end_inclusive.unwrap_or(u64::MAX);
        if last.lock_type == rec.lock_type && last_end.saturating_add(1) >= rec.start {
            let rec_end = rec.end_inclusive.unwrap_or(u64::MAX);
            if rec_end > last_end {
                last.end_inclusive = rec.end_inclusive;
            }
        } else {
            write += 1;
            records[write] = rec;
        }
    }
    records.truncate(write + 1);
}

#[cfg(test)]
mod tests {
    use super::*;

    const F_WRLCK: i16 = 1;

    #[test]
    fn in_place_remove_owner_range_splits_and_trims() {
        let owner = LockOwner::Posix { pid: 10 };
        let other = LockOwner::Posix { pid: 20 };
        let mut recs = alloc::vec![
            FileLockRecord {
                owner,
                pid_for_getlk: 10,
                lock_type: F_WRLCK,
                start: 0,
                end_inclusive: Some(99),
            },
            FileLockRecord {
                owner: other,
                pid_for_getlk: 20,
                lock_type: F_RDLCK,
                start: 100,
                end_inclusive: Some(150),
            },
        ];
        remove_owner_range(&mut recs, owner, 20, Some(49));
        coalesce_owner_locks(&mut recs, owner);
        let mine: Vec<_> = recs.iter().filter(|r| r.owner == owner).collect();
        assert_eq!(mine.len(), 2);
        assert_eq!((mine[0].start, mine[0].end_inclusive), (0, Some(19)));
        assert_eq!((mine[1].start, mine[1].end_inclusive), (50, Some(99)));
        assert_eq!(recs.iter().filter(|r| r.owner == other).count(), 1);
    }

    #[test]
    fn in_place_coalesce_merges_adjacent_same_type_only() {
        let owner = LockOwner::Posix { pid: 11 };
        let mut recs = alloc::vec![
            FileLockRecord {
                owner,
                pid_for_getlk: 11,
                lock_type: F_WRLCK,
                start: 10,
                end_inclusive: Some(19),
            },
            FileLockRecord {
                owner,
                pid_for_getlk: 11,
                lock_type: F_WRLCK,
                start: 0,
                end_inclusive: Some(9),
            },
            FileLockRecord {
                owner,
                pid_for_getlk: 11,
                lock_type: F_RDLCK,
                start: 20,
                end_inclusive: Some(29),
            },
        ];
        coalesce_owner_locks(&mut recs, owner);
        assert_eq!(recs.len(), 2);
        assert_eq!((recs[0].start, recs[0].end_inclusive, recs[0].lock_type), (0, Some(19), F_WRLCK));
        assert_eq!((recs[1].start, recs[1].end_inclusive, recs[1].lock_type), (20, Some(29), F_RDLCK));
    }

    #[test]
    fn lock_table_enforces_per_node_cap() {
        let mut table = KernelVfsLockTable::default();
        let owner = LockOwner::Posix { pid: 77 };
        for i in 0..MAX_LOCKS_PER_NODE {
            let start = (i as u64) * 2;
            apply_posix_or_ofd_lock_locked(
                &mut table,
                (1, 1),
                FileLockRecord {
                    owner,
                    pid_for_getlk: 77,
                    lock_type: F_WRLCK,
                    start,
                    end_inclusive: Some(start),
                },
            )
            .expect("lock within cap");
        }
        let overflow = apply_posix_or_ofd_lock_locked(
            &mut table,
            (1, 1),
            FileLockRecord {
                owner,
                pid_for_getlk: 77,
                lock_type: F_WRLCK,
                start: (MAX_LOCKS_PER_NODE as u64) * 2,
                end_inclusive: Some((MAX_LOCKS_PER_NODE as u64) * 2),
            },
        );
        assert_eq!(overflow, Err(LINUX_ENOLCK));
    }

    #[test]
    fn release_all_posix_locks_preserves_waiters_for_wakeup() {
        let mount_id = 9991;
        let node_id = 8881;
        let pid = 424242;
        {
            let mut table = LOCK_TABLE.lock();
            let state = table.nodes.entry((mount_id, node_id)).or_default();
            state.posix_and_ofd.push(FileLockRecord {
                owner: LockOwner::Posix { pid },
                pid_for_getlk: pid as i32,
                lock_type: F_WRLCK,
                start: 0,
                end_inclusive: None,
            });
            state.waiters.push(123456);
            table.total_locks += 1;
            sync_active_nodes(&table);
        }
        release_all_posix_locks_for_pid(pid);
        // After release_all_posix_locks_for_pid, waiters were drained and woken
        // via wake_all_node_waiters, and the empty node was cleanly retired.
        let table = LOCK_TABLE.lock();
        assert!(!table.nodes.contains_key(&(mount_id, node_id)));
    }
}
