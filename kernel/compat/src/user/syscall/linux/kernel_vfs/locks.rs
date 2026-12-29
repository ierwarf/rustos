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
}

static LOCK_TABLE: TrackedSpinLock<KernelVfsLockTable, { LockClass::CompatKernelVfsLocks as u8 }> =
    TrackedSpinLock::new(KernelVfsLockTable {
        nodes: BTreeMap::new(),
    });
static ACTIVE_LOCK_NODES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn sync_active_nodes(table: &KernelVfsLockTable) {
    ACTIVE_LOCK_NODES.store(table.nodes.len(), Ordering::Release);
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

fn try_set_lock_once(mount_id: u64, node_id: u64, req: FileLockRecord) -> Result<(), i64> {
    if req.lock_type == F_UNLCK {
        let (removed_any, retired) = {
            let mut table = LOCK_TABLE.lock();
            if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
                let before = state.posix_and_ofd.len();
                remove_owner_range(&mut state.posix_and_ofd, req.owner, req.start, req.end_inclusive);
                let removed = state.posix_and_ofd.len() != before || before != 0;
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
    let state = table.nodes.entry((mount_id, node_id)).or_default();
    if let Some(blocker) = state.posix_and_ofd.iter().find(|r| r.conflicts(&req)) {
        let _ = blocker;
        sync_active_nodes(&table);
        return Err(LINUX_EAGAIN);
    }
    remove_owner_range(&mut state.posix_and_ofd, req.owner, req.start, req.end_inclusive);
    state.posix_and_ofd.push(req);
    coalesce_owner_locks(&mut state.posix_and_ofd, req.owner);
    sync_active_nodes(&table);
    Ok(())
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
            let acquired = {
                let mut table = LOCK_TABLE.lock();
                let state = table.nodes.entry((mount_id, node_id)).or_default();
                if state.posix_and_ofd.iter().any(|r| r.conflicts(&req)) {
                    if !state.waiters.contains(&task) {
                        state.waiters.push(task);
                    }
                    sync_active_nodes(&table);
                    false
                } else {
                    state.waiters.retain(|&id| id != task);
                    remove_owner_range(&mut state.posix_and_ofd, req.owner, req.start, req.end_inclusive);
                    state.posix_and_ofd.push(req);
                    coalesce_owner_locks(&mut state.posix_and_ofd, req.owner);
                    sync_active_nodes(&table);
                    true
                }
            };
            if acquired {
                let _ = multitask::cancel_block_current_task();
                return Ok(());
            }
            let res = multitask::commit_block_current_task_and_yield();
            let retired = {
                let mut table = LOCK_TABLE.lock();
                if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
                    state.waiters.retain(|&id| id != task);
                    if state.posix_and_ofd.is_empty()
                        && state.flocks.is_empty()
                        && state.waiters.is_empty()
                    {
                        let old = table.nodes.remove(&(mount_id, node_id));
                        sync_active_nodes(&table);
                        old
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            drop(retired);
            if res.is_none() || super::super::support::current_wait_interrupted() {
                let _ = multitask::cancel_block_current_task();
                return Err(LINUX_EINTR);
            }
        }
    }
}

pub fn flock_op(mount_id: u64, node_id: u64, token: u64, operation: u32) -> Result<(), i64> {
    let nonblock = (operation & LOCK_NB) != 0;
    let cmd = operation & !LOCK_NB;
    let exclusive = match cmd {
        LOCK_SH => false,
        LOCK_EX => true,
        LOCK_UN => {
            let (removed, retired) = {
                let mut table = LOCK_TABLE.lock();
                if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
                    let before = state.flocks.len();
                    state.flocks.retain(|f| f.token != token);
                    let removed = state.flocks.len() != before;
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
            let state = table.nodes.entry((mount_id, node_id)).or_default();
            let conflict = state.flocks.iter().any(|f| {
                f.token != token && (exclusive || f.exclusive)
            });
            if !conflict {
                if let Some(existing) = state.flocks.iter_mut().find(|f| f.token == token) {
                    existing.exclusive = exclusive;
                } else {
                    state.flocks.push(FlockRecord { token, exclusive });
                }
                sync_active_nodes(&table);
                return Ok(());
            }
            sync_active_nodes(&table);
            return Err(LINUX_EAGAIN);
        }
        if super::super::support::current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
        #[cfg(test)]
        {
            let acquired = {
                let mut table = LOCK_TABLE.lock();
                let state = table.nodes.entry((mount_id, node_id)).or_default();
                let conflict = state.flocks.iter().any(|f| {
                    f.token != token && (exclusive || f.exclusive)
                });
                if !conflict {
                    if let Some(existing) = state.flocks.iter_mut().find(|f| f.token == token) {
                        existing.exclusive = exclusive;
                    } else {
                        state.flocks.push(FlockRecord { token, exclusive });
                    }
                    sync_active_nodes(&table);
                    true
                } else {
                    sync_active_nodes(&table);
                    false
                }
            };
            if acquired {
                return Ok(());
            }
            multitask::yield_now();
        }
        #[cfg(not(test))]
        {
            let task = multitask::current_task_id().ok_or(LINUX_EINTR)?;
            if !multitask::arm_block_current_task() {
                return Err(LINUX_EINTR);
            }
            let acquired = {
                let mut table = LOCK_TABLE.lock();
                let state = table.nodes.entry((mount_id, node_id)).or_default();
                let conflict = state.flocks.iter().any(|f| {
                    f.token != token && (exclusive || f.exclusive)
                });
                if conflict {
                    if !state.waiters.contains(&task) {
                        state.waiters.push(task);
                    }
                    sync_active_nodes(&table);
                    false
                } else {
                    state.waiters.retain(|&id| id != task);
                    if let Some(existing) = state.flocks.iter_mut().find(|f| f.token == token) {
                        existing.exclusive = exclusive;
                    } else {
                        state.flocks.push(FlockRecord { token, exclusive });
                    }
                    sync_active_nodes(&table);
                    true
                }
            };
            if acquired {
                let _ = multitask::cancel_block_current_task();
                return Ok(());
            }
            let res = multitask::commit_block_current_task_and_yield();
            let retired = {
                let mut table = LOCK_TABLE.lock();
                if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
                    state.waiters.retain(|&id| id != task);
                    if state.posix_and_ofd.is_empty()
                        && state.flocks.is_empty()
                        && state.waiters.is_empty()
                    {
                        let old = table.nodes.remove(&(mount_id, node_id));
                        sync_active_nodes(&table);
                        old
                    } else {
                        None
                    }
                } else {
                    None
                }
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
    let (removed, retired) = {
        let mut table = LOCK_TABLE.lock();
        if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
            let before = state.posix_and_ofd.len();
            state
                .posix_and_ofd
                .retain(|r| r.owner != LockOwner::Posix { pid });
            let removed = state.posix_and_ofd.len() != before;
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
    let (removed, retired) = {
        let mut table = LOCK_TABLE.lock();
        if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
            let before_p = state.posix_and_ofd.len();
            let before_f = state.flocks.len();
            state
                .posix_and_ofd
                .retain(|r| r.owner != LockOwner::Ofd { token });
            state.flocks.retain(|f| f.token != token);
            let removed = state.posix_and_ofd.len() != before_p || state.flocks.len() != before_f;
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

/// Cleans up any POSIX locks left by an exiting process.
pub fn release_all_posix_locks_for_pid(pid: u64) {
    if ACTIVE_LOCK_NODES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut table = LOCK_TABLE.lock();
    table.nodes.retain(|_, state| {
        state
            .posix_and_ofd
            .retain(|r| r.owner != LockOwner::Posix { pid });
        !state.posix_and_ofd.is_empty() || !state.flocks.is_empty()
    });
    sync_active_nodes(&table);
}

fn remove_owner_range(
    records: &mut Vec<FileLockRecord>,
    owner: LockOwner,
    start: u64,
    end_inclusive: Option<u64>,
) {
    let rm_end = end_inclusive.unwrap_or(u64::MAX);
    let mut out = Vec::with_capacity(records.len());
    for rec in records.drain(..) {
        if rec.owner != owner {
            out.push(rec);
            continue;
        }
        let rec_end = rec.end_inclusive.unwrap_or(u64::MAX);
        if start > rec_end || rm_end < rec.start {
            out.push(rec);
            continue;
        }
        if rec.start < start {
            out.push(FileLockRecord {
                end_inclusive: Some(start - 1),
                ..rec
            });
        }
        if rm_end < rec_end {
            out.push(FileLockRecord {
                start: rm_end + 1,
                ..rec
            });
        }
    }
    *records = out;
}

fn coalesce_owner_locks(records: &mut Vec<FileLockRecord>, owner: LockOwner) {
    let mut owned: Vec<FileLockRecord> = Vec::new();
    records.retain(|r| {
        if r.owner == owner {
            owned.push(*r);
            false
        } else {
            true
        }
    });
    owned.sort_by_key(|r| r.start);
    let mut merged: Vec<FileLockRecord> = Vec::with_capacity(owned.len());
    for rec in owned {
        if let Some(last) = merged.last_mut() {
            let last_end = last.end_inclusive.unwrap_or(u64::MAX);
            if last.lock_type == rec.lock_type && last_end.saturating_add(1) >= rec.start {
                let rec_end = rec.end_inclusive.unwrap_or(u64::MAX);
                if rec_end > last_end {
                    last.end_inclusive = rec.end_inclusive;
                }
                continue;
            }
        }
        merged.push(rec);
    }
    records.extend(merged);
}
