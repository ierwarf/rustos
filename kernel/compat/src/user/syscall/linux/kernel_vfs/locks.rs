//! In-kernel advisory file locking (POSIX `F_GETLK`/`F_SETLK`/`F_SETLKW`,
//! OFD `F_OFD_*`, and `flock`) for `KernelVfs` open file descriptions.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::Mutex;

use super::super::{multitask, LINUX_EAGAIN, LINUX_EBADF, LINUX_EINTR, LINUX_EINVAL};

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
}

#[derive(Default)]
struct KernelVfsLockTable {
    nodes: BTreeMap<(u64, u64), NodeLockState>,
}

static LOCK_TABLE: Mutex<KernelVfsLockTable> = Mutex::new(KernelVfsLockTable {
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
    let base: i128 = match whence {
        0 => 0,
        1 => cursor as i128,
        2 => file_size as i128,
        _ => return Err(LINUX_EINVAL),
    };
    let anchor = base.checked_add(start as i128).ok_or(LINUX_EINVAL)?;
    if anchor < 0 {
        return Err(LINUX_EINVAL);
    }
    if len == 0 {
        let s = u64::try_from(anchor).map_err(|_| LINUX_EINVAL)?;
        return Ok((s, None));
    }
    if len > 0 {
        let s = u64::try_from(anchor).map_err(|_| LINUX_EINVAL)?;
        let e = anchor
            .checked_add((len as i128) - 1)
            .and_then(|v| u64::try_from(v).ok())
            .ok_or(LINUX_EINVAL)?;
        Ok((s, Some(e)))
    } else {
        let begin = anchor.checked_add(len as i128).ok_or(LINUX_EINVAL)?;
        if begin < 0 {
            return Err(LINUX_EINVAL);
        }
        let s = u64::try_from(begin).map_err(|_| LINUX_EINVAL)?;
        let e = anchor
            .checked_sub(1)
            .and_then(|v| u64::try_from(v).ok())
            .ok_or(LINUX_EINVAL)?;
        Ok((s, Some(e)))
    }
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
    let mut table = LOCK_TABLE.lock();
    if req.lock_type == F_UNLCK {
        if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
            remove_owner_range(&mut state.posix_and_ofd, req.owner, req.start, req.end_inclusive);
            if state.posix_and_ofd.is_empty() && state.flocks.is_empty() {
                table.nodes.remove(&(mount_id, node_id));
                sync_active_nodes(&table);
            }
        }
        return Ok(());
    }

    let state = table.nodes.entry((mount_id, node_id)).or_default();
    if let Some(blocker) = state.posix_and_ofd.iter().find(|r| r.conflicts(&req)) {
        // Simple self-deadlock check is moot because same owner never conflicts;
        // if another PID holds our wait or conflict persists, report EAGAIN to wait loop.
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
        match try_set_lock_once(mount_id, node_id, req) {
            Ok(()) => return Ok(()),
            Err(LINUX_EAGAIN) => {
                if super::super::support::current_wait_interrupted() {
                    return Err(LINUX_EINTR);
                }
                multitask::yield_now();
            }
            Err(e) => return Err(e),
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
            let mut table = LOCK_TABLE.lock();
            if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
                state.flocks.retain(|f| f.token != token);
                if state.posix_and_ofd.is_empty() && state.flocks.is_empty() {
                    table.nodes.remove(&(mount_id, node_id));
                    sync_active_nodes(&table);
                }
            }
            return Ok(());
        }
        _ => return Err(LINUX_EINVAL),
    };

    loop {
        {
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
        }
        if nonblock {
            return Err(LINUX_EAGAIN);
        }
        if super::super::support::current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
        multitask::yield_now();
    }
}

/// POSIX requirement: closing ANY file descriptor referencing `(mount_id, node_id)`
/// drops all POSIX (`F_SETLK`) locks owned by `pid` on that inode.
pub fn release_posix_locks_for_pid_node(pid: u64, mount_id: u64, node_id: u64) {
    if ACTIVE_LOCK_NODES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut table = LOCK_TABLE.lock();
    if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
        state
            .posix_and_ofd
            .retain(|r| r.owner != LockOwner::Posix { pid });
        if state.posix_and_ofd.is_empty() && state.flocks.is_empty() {
            table.nodes.remove(&(mount_id, node_id));
            sync_active_nodes(&table);
        }
    }
}

/// Releases OFD locks and flock locks tied to an open file description when its
/// final reference drops.
pub fn release_description_locks(token: u64, mount_id: u64, node_id: u64) {
    if ACTIVE_LOCK_NODES.load(Ordering::Acquire) == 0 {
        return;
    }
    let mut table = LOCK_TABLE.lock();
    if let Some(state) = table.nodes.get_mut(&(mount_id, node_id)) {
        state
            .posix_and_ofd
            .retain(|r| r.owner != LockOwner::Ofd { token });
        state.flocks.retain(|f| f.token != token);
        if state.posix_and_ofd.is_empty() && state.flocks.is_empty() {
            table.nodes.remove(&(mount_id, node_id));
            sync_active_nodes(&table);
        }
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

#[allow(dead_code)]
fn _ebadf_marker() -> i64 {
    LINUX_EBADF
}
