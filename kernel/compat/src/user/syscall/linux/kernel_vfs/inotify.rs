//! In-kernel inotify watch table and event queue for kernel-local tmpfs mounts
//! (`/tmp`, `/dev/shm`, `/run`).
//!
//! - **Owner:** `kernel_vfs` owns tmpfs inode identity and mutations; `vfsd`
//!   owns the `RemoteVfsHandleKind::Inotify` descriptor itself. Because local
//!   tmpfs files do not exist inside `vfsd`'s namespace, watches on them live
//!   here keyed by `(vfsd_provider_epoch, remote_id)` so a restarted `vfsd`
//!   never aliases an older descriptor.
//! - **Fast path:** `WATCH_COUNT` is checked (`Relaxed`) before taking any lock
//!   or consulting the mount table on unwatched tmpfs mutations.
//! - **WD space:** watch descriptors start at [`TMPFS_WD_BASE`] (`0x4000_0000`),
//!   strictly positive and disjoint from `vfsd`'s sequential descriptors.
//! - **Bounds:** instances, watches per instance, and queued events per
//!   instance are strictly bounded; queue overflow emits `IN_Q_OVERFLOW`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::super::{linux_abi, multitask, LINUX_EEXIST, LINUX_EINVAL, LINUX_ENOSPC};

pub const TMPFS_WD_BASE: i32 = 0x4000_0000;
const MAX_INSTANCES: usize = 128;
const MAX_WATCHES_PER_INSTANCE: usize = 256;
const MAX_QUEUED_EVENTS: usize = 256;
const MAX_WAITERS_PER_INSTANCE: usize = 64;
const EVENT_ALIGN: usize = 4;

static WATCH_COUNT: AtomicUsize = AtomicUsize::new(0);
static INSTANCE_COUNT: AtomicUsize = AtomicUsize::new(0);
static EVENT_EPOCH: AtomicU64 = AtomicU64::new(1);
static NEXT_COOKIE: AtomicU32 = AtomicU32::new(1);
static TABLE: TrackedSpinLock<Option<InotifyTable>, { LockClass::CompatKernelVfsInotify as u8 }> =
    TrackedSpinLock::new(None);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct InstanceKey {
    epoch: u64,
    remote_id: u64,
}

#[derive(Clone, Debug)]
struct Watch {
    wd: i32,
    mount_id: u64,
    ino: u64,
    is_dir: bool,
    mask: u32,
}

#[derive(Clone, Debug)]
struct QueuedEvent {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: Option<Arc<[u8]>>,
}

impl QueuedEvent {
    fn name_bytes(&self) -> &[u8] {
        self.name.as_deref().unwrap_or(&[])
    }

    fn padded_name_len(&self) -> usize {
        let len = self.name_bytes().len();
        if len == 0 {
            0
        } else {
            (len + 1).div_ceil(EVENT_ALIGN) * EVENT_ALIGN
        }
    }

    fn wire_len(&self) -> usize {
        size_of::<linux_abi::LinuxInotifyEventHeader>() + self.padded_name_len()
    }

    fn write_to(&self, out: &mut [u8]) -> usize {
        let padded = self.padded_name_len();
        let name = self.name_bytes();
        let header = linux_abi::LinuxInotifyEventHeader {
            wd: self.wd,
            mask: self.mask,
            cookie: self.cookie,
            len: padded as u32,
        };
        let hbytes = size_of::<linux_abi::LinuxInotifyEventHeader>();
        out[..4].copy_from_slice(&header.wd.to_ne_bytes());
        out[4..8].copy_from_slice(&header.mask.to_ne_bytes());
        out[8..12].copy_from_slice(&header.cookie.to_ne_bytes());
        out[12..16].copy_from_slice(&header.len.to_ne_bytes());
        debug_assert_eq!(hbytes, 16);
        if padded != 0 {
            out[16..16 + name.len()].copy_from_slice(name);
            out[16 + name.len()..16 + padded].fill(0);
        }
        hbytes + padded
    }
}

struct Instance {
    next_wd: i32,
    watches: Vec<Watch>,
    events: VecDeque<QueuedEvent>,
    overflowed: bool,
    event_gen: u64,
    waiters: Vec<u64>,
}

impl Instance {
    fn new() -> Self {
        Self {
            next_wd: TMPFS_WD_BASE,
            watches: Vec::new(),
            events: VecDeque::new(),
            overflowed: false,
            event_gen: 1,
            waiters: Vec::new(),
        }
    }

    fn alloc_wd(&mut self) -> Result<i32, i64> {
        if self.next_wd == i32::MAX {
            return Err(LINUX_ENOSPC);
        }
        let wd = self.next_wd;
        self.next_wd += 1;
        Ok(wd)
    }

    fn bump_gen(&mut self) {
        self.event_gen = self.event_gen.wrapping_add(1).max(1);
    }

    fn take_waiters(&mut self, out: &mut Vec<u64>) {
        if !self.waiters.is_empty() {
            out.extend(self.waiters.drain(..));
        }
    }

    fn enqueue(
        &mut self,
        wd: i32,
        mask: u32,
        cookie: u32,
        name: Option<Arc<[u8]>>,
        evicted: &mut Vec<QueuedEvent>,
    ) {
        self.bump_gen();
        if self.events.len() >= MAX_QUEUED_EVENTS {
            if !self.overflowed {
                self.overflowed = true;
                if let Some(old) = self.events.pop_back() {
                    evicted.push(old);
                }
                self.events.push_back(QueuedEvent {
                    wd: -1,
                    mask: linux_abi::IN_Q_OVERFLOW,
                    cookie: 0,
                    name: None,
                });
            }
            if let Some(unused) = name {
                evicted.push(QueuedEvent {
                    wd,
                    mask,
                    cookie,
                    name: Some(unused),
                });
            }
            return;
        }
        self.events.push_back(QueuedEvent {
            wd,
            mask,
            cookie,
            name,
        });
    }
}

fn wake_tasks(tasks: &[u64]) {
    for &task_id in tasks {
        let _ = multitask::wake_task(task_id);
    }
}

struct InotifyTable {
    instances: BTreeMap<InstanceKey, Instance>,
}

impl InotifyTable {
    fn new() -> Self {
        Self {
            instances: BTreeMap::new(),
        }
    }
}

#[inline]
pub fn has_watches() -> bool {
    WATCH_COUNT.load(Ordering::Relaxed) != 0
}

#[inline]
pub fn has_instances() -> bool {
    INSTANCE_COUNT.load(Ordering::Relaxed) != 0
}

#[inline]
pub fn event_epoch() -> u64 {
    EVENT_EPOCH.load(Ordering::SeqCst)
}

#[inline]
pub fn is_tmpfs_wd(wd: i32) -> bool {
    wd >= TMPFS_WD_BASE
}

pub fn next_cookie() -> u32 {
    let c = NEXT_COOKIE.fetch_add(1, Ordering::Relaxed);
    if c == 0 {
        NEXT_COOKIE.fetch_add(1, Ordering::Relaxed)
    } else {
        c
    }
}

pub fn add_watch(
    epoch: u64,
    remote_id: u64,
    mount_id: u64,
    ino: u64,
    is_dir: bool,
    mask: u32,
) -> Result<i32, i64> {
    if epoch == 0 || remote_id == 0 {
        return Err(LINUX_EINVAL);
    }
    let key = InstanceKey { epoch, remote_id };
    let mut guard = TABLE.lock();
    let table = guard.get_or_insert_with(InotifyTable::new);
    let at_capacity = table.instances.len() >= MAX_INSTANCES;
    let inst = match table.instances.entry(key) {
        alloc::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
        alloc::collections::btree_map::Entry::Vacant(entry) => {
            if at_capacity {
                return Err(LINUX_ENOSPC);
            }
            INSTANCE_COUNT.fetch_add(1, Ordering::Release);
            entry.insert(Instance::new())
        }
    };
    if let Some(existing) = inst
        .watches
        .iter_mut()
        .find(|w| w.mount_id == mount_id && w.ino == ino)
    {
        if (mask & linux_abi::IN_MASK_CREATE) != 0 {
            return Err(LINUX_EEXIST);
        }
        if (mask & linux_abi::IN_MASK_ADD) != 0 {
            existing.mask |= mask;
        } else {
            existing.mask = mask;
        }
        existing.is_dir = is_dir;
        return Ok(existing.wd);
    }
    if inst.watches.len() >= MAX_WATCHES_PER_INSTANCE {
        return Err(LINUX_ENOSPC);
    }
    let wd = inst.alloc_wd()?;
    inst.watches.push(Watch {
        wd,
        mount_id,
        ino,
        is_dir,
        mask,
    });
    WATCH_COUNT.fetch_add(1, Ordering::Release);
    Ok(wd)
}

pub fn rm_watch(epoch: u64, remote_id: u64, wd: i32) -> Result<(), i64> {
    let key = InstanceKey { epoch, remote_id };
    let mut to_wake = Vec::with_capacity(8);
    let mut evicted = Vec::with_capacity(2);
    {
        let mut guard = TABLE.lock();
        let Some(table) = guard.as_mut() else {
            return Err(LINUX_EINVAL);
        };
        let Some(inst) = table.instances.get_mut(&key) else {
            return Err(LINUX_EINVAL);
        };
        let Some(idx) = inst.watches.iter().position(|w| w.wd == wd) else {
            return Err(LINUX_EINVAL);
        };
        inst.watches.swap_remove(idx);
        WATCH_COUNT.fetch_sub(1, Ordering::AcqRel);
        inst.enqueue(wd, linux_abi::IN_IGNORED, 0, None, &mut evicted);
        inst.take_waiters(&mut to_wake);
        EVENT_EPOCH.fetch_add(1, Ordering::SeqCst);
    }
    drop(evicted);
    wake_tasks(&to_wake);
    Ok(())
}

/// Emits an event on parent directory `(mount_id, parent_ino)` with `name`,
/// and (when `child_ino != 0`) corresponding self events on `(mount_id, child_ino)`.
pub fn emit_dir_event(
    mount_id: u64,
    parent_ino: u64,
    child_ino: u64,
    name: &str,
    event_mask: u32,
    is_dir: bool,
    cookie: u32,
) {
    if !has_watches() {
        return;
    }
    let shared_name: Option<Arc<[u8]>> = (!name.is_empty()).then(|| Arc::from(name.as_bytes()));
    let mut to_wake = Vec::with_capacity(16);
    let mut evicted = Vec::with_capacity(8);
    let mut any_enqueued = false;
    {
        let mut guard = TABLE.lock();
        let Some(table) = guard.as_mut() else {
            return;
        };
        let self_mask = match event_mask {
            linux_abi::IN_DELETE => linux_abi::IN_DELETE_SELF,
            linux_abi::IN_MOVED_FROM => linux_abi::IN_MOVE_SELF,
            other => other,
        };
        let isdir_flag = if is_dir { linux_abi::IN_ISDIR } else { 0 };
        let mut removed_total = 0usize;
        for inst in table.instances.values_mut() {
            let mut inst_changed = false;
            let mut idx = 0;
            while idx < inst.watches.len() {
                let (wd, w_mount, w_ino, w_mask) = {
                    let w = &inst.watches[idx];
                    (w.wd, w.mount_id, w.ino, w.mask)
                };
                if w_mount != mount_id {
                    idx += 1;
                    continue;
                }
                let mut drop_watch = false;
                if w_ino == parent_ino && (w_mask & event_mask) != 0 {
                    inst.enqueue(
                        wd,
                        event_mask | isdir_flag,
                        cookie,
                        shared_name.clone(),
                        &mut evicted,
                    );
                    inst_changed = true;
                    if (w_mask & linux_abi::IN_ONESHOT) != 0 {
                        drop_watch = true;
                    }
                } else if child_ino != 0 && w_ino == child_ino {
                    let self_hit = (w_mask & self_mask) != 0;
                    if self_hit {
                        inst.enqueue(wd, self_mask | isdir_flag, cookie, None, &mut evicted);
                        inst_changed = true;
                        if (w_mask & linux_abi::IN_ONESHOT) != 0 {
                            drop_watch = true;
                        }
                    }
                    if self_mask == linux_abi::IN_DELETE_SELF {
                        drop_watch = true;
                    }
                }
                if drop_watch {
                    inst.watches.swap_remove(idx);
                    removed_total += 1;
                    inst.enqueue(wd, linux_abi::IN_IGNORED, 0, None, &mut evicted);
                    inst_changed = true;
                } else {
                    idx += 1;
                }
            }
            if inst_changed {
                any_enqueued = true;
                inst.take_waiters(&mut to_wake);
            }
        }
        if removed_total != 0 {
            WATCH_COUNT.fetch_sub(removed_total, Ordering::AcqRel);
        }
        if any_enqueued {
            EVENT_EPOCH.fetch_add(1, Ordering::SeqCst);
        }
    }
    drop(evicted);
    drop(shared_name);
    if !to_wake.is_empty() {
        wake_tasks(&to_wake);
    }
}

/// Returns `(pending_bytes, event_gen)` for `(epoch, remote_id)` when a local
/// tmpfs inotify instance exists, or `None` otherwise.
pub fn pending_state(epoch: u64, remote_id: u64) -> Option<(usize, u64)> {
    if !has_instances() {
        return None;
    }
    let key = InstanceKey { epoch, remote_id };
    let guard = TABLE.lock();
    let table = guard.as_ref()?;
    let inst = table.instances.get(&key)?;
    let bytes = inst.events.iter().map(QueuedEvent::wire_len).sum();
    Some((bytes, inst.event_gen))
}

pub fn pending_bytes(epoch: u64, remote_id: u64) -> usize {
    pending_state(epoch, remote_id).map_or(0, |(bytes, _)| bytes)
}

/// RAII registration of `task_id` on one or more local tmpfs inotify instances
/// so mutations wake a sleeping `poll`/`epoll_wait`/`read` promptly.
pub struct WaiterGuard {
    task_id: u64,
    arms: Vec<(u64, u64, u64)>, // (epoch, remote_id, event_gen)
}

impl WaiterGuard {
    pub const fn empty() -> Self {
        Self {
            task_id: 0,
            arms: Vec::new(),
        }
    }

    pub fn register_vfsd_ids(
        task_id: u64,
        epoch: u64,
        remote_ids: impl IntoIterator<Item = u64>,
    ) -> Self {
        if !has_instances() || epoch == 0 || task_id == 0 {
            return Self::empty();
        }
        let ids: Vec<u64> = remote_ids.into_iter().filter(|&id| id != 0).collect();
        if ids.is_empty() {
            return Self::empty();
        }
        let mut arms = Vec::with_capacity(ids.len());
        {
            let mut guard = TABLE.lock();
            if let Some(table) = guard.as_mut() {
                for remote_id in ids {
                    let key = InstanceKey { epoch, remote_id };
                    let Some(inst) = table.instances.get_mut(&key) else {
                        continue;
                    };
                    if !inst.waiters.contains(&task_id)
                        && inst.waiters.len() < MAX_WAITERS_PER_INSTANCE
                    {
                        inst.waiters.push(task_id);
                    }
                    arms.push((epoch, remote_id, inst.event_gen));
                }
            }
        }
        if arms.is_empty() {
            Self::empty()
        } else {
            core::sync::atomic::fence(Ordering::SeqCst);
            Self { task_id, arms }
        }
    }

    pub fn still_matches(&self) -> bool {
        if self.arms.is_empty() {
            return true;
        }
        let guard = TABLE.lock();
        let Some(table) = guard.as_ref() else {
            return false;
        };
        self.arms.iter().all(|&(epoch, remote_id, expected_gen)| {
            let key = InstanceKey { epoch, remote_id };
            table
                .instances
                .get(&key)
                .is_some_and(|inst| inst.event_gen == expected_gen && inst.events.is_empty())
        })
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if self.arms.is_empty() {
            return;
        }
        let mut guard = TABLE.lock();
        let Some(table) = guard.as_mut() else {
            return;
        };
        for &(epoch, remote_id, _) in &self.arms {
            let key = InstanceKey { epoch, remote_id };
            if let Some(inst) = table.instances.get_mut(&key) {
                if let Some(pos) = inst.waiters.iter().position(|&tid| tid == self.task_id) {
                    inst.waiters.swap_remove(pos);
                }
            }
        }
    }
}

/// Drains queued tmpfs inotify events into `out`. Returns `Ok(None)` when the
/// instance has no local events queued.
pub fn drain_events(epoch: u64, remote_id: u64, out: &mut [u8]) -> Result<Option<usize>, i64> {
    if !has_instances() {
        return Ok(None);
    }
    let key = InstanceKey { epoch, remote_id };
    let mut drained_names: Vec<Option<Arc<[u8]>>> = Vec::with_capacity(16);
    let mut removed_inst = None;
    let res = {
        let mut guard = TABLE.lock();
        let Some(table) = guard.as_mut() else {
            return Ok(None);
        };
        let Some(inst) = table.instances.get_mut(&key) else {
            return Ok(None);
        };
        let Some(first) = inst.events.front() else {
            if inst.watches.is_empty() {
                removed_inst = table.instances.remove(&key);
                INSTANCE_COUNT.fetch_sub(1, Ordering::AcqRel);
            }
            drop(guard);
            drop(removed_inst);
            return Ok(None);
        };
        let first_len = first.wire_len();
        if out.len() < first_len {
            Err(LINUX_EINVAL)
        } else {
            let mut written = 0usize;
            while let Some(front) = inst.events.front() {
                let len = front.wire_len();
                if written + len > out.len() {
                    break;
                }
                let Some(mut ev) = inst.events.pop_front() else {
                    break;
                };
                written += ev.write_to(&mut out[written..written + len]);
                if let Some(name) = ev.name.take() {
                    if drained_names.len() < drained_names.capacity() {
                        drained_names.push(Some(name));
                    } else {
                        // Bounded fallback only if >16 events drained at once.
                        drained_names.push(Some(name));
                    }
                }
            }
            if inst.events.is_empty() {
                inst.overflowed = false;
                if inst.watches.is_empty() {
                    removed_inst = table.instances.remove(&key);
                    INSTANCE_COUNT.fetch_sub(1, Ordering::AcqRel);
                }
            }
            Ok(Some(written))
        }
    };
    drop(removed_inst);
    drop(drained_names);
    res
}

pub fn remove_instance(epoch: u64, remote_id: u64) {
    if !has_instances() {
        return;
    }
    let key = InstanceKey { epoch, remote_id };
    let mut to_wake = Vec::with_capacity(8);
    let removed_inst = {
        let mut guard = TABLE.lock();
        let Some(table) = guard.as_mut() else {
            return;
        };
        if let Some(mut inst) = table.instances.remove(&key) {
            INSTANCE_COUNT.fetch_sub(1, Ordering::AcqRel);
            if !inst.watches.is_empty() {
                WATCH_COUNT.fetch_sub(inst.watches.len(), Ordering::AcqRel);
            }
            inst.take_waiters(&mut to_wake);
            EVENT_EPOCH.fetch_add(1, Ordering::SeqCst);
            Some(inst)
        } else {
            None
        }
    };
    drop(removed_inst);
    if !to_wake.is_empty() {
        wake_tasks(&to_wake);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmpfs_inotify_watch_emit_and_drain_roundtrip() {
        let epoch = 9999;
        let rid = 42;
        let mount = 7;
        let dir_ino = 1;
        let wd = add_watch(epoch, rid, mount, dir_ino, true, linux_abi::IN_CREATE | linux_abi::IN_DELETE)
            .expect("add watch");
        assert!(is_tmpfs_wd(wd));
        emit_dir_event(mount, dir_ino, 10, "notify", linux_abi::IN_CREATE, false, 0);
        let pending = pending_bytes(epoch, rid);
        assert!(pending >= size_of::<linux_abi::LinuxInotifyEventHeader>() + 8);
        let mut buf = [0_u8; 128];
        let got = drain_events(epoch, rid, &mut buf).expect("drain").expect("event");
        assert_eq!(got, 16 + 8);
        assert_eq!(i32::from_ne_bytes(buf[0..4].try_into().unwrap()), wd);
        assert_eq!(u32::from_ne_bytes(buf[4..8].try_into().unwrap()), linux_abi::IN_CREATE);
        assert_eq!(u32::from_ne_bytes(buf[12..16].try_into().unwrap()), 8);
        assert_eq!(&buf[16..23], b"notify\0");
        assert_eq!(drain_events(epoch, rid, &mut buf).unwrap(), None);
        rm_watch(epoch, rid, wd).expect("rm watch");
        let got = drain_events(epoch, rid, &mut buf).expect("drain ignored").expect("ignored");
        assert_eq!(got, 16);
        assert_eq!(u32::from_ne_bytes(buf[4..8].try_into().unwrap()), linux_abi::IN_IGNORED);
    }

    #[test]
    fn tmpfs_inotify_remove_instance_drops_watches_and_events() {
        let epoch = 9998;
        let rid = 77;
        let mount = 9;
        let dir_ino = 1;
        let wd = add_watch(epoch, rid, mount, dir_ino, true, linux_abi::IN_CREATE)
            .expect("add watch");
        assert!(is_tmpfs_wd(wd));
        emit_dir_event(mount, dir_ino, 20, "gone", linux_abi::IN_CREATE, false, 0);
        assert!(pending_state(epoch, rid).is_some_and(|(bytes, _)| bytes > 0));
        remove_instance(epoch, rid);
        assert_eq!(pending_state(epoch, rid), None);
        assert_eq!(pending_bytes(epoch, rid), 0);
    }
}
