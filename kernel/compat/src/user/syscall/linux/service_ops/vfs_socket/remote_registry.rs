//! Fixed-capacity remote VFS open-description registry and pin guards.
//!
//! - **Owner:** `kernel-compat` owns local remote-VFS descriptor reference
//!   counts and metadata; `vfsd` owns the remote open-file state.
//! - **Boundary:** Remote IDs from fd tables and IPC envelopes are validated
//!   against occupied slots before pinning or retiring descriptions.
//! - **Lifecycle:** Register once on open, pin/unpin across blocking IPC, and
//!   unlink immediately on final release for bounded slot reuse without tombstones.
//! - **Concurrency:** `REMOTE_VFS_DESCRIPTOR_REFS` serializes slot transitions;
//!   `REMOTE_VFS_REF_COUNTS` allows lock-free non-final guard drops.
//! - **Failure:** Full registry returns `ENOSPC`, duplicate ID returns `EEXIST`,
//!   unknown ID returns `EBADF`, and failed batch acquires roll back cleanly.
//! - **Forbidden:** Never reuse a slot before final release, close an existing
//!   ID on `EEXIST`, or hold the registry lock across `vfsd` IPC.
//! - **Evidence:** `vfs-open-description-recovery/VfsOpenDescriptionRecovery`,
//!   `vfs_socket::tests`, and `remote_vfs_registry_tests`.

use super::*;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

pub(super) const REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY: usize = 32 * 1024;

const REMOTE_VFS_NO_SLOT: u16 = u16::MAX;
const _: () = assert!(REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY.is_power_of_two());
const _: () = assert!(REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY <= u16::MAX as usize);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RemoteVfsMeta {
    durable_epoch: u64,
    is_render: bool,
    is_inotify: bool,
}

impl RemoteVfsMeta {
    const EMPTY: Self = Self {
        durable_epoch: 0,
        is_render: false,
        is_inotify: false,
    };
}

#[derive(Clone, Copy)]
struct RemoteVfsRefSlot {
    remote_id: u64,
    durable_epoch: u64,
    next: u16,
    flags: u8,
}

impl RemoteVfsRefSlot {
    const EMPTY: Self = Self {
        remote_id: 0,
        durable_epoch: 0,
        next: REMOTE_VFS_NO_SLOT,
        flags: 0,
    };

    const FLAG_OCCUPIED: u8 = 1 << 0;
    const FLAG_RENDER: u8 = 1 << 1;
    const FLAG_INOTIFY: u8 = 1 << 2;

    fn flags_for(meta: RemoteVfsMeta) -> u8 {
        let mut flags = Self::FLAG_OCCUPIED;
        if meta.is_render {
            flags |= Self::FLAG_RENDER;
        }
        if meta.is_inotify {
            flags |= Self::FLAG_INOTIFY;
        }
        flags
    }

    const fn meta(self) -> RemoteVfsMeta {
        RemoteVfsMeta {
            durable_epoch: self.durable_epoch,
            is_render: self.flags & Self::FLAG_RENDER != 0,
            is_inotify: self.flags & Self::FLAG_INOTIFY != 0,
        }
    }
}

pub(super) struct RemoteVfsRefRegistry {
    slots: [RemoteVfsRefSlot; REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY],
    buckets: [u16; REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY],
    free_head: u16,
    next_unused: usize,
    len: usize,
}

impl RemoteVfsRefRegistry {
    const fn new() -> Self {
        Self {
            slots: [RemoteVfsRefSlot::EMPTY; REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY],
            buckets: [REMOTE_VFS_NO_SLOT; REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY],
            free_head: REMOTE_VFS_NO_SLOT,
            next_unused: 0,
            len: 0,
        }
    }

    pub(super) fn probe_start(remote_id: u64) -> usize {
        let mut value = remote_id;
        value ^= value >> 33;
        value = value.wrapping_mul(0xff51_afd7_ed55_8ccd);
        value ^= value >> 33;
        value = value.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        value ^= value >> 33;
        value as usize & (REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY - 1)
    }

    fn find_index(&self, remote_id: u64) -> Option<usize> {
        let mut index = self.buckets[Self::probe_start(remote_id)];
        while index != REMOTE_VFS_NO_SLOT {
            let slot = self.slots[index as usize];
            debug_assert!(slot.flags & RemoteVfsRefSlot::FLAG_OCCUPIED != 0);
            if slot.remote_id == remote_id {
                return Some(index as usize);
            }
            index = slot.next;
        }
        None
    }

    fn insert_with_meta(&mut self, remote_id: u64, meta: RemoteVfsMeta) -> Result<(), i64> {
        if remote_id == 0 {
            return Err(LINUX_EINVAL);
        }
        if self.find_index(remote_id).is_some() {
            return Err(LINUX_EEXIST);
        }
        if self.len == REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY {
            return Err(LINUX_ENOSPC);
        }
        let index = if self.free_head != REMOTE_VFS_NO_SLOT {
            let index = self.free_head as usize;
            self.free_head = self.slots[index].next;
            index
        } else {
            let index = self.next_unused;
            assert!(
                index < REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY,
                "occupied + free slots account for fixed storage"
            );
            self.next_unused += 1;
            index
        };
        let bucket = Self::probe_start(remote_id);
        REMOTE_VFS_REF_COUNTS[index].initialize_locked();
        self.slots[index] = RemoteVfsRefSlot {
            remote_id,
            durable_epoch: meta.durable_epoch,
            next: self.buckets[bucket],
            flags: RemoteVfsRefSlot::flags_for(meta),
        };
        self.buckets[bucket] = index as u16;
        self.len += 1;
        Ok(())
    }

    fn acquire(&self, remote_id: u64) -> Result<usize, i64> {
        let index = self.find_index(remote_id).ok_or(LINUX_EBADF)?;
        REMOTE_VFS_REF_COUNTS[index].acquire_locked().then_some(index).ok_or(LINUX_EOVERFLOW)
    }

    fn release_with_meta(&mut self, remote_id: u64) -> Result<Option<RemoteVfsMeta>, i64> {
        let index = self.find_index(remote_id).ok_or(LINUX_EBADF)?;
        if !REMOTE_VFS_REF_COUNTS[index].release_locked().ok_or(LINUX_ESTALE)? {
            return Ok(None);
        }
        // Unlink immediately from the bucket chain and return the stable slot
        // to `free_head` so open/close churn never accumulates tombstones and
        // live `RemoteVfsRefGuard` slot indices never move.
        let slot = self.slots[index];
        let meta = slot.meta();
        let bucket = Self::probe_start(remote_id);
        let next = slot.next;
        if self.buckets[bucket] == index as u16 {
            self.buckets[bucket] = next;
        } else {
            let mut previous = self.buckets[bucket];
            loop {
                assert!(previous != REMOTE_VFS_NO_SLOT, "occupied slot belongs to its bucket chain");
                if self.slots[previous as usize].next == index as u16 {
                    self.slots[previous as usize].next = next;
                    break;
                }
                previous = self.slots[previous as usize].next;
            }
        }
        self.slots[index] = RemoteVfsRefSlot {
            next: self.free_head,
            ..RemoteVfsRefSlot::EMPTY
        };
        self.free_head = index as u16;
        self.len -= 1;
        Ok(Some(meta))
    }
}

// Atomic counters live outside the locked mutable metadata; a fast drop
// can borrow a counter concurrently with an exclusive registry operation.
static REMOTE_VFS_REF_COUNTS: [RefCount; REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY] =
    [const { RefCount::new() }; REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY];

/// Kernel fd tables are authoritative for descriptor references. vfsd owns
/// open-file state, but sees only initial open and final release.
static REMOTE_VFS_DESCRIPTOR_REFS: TrackedSpinLock<
    RemoteVfsRefRegistry,
    { LockClass::RemoteVfsRegistry as u8 },
> = TrackedSpinLock::new(RemoteVfsRefRegistry::new());

pub(super) fn register_remote_vfs_open_description_meta(
    remote_id: u64,
    durable_epoch: u64,
    is_render: bool,
    is_inotify: bool,
) -> Result<(), i64> {
    if remote_id == 0 {
        return Err(LINUX_EINVAL);
    }
    REMOTE_VFS_DESCRIPTOR_REFS.lock().insert_with_meta(
        remote_id,
        RemoteVfsMeta {
            durable_epoch,
            is_render,
            is_inotify,
        },
    )
}

#[cfg(test)]
pub(super) fn register_remote_vfs_open_description(remote_id: u64) -> Result<(), i64> {
    register_remote_vfs_open_description_meta(remote_id, 0, false, false)
}

pub(super) fn acquire_remote_vfs_descriptor_ref(remote_id: u64) -> Result<(), i64> {
    pin_remote_vfs_descriptor_ref(remote_id).map(|_| ())
}

pub(super) fn acquire_remote_vfs_descriptor_refs_batch(remote_ids: &[u64]) -> Result<(), i64> {
    if remote_ids.is_empty() {
        return Ok(());
    }
    let mut final_releases: Vec<(u64, RemoteVfsMeta)> = Vec::new();
    let result = {
        let mut registry = REMOTE_VFS_DESCRIPTOR_REFS.lock();
        let mut err = None;
        for (idx, &remote_id) in remote_ids.iter().enumerate() {
            if let Err(errno) = registry.acquire(remote_id) {
                for &prev_id in &remote_ids[..idx] {
                    if let Ok(Some(meta)) = registry.release_with_meta(prev_id) {
                        final_releases.push((prev_id, meta));
                    }
                }
                err = Some(errno);
                break;
            }
        }
        err.map_or(Ok(()), Err)
    };
    if !final_releases.is_empty() {
        let mut need_render_reap = false;
        for (prev_id, meta) in final_releases {
            let (_, reap) = finish_remote_vfs_final_release(
                prev_id,
                meta,
                0,
                false,
                false,
                CloseMode::Deferred,
                None,
                false,
            );
            need_render_reap |= reap;
        }
        if need_render_reap {
            crate::user::sysops::render_node::reap_closed();
        }
    }
    result
}

pub(super) fn pin_remote_vfs_descriptor_ref(remote_id: u64) -> Result<usize, i64> {
    REMOTE_VFS_DESCRIPTOR_REFS.lock().acquire(remote_id)
}

#[cfg(test)]
fn release_remote_vfs_descriptor_ref_meta(remote_id: u64) -> Result<Option<RemoteVfsMeta>, i64> {
    let released = REMOTE_VFS_DESCRIPTOR_REFS.lock().release_with_meta(remote_id)?;
    if released.is_some() {
        crate::vfs_clean_cache::unbind_remote(remote_id);
    }
    Ok(released)
}

#[cfg(test)]
pub(super) fn release_remote_vfs_descriptor_ref(remote_id: u64) -> Result<bool, i64> {
    release_remote_vfs_descriptor_ref_meta(remote_id).map(|meta| meta.is_some())
}

/// Pins a current-process remote VFS open description across blocking/IPC
/// operations and releases the bounded descriptor reference on drop.
pub(in crate::user::syscall::linux::service_ops) struct RemoteVfsRefGuard {
    pub(super) remote_id: u64,
    pub(super) slot: Option<usize>,
}

impl RemoteVfsRefGuard {
    /// Atomically verifies `fd` still names `remote_id` and pins a reference.
    pub(in crate::user::syscall::linux::service_ops) fn acquire(fd: u64, remote_id: u64) -> LinuxResult<Self> {
        let slot = pin_current_remote_vfs_ref(fd, remote_id)?;
        Ok(Self { remote_id, slot: Some(slot) })
    }

    /// Adopts a freshly registered open-description reference; drops it unless
    /// [`Self::commit`] transfers custody to the descriptor table.
    pub(super) const fn from_registered(remote_id: u64) -> Self {
        Self { remote_id, slot: None }
    }

    pub(super) fn commit(self) {
        core::mem::forget(self);
    }
}

impl Drop for RemoteVfsRefGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.slot
            && REMOTE_VFS_REF_COUNTS[slot].try_release_nonfinal()
        {
            return;
        }
        release_remote_vfs_handle(self.remote_id, true);
    }
}

pub(super) fn pinned_remote_vfs_fd(request: &VfsIpcRequest) -> u64 {
    match request.op {
        VFS_IPC_OP_OPENAT
        | VFS_IPC_OP_STATX
        | VFS_IPC_OP_NEWFSTATAT
        | VFS_IPC_OP_READLINKAT
        | VFS_IPC_OP_ACCESS
        | VFS_IPC_OP_CHDIR
        | VFS_IPC_OP_MKDIR
        | VFS_IPC_OP_UNLINKAT
        | VFS_IPC_OP_RENAMEAT2
        | VFS_IPC_OP_SYMLINKAT
        | VFS_IPC_OP_MKNOD
        | VFS_IPC_OP_CHMOD
        | VFS_IPC_OP_CHOWN => request.dirfd,
        VFS_IPC_OP_SET_ATTRS if request.path_len != 0 => request.dirfd,
        VFS_IPC_OP_LINKAT if request.flags & VFS_LINKAT_FLAG_SOURCE_DESCRIPTION == 0 => {
            request.dirfd
        }
        _ => request.fd,
    }
}

pub fn call_pinned_remote_vfs_request(
    request: &VfsIpcRequest,
) -> Result<VfsServiceResponse, i64> {
    if request.remote_id == 0 {
        return call_vfs_ipc_request(request);
    }
    let fd = pinned_remote_vfs_fd(request);
    let _pin = RemoteVfsRefGuard::acquire(fd, request.remote_id)?;
    call_vfs_ipc_request(request)
}

/// Atomically resolves an fd and pins its exact open description. Holding the
/// process handle-table lock across the reference increment closes the fdget
/// versus concurrent-close gap; a cloned handle value alone is not a pin.
fn pin_current_remote_vfs_ref(fd: u64, expected_remote_id: u64) -> Result<usize, i64> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let remote = match process_state.handles().get(fd) {
            Some(multitask::KernelHandle::RemoteVfs(remote))
                if remote.remote_id() == expected_remote_id =>
            {
                remote
            }
            _ => return Err(LINUX_EBADF),
        };
        pin_remote_vfs_descriptor_ref(remote.remote_id())
    })
    .ok_or(LINUX_EBADF)?
}

fn finish_remote_vfs_final_release(
    remote_id: u64,
    meta: RemoteVfsMeta,
    known_epoch: u64,
    known_render: bool,
    known_inotify: bool,
    mode: CloseMode,
    handle_to_drop: Option<multitask::KernelHandle>,
    reap_render_now: bool,
) -> (Result<(), i64>, bool) {
    crate::vfs_clean_cache::unbind_remote(remote_id);
    let is_render = known_render || meta.is_render;
    let is_inotify = known_inotify || meta.is_inotify;
    if is_inotify || crate::user::syscall::linux::kernel_vfs::inotify::has_instances() {
        let epoch = if meta.durable_epoch != 0 {
            meta.durable_epoch
        } else {
            known_epoch
        };
        crate::user::syscall::linux::kernel_vfs::inotify::remove_instance(epoch, remote_id);
    }
    let result = match mode {
        CloseMode::Explicit => {
            // Path-backed files can be renamed only after vfsd retires
            // the old description. Unlike background exit cleanup, the
            // explicit close must acknowledge that mutation to the caller.
            let mut request = new_vfs_request(VFS_IPC_OP_CLOSE);
            request.remote_id = remote_id;
            call_vfs_ipc_request(&request).and_then(|r| ensure_vfs_status(&r))
        }
        CloseMode::Deferred => call_vfs_remote_close_bounded(remote_id),
    };
    purge_kernel_epoll_object(WAITSET_PROVIDER_VFSD, remote_id);
    drop(handle_to_drop);
    if is_render && reap_render_now {
        crate::user::sysops::render_node::reap_closed();
    }
    (result, is_render && !reap_render_now)
}

pub(super) fn retire_remote_vfs_inner(
    remote_id: u64,
    known_epoch: u64,
    known_render: bool,
    known_inotify: bool,
    mode: CloseMode,
    handle_to_drop: Option<multitask::KernelHandle>,
    reap_render_now: bool,
) -> (Result<(), i64>, bool) {
    let meta = match REMOTE_VFS_DESCRIPTOR_REFS.lock().release_with_meta(remote_id) {
        Ok(Some(meta)) => meta,
        Ok(None) => return (Ok(()), false),
        Err(errno) => return (Err(errno), false),
    };
    finish_remote_vfs_final_release(
        remote_id,
        meta,
        known_epoch,
        known_render,
        known_inotify,
        mode,
        handle_to_drop,
        reap_render_now,
    )
}

fn release_remote_vfs_handle(remote_id: u64, _bounded: bool) {
    let _ = retire_remote_vfs_inner(remote_id, 0, false, false, CloseMode::Deferred, None, true);
}

#[cfg(test)]
mod remote_vfs_registry_tests {
    use super::*;

    #[test]
    fn remote_vfs_registry_reuses_slots_without_tombstone_saturation() {
        let base = 0x7e57_beef_0000_0000_u64;
        {
            let mut registry = REMOTE_VFS_DESCRIPTOR_REFS.lock();
            let start_len = registry.len;
            let start_next_unused = registry.next_unused;
            for i in 1..=(REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY as u64 + 1024) {
                let id = base + i;
                let expected = RemoteVfsMeta {
                    durable_epoch: 100 + (i % 7),
                    is_render: i % 3 == 0,
                    is_inotify: i % 5 == 0,
                };
                assert_eq!(registry.insert_with_meta(id, expected), Ok(()));
                assert!(registry.acquire(id).is_ok());
                assert_eq!(registry.release_with_meta(id), Ok(None));
                assert_eq!(registry.release_with_meta(id), Ok(Some(expected)));
                assert_eq!(registry.find_index(id), None);
            }
            assert_eq!(registry.len, start_len);
            assert!(
                registry.next_unused <= start_next_unused + 1,
                "free-list must reuse slots across > capacity open/close cycles"
            );
            assert_ne!(registry.free_head, REMOTE_VFS_NO_SLOT);
        }

        let ids = [base + 1, base + 2, base + 3];
        for id in ids {
            assert_eq!(register_remote_vfs_open_description_meta(id, 42, false, false), Ok(()));
        }
        assert_eq!(
            acquire_remote_vfs_descriptor_refs_batch(&[ids[0], ids[1], base + 999_999, ids[2]]),
            Err(LINUX_EBADF)
        );
        for id in ids {
            assert_eq!(release_remote_vfs_descriptor_ref(id), Ok(true));
            assert_eq!(release_remote_vfs_descriptor_ref(id), Err(LINUX_EBADF));
        }
    }
}
