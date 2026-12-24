//! Linux VFS/socket descriptor operations over service-owned open descriptions.
//!
//! - **Owner:** Compat owns fd and copyin/copyout semantics; `vfsd`/`netd` own
//!   namespace, cursor, socket, and provider policy.
//! - **Boundary:** User fds, buffers, flags, addresses, and service envelopes
//!   are untrusted.
//! - **Lifecycle:** Resolve an exact open description, prepare remote mutation,
//!   copy/commit, and settle dup/fork/exec/final-close references.
//! - **Concurrency:** Descriptor-table mutation and service calls are separated;
//!   provider restart is bound by epoch and finite deadline.
//! - **Failure:** Short I/O, copy failure, timeout, restart, capacity, and
//!   close races preserve cursor/reference ownership and Linux errno.
//! - **Forbidden:** No raw fd as provider token, partial handle installation,
//!   synchronous call under table lock, or polling fallback.
//! - **Evidence:** `vfs-open-description`.
// RING3-MIGRATION-REFERENCE START: vfsd/netd fd-usercopy substrate exception.
// vfsd/netd own file/socket policy. Ring0 keeps current-process user-copy,
// fd-table mutation, and remote-handle/socket-token installation substrate.
use super::*;
use alloc::collections::BTreeMap;
use nucleus_core::util::{
    lockdep::{LockClass, TrackedSpinLock},
};
use rustos_user_abi::syscall::{
    VFS_DEVICE_ACCESS_DRM_COMPAT, VFS_DEVICE_ACCESS_DRM_RENDER, VFS_IPC_HANDLE_KIND_INOTIFY, VFS_IPC_OP_CHMOD,
    VFS_IPC_OP_CHOWN, VFS_IPC_OP_FSYNC, VFS_IPC_OP_INOTIFY_ADD_WATCH, VFS_IPC_OP_INOTIFY_INIT,
    VFS_IPC_OP_INOTIFY_RM_WATCH, VFS_IPC_OP_LINKAT, VFS_IPC_OP_MKNOD, VFS_IPC_OP_PWRITE64,
    VFS_IPC_OP_RENAMEAT2, VFS_IPC_OP_SET_ATTRS, VFS_IPC_OP_SYMLINKAT,
    VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL,
    VFS_LARGE_WRITE_GRANULE_BYTES, VFS_LARGE_WRITE_MAX_BYTES, VFS_LARGE_WRITE_MIN_BYTES,
    VFS_LINKAT_FLAG_SOURCE_DESCRIPTION,
};

const VFS_DEVICE_ACCESS_NULL: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 1;
const VFS_DEVICE_ACCESS_URANDOM: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 2;
const VFS_DEVICE_ACCESS_ZERO: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 3;
const VFS_DEVICE_ACCESS_FULL: u16 = VFS_DEVICE_ACCESS_DRM_COMPAT + 4;

const REMOTE_VFS_OPEN_DESCRIPTION_CAPACITY: usize = 32 * 1024;

mod netd_refs;
mod ref_count;
use ref_count::RefCount;
pub(super) use netd_refs::{pin as pin_netd_socket_ref, release as release_netd_socket_ref};
pub(crate) use netd_refs::wait_for_pending_closes_on_enfile;
pub(in crate::user::syscall::linux) use netd_refs::{
    cancel_initial as cancel_initial_netd_socket_ref,
    is_live as live_netd_socket_ref,
    on_close_ring_mapped as on_netd_close_ring_mapped,
    on_close_ring_wake as on_netd_close_ring_wake,
    release_lane_clear as netd_release_lane_clear,
    throttle_socket_creation_backlog as netd_throttle_socket_creation_backlog,
    note_wait_generation as note_netd_wait_generation,
    wait_generation as netd_wait_generation,
    reserve_initial as reserve_initial_netd_socket_ref,
};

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

struct RemoteVfsRefRegistry {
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

    fn probe_start(remote_id: u64) -> usize {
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

fn register_remote_vfs_open_description_meta(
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
fn register_remote_vfs_open_description(remote_id: u64) -> Result<(), i64> {
    register_remote_vfs_open_description_meta(remote_id, 0, false, false)
}

fn acquire_remote_vfs_descriptor_ref(remote_id: u64) -> Result<(), i64> {
    pin_remote_vfs_descriptor_ref(remote_id).map(|_| ())
}

fn acquire_remote_vfs_descriptor_refs_batch(remote_ids: &[u64]) -> Result<(), i64> {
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

fn pin_remote_vfs_descriptor_ref(remote_id: u64) -> Result<usize, i64> {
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
fn release_remote_vfs_descriptor_ref(remote_id: u64) -> Result<bool, i64> {
    release_remote_vfs_descriptor_ref_meta(remote_id).map(|meta| meta.is_some())
}

fn call_remote_vfs_open_and_check(
    request: &VfsIpcRequest,
    minted_id: u64,
) -> LinuxResult<(VfsServiceResponse, u64)> {
    let epoch_before = ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD);
    match call_vfs_checked(request) {
        Ok(response) => {
            // Never stamp an old OPEN reply with a replacement provider's
            // epoch. An overlapping replacement can only disable local seek.
            Ok((response, epoch_before.unwrap_or(0)))
        }
        Err(errno) => {
            let _ = call_vfs_remote_close_bounded(minted_id);
            Err(errno)
        }
    }
}

pub fn syscall_linux_vfs_openat(dirfd: u64, path_ptr: u64, flags: u64, mode: u64) -> u64 {
    linux_result((|| {
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        syscall_linux_vfs_openat_str(dirfd, path.as_str(), flags, mode)
    })())
}

pub fn syscall_linux_vfs_openat_str(
    dirfd: u64,
    path: &str,
    flags: u64,
    mode: u64,
) -> Result<u64, i64> {
    let timing = vfs_outer_timing_start();
    if path.contains("startup-programs") || path.contains("runtime-env") {
        crate::debug::info!(
            compat,
            "bootstrap path probe: op=openat dirfd={:#x} flags={:#x} path={}",
            dirfd,
            flags,
            path
        );
    }
    let effective_path_storage: alloc::string::String;
    let effective_dirfd: u64;
    let effective_path: &str;
    match super::super::kernel_vfs::openat(dirfd as i64, path, flags, mode as u32) {
        super::super::kernel_vfs::OpenLocalOutcome::OpenedFd(result) => return result,
        super::super::kernel_vfs::OpenLocalOutcome::FallbackRemote { canonical } => {
            effective_path_storage = canonical;
            effective_dirfd = linux_abi::AT_FDCWD as u64;
            effective_path = &effective_path_storage;
        }
    }
    let mut request = new_vfs_request(VFS_IPC_OP_OPENAT);
    request.arg0 = flags;
    request.arg1 = mode;
    // The proposed remote id is a boot-entropy-backed capability. vfsd owns
    // the object state, while dup/fork/transfer preserve this exact token.
    request.arg3 = mint_service_object_id();
    populate_vfs_path_base(&mut request, effective_dirfd, effective_path)?;
    let (response, epoch) = call_remote_vfs_open_and_check(&request, request.arg3)?;
    // vfsd creates no description for a kernel-fact `/proc/<pid>` node; the
    // delegation in `aux` makes this front-end build the snapshot itself.
    if let Some(result) = proc_identity::complete_open(response.aux, flags) {
        return result;
    }
    let result = install_remote_vfs_response(response, request.arg3, flags, true, epoch);
    vfs_outer_timing_finish(VFS_IPC_OP_OPENAT, request.arg3, timing);
    result
}

#[inline]
fn vfs_outer_timing_start() -> Option<u64> {
    option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some().then(crate::arch::rtc::monotonic_nanos)
}

fn vfs_outer_timing_finish(op: u16, id: u64, begin: Option<u64>) {
    if let Some(begin) = begin.filter(|_| rustos_user_abi::syscall::vfs_sample_control_description(id)) {
        let end = crate::arch::rtc::monotonic_nanos();
        crate::debug::write_debugcon_only_line(alloc::format!(
            "vfs-turn stage=kernel-outer op={op} id={id:016x} begin={begin} end={end}"
        ).as_bytes());
    }
}

fn install_remote_vfs_response(
    response: VfsServiceResponse,
    expected_id: u64,
    flags: u64,
    allow_device_handoff: bool,
    vfsd_epoch: u64,
) -> Result<u64, i64> {
    let remote_id = response.remote_id;
    if remote_id == 0 || remote_id != expected_id {
        let _ = call_vfs_remote_close_bounded(expected_id);
        return Err(LINUX_EINVAL);
    }
    let kind = match response.handle_kind {
        VFS_IPC_HANDLE_KIND_FILE => multitask::RemoteVfsHandleKind::File,
        VFS_IPC_HANDLE_KIND_DIR => multitask::RemoteVfsHandleKind::Directory,
        VFS_IPC_HANDLE_KIND_DEVICE => multitask::RemoteVfsHandleKind::Device,
        VFS_IPC_HANDLE_KIND_INOTIFY => multitask::RemoteVfsHandleKind::Inotify,
        _ => {
            let _ = call_vfs_remote_close_bounded(remote_id);
            return Err(LINUX_EINVAL);
        }
    };
    let handle_path = match response
        .payload
        .get(..response.payload_len as usize)
        .map(core::str::from_utf8)
    {
        Some(Ok(path)) if !path.is_empty() && path.starts_with('/') => {
            alloc::string::String::from(path)
        }
        _ => {
            let _ = call_vfs_remote_close_bounded(remote_id);
            return Err(LINUX_EINVAL);
        }
    };
    // vfsd owns namespace resolution and declares whether the resolved node is
    // a device. Compat performs only the handle-transfer substrate after that
    // service decision; it must not classify caller path strings in ring0.
    if kind == multitask::RemoteVfsHandleKind::Device
        && !matches!(
            response.aux as u16,
            VFS_DEVICE_ACCESS_DRM_COMPAT
                | VFS_DEVICE_ACCESS_DRM_RENDER
                | VFS_DEVICE_ACCESS_NULL
                | VFS_DEVICE_ACCESS_URANDOM
                | VFS_DEVICE_ACCESS_ZERO
                | VFS_DEVICE_ACCESS_FULL
        )
    {
        let _ = call_vfs_remote_close_bounded(remote_id);
        return if allow_device_handoff {
            open_device_via_devmgrd(handle_path.as_str(), flags)
        } else {
            Err(LINUX_EOPNOTSUPP)
        };
    }
    let is_render = crate::user::sysops::render_node::is_render_route(kind, response.aux as u16);
    if is_render && !allow_device_handoff {
        let _ = call_vfs_remote_close_bounded(remote_id);
        return Err(LINUX_EOPNOTSUPP);
    }
    if let Err(errno) = register_remote_vfs_open_description_meta(
        remote_id,
        vfsd_epoch,
        is_render,
        kind == multitask::RemoteVfsHandleKind::Inotify,
    ) {
        // EEXIST is a capability collision and must not close the already
        // tracked description. Other local admission failures retire the new
        // provider object so they cannot leak it.
        if errno != LINUX_EEXIST {
            let _ = call_vfs_remote_close_bounded(remote_id);
        }
        return Err(errno);
    }
    let registered = RemoteVfsRefGuard::from_registered(remote_id);
    let remote_handle = multitask::RemoteVfsHandle::new_with_epoch(
        remote_id,
        kind,
        handle_path,
        response.value,
        response.aux as u16,
        vfsd_epoch,
    )
    .ok_or(LINUX_EOVERFLOW)?;
    let remote_handle = if kind == multitask::RemoteVfsHandleKind::File {
        let attr_cache = response.aux & rustos_user_abi::syscall::VFS_OPEN_AUX_ATTR_CACHE != 0;
        let remote_handle = match response.aux & !rustos_user_abi::syscall::VFS_OPEN_AUX_ATTR_CACHE {
            rustos_user_abi::syscall::VFS_OPEN_AUX_IMMUTABLE_SEEK => {
                remote_handle.with_immutable_seek_len(vfsd_epoch)
            }
            rustos_user_abi::syscall::VFS_OPEN_AUX_KERNEL_SEEK => {
                remote_handle.with_local_seek_epoch(vfsd_epoch)
            }
            rustos_user_abi::syscall::VFS_OPEN_AUX_PINNED_FILE_SEEK
                if option_env!("RUSTOS_VFS_LEGACY_DIRECTORY_AND_TMPFS_CURSOR").is_none() =>
            {
                remote_handle.with_local_seek_epoch(vfsd_epoch)
            }
            _ => remote_handle,
        };
        if attr_cache { remote_handle.with_attr_cache() } else { remote_handle }
    } else if kind == multitask::RemoteVfsHandleKind::Directory
        && response.aux == rustos_user_abi::syscall::VFS_OPEN_AUX_POSITIONED_DIR
        && option_env!("RUSTOS_VFS_LEGACY_DIRECTORY_AND_TMPFS_CURSOR").is_none()
    {
        remote_handle.with_positioned_directory(vfsd_epoch)
    } else {
        remote_handle
    };
    if is_render {
        crate::user::sysops::render_node::admit(&remote_handle, flags)?;
    }
    let handle = multitask::KernelHandle::RemoteVfs(remote_handle);
    let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state
            .handles_mut()
            .install_with_open_flags(handle, flags)
    });
    match installed {
        Some(Some(fd)) => {
            registered.commit();
            Ok(fd)
        }
        failed => {
            drop(registered);
            Err(if failed.is_none() { LINUX_EINVAL } else { LINUX_EMFILE })
        }
    }
}

/// Reopen a pinned provider object, never its recorded pathname.
pub(super) fn reopen_remote_vfs(fd: u64, remote_id: u64, flags: u64) -> Result<u64, i64> {
    let new_id = mint_service_object_id();
    let mut request = new_vfs_request(VFS_IPC_OP_FCNTL);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = rustos_user_abi::syscall::VFS_FCNTL_REOPEN;
    request.arg1 = flags;
    request.arg2 = new_id;
    let (response, epoch) = call_remote_vfs_open_and_check(&request, new_id)?;
    install_remote_vfs_response(response, new_id, flags, false, epoch)
}

pub fn syscall_linux_vfs_close(fd: u64) -> u64 {
    linux_unit_result((|| {
        let timing = vfs_outer_timing_start();
        let (closed_handle, release_now) =
            multitask::with_current_user_process_state_mut(|_, _, process_state| {
                process_state.close_handle_respecting_fork_pin(fd)
            })
            .flatten()
            .ok_or(LINUX_EBADF)?;
        // POSIX record locks go with any close of the file, before the description
        // reference (which may be the last) is dropped.
        super::super::file_lock_ops::note_fd_closed(&closed_handle);
        if !release_now {
            return Ok(());
        }
        let timing_id = match &closed_handle {
            multitask::KernelHandle::RemoteVfs(remote) => Some(remote.remote_id()),
            _ => None,
        };
        let result = retire_descriptor_handles(
            core::iter::once(closed_handle),
            CloseMode::Explicit,
        );
        if let Some(id) = timing_id {
            vfs_outer_timing_finish(VFS_IPC_OP_CLOSE, id, timing);
        }
        result
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_vfs_dup(
    oldfd: u64,
    newfd: u64,
    flags: u64,
    mode: VfsDupMode,
) -> u64 {
    linux_result((|| {
        if matches!(mode, VfsDupMode::Dup3)
            && (oldfd == newfd || flags & !linux_abi::O_CLOEXEC != 0)
        {
            return Err(LINUX_EINVAL);
        }
        if matches!(mode, VfsDupMode::Dup2) && oldfd == newfd {
            return current_fd_exists(oldfd).then_some(oldfd).ok_or(LINUX_EBADF);
        }
        if matches!(mode, VfsDupMode::Dup2 | VfsDupMode::Dup3)
            && newfd > multitask::MAX_DYNAMIC_FD
        {
            return Err(LINUX_EBADF);
        }
        let target = match mode {
            VfsDupMode::Dup => FdDupTarget::Minimum(0),
            VfsDupMode::Dup2 | VfsDupMode::Dup3 => FdDupTarget::Exact(newfd),
        };
        let close_on_exec =
            matches!(mode, VfsDupMode::Dup3) && (flags & linux_abi::O_CLOEXEC != 0);
        duplicate_fd_transaction(oldfd, target, close_on_exec, duplicate_install_errno(mode))
    })())
}

fn validate_fcntl_dupfd_min(arg: u64) -> LinuxResult<u64> {
    if arg > multitask::MAX_DYNAMIC_FD {
        return Err(LINUX_EINVAL);
    }
    Ok(arg)
}

fn new_vfs_fcntl_request(
    fd: u64,
    remote_id: u64,
    cmd: u64,
    arg: u64,
) -> alloc::boxed::Box<VfsIpcRequest> {
    let mut request = new_vfs_request(VFS_IPC_OP_FCNTL);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = cmd;
    request.arg1 = arg;
    request
}

fn call_vfs_fd_fcntl(fd: u64, remote_id: u64, cmd: u64, arg: u64) -> LinuxResult<u64> {
    let request = new_vfs_fcntl_request(fd, remote_id, cmd, arg);
    Ok(call_vfs_checked(&request)?.value)
}

fn fcntl_non_local(fd: u64, cmd: u64, arg: u64) -> LinuxResult<u64> {
    match cmd {
        linux_abi::F_DUPFD | linux_abi::F_DUPFD_CLOEXEC => {
            if !current_fd_exists(fd) {
                return Err(LINUX_EBADF);
            }
            let min_fd = validate_fcntl_dupfd_min(arg)?;
            duplicate_fd_transaction(
                fd,
                FdDupTarget::Minimum(min_fd),
                cmd == linux_abi::F_DUPFD_CLOEXEC,
                LINUX_EMFILE,
            )
        }
        linux_abi::F_GETFD | linux_abi::F_SETFD | linux_abi::F_GETFL | linux_abi::F_SETFL => {
            if matches!(cmd, linux_abi::F_GETFL | linux_abi::F_SETFL)
                && let Some((kv, rights)) = multitask::with_current_user_process_state(|_, _, ps| {
                    let entry = ps.handles().get_entry(fd)?;
                    match entry.handle() {
                        multitask::KernelHandle::KernelVfs(kv) => Some((kv.clone(), entry.rights())),
                        _ => None,
                    }
                })
                .flatten()
            {
                let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                    .ok_or(LINUX_EBADF)?;
                if cmd == linux_abi::F_GETFL {
                    let acc = if !rights.allows_read() && !rights.allows_write() {
                        linux_abi::O_PATH
                    } else if rights.allows_read() && rights.allows_write() {
                        linux_abi::O_RDWR
                    } else if rights.allows_write() {
                        linux_abi::O_WRONLY
                    } else {
                        linux_abi::O_RDONLY
                    };
                    return Ok(acc | u64::from(desc.status_flags()));
                }
                desc.set_status_flags(arg as u32);
                let _ = multitask::with_current_user_process_state_mut(|_, _, ps| {
                    if let Some(entry) = ps.handles_mut().get_entry_mut(fd) {
                        entry.set_status_flags(arg);
                    }
                });
                return Ok(0);
            }
            if matches!(cmd, linux_abi::F_GETFL | linux_abi::F_SETFL)
                && let Some(remote) = current_remote_vfs_handle(fd)
            {
                let remote_id = remote.remote_id();
                if cmd == linux_abi::F_GETFL {
                    return call_vfs_fd_fcntl(fd, remote_id, cmd, arg);
                }
                let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
                let _cursor = acquire_vfs_cursor_gate(remote_id)?;
                let request = new_vfs_fcntl_request(fd, remote_id, cmd, arg);
                let response = call_vfs_ipc_request(&request)?;
                ensure_vfs_status(&response)?;
                let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
                    if let Some(entry) = process_state.handles_mut().get_entry_mut(fd)
                        && matches!(
                            entry.handle(),
                            multitask::KernelHandle::RemoteVfs(current)
                                if current.remote_id() == remote_id
                        )
                    {
                        entry.set_status_flags(response.value);
                    }
                });
                return Ok(0);
            }
            multitask::with_current_user_process_state_mut(|_, _, process_state| {
                let entry = process_state.handles_mut().get_entry_mut(fd)?;
                Some(match cmd {
                    linux_abi::F_GETFD => entry.fd_flags() as u64,
                    linux_abi::F_SETFD => {
                        entry.set_fd_flags(arg as u32);
                        0
                    }
                    linux_abi::F_GETFL => entry.status_flags(),
                    linux_abi::F_SETFL => {
                        entry.set_status_flags(arg);
                        0
                    }
                    _ => unreachable!(),
                })
            })
            .flatten()
            .ok_or(LINUX_EBADF)
        }
        _ => {
            if let Some((memfd, rights)) = current_memfd_handle_with_rights(fd) {
                return match cmd {
                    linux_abi::F_GET_SEALS => Ok(memfd.seals() as u64),
                    linux_abi::F_ADD_SEALS => {
                        if !rights.allows_write() {
                            return Err(LINUX_EPERM);
                        }
                        let seals = u32::try_from(arg).map_err(|_| LINUX_EINVAL)?;
                        memfd
                            .add_seals(seals)
                            .map_err(memfd_error_to_linux_errno)?;
                        Ok(0)
                    }
                    _ => Err(LINUX_EINVAL),
                };
            }
            if let Some(remote) = current_remote_vfs_handle(fd) {
                return call_vfs_fd_fcntl(fd, remote.remote_id(), cmd, arg);
            }
            Err(if current_fd_exists(fd) {
                LINUX_EINVAL
            } else {
                LINUX_EBADF
            })
        }
    }
}

pub fn syscall_linux_vfs_fcntl(fd: u64, cmd: u64, arg: u64) -> u64 {
    // Advisory record locks (F_GETLK/F_SETLK[W], F_OFD_*): vfsd owns the policy.
    if let Some(result) = super::super::file_lock_ops::fcntl(fd, cmd, arg) {
        return result;
    }
    // Status flags and pipe sizing live on the kernel-local open description.
    if let Some(local) = super::local_fd::current_local_fd(fd)
        && let Some(result) = super::local_fd::fcntl(&local, cmd, arg)
    {
        return result;
    }
    linux_result(fcntl_non_local(fd, cmd, arg))
}

/// Pins a current-process remote VFS open description across blocking/IPC
/// operations and releases the bounded descriptor reference on drop.
pub(super) struct RemoteVfsRefGuard {
    remote_id: u64,
    slot: Option<usize>,
}

impl RemoteVfsRefGuard {
    /// Atomically verifies `fd` still names `remote_id` and pins a reference.
    pub(super) fn acquire(fd: u64, remote_id: u64) -> LinuxResult<Self> {
        let slot = pin_current_remote_vfs_ref(fd, remote_id)?;
        Ok(Self { remote_id, slot: Some(slot) })
    }

    /// Adopts a freshly registered open-description reference; drops it unless
    /// [`Self::commit`] transfers custody to the descriptor table.
    const fn from_registered(remote_id: u64) -> Self {
        Self { remote_id, slot: None }
    }

    fn commit(self) {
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

fn pinned_remote_vfs_fd(request: &VfsIpcRequest) -> u64 {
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

fn duplicate_install_errno(mode: VfsDupMode) -> i64 {
    match mode {
        VfsDupMode::Dup => LINUX_EMFILE,
        VfsDupMode::Dup2 | VfsDupMode::Dup3 => LINUX_EBADF,
    }
}

#[derive(Clone, Copy)]
enum FdDupTarget {
    Minimum(u64),
    Exact(u64),
}

struct ServiceRefGuard<'a>(Option<&'a ServiceHandleRef>);

impl<'a> ServiceRefGuard<'a> {
    fn acquire(handle_ref: Option<&'a ServiceHandleRef>) -> LinuxResult<Self> {
        if let Some(handle_ref) = handle_ref {
            acquire_service_handle_ref(handle_ref)?;
        }
        Ok(Self(handle_ref))
    }

    fn commit(mut self) {
        self.0 = None;
    }
}

impl Drop for ServiceRefGuard<'_> {
    fn drop(&mut self) {
        if let Some(handle_ref) = self.0 {
            release_service_handle_refs_bounded(core::slice::from_ref(handle_ref));
        }
    }
}

fn duplicate_fd_transaction(
    oldfd: u64,
    target: FdDupTarget,
    close_on_exec: bool,
    install_errno: i64,
) -> Result<u64, i64> {
    let source = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(oldfd).cloned()
    })
    .flatten()
    .ok_or(LINUX_EBADF)?;
    let source_token = source.token();
    let source_ref = service_handle_ref_for_handle(source.handle());
    let source_guard = ServiceRefGuard::acquire(source_ref.as_ref())?;

    let (fd, replaced) = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        if process_state
            .handles()
            .get_entry(oldfd)
            .map(|entry| entry.token())
            != Some(source_token)
        {
            return Err(LINUX_EBADF);
        }
        match target {
            FdDupTarget::Minimum(min_fd) => process_state
                .handles_mut()
                .duplicate_min(oldfd, min_fd, close_on_exec)
                .map(|fd| (fd, None))
                .ok_or(install_errno),
            FdDupTarget::Exact(newfd) => {
                if process_state.handles().is_reserved(newfd) {
                    return Err(LINUX_EBUSY);
                }
                process_state
                    .handles_mut()
                    .duplicate_exact_with_replaced(oldfd, newfd, close_on_exec)
                    .map(|(fd, replaced)| {
                        (
                            fd,
                            replaced.map(|handle| process_state.defer_handle_drop_if_pinned(handle)),
                        )
                    })
                    .ok_or(install_errno)
            }
        }
    })
    .unwrap_or(Err(LINUX_EBADF))?;
    source_guard.commit();

    if let Some((replaced, release_now)) = replaced {
        super::super::file_lock_ops::note_fd_closed(&replaced);
        if release_now {
            release_closed_handles(core::iter::once(replaced));
        }
    }
    Ok(fd)
}

#[cfg(test)]
mod tests;

const MAX_RW_COUNT: usize = 0x7fff_f000;

#[inline]
fn partial_or_err(completed: usize, errno: i64) -> LinuxResult<u64> {
    if completed > 0 {
        Ok(completed as u64)
    } else {
        Err(errno)
    }
}

fn current_handle_and_rights_pinned(
    fd: u64,
    need_read: bool,
    need_write: bool,
) -> Result<
    (
        multitask::KernelHandle,
        kernel_object::api::HandleRights,
        u64,
        Option<RemoteVfsRefGuard>,
    ),
    i64,
> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
        let handle = entry.handle().clone();
        let rights = entry.rights();
        let status_flags = entry.status_flags();
        if let multitask::KernelHandle::RemoteVfs(ref remote) = handle {
            if need_read && !rights.allows_read() {
                return Err(LINUX_EBADF);
            }
            if need_write && !rights.allows_write() {
                return Err(LINUX_EBADF);
            }
            if remote.kind() != multitask::RemoteVfsHandleKind::Inotify {
                let remote_id = remote.remote_id();
                let slot = pin_remote_vfs_descriptor_ref(remote_id)?;
                return Ok((
                    handle,
                    rights,
                    status_flags,
                    Some(RemoteVfsRefGuard { remote_id, slot: Some(slot) }),
                ));
            }
        }
        Ok((handle, rights, status_flags, None))
    })
    .ok_or(LINUX_EBADF)?
}

pub(super) fn current_handle_and_rights(
    fd: u64,
) -> Option<(multitask::KernelHandle, kernel_object::api::HandleRights, u64)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        Some((entry.handle().clone(), entry.rights(), entry.status_flags()))
    })
    .flatten()
}

fn read_console_fd(
    console: &multitask::ConsoleHandle,
    status_flags: u64,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    if console.stream() != multitask::ConsoleStreamKind::Input {
        return Err(LINUX_EBADF);
    }
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    let nonblocking = status_flags & linux_abi::O_NONBLOCK != 0;
    if !current_console_session_is_system() {
        return console_read_via_sessiond(user_ptr, user_len, nonblocking);
    }
    match crate::user::sysops::console::read_into_current_process(user_ptr, user_len, nonblocking) {
        Ok(0) if nonblocking => Err(LINUX_EAGAIN),
        Ok(read) => Ok(read as u64),
        Err(err) => Err(address_space_error_to_linux_errno(err)),
    }
}

fn write_console_fd(
    console: &multitask::ConsoleHandle,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    if !matches!(
        console.stream(),
        multitask::ConsoleStreamKind::Output | multitask::ConsoleStreamKind::Error
    ) {
        return Err(LINUX_EBADF);
    }
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    if !current_console_session_is_system() {
        return console_write_via_sessiond(user_ptr, user_len);
    }
    crate::user::sysops::console::write_from_current_process(user_ptr, user_len)
        .map(|written| written as u64)
        .map_err(address_space_error_to_linux_errno)
}

pub fn syscall_linux_vfs_read(fd: u64, user_ptr: u64, user_len: u64) -> u64 {
    if let Some(result) = super::local_fd::read(fd, user_ptr, user_len) {
        return result;
    }
    linux_result((|| {
        let (handle, rights, status_flags, pin) = current_handle_and_rights_pinned(fd, true, false)?;
        match handle {
            multitask::KernelHandle::Console(console) => {
                read_console_fd(&console, status_flags, user_ptr, user_len)
            }
            multitask::KernelHandle::InetSocket(_) => kernel_vfs_result(socket_read_with_length(
                user_len,
                || {
                    super::vfs_meta::syscall_linux_net6(
                        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM,
                        fd,
                        user_ptr,
                        user_len,
                        0,
                        0,
                        0,
                    )
                },
            )),
            multitask::KernelHandle::Memfd(mut memfd) => {
                if !rights.allows_read() {
                    return Err(LINUX_EBADF);
                }
                kernel_vfs_result(super::local_memfd_io::read(&mut memfd, user_ptr, user_len))
            }
            multitask::KernelHandle::Device(device)
                if device.device_id() == kernel_object::api::device::DeviceId::Input =>
            {
                if !rights.allows_read() {
                    return Err(LINUX_EBADF);
                }
                let access = match device.access_kind() {
                    kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
                    kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
                };
                kernel_vfs_result(read_input_device_via_inputd(
                    fd,
                    user_ptr,
                    user_len,
                    access,
                    status_flags,
                    super::super::broker_ops::input_broker_ops::InputReadDescription::Native(device.token_id()),
                ))
            }
            multitask::KernelHandle::KernelVfs(kv) => {
                if !rights.allows_read() {
                    return Err(LINUX_EBADF);
                }
                kvfs_read_to_user(&kv, user_ptr, user_len, None)
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if !rights.allows_read() {
                    // A write-only or O_PATH description cannot be read.
                    return Err(LINUX_EBADF);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Device {
                    match remote.device_access() {
                        access @ (INPUTD_ACCESS_NATIVE | INPUTD_ACCESS_EVDEV) => {
                            return kernel_vfs_result(read_input_device_via_inputd(
                                fd,
                                user_ptr,
                                user_len,
                                access,
                                status_flags,
                                super::super::broker_ops::input_broker_ops::InputReadDescription::Remote(remote.token_id()),
                            ));
                        }
                        access => {
                            if let Some(result) = try_read_virtual_device(access, user_ptr, user_len)
                            {
                                return result;
                            }
                        }
                    }
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Inotify {
                    return read_inotify_vfs(
                        fd,
                        remote.remote_id(),
                        remote.durable_epoch(),
                        user_ptr,
                        user_len,
                    );
                }
                read_remote_vfs_with_pin(fd, &remote, user_ptr, user_len, None, pin)
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}

fn zero_fill_current_user(user_ptr: u64, user_len: u64) -> LinuxResult<u64> {
    const ZEROS: [u8; 4096] = [0u8; 4096];
    let len = usize::try_from(user_len)
        .map(|len| len.min(MAX_RW_COUNT))
        .map_err(|_| LINUX_EINVAL)?;
    let mut written = 0usize;
    while written < len {
        let chunk = (len - written).min(ZEROS.len());
        let Some(dest_ptr) = user_ptr.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EFAULT);
        };
        if let Err(errno) = write_user_bytes_as(dest_ptr, &ZEROS[..chunk]) {
            return partial_or_err(written, errno);
        }
        written += chunk;
    }
    Ok(written as u64)
}

fn try_write_virtual_device(
    access: u16,
    user_ptr: u64,
    user_len: u64,
) -> Option<LinuxResult<u64>> {
    if !matches!(
        access,
        VFS_DEVICE_ACCESS_NULL
            | VFS_DEVICE_ACCESS_URANDOM
            | VFS_DEVICE_ACCESS_ZERO
            | VFS_DEVICE_ACCESS_FULL
    ) {
        return None;
    }
    let len = match usize::try_from(user_len).map(|len| len.min(MAX_RW_COUNT)) {
        Ok(len) => len,
        Err(_) => return Some(Err(LINUX_EINVAL)),
    };
    if len > 0 {
        let mut probe = [0u8; 1];
        if let Err(errno) = read_user_bytes_as(user_ptr, &mut probe) {
            return Some(Err(errno));
        }
        if access == VFS_DEVICE_ACCESS_FULL {
            return Some(Err(LINUX_ENOSPC));
        }
    }
    Some(Ok(len as u64))
}

fn try_read_virtual_device(
    access: u16,
    user_ptr: u64,
    user_len: u64,
) -> Option<LinuxResult<u64>> {
    match access {
        VFS_DEVICE_ACCESS_NULL => {
            let Ok(len) = usize::try_from(user_len) else {
                return Some(Err(LINUX_EINVAL));
            };
            if len > 0
                && let Err(errno) = validate_user_write_as(user_ptr, 1)
            {
                return Some(Err(errno));
            }
            Some(Ok(0))
        }
        VFS_DEVICE_ACCESS_ZERO | VFS_DEVICE_ACCESS_FULL => {
            Some(zero_fill_current_user(user_ptr, user_len))
        }
        VFS_DEVICE_ACCESS_URANDOM => Some(kernel_vfs_result(
            super::super::syscalld_ops::syscall_linux_syscalld_getrandom(user_ptr, user_len, 0),
        )),
        _ => None,
    }
}

pub fn syscall_linux_vfs_pread64(fd: u64, user_ptr: u64, user_len: u64, offset: u64) -> u64 {
    linux_result((|| {
        if offset > i64::MAX as u64 {
            return Err(LINUX_EINVAL);
        }
        if let Some(result) = super::local_fd::not_seekable(fd) {
            return kernel_vfs_result(result);
        }
        let (handle, rights, _, pin) = current_handle_and_rights_pinned(fd, true, false)?;
        validate_handle_entry_for_io(&handle, rights, false, true)?;
        match handle {
            multitask::KernelHandle::Memfd(memfd) => {
                let offset = usize::try_from(offset).map_err(|_| LINUX_EINVAL)?;
                kernel_vfs_result(super::local_memfd_io::read_at(
                    &memfd, user_ptr, user_len, offset,
                ))
            }
            multitask::KernelHandle::DeviceBuffer(buffer) => kernel_vfs_result(
                super::local_memfd_io::read_device_buffer_at(&buffer, user_ptr, user_len, offset),
            ),
            multitask::KernelHandle::KernelVfs(kv) => {
                kvfs_read_to_user(&kv, user_ptr, user_len, Some(offset))
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if remote.kind() == multitask::RemoteVfsHandleKind::Device
                    && let Some(result) =
                        try_read_virtual_device(remote.device_access(), user_ptr, user_len)
                {
                    return result;
                }
                read_remote_vfs_with_pin(fd, &remote, user_ptr, user_len, Some(offset), pin)
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}

fn kvfs_read_to_user(
    kv: &multitask::KernelVfsHandle,
    user_ptr: u64,
    user_len: u64,
    fixed_offset: Option<u64>,
) -> LinuxResult<u64> {
    let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(kv).ok_or(LINUX_EBADF)?;
    let len = usize::try_from(user_len)
        .map(|l| l.min(MAX_RW_COUNT))
        .map_err(|_| LINUX_EINVAL)?;
    if len == 0 {
        let mut empty = [0_u8; 0];
        let _ = match fixed_offset {
            Some(off) => desc.pread(off, &mut empty)?,
            None => desc.read(&mut empty)?,
        };
        return Ok(0);
    }
    if let Some(slice) = desc.early_slice() {
        let offset = match fixed_offset {
            Some(off) => off,
            None => desc.cursor(),
        };
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        if off >= slice.len() {
            return Ok(0);
        }
        let count = len.min(slice.len() - off);
        write_user_bytes_as(user_ptr, &slice[off..off + count])?;
        if fixed_offset.is_none() {
            desc.set_cursor(offset.saturating_add(count as u64))?;
        }
        return Ok(count as u64);
    }
    let mut stack = [0_u8; 4096];
    let mut total = 0_usize;
    while total < len {
        let chunk = (len - total).min(stack.len());
        let n = match fixed_offset {
            Some(base) => desc.pread(base.saturating_add(total as u64), &mut stack[..chunk]),
            None => desc.read(&mut stack[..chunk]),
        };
        let n = match n {
            Ok(n) => n,
            Err(e) => return partial_or_err(total, e),
        };
        if n == 0 {
            break;
        }
        let Some(dst) = user_ptr.checked_add(total as u64) else {
            return partial_or_err(total, LINUX_EFAULT);
        };
        if let Err(e) = write_user_bytes_as(dst, &stack[..n]) {
            if fixed_offset.is_none() {
                if let Err(rewind) = desc.set_cursor(desc.cursor().saturating_sub(n as u64)) {
                    return partial_or_err(total, rewind);
                }
            }
            return partial_or_err(total, e);
        }
        total += n;
        if n < chunk {
            break;
        }
    }
    Ok(total as u64)
}

fn kvfs_write_from_user(
    kv: &multitask::KernelVfsHandle,
    user_ptr: u64,
    user_len: u64,
    fixed_offset: Option<u64>,
) -> LinuxResult<u64> {
    let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(kv).ok_or(LINUX_EBADF)?;
    let len = usize::try_from(user_len)
        .map(|l| l.min(MAX_RW_COUNT))
        .map_err(|_| LINUX_EINVAL)?;
    if len == 0 {
        let _ = match fixed_offset {
            Some(off) => desc.pwrite(off, &[])?,
            None => desc.write(&[])?,
        };
        return Ok(0);
    }
    let mut stack = [0_u8; 4096];
    let mut total = 0_usize;
    while total < len {
        let chunk = (len - total).min(stack.len());
        let Some(src) = user_ptr.checked_add(total as u64) else {
            return partial_or_err(total, LINUX_EFAULT);
        };
        if let Err(e) = read_user_bytes_as(src, &mut stack[..chunk]) {
            return partial_or_err(total, e);
        }
        let n = match fixed_offset {
            Some(base) => desc.pwrite(base.saturating_add(total as u64), &stack[..chunk]),
            None => desc.write(&stack[..chunk]),
        };
        let n = match n {
            Ok(n) => n,
            Err(e) => return partial_or_err(total, e),
        };
        total += n;
        if n < chunk {
            break;
        }
    }
    Ok(total as u64)
}

pub fn kernel_vfs_result(raw: u64) -> Result<u64, i64> {
    let signed = raw as i64;
    if (-4095..=-1).contains(&signed) {
        Err(-signed)
    } else {
        Ok(raw)
    }
}

pub fn kernel_vfs_dup(oldfd: u64) -> Result<u64, i64> {
    kernel_vfs_result(syscall_linux_vfs_dup(oldfd, 0, 0, VfsDupMode::Dup))
}

pub fn kernel_vfs_read_user(
    fd: u64,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
) -> Result<u64, i64> {
    let raw = match offset {
        Some(pos) => syscall_linux_vfs_pread64(fd, user_ptr, user_len, pos),
        None => syscall_linux_vfs_read(fd, user_ptr, user_len),
    };
    kernel_vfs_result(raw)
}

pub fn kernel_vfs_write_user(
    fd: u64,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
) -> Result<u64, i64> {
    let raw = match offset {
        Some(pos) => syscall_linux_vfs_pwrite64(fd, user_ptr, user_len, pos),
        None => syscall_linux_vfs_write(fd, user_ptr, user_len),
    };
    kernel_vfs_result(raw)
}

pub fn kernel_vfs_pread_bytes(fd: u64, offset: u64, dest: &mut [u8]) -> Result<usize, i64> {
    if dest.is_empty() {
        return Ok(0);
    }
    if offset > i64::MAX as u64 {
        return Err(LINUX_EINVAL);
    }
    if let Some((memfd, rights)) = current_memfd_handle_with_rights(fd) {
        if !rights.allows_read() {
            return Err(LINUX_EBADF);
        }
        let pos = usize::try_from(offset).map_err(|_| LINUX_EINVAL)?;
        return Ok(memfd.read_at(pos, dest));
    }
    if let Some((kv, rights)) = multitask::with_current_user_process_state(|_, _, ps| {
        let entry = ps.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::KernelVfs(kv) => Some((kv.clone(), entry.rights())),
            _ => None,
        }
    })
    .flatten()
    {
        if !rights.allows_read() {
            return Err(LINUX_EBADF);
        }
        let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
            .ok_or(LINUX_EBADF)?;
        return desc.pread(offset, dest);
    }
    let (remote, rights) = current_remote_vfs_handle_with_rights(fd).ok_or(LINUX_EBADF)?;
    if !rights.allows_read() {
        return Err(LINUX_EBADF);
    }
    let remote_id = remote.remote_id();
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    if remote.kind() != multitask::RemoteVfsHandleKind::File {
        return kernel_vfs_pread_bytes_pinned(fd, remote_id, offset, dest);
    }

    // A PE image/section read is positioned and does not move the file's
    // cursor. Use the same checked bulk/inline transport as regular reads,
    // copying into kernel staging instead of a user pointer.
    let cached = crate::vfs_clean_cache::try_read_range(
        remote_id,
        offset,
        dest.len(),
        block_broker_ops::read_proof::verify_live_clean_cache,
        |at, bytes| {
            dest[at..at + bytes.len()].copy_from_slice(bytes);
            Ok(())
        },
    )?;
    let copied = match cached {
        crate::vfs_clean_cache::CacheReadOutcome::Miss => 0,
        crate::vfs_clean_cache::CacheReadOutcome::Hit { copied, eof } => {
            if eof || copied == dest.len() {
                return Ok(copied);
            }
            copied
        }
    };
    let Some(tail_offset) = offset.checked_add(copied as u64) else {
        return Ok(copied);
    };
    let tail = &mut dest[copied..];
    let mut transport = VfsRemoteFileReadTransport { fd, remote_id, sequential: false };
    match read_remote_vfs_file_loop_inner(
        None, tail_offset, 0, tail.len(), &mut transport, RegularReadOutput::Kernel(tail),
    ) {
        Ok(bytes) => Ok(copied + bytes as usize),
        Err(_) if copied != 0 => Ok(copied),
        Err(errno) => Err(errno),
    }
}

fn read_vfs_inline_chunks(
    fd: u64,
    remote_id: u64,
    len: usize,
    offset: Option<u64>,
    yield_between_chunks: bool,
    mut deliver: impl FnMut(usize, &[u8]) -> LinuxResult<()>,
) -> LinuxResult<usize> {
    let mut copied = 0usize;
    while copied < len {
        let chunk_len = (len - copied).min(VFS_IPC_PAYLOAD_CAPACITY);
        let mut request = new_vfs_request(if offset.is_some() {
            VFS_IPC_OP_PREAD64
        } else {
            VFS_IPC_OP_READ
        });
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg1 = chunk_len as u64;
        if let Some(offset) = offset {
            let Some(chunk_offset) = offset.checked_add(copied as u64) else {
                return if copied > 0 { Ok(copied) } else { Err(LINUX_EOVERFLOW) };
            };
            if chunk_offset > i64::MAX as u64 {
                return if copied > 0 { Ok(copied) } else { Err(LINUX_EOVERFLOW) };
            }
            request.arg0 = chunk_offset;
        }
        let response = match call_vfs_ipc_request(&request).and_then(|response| {
            ensure_vfs_status(&response)?;
            Ok(response)
        }) {
            Ok(response) => response,
            Err(errno) => return if copied > 0 { Ok(copied) } else { Err(errno) },
        };
        let read = response.payload_len as usize;
        if read > chunk_len || read > response.payload.len() {
            return if copied > 0 { Ok(copied) } else { Err(LINUX_EINVAL) };
        }
        if read == 0 {
            break;
        }
        if let Err(errno) = deliver(copied, &response.payload[..read]) {
            return if copied > 0 { Ok(copied) } else { Err(errno) };
        }
        copied += read;
        if yield_between_chunks {
            multitask::cond_resched();
        }
        if read < chunk_len {
            break;
        }
    }
    Ok(copied)
}

pub(super) fn kernel_vfs_pread_bytes_pinned(
    fd: u64,
    remote_id: u64,
    offset: u64,
    dest: &mut [u8],
) -> Result<usize, i64> {
    read_vfs_inline_chunks(fd, remote_id, dest.len(), Some(offset), false, |copied, bytes| {
        dest[copied..copied + bytes.len()].copy_from_slice(bytes);
        Ok(())
    })
}

pub fn syscall_linux_vfs_write(fd: u64, user_ptr: u64, user_len: u64) -> u64 {
    if let Some(result) = super::local_fd::write(fd, user_ptr, user_len) {
        return result;
    }
    linux_result((|| {
        let (handle, rights, _, pin) = current_handle_and_rights_pinned(fd, false, true)?;
        match handle {
            multitask::KernelHandle::Console(console) => {
                write_console_fd(&console, user_ptr, user_len)
            }
            multitask::KernelHandle::InetSocket(_) => {
                // A compositor writing events to a client whose receive buffer is full
                // is the textbook Wayland head-of-line block - one slow client stops
                // every other client and the compositor with it, which is what
                // `V5-WAYLAND-HOL-013` names. The bound that prevents it is applied in
                // `syscall_linux_net6_with_timeout` for every socket data operation,
                // not just this one.
                kernel_vfs_result(super::vfs_meta::syscall_linux_net6(
                    SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                    fd,
                    user_ptr,
                    user_len,
                    0,
                    0,
                    0,
                ))
            }
            multitask::KernelHandle::Memfd(mut memfd) => {
                if !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                kernel_vfs_result(super::local_memfd_io::write(&mut memfd, user_ptr, user_len))
            }
            multitask::KernelHandle::KernelVfs(kv) => {
                if !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                kvfs_write_from_user(&kv, user_ptr, user_len, None)
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Inotify {
                    return Err(LINUX_ESPIPE);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Device
                    && let Some(result) =
                        try_write_virtual_device(remote.device_access(), user_ptr, user_len)
                {
                    return result;
                }
                write_remote_vfs_with_pin(fd, &remote, user_ptr, user_len, pin)
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}

/// Write a prefix of a window buffer. Resolve and retain one exact Memfd
/// description: a concurrent close/reuse cannot redirect the write to a file.
pub(in crate::user::syscall::linux) fn write_win32_ui_memfd(
    fd: u64, user_ptr: u64, user_len: u64,
) -> u64 {
    linux_result((|| {
        let (handle, rights, _, _pin) = current_handle_and_rights_pinned(fd, false, true)?;
        validate_handle_entry_for_io(&handle, rights, true, true)?;
        let multitask::KernelHandle::Memfd(memfd) = handle else {
            return Err(LINUX_EBADF);
        };
        kernel_vfs_result(super::local_memfd_io::write_at(&memfd, user_ptr, user_len, 0))
    })())
}

pub fn syscall_linux_vfs_pwrite64(fd: u64, user_ptr: u64, user_len: u64, offset: u64) -> u64 {
    linux_result((|| {
        if offset > i64::MAX as u64 {
            return Err(LINUX_EINVAL);
        }
        if let Some(result) = super::local_fd::not_seekable(fd) {
            return kernel_vfs_result(result);
        }
        let (handle, rights, _, pin) = current_handle_and_rights_pinned(fd, false, true)?;
        validate_handle_entry_for_io(&handle, rights, true, true)?;
        match handle {
            multitask::KernelHandle::Memfd(memfd) => kernel_vfs_result(
                super::local_memfd_io::write_at(&memfd, user_ptr, user_len, offset),
            ),
            multitask::KernelHandle::KernelVfs(kv) => {
                kvfs_write_from_user(&kv, user_ptr, user_len, Some(offset))
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if remote.kind() == multitask::RemoteVfsHandleKind::Device
                    && let Some(result) =
                        try_write_virtual_device(remote.device_access(), user_ptr, user_len)
                {
                    return result;
                }
                let len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
                if len == 0 {
                    return Ok(0);
                }
                let remote_id = remote.remote_id();
                let _pin = match pin {
                    Some(guard) => guard,
                    None => RemoteVfsRefGuard::acquire(fd, remote_id)?,
                };
                pwrite_remote_vfs_pinned(
                    fd, remote_id, user_ptr, len, offset,
                    remote.kind() == multitask::RemoteVfsHandleKind::File,
                )
            }
            _ => Err(LINUX_EBADF),
        }
    })())
}

/// Use exactly one WRITE/PWRITE request. If the initial large copy faults,
/// smaller inline copies can still report a writable prefix; a submitted
/// mutation is never retried through a different envelope.
fn send_vfs_write_chunk(
    request: &mut VfsIpcRequest,
    wire: &mut Option<Vec<u8>>,
    user_ptr: u64,
    remaining: usize,
) -> LinuxResult<(usize, VfsServiceResponse)> {
    let large_len = remaining.min(VFS_LARGE_WRITE_MAX_BYTES)
        / VFS_LARGE_WRITE_GRANULE_BYTES * VFS_LARGE_WRITE_GRANULE_BYTES;
    if let Some(bytes) = wire.as_mut().filter(|_| large_len >= VFS_LARGE_WRITE_MIN_BYTES) {
        request.arg1 = large_len as u64;
        if prepare_vfs_large_write(request, bytes, user_ptr, large_len).is_ok() {
            let response = call_prepared_vfs_large_write(request, bytes)?;
            ensure_vfs_status(&response)?;
            return Ok((large_len, response));
        }
        *wire = None;
    }
    let len = remaining.min(VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
    request.arg1 = if request.op == VFS_IPC_OP_PWRITE64 { len as u64 } else { 0 };
    request.payload_len = len as u32;
    read_user_bytes_as(user_ptr, &mut request.payload[..len])?;
    let response = call_vfs_ipc_request(request)?;
    ensure_vfs_status(&response)?;
    Ok((len, response))
}

fn pwrite_remote_vfs_pinned(
    fd: u64,
    remote_id: u64,
    user_ptr: u64,
    len: usize,
    offset: u64,
    is_file: bool,
) -> LinuxResult<u64> {
    let mut written = 0usize;
    if is_file {
        // A cache hit changes size/mtime without a provider request.
        let _mutation = super::vfs_attr_coherence::MutationGuard::begin(
            super::vfs_attr_coherence::Scope::of_remote_fd(fd, remote_id),
        );
        if let crate::vfs_clean_cache::CacheWriteOutcome::Hit { written: n } =
            crate::vfs_clean_cache::try_write_range(
                remote_id,
                offset,
                len,
                block_broker_ops::read_proof::verify_live_clean_cache,
                |src_off, dst| {
                    let src = user_ptr.checked_add(src_off as u64).ok_or(LINUX_EFAULT)?;
                    read_user_bytes_uninit_as(src, dst)
                },
            )?
        {
            written = n;
            if written >= len {
                return Ok(written as u64);
            }
        }
    }
    let mut wire = is_file.then(Vec::new);
    while written < len {
        let Some(chunk_offset) = offset.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EOVERFLOW);
        };
        if chunk_offset > i64::MAX as u64 {
            return partial_or_err(written, LINUX_EOVERFLOW);
        }
        let Some(chunk_user_ptr) = user_ptr.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EFAULT);
        };
        let mut request = new_vfs_request(VFS_IPC_OP_PWRITE64);
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg0 = chunk_offset;
        let (chunk_len, response) = match send_vfs_write_chunk(&mut request, &mut wire, chunk_user_ptr, len - written) {
            Ok(result) => result,
            Err(errno) => return partial_or_err(written, errno),
        };
        let chunk_written = response.value as usize;
        if chunk_written > chunk_len {
            return partial_or_err(written, LINUX_EINVAL);
        }
        written += chunk_written;
        if chunk_written == 0 || chunk_written < chunk_len {
            break;
        }
    }
    Ok(written as u64)
}

fn validate_handle_entry_for_io(
    handle: &multitask::KernelHandle,
    rights: kernel_object::api::HandleRights,
    write: bool,
    seek: bool,
) -> LinuxResult<()> {
    match handle {
        multitask::KernelHandle::Pipe(pipe) => {
            let expected = if write {
                kernel_ps::api::PipeRole::Write
            } else {
                kernel_ps::api::PipeRole::Read
            };
            if pipe.role() != expected {
                return Err(LINUX_EBADF);
            }
            if seek {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::EventFd(_)
        | multitask::KernelHandle::SyncFile(_)
        | multitask::KernelHandle::TimerFd(_)
        | multitask::KernelHandle::UnixSocket(_)
        | multitask::KernelHandle::InetSocket(_) => {
            if seek {
                Err(LINUX_ESPIPE)
            } else {
                Ok(())
            }
        }
        multitask::KernelHandle::Console(console) => {
            let readable = console.stream() == multitask::ConsoleStreamKind::Input;
            if write == readable {
                return Err(LINUX_EBADF);
            }
            if seek {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::Epoll(_) => Err(if seek { LINUX_ESPIPE } else { LINUX_EBADF }),
        multitask::KernelHandle::KernelVfs(_) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if allowed { Ok(()) } else { Err(LINUX_EBADF) }
        }
        multitask::KernelHandle::RemoteVfs(remote) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if !allowed {
                return Err(LINUX_EBADF);
            }
            if (seek || write) && remote.kind() == multitask::RemoteVfsHandleKind::Inotify {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::Memfd(_) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if allowed { Ok(()) } else { Err(LINUX_EBADF) }
        }
        multitask::KernelHandle::Device(_) => {
            let allowed = if write {
                rights.allows_write()
            } else {
                rights.allows_read()
            };
            if !allowed {
                return Err(LINUX_EBADF);
            }
            if seek {
                return Err(LINUX_ESPIPE);
            }
            Ok(())
        }
        multitask::KernelHandle::DeviceBuffer(_) => {
            if !write && rights.allows_read() {
                Ok(())
            } else {
                Err(LINUX_EBADF)
            }
        }
        _ => Err(LINUX_EBADF),
    }
}

fn validate_vectored_fd(fd: u64, write: bool, seek: bool) -> LinuxResult<()> {
    let (handle, rights, _) = current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
    validate_handle_entry_for_io(&handle, rights, write, seek)
}

fn vectored_positional_rw(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    offset: u64,
    write: bool,
    step: impl FnMut(u64, u64, u64, Option<u64>) -> u64,
) -> LinuxResult<u64> {
    if offset > i64::MAX as u64 {
        return Err(LINUX_EINVAL);
    }
    validate_vectored_fd(fd, write, true)?;
    vectored_io_at(fd, iov_ptr, iovcnt, Some(offset), step)
}

pub fn syscall_linux_vfs_readv(fd: u64, iov_ptr: u64, iovcnt: u64) -> u64 {
    linux_result((|| {
        validate_vectored_fd(fd, false, false)?;
        vectored_io_at(fd, iov_ptr, iovcnt, None, |fd, ptr, len, _| {
            syscall_linux_vfs_read(fd, ptr, len)
        })
    })())
}

pub fn syscall_linux_vfs_preadv(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> u64 {
    linux_result(vectored_positional_rw(
        fd,
        iov_ptr,
        iovcnt,
        offset,
        false,
        |fd, ptr, len, pos| syscall_linux_vfs_pread64(fd, ptr, len, pos.unwrap_or(offset)),
    ))
}

pub fn syscall_linux_vfs_pwritev(fd: u64, iov_ptr: u64, iovcnt: u64, offset: u64) -> u64 {
    linux_result(vectored_positional_rw(
        fd,
        iov_ptr,
        iovcnt,
        offset,
        true,
        |fd, ptr, len, pos| syscall_linux_vfs_pwrite64(fd, ptr, len, pos.unwrap_or(offset)),
    ))
}

fn preadv2_validate_offset_and_flags(pos_l: u64, flags: u64) -> Result<Option<u64>, i64> {
    const ACCEPTED_RWF_FLAGS: u64 = linux_abi::RWF_HIPRI
        | linux_abi::RWF_DSYNC
        | linux_abi::RWF_SYNC
        | linux_abi::RWF_NOWAIT
        | linux_abi::RWF_APPEND;
    if flags & !ACCEPTED_RWF_FLAGS != 0 {
        return Err(LINUX_EOPNOTSUPP);
    }
    if pos_l == u64::MAX {
        Ok(None)
    } else if pos_l > i64::MAX as u64 {
        Err(LINUX_EINVAL)
    } else {
        Ok(Some(pos_l))
    }
}

pub fn syscall_linux_vfs_preadv2(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    pos_l: u64,
    _pos_h: u64,
    flags: u64,
) -> u64 {
    linux_result((|| {
        match preadv2_validate_offset_and_flags(pos_l, flags)? {
            Some(pos) => kernel_vfs_result(syscall_linux_vfs_preadv(fd, iov_ptr, iovcnt, pos)),
            None => kernel_vfs_result(syscall_linux_vfs_readv(fd, iov_ptr, iovcnt)),
        }
    })())
}

pub fn syscall_linux_vfs_pwritev2(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    pos_l: u64,
    _pos_h: u64,
    flags: u64,
) -> u64 {
    linux_result((|| {
        match preadv2_validate_offset_and_flags(pos_l, flags)? {
            Some(pos) => kernel_vfs_result(syscall_linux_vfs_pwritev(fd, iov_ptr, iovcnt, pos)),
            None => kernel_vfs_result(syscall_linux_vfs_writev(fd, iov_ptr, iovcnt)),
        }
    })())
}

pub fn syscall_linux_vfs_fsync(fd: u64) -> u64 {
    syscall_linux_vfs_fsync_mode(fd, false)
}

pub fn syscall_linux_vfs_fsync_mode(fd: u64, datasync: bool) -> u64 {
    linux_unit_result((|| {
        let (handle, rights, _) = current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
        let remote = match handle {
            multitask::KernelHandle::Pipe(_)
            | multitask::KernelHandle::EventFd(_)
            | multitask::KernelHandle::SyncFile(_)
            | multitask::KernelHandle::TimerFd(_)
            | multitask::KernelHandle::Epoll(_)
            | multitask::KernelHandle::UnixSocket(_)
            | multitask::KernelHandle::InetSocket(_)
            | multitask::KernelHandle::Console(_) => return Err(LINUX_EINVAL),
            multitask::KernelHandle::KernelVfs(kv) => {
                if !rights.allows_read() && !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                if kv.kind() == multitask::RemoteVfsHandleKind::Device {
                    return Err(LINUX_EINVAL);
                }
                return Ok(());
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if !rights.allows_read() && !rights.allows_write() {
                    return Err(LINUX_EBADF);
                }
                if remote.kind() == multitask::RemoteVfsHandleKind::Device {
                    return Err(LINUX_EINVAL);
                }
                remote
            }
            _ => return Ok(()),
        };
        let remote_id = remote.remote_id();
        let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
        let _cursor = acquire_vfs_cursor_gate(remote_id)?;
        if remote.kind() == multitask::RemoteVfsHandleKind::File {
            let current_epoch = ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD).unwrap_or(0);
            if remote.is_dirty(current_epoch) {
                let settled = settle_vfs_cursor_sync(fd, remote_id, remote.cursor())?;
                remote.mark_settled(settled, current_epoch);
            }
        }
        let mut request = new_vfs_request(VFS_IPC_OP_FSYNC);
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg0 = u64::from(datasync);
        let response = call_vfs_ipc_request(&request)?;
        ensure_vfs_status(&response)
    })())
}

pub fn syscall_linux_vfs_sync() -> u64 {
    0
}

fn validate_syncfs_descriptor(status_flags: Option<u64>) -> LinuxResult<()> {
    status_flags
        .filter(|flags| flags & linux_abi::O_PATH == 0)
        .map(|_| ())
        .ok_or(LINUX_EBADF)
}

pub fn syscall_linux_vfs_syncfs(fd: u64) -> u64 {
    // Linux fdget excludes FMODE_PATH, not ordinary read-only descriptions.
    // This is descriptor admission only; the filesystem-wide writeback
    // and error-sequence contract remains unimplemented.
    let flags = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).map(|entry| entry.status_flags())
    }).flatten();
    linux_unit_result(validate_syncfs_descriptor(flags))
}

pub fn syscall_linux_vfs_fadvise64(fd: u64, _offset: u64, len: u64, advice: u64) -> u64 {
    linux_unit_result((|| {
        let (handle, _, _) = current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
        if matches!(
            handle,
            multitask::KernelHandle::Pipe(_)
                | multitask::KernelHandle::EventFd(_)
                | multitask::KernelHandle::SyncFile(_)
                | multitask::KernelHandle::TimerFd(_)
                | multitask::KernelHandle::Epoll(_)
                | multitask::KernelHandle::UnixSocket(_)
                | multitask::KernelHandle::InetSocket(_)
        ) {
            return Err(LINUX_ESPIPE);
        }
        if (len as i64) < 0 || advice > linux_abi::POSIX_FADV_NOREUSE {
            return Err(LINUX_EINVAL);
        }
        Ok(())
    })())
}

fn validate_close_range(first: u64, last: u64, flags: u64) -> LinuxResult<bool> {
    if flags & !linux_abi::CLOSE_RANGE_CLOEXEC != 0 || first > last {
        return Err(LINUX_EINVAL);
    }
    Ok(flags & linux_abi::CLOSE_RANGE_CLOEXEC != 0)
}

pub fn syscall_linux_vfs_close_range(first: u64, last: u64, flags: u64) -> u64 {
    linux_unit_result((|| {
        let cloexec = validate_close_range(first, last, flags)?;
        if cloexec {
            let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
                let matching: Vec<u64> = process_state
                    .handles()
                    .fd_numbers()
                    .into_iter()
                    .filter(|fd| (first..=last).contains(fd))
                    .collect();
                for fd in matching {
                    if let Some(entry) = process_state.handles_mut().get_entry_mut(fd) {
                        entry.set_fd_flags(entry.fd_flags() | multitask::FD_CLOEXEC);
                    }
                }
            });
            return Ok(());
        }
        let (closed_for_locks, release_now) =
            multitask::with_current_user_process_state_mut(|_, _, process_state| {
                let matching: Vec<u64> = process_state
                    .handles()
                    .fd_numbers()
                    .into_iter()
                    .filter(|fd| (first..=last).contains(fd))
                    .collect();
                let mut lock_handles = Vec::with_capacity(matching.len());
                let mut release_handles = Vec::with_capacity(matching.len());
                for fd in matching {
                    if let Some((handle, release_now)) =
                        process_state.close_handle_respecting_fork_pin(fd)
                    {
                        if release_now {
                            release_handles.push(handle.clone());
                        }
                        lock_handles.push(handle);
                    }
                }
                (lock_handles, release_handles)
            })
            .unwrap_or_default();
        for handle in &closed_for_locks {
            super::super::file_lock_ops::note_fd_closed(handle);
        }
        if !release_now.is_empty() {
            release_closed_handles(release_now);
        }
        Ok(())
    })())
}

pub fn syscall_linux_vfs_writev(fd: u64, iov_ptr: u64, iovcnt: u64) -> u64 {
    linux_result((|| {
        if let Some(snapshot) = super::vfs_meta::snapshot_socket(fd) {
            let bytes = read_socket_writev_payload(iov_ptr, iovcnt, snapshot.is_datagram())?;
            if snapshot.is_datagram() && iovcnt != 0 {
                let sent = call_netd_socket_payload(
                    &snapshot,
                    fd,
                    SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                    &bytes,
                )?;
                return if sent == bytes.len() as u64 {
                    Ok(sent)
                } else {
                    Err(LINUX_EIO)
                };
            }
            if bytes.is_empty() {
                return Ok(0);
            }
            let mut written = 0usize;
            while written < bytes.len() {
                let chunk = &bytes[written..];
                let count = match call_netd_socket_payload(
                    &snapshot,
                    fd,
                    SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                    chunk,
                ) {
                    Ok(count) => count as usize,
                    Err(errno) => return partial_or_err(written, errno),
                };
                if count == 0 {
                    break;
                }
                written = written.saturating_add(count);
            }
            return Ok(written as u64);
        }
        validate_vectored_fd(fd, true, false)?;
        if let Some(local) = super::local_fd::current_local_fd(fd) {
            match local {
                super::local_fd::LocalFd::UnixSocket(ref sock) => {
                    let iovecs = super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
                    let total = iovecs_total_len(&iovecs)?;
                    if sock.socket_type() != kernel_ps::api::UnixSocketType::Stream
                        && total > super::local_unix::MAX_UNIX_IO_BYTES
                    {
                        return Err(LINUX_EMSGSIZE);
                    }
                    if total == 0 {
                        return Ok(0);
                    }
                    if total <= 4096 {
                        let mut stack = [0_u8; 4096];
                        gather_iovecs_into(&iovecs, &mut stack[..total])?;
                        return super::local_fd::write_pinned_local(&local, &stack[..total])
                            .map(|n| n as u64);
                    }
                    if total <= super::local_unix::MAX_UNIX_IO_BYTES {
                        let payload = super::vfs_meta::read_iovec_prefix_with_mode(
                            &iovecs,
                            total,
                            super::vfs_meta::UserCopyMode::AddressSpace,
                        )?;
                        return super::local_fd::write_pinned_local(&local, &payload)
                            .map(|n| n as u64);
                    }
                    drop(local);
                    return vectored_io_with_iovecs(fd, iovecs, None, |f, p, l, _| {
                        syscall_linux_vfs_write(f, p, l)
                    });
                }
                super::local_fd::LocalFd::Pipe(_) => {
                    let iovecs = super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
                    let total = iovecs_total_len(&iovecs)?;
                    if total == 0 {
                        return Ok(0);
                    }
                    if total <= kernel_ps::api::PIPE_BUF {
                        let mut stack = [0_u8; kernel_ps::api::PIPE_BUF];
                        gather_iovecs_into(&iovecs, &mut stack[..total])?;
                        return super::local_fd::write_pinned_local(&local, &stack[..total])
                            .map(|n| n as u64);
                    }
                    drop(local);
                    return vectored_io_with_iovecs(fd, iovecs, None, |f, p, l, _| {
                        syscall_linux_vfs_write(f, p, l)
                    });
                }
                super::local_fd::LocalFd::EventFd(_)
                | super::local_fd::LocalFd::SyncFile(_)
                | super::local_fd::LocalFd::TimerFd(_) => {}
            }
        }
        vectored_io_at(fd, iov_ptr, iovcnt, None, |f, p, l, _| {
            syscall_linux_vfs_write(f, p, l)
        })
    })())
}

pub(super) fn current_fd_exists(fd: u64) -> bool {
    multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).is_some()
    })
    .unwrap_or(false)
}

/// The `readlink` text of `/proc/<own pid>/fd/<target_fd>`.
pub(super) fn proc_fd_link_text(target_fd: u64) -> Result<alloc::string::String, i64> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let Some(entry) = process_state.handles().get_entry(target_fd) else {
            return Err(LINUX_ENOENT);
        };
        Ok(match entry.handle() {
            multitask::KernelHandle::Memfd(memfd) => {
                let raw = memfd.path();
                if let Some(name) = raw
                    .strip_prefix("anon_inode:[memfd:")
                    .and_then(|s| s.strip_suffix(']'))
                {
                    alloc::format!("/memfd:{name} (deleted)")
                } else {
                    raw
                }
            }
            multitask::KernelHandle::Pipe(pipe) => alloc::format!("pipe:[{}]", pipe.inode()),
            multitask::KernelHandle::EventFd(_) => {
                alloc::string::String::from("anon_inode:[eventfd]")
            }
            multitask::KernelHandle::SyncFile(_) => alloc::string::String::from("anon_inode:[sync_file]"),
            multitask::KernelHandle::TimerFd(_) => {
                alloc::string::String::from("anon_inode:[timerfd]")
            }
            multitask::KernelHandle::Epoll(_) => {
                alloc::string::String::from("anon_inode:[eventpoll]")
            }
            multitask::KernelHandle::UnixSocket(socket) => {
                alloc::format!("socket:[{}]", socket.token_id())
            }
            multitask::KernelHandle::InetSocket(socket) => {
                alloc::format!("socket:[{}]", socket.token_id())
            }
            multitask::KernelHandle::KernelVfs(kv) => alloc::string::String::from(kv.path()),
            multitask::KernelHandle::RemoteVfs(remote) => remote.path(),
            multitask::KernelHandle::VfsDirectory(dir) => alloc::string::String::from(dir.path()),
            multitask::KernelHandle::Console(_) => alloc::string::String::from("/dev/console0"),
            multitask::KernelHandle::DeviceBuffer(_) => {
                alloc::string::String::from("/dev/dri/card0")
            }
            multitask::KernelHandle::VirtgpuPrime(_) => {
                alloc::string::String::from("/dev/dri/renderD128")
            }
            _ => alloc::string::String::from("anon_inode:[handle]"),
        })
    })
    .unwrap_or(Err(LINUX_ENOENT))
}

pub(super) fn validate_memfd_reopen_flags(
    flags: u64,
    source_rights: kernel_object::api::handle::HandleRights,
) -> Result<bool, i64> {
    const LINUX_O_EXCL: u64 = 0o200;
    if flags & linux_abi::O_DIRECTORY != 0 {
        return Err(LINUX_ENOTDIR);
    }
    if flags & linux_abi::O_CREAT != 0 && flags & LINUX_O_EXCL != 0 {
        return Err(LINUX_EEXIST);
    }
    if flags & linux_abi::O_PATH != 0 {
        return Ok(false);
    }
    let (wants_read, wants_write) = match flags & linux_abi::O_ACCMODE {
        linux_abi::O_RDONLY => (true, false),
        linux_abi::O_WRONLY => (false, true),
        linux_abi::O_RDWR => (true, true),
        _ => return Err(LINUX_EINVAL),
    };
    if (wants_read && !source_rights.allows_read())
        || (wants_write && !source_rights.allows_write())
    {
        return Err(LINUX_EACCES);
    }
    let truncate = flags & linux_abi::O_TRUNC != 0;
    if truncate && !wants_write {
        return Err(LINUX_EACCES);
    }
    Ok(truncate)
}


pub(super) fn call_vfs_remote_close_bounded(remote_id: u64) -> Result<(), i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_CLOSE);
    request.remote_id = remote_id;
    // Implicit/failure cleanup: the fd is retired and nobody consumes the
    // result, so keep the short rail; a timeout is replayed by housekeeping
    // under the state-mutation lease.
    call_vfs_ipc_request_with_timeout(&request,
        rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS)
        .and_then(|response| ensure_vfs_status(&response))
}

fn read_remote_vfs_with_pin(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
    pin: Option<RemoteVfsRefGuard>,
) -> LinuxResult<u64> {
    let _pin = match pin {
        Some(guard) => guard,
        None => RemoteVfsRefGuard::acquire(fd, remote.remote_id())?,
    };
    read_remote_vfs_pinned(fd, remote, user_ptr, user_len, offset)
}

const VFS_BULK_READ_COPY_CHUNK: usize = 64 * 1024;

enum RegularReadChunk<'a> {
    Bytes(&'a [u8]),
    Memfd { file: &'a multitask::MemfdHandle, offset: usize, len: usize },
}

impl RegularReadChunk<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Memfd { len, .. } => *len,
        }
    }
}

enum RegularReadOutput<'a> {
    User {
        copy: &'a mut dyn FnMut(u64, &[u8]) -> LinuxResult<()>,
        bounce: Vec<u8>,
    },
    Kernel(&'a mut [u8]),
}

impl<'a> RegularReadOutput<'a> {
    fn user(copy: &'a mut dyn FnMut(u64, &[u8]) -> LinuxResult<()>) -> Self {
        Self::User { copy, bounce: Vec::new() }
    }

    fn copy(&mut self, dest: u64, chunk: RegularReadChunk<'_>) -> LinuxResult<()> {
        match self {
            Self::User { copy, bounce } => match chunk {
                RegularReadChunk::Bytes(bytes) => copy(dest, bytes),
                RegularReadChunk::Memfd { file, offset, len } => {
                    if bounce.len() < len {
                        bounce.resize(len, 0);
                    }
                    let bytes = &mut bounce[..len];
                    if !file.read_exact_at(offset, bytes) {
                        return Err(LINUX_EIO);
                    }
                    copy(dest, bytes)
                }
            },
            Self::Kernel(buf) => {
                let start = usize::try_from(dest).map_err(|_| LINUX_EIO)?;
                let end = start.checked_add(chunk.len()).ok_or(LINUX_EIO)?;
                let dest = buf.get_mut(start..end).ok_or(LINUX_EIO)?;
                match chunk {
                    RegularReadChunk::Bytes(bytes) => dest.copy_from_slice(bytes),
                    RegularReadChunk::Memfd { file, offset, .. } => {
                        if !file.read_exact_at(offset, dest) {
                            return Err(LINUX_EIO);
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

trait RegularFileReadTransport {
    fn bulk_read(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(RegularReadChunk<'_>) -> Result<(), i64>,
    ) -> Result<usize, i64>;

    fn pread64(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(&[u8]) -> Result<(), i64>,
    ) -> Result<usize, i64>;

    fn yield_between_chunks(&mut self);

    fn cache_remote_id(&self) -> u64 {
        0
    }
}

struct VfsRemoteFileReadTransport {
    fd: u64,
    remote_id: u64,
    sequential: bool,
}

impl RegularFileReadTransport for VfsRemoteFileReadTransport {
    fn cache_remote_id(&self) -> u64 {
        self.remote_id
    }
    fn bulk_read(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(RegularReadChunk<'_>) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        let mut request = new_vfs_request(VFS_IPC_OP_BULK_READ);
        request.fd = self.fd;
        request.remote_id = self.remote_id;
        request.arg0 = offset;
        request.arg1 = want as u64;
        let (response_bytes, entries) = ipc_ops::call_service_endpoint_with_received_entries(
            IPC_SERVICE_VFSD,
            as_bytes(request.as_ref()),
            1,
        )?;
        let Some(response) = VfsBulkReadResponse::from_bytes(&response_bytes) else {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        };
        if response.version != VFS_IPC_ABI_VERSION
            || response.op != VFS_IPC_OP_BULK_READ
            || response.reserved0 != 0
        {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
        if let Err(errno) = check_ipc_status(response.status) {
            ipc_ops::drop_transfer_entries(entries);
            return Err(errno);
        }
        if response.bytes_read == 0 {
            let extra_handles = !entries.is_empty();
            ipc_ops::drop_transfer_entries(entries);
            return if extra_handles { Err(LINUX_EINVAL) } else { Ok(0) };
        }
        let Ok(bytes_read) = usize::try_from(response.bytes_read) else {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        };
        if bytes_read > want || entries.len() != 1 {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
        let memfd = match entries[0].entry().handle() {
            multitask::KernelHandle::Memfd(memfd) => memfd.clone(),
            _ => {
                ipc_ops::drop_transfer_entries(entries);
                return Err(LINUX_EINVAL);
            }
        };
        ipc_ops::drop_transfer_entries(entries);

        let mut pos = 0usize;
        while pos < bytes_read {
            let step = (bytes_read - pos).min(VFS_BULK_READ_COPY_CHUNK);
            deliver(RegularReadChunk::Memfd { file: &memfd, offset: pos, len: step })?;
            pos += step;
        }
        Ok(bytes_read)
    }

    fn pread64(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(&[u8]) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        let mut request = new_vfs_request(VFS_IPC_OP_PREAD64);
        request.fd = self.fd;
        request.remote_id = self.remote_id;
        request.arg0 = offset;
        request.arg1 = want as u64;
        use rustos_user_abi::syscall::{
            VFS_PREAD_FLAG_SMALL_REPLY, VFS_PREAD_HINT_SEQUENTIAL, VFS_SMALL_READ_MAX_BYTES,
            decode_vfs_small_read,
        };
        if self.sequential {
            request.arg2 = VFS_PREAD_HINT_SEQUENTIAL;
        }
        let profiled = profile_small_read(want);
        let start = if profiled { crate::arch::rtc::monotonic_nanos() } else { 0 };
        if want <= VFS_SMALL_READ_MAX_BYTES && option_env!("RUSTOS_VFS_FIXED_READ_REPLY").is_none() {
            request.flags = VFS_PREAD_FLAG_SMALL_REPLY;
            let response = call_vfs_small_read(&request)?;
            let (status, data) = decode_vfs_small_read(&response, request.arg1).ok_or(LINUX_EINVAL)?;
            check_ipc_status(status)?;
            return deliver_profiled_read(data, response.len(), start, deliver);
        }
        let response = call_vfs_ipc_request(&request)?;
        ensure_vfs_status(&response)?;
        let read = response.payload_len as usize;
        if read > want || read > response.payload.len() {
            return Err(LINUX_EINVAL);
        }
        deliver_profiled_read(&response.payload[..read], size_of::<VfsIpcResponse>(), start, deliver)
    }

    fn yield_between_chunks(&mut self) {
        multitask::cond_resched();
    }
}

fn profile_small_read(want: usize) -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    static READS: AtomicU64 = AtomicU64::new(0);
    option_env!("RUSTOS_VFS_READ_PROFILE").is_some() && want == 4096
        && READS.fetch_add(1, Ordering::Relaxed).is_multiple_of(32)
}

fn deliver_profiled_read(
    data: &[u8], wire: usize, start: u64,
    deliver: &mut dyn FnMut(&[u8]) -> LinuxResult<()>,
) -> LinuxResult<usize> {
    let received = if start != 0 { crate::arch::rtc::monotonic_nanos() } else { 0 };
    if !data.is_empty() { deliver(data)?; }
    if start != 0 {
        let copied = crate::arch::rtc::monotonic_nanos();
        nucleus_core::debug::write_debugcon_only_line(alloc::format!(
            "vfs-read-profile: wire={} bytes={} rpc_decode_ns={} user_copy_ns={}",
            wire, data.len(), received.saturating_sub(start), copied.saturating_sub(received),
        ).as_bytes());
    }
    Ok(data.len())
}

// Keep inline PREAD64 aligned to 4 KiB pages so FilePages stays hit-eligible,
// and reserve memfd-backed BULK_READ for >= VFS_BULK_READ_MIN_BYTES (256 KiB).
const MAPPED_FILE_BULK_READ_MIN_BYTES: usize = rustos_user_abi::syscall::VFS_BULK_READ_MIN_BYTES;
const INLINE_ALIGNED_READ_BYTES: usize = (VFS_IPC_PAYLOAD_CAPACITY / 4096) * 4096;

fn read_remote_vfs_file_loop_inner(
    cursor_desc: Option<&crate::user::handles::RemoteVfsOpenDescription>,
    start: u64,
    user_ptr: u64,
    user_len: usize,
    transport: &mut impl RegularFileReadTransport,
    mut output: RegularReadOutput<'_>,
) -> LinuxResult<u64> {
    let mut copied = 0usize;
    let mut bulk_eligible = true;
    let cache_remote_id = transport.cache_remote_id();
    while copied < user_len {
        let remaining = user_len - copied;
        let Some(chunk_offset) = start.checked_add(copied as u64) else {
            return partial_or_err(copied, LINUX_EOVERFLOW);
        };
        if chunk_offset > i64::MAX as u64 {
            return partial_or_err(copied, LINUX_EOVERFLOW);
        }
        if copied > 0 && cache_remote_id != 0 {
            let chunk_ptr = match user_ptr.checked_add(copied as u64) {
                Some(ptr) => ptr,
                None => return partial_or_err(copied, LINUX_EINVAL),
            };
            let hit = match crate::vfs_clean_cache::try_read_range(
                cache_remote_id,
                chunk_offset,
                remaining,
                block_broker_ops::read_proof::verify_live_clean_cache,
                |hit_off, bytes| {
                    let dest = chunk_ptr.checked_add(hit_off as u64).ok_or(LINUX_EINVAL)?;
                    output.copy(dest, RegularReadChunk::Bytes(bytes))?;
                    copied += bytes.len();
                    if let Some(desc) = cursor_desc {
                        desc.advance_cursor(bytes.len());
                    }
                    Ok(())
                },
            ) {
                Ok(outcome) => outcome,
                Err(errno) => return partial_or_err(copied, errno),
            };
            if let crate::vfs_clean_cache::CacheReadOutcome::Hit { copied: n, eof } = hit {
                if eof || copied >= user_len {
                    break;
                }
                if n > 0 {
                    continue;
                }
            }
        }
        let bulk_want = remaining.min(VFS_BULK_READ_MAX_BYTES);
        let inline_want = if remaining > INLINE_ALIGNED_READ_BYTES {
            INLINE_ALIGNED_READ_BYTES
        } else {
            remaining
        };
        let outcome = {
            let mut deliver = |chunk: RegularReadChunk<'_>| -> Result<(), i64> {
                let dest = user_ptr.checked_add(copied as u64).ok_or(LINUX_EINVAL)?;
                let len = chunk.len();
                output.copy(dest, chunk)?;
                copied += len;
                if let Some(desc) = cursor_desc {
                    desc.advance_cursor(len);
                }
                Ok(())
            };
            let bulk = (bulk_eligible && remaining >= MAPPED_FILE_BULK_READ_MIN_BYTES)
                .then(|| transport.bulk_read(chunk_offset, bulk_want, &mut deliver));
            match bulk {
                Some(Ok(read)) => Ok((read, bulk_want)),
                Some(Err(errno)) if !matches!(errno, LINUX_EOPNOTSUPP | LINUX_EAGAIN) => Err(errno),
                fallback => {
                    if fallback == Some(Err(LINUX_EOPNOTSUPP)) {
                        bulk_eligible = false;
                    }
                    transport.pread64(chunk_offset, inline_want,
                        &mut |bytes| deliver(RegularReadChunk::Bytes(bytes)))
                        .map(|read| (read, inline_want))
                }
            }
        };
        match outcome {
            Ok((read, want)) => {
                if read == 0 || read < want {
                    break;
                }
                transport.yield_between_chunks();
            }
            Err(errno) => return partial_or_err(copied, errno),
        }
    }
    Ok(copied as u64)
}

#[cfg(test)]
fn read_remote_vfs_file_loop(
    cursor_desc: Option<&crate::user::handles::RemoteVfsOpenDescription>,
    start: u64,
    user_ptr: u64,
    user_len: usize,
    transport: &mut impl RegularFileReadTransport,
    mut copy_to_user: impl FnMut(u64, &[u8]) -> Result<(), i64>,
) -> u64 {
    linux_result(read_remote_vfs_file_loop_inner(
        cursor_desc,
        start,
        user_ptr,
        user_len,
        transport,
        RegularReadOutput::user(&mut copy_to_user),
    ))
}

fn read_remote_vfs_pinned(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
) -> LinuxResult<u64> {
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    let direct_copy = direct_user_access_enabled();
    if !direct_copy {
        validate_user_write_as(user_ptr, user_len)?;
    }
    let remote_id = remote.remote_id();
    let _cursor = offset
        .is_none()
        .then(|| acquire_vfs_cursor_gate(remote_id))
        .transpose()?;
    if remote.kind() == multitask::RemoteVfsHandleKind::File {
        let (start, cursor_desc) = match offset {
            Some(explicit) => (explicit, None),
            None => (remote.cursor(), Some(remote.description().as_ref())),
        };
        let cache_hit = crate::vfs_clean_cache::try_read_range(
            remote_id,
            start,
            user_len,
            block_broker_ops::read_proof::verify_live_clean_cache,
            |copied_so_far, bytes| {
                let dest = user_ptr.checked_add(copied_so_far as u64).ok_or(LINUX_EINVAL)?;
                write_user_bytes_as(dest, bytes)?;
                if let Some(desc) = cursor_desc {
                    desc.advance_cursor(bytes.len());
                }
                Ok(())
            },
        )?;
        let cache_copied = match cache_hit {
            crate::vfs_clean_cache::CacheReadOutcome::Miss => 0,
            crate::vfs_clean_cache::CacheReadOutcome::Hit { copied, eof } => {
                if eof || copied >= user_len {
                    if direct_copy && copied < user_len {
                        let tail_ptr = user_ptr.checked_add(copied as u64).ok_or(LINUX_EINVAL)?;
                        validate_user_write_as(tail_ptr, user_len - copied)?;
                    }
                    return Ok(copied as u64);
                }
                copied
            }
        };
        let tail_start = start.checked_add(cache_copied as u64).ok_or(LINUX_EOVERFLOW)?;
        let tail_ptr = user_ptr.checked_add(cache_copied as u64).ok_or(LINUX_EINVAL)?;
        let tail_len = user_len - cache_copied;
        if direct_copy {
            validate_user_write_as(tail_ptr, tail_len)?;
        }
        let mut transport = VfsRemoteFileReadTransport {
            fd,
            remote_id,
            sequential: cursor_desc.is_some(),
        };
        return match read_remote_vfs_file_loop_inner(
            cursor_desc,
            tail_start,
            tail_ptr,
            tail_len,
            &mut transport,
            RegularReadOutput::user(&mut write_user_bytes_as),
        ) {
            Ok(tail) => Ok((cache_copied as u64).saturating_add(tail)),
            Err(errno) => partial_or_err(cache_copied, errno),
        };
    }
    if direct_copy {
        validate_user_write_as(user_ptr, user_len)?;
    }
    // Non-regular remote descriptors (devices/directories) issue inline
    // `VFS_IPC_OP_READ` / `VFS_IPC_OP_PREAD64` without prepared cursor mutations.
    read_vfs_inline_chunks(fd, remote_id, user_len, offset, true, |copied, bytes| {
        let dest = user_ptr.checked_add(copied as u64).ok_or(LINUX_EINVAL)?;
        write_user_bytes_as(dest, bytes)
    })
    .map(|copied| copied as u64)
}

fn write_remote_vfs_with_pin(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
    user_ptr: u64,
    user_len: u64,
    pin: Option<RemoteVfsRefGuard>,
) -> LinuxResult<u64> {
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    let remote_id = remote.remote_id();
    let _pin = match pin {
        Some(guard) => guard,
        None => RemoteVfsRefGuard::acquire(fd, remote_id)?,
    };
    let _cursor = acquire_vfs_cursor_gate(remote_id)?;
    let is_file = remote.kind() == multitask::RemoteVfsHandleKind::File;
    let mut written = 0_usize;
    if is_file {
        let start = remote.cursor();
        // A cache hit changes size/mtime without a provider request.
        let _mutation = super::vfs_attr_coherence::MutationGuard::begin(
            super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
        );
        if let crate::vfs_clean_cache::CacheWriteOutcome::Hit { written: n } =
            crate::vfs_clean_cache::try_write_range(
                remote_id,
                start,
                user_len,
                block_broker_ops::read_proof::verify_live_clean_cache,
                |src_off, dst| {
                    let src = user_ptr.checked_add(src_off as u64).ok_or(LINUX_EFAULT)?;
                    read_user_bytes_uninit_as(src, dst)
                },
            )?
        {
            remote.description().advance_cursor(n);
            written = n;
            if written >= user_len {
                return Ok(written as u64);
            }
        }
    }
    let mut wire = is_file.then(Vec::new);
    while written < user_len {
        let remaining = user_len - written;
        let Some(chunk_user_ptr) = user_ptr.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EFAULT);
        };
        let observed_epoch = if is_file {
            ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD).unwrap_or(0)
        } else {
            0
        };
        let mut request = new_vfs_request(VFS_IPC_OP_WRITE);
        request.fd = fd;
        request.remote_id = remote_id;
        if is_file {
            request.flags |= VFS_WRITE_FLAG_CURSOR_SYNC;
            request.arg0 = remote.cursor();
        }
        let (chunk_len, response) = match send_vfs_write_chunk(&mut request, &mut wire, chunk_user_ptr, remaining) {
            Ok(result) => result,
            Err(errno) => return partial_or_err(written, errno),
        };
        // A provider cannot have accepted more than it was offered.
        let chunk_written = response.value as usize;
        if chunk_written > chunk_len {
            return partial_or_err(written, LINUX_EINVAL);
        }
        if is_file {
            remote.set_synced_cursor(response.aux, observed_epoch);
        }
        written += chunk_written;
        if chunk_written == 0 || chunk_written < chunk_len {
            break;
        }
        if written < user_len {
            multitask::cond_resched();
        }
    }
    Ok(written as u64)
}

fn gather_iovecs_into(iovecs: &[linux_abi::LinuxIovec], dest: &mut [u8]) -> LinuxResult<()> {
    let mut offset = 0usize;
    for iov in iovecs {
        if offset >= dest.len() {
            break;
        }
        let len = usize::try_from(iov.iov_len)
            .map_err(|_| LINUX_EINVAL)?
            .min(dest.len() - offset);
        if len == 0 {
            continue;
        }
        read_user_bytes_as(iov.iov_base, &mut dest[offset..offset + len])?;
        offset += len;
    }
    Ok(())
}

fn iovecs_total_len(iovecs: &[linux_abi::LinuxIovec]) -> LinuxResult<usize> {
    let mut total = 0_usize;
    for iov in iovecs {
        total = total
            .checked_add(usize::try_from(iov.iov_len).map_err(|_| LINUX_EINVAL)?)
            .filter(|total| *total <= isize::MAX as usize)
            .ok_or(LINUX_EINVAL)?;
    }
    Ok(total)
}

fn vectored_io_at(
    fd: u64,
    iov_ptr: u64,
    iovcnt: u64,
    current_offset: Option<u64>,
    step: impl FnMut(u64, u64, u64, Option<u64>) -> u64,
) -> LinuxResult<u64> {
    let iovecs = super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
    vectored_io_with_iovecs(fd, iovecs, current_offset, step)
}

fn vectored_io_with_iovecs(
    fd: u64,
    iovecs: Vec<linux_abi::LinuxIovec>,
    mut current_offset: Option<u64>,
    mut step: impl FnMut(u64, u64, u64, Option<u64>) -> u64,
) -> LinuxResult<u64> {
    if iovecs_total_len(&iovecs)? == 0 {
        return Ok(0);
    }
    let mut total = 0_usize;
    for iov in iovecs {
        let mut done_for_iov = 0_u64;
        while done_for_iov < iov.iov_len {
            let Some(chunk_ptr) = iov.iov_base.checked_add(done_for_iov) else {
                return partial_or_err(total, LINUX_EFAULT);
            };
            let chunk_len = iov.iov_len - done_for_iov;
            if let Some(pos) = current_offset
                && pos > i64::MAX as u64
            {
                return partial_or_err(total, LINUX_EOVERFLOW);
            }
            let result = match kernel_vfs_result(step(fd, chunk_ptr, chunk_len, current_offset)) {
                Ok(count) => count,
                Err(errno) => return partial_or_err(total, errno),
            };
            if result == 0 {
                return Ok(total as u64);
            }
            let step_bytes = usize::try_from(result).map_err(|_| LINUX_EINVAL)?;
            total = total.checked_add(step_bytes).ok_or(LINUX_EINVAL)?;
            if let Some(pos) = &mut current_offset {
                let Some(next) = pos.checked_add(result) else {
                    return partial_or_err(total, LINUX_EOVERFLOW);
                };
                *pos = next;
            }
            done_for_iov = done_for_iov.checked_add(result).ok_or(LINUX_EINVAL)?;
            if result < chunk_len {
                return Ok(total as u64);
            }
        }
    }
    Ok(total as u64)
}

fn new_netd_socket_staged_request<const INLINE: usize>(
    op: u16,
    socket_token: u64,
    deadline_ns: u64,
) -> NetdStagedRequest<INLINE> {
    let mut request = NetdStagedRequest::new_with_stamp(op, CallerStamp::current());
    request.socket_token = socket_token;
    request.deadline_ns = deadline_ns;
    // Only reference mutations use operation identities. Poll/writev do not
    // replay, so generating 128 bits of entropy per I/O proved no ownership.
    request
}

pub(in crate::user::syscall::linux) fn service_deferred_netd_refs() -> usize {
    netd_refs::service()
}

/// One socket's answer inside a batched netd readiness query.
pub type NetdPollOutcome = Result<(u32, u64), i64>;

/// Evaluate every `(socket_token, events)` pair with one netd round trip.
///
/// The transport result is `Err` only when the exchange itself failed (timeout,
/// revoked endpoint, malformed reply); a single socket that netd could not
/// evaluate is that entry's `Err(errno)` and never fails its neighbours. A
/// successful entry carries `(revents, generation)` with a non-zero generation.
pub fn poll_netd_socket_batch(
    queries: &[(u64, u32)],
    timeout_ms: u64,
) -> Result<Vec<NetdPollOutcome>, i64> {
    const QUERY: usize = size_of::<NetdPollQueryWire>();
    const RESULT: usize = size_of::<NetdPollResultWire>();
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    if queries.len() > NETD_POLL_BATCH_MAX {
        return Err(LINUX_EINVAL);
    }
    if queries.len() == 1 {
        let (token, events) = queries[0];
        let capped_ms = ipc_ops::ServiceIpcClass::ReadinessQuery.cap_timeout_ms(timeout_ms);
        let budget_ms = u16::try_from(capped_ms.max(1)).unwrap_or(u16::MAX);
        let compact_req =
            rustos_user_abi::syscall::NetdCompactRequest::poll_one(token, events, budget_ms);
        if let Some(resp) = ipc_ops::try_netd_compact_call(
            &compact_req,
            ipc_ops::ServiceIpcClass::ReadinessQuery,
            // Keep `budget_ms` as the caller's wait budget while giving the
            // transport round-trip the full `ReadinessQuery` ceiling (16 ms),
            // avoiding spurious 1 ms `ETIMEDOUT` aborts under burst load.
            None,
        )? {
            if resp.version() != rustos_user_abi::syscall::NETD_COMPACT_ABI_VERSION
                || resp.op() != rustos_user_abi::syscall::NETD_COMPACT_OP_POLL_ONE
            {
                return Err(LINUX_EINVAL);
            }
            let status = resp.status();
            let revents = resp.value();
            let generation = resp.detail();
            let outcome = match status {
                0 if generation != 0 => Ok((revents, generation)),
                0 => return Err(LINUX_EINVAL),
                errno => Err(i64::from(errno)),
            };
            return Ok(alloc::vec![outcome]);
        }
    }
    let transport_timeout_ms = ipc_ops::ServiceIpcClass::ReadinessQuery.cap_timeout_ms(u64::MAX);
    let mut request: NetdStagedRequest<512> = new_netd_socket_staged_request(
        NETD_IPC_OP_POLL_BATCH,
        0,
        super::vfs_meta::netd_deadline_after_class(
            ipc_ops::ServiceIpcClass::ReadinessQuery,
            None,
        ),
    );
    let total_bytes = queries.len() * QUERY;
    let payload = request.payload_mut(total_bytes)?;
    for (index, (token, events)) in queries.iter().copied().enumerate() {
        let offset = index * QUERY;
        payload[offset..offset + 8].copy_from_slice(&token.to_le_bytes());
        payload[offset + 8..offset + 12].copy_from_slice(&events.to_le_bytes());
        payload[offset + 12..offset + 16].copy_from_slice(&0_u32.to_le_bytes());
    }
    request.payload_len = total_bytes as u32;
    let response = call_netd_staged_request_with_timeout(&mut request, transport_timeout_ms)?;
    if response.value != queries.len() as u64
        || response.payload_len as usize != queries.len() * RESULT
    {
        return Err(LINUX_EINVAL);
    }
    let mut outcomes = Vec::with_capacity(queries.len());
    let resp_payload = response.payload();
    for index in 0..queries.len() {
        let bytes = &resp_payload[index * RESULT..(index + 1) * RESULT];
        let generation = u64::from_le_bytes(bytes[0..8].try_into().map_err(|_| LINUX_EINVAL)?);
        let revents = u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| LINUX_EINVAL)?);
        let status = i32::from_le_bytes(bytes[12..16].try_into().map_err(|_| LINUX_EINVAL)?);
        outcomes.push(match status {
            0 if generation != 0 => Ok((revents, generation)),
            0 => return Err(LINUX_EINVAL),
            errno if errno > 0 => Err(i64::from(errno)),
            _ => return Err(LINUX_EINVAL),
        });
    }
    Ok(outcomes)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceHandleRef {
    Socket(u64),
    RemoteVfs(u64),
    Epoll(multitask::EpollHandle),
    Input(u64),
    Pipe(multitask::PipeHandle),
    EventFd(multitask::EventFdHandle),
    SyncFile(kernel_ps::api::SyncFileHandle),
    TimerFd(multitask::TimerFdHandle),
    UnixSocket(multitask::UnixSocketHandle),
}

fn service_handle_refs_from_table(handles: &multitask::HandleTable) -> Vec<ServiceHandleRef> {
    handles
        .entries_snapshot(false)
        .into_iter()
        .filter_map(|(_, entry)| service_handle_ref_for_handle(entry.handle()))
        .collect()
}

#[cfg(test)]
fn service_handle_refs_from_handles(handles: &[multitask::KernelHandle]) -> Vec<ServiceHandleRef> {
    handles
        .iter()
        .filter_map(service_handle_ref_for_handle)
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CloseMode {
    /// Explicit `close(2)`: propagates `vfsd`'s close reply status and uses
    /// the standard RPC timeout.
    Explicit,
    /// Deferred/implicit teardown (`dup2` replacement, `close_range`, exit,
    /// rollback, or guard drop): uses the bounded interactive close rail.
    Deferred,
}

enum RetireItem {
    Handle(multitask::KernelHandle),
    Ref(ServiceHandleRef),
}

pub fn acquire_cloned_service_handle_refs(
    child_state: &multitask::UserProcessState,
) -> Result<Vec<ServiceHandleRef>, i64> {
    // The handles in `child_state` are the exact snapshot that fork will
    // publish. Never resnapshot the live parent after cloning: a sibling can
    // close/reuse an fd in between and redirect the provider refs to a
    // different open description than the one installed in the child.
    let refs = service_handle_refs_from_table(child_state.handles());
    let remote_ids: Vec<u64> = refs
        .iter()
        .filter_map(|handle_ref| match handle_ref {
            ServiceHandleRef::RemoteVfs(remote_id) => Some(*remote_id),
            _ => None,
        })
        .collect();
    acquire_remote_vfs_descriptor_refs_batch(&remote_ids)?;
    let mut acquired_non_remote = Vec::with_capacity(refs.len().saturating_sub(remote_ids.len()));
    for handle_ref in &refs {
        if matches!(handle_ref, ServiceHandleRef::RemoteVfs(_)) {
            continue;
        }
        if let Err(errno) = acquire_service_handle_ref(handle_ref) {
            release_service_handle_refs(&acquired_non_remote);
            let remote_refs: Vec<ServiceHandleRef> = remote_ids
                .iter()
                .copied()
                .map(ServiceHandleRef::RemoteVfs)
                .collect();
            release_service_handle_refs(&remote_refs);
            return Err(errno);
        }
        acquired_non_remote.push(handle_ref.clone());
    }
    Ok(refs)
}

pub(super) fn retire_descriptor_handles(
    handles: impl IntoIterator<Item = multitask::KernelHandle>,
    mode: CloseMode,
) -> Result<(), i64> {
    let worklist: Vec<RetireItem> = handles.into_iter().map(RetireItem::Handle).collect();
    if worklist.is_empty() {
        return Ok(());
    }
    retire_worklist(worklist, mode)
}

fn retire_service_handle_refs(refs: &[ServiceHandleRef], mode: CloseMode) -> Result<(), i64> {
    if refs.is_empty() {
        return Ok(());
    }
    let worklist: Vec<RetireItem> = refs.iter().cloned().map(RetireItem::Ref).collect();
    retire_worklist(worklist, mode)
}

fn retire_worklist(mut worklist: Vec<RetireItem>, mode: CloseMode) -> Result<(), i64> {
    let mut first_result = Ok(());
    let mut need_render_reap = false;
    let mut closed_consoles: Vec<multitask::ConsoleHandle> = Vec::new();
    let reap_now = matches!(mode, CloseMode::Explicit);
    while let Some(item) = worklist.pop() {
        match item {
            RetireItem::Handle(handle) => {
                if let Some(effects) = handle.release_local_descriptor_ref() {
                    let drained = super::local_fd::settle_release_effects(effects);
                    for passed in drained.iter() {
                        worklist.push(RetireItem::Handle(passed.handle().clone()));
                    }
                    drop(drained);
                    continue;
                }
                match handle {
                    multitask::KernelHandle::InetSocket(socket) => {
                        netd_refs::release(socket.token_id());
                    }
                    multitask::KernelHandle::RemoteVfs(remote) => {
                        let id = remote.remote_id();
                        let known_epoch = remote.durable_epoch();
                        let is_render = crate::user::sysops::render_node::is_render_handle(&remote);
                        let is_inotify = remote.kind() == multitask::RemoteVfsHandleKind::Inotify;
                        let (res, reap) = retire_remote_vfs_inner(
                            id,
                            known_epoch,
                            is_render,
                            is_inotify,
                            mode,
                            Some(multitask::KernelHandle::RemoteVfs(remote)),
                            reap_now,
                        );
                        if first_result.is_ok() && res.is_err() {
                            first_result = res;
                        }
                        need_render_reap |= reap;
                    }
                    multitask::KernelHandle::Device(device)
                        if device.device_id() == kernel_object::api::device::DeviceId::Input =>
                    {
                        if super::super::broker_ops::waitset_broker_ops::release_input_open_description(
                            device.token_id(),
                        ) == Ok(true)
                        {
                            purge_kernel_epoll_object(WAITSET_PROVIDER_INPUTD, device.token_id());
                        }
                    }
                    multitask::KernelHandle::Console(console) => {
                        // `HandleTable::close*` already decremented the console
                        // open-description refcount; only purge epoll on final ref.
                        closed_consoles.push(console);
                    }
                    _ => {}
                }
            }
            RetireItem::Ref(handle_ref) => match handle_ref {
                ServiceHandleRef::Socket(token) => {
                    netd_refs::release(token);
                }
                ServiceHandleRef::RemoteVfs(remote_id) => {
                    let (res, reap) = retire_remote_vfs_inner(
                        remote_id, 0, false, false, mode, None, reap_now,
                    );
                    if first_result.is_ok() && res.is_err() {
                        first_result = res;
                    }
                    need_render_reap |= reap;
                }
                ServiceHandleRef::Epoll(epoll) => {
                    let drained = super::local_fd::settle_release_effects(
                        epoll.release_descriptor_reference_effects(),
                    );
                    debug_assert!(drained.is_empty(), "epoll release must not drain passed handles");
                }
                ServiceHandleRef::Input(token) => {
                    if super::super::broker_ops::waitset_broker_ops::release_input_open_description(
                        token,
                    ) == Ok(true)
                    {
                        purge_kernel_epoll_object(WAITSET_PROVIDER_INPUTD, token);
                    }
                }
                ServiceHandleRef::Pipe(pipe) => {
                    let drained = super::local_fd::settle_release_effects(
                        pipe.release_descriptor_reference_effects(),
                    );
                    debug_assert!(drained.is_empty(), "pipe release must not drain passed handles");
                }
                ServiceHandleRef::EventFd(eventfd) => {
                    let drained = super::local_fd::settle_release_effects(
                        eventfd.release_descriptor_reference_effects(),
                    );
                    debug_assert!(
                        drained.is_empty(),
                        "eventfd release must not drain passed handles"
                    );
                }
                ServiceHandleRef::SyncFile(fence) => {
                    let drained = super::local_fd::settle_release_effects(
                        fence.release_descriptor_reference_effects(),
                    );
                    debug_assert!(
                        drained.is_empty(),
                        "sync_file release must not drain passed handles"
                    );
                }
                ServiceHandleRef::TimerFd(timerfd) => {
                    let drained = super::local_fd::settle_release_effects(
                        timerfd.release_descriptor_reference_effects(),
                    );
                    debug_assert!(
                        drained.is_empty(),
                        "timerfd release must not drain passed handles"
                    );
                }
                ServiceHandleRef::UnixSocket(sock) => {
                    let drained = super::local_fd::settle_release_effects(
                        sock.release_descriptor_reference_effects(),
                    );
                    for passed in drained.iter() {
                        worklist.push(RetireItem::Handle(passed.handle().clone()));
                    }
                    drop(drained);
                }
            },
        }
    }
    if !closed_consoles.is_empty() {
        purge_closed_console_handles(closed_consoles, true);
    }
    if need_render_reap {
        crate::user::sysops::render_node::reap_closed();
    }
    first_result
}

pub fn release_closed_handles(handles: impl IntoIterator<Item = multitask::KernelHandle>) {
    let _ = retire_descriptor_handles(handles, CloseMode::Deferred);
}

pub fn release_closed_handle_report(report: kernel_ps::user::handles::HandleReleaseReport) {
    let kernel_ps::user::handles::HandleReleaseReport {
        closed,
        final_consoles,
    } = report;
    if !closed.is_empty() {
        let worklist: Vec<RetireItem> = closed
            .into_iter()
            .filter(|handle| !matches!(handle, multitask::KernelHandle::Console(_)))
            .map(RetireItem::Handle)
            .collect();
        if !worklist.is_empty() {
            let _ = retire_worklist(worklist, CloseMode::Deferred);
        }
    }
    for token in final_consoles {
        purge_kernel_epoll_object(WAITSET_PROVIDER_SESSIOND, token);
    }
}

pub fn release_all_service_handle_refs(process_id: u64) {
    // vfsd drops this process's POSIX locks from the lifecycle exit event; only
    // the kernel-side "may hold locks" mark must not outlive the pid.
    super::super::file_lock_ops::forget_process(process_id);
    // Callers have already sealed the process as exiting, which revokes its
    // visibility; the teardown accessor is the one path that still reaches the
    // handle table, so every open-description reference is released exactly
    // once here instead of leaking with the process object.
    let (report, deferred) = multitask::with_process_state_for_teardown_mut(process_id, |state| {
        let report = state.handles_mut().close_all_with_report();
        let deferred = state.take_deferred_fork_handle_drops();
        (report, deferred)
    })
    .unwrap_or_else(|| {
        (
            kernel_ps::user::handles::HandleReleaseReport {
                closed: Vec::new(),
                final_consoles: Vec::new(),
            },
            Vec::new(),
        )
    });
    // Derive provider releases from the exact handles removed under the
    // process-state mutation. A pre-close snapshot races dup/close/fd reuse
    // and can release the wrong service object or leak the one actually
    // removed during exit.
    release_closed_handle_report(report);
    if !deferred.is_empty() {
        release_closed_handles(deferred);
    }
}

pub fn purge_closed_console_handles(handles: Vec<multitask::ConsoleHandle>, _bounded: bool) {
    let mut descriptions = BTreeMap::new();
    for handle in handles {
        descriptions.insert(handle.token_id(), handle);
    }
    for (token, handle) in descriptions {
        if !handle.is_last_reference() {
            continue;
        }
        purge_kernel_epoll_object(WAITSET_PROVIDER_SESSIOND, token);
    }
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
    if is_inotify || super::super::kernel_vfs::inotify::has_instances() {
        let epoch = if meta.durable_epoch != 0 {
            meta.durable_epoch
        } else {
            known_epoch
        };
        super::super::kernel_vfs::inotify::remove_instance(epoch, remote_id);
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

fn retire_remote_vfs_inner(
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

pub fn release_service_handle_refs(refs: &[ServiceHandleRef]) {
    let _ = retire_service_handle_refs(refs, CloseMode::Deferred);
}

pub fn release_service_handle_refs_bounded(refs: &[ServiceHandleRef]) {
    let _ = retire_service_handle_refs(refs, CloseMode::Deferred);
}

pub fn service_handle_ref_for_handle(handle: &multitask::KernelHandle) -> Option<ServiceHandleRef> {
    match handle {
        multitask::KernelHandle::InetSocket(socket) => {
            Some(ServiceHandleRef::Socket(socket.token_id()))
        }
        multitask::KernelHandle::RemoteVfs(remote) => {
            Some(ServiceHandleRef::RemoteVfs(remote.remote_id()))
        }
        multitask::KernelHandle::Epoll(epoll) => Some(ServiceHandleRef::Epoll(epoll.clone())),
        multitask::KernelHandle::Pipe(pipe) => Some(ServiceHandleRef::Pipe(pipe.clone())),
        multitask::KernelHandle::EventFd(eventfd) => {
            Some(ServiceHandleRef::EventFd(eventfd.clone()))
        }
        multitask::KernelHandle::SyncFile(fence) => Some(ServiceHandleRef::SyncFile(fence.clone())),
        multitask::KernelHandle::TimerFd(timerfd) => {
            Some(ServiceHandleRef::TimerFd(timerfd.clone()))
        }
        multitask::KernelHandle::UnixSocket(sock) => {
            Some(ServiceHandleRef::UnixSocket(sock.clone()))
        }
        multitask::KernelHandle::Device(device)
            if device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            Some(ServiceHandleRef::Input(device.token_id()))
        }
        _ => None,
    }
}

pub(super) fn acquire_descriptor_ref_for_handle(
    handle: &multitask::KernelHandle,
) -> Result<(), i64> {
    if let Some(acquired) = handle.try_acquire_local_descriptor_ref() {
        return acquired.then_some(()).ok_or(LINUX_EBADF);
    }
    match handle {
        multitask::KernelHandle::InetSocket(socket) => netd_refs::acquire(socket.token_id()),
        multitask::KernelHandle::RemoteVfs(remote) => {
            acquire_remote_vfs_descriptor_ref(remote.remote_id())
        }
        multitask::KernelHandle::Device(device)
            if device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            super::super::broker_ops::waitset_broker_ops::acquire_input_open_description(
                device.token_id(),
            )
        }
        multitask::KernelHandle::Console(console) => console
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        _ => Err(LINUX_EPERM),
    }
}

pub fn acquire_service_handle_ref(handle_ref: &ServiceHandleRef) -> Result<(), i64> {
    match handle_ref {
        ServiceHandleRef::Socket(token) => {
            netd_refs::acquire(*token)
        }
        ServiceHandleRef::RemoteVfs(remote_id) => acquire_remote_vfs_descriptor_ref(*remote_id),
        ServiceHandleRef::Epoll(epoll) => epoll
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::Input(token) => {
            super::super::broker_ops::waitset_broker_ops::acquire_input_open_description(*token)
        }
        ServiceHandleRef::Pipe(pipe) => pipe
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::EventFd(eventfd) => eventfd
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::SyncFile(fence) => fence
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::TimerFd(timerfd) => timerfd
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
        ServiceHandleRef::UnixSocket(sock) => sock
            .try_acquire_descriptor_reference()
            .then_some(())
            .ok_or(LINUX_EBADF),
    }
}

fn call_netd_socket_payload(snapshot: &super::vfs_meta::SocketSnapshot, fd: u64, op: u16, payload: &[u8]) -> Result<u64, i64> {
    let token = snapshot.token();
    let status_flags = snapshot.status_flags;
    if payload.len() > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    let timeout = (status_flags & linux_abi::O_NONBLOCK != 0)
        .then_some(super::vfs_meta::netd_nonblocking_stream_reply_limit_ms());
    let class = timeout.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| super::ipc_helpers::deadline::netd_timeout_class(op));
    let mut request: NetdStagedRequest<512> = new_netd_socket_staged_request(
        op, token, super::vfs_meta::netd_deadline_after_class(class, timeout),
    );
    request.arg0 = fd;
    request.status_flags = status_flags;
    populate_writev_socket_payload(&mut request, snapshot, payload)?;
    let response = if status_flags & linux_abi::O_NONBLOCK != 0 {
        // Transport `ETIMEDOUT` is an Unknown outcome, never `EAGAIN`: netd
        // still runs the queued write, so a retry would duplicate bytes.
        call_netd_staged_request_with_timeout(&mut request, super::vfs_meta::netd_nonblocking_stream_reply_limit_ms())?
    } else {
        call_netd_staged_request(&mut request)?
    };
    if response.value > payload.len() as u64 { return Err(LINUX_EIO); }
    Ok(response.value)
}

fn socket_read_with_length(len: u64, read: impl FnOnce() -> u64) -> u64 {
    if len == 0 { 0 } else { read() }
}

pub fn syscall_linux_inotify_init() -> u64 {
    syscall_linux_inotify_init1(0)
}

pub fn syscall_linux_inotify_init1(flags: u64) -> u64 {
    linux_result((|| {
        if flags & !(linux_abi::IN_NONBLOCK | linux_abi::IN_CLOEXEC) != 0 {
            return Err(LINUX_EINVAL);
        }
        let mut request = new_vfs_request(VFS_IPC_OP_INOTIFY_INIT);
        request.arg0 = flags;
        request.arg3 = mint_service_object_id();
        let (response, epoch) = call_remote_vfs_open_and_check(&request, request.arg3)?;
        let open_flags = linux_abi::O_RDONLY | (flags & (linux_abi::O_NONBLOCK | linux_abi::O_CLOEXEC));
        install_remote_vfs_response(response, request.arg3, open_flags, false, epoch)
    })())
}

fn current_inotify_handle(fd: u64) -> LinuxResult<multitask::RemoteVfsHandle> {
    let Some(remote) = current_remote_vfs_handle(fd) else {
        return Err(if current_fd_exists(fd) { LINUX_EINVAL } else { LINUX_EBADF });
    };
    if remote.kind() != multitask::RemoteVfsHandleKind::Inotify {
        return Err(LINUX_EINVAL);
    }
    Ok(remote)
}

pub fn syscall_linux_inotify_add_watch(fd: u64, pathname: u64, mask: u64) -> u64 {
    linux_result((|| {
        let remote = current_inotify_handle(fd)?;
        let mask_u32 = mask as u32;
        if (mask_u32 & (linux_abi::IN_MASK_ADD | linux_abi::IN_MASK_CREATE))
            == (linux_abi::IN_MASK_ADD | linux_abi::IN_MASK_CREATE)
        {
            return Err(LINUX_EINVAL);
        }
        let allowed = linux_abi::IN_ALL_EVENTS
            | linux_abi::IN_UNMOUNT
            | linux_abi::IN_Q_OVERFLOW
            | linux_abi::IN_IGNORED
            | linux_abi::IN_ONLYDIR
            | linux_abi::IN_DONT_FOLLOW
            | linux_abi::IN_EXCL_UNLINK
            | linux_abi::IN_MASK_CREATE
            | linux_abi::IN_MASK_ADD
            | linux_abi::IN_ISDIR
            | linux_abi::IN_ONESHOT;
        if mask_u32 & !allowed != 0 || mask_u32 & linux_abi::IN_ALL_EVENTS == 0 {
            return Err(LINUX_EINVAL);
        }
        let path = copy_current_user_path(pathname, VFS_IPC_PATH_CAPACITY)?;
        let epoch = remote.durable_epoch();
        if let Some(local) = super::super::kernel_vfs::try_inotify_add_watch(
            epoch,
            remote.remote_id(),
            i64::from(linux_abi::AT_FDCWD),
            &path,
            mask_u32,
        ) {
            return local.map(|wd| wd as u64);
        }
        let mut request = new_vfs_request(VFS_IPC_OP_INOTIFY_ADD_WATCH);
        request.fd = fd;
        request.remote_id = remote.remote_id();
        request.arg0 = u64::from(mask_u32);
        populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &path)?;
        Ok(call_vfs_checked(&request)?.value)
    })())
}

pub fn syscall_linux_inotify_rm_watch(fd: u64, wd: u64) -> u64 {
    linux_unit_result((|| {
        let remote = current_inotify_handle(fd)?;
        let wd_i32 = wd as u32 as i32;
        if wd_i32 <= 0 {
            return Err(LINUX_EINVAL);
        }
        if super::super::kernel_vfs::inotify::is_tmpfs_wd(wd_i32) {
            let epoch = remote.durable_epoch();
            return super::super::kernel_vfs::inotify::rm_watch(epoch, remote.remote_id(), wd_i32);
        }
        call_vfs_fd_status(VFS_IPC_OP_INOTIFY_RM_WATCH, fd, remote.remote_id(), |request| {
            request.arg0 = u64::from(wd_i32 as u32);
        })
    })())
}

pub(super) fn try_inotify_fionread(fd: u64, arg: u64) -> Option<u64> {
    let remote = current_remote_vfs_handle(fd)?;
    if remote.kind() != multitask::RemoteVfsHandleKind::Inotify {
        return None;
    }
    Some(linux_unit_result((|| {
        let epoch = remote.durable_epoch();
        let local_bytes = super::super::kernel_vfs::inotify::pending_bytes(epoch, remote.remote_id());
        let mut request = new_vfs_request(VFS_IPC_OP_FCNTL);
        request.fd = fd;
        request.remote_id = remote.remote_id();
        request.arg0 = linux_abi::FIONREAD;
        let remote_bytes = call_vfs_checked(&request)?.value as usize;
        let bytes = local_bytes.saturating_add(remote_bytes).min(i32::MAX as usize) as i32;
        write_user_bytes_as(arg, &bytes.to_le_bytes())
    })()))
}

struct WaitsetWaitersGuard(u64);

impl Drop for WaitsetWaitersGuard {
    fn drop(&mut self) {
        super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(self.0);
    }
}

fn read_inotify_vfs(
    fd: u64,
    remote_id: u64,
    epoch: u64,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    read_inotify_vfs_pinned(fd, remote_id, epoch, user_ptr, user_len)
}

fn read_inotify_vfs_pinned(
    fd: u64,
    remote_id: u64,
    epoch: u64,
    user_ptr: u64,
    user_len: u64,
) -> LinuxResult<u64> {
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len < core::mem::size_of::<linux_abi::LinuxInotifyEventHeader>() {
        return Err(LINUX_EINVAL);
    }
    validate_user_write_as(user_ptr, user_len)?;
    let chunk_len = user_len.min(VFS_IPC_PAYLOAD_CAPACITY);
    let issue_read = || -> LinuxResult<VfsServiceResponse> {
        let mut request = new_vfs_request(VFS_IPC_OP_READ);
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg1 = chunk_len as u64;
        call_vfs_ipc_request(&request)
    };
    let copy_events = |response: &VfsServiceResponse| -> LinuxResult<u64> {
        let count = response.payload_len as usize;
        if count == 0 || count > chunk_len || count > response.payload.len() {
            return Err(LINUX_EINVAL);
        }
        write_user_bytes_as(user_ptr, &response.payload[..count])?;
        Ok(count as u64)
    };
    let mut local_buf = [0_u8; 512];
    let local_cap = user_len.min(local_buf.len());
    loop {
        if let Some(count) = super::super::kernel_vfs::inotify::drain_events(
            epoch,
            remote_id,
            &mut local_buf[..local_cap],
        )? {
            write_user_bytes_as(user_ptr, &local_buf[..count])?;
            return Ok(count as u64);
        }
        let response = issue_read()?;
        match check_ipc_status(response.status) {
            Ok(()) => return copy_events(&response),
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        let status_flags = current_fd_status_flags(fd).ok_or(LINUX_EBADF)?;
        if status_flags & linux_abi::O_NONBLOCK != 0 {
            return Err(LINUX_EAGAIN);
        }
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
        let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let observation = [super::super::broker_ops::waitset_broker_ops::ProviderObservation {
            provider: rustos_user_abi::syscall::WAITSET_PROVIDER_VFSD,
            object_id: remote_id,
            generation: response.aux.max(1),
        }];
        super::super::broker_ops::waitset_broker_ops::register_waitset_waiters(
            task_id,
            process_id,
            &observation,
        )?;
        let waiters = WaitsetWaitersGuard(task_id);
        let inotify_waiters = super::super::kernel_vfs::inotify::WaiterGuard::register_vfsd_ids(
            task_id,
            epoch,
            core::iter::once(remote_id),
        );
        if super::super::kernel_vfs::inotify::pending_bytes(epoch, remote_id) > 0 {
            continue;
        }
        let second = issue_read()?;
        match check_ipc_status(second.status) {
            Ok(()) => return copy_events(&second),
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        if second.aux.max(1) != observation[0].generation
            || super::super::kernel_vfs::inotify::pending_bytes(epoch, remote_id) > 0
        {
            continue;
        }
        if !multitask::arm_block_current_task() {
            drop(inotify_waiters);
            drop(waiters);
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if !super::super::broker_ops::waitset_broker_ops::waitset_waiters_match(
            task_id,
            process_id,
            &observation,
        ) || !inotify_waiters.still_matches()
        {
            drop(inotify_waiters);
            drop(waiters);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if super::poll_epoll::has_unmasked_pending_signal() {
            drop(waiters);
            let _ = multitask::cancel_block_current_task();
            if current_wait_interrupted() {
                return Err(LINUX_EINTR);
            }
            continue;
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) | Some(false) => {}
            None => return Err(LINUX_EINVAL),
        }
        drop(waiters);
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
    }
}

pub(crate) struct Win32DirNotifyPollResult {
    pub remote_id: u64,
    pub ready: bool,
    pub overflowed: bool,
    pub payload: Vec<u8>,
}

fn issue_win32_dir_notify_poll(
    fd: u64,
    remote_id: u64,
    filter: u32,
    watch_tree: bool,
    drain: bool,
    max_payload: usize,
) -> Result<VfsServiceResponse, i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = u64::from(filter);
    request.arg1 = u64::from(watch_tree);
    request.arg2 = u64::from(drain);
    request.arg3 = max_payload.min(VFS_IPC_PAYLOAD_CAPACITY) as u64;
    call_vfs_ipc_request(&request)
}

pub(crate) fn kernel_vfs_local_dir_path(fd: u64) -> Result<Option<String>, i64> {
    let kv = multitask::with_current_user_process_state(|_, _, st| {
        let entry = st.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::KernelVfs(kv) => Some(kv.clone()),
            _ => None,
        }
    })
    .flatten();
    let Some(kv) = kv else {
        return Ok(None);
    };
    let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
        .ok_or(LINUX_EBADF)?;
    if desc.kind() != multitask::RemoteVfsHandleKind::Directory {
        return Err(LINUX_ENOTDIR);
    }
    Ok(Some(String::from(desc.path())))
}

pub(crate) fn kernel_vfs_win32_dir_notify_poll(
    fd: u64,
    filter: u32,
    watch_tree: bool,
    drain: bool,
    max_payload: usize,
) -> Result<Win32DirNotifyPollResult, i64> {
    let Some(remote) = current_remote_vfs_handle(fd) else {
        return Err(if current_fd_exists(fd) { LINUX_ENOTDIR } else { LINUX_EBADF });
    };
    if remote.kind() != multitask::RemoteVfsHandleKind::Directory {
        return Err(LINUX_ENOTDIR);
    }
    let remote_id = remote.remote_id();
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    let response = issue_win32_dir_notify_poll(fd, remote_id, filter, watch_tree, drain, max_payload)?;
    match check_ipc_status(response.status) {
        Ok(()) => {
            let count = (response.payload_len as usize).min(response.payload.len());
            Ok(Win32DirNotifyPollResult {
                remote_id,
                ready: true,
                overflowed: response.value != 0,
                payload: response.payload[..count].to_vec(),
            })
        }
        Err(LINUX_EAGAIN) => Ok(Win32DirNotifyPollResult {
            remote_id,
            ready: false,
            overflowed: false,
            payload: Vec::new(),
        }),
        Err(errno) => Err(errno),
    }
}

pub(crate) fn kernel_vfs_win32_dir_notify_wait(
    fd: u64,
    filter: u32,
    watch_tree: bool,
    max_payload: usize,
) -> Result<Win32DirNotifyPollResult, i64> {
    let Some(remote) = current_remote_vfs_handle(fd) else {
        return Err(if current_fd_exists(fd) { LINUX_ENOTDIR } else { LINUX_EBADF });
    };
    if remote.kind() != multitask::RemoteVfsHandleKind::Directory {
        return Err(LINUX_ENOTDIR);
    }
    let remote_id = remote.remote_id();
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    loop {
        let response =
            issue_win32_dir_notify_poll(fd, remote_id, filter, watch_tree, true, max_payload)?;
        match check_ipc_status(response.status) {
            Ok(()) => {
                let count = (response.payload_len as usize).min(response.payload.len());
                return Ok(Win32DirNotifyPollResult {
                    remote_id,
                    ready: true,
                    overflowed: response.value != 0,
                    payload: response.payload[..count].to_vec(),
                });
            }
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let observation = [super::super::broker_ops::waitset_broker_ops::ProviderObservation {
            provider: rustos_user_abi::syscall::WAITSET_PROVIDER_VFSD,
            object_id: remote_id,
            generation: response.aux.max(1),
        }];
        super::super::broker_ops::waitset_broker_ops::register_waitset_waiters(
            task_id,
            process_id,
            &observation,
        )?;
        let waiters = WaitsetWaitersGuard(task_id);
        let second =
            issue_win32_dir_notify_poll(fd, remote_id, filter, watch_tree, true, max_payload)?;
        match check_ipc_status(second.status) {
            Ok(()) => {
                let count = (second.payload_len as usize).min(second.payload.len());
                return Ok(Win32DirNotifyPollResult {
                    remote_id,
                    ready: true,
                    overflowed: second.value != 0,
                    payload: second.payload[..count].to_vec(),
                });
            }
            Err(LINUX_EAGAIN) => {}
            Err(errno) => return Err(errno),
        }
        if second.aux.max(1) != observation[0].generation {
            continue;
        }
        if !multitask::arm_block_current_task() {
            drop(waiters);
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if !super::super::broker_ops::waitset_broker_ops::waitset_waiters_match(
            task_id,
            process_id,
            &observation,
        ) {
            drop(waiters);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) | Some(false) => {}
            None => return Err(LINUX_EINVAL),
        }
        drop(waiters);
    }
}

fn populate_writev_socket_payload<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    snapshot: &super::vfs_meta::SocketSnapshot,
    payload: &[u8],
) -> Result<(), i64> {
    if snapshot.is_datagram() {
        let needed = rustos_user_abi::syscall::netd_message::HEADER_SIZE
            .checked_add(payload.len())
            .ok_or(LINUX_EMSGSIZE)?;
        let dst = request.payload_mut(needed)?;
        request.payload_len =
            rustos_user_abi::syscall::netd_message::encode(dst, payload, &[], 0, &[])
                .ok_or(LINUX_EMSGSIZE)? as u32;
    } else {
        request.write_payload(payload).map_err(|_| LINUX_EMSGSIZE)?;
    }
    Ok(())
}

#[cfg(test)]
mod datagram_regression_tests {
    use super::*;
    use rustos_user_abi::syscall::netd_message;

    #[test]
    fn nonblocking_stream_write_waits_the_state_mutation_lease_not_the_100ms_rail() {
        // A lost reply of a byte-moving call is Unknown (ETIMEDOUT). The
        // nonblocking rail must therefore not be shorter than the blocking
        // lease, and the call class must be the state-mutation class.
        assert_eq!(
            super::super::vfs_meta::netd_nonblocking_stream_reply_limit_ms(),
            rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS
        );
        assert!(matches!(
            super::super::ipc_helpers::deadline::netd_timeout_class(
                SYSCALL_OFFLOAD_OP_LINUX_SENDTO
            ),
            ipc_ops::ServiceIpcClass::StateMutation
        ));
    }

    #[test]
    fn zero_length_read_does_not_dispatch_or_consume_a_queued_packet() {
        let mut queued = true;
        assert_eq!(socket_read_with_length(0, || { queued = false; 9 }), 0);
        assert!(queued);
        assert_eq!(socket_read_with_length(1, || { queued = false; 1 }), 1);
        assert!(!queued);
    }

    #[test]
    fn writev_data_cannot_inject_a_datagram_envelope_and_empty_payloads_are_messages() {
        let snapshot = super::super::vfs_meta::SocketSnapshot {
            handle: multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(9, linux_abi::AF_INET, linux_abi::SOCK_DGRAM, 17)), status_flags: 0,
        };
        let mut injected = [0; 64];
        let len = netd_message::encode(&mut injected, b"query", &[], 0, &[7; 16]).unwrap();
        for payload in [&injected[..len], &b""[..]] {
            let mut request: NetdStagedRequest<512> = NetdStagedRequest::new_with_stamp(
                SYSCALL_OFFLOAD_OP_LINUX_SENDTO,
                CallerStamp::default(),
            );
            populate_writev_socket_payload(&mut request, &snapshot, payload).unwrap();
            let wire = request.sync_wire_bytes().unwrap();
            let message = netd_message::decode(&wire[NETD_IPC_REQUEST_HEADER_SIZE..]).unwrap();
            assert_eq!(message.data, payload);
            assert!(message.address.is_empty());
        }
    }

    #[test]
    fn close_range_bounds_reject_inverted_and_unshare_without_u64_max_overflow() {
        assert_eq!(validate_close_range(0, u64::MAX, 0), Ok(false));
        assert_eq!(
            validate_close_range(3, u64::MAX, linux_abi::CLOSE_RANGE_CLOEXEC),
            Ok(true)
        );
        assert_eq!(validate_close_range(5, 4, 0), Err(LINUX_EINVAL));
        assert_eq!(
            validate_close_range(0, 10, linux_abi::CLOSE_RANGE_UNSHARE),
            Err(LINUX_EINVAL)
        );
        assert_eq!(validate_close_range(0, 10, 1 << 30), Err(LINUX_EINVAL));
        assert!((3..=u64::MAX).contains(&3));
        assert!((3..=u64::MAX).contains(&u64::MAX));
        assert!(!(3..=u64::MAX).contains(&2));
    }

    #[test]
    fn fcntl_dupfd_min_rejects_negative_and_out_of_range_bounds() {
        assert_eq!(validate_fcntl_dupfd_min(0), Ok(0));
        assert_eq!(
            validate_fcntl_dupfd_min(multitask::MAX_DYNAMIC_FD),
            Ok(multitask::MAX_DYNAMIC_FD)
        );
        assert_eq!(
            validate_fcntl_dupfd_min(multitask::MAX_DYNAMIC_FD + 1),
            Err(LINUX_EINVAL)
        );
        assert_eq!(
            validate_fcntl_dupfd_min((-1_i32 as u32) as u64),
            Err(LINUX_EINVAL)
        );
        assert_eq!(validate_fcntl_dupfd_min((-1_i64) as u64), Err(LINUX_EINVAL));
    }

    #[test]
    fn pinned_remote_vfs_fd_selects_dirfd_for_all_at_path_ops() {
        let mut req = VfsIpcRequest {
            dirfd: 11,
            fd: 22,
            remote_id: 99,
            ..VfsIpcRequest::default()
        };
        for op in [
            VFS_IPC_OP_OPENAT,
            VFS_IPC_OP_STATX,
            VFS_IPC_OP_NEWFSTATAT,
            VFS_IPC_OP_READLINKAT,
            VFS_IPC_OP_ACCESS,
            VFS_IPC_OP_CHDIR,
            VFS_IPC_OP_MKDIR,
            VFS_IPC_OP_UNLINKAT,
            VFS_IPC_OP_RENAMEAT2,
            VFS_IPC_OP_SYMLINKAT,
            VFS_IPC_OP_MKNOD,
            VFS_IPC_OP_CHMOD,
            VFS_IPC_OP_CHOWN,
        ] {
            req.op = op;
            assert_eq!(pinned_remote_vfs_fd(&req), 11, "op={op}");
        }
        req.op = VFS_IPC_OP_SET_ATTRS;
        req.path_len = 0;
        assert_eq!(pinned_remote_vfs_fd(&req), 22);
        req.path_len = 4;
        assert_eq!(pinned_remote_vfs_fd(&req), 11);

        req.op = VFS_IPC_OP_LINKAT;
        req.flags = 0;
        assert_eq!(pinned_remote_vfs_fd(&req), 11);
        req.flags = VFS_LINKAT_FLAG_SOURCE_DESCRIPTION;
        assert_eq!(pinned_remote_vfs_fd(&req), 22);

        req.op = VFS_IPC_OP_FCNTL;
        assert_eq!(pinned_remote_vfs_fd(&req), 22);
    }

    #[test]
    fn vectored_io_validation_enforces_rights_and_non_seekable_espipe() {
        let sock = multitask::KernelHandle::InetSocket(multitask::InetSocketHandle::from_token(
            5,
            linux_abi::AF_INET,
            linux_abi::SOCK_STREAM,
            6,
        ));
        let sock_rights = sock.default_rights(0);
        assert_eq!(validate_handle_entry_for_io(&sock, sock_rights, false, false), Ok(()));
        assert_eq!(validate_handle_entry_for_io(&sock, sock_rights, true, false), Ok(()));
        assert_eq!(
            validate_handle_entry_for_io(&sock, sock_rights, false, true),
            Err(LINUX_ESPIPE)
        );
        assert_eq!(
            validate_handle_entry_for_io(&sock, sock_rights, true, true),
            Err(LINUX_ESPIPE)
        );

        let epoll = multitask::KernelHandle::Epoll(multitask::EpollHandle::new());
        let epoll_rights = epoll.default_rights(0);
        assert_eq!(
            validate_handle_entry_for_io(&epoll, epoll_rights, false, false),
            Err(LINUX_EBADF)
        );
        assert_eq!(
            validate_handle_entry_for_io(&epoll, epoll_rights, false, true),
            Err(LINUX_ESPIPE)
        );

        let inotify = multitask::KernelHandle::RemoteVfs(
            multitask::RemoteVfsHandle::new(
                10,
                multitask::RemoteVfsHandleKind::Inotify,
                alloc::string::String::from("anon_inode:inotify"),
                0,
                0,
            )
            .unwrap(),
        );
        let inotify_rights = inotify.default_rights(0);
        assert_eq!(
            validate_handle_entry_for_io(&inotify, inotify_rights, false, false),
            Ok(())
        );
        assert_eq!(
            validate_handle_entry_for_io(&inotify, inotify_rights, false, true),
            Err(LINUX_ESPIPE)
        );
        assert_eq!(
            validate_handle_entry_for_io(&inotify, inotify_rights, true, false),
            Err(LINUX_EBADF)
        );

        let opath = multitask::KernelHandle::RemoteVfs(
            multitask::RemoteVfsHandle::new(
                11,
                multitask::RemoteVfsHandleKind::File,
                alloc::string::String::from("/partitions/C/f"),
                0,
                0,
            )
            .unwrap(),
        );
        let opath_rights = opath.default_rights(linux_abi::O_PATH);
        assert_eq!(
            validate_handle_entry_for_io(&opath, opath_rights, false, false),
            Err(LINUX_EBADF)
        );
        assert_eq!(
            validate_handle_entry_for_io(&opath, opath_rights, true, true),
            Err(LINUX_EBADF)
        );
    }

    #[test]
    fn syncfs_uses_fdget_not_raw_path_only_admission() {
        assert_eq!(validate_syncfs_descriptor(None), Err(LINUX_EBADF));
        assert_eq!(validate_syncfs_descriptor(Some(linux_abi::O_PATH)), Err(LINUX_EBADF));
        assert_eq!(validate_syncfs_descriptor(Some(linux_abi::O_PATH | linux_abi::O_NONBLOCK)), Err(LINUX_EBADF));
        for mode in [linux_abi::O_RDONLY, linux_abi::O_WRONLY, linux_abi::O_RDWR] {
            assert_eq!(validate_syncfs_descriptor(Some(mode)), Ok(()));
        }
    }

    #[test]
    fn iovecs_total_len_rejects_isize_overflow() {
        let ok = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 1024 },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 0 },
        ];
        assert_eq!(iovecs_total_len(&ok), Ok(1024));
        let overflow = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: isize::MAX as u64 },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 1 },
        ];
        assert_eq!(iovecs_total_len(&overflow), Err(LINUX_EINVAL));
    }
}

fn read_socket_writev_payload(iov_ptr: u64, iovcnt: u64, datagram: bool) -> Result<Vec<u8>, i64> {
    if iovcnt == 0 { return Ok(Vec::new()); }
    let iovecs = super::vfs_meta::read_current_iovecs_payload(iov_ptr, iovcnt)?;
    let total = iovecs_total_len(&iovecs)?;
    let capacity = NETD_IPC_PAYLOAD_CAPACITY - if datagram {
        rustos_user_abi::syscall::netd_message::HEADER_SIZE
    } else { 0 };
    if datagram && total > capacity { return Err(LINUX_EMSGSIZE); }
    // Streams may return a bounded prefix; datagrams are never split.
    let mut payload = Vec::with_capacity(total.min(capacity));
    for iov in iovecs {
        let len = (iov.iov_len as usize).min(capacity - payload.len());
        if len != 0 {
            let start = payload.len();
            payload.resize(start + len, 0);
            read_user_bytes_as(iov.iov_base, &mut payload[start..])?;
        }
        if payload.len() == capacity { break; }
    }
    Ok(payload)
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
// RING3-MIGRATION-REFERENCE END: vfsd/netd fd-usercopy substrate exception.
