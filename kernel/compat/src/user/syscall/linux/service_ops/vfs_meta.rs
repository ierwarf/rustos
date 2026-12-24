use super::*;
use rustos_user_abi::syscall::{
    VFS_IPC_OP_RENAMEAT2, VFS_IPC_OP_STATFS, VFS_IPC_OP_SYMLINKAT,
};

mod inet_datagram;
pub fn syscall_linux_vfs_lseek(fd: u64, offset: i64, whence: u64) -> u64 {
    linux_result((|| {
        use multitask::KernelHandle;
        let (handle, _, flags) = super::vfs_socket::current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
        if flags & linux_abi::O_PATH != 0 {
            return Err(LINUX_EBADF);
        }
        let remote = match handle {
            KernelHandle::Memfd(mut memfd) => {
                let whence = match whence {
                    linux_abi::SEEK_SET => multitask::FileHandleSeekWhence::Start,
                    linux_abi::SEEK_CUR => multitask::FileHandleSeekWhence::Current,
                    linux_abi::SEEK_END => multitask::FileHandleSeekWhence::End,
                    _ => return Err(LINUX_EINVAL),
                };
                return memfd.seek(offset, whence).map_err(|_| LINUX_EINVAL);
            }
            KernelHandle::Pipe(_) | KernelHandle::EventFd(_) | KernelHandle::TimerFd(_) | KernelHandle::SyncFile(_)
            | KernelHandle::UnixSocket(_) | KernelHandle::InetSocket(_) => return Err(LINUX_ESPIPE),
            KernelHandle::KernelVfs(kv) => {
                let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                    .ok_or(LINUX_EBADF)?;
                return desc.lseek(offset, whence);
            }
            KernelHandle::DeviceBuffer(buffer) => {
                let target = match whence {
                    linux_abi::SEEK_SET => offset,
                    linux_abi::SEEK_END => (buffer.len() as i64).checked_add(offset).ok_or(LINUX_EINVAL)?,
                    _ => return Err(LINUX_EINVAL),
                };
                if target < 0 {
                    return Err(LINUX_EINVAL);
                }
                return Ok(target as u64);
            }
            KernelHandle::VirtgpuPrime(prime) => {
                let target = match whence {
                    linux_abi::SEEK_SET => offset,
                    linux_abi::SEEK_END => (prime.size_bytes() as i64)
                        .checked_add(offset)
                        .ok_or(LINUX_EINVAL)?,
                    _ => return Err(LINUX_EINVAL),
                };
                if target < 0 {
                    return Err(LINUX_EINVAL);
                }
                return Ok(target as u64);
            }
            KernelHandle::RemoteVfs(remote) => remote,
            _ => return Err(LINUX_EBADF),
        };
        let _cursor = acquire_vfs_cursor_gate(remote.remote_id())?;
        let is_file = remote.kind() == multitask::RemoteVfsHandleKind::File;
        let positioned_dir = remote.uses_positioned_directory();
        let observed_epoch = if is_file || positioned_dir {
            ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD)
        } else {
            None
        };
        let local = (positioned_dir || (is_file && option_env!("RUSTOS_VFS_REMOTE_SEEK").is_none()))
            && remote.allows_local_seek(observed_epoch);
        if local {
            let fixed_base = match whence {
                linux_abi::SEEK_SET => Some(0),
                linux_abi::SEEK_END if option_env!("RUSTOS_VFS_QUERY_IMMUTABLE_EOF").is_none() => {
                    remote.immutable_seek_len(observed_epoch)
                }
                _ => None,
            };
            if fixed_base.is_some() || whence == linux_abi::SEEK_CUR {
                // Local in-memory cursor updates never block or issue `vfsd` IPC,
                // and `remote` already pins the Ring0 description Arc under `_cursor`.
                return remote.description().update_live_cursor(|current| {
                    checked_local_seek(fixed_base.unwrap_or(current), offset)
                });
            }
        }
        if is_file && local && whence == linux_abi::SEEK_END && remote.attr_cacheable()
            && super::vfs_attr_coherence::stable_stamp(
                super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
            )
                .is_some_and(|stamp| Some(stamp.provider_epoch) == observed_epoch)
        {
            // The coherent `fstat` reply carries the live length: a hit needs
            // no provider turn, and a miss refills the cache for later seeks.
            let bytes = remote_fstat_bytes(fd, &remote)?;
            let stat = decode_exact_payload::<linux_abi::LinuxStat>(&bytes, bytes.len() as u32)?;
            let len = u64::try_from(stat.st_size).map_err(|_| LINUX_EIO)?;
            if ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD) != observed_epoch {
                return Err(LINUX_EAGAIN);
            }
            return remote.description().update_live_cursor(|_| checked_local_seek(len, offset));
        }
        let query_end = is_file && local && whence == linux_abi::SEEK_END
            && option_env!("RUSTOS_VFS_DURABLE_SEEK_END").is_none();
        let mut request = new_vfs_request(VFS_IPC_OP_LSEEK);
        request.fd = fd;
        request.remote_id = remote.remote_id();
        request.arg0 = offset as u64;
        request.arg1 = whence;
        if is_file || positioned_dir {
            request.flags |= VFS_LSEEK_FLAG_SYNC_CURSOR;
            request.arg2 = remote.cursor();
        }
        if positioned_dir {
            request.flags |= rustos_user_abi::syscall::VFS_LSEEK_FLAG_QUERY_DIR;
        } else if query_end {
            request.flags |= rustos_user_abi::syscall::VFS_LSEEK_FLAG_QUERY_END;
        }
        let value = call_vfs_checked(&request)?.value;
        if (positioned_dir || query_end)
            && ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD) != observed_epoch
        {
            return Err(LINUX_EAGAIN);
        }
        if query_end || positioned_dir {
            if value > i64::MAX as u64 { return Err(LINUX_EIO); }
            return remote.description().update_live_cursor(|_| Ok(value));
        }
        if is_file {
            remote.set_synced_cursor(value, observed_epoch.unwrap_or(0));
        }
        Ok(value)
    })())
}

fn checked_local_seek(base: u64, offset: i64) -> LinuxResult<u64> {
    let next = i128::from(base) + i128::from(offset);
    if next < 0 {
        return Err(LINUX_EINVAL);
    }
    i64::try_from(next).map(|value| value as u64).map_err(|_| LINUX_EOVERFLOW)
}

/// The type already admitted by vfsd in OPENAT, not live metadata.
pub fn kernel_vfs_remote_kind(fd: u64) -> Option<multitask::RemoteVfsHandleKind> {
    multitask::with_current_user_process_state(|_, _, state| {
        match state.handles().get(fd) {
            Some(multitask::KernelHandle::RemoteVfs(remote)) => Some(remote.kind()),
            _ => None,
        }
    })
    .flatten()
}

pub fn kernel_vfs_is_directory(fd: u64) -> bool {
    if let Some(kind) = kernel_vfs_remote_kind(fd) {
        return kind == multitask::RemoteVfsHandleKind::Directory;
    }
    kernel_vfs_fstat(fd).is_ok_and(|stat| (stat.st_mode & 0o170_000) == 0o040_000)
}

pub fn kernel_vfs_fstat(fd: u64) -> Result<linux_abi::LinuxStat, i64> {
    if let Some(memfd) = current_memfd_handle(fd) {
        return Ok(super::anon_stat::memfd_stat(&memfd));
    }
    if let Some(multitask::KernelHandle::KernelVfs(kv)) = current_kernel_handle(fd) {
        let desc =
            super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv).ok_or(LINUX_EBADF)?;
        let meta = desc.meta()?;
        return Ok(super::super::kernel_vfs::types::build_linux_stat(&meta));
    }
    let remote = current_remote_vfs_handle(fd).ok_or(LINUX_EBADF)?;
    let mut request = new_vfs_request(VFS_IPC_OP_FSTAT);
    request.fd = fd;
    request.remote_id = remote.remote_id();
    let response = call_vfs_checked(&request)?;
    decode_exact_payload::<linux_abi::LinuxStat>(&response.payload, response.payload_len)
}

pub fn kernel_vfs_statx_path(path: &str) -> Result<linux_abi::LinuxStatx, i64> {
    let canonical = match super::super::kernel_vfs::lookup_meta(
        super::super::kernel_vfs::AT_FDCWD,
        path,
        true,
    ) {
        super::super::kernel_vfs::MetaLookupOutcome::Local(res) => {
            let (meta, _) = res?;
            let stat = super::super::kernel_vfs::types::build_linux_stat(&meta);
            let bytes = encode_linux_statx_from_stat(&stat);
            return decode_exact_payload::<linux_abi::LinuxStatx>(&bytes, bytes.len() as u32);
        }
        super::super::kernel_vfs::MetaLookupOutcome::ProcDelegate { .. } => {
            return Err(LINUX_ENOENT);
        }
        super::super::kernel_vfs::MetaLookupOutcome::Remote { canonical } => canonical,
    };
    let mut request = new_vfs_request(VFS_IPC_OP_STATX);
    proc_identity::attach_caller_exec_path(&mut request);
    request.arg1 = 0x7ff;
    populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &canonical)?;
    let response = call_vfs_checked(&request)?;
    decode_exact_payload::<linux_abi::LinuxStatx>(&response.payload, response.payload_len)
}

pub fn syscall_linux_vfs_fstat(fd: u64, stat_ptr: u64) -> u64 {
    if let Some(result) = super::local_fd::fstat(fd, stat_ptr) {
        return result;
    }
    if let Some(multitask::KernelHandle::Console(console)) = current_kernel_handle(fd) {
        return write_bootstrap_stat(stat_ptr, console.token_id(), 0);
    }
    if let Some(multitask::KernelHandle::DeviceBuffer(buffer)) = current_kernel_handle(fd) {
        return write_device_buffer_stat(stat_ptr, &buffer);
    }
    if let Some(multitask::KernelHandle::VirtgpuPrime(prime)) = current_kernel_handle(fd) {
        return write_virtgpu_prime_stat(stat_ptr, &prime);
    }
    if let Some(multitask::KernelHandle::KernelVfs(kv)) = current_kernel_handle(fd) {
        return linux_unit_result((|| {
            validate_user_write_as(stat_ptr, LINUX_STAT_SIZE)?;
            let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                .ok_or(LINUX_EBADF)?;
            let meta = desc.meta()?;
            let stat = super::super::kernel_vfs::types::build_linux_stat(&meta);
            write_user_bytes_as(stat_ptr, &encode_linux_stat_bytes(&stat))
        })());
    }
    linux_unit_result((|| {
        let remote = current_remote_vfs_handle(fd).ok_or(LINUX_EBADF)?;
        validate_user_write_as(stat_ptr, LINUX_STAT_SIZE)?;
        let stat = remote_fstat_bytes(fd, &remote)?;
        write_user_bytes_as(stat_ptr, &stat)
    })())
}

/// The provider's `fstat` reply for an open remote description, from the
/// description's attribute cache when the coherence stamp still matches.
pub(super) fn remote_fstat_bytes(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
) -> LinuxResult<[u8; LINUX_STAT_SIZE]> {
    let stamp = remote
        .attr_cacheable()
        .then(|| super::vfs_attr_coherence::stable_stamp(
            super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
        ))
        .flatten();
    if let Some(bytes) = stamp.and_then(|stamp| remote.description().cached_stat(stamp)) {
        return Ok(bytes);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_FSTAT);
    request.fd = fd;
    request.remote_id = remote.remote_id();
    let response = call_vfs_checked(&request)?;
    let payload_len = response.payload_len as usize;
    if payload_len != LINUX_STAT_SIZE || response.payload.len() < LINUX_STAT_SIZE {
        return Err(LINUX_EIO);
    }
    let mut bytes = [0_u8; LINUX_STAT_SIZE];
    bytes.copy_from_slice(&response.payload[..LINUX_STAT_SIZE]);
    // Stored under the stamp taken before the request: any mutation that
    // started since then has moved the generation and misses this entry.
    if let Some(stamp) = stamp {
        remote.description().store_stat(stamp, bytes);
    }
    Ok(bytes)
}

/// `ftruncate` on a descriptor without write access: `EINVAL` for a readable
/// description, `EBADF` for one that grants neither read nor write (`O_PATH`).
fn ftruncate_unwritable_errno(rights: kernel_object::api::HandleRights) -> i64 {
    if rights.allows_read() {
        LINUX_EINVAL
    } else {
        LINUX_EBADF
    }
}

pub fn syscall_linux_vfs_ftruncate(fd: u64, len: u64) -> u64 {
    linux_unit_result((|| {
        // Linux rejects a negative `off_t` before it looks at the descriptor.
        if len > i64::MAX as u64 {
            return Err(LINUX_EINVAL);
        }
        if let Some((memfd, rights)) = current_memfd_handle_with_rights(fd) {
            if !rights.allows_write() {
                return Err(ftruncate_unwritable_errno(rights));
            }
            let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
            return memfd.truncate(len).map_err(memfd_error_to_linux_errno);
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
            if !rights.allows_write() {
                return Err(ftruncate_unwritable_errno(rights));
            }
            let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                .ok_or(LINUX_EBADF)?;
            return desc.truncate(len);
        }
        let (remote, rights) =
            current_remote_vfs_handle_with_rights(fd).ok_or(LINUX_EBADF)?;
        if !rights.allows_write() {
            return Err(ftruncate_unwritable_errno(rights));
        }
        call_vfs_fd_status(VFS_IPC_OP_FTRUNCATE, fd, remote.remote_id(), |request| {
            request.arg0 = len;
        })
    })())
}

const DIR_EOF_HINT_SLOTS: usize = 64;
const _: () = assert!(DIR_EOF_HINT_SLOTS.is_power_of_two());

#[derive(Clone, Copy)]
struct DirEofHint {
    remote_id: u64,
    eof_cookie: u64,
    stamp: multitask::RemoteVfsAttrStamp,
}

static DIR_EOF_HINTS: spin::Mutex<[Option<DirEofHint>; DIR_EOF_HINT_SLOTS]> =
    spin::Mutex::new([None; DIR_EOF_HINT_SLOTS]);

#[inline]
fn dir_eof_slot(remote_id: u64) -> usize {
    (remote_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize
}

fn lookup_dir_eof_hint(
    remote_id: u64,
    cursor: u64,
    stamp: multitask::RemoteVfsAttrStamp,
) -> bool {
    let slot = dir_eof_slot(remote_id);
    DIR_EOF_HINTS.lock()[slot].is_some_and(|hint| {
        hint.remote_id == remote_id && hint.eof_cookie == cursor && hint.stamp == stamp
    })
}

fn store_dir_eof_hint(
    remote_id: u64,
    eof_cookie: u64,
    stamp: multitask::RemoteVfsAttrStamp,
) {
    let slot = dir_eof_slot(remote_id);
    DIR_EOF_HINTS.lock()[slot] = Some(DirEofHint { remote_id, eof_cookie, stamp });
}

fn clear_dir_eof_hint(remote_id: u64) {
    let slot = dir_eof_slot(remote_id);
    let mut table = DIR_EOF_HINTS.lock();
    if table[slot].is_some_and(|hint| hint.remote_id == remote_id) {
        table[slot] = None;
    }
}

fn getdents_pinned(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
    requested_len: usize,
    copy_out: impl FnOnce(&[u8]) -> Result<(), i64>,
) -> Result<usize, i64> {
    let remote_id = remote.remote_id();
    let _pin = super::vfs_socket::RemoteVfsRefGuard::acquire(fd, remote_id)?;
    let _cursor = acquire_vfs_cursor_gate(remote_id)?;
    if remote.uses_positioned_directory() {
        let stamp = super::vfs_attr_coherence::stable_stamp(
            super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
        );
        let epoch = stamp
            .map(|s| s.provider_epoch)
            .or_else(|| ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD));
        let cursor = remote.cursor();
        if requested_len >= 24
            && let Some(stamp) = stamp
            && lookup_dir_eof_hint(remote_id, cursor, stamp)
        {
            return Ok(0);
        }
        let mut request = new_vfs_request(VFS_IPC_OP_GETDENTS64);
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg1 = requested_len as u64;
        // Recovered directories are validated by vfsd as before, but
        // continue from the live kernel cookie, never the replayed one.
        request.flags |= rustos_user_abi::syscall::VFS_GETDENTS_FLAG_POSITIONED;
        request.arg0 = cursor;
        let response = call_vfs_ipc_request(&request)?;
        if ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD) != epoch {
            clear_dir_eof_hint(remote_id);
            return Err(LINUX_EAGAIN);
        }
        if let Err(errno) = ensure_vfs_status(&response) {
            if matches!(errno, LINUX_ESTALE | LINUX_EIO | LINUX_EBADF) {
                clear_dir_eof_hint(remote_id);
            }
            return Err(errno);
        }
        let eof = response.reply_flags & rustos_user_abi::syscall::VFS_REPLY_FLAG_DIR_EOF != 0;
        let written = install_positioned_dir_page(
            remote, requested_len, response.value, response.aux, &response.payload, copy_out,
        )?;
        if eof {
            if let Some(stamp) = stamp {
                store_dir_eof_hint(remote_id, response.aux, stamp);
            }
        } else {
            clear_dir_eof_hint(remote_id);
        }
        return Ok(written);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_GETDENTS64);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg1 = requested_len as u64;
    let response = match call_vfs_ipc_request(&request) {
        Ok(response) => response,
        Err(errno) => {
            let _ = settle_vfs_cursor_mutation(&request, false);
            return Err(errno);
        }
    };
    vfs_getdents_status(&request, &response)?;
    let len = response.payload_len as usize;
    if len > requested_len || len > response.payload.len() {
        let _ = settle_vfs_cursor_mutation(&request, false);
        return Err(LINUX_EINVAL);
    }
    if let Err(errno) = copy_out(&response.payload[..len]) {
        let _ = settle_vfs_cursor_mutation(&request, false);
        return Err(errno);
    }
    match settle_vfs_cursor_mutation(&request, true) {
        Ok(()) => Ok(len),
        Err(errno) => {
            // Bytes are already visible; reconciliation retains the
            // prepared cursor until the exact COMMIT settles.
            if len > 0 {
                Ok(len)
            } else {
                Err(errno)
            }
        }
    }
}

/// The caller owns the exact open-description gate. A rejected copy and
/// any malformed or stale page leave the live cookie unchanged.
fn install_positioned_dir_page(
    remote: &multitask::RemoteVfsHandle,
    requested_len: usize,
    count: u64,
    end: u64,
    bytes: &[u8],
    copy_out: impl FnOnce(&[u8]) -> Result<(), i64>,
) -> Result<usize, i64> {
    let start = remote.cursor();
    let len = bytes.len();
    if len > requested_len || len as u64 != count
        || end > i64::MAX as u64 || if len == 0 { end != start } else { end <= start }
    {
        return Err(LINUX_EIO);
    }
    copy_out(bytes)?;
    remote.description().update_live_cursor(|_| Ok::<u64, i64>(end))?;
    Ok(len)
}

pub(crate) fn kernel_vfs_getdents_raw(fd: u64, dest: &mut [u8]) -> Result<usize, i64> {
    if let Some(multitask::KernelHandle::KernelVfs(kv)) = current_kernel_handle(fd) {
        let desc =
            super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv).ok_or(LINUX_EBADF)?;
        return desc.getdents64_into(dest);
    }
    let remote = current_remote_vfs_handle(fd).ok_or(LINUX_EBADF)?;
    getdents_pinned(fd, &remote, dest.len(), |bytes| {
        dest[..bytes.len()].copy_from_slice(bytes);
        Ok(())
    })
}

pub(crate) fn kernel_vfs_ensure_shared_memfd(
    kv: &multitask::KernelVfsHandle,
) -> Option<multitask::MemfdHandle> {
    let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(kv)?;
    desc.ensure_shared_memfd().ok()
}

/// EIO may be a prepared replay whose directory page changed. Exact cancel
/// is harmless for a fresh error and prevents wedging a prepared cursor.
fn vfs_getdents_status(request: &VfsIpcRequest, response: &VfsServiceResponse) -> Result<(), i64> {
    let status = ensure_vfs_status(response);
    if status == Err(LINUX_EIO) {
        let _ = settle_vfs_cursor_mutation(request, false);
    }
    status
}

pub fn syscall_linux_vfs_getdents64(fd: u64, user_ptr: u64, user_len: u64) -> u64 {
    if let Some(result) = proc_identity::getdents_snapshot(fd, user_ptr, user_len) {
        return result;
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
        return linux_result((|| {
            if !rights.allows_read() {
                return Err(LINUX_EBADF);
            }
            let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
            if user_len < 24 {
                return Err(LINUX_EINVAL);
            }
            validate_user_write(user_ptr, user_len)?;
            let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                .ok_or(LINUX_EBADF)?;
            let mut stack = [0_u8; 4096];
            if desc.is_tmpfs_directory() {
                let copy_out = |bytes: &[u8]| write_user_bytes(user_ptr, bytes);
                if user_len > stack.len() {
                    let cap = user_len.min(super::super::kernel_vfs::TMPFS_GETDENTS_MAX_BYTES);
                    let mut stage = alloc::vec::Vec::new();
                    if stage.try_reserve_exact(cap).is_ok() {
                        stage.resize(cap, 0);
                        return desc.tmpfs_getdents64_with(&mut stage, copy_out).map(|n| n as u64);
                    }
                    // Memory pressure preserves the old working 4 KiB batch.
                }
                let cap = user_len.min(stack.len());
                return desc.tmpfs_getdents64_with(&mut stack[..cap], copy_out).map(|n| n as u64);
            }
            let cap = user_len.min(stack.len());
            let n = desc.getdents64_into(&mut stack[..cap])?;
            if n > 0 {
                write_user_bytes(user_ptr, &stack[..n])?;
            }
            Ok(n as u64)
        })());
    }
    linux_result((|| {
        let (remote, rights) =
            current_remote_vfs_handle_with_rights(fd).ok_or(LINUX_EBADF)?;
        if !rights.allows_read() {
            return Err(LINUX_EBADF);
        }
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if user_len < 24 {
            return Err(LINUX_EINVAL);
        }
        validate_user_write(user_ptr, user_len)?;
        let len = getdents_pinned(fd, &remote, user_len, |bytes| {
            write_user_bytes(user_ptr, bytes)
        })?;
        Ok(len as u64)
    })())
}

const ACCESS_ALLOWED_FLAGS: u64 =
    linux_abi::AT_EACCESS | linux_abi::AT_SYMLINK_NOFOLLOW | linux_abi::AT_EMPTY_PATH;

/// Copies a short NUL-terminated UTF-8 user path into a stack buffer when
/// direct user access is active. Returns `None` on any fault, boundary,
/// encoding, or length miss so callers fall back to `copy_current_user_path_allow_empty`.
fn try_copy_user_path_stack<'a>(
    ptr: u64,
    buf: &'a mut [u8; VFS_IPC_PATH_CAPACITY],
) -> Option<&'a str> {
    if ptr == 0 || !direct_user_access_enabled() {
        return None;
    }
    const PAGE_SIZE: usize = 4096;
    const CHUNK: usize = 64;
    let mut len = 0_usize;
    while len < buf.len() {
        let cur = ptr.checked_add(len as u64)?;
        let page_rem = PAGE_SIZE - ((cur as usize) & (PAGE_SIZE - 1));
        let take = (buf.len() - len).min(CHUNK).min(page_rem);
        let last = cur.checked_add(take as u64 - 1)?;
        if cur < paging::USER_SPACE_BASE || last >= paging::USER_SPACE_END_EXCLUSIVE {
            return None;
        }
        if !kernel_hal::api::arch::user_access::copy_from_user(&mut buf[len..len + take], cur) {
            return None;
        }
        if let Some(nul) = buf[len..len + take].iter().position(|&b| b == 0) {
            return core::str::from_utf8(&buf[..len + nul]).ok();
        }
        len += take;
    }
    None
}

/// Strictly canonical `/partitions/<drive>[/...]` path: guaranteed remote in
/// `kernel_vfs::resolve_route_with_base`, never has a trailing slash or dot
/// segment (`stat_path_requires_directory` is false), and never escapes its
/// volume scope in `vfs_attr_coherence::Scope::of_path`.
fn is_clean_partitions_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/partitions/") else {
        return false;
    };
    if rest.is_empty() || path.len() >= super::super::kernel_vfs::types::PATH_MAX_BYTES {
        return false;
    }
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg.len() <= super::super::kernel_vfs::types::NAME_MAX_BYTES
            && !seg.as_bytes().contains(&0)
    })
}

#[inline]
fn is_bootstrap_probe_path(path: &str) -> bool {
    path.contains("startup-programs") || path.contains("runtime-env")
}

/// Reads `(uid, gid, euid, egid)` and optionally copies the caller's exec path
/// (matching `proc_identity::attach_caller_exec_path`) in one process-state lookup.
fn current_vfs_creds_and_exec(
    exec_buf: Option<&mut [u8; rustos_user_abi::syscall::VFS_IPC_REQUEST_PAYLOAD_CAPACITY]>,
) -> Option<([u32; 4], usize)> {
    multitask::with_current_user_process_state(|_, _, state| {
        let sec = state.security();
        let creds = [sec.uid(), sec.gid(), sec.euid(), sec.egid()];
        let exec_len = exec_buf
            .map_or(0, |buf| proc_identity::copy_exec_path(buf, state.exec_path()));
        (creds, exec_len)
    })
}

fn try_cached_stat_fast(
    op: u16,
    path: &str,
    flags: u64,
    mask: u64,
    out_ptr: u64,
) -> Option<u64> {
    if !is_clean_partitions_path(path) || is_bootstrap_probe_path(path) {
        return None;
    }
    let expected_len = if op == VFS_IPC_OP_STATX { LINUX_STATX_SIZE } else { LINUX_STAT_SIZE };
    if let Err(errno) = validate_user_write_as(out_ptr, expected_len) {
        return Some(linux_errno(errno));
    }
    let stamp = super::vfs_attr_coherence::stable_stamp(
        super::vfs_attr_coherence::Scope::of_path(path),
    )?;
    let mut exec_buf = [0_u8; rustos_user_abi::syscall::VFS_IPC_REQUEST_PAYLOAD_CAPACITY];
    let ([uid, gid, euid, egid], exec_len) = current_vfs_creds_and_exec(Some(&mut exec_buf))?;
    let key = super::vfs_path_cache::KeyRef {
        op,
        flags: flags as u32,
        dirfd: linux_abi::AT_FDCWD as u64,
        remote_id: 0,
        arg0: 0,
        arg1: if op == VFS_IPC_OP_STATX { mask } else { 0 },
        arg2: 0,
        arg3: rustos_user_abi::syscall::VFS_METADATA_REPLY_EXACT,
        uid,
        gid,
        euid,
        egid,
        path: path.as_bytes(),
        payload: &exec_buf[..exec_len],
    };
    let mut reply_buf = [0_u8; super::vfs_path_cache::INLINE_REPLY_BYTES];
    match super::vfs_path_cache::lookup_into(stamp, key, &mut reply_buf)? {
        super::vfs_path_cache::LookupHit::Errno(status) => match check_ipc_status(status) {
            Err(errno) => Some(linux_errno(errno)),
            Ok(()) => None,
        },
        super::vfs_path_cache::LookupHit::Inline { len, aux, value: _ } => {
            if aux != 0 {
                let out = if op == VFS_IPC_OP_STATX {
                    proc_identity::StatOut::Statx { ptr: out_ptr, mask }
                } else {
                    proc_identity::StatOut::Stat { ptr: out_ptr }
                };
                if let Some(result) = proc_identity::complete_stat(aux, flags, out) {
                    return Some(linux_unit_result(
                        super::vfs_socket::kernel_vfs_result(result).map(|_| ()),
                    ));
                }
            }
            if usize::from(len) != expected_len {
                return None;
            }
            Some(linux_unit_result(write_user_bytes_as(out_ptr, &reply_buf[..expected_len])))
        }
        super::vfs_path_cache::LookupHit::Heap(_) => None,
    }
}

fn try_cached_access_fast(path: &str, mode: u64, flags: u64) -> Option<u64> {
    if !is_clean_partitions_path(path) {
        return None;
    }
    if flags & !ACCESS_ALLOWED_FLAGS != 0 || mode & !7 != 0 {
        return Some(linux_errno(LINUX_EINVAL));
    }
    let stamp = super::vfs_attr_coherence::stable_stamp(
        super::vfs_attr_coherence::Scope::of_path(path),
    )?;
    let ([uid, gid, euid, egid], _) = current_vfs_creds_and_exec(None)?;
    let key = super::vfs_path_cache::KeyRef {
        op: VFS_IPC_OP_ACCESS,
        flags: flags as u32,
        dirfd: linux_abi::AT_FDCWD as u64,
        remote_id: 0,
        arg0: mode,
        arg1: 0,
        arg2: 0,
        arg3: rustos_user_abi::syscall::VFS_METADATA_REPLY_EXACT,
        uid,
        gid,
        euid,
        egid,
        path: path.as_bytes(),
        payload: &[],
    };
    let mut reply_buf = [0_u8; super::vfs_path_cache::INLINE_REPLY_BYTES];
    match super::vfs_path_cache::lookup_into(stamp, key, &mut reply_buf)? {
        super::vfs_path_cache::LookupHit::Errno(status) => match check_ipc_status(status) {
            Err(errno) => Some(linux_errno(errno)),
            Ok(()) => None,
        },
        super::vfs_path_cache::LookupHit::Inline { aux, .. } => {
            if aux != 0
                && let Some(result) = proc_identity::complete_access(aux, mode)
            {
                return Some(linux_result(super::vfs_socket::kernel_vfs_result(result)));
            }
            Some(0)
        }
        super::vfs_path_cache::LookupHit::Heap(_) => None,
    }
}

pub fn syscall_linux_vfs_statx(
    dirfd: u64,
    path_ptr: u64,
    flags: u64,
    mask: u64,
    statx_ptr: u64,
) -> u64 {
    let mut path_buf = [0_u8; VFS_IPC_PATH_CAPACITY];
    if let Some(path) = try_copy_user_path_stack(path_ptr, &mut path_buf) {
        return syscall_linux_vfs_statx_str(dirfd, path, flags, mask, statx_ptr);
    }
    linux_result((|| {
        let path = copy_current_user_path_allow_empty(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        Ok(syscall_linux_vfs_statx_str(dirfd, &path, flags, mask, statx_ptr))
    })())
}

pub fn syscall_linux_vfs_statx_str(
    dirfd: u64,
    path: &str,
    flags: u64,
    mask: u64,
    statx_ptr: u64,
) -> u64 {
    if let Some(result) = try_cached_stat_fast(VFS_IPC_OP_STATX, path, flags, mask, statx_ptr) {
        return result;
    }
    if is_bootstrap_probe_path(path) {
        crate::debug::info!(
            compat,
            "bootstrap path probe: op=statx dirfd={:#x} flags={:#x} path={}",
            dirfd,
            flags,
            path
        );
    }
    if let Some(result) = super::local_fd::statx_at_empty_path(dirfd, path, flags, statx_ptr) {
        return result;
    }
    linux_unit_result((|| {
        if path.is_empty() && flags & linux_abi::AT_EMPTY_PATH == 0 {
            return Err(LINUX_ENOENT);
        }
        validate_user_write_as(statx_ptr, LINUX_STATX_SIZE)?;
        if path.is_empty() && !is_linux_at_fdcwd_for_vfs(dirfd) {
            return match current_kernel_handle(dirfd) {
                Some(multitask::KernelHandle::Console(console)) => {
                    let stat = bootstrap_linux_stat(console.token_id(), 0);
                    write_user_bytes_as(statx_ptr, &encode_linux_statx_from_stat(&stat))
                }
                Some(multitask::KernelHandle::DeviceBuffer(buffer)) => {
                    let stat = device_buffer_linux_stat(&buffer);
                    write_user_bytes_as(statx_ptr, &encode_linux_statx_from_stat(&stat))
                }
                Some(multitask::KernelHandle::VirtgpuPrime(prime)) => {
                    let stat = virtgpu_prime_linux_stat(&prime);
                    write_user_bytes_as(statx_ptr, &encode_linux_statx_from_stat(&stat))
                }
                Some(multitask::KernelHandle::KernelVfs(kv)) => {
                    let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                        .ok_or(LINUX_EBADF)?;
                    let meta = desc.meta()?;
                    let stat = super::super::kernel_vfs::types::build_linux_stat(&meta);
                    write_user_bytes_as(statx_ptr, &encode_linux_statx_from_stat(&stat))
                }
                Some(multitask::KernelHandle::RemoteVfs(remote)) => {
                    let bytes = remote_fstat_bytes(dirfd, &remote)?;
                    let stat = decode_exact_payload::<linux_abi::LinuxStat>(&bytes, bytes.len() as u32)?;
                    write_user_bytes_as(statx_ptr, &encode_linux_statx_from_stat(&stat))
                }
                _ => Err(LINUX_EBADF),
            };
        }
        let effective_path = if path.is_empty() { "." } else { path };
        let directory = linux_abi::stat_path_requires_directory(effective_path);
        let follow = directory || flags & linux_abi::AT_SYMLINK_NOFOLLOW == 0;
        let remote_path: alloc::string::String;
        let (remote_dirfd, remote_eff): (u64, &str) = match super::super::kernel_vfs::lookup_meta(
            dirfd as i64,
            effective_path,
            follow,
        ) {
            super::super::kernel_vfs::MetaLookupOutcome::Local(res) => {
                let (meta, _) = res?;
                require_stat_directory(directory, meta.kind == super::super::kernel_vfs::types::VfsNodeKind::Directory)?;
                let stat = super::super::kernel_vfs::types::build_linux_stat(&meta);
                return write_user_bytes_as(statx_ptr, &encode_linux_statx_from_stat(&stat));
            }
            super::super::kernel_vfs::MetaLookupOutcome::ProcDelegate { aux } => {
                let result = proc_identity::complete_stat(
                    aux,
                    flags,
                    proc_identity::StatOut::Statx { ptr: statx_ptr, mask },
                )
                .ok_or(LINUX_ENOENT)?;
                return super::vfs_socket::kernel_vfs_result(result).map(|_| ());
            }
            super::super::kernel_vfs::MetaLookupOutcome::Remote { canonical } => {
                remote_path = canonical;
                (linux_abi::AT_FDCWD as u64, &remote_path)
            }
        };
        let mut request = new_vfs_request(VFS_IPC_OP_STATX);
        proc_identity::attach_caller_exec_path(&mut request);
        request.flags = flags as u32;
        request.arg1 = mask;
        request.arg2 = u64::from(directory);
        populate_vfs_path_base(&mut request, remote_dirfd, remote_eff)?;
        let response = call_vfs_path_query(&request)?;
        if let Some(result) = proc_identity::complete_stat(
            response.aux,
            flags,
            proc_identity::StatOut::Statx { ptr: statx_ptr, mask },
        ) {
            return super::vfs_socket::kernel_vfs_result(result).map(|_| ());
        }
        copy_exact_payload_to_user_as(
            statx_ptr,
            &response.payload,
            response.payload_len,
            LINUX_STATX_SIZE,
        )
    })())
}

fn require_stat_directory(required: bool, is_directory: bool) -> LinuxResult<()> {
    if required && !is_directory { Err(LINUX_ENOTDIR) } else { Ok(()) }
}

pub fn syscall_linux_vfs_newfstatat(dirfd: u64, path_ptr: u64, stat_ptr: u64, flags: u64) -> u64 {
    let mut path_buf = [0_u8; VFS_IPC_PATH_CAPACITY];
    if let Some(path) = try_copy_user_path_stack(path_ptr, &mut path_buf) {
        return syscall_linux_vfs_newfstatat_str(dirfd, path, stat_ptr, flags);
    }
    let path = match copy_current_user_path_allow_empty(path_ptr, VFS_IPC_PATH_CAPACITY) {
        Ok(path) => path,
        Err(errno) => return linux_errno(errno),
    };
    syscall_linux_vfs_newfstatat_str(dirfd, &path, stat_ptr, flags)
}

fn syscall_linux_vfs_newfstatat_str(dirfd: u64, path: &str, stat_ptr: u64, flags: u64) -> u64 {
    if let Some(result) = try_cached_stat_fast(VFS_IPC_OP_NEWFSTATAT, path, flags, 0, stat_ptr) {
        return result;
    }
    if is_bootstrap_probe_path(path) {
        crate::debug::info!(
            compat,
            "bootstrap path probe: op=newfstatat dirfd={:#x} flags={:#x} path={}",
            dirfd,
            flags,
            path
        );
    }
    if let Some(result) = super::local_fd::fstat_at_empty_path(dirfd, path, flags, stat_ptr) {
        return result;
    }
    if path.is_empty() && flags & linux_abi::AT_EMPTY_PATH == 0 {
        return linux_errno(LINUX_ENOENT);
    }
    if path.is_empty()
        && flags & linux_abi::AT_EMPTY_PATH != 0
        && !is_linux_at_fdcwd_for_vfs(dirfd)
        && matches!(
            current_kernel_handle(dirfd),
            Some(
                multitask::KernelHandle::Console(_)
                    | multitask::KernelHandle::DeviceBuffer(_)
                    | multitask::KernelHandle::VirtgpuPrime(_)
                    | multitask::KernelHandle::KernelVfs(_)
                    | multitask::KernelHandle::RemoteVfs(_)
                    | multitask::KernelHandle::VfsDirectory(_)
            )
        )
    {
        return syscall_linux_vfs_fstat(dirfd, stat_ptr);
    }
    let effective_path = if path.is_empty() { "." } else { path };
    linux_unit_result((|| {
        validate_user_write_as(stat_ptr, LINUX_STAT_SIZE)?;
        let directory = linux_abi::stat_path_requires_directory(effective_path);
        let follow = directory || flags & linux_abi::AT_SYMLINK_NOFOLLOW == 0;
        let remote_path: alloc::string::String;
        let (remote_dirfd, remote_eff): (u64, &str) = match super::super::kernel_vfs::lookup_meta(
            dirfd as i64,
            effective_path,
            follow,
        ) {
            super::super::kernel_vfs::MetaLookupOutcome::Local(res) => {
                let (meta, _) = res?;
                require_stat_directory(directory, meta.kind == super::super::kernel_vfs::types::VfsNodeKind::Directory)?;
                let stat = super::super::kernel_vfs::types::build_linux_stat(&meta);
                return write_user_bytes_as(stat_ptr, &encode_linux_stat_bytes(&stat));
            }
            super::super::kernel_vfs::MetaLookupOutcome::ProcDelegate { aux } => {
                let result = proc_identity::complete_stat(
                    aux,
                    flags,
                    proc_identity::StatOut::Stat { ptr: stat_ptr },
                )
                .ok_or(LINUX_ENOENT)?;
                return super::vfs_socket::kernel_vfs_result(result).map(|_| ());
            }
            super::super::kernel_vfs::MetaLookupOutcome::Remote { canonical } => {
                remote_path = canonical;
                (linux_abi::AT_FDCWD as u64, &remote_path)
            }
        };
        let mut request = new_vfs_request(VFS_IPC_OP_NEWFSTATAT);
        proc_identity::attach_caller_exec_path(&mut request);
        request.flags = flags as u32;
        request.arg2 = u64::from(directory);
        populate_vfs_path_base(&mut request, remote_dirfd, remote_eff)?;
        let response = call_vfs_path_query(&request)?;
        if let Some(result) = proc_identity::complete_stat(
            response.aux,
            flags,
            proc_identity::StatOut::Stat { ptr: stat_ptr },
        ) {
            return super::vfs_socket::kernel_vfs_result(result).map(|_| ());
        }
        copy_exact_payload_to_user_as(
            stat_ptr,
            &response.payload,
            response.payload_len,
            LINUX_STAT_SIZE,
        )
    })())
}

pub fn syscall_linux_vfs_readlinkat(
    dirfd: u64,
    path_ptr: u64,
    user_ptr: u64,
    user_len: u64,
) -> u64 {
    linux_result((|| {
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        // `bufsiz` is a C `int` (sign-extended by `int_args`): zero or negative is
        // EINVAL, not an empty success and not a huge buffer that faults.
        if (user_len as i64) <= 0 {
            return Err(LINUX_EINVAL);
        }
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        validate_user_write_as(user_ptr, user_len)?;
        let remote_path: alloc::string::String;
        let (remote_dirfd, remote_eff): (u64, &str) =
            match super::super::kernel_vfs::readlinkat(dirfd as i64, &path) {
                super::super::kernel_vfs::ReadlinkOutcome::Local(res) => {
                    let target = res?;
                    let bytes = target.as_bytes();
                    let len = bytes.len().min(user_len);
                    write_user_bytes_as(user_ptr, &bytes[..len])?;
                    return Ok(len as u64);
                }
                super::super::kernel_vfs::ReadlinkOutcome::Remote { canonical } => {
                    remote_path = canonical;
                    (linux_abi::AT_FDCWD as u64, &remote_path)
                }
            };
        let mut request = new_vfs_request(VFS_IPC_OP_READLINKAT);
        proc_identity::attach_caller_exec_path(&mut request);
        request.arg0 = user_len as u64;
        populate_vfs_path_base(&mut request, remote_dirfd, remote_eff)?;
        let response = call_vfs_path_query(&request)?;
        if let Some(resolved) = proc_identity::complete_readlink(response.aux) {
            let target = resolved?;
            let bytes = target.as_bytes();
            let len = bytes.len().min(user_len);
            write_user_bytes_as(user_ptr, &bytes[..len])?;
            return Ok(len as u64);
        }
        let payload = response
            .payload
            .get(..response.payload_len as usize)
            .ok_or(LINUX_EINVAL)?;
        let len = payload.len().min(user_len);
        write_user_bytes_as(user_ptr, &payload[..len])?;
        Ok(len as u64)
    })())
}

pub fn syscall_linux_vfs_access(dirfd: u64, path_ptr: u64, mode: u64, flags: u64) -> u64 {
    let mut path_buf = [0_u8; VFS_IPC_PATH_CAPACITY];
    if let Some(path) = try_copy_user_path_stack(path_ptr, &mut path_buf) {
        return syscall_linux_vfs_access_str(dirfd, path, mode, flags);
    }
    linux_result((|| {
        let path = copy_current_user_path_allow_empty(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        Ok(syscall_linux_vfs_access_str(dirfd, &path, mode, flags))
    })())
}

fn syscall_linux_vfs_access_str(dirfd: u64, path: &str, mode: u64, flags: u64) -> u64 {
    if let Some(result) = try_cached_access_fast(path, mode, flags) {
        return result;
    }
    linux_result((|| {
        if path.is_empty() {
            if flags & linux_abi::AT_EMPTY_PATH == 0 {
                return Err(LINUX_ENOENT);
            }
            if flags & !ACCESS_ALLOWED_FLAGS != 0 || mode & !7 != 0 {
                return Err(LINUX_EINVAL);
            }
            if let Some(owner_bits) = super::anon_stat::current_owner_mode_bits(dirfd) {
                if (mode & u64::from(owner_bits)) != mode {
                    return Err(LINUX_EACCES);
                }
                return Ok(0);
            }
            if let Some(multitask::KernelHandle::KernelVfs(kv)) = current_kernel_handle(dirfd) {
                let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                    .ok_or(LINUX_EBADF)?;
                let meta = desc.meta()?;
                if super::super::kernel_vfs::types::VfsIdentity::current().permits(&meta, (mode & 7) as u32) {
                    return Ok(0);
                }
                return Err(LINUX_EACCES);
            }
        }
        if flags & !ACCESS_ALLOWED_FLAGS != 0 || mode & !7 != 0 {
            return Err(LINUX_EINVAL);
        }
        let follow = flags & linux_abi::AT_SYMLINK_NOFOLLOW == 0;
        let eff_path = if path.is_empty() { "." } else { path };
        let remote_path: alloc::string::String;
        let (remote_dirfd, remote_eff): (u64, &str) =
            match super::super::kernel_vfs::access(dirfd as i64, eff_path, (mode & 7) as u32, follow) {
                super::super::kernel_vfs::UnitPathOutcome::Local(res) => {
                    res?;
                    return Ok(0);
                }
                super::super::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
                    remote_path = canonical;
                    (linux_abi::AT_FDCWD as u64, &remote_path)
                }
            };
        let mut request = new_vfs_request(VFS_IPC_OP_ACCESS);
        request.flags = flags as u32;
        request.arg0 = mode;
        populate_vfs_path_base(&mut request, remote_dirfd, remote_eff)?;
        let response = call_vfs_path_query(&request)?;
        if let Some(result) = proc_identity::complete_access(response.aux, mode) {
            return super::vfs_socket::kernel_vfs_result(result);
        }
        Ok(0)
    })())
}

pub fn current_memfd_handle(fd: u64) -> Option<multitask::MemfdHandle> {
    current_memfd_handle_with_rights(fd).map(|(memfd, _)| memfd)
}

pub fn current_memfd_handle_with_rights(
    fd: u64,
) -> Option<(
    multitask::MemfdHandle,
    kernel_object::api::handle::HandleRights,
)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let entry = process_state.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::Memfd(memfd) => Some((memfd.clone(), entry.rights())),
            _ => None,
        }
    })
    .flatten()
}

pub fn current_epoll_handle(fd: u64) -> Option<multitask::EpollHandle> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        match process_state.handles().get(fd) {
            Some(multitask::KernelHandle::Epoll(epoll)) => Some(epoll.clone()),
            _ => None,
        }
    })
    .flatten()
}

pub fn read_linux_epoll_event(user_ptr: u64) -> Result<(u32, u64), paging::AddressSpaceError> {
    let mut bytes = [0_u8; size_of::<linux_abi::LinuxEpollEvent>()];
    usermem::copy_from_current_user_exact(user_ptr, &mut bytes)?;
    let mut event_bytes = [0_u8; 4];
    event_bytes.copy_from_slice(&bytes[0..4]);
    let mut data_bytes = [0_u8; 8];
    data_bytes.copy_from_slice(&bytes[4..12]);
    Ok((
        u32::from_le_bytes(event_bytes),
        u64::from_le_bytes(data_bytes),
    ))
}

pub fn write_linux_epoll_event(
    user_ptr: u64,
    events: u32,
    data: u64,
) -> Result<(), paging::AddressSpaceError> {
    let mut bytes = [0_u8; size_of::<linux_abi::LinuxEpollEvent>()];
    bytes[0..4].copy_from_slice(&events.to_le_bytes());
    bytes[4..12].copy_from_slice(&data.to_le_bytes());
    usermem::write_current_user_bytes(user_ptr, &bytes)
}

pub fn current_kernel_handle(fd: u64) -> Option<multitask::KernelHandle> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get(fd).cloned()
    })
    .flatten()
}

pub fn memfd_error_to_linux_errno(err: multitask::MemfdError) -> i64 {
    match err {
        multitask::MemfdError::Busy => LINUX_EBUSY,
        multitask::MemfdError::InvalidArgument => LINUX_EINVAL,
        multitask::MemfdError::NoMemory => LINUX_ENOMEM,
        multitask::MemfdError::PermissionDenied => LINUX_EACCES,
    }
}

// RING3-MIGRATION-REFERENCE START: vfsd owns remote-file stat materialization.
// Ring0 materializes stat only for kernel-owned console and memfd handle kinds;
// this is their primary substrate, not a weaker VFS fallback.
/// App DMA-BUF identity for clients that must authenticate a received fd:
/// character device `rdev` = `APP_BUFFER_STAT_RDEV`, `st_dev` = provider
/// generation, `st_ino` = allocation id, `st_size` = capability length. These
/// are kernel-synthesised from the held capability, never from a descriptor.
fn write_stat_bytes_checked(user_ptr: u64, out: &[u8; LINUX_STAT_SIZE]) -> u64 {
    linux_unit_result((|| {
        validate_user_write_as(user_ptr, LINUX_STAT_SIZE)?;
        write_user_bytes_as(user_ptr, out)
    })())
}

fn linux_dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0x0fff) | ((dev >> 32) & 0xffff_f000)) as u32
}

fn linux_dev_minor(dev: u64) -> u32 {
    ((dev & 0x00ff) | ((dev >> 12) & 0xffff_ff00)) as u32
}

fn encode_linux_stat_bytes(stat: &linux_abi::LinuxStat) -> [u8; LINUX_STAT_SIZE] {
    let mut out = [0_u8; LINUX_STAT_SIZE];
    out[0..8].copy_from_slice(&stat.st_dev.to_ne_bytes());
    out[8..16].copy_from_slice(&stat.st_ino.to_ne_bytes());
    out[16..24].copy_from_slice(&stat.st_nlink.to_ne_bytes());
    out[24..28].copy_from_slice(&stat.st_mode.to_ne_bytes());
    out[28..32].copy_from_slice(&stat.st_uid.to_ne_bytes());
    out[32..36].copy_from_slice(&stat.st_gid.to_ne_bytes());
    out[40..48].copy_from_slice(&stat.st_rdev.to_ne_bytes());
    out[48..56].copy_from_slice(&stat.st_size.to_ne_bytes());
    out[56..64].copy_from_slice(&stat.st_blksize.to_ne_bytes());
    out[64..72].copy_from_slice(&stat.st_blocks.to_ne_bytes());
    out[72..80].copy_from_slice(&stat.st_atim.tv_sec.to_ne_bytes());
    out[80..88].copy_from_slice(&stat.st_atim.tv_nsec.to_ne_bytes());
    out[88..96].copy_from_slice(&stat.st_mtim.tv_sec.to_ne_bytes());
    out[96..104].copy_from_slice(&stat.st_mtim.tv_nsec.to_ne_bytes());
    out[104..112].copy_from_slice(&stat.st_ctim.tv_sec.to_ne_bytes());
    out[112..120].copy_from_slice(&stat.st_ctim.tv_nsec.to_ne_bytes());
    out
}

fn encode_linux_statx_from_stat(stat: &linux_abi::LinuxStat) -> [u8; LINUX_STATX_SIZE] {
    const STATX_BASIC_STATS: u32 = 0x7ff;
    let mut out = [0_u8; LINUX_STATX_SIZE];
    out[0..4].copy_from_slice(&STATX_BASIC_STATS.to_ne_bytes());
    let blksize = u32::try_from(stat.st_blksize.max(0)).unwrap_or(4096);
    out[4..8].copy_from_slice(&blksize.to_ne_bytes());
    let nlink = u32::try_from(stat.st_nlink).unwrap_or(u32::MAX);
    out[16..20].copy_from_slice(&nlink.to_ne_bytes());
    out[20..24].copy_from_slice(&stat.st_uid.to_ne_bytes());
    out[24..28].copy_from_slice(&stat.st_gid.to_ne_bytes());
    out[28..30].copy_from_slice(&(stat.st_mode as u16).to_ne_bytes());
    out[32..40].copy_from_slice(&stat.st_ino.to_ne_bytes());
    out[40..48].copy_from_slice(&(stat.st_size.max(0) as u64).to_ne_bytes());
    out[48..56].copy_from_slice(&(stat.st_blocks.max(0) as u64).to_ne_bytes());
    out[64..72].copy_from_slice(&stat.st_atim.tv_sec.to_ne_bytes());
    out[72..76].copy_from_slice(&(stat.st_atim.tv_nsec as u32).to_ne_bytes());
    out[96..104].copy_from_slice(&stat.st_ctim.tv_sec.to_ne_bytes());
    out[104..108].copy_from_slice(&(stat.st_ctim.tv_nsec as u32).to_ne_bytes());
    out[112..120].copy_from_slice(&stat.st_mtim.tv_sec.to_ne_bytes());
    out[120..124].copy_from_slice(&(stat.st_mtim.tv_nsec as u32).to_ne_bytes());
    out[128..132].copy_from_slice(&linux_dev_major(stat.st_rdev).to_ne_bytes());
    out[132..136].copy_from_slice(&linux_dev_minor(stat.st_rdev).to_ne_bytes());
    out[136..140].copy_from_slice(&linux_dev_major(stat.st_dev).to_ne_bytes());
    out[140..144].copy_from_slice(&linux_dev_minor(stat.st_dev).to_ne_bytes());
    out[144..152].copy_from_slice(&stat.st_dev.to_ne_bytes());
    out
}

fn device_buffer_linux_stat(
    buffer: &kernel_ps::api::handles::BufferCapability,
) -> linux_abi::LinuxStat {
    let id = buffer.identity();
    linux_abi::LinuxStat {
        st_dev: id.owner.generation,
        st_ino: id.allocation,
        st_nlink: 1,
        st_mode: 0o020000 | 0o600,
        st_rdev: rustos_user_abi::syscall::APP_BUFFER_STAT_RDEV,
        st_size: buffer.len() as i64,
        st_blksize: 4096,
        ..linux_abi::LinuxStat::default()
    }
}

fn bootstrap_linux_stat(inode: u64, len: u64) -> linux_abi::LinuxStat {
    linux_abi::LinuxStat {
        st_ino: inode.max(1),
        st_nlink: 1,
        st_mode: 0o100000 | 0o555,
        st_size: len as i64,
        st_blksize: 4096,
        st_blocks: len.div_ceil(512) as i64,
        ..linux_abi::LinuxStat::default()
    }
}

fn virtgpu_prime_linux_stat(
    prime: &kernel_ps::api::handles::VirtgpuPrimeCapability,
) -> linux_abi::LinuxStat {
    linux_abi::LinuxStat {
        st_dev: prime.provider_generation(),
        st_ino: prime.export_id(),
        st_nlink: 1,
        st_mode: 0o020000 | 0o600,
        st_rdev: rustos_user_abi::syscall::VIRTGPU_PRIME_STAT_RDEV,
        st_size: prime.size_bytes() as i64,
        st_blksize: 4096,
        ..linux_abi::LinuxStat::default()
    }
}

fn write_device_buffer_stat(user_ptr: u64, buffer: &kernel_ps::api::handles::BufferCapability) -> u64 {
    let stat = device_buffer_linux_stat(buffer);
    write_stat_bytes_checked(user_ptr, &encode_linux_stat_bytes(&stat))
}

fn write_virtgpu_prime_stat(
    user_ptr: u64,
    prime: &kernel_ps::api::handles::VirtgpuPrimeCapability,
) -> u64 {
    let stat = virtgpu_prime_linux_stat(prime);
    write_stat_bytes_checked(user_ptr, &encode_linux_stat_bytes(&stat))
}

fn write_bootstrap_stat(user_ptr: u64, inode: u64, len: u64) -> u64 {
    let stat = bootstrap_linux_stat(inode, len);
    write_stat_bytes_checked(user_ptr, &encode_linux_stat_bytes(&stat))
}

// RING3-MIGRATION-REFERENCE END: kernel-owned handle stat substrate.

pub fn syscall_linux_vfs_getcwd(user_ptr: u64, user_len: u64) -> u64 {
    linux_result((|| {
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if user_len == 0 {
            return Err(LINUX_EINVAL);
        }
        validate_user_write_as(user_ptr, user_len)?;
        let cwd_str = super::super::kernel_vfs::current_cwd();
        let cwd = cwd_str.as_bytes();
        if cwd.len().checked_add(1).is_none_or(|needed| needed > user_len) {
            return Err(LINUX_ERANGE);
        }
        write_user_bytes_as(user_ptr, cwd)?;
        write_user_bytes_as(user_ptr + cwd.len() as u64, &[0])?;
        Ok((cwd.len() + 1) as u64)
    })())
}

pub fn syscall_linux_vfs_chdir(dirfd: u64, path_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        match super::super::kernel_vfs::chdir_path(dirfd as i64, &path) {
            super::super::kernel_vfs::UnitPathOutcome::Local(res) => res,
            super::super::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
                let mut request = new_vfs_request(VFS_IPC_OP_CHDIR);
                populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &canonical)?;
                call_vfs_status(&request)?;
                super::super::kernel_vfs::set_current_cwd(canonical);
                Ok(())
            }
        }
    })())
}

pub fn syscall_linux_vfs_fchdir(fd: u64) -> u64 {
    linux_unit_result((|| {
        let handle = current_kernel_handle(fd).ok_or(LINUX_EBADF)?;
        match handle {
            multitask::KernelHandle::KernelVfs(kv) => {
                if kv.kind() != multitask::RemoteVfsHandleKind::Directory {
                    return Err(LINUX_ENOTDIR);
                }
                let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                    .ok_or(LINUX_EBADF)?;
                let meta = desc.meta()?;
                if !super::super::kernel_vfs::types::VfsIdentity::current()
                    .permits(&meta, super::super::kernel_vfs::types::X_OK)
                {
                    return Err(LINUX_EACCES);
                }
                super::super::kernel_vfs::set_current_cwd(alloc::string::String::from(kv.path()));
                Ok(())
            }
            multitask::KernelHandle::RemoteVfs(remote) => {
                if remote.kind() != multitask::RemoteVfsHandleKind::Directory {
                    return Err(LINUX_ENOTDIR);
                }
                let path = remote.path();
                let mut request = new_vfs_request(VFS_IPC_OP_CHDIR);
                populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &path)?;
                call_vfs_status(&request)?;
                super::super::kernel_vfs::set_current_cwd(path);
                Ok(())
            }
            _ => Err(LINUX_ENOTDIR),
        }
    })())
}

pub fn syscall_linux_vfs_mkdir(dirfd: u64, path_ptr: u64, mode: u64) -> u64 {
    linux_unit_result((|| {
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        kernel_vfs_mkdirat_path(dirfd as i64, &path, mode as u32)
    })())
}

pub(crate) fn kernel_vfs_mkdir_path(path: &str, mode: u32) -> Result<(), i64> {
    kernel_vfs_mkdirat_path(linux_abi::AT_FDCWD as i64, path, mode)
}

fn kernel_vfs_mkdirat_path(dirfd: i64, path: &str, mode: u32) -> Result<(), i64> {
    match super::super::kernel_vfs::mkdirat(dirfd, path, mode) {
        super::super::kernel_vfs::UnitPathOutcome::Local(res) => res,
        super::super::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
            let mut request = new_vfs_request(VFS_IPC_OP_MKDIR);
            request.arg0 = u64::from(mode);
            populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &canonical)?;
            call_vfs_status(&request)
        }
    }
}

pub fn syscall_linux_vfs_unlinkat(dirfd: u64, path_ptr: u64, flags: u64) -> u64 {
    linux_unit_result((|| {
        const AT_REMOVEDIR: u64 = 0x200;
        if flags & !AT_REMOVEDIR != 0 {
            return Err(LINUX_EINVAL);
        }
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        match super::super::kernel_vfs::unlinkat(dirfd as i64, &path, (flags & AT_REMOVEDIR) != 0) {
            super::super::kernel_vfs::UnitPathOutcome::Local(res) => res,
            super::super::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
                let mut request = new_vfs_request(VFS_IPC_OP_UNLINKAT);
                request.flags = flags as u32;
                populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &canonical)?;
                call_vfs_status(&request)
            }
        }
    })())
}

pub(crate) fn kernel_vfs_unlink_path(path: &str, flags: u64) -> Result<(), i64> {
    const AT_REMOVEDIR: u64 = 0x200;
    match super::super::kernel_vfs::unlinkat(
        super::super::kernel_vfs::AT_FDCWD,
        path,
        (flags & AT_REMOVEDIR) != 0,
    ) {
        super::super::kernel_vfs::UnitPathOutcome::Local(res) => res,
        super::super::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
            let mut request = new_vfs_request(VFS_IPC_OP_UNLINKAT);
            request.flags = flags as u32;
            populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &canonical)?;
            call_vfs_status(&request)
        }
    }
}

pub fn syscall_linux_vfs_truncate(path_ptr: u64, len: u64) -> u64 {
    linux_unit_result((|| {
        if len > i64::MAX as u64 {
            return Err(LINUX_EINVAL);
        }
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        let remote_path = match super::super::kernel_vfs::truncate_path(&path, len) {
            super::super::kernel_vfs::UnitPathOutcome::Local(res) => return res,
            super::super::kernel_vfs::UnitPathOutcome::Remote { canonical } => canonical,
        };
        let mut open_req = new_vfs_request(VFS_IPC_OP_OPENAT);
        open_req.arg0 = linux_abi::O_WRONLY as u64;
        open_req.arg1 = 0;
        open_req.arg3 = mint_service_object_id();
        populate_vfs_path_base(&mut open_req, linux_abi::AT_FDCWD as u64, &remote_path)?;
        let open_resp = match call_vfs_ipc_request(&open_req).and_then(|resp| {
            ensure_vfs_status(&resp)?;
            Ok(resp)
        }) {
            Ok(resp) => resp,
            Err(errno) => {
                let _ = call_vfs_remote_close_bounded(open_req.arg3);
                return Err(errno);
            }
        };
        let remote_id = open_resp.remote_id;
        if remote_id == 0 || remote_id != open_req.arg3 {
            let _ = call_vfs_remote_close_bounded(open_req.arg3);
            return Err(LINUX_EINVAL);
        }
        let mut trunc_req = new_vfs_request(VFS_IPC_OP_FTRUNCATE);
        trunc_req.remote_id = remote_id;
        trunc_req.arg0 = len;
        let res = call_vfs_ipc_request(&trunc_req).and_then(|resp| ensure_vfs_status(&resp));
        let _ = call_vfs_remote_close_bounded(remote_id);
        res
    })())
}

pub(crate) fn kernel_vfs_renameat2(
    olddirfd: u64,
    old_path: &str,
    newdirfd: u64,
    new_path: &str,
    flags: u64,
) -> Result<(), i64> {
    let uflags = u32::try_from(flags).map_err(|_| LINUX_EINVAL)?;
    let (remote_old, remote_new) =
        match super::super::kernel_vfs::renameat2(olddirfd as i64, old_path, newdirfd as i64, new_path, uflags) {
            super::super::kernel_vfs::RenameOutcome::Local(res) => return res,
            super::super::kernel_vfs::RenameOutcome::Remote { old_abs, new_abs } => (old_abs, new_abs),
        };
    let mut request = new_vfs_request(VFS_IPC_OP_RENAMEAT2);
    request.dirfd = linux_abi::AT_FDCWD as u64;
    request.arg0 = linux_abi::AT_FDCWD as u64;
    request.arg1 = flags;
    let encoded_len = rustos_user_abi::syscall::encode_two_path_payload(
        remote_old.as_bytes(),
        remote_new.as_bytes(),
        &mut request.payload,
    )
    .ok_or(36_i64 /* ENAMETOOLONG */)?;
    request.payload_len = encoded_len as u32;
    let response = call_pinned_remote_vfs_request(&request)?;
    ensure_vfs_status(&response)
}

pub(crate) fn kernel_vfs_rename_paths(
    old_path: &str,
    new_path: &str,
    flags: u64,
) -> Result<(), i64> {
    kernel_vfs_renameat2(
        linux_abi::AT_FDCWD as u64,
        old_path,
        linux_abi::AT_FDCWD as u64,
        new_path,
        flags,
    )
}

pub fn syscall_linux_vfs_renameat2(
    olddirfd: u64,
    oldpath_ptr: u64,
    newdirfd: u64,
    newpath_ptr: u64,
    flags: u64,
) -> u64 {
    linux_unit_result((|| {
        let old_path = copy_current_user_path(oldpath_ptr, VFS_IPC_PATH_CAPACITY)?;
        let new_path = copy_current_user_path(newpath_ptr, VFS_IPC_PATH_CAPACITY)?;
        kernel_vfs_renameat2(olddirfd, &old_path, newdirfd, &new_path, flags)
    })())
}

pub fn syscall_linux_vfs_symlinkat(
    target_ptr: u64,
    newdirfd: u64,
    linkpath_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let target = copy_current_user_path(target_ptr, VFS_IPC_PATH_CAPACITY)?;
        let linkpath = copy_current_user_path(linkpath_ptr, VFS_IPC_PATH_CAPACITY)?;
        let remote_link = match super::super::kernel_vfs::symlinkat(&target, newdirfd as i64, &linkpath) {
            super::super::kernel_vfs::UnitPathOutcome::Local(res) => return res,
            super::super::kernel_vfs::UnitPathOutcome::Remote { canonical } => canonical,
        };
        let mut request = new_vfs_request(VFS_IPC_OP_SYMLINKAT);
        request.dirfd = linux_abi::AT_FDCWD as u64;
        let encoded_len = rustos_user_abi::syscall::encode_two_path_payload(
            target.as_bytes(),
            remote_link.as_bytes(),
            &mut request.payload,
        )
        .ok_or(36_i64 /* ENAMETOOLONG */)?;
        request.payload_len = encoded_len as u32;
        call_vfs_status(&request)
    })())
}

fn decode_vfs_statfs_response(response: &VfsServiceResponse) -> Result<rustos_user_abi::syscall::VfsStatFsWire, i64> {
    let bytes = response
        .payload
        .get(..response.payload_len as usize)
        .ok_or(LINUX_EINVAL)?;
    rustos_user_abi::syscall::VfsStatFsWire::from_bytes(bytes).ok_or(LINUX_EINVAL)
}

fn vfs_statfs_to_wire(st: super::super::kernel_vfs::types::VfsStatFs) -> rustos_user_abi::syscall::VfsStatFsWire {
    rustos_user_abi::syscall::VfsStatFsWire {
        f_type: st.f_type,
        f_bsize: st.f_bsize,
        f_blocks: st.f_blocks,
        f_bfree: st.f_bfree,
        f_bavail: st.f_bavail,
        f_files: st.f_files,
        f_ffree: st.f_ffree,
        f_namelen: st.f_namelen,
        f_frsize: st.f_frsize,
        f_flags: st.f_flags,
        ..Default::default()
    }
}

pub(crate) fn kernel_vfs_statfs_path(
    path: &str,
) -> Result<rustos_user_abi::syscall::VfsStatFsWire, i64> {
    let remote_path = match super::super::kernel_vfs::statfs_path(path) {
        super::super::kernel_vfs::StatfsOutcome::Local(res) => return res.map(vfs_statfs_to_wire),
        super::super::kernel_vfs::StatfsOutcome::Remote { canonical } => canonical,
    };
    let mut request = new_vfs_request(VFS_IPC_OP_STATFS);
    request.arg0 = 0;
    populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &remote_path)?;
    decode_vfs_statfs_response(&call_vfs_path_query(&request)?)
}

pub(crate) fn kernel_vfs_fstatfs(
    fd: u64,
) -> Result<rustos_user_abi::syscall::VfsStatFsWire, i64> {
    if let Some(multitask::KernelHandle::KernelVfs(kv)) = current_kernel_handle(fd) {
        let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(&kv)
            .ok_or(LINUX_EBADF)?;
        return Ok(vfs_statfs_to_wire(desc.statfs()));
    }
    if let Some(remote) = current_remote_vfs_handle(fd) {
        let stamp = remote
            .attr_cacheable()
            .then(|| super::vfs_attr_coherence::stable_stamp(
            super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
        ))
            .flatten();
        if let Some(wire) = stamp.and_then(|stamp| remote.description().cached_statfs(stamp)) {
            return Ok(wire);
        }
        let mut request = new_vfs_request(VFS_IPC_OP_STATFS);
        request.arg0 = 1;
        request.fd = fd;
        request.remote_id = remote.remote_id();
        let wire = decode_vfs_statfs_response(&call_vfs_checked(&request)?)?;
        if let Some(stamp) = stamp {
            remote.description().store_statfs(stamp, wire);
        }
        return Ok(wire);
    }
    if current_fd_exists(fd) {
        return Ok(rustos_user_abi::syscall::VfsStatFsWire {
            f_type: 0x0102_1994,
            f_bsize: 4096,
            f_namelen: 255,
            f_frsize: 4096,
            ..Default::default()
        });
    }
    Err(LINUX_EBADF)
}

pub fn syscall_linux_vfs_statfs(path_ptr: u64, buf_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let path = copy_current_user_path(path_ptr, VFS_IPC_PATH_CAPACITY)?;
        let wire = kernel_vfs_statfs_path(&path)?;
        write_user_bytes_as(buf_ptr, &wire.to_bytes())
    })())
}

pub fn syscall_linux_vfs_fstatfs(fd: u64, buf_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let wire = kernel_vfs_fstatfs(fd)?;
        write_user_bytes_as(buf_ptr, &wire.to_bytes())
    })())
}

pub fn syscall_linux_vfs_mount(
    _source_ptr: u64,
    target_ptr: u64,
    _fstype_ptr: u64,
    _flags: u64,
) -> u64 {
    linux_unit_result((|| {
        let _path = copy_current_user_path(target_ptr, VFS_IPC_PATH_CAPACITY)?;
        Err(LINUX_EOPNOTSUPP)
    })())
}

/// Copy the caller's wait request in, hold it in the console broker until the
/// graph moves past the generation it presented, and copy the answer back.
fn console_wait_graph(arg: u64) -> Result<u64, i64> {
    let mut request =
        read_user_struct_as::<rustos_user_abi::console::ConsoleWaitGraphRequest>(arg)?;
    if request.reserved != 0 {
        return Err(LINUX_EINVAL);
    }
    request.generation = super::ipc_helpers::console_graph_readiness_via_sessiond(
        request.generation,
        u64::from(request.wait_ms),
    )?;
    write_user_struct_as(arg, &request)?;
    Ok(0)
}

pub fn syscall_linux_vfs_umount2(target_ptr: u64, _flags: u64) -> u64 {
    linux_unit_result((|| {
        let _path = copy_current_user_path(target_ptr, VFS_IPC_PATH_CAPACITY)?;
        Err(LINUX_EOPNOTSUPP)
    })())
}

pub fn syscall_linux_ioctl(fd: u64, request_number: u64, arg: u64) -> u64 {
    // Pipes and eventfds are kernel-local: devmgrd has nothing to route.
    if let Some(local) = super::local_fd::current_local_fd(fd) {
        return super::local_fd::ioctl(&local, request_number, arg);
    }
    if request_number == linux_abi::FIONREAD
        && let Some(result) = super::vfs_socket::try_inotify_fionread(fd, arg)
    {
        return result;
    }
    if request_number == linux_abi::FIONREAD
        && let Some(token) = current_kernel_handle(fd).and_then(|handle| match handle {
            multitask::KernelHandle::InetSocket(socket) => Some(socket.token_id()),
            _ => None,
        })
    {
        return linux_unit_result((|| {
            let (_, payload) = kernel_netd_raw_socket_op(
                rustos_user_abi::syscall::SYSCALL_OFFLOAD_OP_LINUX_IOCTL,
                fd,
                [request_number, 0, 0, 0, 0],
                &[],
                None,
            )?;
            let mut val = decode_fixed_response::<i32>(&payload)?;
            if super::super::stream_tx::enabled()
                && let Some(avail) = super::super::stream_tx::rx_avail(token)
            {
                val = val.saturating_add(i32::try_from(avail).unwrap_or(i32::MAX));
            }
            write_user_struct_as(arg, &val)
        })());
    }
    // A console-graph wait is answered by the console broker holding the reply
    // until the graph moves. Asking devmgrd to authorize and forward it would
    // park devmgrd's single serving loop for the whole wait, stalling every
    // unrelated device ioctl behind a call whose entire purpose is to block.
    // Console read, write, and per-session readiness already take this direct
    // rail for the same reason. The console handle is the authority: a caller
    // without one is refused here, before the broker is reached.
    if request_number == rustos_user_abi::console::CONSOLE_IOCTL_WAIT_GRAPH {
        return linux_result(
            console_graph_wait_authority(fd).and_then(|()| console_wait_graph(arg)),
        );
    }
    linux_result((|| {
        let route = if ioctl_is_direct_display_present(request_number)
            || ioctl_is_display_policy_request(request_number)
                && ipc_ops::current_process_has_service_capability(ServiceCapability::UiPolicy)
        {
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DIRECT
        } else {
            match ioctl_route_via_devmgrd(fd, request_number) {
                Ok(route) => route,
                Err(_) if !ipc_ops::service_registered(linux_abi::IPC_SERVICE_DEVMGRD) => {
                    rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DIRECT
                }
                Err(errno) => return Err(errno),
            }
        };
        match route {
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY => {
                if !current_kernel_handle(fd).is_some_and(|handle| is_console_handle(&handle)) {
                    return Err(LINUX_ENOTTY);
                }
                ioctl_tty_via_sessiond(fd, request_number, arg)
            }
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DEVMGRD
            | rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT => {
                ioctl_device_via_devmgrd(fd, request_number, arg)
            }
            rustos_user_abi::syscall::DEVMGRD_IOCTL_ROUTE_DIRECT => {
                crate::user::sysops::device::ioctl_current_process_fd(fd, request_number, arg)
                    .map_err(super::super::broker_ops::device_sysop_error_to_linux_errno)
            }
            _ => Err(LINUX_EINVAL),
        }
    })())
}

fn is_console_handle(handle: &multitask::KernelHandle) -> bool {
    matches!(handle, multitask::KernelHandle::Console(_))
}

/// True for a handle opened on the console *device*, which is what a process
/// that serves the console gets from `open(CONSOLE_PATH)`.
///
/// This is deliberately not [`is_console_handle`]. That one is true only for a
/// process's own stdin/stdout/stderr, the handles a shell holds for its single
/// session; the compositor never has one, because it reaches the console as a
/// device. Guarding a compositor-only call with the shell's handle kind is how
/// the graph wait came to fail `ENOTTY` on every call it ever received.
fn is_console_device_handle(handle: &multitask::KernelHandle) -> bool {
    matches!(handle, multitask::KernelHandle::Device(device)
        if device.device_id() == crate::io::device::DeviceId::Console)
}

/// Identifies the handle kind behind an fd, for refusal diagnostics only.
///
/// The milestone log carries integers, not strings, so a refusal reports which
/// kind it actually found rather than only that it found the wrong one. Naming
/// the kind is the whole diagnostic: the guard that failed here was rejecting
/// a handle nobody had yet established the kind of.
fn kernel_handle_kind_code(handle: &multitask::KernelHandle) -> u64 {
    match handle {
        multitask::KernelHandle::Console(_) => rustos_user_abi::handle_kind::HANDLE_KIND_CONSOLE,
        multitask::KernelHandle::Device(_) => rustos_user_abi::handle_kind::HANDLE_KIND_DEVICE,
        multitask::KernelHandle::Epoll(_) => rustos_user_abi::handle_kind::HANDLE_KIND_EPOLL,
        multitask::KernelHandle::InetSocket(_) => rustos_user_abi::handle_kind::HANDLE_KIND_INET_SOCKET,
        multitask::KernelHandle::Memfd(_) => rustos_user_abi::handle_kind::HANDLE_KIND_MEMFD,
        multitask::KernelHandle::KernelVfs(_) => {
            rustos_user_abi::handle_kind::HANDLE_KIND_KERNEL_VFS
        }
        multitask::KernelHandle::RemoteVfs(_) => rustos_user_abi::handle_kind::HANDLE_KIND_REMOTE_VFS,
        multitask::KernelHandle::UnixSocket(_) => {
            rustos_user_abi::handle_kind::HANDLE_KIND_SOCKET
        }
        multitask::KernelHandle::VfsDirectory(_) => rustos_user_abi::handle_kind::HANDLE_KIND_VFS_DIRECTORY,
        multitask::KernelHandle::DisplaySurface(_) => rustos_user_abi::handle_kind::HANDLE_KIND_DISPLAY_SURFACE,
        multitask::KernelHandle::DeviceBuffer(_) => rustos_user_abi::handle_kind::HANDLE_KIND_DEVICE_BUFFER,
        multitask::KernelHandle::VirtgpuPrime(_) => rustos_user_abi::handle_kind::HANDLE_KIND_VIRTGPU_PRIME,
        multitask::KernelHandle::Pipe(_) => rustos_user_abi::handle_kind::HANDLE_KIND_PIPE,
        multitask::KernelHandle::EventFd(_) => rustos_user_abi::handle_kind::HANDLE_KIND_EVENTFD,
        multitask::KernelHandle::SyncFile(_) => rustos_user_abi::handle_kind::HANDLE_KIND_SYNC_FILE,
        multitask::KernelHandle::TimerFd(_) => rustos_user_abi::handle_kind::HANDLE_KIND_TIMERFD,
        multitask::KernelHandle::Job(_) => rustos_user_abi::handle_kind::HANDLE_KIND_JOB,
    }
}

const CONSOLE_GRAPH_REFUSAL_NO_HANDLE: u64 = 1;
const CONSOLE_GRAPH_REFUSAL_WRONG_HANDLE_KIND: u64 = 2;
const CONSOLE_GRAPH_REFUSAL_NO_CAPABILITY: u64 = 3;

/// May this caller wait on the console graph?
///
/// The refusals are deliberately distinguishable, and a refused wait is
/// reported rather than merely returned. The single caller of this rail turns
/// a failed wait into a polling fallback, so a refusal that says nothing here
/// is indistinguishable from an idle console at every layer above - which is
/// exactly how a rail that had never once answered went unnoticed while the
/// compositor polled the broker roughly two hundred times a second.
fn console_graph_wait_authority(fd: u64) -> Result<(), i64> {
    let Some(handle) = current_kernel_handle(fd) else {
        report_console_graph_wait_refusal(CONSOLE_GRAPH_REFUSAL_NO_HANDLE, 0);
        return Err(LINUX_EBADF);
    };
    if !is_console_device_handle(&handle) {
        report_console_graph_wait_refusal(
            CONSOLE_GRAPH_REFUSAL_WRONG_HANDLE_KIND,
            kernel_handle_kind_code(&handle),
        );
        return Err(LINUX_ENOTTY);
    }
    // The graph is every session at once, which is the display policy owner's
    // subject and no single session's. A shell holds a console handle for its
    // own session and is served by the per-session readiness subject instead.
    if !ipc_ops::current_process_has_service_capability(
        ServiceCapability::UiPolicy,
    ) {
        report_console_graph_wait_refusal(CONSOLE_GRAPH_REFUSAL_NO_CAPABILITY, 0);
        return Err(LINUX_EPERM);
    }
    Ok(())
}

/// Reports the first few graph-wait refusals, then falls silent. A refusal
/// repeats at the caller's polling rate, so this must never be unbounded.
///
/// `arg0` carries the refusing process, `arg1` packs the reason in its high
/// half and, for a wrong handle kind, the kind that was actually found in its
/// low half.
fn report_console_graph_wait_refusal(reason: u64, handle_kind: u64) {
    use core::sync::atomic::{AtomicU64, Ordering};
    const REPORTED_REFUSAL_BUDGET: u64 = 4;
    // ORDERING: Relaxed is exact; this counter owns diagnostics only.
    static REPORTED_REFUSALS: AtomicU64 = AtomicU64::new(0);
    if REPORTED_REFUSALS.fetch_add(1, Ordering::Relaxed) >= REPORTED_REFUSAL_BUDGET {
        return;
    }
    let process_id = multitask::current_user_snapshot()
        .map(|snapshot| snapshot.process_id())
        .unwrap_or(0);
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "console-graph-wait-refused",
        process_id,
        (reason << 32) | (handle_kind & 0xffff_ffff),
    );
}

fn ioctl_is_direct_display_present(request_number: u64) -> bool {
    rustos_user_abi::device::display_ioctl_is_present_path(request_number)
}

fn ioctl_is_display_policy_request(request_number: u64) -> bool {
    rustos_user_abi::device::display_ioctl_is_known(request_number)
}

/// Linux `UIO_MAXIOV`. The payload copy below is bounded by the offload
/// capacity, not by the vector count, so the count is only a parse limit.
const NETD_MAX_IOVEC_COUNT: usize = 1024;

/// Whether `O_NONBLOCK` on the descriptor forbids this operation from waiting.
///
/// `poll` and `connect` are deliberately absent: waiting is the entire point of
/// one, and the other answers a non-blocking caller with `EINPROGRESS` rather
/// than by returning early.
fn socket_op_honours_nonblock(op: u16) -> bool {
    matches!(
        op,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
            | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
            | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
            | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
    )
}

pub(crate) fn kernel_netd_poll_fd(fd: u64, events: u32, timeout_ms: u64) -> Result<u32, i64> {
    let snapshot = snapshot_socket(fd).ok_or(LINUX_ENOTSOCK)?;
    let outcomes = super::vfs_socket::poll_netd_socket_batch(&[(snapshot.token(), events)], timeout_ms)?;
    match outcomes.first() {
        Some(Ok((revents, _))) => Ok(*revents),
        Some(Err(errno)) => Err(*errno),
        None => Ok(0),
    }
}

pub(crate) fn kernel_netd_raw_socket_op(
    op: u16,
    fd: u64,
    args: [u64; 5],
    in_payload: &[u8],
    timeout_ms: Option<u64>,
) -> Result<(i64, Vec<u8>), i64> {
    let mut request: NetdStagedRequest<512> = new_netd_staged_request(op);
    request.arg0 = fd;
    request.arg1 = args[0];
    request.arg2 = args[1];
    request.arg3 = args[2];
    request.arg4 = args[3];
    request.arg5 = args[4];
    let _socket = populate_netd_socket_token(&mut request.header).ok_or(LINUX_ENOTSOCK)?;
    if in_payload.len() > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    if !in_payload.is_empty() {
        request.write_payload(in_payload)?;
    }
    let deadline_class = timeout_ms.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        super::ipc_helpers::deadline::netd_timeout_class(op)
    });
    request.deadline_ns = netd_deadline_after_class(deadline_class, timeout_ms);
    let response = match timeout_ms {
        Some(ms) => call_netd_staged_request_with_timeout(&mut request, ms)?,
        None => call_netd_staged_request(&mut request)?,
    };
    let len = usize::try_from(response.payload_len).map_err(|_| LINUX_EINVAL)?;
    if len > response.payload().len() {
        return Err(LINUX_EINVAL);
    }
    Ok((response.value as i64, response.payload()[..len].to_vec()))
}

pub fn syscall_linux_net4(op: u16, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> u64 {
    syscall_linux_net6(op, arg0, arg1, arg2, arg3, 0, 0)
}

pub fn syscall_linux_net6(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> u64 {
    syscall_linux_net6_with_timeout(op, arg0, arg1, arg2, arg3, arg4, arg5, None)
}

/// The same offload with an explicit completion bound.
///
/// Without one every netd call takes the bulk-data rail, 30 seconds, including
/// a receive on a socket the caller opened non-blocking. uiserver's Wayland
/// dispatch reads its client sockets that way, and the instrumented run named
/// the exact call: "phase=wayland step=dispatch elapsed_ms=3165", the
/// compositor watchdog killing the process inside libwayland's per-client
/// dispatch. `V5-WAYLAND-HOL-013` is that block.
///
/// A caller that declared O_NONBLOCK has already accepted `EAGAIN` as an
/// answer, so bounding its receive costs it nothing it did not agree to - but
/// only if the bound reports `EAGAIN`. The first attempt at this let
/// `ETIMEDOUT` reach the caller and the run came back with a 30-second callback
/// gap and two windows, because the whole Wayland dispatch model is built on
/// `EAGAIN` being the ordinary, non-fatal answer on a ready-but-empty socket
/// and treats anything else as a broken client.
///
/// Callers do not have to ask for the bound. Bounding it at the two `read`/
/// `write` call sites left `sendmsg` and `recvmsg` on the bulk rail, and those
/// are the calls libwayland actually makes - it needs the control message for
/// fd passing, so every compositor flush and every client read is a `sendmsg`
/// or a `recvmsg`, never a `sendto` or a `recvfrom`. The run said so directly:
/// "phase=wayland step=callback-flush elapsed_ms=3075", the watchdog killing
/// uiserver inside `wl_display_flush_clients` at t=33.6s, and WayClick took a
/// broken pipe one line later. So the rail is chosen here, once, from the
/// descriptor's own `O_NONBLOCK` - the single place that already knows both
/// the operation and the flags the caller opened the socket with.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the six-argument Linux socket offload plus its completion bound"
)]
pub fn syscall_linux_net6_with_timeout(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    timeout_ms: Option<u64>,
) -> u64 {
    if timeout_ms.is_none() && op == SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT
        && arg1 == linux_abi::SOL_SOCKET && arg2 == linux_abi::SO_RCVBUF
        && let Some(buffer) = inet_projection(arg0, false, rustos_user_abi::netd_socket_options::Slot::load)
    {
        return linux_result(write_current_sockopt_payload(arg3, arg4, &buffer.to_ne_bytes()).map(|()| 0));
    }
    if timeout_ms.is_none() && op == SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        && let Some(name) = inet_projection(arg0, true, rustos_user_abi::netd_socket_options::Slot::local_v4)
    {
        return linux_result(write_current_sockaddr_payload(arg1, arg2, &name).map(|()| 0));
    }
    if timeout_ms.is_none() && super::super::stream_tx::udp::enabled() {
        if let Some(result) = try_udp_receive(op, arg0, arg1, arg2, arg3, arg4, arg5) {
            return linux_result(result);
        }
        if let Some(result) = try_udp_send(op, arg0, arg1, arg2, arg3, arg4, arg5) {
            return linux_result(result);
        }
    }
    if timeout_ms.is_none() && op == SYSCALL_OFFLOAD_OP_LINUX_SENDTO {
        if let Some(result) = try_compact_udp_sendto(arg0, arg1, arg2, arg3, arg4, arg5) {
            return linux_result(result);
        }
    }
    if super::super::stream_tx::enabled() && timeout_ms.is_none() {
        match op {
            SYSCALL_OFFLOAD_OP_LINUX_SENDTO
                if arg2 != 0
                    && arg4 == 0
                    && arg5 == 0
                    && arg3
                        & !(linux_abi::MSG_DONTWAIT
                            | linux_abi::MSG_NOSIGNAL
                            | linux_abi::MSG_MORE)
                        == 0 =>
            {
                if let Some(admitted) = try_stream_send(arg0, arg1, arg2, arg3) {
                    return linux_result(admitted);
                }
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
                if arg2 != 0
                    && arg3
                        & !(linux_abi::MSG_DONTWAIT
                            | linux_abi::MSG_NOSIGNAL
                            | linux_abi::MSG_PEEK)
                        == 0 =>
            {
                if let Some(received) = try_stream_recv(arg0, arg1, arg2, arg3, arg4, arg5, None) {
                    return linux_result(received);
                }
            }
            SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
                if arg2
                    & !(linux_abi::MSG_DONTWAIT
                        | linux_abi::MSG_NOSIGNAL
                        | linux_abi::MSG_MORE)
                    == 0 =>
            {
                if let Some(admitted) = try_stream_sendmsg(arg0, arg1, arg2) {
                    return linux_result(admitted);
                }
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
                if arg2
                    & !(linux_abi::MSG_DONTWAIT
                        | linux_abi::MSG_NOSIGNAL
                        | linux_abi::MSG_PEEK)
                    == 0 =>
            {
                if let Some(received) = try_stream_recvmsg(arg0, arg1, arg2, None) {
                    return linux_result(received);
                }
            }
            _ => {}
        }
    }
    let result = syscall_linux_net6_once(op, arg0, arg1, arg2, arg3, arg4, arg5, timeout_ms);
    if result != linux_errno(LINUX_EAGAIN) || timeout_ms.is_some() {
        return result;
    }
    if op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT {
        let blocking_accept = snapshot_socket(arg0)
            .is_some_and(|snapshot| snapshot.status_flags & linux_abi::O_NONBLOCK == 0);
        if !blocking_accept {
            return result;
        }
        return wait_and_retry_local_receive(arg0, || {
            syscall_linux_net6_once(op, arg0, arg1, arg2, arg3, arg4, arg5, None)
        });
    }
    result
}

/// Pin descriptor identity under the same lock used by close. The snapshot
/// read is scalar and completes before the potentially faulting user copy.
fn inet_projection<T>(
    fd: u64,
    ipv4_only: bool,
    read: fn(&rustos_user_abi::netd_socket_options::Slot, u64) -> Option<T>,
) -> Option<T> {
    use super::vfs_socket::{pin_netd_socket_ref, release_netd_socket_ref};

    let (token, epoch) = multitask::with_current_user_process_state(|_, _, state| {
        let entry = state.handles().get_entry(fd)?;
        let multitask::KernelHandle::InetSocket(socket) = entry.handle() else {
            return None;
        };
        if !(socket.domain() == linux_abi::AF_INET || (!ipv4_only && socket.domain() == linux_abi::AF_INET6))
            || !matches!(socket.type_(), linux_abi::SOCK_STREAM | linux_abi::SOCK_DGRAM)
        {
            return None;
        }
        let token = socket.token_id();
        Some((token, pin_netd_socket_ref(token).ok()?))
    }).flatten()?;
    let result = super::super::stream_tx::socket_options::sample(token, epoch, read);
    release_netd_socket_ref(token);
    result
}

fn pin_stream_socket(
    fd: u64,
    need_right: kernel_object::api::SocketHandleRights,
    expected: Option<u64>,
) -> Option<(u64, u64, u64)> {
    pin_ring_socket(fd, need_right, expected, linux_abi::SOCK_STREAM)
}

fn pin_ring_socket(
    fd: u64,
    need_right: kernel_object::api::SocketHandleRights,
    expected: Option<u64>,
    socket_type: u64,
) -> Option<(u64, u64, u64)> {
    use super::vfs_socket::pin_netd_socket_ref;

    // Pin the exact description while the fd table is stable, not a later
    // lookup of the numeric fd. A concurrent last close must not run FIN in
    // the middle of the user copy or let token reuse redirect the I/O.
    multitask::with_current_user_process_state(|_, _, state| {
        let entry = state.handles().get_entry(fd)?;
        let multitask::KernelHandle::InetSocket(socket) = entry.handle() else {
            return None;
        };
        if socket.type_() != socket_type
            || !matches!(socket.domain(), linux_abi::AF_INET | linux_abi::AF_INET6)
            || !matches!(entry.rights(), kernel_object::api::HandleRights::Socket(rights)
                if rights.contains(need_right))
        {
            return None;
        }
        let token = socket.token_id();
        if expected.is_some_and(|expected| expected != token) {
            return None;
        }
        let epoch = pin_netd_socket_ref(token).ok()?;
        Some((token, epoch, entry.status_flags()))
    })
    .flatten()
}

fn try_udp_receive(op: u16, fd: u64, ptr: u64, arg2: u64, arg3: u64, addr: u64, addrlen: u64) -> Option<LinuxResult<u64>> {
    use super::vfs_socket::release_netd_socket_ref;

    let flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => arg3,
        SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => arg2,
        _ => return None,
    };
    const SUPPORTED: u64 = linux_abi::MSG_DONTWAIT | linux_abi::MSG_PEEK
        | linux_abi::MSG_TRUNC | linux_abi::MSG_CMSG_CLOEXEC;
    if flags & !SUPPORTED != 0 {
        return None;
    }
    let (token, epoch, status) = pin_ring_socket(
        fd, kernel_object::api::SocketHandleRights::RECV, None, linux_abi::SOCK_DGRAM,
    )?;
    let nonblocking = status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let peek = flags & linux_abi::MSG_PEEK != 0;
    let result = super::super::stream_tx::udp::try_read(token, epoch, nonblocking, peek, |data, address| {
        let copied = if op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM {
            let copied = data.len().min(usize::try_from(arg2).map_err(|_| LINUX_EINVAL)?);
            if copied != 0 {
                write_user_bytes_as(ptr, &data[..copied])?;
            }
            if addr != 0 && addrlen != 0 {
                write_current_sockaddr_payload(addr, addrlen, address)?;
            }
            copied
        } else {
            let mut header: linux_abi::LinuxMsghdr = read_user_struct_as(ptr)?;
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            let copied = data.len().min(iovec_payload_total_len(&iovecs)?);
            write_current_iovec_payload(&iovecs, &data[..copied])?;
            write_msghdr_name(&mut header, address, UserCopyMode::AddressSpace)?;
            header.msg_controllen = 0;
            header.msg_flags = if copied < data.len() { linux_abi::MSG_TRUNC as u32 } else { 0 };
            write_user_struct_as(ptr, &header)?;
            copied
        };
        Ok(if flags & linux_abi::MSG_TRUNC != 0 { data.len() } else { copied } as u64)
    });
    release_netd_socket_ref(token);
    result
}

fn read_udp_sockaddr(addr_ptr: u64, addr_len: u64, buf: &mut [u8; 28]) -> Option<LinuxResult<usize>> {
    if addr_ptr == 0 || addr_len == 0 {
        return Some(Ok(0));
    }
    let raw_len = usize::try_from(addr_len).ok()?;
    if raw_len < 16 {
        return None;
    }
    if let Err(errno) = read_user_bytes_as(addr_ptr, &mut buf[..16]) {
        return Some(Err(errno));
    }
    let family = u16::from_le_bytes([buf[0], buf[1]]) as u64;
    if family == linux_abi::AF_INET {
        return Some(Ok(16));
    }
    if family == linux_abi::AF_INET6 && raw_len >= 28 {
        let Some(tail_ptr) = addr_ptr.checked_add(16) else {
            return Some(Err(LINUX_EFAULT));
        };
        if let Err(errno) = read_user_bytes_as(tail_ptr, &mut buf[16..28]) {
            return Some(Err(errno));
        }
        return Some(Ok(28));
    }
    None
}

fn try_udp_send(
    op: u16,
    fd: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> Option<LinuxResult<u64>> {
    use super::vfs_socket::release_netd_socket_ref;

    let flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO => arg3,
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => arg2,
        _ => return None,
    };
    const SUPPORTED: u64 =
        linux_abi::MSG_DONTWAIT | linux_abi::MSG_NOSIGNAL | linux_abi::MSG_MORE;
    if flags & !SUPPORTED != 0 {
        return None;
    }
    let (token, epoch, status) = pin_ring_socket(
        fd,
        kernel_object::api::SocketHandleRights::SEND,
        None,
        linux_abi::SOCK_DGRAM,
    )?;
    let nonblocking = status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let mut addr_buf = [0_u8; 28];
    let result = if op == SYSCALL_OFFLOAD_OP_LINUX_SENDTO {
        let Ok(len) = usize::try_from(arg2) else {
            release_netd_socket_ref(token);
            return Some(Err(LINUX_EINVAL));
        };
        match read_udp_sockaddr(arg4, arg5, &mut addr_buf) {
            Some(Ok(addr_len)) => super::super::stream_tx::udp::try_send_with(
                token,
                epoch,
                len,
                flags as u32,
                &addr_buf[..addr_len],
                nonblocking,
                |dst| read_user_bytes_as(arg1, dst),
            ),
            Some(Err(e)) => Some(Err(e)),
            None => None,
        }
    } else {
        let header: linux_abi::LinuxMsghdr = match read_user_struct_as(arg1) {
            Ok(h) => h,
            Err(e) => {
                release_netd_socket_ref(token);
                return Some(Err(e));
            }
        };
        if header.msg_controllen != 0 {
            release_netd_socket_ref(token);
            return None;
        }
        let iovecs = match read_current_iovecs_payload(header.msg_iov, header.msg_iovlen) {
            Ok(v) => v,
            Err(e) => {
                release_netd_socket_ref(token);
                return Some(Err(e));
            }
        };
        let total_len = match iovec_payload_total_len(&iovecs) {
            Ok(n) => n,
            Err(e) => {
                release_netd_socket_ref(token);
                return Some(Err(e));
            }
        };
        match read_udp_sockaddr(header.msg_name, u64::from(header.msg_namelen), &mut addr_buf) {
            Some(Ok(addr_len)) => super::super::stream_tx::udp::try_send_with(
                token,
                epoch,
                total_len,
                flags as u32,
                &addr_buf[..addr_len],
                nonblocking,
                |dst| {
                    let mut off = 0_usize;
                    for iov in &iovecs {
                        let n = iov.iov_len as usize;
                        if n != 0 {
                            read_user_bytes_as(iov.iov_base, &mut dst[off..off + n])?;
                            off += n;
                        }
                    }
                    Ok(())
                },
            ),
            Some(Err(e)) => Some(Err(e)),
            None => None,
        }
    };
    release_netd_socket_ref(token);
    result
}

fn try_stream_send(fd: u64, ptr: u64, len: u64, flags: u64) -> Option<LinuxResult<u64>> {
    use super::vfs_socket::release_netd_socket_ref;

    let Ok(len) = usize::try_from(len) else {
        return Some(Err(LINUX_EINVAL));
    };
    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::SEND, None)?;
    let nonblocking =
        status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let result = super::super::stream_tx::try_send(token, epoch, ptr, len, nonblocking);
    release_netd_socket_ref(token);
    result
}

fn try_stream_recv(
    fd: u64,
    ptr: u64,
    len: u64,
    flags: u64,
    addr_ptr: u64,
    addrlen_ptr: u64,
    expected: Option<u64>,
) -> Option<LinuxResult<u64>> {
    use super::vfs_socket::release_netd_socket_ref;

    let Ok(len) = usize::try_from(len) else {
        return Some(Err(LINUX_EINVAL));
    };
    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::RECV, expected)?;
    let nonblocking =
        status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    let result = super::super::stream_tx::try_recv(
        token,
        epoch,
        ptr,
        len,
        flags,
        addr_ptr,
        addrlen_ptr,
        nonblocking,
    );
    release_netd_socket_ref(token);
    result
}

fn try_stream_sendmsg(fd: u64, msg_ptr: u64, flags: u64) -> Option<LinuxResult<u64>> {
    use super::vfs_socket::release_netd_socket_ref;

    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::SEND, None)?;
    if super::super::stream_tx::rx_avail(token).is_none() {
        release_netd_socket_ref(token);
        return None;
    }
    let result = (|| -> Option<LinuxResult<u64>> {
        let header: linux_abi::LinuxMsghdr = match read_user_struct_as(msg_ptr) {
            Ok(h) => h,
            Err(e) => return Some(Err(e)),
        };
        if header.msg_controllen != 0 {
            return None;
        }
        let iovecs = match read_current_iovecs_payload(header.msg_iov, header.msg_iovlen) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if let Err(e) = iovec_payload_total_len(&iovecs) {
            return Some(Err(e));
        }
        let nonblocking =
            status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
        let mut total_sent = 0_u64;
        for iov in iovecs {
            let Ok(len) = usize::try_from(iov.iov_len) else {
                return Some(Err(LINUX_EINVAL));
            };
            if len == 0 {
                continue;
            }
            let nb = nonblocking || total_sent != 0;
            match super::super::stream_tx::try_send(token, epoch, iov.iov_base, len, nb) {
                Some(Ok(n)) => {
                    total_sent += n;
                    if (n as usize) < len {
                        break;
                    }
                }
                Some(Err(LINUX_EAGAIN)) if total_sent != 0 => break,
                Some(Err(e)) => return Some(Err(e)),
                None => return if total_sent != 0 { Some(Ok(total_sent)) } else { None },
            }
        }
        Some(Ok(total_sent))
    })();
    release_netd_socket_ref(token);
    result
}

fn try_stream_recvmsg(fd: u64, msg_ptr: u64, flags: u64, expected: Option<u64>) -> Option<LinuxResult<u64>> {
    use super::vfs_socket::release_netd_socket_ref;

    let (token, epoch, status) =
        pin_stream_socket(fd, kernel_object::api::SocketHandleRights::RECV, expected)?;
    if super::super::stream_tx::rx_avail(token).is_none() {
        release_netd_socket_ref(token);
        return None;
    }
    let result = (|| -> Option<LinuxResult<u64>> {
        let mut header: linux_abi::LinuxMsghdr = match read_user_struct_as(msg_ptr) {
            Ok(h) => h,
            Err(e) => return Some(Err(e)),
        };
        let iovecs = match read_current_iovecs_payload(header.msg_iov, header.msg_iovlen) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        if let Err(e) = iovec_payload_total_len(&iovecs) {
            return Some(Err(e));
        }
        let nonblocking =
            status & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
        let peek = flags & linux_abi::MSG_PEEK != 0;
        let mut total_recv = 0_u64;
        for iov in iovecs {
            let Ok(len) = usize::try_from(iov.iov_len) else {
                return Some(Err(LINUX_EINVAL));
            };
            if len == 0 {
                continue;
            }
            if peek && total_recv != 0 {
                break;
            }
            let nb = nonblocking || total_recv != 0;
            match super::super::stream_tx::try_recv(
                token,
                epoch,
                iov.iov_base,
                len,
                flags,
                0,
                0,
                nb,
            ) {
                Some(Ok(0)) => break,
                Some(Ok(n)) => {
                    total_recv += n;
                    if (n as usize) < len {
                        break;
                    }
                }
                Some(Err(LINUX_EAGAIN)) if total_recv != 0 => break,
                Some(Err(e)) => return Some(Err(e)),
                None => return if total_recv != 0 { Some(Ok(total_recv)) } else { None },
            }
        }
        if let Err(e) = write_msghdr_name(&mut header, &[], UserCopyMode::AddressSpace) {
            return Some(Err(e));
        }
        header.msg_controllen = 0;
        header.msg_flags = 0;
        if let Err(e) = write_user_struct_as(msg_ptr, &header) {
            return Some(Err(e));
        }
        Some(Ok(total_recv))
    })();
    release_netd_socket_ref(token);
    result
}

/// `SO_RCVTIMEO` (`struct timeval`), the only socket option the wait loop
/// reads from netd.
const LINUX_SO_RCVTIMEO: u64 = 20;
/// Longest single readiness wait: bounds how late a signal or a lapsed
/// `SO_RCVTIMEO` is noticed.
const LOCAL_RECEIVE_WAIT_SLICE_MS: u64 = 100;

/// Receive timeout in milliseconds from netd (`None` = wait forever).
fn local_receive_timeout_ms(fd: u64) -> Option<u64> {
    let args = [linux_abi::SOL_SOCKET, LINUX_SO_RCVTIMEO, 0, 0, 0];
    let (_, payload) = kernel_netd_raw_socket_op(SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT, fd, args, &[], Some(500)).ok()?;
    let seconds = i64::from_ne_bytes(payload.get(0..8)?.try_into().ok()?);
    let micros = i64::from_ne_bytes(payload.get(8..16)?.try_into().ok()?);
    let total_us = seconds.checked_mul(1_000_000)?.checked_add(micros)?;
    (total_us > 0).then(|| (total_us as u64).div_ceil(1000))
}

/// A blocking receive on a local (AF_UNIX / AF_NETLINK) socket that found its
/// queue empty: netd answers `EAGAIN`, so the *caller side* of the syscall owns
/// the wait. It parks on netd's deferred local-poll machinery (the same wait
/// `poll`/`epoll` use) in bounded slices and retries the receive, returning
/// `EINTR` on a deliverable signal and `EAGAIN` once `SO_RCVTIMEO` lapses.
fn wait_and_retry_local_receive(fd: u64, mut receive: impl FnMut() -> u64) -> u64 {
    let start = crate::arch::rtc::ticks();
    let timeout_ms = local_receive_timeout_ms(fd);
    let wait_res: LinuxResult<u64> = (|| loop {
        if super::poll_epoll::has_unmasked_pending_signal() {
            return Err(LINUX_EINTR);
        }
        let elapsed = crate::arch::rtc::ticks()
            .saturating_sub(start)
            .saturating_mul(1000)
            .saturating_div(crate::arch::rtc::ticks_per_second().max(1));
        let slice = match timeout_ms {
            Some(limit) if elapsed >= limit => return Err(LINUX_EAGAIN),
            Some(limit) => (limit - elapsed).min(LOCAL_RECEIVE_WAIT_SLICE_MS),
            None => LOCAL_RECEIVE_WAIT_SLICE_MS,
        };
        match kernel_netd_poll_fd(fd, linux_abi::POLLIN as u32, slice.max(1)) {
            // Readable, hung up, or the slice lapsed: either way the receive
            // below is the authority.
            Ok(_) | Err(LINUX_ETIMEDOUT) => {}
            Err(errno) => return Err(errno),
        }
        let result = receive();
        if result != linux_errno(LINUX_EAGAIN) {
            return Ok(result);
        }
    })();
    linux_result(wait_res)
}

pub(super) fn current_fd_allows_write(fd: u64) -> bool {
    multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).is_some_and(|entry| {
            let rights = entry.rights();
            match rights {
                kernel_object::api::HandleRights::Socket(socket_rights) => {
                    socket_rights.contains(kernel_object::api::SocketHandleRights::SEND)
                }
                _ => rights.allows_write(),
            }
        })
    })
    .unwrap_or(false)
}

pub(super) fn netd_socket_write_bytes(
    snapshot: &SocketSnapshot,
    fd: u64,
    data: &[u8],
) -> Result<usize, i64> {
    if data.is_empty() {
        return Ok(0);
    }
    let nonblocking = snapshot.status_flags & linux_abi::O_NONBLOCK != 0;
    let timeout = nonblocking.then_some(netd_nonblocking_stream_reply_limit_ms());
    let class = timeout.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        super::ipc_helpers::deadline::netd_timeout_class(SYSCALL_OFFLOAD_OP_LINUX_SENDTO)
    });
    let mut operation = [0_u8; 16];
    nucleus_core::util::random::Random::new().fill_bytes(&mut operation);
    let mut request: NetdStagedRequest<512> = new_netd_staged_request(SYSCALL_OFFLOAD_OP_LINUX_SENDTO);
    request.socket_token = snapshot.token();
    request.deadline_ns = netd_deadline_after_class(class, timeout);
    request.operation_hi = u64::from_le_bytes(operation[..8].try_into().unwrap());
    request.operation_lo = u64::from_le_bytes(operation[8..].try_into().unwrap());
    request.arg0 = fd;
    request.status_flags = snapshot.status_flags;
    if request.operation_hi == 0 && request.operation_lo == 0 {
        request.operation_lo = 1;
    }
    let chunk_len = if snapshot.uses_netd_message() {
        let max_dgram = NETD_IPC_PAYLOAD_CAPACITY
            .saturating_sub(rustos_user_abi::syscall::netd_message::HEADER_SIZE);
        let chunk = &data[..data.len().min(max_dgram)];
        let needed = rustos_user_abi::syscall::netd_message::HEADER_SIZE + chunk.len();
        let dst = request.payload_mut(needed)?;
        request.payload_len = rustos_user_abi::syscall::netd_message::encode(
            dst,
            chunk,
            &[],
            0,
            &[],
        )
        .ok_or(LINUX_EMSGSIZE)? as u32;
        chunk.len()
    } else {
        let chunk = &data[..data.len().min(NETD_IPC_PAYLOAD_CAPACITY)];
        request.write_payload(chunk)?;
        chunk.len()
    };
    // A transport `ETIMEDOUT` here is an `Unknown` outcome: netd still runs the
    // queued send, so reporting `EAGAIN` would invite a duplicate send. Only
    // netd's own delivered `EAGAIN` (socket buffer full, nothing accepted) is
    // the retryable refusal.
    let response = if nonblocking {
        call_netd_staged_request_with_timeout(&mut request, netd_nonblocking_stream_reply_limit_ms())?
    } else {
        call_netd_staged_request(&mut request)?
    };
    if response.value > chunk_len as u64 {
        return Err(LINUX_EIO);
    }
    Ok(response.value as usize)
}

fn try_compact_udp_sendto(
    fd: u64,
    data_ptr: u64,
    len: u64,
    flags: u64,
    addr_ptr: u64,
    addr_len: u64,
) -> Option<Result<u64, i64>> {
    use rustos_user_abi::syscall::{
        NETD_COMPACT_ABI_VERSION, NETD_COMPACT_OP_UDP_TX_SLOT, NETD_UDP_TX_MAX_DATA_BYTES,
        NetdCompactRequest,
    };

    let snapshot = snapshot_socket(fd)?;
    let is_udp = matches!(
        &snapshot.handle,
        multitask::KernelHandle::InetSocket(s)
            if s.type_() == linux_abi::SOCK_DGRAM
                && (s.domain() == linux_abi::AF_INET || s.domain() == linux_abi::AF_INET6)
                && (s.protocol() == 0 || s.protocol() == 17)
    );
    if !is_udp {
        return None;
    }
    let nonblocking =
        snapshot.status_flags & linux_abi::O_NONBLOCK != 0 || flags & linux_abi::MSG_DONTWAIT != 0;
    if flags & !(linux_abi::MSG_DONTWAIT | linux_abi::MSG_NOSIGNAL | linux_abi::MSG_MORE) != 0 {
        return None;
    }
    let data_len = usize::try_from(len).ok()?;
    if data_len > NETD_UDP_TX_MAX_DATA_BYTES {
        return None;
    }
    let addr_copy_len = if snapshot.is_datagram() {
        if addr_ptr == 0 {
            0
        } else if addr_len < 16 {
            return Some(Err(LINUX_EINVAL));
        } else {
            16
        }
    } else if addr_ptr == 0 || addr_len == 0 {
        0
    } else if addr_len == 16 || addr_len == 28 {
        addr_len as usize
    } else {
        return None;
    };
    let (pid, tid) = multitask::current_user_log_ids()?;
    let slot = super::super::stream_tx::udp_tx::ClaimedUdpTxSlot::claim()?;
    if let Err(errno) = slot.write_from_user(
        pid,
        tid,
        snapshot.token(),
        flags as u32,
        addr_ptr,
        addr_copy_len,
        data_ptr,
        data_len,
    ) {
        slot.finish(false);
        return Some(Err(errno));
    }
    let timeout_ms = netd_nonblocking_stream_reply_limit_ms();
    let class = super::ipc_helpers::deadline::netd_timeout_class(SYSCALL_OFFLOAD_OP_LINUX_SENDTO);
    let capped_ms = class.cap_timeout_ms(timeout_ms);
    let budget_ms = u16::try_from(capped_ms.max(1)).unwrap_or(u16::MAX);
    let compact_req = NetdCompactRequest::udp_tx_slot(
        snapshot.token(),
        slot.slot_idx as u16,
        flags as u16,
        budget_ms,
    );
    match ipc_ops::try_netd_compact_call(&compact_req, class, Some(timeout_ms)) {
        Ok(Some(resp)) => {
            slot.finish(false);
            if resp.version() != NETD_COMPACT_ABI_VERSION
                || resp.op() != NETD_COMPACT_OP_UDP_TX_SLOT
            {
                return Some(Err(LINUX_EINVAL));
            }
            if resp.status() != 0 {
                if !nonblocking && i64::from(resp.status()) == LINUX_EAGAIN {
                    return None;
                }
                return Some(Err(i64::from(resp.status())));
            }
            if resp.value() as usize > data_len {
                return Some(Err(LINUX_EIO));
            }
            Some(Ok(u64::from(resp.value())))
        }
        Ok(None) => {
            slot.finish(false);
            None
        }
        Err(errno) => {
            slot.finish(errno == LINUX_ETIMEDOUT);
            Some(Err(errno))
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the six-argument Linux socket offload plus its completion bound"
)]
fn syscall_linux_net6_once(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
    timeout_ms: Option<u64>,
) -> u64 {
    let mut request: NetdStagedRequest<512> = new_netd_staged_request(op);
    request.arg0 = arg0;
    request.arg1 = arg1;
    request.arg2 = arg2;
    request.arg3 = arg3;
    request.arg4 = arg4;
    request.arg5 = arg5;
    let socket_snapshot = populate_netd_socket_token(&mut request.header);
    if socket_snapshot.is_none()
        && !matches!(
            op,
            SYSCALL_OFFLOAD_OP_LINUX_SOCKET | SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR
        )
    {
        let errno = multitask::with_current_user_process_state(|_, _, state| {
            missing_socket_snapshot_errno(state.handles(), arg0)
        })
        .unwrap_or(LINUX_EBADF);
        return linux_errno(errno);
    }
    let io_flags = match op {
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => arg2,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => arg3,
        _ => 0,
    };
    use rustos_user_abi::syscall::{NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF, NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF};
    if timeout_ms.is_none()
        && super::super::stream_tx::enabled()
        && ((op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM && arg2 != 0)
            || op == SYSCALL_OFFLOAD_OP_LINUX_RECVMSG)
        && io_flags & !(linux_abi::MSG_DONTWAIT | linux_abi::MSG_NOSIGNAL | linux_abi::MSG_PEEK) == 0
    {
        request.flags |= NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF;
    }
    let nonblocking_bound = timeout_ms.is_none()
        && socket_op_honours_nonblock(op)
        && (request.status_flags & linux_abi::O_NONBLOCK != 0
            || io_flags & (linux_abi::MSG_DONTWAIT | linux_abi::MSG_ERRQUEUE) != 0);
    // `O_NONBLOCK` bounds how long netd may wait for the *socket*, not how long
    // the reply may take: a send or receive whose reply deadline expires has
    // already been queued and still runs, so the caller cannot learn whether
    // bytes moved. Byte-moving ops therefore get the state-mutation lease, not
    // the interactive rail.
    let creates_socket=matches!(op,SYSCALL_OFFLOAD_OP_LINUX_SOCKET
        | SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR | SYSCALL_OFFLOAD_OP_LINUX_ACCEPT);
    let timeout_ms = if creates_socket {
        Some(timeout_ms.unwrap_or(rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS))
    } else if nonblocking_bound {
        // `socket_op_honours_nonblock` admits only byte-moving ops, so the
        // nonblocking rail is always the stream lease.
        debug_assert!(socket_op_moves_stream_bytes(op));
        Some(netd_nonblocking_stream_reply_limit_ms())
    } else {
        timeout_ms
    };
    // The wire deadline is fixed before payload preparation and is shared by
    // the service-side admission and our reply-cap wait. In particular, the
    // nonblocking rail must not enqueue with a fresh 16 ms wait after copying
    // a large control message.
    let deadline_class = timeout_ms.map_or(ipc_ops::ServiceIpcClass::BulkData, |_| {
        super::ipc_helpers::deadline::netd_timeout_class(op)
    });
    request.deadline_ns = netd_deadline_after_class(deadline_class, timeout_ms);
    linux_result((|| {
        populate_netd_request_payload(&mut request, socket_snapshot.as_ref())?;
        let call = |request: &mut NetdStagedRequest<512>| match timeout_ms {
            Some(timeout_ms) => call_netd_staged_request_with_timeout(request, timeout_ms),
            None => call_netd_staged_request(request),
        };
        let mut response = match call(&mut request) {
            Ok(response) => response,
            Err(errno)
                if op == SYSCALL_OFFLOAD_OP_LINUX_SOCKET
                    && errno == super::local_fd::LINUX_ENFILE
                    && ipc_ops::service_endpoint_epoch(
                        rustos_user_abi::syscall::IPC_SERVICE_NETD,
                    )
                    .is_some_and(super::vfs_socket::wait_for_pending_closes_on_enfile) =>
            {
                request.deadline_ns = netd_deadline_after_class(deadline_class, timeout_ms);
                call(&mut request)?
            }
            Err(errno) => return Err(errno),
        };
        if response.reserved1 & NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF != 0 {
            let token = Some(request.socket_token);
            let fast = if op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM {
                try_stream_recv(arg0, arg1, arg2, arg3, arg4, arg5, token)
            } else {
                try_stream_recvmsg(arg0, arg1, arg2, token)
            };
            if let Some(result) = fast {
                return result;
            }
            // The slot may have retired or reset. A handoff moves no data, so
            // retry the original request at most once, without a handoff.
            request.flags &= !NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF;
            response = call(&mut request)?;
        }
        consume_netd_response_payload(&request.header, &response, socket_snapshot.as_ref())?;
        Ok(response.value)
    })())
}

/// Operations whose completion moves bytes across a stream boundary.
///
/// These are exactly the operations for which "did it happen?" has an
/// observable answer that no later call can recover: a send that was accepted
/// cannot be un-accepted, and a receive that dequeued bytes cannot put them
/// back. `connect`, `bind`, `poll` and the option calls are all safely
/// repeatable and are deliberately absent.
pub(super) const fn socket_op_moves_stream_bytes(op: u16) -> bool {
    matches!(
        op,
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO
            | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
            | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
            | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
    )
}

/// Reply-wait bound of a nonblocking netd stream send/receive.
///
/// `O_NONBLOCK` bounds how long netd may wait for the *socket* (netd answers
/// `EAGAIN` itself, with nothing accepted); it does not bound how long the
/// reply may take. An expired reply wait is an `Unknown` outcome and is
/// reported as `ETIMEDOUT`, never `EAGAIN` (`service-concurrency-contract.md`
/// section 3), so the wait uses the state-mutation lease like the blocking path.
pub(super) const fn netd_nonblocking_stream_reply_limit_ms() -> u64 {
    rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS
}

pub(super) const STREAM_BREAK_ABANDONED_IN_FLIGHT: u64 = 5;

/// Names a point where this syscall is about to report an outcome that does not
/// match what netd already did to the stream.
///
/// # Why this exists as its own milestone
///
/// Every site that calls this has the same shape: netd has *already* committed
/// the byte movement, and the compat layer then fails on the way back. A stream
/// caller cannot tell that apart from "nothing happened", so it does the only
/// thing a stream caller can do - it retries. A retried send duplicates bytes on
/// the wire; a failed receive drops them. Both land on the peer as a byte stream
/// that no longer parses, and the peer reports it as a protocol error against
/// whatever message straddles the damage. That report names the victim, never
/// the cause, which is why the cause has to name itself here.
///
/// This is a diagnostic, not a repair. The repair is a replay slot keyed by the
/// stream position that `SocketStreamGuard` already maintains, matching the
/// operation-ID replay slot netd keeps for reference mutations. Until that
/// exists, this milestone is the only evidence that distinguishes a corrupted
/// stream from a misbehaving peer.
///
/// # Why the sampling bound is mandatory, not a nicety
///
/// `record_milestone` writes a synchronous debugcon line, and a debugcon line
/// was measured at roughly 335 us fixed plus 11.1 us per byte. Stream breaks
/// arrive in bursts by their nature - a compositor flush loop that retries a
/// rejected write retries it immediately - so an unbounded record here would
/// spend milliseconds of CPU per event inside a socket syscall and convert a
/// data-integrity fault into a hang. `contracts-abi.md` states the same rule
/// for `ipc-reply-timeout`: a high-frequency milestone stays in the bounded
/// in-kernel ring and must not emit a line per occurrence.
///
/// Each class keeps its own counter so a common class cannot mask a rare one,
/// and `arg1` carries the running total for that class, so a suppressed line is
/// still countable from the lines that do appear.
pub(super) fn record_stream_break_fields(
    class: u64,
    op: u16,
    socket_token: u64,
    detail: usize,
) {
    use core::sync::atomic::{AtomicU64, Ordering};
    // Indexed by class; slot 0 is unused so a class value maps directly.
    static STREAM_BREAKS: [AtomicU64; 6] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    const EARLY_STREAM_BREAK_SAMPLES: u64 = 8;

    let Some(counter) = STREAM_BREAKS.get(class as usize) else {
        return;
    };
    // ORDERING: Relaxed is exact; this counter owns diagnostics only and
    // orders nothing.
    let total = counter.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_STREAM_BREAK_SAMPLES && !total.is_power_of_two() {
        return;
    }
    // arg0=(class, offload op, running total for this class),
    // arg1=(socket token, class-specific detail: accepted bytes or errno).
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "socket-stream-break",
        (class << 48) | (u64::from(op) << 32) | (total & 0xffff_ffff),
        ((socket_token & 0xffff_ffff) << 32) | (detail as u64 & 0xffff_ffff),
    );
}

pub(super) const NETD_NANOS_PER_MILLI: u64 = 1_000_000;
const NETD_NANOS_PER_SECOND: u64 = 1_000_000_000;

/// The kernel's `CLOCK_MONOTONIC` conversion is the authority for compat
/// deadlines. It deliberately derives both request wire time and retry
/// accounting from the same RTC tick source that arms the reply waiter.
pub(super) fn netd_monotonic_nanos() -> u64 {
    let now = super::process_time::monotonic_timespec();
    u64::try_from(now.tv_sec)
        .unwrap_or(0)
        .saturating_mul(NETD_NANOS_PER_SECOND)
        .saturating_add(u64::try_from(now.tv_nsec).unwrap_or(0))
}

pub(super) fn netd_deadline_after_class(
    class: ipc_ops::ServiceIpcClass,
    requested_timeout_ms: Option<u64>,
) -> u64 {
    netd_deadline_after_ms(
        netd_monotonic_nanos(),
        requested_timeout_ms.map_or(class.timeout_ms(), |timeout_ms| {
            class.cap_timeout_ms(timeout_ms)
        }),
    )
}

pub(super) const fn netd_deadline_after_ms(now_ns: u64, timeout_ms: u64) -> u64 {
    now_ns.saturating_add(timeout_ms.saturating_mul(NETD_NANOS_PER_MILLI))
}

pub(super) fn netd_deadline_remaining_ms(deadline_ns: u64) -> Option<u64> {
    netd_deadline_remaining_ms_at(deadline_ns, netd_monotonic_nanos())
}

pub(super) const fn netd_deadline_remaining_ms_at(deadline_ns: u64, now_ns: u64) -> Option<u64> {
    if deadline_ns == 0 || now_ns >= deadline_ns {
        return None;
    }
    Some((deadline_ns - now_ns).div_ceil(NETD_NANOS_PER_MILLI))
}

pub(super) struct SocketSnapshot {
    pub(super) handle: multitask::KernelHandle,
    pub(super) status_flags: u64,
}

impl SocketSnapshot {
    pub(super) fn token(&self) -> u64 {
        match &self.handle {
            multitask::KernelHandle::InetSocket(s) => s.token_id(),
            _ => unreachable!("socket snapshot must contain a socket"),
        }
    }
    fn is_netlink(&self) -> bool {
        matches!(&self.handle, multitask::KernelHandle::InetSocket(s)
            if s.domain() == rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK)
    }
    pub(super) fn is_datagram(&self) -> bool {
        // AF_NETLINK datagram sockets are netd-owned tokens with their own
        // wire; only internet datagrams use the sockaddr/packet-info envelope.
        matches!(&self.handle, multitask::KernelHandle::InetSocket(s)
            if s.type_() == linux_abi::SOCK_DGRAM && s.domain() == linux_abi::AF_INET)
    }
    pub(super) fn is_ipv6_datagram(&self) -> bool {
        matches!(&self.handle, multitask::KernelHandle::InetSocket(s)
            if s.type_() == linux_abi::SOCK_DGRAM && s.domain() == linux_abi::AF_INET6)
    }
    pub(super) fn uses_netd_message(&self) -> bool {
        self.is_datagram() || self.is_ipv6_datagram()
    }
}

pub(super) fn missing_socket_snapshot_errno(handles: &multitask::HandleTable, fd: u64) -> i64 {
    if handles.get_entry(fd).is_some() {
        LINUX_ENOTSOCK
    } else {
        LINUX_EBADF
    }
}

pub(super) fn snapshot_socket(fd: u64) -> Option<SocketSnapshot> {
    multitask::with_current_user_process_state(|_, _, state| {
        let entry = state.handles().get_entry(fd)?;
        if !matches!(entry.handle(), multitask::KernelHandle::InetSocket(_)) { return None; }
        Some(SocketSnapshot { handle: entry.handle().clone(), status_flags: entry.status_flags() })
    }).flatten()
}

fn populate_netd_socket_token(request: &mut NetdRequestHeader) -> Option<SocketSnapshot> {
    let fd = match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_BIND
        | SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        | SYSCALL_OFFLOAD_OP_LINUX_DUP
        | SYSCALL_OFFLOAD_OP_LINUX_LISTEN
        | SYSCALL_OFFLOAD_OP_LINUX_ACCEPT
        | SYSCALL_OFFLOAD_OP_LINUX_CONNECT
        | SYSCALL_OFFLOAD_OP_LINUX_SENDTO
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME
        | SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT
        | SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN
        | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
        | SYSCALL_OFFLOAD_OP_LINUX_RECVFROM
        | SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET
        | rustos_user_abi::syscall::SYSCALL_OFFLOAD_OP_LINUX_IOCTL => request.arg0,
        _ => return None,
    };
    let snapshot = snapshot_socket(fd)?;
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT
        && let multitask::KernelHandle::InetSocket(listener) = &snapshot.handle
    {
        request.arg4 = listener.type_();
        request.arg5 = listener.domain();
    }
    request.socket_token = snapshot.token();
    request.status_flags = snapshot.status_flags;
    Some(snapshot)
}

fn populate_netd_request_payload<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    socket: Option<&SocketSnapshot>,
) -> Result<(), i64> {
    if socket.is_some_and(SocketSnapshot::is_ipv6_datagram) {
        match request.op {
            SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => {
                return populate_netd_msg_dgram_send(request, socket);
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => return Ok(()),
            SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
                let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
                let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
                request.payload_len =
                    iovec_payload_total_len(&iovecs)?.min(NETD_IPC_PAYLOAD_CAPACITY) as u32;
                request.arg4 = header.msg_controllen;
                return Ok(());
            }
            _ => {}
        }
    }
    if socket.is_some_and(SocketSnapshot::is_datagram) {
        match request.op {
            SYSCALL_OFFLOAD_OP_LINUX_SENDTO | SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => {
                return inet_datagram::populate_send(request);
            }
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => return Ok(()),
            SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
                let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
                let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
                request.payload_len =
                    iovec_payload_total_len(&iovecs)?.min(NETD_IPC_PAYLOAD_CAPACITY) as u32;
                return Ok(());
            }
            _ => {}
        }
    }
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_BIND | SYSCALL_OFFLOAD_OP_LINUX_CONNECT => {
            copy_current_payload(request, request.arg1, request.arg2)?;
            Ok(())
        }
        SYSCALL_OFFLOAD_OP_LINUX_SENDTO => {
            let prefix_len = request.arg2.min(NETD_IPC_PAYLOAD_CAPACITY as u64);
            copy_current_payload(request, request.arg1, prefix_len)?;
            if current_inet_socket(socket) {
                return Ok(());
            }
            Err(LINUX_ENOTSOCK)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT => {
            copy_current_payload(request, request.arg3, request.arg4)
        }
        SYSCALL_OFFLOAD_OP_LINUX_SENDMSG => {
            let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            let total = iovec_payload_total_len(&iovecs)?;
            if total > NETD_IPC_PAYLOAD_CAPACITY && header.msg_controllen != 0 {
                return Err(LINUX_EMSGSIZE);
            }
            if !current_inet_socket(socket) {
                return Err(LINUX_ENOTSOCK);
            }
            // Ancillary data on an internet socket (IP_PKTINFO, ...) has no
            // transport here; refuse it instead of dropping it silently.
            if header.msg_controllen != 0 {
                return Err(LINUX_EOPNOTSUPP);
            }
            let capacity = sendmsg_data_capacity(0)?;
            let bytes = read_iovec_prefix(&iovecs, total.min(capacity))?;
            let payload_len = NETD_SENDMSG_PAYLOAD_HEADER_SIZE
                .checked_add(bytes.len())
                .ok_or(LINUX_EINVAL)?;
            let payload = request.payload_mut(payload_len)?;
            payload[0..4].copy_from_slice(&(bytes.len() as u32).to_ne_bytes());
            payload[4..8].copy_from_slice(&0_u32.to_ne_bytes());
            payload[8..12].copy_from_slice(&0_u32.to_ne_bytes());
            payload[12..16].copy_from_slice(&0_u32.to_ne_bytes());
            let data_start = NETD_SENDMSG_PAYLOAD_HEADER_SIZE;
            payload[data_start..payload_len].copy_from_slice(bytes.as_slice());
            request.payload_len = payload_len as u32;
            request.arg4 = header.msg_controllen;
            Ok(())
        }
        SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
            let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            let total = iovec_payload_total_len(&iovecs)?;
            request.payload_len = total.min(NETD_IPC_PAYLOAD_CAPACITY) as u32;
            request.arg4 = header.msg_controllen;
            if current_inet_socket(socket) {
                return Ok(());
            }
            Err(LINUX_ENOTSOCK)
        }
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => {
            if current_inet_socket(socket) {
                return Ok(());
            }
            Err(LINUX_ENOTSOCK)
        }
        _ => Ok(()),
    }
}

fn current_inet_socket(socket: Option<&SocketSnapshot>) -> bool {
    socket.is_some_and(|s| matches!(&s.handle, multitask::KernelHandle::InetSocket(_)))
}

fn copy_current_payload<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    ptr: u64,
    len: u64,
) -> Result<(), i64> {
    let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
    if len > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    if len == 0 {
        return Ok(());
    }
    let dst = request.payload_mut(len)?;
    read_user_bytes_as(ptr, dst)?;
    request.payload_len = len as u32;
    Ok(())
}

fn consume_netd_response_payload(
    request: &NetdRequestHeader,
    response: &NetdResponseView,
    socket: Option<&SocketSnapshot>,
) -> Result<(), i64> {
    let payload_len = response.payload_len as usize;
    if payload_len > NETD_IPC_PAYLOAD_CAPACITY || payload_len > response.payload().len() {
        return Err(LINUX_EINVAL);
    }
    if socket.is_some_and(SocketSnapshot::is_ipv6_datagram)
        && matches!(
            request.op,
            SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG
        )
    {
        return consume_netd_msg_dgram_receive(request, response);
    }
    if socket.is_some_and(SocketSnapshot::is_datagram)
        && matches!(request.op, SYSCALL_OFFLOAD_OP_LINUX_RECVFROM | SYSCALL_OFFLOAD_OP_LINUX_RECVMSG)
    {
        return inet_datagram::consume_receive(request, response);
    }
    let resp_payload = response.payload();
    match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_RECVFROM => {
            let max_len = usize::try_from(request.arg2).map_err(|_| LINUX_EINVAL)?;
            if payload_len > max_len {
                return Err(LINUX_EINVAL);
            }
            if payload_len != 0 {
                write_user_bytes_as(request.arg1, &resp_payload[..payload_len])?;
            }
            if socket.is_some_and(SocketSnapshot::is_netlink) && request.arg4 != 0 {
                write_current_sockaddr_payload(request.arg4, request.arg5, &netlink_kernel_address())?;
            } else if request.arg4 != 0 && request.arg5 != 0 {
                let _ = write_user_struct_as(request.arg5, &0_u32);
            }
            Ok(())
        }
        SYSCALL_OFFLOAD_OP_LINUX_RECVMSG => {
            let mut header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
            if payload_len < NETD_RECVMSG_PAYLOAD_HEADER_SIZE {
                return Err(LINUX_EINVAL);
            }
            let data_len = u32::from_ne_bytes(
                resp_payload[0..4]
                    .try_into()
                    .map_err(|_| LINUX_EINVAL)?,
            ) as usize;
            let control_len = u32::from_ne_bytes(
                resp_payload[4..8]
                    .try_into()
                    .map_err(|_| LINUX_EINVAL)?,
            ) as usize;
            let msg_flags = u32::from_ne_bytes(
                resp_payload[8..12]
                    .try_into()
                    .map_err(|_| LINUX_EINVAL)?,
            );
            let data_start = NETD_RECVMSG_PAYLOAD_HEADER_SIZE;
            let control_start = data_start.checked_add(data_len).ok_or(LINUX_EINVAL)?;
            let end = control_start.checked_add(control_len).ok_or(LINUX_EINVAL)?;
            let value_matches = if msg_flags & linux_abi::MSG_TRUNC as u32 != 0 {
                response.value as usize >= data_len
            } else {
                response.value as usize == data_len
            };
            if end > payload_len || !value_matches || control_len != 0 {
                return Err(LINUX_EINVAL);
            }
            let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
            write_current_iovec_payload(&iovecs, &resp_payload[data_start..control_start])?;
            let addr = if socket.is_some_and(SocketSnapshot::is_netlink) {
                Some(netlink_kernel_address())
            } else {
                None
            };
            write_msghdr_name(
                &mut header,
                addr.as_ref().map_or(&[], |a| a.as_slice()),
                UserCopyMode::AddressSpace,
            )?;
            header.msg_controllen = 0;
            header.msg_flags = msg_flags;
            write_user_struct_as(request.arg1, &header)
        }
        SYSCALL_OFFLOAD_OP_LINUX_ACCEPT => Ok(()),
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME
        | SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME => write_current_sockaddr_payload(
            request.arg1,
            request.arg2,
            &resp_payload[..payload_len],
        ),
        SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT => write_current_sockopt_payload(
            request.arg3,
            request.arg4,
            &resp_payload[..payload_len],
        ),
        _ => Ok(()),
    }
}

fn read_optional_user_sockaddr(ptr: u64, len: u64) -> Result<Vec<u8>, i64> {
    if ptr == 0 || len == 0 {
        return Ok(Vec::new());
    }
    let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
    if len > rustos_user_abi::syscall::netd_message::MAX_UNIX_ADDRESS_SIZE {
        return Err(LINUX_EINVAL);
    }
    let mut addr = alloc::vec![0_u8; len];
    read_user_bytes_as(ptr, &mut addr)?;
    Ok(addr)
}

fn populate_netd_msg_dgram_send<const INLINE: usize>(
    request: &mut NetdStagedRequest<INLINE>,
    socket: Option<&SocketSnapshot>,
) -> Result<(), i64> {
    use rustos_user_abi::syscall::netd_message;

    let (bytes, address) = if request.op == SYSCALL_OFFLOAD_OP_LINUX_SENDTO {
        let addr = read_optional_user_sockaddr(request.arg4, request.arg5)?;
        let total = usize::try_from(request.arg2).map_err(|_| LINUX_EINVAL)?;
        let cap = NETD_IPC_PAYLOAD_CAPACITY
            .checked_sub(netd_message::HEADER_SIZE)
            .and_then(|r| r.checked_sub(addr.len()))
            .ok_or(LINUX_EMSGSIZE)?;
        if total > cap {
            return Err(LINUX_EMSGSIZE);
        }
        let mut bytes = alloc::vec![0_u8; total];
        if total != 0 {
            read_user_bytes_as(request.arg1, &mut bytes)?;
        }
        (bytes, addr)
    } else {
        let header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
        let addr = read_optional_user_sockaddr(header.msg_name, u64::from(header.msg_namelen))?;
        let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
        let total = iovec_payload_total_len(&iovecs)?;
        if total > NETD_IPC_PAYLOAD_CAPACITY {
            return Err(LINUX_EMSGSIZE);
        }
        let bytes = read_iovec_prefix(&iovecs, total)?;
        if !current_inet_socket(socket) {
            return Err(LINUX_ENOTSOCK);
        }
        if header.msg_controllen != 0 {
            return Err(LINUX_EOPNOTSUPP);
        }
        request.arg4 = header.msg_controllen;
        (bytes, addr)
    };
    let needed = netd_message::HEADER_SIZE
        .checked_add(bytes.len())
        .and_then(|n| n.checked_add(address.len()))
        .ok_or(LINUX_EMSGSIZE)?;
    let dst = request.payload_mut(needed)?;
    let len = netd_message::encode(dst, &bytes, &[], 0, &address)
        .ok_or(LINUX_EMSGSIZE)?;
    request.payload_len = len as u32;
    Ok(())
}

fn consume_netd_msg_dgram_receive(
    request: &NetdRequestHeader,
    response: &NetdResponseView,
) -> Result<(), i64> {
    let payload_len = response.payload_len as usize;
    let message = rustos_user_abi::syscall::netd_message::decode(&response.payload()[..payload_len])
        .ok_or(LINUX_EINVAL)?;
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_RECVFROM {
        let max_len = usize::try_from(request.arg2).map_err(|_| LINUX_EINVAL)?;
        if message.data.len() > max_len {
            return Err(LINUX_EINVAL);
        }
        if !message.data.is_empty() {
            write_user_bytes_as(request.arg1, message.data)?;
        }
        if request.arg4 != 0 && request.arg5 != 0 {
            if message.address.is_empty() {
                let _ = write_user_struct_as(request.arg5, &0_u32);
            } else {
                write_current_sockaddr_payload(request.arg4, request.arg5, message.address)?;
            }
        }
        return Ok(());
    }
    let mut header: linux_abi::LinuxMsghdr = read_user_struct_as(request.arg1)?;
    let iovecs = read_current_iovecs_payload(header.msg_iov, header.msg_iovlen)?;
    write_current_iovec_payload(&iovecs, message.data)?;
    write_msghdr_name(&mut header, message.address, UserCopyMode::AddressSpace)?;
    if !message.control.is_empty() {
        return Err(LINUX_ESTALE);
    }
    header.msg_controllen = 0;
    header.msg_flags = message.flags;
    write_user_struct_as(request.arg1, &header)
}

pub(super) fn consume_netd_release_payload_header(response: &mut NetdResponseHeader) -> Result<(), i64> {
    if response.reserved0 != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

/// Stream bytes one offload payload can carry beside its control block.
///
/// Zero room is not a short write, it is a message with no prefix to take, so
/// it reports the same `EMSGSIZE` as a control block that cannot fit at all.
fn sendmsg_data_capacity(control_len: usize) -> Result<usize, i64> {
    NETD_IPC_PAYLOAD_CAPACITY
        .checked_sub(NETD_SENDMSG_PAYLOAD_HEADER_SIZE)
        .and_then(|room| room.checked_sub(control_len))
        .filter(|room| *room != 0)
        .ok_or(LINUX_EMSGSIZE)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum UserCopyMode {
    Pointer,
    AddressSpace,
}

impl UserCopyMode {
    pub(super) fn read_struct<T: Copy + Default>(self, ptr: u64) -> LinuxResult<T> {
        match self {
            Self::Pointer => read_user_struct(ptr),
            Self::AddressSpace => read_user_struct_as(ptr),
        }
    }

    pub(super) fn write_struct<T: rustos_user_abi::wire::UserWire>(
        self,
        ptr: u64,
        value: &T,
    ) -> LinuxResult<()> {
        match self {
            Self::Pointer => write_user_struct(ptr, value),
            Self::AddressSpace => write_user_struct_as(ptr, value),
        }
    }

    pub(super) fn read_bytes(self, ptr: u64, dest: &mut [u8]) -> LinuxResult<()> {
        match self {
            Self::Pointer => read_user_bytes(ptr, dest),
            Self::AddressSpace => read_user_bytes_as(ptr, dest),
        }
    }

    pub(super) fn write_bytes(self, ptr: u64, bytes: &[u8]) -> LinuxResult<()> {
        match self {
            Self::Pointer => write_user_bytes(ptr, bytes),
            Self::AddressSpace => write_user_bytes_as(ptr, bytes),
        }
    }
}

fn read_current_iovec_payload(iov_ptr: u64, iov_len: u64) -> Result<Vec<u8>, i64> {
    let iovecs = read_current_iovecs_payload(iov_ptr, iov_len)?;
    let total = iovec_payload_total_len(&iovecs)?;
    if total > NETD_IPC_PAYLOAD_CAPACITY {
        return Err(LINUX_EMSGSIZE);
    }
    read_iovec_prefix(&iovecs, total)
}

pub(super) fn read_iovec_prefix_with_mode(
    iovecs: &[linux_abi::LinuxIovec],
    total: usize,
    mode: UserCopyMode,
) -> Result<Vec<u8>, i64> {
    let mut bytes = Vec::new();
    if total > 0 {
        bytes.try_reserve_exact(total).map_err(|_| LINUX_ENOMEM)?;
    }
    for iov in iovecs {
        if bytes.len() == total {
            break;
        }
        let len = usize::try_from(iov.iov_len)
            .map_err(|_| LINUX_EINVAL)?
            .min(total - bytes.len());
        if len == 0 {
            continue;
        }
        let start = bytes.len();
        bytes.resize(start + len, 0);
        mode.read_bytes(iov.iov_base, &mut bytes[start..])?;
    }
    Ok(bytes)
}

fn read_iovec_prefix(iovecs: &[linux_abi::LinuxIovec], total: usize) -> Result<Vec<u8>, i64> {
    read_iovec_prefix_with_mode(iovecs, total, UserCopyMode::AddressSpace)
}

pub(super) fn read_current_iovecs_with_mode(
    iov_ptr: u64,
    iov_len: u64,
    mode: UserCopyMode,
) -> Result<Vec<linux_abi::LinuxIovec>, i64> {
    let iov_len = usize::try_from(iov_len).map_err(|_| LINUX_EINVAL)?;
    if iov_len == 0 {
        return Ok(Vec::new());
    }
    if iov_len > NETD_MAX_IOVEC_COUNT {
        return Err(LINUX_EINVAL);
    }
    if iov_ptr == 0 {
        return Err(LINUX_EFAULT);
    }
    let byte_len = iov_len
        .checked_mul(size_of::<linux_abi::LinuxIovec>())
        .ok_or(LINUX_EINVAL)?;
    let mut raw = alloc::vec![0_u8; byte_len];
    mode.read_bytes(iov_ptr, &mut raw)?;
    let mut iovecs = Vec::with_capacity(iov_len);
    for chunk in raw.chunks_exact(size_of::<linux_abi::LinuxIovec>()) {
        iovecs.push(linux_abi::LinuxIovec {
            iov_base: u64::from_ne_bytes(chunk[0..8].try_into().unwrap()),
            iov_len: u64::from_ne_bytes(chunk[8..16].try_into().unwrap()),
        });
    }
    Ok(iovecs)
}

pub(super) fn read_current_iovecs_payload(
    iov_ptr: u64,
    iov_len: u64,
) -> Result<Vec<linux_abi::LinuxIovec>, i64> {
    read_current_iovecs_with_mode(iov_ptr, iov_len, UserCopyMode::AddressSpace)
}

pub(super) fn iovec_payload_total_len(iovecs: &[linux_abi::LinuxIovec]) -> Result<usize, i64> {
    let mut total = 0usize;
    for iov in iovecs {
        let len = usize::try_from(iov.iov_len).map_err(|_| LINUX_EINVAL)?;
        total = total
            .checked_add(len)
            .filter(|sum| *sum <= isize::MAX as usize)
            .ok_or(LINUX_EINVAL)?;
    }
    Ok(total)
}

pub(super) fn write_iovec_payload_with_mode(
    iovecs: &[linux_abi::LinuxIovec],
    bytes: &[u8],
    mode: UserCopyMode,
) -> Result<usize, i64> {
    let mut written = 0usize;
    for iov in iovecs {
        if written >= bytes.len() {
            break;
        }
        let len = usize::try_from(iov.iov_len).map_err(|_| LINUX_EINVAL)?;
        let chunk_len = len.min(bytes.len() - written);
        if chunk_len == 0 {
            continue;
        }
        mode.write_bytes(iov.iov_base, &bytes[written..written + chunk_len])?;
        written += chunk_len;
    }
    Ok(written)
}

fn write_current_iovec_payload(iovecs: &[linux_abi::LinuxIovec], bytes: &[u8]) -> Result<(), i64> {
    write_iovec_payload_with_mode(iovecs, bytes, UserCopyMode::AddressSpace).map(|_| ())
}

pub(super) fn write_msghdr_name(
    header: &mut linux_abi::LinuxMsghdr,
    address: &[u8],
    mode: UserCopyMode,
) -> Result<(), i64> {
    if header.msg_name != 0 {
        let copy_len = (header.msg_namelen as usize).min(address.len());
        if copy_len != 0 {
            mode.write_bytes(header.msg_name, &address[..copy_len])?;
        }
        header.msg_namelen = u32::try_from(address.len()).map_err(|_| LINUX_EINVAL)?;
    } else {
        header.msg_namelen = 0;
    }
    Ok(())
}

// Netlink currently produces only unicast replies from the kernel port.
fn netlink_kernel_address() -> [u8; 12] {
    let mut address = [0; 12];
    address[..2].copy_from_slice(&(rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK as u16).to_ne_bytes());
    address
}

pub(super) fn write_sockaddr_payload_with_mode(
    addr_ptr: u64,
    len_ptr: u64,
    payload: &[u8],
    mode: UserCopyMode,
) -> Result<(), i64> {
    if len_ptr == 0 {
        return match mode {
            UserCopyMode::Pointer => Err(LINUX_EFAULT),
            UserCopyMode::AddressSpace => {
                if payload.is_empty() {
                    Ok(())
                } else {
                    Err(LINUX_EINVAL)
                }
            }
        };
    }
    if addr_ptr != 0 {
        let cap = mode.read_struct::<i32>(len_ptr)?;
        if cap < 0 {
            return Err(LINUX_EINVAL);
        }
        if !payload.is_empty() {
            mode.write_bytes(addr_ptr, &payload[..(cap as usize).min(payload.len())])?;
        }
    }
    let len = u32::try_from(payload.len()).map_err(|_| LINUX_EINVAL)?;
    mode.write_struct(len_ptr, &len)
}

pub(super) fn write_current_sockaddr_payload(addr_ptr: u64, len_ptr: u64, payload: &[u8]) -> Result<(), i64> {
    write_sockaddr_payload_with_mode(addr_ptr, len_ptr, payload, UserCopyMode::AddressSpace)
}

pub(super) fn write_sockopt_payload(
    optval_ptr: u64,
    optlen_ptr: u64,
    payload: &[u8],
    allow_struct_truncation: bool,
    mode: UserCopyMode,
) -> Result<(), i64> {
    if optval_ptr == 0 || optlen_ptr == 0 {
        return Err(match mode {
            UserCopyMode::Pointer => LINUX_EFAULT,
            UserCopyMode::AddressSpace => LINUX_EINVAL,
        });
    }
    let cap = mode.read_struct::<i32>(optlen_ptr)?;
    if cap < 0 {
        return Err(LINUX_EINVAL);
    }
    let capacity = cap as usize;
    // Linux truncates an int-valued option to the caller's `optlen`
    // (`SO_ERROR` read through a 1-byte buffer); structured netd options with
    // a short buffer stay `EINVAL`.
    let out = if capacity >= payload.len() {
        payload
    } else if allow_struct_truncation || (payload.len() == size_of::<i32>() && capacity != 0) {
        &payload[..capacity]
    } else {
        return Err(LINUX_EINVAL);
    };
    mode.write_bytes(optval_ptr, out)?;
    let len = u32::try_from(out.len()).map_err(|_| LINUX_EINVAL)?;
    mode.write_struct(optlen_ptr, &len)
}

fn write_current_sockopt_payload(
    optval_ptr: u64,
    optlen_ptr: u64,
    payload: &[u8],
) -> Result<(), i64> {
    write_sockopt_payload(
        optval_ptr,
        optlen_ptr,
        payload,
        false,
        UserCopyMode::AddressSpace,
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod netd_receive_shape_tests {
    use super::*;

    #[test]
    fn empty_iovecs_and_large_receive_capacity_are_valid() {
        assert!(read_current_iovecs_payload(0, 0).unwrap().is_empty());
        let iovecs = [linux_abi::LinuxIovec { iov_base: 0, iov_len: (NETD_IPC_PAYLOAD_CAPACITY as u64) * 2 }];
        assert_eq!(iovec_payload_total_len(&iovecs), Ok(NETD_IPC_PAYLOAD_CAPACITY * 2));
    }

    #[test]
    fn iovec_payload_total_len_rejects_overflow_and_oversized_sum() {
        let overflowing = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: u64::MAX - 4 },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 16 },
        ];
        assert_eq!(iovec_payload_total_len(&overflowing), Err(LINUX_EINVAL));

        let too_large = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: (isize::MAX as u64) },
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 1 },
        ];
        assert_eq!(iovec_payload_total_len(&too_large), Err(LINUX_EINVAL));
    }

    #[test]
    fn write_iovec_payload_skips_zero_len_null_base_iovecs() {
        let iovecs = [
            linux_abi::LinuxIovec { iov_base: 0, iov_len: 0 },
        ];
        assert_eq!(
            write_iovec_payload_with_mode(&iovecs, b"abc", UserCopyMode::Pointer),
            Ok(0)
        );
        assert_eq!(
            write_iovec_payload_with_mode(&iovecs, &[], UserCopyMode::AddressSpace),
            Ok(0)
        );
    }

    #[test]
    fn netlink_kernel_source_has_sockaddr_nl_shape() {
        let addr = netlink_kernel_address();
        assert_eq!(u16::from_ne_bytes([addr[0], addr[1]]) as u64, rustos_user_abi::syscall::NET_BROKER_PUBLICATION_AF_NETLINK);
        assert_eq!(&addr[2..], &[0; 10]);
    }
}
