//! VFS `lseek`, positioned directory cookies, EOF hints, and `getdents64`.
//!
//! - **Owner:** `kernel-compat` owns live local seek cursors and `DIR_EOF_HINTS`;
//!   `vfsd` owns durable directory/file metadata and legacy prepared cursors.
//! - **Boundary:** Offsets, `whence`, user buffer lengths, and `vfsd` directory
//!   pages/cookies are untrusted and checked before advancing cursors.
//! - **Lifecycle:** Hold open-description pin and cursor gate across RPC;
//!   invalidate `DIR_EOF_HINTS` on epoch change, non-EOF page, or stale errors.
//! - **Concurrency:** Live cursor updates serialize under the per-ID cursor gate;
//!   `DIR_EOF_HINTS` is a fixed 64-slot mutex-guarded hint table.
//! - **Failure:** Copyout fault or malformed page leaves the live cookie
//!   unchanged; epoch mismatch returns `EAGAIN` without caching stale EOF.
//! - **Forbidden:** Never use a replaced provider's epoch grant, forge durable
//!   checkpoints from local seeks, or cache EOF on an error/epoch mismatch.
//! - **Evidence:** `vfs-open-description-recovery/VfsOpenDescriptionRecovery`
//!   and `vfs_meta::tests`.

use super::*;

pub fn syscall_linux_vfs_lseek(fd: u64, offset: i64, whence: u64) -> u64 {
    linux_result((|| {
        use multitask::KernelHandle;
        let (handle, _, flags) = super::super::vfs_socket::current_handle_and_rights(fd).ok_or(LINUX_EBADF)?;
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
                let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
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
            && super::super::vfs_attr_coherence::stable_stamp(
                super::super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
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

pub(super) fn checked_local_seek(base: u64, offset: i64) -> LinuxResult<u64> {
    let next = i128::from(base) + i128::from(offset);
    if next < 0 {
        return Err(LINUX_EINVAL);
    }
    i64::try_from(next).map(|value| value as u64).map_err(|_| LINUX_EOVERFLOW)
}

const DIR_EOF_HINT_SLOTS: usize = 64;
const _: () = assert!(DIR_EOF_HINT_SLOTS.is_power_of_two());

#[derive(Clone, Copy)]
struct DirEofHint {
    remote_id: u64,
    eof_cookie: u64,
    stamp: multitask::RemoteVfsAttrStamp,
}

static DIR_EOF_HINTS: nucleus_core::util::lockdep::TrackedSpinLock<
    [Option<DirEofHint>; DIR_EOF_HINT_SLOTS],
    { nucleus_core::util::lockdep::LockClass::CompatDirEofHint as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new([None; DIR_EOF_HINT_SLOTS]);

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
    let _pin = super::super::vfs_socket::RemoteVfsRefGuard::acquire(fd, remote_id)?;
    let _cursor = acquire_vfs_cursor_gate(remote_id)?;
    if remote.uses_positioned_directory() {
        let stamp = super::super::vfs_attr_coherence::stable_stamp(
            super::super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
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
pub(super) fn install_positioned_dir_page(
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
            crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv).ok_or(LINUX_EBADF)?;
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
    let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(kv)?;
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
            let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                .ok_or(LINUX_EBADF)?;
            let mut stack = [0_u8; 4096];
            if desc.is_tmpfs_directory() {
                let copy_out = |bytes: &[u8]| write_user_bytes(user_ptr, bytes);
                if user_len > stack.len() {
                    let cap = user_len.min(crate::user::syscall::linux::kernel_vfs::TMPFS_GETDENTS_MAX_BYTES);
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
