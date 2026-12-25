//! VFS metadata queries (`fstat`, `statx`, `newfstatat`, `access`, `readlinkat`).
//!
//! - **Owner:** `kernel-compat` owns `vfs_path_cache` fast-path admission and
//!   kernel-handle stat encoding; `vfsd` owns remote namespace metadata.
//! - **Boundary:** User path strings, buffer pointers, flags, masks, and `vfsd`
//!   stat/statx/readlink payloads are untrusted and length-checked.
//! - **Lifecycle:** Fast-path hits consult `vfs_attr_coherence::stable_stamp`
//!   and caller credentials; misses fall back to `kernel_vfs` or `vfsd` RPC.
//! - **Concurrency:** Attribute cache entries are stamped before RPC so any
//!   concurrent mutation invalidates the stamp without locking across IPC.
//! - **Failure:** Short/oversized replies return `EIO`/`EINVAL`, empty paths
//!   without `AT_EMPTY_PATH` return `ENOENT`, and non-positive `readlinkat`
//!   buffer lengths return `EINVAL`.
//! - **Forbidden:** Never cache across volume-scope escapes, skip directory
//!   suffix checks, or materialize remote-file stat inside Ring0.
//! - **Evidence:** `vfs-open-description-recovery/VfsOpenDescriptionRecovery`.

use super::*;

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
        return Ok(super::super::anon_stat::memfd_stat(&memfd));
    }
    if let Some(multitask::KernelHandle::KernelVfs(kv)) = current_kernel_handle(fd) {
        let desc =
            crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv).ok_or(LINUX_EBADF)?;
        let meta = desc.meta()?;
        return Ok(crate::user::syscall::linux::kernel_vfs::types::build_linux_stat(&meta));
    }
    let remote = current_remote_vfs_handle(fd).ok_or(LINUX_EBADF)?;
    let mut request = new_vfs_request(VFS_IPC_OP_FSTAT);
    request.fd = fd;
    request.remote_id = remote.remote_id();
    let response = call_vfs_checked(&request)?;
    decode_exact_payload::<linux_abi::LinuxStat>(&response.payload, response.payload_len)
}

pub fn kernel_vfs_statx_path(path: &str) -> Result<linux_abi::LinuxStatx, i64> {
    let canonical = match crate::user::syscall::linux::kernel_vfs::lookup_meta(
        crate::user::syscall::linux::kernel_vfs::AT_FDCWD,
        path,
        true,
    ) {
        crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::Local(res) => {
            let (meta, _) = res?;
            let stat = crate::user::syscall::linux::kernel_vfs::types::build_linux_stat(&meta);
            let bytes = encode_linux_statx_from_stat(&stat);
            return decode_exact_payload::<linux_abi::LinuxStatx>(&bytes, bytes.len() as u32);
        }
        crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::ProcDelegate { .. } => {
            return Err(LINUX_ENOENT);
        }
        crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::Remote { canonical } => canonical,
    };
    let mut request = new_vfs_request(VFS_IPC_OP_STATX);
    proc_identity::attach_caller_exec_path(&mut request);
    request.arg1 = 0x7ff;
    populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &canonical)?;
    let response = call_vfs_checked(&request)?;
    decode_exact_payload::<linux_abi::LinuxStatx>(&response.payload, response.payload_len)
}

pub fn syscall_linux_vfs_fstat(fd: u64, stat_ptr: u64) -> u64 {
    if let Some(result) = super::super::local_fd::fstat(fd, stat_ptr) {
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
            let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                .ok_or(LINUX_EBADF)?;
            let meta = desc.meta()?;
            let stat = crate::user::syscall::linux::kernel_vfs::types::build_linux_stat(&meta);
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
pub(in crate::user::syscall::linux::service_ops) fn remote_fstat_bytes(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
) -> LinuxResult<[u8; LINUX_STAT_SIZE]> {
    let stamp = remote
        .attr_cacheable()
        .then(|| super::super::vfs_attr_coherence::stable_stamp(
            super::super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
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
    if rest.is_empty() || path.len() >= crate::user::syscall::linux::kernel_vfs::types::PATH_MAX_BYTES {
        return false;
    }
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg.len() <= crate::user::syscall::linux::kernel_vfs::types::NAME_MAX_BYTES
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
    let stamp = super::super::vfs_attr_coherence::stable_stamp(
        super::super::vfs_attr_coherence::Scope::of_path(path),
    )?;
    let mut exec_buf = [0_u8; rustos_user_abi::syscall::VFS_IPC_REQUEST_PAYLOAD_CAPACITY];
    let ([uid, gid, euid, egid], exec_len) = current_vfs_creds_and_exec(Some(&mut exec_buf))?;
    let key = super::super::vfs_path_cache::KeyRef {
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
    let mut reply_buf = [0_u8; super::super::vfs_path_cache::INLINE_REPLY_BYTES];
    match super::super::vfs_path_cache::lookup_into(stamp, key, &mut reply_buf)? {
        super::super::vfs_path_cache::LookupHit::Errno(status) => match check_ipc_status(status) {
            Err(errno) => Some(linux_errno(errno)),
            Ok(()) => None,
        },
        super::super::vfs_path_cache::LookupHit::Inline { len, aux, value: _ } => {
            if aux != 0 {
                let out = if op == VFS_IPC_OP_STATX {
                    proc_identity::StatOut::Statx { ptr: out_ptr, mask }
                } else {
                    proc_identity::StatOut::Stat { ptr: out_ptr }
                };
                if let Some(result) = proc_identity::complete_stat(aux, flags, out) {
                    return Some(linux_unit_result(
                        super::super::vfs_socket::kernel_vfs_result(result).map(|_| ()),
                    ));
                }
            }
            if usize::from(len) != expected_len {
                return None;
            }
            Some(linux_unit_result(write_user_bytes_as(out_ptr, &reply_buf[..expected_len])))
        }
        super::super::vfs_path_cache::LookupHit::Heap(_) => None,
    }
}

fn try_cached_access_fast(path: &str, mode: u64, flags: u64) -> Option<u64> {
    if !is_clean_partitions_path(path) {
        return None;
    }
    if flags & !ACCESS_ALLOWED_FLAGS != 0 || mode & !7 != 0 {
        return Some(linux_errno(LINUX_EINVAL));
    }
    let stamp = super::super::vfs_attr_coherence::stable_stamp(
        super::super::vfs_attr_coherence::Scope::of_path(path),
    )?;
    let ([uid, gid, euid, egid], _) = current_vfs_creds_and_exec(None)?;
    let key = super::super::vfs_path_cache::KeyRef {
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
    let mut reply_buf = [0_u8; super::super::vfs_path_cache::INLINE_REPLY_BYTES];
    match super::super::vfs_path_cache::lookup_into(stamp, key, &mut reply_buf)? {
        super::super::vfs_path_cache::LookupHit::Errno(status) => match check_ipc_status(status) {
            Err(errno) => Some(linux_errno(errno)),
            Ok(()) => None,
        },
        super::super::vfs_path_cache::LookupHit::Inline { aux, .. } => {
            if aux != 0
                && let Some(result) = proc_identity::complete_access(aux, mode)
            {
                return Some(linux_result(super::super::vfs_socket::kernel_vfs_result(result)));
            }
            Some(0)
        }
        super::super::vfs_path_cache::LookupHit::Heap(_) => None,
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
    if let Some(result) = super::super::local_fd::statx_at_empty_path(dirfd, path, flags, statx_ptr) {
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
                    let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                        .ok_or(LINUX_EBADF)?;
                    let meta = desc.meta()?;
                    let stat = crate::user::syscall::linux::kernel_vfs::types::build_linux_stat(&meta);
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
        let (remote_dirfd, remote_eff): (u64, &str) = match crate::user::syscall::linux::kernel_vfs::lookup_meta(
            dirfd as i64,
            effective_path,
            follow,
        ) {
            crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::Local(res) => {
                let (meta, _) = res?;
                require_stat_directory(directory, meta.kind == crate::user::syscall::linux::kernel_vfs::types::VfsNodeKind::Directory)?;
                let stat = crate::user::syscall::linux::kernel_vfs::types::build_linux_stat(&meta);
                return write_user_bytes_as(statx_ptr, &encode_linux_statx_from_stat(&stat));
            }
            crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::ProcDelegate { aux } => {
                let result = proc_identity::complete_stat(
                    aux,
                    flags,
                    proc_identity::StatOut::Statx { ptr: statx_ptr, mask },
                )
                .ok_or(LINUX_ENOENT)?;
                return super::super::vfs_socket::kernel_vfs_result(result).map(|_| ());
            }
            crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::Remote { canonical } => {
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
            return super::super::vfs_socket::kernel_vfs_result(result).map(|_| ());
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
    if let Some(result) = super::super::local_fd::fstat_at_empty_path(dirfd, path, flags, stat_ptr) {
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
        let (remote_dirfd, remote_eff): (u64, &str) = match crate::user::syscall::linux::kernel_vfs::lookup_meta(
            dirfd as i64,
            effective_path,
            follow,
        ) {
            crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::Local(res) => {
                let (meta, _) = res?;
                require_stat_directory(directory, meta.kind == crate::user::syscall::linux::kernel_vfs::types::VfsNodeKind::Directory)?;
                let stat = crate::user::syscall::linux::kernel_vfs::types::build_linux_stat(&meta);
                return write_user_bytes_as(stat_ptr, &encode_linux_stat_bytes(&stat));
            }
            crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::ProcDelegate { aux } => {
                let result = proc_identity::complete_stat(
                    aux,
                    flags,
                    proc_identity::StatOut::Stat { ptr: stat_ptr },
                )
                .ok_or(LINUX_ENOENT)?;
                return super::super::vfs_socket::kernel_vfs_result(result).map(|_| ());
            }
            crate::user::syscall::linux::kernel_vfs::MetaLookupOutcome::Remote { canonical } => {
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
            return super::super::vfs_socket::kernel_vfs_result(result).map(|_| ());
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
            match crate::user::syscall::linux::kernel_vfs::readlinkat(dirfd as i64, &path) {
                crate::user::syscall::linux::kernel_vfs::ReadlinkOutcome::Local(res) => {
                    let target = res?;
                    let bytes = target.as_bytes();
                    let len = bytes.len().min(user_len);
                    write_user_bytes_as(user_ptr, &bytes[..len])?;
                    return Ok(len as u64);
                }
                crate::user::syscall::linux::kernel_vfs::ReadlinkOutcome::Remote { canonical } => {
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
            if let Some(owner_bits) = super::super::anon_stat::current_owner_mode_bits(dirfd) {
                if (mode & u64::from(owner_bits)) != mode {
                    return Err(LINUX_EACCES);
                }
                return Ok(0);
            }
            if let Some(multitask::KernelHandle::KernelVfs(kv)) = current_kernel_handle(dirfd) {
                let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                    .ok_or(LINUX_EBADF)?;
                let meta = desc.meta()?;
                if crate::user::syscall::linux::kernel_vfs::types::VfsIdentity::current().permits(&meta, (mode & 7) as u32) {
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
            match crate::user::syscall::linux::kernel_vfs::access(dirfd as i64, eff_path, (mode & 7) as u32, follow) {
                crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Local(res) => {
                    res?;
                    return Ok(0);
                }
                crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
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
            return super::super::vfs_socket::kernel_vfs_result(result);
        }
        Ok(0)
    })())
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
