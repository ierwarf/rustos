//! VFS path mutations, cwd operations, `ftruncate`/`truncate`, and `statfs`.
//!
//! - **Owner:** `kernel-compat` owns argument validation, local `kernel_vfs`
//!   routing, and `statfs` attribute caching; `vfsd` owns remote namespace state.
//! - **Boundary:** User paths, flags, lengths, and `vfsd` `VfsStatFsWire`
//!   replies are untrusted and checked before mutating state or copying out.
//! - **Lifecycle:** Route local paths to `kernel_vfs`, forward remote mutations
//!   to `vfsd`, and perform bounded cleanup close for `truncate`'s temp open.
//! - **Concurrency:** No process handle-table lock is held across `vfsd` IPC;
//!   `fstatfs` stamps cache entries prior to issuing the RPC.
//! - **Failure:** Negative `off_t` returns `EINVAL`, unwritable `ftruncate`
//!   returns `EINVAL` (readable) or `EBADF` (`O_PATH`), and mounts return `EOPNOTSUPP`.
//! - **Forbidden:** Never update `current_cwd` before `vfsd` confirms `chdir`,
//!   or leak the temporary open description on `truncate` failure.
//! - **Evidence:** `vfs-open-description-recovery/VfsOpenDescriptionRecovery`.

use super::*;
use rustos_user_abi::syscall::{VFS_IPC_OP_RENAMEAT2, VFS_IPC_OP_STATFS, VFS_IPC_OP_SYMLINKAT};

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
            let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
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

pub fn syscall_linux_vfs_getcwd(user_ptr: u64, user_len: u64) -> u64 {
    linux_result((|| {
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if user_len == 0 {
            return Err(LINUX_EINVAL);
        }
        validate_user_write_as(user_ptr, user_len)?;
        let cwd_str = crate::user::syscall::linux::kernel_vfs::current_cwd();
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
        match crate::user::syscall::linux::kernel_vfs::chdir_path(dirfd as i64, &path) {
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Local(res) => res,
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
                let mut request = new_vfs_request(VFS_IPC_OP_CHDIR);
                populate_vfs_path_base(&mut request, linux_abi::AT_FDCWD as u64, &canonical)?;
                call_vfs_status(&request)?;
                crate::user::syscall::linux::kernel_vfs::set_current_cwd(canonical);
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
                let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
                    .ok_or(LINUX_EBADF)?;
                let meta = desc.meta()?;
                if !crate::user::syscall::linux::kernel_vfs::types::VfsIdentity::current()
                    .permits(&meta, crate::user::syscall::linux::kernel_vfs::types::X_OK)
                {
                    return Err(LINUX_EACCES);
                }
                crate::user::syscall::linux::kernel_vfs::set_current_cwd(alloc::string::String::from(kv.path()));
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
                crate::user::syscall::linux::kernel_vfs::set_current_cwd(path);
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
    match crate::user::syscall::linux::kernel_vfs::mkdirat(dirfd, path, mode) {
        crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Local(res) => res,
        crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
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
        match crate::user::syscall::linux::kernel_vfs::unlinkat(dirfd as i64, &path, (flags & AT_REMOVEDIR) != 0) {
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Local(res) => res,
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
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
    match crate::user::syscall::linux::kernel_vfs::unlinkat(
        crate::user::syscall::linux::kernel_vfs::AT_FDCWD,
        path,
        (flags & AT_REMOVEDIR) != 0,
    ) {
        crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Local(res) => res,
        crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Remote { canonical } => {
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
        let remote_path = match crate::user::syscall::linux::kernel_vfs::truncate_path(&path, len) {
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Local(res) => return res,
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Remote { canonical } => canonical,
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
        match crate::user::syscall::linux::kernel_vfs::renameat2(olddirfd as i64, old_path, newdirfd as i64, new_path, uflags) {
            crate::user::syscall::linux::kernel_vfs::RenameOutcome::Local(res) => return res,
            crate::user::syscall::linux::kernel_vfs::RenameOutcome::Remote { old_abs, new_abs } => (old_abs, new_abs),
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
        let remote_link = match crate::user::syscall::linux::kernel_vfs::symlinkat(&target, newdirfd as i64, &linkpath) {
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Local(res) => return res,
            crate::user::syscall::linux::kernel_vfs::UnitPathOutcome::Remote { canonical } => canonical,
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

fn vfs_statfs_to_wire(st: crate::user::syscall::linux::kernel_vfs::types::VfsStatFs) -> rustos_user_abi::syscall::VfsStatFsWire {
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
    let remote_path = match crate::user::syscall::linux::kernel_vfs::statfs_path(path) {
        crate::user::syscall::linux::kernel_vfs::StatfsOutcome::Local(res) => return res.map(vfs_statfs_to_wire),
        crate::user::syscall::linux::kernel_vfs::StatfsOutcome::Remote { canonical } => canonical,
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
        let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
            .ok_or(LINUX_EBADF)?;
        return Ok(vfs_statfs_to_wire(desc.statfs()));
    }
    if let Some(remote) = current_remote_vfs_handle(fd) {
        let stamp = remote
            .attr_cacheable()
            .then(|| super::super::vfs_attr_coherence::stable_stamp(
            super::super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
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

pub fn syscall_linux_vfs_umount2(target_ptr: u64, _flags: u64) -> u64 {
    linux_unit_result((|| {
        let _path = copy_current_user_path(target_ptr, VFS_IPC_PATH_CAPACITY)?;
        Err(LINUX_EOPNOTSUPP)
    })())
}
