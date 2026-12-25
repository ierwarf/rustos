//! `openat`, handle installation, reopen, and executable snapshot helpers for
//! Ring 0 POSIX VFS mounts.
//!
//! - **Owner:** `kernel_vfs` opens local `/`, `early_system`, `/tmp`,
//!   `/dev/shm`, and `/run` entries and delegates remote paths to `vfsd`.
//! - **Boundary:** Converts Linux open flags into `HandleRights`, pins tmpfs
//!   inodes, and enforces `max_bytes` / path rules for executable snapshots.
//! - **Lifecycle:** Installed handles own a `KernelVfsDescription` pin until
//!   closed; `open_tmpfs_exec_snapshot` returns an owned `MemfdHandle`.
//! - **Concurrency:** Takes process handle-table lock only for installation;
//!   tmpfs operations acquire mount locks independently.
//! - **Failure:** Returns Linux errnos via `OpenLocalOutcome::OpenedFd(Err(_))`
//!   or `Err(errno)`; falls back to `vfsd` via `FallbackRemote`.
//! - **Forbidden:** Never install a tmpfs description without pinning its inode
//!   first; never bypass `O_PATH` / access-mode rights checks.
//! - **Evidence:** Covered by kernel-VFS routing and tmpfs unit tests.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use kernel_object::api::handle::{FileHandleRights, HandleRights};
use kernel_ps::api::{KernelHandle, KernelVfsHandle, MemfdHandle, RemoteVfsHandleKind};

use super::AT_FDCWD;
use super::super::{
    linux_abi, multitask, LINUX_EACCES, LINUX_EBADF, LINUX_EINVAL, LINUX_EMFILE, LINUX_ENOENT,
};
use super::description::{KernelVfsBacking, KernelVfsDescription};
use super::early_image;
use super::inotify;
use super::route::{
    lookup_tmp_ino, match_tmp_mount, resolve_route, resolve_route_with_base, PathRoute,
};
use super::tmpfs::TmpOpenTarget;
use super::types::{
    check_errno_exist, check_errno_isdir, check_errno_loop, check_errno_notdir, check_errno_rofs,
    path_inode, split_parent, VfsIdentity, VfsNodeKind, LINUX_EOPNOTSUPP, MOUNT_ROOT, R_OK, W_OK,
};

pub fn install_reopened(desc: KernelVfsDescription, open_flags: u64) -> Result<u64, i64> {
    install_kvfs_handle(desc, open_flags, file_rights_for_open(open_flags))
}

fn install_kvfs_handle(
    desc: KernelVfsDescription,
    open_flags: u64,
    rights: HandleRights,
) -> Result<u64, i64> {
    let handle = KernelHandle::KernelVfs(KernelVfsHandle(Arc::new(desc)));
    multitask::with_current_user_process_state_mut(|_, _, state| {
        state
            .handles_mut()
            .install_with_open_flags_and_rights(handle, open_flags, rights)
            .ok_or(LINUX_EMFILE)
    })
    .unwrap_or(Err(LINUX_EBADF))
}

fn file_rights_for_open(flags: u64) -> HandleRights {
    if flags & linux_abi::O_PATH != 0 {
        return HandleRights::File(FileHandleRights::TRANSFER);
    }
    let mut r = FileHandleRights::TRANSFER;
    match flags & linux_abi::O_ACCMODE {
        linux_abi::O_RDONLY => r = r.union(FileHandleRights::READ),
        linux_abi::O_WRONLY => r = r.union(FileHandleRights::WRITE),
        linux_abi::O_RDWR => r = r.union(FileHandleRights::READ).union(FileHandleRights::WRITE),
        _ => r = r.union(FileHandleRights::READ),
    }
    HandleRights::File(r)
}

pub(super) fn is_rofs_virtual_mount(abs: &str) -> bool {
    abs == "/"
}

fn is_exclusive_ring0_namespace(abs: &str) -> bool {
    match_tmp_mount(abs).is_some() || is_rofs_virtual_mount(abs)
}

pub enum OpenLocalOutcome {
    OpenedFd(Result<u64, i64>),
    FallbackRemote { canonical: String },
}

pub fn openat(dirfd: i64, raw_path: &str, flags: u64, mode: u32) -> OpenLocalOutcome {
    let o_path = (flags & linux_abi::O_PATH) != 0;
    let o_nofollow = (flags & linux_abi::O_NOFOLLOW) != 0;
    let o_directory = (flags & linux_abi::O_DIRECTORY) != 0;
    let o_tmpfile = (flags & linux_abi::O_TMPFILE) == linux_abi::O_TMPFILE;
    let o_creat = !o_path && !o_tmpfile && (flags & linux_abi::O_CREAT) != 0;
    let o_excl = (flags & linux_abi::O_EXCL) != 0;
    let o_trunc = !o_path && (flags & linux_abi::O_TRUNC) != 0;
    let follow_last = if o_path && o_nofollow {
        false
    } else if o_creat && o_excl {
        false
    } else {
        !o_nofollow
    };

    let route = match resolve_route(dirfd, raw_path, follow_last) {
        Ok(r) => r,
        Err(e) => return OpenLocalOutcome::OpenedFd(Err(e)),
    };
    let (canonical, trailing_slash) = match route {
        PathRoute::Remote { canonical } => return OpenLocalOutcome::FallbackRemote { canonical },
        PathRoute::Local {
            canonical,
            trailing_slash,
        } => (canonical, trailing_slash),
    };

    if !is_exclusive_ring0_namespace(&canonical) {
        if let Some(slice) = match early_image::read_verified_slice(&canonical) {
            Ok(opt) => opt,
            Err(e) => return OpenLocalOutcome::OpenedFd(Err(e)),
        } {
            if o_directory || trailing_slash {
                return OpenLocalOutcome::OpenedFd(Err(check_errno_notdir()));
            }
            if o_creat && o_excl {
                return OpenLocalOutcome::OpenedFd(Err(check_errno_exist()));
            }
            if !o_path && (flags & linux_abi::O_ACCMODE != 0 || o_trunc) {
                return OpenLocalOutcome::OpenedFd(Err(check_errno_rofs()));
            }
            let status = (flags & (linux_abi::O_APPEND | linux_abi::O_NONBLOCK)) as u32;
            return OpenLocalOutcome::OpenedFd(install_kvfs_handle(
                KernelVfsDescription::new(
                    MOUNT_ROOT,
                    path_inode(MOUNT_ROOT, &canonical),
                    RemoteVfsHandleKind::File,
                    canonical,
                    slice.len() as u64,
                    true,
                    KernelVfsBacking::EarlyFile { slice },
                    status,
                ),
                flags,
                file_rights_for_open(flags),
            ));
        }
        if !o_creat && !o_trunc && (o_path || flags & linux_abi::O_ACCMODE == 0) {
            match early_image::has_dir(&canonical) {
                Ok(true) => {
                    let status = (flags & (linux_abi::O_APPEND | linux_abi::O_NONBLOCK)) as u32;
                    return OpenLocalOutcome::OpenedFd(install_kvfs_handle(
                        KernelVfsDescription::new(
                            MOUNT_ROOT,
                            path_inode(MOUNT_ROOT, &canonical),
                            RemoteVfsHandleKind::Directory,
                            canonical.clone(),
                            0,
                            true,
                            KernelVfsBacking::EarlyDir {
                                abs_path: canonical,
                            },
                            status,
                        ),
                        flags,
                        file_rights_for_open(flags),
                    ));
                }
                Ok(false) => {}
                Err(e) => return OpenLocalOutcome::OpenedFd(Err(e)),
            }
        }
        return OpenLocalOutcome::FallbackRemote { canonical };
    }

    OpenLocalOutcome::OpenedFd(open_canonical(
        &canonical,
        trailing_slash,
        flags,
        mode,
        o_path,
        o_nofollow,
        o_directory,
        o_tmpfile,
        o_creat,
        o_excl,
        o_trunc,
    ))
}

#[allow(clippy::too_many_arguments)]
fn open_canonical(
    canonical: &str,
    trailing_slash: bool,
    flags: u64,
    mode: u32,
    o_path: bool,
    o_nofollow: bool,
    o_directory: bool,
    o_tmpfile: bool,
    o_creat: bool,
    o_excl: bool,
    o_trunc: bool,
) -> Result<u64, i64> {
    let ident = VfsIdentity::current();
    let caller_pid = multitask::current_user_process_id().unwrap_or(1);
    let wants_write = !o_path && (flags & linux_abi::O_ACCMODE != 0 || o_trunc);
    let wants_read = !o_path && (flags & linux_abi::O_ACCMODE != linux_abi::O_WRONLY);
    let status = (flags & (linux_abi::O_APPEND | linux_abi::O_NONBLOCK)) as u32;

    if canonical == "/" {
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if wants_write {
            return Err(check_errno_isdir());
        }
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_ROOT,
                path_inode(MOUNT_ROOT, "/"),
                RemoteVfsHandleKind::Directory,
                String::from("/"),
                0,
                true,
                KernelVfsBacking::VirtualRootDir,
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if let Some((tmp_kind, rel)) = match_tmp_mount(canonical) {
        let fs = tmp_kind.fs();
        if o_tmpfile {
            if !wants_write && !o_path {
                return Err(LINUX_EINVAL);
            }
            let (dir_ino, dir_meta) =
                lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            if dir_meta.kind != VfsNodeKind::Directory {
                return Err(check_errno_notdir());
            }
            let (ino, meta) = fs.create_tmpfile(dir_ino, mode, &ident)?;
            return install_kvfs_handle(
                KernelVfsDescription::new(
                    fs.mount_id(),
                    ino,
                    RemoteVfsHandleKind::File,
                    format!("{}/#tmpfile:{}", fs.mount_point(), ino),
                    meta.size,
                    !wants_write,
                    KernelVfsBacking::TmpFile { fs, ino },
                    status,
                ),
                flags,
                file_rights_for_open(flags),
            );
        }

        let mut hit = lookup_tmp_ino(fs, rel)?;
        if hit.is_some() && o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if hit.is_none() && o_creat {
            if trailing_slash {
                return Err(check_errno_isdir());
            }
            let (parent_rel, name) = split_parent(canonical)
                .map(|(p, n)| {
                    let prel = match_tmp_mount(p).map(|(_, r)| r).unwrap_or("");
                    (prel, n)
                })
                .ok_or(LINUX_ENOENT)?;
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            match fs.create_regular(parent_ino, name, mode, &ident, o_excl)? {
                TmpOpenTarget::Ino { ino, meta } => {
                    inotify::emit_dir_event(
                        fs.mount_id(),
                        parent_ino,
                        ino,
                        name,
                        linux_abi::IN_CREATE,
                        false,
                        0,
                    );
                    crate::user::syscall::windows::notify_local_dir_change(canonical, 1, 0x1);
                    hit = Some((ino, meta));
                }
                TmpOpenTarget::Symlink => {
                    return Err(check_errno_loop());
                }
            }
        }

        let (ino, mut meta) = hit.ok_or(LINUX_ENOENT)?;
        if meta.kind == VfsNodeKind::Symlink && !o_path {
            return Err(check_errno_loop());
        }
        if (o_directory || trailing_slash) && meta.kind != VfsNodeKind::Directory {
            return Err(check_errno_notdir());
        }
        if meta.kind == VfsNodeKind::Directory && wants_write {
            return Err(check_errno_isdir());
        }
        if o_path {
            if !fs.pin(ino) {
                return Err(LINUX_ENOENT);
            }
            let kind = if meta.kind == VfsNodeKind::Directory {
                RemoteVfsHandleKind::Directory
            } else {
                RemoteVfsHandleKind::File
            };
            return install_kvfs_handle(
                KernelVfsDescription::new(
                    fs.mount_id(),
                    ino,
                    kind,
                    String::from(canonical),
                    meta.size,
                    true,
                    KernelVfsBacking::OPathOnly {
                        mount_id: fs.mount_id(),
                        node_id: ino,
                        meta,
                    },
                    0,
                ),
                flags,
                file_rights_for_open(flags),
            );
        }
        let req_mask = (if wants_read { R_OK } else { 0 }) | (if wants_write { W_OK } else { 0 });
        if !ident.permits(&meta, req_mask) {
            return Err(LINUX_EACCES);
        }
        if o_trunc && meta.kind == VfsNodeKind::Regular {
            fs.truncate(ino, 0)?;
            meta.size = 0;
        }
        if !fs.pin(ino) {
            return Err(LINUX_ENOENT);
        }
        let (handle_kind, backing) = match meta.kind {
            VfsNodeKind::Directory => (
                RemoteVfsHandleKind::Directory,
                KernelVfsBacking::TmpDir { fs, ino },
            ),
            VfsNodeKind::Regular => (
                RemoteVfsHandleKind::File,
                KernelVfsBacking::TmpFile { fs, ino },
            ),
            _ => (
                RemoteVfsHandleKind::File,
                KernelVfsBacking::TmpSpecial { fs, ino },
            ),
        };
        return install_kvfs_handle(
            KernelVfsDescription::new(
                fs.mount_id(),
                ino,
                handle_kind,
                String::from(canonical),
                meta.size,
                !wants_write,
                backing,
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if let Some(slice) = early_image::read_verified_slice(canonical)? {
        if o_directory || trailing_slash {
            return Err(check_errno_notdir());
        }
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if wants_write {
            return Err(check_errno_rofs());
        }
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_ROOT,
                path_inode(MOUNT_ROOT, canonical),
                RemoteVfsHandleKind::File,
                String::from(canonical),
                slice.len() as u64,
                true,
                KernelVfsBacking::EarlyFile { slice },
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if early_image::has_dir(canonical)? {
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if wants_write {
            return Err(check_errno_isdir());
        }
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_ROOT,
                path_inode(MOUNT_ROOT, canonical),
                RemoteVfsHandleKind::Directory,
                String::from(canonical),
                0,
                true,
                KernelVfsBacking::EarlyDir {
                    abs_path: String::from(canonical),
                },
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if o_creat {
        return Err(check_errno_rofs());
    }
    Err(LINUX_ENOENT)
}

pub struct TmpfsExecSnapshot {
    pub memfd: MemfdHandle,
    pub file_bytes: u64,
    pub mount_id: u64,
    pub canonical: String,
}

/// Resolves `(target_pid, dirfd, raw_path)` against `target_pid`'s cwd and
/// credentials (or stage root `/` and root identity when `target_pid == 0`).
/// Returns `Err(LINUX_EOPNOTSUPP)` when the resolved path is not backed by a
/// Ring 0 kernel tmpfs mount (`/tmp`, `/dev/shm`, `/run`).
pub fn open_tmpfs_exec_snapshot(
    target_pid: u64,
    dirfd: u64,
    raw_path: &str,
    max_bytes: u64,
) -> Result<TmpfsExecSnapshot, i64> {
    use rustos_user_abi::syscall::{
        VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT, VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
        VFS_IPC_PATH_CAPACITY,
    };
    const LINUX_ESRCH: i64 = 3;
    if raw_path.is_empty()
        || raw_path.len() > VFS_IPC_PATH_CAPACITY
        || raw_path.as_bytes().contains(&0)
        || max_bytes == 0
        || max_bytes > VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES
    {
        return Err(LINUX_EINVAL);
    }
    let dirfd_is_root = dirfd == VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT;
    let dirfd_is_at_fdcwd = dirfd == (AT_FDCWD as u64) || dirfd == (AT_FDCWD as i32 as u32 as u64);
    let (base_dir, ident, pid_hint) = if target_pid == 0 {
        if !raw_path.starts_with('/') && !dirfd_is_root {
            return Err(LINUX_EINVAL);
        }
        (String::from("/"), VfsIdentity::root(), Some(1))
    } else {
        if !raw_path.starts_with('/') && !dirfd_is_at_fdcwd {
            return Err(LINUX_EINVAL);
        }
        let Some((cwd, ident)) = multitask::with_process_state_by_pid(target_pid, |state| {
            let sec = state.security();
            (
                String::from(state.cwd()),
                VfsIdentity::from_process_state(&sec, state.linux_posix()),
            )
        }) else {
            return Err(LINUX_ESRCH);
        };
        let base = if raw_path.starts_with('/') {
            String::from("/")
        } else {
            cwd
        };
        (base, ident, Some(target_pid))
    };
    let route = resolve_route_with_base(Some(&base_dir), raw_path, true, pid_hint)?;
    let canonical = match route {
        PathRoute::Remote { .. } => return Err(LINUX_EOPNOTSUPP),
        PathRoute::Local { canonical, .. } => canonical,
    };
    let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) else {
        return Err(LINUX_EOPNOTSUPP);
    };
    let fs = tmp_kind.fs();
    let (memfd, file_bytes) = fs.snapshot_exec_memfd(rel, &ident, max_bytes)?;
    Ok(TmpfsExecSnapshot {
        memfd,
        file_bytes,
        mount_id: fs.mount_id(),
        canonical,
    })
}
