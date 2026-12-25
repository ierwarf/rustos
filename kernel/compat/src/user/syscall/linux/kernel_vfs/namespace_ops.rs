//! Namespace metadata and mutation operations for Ring 0 POSIX VFS mounts.
//!
//! - **Owner:** `kernel_vfs` executes local metadata, link, rename, unlink,
//!   mode/time, statfs, socket rollback, and tmpfs inotify registration ops,
//!   returning `Remote` outcomes when routing hands off to `vfsd`.
//! - **Boundary:** All paths pass through [`resolve_route`]; identity and
//!   permission checks use `VfsIdentity::current()`.
//! - **Lifecycle:** Stateless helpers operating on `'static` tmpfs mounts,
//!   `early_image`, `virtual_fs`, and `inotify` watches.
//! - **Concurrency:** Each tmpfs call acquires its own mount lock; inotify
//!   events and Windows dir-change notifications run after namespace mutation.
//! - **Failure:** Returns Linux errnos (`ENOENT`, `EACCES`, `EPERM`, `EXDEV`,
//!   `EROFS`, `ESTALE`, `EINVAL`, `EISDIR`, `ENOTDIR`, `EEXIST`).
//! - **Forbidden:** Never unlink a replacement socket node in
//!   `rollback_socket_node` or allow cross-mount rename/link without `EXDEV`.
//! - **Evidence:** Routing boundaries are tested in `routing_tests.rs`; tmpfs
//!   rename/unlink semantics are tested in `tmpfs.rs`.

use alloc::string::String;

use super::AT_FDCWD;
use super::super::service_ops::proc_identity;
use super::super::{
    linux_abi, multitask, LINUX_EACCES, LINUX_EINVAL, LINUX_ENOENT, LINUX_EPERM,
};
use super::early_image;
use super::inotify;
use super::open::is_rofs_virtual_mount;
use super::route::{
    is_tmp_mount_point, lookup_tmp_ino, match_tmp_mount, resolve_route, set_current_cwd, PathRoute,
};
use super::types::{
    self, check_errno_exist, check_errno_isdir, check_errno_notdir, check_errno_rofs,
    check_errno_xdev, split_parent, VfsIdentity, VfsMeta, VfsNodeKind, VfsStatFs, VfsTimestamp,
    MOUNT_ROOT, R_OK, W_OK, X_OK,
};
use super::virtual_fs;

pub enum MetaLookupOutcome {
    Local(Result<(VfsMeta, u64), i64>),
    ProcDelegate { aux: u64 },
    Remote { canonical: String },
}

pub fn lookup_meta(dirfd: i64, raw_path: &str, follow_last: bool) -> MetaLookupOutcome {
    let route = match resolve_route(dirfd, raw_path, follow_last) {
        Ok(r) => r,
        Err(e) => return MetaLookupOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return MetaLookupOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    let caller_pid = multitask::current_user_process_id().unwrap_or(1);

    if canonical == "/" {
        return MetaLookupOutcome::Local(Ok((virtual_fs::root_meta(), MOUNT_ROOT)));
    }
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return MetaLookupOutcome::Local((|| {
            let (_, meta) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            Ok((meta, fs.mount_id()))
        })());
    }
    match early_image::stat_path(&canonical) {
        Ok(Some(meta)) => MetaLookupOutcome::Local(Ok((meta, MOUNT_ROOT))),
        Ok(None) => MetaLookupOutcome::Remote { canonical },
        Err(e) => MetaLookupOutcome::Local(Err(e)),
    }
}

pub enum ReadlinkOutcome {
    Local(Result<String, i64>),
    Remote { canonical: String },
}

pub fn readlinkat(dirfd: i64, raw_path: &str) -> ReadlinkOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return ReadlinkOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return ReadlinkOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    let caller_pid = multitask::current_user_process_id().unwrap_or(1);

    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return ReadlinkOutcome::Local((|| {
            let (ino, meta) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            if meta.kind != VfsNodeKind::Symlink {
                return Err(LINUX_EINVAL);
            }
            fs.read_symlink(ino)
        })());
    }
    if is_rofs_virtual_mount(&canonical) {
        return ReadlinkOutcome::Local(Err(LINUX_EINVAL));
    }
    ReadlinkOutcome::Remote { canonical }
}

pub enum UnitPathOutcome {
    Local(Result<(), i64>),
    Remote { canonical: String },
}

fn access_delegate_result(aux: u64, mode: u64) -> Result<(), i64> {
    let Some(raw) = proc_identity::complete_access(aux, mode) else {
        return Err(LINUX_EACCES);
    };
    super::super::service_ops::vfs_socket::kernel_vfs_result(raw).map(|_| ())
}

pub fn access(dirfd: i64, raw_path: &str, mode: u32, follow_last: bool) -> UnitPathOutcome {
    match lookup_meta(dirfd, raw_path, follow_last) {
        MetaLookupOutcome::Remote { canonical } => UnitPathOutcome::Remote { canonical },
        MetaLookupOutcome::ProcDelegate { aux } => {
            UnitPathOutcome::Local(access_delegate_result(aux, u64::from(mode)))
        }
        MetaLookupOutcome::Local(res) => UnitPathOutcome::Local((|| {
            let (meta, _) = res?;
            let ident = VfsIdentity::current();
            if ident.permits(&meta, mode & 0o7) {
                Ok(())
            } else {
                Err(LINUX_EACCES)
            }
        })()),
    }
}

pub fn chdir_path(dirfd: i64, raw_path: &str) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, true) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    match lookup_meta(AT_FDCWD, &canonical, true) {
        MetaLookupOutcome::Remote { canonical } => UnitPathOutcome::Remote { canonical },
        MetaLookupOutcome::ProcDelegate { aux } => {
            if let Err(e) = access_delegate_result(aux, u64::from(X_OK)) {
                return UnitPathOutcome::Local(Err(e));
            }
            set_current_cwd(canonical);
            UnitPathOutcome::Local(Ok(()))
        }
        MetaLookupOutcome::Local(res) => UnitPathOutcome::Local((|| {
            let (meta, _) = res?;
            if meta.kind != VfsNodeKind::Directory {
                return Err(check_errno_notdir());
            }
            if !VfsIdentity::current().permits(&meta, X_OK) {
                return Err(LINUX_EACCES);
            }
            set_current_cwd(canonical);
            Ok(())
        })()),
    }
}

pub fn mkdirat(dirfd: i64, raw_path: &str, mode: u32) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if canonical == "/" || is_tmp_mount_point(&canonical) {
        return UnitPathOutcome::Local(Err(check_errno_exist()));
    }
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            let meta = fs.mkdir(parent_ino, name, mode, &VfsIdentity::current())?;
            inotify::emit_dir_event(
                fs.mount_id(),
                parent_ino,
                meta.ino,
                name,
                linux_abi::IN_CREATE,
                true,
                0,
            );
            crate::user::syscall::windows::notify_local_dir_change(&canonical, 1, 0x2);
            Ok(())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local((|| {
        match lookup_meta(AT_FDCWD, &canonical, false) {
            MetaLookupOutcome::Local(Ok(_)) | MetaLookupOutcome::ProcDelegate { .. } => {
                Err(check_errno_exist())
            }
            _ => Err(check_errno_rofs()),
        }
    })())
}

pub fn unlinkat(dirfd: i64, raw_path: &str, removedir: bool) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if canonical == "/" || is_tmp_mount_point(&canonical) {
        return UnitPathOutcome::Local(Err(LINUX_EPERM));
    }
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            let ident = VfsIdentity::current();
            let watched_child = inotify::has_watches()
                .then(|| fs.lookup_child(parent_ino, name).ok().flatten())
                .flatten();
            let res = if removedir {
                fs.rmdir(parent_ino, name, &ident)
            } else {
                fs.unlink(parent_ino, name, &ident)
            };
            if res.is_ok() {
                inotify::emit_dir_event(
                    fs.mount_id(),
                    parent_ino,
                    watched_child.map_or(0, |hit| hit.ino),
                    name,
                    linux_abi::IN_DELETE,
                    removedir,
                    0,
                );
                let filter = if removedir { 0x2 } else { 0x1 };
                crate::user::syscall::windows::notify_local_dir_change(&canonical, 2, filter);
            }
            res
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local((|| {
        match lookup_meta(AT_FDCWD, &canonical, false) {
            MetaLookupOutcome::Local(Err(e)) => Err(e),
            _ => Err(check_errno_rofs()),
        }
    })())
}

pub fn symlinkat(target: &str, newdirfd: i64, raw_linkpath: &str) -> UnitPathOutcome {
    let route = match resolve_route(newdirfd, raw_linkpath, false) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            fs.symlink(parent_ino, name, target, &VfsIdentity::current())?;
            Ok(())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

/// If `raw_path` (resolved relative to `dirfd`) names an entry on a
/// kernel-local tmpfs mount (`/tmp`, `/dev/shm`, `/run`), validates access and
/// `mask` and registers an in-kernel watch tied to `(epoch, remote_id)`.
/// Returns `None` when the path belongs to `vfsd`.
pub fn try_inotify_add_watch(
    epoch: u64,
    remote_id: u64,
    dirfd: i64,
    raw_path: &str,
    mask: u32,
) -> Option<Result<i32, i64>> {
    let follow_last = (mask & linux_abi::IN_DONT_FOLLOW) == 0;
    let route = match resolve_route(dirfd, raw_path, follow_last) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { .. } => return None,
        PathRoute::Local { canonical, .. } => canonical,
    };
    let (tmp_kind, rel) = match_tmp_mount(&canonical)?;
    let fs = tmp_kind.fs();
    let res = (|| {
        let Some((ino, meta)) = lookup_tmp_ino(fs, rel)? else {
            return Err(LINUX_ENOENT);
        };
        let is_dir = meta.kind == VfsNodeKind::Directory;
        if (mask & linux_abi::IN_ONLYDIR) != 0 && !is_dir {
            return Err(check_errno_notdir());
        }
        let ident = VfsIdentity::current();
        if !ident.permits(&meta, R_OK) {
            return Err(LINUX_EACCES);
        }
        inotify::add_watch(epoch, remote_id, fs.mount_id(), ino, is_dir, mask)
    })();
    Some(res)
}

pub enum MknodOutcome {
    Local(Result<(VfsMeta, String), i64>),
    Remote { canonical: String },
}

pub fn mknodat(dirfd: i64, raw_path: &str, mode: u32) -> MknodOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return MknodOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return MknodOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    let kind = match mode & types::S_IFMT {
        0 | types::S_IFREG => VfsNodeKind::Regular,
        types::S_IFIFO => VfsNodeKind::Fifo,
        types::S_IFSOCK => VfsNodeKind::Socket,
        _ => return MknodOutcome::Local(Err(LINUX_EPERM)),
    };
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return MknodOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            let meta = fs.mknod(parent_ino, name, kind, mode, &VfsIdentity::current())?;
            Ok((meta, canonical))
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return MknodOutcome::Remote { canonical };
    }
    MknodOutcome::Local(Err(check_errno_rofs()))
}

/// Roll back only the exact socket created on a kernel tmpfs. A later mount
/// change, rename or replacement does not authorize a remote unlink.
pub fn rollback_socket_node(path: &str, dev: u64, ino: u64) -> Result<(), i64> {
    const ESTALE: i64 = 116;
    let PathRoute::Local { canonical, .. } = resolve_route(AT_FDCWD, path, false)? else {
        return Err(ESTALE);
    };
    let (tmp_kind, _) = match_tmp_mount(&canonical).ok_or(ESTALE)?;
    let fs = tmp_kind.fs();
    if types::makedev(0, fs.mount_id() as u32) != dev || ino == 0 {
        return Err(ESTALE);
    }
    let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
    let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
    let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
    fs.unlink_matching(parent_ino, name, &VfsIdentity::current(), Some(ino))?;
    crate::user::syscall::windows::notify_local_dir_change(&canonical, 2, 0x1);
    Ok(())
}

pub enum RenameOutcome {
    Local(Result<(), i64>),
    Remote { old_abs: String, new_abs: String },
}

pub fn renameat2(
    olddirfd: i64,
    old_raw: &str,
    newdirfd: i64,
    new_raw: &str,
    flags: u32,
) -> RenameOutcome {
    const RENAME_NOREPLACE: u32 = 1;
    const RENAME_EXCHANGE: u32 = 2;
    if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 {
        return RenameOutcome::Local(Err(LINUX_EINVAL));
    }
    let noreplace = (flags & RENAME_NOREPLACE) != 0;
    let exchange = (flags & RENAME_EXCHANGE) != 0;
    if noreplace && exchange {
        return RenameOutcome::Local(Err(LINUX_EINVAL));
    }
    let old_route = match resolve_route(olddirfd, old_raw, false) {
        Ok(r) => r,
        Err(e) => return RenameOutcome::Local(Err(e)),
    };
    let new_route = match resolve_route(newdirfd, new_raw, false) {
        Ok(r) => r,
        Err(e) => return RenameOutcome::Local(Err(e)),
    };
    let (old_abs, new_abs) = match (old_route, new_route) {
        (PathRoute::Remote { canonical: o }, PathRoute::Remote { canonical: n }) => {
            return RenameOutcome::Remote { old_abs: o, new_abs: n };
        }
        (PathRoute::Remote { .. }, PathRoute::Local { .. })
        | (PathRoute::Local { .. }, PathRoute::Remote { .. }) => {
            return RenameOutcome::Local(Err(check_errno_xdev()));
        }
        (PathRoute::Local { canonical: o, .. }, PathRoute::Local { canonical: n, .. }) => (o, n),
    };
    match (match_tmp_mount(&old_abs), match_tmp_mount(&new_abs)) {
        (Some((okind, _)), Some((nkind, _))) => {
            let ofs = okind.fs();
            let nfs = nkind.fs();
            if ofs.mount_id() != nfs.mount_id() {
                return RenameOutcome::Local(Err(check_errno_xdev()));
            }
            RenameOutcome::Local((|| {
                let (op, oname) = split_parent(&old_abs).ok_or(LINUX_EINVAL)?;
                let (np, nname) = split_parent(&new_abs).ok_or(LINUX_EINVAL)?;
                let op_rel = match_tmp_mount(op).map(|(_, r)| r).unwrap_or("");
                let np_rel = match_tmp_mount(np).map(|(_, r)| r).unwrap_or("");
                let (op_ino, _) = lookup_tmp_ino(ofs, op_rel)?.ok_or(LINUX_ENOENT)?;
                let (np_ino, _) = lookup_tmp_ino(ofs, np_rel)?.ok_or(LINUX_ENOENT)?;
                let watched_src = inotify::has_watches()
                    .then(|| ofs.lookup_child(op_ino, oname).ok().flatten())
                    .flatten();
                let res = ofs.rename(
                    op_ino,
                    oname,
                    np_ino,
                    nname,
                    noreplace,
                    exchange,
                    &VfsIdentity::current(),
                );
                if res.is_ok() {
                    if let Some(hit) = watched_src {
                        let is_dir = hit.meta.kind == VfsNodeKind::Directory;
                        let cookie = inotify::next_cookie();
                        inotify::emit_dir_event(
                            ofs.mount_id(),
                            op_ino,
                            hit.ino,
                            oname,
                            linux_abi::IN_MOVED_FROM,
                            is_dir,
                            cookie,
                        );
                        inotify::emit_dir_event(
                            ofs.mount_id(),
                            np_ino,
                            0,
                            nname,
                            linux_abi::IN_MOVED_TO,
                            is_dir,
                            cookie,
                        );
                    }
                    crate::user::syscall::windows::notify_local_dir_change(&old_abs, 4, 0x3);
                    crate::user::syscall::windows::notify_local_dir_change(&new_abs, 5, 0x3);
                }
                res
            })())
        }
        (None, None) if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) => {
            RenameOutcome::Remote {
                old_abs,
                new_abs,
            }
        }
        (Some(_), None) | (None, Some(_))
            if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) =>
        {
            RenameOutcome::Local(Err(check_errno_xdev()))
        }
        _ => RenameOutcome::Local(Err(check_errno_rofs())),
    }
}

pub enum LinkOutcome {
    Local(Result<(), i64>),
    Remote { old_abs: String, new_abs: String },
}

pub fn linkat(
    olddirfd: i64,
    old_raw: &str,
    newdirfd: i64,
    new_raw: &str,
    follow: bool,
) -> LinkOutcome {
    let old_route = match resolve_route(olddirfd, old_raw, follow) {
        Ok(r) => r,
        Err(e) => return LinkOutcome::Local(Err(e)),
    };
    let new_route = match resolve_route(newdirfd, new_raw, false) {
        Ok(r) => r,
        Err(e) => return LinkOutcome::Local(Err(e)),
    };
    let (old_abs, new_abs) = match (old_route, new_route) {
        (PathRoute::Remote { canonical: o }, PathRoute::Remote { canonical: n }) => {
            return LinkOutcome::Remote { old_abs: o, new_abs: n };
        }
        (PathRoute::Remote { .. }, PathRoute::Local { .. })
        | (PathRoute::Local { .. }, PathRoute::Remote { .. }) => {
            return LinkOutcome::Local(Err(check_errno_xdev()));
        }
        (PathRoute::Local { canonical: o, .. }, PathRoute::Local { canonical: n, .. }) => (o, n),
    };
    match (match_tmp_mount(&old_abs), match_tmp_mount(&new_abs)) {
        (Some((okind, orel)), Some((nkind, _))) => {
            let ofs = okind.fs();
            let nfs = nkind.fs();
            if ofs.mount_id() != nfs.mount_id() {
                return LinkOutcome::Local(Err(check_errno_xdev()));
            }
            LinkOutcome::Local((|| {
                let (src_ino, _) = lookup_tmp_ino(ofs, orel)?.ok_or(LINUX_ENOENT)?;
                let (np, nname) = split_parent(&new_abs).ok_or(LINUX_EINVAL)?;
                let np_rel = match_tmp_mount(np).map(|(_, r)| r).unwrap_or("");
                let (np_ino, _) = lookup_tmp_ino(ofs, np_rel)?.ok_or(LINUX_ENOENT)?;
                ofs.link(src_ino, np_ino, nname, &VfsIdentity::current())
            })())
        }
        (None, None) if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) => {
            LinkOutcome::Remote {
                old_abs,
                new_abs,
            }
        }
        (Some(_), None) | (None, Some(_))
            if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) =>
        {
            LinkOutcome::Local(Err(check_errno_xdev()))
        }
        _ => LinkOutcome::Local(Err(check_errno_rofs())),
    }
}

pub fn truncate_path(raw_path: &str, length: u64) -> UnitPathOutcome {
    let route = match resolve_route(AT_FDCWD, raw_path, true) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, meta) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            if meta.kind == VfsNodeKind::Directory {
                return Err(check_errno_isdir());
            }
            if !VfsIdentity::current().permits(&meta, W_OK) {
                return Err(LINUX_EACCES);
            }
            fs.truncate(ino, length)
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub fn chmod_path(dirfd: i64, raw_path: &str, mode: u32, follow: bool) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, follow) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, _) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            fs.chmod(ino, mode, &VfsIdentity::current())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub fn chown_path(
    dirfd: i64,
    raw_path: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    follow: bool,
) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, follow) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, _) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            fs.chown(ino, uid, gid, &VfsIdentity::current())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub fn set_times_path(
    dirfd: i64,
    raw_path: &str,
    atime: Option<VfsTimestamp>,
    mtime: Option<VfsTimestamp>,
    both_now_or_omit: bool,
    follow: bool,
) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, follow) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, _) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            fs.set_times(ino, atime, mtime, both_now_or_omit, &VfsIdentity::current())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub enum StatfsOutcome {
    Local(Result<VfsStatFs, i64>),
    Remote { canonical: String },
}

pub fn statfs_path(raw_path: &str) -> StatfsOutcome {
    let route = match resolve_route(AT_FDCWD, raw_path, true) {
        Ok(r) => r,
        Err(e) => return StatfsOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return StatfsOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        if let Err(e) = lookup_tmp_ino(fs, rel).and_then(|o| o.ok_or(LINUX_ENOENT)) {
            return StatfsOutcome::Local(Err(e));
        }
        return StatfsOutcome::Local(Ok(fs.statfs()));
    }
    match lookup_meta(AT_FDCWD, &canonical, true) {
        MetaLookupOutcome::Remote { canonical } => StatfsOutcome::Remote { canonical },
        MetaLookupOutcome::ProcDelegate { .. } => {
            StatfsOutcome::Remote { canonical }
        }
        MetaLookupOutcome::Local(res) => StatfsOutcome::Local(res.map(|(_, mid)| {
            virtual_fs::statfs_for_mount(mid)
        })),
    }
}
