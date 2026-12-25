//! Kernel-held tmpfs mount table, cwd helpers, and symlink-aware path routing.
//!
//! - **Owner:** `kernel_vfs` owns routing between Ring 0 mounts (`/`, `/tmp`,
//!   `/dev/shm`, `/run`, `early_system`) and Ring 3 `vfsd` namespaces (`/dev`,
//!   `/proc`, `/sys`, `/partitions`).
//! - **Boundary:** Accepts `dirfd` and raw Ring 3 path slices; returns typed
//!   [`PathRoute`] separating local canonical paths from remote `vfsd` paths.
//! - **Lifecycle:** Mounts are lazily initialized once via `spin::Once` and live
//!   for `'static`; `lookup_tmp_ino` borrows without pinning.
//! - **Concurrency:** `MOUNTS` initialization is synchronized by `spin::Once`;
//!   cwd helpers acquire the current process state lock briefly; symlink lookup
//!   releases tmpfs locks between segments.
//! - **Failure:** Empty paths, embedded NUL, oversized paths/segments, symlink
//!   loops (`> MAX_SYMLINKS`), and non-directory `dirfd` return Linux errnos.
//! - **Forbidden:** Never split ownership of a subtree (e.g., `/dev/shm` vs
//!   `/dev`) across Ring 0 and `vfsd`; never silently ignore `..` escaping a
//!   remote namespace back into a local mount.
//! - **Evidence:** Unit-tested in `routing_tests.rs`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustos_user_abi::desktop_session::{DESKTOP_SESSION_GID, DESKTOP_SESSION_UID};
use spin::Once;

use super::AT_FDCWD;
use super::super::{multitask, LINUX_EBADF, LINUX_EINVAL, LINUX_ENOENT};
use super::tmpfs::{
    TmpFs, DEV_SHM_MAX_INODES, DEV_SHM_QUOTA_BYTES, RUN_MAX_INODES, RUN_QUOTA_BYTES,
    TMP_MAX_INODES, TMP_QUOTA_BYTES,
};
use super::types::{
    self, check_errno_loop, check_errno_notdir, VfsMeta, VfsNodeKind, LINUX_ENAMETOOLONG,
    MAX_SYMLINKS, MOUNT_DEV_SHM, MOUNT_RUN, MOUNT_TMP, NAME_MAX_BYTES, PATH_MAX_BYTES,
};
use kernel_ps::api::{KernelHandle, RemoteVfsHandleKind};

pub(super) struct Mounts {
    pub(super) tmp: TmpFs,
    pub(super) dev_shm: TmpFs,
    pub(super) run: TmpFs,
}

static MOUNTS: Once<Mounts> = Once::new();

pub(super) fn mounts() -> &'static Mounts {
    MOUNTS.call_once(|| {
        let run = TmpFs::new(MOUNT_RUN, "/run", RUN_QUOTA_BYTES, RUN_MAX_INODES, 0o755);
        run.seed_boot_dir("user", 0o755, 0, 0);
        let session_dir = format!("user/{DESKTOP_SESSION_UID}");
        run.seed_boot_dir(
            &session_dir,
            0o700,
            DESKTOP_SESSION_UID,
            DESKTOP_SESSION_GID,
        );
        Mounts {
            tmp: TmpFs::new(MOUNT_TMP, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o1777),
            dev_shm: TmpFs::new(
                MOUNT_DEV_SHM,
                "/dev/shm",
                DEV_SHM_QUOTA_BYTES,
                DEV_SHM_MAX_INODES,
                0o1777,
            ),
            run,
        }
    })
}

pub fn current_cwd() -> String {
    multitask::with_current_user_process_state(|_, _, state| String::from(state.cwd()))
        .unwrap_or_else(|| String::from("/"))
}

pub fn set_current_cwd(path: String) -> bool {
    multitask::with_current_user_process_state_mut(|_, _, state| {
        state.set_cwd(path);
    })
    .is_some()
}

pub fn make_absolute_path_with_cwd(raw: &str) -> Result<String, i64> {
    if raw.starts_with('/') {
        types::normalize_lexical("/", raw)
    } else {
        let cwd = current_cwd();
        types::normalize_lexical(&cwd, raw)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TmpMountKind {
    Tmp,
    DevShm,
    Run,
}

impl TmpMountKind {
    pub(super) fn fs(self) -> &'static TmpFs {
        let m = mounts();
        match self {
            Self::Tmp => &m.tmp,
            Self::DevShm => &m.dev_shm,
            Self::Run => &m.run,
        }
    }
}

/// Kernel-held tmpfs mounts. The mount point is data here, so routing never
/// compares a path against a device-namespace literal.
const TMP_MOUNTS: [(&str, TmpMountKind); 3] = [
    ("/tmp", TmpMountKind::Tmp),
    ("/dev/shm", TmpMountKind::DevShm),
    ("/run", TmpMountKind::Run),
];

/// Part of `abs` below `root`: `Some("")` for the root itself. A sibling that
/// merely shares a textual prefix (`/tmpfoo`) is not below `/tmp`.
fn below_root<'a>(abs: &'a str, root: &str) -> Option<&'a str> {
    let rest = abs.strip_prefix(root)?;
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('/')
    }
}

pub(super) fn match_tmp_mount<'a>(abs: &'a str) -> Option<(TmpMountKind, &'a str)> {
    TMP_MOUNTS
        .iter()
        .find_map(|(root, kind)| below_root(abs, root).map(|rest| (*kind, rest)))
}

pub(super) fn is_tmp_mount_point(abs: &str) -> bool {
    TMP_MOUNTS.iter().any(|(root, _)| *root == abs)
}

/// Returns `true` when `abs` is a strict ancestor of a kernel-held tmpfs
/// mount (currently `"/dev"` for `"/dev/shm"`), so segment-by-segment route
/// resolution looks past `abs` instead of handing off to `vfsd` on the first
/// component.
pub(super) fn is_tmp_mount_ancestor(abs: &str) -> bool {
    TMP_MOUNTS
        .iter()
        .any(|(root, _)| root.strip_prefix(abs).is_some_and(|rest| rest.starts_with('/')))
}

/// Roots whose namespace belongs to vfsd. A kernel-held tmpfs mount below one
/// of them (`/dev/shm`) is claimed first; virtual device nodes such as
/// `/dev/null` and `/dev/urandom` remain owned by vfsd so absolute and
/// relative lookups never split across two owners.
const VFSD_ROOTS: [&str; 4] = [
    "/dev",
    // `/proc` and `/sys` namespace policy and ASCII formatting belong to Ring 3
    // `vfsd` (fed by `SYS_RUSTOS_PROC_FACTS_BROKER`).
    "/proc",
    "/sys",
    // The partition/drive-letter namespace (`/partitions/C`, `/partitions/D`, ...)
    // belongs to vfsd.
    rustos_user_abi::platform::layout::DRIVES_ROOT,
];

pub(super) fn is_remote_namespace_path(abs: &str) -> bool {
    if match_tmp_mount(abs).is_some() {
        return false;
    }
    VFSD_ROOTS.iter().any(|root| below_root(abs, root).is_some())
}

fn join_stack(parts: &[String]) -> String {
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut s = String::new();
        for p in parts {
            s.push('/');
            s.push_str(p);
        }
        s
    }
}

pub enum PathRoute {
    Local {
        canonical: String,
        trailing_slash: bool,
    },
    Remote {
        canonical: String,
    },
}

fn resolve_dirfd_base(dirfd: i64) -> Result<String, i64> {
    if dirfd == AT_FDCWD {
        return Ok(current_cwd());
    }
    let handle = multitask::with_current_user_process_state(|_, _, state| {
        state
            .handles()
            .get_entry(dirfd as u64)
            .map(|entry| entry.handle().clone())
    })
    .flatten()
    .ok_or(LINUX_EBADF)?;
    match handle {
        KernelHandle::KernelVfs(kv) => {
            if kv.kind() != RemoteVfsHandleKind::Directory {
                return Err(check_errno_notdir());
            }
            Ok(String::from(kv.path()))
        }
        KernelHandle::RemoteVfs(rv) => {
            if rv.kind() != RemoteVfsHandleKind::Directory {
                return Err(check_errno_notdir());
            }
            Ok(String::from(rv.path()))
        }
        KernelHandle::Memfd(memfd) => {
            let Some(info) = memfd.proc_snapshot() else {
                return Err(check_errno_notdir());
            };
            if !info.directory {
                return Err(check_errno_notdir());
            }
            Ok(info.link)
        }
        _ => Err(check_errno_notdir()),
    }
}

#[inline]
fn push_path_segment(resolved: &mut String, seg: &str) -> Result<(), i64> {
    if seg == "." || seg.is_empty() {
        return Ok(());
    }
    if seg == ".." {
        if let Some(slash) = resolved.rfind('/') {
            resolved.truncate(slash);
        }
        return Ok(());
    }
    if seg.len() > NAME_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    resolved.push('/');
    resolved.push_str(seg);
    Ok(())
}

#[inline]
fn canonical_view(resolved: &str) -> &str {
    if resolved.is_empty() { "/" } else { resolved }
}

fn check_symlink_at(cand: &str, _caller_pid_cache: &mut Option<u64>) -> Result<Option<String>, i64> {
    if let Some((kind, rel)) = match_tmp_mount(cand) {
        if !rel.is_empty() {
            return lookup_tmp_symlink(kind.fs(), rel);
        }
        return Ok(None);
    }
    Ok(None)
}

/// Resolves `(dirfd, raw_path)` with full symlink traversal across Ring 0 mounts
/// (`/tmp`, `/dev/shm`, `/run`, `/proc`). If resolution crosses into `/partitions*` or a
/// non-emulated `/dev/*` node, returns `PathRoute::Remote` with the resolved path.
pub fn resolve_route(
    dirfd: i64,
    raw_path: &str,
    follow_last: bool,
) -> Result<PathRoute, i64> {
    let base_dir = if raw_path.starts_with('/') {
        None
    } else {
        Some(resolve_dirfd_base(dirfd)?)
    };
    resolve_route_with_base(base_dir.as_deref(), raw_path, follow_last, None)
}

pub(super) fn resolve_route_with_base(
    base_dir: Option<&str>,
    raw_path: &str,
    follow_last: bool,
    caller_pid_hint: Option<u64>,
) -> Result<PathRoute, i64> {
    if raw_path.is_empty() {
        return Err(LINUX_ENOENT);
    }
    if raw_path.len() >= PATH_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    if raw_path.as_bytes().contains(&0) {
        return Err(LINUX_EINVAL);
    }
    let trailing_slash = raw_path.ends_with('/')
        || raw_path.ends_with("/.")
        || raw_path.ends_with("/..")
        || raw_path == "."
        || raw_path == "..";

    let mut resolved = if raw_path.starts_with('/') {
        String::with_capacity(raw_path.len() + 1)
    } else {
        let base_dir = base_dir.unwrap_or("/");
        let mut buf = String::with_capacity(base_dir.len() + raw_path.len() + 2);
        if base_dir != "/" {
            buf.push_str(base_dir);
        }
        buf
    };
    let mut caller_pid_cache: Option<u64> = caller_pid_hint;

    // Fast path: walk borrowed segments directly in `resolved`, switching to
    // the queue only if a symlink is actually encountered.
    let mut rest = raw_path;
    let mut hit_symlink: Option<(String, &str)> = None;
    while !rest.is_empty() {
        let (seg, next_rest) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, ""),
        };
        rest = next_rest;
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(slash) = resolved.rfind('/') {
                resolved.truncate(slash);
            }
            continue;
        }
        if seg.len() > NAME_MAX_BYTES {
            return Err(LINUX_ENAMETOOLONG);
        }
        resolved.push('/');
        resolved.push_str(seg);

        let is_last = rest.trim_matches('/').is_empty();
        if is_remote_namespace_path(&resolved) && !is_tmp_mount_ancestor(&resolved) {
            if !rest.split('/').any(|s| s == "..") {
                for rem in rest.split('/') {
                    push_path_segment(&mut resolved, rem)?;
                }
                return Ok(PathRoute::Remote { canonical: resolved });
            }
            for rem in rest.split('/') {
                push_path_segment(&mut resolved, rem)?;
            }
            if resolved.is_empty() {
                resolved.push('/');
            }
            if is_remote_namespace_path(&resolved) {
                return Ok(PathRoute::Remote { canonical: resolved });
            }
            // A `..` segment normalized back out of the remote namespace (for
            // example `/dev/dri/../shm/foo` or `/partitions/C/../../tmp/foo`).
            // Re-walk the canonical path so single ownership and local symlinks
            // apply. `resolved` contains no `..` segments, so this recurses at
            // most once.
            return match resolve_route_with_base(
                None,
                &resolved,
                follow_last || trailing_slash,
                caller_pid_cache,
            )? {
                PathRoute::Local { canonical, .. } => Ok(PathRoute::Local {
                    canonical,
                    trailing_slash,
                }),
                remote => Ok(remote),
            };
        }
        let should_follow = !is_last || follow_last || trailing_slash;
        if should_follow && let Some(target) = check_symlink_at(&resolved, &mut caller_pid_cache)? {
            hit_symlink = Some((target, rest));
            break;
        }
    }

    if let Some((first_target, remaining_raw)) = hit_symlink {
        let mut cur_parts: Vec<String> = resolved
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mut queue: VecDeque<String> = remaining_raw
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mut symlinks = 1_usize;
        if first_target.starts_with('/') {
            cur_parts.clear();
        } else {
            cur_parts.pop();
        }
        let new_segs: Vec<String> = first_target
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        for s in new_segs.into_iter().rev() {
            queue.push_front(s);
        }

        while let Some(seg) = queue.pop_front() {
            if seg == "." {
                continue;
            }
            if seg == ".." {
                cur_parts.pop();
                continue;
            }
            if seg.len() > NAME_MAX_BYTES {
                return Err(LINUX_ENAMETOOLONG);
            }
            cur_parts.push(seg);
            let is_last = queue.is_empty();
            let cand = join_stack(&cur_parts);

            if is_remote_namespace_path(&cand) && !is_tmp_mount_ancestor(&cand) {
                for rem in queue.drain(..) {
                    if rem == "." || rem.is_empty() {
                        continue;
                    }
                    if rem == ".." {
                        cur_parts.pop();
                    } else {
                        if rem.len() > NAME_MAX_BYTES {
                            return Err(LINUX_ENAMETOOLONG);
                        }
                        cur_parts.push(rem);
                    }
                }
                let canonical = join_stack(&cur_parts);
                if is_remote_namespace_path(&canonical) {
                    return Ok(PathRoute::Remote { canonical });
                }
                // `..` escaped back out of the remote subtree (e.g. a symlink
                // target like `/dev/dri/../shm/link`). Re-walk the normalized
                // segments so local ownership and symlinks apply.
                for s in cur_parts.drain(..).rev() {
                    queue.push_front(s);
                }
                continue;
            }

            let should_follow = !is_last || follow_last || trailing_slash;
            if should_follow && let Some(target) = check_symlink_at(&cand, &mut caller_pid_cache)? {
                symlinks += 1;
                if symlinks > MAX_SYMLINKS {
                    return Err(check_errno_loop());
                }
                if target.starts_with('/') {
                    cur_parts.clear();
                } else {
                    cur_parts.pop();
                }
                let new_segs: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                for s in new_segs.into_iter().rev() {
                    queue.push_front(s);
                }
            }
        }
        resolved = join_stack(&cur_parts);
    } else if resolved.is_empty() {
        resolved.push('/');
    }

    let _ = canonical_view(&resolved);
    if resolved.len() >= PATH_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    if is_remote_namespace_path(&resolved) {
        return Ok(PathRoute::Remote { canonical: resolved });
    }
    Ok(PathRoute::Local {
        canonical: resolved,
        trailing_slash,
    })
}

pub(super) fn lookup_tmp_ino(fs: &TmpFs, rel: &str) -> Result<Option<(u64, VfsMeta)>, i64> {
    if rel.is_empty() {
        return Ok(Some((fs.root_ino(), fs.stat_ino(fs.root_ino())?)));
    }
    let mut cur = fs.root_ino();
    let mut segs = rel.split('/').filter(|s| !s.is_empty()).peekable();
    while let Some(seg) = segs.next() {
        let Some(hit) = fs.lookup_child(cur, seg)? else {
            return Ok(None);
        };
        let is_last = segs.peek().is_none();
        if !is_last && hit.meta.kind != VfsNodeKind::Directory {
            return Err(check_errno_notdir());
        }
        cur = hit.ino;
        if is_last {
            return Ok(Some((hit.ino, hit.meta)));
        }
    }
    Ok(None)
}

fn lookup_tmp_symlink(fs: &TmpFs, rel: &str) -> Result<Option<String>, i64> {
    let Some((_, meta)) = lookup_tmp_ino(fs, rel)? else {
        return Ok(None);
    };
    if meta.kind == VfsNodeKind::Symlink {
        Ok(Some(fs.read_symlink(meta.ino)?))
    } else {
        Ok(None)
    }
}
