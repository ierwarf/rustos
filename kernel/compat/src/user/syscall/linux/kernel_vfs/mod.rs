//! Ring 0 POSIX Virtual File System (`/`, `/tmp`, `/dev/shm`, `/run`, and
//! `early_system`).
//!
//! Persistent FAT32 `/partitions/*`, `/dev` nodes (outside `/dev/shm`), `/proc`,
//! and `/sys` route explicitly to Ring 3 `vfsd` so driver domains, block
//! isolation, and virtual namespace formatting stay outside Ring 0.

mod description;
mod dir_cursor;
pub mod early_image;
pub mod inotify;
pub mod lock_range;
pub mod locks;
mod namespace_ops;
mod open;
mod route;
#[cfg(test)]
mod routing_tests;
pub mod tmpfs;
pub mod types;
pub mod virtual_fs;

pub const AT_FDCWD: i64 = -100;
pub(super) const TMPFS_GETDENTS_MAX_BYTES: usize = 16 * 1024;

pub use description::{KernelVfsBacking, KernelVfsDescription};
pub use namespace_ops::{
    LinkOutcome, MetaLookupOutcome, MknodOutcome, ReadlinkOutcome, RenameOutcome, StatfsOutcome,
    UnitPathOutcome, access, chdir_path, chmod_path, chown_path, linkat, lookup_meta, mkdirat,
    mknodat, readlinkat, renameat2, rollback_socket_node, set_times_path, statfs_path, symlinkat,
    truncate_path, try_inotify_add_watch, unlinkat,
};
pub use open::{
    OpenLocalOutcome, TmpfsExecSnapshot, install_reopened, open_tmpfs_exec_snapshot, openat,
};
pub use route::{
    PathRoute, current_cwd, make_absolute_path_with_cwd, resolve_route, set_current_cwd,
};

// Re-imported for sibling `tmpfs.rs` (`super::LINUX_EOVERFLOW` and
// `super::Dirent64Encoder`) without expanding external API visibility.
use super::LINUX_EOVERFLOW;
use description::Dirent64Encoder;
