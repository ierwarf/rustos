//! Memory-backed `TmpFs`: the writable POSIX filesystem behind `/tmp`,
//! `/dev/shm` and `/run`.
//!
//! - **Owner:** vfsd owns every `TmpFs` instance; each mount has its own inode
//!   table, byte quota and inode limit. Nothing survives a vfsd restart.
//! - **Model:** an inode table keyed by a per-mount unique, never reused
//!   `node_id`. Directories map names to node ids, so rename moves an entry,
//!   not data. File data is a sparse map of 4-KiB chunks.
//! - **Open while unlinked:** the volume trait is path based, so an open
//!   description pins its node (`retain_node`) and all later I/O addresses the
//!   node id. `unlink`/`rmdir`/replacing `rename` only drop a directory entry
//!   and decrement `nlink`; the node and its charged bytes are freed when
//!   `nlink == 0` and the last pin is released.
//! - **Quota:** `used_bytes` counts allocated data chunks plus symlink target
//!   bytes. Sparse `ftruncate` growth allocates nothing. Exhaustion is
//!   `FsError::NoSpace`; a write that can only partly fit is a short write.
//!   A separate inode limit bounds the node table and therefore vfsd's heap.
//! - **Concurrency:** one spin lock serialises all state; no method calls out
//!   while holding it.
//! - **Shared backing:** a writable `MAP_SHARED` mapping must see the frames
//!   `read`/`write`/`ftruncate` use, so `shared_backing_node` moves an inode's
//!   bytes once into a [`SharedFrames`] object (a vfsd-owned memfd in the
//!   service) and the inode is *shared-backed* for the rest of its life: its
//!   chunk map is empty, every I/O goes to the frames, and the memfd length
//!   always equals the file length. Frame ownership is the `Node`, so it dies
//!   with the node; mappings keep the frames alive past that through their own
//!   kernel hold. A shared-backed file is dense: quota is
//!   `ceil(len / 4096)` pages (sparse growth is charged), and a shrink below
//!   the mapped extent is `Busy` (the kernel cannot revoke other processes'
//!   page-table entries), never a silent dangling page.
//! - **Forbidden:** following symlinks (the caller resolves them), reusing a
//!   node id, charging more than the quota, or reading stale bytes after a
//!   shrink-then-grow (the tail of the last chunk is zeroed on shrink).

use alloc::boxed::Box;
#[cfg(test)]
use alloc::collections::btree_map::Entry;
use alloc::collections::BTreeMap;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
#[cfg(test)]
use alloc::vec::Vec;
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

use crate::tmpfs_span;

use storage_core::fs::{FsError, FsTimestamp};
#[cfg(test)]
use storage_core::fs::{
    CasePolicy, FsCapabilities, FsCreateAttrs, FsDirEntry, FsMetadata, FsNodeKind, FsOpenOptions,
    FsSharedBacking, FsStatFs, FsVolume,
};

/// `statfs.f_type` of tmpfs (`TMPFS_MAGIC`).
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
pub const TMPFS_BLOCK_SIZE: u64 = 4096;
pub const TMPFS_NAME_MAX: u32 = 255;
/// Longest symlink target (`PATH_MAX - 1`).
pub const TMPFS_SYMLINK_MAX: usize = 4095;
/// Largest file offset/length (`i64::MAX`).
pub const TMPFS_MAX_FILE_SIZE: u64 = i64::MAX as u64;
/// Linux reports a directory's size as `entries * BOGO_DIRENT_SIZE`.
const BOGO_DIRENT_SIZE: u64 = 20;
const CHUNK: usize = TMPFS_BLOCK_SIZE as usize;
const ROOT_NODE: u64 = 1;

pub const TMP_QUOTA_BYTES: u64 = 64 * 1024 * 1024;
pub const DEV_SHM_QUOTA_BYTES: u64 = 64 * 1024 * 1024;
pub const RUN_QUOTA_BYTES: u64 = 16 * 1024 * 1024;
pub const TMP_MAX_INODES: u64 = 16 * 1024;
pub const DEV_SHM_MAX_INODES: u64 = 4 * 1024;
pub const RUN_MAX_INODES: u64 = 4 * 1024;

/// Read-only positional reader snapshot for unlocked writeback outside
/// `SHARED_PATH_FILES`.
pub trait SharedFramesReader: Send + Sync {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError>;
}

/// Frames that back one shared-backed regular file. The implementation owns
/// the physical pages (a memfd); `TmpFs` owns the object and therefore the
/// pages' lifetime from the filesystem's point of view.
pub trait SharedFrames: Send {
    /// `(token, object)` the kernel validates before mapping: the service's
    /// descriptor number and the memfd's never-recycled object id.
    fn identity(&self) -> (u64, u64);
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError>;
    /// Returns a cloneable reader handle so flush/writeback can run without
    /// holding `SHARED_PATH_FILES`.
    fn clone_reader(&self) -> Option<alloc::sync::Arc<dyn SharedFramesReader>> {
        None
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, FsError>;
    /// Sets the exact byte length. Growth zero-fills; shrinking below an
    /// extent that is still mapped is `FsError::Busy`.
    fn set_len(&mut self, len: u64) -> Result<(), FsError>;
}

/// Creates frames holding `len` zero bytes. Failure leaves nothing behind.
pub type SharedFramesFactory = fn(len: u64) -> Result<Box<dyn SharedFrames>, FsError>;

#[derive(Clone, Copy, Debug)]
pub struct TmpFsConfig {
    pub quota_bytes: u64,
    pub max_inodes: u64,
    pub root_mode: u32,
    pub root_uid: u32,
    pub root_gid: u32,
    /// Wall/monotonic time source for `atime`/`mtime`/`ctime` stamps.
    pub clock: fn() -> FsTimestamp,
}

#[derive(Clone, Copy)]
struct DirLink {
    node: u64,
    cookie: u64,
}

enum Body {
    Dir(BTreeMap<String, DirLink>),
    File {
        len: u64,
        chunks: BTreeMap<u64, Box<[u8]>>,
    },
    Symlink(String),
    Socket,
    Fifo,
}

struct Node {
    mode: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    atime: FsTimestamp,
    mtime: FsTimestamp,
    ctime: FsTimestamp,
    crtime: FsTimestamp,
    /// Open-description pins (`retain_node` minus `release_node`).
    opens: u32,
    /// `O_TMPFILE` inode that may still receive its first name (Linux
    /// `I_LINKABLE`). An ordinary file unlinked while open is not linkable.
    linkable: bool,
    /// Parent directory (directories only; the root is its own parent).
    parent: u64,
    /// Name under `parent` (directories only; empty for the root). Kept in
    /// step with the parent's entry so a directory's path is an O(depth) walk
    /// up the `parent` chain instead of a scan of every parent's entries.
    dir_name: String,
    body: Body,
    /// Regular files only: when set, the file's bytes live here and the
    /// chunk map is empty (see the module's shared-backing rules).
    shared: Option<Box<dyn SharedFrames>>,
}



struct State {
    nodes: BTreeMap<u64, Node>,
    next_node: u64,
    next_dir_cookie: u64,
    used_bytes: u64,
    quota_bytes: u64,
    max_inodes: u64,
}

pub struct TmpFs {
    clock: fn() -> FsTimestamp,
    shared_frames: Option<SharedFramesFactory>,
    state: Mutex<State>,
}

// The span arithmetic (`tmpfs_span`) and the node bodies must agree on the page.
const _: () = assert!(CHUNK as u64 == tmpfs_span::PAGE_BYTES);

fn pages(len: u64) -> u64 {
    tmpfs_span::pages(len)
}

/// A fully validated path view. Keep validation before namespace lookup (and
/// before taking the state lock), without allocating a component vector for
/// every metadata, open or I/O request.
struct PathComponents<'a> {
    path: &'a str,
}

impl<'a> PathComponents<'a> {
    fn is_empty(&self) -> bool {
        self.path.is_empty()
    }

    fn iter(&self) -> impl Iterator<Item = &'a str> {
        self.path.split('/').filter(|part| !part.is_empty())
    }
}

fn split_path(path: &str) -> Result<PathComponents<'_>, FsError> {
    let path = path.trim_matches('/');
    for part in path.split('/') {
        if part.is_empty() {
            continue;
        }
        check_name(part)?;
    }
    Ok(PathComponents { path })
}

fn check_name(name: &str) -> Result<(), FsError> {
    if name == "." || name == ".." || name.contains('\0') {
        return Err(FsError::InvalidInput);
    }
    if name.len() > TMPFS_NAME_MAX as usize {
        return Err(FsError::NameTooLong);
    }
    Ok(())
}


mod shared_path;
mod state;
mod volume;

pub use shared_path::{
    flush_shared_snapshot, populate_shared_frames, validate_shared_path_access, SharedPathEntry,
    SharedPathFlushSnapshot, SharedPathStore,
};

#[cfg(test)]
mod tests;
