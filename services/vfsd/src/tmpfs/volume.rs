//! Memory-backed `TmpFs` submodule: `FsVolume` trait surface and shared-backing inode operations.
//!
//! - **Owner:** `vfsd` owns every `TmpFs` instance and its quota/inode state.
//! - **Boundary:** Relative paths, names, offsets, lengths, and `SharedFrames`
//!   handles from callers are untrusted and checked before mutation.
//! - **Lifecycle:** Nodes live from creation until `nlink == 0` and the last
//!   pin drops; nothing survives a `vfsd` restart.
//! - **Concurrency:** One `ParkMutex<State>` serializes all node mutations;
//!   no method calls out while holding the lock.
//! - **Failure:** Exhaustion returns `FsError::NoSpace`; invalid paths or
//!   unbacked shrunken shared extents fail closed without corrupting state.
//! - **Forbidden:** Following symlinks, reusing node IDs, exceeding quotas, or
//!   exposing stale bytes after shrink-then-grow.
//! - **Evidence:** `tmpfs::tests` host unit suite and `kfs_tmpfs_span` proof.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

use storage_core::fs::{
    CasePolicy, FsCapabilities, FsCreateAttrs, FsDirEntry, FsError, FsMetadata, FsNodeKind,
    FsOpenOptions, FsSharedBacking, FsStatFs, FsTimestamp, FsVolume,
};

use super::state::read_dir_locked;
use super::{
    check_name, pages, split_path, Body, DirLink, Node, PathComponents, SharedFrames,
    SharedFramesFactory, State, TmpFs, TmpFsConfig, CHUNK, ROOT_NODE, TMPFS_BLOCK_SIZE,
    TMPFS_MAGIC, TMPFS_MAX_FILE_SIZE, TMPFS_NAME_MAX, TMPFS_SYMLINK_MAX,
};
use crate::tmpfs_span;

impl TmpFs {
    pub fn new(config: TmpFsConfig) -> Self {
        let now = (config.clock)();
        let mut nodes = BTreeMap::new();
        nodes.insert(
            ROOT_NODE,
            Node {
                mode: config.root_mode & 0o7777,
                uid: config.root_uid,
                gid: config.root_gid,
                nlink: 2,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                opens: 0,
                linkable: false,
                parent: ROOT_NODE,
                dir_name: String::new(),
                body: Body::Dir(BTreeMap::new()),
                shared: None,
            },
        );
        Self {
            clock: config.clock,
            shared_frames: None,
            state: Mutex::new(State {
                nodes,
                next_node: ROOT_NODE + 1,
                next_dir_cookie: 1,
                used_bytes: 0,
                quota_bytes: config.quota_bytes,
                max_inodes: config.max_inodes.max(1),
            }),
        }
    }

    /// Enables `shared_backing_node` with `factory` as the frame source.
    pub fn with_shared_frames(mut self, factory: SharedFramesFactory) -> Self {
        self.shared_frames = Some(factory);
        self
    }

    fn now(&self) -> FsTimestamp {
        (self.clock)()
    }

    /// Bytes currently charged against the quota.
    pub fn used_bytes(&self) -> u64 {
        self.state.lock().used_bytes
    }

    #[cfg(test)]
    pub fn node_count(&self) -> usize {
        self.state.lock().nodes.len()
    }

    fn create(&self, path: &str, attrs: FsCreateAttrs, body: Body) -> Result<u64, FsError> {
        let comps = split_path(path)?;
        if comps.is_empty() {
            // The mount root always exists.
            return Err(FsError::AlreadyExists);
        }
        let now = self.now();
        let mut st = self.state.lock();
        let (parent, name) = st.parent_of(&comps)?;
        st.insert_node(parent, name, attrs, body, now)
    }
}

impl FsVolume for TmpFs {
    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities {
            read_only: false,
            case_policy: CasePolicy::Exact,
            supports_symlinks: true,
            supports_hardlinks: true,
            supports_unlink_while_open: true,
            supports_sparse: true,
            supports_nt_attrs: false,
            supports_streams: false,
            supports_share_modes: false,
            max_name_len: TMPFS_NAME_MAX,
        }
    }

    fn is_immutable(&self) -> bool {
        false
    }

    fn canonical_key(&self, path: &str) -> Result<String, FsError> {
        let comps = split_path(path)?;
        let mut key = String::with_capacity(comps.path.len());
        for part in comps.iter() {
            if !key.is_empty() {
                key.push('/');
            }
            key.push_str(part);
        }
        Ok(key)
    }

    fn metadata(&self, path: &str) -> Result<FsMetadata, FsError> {
        let comps = split_path(path)?;
        let st = self.state.lock();
        let ino = st.walk(&comps)?;
        st.metadata_of(ino)
    }

    fn read_dir(&self, path: &str) -> Result<Vec<FsDirEntry>, FsError> {
        let comps = split_path(path)?;
        let st = self.state.lock();
        let ino = st.walk(&comps)?;
        read_dir_locked(&st, ino)
    }

    fn read_dir_node(&self, node: u64) -> Result<Vec<FsDirEntry>, FsError> {
        read_dir_locked(&self.state.lock(), node)
    }

    fn directory_path_node(&self, mut node: u64) -> Result<String, FsError> {
        let st = self.state.lock();
        st.dir(node)?;
        // A removed directory (`rmdir` while pinned) has no path. Every
        // ancestor of a live directory is live, so checking the start suffices.
        if st.nodes.get(&node).ok_or(FsError::NotFound)?.nlink == 0 {
            return Err(FsError::NotFound);
        }
        let mut parts: Vec<&str> = Vec::new();
        let mut total = 0usize;
        while node != ROOT_NODE {
            let current = st.nodes.get(&node).ok_or(FsError::NotFound)?;
            total += current.dir_name.len() + 1;
            parts.push(current.dir_name.as_str());
            node = current.parent;
        }
        let mut out = String::with_capacity(total);
        for part in parts.iter().rev() {
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(part);
        }
        Ok(out)
    }

    fn statfs(&self) -> Result<FsStatFs, FsError> {
        let st = self.state.lock();
        let total = st.quota_bytes / TMPFS_BLOCK_SIZE;
        let used = st.used_bytes.div_ceil(TMPFS_BLOCK_SIZE);
        let free = total.saturating_sub(used);
        Ok(FsStatFs {
            fs_type_magic: TMPFS_MAGIC,
            block_size: TMPFS_BLOCK_SIZE,
            total_blocks: total,
            free_blocks: free,
            avail_blocks: free,
            total_inodes: st.max_inodes,
            free_inodes: st.max_inodes.saturating_sub(st.nodes.len() as u64),
            max_name_len: TMPFS_NAME_MAX,
            fs_name: "tmpfs",
            case_sensitive: true,
            case_preserved: true,
        })
    }

    fn open_prepare(&self, path: &str, opts: FsOpenOptions) -> Result<FsMetadata, FsError> {
        self.open_prepare_with(path, opts, FsCreateAttrs::new(0o644, 0, 0))
    }

    fn open_prepare_with(
        &self,
        path: &str,
        opts: FsOpenOptions,
        attrs: FsCreateAttrs,
    ) -> Result<FsMetadata, FsError> {
        let comps = split_path(path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = if comps.is_empty() {
            ROOT_NODE
        } else {
            let (parent, name) = st.parent_of(&comps)?;
            match st.dir(parent)?.get(name).map(|link| link.node) {
                Some(existing) => {
                    if opts.create_new {
                        return Err(FsError::AlreadyExists);
                    }
                    existing
                }
                None if opts.create => {
                    st.insert_node(parent, name, attrs, Body::File { len: 0, chunks: BTreeMap::new() }, now)?
                }
                None => return Err(FsError::NotFound),
            }
        };
        let kind = st.nodes.get(&ino).ok_or(FsError::NotFound)?.kind();
        if kind == FsNodeKind::Directory {
            if opts.create_new && comps.is_empty() {
                return Err(FsError::AlreadyExists);
            }
            // `open(dir, O_CREAT)` is EISDIR even read-only.
            if opts.write || opts.truncate || opts.create {
                return Err(FsError::IsADirectory);
            }
        } else if kind == FsNodeKind::File && opts.truncate && opts.write {
            st.truncate(ino, 0, now)?;
        }
        st.metadata_of(ino)
    }

    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        let comps = split_path(path)?;
        let st = self.state.lock();
        let ino = st.walk(&comps)?;
        st.read(ino, offset, out)
    }

    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<(usize, u64), FsError> {
        let comps = split_path(path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = st.walk(&comps)?;
        st.write(ino, offset, data, now)
    }

    fn truncate(&self, path: &str, new_len: u64) -> Result<u64, FsError> {
        let comps = split_path(path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = st.walk(&comps)?;
        st.truncate(ino, new_len, now)
    }

    fn mkdir(&self, path: &str) -> Result<(), FsError> {
        self.mkdir_with(path, FsCreateAttrs::new(0o755, 0, 0))
    }

    fn mkdir_with(&self, path: &str, attrs: FsCreateAttrs) -> Result<(), FsError> {
        self.create(path, attrs, Body::Dir(BTreeMap::new())).map(|_| ())
    }

    fn unlink(&self, path: &str) -> Result<(), FsError> {
        let comps = split_path(path)?;
        if comps.is_empty() {
            return Err(FsError::IsADirectory);
        }
        let now = self.now();
        self.state.lock().remove_entry(&comps, false, now)
    }

    fn rmdir(&self, path: &str) -> Result<(), FsError> {
        let comps = split_path(path)?;
        if comps.is_empty() {
            return Err(FsError::Busy);
        }
        let now = self.now();
        self.state.lock().remove_entry(&comps, true, now)
    }

    fn rename(
        &self,
        src: &str,
        dst: &str,
        replace_existing: bool,
        no_replace: bool,
    ) -> Result<(), FsError> {
        let src = split_path(src)?;
        let dst = split_path(dst)?;
        let now = self.now();
        self.state
            .lock()
            .rename(&src, &dst, replace_existing, no_replace, now)
    }

    fn set_times(
        &self,
        path: &str,
        atime: Option<FsTimestamp>,
        mtime: Option<FsTimestamp>,
        crtime: Option<FsTimestamp>,
    ) -> Result<(), FsError> {
        let comps = split_path(path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = st.walk(&comps)?;
        let node = st.nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
        if let Some(t) = atime {
            node.atime = t;
        }
        if let Some(t) = mtime {
            node.mtime = t;
        }
        if let Some(t) = crtime {
            node.crtime = t;
        }
        node.ctime = now;
        Ok(())
    }

    fn symlink(&self, target: &str, linkpath: &str) -> Result<(), FsError> {
        self.symlink_with(target, linkpath, FsCreateAttrs::new(0o777, 0, 0))
    }

    fn symlink_with(
        &self,
        target: &str,
        linkpath: &str,
        attrs: FsCreateAttrs,
    ) -> Result<(), FsError> {
        if target.is_empty() {
            return Err(FsError::NotFound);
        }
        if target.len() > TMPFS_SYMLINK_MAX || target.contains('\0') {
            return Err(FsError::NameTooLong);
        }
        let attrs = FsCreateAttrs::new(0o777, attrs.uid, attrs.gid);
        self.create(linkpath, attrs, Body::Symlink(String::from(target)))
            .map(|_| ())
    }

    fn readlink(&self, path: &str) -> Result<String, FsError> {
        let comps = split_path(path)?;
        let st = self.state.lock();
        let ino = st.walk(&comps)?;
        match &st.nodes.get(&ino).ok_or(FsError::NotFound)?.body {
            Body::Symlink(target) => Ok(target.clone()),
            _ => Err(FsError::InvalidInput),
        }
    }

    fn mknod_socket(&self, path: &str, attrs: FsCreateAttrs) -> Result<u64, FsError> {
        self.create(path, attrs, Body::Socket)
    }

    fn mknod_fifo(&self, path: &str, attrs: FsCreateAttrs) -> Result<(), FsError> {
        self.create(path, attrs, Body::Fifo).map(|_| ())
    }

    fn chmod(&self, path: &str, mode: u32) -> Result<(), FsError> {
        let comps = split_path(path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = st.walk(&comps)?;
        let node = st.nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
        node.mode = mode & 0o7777;
        node.ctime = now;
        Ok(())
    }

    fn chown(&self, path: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), FsError> {
        let comps = split_path(path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = st.walk(&comps)?;
        chown_locked(&mut st, ino, uid, gid, now)
    }

    fn link(&self, existing: &str, new_path: &str) -> Result<(), FsError> {
        let from = split_path(existing)?;
        let to = split_path(new_path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = st.walk(&from)?;
        link_node_locked(&mut st, ino, &to, now)
    }

    fn fallocate(
        &self,
        path: &str,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<u64, FsError> {
        let comps = split_path(path)?;
        let now = self.now();
        let mut st = self.state.lock();
        let ino = st.walk(&comps)?;
        st.fallocate(ino, offset, len, keep_size, now)
    }

    fn retain_node(&self, path: &str) -> Result<u64, FsError> {
        let comps = split_path(path)?;
        let mut st = self.state.lock();
        let ino = st.walk(&comps)?;
        let node = st.nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
        node.opens = node.opens.checked_add(1).ok_or(FsError::Busy)?;
        Ok(ino)
    }

    fn retain_node_id(&self, node: u64) -> Result<(), FsError> {
        let mut st = self.state.lock();
        let node = st.nodes.get_mut(&node).ok_or(FsError::NotFound)?;
        node.opens = node.opens.checked_add(1).ok_or(FsError::Busy)?;
        Ok(())
    }

    fn release_node(&self, node: u64) {
        let mut st = self.state.lock();
        if let Some(n) = st.nodes.get_mut(&node) {
            n.opens = n.opens.saturating_sub(1);
        }
        st.free_if_orphan(node);
    }

    fn open_unnamed(&self, dir: &str, attrs: FsCreateAttrs) -> Result<u64, FsError> {
        let comps = split_path(dir)?;
        let now = self.now();
        let mut st = self.state.lock();
        let parent = st.walk(&comps)?;
        st.dir(parent)?;
        if st.nodes.len() as u64 >= st.max_inodes {
            return Err(FsError::NoSpace);
        }
        let ino = st.next_node;
        st.next_node += 1;
        st.nodes.insert(
            ino,
            Node {
                mode: attrs.mode & 0o7777,
                uid: attrs.uid,
                gid: attrs.gid,
                nlink: 0,
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                opens: 1,
                linkable: true,
                parent: 0,
                dir_name: String::new(),
                body: Body::File {
                    len: 0,
                    chunks: BTreeMap::new(),
                },
                shared: None,
            },
        );
        Ok(ino)
    }

    fn link_node(&self, node: u64, new_path: &str) -> Result<(), FsError> {
        let to = split_path(new_path)?;
        let now = self.now();
        let mut st = self.state.lock();
        link_node_locked(&mut st, node, &to, now)
    }

    fn metadata_node(&self, node: u64) -> Result<FsMetadata, FsError> {
        self.state.lock().metadata_of(node)
    }

    fn read_node_at(&self, node: u64, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        self.state.lock().read(node, offset, out)
    }

    fn write_node_at(&self, node: u64, offset: u64, data: &[u8]) -> Result<(usize, u64), FsError> {
        let now = self.now();
        self.state.lock().write(node, offset, data, now)
    }

    fn truncate_node(&self, node: u64, new_len: u64) -> Result<u64, FsError> {
        let now = self.now();
        self.state.lock().truncate(node, new_len, now)
    }

    fn fallocate_node(
        &self,
        node: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<u64, FsError> {
        let now = self.now();
        self.state.lock().fallocate(node, offset, len, keep_size, now)
    }

    fn chmod_node(&self, node: u64, mode: u32) -> Result<(), FsError> {
        let now = self.now();
        let mut st = self.state.lock();
        let n = st.nodes.get_mut(&node).ok_or(FsError::NotFound)?;
        n.mode = mode & 0o7777;
        n.ctime = now;
        Ok(())
    }

    fn chown_node(&self, node: u64, uid: Option<u32>, gid: Option<u32>) -> Result<(), FsError> {
        let now = self.now();
        let mut st = self.state.lock();
        chown_locked(&mut st, node, uid, gid, now)
    }

    fn set_times_node(
        &self,
        node: u64,
        atime: Option<FsTimestamp>,
        mtime: Option<FsTimestamp>,
    ) -> Result<(), FsError> {
        let now = self.now();
        let mut st = self.state.lock();
        let n = st.nodes.get_mut(&node).ok_or(FsError::NotFound)?;
        if let Some(t) = atime {
            n.atime = t;
        }
        if let Some(t) = mtime {
            n.mtime = t;
        }
        n.ctime = now;
        Ok(())
    }

    fn shared_backing_node(&self, node: u64) -> Result<FsSharedBacking, FsError> {
        let factory = self.shared_frames.ok_or(FsError::Unsupported)?;
        self.state.lock().make_shared(node, factory)
    }

    fn flush(&self) -> Result<(), FsError> {
        // Memory-backed: every completed write is already as durable as the
        // filesystem gets.
        Ok(())
    }
}

/// Write into a shared-backed file. Quota is charged in whole pages for the
/// growth the write causes; a write that only partly fits is short, one that
/// cannot place a byte is `NoSpace` (the chunk path's contract).
pub(super) fn shared_write(
    node: &mut Node,
    used_bytes: &mut u64,
    quota_bytes: u64,
    offset: u64,
    data: &[u8],
    now: FsTimestamp,
) -> Result<(usize, u64), FsError> {
    let Node { body, shared, .. } = node;
    let (Body::File { len, .. }, Some(frames)) = (body, shared.as_mut()) else {
        return Err(FsError::InvalidInput);
    };
    if data.is_empty() {
        return Ok((0, *len));
    }
    offset
        .checked_add(data.len() as u64)
        .filter(|end| *end <= TMPFS_MAX_FILE_SIZE)
        .ok_or(FsError::TooBig)?;
    let cur_pages = pages(*len);
    let Some((count, new_len)) =
        tmpfs_span::shared_write_plan(*len, *used_bytes, quota_bytes, offset, data.len())
    else {
        return Err(FsError::NoSpace);
    };
    let old_len = *len;
    if new_len > old_len {
        frames.set_len(new_len)?;
    }
    let written = match frames.write_at(offset, &data[..count]) {
        Ok(written) => written,
        Err(err) => {
            if new_len > old_len {
                // A failed write must not leave the file longer. Nothing maps
                // the extension yet, so the shrink back cannot be refused; if
                // it somehow is, the frames merely stay longer than the file.
                let _ = frames.set_len(old_len);
            }
            return Err(err);
        }
    };
    // A short frame write must not leave the file longer than the bytes that
    // landed: the unwritten tail of the extension would read back as zeros.
    let new_len = match tmpfs_span::short_write_landed(old_len, new_len, offset, written) {
        Some(landed) if frames.set_len(landed).is_ok() => landed,
        _ => new_len,
    };
    if new_len > old_len {
        *used_bytes += (pages(new_len) - cur_pages) * CHUNK as u64;
        *len = new_len;
    }
    node.touch_modify(now);
    let Body::File { len, .. } = &node.body else {
        return Err(FsError::InvalidInput);
    };
    Ok((written, *len))
}

/// `ftruncate` of a shared-backed file. The frames are resized first: a
/// refused shrink (`Busy`: still mapped) changes neither length nor quota.
pub(super) fn shared_truncate(
    node: &mut Node,
    used_bytes: &mut u64,
    quota_bytes: u64,
    new_len: u64,
    now: FsTimestamp,
) -> Result<u64, FsError> {
    if new_len > TMPFS_MAX_FILE_SIZE {
        return Err(FsError::TooBig);
    }
    let Node { body, shared, .. } = node;
    let (Body::File { len, .. }, Some(frames)) = (body, shared.as_mut()) else {
        return Err(FsError::InvalidInput);
    };
    let (old_pages, new_pages) = (pages(*len), pages(new_len));
    if new_pages > old_pages
        && used_bytes.saturating_add((new_pages - old_pages) * CHUNK as u64) > quota_bytes
    {
        return Err(FsError::NoSpace);
    }
    frames.set_len(new_len)?;
    if new_pages >= old_pages {
        *used_bytes += (new_pages - old_pages) * CHUNK as u64;
    } else {
        *used_bytes = used_bytes.saturating_sub((old_pages - new_pages) * CHUNK as u64);
    }
    *len = new_len;
    node.touch_modify(now);
    Ok(new_len)
}

/// `fallocate` of a shared-backed file. Pages exist exactly up to EOF, so
/// extending the size allocates; `KEEP_SIZE` past EOF would need allocation
/// the frames cannot represent and is refused rather than faked.
pub(super) fn shared_fallocate(
    node: &mut Node,
    used_bytes: &mut u64,
    quota_bytes: u64,
    end: u64,
    keep_size: bool,
    now: FsTimestamp,
) -> Result<u64, FsError> {
    let cur = match &node.body {
        Body::File { len, .. } => *len,
        _ => return Err(FsError::InvalidInput),
    };
    if end <= cur {
        return Ok(cur);
    }
    if keep_size {
        return Err(FsError::Unsupported);
    }
    shared_truncate(node, used_bytes, quota_bytes, end, now)
}

/// `chown(2)` on one inode. Like Linux, a successful change by anyone clears
/// `S_ISUID` and, when the group-execute bit is set, `S_ISGID` on a
/// non-directory (`setattr_should_drop_suidgid`).
fn chown_locked(
    st: &mut State,
    ino: u64,
    uid: Option<u32>,
    gid: Option<u32>,
    now: FsTimestamp,
) -> Result<(), FsError> {
    let node = st.nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
    if uid.is_none() && gid.is_none() {
        return Ok(());
    }
    if let Some(uid) = uid {
        node.uid = uid;
    }
    if let Some(gid) = gid {
        node.gid = gid;
    }
    if !matches!(node.body, Body::Dir(_)) {
        node.mode &= !0o4000;
        if node.mode & 0o010 != 0 {
            node.mode &= !0o2000;
        }
    }
    node.ctime = now;
    Ok(())
}

fn link_node_locked(
    st: &mut State,
    ino: u64,
    to: &PathComponents<'_>,
    now: FsTimestamp,
) -> Result<(), FsError> {
    let (parent, name) = st.parent_of(to)?;
    match st.nodes.get(&ino).ok_or(FsError::NotFound)?.body {
        // Hard links to directories are not allowed (EPERM).
        Body::Dir(_) => return Err(FsError::PermissionDenied),
        _ => {}
    }
    if st.dir(parent)?.contains_key(name) {
        return Err(FsError::AlreadyExists);
    }
    let cookie = st.next_dir_cookie()?;
    let node = st.nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
    // A nameless inode may only receive its first name when it is an
    // `O_TMPFILE`; an ordinary file unlinked while open is gone (`ENOENT`).
    if node.nlink == 0 && !node.linkable {
        return Err(FsError::NotFound);
    }
    node.nlink = node.nlink.checked_add(1).ok_or(FsError::TooBig)?;
    node.linkable = false;
    node.ctime = now;
    st.dir_mut(parent)?.insert(String::from(name), DirLink { node: ino, cookie });
    st.nodes.get_mut(&parent).ok_or(FsError::NotFound)?.touch_modify(now);
    Ok(())
}
