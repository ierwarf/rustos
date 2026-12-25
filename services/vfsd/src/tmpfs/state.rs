//! Memory-backed `TmpFs` submodule: inode state, quota accounting, and sparse chunk I/O.
//!
//! - **Owner:** `vfsd` owns every `TmpFs` instance and its quota/inode state.
//! - **Boundary:** Relative paths, names, offsets, lengths, and `SharedFrames`
//!   handles from callers are untrusted and checked before mutation.
//! - **Lifecycle:** Nodes live from creation until `nlink == 0` and the last
//!   pin drops; nothing survives a `vfsd` restart.
//! - **Concurrency:** One `spin::Mutex<State>` serializes all node mutations;
//!   no method calls out while holding the lock.
//! - **Failure:** Exhaustion returns `FsError::NoSpace`; invalid paths or
//!   unbacked shrunken shared extents fail closed without corrupting state.
//! - **Forbidden:** Following symlinks, reusing node IDs, exceeding quotas, or
//!   exposing stale bytes after shrink-then-grow.
//! - **Evidence:** `tmpfs::tests` host unit suite and `kfs_tmpfs_span` proof.

use alloc::collections::btree_map::Entry;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use storage_core::fs::{
    FsCreateAttrs, FsDirEntry, FsError, FsMetadata, FsNodeKind, FsSharedBacking, FsTimestamp,
};

use super::volume::{shared_fallocate, shared_truncate, shared_write};
use super::{
    check_name, pages, Body, DirLink, Node, PathComponents, SharedFramesFactory, State, CHUNK,
    ROOT_NODE, TMPFS_BLOCK_SIZE, TMPFS_MAX_FILE_SIZE, TMPFS_SYMLINK_MAX, BOGO_DIRENT_SIZE,
};
use crate::tmpfs_span;

pub(super) fn read_dir_locked(st: &State, ino: u64) -> Result<Vec<FsDirEntry>, FsError> {
    let entries = st.dir(ino)?;
    let mut out = Vec::with_capacity(entries.len());
    for (name, link) in entries {
        let meta = st.metadata_of(link.node)?;
        out.push(FsDirEntry {
            cookie: link.cookie,
            name: name.clone(), node_id: link.node, kind: meta.kind,
            len: if meta.kind == FsNodeKind::Directory { 0 } else { meta.len },
            dos_attrs: 0,
        });
    }
    out.sort_unstable_by_key(|entry| entry.cookie);
    Ok(out)
}

impl Node {
    pub(super) fn kind(&self) -> FsNodeKind {
        match self.body {
            Body::Dir(_) => FsNodeKind::Directory,
            Body::File { .. } => FsNodeKind::File,
            Body::Symlink(_) => FsNodeKind::Symlink,
            Body::Socket => FsNodeKind::Socket,
            Body::Fifo => FsNodeKind::Fifo,
        }
    }

    /// Bytes this node charges against the quota.
    pub(super) fn charged_bytes(&self) -> u64 {
        match &self.body {
            Body::File { len, .. } if self.shared.is_some() => pages(*len) * CHUNK as u64,
            Body::File { chunks, .. } => chunks.len() as u64 * CHUNK as u64,
            Body::Symlink(target) => target.len() as u64,
            _ => 0,
        }
    }

    pub(super) fn touch_modify(&mut self, now: FsTimestamp) {
        self.mtime = now;
        self.ctime = now;
    }
}

impl State {
    pub(super) fn next_dir_cookie(&mut self) -> Result<u64, FsError> {
        let cookie = self.next_dir_cookie;
        if cookie >= crate::directory::FILE_COOKIE_BASE {
            return Err(FsError::NoSpace);
        }
        self.next_dir_cookie += 1;
        Ok(cookie)
    }

    pub(super) fn dir(&self, ino: u64) -> Result<&BTreeMap<String, DirLink>, FsError> {
        match &self.nodes.get(&ino).ok_or(FsError::NotFound)?.body {
            Body::Dir(entries) => Ok(entries),
            _ => Err(FsError::NotADirectory),
        }
    }

    pub(super) fn dir_mut(&mut self, ino: u64) -> Result<&mut BTreeMap<String, DirLink>, FsError> {
        match &mut self.nodes.get_mut(&ino).ok_or(FsError::NotFound)?.body {
            Body::Dir(entries) => Ok(entries),
            _ => Err(FsError::NotADirectory),
        }
    }

    /// Resolves `comps` without following symlinks (a symlink in a non-final
    /// position is `NotADirectory`; the caller resolves links beforehand).
    pub(super) fn walk(&self, comps: &PathComponents<'_>) -> Result<u64, FsError> {
        let mut cur = ROOT_NODE;
        for name in comps.iter() {
            cur = self.dir(cur)?.get(name).ok_or(FsError::NotFound)?.node;
        }
        Ok(cur)
    }

    /// Splits off the final component: `(parent_dir_node, name)`.
    pub(super) fn parent_of<'a>(&self, comps: &PathComponents<'a>) -> Result<(u64, &'a str), FsError> {
        if comps.is_empty() {
            return Err(FsError::InvalidInput);
        }
        let (dirs, name) = comps.path.rsplit_once('/').unwrap_or(("", comps.path));
        let parent = self.walk(&PathComponents { path: dirs })?;
        self.dir(parent)?;
        Ok((parent, name))
    }

    pub(super) fn metadata_of(&self, ino: u64) -> Result<FsMetadata, FsError> {
        let node = self.nodes.get(&ino).ok_or(FsError::NotFound)?;
        let (len, allocation) = match &node.body {
            Body::Dir(entries) => (entries.len() as u64 * BOGO_DIRENT_SIZE, 0),
            Body::File { len, .. } if node.shared.is_some() => (*len, pages(*len) * CHUNK as u64),
            Body::File { len, chunks } => (*len, chunks.len() as u64 * CHUNK as u64),
            Body::Symlink(target) => (target.len() as u64, 0),
            Body::Socket | Body::Fifo => (0, 0),
        };
        Ok(FsMetadata {
            node_id: ino,
            kind: node.kind(),
            len,
            allocation_size: allocation,
            nlink: node.nlink,
            mode: node.mode,
            uid: node.uid,
            gid: node.gid,
            dos_attrs: 0,
            atime: node.atime,
            mtime: node.mtime,
            ctime: node.ctime,
            crtime: node.crtime,
        })
    }

    pub(super) fn charge(&mut self, bytes: u64) -> Result<(), FsError> {
        let total = self.used_bytes.checked_add(bytes).ok_or(FsError::NoSpace)?;
        if total > self.quota_bytes {
            return Err(FsError::NoSpace);
        }
        self.used_bytes = total;
        Ok(())
    }

    pub(super) fn credit(&mut self, bytes: u64) {
        self.used_bytes = self.used_bytes.saturating_sub(bytes);
    }

    pub(super) fn insert_node(
        &mut self,
        parent: u64,
        name: &str,
        attrs: FsCreateAttrs,
        body: Body,
        now: FsTimestamp,
    ) -> Result<u64, FsError> {
        if self.dir(parent)?.contains_key(name) {
            return Err(FsError::AlreadyExists);
        }
        if self.nodes.len() as u64 >= self.max_inodes {
            return Err(FsError::NoSpace);
        }
        let is_dir = matches!(body, Body::Dir(_));
        let cookie = self.next_dir_cookie()?;
        if let Body::Symlink(target) = &body {
            // Cookie exhaustion must not leak a symlink's quota charge.
            self.charge(target.len() as u64)?;
        }
        let ino = self.next_node;
        self.next_node += 1;
        self.nodes.insert(
            ino,
            Node {
                mode: attrs.mode & 0o7777,
                uid: attrs.uid,
                gid: attrs.gid,
                nlink: if is_dir { 2 } else { 1 },
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
                opens: 0,
                linkable: false,
                parent: if is_dir { parent } else { 0 },
                dir_name: if is_dir { String::from(name) } else { String::new() },
                body,
                shared: None,
            },
        );
        self.dir_mut(parent)?.insert(String::from(name), DirLink { node: ino, cookie });
        let p = self.nodes.get_mut(&parent).ok_or(FsError::NotFound)?;
        if is_dir {
            p.nlink = p.nlink.saturating_add(1);
        }
        p.touch_modify(now);
        Ok(ino)
    }

    /// Frees `ino` when it has no name and no open description.
    pub(super) fn free_if_orphan(&mut self, ino: u64) {
        let orphan = self
            .nodes
            .get(&ino)
            .is_some_and(|n| n.nlink == 0 && n.opens == 0);
        if orphan {
            if let Some(node) = self.nodes.remove(&ino) {
                self.credit(node.charged_bytes());
            }
        }
    }

    pub(super) fn is_descendant_or_self(&self, mut ino: u64, ancestor: u64) -> bool {
        loop {
            if ino == ancestor {
                return true;
            }
            if ino == ROOT_NODE {
                return false;
            }
            match self.nodes.get(&ino) {
                Some(node) => ino = node.parent,
                None => return false,
            }
        }
    }

    pub(super) fn read(&self, ino: u64, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        let node = self.nodes.get(&ino).ok_or(FsError::NotFound)?;
        if let Some(shared) = node.shared.as_ref() {
            let Body::File { len, .. } = &node.body else {
                return Err(FsError::InvalidInput);
            };
            if offset >= *len {
                return Ok(0);
            }
            let count = tmpfs_span::read_count(*len, offset, out.len());
            return shared.read_at(offset, &mut out[..count]);
        }
        let (len, chunks) = match &node.body {
            Body::File { len, chunks } => (*len, chunks),
            Body::Dir(_) => return Err(FsError::IsADirectory),
            _ => return Err(FsError::InvalidInput),
        };
        if offset >= len {
            return Ok(0);
        }
        let count = tmpfs_span::read_count(len, offset, out.len());
        if count == 0 {
            return Ok(0);
        }
        let end = offset + count as u64;
        let mut done = 0usize;
        // Visit only allocated pages in the requested range. Missing runs are
        // zeroed together, while dense runs advance one B-tree iterator rather
        // than repeating a root-to-leaf lookup for every page.
        for (&idx, chunk) in chunks.range(offset / CHUNK as u64..=(end - 1) / CHUNK as u64) {
            let page_start = idx * CHUNK as u64;
            let copy_start = page_start.max(offset);
            let copy_end = (page_start + CHUNK as u64).min(end);
            let out_start = (copy_start - offset) as usize;
            let out_end = (copy_end - offset) as usize;
            let within = (copy_start - page_start) as usize;
            out[done..out_start].fill(0);
            out[out_start..out_end].copy_from_slice(&chunk[within..within + out_end - out_start]);
            done = out_end;
        }
        out[done..count].fill(0);
        Ok(count)
    }

    pub(super) fn write(
        &mut self,
        ino: u64,
        offset: u64,
        data: &[u8],
        now: FsTimestamp,
    ) -> Result<(usize, u64), FsError> {
        let State {
            nodes,
            used_bytes,
            quota_bytes,
            ..
        } = self;
        let node = nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
        if node.shared.is_some() {
            return shared_write(node, used_bytes, *quota_bytes, offset, data, now);
        }
        let (len, chunks) = match &mut node.body {
            Body::File { len, chunks } => (len, chunks),
            Body::Dir(_) => return Err(FsError::IsADirectory),
            _ => return Err(FsError::InvalidInput),
        };
        if data.is_empty() {
            return Ok((0, *len));
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|end| *end <= TMPFS_MAX_FILE_SIZE)
            .ok_or(FsError::TooBig)?;
        let mut done = 0usize;
        while done < data.len() {
            let tmpfs_span::PageStep { idx, within, n } =
                tmpfs_span::page_step(offset + done as u64, data.len() - done);
            match chunks.entry(idx) {
                Entry::Occupied(slot) => {
                    slot.into_mut()[within..within + n].copy_from_slice(&data[done..done + n]);
                }
                Entry::Vacant(slot) => {
                    if used_bytes.saturating_add(CHUNK as u64) > *quota_bytes {
                        break;
                    }
                    *used_bytes += CHUNK as u64;
                    let chunk = if within == 0 && n == CHUNK {
                        // All bytes are supplied: do not zero a page that is
                        // immediately overwritten by the incoming data.
                        data[done..done + n].to_vec().into_boxed_slice()
                    } else {
                        let mut chunk = vec![0u8; CHUNK].into_boxed_slice();
                        chunk[within..within + n].copy_from_slice(&data[done..done + n]);
                        chunk
                    };
                    slot.insert(chunk);
                }
            }
            done += n;
        }
        if done == 0 {
            return Err(FsError::NoSpace);
        }
        let written_end = (offset + done as u64).min(end);
        if written_end > *len {
            *len = written_end;
        }
        let new_len = *len;
        node.touch_modify(now);
        Ok((done, new_len))
    }

    pub(super) fn truncate(&mut self, ino: u64, new_len: u64, now: FsTimestamp) -> Result<u64, FsError> {
        if new_len > TMPFS_MAX_FILE_SIZE {
            return Err(FsError::TooBig);
        }
        let mut freed = 0u64;
        {
            let node = self.nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
            if node.shared.is_some() {
                let State { nodes, used_bytes, quota_bytes, .. } = self;
                let node = nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
                return shared_truncate(node, used_bytes, *quota_bytes, new_len, now);
            }
            let (len, chunks) = match &mut node.body {
                Body::File { len, chunks } => (len, chunks),
                Body::Dir(_) => return Err(FsError::IsADirectory),
                _ => return Err(FsError::InvalidInput),
            };
            if new_len <= *len {
                // A same-size truncate also discards KEEP_SIZE allocations
                // beyond EOF, even when the file has never contained data.
                // Chunks wholly past the new end go away; the tail of the
                // chunk holding the new end is zeroed so a later growth reads
                // zeros, not the truncated bytes.
                let first_dead = new_len.div_ceil(CHUNK as u64);
                freed = chunks.split_off(&first_dead).len() as u64 * CHUNK as u64;
                let tail = (new_len % CHUNK as u64) as usize;
                if tail != 0 {
                    if let Some(chunk) = chunks.get_mut(&(new_len / CHUNK as u64)) {
                        chunk[tail..].fill(0);
                    }
                }
            }
            *len = new_len;
            node.touch_modify(now);
        }
        self.credit(freed);
        Ok(new_len)
    }

    /// Moves a regular file's chunks into a fresh frame object (idempotent).
    /// Nothing changes on failure: the factory result is dropped and the
    /// chunk map and quota charge stay as they were.
    pub(super) fn make_shared(
        &mut self,
        ino: u64,
        factory: SharedFramesFactory,
    ) -> Result<FsSharedBacking, FsError> {
        let State { nodes, used_bytes, quota_bytes, .. } = self;
        let node = nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
        let Node { body, shared, .. } = node;
        let (len, chunks) = match body {
            Body::File { len, chunks } => (len, chunks),
            Body::Dir(_) => return Err(FsError::IsADirectory),
            _ => return Err(FsError::InvalidInput),
        };
        if let Some(frames) = shared.as_ref() {
            let (token, object) = frames.identity();
            return Ok(FsSharedBacking { token, object, len: *len });
        }
        let old_charge = chunks.len() as u64 * CHUNK as u64;
        let new_charge = pages(*len) * CHUNK as u64;
        if new_charge > old_charge && used_bytes.saturating_add(new_charge - old_charge) > *quota_bytes {
            return Err(FsError::NoSpace);
        }
        let mut frames = factory(*len)?;
        for (idx, chunk) in chunks.iter() {
            let start = idx * CHUNK as u64;
            if start >= *len {
                continue;
            }
            let n = ((*len - start).min(CHUNK as u64)) as usize;
            if frames.write_at(start, &chunk[..n])? != n {
                return Err(FsError::Io(storage_core::StorageError::DeviceFault));
            }
        }
        let (token, object) = frames.identity();
        *used_bytes = used_bytes.saturating_sub(old_charge) + new_charge;
        chunks.clear();
        *shared = Some(frames);
        Ok(FsSharedBacking { token, object, len: *len })
    }

    pub(super) fn fallocate(
        &mut self,
        ino: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
        now: FsTimestamp,
    ) -> Result<u64, FsError> {
        if len == 0 {
            return Err(FsError::InvalidInput);
        }
        let end = offset
            .checked_add(len)
            .filter(|end| *end <= TMPFS_MAX_FILE_SIZE)
            .ok_or(FsError::TooBig)?;
        if self.nodes.get(&ino).is_some_and(|n| n.shared.is_some()) {
            let State { nodes, used_bytes, quota_bytes, .. } = self;
            let node = nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
            return shared_fallocate(node, used_bytes, *quota_bytes, end, keep_size, now);
        }
        let (first, last) = tmpfs_span::fallocate_pages(offset, end);
        let missing = {
            let node = self.nodes.get(&ino).ok_or(FsError::NotFound)?;
            let chunks = match &node.body {
                Body::File { chunks, .. } => chunks,
                Body::Dir(_) => return Err(FsError::IsADirectory),
                _ => return Err(FsError::InvalidInput),
            };
            (last - first + 1) - chunks.range(first..=last).count() as u64
        };
        let cost = missing.checked_mul(CHUNK as u64).ok_or(FsError::NoSpace)?;
        self.charge(cost)?;
        let node = self.nodes.get_mut(&ino).ok_or(FsError::NotFound)?;
        let Body::File { len: flen, chunks } = &mut node.body else {
            return Err(FsError::InvalidInput);
        };
        if missing != 0 {
            for idx in first..=last {
                chunks
                    .entry(idx)
                    .or_insert_with(|| vec![0u8; CHUNK].into_boxed_slice());
            }
        }
        if !keep_size && end > *flen {
            *flen = end;
        }
        let out = *flen;
        node.touch_modify(now);
        Ok(out)
    }

    pub(super) fn remove_entry(&mut self, path: &PathComponents<'_>, want_dir: bool, now: FsTimestamp) -> Result<(), FsError> {
        let (parent, name) = self.parent_of(path)?;
        let child = self.dir(parent)?.get(name).ok_or(FsError::NotFound)?.node;
        let is_dir = matches!(self.nodes.get(&child).ok_or(FsError::NotFound)?.body, Body::Dir(_));
        if want_dir {
            if !is_dir {
                return Err(FsError::NotADirectory);
            }
            if !self.dir(child)?.is_empty() {
                return Err(FsError::DirectoryNotEmpty);
            }
        } else if is_dir {
            return Err(FsError::IsADirectory);
        }
        self.dir_mut(parent)?.remove(name);
        {
            let p = self.nodes.get_mut(&parent).ok_or(FsError::NotFound)?;
            if is_dir {
                p.nlink = p.nlink.saturating_sub(1);
            }
            p.touch_modify(now);
        }
        let node = self.nodes.get_mut(&child).ok_or(FsError::NotFound)?;
        node.nlink = if is_dir { 0 } else { node.nlink.saturating_sub(1) };
        node.ctime = now;
        self.free_if_orphan(child);
        Ok(())
    }

    pub(super) fn rename(
        &mut self,
        src: &PathComponents<'_>,
        dst: &PathComponents<'_>,
        replace_existing: bool,
        no_replace: bool,
        now: FsTimestamp,
    ) -> Result<(), FsError> {
        if src.is_empty() || dst.is_empty() {
            return Err(FsError::Busy);
        }
        let (sp, sname) = self.parent_of(src)?;
        let source = *self.dir(sp)?.get(sname).ok_or(FsError::NotFound)?;
        let sino = source.node;
        let (dp, dname) = self.parent_of(dst)?;
        let src_is_dir = matches!(self.nodes.get(&sino).ok_or(FsError::NotFound)?.body, Body::Dir(_));
        if src_is_dir && self.is_descendant_or_self(dp, sino) {
            // Moving a directory below itself would detach it from the tree.
            return Err(FsError::InvalidInput);
        }
        let existing = self.dir(dp)?.get(dname).map(|link| link.node);
        if let Some(dino) = existing {
            if dino == sino {
                // Same node (same path, or two hard links): POSIX no-op.
                return if no_replace { Err(FsError::AlreadyExists) } else { Ok(()) };
            }
            if no_replace || !replace_existing {
                return Err(FsError::AlreadyExists);
            }
            let dst_is_dir = matches!(
                self.nodes.get(&dino).ok_or(FsError::NotFound)?.body,
                Body::Dir(_)
            );
            match (src_is_dir, dst_is_dir) {
                (true, false) => return Err(FsError::NotADirectory),
                (false, true) => return Err(FsError::IsADirectory),
                (true, true) if !self.dir(dino)?.is_empty() => {
                    return Err(FsError::DirectoryNotEmpty)
                }
                _ => {}
            }
        }
        // Keep the position for same-directory renames. A cross-directory
        // move is a new entry in the destination's enumeration order.
        let cookie = if sp == dp { source.cookie } else { self.next_dir_cookie()? };
        if let Some(dino) = existing {
            let dst_is_dir = matches!(self.nodes[&dino].body, Body::Dir(_));
            self.dir_mut(dp)?.remove(dname);
            if dst_is_dir {
                let p = self.nodes.get_mut(&dp).ok_or(FsError::NotFound)?;
                p.nlink = p.nlink.saturating_sub(1);
            }
            let node = self.nodes.get_mut(&dino).ok_or(FsError::NotFound)?;
            node.nlink = if dst_is_dir { 0 } else { node.nlink.saturating_sub(1) };
            node.ctime = now;
        }
        self.dir_mut(sp)?.remove(sname);
        self.dir_mut(dp)?.insert(String::from(dname), DirLink { node: sino, cookie });
        if src_is_dir && sp != dp {
            let s = self.nodes.get_mut(&sp).ok_or(FsError::NotFound)?;
            s.nlink = s.nlink.saturating_sub(1);
            let d = self.nodes.get_mut(&dp).ok_or(FsError::NotFound)?;
            d.nlink = d.nlink.saturating_add(1);
            self.nodes.get_mut(&sino).ok_or(FsError::NotFound)?.parent = dp;
        }
        if src_is_dir && (sp != dp || sname != dname) {
            self.nodes.get_mut(&sino).ok_or(FsError::NotFound)?.dir_name = String::from(dname);
        }
        for dir in [sp, dp] {
            self.nodes.get_mut(&dir).ok_or(FsError::NotFound)?.touch_modify(now);
        }
        self.nodes.get_mut(&sino).ok_or(FsError::NotFound)?.ctime = now;
        if let Some(dino) = existing {
            self.free_if_orphan(dino);
        }
        Ok(())
    }
}
