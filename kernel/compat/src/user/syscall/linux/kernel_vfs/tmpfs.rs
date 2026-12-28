//! Bounded in-memory POSIX `TmpFs` for `/tmp`, `/dev/shm`, and `/run`.
//!
//! Files start in sparse 4 KiB chunks for minimal overhead on small IPC /
//! metadata operations and promote cleanly to `MemfdHandle` on `MAP_SHARED` so
//! mapped memory and `read`/`write`/`ftruncate` stay coherent without holding
//! filesystem locks across frame allocation or TLB shootdowns.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use kernel_ps::api::SleepLock;
use nucleus_core::util::lockdep::LockClass;

use super::super::{
    linux_abi, multitask, LINUX_EACCES, LINUX_EINVAL, LINUX_ENOENT, LINUX_ENOMEM, LINUX_EPERM,
};
use super::types::{
    check_errno_exist, check_errno_isdir, check_errno_nospc, check_errno_notdir,
    check_errno_notempty, VfsIdentity, VfsMeta, VfsNodeKind, VfsStatFs,
    VfsTimestamp, LINUX_EMLINK, LINUX_ENODEV, NAME_MAX_BYTES, S_ISGID, S_ISUID, TMPFS_MAGIC, W_OK,
    X_OK,
};
const LINUX_ENOEXEC: i64 = 8;
const LINUX_EOVERFLOW_EXEC: i64 = 75;

pub const TMPFS_BLOCK_SIZE: u64 = 4096;
pub const TMP_QUOTA_BYTES: u64 = 128 * 1024 * 1024;
pub const TMP_MAX_INODES: u64 = 8192;
pub const DEV_SHM_QUOTA_BYTES: u64 = 256 * 1024 * 1024;
pub const DEV_SHM_MAX_INODES: u64 = 4096;
pub const RUN_QUOTA_BYTES: u64 = 16 * 1024 * 1024;
pub const RUN_MAX_INODES: u64 = 2048;

const ROOT_INO: u64 = 1;
const CHUNK_SIZE: usize = 4096;
/// Staging buffer for promoting a chunked file to a shared memfd.
const MEMFD_PROMOTE_STAGE_BYTES: usize = 64 * CHUNK_SIZE;

enum FileStorage {
    Chunks {
        len: u64,
        chunks: BTreeMap<u64, Box<[u8; CHUNK_SIZE]>>,
    },
    Memfd {
        handle: multitask::MemfdHandle,
        reserved_bytes: u64,
    },
}

enum TmpNodePayload {
    Regular(FileStorage),
    Directory(TmpDirChildren),
    Symlink(String),
    Special,
}

/// Namespace lookups are by name; directory reads resume by name-entry cookie.
/// A hard link owns a distinct cookie; deleting a name never renumbers another.
/// Both indexes are mutated together under the same TmpFs state lock.
struct TmpDirChildren {
    names: BTreeMap<Arc<str>, (u64, u64)>, // inode, cookie
    // Inode number and kind are immutable, so rendering the emitted entries
    // does not need an extra lookup into the mount-wide inode tree.
    cookies: BTreeMap<u64, (Arc<str>, u64, VfsNodeKind)>,
    next_cookie: u64,
}

impl TmpDirChildren {
    fn new() -> Self {
        Self {
            names: BTreeMap::new(),
            cookies: BTreeMap::new(),
            next_cookie: 2, // 0/1 are . and ..
        }
    }

    fn get(&self, name: &str) -> Option<&u64> {
        self.names.get(name).map(|(ino, _)| ino)
    }

    fn contains_key(&self, name: &str) -> bool {
        self.names.contains_key(name)
    }

    fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    fn values(&self) -> impl Iterator<Item = &u64> {
        self.names.values().map(|(ino, _)| ino)
    }

    fn check_new_cookie(&self) -> Result<(), i64> {
        // The continuation past the last emitted record must fit in d_off.
        if self.next_cookie >= i64::MAX as u64 {
            return Err(super::LINUX_EOVERFLOW);
        }
        Ok(())
    }

    fn insert_checked(&mut self, name: &str, ino: u64, kind: VfsNodeKind) {
        // An exchange or a replacement keeps the slot of the destination name.
        if let Some((slot, cookie)) = self.names.get_mut(name) {
            *slot = ino;
            let cookie = *cookie;
            if let Some(record) = self.cookies.get_mut(&cookie) {
                record.1 = ino;
                record.2 = kind;
            } else {
                debug_assert!(false, "name and cookie indexes agree");
                self.cookies.insert(cookie, (Arc::from(name), ino, kind));
            }
            return;
        }
        let cookie = self.next_cookie;
        // New slots are preflighted before any inode or namespace mutation.
        debug_assert!(cookie < i64::MAX as u64);
        self.next_cookie += 1;
        let name: Arc<str> = Arc::from(name);
        self.names.insert(name.clone(), (ino, cookie));
        self.cookies.insert(cookie, (name, ino, kind));
    }

    fn remove(&mut self, name: &str) {
        if let Some((_, cookie)) = self.names.remove(name) {
            self.cookies.remove(&cookie);
        }
    }
}

struct TmpInode {
    ino: u64,
    kind: VfsNodeKind,
    mode: u32,
    nlink: u64,
    open_refs: u64,
    uid: u32,
    gid: u32,
    atime: VfsTimestamp,
    mtime: VfsTimestamp,
    ctime: VfsTimestamp,
    payload: TmpNodePayload,
}

impl TmpInode {
    fn size(&self) -> u64 {
        match &self.payload {
            TmpNodePayload::Regular(FileStorage::Chunks { len, .. }) => *len,
            TmpNodePayload::Regular(FileStorage::Memfd { handle, .. }) => handle.len() as u64,
            TmpNodePayload::Symlink(target) => target.len() as u64,
            TmpNodePayload::Directory(_) | TmpNodePayload::Special => 0,
        }
    }

    fn blocks(&self) -> i64 {
        match &self.payload {
            TmpNodePayload::Regular(FileStorage::Chunks { chunks, .. }) => {
                ((chunks.len() as u64) * (CHUNK_SIZE as u64) / 512) as i64
            }
            TmpNodePayload::Regular(FileStorage::Memfd { handle, .. }) => {
                (handle.len() as u64).div_ceil(512).min(i64::MAX as u64) as i64
            }
            _ => 0,
        }
    }

    fn meta(&self, mount_id: u64) -> VfsMeta {
        let size = self.size();
        VfsMeta {
            ino: self.ino,
            kind: self.kind,
            mode: self.mode & 0o7777,
            nlink: self.nlink,
            uid: self.uid,
            gid: self.gid,
            size,
            blksize: TMPFS_BLOCK_SIZE as i64,
            blocks: self.blocks(),
            rdev: 0,
            atime: self.atime,
            mtime: self.mtime,
            ctime: self.ctime,
            dev_major: 0,
            dev_minor: mount_id as u32,
        }
    }
}

/// Compact open-addressed inode table (`8 B` per bucket vs `152 B` per
/// `BTreeMap` entry) with backward-shift deletion so tombstones never build up.
struct InodeMap {
    slots: Vec<Option<Box<TmpInode>>>,
    len: usize,
}

impl InodeMap {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            len: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn bucket(ino: u64, mask: usize) -> usize {
        (ino.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as usize & mask
    }

    fn grow(&mut self) {
        let new_cap = if self.slots.is_empty() {
            64
        } else {
            self.slots.len() * 2
        };
        let mask = new_cap - 1;
        let mut next: Vec<Option<Box<TmpInode>>> = (0..new_cap).map(|_| None).collect();
        for node in self.slots.drain(..).flatten() {
            let mut idx = Self::bucket(node.ino, mask);
            while next[idx].is_some() {
                idx = (idx + 1) & mask;
            }
            next[idx] = Some(node);
        }
        self.slots = next;
    }

    fn find_slot(&self, ino: u64) -> Option<usize> {
        if self.slots.is_empty() {
            return None;
        }
        let mask = self.slots.len() - 1;
        let mut idx = Self::bucket(ino, mask);
        loop {
            match self.slots[idx].as_deref() {
                Some(node) if node.ino == ino => return Some(idx),
                Some(_) => idx = (idx + 1) & mask,
                None => return None,
            }
        }
    }

    fn get(&self, ino: &u64) -> Option<&TmpInode> {
        let idx = self.find_slot(*ino)?;
        self.slots[idx].as_deref()
    }

    fn get_mut(&mut self, ino: &u64) -> Option<&mut TmpInode> {
        let idx = self.find_slot(*ino)?;
        self.slots[idx].as_deref_mut()
    }

    fn insert(&mut self, ino: u64, node: TmpInode) -> Option<TmpInode> {
        debug_assert_eq!(node.ino, ino);
        if (self.len + 1) * 4 > self.slots.len() * 3 {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut idx = Self::bucket(ino, mask);
        loop {
            match self.slots[idx].as_mut() {
                Some(existing) if existing.ino == ino => {
                    return Some(core::mem::replace(existing.as_mut(), node));
                }
                Some(_) => idx = (idx + 1) & mask,
                None => {
                    self.slots[idx] = Some(Box::new(node));
                    self.len += 1;
                    return None;
                }
            }
        }
    }

    fn remove(&mut self, ino: &u64) -> Option<TmpInode> {
        let mut hole = self.find_slot(*ino)?;
        let removed = self.slots[hole].take().map(|node| *node)?;
        self.len -= 1;
        let mask = self.slots.len() - 1;
        let mut cursor = (hole + 1) & mask;
        while let Some(node) = self.slots[cursor].as_deref() {
            let home = Self::bucket(node.ino, mask);
            let dist_cursor = cursor.wrapping_sub(home) & mask;
            let dist_hole = hole.wrapping_sub(home) & mask;
            if dist_hole < dist_cursor {
                self.slots[hole] = self.slots[cursor].take();
                hole = cursor;
            }
            cursor = (cursor + 1) & mask;
        }
        Some(removed)
    }
}

impl core::ops::Index<&u64> for InodeMap {
    type Output = TmpInode;

    fn index(&self, ino: &u64) -> &Self::Output {
        self.get(ino).expect("tmpfs inode missing")
    }
}

struct TmpFsState {
    next_ino: u64,
    used_bytes: u64,
    inodes: InodeMap,
}

pub struct TmpFs {
    mount_id: u64,
    mount_point: &'static str,
    quota_bytes: u64,
    max_inodes: u64,
    /// Sleepable because `ensure_shared_memfd` and `snapshot_exec_memfd`
    /// acquire `MemfdReconcile` while keeping inode promotion/snapshot atomic.
    state: SleepLock<TmpFsState, { LockClass::CompatKernelVfsTmpfs as u8 }>,
}

impl core::fmt::Debug for TmpFs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TmpFs")
            .field("mount_id", &self.mount_id)
            .field("mount_point", &self.mount_point)
            .finish()
    }
}

pub struct TmpLookupHit {
    pub ino: u64,
    pub meta: VfsMeta,
}

pub enum TmpOpenTarget {
    Ino { ino: u64, meta: VfsMeta },
    Symlink,
}

fn map_memfd_err(err: multitask::MemfdError) -> i64 {
    match err {
        multitask::MemfdError::PermissionDenied | multitask::MemfdError::Busy => LINUX_EACCES,
        multitask::MemfdError::NoMemory => LINUX_ENOMEM,
        multitask::MemfdError::InvalidArgument => LINUX_EINVAL,
    }
}

impl TmpFs {
    pub fn new(
        mount_id: u64,
        mount_point: &'static str,
        quota_bytes: u64,
        max_inodes: u64,
        root_mode: u32,
    ) -> Self {
        let now = VfsTimestamp::now();
        let mut inodes = InodeMap::new();
        inodes.insert(
            ROOT_INO,
            TmpInode {
                ino: ROOT_INO,
                kind: VfsNodeKind::Directory,
                mode: root_mode & 0o7777,
                nlink: 2,
                open_refs: 1,
                uid: 0,
                gid: 0,
                atime: now,
                mtime: now,
                ctime: now,
                payload: TmpNodePayload::Directory(TmpDirChildren::new()),
            },
        );
        Self {
            mount_id,
            mount_point,
            quota_bytes,
            max_inodes: max_inodes.max(2),
            state: SleepLock::new(TmpFsState {
                next_ino: 2,
                used_bytes: 0,
                inodes,
            }),
        }
    }

    pub const fn mount_id(&self) -> u64 {
        self.mount_id
    }

    pub const fn mount_point(&self) -> &'static str {
        self.mount_point
    }

    pub const fn root_ino(&self) -> u64 {
        ROOT_INO
    }

    fn alloc_ino(state: &mut TmpFsState, max_inodes: u64) -> Result<u64, i64> {
        if (state.inodes.len() as u64) >= max_inodes {
            return Err(check_errno_nospc());
        }
        let ino = state.next_ino;
        state.next_ino = state.next_ino.saturating_add(1).max(2);
        Ok(ino)
    }

    fn reap_if_unreferenced(state: &mut TmpFsState, ino: u64) -> Option<TmpInode> {
        if ino == ROOT_INO {
            return None;
        }
        let should_remove = state
            .inodes
            .get(&ino)
            .is_some_and(|node| node.nlink == 0 && node.open_refs == 0);
        if should_remove {
            if let Some(node) = state.inodes.remove(&ino) {
                match &node.payload {
                    TmpNodePayload::Regular(FileStorage::Chunks { chunks, .. }) => {
                        let freed = (chunks.len() as u64) * (CHUNK_SIZE as u64);
                        state.used_bytes = state.used_bytes.saturating_sub(freed);
                    }
                    TmpNodePayload::Regular(FileStorage::Memfd { reserved_bytes, .. }) => {
                        state.used_bytes = state.used_bytes.saturating_sub(*reserved_bytes);
                    }
                    _ => {}
                }
                return Some(node);
            }
        }
        None
    }

    pub fn pin(&self, ino: u64) -> bool {
        let mut st = self.state.lock();
        if let Some(node) = st.inodes.get_mut(&ino) {
            node.open_refs = node.open_refs.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn unpin(&self, ino: u64) {
        let reaped = {
            let mut st = self.state.lock();
            if let Some(node) = st.inodes.get_mut(&ino) {
                node.open_refs = node.open_refs.saturating_sub(1);
            }
            Self::reap_if_unreferenced(&mut st, ino)
        };
        drop(reaped);
    }

    pub fn stat_ino(&self, ino: u64) -> Result<VfsMeta, i64> {
        let st = self.state.lock();
        let node = st.inodes.get(&ino).ok_or(LINUX_ENOENT)?;
        Ok(node.meta(self.mount_id))
    }

    pub fn lookup_child(&self, dir_ino: u64, name: &str) -> Result<Option<TmpLookupHit>, i64> {
        if name.len() > NAME_MAX_BYTES {
            return Err(super::types::LINUX_ENAMETOOLONG);
        }
        let st = self.state.lock();
        let dir = st.inodes.get(&dir_ino).ok_or(LINUX_ENOENT)?;
        let TmpNodePayload::Directory(children) = &dir.payload else {
            return Err(check_errno_notdir());
        };
        let Some(&child_ino) = children.get(name) else {
            return Ok(None);
        };
        let child = st.inodes.get(&child_ino).ok_or(LINUX_ENOENT)?;
        Ok(Some(TmpLookupHit {
            ino: child_ino,
            meta: child.meta(self.mount_id),
        }))
    }

    pub fn read_symlink(&self, ino: u64) -> Result<String, i64> {
        let st = self.state.lock();
        let node = st.inodes.get(&ino).ok_or(LINUX_ENOENT)?;
        match &node.payload {
            TmpNodePayload::Symlink(target) => Ok(target.clone()),
            _ => Err(LINUX_EINVAL),
        }
    }

    /// Copies only entries that fit the caller's bounded kernel staging buffer.
    /// No allocation or user-memory access occurs while holding the fs lock.
    pub(super) fn encode_dirents(
        &self, dir_ino: u64, start: u64, dst: &mut [u8],
    ) -> Result<(usize, u64), i64> {
        let st = self.state.lock();
        let dir = st.inodes.get(&dir_ino).ok_or(LINUX_ENOENT)?;
        let TmpNodePayload::Directory(children) = &dir.payload else {
            return Err(check_errno_notdir());
        };
        let mut out = super::Dirent64Encoder::new(dst, start);
        if !out.emit_dots(dir_ino)? {
            return Ok(out.finish());
        }
        for (&cookie, (name, ino, kind)) in children.cookies.range(start.max(2)..) {
            if !out.emit(*ino, *kind, name.as_bytes(), cookie + 1)? {
                break;
            }
        }
        Ok(out.finish())
    }

    pub fn create_regular(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        ident: &VfsIdentity,
        excl: bool,
    ) -> Result<TmpOpenTarget, i64> {
        if name.is_empty() || name == "." || name == ".." {
            return Err(LINUX_EINVAL);
        }
        if name.len() > NAME_MAX_BYTES {
            return Err(super::types::LINUX_ENAMETOOLONG);
        }
        let mut st = self.state.lock();
        let (parent_meta, existing, cookie_admission) = {
            let parent = st.inodes.get(&parent_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(children) = &parent.payload else {
                return Err(check_errno_notdir());
            };
            (parent.meta(self.mount_id), children.get(name).copied(), children.check_new_cookie())
        };
        if let Some(existing_ino) = existing {
            if excl {
                return Err(check_errno_exist());
            }
            let existing = st.inodes.get(&existing_ino).ok_or(LINUX_ENOENT)?;
            if matches!(&existing.payload, TmpNodePayload::Symlink(_)) {
                return Ok(TmpOpenTarget::Symlink);
            }
            return Ok(TmpOpenTarget::Ino {
                ino: existing_ino,
                meta: existing.meta(self.mount_id),
            });
        }
        if !ident.permits(&parent_meta, W_OK | X_OK) {
            return Err(LINUX_EACCES);
        }
        cookie_admission?;
        let ino = Self::alloc_ino(&mut st, self.max_inodes)?;
        let now = VfsTimestamp::now();
        let child_gid = if (parent_meta.mode & S_ISGID) != 0 {
            parent_meta.gid
        } else {
            ident.egid
        };
        let eff_mode = mode & !ident.umask & 0o777;
        st.inodes.insert(
            ino,
            TmpInode {
                ino,
                kind: VfsNodeKind::Regular,
                mode: eff_mode,
                nlink: 1,
                open_refs: 0,
                uid: ident.euid,
                gid: child_gid,
                atime: now,
                mtime: now,
                ctime: now,
                payload: TmpNodePayload::Regular(FileStorage::Chunks {
                    len: 0,
                    chunks: BTreeMap::new(),
                }),
            },
        );
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            parent.mtime = now;
            parent.ctime = now;
            if let TmpNodePayload::Directory(children) = &mut parent.payload {
                children.insert_checked(name, ino, VfsNodeKind::Regular);
            }
        }
        let meta = st.inodes[&ino].meta(self.mount_id);
        Ok(TmpOpenTarget::Ino { ino, meta })
    }

    pub fn create_tmpfile(&self, dir_ino: u64, mode: u32, ident: &VfsIdentity) -> Result<(u64, VfsMeta), i64> {
        let mut st = self.state.lock();
        let parent_meta = {
            let parent = st.inodes.get(&dir_ino).ok_or(LINUX_ENOENT)?;
            if parent.kind != VfsNodeKind::Directory {
                return Err(check_errno_notdir());
            }
            parent.meta(self.mount_id)
        };
        if !ident.permits(&parent_meta, W_OK | X_OK) {
            return Err(LINUX_EACCES);
        }
        let ino = Self::alloc_ino(&mut st, self.max_inodes)?;
        let now = VfsTimestamp::now();
        let child_gid = if (parent_meta.mode & S_ISGID) != 0 {
            parent_meta.gid
        } else {
            ident.egid
        };
        st.inodes.insert(
            ino,
            TmpInode {
                ino,
                kind: VfsNodeKind::Regular,
                mode: mode & !ident.umask & 0o777,
                nlink: 0,
                open_refs: 1,
                uid: ident.euid,
                gid: child_gid,
                atime: now,
                mtime: now,
                ctime: now,
                payload: TmpNodePayload::Regular(FileStorage::Chunks {
                    len: 0,
                    chunks: BTreeMap::new(),
                }),
            },
        );
        let meta = st.inodes[&ino].meta(self.mount_id);
        Ok((ino, meta))
    }

    pub fn mkdir(
        &self,
        parent_ino: u64,
        name: &str,
        mode: u32,
        ident: &VfsIdentity,
    ) -> Result<VfsMeta, i64> {
        if name.is_empty() || name == "." || name == ".." {
            return Err(LINUX_EINVAL);
        }
        if name.len() > NAME_MAX_BYTES {
            return Err(super::types::LINUX_ENAMETOOLONG);
        }
        let mut st = self.state.lock();
        let (parent_meta, cookie_admission) = {
            let parent = st.inodes.get(&parent_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(children) = &parent.payload else {
                return Err(check_errno_notdir());
            };
            if children.contains_key(name) {
                return Err(check_errno_exist());
            }
            (parent.meta(self.mount_id), children.check_new_cookie())
        };
        if !ident.permits(&parent_meta, W_OK | X_OK) {
            return Err(LINUX_EACCES);
        }
        cookie_admission?;
        let ino = Self::alloc_ino(&mut st, self.max_inodes)?;
        let now = VfsTimestamp::now();
        let sgid = parent_meta.mode & S_ISGID;
        let child_gid = if sgid != 0 { parent_meta.gid } else { ident.egid };
        let eff_mode = (mode & !ident.umask & 0o777) | sgid | (mode & 0o1000);
        st.inodes.insert(
            ino,
            TmpInode {
                ino,
                kind: VfsNodeKind::Directory,
                mode: eff_mode,
                nlink: 2,
                open_refs: 0,
                uid: ident.euid,
                gid: child_gid,
                atime: now,
                mtime: now,
                ctime: now,
                payload: TmpNodePayload::Directory(TmpDirChildren::new()),
            },
        );
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            parent.nlink = parent.nlink.saturating_add(1);
            parent.mtime = now;
            parent.ctime = now;
            if let TmpNodePayload::Directory(children) = &mut parent.payload {
                children.insert_checked(name, ino, VfsNodeKind::Directory);
            }
        }
        Ok(st.inodes[&ino].meta(self.mount_id))
    }

    pub fn seed_boot_dir(&self, rel_path: &str, mode: u32, uid: u32, gid: u32) {
        let mut cur = ROOT_INO;
        let now = VfsTimestamp::now();
        let mut st = self.state.lock();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            let next_existing = match st.inodes.get(&cur).map(|n| &n.payload) {
                Some(TmpNodePayload::Directory(children)) => children.get(seg).copied(),
                _ => return,
            };
            if let Some(child_ino) = next_existing {
                cur = child_ino;
                continue;
            }
            let TmpNodePayload::Directory(children) = &st.inodes[&cur].payload else {
                return;
            };
            if children.check_new_cookie().is_err() {
                return;
            }
            let Ok(ino) = Self::alloc_ino(&mut st, self.max_inodes) else {
                return;
            };
            st.inodes.insert(
                ino,
                TmpInode {
                    ino,
                    kind: VfsNodeKind::Directory,
                    mode: mode & 0o7777,
                    nlink: 2,
                    open_refs: 0,
                    uid,
                    gid,
                    atime: now,
                    mtime: now,
                    ctime: now,
                    payload: TmpNodePayload::Directory(TmpDirChildren::new()),
                },
            );
            if let Some(parent) = st.inodes.get_mut(&cur) {
                parent.nlink = parent.nlink.saturating_add(1);
                if let TmpNodePayload::Directory(children) = &mut parent.payload {
                    children.insert_checked(seg, ino, VfsNodeKind::Directory);
                }
            }
            cur = ino;
        }
    }

    pub fn symlink(
        &self,
        parent_ino: u64,
        name: &str,
        target: &str,
        ident: &VfsIdentity,
    ) -> Result<VfsMeta, i64> {
        if name.is_empty() || name == "." || name == ".." || target.is_empty() {
            return Err(LINUX_EINVAL);
        }
        if name.len() > NAME_MAX_BYTES || target.len() >= super::types::PATH_MAX_BYTES {
            return Err(super::types::LINUX_ENAMETOOLONG);
        }
        let mut st = self.state.lock();
        let (parent_meta, cookie_admission) = {
            let parent = st.inodes.get(&parent_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(children) = &parent.payload else {
                return Err(check_errno_notdir());
            };
            if children.contains_key(name) {
                return Err(check_errno_exist());
            }
            (parent.meta(self.mount_id), children.check_new_cookie())
        };
        if !ident.permits(&parent_meta, W_OK | X_OK) {
            return Err(LINUX_EACCES);
        }
        cookie_admission?;
        let ino = Self::alloc_ino(&mut st, self.max_inodes)?;
        let now = VfsTimestamp::now();
        st.inodes.insert(
            ino,
            TmpInode {
                ino,
                kind: VfsNodeKind::Symlink,
                mode: 0o777,
                nlink: 1,
                open_refs: 0,
                uid: ident.euid,
                gid: ident.egid,
                atime: now,
                mtime: now,
                ctime: now,
                payload: TmpNodePayload::Symlink(String::from(target)),
            },
        );
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            parent.mtime = now;
            parent.ctime = now;
            if let TmpNodePayload::Directory(children) = &mut parent.payload {
                children.insert_checked(name, ino, VfsNodeKind::Symlink);
            }
        }
        Ok(st.inodes[&ino].meta(self.mount_id))
    }

    pub fn mknod(
        &self,
        parent_ino: u64,
        name: &str,
        kind: VfsNodeKind,
        mode: u32,
        ident: &VfsIdentity,
    ) -> Result<VfsMeta, i64> {
        if !matches!(kind, VfsNodeKind::Regular | VfsNodeKind::Fifo | VfsNodeKind::Socket) {
            return Err(LINUX_EPERM);
        }
        if name.is_empty() || name == "." || name == ".." {
            return Err(LINUX_EINVAL);
        }
        if name.len() > NAME_MAX_BYTES {
            return Err(super::types::LINUX_ENAMETOOLONG);
        }
        let mut st = self.state.lock();
        let (parent_meta, cookie_admission) = {
            let parent = st.inodes.get(&parent_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(children) = &parent.payload else {
                return Err(check_errno_notdir());
            };
            if children.contains_key(name) {
                return Err(check_errno_exist());
            }
            (parent.meta(self.mount_id), children.check_new_cookie())
        };
        if !ident.permits(&parent_meta, W_OK | X_OK) {
            return Err(LINUX_EACCES);
        }
        cookie_admission?;
        let ino = Self::alloc_ino(&mut st, self.max_inodes)?;
        let now = VfsTimestamp::now();
        let child_gid = if (parent_meta.mode & S_ISGID) != 0 {
            parent_meta.gid
        } else {
            ident.egid
        };
        let payload = match kind {
            VfsNodeKind::Regular => TmpNodePayload::Regular(FileStorage::Chunks {
                len: 0,
                chunks: BTreeMap::new(),
            }),
            _ => TmpNodePayload::Special,
        };
        st.inodes.insert(
            ino,
            TmpInode {
                ino,
                kind,
                mode: mode & !ident.umask & 0o777,
                nlink: 1,
                open_refs: 0,
                uid: ident.euid,
                gid: child_gid,
                atime: now,
                mtime: now,
                ctime: now,
                payload,
            },
        );
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            parent.mtime = now;
            parent.ctime = now;
            if let TmpNodePayload::Directory(children) = &mut parent.payload {
                children.insert_checked(name, ino, kind);
            }
        }
        Ok(st.inodes[&ino].meta(self.mount_id))
    }

    pub fn link(
        &self,
        src_ino: u64,
        dst_parent_ino: u64,
        dst_name: &str,
        ident: &VfsIdentity,
    ) -> Result<(), i64> {
        if dst_name.is_empty() || dst_name == "." || dst_name == ".." {
            return Err(LINUX_EINVAL);
        }
        if dst_name.len() > NAME_MAX_BYTES {
            return Err(super::types::LINUX_ENAMETOOLONG);
        }
        let mut st = self.state.lock();
        let (dst_meta, cookie_admission) = {
            let dst_parent = st.inodes.get(&dst_parent_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(children) = &dst_parent.payload else {
                return Err(check_errno_notdir());
            };
            if children.contains_key(dst_name) {
                return Err(check_errno_exist());
            }
            (dst_parent.meta(self.mount_id), children.check_new_cookie())
        };
        if !ident.permits(&dst_meta, W_OK | X_OK) {
            return Err(LINUX_EACCES);
        }
        let src_meta = {
            let src = st.inodes.get(&src_ino).ok_or(LINUX_ENOENT)?;
            if src.kind == VfsNodeKind::Directory {
                return Err(LINUX_EPERM);
            }
            if src.nlink >= 65_000 {
                return Err(LINUX_EMLINK);
            }
            src.meta(self.mount_id)
        };
        if !ident.hardlink_source_allowed(&src_meta) && !ident.permits(&src_meta, W_OK) {
            return Err(LINUX_EPERM);
        }
        cookie_admission?;
        let now = VfsTimestamp::now();
        if let Some(src) = st.inodes.get_mut(&src_ino) {
            src.nlink = src.nlink.saturating_add(1);
            src.ctime = now;
        }
        if let Some(dst_parent) = st.inodes.get_mut(&dst_parent_ino) {
            dst_parent.mtime = now;
            dst_parent.ctime = now;
            if let TmpNodePayload::Directory(children) = &mut dst_parent.payload {
                children.insert_checked(dst_name, src_ino, src_meta.kind);
            }
        }
        Ok(())
    }

    pub fn unlink(&self, parent_ino: u64, name: &str, ident: &VfsIdentity) -> Result<(), i64> {
        self.unlink_matching(parent_ino, name, ident, None)
    }

    pub(super) fn unlink_matching(
        &self, parent_ino: u64, name: &str, ident: &VfsIdentity, socket_ino: Option<u64>,
    ) -> Result<(), i64> {
        if name.is_empty() || name == "." || name == ".." {
            return Err(LINUX_EINVAL);
        }
        let mut st = self.state.lock();
        let (parent_meta, child_ino, child_meta) = {
            let parent = st.inodes.get(&parent_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(children) = &parent.payload else {
                return Err(check_errno_notdir());
            };
            let &child_ino = children.get(name).ok_or(LINUX_ENOENT)?;
            let child = st.inodes.get(&child_ino).ok_or(LINUX_ENOENT)?;
            if socket_ino.is_some_and(|ino| ino != child_ino || child.kind != VfsNodeKind::Socket) {
                return Err(116); // ESTALE: a failed bind cannot unlink a different inode.
            }
            if child.kind == VfsNodeKind::Directory {
                return Err(check_errno_isdir());
            }
            (parent.meta(self.mount_id), child_ino, child.meta(self.mount_id))
        };
        if !ident.permits(&parent_meta, W_OK | X_OK) || !ident.sticky_allows(&parent_meta, &child_meta) {
            return Err(LINUX_EACCES);
        }
        let now = VfsTimestamp::now();
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            parent.mtime = now;
            parent.ctime = now;
            if let TmpNodePayload::Directory(children) = &mut parent.payload {
                children.remove(name);
            }
        }
        if let Some(child) = st.inodes.get_mut(&child_ino) {
            child.nlink = child.nlink.saturating_sub(1);
            child.ctime = now;
        }
        let reaped = Self::reap_if_unreferenced(&mut st, child_ino);
        drop(st);
        drop(reaped);
        Ok(())
    }

    pub fn rmdir(&self, parent_ino: u64, name: &str, ident: &VfsIdentity) -> Result<(), i64> {
        if name.is_empty() || name == "." {
            return Err(LINUX_EINVAL);
        }
        if name == ".." {
            return Err(check_errno_notempty());
        }
        let mut st = self.state.lock();
        let (parent_meta, child_ino, child_meta) = {
            let parent = st.inodes.get(&parent_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(children) = &parent.payload else {
                return Err(check_errno_notdir());
            };
            let &child_ino = children.get(name).ok_or(LINUX_ENOENT)?;
            let child = st.inodes.get(&child_ino).ok_or(LINUX_ENOENT)?;
            let TmpNodePayload::Directory(grand) = &child.payload else {
                return Err(check_errno_notdir());
            };
            if !grand.is_empty() {
                return Err(check_errno_notempty());
            }
            (parent.meta(self.mount_id), child_ino, child.meta(self.mount_id))
        };
        if !ident.permits(&parent_meta, W_OK | X_OK) || !ident.sticky_allows(&parent_meta, &child_meta) {
            return Err(LINUX_EACCES);
        }
        let now = VfsTimestamp::now();
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            parent.nlink = parent.nlink.saturating_sub(1);
            parent.mtime = now;
            parent.ctime = now;
            if let TmpNodePayload::Directory(children) = &mut parent.payload {
                children.remove(name);
            }
        }
        if let Some(child) = st.inodes.get_mut(&child_ino) {
            child.nlink = 0;
            child.ctime = now;
        }
        let reaped = Self::reap_if_unreferenced(&mut st, child_ino);
        drop(st);
        drop(reaped);
        Ok(())
    }

    fn is_ancestor(st: &TmpFsState, ancestor_ino: u64, dir_ino: u64) -> bool {
        if ancestor_ino == dir_ino {
            return true;
        }
        let Some(anc) = st.inodes.get(&ancestor_ino) else {
            return false;
        };
        let TmpNodePayload::Directory(children) = &anc.payload else {
            return false;
        };
        for &child in children.values() {
            if Self::is_ancestor(st, child, dir_ino) {
                return true;
            }
        }
        false
    }

    pub fn rename(
        &self,
        src_parent_ino: u64,
        src_name: &str,
        dst_parent_ino: u64,
        dst_name: &str,
        noreplace: bool,
        exchange: bool,
        ident: &VfsIdentity,
    ) -> Result<(), i64> {
        if src_name.is_empty()
            || src_name == "."
            || src_name == ".."
            || dst_name.is_empty()
            || dst_name == "."
            || dst_name == ".."
        {
            return Err(LINUX_EINVAL);
        }
        if dst_name.len() > NAME_MAX_BYTES {
            return Err(super::types::LINUX_ENAMETOOLONG);
        }
        let mut st = self.state.lock();
        let src_parent_meta = {
            let sp = st.inodes.get(&src_parent_ino).ok_or(LINUX_ENOENT)?;
            if sp.kind != VfsNodeKind::Directory {
                return Err(check_errno_notdir());
            }
            sp.meta(self.mount_id)
        };
        let dst_parent_meta = {
            let dp = st.inodes.get(&dst_parent_ino).ok_or(LINUX_ENOENT)?;
            if dp.kind != VfsNodeKind::Directory {
                return Err(check_errno_notdir());
            }
            dp.meta(self.mount_id)
        };
        let src_ino = match &st.inodes[&src_parent_ino].payload {
            TmpNodePayload::Directory(children) => *children.get(src_name).ok_or(LINUX_ENOENT)?,
            _ => unreachable!(),
        };
        let src_meta = st.inodes.get(&src_ino).ok_or(LINUX_ENOENT)?.meta(self.mount_id);

        if !ident.permits(&src_parent_meta, W_OK | X_OK)
            || !ident.permits(&dst_parent_meta, W_OK | X_OK)
            || !ident.sticky_allows(&src_parent_meta, &src_meta)
        {
            return Err(LINUX_EACCES);
        }

        let dst_existing = match &st.inodes[&dst_parent_ino].payload {
            TmpNodePayload::Directory(children) => children.get(dst_name).copied(),
            _ => unreachable!(),
        };

        if src_parent_ino == dst_parent_ino && src_name == dst_name {
            return Ok(());
        }

        if exchange {
            let Some(dst_ino) = dst_existing else {
                return Err(LINUX_ENOENT);
            };
            let dst_meta = st.inodes.get(&dst_ino).ok_or(LINUX_ENOENT)?.meta(self.mount_id);
            if !ident.sticky_allows(&dst_parent_meta, &dst_meta) {
                return Err(LINUX_EACCES);
            }
            if src_meta.kind == VfsNodeKind::Directory
                && Self::is_ancestor(&st, src_ino, dst_parent_ino)
                && dst_meta.kind != VfsNodeKind::Directory
            {
                return Err(LINUX_EINVAL);
            }
            if src_meta.kind != dst_meta.kind && src_parent_ino != dst_parent_ino {
                if src_meta.kind == VfsNodeKind::Directory {
                    if let Some(sp) = st.inodes.get_mut(&src_parent_ino) {
                        sp.nlink = sp.nlink.saturating_sub(1);
                    }
                    if let Some(dp) = st.inodes.get_mut(&dst_parent_ino) {
                        dp.nlink = dp.nlink.saturating_add(1);
                    }
                } else if dst_meta.kind == VfsNodeKind::Directory {
                    if let Some(dp) = st.inodes.get_mut(&dst_parent_ino) {
                        dp.nlink = dp.nlink.saturating_sub(1);
                    }
                    if let Some(sp) = st.inodes.get_mut(&src_parent_ino) {
                        sp.nlink = sp.nlink.saturating_add(1);
                    }
                }
            }
            let now = VfsTimestamp::now();
            if let Some(TmpNodePayload::Directory(c)) = st.inodes.get_mut(&src_parent_ino).map(|n| &mut n.payload) {
                c.insert_checked(src_name, dst_ino, dst_meta.kind);
            }
            if let Some(TmpNodePayload::Directory(c)) = st.inodes.get_mut(&dst_parent_ino).map(|n| &mut n.payload) {
                c.insert_checked(dst_name, src_ino, src_meta.kind);
            }
            if let Some(s) = st.inodes.get_mut(&src_ino) {
                s.ctime = now;
            }
            if let Some(d) = st.inodes.get_mut(&dst_ino) {
                d.ctime = now;
            }
            return Ok(());
        }

        if let Some(dst_ino) = dst_existing {
            if noreplace {
                return Err(check_errno_exist());
            }
            let dst_meta = st.inodes.get(&dst_ino).ok_or(LINUX_ENOENT)?.meta(self.mount_id);
            if !ident.sticky_allows(&dst_parent_meta, &dst_meta) {
                return Err(LINUX_EACCES);
            }
            match (src_meta.kind, dst_meta.kind) {
                (VfsNodeKind::Directory, VfsNodeKind::Directory) => {
                    if let TmpNodePayload::Directory(grand) = &st.inodes[&dst_ino].payload
                        && !grand.is_empty()
                    {
                        return Err(check_errno_notempty());
                    }
                }
                (VfsNodeKind::Directory, _) => return Err(check_errno_notdir()),
                (_, VfsNodeKind::Directory) => return Err(check_errno_isdir()),
                _ => {}
            }
            if src_ino == dst_ino {
                return Ok(());
            }
        }

        if src_meta.kind == VfsNodeKind::Directory && Self::is_ancestor(&st, src_ino, dst_parent_ino) {
            return Err(LINUX_EINVAL);
        }

        if dst_existing.is_none() {
            let TmpNodePayload::Directory(children) = &st.inodes[&dst_parent_ino].payload else {
                return Err(check_errno_notdir());
            };
            children.check_new_cookie()?;
        }
        let now = VfsTimestamp::now();
        if let Some(TmpNodePayload::Directory(c)) = st.inodes.get_mut(&src_parent_ino).map(|n| &mut n.payload) {
            c.remove(src_name);
        }
        if src_meta.kind == VfsNodeKind::Directory && src_parent_ino != dst_parent_ino {
            if let Some(sp) = st.inodes.get_mut(&src_parent_ino) {
                sp.nlink = sp.nlink.saturating_sub(1);
            }
            if let Some(dp) = st.inodes.get_mut(&dst_parent_ino) {
                dp.nlink = dp.nlink.saturating_add(1);
            }
        }
        let reaped = if let Some(dst_ino) = dst_existing {
            if dst_meta_kind(&st, dst_ino) == Some(VfsNodeKind::Directory)
                && let Some(dp) = st.inodes.get_mut(&dst_parent_ino)
            {
                dp.nlink = dp.nlink.saturating_sub(1);
            }
            if let Some(d) = st.inodes.get_mut(&dst_ino) {
                d.nlink = d.nlink.saturating_sub(1);
                d.ctime = now;
            }
            Self::reap_if_unreferenced(&mut st, dst_ino)
        } else {
            None
        };
        if let Some(TmpNodePayload::Directory(c)) = st.inodes.get_mut(&dst_parent_ino).map(|n| &mut n.payload) {
            c.insert_checked(dst_name, src_ino, src_meta.kind);
        }
        if let Some(sp) = st.inodes.get_mut(&src_parent_ino) {
            sp.mtime = now;
            sp.ctime = now;
        }
        if let Some(dp) = st.inodes.get_mut(&dst_parent_ino) {
            dp.mtime = now;
            dp.ctime = now;
        }
        if let Some(s) = st.inodes.get_mut(&src_ino) {
            s.ctime = now;
        }
        drop(st);
        drop(reaped);
        Ok(())
    }

    pub fn read_at(&self, ino: u64, offset: u64, dest: &mut [u8]) -> Result<usize, i64> {
        let handle = {
            let st = self.state.lock();
            let node = st.inodes.get(&ino).ok_or(LINUX_ENOENT)?;
            match &node.payload {
                TmpNodePayload::Regular(FileStorage::Memfd { handle, .. }) => handle.clone(),
                TmpNodePayload::Regular(FileStorage::Chunks { len, chunks }) => {
                    let off = usize::try_from(offset).unwrap_or(usize::MAX);
                    let total = usize::try_from(*len).unwrap_or(usize::MAX);
                    if off >= total || dest.is_empty() {
                        return Ok(0);
                    }
                    let count = dest.len().min(total - off);
                    let mut done = 0;
                    while done < count {
                        let abs = offset + done as u64;
                        let chunk_idx = abs / (CHUNK_SIZE as u64);
                        let chunk_off = (abs % (CHUNK_SIZE as u64)) as usize;
                        let step = (CHUNK_SIZE - chunk_off).min(count - done);
                        if let Some(chunk) = chunks.get(&chunk_idx) {
                            dest[done..done + step].copy_from_slice(&chunk[chunk_off..chunk_off + step]);
                        } else {
                            dest[done..done + step].fill(0);
                        }
                        done += step;
                    }
                    return Ok(count);
                }
                TmpNodePayload::Directory(_) => return Err(check_errno_isdir()),
                _ => return Err(LINUX_EINVAL),
            }
        };
        let off = usize::try_from(offset).unwrap_or(usize::MAX);
        Ok(handle.read_at(off, dest))
    }

    pub fn write_at(&self, ino: u64, offset: u64, src: &[u8]) -> Result<usize, i64> {
        super::types::validate_rw_range(offset, src.len())?;
        let end = offset + (src.len() as u64);
        let (handle, reserved_extra) = {
            let mut st = self.state.lock();
            let cur_used = st.used_bytes;
            let mut next_used = None;
            let mut reserved_extra = 0_u64;
            let res = {
                let node = st.inodes.get_mut(&ino).ok_or(LINUX_ENOENT)?;
                match &mut node.payload {
                    TmpNodePayload::Regular(FileStorage::Memfd { handle, reserved_bytes }) => {
                        let needed = end.div_ceil(TMPFS_BLOCK_SIZE) * TMPFS_BLOCK_SIZE;
                        if needed > *reserved_bytes {
                            let extra = needed - *reserved_bytes;
                            if cur_used.saturating_add(extra) > self.quota_bytes {
                                return Err(check_errno_nospc());
                            }
                            *reserved_bytes = needed;
                            next_used = Some(cur_used + extra);
                            reserved_extra = extra;
                        }
                        Ok(Some(handle.clone()))
                    }
                    TmpNodePayload::Regular(FileStorage::Chunks { len, chunks }) => {
                        if src.is_empty() {
                            return Ok(0);
                        }
                        let first_chunk = offset / (CHUNK_SIZE as u64);
                        let last_chunk = (end - 1) / (CHUNK_SIZE as u64);
                        let mut missing_chunks = 0_u64;
                        for ci in first_chunk..=last_chunk {
                            if !chunks.contains_key(&ci) {
                                missing_chunks += 1;
                            }
                        }
                        let extra_bytes = missing_chunks.saturating_mul(CHUNK_SIZE as u64);
                        if cur_used.saturating_add(extra_bytes) > self.quota_bytes {
                            return Err(check_errno_nospc());
                        }
                        let mut done = 0;
                        while done < src.len() {
                            let abs = offset + done as u64;
                            let chunk_idx = abs / (CHUNK_SIZE as u64);
                            let chunk_off = (abs % (CHUNK_SIZE as u64)) as usize;
                            let step = (CHUNK_SIZE - chunk_off).min(src.len() - done);
                            let chunk = chunks
                                .entry(chunk_idx)
                                .or_insert_with(|| alloc::boxed::Box::new([0_u8; CHUNK_SIZE]));
                            chunk[chunk_off..chunk_off + step].copy_from_slice(&src[done..done + step]);
                            done += step;
                        }
                        if end > *len {
                            *len = end;
                        }
                        let now = VfsTimestamp::now();
                        node.mtime = now;
                        node.ctime = now;
                        node.mode &= !(S_ISUID | S_ISGID);
                        next_used = Some(cur_used + extra_bytes);
                        Ok(None)
                    }
                    TmpNodePayload::Directory(_) => Err(check_errno_isdir()),
                    _ => Err(LINUX_EINVAL),
                }
            }?;
            if let Some(u) = next_used {
                st.used_bytes = u;
            }
            match res {
                Some(h) => (h, reserved_extra),
                None => return Ok(src.len()),
            }
        };
        let off = usize::try_from(offset).map_err(|_| LINUX_EINVAL)?;
        let written = match handle.write_at(off, src).map_err(map_memfd_err) {
            Ok(n) => n,
            Err(err) => {
                if reserved_extra != 0 {
                    let actual = (handle.len() as u64).div_ceil(TMPFS_BLOCK_SIZE) * TMPFS_BLOCK_SIZE;
                    let mut st = self.state.lock();
                    let mut refunded = 0_u64;
                    if let Some(node) = st.inodes.get_mut(&ino)
                        && let TmpNodePayload::Regular(FileStorage::Memfd {
                            reserved_bytes, ..
                        }) = &mut node.payload
                    {
                        let next_reserved = reserved_bytes.saturating_sub(reserved_extra).max(actual);
                        refunded = reserved_bytes.saturating_sub(next_reserved);
                        *reserved_bytes = next_reserved;
                    }
                    st.used_bytes = st.used_bytes.saturating_sub(refunded);
                }
                return Err(err);
            }
        };
        let now = VfsTimestamp::now();
        let mut st = self.state.lock();
        if let Some(node) = st.inodes.get_mut(&ino) {
            node.mtime = now;
            node.ctime = now;
            node.mode &= !(S_ISUID | S_ISGID);
        }
        Ok(written)
    }

    pub fn truncate(&self, ino: u64, new_len: u64) -> Result<(), i64> {
        if new_len > i64::MAX as u64 {
            return Err(LINUX_EINVAL);
        }
        let (handle, needed, reserved_extra) = {
            let mut st = self.state.lock();
            let cur_used = st.used_bytes;
            let mut next_used = None;
            let mut reserved_extra = 0_u64;
            let mut released_chunks = BTreeMap::new();
            let res = {
                let node = st.inodes.get_mut(&ino).ok_or(LINUX_ENOENT)?;
                match &mut node.payload {
                    TmpNodePayload::Regular(FileStorage::Memfd { handle, reserved_bytes }) => {
                        let needed = new_len.div_ceil(TMPFS_BLOCK_SIZE) * TMPFS_BLOCK_SIZE;
                        if needed > *reserved_bytes {
                            let extra = needed - *reserved_bytes;
                            if cur_used.saturating_add(extra) > self.quota_bytes {
                                return Err(check_errno_nospc());
                            }
                            *reserved_bytes = needed;
                            next_used = Some(cur_used + extra);
                            reserved_extra = extra;
                        }
                        Ok(Some((handle.clone(), needed, reserved_extra)))
                    }
                    TmpNodePayload::Regular(FileStorage::Chunks { len, chunks }) => {
                        let old_len = *len;
                        if new_len < old_len {
                            let keep_chunks = new_len.div_ceil(CHUNK_SIZE as u64);
                            released_chunks = chunks.split_off(&keep_chunks);
                            let freed_chunks = released_chunks.len() as u64;
                            let tail = (new_len % (CHUNK_SIZE as u64)) as usize;
                            if tail != 0 {
                                let last_idx = new_len / (CHUNK_SIZE as u64);
                                if let Some(chunk) = chunks.get_mut(&last_idx) {
                                    chunk[tail..].fill(0);
                                }
                            }
                            next_used = Some(
                                cur_used.saturating_sub(freed_chunks * (CHUNK_SIZE as u64)),
                            );
                        }
                        *len = new_len;
                        let now = VfsTimestamp::now();
                        node.mtime = now;
                        node.ctime = now;
                        node.mode &= !(S_ISUID | S_ISGID);
                        Ok(None)
                    }
                    TmpNodePayload::Directory(_) => Err(check_errno_isdir()),
                    _ => Err(LINUX_EINVAL),
                }
            }?;
            if let Some(u) = next_used {
                st.used_bytes = u;
            }
            drop(st);
            drop(released_chunks);
            match res {
                Some(pair) => pair,
                None => return Ok(()),
            }
        };
        let target = usize::try_from(new_len).map_err(|_| LINUX_EINVAL)?;
        if let Err(err) = handle.truncate(target).map_err(map_memfd_err) {
            if reserved_extra != 0 {
                let actual = (handle.len() as u64).div_ceil(TMPFS_BLOCK_SIZE) * TMPFS_BLOCK_SIZE;
                let mut st = self.state.lock();
                let mut refunded = 0_u64;
                if let Some(node) = st.inodes.get_mut(&ino)
                    && let TmpNodePayload::Regular(FileStorage::Memfd { reserved_bytes, .. }) =
                        &mut node.payload
                {
                    let next_reserved = reserved_bytes.saturating_sub(reserved_extra).max(actual);
                    refunded = reserved_bytes.saturating_sub(next_reserved);
                    *reserved_bytes = next_reserved;
                }
                st.used_bytes = st.used_bytes.saturating_sub(refunded);
            }
            return Err(err);
        }
        let now = VfsTimestamp::now();
        let mut st = self.state.lock();
        let old_reserved = if let Some(node) = st.inodes.get_mut(&ino) {
            node.mtime = now;
            node.ctime = now;
            node.mode &= !(S_ISUID | S_ISGID);
            if let TmpNodePayload::Regular(FileStorage::Memfd { reserved_bytes, .. }) = &mut node.payload {
                let prev = *reserved_bytes;
                *reserved_bytes = needed;
                Some(prev)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(prev) = old_reserved
            && needed < prev
        {
            st.used_bytes = st.used_bytes.saturating_sub(prev - needed);
        }
        Ok(())
    }

    pub fn fallocate(&self, ino: u64, offset: u64, len: u64, keep_size: bool) -> Result<(), i64> {
        super::types::validate_rw_range(offset, usize::try_from(len).unwrap_or(usize::MAX))?;
        let end = offset.checked_add(len).ok_or(LINUX_EINVAL)?;
        if keep_size {
            let needed = end.div_ceil(TMPFS_BLOCK_SIZE) * TMPFS_BLOCK_SIZE;
            let st = self.state.lock();
            let node = st.inodes.get(&ino).ok_or(LINUX_ENOENT)?;
            if node.kind == VfsNodeKind::Directory {
                return Err(check_errno_isdir());
            }
            if node.kind != VfsNodeKind::Regular {
                return Err(LINUX_EINVAL);
            }
            let current_reserved = match &node.payload {
                TmpNodePayload::Regular(FileStorage::Chunks { chunks, .. }) => {
                    (chunks.len() as u64) * (CHUNK_SIZE as u64)
                }
                TmpNodePayload::Regular(FileStorage::Memfd { reserved_bytes, .. }) => *reserved_bytes,
                _ => 0,
            };
            let extra = needed.saturating_sub(current_reserved);
            if st.used_bytes.saturating_add(extra) > self.quota_bytes {
                return Err(check_errno_nospc());
            }
            return Ok(());
        }
        let cur = self.stat_ino(ino)?;
        if end > cur.size {
            self.truncate(ino, end)?;
        }
        Ok(())
    }

    pub fn chmod(&self, ino: u64, mode: u32, ident: &VfsIdentity) -> Result<(), i64> {
        let mut st = self.state.lock();
        let node = st.inodes.get_mut(&ino).ok_or(LINUX_ENOENT)?;
        let meta = node.meta(self.mount_id);
        if !ident.chmod_allowed(&meta) {
            return Err(LINUX_EPERM);
        }
        let mut next = mode & 0o7777;
        if ident.euid != 0 && !ident.in_group(node.gid) {
            next &= !S_ISGID;
        }
        node.mode = next;
        node.ctime = VfsTimestamp::now();
        Ok(())
    }

    pub fn chown(
        &self,
        ino: u64,
        uid: Option<u32>,
        gid: Option<u32>,
        ident: &VfsIdentity,
    ) -> Result<(), i64> {
        let mut st = self.state.lock();
        let node = st.inodes.get_mut(&ino).ok_or(LINUX_ENOENT)?;
        let meta = node.meta(self.mount_id);
        if !ident.chown_allowed(&meta, uid, gid) {
            return Err(LINUX_EPERM);
        }
        if let Some(u) = uid {
            node.uid = u;
        }
        if let Some(g) = gid {
            node.gid = g;
        }
        if uid.is_some() || gid.is_some() {
            if node.kind == VfsNodeKind::Regular && (node.mode & 0o111) != 0 {
                node.mode &= !(S_ISUID | S_ISGID);
            } else {
                node.mode &= !S_ISUID;
            }
        }
        node.ctime = VfsTimestamp::now();
        Ok(())
    }

    pub fn set_times(
        &self,
        ino: u64,
        atime: Option<VfsTimestamp>,
        mtime: Option<VfsTimestamp>,
        both_now_or_omit: bool,
        ident: &VfsIdentity,
    ) -> Result<(), i64> {
        let mut st = self.state.lock();
        let node = st.inodes.get_mut(&ino).ok_or(LINUX_ENOENT)?;
        let meta = node.meta(self.mount_id);
        if !ident.set_times_allowed(&meta, both_now_or_omit) {
            return Err(if both_now_or_omit { LINUX_EACCES } else { LINUX_EPERM });
        }
        if let Some(a) = atime {
            node.atime = a;
        }
        if let Some(m) = mtime {
            node.mtime = m;
        }
        node.ctime = VfsTimestamp::now();
        Ok(())
    }

    pub fn statfs(&self) -> VfsStatFs {
        let st = self.state.lock();
        let total_blocks = self.quota_bytes / TMPFS_BLOCK_SIZE;
        let used_blocks = st.used_bytes.div_ceil(TMPFS_BLOCK_SIZE);
        let free_blocks = total_blocks.saturating_sub(used_blocks);
        let total_inodes = self.max_inodes;
        let used_inodes = st.inodes.len() as u64;
        VfsStatFs {
            f_type: TMPFS_MAGIC,
            f_bsize: TMPFS_BLOCK_SIZE as i64,
            f_blocks: total_blocks,
            f_bfree: free_blocks,
            f_bavail: free_blocks,
            f_files: total_inodes,
            f_ffree: total_inodes.saturating_sub(used_inodes),
            f_namelen: NAME_MAX_BYTES as i64,
            f_frsize: TMPFS_BLOCK_SIZE as i64,
            f_flags: 0,
        }
    }

    /// Promotes a regular `TmpFs` inode to a shared `MemfdHandle` (if not already
    /// promoted) so `MAP_SHARED` maps the exact same frames as future reads/writes.
    pub fn ensure_shared_memfd(&self, ino: u64) -> Result<multitask::MemfdHandle, i64> {
        let charge_group = multitask::current_user_job_charge_group();
        let name = alloc::format!("tmpfs:{}:{}", self.mount_point, ino);
        // The state lock is held while the bytes move, so a concurrent write cannot be
        // lost between the copy and the payload swap. The copy goes through one bounded
        // staging buffer: a whole-file snapshot needs one allocation as large as the
        // file, which a fragmented kernel heap cannot satisfy for a large download.
        let mut st = self.state.lock();
        let prev_used = st.used_bytes;
        let node = st.inodes.get_mut(&ino).ok_or(LINUX_ENOENT)?;
        let (len, chunks) = match &node.payload {
            TmpNodePayload::Regular(FileStorage::Memfd { handle, .. }) => {
                return Ok(handle.clone());
            }
            TmpNodePayload::Regular(FileStorage::Chunks { len, chunks }) => (*len, chunks),
            _ => return Err(LINUX_ENODEV),
        };
        let handle = multitask::MemfdHandle::new(name, false, charge_group);
        let target_len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
        let mut stage = Vec::new();
        stage.try_reserve_exact(MEMFD_PROMOTE_STAGE_BYTES).map_err(|_| LINUX_ENOMEM)?;
        let mut stage_start = 0usize;
        for (&idx, buf) in chunks {
            let start = usize::try_from(idx.saturating_mul(CHUNK_SIZE as u64))
                .map_err(|_| LINUX_EINVAL)?;
            let end = (start + CHUNK_SIZE).min(target_len);
            if end <= start {
                continue;
            }
            let contiguous = !stage.is_empty() && stage_start + stage.len() == start;
            if !stage.is_empty()
                && (!contiguous || stage.len() + (end - start) > MEMFD_PROMOTE_STAGE_BYTES)
            {
                handle.write_at(stage_start, &stage).map_err(map_memfd_err)?;
                stage.clear();
            }
            if stage.is_empty() {
                stage_start = start;
            }
            stage.extend_from_slice(&buf[..end - start]);
        }
        if !stage.is_empty() {
            handle.write_at(stage_start, &stage).map_err(map_memfd_err)?;
        }
        if target_len > 0 && handle.len() < target_len {
            handle.truncate(target_len).map_err(map_memfd_err)?;
        }
        let old_bytes = (chunks.len() as u64) * (CHUNK_SIZE as u64);
        let reserved_bytes = len.div_ceil(TMPFS_BLOCK_SIZE) * TMPFS_BLOCK_SIZE;
        node.payload = TmpNodePayload::Regular(FileStorage::Memfd {
            handle: handle.clone(),
            reserved_bytes,
        });
        st.used_bytes = prev_used.saturating_sub(old_bytes).saturating_add(reserved_bytes);
        Ok(handle)
    }

    /// Atomically validates `ident` traverse (`X_OK` on each parent directory)
    /// and execute (`X_OK` on the target regular file) permissions under
    /// `self.state`, copies the file contents into a fresh `MemfdHandle`, and
    /// terminally seals it (`F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK |
    /// F_SEAL_SEAL`) before returning. Subsequent writes, truncates, renames,
    /// or unlinks on the source file cannot affect the returned snapshot.
    pub fn snapshot_exec_memfd(
        &self,
        rel: &str,
        ident: &VfsIdentity,
        max_bytes: u64,
    ) -> Result<(multitask::MemfdHandle, u64), i64> {
        let charge_group = multitask::current_user_job_charge_group();
        let snapshot = {
            let st = self.state.lock();
            let mut cur_ino = ROOT_INO;
            for seg in rel.split('/').filter(|s| !s.is_empty()) {
                let dir = st.inodes.get(&cur_ino).ok_or(LINUX_ENOENT)?;
                let dir_meta = dir.meta(self.mount_id);
                if dir_meta.kind != VfsNodeKind::Directory {
                    return Err(check_errno_notdir());
                }
                if !ident.permits(&dir_meta, X_OK) {
                    return Err(LINUX_EACCES);
                }
                let TmpNodePayload::Directory(children) = &dir.payload else {
                    return Err(check_errno_notdir());
                };
                cur_ino = *children.get(seg).ok_or(LINUX_ENOENT)?;
            }
            let node = st.inodes.get(&cur_ino).ok_or(LINUX_ENOENT)?;
            let meta = node.meta(self.mount_id);
            match meta.kind {
                VfsNodeKind::Directory => return Err(check_errno_isdir()),
                VfsNodeKind::Symlink => return Err(super::types::LINUX_ELOOP),
                VfsNodeKind::Regular => {}
                _ => return Err(LINUX_EACCES),
            }
            if !ident.permits(&meta, X_OK) {
                return Err(LINUX_EACCES);
            }
            let len = node.size();
            if len == 0 {
                return Err(LINUX_ENOEXEC);
            }
            if len > max_bytes {
                return Err(LINUX_EOVERFLOW_EXEC);
            }
            let target_len = usize::try_from(len).map_err(|_| LINUX_EOVERFLOW_EXEC)?;
            let name = alloc::format!("exec-tmpfs:{}:{}", self.mount_point, cur_ino);
            let out = multitask::MemfdHandle::new(name, true, charge_group);
            match &node.payload {
                TmpNodePayload::Regular(FileStorage::Chunks { chunks, .. }) => {
                    let mut stage = Vec::new();
                    stage
                        .try_reserve_exact(MEMFD_PROMOTE_STAGE_BYTES)
                        .map_err(|_| LINUX_ENOMEM)?;
                    let mut stage_start = 0usize;
                    for (&idx, buf) in chunks {
                        let start = usize::try_from(idx.saturating_mul(CHUNK_SIZE as u64))
                            .map_err(|_| LINUX_EOVERFLOW_EXEC)?;
                        let end = (start + CHUNK_SIZE).min(target_len);
                        if end <= start {
                            continue;
                        }
                        let contiguous =
                            !stage.is_empty() && stage_start + stage.len() == start;
                        if !stage.is_empty()
                            && (!contiguous
                                || stage.len() + (end - start) > MEMFD_PROMOTE_STAGE_BYTES)
                        {
                            out.write_at(stage_start, &stage).map_err(map_memfd_err)?;
                            stage.clear();
                        }
                        if stage.is_empty() {
                            stage_start = start;
                        }
                        stage.extend_from_slice(&buf[..end - start]);
                    }
                    if !stage.is_empty() {
                        out.write_at(stage_start, &stage).map_err(map_memfd_err)?;
                    }
                    if out.len() < target_len {
                        out.truncate(target_len).map_err(map_memfd_err)?;
                    }
                }
                TmpNodePayload::Regular(FileStorage::Memfd { handle, .. }) => {
                    let mut stage = vec![0_u8; MEMFD_PROMOTE_STAGE_BYTES.min(target_len)];
                    let mut offset = 0usize;
                    while offset < target_len {
                        let want = stage.len().min(target_len - offset);
                        let got = handle.read_at(offset, &mut stage[..want]);
                        if got == 0 {
                            break;
                        }
                        out.write_at(offset, &stage[..got]).map_err(map_memfd_err)?;
                        offset += got;
                    }
                    if out.len() < target_len {
                        out.truncate(target_len).map_err(map_memfd_err)?;
                    }
                }
                _ => return Err(LINUX_EACCES),
            }
            (out, len)
        };
        let seals = (linux_abi::F_SEAL_WRITE
            | linux_abi::F_SEAL_GROW
            | linux_abi::F_SEAL_SHRINK
            | linux_abi::F_SEAL_SEAL) as u32;
        snapshot.0.add_seals(seals).map_err(map_memfd_err)?;
        Ok(snapshot)
    }
}

fn dst_meta_kind(st: &TmpFsState, ino: u64) -> Option<VfsNodeKind> {
    st.inodes.get(&ino).map(|n| n.kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmpfs_getdents_exchange_and_replace_keep_name_slots() {
        let fs = TmpFs::new(4, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o777);
        let who = VfsIdentity::root();
        let dir = fs.root_ino();
        let TmpOpenTarget::Ino { ino: left, .. } =
            fs.create_regular(dir, "left", 0o600, &who, true).unwrap() else { panic!() };
        let right = fs.symlink(dir, "right", "target", &who).unwrap().ino;
        fs.rename(dir, "left", dir, "right", false, true, &who).unwrap();
        {
            let st = fs.state.lock();
            let TmpNodePayload::Directory(children) = &st.inodes[&dir].payload else { panic!() };
            assert_eq!(children.names["left"], (right, 2));
            assert_eq!(children.names["right"], (left, 3));
            assert_eq!((children.cookies[&2].1, children.cookies[&2].2), (right, VfsNodeKind::Symlink));
            assert_eq!((children.cookies[&3].1, children.cookies[&3].2), (left, VfsNodeKind::Regular));
        }
        fs.rename(dir, "left", dir, "right", false, false, &who).unwrap();
        let st = fs.state.lock();
        let TmpNodePayload::Directory(children) = &st.inodes[&dir].payload else { panic!() };
        assert_eq!(children.names["right"], (right, 3));
        assert!(!children.cookies.contains_key(&2));
        assert_eq!((children.cookies[&3].1, children.cookies[&3].2), (right, VfsNodeKind::Symlink));
    }

    #[test]
    fn tmpfs_getdents_exhausted_cookie_space_rejects_new_name_before_mutation() {
        let fs = TmpFs::new(4, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o777);
        let who = VfsIdentity::root();
        let dir = fs.root_ino();
        assert!(fs.create_regular(dir, "existing", 0o600, &who, true).is_ok());
        {
            let mut st = fs.state.lock();
            let TmpNodePayload::Directory(children) =
                &mut st.inodes.get_mut(&dir).unwrap().payload else { panic!() };
            children.next_cookie = i64::MAX as u64;
        }
        assert!(matches!(
            fs.create_regular(dir, "new", 0o600, &who, true),
            Err(super::super::LINUX_EOVERFLOW)
        ));
        assert_eq!(
            fs.rename(dir, "existing", dir, "new", false, false, &who),
            Err(super::super::LINUX_EOVERFLOW),
        );
        assert!(fs.lookup_child(dir, "existing").unwrap().is_some());
        assert!(fs.lookup_child(dir, "new").unwrap().is_none());
        assert_eq!(fs.state.lock().inodes.len(), 2);
    }

    #[test]
    fn tmpfs_exec_snapshot_seals_and_isolates_from_source_mutation() {
        let fs = TmpFs::new(4, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o1777);
        let user = VfsIdentity {
            euid: 1000,
            egid: 1000,
            umask: 0o022,
            groups: Vec::new(),
            effective_caps: 0,
        };
        let dir = fs.root_ino();
        let TmpOpenTarget::Ino { ino, .. } =
            fs.create_regular(dir, "prog", 0o755, &user, true).unwrap()
        else {
            panic!()
        };
        let original = b"\x7fELF-snapshot-bytes";
        fs.write_at(ino, 0, original).unwrap();
        let required = (linux_abi::F_SEAL_WRITE
            | linux_abi::F_SEAL_GROW
            | linux_abi::F_SEAL_SHRINK
            | linux_abi::F_SEAL_SEAL) as u32;
        // Verify seal contract on a fresh allow_sealing=true MemfdHandle directly
        // (matching snapshot_exec_memfd).
        let seal_probe = multitask::MemfdHandle::new(String::from("exec-seal-probe"), true, None);
        assert!(seal_probe.add_seals(required).is_ok());
        assert_eq!(seal_probe.seals() & required, required);
        assert!(seal_probe.write_at(0, b"Z").is_err());
        match fs.snapshot_exec_memfd("prog", &user, 4096) {
            Ok((snap, len)) => {
                assert_eq!(len, original.len() as u64);
                assert_eq!(snap.seals() & required, required);
                fs.write_at(ino, 0, b"XXXX").unwrap();
                fs.unlink(dir, "prog", &user).unwrap();
                let mut buf = [0_u8; 32];
                assert_eq!(snap.read_at(0, &mut buf[..original.len()]), original.len());
                assert_eq!(&buf[..original.len()], original);
                assert!(snap.write_at(0, b"Z").is_err());
            }
            // Bare host unit tests do not initialize kernel physical frames;
            // verify failure leaves source inode intact and unpromoted.
            Err(err) => {
                assert_eq!(err, LINUX_ENOMEM);
                let mut buf = [0_u8; 32];
                assert_eq!(fs.read_at(ino, 0, &mut buf[..original.len()]).unwrap(), original.len());
                assert_eq!(&buf[..original.len()], original);
            }
        }
    }

    #[test]
    fn tmpfs_exec_snapshot_enforces_kind_size_and_permissions() {
        let fs = TmpFs::new(4, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o1777);
        let owner = VfsIdentity {
            euid: 1000,
            egid: 1000,
            umask: 0,
            groups: Vec::new(),
            effective_caps: 0,
        };
        let other = VfsIdentity {
            euid: 2000,
            egid: 2000,
            umask: 0,
            groups: Vec::new(),
            effective_caps: 0,
        };
        let root_dir = fs.root_ino();
        let TmpOpenTarget::Ino { ino: empty, .. } =
            fs.create_regular(root_dir, "empty", 0o755, &owner, true).unwrap()
        else {
            panic!()
        };
        assert_eq!(fs.snapshot_exec_memfd("empty", &owner, 4096).unwrap_err(), LINUX_ENOEXEC);
        fs.write_at(empty, 0, b"abcd").unwrap();
        assert_eq!(fs.snapshot_exec_memfd("empty", &owner, 3).unwrap_err(), LINUX_EOVERFLOW_EXEC);
        let TmpOpenTarget::Ino { ino: noexec, .. } =
            fs.create_regular(root_dir, "noexec", 0o644, &owner, true).unwrap()
        else {
            panic!()
        };
        fs.write_at(noexec, 0, b"abcd").unwrap();
        assert_eq!(fs.snapshot_exec_memfd("noexec", &owner, 4096).unwrap_err(), LINUX_EACCES);
        let sub = fs.mkdir(root_dir, "priv", 0o700, &owner).unwrap().ino;
        let TmpOpenTarget::Ino { ino: hidden, .. } =
            fs.create_regular(sub, "bin", 0o755, &owner, true).unwrap()
        else {
            panic!()
        };
        fs.write_at(hidden, 0, b"ok").unwrap();
        assert_eq!(fs.snapshot_exec_memfd("priv", &owner, 4096).unwrap_err(), super::super::types::LINUX_EISDIR);
        assert_eq!(fs.snapshot_exec_memfd("priv/bin", &other, 4096).unwrap_err(), LINUX_EACCES);
        // Owner passes all permission/kind/size checks; host harness has no physical frame pool.
        assert_ne!(fs.snapshot_exec_memfd("priv/bin", &owner, 4096).err(), Some(LINUX_EACCES));
    }

    #[test]
    fn inode_map_preserves_entries_across_resize_and_backward_shift_remove() {
        let now = VfsTimestamp::now();
        let make = |ino: u64, mode: u32| TmpInode {
            ino,
            kind: VfsNodeKind::Fifo,
            mode,
            nlink: 1,
            open_refs: 0,
            uid: 0,
            gid: 0,
            atime: now,
            mtime: now,
            ctime: now,
            payload: TmpNodePayload::Special,
        };
        let mut map = InodeMap::new();
        for ino in 1..=200_u64 {
            assert!(map.insert(ino, make(ino, (ino & 0o777) as u32)).is_none());
        }
        assert_eq!(map.len(), 200);
        // Overwrite preserves count and returns previous node.
        let prev = map.insert(42, make(42, 0o755)).expect("replaced inode 42");
        assert_eq!(prev.mode, 42);
        assert_eq!(map.len(), 200);
        assert_eq!(map.get(&42).unwrap().mode, 0o755);
        // Delete every odd inode (exercises backward-shift chains) and re-check all evens.
        for ino in (1..=200_u64).step_by(2) {
            assert_eq!(map.remove(&ino).unwrap().ino, ino);
            assert!(map.remove(&ino).is_none());
        }
        assert_eq!(map.len(), 100);
        for ino in (2..=200_u64).step_by(2) {
            let expected_mode = if ino == 42 { 0o755 } else { (ino & 0o777) as u32 };
            assert_eq!(map[&ino].mode, expected_mode);
        }
        // Re-insert removed keys and confirm full lookup integrity.
        for ino in (1..=200_u64).step_by(2) {
            assert!(map.insert(ino, make(ino, 0o600)).is_none());
        }
        assert_eq!(map.len(), 200);
        assert_eq!(map.get(&1).unwrap().mode, 0o600);
        assert_eq!(map.get(&199).unwrap().mode, 0o600);
    }
}
