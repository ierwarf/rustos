// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: metadata lookup, negative/dir caches, inotify context, and directory listing.
//!
//! - **Owner:** `vfsd` owns mounted filesystem state, clean/write caches,
//!   shared-backing coordination, and open-node tracking behind `VFS_STORAGE`.
//! - **Boundary:** Paths, mount sources, remote IDs, read/write offsets, and
//!   provider proofs from callers or `storaged` are untrusted.
//! - **Lifecycle:** Mounts attach after admission and detach cleanly on reset
//!   or quarantine; unlinked-while-open FAT entries park as bounded orphans.
//! - **Concurrency:** Operations drop `VFS_STORAGE` before synchronous IPC,
//!   dirty drains, or orphan reclaims, and recheck authority on re-entry.
//! - **Failure:** Ambiguous or failed drains, proofs, checkpoints, or volume
//!   calls fail closed with explicit errnos and never fabricate success.
//! - **Forbidden:** Holding `VFS_STORAGE` across cross-service IPC waits,
//!   bypassing permission/proof rechecks, or losing pending orphan custody.
//! - **Evidence:** `vfsd::tests`, `w13_vfsd_dirty_keys`, `fsync_decoupling_tests`,
//!   and `executable_snapshot_marker_binds_source_and_mount_identity`.

use super::super::{
    devmgrd,
    early_system, DirEntry, Metadata, RemoteHandle, RemoteKind, VfsState, EINVAL, EIO, ENOENT, ENOTDIR,
    ESTALE,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str;
use super::super::devmgrd::devmgrd_dir_entries;
use super::super::storage_owner::{
    lock_vfs_storage, VfsStorage,
};
use super::super::util::{encode_dirent_into, path_inode};
use vfsd::mount_table::{
    cache_key_for_mount, CacheKey,
};
use vfsd::cacheable_metadata_errno;



use super::with_active_shared_path_files;
use super::read_plan::try_stateless_proc_virtual_file_len;

pub(super) struct MetadataProbePlan {
    pub(super) mount_id: u64,
    pub(super) mount_generation: u64,
    pub(super) cache_generation: u64,
    pub(super) key: Option<CacheKey>,
    pub(super) path: String,
    pub(super) rel_path: String,
    pub(super) case_policy: storage_core::fs::CasePolicy,
    pub(super) is_immutable: bool,
    pub(super) posix_nodes: bool,
    pub(super) shared_len: Option<u64>,
    pub(super) volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
}

impl MetadataProbePlan {
    pub(super) fn execute(&self) -> Result<Metadata, i32> {
        if self.posix_nodes {
            return self
                .volume
                .metadata(&self.rel_path)
                .map(|meta| VfsStorage::posix_metadata(self.mount_id, meta))
                .map_err(vfsd::map_fs_error);
        }
        match self.volume.metadata(&self.rel_path) {
            Ok(meta) => Ok(Metadata::mounted(
                RemoteKind::from_fs(meta.kind),
                self.shared_len.unwrap_or(meta.len),
                vfsd::path::path_inode_for_policy(self.path.as_bytes(), self.case_policy),
                self.is_immutable,
                meta.mtime,
            )),
            Err(err) => Err(vfsd::map_fs_error(err)),
        }
    }
}

pub(super) enum MetadataLookupPlan {
    Ready(Metadata),
    Probe(MetadataProbePlan),
}

enum DirReadPlan {
    Done((usize, u64, bool)),
    ReadPosixNode {
        mount_point: String,
        node: u64,
        case_policy: storage_core::fs::CasePolicy,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    },
    ReadPosixPath {
        rel_path: String,
        case_policy: storage_core::fs::CasePolicy,
        overlay: Vec<(u64, DirEntry)>,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    },
    ReadMediaPath {
        mount_generation: u64,
        cache_generation: u64,
        key: CacheKey,
        rel_path: String,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    },
}

impl VfsState {
    pub(crate) fn render_getdents_payload(
        handle: &RemoteHandle,
        caller_pid: u64,
        cursor: u64,
        user_len: usize,
        payload: &mut [u8],
    ) -> Result<(usize, u64, bool), i32> {
        if user_len < 24 {
            return Err(EINVAL);
        }
        if handle.kind != RemoteKind::Directory {
            return Err(ENOTDIR);
        }
        // Discover virtual inventory before entering the storage owner: the
        // /dev inventory can make a synchronous call to devmgrd.
        let virtual_entries = if handle.node == 0 {
            virtual_dir_entries(&handle.path, caller_pid)?
        } else {
            None
        };
        let limit = user_len.min(payload.len());
        let plan = lock_vfs_storage().plan_visit_directory(
            handle,
            virtual_entries,
            cursor,
            &mut payload[..limit],
        )?;
        match plan {
            DirReadPlan::Done(result) => Ok(result),
            DirReadPlan::ReadPosixNode {
                mount_point,
                node,
                case_policy,
                volume,
            } => {
                let path = match volume.directory_path_node(node) {
                    Ok(rel) if rel.is_empty() => Some(mount_point),
                    Ok(rel) if mount_point == "/" => Some(format!("/{rel}")),
                    Ok(rel) => Some(format!("{mount_point}/{rel}")),
                    Err(storage_core::FsError::NotFound) => None,
                    Err(err) => return Err(vfsd::map_fs_error(err)),
                };
                let entries: Vec<_> = volume
                    .read_dir_node(node)
                    .map_err(vfsd::map_fs_error)?
                    .into_iter()
                    .map(DirEntry::from_fs)
                    .collect();
                let overlay = lock_vfs_storage().directory_overlay(path.as_deref());
                let (written, end) = visit_directory_entries(
                    cursor,
                    &overlay,
                    case_policy,
                    entries.iter().map(|entry| (entry.cookie, entry)),
                    &mut payload[..limit],
                )?;
                Ok((written, end, false))
            }
            DirReadPlan::ReadPosixPath {
                rel_path,
                case_policy,
                overlay,
                volume,
            } => {
                let entries: Vec<_> = volume
                    .read_dir(&rel_path)
                    .map_err(vfsd::map_fs_error)?
                    .into_iter()
                    .map(DirEntry::from_fs)
                    .collect();
                let (written, end) = visit_directory_entries(
                    cursor,
                    &overlay,
                    case_policy,
                    entries.iter().map(|entry| (entry.cookie, entry)),
                    &mut payload[..limit],
                )?;
                Ok((written, end, false))
            }
            DirReadPlan::ReadMediaPath {
                mount_generation,
                cache_generation,
                key,
                rel_path,
                volume,
            } => {
                let raw_entries = volume.read_dir(&rel_path).map_err(vfsd::map_fs_error)?;
                if !raw_entries
                    .windows(2)
                    .all(|pair| pair[0].cookie < pair[1].cookie)
                {
                    return Err(EIO);
                }
                let entries: Vec<DirEntry> = raw_entries.into_iter().map(DirEntry::from_fs).collect();
                let mut storage = lock_vfs_storage();
                if storage.mount_generation == mount_generation
                    && storage.cache_generation == cache_generation
                {
                    storage.insert_dir_entries_cache(key, entries);
                    storage.visit_directory(handle, None, cursor, &mut payload[..limit])
                } else {
                    // Generation advanced while reading media: render directly
                    // without polluting the newer generation's cache.
                    let resolved = storage.resolve_mount_for_read(&handle.path)?;
                    let overlay = storage.directory_overlay(Some(&handle.path));
                    let (written, end) = visit_directory_entries(
                        cursor,
                        &overlay,
                        resolved.caps.case_policy,
                        entries.iter().map(|entry| (entry.cookie, entry)),
                        &mut payload[..limit],
                    )?;
                    Ok((written, end, false))
                }
            }
        }
    }
}

impl VfsStorage {
    /// Plans a metadata lookup without performing blocking media I/O while
    /// holding `VFS_STORAGE`. Cache hits and virtual paths return `Ready`;
    /// volume misses return a `Probe` to execute outside `VFS_STORAGE`.
    pub(super) fn plan_metadata_lookup(&mut self, path: &str) -> Result<MetadataLookupPlan, i32> {
        let owned = self.tmpfs_owns(path);
        if !owned && (path == "/" || path == "/proc") {
            return Ok(MetadataLookupPlan::Ready(Metadata::plain(
                RemoteKind::Directory,
                0,
                path_inode(path.as_bytes()),
            )));
        }
        if !owned && vfsd::proc_fs::proc_sys_dir_children(path).is_some() {
            return Ok(MetadataLookupPlan::Ready(Metadata::plain(
                RemoteKind::Directory,
                0,
                path_inode(path.as_bytes()),
            )));
        }
        if !owned {
            if let Some(Ok(node)) = vfsd::proc_fs::lookup(path, 0) {
                if vfsd::proc_fs::is_virtual_file(node) {
                    let len = match try_stateless_proc_virtual_file_len(node) {
                        Some(res) => res?,
                        None => self.proc_virtual_file_bytes(node)?.len() as u64,
                    };
                    return Ok(MetadataLookupPlan::Ready(Metadata::plain(
                        RemoteKind::File,
                        len,
                        path_inode(path.as_bytes()),
                    )));
                }
            }
        }
        if owned {
            if let Some(errno) = self.mounts.data_mount_error(path) {
                return Err(errno);
            }
            let (mount, rel_path) = self.mounts.resolve(path).ok_or(ENOENT)?;
            return Ok(MetadataLookupPlan::Probe(MetadataProbePlan {
                mount_id: mount.id,
                mount_generation: self.mount_generation,
                cache_generation: self.cache_generation,
                key: None,
                path: path.to_string(),
                rel_path: rel_path.to_string(),
                case_policy: mount.volume.capabilities().case_policy,
                is_immutable: mount.volume.is_immutable(),
                posix_nodes: true,
                shared_len: None,
                volume: mount.volume.clone(),
            }));
        }
        if path == "/sys" || path.starts_with("/sys/") {
            if let Some(file) = vfsd::proc_fs::sys_virtual_file(path) {
                let len = self.sys_virtual_file_bytes(file, path)?.len() as u64;
                return Ok(MetadataLookupPlan::Ready(Metadata::plain(
                    RemoteKind::File,
                    len,
                    path_inode(path.as_bytes()),
                )));
            }
            if vfsd::proc_fs::sys_dir_children(path).is_some() {
                return Ok(MetadataLookupPlan::Ready(Metadata::plain(
                    RemoteKind::Directory,
                    0,
                    path_inode(path.as_bytes()),
                )));
            }
            return match vfsd::sys_render::lookup(path, crate::render_identity().as_ref()) {
                Some(vfsd::sys_render::SysNode::Dir(_)) => Ok(MetadataLookupPlan::Ready(
                    Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())),
                )),
                Some(vfsd::sys_render::SysNode::Symlink(target)) => Ok(MetadataLookupPlan::Ready(
                    Metadata::plain(
                        RemoteKind::Symlink,
                        target.len() as u64,
                        path_inode(path.as_bytes()),
                    ),
                )),
                _ => Err(ENOENT),
            };
        }
        self.invalidate_caches_if_remounted();
        if let Some(len) = early_system::file_len(path)? {
            return Ok(MetadataLookupPlan::Ready(Metadata::plain(
                RemoteKind::File,
                len,
                path_inode(path.as_bytes()),
            )));
        }
        self.prepare_mount_lookup(path)?;
        let (mount, rel_path) = self.mounts.resolve(path).ok_or(ENOENT)?;
        let case_policy = mount.volume.capabilities().case_policy;
        let key = cache_key_for_mount(mount.id, case_policy, rel_path);
        if self.is_pending_unlink_key(&key) {
            return Err(ENOENT);
        }
        let shared_len =
            with_active_shared_path_files(self.mount_generation, |shared| shared.len_of(&key))
                .flatten();
        if let Some(entry) = self.metadata_cache.get(&key).copied() {
            self.metadata_cache_lru.touch(&key);
            return match (entry, shared_len) {
                (Ok(mut meta), Some(len)) => {
                    meta.len = len;
                    Ok(MetadataLookupPlan::Ready(meta))
                }
                (Ok(meta), None) => Ok(MetadataLookupPlan::Ready(meta)),
                (Err(errno), _) => Err(errno),
            };
        }
        Ok(MetadataLookupPlan::Probe(MetadataProbePlan {
            mount_id: mount.id,
            mount_generation: self.mount_generation,
            cache_generation: self.cache_generation,
            key: Some(key),
            path: path.to_string(),
            rel_path: rel_path.to_string(),
            case_policy,
            is_immutable: mount.volume.is_immutable(),
            posix_nodes: false,
            shared_len,
            volume: mount.volume.clone(),
        }))
    }

    pub(super) fn commit_metadata_probe(
        &mut self,
        probe: MetadataProbePlan,
        result: Result<Metadata, i32>,
    ) {
        let Some(key) = probe.key else {
            return;
        };
        if self.mount_generation != probe.mount_generation
            || self.cache_generation != probe.cache_generation
            || self.is_pending_unlink_key(&key)
        {
            return;
        }
        if result.is_ok()
            || result
                .as_ref()
                .is_err_and(|errno| cacheable_metadata_errno(*errno))
        {
            self.insert_metadata_cache(key, result);
        }
    }

    fn plan_visit_directory(
        &mut self,
        handle: &RemoteHandle,
        virtual_entries: Option<Vec<DirEntry>>,
        cursor: u64,
        payload: &mut [u8],
    ) -> Result<DirReadPlan, i32> {
        use storage_core::fs::CasePolicy;
        self.ensure_tmpfs_mounts();
        if let Some(entries) = virtual_entries {
            let (written, end) = visit_directory_entries(
                cursor,
                &self.directory_overlay(Some(&handle.path)),
                CasePolicy::Exact,
                entries.iter().enumerate().map(|(i, entry)| (i as u64 + 1, entry)),
                payload,
            )?;
            return Ok(DirReadPlan::Done((written, end, false)));
        }
        if handle.node != 0 {
            let mount = self.mounts.by_id(handle.mount_id).ok_or(ESTALE)?;
            return Ok(DirReadPlan::ReadPosixNode {
                mount_point: mount.mount_point.clone(),
                node: handle.node,
                case_policy: mount.volume.capabilities().case_policy,
                volume: mount.volume.clone(),
            });
        }
        let resolved = self.resolve_mount_for_read(&handle.path)?;
        let caps = resolved.caps;
        if caps.posix_nodes() {
            let overlay = self.directory_overlay(Some(&handle.path));
            return Ok(DirReadPlan::ReadPosixPath {
                rel_path: resolved.rel_path.clone(),
                case_policy: caps.case_policy,
                overlay,
                volume: resolved.volume.clone(),
            });
        }
        if !self.dir_entries_cache.contains_key(&resolved.key) {
            return Ok(DirReadPlan::ReadMediaPath {
                mount_generation: self.mount_generation,
                cache_generation: self.cache_generation,
                key: resolved.key.clone(),
                rel_path: resolved.rel_path.clone(),
                volume: resolved.volume.clone(),
            });
        }
        self.visit_directory(handle, None, cursor, payload)
            .map(DirReadPlan::Done)
    }

    pub(crate) fn metadata(&mut self, path: &str) -> Result<Metadata, i32> {
        let owned = self.tmpfs_owns(path);
        if !owned && (path == "/" || path == "/proc") {
            return Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())));
        }
        if !owned && vfsd::proc_fs::proc_sys_dir_children(path).is_some() {
            return Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())));
        }
        if !owned {
            if let Some(Ok(node)) = vfsd::proc_fs::lookup(path, 0) {
                if vfsd::proc_fs::is_virtual_file(node) {
                    let len = match try_stateless_proc_virtual_file_len(node) {
                        Some(res) => res?,
                        None => self.proc_virtual_file_bytes(node)?.len() as u64,
                    };
                    return Ok(Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes())));
                }
            }
        }
        if owned {
            // Memory filesystem: authoritative and mutable, so never cached.
            // tmpfs_owns already admitted this mount. No path-keyed cache is
            // used here, so avoid constructing relative/parent/cache Strings
            // and cloning the volume for every search-permission check.
            if let Some(errno) = self.mounts.data_mount_error(path) {
                return Err(errno);
            }
            let (mount, rel_path) = self.mounts.resolve(path).ok_or(ENOENT)?;
            return mount.volume
                .metadata(rel_path)
                .map(|meta| Self::posix_metadata(mount.id, meta))
                .map_err(vfsd::map_fs_error);
        }
        if path == "/sys" || path.starts_with("/sys/") {
            if let Some(file) = vfsd::proc_fs::sys_virtual_file(path) {
                let len = self.sys_virtual_file_bytes(file, path)?.len() as u64;
                return Ok(Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes())));
            }
            if vfsd::proc_fs::sys_dir_children(path).is_some() {
                return Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())));
            }
            return match vfsd::sys_render::lookup(path, crate::render_identity().as_ref()) {
                Some(vfsd::sys_render::SysNode::Dir(_)) => {
                    Ok(Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes())))
                }
                Some(vfsd::sys_render::SysNode::Symlink(target)) => {
                    Ok(Metadata::plain(RemoteKind::Symlink, target.len() as u64, path_inode(path.as_bytes())))
                }
                _ => Err(ENOENT),
            };
        }
        if devmgrd::owns_virtual_path(path) {
            // Compound namespace mutations still use their storage-locked
            // observation; metadata-only entry points use `path_metadata`.
            return devmgrd::metadata(path);
        }
        self.invalidate_caches_if_remounted();
        if let Some(len) = early_system::file_len(path)? {
            // Never cached: this answer is a table lookup, and a `(0, path)`
            // entry has no reader, so inserting one only evicts useful entries
            // when the bounded cache fills.
            return Ok(Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes())));
        }
        // Metadata does not retain the volume or use the parent key.
        self.prepare_mount_lookup(path)?;
        let (mount, rel_path) = self.mounts.resolve(path).ok_or(ENOENT)?;
        let case_policy = mount.volume.capabilities().case_policy;
        let key = cache_key_for_mount(mount.id, case_policy, rel_path);
        if self.is_pending_unlink_key(&key) {
            return Err(ENOENT);
        }
        let shared_len =
            with_active_shared_path_files(self.mount_generation, |shared| shared.len_of(&key))
                .flatten();
        if let Some(entry) = self.metadata_cache.get(&key).copied() {
            self.metadata_cache_lru.touch(&key);
            return match (entry, shared_len) {
                (Ok(mut meta), Some(len)) => {
                    meta.len = len;
                    Ok(meta)
                }
                (other, _) => other,
            };
        }
        let result = match mount.volume.metadata(rel_path) {
            Ok(meta) => Ok(Metadata::mounted(
                RemoteKind::from_fs(meta.kind),
                shared_len.unwrap_or(meta.len),
                vfsd::path::path_inode_for_policy(path.as_bytes(), case_policy),
                mount.volume.is_immutable(),
                meta.mtime,
            )),
            Err(err) => Err(vfsd::map_fs_error(err)),
        };
        if result.is_ok()
            || result
                .as_ref()
                .is_err_and(|errno| cacheable_metadata_errno(*errno))
        {
            self.insert_metadata_cache(key, result);
        }
        result
    }

    /// Negative and positive answers are keyed by `(mount_id, canonical_rel_path)`,
    /// so the cache must have a hard entry bound or a path-probing client could
    /// exhaust the namespace service heap.
    pub(crate) fn insert_metadata_cache(&mut self, key: CacheKey, result: Result<Metadata, i32>) {
        // Replacing an existing answer does not grow the cache, so it must not
        // evict an unrelated entry.
        while !self.metadata_cache.contains_key(&key)
            && self.metadata_cache.len() >= vfsd::METADATA_CACHE_MAX_ENTRIES
        {
            let Some(evict_key) = self.metadata_cache_lru.pop_lru() else {
                self.metadata_cache.clear();
                self.metadata_neg_ancestors.clear();
                break;
            };
            self.metadata_cache.remove(&evict_key);
        }
        self.metadata_cache_lru.touch(&key);
        if result.is_err() {
            self.metadata_neg_ancestors.insert_ancestors(&key);
        }
        self.metadata_cache.insert(key, result);
    }

    pub(crate) fn inotify_target_for_path(
        &mut self,
        path: &str,
        only_dir: bool,
    ) -> Result<vfsd::inotify::WatchTarget, i32> {
        let meta = self.metadata(path)?;
        let is_dir = meta.kind == RemoteKind::Directory;
        if only_dir && !is_dir {
            return Err(ENOTDIR);
        }
        let (mount_id, mount_generation, node) = if let Ok((mid, _, _, _, _, _, _, _)) = self.resolve_mount(path) {
            (mid, self.mount_generation, meta.fs.map_or(0, |f| f.node_id))
        } else {
            (0, 1, 0)
        };
        Ok(vfsd::inotify::WatchTarget {
            mount_id,
            mount_generation,
            node,
            canonical_path: path.to_string(),
            is_dir,
        })
    }

    pub(crate) fn insert_dir_entries_cache(&mut self, key: CacheKey, entries: Vec<DirEntry>) {
        while !self.dir_entries_cache.contains_key(&key)
            && self.dir_entries_cache.len() >= vfsd::DIR_ENTRIES_CACHE_MAX_ENTRIES
        {
            let Some(evict_key) = self.dir_entries_cache_lru.pop_lru() else {
                self.dir_entries_cache.clear();
                break;
            };
            self.dir_entries_cache.remove(&evict_key);
        }
        self.dir_entries_cache_lru.touch(&key);
        self.dir_entries_cache.insert(key, vfsd::directory::CachedDirectory::new(entries));
    }

    /// Returns `(mount_id, mount_generation, node, parent_node, is_dir)` for `path`.
    pub(crate) fn inotify_path_context_locked(&mut self, path: &str) -> (u64, u64, u64, u64, bool) {
        let Ok(resolved) = self.resolve_mount_for_read(path) else {
            let meta = self.metadata(path).ok();
            let is_dir = meta.is_some_and(|m| m.kind == RemoteKind::Directory);
            let node = meta.and_then(|m| m.fs.map(|f| f.node_id)).unwrap_or(0);
            return (0, 1, node, 0, is_dir);
        };
        let rel = resolved.rel_path.as_str();
        if let Some(Ok((meta, parent_node))) = resolved
            .read_map_source
            .as_ref()
            .and_then(|rms| rms.metadata_and_parent(rel))
        {
            let is_dir = meta.kind == storage_core::fs::FsNodeKind::Directory;
            return (
                resolved.mount_id,
                self.mount_generation,
                meta.node_id,
                if path == "/" || rel.is_empty() { 0 } else { parent_node },
                is_dir,
            );
        }
        let meta = resolved.volume.metadata(rel).ok();
        let is_dir = meta.is_some_and(|m| m.kind == storage_core::fs::FsNodeKind::Directory);
        let node = meta.map_or(0, |m| m.node_id);
        let parent_node = if path == "/" || rel.is_empty() {
            0
        } else if let Some(pos) = rel.rfind('/') {
            let parent_rel = &rel[..pos];
            resolved
                .volume
                .metadata(parent_rel)
                .ok()
                .map_or(0, |m| m.node_id)
        } else {
            // Direct child of this mount's root directory: node_id 1 on FAT.
            resolved.volume.metadata("").ok().map_or(0, |m| m.node_id)
        };
        (resolved.mount_id, self.mount_generation, node, parent_node, is_dir)
    }

    pub(crate) fn visit_directory(
        &mut self,
        handle: &RemoteHandle,
        virtual_entries: Option<Vec<DirEntry>>,
        cursor: u64,
        payload: &mut [u8],
    ) -> Result<(usize, u64, bool), i32> {
        use storage_core::fs::CasePolicy;
        self.ensure_tmpfs_mounts();
        if let Some(entries) = virtual_entries {
            let (written, end) = visit_directory_entries(
                cursor, &self.directory_overlay(Some(&handle.path)), CasePolicy::Exact,
                entries.iter().enumerate().map(|(i, entry)| (i as u64 + 1, entry)), payload,
            )?;
            return Ok((written, end, false));
        }
        if handle.node != 0 {
            let mount = self.mounts.by_id(handle.mount_id).ok_or(ESTALE)?;
            let path = match mount.volume.directory_path_node(handle.node) {
                Ok(rel) if rel.is_empty() => Some(mount.mount_point.clone()),
                Ok(rel) if mount.mount_point == "/" => Some(format!("/{rel}")),
                Ok(rel) => Some(format!("{}/{rel}", mount.mount_point)),
                // An open directory may be detached. Do not inject mounts
                // using its former name (which can now refer to another node).
                Err(storage_core::FsError::NotFound) => None,
                Err(err) => return Err(vfsd::map_fs_error(err)),
            };
            let entries: Vec<_> = mount.volume.read_dir_node(handle.node)
                .map_err(vfsd::map_fs_error)?.into_iter().map(DirEntry::from_fs).collect();
            let (written, end) = visit_directory_entries(
                cursor, &self.directory_overlay(path.as_deref()), mount.volume.capabilities().case_policy,
                entries.iter().map(|entry| (entry.cookie, entry)), payload,
            )?;
            return Ok((written, end, false));
        }
        let resolved = self.resolve_mount_for_read(&handle.path)?;
        let (mount_id, caps, key) = (resolved.mount_id, resolved.caps, &resolved.key);
        let (rel_path, volume) = (&resolved.rel_path, &resolved.volume);
        // The second call after a complete FAT page normally probes EOF.
        // All overlay cookies precede backing cookies; once past the last
        // position neither shadowing nor a visibility filter can add rows.
        // Recheck the live listing under the owner lock on *every* call:
        // mutation or remount removes it and must force fresh enumeration.
        if !caps.posix_nodes() && cursor >= vfsd::directory::FILE_COOKIE_BASE
            && self.dir_entries_cache.get(key).is_some_and(|cached| {
                cached.entries().last().is_none_or(|last| {
                    vfsd::directory::backing_cookie(last.cookie).is_some_and(|end| cursor >= end)
                })
            })
        {
            self.dir_entries_cache_lru.touch(key);
            return Ok((0, cursor, false));
        }
        let overlay = self.directory_overlay(Some(&handle.path));
        if caps.posix_nodes() {
            let entries: Vec<_> = volume.read_dir(rel_path).map_err(vfsd::map_fs_error)?
                .into_iter().map(DirEntry::from_fs).collect();
            let (written, end) = visit_directory_entries(
                cursor, &overlay, caps.case_policy, entries.iter().map(|entry| (entry.cookie, entry)), payload,
            )?;
            return Ok((written, end, false));
        }
        let cached = if let Some(entries) = self.dir_entries_cache.get_mut(key) {
            self.dir_entries_cache_lru.touch(key);
            entries
        } else {
            let entries = volume.read_dir(rel_path).map_err(vfsd::map_fs_error)?;
            // Directory positions are stable, strictly increasing offsets;
            // validate once, before admitting a snapshot for binary seeks.
            if !entries.windows(2).all(|pair| pair[0].cookie < pair[1].cookie) {
                return Err(EIO);
            }
            self.insert_dir_entries_cache(key.clone(), entries.into_iter().map(DirEntry::from_fs).collect());
            self.dir_entries_cache.get_mut(key).ok_or(EIO)?
        };
        let hide_failed_data = handle.path == vfsd::drive_letters::DRIVES_ROOT
            && self.mounts.data_mount_error(vfsd::drive_letters::DRIVE_C_MOUNT).is_some();
        // Avoid scanning `open_nodes` or constructing per-entry keys when no
        // open node is pending unlink (common case).
        let has_pending_unlink =
            self.pending_unlink_count != 0 || !self.pending_orphan_reclaims.is_empty();
        if overlay.is_empty() && !hide_failed_data && !has_pending_unlink {
            let (written, end) = cached.unfiltered_page(cursor, payload, |entry| entry.cookie, |entries, dest| {
                visit_directory_entries(cursor, &[], caps.case_policy,
                    entries.iter().map(|entry| (entry.cookie, entry)), dest)
            })?;
            let eof = cached.entries().last().is_none_or(|last| {
                vfsd::directory::backing_cookie(last.cookie).is_some_and(|last_end| end >= last_end)
            });
            return Ok((written, end, eof));
        }
        let open_nodes = &self.open_nodes;
        let pending_reclaims = &self.pending_orphan_reclaims;
        let remaining = vfsd::directory::backing_suffix(cached.entries(), cursor, |entry| entry.cookie);
        let visible = remaining.iter().filter(|entry| {
            // A configured but failed data mount must not masquerade as a
            // same-name placeholder on the carrier filesystem.
            if hide_failed_data && entry.name.eq_ignore_ascii_case("C") {
                return false;
            }
            if !has_pending_unlink {
                return true;
            }
            let child_rel = if rel_path.is_empty() { entry.name.clone() }
                else { format!("{rel_path}/{}", entry.name) };
            let child = cache_key_for_mount(mount_id, caps.case_policy, &child_rel);
            !open_nodes.get(&child).is_some_and(|node| node.pending_unlink)
                && !pending_reclaims.blocks_path(&child)
        });
        let (written, end) = visit_directory_entries(cursor, &overlay, caps.case_policy,
            visible.map(|entry| (entry.cookie, entry)), payload)?;
        Ok((written, end, false))
    }

    pub(crate) fn directory_overlay(&self, path: Option<&str>) -> Vec<(u64, DirEntry)> {
        let Some(path) = path else { return Vec::new() };
        const ROOT_VIRTUAL: [&str; 3] = ["dev", "proc", "sys"];
        let mut entries = Vec::new();
        if path == "/" {
            entries.extend(ROOT_VIRTUAL.iter().enumerate().map(|(i, name)|
                (i as u64 + 1, DirEntry::new(name, RemoteKind::Directory))));
        }
        entries.extend(self.mounts.submounts_at(path).into_iter().filter_map(|(id, name)| {
            if path == "/" && ROOT_VIRTUAL.contains(&name) { return None; }
            let cookie = id.checked_add(ROOT_VIRTUAL.len() as u64)?;
            (cookie < vfsd::directory::FILE_COOKIE_BASE)
                .then(|| (cookie, DirEntry::new(name, RemoteKind::Directory)))
        }));
        entries
    }
}

pub(crate) fn visit_directory_entries<'a>(
    cursor: u64,
    overlay: &'a [(u64, DirEntry)],
    case_policy: storage_core::fs::CasePolicy,
    entries: impl IntoIterator<Item = (u64, &'a DirEntry)>,
    payload: &mut [u8],
) -> Result<(usize, u64), i32> {
    let mut written = 0;
    let mut next = cursor;
    vfsd::directory::visit_merged_borrowed(cursor, overlay, entries, |a, b| match case_policy {
        storage_core::fs::CasePolicy::Exact => a.name == b.name,
        storage_core::fs::CasePolicy::AsciiInsensitive => a.name.eq_ignore_ascii_case(&b.name),
        storage_core::fs::CasePolicy::UnicodePreservingInsensitive =>
            a.name.eq_ignore_ascii_case(&b.name) || a.name.to_lowercase() == b.name.to_lowercase(),
    }, |cookie, entry| {
        let Some(len) = encode_dirent_into(entry, cookie, &mut payload[written..]) else {
            return if written == 0 { Err(EINVAL) } else { Ok(false) };
        };
        written += len;
        next = cookie;
        Ok(true)
    })?;
    Ok((written, next))
}

/// The virtual directories here and devmgrd's advertised device directory
/// are fixed tables. Their slots are stable within a running image.
pub(crate) fn virtual_dir_entries(path: &str, caller_pid: u64) -> Result<Option<Vec<DirEntry>>, i32> {
    if matches!(path, "/dev" | "/dev/input" | "/dev/dri") {
        return devmgrd_dir_entries(path).map(Some);
    }
    if path == "/proc" {
        return Ok(Some(["cpuinfo", "filesystems", "meminfo", "mounts", "self", "sys", "uptime"].into_iter()
            .map(|name| DirEntry::new(name, match name {
                "self" => RemoteKind::Symlink,
                "sys" => RemoteKind::Directory,
                _ => RemoteKind::File,
            }))
            .collect()));
    }
    if let Some(children) = vfsd::proc_fs::proc_sys_dir_children(path) {
        return Ok(Some(children.iter().map(|&(name, dt)| {
            DirEntry::new(name, if dt == rustos_user_abi::procfs::DT_DIR {
                RemoteKind::Directory
            } else {
                RemoteKind::File
            })
        }).collect()));
    }
    if let Some(Ok(node @ (vfsd::proc_fs::ProcNode::PidDir | vfsd::proc_fs::ProcNode::SelfLink
        | vfsd::proc_fs::ProcNode::NsDir))) = vfsd::proc_fs::lookup(path, caller_pid)
    {
        let entries = if node == vfsd::proc_fs::ProcNode::NsDir { vfsd::proc_fs::ns_dir_entries() }
            else { vfsd::proc_fs::pid_dir_entries() };
        return Ok(Some(entries.into_iter().map(|(name, kind)| DirEntry::new(name, match kind {
            rustos_user_abi::procfs::DT_DIR => RemoteKind::Directory,
            rustos_user_abi::procfs::DT_LNK => RemoteKind::Symlink,
            _ => RemoteKind::File,
        })).collect()));
    }
    if let Some(children) = vfsd::proc_fs::sys_dir_children(path) {
        return Ok(Some(children.iter().map(|name| {
            let child = format!("{path}/{name}");
            let kind = if vfsd::proc_fs::sys_virtual_file(&child).is_some() { RemoteKind::File }
                else { RemoteKind::Directory };
            DirEntry::new(name, kind)
        }).collect()));
    }
    if let Some(vfsd::sys_render::SysNode::Dir(entries)) =
        vfsd::sys_render::lookup(path, crate::render_identity().as_ref())
    {
        return Ok(Some(entries.into_iter().map(|(name, kind)| DirEntry::new(&name, match kind {
            vfsd::sys_render::SysKind::Dir => RemoteKind::Directory,
            vfsd::sys_render::SysKind::File => RemoteKind::File,
            vfsd::sys_render::SysKind::Symlink => RemoteKind::Symlink,
        })).collect()));
    }
    if path.starts_with("/sys/") { return Err(ENOENT); }
    Ok(None)
}
