// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: mount open/close lifecycle, orphan parking, and pending orphan reclaim.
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

use super::super::storage_owner;
use super::super::{
    block, clean_cache, debug_line, Metadata, RemoteKind, EAGAIN, EBUSY, EINVAL, EISDIR,
    ELOOP, ENOENT, ENOTDIR, ENXIO, EOPNOTSUPP, EROFS,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str;
use storage_core::fs::{FsCreateAttrs, FsNodeKind, FsOpenOptions};
use super::super::storage_owner::{
    lock_vfs_storage, ReadResolveEntry, VfsStorage,
};
use super::super::util::path_inode;
use vfsd::mount_table::{
    cache_key_for_mount, parent_rel_path, CacheKey, OpenNodeState,
};



use super::{
    has_pending_orphan_reclaims, reclaim_diag_due,
    shared_path_files_has_key, sync_pending_orphan_reclaim_atomics, with_active_shared_path_files, OpenInotifyContext, OpenMountResult,
    PendingOrphanReclaimItem,
};
use super::shared_backing::{
    flush_dirty_batch_unlocked, flush_shared_entry_for_key,
};

impl VfsStorage {
    /// Prepares and executes an `open`/`openat` on a mounted volume without
    /// holding `VFS_STORAGE` across FAT `storaged` media IPC.
    ///
    /// Returns `(OpenMountResult, VfsStorageGuard)` so delegated open
    /// publication can immediately commit `open_nodes` under the same short
    /// post-I/O `VFS_STORAGE` hold without an extra lock round-trip.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_on_mount_unlocked(
        abs_path: &str,
        opts: FsOpenOptions,
        dir_only: bool,
        attrs: FsCreateAttrs,
        drain_held: bool,
        want_create_verdict: bool,
    ) -> Result<Option<(OpenMountResult, storage_owner::VfsStorageGuard)>, i32> {
        enum OpenPlan {
            Immediate(OpenMountResult, storage_owner::VfsStorageGuard),
            RetryUnderDrain,
            MediaDirOnly {
                mount_generation: u64,
                resolved: alloc::sync::Arc<ReadResolveEntry>,
            },
            MediaReadOnlyProbe {
                resolved: alloc::sync::Arc<ReadResolveEntry>,
            },
            MediaOpen {
                mount_generation: u64,
                resolved: alloc::sync::Arc<ReadResolveEntry>,
            },
        }

        let plan = {
            let mut storage = lock_vfs_storage();
            let resolved = storage.resolve_mount_for_read(abs_path)?;
            let mount_id = resolved.mount_id;
            let rel_path = &resolved.rel_path;
            let key = &resolved.key;
            let caps = resolved.caps;
            if caps.posix_nodes() {
                let (mount_id, metadata, reset_live_len) =
                    Self::open_posix_node(mount_id, rel_path, &*resolved.volume, opts, dir_only, attrs)?;
                OpenPlan::Immediate(
                    OpenMountResult {
                        mount_id,
                        metadata,
                        reset_live_len,
                        resolved: Some(resolved),
                        inotify: None,
                        created_override: None,
                    },
                    storage,
                )
            } else if storage.is_pending_unlink_key(key) {
                return Err(if opts.create { EBUSY } else { ENOENT });
            } else if dir_only {
                if opts.write || opts.create || opts.truncate {
                    return Err(EISDIR);
                }
                OpenPlan::MediaDirOnly {
                    mount_generation: storage.mount_generation,
                    resolved,
                }
            } else if (opts.create || opts.truncate || opts.write) && caps.read_only {
                OpenPlan::MediaReadOnlyProbe { resolved }
            } else if opts.truncate && !storage.try_drain_dirty_key(&key.clone(), drain_held)? {
                OpenPlan::RetryUnderDrain
            } else {
                let mount_generation = storage.mount_generation;
                if opts.create || opts.truncate {
                    let key_owned = key.clone();
                    let parent_owned = resolved.parent_key.clone();
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&key_owned, parent_owned.as_ref());
                }
                OpenPlan::MediaOpen {
                    mount_generation,
                    resolved,
                }
            }
        };

        match plan {
            OpenPlan::Immediate(opened, storage) => Ok(Some((opened, storage))),
            OpenPlan::RetryUnderDrain => Ok(None),
            OpenPlan::MediaReadOnlyProbe { resolved } => {
                if let Ok(meta) = resolved.volume.metadata(&resolved.rel_path) {
                    if meta.kind == FsNodeKind::Directory && opts.write {
                        return Err(EISDIR);
                    }
                }
                Err(EROFS)
            }
            OpenPlan::MediaDirOnly {
                mount_generation,
                resolved,
            } => {
                let (meta, parent_node) = match resolved
                    .read_map_source
                    .as_ref()
                    .and_then(|rms| rms.metadata_and_parent(&resolved.rel_path))
                {
                    Some(res) => res.map_err(vfsd::map_fs_error)?,
                    None => (
                        resolved
                            .volume
                            .metadata(&resolved.rel_path)
                            .map_err(vfsd::map_fs_error)?,
                        0,
                    ),
                };
                if meta.kind != FsNodeKind::Directory {
                    return Err(ENOTDIR);
                }
                let storage = lock_vfs_storage();
                if storage.mount_generation != mount_generation {
                    return Err(EAGAIN);
                }
                let inotify = resolved.read_map_source.is_some().then_some(OpenInotifyContext {
                    created: false,
                    mount_id: resolved.mount_id,
                    mount_generation: storage.mount_generation,
                    node: meta.node_id,
                    parent_node,
                    is_dir: true,
                });
                let opened = OpenMountResult {
                    mount_id: resolved.mount_id,
                    metadata: Metadata::mounted(
                        RemoteKind::Directory,
                        0,
                        path_inode(abs_path.as_bytes()),
                        resolved.is_immutable,
                        meta.mtime,
                    ),
                    reset_live_len: false,
                    resolved: Some(resolved),
                    inotify,
                    created_override: Some(false),
                };
                Ok(Some((opened, storage)))
            }
            OpenPlan::MediaOpen {
                mount_generation,
                resolved,
            } => {
                let rel_path = &resolved.rel_path;
                let (fs_meta, created, parent_node_id, has_fat_detail) = match resolved
                    .read_map_source
                    .as_ref()
                    .and_then(|rms| rms.open_prepare_detailed(rel_path, opts))
                {
                    Some(res) => {
                        let outcome = res.map_err(vfsd::map_fs_error)?;
                        (outcome.metadata, outcome.created, outcome.parent_node_id, true)
                    }
                    None => {
                        let existed = if want_create_verdict && opts.create && !opts.create_new {
                            Some(resolved.volume.metadata(rel_path).is_ok())
                        } else if opts.create_new {
                            Some(false)
                        } else {
                            None
                        };
                        let meta = resolved
                            .volume
                            .open_prepare(rel_path, opts)
                            .map_err(vfsd::map_fs_error)?;
                        (meta, existed.is_some_and(|e| !e), 0, false)
                    }
                };
                let mut storage = lock_vfs_storage();
                if storage.mount_generation != mount_generation {
                    return Err(EAGAIN);
                }
                let key = &resolved.key;
                if opts.create || opts.truncate {
                    let key_owned = key.clone();
                    let parent_owned = resolved.parent_key.clone();
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&key_owned, parent_owned.as_ref());
                }
                let mut live_len = fs_meta.len;
                if let Some(res) = with_active_shared_path_files(storage.mount_generation, |shared| {
                    if opts.truncate {
                        shared.truncate(key, 0).map(Ok)
                    } else {
                        shared.len_of(key).map(Err)
                    }
                })
                .flatten()
                {
                    match res {
                        Ok(trunc_res) => live_len = trunc_res.map_err(vfsd::map_fs_error)?,
                        Err(len) => live_len = len,
                    }
                }
                let kind = match fs_meta.kind {
                    FsNodeKind::File | FsNodeKind::Symlink | FsNodeKind::Socket | FsNodeKind::Fifo => {
                        RemoteKind::File
                    }
                    FsNodeKind::Directory => RemoteKind::Directory,
                };
                let inotify = has_fat_detail.then_some(OpenInotifyContext {
                    created,
                    mount_id: resolved.mount_id,
                    mount_generation: storage.mount_generation,
                    node: fs_meta.node_id,
                    parent_node: parent_node_id,
                    is_dir: kind == RemoteKind::Directory,
                });
                let created_override = (want_create_verdict && !has_fat_detail).then_some(created);
                let opened = OpenMountResult {
                    mount_id: resolved.mount_id,
                    metadata: Metadata::mounted(
                        kind,
                        live_len,
                        vfsd::path::path_inode_for_policy(abs_path.as_bytes(), resolved.caps.case_policy),
                        resolved.is_immutable,
                        fs_meta.mtime,
                    ),
                    reset_live_len: opts.truncate,
                    resolved: Some(resolved),
                    inotify,
                    created_override,
                };
                Ok(Some((opened, storage)))
            }
        }
    }

    pub(crate) fn open_on_mount(
        &mut self,
        abs_path: &str,
        opts: FsOpenOptions,
        dir_only: bool,
        attrs: FsCreateAttrs,
    ) -> Result<OpenMountResult, i32> {
        self.open_on_mount_with_drain(abs_path, opts, dir_only, attrs, false, false)
            .and_then(|opt| opt.ok_or(EAGAIN))
    }

    pub(crate) fn open_on_mount_with_drain(
        &mut self,
        abs_path: &str,
        opts: FsOpenOptions,
        dir_only: bool,
        attrs: FsCreateAttrs,
        drain_held: bool,
        want_create_verdict: bool,
    ) -> Result<Option<OpenMountResult>, i32> {
        let resolved = self.resolve_mount_for_read(abs_path)?;
        let mount_id = resolved.mount_id;
        let rel_path = &resolved.rel_path;
        let key = &resolved.key;
        let parent_key = resolved.parent_key.as_ref();
        let caps = resolved.caps;
        let volume = &resolved.volume;
        if caps.posix_nodes() {
            return Self::open_posix_node(mount_id, rel_path, &**volume, opts, dir_only, attrs)
                .map(|(mount_id, metadata, reset_live_len)| {
                    Some(OpenMountResult {
                        mount_id,
                        metadata,
                        reset_live_len,
                        resolved: Some(resolved.clone()),
                        inotify: None,
                        created_override: None,
                    })
                });
        }
        if self.is_pending_unlink_key(key) {
            return Err(if opts.create { EBUSY } else { ENOENT });
        }
        if dir_only {
            if opts.write || opts.create || opts.truncate {
                return Err(EISDIR);
            }
            let (meta, parent_node) = match resolved
                .read_map_source
                .as_ref()
                .and_then(|rms| rms.metadata_and_parent(rel_path))
            {
                Some(res) => res.map_err(vfsd::map_fs_error)?,
                None => (volume.metadata(rel_path).map_err(vfsd::map_fs_error)?, 0),
            };
            if meta.kind != FsNodeKind::Directory {
                return Err(ENOTDIR);
            }
            let inotify = resolved.read_map_source.is_some().then_some(OpenInotifyContext {
                created: false,
                mount_id,
                mount_generation: self.mount_generation,
                node: meta.node_id,
                parent_node,
                is_dir: true,
            });
            return Ok(Some(OpenMountResult {
                mount_id,
                metadata: Metadata::mounted(
                    RemoteKind::Directory,
                    0,
                    path_inode(abs_path.as_bytes()),
                    resolved.is_immutable,
                    meta.mtime,
                ),
                reset_live_len: false,
                resolved: Some(resolved),
                inotify,
                created_override: Some(false),
            }));
        }
        if (opts.create || opts.truncate || opts.write) && caps.read_only {
            if let Ok(meta) = volume.metadata(rel_path) {
                if meta.kind == FsNodeKind::Directory && opts.write {
                    return Err(EISDIR);
                }
            }
            return Err(EROFS);
        }
        if opts.truncate {
            let key_owned = key.clone();
            if !self.try_drain_dirty_key(&key_owned, drain_held)? {
                return Ok(None);
            }
        }
        let (fs_meta, created, parent_node_id, has_fat_detail) = match resolved
            .read_map_source
            .as_ref()
            .and_then(|rms| rms.open_prepare_detailed(rel_path, opts))
        {
            Some(res) => {
                let outcome = res.map_err(vfsd::map_fs_error)?;
                (outcome.metadata, outcome.created, outcome.parent_node_id, true)
            }
            None => {
                let existed = if want_create_verdict && opts.create && !opts.create_new {
                    Some(volume.metadata(rel_path).is_ok())
                } else if opts.create_new {
                    Some(false)
                } else {
                    None
                };
                let meta = volume
                    .open_prepare(rel_path, opts)
                    .map_err(vfsd::map_fs_error)?;
                (meta, existed.is_some_and(|e| !e), 0, false)
            }
        };
        if opts.create || opts.truncate {
            let key_owned = key.clone();
            let parent_owned = parent_key.cloned();
            self.invalidate_path_caches(&key_owned, parent_owned.as_ref());
        }
        let mut live_len = fs_meta.len;
        if let Some(res) = with_active_shared_path_files(self.mount_generation, |shared| {
            if opts.truncate {
                shared.truncate(key, 0).map(Ok)
            } else {
                shared.len_of(key).map(Err)
            }
        })
        .flatten()
        {
            match res {
                Ok(trunc_res) => live_len = trunc_res.map_err(vfsd::map_fs_error)?,
                Err(len) => live_len = len,
            }
        }
        let kind = match fs_meta.kind {
            FsNodeKind::File | FsNodeKind::Symlink | FsNodeKind::Socket | FsNodeKind::Fifo => {
                RemoteKind::File
            }
            FsNodeKind::Directory => RemoteKind::Directory,
        };
        let inotify = has_fat_detail.then_some(OpenInotifyContext {
            created,
            mount_id,
            mount_generation: self.mount_generation,
            node: fs_meta.node_id,
            parent_node: parent_node_id,
            is_dir: kind == RemoteKind::Directory,
        });
        let created_override = (want_create_verdict && !has_fat_detail).then_some(created);
        Ok(Some(OpenMountResult {
            mount_id,
            metadata: Metadata::mounted(
                kind,
                live_len,
                vfsd::path::path_inode_for_policy(abs_path.as_bytes(), caps.case_policy),
                resolved.is_immutable,
                fs_meta.mtime,
            ),
            reset_live_len: opts.truncate,
            resolved: Some(resolved),
            inotify,
            created_override,
        }))
    }

    /// Opens a node of a memory filesystem and pins it. The returned
    /// `Metadata::fs` carries the pinned node id; the caller owns one pin.
    pub(crate) fn open_posix_node(
        mount_id: u64,
        rel_path: &str,
        volume: &dyn storage_core::fs::FsVolume,
        opts: FsOpenOptions,
        dir_only: bool,
        attrs: FsCreateAttrs,
    ) -> Result<(u64, Metadata, bool), i32> {
        if dir_only && (opts.write || opts.create || opts.truncate) {
            return Err(EISDIR);
        }
        let meta = volume
            .open_prepare_with(rel_path, opts, attrs)
            .map_err(vfsd::map_fs_error)?;
        match meta.kind {
            FsNodeKind::Directory => {}
            _ if dir_only => return Err(ENOTDIR),
            // Resolution already followed links; a symlink here means
            // `O_NOFOLLOW`, and a socket/fifo inode cannot be opened for I/O.
            FsNodeKind::Symlink => return Err(ELOOP),
            FsNodeKind::Socket | FsNodeKind::Fifo => return Err(ENXIO),
            FsNodeKind::File => {}
        }
        // Pin by path in the same storage hold that resolved it, so the node
        // named by `meta.node_id` cannot change in between.
        let node = volume.retain_node(rel_path).map_err(vfsd::map_fs_error)?;
        debug_assert_eq!(node, meta.node_id);
        Ok((mount_id, Self::posix_metadata(mount_id, meta), opts.truncate))
    }

    /// `O_TMPFILE`: an unnamed, already pinned regular file inside `abs_dir`.
    pub(crate) fn open_tmpfile_on_mount(
        &mut self,
        abs_dir: &str,
        writable: bool,
        attrs: FsCreateAttrs,
    ) -> Result<OpenMountResult, i32> {
        if !writable {
            return Err(EINVAL);
        }
        let (mount_id, rel_path, _key, _pk, caps, _imm, volume, _rms) =
            self.resolve_mount(abs_dir)?;
        if !caps.posix_nodes() {
            return Err(EOPNOTSUPP);
        }
        let node = volume
            .open_unnamed(&rel_path, attrs)
            .map_err(vfsd::map_fs_error)?;
        match volume.metadata_node(node) {
            Ok(meta) => Ok(OpenMountResult {
                mount_id,
                metadata: Self::posix_metadata(mount_id, meta),
                reset_live_len: false,
                resolved: None,
                inotify: None,
                created_override: None,
            }),
            Err(err) => {
                volume.release_node(node);
                Err(vfsd::map_fs_error(err))
            }
        }
    }

    pub(crate) fn note_open_node_and_bind(
        &mut self,
        abs_path: &str,
        len: u64,
        reset_len: bool,
        remote_id: u64,
        writable: bool,
        allow_clean_bind: bool,
        allow_writable_bind: bool,
    ) {
        if let Ok(resolved) = self.resolve_mount_for_read(abs_path) {
            self.note_open_node_and_bind_resolved(
                &resolved,
                len,
                reset_len,
                remote_id,
                writable,
                allow_clean_bind,
                allow_writable_bind,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn note_open_node_and_bind_resolved(
        &mut self,
        resolved: &ReadResolveEntry,
        len: u64,
        reset_len: bool,
        remote_id: u64,
        writable: bool,
        allow_clean_bind: bool,
        allow_writable_bind: bool,
    ) {
        {
            let key = &resolved.key;
            let entry = self.open_nodes.entry(key.clone()).or_insert(OpenNodeState {
                refs: 0,
                writable_refs: 0,
                live_len: len,
                pending_unlink: false,
                orphan_rel: None,
            });
            entry.refs = entry.refs.saturating_add(1);
            if writable {
                entry.writable_refs = entry.writable_refs.saturating_add(1);
            }
            if reset_len || entry.refs == 1 {
                entry.live_len = len;
            }
            if writable {
                let key_owned = key.clone();
                self.file_bytes_cache_lru.remove(&key_owned);
                if let Some(bytes) = self.file_bytes_cache.remove(&key_owned) {
                    self.file_bytes_cache_bytes =
                        self.file_bytes_cache_bytes.saturating_sub(bytes.len());
                }
            }
            let allow_writable_bind = allow_writable_bind
                && self.mounts.by_id(resolved.mount_id).is_some_and(|mount| mount.dirty_cache);
            if (allow_clean_bind || allow_writable_bind) && clean_cache::is_enabled() && remote_id != 0 {
                // shared_backing_path_with_drain refuses immutable volumes;
                // do not wait behind an unrelated shared-file flush here.
                let in_shared = !resolved.is_immutable
                    && shared_path_files_has_key(key, self.mount_generation);
                if !in_shared {
                    if let Some(rms) = &resolved.read_map_source {
                        if allow_writable_bind && len >= 4096 {
                            let stale_wmap = self
                                .write_maps
                                .get(key)
                                .is_some_and(|wmap| wmap.len() != len);
                            if stale_wmap {
                                self.remove_write_map(key);
                            }
                            if !self.write_maps.contains_key(key) {
                                if let Ok(wmap) = rms.plan_write_map(
                                    &resolved.rel_path,
                                    vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                                ) {
                                    self.insert_write_map(key.clone(), alloc::sync::Arc::new(wmap));
                                }
                            } else {
                                self.write_maps_lru.touch(key);
                            }
                            let bind_id = self
                                .read_maps
                                .get(key)
                                .filter(|m| m.len() == len && rms.read_map_is_current(m))
                                .map(|m| m.identity())
                                .or_else(|| {
                                    self.write_maps
                                        .get(key)
                                        .filter(|w| w.len() == len)
                                        .map(|w| w.identity())
                                });
                            if let Some(id) = bind_id {
                                if let Ok(Some(proof)) = rms.current_cache_proof() {
                                    if clean_cache::bind(
                                        remote_id,
                                        id.volume,
                                        id.object,
                                        id.generation,
                                        self.dvm_storage_epoch,
                                        proof,
                                        len,
                                        true,
                                    ) {
                                        self.dirty_targets.insert(
                                            (id.volume, id.object),
                                            (resolved.mount_id, resolved.rel_path.clone(), key.clone()),
                                        );
                                        if self.dirty_keys.insert(key.clone(), (id.volume, id.object)).is_none() {
                                            super::note_dirty_key_inserted();
                                        }
                                    }
                                }
                            }
                        } else if allow_clean_bind {
                            if let Some(map) = self.read_maps.get(key) {
                                if map.len() == len {
                                    // Never wait on a worker's device lock during immutable
                                    // root publication. The optional fast binding needs the
                                    // same live, generation-bound local proof as the disk.
                                    let proof = if resolved.is_immutable && self.mounts.by_id(resolved.mount_id)
                                        .is_some_and(|mount| mount.mount_point == "/")
                                    {
                                        self.dvm_cache_proof.filter(|&proof| {
                                            rms.try_read_map_is_current(map) == Some(true)
                                                && block::query_cache_proof(self.dvm_storage_epoch) == Ok(proof)
                                        })
                                    } else if rms.read_map_is_current(map) {
                                        rms.current_cache_proof().ok().flatten()
                                    } else {
                                        None
                                    };
                                    if let Some(proof) = proof {
                                        let id = map.identity();
                                        clean_cache::bind(
                                            remote_id,
                                            id.volume,
                                            id.object,
                                            id.generation,
                                            self.dvm_storage_epoch,
                                            proof,
                                            len,
                                            false,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[inline]
    pub(crate) fn is_pending_unlink_key(&self, key: &CacheKey) -> bool {
        self.open_nodes.get(key).is_some_and(|n| n.pending_unlink)
            || (!self.pending_orphan_reclaims.is_empty()
                && self.pending_orphan_reclaims.blocks_path(key))
    }

    pub(crate) fn note_close_node(
        &mut self,
        mount_id: u64,
        abs_path: &str,
        writable: bool,
    ) -> Option<PendingOrphanReclaimItem> {
        let (resolved_mount_id, resolved_rel, key, parent_key, case_policy, volume) =
            match self.resolve_mount_for_read(abs_path) {
                Ok(resolved) => (
                    resolved.mount_id,
                    resolved.rel_path.clone(),
                    resolved.key.clone(),
                    resolved.parent_key.clone(),
                    resolved.caps.case_policy,
                    resolved.volume.clone(),
                ),
                Err(errno) => {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: note_close_node resolve failed mount_id={mount_id} path={abs_path} errno={errno}"
                        ));
                    }
                    let Some(entry) = self.mounts.by_id(mount_id) else {
                        return None;
                    };
                    let rel = if entry.mount_point == "/" {
                        abs_path.strip_prefix('/')
                    } else if abs_path == entry.mount_point {
                        Some("")
                    } else {
                        abs_path
                            .strip_prefix(entry.mount_point.as_str())
                            .and_then(|rest| rest.strip_prefix('/'))
                    };
                    let Some(rel) = rel else {
                        if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: note_close_node mount mismatch mount_id={mount_id} mount={} path={abs_path}",
                                entry.mount_point
                            ));
                        }
                        return None;
                    };
                    let case_policy = entry.volume.capabilities().case_policy;
                    let key = cache_key_for_mount(entry.id, case_policy, rel);
                    let parent_key =
                        parent_rel_path(rel).map(|p| cache_key_for_mount(entry.id, case_policy, p));
                    (
                        entry.id,
                        rel.to_string(),
                        key,
                        parent_key,
                        case_policy,
                        entry.volume.clone(),
                    )
                }
            };

        let mut should_unlink = false;
        let mut last_ref_closed = false;
        let mut orphan_rel: Option<String> = None;
        if let Some(entry) = self.open_nodes.get_mut(&key) {
            entry.refs = entry.refs.saturating_sub(1);
            if writable {
                entry.writable_refs = entry.writable_refs.saturating_sub(1);
            }
            if entry.refs == 0 {
                last_ref_closed = true;
                should_unlink = entry.pending_unlink;
                orphan_rel = entry.orphan_rel.clone();
            }
        }
        if !last_ref_closed {
            return None;
        }

        let is_orphan_parked = orphan_rel.is_some();
        let reclaim_rel = orphan_rel.unwrap_or(resolved_rel);
        let reclaim_parent_key = if is_orphan_parked {
            Some(cache_key_for_mount(
                resolved_mount_id,
                case_policy,
                storage_fat::ORPHAN_DIR_NAME,
            ))
        } else {
            parent_key
        };

        if !should_unlink {
            let flush_err = with_active_shared_path_files(self.mount_generation, |shared| {
                shared.flush_entry(&key, &*volume)
            })
            .and_then(Result::err);
            if let Some(fs_err) = flush_err {
                let errno = vfsd::map_fs_error(fs_err);
                let now_ns = super::super::monotonic_nanos();
                let item = vfsd::orphan_reclaim::PendingOrphanReclaim::drain_pending(
                    resolved_mount_id,
                    self.mount_generation,
                    key.clone(),
                    reclaim_parent_key,
                    reclaim_rel,
                    false,
                    true,
                    false,
                    false,
                    1,
                    errno,
                    now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                    volume,
                );
                if let Err(dropped) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: reclaim queue full (shared flush) mount_id={resolved_mount_id} path={} errno={errno} overflow={}",
                            dropped.rel_path,
                            self.pending_orphan_reclaims.overflow_count()
                        ));
                    }
                } else if reclaim_diag_due() {
                    debug_line(&format!(
                        "vfsd: close shared flush retained for retry mount_id={resolved_mount_id} errno={errno}"
                    ));
                }
                sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
            }
            self.open_nodes.remove(&key);
            return None;
        }

        // Remove any shared mapping before deferred unlink completes; Ring 0
        // dirty pages are tracked separately via `dirty_keys`.
        with_active_shared_path_files(self.mount_generation, |shared| {
            shared.remove(&key);
        });

        match self.try_drain_dirty_key(&key, false) {
            Ok(false) => {
                let now_ns = super::super::monotonic_nanos();
                let mut item = vfsd::orphan_reclaim::PendingOrphanReclaim::drain_pending(
                    resolved_mount_id,
                    self.mount_generation,
                    key.clone(),
                    reclaim_parent_key,
                    reclaim_rel,
                    is_orphan_parked,
                    false,
                    true,
                    true,
                    0,
                    0,
                    now_ns,
                    volume,
                );
                let claimed = match self.pending_orphan_reclaims.enqueue_in_flight(item.clone()) {
                    Ok(id) => {
                        item.id = id;
                        Some(item)
                    }
                    Err(full) => {
                        if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: reclaim queue full (drain contended) mount_id={resolved_mount_id} path={} overflow={}",
                                full.rel_path,
                                self.pending_orphan_reclaims.overflow_count()
                            ));
                        }
                        None
                    }
                };
                self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                self.open_nodes.remove(&key);
                sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
                claimed
            }
            Err(errno) => {
                // Dirty drain failed: NEVER unlink and NEVER invalidate caches.
                // Move ownership into `pending_orphan_reclaims` for retry.
                let now_ns = super::super::monotonic_nanos();
                let item = vfsd::orphan_reclaim::PendingOrphanReclaim::drain_pending(
                    resolved_mount_id,
                    self.mount_generation,
                    key.clone(),
                    reclaim_parent_key,
                    reclaim_rel.clone(),
                    is_orphan_parked,
                    false,
                    true,
                    true,
                    1,
                    errno,
                    now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                    volume,
                );
                if let Err(full) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: reclaim queue full (drain err) mount_id={resolved_mount_id} path={} errno={errno} overflow={}",
                            full.rel_path,
                            self.pending_orphan_reclaims.overflow_count()
                        ));
                    }
                } else if reclaim_diag_due() {
                    debug_line(&format!(
                        "vfsd: close dirty drain failed; retaining unlink custody mount_id={resolved_mount_id} path={reclaim_rel} errno={errno}"
                    ));
                }
                self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                self.open_nodes.remove(&key);
                sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
                None
            }
            Ok(true) => {
                match volume.unlink(&reclaim_rel) {
                    Ok(()) => {
                        self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        self.open_nodes.remove(&key);
                        self.invalidate_path_caches(&key, reclaim_parent_key.as_ref());
                    }
                    Err(storage_core::fs::FsError::NotFound) => {
                        if !is_orphan_parked && reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: close unlink target vanished (non-parked) mount_id={resolved_mount_id} path={reclaim_rel}"
                            ));
                        }
                        self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        self.open_nodes.remove(&key);
                        self.invalidate_path_caches(&key, reclaim_parent_key.as_ref());
                    }
                    Err(fs_err) => {
                        let errno = vfsd::map_fs_error(fs_err);
                        let now_ns = super::super::monotonic_nanos();
                        let item = vfsd::orphan_reclaim::PendingOrphanReclaim::unlink_pending(
                            resolved_mount_id,
                            self.mount_generation,
                            key.clone(),
                            reclaim_parent_key,
                            reclaim_rel.clone(),
                            is_orphan_parked,
                            1,
                            errno,
                            now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                            volume,
                        );
                        if let Err(full) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                            if reclaim_diag_due() {
                                debug_line(&format!(
                                    "vfsd: reclaim queue full (unlink err) mount_id={resolved_mount_id} path={} errno={errno} overflow={}",
                                    full.rel_path,
                                    self.pending_orphan_reclaims.overflow_count()
                                ));
                            }
                        } else if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: close unlink failed; retaining orphan custody mount_id={resolved_mount_id} path={reclaim_rel} errno={errno}"
                            ));
                        }
                        self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        self.open_nodes.remove(&key);
                        sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
                    }
                }
                None
            }
        }
    }

    pub(crate) fn park_open_target_as_orphan(
        &self,
        mount_id: u64,
        case_policy: storage_core::fs::CasePolicy,
        volume: &dyn storage_core::fs::FsVolume,
        rms: Option<&alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>>,
        target_rel: &str,
    ) -> Result<vfsd::orphan_reclaim::ParkedOrphan, i32> {
        let mount_point = self
            .mounts
            .by_id(mount_id)
            .map(|entry| entry.mount_point.as_str())
            .ok_or(ENOENT)?;
        vfsd::orphan_reclaim::park_target_as_orphan(
            volume,
            rms,
            mount_id,
            case_policy,
            mount_point,
            target_rel,
            &ORPHAN_NEXT_SEQ,
        )
    }

    pub(crate) fn cleanup_mount_orphans(
        &mut self,
        mount_id: u64,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    ) {
        let caps = volume.capabilities();
        if caps.read_only || caps.supports_unlink_while_open {
            return;
        }
        let entries = match volume.read_dir(storage_fat::ORPHAN_DIR_NAME) {
            Ok(entries) => entries,
            Err(storage_core::fs::FsError::NotFound) => return,
            Err(fs_err) => {
                if reclaim_diag_due() {
                    debug_line(&format!(
                        "vfsd: orphan dir read failed mount_id={mount_id} errno={}",
                        vfsd::map_fs_error(fs_err)
                    ));
                }
                return;
            }
        };
        let orphan_pk = cache_key_for_mount(
            mount_id,
            caps.case_policy,
            storage_fat::ORPHAN_DIR_NAME,
        );
        for entry in entries {
            if entry.kind == FsNodeKind::File && storage_fat::is_orphan_file_name(&entry.name) {
                let rel = format!("{}/{}", storage_fat::ORPHAN_DIR_NAME, entry.name);
                match volume.unlink(&rel) {
                    Ok(()) | Err(storage_core::fs::FsError::NotFound) => {}
                    Err(fs_err) => {
                        let errno = vfsd::map_fs_error(fs_err);
                        let now_ns = super::super::monotonic_nanos();
                        let orphan_key = cache_key_for_mount(mount_id, caps.case_policy, &rel);
                        let item = vfsd::orphan_reclaim::PendingOrphanReclaim::unlink_pending(
                            mount_id,
                            self.mount_generation,
                            orphan_key,
                            Some(orphan_pk.clone()),
                            rel.clone(),
                            true,
                            1,
                            errno,
                            now_ns.saturating_add(vfsd::orphan_reclaim::reclaim_backoff_ns(1)),
                            volume.clone(),
                        );
                        if let Err(full) = self.pending_orphan_reclaims.enqueue_or_merge(item) {
                            if reclaim_diag_due() {
                                debug_line(&format!(
                                    "vfsd: reclaim queue full (mount orphan sweep) mount_id={mount_id} path={} errno={errno} overflow={}",
                                    full.rel_path,
                                    self.pending_orphan_reclaims.overflow_count()
                                ));
                            }
                        } else if reclaim_diag_due() {
                            debug_line(&format!(
                                "vfsd: mount orphan unlink failed; retaining custody mount_id={mount_id} path={rel} errno={errno}"
                            ));
                        }
                    }
                }
            }
        }
        sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
    }
}

pub(crate) static ORPHAN_NEXT_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Runs at most one due pending orphan reclaim strictly outside `VFS_STORAGE`.
pub(crate) fn service_pending_orphan_reclaims(now_ns: u64) {
    if !has_pending_orphan_reclaims() {
        return;
    }
    let claimed = {
        let mut storage = lock_vfs_storage();
        let item = storage.pending_orphan_reclaims.claim_due(now_ns);
        sync_pending_orphan_reclaim_atomics(&storage.pending_orphan_reclaims);
        item
    };
    if let Some(item) = claimed {
        finish_pending_orphan_reclaim_unlocked(item);
    }
}

/// Finishes a claimed deferred flush/drain/unlink without holding `VFS_STORAGE`
/// across shared-file flushes, Ring 0 dirty-page drains, or `FsVolume::unlink`.
/// Any failure settles back into `pending_orphan_reclaims` with exponential
/// backoff; caches are never invalidated on failure.
pub(crate) fn finish_pending_orphan_reclaim_unlocked(pending: PendingOrphanReclaimItem) {
    let outcome = vfsd::orphan_reclaim::execute_reclaim_step(
        &pending,
        |item| flush_shared_entry_for_key(&item.key, item.mount_generation, &*item.volume),
        |item| {
            let Some(_drain) = storage_owner::try_lock_drain_gate() else {
                return vfsd::orphan_reclaim::DrainStepResult::Contended;
            };
            let dirty_target = {
                let storage = lock_vfs_storage();
                if storage.mount_generation != item.mount_generation {
                    return vfsd::orphan_reclaim::DrainStepResult::StaleGeneration;
                }
                clean_cache::has_writable_bound()
                    .then(|| storage.dirty_keys.get(&item.key).copied())
                    .flatten()
            };
            if let Some((vol, obj)) = dirty_target {
                let mut staging = Vec::new();
                if let Err(errno) = clean_cache::drain_dirty(
                    vol,
                    obj,
                    false,
                    &mut staging,
                    flush_dirty_batch_unlocked,
                ) {
                    return vfsd::orphan_reclaim::DrainStepResult::Err(errno);
                }
            }
            vfsd::orphan_reclaim::DrainStepResult::Ok
        },
        |item| item.volume.unlink(&item.rel_path),
    );

    let now_ns = super::super::monotonic_nanos();
    let mut storage = lock_vfs_storage();
    match outcome {
        vfsd::orphan_reclaim::ReclaimStepOutcome::StaleGeneration => {
            let _ = storage.pending_orphan_reclaims.settle_success(pending.id);
        }
        vfsd::orphan_reclaim::ReclaimStepOutcome::Reclaimed { vanished_non_parked } => {
            if vanished_non_parked && reclaim_diag_due() {
                debug_line(&format!(
                    "vfsd: deferred unlink target vanished (non-parked) mount_id={} path={}",
                    pending.mount_id, pending.rel_path
                ));
            }
            if storage.pending_orphan_reclaims.settle_success(pending.id).is_some()
                && storage.mount_generation == pending.mount_generation
                && pending.needs_unlink
            {
                storage.invalidate_path_caches(&pending.key, pending.parent_key.as_ref());
            }
            if storage.pending_orphan_reclaims.take_needs_orphan_rescan() {
                let mount_ids: Vec<_> = storage
                    .mounts
                    .submounts_at(vfsd::drive_letters::DRIVES_ROOT)
                    .into_iter()
                    .filter_map(|(id, _)| {
                        storage.mounts.by_id(id).map(|entry| (entry.id, entry.volume.clone()))
                    })
                    .collect();
                for (mid, vol) in mount_ids {
                    storage.cleanup_mount_orphans(mid, vol);
                }
            }
        }
        vfsd::orphan_reclaim::ReclaimStepOutcome::Contended { needs_shared_flush } => {
            if storage.mount_generation == pending.mount_generation {
                storage.pending_orphan_reclaims.settle_requeue_unchanged(
                    pending.id,
                    needs_shared_flush,
                    now_ns.saturating_add(vfsd::orphan_reclaim::RECLAIM_BACKOFF_INITIAL_NS),
                );
            } else {
                let _ = storage.pending_orphan_reclaims.settle_success(pending.id);
            }
        }
        vfsd::orphan_reclaim::ReclaimStepOutcome::Retry {
            phase,
            needs_shared_flush,
            needs_dirty_drain,
            needs_unlink,
            errno,
        } => {
            if storage.mount_generation == pending.mount_generation {
                if let Some(failures) = storage.pending_orphan_reclaims.settle_retry(
                    pending.id,
                    phase,
                    needs_shared_flush,
                    needs_dirty_drain,
                    needs_unlink,
                    errno,
                    now_ns,
                ) {
                    if reclaim_diag_due() {
                        debug_line(&format!(
                            "vfsd: orphan reclaim retry mount_id={} path={} phase={phase:?} errno={errno} failures={failures}",
                            pending.mount_id, pending.rel_path
                        ));
                    }
                }
            } else {
                let _ = storage.pending_orphan_reclaims.settle_success(pending.id);
            }
        }
    }
    sync_pending_orphan_reclaim_atomics(&storage.pending_orphan_reclaims);
}
