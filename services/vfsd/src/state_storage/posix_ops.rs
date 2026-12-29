// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: statfs, symlink, readlink, mknod, chmod, chown, link, fallocate, and shared-backing ops.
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
    block, clean_cache, debug_line,
    early_system, tmpfs_clock,
    AttrTarget, EINVAL, EIO, ENODEV, ENOENT, ENOMEM, EOPNOTSUPP, EPERM, EROFS, EXDEV,
};
use alloc::format;
use alloc::string::String;
use core::str;
use rustos_user_abi::syscall::VfsStatFsWire;
use storage_core::fs::{FsCreateAttrs, FsOpenOptions, FsTimestamp};
use super::super::storage_owner::{lock_vfs_storage, VfsStorage};



use super::{
    with_active_shared_path_files,
    NON_MAPPED_WRITE_SEQ, SHARED_BACKING_CACHE_CLONE_MAX_BYTES, SHARED_PATH_FILES, SHARED_PATH_FILES_ACTIVE,
};
use super::shared_backing::{
    SharedBackingCommit, SharedBackingPlan, SharedBackingPopulatePlan,
};

impl VfsStorage {
    pub(crate) fn statfs_path_unlocked(abs_path: &str) -> Result<VfsStatFsWire, i32> {
        let (mid, is_immutable, volume) = {
            let mut storage = lock_vfs_storage();
            if storage.is_virtual_path(abs_path) {
                return Ok(VfsStatFsWire {
                    f_type: 0x0102_1994,
                    f_bsize: 4096,
                    f_namelen: 255,
                    f_frsize: 4096,
                    ..VfsStatFsWire::default()
                });
            }
            let (mid, _rel, _key, _pk, _caps, is_immutable, volume, _rms) =
                storage.resolve_mount(abs_path)?;
            (mid, is_immutable, volume)
        };
        let st = volume.statfs().map_err(vfsd::map_fs_error)?;
        Ok(VfsStatFsWire {
            f_type: st.fs_type_magic as i64,
            f_bsize: st.block_size as i64,
            f_blocks: st.total_blocks,
            f_bfree: st.free_blocks,
            f_bavail: st.avail_blocks,
            f_files: st.total_inodes,
            f_ffree: st.free_inodes,
            f_fsid: [0, mid as i32],
            f_namelen: i64::from(st.max_name_len),
            f_frsize: st.block_size as i64,
            f_flags: if is_immutable { 1 } else { 0 },
            f_spare: [0; 4],
        })
    }

    pub(crate) fn readlink_path_unlocked(abs_path: &str) -> Result<String, i32> {
        let (rel_path, supports_symlinks, volume) = {
            let mut storage = lock_vfs_storage();
            let (_mid, rel_path, _key, _pk, caps, _imm, volume, _rms) =
                storage.resolve_mount(abs_path)?;
            (rel_path, caps.supports_symlinks, volume)
        };
        if !supports_symlinks {
            return Err(match volume.metadata(&rel_path) {
                Ok(_) => EINVAL,
                Err(err) => vfsd::map_fs_error(err),
            });
        }
        volume.readlink(&rel_path).map_err(vfsd::map_fs_error)
    }

    pub(crate) fn symlink_path_unlocked(
        target: &str,
        link_abs: &str,
        attrs: FsCreateAttrs,
        request: &rustos_user_abi::syscall::VfsIpcRequest,
    ) -> i32 {
        let plan = {
            let mut storage = lock_vfs_storage();
            if let Err(errno) = super::check_parent(&mut storage, link_abs, request, false) {
                return errno;
            }
            if storage.is_virtual_path(link_abs) {
                return EROFS;
            }
            let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
                match storage.resolve_mount(link_abs) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
            if caps.read_only {
                return EROFS;
            }
            let mount_generation = storage.mount_generation;
            storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
            storage.invalidate_path_caches(&key, parent_key.as_ref());
            (mount_generation, rel_path, key, parent_key, volume)
        };
        let (mount_generation, rel_path, key, parent_key, volume) = plan;
        match volume.symlink_with(target, &rel_path, attrs) {
            Ok(()) => {
                let mut storage = lock_vfs_storage();
                if storage.mount_generation == mount_generation {
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&key, parent_key.as_ref());
                }
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    pub(crate) fn mknod_path_unlocked(
        abs_path: &str,
        mode: u64,
        attrs: FsCreateAttrs,
        request: &rustos_user_abi::syscall::VfsIpcRequest,
    ) -> Result<Option<(u64, u64)>, i32> {
        use rustos_user_abi::syscall::{vfs_mknod_kind, VfsMknodKind};
        let kind = vfs_mknod_kind(mode).ok_or(EINVAL)?;
        if kind == VfsMknodKind::Device {
            return Err(EPERM);
        }
        let (mount_generation, mount, rel_path, key, parent_key, volume) = {
            let mut storage = lock_vfs_storage();
            super::check_parent(&mut storage, abs_path, request, false)?;
            if storage.is_virtual_path(abs_path) {
                return Err(EROFS);
            }
            let (mount, rel_path, key, parent_key, caps, _imm, volume, _rms) =
                storage.resolve_mount(abs_path)?;
            if caps.read_only {
                return Err(EROFS);
            }
            let mount_generation = storage.mount_generation;
            storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
            storage.invalidate_path_caches(&key, parent_key.as_ref());
            (mount_generation, mount, rel_path, key, parent_key, volume)
        };
        let result = match kind {
            VfsMknodKind::Socket => volume
                .mknod_socket(&rel_path, attrs)
                .map(|node| Some((mount, node))),
            VfsMknodKind::Fifo => volume.mknod_fifo(&rel_path, attrs).map(|_| None),
            VfsMknodKind::Regular => volume
                .open_prepare_with(
                    &rel_path,
                    FsOpenOptions {
                        create: true,
                        create_new: true,
                        ..FsOpenOptions::default()
                    },
                    attrs,
                )
                .map(|_| None),
            VfsMknodKind::Device => unreachable!(),
        };
        let socket = result.map_err(vfsd::map_fs_error)?;
        let mut storage = lock_vfs_storage();
        if storage.mount_generation == mount_generation {
            storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
            storage.invalidate_path_caches(&key, parent_key.as_ref());
        }
        Ok(socket)
    }

    pub(crate) fn chmod_path_unlocked(abs_path: &str, mode: u32) -> i32 {
        let (mount_generation, rel_path, key, parent_key, volume) = {
            let mut storage = lock_vfs_storage();
            if storage.is_virtual_path(abs_path) {
                return EROFS;
            }
            let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
                match storage.resolve_mount(abs_path) {
                    Ok(r) => r,
                    Err(e) => return e,
                };
            if caps.read_only {
                return EROFS;
            }
            let mount_generation = storage.mount_generation;
            storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
            storage.invalidate_path_caches(&key, parent_key.as_ref());
            (mount_generation, rel_path, key, parent_key, volume)
        };
        match volume.chmod(&rel_path, mode) {
            Ok(()) => {
                let mut storage = lock_vfs_storage();
                if storage.mount_generation == mount_generation {
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&key, parent_key.as_ref());
                }
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    pub(crate) fn chmod_node(&mut self, mount_id: u64, node: u64, mode: u32) -> i32 {
        match self
            .node_volume(mount_id)
            .and_then(|volume| volume.chmod_node(node, mode).map_err(vfsd::map_fs_error))
        {
            Ok(()) => 0,
            Err(errno) => errno,
        }
    }

    /// `chown(2)` of a resolved path or a pinned node without holding
    /// `VFS_STORAGE` across per-mount `FsVolume` metadata/chown media calls.
    pub(crate) fn chown_target_unlocked(
        target: AttrTarget<'_>,
        cred: vfsd::permissions::OwnerCredentials,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> i32 {
        enum ChownPlan {
            Node {
                node: u64,
                volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
            },
            Path {
                mount_generation: u64,
                rel_path: String,
                key: vfsd::mount_table::CacheKey,
                parent_key: Option<vfsd::mount_table::CacheKey>,
                posix: bool,
                volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
            },
        }
        let plan = {
            let mut storage = lock_vfs_storage();
            match target {
                AttrTarget::Node(mount_id, node) => {
                    let volume = match storage.node_volume(mount_id) {
                        Ok(volume) => volume,
                        Err(errno) => return errno,
                    };
                    ChownPlan::Node { node, volume }
                }
                AttrTarget::Path(abs_path) => {
                    if storage.is_virtual_path(abs_path) {
                        return EROFS;
                    }
                    let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
                        match storage.resolve_mount(abs_path) {
                            Ok(r) => r,
                            Err(e) => return e,
                        };
                    if caps.read_only {
                        return EROFS;
                    }
                    ChownPlan::Path {
                        mount_generation: storage.mount_generation,
                        rel_path,
                        key,
                        parent_key,
                        posix: caps.posix_nodes(),
                        volume,
                    }
                }
            }
        };
        match plan {
            ChownPlan::Node { node, volume } => {
                let meta = match volume.metadata_node(node) {
                    Ok(meta) => meta,
                    Err(err) => return vfsd::map_fs_error(err),
                };
                if !vfsd::permissions::chown_allowed(meta.uid, meta.gid, cred, uid, gid) {
                    return EPERM;
                }
                match volume.chown_node(node, uid, gid) {
                    Ok(()) => 0,
                    Err(err) => vfsd::map_fs_error(err),
                }
            }
            ChownPlan::Path {
                mount_generation,
                rel_path,
                key,
                parent_key,
                posix,
                volume,
            } => {
                let owner = if posix {
                    match volume.metadata(&rel_path) {
                        Ok(meta) => (meta.uid, meta.gid),
                        Err(err) => return vfsd::map_fs_error(err),
                    }
                } else {
                    match volume.metadata(&rel_path) {
                        Ok(_) => (0, 0),
                        Err(err) => return vfsd::map_fs_error(err),
                    }
                };
                if !vfsd::permissions::chown_allowed(owner.0, owner.1, cred, uid, gid) {
                    return EPERM;
                }
                if !posix {
                    let unchanged = |id: Option<u32>| id.is_none_or(|id| id == 0);
                    return if unchanged(uid) && unchanged(gid) { 0 } else { EPERM };
                }
                {
                    let mut storage = lock_vfs_storage();
                    if storage.mount_generation == mount_generation {
                        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                        storage.invalidate_path_caches(&key, parent_key.as_ref());
                    }
                }
                match volume.chown(&rel_path, uid, gid) {
                    Ok(()) => {
                        let mut storage = lock_vfs_storage();
                        if storage.mount_generation == mount_generation {
                            storage.cache_generation =
                                storage.cache_generation.wrapping_add(1).max(1);
                            storage.invalidate_path_caches(&key, parent_key.as_ref());
                        }
                        0
                    }
                    Err(err) => vfsd::map_fs_error(err),
                }
            }
        }
    }

    /// `link(2)` of two resolved paths. Hard links exist on volumes with POSIX
    /// nodes only (`EPERM` on FAT, as Linux vfat); two mounts are `EXDEV`.
    pub(crate) fn link_paths(&mut self, old_abs: &str, new_abs: &str) -> i32 {
        if self.is_virtual_path(old_abs) || self.is_virtual_path(new_abs) {
            return EPERM;
        }
        let (old_mount, old_rel, _k, _pk, _caps, _imm, volume, _rms) =
            match self.resolve_mount(old_abs) {
                Ok(r) => r,
                Err(e) => return e,
            };
        let (new_mount, new_rel, key, parent_key, caps, _imm, _volume, _rms) =
            match self.resolve_mount(new_abs) {
                Ok(r) => r,
                Err(e) => return e,
            };
        if old_mount != new_mount {
            return EXDEV;
        }
        if caps.read_only {
            return EROFS;
        }
        if !caps.posix_nodes() {
            return EPERM;
        }
        let status = Self::link_status(volume.link(&old_rel, &new_rel));
        if status == 0 {
            self.invalidate_path_caches(&key, parent_key.as_ref());
        }
        status
    }

    /// Gives the pinned node of an open description a new name
    /// (`O_TMPFILE`, `linkat` through `/proc/self/fd`).
    pub(crate) fn link_node_path(&mut self, mount_id: u64, node: u64, new_abs: &str) -> i32 {
        if self.is_virtual_path(new_abs) {
            return EPERM;
        }
        let (new_mount, new_rel, key, parent_key, caps, _imm, volume, _rms) =
            match self.resolve_mount(new_abs) {
                Ok(r) => r,
                Err(e) => return e,
            };
        if new_mount != mount_id {
            return EXDEV;
        }
        if caps.read_only {
            return EROFS;
        }
        if !caps.posix_nodes() {
            return EPERM;
        }
        let status = Self::link_status(volume.link_node(node, &new_rel));
        if status == 0 {
            self.invalidate_path_caches(&key, parent_key.as_ref());
        }
        status
    }

    /// `link(2)` errno of a volume result: a directory source is `EPERM`
    /// (the volume's `PermissionDenied`), a full link count `EMLINK`.
    pub(crate) fn link_status(result: Result<(), storage_core::fs::FsError>) -> i32 {
        use storage_core::fs::FsError;
        const EMLINK: i32 = 31;
        match result {
            Ok(()) => 0,
            Err(FsError::PermissionDenied) => EPERM,
            Err(FsError::TooBig) => EMLINK,
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    pub(crate) fn fallocate_node(
        &mut self,
        mount_id: u64,
        node: u64,
        keep_size: bool,
        offset: u64,
        len: u64,
    ) -> Result<u64, i32> {
        self.node_volume(mount_id)?
            .fallocate_node(node, offset, len, keep_size)
            .map_err(vfsd::map_fs_error)
    }

    /// Moves a pinned TmpFs node's bytes into shared frames (idempotent) and
    /// names them for the mapping broker. A volume without shared frames
    /// (the early-system image) is `ENODEV`: the caller keeps its
    /// existing private-copy policy.
    pub(crate) fn shared_backing_node(
        &mut self,
        mount_id: u64,
        node: u64,
    ) -> Result<storage_core::fs::FsSharedBacking, i32> {
        self.node_volume(mount_id)?
            .shared_backing_node(node)
            .map_err(|err| match err {
                storage_core::fs::FsError::Unsupported => ENODEV,
                other => vfsd::map_fs_error(other),
            })
    }

    pub(crate) fn supports_shared_backing_path(&mut self, abs_path: &str) -> bool {
        if self.is_virtual_path(abs_path)
            || matches!(early_system::file_len(abs_path), Ok(Some(_)))
        {
            return false;
        }
        matches!(
            self.resolve_mount(abs_path),
            Ok((_, _, _, _, _, false, _, _))
        )
    }

    pub(crate) fn plan_shared_backing_path(
        &mut self,
        abs_path: &str,
        writable: bool,
        drain_held: bool,
    ) -> Result<Option<SharedBackingPlan>, i32> {
        if self.is_virtual_path(abs_path) || early_system::file_len(abs_path)?.is_some() {
            return Err(ENODEV);
        }
        let (_mid, rel_path, key, _pk, _caps, is_immutable, volume, rms) =
            self.resolve_mount(abs_path)?;
        if is_immutable {
            return Err(ENODEV);
        }
        if self.is_pending_unlink_key(&key) {
            return Err(ENOENT);
        }
        if !self.retire_and_drain_dirty_key(&key, drain_held)? {
            return Ok(None);
        }
        let meta = vfsd::tmpfs::validate_shared_path_access(&*volume, &rel_path, writable)
            .map_err(vfsd::map_fs_error)?;
        if let Some(existing) =
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.get_shared(&key, writable, self.mount_generation)
            })
            .flatten()
        {
            return Ok(Some(SharedBackingPlan::Ready(existing)));
        }
        let write_seq = NON_MAPPED_WRITE_SEQ.load(core::sync::atomic::Ordering::Acquire);
        let cached_bytes = if meta.len <= SHARED_BACKING_CACHE_CLONE_MAX_BYTES {
            self.file_bytes_cache
                .get(&key)
                .filter(|bytes| bytes.len() as u64 == meta.len)
                .cloned()
        } else {
            None
        };
        let mapped = if cached_bytes.is_none() && block::uses_file_pages() {
            if let Some(rms) = rms {
                match self.ensure_read_map(&rel_path, &key, &*rms, meta.len) {
                    Ok(()) => Some((rms, self.read_maps.get(&key).ok_or(EIO)?.clone())),
                    // A bounded cache-plan budget is not a reason to deny
                    // the already supported mapping of a fragmented file.
                    Err(ENOMEM) => None,
                    Err(errno) => {
                        static LOGGED: core::sync::atomic::AtomicU32 =
                            core::sync::atomic::AtomicU32::new(0);
                        if LOGGED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
                            debug_line(&format!(
                                "vfsd: shared_backing stage=ensure_read_map errno={errno} writable={writable} len={} path={abs_path}",
                                meta.len
                            ));
                        }
                        return Err(errno);
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        Ok(Some(SharedBackingPlan::Populate(SharedBackingPopulatePlan {
            key,
            rel_path,
            volume,
            mapped,
            cached_bytes,
            meta,
            mount_generation: self.mount_generation,
            dvm_storage_epoch: self.dvm_storage_epoch,
            write_seq,
        })))
    }

    pub(crate) fn commit_shared_backing_path(
        &mut self,
        plan: &SharedBackingPopulatePlan,
        frames: alloc::boxed::Box<dyn vfsd::tmpfs::SharedFrames>,
        writable: bool,
    ) -> SharedBackingCommit {
        if self.mount_generation != plan.mount_generation {
            return SharedBackingCommit::Retry(Some(frames), "mount_gen");
        }
        if self.dvm_storage_epoch != plan.dvm_storage_epoch {
            return SharedBackingCommit::Retry(Some(frames), "dvm_epoch");
        }
        if self.is_pending_unlink_key(&plan.key) {
            return SharedBackingCommit::Error(ENOENT, Some(frames));
        }
        if self.dirty_keys.contains_key(&plan.key) {
            return SharedBackingCommit::Retry(Some(frames), "dirty_key");
        }
        let meta_after = match vfsd::tmpfs::validate_shared_path_access(
            &*plan.volume,
            &plan.rel_path,
            writable,
        ) {
            Ok(meta) => meta,
            Err(err) => return SharedBackingCommit::Error(vfsd::map_fs_error(err), Some(frames)),
        };
        // If a racer already published this key while we populated off-lock,
        // keep the winner and return our unused frames to drop outside the lock.
        if let Some(existing) =
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.get_shared(&plan.key, writable, self.mount_generation)
            })
            .flatten()
        {
            return SharedBackingCommit::Ready(existing, Some(frames));
        }
        // Revalidate currency before publishing so a concurrent write/truncate/
        // rename never exposes stale bytes.
        let retry_reason = if let Some((rms, map)) = &plan.mapped {
            (!rms.read_map_is_current(map)).then_some("map_stale")
        } else if NON_MAPPED_WRITE_SEQ.load(core::sync::atomic::Ordering::Acquire) != plan.write_seq
        {
            Some("write_seq")
        } else if meta_after.kind != storage_core::fs::FsNodeKind::File
            || meta_after.len != plan.meta.len
            || meta_after.node_id != plan.meta.node_id
            || meta_after.mtime != plan.meta.mtime
            || meta_after.ctime != plan.meta.ctime
        {
            Some("meta_changed")
        } else {
            None
        };
        if let Some(reason) = retry_reason {
            return SharedBackingCommit::Retry(Some(frames), reason);
        }
        if let Some(map) = self.read_maps.get(&plan.key) {
            let id = map.identity();
            clean_cache::retire_hook(id.volume, id.object, id.generation);
        }
        let mut shared = SHARED_PATH_FILES.lock();
        let (backing, unused) = shared.publish_shared(
            plan.key.clone(),
            &plan.rel_path,
            frames,
            plan.meta.len,
            writable,
            self.mount_generation,
        );
        if !shared.is_empty() {
            SHARED_PATH_FILES_ACTIVE.store(true, core::sync::atomic::Ordering::Release);
        }
        SharedBackingCommit::Ready(backing, unused)
    }

    pub(crate) fn truncate_node(&mut self, mount_id: u64, node: u64, new_len: u64) -> Result<u64, i32> {
        self.node_volume(mount_id)?
            .truncate_node(node, new_len)
            .map_err(vfsd::map_fs_error)
    }

    /// Updates timestamps/DOS attributes without holding `VFS_STORAGE` across
    /// per-mount `FsVolume::set_times` / `set_dos_attrs` media calls.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_attrs_path_unlocked(
        target: AttrTarget<'_>,
        mask: u64,
        atime_secs: i64,
        mtime_secs: i64,
        packed: u64,
    ) -> i32 {
        use rustos_user_abi::syscall::{VFS_ATTR_ATIME_NOW, VFS_ATTR_MTIME_NOW};
        let now = (mask & (VFS_ATTR_ATIME_NOW | VFS_ATTR_MTIME_NOW) != 0).then(tmpfs_clock);
        let atime = (mask & 1 != 0).then(|| now.filter(|_| mask & VFS_ATTR_ATIME_NOW != 0).unwrap_or(FsTimestamp {
            secs: atime_secs,
            nanos: packed as u32,
        }));
        let mtime = (mask & 2 != 0).then(|| now.filter(|_| mask & VFS_ATTR_MTIME_NOW != 0).unwrap_or(FsTimestamp {
            secs: mtime_secs,
            nanos: (packed >> 32) as u32,
        }));
        let crtime = (mask & 4 != 0).then_some(FsTimestamp { secs: mtime_secs, nanos: 0 });
        let dos_attrs = packed as u32;
        match target {
            AttrTarget::Node(mount_id, node) => {
                if mask & (4 | 8) != 0 {
                    return EOPNOTSUPP;
                }
                let volume = match lock_vfs_storage().node_volume(mount_id) {
                    Ok(volume) => volume,
                    Err(errno) => return errno,
                };
                if mask & 7 != 0 {
                    if let Err(err) = volume.set_times_node(node, atime, mtime) {
                        return vfsd::map_fs_error(err);
                    }
                }
                0
            }
            AttrTarget::Path(abs_path) => {
                let (mount_generation, rel_path, key, volume) = {
                    let mut storage = lock_vfs_storage();
                    if storage.is_virtual_path(abs_path) {
                        return EROFS;
                    }
                    let (_mid, rel_path, key, _parent_key, caps, _imm, volume, _rms) =
                        match storage.resolve_mount(abs_path) {
                            Ok(r) => r,
                            Err(e) => return e,
                        };
                    if caps.read_only {
                        return EROFS;
                    }
                    let mount_generation = storage.mount_generation;
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&key, None);
                    (mount_generation, rel_path, key, volume)
                };
                if mask & 7 != 0 {
                    if let Err(err) = volume.set_times(&rel_path, atime, mtime, crtime) {
                        return vfsd::map_fs_error(err);
                    }
                }
                if mask & 8 != 0 {
                    if let Err(err) = volume.set_dos_attrs(&rel_path, dos_attrs) {
                        return vfsd::map_fs_error(err);
                    }
                }
                let mut storage = lock_vfs_storage();
                if storage.mount_generation == mount_generation {
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&key, None);
                }
                0
            }
        }
    }

}
