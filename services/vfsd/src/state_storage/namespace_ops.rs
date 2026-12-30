// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: virtual path guards, mkdir, unlink, and rename operations.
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

use super::mount_open_close::ORPHAN_NEXT_SEQ;
use super::super::{
    early_system, RemoteKind, EBUSY, EEXIST, EISDIR, ENOENT, ENOTDIR, EROFS, EXDEV,
};
use alloc::string::{String, ToString};
use core::str;
use rustos_user_abi::syscall::VfsIpcRequest;
use storage_core::fs::{FsCreateAttrs, FsNodeKind};
use super::super::storage_owner::{lock_vfs_storage, VfsStorage, VfsStorageGuard};
use vfsd::mount_table::CacheKey;



use super::{
    check_metadata_permission, check_parent_unlocked, dirty_drain_might_have_pages,
    with_active_shared_path_files, OpenRenameRetarget, RenameOutcome, UnlinkOutcome,
};

impl VfsStorage {
    /// Paths vfsd serves itself (never a writable volume): the synthetic root,
    /// `/dev`, `/proc`, `/sys`. A memory-filesystem mount that overlays part
    /// of that namespace (`/dev/shm`) is not virtual.
    pub(crate) fn is_virtual_path(&mut self, p: &str) -> bool {
        !self.tmpfs_owns(p)
            && (p == "/"
                || p == "/dev"
                || p.starts_with("/dev/")
                || p == "/proc"
                || p.starts_with("/proc/")
                || p == "/sys"
                || p.starts_with("/sys/"))
    }

    /// True when `path` and its immediate parent resolve to the same writable,
    /// non-POSIX mount (where `Metadata::plain` has `fs: None` and the volume
    /// itself enforces parent existence and `ENOTDIR`).
    pub(crate) fn can_skip_parent_perm_check(&mut self, path: &str) -> bool {
        if self.is_virtual_path(path) {
            return false;
        }
        if !self.tmpfs_owns(path) && !matches!(early_system::file_len(path), Ok(None)) {
            return false;
        }
        match self.resolve_mount_for_read(path) {
            Ok(resolved) => {
                resolved.parent_key.is_some()
                    && !resolved.caps.posix_nodes()
                    && !resolved.caps.read_only
            }
            Err(_) => false,
        }
    }

    /// True when both rename paths and their immediate parents resolve to the
    /// same writable, non-POSIX mount.
    pub(crate) fn can_skip_rename_perm_check(&mut self, old: &str, new: &str) -> bool {
        if self.is_virtual_path(old) || self.is_virtual_path(new) {
            return false;
        }
        if (!self.tmpfs_owns(old) && !matches!(early_system::file_len(old), Ok(None)))
            || (!self.tmpfs_owns(new) && !matches!(early_system::file_len(new), Ok(None)))
        {
            return false;
        }
        let (old_r, new_r) = match (
            self.resolve_mount_for_read(old),
            self.resolve_mount_for_read(new),
        ) {
            (Ok(o), Ok(n)) => (o, n),
            _ => return false,
        };
        old_r.mount_id == new_r.mount_id
            && old_r.parent_key.is_some()
            && new_r.parent_key.is_some()
            && !old_r.caps.posix_nodes()
            && !old_r.caps.read_only
    }

    /// Creates a directory without holding `VFS_STORAGE` across the per-mount
    /// `FsVolume::mkdir_with` media call.
    pub(crate) fn mkdir_path_unlocked(
        abs_path: &str,
        attrs: FsCreateAttrs,
        request: &VfsIpcRequest,
    ) -> i32 {
        let is_tmpfs = super::super::storage_owner::lock_vfs_storage().tmpfs_owns(abs_path);
        if !is_tmpfs {
            if let Err(errno) = check_parent_unlocked(abs_path, request, false) {
                return errno;
            }
        }
        let plan = {
            let mut storage = super::super::storage_owner::lock_vfs_storage();
            if storage.tmpfs_owns(abs_path) {
                let end = abs_path.rfind('/').unwrap_or(0);
                let parent = if end == 0 { "/" } else { &abs_path[..end] };
                let dir = match storage.metadata(parent) {
                    Ok(dir) if dir.kind == RemoteKind::Directory => dir,
                    Ok(_) => return ENOTDIR,
                    Err(errno) => return errno,
                };
                // Linux name lookup reports an existing target before testing
                // parent write permission, but still requires directory search.
                if let Err(errno) = check_metadata_permission(dir, request, 1, false) {
                    return errno;
                }
                match storage.metadata(abs_path) {
                    Ok(_) => return EEXIST,
                    Err(ENOENT) => {}
                    Err(errno) => return errno,
                }
                if let Err(errno) = check_metadata_permission(dir, request, 2, false) {
                    return errno;
                }
            }
            if storage.is_virtual_path(abs_path) {
                return EROFS;
            }
            if !storage.tmpfs_owns(abs_path)
                && matches!(early_system::file_len(abs_path), Ok(Some(_)))
            {
                return EEXIST;
            }
            let (_mid, rel_path, key, parent_key, caps, _imm, volume, _rms) =
                match storage.resolve_mount(abs_path) {
                    Ok(resolved) => resolved,
                    Err(errno) => return errno,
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
        match volume.mkdir_with(&rel_path, attrs) {
            Ok(()) => {
                let mut storage = super::super::storage_owner::lock_vfs_storage();
                if storage.mount_generation == mount_generation {
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&key, parent_key.as_ref());
                }
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        }
    }

    /// Unlinks or removes a directory without holding `VFS_STORAGE` across
    /// per-mount `FsVolume::rmdir` / `unlink` / `park_target_as_orphan` media
    /// IPC. Returns `None` when the caller must acquire `DRAIN_GATE`, drain
    /// dirty pages, and retry with `drain_held = true`.
    pub(crate) fn unlink_path_unlocked(
        abs_path: &str,
        remove_dir: bool,
        drain_held: bool,
        mut storage: VfsStorageGuard,
    ) -> Option<(UnlinkOutcome, VfsStorageGuard)> {
        let err_outcome = |status: i32, guard: VfsStorageGuard| {
            Some((UnlinkOutcome { status, retarget: None }, guard))
        };
        if storage.is_virtual_path(abs_path) {
            return err_outcome(EROFS, storage);
        }
        if !storage.tmpfs_owns(abs_path) && matches!(early_system::file_len(abs_path), Ok(Some(_)))
        {
            return err_outcome(EROFS, storage);
        }
        let resolved = match storage.resolve_mount_for_read(abs_path) {
            Ok(resolved) => resolved,
            Err(errno) => return err_outcome(errno, storage),
        };
        if resolved.caps.read_only {
            return err_outcome(EROFS, storage);
        }
        if storage.is_pending_unlink_key(&resolved.key) {
            return err_outcome(ENOENT, storage);
        }
        let mount_generation = storage.mount_generation;
        if remove_dir {
            if resolved.rel_path.is_empty() {
                return err_outcome(EBUSY, storage);
            }
            if !drain_held && dirty_drain_might_have_pages() {
                drop(storage);
                return None;
            }
            match storage.try_drain_dirty_all(false, drain_held) {
                Ok(true) => {}
                Ok(false) => {
                    drop(storage);
                    return None;
                }
                Err(errno) => return err_outcome(errno, storage),
            }
            storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
            storage.invalidate_subtree_caches(&resolved.key);
            if let Some(parent) = resolved.parent_key.as_ref() {
                storage.invalidate_parent_metadata(parent);
            }
            drop(storage);
            let res = resolved.volume.rmdir(&resolved.rel_path);
            let mut storage = lock_vfs_storage();
            let status = match res {
                Ok(()) => {
                    if storage.mount_generation == mount_generation {
                        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                        storage.invalidate_subtree_caches(&resolved.key);
                        if let Some(parent) = resolved.parent_key.as_ref() {
                            storage.invalidate_parent_metadata(parent);
                        }
                    }
                    0
                }
                Err(err) => vfsd::map_fs_error(err),
            };
            return err_outcome(status, storage);
        }
        let key_owned = resolved.key.clone();
        match storage.try_drain_dirty_key(&key_owned, drain_held) {
            Ok(true) => {}
            Ok(false) => {
                drop(storage);
                return None;
            }
            Err(errno) => return err_outcome(errno, storage),
        }
        if !resolved.caps.supports_unlink_while_open
            && storage.open_nodes.get(&resolved.key).is_some_and(|n| n.refs > 0)
        {
            let mount_point = match storage.mounts.by_id(resolved.mount_id) {
                Some(entry) => entry.mount_point.clone(),
                None => return err_outcome(ENOENT, storage),
            };
            storage.invalidate_path_exact(&resolved.key);
            storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
            drop(storage);
            match resolved.volume.metadata(&resolved.rel_path) {
                Ok(meta) if meta.kind == FsNodeKind::Directory => {
                    return err_outcome(EISDIR, lock_vfs_storage());
                }
                Ok(_) => {}
                Err(err) => return err_outcome(vfsd::map_fs_error(err), lock_vfs_storage()),
            }
            let parked = match vfsd::orphan_reclaim::park_target_as_orphan(
                &*resolved.volume,
                resolved.read_map_source.as_ref(),
                resolved.mount_id,
                resolved.caps.case_policy,
                &mount_point,
                &resolved.rel_path,
                &ORPHAN_NEXT_SEQ,
            ) {
                Ok(parked) => parked,
                Err(errno) => return err_outcome(errno, lock_vfs_storage()),
            };
            let mut storage = lock_vfs_storage();
            if storage.mount_generation == mount_generation {
                with_active_shared_path_files(storage.mount_generation, |shared| {
                    shared.rename(&resolved.key, parked.key.clone(), parked.rel.clone());
                });
                if let Some(mut node) = storage.open_nodes.remove(&resolved.key) {
                    if !node.pending_unlink {
                        node.pending_unlink = true;
                        storage.pending_unlink_count =
                            storage.pending_unlink_count.saturating_add(1);
                    }
                    node.orphan_rel = Some(parked.rel.clone());
                    storage.open_nodes.insert(parked.key.clone(), node);
                }
                storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                storage.invalidate_path_caches(&resolved.key, resolved.parent_key.as_ref());
                storage.invalidate_path_caches(&parked.key, None);
                storage.invalidate_parent_metadata(&parked.parent_key);
            }
            return Some((
                UnlinkOutcome {
                    status: 0,
                    retarget: Some(OpenRenameRetarget {
                        old_key: resolved.key.clone(),
                        new_key: resolved.key.clone(),
                        new_abs: String::new(),
                        move_old: false,
                        orphan_target: Some((parked.key, parked.abs)),
                    }),
                },
                storage,
            ));
        }
        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
        storage.invalidate_path_caches(&resolved.key, resolved.parent_key.as_ref());
        drop(storage);
        let res = resolved.volume.unlink(&resolved.rel_path);
        let mut storage = lock_vfs_storage();
        let status = match res {
            Ok(()) => {
                if storage.mount_generation == mount_generation {
                    with_active_shared_path_files(storage.mount_generation, |shared| {
                        shared.remove(&resolved.key);
                    });
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    storage.invalidate_path_caches(&resolved.key, resolved.parent_key.as_ref());
                }
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        };
        err_outcome(status, storage)
    }

    pub(crate) fn canonical_key_for_path(&mut self, abs_path: &str) -> Option<CacheKey> {
        self.resolve_mount_for_read(abs_path).ok().map(|r| r.key.clone())
    }

    /// Renames a path without holding `VFS_STORAGE` across per-mount `FsVolume`
    /// metadata / orphan-park / rename media IPC.
    pub(crate) fn rename_paths_unlocked(
        old_abs: &str,
        new_abs: &str,
        no_replace: bool,
        drain_held: bool,
        mut storage: VfsStorageGuard,
    ) -> Option<(RenameOutcome, VfsStorageGuard)> {
        let err_outcome = |status: i32, guard: VfsStorageGuard| {
            Some((RenameOutcome { status, retarget: None }, guard))
        };
        if storage.is_virtual_path(old_abs) || storage.is_virtual_path(new_abs) {
            return err_outcome(EROFS, storage);
        }
        let early_owned = |path: &str| matches!(early_system::file_len(path), Ok(Some(_)));
        if (!storage.tmpfs_owns(old_abs) && early_owned(old_abs))
            || (!storage.tmpfs_owns(new_abs) && early_owned(new_abs))
        {
            return err_outcome(EROFS, storage);
        }
        let old = match storage.resolve_mount_for_read(old_abs) {
            Ok(r) => r,
            Err(e) => return err_outcome(e, storage),
        };
        let new = match storage.resolve_mount_for_read(new_abs) {
            Ok(r) => r,
            Err(e) => return err_outcome(e, storage),
        };
        if old.mount_id != new.mount_id {
            return err_outcome(EXDEV, storage);
        }
        if old.caps.read_only {
            return err_outcome(EROFS, storage);
        }
        if storage.is_pending_unlink_key(&old.key) {
            return err_outcome(ENOENT, storage);
        }
        // Renaming a file onto itself without RENAME_NOREPLACE is a POSIX
        // no-op even when the file is open on a path-addressed volume.
        if old.key == new.key && !no_replace {
            drop(storage);
            let status = match old.volume.metadata(&old.rel_path) {
                Ok(_) => 0,
                Err(err) => vfsd::map_fs_error(err),
            };
            return err_outcome(status, lock_vfs_storage());
        }
        let mount_generation = storage.mount_generation;
        let old_open = storage.open_nodes.get(&old.key).is_some_and(|n| n.refs > 0);
        let new_open = storage.open_nodes.get(&new.key).is_some_and(|n| n.refs > 0);
        let new_pending_unlink = storage.is_pending_unlink_key(&new.key);
        let old_known_file = matches!(
            storage.metadata_cache.get(&old.key),
            Some(Ok(meta)) if meta.kind == RemoteKind::File
        );
        let open_fat_rename = !old.caps.supports_unlink_while_open && (old_open || new_open);
        if !old.caps.supports_unlink_while_open
            && !open_fat_rename
            && !old_known_file
            && !old.key.1.is_empty()
            && !storage.open_nodes.is_empty()
            && vfsd::mount_table::Descendants::of(&old.key)
                .entries(&storage.open_nodes)
                .any(|(_, node)| node.refs > 0)
        {
            return err_outcome(EBUSY, storage);
        }
        if !drain_held && dirty_drain_might_have_pages() {
            drop(storage);
            return None;
        }
        if drain_held {
            if let Err(errno) = storage.try_drain_dirty_all(false, true) {
                return err_outcome(errno, storage);
            }
        }
        if open_fat_rename {
            let mount_point = match storage.mounts.by_id(old.mount_id) {
                Some(entry) => entry.mount_point.clone(),
                None => return err_outcome(ENOENT, storage),
            };
            storage.invalidate_path_exact(&old.key);
            if old.key != new.key {
                storage.invalidate_path_exact(&new.key);
            }
            storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
            drop(storage);

            let old_meta = match old.volume.metadata(&old.rel_path) {
                Ok(meta) => meta,
                Err(err) => return err_outcome(vfsd::map_fs_error(err), lock_vfs_storage()),
            };
            if old_meta.kind == storage_core::fs::FsNodeKind::Directory {
                return err_outcome(EBUSY, lock_vfs_storage());
            }
            let new_exists = match old.volume.metadata(&new.rel_path) {
                Ok(new_meta) => {
                    if new_meta.kind == storage_core::fs::FsNodeKind::Directory {
                        return err_outcome(EISDIR, lock_vfs_storage());
                    }
                    if no_replace && !new_pending_unlink {
                        return err_outcome(EEXIST, lock_vfs_storage());
                    }
                    true
                }
                Err(storage_core::FsError::NotFound) => {
                    if new_open {
                        return err_outcome(EBUSY, lock_vfs_storage());
                    }
                    false
                }
                Err(err) => return err_outcome(vfsd::map_fs_error(err), lock_vfs_storage()),
            };
            let rms = old.read_map_source.as_ref();
            let need_orphan = new_open && new_exists;
            let res: Result<
                (bool, Option<vfsd::orphan_reclaim::ParkedOrphan>),
                (i32, Option<vfsd::orphan_reclaim::ParkedOrphan>),
            > = if need_orphan {
                match vfsd::orphan_reclaim::park_target_as_orphan(
                    &*old.volume,
                    rms,
                    old.mount_id,
                    old.caps.case_policy,
                    &mount_point,
                    &new.rel_path,
                    &ORPHAN_NEXT_SEQ,
                ) {
                    Ok(parked) => match vfsd::orphan_reclaim::rename_one_entry(
                        &*old.volume,
                        rms,
                        &old.rel_path,
                        &new.rel_path,
                        true,
                        false,
                        true,
                    ) {
                        Ok(is_dir) => Ok((is_dir, Some(parked))),
                        Err(errno) => {
                            if vfsd::orphan_reclaim::rename_one_entry(
                                &*old.volume,
                                rms,
                                &parked.rel,
                                &new.rel_path,
                                false,
                                true,
                                true,
                            )
                            .is_ok()
                            {
                                Err((errno, None))
                            } else {
                                Err((errno, Some(parked)))
                            }
                        }
                    },
                    Err(errno) => Err((errno, None)),
                }
            } else {
                vfsd::orphan_reclaim::rename_one_entry(
                    &*old.volume,
                    rms,
                    &old.rel_path,
                    &new.rel_path,
                    !no_replace,
                    no_replace,
                    true,
                )
                .map(|is_dir| (is_dir, None))
                .map_err(|errno| (errno, None))
            };
            let mut storage = lock_vfs_storage();
            let (status, move_old, orphan_info) = match res {
                Ok((_, orphan_info)) => (0, old_open, orphan_info),
                Err((errno, orphan_info)) => (errno, false, orphan_info),
            };
            let retarget = if (status == 0 || orphan_info.is_some())
                && storage.mount_generation == mount_generation
            {
                let orphan_target = if let Some(parked) = orphan_info {
                    with_active_shared_path_files(storage.mount_generation, |shared| {
                        shared.rename(&new.key, parked.key.clone(), parked.rel.clone());
                    });
                    if let Some(mut node) = storage.open_nodes.remove(&new.key) {
                        if !node.pending_unlink {
                            node.pending_unlink = true;
                            storage.pending_unlink_count =
                                storage.pending_unlink_count.saturating_add(1);
                        }
                        node.orphan_rel = Some(parked.rel.clone());
                        storage.open_nodes.insert(parked.key.clone(), node);
                    }
                    storage.invalidate_path_caches(&parked.key, None);
                    storage.invalidate_parent_metadata(&parked.parent_key);
                    Some((parked.key, parked.abs))
                } else {
                    None
                };
                if move_old {
                    with_active_shared_path_files(storage.mount_generation, |shared| {
                        shared.rename(&old.key, new.key.clone(), new.rel_path.clone());
                    });
                    if let Some(mut node) = storage.open_nodes.remove(&old.key) {
                        if storage.open_nodes.get(&new.key).is_some_and(|n| n.pending_unlink) {
                            storage.pending_unlink_count =
                                storage.pending_unlink_count.saturating_sub(1);
                        }
                        node.pending_unlink = false;
                        node.orphan_rel = None;
                        storage.open_nodes.insert(new.key.clone(), node);
                    }
                } else if status == 0 {
                    with_active_shared_path_files(storage.mount_generation, |shared| {
                        shared.rename(&old.key, new.key.clone(), new.rel_path.clone());
                    });
                }
                storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                storage.invalidate_path_caches(&old.key, None);
                if old.key != new.key {
                    storage.invalidate_path_caches(&new.key, None);
                }
                if let Some(parent) = old.parent_key.as_ref() {
                    storage.invalidate_parent_metadata(parent);
                }
                if new.parent_key != old.parent_key {
                    if let Some(parent) = new.parent_key.as_ref() {
                        storage.invalidate_parent_metadata(parent);
                    }
                }
                Some(OpenRenameRetarget {
                    old_key: old.key.clone(),
                    new_key: new.key.clone(),
                    new_abs: new_abs.to_string(),
                    move_old,
                    orphan_target,
                })
            } else {
                None
            };
            return Some((RenameOutcome { status, retarget }, storage));
        }

        storage.invalidate_path_exact(&old.key);
        if old.key != new.key {
            storage.invalidate_path_exact(&new.key);
        }
        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
        drop(storage);

        let renamed = vfsd::orphan_reclaim::rename_one_entry(
            &*old.volume,
            old.read_map_source.as_ref(),
            &old.rel_path,
            &new.rel_path,
            !no_replace,
            no_replace,
            old_known_file,
        );
        let mut storage = lock_vfs_storage();
        let outcome = match renamed {
            Ok(renamed_is_dir) => {
                if storage.mount_generation == mount_generation {
                    with_active_shared_path_files(storage.mount_generation, |shared| {
                        shared.rename(&old.key, new.key.clone(), new.rel_path.clone());
                    });
                    storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                    if renamed_is_dir {
                        storage.invalidate_subtree_caches(&old.key);
                        if old.key != new.key {
                            storage.invalidate_subtree_caches(&new.key);
                        }
                    } else {
                        storage.invalidate_path_caches(&old.key, None);
                        if old.key != new.key {
                            storage.invalidate_path_caches(&new.key, None);
                        }
                    }
                    if let Some(parent) = old.parent_key.as_ref() {
                        storage.invalidate_parent_metadata(parent);
                    }
                    if new.parent_key != old.parent_key {
                        if let Some(parent) = new.parent_key.as_ref() {
                            storage.invalidate_parent_metadata(parent);
                        }
                    }
                }
                RenameOutcome { status: 0, retarget: None }
            }
            Err(errno) => RenameOutcome { status: errno, retarget: None },
        };
        Some((outcome, storage))
    }

}
