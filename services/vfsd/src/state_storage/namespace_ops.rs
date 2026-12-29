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
use super::super::storage_owner::VfsStorage;
use vfsd::mount_table::CacheKey;



use super::{
    check_metadata_permission, check_parent, dirty_drain_might_have_pages, with_active_shared_path_files, OpenRenameRetarget, RenameOutcome, UnlinkOutcome,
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
            } else if let Err(errno) = check_parent(&mut storage, abs_path, request, false) {
                return errno;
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

    pub(crate) fn unlink_path_with_drain(
        &mut self,
        abs_path: &str,
        remove_dir: bool,
        drain_held: bool,
    ) -> Option<UnlinkOutcome> {
        let err_outcome = |status: i32| Some(UnlinkOutcome { status, retarget: None });
        if self.is_virtual_path(abs_path) {
            return err_outcome(EROFS);
        }
        if !self.tmpfs_owns(abs_path) && matches!(early_system::file_len(abs_path), Ok(Some(_))) {
            return err_outcome(EROFS);
        }
        let resolved = match self.resolve_mount_for_read(abs_path) {
            Ok(resolved) => resolved,
            Err(errno) => return err_outcome(errno),
        };
        let (rel_path, key, parent_key, caps, volume, rms) = (
            &resolved.rel_path,
            &resolved.key,
            &resolved.parent_key,
            resolved.caps,
            &resolved.volume,
            resolved.read_map_source.as_ref(),
        );
        if caps.read_only {
            return err_outcome(EROFS);
        }
        if self.is_pending_unlink_key(key) {
            return err_outcome(ENOENT);
        }
        if remove_dir {
            if rel_path.is_empty() {
                return err_outcome(EBUSY);
            }
            // Drop `VFS_STORAGE` before draining all dirty pages so unrelated
            // lookups and cold faults do not stall behind writeback.
            if !drain_held && dirty_drain_might_have_pages() {
                return None;
            }
            match self.try_drain_dirty_all(false, drain_held) {
                Ok(true) => {}
                Ok(false) => return None,
                Err(errno) => return err_outcome(errno),
            }
            return err_outcome(match volume.rmdir(rel_path) {
                Ok(()) => {
                    self.invalidate_subtree_caches(key);
                    if let Some(parent) = parent_key.as_ref() {
                        self.invalidate_parent_metadata(parent);
                    }
                    0
                }
                Err(err) => vfsd::map_fs_error(err),
            });
        }
        // Even a deferred unlink invalidates the write map and dirty target.
        // Do not retire that identity on contention or failed writeback.
        match self.try_drain_dirty_key(key, drain_held) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(errno) => return err_outcome(errno),
        }
        if !caps.supports_unlink_while_open && self.open_nodes.get(key).is_some_and(|n| n.refs > 0) {
            match volume.metadata(rel_path) {
                Ok(meta) if meta.kind == FsNodeKind::Directory => return err_outcome(EISDIR),
                Ok(_) => {}
                Err(err) => return err_outcome(vfsd::map_fs_error(err)),
            }
            // Retire clean_cache/read_maps/write_maps after the dirty drain and
            // before parking the directory entry under `ORPHAN_DIR_NAME`.
            self.invalidate_path_exact(key);
            let parked = match self.park_open_target_as_orphan(
                resolved.mount_id,
                caps.case_policy,
                &**volume,
                rms,
                rel_path,
            ) {
                Ok(parked) => parked,
                Err(errno) => return err_outcome(errno),
            };
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.rename(key, parked.key.clone(), parked.rel.clone());
            });
            if let Some(mut node) = self.open_nodes.remove(key) {
                if !node.pending_unlink {
                    node.pending_unlink = true;
                    self.pending_unlink_count = self.pending_unlink_count.saturating_add(1);
                }
                node.orphan_rel = Some(parked.rel.clone());
                self.open_nodes.insert(parked.key.clone(), node);
            }
            self.invalidate_path_caches(key, parent_key.as_ref());
            self.invalidate_path_caches(&parked.key, None);
            self.invalidate_parent_metadata(&parked.parent_key);
            return Some(UnlinkOutcome {
                status: 0,
                retarget: Some(OpenRenameRetarget {
                    old_key: key.clone(),
                    new_key: key.clone(),
                    new_abs: String::new(),
                    move_old: false,
                    orphan_target: Some((parked.key, parked.abs)),
                }),
            });
        }
        err_outcome(match volume.unlink(rel_path) {
            Ok(()) => {
                with_active_shared_path_files(self.mount_generation, |shared| {
                    shared.remove(key);
                });
                self.invalidate_path_caches(key, parent_key.as_ref());
                0
            }
            Err(err) => vfsd::map_fs_error(err),
        })
    }

    pub(crate) fn canonical_key_for_path(&mut self, abs_path: &str) -> Option<CacheKey> {
        self.resolve_mount_for_read(abs_path).ok().map(|r| r.key.clone())
    }

    pub(crate) fn rename_paths_with_drain_detailed(
        &mut self,
        old_abs: &str,
        new_abs: &str,
        no_replace: bool,
        drain_held: bool,
    ) -> Option<RenameOutcome> {
        let err_outcome = |status: i32| Some(RenameOutcome { status, retarget: None });
        if self.is_virtual_path(old_abs) || self.is_virtual_path(new_abs) {
            return err_outcome(EROFS);
        }
        let early_owned = |path: &str| matches!(early_system::file_len(path), Ok(Some(_)));
        if (!self.tmpfs_owns(old_abs) && early_owned(old_abs))
            || (!self.tmpfs_owns(new_abs) && early_owned(new_abs))
        {
            return err_outcome(EROFS);
        }
        // Only mount routing and normalized keys are generation-cached.
        // Permissions, open nodes, writeback and the rename stay live.
        let old = match self.resolve_mount_for_read(old_abs) {
            Ok(r) => r,
            Err(e) => return err_outcome(e),
        };
        let new = match self.resolve_mount_for_read(new_abs) {
            Ok(r) => r,
            Err(e) => return err_outcome(e),
        };
        let (old_key, new_key) = (&old.key, &new.key);
        let (old_rel, new_rel) = (&old.rel_path, &new.rel_path);
        let (old_pk, new_pk) = (&old.parent_key, &new.parent_key);
        let (old_caps, volume) = (old.caps, &old.volume);
        if old.mount_id != new.mount_id {
            return err_outcome(EXDEV);
        }
        if old_caps.read_only {
            return err_outcome(EROFS);
        }
        if self.is_pending_unlink_key(old_key) {
            return err_outcome(ENOENT);
        }
        // Renaming a file onto itself without RENAME_NOREPLACE is a POSIX
        // no-op even when the file is open on a path-addressed volume.
        if old_key == new_key && !no_replace {
            return err_outcome(match volume.metadata(old_rel) {
                Ok(_) => 0,
                Err(err) => vfsd::map_fs_error(err),
            });
        }
        let old_open = self.open_nodes.get(old_key).is_some_and(|n| n.refs > 0);
        let new_open = self.open_nodes.get(new_key).is_some_and(|n| n.refs > 0);
        let new_pending_unlink = self.is_pending_unlink_key(new_key);
        let mut old_known_file = matches!(
            self.metadata_cache.get(old_key),
            Some(Ok(meta)) if meta.kind == RemoteKind::File
        );
        let open_fat_rename = !old_caps.supports_unlink_while_open && (old_open || new_open);
        let mut new_exists = false;
        if open_fat_rename {
            let old_meta = match volume.metadata(old_rel) {
                Ok(meta) => meta,
                Err(err) => return err_outcome(vfsd::map_fs_error(err)),
            };
            // Renaming an open directory (or replacing with a directory) stays
            // EBUSY on path-addressed FAT volumes.
            if old_meta.kind == storage_core::fs::FsNodeKind::Directory {
                return err_outcome(EBUSY);
            }
            old_known_file = true;
            match volume.metadata(new_rel) {
                Ok(new_meta) => {
                    if new_meta.kind == storage_core::fs::FsNodeKind::Directory {
                        return err_outcome(EISDIR);
                    }
                    if no_replace && !new_pending_unlink {
                        return err_outcome(EEXIST);
                    }
                    new_exists = true;
                }
                Err(storage_core::fs::FsError::NotFound) => {
                    if new_open {
                        // Do not overwrite a live open_nodes record whose
                        // backing path already vanished externally.
                        return err_outcome(EBUSY);
                    }
                }
                Err(err) => return err_outcome(vfsd::map_fs_error(err)),
            }
        }
        // A path-addressed volume cannot rename a directory out from under
        // descriptors that name their file by path.
        if !old_caps.supports_unlink_while_open
            && !old_known_file
            && !old_key.1.is_empty()
            && !self.open_nodes.is_empty()
            && vfsd::mount_table::Descendants::of(old_key)
                .entries(&self.open_nodes)
                .any(|(_, node)| node.refs > 0)
        {
            return err_outcome(EBUSY);
        }
        // FAT 8.3 aliases are distinct vfsd path keys. A path-only drain
        // could miss dirty data for the same directory entry, so keep the
        // global writeback barrier until rename can fence physical identities.
        // Drop `VFS_STORAGE` before draining all dirty pages so unrelated
        // lookups and cold faults do not stall behind writeback.
        if !drain_held && dirty_drain_might_have_pages() {
            return None;
        }
        let rms = old.read_map_source.as_ref();
        if open_fat_rename {
            let need_orphan = new_open && new_exists;
            let mount_point = if need_orphan {
                match self.mounts.by_id(old.mount_id) {
                    Some(entry) => entry.mount_point.clone(),
                    None => return err_outcome(ENOENT),
                }
            } else {
                String::new()
            };
            let run_open_rename = || -> Result<(bool, Option<vfsd::orphan_reclaim::ParkedOrphan>), (i32, Option<vfsd::orphan_reclaim::ParkedOrphan>)> {
                if need_orphan {
                    let parked = match vfsd::orphan_reclaim::park_target_as_orphan(
                        &**volume,
                        rms,
                        old.mount_id,
                        old_caps.case_policy,
                        &mount_point,
                        new_rel,
                        &ORPHAN_NEXT_SEQ,
                    ) {
                        Ok(parked) => parked,
                        Err(errno) => return Err((errno, None)),
                    };
                    match vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, old_rel, new_rel, true, false, true) {
                        Ok(is_dir) => Ok((is_dir, Some(parked))),
                        Err(errno) => {
                            // Best-effort rollback so a failed move leaves dst intact.
                            if vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, &parked.rel, new_rel, false, true, true).is_ok() {
                                Err((errno, None))
                            } else {
                                // Rollback failed: keep live dst handles pointing at the orphan.
                                Err((errno, Some(parked)))
                            }
                        }
                    }
                } else {
                    vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, old_rel, new_rel, !no_replace, no_replace, true)
                        .map(|is_dir| (is_dir, None))
                        .map_err(|errno| (errno, None))
                }
            };
            // Retire clean_cache/read_maps/write_maps after the dirty drain and
            // before mutating directory entries so Ring 0 can never serve stale pages.
            let res = if drain_held {
                if let Err(errno) = self.try_drain_dirty_all(false, true) {
                    return err_outcome(errno);
                }
                self.invalidate_path_exact(old_key);
                if old_key != new_key {
                    self.invalidate_path_exact(new_key);
                }
                run_open_rename()
            } else {
                self.invalidate_path_exact(old_key);
                if old_key != new_key {
                    self.invalidate_path_exact(new_key);
                }
                run_open_rename()
            };
            let (status, move_old, orphan_info) = match res {
                Ok((_, orphan_info)) => (0, old_open, orphan_info),
                Err((errno, orphan_info)) => (errno, false, orphan_info),
            };
            let retarget = if status == 0 || orphan_info.is_some() {
                let orphan_target = if let Some(parked) = orphan_info {
                    with_active_shared_path_files(self.mount_generation, |shared| {
                        shared.rename(new_key, parked.key.clone(), parked.rel.clone());
                    });
                    if let Some(mut node) = self.open_nodes.remove(new_key) {
                        if !node.pending_unlink {
                            node.pending_unlink = true;
                            self.pending_unlink_count = self.pending_unlink_count.saturating_add(1);
                        }
                        node.orphan_rel = Some(parked.rel.clone());
                        self.open_nodes.insert(parked.key.clone(), node);
                    }
                    self.invalidate_path_caches(&parked.key, None);
                    self.invalidate_parent_metadata(&parked.parent_key);
                    Some((parked.key, parked.abs))
                } else {
                    None
                };
                if move_old {
                    with_active_shared_path_files(self.mount_generation, |shared| {
                        shared.rename(old_key, new_key.clone(), new_rel.clone());
                    });
                    if let Some(mut node) = self.open_nodes.remove(old_key) {
                        if self.open_nodes.get(new_key).is_some_and(|n| n.pending_unlink) {
                            self.pending_unlink_count = self.pending_unlink_count.saturating_sub(1);
                        }
                        node.pending_unlink = false;
                        node.orphan_rel = None;
                        self.open_nodes.insert(new_key.clone(), node);
                    }
                } else if status == 0 {
                    with_active_shared_path_files(self.mount_generation, |shared| {
                        shared.rename(old_key, new_key.clone(), new_rel.clone());
                    });
                }
                self.invalidate_path_caches(old_key, None);
                if old_key != new_key {
                    self.invalidate_path_caches(new_key, None);
                }
                if let Some(parent) = old_pk.as_ref() {
                    self.invalidate_parent_metadata(parent);
                }
                if new_pk != old_pk {
                    if let Some(parent) = new_pk.as_ref() {
                        self.invalidate_parent_metadata(parent);
                    }
                }
                Some(OpenRenameRetarget {
                    old_key: old_key.clone(),
                    new_key: new_key.clone(),
                    new_abs: new_abs.to_string(),
                    move_old,
                    orphan_target,
                })
            } else {
                None
            };
            return Some(RenameOutcome { status, retarget });
        }
        let mut renamed_is_dir = true;
        let do_rename = |is_dir: &mut bool| {
            vfsd::orphan_reclaim::rename_one_entry(&**volume, rms, old_rel, new_rel, !no_replace, no_replace, old_known_file)
                .map(|dir| {
                    *is_dir = dir;
                })
        };
        let renamed = if drain_held {
            vfsd::rename_after_dirty_drain(
                || self.try_drain_dirty_all(false, true).map(|_| ()),
                || do_rename(&mut renamed_is_dir),
            )
        } else {
            do_rename(&mut renamed_is_dir)
        };
        Some(match renamed {
            Ok(()) => {
                with_active_shared_path_files(self.mount_generation, |shared| {
                    shared.rename(old_key, new_key.clone(), new_rel.clone());
                });
                if renamed_is_dir {
                    self.invalidate_subtree_caches(old_key);
                    if old_key != new_key {
                        self.invalidate_subtree_caches(new_key);
                    }
                } else {
                    self.invalidate_path_caches(old_key, None);
                    if old_key != new_key {
                        self.invalidate_path_caches(new_key, None);
                    }
                }
                if let Some(parent) = old_pk.as_ref() {
                    self.invalidate_parent_metadata(parent);
                }
                if new_pk != old_pk {
                    if let Some(parent) = new_pk.as_ref() {
                        self.invalidate_parent_metadata(parent);
                    }
                }
                RenameOutcome { status: 0, retarget: None }
            }
            Err(errno) => RenameOutcome { status: errno, retarget: None },
        })
    }

}
