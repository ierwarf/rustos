// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: live sizes, dirty-key draining, write/truncate, and fsync target capture.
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

use super::super::storage_owner::{self, lock_vfs_storage, VfsStorage};
use super::super::{
    clean_cache,
    early_system, EINVAL, EROFS,
    ESTALE,
};
use alloc::string::String;
use core::str;
use super::super::util::path_inode;
use vfsd::mount_table::CacheKey;



use super::{
    dirty_drain_might_have_pages, record_dirty_drain_verified, with_active_shared_path_files,
    NON_MAPPED_WRITE_SEQ,
};
use super::shared_backing::map_range_error;

impl VfsStorage {
    pub(crate) fn live_len_for_path(&mut self, abs_path: &str, fallback: u64) -> u64 {
        if let Ok((_mid, _rel, key, _pk, _caps, _imm, _vol, _rms)) = self.resolve_mount(abs_path) {
            if let Some(len) =
                with_active_shared_path_files(self.mount_generation, |shared| shared.len_of(&key))
                    .flatten()
            {
                return len;
            }
            if let Some(node) = self.open_nodes.get(&key) {
                return node.live_len;
            }
        }
        fallback
    }

    pub(crate) fn live_stat_for_path(&mut self, abs_path: &str, fallback_len: u64) -> (u64, u64) {
        if let Ok((_mid, _rel, key, _pk, caps, _imm, _vol, _rms)) = self.resolve_mount(abs_path) {
            let len = with_active_shared_path_files(self.mount_generation, |shared| {
                shared.len_of(&key)
            })
            .flatten()
            .unwrap_or_else(|| {
                self.open_nodes
                    .get(&key)
                    .map_or(fallback_len, |node| node.live_len)
            });
            let inode = vfsd::path::path_inode_for_policy(abs_path.as_bytes(), caps.case_policy);
            return (len, inode);
        }
        (fallback_len, path_inode(abs_path.as_bytes()))
    }

    pub(crate) fn invalidate_write_data_caches_keep_clean(&mut self, key: &CacheKey) {
        NON_MAPPED_WRITE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
        self.metadata_cache.remove(key);
        self.metadata_cache_lru.remove(key);
        self.file_bytes_cache_lru.remove(key);
        if let Some(bytes) = self.file_bytes_cache.remove(key) {
            self.file_bytes_cache_bytes = self.file_bytes_cache_bytes.saturating_sub(bytes.len());
        }
        self.read_maps_lru.remove(key);
        if self.last_read_map_key.as_ref() == Some(key) {
            self.last_read_map_key = None;
        }
        if let Some(map) = self.read_maps.remove(key) {
            self.read_map_bytes = self.read_map_bytes.saturating_sub(map.metadata_bytes());
        }
        if let Some(snapshot) = self.executable_snapshot_cache.remove(key) {
            self.retire_snapshot_fd(snapshot.fd);
            self.executable_snapshot_cache_bytes = self
                .executable_snapshot_cache_bytes
                .saturating_sub(snapshot.file_bytes as usize);
        }
    }

    pub(crate) fn try_drain_dirty_key(&mut self, key: &CacheKey, drain_held: bool) -> Result<bool, i32> {
        if !clean_cache::has_writable_bound() {
            return Ok(true);
        }
        let Some(&(vol, obj)) = self.dirty_keys.get(key) else {
            return Ok(true);
        };
        let _guard = if drain_held {
            None
        } else {
            match storage_owner::try_lock_drain_gate() {
                Some(guard) => Some(guard),
                None => return Ok(false),
            }
        };
        let mut staging = core::mem::take(&mut self.dirty_drain_buf);
        let res = clean_cache::drain_dirty(vol, obj, false, &mut staging, |descs, data| {
            self.flush_dirty_batch(descs, data)
        });
        self.dirty_drain_buf = staging;
        res.map(|()| true)
    }

    /// Retires any writable Ring 0 clean-cache binding for `key`, drains all
    /// remaining dirty pages for it to backing storage, and removes `key` from
    /// `dirty_keys` so `MAP_SHARED` publishing never split-brains against a
    /// live clean-cache write binding or loops on a drained-but-bound key.
    pub(crate) fn retire_and_drain_dirty_key(
        &mut self,
        key: &CacheKey,
        drain_held: bool,
    ) -> Result<bool, i32> {
        let Some(&(vol, obj)) = self.dirty_keys.get(key) else {
            return Ok(true);
        };
        let _guard = if drain_held {
            None
        } else {
            match storage_owner::try_lock_drain_gate() {
                Some(guard) => Some(guard),
                None => return Ok(false),
            }
        };
        // Freeze `writable_len = 0` in Ring 0 before draining so concurrent
        // Ring 0 writes cannot re-dirty pages after `drain_dirty` completes,
        // while keeping `dirty_targets` intact for `flush_dirty_batch`.
        let gen = self
            .write_maps
            .get(key)
            .or_else(|| self.read_maps.get(key))
            .map_or(0, |map| map.identity().generation);
        clean_cache::retire_hook(vol, obj, gen);
        let mut staging = core::mem::take(&mut self.dirty_drain_buf);
        let res = clean_cache::drain_dirty(vol, obj, true, &mut staging, |descs, data| {
            self.flush_dirty_batch(descs, data)
        });
        self.dirty_drain_buf = staging;
        res?;
        self.remove_write_map(key);
        Ok(true)
    }

    pub(crate) fn drain_dirty_all(&mut self, force: bool) -> Result<(), i32> {
        assert!(
            self.try_drain_dirty_all(force, false)?,
            "drain_dirty_all called without outer drain gate during contention"
        );
        Ok(())
    }

    pub(crate) fn try_drain_dirty_all(&mut self, force: bool, drain_held: bool) -> Result<bool, i32> {
        if !force && !dirty_drain_might_have_pages() {
            return Ok(true);
        }
        let _guard = if drain_held {
            None
        } else {
            match storage_owner::try_lock_drain_gate() {
                Some(guard) => Some(guard),
                None => return Ok(false),
            }
        };
        let retired_before = super::dirty_retire_seq_snapshot();
        let mut staging = core::mem::take(&mut self.dirty_drain_buf);
        let res = clean_cache::drain_dirty(0, 0, force, &mut staging, |descs, data| {
            self.flush_dirty_batch(descs, data)
        });
        self.dirty_drain_buf = staging;
        res.map(|()| {
            record_dirty_drain_verified(retired_before);
            true
        })
    }

    pub(crate) fn flush_dirty_batch(
        &mut self,
        descs: &[rustos_user_abi::syscall::RustosVfsCleanDirtyEntry],
        data: &[u8],
    ) -> Result<(), i32> {
        if !vfsd::dirty_drain_targets_known(descs, |entry| {
            self.dirty_targets.get(&(entry.volume, entry.object)).is_some_and(
                |(mount, _, _)| self.mounts.by_id(*mount).is_some(),
            )
        }) {
            return Err(ESTALE);
        }
        let mut i = 0usize;
        while i < descs.len() {
            let first = descs[i];
            let mut end_idx = i;
            while end_idx + 1 < descs.len() {
                let prev = descs[end_idx];
                let next = descs[end_idx + 1];
                if next.volume == first.volume
                    && next.object == first.object
                    && prev.valid_bytes == 4096
                    && next.page_index == prev.page_index + 1
                {
                    end_idx += 1;
                } else {
                    break;
                }
            }
            let last = descs[end_idx];
            let slice_start = i * 4096;
            let slice_end = end_idx * 4096 + last.valid_bytes as usize;
            let slice = &data[slice_start..slice_end];
            let offset = first.page_index * 4096;

            if let Some((mount_id, rel_path, key)) =
                self.dirty_targets.get(&(first.volume, first.object)).cloned()
            {
                let (rms, volume) = {
                    let mount = self.mounts.by_id(mount_id).ok_or(ESTALE)?;
                    (mount.read_map_source.clone(), mount.volume.clone())
                };
                let mut wrote = false;
                if let Some(rms) = rms {
                    if !self.write_maps.contains_key(&key) {
                        if let Ok(wmap) =
                            rms.plan_write_map(&rel_path, vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                        {
                            self.insert_write_map(key.clone(), alloc::sync::Arc::new(wmap));
                        }
                    }
                    if let Some(wmap) = self.write_maps.get(&key).cloned() {
                        self.write_maps_lru.touch(&key);
                        match rms.write_mapped_at_drained(&wmap, offset, slice) {
                            Ok(bytes) => {
                                vfsd::dirty_drain_exact_write(bytes, slice.len())?;
                                wrote = true;
                            }
                            Err(storage_core::file_io::RangeError::Stale) => {
                                self.write_maps.remove(&key);
                                self.write_maps_lru.remove(&key);
                                if let Ok(wmap2) = rms.plan_write_map(
                                    &rel_path,
                                    vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                                ) {
                                    if let Ok(bytes) = rms.write_mapped_at_drained(&wmap2, offset, slice) {
                                        vfsd::dirty_drain_exact_write(bytes, slice.len())?;
                                        wrote = true;
                                    }
                                    self.insert_write_map(key.clone(), alloc::sync::Arc::new(wmap2));
                                }
                            }
                            Err(storage_core::file_io::RangeError::Invalid) => {
                                self.write_maps.remove(&key);
                                self.write_maps_lru.remove(&key);
                            }
                            Err(err) => return Err(map_range_error(err)),
                        }
                    }
                }
                if !wrote {
                    let (bytes, _) = volume
                        .write_at(&rel_path, offset, slice)
                        .map_err(vfsd::map_fs_error)?;
                    vfsd::dirty_drain_exact_write(bytes, slice.len())?;
                }
                self.invalidate_write_data_caches_keep_clean(&key);
            } else {
                return Err(ESTALE);
            }
            i = end_idx + 1;
        }
        Ok(())
    }

    pub(crate) fn invalidate_write_data_caches(&mut self, key: &CacheKey) {
        self.metadata_cache.remove(key);
        self.metadata_cache_lru.remove(key);
        self.file_bytes_cache_lru.remove(key);
        if let Some(bytes) = self.file_bytes_cache.remove(key) {
            self.file_bytes_cache_bytes = self.file_bytes_cache_bytes.saturating_sub(bytes.len());
        }
        self.read_maps_lru.remove(key);
        if self.last_read_map_key.as_ref() == Some(key) {
            self.last_read_map_key = None;
        }
        if let Some(map) = self.read_maps.remove(key) {
            self.read_map_bytes = self.read_map_bytes.saturating_sub(map.metadata_bytes());
            let id = map.identity();
            clean_cache::retire_hook(id.volume, id.object, id.generation);
        }
        if let Some(snapshot) = self.executable_snapshot_cache.remove(key) {
            self.retire_snapshot_fd(snapshot.fd);
            self.executable_snapshot_cache_bytes = self
                .executable_snapshot_cache_bytes
                .saturating_sub(snapshot.file_bytes as usize);
        }
    }

    /// Writes through the mount's volume (or live shared mapping) without
    /// holding `VFS_STORAGE` across `storaged` media IPC.
    ///
    /// Lock order: `DRAIN_GATE` (when dirty pages exist) -> `VFS_STORAGE`
    /// (prepare/invalidate) -> release `VFS_STORAGE` -> per-mount `FsVolume` /
    /// `ReadMapSupport` write -> brief `VFS_STORAGE` (commit `live_len` +
    /// second invalidation). Bumping `cache_generation` before and after
    /// guarantees concurrent readers cannot publish stale cache entries across
    /// the unlocked write window.
    pub(crate) fn write_at_path_unlocked(
        abs_path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<(usize, u64), i32> {
        enum WritePlan {
            SharedDone((usize, u64)),
            RetryUnderDrain,
            MediaWrite {
                mount_generation: u64,
                key: CacheKey,
                rel_path: String,
                is_immutable: bool,
                live_len: u64,
                volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
                rms: Option<alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>>,
                wmap: Option<alloc::sync::Arc<storage_core::file_io::FileReadMap>>,
            },
        }

        for drain_held in [false, true] {
            let _drain = drain_held.then(storage_owner::lock_drain_gate);
            let plan = {
                let mut storage = lock_vfs_storage();
                let resolved = storage.resolve_mount_for_read(abs_path)?;
                if resolved.caps.read_only {
                    return Err(EROFS);
                }
                let key = resolved.key.clone();
                if !storage.try_drain_dirty_key(&key, drain_held)? {
                    WritePlan::RetryUnderDrain
                } else {
                    let shared_res =
                        with_active_shared_path_files(storage.mount_generation, |shared| {
                            shared.write_at(&key, offset, data)
                        })
                        .flatten();
                    if let Some(res) = shared_res {
                        let (written, new_len) = res.map_err(vfsd::map_fs_error)?;
                        if let Some(node) = storage.open_nodes.get_mut(&key) {
                            node.live_len = new_len;
                        }
                        storage.invalidate_path_caches(&key, None);
                        WritePlan::SharedDone((written, new_len))
                    } else {
                        let live_len = storage.open_nodes.get(&key).map_or(0, |node| node.live_len);
                        let wmap = storage.write_maps.get(&key).cloned();
                        let mount_generation = storage.mount_generation;
                        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                        storage.invalidate_write_data_caches(&key);
                        WritePlan::MediaWrite {
                            mount_generation,
                            key,
                            rel_path: resolved.rel_path.clone(),
                            is_immutable: resolved.is_immutable,
                            live_len,
                            volume: resolved.volume.clone(),
                            rms: resolved.read_map_source.clone(),
                            wmap,
                        }
                    }
                }
            };
            match plan {
                WritePlan::SharedDone(res) => return Ok(res),
                WritePlan::RetryUnderDrain => continue,
                WritePlan::MediaWrite {
                    mount_generation,
                    key,
                    rel_path,
                    is_immutable,
                    live_len,
                    volume,
                    rms,
                    wmap,
                } => {
                    let mut remove_wmap = false;
                    let mut planned_wmap: Option<alloc::sync::Arc<storage_core::file_io::FileReadMap>> =
                        None;
                    if !is_immutable
                        && live_len >= 4096
                        && offset.saturating_add(data.len() as u64) <= live_len
                    {
                        if let Some(rms) = rms.as_ref() {
                            let active_wmap = if let Some(existing) = wmap {
                                Some(existing)
                            } else if let Ok(fresh) = rms.plan_write_map(
                                &rel_path,
                                vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                            ) {
                                let arc = alloc::sync::Arc::new(fresh);
                                planned_wmap = Some(arc.clone());
                                Some(arc)
                            } else {
                                None
                            };
                            if let Some(active_wmap) = active_wmap {
                                if active_wmap.len() == live_len {
                                    match rms.write_mapped_at(&active_wmap, offset, data) {
                                        Ok(written) => {
                                            let mut storage = lock_vfs_storage();
                                            if storage.mount_generation == mount_generation {
                                                if let Some(fresh) = planned_wmap {
                                                    storage.insert_write_map(key.clone(), fresh);
                                                }
                                                storage.cache_generation =
                                                    storage.cache_generation.wrapping_add(1).max(1);
                                                storage.invalidate_write_data_caches(&key);
                                            }
                                            return Ok((written, live_len));
                                        }
                                        Err(storage_core::file_io::RangeError::Stale)
                                        | Err(storage_core::file_io::RangeError::Invalid) => {
                                            remove_wmap = true;
                                        }
                                        Err(err) => return Err(map_range_error(err)),
                                    }
                                } else {
                                    remove_wmap = true;
                                }
                            }
                        }
                    }
                    let res = volume
                        .write_at(&rel_path, offset, data)
                        .map_err(vfsd::map_fs_error);
                    let mut storage = lock_vfs_storage();
                    if storage.mount_generation == mount_generation {
                        if remove_wmap {
                            storage.remove_write_map(&key);
                        }
                        if let Ok((_, new_len)) = res {
                            if let Some(node) = storage.open_nodes.get_mut(&key) {
                                node.live_len = new_len;
                            }
                        }
                        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                        storage.invalidate_path_caches(&key, None);
                    }
                    return res;
                }
            }
        }
        unreachable!("drain_held=true must finish write")
    }

    /// Truncates through the mount's volume (or live shared mapping) without
    /// holding `VFS_STORAGE` across `storaged` media IPC.
    pub(crate) fn truncate_path_unlocked(abs_path: &str, new_len: u64) -> Result<u64, i32> {
        enum TruncatePlan {
            SharedDone(u64),
            RetryUnderDrain,
            MediaTruncate {
                mount_generation: u64,
                key: CacheKey,
                rel_path: String,
                volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
            },
        }

        for drain_held in [false, true] {
            let _drain = drain_held.then(storage_owner::lock_drain_gate);
            let plan = {
                let mut storage = lock_vfs_storage();
                let (_mid, rel_path, key, _parent_key, caps, _imm, volume, _rms) =
                    storage.resolve_mount(abs_path)?;
                if caps.read_only {
                    return Err(EROFS);
                }
                if !storage.try_drain_dirty_key(&key, drain_held)? {
                    TruncatePlan::RetryUnderDrain
                } else {
                    let shared_res =
                        with_active_shared_path_files(storage.mount_generation, |shared| {
                            shared.truncate(&key, new_len)
                        })
                        .flatten();
                    if let Some(res) = shared_res {
                        let actual_len = res.map_err(vfsd::map_fs_error)?;
                        if let Some(node) = storage.open_nodes.get_mut(&key) {
                            node.live_len = actual_len;
                        }
                        storage.invalidate_path_caches(&key, None);
                        TruncatePlan::SharedDone(actual_len)
                    } else {
                        let mount_generation = storage.mount_generation;
                        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                        storage.invalidate_path_caches(&key, None);
                        TruncatePlan::MediaTruncate {
                            mount_generation,
                            key,
                            rel_path,
                            volume,
                        }
                    }
                }
            };
            match plan {
                TruncatePlan::SharedDone(actual_len) => return Ok(actual_len),
                TruncatePlan::RetryUnderDrain => continue,
                TruncatePlan::MediaTruncate {
                    mount_generation,
                    key,
                    rel_path,
                    volume,
                } => {
                    let res = volume
                        .truncate(&rel_path, new_len)
                        .map_err(vfsd::map_fs_error);
                    let mut storage = lock_vfs_storage();
                    if storage.mount_generation == mount_generation {
                        if let Ok(actual_len) = res {
                            if let Some(node) = storage.open_nodes.get_mut(&key) {
                                node.live_len = actual_len;
                            }
                        }
                        storage.cache_generation = storage.cache_generation.wrapping_add(1).max(1);
                        storage.invalidate_path_caches(&key, None);
                    }
                    return res;
                }
            }
        }
        unreachable!("drain_held=true must finish truncate")
    }

    /// Captures the exact volume, path key, and mount generation needed to
    /// execute an fsync outside [`lock_vfs_storage`]. Runs zero I/O, zero
    /// broker syscalls, and does not lock `SHARED_PATH_FILES`, so concurrent
    /// opens on unrelated paths or namespaces never stall behind fsync
    /// preparation on the receive owner.
    pub(crate) fn fsync_target(&mut self, abs_path: &str) -> Result<storage_owner::FsyncTarget, i32> {
        let owned = self.tmpfs_owns(abs_path);
        if !owned
            && (abs_path == "/proc"
                || abs_path.starts_with("/proc/")
                || abs_path == "/sys"
                || abs_path.starts_with("/sys/")
                || abs_path == "/dev"
                || abs_path.starts_with("/dev/")
                || early_system::file_len(abs_path)?.is_some())
        {
            return Err(EINVAL);
        }
        let (_mid, _rel, key, _pk, _caps, _imm, volume, _rms) = self.resolve_mount(abs_path)?;
        Ok(storage_owner::FsyncTarget {
            key,
            volume,
            mount_generation: self.mount_generation,
            memory_only: owned,
        })
    }

}
