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

use super::super::state_checkpoint::VfsCheckpointMirror;
use super::super::storage_owner;
use super::super::{
    block, call_rootd_charge_and_checkpoint_batch, checkpoint_handle_key, checkpoint_handle_record,
    checkpoint_suboperation, clean_cache, close_fd, debug_line, devmgrd, duplicate_snapshot_fd,
    early_system, format_kernel_proc_snapshot, insert_proc_snapshot, is_input_device_node,
    online_cpu_mask, read_proc_snapshot_range, shared_frames, tmpfs_clock, volume_watch,
    AttrTarget, DirEntry, ExecutableSnapshot, Metadata, RemoteHandle, RemoteKind,
    RootdCheckpointTransport, VfsState, EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EINVAL, EIO, EISDIR,
    ELOOP, ENODEV, ENOENT, ENOEXEC, ENOMEM, ENOTDIR, ENXIO, EOPNOTSUPP, EOVERFLOW, EPERM, EROFS,
    ESTALE, EXDEV, EXECUTABLE_SNAPSHOT_CACHE_BUDGET_BYTES, O_DIRECTORY,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use super::super::block::BootBlockDevice;
use core::str;
use super::super::devmgrd::devmgrd_dir_entries;
use rustos_svc_runtime::ipc;
use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    VfsExecutableSnapshotRequest, VfsFileIdentityWire, VfsIpcRequest, VfsStatFsWire,
    PRODUCT_MILESTONE_BOOTSTRAP_EXECUTABLE_SNAPSHOT_SEALED, SERVICE_CHECKPOINT_VALUE_CAPACITY,
    VFS_EXECUTABLE_SNAPSHOT_ABI_VERSION, VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
    VFS_EXECUTABLE_SNAPSHOT_OP_OPEN, VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
    VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME, VFS_IPC_OP_FCNTL, VFS_IPC_OP_INOTIFY_INIT,
    VFS_IPC_OP_OPENAT, VFS_IPC_OP_PREAD64, VFS_IPC_PATH_CAPACITY,
};
use super::super::snapshot_output::ExecutableSnapshotOpen;
use storage_core::fs::{FsCreateAttrs, FsNodeKind, FsOpenOptions, FsTimestamp};
use super::super::storage_owner::{
    lock_vfs_storage, next_executable_snapshot_request_id, ExecutableSnapshotAdmission,
    ExecutableSnapshotPlan, ImmutableFatReadLease, ReadResolveEntry, VfsStorage,
};
use super::super::util::{encode_dirent_into, is_at_fdcwd, map_fat_error, normalize_absolute_path, path_inode};
use vfsd::checkpoint_wire::copy_file_cache_range;
use vfsd::mount_table::{
    cache_key_for_mount, parent_rel_path, read_volume_file_to_vec, CacheKey, OpenNodeState,
    SharedBlockDevice,
};
use vfsd::{
    cacheable_metadata_errno, executable_snapshot_marker, executable_snapshot_resolution_base,
    should_materialize_file_cache, ExecutableSnapshotBacking, FILE_BYTES_CACHE_BUDGET_BYTES,
    VFSD_OPEN_CHECKPOINT_VERSION, VFSD_OPEN_MUTATION_OPEN,
};

use rustos_user_abi::syscall::{
    ProductExecutableSnapshotEvidence, VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT,
    VFS_PREAD_HINT_SEQUENTIAL,
};
use vfsd::read_ahead::ReadAheadWindow;


use super::{
    check_metadata_permission, check_owner, check_parent, check_rename_permissions,
    check_sticky_victim, credentials, dirty_drain_might_have_pages, has_pending_orphan_reclaims,
    next_pending_orphan_reclaim_wait_ms, on_admitted_data_drive, open_metadata_errno_is_routine,
    parent_for_permission, path_metadata, reclaim_diag_due, record_dirty_drain_verified,
    shared_path_files_has_key, sync_pending_orphan_reclaim_atomics, with_active_shared_path_files,
    writable_parent, OpenInotifyContext, OpenMountResult, OpenRenameRetarget, OpenResult,
    PendingOrphanReclaimItem, RenameOutcome, UnlinkOutcome, DATA_FAT_MOUNTED,
    NON_MAPPED_WRITE_SEQ, PENDING_ORPHAN_RECLAIMS_COUNT, PENDING_ORPHAN_RECLAIMS_NEXT_DUE_NS,
    RECLAIM_DIAG_COUNT, SHARED_BACKING_CACHE_CLONE_MAX_BYTES, SHARED_PATH_FILES, SHARED_PATH_FILES_ACTIVE, UNPIN_DIAG_COUNT,
};
use super::mount_open_close::{finish_pending_orphan_reclaim_unlocked, service_pending_orphan_reclaims};
use super::metadata_dir::{visit_directory_entries, virtual_dir_entries};
use super::read_plan::{
    execute_pread_plan_once, plan_open_path_read, plan_pread_offload_target, read_open_path_unlocked,
    sys_virtual_file_bytes_unlocked, try_stateless_proc_virtual_file_bytes,
    try_stateless_proc_virtual_file_len, PreadPlan,
};
use super::shared_backing::{
    drain_dirty_all_unlocked, drain_dirty_all_with_gate_held, flush_dirty_batch_unlocked,
    flush_shared_entry_data_for_key, flush_shared_entry_for_key, map_range_error,
    shared_backing_path_unlocked, sync_shared_backing_by_object_unlocked, DirtyWriteMapDelta,
    SharedBackingCommit, SharedBackingPlan, SharedBackingPopulatePlan,
};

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

    /// Writes through the mount's volume (or the live shared mapping of the
    /// path). Admission is per mount: a read-only mount is `EROFS`, a writable
    /// FAT volume mutates in place. FAT has no journal, so durability is only
    /// what [`drain_dirty_all_unlocked`] + [`flush_shared_entry_data_for_key`]
    /// plus the volume flush (device barrier) of `fsync` establishes.
    pub(crate) fn write_at_path_with_drain(
        &mut self,
        abs_path: &str,
        offset: u64,
        data: &[u8],
        drain_held: bool,
    ) -> Result<Option<(usize, u64)>, i32> {
        let resolved = self.resolve_mount_for_read(abs_path)?;
        if resolved.caps.read_only {
            return Err(EROFS);
        }
        let key = &resolved.key;
        let key_owned = key.clone();
        if !self.try_drain_dirty_key(&key_owned, drain_held)? {
            return Ok(None);
        }
        let shared_res = with_active_shared_path_files(self.mount_generation, |shared| {
            shared.write_at(key, offset, data)
        })
        .flatten();
        if shared_res.is_none() && !resolved.is_immutable {
            if let Some(rms) = &resolved.read_map_source {
                let live_len = self.open_nodes.get(key).map_or(0, |node| node.live_len);
                if live_len >= 4096 && offset.saturating_add(data.len() as u64) <= live_len {
                    if !self.write_maps.contains_key(key) {
                        if let Ok(wmap) = rms.plan_write_map(
                            &resolved.rel_path,
                            vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES,
                        ) {
                            self.insert_write_map(key.clone(), alloc::sync::Arc::new(wmap));
                        }
                    }
                    if let Some(wmap) = self.write_maps.get(key).cloned() {
                        if wmap.len() == live_len {
                            match rms.write_mapped_at(&wmap, offset, data) {
                                Ok(written) => {
                                    let key_owned = key.clone();
                                    self.invalidate_write_data_caches(&key_owned);
                                    return Ok(Some((written, live_len)));
                                }
                                Err(storage_core::file_io::RangeError::Stale)
                                | Err(storage_core::file_io::RangeError::Invalid) => {
                                    self.remove_write_map(key);
                                }
                                Err(err) => return Err(map_range_error(err)),
                            }
                        } else {
                            self.remove_write_map(key);
                        }
                    }
                }
            }
        }
        let (written, new_len) = match shared_res {
            Some(res) => res.map_err(vfsd::map_fs_error)?,
            None => resolved
                .volume
                .write_at(&resolved.rel_path, offset, data)
                .map_err(vfsd::map_fs_error)?,
        };
        if let Some(node) = self.open_nodes.get_mut(key) {
            node.live_len = new_len;
        }
        let key_owned = key.clone();
        self.invalidate_path_caches(&key_owned, None);
        Ok(Some((written, new_len)))
    }

    pub(crate) fn truncate_path_with_drain(
        &mut self,
        abs_path: &str,
        new_len: u64,
        drain_held: bool,
    ) -> Result<Option<u64>, i32> {
        let (_mid, rel_path, key, _parent_key, caps, _imm, volume, _rms) =
            self.resolve_mount(abs_path)?;
        if caps.read_only {
            return Err(EROFS);
        }
        if !self.try_drain_dirty_key(&key, drain_held)? {
            return Ok(None);
        }
        let shared_res = with_active_shared_path_files(self.mount_generation, |shared| {
            shared.truncate(&key, new_len)
        })
        .flatten();
        let actual_len = match shared_res {
            Some(res) => res.map_err(vfsd::map_fs_error)?,
            None => volume
                .truncate(&rel_path, new_len)
                .map_err(vfsd::map_fs_error)?,
        };
        if let Some(node) = self.open_nodes.get_mut(&key) {
            node.live_len = actual_len;
        }
        self.invalidate_path_caches(&key, None);
        Ok(Some(actual_len))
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
