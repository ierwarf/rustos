// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: mounted read-map caching, file identity, cold library checks, and read-ahead.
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
    pub(crate) fn resolve_mount_for_read(&mut self, path: &str) -> Result<alloc::sync::Arc<ReadResolveEntry>, i32> {
        self.invalidate_caches_if_remounted();
        for slot in &self.read_resolve_cache {
            if let Some(entry) = slot {
                if entry.path == path {
                    return Ok(entry.clone());
                }
            }
        }
        self.ensure_tmpfs_mounts();
        if let Some(errno) = self.mounts.data_mount_error(path) {
            return Err(errno);
        }
        if !self.on_memory_mount(path) {
            self.ensure_mounted()?;
        }
        if let Some(errno) = self.mounts.data_mount_error(path) {
            return Err(errno);
        }
        let resolved = {
            let (entry, rel) = self.mounts.resolve(path).ok_or(ENOENT)?;
            let caps = entry.volume.capabilities();
            let key = cache_key_for_mount(entry.id, caps.case_policy, rel);
            let parent_key =
                parent_rel_path(rel).map(|p| cache_key_for_mount(entry.id, caps.case_policy, p));
            alloc::sync::Arc::new(ReadResolveEntry {
                mount_id: entry.id,
                path: path.to_string(),
                rel_path: rel.to_string(),
                key,
                parent_key,
                caps,
                is_immutable: entry.volume.is_immutable(),
                volume: entry.volume.clone(),
                read_map_source: entry.read_map_source.clone(),
            })
        };
        let slot = self.read_resolve_next % self.read_resolve_cache.len();
        self.read_resolve_cache[slot] = Some(resolved.clone());
        self.read_resolve_next = slot.wrapping_add(1);
        Ok(resolved)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_mounted_path_into(
        &mut self,
        path: &str,
        fallback_len: u64,
        resolve_open_len: bool,
        remote_id: u64,
        sequential: bool,
        start: u64,
        dest: &mut [u8],
        drain_held: bool,
    ) -> Result<Option<usize>, i32> {
        let resolved = self.resolve_mount_for_read(path)?;
        if resolved.caps.posix_nodes() {
            let file_len = if resolve_open_len {
                self.open_nodes.get(&resolved.key).map_or(fallback_len, |node| node.live_len)
            } else {
                fallback_len
            };
            let available = file_len.saturating_sub(start);
            let want = dest.len().min(usize::try_from(available).unwrap_or(usize::MAX));
            if want == 0 {
                return Ok(Some(0));
            }
            return resolved
                .volume
                .read_at(&resolved.rel_path, start, &mut dest[..want])
                .map(Some)
                .map_err(vfsd::map_fs_error);
        }
        if let Some(res) =
            with_active_shared_path_files(self.mount_generation, |shared| {
                shared.read_at(&resolved.key, start, dest)
            })
            .flatten()
        {
            return res.map(Some).map_err(vfsd::map_fs_error);
        }
        let file_len = if resolve_open_len {
            self.open_nodes.get(&resolved.key).map_or(fallback_len, |node| node.live_len)
        } else {
            fallback_len
        };
        let available = file_len.saturating_sub(start);
        let want = dest.len().min(usize::try_from(available).unwrap_or(usize::MAX));
        if want == 0 {
            return Ok(Some(0));
        }
        let dest = &mut dest[..want];
        self.read_volume_slice_resolved(
            &resolved.rel_path,
            &resolved.key,
            resolved.is_immutable,
            &resolved.volume,
            resolved.read_map_source.as_deref(),
            remote_id,
            sequential,
            file_len,
            start,
            dest,
            drain_held,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_volume_slice_resolved(
        &mut self,
        rel_path: &str,
        key: &CacheKey,
        is_immutable: bool,
        volume: &alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
        read_map_source: Option<&dyn vfsd::mount_table::ReadMapSupport>,
        remote_id: u64,
        sequential: bool,
        file_len: u64,
        start: u64,
        dest: &mut [u8],
        drain_held: bool,
    ) -> Result<Option<usize>, i32> {
        if !self.try_drain_dirty_key(key, drain_held)? {
            return Ok(None);
        }
        let cached = self
            .file_bytes_cache
            .get(key)
            .map(|bytes| copy_file_cache_range(bytes, start, dest));
        if let Some(read) = cached {
            self.file_bytes_cache_lru.touch(key);
            return Ok(Some(read));
        }

        let clean_cacheable = is_immutable
            || (!self.dirty_keys.contains_key(key)
                && !self.is_pending_unlink_key(key)
                && self
                    .open_nodes
                    .get(key)
                    .is_none_or(|node| node.writable_refs == 0));
        let cacheable_len = if clean_cacheable {
            should_materialize_file_cache(file_len, start, dest.len())
        } else {
            None
        };
        if let Some(expected_len) = cacheable_len {
            let bytes = read_volume_file_to_vec(&**volume, rel_path, expected_len)?;
            let read = copy_file_cache_range(&bytes, start, dest);
            while self
                .file_bytes_cache_bytes
                .checked_add(bytes.len())
                .is_none_or(|total| total > FILE_BYTES_CACHE_BUDGET_BYTES)
            {
                let Some(evict_key) = self.file_bytes_cache_lru.pop_lru() else {
                    self.file_bytes_cache.clear();
                    self.file_bytes_cache_bytes = 0;
                    break;
                };
                if let Some(old) = self.file_bytes_cache.remove(&evict_key) {
                    self.file_bytes_cache_bytes =
                        self.file_bytes_cache_bytes.saturating_sub(old.len());
                }
            }
            if bytes.len() <= FILE_BYTES_CACHE_BUDGET_BYTES {
                self.file_bytes_cache_bytes += bytes.len();
                self.file_bytes_cache_lru.touch(key);
                self.file_bytes_cache.insert(key.clone(), bytes);
            }
            return Ok(Some(read));
        }

        if let Some(rms) = read_map_source {
            return self
                .read_mapped_file_on(
                    rel_path,
                    key,
                    rms,
                    remote_id,
                    file_len,
                    start,
                    dest,
                    sequential && clean_cacheable,
                    clean_cacheable,
                )
                .map(Some);
        }
        volume
            .read_at(rel_path, start, dest)
            .map(Some)
            .map_err(vfsd::map_fs_error)
    }

    /// Plans and caches the on-volume read map of `path` (bounded; evicts the
    /// whole set when full). The map is the storage layer's identity of the
    /// file: its volume/object/generation never alias a different file.
    pub(crate) fn ensure_read_map(
        &mut self,
        rel_path: &str,
        key: &CacheKey,
        read_map_source: &dyn vfsd::mount_table::ReadMapSupport,
        len: u64,
    ) -> Result<(), i32> {
        // A revoked map (its file, FAT chain or directory entry was written)
        // is dropped here and replanned, instead of failing every later read.
        if self
            .read_maps
            .get(key)
            .is_some_and(|map| !read_map_source.read_map_is_current(map))
        {
            self.read_maps_lru.remove(key);
            if self.last_read_map_key.as_ref() == Some(key) {
                self.last_read_map_key = None;
            }
            if let Some(old) = self.read_maps.remove(key) {
                self.read_map_bytes = self.read_map_bytes.saturating_sub(old.metadata_bytes());
                let id = old.identity();
                clean_cache::retire_hook(id.volume, id.object, id.generation);
            }
        }
        if !self.read_maps.contains_key(key) {
            let map = read_map_source
                .plan_read(rel_path, vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                .map_err(map_range_error)?;
            if map.len() != len {
                return Err(EIO);
            }
            self.retain_read_map(key, alloc::sync::Arc::new(map));
        } else {
            self.read_maps_lru.touch(key);
        }
        Ok(())
    }

    /// Retain a map only after the caller has established live ownership.
    /// Read-only detached callers validate their source and never replace a
    /// different map. Locked callers have retired an old map before entry.
    pub(crate) fn retain_read_map(
        &mut self, key: &CacheKey, map: alloc::sync::Arc<storage_core::file_io::FileReadMap>,
    ) {
        if self.read_maps.contains_key(key) {
            self.read_maps_lru.touch(key);
            return;
        }
        let cost = map.metadata_bytes();
        while self.read_maps.len() >= 4096
            || self
                .read_map_bytes
                .checked_add(cost)
                .is_none_or(|n| n > 8 * 1024 * 1024)
        {
            let Some(evict_key) = self.read_maps_lru.pop_lru() else {
                self.read_maps.clear();
                self.read_map_bytes = 0;
                self.last_read_map_key = None;
                clean_cache::retire_all();
                break;
            };
            if self.last_read_map_key.as_ref() == Some(&evict_key) {
                self.last_read_map_key = None;
            }
            if let Some(old) = self.read_maps.remove(&evict_key) {
                self.read_map_bytes = self.read_map_bytes.saturating_sub(old.metadata_bytes());
                let id = old.identity();
                clean_cache::retire_hook(id.volume, id.object, id.generation);
            }
        }
        self.read_map_bytes += cost;
        self.read_maps_lru.touch(key);
        self.read_maps.insert(key.clone(), map);
    }

    /// Attests the backing file of an open description for the shared library
    /// cache.
    pub(crate) fn file_identity(&mut self, path: &str, len: u64) -> Result<VfsFileIdentityWire, i32> {
        self.invalidate_caches_if_remounted();
        if let Some(image_len) = early_system::file_len(path)? {
            if image_len != len {
                return Err(EIO);
            }
            return Ok(vfsd::early_system_identity(path, len));
        }
        let (mount_id, rel_path, key, _parent_key, caps, is_immutable, volume, read_map_source) =
            self.resolve_mount(path)?;
        if caps.posix_nodes() {
            // A memory filesystem has no storage epoch; its identity is the
            // per-mount node id and is always mutable, hence never cached.
            let node_id = volume.metadata(&rel_path).map_err(vfsd::map_fs_error)?.node_id;
            return Ok(VfsFileIdentityWire {
                volume: mount_id,
                object: node_id,
                generation: self.mount_generation,
                storage_epoch: 0,
                mount_generation: self.mount_generation,
                len,
                flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
            });
        }
        if self.dvm_storage_epoch == 0 {
            return Err(EIO);
        }
        if !is_immutable {
            if !caps.posix_nodes()
                && mount_id != 0
                && self.dvm_storage_epoch != 0
                && len >= 4096
                && !self.dirty_keys.contains_key(&key)
                && !self.is_pending_unlink_key(&key)
                && self
                    .open_nodes
                    .get(&key)
                    .is_none_or(|node| node.writable_refs == 0)
            {
                let in_shared = with_active_shared_path_files(self.mount_generation, |shared| {
                    shared.contains(&key)
                })
                .unwrap_or(false);
                if !in_shared {
                    if let Some(rms) = read_map_source {
                        if let Some(existing) = self.read_maps.get(&key) {
                            if existing.len() != len || !rms.read_map_is_current(existing) {
                                self.read_maps_lru.remove(&key);
                                if self.last_read_map_key.as_ref() == Some(&key) {
                                    self.last_read_map_key = None;
                                }
                                if let Some(removed) = self.read_maps.remove(&key) {
                                    self.read_map_bytes =
                                        self.read_map_bytes.saturating_sub(removed.metadata_bytes());
                                }
                            }
                        }
                        if self.ensure_read_map(&rel_path, &key, &*rms, len).is_ok() {
                            if let Some(map) = self.read_maps.get(&key) {
                                if map.len() == len && rms.read_map_is_current(map) {
                                    let identity = map.identity();
                                    return Ok(VfsFileIdentityWire {
                                        volume: identity.volume,
                                        object: identity.object,
                                        generation: identity.generation,
                                        storage_epoch: self.dvm_storage_epoch,
                                        mount_generation: self.mount_generation,
                                        len,
                                        flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME
                                            | rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_DEMAND_MAP,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            let node_id = volume
                .metadata(&rel_path)
                .map(|m| m.node_id)
                .unwrap_or_else(|_| path_inode(path.as_bytes()));
            return Ok(VfsFileIdentityWire {
                volume: mount_id,
                object: node_id,
                generation: self.mount_generation,
                storage_epoch: self.dvm_storage_epoch,
                mount_generation: self.mount_generation,
                len,
                flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
            });
        }
        let rms = read_map_source.ok_or(EOPNOTSUPP)?;
        self.ensure_read_map(&rel_path, &key, &*rms, len)?;
        let identity = self.read_maps.get(&key).ok_or(EIO)?.identity();
        Ok(VfsFileIdentityWire {
            volume: identity.volume,
            object: identity.object,
            generation: identity.generation,
            storage_epoch: self.dvm_storage_epoch,
            mount_generation: self.mount_generation,
            len,
            flags: VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
        })
    }

    /// Only the namespace owns mount, epoch and source identity. A detached
    /// reader checks file-map currency under the device lock, not here.
    pub(crate) fn validate_detached_read_source(
        &self,
        mount: Option<&vfsd::mount_table::MountEntry>,
        mount_id: u64,
        mount_generation: u64,
        storage_epoch: u64,
        source: &alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>,
    ) -> Result<(), i32> {
        if self.mount_generation != mount_generation
            || self.dvm_storage_epoch != storage_epoch
            || !mount.is_some_and(|entry| entry.has_detached_read_source(mount_id, source))
        {
            return Err(EAGAIN);
        }
        Ok(())
    }

    /// Resolve an already-admitted cold fault without mounting, attesting,
    /// or acquiring a device lock under the VFS namespace lock.
    pub(crate) fn resolve_cold_library_mount(&self, path: &str) -> Result<ReadResolveEntry, i32> {
        if let Some(errno) = self.mounts.data_mount_error(path) {
            return Err(errno);
        }
        let (entry, rel_path) = self.mounts.resolve(path).ok_or(EAGAIN)?;
        let caps = entry.volume.capabilities();
        let key = cache_key_for_mount(entry.id, caps.case_policy, rel_path);
        Ok(ReadResolveEntry {
            mount_id: entry.id,
            path: path.to_string(),
            rel_path: rel_path.to_string(),
            key,
            // Unlike ordinary reads, the fault does not propagate a parent
            // metadata-cache miss or mutate directory cache state.
            parent_key: None,
            caps,
            is_immutable: entry.volume.is_immutable(),
            volume: entry.volume.clone(),
            read_map_source: entry.read_map_source.clone(),
        })
    }

    /// Before and after detached cold-fault bytes, check the same mounted
    /// source and exact map. A mutable map may serve only while all higher
    /// level overlays remain excluded, as at the original VFS attestation.
    pub(crate) fn validate_cold_library_map(
        &self,
        resolved: &ReadResolveEntry,
        map: Option<&storage_core::file_io::FileReadMap>,
        expected: VfsFileIdentityWire,
    ) -> Result<(), i32> {
        if resolved.is_immutable != expected.is_immutable()
            || map.is_some_and(|map| {
                let id = map.identity();
                id.volume != expected.volume || id.object != expected.object
                    || id.generation != expected.generation || map.len() != expected.len
            })
        {
            return Err(EAGAIN);
        }
        let (mount, _) = self.mounts.resolve(resolved.path.as_str()).ok_or(EAGAIN)?;
        let source = resolved.read_map_source.as_ref().ok_or(EAGAIN)?;
        self.validate_detached_read_source(
            Some(mount), resolved.mount_id, expected.mount_generation, expected.storage_epoch, source,
        )?;
        if map.is_some_and(|map| source.try_read_map_is_current(map) != Some(true)) {
            return Err(EAGAIN);
        }
        if !resolved.is_immutable {
            if self.dirty_keys.contains_key(&resolved.key)
                || self.is_pending_unlink_key(&resolved.key)
                || self.open_nodes.get(&resolved.key).is_some_and(|node| node.writable_refs != 0)
            {
                return Err(EAGAIN);
            }
            if with_active_shared_path_files(self.mount_generation, |shared| {
                shared.contains(&resolved.key)
            })
            .unwrap_or(false)
            {
                return Err(EAGAIN);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_mapped_with_readahead(
        &mut self,
        read_map_source: &dyn vfsd::mount_table::ReadMapSupport,
        map: &storage_core::file_io::FileReadMap,
        remote_id: u64,
        len: u64,
        offset: u64,
        output: &mut [u8],
        small_immutable_stream: bool,
        clean_cacheable: bool,
        bind_if_unsupplied: bool,
    ) -> Result<usize, storage_core::file_io::RangeError> {
        let filled = (|| -> Option<usize> {
            if remote_id == 0 || !clean_cache::is_enabled() {
                return None;
            }
            let window = ReadAheadWindow::plan(len, offset, output.len(), small_immutable_stream)?;
            if self.readahead_buf.len() < window.len {
                self.readahead_buf
                    .try_reserve_exact(window.len - self.readahead_buf.len())
                    .ok()?;
                self.readahead_buf.resize(window.len, 0);
            }
            let staged = &mut self.readahead_buf[..window.len];
            let outcome = read_map_source.read_mapped_at_tracked(map, window.offset, staged).ok()?;
            let proof_serial = outcome.proof_serial?;
            output.copy_from_slice(window.demand(staged.get(..outcome.bytes)?, output.len())?);
            // `from_local_cache` refers to FatVolume's local page cache, not
            // Ring 0's clean cache. If a PREAD64 reached vfsd, Ring 0 missed,
            // so supplying here both populates Ring 0 and binds `remote_id`.
            if !outcome.from_local_cache || clean_cacheable {
                let id = map.identity();
                clean_cache::supply(
                    id.volume,
                    id.object,
                    id.generation,
                    self.dvm_storage_epoch,
                    proof_serial,
                    len,
                    window.offset,
                    staged,
                    remote_id,
                );
            }
            Some(output.len())
        })();
        if let Some(bytes) = filled {
            return Ok(bytes);
        }
        // Speculation cannot shorten a successful demand or surface an
        // error reading bytes beyond it. Retry exactly the requested span.
        let outcome = read_map_source.read_mapped_at_tracked(map, offset, output)?;
        if let Some(proof_serial) = outcome.proof_serial {
            let can_supply_shape = !output[..outcome.bytes].is_empty()
                && offset.is_multiple_of(4096)
                && offset
                    .checked_add(outcome.bytes as u64)
                    .is_some_and(|end| {
                        end <= len && (outcome.bytes.is_multiple_of(4096) || end == len)
                    });
            if can_supply_shape
                && (!outcome.from_local_cache || (remote_id != 0 && clean_cacheable))
            {
                let id = map.identity();
                clean_cache::supply(
                    id.volume,
                    id.object,
                    id.generation,
                    self.dvm_storage_epoch,
                    proof_serial,
                    len,
                    offset,
                    &output[..outcome.bytes],
                    remote_id,
                );
            } else if bind_if_unsupplied
                && clean_cacheable
                && remote_id != 0
                && len >= 4096
                && clean_cache::is_enabled()
            {
                // Freshly mapped partial/unaligned reads cannot call OP_SUPPLY,
                // so bind `remote_id` once here so subsequent reads reuse Ring 0.
                let id = map.identity();
                clean_cache::bind(
                    remote_id,
                    id.volume,
                    id.object,
                    id.generation,
                    self.dvm_storage_epoch,
                    proof_serial,
                    len,
                    false,
                );
            }
        }
        Ok(outcome.bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_mapped_file_on(
        &mut self,
        rel_path: &str,
        key: &CacheKey,
        read_map_source: &dyn vfsd::mount_table::ReadMapSupport,
        remote_id: u64,
        len: u64,
        offset: u64,
        output: &mut [u8],
        small_immutable_stream: bool,
        clean_cacheable: bool,
    ) -> Result<usize, i32> {
        if let Some(map) = self.read_maps.get(key).cloned() {
            if map.len() == len {
                match self.read_mapped_with_readahead(
                    read_map_source,
                    &map,
                    remote_id,
                    len,
                    offset,
                    output,
                    small_immutable_stream,
                    clean_cacheable,
                    false,
                ) {
                    Ok(bytes) => {
                        if self.last_read_map_key.as_ref() != Some(key) {
                            self.read_maps_lru.touch(key);
                            self.last_read_map_key = Some(key.clone());
                        }
                        return Ok(bytes);
                    }
                    Err(storage_core::file_io::RangeError::Stale) => {}
                    Err(err) => return Err(map_range_error(err)),
                }
            }
        }
        for _attempt in 0..3 {
            let newly_mapped = !self.read_maps.contains_key(key);
            self.ensure_read_map(rel_path, key, read_map_source, len)?;
            let map = self.read_maps.get(key).cloned().ok_or(EIO)?;
            if map.len() != len {
                return Err(EIO);
            }
            self.last_read_map_key = Some(key.clone());
            match self.read_mapped_with_readahead(
                read_map_source,
                &map,
                remote_id,
                len,
                offset,
                output,
                small_immutable_stream,
                clean_cacheable,
                newly_mapped,
            ) {
                Ok(bytes) => return Ok(bytes),
                Err(storage_core::file_io::RangeError::Stale) => continue,
                Err(err) => return Err(map_range_error(err)),
            }
        }
        Err(EAGAIN)
    }
}
