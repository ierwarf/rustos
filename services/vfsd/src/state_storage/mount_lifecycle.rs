// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: mount bring-up, POSIX node wrappers, and path/subtree cache invalidation.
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
    /// Mounts the boot-time memory filesystems (`/tmp`, `/dev/shm`, `/run`).
    /// They need no storage device, so they exist before the boot disk does.
    pub(crate) fn ensure_tmpfs_mounts(&mut self) {
        if self.tmpfs_ready {
            return;
        }
        match self.mounts.mount_tmpfs_defaults(tmpfs_clock, Some(shared_frames::create_memfd_frames)) {
            Ok(()) => self.tmpfs_ready = true,
            Err(err) => debug_line(&format!("vfsd: tmpfs mount failed err={err}")),
        }
    }

    /// A memory-filesystem path never needs the boot disk, except the drive
    /// namespace: which volume (or RAM drive) a letter names is decided only
    /// once the disk has been admitted, and until then `/drives/<x>` would
    /// resolve to the empty `/drives` carrier.
    pub(crate) fn on_memory_mount(&self, abs_path: &str) -> bool {
        !vfsd::drive_letters::is_drive_path(abs_path)
            && matches!(
                self.mounts.resolve(abs_path),
                Some((entry, _))
                    if entry.mount_point != "/" && entry.volume.capabilities().posix_nodes()
            )
    }

    /// Whether `abs_path` lies on a memory-filesystem mount (and therefore is
    /// never one of the virtual `/dev`, `/proc`, `/sys` trees or boot FAT).
    pub(crate) fn tmpfs_owns(&mut self, abs_path: &str) -> bool {
        self.ensure_tmpfs_mounts();
        // Until the disk is admitted `/drives/<x>` would resolve to the empty
        // `/drives` carrier and a request would land in it instead of on the
        // volume the letter names; settle the letters first. A disk that is
        // not ready answers `false`, and the volume path reports why.
        if vfsd::drive_letters::is_drive_path(abs_path) && self.ensure_mounted().is_err() {
            return false;
        }
        matches!(
            self.mounts.resolve(abs_path),
            Some((entry, _))
                if entry.mount_point != "/" && entry.volume.capabilities().posix_nodes()
        )
    }

    pub(crate) fn posix_metadata(mount_id: u64, meta: storage_core::fs::FsMetadata) -> Metadata {
        Metadata {
            kind: RemoteKind::from_fs(meta.kind),
            len: meta.len,
            // Unique across mounts: node ids are per mount.
            inode: (mount_id << 40) | (meta.node_id & ((1 << 40) - 1)),
            fs: Some(meta),
            image_mtime: None,
            dev: mount_id,
            rdev: None,
        }
    }

    pub(crate) fn node_volume(
        &self,
        mount_id: u64,
    ) -> Result<alloc::sync::Arc<dyn storage_core::fs::FsVolume>, i32> {
        self.mounts
            .by_id(mount_id)
            .map(|entry| entry.volume.clone())
            .ok_or(ESTALE)
    }

    /// Synchronous node operations finish under this storage hold. Borrow the
    /// mount's existing volume instead of incrementing/decrementing its Arc on
    /// every metadata lookup and data chunk. node_volume serves owned leases.
    pub(crate) fn node_volume_ref(&self, mount_id: u64) -> Result<&dyn storage_core::fs::FsVolume, i32> {
        self.mounts.by_id(mount_id).map(|entry| entry.volume.as_ref()).ok_or(ESTALE)
    }

    pub(crate) fn node_metadata(&self, mount_id: u64, node: u64) -> Result<Metadata, i32> {
        let meta = self
            .node_volume_ref(mount_id)?
            .metadata_node(node)
            .map_err(vfsd::map_fs_error)?;
        Ok(Self::posix_metadata(mount_id, meta))
    }

    pub(crate) fn node_len(&self, mount_id: u64, node: u64) -> Option<u64> {
        self.node_metadata(mount_id, node).ok().map(|m| m.len)
    }

    /// Stable `(mount_id, node_id)` identity of the file behind a path-based
    /// (non-pinned) open description, for the advisory lock table. It is the
    /// same identity `file_identity` reports for a mutable volume: the volume's
    /// node id, or the path hash when the volume has none. The read-only
    /// early-system image has no mount and uses mount `0` with the path hash.
    pub(crate) fn lock_identity(&mut self, path: &str) -> Result<(u64, u64), i32> {
        if early_system::file_len(path)?.is_some() {
            return Ok((0, path_inode(path.as_bytes())));
        }
        let (mount_id, rel_path, _key, _parent, _caps, _immutable, volume, _map) =
            self.resolve_mount(path)?;
        let node = volume
            .metadata(&rel_path)
            .map(|m| m.node_id)
            .unwrap_or_else(|_| path_inode(path.as_bytes()));
        Ok((mount_id, node))
    }

    pub(crate) fn read_node(&self, mount_id: u64, node: u64, start: u64, dest: &mut [u8]) -> Result<usize, i32> {
        self.node_volume_ref(mount_id)?
            .read_node_at(node, start, dest)
            .map_err(vfsd::map_fs_error)
    }

    pub(crate) fn write_node(
        &self,
        mount_id: u64,
        node: u64,
        offset: Option<u64>,
        data: &[u8],
    ) -> Result<(u64, usize, u64), i32> {
        let volume = self.node_volume_ref(mount_id)?;
        // `None` appends: length and write are one storage hold, so two
        // O_APPEND writers can never pick the same offset.
        let start = match offset {
            Some(start) => start,
            None => volume.metadata_node(node).map_err(vfsd::map_fs_error)?.len,
        };
        let (written, new_len) = volume
            .write_node_at(node, start, data)
            .map_err(vfsd::map_fs_error)?;
        Ok((start, written, new_len))
    }

    pub(crate) fn unpin_node(&self, mount_id: u64, node: u64) {
        match self.node_volume_ref(mount_id) {
            Ok(volume) => volume.release_node(node),
            Err(errno) => {
                let n = UNPIN_DIAG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
                if vfsd::orphan_reclaim::diagnostic_due(n) {
                    debug_line(&format!(
                        "vfsd: unpin_node missing volume mount_id={mount_id} node={node} errno={errno} count={n}"
                    ));
                }
            }
        }
    }

    pub(crate) fn ensure_mounted(&mut self) -> Result<(), i32> {
        if !self.mounts.has_root() {
            let device = BootBlockDevice::open_disk(0).inspect_err(|&errno| {
                if !block::is_transient_storage_not_ready(errno) {
                    debug_line(&format!(
                        "vfsd: volume unavailable stage=block-info errno={errno}"
                    ));
                }
            })?;
            let storage_epoch = device.generation;
            let disk_count = device.disk_count;
            let cache_proof = device.mount_cache_proof;
            let device_read_only = device.read_only;
            let barrier = device.barrier_fn();
            let write_batch = device.write_batch_fn();
            let shared_dev = SharedBlockDevice::new(device, crate::futex_park::FAT_LOCK_PARK);
            let use_ring0_clean_cache = clean_cache::is_enabled();
            let data = self.mounts
                .mount_fat_disk_with_decoupled_io(
                    shared_dev,
                    device_read_only,
                    storage_epoch,
                    use_ring0_clean_cache.then_some(clean_cache::retire_hook as fn(u64, u64, u64)),
                    !use_ring0_clean_cache,
                    Some(barrier),
                    write_batch,
                )
                .inspect_err(|&errno| {
                    debug_line(&format!(
                        "vfsd: volume unavailable stage=fat-admission errno={errno}"
                    ));
                })?;
            if let vfsd::mount_table::DataMountStatus::Unavailable(errno) = data {
                DATA_FAT_MOUNTED.store(false, core::sync::atomic::Ordering::Release);
                debug_line(&format!("vfsd: /partitions/C volume unavailable stage=fat-admission errno={errno}"));
            } else if matches!(data, vfsd::mount_table::DataMountStatus::Mounted) {
                let recovery = if !device_read_only && use_ring0_clean_cache {
                    clean_cache::prewarm(8192);
                    self.drain_dirty_all(true)
                } else {
                    Ok(())
                };
                if let Err(errno) = recovery {
                    // Preserve unacknowledged broker entries. Never fall through
                    // to the carrier or root filesystem for an unavailable C: mount.
                    self.mounts.quarantine_data(errno);
                    debug_line(&format!("vfsd: /partitions/C volume unavailable stage=dirty-recovery errno={errno}"));
                } else if !device_read_only {
                    if let Some((entry, _)) = self.mounts.resolve(vfsd::drive_letters::DRIVE_C_MOUNT) {
                        let mount_id = entry.id;
                        let volume = entry.volume.clone();
                        self.cleanup_mount_orphans(mount_id, volume);
                    }
                }
                DATA_FAT_MOUNTED.store(recovery.is_ok(), core::sync::atomic::Ordering::Release);
            }
            // Disks behind the OS disk follow `C:` and the OS disk's own later
            // partitions; every volume takes the letter its partition owns in
            // the letter book. They use no Ring0 clean cache: its proof covers
            // the OS disk only.
            for disk in 1..disk_count {
                match BootBlockDevice::open_disk(disk) {
                    Ok(extra) if extra.generation == storage_epoch => {
                        let extra_read_only = extra.read_only;
                        // The kernel clean-cache proof covers the storage
                        // generation every disk of this transport shares, so
                        // these volumes cache clean pages like `C:`. Dirty
                        // pages stay on the boot disk (`MountEntry::dirty_cache`).
                        let extra_ring0_cache = use_ring0_clean_cache && extra.mount_cache_proof.is_some();
                        let extra_barrier = extra.barrier_fn();
                        let extra_write_batch = extra.write_batch_fn();
                        let shared = SharedBlockDevice::new(extra, crate::futex_park::FAT_LOCK_PARK);
                        if let Err(errno) = self.mounts.mount_extra_disk_with_decoupled_io(
                            shared,
                            extra_read_only,
                            storage_epoch,
                            extra_ring0_cache.then_some(clean_cache::retire_hook as fn(u64, u64, u64)),
                            !extra_ring0_cache,
                            Some(extra_barrier),
                            extra_write_batch,
                        ) {
                            debug_line(&format!(
                                "vfsd: disk {disk} unavailable stage=partition-scan errno={errno}"
                            ));
                        }
                    }
                    Ok(_) => debug_line(&format!(
                        "vfsd: disk {disk} unavailable stage=block-info errno={}",
                        crate::ESTALE
                    )),
                    Err(errno) => debug_line(&format!(
                        "vfsd: disk {disk} unavailable stage=block-info errno={errno}"
                    )),
                }
            }
            let drive_mounts: Vec<_> = self
                .mounts
                .submounts_at(vfsd::drive_letters::DRIVES_ROOT)
                .into_iter()
                .filter_map(|(drive_mount_id, _)| {
                    self.mounts
                        .by_id(drive_mount_id)
                        .map(|entry| (entry.id, entry.volume.clone()))
                })
                .collect();
            for (drive_mount_id, volume) in drive_mounts {
                self.cleanup_mount_orphans(drive_mount_id, volume);
            }
            match self.mounts.letter_book_notice() {
                Some((errno, _)) if errno != 0 => debug_line(&format!(
                    "vfsd: drive letter book unreadable errno={errno}; letters are not persisted this boot"
                )),
                Some((_, dropped)) => debug_line(&format!(
                    "vfsd: drive letter book had {dropped} unusable line(s); they were dropped"
                )),
                None => {}
            }
            match self.mounts.persist_drive_letters() {
                Err(errno) => debug_line(&format!(
                    "vfsd: drive letter book not stored errno={errno}; letters are not persisted this boot"
                )),
                Ok(stored) => {
                    let report = self.mounts.drive_letter_report();
                    if stored || !report.is_empty() {
                        debug_line(&format!(
                            "vfsd: drive letters stored={stored} book=[{report}]"
                        ));
                    }
                }
            }
            for &(letter, errno) in self.mounts.drive_failures() {
                debug_line(&format!(
                    "vfsd: drive {}: volume unavailable stage=fat-admission errno={errno}",
                    letter.to_ascii_uppercase()
                ));
            }
            // `C:` is the data volume when the disk has one, else a RAM drive.
            self.mounts.mount_drive_c_ram(tmpfs_clock, Some(shared_frames::create_memfd_frames));
            self.dvm_storage_epoch = storage_epoch;
            self.dvm_cache_proof = cache_proof;
            self.read_resolve_cache = [const { None }; 16];
            // The mount is admitted against exactly this provider generation;
            // tell the readiness board (signalled after the gate is released
            // by the watcher, or by `note_lazy_mount` for a request-driven
            // mount).
            volume_watch::note_lazy_mount(self);
        }
        Ok(())
    }

    /// Drop every volume-backed mount: the storage provider was replaced,
    /// revoked or recovered, so nothing admitted against the old proof may
    /// serve another request. Open handles on the removed mounts fail closed
    /// (`ESTALE`: the mount id no longer resolves) and every cache and shared
    /// mapping keyed to the old generation is purged by the generation bump.
    /// Memory filesystems are untouched.
    pub(crate) fn invalidate_volume_mounts(&mut self) {
        DATA_FAT_MOUNTED.store(false, core::sync::atomic::Ordering::Release);
        let had_volume = self.dvm_storage_epoch != 0 || self.mounts.has_root();
        let removed = self.mounts.remove_volume_backed();
        self.dvm_storage_epoch = 0;
        self.dvm_cache_proof = None;
        if had_volume || !removed.is_empty() {
            self.mount_generation = self.mount_generation.wrapping_add(1).max(1);
            clean_cache::retire_all();
            let bump_retire_seq = !self.dirty_keys.is_empty() || clean_cache::has_writable_bound();
            self.dirty_targets.clear();
            self.dirty_keys.clear();
            super::note_dirty_keys_cleared(bump_retire_seq);
            self.pending_orphan_reclaims.retain_generation(self.mount_generation);
            sync_pending_orphan_reclaim_atomics(&self.pending_orphan_reclaims);
            self.invalidate_caches_if_remounted();
        }
    }

    /// A checkpoint carries no mount binding. Only the immutable image can
    /// restore an open-time attribute by name. In particular, never look up a
    /// replaced or unlinked mutable FAT file to recover an old descriptor.
    pub(crate) fn replay_image_mtime(&mut self, handle: &RemoteHandle) -> Result<Option<FsTimestamp>, i32> {
        let path = handle.path.as_str();
        if self.is_virtual_path(path) || early_system::file_len(path)?.is_some() {
            return Ok(None);
        }
        self.prepare_mount_lookup(path)?;
        let (mount, rel) = self.mounts.resolve(path).ok_or(ESTALE)?;
        if !mount.volume.is_immutable() {
            return Ok(None);
        }
        let meta = mount.volume.metadata(rel).map_err(vfsd::map_fs_error)?;
        if RemoteKind::from_fs(meta.kind) != handle.kind || meta.len != handle.len {
            return Err(ESTALE);
        }
        Ok(Some(meta.mtime))
    }

    pub(crate) fn prepare_mount_lookup(&mut self, abs_path: &str) -> Result<(), i32> {
        self.ensure_tmpfs_mounts();
        if !self.on_memory_mount(abs_path) {
            self.ensure_mounted()?;
        }
        if let Some(errno) = self.mounts.data_mount_error(abs_path) {
            return Err(errno);
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn resolve_mount(
        &mut self,
        abs_path: &str,
    ) -> Result<
        (
            u64,
            String,
            CacheKey,
            Option<CacheKey>,
            storage_core::fs::FsCapabilities,
            bool,
            alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
            Option<alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>>,
        ),
        i32,
    > {
        self.prepare_mount_lookup(abs_path)?;
        let (entry, rel) = self.mounts.resolve(abs_path).ok_or(ENOENT)?;
        let caps = entry.volume.capabilities();
        let is_immutable = entry.volume.is_immutable();
        let key = cache_key_for_mount(entry.id, caps.case_policy, rel);
        let parent_key =
            parent_rel_path(rel).map(|p| cache_key_for_mount(entry.id, caps.case_policy, p));
        Ok((
            entry.id,
            rel.to_string(),
            key,
            parent_key,
            caps,
            is_immutable,
            entry.volume.clone(),
            entry.read_map_source.clone(),
        ))
    }

    /// Inserts `wmap` into `write_maps` while pinning all keys present in
    /// `dirty_keys` and capping only clean (non-dirty) cached maps with LRU
    /// eviction at `MAX_CLEAN_WRITE_MAPS`.
    pub(crate) fn insert_write_map(
        &mut self,
        key: CacheKey,
        wmap: alloc::sync::Arc<storage_core::file_io::FileReadMap>,
    ) {
        const MAX_CLEAN_WRITE_MAPS: usize = 64;
        vfsd::lru::insert_pinned_clean_lru(
            &mut self.write_maps,
            &mut self.write_maps_lru,
            &self.dirty_keys,
            key,
            wmap,
            MAX_CLEAN_WRITE_MAPS,
        );
    }

    pub(crate) fn remove_write_map(&mut self, key: &CacheKey) {
        let mut retired = false;
        self.write_maps_lru.remove(key);
        if let Some(wmap) = self.write_maps.remove(key) {
            let id = wmap.identity();
            clean_cache::retire_hook(id.volume, id.object, id.generation);
            retired = true;
        }
        if let Some((vol, obj)) = self.dirty_keys.remove(key) {
            if !retired {
                let fallback_gen = self
                    .read_maps
                    .get(key)
                    .map_or(0, |map| map.identity().generation);
                clean_cache::retire_hook(vol, obj, fallback_gen);
            }
            self.dirty_targets.remove(&(vol, obj));
            super::note_dirty_key_removed();
        }
    }

    pub(crate) fn invalidate_path_caches(
        &mut self,
        key: &CacheKey,
        parent_key: Option<&CacheKey>,
    ) {
        self.invalidate_path_exact(key);
        // A node change can also change cached negative answers below it
        // (e.g. ENOENT becomes ENOTDIR). Skip the range scan and prefix
        // allocation when no negative entry can lie below `key`.
        if !key.1.is_empty() && self.metadata_neg_ancestors.might_contain(key) {
            for k in vfsd::mount_table::descendant_keys(&self.metadata_cache, key) {
                self.metadata_cache.remove(&k);
                self.metadata_cache_lru.remove(&k);
            }
        }
        if let Some(parent_key) = parent_key {
            self.invalidate_parent_metadata(parent_key);
        }
    }

    pub(crate) fn invalidate_parent_metadata(&mut self, key: &CacheKey) {
        self.dir_entries_cache.remove(key);
        self.dir_entries_cache_lru.remove(key);
        // A child change invalidates the listing, not a FAT directory's
        // path-derived identity and zero length. Direct rename/unlink and
        // remount still retire the directory itself and its descendants.
        if !matches!(self.metadata_cache.get(key), Some(Ok(meta))
            if meta.kind == RemoteKind::Directory && meta.fs.is_none() && meta.len == 0)
        {
            self.metadata_cache.remove(key);
            self.metadata_cache_lru.remove(key);
        }
    }

    pub(crate) fn invalidate_path_exact(&mut self, key: &CacheKey) {
        NON_MAPPED_WRITE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
        self.metadata_cache.remove(key);
        self.metadata_cache_lru.remove(key);
        self.dir_entries_cache.remove(key);
        self.dir_entries_cache_lru.remove(key);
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
        self.remove_write_map(key);
        if let Some(snapshot) = self.executable_snapshot_cache.remove(key) {
            self.retire_snapshot_fd(snapshot.fd);
            self.executable_snapshot_cache_bytes = self
                .executable_snapshot_cache_bytes
                .saturating_sub(snapshot.file_bytes as usize);
        }
    }

    // Parent metadata is invalidated by the caller. Walk strict descendants
    // once per cache; exact entries (including dirty custody) are handled here.
    pub(crate) fn invalidate_subtree_caches(&mut self, key: &CacheKey) {
        self.invalidate_path_exact(key);
        let descendants = vfsd::mount_table::Descendants::of(key);
        if !self.metadata_cache.is_empty() {
            for k in descendants.keys(&self.metadata_cache) {
                self.metadata_cache.remove(&k);
                self.metadata_cache_lru.remove(&k);
            }
        }
        if !self.dir_entries_cache.is_empty() {
            for k in descendants.keys(&self.dir_entries_cache) {
                self.dir_entries_cache.remove(&k);
                self.dir_entries_cache_lru.remove(&k);
            }
        }
        if !self.file_bytes_cache.is_empty() {
            for k in descendants.keys(&self.file_bytes_cache) {
                self.file_bytes_cache_lru.remove(&k);
                if let Some(bytes) = self.file_bytes_cache.remove(&k) {
                    self.file_bytes_cache_bytes =
                        self.file_bytes_cache_bytes.saturating_sub(bytes.len());
                }
            }
        }
        if !self.read_maps.is_empty() {
            for k in descendants.keys(&self.read_maps) {
                self.read_maps_lru.remove(&k);
                if self.last_read_map_key.as_ref() == Some(&k) {
                    self.last_read_map_key = None;
                }
                if let Some(map) = self.read_maps.remove(&k) {
                    self.read_map_bytes =
                        self.read_map_bytes.saturating_sub(map.metadata_bytes());
                    let id = map.identity();
                    clean_cache::retire_hook(id.volume, id.object, id.generation);
                }
            }
        }
        if !self.write_maps.is_empty() {
            for k in descendants.keys(&self.write_maps) {
                self.write_maps.remove(&k);
                self.write_maps_lru.remove(&k);
            }
        }
        if !self.executable_snapshot_cache.is_empty() {
            for k in descendants.keys(&self.executable_snapshot_cache) {
                if let Some(snapshot) = self.executable_snapshot_cache.remove(&k) {
                    self.retire_snapshot_fd(snapshot.fd);
                    self.executable_snapshot_cache_bytes = self
                        .executable_snapshot_cache_bytes
                        .saturating_sub(snapshot.file_bytes as usize);
                }
            }
        }
    }

}
