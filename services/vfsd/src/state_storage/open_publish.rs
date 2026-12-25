// SPDX-License-Identifier: MIT
//! `vfsd` storage-owner submodule: checkpointed open admission, delegated open, and handle publication.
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

impl VfsState {
    pub(crate) fn open_remote_checkpointed(
        &mut self,
        request: &VfsIpcRequest,
        path: &str,
        flags: u64,
        want_create_verdict: bool,
    ) -> OpenResult {
        let id = request.arg3;
        if id == 0 {
            return Err(EINVAL);
        }
        if let Some(handle) = self.handles.get(&id).cloned() {
            if handle.stale {
                return Err(ESTALE);
            }
            let chunk_count = handle
                .path
                .len()
                .div_ceil(SERVICE_CHECKPOINT_VALUE_CAPACITY);
            let (operation_hi, operation_lo) =
                checkpoint_suboperation(request, chunk_count as u64 + 1);
            let key = checkpoint_handle_key(id);
            let Some(current) = self.checkpoint_records.get(&key).copied() else {
                return Err(EIO);
            };
            let mut expected =
                checkpoint_handle_record(id, &handle, VFSD_OPEN_MUTATION_OPEN, flags, 0)?;
            expected.revision = current.revision;
            expected.operation_hi = operation_hi;
            expected.operation_lo = operation_lo;
            return if current == expected && handle.path == path {
                // An idempotent open replay may arrive after a lost receipt
                // or a restarted vfsd. Rebuild immutable attributes only after
                // matching the exact OPEN, never from unverified replay bytes.
                if handle.mount_id == 0 && matches!(handle.kind, RemoteKind::File | RemoteKind::Directory) {
                    let mtime = lock_vfs_storage().replay_image_mtime(&handle)?;
                    self.handles.get_mut(&id).ok_or(ESTALE)?.image_mtime = mtime;
                }
                self.bill_open_description(id, request.pid)?;
                Ok((id, None, None, Some(false)))
            } else {
                Err(EINVAL)
            };
        }

        let accmode = flags & linux_abi::O_ACCMODE;
        if !matches!(
            accmode,
            linux_abi::O_RDONLY | linux_abi::O_WRONLY | linux_abi::O_RDWR
        ) {
            return Err(EINVAL);
        }
        let writable = accmode != linux_abi::O_RDONLY;
        let append = (flags & linux_abi::O_APPEND) != 0;
        let create = (flags & linux_abi::O_CREAT) != 0;
        let create_new = create && (flags & linux_abi::O_EXCL) != 0;
        let truncate = (flags & linux_abi::O_TRUNC) != 0;

        let mut mount_id = 0_u64;
        let mut reset_live_len = false;
        let mut open_inotify: Option<OpenInotifyContext> = None;
        let mut open_created_override: Option<bool> = None;
        let data_fast_mounted = on_admitted_data_drive(path);
        // `O_TMPFILE` = `O_DIRECTORY | __O_TMPFILE`: `path` names a directory
        // and the result is an unnamed regular file inside it.
        const O_TMPFILE_MASK: u64 = 0o20_200_000;
        let is_tmpfile = flags & O_TMPFILE_MASK == O_TMPFILE_MASK;
        let create_attrs = FsCreateAttrs::new(request.arg1 as u32, request.euid, request.egid);
        let mut tmpfs_owned = false;
        let mut tmpfs_opened: Option<OpenMountResult> = None;
        if !data_fast_mounted
            && path != "/proc"
            && !path.starts_with("/proc/")
            && path != "/sys"
            && !path.starts_with("/sys/")
        {
            // Keep tmpfs ownership check, permission validation, and open in
            // one storage acquisition instead of three.
            let mut storage = lock_vfs_storage();
            if storage.tmpfs_owns(path) {
                tmpfs_owned = true;
                let mut existed_before_create = None;
                if is_tmpfile {
                    check_metadata_permission(storage.metadata(path)?, request, 3, false)?;
                } else {
                    match storage.metadata(path) {
                        Ok(meta) => {
                            if create_new {
                                return Err(EEXIST);
                            }
                            existed_before_create = Some(true);
                            let needed = (if accmode != linux_abi::O_WRONLY { 4 } else { 0 })
                                | (if writable || truncate { 2 } else { 0 });
                            check_metadata_permission(meta, request, needed, false)?;
                        }
                        Err(ENOENT) if create => {
                            check_parent(&mut storage, path, request, false)?;
                            existed_before_create = Some(false);
                        }
                        Err(e) => return Err(e),
                    }
                }
                let opened = if is_tmpfile {
                    storage.open_tmpfile_on_mount(path, writable, create_attrs)
                } else {
                    storage.open_on_mount(
                        path,
                        FsOpenOptions {
                            create,
                            create_new,
                            truncate,
                            write: writable,
                            append,
                        },
                        flags & O_DIRECTORY != 0,
                        create_attrs,
                    )
                }
                .inspect_err(|&errno| {
                    if errno == EBUSY {
                        debug_line(&format!("vfsd: open busy stage=mount-open pid={} tid={} operation={:016x}{:016x}",
                            request.pid, request.tid, request.operation_hi, request.operation_lo));
                    }
                    if !open_metadata_errno_is_routine(errno) {
                        debug_line(&format!(
                            "vfsd: open failed stage=metadata errno={errno} path={path}"
                        ));
                    }
                })?;
                if create && !is_tmpfile {
                    open_created_override = existed_before_create.map(|existed| !existed);
                }
                tmpfs_opened = Some(opened);
            }
        }
        let mut pending_proc_snapshot: Option<Vec<u8>> = None;
        let mut immutable_boot_len = None;
        let mut mounted_resolved: Option<alloc::sync::Arc<ReadResolveEntry>> = None;
        let metadata = if let Some(opened) = tmpfs_opened {
            mount_id = opened.mount_id;
            reset_live_len = opened.reset_live_len;
            open_inotify = opened.inotify;
            if open_created_override.is_none() {
                open_created_override = opened.created_override;
            }
            mounted_resolved = opened.resolved;
            opened.metadata
        } else {
            match vfsd::proc_fs::lookup(path, request.pid) {
            Some(Ok(node)) => {
                const LINUX_O_NOFOLLOW: u64 = 0o400_000;
                const ELOOP: i32 = 40;
                match node {
                    vfsd::proc_fs::ProcNode::SelfLink => {
                        if flags & LINUX_O_NOFOLLOW != 0 {
                            return Err(ELOOP);
                        }
                        Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes()))
                    }
                    vfsd::proc_fs::ProcNode::PidDir
                    | vfsd::proc_fs::ProcNode::NsDir
                    | vfsd::proc_fs::ProcNode::SysDir
                    | vfsd::proc_fs::ProcNode::SysFsDir
                    | vfsd::proc_fs::ProcNode::SysKernelDir
                    | vfsd::proc_fs::ProcNode::SysFsInotifyDir => {
                        if writable || create || truncate {
                            return Err(EACCES);
                        }
                        Metadata::plain(RemoteKind::Directory, 0, path_inode(path.as_bytes()))
                    }
                    vfsd::proc_fs::ProcNode::ExeLink => {
                        return Err(if flags & LINUX_O_NOFOLLOW != 0 {
                            ELOOP
                        } else {
                            ENOENT
                        });
                    }
                    // Namespace links name a namespace object RustOS does not
                    // expose as a file; `readlink` is the supported access.
                    vfsd::proc_fs::ProcNode::NsLink(_) => {
                        return Err(if flags & LINUX_O_NOFOLLOW != 0 {
                            ELOOP
                        } else {
                            EOPNOTSUPP
                        });
                    }
                    // Kernel-fact nodes are delegated by `vfs_openat` before
                    // an open description exists; reaching here means a
                    // caller bypassed that, which must not mint a handle.
                    vfsd::proc_fs::ProcNode::Kernel(kernel, number) => {
                        if !vfsd::proc_fs::is_ring3_formatted(kernel) || writable {
                            return Err(EOPNOTSUPP);
                        }
                        if flags & O_DIRECTORY != 0 {
                            return Err(ENOTDIR);
                        }
                        if create || truncate {
                            return Err(EACCES);
                        }
                        let bytes = format_kernel_proc_snapshot(
                            request.pid,
                            request.tid,
                            kernel,
                            number,
                        )?;
                        let len = bytes.len() as u64;
                        pending_proc_snapshot = Some(bytes);
                        Metadata::plain(
                            RemoteKind::File,
                            len,
                            rustos_user_abi::procfs::node_inode(request.pid, kernel, number),
                        )
                    }
                    file => {
                        if flags & O_DIRECTORY != 0 {
                            return Err(ENOTDIR);
                        }
                        if create || truncate {
                            return Err(EROFS);
                        }
                        if writable {
                            return Err(EACCES);
                        }
                        let bytes = match try_stateless_proc_virtual_file_bytes(file) {
                            Some(res) => res?,
                            None => lock_vfs_storage().proc_virtual_file_bytes(file)?,
                        };
                        let len = bytes.len() as u64;
                        pending_proc_snapshot = Some(bytes);
                        Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes()))
                    }
                }
            }
            Some(Err(errno)) => return Err(errno),
            None => {
                if let Some(sys_file) = vfsd::proc_fs::sys_virtual_file(path) {
                    if flags & O_DIRECTORY != 0 {
                        return Err(ENOTDIR);
                    }
                    if writable {
                        return Err(EACCES);
                    }
                    if create || truncate {
                        return Err(EROFS);
                    }
                    let bytes = sys_virtual_file_bytes_unlocked(sys_file, path)?;
                    let len = bytes.len() as u64;
                    pending_proc_snapshot = Some(bytes);
                    Metadata::plain(RemoteKind::File, len, path_inode(path.as_bytes()))
                } else if path == "/sys" || path.starts_with("/sys/") {
                    if writable {
                        return Err(EACCES);
                    }
                    if create || truncate {
                        return Err(EROFS);
                    }
                    lock_vfs_storage().metadata(path)?
                } else if !tmpfs_owned
                    && (path == "/" || path == "/proc" || path == "/dev" || path.starts_with("/dev/"))
                {
                    let meta = path_metadata(path).inspect_err(|&errno| {
                        if !open_metadata_errno_is_routine(errno) {
                            debug_line(&format!(
                                "vfsd: open failed stage=metadata errno={errno} path={path}"
                            ));
                        }
                    })?;
                    if (create || truncate) && meta.kind != RemoteKind::Device {
                        return Err(EROFS);
                    }
                    meta
                } else if let Some(image_len) = if tmpfs_owned || data_fast_mounted {
                    None
                } else {
                    early_system::file_len(path)?
                } {
                    if writable || create || truncate {
                        return Err(EROFS);
                    }
                    immutable_boot_len = Some(image_len);
                    Metadata::plain(RemoteKind::File, image_len, path_inode(path.as_bytes()))
                } else {
                    // On the delegated path, `commit_delegated_open` is a pure
                    // local ring0 table syscall (no rootd IPC and no callback
                    // into vfsd). Keep `VFS_STORAGE` held across it so a warm
                    // FAT open takes 1 lock + 1 mount resolve instead of 2.
                    let opts = FsOpenOptions {
                        create,
                        create_new,
                        truncate,
                        write: writable,
                        append,
                    };
                    let dir_only = flags & O_DIRECTORY != 0;
                    if self.delegated && request.op == VFS_IPC_OP_OPENAT {
                        let res = self
                            .open_and_publish_delegated_on_mount(
                                request,
                                id,
                                path,
                                flags,
                                is_tmpfile,
                                writable,
                                opts,
                                dir_only,
                                create_attrs,
                                want_create_verdict,
                            )
                            .inspect_err(|&errno| {
                                if errno == EBUSY {
                                    debug_line(&format!("vfsd: open busy stage=mount-open pid={} tid={} operation={:016x}{:016x}",
                                        request.pid, request.tid, request.operation_hi, request.operation_lo));
                                }
                                if !open_metadata_errno_is_routine(errno) {
                                    debug_line(&format!(
                                        "vfsd: open failed stage=mount-open errno={errno} path={path}"
                                    ));
                                }
                            })?;
                        return Ok((id, None, res.inotify, res.created_override));
                    }
                    let opened = Self::open_on_mount_with_drain(
                        path,
                        is_tmpfile,
                        writable,
                        opts,
                        dir_only,
                        create_attrs,
                        want_create_verdict,
                    )
                    .inspect_err(|&errno| {
                        if errno == EBUSY {
                            debug_line(&format!("vfsd: open busy stage=mount-open pid={} tid={} operation={:016x}{:016x}",
                                request.pid, request.tid, request.operation_hi, request.operation_lo));
                        }
                        if !open_metadata_errno_is_routine(errno) {
                            debug_line(&format!(
                                "vfsd: open failed stage=mount-open errno={errno} path={path}"
                            ));
                        }
                    })?;
                    mount_id = opened.mount_id;
                    reset_live_len = opened.reset_live_len;
                    open_inotify = opened.inotify;
                    open_created_override = opened.created_override;
                    mounted_resolved = opened.resolved;
                    opened.metadata
                }
            }
        }
        };
        // A memory-filesystem open is already pinned by `open_on_mount`; every
        // failure from here on must drop that pin again.
        let node = metadata.fs.map_or(0, |fs| fs.node_id);
        let result = self.publish_open_handle_inner(
            request,
            id,
            path,
            flags,
            metadata,
            (mount_id, node),
            reset_live_len,
            is_tmpfile,
            mounted_resolved.as_deref(),
            None,
        );
        if result.is_err() && node != 0 {
            lock_vfs_storage().unpin_node(mount_id, node);
        }
        if let (Ok(_), Some(bytes)) = (&result, pending_proc_snapshot) {
            insert_proc_snapshot(id, bytes);
        }
        result.map(|id| (id, immutable_boot_len, open_inotify, open_created_override))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_and_publish_delegated_on_mount(
        &mut self,
        request: &VfsIpcRequest,
        id: u64,
        path: &str,
        flags: u64,
        is_tmpfile: bool,
        writable: bool,
        opts: FsOpenOptions,
        dir_only: bool,
        create_attrs: FsCreateAttrs,
        want_create_verdict: bool,
    ) -> Result<OpenMountResult, i32> {
        for drain_held in [false, true] {
            let _drain = drain_held.then(storage_owner::lock_drain_gate);
            let mut storage = lock_vfs_storage();
            let opened = if is_tmpfile {
                storage
                    .open_tmpfile_on_mount(path, writable, create_attrs)
                    .map(Some)?
            } else {
                storage.open_on_mount_with_drain(
                    path,
                    opts,
                    dir_only,
                    create_attrs,
                    drain_held,
                    want_create_verdict,
                )?
            };
            let Some(opened) = opened else {
                continue;
            };
            let node = opened.metadata.fs.map_or(0, |fs| fs.node_id);
            let result = self.publish_open_handle_inner(
                request,
                id,
                path,
                flags,
                opened.metadata,
                (opened.mount_id, node),
                opened.reset_live_len,
                is_tmpfile,
                opened.resolved.as_deref(),
                Some(&mut storage),
            );
            if result.is_err() && node != 0 {
                storage.unpin_node(opened.mount_id, node);
            }
            result?;
            return Ok(opened);
        }
        unreachable!("drain_held=true must finish open")
    }

    pub(crate) fn open_on_mount_with_drain(
        path: &str,
        is_tmpfile: bool,
        writable: bool,
        opts: FsOpenOptions,
        dir_only: bool,
        create_attrs: FsCreateAttrs,
        want_create_verdict: bool,
    ) -> Result<OpenMountResult, i32> {
        storage_owner::run_with_drain_retry(|storage, drain_held| {
            if is_tmpfile {
                storage
                    .open_tmpfile_on_mount(path, writable, create_attrs)
                    .map(Some)
            } else {
                storage.open_on_mount_with_drain(
                    path,
                    opts,
                    dir_only,
                    create_attrs,
                    drain_held,
                    want_create_verdict,
                )
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_open_handle(
        &mut self,
        request: &VfsIpcRequest,
        id: u64,
        path: &str,
        flags: u64,
        metadata: Metadata,
        (mount_id, node): (u64, u64),
        reset_live_len: bool,
        is_tmpfile: bool,
    ) -> Result<u64, i32> {
        self.publish_open_handle_inner(
            request,
            id,
            path,
            flags,
            metadata,
            (mount_id, node),
            reset_live_len,
            is_tmpfile,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_open_handle_inner(
        &mut self,
        request: &VfsIpcRequest,
        id: u64,
        path: &str,
        flags: u64,
        metadata: Metadata,
        (mount_id, node): (u64, u64),
        reset_live_len: bool,
        is_tmpfile: bool,
        resolved: Option<&ReadResolveEntry>,
        held_storage: Option<&mut VfsStorage>,
    ) -> Result<u64, i32> {
        let accmode = flags & linux_abi::O_ACCMODE;
        let writable = accmode != linux_abi::O_RDONLY;
        let append = (flags & linux_abi::O_APPEND) != 0;
        if !is_tmpfile && flags & O_DIRECTORY != 0 && metadata.kind != RemoteKind::Directory {
            return Err(ENOTDIR);
        }
        if metadata.kind == RemoteKind::Directory && writable {
            return Err(EISDIR);
        }
        let handle = RemoteHandle {
            checkpoint_version: VFSD_OPEN_CHECKPOINT_VERSION,
            stale: false,
            kind: metadata.kind,
            mount_id,
            writable: writable && metadata.kind != RemoteKind::Directory,
            append,
            path: path.to_string(),
            node,
            cursor: 0,
            len: metadata.len,
            image_mtime: metadata.image_mtime,
            refs: 1,
            status_flags: flags & !linux_abi::O_CLOEXEC,
            last_mutation: VFSD_OPEN_MUTATION_OPEN,
            last_start: flags,
            last_result: 0,
        };
        // Never expose a description before charging the exact client Job.
        // The storage metadata lock is not held across cross-service IPC.
        // Route OPENAT, INOTIFY_INIT, and FCNTL reopen through the delegated
        // kernel description ledger so opens and closes avoid synchronous
        // rootd checkpoint/release RPCs (and their journal stalls).
        if self.delegated
            && matches!(
                request.op,
                VFS_IPC_OP_OPENAT | VFS_IPC_OP_INOTIFY_INIT | VFS_IPC_OP_FCNTL
            )
        {
            self.commit_delegated_open(request, id, &handle)?;
        } else {
            // The legacy measurement control continues to use rootd.
            debug_assert!(held_storage.is_none());
            self.commit_legacy_open(request, id, &handle)?;
        }
        if self.handles.insert(id, handle).is_some() {
            debug_line(&format!(
                "vfsd: open failed stage=install errno={EIO} path={path}"
            ));
            return Err(EIO);
        }
        let allow_clean_bind =
            (!writable || (flags & linux_abi::O_ACCMODE) != linux_abi::O_WRONLY)
                && self.inotify.total_watch_count() == 0;
        let allow_writable_bind =
            writable && !append && self.inotify.total_watch_count() == 0;
        if mount_id != 0 && node == 0 {
            if let Some(storage) = held_storage {
                if let Some(resolved) = resolved {
                    storage.note_open_node_and_bind_resolved(
                        resolved,
                        metadata.len,
                        reset_live_len,
                        id,
                        writable,
                        allow_clean_bind,
                        allow_writable_bind,
                    );
                } else {
                    storage.note_open_node_and_bind(
                        path,
                        metadata.len,
                        reset_live_len,
                        id,
                        writable,
                        allow_clean_bind,
                        allow_writable_bind,
                    );
                }
            } else if let Some(resolved) = resolved {
                lock_vfs_storage().note_open_node_and_bind_resolved(
                    resolved,
                    metadata.len,
                    reset_live_len,
                    id,
                    writable,
                    allow_clean_bind,
                    allow_writable_bind,
                );
            } else {
                lock_vfs_storage().note_open_node_and_bind(
                    path,
                    metadata.len,
                    reset_live_len,
                    id,
                    writable,
                    allow_clean_bind,
                    allow_writable_bind,
                );
            }
        }
        Ok(id)
    }

    pub(crate) fn commit_legacy_open(
        &mut self, request: &VfsIpcRequest, id: u64, handle: &RemoteHandle,
    ) -> Result<(), i32> {
        let checkpoint_res = match self.prepare_open_charge(id, request.pid) {
            Ok(Ok(())) => self.checkpoint_open_description(request, id, handle),
            Ok(Err(charge_frame)) => {
                let items = self.checkpoint_open_items(request, id, handle)?;
                let (pending, first_limit) = {
                    let mirror = VfsCheckpointMirror {
                        volatile_operations: &mut self.volatile_checkpoint_operations,
                        records: &mut self.checkpoint_records,
                    };
                    (
                        vfsd::checkpoint_batch::prepare_ordered(&mirror, &items)?,
                        rustos_user_abi::syscall::COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY
                            .saturating_sub(rustos_component_model::provider_wire::BYTES),
                    )
                };
                if pending.is_empty() {
                    self.bill_open_description(id, request.pid)?;
                    Ok(())
                } else {
                    let (framed0, count0) =
                        vfsd::checkpoint_batch::take_chunk_for_limit(&pending, first_limit)?;
                    let (chunk0, tail) = pending.split_at(count0);
                    let (ack_opt, batch_reply) =
                        call_rootd_charge_and_checkpoint_batch(charge_frame, &framed0)?;
                    let Some(ack) = ack_opt else {
                        return Err(EIO);
                    };
                    self.commit_open_charge(id, ack)?;
                    let applied = usize::try_from(batch_reply.applied).map_err(|_| EIO)?;
                    if applied > count0 || (batch_reply.status == 0 && applied != count0) {
                        Err(EIO)
                    } else {
                        for record in &chunk0[..applied] {
                            self.publish_checkpoint_record(*record);
                        }
                        if batch_reply.status != 0 {
                            Err(batch_reply.status)
                        } else if !tail.is_empty() {
                            let mut mirror = VfsCheckpointMirror {
                                volatile_operations: &mut self.volatile_checkpoint_operations,
                                records: &mut self.checkpoint_records,
                            };
                            vfsd::checkpoint_batch::commit_prepared(
                                &mut mirror,
                                &mut RootdCheckpointTransport,
                                tail,
                            )
                        } else {
                            Ok(())
                        }
                    }
                }
            }
            Err(errno) => {
                if errno == EBUSY {
                    debug_line(&format!(
                        "vfsd: open busy stage=billing pid={} tid={} operation={:016x}{:016x}",
                        request.pid, request.tid, request.operation_hi, request.operation_lo
                    ));
                }
                return Err(errno);
            }
        };
        if let Err(errno) = checkpoint_res {
            // A checkpoint partial write can be replayed, but its unexposed
            // session charge must not leak when an OPEN did not complete.
            // The exact ticket survives if the refund ACK is ambiguous.
            if errno == EBUSY {
                debug_line(&format!("vfsd: open busy stage=checkpoint pid={} tid={} operation={:016x}{:016x}",
                    request.pid, request.tid, request.operation_hi, request.operation_lo));
            }
            let refund = self.cancel_unpublished_open_description(id);
            if let Err(refund_errno) = refund {
                debug_line(&format!(
                    "vfsd: open checkpoint cancellation unconfirmed pid={} tid={} operation={:016x}{:016x} checkpoint_errno={} cancel_errno={}",
                    request.pid, request.tid, request.operation_hi, request.operation_lo,
                    errno, refund_errno
                ));
            }
            return Err(vfsd::open_billing::failed_open_checkpoint_errno(errno, refund));
        }
        Ok(())
    }

}
