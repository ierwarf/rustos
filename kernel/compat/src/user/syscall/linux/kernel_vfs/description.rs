//! Open file description (`KernelVfsDescription`) and backing variants for
//! Ring 0 POSIX VFS handles.
//!
//! - **Owner:** `kernel_vfs` owns the open description state (cursor, status
//!   flags, library binding, tmpfs inode pin, and POSIX/OFD lock release on
//!   drop).
//! - **Boundary:** Serves `read`/`write`/`lseek`/`getdents64`/metadata ops for
//!   already-admitted `KernelVfsHandle` descriptors; notifies Windows local
//!   directory watches on tmpfs writes.
//! - **Lifecycle:** Allocated with a monotonic non-zero token and a pinned
//!   tmpfs inode (when backed by tmpfs); `Drop` releases description locks and
//!   unpins the inode.
//! - **Concurrency:** `cursor` spinlock is a leaf protecting only the `u64`
//!   offset word; `tmp_dir_cursor` is the sleepable gate serializing tmpfs
//!   file and directory cursor ops across `TmpFs` (`ProcessStateLock`),
//!   change notifications, and copy-out so neither tmpfs namespace nor cursor
//!   spinlocks span blocking locks or user-page faults; `status_flags` uses
//!   Acquire/Release.
//! - **Failure:** Returns Linux errnos (`EBADF`, `EISDIR`, `ENOTDIR`, `EACCES`,
//!   `EINVAL`, `EOVERFLOW`, `ENODEV`, `EOPNOTSUPP`, `EROFS`).
//! - **Forbidden:** Never hold tmpfs namespace locks or `self.cursor` across
//!   `TmpFs` calls, directory change notifications, or user copy-out.
//! - **Evidence:** Directory-cursor behavior is unit-tested in
//!   `routing_tests.rs`.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use kernel_ps::api::{KernelVfsHandle, KernelVfsObject, MemfdHandle, RemoteVfsHandleKind};
use rustos_user_abi::syscall::{
    VfsFileIdentityWire, VFS_EARLY_SYSTEM_VOLUME_ID, VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use crate::user::handles::LibraryBinding;

use super::TMPFS_GETDENTS_MAX_BYTES;
use super::super::{
    linux_abi, LINUX_EACCES, LINUX_EBADF, LINUX_EINVAL, LINUX_ENOENT, LINUX_EOVERFLOW,
};
use super::dir_cursor::{TmpDirCursor, TmpDirCursorGuard};
use super::early_image;
use super::locks;
use super::route::match_tmp_mount;
use super::tmpfs::TmpFs;
use super::types::{
    check_errno_isdir, check_errno_notdir, check_errno_rofs, dirent64_record_len,
    write_dirent64_record, VfsDirEntry, VfsIdentity, VfsMeta, VfsNodeKind, VfsStatFs, VfsTimestamp,
    LINUX_ENODEV, LINUX_EOPNOTSUPP, W_OK,
};
use super::virtual_fs;

static NEXT_KVFS_TOKEN: AtomicU64 = AtomicU64::new(1);

fn alloc_token() -> u64 {
    NEXT_KVFS_TOKEN.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug)]
pub enum KernelVfsBacking {
    TmpFile { fs: &'static TmpFs, ino: u64 },
    TmpDir { fs: &'static TmpFs, ino: u64 },
    TmpSpecial { fs: &'static TmpFs, ino: u64 },
    EarlyFile { slice: &'static [u8] },
    EarlyDir { abs_path: String },
    VirtualRootDir,
    OPathOnly { mount_id: u64, node_id: u64, meta: VfsMeta },
}

pub struct KernelVfsDescription {
    token: u64,
    mount_id: u64,
    node_id: u64,
    kind: RemoteVfsHandleKind,
    path: String,
    initial_len: u64,
    read_only: bool,
    backing: KernelVfsBacking,
    cursor: TrackedSpinLock<u64, { LockClass::CompatKernelVfsDesc as u8 }>,
    tmp_dir_cursor: TmpDirCursor,
    status_flags: AtomicU32,
    library_binding: TrackedSpinLock<LibraryBinding, { LockClass::CompatKernelVfsLibBinding as u8 }>,
}

impl core::fmt::Debug for KernelVfsDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KernelVfsDescription")
            .field("token", &self.token)
            .field("mount_id", &self.mount_id)
            .field("node_id", &self.node_id)
            .field("kind", &self.kind)
            .field("path", &self.path)
            .field("read_only", &self.read_only)
            .finish()
    }
}

impl Drop for KernelVfsDescription {
    fn drop(&mut self) {
        locks::release_description_locks(self.token, self.mount_id, self.node_id);
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino }
            | KernelVfsBacking::TmpDir { fs, ino }
            | KernelVfsBacking::TmpSpecial { fs, ino } => {
                fs.unpin(*ino);
            }
            _ => {}
        }
    }
}

impl KernelVfsObject for KernelVfsDescription {
    fn token_id(&self) -> u64 {
        self.token
    }

    fn kind(&self) -> RemoteVfsHandleKind {
        self.kind
    }

    fn path(&self) -> &str {
        &self.path
    }

    fn mount_id(&self) -> u64 {
        self.mount_id
    }

    fn node_id(&self) -> u64 {
        self.node_id
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn len(&self) -> u64 {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => fs.stat_ino(*ino).map(|m| m.size).unwrap_or(0),
            KernelVfsBacking::EarlyFile { slice } => slice.len() as u64,
            _ => self.initial_len,
        }
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub(super) struct Dirent64Encoder<'a> {
    dst: &'a mut [u8],
    used: usize,
    next: u64,
}

impl<'a> Dirent64Encoder<'a> {
    pub(super) fn new(dst: &'a mut [u8], start: u64) -> Self {
        Self { dst, used: 0, next: start }
    }

    pub(super) fn emit_dots(&mut self, dir_ino: u64) -> Result<bool, i64> {
        if self.next == 0 && !self.emit(dir_ino, VfsNodeKind::Directory, b".", 1)? {
            return Ok(false);
        }
        if self.next == 1 && !self.emit(dir_ino, VfsNodeKind::Directory, b"..", 2)? {
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) fn emit(
        &mut self,
        ino: u64,
        kind: VfsNodeKind,
        name: &[u8],
        next: u64,
    ) -> Result<bool, i64> {
        let len = dirent64_record_len(name.len());
        if len > self.dst.len() - self.used {
            return if self.used == 0 { Err(LINUX_EINVAL) } else { Ok(false) };
        }
        let record = &mut self.dst[self.used..self.used + len];
        record.fill(0);
        write_dirent64_record(record, ino, next as i64, kind.d_type(), name);
        self.used += len;
        self.next = next;
        Ok(true)
    }

    pub(super) fn finish(self) -> (usize, u64) {
        (self.used, self.next)
    }
}

impl KernelVfsDescription {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        mount_id: u64,
        node_id: u64,
        kind: RemoteVfsHandleKind,
        path: String,
        initial_len: u64,
        read_only: bool,
        backing: KernelVfsBacking,
        status: u32,
    ) -> Self {
        Self {
            token: alloc_token(),
            mount_id,
            node_id,
            kind,
            path,
            initial_len,
            read_only,
            backing,
            cursor: TrackedSpinLock::new(0),
            tmp_dir_cursor: TmpDirCursor::new(),
            status_flags: AtomicU32::new(status),
            library_binding: TrackedSpinLock::new(LibraryBinding::Unknown),
        }
    }

    pub fn as_desc(handle: &KernelVfsHandle) -> Option<&Self> {
        handle.0.as_any().downcast_ref::<Self>()
    }

    pub fn kind(&self) -> RemoteVfsHandleKind {
        self.kind
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn status_flags(&self) -> u32 {
        // ORDERING: Acquire pairs with Release in `set_status_flags` so flag
        // updates published by `fcntl(F_SETFL)` are observed consistently.
        self.status_flags.load(Ordering::Acquire)
    }

    pub fn set_status_flags(&self, flags: u32) {
        const SETFL_MASK: u32 =
            (linux_abi::O_APPEND | linux_abi::O_NONBLOCK) as u32;
        // ORDERING: Release publishes the updated status flags to concurrent
        // readers using `status_flags` with Acquire ordering.
        self.status_flags
            .store(flags & SETFL_MASK, Ordering::Release);
    }

    pub fn cursor(&self) -> u64 {
        *self.cursor.lock()
    }

    pub fn set_cursor(&self, next: u64) -> Result<(), i64> {
        let _gate = self.lock_tmp_cursor()?;
        *self.cursor.lock() = next;
        Ok(())
    }

    pub(in crate::user::syscall::linux) fn is_tmpfs_directory(&self) -> bool {
        matches!(self.backing, KernelVfsBacking::TmpDir { .. })
    }

    fn is_tmpfs_cursor_backed(&self) -> bool {
        matches!(
            self.backing,
            KernelVfsBacking::TmpFile { .. } | KernelVfsBacking::TmpDir { .. }
        )
    }

    /// Serializes the shared open-description cursor across tmpfs calls,
    /// change notifications, seek, and copy-out. The holder may acquire
    /// sleepable `ProcessStateLock`s or fault output pages, so contenders
    /// yield and neither the tmpfs namespace lock nor the cursor spinlock
    /// spans those operations.
    fn lock_tmp_cursor(&self) -> Result<Option<TmpDirCursorGuard<'_>>, i64> {
        self.is_tmpfs_cursor_backed()
            .then(|| self.tmp_dir_cursor.lock())
            .transpose()
    }

    pub fn meta(&self) -> Result<VfsMeta, i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino }
            | KernelVfsBacking::TmpDir { fs, ino }
            | KernelVfsBacking::TmpSpecial { fs, ino } => fs.stat_ino(*ino),
            KernelVfsBacking::EarlyFile { .. } => early_image::stat_path(&self.path)?
                .ok_or(LINUX_ENOENT),
            KernelVfsBacking::EarlyDir { abs_path } => early_image::stat_path(abs_path)?
                .ok_or(LINUX_ENOENT),
            KernelVfsBacking::VirtualRootDir => Ok(virtual_fs::root_meta()),
            KernelVfsBacking::OPathOnly { meta, .. } => Ok(*meta),
        }
    }

    pub fn read(&self, dest: &mut [u8]) -> Result<usize, i64> {
        if matches!(self.backing, KernelVfsBacking::TmpFile { .. }) {
            let _gate = self.lock_tmp_cursor()?;
            let offset = *self.cursor.lock();
            let n = self.read_at_inner(offset, dest)?;
            *self.cursor.lock() = offset.saturating_add(n as u64);
            return Ok(n);
        }
        let mut cursor = self.cursor.lock();
        let n = self.read_at_inner(*cursor, dest)?;
        *cursor = cursor.saturating_add(n as u64);
        Ok(n)
    }

    pub fn pread(&self, offset: u64, dest: &mut [u8]) -> Result<usize, i64> {
        self.read_at_inner(offset, dest)
    }

    fn read_at_inner(&self, offset: u64, dest: &mut [u8]) -> Result<usize, i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => fs.read_at(*ino, offset, dest),
            KernelVfsBacking::EarlyFile { slice } => {
                let off = usize::try_from(offset).unwrap_or(usize::MAX);
                if off >= slice.len() || dest.is_empty() {
                    return Ok(0);
                }
                let n = dest.len().min(slice.len() - off);
                dest[..n].copy_from_slice(&slice[off..off + n]);
                Ok(n)
            }
            KernelVfsBacking::TmpDir { .. }
            | KernelVfsBacking::EarlyDir { .. }
            | KernelVfsBacking::VirtualRootDir => Err(check_errno_isdir()),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            KernelVfsBacking::TmpSpecial { .. } => Err(LINUX_EINVAL),
        }
    }

    pub fn write(&self, src: &[u8]) -> Result<usize, i64> {
        if let KernelVfsBacking::TmpFile { fs, ino } = &self.backing {
            let _gate = self.lock_tmp_cursor()?;
            let append = (self.status_flags() & (linux_abi::O_APPEND as u32)) != 0;
            let offset = if append {
                fs.stat_ino(*ino)?.size
            } else {
                *self.cursor.lock()
            };
            let n = self.write_at_inner(offset, src)?;
            *self.cursor.lock() = offset.saturating_add(n as u64);
            return Ok(n);
        }
        let mut cursor = self.cursor.lock();
        let n = self.write_at_inner(*cursor, src)?;
        *cursor = cursor.saturating_add(n as u64);
        Ok(n)
    }

    pub fn pwrite(&self, offset: u64, src: &[u8]) -> Result<usize, i64> {
        self.write_at_inner(offset, src)
    }

    fn write_at_inner(&self, offset: u64, src: &[u8]) -> Result<usize, i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => {
                let n = fs.write_at(*ino, offset, src)?;
                if n > 0 {
                    crate::user::syscall::windows::notify_local_dir_change(&self.path, 3, 0x10);
                }
                Ok(n)
            }
            KernelVfsBacking::TmpDir { .. }
            | KernelVfsBacking::EarlyDir { .. }
            | KernelVfsBacking::VirtualRootDir => Err(check_errno_isdir()),
            KernelVfsBacking::EarlyFile { .. } => Err(LINUX_EACCES),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            KernelVfsBacking::TmpSpecial { .. } => Err(LINUX_EINVAL),
        }
    }

    pub fn lseek(&self, offset: i64, whence: u64) -> Result<u64, i64> {
        if matches!(self.backing, KernelVfsBacking::OPathOnly { .. }) {
            return Err(LINUX_EBADF);
        }
        let _gate = self.lock_tmp_cursor()?;
        let size = self.len() as i128;
        let mut cur = self.cursor.lock();
        let next = match whence {
            0 => Some(offset as i128),
            1 => (*cur as i128).checked_add(offset as i128),
            2 => size.checked_add(offset as i128),
            _ => return Err(LINUX_EINVAL),
        }
        .ok_or(LINUX_EINVAL)?;
        if next < 0 {
            return Err(LINUX_EINVAL);
        }
        let next_u64 = i64::try_from(next).map_err(|_| LINUX_EOVERFLOW)? as u64;
        *cur = next_u64;
        Ok(next_u64)
    }

    pub fn getdents64(&self, capacity: usize) -> Result<Vec<u8>, i64> {
        let cap = capacity.min(if self.is_tmpfs_directory() {
            TMPFS_GETDENTS_MAX_BYTES
        } else {
            4096
        });
        let mut out = Vec::new();
        out.resize(cap, 0);
        let written = self.getdents64_into(&mut out)?;
        out.truncate(written);
        Ok(out)
    }

    pub fn getdents64_into(&self, dst: &mut [u8]) -> Result<usize, i64> {
        match &self.backing {
            KernelVfsBacking::TmpDir { .. } => self.tmpfs_getdents64_with(dst, |_| Ok(())),
            KernelVfsBacking::EarlyDir { abs_path } => early_image::with_dir_entries(abs_path, |opt| {
                Self::encode_dirent64_slice(self.node_id, &self.cursor, opt.unwrap_or(&[]), dst)
            })?,
            KernelVfsBacking::VirtualRootDir => virtual_fs::with_root_dir_entries(|entries| {
                Self::encode_dirent64_slice(self.node_id, &self.cursor, entries, dst)
            }),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(check_errno_notdir()),
        }
    }

    /// Renders from the live tmpfs cookie, then commits after a successful copy.
    /// The namespace lock is released before invoking `copy_out`.
    pub(in crate::user::syscall::linux) fn tmpfs_getdents64_with(
        &self,
        stage: &mut [u8],
        copy_out: impl FnOnce(&[u8]) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        let KernelVfsBacking::TmpDir { fs, ino } = &self.backing else {
            return Err(check_errno_notdir());
        };
        let _gate = self.lock_tmp_cursor()?;
        let start = *self.cursor.lock();
        let capacity = stage.len().min(TMPFS_GETDENTS_MAX_BYTES);
        let (written, next) = fs.encode_dirents(*ino, start, &mut stage[..capacity])?;
        if written != 0 {
            copy_out(&stage[..written])?;
            *self.cursor.lock() = next;
        }
        Ok(written)
    }

    fn encode_dirent64_slice(
        dir_ino: u64,
        cursor_lock: &TrackedSpinLock<u64, { LockClass::CompatKernelVfsDesc as u8 }>,
        entries: &[VfsDirEntry],
        dst: &mut [u8],
    ) -> Result<usize, i64> {
        let mut cursor = cursor_lock.lock();
        let start = *cursor;
        let mut out = Dirent64Encoder::new(dst, start);
        if out.emit_dots(dir_ino)? {
            let start_idx = usize::try_from(start.saturating_sub(2)).unwrap_or(entries.len());
            for (idx, entry) in entries.iter().enumerate().skip(start_idx) {
                if !out.emit(entry.ino, entry.kind, entry.name.as_bytes(), (idx + 3) as u64)? {
                    break;
                }
            }
        }
        let (written, next) = out.finish();
        *cursor = next;
        Ok(written)
    }

    pub fn statfs(&self) -> VfsStatFs {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, .. }
            | KernelVfsBacking::TmpDir { fs, .. }
            | KernelVfsBacking::TmpSpecial { fs, .. } => fs.statfs(),
            _ => virtual_fs::statfs_for_mount(self.mount_id),
        }
    }

    pub fn ensure_shared_memfd(&self) -> Result<MemfdHandle, i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => fs.ensure_shared_memfd(*ino),
            _ => Err(LINUX_ENODEV),
        }
    }

    pub fn early_slice(&self) -> Option<&'static [u8]> {
        match &self.backing {
            KernelVfsBacking::EarlyFile { slice } => Some(*slice),
            _ => None,
        }
    }

    pub fn library_binding(&self) -> LibraryBinding {
        self.library_binding.lock().clone()
    }

    pub fn set_library_binding(&self, binding: LibraryBinding) {
        *self.library_binding.lock() = binding;
    }

    pub fn early_file_identity(&self) -> Option<VfsFileIdentityWire> {
        let slice = self.early_slice()?;
        let len = u64::try_from(slice.len()).ok()?;
        if len == 0 {
            return None;
        }
        let object = kernel_io_manager::api::block::early_system_object_id(&self.path);
        Some(VfsFileIdentityWire {
            volume: VFS_EARLY_SYSTEM_VOLUME_ID,
            object,
            generation: 1,
            storage_epoch: 1,
            mount_generation: 1,
            len,
            flags: VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
        })
    }

    pub fn truncate(&self, len: u64) -> Result<(), i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => fs.truncate(*ino, len),
            KernelVfsBacking::TmpDir { .. }
            | KernelVfsBacking::EarlyDir { .. }
            | KernelVfsBacking::VirtualRootDir => Err(check_errno_isdir()),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(LINUX_EINVAL),
        }
    }

    pub fn fallocate(&self, offset: u64, len: u64, keep_size: bool) -> Result<(), i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => fs.fallocate(*ino, offset, len, keep_size),
            KernelVfsBacking::TmpDir { .. }
            | KernelVfsBacking::EarlyDir { .. }
            | KernelVfsBacking::VirtualRootDir => Err(check_errno_isdir()),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(LINUX_EOPNOTSUPP),
        }
    }

    pub fn chmod(&self, mode: u32, ident: &VfsIdentity) -> Result<(), i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino }
            | KernelVfsBacking::TmpDir { fs, ino }
            | KernelVfsBacking::TmpSpecial { fs, ino } => fs.chmod(*ino, mode, ident),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(check_errno_rofs()),
        }
    }

    pub fn chown(&self, uid: Option<u32>, gid: Option<u32>, ident: &VfsIdentity) -> Result<(), i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino }
            | KernelVfsBacking::TmpDir { fs, ino }
            | KernelVfsBacking::TmpSpecial { fs, ino } => fs.chown(*ino, uid, gid, ident),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(check_errno_rofs()),
        }
    }

    pub fn set_times(
        &self,
        atime: Option<VfsTimestamp>,
        mtime: Option<VfsTimestamp>,
        both_now_or_omit: bool,
        ident: &VfsIdentity,
    ) -> Result<(), i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino }
            | KernelVfsBacking::TmpDir { fs, ino }
            | KernelVfsBacking::TmpSpecial { fs, ino } => {
                fs.set_times(*ino, atime, mtime, both_now_or_omit, ident)
            }
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(check_errno_rofs()),
        }
    }

    pub fn reopen(&self, flags: u64) -> Result<Self, i64> {
        let wants_write = (flags & linux_abi::O_PATH == 0)
            && ((flags & linux_abi::O_ACCMODE != 0) || (flags & linux_abi::O_TRUNC != 0));
        let status = (flags & (linux_abi::O_APPEND | linux_abi::O_NONBLOCK)) as u32;
        let ident = VfsIdentity::current();
        let backing = match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => {
                let meta = fs.stat_ino(*ino)?;
                if wants_write && !ident.permits(&meta, W_OK) {
                    return Err(LINUX_EACCES);
                }
                if flags & linux_abi::O_TRUNC != 0 && !wants_write {
                    return Err(LINUX_EACCES);
                }
                if flags & linux_abi::O_TRUNC != 0 {
                    fs.truncate(*ino, 0)?;
                }
                if !fs.pin(*ino) {
                    return Err(LINUX_ENOENT);
                }
                KernelVfsBacking::TmpFile { fs, ino: *ino }
            }
            KernelVfsBacking::TmpDir { fs, ino } => {
                if wants_write {
                    return Err(check_errno_isdir());
                }
                if !fs.pin(*ino) {
                    return Err(LINUX_ENOENT);
                }
                KernelVfsBacking::TmpDir { fs, ino: *ino }
            }
            KernelVfsBacking::TmpSpecial { fs, ino } => {
                if !fs.pin(*ino) {
                    return Err(LINUX_ENOENT);
                }
                KernelVfsBacking::TmpSpecial { fs, ino: *ino }
            }
            KernelVfsBacking::OPathOnly { mount_id, node_id, meta } => {
                if flags & linux_abi::O_PATH != 0 {
                    if let Some((tmp_kind, _)) = match_tmp_mount(&self.path) {
                        tmp_kind.fs().pin(*node_id);
                    }
                    KernelVfsBacking::OPathOnly {
                        mount_id: *mount_id,
                        node_id: *node_id,
                        meta: *meta,
                    }
                } else {
                    return Err(LINUX_EACCES);
                }
            }
            KernelVfsBacking::EarlyFile { slice } => {
                if wants_write {
                    return Err(check_errno_rofs());
                }
                KernelVfsBacking::EarlyFile { slice }
            }
            KernelVfsBacking::EarlyDir { abs_path } => {
                if wants_write {
                    return Err(check_errno_isdir());
                }
                KernelVfsBacking::EarlyDir { abs_path: abs_path.clone() }
            }
            KernelVfsBacking::VirtualRootDir => KernelVfsBacking::VirtualRootDir,
        };
        Ok(Self::new(
            self.mount_id,
            self.node_id,
            self.kind,
            self.path.clone(),
            self.len(),
            !wants_write,
            backing,
            status,
        ))
    }
}
