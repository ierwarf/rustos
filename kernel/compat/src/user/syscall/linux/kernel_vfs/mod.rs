//! Ring 0 POSIX Virtual File System (`/`, `/tmp`, `/dev/shm`, `/run`,
//! `early_system`, `/proc`, and `/sys`).
//!
//! Persistent FAT32 `/partitions/*` and `/dev` nodes (outside `/dev/shm`) route
//! explicitly to `vfsd` so driver domains and block isolation stay in Ring 3.

pub mod early_image;
pub mod inotify;
pub mod lock_range;
mod dir_cursor;
pub mod locks;
pub mod tmpfs;
pub mod types;
pub mod virtual_fs;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use crate::user::handles::LibraryBinding;
use kernel_object::api::handle::{FileHandleRights, HandleRights};
use kernel_ps::api::{
    KernelHandle, KernelVfsHandle, KernelVfsObject, MemfdHandle, RemoteVfsHandleKind,
};
use rustos_user_abi::desktop_session::{DESKTOP_SESSION_GID, DESKTOP_SESSION_UID};
use rustos_user_abi::procfs::{self as abi_procfs, ProcKernelNode};
use rustos_user_abi::syscall::{
    VfsFileIdentityWire, VFS_EARLY_SYSTEM_VOLUME_ID, VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
};
use spin::{Mutex, Once};

use super::service_ops::proc_identity;
use super::{
    linux_abi, multitask, LINUX_EACCES, LINUX_EBADF, LINUX_EINVAL, LINUX_EMFILE, LINUX_ENOENT,
    LINUX_EOVERFLOW, LINUX_EPERM,
};
use dir_cursor::{TmpDirCursor, TmpDirCursorGuard};
use tmpfs::{
    TmpFs, TmpOpenTarget, DEV_SHM_MAX_INODES, DEV_SHM_QUOTA_BYTES, RUN_MAX_INODES,
    RUN_QUOTA_BYTES, TMP_MAX_INODES, TMP_QUOTA_BYTES,
};
use types::{
    check_errno_exist, check_errno_isdir, check_errno_loop, check_errno_notdir, check_errno_rofs,
    check_errno_xdev, dirent64_record_len, path_inode, split_parent, write_dirent64_record,
    VfsDirEntry, VfsIdentity, VfsMeta, VfsNodeKind, VfsStatFs, VfsTimestamp, LINUX_ENAMETOOLONG,
    LINUX_ENODEV, LINUX_EOPNOTSUPP, MAX_SYMLINKS, MOUNT_DEV_SHM, MOUNT_PROC,
    MOUNT_ROOT, MOUNT_RUN, MOUNT_SYS, MOUNT_TMP, NAME_MAX_BYTES, PATH_MAX_BYTES, R_OK, W_OK, X_OK,
};
use virtual_fs::VirtualProcNode;

pub const AT_FDCWD: i64 = -100;
pub(super) const TMPFS_GETDENTS_MAX_BYTES: usize = 16 * 1024;

static NEXT_KVFS_TOKEN: AtomicU64 = AtomicU64::new(1);

struct Mounts {
    tmp: TmpFs,
    dev_shm: TmpFs,
    run: TmpFs,
}

static MOUNTS: Once<Mounts> = Once::new();

fn mounts() -> &'static Mounts {
    MOUNTS.call_once(|| {
        let run = TmpFs::new(MOUNT_RUN, "/run", RUN_QUOTA_BYTES, RUN_MAX_INODES, 0o755);
        run.seed_boot_dir("user", 0o755, 0, 0);
        let session_dir = format!("user/{DESKTOP_SESSION_UID}");
        run.seed_boot_dir(
            &session_dir,
            0o700,
            DESKTOP_SESSION_UID,
            DESKTOP_SESSION_GID,
        );
        Mounts {
            tmp: TmpFs::new(MOUNT_TMP, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o1777),
            dev_shm: TmpFs::new(
                MOUNT_DEV_SHM,
                "/dev/shm",
                DEV_SHM_QUOTA_BYTES,
                DEV_SHM_MAX_INODES,
                0o1777,
            ),
            run,
        }
    })
}

fn alloc_token() -> u64 {
    NEXT_KVFS_TOKEN.fetch_add(1, Ordering::Relaxed)
}

pub fn current_cwd() -> String {
    multitask::with_current_user_process_state(|_, _, state| String::from(state.cwd()))
        .unwrap_or_else(|| String::from("/"))
}

pub fn set_current_cwd(path: String) -> bool {
    multitask::with_current_user_process_state_mut(|_, _, state| {
        state.set_cwd(path);
    })
    .is_some()
}

pub fn make_absolute_path_with_cwd(raw: &str) -> Result<String, i64> {
    if raw.starts_with('/') {
        types::normalize_lexical("/", raw)
    } else {
        let cwd = current_cwd();
        types::normalize_lexical(&cwd, raw)
    }
}

#[derive(Debug)]
pub enum KernelVfsBacking {
    TmpFile { fs: &'static TmpFs, ino: u64 },
    TmpDir { fs: &'static TmpFs, ino: u64 },
    TmpSpecial { fs: &'static TmpFs, ino: u64 },
    EarlyFile { slice: &'static [u8] },
    EarlyDir { abs_path: String },
    VirtualRootDir,
    VirtualProcFile { bytes: Vec<u8> },
    VirtualProcDir { entries: Vec<VfsDirEntry> },
    VirtualSysFile { bytes: Vec<u8> },
    VirtualSysDir { entries: Vec<VfsDirEntry> },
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
    cursor: Mutex<u64>,
    tmp_dir_cursor: TmpDirCursor,
    status_flags: AtomicU32,
    library_binding: Mutex<LibraryBinding>,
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
            KernelVfsBacking::VirtualProcFile { bytes }
            | KernelVfsBacking::VirtualSysFile { bytes } => bytes.len() as u64,
            _ => self.initial_len,
        }
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

struct Dirent64Encoder<'a> {
    dst: &'a mut [u8],
    used: usize,
    next: u64,
}

impl<'a> Dirent64Encoder<'a> {
    fn new(dst: &'a mut [u8], start: u64) -> Self {
        Self { dst, used: 0, next: start }
    }

    fn emit_dots(&mut self, dir_ino: u64) -> Result<bool, i64> {
        if self.next == 0 && !self.emit(dir_ino, VfsNodeKind::Directory, b".", 1)? {
            return Ok(false);
        }
        if self.next == 1 && !self.emit(dir_ino, VfsNodeKind::Directory, b"..", 2)? {
            return Ok(false);
        }
        Ok(true)
    }

    fn emit(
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

    fn finish(self) -> (usize, u64) {
        (self.used, self.next)
    }
}

impl KernelVfsDescription {
    #[allow(clippy::too_many_arguments)]
    fn new(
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
            cursor: Mutex::new(0),
            tmp_dir_cursor: TmpDirCursor::new(),
            status_flags: AtomicU32::new(status),
            library_binding: Mutex::new(LibraryBinding::Unknown),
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
        self.status_flags.load(Ordering::Acquire)
    }

    pub fn set_status_flags(&self, flags: u32) {
        const SETFL_MASK: u32 =
            (linux_abi::O_APPEND | linux_abi::O_NONBLOCK) as u32;
        self.status_flags
            .store(flags & SETFL_MASK, Ordering::Release);
    }

    pub fn cursor(&self) -> u64 {
        *self.cursor.lock()
    }

    pub fn set_cursor(&self, next: u64) -> Result<(), i64> {
        let _gate = self.lock_tmp_dir_cursor()?;
        *self.cursor.lock() = next;
        Ok(())
    }

    pub(super) fn is_tmpfs_directory(&self) -> bool {
        matches!(self.backing, KernelVfsBacking::TmpDir { .. })
    }

    /// Serializes the shared open-description cursor with seek and copy-out.
    /// The holder may fault/populate output pages, so contenders yield and
    /// neither the tmpfs namespace lock nor the cursor spinlock spans copy-out.
    fn lock_tmp_dir_cursor(&self) -> Result<Option<TmpDirCursorGuard<'_>>, i64> {
        self.is_tmpfs_directory().then(|| self.tmp_dir_cursor.lock()).transpose()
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
            KernelVfsBacking::VirtualProcFile { bytes } => Ok(VfsMeta {
                ino: self.node_id,
                kind: VfsNodeKind::Regular,
                mode: 0o444,
                nlink: 1,
                uid: 0,
                gid: 0,
                size: bytes.len() as u64,
                blksize: 4096,
                blocks: 0,
                rdev: 0,
                atime: VfsTimestamp::now(),
                mtime: VfsTimestamp::now(),
                ctime: VfsTimestamp::now(),
                dev_major: 0,
                dev_minor: MOUNT_PROC as u32,
            }),
            KernelVfsBacking::VirtualProcDir { .. } => Ok(VfsMeta {
                ino: self.node_id,
                kind: VfsNodeKind::Directory,
                mode: 0o555,
                nlink: 2,
                uid: 0,
                gid: 0,
                size: 0,
                blksize: 4096,
                blocks: 0,
                rdev: 0,
                atime: VfsTimestamp::now(),
                mtime: VfsTimestamp::now(),
                ctime: VfsTimestamp::now(),
                dev_major: 0,
                dev_minor: MOUNT_PROC as u32,
            }),
            KernelVfsBacking::VirtualSysFile { bytes } => Ok(VfsMeta {
                ino: self.node_id,
                kind: VfsNodeKind::Regular,
                mode: 0o444,
                nlink: 1,
                uid: 0,
                gid: 0,
                size: bytes.len() as u64,
                blksize: 4096,
                blocks: 0,
                rdev: 0,
                atime: VfsTimestamp::now(),
                mtime: VfsTimestamp::now(),
                ctime: VfsTimestamp::now(),
                dev_major: 0,
                dev_minor: MOUNT_SYS as u32,
            }),
            KernelVfsBacking::VirtualSysDir { .. } => Ok(VfsMeta {
                ino: self.node_id,
                kind: VfsNodeKind::Directory,
                mode: 0o555,
                nlink: 2,
                uid: 0,
                gid: 0,
                size: 0,
                blksize: 4096,
                blocks: 0,
                rdev: 0,
                atime: VfsTimestamp::now(),
                mtime: VfsTimestamp::now(),
                ctime: VfsTimestamp::now(),
                dev_major: 0,
                dev_minor: MOUNT_SYS as u32,
            }),
            KernelVfsBacking::OPathOnly { meta, .. } => Ok(*meta),
        }
    }

    pub fn read(&self, dest: &mut [u8]) -> Result<usize, i64> {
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
            KernelVfsBacking::VirtualProcFile { bytes }
            | KernelVfsBacking::VirtualSysFile { bytes } => {
                let off = usize::try_from(offset).unwrap_or(usize::MAX);
                if off >= bytes.len() || dest.is_empty() {
                    return Ok(0);
                }
                let n = dest.len().min(bytes.len() - off);
                dest[..n].copy_from_slice(&bytes[off..off + n]);
                Ok(n)
            }
            KernelVfsBacking::TmpDir { .. }
            | KernelVfsBacking::EarlyDir { .. }
            | KernelVfsBacking::VirtualRootDir
            | KernelVfsBacking::VirtualProcDir { .. }
            | KernelVfsBacking::VirtualSysDir { .. } => Err(check_errno_isdir()),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            KernelVfsBacking::TmpSpecial { .. } => Err(LINUX_EINVAL),
        }
    }

    pub fn write(&self, src: &[u8]) -> Result<usize, i64> {
        let mut cursor = self.cursor.lock();
        let append = (self.status_flags() & (linux_abi::O_APPEND as u32)) != 0;
        let offset = match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } if append => {
                fs.stat_ino(*ino)?.size
            }
            _ => *cursor,
        };
        let n = self.write_at_inner(offset, src)?;
        *cursor = offset.saturating_add(n as u64);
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
            | KernelVfsBacking::VirtualRootDir
            | KernelVfsBacking::VirtualProcDir { .. }
            | KernelVfsBacking::VirtualSysDir { .. } => Err(check_errno_isdir()),
            KernelVfsBacking::EarlyFile { .. }
            | KernelVfsBacking::VirtualProcFile { .. }
            | KernelVfsBacking::VirtualSysFile { .. } => Err(LINUX_EACCES),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            KernelVfsBacking::TmpSpecial { .. } => Err(LINUX_EINVAL),
        }
    }

    pub fn lseek(&self, offset: i64, whence: u64) -> Result<u64, i64> {
        if matches!(self.backing, KernelVfsBacking::OPathOnly { .. }) {
            return Err(LINUX_EBADF);
        }
        let _gate = self.lock_tmp_dir_cursor()?;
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
            KernelVfsBacking::VirtualProcDir { entries }
            | KernelVfsBacking::VirtualSysDir { entries } => {
                Self::encode_dirent64_slice(self.node_id, &self.cursor, entries, dst)
            }
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(check_errno_notdir()),
        }
    }

    /// Renders from the live tmpfs cookie, then commits after a successful copy.
    /// The namespace lock is released before invoking `copy_out`.
    pub(super) fn tmpfs_getdents64_with(
        &self,
        stage: &mut [u8],
        copy_out: impl FnOnce(&[u8]) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        let KernelVfsBacking::TmpDir { fs, ino } = &self.backing else {
            return Err(check_errno_notdir());
        };
        let _gate = self.lock_tmp_dir_cursor()?;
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
        cursor_lock: &Mutex<u64>,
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
            | KernelVfsBacking::VirtualRootDir
            | KernelVfsBacking::VirtualProcDir { .. }
            | KernelVfsBacking::VirtualSysDir { .. } => Err(check_errno_isdir()),
            KernelVfsBacking::OPathOnly { .. } => Err(LINUX_EBADF),
            _ => Err(LINUX_EINVAL),
        }
    }

    pub fn fallocate(&self, offset: u64, len: u64, keep_size: bool) -> Result<(), i64> {
        match &self.backing {
            KernelVfsBacking::TmpFile { fs, ino } => fs.fallocate(*ino, offset, len, keep_size),
            KernelVfsBacking::TmpDir { .. }
            | KernelVfsBacking::EarlyDir { .. }
            | KernelVfsBacking::VirtualRootDir
            | KernelVfsBacking::VirtualProcDir { .. }
            | KernelVfsBacking::VirtualSysDir { .. } => Err(check_errno_isdir()),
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
            KernelVfsBacking::VirtualProcFile { bytes } => {
                if wants_write {
                    return Err(LINUX_EACCES);
                }
                KernelVfsBacking::VirtualProcFile { bytes: bytes.clone() }
            }
            KernelVfsBacking::VirtualProcDir { entries } => {
                if wants_write {
                    return Err(check_errno_isdir());
                }
                KernelVfsBacking::VirtualProcDir { entries: entries.clone() }
            }
            KernelVfsBacking::VirtualSysFile { bytes } => {
                if wants_write {
                    return Err(LINUX_EACCES);
                }
                KernelVfsBacking::VirtualSysFile { bytes: bytes.clone() }
            }
            KernelVfsBacking::VirtualSysDir { entries } => {
                if wants_write {
                    return Err(check_errno_isdir());
                }
                KernelVfsBacking::VirtualSysDir { entries: entries.clone() }
            }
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

pub fn install_reopened(desc: KernelVfsDescription, open_flags: u64) -> Result<u64, i64> {
    install_kvfs_handle(desc, open_flags, file_rights_for_open(open_flags))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TmpMountKind {
    Tmp,
    DevShm,
    Run,
}

impl TmpMountKind {
    fn fs(self) -> &'static TmpFs {
        let m = mounts();
        match self {
            Self::Tmp => &m.tmp,
            Self::DevShm => &m.dev_shm,
            Self::Run => &m.run,
        }
    }
}

/// Kernel-held tmpfs mounts. The mount point is data here, so routing never
/// compares a path against a device-namespace literal.
const TMP_MOUNTS: [(&str, TmpMountKind); 3] = [
    ("/tmp", TmpMountKind::Tmp),
    ("/dev/shm", TmpMountKind::DevShm),
    ("/run", TmpMountKind::Run),
];

/// Part of `abs` below `root`: `Some("")` for the root itself. A sibling that
/// merely shares a textual prefix (`/tmpfoo`) is not below `/tmp`.
fn below_root<'a>(abs: &'a str, root: &str) -> Option<&'a str> {
    let rest = abs.strip_prefix(root)?;
    if rest.is_empty() {
        Some("")
    } else {
        rest.strip_prefix('/')
    }
}

fn match_tmp_mount<'a>(abs: &'a str) -> Option<(TmpMountKind, &'a str)> {
    TMP_MOUNTS.iter().find_map(|(root, kind)| below_root(abs, root).map(|rest| (*kind, rest)))
}

fn is_tmp_mount_point(abs: &str) -> bool {
    TMP_MOUNTS.iter().any(|(root, _)| *root == abs)
}

/// Returns `true` when `abs` is a strict ancestor of a kernel-held tmpfs
/// mount (currently `"/dev"` for `"/dev/shm"`), so segment-by-segment route
/// resolution looks past `abs` instead of handing off to `vfsd` on the first
/// component.
fn is_tmp_mount_ancestor(abs: &str) -> bool {
    TMP_MOUNTS
        .iter()
        .any(|(root, _)| root.strip_prefix(abs).is_some_and(|rest| rest.starts_with('/')))
}

/// Roots whose namespace belongs to vfsd. A kernel-held tmpfs mount below one
/// of them (`/dev/shm`) is claimed first; virtual device nodes such as
/// `/dev/null` and `/dev/urandom` remain owned by vfsd so absolute and
/// relative lookups never split across two owners.
const VFSD_ROOTS: [&str; 4] = [
    "/dev",
    // Device-identity sysfs (`/sys/dev/char/<maj>:<min>/...`, `/sys/bus/*`) is
    // vfsd policy fed by kernel facts; the kernel serves only the CPU tree.
    "/sys/dev",
    "/sys/bus",
    // The partition/drive-letter namespace (`/partitions/C`, `/partitions/D`, ...)
    // belongs to vfsd.
    rustos_user_abi::platform::layout::DRIVES_ROOT,
];

fn is_remote_namespace_path(abs: &str) -> bool {
    if match_tmp_mount(abs).is_some() {
        return false;
    }
    VFSD_ROOTS.iter().any(|root| below_root(abs, root).is_some())
}

fn join_stack(parts: &[String]) -> String {
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut s = String::new();
        for p in parts {
            s.push('/');
            s.push_str(p);
        }
        s
    }
}

pub enum PathRoute {
    Local {
        canonical: String,
        trailing_slash: bool,
    },
    Remote {
        canonical: String,
    },
}

fn resolve_dirfd_base(dirfd: i64) -> Result<String, i64> {
    if dirfd == AT_FDCWD {
        return Ok(current_cwd());
    }
    let handle = multitask::with_current_user_process_state(|_, _, state| {
        state
            .handles()
            .get_entry(dirfd as u64)
            .map(|entry| entry.handle().clone())
    })
    .flatten()
    .ok_or(LINUX_EBADF)?;
    match handle {
        KernelHandle::KernelVfs(kv) => {
            if kv.kind() != RemoteVfsHandleKind::Directory {
                return Err(check_errno_notdir());
            }
            Ok(String::from(kv.path()))
        }
        KernelHandle::RemoteVfs(rv) => {
            if rv.kind() != RemoteVfsHandleKind::Directory {
                return Err(check_errno_notdir());
            }
            Ok(String::from(rv.path()))
        }
        KernelHandle::Memfd(memfd) => {
            let Some(info) = memfd.proc_snapshot() else {
                return Err(check_errno_notdir());
            };
            if !info.directory {
                return Err(check_errno_notdir());
            }
            Ok(info.link)
        }
        _ => Err(check_errno_notdir()),
    }
}

#[inline]
fn push_path_segment(resolved: &mut String, seg: &str) -> Result<(), i64> {
    if seg == "." || seg.is_empty() {
        return Ok(());
    }
    if seg == ".." {
        if let Some(slash) = resolved.rfind('/') {
            resolved.truncate(slash);
        }
        return Ok(());
    }
    if seg.len() > NAME_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    resolved.push('/');
    resolved.push_str(seg);
    Ok(())
}

#[inline]
fn canonical_view(resolved: &str) -> &str {
    if resolved.is_empty() { "/" } else { resolved }
}

fn check_symlink_at(cand: &str, caller_pid_cache: &mut Option<u64>) -> Result<Option<String>, i64> {
    if let Some((kind, rel)) = match_tmp_mount(cand) {
        if !rel.is_empty() {
            return lookup_tmp_symlink(kind.fs(), rel);
        }
        return Ok(None);
    }
    if cand == "/proc" || cand.starts_with("/proc/") {
        let caller_pid = *caller_pid_cache
            .get_or_insert_with(|| multitask::current_user_process_id().unwrap_or(1));
        if let Some(pnode) = virtual_fs::lookup_proc(cand, caller_pid) {
            if matches!(
                pnode,
                VirtualProcNode::SelfLink | VirtualProcNode::ExeLink(_)
            ) {
                return Ok(virtual_fs::proc_readlink(pnode, caller_pid).ok());
            }
        }
    }
    Ok(None)
}

/// Resolves `(dirfd, raw_path)` with full symlink traversal across Ring 0 mounts
/// (`/tmp`, `/dev/shm`, `/run`, `/proc`). If resolution crosses into `/partitions*` or a
/// non-emulated `/dev/*` node, returns `PathRoute::Remote` with the resolved path.
pub fn resolve_route(
    dirfd: i64,
    raw_path: &str,
    follow_last: bool,
) -> Result<PathRoute, i64> {
    let base_dir = if raw_path.starts_with('/') {
        None
    } else {
        Some(resolve_dirfd_base(dirfd)?)
    };
    resolve_route_with_base(base_dir.as_deref(), raw_path, follow_last, None)
}

fn resolve_route_with_base(
    base_dir: Option<&str>,
    raw_path: &str,
    follow_last: bool,
    caller_pid_hint: Option<u64>,
) -> Result<PathRoute, i64> {
    if raw_path.is_empty() {
        return Err(LINUX_ENOENT);
    }
    if raw_path.len() >= PATH_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    if raw_path.as_bytes().contains(&0) {
        return Err(LINUX_EINVAL);
    }
    let trailing_slash = raw_path.ends_with('/')
        || raw_path.ends_with("/.")
        || raw_path.ends_with("/..")
        || raw_path == "."
        || raw_path == "..";

    let mut resolved = if raw_path.starts_with('/') {
        String::with_capacity(raw_path.len() + 1)
    } else {
        let base_dir = base_dir.unwrap_or("/");
        let mut buf = String::with_capacity(base_dir.len() + raw_path.len() + 2);
        if base_dir != "/" {
            buf.push_str(base_dir);
        }
        buf
    };
    let mut caller_pid_cache: Option<u64> = caller_pid_hint;

    // Fast path: walk borrowed segments directly in `resolved`, switching to
    // the queue only if a symlink is actually encountered.
    let mut rest = raw_path;
    let mut hit_symlink: Option<(String, &str)> = None;
    while !rest.is_empty() {
        let (seg, next_rest) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, ""),
        };
        rest = next_rest;
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(slash) = resolved.rfind('/') {
                resolved.truncate(slash);
            }
            continue;
        }
        if seg.len() > NAME_MAX_BYTES {
            return Err(LINUX_ENAMETOOLONG);
        }
        resolved.push('/');
        resolved.push_str(seg);

        let is_last = rest.trim_matches('/').is_empty();
        if is_remote_namespace_path(&resolved) && !is_tmp_mount_ancestor(&resolved) {
            if !rest.split('/').any(|s| s == "..") {
                for rem in rest.split('/') {
                    push_path_segment(&mut resolved, rem)?;
                }
                return Ok(PathRoute::Remote { canonical: resolved });
            }
            for rem in rest.split('/') {
                push_path_segment(&mut resolved, rem)?;
            }
            if resolved.is_empty() {
                resolved.push('/');
            }
            if is_remote_namespace_path(&resolved) {
                return Ok(PathRoute::Remote { canonical: resolved });
            }
            // A `..` segment normalized back out of the remote namespace (for
            // example `/dev/dri/../shm/foo` or `/partitions/C/../../tmp/foo`).
            // Re-walk the canonical path so single ownership and local symlinks
            // apply. `resolved` contains no `..` segments, so this recurses at
            // most once.
            return match resolve_route_with_base(
                None,
                &resolved,
                follow_last || trailing_slash,
                caller_pid_cache,
            )? {
                PathRoute::Local { canonical, .. } => Ok(PathRoute::Local {
                    canonical,
                    trailing_slash,
                }),
                remote => Ok(remote),
            };
        }
        let should_follow = !is_last || follow_last || trailing_slash;
        if should_follow && let Some(target) = check_symlink_at(&resolved, &mut caller_pid_cache)? {
            hit_symlink = Some((target, rest));
            break;
        }
    }

    if let Some((first_target, remaining_raw)) = hit_symlink {
        let mut cur_parts: Vec<String> = resolved
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mut queue: VecDeque<String> = remaining_raw
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let mut symlinks = 1_usize;
        if first_target.starts_with('/') {
            cur_parts.clear();
        } else {
            cur_parts.pop();
        }
        let new_segs: Vec<String> = first_target
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        for s in new_segs.into_iter().rev() {
            queue.push_front(s);
        }

        while let Some(seg) = queue.pop_front() {
            if seg == "." {
                continue;
            }
            if seg == ".." {
                cur_parts.pop();
                continue;
            }
            if seg.len() > NAME_MAX_BYTES {
                return Err(LINUX_ENAMETOOLONG);
            }
            cur_parts.push(seg);
            let is_last = queue.is_empty();
            let cand = join_stack(&cur_parts);

            if is_remote_namespace_path(&cand) && !is_tmp_mount_ancestor(&cand) {
                for rem in queue.drain(..) {
                    if rem == "." || rem.is_empty() {
                        continue;
                    }
                    if rem == ".." {
                        cur_parts.pop();
                    } else {
                        if rem.len() > NAME_MAX_BYTES {
                            return Err(LINUX_ENAMETOOLONG);
                        }
                        cur_parts.push(rem);
                    }
                }
                let canonical = join_stack(&cur_parts);
                if is_remote_namespace_path(&canonical) {
                    return Ok(PathRoute::Remote { canonical });
                }
                // `..` escaped back out of the remote subtree (e.g. a symlink
                // target like `/dev/dri/../shm/link`). Re-walk the normalized
                // segments so local ownership and symlinks apply.
                for s in cur_parts.drain(..).rev() {
                    queue.push_front(s);
                }
                continue;
            }

            let should_follow = !is_last || follow_last || trailing_slash;
            if should_follow && let Some(target) = check_symlink_at(&cand, &mut caller_pid_cache)? {
                symlinks += 1;
                if symlinks > MAX_SYMLINKS {
                    return Err(check_errno_loop());
                }
                if target.starts_with('/') {
                    cur_parts.clear();
                } else {
                    cur_parts.pop();
                }
                let new_segs: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                for s in new_segs.into_iter().rev() {
                    queue.push_front(s);
                }
            }
        }
        resolved = join_stack(&cur_parts);
    } else if resolved.is_empty() {
        resolved.push('/');
    }

    let _ = canonical_view(&resolved);
    if resolved.len() >= PATH_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    if is_remote_namespace_path(&resolved) {
        return Ok(PathRoute::Remote { canonical: resolved });
    }
    Ok(PathRoute::Local {
        canonical: resolved,
        trailing_slash,
    })
}

fn lookup_tmp_ino(fs: &TmpFs, rel: &str) -> Result<Option<(u64, VfsMeta)>, i64> {
    if rel.is_empty() {
        return Ok(Some((fs.root_ino(), fs.stat_ino(fs.root_ino())?)));
    }
    let mut cur = fs.root_ino();
    let mut segs = rel.split('/').filter(|s| !s.is_empty()).peekable();
    while let Some(seg) = segs.next() {
        let Some(hit) = fs.lookup_child(cur, seg)? else {
            return Ok(None);
        };
        let is_last = segs.peek().is_none();
        if !is_last && hit.meta.kind != VfsNodeKind::Directory {
            return Err(check_errno_notdir());
        }
        cur = hit.ino;
        if is_last {
            return Ok(Some((hit.ino, hit.meta)));
        }
    }
    Ok(None)
}

fn lookup_tmp_symlink(fs: &TmpFs, rel: &str) -> Result<Option<String>, i64> {
    let Some((_, meta)) = lookup_tmp_ino(fs, rel)? else {
        return Ok(None);
    };
    if meta.kind == VfsNodeKind::Symlink {
        Ok(Some(fs.read_symlink(meta.ino)?))
    } else {
        Ok(None)
    }
}

fn install_kvfs_handle(desc: KernelVfsDescription, open_flags: u64, rights: HandleRights) -> Result<u64, i64> {
    let handle = KernelHandle::KernelVfs(KernelVfsHandle(Arc::new(desc)));
    multitask::with_current_user_process_state_mut(|_, _, state| {
        state
            .handles_mut()
            .install_with_open_flags_and_rights(handle, open_flags, rights)
            .ok_or(LINUX_EMFILE)
    })
    .unwrap_or(Err(LINUX_EBADF))
}

fn file_rights_for_open(flags: u64) -> HandleRights {
    if flags & linux_abi::O_PATH != 0 {
        return HandleRights::File(FileHandleRights::TRANSFER);
    }
    let mut r = FileHandleRights::TRANSFER;
    match flags & linux_abi::O_ACCMODE {
        linux_abi::O_RDONLY => r = r.union(FileHandleRights::READ),
        linux_abi::O_WRONLY => r = r.union(FileHandleRights::WRITE),
        linux_abi::O_RDWR => r = r.union(FileHandleRights::READ).union(FileHandleRights::WRITE),
        _ => r = r.union(FileHandleRights::READ),
    }
    HandleRights::File(r)
}

fn is_rofs_virtual_mount(abs: &str) -> bool {
    abs == "/"
        || abs == "/proc"
        || abs.starts_with("/proc/")
        || abs == "/sys"
        || abs.starts_with("/sys/")
}

fn is_exclusive_ring0_namespace(abs: &str) -> bool {
    match_tmp_mount(abs).is_some() || is_rofs_virtual_mount(abs)
}

pub enum OpenLocalOutcome {
    OpenedFd(Result<u64, i64>),
    FallbackRemote { canonical: String },
}

pub fn openat(dirfd: i64, raw_path: &str, flags: u64, mode: u32) -> OpenLocalOutcome {
    let o_path = (flags & linux_abi::O_PATH) != 0;
    let o_nofollow = (flags & linux_abi::O_NOFOLLOW) != 0;
    let o_directory = (flags & linux_abi::O_DIRECTORY) != 0;
    let o_tmpfile = (flags & linux_abi::O_TMPFILE) == linux_abi::O_TMPFILE;
    let o_creat = !o_path && !o_tmpfile && (flags & linux_abi::O_CREAT) != 0;
    let o_excl = (flags & linux_abi::O_EXCL) != 0;
    let o_trunc = !o_path && (flags & linux_abi::O_TRUNC) != 0;
    let follow_last = if o_path && o_nofollow {
        false
    } else if o_creat && o_excl {
        false
    } else {
        !o_nofollow
    };

    let route = match resolve_route(dirfd, raw_path, follow_last) {
        Ok(r) => r,
        Err(e) => return OpenLocalOutcome::OpenedFd(Err(e)),
    };
    let (canonical, trailing_slash) = match route {
        PathRoute::Remote { canonical } => return OpenLocalOutcome::FallbackRemote { canonical },
        PathRoute::Local {
            canonical,
            trailing_slash,
        } => (canonical, trailing_slash),
    };

    if !is_exclusive_ring0_namespace(&canonical) {
        if let Some(slice) = match early_image::read_verified_slice(&canonical) {
            Ok(opt) => opt,
            Err(e) => return OpenLocalOutcome::OpenedFd(Err(e)),
        } {
            if o_directory || trailing_slash {
                return OpenLocalOutcome::OpenedFd(Err(check_errno_notdir()));
            }
            if o_creat && o_excl {
                return OpenLocalOutcome::OpenedFd(Err(check_errno_exist()));
            }
            if !o_path && (flags & linux_abi::O_ACCMODE != 0 || o_trunc) {
                return OpenLocalOutcome::OpenedFd(Err(check_errno_rofs()));
            }
            let status = (flags & (linux_abi::O_APPEND | linux_abi::O_NONBLOCK)) as u32;
            return OpenLocalOutcome::OpenedFd(install_kvfs_handle(
                KernelVfsDescription::new(
                    MOUNT_ROOT,
                    path_inode(MOUNT_ROOT, &canonical),
                    RemoteVfsHandleKind::File,
                    canonical,
                    slice.len() as u64,
                    true,
                    KernelVfsBacking::EarlyFile { slice },
                    status,
                ),
                flags,
                file_rights_for_open(flags),
            ));
        }
        if !o_creat && !o_trunc && (o_path || flags & linux_abi::O_ACCMODE == 0) {
            match early_image::has_dir(&canonical) {
                Ok(true) => {
                    let status = (flags & (linux_abi::O_APPEND | linux_abi::O_NONBLOCK)) as u32;
                    return OpenLocalOutcome::OpenedFd(install_kvfs_handle(
                        KernelVfsDescription::new(
                            MOUNT_ROOT,
                            path_inode(MOUNT_ROOT, &canonical),
                            RemoteVfsHandleKind::Directory,
                            canonical.clone(),
                            0,
                            true,
                            KernelVfsBacking::EarlyDir {
                                abs_path: canonical,
                            },
                            status,
                        ),
                        flags,
                        file_rights_for_open(flags),
                    ));
                }
                Ok(false) => {}
                Err(e) => return OpenLocalOutcome::OpenedFd(Err(e)),
            }
        }
        return OpenLocalOutcome::FallbackRemote { canonical };
    }

    OpenLocalOutcome::OpenedFd(open_canonical(
        &canonical,
        trailing_slash,
        flags,
        mode,
        o_path,
        o_nofollow,
        o_directory,
        o_tmpfile,
        o_creat,
        o_excl,
        o_trunc,
    ))
}

#[allow(clippy::too_many_arguments)]
fn open_canonical(
    canonical: &str,
    trailing_slash: bool,
    flags: u64,
    mode: u32,
    o_path: bool,
    o_nofollow: bool,
    o_directory: bool,
    o_tmpfile: bool,
    o_creat: bool,
    o_excl: bool,
    o_trunc: bool,
) -> Result<u64, i64> {
    let ident = VfsIdentity::current();
    let caller_pid = multitask::current_user_process_id().unwrap_or(1);
    let wants_write = !o_path && (flags & linux_abi::O_ACCMODE != 0 || o_trunc);
    let wants_read = !o_path && (flags & linux_abi::O_ACCMODE != linux_abi::O_WRONLY);
    let status = (flags & (linux_abi::O_APPEND | linux_abi::O_NONBLOCK)) as u32;

    if canonical == "/" {
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if wants_write {
            return Err(check_errno_isdir());
        }
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_ROOT,
                path_inode(MOUNT_ROOT, "/"),
                RemoteVfsHandleKind::Directory,
                String::from("/"),
                0,
                true,
                KernelVfsBacking::VirtualRootDir,
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if let Some((tmp_kind, rel)) = match_tmp_mount(canonical) {
        let fs = tmp_kind.fs();
        if o_tmpfile {
            if !wants_write && !o_path {
                return Err(LINUX_EINVAL);
            }
            let (dir_ino, dir_meta) =
                lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            if dir_meta.kind != VfsNodeKind::Directory {
                return Err(check_errno_notdir());
            }
            let (ino, meta) = fs.create_tmpfile(dir_ino, mode, &ident)?;
            return install_kvfs_handle(
                KernelVfsDescription::new(
                    fs.mount_id(),
                    ino,
                    RemoteVfsHandleKind::File,
                    format!("{}/#tmpfile:{}", fs.mount_point(), ino),
                    meta.size,
                    !wants_write,
                    KernelVfsBacking::TmpFile { fs, ino },
                    status,
                ),
                flags,
                file_rights_for_open(flags),
            );
        }

        let mut hit = lookup_tmp_ino(fs, rel)?;
        if hit.is_some() && o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if hit.is_none() && o_creat {
            if trailing_slash {
                return Err(check_errno_isdir());
            }
            let (parent_rel, name) = split_parent(canonical)
                .map(|(p, n)| {
                    let prel = match_tmp_mount(p).map(|(_, r)| r).unwrap_or("");
                    (prel, n)
                })
                .ok_or(LINUX_ENOENT)?;
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            match fs.create_regular(parent_ino, name, mode, &ident, o_excl)? {
                TmpOpenTarget::Ino { ino, meta } => {
                    inotify::emit_dir_event(
                        fs.mount_id(),
                        parent_ino,
                        ino,
                        name,
                        linux_abi::IN_CREATE,
                        false,
                        0,
                    );
                    crate::user::syscall::windows::notify_local_dir_change(canonical, 1, 0x1);
                    hit = Some((ino, meta));
                }
                TmpOpenTarget::Symlink => {
                    return Err(check_errno_loop());
                }
            }
        }

        let (ino, mut meta) = hit.ok_or(LINUX_ENOENT)?;
        if meta.kind == VfsNodeKind::Symlink && !o_path {
            return Err(check_errno_loop());
        }
        if (o_directory || trailing_slash) && meta.kind != VfsNodeKind::Directory {
            return Err(check_errno_notdir());
        }
        if meta.kind == VfsNodeKind::Directory && wants_write {
            return Err(check_errno_isdir());
        }
        if o_path {
            if !fs.pin(ino) {
                return Err(LINUX_ENOENT);
            }
            let kind = if meta.kind == VfsNodeKind::Directory {
                RemoteVfsHandleKind::Directory
            } else {
                RemoteVfsHandleKind::File
            };
            return install_kvfs_handle(
                KernelVfsDescription::new(
                    fs.mount_id(),
                    ino,
                    kind,
                    String::from(canonical),
                    meta.size,
                    true,
                    KernelVfsBacking::OPathOnly {
                        mount_id: fs.mount_id(),
                        node_id: ino,
                        meta,
                    },
                    0,
                ),
                flags,
                file_rights_for_open(flags),
            );
        }
        let req_mask = (if wants_read { R_OK } else { 0 }) | (if wants_write { W_OK } else { 0 });
        if !ident.permits(&meta, req_mask) {
            return Err(LINUX_EACCES);
        }
        if o_trunc && meta.kind == VfsNodeKind::Regular {
            fs.truncate(ino, 0)?;
            meta.size = 0;
        }
        if !fs.pin(ino) {
            return Err(LINUX_ENOENT);
        }
        let (handle_kind, backing) = match meta.kind {
            VfsNodeKind::Directory => (
                RemoteVfsHandleKind::Directory,
                KernelVfsBacking::TmpDir { fs, ino },
            ),
            VfsNodeKind::Regular => (
                RemoteVfsHandleKind::File,
                KernelVfsBacking::TmpFile { fs, ino },
            ),
            _ => (
                RemoteVfsHandleKind::File,
                KernelVfsBacking::TmpSpecial { fs, ino },
            ),
        };
        return install_kvfs_handle(
            KernelVfsDescription::new(
                fs.mount_id(),
                ino,
                handle_kind,
                String::from(canonical),
                meta.size,
                !wants_write,
                backing,
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if canonical == "/sys" || canonical.starts_with("/sys/") {
        let snode = virtual_fs::lookup_sys(canonical).ok_or(LINUX_ENOENT)?;
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if let Some(entries) = virtual_fs::sys_dir_entries(snode) {
            if wants_write {
                return Err(check_errno_isdir());
            }
            return install_kvfs_handle(
                KernelVfsDescription::new(
                    MOUNT_SYS,
                    path_inode(MOUNT_SYS, canonical),
                    RemoteVfsHandleKind::Directory,
                    String::from(canonical),
                    0,
                    true,
                    KernelVfsBacking::VirtualSysDir { entries },
                    status,
                ),
                flags,
                file_rights_for_open(flags),
            );
        }
        if o_directory || trailing_slash {
            return Err(check_errno_notdir());
        }
        if wants_write {
            return Err(LINUX_EACCES);
        }
        let bytes = virtual_fs::sys_file_bytes(snode);
        let len = bytes.len() as u64;
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_SYS,
                path_inode(MOUNT_SYS, canonical),
                RemoteVfsHandleKind::File,
                String::from(canonical),
                len,
                true,
                KernelVfsBacking::VirtualSysFile { bytes },
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if canonical == "/proc" || canonical.starts_with("/proc/") {
        let pnode = virtual_fs::lookup_proc(canonical, caller_pid).ok_or(LINUX_ENOENT)?;
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if let VirtualProcNode::KernelDelegate { node, number, .. } = pnode {
            if node == ProcKernelNode::FdLink && o_nofollow && !o_path {
                return Err(check_errno_loop());
            }
            let aux = abi_procfs::encode_delegate(node, number);
            if let Some(res) = proc_identity::complete_open(aux, flags) {
                return res;
            }
        }
        let meta = virtual_fs::proc_meta(canonical, pnode, caller_pid);
        if meta.kind == VfsNodeKind::Symlink {
            if !o_path {
                return Err(if o_nofollow { check_errno_loop() } else { LINUX_EINVAL });
            }
            return install_kvfs_handle(
                KernelVfsDescription::new(
                    MOUNT_PROC,
                    meta.ino,
                    RemoteVfsHandleKind::File,
                    String::from(canonical),
                    meta.size,
                    true,
                    KernelVfsBacking::OPathOnly {
                        mount_id: MOUNT_PROC,
                        node_id: meta.ino,
                        meta,
                    },
                    0,
                ),
                flags,
                file_rights_for_open(flags),
            );
        }
        if let Some(entries) = virtual_fs::proc_dir_entries(pnode, caller_pid) {
            if wants_write {
                return Err(check_errno_isdir());
            }
            return install_kvfs_handle(
                KernelVfsDescription::new(
                    MOUNT_PROC,
                    meta.ino,
                    RemoteVfsHandleKind::Directory,
                    String::from(canonical),
                    0,
                    true,
                    KernelVfsBacking::VirtualProcDir { entries },
                    status,
                ),
                flags,
                file_rights_for_open(flags),
            );
        }
        if o_directory || trailing_slash {
            return Err(check_errno_notdir());
        }
        if wants_write {
            return Err(LINUX_EACCES);
        }
        let bytes = virtual_fs::proc_virtual_bytes(pnode);
        let len = bytes.len() as u64;
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_PROC,
                meta.ino,
                RemoteVfsHandleKind::File,
                String::from(canonical),
                len,
                true,
                KernelVfsBacking::VirtualProcFile { bytes },
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if let Some(slice) = early_image::read_verified_slice(canonical)? {
        if o_directory || trailing_slash {
            return Err(check_errno_notdir());
        }
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if wants_write {
            return Err(check_errno_rofs());
        }
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_ROOT,
                path_inode(MOUNT_ROOT, canonical),
                RemoteVfsHandleKind::File,
                String::from(canonical),
                slice.len() as u64,
                true,
                KernelVfsBacking::EarlyFile { slice },
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if early_image::has_dir(canonical)? {
        if o_creat && o_excl {
            return Err(check_errno_exist());
        }
        if wants_write {
            return Err(check_errno_isdir());
        }
        return install_kvfs_handle(
            KernelVfsDescription::new(
                MOUNT_ROOT,
                path_inode(MOUNT_ROOT, canonical),
                RemoteVfsHandleKind::Directory,
                String::from(canonical),
                0,
                true,
                KernelVfsBacking::EarlyDir {
                    abs_path: String::from(canonical),
                },
                status,
            ),
            flags,
            file_rights_for_open(flags),
        );
    }

    if o_creat {
        return Err(check_errno_rofs());
    }
    Err(LINUX_ENOENT)
}

pub enum MetaLookupOutcome {
    Local(Result<(VfsMeta, u64), i64>),
    ProcDelegate { aux: u64 },
    Remote { canonical: String },
}

pub fn lookup_meta(dirfd: i64, raw_path: &str, follow_last: bool) -> MetaLookupOutcome {
    let route = match resolve_route(dirfd, raw_path, follow_last) {
        Ok(r) => r,
        Err(e) => return MetaLookupOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return MetaLookupOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    let caller_pid = multitask::current_user_process_id().unwrap_or(1);

    if canonical == "/" {
        return MetaLookupOutcome::Local(Ok((virtual_fs::root_meta(), MOUNT_ROOT)));
    }
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return MetaLookupOutcome::Local((|| {
            let (_, meta) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            Ok((meta, fs.mount_id()))
        })());
    }
    if canonical == "/sys" || canonical.starts_with("/sys/") {
        return MetaLookupOutcome::Local(
            virtual_fs::lookup_sys(&canonical)
                .map(|n| (virtual_fs::sys_meta(&canonical, n), MOUNT_SYS))
                .ok_or(LINUX_ENOENT),
        );
    }
    if canonical == "/proc" || canonical.starts_with("/proc/") {
        let Some(pnode) = virtual_fs::lookup_proc(&canonical, caller_pid) else {
            return MetaLookupOutcome::Local(Err(LINUX_ENOENT));
        };
        if let VirtualProcNode::KernelDelegate { node, number, .. } = pnode {
            return MetaLookupOutcome::ProcDelegate {
                aux: abi_procfs::encode_delegate(node, number),
            };
        }
        return MetaLookupOutcome::Local(Ok((
            virtual_fs::proc_meta(&canonical, pnode, caller_pid),
            MOUNT_PROC,
        )));
    }
    match early_image::stat_path(&canonical) {
        Ok(Some(meta)) => MetaLookupOutcome::Local(Ok((meta, MOUNT_ROOT))),
        Ok(None) => MetaLookupOutcome::Remote { canonical },
        Err(e) => MetaLookupOutcome::Local(Err(e)),
    }
}

pub enum ReadlinkOutcome {
    Local(Result<String, i64>),
    Remote { canonical: String },
}

pub fn readlinkat(dirfd: i64, raw_path: &str) -> ReadlinkOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return ReadlinkOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return ReadlinkOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    let caller_pid = multitask::current_user_process_id().unwrap_or(1);

    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return ReadlinkOutcome::Local((|| {
            let (ino, meta) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            if meta.kind != VfsNodeKind::Symlink {
                return Err(LINUX_EINVAL);
            }
            fs.read_symlink(ino)
        })());
    }
    if canonical == "/proc" || canonical.starts_with("/proc/") {
        return ReadlinkOutcome::Local((|| {
            let pnode = virtual_fs::lookup_proc(&canonical, caller_pid).ok_or(LINUX_ENOENT)?;
            virtual_fs::proc_readlink(pnode, caller_pid)
        })());
    }
    if is_rofs_virtual_mount(&canonical) {
        return ReadlinkOutcome::Local(Err(LINUX_EINVAL));
    }
    ReadlinkOutcome::Remote { canonical }
}

pub enum UnitPathOutcome {
    Local(Result<(), i64>),
    Remote { canonical: String },
}

fn access_delegate_result(aux: u64, mode: u64) -> Result<(), i64> {
    let Some(raw) = proc_identity::complete_access(aux, mode) else {
        return Err(LINUX_EACCES);
    };
    super::service_ops::vfs_socket::kernel_vfs_result(raw).map(|_| ())
}

pub fn access(dirfd: i64, raw_path: &str, mode: u32, follow_last: bool) -> UnitPathOutcome {
    match lookup_meta(dirfd, raw_path, follow_last) {
        MetaLookupOutcome::Remote { canonical } => UnitPathOutcome::Remote { canonical },
        MetaLookupOutcome::ProcDelegate { aux } => {
            UnitPathOutcome::Local(access_delegate_result(aux, u64::from(mode)))
        }
        MetaLookupOutcome::Local(res) => UnitPathOutcome::Local((|| {
            let (meta, _) = res?;
            let ident = VfsIdentity::current();
            if ident.permits(&meta, mode & 0o7) {
                Ok(())
            } else {
                Err(LINUX_EACCES)
            }
        })()),
    }
}

pub fn chdir_path(dirfd: i64, raw_path: &str) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, true) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    match lookup_meta(AT_FDCWD, &canonical, true) {
        MetaLookupOutcome::Remote { canonical } => UnitPathOutcome::Remote { canonical },
        MetaLookupOutcome::ProcDelegate { aux } => {
            if let Err(e) = access_delegate_result(aux, u64::from(X_OK)) {
                return UnitPathOutcome::Local(Err(e));
            }
            set_current_cwd(canonical);
            UnitPathOutcome::Local(Ok(()))
        }
        MetaLookupOutcome::Local(res) => UnitPathOutcome::Local((|| {
            let (meta, _) = res?;
            if meta.kind != VfsNodeKind::Directory {
                return Err(check_errno_notdir());
            }
            if !VfsIdentity::current().permits(&meta, X_OK) {
                return Err(LINUX_EACCES);
            }
            set_current_cwd(canonical);
            Ok(())
        })()),
    }
}

pub fn mkdirat(dirfd: i64, raw_path: &str, mode: u32) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if canonical == "/" || is_tmp_mount_point(&canonical) {
        return UnitPathOutcome::Local(Err(check_errno_exist()));
    }
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            let meta = fs.mkdir(parent_ino, name, mode, &VfsIdentity::current())?;
            inotify::emit_dir_event(
                fs.mount_id(),
                parent_ino,
                meta.ino,
                name,
                linux_abi::IN_CREATE,
                true,
                0,
            );
            crate::user::syscall::windows::notify_local_dir_change(&canonical, 1, 0x2);
            Ok(())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local((|| {
        match lookup_meta(AT_FDCWD, &canonical, false) {
            MetaLookupOutcome::Local(Ok(_)) | MetaLookupOutcome::ProcDelegate { .. } => {
                Err(check_errno_exist())
            }
            _ => Err(check_errno_rofs()),
        }
    })())
}

pub fn unlinkat(dirfd: i64, raw_path: &str, removedir: bool) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if canonical == "/" || is_tmp_mount_point(&canonical) {
        return UnitPathOutcome::Local(Err(LINUX_EPERM));
    }
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            let ident = VfsIdentity::current();
            let watched_child = inotify::has_watches()
                .then(|| fs.lookup_child(parent_ino, name).ok().flatten())
                .flatten();
            let res = if removedir {
                fs.rmdir(parent_ino, name, &ident)
            } else {
                fs.unlink(parent_ino, name, &ident)
            };
            if res.is_ok() {
                inotify::emit_dir_event(
                    fs.mount_id(),
                    parent_ino,
                    watched_child.map_or(0, |hit| hit.ino),
                    name,
                    linux_abi::IN_DELETE,
                    removedir,
                    0,
                );
                let filter = if removedir { 0x2 } else { 0x1 };
                crate::user::syscall::windows::notify_local_dir_change(&canonical, 2, filter);
            }
            res
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local((|| {
        match lookup_meta(AT_FDCWD, &canonical, false) {
            MetaLookupOutcome::Local(Err(e)) => Err(e),
            _ => Err(check_errno_rofs()),
        }
    })())
}

pub fn symlinkat(target: &str, newdirfd: i64, raw_linkpath: &str) -> UnitPathOutcome {
    let route = match resolve_route(newdirfd, raw_linkpath, false) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            fs.symlink(parent_ino, name, target, &VfsIdentity::current())?;
            Ok(())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

/// If `raw_path` (resolved relative to `dirfd`) names an entry on a
/// kernel-local tmpfs mount (`/tmp`, `/dev/shm`, `/run`), validates access and
/// `mask` and registers an in-kernel watch tied to `(epoch, remote_id)`.
/// Returns `None` when the path belongs to `vfsd`.
pub fn try_inotify_add_watch(
    epoch: u64,
    remote_id: u64,
    dirfd: i64,
    raw_path: &str,
    mask: u32,
) -> Option<Result<i32, i64>> {
    let follow_last = (mask & linux_abi::IN_DONT_FOLLOW) == 0;
    let route = match resolve_route(dirfd, raw_path, follow_last) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { .. } => return None,
        PathRoute::Local { canonical, .. } => canonical,
    };
    let (tmp_kind, rel) = match_tmp_mount(&canonical)?;
    let fs = tmp_kind.fs();
    let res = (|| {
        let Some((ino, meta)) = lookup_tmp_ino(fs, rel)? else {
            return Err(LINUX_ENOENT);
        };
        let is_dir = meta.kind == VfsNodeKind::Directory;
        if (mask & linux_abi::IN_ONLYDIR) != 0 && !is_dir {
            return Err(check_errno_notdir());
        }
        let ident = VfsIdentity::current();
        if !ident.permits(&meta, R_OK) {
            return Err(LINUX_EACCES);
        }
        inotify::add_watch(epoch, remote_id, fs.mount_id(), ino, is_dir, mask)
    })();
    Some(res)
}

pub struct TmpfsExecSnapshot {
    pub memfd: MemfdHandle,
    pub file_bytes: u64,
    pub mount_id: u64,
    pub canonical: String,
}

/// Resolves `(target_pid, dirfd, raw_path)` against `target_pid`'s cwd and
/// credentials (or stage root `/` and root identity when `target_pid == 0`).
/// Returns `Err(LINUX_EOPNOTSUPP)` when the resolved path is not backed by a
/// Ring 0 kernel tmpfs mount (`/tmp`, `/dev/shm`, `/run`).
pub fn open_tmpfs_exec_snapshot(
    target_pid: u64,
    dirfd: u64,
    raw_path: &str,
    max_bytes: u64,
) -> Result<TmpfsExecSnapshot, i64> {
    use rustos_user_abi::syscall::{
        VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT, VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES,
        VFS_IPC_PATH_CAPACITY,
    };
    const LINUX_ESRCH: i64 = 3;
    if raw_path.is_empty()
        || raw_path.len() > VFS_IPC_PATH_CAPACITY
        || raw_path.as_bytes().contains(&0)
        || max_bytes == 0
        || max_bytes > VFS_EXECUTABLE_SNAPSHOT_MAX_FILE_BYTES
    {
        return Err(LINUX_EINVAL);
    }
    let dirfd_is_root = dirfd == VFS_EXECUTABLE_SNAPSHOT_DIRFD_ROOT;
    let dirfd_is_at_fdcwd = dirfd == (AT_FDCWD as u64) || dirfd == (AT_FDCWD as i32 as u32 as u64);
    let (base_dir, ident, pid_hint) = if target_pid == 0 {
        if !raw_path.starts_with('/') && !dirfd_is_root {
            return Err(LINUX_EINVAL);
        }
        (String::from("/"), VfsIdentity::root(), Some(1))
    } else {
        if !raw_path.starts_with('/') && !dirfd_is_at_fdcwd {
            return Err(LINUX_EINVAL);
        }
        let Some((cwd, ident)) = multitask::with_process_state_by_pid(target_pid, |state| {
            let sec = state.security();
            (
                String::from(state.cwd()),
                VfsIdentity::from_process_state(&sec, state.linux_posix()),
            )
        }) else {
            return Err(LINUX_ESRCH);
        };
        let base = if raw_path.starts_with('/') {
            String::from("/")
        } else {
            cwd
        };
        (base, ident, Some(target_pid))
    };
    let route = resolve_route_with_base(Some(&base_dir), raw_path, true, pid_hint)?;
    let canonical = match route {
        PathRoute::Remote { .. } => return Err(LINUX_EOPNOTSUPP),
        PathRoute::Local { canonical, .. } => canonical,
    };
    let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) else {
        return Err(LINUX_EOPNOTSUPP);
    };
    let fs = tmp_kind.fs();
    let (memfd, file_bytes) = fs.snapshot_exec_memfd(rel, &ident, max_bytes)?;
    Ok(TmpfsExecSnapshot {
        memfd,
        file_bytes,
        mount_id: fs.mount_id(),
        canonical,
    })
}

pub enum MknodOutcome {
    Local(Result<(VfsMeta, String), i64>),
    Remote { canonical: String },
}

pub fn mknodat(dirfd: i64, raw_path: &str, mode: u32) -> MknodOutcome {
    let route = match resolve_route(dirfd, raw_path, false) {
        Ok(r) => r,
        Err(e) => return MknodOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return MknodOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    let kind = match mode & types::S_IFMT {
        0 | types::S_IFREG => VfsNodeKind::Regular,
        types::S_IFIFO => VfsNodeKind::Fifo,
        types::S_IFSOCK => VfsNodeKind::Socket,
        _ => return MknodOutcome::Local(Err(LINUX_EPERM)),
    };
    if let Some((tmp_kind, _)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return MknodOutcome::Local((|| {
            let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
            let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
            let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
            let meta = fs.mknod(parent_ino, name, kind, mode, &VfsIdentity::current())?;
            Ok((meta, canonical))
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return MknodOutcome::Remote { canonical };
    }
    MknodOutcome::Local(Err(check_errno_rofs()))
}

/// Roll back only the exact socket created on a kernel tmpfs. A later mount
/// change, rename or replacement does not authorize a remote unlink.
pub fn rollback_socket_node(path: &str, dev: u64, ino: u64) -> Result<(), i64> {
    const ESTALE: i64 = 116;
    let PathRoute::Local { canonical, .. } = resolve_route(AT_FDCWD, path, false)? else {
        return Err(ESTALE);
    };
    let (tmp_kind, _) = match_tmp_mount(&canonical).ok_or(ESTALE)?;
    let fs = tmp_kind.fs();
    if types::makedev(0, fs.mount_id() as u32) != dev || ino == 0 {
        return Err(ESTALE);
    }
    let (parent_abs, name) = split_parent(&canonical).ok_or(LINUX_ENOENT)?;
    let parent_rel = match_tmp_mount(parent_abs).map(|(_, r)| r).unwrap_or("");
    let (parent_ino, _) = lookup_tmp_ino(fs, parent_rel)?.ok_or(LINUX_ENOENT)?;
    fs.unlink_matching(parent_ino, name, &VfsIdentity::current(), Some(ino))?;
    crate::user::syscall::windows::notify_local_dir_change(&canonical, 2, 0x1);
    Ok(())
}

pub enum RenameOutcome {
    Local(Result<(), i64>),
    Remote { old_abs: String, new_abs: String },
}

pub fn renameat2(
    olddirfd: i64,
    old_raw: &str,
    newdirfd: i64,
    new_raw: &str,
    flags: u32,
) -> RenameOutcome {
    const RENAME_NOREPLACE: u32 = 1;
    const RENAME_EXCHANGE: u32 = 2;
    if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 {
        return RenameOutcome::Local(Err(LINUX_EINVAL));
    }
    let noreplace = (flags & RENAME_NOREPLACE) != 0;
    let exchange = (flags & RENAME_EXCHANGE) != 0;
    if noreplace && exchange {
        return RenameOutcome::Local(Err(LINUX_EINVAL));
    }
    let old_route = match resolve_route(olddirfd, old_raw, false) {
        Ok(r) => r,
        Err(e) => return RenameOutcome::Local(Err(e)),
    };
    let new_route = match resolve_route(newdirfd, new_raw, false) {
        Ok(r) => r,
        Err(e) => return RenameOutcome::Local(Err(e)),
    };
    let (old_abs, new_abs) = match (old_route, new_route) {
        (PathRoute::Remote { canonical: o }, PathRoute::Remote { canonical: n }) => {
            return RenameOutcome::Remote { old_abs: o, new_abs: n };
        }
        (PathRoute::Remote { .. }, PathRoute::Local { .. })
        | (PathRoute::Local { .. }, PathRoute::Remote { .. }) => {
            return RenameOutcome::Local(Err(check_errno_xdev()));
        }
        (PathRoute::Local { canonical: o, .. }, PathRoute::Local { canonical: n, .. }) => (o, n),
    };
    match (match_tmp_mount(&old_abs), match_tmp_mount(&new_abs)) {
        (Some((okind, _)), Some((nkind, _))) => {
            let ofs = okind.fs();
            let nfs = nkind.fs();
            if ofs.mount_id() != nfs.mount_id() {
                return RenameOutcome::Local(Err(check_errno_xdev()));
            }
            RenameOutcome::Local((|| {
                let (op, oname) = split_parent(&old_abs).ok_or(LINUX_EINVAL)?;
                let (np, nname) = split_parent(&new_abs).ok_or(LINUX_EINVAL)?;
                let op_rel = match_tmp_mount(op).map(|(_, r)| r).unwrap_or("");
                let np_rel = match_tmp_mount(np).map(|(_, r)| r).unwrap_or("");
                let (op_ino, _) = lookup_tmp_ino(ofs, op_rel)?.ok_or(LINUX_ENOENT)?;
                let (np_ino, _) = lookup_tmp_ino(ofs, np_rel)?.ok_or(LINUX_ENOENT)?;
                let watched_src = inotify::has_watches()
                    .then(|| ofs.lookup_child(op_ino, oname).ok().flatten())
                    .flatten();
                let res = ofs.rename(
                    op_ino,
                    oname,
                    np_ino,
                    nname,
                    noreplace,
                    exchange,
                    &VfsIdentity::current(),
                );
                if res.is_ok() {
                    if let Some(hit) = watched_src {
                        let is_dir = hit.meta.kind == VfsNodeKind::Directory;
                        let cookie = inotify::next_cookie();
                        inotify::emit_dir_event(
                            ofs.mount_id(),
                            op_ino,
                            hit.ino,
                            oname,
                            linux_abi::IN_MOVED_FROM,
                            is_dir,
                            cookie,
                        );
                        inotify::emit_dir_event(
                            ofs.mount_id(),
                            np_ino,
                            0,
                            nname,
                            linux_abi::IN_MOVED_TO,
                            is_dir,
                            cookie,
                        );
                    }
                    crate::user::syscall::windows::notify_local_dir_change(&old_abs, 4, 0x3);
                    crate::user::syscall::windows::notify_local_dir_change(&new_abs, 5, 0x3);
                }
                res
            })())
        }
        (None, None) if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) => {
            RenameOutcome::Remote {
                old_abs,
                new_abs,
            }
        }
        (Some(_), None) | (None, Some(_))
            if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) =>
        {
            RenameOutcome::Local(Err(check_errno_xdev()))
        }
        _ => RenameOutcome::Local(Err(check_errno_rofs())),
    }
}

pub enum LinkOutcome {
    Local(Result<(), i64>),
    Remote { old_abs: String, new_abs: String },
}

pub fn linkat(
    olddirfd: i64,
    old_raw: &str,
    newdirfd: i64,
    new_raw: &str,
    follow: bool,
) -> LinkOutcome {
    let old_route = match resolve_route(olddirfd, old_raw, follow) {
        Ok(r) => r,
        Err(e) => return LinkOutcome::Local(Err(e)),
    };
    let new_route = match resolve_route(newdirfd, new_raw, false) {
        Ok(r) => r,
        Err(e) => return LinkOutcome::Local(Err(e)),
    };
    let (old_abs, new_abs) = match (old_route, new_route) {
        (PathRoute::Remote { canonical: o }, PathRoute::Remote { canonical: n }) => {
            return LinkOutcome::Remote { old_abs: o, new_abs: n };
        }
        (PathRoute::Remote { .. }, PathRoute::Local { .. })
        | (PathRoute::Local { .. }, PathRoute::Remote { .. }) => {
            return LinkOutcome::Local(Err(check_errno_xdev()));
        }
        (PathRoute::Local { canonical: o, .. }, PathRoute::Local { canonical: n, .. }) => (o, n),
    };
    match (match_tmp_mount(&old_abs), match_tmp_mount(&new_abs)) {
        (Some((okind, orel)), Some((nkind, _))) => {
            let ofs = okind.fs();
            let nfs = nkind.fs();
            if ofs.mount_id() != nfs.mount_id() {
                return LinkOutcome::Local(Err(check_errno_xdev()));
            }
            LinkOutcome::Local((|| {
                let (src_ino, _) = lookup_tmp_ino(ofs, orel)?.ok_or(LINUX_ENOENT)?;
                let (np, nname) = split_parent(&new_abs).ok_or(LINUX_EINVAL)?;
                let np_rel = match_tmp_mount(np).map(|(_, r)| r).unwrap_or("");
                let (np_ino, _) = lookup_tmp_ino(ofs, np_rel)?.ok_or(LINUX_ENOENT)?;
                ofs.link(src_ino, np_ino, nname, &VfsIdentity::current())
            })())
        }
        (None, None) if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) => {
            LinkOutcome::Remote {
                old_abs,
                new_abs,
            }
        }
        (Some(_), None) | (None, Some(_))
            if !is_rofs_virtual_mount(&old_abs) && !is_rofs_virtual_mount(&new_abs) =>
        {
            LinkOutcome::Local(Err(check_errno_xdev()))
        }
        _ => LinkOutcome::Local(Err(check_errno_rofs())),
    }
}

pub fn truncate_path(raw_path: &str, length: u64) -> UnitPathOutcome {
    let route = match resolve_route(AT_FDCWD, raw_path, true) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, meta) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            if meta.kind == VfsNodeKind::Directory {
                return Err(check_errno_isdir());
            }
            if !VfsIdentity::current().permits(&meta, W_OK) {
                return Err(LINUX_EACCES);
            }
            fs.truncate(ino, length)
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub fn chmod_path(dirfd: i64, raw_path: &str, mode: u32, follow: bool) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, follow) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, _) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            fs.chmod(ino, mode, &VfsIdentity::current())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub fn chown_path(
    dirfd: i64,
    raw_path: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    follow: bool,
) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, follow) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, _) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            fs.chown(ino, uid, gid, &VfsIdentity::current())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub fn set_times_path(
    dirfd: i64,
    raw_path: &str,
    atime: Option<VfsTimestamp>,
    mtime: Option<VfsTimestamp>,
    both_now_or_omit: bool,
    follow: bool,
) -> UnitPathOutcome {
    let route = match resolve_route(dirfd, raw_path, follow) {
        Ok(r) => r,
        Err(e) => return UnitPathOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return UnitPathOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        return UnitPathOutcome::Local((|| {
            let (ino, _) = lookup_tmp_ino(fs, rel)?.ok_or(LINUX_ENOENT)?;
            fs.set_times(ino, atime, mtime, both_now_or_omit, &VfsIdentity::current())
        })());
    }
    if !is_rofs_virtual_mount(&canonical) {
        return UnitPathOutcome::Remote { canonical };
    }
    UnitPathOutcome::Local(Err(check_errno_rofs()))
}

pub enum StatfsOutcome {
    Local(Result<VfsStatFs, i64>),
    Remote { canonical: String },
}

pub fn statfs_path(raw_path: &str) -> StatfsOutcome {
    let route = match resolve_route(AT_FDCWD, raw_path, true) {
        Ok(r) => r,
        Err(e) => return StatfsOutcome::Local(Err(e)),
    };
    let canonical = match route {
        PathRoute::Remote { canonical } => return StatfsOutcome::Remote { canonical },
        PathRoute::Local { canonical, .. } => canonical,
    };
    if let Some((tmp_kind, rel)) = match_tmp_mount(&canonical) {
        let fs = tmp_kind.fs();
        if let Err(e) = lookup_tmp_ino(fs, rel).and_then(|o| o.ok_or(LINUX_ENOENT)) {
            return StatfsOutcome::Local(Err(e));
        }
        return StatfsOutcome::Local(Ok(fs.statfs()));
    }
    match lookup_meta(AT_FDCWD, &canonical, true) {
        MetaLookupOutcome::Remote { canonical } => StatfsOutcome::Remote { canonical },
        MetaLookupOutcome::ProcDelegate { .. } => {
            StatfsOutcome::Local(Ok(virtual_fs::statfs_for_mount(MOUNT_PROC)))
        }
        MetaLookupOutcome::Local(res) => StatfsOutcome::Local(res.map(|(_, mid)| {
            virtual_fs::statfs_for_mount(mid)
        })),
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    fn temp_dir_desc() -> (&'static TmpFs, KernelVfsDescription) {
        let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(TmpFs::new(
            MOUNT_TMP, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o777,
        )));
        let ino = fs.root_ino();
        assert!(fs.pin(ino));
        let desc = KernelVfsDescription::new(
            MOUNT_TMP,
            ino,
            RemoteVfsHandleKind::Directory,
            String::from("/tmp"),
            0,
            true,
            KernelVfsBacking::TmpDir { fs, ino },
            0,
        );
        (fs, desc)
    }

    fn dirents(mut buf: &[u8]) -> Vec<(u64, u64, &str)> {
        let mut out = Vec::new();
        while !buf.is_empty() {
            let ino = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            let off = u64::from_le_bytes(buf[8..16].try_into().unwrap());
            let n = u16::from_le_bytes(buf[16..18].try_into().unwrap()) as usize;
            let name = &buf[19..n];
            let end = name.iter().position(|&b| b == 0).unwrap();
            assert!(name[end..].iter().all(|&b| b == 0));
            out.push((ino, off, core::str::from_utf8(&name[..end]).unwrap()));
            buf = &buf[n..];
        }
        out
    }

    #[test]
    fn tmpfs_getdents_16k_lists_256_entries_then_eof() {
        let (fs, desc) = temp_dir_desc();
        for i in 0..256 {
            let name = alloc::format!("entry-{i:03}.bench");
            fs.create_regular(fs.root_ino(), &name, 0o600, &VfsIdentity::root(), true).unwrap();
        }
        let mut stage = alloc::vec![0xaa; 16 * 1024];
        let n = desc.getdents64_into(&mut stage).unwrap();
        assert!(n > 4096);
        let entries = dirents(&stage[..n]);
        assert_eq!(entries.len(), 258);
        assert_eq!((entries[0].2, entries[1].2), (".", ".."));
        for (i, &(_, cookie, name)) in entries[2..].iter().enumerate() {
            assert_eq!(name, alloc::format!("entry-{i:03}.bench"));
            assert_eq!(cookie, (i + 3) as u64);
        }
        assert_eq!(desc.getdents64_into(&mut stage), Ok(0));
        assert_eq!(desc.lseek(0, 0), Ok(0));
        assert_eq!(desc.getdents64_into(&mut stage), Ok(n));
    }

    #[test]
    fn tmpfs_getdents_cookie_survives_delete_and_distinguishes_hardlinks() {
        let (fs, desc) = temp_dir_desc();
        let root = fs.root_ino();
        let who = VfsIdentity::root();
        let TmpOpenTarget::Ino { ino, .. } = fs.create_regular(root, "first", 0o600, &who, true).unwrap() else {
            panic!("regular file is not a symlink");
        };
        fs.link(ino, root, "other", &who).unwrap();
        fs.create_regular(root, "last", 0o600, &who, true).unwrap();
        let mut first_batch = [0; 80];
        assert_eq!(desc.getdents64_into(&mut first_batch), Ok(80));
        let first = dirents(&first_batch);
        assert_eq!(first[2], (ino, 3, "first"));
        fs.unlink(root, "first", &who).unwrap();
        assert_eq!(desc.lseek(first[2].1 as i64, 0), Ok(3));
        let second = desc.getdents64(128).unwrap();
        let entries = dirents(&second);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], (ino, 4, "other"));
        assert_eq!(entries[1].2, "last");
    }

    #[test]
    fn tmpfs_getdents_copy_failure_does_not_advance_shared_cursor() {
        let (fs, desc) = temp_dir_desc();
        fs.create_regular(fs.root_ino(), "entry", 0o600, &VfsIdentity::root(), true).unwrap();
        let mut stage = [0; 24];
        let fail = super::super::LINUX_EFAULT;
        assert_eq!(desc.tmpfs_getdents64_with(&mut stage, |_| Err(fail)), Err(fail));
        assert_eq!(desc.cursor(), 0);
        assert_eq!(desc.getdents64_into(&mut stage), Ok(24));
        assert_eq!(dirents(&stage)[0].2, ".");
        assert_eq!(desc.cursor(), 1);
        assert_eq!(desc.getdents64_into(&mut stage[..23]), Err(LINUX_EINVAL));
        assert_eq!(desc.cursor(), 1);
    }

    #[test]
    fn vfsd_roots_exclude_kernel_mounts_and_nodes_below_them() {
        for local in ["/tmp", "/tmp/a", "/run/user", "/dev/shm", "/dev/shm/x", "/proc/1", "/etc"] {
            assert!(!is_remote_namespace_path(local), "{local} is kernel-held");
        }
        for remote in [
            "/partitions",
            "/partitions/C",
            "/partitions/C/x",
            "/dev",
            "/dev/null",
            "/dev/zero",
            "/dev/full",
            "/dev/random",
            "/dev/urandom",
            "/dev/tty",
            "/dev/null/x",
            "/dev/dri/renderD128",
            "/sys/dev/char/1:3",
            "/sys/bus/pci",
            "/sys/bus",
        ] {
            assert!(is_remote_namespace_path(remote), "{remote} belongs to vfsd");
        }
    }

    #[test]
    fn a_shared_textual_prefix_is_not_below_the_root() {
        for sibling in ["/tmpfoo", "/devx", "/dev/shmx", "/partitionsx", "/sys/devices", "/sys/busy"] {
            assert!(match_tmp_mount(sibling).is_none(), "{sibling}");
        }
        assert!(!is_remote_namespace_path("/devx") && !is_remote_namespace_path("/sys/devices"));
        assert!(is_tmp_mount_ancestor("/dev"));
        assert!(!is_tmp_mount_ancestor("/dev/shm"));
        assert!(!is_tmp_mount_ancestor("/devx"));
        assert!(!is_tmp_mount_ancestor("/sys"));
        assert_eq!(match_tmp_mount("/dev/shm/a/b").map(|(_, rest)| rest), Some("a/b"));
        assert_eq!(match_tmp_mount("/run").map(|(_, rest)| rest), Some(""));
        assert!(is_tmp_mount_point("/dev/shm") && !is_tmp_mount_point("/dev/shm/x"));
    }

    #[test]
    fn dev_shm_has_single_kernel_owner_across_absolute_and_relative_routes() {
        let abs = resolve_route_with_base(None, "/dev/shm/foo", true, Some(1)).unwrap();
        let rel_shm =
            resolve_route_with_base(Some("/dev/shm"), "foo", true, Some(1)).unwrap();
        let rel_dev =
            resolve_route_with_base(Some("/dev"), "shm/foo", true, Some(1)).unwrap();
        let rel_root =
            resolve_route_with_base(Some("/"), "dev/shm/foo", true, Some(1)).unwrap();
        for route in [abs, rel_shm, rel_dev, rel_root] {
            match route {
                PathRoute::Local { canonical, trailing_slash } => {
                    assert_eq!(canonical, "/dev/shm/foo");
                    assert!(!trailing_slash);
                    assert_eq!(
                        match_tmp_mount(&canonical),
                        Some((TmpMountKind::DevShm, "foo"))
                    );
                }
                PathRoute::Remote { canonical } => {
                    panic!("/dev/shm/foo unexpectedly routed to vfsd as {canonical}");
                }
            }
        }

        // `/dev/shm` itself is consistent across all forms.
        for (base, raw, want_slash) in [
            (None, "/dev/shm", false),
            (None, "/dev/shm/", true),
            (None, "/dev/shm/.", true),
            (None, "/dev//shm", false),
            (Some("/dev"), "shm", false),
            (Some("/dev/shm"), ".", true),
            (Some("/dev/shm"), "sub/..", true),
        ] {
            match resolve_route_with_base(base, raw, true, Some(1)).unwrap() {
                PathRoute::Local { canonical, trailing_slash } => {
                    assert_eq!(canonical, "/dev/shm", "base={base:?} raw={raw}");
                    assert_eq!(trailing_slash, want_slash, "base={base:?} raw={raw}");
                    assert_eq!(match_tmp_mount(&canonical), Some((TmpMountKind::DevShm, "")));
                }
                PathRoute::Remote { canonical } => {
                    panic!("base={base:?} raw={raw} unexpectedly routed remote as {canonical}");
                }
            }
        }
    }

    #[test]
    fn dev_shm_parent_traversal_and_non_shm_dev_nodes_route_to_vfsd() {
        for (base, raw, expected) in [
            (None, "/dev", "/dev"),
            (None, "/dev/", "/dev"),
            (None, "/dev/shm/..", "/dev"),
            (Some("/dev/shm"), "..", "/dev"),
            (None, "/dev/shm/../null", "/dev/null"),
            (Some("/dev/shm"), "../null", "/dev/null"),
            (Some("/dev"), "null", "/dev/null"),
            (None, "/dev/null", "/dev/null"),
            (None, "/dev/urandom", "/dev/urandom"),
            (None, "/dev/zero", "/dev/zero"),
            (None, "/dev/full", "/dev/full"),
            (None, "/dev/random", "/dev/random"),
            (None, "/dev/dri/renderD128", "/dev/dri/renderD128"),
            (None, "/dev/shm/../dri/renderD128", "/dev/dri/renderD128"),
            (Some("/dev/shm/sub"), "../../dri/renderD128", "/dev/dri/renderD128"),
            (None, "/dev/tty", "/dev/tty"),
            (None, "/dev/shmx", "/dev/shmx"),
            (None, "/dev/shm/../shmx", "/dev/shmx"),
            (None, "/dev/null/child", "/dev/null/child"),
        ] {
            match resolve_route_with_base(base, raw, true, Some(1)).unwrap() {
                PathRoute::Remote { canonical } => {
                    assert_eq!(canonical, expected, "base={base:?} raw={raw}");
                    assert!(is_remote_namespace_path(&canonical));
                }
                PathRoute::Local { canonical, .. } => {
                    panic!("base={base:?} raw={raw} unexpectedly routed local as {canonical}");
                }
            }
        }
    }

    #[test]
    fn dotdot_escaping_remote_subtree_reenters_single_kernel_owner() {
        for (base, raw, expected_canonical, expected_slash) in [
            (None, "/dev/dri/../shm/foo", "/dev/shm/foo", false),
            (Some("/dev/dri"), "../shm/foo", "/dev/shm/foo", false),
            (None, "/dev/dri/../shm/foo/", "/dev/shm/foo", true),
            (None, "/partitions/C/../../dev/shm/foo", "/dev/shm/foo", false),
            (None, "/partitions/C/../../tmp/bar", "/tmp/bar", false),
            (None, "/dev/./shm/../shm/./foo", "/dev/shm/foo", false),
            (None, "/dev/shm/../..", "/", true),
            (Some("/dev/shm"), "../..", "/", true),
        ] {
            match resolve_route_with_base(base, raw, true, Some(1)).unwrap() {
                PathRoute::Local { canonical, trailing_slash } => {
                    assert_eq!(canonical, expected_canonical, "base={base:?} raw={raw}");
                    assert_eq!(trailing_slash, expected_slash, "base={base:?} raw={raw}");
                }
                PathRoute::Remote { canonical } => {
                    panic!("base={base:?} raw={raw} escaped to remote {canonical}");
                }
            }
        }
    }

    #[test]
    fn dev_shm_symlinks_route_to_their_target_owner() {
        let shm = &mounts().dev_shm;
        let root = shm.root_ino();
        let who = VfsIdentity::root();
        let links = [
            ("__route_test_null_abs", "/dev/null"),
            ("__route_test_null_rel", "../null"),
            ("__route_test_dri", "/dev/dri/renderD128"),
            ("__route_test_fat", "/partitions/C/data"),
            ("__route_test_shm_local", "/dev/shm/target"),
            ("__route_test_shm_rel", "../shm/target"),
            ("__route_test_escape", "/dev/dri/../shm/target"),
        ];
        for (name, target) in links {
            let _ = shm.unlink(root, name, &who);
            shm.symlink(root, name, target, &who).unwrap();
        }
        struct Cleanup<'a> {
            shm: &'a TmpFs,
            root: u64,
            names: [&'static str; 7],
        }
        impl Drop for Cleanup<'_> {
            fn drop(&mut self) {
                let who = VfsIdentity::root();
                for name in self.names {
                    let _ = self.shm.unlink(self.root, name, &who);
                }
            }
        }
        let _cleanup = Cleanup {
            shm,
            root,
            names: links.map(|(n, _)| n),
        };

        for (name, expected) in [
            ("__route_test_null_abs", "/dev/null"),
            ("__route_test_null_rel", "/dev/null"),
            ("__route_test_dri", "/dev/dri/renderD128"),
            ("__route_test_fat", "/partitions/C/data"),
        ] {
            let abs = format!("/dev/shm/{name}");
            match resolve_route_with_base(None, &abs, true, Some(1)).unwrap() {
                PathRoute::Remote { canonical } => assert_eq!(canonical, expected, "{name}"),
                PathRoute::Local { canonical, .. } => {
                    panic!("{name} followed unexpectedly to local {canonical}");
                }
            }
            // With follow_last=false the symlink itself stays in kernel_vfs.
            match resolve_route_with_base(None, &abs, false, Some(1)).unwrap() {
                PathRoute::Local { canonical, .. } => assert_eq!(canonical, abs),
                PathRoute::Remote { canonical } => {
                    panic!("{name} nofollow unexpectedly routed remote {canonical}");
                }
            }
        }

        for name in [
            "__route_test_shm_local",
            "__route_test_shm_rel",
            "__route_test_escape",
        ] {
            let abs = format!("/dev/shm/{name}");
            match resolve_route_with_base(None, &abs, true, Some(1)).unwrap() {
                PathRoute::Local { canonical, .. } => {
                    assert_eq!(canonical, "/dev/shm/target", "{name}");
                }
                PathRoute::Remote { canonical } => {
                    panic!("{name} unexpectedly routed remote {canonical}");
                }
            }
        }
    }
}
