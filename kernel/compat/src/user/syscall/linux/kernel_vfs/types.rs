//! Core types, path normalization, POSIX permission checks, and Linux ABI
//! metadata builders for the Ring 0 kernel VFS.

use alloc::string::String;
use alloc::vec::Vec;
use kernel_ps::api::ProcessSecurityContext;

#[cfg(not(test))]
use super::super::service_ops::process_time::realtime_timespec;
use super::super::{
    linux_abi, multitask, LINUX_EINVAL, LINUX_ENOENT, LINUX_ENOTDIR,
};

pub const LINUX_ENAMETOOLONG: i64 = 36;
pub const LINUX_ENODEV: i64 = 19;

pub const LINUX_EEXIST: i64 = 17;
pub const LINUX_EXDEV: i64 = 18;
pub const LINUX_EISDIR: i64 = 21;
pub const LINUX_EFBIG: i64 = 27;
pub const LINUX_ENOSPC: i64 = 28;
pub const LINUX_EROFS: i64 = 30;
pub const LINUX_EMLINK: i64 = 31;
pub const LINUX_ENOTEMPTY: i64 = 39;
pub const LINUX_ELOOP: i64 = 40;
pub const LINUX_EOPNOTSUPP: i64 = 95;

pub const TMPFS_MAGIC: i64 = 0x0102_1994;
pub const RAMFS_MAGIC: i64 = 0x8584_58f6;
pub const PROC_SUPER_MAGIC: i64 = 0x9fa0;
pub const SYSFS_MAGIC: i64 = 0x6265_6572;

pub const MOUNT_ROOT: u64 = 1;
pub const MOUNT_TMP: u64 = 2;
pub const MOUNT_DEV_SHM: u64 = 3;
pub const MOUNT_RUN: u64 = 4;
pub const MOUNT_PROC: u64 = 5;
pub const MOUNT_SYS: u64 = 6;
pub const MOUNT_DEV: u64 = 7;

pub const S_IFMT: u32 = 0o170_000;
pub const S_IFSOCK: u32 = 0o140_000;
pub const S_IFLNK: u32 = 0o120_000;
pub const S_IFREG: u32 = 0o100_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFCHR: u32 = 0o020_000;
pub const S_IFIFO: u32 = 0o010_000;
pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;
pub const S_ISVTX: u32 = 0o1000;

pub const DT_FIFO: u8 = 1;
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;
pub const DT_SOCK: u8 = 12;

pub const PATH_MAX_BYTES: usize = 4096;
pub const NAME_MAX_BYTES: usize = 255;
pub const MAX_SYMLINKS: usize = 40;

pub const R_OK: u32 = 4;
pub const W_OK: u32 = 2;
pub const X_OK: u32 = 1;

const CAP_CHOWN: u32 = 0;
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;
const CAP_FOWNER: u32 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsNodeKind {
    Regular,
    Directory,
    Symlink,
    Fifo,
    Socket,
    CharDevice,
}

impl VfsNodeKind {
    pub const fn mode_bits(self) -> u32 {
        match self {
            Self::Regular => S_IFREG,
            Self::Directory => S_IFDIR,
            Self::Symlink => S_IFLNK,
            Self::Fifo => S_IFIFO,
            Self::Socket => S_IFSOCK,
            Self::CharDevice => S_IFCHR,
        }
    }

    pub const fn d_type(self) -> u8 {
        match self {
            Self::Regular => DT_REG,
            Self::Directory => DT_DIR,
            Self::Symlink => DT_LNK,
            Self::Fifo => DT_FIFO,
            Self::Socket => DT_SOCK,
            Self::CharDevice => DT_CHR,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfsTimestamp {
    pub sec: i64,
    pub nsec: u32,
}

impl VfsTimestamp {
    #[cfg(not(test))]
    pub fn now() -> Self {
        let rt = realtime_timespec();
        Self {
            sec: rt.tv_sec,
            nsec: u32::try_from(rt.tv_nsec).unwrap_or(0),
        }
    }

    #[cfg(test)]
    pub fn now() -> Self {
        // Host tests have no access to the privileged CMOS wall-clock ports.
        Self::default()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsMeta {
    pub ino: u64,
    pub kind: VfsNodeKind,
    pub mode: u32,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blksize: i64,
    pub blocks: i64,
    pub rdev: u64,
    pub atime: VfsTimestamp,
    pub mtime: VfsTimestamp,
    pub ctime: VfsTimestamp,
    pub dev_major: u32,
    pub dev_minor: u32,
}

impl VfsMeta {
    pub const fn full_mode(&self) -> u32 {
        self.kind.mode_bits() | (self.mode & 0o7777)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsDirEntry {
    pub name: String,
    pub ino: u64,
    pub kind: VfsNodeKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsStatFs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
}

#[derive(Clone, Debug)]
pub struct VfsIdentity {
    pub euid: u32,
    pub egid: u32,
    pub umask: u32,
    pub groups: Vec<u32>,
    pub effective_caps: u64,
}

impl VfsIdentity {
    pub fn root() -> Self {
        Self {
            euid: 0,
            egid: 0,
            umask: 0o022,
            groups: Vec::new(),
            effective_caps: u64::MAX,
        }
    }

    pub fn from_process_state(
        security: &ProcessSecurityContext,
        _posix: &multitask::LinuxPosixPolicy,
    ) -> Self {
        Self {
            euid: security.euid(),
            egid: security.egid(),
            umask: _posix.umask,
            groups: Vec::new(),
            effective_caps: security.capabilities().effective,
        }
    }

    pub fn current() -> Self {
        multitask::with_current_user_process_state(|_, _, state| {
            let sec = state.security();
            Self::from_process_state(&sec, state.linux_posix())
        })
        .unwrap_or_else(Self::root)
    }

    pub fn has_cap(&self, cap: u32) -> bool {
        self.euid == 0 || (self.effective_caps & (1_u64 << cap)) != 0
    }

    pub fn in_group(&self, gid: u32) -> bool {
        self.egid == gid || self.groups.iter().any(|&g| g == gid)
    }

    pub fn permits(&self, meta: &VfsMeta, mask: u32) -> bool {
        if mask == 0 {
            return true;
        }
        let mode = meta.mode;
        if self.euid == 0 || self.has_cap(CAP_DAC_OVERRIDE) {
            if mask & X_OK == 0 {
                return true;
            }
            if meta.kind == VfsNodeKind::Directory || (mode & 0o111) != 0 {
                return true;
            }
        }
        if (mask & W_OK) == 0
            && self.has_cap(CAP_DAC_READ_SEARCH)
            && (meta.kind == VfsNodeKind::Directory || (mask & X_OK) == 0)
        {
            return true;
        }
        let triad = if self.euid == meta.uid {
            (mode >> 6) & 0o7
        } else if self.in_group(meta.gid) {
            (mode >> 3) & 0o7
        } else {
            mode & 0o7
        };
        (triad & mask) == mask
    }

    pub fn sticky_allows(&self, dir: &VfsMeta, child: &VfsMeta) -> bool {
        if (dir.mode & S_ISVTX) == 0 {
            return true;
        }
        self.euid == 0
            || self.has_cap(CAP_FOWNER)
            || self.euid == dir.uid
            || self.euid == child.uid
    }

    pub fn chown_allowed(&self, target: &VfsMeta, new_uid: Option<u32>, new_gid: Option<u32>) -> bool {
        if self.euid == 0 || self.has_cap(CAP_CHOWN) {
            return true;
        }
        if let Some(uid) = new_uid {
            if uid != target.uid {
                return false;
            }
        }
        if let Some(gid) = new_gid {
            if gid != target.gid && !(self.euid == target.uid && self.in_group(gid)) {
                return false;
            }
        }
        true
    }

    pub fn chmod_allowed(&self, target: &VfsMeta) -> bool {
        self.euid == 0 || self.has_cap(CAP_FOWNER) || self.euid == target.uid
    }

    pub fn set_times_allowed(&self, target: &VfsMeta, both_now_or_omit: bool) -> bool {
        if self.euid == 0 || self.has_cap(CAP_FOWNER) || self.euid == target.uid {
            return true;
        }
        both_now_or_omit && self.permits(target, W_OK)
    }

    pub fn hardlink_source_allowed(&self, target: &VfsMeta) -> bool {
        self.euid == 0 || self.has_cap(CAP_FOWNER) || self.euid == target.uid
    }
}

pub const fn makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    (min & 0xff)
        | ((maj & 0xfff) << 8)
        | ((min & !0xff_u64) << 12)
        | ((maj & !0xfff_u64) << 32)
}

pub fn path_inode(mount_id: u64, path: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ mount_id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for &b in path.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Validates and lexically normalizes a POSIX path relative to `base_dir`
/// (`base_dir` must be canonical absolute, e.g. `"/"` or `"/tmp"`).
pub fn normalize_lexical(base_dir: &str, raw: &str) -> Result<String, i64> {
    if raw.is_empty() {
        return Err(LINUX_ENOENT);
    }
    if raw.len() >= PATH_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    if raw.as_bytes().contains(&0) {
        return Err(LINUX_EINVAL);
    }
    let mut parts: Vec<&str> = Vec::new();
    if !raw.starts_with('/') {
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                parts.push(seg);
            }
        }
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        if seg.len() > NAME_MAX_BYTES {
            return Err(LINUX_ENAMETOOLONG);
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok(String::from("/"));
    }
    let mut out = String::new();
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    if out.len() >= PATH_MAX_BYTES {
        return Err(LINUX_ENAMETOOLONG);
    }
    Ok(out)
}

pub fn split_parent(canonical: &str) -> Option<(&str, &str)> {
    if canonical == "/" || !canonical.starts_with('/') {
        return None;
    }
    let slash = canonical.rfind('/')?;
    let name = &canonical[slash + 1..];
    if name.is_empty() {
        return None;
    }
    let parent = if slash == 0 { "/" } else { &canonical[..slash] };
    Some((parent, name))
}

pub fn build_linux_stat(meta: &VfsMeta) -> linux_abi::LinuxStat {
    linux_abi::LinuxStat {
        st_dev: makedev(meta.dev_major, meta.dev_minor),
        st_ino: meta.ino,
        st_nlink: meta.nlink,
        st_mode: meta.full_mode(),
        st_uid: meta.uid,
        st_gid: meta.gid,
        __pad0: 0,
        st_rdev: meta.rdev,
        st_size: meta.size.min(i64::MAX as u64) as i64,
        st_blksize: meta.blksize,
        st_blocks: meta.blocks,
        st_atim: linux_abi::LinuxTimespec {
            tv_sec: meta.atime.sec,
            tv_nsec: i64::from(meta.atime.nsec),
        },
        st_mtim: linux_abi::LinuxTimespec {
            tv_sec: meta.mtime.sec,
            tv_nsec: i64::from(meta.mtime.nsec),
        },
        st_ctim: linux_abi::LinuxTimespec {
            tv_sec: meta.ctime.sec,
            tv_nsec: i64::from(meta.ctime.nsec),
        },
        __glibc_reserved: [0; 3],
    }
}

pub fn dirent64_record_len(name_len: usize) -> usize {
    (19 + name_len + 1 + 7) & !7
}

pub fn write_dirent64_record(
    buf: &mut [u8],
    ino: u64,
    next_off: i64,
    d_type: u8,
    name: &[u8],
) -> usize {
    let reclen = dirent64_record_len(name.len());
    debug_assert!(buf.len() >= reclen);
    buf[..reclen].fill(0);
    buf[0..8].copy_from_slice(&ino.to_le_bytes());
    buf[8..16].copy_from_slice(&next_off.to_le_bytes());
    buf[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
    buf[18] = d_type;
    buf[19..19 + name.len()].copy_from_slice(name);
    reclen
}

#[inline]
pub fn validate_rw_range(offset: u64, len: usize) -> Result<(), i64> {
    if offset > i64::MAX as u64 {
        return Err(LINUX_EINVAL);
    }
    let end = offset.checked_add(len as u64).ok_or(LINUX_EFBIG)?;
    if end > i64::MAX as u64 {
        return Err(LINUX_EFBIG);
    }
    Ok(())
}

pub fn check_errno_rofs() -> i64 {
    LINUX_EROFS
}

pub fn check_errno_notdir() -> i64 {
    LINUX_ENOTDIR
}

pub fn check_errno_isdir() -> i64 {
    LINUX_EISDIR
}

pub fn check_errno_exist() -> i64 {
    LINUX_EEXIST
}

pub fn check_errno_notempty() -> i64 {
    LINUX_ENOTEMPTY
}

pub fn check_errno_loop() -> i64 {
    LINUX_ELOOP
}

pub fn check_errno_xdev() -> i64 {
    LINUX_EXDEV
}

pub fn check_errno_nospc() -> i64 {
    LINUX_ENOSPC
}
