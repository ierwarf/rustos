use alloc::string::{String, ToString};
#[cfg(test)]
use alloc::vec::Vec;
#[cfg(test)]
use core::cmp::min;

use fatfs::{Date, DateTime, FileAttributes, Read, Time};
#[cfg(test)]
use fatfs::{Seek, SeekFrom, Write};
use storage_core::fs::{dos_attrs, FsError, FsMetadata, FsNodeKind, FsTimestamp};
#[cfg(test)]
use storage_core::fs::{
    CasePolicy, FsCapabilities, FsCreateAttrs, FsDirEntry, FsOpenOptions, FsStatFs, FsVolume,
};
use storage_core::{BlockDevice, StorageError};

use crate::FatError;
#[cfg(test)]
use crate::{
    check_dir_walk, normalize_fat_path_cow, split_parent_child, FatFs, FatVolume, InnerDir,
    FILE_READ_CHUNK_CAP,
};

pub(super) const MSDOS_SUPER_MAGIC: u64 = 0x4d44;
pub(super) const FAT_MAX_NAME_LEN: u32 = 255;
pub(super) const ZERO_FILL_CHUNK: [u8; 64 * 1024] = [0; 64 * 1024];
/// On-disk marker for POSIX symbolic links stored as `SYSTEM`-attributed FAT32
/// files. Regular files without `FileAttributes::SYSTEM` never pay any read.
const FAT_SYMLINK_MAGIC: &[u8] = b"!<symlink>\x00";
const FAT_SYMLINK_MAX_BYTES: usize = 4096;

/// Validates and extracts the UTF-8 target string from a raw FAT symlink file
/// payload prefixed with [`FAT_SYMLINK_MAGIC`].
pub fn parse_fat_symlink_payload(buf: &[u8]) -> Option<&str> {
    if buf.len() <= FAT_SYMLINK_MAGIC.len()
        || buf.len() > FAT_SYMLINK_MAGIC.len() + FAT_SYMLINK_MAX_BYTES
    {
        return None;
    }
    let target_bytes = buf.strip_prefix(FAT_SYMLINK_MAGIC)?;
    if target_bytes.contains(&0) {
        return None;
    }
    core::str::from_utf8(target_bytes).ok()
}

/// Validates a POSIX symlink target before storing it as a FAT symlink file.
pub fn validate_fat_symlink_target(target: &str) -> Result<(), FsError> {
    if target.is_empty() {
        return Err(FsError::NotFound);
    }
    if target.len() > FAT_SYMLINK_MAX_BYTES || target.contains('\0') {
        return Err(FsError::NameTooLong);
    }
    Ok(())
}

/// Reads a validated symlink target if `entry` is a `SYSTEM`-attributed file
/// carrying [`FAT_SYMLINK_MAGIC`]. Returns `None` with zero I/O for ordinary
/// files and directories.
pub(super) fn read_symlink_target_from_entry<
    IO: fatfs::ReadWriteSeek,
    TP: fatfs::TimeProvider,
    OCC: fatfs::OemCpConverter,
>(
    entry: &fatfs::DirEntry<'_, IO, TP, OCC>,
) -> Option<String> {
    if entry.is_dir() || !entry.attributes().contains(FileAttributes::SYSTEM) {
        return None;
    }
    let len = usize::try_from(entry.len()).ok()?;
    if len <= FAT_SYMLINK_MAGIC.len() || len > FAT_SYMLINK_MAGIC.len() + FAT_SYMLINK_MAX_BYTES {
        return None;
    }
    let mut buf = alloc::vec![0u8; len];
    let mut file = entry.to_file();
    let mut offset = 0usize;
    while offset < len {
        let n = file.read(&mut buf[offset..]).ok()?;
        if n == 0 {
            return None;
        }
        offset += n;
    }
    parse_fat_symlink_payload(&buf).map(ToString::to_string)
}

pub(crate) fn map_fat_error(err: FatError) -> FsError {
    match err {
        fatfs::Error::Io(e) => FsError::Io(e),
        fatfs::Error::UnexpectedEof => FsError::Io(StorageError::UnexpectedEof),
        fatfs::Error::WriteZero => FsError::Io(StorageError::WriteZero),
        fatfs::Error::InvalidInput => FsError::InvalidInput,
        fatfs::Error::NotFound => FsError::NotFound,
        fatfs::Error::AlreadyExists => FsError::AlreadyExists,
        fatfs::Error::DirectoryIsNotEmpty => FsError::DirectoryNotEmpty,
        fatfs::Error::CorruptedFileSystem => FsError::Io(StorageError::DeviceFault),
        fatfs::Error::NotEnoughSpace => FsError::NoSpace,
        fatfs::Error::InvalidFileNameLength => FsError::NameTooLong,
        fatfs::Error::UnsupportedFileNameCharacter => FsError::InvalidInput,
        _ => FsError::InvalidInput,
    }
}

pub(super) fn node_id_for_canonical(canonical: &str) -> u64 {
    if canonical.is_empty() {
        return 1;
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in canonical.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    if hash <= 1 { 2 } else { hash }
}

/// `FsTimestamp::default()` (the epoch) stands for "unset or invalid": FAT's
/// all-zero date and out-of-range calendar fields must not alias real days.
pub(super) fn date_to_timestamp(date: Date) -> FsTimestamp {
    FsTimestamp {
        secs: crate::civil_date::fat_date_to_epoch_secs(date.year, date.month, date.day),
        nanos: 0,
    }
}

pub(super) fn datetime_to_timestamp(dt: DateTime) -> FsTimestamp {
    let (secs, nanos) = crate::civil_date::fat_datetime_to_epoch(
        dt.date.year,
        dt.date.month,
        dt.date.day,
        dt.time.hour,
        dt.time.min,
        dt.time.sec,
        dt.time.millis,
    );
    FsTimestamp { secs, nanos }
}

pub(super) fn timestamp_to_date(ts: FsTimestamp) -> Date {
    let (year, month, day) = crate::civil_date::epoch_secs_to_fat_date(ts.secs);
    Date::new(year, month, day)
}

pub(super) fn timestamp_to_datetime(ts: FsTimestamp) -> DateTime {
    let ((year, month, day), (hour, min, sec, millis)) =
        crate::civil_date::epoch_to_fat_datetime(ts.secs, ts.nanos);
    DateTime::new(Date::new(year, month, day), Time::new(hour, min, sec, millis))
}

pub(super) fn append_canonical(parent_canon: &str, name: &str) -> String {
    if parent_canon.is_empty() {
        name.to_string()
    } else {
        let mut out = String::with_capacity(parent_canon.len() + 1 + name.len());
        out.push_str(parent_canon);
        out.push('/');
        out.push_str(name);
        out
    }
}

pub(super) fn root_metadata(read_only: bool) -> FsMetadata {
    FsMetadata {
        node_id: 1,
        kind: FsNodeKind::Directory,
        len: 0,
        allocation_size: 0,
        nlink: 2,
        mode: if read_only { 0o040555 } else { 0o040755 },
        uid: 0,
        gid: 0,
        dos_attrs: dos_attrs::DIRECTORY,
        atime: FsTimestamp::default(),
        mtime: FsTimestamp::default(),
        ctime: FsTimestamp::default(),
        crtime: FsTimestamp::default(),
    }
}

pub(super) fn entry_to_metadata<D: BlockDevice>(
    entry: &fatfs::DirEntry<'_, crate::FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
    canonical: &str,
    cluster_size: u64,
    read_only_volume: bool,
) -> FsMetadata {
    let is_dir = entry.is_dir();
    let symlink_len = if !is_dir && entry.attributes().contains(FileAttributes::SYSTEM) {
        read_symlink_target_from_entry(entry).map(|target| target.len() as u64)
    } else {
        None
    };
    let len = if is_dir {
        0
    } else if let Some(target_len) = symlink_len {
        target_len
    } else {
        entry.len()
    };
    let allocation_size = if len == 0 || cluster_size == 0 {
        0
    } else {
        entry.len().div_ceil(cluster_size) * cluster_size
    };
    let attrs = entry.attributes();
    let dos = u32::from(attrs.bits());
    let ro = read_only_volume || attrs.contains(FileAttributes::READ_ONLY);
    let mode = if symlink_len.is_some() {
        0o120777
    } else if is_dir {
        if ro { 0o040555 } else { 0o040755 }
    } else if ro {
        0o100444
    } else {
        0o100644
    };
    let mtime = datetime_to_timestamp(entry.modified());
    let crtime = datetime_to_timestamp(entry.created());
    let atime = date_to_timestamp(entry.accessed());
    FsMetadata {
        node_id: node_id_for_canonical(canonical),
        kind: if symlink_len.is_some() {
            FsNodeKind::Symlink
        } else if is_dir {
            FsNodeKind::Directory
        } else {
            FsNodeKind::File
        },
        len,
        allocation_size,
        nlink: if is_dir { 2 } else { 1 },
        mode,
        uid: 0,
        gid: 0,
        dos_attrs: dos,
        atime,
        mtime,
        ctime: mtime,
        crtime,
    }
}

/// Outcome of [`FatVolume::open_prepare_detailed`], returning creation and
/// parent-directory identity alongside the opened entry's metadata so callers
/// with directory watches do not repeat path lookups.
#[derive(Clone, Copy, Debug)]
pub struct FatOpenOutcome {
    pub metadata: FsMetadata,
    pub created: bool,
    pub parent_node_id: u64,
}


/// Root-level hidden directory that holds unlinked-while-open files on FAT
/// so open handles keep their own inode across replacing renames and crash
/// recovery stays O(number of leaked orphans) on remount.
pub const ORPHAN_DIR_NAME: &str = ".rustos-orphans";
/// Prefix for orphan entries created inside [`ORPHAN_DIR_NAME`].
pub const ORPHAN_FILE_PREFIX: &str = ".rustos-orphan-";
const ORPHAN_HEX_LEN: usize = 16;

pub fn is_orphan_dir_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(ORPHAN_DIR_NAME)
}

pub fn is_orphan_file_name(name: &str) -> bool {
    let Some(suffix) = name.get(ORPHAN_FILE_PREFIX.len()..) else {
        return false;
    };
    suffix.len() == ORPHAN_HEX_LEN
        && name[..ORPHAN_FILE_PREFIX.len()].eq_ignore_ascii_case(ORPHAN_FILE_PREFIX)
        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn format_orphan_name(seq: u64) -> String {
    alloc::format!("{ORPHAN_FILE_PREFIX}{seq:016x}")
}


mod node_ops;
mod volume_trait;

#[cfg(test)]
mod tests;
