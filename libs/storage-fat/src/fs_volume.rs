use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::min;

use fatfs::{Date, DateTime, FileAttributes, Read, Seek, SeekFrom, Time, Write};
use storage_core::fs::{
    dos_attrs, CasePolicy, FsCapabilities, FsDirEntry, FsError, FsMetadata, FsNodeKind,
    FsOpenOptions, FsStatFs, FsTimestamp, FsVolume,
};
use storage_core::{BlockDevice, StorageError};

use crate::{
    check_dir_walk, normalize_fat_path_cow, split_parent_child,
    FatError, FatFs, FatVolume, InnerDir, FILE_READ_CHUNK_CAP,
};

const MSDOS_SUPER_MAGIC: u64 = 0x4d44;
const FAT_MAX_NAME_LEN: u32 = 255;
const ZERO_FILL_CHUNK: [u8; 64 * 1024] = [0; 64 * 1024];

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

fn node_id_for_canonical(canonical: &str) -> u64 {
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

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

fn days_in_month(year: u16, month: u16) -> u16 {
    match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `FsTimestamp::default()` (the epoch) stands for "unset or invalid": FAT's
/// all-zero date and out-of-range calendar fields must not alias real days.
fn date_to_timestamp(date: Date) -> FsTimestamp {
    if !(1980..=2107).contains(&date.year)
        || !(1..=12).contains(&date.month)
        || date.day == 0
        || date.day > days_in_month(date.year, date.month)
    {
        return FsTimestamp::default();
    }
    let days = days_from_civil(i64::from(date.year), u32::from(date.month), u32::from(date.day));
    FsTimestamp {
        secs: days * 86_400,
        nanos: 0,
    }
}

fn datetime_to_timestamp(dt: DateTime) -> FsTimestamp {
    let base = date_to_timestamp(dt.date);
    // A valid FAT date is never earlier than 1980, so zero means "invalid".
    // Keeping only the time of day would fabricate a 1970 timestamp.
    if base.secs == 0 {
        return FsTimestamp::default();
    }
    let hour = i64::from(dt.time.hour.min(23));
    let min = i64::from(dt.time.min.min(59));
    let sec = i64::from(dt.time.sec.min(59));
    let millis = u32::from(dt.time.millis.min(999));
    FsTimestamp {
        secs: base.secs + hour * 3_600 + min * 60 + sec,
        nanos: millis * 1_000_000,
    }
}

fn timestamp_to_date(ts: FsTimestamp) -> Date {
    let days = ts.secs.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    // Out-of-range years saturate to the representable boundary day; keeping
    // the real month/day under a clamped year fabricates another date (and
    // Feb 29 in a non-leap clamped year).
    if y < 1980 {
        return Date::new(1980, 1, 1);
    }
    if y > 2107 {
        return Date::new(2107, 12, 31);
    }
    Date::new(y as u16, m as u16, d as u16)
}

fn timestamp_to_datetime(ts: FsTimestamp) -> DateTime {
    let days = ts.secs.div_euclid(86_400);
    let rem = ts.secs.rem_euclid(86_400) as u64;
    let (y, m, d) = civil_from_days(days);
    if y < 1980 {
        return DateTime::new(Date::new(1980, 1, 1), Time::new(0, 0, 0, 0));
    }
    if y > 2107 {
        return DateTime::new(Date::new(2107, 12, 31), Time::new(23, 59, 58, 0));
    }
    let year = y as u16;
    let hour = (rem / 3_600) as u16;
    let min = ((rem % 3_600) / 60) as u16;
    let sec = (rem % 60) as u16;
    let millis = (ts.nanos / 1_000_000).min(999) as u16;
    DateTime::new(
        Date::new(year, m as u16, d as u16),
        Time::new(hour, min, sec, millis),
    )
}

fn append_canonical(parent_canon: &str, name: &str) -> String {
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

fn root_metadata(read_only: bool) -> FsMetadata {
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

fn entry_to_metadata<D: BlockDevice>(
    entry: &fatfs::DirEntry<'_, crate::FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
    canonical: &str,
    cluster_size: u64,
    read_only_volume: bool,
) -> FsMetadata {
    let is_dir = entry.is_dir();
    let len = if is_dir { 0 } else { entry.len() };
    let allocation_size = if len == 0 || cluster_size == 0 {
        0
    } else {
        len.div_ceil(cluster_size) * cluster_size
    };
    let attrs = entry.attributes();
    let dos = u32::from(attrs.bits());
    let ro = read_only_volume || attrs.contains(FileAttributes::READ_ONLY);
    let mode = if is_dir {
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
        kind: if is_dir {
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

impl<D: BlockDevice> FatVolume<D> {
    fn open_dir_checked<'a>(
        &self,
        fs: &'a FatFs<D>,
        normalized_dir: &str,
    ) -> Result<(InnerDir<'a, D>, String), FsError> {
        if normalized_dir.is_empty() {
            return Ok((fs.root_dir(), String::new()));
        }
        let key = normalized_dir.to_ascii_lowercase();
        let cached = self.device.lock().dir_cache.get(&key).cloned();
        if let Some((cluster, canon)) = cached
            && let Some(dir) = fs.dir_from_cluster(cluster)
        {
            return Ok((dir, canon));
        }
        let mut dir = fs.root_dir();
        let mut canonical = String::new();
        let mut cur_lower = String::new();
        let limit = self.max_dir_entries();
        for component in normalized_dir.split('/').filter(|c| !c.is_empty()) {
            check_dir_walk(0, limit).map_err(map_fat_error)?;
            let entry =
                self.lookup_entry_in_dir(&dir, component).map_err(map_fat_error)?;
            if !entry.is_dir() {
                return Err(FsError::NotADirectory);
            }
            if !canonical.is_empty() {
                canonical.push('/');
                cur_lower.push('/');
            }
            let exact = entry.file_name();
            canonical.push_str(&exact);
            cur_lower.push_str(&exact.to_ascii_lowercase());
            if let Some(cluster) = entry.dir_cluster() {
                let mut dev = self.device.lock();
                if dev.dir_cache.len() >= 256 {
                    dev.dir_cache.clear();
                }
                dev.dir_cache
                    .insert(cur_lower.clone(), (cluster, canonical.clone()));
            }
            dir = entry.to_dir();
        }
        Ok((dir, canonical))
    }

    /// Cuts a file back to `len` after a failed extension (best effort: the
    /// error being reported is the original one).
    fn rollback_growth(
        file: &mut fatfs::File<'_, crate::FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        len: u64,
    ) {
        if file.seek(SeekFrom::Start(len)).is_ok() {
            let _ = file.truncate();
        }
    }

    fn zero_fill(
        file: &mut fatfs::File<'_, crate::FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        mut remaining: u64,
    ) -> Result<(), FsError> {
        while remaining > 0 {
            let chunk = min(remaining, ZERO_FILL_CHUNK.len() as u64) as usize;
            let written = file.write(&ZERO_FILL_CHUNK[..chunk]).map_err(map_fat_error)?;
            if written == 0 {
                return Err(FsError::Io(StorageError::WriteZero));
            }
            remaining -= written as u64;
        }
        Ok(())
    }
}

impl<D: BlockDevice + Send + 'static> FsVolume for FatVolume<D> {
    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities {
            read_only: self.read_only,
            case_policy: CasePolicy::AsciiInsensitive,
            supports_symlinks: false,
            supports_hardlinks: false,
            supports_unlink_while_open: false,
            supports_sparse: false,
            supports_nt_attrs: true,
            supports_streams: false,
            supports_share_modes: false,
            max_name_len: FAT_MAX_NAME_LEN,
        }
    }

    fn is_immutable(&self) -> bool {
        self.read_only
    }

    fn canonical_key(&self, path: &str) -> Result<String, FsError> {
        self.canonical_path(path).map_err(map_fat_error)
    }

    fn metadata(&self, path: &str) -> Result<FsMetadata, FsError> {
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Ok(root_metadata(self.read_only));
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let cluster_size = u64::from(fs.cluster_size());
        let (dir, parent_canon) = self.open_dir_checked(&fs, parent)?;
        let entry = self
            .lookup_entry_in_dir(&dir, child)
            .map_err(map_fat_error)?;
        let canon = append_canonical(&parent_canon, &entry.file_name());
        Ok(entry_to_metadata(&entry, &canon, cluster_size, self.read_only))
    }

    fn read_dir(&self, path: &str) -> Result<Vec<FsDirEntry>, FsError> {
        let normalized = normalize_fat_path_cow(path);
        let fs = self.lock_fs();
        let (dir, parent_canon) = self.open_dir_checked(&fs, normalized.as_ref())?;
        let limit = self.max_dir_entries();
        let mut entries = Vec::new();
        for (seen, entry_result) in dir.iter().enumerate() {
            check_dir_walk(seen, limit).map_err(map_fat_error)?;
            let entry = entry_result.map_err(map_fat_error)?;
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            entries
                .try_reserve(1)
                .map_err(|_| FsError::NoSpace)?;
            let canon = append_canonical(&parent_canon, &name);
            let is_dir = entry.is_dir();
            entries.push(FsDirEntry {
                cookie: entry.dir_stream_end(),
                name,
                node_id: node_id_for_canonical(&canon),
                kind: if is_dir {
                    FsNodeKind::Directory
                } else {
                    FsNodeKind::File
                },
                len: if is_dir { 0 } else { entry.len() },
                dos_attrs: u32::from(entry.attributes().bits()),
            });
        }
        Ok(entries)
    }

    fn statfs(&self) -> Result<FsStatFs, FsError> {
        let fs = self.lock_fs();
        let stats = fs.stats().map_err(map_fat_error)?;
        let block_size = u64::from(stats.cluster_size());
        let total_blocks = u64::from(stats.total_clusters());
        let free_blocks = u64::from(stats.free_clusters());
        Ok(FsStatFs {
            fs_type_magic: MSDOS_SUPER_MAGIC,
            block_size,
            total_blocks,
            free_blocks,
            avail_blocks: free_blocks,
            total_inodes: 0,
            free_inodes: 0,
            max_name_len: FAT_MAX_NAME_LEN,
            fs_name: "vfat",
            case_sensitive: false,
            case_preserved: true,
        })
    }

    fn open_prepare(&self, path: &str, opts: FsOpenOptions) -> Result<FsMetadata, FsError> {
        let mutating = opts.create || opts.create_new || opts.truncate || opts.write || opts.append;
        if self.read_only && mutating {
            return Err(FsError::ReadOnly);
        }
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            if opts.create_new {
                return Err(FsError::AlreadyExists);
            }
            if opts.write || opts.truncate || opts.append {
                return Err(FsError::IsADirectory);
            }
            return Ok(root_metadata(self.read_only));
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let cluster_size = u64::from(fs.cluster_size());
        let (dir, parent_canon) = self.open_dir_checked(&fs, parent)?;
        let limit = self.max_dir_entries();
        match self.lookup_entry_in_dir(&dir, child) {
            Ok(entry) => {
                if opts.create_new {
                    return Err(FsError::AlreadyExists);
                }
                if entry.is_dir() {
                    if opts.write || opts.truncate || opts.append {
                        return Err(FsError::IsADirectory);
                    }
                    let canon = append_canonical(&parent_canon, &entry.file_name());
                    return Ok(entry_to_metadata(&entry, &canon, cluster_size, self.read_only));
                }
                if (opts.write || opts.truncate || opts.append)
                    && entry.attributes().contains(FileAttributes::READ_ONLY)
                {
                    return Err(FsError::PermissionDenied);
                }
                let canon = append_canonical(&parent_canon, &entry.file_name());
                let mut meta = entry_to_metadata(&entry, &canon, cluster_size, self.read_only);
                if opts.truncate {
                    let mut file = entry.to_file();
                    file.truncate().map_err(map_fat_error)?;
                    file.flush().map_err(map_fat_error)?;
                    meta.len = 0;
                    meta.allocation_size = 0;
                }
                Ok(meta)
            }
            Err(fatfs::Error::NotFound) => {
                if !(opts.create || opts.create_new) {
                    return Err(FsError::NotFound);
                }
                let _ = limit;
                self.create_file_in_dir(&dir, child).map_err(map_fat_error)?;
                let canon = append_canonical(&parent_canon, child);
                Ok(FsMetadata {
                    node_id: node_id_for_canonical(&canon),
                    kind: FsNodeKind::File,
                    len: 0,
                    allocation_size: 0,
                    nlink: 1,
                    mode: if self.read_only { 0o100444 } else { 0o100644 },
                    uid: 0,
                    gid: 0,
                    dos_attrs: 0,
                    atime: FsTimestamp::default(),
                    mtime: FsTimestamp::default(),
                    ctime: FsTimestamp::default(),
                    crtime: FsTimestamp::default(),
                })
            }
            Err(err) => Err(map_fat_error(err)),
        }
    }

    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::IsADirectory);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _) = self.open_dir_checked(&fs, parent)?;
        let entry = self
            .lookup_entry_in_dir(&dir, child)
            .map_err(map_fat_error)?;
        if entry.is_dir() {
            return Err(FsError::IsADirectory);
        }
        let len = entry.len();
        if out.is_empty() || offset >= len {
            return Ok(0);
        }
        let mut file = entry.to_file();
        file.seek(SeekFrom::Start(offset)).map_err(map_fat_error)?;
        let mut done = 0usize;
        while done < out.len() {
            let chunk = (out.len() - done).min(FILE_READ_CHUNK_CAP);
            let n = file.read(&mut out[done..done + chunk]).map_err(map_fat_error)?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }

    fn write_at(&self, path: &str, offset: u64, data: &[u8]) -> Result<(usize, u64), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::IsADirectory);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(FsError::TooBig)?;
        if end > u64::from(u32::MAX) {
            return Err(FsError::TooBig);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _) = self.open_dir_checked(&fs, parent)?;
        let entry = self
            .lookup_entry_in_dir(&dir, child)
            .map_err(map_fat_error)?;
        if entry.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if entry.attributes().contains(FileAttributes::READ_ONLY) {
            return Err(FsError::PermissionDenied);
        }
        let current_len = entry.len();
        let mut file = entry.to_file();
        let start = offset.min(current_len);
        // No other FAT operation can mutate the volume between resumption
        // and use of the tail: this method still owns the filesystem lock.
        let resumed = start == current_len
            && self.device.lock().append_cursor.is_some_and(|tail| file.try_resume_append(tail));
        if !resumed {
            file.seek(SeekFrom::Start(start)).map_err(map_fat_error)?;
        }
        if offset > current_len {
            if let Err(error) = Self::zero_fill(&mut file, offset - current_len) {
                Self::rollback_growth(&mut file, current_len);
                return Err(error);
            }
        }
        let mut written = 0usize;
        let mut failure = None;
        while written < data.len() {
            match file.write(&data[written..]) {
                Ok(0) => {
                    failure = Some(FsError::Io(StorageError::WriteZero));
                    break;
                }
                Ok(n) => written += n,
                Err(error) => {
                    failure = Some(map_fat_error(error));
                    break;
                }
            }
        }
        // fatfs writes one cluster at a time, so running out of space midway
        // has already grown the file. Persist that prefix and report it as a
        // short write instead of an error that hides the new length.
        if let Some(error) = failure {
            if written == 0 {
                // A write that landed nothing must not leave the zero-filled
                // gap behind: the caller sees an error, so the length it
                // observes has to stay what it was.
                if offset > current_len {
                    Self::rollback_growth(&mut file, current_len);
                }
                let _ = file.flush();
                return Err(error);
            }
        }
        file.flush().map_err(map_fat_error)?;
        if written != 0 {
            self.device.lock().append_cursor = file.append_cursor();
        }
        let new_len = current_len.max(offset + written as u64);
        Ok((written, new_len))
    }

    fn truncate(&self, path: &str, new_len: u64) -> Result<u64, FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        if new_len > u64::from(u32::MAX) {
            return Err(FsError::TooBig);
        }
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::IsADirectory);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _) = self.open_dir_checked(&fs, parent)?;
        let entry = self
            .lookup_entry_in_dir(&dir, child)
            .map_err(map_fat_error)?;
        if entry.is_dir() {
            return Err(FsError::IsADirectory);
        }
        if entry.attributes().contains(FileAttributes::READ_ONLY) {
            return Err(FsError::PermissionDenied);
        }
        let current_len = entry.len();
        let mut file = entry.to_file();
        if new_len < current_len {
            file.seek(SeekFrom::Start(new_len)).map_err(map_fat_error)?;
            file.truncate().map_err(map_fat_error)?;
        } else if new_len > current_len {
            file.seek(SeekFrom::Start(current_len)).map_err(map_fat_error)?;
            if let Err(error) = Self::zero_fill(&mut file, new_len - current_len) {
                // Out of space midway: the extension is all-or-nothing.
                Self::rollback_growth(&mut file, current_len);
                let _ = file.flush();
                return Err(error);
            }
        }
        file.flush().map_err(map_fat_error)?;
        Ok(new_len)
    }

    fn mkdir(&self, path: &str) -> Result<(), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::AlreadyExists);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _) = self.open_dir_checked(&fs, parent)?;
        match self.lookup_entry_in_dir(&dir, child) {
            Ok(_) => return Err(FsError::AlreadyExists),
            Err(fatfs::Error::NotFound) => {}
            Err(err) => return Err(map_fat_error(err)),
        }
        dir.create_dir(child).map_err(map_fat_error)?;
        self.device.lock().dir_index.remove(&dir.dir_cluster_key());
        fs.flush_disk().map_err(map_fat_error)?;
        Ok(())
    }

    fn unlink(&self, path: &str) -> Result<(), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::IsADirectory);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _) = self.open_dir_checked(&fs, parent)?;
        let entry = self
            .lookup_entry_in_dir(&dir, child)
            .map_err(map_fat_error)?;
        if entry.is_dir() {
            return Err(FsError::IsADirectory);
        }
        let start_off = entry.dir_stream_start();
        let end_off = entry.dir_stream_end();
        let short_name = entry.short_name_raw();
        let cluster_key = dir.dir_cluster_key();
        drop(entry);
        dir.remove(child).map_err(map_fat_error)?;
        self.remove_indexed_entry(cluster_key, child, start_off, end_off, short_name);
        self.device.lock().dir_cache.clear();
        fs.flush_disk().map_err(map_fat_error)?;
        Ok(())
    }

    fn rmdir(&self, path: &str) -> Result<(), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::Busy);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _) = self.open_dir_checked(&fs, parent)?;
        let entry = self
            .lookup_entry_in_dir(&dir, child)
            .map_err(map_fat_error)?;
        if !entry.is_dir() {
            return Err(FsError::NotADirectory);
        }
        drop(entry);
        dir.remove(child).map_err(map_fat_error)?;
        {
            let mut dev = self.device.lock();
            dev.dir_cache.clear();
            dev.dir_index.clear();
        }
        fs.flush_disk().map_err(map_fat_error)?;
        Ok(())
    }

    fn rename(
        &self,
        src: &str,
        dst: &str,
        replace_existing: bool,
        no_replace: bool,
    ) -> Result<(), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        let src_norm = normalize_fat_path_cow(src);
        let dst_norm = normalize_fat_path_cow(dst);
        if src_norm.is_empty() || dst_norm.is_empty() {
            return Err(FsError::InvalidInput);
        }
        let (src_parent, src_name) =
            split_parent_child(src_norm.as_ref()).ok_or(FsError::InvalidInput)?;
        let (dst_parent, dst_name) =
            split_parent_child(dst_norm.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (src_dir, src_parent_canon) = self.open_dir_checked(&fs, src_parent)?;
        let src_entry = self
            .lookup_entry_in_dir(&src_dir, src_name)
            .map_err(map_fat_error)?;
        let src_is_dir = src_entry.is_dir();
        let src_canon = append_canonical(&src_parent_canon, &src_entry.file_name());
        drop(src_entry);

        let (dst_dir, dst_parent_canon) = self.open_dir_checked(&fs, dst_parent)?;
        // Moving a directory below itself would detach the subtree into an
        // unreachable cycle that fatfs does not detect.
        if src_is_dir
            && (dst_parent_canon == src_canon
                || dst_parent_canon
                    .strip_prefix(src_canon.as_str())
                    .is_some_and(|rest| rest.starts_with('/')))
        {
            return Err(FsError::InvalidInput);
        }
        match self.lookup_entry_in_dir(&dst_dir, dst_name) {
            Ok(dst_entry) => {
                let dst_canon = append_canonical(&dst_parent_canon, &dst_entry.file_name());
                if dst_canon == src_canon {
                    if no_replace {
                        return Err(FsError::AlreadyExists);
                    }
                    return Ok(());
                }
                if no_replace || !replace_existing {
                    return Err(FsError::AlreadyExists);
                }
                let dst_is_dir = dst_entry.is_dir();
                drop(dst_entry);
                if dst_is_dir && !src_is_dir {
                    return Err(FsError::IsADirectory);
                }
                if !dst_is_dir && src_is_dir {
                    return Err(FsError::NotADirectory);
                }
                dst_dir.remove(dst_name).map_err(map_fat_error)?;
            }
            Err(fatfs::Error::NotFound) => {
            }
            Err(err) => return Err(map_fat_error(err)),
        }

        src_dir
            .rename(src_name, &dst_dir, dst_name)
            .map_err(map_fat_error)?;
        {
            let mut dev = self.device.lock();
            dev.dir_cache.clear();
            dev.dir_index.clear();
        }
        fs.flush_disk().map_err(map_fat_error)?;
        Ok(())
    }

    fn set_times(
        &self,
        path: &str,
        atime: Option<FsTimestamp>,
        mtime: Option<FsTimestamp>,
        crtime: Option<FsTimestamp>,
    ) -> Result<(), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::Unsupported);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _) = self.open_dir_checked(&fs, parent)?;
        let entry = self
            .lookup_entry_in_dir(&dir, child)
            .map_err(map_fat_error)?;
        if entry.is_dir() {
            return Err(FsError::Unsupported);
        }
        let mut file = entry.to_file();
        if let Some(ts) = atime {
            file.set_accessed(timestamp_to_date(ts));
        }
        if let Some(ts) = mtime {
            file.set_modified(timestamp_to_datetime(ts));
        }
        if let Some(ts) = crtime {
            file.set_created(timestamp_to_datetime(ts));
        }
        file.flush().map_err(map_fat_error)?;
        Ok(())
    }

    fn set_dos_attrs(&self, _path: &str, _dos_attrs: u32) -> Result<(), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        Err(FsError::Unsupported)
    }

    fn flush(&self) -> Result<(), FsError> {
        let fs = self.lock_fs();
        fs.flush_disk().map_err(map_fat_error)?;
        let mut dev = self.device.lock();
        dev.flush_dirty().map_err(FsError::Io)?;
        dev.device.flush().map_err(FsError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::format_disk;
    use crate::FnPark;
    use alloc::sync::Arc;
    use storage_core::file_io::{RangeError, ReadAt};
    use storage_core::MemBlockDevice;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn fat_volume_implements_send_sync_fs_volume() {
        assert_send_sync::<FatVolume<MemBlockDevice>>();
    }

    #[test]
    fn open_prepare_create_excl_trunc_and_errors() {
        let vol = FatVolume::new(format_disk(512, 4096, 0x1111_2222)).unwrap();
        let ro_opts = FsOpenOptions::default();
        assert_eq!(vol.open_prepare("missing.txt", ro_opts), Err(FsError::NotFound));
        assert_eq!(
            vol.open_prepare(
                "no_such_dir/file.txt",
                FsOpenOptions {
                    create: true,
                    write: true,
                    ..Default::default()
                }
            ),
            Err(FsError::NotFound)
        );

        let create_opts = FsOpenOptions {
            create: true,
            write: true,
            ..Default::default()
        };
        let meta = vol.open_prepare("hello.txt", create_opts).unwrap();
        assert_eq!(meta.kind, FsNodeKind::File);
        assert_eq!(meta.len, 0);
        assert_ne!(meta.node_id, 0);
        assert_ne!(meta.node_id, 1);

        // O_EXCL fails when file exists
        assert_eq!(
            vol.open_prepare(
                "hello.txt",
                FsOpenOptions {
                    create_new: true,
                    write: true,
                    ..Default::default()
                }
            ),
            Err(FsError::AlreadyExists)
        );

        // Parent is a file -> NotADirectory
        assert_eq!(
            vol.open_prepare("hello.txt/child", create_opts),
            Err(FsError::NotADirectory)
        );

        let (written, new_len) = vol.write_at("hello.txt", 0, b"abcdef").unwrap();
        assert_eq!((written, new_len), (6, 6));

        // O_TRUNC resets file length to 0
        let trunc_meta = vol
            .open_prepare(
                "hello.txt",
                FsOpenOptions {
                    truncate: true,
                    write: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(trunc_meta.len, 0);
        assert_eq!(vol.metadata("hello.txt").unwrap().len, 0);

        // Opening directory for write fails with IsADirectory
        vol.mkdir("subdir").unwrap();
        assert_eq!(
            vol.open_prepare(
                "subdir",
                FsOpenOptions {
                    write: true,
                    ..Default::default()
                }
            ),
            Err(FsError::IsADirectory)
        );
        assert_eq!(
            vol.open_prepare("subdir", FsOpenOptions::default()).unwrap().kind,
            FsNodeKind::Directory
        );
    }

    #[test]
    fn write_at_sparse_extend_and_truncate_shrink_extend() {
        let vol = FatVolume::new(format_disk(512, 8192, 0x3333_4444)).unwrap();
        let fs: &dyn FsVolume = &vol;
        fs.open_prepare(
            "sparse.bin",
            FsOpenOptions {
                create_new: true,
                write: true,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(fs.write_at("sparse.bin", 0, b"AB").unwrap(), (2, 2));
        // Sparse extend: gap [2..10] must be zero-filled
        assert_eq!(fs.write_at("sparse.bin", 10, b"CD").unwrap(), (2, 12));
        let meta = fs.metadata("sparse.bin").unwrap();
        assert_eq!(meta.len, 12);
        assert!(meta.allocation_size >= 12);

        let mut buf = [0xffu8; 16];
        let n = fs.read_at("sparse.bin", 0, &mut buf).unwrap();
        assert_eq!(n, 12);
        assert_eq!(&buf[..12], b"AB\0\0\0\0\0\0\0\0CD");

        // Truncate extend to 20 -> zero-filled [12..20]
        assert_eq!(fs.truncate("sparse.bin", 20).unwrap(), 20);
        assert_eq!(fs.metadata("sparse.bin").unwrap().len, 20);
        let mut ext = [0xffu8; 20];
        assert_eq!(fs.read_at("sparse.bin", 0, &mut ext).unwrap(), 20);
        assert_eq!(&ext[..12], b"AB\0\0\0\0\0\0\0\0CD");
        assert_eq!(&ext[12..20], &[0u8; 8]);

        // Truncate shrink to 1
        assert_eq!(fs.truncate("sparse.bin", 1).unwrap(), 1);
        assert_eq!(fs.metadata("sparse.bin").unwrap().len, 1);
        let mut short = [0u8; 4];
        assert_eq!(vol.read_at("sparse.bin", 0, &mut short).unwrap(), 1);
        assert_eq!(short[0], b'A');
    }

    #[test]
    fn mkdir_unlink_rmdir_and_rename_semantics() {
        let vol = FatVolume::new(format_disk(512, 4096, 0x5555_6666)).unwrap();
        let fs: &dyn FsVolume = &vol;
        fs.mkdir("dir").unwrap();
        assert_eq!(fs.mkdir("dir"), Err(FsError::AlreadyExists));
        fs.open_prepare(
            "dir/a.txt",
            FsOpenOptions {
                create: true,
                write: true,
                ..Default::default()
            },
        )
        .unwrap();
        fs.write_at("dir/a.txt", 0, b"one").unwrap();
        fs.open_prepare(
            "dir/b.txt",
            FsOpenOptions {
                create: true,
                write: true,
                ..Default::default()
            },
        )
        .unwrap();
        fs.write_at("dir/b.txt", 0, b"two").unwrap();

        // no_replace rejects existing dst
        assert_eq!(
            fs.rename("dir/a.txt", "dir/b.txt", true, true),
            Err(FsError::AlreadyExists)
        );
        // replace_existing = false rejects existing dst
        assert_eq!(
            fs.rename("dir/a.txt", "dir/b.txt", false, false),
            Err(FsError::AlreadyExists)
        );
        // replace_existing = true replaces dst
        fs.rename("dir/a.txt", "dir/b.txt", true, false).unwrap();
        assert_eq!(fs.metadata("dir/a.txt"), Err(FsError::NotFound));
        let mut out = [0u8; 8];
        assert_eq!(fs.read_at("dir/b.txt", 0, &mut out).unwrap(), 3);
        assert_eq!(&out[..3], b"one");

        // rmdir non-empty fails; unlink on dir fails; rmdir on file fails
        assert_eq!(fs.rmdir("dir"), Err(FsError::DirectoryNotEmpty));
        assert_eq!(fs.unlink("dir"), Err(FsError::IsADirectory));
        assert_eq!(fs.rmdir("dir/b.txt"), Err(FsError::NotADirectory));

        fs.unlink("dir/b.txt").unwrap();
        fs.rmdir("dir").unwrap();
        fs.flush().unwrap();
    }

    #[test]
    fn statfs_capabilities_and_node_id_consistency() {
        let vol = FatVolume::new(format_disk(512, 4096, 0x7777_8888)).unwrap();
        let caps = vol.capabilities();
        assert!(!caps.read_only);
        assert_eq!(caps.case_policy, CasePolicy::AsciiInsensitive);
        assert_eq!(caps.max_name_len, 255);
        assert!(!vol.is_immutable());

        let st = vol.statfs().unwrap();
        assert_eq!(st.fs_type_magic, 0x4d44);
        assert_eq!(st.fs_name, "vfat");
        assert!(!st.case_sensitive);
        assert!(st.case_preserved);
        assert_eq!(st.max_name_len, 255);
        assert!(st.block_size >= 512);
        assert!(st.total_blocks > 0);
        assert!(st.free_blocks <= st.total_blocks);
        assert_eq!(st.avail_blocks, st.free_blocks);

        vol.mkdir("SubDir").unwrap();
        vol.open_prepare(
            "SubDir/Long File Name.txt",
            FsOpenOptions {
                create: true,
                write: true,
                ..Default::default()
            },
        )
        .unwrap();
        let fs: &dyn FsVolume = &vol;
        let meta_lfn = fs.metadata("SubDir/Long File Name.txt").unwrap();
        let meta_alias = fs.metadata("subdir/LONGFI~1.TXT").unwrap();
        assert_eq!(meta_lfn.node_id, meta_alias.node_id);
        let entries = fs.read_dir("subdir").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].node_id, meta_lfn.node_id);
        assert_eq!(entries[0].dos_attrs, meta_lfn.dos_attrs);
        assert_eq!(
            vol.canonical_key("subdir/long file name.txt").unwrap(),
            "SubDir/Long File Name.txt"
        );
    }

    #[test]
    fn read_only_mode_enforces_erofs_on_all_mutations() {
        let mut vol = FatVolume::new(format_disk(512, 4096, 0x9999_aaaa)).unwrap();
        vol.mkdir("d").unwrap();
        vol.open_prepare(
            "f.txt",
            FsOpenOptions {
                create: true,
                write: true,
                ..Default::default()
            },
        )
        .unwrap();
        vol.write_at("f.txt", 0, b"data").unwrap();

        vol.set_read_only(true);
        assert!(vol.is_read_only());
        let fs: &dyn FsVolume = &vol;
        assert!(fs.is_immutable());
        assert!(fs.capabilities().read_only);

        assert_eq!(
            fs.open_prepare(
                "new.txt",
                FsOpenOptions {
                    create: true,
                    ..Default::default()
                }
            ),
            Err(FsError::ReadOnly)
        );
        assert_eq!(
            fs.open_prepare(
                "f.txt",
                FsOpenOptions {
                    write: true,
                    ..Default::default()
                }
            ),
            Err(FsError::ReadOnly)
        );
        assert_eq!(
            fs.open_prepare(
                "f.txt",
                FsOpenOptions {
                    truncate: true,
                    ..Default::default()
                }
            ),
            Err(FsError::ReadOnly)
        );
        assert_eq!(fs.write_at("f.txt", 0, b"x"), Err(FsError::ReadOnly));
        assert_eq!(fs.truncate("f.txt", 0), Err(FsError::ReadOnly));
        assert_eq!(fs.mkdir("d2"), Err(FsError::ReadOnly));
        assert_eq!(fs.unlink("f.txt"), Err(FsError::ReadOnly));
        assert_eq!(fs.rmdir("d"), Err(FsError::ReadOnly));
        assert_eq!(fs.rename("f.txt", "g.txt", false, false), Err(FsError::ReadOnly));
        assert_eq!(
            fs.set_times("f.txt", None, Some(FsTimestamp::default()), None),
            Err(FsError::ReadOnly)
        );
        assert_eq!(fs.set_dos_attrs("f.txt", 0), Err(FsError::ReadOnly));

        // Read operations still work
        let mut buf = [0u8; 4];
        assert_eq!(fs.read_at("f.txt", 0, &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"data");
        assert!(fs.metadata("f.txt").is_ok());
        assert!(fs.read_dir("").is_ok());
        assert!(fs.statfs().is_ok());
        assert!(fs.flush().is_ok());
    }

    #[test]
    fn fs_volume_mutations_revoke_only_the_read_sources_they_affect() {
        // FAT16 (FAT12 packs neighbouring entries into shared bytes, so a
        // neighbour's chain update conservatively revokes there).
        let vol = FatVolume::new(format_disk(512, 32768, 0xbbbb_cccc)).unwrap();
        let create = FsOpenOptions { create: true, write: true, ..Default::default() };
        vol.open_prepare("a.txt", create).unwrap();
        vol.write_at("a.txt", 0, b"hello").unwrap();

        let step = core::cell::Cell::new(0);
        let check = |op: &dyn Fn(&FatVolume<MemBlockDevice>), revoked: bool| {
            step.set(step.get() + 1);
            let map = Arc::new(vol.plan_read("a.txt", 4096).unwrap());
            let mut source = vol.read_source(map.clone()).unwrap();
            let mut buf = [0u8; 5];
            assert_eq!(source.read_at(0, &mut buf).unwrap(), 5);
            op(&vol);
            assert_eq!(vol.read_map_is_current(&map), !revoked, "step {}", step.get());
            if revoked {
                assert_eq!(source.read_at(0, &mut buf), Err(RangeError::Stale));
            } else {
                assert_eq!(source.read_at(0, &mut buf).unwrap(), 5);
                assert_eq!(&buf, b"hello");
            }
        };

        // Changes elsewhere on the volume leave a.txt's map valid.
        check(&|v| { v.mkdir("sub").unwrap(); }, false);
        check(&|v| { v.open_prepare("b.txt", create).unwrap(); }, false);
        check(&|v| { v.write_at("b.txt", 0, &[7; 3000]).unwrap(); }, false);
        check(&|v| { v.truncate("b.txt", 10).unwrap(); }, false);
        check(&|v| { FsVolume::rename(v, "b.txt", "c.txt", false, false).unwrap(); }, false);
        check(&|v| { v.unlink("c.txt").unwrap(); }, false);
        check(&|v| { v.rmdir("sub").unwrap(); }, false);
        // Changes to a.txt revoke it (the last check also rewrites its data in
        // place, which keeps its extents but changes the bytes behind them).
        check(&|v| { v.truncate("a.txt", 10).unwrap(); }, true);
        check(&|v| { v.write_at("a.txt", 0, b"world").unwrap(); }, true);
        check(&|v| { v.write_at("a.txt", 3, b"x").unwrap(); }, true);
    }

    #[test]
    fn write_truncate_and_flush_persist_across_reopen_and_readonly_refuses() {
        let dev = format_disk(512, 4096, 0x3333_4444);
        let vol = FatVolume::new(dev).unwrap();
        vol.open_prepare(
            "rw.txt",
            FsOpenOptions {
                create: true,
                write: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(vol.write_at("rw.txt", 0, b"abcdef"), Ok((6, 6)));
        assert_eq!(vol.truncate("rw.txt", 4), Ok(4));
        vol.flush().unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(vol.read_at("rw.txt", 0, &mut buf), Ok(4));
        assert_eq!(&buf[..4], b"abcd");

        let ro = FatVolume::new_with_park_and_mode(format_disk(512, 4096, 0x3333_4445), FnPark::SPIN, true)
            .unwrap();
        assert_eq!(ro.write_at("missing.txt", 0, b"x"), Err(FsError::ReadOnly));
        assert_eq!(ro.truncate("missing.txt", 0), Err(FsError::ReadOnly));
    }

    #[test]
    fn append_tail_is_reused_only_until_an_intervening_mutation() {
        let vol = FatVolume::new(format_disk(512, 4096, 0x517e_0001)).unwrap();
        let create = FsOpenOptions { create: true, write: true, ..Default::default() };
        vol.open_prepare("tail.dat", create).unwrap();
        vol.open_prepare("other.dat", create).unwrap();
        vol.write_at("tail.dat", 0, &[0x12; 513]).unwrap();
        let tail = vol.device.lock().append_cursor.unwrap();
        {
            let fs = vol.lock_fs();
            let root = fs.root_dir();
            let mut other = root.open_file("other.dat").unwrap();
            assert!(!other.try_resume_append(tail));
            let mut file = root.open_file("tail.dat").unwrap();
            assert!(file.try_resume_append(tail));
            assert_eq!(file.seek(SeekFrom::Current(0)).unwrap(), 513);
        }
        assert_eq!(vol.write_at("TAIL.DAT", 513, &[0x34; 1023]), Ok((1023, 1536)));
        assert!(vol.device.lock().append_cursor.is_some());
        assert_eq!(vol.truncate("tail.dat", 512), Ok(512));
        assert!(vol.device.lock().append_cursor.is_none());
        vol.write_at("tail.dat", 512, b"new").unwrap();
        let mut bytes = [0; 515];
        assert_eq!(vol.read_at("tail.dat", 0, &mut bytes), Ok(bytes.len()));
        assert_eq!(&bytes[..512], &[0x12; 512]);
        assert_eq!(&bytes[512..], b"new");
        vol.unlink("tail.dat").unwrap();
        assert!(vol.device.lock().append_cursor.is_none());
    }

    #[test]
    fn rename_directory_below_itself_is_rejected_and_tree_survives() {
        let vol = FatVolume::new(format_disk(512, 4096, 0x0c0f_fee1)).unwrap();
        vol.mkdir("a").unwrap();
        vol.mkdir("a/b").unwrap();
        let fs: &dyn FsVolume = &vol;
        for dst in ["a/b/a", "a/a", "A/B/c"] {
            assert_eq!(fs.rename("a", dst, false, false), Err(FsError::InvalidInput), "{dst}");
        }
        // A sibling whose name merely starts with the source name is legal.
        vol.mkdir("ab").unwrap();
        fs.rename("a", "ab/a", false, false).unwrap();
        assert_eq!(fs.metadata("ab/a/b").unwrap().kind, FsNodeKind::Directory);
        assert_eq!(fs.metadata("a"), Err(FsError::NotFound));
    }

    #[test]
    fn write_at_reports_short_write_when_the_volume_fills_midway() {
        let vol = FatVolume::new(format_disk(512, 4096, 0x0bad_f111)).unwrap();
        let fs: &dyn FsVolume = &vol;
        fs.open_prepare(
            "big.bin",
            FsOpenOptions { create: true, write: true, ..Default::default() },
        )
        .unwrap();
        let free = fs.statfs().unwrap();
        let capacity = (free.free_blocks * free.block_size) as usize;
        let data = alloc::vec![0x5a_u8; capacity + 3 * free.block_size as usize];
        let (written, new_len) = fs.write_at("big.bin", 0, &data).unwrap();
        assert!(written > 0 && written < data.len(), "short write expected, got {written}");
        assert_eq!(new_len, written as u64);
        assert_eq!(fs.metadata("big.bin").unwrap().len, written as u64);
        let mut back = alloc::vec![0_u8; written];
        assert_eq!(fs.read_at("big.bin", 0, &mut back).unwrap(), written);
        assert!(back.iter().all(|byte| *byte == 0x5a));
        // With nothing left, the failure is reported rather than hidden.
        assert_eq!(fs.write_at("big.bin", written as u64, &data[..1024]), Err(FsError::NoSpace));
    }

    #[test]
    fn failed_extension_by_write_or_truncate_leaves_the_length_unchanged() {
        let vol = FatVolume::new(format_disk(512, 4096, 0x0bad_f222)).unwrap();
        let fs: &dyn FsVolume = &vol;
        let create = FsOpenOptions { create: true, write: true, ..Default::default() };
        fs.open_prepare("fill.bin", create).unwrap();
        fs.open_prepare("small.bin", create).unwrap();
        fs.write_at("small.bin", 0, b"abc").unwrap();
        let free = fs.statfs().unwrap();
        let capacity = (free.free_blocks * free.block_size) as usize;
        // Leave less than one cluster free, then try to grow `small.bin` far
        // past what is left: the zero-filled gap runs out of space.
        let data = alloc::vec![1_u8; capacity];
        let (filled, _) = fs.write_at("fill.bin", 0, &data).unwrap();
        assert!(filled > 0);
        let far = (capacity as u64) * 2;
        assert_eq!(fs.write_at("small.bin", far, b"x"), Err(FsError::NoSpace));
        assert_eq!(fs.metadata("small.bin").unwrap().len, 3);
        assert_eq!(fs.truncate("small.bin", far), Err(FsError::NoSpace));
        assert_eq!(fs.metadata("small.bin").unwrap().len, 3);
        let mut back = [0_u8; 8];
        assert_eq!(fs.read_at("small.bin", 0, &mut back), Ok(3));
        assert_eq!(&back[..3], b"abc");
        // The space the failed attempts grabbed is free again.
        assert_eq!(fs.truncate("fill.bin", 0), Ok(0));
        assert_eq!(fs.write_at("small.bin", 1024, b"ok"), Ok((2, 1026)));
    }

    #[test]
    fn invalid_dos_dates_do_not_alias_real_timestamps() {
        let invalid = [
            Date::new(2023, 2, 30),
            Date::new(2023, 2, 29),
            Date::new(2023, 4, 31),
            Date::new(2100, 2, 29),
        ];
        for date in invalid {
            assert_eq!(date_to_timestamp(date), FsTimestamp::default(), "{date:?}");
            let dt = DateTime::new(Date::new(1980, 1, 1), Time::new(1, 2, 3, 0));
            assert_ne!(datetime_to_timestamp(dt), FsTimestamp::default());
            let bad = DateTime::new(date, Time::new(1, 2, 3, 0));
            assert_eq!(datetime_to_timestamp(bad), FsTimestamp::default(), "{date:?}");
        }
        assert_eq!(date_to_timestamp(Date::new(2024, 2, 29)).secs, 1_709_164_800);
        assert_eq!(date_to_timestamp(Date::new(2100, 2, 28)).secs % 86_400, 0);
    }

    #[test]
    fn unmount_makes_final_metadata_durable_with_a_barrier() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc as StdArc;
        struct Barrier { inner: MemBlockDevice, flushes: StdArc<AtomicUsize> }
        impl BlockDevice for Barrier {
            fn logical_block_size(&self) -> usize { self.inner.logical_block_size() }
            fn block_count(&self) -> u64 { self.inner.block_count() }
            fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> storage_core::IoResult<()> {
                self.inner.read_blocks(lba, out)
            }
            fn write_blocks(&mut self, lba: u64, data: &[u8]) -> storage_core::IoResult<()> {
                self.inner.write_blocks(lba, data)
            }
            fn flush(&mut self) -> storage_core::IoResult<()> {
                self.flushes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        let flushes = StdArc::new(AtomicUsize::new(0));
        let vol = FatVolume::new(Barrier { inner: format_disk(512, 4096, 0x1357_9bdf), flushes: flushes.clone() })
            .unwrap();
        vol.mkdir("d").unwrap();
        assert_eq!(flushes.load(Ordering::SeqCst), 0, "per-operation flushes carry no barrier");
        vol.unmount().unwrap();
        assert_eq!(flushes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn plan_read_after_partial_failure_style_flush_keeps_epoch_current() {
        let mut vol = FatVolume::new(format_disk(512, 8192, 0x2468_ace0)).unwrap();
        {
            let mut file = vol.create_file("m.bin").unwrap();
            file.write_all(&[7_u8; 3000]).unwrap();
            // Deliberately no flush: the bytes may still be staged in FatDisk.
        }
        let map = vol.plan_read("m.bin", 4096).unwrap();
        assert!(vol.read_map_is_current(&map));
        let mut scratch = [0_u8; 512];
        let mut view = vol.read_view(&map, &mut scratch).unwrap();
        let mut out = [0_u8; 3000];
        assert_eq!(view.read_at(0, &mut out).unwrap(), 3000);
        assert!(out.iter().all(|byte| *byte == 7));
    }

    #[test]
    fn out_of_range_years_saturate_to_boundary_days() {
        let low = timestamp_to_datetime(FsTimestamp { secs: 15_000_000, nanos: 0 });
        assert_eq!((low.date.year, low.date.month, low.date.day), (1980, 1, 1));
        // 2204-02-29 must not become the invalid 2107-02-29.
        let high_days = days_from_civil(2204, 2, 29);
        let high = timestamp_to_date(FsTimestamp { secs: high_days * 86_400, nanos: 0 });
        assert_eq!((high.year, high.month, high.day), (2107, 12, 31));
    }

    #[test]
    fn dir_index_creates_colliding_lfn_names_reuses_deleted_slots_and_persists() {
        use alloc::format;
        let vol = FatVolume::new(format_disk(512, 8192, 0x3141_5926)).unwrap();
        vol.mkdir("batch").unwrap();
        let create = FsOpenOptions {
            create: true,
            create_new: true,
            write: true,
            ..Default::default()
        };
        for i in 0..40u32 {
            let path = format!("batch/long_colliding_prefix_file_{i:03}.dat");
            vol.open_prepare(&path, create).unwrap();
            let data = [i as u8; 192];
            assert_eq!(vol.write_at(&path, 0, &data).unwrap(), (192, 192));
        }
        // Delete some middle LFN files and recreate longer/shorter names reusing slots.
        vol.unlink("batch/long_colliding_prefix_file_005.dat").unwrap();
        vol.unlink("batch/long_colliding_prefix_file_006.dat").unwrap();
        vol.open_prepare("batch/reused_slot.txt", create).unwrap();
        assert_eq!(vol.write_at("batch/reused_slot.txt", 0, b"ok").unwrap(), (2, 2));

        // Force dropping dir_index and re-reading from disk via read_dir & metadata.
        vol.device.lock().dir_index.clear();
        let entries = FsVolume::read_dir(&vol, "batch").unwrap();
        assert_eq!(entries.len(), 39);
        for i in 0..40u32 {
            let path = format!("batch/long_colliding_prefix_file_{i:03}.dat");
            if i == 5 || i == 6 {
                assert_eq!(FsVolume::metadata(&vol, &path), Err(FsError::NotFound));
            } else {
                let mut out = [0_u8; 192];
                assert_eq!(vol.read_at(&path, 0, &mut out).unwrap(), 192);
                assert!(out.iter().all(|&b| b == i as u8));
            }
        }
        let mut short_out = [0_u8; 2];
        assert_eq!(vol.read_at("batch/reused_slot.txt", 0, &mut short_out).unwrap(), 2);
        assert_eq!(&short_out, b"ok");
    }
}
