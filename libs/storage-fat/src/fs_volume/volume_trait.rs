//! `storage_core::fs::FsVolume` trait implementation for `FatVolume`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::min;

use fatfs::{FileAttributes, Read, Seek, SeekFrom, Write};
use storage_core::fs::{
    dos_attrs, CasePolicy, FsCapabilities, FsCreateAttrs, FsDirEntry, FsError, FsMetadata,
    FsNodeKind, FsOpenOptions, FsStatFs, FsTimestamp, FsVolume,
};
use storage_core::{BlockDevice, StorageError};

use super::{
    append_canonical, entry_to_metadata, is_orphan_dir_name, map_fat_error,
    node_id_for_canonical, read_symlink_target_from_entry, root_metadata, timestamp_to_date,
    timestamp_to_datetime, validate_fat_symlink_target, FAT_MAX_NAME_LEN, FAT_SYMLINK_MAGIC,
    MSDOS_SUPER_MAGIC, ZERO_FILL_CHUNK,
};
use crate::{
    check_dir_walk, normalize_fat_path_cow, split_parent_child, FatVolume, WarmDirLookup,
    FILE_READ_CHUNK_CAP,
};

impl<D: BlockDevice + Send + 'static> FsVolume for FatVolume<D> {
    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities {
            read_only: self.read_only,
            case_policy: CasePolicy::AsciiInsensitive,
            supports_symlinks: true,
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
        self.metadata_and_parent(path).map(|(meta, _)| meta)
    }

    fn read_dir(&self, path: &str) -> Result<Vec<FsDirEntry>, FsError> {
        let normalized = normalize_fat_path_cow(path);
        let fs = self.lock_fs();
        let (dir, parent_canon) = self.open_dir_checked(&fs, normalized.as_ref())?;
        let limit = self.max_dir_entries();
        let mut entries = Vec::new();
        let hide_orphan_dir = normalized.is_empty();
        for (seen, entry_result) in dir.iter().enumerate() {
            check_dir_walk(seen, limit).map_err(map_fat_error)?;
            let entry = entry_result.map_err(map_fat_error)?;
            let name = entry.file_name();
            if name == "." || name == ".." || (hide_orphan_dir && is_orphan_dir_name(&name)) {
                continue;
            }
            entries
                .try_reserve(1)
                .map_err(|_| FsError::NoSpace)?;
            let canon = append_canonical(&parent_canon, &name);
            let is_dir = entry.is_dir();
            let symlink_len = if !is_dir && entry.attributes().contains(FileAttributes::SYSTEM) {
                read_symlink_target_from_entry(&entry).map(|target| target.len() as u64)
            } else {
                None
            };
            entries.push(FsDirEntry {
                cookie: entry.dir_stream_end(),
                name,
                node_id: node_id_for_canonical(&canon),
                kind: if symlink_len.is_some() {
                    FsNodeKind::Symlink
                } else if is_dir {
                    FsNodeKind::Directory
                } else {
                    FsNodeKind::File
                },
                len: if is_dir {
                    0
                } else if let Some(target_len) = symlink_len {
                    target_len
                } else {
                    entry.len()
                },
                dos_attrs: u32::from(entry.attributes().bits()),
            });
        }
        Ok(entries)
    }

    fn symlink(&self, target: &str, linkpath: &str) -> Result<(), FsError> {
        self.symlink_with(target, linkpath, FsCreateAttrs::new(0o777, 0, 0))
    }

    fn symlink_with(
        &self,
        target: &str,
        linkpath: &str,
        _attrs: FsCreateAttrs,
    ) -> Result<(), FsError> {
        if self.read_only {
            return Err(FsError::ReadOnly);
        }
        validate_fat_symlink_target(target)?;
        let normalized = normalize_fat_path_cow(linkpath);
        if normalized.is_empty() {
            return Err(FsError::AlreadyExists);
        }
        let (parent, child) =
            split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (dir, _parent_canon) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, true)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { entry: Ok(_), .. } => {
                return Err(FsError::AlreadyExists);
            }
            crate::WarmDirLookup::Hit { dir, .. } => (dir, String::new()),
            crate::WarmDirLookup::DirOnly { dir, parent_canon } => {
                if self.lookup_entry_in_dir(&dir, child).is_ok() {
                    return Err(FsError::AlreadyExists);
                }
                (dir, parent_canon)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, parent_canon) = self.open_dir_checked(&fs, parent)?;
                if self.lookup_entry_in_dir(&dir, child).is_ok() {
                    return Err(FsError::AlreadyExists);
                }
                (dir, parent_canon)
            }
        };
        let write_result = (|| -> Result<(), FsError> {
            if child.is_ascii() {
                self.create_file_in_indexed_dir(&dir, child)
            } else {
                self.create_file_in_dir(&dir, child)
            }
            .map_err(map_fat_error)?;
            let mut file = dir.open_file(child).map_err(map_fat_error)?;
            file.write_all(FAT_SYMLINK_MAGIC).map_err(map_fat_error)?;
            file.write_all(target.as_bytes()).map_err(map_fat_error)?;
            file.set_attributes(FileAttributes::SYSTEM);
            file.flush().map_err(map_fat_error)?;
            fs.flush_disk().map_err(map_fat_error)?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = dir.remove(child);
            return Err(err);
        }
        Ok(())
    }

    fn readlink(&self, path: &str) -> Result<String, FsError> {
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::InvalidInput);
        }
        let (parent, child) =
            split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let entry = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { entry, .. } => entry.map_err(map_fat_error)?,
            crate::WarmDirLookup::DirOnly { dir, .. } => {
                self.lookup_entry_in_dir(&dir, child).map_err(map_fat_error)?
            }
            crate::WarmDirLookup::Miss => {
                let (dir, _) = self.open_dir_checked(&fs, parent)?;
                self.lookup_entry_in_dir(&dir, child).map_err(map_fat_error)?
            }
        };
        read_symlink_target_from_entry(&entry).ok_or(FsError::InvalidInput)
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
        self.open_prepare_detailed(path, opts).map(|outcome| outcome.metadata)
    }

    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Err(FsError::IsADirectory);
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let (_dir, entry) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { dir, entry, .. } => (dir, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, .. } => {
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, _) = self.open_dir_checked(&fs, parent)?;
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
        };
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
        let (_dir, entry) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { dir, entry, .. } => (dir, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, .. } => {
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, _) = self.open_dir_checked(&fs, parent)?;
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
        };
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
        let (_dir, entry) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { dir, entry, .. } => (dir, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, .. } => {
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, _) = self.open_dir_checked(&fs, parent)?;
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
        };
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
        self.device.lock().dir_index.remove(&dir.dir_cluster_key());
        dir.create_dir(child).map_err(map_fat_error)?;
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
        let (dir, entry) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { dir, entry, .. } => (dir, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, .. } => {
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, _) = self.open_dir_checked(&fs, parent)?;
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
        };
        if entry.is_dir() {
            return Err(FsError::IsADirectory);
        }
        let start_off = entry.dir_stream_start();
        let end_off = entry.dir_stream_end();
        let short_name = entry.short_name_raw();
        let cluster_key = dir.dir_cluster_key();
        drop(entry);
        let removed = match dir.remove_file_at(start_off, child) {
            Ok(true) => Ok(()),
            Ok(false) => dir.remove(child),
            Err(err) => Err(err),
        };
        if let Err(err) = removed {
            self.device.lock().dir_index.remove(&cluster_key);
            return Err(map_fat_error(err));
        }
        self.remove_indexed_entry(cluster_key, child, start_off, end_off, short_name);
        // Deleting a regular file cannot change any directory path or cluster,
        // so preserve `dir_cache` (avoids wiping parent caches and an extra lock).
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
        let (dir, entry) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { dir, entry, .. } => (dir, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, .. } => {
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, _) = self.open_dir_checked(&fs, parent)?;
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
        };
        if !entry.is_dir() {
            return Err(FsError::NotADirectory);
        }
        drop(entry);
        {
            let mut dev = self.device.lock();
            dev.dir_cache.clear();
            dev.dir_index.clear();
        }
        dir.remove(child).map_err(map_fat_error)?;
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
        self.rename_detailed(src, dst, replace_existing, no_replace)
            .map(|_| ())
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
        let (_dir, entry) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit { dir, entry, .. } => (dir, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, .. } => {
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, _) = self.open_dir_checked(&fs, parent)?;
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (dir, entry)
            }
        };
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
        {
            let fs = self.lock_fs();
            fs.flush_disk().map_err(map_fat_error)?;
        }
        // Release `self.fs` before flushing dirty blocks to the device.
        // `flush_and_barrier` serializes writeback and the media barrier under
        // `flush_mu` while releasing `self.device` across decoupled
        // `write_batch` and `barrier` callbacks so concurrent opens, metadata
        // queries, and cache-hit reads proceed without blocking.
        self.device
            .flush_and_barrier(self.barrier.as_ref())
            .map_err(FsError::Io)
    }
}
