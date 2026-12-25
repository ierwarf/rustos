//! Low-level `FatVolume` node open, metadata, directory, symlink, and orphan operations.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::min;

use fatfs::{FileAttributes, Read, Seek, SeekFrom, Write};
use storage_core::fs::{
    dos_attrs, FsCreateAttrs, FsError, FsMetadata, FsNodeKind, FsOpenOptions, FsTimestamp,
};
use storage_core::BlockDevice;

use super::{
    append_canonical, datetime_to_timestamp, entry_to_metadata, is_orphan_file_name,
    map_fat_error, node_id_for_canonical, read_symlink_target_from_entry, root_metadata,
    timestamp_to_date, timestamp_to_datetime, validate_fat_symlink_target, FatOpenOutcome,
    FAT_MAX_NAME_LEN, FAT_SYMLINK_MAGIC, ORPHAN_DIR_NAME, ZERO_FILL_CHUNK,
};
use crate::{
    check_dir_walk, normalize_fat_path_cow, split_parent_child, FatDisk, FatFs, FatVolume,
    InnerDir, WarmDirLookup, FILE_READ_CHUNK_CAP,
};
use storage_core::StorageError;

impl<D: BlockDevice> FatVolume<D> {
    /// Opens or creates `path` in a single directory walk/lookup and returns
    /// whether the entry was newly created together with its parent directory's
    /// canonical `node_id`.
    pub fn open_prepare_detailed(
        &self,
        path: &str,
        opts: FsOpenOptions,
    ) -> Result<FatOpenOutcome, FsError> {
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
            return Ok(FatOpenOutcome {
                metadata: root_metadata(self.read_only),
                created: false,
                parent_node_id: 0,
            });
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let cluster_size = u64::from(fs.cluster_size());
        let (dir, parent_canon, lookup) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit {
                dir,
                parent_canon,
                entry,
            } => (dir, parent_canon, entry),
            crate::WarmDirLookup::DirOnly { dir, parent_canon } => {
                let entry = self.lookup_entry_in_dir(&dir, child);
                (dir, parent_canon, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, parent_canon) = self.open_dir_checked(&fs, parent)?;
                let entry = self.lookup_entry_in_dir(&dir, child);
                (dir, parent_canon, entry)
            }
        };
        let parent_node_id = node_id_for_canonical(&parent_canon);
        let limit = self.max_dir_entries();
        match lookup {
            Ok(entry) => {
                if opts.create_new {
                    return Err(FsError::AlreadyExists);
                }
                if entry.is_dir() {
                    if opts.write || opts.truncate || opts.append {
                        return Err(FsError::IsADirectory);
                    }
                    let canon = append_canonical(&parent_canon, &entry.file_name());
                    return Ok(FatOpenOutcome {
                        metadata: entry_to_metadata(&entry, &canon, cluster_size, self.read_only),
                        created: false,
                        parent_node_id,
                    });
                }
                if (opts.write || opts.truncate || opts.append)
                    && entry.attributes().contains(FileAttributes::READ_ONLY)
                {
                    return Err(FsError::PermissionDenied);
                }
                let canon = append_canonical(&parent_canon, &entry.file_name());
                let mut meta = entry_to_metadata(&entry, &canon, cluster_size, self.read_only);
                if meta.kind == FsNodeKind::Symlink {
                    return Ok(FatOpenOutcome {
                        metadata: meta,
                        created: false,
                        parent_node_id,
                    });
                }
                if opts.truncate {
                    let mut file = entry.to_file();
                    file.truncate().map_err(map_fat_error)?;
                    file.flush().map_err(map_fat_error)?;
                    meta.len = 0;
                    meta.allocation_size = 0;
                }
                Ok(FatOpenOutcome {
                    metadata: meta,
                    created: false,
                    parent_node_id,
                })
            }
            Err(fatfs::Error::NotFound) => {
                if !(opts.create || opts.create_new) {
                    return Err(FsError::NotFound);
                }
                let _ = limit;
                if child.is_ascii() {
                    self.create_file_in_indexed_dir(&dir, child).map_err(map_fat_error)?;
                } else {
                    self.create_file_in_dir(&dir, child).map_err(map_fat_error)?;
                }
                let canon = append_canonical(&parent_canon, child);
                Ok(FatOpenOutcome {
                    metadata: FsMetadata {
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
                    },
                    created: true,
                    parent_node_id,
                })
            }
            Err(err) => Err(map_fat_error(err)),
        }
    }

    /// Resolves `path`'s metadata and its parent directory's canonical `node_id`
    /// in a single warm directory lookup.
    pub fn metadata_and_parent(&self, path: &str) -> Result<(FsMetadata, u64), FsError> {
        let normalized = normalize_fat_path_cow(path);
        if normalized.is_empty() {
            return Ok((root_metadata(self.read_only), 0));
        }
        let (parent, child) = split_parent_child(normalized.as_ref()).ok_or(FsError::InvalidInput)?;
        let fs = self.lock_fs();
        let cluster_size = u64::from(fs.cluster_size());
        let (parent_canon, entry) = match self
            .open_dir_and_lookup_warm(&fs, parent, child, false)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit {
                parent_canon,
                entry,
                ..
            } => (parent_canon, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, parent_canon } => {
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (parent_canon, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, parent_canon) = self.open_dir_checked(&fs, parent)?;
                let entry = self
                    .lookup_entry_in_dir(&dir, child)
                    .map_err(map_fat_error)?;
                (parent_canon, entry)
            }
        };
        let parent_node_id = node_id_for_canonical(&parent_canon);
        let canon = append_canonical(&parent_canon, &entry.file_name());
        Ok((
            entry_to_metadata(&entry, &canon, cluster_size, self.read_only),
            parent_node_id,
        ))
    }

    pub(super) fn open_dir_checked<'a>(
        &self,
        fs: &'a FatFs<D>,
        normalized_dir: &str,
    ) -> Result<(InnerDir<'a, D>, String), FsError> {
        if normalized_dir.is_empty() {
            return Ok((fs.root_dir(), String::new()));
        }
        let key = normalized_dir.to_ascii_lowercase();
        let cached = {
            let mut dev = self.device.lock();
            dev.tick = dev.tick.wrapping_add(1);
            let stamp = dev.tick;
            dev.dir_cache.get_mut(&key).map(|entry| {
                entry.2 = stamp;
                (entry.0, entry.1.clone())
            })
        };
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
                dev.tick = dev.tick.wrapping_add(1);
                let stamp = dev.tick;
                if dev.dir_cache.len() >= 1024
                    && !dev.dir_cache.contains_key(&cur_lower)
                    && let Some(victim) = dev
                        .dir_cache
                        .iter()
                        .min_by_key(|(_, (_, _, entry_stamp))| *entry_stamp)
                        .map(|(k, _)| k.clone())
                {
                    dev.dir_cache.remove(&victim);
                }
                dev.dir_cache
                    .insert(cur_lower.clone(), (cluster, canonical.clone(), stamp));
            }
            dir = entry.to_dir();
        }
        Ok((dir, canonical))
    }

    /// Cuts a file back to `len` after a failed extension (best effort: the
    /// error being reported is the original one).
    pub(super) fn rollback_growth(
        file: &mut fatfs::File<'_, crate::FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        len: u64,
    ) {
        if file.seek(SeekFrom::Start(len)).is_ok() {
            let _ = file.truncate();
        }
    }

    pub(super) fn zero_fill(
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

    /// Renames `src` to `dst` in a single lookup/lock and reports whether the
    /// moved entry was a directory so callers can avoid subtree cache scans
    /// for regular files.
    pub fn rename_detailed(
        &self,
        src: &str,
        dst: &str,
        replace_existing: bool,
        no_replace: bool,
    ) -> Result<bool, FsError> {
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
        let (src_dir, src_parent_canon, src_entry) = match self
            .open_dir_and_lookup_warm(&fs, src_parent, src_name, true)
            .map_err(map_fat_error)?
        {
            crate::WarmDirLookup::Hit {
                dir,
                parent_canon,
                entry,
            } => (dir, parent_canon, entry.map_err(map_fat_error)?),
            crate::WarmDirLookup::DirOnly { dir, parent_canon } => {
                let entry = self
                    .lookup_rename_entry_in_dir(&dir, src_name)
                    .map_err(map_fat_error)?;
                (dir, parent_canon, entry)
            }
            crate::WarmDirLookup::Miss => {
                let (dir, parent_canon) = self.open_dir_checked(&fs, src_parent)?;
                let entry = self
                    .lookup_rename_entry_in_dir(&dir, src_name)
                    .map_err(map_fat_error)?;
                (dir, parent_canon, entry)
            }
        };
        let src_is_dir = src_entry.is_dir();
        let src_exact = src_entry.file_name();
        let src_canon = append_canonical(&src_parent_canon, &src_exact);
        let src_slot = src_entry.dir_stream_start();
        let src_end = src_entry.dir_stream_end();
        let src_sfn = src_entry.short_name_raw();
        drop(src_entry);

        let same_parent = src_parent == dst_parent;
        let (dst_dir, dst_parent_canon, pre_dst_lookup) = if same_parent {
            (src_dir.clone(), src_parent_canon, None)
        } else {
            match self
                .open_dir_and_lookup_warm(&fs, dst_parent, dst_name, true)
                .map_err(map_fat_error)?
            {
                crate::WarmDirLookup::Hit {
                    dir,
                    parent_canon,
                    entry,
                } => (dir, parent_canon, Some(entry)),
                crate::WarmDirLookup::DirOnly { dir, parent_canon } => (dir, parent_canon, None),
                crate::WarmDirLookup::Miss => {
                    let (dir, parent_canon) = self.open_dir_checked(&fs, dst_parent)?;
                    (dir, parent_canon, None)
                }
            }
        };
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
        let src_cluster = src_dir.dir_cluster_key();
        let dst_cluster = dst_dir.dir_cluster_key();
        let invalidate_mutation = || {
            let mut dev = self.device.lock();
            if src_is_dir {
                // A moved directory can change path-cache keys and parent
                // relationships of entries reached through independent aliases.
                dev.dir_cache.clear();
                dev.dir_index.clear();
            } else {
                // File moves change directory slots only in the two parents;
                // ancestor directory names and other directory indices stand.
                dev.dir_index.remove(&src_cluster);
                dev.dir_index.remove(&dst_cluster);
            }
        };
        let dst_lookup = match pre_dst_lookup {
            Some(entry) => entry,
            None => self.lookup_rename_entry_in_dir(&dst_dir, dst_name),
        };
        match dst_lookup {
            Ok(dst_entry) => {
                let dst_exact = dst_entry.file_name();
                let dst_canon = append_canonical(&dst_parent_canon, &dst_exact);
                if dst_canon == src_canon {
                    if no_replace {
                        return Err(FsError::AlreadyExists);
                    }
                    return Ok(src_is_dir);
                }
                if no_replace || !replace_existing {
                    return Err(FsError::AlreadyExists);
                }
                let dst_is_dir = dst_entry.is_dir();
                let dst_slot = dst_entry.dir_stream_start();
                let dst_end = dst_entry.dir_stream_end();
                let dst_sfn = dst_entry.short_name_raw();
                drop(dst_entry);
                if dst_is_dir && !src_is_dir {
                    return Err(FsError::IsADirectory);
                }
                if !dst_is_dir && src_is_dir {
                    return Err(FsError::NotADirectory);
                }
                if !src_is_dir && !dst_is_dir && dst_exact == dst_name {
                    match src_dir.replace_file_entry_in_place(
                        src_slot,
                        src_name,
                        &dst_dir,
                        dst_slot,
                        dst_name,
                    ) {
                        Ok(true) => {
                            if let Err(err) = fs.flush_disk() {
                                invalidate_mutation();
                                return Err(map_fat_error(err));
                            }
                            self.remove_indexed_entry(
                                src_cluster,
                                &src_exact,
                                src_slot,
                                src_end,
                                src_sfn,
                            );
                            self.invalidate_indexed_entry_snapshot(
                                dst_cluster,
                                &dst_exact,
                                dst_slot,
                            );
                            return Ok(false);
                        }
                        Ok(false) => {}
                        Err(err) => {
                            invalidate_mutation();
                            return Err(map_fat_error(err));
                        }
                    }
                }
                let removed = if !dst_is_dir {
                    match dst_dir.remove_file_at(dst_slot, dst_name) {
                        Ok(true) => Ok(()),
                        Ok(false) => dst_dir.remove(dst_name),
                        Err(err) => Err(err),
                    }
                } else {
                    dst_dir.remove(dst_name)
                };
                if let Err(err) = removed {
                    // The media may have changed before an I/O error.
                    invalidate_mutation();
                    return Err(map_fat_error(err));
                }
                if !dst_is_dir {
                    self.remove_indexed_entry(
                        dst_cluster,
                        &dst_exact,
                        dst_slot,
                        dst_end,
                        dst_sfn,
                    );
                }
            }
            Err(fatfs::Error::NotFound) => {
                if same_parent && !src_is_dir && src_name.is_ascii() && dst_name.is_ascii() {
                    // Use the negative lookup only if this complete index
                    // can reproduce the media lookup's ASCII fold exactly.
                    // Source slot identity is still verified in the adapter.
                    let verified_sfn = {
                        let dev = self.device.lock();
                        dev.dir_index.get(&src_cluster).and_then(|index| {
                            if !index.proves_ascii_absence(dst_name) {
                                return None;
                            }
                            src_dir.generate_short_name_with(dst_name, |candidate| {
                                index.has_sfn_collision(candidate)
                            }).ok()
                        })
                    };
                    match src_dir.rewrite_file_name_in_place(src_slot, src_name, dst_name, verified_sfn) {
                        Ok(Some(entry)) => {
                            if let Err(err) = fs.flush_disk() {
                                invalidate_mutation();
                                return Err(map_fat_error(err));
                            }
                            let mut dev = self.device.lock();
                            if let Some(index) = dev.dir_index.get_mut(&src_cluster) {
                                if !index.scan_only {
                                    let key = src_exact.to_ascii_lowercase();
                                    match index.entries.remove(&key) {
                                        Some(old) if old.begin_offset == src_slot => {
                                            if let Some(alias) = old.short_alias {
                                                index.short_aliases.remove(&alias);
                                            }
                                            index.short_names.remove(&src_sfn);
                                            index.insert_entry(
                                                &entry.file_name(),
                                                &entry.short_file_name(),
                                                entry.short_name_raw(),
                                                src_slot,
                                                None,
                                            );
                                        }
                                        _ => {
                                            dev.dir_index.remove(&src_cluster);
                                        }
                                    }
                                }
                            }
                            return Ok(false);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            invalidate_mutation();
                            return Err(map_fat_error(err));
                        }
                    }
                }
            }
            Err(err) => return Err(map_fat_error(err)),
        }

        if !src_is_dir {
            if let Some((short_name, free_run_idx, start_pos, needed_slots)) = self
                .plan_indexed_file_insert(&dst_dir, dst_cluster, dst_name)
                .map_err(map_fat_error)?
            {
                match src_dir.move_file_entry_at(
                    src_slot,
                    src_name,
                    &dst_dir,
                    dst_name,
                    short_name,
                    start_pos,
                ) {
                    Ok(Some(entry)) => {
                        if let Err(err) = fs.flush_disk() {
                            invalidate_mutation();
                            return Err(map_fat_error(err));
                        }
                        let new_exact = entry.file_name();
                        let new_short_str = entry.short_file_name();
                        let new_sfn = entry.short_name_raw();
                        let new_start = entry.dir_stream_start();
                        let new_end = entry.dir_stream_end();
                        drop(entry);
                        self.commit_indexed_file_insert(
                            dst_cluster,
                            free_run_idx,
                            needed_slots,
                            &new_exact,
                            &new_short_str,
                            new_sfn,
                            new_start,
                            new_end,
                        );
                        self.remove_indexed_entry(
                            src_cluster,
                            &src_exact,
                            src_slot,
                            src_end,
                            src_sfn,
                        );
                        return Ok(false);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        invalidate_mutation();
                        return Err(map_fat_error(err));
                    }
                }
            }
        }

        let renamed = src_dir.rename(src_name, &dst_dir, dst_name);
        invalidate_mutation();
        renamed.map_err(map_fat_error)?;
        fs.flush_disk().map_err(map_fat_error)?;
        Ok(src_is_dir)
    }
}

/// Remove leaked orphan files left in [`ORPHAN_DIR_NAME`] by an unclean stop.
///
/// Only non-directory entries matching [`is_orphan_file_name`] are removed;
/// unrelated files and subdirectories are preserved. Read-only volumes are
/// left untouched and report `Ok(0)`.
impl<D: BlockDevice + Send + 'static> FatVolume<D> {
    pub fn cleanup_orphans(&self) -> Result<usize, FsError> {
        if self.read_only {
            return Ok(0);
        }
        let fs = self.lock_fs();
        let root = fs.root_dir();
        let orphan_entry = match self.lookup_entry_in_dir(&root, ORPHAN_DIR_NAME) {
            Ok(entry) => entry,
            Err(fatfs::Error::NotFound) => return Ok(0),
            Err(err) => return Err(map_fat_error(err)),
        };
        if !orphan_entry.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let orphan_dir = orphan_entry.to_dir();
        drop(orphan_entry);
        let limit = self.max_dir_entries();
        let mut stale = Vec::new();
        for (seen, entry_result) in orphan_dir.iter().enumerate() {
            check_dir_walk(seen, limit).map_err(map_fat_error)?;
            let entry = entry_result.map_err(map_fat_error)?;
            if entry.is_dir() {
                continue;
            }
            let name = entry.file_name();
            if is_orphan_file_name(&name) {
                stale.push(name);
            }
        }
        let mut removed = 0usize;
        for name in &stale {
            match orphan_dir.remove(name) {
                Ok(()) => removed += 1,
                Err(fatfs::Error::NotFound) => {}
                Err(err) => {
                    self.device.lock().dir_index.remove(&orphan_dir.dir_cluster_key());
                    return Err(map_fat_error(err));
                }
            }
        }
        if removed != 0 {
            self.device.lock().dir_index.remove(&orphan_dir.dir_cluster_key());
            fs.flush_disk().map_err(map_fat_error)?;
        }
        Ok(removed)
    }
}
