//! Per-directory name index and cached lookup/mutation fast paths for `FatVolume`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use fatfs::Write;
use storage_core::{BlockDevice, StorageError};

use crate::{
    check_dir_walk, entry_matches, find_entry_case_insensitive, normalize_fat_path_cow,
    split_parent_child, FatDisk, FatError, FatFile, FatFs, FatVolume, InnerDir, InnerFile,
};

pub(crate) const MAX_DIR_INDEX_DIRS: usize = 128;
pub(crate) const MAX_DIR_INDEX_ENTRIES_PER_DIR: usize = 16_384;
// Retain decoded slots only for a bounded prefix of each immutable directory.
pub(crate) const MAX_DIR_SNAPSHOTS_PER_DIR: usize = 1024;

pub(crate) struct IndexedDirEntry {
    pub(crate) begin_offset: u64,
    pub(crate) short_alias: Option<String>,
    pub(crate) snapshot: Option<alloc::boxed::Box<fatfs::DirEntrySnapshot>>,
}

#[derive(Default, Eq, PartialEq)]
pub(crate) enum DirNameCoverage {
    #[default]
    Ascii,
    NeedsMediaCheck,
}

#[derive(Default)]
pub(crate) struct CachedDirIndex {
    pub(crate) entries: BTreeMap<String, IndexedDirEntry>,
    pub(crate) short_aliases: BTreeMap<String, String>,
    pub(crate) short_names: BTreeSet<[u8; 11]>,
    pub(crate) free_runs: Vec<(u64, u32)>,
    pub(crate) end_pos: u64,
    pub(crate) stamp: u64,
    pub(crate) snapshot_proof: Option<u64>,
    pub(crate) scan_only: bool,
    pub(crate) name_coverage: DirNameCoverage,
}

impl CachedDirIndex {
    pub(crate) fn disable_index(&mut self) {
        self.scan_only = true;
        self.entries.clear();
        self.short_aliases.clear();
        self.short_names.clear();
        self.free_runs.clear();
    }

    pub(crate) fn insert_entry(
        &mut self,
        file_name: &str,
        short_name_str: &str,
        short_name: [u8; 11],
        begin_offset: u64,
        snapshot: Option<alloc::boxed::Box<fatfs::DirEntrySnapshot>>,
    ) {
        // For negative mutation proofs, FAT's Unicode uppercase fold can
        // otherwise make a non-ASCII LFN match an ASCII spelling.
        if !file_name.is_ascii() || !short_name_str.is_ascii() || !short_name.is_ascii() {
            self.name_coverage = DirNameCoverage::NeedsMediaCheck;
        }
        // A non-ASCII long name can still have an ASCII 8.3 alias.
        let lower = file_name.to_ascii_lowercase();
        let alias = short_name_str.is_ascii().then(|| short_name_str.to_ascii_lowercase())
            .filter(|alias| alias != &lower);
        // Distinct on-media entries can fold to the same key, including
        // lossy UTF-16 names. This index cannot preserve first-match order in
        // an ambiguous directory; keep the authoritative bounded scan.
        if self.short_aliases.contains_key(&lower)
            || alias.as_ref().is_some_and(|alias| self.entries.contains_key(alias))
            || !self.short_names.insert(short_name)
        {
            self.disable_index();
            return;
        }
        if let Some(ref alias) = alias {
            if self.short_aliases.insert(alias.clone(), lower.clone()).is_some() {
                self.disable_index();
                return;
            }
        }
        if self
            .entries
            .insert(
                lower,
                IndexedDirEntry {
                    begin_offset,
                    short_alias: alias,
                    snapshot,
                },
            )
            .is_some()
        {
            self.disable_index();
        }
    }

    pub(crate) fn proves_ascii_absence(&self, name: &str) -> bool {
        !self.scan_only
            && self.name_coverage == DirNameCoverage::Ascii
            && name.is_ascii()
            && self.find(&name.to_ascii_lowercase()).is_none()
    }

    pub(crate) fn has_sfn_collision(&self, candidate: &[u8; 11]) -> bool {
        // The raw short-name generator resolves bit-level collision, but a
        // logical alias must also avoid every long name and existing alias.
        if self.short_names.contains(candidate) || !candidate.is_ascii() {
            return true;
        }
        let base = candidate[..8].iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
        let ext = candidate[8..].iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
        let mut lower = [0_u8; 12];
        lower[..base].copy_from_slice(&candidate[..base]);
        let len = if ext == 0 {
            base
        } else {
            lower[base] = b'.';
            lower[base + 1..base + 1 + ext].copy_from_slice(&candidate[8..8 + ext]);
            base + 1 + ext
        };
        lower[..len].make_ascii_lowercase();
        core::str::from_utf8(&lower[..len]).map_or(true, |name| self.find(name).is_some())
    }

    pub(crate) fn find(&self, lower: &str) -> Option<&IndexedDirEntry> {
        self.entries.get(lower).or_else(|| {
            self.entries.get(self.short_aliases.get(lower)?)
        })
    }
}


pub(crate) enum WarmDirLookup<'a, D: BlockDevice> {
    /// Directory cache missed (or non-ASCII / scan-only index); fall back to full walk.
    Miss,
    /// Directory cluster hit `dir_cache`, but `dir_index` could not answer directly.
    DirOnly {
        dir: InnerDir<'a, D>,
        parent_canon: String,
    },
    /// Both `dir_cache` and `dir_index` answered in a single `self.device.lock()`.
    Hit {
        dir: InnerDir<'a, D>,
        parent_canon: String,
        entry: Result<
            fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
            FatError,
        >,
    },
}

pub(crate) fn lowercase_ascii_into<'a>(
    input: &str,
    stack: &'a mut [u8; 64],
    owned: &'a mut Option<String>,
) -> &'a str {
    if input.len() <= stack.len() {
        for (dst, src) in stack[..input.len()].iter_mut().zip(input.bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        match core::str::from_utf8(&stack[..input.len()]) {
            Ok(lower) => lower,
            Err(_) => owned.insert(input.to_ascii_lowercase()).as_str(),
        }
    } else {
        owned.insert(input.to_ascii_lowercase()).as_str()
    }
}

impl<D: BlockDevice> FatVolume<D> {
    /// Single-lock warm lookup combining `dir_cache`, `dir_index` freshness, and
    /// entry resolution (positive or negative) into one `self.device.lock()`
    /// acquisition instead of three.
    pub(crate) fn open_dir_and_lookup_warm<'a>(
        &self,
        fs: &'a FatFs<D>,
        normalized_dir: &str,
        name: &str,
        for_rename: bool,
    ) -> Result<WarmDirLookup<'a, D>, FatError> {
        let is_root = normalized_dir.is_empty();
        if !is_root && !normalized_dir.is_ascii() {
            return Ok(WarmDirLookup::Miss);
        }
        let name_ascii = name.is_ascii();
        let mut dir_stack = [0_u8; 64];
        let mut dir_owned = None;
        let dir_key = if is_root {
            ""
        } else {
            lowercase_ascii_into(normalized_dir, &mut dir_stack, &mut dir_owned)
        };
        let mut name_stack = [0_u8; 64];
        let mut name_owned = None;
        let name_lower = if name_ascii {
            lowercase_ascii_into(name, &mut name_stack, &mut name_owned)
        } else {
            ""
        };
        let root_dir = is_root.then(|| fs.root_dir());
        let root_cluster_key = root_dir.as_ref().map(|d| d.dir_cluster_key());

        enum FastDecision<'a, D: BlockDevice> {
            Miss,
            DirOnly(Option<u32>, String),
            NotFound(Option<u32>, String),
            Cached(
                InnerDir<'a, D>,
                String,
                fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
            ),
            AtOffset(Option<u32>, u32, String, u64),
        }

        let decision = {
            let mut dev = self.device.lock();
            dev.tick = dev.tick.wrapping_add(1);
            let stamp = dev.tick;
            let (cluster_opt, cluster_key, parent_canon) = if let Some(rk) = root_cluster_key {
                (None, rk, String::new())
            } else {
                let Some(entry) = dev.dir_cache.get_mut(dir_key) else {
                    return Ok(WarmDirLookup::Miss);
                };
                entry.2 = stamp;
                (Some(entry.0), entry.0, entry.1.clone())
            };
            if !name_ascii {
                FastDecision::DirOnly(cluster_opt, parent_canon)
            } else {
                let proof = dev
                    .dir_index
                    .get(&cluster_key)
                    .and_then(|index| index.snapshot_proof);
                if proof.is_some()
                    && dev.device.read_cache_proof().map_err(fatfs::Error::Io)? != proof
                {
                    return Err(fatfs::Error::Io(StorageError::WouldBlock));
                }
                match dev.dir_index.get_mut(&cluster_key) {
                    Some(index)
                        if !index.scan_only
                            && (!for_rename || index.name_coverage == DirNameCoverage::Ascii) =>
                    {
                        index.stamp = stamp;
                        match index.find(name_lower) {
                            None => FastDecision::NotFound(cluster_opt, parent_canon),
                            Some(indexed) => {
                                if let Some(snapshot) = indexed.snapshot.as_deref() {
                                    let dir_opt = match cluster_opt {
                                        None => root_dir.clone(),
                                        Some(cluster) => fs.dir_from_cluster(cluster),
                                    };
                                    match dir_opt {
                                        Some(dir) => {
                                            let entry = dir.cached_entry(snapshot);
                                            FastDecision::Cached(dir, parent_canon, entry)
                                        }
                                        None => FastDecision::Miss,
                                    }
                                } else {
                                    FastDecision::AtOffset(
                                        cluster_opt,
                                        cluster_key,
                                        parent_canon,
                                        indexed.begin_offset,
                                    )
                                }
                            }
                        }
                    }
                    _ => FastDecision::DirOnly(cluster_opt, parent_canon),
                }
            }
        };

        let resolve_dir = |cluster_opt: Option<u32>| -> Option<InnerDir<'a, D>> {
            match cluster_opt {
                None => root_dir.clone(),
                Some(cluster) => fs.dir_from_cluster(cluster),
            }
        };

        match decision {
            FastDecision::Miss => Ok(WarmDirLookup::Miss),
            FastDecision::DirOnly(cluster_opt, parent_canon) => match resolve_dir(cluster_opt) {
                Some(dir) => Ok(WarmDirLookup::DirOnly { dir, parent_canon }),
                None => Ok(WarmDirLookup::Miss),
            },
            FastDecision::NotFound(cluster_opt, parent_canon) => match resolve_dir(cluster_opt) {
                Some(dir) => Ok(WarmDirLookup::Hit {
                    dir,
                    parent_canon,
                    entry: Err(fatfs::Error::NotFound),
                }),
                None => Ok(WarmDirLookup::Miss),
            },
            FastDecision::Cached(dir, parent_canon, entry) => Ok(WarmDirLookup::Hit {
                dir,
                parent_canon,
                entry: Ok(entry),
            }),
            FastDecision::AtOffset(cluster_opt, cluster_key, parent_canon, begin_offset) => {
                let Some(dir) = resolve_dir(cluster_opt) else {
                    return Ok(WarmDirLookup::Miss);
                };
                if let Some(entry) = dir.entry_at(begin_offset)? {
                    if entry_matches(&entry, name) {
                        return Ok(WarmDirLookup::Hit {
                            dir,
                            parent_canon,
                            entry: Ok(entry),
                        });
                    }
                }
                self.device.lock().dir_index.remove(&cluster_key);
                let scanned = if for_rename {
                    dir.find_entry_bounded(name, self.max_dir_entries())
                } else {
                    find_entry_case_insensitive(&dir, name, self.max_dir_entries())
                };
                Ok(WarmDirLookup::Hit {
                    dir,
                    parent_canon,
                    entry: scanned,
                })
            }
        }
    }

    pub(crate) fn ensure_dir_indexed(&self, dir: &InnerDir<'_, D>, cluster_key: u32) -> Result<(), FatError> {
        {
            let mut dev = self.device.lock();
            dev.tick = dev.tick.wrapping_add(1);
            let stamp = dev.tick;
            if let Some(index) = dev.dir_index.get_mut(&cluster_key) {
                index.stamp = stamp;
                return Ok(());
            }
        }
        let limit = self.max_dir_entries();
        let max_raw_slots = limit.saturating_mul(21).max(65_536);
        let snapshot_proof = if self.read_only {
            self.device.lock().device.read_cache_proof().map_err(fatfs::Error::Io)?
        } else {
            None
        };
        let mut index = CachedDirIndex { snapshot_proof, ..Default::default() };
        let mut seen = 0usize;
        let (free_runs, end_pos) = dir.scan_slots(max_raw_slots, |entry| {
            check_dir_walk(seen, limit)?;
            seen += 1;
            if !index.scan_only {
                if index.entries.len() >= MAX_DIR_INDEX_ENTRIES_PER_DIR {
                    index.disable_index();
                } else {
                    let name = entry.file_name();
                    let short_str = entry.short_file_name();
                    index.insert_entry(
                        &name,
                        &short_str,
                        entry.short_name_raw(),
                        entry.dir_stream_start(),
                        (snapshot_proof.is_some() && seen <= MAX_DIR_SNAPSHOTS_PER_DIR)
                            .then(|| alloc::boxed::Box::new(entry.snapshot())),
                    );
                }
            }
            Ok(())
        })?;
        if !index.scan_only {
            index.free_runs = free_runs;
            index.end_pos = end_pos;
        }
        let mut dev = self.device.lock();
        if snapshot_proof.is_some()
            && dev.device.read_cache_proof().map_err(fatfs::Error::Io)? != snapshot_proof
        {
            return Err(fatfs::Error::Io(StorageError::WouldBlock));
        }
        if dev.dir_index.len() >= MAX_DIR_INDEX_DIRS {
            if let Some((&victim, _)) = dev.dir_index.iter().min_by_key(|(_, index)| index.stamp) {
                dev.dir_index.remove(&victim);
            }
        }
        index.stamp = dev.tick;
        dev.dir_index.insert(cluster_key, index);
        Ok(())
    }

    pub(crate) fn lookup_entry_in_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        name: &str,
    ) -> Result<
        fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        FatError,
    > {
        self.lookup_in_dir_with_authority(dir, name, false)
    }

    pub(crate) fn lookup_rename_entry_in_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        name: &str,
    ) -> Result<
        fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        FatError,
    > {
        self.lookup_in_dir_with_authority(dir, name, true)
    }

    fn lookup_in_dir_with_authority<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        name: &str,
        for_rename: bool,
    ) -> Result<
        fatfs::DirEntry<'a, FatDisk<D>, fatfs::DefaultTimeProvider, fatfs::LossyOemCpConverter>,
        FatError,
    > {
        let scan = || {
            if for_rename {
                dir.find_entry_bounded(name, self.max_dir_entries())
            } else {
                find_entry_case_insensitive(dir, name, self.max_dir_entries())
            }
        };
        if !name.is_ascii() {
            return scan();
        }
        let cluster_key = dir.dir_cluster_key();
        self.ensure_dir_indexed(dir, cluster_key)?;
        let mut lower_buf = [0_u8; 64];
        let mut lower_owned = None;
        let lower = lowercase_ascii_into(name, &mut lower_buf, &mut lower_owned);
        let loc = {
            let mut dev = self.device.lock();
            // Linearize a cached lookup (including a negative result) against
            // the same proof that admitted its immutable directory snapshot.
            let proof = dev.dir_index.get(&cluster_key).and_then(|index| index.snapshot_proof);
            if proof.is_some() && dev.device.read_cache_proof().map_err(fatfs::Error::Io)? != proof {
                return Err(fatfs::Error::Io(StorageError::WouldBlock));
            }
            match dev.dir_index.get(&cluster_key) {
                Some(index) if !index.scan_only
                    && (!for_rename || index.name_coverage == DirNameCoverage::Ascii) => Some(index.find(lower).map(|entry| {
                    let cached = entry.snapshot.as_deref().map(|snapshot| dir.cached_entry(snapshot));
                    (entry.begin_offset, cached)
                })),
                _ => None,
            }
        };
        let Some(begin_opt) = loc else {
            return scan();
        };
        let Some((begin_offset, cached)) = begin_opt else {
            return Err(fatfs::Error::NotFound);
        };
        if let Some(entry) = cached {
            return Ok(entry);
        }
        if let Some(entry) = dir.entry_at(begin_offset)? {
            if entry_matches(&entry, name) {
                return Ok(entry);
            }
        }
        self.device.lock().dir_index.remove(&cluster_key);
        scan()
    }

    pub(crate) fn create_file_in_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        child: &str,
    ) -> Result<(), FatError> {
        self.create_file_in_dir_inner(dir, child, false)
    }

    pub(crate) fn create_file_in_indexed_dir<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        child: &str,
    ) -> Result<(), FatError> {
        self.create_file_in_dir_inner(dir, child, true)
    }

    fn create_file_in_dir_inner<'a>(
        &self,
        dir: &InnerDir<'a, D>,
        child: &str,
        already_indexed: bool,
    ) -> Result<(), FatError> {
        let cluster_key = dir.dir_cluster_key();
        if !child.is_ascii() {
            // Drop the proof before the fallback mutates media; even an error
            // can leave a partially landed directory change.
            self.device.lock().dir_index.remove(&cluster_key);
            let mut file = dir.create_file(child)?;
            file.flush()?;
            return Ok(());
        }
        if !already_indexed {
            self.ensure_dir_indexed(dir, cluster_key)?;
        }
        let needed_slots = (child.encode_utf16().count().div_ceil(13) as u32).saturating_add(1);
        let plan = {
            let dev = self.device.lock();
            match dev.dir_index.get(&cluster_key) {
                Some(index) if !index.scan_only && index.entries.len() < MAX_DIR_INDEX_ENTRIES_PER_DIR => {
                    let sfn = dir.generate_short_name_with(child, |cand| index.short_names.contains(cand))?;
                    let free_run_idx = index
                        .free_runs
                        .iter()
                        .position(|&(_, count)| count >= needed_slots);
                    let start_pos = match free_run_idx {
                        Some(idx) => index.free_runs[idx].0,
                        None => index.end_pos,
                    };
                    Some((sfn, free_run_idx, start_pos))
                }
                _ => None,
            }
        };
        let Some((short_name, free_run_idx, start_pos)) = plan else {
            // Drop the proof before the fallback mutates media; even an error
            // can leave a partially landed directory change.
            self.device.lock().dir_index.remove(&cluster_key);
            let mut file = dir.create_file(child)?;
            file.flush()?;
            return Ok(());
        };
        let entry = match dir.write_new_file_at(child, short_name, start_pos) {
            Ok(entry) => entry,
            Err(err) => {
                self.device.lock().dir_index.remove(&cluster_key);
                return Err(err);
            }
        };
        let mut dev = self.device.lock();
        if let Some(index) = dev.dir_index.get_mut(&cluster_key) {
            match free_run_idx {
                Some(idx) if idx < index.free_runs.len() => {
                    let (run_off, run_count) = index.free_runs[idx];
                    if run_count == needed_slots {
                        index.free_runs.swap_remove(idx);
                    } else {
                        index.free_runs[idx] = (
                            run_off + u64::from(needed_slots) * 32,
                            run_count - needed_slots,
                        );
                    }
                }
                _ => {
                    index.end_pos = entry.dir_stream_end();
                }
            }
            let exact_name = entry.file_name();
            let short_str = entry.short_file_name();
            index.insert_entry(
                &exact_name,
                &short_str,
                entry.short_name_raw(),
                entry.dir_stream_start(),
                None,
            );
        }
        Ok(())
    }

    /// Drops any cached `DirEntrySnapshot` for an existing indexed entry whose
    /// SFN metadata was overwritten in place (same name, short name, and slot).
    pub(crate) fn invalidate_indexed_entry_snapshot(
        &self,
        cluster_key: u32,
        exact_name: &str,
        begin_offset: u64,
    ) {
        let mut dev = self.device.lock();
        let Some(index) = dev.dir_index.get_mut(&cluster_key) else {
            return;
        };
        if index.scan_only {
            dev.dir_index.remove(&cluster_key);
            return;
        }
        let mut lower_stack = [0_u8; 64];
        let mut lower_owned = None;
        let lower = lowercase_ascii_into(exact_name, &mut lower_stack, &mut lower_owned);
        match index.entries.get_mut(lower) {
            Some(entry) if entry.begin_offset == begin_offset => {
                entry.snapshot = None;
            }
            _ => {
                dev.dir_index.remove(&cluster_key);
            }
        }
    }

    /// Plans an O(1) indexed directory insertion for `dst_name` when `dst_cluster`
    /// has a complete ASCII-covering `CachedDirIndex` proving `dst_name` is absent.
    pub(crate) fn plan_indexed_file_insert<'a>(
        &self,
        dst_dir: &InnerDir<'a, D>,
        dst_cluster: u32,
        dst_name: &str,
    ) -> Result<Option<([u8; 11], Option<usize>, u64, u32)>, FatError> {
        if !dst_name.is_ascii() {
            return Ok(None);
        }
        let needed_slots = (dst_name.encode_utf16().count().div_ceil(13) as u32).saturating_add(1);
        let dev = self.device.lock();
        match dev.dir_index.get(&dst_cluster) {
            Some(index)
                if index.proves_ascii_absence(dst_name)
                    && index.entries.len() < MAX_DIR_INDEX_ENTRIES_PER_DIR =>
            {
                let sfn = dst_dir.generate_short_name_with(dst_name, |cand| {
                    index.has_sfn_collision(cand)
                })?;
                let free_run_idx = index
                    .free_runs
                    .iter()
                    .position(|&(_, count)| count >= needed_slots);
                let start_pos = match free_run_idx {
                    Some(idx) => index.free_runs[idx].0,
                    None => index.end_pos,
                };
                Ok(Some((sfn, free_run_idx, start_pos, needed_slots)))
            }
            _ => Ok(None),
        }
    }

    /// Commits a previously planned indexed directory insertion after media write.
    pub(crate) fn commit_indexed_file_insert(
        &self,
        dst_cluster: u32,
        free_run_idx: Option<usize>,
        needed_slots: u32,
        exact_name: &str,
        short_str: &str,
        short_name: [u8; 11],
        start_offset: u64,
        end_offset: u64,
    ) {
        let mut dev = self.device.lock();
        if let Some(index) = dev.dir_index.get_mut(&dst_cluster) {
            if index.scan_only {
                dev.dir_index.remove(&dst_cluster);
                return;
            }
            match free_run_idx {
                Some(idx) if idx < index.free_runs.len() => {
                    let (run_off, run_count) = index.free_runs[idx];
                    if run_count == needed_slots {
                        index.free_runs.swap_remove(idx);
                    } else {
                        index.free_runs[idx] = (
                            run_off + u64::from(needed_slots) * 32,
                            run_count - needed_slots,
                        );
                    }
                }
                _ => {
                    index.end_pos = end_offset;
                }
            }
            index.insert_entry(exact_name, short_str, short_name, start_offset, None);
        }
    }

    pub(crate) fn remove_indexed_entry(
        &self,
        cluster_key: u32,
        child: &str,
        start_offset: u64,
        end_offset: u64,
        short_name: [u8; 11],
    ) {
        let mut dev = self.device.lock();
        let Some(index) = dev.dir_index.get_mut(&cluster_key) else {
            return;
        };
        if index.scan_only {
            dev.dir_index.remove(&cluster_key);
            return;
        }
        let mut lower_stack = [0_u8; 64];
        let mut lower_owned = None;
        let lower = lowercase_ascii_into(child, &mut lower_stack, &mut lower_owned);
        let removed_entry = if let Some(entry) = index.entries.remove(lower) {
            Some(entry)
        } else if let Some(canon_lower) = index.short_aliases.remove(lower) {
            index.entries.remove(&canon_lower)
        } else {
            None
        };
        if let Some(entry) = removed_entry {
            if let Some(alias) = entry.short_alias {
                if alias != lower {
                    index.short_aliases.remove(&alias);
                }
            }
        }
        index.short_names.remove(&short_name);
        let slots = ((end_offset.saturating_sub(start_offset)) / 32) as u32;
        if slots > 0 {
            if end_offset == index.end_pos {
                index.end_pos = start_offset;
                // Fold any adjacent trailing free runs back into `end_pos` so
                // repeated create+unlink cycles never accumulate free-list gaps.
                loop {
                    let Some(pos) = index.free_runs.iter().position(|&(off, count)| {
                        off + u64::from(count) * 32 == index.end_pos
                    }) else {
                        break;
                    };
                    let (off, _) = index.free_runs.swap_remove(pos);
                    index.end_pos = off;
                }
            } else {
                // Coalesce with an existing adjacent free run if present.
                let mut merged_start = start_offset;
                let mut merged_slots = slots;
                let mut i = 0;
                while i < index.free_runs.len() {
                    let (off, count) = index.free_runs[i];
                    let run_end = off + u64::from(count) * 32;
                    let merged_end = merged_start + u64::from(merged_slots) * 32;
                    if run_end == merged_start {
                        merged_start = off;
                        merged_slots = merged_slots.saturating_add(count);
                        index.free_runs.swap_remove(i);
                    } else if off == merged_end {
                        merged_slots = merged_slots.saturating_add(count);
                        index.free_runs.swap_remove(i);
                    } else {
                        i += 1;
                    }
                }
                if merged_start + u64::from(merged_slots) * 32 == index.end_pos {
                    index.end_pos = merged_start;
                } else {
                    index.free_runs.push((merged_start, merged_slots));
                }
            }
        }
    }

    pub(crate) fn open_file_with_len_indexed_in<'a>(
        &self,
        fs: &'a FatFs<D>,
        path: &str,
    ) -> Result<(FatFile<'a, D>, u64), FatError> {
        let normalized = normalize_fat_path_cow(path);
        let (parent, child) =
            split_parent_child(normalized.as_ref()).ok_or(fatfs::Error::InvalidInput)?;
        let limit = self.max_dir_entries();
        let mut dir = fs.root_dir();
        for component in parent.split('/').filter(|c| !c.is_empty()) {
            check_dir_walk(0, limit)?;
            let entry = self.lookup_entry_in_dir(&dir, component)?;
            if !entry.is_dir() {
                return Err(fatfs::Error::InvalidInput);
            }
            dir = entry.to_dir();
        }
        let entry = self.lookup_entry_in_dir(&dir, child)?;
        if entry.is_dir() {
            return Err(fatfs::Error::InvalidInput);
        }
        let len = entry.len();
        Ok((FatFile(entry.to_file()), len))
    }

    pub(crate) fn open_file_with_len_in<'a>(
        fs: &'a FatFs<D>,
        limit: u64,
        path: &str,
    ) -> Result<(FatFile<'a, D>, u64), FatError> {
        let normalized = normalize_fat_path_cow(path);
        let mut components = normalized
            .split('/')
            .filter(|component| !component.is_empty());
        let Some(first) = components.next() else {
            return Err(fatfs::Error::InvalidInput);
        };

        let mut dir = fs.root_dir();
        let mut component = first;
        loop {
            let next = components.next();
            let want_dir = next.is_some();
            let entry = find_entry_case_insensitive(&dir, component, limit)?;
            if let Some(next_component) = next {
                if !entry.is_dir() {
                    return Err(fatfs::Error::InvalidInput);
                }
                dir = entry.to_dir();
                component = next_component;
                continue;
            }

            if entry.is_dir() {
                return Err(fatfs::Error::InvalidInput);
            }
            let len = entry.len();
            return Ok((FatFile(entry.to_file()), len));
        }
    }
}
