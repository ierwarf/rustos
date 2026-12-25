//! Direct population of a freshly formatted FAT16/FAT32 boot volume.
//!
//! `fatfs` formats the volume (so the boot sector and geometry stay its own),
//! then this module lays out the whole tree from memory: directories, both FAT
//! copies and `FSInfo` are written once, and file bytes go straight from the
//! staged host file into their final clusters with `copy_file_range`. Going
//! through `fatfs` file by file instead re-walked the directory chain for every
//! path component and pushed every payload byte through its unoptimised debug
//! build, which cost minutes for a ~1 GiB image.
//!
//! The layout is a pure function of the sorted file list: directories first
//! (depth-first, children by name), then every file as one contiguous run in
//! path order, fixed FAT epoch. Verification does not trust the writer: it
//! mounts the result with `fatfs`, walks it, and compares each file's extents
//! against its source.

use anyhow::{Context, Result, anyhow, bail};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

use super::{CachedDiskIo, ImageFile};

const DIR_ENTRY_BYTES: usize = 32;
const SFN_BYTES: usize = 11;
const LFN_CHARS_PER_ENTRY: usize = 13;
const MAX_LONG_NAME_UNITS: usize = 255;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LONG_NAME: u8 = 0x0f;
const FSINFO_LEAD_SIGNATURE: u32 = 0x4161_5252;
const FSINFO_STRUCT_SIGNATURE: u32 = 0x6141_7272;
const COPY_FALLBACK_BYTES: usize = 1 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FatKind {
    Fat16,
    Fat32,
}

/// Geometry read back from the boot sector `fatfs` just wrote.
#[derive(Debug)]
struct Geometry {
    kind: FatKind,
    bytes_per_sector: u64,
    sectors_per_cluster: u64,
    reserved_sectors: u64,
    fat_count: u64,
    fat_sectors: u64,
    root_entries: u64,
    root_cluster: u32,
    fsinfo_sector: u64,
    backup_boot_sector: u64,
    data_start_sector: u64,
    cluster_count: u32,
}

impl Geometry {
    fn parse(boot: &[u8; 512]) -> Result<Self> {
        let u16_at = |at: usize| u64::from(u16::from_le_bytes([boot[at], boot[at + 1]]));
        let u32_at =
            |at: usize| u64::from(u32::from_le_bytes([boot[at], boot[at + 1], boot[at + 2], boot[at + 3]]));
        let bytes_per_sector = u16_at(11);
        let sectors_per_cluster = u64::from(boot[13]);
        let reserved_sectors = u16_at(14);
        let fat_count = u64::from(boot[16]);
        let root_entries = u16_at(17);
        let total_sectors = if u16_at(19) != 0 { u16_at(19) } else { u32_at(32) };
        let fat_sectors = if u16_at(22) != 0 { u16_at(22) } else { u32_at(36) };
        if bytes_per_sector == 0
            || !bytes_per_sector.is_power_of_two()
            || sectors_per_cluster == 0
            || fat_count == 0
            || fat_sectors == 0
            || total_sectors == 0
        {
            bail!("boot sector does not describe a FAT volume");
        }
        let root_dir_sectors = (root_entries * DIR_ENTRY_BYTES as u64).div_ceil(bytes_per_sector);
        let data_start_sector = reserved_sectors + fat_count * fat_sectors + root_dir_sectors;
        let data_sectors = total_sectors
            .checked_sub(data_start_sector)
            .context("FAT metadata is larger than the volume")?;
        let cluster_count = u32::try_from(data_sectors / sectors_per_cluster)
            .context("FAT cluster count exceeds u32")?;
        let kind = match cluster_count {
            0..=4084 => bail!("FAT12 volumes are not supported ({cluster_count} clusters)"),
            4085..=65524 => FatKind::Fat16,
            _ => FatKind::Fat32,
        };
        match kind {
            FatKind::Fat16 if root_entries == 0 || u16_at(22) == 0 => {
                bail!("FAT16 boot sector without a fixed root directory")
            }
            FatKind::Fat32 if root_entries != 0 || u16_at(22) != 0 => {
                bail!("FAT32 boot sector with FAT16 root fields")
            }
            _ => {}
        }
        let (root_cluster, fsinfo_sector, backup_boot_sector) = match kind {
            FatKind::Fat16 => (0, 0, 0),
            FatKind::Fat32 => (
                u32::try_from(u32_at(44)).context("FAT32 root cluster fits u32")?,
                u16_at(48),
                u16_at(50),
            ),
        };
        if kind == FatKind::Fat32 && root_cluster != 2 {
            bail!("FAT32 root cluster {root_cluster} is not the first data cluster");
        }
        Ok(Self {
            kind,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            fat_count,
            fat_sectors,
            root_entries,
            root_cluster,
            fsinfo_sector,
            backup_boot_sector,
            data_start_sector,
            cluster_count,
        })
    }

    fn cluster_bytes(&self) -> u64 {
        self.bytes_per_sector * self.sectors_per_cluster
    }

    fn cluster_offset(&self, cluster: u32) -> u64 {
        (self.data_start_sector + u64::from(cluster - 2) * self.sectors_per_cluster)
            * self.bytes_per_sector
    }

    fn fat_offset(&self, copy: u64) -> u64 {
        (self.reserved_sectors + copy * self.fat_sectors) * self.bytes_per_sector
    }

    fn fixed_root_offset(&self) -> u64 {
        (self.reserved_sectors + self.fat_count * self.fat_sectors) * self.bytes_per_sector
    }

    fn end_of_chain(&self) -> u32 {
        match self.kind {
            FatKind::Fat16 => 0xffff,
            FatKind::Fat32 => 0x0fff_ffff,
        }
    }
}

enum Child {
    Dir(usize),
    File(usize),
}

struct Entry {
    name: String,
    short: [u8; SFN_BYTES],
    long_name: bool,
    child: Child,
}

struct DirPlan {
    parent: Option<usize>,
    entries: Vec<Entry>,
    first_cluster: u32,
    cluster_span: u32,
}

#[derive(Default)]
struct TreeNode {
    dirs: BTreeMap<String, TreeNode>,
    files: BTreeMap<String, usize>,
}

fn build_tree(files: &[ImageFile]) -> Result<TreeNode> {
    let mut root = TreeNode::default();
    for (index, file) in files.iter().enumerate() {
        let mut node = &mut root;
        let mut parts = file.relative.split('/').peekable();
        while let Some(part) = parts.next() {
            validate_name(part).with_context(|| format!("boot-disk path {}", file.relative))?;
            if parts.peek().is_some() {
                if node.files.contains_key(part) {
                    bail!("{} is both a file and a directory", file.relative);
                }
                node = node.dirs.entry(part.to_owned()).or_default();
            } else {
                if node.dirs.contains_key(part)
                    || node.files.insert(part.to_owned(), index).is_some()
                {
                    bail!("duplicate boot-disk path {}", file.relative);
                }
            }
        }
    }
    Ok(root)
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        bail!("invalid FAT file name {name:?}");
    }
    if name.encode_utf16().count() > MAX_LONG_NAME_UNITS {
        bail!("FAT file name is longer than {MAX_LONG_NAME_UNITS} UTF-16 units: {name}");
    }
    for c in name.chars() {
        let allowed = matches!(c,
            'a'..='z' | 'A'..='Z' | '0'..='9' | '\u{80}'..='\u{FFFF}'
            | '$' | '%' | '\'' | '-' | '_' | '@' | '~' | '`' | '!' | '(' | ')' | '{' | '}'
            | '.' | ' ' | '+' | ',' | ';' | '=' | '[' | ']' | '^' | '#' | '&');
        if !allowed {
            bail!("unsupported character {c:?} in FAT file name {name}");
        }
    }
    Ok(())
}

/// Same short-name derivation `fatfs` applies when it creates a file, with
/// collisions resolved against the names already present in this directory.
struct ShortNameGen {
    short: [u8; SFN_BYTES],
    fits: bool,
    lossy: bool,
    basename_len: usize,
    checksum: u16,
}

impl ShortNameGen {
    fn new(name: &str) -> Self {
        let mut short = [b' '; SFN_BYTES];
        let first_len = name.chars().next().map_or(0, char::len_utf8);
        let dot = name[first_len..].rfind('.').map(|index| index + first_len);
        let base_src = dot.map_or(name, |index| &name[..index]);
        let (basename_len, base_fits, base_lossy) = Self::copy_part(&mut short[0..8], base_src);
        let (fits, lossy) = match dot {
            Some(index) => {
                let (_, ext_fits, ext_lossy) = Self::copy_part(&mut short[8..11], &name[index + 1..]);
                (base_fits && ext_fits, base_lossy || ext_lossy)
            }
            None => (base_fits, base_lossy),
        };
        let mut checksum = 0_u16;
        for c in name.chars() {
            checksum = (checksum >> 1).wrapping_add(checksum << 15).wrapping_add(c as u16);
        }
        Self { short, fits, lossy, basename_len, checksum }
    }

    fn copy_part(dst: &mut [u8], src: &str) -> (usize, bool, bool) {
        let mut pos = 0;
        let mut lossy = false;
        for c in src.chars() {
            if pos == dst.len() {
                return (pos, false, lossy);
            }
            let fixed = match c {
                ' ' | '.' => {
                    lossy = true;
                    continue;
                }
                'A'..='Z' | 'a'..='z' | '0'..='9' | '!' | '#' | '$' | '%' | '&' | '\'' | '(' | ')'
                | '-' | '@' | '^' | '_' | '`' | '{' | '}' | '~' => c,
                _ => '_',
            };
            lossy |= fixed != c;
            dst[pos] = fixed.to_ascii_uppercase() as u8;
            pos += 1;
        }
        (pos, true, lossy)
    }

    fn prefixed(&self, number: u32, with_checksum: bool) -> Result<[u8; SFN_BYTES]> {
        let mut buf = [b' '; SFN_BYTES];
        let prefix_len = if with_checksum {
            let len = 2.min(self.basename_len);
            buf[..len].copy_from_slice(&self.short[..len]);
            buf[len..len + 4].copy_from_slice(format!("{:04X}", self.checksum).as_bytes());
            len + 4
        } else {
            let len = 6.min(self.basename_len);
            buf[..len].copy_from_slice(&self.short[..len]);
            len
        };
        buf[prefix_len] = b'~';
        let digit = u8::try_from(number)
            .ok()
            .filter(|&d| d < 10)
            .map(|d| b'0' + d)
            .context("SFN numeric suffix must be a single decimal digit")?;
        buf[prefix_len + 1] = digit;
        buf[8..].copy_from_slice(&self.short[8..]);
        Ok(buf)
    }

    fn generate(mut self, used: &HashSet<[u8; SFN_BYTES]>) -> Result<[u8; SFN_BYTES]> {
        if !self.lossy && self.fits && !used.contains(&self.short) {
            return Ok(self.short);
        }
        for _ in 0..64 {
            for number in 1..5 {
                let candidate = self.prefixed(number, false)?;
                if !used.contains(&candidate) {
                    return Ok(candidate);
                }
            }
            for number in 1..10 {
                let candidate = self.prefixed(number, true)?;
                if !used.contains(&candidate) {
                    return Ok(candidate);
                }
            }
            self.checksum = self.checksum.wrapping_add(1);
        }
        Err(anyhow!("too many short-name collisions"))
    }
}

fn short_name_text(short: &[u8; SFN_BYTES]) -> String {
    let base = std::str::from_utf8(&short[..8]).unwrap_or("").trim_end();
    let ext = std::str::from_utf8(&short[8..]).unwrap_or("").trim_end();
    if ext.is_empty() { base.to_owned() } else { format!("{base}.{ext}") }
}

fn lfn_checksum(short: &[u8; SFN_BYTES]) -> u8 {
    short
        .iter()
        .fold(0_u8, |sum, &byte| (sum << 7).wrapping_add(sum >> 1).wrapping_add(byte))
}

fn plan_entries(
    dir_tree: &TreeNode,
    plans: &mut Vec<DirPlan>,
    parent: Option<usize>,
) -> Result<usize> {
    let index = plans.len();
    plans.push(DirPlan { parent, entries: Vec::new(), first_cluster: 0, cluster_span: 0 });
    let mut names: Vec<(&String, Option<&TreeNode>, Option<usize>)> = dir_tree
        .dirs
        .iter()
        .map(|(name, node)| (name, Some(node), None))
        .chain(dir_tree.files.iter().map(|(name, &file)| (name, None, Some(file))))
        .collect();
    names.sort_by(|lhs, rhs| lhs.0.cmp(rhs.0));
    let mut folded = HashSet::new();
    let mut used = HashSet::new();
    let mut entries = Vec::with_capacity(names.len());
    for (name, node, file) in names {
        if !folded.insert(name.to_lowercase()) {
            bail!("FAT names differing only by case in one directory: {name}");
        }
        let short = ShortNameGen::new(name).generate(&used)?;
        used.insert(short);
        let long_name = *name != short_name_text(&short);
        let child = match (node, file) {
            (Some(node), _) => Child::Dir(plan_entries(node, plans, Some(index))?),
            (None, Some(file)) => Child::File(file),
            (None, None) => unreachable!("entry is a directory or a file"),
        };
        entries.push(Entry { name: name.clone(), short, long_name, child });
    }
    plans[index].entries = entries;
    Ok(index)
}

fn lfn_slot_count(entry: &Entry) -> usize {
    if entry.long_name {
        entry.name.encode_utf16().count().div_ceil(LFN_CHARS_PER_ENTRY)
    } else {
        0
    }
}

fn dir_slots(plan: &DirPlan, is_root: bool) -> usize {
    let dots = if is_root { 0 } else { 2 };
    // One spare slot keeps an end marker even when the entries fill a cluster.
    dots + plan.entries.iter().map(|entry| 1 + lfn_slot_count(entry)).sum::<usize>() + 1
}

fn push_short(
    out: &mut Vec<u8>,
    short: &[u8; SFN_BYTES],
    attrs: u8,
    first_cluster: u32,
    size: u32,
    kind: FatKind,
) {
    out.extend_from_slice(short);
    out.push(attrs);
    out.extend_from_slice(&[0; 8]); // NT flags, creation time/date, access date
    let high = if kind == FatKind::Fat32 { (first_cluster >> 16) as u16 } else { 0 };
    out.extend_from_slice(&high.to_le_bytes());
    // A zero FAT date is invalid, not the epoch. Give even empty files a
    // reproducible mtime that consumers can distinguish from an unset one.
    out.extend_from_slice(&0_u16.to_le_bytes()); // midnight
    out.extend_from_slice(&0x0021_u16.to_le_bytes()); // 1980-01-01
    out.extend_from_slice(&(first_cluster as u16).to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
}

fn push_long_name(out: &mut Vec<u8>, name: &str, short: &[u8; SFN_BYTES]) {
    let units: Vec<u16> = name.encode_utf16().collect();
    let slots = units.len().div_ceil(LFN_CHARS_PER_ENTRY);
    let checksum = lfn_checksum(short);
    for slot in (1..=slots).rev() {
        let mut chars = [0xffff_u16; LFN_CHARS_PER_ENTRY];
        for (offset, ch) in chars.iter_mut().enumerate() {
            let at = (slot - 1) * LFN_CHARS_PER_ENTRY + offset;
            *ch = match at.cmp(&units.len()) {
                std::cmp::Ordering::Less => units[at],
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 0xffff,
            };
        }
        out.push(slot as u8 | if slot == slots { 0x40 } else { 0 });
        for ch in &chars[0..5] {
            out.extend_from_slice(&ch.to_le_bytes());
        }
        out.push(ATTR_LONG_NAME);
        out.push(0);
        out.push(checksum);
        for ch in &chars[5..11] {
            out.extend_from_slice(&ch.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
        for ch in &chars[11..13] {
            out.extend_from_slice(&ch.to_le_bytes());
        }
    }
}

/// Assigns clusters and writes the whole tree into the formatted `image`.
pub(super) fn populate(image: &File, files: &[ImageFile]) -> Result<()> {
    let mut boot = [0_u8; 512];
    image.read_exact_at(&mut boot, 0).context("read boot sector")?;
    let geometry = Geometry::parse(&boot)?;
    let cluster_bytes = geometry.cluster_bytes();

    let tree = build_tree(files)?;
    let mut plans = Vec::new();
    plan_entries(&tree, &mut plans, None)?;

    let mut fat = vec![0_u32; geometry.cluster_count as usize + 2];
    let mut next_cluster = 2_u32;
    let mut allocate = |fat: &mut [u32], count: u64| -> Result<u32> {
        let first = next_cluster;
        let end = u64::from(first) + count;
        if end > u64::from(geometry.cluster_count) + 2 {
            bail!(
                "boot disk is out of clusters: need {count} more, {} free",
                u64::from(geometry.cluster_count) + 2 - u64::from(first)
            );
        }
        for cluster in first..end as u32 {
            fat[cluster as usize] = cluster + 1;
        }
        fat[end as usize - 1] = geometry.end_of_chain();
        next_cluster = end as u32;
        Ok(first)
    };

    for (index, plan) in plans.iter_mut().enumerate() {
        let slots = dir_slots(plan, index == 0);
        let bytes = (slots * DIR_ENTRY_BYTES) as u64;
        if index == 0 && geometry.kind == FatKind::Fat16 {
            if slots as u64 > geometry.root_entries {
                bail!(
                    "FAT16 root directory holds {} entries but {slots} are needed",
                    geometry.root_entries
                );
            }
            continue;
        }
        plan.cluster_span = u32::try_from(bytes.div_ceil(cluster_bytes)).context("directory span")?;
        plan.first_cluster = allocate(&mut fat, u64::from(plan.cluster_span))?;
    }
    if geometry.kind == FatKind::Fat32 && plans[0].first_cluster != geometry.root_cluster {
        bail!("FAT32 root directory was not placed at its root cluster");
    }

    let mut file_clusters = vec![0_u32; files.len()];
    for (index, file) in files.iter().enumerate() {
        if file.len > u64::from(u32::MAX) {
            bail!("{} is larger than a FAT file can be ({} bytes)", file.relative, file.len);
        }
        if file.len > 0 {
            file_clusters[index] = allocate(&mut fat, file.len.div_ceil(cluster_bytes))?;
        }
    }

    for index in 0..plans.len() {
        let plan = &plans[index];
        let mut bytes = Vec::with_capacity(dir_slots(plan, index == 0) * DIR_ENTRY_BYTES);
        if index != 0 {
            let parent_cluster = match plan.parent {
                Some(0) | None => 0,
                Some(parent) => plans[parent].first_cluster,
            };
            push_short(&mut bytes, b".          ", ATTR_DIRECTORY, plan.first_cluster, 0, geometry.kind);
            push_short(&mut bytes, b"..         ", ATTR_DIRECTORY, parent_cluster, 0, geometry.kind);
        }
        for entry in &plan.entries {
            if entry.long_name {
                push_long_name(&mut bytes, &entry.name, &entry.short);
            }
            match entry.child {
                Child::Dir(child) => push_short(
                    &mut bytes,
                    &entry.short,
                    ATTR_DIRECTORY,
                    plans[child].first_cluster,
                    0,
                    geometry.kind,
                ),
                Child::File(file) => push_short(
                    &mut bytes,
                    &entry.short,
                    ATTR_ARCHIVE,
                    file_clusters[file],
                    files[file].len as u32,
                    geometry.kind,
                ),
            }
        }
        let offset = if index == 0 && geometry.kind == FatKind::Fat16 {
            geometry.fixed_root_offset()
        } else {
            bytes.resize(plan.cluster_span as usize * cluster_bytes as usize, 0);
            geometry.cluster_offset(plan.first_cluster)
        };
        image
            .write_all_at(&bytes, offset)
            .with_context(|| format!("write directory {index}"))?;
    }

    let mut fallback = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if file.len == 0 {
            continue;
        }
        let source = File::open(&file.source)
            .with_context(|| format!("open staged source {}", file.source.display()))?;
        copy_into(&source, image, geometry.cluster_offset(file_clusters[index]), file.len, &mut fallback)
            .with_context(|| format!("copy {} into the boot disk", file.relative))?;
        if source.metadata()?.len() != file.len {
            bail!("staged source changed while writing boot disk: {}", file.source.display());
        }
    }

    write_fats(image, &geometry, &mut fat)?;
    update_fsinfo(image, &geometry, next_cluster)?;
    Ok(())
}

fn write_fats(image: &File, geometry: &Geometry, fat: &mut [u32]) -> Result<()> {
    // Entries 0 and 1 (media descriptor and clean-shutdown flags) are whatever
    // `fatfs` formatted.
    let width = if geometry.kind == FatKind::Fat16 { 2 } else { 4 };
    let mut head = [0_u8; 8];
    image.read_exact_at(&mut head[..2 * width], geometry.fat_offset(0))?;
    for slot in 0..2 {
        let mut raw = [0_u8; 4];
        raw[..width].copy_from_slice(&head[slot * width..(slot + 1) * width]);
        fat[slot] = u32::from_le_bytes(raw);
    }
    let table_bytes = fat.len() * width;
    if table_bytes as u64 > geometry.fat_sectors * geometry.bytes_per_sector {
        bail!("FAT table needs {table_bytes} bytes but the volume reserves less");
    }
    let mut bytes = Vec::with_capacity(table_bytes);
    for entry in fat.iter() {
        bytes.extend_from_slice(&entry.to_le_bytes()[..width]);
    }
    for copy in 0..geometry.fat_count {
        image.write_all_at(&bytes, geometry.fat_offset(copy))?;
    }
    Ok(())
}

fn update_fsinfo(image: &File, geometry: &Geometry, next_cluster: u32) -> Result<()> {
    if geometry.kind != FatKind::Fat32 || geometry.fsinfo_sector == 0 {
        return Ok(());
    }
    let free = geometry.cluster_count + 2 - next_cluster;
    let next_free = if free == 0 { 0xffff_ffff } else { next_cluster };
    let sectors = [geometry.fsinfo_sector]
        .into_iter()
        .chain((geometry.backup_boot_sector != 0).then(|| geometry.backup_boot_sector + geometry.fsinfo_sector));
    for sector in sectors {
        let offset = sector * geometry.bytes_per_sector;
        let mut info = [0_u8; 512];
        image.read_exact_at(&mut info, offset)?;
        let lead = u32::from_le_bytes([info[0], info[1], info[2], info[3]]);
        let structure = u32::from_le_bytes([info[484], info[485], info[486], info[487]]);
        if lead != FSINFO_LEAD_SIGNATURE || structure != FSINFO_STRUCT_SIGNATURE {
            continue;
        }
        info[488..492].copy_from_slice(&free.to_le_bytes());
        info[492..496].copy_from_slice(&next_free.to_le_bytes());
        image.write_all_at(&info, offset)?;
    }
    Ok(())
}

/// Copies exactly `len` bytes of `src` to `dst_offset`, in kernel when the
/// filesystem allows it.
fn copy_into(src: &File, dst: &File, dst_offset: u64, len: u64, fallback: &mut Vec<u8>) -> Result<()> {
    let mut done = 0_u64;
    while done < len {
        let mut off_in = done as libc::off64_t;
        let mut off_out = (dst_offset + done) as libc::off64_t;
        let want = (len - done).min(1 << 30) as usize;
        // SAFETY: both descriptors are open regular files for the call and the
        // offset pointers refer to live locals.
        let copied = unsafe {
            libc::copy_file_range(src.as_raw_fd(), &mut off_in, dst.as_raw_fd(), &mut off_out, want, 0)
        };
        if copied > 0 {
            done += copied as u64;
            continue;
        }
        if copied == 0 {
            bail!("source ended after {done} of {len} bytes");
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOSYS | libc::EXDEV | libc::EINVAL | libc::EOPNOTSUPP | libc::EPERM) => {
                return copy_with_buffer(src, dst, done, dst_offset, len, fallback);
            }
            _ => return Err(err.into()),
        }
    }
    Ok(())
}

fn copy_with_buffer(
    src: &File,
    dst: &File,
    mut done: u64,
    dst_offset: u64,
    len: u64,
    buffer: &mut Vec<u8>,
) -> Result<()> {
    buffer.resize(COPY_FALLBACK_BYTES, 0);
    while done < len {
        let want = ((len - done) as usize).min(buffer.len());
        let read = src.read_at(&mut buffer[..want], done)?;
        if read == 0 {
            bail!("source ended after {done} of {len} bytes");
        }
        dst.write_all_at(&buffer[..read], dst_offset + done)?;
        done += read as u64;
    }
    Ok(())
}

/// Mounts the written image with `fatfs` and proves it holds exactly `files`:
/// same names, sizes, one extent chain covering each file, and bytes equal to
/// the staged sources.
pub(super) fn verify(image_path: &Path, files: &[ImageFile]) -> Result<()> {
    let raw = File::open(image_path)
        .with_context(|| format!("failed to reopen boot disk {}", image_path.display()))?;
    let image_len = raw.metadata()?.len();
    let reader = raw.try_clone()?;
    let image = fatfs::StdIoWrapper::new(CachedDiskIo::new(raw, image_len, false));
    let fs = fatfs::FileSystem::new(image, fatfs::FsOptions::new())?;

    let mut found: BTreeMap<String, (u64, Vec<fatfs::Extent>)> = BTreeMap::new();
    let mut stack = vec![(String::new(), fs.root_dir())];
    while let Some((prefix, dir)) = stack.pop() {
        for entry in dir.iter() {
            let entry = entry?;
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            if entry.is_dir() {
                stack.push((path, entry.to_dir()));
            } else {
                let mut file = entry.to_file();
                let extents = file.extents().collect::<Result<Vec<_>, _>>()?;
                if found.insert(path.clone(), (entry.len(), extents)).is_some() {
                    bail!("boot disk lists {path} twice");
                }
            }
        }
    }
    if found.len() != files.len() {
        let expected: HashSet<&str> = files.iter().map(|file| file.relative.as_str()).collect();
        let extra = found.keys().find(|path| !expected.contains(path.as_str()));
        bail!(
            "boot disk holds {} files but {} were staged (unexpected: {extra:?})",
            found.len(),
            files.len()
        );
    }

    let mut expected = vec![0_u8; 1 << 20];
    let mut actual = vec![0_u8; 1 << 20];
    for file in files {
        let (size, extents) = found
            .get(&file.relative)
            .with_context(|| format!("missing staged boot-disk file {}", file.relative))?;
        if *size != file.len {
            bail!("boot-disk size mismatch for {}: {size} != {}", file.relative, file.len);
        }
        if extents.iter().map(|extent| u64::from(extent.size)).sum::<u64>() != file.len
            || extents.iter().any(|extent| extent.size == 0)
        {
            bail!("boot-disk extents of {} do not cover its size", file.relative);
        }
        let source = File::open(&file.source)
            .with_context(|| format!("failed to reread staged source {}", file.source.display()))?;
        let mut position = 0_u64;
        for extent in extents {
            let mut left = u64::from(extent.size);
            let mut at = extent.offset;
            while left > 0 {
                let step = (left as usize).min(expected.len());
                source.read_exact_at(&mut expected[..step], position).with_context(|| {
                    format!("staged source {} is shorter than its size", file.source.display())
                })?;
                reader.read_exact_at(&mut actual[..step], at)?;
                if expected[..step] != actual[..step] {
                    bail!("boot-disk payload mismatch for {}", file.relative);
                }
                position += step as u64;
                at += step as u64;
                left -= step as u64;
            }
        }
        if source.metadata()?.len() != file.len {
            bail!("staged source changed while writing boot disk: {}", file.source.display());
        }
    }
    drop(stack);
    fs.unmount()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn stage_files(dir: &Path, spec: &[(&str, usize)]) -> Vec<ImageFile> {
        let mut files = Vec::new();
        for (index, (relative, len)) in spec.iter().enumerate() {
            let source = dir.join(format!("source-{index}"));
            let payload: Vec<u8> = (0..*len).map(|at| (at * 31 + index * 7) as u8).collect();
            std::fs::write(&source, payload).unwrap();
            files.push(ImageFile { source, relative: (*relative).to_owned(), len: *len as u64 });
        }
        files.sort_by(|lhs, rhs| lhs.relative.cmp(&rhs.relative));
        files
    }

    fn formatted_image(path: &Path, bytes: u64) -> File {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(path)
            .unwrap();
        file.set_len(bytes).unwrap();
        let mut io = fatfs::StdIoWrapper::new(CachedDiskIo::new(file.try_clone().unwrap(), bytes, true));
        fatfs::format_volume(
            &mut io,
            fatfs::FormatVolumeOptions::new()
                .bytes_per_sector(512)
                .bytes_per_cluster(32 * 1024)
                .volume_label(*b"RUSTOS     "),
        )
        .unwrap();
        fatfs::Write::flush(&mut io).unwrap();
        file
    }

    fn build(spec: &[(&str, usize)], image_bytes: u64) -> (tempfile::TempDir, Result<()>, FatKind) {
        let temp = tempfile::tempdir().unwrap();
        let files = stage_files(temp.path(), spec);
        let path = temp.path().join("disk.img");
        let image = formatted_image(&path, image_bytes);
        let mut boot = [0_u8; 512];
        image.read_exact_at(&mut boot, 0).unwrap();
        let kind = Geometry::parse(&boot).unwrap().kind;
        let result = populate(&image, &files).and_then(|()| verify(&path, &files));
        (temp, result, kind)
    }

    #[test]
    fn short_entries_have_a_valid_reproducible_mtime() {
        for kind in [FatKind::Fat16, FatKind::Fat32] {
            for attr in [ATTR_ARCHIVE, ATTR_DIRECTORY] {
                let mut entry = Vec::new();
                push_short(&mut entry, b"SAMPLE     ", attr, 0, 0, kind);
                assert_eq!(&entry[22..26], &[0, 0, 0x21, 0]);
            }
        }
    }

    #[test]
    fn fat16_edge_sizes_nesting_and_short_name_collisions_round_trip() {
        let mut spec: Vec<(String, usize)> = vec![
            ("empty".into(), 0),
            ("one-byte".into(), 1),
            ("exactly-one-cluster.bin".into(), 32 * 1024),
            ("one-cluster-plus-one.bin".into(), 32 * 1024 + 1),
            ("UPPER.TXT".into(), 5),
            ("lower.txt".into(), 5),
            ("with space.txt".into(), 5),
            (".hidden".into(), 5),
            ("multi.part.name.tar.gz".into(), 5),
            ("Ünïcode-ñame.txt".into(), 5),
            ("deep/er/still/file".into(), 7),
            ("deep/er/other".into(), 0),
            (format!("long-{}", "x".repeat(200)), 3),
        ];
        // Sixty names share one 6-character prefix and extension, forcing the
        // numeric tail and then the checksum forms of the short name.
        for n in 0..60 {
            spec.push((format!("collision-name-{n:02}.library"), n + 1));
        }
        let spec_ref: Vec<(&str, usize)> = spec.iter().map(|(p, l)| (p.as_str(), *l)).collect();
        let (_temp, result, kind) = build(&spec_ref, 128 * 1024 * 1024);
        assert_eq!(kind, FatKind::Fat16);
        result.unwrap();
    }

    #[test]
    fn fat32_volume_uses_a_root_cluster_chain_and_updates_fsinfo() {
        let temp = tempfile::tempdir().unwrap();
        let spec: Vec<(String, usize)> = (0..400)
            .map(|n| (format!("root-entry-with-a-long-name-{n}.dat"), n % 70_000))
            .chain([("sub/dir/file.bin".to_owned(), 100_000)])
            .collect();
        let spec_ref: Vec<(&str, usize)> = spec.iter().map(|(p, l)| (p.as_str(), *l)).collect();
        let files = stage_files(temp.path(), &spec_ref);
        let path = temp.path().join("disk.img");
        // Sparse 2.2 GiB: more than 65524 clusters of 32 KiB, so FAT32.
        let image = formatted_image(&path, 2200 * 1024 * 1024);
        let mut boot = [0_u8; 512];
        image.read_exact_at(&mut boot, 0).unwrap();
        let geometry = Geometry::parse(&boot).unwrap();
        assert_eq!(geometry.kind, FatKind::Fat32);
        populate(&image, &files).unwrap();
        verify(&path, &files).unwrap();
        let mut info = [0_u8; 512];
        image.read_exact_at(&mut info, geometry.fsinfo_sector * geometry.bytes_per_sector).unwrap();
        let free = u32::from_le_bytes(info[488..492].try_into().unwrap());
        assert!(free < geometry.cluster_count && free > geometry.cluster_count / 2);
    }

    #[test]
    fn names_that_differ_only_by_case_are_rejected_not_merged() {
        let (_temp, result, _) = build(&[("dir/Foo.so", 3), ("dir/foo.so", 4)], 128 * 1024 * 1024);
        assert!(format!("{:#}", result.unwrap_err()).contains("differing only by case"));
    }

    #[test]
    fn fixed_fat16_root_overflow_and_exhausted_clusters_are_errors() {
        let many: Vec<(String, usize)> = (0..600).map(|n| (format!("f{n}"), 0)).collect();
        let many_ref: Vec<(&str, usize)> = many.iter().map(|(p, l)| (p.as_str(), *l)).collect();
        let (_temp, result, _) = build(&many_ref, 128 * 1024 * 1024);
        assert!(format!("{:#}", result.unwrap_err()).contains("root directory"));

        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("big-source");
        std::fs::File::create(&source).unwrap().set_len(200 * 1024 * 1024).unwrap();
        let files = vec![ImageFile { source, relative: "big".into(), len: 200 * 1024 * 1024 }];
        let path = temp.path().join("disk.img");
        let image = formatted_image(&path, 128 * 1024 * 1024);
        let error = populate(&image, &files).unwrap_err();
        assert!(format!("{error:#}").contains("out of clusters"), "{error:#}");
    }

    #[test]
    fn verification_detects_a_corrupted_payload_and_a_stale_extra_file() {
        let temp = tempfile::tempdir().unwrap();
        let files = stage_files(temp.path(), &[("a/one", 70_000), ("two", 10)]);
        let path = temp.path().join("disk.img");
        let image = formatted_image(&path, 128 * 1024 * 1024);
        populate(&image, &files).unwrap();
        verify(&path, &files).unwrap();
        assert!(verify(&path, &files[..1]).is_err(), "an unexpected extra file is a mismatch");

        let mut boot = [0_u8; 512];
        image.read_exact_at(&mut boot, 0).unwrap();
        let geometry = Geometry::parse(&boot).unwrap();
        // Directory `a` is cluster 2, `a/one` clusters 3..=5, `two` cluster 6: flip its first byte.
        let mut raw = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let tail_cluster = geometry.cluster_offset(6);
        raw.write_all_at(&[0xa5], tail_cluster).unwrap();
        raw.flush().unwrap();
        assert!(verify(&path, &files).is_err());
    }
}
