//! GPT disk images of a RustOS machine: the ESP disk, the OS disk and the
//! further data disks.
//!
//! - **Owner:** xtask. The guest only reads these layouts (`storage-core`
//!   parses the GPT, `vfsd` mounts the volumes); nothing here is ever used by a
//!   running guest.
//! - **Layouts:**
//!   - ESP disk: GPT, one FAT32 EFI System Partition holding only
//!     `EFI/BOOT/BOOTX64.EFI`. Never mounted by `vfsd`, never lettered.
//!   - OS disk: GPT, P0 `RUSTOSSYSTEM` (hidden, read-only by flag, FAT32, the
//!     whole system tree except `EFI/`, mounted by `vfsd` as POSIX `/`) and P1
//!     `RUSTOSC` (the writable user volume, `C:`). A disk for a read-only run
//!     has no P1.
//!   - Data disk: GPT, one FAT32 partition filling the disk.
//!   - Every partition that can own a drive letter carries its own random GUID:
//!     `vfsd` keys persisted letters by it.
//! - **Lifecycle:** the system disk and ESP disk are rebuilt by `stage` on
//!   every restage. An OS disk is created beside its final name and renamed
//!   into place; an existing one is refreshed in place (only P0 is rewritten,
//!   the GPT, its GUIDs and `C:` are never touched), so user data survives and
//!   its drive-letter identity stays.
//! - **Failure:** a file that is not exactly this layout (an older single-disk
//!   image, a corrupt GPT, a resized partition) is refused with the reason and
//!   never reinterpreted or overwritten.
//! - **Forbidden:** formatting or truncating an existing user disk, and
//!   sharing one partition GUID between two disks.

use anyhow::{Context, Result, bail};
use fs_err as fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;

pub(crate) const SECTOR_BYTES: u64 = 512;
const MIB: u64 = 1024 * 1024;

const GPT_ENTRY_COUNT: u32 = 128;
const GPT_ENTRY_BYTES: u32 = 128;
const GPT_ARRAY_SECTORS: u64 = 32;
/// First LBA the GPT header advertises as usable.
const FIRST_USABLE_LBA: u64 = 2 + GPT_ARRAY_SECTORS;
/// First partition starts at 1 MiB, like every partitioning tool.
const FIRST_PARTITION_LBA: u64 = MIB / SECTOR_BYTES;

/// Microsoft basic-data attribute bits: read-only, hidden, no drive letter.
const ATTR_READ_ONLY: u64 = 1 << 60;
const ATTR_HIDDEN: u64 = 1 << 62;
const ATTR_NO_DRIVE_LETTER: u64 = 1 << 63;

pub(crate) const SYSTEM_PARTITION_NAME: &str = "RUSTOSSYSTEM";
pub(crate) const C_PARTITION_NAME: &str = "RUSTOSC";
const ESP_PARTITION_NAME: &str = "RUSTOSESP";
const DATA_PARTITION_NAME: &str = "RUSTOSDISK";

const EFI_SYSTEM_PART_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
const BASIC_DATA_PART_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

// The ESP disk and the system disk are build products: their identities are
// fixed so the same inputs always produce the same bytes.
const ESP_DISK_GUID: [u8; 16] = [0x45; 16];
const ESP_PART_GUID: [u8; 16] = [0x46; 16];
const SYSTEM_DISK_GUID: [u8; 16] = [0x52; 16];
const SYSTEM_PART_GUID: [u8; 16] = [0x11; 16];

/// Partition sizes of the product disks. Parameterised so tests can use small
/// sparse files.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DiskSizes {
    /// The hidden system partition: a fixed slot, so a refresh never moves
    /// `C:`. The system tree must fit; it never holds writable state.
    pub(crate) system_bytes: u64,
    /// `C:`. Not a quota: the image is sparse, so only written clusters cost
    /// host space, and Windows programs refuse to start with little free space
    /// (KakaoTalk wants 200 MB).
    pub(crate) c_bytes: u64,
    pub(crate) esp_bytes: u64,
}

impl DiskSizes {
    pub(crate) const PRODUCT: Self = Self {
        system_bytes: 4096 * MIB,
        c_bytes: 4096 * MIB,
        esp_bytes: 64 * MIB,
    };
}

/// Whether an OS disk carries the writable `C:` partition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CDrive {
    /// System partition only; the guest gets a RAM drive as `C:`.
    Absent,
    /// System partition and a writable `C:`.
    Writable,
}

#[derive(Clone, Debug)]
struct Partition {
    type_guid: [u8; 16],
    guid: [u8; 16],
    start_lba: u64,
    blocks: u64,
    name: String,
    attributes: u64,
}

impl Partition {
    fn end_lba(&self) -> u64 {
        self.start_lba + self.blocks - 1
    }

    fn offset(&self) -> u64 {
        self.start_lba * SECTOR_BYTES
    }

    fn bytes(&self) -> u64 {
        self.blocks * SECTOR_BYTES
    }
}

fn gpt_crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .context("read /dev/urandom for a partition identity")?;
    Ok(bytes)
}

/// A fresh random GPT GUID (never all-zero).
fn random_guid() -> Result<[u8; 16]> {
    loop {
        let guid = random_bytes::<16>()?;
        if guid != [0; 16] {
            return Ok(guid);
        }
    }
}

/// A byte range of a file, seekable and bounded, for mounting or formatting a
/// FAT volume in place inside a partition. `F` is the file, owned or borrowed.
pub(crate) struct PartitionFileSlice<F> {
    file: F,
    base_offset: u64,
    len: u64,
    pos: u64,
}

impl<F: std::borrow::BorrowMut<std::fs::File>> PartitionFileSlice<F> {
    fn new(file: F, base_offset: u64, len: u64) -> Self {
        Self { file, base_offset, len, pos: 0 }
    }
}

impl<F: std::borrow::BorrowMut<std::fs::File>> Read for PartitionFileSlice<F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let to_read = buf.len().min(usize::try_from(self.len - self.pos).unwrap_or(usize::MAX));
        let file: &std::fs::File = std::borrow::Borrow::borrow(&self.file);
        let n = file.read_at(&mut buf[..to_read], self.base_offset + self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl<F: std::borrow::BorrowMut<std::fs::File>> Write for PartitionFileSlice<F> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let to_write = buf.len().min(usize::try_from(self.len - self.pos).unwrap_or(usize::MAX));
        let file: &std::fs::File = std::borrow::Borrow::borrow(&self.file);
        let n = file.write_at(&buf[..to_write], self.base_offset + self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::borrow::BorrowMut::borrow_mut(&mut self.file).flush()
    }
}

impl<F: std::borrow::BorrowMut<std::fs::File>> Seek for PartitionFileSlice<F> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(offset) => i128::from(offset),
            SeekFrom::End(offset) => i128::from(self.len) + i128::from(offset),
            SeekFrom::Current(offset) => i128::from(self.pos) + i128::from(offset),
        };
        if next < 0 || next > i128::from(self.len) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek out of partition bounds",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

/// Formats `partition` of `file` as FAT32 (512-byte sectors, `fatfs` picks the
/// cluster size for the partition size).
fn format_fat32(file: &mut std::fs::File, partition: &Partition, label: [u8; 11], volume_id: u32) -> Result<()> {
    let slice = PartitionFileSlice::new(file, partition.offset(), partition.bytes());
    let mut io = fatfs::StdIoWrapper::new(slice);
    fatfs::format_volume(
        &mut io,
        fatfs::FormatVolumeOptions::new()
            .fat_type(fatfs::FatType::Fat32)
            .bytes_per_sector(512)
            .volume_label(label)
            .volume_id(volume_id),
    )
    .with_context(|| format!("format FAT32 volume in partition {}", partition.name))?;
    Ok(())
}

fn write_entry(buf: &mut [u8], partition: &Partition) {
    buf[0..16].copy_from_slice(&partition.type_guid);
    buf[16..32].copy_from_slice(&partition.guid);
    buf[32..40].copy_from_slice(&partition.start_lba.to_le_bytes());
    buf[40..48].copy_from_slice(&partition.end_lba().to_le_bytes());
    buf[48..56].copy_from_slice(&partition.attributes.to_le_bytes());
    for (idx, code_unit) in partition.name.encode_utf16().take(36).enumerate() {
        let off = 56 + idx * 2;
        buf[off..off + 2].copy_from_slice(&code_unit.to_le_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn build_header(
    my_lba: u64,
    alternate_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    entry_lba: u64,
    entry_array_crc32: u32,
) -> [u8; 512] {
    let mut header = [0_u8; 512];
    header[0..8].copy_from_slice(b"EFI PART");
    header[8..12].copy_from_slice(&0x0001_0000_u32.to_le_bytes());
    header[12..16].copy_from_slice(&92_u32.to_le_bytes());
    header[24..32].copy_from_slice(&my_lba.to_le_bytes());
    header[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    header[40..48].copy_from_slice(&FIRST_USABLE_LBA.to_le_bytes());
    header[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    header[56..72].copy_from_slice(&disk_guid);
    header[72..80].copy_from_slice(&entry_lba.to_le_bytes());
    header[80..84].copy_from_slice(&GPT_ENTRY_COUNT.to_le_bytes());
    header[84..88].copy_from_slice(&GPT_ENTRY_BYTES.to_le_bytes());
    header[88..92].copy_from_slice(&entry_array_crc32.to_le_bytes());
    let header_crc = gpt_crc32(&header[..92]);
    header[16..20].copy_from_slice(&header_crc.to_le_bytes());
    header
}

/// Blocks of a disk whose last partition ends at `last_partition_lba`.
fn disk_blocks(last_partition_lba: u64) -> u64 {
    last_partition_lba + 1 + GPT_ARRAY_SECTORS + 1
}

/// Writes the protective MBR and both GPT copies for `partitions`.
fn write_tables(file: &mut std::fs::File, disk_guid: [u8; 16], partitions: &[Partition]) -> Result<()> {
    let last = partitions.last().context("a GPT disk needs a partition")?.end_lba();
    let total_blocks = disk_blocks(last);
    let backup_array_lba = last + 1;
    let backup_header_lba = backup_array_lba + GPT_ARRAY_SECTORS;
    debug_assert_eq!(backup_header_lba + 1, total_blocks);

    let mut entries = vec![0_u8; (GPT_ENTRY_COUNT * GPT_ENTRY_BYTES) as usize];
    for (index, partition) in partitions.iter().enumerate() {
        let at = index * GPT_ENTRY_BYTES as usize;
        write_entry(&mut entries[at..at + GPT_ENTRY_BYTES as usize], partition);
    }
    let entries_crc = gpt_crc32(&entries);

    let mut mbr = [0_u8; 512];
    mbr[446 + 1..446 + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[446 + 4] = 0xEE;
    mbr[446 + 5..446 + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    mbr[446 + 8..446 + 12].copy_from_slice(&1_u32.to_le_bytes());
    let mbr_sectors = u32::try_from(total_blocks - 1).unwrap_or(u32::MAX);
    mbr[446 + 12..446 + 16].copy_from_slice(&mbr_sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let primary = build_header(1, backup_header_lba, last, disk_guid, 2, entries_crc);
    let backup = build_header(backup_header_lba, 1, last, disk_guid, backup_array_lba, entries_crc);
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&mbr)?;
    file.write_all(&primary)?;
    file.write_all(&entries)?;
    file.seek(SeekFrom::Start(backup_array_lba * SECTOR_BYTES))?;
    file.write_all(&entries)?;
    file.write_all(&backup)?;
    Ok(())
}

/// What `read_layout` found.
#[derive(Debug)]
struct Layout {
    partitions: Vec<Partition>,
}

/// Reads and validates the primary GPT of `path`: signature, header and array
/// CRCs, bounds, and that the file is exactly as long as the table says.
fn read_layout(path: &Path) -> Result<Layout> {
    let file = std::fs::File::open(path).with_context(|| format!("open disk {}", path.display()))?;
    let file_len = file.metadata()?.len();
    let mut header = [0_u8; 512];
    file.read_exact_at(&mut header, SECTOR_BYTES)
        .with_context(|| format!("{} is too small to hold a GPT header", path.display()))?;
    if &header[0..8] != b"EFI PART" {
        bail!("{} has no GPT header", path.display());
    }
    let le32 = |buf: &[u8], at: usize| -> Result<u32> {
        let slice = buf
            .get(at..at + 4)
            .with_context(|| format!("{} has truncated GPT 32-bit field at {at}", path.display()))?;
        let array: [u8; 4] = slice
            .try_into()
            .with_context(|| format!("{} has invalid GPT 32-bit field width at {at}", path.display()))?;
        Ok(u32::from_le_bytes(array))
    };
    let le64 = |buf: &[u8], at: usize| -> Result<u64> {
        let slice = buf
            .get(at..at + 8)
            .with_context(|| format!("{} has truncated GPT 64-bit field at {at}", path.display()))?;
        let array: [u8; 8] = slice
            .try_into()
            .with_context(|| format!("{} has invalid GPT 64-bit field width at {at}", path.display()))?;
        Ok(u64::from_le_bytes(array))
    };
    let header_len = le32(&header, 12)? as usize;
    if !(92..=512).contains(&header_len) {
        bail!("{} has an invalid GPT header size", path.display());
    }
    let stored_crc = le32(&header, 16)?;
    let mut crc_input = header[..header_len].to_vec();
    crc_input[16..20].fill(0);
    if gpt_crc32(&crc_input) != stored_crc {
        bail!("{} has a corrupt GPT header CRC", path.display());
    }
    let alternate_lba = le64(&header, 32)?;
    let last_usable = le64(&header, 48)?;
    let entries_lba = le64(&header, 72)?;
    let entry_count = le32(&header, 80)?;
    let entry_bytes = le32(&header, 84)?;
    let entries_crc = le32(&header, 88)?;
    let array_len = u64::from(entry_count) * u64::from(entry_bytes);
    if entry_bytes < 128 || entry_count == 0 || array_len > 1 << 20 {
        bail!("{} has an unsupported GPT entry array", path.display());
    }
    if file_len != (alternate_lba + 1) * SECTOR_BYTES {
        bail!(
            "{} is {file_len} bytes but its GPT describes a disk of {} bytes",
            path.display(),
            (alternate_lba + 1) * SECTOR_BYTES
        );
    }
    let mut entries = vec![0_u8; array_len as usize];
    file.read_exact_at(&mut entries, entries_lba * SECTOR_BYTES)
        .with_context(|| format!("{} is shorter than its GPT entry array", path.display()))?;
    if gpt_crc32(&entries) != entries_crc {
        bail!("{} has a corrupt GPT entry array CRC", path.display());
    }
    let mut partitions = Vec::new();
    for entry in entries.chunks_exact(entry_bytes as usize) {
        let type_guid: [u8; 16] = entry
            .get(0..16)
            .and_then(|s| s.try_into().ok())
            .with_context(|| format!("{} has a truncated GPT type GUID", path.display()))?;
        if type_guid == [0; 16] {
            continue;
        }
        let start = le64(entry, 32)?;
        let end = le64(entry, 40)?;
        if start < FIRST_USABLE_LBA || end < start || end > last_usable {
            bail!("{} has a partition outside the usable GPT range", path.display());
        }
        let guid: [u8; 16] = entry
            .get(16..32)
            .and_then(|s| s.try_into().ok())
            .with_context(|| format!("{} has a truncated GPT partition GUID", path.display()))?;
        let name: Vec<u16> = entry[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        partitions.push(Partition {
            type_guid,
            guid,
            start_lba: start,
            blocks: end - start + 1,
            name: String::from_utf16_lossy(&name),
            attributes: le64(entry, 48)?,
        });
    }
    Ok(Layout { partitions })
}

fn find_partition<'a>(layout: &'a Layout, path: &Path, name: &str) -> Result<&'a Partition> {
    layout.partitions.iter().find(|p| p.name == name).with_context(|| {
        format!(
            "{} has no {name} partition; it is not a RustOS disk of the current layout",
            path.display()
        )
    })
}

fn open_partition_by_name(disk: &Path, name: &str, write: bool) -> Result<PartitionFileSlice<std::fs::File>> {
    let layout = read_layout(disk)?;
    let partition = find_partition(&layout, disk, name)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .open(disk)
        .with_context(|| format!("open disk {}", disk.display()))?;
    Ok(PartitionFileSlice::new(file, partition.offset(), partition.bytes()))
}

/// The hidden system partition of an OS disk (or of the system disk), opened
/// for mounting its FAT volume with `fatfs`: read-only access unless `write`.
/// Used to read back and to patch the per-run private contracts.
pub(crate) fn open_system_partition(disk: &Path, write: bool) -> Result<PartitionFileSlice<std::fs::File>> {
    open_partition_by_name(disk, SYSTEM_PARTITION_NAME, write)
}

fn ensure_fat_parent_dirs<IO: fatfs::ReadWriteSeek, TP: fatfs::TimeProvider, OCC: fatfs::OemCpConverter>(
    root: &fatfs::Dir<'_, IO, TP, OCC>,
    relative: &str,
) -> Result<()>
where
    IO::Error: std::error::Error + Send + Sync + 'static,
{
    let Some((parent, _)) = relative.rsplit_once('/') else {
        return Ok(());
    };
    let mut current = String::new();
    for segment in parent.split('/') {
        if segment.is_empty() {
            continue;
        }
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(segment);
        if root.open_dir(current.as_str()).is_err() {
            root.create_dir(current.as_str())
                .with_context(|| format!("create directory {current} on C:"))?;
        }
    }
    Ok(())
}

/// Syncs staged files from `data_dir` (e.g. `build/data-image`) onto `C:`
/// (`RUSTOSC`) without touching any other directory or user data on `C:`.
/// Unchanged files are skipped by size and exact bytes.
pub(crate) fn sync_c_drive_dir(disk: &Path, data_dir: &Path) -> Result<()> {
    use std::io::Read as _;
    use walkdir::WalkDir;

    if !data_dir.is_dir() {
        return Ok(());
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(data_dir) {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            bail!("data image contains unsupported symlink {}", entry.path().display());
        }
        if entry.file_type().is_dir() {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(data_dir)?
            .components()
            .map(|c| match c {
                std::path::Component::Normal(part) => part
                    .to_str()
                    .map(str::to_owned)
                    .with_context(|| format!("non-utf8 path under {}", data_dir.display())),
                other => bail!("unsupported path component {other:?} under {}", data_dir.display()),
            })
            .collect::<Result<Vec<_>>>()?
            .join("/");
        if !rel.is_empty() {
            files.push((entry.into_path(), rel));
        }
    }
    if files.is_empty() {
        return Ok(());
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));

    let slice = open_partition_by_name(disk, C_PARTITION_NAME, true)?;
    let mut io = fatfs::StdIoWrapper::new(slice);
    fatfs::Seek::seek(&mut io, fatfs::SeekFrom::Start(0))?;
    let fs = fatfs::FileSystem::new(io, fatfs::FsOptions::new())
        .with_context(|| format!("mount C: of {} for app sync", disk.display()))?;
    {
        let root = fs.root_dir();
        let mut existing = Vec::new();
        for (source, rel) in files {
            let want = std::fs::read(&source)
                .with_context(|| format!("read staged C: file {}", source.display()))?;
            let mut up_to_date = false;
            if let Ok(mut file) = root.open_file(&rel) {
                existing.clear();
                if file.read_to_end(&mut existing).is_ok() && existing == want {
                    up_to_date = true;
                }
            }
            if up_to_date {
                continue;
            }
            ensure_fat_parent_dirs(&root, &rel)?;
            let mut dst = root
                .create_file(&rel)
                .with_context(|| format!("create C:/{rel}"))?;
            dst.truncate()?;
            fatfs::Write::write_all(&mut dst, &want)?;
            fatfs::Write::flush(&mut dst)?;
        }
    }
    fs.unmount()?;
    Ok(())
}

const LINUX_FILESYSTEM_PART_GUID: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

fn copy_host_dir_into_fat32(
    file: &mut std::fs::File,
    partition: &Partition,
    source_dir: &Path,
) -> Result<()> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for entry in walkdir::WalkDir::new(source_dir) {
        let entry = entry?;
        let rel = entry
            .path()
            .strip_prefix(source_dir)?
            .to_str()
            .context("non-UTF-8 path in FAT32 staging directory")?
            .replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        if entry.file_type().is_dir() {
            dirs.push(rel);
        } else if entry.file_type().is_file() {
            files.push((entry.into_path(), rel));
        }
    }
    dirs.sort();
    files.sort_by(|a, b| a.1.cmp(&b.1));

    let slice = PartitionFileSlice::new(file, partition.offset(), partition.bytes());
    let mut io = fatfs::StdIoWrapper::new(slice);
    fatfs::Seek::seek(&mut io, fatfs::SeekFrom::Start(0))?;
    let fs = fatfs::FileSystem::new(io, fatfs::FsOptions::new())
        .with_context(|| format!("mount FAT32 partition {}", partition.name))?;
    {
        let root = fs.root_dir();
        for dir in &dirs {
            let mut cur = String::new();
            for component in dir.split('/') {
                if !cur.is_empty() {
                    cur.push('/');
                }
                cur.push_str(component);
                let _ = root.create_dir(&cur);
            }
        }
        let mut buf = vec![0_u8; 256 * 1024];
        for (source, rel) in files {
            ensure_fat_parent_dirs(&root, &rel)?;
            let mut dst = root
                .create_file(&rel)
                .with_context(|| format!("create {}/{rel}", partition.name))?;
            dst.truncate()?;
            let mut src = std::fs::File::open(&source)
                .with_context(|| format!("open {}", source.display()))?;
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                fatfs::Write::write_all(&mut dst, &buf[..n])?;
            }
            fatfs::Write::flush(&mut dst)?;
        }
    }
    fs.unmount()?;
    Ok(())
}

/// Build a standalone bootable 3-partition GPT raw USB appliance image:
///   P1: FAT32 EFI System Partition (`RUSTOS_ESP`) holding GRUB2 + L0 kernel/initramfs
///   P2: ext4 Linux filesystem (`RUSTOS_L0`) holding DVM + RustOS payloads
///   P3: FAT32 writable data/logs partition (`RUSTOS_DATA`)
pub(crate) fn write_usb_appliance_gpt_image(
    output: &Path,
    esp_dir: &Path,
    esp_mib: u64,
    l0_ext4_image: &Path,
    data_dir: &Path,
    data_mib: u64,
) -> Result<()> {
    let l0_bytes = fs::metadata(l0_ext4_image)
        .with_context(|| format!("stat L0 ext4 image {}", l0_ext4_image.display()))?
        .len();
    if l0_bytes == 0 || !l0_bytes.is_multiple_of(MIB) {
        bail!(
            "L0 ext4 image {} must be a non-empty multiple of 1 MiB (got {} bytes)",
            l0_ext4_image.display(),
            l0_bytes
        );
    }
    let esp_blocks = esp_mib * (MIB / SECTOR_BYTES);
    let l0_blocks = l0_bytes / SECTOR_BYTES;
    let data_blocks = data_mib * (MIB / SECTOR_BYTES);

    let p1 = Partition {
        type_guid: EFI_SYSTEM_PART_GUID,
        guid: random_guid()?,
        start_lba: FIRST_PARTITION_LBA,
        blocks: esp_blocks,
        name: String::from("RUSTOS_ESP"),
        attributes: 0,
    };
    let p2 = Partition {
        type_guid: LINUX_FILESYSTEM_PART_GUID,
        guid: random_guid()?,
        start_lba: p1.end_lba() + 1,
        blocks: l0_blocks,
        name: String::from("RUSTOS_L0"),
        attributes: 0,
    };
    let p3 = Partition {
        type_guid: BASIC_DATA_PART_GUID,
        guid: random_guid()?,
        start_lba: p2.end_lba() + 1,
        blocks: data_blocks,
        name: String::from("RUSTOS_DATA"),
        attributes: 0,
    };
    let partitions = [p1, p2, p3];
    let total_bytes = disk_blocks(partitions[2].end_lba()) * SECTOR_BYTES;

    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    let staging = output.with_extension("img.tmp");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&staging)
        .with_context(|| format!("create USB GPT staging image {}", staging.display()))?;
    file.set_len(total_bytes)?;

    write_tables(&mut file, random_guid()?, &partitions)?;
    format_fat32(&mut file, &partitions[0], *b"RUSTOS_ESP ", 0x5255_5301)?;
    copy_host_dir_into_fat32(&mut file, &partitions[0], esp_dir)?;

    {
        let mut src = std::fs::File::open(l0_ext4_image)
            .with_context(|| format!("open L0 ext4 image {}", l0_ext4_image.display()))?;
        let mut offset = partitions[1].offset();
        let mut buf = vec![0_u8; 1024 * 1024];
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file.write_all_at(&buf[..n], offset)?;
            offset += n as u64;
        }
    }

    format_fat32(&mut file, &partitions[2], *b"RUSTOS_DATA", 0x5255_5303)?;
    copy_host_dir_into_fat32(&mut file, &partitions[2], data_dir)?;

    file.sync_all()?;
    drop(file);
    fs::rename(&staging, output)?;
    println!(
        "xtask: wrote standalone USB GPT image {} ({} MiB: ESP {} MiB, RUSTOS_L0 {} MiB, RUSTOS_DATA {} MiB)",
        output.display(),
        total_bytes / MIB,
        esp_mib,
        l0_bytes / MIB,
        data_mib,
    );
    Ok(())
}

/// Zeroes `len` bytes at `offset`, as a hole when the filesystem can.
fn clear_range(file: &std::fs::File, offset: u64, len: u64) -> Result<()> {
    // SAFETY: `file` is an open regular file for the call.
    let punched = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            offset as libc::off_t,
            len as libc::off_t,
        )
    };
    if punched == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if !matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)) {
        return Err(err).context("clear partition range");
    }
    let zeros = vec![0_u8; MIB as usize];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(MIB) as usize;
        file.write_all_at(&zeros[..n], offset + done)?;
        done += n as u64;
    }
    Ok(())
}

/// Copies `len` bytes of `src` at `src_offset` to `dst` at `dst_offset`,
/// moving only the data extents of `src` (its holes stay holes in a freshly
/// sized `dst`; clear the destination range first when it is not).
fn copy_range(src: &std::fs::File, src_offset: u64, dst: &std::fs::File, dst_offset: u64, len: u64) -> Result<()> {
    let end = src_offset + len;
    let mut cursor = src_offset;
    while cursor < end {
        // SAFETY: `src` is an open regular file for the call.
        let data = unsafe { libc::lseek64(src.as_raw_fd(), cursor as libc::off64_t, libc::SEEK_DATA) };
        if data < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENXIO) => break,
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS) => {
                    return copy_range_dense(src, cursor, dst, dst_offset + (cursor - src_offset), end - cursor);
                }
                _ => return Err(err).context("seek to next data extent"),
            }
        }
        let data = (data as u64).min(end);
        if data >= end {
            break;
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek64(src.as_raw_fd(), data as libc::off64_t, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(std::io::Error::last_os_error()).context("seek to end of data extent");
        }
        let run_end = (hole as u64).min(end);
        let mut in_off = data as libc::off64_t;
        let mut out_off = (dst_offset + (data - src_offset)) as libc::off64_t;
        while (in_off as u64) < run_end {
            let want = (run_end - in_off as u64).min(1 << 30) as usize;
            // SAFETY: both descriptors are open regular files; the offsets are live locals.
            let copied = unsafe {
                libc::copy_file_range(src.as_raw_fd(), &mut in_off, dst.as_raw_fd(), &mut out_off, want, 0)
            };
            if copied > 0 {
                continue;
            }
            if copied == 0 {
                bail!("source shortened while copying a disk image");
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => {}
                Some(libc::ENOSYS | libc::EXDEV | libc::EOPNOTSUPP | libc::EINVAL | libc::EPERM) => {
                    let done = in_off as u64 - data;
                    copy_range_dense(
                        src,
                        data + done,
                        dst,
                        dst_offset + (data - src_offset) + done,
                        run_end - (data + done),
                    )?;
                    break;
                }
                _ => return Err(err).context("copy disk image data"),
            }
        }
        cursor = run_end;
    }
    Ok(())
}

/// Buffered copy that skips all-zero chunks.
fn copy_range_dense(src: &std::fs::File, src_offset: u64, dst: &std::fs::File, dst_offset: u64, len: u64) -> Result<()> {
    let mut buffer = vec![0_u8; MIB as usize];
    let mut done = 0;
    while done < len {
        let n = (len - done).min(MIB) as usize;
        src.read_exact_at(&mut buffer[..n], src_offset + done)
            .context("source shortened while copying a disk image")?;
        if buffer[..n].iter().any(|&byte| byte != 0) {
            dst.write_all_at(&buffer[..n], dst_offset + done)?;
        }
        done += n as u64;
    }
    Ok(())
}

/// A temporary file beside `output` that becomes `output` only once complete.
fn temp_beside(output: &Path) -> Result<tempfile::NamedTempFile> {
    let parent = output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    Ok(tempfile::NamedTempFile::new_in(parent)?)
}

fn publish(temp: tempfile::NamedTempFile, output: &Path) -> Result<()> {
    temp.as_file().sync_all()?;
    temp.persist(output)
        .with_context(|| format!("publish disk image {}", output.display()))?;
    Ok(())
}

fn system_partition(sizes: &DiskSizes, guid: [u8; 16]) -> Partition {
    Partition {
        type_guid: BASIC_DATA_PART_GUID,
        guid,
        start_lba: FIRST_PARTITION_LBA,
        blocks: sizes.system_bytes / SECTOR_BYTES,
        name: SYSTEM_PARTITION_NAME.to_owned(),
        attributes: ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_NO_DRIVE_LETTER,
    }
}

fn c_partition(sizes: &DiskSizes, system: &Partition, guid: [u8; 16]) -> Partition {
    Partition {
        type_guid: BASIC_DATA_PART_GUID,
        guid,
        start_lba: system.end_lba() + 1,
        blocks: sizes.c_bytes / SECTOR_BYTES,
        name: C_PARTITION_NAME.to_owned(),
        attributes: 0,
    }
}

fn check_sizes(sizes: &DiskSizes) -> Result<()> {
    for (what, bytes) in [("system", sizes.system_bytes), ("C:", sizes.c_bytes), ("ESP", sizes.esp_bytes)] {
        if bytes == 0 || !bytes.is_multiple_of(MIB) {
            bail!("{what} partition size must be a non-zero multiple of 1 MiB");
        }
    }
    Ok(())
}

/// The ESP disk: one FAT32 EFI System Partition holding exactly
/// `EFI/BOOT/BOOTX64.EFI`.
pub(crate) fn write_esp_disk(output: &Path, loader: &Path, sizes: &DiskSizes) -> Result<()> {
    check_sizes(sizes)?;
    let loader_bytes = fs::read(loader).with_context(|| format!("read UEFI loader {}", loader.display()))?;
    let partition = Partition {
        type_guid: EFI_SYSTEM_PART_GUID,
        guid: ESP_PART_GUID,
        start_lba: FIRST_PARTITION_LBA,
        blocks: sizes.esp_bytes / SECTOR_BYTES,
        name: ESP_PARTITION_NAME.to_owned(),
        attributes: 0,
    };
    let mut temp = temp_beside(output)?;
    let file = temp.as_file_mut();
    file.set_len(disk_blocks(partition.end_lba()) * SECTOR_BYTES)?;
    format_fat32(file, &partition, *b"RUSTOSESP  ", 0x5255_4553)?;
    {
        let slice = PartitionFileSlice::new(&mut *file, partition.offset(), partition.bytes());
        let volume = fatfs::FileSystem::new(fatfs::StdIoWrapper::new(slice), fatfs::FsOptions::new())
            .context("mount the new ESP")?;
        {
            let root = volume.root_dir();
            let efi = root.create_dir("EFI").context("create EFI/")?;
            let boot = efi.create_dir("BOOT").context("create EFI/BOOT/")?;
            let mut loader_file = boot.create_file("BOOTX64.EFI").context("create BOOTX64.EFI")?;
            fatfs::Write::write_all(&mut loader_file, &loader_bytes)?;
            fatfs::Write::flush(&mut loader_file)?;
        }
        volume.unmount().context("unmount the new ESP")?;
    }
    write_tables(file, ESP_DISK_GUID, &[partition])?;
    publish(temp, output)
}

/// The system disk: a GPT disk whose only partition (`RUSTOSSYSTEM`) holds the
/// already populated FAT32 volume `raw_fat`, which must be exactly
/// `sizes.system_bytes` long.
pub(crate) fn write_system_disk(output: &Path, raw_fat: &Path, sizes: &DiskSizes) -> Result<()> {
    check_sizes(sizes)?;
    let source = std::fs::File::open(raw_fat).with_context(|| format!("open {}", raw_fat.display()))?;
    if source.metadata()?.len() != sizes.system_bytes {
        bail!(
            "system volume {} is {} bytes, expected the {} byte system partition",
            raw_fat.display(),
            source.metadata()?.len(),
            sizes.system_bytes
        );
    }
    let partition = system_partition(sizes, SYSTEM_PART_GUID);
    let mut temp = temp_beside(output)?;
    let file = temp.as_file_mut();
    file.set_len(disk_blocks(partition.end_lba()) * SECTOR_BYTES)?;
    copy_range(&source, 0, file, partition.offset(), sizes.system_bytes)?;
    write_tables(file, SYSTEM_DISK_GUID, &[partition])?;
    publish(temp, output)
}

/// The system partition of `system_disk`: where its bytes are and how long.
fn system_source(system_disk: &Path, sizes: &DiskSizes) -> Result<(std::fs::File, Partition)> {
    let layout = read_layout(system_disk)?;
    let partition = find_partition(&layout, system_disk, SYSTEM_PARTITION_NAME)?.clone();
    if partition.start_lba != FIRST_PARTITION_LBA || partition.bytes() != sizes.system_bytes {
        bail!(
            "{} does not hold a {} byte system partition at 1 MiB; run `cargo xtask build`",
            system_disk.display(),
            sizes.system_bytes
        );
    }
    let file = std::fs::File::open(system_disk)?;
    Ok((file, partition))
}

/// Creates a new OS disk at `output` from `system_disk`: P0 is the system
/// partition's bytes, P1 (when `c_drive` is writable) a freshly formatted
/// `C:`. Both partitions and the disk get new random GUIDs, so two disks never
/// collide in `vfsd`'s letter book.
pub(crate) fn create_os_disk(output: &Path, system_disk: &Path, c_drive: CDrive, sizes: &DiskSizes) -> Result<()> {
    check_sizes(sizes)?;
    let (source, source_partition) = system_source(system_disk, sizes)?;
    let system = system_partition(sizes, SYSTEM_PART_GUID);
    let mut partitions = vec![system.clone()];
    if c_drive == CDrive::Writable {
        partitions.push(c_partition(sizes, &system, random_guid()?));
    }
    let mut temp = temp_beside(output)?;
    let file = temp.as_file_mut();
    let last_partition = partitions
        .last()
        .context("OS disk layout must contain at least one partition")?;
    file.set_len(disk_blocks(last_partition.end_lba()) * SECTOR_BYTES)?;
    copy_range(&source, source_partition.offset(), file, system.offset(), sizes.system_bytes)?;
    if let Some(c) = partitions.get(1) {
        format_fat32(file, c, *b"RUSTOSC    ", u32::from_le_bytes(random_bytes::<4>()?))?;
    }
    write_tables(file, random_guid()?, &partitions)?;
    publish(temp, output)
}

/// Refreshes the system partition of an existing OS disk in place from
/// `system_disk`. The GPT, both GUIDs and `C:` are left exactly as they are. A
/// file that is not an OS disk of the current layout is refused untouched.
pub(crate) fn refresh_os_disk(os_disk: &Path, system_disk: &Path, sizes: &DiskSizes) -> Result<()> {
    check_sizes(sizes)?;
    let layout = read_layout(os_disk).with_context(|| {
        format!(
            "{} is not an OS disk of the current layout (an older single-disk image must be deleted and recreated)",
            os_disk.display()
        )
    })?;
    let system = find_partition(&layout, os_disk, SYSTEM_PARTITION_NAME)?;
    let c = find_partition(&layout, os_disk, C_PARTITION_NAME)?;
    if layout.partitions.len() != 2
        || system.start_lba != FIRST_PARTITION_LBA
        || system.bytes() != sizes.system_bytes
        || c.start_lba != system.end_lba() + 1
        || system.guid == c.guid
    {
        bail!(
            "{} does not have the current OS disk layout (system partition {} bytes at 1 MiB, then C:); \
             delete it to recreate it",
            os_disk.display(),
            sizes.system_bytes
        );
    }
    let (source, source_partition) = system_source(system_disk, sizes)?;
    let disk = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(os_disk)
        .with_context(|| format!("open OS disk {}", os_disk.display()))?;
    clear_range(&disk, system.offset(), system.bytes())?;
    copy_range(&source, source_partition.offset(), &disk, system.offset(), sizes.system_bytes)?;
    disk.sync_data()?;
    Ok(())
}

/// A blank data disk: one FAT32 partition that fills the disk, with its own
/// random partition GUID so its drive letter is its own.
pub(crate) fn write_data_disk(output: &Path, disk_bytes: u64, label: [u8; 11]) -> Result<()> {
    // The primary array sits behind the first usable LBA, a backup array and
    // header after the last one.
    const RESERVED_SECTORS: u64 = FIRST_PARTITION_LBA + GPT_ARRAY_SECTORS + 1;
    if disk_bytes == 0 || !disk_bytes.is_multiple_of(4096) {
        bail!("data disk size must be a non-zero multiple of 4096 bytes");
    }
    let total_blocks = disk_bytes / SECTOR_BYTES;
    let data_blocks = total_blocks
        .checked_sub(RESERVED_SECTORS)
        .filter(|blocks| *blocks >= 128 * 1024)
        .context("data disk is too small for a FAT32 partition (need at least 64 MiB)")?;
    let partition = Partition {
        type_guid: BASIC_DATA_PART_GUID,
        guid: random_guid()?,
        start_lba: FIRST_PARTITION_LBA,
        blocks: data_blocks,
        name: DATA_PARTITION_NAME.to_owned(),
        attributes: 0,
    };
    debug_assert_eq!(disk_blocks(partition.end_lba()), total_blocks);
    let mut temp = temp_beside(output)?;
    let file = temp.as_file_mut();
    file.set_len(disk_bytes)?;
    format_fat32(file, &partition, label, u32::from_le_bytes(random_bytes::<4>()?))?;
    write_tables(file, random_guid()?, &[partition])?;
    publish(temp, output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use storage_core::{BlockDevice, MemBlockDevice, detect_partitions};

    const SMALL: DiskSizes = DiskSizes { system_bytes: 64 * MIB, c_bytes: 64 * MIB, esp_bytes: 64 * MIB };

    /// A populated raw FAT32 volume of `SMALL.system_bytes` holding `marker`.
    fn raw_system_volume(path: &Path, marker: &[u8]) {
        let mut file = std::fs::OpenOptions::new().create(true).read(true).write(true).truncate(true).open(path).unwrap();
        file.set_len(SMALL.system_bytes).unwrap();
        let partition = Partition {
            type_guid: BASIC_DATA_PART_GUID,
            guid: [1; 16],
            start_lba: 0,
            blocks: SMALL.system_bytes / SECTOR_BYTES,
            name: String::new(),
            attributes: 0,
        };
        format_fat32(&mut file, &partition, *b"RUSTOS     ", 7).unwrap();
        let volume = fatfs::FileSystem::new(fatfs::StdIoWrapper::new(file), fatfs::FsOptions::new()).unwrap();
        {
            let mut marker_file = volume.root_dir().create_file("nucleus.elf").unwrap();
            fatfs::Write::write_all(&mut marker_file, marker).unwrap();
        }
        volume.unmount().unwrap();
    }

    fn system_disk(dir: &Path, marker: &[u8]) -> std::path::PathBuf {
        let raw = dir.join("system.raw");
        raw_system_volume(&raw, marker);
        let disk = dir.join("system.img");
        write_system_disk(&disk, &raw, &SMALL).unwrap();
        disk
    }

    fn read_in_partition(disk: &Path, name: &str, file: &str) -> Option<Vec<u8>> {
        let layout = read_layout(disk).unwrap();
        let partition = layout.partitions.iter().find(|p| p.name == name)?;
        let mut raw = std::fs::File::open(disk).unwrap();
        let slice = PartitionFileSlice::new(&mut raw, partition.offset(), partition.bytes());
        let volume = fatfs::FileSystem::new(fatfs::StdIoWrapper::new(slice), fatfs::FsOptions::new()).ok()?;
        let mut out = Vec::new();
        let mut handle = volume.root_dir().open_file(file).ok()?;
        handle.read_to_end(&mut out).ok()?;
        Some(out)
    }

    #[test]
    fn esp_disk_holds_exactly_the_loader_and_is_a_gpt_esp() {
        let dir = tempfile::tempdir().unwrap();
        let loader = dir.path().join("loader.efi");
        std::fs::write(&loader, b"MZ-loader").unwrap();
        let disk = dir.path().join("esp.img");
        write_esp_disk(&disk, &loader, &SMALL).unwrap();
        let layout = read_layout(&disk).unwrap();
        assert_eq!(layout.partitions.len(), 1);
        assert_eq!(layout.partitions[0].type_guid, EFI_SYSTEM_PART_GUID);
        assert_eq!(read_in_partition(&disk, ESP_PARTITION_NAME, "EFI/BOOT/BOOTX64.EFI").unwrap(), b"MZ-loader");
        // Nothing else lives on the ESP.
        let mut raw = std::fs::File::open(&disk).unwrap();
        let partition = &layout.partitions[0];
        let slice = PartitionFileSlice::new(&mut raw, partition.offset(), partition.bytes());
        let volume = fatfs::FileSystem::new(fatfs::StdIoWrapper::new(slice), fatfs::FsOptions::new()).unwrap();
        let top: Vec<String> = volume.root_dir().iter().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(top, ["EFI"]);
    }

    #[test]
    fn the_guest_parser_reads_every_disk_this_module_writes() {
        let dir = tempfile::tempdir().unwrap();
        let system = system_disk(dir.path(), b"v1");
        let os = dir.path().join("os.img");
        create_os_disk(&os, &system, CDrive::Writable, &SMALL).unwrap();
        // Load the sparse file into memory only for the partition-table area.
        let raw = std::fs::File::open(&os).unwrap();
        let total = raw.metadata().unwrap().len() / SECTOR_BYTES;
        let mut dev = MemBlockDevice::new_zeroed(512, total);
        let mut head = vec![0_u8; 34 * 512];
        raw.read_exact_at(&mut head, 0).unwrap();
        let mut tail = vec![0_u8; 33 * 512];
        raw.read_exact_at(&mut tail, (total - 33) * 512).unwrap();
        dev.write_blocks(0, &head).unwrap();
        dev.write_blocks(total - 33, &tail).unwrap();
        let parts = detect_partitions(&mut dev).unwrap();
        assert_eq!(parts.len(), 2);
        let layout = read_layout(&os).unwrap();
        assert_eq!(parts[0].guid, Some(layout.partitions[0].guid));
        assert_eq!(parts[1].guid, Some(layout.partitions[1].guid));
        assert_eq!(parts[1].start_lba, parts[0].start_lba + parts[0].block_count);
    }

    #[test]
    fn a_new_os_disk_has_a_hidden_system_partition_and_its_own_c_guid() {
        let dir = tempfile::tempdir().unwrap();
        let system = system_disk(dir.path(), b"v1");
        let first = dir.path().join("a.img");
        let second = dir.path().join("b.img");
        create_os_disk(&first, &system, CDrive::Writable, &SMALL).unwrap();
        create_os_disk(&second, &system, CDrive::Writable, &SMALL).unwrap();
        let a = read_layout(&first).unwrap();
        let b = read_layout(&second).unwrap();
        assert_eq!(a.partitions[0].name, SYSTEM_PARTITION_NAME);
        assert_eq!(a.partitions[1].name, C_PARTITION_NAME);
        assert_eq!(a.partitions[0].attributes, ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_NO_DRIVE_LETTER);
        assert_eq!(a.partitions[1].attributes, 0);
        assert_ne!(a.partitions[1].guid, b.partitions[1].guid, "two OS disks must not share C:'s GUID");
        assert_ne!(a.partitions[1].guid, a.partitions[0].guid);
        assert_eq!(read_in_partition(&first, SYSTEM_PARTITION_NAME, "nucleus.elf").unwrap(), b"v1");
        assert!(read_in_partition(&first, C_PARTITION_NAME, "nucleus.elf").is_none(), "C: starts empty");
    }

    #[test]
    fn a_read_only_os_disk_has_no_c_partition() {
        let dir = tempfile::tempdir().unwrap();
        let system = system_disk(dir.path(), b"v1");
        let os = dir.path().join("ro.img");
        create_os_disk(&os, &system, CDrive::Absent, &SMALL).unwrap();
        let layout = read_layout(&os).unwrap();
        assert_eq!(layout.partitions.len(), 1);
        assert_eq!(read_in_partition(&os, SYSTEM_PARTITION_NAME, "nucleus.elf").unwrap(), b"v1");
        // Not refreshable as a persistent OS disk: it has no C:.
        assert!(refresh_os_disk(&os, &system, &SMALL).is_err());
    }

    #[test]
    fn refresh_replaces_the_system_partition_and_keeps_c_and_every_guid() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = system_disk(dir.path(), b"v1-longer-content");
        let os = dir.path().join("os.img");
        create_os_disk(&os, &v1, CDrive::Writable, &SMALL).unwrap();

        // The user writes to C:.
        {
            let layout = read_layout(&os).unwrap();
            let c = &layout.partitions[1];
            let mut raw = std::fs::OpenOptions::new().read(true).write(true).open(&os).unwrap();
            let slice = PartitionFileSlice::new(&mut raw, c.offset(), c.bytes());
            let volume = fatfs::FileSystem::new(fatfs::StdIoWrapper::new(slice), fatfs::FsOptions::new()).unwrap();
            {
                let mut f = volume.root_dir().create_file("note.txt").unwrap();
                fatfs::Write::write_all(&mut f, b"keep me").unwrap();
            }
            volume.unmount().unwrap();
        }
        let before = read_layout(&os).unwrap();
        let tables_before = std::fs::read(&os).unwrap()[..34 * 512].to_vec();

        // A different system image: new bytes where the old had data, holes
        // where the old had data, so a stale byte would survive a naive copy.
        let dir2 = tempfile::tempdir().unwrap();
        let v2 = system_disk(dir2.path(), b"v2");
        refresh_os_disk(&os, &v2, &SMALL).unwrap();

        assert_eq!(read_in_partition(&os, SYSTEM_PARTITION_NAME, "nucleus.elf").unwrap(), b"v2");
        assert_eq!(read_in_partition(&os, C_PARTITION_NAME, "note.txt").unwrap(), b"keep me");
        let after = read_layout(&os).unwrap();
        for (x, y) in before.partitions.iter().zip(&after.partitions) {
            assert_eq!((x.guid, x.start_lba, x.blocks), (y.guid, y.start_lba, y.blocks));
        }
        assert_eq!(std::fs::read(&os).unwrap()[..34 * 512], tables_before[..], "the GPT is not rewritten");
        // The system partition now equals the new image byte for byte.
        let layout = read_layout(&v2).unwrap();
        let source = std::fs::File::open(&v2).unwrap();
        let disk = std::fs::File::open(&os).unwrap();
        let (mut a, mut b) = (vec![0_u8; MIB as usize], vec![0_u8; MIB as usize]);
        let system_offset = layout.partitions[0].offset();
        for chunk in 0..(SMALL.system_bytes / MIB) {
            source.read_exact_at(&mut a, system_offset + chunk * MIB).unwrap();
            disk.read_exact_at(&mut b, system_offset + chunk * MIB).unwrap();
            assert!(a == b, "system partition differs in MiB {chunk}");
        }
    }

    #[test]
    fn refresh_refuses_foreign_files_without_touching_them() {
        let dir = tempfile::tempdir().unwrap();
        let system = system_disk(dir.path(), b"v1");
        // An older single-disk image: GPT with RUSTOSBOOT / RUSTOSDATA.
        let old = dir.path().join("old.img");
        create_os_disk(&old, &system, CDrive::Writable, &SMALL).unwrap();
        {
            let mut raw = std::fs::OpenOptions::new().read(true).write(true).open(&old).unwrap();
            let layout = read_layout(&old).unwrap();
            let mut parts = layout.partitions.clone();
            parts[0].name = "RUSTOSBOOT".to_owned();
            parts[1].name = "RUSTOSDATA".to_owned();
            write_tables(&mut raw, [9; 16], &parts).unwrap();
        }
        let plain = dir.path().join("plain.img");
        std::fs::write(&plain, vec![0xAB_u8; 1 << 20]).unwrap();
        let truncated = dir.path().join("short.img");
        {
            create_os_disk(&truncated, &system, CDrive::Writable, &SMALL).unwrap();
            let f = std::fs::OpenOptions::new().write(true).open(&truncated).unwrap();
            f.set_len(f.metadata().unwrap().len() - 512 * 1024).unwrap();
        }
        for path in [&old, &plain, &truncated] {
            let before = std::fs::read(path).unwrap();
            let error = refresh_os_disk(path, &system, &SMALL).unwrap_err();
            assert!(!format!("{error:#}").is_empty());
            assert_eq!(std::fs::read(path).unwrap(), before, "{} must stay untouched", path.display());
        }
    }

    #[test]
    fn data_disks_get_their_own_partition_guid() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.img"), dir.path().join("b.img"));
        write_data_disk(&a, 128 * MIB, *b"EXTRADISK  ").unwrap();
        write_data_disk(&b, 128 * MIB, *b"EXTRADISK  ").unwrap();
        assert_eq!(std::fs::metadata(&a).unwrap().len(), 128 * MIB);
        assert!(std::fs::metadata(&a).unwrap().blocks() * 512 < 4 * MIB, "sparse");
        let (la, lb) = (read_layout(&a).unwrap(), read_layout(&b).unwrap());
        assert_eq!(la.partitions.len(), 1);
        assert_ne!(la.partitions[0].guid, lb.partitions[0].guid);
        assert!(write_data_disk(&dir.path().join("odd.img"), 128 * MIB + 512, *b"EXTRADISK  ").is_err());
        assert!(write_data_disk(&dir.path().join("tiny.img"), 4096 * 64, *b"EXTRADISK  ").is_err());
    }

    #[test]
    fn sync_c_drive_updates_managed_apps_while_preserving_user_data() {
        let dir = tempfile::tempdir().unwrap();
        let system = system_disk(dir.path(), b"v1");
        let os = dir.path().join("os.img");
        create_os_disk(&os, &system, CDrive::Writable, &SMALL).unwrap();

        {
            let slice = open_partition_by_name(&os, C_PARTITION_NAME, true).unwrap();
            let vol = fatfs::FileSystem::new(fatfs::StdIoWrapper::new(slice), fatfs::FsOptions::new()).unwrap();
            {
                vol.root_dir().create_dir("apps").unwrap();
                vol.root_dir().create_dir("apps/chrome").unwrap();
                let mut f = vol.root_dir().create_file("apps/chrome/chrome").unwrap();
                fatfs::Write::write_all(&mut f, b"user-chrome").unwrap();
                let mut note = vol.root_dir().create_file("note.txt").unwrap();
                fatfs::Write::write_all(&mut note, b"keep").unwrap();
            }
            vol.unmount().unwrap();
        }

        let data_dir = dir.path().join("data-image");
        std::fs::create_dir_all(data_dir.join("apps/shell")).unwrap();
        std::fs::write(data_dir.join("apps/shell/shell.elf"), b"shell-v1").unwrap();
        sync_c_drive_dir(&os, &data_dir).unwrap();
        assert_eq!(read_in_partition(&os, C_PARTITION_NAME, "apps/shell/shell.elf").unwrap(), b"shell-v1");
        assert_eq!(read_in_partition(&os, C_PARTITION_NAME, "apps/chrome/chrome").unwrap(), b"user-chrome");
        assert_eq!(read_in_partition(&os, C_PARTITION_NAME, "note.txt").unwrap(), b"keep");

        std::fs::write(data_dir.join("apps/shell/shell.elf"), b"shell-v2-longer").unwrap();
        sync_c_drive_dir(&os, &data_dir).unwrap();
        assert_eq!(read_in_partition(&os, C_PARTITION_NAME, "apps/shell/shell.elf").unwrap(), b"shell-v2-longer");
        assert_eq!(read_in_partition(&os, C_PARTITION_NAME, "apps/chrome/chrome").unwrap(), b"user-chrome");
    }
}
