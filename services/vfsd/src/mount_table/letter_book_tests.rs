//! Multi-mount table submodule: drive-letter persistence unit tests.
//!
//! - **Owner:** `vfsd` owns mount registration, drive-letter assignment, and
//!   shared block-device wrapping.
//! - **Boundary:** Disk geometry, partition tables, persisted letter books, and
//!   relative paths from mounted filesystems are untrusted.
//! - **Lifecycle:** Memory mounts exist at boot; disk mounts attach after
//!   storage admission and detach cleanly on volume quarantine or reset.
//! - **Concurrency:** `SharedBlockDevice` parks contended waiters across IPC;
//!   `MountTable` itself is serialized by the storage owner gate.
//! - **Failure:** Unreadable or corrupt disks quarantine without fabricating
//!   empty success; letter-book I/O errors are reported explicitly.
//! - **Forbidden:** Spinning across IPC, silent mount replacement, or leaking
//!   stale read-map authorities across remounts.
//! - **Evidence:** `mount_table::tests`, `mount_table::letter_book_tests`, and
//!   `w13_kani_neg_ancestor`.

use super::*;
use storage_core::fs::FsTimestamp;
use storage_core::MemBlockDevice;
use storage_fat::FatDisk;

type Shared = SharedBlockDevice<MemBlockDevice>;

fn zero_clock() -> FsTimestamp {
    FsTimestamp::default()
}

fn format_fat_mem_disk(block_count: u64) -> MemBlockDevice {
    let dev = MemBlockDevice::new_zeroed(512, block_count);
    let mut disk = FatDisk::new(dev).expect("fat disk");
    fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format fat");
    disk.into_inner()
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// A GPT disk with one FAT volume per `(blocks, guid_seed)` entry; the
/// partition GUID is `guid_seed` repeated.
fn gpt_disk(parts: &[(u64, u8)]) -> MemBlockDevice {
    const FIRST: u64 = 2048;
    let mut starts = Vec::new();
    let mut next = FIRST;
    for (count, _) in parts {
        starts.push(next);
        next += count;
    }
    let last = next - 1;
    let total = last + 1 + 32 + 1;
    let mut disk = MemBlockDevice::new_zeroed(512, total);
    let bytes = disk.as_bytes_mut();
    let mut entries = vec![0_u8; 128 * 128];
    for (idx, ((count, seed), start)) in parts.iter().zip(&starts).enumerate() {
        let image = format_fat_mem_disk(*count);
        let off = (*start as usize) * 512;
        bytes[off..off + image.as_bytes().len()].copy_from_slice(image.as_bytes());
        let entry = &mut entries[idx * 128..(idx + 1) * 128];
        entry[..16].fill(0xEB); // basic data type GUID, any non-zero value
        entry[16..32].fill(*seed);
        entry[32..40].copy_from_slice(&start.to_le_bytes());
        entry[40..48].copy_from_slice(&(start + count - 1).to_le_bytes());
    }
    bytes[450] = 0xee;
    bytes[510] = 0x55;
    bytes[511] = 0xaa;
    let entries_crc = crc32(&entries);
    for (header_lba, alternate, array_lba) in [(1_u64, total - 1, 2_u64), (total - 1, 1, total - 33)] {
        let mut header = [0_u8; 512];
        header[..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x0001_0000_u32.to_le_bytes());
        header[12..16].copy_from_slice(&92_u32.to_le_bytes());
        header[24..32].copy_from_slice(&header_lba.to_le_bytes());
        header[32..40].copy_from_slice(&alternate.to_le_bytes());
        header[40..48].copy_from_slice(&34_u64.to_le_bytes());
        header[48..56].copy_from_slice(&last.to_le_bytes());
        header[72..80].copy_from_slice(&array_lba.to_le_bytes());
        header[80..84].copy_from_slice(&128_u32.to_le_bytes());
        header[84..88].copy_from_slice(&128_u32.to_le_bytes());
        header[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let crc = crc32(&header[..92]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
        let at = header_lba as usize * 512;
        bytes[at..at + 512].copy_from_slice(&header);
        let at = array_lba as usize * 512;
        bytes[at..at + entries.len()].copy_from_slice(&entries);
    }
    disk
}

/// OS disk: system, `C:`, and one more partition owning a letter.
fn os_disk() -> Shared {
    SharedBlockDevice::new(gpt_disk(&[(4096, 0x01), (4096, 0x02), (4096, 0x03)]), FnPark::SPIN)
}

fn extra(seed: u8) -> Shared {
    SharedBlockDevice::new(gpt_disk(&[(4096, seed)]), FnPark::SPIN)
}

/// One boot: the OS disk, then the extra disks in the given order.
fn boot(os: &Shared, extras: &[&Shared], read_only: bool) -> MountTable {
    let mut table = MountTable::new();
    table.mount_tmpfs_defaults(zero_clock, None).unwrap();
    table.mount_fat_disk_into(os.clone(), read_only, 9).unwrap();
    for disk in extras {
        table.mount_extra_disk((*disk).clone(), read_only, 9, None, true).unwrap();
    }
    table
}

fn marker(table: &MountTable, letter: char, name: &str) -> bool {
    let mount = drive_mount_point(letter);
    let path = format!("{mount}/{name}");
    table.resolve(&path).is_some_and(|(entry, rel)| {
        entry.mount_point == mount && entry.volume.metadata(&rel).is_ok()
    })
}

fn put_book(table: &MountTable, bytes: &[u8]) {
    let (data, _) = table.resolve("/partitions/C/x").unwrap();
    let _ = data.volume.mkdir(".rustos");
    data.volume
        .open_prepare(
            LETTER_BOOK_PATH,
            FsOpenOptions { create: true, truncate: true, write: true, ..Default::default() },
        )
        .unwrap();
    data.volume.write_at(LETTER_BOOK_PATH, 0, bytes).unwrap();
    data.volume.flush().unwrap();
}

fn book_bytes(table: &MountTable) -> Option<Vec<u8>> {
    let (data, _) = table.resolve("/partitions/C/x").unwrap();
    let len = data.volume.metadata(LETTER_BOOK_PATH).ok()?.len as usize;
    let mut out = vec![0_u8; len];
    let n = data.volume.read_at(LETTER_BOOK_PATH, 0, &mut out).ok()?;
    out.truncate(n);
    Some(out)
}

#[test]
fn a_letter_follows_its_partition_across_boots_and_disk_order() {
    let (os, a, b) = (os_disk(), extra(0xA0), extra(0xB0));
    let mut first = boot(&os, &[&a, &b], false);
    // OS disk's third partition, then disk a, then disk b.
    assert!(first.drive_failures().is_empty());
    assert_eq!(first.persist_drive_letters(), Ok(true));
    first.resolve("/partitions/E/x").unwrap().0.volume.mkdir("on-a").unwrap();
    first.resolve("/partitions/F/x").unwrap().0.volume.mkdir("on-b").unwrap();
    first.resolve("/partitions/D/x").unwrap().0.volume.mkdir("on-os3").unwrap();
    for letter in ["D", "E", "F"] {
        first.resolve(&format!("/partitions/{letter}/x")).unwrap().0.volume.flush().unwrap();
    }
    drop(first);

    // The disks swap places and a new disk is attached before both.
    let c = extra(0xC0);
    let mut second = boot(&os, &[&c, &b, &a], false);
    assert!(marker(&second, 'd', "on-os3"));
    assert!(marker(&second, 'e', "on-a"), "a stays E: wherever it is attached");
    assert!(marker(&second, 'f', "on-b"));
    assert_eq!(second.resolve("/partitions/G/x").unwrap().0.mount_point, "/partitions/G", "newcomer takes the next letter");
    assert_eq!(second.persist_drive_letters(), Ok(true));
    let stored = String::from_utf8(book_bytes(&second).unwrap()).unwrap();
    assert!(stored.contains("d gpt:03030303"), "{stored}");
    assert!(stored.contains("g gpt:c0c0c0c0"), "{stored}");
    drop(second);

    // A disk that is absent keeps its letter reserved for a later return.
    let third = boot(&os, &[&b], false);
    assert!(marker(&third, 'f', "on-b"));
    assert!(third.resolve("/partitions/E/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
    let d = extra(0xD0);
    let fourth = boot(&os, &[&d, &a], false);
    assert!(marker(&fourth, 'e', "on-a"));
    assert_eq!(fourth.resolve("/partitions/H/x").unwrap().0.mount_point, "/partitions/H");
}

#[test]
fn a_partition_that_fails_to_mount_keeps_its_letter_and_shifts_nothing() {
    let os = os_disk();
    let bad = SharedBlockDevice::new(gpt_disk(&[(4096, 0x40), (4096, 0x41)]), FnPark::SPIN);
    // Break the first volume's boot sector.
    {
        let mut dev = bad.clone();
        dev.write_blocks(2048, &[0_u8; 512]).unwrap();
    }
    let mut first = boot(&os, &[&bad], false);
    // D: is the OS disk's third partition; the broken volume is E:.
    assert_eq!(first.drive_failures().len(), 1);
    assert_eq!(first.drive_failures()[0].0, 'e');
    assert!(first.resolve("/partitions/E/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
    first.resolve("/partitions/F/x").unwrap().0.volume.mkdir("second").unwrap();
    first.resolve("/partitions/F/x").unwrap().0.volume.flush().unwrap();
    assert_eq!(first.persist_drive_letters(), Ok(true));
    drop(first);

    // Again, with another disk in front: nothing shifts, the newcomer is G:.
    let fresh = extra(0x50);
    let second = boot(&os, &[&fresh, &bad], false);
    assert_eq!(second.drive_failures().iter().map(|f| f.0).collect::<Vec<_>>(), ['e']);
    assert!(marker(&second, 'f', "second"));
    assert_eq!(second.resolve("/partitions/G/x").unwrap().0.mount_point, "/partitions/G");
}

#[test]
fn a_missing_book_is_created_and_a_complete_one_is_not_rewritten() {
    let os = os_disk();
    let mut first = boot(&os, &[], false);
    assert!(book_bytes(&first).is_none());
    assert_eq!(first.persist_drive_letters(), Ok(true));
    assert_eq!(first.persist_drive_letters(), Ok(false), "nothing new to store");
    let stored = book_bytes(&first).unwrap();
    assert!(String::from_utf8(stored.clone()).unwrap().starts_with("# rustos drive letters v1\nd gpt:"));
    let (data, _) = first.resolve("/partitions/C/x").unwrap();
    assert!(data.volume.metadata(LETTER_BOOK_TEMP_PATH).is_err(), "the temp file is renamed away");
    drop(first);
    let mut second = boot(&os, &[], false);
    assert_eq!(second.letter_book_notice(), None);
    assert_eq!(second.persist_drive_letters(), Ok(false));
    assert_eq!(book_bytes(&second).unwrap(), stored);
}

#[test]
fn an_unreadable_book_is_never_overwritten_and_letters_still_work() {
    let os = os_disk();
    let first = boot(&os, &[], false);
    put_book(&first, b"\xff\xfe not a book \x00");
    drop(first);
    let mut second = boot(&os, &[&extra(0x70)], false);
    assert_eq!(second.letter_book_notice(), Some((crate::EIO, 0)));
    assert!(second.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"));
    assert!(second.resolve("/partitions/E/x").is_some_and(|(e, _)| e.mount_point == "/partitions/E"));
    assert_eq!(second.persist_drive_letters(), Ok(false));
    assert_eq!(book_bytes(&second).unwrap(), b"\xff\xfe not a book \x00");
}

#[test]
fn unusable_lines_are_dropped_but_good_entries_keep_their_letters() {
    let os = os_disk();
    let first = boot(&os, &[], false);
    // The OS disk's third partition (GUID 03..) was recorded as H:.
    put_book(&first, b"# rustos drive letters v1\nh gpt:03030303030303030303030303030303\nnonsense\n");
    drop(first);
    let mut second = boot(&os, &[&extra(0x71)], false);
    assert_eq!(second.letter_book_notice(), Some((0, 1)));
    assert!(second.resolve("/partitions/H/x").is_some_and(|(e, _)| e.mount_point == "/partitions/H"));
    assert!(second.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"), "newcomer takes the lowest free");
    assert_eq!(second.persist_drive_letters(), Ok(true));
    let stored = String::from_utf8(book_bytes(&second).unwrap()).unwrap();
    assert!(stored.contains("h gpt:03030303") && stored.contains("d gpt:71717171"), "{stored}");
    assert!(!stored.contains("nonsense"));
}

#[test]
fn a_read_only_c_drive_assigns_letters_without_storing_them() {
    let os = os_disk();
    let mut table = boot(&os, &[&extra(0x72)], true);
    assert!(table.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"));
    assert!(table.resolve("/partitions/E/x").is_some_and(|(e, _)| e.mount_point == "/partitions/E"));
    assert_eq!(table.persist_drive_letters(), Ok(false));
    let (data, _) = table.resolve("/partitions/C/x").unwrap();
    assert!(data.volume.metadata(".rustos").is_err());
}

#[test]
fn dropping_volume_mounts_forgets_the_book_state() {
    let os = os_disk();
    let mut table = boot(&os, &[], false);
    assert_eq!(table.persist_drive_letters(), Ok(true));
    table.remove_volume_backed();
    assert_eq!(table.persist_drive_letters(), Ok(false));
    assert_eq!(table.letter_book_notice(), None);
}
