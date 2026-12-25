//! Multi-mount table submodule: mount table unit tests.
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
use rustos_user_abi::syscall::{
    DvmBlockInfoWire, BLOCK_BROKER_INFO_FLAG_READ_ONLY,
};
use storage_core::fs::{FsError, FsOpenOptions, FsTimestamp};
use storage_core::MemBlockDevice;
use storage_fat::FatDisk;

fn format_fat_mem_disk(block_count: u64) -> MemBlockDevice {
    let dev = MemBlockDevice::new_zeroed(512, block_count);
    let mut disk = FatDisk::new(dev).expect("fat disk");
    fatfs::format_volume(&mut disk, fatfs::FormatVolumeOptions::new()).expect("format fat");
    disk.into_inner()
}

fn build_mbr_two_partition_disk(p0_blocks: u64, p1_blocks: u64) -> MemBlockDevice {
    build_mbr_disk(&[p0_blocks, p1_blocks])
}

/// An MBR disk with one FAT volume per entry of `blocks` (at most four).
fn build_mbr_disk(blocks: &[u64]) -> MemBlockDevice {
    assert!(blocks.len() <= 4);
    let mut starts = Vec::new();
    let mut next = 2048_u64;
    for count in blocks {
        starts.push(next);
        next += count;
    }
    let mut disk = MemBlockDevice::new_zeroed(512, next + 64);
    let bytes = disk.as_bytes_mut();
    for (idx, (start, count)) in starts.iter().zip(blocks).enumerate() {
        let image = format_fat_mem_disk(*count);
        let off = (*start as usize) * 512;
        bytes[off..off + image.as_bytes().len()].copy_from_slice(image.as_bytes());
        // MBR partition entry (type 0x0c = FAT32 LBA).
        let entry = 446 + idx * 16;
        bytes[entry + 4] = 0x0c;
        bytes[entry + 8..entry + 12].copy_from_slice(&(*start as u32).to_le_bytes());
        bytes[entry + 12..entry + 16].copy_from_slice(&(*count as u32).to_le_bytes());
    }
    bytes[510] = 0x55;
    bytes[511] = 0xaa;
    disk
}

#[test]
fn block_geometry_allows_rw_zero_or_ro_flag_and_rejects_unknown() {
    let info_rw = DvmBlockInfoWire {
        generation: 3,
        capacity_sectors: 4096,
        logical_block_size: 512,
        physical_block_size: 512,
        flags: 0,
        disk_count: 1,
        ..DvmBlockInfoWire::default()
    };
    assert_eq!(
        crate::admit_dvm_block_geometry_with_allowed_flags(
            info_rw,
            3,
            4096,
            64 * 1024,
            BLOCK_BROKER_INFO_FLAG_READ_ONLY
        ),
        Ok((512, 4096))
    );
    let info_ro = DvmBlockInfoWire {
        flags: BLOCK_BROKER_INFO_FLAG_READ_ONLY,
        ..info_rw
    };
    assert_eq!(
        crate::admit_dvm_block_geometry_with_allowed_flags(
            info_ro,
            3,
            4096,
            64 * 1024,
            BLOCK_BROKER_INFO_FLAG_READ_ONLY
        ),
        Ok((512, 4096))
    );
    for disk_count in [0, crate::MAX_DISKS + 1] {
        let info_disks = DvmBlockInfoWire { disk_count, ..info_rw };
        assert_eq!(
            crate::admit_dvm_block_geometry_with_allowed_flags(
                info_disks,
                3,
                4096,
                64 * 1024,
                BLOCK_BROKER_INFO_FLAG_READ_ONLY
            ),
            Err(crate::EIO),
            "a transport reports between 1 and {} disks",
            crate::MAX_DISKS
        );
    }
    let info_bad = DvmBlockInfoWire { flags: 3, ..info_rw };
    assert!(crate::admit_dvm_block_geometry_with_allowed_flags(
        info_bad,
        3,
        4096,
        64 * 1024,
        BLOCK_BROKER_INFO_FLAG_READ_ONLY
    )
    .is_err());
}

#[test]
fn mount_table_longest_prefix_and_submount_listing() {
    let d1 = SharedBlockDevice::new(format_fat_mem_disk(4096), FnPark::SPIN);
    let d2 = SharedBlockDevice::new(format_fat_mem_disk(4096), FnPark::SPIN);
    let v1 = Arc::new(FatVolume::new_with_park_and_mode(d1, FnPark::SPIN, true).unwrap());
    let v2 = Arc::new(FatVolume::new_with_park_and_mode(d2, FnPark::SPIN, false).unwrap());

    let mut table = tmpfs_table();
    let id1 = table.mount("/", v1.clone(), Some(v1), 1);
    let id2 = table.mount("/partitions/C", v2.clone(), Some(v2), 1);

    let (m, rel) = table.resolve("/bin/ls").unwrap();
    assert_eq!(m.id, id1);
    assert_eq!(rel, "bin/ls");

    let (m, rel) = table.resolve("/partitions/C").unwrap();
    assert_eq!(m.id, id2);
    assert_eq!(rel, "");

    let (m, rel) = table.resolve("/partitions/C/sub/file.txt").unwrap();
    assert_eq!(m.id, id2);
    assert_eq!(rel, "sub/file.txt");

    // `/partitions/Cextra` must NOT match `/partitions/C`
    let (m, rel) = table.resolve("/partitions/Cextra/x").unwrap();
    assert_eq!(m.mount_point, "/partitions");
    assert_eq!(rel, "Cextra/x");

    assert_eq!(table.submount_names_at("/partitions"), alloc::vec!["C"]);
    assert!(table.submount_names_at("/partitions/C").is_empty());
}

#[test]
fn detached_reader_requires_exact_live_mount_and_source() {
    let volume = |bytes: &[u8]| {
        let disk = SharedBlockDevice::new(format_fat_mem_disk(4096), FnPark::SPIN);
        let volume = FatVolume::new_with_park_and_mode(disk, FnPark::SPIN, false).unwrap();
        volume.open_prepare("same.dat", FsOpenOptions { create: true, write: true, ..Default::default() }).unwrap();
        volume.write_at("same.dat", 0, bytes).unwrap();
        Arc::new(volume)
    };
    let first = volume(b"old");
    let next = volume(b"new");
    let first_source: Arc<dyn ReadMapSupport> = first.clone();
    let next_source: Arc<dyn ReadMapSupport> = next.clone();
    let read_map = first_source.plan_read("same.dat", 4096).unwrap();
    let mut table = MountTable::new();
    let first_mount = table.mount("/", first, Some(first_source.clone()), 3);
    assert!(table.by_id(first_mount).is_some_and(|mount| mount.has_detached_read_source(first_mount, &first_source)));
    assert!(!table.by_id(first_mount).is_some_and(|mount| mount.has_detached_read_source(first_mount, &next_source)));

    // The device lease can remain live in a worker while the old mount
    // is retired, even if the new mount uses the same path and epoch.
    let next_mount = table.mount("/", next, Some(next_source.clone()), 3);
    let mut bytes = [0; 3];
    assert_eq!(first_source.read_mapped_at_tracked(&read_map, 0, &mut bytes).unwrap().bytes, 3);
    assert_eq!(&bytes, b"old");
    assert!(table.by_id(next_mount).is_some_and(|mount| mount.has_detached_read_source(next_mount, &next_source)));
    assert!(!table.by_id(first_mount).is_some_and(|mount| mount.has_detached_read_source(first_mount, &first_source)));
    assert!(!table.by_id(next_mount).is_some_and(|mount| mount.has_detached_read_source(next_mount, &first_source)));
}

#[test]
fn bad_secondary_fat_is_reported_without_losing_root_or_publishing_data() {
    let mut disk = build_mbr_two_partition_disk(4096, 4096);
    let data_boot_sector = (2048 + 4096) * 512;
    disk.as_bytes_mut()[data_boot_sector..data_boot_sector + 512].fill(0);
    let mut table = tmpfs_table();
    let status = table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
    let DataMountStatus::Unavailable(errno) = status else { panic!("unexpected outcome: {status:?}"); };
    assert!(table.has_root());
    assert!(!table.submount_names_at("/partitions").contains(&"C"));
    assert_eq!(table.data_mount_error("/partitions/C"), Some(errno));
    assert_eq!(table.data_mount_error("/partitions/C/home"), Some(errno));
    assert_eq!(table.data_mount_error("/partitions/Cextra"), None);
}

#[test]
fn failed_dirty_recovery_quarantines_data_without_root_fallback() {
    let disk = build_mbr_two_partition_disk(4096, 4096);
    let mut table = tmpfs_table();
    table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
    let (mounted, _) = table.resolve("/partitions/C").unwrap();
    let id = mounted.id;
    table.quarantine_data(116);
    assert_eq!(table.data_status(), DataMountStatus::Unavailable(116));
    assert!(table.by_id(id).is_none());
    assert!(table.resolve("/partitions/C/home").is_none());
    assert!(table.resolve("/partitions/Cextra").is_some());
    assert!(table.has_root());
    assert!(!table.submount_names_at("/partitions").contains(&"C"));
}

#[test]
fn removing_volume_mounts_keeps_memory_filesystems_and_forgets_data() {
    let disk = build_mbr_two_partition_disk(4096, 4096);
    let mut table = MountTable::new();
    table.mount_tmpfs_defaults(zero_clock, None).unwrap();
    let memory_mounts = table.mount_infos().len();
    table
        .mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9)
        .unwrap();
    assert!(table.has_root());
    assert_eq!(table.data_status(), DataMountStatus::Mounted);
    let removed = table.remove_volume_backed();
    assert_eq!(removed.len(), 2, "root and /partitions/C");
    assert!(!table.has_root());
    assert_eq!(table.data_status(), DataMountStatus::NotConfigured);
    assert_eq!(table.mount_infos().len(), memory_mounts, "tmpfs mounts survive a provider replacement");
    assert!(table.remove_volume_backed().is_empty(), "idempotent");
}

#[test]
fn c_drive_is_the_data_volume_itself_and_later_partitions_take_d_and_e() {
    let disk = build_mbr_disk(&[4096, 4096, 4096, 4096]);
    let mut table = tmpfs_table();
    let status = table
        .mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9)
        .unwrap();
    assert_eq!(status, DataMountStatus::Mounted);

    // `C:` is mounted directly at `/partitions/C`.
    let (data, _) = table.resolve("/partitions/C/a").unwrap();
    let data_id = data.id;
    data.volume.mkdir("shared").unwrap();
    let (c, rel) = table.resolve("/partitions/C/shared/x").unwrap();
    assert_eq!((c.id, rel), (data_id, "shared/x"));
    assert_eq!(table.resolve("/partitions/C").map(|(e, r)| (e.id, r)), Some((data_id, "")));
    assert!(table.resolve("/partitions/CD").is_none_or(|(e, _)| e.mount_point == "/partitions"));
    assert!(!table.drive_c_needs_ram());

    // The remaining partitions follow in disk order, each its own volume.
    let (d, drel) = table.resolve("/partitions/D/f").unwrap();
    let (e, _) = table.resolve("/partitions/E/f").unwrap();
    assert_eq!((d.mount_point.as_str(), drel, e.mount_point.as_str()), ("/partitions/D", "f", "/partitions/E"));
    assert_ne!(d.id, e.id);
    assert!(table.drive_failures().is_empty());

    // The directory listing of `/partitions` names every assigned letter.
    assert_eq!(table.submount_names_at("/partitions"), ["C", "D", "E"]);
}

#[test]
fn disks_behind_the_boot_disk_continue_the_letters_in_disk_order() {
    let mut table = tmpfs_table();
    // Boot disk: boot, data, and one more partition -> C: (data) and D:.
    let boot = build_mbr_disk(&[4096, 4096, 4096]);
    table
        .mount_fat_disk_into(SharedBlockDevice::new(boot, FnPark::SPIN), false, 9)
        .unwrap();
    // Second disk: two volumes -> E:, F:. Third disk: no partition table -> G:.
    let second = build_mbr_disk(&[4096, 4096]);
    table
        .mount_extra_disk(SharedBlockDevice::new(second, FnPark::SPIN), false, 9, None, true)
        .unwrap();
    let third = format_fat_mem_disk(4096);
    table
        .mount_extra_disk(SharedBlockDevice::new(third, FnPark::SPIN), false, 9, None, true)
        .unwrap();

    let mount_ids: Vec<u64> = ["D", "E", "F", "G"]
        .iter()
        .map(|letter| {
            let path = format!("/partitions/{letter}/x");
            let (entry, rel) = table.resolve(&path).unwrap();
            assert_eq!(entry.mount_point, format!("/partitions/{letter}"));
            assert_eq!(rel, "x");
            entry.id
        })
        .collect();
    let mut unique = mount_ids.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 4, "every letter is its own volume");
    assert!(table.resolve("/partitions/H/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
    assert_eq!(table.submount_names_at("/partitions"), ["C", "D", "E", "F", "G"]);
    assert!(table.drive_failures().is_empty());

    // Writes land on the disk behind the letter.
    let (e, _) = table.resolve("/partitions/E/f").unwrap();
    e.volume.mkdir("only-on-e").unwrap();
    let (f, _) = table.resolve("/partitions/F/f").unwrap();
    assert!(f.volume.metadata("only-on-e").is_err());
    assert!(e.volume.metadata("only-on-e").is_ok());
}

#[test]
fn extra_disk_letters_stop_at_y_and_a_dropped_volume_set_restarts_at_d() {
    let mut table = tmpfs_table();
    for _ in 0..22 {
        let disk = format_fat_mem_disk(4096);
        table
            .mount_extra_disk(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9, None, true)
            .unwrap();
    }
    assert!(table.resolve("/partitions/D/x").is_some());
    assert!(table.resolve("/partitions/Y/x").is_some_and(|(e, _)| e.mount_point == "/partitions/Y"));
    // The 23rd volume finds no letter left and is not mounted anywhere.
    let extra = format_fat_mem_disk(4096);
    table
        .mount_extra_disk(SharedBlockDevice::new(extra, FnPark::SPIN), false, 9, None, true)
        .unwrap();
    assert!(table.resolve("/partitions/Z/x").is_none_or(|(e, _)| e.mount_point == "/partitions"));
    table.remove_volume_backed();
    let again = format_fat_mem_disk(4096);
    table
        .mount_extra_disk(SharedBlockDevice::new(again, FnPark::SPIN), false, 9, None, true)
        .unwrap();
    assert!(table.resolve("/partitions/D/x").is_some_and(|(e, _)| e.mount_point == "/partitions/D"));
}

#[test]
fn without_a_data_volume_c_is_a_ram_drive_with_room_for_a_windows_install() {
    let mut table = tmpfs_table();
    let disk = build_mbr_disk(&[4096]);
    let status = table
        .mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), true, 9)
        .unwrap();
    assert_eq!(status, DataMountStatus::NotConfigured);
    assert!(table.drive_c_needs_ram());
    table.mount_drive_c_ram(zero_clock, None);
    assert!(!table.drive_c_needs_ram());
    let (c, rel) = table.resolve("/partitions/C/users").unwrap();
    assert_eq!((c.mount_point.as_str(), rel), ("/partitions/C", "users"));
    let free = c.volume.statfs().unwrap().free_blocks * 4096;
    assert!(free > 200 * 1024 * 1024, "KakaoTalk refuses to start below 200 MB free");
    assert_eq!(c.volume.metadata("").unwrap().mode, 0o1777, "any session user creates the tree");
    // Idempotent: a second call keeps the same mount.
    let id = c.id;
    table.mount_drive_c_ram(zero_clock, None);
    assert_eq!(table.resolve("/partitions/C").map(|(e, _)| e.id), Some(id));
}

#[test]
fn a_failed_data_volume_is_c_failing_never_a_ram_drive() {
    let mut table = tmpfs_table();
    table.quarantine_data(5);
    assert!(!table.drive_c_needs_ram());
    assert_eq!(table.data_mount_error("/partitions/C/x"), Some(5));
    assert!(table.resolve("/partitions/C/x").is_none());
    // Other letters are unaffected by the data volume's verdict.
    assert_eq!(table.data_mount_error("/partitions/D/x"), None);
}

#[test]
fn dropping_volume_mounts_forgets_the_c_alias_and_failures() {
    let disk = build_mbr_disk(&[4096, 4096]);
    let mut table = tmpfs_table();
    table.mount_fat_disk_into(SharedBlockDevice::new(disk, FnPark::SPIN), false, 9).unwrap();
    assert!(table.resolve("/partitions/C").is_some());
    table.remove_volume_backed();
    assert!(table.resolve("/partitions/C").is_none_or(|(e, _)| e.mount_point == "/partitions"));
    assert!(table.drive_c_needs_ram());
}

#[test]
fn multi_partition_disk_mounts_root_ro_and_data_rw() {
    let disk = build_mbr_two_partition_disk(4096, 4096);
    let shared = SharedBlockDevice::new(disk, FnPark::SPIN);
    let mut table = MountTable::new();
    table.mount_fat_disk_into(shared, false, 9).unwrap();

    let (root_m, _) = table.resolve("/").unwrap();
    assert!(root_m.volume.is_immutable());
    assert!(root_m.volume.capabilities().read_only);

    let (data_m, _) = table.resolve("/partitions/C").unwrap();
    assert!(!data_m.volume.is_immutable());
    assert!(!data_m.volume.capabilities().read_only);

    // Mutations on `/` fail with ReadOnly; mutations on `/data` succeed.
    assert_eq!(
        root_m.volume.mkdir("nope"),
        Err(FsError::ReadOnly)
    );
    data_m.volume.mkdir("logs").unwrap();
    let meta = data_m
        .volume
        .open_prepare(
            "logs/app.txt",
            FsOpenOptions {
                create: true,
                create_new: true,
                truncate: false,
                write: true,
                append: false,
            },
        )
        .unwrap();
    assert_eq!(meta.len, 0);
    let (written, new_len) = data_m.volume.write_at("logs/app.txt", 0, b"hello world").unwrap();
    assert_eq!(written, 11);
    assert_eq!(new_len, 11);
    let truncated = data_m.volume.truncate("logs/app.txt", 5).unwrap();
    assert_eq!(truncated, 5);
    let mut buf = [0_u8; 8];
    let n = data_m.volume.read_at("logs/app.txt", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"hello");

    // Rename + RENAME_NOREPLACE + unlink + rmdir + statfs + set_times + symlink
    data_m
        .volume
        .rename("logs/app.txt", "logs/renamed.txt", true, false)
        .unwrap();
    assert_eq!(
        data_m
            .volume
            .rename("logs/renamed.txt", "logs/renamed.txt", false, true),
        Err(FsError::AlreadyExists)
    );
    let st = data_m.volume.statfs().unwrap();
    assert!(st.total_blocks > 0);
    assert!(st.block_size >= 512);
    data_m.volume.symlink("target", "logs/sym").unwrap();
    assert_eq!(data_m.volume.readlink("logs/sym").unwrap(), "target");
    let link = storage_core::fs::FsNodeKind::Symlink;
    assert_eq!(data_m.volume.metadata("logs/sym").unwrap().kind, link);
    let listing = data_m.volume.read_dir("logs").unwrap();
    assert!(listing.iter().any(|entry| entry.name == "sym" && entry.kind == link));
    data_m.volume.unlink("logs/sym").unwrap();
    assert!(!data_m.volume.read_dir("logs").unwrap().iter().any(|entry| entry.name == "sym"));
    data_m
        .volume
        .set_times(
            "logs/renamed.txt",
            Some(FsTimestamp { secs: 1_700_000_000, nanos: 0 }),
            Some(FsTimestamp { secs: 1_700_000_000, nanos: 0 }),
            None,
        )
        .unwrap();
    data_m.volume.unlink("logs/renamed.txt").unwrap();
    data_m.volume.rmdir("logs").unwrap();
    data_m.volume.flush().unwrap();
}

#[test]
fn cache_key_respects_case_policy_and_parent_rel_path() {
    assert_eq!(
        cache_key_for_mount(2, CasePolicy::AsciiInsensitive, "Logs/APP.txt"),
        (2, String::from("logs/app.txt"))
    );
    assert_eq!(
        cache_key_for_mount(3, CasePolicy::Exact, "Logs/APP.txt"),
        (3, String::from("Logs/APP.txt"))
    );
    assert_eq!(parent_rel_path("foo.txt"), Some(""));
    assert_eq!(parent_rel_path("a/b/c"), Some("a/b"));
    assert_eq!(parent_rel_path(""), None);
}

#[test]
fn unicode_insensitive_keys_fold_non_ascii_case() {
    assert_eq!(
        cache_key_for_mount(2, CasePolicy::UnicodePreservingInsensitive, "Dir/\u{c9}t\u{e9}.TXT"),
        cache_key_for_mount(2, CasePolicy::UnicodePreservingInsensitive, "dir/\u{e9}t\u{c9}.txt"),
    );
    assert_ne!(
        cache_key_for_mount(2, CasePolicy::AsciiInsensitive, "\u{c9}"),
        cache_key_for_mount(2, CasePolicy::AsciiInsensitive, "\u{e9}"),
    );
}

#[test]
fn descendant_keys_cover_exactly_the_strict_subtree() {
    let mut map: BTreeMap<CacheKey, u8> = BTreeMap::new();
    for (mount, path) in [
        (1, ""), (1, "a"), (1, "a-b"), (1, "a/b"), (1, "a/b/c"), (1, "a0"), (1, "a.txt"),
        (1, "b"), (2, ""), (2, "a"), (2, "a/x"), (0, "a/z"),
    ] {
        map.insert((mount, String::from(path)), 0);
    }
    let below = |m: u64, p: &str| -> Vec<(u64, String)> {
        descendant_keys(&map, &(m, String::from(p)))
    };
    let k = |m: u64, p: &str| (m, String::from(p));
    assert_eq!(below(1, "a"), [k(1, "a/b"), k(1, "a/b/c")]);
    assert_eq!(below(1, "a/b"), [k(1, "a/b/c")]);
    assert!(below(1, "a/b/c").is_empty());
    assert!(below(1, "missing").is_empty());
    // The root owns every other key of its mount and nothing of another.
    assert_eq!(
        below(1, ""),
        [k(1, "a"), k(1, "a-b"), k(1, "a.txt"), k(1, "a/b"), k(1, "a/b/c"), k(1, "a0"), k(1, "b")]
    );
    assert_eq!(below(2, ""), [k(2, "a"), k(2, "a/x")]);
    assert_eq!(below(u64::MAX, ""), []);
}

#[test]
fn negative_ancestor_filter_tracks_proper_prefixes_and_clears() {
    let mut filter = NegativeAncestorFilter::new();
    let neg_key = (7_u64, String::from("dir/sub/missing.txt"));
    assert!(!filter.might_contain(&(7, String::from("dir"))));
    filter.insert_ancestors(&neg_key);
    assert!(filter.might_contain(&(7, String::from("dir"))));
    assert!(filter.might_contain(&(7, String::from("dir/sub"))));
    assert!(filter.might_contain(&(7, String::from(""))));
    assert!(!filter.might_contain(&(7, String::from("dir/sub/missing.txt"))));
    assert!(!filter.might_contain(&(7, String::from("dir/other.txt"))));
    assert!(!filter.might_contain(&(8, String::from("dir/sub"))));
    filter.clear();
    assert!(!filter.might_contain(&(7, String::from("dir"))));
    assert!(!filter.might_contain(&(7, String::from("dir/sub"))));
}

fn zero_clock() -> FsTimestamp {
    FsTimestamp::default()
}

fn tmpfs_table() -> MountTable {
    let mut table = MountTable::new();
    table.mount_tmpfs_defaults(zero_clock, None).unwrap();
    table
}

#[test]
fn boot_tmpfs_mounts_exist_without_a_disk() {
    let table = tmpfs_table();
    assert!(!table.has_root());
    let points: Vec<&str> = table.mount_infos().iter().map(|i| i.mount_point).collect();
    assert_eq!(points, ["/dev/shm", "/partitions", "/run", "/tmp"]);
    assert!(table.mount_infos().iter().all(|i| i.fs_type == "tmpfs" && !i.read_only));
    // Idempotent: a second call mounts nothing new and keeps contents.
    let (entry, _) = table.resolve("/tmp/x").unwrap();
    entry.volume.mkdir("keep").unwrap();
    let mut again = table;
    again.mount_tmpfs_defaults(zero_clock, None).unwrap();
    let (entry, rel) = again.resolve("/tmp/keep").unwrap();
    assert_eq!(rel, "keep");
    assert!(entry.volume.metadata(rel).is_ok());
}

#[test]
fn tmpfs_roots_have_required_modes_and_run_user_is_precreated() {
    let table = tmpfs_table();
    for point in ["/tmp", "/dev/shm"] {
        let (entry, rel) = table.resolve(point).unwrap();
        let meta = entry.volume.metadata(rel).unwrap();
        assert_eq!((meta.mode, meta.uid), (0o1777, 0), "{point}");
    }
    let (run, rel) = table.resolve("/run").unwrap();
    assert_eq!(run.volume.metadata(rel).unwrap().mode, 0o755);
    let runtime_dir = RuntimeDir(DESKTOP_SESSION_UID).to_string();
    let (entry, rel) = table.resolve(&runtime_dir).unwrap();
    let meta = entry.volume.metadata(rel).unwrap();
    assert_eq!(
        (meta.mode, meta.uid, meta.gid),
        (0o700, DESKTOP_SESSION_UID, DESKTOP_SESSION_GID)
    );
    let user = entry.volume.metadata("user").unwrap();
    assert_eq!((user.mode, user.uid), (0o755, 0));
    // /dev/shm is a submount of /dev; /partitions, /tmp and /run are listed at the root.
    assert_eq!(table.submount_names_at("/dev"), ["shm"]);
    let mut root = table.submount_names_at("/");
    root.sort();
    assert_eq!(root, ["partitions", "run", "tmp"]);
}

#[test]
fn tmpfs_quotas_are_per_mount_and_match_the_named_constants() {
    let table = tmpfs_table();
    let blocks = |path: &str| {
        let (entry, _) = table.resolve(path).unwrap();
        entry.volume.statfs().unwrap().total_blocks * 4096
    };
    assert_eq!(blocks("/tmp"), crate::tmpfs::TMP_QUOTA_BYTES);
    assert_eq!(blocks("/dev/shm"), crate::tmpfs::DEV_SHM_QUOTA_BYTES);
    assert_eq!(blocks("/run"), crate::tmpfs::RUN_QUOTA_BYTES);
    // Filling /run does not touch /tmp.
    let (run, _) = table.resolve("/run/f").unwrap();
    run.volume
        .open_prepare("f", FsOpenOptions { create: true, write: true, ..FsOpenOptions::default() })
        .unwrap();
    run.volume.fallocate("f", 0, crate::tmpfs::RUN_QUOTA_BYTES, false).unwrap();
    assert_eq!(run.volume.fallocate("f", crate::tmpfs::RUN_QUOTA_BYTES, 1, false), Err(FsError::NoSpace));
    let (tmp, _) = table.resolve("/tmp/g").unwrap();
    assert_eq!(tmp.volume.statfs().unwrap().free_blocks * 4096, crate::tmpfs::TMP_QUOTA_BYTES);
}

#[test]
fn tmpfs_mounts_are_distinct_volumes_with_exdev_boundaries() {
    let table = tmpfs_table();
    let (tmp, _) = table.resolve("/tmp/a").unwrap();
    let (shm, _) = table.resolve("/dev/shm/a").unwrap();
    assert_ne!(tmp.id, shm.id);
    // A path below /dev/shm belongs to the shm mount, not to any /dev tree.
    assert_eq!(table.resolve("/dev/shm/x/y").unwrap().1, "x/y");
    assert_eq!(table.resolve("/dev/null").map(|(e, _)| e.id), None);
}

#[test]
fn volatile_mount_path_requires_component_boundary() {
    for path in ["/tmp", "/tmp/a", "/run/user/1000", "/dev/shm/a", "/partitions"] {
        assert!(is_volatile_mount_path(path));
    }
    for path in ["/", "/tmpfile", "/runtime", "/dev/shmem", "/partitionsx", "/partitions/C/x", "/partitions/D/x"] {
        assert!(!is_volatile_mount_path(path));
    }
}

#[test]
fn mount_infos_reports_fat_and_tmpfs_flags() {
    let dev = format_fat_mem_disk(2048);
    let mut table = tmpfs_table();
    table
        .mount_fat_disk_into(SharedBlockDevice::new(dev, FnPark::SPIN), true, 7)
        .unwrap();
    assert!(table.has_root());
    let infos = table.mount_infos();
    assert_eq!(infos[0].mount_point, "/");
    assert_eq!((infos[0].fs_type, infos[0].read_only), ("vfat", true));
    let memory_mounts = TMPFS_MOUNTS.len();
    assert_eq!(infos.len(), memory_mounts + 1);
    // Mount ids stay stable: tmpfs first, the disk after.
    assert_eq!(table.resolve("/").unwrap().0.id, memory_mounts as u64 + 1);
    assert!(table.resolve("/tmp/x").unwrap().0.id <= memory_mounts as u64);
}
