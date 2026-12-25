//! Unit tests for `FatDisk` and `FatVolume` core operations.

use super::*;
use storage_core::MemBlockDevice;

struct GeometryOnlyDevice {
    block_size: usize,
    block_count: u64,
}

impl BlockDevice for GeometryOnlyDevice {
    fn logical_block_size(&self) -> usize {
        self.block_size
    }

    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_blocks(&mut self, _lba: u64, _out: &mut [u8]) -> IoResult<()> {
        Err(StorageError::NotPresent)
    }

    fn write_blocks(&mut self, _lba: u64, _input: &[u8]) -> IoResult<()> {
        Err(StorageError::NotPresent)
    }
}

pub(crate) struct CountingBlockDevice {
    pub(crate) inner: MemBlockDevice,
    pub(crate) reads: usize,
}

impl BlockDevice for CountingBlockDevice {
    fn logical_block_size(&self) -> usize {
        self.inner.logical_block_size()
    }

    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
        self.reads += 1;
        self.inner.read_blocks(lba, out)
    }

    fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
        self.inner.write_blocks(lba, input)
    }

    fn flush(&mut self) -> IoResult<()> {
        self.inner.flush()
    }
}

pub(crate) fn format_disk(block_size: usize, block_count: u64, volume_id: u32) -> MemBlockDevice {
    let mut disk = MemBlockDevice::new_zeroed(block_size, block_count);
    let mut formatter = FatDisk::new(disk).expect("valid FAT disk geometry");
    fatfs::format_volume(
        &mut formatter,
        fatfs::FormatVolumeOptions::new()
            .bytes_per_sector(block_size as u16)
            .volume_id(volume_id),
    )
    .expect("format FAT volume");
    disk = formatter.into_inner();
    disk
}

#[test]
fn fat_disk_rejects_untrusted_or_overflowing_geometry_before_allocation() {
    for (block_size, block_count) in [(0, 1), (511, 1), (8192, 1), (512, 0), (4096, u64::MAX)] {
        assert!(
            FatDisk::new(GeometryOnlyDevice {
                block_size,
                block_count,
            })
            .is_err()
        );
    }

    let disk = FatDisk::new(GeometryOnlyDevice {
        block_size: 4096,
        block_count: 1024,
    })
    .expect("valid bounded geometry");
    assert_eq!(disk.bytes_len(), 4 * 1024 * 1024);
}

#[test]
fn fat_flush_groups_disjoint_runs_in_order_and_retires_only_confirmed_sectors() {
    use storage_core::{BlockWrite, WriteBatchError};

    struct Recorder(Vec<Vec<(u64, usize)>>);
    impl BlockDevice for Recorder {
        fn logical_block_size(&self) -> usize { 512 }
        fn block_count(&self) -> u64 { 24 }
        fn read_blocks(&mut self, _: u64, _: &mut [u8]) -> IoResult<()> { unreachable!() }
        fn write_blocks(&mut self, _: u64, _: &[u8]) -> IoResult<()> { unreachable!() }
        fn write_batch(&mut self, group: &[BlockWrite<'_>]) -> Result<(), WriteBatchError> {
            self.0.push(group.iter().map(|run| (run.lba, run.bytes.len())).collect());
            if self.0.len() == 1 {
                return Err(WriteBatchError { completed: 1, error: StorageError::DeviceFault });
            }
            Ok(())
        }
    }
    let mut disk = FatDisk::new(Recorder(Vec::new())).unwrap();
    for (sector, blocks) in [(12, 1), (2, 2), (8, 1)] {
        disk.seek(SeekFrom::Start(sector * 512)).unwrap();
        disk.write(&alloc::vec![0x55; blocks * 512]).unwrap();
    }
    assert_eq!(disk.flush(), Err(StorageError::DeviceFault));
    assert_eq!(disk.dev.lock().dirty.runs(0..u64::MAX).map(|(lba, _)| lba).collect::<Vec<_>>(), [8, 12]);
    disk.flush().unwrap();
    assert_eq!(disk.into_inner().0, [alloc::vec![(2, 1024), (8, 512), (12, 512)],
        alloc::vec![(8, 512), (12, 512)]]);
}

#[test]
fn partial_writes_reuse_one_exact_sector_after_each_flush() {
    let inner = MemBlockDevice::new_zeroed(512, 512);
    let mut disk = FatDisk::new(CountingBlockDevice { inner, reads: 0 }).unwrap();
    for (offset, data) in [(515, &b"first"[..]), (525, &b"second"[..])] {
        disk.seek(SeekFrom::Start(offset)).unwrap();
        assert_eq!(disk.write(data).unwrap(), data.len());
        disk.flush().unwrap();
    }
    {
        let dev = disk.dev.lock();
        let window = &dev.windows[dev.window_index(1).unwrap()];
        assert_eq!(window.blocks, 1);
        assert_eq!(dev.device.reads, 1);
    }
    let mut block = [0; 512];
    disk.into_inner().inner.read_blocks(1, &mut block).unwrap();
    assert_eq!(&block[3..8], b"first");
    assert_eq!(&block[13..19], b"second");
    assert_eq!(block[12], 0);
}

#[test]
fn fat_disk_reuses_one_block_for_small_reads_and_keeps_writes_coherent() {
    let mut inner = MemBlockDevice::new_zeroed(512, 8);
    let initial = (0..512)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    inner.write_blocks(0, &initial).expect("seed first block");
    let mut disk =
        FatDisk::new(CountingBlockDevice { inner, reads: 0 }).expect("valid counting disk");

    let mut first = [0_u8; 16];
    disk.seek(SeekFrom::Start(3)).expect("seek first range");
    disk.read(&mut first).expect("read first range");
    assert_eq!(&first, &initial[3..19]);
    assert_eq!(disk.dev.lock().device.reads, 1);

    let mut second = [0_u8; 16];
    disk.seek(SeekFrom::Start(100)).expect("seek same block");
    disk.read(&mut second).expect("read same block");
    assert_eq!(&second, &initial[100..116]);
    assert_eq!(disk.dev.lock().device.reads, 1);

    disk.seek(SeekFrom::Start(8)).expect("seek partial write");
    disk.write(b"cache").expect("write cached block");
    let mut updated = [0_u8; 5];
    disk.seek(SeekFrom::Start(8)).expect("seek updated bytes");
    disk.read(&mut updated).expect("read updated bytes");
    assert_eq!(&updated, b"cache");
    assert_eq!(disk.dev.lock().device.reads, 1);

    disk.seek(SeekFrom::Start(0)).expect("seek full write");
    disk.write(&[0xa5; 512]).expect("replace full block");
    disk.seek(SeekFrom::Start(7)).expect("seek replacement");
    let mut replacement = [0_u8; 4];
    disk.read(&mut replacement).expect("read replacement");
    assert_eq!(replacement, [0xa5; 4]);
    // Writes go through the cached window, so no device re-read is needed.
    assert_eq!(disk.dev.lock().device.reads, 1);
}

#[test]
fn sequential_small_reads_and_interleaved_fat_reads_batch_into_windows() {
    let mut inner = MemBlockDevice::new_zeroed(512, 2048);
    let pattern = (0..512 * 2048).map(|i| (i % 253) as u8).collect::<Vec<_>>();
    inner.write_blocks(0, &pattern).expect("seed");
    let mut disk =
        FatDisk::new(CountingBlockDevice { inner, reads: 0 }).expect("valid counting disk");
    let mut chunk = [0_u8; 4096];
    // Data stream at 64 KiB.., with a "FAT" probe at sector 1 between each
    // cluster-sized read, as fatfs does.
    for index in 0..32u64 {
        let at = 65536 + index * 4096;
        disk.seek(SeekFrom::Start(at)).expect("seek data");
        disk.read(&mut chunk).expect("read data");
        assert_eq!(&chunk[..], &pattern[at as usize..at as usize + 4096]);
        let mut fat = [0_u8; 4];
        disk.seek(SeekFrom::Start(512 + 4 * index)).expect("seek fat");
        disk.read(&mut fat).expect("read fat");
        assert_eq!(&fat[..], &pattern[(512 + 4 * index) as usize..][..4]);
    }
    // 128 KiB of data plus the FAT probes: a handful of window fills.
    let reads = disk.dev.lock().device.reads;
    assert!(reads <= 6, "reads = {reads}");
}

#[test]
fn scattered_metadata_probes_read_around_and_stay_resident() {
    // A path walk probes a few scattered 512-byte spots (FAT sector,
    // directory clusters). Each used to cost one device call per probe and
    // two windows thrashed; read-around windows serve neighbours and the
    // resident set serves repeats.
    let mut inner = MemBlockDevice::new_zeroed(512, 4096);
    let pattern = (0..512 * 4096).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    inner.write_blocks(0, &pattern).expect("seed");
    let mut disk =
        FatDisk::new(CountingBlockDevice { inner, reads: 0 }).expect("valid counting disk");
    let spots = [3_u64, 700, 1500, 2300, 3100, 3900, 5, 710, 1512, 2310, 3110, 3910];
    let mut sector = [0_u8; 512];
    for round in 0..4 {
        for &lba in &spots {
            let at = lba * 512;
            disk.seek(SeekFrom::Start(at)).expect("seek");
            disk.read(&mut sector).expect("read");
            assert_eq!(&sector[..], &pattern[at as usize..at as usize + 512], "round {round}");
        }
    }
    // Six distinct 60 KiB regions; one fill each, nothing refetched.
    let reads = disk.dev.lock().device.reads;
    assert!(reads <= 6, "reads = {reads}");
}

#[test]
fn read_only_directory_slots_are_reused_only_under_the_same_proof() {
    use storage_core::fs::{FsError, FsVolume};

    struct ProofDisk { inner: MemBlockDevice, proof: u64 }
    impl BlockDevice for ProofDisk {
        fn logical_block_size(&self) -> usize { self.inner.logical_block_size() }
        fn block_count(&self) -> u64 { self.inner.block_count() }
        fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
            self.inner.read_blocks(lba, out)
        }
        fn write_blocks(&mut self, lba: u64, bytes: &[u8]) -> IoResult<()> {
            self.inner.write_blocks(lba, bytes)
        }
        fn read_cache_proof(&mut self) -> IoResult<Option<u64>> { Ok(Some(self.proof)) }
    }
    let mut volume = FatVolume::new(ProofDisk { inner: format_disk(512, 4096, 46), proof: 1 }).unwrap();
    {
        let mut file = volume.create_file("Long file name.txt").unwrap();
        assert_eq!(file.write(b"abc").unwrap(), 3);
        file.flush().unwrap();
    }
    // Freeze the fully initialized fixture for read-only namespace use.
    volume.read_only = true;
    assert_eq!(FsVolume::metadata(&volume, "long file name.txt").unwrap().len, 3);
    let alias = {
        let dev = volume.device.lock();
        let index = dev.dir_index.values().next().unwrap();
        assert!(index.find("long file name.txt").unwrap().snapshot.is_some());
        index.short_aliases.keys().next().unwrap().clone()
    };
    assert_eq!(FsVolume::metadata(&volume, &alias).unwrap().len, 3);
    volume.device.lock().device.proof = 2;
    assert!(matches!(FsVolume::metadata(&volume, &alias), Err(FsError::Io(StorageError::WouldBlock))));
    assert!(matches!(FsVolume::metadata(&volume, "missing"), Err(FsError::Io(StorageError::WouldBlock))));
}

#[test]
fn ambiguous_directory_keys_do_not_alias_the_wrong_slot() {
    let mut index = CachedDirIndex::default();
    // These may be two different on-media UTF-16 names that both decode
    // to the replacement character, with otherwise distinct short names.
    index.insert_entry("a\u{fffd}.txt", "FIRST.TXT", *b"FIRST   TXT", 32, None);
    index.insert_entry("a\u{fffd}.txt", "SECOND.TXT", *b"SECOND  TXT", 64, None);
    assert!(index.scan_only);
    assert!(index.find("first.txt").is_none());
    assert!(index.find("second.txt").is_none());

    let mut index = CachedDirIndex::default();
    index.insert_entry("long file.txt", "FIRST.TXT", *b"FIRST   TXT", 32, None);
    index.insert_entry("first.txt", "SECOND.TXT", *b"SECOND  TXT", 64, None);
    assert!(index.scan_only, "short alias conflicts with a later long name");
}

#[test]
fn remove_indexed_entry_drops_short_alias_in_log_time() {
    let disk = format_disk(512, 4096, 0x0A0B_0C0E);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    {
        let mut f1 = volume.create_file("Very Long Alpha.txt").expect("create f1");
        f1.write_all(b"a").expect("write f1");
        f1.flush().expect("flush f1");
    }
    {
        let mut f2 = volume.create_file("Very Long Beta.txt").expect("create f2");
        f2.write_all(b"b").expect("write f2");
        f2.flush().expect("flush f2");
    }
    // Populate the directory index and capture both 8.3 aliases.
    assert_eq!(volume.metadata("Very Long Alpha.txt").unwrap().len, 1);
    assert_eq!(volume.metadata("Very Long Beta.txt").unwrap().len, 1);
    let (alpha_alias, beta_alias, cluster, alpha_off, alpha_sfn) = {
        let dev = volume.device.lock();
        let (&cluster, index) = dev.dir_index.iter().next().expect("indexed root");
        let alpha = index.find("very long alpha.txt").expect("alpha indexed");
        let beta = index.find("very long beta.txt").expect("beta indexed");
        let alpha_alias = alpha.short_alias.clone().expect("alpha short alias");
        let beta_alias = beta.short_alias.clone().expect("beta short alias");
        (alpha_alias, beta_alias, cluster, alpha.begin_offset, [0_u8; 11])
    };
    // Unlink by canonical long name removes its short alias and keeps beta's.
    volume.remove_indexed_entry(cluster, "Very Long Alpha.txt", alpha_off, alpha_off, alpha_sfn);
    {
        let dev = volume.device.lock();
        let index = dev.dir_index.get(&cluster).expect("index kept");
        assert!(index.find("very long alpha.txt").is_none());
        assert!(index.find(&alpha_alias).is_none());
        assert!(!index.short_aliases.contains_key(&alpha_alias));
        assert!(index.short_aliases.contains_key(&beta_alias));
        assert!(index.find(&beta_alias).is_some());
    }
    // Unlink by short alias removes both canonical entry and alias.
    let beta_off = {
        let dev = volume.device.lock();
        dev.dir_index.get(&cluster).unwrap().find(&beta_alias).unwrap().begin_offset
    };
    volume.remove_indexed_entry(cluster, &beta_alias, beta_off, beta_off, [0_u8; 11]);
    {
        let dev = volume.device.lock();
        let index = dev.dir_index.get(&cluster).expect("index kept");
        assert!(index.entries.is_empty());
        assert!(index.short_aliases.is_empty());
    }
}

#[test]
fn case_variants_and_short_aliases_resolve_to_one_canonical_path() {
    let disk = format_disk(512, 4096, 0x0A0B_0C0D);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("Program Files").expect("create dir");
    {
        let mut file = volume
            .create_file("Program Files/Very Long Name.txt")
            .expect("create long-named file");
        file.write_all(b"x").expect("write");
        file.flush().expect("flush");
    }
    let canonical = "Program Files/Very Long Name.txt";
    let short_dir = volume
        .read_dir("")
        .expect("root listing")
        .into_iter()
        .next()
        .expect("one entry");
    assert_eq!(short_dir.name, "Program Files");
    for alias in [
        "program files/very long name.txt",
        "PROGRAM FILES\\VERY LONG NAME.TXT",
        "/Program Files/Very Long Name.txt",
        "PROGRA~1/VERYLO~1.TXT",
        "progra~1/verylo~1.txt",
    ] {
        assert_eq!(
            volume.canonical_path(alias).expect(alias),
            canonical,
            "{alias}"
        );
        // stat must agree with open for every alias.
        let meta = volume.metadata(alias).expect(alias);
        assert_eq!((meta.kind, meta.len), (FatNodeKind::File, 1), "{alias}");
    }
    assert!(volume.canonical_path("Program Files/missing").is_err());
    assert!(
        volume
            .canonical_path("Program Files/Very Long Name.txt/below-a-file")
            .is_err()
    );
    volume.unmount().expect("unmount");
}

#[test]
fn read_file_into_terminates_on_cyclic_directory_chain() {
    let disk = format_disk(512, 4096, 0x0BAD_C0DE);
    let volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("d").expect("create dir");
    volume.device.lock().flush_dirty().expect("flush");
    let mut bytes = volume.device.lock().device.as_bytes().to_vec();
    drop(volume);
    let reserved = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
    let fats = bytes[16] as usize;
    let root_entries = u16::from_le_bytes([bytes[17], bytes[18]]) as usize;
    let fat_sectors = u16::from_le_bytes([bytes[22], bytes[23]]) as usize;
    let cluster_bytes = 512 * bytes[13] as usize;
    let data_start = (reserved + fats * fat_sectors + (root_entries * 32).div_ceil(512)) * 512;
    // Directory "d" owns cluster 2: fill it with deleted entries (no end
    // marker) and link the cluster to itself.
    for entry in bytes[data_start..data_start + cluster_bytes].chunks_exact_mut(32) {
        entry.fill(0);
        entry[0] = 0xe5;
    }
    let fat_start = reserved * 512;
    bytes[fat_start + 4..fat_start + 6].copy_from_slice(&2_u16.to_le_bytes());
    let device = MemBlockDevice::from_bytes(512, bytes).expect("device");
    let volume = FatVolume::new(device).expect("remount");
    let mut dest = [0_u8; 8];
    assert!(volume.read_file_into("d/missing.txt", &mut dest).is_err());
    assert!(volume.read_file_range_into("d/missing.txt", 0, &mut dest).is_err());
}

#[test]
fn malformed_fat_boot_sector_fails_without_mounting() {
    let disk = MemBlockDevice::new_zeroed(512, 4096);
    assert!(FatVolume::new(disk).is_err());
}

#[test]
fn write_truncate_append_persists_after_reopen() {
    let disk = format_disk(512, 4096, 0x1234_5678);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("logs").expect("create logs dir");
    {
        let mut file = volume
            .create_file("logs/test.txt")
            .expect("create log file");
        assert_eq!(file.write(b"old boot\n").expect("write log"), 9);
        file.flush().expect("flush log");
    }
    {
        let mut file = volume.create_file("logs/test.txt").expect("reopen log");
        file.truncate().expect("truncate log");
        assert_eq!(file.write(b"new boot\n").expect("rewrite log"), 9);
        file.flush().expect("flush log");
    }
    let bytes = volume
        .read_file_to_vec("logs/test.txt")
        .expect("read rewritten log");
    assert_eq!(bytes, b"new boot\n");
    volume.unmount().expect("unmount");
}

#[test]
fn create_dir_rename_remove_round_trip() {
    let disk = format_disk(512, 4096, 0x0102_0304);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("configs").expect("create configs dir");
    {
        let mut file = volume
            .create_file("configs/system.ini")
            .expect("create file");
        file.write(b"[boot]\n").expect("write file");
        file.flush().expect("flush file");
    }
    volume
        .rename("configs/system.ini", "configs/system.old")
        .expect("rename file");
    let entries = volume.read_dir("configs").expect("read configs dir");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "system.old");
    volume
        .remove_file("configs/system.old")
        .expect("remove file");
    volume.remove_dir("configs").expect("remove dir");
    volume.unmount().expect("unmount");
}

#[test]
fn rename_between_directories_preserves_long_filenames() {
    let disk = format_disk(512, 4096, 0x0ace_feed);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume
        .create_dir("/configs")
        .expect("create configs directory");
    volume
        .create_dir("/archive")
        .expect("create archive directory");
    {
        let mut file = volume
            .create_file("//configs/very-long-config-name.toml")
            .expect("create long filename");
        file.write(b"title = \"kernel\"\n").expect("write config");
        file.flush().expect("flush config");
    }

    volume
        .rename(
            "configs/very-long-config-name.toml",
            "archive/very-long-config-name.bak",
        )
        .expect("rename across directories");

    let entries = volume.read_dir("archive").expect("read archive");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "very-long-config-name.bak");
    assert_eq!(
        volume
            .read_file_to_vec("archive/very-long-config-name.bak")
            .expect("read renamed file"),
        b"title = \"kernel\"\n"
    );
    volume.unmount().expect("unmount");
}

#[test]
fn remove_dir_rejects_non_empty_directory() {
    let disk = format_disk(512, 4096, 0x4444_5555);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("logs").expect("create logs");
    {
        let mut file = volume.create_file("logs/boot.txt").expect("create file");
        file.write(b"boot\n").expect("write file");
        file.flush().expect("flush file");
    }

    assert!(volume.remove_dir("logs").is_err());
    volume
        .remove_file("logs/boot.txt")
        .expect("remove nested file");
    volume.remove_dir("logs").expect("remove empty dir");
    volume.unmount().expect("unmount");
}

#[test]
fn supports_4k_block_devices() {
    let disk = format_disk(4096, 1024, 0x0bad_cafe);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    {
        let mut file = volume
            .create_file("nucleus.elf")
            .expect("create nucleus file");
        file.write(b"ELF").expect("write nucleus");
        file.flush().expect("flush nucleus");
    }
    let bytes = volume
        .read_file_to_vec("nucleus.elf")
        .expect("read nucleus");
    assert_eq!(bytes, b"ELF");
    volume.unmount().expect("unmount");
}

#[test]
fn read_file_to_vec_reads_entire_large_file() {
    let disk = format_disk(512, 16384, 0xfeed_beef);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    let expected = vec![0x5a; 128 * 1024];
    {
        let mut file = volume.create_file("system.bin").expect("create file");
        let mut written = 0usize;
        while written < expected.len() {
            let count = file.write(&expected[written..]).expect("write large file");
            assert!(count != 0);
            written += count;
        }
        file.flush().expect("flush large file");
    }

    let actual = volume
        .read_file_to_vec("system.bin")
        .expect("read large file");
    assert_eq!(actual.len(), expected.len());
    assert_eq!(actual, expected);
    volume.unmount().expect("unmount");
}

#[test]
fn read_file_into_reads_entire_large_file() {
    let disk = format_disk(512, 16384, 0xfeed_beee);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    let expected = vec![0xa5; 128 * 1024 + 17];
    {
        let mut file = volume.create_file("kernel.bin").expect("create file");
        let mut written = 0usize;
        while written < expected.len() {
            let count = file.write(&expected[written..]).expect("write large file");
            assert!(count != 0);
            written += count;
        }
        file.flush().expect("flush large file");
    }

    let mut actual = vec![0_u8; expected.len() + 64];
    let read = volume
        .read_file_into("kernel.bin", &mut actual)
        .expect("read large file into");
    assert_eq!(read, expected.len());
    assert_eq!(&actual[..read], expected.as_slice());
    assert!(actual[read..].iter().all(|byte| *byte == 0));
    volume.unmount().expect("unmount");
}

#[test]
fn read_file_range_into_reads_middle_window() {
    let disk = format_disk(512, 16384, 0xfeed_beee);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    let expected = (0..(192 * 1024))
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    {
        let mut file = volume.create_file("range.bin").expect("create file");
        let mut written = 0usize;
        while written < expected.len() {
            let count = file.write(&expected[written..]).expect("write large file");
            assert!(count != 0);
            written += count;
        }
        file.flush().expect("flush large file");
    }

    let mut actual = vec![0_u8; 64 * 1024];
    let read = volume
        .read_file_range_into("range.bin", 73_211, &mut actual)
        .expect("read range into");
    assert_eq!(read, actual.len());
    assert_eq!(&actual[..], &expected[73_211..73_211 + actual.len()]);
    volume.unmount().expect("unmount");
}

#[test]
fn metadata_reads_file_length_from_directory_entry() {
    let disk = format_disk(512, 4096, 0x1234_abcd);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("services").expect("create services dir");
    {
        let mut file = volume
            .create_file("services/initd.elf")
            .expect("create initd image");
        file.write(b"0123456789abcdef").expect("write image");
        file.flush().expect("flush image");
    }

    let file_meta = volume
        .metadata("services/initd.elf")
        .expect("read file metadata");
    assert_eq!(
        file_meta,
        FatMetadata {
            kind: FatNodeKind::File,
            len: 16,
        }
    );

    let dir_meta = volume.metadata("services").expect("read dir metadata");
    assert_eq!(
        dir_meta,
        FatMetadata {
            kind: FatNodeKind::Directory,
            len: 0,
        }
    );

    let entries = volume.read_dir("services").expect("read services dir");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "initd.elf");
    assert_eq!(entries[0].kind, FatNodeKind::File);
    assert_eq!(entries[0].len, 16);
    volume.unmount().expect("unmount");
}

#[test]
fn open_file_reads_nested_path_via_directory_entries() {
    let disk = format_disk(512, 4096, 0x1234_dcba);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("services").expect("create services dir");
    {
        let mut file = volume
            .create_file("services/testapp.elf")
            .expect("create fixture image");
        file.write(b"ELF!").expect("write image");
        file.flush().expect("flush image");
    }

    let (mut file, len) = volume
        .open_file_with_len("services/testapp.elf")
        .expect("open nested image with len");
    assert_eq!(len, 4);
    let mut buf = [0_u8; 4];
    let read = file.read(&mut buf).expect("read nested image");
    assert_eq!(read, 4);
    assert_eq!(&buf, b"ELF!");
    drop(file);
    volume.unmount().expect("unmount");
}

#[test]
fn repeated_reopen_and_seek_on_nested_file_succeeds() {
    let disk = format_disk(512, 16384, 0x5566_7788);
    let mut volume = FatVolume::new(disk).expect("open FAT volume");
    volume.create_dir("services").expect("create services dir");
    volume
        .create_dir("services/initd")
        .expect("create initd dir");

    let mut expected = vec![0u8; 96 * 1024];
    for (index, byte) in expected.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    {
        let mut file = volume
            .create_file("services/initd/initd.elf")
            .expect("create initd image");
        let mut written = 0usize;
        while written < expected.len() {
            let count = file.write(&expected[written..]).expect("write large image");
            assert_ne!(count, 0);
            written += count;
        }
        file.flush().expect("flush large image");
    }

    let mut scratch = [0u8; 4096];
    for offset in (0..expected.len()).step_by(scratch.len()) {
        let mut file = volume
            .open_file("services/initd/initd.elf")
            .expect("reopen initd image");
        assert_eq!(
            file.seek(SeekFrom::Start(offset as u64))
                .expect("seek reopened image"),
            offset as u64
        );
        let mut done = 0usize;
        while done < scratch.len() {
            let count = file
                .read(&mut scratch[done..])
                .expect("read reopened image chunk");
            assert_ne!(count, 0, "offset={offset} done={done}");
            done += count;
        }
        assert_eq!(&scratch[..], &expected[offset..offset + scratch.len()]);
    }

    volume.unmount().expect("unmount");
}

#[test]
fn normalize_fat_path_cow_matches_owned_and_borrows_clean_paths() {
    for clean in ["", "/", "/bin/ls", "bin/ls", "a", "/a", "a/../b", "/a/../b"] {
        let cow = normalize_fat_path_cow(clean);
        assert!(matches!(cow, Cow::Borrowed(_)), "expected borrow for {clean:?}");
        assert_eq!(cow.as_ref(), normalize_fat_path(clean));
    }
    for dirty in [
        "//bin/ls",
        "/bin//ls",
        "/bin/ls/",
        "\\bin\\ls",
        ".",
        "./bin/ls",
        "/./bin/ls",
        "/bin/./ls",
        "/bin/.",
    ] {
        let cow = normalize_fat_path_cow(dirty);
        assert_eq!(cow.as_ref(), normalize_fat_path(dirty));
    }
}

#[test]
fn flush_dirty_batches_up_to_device_max_write_batch_bytes_within_run_cap() {
    extern crate std;
    use storage_core::{BlockWrite, WriteBatchError};
    let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    struct StagedCapDevice {
        storage: Vec<u8>,
        batches: std::sync::Arc<std::sync::Mutex<Vec<(usize, usize)>>>,
    }

    impl BlockDevice for StagedCapDevice {
        fn logical_block_size(&self) -> usize {
            512
        }

        fn block_count(&self) -> u64 {
            (self.storage.len() / 512) as u64
        }

        fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
            let start = lba as usize * 512;
            out.copy_from_slice(&self.storage[start..start + out.len()]);
            Ok(())
        }

        fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
            let start = lba as usize * 512;
            self.storage[start..start + input.len()].copy_from_slice(input);
            Ok(())
        }

        fn max_write_batch_bytes(&self) -> usize {
            2 * 1024 * 1024
        }

        fn write_batch(&mut self, group: &[BlockWrite<'_>]) -> Result<(), WriteBatchError> {
            let total: usize = group.iter().map(|run| run.bytes.len()).sum();
            self.batches.lock().unwrap().push((group.len(), total));
            for run in group {
                assert!(run.bytes.len() <= 64 * 1024);
                let start = run.lba as usize * 512;
                self.storage[start..start + run.bytes.len()].copy_from_slice(run.bytes);
            }
            Ok(())
        }

        fn flush(&mut self) -> IoResult<()> {
            Ok(())
        }
    }

    let dev = StagedCapDevice {
        storage: vec![0_u8; 4 * 1024 * 1024],
        batches: recorded.clone(),
    };
    let disk = FatDisk::new(dev).unwrap();
    let pattern = vec![0x5A_u8; 512 * 1024];
    disk.dev.lock().write_span(0, &pattern, None).unwrap();
    disk.dev.lock().flush_dirty().unwrap();

    assert_eq!(*recorded.lock().unwrap(), vec![(8, 512 * 1024)]);
    assert_eq!(disk.dev.lock().scratch.len(), 512);
    let mut readback = vec![0_u8; 512 * 1024];
    disk.dev.lock().device.read_blocks(0, &mut readback).unwrap();
    assert_eq!(readback, pattern);
}

#[test]
fn decoupled_write_batch_releases_device_lock_and_preserves_concurrent_overwrites() {
    extern crate std;
    use std::sync::{Arc as StdArc, Mutex as StdMutex};
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering as StdOrdering};
    use storage_core::fs::{FsOpenOptions, FsVolume};

    let base = format_disk(512, 8192, 0xCAFE_0001);
    let media = StdArc::new(StdMutex::new(base.as_bytes().to_vec()));
    let entered = StdArc::new(AtomicBool::new(false));
    let release = StdArc::new(AtomicBool::new(false));
    let batches_seen = StdArc::new(AtomicUsize::new(0));
    let barriers_seen = StdArc::new(AtomicUsize::new(0));
    let order_log = StdArc::new(StdMutex::new(Vec::<&'static str>::new()));

    let write_batch: WriteBatchFn = {
        let (media, entered, release, batches_seen, order_log) = (
            media.clone(),
            entered.clone(),
            release.clone(),
            batches_seen.clone(),
            order_log.clone(),
        );
        Arc::new(move |group: &[BlockWrite<'_>]| {
            let batch_idx = batches_seen.fetch_add(1, StdOrdering::SeqCst);
            if batch_idx == 0 {
                entered.store(true, StdOrdering::SeqCst);
                while !release.load(StdOrdering::SeqCst) {
                    std::thread::yield_now();
                }
            }
            let mut disk = media.lock().unwrap();
            for run in group {
                let start = run.lba as usize * 512;
                disk[start..start + run.bytes.len()].copy_from_slice(run.bytes);
            }
            order_log.lock().unwrap().push("write_batch");
            Ok(())
        })
    };
    let barrier: BarrierFn = {
        let (barriers_seen, order_log) = (barriers_seen.clone(), order_log.clone());
        Arc::new(move || {
            barriers_seen.fetch_add(1, StdOrdering::SeqCst);
            order_log.lock().unwrap().push("barrier");
            Ok(())
        })
    };

    let vol = Arc::new(
        FatVolume::new_with_park(base, FnPark::SPIN)
            .expect("mount")
            .with_barrier(Some(barrier))
            .with_write_batch(Some((write_batch, 256 * 1024))),
    );
    let create = FsOpenOptions {
        create: true,
        create_new: true,
        write: true,
        ..Default::default()
    };
    vol.open_prepare("sentinel.txt", create).unwrap();
    vol.write_at("sentinel.txt", 0, b"ok").unwrap();
    vol.open_prepare("target.bin", create).unwrap();
    vol.write_at("target.bin", 0, &[0x11_u8; 4096]).unwrap();

    let flusher = {
        let vol = vol.clone();
        std::thread::spawn(move || vol.flush())
    };
    while !entered.load(StdOrdering::SeqCst) {
        std::thread::yield_now();
    }

    // 1. Same-volume metadata and cached reads complete while write_batch is blocked.
    // Mapped reads also depend on `dev.scratch` remaining block-sized while
    // `flush_dirty_under_flush_mu` packs into `flush_mu`'s separate buffer.
    assert_eq!(vol.device.lock().scratch.len(), 512);
    let sentinel_map = vol.plan_read("sentinel.txt", 4096).unwrap();
    let mut sbuf_mapped = [0_u8; 2];
    assert_eq!(vol.read_mapped_at(&sentinel_map, 0, &mut sbuf_mapped).unwrap(), 2);
    assert_eq!(&sbuf_mapped, b"ok");
    assert_eq!(vol.metadata("sentinel.txt").unwrap().len, 2);
    let mut sbuf = [0_u8; 2];
    assert_eq!(vol.read_at("sentinel.txt", 0, &mut sbuf).unwrap(), 2);
    assert_eq!(&sbuf, b"ok");
    assert_eq!(barriers_seen.load(StdOrdering::SeqCst), 0);

    // 2. Concurrent overwrite of the exact block currently in flight in write_batch.
    let mut updated = [0x22_u8; 4096];
    updated[100] = 0x7E;
    vol.write_at("target.bin", 0, &updated).unwrap();
    // Readers immediately observe the newer bytes while the older snapshot is in flight.
    let mut rbuf = [0_u8; 4096];
    assert_eq!(vol.read_at("target.bin", 0, &mut rbuf).unwrap(), 4096);
    assert_eq!(rbuf, updated);

    order_log.lock().unwrap().push("concurrent-done");
    release.store(true, StdOrdering::SeqCst);
    flusher.join().unwrap().unwrap();

    // After the first flush completes, the newer overwrite MUST still be dirty and readable!
    let mut rbuf2 = [0_u8; 4096];
    assert_eq!(vol.read_at("target.bin", 0, &mut rbuf2).unwrap(), 4096);
    assert_eq!(rbuf2, updated);
    assert!(
        !vol.device.lock().dirty.is_empty(),
        "concurrently overwritten block must remain dirty after earlier snapshot retires"
    );
    assert_eq!(
        *order_log.lock().unwrap(),
        vec!["concurrent-done", "write_batch", "barrier"]
    );

    // Second flush writes the newer overwrite to media and empties the dirty cache.
    vol.flush().unwrap();
    assert!(vol.device.lock().dirty.is_empty());
    assert_eq!(barriers_seen.load(StdOrdering::SeqCst), 2);
    assert_eq!(batches_seen.load(StdOrdering::SeqCst), 2);

    // Remount directly from the backing media bytes to prove durability of the overwrite.
    let media_bytes = media.lock().unwrap().clone();
    let remounted = FatVolume::new(MemBlockDevice::from_bytes(512, media_bytes).unwrap()).unwrap();
    let mut persisted = [0_u8; 4096];
    assert_eq!(remounted.read_at("target.bin", 0, &mut persisted).unwrap(), 4096);
    assert_eq!(persisted, updated);
}

#[test]
fn decoupled_write_batch_retains_dirty_blocks_on_error_and_retries_cleanly() {
    extern crate std;
    use std::sync::{Arc as StdArc, Mutex as StdMutex};
    use core::sync::atomic::{AtomicUsize, Ordering as StdOrdering};

    let storage = StdArc::new(StdMutex::new(vec![0_u8; 64 * 512]));
    let attempt = StdArc::new(AtomicUsize::new(0));
    let write_batch: WriteBatchFn = {
        let (storage, attempt) = (storage.clone(), attempt.clone());
        Arc::new(move |group: &[BlockWrite<'_>]| {
            let n = attempt.fetch_add(1, StdOrdering::SeqCst);
            if n == 0 {
                // Fail before any run completes.
                return Err(WriteBatchError {
                    completed: 0,
                    error: StorageError::DeviceFault,
                });
            }
            if n == 1 {
                // Confirm only the first run, fail before the rest.
                assert!(group.len() >= 2, "expected multiple disjoint runs");
                let mut disk = storage.lock().unwrap();
                let first = &group[0];
                let start = first.lba as usize * 512;
                disk[start..start + first.bytes.len()].copy_from_slice(first.bytes);
                return Err(WriteBatchError {
                    completed: 1,
                    error: StorageError::DeviceFault,
                });
            }
            let mut disk = storage.lock().unwrap();
            for run in group {
                let start = run.lba as usize * 512;
                disk[start..start + run.bytes.len()].copy_from_slice(run.bytes);
            }
            Ok(())
        })
    };

    let mut disk = FatDisk::new(MemBlockDevice::new_zeroed(512, 64)).unwrap();
    disk.dev.lock().write_batch = Some((write_batch, 64 * 1024));
    for (lba, byte) in [(2_u64, 0xA1_u8), (10, 0xB2), (20, 0xC3)] {
        disk.seek(SeekFrom::Start(lba * 512)).unwrap();
        disk.write(&[byte; 512]).unwrap();
    }

    // Attempt 0: complete failure retains all 3 dirty blocks.
    assert_eq!(disk.dev.flush_dirty_unlocked(), Err(StorageError::DeviceFault));
    assert_eq!(
        disk.dev.lock().dirty.runs(0..u64::MAX).map(|(l, _)| l).collect::<Vec<_>>(),
        vec![2, 10, 20]
    );
    // Attempt 1: partial completion retires only block 2, retains 10 and 20.
    assert_eq!(disk.dev.flush_dirty_unlocked(), Err(StorageError::DeviceFault));
    assert_eq!(
        disk.dev.lock().dirty.runs(0..u64::MAX).map(|(l, _)| l).collect::<Vec<_>>(),
        vec![10, 20]
    );
    // Attempt 2: retry flushes 10 and 20 cleanly.
    disk.dev.flush_dirty_unlocked().unwrap();
    assert!(disk.dev.lock().dirty.is_empty());
    let media = storage.lock().unwrap();
    assert_eq!(&media[2 * 512..3 * 512], &[0xA1; 512]);
    assert_eq!(&media[10 * 512..11 * 512], &[0xB2; 512]);
    assert_eq!(&media[20 * 512..21 * 512], &[0xC3; 512]);
}

#[test]
fn decoupled_write_batch_prevents_direct_write_bypass_while_in_flight() {
    extern crate std;
    use std::sync::{Arc as StdArc, Mutex as StdMutex};
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering as StdOrdering};

    let media = StdArc::new(StdMutex::new(vec![0_u8; 512 * 512]));
    let direct_writes = StdArc::new(AtomicUsize::new(0));
    let entered = StdArc::new(AtomicBool::new(false));
    let release = StdArc::new(AtomicBool::new(false));
    let batches = StdArc::new(AtomicUsize::new(0));

    struct TrackedDev {
        media: StdArc<StdMutex<Vec<u8>>>,
        direct_writes: StdArc<AtomicUsize>,
    }
    impl BlockDevice for TrackedDev {
        fn logical_block_size(&self) -> usize { 512 }
        fn block_count(&self) -> u64 { 512 }
        fn read_blocks(&mut self, lba: u64, out: &mut [u8]) -> IoResult<()> {
            let start = lba as usize * 512;
            out.copy_from_slice(&self.media.lock().unwrap()[start..start + out.len()]);
            Ok(())
        }
        fn write_blocks(&mut self, lba: u64, input: &[u8]) -> IoResult<()> {
            self.direct_writes.fetch_add(1, StdOrdering::SeqCst);
            let start = lba as usize * 512;
            self.media.lock().unwrap()[start..start + input.len()].copy_from_slice(input);
            Ok(())
        }
        fn flush(&mut self) -> IoResult<()> { Ok(()) }
    }

    let write_batch: WriteBatchFn = {
        let (media, entered, release, batches) = (
            media.clone(),
            entered.clone(),
            release.clone(),
            batches.clone(),
        );
        Arc::new(move |group: &[BlockWrite<'_>]| {
            if batches.fetch_add(1, StdOrdering::SeqCst) == 0 {
                entered.store(true, StdOrdering::SeqCst);
                while !release.load(StdOrdering::SeqCst) {
                    std::thread::yield_now();
                }
            }
            let mut disk = media.lock().unwrap();
            for run in group {
                let start = run.lba as usize * 512;
                disk[start..start + run.bytes.len()].copy_from_slice(run.bytes);
            }
            Ok(())
        })
    };

    let mut disk = FatDisk::new(TrackedDev {
        media: media.clone(),
        direct_writes: direct_writes.clone(),
    })
    .unwrap();
    let dev = disk.dev.clone();
    dev.lock().write_batch = Some((write_batch, 256 * 1024));
    // Stage initial block 0.
    disk.write(&[0x11_u8; 512]).unwrap();

    let flusher = {
        let dev = dev.clone();
        std::thread::spawn(move || dev.flush_dirty_unlocked())
    };
    while !entered.load(StdOrdering::SeqCst) {
        std::thread::yield_now();
    }

    // Write a >= 60 KiB span overlapping block 0 while flush_in_flight == true.
    // It must stage into dirty rather than bypassing to device.write_blocks.
    disk.seek(SeekFrom::Start(0)).unwrap();
    disk.write(&[0x99_u8; 64 * 1024]).unwrap();
    assert_eq!(direct_writes.load(StdOrdering::SeqCst), 0);

    release.store(true, StdOrdering::SeqCst);
    flusher.join().unwrap().unwrap();
    // Second flush persists the newer 0x99 bytes so the earlier 0x11 snapshot cannot win.
    dev.flush_dirty_unlocked().unwrap();
    assert_eq!(&media.lock().unwrap()[..64 * 1024], &[0x99_u8; 64 * 1024]);
}
