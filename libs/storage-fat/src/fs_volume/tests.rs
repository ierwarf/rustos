//! Unit tests for `FatVolume`'s `FsVolume` implementation.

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
fn orphan_helpers_validate_names_and_case_folding() {
    assert!(is_orphan_dir_name(ORPHAN_DIR_NAME));
    assert!(is_orphan_dir_name(".RUSTOS-ORPHANS"));
    assert!(!is_orphan_dir_name(".rustos-orphan"));
    let name = format_orphan_name(0x0123_4567_89ab_cdef);
    assert_eq!(name, ".rustos-orphan-0123456789abcdef");
    assert!(is_orphan_file_name(&name));
    assert!(is_orphan_file_name(".RUSTOS-ORPHAN-0123456789ABCDEF"));
    assert!(!is_orphan_file_name(".rustos-orphan-1234"));
    assert!(!is_orphan_file_name(".rustos-orphan-0123456789abcdeg"));
    assert!(!is_orphan_file_name("ordinary.txt"));
    assert!(!is_orphan_file_name(""));
}

#[test]
fn fat_orphan_rename_and_cleanup_preserve_independent_data() {
    let mut vol = FatVolume::new(format_disk(512, 4096, 0x0f0f_2026)).unwrap();
    let orphan_name = format_orphan_name(1);
    let orphan_path = alloc::format!("{ORPHAN_DIR_NAME}/{orphan_name}");
    let create = FsOpenOptions {
        create: true,
        write: true,
        ..Default::default()
    };
    vol.open_prepare("src.tmp", create).unwrap();
    vol.write_at("src.tmp", 0, b"new-content").unwrap();
    vol.open_prepare("dst.dat", create).unwrap();
    vol.write_at("dst.dat", 0, b"old-content").unwrap();

    FsVolume::mkdir(&vol, ORPHAN_DIR_NAME).unwrap();
    // Hide orphan directory from root listing immediately.
    let root_names: Vec<_> = FsVolume::read_dir(&vol, "")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(!root_names.iter().any(|n| is_orphan_dir_name(n)));

    // Replace-over-open sequence: park dst in orphan dir, move src -> dst.
    vol.rename_detailed("dst.dat", &orphan_path, false, true).unwrap();
    vol.rename_detailed("src.tmp", "dst.dat", true, false).unwrap();

    let mut buf = [0u8; 32];
    let n = vol.read_at("dst.dat", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"new-content");

    let n = vol.read_at(&orphan_path, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"old-content");
    // Independent write to orphan must not affect dst.dat.
    vol.write_at(&orphan_path, 0, b"orp-updated").unwrap();

    let n = vol.read_at("dst.dat", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"new-content");

    // Place an unrelated file and subdir inside orphan dir; cleanup must skip them.
    let keep_path = alloc::format!("{ORPHAN_DIR_NAME}/keep.txt");
    let keep_dir = alloc::format!("{ORPHAN_DIR_NAME}/keepdir");
    vol.open_prepare(&keep_path, create).unwrap();
    vol.write_at(&keep_path, 0, b"keep").unwrap();
    FsVolume::mkdir(&vol, &keep_dir).unwrap();
    vol.flush().unwrap();

    // Read-only mount must not mutate leaked orphans.
    vol.set_read_only(true);
    assert_eq!(vol.cleanup_orphans().unwrap(), 0);
    assert!(FsVolume::metadata(&vol, &orphan_path).is_ok());

    // RW cleanup removes only matching orphan files.
    vol.set_read_only(false);
    assert_eq!(vol.cleanup_orphans().unwrap(), 1);
    assert_eq!(FsVolume::metadata(&vol, &orphan_path), Err(FsError::NotFound));
    assert!(FsVolume::metadata(&vol, "dst.dat").is_ok());
    assert!(FsVolume::metadata(&vol, &keep_path).is_ok());
    assert!(FsVolume::metadata(&vol, &keep_dir).is_ok());
}

#[test]
fn fat_orphan_rename_from_subdir_and_rollback() {
    let vol = FatVolume::new(format_disk(512, 4096, 0x0f0f_3037)).unwrap();
    let create = FsOpenOptions {
        create: true,
        write: true,
        ..Default::default()
    };
    FsVolume::mkdir(&vol, "sub").unwrap();
    vol.open_prepare("sub/dst.dat", create).unwrap();
    vol.write_at("sub/dst.dat", 0, b"sub-old").unwrap();
    FsVolume::mkdir(&vol, ORPHAN_DIR_NAME).unwrap();

    let orphan_path = alloc::format!("{ORPHAN_DIR_NAME}/{}", format_orphan_name(7));
    vol.rename_detailed("sub/dst.dat", &orphan_path, false, true).unwrap();
    // Simulated failed move of missing source: roll back orphan -> sub/dst.dat.
    assert_eq!(
        vol.rename_detailed("sub/missing.tmp", "sub/dst.dat", true, false),
        Err(FsError::NotFound)
    );
    vol.rename_detailed(&orphan_path, "sub/dst.dat", false, true).unwrap();
    assert_eq!(FsVolume::metadata(&vol, &orphan_path), Err(FsError::NotFound));
    let mut buf = [0u8; 16];
    let n = vol.read_at("sub/dst.dat", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"sub-old");

    // Now complete a real cross-directory orphan replace-over-open.
    vol.open_prepare("sub/src.tmp", create).unwrap();
    vol.write_at("sub/src.tmp", 0, b"sub-new").unwrap();
    let orphan_path2 = alloc::format!("{ORPHAN_DIR_NAME}/{}", format_orphan_name(8));
    vol.rename_detailed("sub/dst.dat", &orphan_path2, false, true).unwrap();
    vol.rename_detailed("sub/src.tmp", "sub/dst.dat", true, false).unwrap();

    let n = vol.read_at("sub/dst.dat", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"sub-new");
    let n = vol.read_at(&orphan_path2, 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"sub-old");

    assert_eq!(vol.cleanup_orphans().unwrap(), 1);
    assert_eq!(FsVolume::metadata(&vol, &orphan_path2), Err(FsError::NotFound));
}

#[test]
fn warm_open_prepare_handles_nested_hit_miss_and_create() {
    let vol = FatVolume::new(format_disk(512, 4096, 0x2222_3333)).unwrap();
    vol.mkdir("vfs-fsync-tail").unwrap();
    let create = FsOpenOptions {
        create: true,
        write: true,
        ..Default::default()
    };
    let ro = FsOpenOptions::default();

    // Cold create populates dir_cache and dir_index.
    let created = vol.open_prepare("vfs-fsync-tail/sentinel", create).unwrap();
    assert_eq!(created.kind, FsNodeKind::File);
    vol.write_at("vfs-fsync-tail/sentinel", 0, b"warm-ok").unwrap();

    // Warm positive hit (case-insensitive) via single-lock path.
    let hit = vol.open_prepare("VFS-FSYNC-TAIL/SENTINEL", ro).unwrap();
    assert_eq!(hit.len, 7);
    assert_eq!(hit.node_id, created.node_id);

    // Warm negative hit returns NotFound without re-walking media.
    assert_eq!(
        vol.open_prepare("vfs-fsync-tail/absent", ro),
        Err(FsError::NotFound)
    );

    // Create immediately after warm negative hit reuses the cached dir.
    let second = vol.open_prepare("vfs-fsync-tail/absent", create).unwrap();
    assert_eq!(second.len, 0);
    assert_ne!(second.node_id, hit.node_id);

    // Verify the newly created file is found on the next warm lookup.
    let second_hit = vol.open_prepare("vfs-fsync-tail/absent", ro).unwrap();
    assert_eq!(second_hit.node_id, second.node_id);

    // Non-ASCII fallback still resolves cleanly.
    let unicode = vol.open_prepare("vfs-fsync-tail/café.txt", create).unwrap();
    assert_eq!(unicode.len, 0);
    assert_eq!(
        vol.open_prepare("vfs-fsync-tail/café.txt", ro).unwrap().node_id,
        unicode.node_id
    );
}

#[test]
fn open_prepare_detailed_and_metadata_and_parent_report_exact_identity() {
    let vol = FatVolume::new(format_disk(512, 4096, 0x7a7a_1234)).unwrap();
    let create = FsOpenOptions {
        create: true,
        write: true,
        ..FsOpenOptions::default()
    };
    // Direct child of root: parent_node_id is root (1).
    let first = vol.open_prepare_detailed("alpha.txt", create).unwrap();
    assert!(first.created);
    assert_eq!(first.parent_node_id, 1);
    let second = vol.open_prepare_detailed("ALPHA.TXT", create).unwrap();
    assert!(!second.created);
    assert_eq!(second.parent_node_id, 1);
    assert_eq!(second.metadata.node_id, first.metadata.node_id);

    let (meta, parent_id) = vol.metadata_and_parent("alpha.txt").unwrap();
    assert_eq!(meta.node_id, first.metadata.node_id);
    assert_eq!(parent_id, 1);

    // Nested directory child: parent_node_id matches directory metadata node_id.
    FsVolume::mkdir(&vol, "SubDir").unwrap();
    let dir_meta = FsVolume::metadata(&vol, "subdir").unwrap();
    let nested = vol.open_prepare_detailed("subdir/item.bin", create).unwrap();
    assert!(nested.created);
    assert_eq!(nested.parent_node_id, dir_meta.node_id);
    let (nested_meta, nested_parent) = vol.metadata_and_parent("SUBDIR/ITEM.BIN").unwrap();
    assert_eq!(nested_meta.node_id, nested.metadata.node_id);
    assert_eq!(nested_parent, dir_meta.node_id);

    // Warm rename and unlink succeed and preserve lookup accuracy.
    assert!(!vol.rename_detailed("subdir/item.bin", "subdir/moved.bin", true, true).unwrap());
    assert_eq!(FsVolume::metadata(&vol, "subdir/item.bin"), Err(FsError::NotFound));
    assert!(vol.metadata_and_parent("subdir/moved.bin").is_ok());
    assert!(vol.rename_detailed("subdir", "subdir2", true, true).unwrap());
    assert_eq!(FsVolume::metadata(&vol, "subdir"), Err(FsError::NotFound));
    assert!(vol.metadata_and_parent("subdir2/moved.bin").is_ok());
    FsVolume::unlink(&vol, "subdir2/moved.bin").unwrap();
    assert_eq!(FsVolume::metadata(&vol, "subdir2/moved.bin"), Err(FsError::NotFound));

    // Root has parent_node_id 0.
    let (root_meta, root_parent) = vol.metadata_and_parent("").unwrap();
    assert_eq!(root_meta.node_id, 1);
    assert_eq!(root_parent, 0);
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
    let high_days = i64::from(crate::civil_date::days_from_civil(2204, 2, 29));
    let high = timestamp_to_date(FsTimestamp { secs: high_days * 86_400, nanos: 0 });
    assert_eq!((high.year, high.month, high.day), (2107, 12, 31));
}

#[test]
fn same_slot_rename_keeps_parent_indexes_and_revokes_old_read_map() {
    let vol = FatVolume::new(format_disk(512, 8192, 0x3982_6765)).unwrap();
    let fs: &dyn FsVolume = &vol;
    fs.mkdir("data").unwrap();
    fs.mkdir("nearby").unwrap();
    let create = FsOpenOptions {
        create: true,
        create_new: true,
        write: true,
        ..Default::default()
    };
    let old_name = "long_left_name.bin";
    let new_name = "long_rightname.bin";
    let old_path = "data/long_left_name.bin";
    let new_path = "data/long_rightname.bin";
    fs.open_prepare(old_path, create).unwrap();
    fs.write_at(old_path, 0, &[0xa5; 4096]).unwrap();
    fs.open_prepare("nearby/untouched.bin", create).unwrap();
    let (data_cluster, nearby_cluster, slot, old_alias) = {
        let guard = vol.lock_fs();
        let (data, _) = vol.open_dir_checked(&guard, "data").unwrap();
        let (nearby, _) = vol.open_dir_checked(&guard, "nearby").unwrap();
        vol.lookup_entry_in_dir(&nearby, "untouched.bin").unwrap();
        let entry = vol.lookup_entry_in_dir(&data, old_name).unwrap();
        let dev = vol.device.lock();
        let index = dev.dir_index.get(&data.dir_cluster_key()).unwrap();
        assert!(index.proves_ascii_absence(new_name));
        assert!(!index.proves_ascii_absence(old_name));
        assert!(!index.proves_ascii_absence(&entry.short_file_name()));
        (data.dir_cluster_key(), nearby.dir_cluster_key(), entry.dir_stream_start(),
         entry.short_file_name())
    };
    let old_map = vol.plan_read(old_path, 4096).unwrap();
    fs.rename(old_path, new_path, false, true).unwrap();

    // The same slot and warm index are observably retained. Invalidate
    // the old alias mapping even though the first cluster didn't change.
    {
        let dev = vol.device.lock();
        let data = dev.dir_index.get(&data_cluster).unwrap();
        assert_eq!(data.find(new_name).unwrap().begin_offset, slot);
        assert!(data.find(old_name).is_none());
        assert!(data.find(&old_alias.to_ascii_lowercase()).is_none());
        assert!(dev.dir_index.contains_key(&nearby_cluster));
        assert!(dev.dir_cache.contains_key("data"));
        assert!(dev.dir_cache.contains_key("nearby"));
    }
    assert!(!vol.read_map_is_current(&old_map));
    assert_eq!(fs.metadata(old_path).err(), Some(FsError::NotFound));
    let mut out = [0_u8; 4096];
    assert_eq!(fs.read_at(new_path, 0, &mut out).unwrap(), out.len());
    assert_eq!(out, [0xa5; 4096]);

    // A different slot count takes the normal rename path; an existing
    // destination is not overwritten when NOREPLACE is requested.
    fs.open_prepare("data/x.txt", create).unwrap();
    assert_eq!(fs.rename(new_path, "data/x.txt", false, true), Err(FsError::AlreadyExists));
    fs.rename(new_path, "data/x.txt", true, false).unwrap();
    vol.device.lock().dir_index.clear();
    assert_eq!(fs.metadata(new_path).err(), Some(FsError::NotFound));
    assert_eq!(fs.read_at("data/x.txt", 0, &mut out).unwrap(), out.len());
    assert_eq!(out, [0xa5; 4096]);
}

#[test]
fn same_slot_rename_packed_max_lfn_crosses_sectors_and_persists() {
    let vol = FatVolume::new(format_disk(512, 8192, 0x2297_5621)).unwrap();
    let fs: &dyn FsVolume = &vol;
    let old = "a".repeat(255);
    let new = "b".repeat(255);
    let create = FsOpenOptions {
        create: true,
        create_new: true,
        write: true,
        ..Default::default()
    };
    fs.open_prepare(&old, create).unwrap();
    fs.write_at(&old, 0, b"long name").unwrap();
    fs.open_prepare("following.txt", create).unwrap();
    fs.write_at("following.txt", 0, b"following").unwrap();
    fs.rename(&old, &new, false, true).unwrap();
    fs.flush().unwrap();
    vol.device.lock().dir_index.clear();

    // A maximum LFN needs 21 slots: on 512-byte sectors it cannot fit
    // in one sector. Decode it back from storage with no index witness.
    assert_eq!(fs.metadata(&old).err(), Some(FsError::NotFound));
    let mut out = [0_u8; 9];
    assert_eq!(fs.read_at(&new, 0, &mut out).unwrap(), 9);
    assert_eq!(&out, b"long name");
    assert_eq!(fs.read_at("following.txt", 0, &mut out).unwrap(), 9);
    assert_eq!(&out, b"following");
}

#[test]
fn same_slot_rename_does_not_overwrite_folded_lfn_or_sfn_alias() {
    let vol = FatVolume::new(format_disk(512, 8192, 0x6c25_1d88)).unwrap();
    let fs: &dyn FsVolume = &vol;
    fs.mkdir("data").unwrap();
    let create = FsOpenOptions {
        create: true,
        create_new: true,
        write: true,
        ..Default::default()
    };
    let source = "data/src.txt";
    let folded = "data/ſpec.txt"; // Unicode uppercase ſ is ASCII S
    let occupied = "data/occupied-long-name.txt";
    for (path, bytes) in [(source, b"src"), (folded, b"lfn"), (occupied, b"sfn")] {
        fs.open_prepare(path, create).unwrap();
        fs.write_at(path, 0, bytes).unwrap();
    }
    let (alias_path, folds_to_ascii) = {
        let guard = vol.lock_fs();
        let (data, _) = vol.open_dir_checked(&guard, "data").unwrap();
        let folds_to_ascii = data.open_file("spec.txt").is_ok();
        let alias = vol.lookup_entry_in_dir(&data, "occupied-long-name.txt")
            .unwrap().short_file_name();
        let dev = vol.device.lock();
        let index = dev.dir_index.get(&data.dir_cluster_key()).unwrap();
        assert!(index.find("spec.txt").is_none(), "the ASCII index doesn't encode Unicode folds");
        assert!(!index.proves_ascii_absence("spec.txt"), "mixed names require checking media");
        assert!(index.has_sfn_collision(
            b"SRC     TXT",
        ));
        (alloc::format!("data/{alias}"), folds_to_ascii)
    };

    let success = fs.rename(source, "data/spec.txt", false, true);
    if folds_to_ascii {
        assert_eq!(success, Err(FsError::AlreadyExists));
    } else {
        // The default vendor build folds ASCII only; using the optional
        // Unicode feature flips the authoritative on-media answer.
        assert_eq!(success, Ok(()));
        fs.rename("data/spec.txt", source, false, true).unwrap();
    }
    assert_eq!(fs.rename(source, folded, false, true), Err(FsError::AlreadyExists));
    assert_eq!(fs.rename(source, &alias_path, false, true), Err(FsError::AlreadyExists));
    for (path, bytes) in [(source, b"src"), (folded, b"lfn"), (&alias_path, b"sfn")] {
        let mut output = [0_u8; 3];
        assert_eq!(fs.read_at(path, 0, &mut output).unwrap(), 3);
        assert_eq!(&output, bytes);
    }

    // With Unicode matching this is an overwrite of a differently
    // spelled entry. A false negative in the ASCII index would instead
    // cause the vendor's final rename to reject the existing victim.
    fs.rename(source, "data/spec.txt", true, false).unwrap();
    let mut output = [0_u8; 3];
    assert_eq!(fs.read_at("data/spec.txt", 0, &mut output).unwrap(), 3);
    assert_eq!(&output, b"src");
    assert_eq!(fs.metadata(source).err(), Some(FsError::NotFound));
    if folds_to_ascii {
        assert_eq!(fs.metadata(folded).err(), Some(FsError::NotFound));
    } else {
        assert_eq!(fs.read_at(folded, 0, &mut output).unwrap(), 3);
        assert_eq!(&output, b"lfn");
    }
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

#[test]
fn fat_symlinks_persist_and_keep_ordinary_system_files_regular() {
    let disk = crate::tests::format_disk(512, 4096, 0x1122_3344);
    let vol = FatVolume::new(disk).expect("open FAT volume");
    assert!(vol.capabilities().supports_symlinks);
    vol.create_dir("profile").unwrap();
    vol.symlink("rustos-159", "profile/SingletonLock").unwrap();
    assert_eq!(
        vol.symlink("other", "profile/SingletonLock"),
        Err(FsError::AlreadyExists)
    );
    let meta = FsVolume::metadata(&vol, "profile/SingletonLock").unwrap();
    assert_eq!(meta.kind, FsNodeKind::Symlink);
    assert_eq!(meta.mode, 0o120777);
    assert_eq!(meta.len, "rustos-159".len() as u64);
    assert_eq!(vol.readlink("profile/SingletonLock").unwrap(), "rustos-159");

    // Regular file with SYSTEM attribute but without magic stays a regular file.
    {
        let fs = vol.lock_fs();
        let dir = fs.root_dir().open_dir("profile").unwrap();
        let mut f = dir.create_file("plain-sys.bin").unwrap();
        f.write_all(b"not a symlink payload").unwrap();
        f.set_attributes(FileAttributes::SYSTEM);
        f.flush().unwrap();
        drop(f);
        drop(dir);
        fs.flush_disk().unwrap();
    }
    vol.device.lock().dir_index.clear();
    let plain_meta = FsVolume::metadata(&vol, "profile/plain-sys.bin").unwrap();
    assert_eq!(plain_meta.kind, FsNodeKind::File);
    assert_eq!(
        vol.readlink("profile/plain-sys.bin"),
        Err(FsError::InvalidInput)
    );

    let entries = FsVolume::read_dir(&vol, "profile").unwrap();
    let sym = entries.iter().find(|e| e.name == "SingletonLock").unwrap();
    assert_eq!(sym.kind, FsNodeKind::Symlink);
    assert_eq!(sym.len, "rustos-159".len() as u64);
    let reg = entries.iter().find(|e| e.name == "plain-sys.bin").unwrap();
    assert_eq!(reg.kind, FsNodeKind::File);

    let opened = vol
        .open_prepare_detailed(
            "profile/SingletonLock",
            FsOpenOptions {
                write: true,
                truncate: true,
                ..FsOpenOptions::default()
            },
        )
        .unwrap();
    assert_eq!(opened.metadata.kind, FsNodeKind::Symlink);
    assert_eq!(vol.readlink("profile/SingletonLock").unwrap(), "rustos-159");

    vol.unlink("profile/SingletonLock").unwrap();
    assert_eq!(
        FsVolume::metadata(&vol, "profile/SingletonLock"),
        Err(FsError::NotFound)
    );
}

#[test]
fn fat_symlink_pure_helpers_validate_and_parse_round_trip() {
    assert_eq!(validate_fat_symlink_target(""), Err(FsError::NotFound));
    assert_eq!(
        validate_fat_symlink_target("a\0b"),
        Err(FsError::NameTooLong)
    );
    let too_long = "x".repeat(FAT_SYMLINK_MAX_BYTES + 1);
    assert_eq!(
        validate_fat_symlink_target(&too_long),
        Err(FsError::NameTooLong)
    );
    let max_target = "x".repeat(FAT_SYMLINK_MAX_BYTES);
    assert_eq!(validate_fat_symlink_target(&max_target), Ok(()));

    let mut payload = Vec::from(FAT_SYMLINK_MAGIC);
    payload.extend_from_slice(b"dir/target");
    assert_eq!(parse_fat_symlink_payload(&payload), Some("dir/target"));

    assert_eq!(parse_fat_symlink_payload(FAT_SYMLINK_MAGIC), None);
    assert_eq!(parse_fat_symlink_payload(b"wrongmagic\x00a"), None);
    let mut with_nul = Vec::from(FAT_SYMLINK_MAGIC);
    with_nul.extend_from_slice(b"a\0b");
    assert_eq!(parse_fat_symlink_payload(&with_nul), None);
    let mut invalid_utf8 = Vec::from(FAT_SYMLINK_MAGIC);
    invalid_utf8.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(parse_fat_symlink_payload(&invalid_utf8), None);
    let mut oversized = Vec::from(FAT_SYMLINK_MAGIC);
    oversized.extend_from_slice(too_long.as_bytes());
    assert_eq!(parse_fat_symlink_payload(&oversized), None);
}

#[test]
fn rename_replace_in_place_updates_content_and_preserves_dir_index() {
    let vol = FatVolume::new(format_disk(512, 8192, 0x2026_1225)).unwrap();
    vol.mkdir("prof").unwrap();
    let create = FsOpenOptions {
        create: true,
        write: true,
        ..Default::default()
    };
    vol.open_prepare("prof/Preferences", create).unwrap();
    vol.write_at("prof/Preferences", 0, b"old-longer-payload-0123456789").unwrap();
    vol.open_prepare("prof/Preferences.tmp", create).unwrap();
    vol.write_at("prof/Preferences.tmp", 0, b"new-short").unwrap();

    // Warm dir_index and populate snapshot on destination.
    let old_meta = FsVolume::metadata(&vol, "prof/Preferences").unwrap();
    assert_eq!(old_meta.len, 29);

    let moved_dir = vol
        .rename_detailed("prof/Preferences.tmp", "prof/Preferences", true, false)
        .unwrap();
    assert!(!moved_dir);

    // Source is gone, destination has the new payload, and dir_index stays warm.
    assert_eq!(FsVolume::metadata(&vol, "prof/Preferences.tmp"), Err(FsError::NotFound));
    let new_meta = FsVolume::metadata(&vol, "prof/Preferences").unwrap();
    assert_eq!(new_meta.len, 9);
    let mut buf = [0u8; 16];
    let n = vol.read_at("prof/Preferences", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"new-short");
    assert!(!vol.device.lock().dir_index.is_empty());
}

#[test]
fn rename_case_replace_and_cross_dir_move_preserve_dir_index() {
    let vol = FatVolume::new(format_disk(512, 8192, 0x2026_1226)).unwrap();
    vol.mkdir("a").unwrap();
    vol.mkdir("b").unwrap();
    let create = FsOpenOptions {
        create: true,
        write: true,
        ..Default::default()
    };
    vol.open_prepare("a/Target.TXT", create).unwrap();
    vol.write_at("a/Target.TXT", 0, b"old").unwrap();
    vol.open_prepare("a/stage.tmp", create).unwrap();
    vol.write_at("a/stage.tmp", 0, b"updated").unwrap();
    let _ = FsVolume::metadata(&vol, "a/Target.TXT").unwrap();
    let _ = FsVolume::read_dir(&vol, "b").unwrap();

    // Case-only spelling change on replacement updates on-disk spelling.
    vol.rename_detailed("a/stage.tmp", "a/target.txt", true, false).unwrap();
    let entries = FsVolume::read_dir(&vol, "a").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "target.txt");

    // Cross-directory non-replacing move keeps both indices warm.
    vol.rename_detailed("a/target.txt", "b/final-long-filename.dat", true, false)
        .unwrap();
    assert_eq!(FsVolume::metadata(&vol, "a/target.txt"), Err(FsError::NotFound));
    let mut buf = [0u8; 16];
    let n = vol.read_at("b/final-long-filename.dat", 0, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"updated");
    assert!(vol.device.lock().dir_index.len() >= 2);
}
