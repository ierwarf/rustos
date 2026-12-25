//! Memory-backed `TmpFs` submodule: unit tests for `TmpFs` and `SharedPathStore`.
//!
//! - **Owner:** `vfsd` owns every `TmpFs` instance and its quota/inode state.
//! - **Boundary:** Relative paths, names, offsets, lengths, and `SharedFrames`
//!   handles from callers are untrusted and checked before mutation.
//! - **Lifecycle:** Nodes live from creation until `nlink == 0` and the last
//!   pin drops; nothing survives a `vfsd` restart.
//! - **Concurrency:** One `spin::Mutex<State>` serializes all node mutations;
//!   no method calls out while holding the lock.
//! - **Failure:** Exhaustion returns `FsError::NoSpace`; invalid paths or
//!   unbacked shrunken shared extents fail closed without corrupting state.
//! - **Forbidden:** Following symlinks, reusing node IDs, exceeding quotas, or
//!   exposing stale bytes after shrink-then-grow.
//! - **Evidence:** `tmpfs::tests` host unit suite and `kfs_tmpfs_span` proof.

use super::*;
use core::sync::atomic::{AtomicI64, Ordering};

static TICK: AtomicI64 = AtomicI64::new(1000);
fn clock() -> FsTimestamp {
    FsTimestamp {
        secs: TICK.fetch_add(1, Ordering::Relaxed),
        nanos: 0,
    }
}

fn fs_with(quota: u64, inodes: u64) -> TmpFs {
    TmpFs::new(TmpFsConfig {
        quota_bytes: quota,
        max_inodes: inodes,
        root_mode: 0o1777,
        root_uid: 0,
        root_gid: 0,
        clock,
    })
}

fn fs() -> TmpFs {
    fs_with(1024 * 1024, 1024)
}

const A: FsCreateAttrs = FsCreateAttrs::new(0o600, 1000, 1000);
const CREATE: FsOpenOptions = FsOpenOptions {
    create: true,
    create_new: false,
    truncate: false,
    write: true,
    append: false,
};

fn put(fs: &TmpFs, path: &str, bytes: &[u8]) -> u64 {
    let meta = fs.open_prepare_with(path, CREATE, A).unwrap();
    fs.write_at(path, 0, bytes).unwrap();
    meta.node_id
}

fn read_all(fs: &TmpFs, path: &str) -> Vec<u8> {
    let len = fs.metadata(path).unwrap().len as usize;
    let mut out = vec![0u8; len];
    assert_eq!(fs.read_at(path, 0, &mut out).unwrap(), len);
    out
}

#[test]
fn root_metadata_and_capabilities() {
    let fs = fs();
    let root = fs.metadata("").unwrap();
    assert_eq!(root.kind, FsNodeKind::Directory);
    assert_eq!(root.mode, 0o1777);
    assert_eq!(root.nlink, 2);
    assert_eq!(fs.metadata("/").unwrap().node_id, root.node_id);
    let caps = fs.capabilities();
    assert_eq!(caps.case_policy, CasePolicy::Exact);
    assert!(caps.posix_nodes());
    assert!(!caps.read_only);
}

#[test]
fn create_write_read_metadata_roundtrip() {
    let fs = fs();
    let meta = fs.open_prepare_with("a", CREATE, A).unwrap();
    assert_eq!(meta.kind, FsNodeKind::File);
    assert_eq!((meta.mode, meta.uid, meta.gid, meta.nlink), (0o600, 1000, 1000, 1));
    assert_eq!(fs.write_at("a", 0, b"hello").unwrap(), (5, 5));
    assert_eq!(fs.write_at("a", 3, b"LO!!").unwrap(), (4, 7));
    assert_eq!(read_all(&fs, "a"), b"helLO!!");
    let m2 = fs.metadata("a").unwrap();
    assert!(m2.mtime.secs > meta.mtime.secs);
    assert_eq!(m2.node_id, meta.node_id);
    let mut buf = [0u8; 4];
    assert_eq!(fs.read_at("a", 5, &mut buf).unwrap(), 2);
    assert_eq!(fs.read_at("a", 99, &mut buf).unwrap(), 0);
}

#[test]
fn node_ids_are_unique_and_never_reused() {
    let fs = fs();
    let a = put(&fs, "a", b"1");
    fs.unlink("a").unwrap();
    let b = put(&fs, "b", b"2");
    assert_ne!(a, b);
    assert!(b > a);
    fs.mkdir("d").unwrap();
    let d = fs.metadata("d").unwrap().node_id;
    assert!(d > b);
}

#[test]
fn open_flags_exclusive_and_missing() {
    let fs = fs();
    let no_create = FsOpenOptions { create: false, ..CREATE };
    assert_eq!(fs.open_prepare("a", no_create), Err(FsError::NotFound));
    fs.open_prepare("a", CREATE).unwrap();
    let excl = FsOpenOptions { create_new: true, ..CREATE };
    assert_eq!(fs.open_prepare("a", excl), Err(FsError::AlreadyExists));
    assert_eq!(fs.open_prepare("x/y", CREATE), Err(FsError::NotFound));
    fs.write_at("a", 0, b"abc").unwrap();
    fs.mkdir("d").unwrap();
    assert_eq!(fs.open_prepare("d", CREATE), Err(FsError::IsADirectory));
    let trunc = FsOpenOptions { truncate: true, create: false, ..CREATE };
    assert_eq!(fs.open_prepare("a", trunc).unwrap().len, 0);
    assert_eq!(fs.open_prepare("a/b", CREATE), Err(FsError::NotADirectory));
}

#[test]
fn path_validation() {
    let fs = fs();
    assert_eq!(fs.metadata("a/../b"), Err(FsError::InvalidInput));
    let long = "x".repeat(256);
    assert_eq!(fs.mkdir(&long), Err(FsError::NameTooLong));
    assert_eq!(fs.mkdir("nul\0"), Err(FsError::InvalidInput));
    fs.mkdir(&"y".repeat(255)).unwrap();
    assert_eq!(fs.mkdir(""), Err(FsError::AlreadyExists));
    assert_eq!(fs.unlink(""), Err(FsError::IsADirectory));
}

#[test]
fn borrowed_path_walk_preserves_separators_names_and_validation_order() {
    let fs = fs();
    fs.mkdir("///한글///").unwrap();
    let ino = put(&fs, "//한글///file///", b"bytes");
    assert_eq!(fs.metadata("한글/file").unwrap().node_id, ino);
    assert_eq!(fs.canonical_key("//한글///file///").unwrap(), "한글/file");
    fs.rename("/한글//file/", "한글///renamed//", true, false).unwrap();
    fs.link("//한글/renamed", "한글//alias/").unwrap();
    assert_eq!(read_all(&fs, "한글///alias"), b"bytes");
    assert_eq!(fs.metadata("missing/../file"), Err(FsError::InvalidInput));
    assert_eq!(fs.metadata(&alloc::format!("missing/{}", "x".repeat(256))), Err(FsError::NameTooLong));
    assert_eq!(fs.canonical_key("////").unwrap(), "");
}

#[test]
fn cookie_exhaustion_does_not_charge_or_publish_a_symlink() {
    let fs = fs();
    fs.state.lock().next_dir_cookie = crate::directory::FILE_COOKIE_BASE;
    let before = fs.used_bytes();
    assert_eq!(fs.symlink("target", "link"), Err(FsError::NoSpace));
    assert_eq!(fs.used_bytes(), before);
    assert_eq!(fs.node_count(), 1);
    assert_eq!(fs.metadata("link"), Err(FsError::NotFound));
}

#[test]
fn sparse_read_covers_partial_pages_hole_runs_and_eof_without_touching_tail() {
    let fs = fs();
    put(&fs, "sparse", &vec![0x31; CHUNK]);
    fs.write_at("sparse", (CHUNK * 4 + 19) as u64, b"tail").unwrap();
    fs.truncate("sparse", (CHUNK * 7 + 13) as u64).unwrap();
    let mut expected = vec![0; CHUNK * 7 + 13];
    expected[..CHUNK].fill(0x31);
    expected[CHUNK * 4 + 19..CHUNK * 4 + 23].copy_from_slice(b"tail");
    for (start, capacity) in [
        (17, CHUNK * 8),
        (CHUNK + 7, CHUNK * 4 + 21),
        (CHUNK * 4 + 20, 2),
        (CHUNK * 7 + 13, 23),
        (0, 0),
    ] {
        let mut output = vec![0xa5; capacity];
        let count = fs.read_at("sparse", start as u64, &mut output).unwrap();
        let wanted = (expected.len() - start).min(capacity);
        assert_eq!(count, wanted);
        assert_eq!(&output[..count], &expected[start..start + count]);
        assert!(output[count..].iter().all(|&byte| byte == 0xa5));
    }
}

#[test]
fn aligned_and_partial_page_writes_preserve_short_write_quota() {
    let fs = fs_with((CHUNK * 2) as u64, 10);
    put(&fs, "f", &vec![0x17; CHUNK]);
    let input = vec![0x29; CHUNK * 2 + 6];
    assert_eq!(fs.write_at("f", (CHUNK - 3) as u64, &input).unwrap(),
        (CHUNK + 3, (CHUNK * 2) as u64));
    let bytes = read_all(&fs, "f");
    assert!(bytes[..CHUNK - 3].iter().all(|&byte| byte == 0x17));
    assert!(bytes[CHUNK - 3..].iter().all(|&byte| byte == 0x29));
    assert_eq!(fs.used_bytes(), (CHUNK * 2) as u64);
}

#[test]
fn mkdir_rmdir_nlink_and_errors() {
    let fs = fs();
    fs.mkdir_with("d", FsCreateAttrs::new(0o700, 7, 8)).unwrap();
    let d = fs.metadata("d").unwrap();
    assert_eq!((d.mode, d.uid, d.gid, d.nlink), (0o700, 7, 8, 2));
    assert_eq!(fs.mkdir("d"), Err(FsError::AlreadyExists));
    assert_eq!(fs.mkdir("nope/x"), Err(FsError::NotFound));
    assert_eq!(fs.metadata("").unwrap().nlink, 3);
    put(&fs, "d/f", b"x");
    assert_eq!(fs.rmdir("d"), Err(FsError::DirectoryNotEmpty));
    assert_eq!(fs.rmdir("d/f"), Err(FsError::NotADirectory));
    assert_eq!(fs.unlink("d"), Err(FsError::IsADirectory));
    fs.unlink("d/f").unwrap();
    fs.rmdir("d").unwrap();
    assert_eq!(fs.metadata("d"), Err(FsError::NotFound));
    assert_eq!(fs.metadata("").unwrap().nlink, 2);
    assert_eq!(fs.rmdir(""), Err(FsError::Busy));
    assert_eq!(fs.node_count(), 1);
}

#[test]
fn read_dir_lists_kinds_in_cookie_order() {
    let fs = fs();
    fs.mkdir("d").unwrap();
    put(&fs, "b", b"12");
    fs.symlink("b", "l").unwrap();
    fs.mknod_socket("s", A).unwrap();
    let entries = fs.read_dir("").unwrap();
    let view: Vec<(&str, FsNodeKind)> = entries.iter().map(|e| (e.name.as_str(), e.kind)).collect();
    assert_eq!(
        view,
        [
            ("d", FsNodeKind::Directory),
            ("b", FsNodeKind::File),
            ("l", FsNodeKind::Symlink),
            ("s", FsNodeKind::Socket)
        ]
    );
    assert_eq!(fs.read_dir("b"), Err(FsError::NotADirectory));
}

#[test]
fn quota_charges_chunks_and_returns_nospace() {
    let fs = fs_with(3 * 4096, 64);
    put(&fs, "a", &[1u8; 4096]);
    assert_eq!(fs.used_bytes(), 4096);
    // Overwrite does not charge again.
    fs.write_at("a", 0, &[2u8; 100]).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    // Two more chunks fit, a third does not.
    assert_eq!(fs.write_at("a", 4096, &vec![3u8; 2 * 4096]).unwrap().0, 2 * 4096);
    assert_eq!(fs.used_bytes(), 3 * 4096);
    assert_eq!(fs.write_at("a", 3 * 4096, b"x"), Err(FsError::NoSpace));
    // Short write: only the part that fits is accepted.
    fs.truncate("a", 4096).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    let (n, len) = fs.write_at("a", 4096, &vec![9u8; 5 * 4096]).unwrap();
    assert_eq!((n, len), (2 * 4096, 3 * 4096));
    // Freed on unlink.
    fs.unlink("a").unwrap();
    assert_eq!(fs.used_bytes(), 0);
}

#[test]
fn quota_boundary_is_exact_and_statfs_tracks_it() {
    let fs = fs_with(2 * 4096, 64);
    let st = fs.statfs().unwrap();
    assert_eq!(st.fs_type_magic, 0x0102_1994);
    assert_eq!((st.total_blocks, st.free_blocks, st.fs_name), (2, 2, "tmpfs"));
    assert!(st.case_sensitive && st.case_preserved);
    put(&fs, "a", &[7u8; 4096]);
    assert_eq!(fs.statfs().unwrap().free_blocks, 1);
    // One byte into the second chunk takes the whole chunk.
    fs.write_at("a", 4096, b"z").unwrap();
    let st = fs.statfs().unwrap();
    assert_eq!((st.free_blocks, st.avail_blocks), (0, 0));
    assert_eq!(fs.write_at("a", 8192, b"z"), Err(FsError::NoSpace));
    assert_eq!(st.total_inodes, 64);
    assert_eq!(st.free_inodes, 62);
}

#[test]
fn sparse_truncate_growth_allocates_nothing_and_reads_zeros() {
    let fs = fs_with(4096, 64);
    put(&fs, "a", b"abc");
    // Growth far beyond the quota is sparse and charges nothing extra.
    assert_eq!(fs.truncate("a", 1 << 40).unwrap(), 1 << 40);
    assert_eq!(fs.used_bytes(), 4096);
    assert_eq!(fs.metadata("a").unwrap().len, 1 << 40);
    assert_eq!(fs.metadata("a").unwrap().allocation_size, 4096);
    let mut buf = [0xffu8; 8];
    assert_eq!(fs.read_at("a", 1 << 30, &mut buf).unwrap(), 8);
    assert_eq!(buf, [0u8; 8]);
    // Writing in the hole needs a fresh chunk, which the quota refuses.
    assert_eq!(fs.write_at("a", 1 << 30, b"x"), Err(FsError::NoSpace));
    assert_eq!(fs.truncate("a", TMPFS_MAX_FILE_SIZE + 1), Err(FsError::TooBig));
}

#[test]
fn shrink_then_grow_reads_zeros_not_stale_bytes() {
    let fs = fs();
    put(&fs, "a", &[0xaau8; 6000]);
    fs.truncate("a", 100).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    fs.truncate("a", 6000).unwrap();
    let data = read_all(&fs, "a");
    assert!(data[..100].iter().all(|b| *b == 0xaa));
    assert!(data[100..].iter().all(|b| *b == 0));
    fs.truncate("a", 0).unwrap();
    assert_eq!(fs.used_bytes(), 0);
}

#[test]
fn write_past_eof_zero_fills_gap() {
    let fs = fs();
    put(&fs, "a", b"ab");
    fs.write_at("a", 10_000, b"Z").unwrap();
    let data = read_all(&fs, "a");
    assert_eq!(data.len(), 10_001);
    assert_eq!(&data[..2], b"ab");
    assert!(data[2..10_000].iter().all(|b| *b == 0));
    assert_eq!(data[10_000], b'Z');
    assert_eq!(fs.write_at("a", TMPFS_MAX_FILE_SIZE, b"xy"), Err(FsError::TooBig));
    assert_eq!(fs.write_at("a", 0, b"").unwrap(), (0, 10_001));
}

#[test]
fn same_size_truncate_releases_keep_size_quota_for_unlinked_open_file() {
    let fs = fs_with(8192, 16);
    fs.open_prepare("a", CREATE).unwrap();
    let node = fs.retain_node("a").unwrap();
    fs.fallocate_node(node, 4096, 4096, true).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    fs.unlink("a").unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    fs.truncate_node(node, 0).unwrap();
    assert_eq!(fs.used_bytes(), 0);
    fs.release_node(node);
    assert_eq!(fs.used_bytes(), 0);
}

#[test]
fn fallocate_charges_and_respects_keep_size() {
    let fs = fs_with(4 * 4096, 64);
    put(&fs, "a", b"x");
    assert_eq!(fs.fallocate("a", 0, 8192, false).unwrap(), 8192);
    assert_eq!(fs.used_bytes(), 2 * 4096);
    assert_eq!(fs.metadata("a").unwrap().len, 8192);
    // KEEP_SIZE allocates but leaves the length alone.
    assert_eq!(fs.fallocate("a", 8192, 4096, true).unwrap(), 8192);
    assert_eq!(fs.used_bytes(), 3 * 4096);
    assert_eq!(fs.metadata("a").unwrap().len, 8192);
    // Too big for the quota: nothing is allocated.
    assert_eq!(fs.fallocate("a", 0, 1 << 30, false), Err(FsError::NoSpace));
    assert_eq!(fs.used_bytes(), 3 * 4096);
    assert_eq!(fs.metadata("a").unwrap().len, 8192);
    assert_eq!(fs.fallocate("a", 0, 0, false), Err(FsError::InvalidInput));
    assert_eq!(fs.fallocate("a", u64::MAX, 2, false), Err(FsError::TooBig));
    fs.mkdir("d").unwrap();
    assert_eq!(fs.fallocate("d", 0, 1, false), Err(FsError::IsADirectory));
}

#[test]
fn inode_limit_returns_nospace_and_recovers() {
    let fs = fs_with(1 << 20, 3);
    fs.mkdir("a").unwrap();
    fs.mkdir("b").unwrap();
    assert_eq!(fs.mkdir("c"), Err(FsError::NoSpace));
    assert_eq!(fs.open_prepare("f", CREATE), Err(FsError::NoSpace));
    assert_eq!(fs.symlink("t", "l"), Err(FsError::NoSpace));
    fs.rmdir("b").unwrap();
    fs.mkdir("c").unwrap();
}

#[test]
fn rename_basic_replace_and_noreplace() {
    let fs = fs();
    let a = put(&fs, "a", b"AAA");
    put(&fs, "b", b"BBBBBB");
    assert_eq!(fs.rename("a", "b", false, true), Err(FsError::AlreadyExists));
    assert_eq!(fs.rename("a", "b", false, false), Err(FsError::AlreadyExists));
    let used = fs.used_bytes();
    fs.rename("a", "b", true, false).unwrap();
    assert_eq!(fs.metadata("a"), Err(FsError::NotFound));
    assert_eq!(fs.metadata("b").unwrap().node_id, a);
    assert_eq!(read_all(&fs, "b"), b"AAA");
    // The replaced file's chunk was credited.
    assert_eq!(fs.used_bytes(), used - 4096);
    fs.rename("b", "c", true, true).unwrap();
    assert_eq!(fs.rename("zz", "q", true, false), Err(FsError::NotFound));
    // Same path: no-op, but NOREPLACE still reports EEXIST like Linux.
    assert_eq!(fs.rename("c", "c", true, false), Ok(()));
    assert_eq!(fs.rename("c", "c", true, true), Err(FsError::AlreadyExists));
    assert_eq!(fs.rename("", "x", true, false), Err(FsError::Busy));
}

#[test]
fn rename_type_mismatch_and_non_empty_dir() {
    let fs = fs();
    fs.mkdir("d").unwrap();
    fs.mkdir("e").unwrap();
    put(&fs, "e/x", b"1");
    put(&fs, "f", b"1");
    assert_eq!(fs.rename("d", "f", true, false), Err(FsError::NotADirectory));
    assert_eq!(fs.rename("f", "d", true, false), Err(FsError::IsADirectory));
    assert_eq!(fs.rename("d", "e", true, false), Err(FsError::DirectoryNotEmpty));
    fs.unlink("e/x").unwrap();
    fs.rename("d", "e", true, false).unwrap();
    assert_eq!(fs.metadata("d"), Err(FsError::NotFound));
    assert_eq!(fs.metadata("").unwrap().nlink, 3);
}

#[test]
fn rename_directory_cycle_protection_and_nlink() {
    let fs = fs();
    fs.mkdir("a").unwrap();
    fs.mkdir("a/b").unwrap();
    fs.mkdir("a/b/c").unwrap();
    assert_eq!(fs.rename("a", "a/b/c/a2", true, false), Err(FsError::InvalidInput));
    assert_eq!(fs.rename("a", "a/x", true, false), Err(FsError::InvalidInput));
    assert_eq!(fs.rename("a/b", "a/b/c/b", true, false), Err(FsError::InvalidInput));
    // The tree is intact.
    assert!(fs.metadata("a/b/c").is_ok());
    // Legal move updates link counts and the cycle guard follows the move.
    fs.mkdir("t").unwrap();
    assert_eq!(fs.metadata("a").unwrap().nlink, 3);
    fs.rename("a/b", "t/b", true, false).unwrap();
    assert_eq!(fs.metadata("a").unwrap().nlink, 2);
    assert_eq!(fs.metadata("t").unwrap().nlink, 3);
    assert!(fs.metadata("t/b/c").is_ok());
    assert_eq!(fs.rename("t", "t/b/c/t", true, false), Err(FsError::InvalidInput));
    fs.rename("a", "t/b/c/a", true, false).unwrap();
    assert!(fs.metadata("t/b/c/a").is_ok());
}

#[test]
fn rename_hardlink_to_self_is_noop_and_keeps_both_names() {
    let fs = fs();
    put(&fs, "a", b"x");
    fs.link("a", "b").unwrap();
    assert_eq!(fs.metadata("a").unwrap().nlink, 2);
    fs.rename("a", "b", true, false).unwrap();
    assert!(fs.metadata("a").is_ok() && fs.metadata("b").is_ok());
    assert_eq!(fs.rename("a", "b", true, true), Err(FsError::AlreadyExists));
}

#[test]
fn hardlink_shares_data_and_frees_with_last_name() {
    let fs = fs();
    let ino = put(&fs, "a", b"data");
    fs.link("a", "b").unwrap();
    assert_eq!(fs.metadata("b").unwrap().node_id, ino);
    fs.write_at("b", 4, b"!").unwrap();
    assert_eq!(read_all(&fs, "a"), b"data!");
    fs.unlink("a").unwrap();
    assert_eq!(fs.metadata("b").unwrap().nlink, 1);
    assert_eq!(fs.used_bytes(), 4096);
    fs.unlink("b").unwrap();
    assert_eq!(fs.used_bytes(), 0);
    assert_eq!(fs.node_count(), 1);
    fs.mkdir("d").unwrap();
    assert_eq!(fs.link("d", "d2"), Err(FsError::PermissionDenied));
    put(&fs, "f", b"");
    assert_eq!(fs.link("f", "d"), Err(FsError::AlreadyExists));
    assert_eq!(fs.link("nope", "x"), Err(FsError::NotFound));
}

#[test]
fn unlink_while_open_keeps_data_until_last_release() {
    let fs = fs();
    put(&fs, "a", b"persist");
    let node = fs.retain_node("a").unwrap();
    let node2 = fs.retain_node("a").unwrap();
    assert_eq!(node, node2);
    fs.unlink("a").unwrap();
    assert_eq!(fs.metadata("a"), Err(FsError::NotFound));
    // The name can be reused immediately with an unrelated node.
    let fresh = put(&fs, "a", b"new");
    assert_ne!(fresh, node);
    // The pinned node is still readable, writable and growable.
    let mut buf = [0u8; 16];
    assert_eq!(fs.read_node_at(node, 0, &mut buf).unwrap(), 7);
    assert_eq!(&buf[..7], b"persist");
    assert_eq!(fs.write_node_at(node, 7, b"ed").unwrap(), (2, 9));
    assert_eq!(fs.truncate_node(node, 100).unwrap(), 100);
    assert_eq!(fs.metadata_node(node).unwrap().nlink, 0);
    assert_eq!(read_all(&fs, "a"), b"new");
    let held = fs.used_bytes();
    assert_eq!(held, 2 * 4096);
    fs.release_node(node);
    // One pin left: still alive.
    assert!(fs.metadata_node(node).is_ok());
    assert_eq!(fs.used_bytes(), held);
    fs.release_node(node2);
    assert_eq!(fs.metadata_node(node), Err(FsError::NotFound));
    assert_eq!(fs.used_bytes(), 4096);
}

#[test]
fn rename_over_open_target_keeps_replaced_data_alive() {
    let fs = fs();
    put(&fs, "src", b"S");
    put(&fs, "dst", b"DDD");
    let old = fs.retain_node("dst").unwrap();
    fs.rename("src", "dst", true, false).unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(fs.read_node_at(old, 0, &mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"DDD");
    assert_eq!(read_all(&fs, "dst"), b"S");
    fs.release_node(old);
    assert_eq!(fs.metadata_node(old), Err(FsError::NotFound));
    assert_eq!(fs.used_bytes(), 4096);
}

#[test]
fn pinned_directory_tracks_rename_and_not_replacement() {
    let fs = fs();
    fs.mkdir("a").unwrap();
    put(&fs, "a/original", b"x");
    let node = fs.retain_node("a").unwrap();
    fs.rename("a", "b", false, false).unwrap();
    fs.mkdir("a").unwrap();
    put(&fs, "a/replacement", b"y");
    assert_eq!(fs.directory_path_node(node).unwrap(), "b");
    assert_eq!(fs.read_dir_node(node).unwrap()[0].name, "original");
    fs.release_node(node);
}

#[test]
fn retain_node_id_keeps_unlinked_inode_alive() {
    let fs = fs();
    fs.open_prepare("file", FsOpenOptions { create: true, write: true, ..FsOpenOptions::default() }).unwrap();
    let node = fs.retain_node("file").unwrap();
    fs.unlink("file").unwrap();
    fs.retain_node_id(node).unwrap();
    fs.release_node(node);
    assert!(fs.metadata_node(node).is_ok());
    fs.release_node(node);
    assert_eq!(fs.retain_node_id(node), Err(FsError::NotFound));
}

#[test]
fn open_node_follows_rename_and_release_of_linked_node_keeps_it() {
    let fs = fs();
    put(&fs, "a", b"keep");
    let node = fs.retain_node("a").unwrap();
    fs.rename("a", "b", true, false).unwrap();
    assert_eq!(fs.metadata("b").unwrap().node_id, node);
    fs.release_node(node);
    assert_eq!(read_all(&fs, "b"), b"keep");
    // Spurious extra release never underflows or frees a linked node.
    fs.release_node(node);
    assert_eq!(read_all(&fs, "b"), b"keep");
}

#[test]
fn unlinked_node_counts_against_inode_limit_until_released() {
    let fs = fs_with(1 << 20, 2);
    put(&fs, "a", b"x");
    let node = fs.retain_node("a").unwrap();
    fs.unlink("a").unwrap();
    assert_eq!(fs.open_prepare("b", CREATE), Err(FsError::NoSpace));
    fs.release_node(node);
    fs.open_prepare("b", CREATE).unwrap();
}

#[test]
fn open_unnamed_and_link_node() {
    let fs = fs();
    fs.mkdir("d").unwrap();
    let node = fs.open_unnamed("d", A).unwrap();
    let meta = fs.metadata_node(node).unwrap();
    assert_eq!((meta.nlink, meta.mode, meta.uid, meta.kind), (0, 0o600, 1000, FsNodeKind::File));
    assert!(fs.read_dir("d").unwrap().is_empty());
    fs.write_node_at(node, 0, b"tmp").unwrap();
    fs.link_node(node, "d/named").unwrap();
    assert_eq!(fs.metadata("d/named").unwrap().nlink, 1);
    assert_eq!(read_all(&fs, "d/named"), b"tmp");
    fs.release_node(node);
    assert_eq!(read_all(&fs, "d/named"), b"tmp");
    // Never linked: freed on release.
    let lone = fs.open_unnamed("d", A).unwrap();
    fs.write_node_at(lone, 0, b"x").unwrap();
    let before = fs.used_bytes();
    fs.release_node(lone);
    assert_eq!(fs.used_bytes(), before - 4096);
    assert_eq!(fs.open_unnamed("d/named", A), Err(FsError::NotADirectory));
}

#[test]
fn symlink_readlink_metadata_and_quota() {
    let fs = fs_with(1 << 20, 64);
    fs.symlink_with("../target/file", "l", FsCreateAttrs::new(0o600, 5, 6)).unwrap();
    assert_eq!(fs.readlink("l").unwrap(), "../target/file");
    let meta = fs.metadata("l").unwrap();
    assert_eq!(meta.kind, FsNodeKind::Symlink);
    assert_eq!(meta.len, 14);
    assert_eq!((meta.mode, meta.uid, meta.gid), (0o777, 5, 6));
    assert_eq!(fs.used_bytes(), 14);
    assert_eq!(fs.symlink("x", "l"), Err(FsError::AlreadyExists));
    assert_eq!(fs.symlink("", "e"), Err(FsError::NotFound));
    assert_eq!(fs.symlink(&"t".repeat(4096), "big"), Err(FsError::NameTooLong));
    put(&fs, "f", b"");
    assert_eq!(fs.readlink("f"), Err(FsError::InvalidInput));
    assert_eq!(fs.readlink("missing"), Err(FsError::NotFound));
    // A dangling link is a link; walking through it is not a directory walk.
    assert_eq!(fs.metadata("l/x"), Err(FsError::NotADirectory));
    fs.unlink("l").unwrap();
    assert_eq!(fs.used_bytes(), 0);
}

/// `O_NOFOLLOW` resolution leaves the final link in place; the volume then
/// reports a symlink node, which vfsd's `open_posix_node` maps to `ELOOP`.
/// An open with `O_TRUNC` must not touch the link or what it names.
#[test]
fn open_of_a_symlink_reports_the_link_and_never_truncates_its_target() {
    let fs = fs();
    put(&fs, "target", b"keep");
    fs.symlink("target", "l").unwrap();
    let opts = FsOpenOptions { create: false, create_new: false, truncate: true, write: true, append: false };
    let meta = fs.open_prepare_with("l", opts, A).unwrap();
    assert_eq!(meta.kind, FsNodeKind::Symlink);
    let mut buf = [0u8; 4];
    assert_eq!(fs.read_at("target", 0, &mut buf), Ok(4));
    assert_eq!(&buf, b"keep");
    // O_CREAT|O_EXCL on the link name collides instead of following it.
    let excl = FsOpenOptions { create: true, create_new: true, truncate: false, write: false, append: false };
    assert_eq!(fs.open_prepare_with("l", excl, A), Err(FsError::AlreadyExists));
}

#[test]
fn symlink_loops_are_data_not_followed_by_volume() {
    let fs = fs();
    fs.symlink("b", "a").unwrap();
    fs.symlink("a", "b").unwrap();
    // The volume never chases links, so a cycle cannot hang it.
    assert_eq!(fs.readlink("a").unwrap(), "b");
    assert_eq!(fs.readlink("b").unwrap(), "a");
    assert_eq!(fs.metadata("a").unwrap().kind, FsNodeKind::Symlink);
    let mut buf = [0u8; 1];
    assert_eq!(fs.read_at("a", 0, &mut buf), Err(FsError::InvalidInput));
}

#[test]
fn socket_nodes_exist_with_mode_and_block_data_io() {
    let fs = fs();
    let created = fs.mknod_socket("sock", FsCreateAttrs::new(0o755, 1000, 1000)).unwrap();
    let meta = fs.metadata("sock").unwrap();
    assert_eq!(meta.node_id, created);
    assert_eq!(meta.kind, FsNodeKind::Socket);
    assert_eq!((meta.mode, meta.uid, meta.len), (0o755, 1000, 0));
    assert_eq!(fs.mknod_socket("sock", A), Err(FsError::AlreadyExists));
    assert_eq!(fs.mknod_socket("nodir/s", A), Err(FsError::NotFound));
    assert_eq!(fs.write_at("sock", 0, b"x"), Err(FsError::InvalidInput));
    assert_eq!(fs.truncate("sock", 0), Err(FsError::InvalidInput));
    // Re-binding requires unlink, exactly as AF_UNIX does.
    fs.unlink("sock").unwrap();
    let replacement = fs.mknod_socket("sock", A).unwrap();
    assert_ne!(created, replacement);
    assert_eq!(fs.metadata("sock").unwrap().node_id, replacement);
    // Opening for write is not offered by the node kind.
    let open = fs.open_prepare("sock", CREATE).unwrap();
    assert_eq!(open.kind, FsNodeKind::Socket);
}

#[test]
fn fifo_nodes_exist_with_mode_and_block_data_io() {
    let fs = fs();
    fs.mknod_fifo("pipe", FsCreateAttrs::new(0o600, 1000, 1000)).unwrap();
    let meta = fs.metadata("pipe").unwrap();
    assert_eq!(meta.kind, FsNodeKind::Fifo);
    assert_eq!((meta.mode, meta.uid, meta.len), (0o600, 1000, 0));
    assert_eq!(fs.mknod_fifo("pipe", A), Err(FsError::AlreadyExists));
    assert_eq!(fs.mknod_fifo("nodir/p", A), Err(FsError::NotFound));
    assert_eq!(fs.write_at("pipe", 0, b"x"), Err(FsError::InvalidInput));
    assert_eq!(fs.truncate("pipe", 0), Err(FsError::InvalidInput));
    let open = fs.open_prepare("pipe", CREATE).unwrap();
    assert_eq!(open.kind, FsNodeKind::Fifo);
}

#[test]
fn chmod_and_set_times_update_ctime() {
    let fs = fs();
    put(&fs, "a", b"x");
    let before = fs.metadata("a").unwrap();
    fs.chmod("a", 0o4755).unwrap();
    let after = fs.metadata("a").unwrap();
    assert_eq!(after.mode, 0o4755);
    assert!(after.ctime.secs > before.ctime.secs);
    assert_eq!(after.mtime, before.mtime);
    fs.chmod("a", 0o170000 | 0o644).unwrap();
    assert_eq!(fs.metadata("a").unwrap().mode, 0o644);
    let t = FsTimestamp { secs: 42, nanos: 7 };
    fs.set_times("a", Some(t), None, None).unwrap();
    let m = fs.metadata("a").unwrap();
    assert_eq!(m.atime, t);
    assert_eq!(m.mtime, before.mtime);
    fs.set_times("a", None, Some(t), None).unwrap();
    assert_eq!(fs.metadata("a").unwrap().mtime, t);
    assert_eq!(fs.chmod("zz", 0o600), Err(FsError::NotFound));
    // Node-addressed variants work on an unlinked file too.
    let node = fs.retain_node("a").unwrap();
    fs.unlink("a").unwrap();
    fs.chmod_node(node, 0o600).unwrap();
    fs.set_times_node(node, None, Some(FsTimestamp { secs: 9, nanos: 0 })).unwrap();
    let m = fs.metadata_node(node).unwrap();
    assert_eq!((m.mode, m.mtime.secs), (0o600, 9));
    fs.release_node(node);
}

#[test]
fn timestamps_preserve_nanoseconds_for_path_and_unlinked_node() {
    fn precise_clock() -> FsTimestamp {
        FsTimestamp { secs: 1_700_000_000, nanos: 123_456_789 }
    }
    let fs = TmpFs::new(TmpFsConfig {
        quota_bytes: 4096,
        max_inodes: 16,
        root_mode: 0o1777,
        root_uid: 0,
        root_gid: 0,
        clock: precise_clock,
    });
    let created = fs.open_prepare_with("a", CREATE, A).unwrap();
    assert_eq!(created.mtime, precise_clock());
    let atime = FsTimestamp { secs: -1, nanos: 999_999_999 };
    let mtime = FsTimestamp { secs: 42, nanos: 987_654_321 };
    fs.set_times("a", Some(atime), Some(mtime), None).unwrap();
    let meta = fs.metadata("a").unwrap();
    assert_eq!((meta.atime, meta.mtime, meta.ctime), (atime, mtime, precise_clock()));
    let node = fs.retain_node("a").unwrap();
    fs.unlink("a").unwrap();
    fs.set_times_node(node, Some(mtime), Some(atime)).unwrap();
    let meta = fs.metadata_node(node).unwrap();
    assert_eq!((meta.atime, meta.mtime, meta.ctime), (mtime, atime, precise_clock()));
    fs.release_node(node);
}

#[test]
fn directory_times_change_on_entry_mutation() {
    let fs = fs();
    fs.mkdir("d").unwrap();
    let t0 = fs.metadata("d").unwrap().mtime;
    put(&fs, "d/f", b"");
    let t1 = fs.metadata("d").unwrap().mtime;
    assert!(t1.secs > t0.secs);
    fs.unlink("d/f").unwrap();
    assert!(fs.metadata("d").unwrap().mtime.secs > t1.secs);
}

#[test]
fn open_directory_rules() {
    let fs = fs();
    fs.mkdir("d").unwrap();
    let ro = FsOpenOptions::default();
    assert_eq!(fs.open_prepare("d", ro).unwrap().kind, FsNodeKind::Directory);
    assert_eq!(fs.open_prepare("", ro).unwrap().kind, FsNodeKind::Directory);
    let wr = FsOpenOptions { write: true, ..ro };
    assert_eq!(fs.open_prepare("d", wr), Err(FsError::IsADirectory));
    assert_eq!(fs.read_at("d", 0, &mut [0u8; 1]), Err(FsError::IsADirectory));
    assert_eq!(fs.write_at("d", 0, b"x"), Err(FsError::IsADirectory));
    assert_eq!(fs.truncate("d", 0), Err(FsError::IsADirectory));
}

#[test]
fn canonical_key_and_flush() {
    let fs = fs();
    assert_eq!(fs.canonical_key("/a//b/").unwrap(), "a/b");
    assert!(!fs.is_immutable());
    assert_eq!(fs.flush(), Ok(()));
}

// ---- shared backing -------------------------------------------------

/// Stand-in for the memfd: `data` is the frame contents, `mapped_len` the
/// extent a kernel mapping pins (a shrink below it is refused like the
/// real memfd's), `closed` is set when the owning node drops it.
struct FakeInner {
    data: Vec<u8>,
    mapped_len: usize,
    closed: bool,
}
type Fake = alloc::sync::Arc<Mutex<FakeInner>>;
static FAKES: Mutex<Vec<(u64, Fake)>> = Mutex::new(Vec::new());
static NEXT_OBJECT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(100);

struct FakeFrames {
    object: u64,
    inner: Fake,
}
impl SharedFrames for FakeFrames {
    fn identity(&self) -> (u64, u64) {
        (7, self.object)
    }
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        let g = self.inner.lock();
        let start = (offset as usize).min(g.data.len());
        let n = out.len().min(g.data.len() - start);
        out[..n].copy_from_slice(&g.data[start..start + n]);
        Ok(n)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        let mut g = self.inner.lock();
        let end = offset as usize + data.len();
        if end > g.data.len() {
            g.data.resize(end, 0);
        }
        g.data[offset as usize..end].copy_from_slice(data);
        Ok(data.len())
    }
    fn set_len(&mut self, len: u64) -> Result<(), FsError> {
        let mut g = self.inner.lock();
        if (len as usize) < g.mapped_len {
            return Err(FsError::Busy);
        }
        g.data.resize(len as usize, 0);
        Ok(())
    }
}
impl Drop for FakeFrames {
    fn drop(&mut self) {
        self.inner.lock().closed = true;
    }
}
fn fake_factory(len: u64) -> Result<Box<dyn SharedFrames>, FsError> {
    let object = NEXT_OBJECT.fetch_add(1, Ordering::Relaxed);
    let inner: Fake = alloc::sync::Arc::new(Mutex::new(FakeInner {
        data: vec![0; len as usize],
        mapped_len: 0,
        closed: false,
    }));
    FAKES.lock().push((object, inner.clone()));
    Ok(Box::new(FakeFrames { object, inner }))
}
// Exercise the contract that a frame writer can make partial progress.
struct ShortWriteFrames(Box<dyn SharedFrames>);
impl SharedFrames for ShortWriteFrames {
    fn identity(&self) -> (u64, u64) { self.0.identity() }
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        self.0.read_at(offset, out)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        self.0.write_at(offset, &data[..data.len().min(2)])
    }
    fn set_len(&mut self, len: u64) -> Result<(), FsError> { self.0.set_len(len) }
}
fn short_frame_write_factory(len: u64) -> Result<Box<dyn SharedFrames>, FsError> {
    Ok(Box::new(ShortWriteFrames(fake_factory(len)?)))
}
fn fake(object: u64) -> Fake {
    FAKES.lock().iter().find(|(id, _)| *id == object).unwrap().1.clone()
}
fn shared_fs(quota: u64) -> TmpFs {
    fs_with(quota, 64).with_shared_frames(fake_factory)
}

#[test]
fn shared_backing_moves_chunks_and_keeps_every_byte_and_the_quota_exact() {
    let fs = shared_fs(64 * 4096);
    let node = put(&fs, "f", &[7u8; 5000]);
    assert_eq!(fs.used_bytes(), 2 * 4096);
    let backing = fs.shared_backing_node(node).unwrap();
    assert_eq!((backing.token, backing.len), (7, 5000));
    let frames = fake(backing.object);
    assert_eq!(frames.lock().data, vec![7u8; 5000]);
    assert_eq!(fs.used_bytes(), 2 * 4096, "dense charge equals the old chunk charge");
    assert_eq!(fs.metadata("f").unwrap().allocation_size, 2 * 4096);
    assert_eq!(fs.shared_backing_node(node).unwrap(), backing, "idempotent");
    assert_eq!(read_all(&fs, "f"), vec![7u8; 5000]);
}

#[test]
fn shared_short_frame_write_does_not_extend_past_landed_bytes() {
    let fs = fs_with(64 * 4096, 64).with_shared_frames(short_frame_write_factory);
    let node = put(&fs, "f", b"ab");
    fs.shared_backing_node(node).unwrap();
    let (written, len) = fs.write_node_at(node, 2, b"WXYZ").unwrap();
    assert_eq!((written, len), (2, 4));
    assert_eq!(fs.metadata_node(node).unwrap().len, 4);
}

#[test]
fn shared_backing_is_coherent_in_both_directions() {
    let fs = shared_fs(64 * 4096);
    let node = put(&fs, "f", b"abcdef");
    let backing = fs.shared_backing_node(node).unwrap();
    let frames = fake(backing.object);
    // A write through the filesystem lands in the frames a mapping reads.
    fs.write_node_at(node, 2, b"ZZ").unwrap();
    assert_eq!(&frames.lock().data[..], b"abZZef");
    // A store through a mapping is what pread sees, with no syscall.
    frames.lock().data[0] = b'M';
    assert_eq!(read_all(&fs, "f"), b"MbZZef");
    // Growth by write extends the frames and the file together.
    let (n, len) = fs.write_node_at(node, 6000, b"tail").unwrap();
    assert_eq!((n, len), (4, 6004));
    assert_eq!(frames.lock().data.len(), 6004);
    assert_eq!(fs.used_bytes(), 2 * 4096);
    let mut gap = [1u8; 8];
    assert_eq!(fs.read_node_at(node, 100, &mut gap).unwrap(), 8);
    assert_eq!(gap, [0u8; 8], "the hole between EOF and the write reads zeros");
}

#[test]
fn shared_backing_requires_a_frame_source_and_a_regular_file() {
    let plain = fs();
    let node = put(&plain, "f", b"x");
    assert_eq!(plain.shared_backing_node(node), Err(FsError::Unsupported));
    let fs = shared_fs(64 * 4096);
    fs.mkdir("d").unwrap();
    let dir = fs.metadata("d").unwrap().node_id;
    assert_eq!(fs.shared_backing_node(dir), Err(FsError::IsADirectory));
    assert_eq!(fs.shared_backing_node(9999), Err(FsError::NotFound));
}

#[test]
fn failed_upgrade_changes_nothing() {
    fn fail_factory(_: u64) -> Result<Box<dyn SharedFrames>, FsError> { Err(FsError::NoSpace) }
    let fs = fs_with(64 * 4096, 64).with_shared_frames(fail_factory);
    let node = put(&fs, "f", &[3u8; 9000]);
    let before = fs.used_bytes();
    let failed = fs.shared_backing_node(node);
    assert_eq!(failed, Err(FsError::NoSpace));
    assert_eq!(fs.used_bytes(), before);
    assert_eq!(read_all(&fs, "f"), vec![3u8; 9000]);
    assert_eq!(fs.shared_backing_node(node), Err(FsError::NoSpace));
}

#[test]
fn shared_file_is_dense_and_quota_bound() {
    let fs = shared_fs(4 * 4096);
    let node = put(&fs, "f", b"x");
    fs.shared_backing_node(node).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    // Sparse growth is charged page for page, up to the quota.
    assert_eq!(fs.truncate_node(node, 4 * 4096).unwrap(), 4 * 4096);
    assert_eq!(fs.used_bytes(), 4 * 4096);
    assert_eq!(fs.truncate_node(node, 4 * 4096 + 1), Err(FsError::NoSpace));
    assert_eq!(fs.metadata("f").unwrap().len, 4 * 4096, "refused growth changed nothing");
    // A write that only partly fits is short; one that cannot place a byte is ENOSPC.
    let (n, len) = fs.write_node_at(node, 4 * 4096 - 2, b"abcd").unwrap();
    assert_eq!((n, len), (2, 4 * 4096));
    assert_eq!(fs.write_node_at(node, 4 * 4096, b"z"), Err(FsError::NoSpace));
}

#[test]
fn shrinking_below_a_mapped_extent_is_busy_and_changes_nothing() {
    let fs = shared_fs(64 * 4096);
    let node = put(&fs, "f", &[9u8; 3 * 4096]);
    let backing = fs.shared_backing_node(node).unwrap();
    let frames = fake(backing.object);
    frames.lock().mapped_len = 2 * 4096;
    assert_eq!(fs.truncate_node(node, 4096), Err(FsError::Busy));
    assert_eq!(fs.metadata("f").unwrap().len, 3 * 4096);
    assert_eq!(fs.used_bytes(), 3 * 4096);
    assert_eq!(frames.lock().data.len(), 3 * 4096);
    // Shrinking to a size that keeps the mapped extent is allowed.
    assert_eq!(fs.truncate_node(node, 2 * 4096).unwrap(), 2 * 4096);
    assert_eq!(fs.used_bytes(), 2 * 4096);
    // Once unmapped the shrink completes and regrowth reads zeros.
    frames.lock().mapped_len = 0;
    fs.truncate_node(node, 10).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    fs.truncate_node(node, 100).unwrap();
    let mut out = [1u8; 100];
    assert_eq!(fs.read_node_at(node, 0, &mut out).unwrap(), 100);
    assert_eq!(&out[..10], &[9u8; 10]);
    assert_eq!(&out[10..], &[0u8; 90][..], "bytes past the old EOF are zero");
}

#[test]
fn shared_frames_live_until_the_last_pin_and_name_are_gone() {
    let fs = shared_fs(64 * 4096);
    let node = put(&fs, "f", &[1u8; 100]);
    fs.retain_node_id(node).unwrap();
    let backing = fs.shared_backing_node(node).unwrap();
    let frames = fake(backing.object);
    fs.unlink("f").unwrap();
    assert!(!frames.lock().closed, "an open description keeps the frames");
    assert_eq!(fs.used_bytes(), 4096);
    let mut out = [0u8; 100];
    assert_eq!(fs.read_node_at(node, 0, &mut out).unwrap(), 100);
    fs.release_node(node);
    assert!(frames.lock().closed, "the last release drops the frames");
    assert_eq!(fs.used_bytes(), 0);
    assert_eq!(fs.node_count(), 1);
}

#[test]
fn shared_fallocate_extends_but_refuses_unrepresentable_keep_size() {
    let fs = shared_fs(8 * 4096);
    let node = put(&fs, "f", b"x");
    fs.shared_backing_node(node).unwrap();
    assert_eq!(fs.fallocate_node(node, 0, 1, true).unwrap(), 1, "inside EOF: already allocated");
    assert_eq!(fs.fallocate_node(node, 0, 8192, true), Err(FsError::Unsupported));
    assert_eq!(fs.fallocate_node(node, 0, 8192, false).unwrap(), 8192);
    assert_eq!(fs.used_bytes(), 2 * 4096);
    assert_eq!(fs.fallocate_node(node, 0, 9 * 4096, false), Err(FsError::NoSpace));
}

#[test]
fn o_trunc_of_a_shared_file_releases_pages_when_unmapped() {
    let fs = shared_fs(64 * 4096);
    let node = put(&fs, "f", &[5u8; 3 * 4096]);
    fs.shared_backing_node(node).unwrap();
    let opts = FsOpenOptions { truncate: true, ..CREATE };
    assert_eq!(fs.open_prepare("f", opts).unwrap().len, 0);
    assert_eq!(fs.used_bytes(), 0);
}


#[test]
fn mixed_stress_never_leaks_quota_or_nodes() {
    let fs = fs_with(64 * 4096, 256);
    for round in 0..20u32 {
        for i in 0..8u32 {
            let name = alloc::format!("f{i}");
            let (written, _) = {
                fs.open_prepare(&name, CREATE).unwrap();
                fs.write_at(&name, u64::from(i) * 100, &vec![round as u8; 5000]).unwrap()
            };
            assert_eq!(written, 5000);
            if i % 2 == 0 {
                fs.rename(&name, &alloc::format!("g{i}"), true, false).unwrap();
            }
        }
        for i in 0..8u32 {
            let _ = fs.unlink(&alloc::format!("f{i}"));
            let _ = fs.unlink(&alloc::format!("g{i}"));
        }
    }
    assert_eq!(fs.used_bytes(), 0);
    assert_eq!(fs.node_count(), 1);
}

#[test]
fn shared_path_store_read_write_truncate_and_flush_are_coherent() {
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "fat_file", b"initial-data");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1u64, String::from("fat_file"));

    let backing = store
        .ensure_shared(key.clone(), "fat_file", &*vol, fake_factory, true, 1)
        .unwrap();
    assert_eq!(backing.len, 12);
    // Idempotent second call returns the same backing identity.
    assert_eq!(
        store
            .ensure_shared(key.clone(), "fat_file", &*vol, fake_factory, true, 1)
            .unwrap(),
        backing
    );

    let mut buf = [0u8; 32];
    assert_eq!(store.read_at(&key, 0, &mut buf), Some(Ok(12)));
    assert_eq!(&buf[..12], b"initial-data");

    // Write extends the shared backing without touching the volume yet.
    assert_eq!(store.write_at(&key, 8, b"BYTES!"), Some(Ok((6, 14))));
    assert_eq!(store.len_of(&key), Some(14));
    assert_eq!(read_all(&vol, "fat_file"), b"initial-data");

    // Flush by object id (msync path) persists the shared bytes to the volume.
    for target in store.matching_keys_by_object_id(backing.object) {
        store.flush_entry(&target, &*vol).unwrap();
    }
    assert_eq!(read_all(&vol, "fat_file"), b"initial-BYTES!");

    // Truncate shrink + flush_entry (fsync/close path) persists the shorter length.
    assert_eq!(store.truncate(&key, 7), Some(Ok(7)));
    store.flush_entry(&key, &*vol).unwrap();
    assert_eq!(read_all(&vol, "fat_file"), b"initial");

    // Truncate to zero + flush_entry.
    assert_eq!(store.truncate(&key, 0), Some(Ok(0)));
    store.flush_entry(&key, &*vol).unwrap();
    assert_eq!(read_all(&vol, "fat_file"), b"");
}

#[test]
fn shared_path_store_empty_write_does_not_extend_file_or_frames() {
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "file", b"hello");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("file"));
    let backing = store.ensure_shared(key.clone(), "file", &*vol, fake_factory, true, 1).unwrap();
    assert_eq!(store.write_at(&key, 8192, b""), Some(Ok((0, 5))));
    assert_eq!(store.write_at(&key, u64::MAX, b""), Some(Ok((0, 5))));
    assert_eq!(store.len_of(&key), Some(5));
    assert_eq!(fake(backing.object).lock().data, b"hello".to_vec());
    store.flush_entry(&key, &*vol).unwrap();
    assert_eq!(read_all(&vol, "file"), b"hello");
}

#[test]
fn shared_path_store_retries_short_frame_writes_before_publication() {
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "file", b"0123456789abcdef");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("file"));
    let backing = store.ensure_shared(key, "file", &*vol, short_frame_write_factory, true, 1).unwrap();
    assert_eq!(fake(backing.object).lock().data, b"0123456789abcdef".to_vec());
}

#[test]
fn shared_path_store_short_write_keeps_frames_as_long_as_the_file() {
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "file", b"hello");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("file"));
    let backing = store.ensure_shared(key.clone(), "file", &*vol, short_frame_write_factory, true, 1).unwrap();
    // The frame writer lands two bytes of the ten requested at EOF.
    assert_eq!(store.write_at(&key, 5, b"0123456789"), Some(Ok((2, 7))));
    assert_eq!(store.len_of(&key), Some(7));
    assert_eq!(fake(backing.object).lock().data.len(), 7);
}

#[test]
fn shared_path_store_flush_rejects_premature_frame_eof() {
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "file", b"durable-data");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("file"));
    let backing = store.ensure_shared(key.clone(), "file", &*vol, fake_factory, true, 1).unwrap();
    fake(backing.object).lock().data.clear();
    assert!(matches!(
        store.flush_entry(&key, &*vol),
        Err(FsError::Io(storage_core::StorageError::DeviceFault))
    ));
    assert_eq!(read_all(&vol, "file"), b"durable-data");
}

#[test]
fn shared_path_store_tracks_rename_remove_and_generation() {
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "old", b"hello");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let old_key = (1u64, String::from("old"));
    let new_key = (1u64, String::from("new"));

    store
        .ensure_shared(old_key.clone(), "old", &*vol, fake_factory, true, 1)
        .unwrap();
    vol.rename("old", "new", true, false).unwrap();
    store.rename(&old_key, new_key.clone(), String::from("new"));
    assert!(!store.contains(&old_key));
    assert!(store.contains(&new_key));

    store.write_at(&new_key, 5, b"-world").unwrap().unwrap();
    store.flush_entry(&new_key, &*vol).unwrap();
    assert_eq!(read_all(&vol, "new"), b"hello-world");

    // Generation bump invalidates stale entries.
    store.sync_generation(2);
    assert!(!store.contains(&new_key));
}

#[test]
fn shared_path_store_directory_rename_preserves_descendant_backing() {
    let vol = alloc::sync::Arc::new(fs());
    vol.mkdir("Old").unwrap();
    vol.mkdir("Old/sub").unwrap();
    vol.mkdir("Oldish").unwrap();
    put(&vol, "Old/sub/file", b"original");
    put(&vol, "Oldish/file", b"other");
    let mut store = SharedPathStore::new();
    let old = (1, String::from("old/sub/file"));
    let other = (1, String::from("oldish/file"));
    let backing = store.ensure_shared(old.clone(), "Old/sub/file", &*vol, fake_factory, true, 1).unwrap();
    store.ensure_shared(other.clone(), "Oldish/file", &*vol, fake_factory, true, 1).unwrap();
    store.write_at(&old, 0, b"changed!").unwrap().unwrap();
    vol.rename("Old", "New", true, false).unwrap();
    store.rename(&(1, String::from("old")), (1, String::from("new")), String::from("New"));
    let new = (1, String::from("new/sub/file"));
    assert!(!store.contains(&old));
    assert!(store.contains(&other));
    assert_eq!(store.ensure_shared(new.clone(), "New/sub/file", &*vol, fake_factory, true, 1).unwrap(), backing);
    for target in store.matching_keys_by_object_id(backing.object) {
        store.flush_entry(&target, &*vol).unwrap();
    }
    assert_eq!(read_all(&vol, "New/sub/file"), b"changed!");
    assert_eq!(read_all(&vol, "Oldish/file"), b"other");
}

#[test]
fn shared_path_store_rename_overwrites_destination_and_handles_same_key() {
    let vol = fs();
    put(&vol, "old", b"source");
    put(&vol, "new", b"target");
    let mut store = SharedPathStore::new();
    let old = (1, String::from("old"));
    let new = (1, String::from("new"));
    let source = store.ensure_shared(old.clone(), "old", &vol, fake_factory, true, 1).unwrap();
    store.ensure_shared(new.clone(), "new", &vol, fake_factory, true, 1).unwrap();
    vol.rename("old", "new", true, false).unwrap();
    store.rename(&old, new.clone(), String::from("new"));
    assert_eq!(store.ensure_shared(new.clone(), "new", &vol, fake_factory, true, 1).unwrap(), source);
    store.rename(&new, new.clone(), String::from("new"));
    assert_eq!(store.ensure_shared(new, "new", &vol, fake_factory, true, 1).unwrap(), source);
}

#[test]
fn directory_cookies_follow_names_without_renumbering_survivors() {
    let fs = fs();
    fs.mkdir("dir").unwrap();
    fs.mkdir("other").unwrap();
    put(&fs, "dir/z", b"1");
    let inode = put(&fs, "dir/a", b"2");
    fs.link_node(inode, "dir/hardlink").unwrap();
    let original = fs.read_dir("dir").unwrap();
    assert_eq!(original.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["z", "a", "hardlink"]);
    assert_ne!(original[1].cookie, original[2].cookie);
    assert_eq!(original[1].node_id, original[2].node_id);
    fs.unlink("dir/z").unwrap();
    fs.rename("dir/a", "dir/b", false, false).unwrap();
    fs.rename("dir/hardlink", "other/moved", false, false).unwrap();
    let resumed = fs.read_dir("dir").unwrap();
    assert_eq!(resumed[0].name, "b");
    assert_eq!(resumed[0].cookie, original[1].cookie);
    assert!(fs.read_dir("other").unwrap()[0].cookie > original[2].cookie);
}

#[test]
fn directory_path_follows_nested_renames_and_dies_with_rmdir() {
    let fs = fs();
    fs.mkdir("a").unwrap();
    fs.mkdir("a/b").unwrap();
    fs.mkdir("a/b/c").unwrap();
    let c = fs.retain_node("a/b/c").unwrap();
    let b = fs.retain_node("a/b").unwrap();
    assert_eq!(fs.directory_path_node(c).unwrap(), "a/b/c");
    assert_eq!(fs.directory_path_node(ROOT_NODE).unwrap(), "");
    // Renaming an ancestor and the directory itself both show in the path.
    fs.mkdir("t").unwrap();
    fs.rename("a/b", "t/bb", true, false).unwrap();
    assert_eq!(fs.directory_path_node(c).unwrap(), "t/bb/c");
    fs.rename("t/bb/c", "t/cc", true, false).unwrap();
    assert_eq!(fs.directory_path_node(c).unwrap(), "t/cc");
    // A file node has no directory path.
    let f = put(&fs, "t/f", b"x");
    assert_eq!(fs.directory_path_node(f), Err(FsError::NotADirectory));
    // A removed directory has none, even when its name is reused.
    fs.rmdir("t/cc").unwrap();
    fs.mkdir("t/cc").unwrap();
    assert_eq!(fs.directory_path_node(c), Err(FsError::NotFound));
    assert_eq!(fs.directory_path_node(b).unwrap(), "t/bb");
    fs.release_node(c);
    fs.release_node(b);
}

#[test]
fn create_flag_on_an_existing_directory_is_eisdir_even_read_only() {
    let fs = fs();
    fs.mkdir("d").unwrap();
    let ro_create = FsOpenOptions { create: true, ..FsOpenOptions::default() };
    assert_eq!(fs.open_prepare("d", ro_create), Err(FsError::IsADirectory));
    assert_eq!(fs.open_prepare("", ro_create), Err(FsError::IsADirectory));
    // Without O_CREAT a read-only directory open is still fine.
    assert!(fs.open_prepare("d", FsOpenOptions::default()).is_ok());
}

#[test]
fn truncate_to_chunk_boundary_frees_exactly_the_tail() {
    let fs = fs();
    put(&fs, "a", &[1u8; 3 * 4096]);
    assert_eq!(fs.used_bytes(), 3 * 4096);
    fs.truncate("a", 4096).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    fs.truncate("a", 4095).unwrap();
    assert_eq!(fs.used_bytes(), 4096);
    let data = read_all(&fs, "a");
    assert!(data.iter().all(|b| *b == 1));
    fs.truncate("a", 8192).unwrap();
    let data = read_all(&fs, "a");
    assert!(data[4095..].iter().all(|b| *b == 0), "regrowth reads zeros");
}

static FAIL_OBJECT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static FLAKY_TEST_LOCK: Mutex<()> = Mutex::new(());
struct FlakyFrames(Box<dyn SharedFrames>);
impl SharedFrames for FlakyFrames {
    fn identity(&self) -> (u64, u64) { self.0.identity() }
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        self.0.read_at(offset, out)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        if self.0.identity().1 == FAIL_OBJECT.load(Ordering::Relaxed) {
            return Err(FsError::Io(storage_core::StorageError::DeviceFault));
        }
        self.0.write_at(offset, data)
    }
    fn set_len(&mut self, len: u64) -> Result<(), FsError> { self.0.set_len(len) }
}
fn flaky_factory(len: u64) -> Result<Box<dyn SharedFrames>, FsError> {
    Ok(Box::new(FlakyFrames(fake_factory(len)?)))
}

#[test]
fn failed_shared_write_does_not_grow_the_file_or_leak_quota() {
    let _guard = FLAKY_TEST_LOCK.lock();
    let fs = fs_with(64 * 4096, 64).with_shared_frames(flaky_factory);
    let node = put(&fs, "f", b"abc");
    let backing = fs.shared_backing_node(node).unwrap();
    let frames = fake(backing.object);
    let used = fs.used_bytes();
    FAIL_OBJECT.store(backing.object, Ordering::Relaxed);
    let failed = fs.write_node_at(node, 3 * 4096, b"zz");
    FAIL_OBJECT.store(0, Ordering::Relaxed);
    assert!(matches!(failed, Err(FsError::Io(_))));
    assert_eq!(fs.metadata("f").unwrap().len, 3);
    assert_eq!(fs.used_bytes(), used);
    assert_eq!(frames.lock().data.len(), 3, "frame length tracks file length");
    assert_eq!(fs.write_node_at(node, 3, b"d").unwrap(), (1, 4));
}

#[test]
fn failed_shared_path_write_keeps_frame_and_file_length_equal() {
    let _guard = FLAKY_TEST_LOCK.lock();
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "file", b"hello");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("file"));
    let backing = store.ensure_shared(key.clone(), "file", &*vol, flaky_factory, true, 1).unwrap();
    FAIL_OBJECT.store(backing.object, Ordering::Relaxed);
    let failed = store.write_at(&key, 100, b"zz");
    FAIL_OBJECT.store(0, Ordering::Relaxed);
    assert!(matches!(failed, Some(Err(FsError::Io(_)))));
    assert_eq!(store.len_of(&key), Some(5));
    assert_eq!(fake(backing.object).lock().data.len(), 5);
}

#[test]
fn shared_path_flush_entry_persists_frames_dirtied_outside_the_store() {
    // MAP_SHARED stores hit the frames directly and never pass through
    // `write_at`, so close/fsync must write every page back, not only the
    // pages the store saw being written.
    let vol = alloc::sync::Arc::new(fs());
    let initial = alloc::vec![0xAA_u8; 3 * CHUNK];
    put(&vol, "paged", &initial);
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("paged"));
    let backing = store
        .ensure_shared(key.clone(), "paged", &*vol, fake_factory, true, 1)
        .unwrap();
    fake(backing.object).lock().data[CHUNK + 8] = 0x5C;
    store.flush_entry(&key, &*vol).unwrap();
    let mut got = [0u8; 1];
    vol.read_at("paged", (CHUNK + 8) as u64, &mut got).unwrap();
    assert_eq!(got[0], 0x5C);
}

#[test]
fn shared_path_readonly_entry_skips_flush_until_upgraded_writable() {
    let vol = alloc::sync::Arc::new(fs());
    let initial = alloc::vec![0x11_u8; 2 * CHUNK];
    put(&vol, "ro", &initial);
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("ro"));
    let backing = store
        .ensure_shared(key.clone(), "ro", &*vol, fake_factory, false, 1)
        .unwrap();
    // Simulate an external change to verify read-only flush is a no-op.
    fake(backing.object).lock().data[4] = 0x99;
    store.flush_entry(&key, &*vol).unwrap();
    let mut got = [0u8; 1];
    vol.read_at("ro", 4, &mut got).unwrap();
    assert_eq!(got[0], 0x11);

    // Upgrading to writable marks the entry dirty so subsequent flush persists it.
    let upgraded = store.get_shared(&key, true, 1).unwrap();
    assert_eq!(upgraded.object, backing.object);
    store.flush_entry(&key, &*vol).unwrap();
    vol.read_at("ro", 4, &mut got).unwrap();
    assert_eq!(got[0], 0x99);
}

#[test]
fn shared_path_publish_returns_existing_winner_and_unused_frames() {
    let vol = alloc::sync::Arc::new(fs());
    put(&vol, "race", b"hello");
    let mut store: SharedPathStore<(u64, String)> = SharedPathStore::new();
    let key = (1, String::from("race"));
    let winner = populate_shared_frames(5, fake_factory, |off, out| {
        vol.read_at("race", off, out)
    })
    .unwrap();
    let winner_id = winner.identity();
    let (first, unused_first) = store.publish_shared(key.clone(), "race", winner, 5, false, 1);
    assert!(unused_first.is_none());
    assert_eq!((first.token, first.object), winner_id);

    let loser = populate_shared_frames(5, fake_factory, |off, out| {
        vol.read_at("race", off, out)
    })
    .unwrap();
    let loser_id = loser.identity();
    let (second, unused_second) = store.publish_shared(key, "race", loser, 5, true, 1);
    assert_eq!((second.token, second.object), winner_id);
    assert_eq!(unused_second.unwrap().identity(), loser_id);
}
