//! Unit tests for `kernel_vfs` path routing, single-owner `/dev/shm`
//! resolution, and tmpfs `getdents64` cookie/cursor contracts.
//!
//! - **Owner:** Test-only module verifying `route` and `description` behavior.
//! - **Boundary:** Exercises internal `kernel_vfs` helpers without Ring 3 syscalls.
//! - **Lifecycle:** Creates leaked per-test `TmpFs` instances or cleans up
//!   symlinks via `Drop` guard on the shared `dev_shm` test mount.
//! - **Concurrency:** Single-test local instances; symlink test uses unique
//!   `__route_test_*` names with deterministic cleanup.
//! - **Failure:** Asserts exact Linux errnos and route variants; panics only on
//!   test assertion failure.
//! - **Forbidden:** Compiled only under `#[cfg(test)]`; never linked into prod.
//! - **Evidence:** These tests directly cover `kernel_vfs` routing and cursor
//!   invariants.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use kernel_ps::api::RemoteVfsHandleKind;

use super::super::LINUX_EINVAL;
use super::description::{KernelVfsBacking, KernelVfsDescription};
use super::route::{
    is_remote_namespace_path, is_tmp_mount_ancestor, is_tmp_mount_point, match_tmp_mount, mounts,
    resolve_route_with_base, PathRoute, TmpMountKind,
};
use super::tmpfs::{TmpFs, TmpOpenTarget, TMP_MAX_INODES, TMP_QUOTA_BYTES};
use super::types::{VfsIdentity, MOUNT_TMP};

fn temp_dir_desc() -> (&'static TmpFs, KernelVfsDescription) {
    let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(TmpFs::new(
        MOUNT_TMP, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o777,
    )));
    let ino = fs.root_ino();
    assert!(fs.pin(ino));
    let desc = KernelVfsDescription::new(
        MOUNT_TMP,
        ino,
        RemoteVfsHandleKind::Directory,
        String::from("/tmp"),
        0,
        true,
        KernelVfsBacking::TmpDir { fs, ino },
        0,
    );
    (fs, desc)
}

fn dirents(mut buf: &[u8]) -> Vec<(u64, u64, &str)> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let ino = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let off = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let n = u16::from_le_bytes(buf[16..18].try_into().unwrap()) as usize;
        let name = &buf[19..n];
        let end = name.iter().position(|&b| b == 0).unwrap();
        assert!(name[end..].iter().all(|&b| b == 0));
        out.push((ino, off, core::str::from_utf8(&name[..end]).unwrap()));
        buf = &buf[n..];
    }
    out
}

#[test]
fn tmpfs_getdents_16k_lists_256_entries_then_eof() {
    let (fs, desc) = temp_dir_desc();
    for i in 0..256 {
        let name = alloc::format!("entry-{i:03}.bench");
        fs.create_regular(fs.root_ino(), &name, 0o600, &VfsIdentity::root(), true).unwrap();
    }
    let mut stage = alloc::vec![0xaa; 16 * 1024];
    let n = desc.getdents64_into(&mut stage).unwrap();
    assert!(n > 4096);
    let entries = dirents(&stage[..n]);
    assert_eq!(entries.len(), 258);
    assert_eq!((entries[0].2, entries[1].2), (".", ".."));
    for (i, &(_, cookie, name)) in entries[2..].iter().enumerate() {
        assert_eq!(name, alloc::format!("entry-{i:03}.bench"));
        assert_eq!(cookie, (i + 3) as u64);
    }
    assert_eq!(desc.getdents64_into(&mut stage), Ok(0));
    assert_eq!(desc.lseek(0, 0), Ok(0));
    assert_eq!(desc.getdents64_into(&mut stage), Ok(n));
}

#[test]
fn tmpfs_getdents_cookie_survives_delete_and_distinguishes_hardlinks() {
    let (fs, desc) = temp_dir_desc();
    let root = fs.root_ino();
    let who = VfsIdentity::root();
    let TmpOpenTarget::Ino { ino, .. } = fs.create_regular(root, "first", 0o600, &who, true).unwrap() else {
        panic!("regular file is not a symlink");
    };
    fs.link(ino, root, "other", &who).unwrap();
    fs.create_regular(root, "last", 0o600, &who, true).unwrap();
    let mut first_batch = [0; 80];
    assert_eq!(desc.getdents64_into(&mut first_batch), Ok(80));
    let first = dirents(&first_batch);
    assert_eq!(first[2], (ino, 3, "first"));
    fs.unlink(root, "first", &who).unwrap();
    assert_eq!(desc.lseek(first[2].1 as i64, 0), Ok(3));
    let second = desc.getdents64(128).unwrap();
    let entries = dirents(&second);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], (ino, 4, "other"));
    assert_eq!(entries[1].2, "last");
}

#[test]
fn tmpfs_getdents_copy_failure_does_not_advance_shared_cursor() {
    let (fs, desc) = temp_dir_desc();
    fs.create_regular(fs.root_ino(), "entry", 0o600, &VfsIdentity::root(), true).unwrap();
    let mut stage = [0; 24];
    let fail = super::super::LINUX_EFAULT;
    assert_eq!(desc.tmpfs_getdents64_with(&mut stage, |_| Err(fail)), Err(fail));
    assert_eq!(desc.cursor(), 0);
    assert_eq!(desc.getdents64_into(&mut stage), Ok(24));
    assert_eq!(dirents(&stage)[0].2, ".");
    assert_eq!(desc.cursor(), 1);
    assert_eq!(desc.getdents64_into(&mut stage[..23]), Err(LINUX_EINVAL));
    assert_eq!(desc.cursor(), 1);
}

#[test]
fn vfsd_roots_exclude_kernel_mounts_and_nodes_below_them() {
    for local in ["/tmp", "/tmp/a", "/run/user", "/dev/shm", "/dev/shm/x", "/etc"] {
        assert!(!is_remote_namespace_path(local), "{local} is kernel-held");
    }
    for remote in [
        "/partitions",
        "/partitions/C",
        "/partitions/C/x",
        "/dev",
        "/dev/null",
        "/dev/zero",
        "/dev/full",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
        "/dev/null/x",
        "/dev/dri/renderD128",
        "/proc",
        "/proc/1",
        "/proc/cpuinfo",
        "/sys",
        "/sys/devices",
        "/sys/dev/char/1:3",
        "/sys/bus/pci",
        "/sys/bus",
    ] {
        assert!(is_remote_namespace_path(remote), "{remote} belongs to vfsd");
    }
}

#[test]
fn a_shared_textual_prefix_is_not_below_the_root() {
    for sibling in ["/tmpfoo", "/devx", "/dev/shmx", "/partitionsx", "/procx", "/sysx"] {
        assert!(match_tmp_mount(sibling).is_none(), "{sibling}");
    }
    for sibling in ["/devx", "/partitionsx", "/procx", "/sysx"] {
        assert!(!is_remote_namespace_path(sibling), "{sibling}");
    }
    assert!(is_remote_namespace_path("/dev/shmx"));
    assert!(is_tmp_mount_ancestor("/dev"));
    assert!(!is_tmp_mount_ancestor("/dev/shm"));
    assert!(!is_tmp_mount_ancestor("/devx"));
    assert!(!is_tmp_mount_ancestor("/sys"));
    assert_eq!(match_tmp_mount("/dev/shm/a/b").map(|(_, rest)| rest), Some("a/b"));
    assert_eq!(match_tmp_mount("/run").map(|(_, rest)| rest), Some(""));
    assert!(is_tmp_mount_point("/dev/shm") && !is_tmp_mount_point("/dev/shm/x"));
}

#[test]
fn dev_shm_has_single_kernel_owner_across_absolute_and_relative_routes() {
    let abs = resolve_route_with_base(None, "/dev/shm/foo", true, Some(1)).unwrap();
    let rel_shm =
        resolve_route_with_base(Some("/dev/shm"), "foo", true, Some(1)).unwrap();
    let rel_dev =
        resolve_route_with_base(Some("/dev"), "shm/foo", true, Some(1)).unwrap();
    let rel_root =
        resolve_route_with_base(Some("/"), "dev/shm/foo", true, Some(1)).unwrap();
    for route in [abs, rel_shm, rel_dev, rel_root] {
        match route {
            PathRoute::Local { canonical, trailing_slash } => {
                assert_eq!(canonical, "/dev/shm/foo");
                assert!(!trailing_slash);
                assert_eq!(
                    match_tmp_mount(&canonical),
                    Some((TmpMountKind::DevShm, "foo"))
                );
            }
            PathRoute::Remote { canonical } => {
                panic!("/dev/shm/foo unexpectedly routed to vfsd as {canonical}");
            }
        }
    }

    // `/dev/shm` itself is consistent across all forms.
    for (base, raw, want_slash) in [
        (None, "/dev/shm", false),
        (None, "/dev/shm/", true),
        (None, "/dev/shm/.", true),
        (None, "/dev//shm", false),
        (Some("/dev"), "shm", false),
        (Some("/dev/shm"), ".", true),
        (Some("/dev/shm"), "sub/..", true),
    ] {
        match resolve_route_with_base(base, raw, true, Some(1)).unwrap() {
            PathRoute::Local { canonical, trailing_slash } => {
                assert_eq!(canonical, "/dev/shm", "base={base:?} raw={raw}");
                assert_eq!(trailing_slash, want_slash, "base={base:?} raw={raw}");
                assert_eq!(match_tmp_mount(&canonical), Some((TmpMountKind::DevShm, "")));
            }
            PathRoute::Remote { canonical } => {
                panic!("base={base:?} raw={raw} unexpectedly routed remote as {canonical}");
            }
        }
    }
}

#[test]
fn dev_shm_parent_traversal_and_non_shm_dev_nodes_route_to_vfsd() {
    for (base, raw, expected) in [
        (None, "/dev", "/dev"),
        (None, "/dev/", "/dev"),
        (None, "/dev/shm/..", "/dev"),
        (Some("/dev/shm"), "..", "/dev"),
        (None, "/dev/shm/../null", "/dev/null"),
        (Some("/dev/shm"), "../null", "/dev/null"),
        (Some("/dev"), "null", "/dev/null"),
        (None, "/dev/null", "/dev/null"),
        (None, "/dev/urandom", "/dev/urandom"),
        (None, "/dev/zero", "/dev/zero"),
        (None, "/dev/full", "/dev/full"),
        (None, "/dev/random", "/dev/random"),
        (None, "/dev/dri/renderD128", "/dev/dri/renderD128"),
        (None, "/dev/shm/../dri/renderD128", "/dev/dri/renderD128"),
        (Some("/dev/shm/sub"), "../../dri/renderD128", "/dev/dri/renderD128"),
        (None, "/dev/tty", "/dev/tty"),
        (None, "/dev/shmx", "/dev/shmx"),
        (None, "/dev/shm/../shmx", "/dev/shmx"),
        (None, "/dev/null/child", "/dev/null/child"),
    ] {
        match resolve_route_with_base(base, raw, true, Some(1)).unwrap() {
            PathRoute::Remote { canonical } => {
                assert_eq!(canonical, expected, "base={base:?} raw={raw}");
                assert!(is_remote_namespace_path(&canonical));
            }
            PathRoute::Local { canonical, .. } => {
                panic!("base={base:?} raw={raw} unexpectedly routed local as {canonical}");
            }
        }
    }
}

#[test]
fn dotdot_escaping_remote_subtree_reenters_single_kernel_owner() {
    for (base, raw, expected_canonical, expected_slash) in [
        (None, "/dev/dri/../shm/foo", "/dev/shm/foo", false),
        (Some("/dev/dri"), "../shm/foo", "/dev/shm/foo", false),
        (None, "/dev/dri/../shm/foo/", "/dev/shm/foo", true),
        (None, "/partitions/C/../../dev/shm/foo", "/dev/shm/foo", false),
        (None, "/partitions/C/../../tmp/bar", "/tmp/bar", false),
        (None, "/dev/./shm/../shm/./foo", "/dev/shm/foo", false),
        (None, "/dev/shm/../..", "/", true),
        (Some("/dev/shm"), "../..", "/", true),
    ] {
        match resolve_route_with_base(base, raw, true, Some(1)).unwrap() {
            PathRoute::Local { canonical, trailing_slash } => {
                assert_eq!(canonical, expected_canonical, "base={base:?} raw={raw}");
                assert_eq!(trailing_slash, expected_slash, "base={base:?} raw={raw}");
            }
            PathRoute::Remote { canonical } => {
                panic!("base={base:?} raw={raw} escaped to remote {canonical}");
            }
        }
    }
}

#[test]
fn dev_shm_symlinks_route_to_their_target_owner() {
    let shm = &mounts().dev_shm;
    let root = shm.root_ino();
    let who = VfsIdentity::root();
    let links = [
        ("__route_test_null_abs", "/dev/null"),
        ("__route_test_null_rel", "../null"),
        ("__route_test_dri", "/dev/dri/renderD128"),
        ("__route_test_fat", "/partitions/C/data"),
        ("__route_test_shm_local", "/dev/shm/target"),
        ("__route_test_shm_rel", "../shm/target"),
        ("__route_test_escape", "/dev/dri/../shm/target"),
    ];
    for (name, target) in links {
        let _ = shm.unlink(root, name, &who);
        shm.symlink(root, name, target, &who).unwrap();
    }
    struct Cleanup<'a> {
        shm: &'a TmpFs,
        root: u64,
        names: [&'static str; 7],
    }
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            let who = VfsIdentity::root();
            for name in self.names {
                let _ = self.shm.unlink(self.root, name, &who);
            }
        }
    }
    let _cleanup = Cleanup {
        shm,
        root,
        names: links.map(|(n, _)| n),
    };

    for (name, expected) in [
        ("__route_test_null_abs", "/dev/null"),
        ("__route_test_null_rel", "/dev/null"),
        ("__route_test_dri", "/dev/dri/renderD128"),
        ("__route_test_fat", "/partitions/C/data"),
    ] {
        let abs = format!("/dev/shm/{name}");
        match resolve_route_with_base(None, &abs, true, Some(1)).unwrap() {
            PathRoute::Remote { canonical } => assert_eq!(canonical, expected, "{name}"),
            PathRoute::Local { canonical, .. } => {
                panic!("{name} followed unexpectedly to local {canonical}");
            }
        }
        // With follow_last=false the symlink itself stays in kernel_vfs.
        match resolve_route_with_base(None, &abs, false, Some(1)).unwrap() {
            PathRoute::Local { canonical, .. } => assert_eq!(canonical, abs),
            PathRoute::Remote { canonical } => {
                panic!("{name} nofollow unexpectedly routed remote {canonical}");
            }
        }
    }

    for name in [
        "__route_test_shm_local",
        "__route_test_shm_rel",
        "__route_test_escape",
    ] {
        let abs = format!("/dev/shm/{name}");
        match resolve_route_with_base(None, &abs, true, Some(1)).unwrap() {
            PathRoute::Local { canonical, .. } => {
                assert_eq!(canonical, "/dev/shm/target", "{name}");
            }
            PathRoute::Remote { canonical } => {
                panic!("{name} unexpectedly routed remote {canonical}");
            }
        }
    }
}

#[test]
fn tmpfs_file_read_write_append_and_seek_preserve_cursor_without_spinlock() {
    let fs = alloc::boxed::Box::leak(alloc::boxed::Box::new(TmpFs::new(
        MOUNT_TMP, "/tmp", TMP_QUOTA_BYTES, TMP_MAX_INODES, 0o777,
    )));
    let root = fs.root_ino();
    let who = VfsIdentity::root();
    let TmpOpenTarget::Ino { ino, .. } = fs
        .create_regular(root, "cursor.bin", 0o600, &who, true)
        .unwrap()
    else {
        panic!("regular file is not a symlink");
    };
    assert!(fs.pin(ino));
    let desc = KernelVfsDescription::new(
        MOUNT_TMP,
        ino,
        RemoteVfsHandleKind::File,
        String::from("/tmp/cursor.bin"),
        0,
        false,
        KernelVfsBacking::TmpFile { fs, ino },
        0,
    );
    assert_eq!(desc.write(b"hello"), Ok(5));
    assert_eq!(desc.cursor(), 5);
    assert_eq!(desc.lseek(0, 0), Ok(0));
    let mut buf = [0u8; 8];
    assert_eq!(desc.read(&mut buf), Ok(5));
    assert_eq!(&buf[..5], b"hello");
    assert_eq!(desc.cursor(), 5);
    assert_eq!(desc.lseek(0, 0), Ok(0));
    desc.set_status_flags(super::super::linux_abi::O_APPEND as u32);
    assert_eq!(desc.write(b"!"), Ok(1));
    assert_eq!(desc.cursor(), 6);
    assert_eq!(desc.lseek(0, 0), Ok(0));
    assert_eq!(desc.read(&mut buf), Ok(6));
    assert_eq!(&buf[..6], b"hello!");
    assert_eq!(nucleus_core::util::lockdep::held_spin_lock_depth(), 0);
}
