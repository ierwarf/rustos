//! Virtual `/` root directory and mount `statfs` metadata in Ring 0.
//!
//! `/proc` and `/sys` namespace policy, directory trees, and ASCII formatting
//! belong to Ring 3 `vfsd` (`services/vfsd/src/proc_fs.rs`, `proc_snapshot.rs`,
//! and `sys_render.rs`), fed by `SYS_RUSTOS_PROC_FACTS_BROKER`.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::early_image;
use super::types::{
    path_inode, VfsDirEntry, VfsMeta, VfsNodeKind, VfsStatFs, VfsTimestamp, MOUNT_PROC,
    MOUNT_ROOT, MOUNT_SYS, NAME_MAX_BYTES, PROC_SUPER_MAGIC, RAMFS_MAGIC, SYSFS_MAGIC,
};

pub fn root_meta() -> VfsMeta {
    let now = VfsTimestamp::now();
    VfsMeta {
        ino: path_inode(MOUNT_ROOT, "/"),
        kind: VfsNodeKind::Directory,
        mode: 0o755,
        nlink: 8,
        uid: 0,
        gid: 0,
        size: 0,
        blksize: 4096,
        blocks: 0,
        rdev: 0,
        atime: now,
        mtime: now,
        ctime: now,
        dev_major: 0,
        dev_minor: MOUNT_ROOT as u32,
    }
}

static ROOT_DIR_ENTRIES_CACHE: spin::Once<Vec<VfsDirEntry>> = spin::Once::new();

pub fn with_root_dir_entries<R>(f: impl FnOnce(&[VfsDirEntry]) -> R) -> R {
    let cached = ROOT_DIR_ENTRIES_CACHE.call_once(|| {
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        if let Ok(Some(img_entries)) = early_image::dir_entries("/") {
            for e in img_entries {
                if seen.insert(e.name.clone()) {
                    entries.push(e);
                }
            }
        }
        for name in ["dev", "partitions", "proc", "run", "sys", "tmp"] {
            if seen.insert(String::from(name)) {
                entries.push(VfsDirEntry {
                    name: String::from(name),
                    ino: path_inode(MOUNT_ROOT, &format!("/{name}")),
                    kind: VfsNodeKind::Directory,
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries
    });
    f(cached.as_slice())
}

pub fn statfs_for_mount(mount_id: u64) -> VfsStatFs {
    let f_type = match mount_id {
        MOUNT_PROC => PROC_SUPER_MAGIC,
        MOUNT_SYS => SYSFS_MAGIC,
        MOUNT_ROOT => RAMFS_MAGIC,
        _ => super::types::TMPFS_MAGIC,
    };
    VfsStatFs {
        f_type,
        f_bsize: 4096,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_namelen: NAME_MAX_BYTES as i64,
        f_frsize: 4096,
        f_flags: 0,
    }
}
