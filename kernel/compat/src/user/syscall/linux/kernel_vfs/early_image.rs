//! Read-only immutable catalog view over `early_system_image` backed directly
//! by `kernel-io-manager`'s canonical `EarlySystemCatalog`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_io_manager::api::{block as block_api, BootstrapImageError, EarlySystemCatalog};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::types::{
    path_inode, VfsDirEntry, VfsMeta, VfsNodeKind, VfsTimestamp, MOUNT_ROOT,
};
use super::super::{LINUX_EIO, LINUX_ENOENT};

#[derive(Clone)]
struct DirIndex {
    image_ptr: usize,
    catalog: Arc<EarlySystemCatalog>,
    dirs: BTreeMap<String, Vec<VfsDirEntry>>,
    boot_ts: VfsTimestamp,
}

static EARLY_TREE_CACHE: TrackedSpinLock<Option<Arc<DirIndex>>, { LockClass::CompatKernelVfsEarlyImage as u8 }> =
    TrackedSpinLock::new(None);

fn map_boot_err(err: BootstrapImageError) -> i64 {
    match err {
        BootstrapImageError::NotFound | BootstrapImageError::Unavailable => LINUX_ENOENT,
        BootstrapImageError::Invalid => LINUX_EIO,
    }
}

fn dir_entry_mode() -> u32 {
    0o555
}

fn file_entry_mode(rel_path: &str) -> u32 {
    if rel_path.starts_with("bin/")
        || rel_path.starts_with("usr/bin/")
        || rel_path.starts_with("services/")
        || rel_path.starts_with("apps/")
        || rel_path.ends_with(".elf")
        || rel_path.ends_with(".so")
        || rel_path.contains(".so.")
    {
        0o555
    } else {
        0o444
    }
}

fn build_dir_index(catalog: Arc<EarlySystemCatalog>) -> Arc<DirIndex> {
    let image_ptr = Arc::as_ptr(&catalog) as usize;
    let mut dir_sets: BTreeMap<String, BTreeSet<(String, bool, u64)>> = BTreeMap::new();
    dir_sets.entry(String::from("/")).or_default();

    for index in 0..catalog.entry_count() {
        let Some((rel_path, _len, _sha)) = catalog.entry(index) else {
            continue;
        };
        let mut parent = String::from("/");
        let segments: Vec<&str> = rel_path.split('/').filter(|s| !s.is_empty()).collect();
        for (idx, seg) in segments.iter().enumerate() {
            let is_dir = idx + 1 < segments.len();
            let child_abs = if parent == "/" {
                alloc::format!("/{seg}")
            } else {
                alloc::format!("{parent}/{seg}")
            };
            let ino = path_inode(MOUNT_ROOT, &child_abs);
            dir_sets
                .entry(parent.clone())
                .or_default()
                .insert((String::from(*seg), is_dir, ino));
            if is_dir {
                dir_sets.entry(child_abs.clone()).or_default();
                parent = child_abs;
            }
        }
    }

    let mut dirs = BTreeMap::new();
    for (dir_path, children) in dir_sets {
        let entries = children
            .into_iter()
            .map(|(name, is_dir, ino)| VfsDirEntry {
                name,
                ino,
                kind: if is_dir {
                    VfsNodeKind::Directory
                } else {
                    VfsNodeKind::Regular
                },
            })
            .collect();
        dirs.insert(dir_path, entries);
    }

    Arc::new(DirIndex {
        image_ptr,
        catalog,
        dirs,
        boot_ts: VfsTimestamp::now(),
    })
}

fn cached_tree() -> Result<Option<Arc<DirIndex>>, i64> {
    let Some(catalog) = block_api::early_system_catalog().map_err(map_boot_err)? else {
        return Ok(None);
    };
    let ptr = Arc::as_ptr(&catalog) as usize;
    if let Some(existing) = EARLY_TREE_CACHE.lock().as_ref()
        && existing.image_ptr == ptr
    {
        return Ok(Some(Arc::clone(existing)));
    }
    let tree = build_dir_index(catalog);
    let previous = EARLY_TREE_CACHE.lock().replace(Arc::clone(&tree));
    drop(previous);
    Ok(Some(tree))
}

pub fn lookup_file_index(abs_path: &str) -> Result<Option<(usize, u64, [u8; 32], VfsTimestamp)>, i64> {
    let Some(rel) = abs_path.strip_prefix('/') else {
        return Ok(None);
    };
    if rel.is_empty() {
        return Ok(None);
    }
    let Some(tree) = cached_tree()? else {
        return Ok(None);
    };
    let Some(idx) = tree.catalog.find_index(rel) else {
        return Ok(None);
    };
    let (_, len, sha) = tree.catalog.entry(idx).ok_or(LINUX_ENOENT)?;
    Ok(Some((idx, len, sha, tree.boot_ts)))
}

pub fn has_dir(abs_path: &str) -> Result<bool, i64> {
    let Some(tree) = cached_tree()? else {
        return Ok(false);
    };
    Ok(tree.dirs.contains_key(abs_path))
}

pub fn dir_entries(abs_path: &str) -> Result<Option<Vec<VfsDirEntry>>, i64> {
    with_dir_entries(abs_path, |entries| entries.map(|s| s.to_vec()))
}

pub fn with_dir_entries<R>(
    abs_path: &str,
    f: impl FnOnce(Option<&[VfsDirEntry]>) -> R,
) -> Result<R, i64> {
    let Some(tree) = cached_tree()? else {
        return Ok(f(None));
    };
    Ok(f(tree.dirs.get(abs_path).map(Vec::as_slice)))
}

pub fn stat_path(abs_path: &str) -> Result<Option<VfsMeta>, i64> {
    let Some(tree) = cached_tree()? else {
        return Ok(None);
    };
    let rel = abs_path.strip_prefix('/').unwrap_or(abs_path);
    if !rel.is_empty()
        && let Some(idx) = tree.catalog.find_index(rel)
    {
        let (_, len, _) = tree.catalog.entry(idx).ok_or(LINUX_ENOENT)?;
        let ts = tree.boot_ts;
        let blocks = len.div_ceil(512).min(i64::MAX as u64) as i64;
        return Ok(Some(VfsMeta {
            ino: path_inode(MOUNT_ROOT, abs_path),
            kind: VfsNodeKind::Regular,
            mode: file_entry_mode(rel),
            nlink: 1,
            uid: 0,
            gid: 0,
            size: len,
            blksize: 4096,
            blocks,
            rdev: 0,
            atime: ts,
            mtime: ts,
            ctime: ts,
            dev_major: 0,
            dev_minor: MOUNT_ROOT as u32,
        }));
    }
    if let Some(children) = tree.dirs.get(abs_path) {
        let ts = tree.boot_ts;
        return Ok(Some(VfsMeta {
            ino: path_inode(MOUNT_ROOT, abs_path),
            kind: VfsNodeKind::Directory,
            mode: dir_entry_mode(),
            nlink: 2 + children
                .iter()
                .filter(|c| c.kind == VfsNodeKind::Directory)
                .count() as u64,
            uid: 0,
            gid: 0,
            size: 0,
            blksize: 4096,
            blocks: 0,
            rdev: 0,
            atime: ts,
            mtime: ts,
            ctime: ts,
            dev_major: 0,
            dev_minor: MOUNT_ROOT as u32,
        }));
    }
    Ok(None)
}

pub fn read_verified_slice(abs_path: &str) -> Result<Option<&'static [u8]>, i64> {
    let Some(rel) = abs_path.strip_prefix('/') else {
        return Ok(None);
    };
    if rel.is_empty() {
        return Ok(None);
    }
    let Some(tree) = cached_tree()? else {
        return Ok(None);
    };
    let Some(idx) = tree.catalog.find_index(rel) else {
        return Ok(None);
    };
    let bytes = tree.catalog.verified_payload(idx).map_err(map_boot_err)?;
    Ok(Some(bytes))
}
