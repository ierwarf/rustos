//! Namespace path normalization shared by every vfsd request handler.
//!
//! Kept in the library target so its tests execute: the `vfsd` binary has no
//! test harness. Normalization itself lives in `path_normalize`.

pub use crate::path_normalize::{check_path_capacity, normalize_absolute_path, SymlinkComponents};

/// Identity of a path, stable across ASCII case: the boot volume is FAT, whose
/// lookup is case-insensitive (`/BIN/Ls` and `/bin/ls` are one file), so the
/// inode and checkpoint content identity must not tell them apart. 8.3 short
/// aliases still hash as their own spelling; see the vfsd contract in
/// `docs/ai/abi/vfs-storage.md`.
pub fn path_inode(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(byte.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash.max(1)
}

/// Case-exact variant of `path_inode` for `CasePolicy::Exact` filesystems (e.g. ext4).
pub fn path_inode_exact(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash.max(1)
}

pub fn path_inode_for_policy(bytes: &[u8], case_policy: storage_core::fs::CasePolicy) -> u64 {
    match case_policy {
        storage_core::fs::CasePolicy::Exact => path_inode_exact(bytes),
        storage_core::fs::CasePolicy::AsciiInsensitive
        | storage_core::fs::CasePolicy::UnicodePreservingInsensitive => path_inode(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_spellings_of_one_fat_path_share_inode() {
        assert_eq!(path_inode(b"/BIN/Ls"), path_inode(b"/bin/ls"));
        assert_ne!(path_inode(b"/bin/ls"), path_inode(b"/bin/lt"));
        assert_ne!(path_inode(b""), 0);
    }

    #[test]
    fn path_inode_for_policy_separates_case_for_exact_mounts() {
        use storage_core::fs::CasePolicy;
        assert_eq!(
            path_inode_for_policy(b"/partitions/C/Foo", CasePolicy::AsciiInsensitive),
            path_inode_for_policy(b"/partitions/C/foo", CasePolicy::AsciiInsensitive),
        );
        assert_ne!(
            path_inode_for_policy(b"/partitions/C/Foo", CasePolicy::Exact),
            path_inode_for_policy(b"/partitions/C/foo", CasePolicy::Exact),
        );
    }
}

/// Metadata in these namespaces comes from the live service or pseudo-files,
/// not the root FAT. A longest-prefix memory mount remains on its own legacy
/// path. Match components, not substrings (e.g. /system is a real name).
pub fn path_has_virtual_metadata(path: &str) -> bool {
    ["/proc", "/sys", "/dev", "/run"].iter().any(|root| {
        path.strip_prefix(root).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

#[cfg(test)]
mod virtual_metadata_tests {
    use super::path_has_virtual_metadata;

    #[test]
    fn synthetic_metadata_requires_a_component_boundary() {
        for path in ["/proc", "/proc/self", "/sys/dev", "/dev/shm", "/run/user/1000"] {
            assert!(path_has_virtual_metadata(path), "{path}");
        }
        for path in ["/system", "/device", "/runway", "/lib/libc.so.6", "/partitions/C/apps"] {
            assert!(!path_has_virtual_metadata(path), "{path}");
        }
    }
}
