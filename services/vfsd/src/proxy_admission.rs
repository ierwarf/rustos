//! Cross-process proxy shape, shared-backing admission, and early-system identity rules.

use crate::{EINVAL, EROFS};

/// boot, so its epoch and mount generation are constants; the object is the
/// first 8 bytes of SHA-256 over the exact image-relative path (never zero),
/// which keeps two paths from aliasing. Content is still bound separately: the
/// pager hashes every byte against its authenticated manifest before sealing.
pub fn early_system_identity(
    path: &str,
    len: u64,
) -> rustos_user_abi::syscall::VfsFileIdentityWire {
    use sha2::{Digest, Sha256};
    let relative = path.strip_prefix('/').unwrap_or(path);
    let digest = Sha256::digest(relative.as_bytes());
    let mut prefix = [0_u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    rustos_user_abi::syscall::VfsFileIdentityWire {
        volume: rustos_user_abi::syscall::VFS_EARLY_SYSTEM_VOLUME_ID,
        object: u64::from_le_bytes(prefix).max(1),
        generation: 1,
        storage_epoch: 1,
        mount_generation: 1,
        len,
        flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
    }
}

#[cfg(test)]
mod early_system_identity_tests {
    use super::early_system_identity;

    #[test]
    fn identity_is_canonical_immutable_and_path_exact() {
        let libc = early_system_identity("/lib/x86_64-linux-gnu/libc.so.6", 2_125_328);
        assert!(libc.is_canonical() && libc.is_immutable());
        assert_eq!(libc, early_system_identity("lib/x86_64-linux-gnu/libc.so.6", 2_125_328));
        let other = early_system_identity("/lib/x86_64-linux-gnu/libm.so.6", 2_125_328);
        assert_ne!(libc.object, other.object, "two paths never alias");
        assert_ne!(libc, early_system_identity("/lib/x86_64-linux-gnu/libc.so.6", 2_125_329));
        assert_eq!(libc.volume, rustos_user_abi::syscall::VFS_EARLY_SYSTEM_VOLUME_ID);
    }
}

/// Shape check for a request the mapping broker sends on behalf of the client
/// that owns the description: the operation is one of the ops the broker
/// needs (`FILE_IDENTITY` attestation, the `PREAD64` of the eager file-mapping
/// copy, and `SHARED_BACKING` for writable TmpFs shared mappings), the thread is the IPC sender's, and the named pid is some
/// other (client) process. The sender's service identity is checked by the
/// caller.
pub fn client_proxy_shape(
    op: u16,
    request_pid: u64,
    request_tid: u64,
    sender_pid: u64,
    sender_tid: u64,
) -> bool {
    matches!(
        op,
        rustos_user_abi::syscall::VFS_IPC_OP_FILE_IDENTITY
            | rustos_user_abi::syscall::VFS_IPC_OP_PREAD64
            | rustos_user_abi::syscall::VFS_IPC_OP_SHARED_BACKING
            | rustos_user_abi::syscall::VFS_IPC_OP_BULK_READ
    ) && request_tid == sender_tid
        && request_pid != 0
        && request_pid != sender_pid
}

/// Validates and clamps the byte count for a `VFS_IPC_OP_BULK_READ` request.
///
/// Rejects zero-length or over-maximum requests with `EINVAL` and overflowing
/// offsets with `EOVERFLOW`. Returns `Ok(0)` when `offset >= file_len` (EOF),
/// otherwise the exact readable byte count clamped to `file_len - offset`.
pub fn validate_bulk_read_request_bounds(
    offset: u64,
    requested: u64,
    file_len: u64,
    max_bytes: usize,
) -> Result<usize, i32> {
    if requested == 0 || max_bytes == 0 {
        return Err(EINVAL);
    }
    let requested = usize::try_from(requested).map_err(|_| EINVAL)?;
    if requested > max_bytes {
        return Err(EINVAL);
    }
    if offset > i64::MAX as u64 {
        return Err(EINVAL);
    }
    let available = file_len.saturating_sub(offset);
    let count = requested.min(usize::try_from(available).unwrap_or(usize::MAX));
    if offset.checked_add(count as u64).is_none() {
        return Err(75); // EOVERFLOW
    }
    Ok(count)
}

// BEGIN lock-release-proxy
/// Shape of the one request that acts for a process other than its IPC sender
/// in the lock namespace: loaderd's `exec` broker telling vfsd that the
/// exec'ing process (`request.pid`) just closed a `CLOEXEC` descriptor, which
/// drops that process's POSIX locks on the file (`RELEASE_FILE`, POSIX owner,
/// no range). It must run on the sender's own thread and name a different,
/// non-zero pid. The sender's service identity (the live loaderd owner) is
/// checked by the caller; no other lock command, owner or sender may name a
/// pid, so a client can neither take nor release locks for another process.
pub fn lock_release_proxy_shape(
    request: &rustos_user_abi::syscall::VfsIpcRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> bool {
    use rustos_user_abi::syscall::{
        VfsFileLockWire, VFS_FILE_LOCK_CMD_RELEASE_FILE, VFS_FILE_LOCK_OWNER_POSIX,
        VFS_IPC_OP_FILE_LOCK,
    };
    if request.op != VFS_IPC_OP_FILE_LOCK
        || request.tid != sender_tid
        || request.pid == 0
        || request.pid == sender_pid
    {
        return false;
    }
    let payload = &request.payload[..(request.payload_len as usize).min(request.payload.len())];
    VfsFileLockWire::from_bytes(payload).is_some_and(|wire| {
        wire.is_well_formed()
            && wire.cmd == VFS_FILE_LOCK_CMD_RELEASE_FILE
            && wire.owner == VFS_FILE_LOCK_OWNER_POSIX
    })
}

#[cfg(test)]
mod lock_release_proxy_tests {
    use super::lock_release_proxy_shape as shape;
    use rustos_user_abi::syscall::*;

    fn request(cmd: u16, owner: u16, pid: u64, tid: u64) -> VfsIpcRequest {
        let wire = VfsFileLockWire {
            version: VFS_FILE_LOCK_WIRE_VERSION,
            cmd,
            owner,
            lock_type: VFS_FILE_LOCK_TYPE_UNLCK,
            ..VfsFileLockWire::default()
        };
        let mut r = VfsIpcRequest { op: VFS_IPC_OP_FILE_LOCK, pid, tid, ..VfsIpcRequest::default() };
        let bytes = wire.to_bytes();
        r.payload[..bytes.len()].copy_from_slice(&bytes);
        r.payload_len = bytes.len() as u32;
        r
    }

    #[test]
    fn only_a_posix_release_on_the_senders_thread_may_name_another_pid() {
        let release = request(VFS_FILE_LOCK_CMD_RELEASE_FILE, VFS_FILE_LOCK_OWNER_POSIX, 80, 7);
        assert!(shape(&release, 5, 7));
        assert!(!shape(&release, 5, 8), "thread must be the sender's");
        assert!(!shape(&release, 80, 7), "equal pid is the ordinary path");
        assert!(!shape(&request(VFS_FILE_LOCK_CMD_RELEASE_FILE, VFS_FILE_LOCK_OWNER_POSIX, 0, 7), 5, 7));
        for cmd in [VFS_FILE_LOCK_CMD_GETLK, VFS_FILE_LOCK_CMD_SETLK, VFS_FILE_LOCK_CMD_SETLKW, VFS_FILE_LOCK_CMD_CANCEL_WAIT] {
            assert!(!shape(&request(cmd, VFS_FILE_LOCK_OWNER_POSIX, 80, 7), 5, 7), "cmd {cmd}");
        }
        for owner in [VFS_FILE_LOCK_OWNER_OFD, VFS_FILE_LOCK_OWNER_FLOCK] {
            assert!(!shape(&request(VFS_FILE_LOCK_CMD_RELEASE_FILE, owner, 80, 7), 5, 7), "owner {owner}");
        }
        let mut other_op = release;
        other_op.op = VFS_IPC_OP_READ;
        assert!(!shape(&other_op, 5, 7));
        let mut garbled = release;
        garbled.payload_len = 3;
        assert!(!shape(&garbled, 5, 7));
        garbled.payload_len = 0;
        assert!(!shape(&garbled, 5, 7));
    }
}
// END lock-release-proxy

/// Admission of `VFS_IPC_OP_SHARED_BACKING` against one open description:
/// only regular-file descriptions, only known flags, a writable backing only
/// for a description that may write, and only pinned (inode-addressed) TmpFs
/// descriptions; a path-addressed one has no shared frames to name.
pub fn shared_backing_admission(
    is_file: bool,
    flags: u64,
    description_writable: bool,
    inode_pinned: bool,
) -> Result<(), i32> {
    use rustos_user_abi::syscall::VFS_SHARED_BACKING_FLAG_WRITE;
    const EACCES: i32 = 13;
    const ENODEV: i32 = 19;
    if !is_file || flags & !VFS_SHARED_BACKING_FLAG_WRITE != 0 {
        return Err(EINVAL);
    }
    if flags & VFS_SHARED_BACKING_FLAG_WRITE != 0 && !description_writable {
        return Err(EACCES);
    }
    if !inode_pinned {
        return Err(ENODEV);
    }
    Ok(())
}

#[cfg(test)]
mod shared_backing_admission_tests {
    use super::shared_backing_admission as admit;

    #[test]
    fn writable_backing_needs_a_writable_pinned_regular_file() {
        assert_eq!(admit(true, 1, true, true), Ok(()));
        assert_eq!(admit(true, 0, false, true), Ok(()));
        assert_eq!(admit(true, 1, false, true), Err(13));
        assert_eq!(admit(true, 1, true, false), Err(19), "FAT/path-addressed: no shared frames");
        assert_eq!(admit(false, 0, true, true), Err(22));
        assert_eq!(admit(true, 2, true, true), Err(22), "unknown flag");
    }
}

/// Compare a delegated socket rollback against the inode created by bind.
pub fn socket_rollback_matches(expected: (u64, u64), actual: (u64, u64), is_socket: bool) -> bool {
    expected.0 != 0 && expected.1 != 0 && is_socket && expected == actual
}

/// Reject the retired delegation bit rather than interpreting the request
/// as an ordinary VFS operation with a different credential or path contract.
pub fn vfs_request_flags_admitted(flags: u32) -> bool {
    flags & rustos_user_abi::syscall::VFS_REQUEST_FLAG_NETD_SOCKET_NODE == 0
}

#[cfg(test)]
mod unix_socket_namespace_tests {
    #[test]
    fn retired_delegation_marker_is_denied_even_with_normal_operation_flags() {
        use rustos_user_abi::syscall::VFS_REQUEST_FLAG_NETD_SOCKET_NODE as RETIRED;
        for flags in [0, 0x100, 0x200] {
            assert!(super::vfs_request_flags_admitted(flags));
            assert!(!super::vfs_request_flags_admitted(flags | RETIRED));
        }
    }

    #[test]
    fn socket_rollback_requires_exact_nonzero_socket_identity() {
        assert!(super::socket_rollback_matches((3, 9), (3, 9), true));
        assert!(!super::socket_rollback_matches((3, 9), (3, 10), true));
        assert!(!super::socket_rollback_matches((3, 9), (4, 9), true));
        assert!(!super::socket_rollback_matches((3, 9), (3, 9), false));
        assert!(!super::socket_rollback_matches((0, 0), (0, 0), true));
    }
}

#[cfg(test)]
mod file_identity_proxy_tests {
    use super::client_proxy_shape as file_identity_proxy_shape;
    use rustos_user_abi::syscall::{VFS_IPC_OP_FILE_IDENTITY, VFS_IPC_OP_PREAD64, VFS_IPC_OP_READ};

    #[test]
    fn only_identity_and_pread_may_name_another_pid_and_never_another_thread() {
        assert!(file_identity_proxy_shape(VFS_IPC_OP_FILE_IDENTITY, 80, 7, 5, 7));
        assert!(file_identity_proxy_shape(VFS_IPC_OP_PREAD64, 80, 7, 5, 7));
        assert!(file_identity_proxy_shape(
            rustos_user_abi::syscall::VFS_IPC_OP_SHARED_BACKING, 80, 7, 5, 7));
        assert!(file_identity_proxy_shape(
            rustos_user_abi::syscall::VFS_IPC_OP_BULK_READ, 80, 7, 5, 7));
        assert!(!file_identity_proxy_shape(
            rustos_user_abi::syscall::VFS_IPC_OP_BULK_READ, 80, 8, 5, 7), "thread must match");
        assert!(!file_identity_proxy_shape(
            rustos_user_abi::syscall::VFS_IPC_OP_BULK_READ, 5, 7, 5, 7), "equal pid is the ordinary path");
        assert!(!file_identity_proxy_shape(
            rustos_user_abi::syscall::VFS_IPC_OP_SHARED_BACKING, 80, 8, 5, 7), "thread must match");
        assert!(!file_identity_proxy_shape(
            rustos_user_abi::syscall::VFS_IPC_OP_SHARED_BACKING, 5, 7, 5, 7), "equal pid is the ordinary path");
        assert!(!file_identity_proxy_shape(VFS_IPC_OP_READ, 80, 7, 5, 7));
        assert!(!file_identity_proxy_shape(VFS_IPC_OP_FILE_IDENTITY, 80, 8, 5, 7));
        assert!(!file_identity_proxy_shape(VFS_IPC_OP_FILE_IDENTITY, 0, 7, 5, 7));
        assert!(!file_identity_proxy_shape(VFS_IPC_OP_FILE_IDENTITY, 5, 7, 5, 7), "equal pid is the ordinary path");
    }

    #[test]
    fn waitset_check_methods_match_mutations_without_cloning() {
        let mut reg = crate::WaitSetRegistry::default();
        assert_eq!(reg.check_create(0), Err(crate::WaitSetRegistryError::Exists));
        assert_eq!(reg.check_retire(1), Err(crate::WaitSetRegistryError::NotFound));
        assert_eq!(reg.check_create(1), Ok(()));
        reg.create(1).unwrap();
        assert_eq!(reg.check_create(1), Err(crate::WaitSetRegistryError::Exists));
        assert_eq!(reg.check_retire(1), Ok(()));

        let key = crate::WaitSetInterestKey {
            target_fd: 3,
            provider: 1,
            object_id: 9,
        };
        let interest = crate::WaitSetInterestRecord {
            key,
            provider_epoch: 1,
            events: 1,
            data: 42,
        };
        assert_eq!(reg.check_add(1, interest), Ok(()));
        assert_eq!(
            reg.check_modify(1, interest),
            Err(crate::WaitSetRegistryError::NotFound)
        );
        assert_eq!(
            reg.check_delete(1, key),
            Err(crate::WaitSetRegistryError::NotFound)
        );
        reg.add(1, interest).unwrap();
        assert_eq!(
            reg.check_add(1, interest),
            Err(crate::WaitSetRegistryError::Exists)
        );
        assert_eq!(reg.check_modify(1, interest), Ok(()));
        assert_eq!(reg.check_delete(1, key), Ok(()));
        reg.delete(1, key).unwrap();
        reg.retire(1).unwrap();
    }

    #[test]
    fn bulk_read_bounds_and_wire_roundtrip() {
        use rustos_user_abi::syscall::{
            VfsBulkReadResponse, VFS_BULK_READ_MAX_BYTES, VFS_IPC_ABI_VERSION,
            VFS_IPC_OP_BULK_READ,
        };
        assert_eq!(
            super::validate_bulk_read_request_bounds(0, 0, 1024, VFS_BULK_READ_MAX_BYTES),
            Err(super::EINVAL)
        );
        assert_eq!(
            super::validate_bulk_read_request_bounds(
                0,
                (VFS_BULK_READ_MAX_BYTES as u64) + 1,
                u64::MAX / 2,
                VFS_BULK_READ_MAX_BYTES,
            ),
            Err(super::EINVAL)
        );
        assert_eq!(
            super::validate_bulk_read_request_bounds(
                u64::MAX,
                4096,
                u64::MAX,
                VFS_BULK_READ_MAX_BYTES,
            ),
            Err(super::EINVAL)
        );
        assert_eq!(
            super::validate_bulk_read_request_bounds(4096, 4096, 4096, VFS_BULK_READ_MAX_BYTES),
            Ok(0)
        );
        assert_eq!(
            super::validate_bulk_read_request_bounds(3072, 4096, 4096, VFS_BULK_READ_MAX_BYTES),
            Ok(1024)
        );
        assert_eq!(
            super::validate_bulk_read_request_bounds(
                0,
                1024 * 1024,
                64 * 1024 * 1024,
                VFS_BULK_READ_MAX_BYTES,
            ),
            Ok(1024 * 1024)
        );

        let resp = VfsBulkReadResponse {
            version: VFS_IPC_ABI_VERSION,
            op: VFS_IPC_OP_BULK_READ,
            status: 0,
            bytes_read: 1024 * 1024,
            file_len: 64 * 1024 * 1024,
            reserved0: 0,
        };
        let bytes = resp.to_bytes();
        assert_eq!(bytes.len(), VfsBulkReadResponse::WIRE_BYTES);
        assert_eq!(VfsBulkReadResponse::from_bytes(&bytes), Some(resp));
        assert_eq!(VfsBulkReadResponse::from_bytes(&bytes[..31]), None);
    }
}
