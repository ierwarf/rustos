//! Delegated, boot-lifetime custody for single-record VFS descriptions.
use super::{
    CommercialMaxProtocolRequest, LinuxSyscallOffloadRequest, ServiceCheckpointRecordWire,
    VFS_IPC_ABI_VERSION, VFS_IPC_OP_CLOSE, VFS_IPC_OP_MKNOD, VFS_IPC_OP_OPENAT,
    VFS_IPC_OP_UNIX_SOCKET_LOOKUP, VFS_IPC_OP_UNIX_SOCKET_ROLLBACK, VFS_IPC_PATH_CAPACITY,
    VfsExecutableSnapshotRequest, VfsIpcRequest,
};
use core::mem::{offset_of, size_of};

pub const VFS_SHORT_REQUEST_LIMIT: usize = 256;
const SHORT_HEADER: usize = offset_of!(VfsIpcRequest, path);
const _: () = {
    assert!(SHORT_HEADER < VFS_SHORT_REQUEST_LIMIT);
    assert!(size_of::<VfsIpcRequest>() > VFS_SHORT_REQUEST_LIMIT);
    assert!(size_of::<CommercialMaxProtocolRequest>() > VFS_SHORT_REQUEST_LIMIT);
    assert!(size_of::<LinuxSyscallOffloadRequest>() > VFS_SHORT_REQUEST_LIMIT);
    assert!(size_of::<VfsExecutableSnapshotRequest>() > VFS_SHORT_REQUEST_LIMIT);
};

fn short_shape(version: u16, op: u16, path: u32, payload: u32) -> Option<usize> {
    if version != VFS_IPC_ABI_VERSION || payload != 0 {
        return None;
    }
    let len = match (op, path) {
        (
            VFS_IPC_OP_CLOSE
            | super::VFS_IPC_OP_FSTAT
            | super::VFS_IPC_OP_FTRUNCATE
            | super::VFS_IPC_OP_FALLOCATE
            | super::VFS_IPC_OP_FCHMOD
            | super::VFS_IPC_OP_FCHOWN
            | super::VFS_IPC_OP_FSYNC
            | super::VFS_IPC_OP_LSEEK
            | super::VFS_IPC_OP_READ
            | super::VFS_IPC_OP_PREAD64
            | super::VFS_IPC_OP_FILE_IDENTITY
            | super::VFS_IPC_OP_INOTIFY_INIT
            | super::VFS_IPC_OP_INOTIFY_RM_WATCH,
            0,
        ) => SHORT_HEADER,
        (
            VFS_IPC_OP_OPENAT
            | VFS_IPC_OP_MKNOD
            | VFS_IPC_OP_UNIX_SOCKET_LOOKUP
            | VFS_IPC_OP_UNIX_SOCKET_ROLLBACK
            | super::VFS_IPC_OP_MKDIR
            | super::VFS_IPC_OP_UNLINKAT
            | super::VFS_IPC_OP_CHMOD
            | super::VFS_IPC_OP_CHOWN
            | super::VFS_IPC_OP_SET_ATTRS
            | super::VFS_IPC_OP_INOTIFY_ADD_WATCH
            | super::VFS_IPC_OP_STATX
            | super::VFS_IPC_OP_NEWFSTATAT
            | super::VFS_IPC_OP_ACCESS
            | super::VFS_IPC_OP_READLINKAT
            | super::VFS_IPC_OP_STATFS,
            path,
        ) if path != 0 => SHORT_HEADER.checked_add(path as usize)?,
        _ => return None,
    };
    (len <= VFS_SHORT_REQUEST_LIMIT).then_some(len)
}

/// Prefix of the ordinary request; only compact if the entire logical
/// frame fits the IPC inline rendezvous, with no omitted meaningful bytes.
pub fn vfs_short_request_len(request: &VfsIpcRequest) -> Option<usize> {
    short_shape(
        request.version,
        request.op,
        request.path_len,
        request.payload_len,
    )
}

/// Shape check on untrusted received bytes, before expanding the zero
/// suffix and running ordinary version, sender and operation validation.
pub fn valid_vfs_short_request(bytes: &[u8]) -> bool {
    if !(SHORT_HEADER..=VFS_SHORT_REQUEST_LIMIT).contains(&bytes.len()) {
        return false;
    }
    let u16_at = |i| u16::from_ne_bytes([bytes[i], bytes[i + 1]]);
    let u32_at = |i| u32::from_ne_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
    short_shape(
        u16_at(offset_of!(VfsIpcRequest, version)),
        u16_at(offset_of!(VfsIpcRequest, op)),
        u32_at(offset_of!(VfsIpcRequest, path_len)),
        u32_at(offset_of!(VfsIpcRequest, payload_len)),
    ) == Some(bytes.len())
}

pub const SYS_RUSTOS_VFS_DESCRIPTION: u64 = 0x5255_0075;
pub const VFS_DESCRIPTION_ABI_VERSION: u16 = 1;
pub const VFS_DESCRIPTION_OPEN: u16 = 1;
pub const VFS_DESCRIPTION_UPDATE: u16 = 2;
pub const VFS_DESCRIPTION_CLOSE: u16 = 3;
pub const VFS_DESCRIPTION_SCAN: u16 = 4;

// Stable JobPolicy wire positions; rootd checks these against its operation enum.
pub const VFS_DESCRIPTION_POLICY_WRITE: u16 = 32;
pub const VFS_DESCRIPTION_POLICY_READ: u16 = 34;
pub const VFS_DESCRIPTION_POLICY_SESSION: u16 = 38;

/// OPEN and UPDATE take a live record; only OPEN supplies a client and path.
/// CLOSE takes a tombstone; revision zero only probes for an exact closed retry.
/// SCAN starts at slot zero and returns the next slot in RAX, zero at EOF.
/// Mutations are input-only: a successful commit cannot fail on copyout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustosVfsDescriptionArgs {
    pub abi_version: u16,
    pub op: u16,
    pub path_len: u32,
    pub client_pid: u64,
    pub cursor: u64,
    pub record: ServiceCheckpointRecordWire,
    pub path: [u8; VFS_IPC_PATH_CAPACITY],
}

impl Default for RustosVfsDescriptionArgs {
    fn default() -> Self {
        Self {
            abi_version: VFS_DESCRIPTION_ABI_VERSION,
            op: 0,
            path_len: 0,
            client_pid: 0,
            cursor: 0,
            record: ServiceCheckpointRecordWire::default(),
            path: [0; VFS_IPC_PATH_CAPACITY],
        }
    }
}

crate::user_wire!(RustosVfsDescriptionArgs {
    abi_version: u16,
    op: u16,
    path_len: u32,
    client_pid: u64,
    cursor: u64,
    record: ServiceCheckpointRecordWire,
    path: [u8; VFS_IPC_PATH_CAPACITY]
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_socket_path_requires_an_exact_path_and_no_payload() {
        for op in [VFS_IPC_OP_MKNOD, VFS_IPC_OP_UNIX_SOCKET_LOOKUP, VFS_IPC_OP_UNIX_SOCKET_ROLLBACK] {
            assert_eq!(short_shape(VFS_IPC_ABI_VERSION, op, 0, 0), None);
            assert_eq!(short_shape(VFS_IPC_ABI_VERSION, op, 2, 0), Some(SHORT_HEADER + 2));
            assert_eq!(short_shape(VFS_IPC_ABI_VERSION, op, 2, 1), None);
            let max = (VFS_SHORT_REQUEST_LIMIT - SHORT_HEADER) as u32;
            assert_eq!(short_shape(VFS_IPC_ABI_VERSION, op, max, 0), Some(VFS_SHORT_REQUEST_LIMIT));
            assert_eq!(short_shape(VFS_IPC_ABI_VERSION, op, max + 1, 0), None);
        }
    }

    #[test]
    fn compact_control_shape_requires_exact_open_path_or_empty_close() {
        let mut wire = [0; VFS_SHORT_REQUEST_LIMIT];
        wire[..2].copy_from_slice(&VFS_IPC_ABI_VERSION.to_ne_bytes());
        wire[2..4].copy_from_slice(&VFS_IPC_OP_OPENAT.to_ne_bytes());
        let path_len = offset_of!(VfsIpcRequest, path_len);
        let payload_len = offset_of!(VfsIpcRequest, payload_len);
        wire[path_len..path_len + 4].copy_from_slice(&2_u32.to_ne_bytes());
        wire[SHORT_HEADER..SHORT_HEADER + 2].copy_from_slice(b"/a");
        assert!(valid_vfs_short_request(&wire[..SHORT_HEADER + 2]));
        assert!(!valid_vfs_short_request(&wire[..SHORT_HEADER + 1]));
        assert!(!valid_vfs_short_request(&wire[..SHORT_HEADER + 3]));
        wire[payload_len] = 1;
        assert!(!valid_vfs_short_request(&wire[..SHORT_HEADER + 2]));
        wire[payload_len] = 0;
        wire[2..4].copy_from_slice(&VFS_IPC_OP_CLOSE.to_ne_bytes());
        assert!(!valid_vfs_short_request(&wire[..SHORT_HEADER + 2]));
        wire[path_len..path_len + 4].fill(0);
        assert!(valid_vfs_short_request(&wire[..SHORT_HEADER]));
    }
}
