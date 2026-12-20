use rustos_user_abi::syscall::{
    VfsIpcRequest, VfsIpcResponse, SYSCALL_OFFLOAD_ABI_VERSION, SYSCALL_OFFLOAD_PATH_CAPACITY,
    VFS_IPC_ABI_VERSION, VFS_IPC_PATH_CAPACITY, VFS_IPC_REQUEST_PAYLOAD_CAPACITY,
    VFS_IPC_RESPONSE_HEADER_BYTES,
};

use crate::EINVAL;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LinuxTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atim: LinuxTimespec,
    pub st_mtim: LinuxTimespec,
    pub st_ctim: LinuxTimespec,
    pub __glibc_reserved: [i64; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LinuxStatxTimestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub __reserved: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LinuxStatx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    pub __spare0: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: LinuxStatxTimestamp,
    pub stx_btime: LinuxStatxTimestamp,
    pub stx_ctime: LinuxStatxTimestamp,
    pub stx_mtime: LinuxStatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    pub __spare3: [u64; 12],
}

// Both recipients use the same published wire. Validation below still
// belongs to VFS rather than the syscall service or the ABI codec.
pub use rustos_user_abi::syscall::{LinuxSyscallOffloadRequest, LinuxSyscallOffloadResponse};

pub fn validate_linux_request(request: &LinuxSyscallOffloadRequest) -> Result<(), i32> {
    if request.version != SYSCALL_OFFLOAD_ABI_VERSION
        || request.reserved0 != 0
        || request.path_len as usize > SYSCALL_OFFLOAD_PATH_CAPACITY
    {
        return Err(EINVAL);
    }
    Ok(())
}

pub fn validate_vfs_request(request: &VfsIpcRequest) -> Result<(), i32> {
    if request.version != VFS_IPC_ABI_VERSION
        || (request.operation_hi == 0 && request.operation_lo == 0)
        || request.path_len as usize > VFS_IPC_PATH_CAPACITY
        || request.payload_len as usize > VFS_IPC_REQUEST_PAYLOAD_CAPACITY
    {
        return Err(EINVAL);
    }
    Ok(())
}

/// The terminal reply of an operation that returns no data: the response
/// header with `version`, `op` and `status` set and every other field zero, the
/// exact bytes `exact_control` operations send. A reply lane worker builds it
/// without a 64 KiB response buffer.
pub fn vfs_status_reply(op: u16, status: i32) -> [u8; VFS_IPC_RESPONSE_HEADER_BYTES] {
    use core::mem::offset_of;
    let mut bytes = [0_u8; VFS_IPC_RESPONSE_HEADER_BYTES];
    let mut put = |offset: usize, field: &[u8]| bytes[offset..offset + field.len()].copy_from_slice(field);
    put(offset_of!(VfsIpcResponse, version), &VFS_IPC_ABI_VERSION.to_ne_bytes());
    put(offset_of!(VfsIpcResponse, op), &op.to_ne_bytes());
    put(offset_of!(VfsIpcResponse, status), &status.to_ne_bytes());
    bytes
}

/// Cold fault reads require an exact demand-eligible file, whereas the warmer
/// intentionally opens before it knows the identity. Do not let a malformed
/// cold request silently become a path-only warm read.
pub fn cold_library_identity(
    request: &VfsIpcRequest,
    now_ns: u64,
) -> Result<rustos_user_abi::syscall::VfsFileIdentityWire, i32> {
    use rustos_user_abi::syscall::{VfsColdLibraryReadError, decode_vfs_cold_library_identity};

    decode_vfs_cold_library_identity(request, now_ns).map_err(|error| match error {
        VfsColdLibraryReadError::Invalid => EINVAL,
        VfsColdLibraryReadError::Expired => crate::ETIMEDOUT,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;
    use rustos_user_abi::syscall::{VfsIpcResponse, IPC_MAX_INLINE_BYTES};

    #[test]
    fn cold_library_request_requires_deadline_and_exact_demand_eligible_identity() {
        use rustos_user_abi::syscall::{
            VfsFileIdentityWire, VFS_FILE_IDENTITY_FLAG_DEMAND_MAP,
            VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME, VFS_IPC_OP_LIBRARY_READ,
        };
        let identity = VfsFileIdentityWire {
            volume: 1, object: 2, generation: 3, storage_epoch: 4, mount_generation: 5,
            len: 4096, flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME | VFS_FILE_IDENTITY_FLAG_DEMAND_MAP,
        };
        let bytes = identity.to_bytes();
        let mut request = VfsIpcRequest {
            op: VFS_IPC_OP_LIBRARY_READ,
            arg2: 9,
            payload_len: bytes.len() as u32,
            ..Default::default()
        };
        request.payload[..bytes.len()].copy_from_slice(&bytes);
        assert_eq!(cold_library_identity(&request, 8), Ok(identity));
        assert_eq!(cold_library_identity(&request, 9), Err(crate::ETIMEDOUT));
        request.arg2 = 0;
        assert_eq!(cold_library_identity(&request, 8), Err(EINVAL));
        request.arg2 = 9;
        request.payload_len -= 1;
        assert_eq!(cold_library_identity(&request, 8), Err(EINVAL));
        request.payload_len += 1;
        let bytes = (VfsFileIdentityWire { flags: VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME, ..identity }).to_bytes();
        request.payload[..bytes.len()].copy_from_slice(&bytes);
        assert_eq!(cold_library_identity(&request, 8), Err(EINVAL));
    }

    #[test]
    fn a_status_reply_is_the_zeroed_header_with_only_version_op_and_status() {
        let mut full = VfsIpcResponse {
            version: 0,
            op: 0,
            status: 0,
            handle_kind: 0,
            reply_flags: 0,
            payload_len: 0,
            remote_id: 0,
            value: 0,
            aux: 0,
            payload: [0; rustos_user_abi::syscall::VFS_IPC_PAYLOAD_CAPACITY],
        };
        full.version = VFS_IPC_ABI_VERSION;
        full.op = rustos_user_abi::syscall::VFS_IPC_OP_FSYNC;
        full.status = EINVAL;
        // SAFETY: `VfsIpcResponse` is an all-integer `repr(C)` struct with no
        // padding between the fields that precede the payload.
        let wire = unsafe {
            core::slice::from_raw_parts(
                (&full as *const VfsIpcResponse).cast::<u8>(),
                VFS_IPC_RESPONSE_HEADER_BYTES,
            )
        };
        assert_eq!(
            &vfs_status_reply(rustos_user_abi::syscall::VFS_IPC_OP_FSYNC, EINVAL)[..],
            wire
        );
        assert_eq!(
            vfs_status_reply(rustos_user_abi::syscall::VFS_IPC_OP_FSYNC, 0)[4..8],
            [0; 4]
        );
    }

    #[test]
    fn vfs_requests_validate_inline_shape() {
        let request = VfsIpcRequest {
            operation_lo: 1,
            ..VfsIpcRequest::default()
        };
        assert_eq!(validate_vfs_request(&request), Ok(()));
        assert!(size_of::<VfsIpcRequest>() <= IPC_MAX_INLINE_BYTES);
        assert_eq!(size_of::<VfsIpcResponse>(), IPC_MAX_INLINE_BYTES);
        assert_eq!(validate_vfs_request(&VfsIpcRequest::default()), Err(EINVAL));
    }
}
