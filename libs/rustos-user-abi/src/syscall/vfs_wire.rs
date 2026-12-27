//! VFS IPC request/response, bulk-read, statfs, and two-path payload wire helpers.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub fd: u64,
    pub dirfd: u64,
    pub remote_id: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    /// Kernel-minted id retained across a bounded retry. Mutating service
    /// operations use it as the replay identity in rootd's checkpoint store.
    pub operation_hi: u64,
    pub operation_lo: u64,
    pub path_len: u32,
    pub payload_len: u32,
    pub path: [u8; VFS_IPC_PATH_CAPACITY],
    pub payload: [u8; VFS_IPC_REQUEST_PAYLOAD_CAPACITY],
}

impl VfsIpcRequest {
    pub const fn wants_exact_control_reply(&self) -> bool {
        // Legacy netd-delegated MKNOD uses arg3 for the caller's cwd
        // identity, not as a framing selector.
        if self.op == VFS_IPC_OP_MKNOD && self.flags & VFS_REQUEST_FLAG_NETD_SOCKET_NODE != 0 {
            return false;
        }
        if vfs_metadata_allows_exact_reply(self.op) {
            self.arg3 == VFS_METADATA_REPLY_EXACT
        } else {
            vfs_exact_control_reply_len(self.op, 0).is_some()
        }
    }

    pub fn wants_small_read_reply(&self) -> bool {
        self.op == VFS_IPC_OP_PREAD64
            && self.flags == VFS_PREAD_FLAG_SMALL_REPLY
            && (1..=VFS_SMALL_READ_MAX_BYTES as u64).contains(&self.arg1)
    }

    /// Checks only the additional framing; the normal VFS request and sender
    /// validation still applies before any side effect.
    pub fn large_write_shape(&self, data_len: usize) -> bool {
        ((self.op == VFS_IPC_OP_WRITE && self.flags == VFS_WRITE_FLAG_CURSOR_SYNC)
            || (self.op == VFS_IPC_OP_PWRITE64 && self.flags == 0))
            && self.path_len == 0
            && self.payload_len == 0
            && self.arg1 == data_len as u64
            && (VFS_LARGE_WRITE_MIN_BYTES..=VFS_LARGE_WRITE_MAX_BYTES).contains(&data_len)
            && data_len.is_multiple_of(VFS_LARGE_WRITE_GRANULE_BYTES)
    }
}

impl Default for VfsIpcRequest {
    fn default() -> Self {
        Self {
            version: VFS_IPC_ABI_VERSION,
            op: VFS_IPC_OP_OPENAT,
            flags: 0,
            pid: 0,
            tid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            fd: 0,
            dirfd: 0,
            remote_id: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            operation_hi: 0,
            operation_lo: 0,
            path_len: 0,
            payload_len: 0,
            path: [0; VFS_IPC_PATH_CAPACITY],
            payload: [0; VFS_IPC_REQUEST_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub handle_kind: u16,
    /// `VFS_REPLY_FLAG_*`; every other bit must be zero.
    pub reply_flags: u16,
    pub payload_len: u32,
    pub remote_id: u64,
    pub value: u64,
    pub aux: u64,
    pub payload: [u8; VFS_IPC_PAYLOAD_CAPACITY],
}

/// Set by `vfsd` on a `STATX`/`NEWFSTATAT`/`ACCESS`/`READLINKAT`/path-`STATFS` reply (success
/// or error) for an absolute path whose answer depends only on the request's
/// path, flags, arguments and credentials (never a `/proc`, `/sys` or socket
/// node). The kernel may then reuse it until a VFS mutation intervenes.
pub const VFS_REPLY_FLAG_PATH_CACHEABLE: u16 = 1;
/// Set by `vfsd` on a positioned `GETDENTS64` reply served from an unfiltered,
/// complete directory-cache snapshot that reached EOF (`aux` is the EOF
/// cookie). The kernel may answer a subsequent read at that exact cookie under
/// the same coherence stamp with `0` without issuing an IPC hop.
pub const VFS_REPLY_FLAG_DIR_EOF: u16 = 1 << 1;

/// Only these metadata requests assign `arg3` to reply format negotiation.
pub const fn vfs_metadata_allows_exact_reply(op: u16) -> bool {
    matches!(op, VFS_IPC_OP_FSTAT | VFS_IPC_OP_NEWFSTATAT | VFS_IPC_OP_STATX
        | VFS_IPC_OP_STATFS | VFS_IPC_OP_READLINKAT | VFS_IPC_OP_ACCESS | VFS_IPC_OP_FILE_LOCK
        | VFS_IPC_OP_MKNOD | VFS_IPC_OP_UNIX_SOCKET_LOOKUP | VFS_IPC_OP_UNIX_SOCKET_ROLLBACK)
}

/// Exact frames carry only the ordinary header and declared payload. Errors
/// send no payload; the consumer still validates the operation's success result.

pub const fn vfs_exact_control_reply_len(op: u16, payload_len: u32) -> Option<usize> {
    let len = payload_len as usize;
    let valid = match op {
        VFS_IPC_OP_OPENAT => len <= VFS_IPC_PATH_CAPACITY,
        VFS_IPC_OP_GETDENTS64
        | VFS_IPC_OP_READLINKAT
        | VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL
        | VFS_IPC_OP_READ
        | VFS_IPC_OP_LIBRARY_READ => len <= VFS_IPC_PAYLOAD_CAPACITY,
        VFS_IPC_OP_FSTAT | VFS_IPC_OP_NEWFSTATAT => len == 0 || len == LINUX_STAT_SIZE,
        VFS_IPC_OP_STATX => len == 0 || len == LINUX_STATX_SIZE,
        VFS_IPC_OP_STATFS => len == 0 || len == VfsStatFsWire::WIRE_BYTES,
        VFS_IPC_OP_FILE_LOCK => len == 0 || len == VfsFileLockWire::WIRE_BYTES,
        VFS_IPC_OP_FILE_IDENTITY => len == 0 || len == VfsFileIdentityWire::WIRE_BYTES,
        VFS_IPC_OP_CLOSE
        | VFS_IPC_OP_DUP
        | VFS_IPC_OP_CHECKPOINT_ACK
        | VFS_IPC_OP_CHECKPOINT_ACK_BATCH
        | VFS_IPC_OP_WRITE
        | VFS_IPC_OP_PWRITE64
        | VFS_IPC_OP_FTRUNCATE
        | VFS_IPC_OP_FCNTL
        | VFS_IPC_OP_CHDIR
        | VFS_IPC_OP_MKDIR
        | VFS_IPC_OP_MOUNT
        | VFS_IPC_OP_UMOUNT2
        | VFS_IPC_OP_UNLINKAT
        | VFS_IPC_OP_CURSOR_SETTLE
        | VFS_IPC_OP_FSYNC
        | VFS_IPC_OP_LSEEK
        | VFS_IPC_OP_RENAMEAT2
        | VFS_IPC_OP_SYMLINKAT
        | VFS_IPC_OP_SET_ATTRS
        | VFS_IPC_OP_ACCESS
        | VFS_IPC_OP_MKNOD
        | VFS_IPC_OP_CHMOD
        | VFS_IPC_OP_FCHMOD
        | VFS_IPC_OP_FALLOCATE
        | VFS_IPC_OP_CHOWN
        | VFS_IPC_OP_FCHOWN
        | VFS_IPC_OP_LINKAT
        | VFS_IPC_OP_INOTIFY_INIT
        | VFS_IPC_OP_INOTIFY_ADD_WATCH
        | VFS_IPC_OP_INOTIFY_RM_WATCH
        | VFS_IPC_OP_UNIX_SOCKET_LOOKUP
        | VFS_IPC_OP_UNIX_SOCKET_ROLLBACK => len == 0,
        _ => false,
    };
    if valid { Some(VFS_IPC_RESPONSE_HEADER_BYTES + len) } else { None }
}

/// Borrow a small read's actual bytes directly from the IPC receive buffer.
pub fn decode_vfs_small_read(bytes: &[u8], wanted: u64) -> Option<(i32, &[u8])> {
    use core::mem::offset_of;
    let (head, data) = bytes.split_at_checked(VFS_IPC_RESPONSE_HEADER_BYTES)?;
    let field = |offset: usize, n: usize| &head[offset..offset + n];
    let version = u16::from_ne_bytes(field(offset_of!(VfsIpcResponse, version), 2).try_into().ok()?);
    let op = u16::from_ne_bytes(field(offset_of!(VfsIpcResponse, op), 2).try_into().ok()?);
    let status = i32::from_ne_bytes(field(offset_of!(VfsIpcResponse, status), 4).try_into().ok()?);
    let reserved = u16::from_ne_bytes(field(offset_of!(VfsIpcResponse, reply_flags), 2).try_into().ok()?);
    let len = u32::from_ne_bytes(field(offset_of!(VfsIpcResponse, payload_len), 4).try_into().ok()?) as usize;
    let value = u64::from_ne_bytes(field(offset_of!(VfsIpcResponse, value), 8).try_into().ok()?);
    (version == VFS_IPC_ABI_VERSION && op == VFS_IPC_OP_PREAD64 && reserved == 0
        && len == data.len() && len <= VFS_SMALL_READ_MAX_BYTES && len as u64 <= wanted
        && if status == 0 { value == len as u64 } else { data.is_empty() })
        .then_some((status, data))
}

impl Default for VfsIpcResponse {
    fn default() -> Self {
        Self {
            version: VFS_IPC_ABI_VERSION,
            op: VFS_IPC_OP_OPENAT,
            status: 0,
            handle_kind: 0,
            reply_flags: 0,
            payload_len: 0,
            remote_id: 0,
            value: 0,
            aux: 0,
            payload: [0; VFS_IPC_PAYLOAD_CAPACITY],
        }
    }
}

/// Compact 32-byte reply for `VFS_IPC_OP_BULK_READ` (omits the 64 KiB inline payload).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfsBulkReadResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub bytes_read: u64,
    pub file_len: u64,
    pub reserved0: u64,
}

impl VfsBulkReadResponse {
    pub const WIRE_BYTES: usize = 32;

    pub const fn to_bytes(self) -> [u8; Self::WIRE_BYTES] {
        let v = self.version.to_le_bytes();
        let o = self.op.to_le_bytes();
        let s = self.status.to_le_bytes();
        let b = self.bytes_read.to_le_bytes();
        let f = self.file_len.to_le_bytes();
        let r = self.reserved0.to_le_bytes();
        [
            v[0], v[1], o[0], o[1], s[0], s[1], s[2], s[3],
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7],
            r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
        ]
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        Some(Self {
            version: u16::from_le_bytes([bytes[0], bytes[1]]),
            op: u16::from_le_bytes([bytes[2], bytes[3]]),
            status: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            bytes_read: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11],
                bytes[12], bytes[13], bytes[14], bytes[15],
            ]),
            file_len: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19],
                bytes[20], bytes[21], bytes[22], bytes[23],
            ]),
            reserved0: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27],
                bytes[28], bytes[29], bytes[30], bytes[31],
            ]),
        })
    }
}

/// Fixed-width little-endian `statfs` wire payload carried by `VFS_IPC_OP_STATFS`,
/// matching x86_64 Linux `struct statfs` (`120` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VfsStatFsWire {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

impl VfsStatFsWire {
    pub const WIRE_BYTES: usize = 120;

    pub fn to_bytes(self) -> [u8; Self::WIRE_BYTES] {
        let mut out = [0_u8; Self::WIRE_BYTES];
        out[0..8].copy_from_slice(&self.f_type.to_le_bytes());
        out[8..16].copy_from_slice(&self.f_bsize.to_le_bytes());
        out[16..24].copy_from_slice(&self.f_blocks.to_le_bytes());
        out[24..32].copy_from_slice(&self.f_bfree.to_le_bytes());
        out[32..40].copy_from_slice(&self.f_bavail.to_le_bytes());
        out[40..48].copy_from_slice(&self.f_files.to_le_bytes());
        out[48..56].copy_from_slice(&self.f_ffree.to_le_bytes());
        out[56..60].copy_from_slice(&self.f_fsid[0].to_le_bytes());
        out[60..64].copy_from_slice(&self.f_fsid[1].to_le_bytes());
        out[64..72].copy_from_slice(&self.f_namelen.to_le_bytes());
        out[72..80].copy_from_slice(&self.f_frsize.to_le_bytes());
        out[80..88].copy_from_slice(&self.f_flags.to_le_bytes());
        for (i, spare) in self.f_spare.iter().enumerate() {
            let start = 88 + i * 8;
            out[start..start + 8].copy_from_slice(&spare.to_le_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return None;
        }
        let i64_at = |offset: usize| -> i64 {
            let mut buf = [0_u8; 8];
            buf.copy_from_slice(&bytes[offset..offset + 8]);
            i64::from_le_bytes(buf)
        };
        let u64_at = |offset: usize| -> u64 {
            let mut buf = [0_u8; 8];
            buf.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_le_bytes(buf)
        };
        let i32_at = |offset: usize| -> i32 {
            let mut buf = [0_u8; 4];
            buf.copy_from_slice(&bytes[offset..offset + 4]);
            i32::from_le_bytes(buf)
        };
        Some(Self {
            f_type: i64_at(0),
            f_bsize: i64_at(8),
            f_blocks: u64_at(16),
            f_bfree: u64_at(24),
            f_bavail: u64_at(32),
            f_files: u64_at(40),
            f_ffree: u64_at(48),
            f_fsid: [i32_at(56), i32_at(60)],
            f_namelen: i64_at(64),
            f_frsize: i64_at(72),
            f_flags: i64_at(80),
            f_spare: [i64_at(88), i64_at(96), i64_at(104), i64_at(112)],
        })
    }
}

/// Encodes two VFS paths (`u16 first_len` LE, `u16 second_len` LE, `first`, `second`)
/// into a `VfsIpcRequest` payload buffer for two-path operations such as
/// `VFS_IPC_OP_RENAMEAT2` and `VFS_IPC_OP_SYMLINKAT`.
///
/// Returns the encoded byte length (`<= VFS_IPC_REQUEST_PAYLOAD_CAPACITY`), or
/// `None` if either path exceeds `VFS_IPC_PATH_CAPACITY` or the combined payload
/// exceeds `VFS_IPC_REQUEST_PAYLOAD_CAPACITY` or `out.len()`.
pub fn encode_two_path_payload(first: &[u8], second: &[u8], out: &mut [u8]) -> Option<usize> {
    if first.len() > VFS_IPC_PATH_CAPACITY || second.len() > VFS_IPC_PATH_CAPACITY {
        return None;
    }
    let first_len = u16::try_from(first.len()).ok()?;
    let second_len = u16::try_from(second.len()).ok()?;
    let total = 4usize.checked_add(first.len())?.checked_add(second.len())?;
    if total > VFS_IPC_REQUEST_PAYLOAD_CAPACITY || total > out.len() {
        return None;
    }
    out[0..2].copy_from_slice(&first_len.to_le_bytes());
    out[2..4].copy_from_slice(&second_len.to_le_bytes());
    let mid = 4 + first.len();
    out[4..mid].copy_from_slice(first);
    out[mid..total].copy_from_slice(second);
    Some(total)
}

/// Decodes a two-path payload produced by [`encode_two_path_payload`].
///
/// Requires `payload.len() <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY`, both lengths
/// `<= VFS_IPC_PATH_CAPACITY`, and `4 + first_len + second_len == payload.len()`.
pub fn decode_two_path_payload(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    if payload.len() < 4 || payload.len() > VFS_IPC_REQUEST_PAYLOAD_CAPACITY {
        return None;
    }
    let first_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let second_len = u16::from_le_bytes([payload[2], payload[3]]) as usize;
    if first_len > VFS_IPC_PATH_CAPACITY || second_len > VFS_IPC_PATH_CAPACITY {
        return None;
    }
    let total = 4usize.checked_add(first_len)?.checked_add(second_len)?;
    if total != payload.len() {
        return None;
    }
    let mid = 4 + first_len;
    Some((&payload[4..mid], &payload[mid..]))
}

#[cfg(kani)]
mod vfs_payload_verification {
    use super::*;

    /// A two-path payload is admitted only when its two declared lengths are
    /// bounded and tile the buffer exactly, and the returned slices are the
    /// bytes the lengths name: no declared length can read past the payload.
    #[kani::proof]
    fn two_path_payload_decodes_only_an_exact_bounded_tiling() {
        let bytes: [u8; VFS_IPC_REQUEST_PAYLOAD_CAPACITY + 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let payload = &bytes[..len];
        let decoded = decode_two_path_payload(payload);
        kani::cover!(decoded.is_some());
        kani::cover!(decoded.is_none() && len >= 4 && len <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
        kani::cover!(len > VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
        if len > VFS_IPC_REQUEST_PAYLOAD_CAPACITY || len < 4 {
            assert!(decoded.is_none());
        }
        if let Some((first, second)) = decoded {
            let first_len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
            let second_len = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
            assert!(len >= 4 && len <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
            assert!(first.len() == first_len && second.len() == second_len);
            assert!(first_len <= VFS_IPC_PATH_CAPACITY && second_len <= VFS_IPC_PATH_CAPACITY);
            assert!(4 + first_len + second_len == len);
            assert!(first.as_ptr() == payload[4..].as_ptr());
        }
    }

    /// Encode then decode returns the same two paths, and an encode that
    /// succeeded wrote exactly the length it reported inside `out`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn two_path_payload_round_trips_and_never_writes_past_the_reported_length() {
        let first_bytes: [u8; 3] = kani::any();
        let second_bytes: [u8; 3] = kani::any();
        let first_len: usize = kani::any();
        let second_len: usize = kani::any();
        kani::assume(first_len <= 3 && second_len <= 3);
        let first = &first_bytes[..first_len];
        let second = &second_bytes[..second_len];
        let mut out = [0xA5_u8; 10];
        let out_len: usize = kani::any();
        kani::assume(out_len <= out.len());
        let encoded = encode_two_path_payload(first, second, &mut out[..out_len]);
        kani::cover!(encoded.is_some());
        kani::cover!(encoded.is_none());
        match encoded {
            Some(total) => {
                assert!(total == 4 + first_len + second_len && total <= out_len);
                let Some((a, b)) = decode_two_path_payload(&out[..total]) else {
                    panic!("an encoded payload must decode");
                };
                assert!(a.len() == first_len && b.len() == second_len);
                let mut index = 0;
                while index < first_len {
                    assert!(a[index] == first[index]);
                    index += 1;
                }
                let mut index = 0;
                while index < second_len {
                    assert!(b[index] == second[index]);
                    index += 1;
                }
                // Bytes beyond the reported length are untouched.
                let mut index = total;
                while index < out.len() {
                    assert!(out[index] == 0xA5);
                    index += 1;
                }
            }
            None => assert!(4 + first_len + second_len > out_len),
        }
    }

    /// An exact control reply is admitted only for an operation whose payload
    /// the table bounds, and the admitted frame always fits the response
    /// payload buffer it will be copied into.
    #[kani::proof]
    fn exact_control_reply_length_is_per_operation_and_fits_the_response_buffer() {
        let op: u16 = kani::any();
        let payload_len: u32 = kani::any();
        let frame = vfs_exact_control_reply_len(op, payload_len);
        kani::cover!(frame.is_some());
        kani::cover!(frame.is_none());
        if let Some(total) = frame {
            assert!(total == VFS_IPC_RESPONSE_HEADER_BYTES + payload_len as usize);
            assert!(payload_len as usize <= VFS_IPC_PAYLOAD_CAPACITY);
            if matches!(op, VFS_IPC_OP_CLOSE | VFS_IPC_OP_WRITE | VFS_IPC_OP_PWRITE64 | VFS_IPC_OP_FSYNC | VFS_IPC_OP_LSEEK | VFS_IPC_OP_ACCESS) {
                assert!(payload_len == 0);
            }
            if op == VFS_IPC_OP_OPENAT {
                assert!(payload_len as usize <= VFS_IPC_PATH_CAPACITY);
            }
            if op == VFS_IPC_OP_FSTAT || op == VFS_IPC_OP_NEWFSTATAT {
                assert!(payload_len == 0 || payload_len as usize == LINUX_STAT_SIZE);
            }
        }
        if payload_len as usize > VFS_IPC_PAYLOAD_CAPACITY {
            assert!(frame.is_none());
        }
    }

    /// A small read reply borrows its bytes only from an exact, well-framed
    /// response: version, operation, zero reserved, declared length equal to
    /// the bytes present and no more than was requested, and a success value
    /// that equals the length.
    #[kani::proof]
    fn small_read_reply_is_borrowed_only_from_an_exact_frame() {
        let bytes: [u8; VFS_IPC_RESPONSE_HEADER_BYTES + 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let wanted: u64 = kani::any();
        let reply = decode_vfs_small_read(&bytes[..len], wanted);
        kani::cover!(reply.is_some());
        kani::cover!(reply.is_none() && len >= VFS_IPC_RESPONSE_HEADER_BYTES);
        if let Some((status, data)) = reply {
            assert!(len >= VFS_IPC_RESPONSE_HEADER_BYTES);
            assert!(data.len() == len - VFS_IPC_RESPONSE_HEADER_BYTES);
            assert!(data.len() as u64 <= wanted && data.len() <= VFS_SMALL_READ_MAX_BYTES);
            assert!(status != 0 || data.len() < 5);
            if status != 0 {
                assert!(data.is_empty());
            }
        }
    }
}

