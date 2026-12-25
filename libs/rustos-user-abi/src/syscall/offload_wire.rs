//! Linux/Win32 syscall-offload and Win32 compat bulk/policy wire structures plus POSIX structs.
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
pub struct LinuxSyscallOffloadRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub parent_pid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub dirfd: u64,
    pub flags: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub mask: u32,
    pub path_len: u32,
    pub path: [u8; SYSCALL_OFFLOAD_PATH_CAPACITY],
}

/// Compact byte-only syscalld envelope for high-frequency operations whose
/// complete request and response are statically bounded by the IPC rendezvous
/// frame. Its distinct size is the wire discriminator; it does not alias or
/// weaken the full path-bearing request ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFastRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
}

/// Compact envelope for the address-space operations (`mmap`, `munmap`,
/// `mprotect`, `brk`), which carry no path and no payload and are among the
/// hottest offloads: every allocator growth, thread stack and loader mapping
/// pays one. The full request is larger than the IPC fast lane's inline frame,
/// so it always took the ordinary blocking transaction (heap-buffered request,
/// scheduler wake, context switch); a request this size takes the fast lane the
/// id getters already use. Like `LinuxSyscallOffloadFastRequest` its distinct
/// size is the wire discriminator, `pid`/`tid` must equal the kernel-stamped
/// sender, and it does not alias or weaken the full request ABI.
///
/// Field use by operation: `mmap` uses all of `addr`, `len`, `prot`, `flags`,
/// `fd` and `offset`; `munmap` uses `addr`, `len`; `mprotect` uses `addr`,
/// `len`, `prot`; `brk` uses `addr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFastMemRequest {
    pub version: u16,
    pub op: u16,
    pub prot: u32,
    pub pid: u64,
    pub tid: u64,
    pub addr: u64,
    pub len: u64,
    pub flags: u64,
    pub fd: u64,
    pub offset: u64,
    /// Kernel-issued lease ticket binding this request to the caller's exact
    /// process/MM generations. `syscalld` must echo it on every broker call it
    /// makes while serving the request.
    pub ticket: u64,
}

impl Default for LinuxSyscallOffloadRequest {
    fn default() -> Self {
        Self {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: SYSCALL_OFFLOAD_OP_LINUX_STATX,
            reserved0: 0,
            pid: 0,
            tid: 0,
            parent_pid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            dirfd: 0,
            flags: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            mask: 0,
            path_len: 0,
            path: [0; SYSCALL_OFFLOAD_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxSyscallOffloadResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub payload_len: u32,
    pub reserved0: u32,
    pub payload: [u8; SYSCALL_OFFLOAD_PAYLOAD_CAPACITY],
}

/// `mmap` of a descriptor whose mapping may wait on vfsd/storaged. It is the
/// compact address-space frame plus the caller's absolute deadline, so the
/// service can bound every nested wait by what remains of the caller's budget.
/// The kernel sends it over the queued (detachable) transport; `syscalld`
/// detaches it from its policy receive loop onto a bounded SLOW executor that
/// replies once. Its distinct size is the wire discriminator.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFileMapRequest {
    pub map: LinuxSyscallOffloadFastMemRequest,
    /// Absolute `CLOCK_MONOTONIC` nanoseconds at which the caller stops waiting.
    pub deadline_ns: u64,
    /// Must be zero. It also keeps this frame's size (88 B) distinct from every
    /// other request the service receives, which is the wire discriminator.
    pub reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinuxSyscallOffloadFastResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub payload_len: u32,
    pub reserved0: u32,
    pub payload: [u8; SYSCALL_OFFLOAD_FAST_PAYLOAD_CAPACITY],
}

impl Default for LinuxSyscallOffloadFastResponse {
    fn default() -> Self {
        Self {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: 0,
            status: 0,
            payload_len: 0,
            reserved0: 0,
            payload: [0; SYSCALL_OFFLOAD_FAST_PAYLOAD_CAPACITY],
        }
    }
}

impl Default for LinuxSyscallOffloadResponse {
    fn default() -> Self {
        Self {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: SYSCALL_OFFLOAD_OP_LINUX_STATX,
            status: 0,
            payload_len: 0,
            reserved0: 0,
            payload: [0; SYSCALL_OFFLOAD_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Win32SyscallOffloadRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Win32SyscallOffloadResponse {
    pub version: u16,
    pub op: u16,
    pub status: u32,
    pub result: u64,
    pub reserved0: u64,
}

pub const WIN32_COMPAT_POLICY_ABI_VERSION: u16 = 1;
pub const WIN32_COMPAT_OP_ADD_ATOM: u16 = 1;
pub const WIN32_COMPAT_OP_FIND_ATOM: u16 = 2;
pub const WIN32_COMPAT_OP_DELETE_ATOM: u16 = 3;
pub const WIN32_COMPAT_OP_QUERY_ATOM: u16 = 4;
pub const WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB: u16 = 5;
pub const WIN32_COMPAT_OP_LOCK_RANGE: u16 = 6;
pub const WIN32_COMPAT_OP_UNLOCK_RANGE: u16 = 7;
pub const WIN32_COMPAT_OP_RELEASE_FD_LOCKS: u16 = 8;
pub const WIN32_COMPAT_OP_ENCODE_DEVICE_MAP: u16 = 9;
pub const WIN32_COMPAT_OP_DRIVE_C_DIRS: u16 = 10;
pub const WIN32_COMPAT_OP_REG_APPLY_PLATFORM: u16 = 11;
pub const WIN32_COMPAT_OP_REG_OPEN_OR_CREATE_KEY: u16 = 12;
pub const WIN32_COMPAT_OP_REG_SET_VALUE: u16 = 13;
pub const WIN32_COMPAT_OP_REG_QUERY_VALUE: u16 = 14;
pub const WIN32_COMPAT_OP_REG_ENUM_VALUE: u16 = 15;
pub const WIN32_COMPAT_OP_REG_ENUM_KEY: u16 = 16;
pub const WIN32_COMPAT_OP_REG_QUERY_KEY: u16 = 17;
pub const WIN32_COMPAT_OP_REG_DELETE_KEY: u16 = 18;
pub const WIN32_COMPAT_OP_REG_DELETE_VALUE: u16 = 19;
pub const WIN32_COMPAT_OP_OBJ_DIR_QUERY: u16 = 20;
pub const WIN32_COMPAT_OP_SYMLINK_OPEN: u16 = 21;
pub const WIN32_COMPAT_OP_TOKEN_QUERY_INFO: u16 = 22;
pub const WIN32_COMPAT_OP_TOKEN_ADJUST_PRIVILEGES: u16 = 23;
pub const WIN32_COMPAT_OP_WILDCARD_MATCH: u16 = 24;
pub const WIN32_COMPAT_OP_BULK_FETCH_RESULT: u16 = 25;
pub const WIN32_COMPAT_PAYLOAD_CAPACITY: usize = 544;

/// Magic prefix (`"W3BK"`) for variable-length bulk policy frames carried over
/// `syscalld`'s 64 KiB `EndpointPayload` channel. Supports single-frame
/// transfers up to [`WIN32_COMPAT_BULK_MAX_CHUNK`] and multi-chunk transfers
/// up to [`WIN32_COMPAT_BULK_MAX_TOTAL`].
pub const WIN32_COMPAT_BULK_MAGIC: u32 = 0x5733_424B;
pub const WIN32_COMPAT_BULK_ABI_VERSION: u16 = 1;
pub const WIN32_COMPAT_BULK_MAX_CHUNK: usize = 60 * 1024;
pub const WIN32_COMPAT_BULK_MAX_TOTAL: usize = 1024 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatBulkHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub pid: u64,
    pub tid: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub total_len: u32,
    pub offset: u32,
    pub chunk_len: u32,
    pub flags: u32,
}

impl Win32CompatBulkHeader {
    /// A rendezvous reply is pinned to the receiving task. Only these short,
    /// single-frame operations are guaranteed to finish on that task in
    /// syscalld. Small requests can still scan the registry, match a pattern
    /// or fetch a full result chunk. New ops default to detachable transport.
    pub const fn receive_thread_eligible(&self) -> bool {
        self.offset == 0
            && self.chunk_len == self.total_len
            && self.chunk_len <= 4096
            && matches!(
                self.op,
                WIN32_COMPAT_OP_ADD_ATOM
                    | WIN32_COMPAT_OP_FIND_ATOM
                    | WIN32_COMPAT_OP_DELETE_ATOM
                    | WIN32_COMPAT_OP_QUERY_ATOM
                    | WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB
                    | WIN32_COMPAT_OP_ENCODE_DEVICE_MAP
                    | WIN32_COMPAT_OP_TOKEN_QUERY_INFO
                    | WIN32_COMPAT_OP_LOCK_RANGE
                    | WIN32_COMPAT_OP_UNLOCK_RANGE
                    | WIN32_COMPAT_OP_RELEASE_FD_LOCKS
            )
    }
}

impl Default for Win32CompatBulkHeader {
    fn default() -> Self {
        Self {
            magic: WIN32_COMPAT_BULK_MAGIC,
            version: WIN32_COMPAT_BULK_ABI_VERSION,
            op: 0,
            pid: 0,
            tid: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            total_len: 0,
            offset: 0,
            chunk_len: 0,
            flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatBulkResponseHeader {
    pub magic: u32,
    pub version: u16,
    pub op: u16,
    pub ntstatus: u64,
    pub value0: u64,
    pub value1: u64,
    pub total_len: u32,
    pub offset: u32,
    pub chunk_len: u32,
    pub flags: u32,
}

impl Default for Win32CompatBulkResponseHeader {
    fn default() -> Self {
        Self {
            magic: WIN32_COMPAT_BULK_MAGIC,
            version: WIN32_COMPAT_BULK_ABI_VERSION,
            op: 0,
            ntstatus: 0,
            value0: 0,
            value1: 0,
            total_len: 0,
            offset: 0,
            chunk_len: 0,
            flags: 0,
        }
    }
}

/// General Win32 compatibility policy request served by `syscalld`.
/// Distinct fixed size from `LinuxSyscallOffload*`, `Win32SyscallOffload*`,
/// and `CommercialMaxProtocolRequest` so `syscalld` can dispatch by size while
/// remaining a general-purpose policy service (not Win32-only).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatPolicyRequest {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub pid: u64,
    pub tid: u64,
    pub arg0: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; WIN32_COMPAT_PAYLOAD_CAPACITY],
}

impl Default for Win32CompatPolicyRequest {
    fn default() -> Self {
        Self {
            version: WIN32_COMPAT_POLICY_ABI_VERSION,
            op: 0,
            reserved0: 0,
            pid: 0,
            tid: 0,
            arg0: 0,
            payload_len: 0,
            reserved1: 0,
            payload: [0; WIN32_COMPAT_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32CompatPolicyResponse {
    pub version: u16,
    pub op: u16,
    pub reserved0: u32,
    pub ntstatus: u64,
    pub value0: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; WIN32_COMPAT_PAYLOAD_CAPACITY],
}

impl Default for Win32CompatPolicyResponse {
    fn default() -> Self {
        Self {
            version: WIN32_COMPAT_POLICY_ABI_VERSION,
            op: 0,
            reserved0: 0,
            ntstatus: 0,
            value0: 0,
            payload_len: 0,
            reserved1: 0,
            payload: [0; WIN32_COMPAT_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxRlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxTimespecWire {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSigActionWire {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

