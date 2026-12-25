//! Linux/Win32 syscall-offload operation codes, Win32 offload policy, and VFS op numbers.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

pub const SYSCALL_OFFLOAD_ABI_VERSION: u16 = 1;
pub const SYSCALL_OFFLOAD_OP_LINUX_STATX: u16 = 1;
pub const SYSCALL_OFFLOAD_OP_LINUX_NEWFSTATAT: u16 = 2;
pub const SYSCALL_OFFLOAD_OP_LINUX_READLINKAT: u16 = 3;
pub const SYSCALL_OFFLOAD_OP_LINUX_ACCESS: u16 = 4;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETCWD: u16 = 5;
pub const SYSCALL_OFFLOAD_OP_LINUX_CHDIR: u16 = 6;
pub const SYSCALL_OFFLOAD_OP_LINUX_MKDIR: u16 = 7;
pub const SYSCALL_OFFLOAD_OP_LINUX_UNAME: u16 = 8;
pub const SYSCALL_OFFLOAD_OP_LINUX_PRLIMIT64: u16 = 9;
pub const SYSCALL_OFFLOAD_OP_LINUX_SCHED_GETAFFINITY: u16 = 10;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETUID: u16 = 11;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETGID: u16 = 12;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETEUID: u16 = 13;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETEGID: u16 = 14;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETUID: u16 = 15;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETGID: u16 = 16;
pub const SYSCALL_OFFLOAD_OP_LINUX_OPENAT: u16 = 17;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETDENTS64: u16 = 18;
pub const SYSCALL_OFFLOAD_OP_LINUX_CLOSE: u16 = 19;
pub const SYSCALL_OFFLOAD_OP_LINUX_DUP: u16 = 20;
pub const SYSCALL_OFFLOAD_OP_LINUX_FCNTL: u16 = 21;
pub const SYSCALL_OFFLOAD_OP_LINUX_MOUNT: u16 = 22;
pub const SYSCALL_OFFLOAD_OP_LINUX_UMOUNT2: u16 = 23;
pub const SYSCALL_OFFLOAD_OP_LINUX_UNLINKAT: u16 = 24;
pub const SYSCALL_OFFLOAD_OP_LINUX_UMASK: u16 = 25;
/// Read the current umask without changing it (UMASK requests only).
pub const SYSCALL_OFFLOAD_UMASK_QUERY: u64 = 1;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETRANDOM: u16 = 26;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPPID: u16 = 27;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPGID: u16 = 28;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETPGID: u16 = 29;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETSID: u16 = 30;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETSID: u16 = 31;
pub const SYSCALL_OFFLOAD_OP_LINUX_SOCKET: u16 = 32;
pub const SYSCALL_OFFLOAD_OP_LINUX_SOCKETPAIR: u16 = 33;
pub const SYSCALL_OFFLOAD_OP_LINUX_BIND: u16 = 34;
pub const SYSCALL_OFFLOAD_OP_LINUX_LISTEN: u16 = 35;
pub const SYSCALL_OFFLOAD_OP_LINUX_ACCEPT: u16 = 36;
pub const SYSCALL_OFFLOAD_OP_LINUX_CONNECT: u16 = 37;
pub const SYSCALL_OFFLOAD_OP_LINUX_SENDTO: u16 = 38;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETSOCKNAME: u16 = 39;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPEERNAME: u16 = 40;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETSOCKOPT: u16 = 41;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETSOCKOPT: u16 = 42;
pub const SYSCALL_OFFLOAD_OP_LINUX_SHUTDOWN: u16 = 43;
pub const SYSCALL_OFFLOAD_OP_LINUX_SENDMSG: u16 = 44;
pub const SYSCALL_OFFLOAD_OP_LINUX_RECVMSG: u16 = 45;
pub const SYSCALL_OFFLOAD_OP_LINUX_RECVFROM: u16 = 46;
pub const SYSCALL_OFFLOAD_OP_LINUX_WAIT4: u16 = 47;
pub const SYSCALL_OFFLOAD_OP_LINUX_IOCTL: u16 = 48;
pub const SYSCALL_OFFLOAD_OP_LINUX_RT_SIGACTION: u16 = 49;
pub const SYSCALL_OFFLOAD_OP_LINUX_RT_SIGPROCMASK: u16 = 50;
// Operations 51..=53 are permanently retired. Clock reads and finite sleeps
// are timer/scheduler substrate; their fixed ABI envelopes are validated
// locally and must not depend on a policy-service round trip.
// Operations 54..=56 (robust list, rseq) are permanently retired: thread
// start metadata is kernel-local state and must not depend on a policy service.
pub const SYSCALL_OFFLOAD_OP_LINUX_MADVISE: u16 = 57;
pub const SYSCALL_OFFLOAD_OP_LINUX_SIGALTSTACK: u16 = 58;
pub const SYSCALL_OFFLOAD_OP_LINUX_BRK: u16 = 59;
pub const SYSCALL_OFFLOAD_OP_LINUX_MMAP: u16 = 60;
pub const SYSCALL_OFFLOAD_OP_LINUX_MPROTECT: u16 = 61;
pub const SYSCALL_OFFLOAD_OP_LINUX_MUNMAP: u16 = 62;
pub const SYSCALL_OFFLOAD_OP_LINUX_MEMFD_CREATE: u16 = 63;
// Operation 64 is permanently retired with the module-load policy ABI.
pub const SYSCALL_OFFLOAD_OP_LINUX_PROCESS_EXIT: u16 = 65;
// Operation 66 is permanently retired: futex opcode/flag admission is an
// inseparable part of the ring0 scheduler wait/wake substrate and must never
// synchronously depend on a policy service.
// Operation 67 is permanently retired: arch_prctl admission is a pure
// address-range check owned by the kernel.
pub const SYSCALL_OFFLOAD_OP_LINUX_POLL_SOCKET: u16 = 68;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETRESUID: u16 = 70;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETRESGID: u16 = 71;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETGROUPS: u16 = 72;
pub const SYSCALL_OFFLOAD_OP_LINUX_GETPRIORITY: u16 = 73;
pub const SYSCALL_OFFLOAD_OP_LINUX_SETPRIORITY: u16 = 74;
/// `setresuid(2)`: `arg0..arg2` = real, effective, saved (`u32::MAX` = -1).
pub const SYSCALL_OFFLOAD_OP_LINUX_SETRESUID: u16 = 76;
/// `setresgid(2)`: same layout as [`SYSCALL_OFFLOAD_OP_LINUX_SETRESUID`].
pub const SYSCALL_OFFLOAD_OP_LINUX_SETRESGID: u16 = 77;
/// `setreuid(2)`: `arg0..arg1` = real, effective (`u32::MAX` = -1); `arg2` = 0.
pub const SYSCALL_OFFLOAD_OP_LINUX_SETREUID: u16 = 78;
/// `setregid(2)`: same layout as [`SYSCALL_OFFLOAD_OP_LINUX_SETREUID`].
pub const SYSCALL_OFFLOAD_OP_LINUX_SETREGID: u16 = 79;
/// `mremap(2)` mapping policy. Rides the compact address-space frame:
/// `addr` = old address, `len` = old length, `offset` = new length,
/// `flags` = `MREMAP_*`, `fd` = `MREMAP_FIXED` destination, `prot` = the
/// protection of the source's last mapped page (ring0 evidence for a source
/// that `syscalld` never recorded) | `MREMAP_SOURCE_*` bits.
pub const SYSCALL_OFFLOAD_OP_LINUX_MREMAP: u16 = 75;
/// `prot` bit: every byte of the source range is covered by ring0 pager VMAs
/// and every one of them is anonymous private memory.
pub const MREMAP_SOURCE_ANON_PRIVATE: u32 = 1 << 8;
/// `prot` bit: part of the source range is covered by no ring0 pager VMA
/// (reserved-only policy records, ELF image, heap or stack).
pub const MREMAP_SOURCE_HAS_HOLES: u32 = 1 << 9;
pub const WIN32_SYSCALL_OFFLOAD_ABI_VERSION: u16 = 1;
pub const SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE: u16 = 80;
pub const SYSCALL_OFFLOAD_OP_WIN32_READ_FILE: u16 = 81;
pub const SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION: u16 = 82;
pub const SYSCALL_OFFLOAD_OP_WIN32_CLOSE: u16 = 83;
pub const SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE: u16 = 84;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_CONSOLE_MODE: u16 = 85;
pub const SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS: u16 = 86;
pub const SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY: u16 = 87;
pub const SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY: u16 = 88;
pub const SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY: u16 = 89;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY: u16 = 90;
pub const SYSCALL_OFFLOAD_OP_WIN32_OPEN_FILE: u16 = 96;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_FILE: u16 = 97;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_FILE: u16 = 98;
pub const SYSCALL_OFFLOAD_OP_WIN32_CREATE_SECTION: u16 = 99;
pub const SYSCALL_OFFLOAD_OP_WIN32_MAP_VIEW: u16 = 100;
pub const SYSCALL_OFFLOAD_OP_WIN32_UNMAP_VIEW: u16 = 101;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_PROCESS: u16 = 102;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_PROCESS: u16 = 103;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_THREAD: u16 = 104;
pub const SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_THREAD: u16 = 105;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_TIME: u16 = 106;
pub const SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE: u16 = 107;
pub const SYSCALL_OFFLOAD_OP_WIN32_OPEN_KEY: u16 = 108;
pub const SYSCALL_OFFLOAD_OP_WIN32_CREATE_EVENT: u16 = 109;
pub const SYSCALL_OFFLOAD_OP_WIN32_WAIT_OBJECT: u16 = 110;
pub const SYSCALL_OFFLOAD_OP_WIN32_CONTINUE: u16 = 111;
pub const SYSCALL_OFFLOAD_OP_WIN32_YIELD: u16 = 112;
pub const SYSCALL_OFFLOAD_OP_WIN32_INIT_NLS: u16 = 113;
pub const SYSCALL_OFFLOAD_OP_WIN32_GET_NLS_SECTION: u16 = 114;
pub const SYSCALL_OFFLOAD_OP_WIN32_DEVICE_IOCTL: u16 = 115;
pub const SYSCALL_OFFLOAD_OP_WIN32_DUPLICATE_OBJECT: u16 = 116;
pub const SYSCALL_OFFLOAD_OP_WIN32_TERMINATE_THREAD: u16 = 117;
pub const SYSCALL_OFFLOAD_PATH_CAPACITY: usize = 256;

/// How `syscalld` treats one Win32 offload op.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Win32OffloadPolicy {
    /// `syscalld` runs a real validator for this op; the kernel must ask it.
    /// The check needs state the kernel stamps into the request (the online
    /// CPU mask), so it cannot be evaluated by the asker.
    Validated,
    /// The check is a pure function of the request and lives in
    /// `crate::win32_admission::win32_static_admission`. The kernel evaluates
    /// that same function inline instead of paying a Ring0 -> `syscalld` ->
    /// Ring0 round trip, and `syscalld` evaluates it for requests it receives.
    Static,
    /// `syscalld` admits the op without inspecting the request, so asking
    /// would only cost a Ring0 -> Ring3 -> Ring0 round trip.
    Unconditional,
    /// Not a Win32 offload op; `syscalld` refuses it.
    Unknown,
}

/// Single source of truth for which Win32 offload ops carry policy. Both the
/// kernel (to skip the round trip) and `syscalld` (to dispatch) match on it, so
/// an op cannot silently become unconditional on one side only.
pub const fn win32_offload_policy(op: u16) -> Win32OffloadPolicy {
    use Win32OffloadPolicy::{Static, Unconditional, Unknown, Validated};
    match op {
        SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_READ_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_CLOSE
        | SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE
        | SYSCALL_OFFLOAD_OP_WIN32_SET_CONSOLE_MODE
        | SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY
        | SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY
        | SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY => Static,
        SYSCALL_OFFLOAD_OP_WIN32_QUERY_SYSTEM_INFORMATION
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_PROCESS_AFFINITY
        | SYSCALL_OFFLOAD_OP_WIN32_SET_PROCESS_AFFINITY
        | SYSCALL_OFFLOAD_OP_WIN32_SET_THREAD_AFFINITY
        | SYSCALL_OFFLOAD_OP_WIN32_GET_CURRENT_PROCESSOR_NUMBER => Validated,
        SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION
        | SYSCALL_OFFLOAD_OP_WIN32_YIELD
        | SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS
        | SYSCALL_OFFLOAD_OP_WIN32_TERMINATE_THREAD
        | SYSCALL_OFFLOAD_OP_WIN32_OPEN_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_SET_FILE
        | SYSCALL_OFFLOAD_OP_WIN32_CREATE_SECTION
        | SYSCALL_OFFLOAD_OP_WIN32_MAP_VIEW
        | SYSCALL_OFFLOAD_OP_WIN32_UNMAP_VIEW
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_PROCESS
        | SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_PROCESS
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_THREAD
        | SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_THREAD
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_TIME
        | SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE
        | SYSCALL_OFFLOAD_OP_WIN32_OPEN_KEY
        | SYSCALL_OFFLOAD_OP_WIN32_CREATE_EVENT
        | SYSCALL_OFFLOAD_OP_WIN32_WAIT_OBJECT
        | SYSCALL_OFFLOAD_OP_WIN32_CONTINUE
        | SYSCALL_OFFLOAD_OP_WIN32_INIT_NLS
        | SYSCALL_OFFLOAD_OP_WIN32_GET_NLS_SECTION
        | SYSCALL_OFFLOAD_OP_WIN32_DEVICE_IOCTL
        | SYSCALL_OFFLOAD_OP_WIN32_DUPLICATE_OBJECT => Unconditional,
        _ => Unknown,
    }
}
pub const SYSCALL_OFFLOAD_PAYLOAD_CAPACITY: usize = 0x200;
pub const SYSCALL_OFFLOAD_FAST_PAYLOAD_CAPACITY: usize = 32;
pub const MM_BROKER_ABI_VERSION: u16 = 3;
pub const MM_BROKER_OP_QUERY_LAYOUT: u16 = 1;
pub const MM_BROKER_OP_DESCRIBE_FD: u16 = 2;
pub const MM_BROKER_OP_MAP_ANON: u16 = 3;
pub const MM_BROKER_OP_MAP_FILE_PRIVATE: u16 = 4;
pub const MM_BROKER_OP_MAP_MEMFD_SHARED: u16 = 5;
pub const MM_BROKER_OP_MAP_DEVICE_SHARED: u16 = 6;
pub const MM_BROKER_OP_PROTECT: u16 = 7;
pub const MM_BROKER_OP_UNMAP: u16 = 8;
/// Advisory occupied geometry; address selection remains Ring3 policy.
pub const MM_BROKER_OP_QUERY_CONFLICT: u16 = 10;
/// Bind a file descriptor's open description to a sealed shared library object
/// after vfsd attests its backing file identity. A later `MAP_FILE_PRIVATE` of
/// that descriptor aliases the object's immutable frames copy-on-write.
pub const MM_BROKER_OP_BIND_LIBRARY: u16 = 11;
/// Atomically relocate `[addr, addr + len)` to `offset` (page-table leaves,
/// frame-ledger claims and pager VMAs move together; no byte is copied).
pub const MM_BROKER_OP_MOVE: u16 = 12;
/// Ensure the pages of a bound library object that a later `MAP_FILE_PRIVATE`
/// of `[offset, offset + len)` of `fd` would alias are resident. This is the
/// PREPARE step of a file-backed `mmap`: it reads from vfsd (bounded by
/// `deadline_ns`) but changes no address space, so its only residue is
/// shared cache fill that any later mapper reuses. Refused with
/// `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED` when the range cannot be made
/// resident; the caller then maps through the waiting eager path.
pub const MM_BROKER_OP_PREPARE_RESIDENT: u16 = 13;
/// `ProcessLoader`-only request to copy a regular executable on a Ring 0
/// kernel tmpfs mount (`/tmp`, `/dev/shm`, `/run`) into a fresh, terminally
/// sealed read-only memfd snapshot installed in the caller's fd table.
/// Returns `EOPNOTSUPP` when the canonical path does not resolve to kernel
/// tmpfs so callers never mask another filesystem's error or fall back.
pub const MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT: u16 = 14;
pub const MM_BROKER_FLAG_NONE: u32 = 0;
/// On a map operation: the commit must not wait on vfsd/storaged. A bound
/// library range that is not fully resident is refused with
/// `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED` before any side effect, and the caller
/// prepares again. Without the flag the broker may fill or copy synchronously.
pub const MM_BROKER_FLAG_NO_STORAGE_WAIT: u32 = 1 << 1;
/// Typed refusal that carries no side effect (`NotAccepted`): always safe to
/// retry the same operation. Deliberately outside the errno range so it can
/// never be confused with a Linux error; carried in a service reply `status`
/// and in a broker `-errno` result alike.
pub const SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED: i32 = 0x7ff0_0001;
/// Broker refusal of a `MM_BROKER_FLAG_NO_STORAGE_WAIT` map whose bound library
/// range is not fully resident: nothing was mapped, the caller prepares again.
/// Never leaves `syscalld`; a SLOW executor absorbs it.
pub const MM_BROKER_STATUS_NOT_RESIDENT: i32 = 0x7ff0_0002;
pub const MM_BROKER_MAP_READ: u64 = 1 << 0;
pub const MM_BROKER_MAP_WRITE: u64 = 1 << 1;
pub const MM_BROKER_MAP_EXEC: u64 = 1 << 2;
pub const MM_BROKER_MAP_PRIVATE: u64 = 1 << 3;
pub const MM_BROKER_MAP_RESERVE: u64 = 1 << 4;
pub const MM_BROKER_MAP_SHARED: u64 = 1 << 5;
pub const MM_BROKER_FD_KIND_NONE: u16 = 0;
pub const MM_BROKER_FD_KIND_FILE: u16 = 1;
pub const MM_BROKER_FD_KIND_MEMFD: u16 = 2;
pub const MM_BROKER_FD_KIND_DEVICE: u16 = 3;
pub const MM_BROKER_FD_KIND_DISPLAY_SURFACE: u16 = 4;
pub const MM_BROKER_FD_KIND_DEVICE_BUFFER: u16 = 5;
pub const MM_BROKER_FD_RIGHT_READ: u64 = 1 << 0;
pub const MM_BROKER_FD_RIGHT_WRITE: u64 = 1 << 1;
pub const MM_BROKER_FD_RIGHT_MAP: u64 = 1 << 2;
pub const MM_BROKER_PATH_CAPACITY: usize = 128;
pub const VFS_IPC_ABI_VERSION: u16 = 5;
pub const VFS_IPC_OP_OPENAT: u16 = 1;
pub const VFS_IPC_OP_CLOSE: u16 = 2;
pub const VFS_IPC_OP_DUP: u16 = 3;
/// Legacy cursor-mutating sequential read (retained for inotify / device reads;
/// sequential regular-file reads use stateless `PREAD64` / `BULK_READ`).
pub const VFS_IPC_OP_READ: u16 = 4;
pub const VFS_IPC_OP_WRITE: u16 = 5;
pub const VFS_IPC_OP_PREAD64: u16 = 6;
pub const VFS_IPC_OP_LSEEK: u16 = 7;
pub const VFS_IPC_OP_FSTAT: u16 = 8;
pub const VFS_IPC_OP_FTRUNCATE: u16 = 9;
pub const VFS_IPC_OP_GETDENTS64: u16 = 10;
pub const VFS_IPC_OP_FCNTL: u16 = 11;
/// Internal inode-bound reopen: remote_id is the pinned source, arg1 the
/// requested flags, arg2 a fresh kernel-minted description; OPENAT reply shape.
pub const VFS_FCNTL_REOPEN: u64 = 0x5255_0001;
pub const VFS_IPC_OP_STATX: u16 = 12;
pub const VFS_IPC_OP_NEWFSTATAT: u16 = 13;
pub const VFS_IPC_OP_READLINKAT: u16 = 14;
pub const VFS_IPC_OP_ACCESS: u16 = 15;
pub const VFS_IPC_OP_GETCWD: u16 = 16;
pub const VFS_IPC_OP_CHDIR: u16 = 17;
pub const VFS_IPC_OP_MKDIR: u16 = 18;
pub const VFS_IPC_OP_MOUNT: u16 = 19;
pub const VFS_IPC_OP_UMOUNT2: u16 = 20;
pub const VFS_IPC_OP_UNLINKAT: u16 = 21;
pub const VFS_IPC_OP_POLL_QUERY: u16 = 22;
pub const VFS_IPC_OP_LIFECYCLE: u16 = 23;
/// Settle a prepared cursor mutation after kernel user-copy succeeds or fails.
pub const VFS_IPC_OP_CURSOR_SETTLE: u16 = 24;
/// Acknowledge visibility of a successful tombstoning mutation so vfsd may
/// reclaim its durable replay record without breaking response-loss retries.
pub const VFS_IPC_OP_CHECKPOINT_ACK: u16 = 25;
/// Report the backing file identity of an open file description as one
/// `VfsFileIdentityWire` payload. Read-only metadata; changes no vfsd state.
pub const VFS_IPC_OP_FILE_IDENTITY: u16 = 26;
/// Pager-service-only whole-file read for the shared library cache. `path` names
/// an absolute file; `arg0` is a page-aligned offset and `arg1` the byte count
/// (at most `VFS_LIBRARY_READ_MAX_BYTES`). Background warm reads use zero
/// `arg2` and no payload. Fault fills set `arg2` to the exact CLOCK_MONOTONIC
/// request end and carry the expected `VfsFileIdentityWire` as their entire
/// payload. `arg3` remains reserved. The reply payload is a file identity
/// (all zero when not attested, `aux == 0`) followed by the bytes read;
/// `value` is the file length.
pub const VFS_IPC_OP_LIBRARY_READ: u16 = 27;
pub const VFS_IPC_OP_PWRITE64: u16 = 28;
pub const VFS_IPC_OP_FSYNC: u16 = 29;
pub const VFS_IPC_OP_RENAMEAT2: u16 = 30;
pub const VFS_IPC_OP_STATFS: u16 = 31;
pub const VFS_IPC_OP_SYMLINKAT: u16 = 32;
pub const VFS_IPC_OP_SET_ATTRS: u16 = 33;
