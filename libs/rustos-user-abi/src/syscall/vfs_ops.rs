//! VFS attribute/mknod/close-ack operations and waitset broker wire validators.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

/// SET_ATTRS time selection bits. NOW is resolved by vfsd, not the caller.
pub const VFS_ATTR_ATIME: u64 = 1;
pub const VFS_ATTR_MTIME: u64 = 2;
pub const VFS_ATTR_ATIME_NOW: u64 = 16;
pub const VFS_ATTR_MTIME_NOW: u64 = 32;
// ---- BEGIN vfsd memory-filesystem ops (mknod/chmod/fchmod/fallocate) ----
// All reuse the `VfsIpcRequest` header (no new wire struct); the unprefixed
// `arg*` meanings below are the contract. Ownership of a created node comes
// from the request's `euid`/`egid`; `mode` is already umask-adjusted.
/// `mknodat(dirfd, path, mode, dev)`: `dirfd`/`path` as `OPENAT`, `arg0` is the
/// full `st_mode` (file-type bits + permissions), `arg1` is `dev` (ignored).
/// Only `VFS_MKNOD_S_IFSOCK` (the `bind(2)` name of an `AF_UNIX` socket) and
/// `VFS_MKNOD_S_IFREG` create a node; `S_IFIFO` is `EOPNOTSUPP`, `S_IFCHR` and
/// `S_IFBLK` are `EPERM`. An existing name is `EEXIST`. No handle is returned.
/// On socket creation, `value`/`aux` carry the exact mount id and node id
/// from the create transaction, not from a subsequent pathname lookup.
pub const VFS_IPC_OP_MKNOD: u16 = 34;
/// `fchmodat(dirfd, path, mode)`: `dirfd`/`path` as `OPENAT`, `arg0` the new
/// permission bits (only `07777` is kept). Follows a trailing symlink.
pub const VFS_IPC_OP_CHMOD: u16 = 35;
/// `fchmod(fd, mode)`: `remote_id` names the open description, `arg0` is the
/// new permission bits. Works on a file that was unlinked while open.
pub const VFS_IPC_OP_FCHMOD: u16 = 36;
/// `fallocate(fd, mode, offset, len)`: `remote_id` names the open description,
/// `arg0` is the mode (`0` or `VFS_FALLOC_FL_KEEP_SIZE`), `arg1` the offset
/// and `arg2` the length. The reply `value` is the resulting file length.
/// `PUNCH_HOLE` and every other mode are `EOPNOTSUPP`.
pub const VFS_IPC_OP_FALLOCATE: u16 = 37;
pub const VFS_FALLOC_FL_KEEP_SIZE: u64 = 0x01;
pub const VFS_FALLOC_FL_PUNCH_HOLE: u64 = 0x02;
/// Retired VFS IPC AF_UNIX delegation marker. Reserved, never reinterpreted;
/// vfsd rejects requests carrying this bit. Kernel compat now owns AF_UNIX.
pub const VFS_REQUEST_FLAG_NETD_SOCKET_NODE: u32 = 0x8000_0000;
pub const VFS_MKNOD_S_IFMT: u64 = 0o170000;
pub const VFS_MKNOD_S_IFSOCK: u64 = 0o140000;
pub const VFS_MKNOD_S_IFREG: u64 = 0o100000;
pub const VFS_MKNOD_S_IFBLK: u64 = 0o060000;
pub const VFS_MKNOD_S_IFCHR: u64 = 0o020000;
pub const VFS_MKNOD_S_IFIFO: u64 = 0o010000;

/// What a `VFS_IPC_OP_MKNOD` mode asks for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VfsMknodKind {
    Regular,
    Socket,
    Fifo,
    Device,
}

/// Classifies the file-type bits of a `mknod` mode (`0` means regular, as in
/// Linux). Returns `None` for an invalid type.
pub const fn vfs_mknod_kind(mode: u64) -> Option<VfsMknodKind> {
    match mode & VFS_MKNOD_S_IFMT {
        0 | VFS_MKNOD_S_IFREG => Some(VfsMknodKind::Regular),
        VFS_MKNOD_S_IFSOCK => Some(VfsMknodKind::Socket),
        VFS_MKNOD_S_IFIFO => Some(VfsMknodKind::Fifo),
        VFS_MKNOD_S_IFCHR | VFS_MKNOD_S_IFBLK => Some(VfsMknodKind::Device),
        _ => None,
    }
}

/// Decoded `fallocate` mode: `Some(keep_size)` for the supported modes.
pub const fn vfs_fallocate_keep_size(mode: u64) -> Option<bool> {
    match mode {
        0 => Some(false),
        VFS_FALLOC_FL_KEEP_SIZE => Some(true),
        _ => None,
    }
}
// ---- END vfsd memory-filesystem ops ----
// ---- BEGIN vfsd ownership and hard-link ops (chown family, linkat) ----
// Reuse the `VfsIpcRequest` header; the `arg*` meanings below are the contract.
/// `fchownat(dirfd, path, uid, gid, flags)`: `dirfd`/`path` as `OPENAT`;
/// `arg0` is the new owner and `arg1` the new group, each `VFS_ID_UNCHANGED`
/// for "leave alone". `flags & VFS_CHOWN_FLAG_NOFOLLOW` changes the owner of a
/// trailing symlink itself (`lchown`). vfsd applies the credential rules from
/// the request's `euid`/`egid`: only `euid == 0` changes an owner; the owner
/// may change the group to its own `egid` or `gid` (the kernel keeps no
/// supplementary groups). A volume without POSIX ownership accepts only a
/// request that matches what it reports (owner 0, group 0) and answers
/// `EPERM` otherwise, as Linux vfat does.
pub const VFS_IPC_OP_CHOWN: u16 = 40;
/// `fchown(fd, uid, gid)`: `remote_id` names the open description, `arg0` and
/// `arg1` as `VFS_IPC_OP_CHOWN`. Works on a file unlinked while open.
pub const VFS_IPC_OP_FCHOWN: u16 = 41;
/// `linkat(olddirfd, oldpath, newdirfd, newpath, flags)`: the two-path payload
/// (`encode_two_path_payload(old, new)`) as `RENAMEAT2`; `dirfd`/`remote_id`
/// base the old path, `arg0` is `newdirfd` and `arg2` its remote id, `arg1`
/// the `AT_SYMLINK_FOLLOW` flag word. With `VFS_LINKAT_FLAG_SOURCE_DESCRIPTION`
/// in `flags` the old path is empty and `remote_id` names the open description
/// whose node gets the new name (`O_TMPFILE` and `/proc/self/fd/N` links).
/// Hard links exist only on volumes with POSIX nodes (`EPERM` elsewhere, as
/// Linux vfat); a link across mounts is `EXDEV`; a directory is `EPERM`.
pub const VFS_IPC_OP_LINKAT: u16 = 42;
pub const VFS_IPC_OP_INOTIFY_INIT: u16 = 43;
pub const VFS_IPC_OP_INOTIFY_ADD_WATCH: u16 = 44;
pub const VFS_IPC_OP_INOTIFY_RM_WATCH: u16 = 45;
/// Positioned bulk read returning file bytes via a transferred sealed memfd.
///
/// Reuses `VfsIpcRequest` (`remote_id`, `arg0` = file offset, `arg1` = byte
/// count in `1..=VFS_BULK_READ_MAX_BYTES`) and replies with one 32-byte
/// `VfsBulkReadResponse`. When `status == 0 && bytes_read > 0`, the reply
/// carries exactly one sealed read-only memfd handle containing `bytes_read`
/// bytes at offset 0; on EOF (`bytes_read == 0`) or error, zero handles are
/// transferred. Callers MUST use the queued handle-receiving transport so
/// `vfsd` can reply from a transient worker thread without head-of-line
/// blocking its receive loop.
pub const VFS_IPC_OP_BULK_READ: u16 = 46;
/// Kernel maintenance publishes at most this many already-observed CLOSEs
/// at once. A reply bit acknowledges the corresponding exact receipt.
pub const VFS_IPC_OP_CHECKPOINT_ACK_BATCH: u16 = 47;
/// Poll/arm Windows `NtNotifyChangeDirectoryFile` watch events on an open directory.
pub const VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL: u16 = 48;
/// Follow the path, require a socket writable by the effective caller and
/// return its mount and node identity (`value`/`aux`). No descriptor or payload.
pub const VFS_IPC_OP_UNIX_SOCKET_LOOKUP: u16 = 49;
/// Unlink a name only if it still names the supplied socket (mount in `arg1`,
/// node in `arg2`) and the ordinary parent and sticky-directory checks pass.
pub const VFS_IPC_OP_UNIX_SOCKET_ROLLBACK: u16 = 50;
pub const VFS_CLOSE_ACK_BATCH_MAX: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VfsCloseAck {
    pub remote_id: u64,
    pub operation_hi: u64,
    pub operation_lo: u64,
}

impl VfsCloseAck {
    pub const BYTES: usize = 24;

    pub fn to_bytes(self) -> [u8; Self::BYTES] {
        let mut out = [0; Self::BYTES];
        out[..8].copy_from_slice(&self.remote_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.operation_hi.to_le_bytes());
        out[16..].copy_from_slice(&self.operation_lo.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let result = Self {
            remote_id: u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?),
            operation_hi: u64::from_le_bytes(bytes.get(8..16)?.try_into().ok()?),
            operation_lo: u64::from_le_bytes(bytes.get(16..)?.try_into().ok()?),
        };
        (result.remote_id != 0 && (result.operation_hi != 0 || result.operation_lo != 0))
            .then_some(result)
    }
}

const _: () = assert!(VFS_CLOSE_ACK_BATCH_MAX * VfsCloseAck::BYTES <= VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
/// Minimum read size where callers prefer `VFS_IPC_OP_BULK_READ` over inline `PREAD64`.
pub const VFS_BULK_READ_MIN_BYTES: usize = 256 * 1024;
/// Maximum bytes transferred in one `VFS_IPC_OP_BULK_READ` call (4 MiB).
pub const VFS_BULK_READ_MAX_BYTES: usize = 4 * 1024 * 1024;
/// "Leave this id unchanged" in `VFS_IPC_OP_CHOWN`/`FCHOWN` (`(uid_t)-1`).
pub const VFS_ID_UNCHANGED: u64 = 0xFFFF_FFFF;
/// `VfsIpcRequest::flags` bit of `VFS_IPC_OP_CHOWN`: do not follow a final symlink.
pub const VFS_CHOWN_FLAG_NOFOLLOW: u32 = 1;
/// `VfsIpcRequest::flags` bit of `VFS_IPC_OP_LINKAT`: link the open description.
pub const VFS_LINKAT_FLAG_SOURCE_DESCRIPTION: u32 = 1;
// ---- END vfsd ownership and hard-link ops ----
/// Maximum bytes a single `VFS_IPC_OP_LIBRARY_READ` reply may carry.
/// Fits 15 pages (60 KiB) plus `VfsFileIdentityWire` inside
/// `VFS_IPC_PAYLOAD_CAPACITY` (65,496 B) and within `PAGER_FAULT_RUN_PAGES_MAX`.
pub const VFS_LIBRARY_READ_MAX_BYTES: usize = 15 * 4096;
pub const VFS_CURSOR_SETTLE_COMMIT: u64 = 1;
pub const VFS_CURSOR_SETTLE_CANCEL: u64 = 2;
/// Reconcile a kernel-owned regular-file `RemoteVfsOpenDescription` cursor to
/// `vfsd` (`arg0 = kernel_cursor`, `response.value = settled cursor`).
pub const VFS_CURSOR_SETTLE_SYNC: u64 = 3;
/// `VfsIpcRequest::flags` bit for `VFS_IPC_OP_LSEEK`: `arg2` carries the live
/// kernel cursor so `SEEK_CUR` computes relative to it and settles `rootd`.
pub const VFS_LSEEK_FLAG_SYNC_CURSOR: u32 = 1 << 0;
/// For a locally admitted regular-file SEEK_END, only calculate the target
/// from current provider metadata. The kernel owns the resulting position;
/// the provider must neither update nor checkpoint its cursor on this call.
pub const VFS_LSEEK_FLAG_QUERY_END: u32 = 1 << 1;
/// Calculate a directory seek without changing the provider cursor.
pub const VFS_LSEEK_FLAG_QUERY_DIR: u32 = 1 << 2;
/// GETDENTS64 takes an exclusive cookie in arg0 and returns the next cookie
/// in aux. Neither response nor fault changes any service cursor/checkpoint.
pub const VFS_GETDENTS_FLAG_POSITIONED: u32 = 1 << 0;
/// `VfsIpcRequest::flags` bit for `VFS_IPC_OP_WRITE`: `arg0` carries the live
/// kernel cursor for non-`O_APPEND` writes and `response.aux` returns the
/// updated durable cursor.
pub const VFS_WRITE_FLAG_CURSOR_SYNC: u32 = 1 << 0;
/// Stateless `PREAD64` reads up to `VFS_IPC_PAYLOAD_CAPACITY` can request a
/// header followed by exact payload instead of a zero-padded 64 KiB reply.
pub const VFS_PREAD_FLAG_SMALL_REPLY: u32 = 1 << 0;
/// Optional `PREAD64` arg2 hint: the kernel is reading at a live file cursor.
/// This does not change the positioned operation, its arguments, or framing.
pub const VFS_PREAD_HINT_SEQUENTIAL: u64 = 1;
/// Opt in to short metadata replies using the previously unused `arg3`.
pub const VFS_METADATA_REPLY_EXACT: u64 = 1;
pub const VFS_SMALL_READ_MAX_BYTES: usize = VFS_IPC_PAYLOAD_CAPACITY;
/// Batched fd readiness: `payload_len` is `n * size_of::<LinuxPollFd>()` for
/// `1 <= n <= VFS_POLL_BATCH_MAX` and the reply echoes the same array with
/// `revents` filled in. `value` is the number of ready entries. The bound is
/// the fixed request payload; a larger scan issues several batches.
pub const VFS_POLL_QUERY_POLL: u64 = 1;
/// Most `LinuxPollFd` entries one `VFS_POLL_QUERY_POLL` request can carry.
pub const VFS_POLL_BATCH_MAX: usize = VFS_IPC_REQUEST_PAYLOAD_CAPACITY / 8;
/// Most `WaitSetClaimWire` entries one `VFS_POLL_QUERY_EPOLL_CLAIM` request
/// can carry.
pub const VFS_EPOLL_CLAIM_MAX: usize = VFS_IPC_REQUEST_PAYLOAD_CAPACITY / 32;
pub const VFS_POLL_QUERY_EPOLL_CREATE: u64 = 2;
pub const VFS_POLL_QUERY_EPOLL_CTL: u64 = 3;
pub const VFS_POLL_QUERY_EPOLL_SNAPSHOT: u64 = 4;
/// Retire an epoll provider object after ring0 removes its final descriptor
/// reference. Dup/fork/transfer reference accounting is kernel-local.
pub const VFS_POLL_QUERY_EPOLL_RETIRE: u64 = 5;
pub const VFS_POLL_QUERY_EPOLL_PURGE_OBJECT: u64 = 6;
/// Atomically consume edge-triggered or one-shot reports. `remote_id` is the
/// epoll token and the payload is `1 <= n <= VFS_EPOLL_CLAIM_MAX`
/// `WaitSetClaimWire` entries; the reply
/// payload carries one byte per entry (`1` = this caller owns the report) and
/// `value` is the accepted count. Level-triggered interests are never claimed.
pub const VFS_POLL_QUERY_EPOLL_CLAIM: u64 = 7;
/// Batched fd readiness keyed by `(fd, events, revents, remote_id)` so
/// object-backed fds such as inotify instances return real per-object readiness.
pub const VFS_POLL_QUERY_POLL_KEYED: u64 = 8;
pub const VFS_POLL_KEYED_BATCH_MAX: usize = VFS_IPC_REQUEST_PAYLOAD_CAPACITY / 16;

pub const WAITSET_ABI_VERSION: u16 = 1;
pub const WAITSET_PROVIDER_VFSD: u16 = 1;
pub const WAITSET_PROVIDER_NETD: u16 = 2;
pub const WAITSET_PROVIDER_INPUTD: u16 = 3;
pub const WAITSET_PROVIDER_SESSIOND: u16 = 4;
/// Kernel-local fd objects (pipe ends, eventfd): ring0 is the provider, so no
/// service owns this id and `SYS_RUSTOS_WAITSET_SIGNAL_BROKER` refuses to
/// signal it. The kernel itself advances these generations and wakes waiters.
pub const WAITSET_PROVIDER_KERNEL: u16 = 5;
pub const WAITSET_PROVIDER_MAX: u16 = WAITSET_PROVIDER_KERNEL;
/// inputd exposes two shared readiness objects. Every open description of one
/// access ABI observes the same underlying bounded queue, so these stable IDs
/// are the exact wait keys rather than per-fd aliases.
pub const WAITSET_INPUT_NATIVE_OBJECT_ID: u64 = 1;
pub const WAITSET_INPUT_EVDEV_OBJECT_ID: u64 = 2;
pub const WAITSET_MAX_INTERESTS: usize = 512;

/// The signalled object has data a reader can take right now.
///
/// A signal used to carry only "something changed", which left ring0 unable to
/// answer a readiness question without asking the provider over IPC. That
/// query is bounded at 16 ms and the provider is a service that also does bulk
/// work, so one late answer desynchronises the two permanently: the caller
/// abandons the reply, the provider's late reply is rejected, and every
/// subsequent reply answers a question that was already abandoned. A measured
/// run froze the pointer exactly that way at t=21.3s and never recovered.
/// Carrying the readiness itself in the signal is what removes the query.
pub const WAITSET_SIGNAL_FLAG_READY: u32 = 1;
pub const WAITSET_SIGNAL_FLAG_MASK: u32 = WAITSET_SIGNAL_FLAG_READY;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetSignalBrokerArgs {
    pub abi_version: u16,
    pub provider: u16,
    pub flags: u32,
    pub object_id: u64,
    pub generation: u64,
    pub reserved0: u64,
}

/// Accept only the exact public wait-set signal wire shape before ring0 looks
/// up provider authority. Keep this pure so the ABI boundary can be proved
/// independently of scheduler and IPC state.
pub const fn waitset_signal_shape_valid(args: &WaitSetSignalBrokerArgs) -> bool {
    args.abi_version == WAITSET_ABI_VERSION
        && args.provider >= WAITSET_PROVIDER_VFSD
        && args.provider <= WAITSET_PROVIDER_MAX
        && args.flags & !WAITSET_SIGNAL_FLAG_MASK == 0
        && args.object_id != 0
        && args.generation != 0
        && args.reserved0 == 0
}

#[cfg(kani)]
mod waitset_signal_verification {
    use super::*;

    #[kani::proof]
    fn accepted_waitset_signal_has_exact_bounded_shape() {
        let args = WaitSetSignalBrokerArgs {
            abi_version: kani::any(),
            provider: kani::any(),
            flags: kani::any(),
            object_id: kani::any(),
            generation: kani::any(),
            reserved0: kani::any(),
        };
        let accepted = waitset_signal_shape_valid(&args);
        kani::cover!(accepted);
        kani::cover!(!accepted);
        if accepted {
            assert_eq!(args.abi_version, WAITSET_ABI_VERSION);
            assert!(args.provider >= WAITSET_PROVIDER_VFSD);
            assert!(args.provider <= WAITSET_PROVIDER_MAX);
            assert_eq!(args.flags & !WAITSET_SIGNAL_FLAG_MASK, 0);
            assert_ne!(args.object_id, 0);
            assert_ne!(args.generation, 0);
            assert_eq!(args.reserved0, 0);
        }
    }

    #[kani::proof]
    fn malformed_waitset_signal_is_never_accepted() {
        let args = WaitSetSignalBrokerArgs {
            abi_version: kani::any(),
            provider: kani::any(),
            flags: kani::any(),
            object_id: kani::any(),
            generation: kani::any(),
            reserved0: kani::any(),
        };
        let malformed = args.abi_version != WAITSET_ABI_VERSION
            || args.provider < WAITSET_PROVIDER_VFSD
            || args.provider > WAITSET_PROVIDER_MAX
            || args.flags & !WAITSET_SIGNAL_FLAG_MASK != 0
            || args.object_id == 0
            || args.generation == 0
            || args.reserved0 != 0;
        kani::assume(malformed);
        kani::cover!(malformed);
        assert!(!waitset_signal_shape_valid(&args));
    }
}

/// vfsd-owned epoll interest snapshot. `target_fd` preserves Linux's
/// descriptor-key semantics, while `(provider, object_id)` binds the entry to
/// the underlying open description so fd-number reuse cannot retarget it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetInterestWire {
    pub abi_version: u16,
    pub provider: u16,
    pub flags: u32,
    pub target_fd: u64,
    pub object_id: u64,
    /// Exact provider endpoint publication epoch. Revoke or restart advances
    /// it and prevents a reused endpoint or numeric object token from reviving
    /// a stale interest.
    pub provider_epoch: u64,
    pub events: u32,
    pub reserved0: u32,
    pub data: u64,
}

/// `WaitSetSnapshotWire::state`: a one-shot interest already reported and not
/// yet re-armed by `EPOLL_CTL_MOD`.
pub const WAITSET_SNAPSHOT_STATE_DISABLED: u32 = 1;

/// One vfsd epoll snapshot entry: the persistent interest plus the volatile
/// report state that edge-triggered and one-shot semantics need. The volatile
/// part is never checkpointed; a restored interest reports once more.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetSnapshotWire {
    pub interest: WaitSetInterestWire,
    /// Provider generation of the last report this interest consumed (`0` =
    /// never reported). An edge-triggered interest reports again only for a
    /// strictly newer generation.
    pub edge_generation: u64,
    pub state: u32,
    pub reserved0: u32,
}

pub const fn waitset_snapshot_shape_valid(wire: &WaitSetSnapshotWire) -> bool {
    waitset_interest_shape_valid(&wire.interest)
        && wire.state & !WAITSET_SNAPSHOT_STATE_DISABLED == 0
        && wire.reserved0 == 0
}

/// One `VFS_POLL_QUERY_EPOLL_CLAIM` candidate: the interest key plus the
/// provider generation the caller observed while it was ready.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WaitSetClaimWire {
    pub provider: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub target_fd: u64,
    pub object_id: u64,
    pub generation: u64,
}

pub const fn waitset_claim_shape_valid(wire: &WaitSetClaimWire) -> bool {
    wire.provider >= WAITSET_PROVIDER_VFSD
        && wire.provider <= WAITSET_PROVIDER_MAX
        && wire.reserved0 == 0
        && wire.reserved1 == 0
        && wire.target_fd <= u16::MAX as u64
        && wire.object_id != 0
        && wire.generation != 0
}

/// Validate the complete persistent epoll-interest wire shape before either
/// ring0 or vfsd resolves provider and open-description authority.
pub const fn waitset_interest_shape_valid(wire: &WaitSetInterestWire) -> bool {
    wire.abi_version == WAITSET_ABI_VERSION
        && wire.provider >= WAITSET_PROVIDER_VFSD
        && wire.provider <= WAITSET_PROVIDER_MAX
        && wire.flags == 0
        && wire.target_fd <= u16::MAX as u64
        && wire.object_id != 0
        && wire.provider_epoch != 0
        && wire.reserved0 == 0
}

#[cfg(kani)]
mod waitset_interest_verification {
    use super::*;

    fn arbitrary_interest() -> WaitSetInterestWire {
        WaitSetInterestWire {
            abi_version: kani::any(),
            provider: kani::any(),
            flags: kani::any(),
            target_fd: kani::any(),
            object_id: kani::any(),
            provider_epoch: kani::any(),
            events: kani::any(),
            reserved0: kani::any(),
            data: kani::any(),
        }
    }

    #[kani::proof]
    fn accepted_waitset_interest_has_exact_bounded_shape() {
        let wire = arbitrary_interest();
        let accepted = waitset_interest_shape_valid(&wire);
        kani::cover!(accepted);
        kani::cover!(!accepted);
        if accepted {
            assert_eq!(wire.abi_version, WAITSET_ABI_VERSION);
            assert!(wire.provider >= WAITSET_PROVIDER_VFSD);
            assert!(wire.provider <= WAITSET_PROVIDER_MAX);
            assert_eq!(wire.flags, 0);
            assert!(wire.target_fd <= u16::MAX as u64);
            assert_ne!(wire.object_id, 0);
            assert_ne!(wire.provider_epoch, 0);
            assert_eq!(wire.reserved0, 0);
        }
    }

    #[kani::proof]
    fn malformed_waitset_interest_is_never_accepted() {
        let wire = arbitrary_interest();
        let malformed = wire.abi_version != WAITSET_ABI_VERSION
            || wire.provider < WAITSET_PROVIDER_VFSD
            || wire.provider > WAITSET_PROVIDER_MAX
            || wire.flags != 0
            || wire.target_fd > u16::MAX as u64
            || wire.object_id == 0
            || wire.provider_epoch == 0
            || wire.reserved0 != 0;
        kani::assume(malformed);
        kani::cover!(malformed);
        assert!(!waitset_interest_shape_valid(&wire));
    }
}
pub const VFS_IPC_PATH_CAPACITY: usize = 512;
pub const VFS_IPC_REQUEST_PAYLOAD_CAPACITY: usize = 512;
/// Large regular-file WRITE/PWRITE64: one ordinary request with empty inline
/// payload, followed by exactly `arg1` data bytes in whole 512-byte granules.
/// Vfsd statically checks that no fixed request length is in this sized family.
pub const VFS_LARGE_WRITE_MIN_BYTES: usize = 1024;
pub const VFS_LARGE_WRITE_MAX_BYTES: usize = 60 * 1024;
pub const VFS_LARGE_WRITE_GRANULE_BYTES: usize = 512;
pub const VFS_LARGE_WRITE_MAX_WIRE: usize =
    core::mem::size_of::<VfsIpcRequest>() + VFS_LARGE_WRITE_MAX_BYTES;

pub const fn vfs_large_write_wire_len(len: usize) -> bool {
    let header = core::mem::size_of::<VfsIpcRequest>();
    len >= header + VFS_LARGE_WRITE_MIN_BYTES
        && len <= VFS_LARGE_WRITE_MAX_WIRE
        && (len - header).is_multiple_of(VFS_LARGE_WRITE_GRANULE_BYTES)
}
/// Fixed bytes preceding `VfsIpcResponse::payload` in the version-4 wire ABI.
///
/// Keeping the response exactly one maximum inline IPC message lets a remote
/// file mapping consume one transport reply per kernel copy window without
/// creating a second shared-memory data plane.
/// Stable 1/64 selection for diagnostic-only VFS control timings. Every
/// participant selects the same boot-unique description; never use as authority.
pub const fn vfs_sample_control_description(remote_id: u64) -> bool {
    remote_id != 0 && remote_id & 63 == 0
}

pub const VFS_IPC_RESPONSE_HEADER_BYTES: usize = 40;
pub const VFS_IPC_PAYLOAD_CAPACITY: usize = IPC_MAX_INLINE_BYTES - VFS_IPC_RESPONSE_HEADER_BYTES;
pub const VFS_IPC_HANDLE_KIND_FILE: u16 = 1;
/// Exact OPENAT aux for a funded regular file whose SET/CUR seek depends
/// only on its kernel-owned cursor for the admitting vfsd endpoint epoch.
pub const VFS_OPEN_AUX_KERNEL_SEEK: u64 = 1 << 16;
/// Exact OPENAT aux for a regular file whose reply `value` is its verified,
/// immutable boot-image length. Includes the same live seek grant as above.
pub const VFS_OPEN_AUX_IMMUTABLE_SEEK: u64 = 1 << 17;
/// A pinned, provider-lifetime POSIX inode. SET/CUR may be local; END must
/// query live length from this exact inode (not the open-time length).
pub const VFS_OPEN_AUX_PINNED_FILE_SEEK: u64 = 1 << 18;
/// This directory exposes positioned pages. A replacement provider validates
/// the restored description and uses the supplied kernel cookie, not its own.
pub const VFS_OPEN_AUX_POSITIONED_DIR: u64 = 1 << 19;
/// OR-ed onto a regular file's seek grant: its `fstat`/`fstatfs` replies do
/// not depend on the caller (not a `/proc`/`/sys` snapshot), so the kernel
/// may cache them per open description under its mutation generation.
pub const VFS_OPEN_AUX_ATTR_CACHE: u64 = 1 << 20;
pub const VFS_IPC_HANDLE_KIND_DIR: u16 = 2;
pub const VFS_IPC_HANDLE_KIND_DEVICE: u16 = 3;
pub const VFS_IPC_HANDLE_KIND_INOTIFY: u16 = 4;
/// vfsd-selected compatibility route for `/dev/dri/card0`. Compat may retain
/// a remote VFS device description only for this explicit service decision;
/// it must not classify the path in ring0.
pub const VFS_DEVICE_ACCESS_DRM_COMPAT: u16 = 0x0100;
/// vfsd-selected route for `/dev/dri/renderD128`: the virtio-gpu render-node
/// ioctl surface forwarded to the DVM render worker. Slots 0x0101..=0x0104 are
/// the null/urandom/zero/full pseudo devices.
/// Application DRM render node; distinct from the DRM display/KMS route.
pub const VFS_DEVICE_ACCESS_DRM_RENDER: u16 = 0x0105;
