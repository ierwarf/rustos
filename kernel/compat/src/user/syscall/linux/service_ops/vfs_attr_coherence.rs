//! Coherence stamp for provider attribute replies cached in Ring 0.
//!
//! - **Owner:** `vfsd` decides which descriptions may be cached (open aux);
//!   this module only says whether any attribute-changing VFS request has
//!   started since a reply was requested. It holds no filesystem state.
//! - **Rule:** every VFS request that is not attribute-pure, every Ring 0
//!   cached write and every shared-mapping flush runs inside a
//!   [`MutationGuard`]. A guard bumps the generation when it starts and again
//!   when it ends, and holds `IN_FLIGHT` nonzero between, so no stamp is
//!   stable while a mutation may already be visible at the provider.
//! - **Lost replies:** `vfsd` keeps executing a dequeued request after its
//!   caller timed out, so a mutation whose exchange failed may land later,
//!   outside any guard. Caching stays off until a request that began after
//!   the failure gets a reply: `vfsd` serves control requests in order on one
//!   receive thread, so that reply proves the earlier request finished.
//! - **Granularity:** one generation per persistent volume
//!   (`/partitions/<drive>`, hashed into [`VOLUME_SLOTS`]) plus a global one.
//!   A mutation whose volume is known bumps only that volume, so a write on
//!   `C:` keeps `D:` entries warm; a rename whose endpoints are on the same
//!   drive moves only that drive, while one whose target compat cannot name
//!   (a cross-drive or ambiguous rename, a mount, a link, a symlink, or an
//!   unresolved descriptor) bumps the global generation, which every stamp
//!   includes. A slot collision only costs hits. This is the per-directory
//!   negative-entry generation idea from cluster filesystems, coarsened to
//!   the volume.

use core::sync::atomic::{AtomicU64, Ordering};

use super::*;
use rustos_user_abi::syscall as abi;

const VOLUME_SLOTS: usize = 16;
const GLOBAL: usize = VOLUME_SLOTS;

static GENERATIONS: [AtomicU64; VOLUME_SLOTS + 1] = [const { AtomicU64::new(1) }; VOLUME_SLOTS + 1];
static IN_FLIGHT: [AtomicU64; VOLUME_SLOTS + 1] = [const { AtomicU64::new(0) }; VOLUME_SLOTS + 1];
/// Moves on every guard edge in any scope; orders requests for settling.
static SEQUENCE: AtomicU64 = AtomicU64::new(1);
/// Sequence at the latest mutation whose exchange failed, or 0.
static UNSETTLED_SINCE: AtomicU64 = AtomicU64::new(0);

/// Which generation a mutation moves and a cached reply depends on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Scope(usize);

impl Scope {
    pub(crate) const GLOBAL: Self = Self(GLOBAL);

    /// The case-insensitive drive name of an absolute, `..`-free
    /// `/partitions/<drive>/...` path, if any.
    fn drive_name(path: &str) -> Option<&str> {
        let rest = path.strip_prefix("/partitions/")?;
        if rest.split('/').any(|seg| seg == "..") {
            return None;
        }
        let drive = rest.split('/').next().unwrap_or("");
        (!drive.is_empty()).then_some(drive)
    }

    /// The persistent volume an absolute provider path lies on, if any.
    pub(crate) fn of_path(path: &str) -> Self {
        let Some(drive) = Self::drive_name(path) else {
            return Self::GLOBAL;
        };
        // Drive names are case-insensitive (`C` and `c` are one volume).
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for byte in drive.bytes() {
            hash ^= u64::from(byte.to_ascii_uppercase());
            hash = hash.wrapping_mul(0x1000_0000_01b3);
        }
        Self((hash as usize) % VOLUME_SLOTS)
    }

    /// The volume of the open description `fd` names, if it is still the
    /// remote description `remote_id`.
    pub(crate) fn of_remote_fd(fd: u64, remote_id: u64) -> Self {
        current_remote_vfs_handle(fd)
            .filter(|remote| remote.remote_id() == remote_id)
            .map_or(Self::GLOBAL, |remote| Self::of_path(remote.path_str()))
    }

    /// The narrowest scope that covers everything `request` may change.
    pub(crate) fn of_request(request: &VfsIpcRequest) -> Self {
        if request.op == abi::VFS_IPC_OP_RENAMEAT2 {
            let Ok(len) = usize::try_from(request.payload_len) else {
                return Self::GLOBAL;
            };
            if len > request.payload.len() {
                return Self::GLOBAL;
            }
            let Some((old_bytes, new_bytes)) =
                abi::decode_two_path_payload(&request.payload[..len])
            else {
                return Self::GLOBAL;
            };
            let (Ok(old_path), Ok(new_path)) = (
                core::str::from_utf8(old_bytes),
                core::str::from_utf8(new_bytes),
            ) else {
                return Self::GLOBAL;
            };
            let (Some(old_drive), Some(new_drive)) =
                (Self::drive_name(old_path), Self::drive_name(new_path))
            else {
                return Self::GLOBAL;
            };
            return if old_drive.eq_ignore_ascii_case(new_drive) {
                Self::of_path(old_path)
            } else {
                Self::GLOBAL
            };
        }
        if matches!(
            request.op,
            abi::VFS_IPC_OP_LINKAT | abi::VFS_IPC_OP_SYMLINKAT
                | abi::VFS_IPC_OP_MOUNT | abi::VFS_IPC_OP_UMOUNT2
        ) {
            return Self::GLOBAL;
        }
        if request.remote_id != 0 {
            return Self::of_remote_fd(request.fd, request.remote_id);
        }
        let len = (request.path_len as usize).min(request.path.len());
        match core::str::from_utf8(&request.path[..len]) {
            Ok(path) if path.starts_with('/') => Self::of_path(path),
            _ => Self::GLOBAL,
        }
    }
}

/// Marks one attribute-changing operation in progress in one scope.
#[must_use]
pub(crate) struct MutationGuard(Scope);

impl MutationGuard {
    pub(crate) fn begin(scope: Scope) -> Self {
        // In-flight first: a reader that sees the old generation then reads
        // IN_FLIGHT either sees this guard or ran entirely before it.
        IN_FLIGHT[scope.0].fetch_add(1, Ordering::SeqCst);
        GENERATIONS[scope.0].fetch_add(1, Ordering::SeqCst);
        SEQUENCE.fetch_add(1, Ordering::SeqCst);
        Self(scope)
    }
}

impl Drop for MutationGuard {
    fn drop(&mut self) {
        GENERATIONS[self.0.0].fetch_add(1, Ordering::SeqCst);
        SEQUENCE.fetch_add(1, Ordering::SeqCst);
        IN_FLIGHT[self.0.0].fetch_sub(1, Ordering::SeqCst);
    }
}

/// The sequence a request is sent under, for [`settle_through`].
pub(crate) fn generation() -> u64 {
    SEQUENCE.load(Ordering::SeqCst)
}

/// A mutation's exchange failed; the provider may still apply it.
pub(crate) fn note_unsettled_mutation() {
    UNSETTLED_SINCE.fetch_max(SEQUENCE.load(Ordering::SeqCst), Ordering::SeqCst);
}

/// A request sent at sequence `began` got its reply.
pub(crate) fn settle_through(began: u64) {
    let since = UNSETTLED_SINCE.load(Ordering::SeqCst);
    if since != 0 && began > since {
        let _ = UNSETTLED_SINCE.compare_exchange(since, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// The stamp to request (and later validate) a reply about `scope` under,
/// or `None` while a mutation that could change it is in flight, a failed
/// one may still land, or `vfsd` has no live endpoint.
pub(crate) fn stable_stamp(scope: Scope) -> Option<multitask::RemoteVfsAttrStamp> {
    let generation = GENERATIONS[GLOBAL].load(Ordering::SeqCst);
    let scope_generation = GENERATIONS[scope.0].load(Ordering::SeqCst);
    if IN_FLIGHT[GLOBAL].load(Ordering::SeqCst) != 0
        || IN_FLIGHT[scope.0].load(Ordering::SeqCst) != 0
        || UNSETTLED_SINCE.load(Ordering::SeqCst) != 0
    {
        return None;
    }
    let provider_epoch = ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD)?;
    Some(multitask::RemoteVfsAttrStamp { generation, scope_generation, provider_epoch })
}

/// VFS requests that cannot change any attribute an `fstat`/`fstatfs` reply
/// reports. Everything else is treated as a mutation, including ops added
/// later, so a missing entry here only costs cache hits.
pub(crate) fn request_is_attr_pure(request: &VfsIpcRequest) -> bool {
    match request.op {
        abi::VFS_IPC_OP_FSTAT | abi::VFS_IPC_OP_STATX | abi::VFS_IPC_OP_NEWFSTATAT | abi::VFS_IPC_OP_STATFS
        | abi::VFS_IPC_OP_READ | abi::VFS_IPC_OP_PREAD64 | abi::VFS_IPC_OP_BULK_READ | abi::VFS_IPC_OP_LSEEK
        | abi::VFS_IPC_OP_ACCESS | abi::VFS_IPC_OP_READLINKAT | abi::VFS_IPC_OP_GETDENTS64
        | abi::VFS_IPC_OP_GETCWD | abi::VFS_IPC_OP_FILE_IDENTITY | abi::VFS_IPC_OP_LIBRARY_READ
        | abi::VFS_IPC_OP_CURSOR_SETTLE | abi::VFS_IPC_OP_CHECKPOINT_ACK
        | abi::VFS_IPC_OP_CHECKPOINT_ACK_BATCH => true,
        // A plain open changes nothing; creating or truncating does.
        abi::VFS_IPC_OP_OPENAT => {
            request.arg0 & (linux_abi::O_CREAT | linux_abi::O_TRUNC | linux_abi::O_TMPFILE) == 0
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drives_map_to_their_own_scope_and_everything_else_is_global() {
        let c = Scope::of_path("/partitions/C/app/bin");
        assert_eq!(c, Scope::of_path("/partitions/c/other"));
        assert_ne!(c, Scope::GLOBAL);
        assert_eq!(Scope::of_path("/partitions/"), Scope::GLOBAL);
        assert_eq!(Scope::of_path("/partitions"), Scope::GLOBAL);
        assert_eq!(Scope::of_path("/dev/dri/card0"), Scope::GLOBAL);
        assert_eq!(Scope::of_path("relative/path"), Scope::GLOBAL);
        assert_eq!(Scope::of_path("/partitions/C/../D/file"), Scope::GLOBAL);
    }

    #[test]
    fn rename_uses_volume_scope_only_when_both_paths_share_one_clean_drive() {
        let rename_req = |old: &str, new: &str| {
            let mut request = VfsIpcRequest::default();
            request.op = abi::VFS_IPC_OP_RENAMEAT2;
            request.payload_len = abi::encode_two_path_payload(
                old.as_bytes(),
                new.as_bytes(),
                &mut request.payload,
            )
            .unwrap() as u32;
            request
        };
        let c = Scope::of_path("/partitions/C/a");
        assert_ne!(c, Scope::GLOBAL);
        assert_eq!(Scope::of_request(&rename_req("/partitions/C/a", "/partitions/c/b")), c);
        assert_eq!(Scope::of_request(&rename_req("/partitions/C/a", "/partitions/D/b")), Scope::GLOBAL);
        assert_eq!(Scope::of_request(&rename_req("/partitions/C/../D/a", "/partitions/C/b")), Scope::GLOBAL);
        assert_eq!(Scope::of_request(&rename_req("/partitions/C/a", "/dev/shm/b")), Scope::GLOBAL);
        assert_eq!(Scope::of_request(&rename_req("rel/a", "/partitions/C/b")), Scope::GLOBAL);
        let mut bad = VfsIpcRequest::default();
        bad.op = abi::VFS_IPC_OP_RENAMEAT2;
        bad.payload_len = 2;
        assert_eq!(Scope::of_request(&bad), Scope::GLOBAL);
        bad.payload_len = (bad.payload.len() as u32) + 1;
        assert_eq!(Scope::of_request(&bad), Scope::GLOBAL);
    }

    #[test]
    fn a_guard_moves_its_scope_and_the_global_one_moves_every_scope() {
        let c = Scope::of_path("/partitions/C");
        let d = (0..64u8)
            .map(|n| Scope::of_path(&alloc::format!("/partitions/D{n}")))
            .find(|scope| *scope != c)
            .unwrap();
        let read = |scope: Scope| (GENERATIONS[GLOBAL].load(Ordering::SeqCst),
            GENERATIONS[scope.0].load(Ordering::SeqCst));
        let (c0, d0) = (read(c), read(d));
        drop(MutationGuard::begin(c));
        assert_ne!(read(c), c0);
        assert_eq!(read(d).1, d0.1, "another volume keeps its generation");
        let d1 = read(d);
        drop(MutationGuard::begin(Scope::GLOBAL));
        assert_ne!(read(d), d1, "a global mutation reaches every volume");
    }

    #[test]
    fn a_failed_mutation_blocks_stamps_until_a_later_request_is_answered() {
        let guard = MutationGuard::begin(Scope::GLOBAL);
        let raced = generation();
        note_unsettled_mutation();
        drop(guard);
        assert_ne!(UNSETTLED_SINCE.load(Ordering::SeqCst), 0);
        settle_through(raced);
        assert_ne!(UNSETTLED_SINCE.load(Ordering::SeqCst), 0, "an older request proves nothing");
        settle_through(generation());
        assert_eq!(UNSETTLED_SINCE.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn only_listed_requests_and_plain_opens_are_attr_pure() {
        let mut request = VfsIpcRequest::default();
        request.op = abi::VFS_IPC_OP_FSTAT;
        assert!(request_is_attr_pure(&request));
        request.op = abi::VFS_IPC_OP_PWRITE64;
        assert!(!request_is_attr_pure(&request));
        request.op = abi::VFS_IPC_OP_OPENAT;
        request.arg0 = linux_abi::O_RDONLY;
        assert!(request_is_attr_pure(&request));
        request.arg0 = linux_abi::O_WRONLY | linux_abi::O_TRUNC;
        assert!(!request_is_attr_pure(&request));
        request.op = u16::MAX;
        assert!(!request_is_attr_pure(&request));
    }
}
