//! Privileged MM broker for service-admitted mapping plans.
//!
//! - **Owner:** `syscalld` owns mapping policy; Compat validates the broker
//!   envelope and `kernel-mm` owns page-table mechanism.
//! - **Boundary:** Requested ranges, flags, protections, backing identities,
//!   and service replies are untrusted until complete-plan validation.
//! - **Lifecycle:** Classify, retain backing, preflight the complete span,
//!   commit atomically, or roll back all staged holds.
//! - **Concurrency:** Exact process generation serializes map mutation; no
//!   service IPC occurs while PTE state is partially changed.
//! - **Failure:** Invalid/overflowing/W+X/overlapping plans, short remote reads,
//!   allocation, exec, and exit races leave the prior address space intact.
//! - **Forbidden:** No policy table in ring0, destructive prevalidation,
//!   guest-selected frame, or partial `mprotect`.
//! - **Evidence:** `memory-map`.
use super::*;

mod file_shared;
mod pager_admission;
pub(in crate::user::syscall) use pager_admission::{
    admit_library_region_vma_prot, admit_private_anonymous_vma,
    admit_private_anonymous_vma_with_residency, LibraryAdmission,
};

use alloc::vec;
use alloc::vec::Vec;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

use rustos_user_abi::syscall::{ServiceCapability,
    RustosMmBrokerArgs, RustosMmConflictBrokerResult, RustosMmFdBrokerResult, RustosMmLayoutBrokerResult,
    RustosMmMapBrokerResult, MM_BROKER_ABI_VERSION,
    MM_BROKER_FD_KIND_DEVICE, MM_BROKER_FD_KIND_DEVICE_BUFFER, MM_BROKER_FD_KIND_DISPLAY_SURFACE, MM_BROKER_FD_KIND_FILE,
    MM_BROKER_FD_KIND_MEMFD, MM_BROKER_FD_KIND_NONE, MM_BROKER_FD_RIGHT_MAP,
    MM_BROKER_FD_RIGHT_READ, MM_BROKER_FD_RIGHT_WRITE, MM_BROKER_OP_BIND_LIBRARY, MM_BROKER_OP_DESCRIBE_FD,
    MM_BROKER_OP_MAP_ANON, MM_BROKER_OP_MAP_DEVICE_SHARED, MM_BROKER_OP_MAP_FILE_PRIVATE,
    MM_BROKER_OP_MAP_MEMFD_SHARED, MM_BROKER_OP_PROTECT, MM_BROKER_OP_QUERY_LAYOUT, MM_BROKER_OP_QUERY_CONFLICT,
    MM_BROKER_OP_MOVE, MM_BROKER_OP_UNMAP, MM_BROKER_PATH_CAPACITY, VFS_DEVICE_ACCESS_DRM_COMPAT,
    VFS_IPC_PAYLOAD_CAPACITY, RustosMmLibraryBindBrokerResult,
    MM_BROKER_FLAG_NO_STORAGE_WAIT, MM_BROKER_OP_PREPARE_RESIDENT, MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT,
    MM_BROKER_STATUS_NOT_RESIDENT, RustosTmpfsExecSnapshotResult,
    SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED, VFS_IPC_PATH_CAPACITY,
};

use rustos_user_abi::pager::MM_BROKER_OP_SET_ANON_POLICY;
use rustos_user_abi::syscall::{
    IPC_SERVICE_PAGERD, IPC_SERVICE_VFSD, MM_BROKER_BIND_FLAG_DEMAND, VfsBulkReadResponse,
    VFS_BULK_READ_MAX_BYTES, VFS_BULK_READ_MIN_BYTES, VFS_IPC_ABI_VERSION,
    VFS_IPC_OP_BULK_READ,
};
use kernel_mm::api::frame_source::FrameSourceOwner;
use rustos_user_abi::syscall::MM_BROKER_OP_MAP_FILE_SHARED;

use crate::user::handles::{KernelHandle, LibraryBinding, RemoteVfsHandleKind};
use crate::library_cache::{decide_bind, BindDecision, GapClaim, KernelSources, REGISTRY};
use crate::user::memfd::{MemfdError, MemfdHandle};
use super::mm_request_lease::{self, MmTarget};

const PAGE_SIZE: u64 = 4096;
// Keep successive positioned reads page aligned, including fallback after
// a busy bulk worker. The inline reply header occupies part of its last page.
const FILE_COPY_CHUNK: usize = VFS_IPC_PAYLOAD_CAPACITY / PAGE_SIZE as usize * PAGE_SIZE as usize;
const _: () = assert!(FILE_COPY_CHUNK != 0);
/// Chunk size used by `copy_file_mapping` when the mapping is large enough for
/// `VFS_IPC_OP_BULK_READ` (1 MiB -> 64 IPCs for a 64 MiB file instead of ~1,000).
const FILE_COPY_BULK_CHUNK: usize = 1024 * 1024;
const LINUX_EOPNOTSUPP_ERRNO: i64 = 95;

#[derive(Clone)]
enum FileMappingSource {
    KernelVfs(kernel_ps::api::KernelVfsHandle),
    Remote { remote_id: u64, path: String },
}

pub(super) fn syscall_linux_rustos_mm_broker(args_ptr: u64) -> u64 {
    // Authority is per operation, and neither gate admits the other's
    // operations. Mapping operations act on another process's address space
    // and stay gated on syscalld's mapping-policy capability. Publishing the
    // anonymous policy is the pager stating its own arbitration rules, so it
    // is gated on owning the pager endpoint instead - syscalld may not set it
    // and the pager may not map through this broker. A caller holding neither
    // is rejected before its arguments are read, exactly as before.
    let has_mapping_policy =
        ipc_ops::current_process_has_service_capability(ServiceCapability::LinuxSyscallPolicy);
    let owns_pager_endpoint = current_process_owns_pager_endpoint();
    let has_loader =
        ipc_ops::current_process_has_service_capability(ServiceCapability::ProcessLoader);
    if !has_mapping_policy && !owns_pager_endpoint && !has_loader {
        return linux_errno(LINUX_EPERM);
    }

    let args = match read_user_struct_as::<RustosMmBrokerArgs>(args_ptr) {
        Ok(args) => args,
        Err(errno) => return linux_errno(errno),
    };
    if args.abi_version != MM_BROKER_ABI_VERSION {
        return linux_errno(LINUX_EINVAL);
    }
    let authorized = match args.op {
        MM_BROKER_OP_SET_ANON_POLICY => owns_pager_endpoint,
        MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT => has_loader,
        _ => has_mapping_policy,
    };
    if !authorized {
        return linux_errno(LINUX_EPERM);
    }

    // Every operation except the pager's own policy publication and loaderd's
    // kernel-tmpfs executable snapshot acts on a process on behalf of one live
    // request. The kernel, not syscalld's `target_pid`, decides which MM that
    // is: the guard holds the request's lease open (the caller cannot observe
    // the end of its call mid-effect) and yields the process/MM generations
    // captured when the caller asked.
    let result = if args.op == MM_BROKER_OP_SET_ANON_POLICY {
        broker_set_anon_policy(&args)
    } else if args.op == MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT {
        broker_tmpfs_exec_snapshot(&args)
    } else {
        match mm_request_lease::begin_apply(args.ticket, args.target_pid) {
            Err(mm_request_lease::LeaseRefusal::NoRequest) => Err(LINUX_ESRCH),
            Err(mm_request_lease::LeaseRefusal::WrongProcess) => Err(LINUX_EPERM),
            // Keep the apply guard alive through the effect and mlock
            // settlement; expiry cannot race the direct implementation.
            Ok(apply) => execute_mm_broker_op(&args, apply.target()),
        }
    };

    match result {
        Ok(()) => 0,
        Err(errno) => {
            record_mm_broker_refusal(&args, errno);
            linux_errno(errno)
        }
    }
}

/// `ProcessLoader`-gated authoritative snapshot of a Ring 0 kernel tmpfs
/// executable into a fresh, terminally sealed read-only memfd installed in
/// the caller's descriptor table.
fn broker_tmpfs_exec_snapshot(args: &RustosMmBrokerArgs) -> Result<(), i64> {
    use core::mem::size_of;
    use kernel_object::api::handle::{FileHandleRights, HandleRights};
    if args.flags != 0
        || args.mmap_flags != 0
        || args.offset != 0
        || args.ticket != 0
        || args.addr == 0
        || args.len == 0
        || args.len as usize > VFS_IPC_PATH_CAPACITY
        || args.out_ptr == 0
        || args.out_len as usize != size_of::<RustosTmpfsExecSnapshotResult>()
    {
        return Err(LINUX_EINVAL);
    }
    if args.deadline_ns != 0 && crate::arch::rtc::monotonic_nanos() >= args.deadline_ns {
        return Err(LINUX_ETIMEDOUT);
    }
    validate_user_write_as(args.out_ptr, size_of::<RustosTmpfsExecSnapshotResult>())?;
    let mut path_buf = [0_u8; VFS_IPC_PATH_CAPACITY];
    let path_len = args.len as usize;
    read_user_bytes(args.addr, &mut path_buf[..path_len])?;
    let raw_path = core::str::from_utf8(&path_buf[..path_len]).map_err(|_| LINUX_EINVAL)?;
    let snapshot = super::kernel_vfs::open_tmpfs_exec_snapshot(
        args.target_pid,
        args.fd,
        raw_path,
        args.prot,
    )?;
    if snapshot.canonical.len() > VFS_IPC_PATH_CAPACITY {
        return Err(LINUX_EINVAL);
    }
    let fd = multitask::with_current_user_process_state_mut(|_, _, state| {
        state
            .handles_mut()
            .install_with_open_flags_and_rights(
                KernelHandle::Memfd(snapshot.memfd),
                linux_abi::O_CLOEXEC,
                HandleRights::Memfd(FileHandleRights::READ),
            )
            .ok_or(LINUX_EMFILE)
    })
    .unwrap_or(Err(LINUX_EBADF))?;
    let mut out = RustosTmpfsExecSnapshotResult {
        fd: i32::try_from(fd).map_err(|_| {
            let _ = multitask::with_current_user_process_state_mut(|_, _, state| {
                state.handles_mut().close(fd)
            });
            LINUX_EMFILE
        })?,
        resolved_path_len: snapshot.canonical.len() as u32,
        file_bytes: snapshot.file_bytes,
        mount_generation: snapshot.mount_id,
        resolved_path: [0; VFS_IPC_PATH_CAPACITY],
    };
    out.resolved_path[..snapshot.canonical.len()]
        .copy_from_slice(snapshot.canonical.as_bytes());
    if let Err(errno) = write_user_bytes(args.out_ptr, as_bytes(&out)) {
        let _ = multitask::with_current_user_process_state_mut(|_, _, state| {
            state.handles_mut().close(fd)
        });
        return Err(errno);
    }
    Ok(())
}

pub(super) fn execute_mm_broker_op(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let outcome = match args.op {
        MM_BROKER_OP_QUERY_LAYOUT => broker_query_layout(args, t),
        MM_BROKER_OP_QUERY_CONFLICT => broker_query_conflict(args, t),
        MM_BROKER_OP_DESCRIBE_FD => broker_describe_fd(args, t),
        MM_BROKER_OP_BIND_LIBRARY => broker_bind_library(args, t),
        MM_BROKER_OP_PREPARE_RESIDENT => broker_prepare_resident(args, t),
        MM_BROKER_OP_MAP_ANON => broker_map_anon(args, t),
        MM_BROKER_OP_MAP_FILE_PRIVATE => broker_map_file_private(args, t),
        MM_BROKER_OP_MAP_MEMFD_SHARED => broker_map_memfd_shared(args, t),
        MM_BROKER_OP_MAP_FILE_SHARED => file_shared::broker_map_file_shared(args, t),
        MM_BROKER_OP_MAP_DEVICE_SHARED => broker_map_device_shared(args, t),
        MM_BROKER_OP_PROTECT => broker_protect(args, t),
        MM_BROKER_OP_UNMAP => broker_unmap(args, t),
        MM_BROKER_OP_MOVE => broker_move(args, t),
        _ => Err(LINUX_EINVAL),
    };
    match (outcome, args.op) {
        (
            Ok(()),
            MM_BROKER_OP_MAP_ANON
            | MM_BROKER_OP_MAP_FILE_PRIVATE
            | MM_BROKER_OP_MAP_FILE_SHARED
            | MM_BROKER_OP_MAP_MEMFD_SHARED
            | MM_BROKER_OP_MAP_DEVICE_SHARED,
        ) => lock_new_mapping_for_mlockall(args, t),
        (outcome, _) => outcome,
    }
}

/// Names a refused mapping operation. A failed `mmap` otherwise reaches the
/// guest as a bare errno from a service call; this keeps the target, the
/// operation and the errno together. Bounded so a refusal storm stays cheap.
fn record_mm_broker_refusal(args: &RustosMmBrokerArgs, errno: i64) {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // ORDERING: Relaxed; a counter bounding telemetry volume.
    if RECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) >= 64 {
        return;
    }
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "mm-broker-refused",
        (u64::from(args.op) << 32) | (args.target_pid & 0xffff_ffff),
        errno.unsigned_abs(),
    );
}

fn broker_query_conflict(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let end = args.addr.checked_add(args.len).ok_or(LINUX_EINVAL)?;
    let conflict = multitask::first_user_mapping_conflict(t.pid, Some(t.expected()), args.addr, end)
        .map_err(|error| match error {
            multitask::PagerVmaError::Malformed => LINUX_EINVAL,
            multitask::PagerVmaError::Pressure => LINUX_ENOMEM,
            multitask::PagerVmaError::Stale => LINUX_ESRCH,
            _ => LINUX_EAGAIN,
        })?;
    let result = conflict.map_or(RustosMmConflictBrokerResult::default(), |(start, end)|
        RustosMmConflictBrokerResult { start, end });
    write_out(args, &result)
}

fn broker_query_layout(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        let linux = process_state
            .linux_process_state()
            .copied()
            .ok_or(LINUX_EINVAL)?;
        Ok::<_, i64>(RustosMmLayoutBrokerResult {
            brk_start: linux.brk_start,
            brk_current: linux.brk_current,
            brk_mapped_end: linux.brk_mapped_end,
            mmap_next: linux.mmap_next,
            user_range_start: paging::USER_SPACE_BASE,
            user_range_end: linux.brk_limit(),
        })
    }) else {
        return Err(LINUX_ESRCH);
    };
    write_out(args, &result?)
}

fn broker_describe_fd(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        let Some(entry) = process_state.handles().get_entry(args.fd) else {
            return Err(LINUX_EBADF);
        };
        let mut result = RustosMmFdBrokerResult {
            rights: broker_rights(entry.rights()),
            ..RustosMmFdBrokerResult::default()
        };

        match entry.handle() {
            KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File => {
                result.kind = MM_BROKER_FD_KIND_FILE;
                result.len = remote.len();
                copy_path(&mut result, &remote.path());
            }
            KernelHandle::Memfd(memfd) => {
                result.kind = MM_BROKER_FD_KIND_MEMFD;
                result.len = memfd.len() as u64;
                copy_path(&mut result, &memfd.path());
            }
            KernelHandle::DisplaySurface(surface) => {
                result.kind = MM_BROKER_FD_KIND_DISPLAY_SURFACE;
                result.len = surface.mapping_len();
                copy_path(&mut result, "display-surface");
            }
            KernelHandle::DeviceBuffer(buffer) => {
                result.kind = MM_BROKER_FD_KIND_DEVICE_BUFFER;
                result.len = buffer.len();
                copy_path(&mut result, "device-buffer");
            }
            KernelHandle::Device(_) => {
                result.kind = MM_BROKER_FD_KIND_DEVICE;
                copy_path(&mut result, "device");
            }
            _ => {
                result.kind = MM_BROKER_FD_KIND_NONE;
            }
        }
        Ok(result)
    }) else {
        return Err(LINUX_ESRCH);
    };
    write_out(args, &result?)
}

/// Whether the calling process owns the published pager service endpoint.
fn current_process_owns_pager_endpoint() -> bool {
    multitask::current_user_process_id().is_some_and(|process_id| {
        ipc_ops::process_owns_published_service_endpoint(
            process_id,
            rustos_user_abi::syscall::IPC_SERVICE_PAGERD,
        )
    })
}

/// Records the pager's anonymous-mapping policy.
///
/// Ring0 keeps the enforcement and applies its own default until this lands,
/// so a pager that never publishes changes nothing. Publication uses an
/// odd/even coherent snapshot. Normal readers retry; the only IRQ-off reader
/// tries twice and falls back to the compiled-in fault-around length.
fn broker_set_anon_policy(args: &RustosMmBrokerArgs) -> Result<(), i64> {
    if args.addr == 0 {
        return Err(LINUX_EINVAL);
    }
    let policy =
        read_user_struct_as::<rustos_user_abi::pager::PagerAnonymousPolicyWire>(args.addr)?;
    if !crate::pager_policy::publish_anonymous_policy(policy) {
        // Malformed, or a policy is already in force. Both are refusals, not
        // partial applications: the policy that was in force still is.
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

/// Publishes every VMA inherited by a suspended fork child.
///
/// What a child inherits is the complete reservation set, including untouched,
/// reserved, deny-all, file-backed, and image-section ranges. Resident leaves
/// were already cloned by `clone_user_space_cow`, so this fork-only publication
/// deliberately does not require an empty target page table. Any partial
/// publication is revoked before the caller destroys the still-suspended child.
pub(super) fn inherit_pager_vmas(
    child_pid: u64,
    parent_regions: &[rustos_user_abi::pager::PagerVmRegionWire],
) -> Result<(), i64> {
    // All inherited ranges share one bounded contention window; a large
    // address space must not multiply the retry deadline by its VMA count.
    let retry_until_ns = crate::arch::clock::monotonic_nanos().saturating_add(250_000_000);
    pager_admission::admit_inherited_regions(child_pid, parent_regions, retry_until_ns)
}

fn broker_map_anon(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let page_count = page_count(len)?;
    let mapping_end = checked_mapping_end(start, page_count)?;
    let page_flags = owned_protection_to_page_flags(args.prot)?;
    validate_target_exec_policy(t, args.prot)?;

    // Every post-bootstrap anonymous mapping is first represented in the
    // process VMA authority. Policy decides only whether committed pages are
    // populated eagerly or on first touch.
    let mut admission =
        pager_admission::admit_anonymous_region(t, start, mapping_end, args.prot);
    if matches!(
        admission,
        pager_admission::AnonymousAdmission::Eager(
            pager_admission::EagerByContract::StaleRegionOverlap
        )
    ) {
        // MAP_FIXED replacement withdraws the old reservation and its present
        // leaves, then makes exactly one fresh admission attempt.
        let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
        admission =
            pager_admission::admit_anonymous_region(t, start, mapping_end, args.prot);
        if matches!(
            admission,
            pager_admission::AnonymousAdmission::Eager(
                pager_admission::EagerByContract::StaleRegionOverlap
            )
        ) {
            return Err(LINUX_ENOMEM);
        }
    }

    match admission {
        pager_admission::AnonymousAdmission::Demand => {
            let Some(result) =
                multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
                    if !process_state.mapping_below_stack_guard(start, mapping_end) {
                        return Err(LINUX_ENOMEM);
                    }
                    process_state.set_mapping_cursor(mapping_end);
                    Ok::<_, i64>(RustosMmMapBrokerResult {
                        addr: start,
                        len: args.len,
                    })
                })
            else {
                let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
                return Err(LINUX_ESRCH);
            };
            let result = match result {
                Ok(result) => result,
                Err(errno) => {
                    let _ =
                        multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
                    return Err(errno);
                }
            };
            return publish_map_result(args, t, &result);
        }
        pager_admission::AnonymousAdmission::Eager(_) => {}
        pager_admission::AnonymousAdmission::Failed(errno) => return Err(errno),
    }

    let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        if !process_state.mapping_below_stack_guard(start, mapping_end) {
            return Err(LINUX_ENOMEM);
        }
        if args.prot != 0 {
            process_state
                .address_space_mut()
                .map_zeroed_user_pages_at(VirtAddr::new(start), page_count, page_flags)
                .map_err(address_space_error_to_linux_errno)?;
        }
        process_state.set_mapping_cursor(mapping_end);
        Ok::<RustosMmMapBrokerResult, i64>(RustosMmMapBrokerResult {
            addr: start,
            len: args.len,
        })
    }) else {
        let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
        return Err(LINUX_ESRCH);
    };
    let mapped = match result {
        Ok(mapped) => mapped,
        Err(errno) => {
            let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
            return Err(errno);
        }
    };
    publish_map_result(args, t, &mapped)
}

/// Publishes VMAs over the resident private pages of a freshly spawned exec
/// image (see `proc_broker_ops::exec_image_private_ranges`). Without them a
/// `fork` of the new process could not share its data segments copy-on-write.
/// Best effort: a range that cannot be published stays unpublished and is
/// copied eagerly by `fork`, exactly as before.
pub(in crate::user::syscall::linux) fn publish_exec_image_regions(
    pid: u64,
    ranges: &[(u64, u64, u64)],
) {
    for &(start, end, prot) in ranges {
        let _ = pager_admission::publish_resident_private_region(pid, start, end, prot);
    }
}

/// Publishes the VMA of an eagerly copied private file mapping. Returns whether
/// a region now covers `[start, end)`; `false` leaves the range unpublished.
fn admit_eager_private_file_region(t: MmTarget, start: u64, end: u64, prot: u64) -> bool {
    use pager_admission::{AnonymousAdmission, EagerByContract};
    let published = |admission| match admission {
        AnonymousAdmission::Demand
        | AnonymousAdmission::Eager(
            EagerByContract::PagerControlGraph | EagerByContract::PolicyDisabled,
        ) => Some(true),
        AnonymousAdmission::Eager(EagerByContract::StaleRegionOverlap) => None,
        AnonymousAdmission::Eager(EagerByContract::PagerTransportAbsent)
        | AnonymousAdmission::Failed(_) => Some(false),
    };
    let first = pager_admission::admit_anonymous_region(t, start, end, prot);
    match published(first) {
        Some(done) => done,
        None => {
            // MAP_FIXED over a stale publication: withdraw and admit once more.
            let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, end);
            published(pager_admission::admit_anonymous_region(t, start, end, prot)).unwrap_or(false)
        }
    }
}

fn broker_map_file_private(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let mapping_end = checked_mapping_end(start, page_count(len)?)?;
    let page_flags = owned_protection_to_page_flags(args.prot)?;
    validate_target_exec_policy(t, args.prot)?;
    let source = file_mapping_source(t, args.fd)?;

    // A description bound to a sealed shared library object is served by
    // aliasing the object's immutable frames copy-on-write. Anything that
    // cannot be served completely falls through to the eager copy below.
    if let Some(result) = map_library_alias(args, t, start, len, mapping_end, &source)? {
        return publish_map_result(args, t, &result);
    }
    // A COMMIT that promised not to wait on storage must not turn into the
    // eager copy below. Nothing has changed yet, so the refusal is exact and the
    // service re-prepares (or commits with the waiting path).
    if wants_no_storage_wait(args) {
        return Err(i64::from(MM_BROKER_STATUS_NOT_RESIDENT));
    }

    // The eager copy below is a private, fully resident, writable-by-contract
    // range exactly like an eagerly wired anonymous mapping, so it is published
    // in the process VMA table the same way. Without a VMA a later `fork` could
    // not share these pages copy-on-write (a COW write fault resolves only
    // against a VMA) and had to copy every resident page into each child; that
    // was ~70 MiB per Chrome zygote child. Publication is best effort: a
    // process at its VMA ceiling or without a pager transport keeps the old
    // unpublished eager mapping.
    let vma_published = admit_eager_private_file_region(t, start, mapping_end, args.prot);

    let Some(map_result) =
        multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
            if !process_state.mapping_below_stack_guard(start, mapping_end) {
                return Err(LINUX_ENOMEM);
            }
            process_state
                .address_space_mut()
                .map_zeroed_user_bytes_at(VirtAddr::new(start), len, page_flags)
                .map_err(address_space_error_to_linux_errno)?;
            process_state.set_mapping_cursor(mapping_end);
            Ok::<RustosMmMapBrokerResult, i64>(RustosMmMapBrokerResult {
                addr: start,
                len: args.len,
            })
        })
    else {
        if vma_published {
            let _ = multitask::unmap_pager_vma_for_process(
                t.pid,
                Some(t.expected()),
                start,
                mapping_end,
            );
        }
        return Err(LINUX_ESRCH);
    };
    let map_result = match map_result {
        Ok(result) => result,
        Err(errno) => {
            if vma_published {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    mapping_end,
                );
            }
            return Err(errno);
        }
    };

    if let Err(errno) = copy_file_mapping(t, start, len, args.offset, &source, CallerDeadline::from_wire(args.deadline_ns)) {
        let _ = broker_unmap(args, t);
        return Err(errno);
    }
    publish_map_result(args, t, &map_result)
}

/// The registry object a file descriptor is currently bound to, if the
/// descriptor is an immutable-mount file that vfsd attested equal to a sealed
/// object. Verification happens here, under no lock but the registry's own and
/// without any IPC; the binding itself was created by `broker_bind_library`.
fn bound_library_object(t: MmTarget, fd: u64) -> Option<(u64, u64)> {
    multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let entry = process_state.handles().get_entry(fd)?;
            if !entry.rights().allows_read() {
                return None;
            }
            match entry.handle() {
                KernelHandle::KernelVfs(kv) if kv.kind() == RemoteVfsHandleKind::File => {
                    let desc = super::kernel_vfs::KernelVfsDescription::as_desc(kv)?;
                    match desc.library_binding() {
                        LibraryBinding::Bound { object } => Some((object, kv.len())),
                        _ => None,
                    }
                }
                KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File => {
                    match remote.library_binding() {
                        LibraryBinding::Bound { object } => Some((object, remote.len())),
                        _ => None,
                    }
                }
                _ => None,
            }
        },
    )?
}

/// Binds a descriptor's open description to a sealed library object.
///
/// Only syscalld's mapping-policy capability reaches this, and the identity
/// comes from vfsd, asked about the descriptor's own `remote_id`; neither the
/// guest nor syscalld names an object. The vfsd round trip happens with no
/// process-state lock held, so the handle is re-checked (same handle token,
/// same remote id) before the binding is recorded.
fn broker_bind_library(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let demand_len = if args.flags & MM_BROKER_BIND_FLAG_DEMAND != 0 {
        args.len
    } else {
        0
    };
    let result = match broker_bind_library_inner(t, args.fd, demand_len, args.deadline_ns)? {
        Some((object, len)) => RustosMmLibraryBindBrokerResult {
            bound: 1,
            object,
            len,
        },
        None => RustosMmLibraryBindBrokerResult::default(),
    };
    write_out(args, &result)
}

pub(super) fn execute_mm_bind_library(
    t: MmTarget,
    fd: u64,
    demand_len: u64,
    deadline_ns: u64,
) -> Result<bool, i64> {
    Ok(broker_bind_library_inner(t, fd, demand_len, deadline_ns)?.is_some())
}

fn broker_bind_library_inner(
    t: MmTarget,
    fd: u64,
    demand_len: u64,
    deadline_ns: u64,
) -> Result<Option<(u64, u64)>, i64> {
    struct Snapshot {
        token: u64,
        remote_id: u64,
        len: u64,
        binding: LibraryBinding,
        path: String,
        local_identity: Option<Option<rustos_user_abi::syscall::VfsFileIdentityWire>>,
    }
    let Some(snapshot) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
            if !entry.rights().allows_read() {
                return Err(LINUX_EACCES);
            }
            match entry.handle() {
                KernelHandle::KernelVfs(kv) if kv.kind() == RemoteVfsHandleKind::File => {
                    let desc = super::kernel_vfs::KernelVfsDescription::as_desc(kv)
                        .ok_or(LINUX_EBADF)?;
                    Ok(Snapshot {
                        token: kv.token_id(),
                        remote_id: 0,
                        len: kv.len(),
                        binding: desc.library_binding(),
                        path: String::from(kv.path()),
                        local_identity: Some(desc.early_file_identity()),
                    })
                }
                KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File => {
                    Ok(Snapshot {
                        token: remote.token_id(),
                        remote_id: remote.remote_id(),
                        len: remote.len(),
                        binding: remote.library_binding(),
                        path: remote.path(),
                        local_identity: None,
                    })
                }
                _ => Err(LINUX_EINVAL),
            }
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    let snapshot = snapshot?;
    let demand_requested = demand_len != 0;

    // Already attested: revalidate the generation and answer without IPC.
    match snapshot.binding {
        LibraryBinding::Bound { object } => {
            if let Ok(view) = REGISTRY.lock().view(object) {
                if view.len == snapshot.len {
                    return Ok(Some((object, view.len)));
                }
            }
        }
        LibraryBinding::Ineligible { registry_epoch } => {
            // A verdict recorded for a small mapping said "no object", not "no
            // object may ever be created"; a demand request re-attests once.
            if registry_epoch == REGISTRY.lock().epoch() && !demand_requested {
                return Ok(None);
            }
        }
        LibraryBinding::Unknown => {}
    }
    // Nothing servable means nothing can match, and without a demand request
    // nothing will be created; do not spend a vfsd round trip.
    if !demand_requested && !REGISTRY.lock().has_sealed_objects() {
        crate::library_cache::note_decline(crate::library_cache::Decline::NothingSealed, 0);
        return Ok(None);
    }

    // vfsd attestation failing (timeout, ENOENT, a non-volume file) is "not
    // eligible", never an error for the mmap that follows.
    let attested;
    let decision = match snapshot.local_identity {
        Some(Some(file)) => {
            let decision = decide_bind(&REGISTRY.lock(), &file, snapshot.len);
            attested = file;
            decision
        }
        Some(None) => return Ok(None),
        None => match offload_ops::call_remote_vfs_file_identity(
            snapshot.remote_id,
            t.pid,
            CallerDeadline::from_wire(deadline_ns),
        ) {
            Ok(file) => {
                let decision = decide_bind(&REGISTRY.lock(), &file, snapshot.len);
                attested = file;
                decision
            }
            Err(errno) => {
                crate::library_cache::note_decline(
                    crate::library_cache::Decline::AttestFailed,
                    errno as u64,
                );
                return Ok(None);
            }
        },
    };
    // No pager-warmed object matches. For a large private mapping of an exactly
    // attested file allowing demand mapping, create the file's demand object
    // instead; the map that follows fills it and every later mapping aliases it.
    let decision = match (decision, attested) {
        (BindDecision::NotEligible { .. }, file)
            if demand_requested && file.allows_demand_map() && file.len == snapshot.len =>
        {
            match create_demand_object(&file, snapshot.path.as_str()) {
                Some(object) => BindDecision::Bound(object),
                None => decision,
            }
        }
        _ => decision,
    };
    if matches!(decision, BindDecision::NotEligible { .. }) {
        if attested.allows_demand_map() {
            record_library_bind_mismatch(&attested, snapshot.len);
        }
        crate::library_cache::note_decline(
            crate::library_cache::Decline::NoMatchingObject,
            snapshot.len,
        );
    }
    let binding = match decision {
        BindDecision::Bound(object) => {
            REGISTRY.lock().set_locator(object, snapshot.path);
            LibraryBinding::Bound { object }
        },
        BindDecision::NotEligible { registry_epoch } => {
            LibraryBinding::Ineligible { registry_epoch }
        }
    };
    let Some(recorded) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let slot = process_state.handles_mut().get_mut(fd).ok_or(LINUX_EBADF)?;
            match slot {
                KernelHandle::KernelVfs(kv) if kv.token_id() == snapshot.token => {
                    if let Some(desc) = super::kernel_vfs::KernelVfsDescription::as_desc(kv) {
                        desc.set_library_binding(binding);
                    }
                    Ok(())
                }
                KernelHandle::RemoteVfs(remote)
                    if remote.token_id() == snapshot.token
                        && remote.remote_id() == snapshot.remote_id =>
                {
                    remote.set_library_binding(binding);
                    Ok(())
                }
                // The descriptor was closed or replaced while vfsd answered.
                _ => Err(LINUX_EBADF),
            }
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    recorded?;
    match decision {
        BindDecision::Bound(object) => Ok(Some((object, snapshot.len))),
        BindDecision::NotEligible { .. } => Ok(None),
    }
}

/// Throttled diagnostic for immutable files that failed both warm-object
/// binding and demand-object creation, avoiding milestone ringbuffer drops.
fn record_library_bind_mismatch(
    file: &rustos_user_abi::syscall::VfsFileIdentityWire,
    guest_len: u64,
) {
    static SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    // ORDERING: Relaxed; monotonic telemetry throttle only.
    let count = SEEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if count <= 16 || count.is_power_of_two() {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "library-bind-mismatch",
            file.object,
            file.len ^ (guest_len << 32),
        );
    }
}

/// Splits a page-aligned file mapping `[first_page, first_page + pages)` into
/// the prefix of pages backed by `file_len` and any zero-filled tail pages
/// completely beyond EOF's page (e.g., an ELF `.bss` span mapped by `ld.so`).
/// Returns `None` if `first_page` starts at or beyond EOF's page or overflows.
fn library_alias_page_split(first_page: u64, pages: u64, file_len: u64) -> Option<(u64, u64)> {
    let _ = first_page.checked_add(pages)?;
    let file_pages = file_len.div_ceil(PAGE_SIZE);
    if first_page >= file_pages {
        return None;
    }
    let alias_pages = pages.min(file_pages - first_page);
    Some((alias_pages, pages - alias_pages))
}

fn library_error_detail(error: crate::library_cache::LibraryError) -> u64 {
    use crate::library_cache::LibraryError;
    match error {
        LibraryError::Invalid => 1,
        LibraryError::Exists => 2,
        LibraryError::NoSlots => 3,
        LibraryError::Budget => 4,
        LibraryError::Stale => 5,
        LibraryError::Authority => 6,
        LibraryError::Incomplete => 7,
        LibraryError::Sealed => 8,
        LibraryError::Source(_) => 9,
    }
}

/// Whether this map COMMIT promised not to wait on vfsd/storaged.
fn wants_no_storage_wait(args: &RustosMmBrokerArgs) -> bool {
    args.flags & MM_BROKER_FLAG_NO_STORAGE_WAIT != 0
}

pub(in crate::user::syscall) struct PreparedLibraryMapping {
    pub(in crate::user::syscall) view: crate::library_cache::ObjectView,
    pub(in crate::user::syscall) pins: Vec<kernel_mm::api::frame_source::FrameSourcePin>,
    pub(in crate::user::syscall) pages: u64,
    pub(in crate::user::syscall) lazy: Option<multitask::FileVmaPins>,
}

fn lazy_library_view(pid: u64, object: u64, len: u64) -> Option<(crate::library_cache::ObjectView, multitask::FileVmaPins)> {
    if pager_admission::in_pager_control_graph(pid, crate::pager_policy::anonymous_policy()) {
        return None;
    }
    let epoch = pager_frame_owner()?.service_generation;
    REGISTRY.lock().lazy_view(object, len).filter(|(view, _)| view.owner_generation == epoch)
}

fn pin_library_range(
    object: u64,
    file_len: u64,
    first_page: u64,
    alias_pages: u64,
) -> Option<(crate::library_cache::ObjectView, Vec<kernel_mm::api::frame_source::FrameSourcePin>)> {
    let registry = REGISTRY.lock();
    let Ok(view) = registry.view(object) else {
        return None;
    };
    if view.len != file_len {
        return None;
    }
    let pins = match registry.pin_range(&KernelSources, object, first_page, alias_pages) {
        Ok(pins) => pins,
        Err(error) => {
            drop(registry);
            crate::library_cache::note_decline(
                crate::library_cache::Decline::PinFailed,
                library_error_detail(error),
            );
            return None;
        }
    };
    Some((view, pins))
}

/// Shared ELF/Win32 helper: binds `fd` to a `library_cache` object, demand-fills
/// `[first_page, first_page + requested_pages)` bounded by EOF, and returns the
/// pinned cached frames together with the `ObjectView` for `PagerVma` admission.
pub(in crate::user::syscall) fn prepare_shared_file_mapping(
    pid: u64,
    expected: multitask::ExpectedMm,
    fd: u64,
    first_page: u64,
    requested_pages: u64,
) -> Result<Option<PreparedLibraryMapping>, i64> {
    if requested_pages == 0 {
        return Ok(None);
    }
    let t = MmTarget {
        pid,
        process_generation: expected.process_generation,
        mm_generation: expected.mm_generation,
    };
    let Some((object, file_len)) =
        broker_bind_library_inner(t, fd, requested_pages.saturating_mul(PAGE_SIZE), 0)?
    else {
        return Ok(None);
    };
    let Some((alias_pages, _)) = library_alias_page_split(first_page, requested_pages, file_len) else {
        return Ok(None);
    };
    if let Some((view, hold)) = lazy_library_view(pid, object, file_len) {
        return Ok(Some(PreparedLibraryMapping { view, pins: Vec::new(), pages: alias_pages, lazy: Some(hold) }));
    }
    let source = file_mapping_source(t, fd)?;
    if REGISTRY.lock().is_demand(object)
        && !fill_demand_pages(
            t,
            &source,
            object,
            file_len,
            first_page,
            alias_pages,
            CallerDeadline::NONE,
        )
    {
        return Ok(None);
    }
    let Some((view, pins)) = pin_library_range(object, file_len, first_page, alias_pages) else {
        return Ok(None);
    };
    Ok(Some(PreparedLibraryMapping { view, pins, pages: alias_pages, lazy: None }))
}

/// `MM_BROKER_OP_PREPARE_RESIDENT`: the PREPARE half of a file-backed `mmap`.
///
/// Makes the library pages that `[offset, offset + len)` of a bound description
/// would alias resident, spending only what remains of `args.deadline_ns`. It
/// maps nothing and publishes nothing, so abandoning it (caller timeout, exit,
/// exec, a refused COMMIT) needs no undo: the residue is shared cache fill that
/// every later mapper reuses. The lease guard around it keeps the caller's
/// process/MM generations exact, and the COMMIT re-validates them.
///
/// Refusals are typed and side-effect free: `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED`
/// when the range is not a bound library range or could not be made resident
/// (the mapping then commits through the waiting path), `ETIMEDOUT` when the
/// caller's budget ended first.
fn broker_prepare_resident(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let not_accepted = i64::from(SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED);
    let deadline = CallerDeadline::from_wire(args.deadline_ns);
    let len = checked_len(args.len)?;
    if len == 0 || !args.offset.is_multiple_of(PAGE_SIZE) {
        return Err(LINUX_EINVAL);
    }
    deadline.remaining_ms()?;
    let source = file_mapping_source(t, args.fd)?;
    let Some((object, file_len)) = bound_library_object(t, args.fd) else {
        return Err(not_accepted);
    };
    let pages = page_count(len)? as u64;
    let first_page = args.offset / PAGE_SIZE;
    let Some((alias_pages, _)) = library_alias_page_split(first_page, pages, file_len) else {
        return Err(not_accepted);
    };
    if lazy_library_view(t.pid, object, file_len).is_some() || !REGISTRY.lock().is_demand(object) {
        // A faultable object needs no storage for COMMIT; a sealed object
        // is already resident. COMMIT repeats the check under a fresh pin.
        return Ok(());
    }
    if fill_demand_pages(t, &source, object, file_len, first_page, alias_pages, deadline) {
        return Ok(());
    }
    // A fill that ended because the budget ended is a timeout, not a refusal.
    deadline.remaining_ms()?;
    Err(not_accepted)
}

/// Maps a bound description by aliasing the sealed object's immutable frames.
///
/// `Ok(None)` means "not served here" and nothing was changed: the caller then
/// performs the ordinary eager copy. `Ok(Some(_))` is a complete mapping with
/// its VMA published. All pages are pinned before the first PTE is written, the
/// VMA is published before any leaf exists, and a failure after that point
/// withdraws both, so no partial range survives. When a mapping (such as an ELF
/// whole-span `mmap` including `.bss`) extends past EOF's page, the file-backed
/// prefix is aliased COW and the past-EOF tail is published as a contiguous
/// anonymous zeroed VMA.
fn map_library_alias(
    args: &RustosMmBrokerArgs,
    t: MmTarget,
    start: u64,
    len: usize,
    mapping_end: u64,
    source: &FileMappingSource,
) -> Result<Option<RustosMmMapBrokerResult>, i64> {
    // Only read-capable, page-aligned private mappings are served; PROT_NONE
    // reservations and unaligned offsets use the existing path.
    if linux_prot_is_rwx(args.prot) || args.prot & linux_abi::PROT_READ == 0 || !args.offset.is_multiple_of(PAGE_SIZE) {
        return Ok(None);
    }
    let Some((object, file_len)) = bound_library_object(t, args.fd) else {
        crate::library_cache::note_decline(crate::library_cache::Decline::Unbound, 0);
        return Ok(None);
    };
    let pages = page_count(len)? as u64;
    let first_page = args.offset / PAGE_SIZE;
    let Some((alias_pages, tail_pages)) = library_alias_page_split(first_page, pages, file_len) else {
        let end_byte = first_page
            .checked_add(pages)
            .and_then(|p| p.checked_mul(PAGE_SIZE))
            .unwrap_or(u64::MAX);
        crate::library_cache::note_decline(crate::library_cache::Decline::OutOfRange, end_byte);
        return Ok(None);
    };
    let alias_end = start
        .checked_add(alias_pages.checked_mul(PAGE_SIZE).ok_or(LINUX_EOVERFLOW)?)
        .ok_or(LINUX_EOVERFLOW)?;
    let page_flags = protection_to_page_flags(args.prot)?;
    let lazy = lazy_library_view(t.pid, object, file_len);
    if lazy.is_none() && !wants_no_storage_wait(args)
        && REGISTRY.lock().is_demand(object)
        && !fill_demand_pages(
            t,
            source,
            object,
            file_len,
            first_page,
            alias_pages,
            CallerDeadline::from_wire(args.deadline_ns),
        )
    {
        return Ok(None);
    }
    let (view, pins) = if let Some((view, _)) = &lazy {
        (*view, Vec::new())
    } else if let Some(resident) = pin_library_range(object, file_len, first_page, alias_pages) {
        resident
    } else {
        return Ok(None);
    };

    match pager_admission::admit_library_region(t, start, alias_end, args.prot, &view, args.offset) {
        Ok(()) => {}
        Err(pager_admission::LibraryAdmission::Unavailable) => {
            crate::library_cache::note_decline(
                crate::library_cache::Decline::AdmissionUnavailable,
                0,
            );
            return Ok(None);
        }
        Err(pager_admission::LibraryAdmission::Refused(errno)) => return Err(errno),
    }

    let eager_tail = if tail_pages > 0 {
        match pager_admission::admit_anonymous_region(t, alias_end, mapping_end, args.prot) {
            pager_admission::AnonymousAdmission::Demand => false,
            pager_admission::AnonymousAdmission::Eager(
                pager_admission::EagerByContract::PagerControlGraph
                | pager_admission::EagerByContract::PolicyDisabled,
            ) => true,
            pager_admission::AnonymousAdmission::Eager(
                pager_admission::EagerByContract::PagerTransportAbsent
                | pager_admission::EagerByContract::StaleRegionOverlap,
            ) => {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    alias_end,
                );
                crate::library_cache::note_decline(
                    crate::library_cache::Decline::AdmissionUnavailable,
                    0,
                );
                return Ok(None);
            }
            pager_admission::AnonymousAdmission::Failed(LINUX_ENOMEM) => {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    alias_end,
                );
                crate::library_cache::note_decline(
                    crate::library_cache::Decline::AdmissionUnavailable,
                    1,
                );
                return Ok(None);
            }
            pager_admission::AnonymousAdmission::Failed(errno) => {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    alias_end,
                );
                return Err(errno);
            }
        }
    } else {
        false
    };

    let Some(mapped) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            if !process_state.mapping_below_stack_guard(start, mapping_end) {
                return Err(LINUX_ENOMEM);
            }
            if lazy.is_none() {
                process_state.address_space_mut().map_cached_private_file_cow_batch_at(
                    VirtAddr::new(start), page_flags, &pins,
                ).map_err(address_space_error_to_linux_errno)?;
            }
            if tail_pages > 0 && eager_tail && args.prot != 0 {
                if let Err(err) = process_state
                    .address_space_mut()
                    .map_zeroed_user_pages_at(
                        VirtAddr::new(alias_end),
                        tail_pages as usize,
                        page_flags,
                    )
                {
                    let _ = process_state
                        .address_space_mut()
                        .unmap_present_user_pages_at(VirtAddr::new(start), alias_pages as usize);
                    return Err(address_space_error_to_linux_errno(err));
                }
            }
            process_state.set_mapping_cursor(mapping_end);
            Ok(RustosMmMapBrokerResult { addr: start, len: args.len })
        },
    ) else {
        let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
        return Err(LINUX_ESRCH);
    };
    match mapped {
        Ok(result) => {
            if lazy.is_none() {
                crate::library_cache::note_alias_map(alias_pages);
            }
            Ok(Some(result))
        }
        Err(errno) => {
            // Withdraw ONLY the newly installed VMA records; any preflighted
            // failure leaves prior mappings untouched.
            let _ = multitask::unmap_pager_vma_for_process(
                t.pid,
                Some(t.expected()),
                start,
                mapping_end,
            );
            Err(errno)
        }
    }
}

/// The frame-source owner identity of the live pager lease. Demand objects are
/// filed under it so a pager restart withdraws them together with its own
/// objects; they are not pager policy, the broker creates and fills them.
fn pager_frame_owner() -> Option<FrameSourceOwner> {
    let epoch = ipc_ops::service_endpoint_epoch(IPC_SERVICE_PAGERD)?;
    Some(FrameSourceOwner { service_slot: IPC_SERVICE_PAGERD, service_generation: epoch })
}

/// Free memory the system keeps untouched by demand growth.
const DEMAND_FREE_RESERVE_BYTES: u64 = 128 * 1024 * 1024;
/// Pages one vfsd read run fills; also the granule of claims (1 MiB so large
/// demand-filled libraries transfer via `VFS_IPC_OP_BULK_READ` instead of
/// many sequential 64 KiB `PREAD64` IPCs).
const DEMAND_FILL_RUN_PAGES: u64 = 256;
/// Longest a mapper waits for another process's in-flight fill of the pages it
/// needs before it copies privately instead.
const DEMAND_FILL_WAIT_NS: u64 = 3_000_000_000;

fn demand_decline(stage: u64, detail: u64) {
    crate::library_cache::note_decline(
        crate::library_cache::Decline::DemandUnavailable,
        stage << 32 | detail & 0xffff_ffff,
    );
}

fn drain_retired_frame_sources(max_batches: usize) {
    const BATCH: usize = 256;
    for _ in 0..max_batches {
        if kernel_mm::api::frame_source::reclaim_frame_sources(BATCH) < BATCH {
            break;
        }
    }
}

/// Creates (or finds) the demand object of an attested immutable file.
/// `None` leaves the description unbound and the eager copy in force.
fn create_demand_object(
    file: &rustos_user_abi::syscall::VfsFileIdentityWire,
    locator: &str,
) -> Option<u64> {
    let Some(owner) = pager_frame_owner() else {
        demand_decline(1, 0);
        return None;
    };
    let Some(group) = multitask::current_user_job_charge_group() else {
        demand_decline(2, 0);
        return None;
    };
    let created =
        REGISTRY.lock().create_demand_with_locator(&KernelSources, owner, group, file, Some(locator));
    // Eviction inside create may have withdrawn up to a full demand object;
    // drain retired slots outside any registry lock so frames/slots return promptly.
    drain_retired_frame_sources(16);
    match created {
        Ok(object) => Some(object),
        // Another mapper of the same file won the race.
        Err(crate::library_cache::LibraryError::Exists) => {
            let mut registry = REGISTRY.lock();
            let handle = registry.find(file).map(|view| view.handle)?;
            registry.set_locator(handle, alloc::string::String::from(locator));
            Some(handle)
        }
        Err(error) => {
            demand_decline(3, library_error_detail(error));
            None
        }
    }
}

/// Makes pages `[first_page, first_page + pages)` of a demand object resident.
///
/// Missing pages are claimed in runs, read from vfsd into a scratch buffer and
/// supplied one by one, so a file range is read once no matter how many
/// processes map it. A range another process is already filling is waited for
/// (bounded); any failure releases this caller's claims and returns `false`,
/// leaving the object consistent for the next mapper.
fn fill_demand_pages(
    t: MmTarget,
    source: &FileMappingSource,
    object: u64,
    file_len: u64,
    first_page: u64,
    pages: u64,
    deadline: CallerDeadline,
) -> bool {
    let Some(owner) = pager_frame_owner() else {
        demand_decline(4, 0);
        return false;
    };
    let Some(group) = multitask::current_user_job_charge_group() else {
        demand_decline(5, 0);
        return false;
    };
    let end = first_page + pages;
    let mut from = first_page;
    let mut buffer: Vec<u8> = Vec::new();
    let started = crate::arch::clock::monotonic_nanos();
    loop {
        let claim = REGISTRY.lock().claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES);
        // A claim may have evicted another demand object; drain retired slots
        // outside the lock before checking free memory or supplying new frames.
        drain_retired_frame_sources(16);
        match claim {
            Ok(GapClaim::Done) => return true,
            Ok(GapClaim::Wait { resume }) => {
                from = resume;
                if crate::arch::clock::monotonic_nanos().saturating_sub(started) > DEMAND_FILL_WAIT_NS
                    || deadline.remaining_ms().is_err()
                {
                    demand_decline(6, 0);
                    return false;
                }
                multitask::yield_now();
            }
            Ok(GapClaim::Run { start, pages: run, resume }) => {
                from = resume;
                let admitted =
                    crate::memory::phys::free_bytes() >= DEMAND_FREE_RESERVE_BYTES + run * PAGE_SIZE;
                let filled = admitted
                    && fill_demand_run(
                        t, source, object, owner, group, file_len, start, run, &mut buffer, deadline,
                    );
                if !filled {
                    REGISTRY.lock().unclaim(object, start, run);
                    if !admitted {
                        demand_decline(7, 0);
                    }
                    return false;
                }
            }
            Err(error) => {
                demand_decline(8, library_error_detail(error));
                return false;
            }
        }
    }
}

fn fill_demand_run(
    t: MmTarget,
    source: &FileMappingSource,
    object: u64,
    owner: FrameSourceOwner,
    group: usize,
    file_len: u64,
    start: u64,
    run: u64,
    buffer: &mut Vec<u8>,
    deadline: CallerDeadline,
) -> bool {
    let offset = start * PAGE_SIZE;
    let want = (run * PAGE_SIZE).min(file_len.saturating_sub(offset)) as usize;
    // A successful read overwrites every supplied byte. Preserve capacity
    // and initialized length across adjacent runs instead of zeroing 1 MiB
    // before every read; a short fill never publishes any of this buffer.
    buffer.resize(want, 0);
    match read_source_range(t, source, offset, buffer, deadline) {
        Ok(read) if read == want => {}
        Ok(read) => {
            demand_decline(9, read as u64);
            return false;
        }
        Err(errno) => {
            demand_decline(10, errno as u64);
            return false;
        }
    }
    for (index, bytes) in buffer.chunks(PAGE_SIZE as usize).enumerate() {
        let page = start + index as u64;
        let mut supplied = REGISTRY.lock().supply_claimed(
            &KernelSources,
            object,
            owner,
            page,
            group,
            bytes,
        );
        if matches!(
            supplied,
            Err(crate::library_cache::LibraryError::Source(
                kernel_mm::api::frame_source::FrameSourceError::NoSlots
                    | kernel_mm::api::frame_source::FrameSourceError::NoMemory
            ))
        ) {
            drain_retired_frame_sources(32);
            supplied = REGISTRY.lock().supply_claimed(
                &KernelSources,
                object,
                owner,
                page,
                group,
                bytes,
            );
        }
        if let Err(error) = supplied {
            demand_decline(11, library_error_detail(error));
            return false;
        }
    }
    true
}

fn broker_map_memfd_shared(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let mapping_end = checked_mapping_end(start, page_count(len)?)?;
    let writable = args.prot & linux_abi::PROT_WRITE != 0;
    let memfd = memfd_source(t, args.fd, writable)?;
    let offset = usize::try_from(args.offset).map_err(|_| LINUX_EINVAL)?;
    let page_flags = protection_to_page_flags(args.prot)?;

    let result = memfd.with_reconcile_lock(|| {
        let (frames, page_count, hold) = memfd
            .acquire_mapping_with_eof_guard(offset, len, writable)
            .map_err(memfd_error_to_errno)?;
        multitask::with_process_state_by_generation_mut(
            t.pid,
            t.process_generation,
            t.mm_generation,
            |process_state| {
                if !process_state.mapping_below_stack_guard(start, mapping_end) {
                    return Err(LINUX_ENOMEM);
                }
                // The Job's mapping-record budget refuses before any page is mapped.
                if !process_state.admit_mapping_records(1) {
                    return Err(LINUX_ENOMEM);
                }
                process_state
                    .address_space_mut()
                    .map_external_user_pages_with_eof_guard(
                        VirtAddr::new(start),
                        &frames,
                        page_count,
                        page_flags,
                    )
                    .map_err(address_space_error_to_linux_errno)?;
                process_state.record_shared_memfd_mapping(
                    start,
                    args.len,
                    args.offset,
                    page_flags,
                    hold,
                );
                process_state.set_mapping_cursor(mapping_end);
                Ok::<RustosMmMapBrokerResult, i64>(RustosMmMapBrokerResult {
                    addr: start,
                    len: args.len,
                })
            },
        )
        .ok_or(LINUX_ESRCH)?
    })?;
    publish_map_result(args, t, &result)
}

/// Maps an authenticated app DMA-BUF capability. `args.offset` is the byte
/// offset inside the buffer; the physical address derives only from the
/// kernel-held allocation record and the verified aperture, never from a
/// descriptor or caller-supplied address.
fn broker_map_device_buffer(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let page_flags = surface_page_flags(args.prot)?;
    let write = page_flags.contains(PageTableFlags::WRITABLE);
    let page_count = page_count(len)?;
    let mapping_end = checked_mapping_end(start, page_count)?;
    let map_len = (page_count as u64).checked_mul(PAGE_SIZE).ok_or(LINUX_EINVAL)?;
    let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        if !process_state.mapping_below_stack_guard(start, mapping_end) {
            return Err(LINUX_ENOMEM);
        }
        let entry = process_state.handles().get_entry(args.fd).ok_or(LINUX_EBADF)?;
        if !entry.rights().allows_shared_map() || (write && !entry.rights().allows_write()) {
            return Err(LINUX_EACCES);
        }
        let KernelHandle::DeviceBuffer(capability) = entry.handle() else {
            return Err(LINUX_ENODEV);
        };
        let hold = capability
            .admit_mapping(args.offset, map_len, write)
            .map_err(|error| match error {
                kernel_ps::api::handles::BufferError::Permission => LINUX_EACCES,
                kernel_ps::api::handles::BufferError::Stale => LINUX_ESTALE,
                kernel_ps::api::handles::BufferError::Exhausted => LINUX_ENOMEM,
                _ => LINUX_EINVAL,
            })?;
        let aperture_offset = capability
            .aperture_offset()
            .checked_add(args.offset)
            .ok_or(LINUX_EINVAL)?;
        let phys = kernel_io_manager::api::app_buffer::aperture_phys(aperture_offset, map_len)
            .ok_or(LINUX_ENODEV)?;
        let mut frames = Vec::new();
        frames.try_reserve_exact(page_count).map_err(|_| LINUX_ENOMEM)?;
        for index in 0..page_count {
            frames.push(phys + (index as u64) * PAGE_SIZE);
        }
        if !process_state.admit_mapping_records(1) {
            return Err(LINUX_ENOMEM);
        }
        // Any failure below drops `hold`, which is correct: no PTE was left.
        let region = process_state
            .address_space_mut()
            .map_existing_user_pages_at(VirtAddr::new(start), &frames, page_flags)
            .map_err(address_space_error_to_linux_errno)?;
        process_state.record_device_buffer_mapping(region.start.as_u64(), map_len, hold);
        process_state.set_mapping_cursor(region.end().as_u64());
        Ok::<RustosMmMapBrokerResult, i64>(RustosMmMapBrokerResult {
            addr: region.start.as_u64(),
            len: args.len,
        })
    }) else {
        return Err(LINUX_ESRCH);
    };
    publish_map_result(args, t, &result?)
}

fn broker_map_device_shared(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let is_device_buffer = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |state| {
        matches!(
            state.handles().get_entry(args.fd).map(|entry| entry.handle()),
            Some(KernelHandle::DeviceBuffer(_))
        )
    })
    .unwrap_or(false);
    if is_device_buffer {
        return broker_map_device_buffer(args, t);
    }
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let page_flags = surface_page_flags(args.prot)?;
    let page_count = page_count(len)?;
    let mapping_end = checked_mapping_end(start, page_count)?;

    let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        if !process_state.mapping_below_stack_guard(start, mapping_end) {
            return Err(LINUX_ENOMEM);
        }
        let mut surface_fd = args.fd;
        let entry = process_state
            .handles()
            .get_entry(args.fd)
            .ok_or(LINUX_EBADF)?;
        if let Some(node) = crate::user::sysops::render_node::resolve(entry) {
            if !entry.rights().allows_read()
                || (page_flags.contains(PageTableFlags::WRITABLE) && !entry.rights().allows_write())
            {
                return Err(LINUX_EACCES);
            }
            let mapping = node?.map_buffer(
                crate::user::sysops::render_node::RenderMapTarget {
                    pid: t.pid,
                    process_generation: t.process_generation,
                    mm_generation: t.mm_generation,
                },
                args.offset,
                args.len,
                page_flags.contains(PageTableFlags::WRITABLE),
            )?;
            if mapping.frames.len() != page_count {
                return Err(LINUX_EINVAL);
            }
            if !process_state.admit_mapping_records(1) {
                return Err(LINUX_ENOMEM);
            }
            // Any failure below drops `mapping.hold`, which is correct: no
            // PTE was left, so the lease or shadow pin is simply released.
            let region = process_state.address_space_mut()
                .map_existing_user_pages_at(VirtAddr::new(start), &mapping.frames, page_flags)
                .map_err(address_space_error_to_linux_errno)?;
            match mapping.hold {
                crate::user::sysops::render_node::RenderMappingHold::Shadow(hold) => {
                    // args.offset is a render token, not the backing offset.
                    process_state.record_shared_memfd_mapping(region.start.as_u64(), args.len, 0, page_flags, hold);
                }
                crate::user::sysops::render_node::RenderMappingHold::Pool(hold) => {
                    process_state.record_pool_mapping(region.start.as_u64(), args.len, hold);
                }
            }
            process_state.set_mapping_cursor(region.end().as_u64());
            return Ok((RustosMmMapBrokerResult { addr: region.start.as_u64(), len: args.len }, true));
        }
        match entry.handle() {
            KernelHandle::DisplaySurface(_) => {
                if !entry.rights().allows_shared_map() {
                    return Err(LINUX_EACCES);
                }
            }
            KernelHandle::RemoteVfs(remote)
                if remote.kind() == RemoteVfsHandleKind::Device
                    && remote.device_access() == VFS_DEVICE_ACCESS_DRM_COMPAT =>
            {
                if args.offset == 0 || !entry.rights().allows_read() {
                    return Err(LINUX_EINVAL);
                }
                surface_fd = args.offset;
            }
            KernelHandle::Device(_) if args.offset != 0 => {
                if !entry.rights().allows_shared_map() {
                    return Err(LINUX_EACCES);
                }
                surface_fd = args.offset;
            }
            _ => return Err(LINUX_ENODEV),
        }
        let surface_entry = process_state
            .handles()
            .get_entry(surface_fd)
            .ok_or(LINUX_EBADF)?;
        if !surface_entry.rights().allows_shared_map() {
            return Err(LINUX_EACCES);
        }
        let KernelHandle::DisplaySurface(mut surface) = *surface_entry.handle() else {
            return Err(LINUX_ENODEV);
        };
        if args.len != surface.mapping_len() {
            return Err(LINUX_EINVAL);
        }
        if let Some(region) = surface.mapped_region() {
            // Already mapped by an earlier call: reporting it again publishes
            // nothing new, so a failed result write must not tear it down.
            return Ok::<(RustosMmMapBrokerResult, bool), i64>((
                RustosMmMapBrokerResult {
                    addr: region.start.as_u64(),
                    len: region.end().as_u64().saturating_sub(region.start.as_u64()),
                },
                false,
            ));
        }
        let external_mapping = surface.external_physical_mapping();
        let mut shared_region_hold = None;
        let frames = if let Some((phys_start, external_len)) = external_mapping {
            if external_len != len || !phys_start.is_multiple_of(PAGE_SIZE) {
                return Err(LINUX_EINVAL);
            }
            let mut frames = Vec::with_capacity(page_count);
            for index in 0..page_count {
                frames.push(
                    phys_start
                        .checked_add((index as u64).saturating_mul(PAGE_SIZE))
                        .ok_or(LINUX_EINVAL)?,
                );
            }
            frames
        } else {
            let shared_region = surface.shared_region().ok_or(LINUX_EINVAL)?;
            shared_region_hold =
                Some(crate::ipc::acquire_shared_region_mapping(shared_region).ok_or(LINUX_EINVAL)?);
            crate::ipc::shared_region_frames(shared_region).ok_or(LINUX_EINVAL)?
        };
        if frames.len() != page_count {
            return Err(LINUX_EINVAL);
        }
        if !process_state.admit_mapping_records(1) {
            return Err(LINUX_ENOMEM);
        }
        // Both service-owned RAM and exact DVM atlas frames are WB. The
        // atlas's kernel alias was admitted by the shared-memory registry;
        // this does not expose command pages or any device register.
        let region = process_state
            .address_space_mut()
            .map_existing_user_pages_at(VirtAddr::new(start), &frames, page_flags)
            .map_err(address_space_error_to_linux_errno)?;
        if let Some(hold) = shared_region_hold {
            process_state.record_shared_region_mapping(region.start.as_u64(), args.len, hold);
        }
        if external_mapping.is_some() {
            // The surface handle's own record dies with the fd (close, dup2,
            // exec-cloexec) while the PTEs stay; this per-process record keeps
            // them recognizable as external backing so munmap can retire them.
            process_state.record_external_physical_mapping(region.start.as_u64(), args.len);
        }
        surface.set_mapped_region(region);
        let slot = process_state
            .handles_mut()
            .get_mut(surface_fd)
            .ok_or(LINUX_EBADF)?;
        *slot = KernelHandle::DisplaySurface(surface);
        process_state.set_mapping_cursor(region.end().as_u64());
        Ok::<(RustosMmMapBrokerResult, bool), i64>((
            RustosMmMapBrokerResult {
                addr: region.start.as_u64(),
                len: args.len,
            },
            true,
        ))
    }) else {
        return Err(LINUX_ESRCH);
    };
    let (result, fresh) = result?;
    if fresh {
        publish_map_result(args, t, &result)
    } else {
        write_out(args, &result)
    }
}

fn broker_protect(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let page_count = page_count(len)?;
    let end = checked_mapping_end(start, page_count)?;
    let page_flags = owned_protection_to_page_flags(args.prot)?;
    validate_target_exec_policy(t, args.prot)?;
    let pager_prot = pager_admission::pager_protection(args.prot).ok_or(LINUX_EINVAL)?;

    // A shared memfd mapping admitted read-only was never counted as writable
    // nor checked against F_SEAL_WRITE; granting write later would bypass both.
    // Refuse before any pager-VMA rewrite so a mixed range changes nothing.
    if page_flags.contains(PageTableFlags::WRITABLE) {
        let Some(forbidden) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |state| {
            state.shared_memfd_range_forbids_write_upgrade(start, end)
        }) else {
            return Err(LINUX_ESRCH);
        };
        if forbidden {
            return Err(LINUX_EACCES);
        }
    }

    let vma_ceiling = crate::pager_policy::anonymous_policy().process_vma_ceiling as usize;
    match retry_transient_range_edit("mprotect", || {
        multitask::protect_pager_vma_for_process_with_ceiling(
            t.pid,
            Some(t.expected()),
            start,
            end,
            pager_prot,
            page_flags,
            vma_ceiling,
        )
    }) {
        // Ring0 holds the only map of an anonymous range and has already
        // rewritten it under the exact process-state lock, publishing new VMA
        // generations for every surviving fragment. There is no second replica
        // to notify and therefore nothing that can disagree with it: the whole
        // class of "the pager kept granting the old rights" defects is gone
        // with the second copy, not merely reconciled faster.
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(multitask::PagerVmaError::Denied) => return Err(LINUX_EACCES),
        // The per-process VMA table cannot hold this edit's fragments. This is
        // a declared ring0 bound, not a memory shortage, and `ENOMEM` is the
        // closest errno `mprotect` is allowed to return for it - so name it in
        // the log, because "out of memory" with gigabytes free sends the next
        // investigation to the wrong subsystem every time.
        Err(multitask::PagerVmaError::Pressure) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-protect-vma-capacity",
                start,
                end,
            );
            return Err(LINUX_ENOMEM);
        }
        Err(multitask::PagerVmaError::Malformed) => return Err(LINUX_EINVAL),
        Err(refusal) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-vma-unmap-refused",
                args.target_pid,
                refusal as u64,
            );
            return Err(LINUX_EFAULT);
        }
    }

    let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        // Re-check under the lock that performs the PTE rewrite.
        if page_flags.contains(PageTableFlags::WRITABLE)
            && process_state.shared_memfd_range_forbids_write_upgrade(start, end)
        {
            return Err(LINUX_EACCES);
        }
        if !process_state.admit_immutable_mapping_edit(start, end) {
            return Err(LINUX_ENOMEM);
        }
        let result = process_state
            .address_space_mut()
            .protect_user_bytes(VirtAddr::new(start), len, page_flags)
            .map_err(address_space_error_to_linux_errno);
        if result.is_ok() {
            process_state.update_shared_memfd_page_flags_in_range(start, end, page_flags);
        }
        process_state.sync_mapping_kmem();
        result
    }) else {
        return Err(LINUX_ESRCH);
    };
    result
}

/// Retries one pager range edit while it reports transient contention.
///
/// `PagerVmaError::Unstable` means a writer held the publication, or an
/// exception-time installer had not yet dropped its permit - both bounded,
/// both about *this instant*. Reporting it to userspace as a hard error is the
/// mistake this whole class keeps making: `EFAULT` names a bad address, and
/// the address is fine. `mprotect` and `munmap` run in ordinary syscall
/// context, so a retry here is free and is what the condition actually calls
/// for. Exhausting the retries is a real anomaly, so it is counted and named
/// rather than folded into an ordinary errno.
fn retry_transient_range_edit<T>(
    operation: &'static str,
    mut edit: impl FnMut() -> Result<T, multitask::PagerVmaError>,
) -> Result<T, multitask::PagerVmaError> {
    const TRANSIENT_RANGE_EDIT_ATTEMPTS: usize = 8;
    let mut last = multitask::PagerVmaError::Unstable;
    for _ in 0..TRANSIENT_RANGE_EDIT_ATTEMPTS {
        match edit() {
            Err(multitask::PagerVmaError::Unstable) => {
                last = multitask::PagerVmaError::Unstable;
                core::hint::spin_loop();
            }
            other => return other,
        }
    }
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-range-edit-contended-out",
        TRANSIENT_RANGE_EDIT_ATTEMPTS as u64,
        operation.len() as u64,
    );
    Err(last)
}

fn broker_unmap(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let end = checked_mapping_end(start, page_count(len)?)?;
    unmap_user_range(t, start, end)
}

/// Unmap `[start, end)` of `t` and release every external custody record of
/// the range after the TLB shootdown. Shared by `munmap` and the forced revoke
/// of GPU pool mappings.
pub(super) fn unmap_user_range(t: MmTarget, start: u64, end: u64) -> Result<(), i64> {
    let vma_ceiling = crate::pager_policy::anonymous_policy().process_vma_ceiling as usize;
    let mut mutation_errno = None;
    let result = retry_transient_range_edit("munmap", || {
        multitask::unmap_pager_vma_for_process_with_ceiling(
            t.pid,
            Some(t.expected()),
            start,
            end,
            vma_ceiling,
            |state| {
                unmap_process_range(state, start, end).map_err(|errno| {
                    mutation_errno = Some(errno);
                    if errno == LINUX_ENOMEM {
                        multitask::PagerVmaError::Pressure
                    } else {
                        multitask::PagerVmaError::Stale
                    }
                })
            },
            |state| {
                // A lock never outlives its mapping: dropped under the same
                // process-state lock that removed the leaves.
                state.memlock_mut().release_mapping(start, end);
                state.release_shared_memfd_mappings_in_range(start, end);
                state.release_shared_region_mappings_in_range(start, end);
                state.release_device_buffer_mappings_in_range(start, end);
                state.release_pool_mappings_in_range(start, end);
                state.release_external_physical_mappings_in_range(start, end);
                // Drop a surface's mapping record only when this munmap
                // covers its whole region. A partial unmap leaves PTEs of the
                // rest present; dropping the record then would hide them from
                // `unmap_process_range`'s external-segment list, and every later
                // munmap of the remainder is refused as a foreign leaf.
                state.handles_mut().clear_covered_surface_mappings(start, end);
            },
        )
    });
    if let Some(errno) = mutation_errno {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "mm-unmap-leaf-refused",
            start,
            errno as u64,
        );
        return Err(errno);
    }
    match result {
        Ok(_) => Ok(()),
        Err(multitask::PagerVmaError::Pressure) => Err(LINUX_ENOMEM),
        Err(multitask::PagerVmaError::Malformed) => Err(LINUX_EINVAL),
        Err(refusal) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-vma-unmap-refused",
                t.pid,
                refusal as u64,
            );
            Err(LINUX_EFAULT)
        }
    }
}

/// Forced revoke of GPU pool mappings: unmap every range `pid` maps from
/// `lease`. Each unmap is TLB-synchronous and releases the lease hold only
/// after the shootdown, so the pool barrier can open once the last hold is
/// gone. A refusal (memory pressure, contention) leaves the hold in place and
/// the next pump retries.
pub(crate) fn unmap_pool_holder(
    pid: u64,
    process_generation: u32,
    mm_generation: u32,
    lease: kernel_ps::api::pool_lease::LeaseId,
) {
    let target = MmTarget { pid, process_generation, mm_generation };
    let segments = multitask::with_process_state_by_generation_mut(pid, process_generation, mm_generation, |state| {
        state.pool_segments_for_lease(lease)
    })
    .unwrap_or_default();
    for (start, end) in segments {
        if let Err(errno) = unmap_user_range(target, start, end) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "gpu-pool-forced-unmap-refused",
                start,
                errno as u64,
            );
        }
    }
}

/// `MM_BROKER_OP_MOVE`: relocate `[addr, addr + len)` to `offset` with no copy.
///
/// The direct MM adapter chose the destination and already unmapped whatever
/// `MREMAP_FIXED` replaces. This broker rechecks vacancy and refuses backing
/// it cannot re-key before moving any page-table leaves.
///
/// Invariant (see `kernel_ps::pager_vma::move_for_process_with_ceiling`): under the process
/// state lock the source publications are withdrawn, the leaves, their frame
/// claims and any `mlock` ranges move together, the TLB shootdown completes,
/// and only then are the destination publications made. A concurrent thread
/// therefore faults on the old range until the move starts, restarts during it,
/// and finds the finished mapping afterwards; a store that raced through a stale
/// translation hit the frame that is now the destination.
fn broker_move(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let old_start = checked_page_addr(args.addr)?;
    let pages = page_count(len)?;
    let old_end = checked_mapping_end(old_start, pages)?;
    let new_start = checked_page_addr(args.offset)?;
    let new_end = checked_mapping_end(new_start, pages)?;
    let vma_ceiling = crate::pager_policy::anonymous_policy().process_vma_ceiling as usize;
    let mut refusal = None;
    let result = retry_transient_range_edit("mremap", || {
        multitask::move_pager_vma_range_for_process_with_ceiling(
            t.pid,
            Some(t.expected()),
            old_start,
            old_end,
            new_start,
            vma_ceiling,
            |state| {
                move_process_range(state, old_start, old_end, new_start, new_end).map_err(
                    |errno| {
                        refusal = Some(errno);
                        multitask::PagerVmaError::Stale
                    },
                )
            },
        )
    });
    if let Some(errno) = refusal {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "mm-move-refused",
            old_start,
            errno as u64,
        );
        return Err(errno);
    }
    match result {
        Ok(_) => Ok(()),
        Err(multitask::PagerVmaError::Overlap | multitask::PagerVmaError::Pressure) => {
            Err(LINUX_ENOMEM)
        }
        Err(multitask::PagerVmaError::Malformed) => Err(LINUX_EINVAL),
        Err(refusal) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-vma-move-refused",
                args.target_pid,
                refusal as u64,
            );
            Err(LINUX_EFAULT)
        }
    }
}

/// The page-table half of [`broker_move`], run under the process-state lock
/// with the source publications already withdrawn.
fn move_process_range(
    process_state: &mut multitask::UserProcessState,
    old_start: u64,
    old_end: u64,
    new_start: u64,
    new_end: u64,
) -> Result<(), i64> {
    if !process_state.mapping_below_stack_guard(new_start, new_end) {
        return Err(LINUX_ENOMEM);
    }
    // Shared memfd/region, DMA-BUF, fixed physical and surface mappings are
    // owned by records keyed on their address and released by their own owner;
    // image/heap/stack areas are labelled by address in /proc maps. None of
    // those has a claim this transaction can re-key, so they never move.
    if process_state.has_external_backing_in(old_start, old_end)
        || process_state.has_external_backing_in(new_start, new_end)
        || process_state.overlaps_labelled_area(old_start, old_end)
        || process_state.overlaps_labelled_area(new_start, new_end)
    {
        return Err(LINUX_ENOMEM);
    }
    // Reserve every record the lock ledger will need before any leaf moves, so
    // the relocation below cannot fail after the page tables changed.
    process_state
        .memlock_mut()
        .reserve_relocation(old_start, old_end)
        .map_err(|_| LINUX_ENOMEM)?;
    let pages = ((old_end - old_start) / PAGE_SIZE) as usize;
    process_state
        .address_space_mut()
        .move_present_user_leaves_at(VirtAddr::new(old_start), VirtAddr::new(new_start), pages)
        .map_err(|_| LINUX_ENOMEM)?;
    process_state
        .memlock_mut()
        .relocate(old_start, old_end, new_start)
        .expect("lock ledger capacity was reserved before the leaves moved");
    process_state.sync_mapping_kmem();
    Ok(())
}

/// `mlockall(MCL_FUTURE)`: lock a mapping the broker just created, charging
/// the limit recorded by `mlockall`. A mapping that does not fit is retired and
/// `mmap` fails with `ENOMEM`, exactly as Linux refuses it.
fn lock_new_mapping_for_mlockall(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let start = args.addr;
    let Some(end) = args
        .len
        .checked_add(PAGE_SIZE - 1)
        .map(|len| start.saturating_add(len & !(PAGE_SIZE - 1)))
    else {
        return Ok(());
    };
    let Some(locked) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |state| match state.memlock().future() {
            None => Ok(()),
            Some(future) => state
                .memlock_mut()
                .lock(start, end, future.limit_bytes)
                .map(|_| ()),
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    if locked.is_ok() {
        return Ok(());
    }
    // Nothing was recorded on refusal; retire the mapping that does not fit.
    let _ = broker_unmap(args, t);
    Err(LINUX_ENOMEM)
}

fn unmap_process_range(
    process_state: &mut multitask::UserProcessState,
    start: u64,
    end: u64,
) -> Result<(), i64> {
    let pages = page_count(usize::try_from(end - start).map_err(|_| LINUX_EINVAL)?)?;
    if !process_state.admit_immutable_mapping_edit(start, end) {
        return Err(LINUX_ENOMEM);
    }
    let mut external_segments = Vec::new();
    if process_state.has_external_backing_in(start, end) {
        external_segments.extend(process_state.shared_memfd_overlap_segments(start, end));
        external_segments.extend(process_state.shared_region_overlap_segments(start, end));
        external_segments.extend(process_state.external_physical_overlap_segments(start, end));
        external_segments.extend(process_state.device_buffer_overlap_segments(start, end));
        external_segments.extend(process_state.pool_overlap_segments(start, end));
        external_segments.extend(process_state.handles().surface_overlap_segments(start, end));
    }
    // One preflight/commit over the ENTIRE range: per-segment mutation
    // could remove a pager prefix, then fail allocation/ownership checks
    // on a later borrowed segment and restore misleading VMA authority.
    let result = process_state
        .address_space_mut()
        .unmap_present_user_pages_with_external_at(VirtAddr::new(start), pages, &external_segments)
        .map(|_| ())
        .map_err(address_space_error_to_linux_errno);
    process_state.sync_mapping_kmem();
    result
}

fn file_mapping_source(t: MmTarget, fd: u64) -> Result<FileMappingSource, i64> {
    let Some(source) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
        if !entry.rights().allows_read() {
            return Err(LINUX_EACCES);
        }
        match entry.handle() {
            KernelHandle::KernelVfs(kv) if kv.kind() == RemoteVfsHandleKind::File => {
                Ok(FileMappingSource::KernelVfs(kv.clone()))
            }
            KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File => {
                Ok(FileMappingSource::Remote {
                    remote_id: remote.remote_id(),
                    path: remote.path(),
                })
            }
            _ => Err(LINUX_EINVAL),
        }
    }) else {
        return Err(LINUX_ESRCH);
    };
    source
}

fn memfd_source(t: MmTarget, fd: u64, writable: bool) -> Result<MemfdHandle, i64> {
    let Some(source) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
        let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
        match entry.handle() {
            KernelHandle::Memfd(memfd) => {
                if !entry.rights().allows_read() || (writable && !entry.rights().allows_write()) {
                    return Err(LINUX_EACCES);
                }
                Ok(memfd.clone())
            }
            _ => Err(LINUX_EINVAL),
        }
    }) else {
        return Err(LINUX_ESRCH);
    };
    source
}

/// Reads up to `VFS_BULK_READ_MAX_BYTES` from `remote_id` via `VFS_IPC_OP_BULK_READ`
/// using the queued handle-receiving IPC transport (never rendezvous) so `vfsd`
/// can offload the transfer to a transient worker and return a sealed memfd.
fn call_remote_vfs_bulk_read(
    remote_id: u64,
    client_pid: u64,
    offset: u64,
    dest: &mut [u8],
    deadline: CallerDeadline,
) -> Result<usize, i64> {
    let want = dest.len().min(VFS_BULK_READ_MAX_BYTES);
    if want == 0 {
        return Ok(0);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_BULK_READ);
    request.remote_id = remote_id;
    request.pid = client_pid;
    request.arg0 = offset;
    request.arg1 = want as u64;
    let request_bytes = as_bytes(request.as_ref());
    let (response_bytes, entries) =
        ipc_ops::call_service_endpoint_with_received_entries_with_timeout(
            IPC_SERVICE_VFSD,
            request_bytes,
            1,
            // The wait is the class limit or what remains of the caller's
            // budget, whichever ends first.
            deadline.cap_timeout_ms(ipc_ops::ServiceIpcClass::BulkData.timeout_ms())?,
        )?;
    let Some(response) = VfsBulkReadResponse::from_bytes(&response_bytes) else {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    };
    if response.version != VFS_IPC_ABI_VERSION
        || response.op != VFS_IPC_OP_BULK_READ
        || response.reserved0 != 0
    {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    }
    if response.status != 0 {
        ipc_ops::drop_transfer_entries(entries);
        return Err(i64::from(response.status));
    }
    if response.bytes_read == 0 {
        let extra_handles = !entries.is_empty();
        ipc_ops::drop_transfer_entries(entries);
        return if extra_handles { Err(LINUX_EINVAL) } else { Ok(0) };
    }
    let Ok(bytes_read) = usize::try_from(response.bytes_read) else {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    };
    if bytes_read > want || entries.len() != 1 {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    }
    let copied = match entries[0].entry().handle() {
        KernelHandle::Memfd(memfd) => memfd.read_at(0, &mut dest[..bytes_read]),
        _ => {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
    };
    ipc_ops::drop_transfer_entries(entries);
    if copied != bytes_read {
        return Err(LINUX_EIO);
    }
    Ok(bytes_read)
}

/// Fills `buf` from `source` at `offset`, short only at end of file.
fn read_source_range(
    t: MmTarget,
    source: &FileMappingSource,
    offset: u64,
    buf: &mut [u8],
    deadline: CallerDeadline,
) -> Result<usize, i64> {
    let mut filled = 0usize;
    while filled < buf.len() {
        // Every vfsd round trip starts only with budget left.
        deadline.remaining_ms()?;
        let file_offset = offset.checked_add(filled as u64).ok_or(LINUX_EOVERFLOW)?;
        let count = buf.len() - filled;
        let read = match source {
            FileMappingSource::KernelVfs(kv) => {
                let desc = super::kernel_vfs::KernelVfsDescription::as_desc(kv)
                    .ok_or(LINUX_EBADF)?;
                desc.pread(file_offset, &mut buf[filled..])?
            }
            FileMappingSource::Remote { remote_id, path } => {
                match kernel_io_manager::api::block::read_bootstrap_file_range(
                    path,
                    file_offset,
                    &mut buf[filled..],
                ) {
                    Ok(Some(read)) => read,
                    Ok(None) => {
                        let cache_hit = crate::vfs_clean_cache::try_read_range(
                            *remote_id,
                            file_offset,
                            count,
                            block_broker_ops::read_proof::verify_live_clean_cache,
                            |copied_so_far, bytes| {
                                buf[filled + copied_so_far..filled + copied_so_far + bytes.len()]
                                    .copy_from_slice(bytes);
                                Ok(())
                            },
                        )?;
                        match cache_hit {
                            crate::vfs_clean_cache::CacheReadOutcome::Hit { copied, eof } => {
                                filled += copied;
                                if eof || filled >= buf.len() {
                                    break;
                                }
                                continue;
                            }
                            crate::vfs_clean_cache::CacheReadOutcome::Miss => {}
                        }
                        let bulk = if count >= VFS_BULK_READ_MIN_BYTES {
                            match call_remote_vfs_bulk_read(
                                *remote_id,
                                t.pid,
                                file_offset,
                                &mut buf[filled..],
                                deadline,
                            ) {
                                Ok(read) => Some(read),
                                // Transient worker saturation or unsupported virtual file:
                                // fall back seamlessly to inline `PREAD64`.
                                Err(LINUX_EAGAIN | LINUX_EOPNOTSUPP_ERRNO) => None,
                                Err(errno) => return Err(errno),
                            }
                        } else {
                            None
                        };
                        if let Some(read) = bulk {
                            read
                        } else {
                            let bytes = offload_ops::call_remote_vfs_read_bytes(
                                *remote_id,
                                t.pid,
                                file_offset,
                                // Return to the cache/proof check after every inline
                                // reply: a read-ahead fill may cover the next page.
                                count.min(FILE_COPY_CHUNK),
                                deadline,
                            )?;
                            let read = bytes.len().min(count);
                            buf[filled..filled + read].copy_from_slice(&bytes[..read]);
                            read
                        }
                    }
                    Err(_) => return Err(LINUX_EIO),
                }
            }
        };
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

fn copy_file_mapping(
    t: MmTarget,
    start: u64,
    len: usize,
    offset: u64,
    source: &FileMappingSource,
    deadline: CallerDeadline,
) -> Result<(), i64> {
    let mut copied = 0usize;
    let chunk_cap = if len >= VFS_BULK_READ_MIN_BYTES {
        FILE_COPY_BULK_CHUNK
    } else {
        FILE_COPY_CHUNK
    };
    let mut chunk = vec![0; chunk_cap.min(len)];

    while copied < len {
        let count = (len - copied).min(chunk.len());
        let file_offset = offset.checked_add(copied as u64).ok_or(LINUX_EOVERFLOW)?;
        let read = read_source_range(t, source, file_offset, &mut chunk[..count], deadline)?;
        if read == 0 {
            break;
        }

        let dest = start.checked_add(copied as u64).ok_or(LINUX_EOVERFLOW)?;
        let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {
            process_state
                .address_space()
                .initialize_user_bytes(VirtAddr::new(dest), &chunk[..read])
                .map_err(address_space_error_to_linux_errno)
        }) else {
            return Err(LINUX_ESRCH);
        };
        result?;
        copied += read;
        if read < count {
            break;
        }
    }
    Ok(())
}

/// Reports a freshly published mapping to the broker caller.
///
/// The mapping is already live in the target when the result is written, and
/// the caller only learns of it through that result. A failed write (bad or
/// short out buffer, unmapped page) would therefore leave a mapping nobody
/// knows about, so it is retired through the ordinary unmap path before the
/// error is returned.
fn publish_map_result(
    args: &RustosMmBrokerArgs,
    t: MmTarget,
    result: &RustosMmMapBrokerResult,
) -> Result<(), i64> {
    let Err(errno) = write_out(args, result) else {
        return Ok(());
    };
    let undo = RustosMmBrokerArgs {
        addr: result.addr,
        len: args.len,
        ..*args
    };
    // `broker_unmap` names its own refusal; the write error is the one the
    // caller must see.
    let _ = broker_unmap(&undo, t);
    Err(errno)
}

fn write_out<T: rustos_user_abi::wire::UserWire>(args: &RustosMmBrokerArgs, value: &T) -> Result<(), i64> {
    if args.out_ptr == 0 {
        return Ok(());
    }
    if args.out_len < core::mem::size_of::<T>() as u64 {
        return Err(LINUX_EINVAL);
    }
    write_user_struct_as(args.out_ptr, value)
}

fn broker_rights(rights: kernel_object::api::handle::HandleRights) -> u64 {
    let mut value = 0;
    if rights.allows_read() {
        value |= MM_BROKER_FD_RIGHT_READ;
    }
    if rights.allows_write() {
        value |= MM_BROKER_FD_RIGHT_WRITE;
    }
    if rights.allows_shared_map() {
        value |= MM_BROKER_FD_RIGHT_MAP;
    }
    value
}

fn copy_path(result: &mut RustosMmFdBrokerResult, path: &str) {
    let bytes = path.as_bytes();
    let len = bytes.len().min(MM_BROKER_PATH_CAPACITY);
    result.path[..len].copy_from_slice(&bytes[..len]);
    result.path_len = len as u32;
}

fn checked_len(len: u64) -> Result<usize, i64> {
    if len == 0 {
        return Err(LINUX_EINVAL);
    }
    usize::try_from(len).map_err(|_| LINUX_EINVAL)
}

fn checked_page_addr(addr: u64) -> Result<u64, i64> {
    if addr == 0 || !addr.is_multiple_of(PAGE_SIZE) {
        return Err(LINUX_EINVAL);
    }
    VirtAddr::try_new(addr).map_err(|_| LINUX_EINVAL)?;
    Ok(addr)
}

fn checked_mapping_end(start: u64, page_count: usize) -> Result<u64, i64> {
    let span = u64::try_from(page_count)
        .ok()
        .and_then(|pages| pages.checked_mul(PAGE_SIZE))
        .ok_or(LINUX_EOVERFLOW)?;
    let end = start.checked_add(span).ok_or(LINUX_EOVERFLOW)?;
    if end == 0 {
        return Err(LINUX_EOVERFLOW);
    }
    VirtAddr::try_new(end - 1).map_err(|_| LINUX_EINVAL)?;
    Ok(end)
}

fn page_count(len: usize) -> Result<usize, i64> {
    Ok(len
        .checked_add(PAGE_SIZE as usize - 1)
        .ok_or(LINUX_EINVAL)?
        / PAGE_SIZE as usize)
}

fn protection_to_page_flags(prot: u64) -> Result<PageTableFlags, i64> {
    if linux_prot_is_rwx(prot) { return Err(LINUX_EACCES); }
    owned_protection_to_page_flags(prot)
}

fn validate_target_exec_policy(t: MmTarget, prot: u64) -> Result<(), i64> {
    if !linux_prot_is_rwx(prot) { return Ok(()); }
    let allowed = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |state| {
        state.address_space().exec_memory_policy().permits(true, true)
    }).ok_or(LINUX_ESRCH)?;
    if allowed { Ok(()) } else { Err(LINUX_EACCES) }
}

fn linux_prot_is_rwx(prot: u64) -> bool {
    prot & linux_abi::PROT_WRITE != 0 && prot & linux_abi::PROT_EXEC != 0
}

fn owned_protection_to_page_flags(prot: u64) -> Result<PageTableFlags, i64> {
    let supported = linux_abi::PROT_READ | linux_abi::PROT_WRITE | linux_abi::PROT_EXEC;
    if prot & !supported != 0 {
        return Err(LINUX_EINVAL);
    }
    let mut flags = PageTableFlags::NO_EXECUTE;
    if prot == 0 {
        flags |= paging::USER_INACCESSIBLE_LEAF;
    }
    if prot & linux_abi::PROT_WRITE != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    if prot & linux_abi::PROT_EXEC != 0 {
        flags.remove(PageTableFlags::NO_EXECUTE);
    }
    Ok(flags)
}

fn surface_page_flags(prot: u64) -> Result<PageTableFlags, i64> {
    let supported = linux_abi::PROT_READ | linux_abi::PROT_WRITE;
    if prot & !supported != 0 || prot & linux_abi::PROT_EXEC != 0 {
        return Err(LINUX_EINVAL);
    }
    let mut flags = PageTableFlags::NO_EXECUTE;
    if prot & linux_abi::PROT_WRITE != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    Ok(flags)
}

fn memfd_error_to_errno(err: MemfdError) -> i64 {
    match err {
        MemfdError::Busy => LINUX_EBUSY,
        MemfdError::InvalidArgument => LINUX_EINVAL,
        MemfdError::NoMemory => LINUX_ENOMEM,
        MemfdError::PermissionDenied => LINUX_EACCES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The broker may act only on the incarnation its request lease captured.
    /// A by-PID primitive would let a late or replayed syscalld call land in
    /// whatever image `exec` installed under the same PID.
    #[test]
    fn mapping_effects_use_only_lease_bound_generation_exact_primitives() {
        let source = include_str!("mm_broker_ops.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        for forbidden in [
            "with_process_state_by_pid_mut",
            "unmap_pager_vma_for_process(args.target_pid",
            "protect_pager_vma_for_process(\n            args.target_pid",
            "first_user_mapping_conflict(args.target_pid",
        ] {
            assert!(
                !production.contains(forbidden),
                "by-PID mutation primitive reintroduced: {forbidden}"
            );
        }
        let dispatch = production
            .split("let result = if args.op == MM_BROKER_OP_SET_ANON_POLICY")
            .nth(1)
            .unwrap()
            .split("match result {")
            .next()
            .unwrap();
        assert!(dispatch.contains("mm_request_lease::begin_apply(args.ticket, args.target_pid)"));
        // Every remote non-policy operation reaches the common dispatcher
        // only through the in-flight lease guard.
        assert_eq!(dispatch.matches("execute_mm_broker_op(").count(), 1);
        assert!(dispatch.contains("Ok(apply) => execute_mm_broker_op(&args, apply.target())"));
        let effects = production.split_once("pub(super) fn execute_mm_broker_op")
            .unwrap().1.split_once("/// Names a refused mapping operation").unwrap().0;
        for op in [
            "MM_BROKER_OP_QUERY_LAYOUT",
            "MM_BROKER_OP_QUERY_CONFLICT",
            "MM_BROKER_OP_DESCRIBE_FD",
            "MM_BROKER_OP_PREPARE_RESIDENT",
            "MM_BROKER_OP_MAP_ANON",
            "MM_BROKER_OP_MAP_FILE_PRIVATE",
            "MM_BROKER_OP_MAP_MEMFD_SHARED",
            "MM_BROKER_OP_MAP_FILE_SHARED",
            "MM_BROKER_OP_MAP_DEVICE_SHARED",
            "MM_BROKER_OP_PROTECT",
            "MM_BROKER_OP_UNMAP",
            "MM_BROKER_OP_MOVE",
        ] {
            assert!(effects.contains(op), "{op} not dispatched");
        }
    }

    /// PREPARE changes nothing; a no-wait COMMIT refuses before its first side
    /// effect instead of falling through to the waiting eager copy.
    #[test]
    fn prepare_is_effect_free_and_a_no_wait_commit_refuses_before_any_effect() {
        let source = include_str!("mm_broker_ops.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        let prepare = production
            .split_once("fn broker_prepare_resident(")
            .unwrap()
            .1
            .split_once("/// Maps a bound description by aliasing")
            .unwrap()
            .0;
        for effect in [
            "address_space_mut",
            "map_zeroed_user",
            "publish_map_result",
            "admit_library_region",
            "admit_anonymous_region",
            "unmap_pager_vma_for_process",
            "set_mapping_cursor",
            "copy_file_mapping",
        ] {
            assert!(!prepare.contains(effect), "PREPARE must not {effect}");
        }
        let alias = production
            .split_once("fn map_library_alias(")
            .unwrap()
            .1
            .split_once("fn pager_frame_owner")
            .unwrap()
            .0;
        assert!(
            alias.find("wants_no_storage_wait").unwrap() < alias.find("fill_demand_pages(").unwrap(),
            "the no-wait gate must precede the fill"
        );
        let private = production
            .split_once("fn broker_map_file_private(")
            .unwrap()
            .1
            .split_once("fn bound_library_object")
            .unwrap()
            .0;
        let refusal = private.find("MM_BROKER_STATUS_NOT_RESIDENT").unwrap();
        assert!(refusal > private.find("map_library_alias(").unwrap());
        assert!(refusal < private.find("admit_eager_private_file_region(").unwrap());
        assert!(refusal < private.find("map_zeroed_user_bytes_at").unwrap());
    }

    /// Every nested vfsd wait of a mapping spends the caller's remaining budget.
    #[test]
    fn nested_vfs_waits_are_bounded_by_the_callers_remaining_budget() {
        let source = include_str!("mm_broker_ops.rs");
        let production = source.split("#[cfg(test)]").next().unwrap();
        let read = production
            .split_once("fn read_source_range(")
            .unwrap()
            .1
            .split_once("fn copy_file_mapping(")
            .unwrap()
            .0;
        assert!(read.contains("deadline.remaining_ms()?"), "budget checked before each round trip");
        assert!(read.contains("deadline,"), "the budget reaches the bulk and PREAD64 calls");
        let bulk = production
            .split_once("fn call_remote_vfs_bulk_read(")
            .unwrap()
            .1
            .split_once("fn read_source_range(")
            .unwrap()
            .0;
        assert!(bulk.contains("deadline.cap_timeout_ms("));
        assert!(!bulk.contains("call_service_endpoint_with_received_entries(\n"));
    }

    #[test]
    fn immutable_edit_reservations_are_reconciled_on_success_and_failure() {
        let source = include_str!("mm_broker_ops.rs");
        let protect = source.split_once("let Some(result) = multitask::with_process_state_by_generation_mut(t.pid, t.process_generation, t.mm_generation, |process_state| {").unwrap().1;
        let protect = protect.split_once("    result\n}").unwrap().0;
        let protect_result = protect.find("let result = process_state").unwrap();
        let protect_sync = protect.find("process_state.sync_mapping_kmem();").unwrap();
        assert!(protect_result < protect_sync);
        assert!(!protect[protect_result..protect_sync].contains("?;"));
        let unmap = source.split_once("fn unmap_process_range(").unwrap().1;
        let unmap = unmap.split_once("fn file_mapping_source(").unwrap().0;
        let count = unmap.find("let pages = page_count").unwrap();
        let reserve = unmap.find("admit_immutable_mapping_edit").unwrap();
        let result = unmap.find("let result = process_state").unwrap();
        let sync = unmap.find("process_state.sync_mapping_kmem();").unwrap();
        assert!(count < reserve && reserve < result && result < sync);
        assert!(!unmap[result..sync].contains("?;"));
    }

    #[test]
    fn mapping_range_rejects_noncanonical_and_wrapping_addresses() {
        assert_eq!(checked_page_addr(0), Err(LINUX_EINVAL));
        assert_eq!(checked_page_addr(0x0000_8000_0000_0000), Err(LINUX_EINVAL));
        assert_eq!(
            checked_mapping_end(!(PAGE_SIZE - 1), 2),
            Err(LINUX_EOVERFLOW)
        );
    }

    #[test]
    fn mapping_cursor_advances_to_the_rounded_region_end() {
        let start = 0x4000_0000;
        let pages = page_count(PAGE_SIZE as usize + 1).expect("page count");
        assert_eq!(pages, 2);
        assert_eq!(checked_mapping_end(start, pages), Ok(start + 2 * PAGE_SIZE));
    }

    #[test]
    fn library_alias_split_serves_file_prefix_across_elf_bss_tail() {
        // Exact libc.so.6 case from KVM logs: file_len=0x206e10 (519 pages),
        // ld.so whole-span mmap len=0x212000 (530 pages, 11-page .bss tail).
        assert_eq!(
            library_alias_page_split(0, 530, 0x206e10),
            Some((519, 11))
        );
        // Exact mapping inside file pages has no tail.
        assert_eq!(library_alias_page_split(0, 45, 183_024), Some((45, 0)));
        // Non-zero offset straddling EOF's page aliases only the live file pages.
        assert_eq!(
            library_alias_page_split(500, 30, 0x206e10),
            Some((19, 11))
        );
        // Mapping starting at or beyond EOF's page has no file pages to alias.
        assert_eq!(library_alias_page_split(519, 11, 0x206e10), None);
        assert_eq!(library_alias_page_split(0, 1, 0), None);
        assert_eq!(library_alias_page_split(u64::MAX, 1, PAGE_SIZE), None);
    }
}
