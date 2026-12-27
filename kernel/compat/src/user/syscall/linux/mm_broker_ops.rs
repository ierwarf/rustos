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

mod backing_io;
mod file_shared;
mod library_map;
mod mapping_ops;
mod pager_admission;
mod range_ops;
#[cfg(test)]
mod tests;

pub(in crate::user::syscall) use library_map::{
    prepare_shared_file_mapping, PreparedLibraryMapping,
};
pub(super) use library_map::execute_mm_bind_library;
pub(in crate::user::syscall) use pager_admission::{
    admit_library_region_vma_prot, admit_private_anonymous_vma,
    admit_private_anonymous_vma_with_residency, LibraryAdmission,
};
pub(crate) use range_ops::unmap_pool_holder;
pub(super) use range_ops::unmap_user_range;

use backing_io::{
    broker_rights, checked_len, checked_mapping_end, checked_page_addr, copy_file_mapping,
    copy_path, file_mapping_source, linux_prot_is_rwx, memfd_error_to_errno, memfd_source,
    memfd_source_with_may_write,
    owned_protection_to_page_flags, page_count, protection_to_page_flags, publish_map_result,
    read_source_range, surface_page_flags, validate_target_exec_policy, write_out,
};
use library_map::{broker_bind_library, broker_prepare_resident};
use mapping_ops::{broker_map_anon, broker_map_file_private, broker_map_memfd_shared};
use range_ops::{broker_move, broker_protect, broker_unmap, lock_new_mapping_for_mlockall};

use alloc::vec;
use alloc::vec::Vec;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

use rustos_user_abi::syscall::{
    RustosMmBrokerArgs, RustosMmConflictBrokerResult, RustosMmFdBrokerResult,
    RustosMmLayoutBrokerResult, RustosMmLibraryBindBrokerResult, RustosMmMapBrokerResult,
    RustosTmpfsExecSnapshotResult, ServiceCapability, MM_BROKER_ABI_VERSION,
    MM_BROKER_FD_KIND_DEVICE, MM_BROKER_FD_KIND_DEVICE_BUFFER, MM_BROKER_FD_KIND_DISPLAY_SURFACE,
    MM_BROKER_FD_KIND_FILE, MM_BROKER_FD_KIND_MEMFD, MM_BROKER_FD_KIND_NONE,
    MM_BROKER_FD_RIGHT_MAP, MM_BROKER_FD_RIGHT_READ, MM_BROKER_FD_RIGHT_WRITE,
    MM_BROKER_FLAG_NO_STORAGE_WAIT, MM_BROKER_OP_BIND_LIBRARY, MM_BROKER_OP_DESCRIBE_FD,
    MM_BROKER_OP_MAP_ANON, MM_BROKER_OP_MAP_DEVICE_SHARED, MM_BROKER_OP_MAP_FILE_PRIVATE,
    MM_BROKER_OP_MAP_FILE_SHARED, MM_BROKER_OP_MAP_MEMFD_SHARED, MM_BROKER_OP_MOVE,
    MM_BROKER_OP_PREPARE_RESIDENT, MM_BROKER_OP_PROTECT, MM_BROKER_OP_QUERY_CONFLICT,
    MM_BROKER_OP_QUERY_LAYOUT, MM_BROKER_OP_TMPFS_EXEC_SNAPSHOT, MM_BROKER_OP_UNMAP,
    MM_BROKER_PATH_CAPACITY, MM_BROKER_STATUS_NOT_RESIDENT, SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED,
    VFS_DEVICE_ACCESS_DRM_COMPAT, VFS_IPC_PATH_CAPACITY, VFS_IPC_PAYLOAD_CAPACITY,
};

use rustos_user_abi::pager::MM_BROKER_OP_SET_ANON_POLICY;
use rustos_user_abi::syscall::{
    IPC_SERVICE_PAGERD, IPC_SERVICE_VFSD, MM_BROKER_BIND_FLAG_DEMAND, VfsBulkReadResponse,
    VFS_BULK_READ_MAX_BYTES, VFS_BULK_READ_MIN_BYTES, VFS_IPC_ABI_VERSION,
    VFS_IPC_OP_BULK_READ,
};
use kernel_mm::api::frame_source::FrameSourceOwner;

use crate::library_cache::{decide_bind, BindDecision, GapClaim, KernelSources, REGISTRY};
use crate::user::handles::{KernelHandle, LibraryBinding, RemoteVfsHandleKind};
use crate::user::memfd::{MemfdError, MemfdHandle};
use super::mm_request_lease::{self, MmTarget};

const PAGE_SIZE: u64 = 4096;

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

pub(super) fn execute_mm_map_anon_shared(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    mapping_ops::map_anon_shared_memfd(args, t)?;
    lock_new_mapping_for_mlockall(args, t)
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
    let result = conflict.map_or(RustosMmConflictBrokerResult::default(), |(start, end)| {
        RustosMmConflictBrokerResult { start, end }
    });
    write_out(args, &result)
}

fn broker_query_layout(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let Some(result) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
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
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    write_out(args, &result?)
}

fn broker_describe_fd(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let Some(result) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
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
        },
    ) else {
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
    let Some(result) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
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
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    publish_map_result(args, t, &result?)
}

fn broker_map_device_shared(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let is_device_buffer = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |state| {
            matches!(
                state.handles().get_entry(args.fd).map(|entry| entry.handle()),
                Some(KernelHandle::DeviceBuffer(_))
            )
        },
    )
    .unwrap_or(false);
    if is_device_buffer {
        return broker_map_device_buffer(args, t);
    }
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let page_flags = surface_page_flags(args.prot)?;
    let page_count = page_count(len)?;
    let mapping_end = checked_mapping_end(start, page_count)?;

    let Some(result) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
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
                    || (page_flags.contains(PageTableFlags::WRITABLE)
                        && !entry.rights().allows_write())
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
                let region = if mapping.write_combine {
                    process_state
                        .address_space_mut()
                        .map_existing_user_pages_at_write_combine(
                            VirtAddr::new(start),
                            &mapping.frames,
                            page_flags,
                        )
                } else {
                    process_state
                        .address_space_mut()
                        .map_existing_user_pages_at(
                            VirtAddr::new(start),
                            &mapping.frames,
                            page_flags,
                        )
                }
                .map_err(address_space_error_to_linux_errno)?;
                match mapping.hold {
                    crate::user::sysops::render_node::RenderMappingHold::Shadow(hold) => {
                        // args.offset is a render token, not the backing offset.
                        process_state.record_shared_memfd_mapping(
                            region.start.as_u64(),
                            args.len,
                            0,
                            page_flags,
                            hold,
                        );
                    }
                    crate::user::sysops::render_node::RenderMappingHold::Pool(hold) => {
                        process_state.record_pool_mapping(region.start.as_u64(), args.len, hold);
                    }
                }
                process_state.set_mapping_cursor(region.end().as_u64());
                return Ok((
                    RustosMmMapBrokerResult {
                        addr: region.start.as_u64(),
                        len: args.len,
                    },
                    true,
                ));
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
                shared_region_hold = Some(
                    crate::ipc::acquire_shared_region_mapping(shared_region)
                        .ok_or(LINUX_EINVAL)?,
                );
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
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    let (result, fresh) = result?;
    if fresh {
        publish_map_result(args, t, &result)
    } else {
        write_out(args, &result)
    }
}
