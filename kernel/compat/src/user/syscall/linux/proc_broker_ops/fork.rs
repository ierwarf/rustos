//! Linux fork broker transaction.
//!
//! - **Owner:** `kernel-compat` composes Linux fork; `kernel-ps` owns process/VMA
//!   publication and `kernel-mm` owns COW PTE/frame transitions.
//! - **Boundary:** Only a validated policy request and exact source pid/tid may
//!   consume a reserved child lifecycle token.
//! - **Lifecycle:** Reserve invisible child, hold parent VMAs, clone COW state,
//!   publish suspended child VMAs, then activate exactly once.
//! - **Concurrency:** One process-state/VMA-writer transaction excludes mapping
//!   mutation and drains fault installers through parent downgrade.
//! - **Failure:** Every pre-activation error restores parent state, terminates
//!   the suspended child if published, and settles the exact reservation.
//! - **Forbidden:** No runnable child with a reservation hole, stale parent
//!   identity, partial COW ledger, or Windows CreateProcess inheritance.
//! - **Evidence:** `CowFrameLifecycle`, fork-hold/rollback witnesses, and the
//!   `fork_cow_private_write` KVM probe.

use super::*;

/// Process slots and scheduler task slots are returned by the housekeeping
/// reap pass, not by the parent's `wait`. A full table with exited children
/// pending is transient, so kick the pass and wait for it in short sleeps (it
/// may run on another CPU) before reporting EAGAIN.
///
/// Both resources are waited for: the process-table reservation (taken here)
/// and a scheduler task slot (observed here, taken when the child is
/// created). With only the first, a sequential fork/wait loop on a machine
/// whose task slots are nearly all in use occasionally found the table
/// free and the slot not yet retired, and the child was refused with EAGAIN
/// after the address space had already been cloned.
fn try_reserve_spawn_immediate(parent_pid: u64) -> Option<multitask::SpawnReservation> {
    let parent_job = multitask::process_job(parent_pid);
    let job_admits = parent_job.is_none_or(multitask::job_admits_process);
    if job_admits && multitask::task_slot_available() {
        return multitask::reserve_process_spawn();
    }
    None
}

fn fork_would_block() -> u64 {
    (-(fork_call::PROC_FORK_STATUS_WOULD_BLOCK as i64)) as u64
}

fn reserve_spawn_after_reclaim(parent_pid: u64) -> Option<multitask::SpawnReservation> {
    const RECLAIM_WAIT_NS: u64 = 100 * 1_000_000;
    // A fork joins its parent's Job, and the Job's process limit is checked
    // authoritatively only when the child is published, after the address space
    // has been cloned. An exited child still counts until the housekeeping pass
    // retires it, so check it here as well and wait the same way.
    let deadline_ns = crate::arch::clock::monotonic_nanos().saturating_add(RECLAIM_WAIT_NS);
    multitask::wait_for_resource(
        multitask::RES_PROCESS_SLOT | multitask::RES_TASK_SLOT | multitask::RES_JOB_PROCESS,
        deadline_ns,
        multitask::kick_housekeeping,
        || try_reserve_spawn_immediate(parent_pid),
    )
}

/// Longest the COW clone waits for frames or VMA stability before giving up.
/// Both waits are event-driven via `wait_for_resource_change`; the 50 ms safety
/// watchdog covers only the rare case where a producer released while holding a
/// spin lock or inside an IRQ (advancing the epoch without direct `wake_task`).
const FORK_FRAME_WAIT_NS: u64 = 250 * 1_000_000;
const FORK_VMA_STABLE_WAIT_NS: u64 = 250 * 1_000_000;
const RESOURCE_WAIT_WATCHDOG_NS: u64 = 50 * 1_000_000;
const FORK_COW_POOL_GROW_LIMIT: u32 = 64;

/// Waits on `RES_FRAMES | RES_COW_MAPPINGS` epoch changes after a frame- or
/// COW-mapping-pool-exhausted clone (no 5 ms fixed polling). Kicks housekeeping
/// at most once per wait episode and returns `false` once the 250 ms absolute
/// deadline is spent (the caller then fails with ENOMEM).
fn wait_for_fork_frames(
    deadline_ns: &mut Option<u64>,
    kicked: &mut bool,
    since: &multitask::ResourceEpochSnapshot,
    free_at_failure: u64,
) -> bool {
    let now = crate::arch::clock::monotonic_nanos();
    let deadline = *deadline_ns.get_or_insert_with(|| now.saturating_add(FORK_FRAME_WAIT_NS));
    if now >= deadline {
        return false;
    }
    if !core::mem::replace(kicked, true) {
        multitask::kick_housekeeping();
    }
    if crate::memory::phys::free_bytes() > free_at_failure {
        return true;
    }
    let step_deadline = deadline.min(now.saturating_add(RESOURCE_WAIT_WATCHDOG_NS));
    let _ = multitask::wait_for_resource_change(
        multitask::RES_FRAMES | multitask::RES_COW_MAPPINGS,
        since,
        step_deadline,
    );
    true
}

/// Waits on `RES_VMA_STABLE` epoch changes after `PagerVmaError::Unstable`
/// (waking immediately when the last fault installer or writer exits; no 1 ms
/// polling). Does not kick housekeeping.
fn wait_for_vma_stable(
    deadline_ns: &mut Option<u64>,
    since: &multitask::ResourceEpochSnapshot,
) -> bool {
    let now = crate::arch::clock::monotonic_nanos();
    let deadline = *deadline_ns.get_or_insert_with(|| now.saturating_add(FORK_VMA_STABLE_WAIT_NS));
    if now >= deadline {
        return false;
    }
    let step_deadline = deadline.min(now.saturating_add(RESOURCE_WAIT_WATCHDOG_NS));
    let _ = multitask::wait_for_resource_change(multitask::RES_VMA_STABLE, since, step_deadline);
    true
}

/// `linux-fork-stage` detail for a refused clone: the address-space error in
/// the low byte and the free page count at refusal above it, so a failed fork
/// states whether the machine really was out of frames.
fn fork_failure_detail(error: u64, free_bytes: u64) -> u64 {
    (error & 0xff) | ((free_bytes / rustos_user_abi::pager::PAGER_PAGE_BYTES) << 8)
}

/// Upper bounds for an inline `PROC_FORK_FLAG_NONBLOCKING` fork on `syscalld`'s
/// receive loop. Larger address spaces immediately return `WOULD_BLOCK` so the
/// caller offloads them to a detached executor thread without stalling IPC.
const INLINE_NONBLOCKING_MAX_REGIONS: usize = 64;
const INLINE_NONBLOCKING_MAX_COW_PAGES: usize = 1024;

fn inline_nonblocking_fork_allowed(region_count: usize, cow_pages: usize) -> bool {
    region_count <= INLINE_NONBLOCKING_MAX_REGIONS
        && cow_pages <= INLINE_NONBLOCKING_MAX_COW_PAGES
}

pub(super) fn syscall_linux_rustos_proc_fork_broker(args_ptr: u64) -> u64 {
    if !current_process_can_policy() {
        return linux_errno(LINUX_EPERM);
    }
    let args: RustosProcForkBrokerArgs = match read_user_struct_as(args_ptr) {
        Ok(args) => args,
        Err(errno) => return linux_errno(errno),
    };
    if args.abi_version != rustos_user_abi::syscall::PROC_FORK_BROKER_ABI_VERSION
        || args.call_cookie == 0
        || args.reply_cap == 0
        || args.reserved0 != 0
        || args.flags & !fork_call::PROC_FORK_FLAG_NONBLOCKING != 0
        || args.source_pid == 0
        || args.source_tid == 0
        || !valid_process_fork_plan_locally(&args)
    {
        return linux_errno(LINUX_EINVAL);
    }
    let nonblocking = args.flags & fork_call::PROC_FORK_FLAG_NONBLOCKING != 0;
    let Some(thread_snapshot) =
        multitask::linux_thread_snapshot_by_ids(args.source_pid, args.source_tid)
    else {
        return linux_errno(LINUX_ESRCH);
    };
    let pre_reserved = if nonblocking {
        let Some(reservation) = try_reserve_spawn_immediate(args.source_pid) else {
            return fork_would_block();
        };
        Some(reservation)
    } else {
        None
    };
    if !fork_call::claim(&args) {
        if let Some(reservation) = pre_reserved {
            let _ = multitask::cancel_process_spawn(reservation);
        }
        return fork_stage_failed(25, LINUX_ETIMEDOUT, args.source_tid);
    }
    let spawn_reservation = match pre_reserved {
        Some(reservation) => reservation,
        None => match reserve_spawn_after_reclaim(args.source_pid) {
            Some(reservation) => reservation,
            None => return fork_stage_failed(20, LINUX_EAGAIN, 0),
        },
    };
    let is_vfork = (args.clone_flags & (linux_abi::CLONE_VM | linux_abi::CLONE_VFORK))
        == (linux_abi::CLONE_VM | linux_abi::CLONE_VFORK);
    let spawned_child = if is_vfork {
        spawn_vfork_child(&args, &thread_snapshot, spawn_reservation)
    } else {
        spawn_cow_fork_child(&args, &thread_snapshot, spawn_reservation)
    };
    let child_identity = match spawned_child {
        Ok(identity) => identity,
        Err(ret) if ret == fork_would_block() => {
            // Nonblocking COW clone hit transient shortage before spawning any
            // child or mutating parent PTEs; restore `Waiting` if still exact.
            return if fork_call::unclaim(&args) {
                ret
            } else {
                fork_stage_failed(25, LINUX_ETIMEDOUT, args.source_tid)
            };
        }
        Err(ret) => return ret,
    };
    let child_pid = child_identity.process_id();
    if !fork_call::stage(&args, child_pid) {
        // Cancellation or caller retirement won while the broker was busy.
        let _ = multitask::abort_suspended_user_process(child_identity);
        return fork_stage_failed(25, LINUX_ETIMEDOUT, child_pid);
    }
    child_pid
}

fn spawn_vfork_child(
    args: &RustosProcForkBrokerArgs,
    thread_snapshot: &multitask::LinuxThreadSnapshot,
    spawn_reservation: multitask::SpawnReservation,
) -> Result<multitask::ProcessIdentity, u64> {
    let clear_sighand = args.clone_flags & linux_abi::CLONE_CLEAR_SIGHAND != 0;
    let vforked = multitask::with_fork_parent_vfork_state_split(
        args.source_pid,
        |parent, regions| {
            if args.clone_flags & linux_abi::CLONE_CHILD_SETTID != 0 {
                validate_vfork_tid_write_target(parent, regions, args.ctid_ptr)?;
            }
            if args.clone_flags & linux_abi::CLONE_PARENT_SETTID != 0 {
                validate_vfork_tid_write_target(parent, regions, args.ptid_ptr)?;
            }
            Ok::<_, crate::memory::paging::AddressSpaceError>(())
        },
        |parent, validation| {
            validation?;
            let mut vfork_local = parent.fork_clone_vfork_local(clear_sighand, None);
            if vfork_local.linux_posix().pgid == 0 {
                vfork_local.linux_posix_mut().pgid = args.source_pid;
            }
            if vfork_local.linux_posix().sid == 0 {
                vfork_local.linux_posix_mut().sid = args.source_pid;
            }
            parent.begin_fork_handle_pin();
            Ok::<_, crate::memory::paging::AddressSpaceError>(vfork_local)
        },
    );
    let vfork_local = unpack_fork_parent_result(vforked, spawn_reservation)?;
    let fork_pin = ForkHandlePinGuard::new(args.source_pid);
    let bootstrap = build_fork_bootstrap(args, thread_snapshot);
    let inherited_service_refs = finish_acquire_service_refs(
        fork_pin,
        acquire_cloned_service_handle_refs_from_table(vfork_local.handles()),
        (args.source_pid, spawn_reservation),
    )?;
    let child_pid = match multitask::spawn_user_process_vfork_suspended_with_parent_reservation(
        vfork_local,
        bootstrap,
        args.source_pid,
        args.source_tid,
        multitask::DEFAULT_USER_TASK_WEIGHT_MICROS,
        spawn_reservation,
    ) {
        Ok(pid) => pid,
        Err(err) => {
            return Err(fail_fork_spawn(&inherited_service_refs, err, args.source_pid));
        }
    };
    let Some(child_identity) = multitask::live_user_process_identity_by_pid(child_pid) else {
        return Err(fork_stage_failed(23, LINUX_EAGAIN, child_pid));
    };
    // Unlike private fork, both TID stores can change the caller's MM.
    // An expired RPC must not leave an abandoned PID in that memory.
    Ok(child_identity)
}

fn acquire_cloned_service_handle_refs_from_table(
    handles: &multitask::HandleTable,
) -> Result<Vec<ServiceHandleRef>, i64> {
    service_ops::vfs_socket::acquire_cloned_service_handle_refs_table(handles)
}

/// Fork publishes an existing owned or borrowed process state. Its MM and
/// process-local identity are authoritative; only the new thread's register
/// image and thread policy belong in this bootstrap.
fn build_fork_bootstrap(
    args: &RustosProcForkBrokerArgs,
    thread_snapshot: &multitask::LinuxThreadSnapshot,
) -> multitask::UserTaskBootstrap {
    let mut child_thread_state = thread_snapshot.thread_state;
    child_thread_state.clear_child_tid = if args.clone_flags & linux_abi::CLONE_CHILD_CLEARTID != 0
    {
        args.ctid_ptr
    } else {
        0
    };
    child_thread_state.robust_list_head = 0;
    child_thread_state.robust_list_len = 0;
    child_thread_state.rseq_area = 0;
    child_thread_state.rseq_len = 0;
    child_thread_state.rseq_signature = 0;
    child_thread_state.pending_signals = 0;
    child_thread_state.pending_sigchld_events = 0;
    child_thread_state.sigwait_set = 0;

    let mut bootstrap = multitask::UserTaskBootstrap::new(
        // abi(identity): fork and clone create Linux tasks
        crate::user::abi::UserAbi::Linux,
        VirtAddr::new(args.registers.rip),
        VirtAddr::new(if args.stack_ptr != 0 {
            args.stack_ptr
        } else {
            args.registers.rsp
        }),
    );
    bootstrap.registers = user_registers_to_task_registers(args.registers);
    bootstrap.registers.rax = 0;
    bootstrap.registers.rcx = args.registers.rip;
    bootstrap.registers.r11 = args.registers.rflags;
    bootstrap.user_stack = thread_snapshot.user_stack;
    bootstrap.console_session = thread_snapshot.console_session;
    bootstrap.linux_thread_state = Some(child_thread_state);
    bootstrap
}

/// Whether `fork` shares this region's resident private pages copy-on-write
/// instead of copying them into the child eagerly.
///
/// Private file and image-section mappings qualify as well as anonymous ones:
/// once a process has written such a page (a relocated `.data.rel.ro`, a
/// patched GOT), its leaf is an exclusive private copy that is indistinguishable
/// from an anonymous page, and Linux shares it with the child like any other
/// `MAP_PRIVATE` page. Pages that are still unmodified file-cache aliases keep
/// their COW tag and role and are inherited as such. Copying the dirty ones
/// eagerly cost Chrome's zygote about 70 MiB per forked child. Shared, device
/// and memfd regions never qualify, and neither does an uncommitted region.
fn fork_shares_region_copy_on_write(region: &rustos_user_abi::pager::PagerVmRegionWire) -> bool {
    use rustos_user_abi::pager::{
        VM_COMMIT_COMMITTED, VM_OBJECT_ANONYMOUS, VM_OBJECT_FILE_PRIVATE, VM_OBJECT_IMAGE_SECTION,
        VM_SHARING_PRIVATE,
    };
    region.sharing == VM_SHARING_PRIVATE
        && region.commit_state == VM_COMMIT_COMMITTED
        && matches!(
            region.object.object_type,
            VM_OBJECT_ANONYMOUS | VM_OBJECT_FILE_PRIVATE | VM_OBJECT_IMAGE_SECTION
        )
}

fn spawn_cow_fork_child(
    args: &RustosProcForkBrokerArgs,
    thread_snapshot: &multitask::LinuxThreadSnapshot,
    spawn_reservation: multitask::SpawnReservation,
) -> Result<multitask::ProcessIdentity, u64> {
    // One mmap-lock-equivalent transaction now covers both authorities the
    // child inherits. `with_regions` holds ProcessStateLock plus the odd-seq
    // VMA writer while validating TID targets, snapshotting VMAs, and cloning
    // COW page tables; `PAGER_VMA_WRITERS` then drops (notifying
    // `RES_VMA_STABLE`) before `with_state` runs `parent.fork_clone` under
    // ProcessStateLock alone.
    #[cfg(rustos_lifecycle_trace)]
    let fork_started = crate::arch::clock::monotonic_nanos();
    #[cfg(rustos_lifecycle_trace)]
    let mut clone_ns = 0;
    let nonblocking = args.flags & fork_call::PROC_FORK_FLAG_NONBLOCKING != 0;
    let mut preallocated_space: Option<crate::memory::paging::ProcessAddressSpace> = None;
    let mut frame_deadline_ns: Option<u64> = None;
    let mut frame_kicked = false;
    let mut vma_deadline_ns: Option<u64> = None;
    let mut cow_pool_grows = 0_u32;
    let forked = loop {
        let retry_epoch = multitask::snapshot_resource_epochs();
        let free_before_attempt = crate::memory::phys::free_bytes();
        if preallocated_space.is_none() {
            match crate::memory::paging::ProcessAddressSpace::new() {
                Ok(space) => preallocated_space = Some(space),
                Err(err) => {
                    use crate::memory::paging::AddressSpaceError;
                    if nonblocking && err == AddressSpaceError::OutOfFrames {
                        let _ = multitask::cancel_process_spawn(spawn_reservation);
                        return Err(fork_would_block());
                    }
                    if err == AddressSpaceError::OutOfFrames
                        && wait_for_fork_frames(
                            &mut frame_deadline_ns,
                            &mut frame_kicked,
                            &retry_epoch,
                            free_before_attempt,
                        )
                    {
                        continue;
                    }
                    break Ok(Err(err));
                }
            }
        }
        let attempt = multitask::with_fork_parent_state_split(
            args.source_pid,
            |parent, regions| {
                let mut eager_private_ranges = Vec::new();
                if args.clone_flags & linux_abi::CLONE_CHILD_SETTID != 0 {
                    let byte_len = core::mem::size_of::<u32>();
                    if !writable_committed_regions_cover(regions, args.ctid_ptr, byte_len) {
                        return Err(crate::memory::paging::AddressSpaceError::ProtectionViolation);
                    }
                    parent
                        .address_space()
                        .validate_user_read_buffer(VirtAddr::new(args.ctid_ptr), byte_len)?;
                    let page_bytes = rustos_user_abi::pager::PAGER_PAGE_BYTES;
                    let first_page = args.ctid_ptr & !(page_bytes - 1);
                    let last_byte = args
                        .ctid_ptr
                        .checked_add(byte_len as u64 - 1)
                        .ok_or(crate::memory::paging::AddressSpaceError::AddressOverflow)?;
                    let page_count = usize::try_from((last_byte - first_page) / page_bytes + 1)
                        .map_err(|_| crate::memory::paging::AddressSpaceError::AddressOverflow)?;
                    eager_private_ranges
                        .try_reserve_exact(1)
                        .map_err(|_| {
                            crate::memory::paging::AddressSpaceError::ForkMetadataAllocation
                        })?;
                    eager_private_ranges.push(crate::memory::paging::UserRegion {
                        start: VirtAddr::new(first_page),
                        page_count,
                    });
                }

                let mut cow_ranges: Vec<crate::memory::paging::UserRegion> = Vec::new();
                cow_ranges
                    .try_reserve_exact(regions.len())
                    .map_err(|_| {
                        crate::memory::paging::AddressSpaceError::ForkMetadataAllocation
                    })?;
                let mut cow_ranges_sorted = true;
                let mut total_cow_pages = 0_usize;
                for region in regions {
                    if fork_shares_region_copy_on_write(region) {
                        let bytes = region
                            .end
                            .checked_sub(region.start)
                            .ok_or(crate::memory::paging::AddressSpaceError::AddressOverflow)?;
                        let page_count =
                            usize::try_from(bytes / rustos_user_abi::pager::PAGER_PAGE_BYTES)
                                .map_err(|_| {
                                    crate::memory::paging::AddressSpaceError::AddressOverflow
                                })?;
                        total_cow_pages = total_cow_pages.saturating_add(page_count);
                        if let Some(prev) = cow_ranges.last()
                            && prev.start.as_u64() > region.start
                        {
                            cow_ranges_sorted = false;
                        }
                        cow_ranges.push(crate::memory::paging::UserRegion {
                            start: VirtAddr::new(region.start),
                            page_count,
                        });
                    }
                }
                if nonblocking && !inline_nonblocking_fork_allowed(regions.len(), total_cow_pages) {
                    return Ok(None);
                }
                if !cow_ranges_sorted {
                    cow_ranges.sort_unstable_by_key(|region| region.start.as_u64());
                }
                let Some(cloned) = preallocated_space.take() else {
                    return Err(crate::memory::paging::AddressSpaceError::ForkMetadataAllocation);
                };
                #[cfg(rustos_lifecycle_trace)]
                let clone_started = crate::arch::clock::monotonic_nanos();
                let address_space = parent
                    .address_space_mut()
                    .clone_user_space_cow_into(cloned, &cow_ranges, &eager_private_ranges)?;
                #[cfg(rustos_lifecycle_trace)]
                {
                    clone_ns = crate::arch::clock::monotonic_nanos().saturating_sub(clone_started);
                }
                let mut inherited_regions = Vec::new();
                inherited_regions
                    .try_reserve_exact(regions.len())
                    .map_err(|_| {
                        crate::memory::paging::AddressSpaceError::ForkMetadataAllocation
                    })?;
                inherited_regions.extend_from_slice(regions);
                let pins = multitask::FileVmaPins::capture(regions.iter());
                Ok::<_, crate::memory::paging::AddressSpaceError>(Some((
                    address_space,
                    inherited_regions,
                    pins,
                )))
            },
            |parent, snapshot| {
                let Some((address_space, inherited_regions, pins)) = snapshot? else {
                    return Ok(None);
                };
                let mut child_state = parent.fork_clone(address_space, None);
                child_state.inherit_linux_posix_group_from_parent(args.source_pid);
                parent.begin_fork_handle_pin();
                Ok::<_, crate::memory::paging::AddressSpaceError>(Some((
                    child_state,
                    inherited_regions,
                    pins,
                )))
            },
        );
        if matches!(&attempt, Ok(Ok(None))) {
            drop(preallocated_space);
            let _ = multitask::cancel_process_spawn(spawn_reservation);
            return Err(fork_would_block());
        }
        // No fork locks or reference to the failed child are held here.
        // Replenish alias metadata separately from physical frames; neither a
        // kernel heap failure nor a hard charge refusal benefits from blind retry.
        use crate::memory::paging::AddressSpaceError;
        if nonblocking
            && matches!(
                &attempt,
                Ok(Err(AddressSpaceError::CowMappingPoolExhausted | AddressSpaceError::OutOfFrames))
                    | Err(multitask::PagerVmaError::Unstable)
            )
        {
            drop(preallocated_space);
            let _ = multitask::cancel_process_spawn(spawn_reservation);
            return Err(fork_would_block());
        }
        let retry = match &attempt {
            Ok(Err(AddressSpaceError::CowMappingPoolExhausted)) => {
                if cow_pool_grows < FORK_COW_POOL_GROW_LIMIT {
                    use crate::memory::phys::{grow_cow_mapping_pool, MappingGrowth};
                    match grow_cow_mapping_pool() {
                        MappingGrowth::Added => {
                            debug::record_milestone(
                                debug::LogCategory::Memory,
                                "cow-mapping-pool-grow",
                                args.source_pid,
                                u64::from(cow_pool_grows),
                            );
                            cow_pool_grows += 1;
                            // Forward progress: do not consume the frame wait budget.
                            true
                        }
                        MappingGrowth::Busy | MappingGrowth::Unavailable => {
                            wait_for_fork_frames(
                                &mut frame_deadline_ns,
                                &mut frame_kicked,
                                &retry_epoch,
                                free_before_attempt,
                            )
                        }
                    }
                } else {
                    false
                }
            }
            Ok(Err(AddressSpaceError::OutOfFrames)) => {
                wait_for_fork_frames(
                    &mut frame_deadline_ns,
                    &mut frame_kicked,
                    &retry_epoch,
                    free_before_attempt,
                )
            }
            Err(multitask::PagerVmaError::Unstable) => {
                wait_for_vma_stable(&mut vma_deadline_ns, &retry_epoch)
            }
            _ => false,
        };
        if retry {
            continue;
        }
        break attempt;
    };
    drop(preallocated_space);
    let unpacked = match forked {
        Ok(Ok(Some(value))) => Ok(Ok(value)),
        Ok(Ok(None)) => {
            let _ = multitask::cancel_process_spawn(spawn_reservation);
            return Err(fork_would_block());
        }
        Ok(Err(err)) => Ok(Err(err)),
        Err(err) => Err(err),
    };
    let (child_state, inherited_regions, _file_pins) =
        unpack_fork_parent_result(unpacked, spawn_reservation)?;
    let fork_pin = ForkHandlePinGuard::new(args.source_pid);
    #[cfg(rustos_lifecycle_trace)]
    {
        // Emit only after the parent process/VMA guards have been released.
        // Nanoseconds: entire held fork transaction vs just page-table/COW
        // cloning. Diagnostic profiles are never shipping-latency evidence.
        let fork_ns = crate::arch::clock::monotonic_nanos().saturating_sub(fork_started);
        debug::record_milestone(
            debug::LogCategory::Memory,
            "proc-fork-work",
            fork_ns,
            clone_ns,
        );
    }
    let bootstrap = build_fork_bootstrap(args, thread_snapshot);

    let inherited_service_refs = finish_acquire_service_refs(
        fork_pin,
        acquire_cloned_service_handle_refs(&child_state),
        (args.source_pid, spawn_reservation),
    )?;
    let child_pid = match multitask::spawn_user_process_state_suspended_with_parent_reservation(
        child_state,
        bootstrap,
        args.source_pid,
        args.source_tid,
        multitask::DEFAULT_USER_TASK_WEIGHT_MICROS,
        spawn_reservation,
    ) {
        Ok(pid) => pid,
        Err(err) => {
            return Err(fail_fork_spawn(&inherited_service_refs, err, args.source_pid));
        }
    };
    let Some(child_identity) = multitask::live_user_process_identity_by_pid(child_pid) else {
        return Err(fork_stage_failed(23, LINUX_EAGAIN, child_pid));
    };
    // The child now exists but is still suspended, which is the only point at
    // which its reservation can be published: the target is addressed by pid,
    // and nothing may observe a runnable child whose address space is missing
    // ranges its parent held.  `publish_batch_for_policy` validates up front
    // before mutating slots; on error (or memfd reconciliation failure below),
    // aborting the still-suspended child reclaims it and any published VMAs.
    if let Err(errno) = crate::user::syscall::linux::mm_broker_ops::inherit_pager_vmas(
        child_pid,
        &inherited_regions,
    ) {
        let _ = multitask::abort_suspended_user_process(child_identity);
        return Err(fork_stage_failed(2, errno, 0));
    }
    if let Err(errno) = inherit_shared_memfd_mappings(child_pid) {
        let _ = multitask::abort_suspended_user_process(child_identity);
        return Err(fork_stage_failed(2, errno, 0));
    }
    if args.clone_flags & linux_abi::CLONE_CHILD_SETTID != 0 {
        write_fork_tid(child_identity, child_pid, args.ctid_ptr)?;
    }
    Ok(child_identity)
}

fn validate_vfork_tid_write_target(
    parent: &multitask::UserProcessState,
    regions: &[rustos_user_abi::pager::PagerVmRegionWire],
    ptr: u64,
) -> Result<(), crate::memory::paging::AddressSpaceError> {
    let byte_len = core::mem::size_of::<u32>();
    if !writable_committed_regions_cover(regions, ptr, byte_len) {
        return Err(crate::memory::paging::AddressSpaceError::ProtectionViolation);
    }
    parent
        .address_space()
        .validate_user_write_buffer(VirtAddr::new(ptr), byte_len)
}

fn unpack_fork_parent_result<T>(
    result: Result<
        Result<T, crate::memory::paging::AddressSpaceError>,
        multitask::PagerVmaError,
    >,
    spawn_reservation: multitask::SpawnReservation,
) -> Result<T, u64> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => {
            let _ = multitask::cancel_process_spawn(spawn_reservation);
            Err(fork_stage_failed(
                1,
                address_space_error_to_linux_errno(err),
                fork_failure_detail(err as u64, crate::memory::phys::free_bytes()),
            ))
        }
        Err(error) => {
            let _ = multitask::cancel_process_spawn(spawn_reservation);
            let errno = match error {
                multitask::PagerVmaError::Unstable => LINUX_EAGAIN,
                multitask::PagerVmaError::Stale => LINUX_ESRCH,
                _ => LINUX_ENOMEM,
            };
            Err(fork_stage_failed(5 + error as i64 as u64, errno, 0))
        }
    }
}

fn finish_acquire_service_refs(
    fork_pin: ForkHandlePinGuard,
    refs_result: Result<Vec<ServiceHandleRef>, i64>,
    (source_pid, spawn_reservation): (u64, multitask::SpawnReservation),
) -> Result<Vec<ServiceHandleRef>, u64> {
    drop(fork_pin);
    match refs_result {
        Ok(refs) => Ok(refs),
        Err(errno) => {
            let _ = multitask::cancel_process_spawn(spawn_reservation);
            Err(fork_stage_failed(24, errno, source_pid))
        }
    }
}

fn fail_fork_spawn(
    inherited_service_refs: &[ServiceHandleRef],
    err: multitask::SpawnTaskError,
    source_pid: u64,
) -> u64 {
    // Both `spawn_user_process_*_suspended_with_parent_reservation` entrypoints
    // already cancel `spawn_reservation` on every error path.
    release_service_handle_refs(inherited_service_refs);
    fork_stage_failed(23, process_spawn_error_to_linux_errno(err), source_pid)
}

fn read_fork_tid_bytes(target_pid: u64, ptr: u64) -> Option<[u8; 4]> {
    let mut bytes = [0_u8; 4];
    let res = multitask::with_process_state_by_pid(target_pid, |state| {
        state
            .address_space()
            .copy_from_user(VirtAddr::new(ptr), &mut bytes)
    })?;
    res.ok().map(|()| bytes)
}

fn restore_fork_tid_bytes(target_pid: u64, ptr: u64, original: Option<[u8; 4]>) {
    if let Some(bytes) = original {
        let _ = multitask::with_process_state_by_pid_mut(target_pid, |state| {
            let _ = state
                .address_space()
                .copy_into_user(VirtAddr::new(ptr), &bytes);
        });
    }
}

fn write_fork_tid(
    child: multitask::ProcessIdentity,
    target_pid: u64,
    ptr: u64,
) -> Result<(), u64> {
    let child_pid = child.process_id();
    let child_tid = (child_pid as u32).to_le_bytes();
    let write_result = multitask::with_process_state_by_pid_mut(target_pid, |state| {
        state
            .address_space()
            .copy_into_user(VirtAddr::new(ptr), &child_tid)
    });
    match write_result {
        Some(Ok(())) => Ok(()),
        Some(Err(err)) => {
            let _ = multitask::abort_suspended_user_process(child);
            Err(fork_stage_failed(
                3,
                address_space_error_to_linux_errno(err),
                err as u64,
            ))
        }
        None => {
            let _ = multitask::abort_suspended_user_process(child);
            Err(fork_stage_failed(21, LINUX_EAGAIN, child_pid))
        }
    }
}

/// Only the original caller, after receipt of the matching procd success.
pub(super) fn publish_and_activate_fork_child(
    plan: &RustosProcForkBrokerArgs,
    child: multitask::ProcessIdentity,
) -> u64 {
    let child_pid = child.process_id();
    let source_pid = plan.source_pid;
    let source_tid = plan.source_tid;
    let vfork_wait = plan.clone_flags & linux_abi::CLONE_VFORK != 0;
    let mut saved_ctid = None;
    let mut saved_ptid = None;
    if vfork_wait {
        // The shared addresses were prevalidated under the parent hold.
        // Snapshot original words before mutating the shared MM so any later
        // failure restores them in reverse order (handling overlapping pointers).
        if plan.clone_flags & linux_abi::CLONE_CHILD_SETTID != 0 {
            saved_ctid = read_fork_tid_bytes(source_pid, plan.ctid_ptr);
            if let Err(ret) = write_fork_tid(child, child_pid, plan.ctid_ptr) {
                return ret;
            }
        }
        if plan.clone_flags & linux_abi::CLONE_PARENT_SETTID != 0 {
            saved_ptid = read_fork_tid_bytes(source_pid, plan.ptid_ptr);
            if let Err(ret) = write_fork_tid(child, source_pid, plan.ptid_ptr) {
                restore_fork_tid_bytes(source_pid, plan.ctid_ptr, saved_ctid);
                return ret;
            }
        }
    }
    // Publish the child to vfsd before it can run: the child is still
    // suspended, so its first namespace request cannot precede this event, and
    // the parent cannot return from fork (and chdir) before it is queued.
    offload_ops::record_process_fork(child_pid, source_pid);
    if vfork_wait && !multitask::begin_vfork_wait(child_pid, source_tid) {
        restore_fork_tid_bytes(source_pid, plan.ptid_ptr, saved_ptid);
        restore_fork_tid_bytes(source_pid, plan.ctid_ptr, saved_ctid);
        offload_ops::record_process_fork_abandoned(child_pid);
        let _ = multitask::abort_suspended_user_process(child);
        return fork_stage_failed(22, LINUX_EAGAIN, child_pid);
    }
    if !multitask::activate_suspended_user_task(child_pid) {
        if vfork_wait {
            multitask::cancel_vfork_wait(child_pid, source_tid);
            restore_fork_tid_bytes(source_pid, plan.ptid_ptr, saved_ptid);
            restore_fork_tid_bytes(source_pid, plan.ctid_ptr, saved_ctid);
        }
        offload_ops::record_process_fork_abandoned(child_pid);
        let _ = multitask::abort_suspended_user_process(child);
        return fork_stage_failed(22, LINUX_EAGAIN, child_pid);
    }
    // Activation already queues the first-turn hint on the actual owner
    // and notifies remote CPUs. This is now the parent, not a broker
    // executor: forcing a local yield here charges the child's first slice
    // to fork(). vfork explicitly parks on its armed completion below the
    // caller boundary. Leave ordinary preemption and pending wakes intact.
    child_pid
}

fn inherit_shared_memfd_mappings(child_pid: u64) -> Result<(), i64> {
    let holds = multitask::with_process_state_by_pid(child_pid, |child| child.shared_memfd_holds())
        .ok_or(LINUX_ESRCH)?;
    for hold in holds {
        let res = hold.with_reconcile_and_frames(|object_id, frames| {
            multitask::with_process_state_by_pid_mut(child_pid, |child| {
                child.reconcile_shared_memfd_mappings(object_id, frames)
            })
        });
        match res {
            Some(Ok(())) => {}
            Some(Err(err)) => return Err(address_space_error_to_linux_errno(err)),
            None => return Err(LINUX_ESRCH),
        }
    }
    Ok(())
}

fn writable_committed_regions_cover(
    regions: &[rustos_user_abi::pager::PagerVmRegionWire],
    start: u64,
    byte_len: usize,
) -> bool {
    if byte_len == 0 {
        return true;
    }
    let Some(end) = start.checked_add(byte_len as u64) else {
        return false;
    };
    // `regions` arrive in publication-slot order, which has nothing to do with
    // address order, so each step finds the region that contains the cursor
    // instead of assuming a sorted walk (a sorted walk rejected a perfectly
    // covered range whenever a higher region sat in an earlier slot, which
    // failed most multi-threaded forks with EFAULT).
    let mut cursor = start;
    while cursor < end {
        let Some(region) = regions
            .iter()
            .find(|region| region.start <= cursor && cursor < region.end)
        else {
            return false;
        };
        if region.commit_state != rustos_user_abi::pager::VM_COMMIT_COMMITTED
            || region.prot & rustos_user_abi::pager::VM_PROT_WRITE == 0
        {
            return false;
        }
        cursor = core::cmp::min(end, region.end);
    }
    true
}

fn user_tid_span_in_window(ptr: u64) -> bool {
    ptr >= PROC_BROKER_USER_SPACE_BASE
        && ptr
            .checked_add(core::mem::size_of::<u32>() as u64)
            .is_some_and(|end| end <= PROC_BROKER_USER_SPACE_END_EXCLUSIVE)
}

pub(super) fn valid_process_fork_plan_locally(args: &RustosProcForkBrokerArgs) -> bool {
    let is_vfork = args.clone_flags & (linux_abi::CLONE_VM | linux_abi::CLONE_VFORK) != 0;
    if is_vfork
        && (args.clone_flags & (linux_abi::CLONE_VM | linux_abi::CLONE_VFORK))
            != (linux_abi::CLONE_VM | linux_abi::CLONE_VFORK)
    {
        return false;
    }
    let supported = if is_vfork {
        linux_abi::CSIGNAL
            | linux_abi::CLONE_VM
            | linux_abi::CLONE_VFORK
            | linux_abi::CLONE_CLEAR_SIGHAND
            | linux_abi::CLONE_PARENT_SETTID
            | linux_abi::CLONE_CHILD_SETTID
            | linux_abi::CLONE_CHILD_CLEARTID
    } else {
        linux_abi::CSIGNAL | linux_abi::CLONE_CHILD_SETTID | linux_abi::CLONE_CHILD_CLEARTID
    };
    let exit_signal = args.clone_flags & linux_abi::CSIGNAL;
    // The child's initial rip/rsp become `VirtAddr::new` operands, which panics
    // on a non-canonical address. The registers originate from the forking
    // user thread (its rsp is arbitrary), so reject them here, not there.
    let child_stack = if args.stack_ptr != 0 {
        args.stack_ptr
    } else {
        args.registers.rsp
    };
    VirtAddr::try_new(args.registers.rip).is_ok()
        && VirtAddr::try_new(child_stack).is_ok()
        && args.clone_flags & !supported == 0
        && (exit_signal == 0 || exit_signal == linux_abi::SIGCHLD)
        && ((args.clone_flags & linux_abi::CLONE_PARENT_SETTID == 0 && args.ptid_ptr == 0)
            || (args.clone_flags & linux_abi::CLONE_PARENT_SETTID != 0
                && user_tid_span_in_window(args.ptid_ptr)))
        && args.tls == 0
        && (args.clone_flags & (linux_abi::CLONE_CHILD_SETTID | linux_abi::CLONE_CHILD_CLEARTID)
            == 0
            || user_tid_span_in_window(args.ctid_ptr))
}

#[cfg(test)]
mod tests {
    use super::{
        user_tid_span_in_window, valid_process_fork_plan_locally, writable_committed_regions_cover,
        RustosProcForkBrokerArgs,
    };
    use super::super::{linux_abi, PROC_BROKER_USER_SPACE_BASE, PROC_BROKER_USER_SPACE_END_EXCLUSIVE};
    use rustos_user_abi::pager::{
        PagerVmRegionWire, VM_COMMIT_COMMITTED, VM_COMMIT_RESERVED, VM_PROT_READ, VM_PROT_WRITE,
    };

    #[test]
    fn fork_shares_private_committed_anonymous_and_file_regions_only() {
        use rustos_user_abi::pager::{
            VM_OBJECT_ANONYMOUS, VM_OBJECT_DEVICE_PINNED, VM_OBJECT_FILE_PRIVATE,
            VM_OBJECT_FILE_SHARED, VM_OBJECT_IMAGE_SECTION, VM_OBJECT_MEMFD, VM_SHARING_PRIVATE,
            VM_SHARING_SHARED,
        };
        let mut region = region(0x1000, 0x2000, VM_PROT_WRITE, VM_COMMIT_COMMITTED);
        region.sharing = VM_SHARING_PRIVATE;
        for (object_type, shared) in [
            (VM_OBJECT_ANONYMOUS, true),
            (VM_OBJECT_FILE_PRIVATE, true),
            (VM_OBJECT_IMAGE_SECTION, true),
            (VM_OBJECT_FILE_SHARED, false),
            (VM_OBJECT_MEMFD, false),
            (VM_OBJECT_DEVICE_PINNED, false),
        ] {
            region.object.object_type = object_type;
            assert_eq!(super::fork_shares_region_copy_on_write(&region), shared);
        }
        region.object.object_type = VM_OBJECT_ANONYMOUS;
        region.sharing = VM_SHARING_SHARED;
        assert!(!super::fork_shares_region_copy_on_write(&region));
        region.sharing = VM_SHARING_PRIVATE;
        region.commit_state = VM_COMMIT_RESERVED;
        assert!(!super::fork_shares_region_copy_on_write(&region));
    }

    #[test]
    fn fork_failure_detail_keeps_error_and_free_pages() {
        assert_eq!(super::fork_failure_detail(8, 0), 8);
        assert_eq!(super::fork_failure_detail(8, 4096 * 6381), (6381 << 8) | 8);
    }

    #[test]
    fn valid_process_fork_plan_locally_admits_vfork_and_rejects_half_vfork() {
        let mut args = RustosProcForkBrokerArgs::default();
        args.registers.rip = PROC_BROKER_USER_SPACE_BASE + 0x1000;
        args.registers.rsp = PROC_BROKER_USER_SPACE_BASE + 0x4000;
        args.clone_flags = linux_abi::CLONE_VM
            | linux_abi::CLONE_VFORK
            | linux_abi::CLONE_CLEAR_SIGHAND
            | linux_abi::CLONE_PARENT_SETTID
            | linux_abi::CLONE_CHILD_SETTID
            | linux_abi::CLONE_CHILD_CLEARTID
            | linux_abi::SIGCHLD;
        args.ptid_ptr = PROC_BROKER_USER_SPACE_BASE + 0x2000;
        args.ctid_ptr = PROC_BROKER_USER_SPACE_BASE + 0x2008;
        assert!(valid_process_fork_plan_locally(&args));

        args.clone_flags = linux_abi::CLONE_VM | linux_abi::SIGCHLD;
        assert!(!valid_process_fork_plan_locally(&args));
        args.clone_flags = linux_abi::CLONE_VFORK | linux_abi::SIGCHLD;
        assert!(!valid_process_fork_plan_locally(&args));
    }

    fn region(start: u64, end: u64, prot: u32, commit_state: u16) -> PagerVmRegionWire {
        PagerVmRegionWire {
            start,
            end,
            prot,
            commit_state,
            ..PagerVmRegionWire::default()
        }
    }

    #[test]
    fn child_tid_span_requires_gapless_committed_write_authority() {
        let regions = [
            region(
                0x1000,
                0x2000,
                VM_PROT_READ | VM_PROT_WRITE,
                VM_COMMIT_COMMITTED,
            ),
            region(0x2000, 0x3000, VM_PROT_WRITE, VM_COMMIT_COMMITTED),
        ];
        assert!(writable_committed_regions_cover(&regions, 0x1ffe, 4));
        assert!(!writable_committed_regions_cover(&regions, 0x2ffe, 4));

        let gap = [
            region(0x1000, 0x1800, VM_PROT_WRITE, VM_COMMIT_COMMITTED),
            region(0x1900, 0x3000, VM_PROT_WRITE, VM_COMMIT_COMMITTED),
        ];
        assert!(!writable_committed_regions_cover(&gap, 0x17ff, 0x102));
    }

    #[test]
    fn child_tid_coverage_does_not_depend_on_publication_slot_order() {
        // Slot order is arbitrary: a higher region published first must not
        // hide the lower region that actually holds the word.
        let regions = [
            region(0x9000, 0xa000, VM_PROT_WRITE, VM_COMMIT_COMMITTED),
            region(0x2000, 0x3000, VM_PROT_WRITE, VM_COMMIT_COMMITTED),
            region(0x1000, 0x2000, VM_PROT_WRITE, VM_COMMIT_COMMITTED),
        ];
        assert!(!writable_committed_regions_cover(&regions, 0x2ffe, 4));
        assert!(writable_committed_regions_cover(&regions, 0x1ffe, 4));
        assert!(writable_committed_regions_cover(&regions, 0x2ffc, 4));
        assert!(!writable_committed_regions_cover(&regions, 0x3000, 4));
    }

    #[test]
    fn child_tid_span_rejects_reserved_or_read_only_vmas() {
        assert!(!writable_committed_regions_cover(
            &[region(0x1000, 0x2000, VM_PROT_WRITE, VM_COMMIT_RESERVED)],
            0x1000,
            4,
        ));
        assert!(!writable_committed_regions_cover(
            &[region(0x1000, 0x2000, VM_PROT_READ, VM_COMMIT_COMMITTED)],
            0x1000,
            4,
        ));
        assert!(!writable_committed_regions_cover(
            &[region(0x1000, u64::MAX, VM_PROT_WRITE, VM_COMMIT_COMMITTED)],
            u64::MAX - 2,
            4,
        ));
    }

    #[test]
    fn tid_pointers_must_fit_entire_u32_inside_user_window() {
        assert!(user_tid_span_in_window(PROC_BROKER_USER_SPACE_END_EXCLUSIVE - 4));
        assert!(!user_tid_span_in_window(PROC_BROKER_USER_SPACE_END_EXCLUSIVE - 2));
        assert!(!user_tid_span_in_window(u64::MAX - 1));

        let mut args = RustosProcForkBrokerArgs {
            clone_flags: linux_abi::SIGCHLD | linux_abi::CLONE_CHILD_CLEARTID,
            ctid_ptr: PROC_BROKER_USER_SPACE_END_EXCLUSIVE - 2,
            ..RustosProcForkBrokerArgs::default()
        };
        assert!(!valid_process_fork_plan_locally(&args));
        args.ctid_ptr = PROC_BROKER_USER_SPACE_END_EXCLUSIVE - 4;
        assert!(valid_process_fork_plan_locally(&args));

        args.clone_flags = linux_abi::CLONE_VM
            | linux_abi::CLONE_VFORK
            | linux_abi::CLONE_PARENT_SETTID
            | linux_abi::SIGCHLD;
        args.ptid_ptr = PROC_BROKER_USER_SPACE_END_EXCLUSIVE - 2;
        assert!(!valid_process_fork_plan_locally(&args));
        args.ptid_ptr = PROC_BROKER_USER_SPACE_END_EXCLUSIVE - 4;
        assert!(valid_process_fork_plan_locally(&args));
    }
}

struct ForkHandlePinGuard {
    pid: u64,
}

impl ForkHandlePinGuard {
    fn new(pid: u64) -> Self {
        Self { pid }
    }
}

impl Drop for ForkHandlePinGuard {
    fn drop(&mut self) {
        let deferred = multitask::with_process_state_by_pid_mut(self.pid, |state| {
            state.end_fork_handle_pin()
        })
        .or_else(|| {
            multitask::with_process_state_for_teardown_mut(self.pid, |state| {
                state.end_fork_handle_pin()
            })
        })
        .unwrap_or_default();
        if !deferred.is_empty() {
            super::service_ops::release_closed_handles(deferred);
        }
    }
}

/// 1 clone, 2 inheritance, 3 TID write, 5+ VMA hold, 20 reservation,
/// 21 lost TID target, 22 activation, 23 spawn, 24 service references,
/// 25 rejected or cancelled fork call. A run-queue state is not a deadline.
fn fork_stage_failed(stage: u64, errno: i64, detail: u64) -> u64 {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // ORDERING: Relaxed; a counter bounding telemetry volume.
    if RECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 32 {
        debug::record_milestone(
            debug::LogCategory::Compat,
            "linux-fork-stage",
            (stage << 32) | (errno.unsigned_abs() & 0xffff_ffff),
            detail,
        );
    }
    linux_errno(errno)
}

#[cfg(test)]
mod inline_fork_tests {
    use super::{
        inline_nonblocking_fork_allowed, INLINE_NONBLOCKING_MAX_COW_PAGES,
        INLINE_NONBLOCKING_MAX_REGIONS,
    };

    #[test]
    fn inline_nonblocking_fork_bounds_regions_and_cow_pages() {
        assert!(inline_nonblocking_fork_allowed(0, 0));
        assert!(inline_nonblocking_fork_allowed(
            INLINE_NONBLOCKING_MAX_REGIONS,
            INLINE_NONBLOCKING_MAX_COW_PAGES,
        ));
        assert!(!inline_nonblocking_fork_allowed(
            INLINE_NONBLOCKING_MAX_REGIONS + 1,
            INLINE_NONBLOCKING_MAX_COW_PAGES,
        ));
        assert!(!inline_nonblocking_fork_allowed(
            INLINE_NONBLOCKING_MAX_REGIONS,
            INLINE_NONBLOCKING_MAX_COW_PAGES + 1,
        ));
    }
}
