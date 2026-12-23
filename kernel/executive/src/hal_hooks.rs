//! HAL exception-to-kernel policy hooks.
//!
//! - **Owner:** `kernel-executive` classifies architectural exceptions;
//!   `kernel-mm` owns PTE/frame mutation and compat owns ABI fault policy.
//! - **Boundary:** Raw x86 page-fault error bits and CR2/RIP are untrusted until
//!   user, reserved-bit, extension, access, VMA, and PTE checks complete.
//! - **Lifecycle:** Classify, try exact COW/first-touch service, resume on
//!   success/retry, otherwise return unhandled for ordinary retirement.
//! - **Concurrency:** Present-write COW uses the nonblocking exception mutation
//!   entry and never waits behind a shootdown owner needing this CPU.
//! - **Failure:** Malformed, extended, stale, denied, or unsupported faults fail
//!   closed without consuming frame or task authority.
//! - **Forbidden:** No present read/execute COW, Linux policy on Windows ABI,
//!   exception-time service lookup, or fabricated successful mapping.
//! - **Evidence:** `CowFrameLifecycle`, page-fault classifier tests, and the
//!   present-read implementation mutation.

use core::sync::atomic::{AtomicBool, Ordering};

use kernel_compat::api as compat_api;
use kernel_hal::api as hal_api;
use kernel_mm::api as mm_api;
use kernel_ps::api as ps_api;
use rustos_user_abi::pager::{
    PAGER_FAULT_ABI_VERSION, PAGER_PAGE_BYTES, PagerFaultRequestWire, VM_ACCESS_EXECUTE,
    VM_ACCESS_READ, VM_ACCESS_WRITE, VM_FAULT_COW, VM_FAULT_PRESENT, VM_FAULT_PROTECTION,
    VM_OBJECT_ANONYMOUS, VM_OBJECT_FILE_PRIVATE, VM_OBJECT_IMAGE_SECTION, VM_SHARING_PRIVATE,
};

static FIRST_PAGER_RESERVATION_REJECTION: AtomicBool = AtomicBool::new(false);
static FIRST_USER_PRESENT_PAGE_FAULT: AtomicBool = AtomicBool::new(false);

fn page_fault_access(error_code: Option<u64>) -> Option<(u16, u16)> {
    let error = error_code?;
    const PRESENT: u64 = 1 << 0;
    const WRITE: u64 = 1 << 1;
    const USER: u64 = 1 << 2;
    const RESERVED: u64 = 1 << 3;
    const INSTRUCTION: u64 = 1 << 4;
    const PROTECTION_KEY: u64 = 1 << 5;
    const SHADOW_STACK: u64 = 1 << 6;
    const SGX: u64 = 1 << 15;
    if error & USER == 0 || error & (RESERVED | PROTECTION_KEY | SHADOW_STACK | SGX) != 0 {
        return None;
    }
    if error & PRESENT != 0 {
        return (error & WRITE != 0 && error & INSTRUCTION == 0).then_some((
            VM_ACCESS_WRITE,
            VM_FAULT_PRESENT | VM_FAULT_PROTECTION | VM_FAULT_COW,
        ));
    }
    Some((
        if error & INSTRUCTION != 0 {
            VM_ACCESS_EXECUTE
        } else if error & WRITE != 0 {
            VM_ACCESS_WRITE
        } else {
            VM_ACCESS_READ
        },
        0,
    ))
}

fn cancel_reserved_fault(
    reservation: ps_api::PagerFaultReservation,
    binding: mm_api::frame_capability::FrameGrantBinding,
) {
    let _ = ps_api::cancel_block_current_task();
    let _ = ps_api::cancel_pager_fault(reservation.token, ps_api::PagerFaultState::FaultPending);
    let _ =
        mm_api::frame_capability::cancel_frame_grant(reservation.zeroed_frame_capability, binding);
}

fn try_handle_guard_page_fault(
    error_code: Option<u64>,
    cr2: u64,
) -> Option<hal_api::UserFaultDisposition> {
    use rustos_user_abi::pager::{VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
    let error = error_code?;
    const PRESENT: u64 = 1 << 0;
    const USER: u64 = 1 << 2;
    const RESERVED: u64 = 1 << 3;
    const PROTECTION_KEY: u64 = 1 << 5;
    const SHADOW_STACK: u64 = 1 << 6;
    const SGX: u64 = 1 << 15;
    if error & USER == 0 || error & (RESERVED | PROTECTION_KEY | SHADOW_STACK | SGX) != 0 {
        return None;
    }
    let page = cr2 & !(PAGER_PAGE_BYTES - 1);
    let is_present = (error & PRESENT) != 0;
    if is_present {
        let leaf_flags = mm_api::paging::current_user_leaf_flags_at(ps_api::VirtAddr::new(page))?;
        if !leaf_flags.contains(mm_api::paging::GUARD_USER_LEAF) {
            return None;
        }
    } else {
        match ps_api::current_has_guard_page(page) {
            None => return Some(hal_api::UserFaultDisposition::Resumed),
            Some(false) => return None,
            Some(true) => {}
        }
    }
    let vma = match ps_api::current_pager_committed_vma_snapshot(page) {
        Ok(vma) => vma,
        Err(ps_api::PagerVmaError::Unstable) => return Some(hal_api::UserFaultDisposition::Resumed),
        Err(_) => return None,
    };
    if !is_present && vma.region.object.object_type != VM_OBJECT_ANONYMOUS {
        return None;
    }
    let Some(task_generation) = vma.task_id.checked_add(1) else {
        return None;
    };
    let Some(object_delta) = page.checked_sub(vma.region.start) else {
        return None;
    };
    let Some(object_offset) = vma.region.object_offset.checked_add(object_delta) else {
        return None;
    };
    let access = if vma.region.prot & VM_PROT_READ != 0 {
        VM_ACCESS_READ
    } else if vma.region.prot & VM_PROT_WRITE != 0 {
        VM_ACCESS_WRITE
    } else if vma.region.prot & VM_PROT_EXECUTE != 0 {
        VM_ACCESS_EXECUTE
    } else {
        return None;
    };
    let request = PagerFaultRequestWire {
        version: PAGER_FAULT_ABI_VERSION,
        access,
        fault_flags: 0,
        reserved0: 0,
        fault_token: 0,
        process_handle: vma.region.process_handle,
        process_generation: vma.region.process_generation,
        task_id: vma.task_id,
        task_generation,
        mm_generation: vma.region.mm_generation,
        vma_generation: vma.region.vma_generation,
        virtual_address: page,
        object_offset,
        deadline_ns: 0,
        scheduling_domain: 0,
        charge_token: 0,
        object: vma.region.object,
        reserved1: [0; 2],
    };
    let outcome = if is_present {
        compat_api::pager::serve_present_guard_page_fault(request, vma.region)
    } else {
        compat_api::pager::serve_lazy_guard_page_fault(request, vma.region)
    };
    match outcome {
        compat_api::pager::GuardFaultOutcome::GuardTriggered => {
            Some(hal_api::UserFaultDisposition::GuardPage)
        }
        compat_api::pager::GuardFaultOutcome::Retry => Some(hal_api::UserFaultDisposition::Resumed),
        compat_api::pager::GuardFaultOutcome::NotGuard => None,
    }
}

fn try_handle_current_user_page_fault(
    error_code: Option<u64>,
    cr2: u64,
    rip: u64,
    _rsp: u64,
) -> hal_api::UserFaultDisposition {
    // ORDERING: the flag only elects one diagnostic emitter. AcqRel/Acquire
    // gives a single globally ordered first observation without guarding data.
    if error_code.is_some_and(|error| error & 0x5 == 0x5)
        && FIRST_USER_PRESENT_PAGE_FAULT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "pager-user-present-page-fault",
            cr2,
            rip,
        );
    }
    if let Some(guard_disp) = try_handle_guard_page_fault(error_code, cr2) {
        return guard_disp;
    }
    let Some((access, fault_flags)) = page_fault_access(error_code) else {
        return hal_api::UserFaultDisposition::Unhandled;
    };
    let page = cr2 & !(PAGER_PAGE_BYTES - 1);
    let vma = match ps_api::current_pager_vma_snapshot(page, access) {
        Ok(vma) => vma,
        // A seqlock reader that lost every retry to a concurrent VMA writer
        // has learned nothing about this address, so it must not conclude the
        // address is unmapped. Restart the instruction and read again.
        Err(ps_api::PagerVmaError::Unstable) => return hal_api::UserFaultDisposition::Resumed,
        Err(error) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-user-fault-vma-rejected",
                cr2,
                error as u64,
            );
            return hal_api::UserFaultDisposition::Unhandled;
        }
    };
    if vma.task_id == 0 {
        return hal_api::UserFaultDisposition::Unhandled;
    }
    let Some(task_generation) = vma.task_id.checked_add(1) else {
        return hal_api::UserFaultDisposition::Unhandled;
    };
    let Some(object_delta) = page.checked_sub(vma.region.start) else {
        return hal_api::UserFaultDisposition::Unhandled;
    };
    let Some(object_offset) = vma.region.object_offset.checked_add(object_delta) else {
        return hal_api::UserFaultDisposition::Unhandled;
    };

    // The charge fields describe a *pager's* obligation: the deadline it must
    // answer by and the domain its time is billed to. They are filled in below,
    // on the branch that actually consults one. An anonymous fault must not be
    // refused because a pager precondition could not be met, since it never
    // reaches a pager.
    let request = PagerFaultRequestWire {
        version: PAGER_FAULT_ABI_VERSION,
        access,
        fault_flags,
        reserved0: 0,
        fault_token: 0,
        process_handle: vma.region.process_handle,
        process_generation: vma.region.process_generation,
        task_id: vma.task_id,
        task_generation,
        mm_generation: vma.region.mm_generation,
        vma_generation: vma.region.vma_generation,
        virtual_address: page,
        object_offset,
        deadline_ns: 0,
        scheduling_domain: 0,
        charge_token: 0,
        object: vma.region.object,
        reserved1: [0; 2],
    };
    if fault_flags & VM_FAULT_COW != 0 {
        let kind = match (vma.region.object.object_type, vma.region.sharing) {
            (VM_OBJECT_ANONYMOUS, VM_SHARING_PRIVATE) => mm_api::phys::CowFrameKind::AnonymousFork,
            (VM_OBJECT_FILE_PRIVATE | VM_OBJECT_IMAGE_SECTION, VM_SHARING_PRIVATE) => {
                mm_api::phys::CowFrameKind::PrivateFileSection
            }
            _ => return hal_api::UserFaultDisposition::Unhandled,
        };
        return match compat_api::pager::serve_private_cow_write(request, kind) {
            compat_api::pager::AnonymousFaultOutcome::Mapped
            | compat_api::pager::AnonymousFaultOutcome::Retry => {
                hal_api::UserFaultDisposition::Resumed
            }
            compat_api::pager::AnonymousFaultOutcome::Refused => {
                note_refused_frame();
                hal_api::UserFaultDisposition::Unhandled
            }
        };
    }

    // Zircon split. An anonymous object has no external owner and no backing
    // store, so ring0 supplies its zeroed page here, in the faulting task's own
    // context: no fault slot, no frame grant, no block, no reply custody, and
    // no second process on the critical path. Everything the decision needs was
    // already validated by `current_pager_vma_snapshot` above.
    if vma.region.object.object_type == VM_OBJECT_ANONYMOUS {
        return match compat_api::pager::serve_anonymous_first_touch(request, vma.region.prot) {
            compat_api::pager::AnonymousFaultOutcome::Mapped => {
                hal_api::UserFaultDisposition::Resumed
            }
            // Resume without a mapping. A page fault is restartable, so the
            // faulting instruction re-executes and faults again, and the
            // `iretq` in between restores the interrupt flag this gate cleared
            // - which is what lets the VMA writer finish and lets this CPU be
            // preempted. Retiring the thread instead is how an unrelated
            // concurrent `munmap` anywhere in the process turned a valid first
            // touch into a SIGSEGV.
            compat_api::pager::AnonymousFaultOutcome::Retry => {
                hal_api::UserFaultDisposition::Resumed
            }
            compat_api::pager::AnonymousFaultOutcome::Refused => {
                note_refused_frame();
                nucleus_core::debug::record_milestone(
                    nucleus_core::debug::LogCategory::Compat,
                    "pager-user-anon-fault-refused",
                    cr2,
                    u64::from(access) | (u64::from(fault_flags) << 32),
                );
                hal_api::UserFaultDisposition::Unhandled
            }
        };
    }

    if vma.region.object.object_type == VM_OBJECT_FILE_PRIVATE {
        return match compat_api::pager::serve_private_file_fault(request, vma.region) {
            compat_api::pager::PopulateOutcome::Resident | compat_api::pager::PopulateOutcome::Retry => hal_api::UserFaultDisposition::Resumed,
            _ => hal_api::UserFaultDisposition::Unhandled,
        };
    }
    // Other external object types also require the fixed rendezvous.
    // Decouple the fault/I/O deadline from the CPU scheduler period
    // (`charge.period_ns`, e.g. 10 ms) while keeping scheduling-domain billing.
    const PAGER_FAULT_DEADLINE_BUDGET_NS: u64 =
        rustos_user_abi::timeouts::PAGER_LIBRARY_READ_CALL_LIMIT_MS.saturating_mul(1_000_000);
    const _: () = assert!(PAGER_FAULT_DEADLINE_BUDGET_NS > 0);
    const _: () = assert!(
        rustos_user_abi::timeouts::PAGER_LIBRARY_READ_CALL_LIMIT_MS
            <= rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS
    );
    let Some(charge) = ps_api::current_pager_charge_snapshot() else {
        return hal_api::UserFaultDisposition::Unhandled;
    };
    let deadline_ns = hal_api::arch::clock::monotonic_nanos()
        .saturating_add(PAGER_FAULT_DEADLINE_BUDGET_NS);
    if deadline_ns == 0 {
        return hal_api::UserFaultDisposition::Unhandled;
    }
    let request = PagerFaultRequestWire {
        deadline_ns,
        scheduling_domain: charge.scheduling_domain,
        charge_token: charge.charge_token,
        ..request
    };
    let binding_template = mm_api::frame_capability::FrameGrantBinding {
        fault_token: 0,
        process_generation: request.process_generation,
        mm_generation: request.mm_generation,
        vma_generation: request.vma_generation,
        pager_epoch: request.object.pager_epoch,
    };
    let Ok(reservation) = ps_api::reserve_pager_fault_with_dispatch_grant(
        request,
        vma.region.fault_endpoint,
        |token, request| {
            // Current VMA protection, not the object's maximum envelope, is
            // the dispatch authority. A narrowed VMA must not regain write.
            let rights = vma.region.prot;
            if matches!(
                request.object.object_type,
                rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE
                    | rustos_user_abi::pager::VM_OBJECT_IMAGE_SECTION
            ) {
                // File cache pages have independent source custody. Do not
                // consume an exception-time zero frame merely to return it.
                return Ok((0, rights));
            }
            let binding = mm_api::frame_capability::FrameGrantBinding {
                fault_token: token,
                ..binding_template
            };
            mm_api::frame_capability::reserve_preallocated_zeroed_frame_grant(
                binding,
                u64::from(rights),
            )
            .map(|capability| (capability, rights))
            .map_err(|_| ps_api::PagerFaultSlotError::Pressure)
        },
    ) else {
        // ORDERING: as above, this atomic elects exactly one diagnostic emitter
        // and does not carry pager-reservation state.
        if FIRST_PAGER_RESERVATION_REJECTION
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-fault-reservation-rejected",
                request.task_id,
                page,
            );
        }
        return hal_api::UserFaultDisposition::Unhandled;
    };
    let binding = mm_api::frame_capability::FrameGrantBinding {
        fault_token: reservation.token,
        ..binding_template
    };
    if !ps_api::arm_block_current_task_on_pager_fault(reservation.token) {
        cancel_reserved_fault(reservation, binding);
        return hal_api::UserFaultDisposition::Unhandled;
    }
    if ps_api::commit_pager_fault_block_and_yield(reservation.token, ps_api::PagerContinuation::UserException) == Some(true) {
        return hal_api::UserFaultDisposition::Resumed;
    }
    cancel_reserved_fault(reservation, binding);
    hal_api::UserFaultDisposition::Unhandled
}

/// Tells the memory-pressure watchdog which process was refused a frame. Runs
/// at exception entry with IF clear, so it is two relaxed stores and a lock-free
/// read of the scheduler-stamped current process.
fn note_refused_frame() {
    if let Some(process_id) = ps_api::current_user_process_id() {
        let now_ms = hal_api::arch::clock::monotonic_nanos() / 1_000_000;
        compat_api::oom::note_refused_fault(process_id, now_ms);
    }
}

fn try_dispatch_user_exception(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    guard_page: bool,
    frame: &mut hal_api::UserExceptionFrame,
    xmm: &[u8; 256],
) -> bool {
    compat_api::syscall::try_dispatch_windows_user_exception(
        vector,
        error_code,
        cr2,
        guard_page,
        frame,
        xmm,
    )
}

fn retire_current_user_task_due_to_fault(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    rip: u64,
    rsp: u64,
) -> hal_api::UserFaultDisposition {
    // Exception gates run with interrupts masked. ABI selection needs only the
    // scheduler-owned current binding; taking ProcessStateLock here can neither
    // park nor make progress behind a concurrent pager VMA writer on another CPU.
    let linux_abi = uses_linux_fault_policy(ps_api::current_user_abi());
    let disposition = if linux_abi {
        compat_api::syscall::retire_current_linux_task_due_to_fault(
            vector, error_code, cr2, rip, rsp,
        )
    } else {
        ps_api::retire_current_user_task_due_to_fault(vector, error_code, cr2, rip, rsp)
    };
    match disposition {
        ps_api::UserFaultDisposition::Resumed => hal_api::UserFaultDisposition::Resumed,
        ps_api::UserFaultDisposition::Retired => hal_api::UserFaultDisposition::Retired,
        ps_api::UserFaultDisposition::Unhandled => hal_api::UserFaultDisposition::Unhandled,
    }
}

fn uses_linux_fault_policy(abi: Option<ps_api::UserAbi>) -> bool {
    // abi(policy): a Linux task gets signal-style fault retirement; other ABIs take the default
    abi == Some(ps_api::UserAbi::Linux)
}

fn current_debug_user_context() -> Option<nucleus_core::debug::CurrentUserLogContext> {
    ps_api::current_user_log_ids().map(|(process_id, thread_id)| {
        nucleus_core::debug::CurrentUserLogContext {
            process_id,
            thread_id,
        }
    })
}

fn heartbeat_snapshot() -> hal_api::HeartbeatSnapshot {
    let input = crate::io_services::input_debug_snapshot();
    hal_api::HeartbeatSnapshot {
        userspace_display_active: crate::io_services::userspace_display_active(),
        input: hal_api::InputEventQueueDebugSnapshot {
            pointer_packet_submits: input.pointer_packet_submits,
            read_calls: input.read_calls,
            read_events: input.read_events,
            lock_active: input.lock_active,
            lock_last_seq: input.lock_last_seq,
            queued: input.queued,
            pending_coalesced: input.pending_coalesced,
            pending_pointer_position: input.pending_pointer_position,
            dropped_discrete: input.dropped_discrete,
            dropped_lossy: input.dropped_lossy,
        },
        linux_irq_owner_count: 0,
        linux_irq_total_depth: 0,
        linux_input_lock_active: false,
        linux_input_lock_last_seq: 0,
    }
}

#[cfg(rustos_lifecycle_trace)]
fn trace_ticks_per_second() -> u64 {
    1_000_000_000
}

fn populate_current_anonymous_page_hook(page: u64, write: bool) -> hal_api::AnonymousPopulateStatus {
    match compat_api::pager::populate_current_anonymous_page(page, write) {
        compat_api::pager::PopulateOutcome::Resident => hal_api::AnonymousPopulateStatus::Resident,
        compat_api::pager::PopulateOutcome::Retry => hal_api::AnonymousPopulateStatus::Retry,
        compat_api::pager::PopulateOutcome::NotPopulatable => {
            hal_api::AnonymousPopulateStatus::NotPopulatable
        }
        compat_api::pager::PopulateOutcome::NoMemory => hal_api::AnonymousPopulateStatus::NoMemory,
    }
}

pub fn register() {
    nucleus_core::debug::register_runtime_hooks(nucleus_core::debug::DebugRuntimeHooks {
        #[cfg(not(rustos_lifecycle_trace))]
        ticks: Some(hal_api::arch::rtc::ticks),
        #[cfg(not(rustos_lifecycle_trace))]
        ticks_per_second: Some(hal_api::arch::rtc::ticks_per_second),
        // Lifecycle traces resolve sub-tick phases: stamp with the TSC-backed
        // monotonic clock (nanoseconds) instead of the coarse scheduler tick.
        #[cfg(rustos_lifecycle_trace)]
        ticks: Some(hal_api::arch::clock::monotonic_nanos),
        #[cfg(rustos_lifecycle_trace)]
        ticks_per_second: Some(trace_ticks_per_second),
        current_user_context: Some(current_debug_user_context),
    });
    hal_api::register_task_hooks(hal_api::TaskHooks {
        // Normal-time dispatch and reply adoption are registered in the
        // same closed lifecycle (`crate::pager::service_deferred_work`
        // runs from nucleus housekeeping), and the MM broker publishes the
        // pager VMA before an anonymous range becomes faultable, so demand
        // resolution is attempted before terminal retirement. A range that
        // no pager owns still returns `Unhandled` and falls through to the
        // unchanged retirement policy below.
        try_handle_current_user_page_fault: Some(try_handle_current_user_page_fault),
        try_dispatch_user_exception: Some(try_dispatch_user_exception),
        retire_current_user_task_due_to_fault: Some(retire_current_user_task_due_to_fault),
        halt_current_retired_task: Some(ps_api::halt_current_retired_task),
        is_scheduler_initialized: Some(ps_api::is_initialized),
        current_task_id: Some(ps_api::current_task_id),
        arm_block_current_task: Some(ps_api::arm_block_current_task),
        cancel_block_current_task: Some(ps_api::cancel_block_current_task),
        commit_block_current_task_and_yield: Some(ps_api::commit_block_current_task_and_yield),
        // RTC records current_task_id, not a user-qualified identity. Kernel
        // reply consumers need the same exact-deadline recovery notification.
        wake_task: Some(ps_api::wake_task),
        yield_now: Some(ps_api::yield_now),
    });
    hal_api::register_interrupt_hooks(hal_api::InterruptHooks {
        dispatch_pic_irq: None,
    });
    hal_api::register_heartbeat_hooks(hal_api::HeartbeatHooks {
        snapshot: Some(heartbeat_snapshot),
    });
    hal_api::register_populate_anonymous_page_hook(Some(populate_current_anonymous_page_hook));
    hal_api::register_kernel_stack_fault_hooks(
        Some(try_handle_kernel_page_fault_hook),
        Some(describe_kernel_stack_fault_hook),
    );
    hal_api::register_resource_return_notifier(ps_api::notify_resource);
}

fn try_handle_kernel_page_fault_hook(
    error_code: Option<u64>,
    cr2: u64,
    rip: u64,
    rsp: u64,
) -> bool {
    match mm_api::kernel_stack::handle_page_fault(error_code, cr2) {
        mm_api::kernel_stack::KernelStackFaultOutcome::Resumed => true,
        mm_api::kernel_stack::KernelStackFaultOutcome::NotKernelStack => false,
        mm_api::kernel_stack::KernelStackFaultOutcome::GuardOrInvalid(diag) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Memory,
                "kernel-stack-guard-fault",
                ((diag.task_id & 0xffff_ffff) << 32) | u64::from(diag.task_slot),
                (u64::from(diag.vslot) << 16)
                    | (u64::from(diag.committed_pages & 0x3fff) << 2)
                    | (u64::from(diag.is_guard_page) << 1)
                    | u64::from(diag.active),
            );
            panic!(
                "Kernel stack guard/page fault: task_id={} task_slot={} vslot={} active={} guard_page={} cr2={:#x} rip={:#x} rsp={:#x} err={:?} guard=[{:#x}, {:#x}) stack=[{:#x}, {:#x}) committed_pages={}",
                diag.task_id,
                diag.task_slot,
                diag.vslot,
                diag.active,
                diag.is_guard_page,
                cr2,
                rip,
                rsp,
                error_code,
                diag.guard_base,
                diag.usable_base,
                diag.usable_base,
                diag.usable_top,
                diag.committed_pages,
            );
        }
    }
}

fn describe_kernel_stack_fault_hook(cr2: u64, rsp: u64) {
    for (label, addr) in [("cr2", cr2), ("rsp", rsp)] {
        if let Some(diag) = mm_api::kernel_stack::describe_fault_address(addr) {
            nucleus_core::debug::println_serialized(format_args!(
                "!KERNEL-STACK-FAULT {label}={addr:#x} task_id={} task_slot={} vslot={} active={} guard_page={} guard=[{:#x}, {:#x}) stack=[{:#x}, {:#x}) committed_pages={}",
                diag.task_id,
                diag.task_slot,
                diag.vslot,
                diag.active,
                diag.is_guard_page,
                diag.guard_base,
                diag.usable_base,
                diag.usable_base,
                diag.usable_top,
                diag.committed_pages,
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{page_fault_access, uses_linux_fault_policy};
    use kernel_ps::api::UserAbi;
    use rustos_user_abi::pager::{
        VM_ACCESS_EXECUTE, VM_ACCESS_READ, VM_ACCESS_WRITE, VM_FAULT_COW, VM_FAULT_PRESENT,
        VM_FAULT_PROTECTION,
    };

    #[test]
    fn linux_fault_policy_is_not_applied_to_windows_abi() {
        assert!(uses_linux_fault_policy(Some(UserAbi::Linux)));
        assert!(!uses_linux_fault_policy(Some(UserAbi::Windows)));
        assert!(!uses_linux_fault_policy(None));
    }

    #[test]
    fn anonymous_nonpresent_fault_access_is_exact() {
        assert_eq!(page_fault_access(Some(1 << 2)), Some((VM_ACCESS_READ, 0)));
        assert_eq!(
            page_fault_access(Some((1 << 2) | (1 << 1))),
            Some((VM_ACCESS_WRITE, 0))
        );
        assert_eq!(
            page_fault_access(Some((1 << 2) | (1 << 1) | (1 << 4))),
            Some((VM_ACCESS_EXECUTE, 0))
        );
    }

    #[test]
    fn only_present_user_writes_enter_the_cow_candidate_path() {
        assert_eq!(
            page_fault_access(Some((1 << 2) | (1 << 1) | 1)),
            Some((
                VM_ACCESS_WRITE,
                VM_FAULT_PRESENT | VM_FAULT_PROTECTION | VM_FAULT_COW,
            ))
        );
        assert_eq!(page_fault_access(None), None);
        assert_eq!(page_fault_access(Some(0)), None);
        assert_eq!(page_fault_access(Some((1 << 2) | 1)), None);
        assert_eq!(page_fault_access(Some((1 << 2) | (1 << 4) | 1)), None);
        for forbidden in [1_u64 << 3, 1 << 5, 1 << 6, 1 << 15] {
            assert_eq!(page_fault_access(Some((1 << 2) | forbidden)), None);
        }
    }
}
