use kernel_ps::api as ps_api;

use crate::{boot, flow_debug, flow_info, io_services};

pub(super) fn init_bootstrap_task(_id: u64) {
    flow_debug(50, "init bootstrap task entered");
    ps_api::yield_now();
    io_services::enter_userspace_runtime();
    flow_info(51, "userspace runtime phase entered");
    boot::bootstrap_init_process();
}

/// Dedicated fair-class consumer; never hold up housekeeping, IPC cleanup,
/// or a log producer for potentially slow QEMU port I/O.
pub(super) fn nucleus_debugcon_task(_id: u64) {
    use nucleus_core::debug;

    x86_64::instructions::interrupts::enable();
    let mut consumer = loop {
        if let Some(consumer) = debug::try_start_background_debugcon() {
            break consumer;
        }
        ps_api::yield_now();
    };
    loop {
        // Poll infrequently when idle rather than having IRQ/locked producers
        // re-enter the scheduler to kick the logger. No HLT on this worker.
        finish_background_turn(consumer.drain_turn(), ps_api::yield_now, || {
            kernel_hal::api::arch::rtc::sleep(200);
        });
    }
}

pub(super) fn nucleus_housekeeping_task(_id: u64) {
    flow_debug(60, "housekeeping task entered");
    ps_api::register_housekeeping_task();
    if nucleus_core::util::fault_injection::should_fail("kernel.stack.guard_fault")
        && let Some(guard_probe_addr) = ps_api::snapshot::current_kernel_stack_guard_probe_address()
    {
        // SAFETY: opt-in fault-injection probe intentionally reads an unmapped
        // guard page below the current kernel task's usable stack so KVM can
        // verify hardware #PF -> IST2 -> GuardOrInvalid diagnostics.
        unsafe {
            core::ptr::read_volatile(guard_probe_addr as *const u64);
        }
    }
    loop {
        x86_64::instructions::interrupts::enable();
        // Clear before scanning: work published after this point re-arms it.
        ps_api::take_housekeeping_kick();
        let work = boot::housekeeping_once();
        finish_background_turn(work, ps_api::yield_now, housekeeping_idle_wait);
    }
}

/// Dedicated normal-context producer for the IRQ-off anonymous-fault reserve.
///
/// It is deliberately not folded into generic housekeeping: a low-water bit
/// forces a safe user-frame scheduling boundary, this task refills the complete
/// bounded pool, and only then yields.  Faulting tasks have already resumed
/// through their prepared-leaf CAS before this task can run.
pub(super) fn nucleus_pager_fault_refill_task(_id: u64) {
    flow_debug(61, "pager fault refill task entered");
    let mut passes = 0_u64;
    let mut oom_watchdog = kernel_compat::api::oom::OomWatchdog::new();
    loop {
        x86_64::instructions::interrupts::enable();
        let mut work = kernel_mm::api::frame_capability::service_pager_fault_frame_refill();
        // The ring0 fallback for rootd's memory-pressure policy. It runs here
        // because this is the one normal-context task that already wakes when
        // faults are refused frames; it rate-limits itself to one look per
        // 100 ms and does nothing unless the refusals persist.
        work += kernel_compat::api::oom::service(&mut oom_watchdog);
        // Free-page threshold edges for rootd and pagerd. This task already
        // runs outside the allocator and IRQ contexts every tick, so the
        // endpoint notification is safe here; it latches only on a crossing.
        work += kernel_compat::api::pressure::service();
        // One periodic census from the one task that already wakes on fault
        // pressure. The individual fault counters each report on their own
        // first occurrence and then at a stride, which cannot distinguish "the
        // path served nothing" from "the path was never entered" - and that
        // ambiguity cost a whole debugging pass.
        passes = passes.wrapping_add(1);
        if passes.is_multiple_of(256) {
            kernel_compat::api::pager::record_anonymous_fault_census();
        }
        finish_background_turn(work, ps_api::yield_now, idle_tick_wait);
    }
}

fn housekeeping_idle_wait() {
    // Sleep a bounded interval, waking early when a producer kicks: retirement,
    // reap and thread join work wake immediately without spinning at 1 kHz when idle.
    kernel_hal::api::arch::rtc::sleep_unless(200, ps_api::housekeeping_kicked);
}

fn idle_tick_wait() {
    // This is an ordinary runnable worker, not the CPU's idle owner. HLT here
    // can stop a CPU with eligible user work, and the halted interval is billed
    // to this worker's System context. Wake early when anonymous fault reserve
    // refill is requested, otherwise check watchdog/pressure at a 200 ms cadence.
    kernel_hal::api::arch::rtc::sleep_unless(200, || {
        kernel_mm::api::frame_capability::pager_fault_frame_refill_requested()
    });
}

fn finish_background_turn(work: usize, yield_now: impl FnOnce(), idle_wait: impl FnOnce()) {
    if work == 0 {
        idle_wait();
    } else {
        yield_now();
    }
}

/// Dedicated kernel worker for Ring3 service cleanup and deferred IPC
/// reconciliation (`service_retired_task_runtime_cleanup`,
/// `service_deferred_transfer_releases`).
///
/// Kept strictly separate from `nucleus_housekeeping_task` so blocking service
/// IPC can never deadlock against user thread creation or retirement fences
/// that wait on `ps_api::service_deferred_work()`.
pub(super) fn nucleus_service_cleanup_task(_id: u64) {
    flow_debug(62, "service cleanup task entered");
    ps_api::register_service_cleanup_task();
    loop {
        x86_64::instructions::interrupts::enable();
        // Clear before scanning: retirements published after this point re-arm it.
        ps_api::take_service_cleanup_kick();
        let work = boot::service_cleanup_once();
        finish_background_turn(work, ps_api::yield_now, service_cleanup_idle_wait);
    }
}

fn service_cleanup_idle_wait() {
    kernel_hal::api::arch::rtc::sleep_unless(200, ps_api::service_cleanup_kicked);
}

#[cfg(test)]
mod tests {
    use super::finish_background_turn;
    use core::cell::Cell;

    #[test]
    fn background_idle_wait_is_the_only_idle_action_not_a_post_yield_cpu_halt() {
        let actions = Cell::new(0_u8);
        finish_background_turn(
            0,
            || actions.set(actions.get() * 10 + 1),
            || actions.set(actions.get() * 10 + 2),
        );
        assert_eq!(
            actions.get(),
            2,
            "idle continuation must park without an earlier runnable yield"
        );
        actions.set(0);
        finish_background_turn(
            1,
            || actions.set(actions.get() * 10 + 1),
            || actions.set(actions.get() * 10 + 2),
        );
        assert_eq!(
            actions.get(),
            1,
            "a productive worker yields instead of sleeping"
        );
    }

    #[test]
    fn kernel_stack_guard_fault_probe_stays_off_unless_armed() {
        assert!(!nucleus_core::util::fault_injection::should_fail(
            "kernel.stack.guard_fault"
        ));
    }
}
