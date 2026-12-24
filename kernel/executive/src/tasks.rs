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
    // A fixed 200 ms nap delayed whole bursts (and could fill the queue).
    // Follow active streams closely, then back off without requiring any
    // producer, including an IRQ/locked producer, to enter the scheduler.
    let mut delay_ms = 1;
    loop {
        let work = consumer.drain_turn();
        if work != 0 {
            delay_ms = 1;
        }
        finish_background_turn(work, ps_api::yield_now, || {
            kernel_hal::api::arch::rtc::sleep(delay_ms);
            delay_ms = (delay_ms * 2).min(32);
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
/// The BSP turns reserve demand into a wake of this exact owner. Faults never
/// wait for the producer; they own the prepared-leaf CAS and their fallback.
pub(super) fn nucleus_pager_fault_refill_task(_id: u64) {
    use kernel_mm::api::frame_capability::PagerFaultRefillPass;
    flow_debug(61, "pager fault refill task entered");
    ps_api::register_pager_refill_task();
    let mut passes = 0_u64;
    let mut oom_watchdog = kernel_compat::api::oom::OomWatchdog::new();
    loop {
        x86_64::instructions::interrupts::enable();
        let pass = kernel_mm::api::frame_capability::service_pager_fault_frame_refill();
        let mut work = match pass {
            PagerFaultRefillPass::Refilled(count) => count,
            _ => 0,
        };
        // The ring0 fallback for rootd's memory-pressure policy. It runs here
        // because this is the one normal-context task that already wakes when
        // faults are refused frames; it rate-limits itself to one look per
        // 100 ms and does nothing unless the refusals persist.
        work += kernel_compat::api::oom::service(&mut oom_watchdog);
        // Free-page threshold edges for rootd and pagerd. This task already
        // runs outside the allocator and IRQ contexts, so the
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
        finish_pager_refill_turn(
            pass == PagerFaultRefillPass::RetryAfterPressure,
            work,
            ps_api::yield_now,
            idle_tick_wait,
            // timing(backoff): an unchanged request is not an opportunity to
            // allocate. Keep the OOM/pressure tick, without a hot retry loop.
            || kernel_hal::api::arch::rtc::sleep(100),
        );
    }
}

fn housekeeping_idle_wait() {
    // Sleep a bounded interval, waking early when a producer kicks: retirement,
    // reap and thread join work wake immediately without spinning at 1 kHz when idle.
    wait_for_cleanup_kick(ps_api::housekeeping_kicked);
}

fn idle_tick_wait() {
    // This is an ordinary runnable worker, not the CPU's idle owner. HLT here
    // can stop a CPU with eligible user work, and the halted interval is billed
    // to this worker's System context. Wake early when anonymous fault reserve
    // refill is requested, otherwise check watchdog/pressure at a 200 ms cadence.
    // Clear the coalesced delivery, not the underlying MM demand, and recheck
    // demand after both the scheduler block and timeout are armed.
    ps_api::take_pager_refill_kick();
    let pending = kernel_mm::api::frame_capability::pager_fault_frame_refill_requested;
    kernel_hal::api::arch::rtc::sleep_unless_with_post_arm(200, pending, pending);
}

fn finish_pager_refill_turn(
    retry_after_pressure: bool,
    work: usize,
    yield_now: impl FnOnce(),
    idle_wait: impl FnOnce(),
    pressure_wait: impl FnOnce(),
) {
    if retry_after_pressure {
        pressure_wait();
    } else {
        finish_background_turn(work, yield_now, idle_wait);
    }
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
    wait_for_cleanup_kick(ps_api::service_cleanup_kicked);
}

/// Dedicated kernel worker for deferred `netd` reference releases
/// (`service_deferred_netd_refs`).
///
/// Kept strictly separate from both `nucleus_housekeeping_task` and
/// `nucleus_service_cleanup_task` so a stalled `netd` never blocks VFS
/// mutations, deferred IPC transfer drops, or retired-task reconciliation.
pub(super) fn nucleus_netd_close_task(_id: u64) {
    flow_debug(63, "netd close task entered");
    ps_api::register_netd_close_task();
    loop {
        x86_64::instructions::interrupts::enable();
        // Clear before scanning: releases published after this point re-arm it.
        ps_api::take_netd_close_kick();
        let work = boot::netd_close_once();
        finish_background_turn(work, ps_api::yield_now, netd_close_idle_wait);
    }
}

fn netd_close_idle_wait() {
    wait_for_cleanup_kick(ps_api::netd_close_kicked);
}

fn wait_for_cleanup_kick(kicked: fn() -> bool) {
    // A pre-arm wake can observe this worker still runnable; the flag then
    // stays set and duplicate wakes coalesce. Recheck after the block/timer
    // arm so that publication cannot cost the full fallback nap.
    kernel_hal::api::arch::rtc::sleep_unless_with_post_arm(200, kicked, kicked);
}

#[cfg(test)]
mod tests {
    use super::{finish_background_turn, finish_pager_refill_turn};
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
    fn all_cleanup_workers_recheck_the_kick_after_arming_sleep() {
        let source = include_str!("tasks.rs").split_once("#[cfg(test)]").unwrap().0;
        assert!(source.contains("wait_for_cleanup_kick(ps_api::housekeeping_kicked);"));
        assert!(source.contains("wait_for_cleanup_kick(ps_api::service_cleanup_kicked);"));
        assert!(source.contains("wait_for_cleanup_kick(ps_api::netd_close_kicked);"));
        assert!(source.contains("sleep_unless_with_post_arm(200, kicked, kicked);"));
    }

    #[test]
    fn pager_pressure_wait_is_not_the_request_sensitive_idle_path() {
        let retries = Cell::new(0);
        for other_work in [0, 1] {
            finish_pager_refill_turn(
                true, other_work,
                || panic!("pressure is not productive allocation"),
                || panic!("retained demand would abort idle sleep"),
                || retries.set(retries.get() + 1),
            );
        }
        assert_eq!(retries.get(), 2);
    }

    #[test]
    fn kernel_stack_guard_fault_probe_stays_off_unless_armed() {
        assert!(!nucleus_core::util::fault_injection::should_fail(
            "kernel.stack.guard_fault"
        ));
    }
}
