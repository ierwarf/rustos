//! Bounded, adaptive idle polling before HLT (Linux `haltpoll` / `TIF_POLLING_NRFLAG` shape).
//!
//! - **Owner:** each logical CPU owns its own [`IdlePollState`] budget and its
//!   single bit in [`POLLING_IDLE_CPU_MASK`].
//! - **Boundary:** policy hint only. Polling never claims execution custody,
//!   never masks interrupts while spinning, and always falls back to the
//!   caller's IRQ-disabled recheck + `enable_and_hlt()`.
//! - **Lifecycle:** `enter_poll` (SeqCst set) -> bounded `spin_loop()` while
//!   `IF=1` -> `PollGuard::drop` (SeqCst clear) -> caller rechecks under `IF=0`
//!   before `HLT`. An IRQ that switches away from idle clears the CPU's bit
//!   with SeqCst **before** draining the remote mailbox in `dispatcher::choose`.
//! - **Concurrency (Dekker / SeqCst protocol):**
//!   - Idle CPU sets its polling bit (`fetch_or`, SeqCst) before checking
//!     pending work, and clears it (`fetch_and`, SeqCst) before either
//!     entering `HLT` or running `drain_remote_wakes` when leaving idle.
//!   - A remote waker publishes runnable work (`MAILBOX_PENDING = 1` or rq
//!     insert), calls [`target_polling_after_publish`] (`fence(SeqCst)` then
//!     loads `POLLING_IDLE_CPU_MASK`), and skips its reschedule IPI only if
//!     the bit is set.
//!   - By SeqCst total order, observing the bit set guarantees the waker's
//!     publication is visible to the idle CPU's post-clear check (either in
//!     `idle_wait_iteration` before `HLT` or in `dispatcher::choose` before
//!     switching to a non-idle task).
//! - **Host-pressure safety:** a sleep >= 250 µs halves the budget; a sleep
//!   >= 1 ms drops it to 0 immediately; an expired poll halves it; a poll whose
//!   wall duration exceeds `max(2 * budget, 4 * MIN_POLL_NS)` (evidence of host
//!   vCPU preemption / oversubscription) collapses the budget to 0 immediately.
//! - **Forbidden:** spinning with `IF=0`, unbounded spinning, mutating another
//!   CPU's budget, or clearing another CPU's polling bit.
//! - **Evidence:** `idle_poll::tests` and `runqueue_policy::tests`.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use nucleus_core::util::{cache_padded::CachePadded, lockdep::MAX_TRACKED_CPUS};

/// Upper bound on adaptive pre-HLT polling per idle entry (32 µs).
/// Covers KVM/Cloud Hypervisor cross-CPU IPC/futex ping-pong without holding
/// host CPU cores busy across genuine idle periods.
pub(super) const MAX_POLL_NS: u64 = 32_000;

/// Minimum active poll window once a short sleep has been observed (4 µs).
pub(super) const MIN_POLL_NS: u64 = 4_000;

/// Budget increment when a short wake completes below `MAX_POLL_NS` (4 µs).
const GROW_STEP_NS: u64 = 4_000;

/// Headroom added above the observed short wait so the next ping-pong fits.
const HEADROOM_NS: u64 = 2_000;

/// HLT duration above which the budget starts decaying (250 µs).
const LONG_SLEEP_NS: u64 = 250_000;

/// HLT duration above which the CPU is treated as truly idle (1 ms).
const DEEP_SLEEP_NS: u64 = 1_000_000;

/// Floor for the host-preemption overshoot check (16 µs).
const PREEMPTION_CHECK_FLOOR_NS: u64 = MIN_POLL_NS * 4;

struct IdlePollState {
    budget_ns: AtomicU64,
}

impl IdlePollState {
    const fn new() -> Self {
        Self {
            budget_ns: AtomicU64::new(0),
        }
    }
}

/// Bitmask of CPUs currently spinning inside their pre-HLT poll window.
/// Bit `cpu` has a single exclusive writer (`cpu` itself). Advisory for
/// placement (`runqueue_policy`); SeqCst-paired for IPI suppression.
static POLLING_IDLE_CPU_MASK: AtomicU64 = AtomicU64::new(0);

static IDLE_POLL: [CachePadded<IdlePollState>; MAX_TRACKED_CPUS] =
    [const { CachePadded::new(IdlePollState::new()) }; MAX_TRACKED_CPUS];

/// Advisory snapshot of CPUs currently polling in their idle loop.
#[inline]
pub(super) fn polling_idle_cpu_mask() -> u64 {
    // ORDERING: Acquire observes SeqCst bit updates from polling CPUs.
    POLLING_IDLE_CPU_MASK.load(Ordering::Acquire)
}

/// Advisory single-CPU check (used by unit tests).
#[cfg(test)]
#[inline]
fn is_polling(cpu: usize) -> bool {
    if cpu >= MAX_TRACKED_CPUS {
        return false;
    }
    // ORDERING: Relaxed; exact transitions use SeqCst helpers below.
    POLLING_IDLE_CPU_MASK.load(Ordering::Relaxed) & (1_u64 << cpu) != 0
}

/// Clears `cpu`'s polling bit with SeqCst ordering if set.
///
/// Called by `dispatcher::choose` before `drain_remote_wakes(cpu)` when an IRQ
/// interrupts the idle task so any concurrent waker that observed the bit is
/// guaranteed to have published its work before this CPU drains its mailbox.
#[inline]
pub(super) fn clear_polling_before_drain(cpu: usize) {
    if cpu >= MAX_TRACKED_CPUS {
        return;
    }
    let bit = 1_u64 << cpu;
    // ORDERING: Relaxed fast-path check; non-idle dispatches never dirty the line.
    if POLLING_IDLE_CPU_MASK.load(Ordering::Relaxed) & bit != 0 {
        // ORDERING: SeqCst pairs with `target_polling_after_publish`.
        POLLING_IDLE_CPU_MASK.fetch_and(!bit, Ordering::SeqCst);
    }
}

/// Returns true if `target` is actively polling idle **after** the caller
/// has already published runnable work to `target`'s runqueue or mailbox.
///
/// When this returns `true`, the caller may skip its reschedule IPI because
/// `target` is guaranteed to observe the published work before either halting
/// or switching away from idle.
#[inline]
pub(super) fn target_polling_after_publish(target: usize) -> bool {
    if target >= MAX_TRACKED_CPUS {
        return false;
    }
    // ORDERING: SeqCst pairs with `PollGuard::new` / `PollGuard::drop` /
    // `clear_polling_before_drain`. Must execute after work publication.
    fence(Ordering::SeqCst);
    POLLING_IDLE_CPU_MASK.load(Ordering::Relaxed) & (1_u64 << target) != 0
}

/// RAII guard owning `cpu`'s bit in [`POLLING_IDLE_CPU_MASK`].
struct PollGuard {
    cpu: usize,
    bit: u64,
}

impl PollGuard {
    #[inline]
    fn enter(cpu: usize) -> Self {
        let bit = 1_u64 << cpu;
        // ORDERING: SeqCst publishes polling before the first work check; the
        // trailing SeqCst fence orders the following Acquire work loads under RC11.
        POLLING_IDLE_CPU_MASK.fetch_or(bit, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        Self { cpu, bit }
    }
}

impl Drop for PollGuard {
    #[inline]
    fn drop(&mut self) {
        let _ = self.cpu;
        // ORDERING: SeqCst clears polling before the caller disables IRQs and
        // performs its final pending-work check ahead of `HLT`.
        if POLLING_IDLE_CPU_MASK.load(Ordering::Relaxed) & self.bit != 0 {
            POLLING_IDLE_CPU_MASK.fetch_and(!self.bit, Ordering::SeqCst);
        }
    }
}

#[inline]
pub(super) fn budget_ns(cpu: usize) -> u64 {
    if cpu >= MAX_TRACKED_CPUS {
        return 0;
    }
    // ORDERING: Relaxed; single-writer per CPU.
    IDLE_POLL[cpu].budget_ns.load(Ordering::Relaxed)
}

#[inline]
fn set_budget_ns(cpu: usize, value: u64) {
    // ORDERING: Relaxed; single-writer per CPU.
    IDLE_POLL[cpu]
        .budget_ns
        .store(value.min(MAX_POLL_NS), Ordering::Relaxed);
}

#[inline]
fn shrink_budget(current: u64) -> u64 {
    let next = current / 2;
    if next < MIN_POLL_NS { 0 } else { next }
}

/// Updates `cpu`'s poll budget from an observed `HLT` sleep duration.
pub(super) fn record_hlt_sleep_ns(cpu: usize, sleep_ns: u64) {
    if cpu >= MAX_TRACKED_CPUS {
        return;
    }
    let current = budget_ns(cpu);
    let next = if sleep_ns >= DEEP_SLEEP_NS {
        0
    } else if sleep_ns >= LONG_SLEEP_NS {
        shrink_budget(current)
    } else if sleep_ns < MAX_POLL_NS {
        let grown = current
            .saturating_add(GROW_STEP_NS)
            .max(sleep_ns.saturating_add(HEADROOM_NS))
            .max(MIN_POLL_NS);
        grown.min(MAX_POLL_NS)
    } else {
        // Moderate sleep between MAX_POLL_NS and LONG_SLEEP_NS: keep polling
        // conservative rather than chasing waits longer than our cap.
        current
    };
    set_budget_ns(cpu, next);
}

/// Updates `cpu`'s poll budget after a bounded poll loop completes.
fn record_poll_outcome(cpu: usize, budget: u64, elapsed_ns: u64, woke: bool) {
    let overshoot_limit = budget.saturating_mul(2).max(PREEMPTION_CHECK_FLOOR_NS);
    let next = if elapsed_ns >= overshoot_limit {
        // Wall time blew well past the requested window: host preemption or
        // heavy IRQ steal. Drop polling immediately to avoid wasting host CPU.
        0
    } else if woke {
        elapsed_ns
            .saturating_add(HEADROOM_NS)
            .max(MIN_POLL_NS)
            .max(budget)
            .min(MAX_POLL_NS)
    } else {
        shrink_budget(budget)
    };
    set_budget_ns(cpu, next);
}

/// Runs one bounded pre-HLT poll pass using injected clock/work/pause hooks.
/// Returns `true` if runnable work arrived during the poll window.
pub(super) fn poll_before_hlt_with(
    cpu: usize,
    now_ns: impl Fn() -> u64,
    work_pending: impl Fn() -> bool,
    pause: impl Fn(),
) -> bool {
    if cpu >= MAX_TRACKED_CPUS {
        return false;
    }
    let budget = budget_ns(cpu);
    if budget == 0 {
        return work_pending();
    }
    let _guard = PollGuard::enter(cpu);
    if work_pending() {
        return true;
    }
    let start = now_ns();
    loop {
        pause();
        if work_pending() {
            let elapsed = now_ns().saturating_sub(start);
            record_poll_outcome(cpu, budget, elapsed, true);
            return true;
        }
        let elapsed = now_ns().saturating_sub(start);
        if elapsed >= budget {
            record_poll_outcome(cpu, budget, elapsed, false);
            return false;
        }
    }
}

/// Production entry for `multitask::idle_wait_iteration()`.
///
/// Must be called with interrupts **enabled** (`IF=1`). If this returns
/// `true`, runnable work or a reschedule request is pending and the caller
/// should call `irq::yield_now()`. If it returns `false`, the caller must
/// disable interrupts, recheck pending work, and then execute
/// `interrupts::enable_and_hlt()`.
#[cfg(not(test))]
pub(in crate::multitask) fn adaptive_poll_before_hlt(cpu: usize) -> bool {
    poll_before_hlt_with(
        cpu,
        crate::arch::clock::monotonic_nanos,
        || {
            super::other_dispatch_work_pending(cpu)
                || crate::multitask::reschedule_observation::request_pending(cpu)
        },
        core::hint::spin_loop,
    )
}

/// Records the wall duration of one `HLT` sleep so the next idle entry adapts
/// its polling budget automatically. Call immediately after `enable_and_hlt()`.
#[cfg(not(test))]
pub(in crate::multitask) fn record_idle_hlt_sleep(cpu: usize, start_ns: u64) {
    let elapsed = crate::arch::clock::monotonic_nanos().saturating_sub(start_ns);
    record_hlt_sleep_ns(cpu, elapsed);
}

#[cfg(test)]
pub(super) fn set_test_polling(cpu: usize, polling: bool) {
    assert!(cpu < MAX_TRACKED_CPUS);
    let bit = 1_u64 << cpu;
    if polling {
        POLLING_IDLE_CPU_MASK.fetch_or(bit, Ordering::SeqCst);
    } else {
        POLLING_IDLE_CPU_MASK.fetch_and(!bit, Ordering::SeqCst);
    }
}

pub(super) fn reset_before_publication() {
    POLLING_IDLE_CPU_MASK.store(0, Ordering::Release);
    for state in &IDLE_POLL {
        state.budget_ns.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    fn test_cpu(index: usize) -> usize {
        // Use high indices disjoint from runqueue/policy tests.
        MAX_TRACKED_CPUS - 1 - index
    }

    #[test]
    fn budget_grows_on_short_sleeps_caps_and_collapses_on_long_sleep() {
        let cpu = test_cpu(0);
        set_budget_ns(cpu, 0);
        record_hlt_sleep_ns(cpu, 12_000);
        assert_eq!(budget_ns(cpu), 14_000);
        record_hlt_sleep_ns(cpu, 20_000);
        assert_eq!(budget_ns(cpu), 22_000);
        record_hlt_sleep_ns(cpu, 30_000);
        assert_eq!(budget_ns(cpu), MAX_POLL_NS);
        record_hlt_sleep_ns(cpu, 5_000);
        assert_eq!(budget_ns(cpu), MAX_POLL_NS);
        // Moderate sleep leaves budget intact.
        record_hlt_sleep_ns(cpu, 100_000);
        assert_eq!(budget_ns(cpu), MAX_POLL_NS);
        // Long sleep halves budget down to 0.
        record_hlt_sleep_ns(cpu, LONG_SLEEP_NS);
        assert_eq!(budget_ns(cpu), MAX_POLL_NS / 2);
        record_hlt_sleep_ns(cpu, LONG_SLEEP_NS);
        assert_eq!(budget_ns(cpu), MAX_POLL_NS / 4);
        record_hlt_sleep_ns(cpu, LONG_SLEEP_NS);
        assert_eq!(budget_ns(cpu), MAX_POLL_NS / 8);
        record_hlt_sleep_ns(cpu, LONG_SLEEP_NS);
        assert_eq!(budget_ns(cpu), 0);
        // Deep sleep collapses immediately even from MAX_POLL_NS.
        set_budget_ns(cpu, MAX_POLL_NS);
        record_hlt_sleep_ns(cpu, DEEP_SLEEP_NS);
        assert_eq!(budget_ns(cpu), 0);
    }

    #[test]
    fn poll_wakes_immediately_publishes_mask_and_clears_on_exit() {
        let cpu = test_cpu(1);
        set_budget_ns(cpu, 16_000);
        let clock = Cell::new(0_u64);
        let checks = Cell::new(0_u32);
        let saw_polling_inside = Cell::new(false);
        let woke = poll_before_hlt_with(
            cpu,
            || clock.get(),
            || {
                let c = checks.get();
                checks.set(c + 1);
                if c == 2 {
                    saw_polling_inside.set(target_polling_after_publish(cpu));
                    true
                } else {
                    false
                }
            },
            || clock.set(clock.get() + 2_000),
        );
        assert!(woke);
        assert!(saw_polling_inside.get());
        assert!(!is_polling(cpu));
        assert_eq!(budget_ns(cpu), 16_000);
    }

    #[test]
    fn expired_poll_halves_budget_and_host_preemption_collapses_it() {
        let cpu = test_cpu(2);
        set_budget_ns(cpu, 16_000);
        let clock = Cell::new(0_u64);
        let woke = poll_before_hlt_with(
            cpu,
            || clock.get(),
            || false,
            || clock.set(clock.get() + 8_000),
        );
        assert!(!woke);
        assert!(!is_polling(cpu));
        assert_eq!(budget_ns(cpu), 8_000);

        // Simulate host vCPU preemption: wall time jumps far past 2 * budget.
        set_budget_ns(cpu, 24_000);
        clock.set(0);
        let woke = poll_before_hlt_with(
            cpu,
            || clock.get(),
            || false,
            || clock.set(clock.get() + 100_000),
        );
        assert!(!woke);
        assert!(!is_polling(cpu));
        assert_eq!(budget_ns(cpu), 0);
    }

    #[test]
    fn clear_polling_before_drain_clears_only_target_cpu() {
        let a = test_cpu(3);
        let b = test_cpu(4);
        set_test_polling(a, true);
        set_test_polling(b, true);
        clear_polling_before_drain(a);
        assert!(!is_polling(a));
        assert!(is_polling(b));
        set_test_polling(b, false);
    }
}
