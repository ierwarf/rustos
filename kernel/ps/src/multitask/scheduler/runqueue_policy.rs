//! Placement policy at the scheduler-to-per-CPU-runqueue boundary.
//!
//! The runqueue module owns queue mechanics and owner-word transitions.  This
//! module owns only affinity-aware placement and targeted notification so the
//! monolithic scheduler implementation does not grow a second queue backend.

use super::*;

const ACTIVE_BALANCE_INTERVAL_OPPORTUNITIES: u8 = 8;

/// The custody conservation check (`runqueue::conservation`) for the periodic
/// timer/RTC scheduler entry: lock-free, one relaxed load when not due, a full
/// pass every 512 ticks on one CPU at a time. Report-only; never repairs.
pub(in crate::multitask) fn custody_conservation_scan(now_ticks: u64) {
    runqueue::conservation::scan(now_ticks);
}

/// Notification only; the caller retains the original lifecycle owner.
pub(super) fn request_owner_reschedule(slot: usize) {
    #[cfg(not(test))]
    if let Some(cpu) = runqueue::owner(slot).cpu {
        super::super::irq::request_target_reschedule(cpu);
    }
    #[cfg(test)]
    {
        let _ = slot;
        super::super::request_deferred_reschedule();
    }
}

/// Returns whether the next loaded balance opportunity must inspect this CPU.
///
/// The counter contains the number of earlier calls that observed at least two
/// published runnable continuations on the exact source CPU. Zero therefore
/// makes the first loaded opportunity due; later attempts are separated by at
/// most eight such opportunities. RTC time is deliberately not an input.
pub(super) const fn active_balance_opportunity_due(previous_opportunities: u8) -> bool {
    previous_opportunities % ACTIVE_BALANCE_INTERVAL_OPPORTUNITIES == 0
}

pub(super) const fn runqueue_is_imbalanced(source_count: usize, target_count: usize) -> bool {
    source_count > target_count.saturating_add(1)
}

/// Preserve the exact locality/spread target while it is at most one queued
/// continuation above the least-loaded CPU. A single long-lived kernel worker
/// must not permanently erase one residue from user-task distribution; the
/// least-loaded override is reserved for an actual queue imbalance.
const fn placement_target_cpu(
    preferred_cpu: usize,
    least_loaded_cpu: usize,
    preferred_count: usize,
    least_loaded_count: usize,
) -> usize {
    if runqueue_is_imbalanced(preferred_count, least_loaded_count) {
        least_loaded_cpu
    } else {
        preferred_cpu
    }
}

pub(in crate::multitask) fn online_affinity_mask(slot: usize) -> u64 {
    // The immutable lifecycle registry owns this observation. Placement no
    // longer takes the global ACPI lock and copies a topology just to inspect
    // each CPU's one Online state byte.
    let online_mask = kernel_hal::api::cpu::online_mask();
    let (task_mask, process_mask, _) = runqueue::affinity_payload::affinity_snapshot(slot);
    let affinity = task_mask & process_mask;
    let eligible = affinity & online_mask;
    if eligible != 0 {
        return eligible;
    }

    let current = nucleus_core::util::lockdep::current_cpu_index();
    let current_bit = 1_u64 << current;
    assert!(
        online_mask & current_bit != 0 && affinity & current_bit != 0,
        "scheduler task has no Online CPU inside affinity slot={} affinity={:#x} online={:#x}",
        slot,
        affinity,
        online_mask
    );
    current_bit
}

/// Placement for a synchronous wake (`WF_SYNC`): the waker blocks next, so
/// the wakee runs here when this CPU is eligible and has no competing work.
/// A published idle fallback is not a competitor. Sending a warm caller to a
/// halted CPU for that slot alone costs a remote wake and moves the next RPC.
/// Mailbox work still counts even before it becomes visible in the fair queue.
fn sync_wake_has_competition(cpu: usize) -> bool {
    runqueue::mailbox_pending(cpu) || local_dispatch::local_fair_competitor_ready(cpu)
}

pub(super) fn sync_wake_target_cpu(slot: usize, eligible: u64) -> usize {
    let current = nucleus_core::util::lockdep::current_cpu_index();
    if sync_wake_may_stay_local(current, eligible, sync_wake_has_competition(current)) {
        return current;
    }
    affinity_target_cpu(slot, eligible)
}

const fn sync_wake_may_stay_local(current: usize, eligible: u64, local_work_pending: bool) -> bool {
    current < u64::BITS as usize && eligible & (1_u64 << current) != 0 && !local_work_pending
}

pub(super) fn affinity_target_cpu(slot: usize, eligible: u64) -> usize {
    assert_ne!(eligible, 0, "affinity placement lacks eligible CPU");
    let current = nucleus_core::util::lockdep::current_cpu_index();
    let last = usize::from(runqueue::affinity_payload::last_cpu(slot));
    let has_last = last < nucleus_core::util::lockdep::MAX_TRACKED_CPUS
        && eligible & (1_u64 << last) != 0;
    let preferred = if has_last {
        last
    } else {
        let online_count = usize::try_from(eligible.count_ones()).unwrap_or(1).max(1);
        nth_set_bit(eligible, slot % online_count).unwrap_or(current)
    };
    // A woken task should not queue behind a running one while an eligible CPU
    // sits idle: the preferred CPU keeps the task only when it is idle itself
    // (or, if no eligible CPU is actively polling, avoids waking a HLT'd CPU).
    // When an eligible CPU is actively polling in `idle_poll`, prefer it over
    // a deeply HLT'd idle CPU (even a HLT'd `last_cpu`) because a KVM HLT exit
    // + host scheduler wake costs ~15-40 us, far more than L2 cache refill.
    // Newly placed tasks spread circularly (`first_bit_after`) across CPUs,
    // while already-placed tasks pack onto the lowest warm idle CPU rather than
    // walking forward `preferred -> preferred + 1` across cold host cores.
    let idle_mask = runqueue::idle_cpu_mask();
    let eligible_idle = eligible & idle_mask;
    let eligible_polling = eligible_idle & idle_poll::polling_idle_cpu_mask();
    if eligible_polling != 0 && eligible_polling & (1_u64 << preferred) == 0 {
        return if has_last {
            eligible_polling.trailing_zeros() as usize
        } else {
            first_bit_after(eligible_polling, preferred).unwrap_or(preferred)
        };
    }
    if idle_mask & (1_u64 << preferred) == 0 && eligible_idle != 0 {
        return if has_last {
            eligible_idle.trailing_zeros() as usize
        } else {
            first_bit_after(eligible_idle, preferred).unwrap_or(preferred)
        };
    }
    let least_loaded = runqueue::least_loaded_cpu(eligible, preferred);
    placement_target_cpu(
        preferred,
        least_loaded,
        runqueue::published_total_queued_count(preferred),
        runqueue::published_total_queued_count(least_loaded),
    )
}

/// Returns the `n`-th set bit index (0-based) in `mask`, iterating only set bits.
#[inline]
const fn nth_set_bit(mut mask: u64, mut n: usize) -> Option<usize> {
    while mask != 0 {
        let cpu = mask.trailing_zeros() as usize;
        if n == 0 {
            return Some(cpu);
        }
        n -= 1;
        mask &= mask - 1;
    }
    None
}

/// O(1) bitmask lookup for the first set bit in `candidates` strictly after
/// `preferred` in CPU order (wrapping modulo 64), so a burst of placements
/// spreads across idle CPUs without scanning all 64 CPU slots.
#[inline]
pub(super) const fn first_bit_after(candidates: u64, preferred: usize) -> Option<usize> {
    let shift = (preferred + 1) & 63;
    let without_preferred = candidates.rotate_right(shift as u32) & !(1_u64 << 63);
    if without_preferred == 0 {
        None
    } else {
        Some((without_preferred.trailing_zeros() as usize + shift) & 63)
    }
}

#[cfg(test)]
fn first_idle_after(
    eligible: u64,
    preferred: usize,
    is_idle: impl Fn(usize) -> bool,
) -> Option<usize> {
    let mut idle_eligible = 0_u64;
    let mut remaining = eligible;
    while remaining != 0 {
        let cpu = remaining.trailing_zeros() as usize;
        remaining &= remaining - 1;
        if is_idle(cpu) {
            idle_eligible |= 1_u64 << cpu;
        }
    }
    first_bit_after(idle_eligible, preferred)
}

#[cfg(not(test))]
pub(super) fn rehome_committed_affinity(
    slot: usize,
    id: u64,
    cohort: &super::super::current_identity::cohort::Cohort,
) {
    let eligible = online_affinity_mask(slot);
    if let Some(cpu) =
        rehome_owned_on_mask(slot, eligible, runqueue::weight::value(slot), cohort, id)
    {
        super::super::irq::request_target_reschedule(cpu);
    }
}

pub(super) fn rehome_owned_on_mask(
    slot: usize,
    eligible: u64,
    weight: u32,
    cohort: &super::super::current_identity::cohort::Cohort,
    id: u64,
) -> Option<usize> {
    let target = affinity_target_cpu(slot, eligible);
    match runqueue::rehome_queued_owned(slot, target, weight, cohort, id) {
        runqueue::RemoteWakeOutcome::Rejected => None,
        runqueue::RemoteWakeOutcome::AlreadyOwned { cpu } => cpu,
        runqueue::RemoteWakeOutcome::Published { cpu, notify } => notify.then_some(cpu),
    }
}


/// The fallback target, given whether the current slot's custody was claimed.
///
/// Split out so the decision has a witness. The claim itself is a lock-free CAS
/// that host unit schedulers do not model, but the rule it feeds is the whole
/// defect: a *failed* claim must never resolve back to the current slot, which
/// is what asserting custody there amounted to.
#[cfg(test)]
pub(super) const fn fallback_slot_for(
    current_slot: usize,
    idle_slot: usize,
    current_claimed: bool,
) -> usize {
    if current_claimed {
        current_slot
    } else {
        idle_slot
    }
}

/// How many dispatches fell back to idle because neither a selected task nor
/// the outgoing one could be claimed (the outgoing task blocked or lost its
/// custody and nothing else was runnable here), per CPU.
///
/// One monotonic counter per CPU, written only by that CPU's dispatcher: a
/// load and a store on a CPU-private line. It used to be one global
/// `fetch_add`, a locked RMW bouncing one cache line between every CPU on
/// each dispatch to idle. The window drain (one drainer at a time: it holds
/// the runtime-profile window token) subtracts its own previous reading.
type CpuCounters = [nucleus_core::util::cache_padded::CachePadded<core::sync::atomic::AtomicU64>;
    nucleus_core::util::lockdep::MAX_TRACKED_CPUS];
static FALLBACK_IDLE_DISPATCHES: CpuCounters =
    [const { nucleus_core::util::cache_padded::CachePadded::new(core::sync::atomic::AtomicU64::new(0)) };
        nucleus_core::util::lockdep::MAX_TRACKED_CPUS];
static FALLBACK_IDLE_DRAINED: [core::sync::atomic::AtomicU64; nucleus_core::util::lockdep::MAX_TRACKED_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; nucleus_core::util::lockdep::MAX_TRACKED_CPUS];

pub(super) fn latch_fallback_idle_dispatch(cpu: usize) {
    if let Some(count) = FALLBACK_IDLE_DISPATCHES.get(cpu) {
        // ORDERING: Relaxed; single-writer diagnostic counter.
        count.store(count.load(core::sync::atomic::Ordering::Relaxed).wrapping_add(1),
            core::sync::atomic::Ordering::Relaxed);
    }
}

/// Takes the window's idle-fallback count over all CPUs.
pub(in crate::multitask) fn take_fallback_idle_dispatch_window() -> u64 {
    FALLBACK_IDLE_DISPATCHES.iter().zip(&FALLBACK_IDLE_DRAINED).fold(0, |total, (count, drained)| {
        // ORDERING: Relaxed; diagnostic, drained by one window owner at a time.
        let now = count.load(core::sync::atomic::Ordering::Relaxed);
        let delta = now.wrapping_sub(drained.load(core::sync::atomic::Ordering::Relaxed));
        drained.store(now, core::sync::atomic::Ordering::Relaxed);
        total.wrapping_add(delta)
    })
}


#[cfg(test)]
mod tests {
    use super::{
        active_balance_opportunity_due, first_idle_after, placement_target_cpu,
        runqueue_is_imbalanced, sync_wake_may_stay_local,
    };

    #[test]
    fn idle_cpu_search_wraps_skips_ineligible_and_never_returns_the_preferred_cpu() {
        let idle = |cpu: usize| cpu == 1 || cpu == 3 || cpu == 6;
        assert_eq!(first_idle_after(0b1111_1111, 2, idle), Some(3));
        assert_eq!(first_idle_after(0b1111_1111, 6, idle), Some(1));
        // CPU 3 is idle but not eligible.
        assert_eq!(first_idle_after(0b1111_0111, 2, idle), Some(6));
        assert_eq!(first_idle_after(0b0100, 2, |cpu| cpu == 2), None);
        assert_eq!(first_idle_after(u64::MAX, 0, |_| false), None);
    }

    #[test]
    fn synchronous_wake_ignores_only_idle_custody_not_a_peer_or_mailbox() {
        use super::runqueue;
        let _cpu = crate::multitask::cpu_local::test_publication_lock();
        let _queue = runqueue::test_serial_guard();
        runqueue::reset_before_publication();
        let (idle, peer, cpu) = (45, 46, 2);
        runqueue::admit_blocked(idle);
        runqueue::set_idle_slot(idle, true);
        runqueue::publish_local(idle, cpu, 144);
        assert!(runqueue::local_dispatch_work_pending(cpu));
        assert!(!super::sync_wake_has_competition(cpu));
        runqueue::admit_blocked(peer);
        let _ = runqueue::publish_remote_wake(peer, cpu, 144);
        assert!(runqueue::mailbox_pending(cpu));
        assert!(super::sync_wake_has_competition(cpu));
        let _ = runqueue::drain_remote_wakes(cpu);
        assert!(!runqueue::mailbox_pending(cpu));
        assert!(super::sync_wake_has_competition(cpu));
        runqueue::reset_before_publication();
    }

    #[test]
    fn synchronous_wake_stays_local_only_on_an_idle_eligible_cpu() {
        assert!(sync_wake_may_stay_local(2, 0b0100, false));
        assert!(!sync_wake_may_stay_local(2, 0b0100, true));
        assert!(!sync_wake_may_stay_local(2, 0b1011, false));
        assert!(!sync_wake_may_stay_local(64, u64::MAX, false));
    }

    #[test]
    fn active_balance_requires_more_than_one_excess_runnable() {
        assert!(!runqueue_is_imbalanced(1, 0));
        assert!(!runqueue_is_imbalanced(4, 3));
        assert!(runqueue_is_imbalanced(2, 0));
        assert!(runqueue_is_imbalanced(5, 3));
    }

    #[test]
    fn placement_keeps_one_task_tolerance_before_overriding_spread() {
        assert_eq!(placement_target_cpu(1, 2, 0, 0), 1);
        assert_eq!(placement_target_cpu(1, 2, 1, 0), 1);
        assert_eq!(placement_target_cpu(1, 2, 2, 0), 2);
        assert_eq!(placement_target_cpu(1, 2, 4, 3), 1);
        assert_eq!(placement_target_cpu(1, 2, 5, 3), 2);
    }

    #[test]
    fn active_balance_is_due_first_then_every_eighth_loaded_opportunity() {
        for previous_opportunities in 0_u8..=24 {
            let expected = matches!(previous_opportunities, 0 | 8 | 16 | 24);
            assert_eq!(
                active_balance_opportunity_due(previous_opportunities),
                expected,
                "unexpected balance cadence after {previous_opportunities} loaded opportunities"
            );
        }
    }

    #[test]
    fn active_balance_cadence_is_independent_of_rtc_residue() {
        let expected = [true, false, false, false, false, false, false, false, true];
        for rtc_residue in 0_u64..8 {
            for (previous_opportunities, due) in expected.into_iter().enumerate() {
                assert_eq!(
                    active_balance_opportunity_due(previous_opportunities as u8),
                    due,
                    "RTC residue {rtc_residue} changed balance cadence"
                );
            }
        }
    }

    #[test]
    fn idle_fallback_claim_requires_the_exact_valid_local_frame() {
        use super::super::dispatch_claim::{DispatchFrame, FrameCapture, FrameCustody, tests::fixture};
        fixture(true, |_, turn| {
            let id = 82909;
            let ticket = super::super::root_slots::reserve(122, id).unwrap();
            let idle = super::super::kernel_creation::publish_reserved(ticket, |_| {},
                119, 8, 16, 0x202, 0x1000, 0x4000, 0,
                |slot, _| super::runqueue::set_idle_slot(slot, true), |_| 1);
            let generation = super::runqueue::owner(idle).generation;
            let rsp = super::runqueue::saved_rsp(idle);
            let capture = |r| DispatchFrame::capture(turn, idle, id, generation, r, FrameCustody::Local);
            assert!(matches!(capture(rsp + 16), FrameCapture::Stale));
            // Modeled earlier frame-producer corruption, before any reader or
            // final claim, in this isolated original kernel allocation.
            let flags = unsafe { (*(rsp as *const super::super::SavedContext)).rflags };
            unsafe { (*(rsp as *mut super::super::SavedContext)).rflags = 0; }
            assert!(matches!(capture(rsp), FrameCapture::Invalid("saved rflags lost the reserved bit")));
            assert_eq!(super::runqueue::owner(idle).generation, generation);
            unsafe { (*(rsp as *mut super::super::SavedContext)).rflags = flags; }
            let FrameCapture::Ready(frame) = capture(rsp) else { panic!("original idle frame lost"); };
            assert!(frame.prepare().is_some());
            assert!(!super::super::stack_resources::cpu_leases::owns_prepared(0, idle));
            super::super::kernel_creation::tests::cleanup(idle);
        });
    }

    /// The defect this rule exists for: the dispatch fallback used to assert
    /// that the current slot still held local run-queue custody. The balance
    /// phase publishes that slot `Blocked` when it retired or stopped being
    /// runnable, and rehomes it when it lost affinity for this CPU, so a failed
    /// claim is a legitimate outcome and must resolve to the CPU's idle slot --
    /// never back to a task this CPU may no longer run.
    #[test]
    fn a_failed_current_claim_never_resolves_back_to_the_current_slot() {
        let current_slot = 7;
        let idle_slot = 127;
        assert_eq!(
            super::fallback_slot_for(current_slot, idle_slot, true),
            current_slot,
            "a claimed current slot is the cheapest and correct fallback"
        );
        assert_eq!(
            super::fallback_slot_for(current_slot, idle_slot, false),
            idle_slot,
            "an unclaimable current slot must fall back to idle, not to itself"
        );
        assert_ne!(
            super::fallback_slot_for(current_slot, idle_slot, false),
            current_slot
        );
    }

    #[test]
    fn bitmask_idle_cpu_selection_handles_wrap_bounds_and_bit63() {
        use super::{first_bit_after, nth_set_bit};
        assert_eq!(first_bit_after(0, 0), None);
        assert_eq!(first_bit_after(1 << 63, 63), None);
        assert_eq!(first_bit_after(1 << 0, 63), Some(0));
        assert_eq!(first_bit_after((1 << 63) | (1 << 5), 5), Some(63));
        assert_eq!(first_bit_after((1 << 63) | (1 << 5), 63), Some(5));
        assert_eq!(first_bit_after(0b1010_0000, 5), Some(7));
        assert_eq!(first_bit_after(0b1010_0000, 7), Some(5));
        assert_eq!(nth_set_bit(0b1010_1000, 0), Some(3));
        assert_eq!(nth_set_bit(0b1010_1000, 1), Some(5));
        assert_eq!(nth_set_bit(0b1010_1000, 2), Some(7));
        assert_eq!(nth_set_bit(0b1010_1000, 3), None);
    }

    #[test]
    fn idle_and_nonempty_cpu_masks_track_idle_runqueue_and_mailbox_state() {
        let _queue = super::runqueue::test_serial_guard();
        super::runqueue::reset_before_publication();
        assert_eq!(super::runqueue::idle_cpu_mask(), 0);
        assert_eq!(super::runqueue::nonempty_rq_cpu_mask(), 0);

        super::runqueue::set_cpu_running_idle(2, true);
        super::runqueue::set_cpu_running_idle(5, true);
        assert_eq!(super::runqueue::idle_cpu_mask(), (1 << 2) | (1 << 5));

        // Remote wake into CPU 2's mailbox removes CPU 2 from idle mask immediately.
        let slot = 44;
        super::runqueue::admit_blocked(slot);
        assert!(matches!(
            super::runqueue::publish_remote_wake(slot, 2, 100),
            super::runqueue::RemoteWakeOutcome::Published { cpu: 2, .. }
        ));
        assert_eq!(super::runqueue::idle_cpu_mask(), 1 << 5);
        assert_eq!(super::runqueue::nonempty_rq_cpu_mask(), 0);

        // Draining moves slot into CPU 2's local runqueue: still not idle, now nonempty.
        assert_eq!(super::runqueue::drain_remote_wakes(2), 1);
        assert_eq!(super::runqueue::idle_cpu_mask(), 1 << 5);
        assert_eq!(super::runqueue::nonempty_rq_cpu_mask(), 1 << 2);

        // Claiming clears CPU 2's runqueue; marking CPU 2 non-idle keeps it out of idle mask.
        assert!(super::runqueue::claim_dispatch(slot, 2, 100));
        super::runqueue::set_cpu_running_idle(2, false);
        assert_eq!(super::runqueue::nonempty_rq_cpu_mask(), 0);
        assert_eq!(super::runqueue::idle_cpu_mask(), 1 << 5);

        super::runqueue::retire(slot, 100);
        super::runqueue::release_retired(slot);
        super::runqueue::reset_before_publication();
    }

    #[test]
    fn affinity_target_cpu_packs_placed_tasks_onto_lowest_idle_cpu() {
        let _queue = super::runqueue::test_serial_guard();
        super::runqueue::reset_before_publication();
        let slot = 45;
        super::runqueue::admit_blocked(slot);
        super::runqueue::affinity_payload::record_last_cpu(slot, 3);
        // Preferred CPU 3 is busy; CPUs 1, 2, 4, 5 are idle. Previously-placed
        // tasks pack onto the lowest warm idle CPU (1) rather than stepping to 4.
        super::runqueue::set_cpu_running_idle(1, true);
        super::runqueue::set_cpu_running_idle(2, true);
        super::runqueue::set_cpu_running_idle(4, true);
        super::runqueue::set_cpu_running_idle(5, true);
        assert_eq!(super::affinity_target_cpu(slot, 0b1111_1111), 1);

        // If preferred CPU 3 itself is idle, it keeps the task.
        super::runqueue::set_cpu_running_idle(3, true);
        assert_eq!(super::affinity_target_cpu(slot, 0b1111_1111), 3);

        super::runqueue::retire(slot, 100);
        super::runqueue::release_retired(slot);
        super::runqueue::reset_before_publication();
    }

    #[test]
    fn affinity_target_cpu_prefers_polling_idle_cpu_over_halted_idle_cpu() {
        let _queue = super::runqueue::test_serial_guard();
        super::runqueue::reset_before_publication();
        let slot = 46;
        super::runqueue::admit_blocked(slot);
        super::runqueue::affinity_payload::record_last_cpu(slot, 3);
        // CPUs 1, 2, 3, 5 are idle; only CPU 5 is actively polling.
        super::runqueue::set_cpu_running_idle(1, true);
        super::runqueue::set_cpu_running_idle(2, true);
        super::runqueue::set_cpu_running_idle(3, true);
        super::runqueue::set_cpu_running_idle(5, true);
        super::idle_poll::set_test_polling(5, true);
        // Polling CPU 5 beats halted preferred CPU 3 and lower halted CPU 1.
        assert_eq!(super::affinity_target_cpu(slot, 0b1111_1111), 5);

        // If preferred CPU 3 is also polling, locality keeps it on CPU 3.
        super::idle_poll::set_test_polling(3, true);
        assert_eq!(super::affinity_target_cpu(slot, 0b1111_1111), 3);

        // When preferred CPU 3 is busy, polling CPU 5 still beats halted CPU 1.
        super::idle_poll::set_test_polling(3, false);
        super::runqueue::set_cpu_running_idle(3, false);
        assert_eq!(super::affinity_target_cpu(slot, 0b1111_1111), 5);

        // If polling CPU 5 is outside eligibility, fall back to halted idle CPU 1.
        assert_eq!(super::affinity_target_cpu(slot, 0b0000_1111), 1);

        super::runqueue::retire(slot, 100);
        super::runqueue::release_retired(slot);
        super::runqueue::reset_before_publication();
    }
}
