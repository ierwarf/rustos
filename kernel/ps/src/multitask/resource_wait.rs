//! Event-driven waits for transient kernel resources (slots, jobs, frames, VMAs, sibling exit).
//!
//! - **Owner:** `kernel-ps` owns the waiter table; resource producers retain
//!   ownership of the underlying state and call `notify_resource` strictly
//!   outside raw spin locks and hardware interrupt context.
//! - **Boundary:** Bitmask constants are re-exported from
//!   `kernel_hal::api::RES_*` (single source of truth).
//!   Notifications are wake hints only; waiters always re-evaluate their
//!   authoritative `predicate`.
//! - **Lifecycle:** fast-path `predicate()` -> snapshot epochs -> `kick_fn()`
//!   -> arm scheduler block -> register waiter (SeqCst fence) -> arm monotonic
//!   timer deadline -> post-arm epoch/deadline/predicate recheck -> commit block
//!   and yield -> disarm timer and unregister waiter -> loop.
//! - **Concurrency:** When `held_spin_lock_depth() != 0` or
//!   `irq_context_depth() != 0`, `notify_resource` advances epochs lock-freely
//!   and skips direct `wake_task` so it can never deadlock or trip lockdep.
//! - **Failure:** A full 64-slot waiter table falls back to a bounded 1 ms
//!   `rtc::sleep_nanos_unless_with_post_arm` retry until `deadline_ns`.
//! - **Forbidden:** Calling `wait_for_resource` with raw locks held, allocating
//!   inside the waiter table, or trusting a wake without rechecking `predicate`.
use x86_64::instructions::interrupts;

use super::resource_wait_table::ResourceWaiters;

pub use kernel_hal::api::{
    RES_COW_MAPPINGS, RES_FRAMES, RES_JOB_PROCESS, RES_PROCESS_SLOT, RES_SIBLING_EXIT,
    RES_TASK_SLOT, RES_VFS_CURSOR, RES_VMA_STABLE,
};

const CAPACITY: usize = 64;
const KIND_COUNT: usize = 8;

static WAITERS: ResourceWaiters<CAPACITY, KIND_COUNT> = ResourceWaiters::new();

/// Snapshot of monotonic resource-return epochs used for edge-triggered waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceEpochSnapshot([u64; KIND_COUNT]);

/// Captures the current resource-return epochs before attempting a fallible
/// operation whose retry should wait via [`wait_for_resource_change`].
pub fn snapshot_resource_epochs() -> ResourceEpochSnapshot {
    ResourceEpochSnapshot(WAITERS.snapshot_epochs())
}

/// Advances the monotonic epoch for every resource bit in `mask` and, when
/// called outside raw spin locks and hardware IRQ context, wakes all parked
/// waiters matching `mask`.
pub fn notify_resource(mask: u64) {
    if mask == 0 {
        return;
    }
    if nucleus_core::util::lockdep::held_spin_lock_depth() != 0
        || nucleus_core::util::lockdep::irq_context_depth() != 0
    {
        WAITERS.advance_epochs(mask);
        return;
    }
    WAITERS.notify(mask, |task_id| {
        let _ = super::wake_task(task_id);
    });
}

/// Blocks until any epoch bit in `mask` advances past `since` or absolute
/// monotonic `deadline_ns` is reached. Returns `true` when an epoch changed.
///
/// Always capture `since` via [`snapshot_resource_epochs`] **before** checking
/// the failing condition so a release racing between failure and entry returns
/// immediately without sleeping.
pub fn wait_for_resource_change(
    mask: u64,
    since: &ResourceEpochSnapshot,
    deadline_ns: u64,
) -> bool {
    if mask == 0 {
        return false;
    }
    if WAITERS.epochs_changed(mask, &since.0) {
        return true;
    }
    let deadline = crate::arch::rtc::Deadline::at_monotonic_nanos(deadline_ns);
    if deadline_ns == 0 || crate::arch::clock::monotonic_nanos() >= deadline_ns || deadline.reached()
    {
        return WAITERS.epochs_changed(mask, &since.0);
    }
    loop {
        if WAITERS.epochs_changed(mask, &since.0) {
            return true;
        }
        if crate::arch::clock::monotonic_nanos() >= deadline_ns || deadline.reached() {
            return WAITERS.epochs_changed(mask, &since.0);
        }
        if !super::scheduler_initialized() || !interrupts::are_enabled() {
            super::yield_now();
            core::hint::spin_loop();
            continue;
        }
        let Some(task_id) = super::current_task_id() else {
            super::yield_now();
            core::hint::spin_loop();
            continue;
        };
        if !super::arm_block_current_task() {
            super::yield_now();
            continue;
        }
        if !WAITERS.register(mask, task_id) {
            let _ = super::cancel_block_current_task();
            let remaining = deadline_ns.saturating_sub(crate::arch::clock::monotonic_nanos());
            let nap_ns = remaining.clamp(1, 5_000_000);
            crate::arch::rtc::sleep_nanos_unless_with_post_arm(
                nap_ns,
                || WAITERS.epochs_changed(mask, &since.0),
                || WAITERS.epochs_changed(mask, &since.0),
            );
            continue;
        }
        if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline) {
            WAITERS.unregister(task_id);
            let _ = super::cancel_block_current_task();
            super::yield_now();
            continue;
        }
        // Post-arm recheck after register's SeqCst fence closes lost wakes.
        if deadline.reached() || WAITERS.epochs_changed(mask, &since.0) {
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            WAITERS.unregister(task_id);
            let _ = super::cancel_block_current_task();
            return WAITERS.epochs_changed(mask, &since.0);
        }
        match super::commit_block_current_task_and_yield() {
            Some(_) => {
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                WAITERS.unregister(task_id);
            }
            None => {
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                WAITERS.unregister(task_id);
                let _ = super::cancel_block_current_task();
            }
        }
    }
}

/// Waits until `predicate()` returns `Some(T)` or absolute monotonic
/// `deadline_ns` (same base as `crate::arch::clock::monotonic_nanos()` /
/// `crate::arch::rtc::Deadline::after_nanos(...).as_nanos()`) is reached.
///
/// `kick_fn` is called exactly once after the first `None` observation and
/// epoch snapshot so housekeeping/reclaim work starts before the caller sleeps.
/// `predicate` must be non-blocking and must not arm another scheduler block.
pub fn wait_for_resource<T>(
    mask: u64,
    deadline_ns: u64,
    kick_fn: impl FnOnce(),
    mut predicate: impl FnMut() -> Option<T>,
) -> Option<T> {
    if let Some(value) = predicate() {
        return Some(value);
    }
    let deadline = crate::arch::rtc::Deadline::at_monotonic_nanos(deadline_ns);
    if deadline_ns == 0 || crate::arch::clock::monotonic_nanos() >= deadline_ns || deadline.reached()
    {
        return predicate();
    }
    let mut epoch = WAITERS.snapshot_epochs();
    kick_fn();
    loop {
        if let Some(value) = predicate() {
            return Some(value);
        }
        if crate::arch::clock::monotonic_nanos() >= deadline_ns || deadline.reached() {
            return predicate();
        }
        if !super::scheduler_initialized() || !interrupts::are_enabled() {
            super::yield_now();
            core::hint::spin_loop();
            epoch = WAITERS.snapshot_epochs();
            continue;
        }
        let Some(task_id) = super::current_task_id() else {
            super::yield_now();
            core::hint::spin_loop();
            epoch = WAITERS.snapshot_epochs();
            continue;
        };
        if WAITERS.epochs_changed(mask, &epoch) {
            epoch = WAITERS.snapshot_epochs();
            continue;
        }
        if !super::arm_block_current_task() {
            super::yield_now();
            epoch = WAITERS.snapshot_epochs();
            continue;
        }
        if !WAITERS.register(mask, task_id) {
            let _ = super::cancel_block_current_task();
            let remaining = deadline_ns.saturating_sub(crate::arch::clock::monotonic_nanos());
            let nap_ns = remaining.clamp(1, 1_000_000);
            crate::arch::rtc::sleep_nanos_unless_with_post_arm(
                nap_ns,
                || WAITERS.epochs_changed(mask, &epoch),
                || WAITERS.epochs_changed(mask, &epoch),
            );
            epoch = WAITERS.snapshot_epochs();
            continue;
        }
        if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline) {
            WAITERS.unregister(task_id);
            let _ = super::cancel_block_current_task();
            super::yield_now();
            epoch = WAITERS.snapshot_epochs();
            continue;
        }
        // Post-arm recheck after register's SeqCst fence and timer arm closes
        // every lost-wakeup window against concurrent `notify_resource` and
        // clockevent edges.
        if deadline.reached() || WAITERS.epochs_changed(mask, &epoch) {
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            WAITERS.unregister(task_id);
            let _ = super::cancel_block_current_task();
            epoch = WAITERS.snapshot_epochs();
            continue;
        }
        if let Some(value) = predicate() {
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            WAITERS.unregister(task_id);
            let _ = super::cancel_block_current_task();
            return Some(value);
        }
        match super::commit_block_current_task_and_yield() {
            Some(_) => {
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                WAITERS.unregister(task_id);
            }
            None => {
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                WAITERS.unregister(task_id);
                let _ = super::cancel_block_current_task();
            }
        }
        epoch = WAITERS.snapshot_epochs();
    }
}
