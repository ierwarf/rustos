//! Deferred target-reschedule notification mask.
//!
//! Owner: `irq.rs` (which CPU to notify and when a safe point exists).
//! Boundary: core-only so Loom and Shuttle run this production file
//! (`formal/ring-proofs.d/ps_irq_deferred_ipi.tsv`); the pending mask stays a
//! static of `irq.rs`.
//! Protocol: a publisher makes the target's durable request bit (and any mailbox
//! payload) visible, then `defer`s one bit with Release while a raw scheduler
//! owner holds preemption off. A flusher claims every bit with one AcqRel swap
//! and sends the IPI for each target whose request is still pending, so the
//! request is either consumed by its CPU or notified exactly once per claim.

use core::sync::atomic::{AtomicU64, Ordering};

pub(super) const fn remote_notification_required(target: usize, current: usize) -> bool {
    target != current
}

/// Transfers notification custody for `target` to the next scheduler unlock
/// safe point. The request bit and mailbox payload were published before this.
pub(super) fn defer(pending: &AtomicU64, target: usize) {
    // ORDERING: Release transfers notification custody to the scheduler
    // unlock safe point. The target request bit and mailbox payload were
    // both published before this bit becomes visible.
    pending.fetch_or(1_u64 << target, Ordering::Release);
}

/// Emits the exact target notification edges after the scheduler raw lock has
/// actually been released. Multiple flushers are safe: each target bit
/// coalesces IPIs and a racing publication remains for the next safe point.
pub(super) fn flush(
    pending: &AtomicU64,
    scheduler_ready: bool,
    current_cpu: usize,
    mut online_generation: impl FnMut(usize) -> Option<u64>,
    mut pending_sequence: impl FnMut(usize) -> Option<u64>,
    mut send: impl FnMut(usize, u64, u64),
) {
    if !scheduler_ready {
        return;
    }
    // ORDERING: Acquire observes prior notification publication. A racing
    // publisher retains its bit for its own unlock safe point. The common
    // empty path must not issue a locked exchange on the global cache line.
    if pending.load(Ordering::Acquire) == 0 {
        return;
    }
    // ORDERING: AcqRel claims every target whose mailbox/request became
    // durable while a raw scheduler owner disabled preemption. New target bits
    // racing this swap remain for the next safe point.
    let targeted = pending.swap(0, Ordering::AcqRel);
    let mut remaining = targeted;
    while remaining != 0 {
        let target = remaining.trailing_zeros() as usize;
        remaining &= remaining - 1;
        if !remote_notification_required(target, current_cpu) {
            // The durable local request is enough. xAPIC fixed self-IPIs are
            // forbidden and the return path is already a safe point.
            continue;
        }
        let generation = online_generation(target)
            .unwrap_or_else(|| panic!("scheduler deferred target is not Online: {target}"));
        if let Some(sequence) = pending_sequence(target) {
            send(target, generation, sequence);
        }
    }
}
