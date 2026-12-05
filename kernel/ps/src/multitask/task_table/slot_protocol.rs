//! Lock-free protocols of the task table, core-only so that loom and shuttle run
//! the production code (`formal/ring-proofs.d/lf_a.tsv`).
//!
//! - `SlotFreelist`: ABA-tagged Treiber stack of reclaimed dynamic slot indices.
//! - `publish_once`: single-winner publication of a chunk or task pointer into an
//!   empty cell, with the bound that scanners read.
//!
//! Owner: `task_table.rs` (allocation, `Task` contents, slot growth notification).
//! Boundary: no kernel types; the caller supplies each node's link word and the
//! boxed candidate.

use alloc::boxed::Box;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Link value that ends the free list and marks an empty head.
const NO_LINK: u32 = u32::MAX;

/// Lock-free LIFO of free slot indices. The head packs `(tag << 32) | slot`; every
/// successful push or pop advances the tag, so a head read before an intervening
/// pop and push of the same slot cannot match again (ABA).
pub(super) struct SlotFreelist {
    head: AtomicU64,
}

impl SlotFreelist {
    pub(super) const fn new() -> Self {
        Self {
            head: AtomicU64::new(NO_LINK as u64),
        }
    }

    /// True when `pop` could return a slot.
    pub(super) fn has_free(&self) -> bool {
        // ORDERING: Acquire pairs with the AcqRel head updates in `pop` and `push`.
        (self.head.load(Ordering::Acquire) as u32) != NO_LINK
    }

    /// Pops the most recently pushed slot. `link(slot)` is that slot's `next` word.
    pub(super) fn pop<'a>(&self, link: impl Fn(u32) -> &'a AtomicU32) -> Option<u32> {
        loop {
            // ORDERING: Acquire pairs with the AcqRel push that published this head.
            let packed = self.head.load(Ordering::Acquire);
            let slot = packed as u32;
            if slot == NO_LINK {
                return None;
            }
            let tag = (packed >> 32) as u32;
            // ORDERING: Acquire observes the `next` word stored before `slot` was pushed.
            let next = link(slot).load(Ordering::Acquire);
            let popped = (u64::from(tag.wrapping_add(1)) << 32) | u64::from(next);
            // ORDERING: AcqRel pops the node; the advanced tag makes a stale head fail
            // even when `slot` was popped and pushed again since it was read.
            if self
                .head
                .compare_exchange_weak(packed, popped, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // ORDERING: Release clears the link after the exclusive pop, before the
                // slot leaves the list.
                link(slot).store(NO_LINK, Ordering::Release);
                return Some(slot);
            }
        }
    }

    /// Pushes `slot`, whose `next` word is `link`. The caller owns `slot` until this
    /// returns.
    pub(super) fn push(&self, slot: u32, link: &AtomicU32) {
        loop {
            // ORDERING: Acquire reads the head and tag the new link is written against.
            let packed = self.head.load(Ordering::Acquire);
            let head = packed as u32;
            let tag = (packed >> 32) as u32;
            // ORDERING: Release publishes the link before the CAS exposes `slot`.
            link.store(head, Ordering::Release);
            let pushed = (u64::from(tag.wrapping_add(1)) << 32) | u64::from(slot);
            // ORDERING: AcqRel publishes the releaser's prior stores to the next pop.
            if self
                .head
                .compare_exchange_weak(packed, pushed, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }
}

/// Ensures an allocation is published, freeing a candidate that loses the race.
/// The returned pointer remains valid only as long as the caller retains the winner.
pub(super) fn ensure_published<T>(
    cell: &AtomicPtr<T>,
    bound: &AtomicUsize,
    index: usize,
    allocate: impl FnOnce() -> Option<Box<T>>,
) -> Option<(*mut T, bool)> {
    let existing = cell.load(Ordering::Acquire);
    if !existing.is_null() {
        return Some((existing, false));
    }
    let candidate = Box::into_raw(allocate()?);
    match publish_once(cell, bound, index, candidate) {
        Ok(published) => Some((published, true)),
        Err(winner) => {
            // SAFETY: the candidate was never published and has no readers.
            drop(unsafe { Box::from_raw(candidate) });
            Some((winner, false))
        }
    }
}

/// Publishes `candidate` into the empty `cell` of chunk or task `index`. The single
/// winner gets `Ok(candidate)`; a loser gets `Err(winner)` and still owns
/// `candidate`. Scanners read `bound` and then the cells, so `bound` covers `index`
/// before the pointer can be seen: a scan that observes the pointer never misses it.
/// A bound raised without a published pointer is harmless, since scanners skip null
/// cells.
pub(super) fn publish_once<T>(
    cell: &AtomicPtr<T>,
    bound: &AtomicUsize,
    index: usize,
    candidate: *mut T,
) -> Result<*mut T, *mut T> {
    // ORDERING: AcqRel raises the bound before the pointer is published, so an
    // Acquire load that observes the pointer also observes a bound covering `index`.
    bound.fetch_max(index + 1, Ordering::AcqRel);
    // ORDERING: AcqRel publishes the initialized object before the pointer is readable.
    cell.compare_exchange(
        ptr::null_mut(),
        candidate,
        Ordering::AcqRel,
        Ordering::Acquire,
    )
    .map(|_| candidate)
}
