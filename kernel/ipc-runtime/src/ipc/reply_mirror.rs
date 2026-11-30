//! Lock-free advisory mirror of reply-slot publication state.
//!
//! - **Owner:** `reply_publication` owns the one instance; the mirror holds no
//!   authority. `REPLIES` stays the authority on handle validity and message id.
//! - **Lifecycle:** `insert` clears the ready word, then publishes the owner
//!   handle, then the message id (all `Release`) before the request becomes
//!   visible to any receiver. `note_published` marks the reply terminal;
//!   `clear` withdraws ownership and also marks it terminal.
//! - **Concurrency:** readers load message id, owner, ready in that order
//!   (`Acquire`). A reader that observes a later generation's message id also
//!   observes that generation's cleared ready word, because both stores precede
//!   the message-id `Release`. A stale handle may still read a mix of two
//!   generations; every consumer revalidates handle and message id under the
//!   slab lock, so a mix only changes lock order, never an outcome.
//! - **Failure:** a handle whose slot index is out of range never reaches this
//!   type (the caller decodes the index first).
//! - **Forbidden:** deciding validity from the mirror alone; widening the
//!   orderings below without a loom/shuttle proof.
//! - **Evidence:** `formal/ring-proofs.d/ipc.tsv` (`ipc-reply-mirror-*`).

use core::sync::atomic::{AtomicU64, Ordering};

pub(super) struct ReplyMirror<const N: usize> {
    /// Message id the slot's current reply answers; 0 for a fast-call reply.
    message_ids: [AtomicU64; N],
    /// Exact handle of the slot's live reply, 0 once withdrawn.
    owner_handles: [AtomicU64; N],
    /// Handle of the reply once it reached a terminal state, 0 while pending.
    ready_handles: [AtomicU64; N],
}

impl<const N: usize> ReplyMirror<N> {
    pub const fn new() -> Self {
        Self {
            message_ids: [const { AtomicU64::new(0) }; N],
            owner_handles: [const { AtomicU64::new(0) }; N],
            ready_handles: [const { AtomicU64::new(0) }; N],
        }
    }

    /// Publishes a new pending reply in slot `index`. Runs after the slab
    /// insert and before the request enters the endpoint queue.
    #[inline]
    pub(super) fn insert(&self, index: usize, reply_id: u64, message_id: u64) {
        // ORDERING: Release on each store; the message id is last, so an
        // Acquire reader that sees it also sees the cleared ready word and the
        // owner handle written before it.
        self.ready_handles[index].store(0, Ordering::Release);
        // ORDERING: see above.
        self.owner_handles[index].store(reply_id, Ordering::Release);
        // ORDERING: see above.
        self.message_ids[index].store(message_id, Ordering::Release);
    }

    /// Marks the reply terminal (reply, error or cancel published).
    #[inline]
    pub(super) fn note_published(&self, index: usize, reply_id: u64) {
        // ORDERING: Release publishes the terminal state to Acquire readers.
        self.ready_handles[index].store(reply_id, Ordering::Release);
    }

    /// Withdraws ownership of `reply_id`; only the exact owner handle is
    /// cleared. `clear` runs after the slab retired the slot, so a later
    /// generation may already own it: it must touch nothing but the exact
    /// handle. Storing `reply_id` into the ready word here would let a delayed
    /// clear overwrite a newer generation's terminal mark and make a published
    /// reply look pending again, so the waiter would skip the take and sleep on
    /// a response that is already there.
    #[inline]
    pub(super) fn clear(&self, index: usize, reply_id: u64) {
        // ORDERING: Release; a failed exchange means a later generation owns
        // the slot and must keep its handle, so Relaxed on failure.
        let _ = self.owner_handles[index].compare_exchange(
            reply_id,
            0,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }

    #[inline]
    pub(super) fn is_known_pending(&self, index: usize, reply_id: u64) -> bool {
        // ORDERING: Acquire pairs with the Release stores in `insert`.
        self.message_ids[index].load(Ordering::Acquire) != 0
            // ORDERING: Acquire pairs with the Release stores in `insert`/`clear`.
            && self.owner_handles[index].load(Ordering::Acquire) == reply_id
            // ORDERING: Acquire pairs with the Release stores in `note_published`.
            && self.ready_handles[index].load(Ordering::Acquire) != reply_id
    }

    #[inline]
    pub(super) fn published_message_id(&self, index: usize) -> Option<u64> {
        // ORDERING: Acquire pairs with the Release store in `insert`.
        let message_id = self.message_ids[index].load(Ordering::Acquire);
        (message_id != 0).then_some(message_id)
    }
}
