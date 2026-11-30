//! Reference words and the retirement queue behind `execution_lifetime`.
//!
//! - **Owner:** `kernel-mm`; `execution_lifetime.rs` owns the root allocation,
//!   its payload and backings, this file owns the atomic protocol.
//! - **Boundary:** no allocator-owned data, HAL call or charge is touched here;
//!   the exact shipped code is also compiled by `formal/ring-proof-kernel`
//!   (registry id `mm_execution_refs`).
//! - **Lifecycle:** `state` counts physical references (the unique owner holds
//!   one) and carries `CLOSED`; `activation` counts CPU activation grants and
//!   carries its own `CLOSED`. Once sealed no reference or grant is admitted;
//!   the release that drops the last reference pushes the node on the
//!   retirement queue exactly once, and a single cold consumer frees it.
//! - **Concurrency:** all admissions are CAS loops over the whole word, so a
//!   close and an admission serialize on one word; the queue is a Treiber stack
//!   with a single consumer (guarded by `draining`), so there is no ABA.
//! - **Failure:** saturation (`COUNT`) refuses instead of carrying into
//!   `CLOSED`; a double release or a last release of an open node panics.
//! - **Forbidden:** freeing a node anywhere but `Queue::drain`, admitting after
//!   close, and dereferencing a queued node outside the drain consumer.
//! - **Evidence:** the tests in `execution_lifetime/tests.rs` and
//!   `formal/ring-proofs.d/mm.tsv`.

use alloc::boxed::Box;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

pub(crate) const CLOSED: usize = 1usize << (usize::BITS - 1);
pub(crate) const COUNT: usize = CLOSED - 1;

/// Physical reference count and activation grants of one root.
pub(crate) struct Refs {
    pub(crate) state: AtomicUsize,
    pub(crate) activation: AtomicUsize,
}

impl Refs {
    /// One reference (the owner's), no activation, open.
    pub(crate) const fn new() -> Self {
        Self {
            state: AtomicUsize::new(1),
            activation: AtomicUsize::new(0),
        }
    }

    /// Takes one more physical reference; refused after close, at zero and at
    /// saturation.
    pub(crate) fn acquire(&self) -> bool {
        // ORDERING: Acquire sees the latest close before deciding to admit.
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 || state & COUNT == 0 || state & COUNT == COUNT {
                return false;
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                // ORDERING: AcqRel admits against the exact word validated above, so a
                // concurrent seal fails this CAS instead of racing the increment.
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(current) => state = current,
            }
        }
    }

    /// Drops one physical reference. True when it was the last: the caller then
    /// pushes the node on the retirement queue (exactly once per node).
    pub(crate) fn release(&self) -> bool {
        // ORDERING: Acquire loads the word the CAS below must still match.
        let mut state = self.state.load(Ordering::Acquire);
        loop {
            assert_ne!(state & COUNT, 0, "MM execution reference released twice");
            match self.state.compare_exchange_weak(
                state,
                state - 1,
                // ORDERING: AcqRel releases this holder's accesses to the last releaser,
                // which hands the node to the cold consumer.
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if state & COUNT == 1 {
                        assert!(state & CLOSED != 0, "open MM lost its owner reference");
                        return true;
                    }
                    return false;
                }
                Err(current) => state = current,
            }
        }
    }

    /// Whether the physical word is still open.
    pub(crate) fn is_open(&self) -> bool {
        // ORDERING: Acquire pairs with the closer's AcqRel `fetch_or`.
        self.state.load(Ordering::Acquire) & CLOSED == 0
    }

    /// Admits one activation grant, then pins the physical word for it; the
    /// caller must already hold a physical reference. Refused after close and at
    /// saturation, and then no grant is left behind.
    pub(crate) fn try_activate(&self) -> bool {
        // ORDERING: Acquire sees the latest activation close before admitting.
        let mut state = self.activation.load(Ordering::Acquire);
        loop {
            if state & CLOSED != 0 || state & COUNT == COUNT {
                return false;
            }
            match self.activation.compare_exchange_weak(
                state,
                state + 1,
                // ORDERING: AcqRel names the exact word validated, so close and
                // admission serialize on the activation word.
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => state = current,
            }
        }
        if self.acquire() {
            true
        } else {
            self.release_activation();
            false
        }
    }

    /// Returns one activation grant; panics on a double release.
    pub(crate) fn release_activation(&self) {
        assert!(
            self.activation
                // ORDERING: AcqRel retires this grant's accesses before a closer that
                // saw the count reach zero; the CLOSED bit is preserved.
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                    (state & COUNT != 0).then(|| state - 1)
                })
                .is_ok(),
            "MM activation grant released twice"
        );
    }

    /// Closes both words: no further reference or activation is admitted.
    pub(crate) fn seal(&self) {
        // ORDERING: AcqRel on both words so a racing admission either completes
        // before the close or observes it.
        self.activation.fetch_or(CLOSED, Ordering::AcqRel);
        self.state.fetch_or(CLOSED, Ordering::AcqRel);
    }

    /// No partial close on refusal: an in-flight activation grant keeps
    /// admission open until its CPU completes or cancels it.
    pub(crate) fn try_seal_activation(&self) -> bool {
        if self
            .activation
            // ORDERING: AcqRel closes only an idle activation word.
            .compare_exchange(0, CLOSED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // ORDERING: Acquire distinguishes an idempotent already-closed word from
            // one that still has grants in flight.
            if self.activation.load(Ordering::Acquire) != CLOSED {
                return false;
            }
            // An idempotent closer also completes physical close; it cannot
            // return between the winning closer's two atomic publications.
            // ORDERING: AcqRel as in `seal`.
            self.state.fetch_or(CLOSED, Ordering::AcqRel);
            return true;
        }
        // ORDERING: AcqRel as in `seal`.
        self.state.fetch_or(CLOSED, Ordering::AcqRel);
        true
    }

    /// A queued node must be fully closed with no reference or grant left.
    fn assert_retired(&self) {
        // ORDERING: Acquire pairs with the last releaser's AcqRel decrement.
        assert_eq!(self.state.load(Ordering::Acquire), CLOSED);
        // ORDERING: Acquire pairs with every grant's AcqRel release.
        assert_eq!(self.activation.load(Ordering::Acquire), CLOSED);
    }
}

/// A node the retirement queue links through its own storage.
pub(crate) trait Retired: Sized {
    fn link(&self) -> &AtomicPtr<Self>;
    fn refs(&self) -> &Refs;
}

/// Multi-producer, single-consumer stack of retired roots.
pub(crate) struct Queue<T: Retired> {
    pub(crate) head: AtomicPtr<T>,
    draining: AtomicBool,
}

impl<T: Retired> Queue<T> {
    pub(crate) const fn new() -> Self {
        Self {
            head: AtomicPtr::new(ptr::null_mut()),
            draining: AtomicBool::new(false),
        }
    }

    /// Queues a node whose last reference was just released.
    ///
    /// # Safety
    /// `root` must come from `Box::into_raw`/`Box::leak`, must be pushed at
    /// most once, and nothing but `drain` may free it afterwards.
    pub(crate) unsafe fn push(&self, root: NonNull<T>) {
        // SAFETY: the pusher held the last reference, so the node is live.
        let node = unsafe { root.as_ref() };
        // ORDERING: Acquire reads the head the CAS below must still match.
        let mut head = self.head.load(Ordering::Acquire);
        loop {
            node.link().store(head, Ordering::Relaxed);
            match self.head.compare_exchange_weak(
                head,
                root.as_ptr(),
                // ORDERING: Release publishes the node and its link to the consumer's
                // Acquire head load.
                Ordering::Release,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(current) => head = current,
            }
        }
    }

    /// Frees up to `limit` queued nodes, calling `reclaim` on each before it is
    /// dropped. A second concurrent drain returns 0 immediately.
    pub(crate) fn drain(&self, limit: usize, mut reclaim: impl FnMut(&T)) -> usize {
        if self
            .draining
            // ORDERING: Acquire pairs with the previous consumer's Release unlock.
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return 0;
        }
        struct Drain<'a>(&'a AtomicBool);
        impl Drop for Drain<'_> {
            fn drop(&mut self) {
                // ORDERING: Release hands the queue to the next consumer.
                self.0.store(false, Ordering::Release);
            }
        }
        let _drain = Drain(&self.draining);
        let mut count = 0;
        while count < limit {
            // ORDERING: Acquire pairs with a producer's Release publication.
            let head = self.head.load(Ordering::Acquire);
            if head.is_null() {
                break;
            }
            // SAFETY: only this consumer can dereference/remove/free queued nodes.
            let next = unsafe { (*head).link().load(Ordering::Relaxed) };
            if self
                .head
                // ORDERING: AcqRel detaches the node from the producers' view.
                .compare_exchange(head, next, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            // SAFETY: the single consumer detached the node; check zero-ref
            // custody before Box ownership/destruction, including failure unwind.
            unsafe { (*head).refs().assert_retired() };
            // SAFETY: the node came from `Box` and was pushed exactly once.
            let node = unsafe { Box::from_raw(head) };
            reclaim(&node);
            drop(node); // outside all owner leaves; no root pointer escapes
            count += 1;
        }
        count
    }
}
