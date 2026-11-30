//! Lock word and waiter count of `ProcessStateLock` (the lost-wake protocol).
//!
//! - **Owner:** `process_state_lock.rs` owns the lock, its wait queue and the
//!   scheduler block/wake calls; this file owns the two atomics and the order of
//!   the accesses that make a blocking waiter and an unlocking owner rendezvous.
//! - **Boundary:** the word grants exclusion only; ownership metadata, lockdep
//!   and the parked-task queue stay in `process_state_lock.rs`.
//! - **Concurrency:** this is a store-buffering (Dekker) pair. A blocker
//!   increments `waiting`, publishes itself on the wait queue and then retries
//!   the acquire CAS; the owner swaps the word to UNLOCKED and then reads
//!   `waiting`. Either the blocker's CAS sees UNLOCKED or the owner's read sees
//!   the increment, so an unlock can never run past a published blocker without
//!   waking it. That guarantee needs the swap, the read, the increment and the
//!   CAS all `SeqCst`: with acquire/release only, the C++ memory model lets both
//!   sides miss each other (x86 hides it because `xchg`/`lock cmpxchg` are full
//!   barriers; `SeqCst` costs nothing extra there).
//! - **Failure:** a lost wake would park a blocker with the lock free until a
//!   later unrelated unlock; the queue is only a hint, the word stays the truth.
//! - **Evidence:** the `ps-state-lock-*` proofs in `formal/ring-proofs.d/ps.tsv`.
use core::sync::atomic::{AtomicUsize, Ordering};

pub(super) const UNLOCKED: usize = 0;
pub(super) const LOCKED: usize = 1;

pub(super) struct LockWord {
    state: AtomicUsize,
    /// Tasks inside `block_until_woken_or_acquired`; lets an uncontended unlock
    /// skip the waiter queue entirely.
    waiting: AtomicUsize,
}

impl LockWord {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicUsize::new(UNLOCKED),
            waiting: AtomicUsize::new(0),
        }
    }

    /// Takes the word if it is free.
    pub(super) fn try_acquire(&self) -> bool {
        // ORDERING: SeqCst is the blocker's half of the store-buffering pair
        // with `release`, including the failed read of LOCKED that lets a
        // blocker commit its wait. Success also acquires the owner's writes.
        self.state
            .compare_exchange(UNLOCKED, LOCKED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Frees the word; true when a registered blocker may need a wake.
    pub(super) fn release(&self) -> bool {
        // ORDERING: SeqCst swap then SeqCst load: the owner's half of the pair.
        // The swap releases the protected value to the next acquirer.
        self.state.swap(UNLOCKED, Ordering::SeqCst);
        self.waiting.load(Ordering::SeqCst) != 0
    }

    /// Registers a blocker; call before publishing it on the wait queue.
    pub(super) fn waiter_enter(&self) {
        // ORDERING: SeqCst, the blocker's store of the pair with `release`.
        self.waiting.fetch_add(1, Ordering::SeqCst);
    }

    pub(super) fn waiter_leave(&self) {
        // ORDERING: SeqCst keeps the count totally ordered with `release`'s read.
        self.waiting.fetch_sub(1, Ordering::SeqCst);
    }
}
