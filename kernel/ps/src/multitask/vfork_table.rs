//! Generation-tagged `vfork` completion records (the algorithm of `vfork_wait`).
//!
//! - **Owner:** `vfork_wait.rs` owns the one static table, the parent liveness
//!   probe and the scheduler wake; this file owns the record protocol so the
//!   ring-proof crate can instantiate a small table per iteration and drive the
//!   wake through a callback.
//! - **Boundary:** `vfork` suspends only the calling `parent_tid`; a record is
//!   keyed by `(child_pid, parent_tid)` and grants no authority.
//! - **Lifecycle:** `begin` (before child activation) claims a FREE slot as
//!   CLAIMING, fills the identity and publishes PENDING; `complete` moves PENDING
//!   to DONE and wakes `parent_tid`; `take` (the parent) or `cancel` moves a
//!   PENDING/DONE record through CLAIMING back to FREE.
//! - **Concurrency:** the state word packs `(generation << 2) | tag`; every
//!   transition is a CAS on the exact observed word, so a delayed actor holding
//!   an old generation cannot touch a reused slot. SeqCst fences pair the
//!   producer's completion scan against the consumer's arm/recheck.
//! - **Failure:** a full table makes `begin` fail after one orphan sweep.
//! - **Forbidden:** blocking, allocating outside `AtomicDir::ensure`, locks.
//! - **Evidence:** the `ps-vfork-table-*` proofs in `formal/ring-proofs.d/ps.tsv`.
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};

use super::slot_dir::AtomicDir;

pub(super) const RESERVED_SLOT: u64 = u64::MAX;

pub(super) const TAG_MASK: u64 = 0b11;
pub(super) const TAG_FREE: u64 = 0;
pub(super) const TAG_CLAIMING: u64 = 1;
pub(super) const TAG_PENDING: u64 = 2;
pub(super) const TAG_DONE: u64 = 3;
const GEN_SHIFT: u32 = 2;

pub(super) const fn state_word(generation: u64, tag: u64) -> u64 {
    (generation << GEN_SHIFT) | (tag & TAG_MASK)
}

pub(super) const fn state_gen(word: u64) -> u64 {
    word >> GEN_SHIFT
}

pub(super) const fn state_tag(word: u64) -> u64 {
    word & TAG_MASK
}

pub(super) struct Slot {
    pub(super) child_pid: AtomicU64,
    pub(super) parent_tid: AtomicU64,
    pub(super) state: AtomicU64,
}

impl Slot {
    pub(super) const fn new() -> Self {
        Self {
            child_pid: AtomicU64::new(0),
            parent_tid: AtomicU64::new(0),
            state: AtomicU64::new(state_word(0, TAG_FREE)),
        }
    }
}

pub(super) struct VforkTable<const C: usize, const D: usize> {
    dir: AtomicDir<Slot, C, D>,
    high_water: AtomicUsize,
}

fn try_claim_existing_slot(slot: &Slot, child_pid: u64, parent_tid: u64) -> bool {
    let word = slot.state.load(Ordering::Acquire);
    if state_tag(word) != TAG_FREE {
        return false;
    }
    let next_gen = state_gen(word).wrapping_add(1);
    if slot
        .state
        .compare_exchange(
            word,
            state_word(next_gen, TAG_CLAIMING),
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .is_err()
    {
        return false;
    }
    slot.parent_tid.store(parent_tid, Ordering::Release);
    slot.child_pid.store(child_pid, Ordering::Release);
    slot.state
        .store(state_word(next_gen, TAG_PENDING), Ordering::Release);
    // ORDERING: pairs with the fences in `complete` and `take`.
    fence(Ordering::SeqCst);
    true
}

fn release_slot(slot: &Slot, generation: u64) {
    slot.child_pid.store(0, Ordering::Release);
    slot.parent_tid.store(0, Ordering::Release);
    slot.state
        .store(state_word(generation, TAG_FREE), Ordering::Release);
}

impl<const C: usize, const D: usize> VforkTable<C, D> {
    pub(super) const fn new() -> Self {
        Self {
            dir: AtomicDir::new(),
            high_water: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl Iterator<Item = &Slot> + '_ {
        self.dir.iter()
    }

    fn try_claim_slot(&self, child_pid: u64, parent_tid: u64) -> bool {
        // ORDERING: Acquire observes allocated slots published prior to scan.
        let len = self.high_water.load(Ordering::Acquire);
        for idx in 0..len {
            let Some(slot) = self.dir.get(idx) else {
                continue;
            };
            if try_claim_existing_slot(slot, child_pid, parent_tid) {
                return true;
            }
        }
        // Grow by one entry in `AtomicDir` cleanly outside any IRQ or lock.
        let idx = self
            .high_water
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < C * D).then_some(cur + 1)
            })
            .ok();
        let Some(idx) = idx else {
            return false;
        };
        if !self.dir.ensure(idx, Slot::new) {
            return false;
        }
        let Some(slot) = self.dir.get(idx) else {
            return false;
        };
        try_claim_existing_slot(slot, child_pid, parent_tid)
    }

    /// Reserves a completion record before child activation. `parent_alive`
    /// decides whether a DONE record's parent still exists, for the orphan
    /// sweep that runs once when the table is full.
    pub(super) fn begin(
        &self,
        child_pid: u64,
        parent_tid: u64,
        parent_alive: impl Fn(u64) -> bool,
    ) -> bool {
        if child_pid == 0 || child_pid == RESERVED_SLOT || parent_tid == 0 {
            return false;
        }
        if self.try_claim_slot(child_pid, parent_tid) {
            return true;
        }
        self.reclaim_orphaned(parent_alive);
        self.try_claim_slot(child_pid, parent_tid)
    }

    /// Frees records whose waiting parent task no longer exists (only the parent
    /// consumes a record, so a dead parent can never free it). Records still
    /// awaiting the child stay: `complete` must be able to find them.
    pub(super) fn reclaim_orphaned(&self, parent_alive: impl Fn(u64) -> bool) {
        for slot in self.dir.iter() {
            let word = slot.state.load(Ordering::Acquire);
            if state_tag(word) != TAG_DONE {
                continue;
            }
            let child_pid = slot.child_pid.load(Ordering::Acquire);
            if child_pid == 0 || child_pid == RESERVED_SLOT {
                continue;
            }
            let parent_tid = slot.parent_tid.load(Ordering::Acquire);
            if parent_tid != 0
                && !parent_alive(parent_tid)
                && slot
                    .state
                    .compare_exchange(
                        word,
                        state_word(state_gen(word), TAG_CLAIMING),
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                release_slot(slot, state_gen(word));
            }
        }
    }

    /// Signals completion for `child_pid` and calls `wake` with its registered
    /// `parent_tid`.
    pub(super) fn complete(&self, child_pid: u64, mut wake: impl FnMut(u64)) {
        if child_pid == 0 || child_pid == RESERVED_SLOT {
            return;
        }
        // ORDERING: pairs with the fence in `try_claim_existing_slot`.
        fence(Ordering::SeqCst);
        for slot in self.dir.iter() {
            let word = slot.state.load(Ordering::Acquire);
            if state_tag(word) != TAG_PENDING {
                continue;
            }
            if slot.child_pid.load(Ordering::Acquire) != child_pid {
                continue;
            }
            let parent_tid = slot.parent_tid.load(Ordering::Acquire);
            let generation = state_gen(word);
            // ORDERING: SeqCst publishes DONE before the wake below.
            if slot
                .state
                .compare_exchange(
                    word,
                    state_word(generation, TAG_DONE),
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                )
                .is_ok()
                && parent_tid != 0
            {
                wake(parent_tid);
            }
        }
    }

    /// Returns `true` and frees the slot once `complete(child_pid)` has fired
    /// (or if no matching entry exists).
    pub(super) fn take(&self, child_pid: u64, parent_tid: u64) -> bool {
        if child_pid == 0 || child_pid == RESERVED_SLOT || parent_tid == 0 {
            return true;
        }
        // ORDERING: pairs with the fence in `try_claim_existing_slot`.
        fence(Ordering::SeqCst);
        let mut found = false;
        for slot in self.dir.iter() {
            let mut word = slot.state.load(Ordering::Acquire);
            let tag = state_tag(word);
            if tag != TAG_PENDING && tag != TAG_DONE {
                continue;
            }
            if slot.child_pid.load(Ordering::Acquire) == child_pid
                && slot.parent_tid.load(Ordering::Acquire) == parent_tid
            {
                // ORDERING: re-read DONE, but retain the generation of the
                // identity we matched. Reuse can change both IDs in between.
                let current = slot.state.load(Ordering::Acquire);
                if state_gen(current) != state_gen(word) {
                    continue;
                }
                word = current;
                if state_tag(word) == TAG_DONE {
                    let generation = state_gen(word);
                    if slot
                        .state
                        .compare_exchange(
                            word,
                            state_word(generation, TAG_CLAIMING),
                            Ordering::AcqRel,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                    {
                        release_slot(slot, generation);
                    }
                    return true;
                }
                if state_tag(word) == TAG_PENDING {
                    found = true;
                }
            }
        }
        !found
    }

    /// Removes any pending record for `(child_pid, parent_tid)` when the wait is
    /// abandoned (`parent_tid == 0` matches any parent).
    pub(super) fn cancel(&self, child_pid: u64, parent_tid: u64) {
        if child_pid == 0 || child_pid == RESERVED_SLOT {
            return;
        }
        for slot in self.dir.iter() {
            let mut word = slot.state.load(Ordering::Acquire);
            let generation = state_gen(word);
            while matches!(state_tag(word), TAG_PENDING | TAG_DONE) {
                if slot.child_pid.load(Ordering::Acquire) != child_pid
                    || (parent_tid != 0 && slot.parent_tid.load(Ordering::Acquire) != parent_tid)
                {
                    break;
                }
                match slot.state.compare_exchange(
                    word,
                    state_word(generation, TAG_CLAIMING),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        release_slot(slot, generation);
                        break;
                    }
                    Err(actual) if state_gen(actual) == generation => {
                        word = actual;
                    }
                    Err(_) => break,
                }
            }
        }
    }
}
