//! Lock-free APC storage. A READY word is a unique publication ticket, not
//! just a phase. A stale scan may miss work, but it cannot claim a reused slot.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const FREE: u64 = 0;
const FILLING: u64 = 1;
const TAKEN: u64 = 2;
const FIRST_READY: u64 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::windows) struct Apc {
    pub func: u64,
    pub args: [u64; 3],
}

struct Slot {
    state: AtomicU64,
    tid: AtomicU64,
    func: AtomicU64,
    args: [AtomicU64; 3],
}

impl Slot {
    const fn new() -> Self {
        Self {
            state: AtomicU64::new(FREE),
            tid: AtomicU64::new(0),
            func: AtomicU64::new(0),
            args: [const { AtomicU64::new(0) }; 3],
        }
    }

    fn observe(&self) -> Option<(u64, u64)> {
        // ORDERING: Acquire the exact ticket before inspecting its target;
        // the second sample rejects a target observed during slot reuse.
        let seq = self.state.load(Ordering::Acquire);
        if seq < FIRST_READY {
            return None;
        }
        let tid = self.tid.load(Ordering::Acquire);
        (self.state.load(Ordering::Acquire) == seq).then_some((seq, tid))
    }

    fn take(&self, seq: u64) -> bool {
        // ORDERING: only the exact READY publication grants payload custody.
        self.state.compare_exchange(seq, TAKEN, Ordering::Acquire, Ordering::Relaxed).is_ok()
    }
}

pub(super) struct ApcPool<const N: usize> {
    slots: [Slot; N],
    next_seq: AtomicU64,
    ready_count: AtomicU32,
}

impl<const N: usize> ApcPool<N> {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { Slot::new() }; N],
            next_seq: AtomicU64::new(FIRST_READY),
            ready_count: AtomicU32::new(0),
        }
    }

    fn try_claim(&self, tid: u64, apc: Apc) -> bool {
        for slot in &self.slots {
            // ORDERING: Acquire previous consumer's release of the exact slot.
            if slot.state.compare_exchange(FREE, FILLING, Ordering::Acquire, Ordering::Relaxed).is_err() {
                continue;
            }
            // ORDERING: monotonic identity only; the READY store publishes data.
            let Ok(seq) = self.next_seq.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |seq| seq.checked_add(1)) else {
                // ORDERING: return this unused reservation without publishing a ticket.
                slot.state.store(FREE, Ordering::Release);
                return false;
            };
            // ORDERING: Release/Acquire on tid makes a scan that sees a newer
            // target see at least its producer's preceding FILLING transition.
            slot.tid.store(tid, Ordering::Release);
            // ORDERING: protected by producer custody until the READY release.
            slot.func.store(apc.func, Ordering::Relaxed);
            for (cell, value) in slot.args.iter().zip(apc.args) {
                // ORDERING: same READY publication protects all the arguments.
                cell.store(value, Ordering::Relaxed);
            }
            // ORDERING: count is a negative scan hint, not identity or custody.
            self.ready_count.fetch_add(1, Ordering::Relaxed);
            // ORDERING: Release publishes the fully initialized APC.
            slot.state.store(seq, Ordering::Release);
            return true;
        }
        false
    }

    pub(super) fn queue(&self, tid: u64, apc: Apc, is_alive: impl Fn(u64) -> bool) -> bool {
        if self.try_claim(tid, apc) {
            return true;
        }
        for slot in &self.slots {
            if let Some((seq, target)) = slot.observe()
                && !is_alive(target) && slot.take(seq)
            {
                self.release(slot);
            }
        }
        self.try_claim(tid, apc)
    }

    /// Publish before notifying the target. The notifier acquires the same
    /// waiter-table lock used by the receiver for its scan and registration.
    pub(super) fn queue_then_notify(
        &self, tid: u64, apc: Apc, is_alive: impl Fn(u64) -> bool, notify: impl FnOnce(),
    ) -> bool {
        if !self.queue(tid, apc, is_alive) {
            return false;
        }
        notify();
        true
    }

    /// Only the caller that claimed `TAKEN` may release a slot.
    fn release(&self, slot: &Slot) {
        // ORDERING: the prior READY claim owns the single count decrement.
        self.ready_count.fetch_sub(1, Ordering::Relaxed);
        // ORDERING: the next producer cannot mutate the payload before this release.
        slot.state.store(FREE, Ordering::Release);
    }

    pub(super) fn has_pending(&self, tid: u64) -> bool {
        // ORDERING: count is a negative scan hint; slot observation uses Acquire.
        self.ready_count.load(Ordering::Relaxed) != 0
            && self.slots.iter().any(|slot| slot.observe().is_some_and(|(_, target)| target == tid))
    }

    pub(super) fn take(&self, tid: u64) -> Option<Apc> {
        loop {
            let (seq, oldest) = self.slots.iter()
                .filter_map(|slot| slot.observe().and_then(|(seq, target)| (tid == target).then_some((seq, slot))))
                .min_by_key(|(seq, _)| *seq)?;
            if !oldest.take(seq) {
                continue;
            }
            // ORDERING: the exact READY acquire owns the payload until release.
            let apc = Apc {
                func: oldest.func.load(Ordering::Relaxed),
                args: oldest.args.each_ref().map(|cell| cell.load(Ordering::Relaxed)),
            };
            self.release(oldest);
            return Some(apc);
        }
    }

    pub(super) fn discard_thread(&self, tid: u64) {
        for slot in &self.slots {
            if let Some((seq, target)) = slot.observe()
                && tid == target && slot.take(seq)
            {
                self.release(slot);
            }
        }
    }
}
