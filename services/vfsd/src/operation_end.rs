//! The instant at which the caller of the operation a vfsd worker is serving
//! stops waiting.
//!
//! - **Owner:** the worker thread that entered the operation; nothing else
//!   writes its slot.
//! - **Lifecycle:** [`enter`] claims a slot keyed by the worker's TID and the
//!   returned [`Guard`] clears it on every exit path, including unwinding.
//! - **Reader:** [`current`] answers only for the calling thread's TID, so a
//!   read never observes another worker's end.
//! - **Why a table and not a thread local:** the snapshot workers and bulk
//!   lanes are raw `clone` threads on static stacks with no TLS block.
//! - **Failure:** a full table yields no guard and [`current`] reports 0, which
//!   `call_storaged_bulk` treats as "no operation end": the call is still bounded
//!   by its own call limit.

use core::sync::atomic::{AtomicU64, Ordering};

/// Concurrent operations that can carry an end: snapshot workers, the bulk
/// read workers and the receive thread, with headroom.
const SLOTS: usize = 16;

struct Slot {
    tid: AtomicU64,
    end_ns: AtomicU64,
}

static TABLE: [Slot; SLOTS] = [const {
    Slot {
        tid: AtomicU64::new(0),
        end_ns: AtomicU64::new(0),
    }
}; SLOTS];

pub(super) struct Guard {
    index: usize,
}

/// Records that the thread `tid` serves an operation whose caller stops waiting
/// at `end_ns` (`CLOCK_MONOTONIC`). `None` when `tid` or `end_ns` is 0, or the
/// table is full.
pub(super) fn enter(tid: u64, end_ns: u64) -> Option<Guard> {
    if tid == 0 || end_ns == 0 {
        return None;
    }
    for (index, slot) in TABLE.iter().enumerate() {
        // ORDERING: AcqRel makes the claim exclusive; the end below is published
        // by the Release store and is read only by this same thread.
        if slot
            .tid
            .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            slot.end_ns.store(end_ns, Ordering::Release);
            return Some(Guard { index });
        }
    }
    None
}

/// The end recorded for `tid`, or 0 when it serves no operation with one.
pub(super) fn current(tid: u64) -> u64 {
    if tid == 0 {
        return 0;
    }
    for slot in &TABLE {
        if slot.tid.load(Ordering::Acquire) == tid {
            return slot.end_ns.load(Ordering::Acquire);
        }
    }
    0
}

impl Drop for Guard {
    fn drop(&mut self) {
        let slot = &TABLE[self.index];
        slot.end_ns.store(0, Ordering::Release);
        slot.tid.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entered_end_is_visible_only_to_its_thread_and_cleared_on_drop() {
        let guard = enter(9_001, 55).expect("slot");
        assert_eq!(current(9_001), 55);
        assert_eq!(current(9_002), 0);
        drop(guard);
        assert_eq!(current(9_001), 0);
    }

    #[test]
    fn nothing_is_recorded_without_a_thread_or_an_end() {
        assert!(enter(0, 5).is_none());
        assert!(enter(7, 0).is_none());
    }

    #[test]
    fn a_full_table_records_nothing_and_frees_on_drop() {
        let guards: Vec<Guard> = (0..SLOTS as u64)
            .map(|i| enter(10_000 + i, 1).expect("slot"))
            .collect();
        assert!(enter(20_000, 1).is_none());
        assert_eq!(current(20_000), 0);
        drop(guards);
        assert!(enter(20_000, 1).is_some());
    }
}
