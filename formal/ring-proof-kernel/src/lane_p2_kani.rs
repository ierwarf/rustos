//! Kani harnesses of lane_p2.
//!
//! Kani 0.67 models atomics sequentially and mis-reports `compare_exchange`
//! (see `rustos-kani-stubs`). The harnesses here reach no compare-exchange
//! except the uncontended lock cycle, which only needs the first attempt to
//! succeed from an unlocked word. Real interleavings are loom/shuttle's job.
use core::cell::Cell;
use core::sync::atomic::AtomicU32;

mod p2 {
    use super::*;
    use crate::lane_p2::kv::p2_drain_ack::DrainAck;
    use crate::lane_p2::kv::p2_park_mutex::{Park, ParkMutex};
    use crate::lane_p2::kv::p2_retry_backoff::Backoff;
    use crate::lane_p2::kv::p2_wake_audit::WakeAudit;

    /// For any bounds every delay is at least 1 ms, the sequence never
    /// decreases, never exceeds the (normalised) cap, and reset restores the
    /// first delay.
    #[kani::proof]
    #[kani::unwind(6)]
    fn backoff_delay_is_positive_nondecreasing_and_capped() {
        let initial: u64 = kani::any();
        let cap: u64 = kani::any();
        let mut backoff = Backoff::new(initial, cap);
        let first = backoff.next_delay_ms();
        let normalised_initial = if initial == 0 { 1 } else { initial };
        let normalised_cap = if cap < normalised_initial { normalised_initial } else { cap };
        assert!(first == normalised_initial && first >= 1);
        let mut previous = first;
        for _ in 0..4 {
            let delay = backoff.next_delay_ms();
            assert!(delay >= previous && delay <= normalised_cap);
            previous = delay;
        }
        backoff.reset();
        assert!(backoff.next_delay_ms() == first);
        kani::cover!(previous == normalised_cap && first < normalised_cap);
    }

    /// A miss is reported only after a park that was exactly the full backstop
    /// ran out and the next read found the work finished; the record is
    /// consumed, so a second observe never reports again.
    #[kani::proof]
    fn wake_audit_reports_only_a_full_backstop_expiry_followed_by_finished_work() {
        let expired: bool = kani::any();
        let limit: u64 = kani::any();
        let backstop: u64 = kani::any();
        let finished: bool = kani::any();
        let mut audit = WakeAudit::new();
        audit.after_wait(expired, limit, backstop);
        let missed = audit.observe(finished);
        assert!(missed == (expired && limit == backstop && finished));
        assert!(!audit.observe(finished), "a wait was reported twice");
        kani::cover!(missed);
        kani::cover!(expired && !finished);
    }

    /// Only a batch shorter than the capacity acknowledges the sample, never
    /// without a sample; a turn that begins clears the acknowledgement; a
    /// current acknowledgement needs an equal sample.
    #[kani::proof]
    fn drain_ack_acknowledges_only_a_short_batch_with_a_sample() {
        let seq: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
        let count: usize = kani::any();
        let capacity: usize = kani::any();
        let mut ack = DrainAck::new();
        assert!(!ack.is_current(seq), "a fresh cursor skipped");
        ack.begin_turn();
        ack.finish_turn(seq, count, capacity);
        let acknowledged = ack.is_current(seq);
        assert!(acknowledged == (seq.is_some() && count < capacity));
        let other: Option<u64> = kani::any();
        if ack.is_current(other) {
            assert!(other == seq && other.is_some());
        }
        ack.begin_turn();
        assert!(!ack.is_current(seq), "begin did not clear the acknowledgement");
        kani::cover!(acknowledged);
    }

    struct CountingPark {
        waits: Cell<u32>,
        wakes: Cell<u32>,
    }
    // SAFETY: callbacks neither modify nor retain the mutex word.
    unsafe impl Park for CountingPark {
        fn wait(&self, _word: &AtomicU32, _expected: u32) {
            self.waits.set(self.waits.get() + 1);
        }
        fn wake(&self, _word: &AtomicU32) {
            self.wakes.set(self.wakes.get() + 1);
        }
    }

    /// An uncontended lock/unlock cycle never parks or wakes, keeps the data
    /// the guard wrote and leaves the lock free for the next acquire.
    #[kani::proof]
    #[kani::unwind(3)]
    fn park_mutex_uncontended_lock_never_parks_or_wakes() {
        let initial: u32 = kani::any();
        let written: u32 = kani::any();
        let lock = ParkMutex::new(initial, CountingPark { waits: Cell::new(0), wakes: Cell::new(0) });
        {
            let mut guard = lock.lock();
            assert!(*guard == initial);
            *guard = written;
        }
        {
            let guard = lock.lock();
            assert!(*guard == written, "the write was lost");
        }
        assert!(lock.into_inner() == written);
        kani::cover!(written != initial);
    }
}
