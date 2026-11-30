//! Kani harnesses of lane_r3.
//!
//! Kani 0.67 models atomics sequentially and mis-reports `compare_exchange`
//! (see `rustos-kani-stubs`), so harnesses that reach a CAS or a `fetch_update`
//! carry the matching stub. Real interleavings are loom/shuttle's job.
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rustos_kani_stubs::{cas_u32, cas_u64, spin_loop, update_usize};

mod r3 {
    use super::*;
    use crate::lane_r3::kv::r3_alloc_lock::{AllocLock, CONTENDED, LOCKED, UNLOCKED};
    use crate::lane_r3::kv::r3_end_table::{claim, clear, lookup, Slot};
    use crate::lane_r3::kv::r3_serialized_pass::{release_pending_slot, reserve_pending_slot};
    use crate::lane_r3::kv::r3_snapshot_budget::snapshot_reservation_bytes;
    use crate::lane_r3::kv::r3_snapshot_geometry::RingGeometry;

    /// For any non-empty file and the real 4 MiB window / 3-slot ring, the
    /// windows tile the file exactly: the last span ends at `len`, no window is
    /// empty or longer than the cap, and the ring never exceeds three windows.
    #[kani::proof]
    #[kani::unwind(2)]
    fn ring_geometry_last_window_ends_at_len_and_buffer_is_bounded() {
        let len: u64 = kani::any();
        kani::assume(len >= 1);
        let g = RingGeometry::new(len, 4 << 20, 3).expect("non-empty transfer");
        let windows = g.windows();
        assert!(windows >= 1);
        assert!(g.slots() >= 1 && g.slots() <= 3 && g.slots() as u64 <= windows);
        let (offset, bytes) = g.span(windows - 1);
        assert!(bytes >= 1 && bytes <= 4 << 20, "last window within the cap");
        assert!(offset <= len && offset + bytes as u64 == len, "last span ends at len");
        let (first_offset, first_bytes) = g.span(0);
        assert!(first_offset == 0 && first_bytes >= 1);
        let buffer = g.buffer_bytes().expect("3 windows of at most 4 MiB fit usize");
        assert!(buffer <= 3 * (4 << 20));
        kani::cover!(len > 2 * (4 << 20));
        kani::cover!(len < 4096);
    }

    /// The snapshot reservation covers the file and the fixed map overhead, and
    /// is refused only when the arithmetic would overflow, never for a size a
    /// real image can have (1 TiB).
    #[kani::proof]
    #[kani::unwind(2)]
    fn snapshot_reservation_covers_the_file_and_refuses_only_overflow() {
        let file: u64 = kani::any();
        match snapshot_reservation_bytes(file) {
            Some(bytes) => {
                assert!(bytes as u64 >= file, "bill below the file size");
                assert!(bytes >= 2 * 1024 * 1024 + 128 * 1024, "fixed overhead is billed");
                kani::cover!(file > 1 << 33);
                kani::cover!(file == 0);
            }
            None => {
                assert!(file > 1 << 40, "a plausible image was refused");
                kani::cover!(true);
            }
        }
    }

    /// The allocator lock's single-thread steps: an acquire of a free lock
    /// never sleeps; an acquire of a held lock swaps in `CONTENDED` before its
    /// first sleep (the sleep closure plays the holder's unlock); an unlock asks
    /// for a wake exactly when the word was `CONTENDED` and leaves `UNLOCKED`.
    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::stub(AtomicU32::compare_exchange, cas_u32)]
    #[kani::stub(core::hint::spin_loop, spin_loop)]
    fn alloc_lock_marks_contention_before_sleeping_and_wakes_only_then() {
        let lock = AllocLock::new();
        lock.lock(0, |_| panic!("a free lock must not sleep"));
        let mut woke = false;
        lock.unlock(|_| woke = true);
        assert!(!woke, "no wake without a sleeper");
        assert!(lock.word().load(Ordering::Relaxed) == UNLOCKED);

        lock.lock(0, |_| panic!("a free lock must not sleep"));
        assert!(lock.word().load(Ordering::Relaxed) == LOCKED);
        let sleeps = core::cell::Cell::new(0u32);
        lock.lock(0, |word| {
            sleeps.set(sleeps.get() + 1);
            assert!(word.load(Ordering::Relaxed) == CONTENDED, "marked before the sleep");
            word.store(UNLOCKED, Ordering::Relaxed);
        });
        assert!(sleeps.get() == 1);
        assert!(lock.word().load(Ordering::Relaxed) == CONTENDED, "the late taker leaves the word CONTENDED");
        lock.unlock(|_| woke = true);
        assert!(woke, "unlock wakes after a contended acquire");
        assert!(lock.word().load(Ordering::Relaxed) == UNLOCKED);
        kani::cover!(woke);
    }

    /// A symbolic table of two slots: a claim returns the lowest free slot, a
    /// lookup of the claimant's tid returns exactly its end, a lookup of any
    /// other tid returns 0, and a clear frees the slot again.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(AtomicU64::compare_exchange, cas_u64)]
    fn end_table_claim_lookup_clear_round_trip() {
        let table = [Slot::new(), Slot::new()];
        let tid_a: u64 = kani::any();
        let end_a: u64 = kani::any();
        let tid_b: u64 = kani::any();
        let end_b: u64 = kani::any();
        kani::assume(tid_a != tid_b && tid_a != 0 && tid_b != 0 && end_a != 0 && end_b != 0);
        let a = claim(&table, tid_a, end_a).expect("empty table");
        assert!(a == 0, "lowest free slot first");
        let b = claim(&table, tid_b, end_b).expect("one slot left");
        assert!(b == 1);
        assert!(claim(&table, 7, 7).is_none(), "full table refuses");
        assert!(lookup(&table, tid_a) == end_a && lookup(&table, tid_b) == end_b);
        let other: u64 = kani::any();
        kani::assume(other != tid_a && other != tid_b);
        assert!(lookup(&table, other) == 0, "a foreign tid is never answered");
        clear(&table, a);
        assert!(lookup(&table, tid_a) == 0 && lookup(&table, tid_b) == end_b);
        let again = claim(&table, tid_a, end_a).expect("the cleared slot is reusable");
        assert!(again == 0);
        kani::cover!(end_a == end_b);
    }

    /// The pending-slot counter: a reserve succeeds exactly while below the
    /// limit and then adds one; a release after a successful reserve restores
    /// the count; the count never exceeds the limit or wraps.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(AtomicUsize::fetch_update, update_usize)]
    fn pending_counter_reserve_release_stay_within_the_limit() {
        let limit: usize = kani::any();
        kani::assume(limit <= 4);
        let counter = AtomicUsize::new(0);
        let mut held = 0usize;
        for _ in 0..4 {
            if kani::any() {
                let got = reserve_pending_slot(&counter, limit);
                assert!(got == (held < limit), "reserve succeeds exactly below the limit");
                if got {
                    held += 1;
                }
            } else if held > 0 {
                release_pending_slot(&counter);
                held -= 1;
            }
            assert!(counter.load(Ordering::Relaxed) == held && held <= limit);
        }
        kani::cover!(held == limit && limit > 0);
    }
}
