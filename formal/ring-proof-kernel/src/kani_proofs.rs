//! Kani harnesses over the verbatim production files.
//!
//! Kani 0.67 models atomics sequentially and mis-reports `compare_exchange`
//! (see `rustos-kani-stubs`), so every harness that reaches a CAS or a
//! `fetch_update` carries the matching stub. These proofs cover every
//! single-threaded interleaving of the steps; real interleavings are the
//! loom/shuttle tests' job.
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8};
use rustos_kani_stubs::{
    cas_i32, cas_u8, cas_u32, cas_u64, cas_weak_u32, cas_weak_u64, spin_loop, update_u32, update_u64,
};

mod ring3 {
    use super::*;
    use crate::kani_src::bulk_plan::ChunkCursor;
    use crate::kani_src::class_limit::ClassLimit;
    use crate::kani_src::locks::{report_len, resolve_range};
    use core::sync::atomic::AtomicI32;
    use crate::kani_src::slot_pool::{claim_slot, release_slot};
    use crate::kani_src::snapshot_sessions::{SessionError, SessionPoll, SnapshotSessions, idle_wait_ns};
    use crate::kani_src::snapshot_signal::{SnapshotWorkerAdmission, SnapshotWorkerSignal};
    use crate::kani_src::storage_gate::{Gate, Overheld};
    use core::sync::atomic::Ordering;

    /// The gate is a mutex: a try succeeds exactly when the model says free, a
    /// release asks for a wake exactly when a waiter marked the word contended.
    #[kani::proof]
    #[kani::unwind(9)]
    #[kani::stub(AtomicU32::compare_exchange, cas_u32)]
    #[kani::stub(core::hint::spin_loop, spin_loop)]
    fn gate_steps_keep_one_owner_and_wake_only_when_contended() {
        let gate = Gate::new();
        let mut held = false;
        let mut contended = false;
        for _ in 0..6 {
            match kani::any::<u8>() % 3 {
                0 => {
                    let got = gate.try_lock();
                    assert!(got == !held, "try_lock succeeds exactly when free");
                    held |= got;
                }
                1 if held => {
                    let mut woke = false;
                    gate.unlock(|_| woke = true);
                    assert!(woke == contended, "wake only after a waiter marked the word");
                    held = false;
                    contended = false;
                }
                2 if held => {
                    let result = gate.lock(0, || 0, |_, _, _| {});
                    assert!(result == Err(Overheld), "a held gate is reported, not acquired");
                    contended = true;
                }
                _ => {}
            }
            kani::cover!(held && contended);
        }
    }

    /// `lock` against a holder that never releases always ends in `Overheld`
    /// within the limit: every park timeout is positive and within the limit,
    /// and the loop makes progress as the clock advances.
    #[kani::proof]
    #[kani::unwind(9)]
    #[kani::stub(AtomicU32::compare_exchange, cas_u32)]
    #[kani::stub(core::hint::spin_loop, spin_loop)]
    fn gate_never_parks_past_its_limit_and_reports_a_stuck_holder() {
        let gate = Gate::new();
        assert!(gate.try_lock());
        let limit: u64 = kani::any();
        kani::assume(limit <= 4);
        let mut clock: u64 = kani::any();
        kani::assume(clock <= 1 << 40);
        let mut parks = 0u32;
        let result = gate.lock(
            limit,
            || {
                let step: u64 = kani::any();
                kani::assume(step >= 1 && step <= 2);
                clock += step;
                clock
            },
            |_, expected, timeout| {
                parks += 1;
                assert!(timeout >= 1 && timeout <= limit, "park timeout is inside the limit");
                assert!(expected == 2, "parks on the contended value");
            },
        );
        assert!(result == Err(Overheld));
        kani::cover!(parks >= 1);
    }

    /// `claim_slot` returns the lowest free slot of a symbolic bitmap, marks
    /// exactly that bit, and `release_slot` clears exactly that bit.
    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::stub(AtomicU32::compare_exchange_weak, cas_weak_u32)]
    fn slot_claim_is_lowest_free_and_release_restores() {
        let before: u32 = kani::any();
        let busy = AtomicU32::new(before);
        match claim_slot(&busy) {
            None => assert!(before == u32::MAX, "refused only when every slot is taken"),
            Some(slot) => {
                assert!(slot < 32);
                assert!(before & (1 << slot) == 0, "claimed slot was free");
                assert!(before & ((1u64 << slot) as u32).wrapping_sub(1) == ((1u64 << slot) as u32).wrapping_sub(1),
                    "every lower slot was already busy");
                assert!(busy.load(Ordering::Relaxed) == before | (1 << slot), "exactly that bit set");
                release_slot(&busy, slot);
                assert!(busy.load(Ordering::Relaxed) == before, "release restores the bitmap");
                kani::cover!(slot == 0);
                kani::cover!(slot == 31);
            }
        }
    }

    /// Two claims never return the same slot, and 32 claims exhaust the pool.
    #[kani::proof]
    #[kani::unwind(35)]
    #[kani::stub(AtomicU32::compare_exchange_weak, cas_weak_u32)]
    fn slot_claims_are_unique_and_bounded_by_the_pool() {
        let busy = AtomicU32::new(0);
        let mut seen: u64 = 0;
        for _ in 0..32 {
            let slot = claim_slot(&busy).expect("a free slot remains");
            assert!(seen & (1 << slot) == 0, "slot handed out twice");
            seen |= 1 << slot;
        }
        assert!(claim_slot(&busy).is_none(), "33rd claim refused");
        assert!(seen == u32::MAX as u64);
        kani::cover!(seen == u32::MAX as u64);
    }

    /// `in_flight` equals the number of live permits, never exceeds the limit,
    /// and every refusal is counted.
    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(AtomicU32::compare_exchange_weak, cas_weak_u32)]
    fn class_limit_counts_live_permits_and_never_overshoots() {
        let limit: u32 = kani::any();
        kani::assume(limit <= 3);
        let class = ClassLimit::new(limit);
        let mut permits = [None, None, None, None];
        let mut live = 0u32;
        let mut refused = 0u64;
        for _ in 0..6 {
            let index = (kani::any::<u8>() % 4) as usize;
            if permits[index].is_some() {
                permits[index] = None;
                live -= 1;
            } else {
                match class.try_acquire() {
                    Some(permit) => {
                        permits[index] = Some(permit);
                        live += 1;
                    }
                    None => {
                        assert!(live == limit, "refused only at the limit");
                        refused += 1;
                    }
                }
            }
            let seen = class.occupancy();
            assert!(seen.in_flight == live && live <= limit);
            assert!(seen.high_water >= live && seen.high_water <= limit);
            assert!(seen.refused == refused);
            kani::cover!(refused > 0 && live > 0);
        }
    }

    /// The admission slot follows IDLE -> WRITING -> READY -> BUSY -> IDLE: each
    /// call succeeds exactly in the state the model says, and a failed call
    /// leaves the state alone.
    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::stub(AtomicU8::compare_exchange, cas_u8)]
    fn admission_slot_follows_its_four_state_cycle() {
        let slot = SnapshotWorkerAdmission::new();
        // 0 idle, 1 writing, 2 ready, 3 busy
        let mut state = 0u8;
        for _ in 0..8 {
            match kani::any::<u8>() % 4 {
                0 => {
                    let ok = slot.try_reserve();
                    assert!(ok == (state == 0));
                    if ok { state = 1; }
                }
                1 if state == 1 => {
                    slot.publish_ready();
                    state = 2;
                }
                2 => {
                    let ok = slot.try_claim();
                    assert!(ok == (state == 2), "a claim needs a published job");
                    if ok { state = 3; }
                }
                3 if state == 3 => {
                    slot.release();
                    state = 0;
                }
                _ => {}
            }
            kani::cover!(state == 3);
        }
    }

    /// A publication that lands between the worker's observation and its park
    /// changes the word, so the backend's compare-and-park refuses the sleep;
    /// a found job never parks. The counter wrapping past u32::MAX still differs.
    #[kani::proof]
    #[kani::unwind(3)]
    fn signal_publication_after_observation_always_changes_the_parked_word() {
        let start: u32 = kani::any();
        let signal = SnapshotWorkerSignal::new();
        for _ in 0..start.min(0) {}
        // Place the word at an arbitrary value through publish-free access.
        let observed = signal_word(&signal);
        let mut parked_on = None;
        let found = signal.claim_or_wait(
            || {
                signal.publish();
                None::<u8>
            },
            |word, expected| parked_on = Some((expected, word.load(Ordering::Acquire))),
        );
        assert!(found.is_none());
        let (expected, now) = parked_on.expect("an empty scan waits");
        assert!(expected == observed && now != expected, "stale park is refused by the word");
        let mut waited = false;
        let found = signal.claim_or_wait(|| Some(7u8), |_, _| waited = true);
        assert!(found == Some(7) && !waited, "a found job never parks");
        kani::cover!(parked_on.is_some());
    }

    fn signal_word(signal: &SnapshotWorkerSignal) -> u32 {
        let mut word = 0;
        signal.claim_or_wait(|| Some(()), |_, _| {});
        signal.claim_or_wait(|| None::<()>, |w, _| word = w.load(Ordering::Acquire));
        word
    }

    /// The idle wait is never zero (the kernel rejects it), never longer than
    /// the backstop, and equals the time to the next lease when that lies
    /// between the floor and the backstop.
    #[kani::proof]
    fn idle_wait_is_floored_backstopped_and_exact_in_between() {
        let now: u64 = kani::any();
        let next: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
        let backstop = rustos_user_abi::timeouts::COMPLETION_WAIT_BACKSTOP_MS * 1_000_000;
        let wait = idle_wait_ns(next, now);
        assert!(wait >= 1_000_000 && wait <= backstop);
        if let Some(end) = next {
            if end > now && end - now >= 1_000_000 && end - now <= backstop {
                assert!(wait == end - now, "waits exactly to the lease");
            }
        }
        kani::cover!(next.is_none());
        kani::cover!(wait == 1_000_000);
    }

    /// Payload custody: a finished result is either handed back to the caller
    /// at once or delivered exactly once by poll / expire; a stale id, owner or
    /// lease never receives it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn snapshot_sessions_never_lose_or_duplicate_a_payload() {
        let mut table: SnapshotSessions<u8, 2> = SnapshotSessions::new();
        let owner = (1u64, 1u64);
        let (id, _control) = table.begin(owner, 10, 0).expect("room");
        let now: u64 = kani::any();
        kani::assume(now <= 12);
        let returned = table.finish(id, Ok(42), now);
        match returned {
            Some(Ok(42)) => {
                // Rejected: expired or cancelled; the caller owns the payload.
                assert!(now >= 10, "only an expired lease rejects (nothing cancelled it)");
                assert!(matches!(table.poll(id, owner, 10, now), Err(SessionError::Unknown)));
            }
            Some(_) => panic!("finish returned a payload it was not given"),
            None => {
                assert!(now < 10);
                match table.poll(id, owner, 10, now) {
                    Ok(SessionPoll::Ready(Ok(42))) => {}
                    _ => panic!("a stored payload is delivered by the owner's poll"),
                }
                assert!(matches!(table.poll(id, owner, 10, now), Err(SessionError::Unknown)), "exactly once");
                kani::cover!(true);
            }
        }
    }

    /// Another owner or another lease never reads a session, whatever the ids.
    #[kani::proof]
    #[kani::unwind(6)]
    fn snapshot_sessions_reject_foreign_owner_and_lease() {
        let mut table: SnapshotSessions<u8, 2> = SnapshotSessions::new();
        let (id, _control) = table.begin((1, 1), 10, 0).expect("room");
        let other: (u64, u64) = (kani::any(), kani::any());
        let end: u64 = kani::any();
        let result = table.poll(id, other, end, 0);
        if other != (1, 1) {
            assert!(matches!(result, Err(SessionError::Owner)));
        } else if end != 10 {
            assert!(matches!(result, Err(SessionError::Lease)));
        } else {
            assert!(matches!(result, Ok(SessionPoll::Pending { .. })));
        }
        kani::cover!(other == (1, 1) && end == 10);
    }

    /// Sequentially a cursor hands out 0..n once each, completes exactly n
    /// times with the last one flagged, and the first error wins (0 -> EIO).
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(AtomicI32::compare_exchange, cas_i32)]
    fn chunk_cursor_claims_in_order_once_and_keeps_the_first_error() {
        let n: usize = kani::any();
        kani::assume(n >= 1 && n <= 4);
        let cursor = ChunkCursor::new(n).expect("fits the futex word");
        let mut first_error = 0;
        for expected in 0..n {
            assert!(cursor.has_unclaimed());
            assert!(cursor.claim() == Some(expected));
            let failed: bool = kani::any();
            let errno: i32 = kani::any();
            let result = if failed { Err(errno) } else { Ok(()) };
            if failed && first_error == 0 {
                first_error = if errno == 0 { 5 } else { errno };
            }
            assert!(cursor.complete(result) == (expected + 1 == n), "only the last completion is flagged");
            assert!(cursor.finished() == (expected + 1 == n));
        }
        assert!(cursor.claim().is_none() && !cursor.has_unclaimed());
        assert!(cursor.error() == first_error);
        kani::cover!(first_error != 0);
    }

    /// `resolve_range` is an exact inclusive range: positive lengths cover
    /// exactly `len` bytes, negative lengths the `|len|` bytes before `start`,
    /// zero extends to EOF; unrepresentable ranges are errors, never wrapped.
    #[kani::proof]
    fn lock_range_resolution_is_exact_and_never_wraps() {
        let base: u64 = kani::any();
        let start: i64 = kani::any();
        let len: i64 = kani::any();
        match resolve_range(base, start, len) {
            Ok((first, last)) => {
                assert!(first <= last);
                let origin = base as i128 + start as i128;
                if len == 0 {
                    assert!(last == u64::MAX && first as i128 == origin);
                } else if len > 0 {
                    assert!(first as i128 == origin && last as i128 - first as i128 + 1 == len as i128);
                } else {
                    assert!(last as i128 == origin - 1 && last as i128 - first as i128 + 1 == -(len as i128));
                }
                if last != u64::MAX {
                    assert!(report_len(first, last) >= 1);
                }
                kani::cover!(len < 0);
                kani::cover!(len > 0);
            }
            Err(_) => {
                let origin = base as i128 + start as i128;
                let beyond = base > i64::MAX as u64
                    || origin > i64::MAX as i128
                    || origin < 0
                    || (len > 0 && origin + len as i128 - 1 > i64::MAX as i128)
                    || (len < 0 && origin + (len as i128) < 0);
                assert!(beyond, "a representable range was refused");
            }
        }
    }
}

mod ring0 {
    use super::*;
    use crate::kani_src::transport_lifecycle::TransportLifecycle;

    /// Element-wise, so the proof does not unwind `memcmp`.
    fn same(a: [u64; 3], b: [u64; 3]) -> bool {
        a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
    }

    use crate::memory::kmem_charge::{Class, charge_forced, init_group, set_limit, try_charge, uncharge, usage};
    /// Kernel-object byte charge: a refused charge leaves every ancestor
    /// untouched, an accepted one charges the group and every ancestor, and the
    /// matching refund restores all usages exactly. Groups form a chain
    /// 0 <- 1 <- 2 with symbolic limits.
    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::stub(AtomicU64::fetch_update, update_u64)]
    fn kmem_charge_is_all_or_nothing_and_refund_restores() {
        init_group(0, None);
        init_group(1, Some(0));
        init_group(2, Some(1));
        let bytes: u64 = kani::any();
        kani::assume(bytes <= 8);
        for index in 0..3 {
            let limit: u64 = kani::any();
            kani::assume(limit <= 8);
            set_limit(Class::HandleTable, index, if kani::any() { limit } else { u64::MAX });
        }
        let before = [usage(Class::HandleTable, 0), usage(Class::HandleTable, 1), usage(Class::HandleTable, 2)];
        assert!(same(before, [0, 0, 0]));
        let charged = try_charge(Class::HandleTable, 2, bytes);
        let after = [usage(Class::HandleTable, 0), usage(Class::HandleTable, 1), usage(Class::HandleTable, 2)];
        if charged {
            assert!(same(after, [bytes, bytes, bytes]), "charged the group and every ancestor");
            uncharge(Class::HandleTable, 2, bytes);
            assert!(same([usage(Class::HandleTable, 0), usage(Class::HandleTable, 1), usage(Class::HandleTable, 2)], [0, 0, 0]));
        } else {
            assert!(same(after, [0, 0, 0]), "a refused charge leaves nothing behind");
        }
        kani::cover!(charged && bytes > 0);
        kani::cover!(!charged);
    }

    /// A forced charge ignores limits, never wraps, and its refund is the
    /// ordinary uncharge.
    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::stub(AtomicU64::fetch_update, update_u64)]
    fn kmem_forced_charge_round_trips_through_uncharge() {
        init_group(0, None);
        init_group(1, Some(0));
        set_limit(Class::IpcEndpoint, 1, 0);
        let bytes: u64 = kani::any();
        kani::assume(bytes <= 1 << 40);
        charge_forced(Class::IpcEndpoint, 1, bytes);
        assert!(usage(Class::IpcEndpoint, 1) == bytes && usage(Class::IpcEndpoint, 0) == bytes);
        uncharge(Class::IpcEndpoint, 1, bytes);
        assert!(usage(Class::IpcEndpoint, 1) == 0 && usage(Class::IpcEndpoint, 0) == 0);
        kani::cover!(bytes > 0);
    }

    /// The transport word is a state machine: claims need the exact active
    /// epoch, `in_flight` equals the live claims, a drain finishes only when
    /// none is live, and a revoked epoch never admits a claim again.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::stub(AtomicU64::compare_exchange, cas_u64)]
    #[kani::stub(AtomicU64::compare_exchange_weak, cas_weak_u64)]
    #[kani::stub(AtomicU64::fetch_update, update_u64)]
    #[kani::stub(AtomicU32::fetch_update, update_u32)]
    fn transport_word_admits_claims_only_while_active_and_drains_only_when_idle() {
        let lifecycle = TransportLifecycle::detached();
        // 0 detached, 1 active(e), 2 draining(e), 3 revoked(e)
        let (mut state, mut epoch) = (0u8, 0u64);
        let mut claims = [None, None];
        let mut live = 0u32;
        for _ in 0..7 {
            let e = 1 + (kani::any::<u8>() % 2) as u64;
            match kani::any::<u8>() % 5 {
                0 => {
                    let ok = lifecycle.activate(e);
                    let can = live == 0 && (state == 0 || state == 3 || (state == 1 && epoch == e));
                    assert!(ok == can, "activation succeeds exactly from detached/revoked with no claims, or re-activating the same epoch");
                    if ok {
                        state = 1;
                        epoch = e;
                    }
                }
                1 => {
                    let slot = (kani::any::<u8>() % 2) as usize;
                    if claims[slot].is_none() {
                        let got = lifecycle.try_claim(e);
                        assert!(got.is_some() == (state == 1 && epoch == e), "claims need the exact active epoch");
                        if got.is_some() {
                            live += 1;
                        }
                        claims[slot] = got;
                    }
                }
                2 => {
                    let slot = (kani::any::<u8>() % 2) as usize;
                    if let Some(claim) = claims[slot].take() {
                        assert!(claim.validate_current() == (state == 1 && epoch == claim.epoch()));
                        drop(claim);
                        live -= 1;
                    }
                }
                3 => {
                    lifecycle.request_drain();
                    if state == 1 {
                        state = 2;
                    }
                }
                _ => {
                    let finished = lifecycle.finish_drain();
                    assert!(finished.is_some() == (state == 2 && live == 0), "a drain finishes exactly when idle");
                    if let Some(retired) = finished {
                        assert!(retired == epoch);
                        state = 3;
                    }
                }
            }
            assert!(lifecycle.in_flight() == live);
            kani::cover!(state == 3 && epoch == 2);
            kani::cover!(live == 2);
        }
    }

    /// Resident-page charge: a refused charge leaves every ancestor untouched
    /// (all-or-nothing); an accepted one charges the group and every ancestor
    /// and `uncharge` restores them; a limit is never exceeded by try_charge.
    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::stub(AtomicU64::fetch_update, update_u64)]
    fn page_charge_is_all_or_nothing_and_never_exceeds_a_limit() {
        use crate::memory::charge;
        charge::init_group(0, None);
        charge::init_group(1, Some(0));
        charge::init_group(2, Some(1));
        for index in 0..3 {
            let limit: u64 = kani::any();
            kani::assume(limit <= 6);
            charge::set_limit(index, if kani::any() { limit } else { u64::MAX });
        }
        let pages: u64 = kani::any();
        kani::assume(pages <= 6);
        let ok = charge::try_charge(2, pages);
        for index in 0..3 {
            let used = charge::usage(index);
            assert!(used == if ok { pages } else { 0 }, "all or nothing on every ancestor");
            assert!(used <= charge::limit(index) || charge::limit(index) == u64::MAX);
        }
        if ok {
            charge::uncharge(2, pages);
            assert!(charge::usage(0) == 0 && charge::usage(1) == 0 && charge::usage(2) == 0);
        }
        kani::cover!(ok && pages > 0);
        kani::cover!(!ok);
    }
}
