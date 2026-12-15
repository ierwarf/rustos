//! Kani proofs over the verbatim `BoundedRefillQueue` in
//! `kernel/ps/src/multitask/scheduler/scheduling_context.rs`.

use crate::kani_src::w3_kern_scheduling_context::{
    BoundedRefillQueue, Refill, MAX_SCHEDULING_CONTEXT_REFILLS,
};

fn exact_total_u128(queue: &BoundedRefillQueue) -> u128 {
    let len = usize::from(queue.len);
    let mut sum = 0_u128;
    let mut i = 0;
    while i < len {
        sum += u128::from(queue.entries[i].amount_ns);
        i += 1;
    }
    sum
}

fn assert_queue_well_formed(queue: &BoundedRefillQueue) {
    let cap = usize::from(queue.capacity);
    let len = usize::from(queue.len);
    assert!(cap >= 1 && cap <= MAX_SCHEDULING_CONTEXT_REFILLS);
    assert!(len <= cap);
    for i in 0..MAX_SCHEDULING_CONTEXT_REFILLS {
        if i < len {
            assert!(queue.entries[i].amount_ns > 0);
            if i + 1 < len {
                assert!(queue.entries[i].eligible_ns <= queue.entries[i + 1].eligible_ns);
            }
        } else {
            assert!(queue.entries[i].eligible_ns == 0 && queue.entries[i].amount_ns == 0);
        }
    }
}

fn any_valid_queue(max_cap: u8) -> BoundedRefillQueue {
    let capacity: u8 = kani::any();
    kani::assume(capacity >= 1 && capacity <= max_cap);
    let mut queue = BoundedRefillQueue::new(capacity).unwrap();
    let len: u8 = kani::any();
    kani::assume(len <= capacity);
    queue.len = len;
    let mut prev_eligible = 0_u64;
    let mut i = 0;
    while i < usize::from(len) {
        let eligible_ns: u64 = kani::any();
        let amount_ns: u64 = kani::any();
        kani::assume(amount_ns > 0);
        if i > 0 {
            kani::assume(eligible_ns >= prev_eligible);
        }
        queue.entries[i] = Refill { eligible_ns, amount_ns };
        prev_eligible = eligible_ns;
        i += 1;
    }
    queue
}

#[kani::proof]
#[kani::unwind(10)]
fn w3_kern_refill_queue_push_preserves_sortedness_conservation_and_merge_rule() {
    let mut queue = any_valid_queue(3);
    let before = queue;
    let before_total = exact_total_u128(&before);

    let refill = Refill {
        eligible_ns: kani::any(),
        amount_ns: kani::any(),
    };
    let ok = queue.push_conservative(refill);

    if ok {
        assert_queue_well_formed(&queue);
        let after_total = exact_total_u128(&queue);
        // Budget conservation: neither creates nor loses a single nanosecond.
        assert!(after_total == before_total + u128::from(refill.amount_ns));
        if after_total <= u128::from(u64::MAX) {
            assert!(queue.total_ns() == Some(after_total as u64));
        } else {
            assert!(queue.total_ns().is_none());
        }
        if refill.amount_ns == 0 {
            assert!(queue.len == before.len);
        } else if before.len < before.capacity {
            assert!(queue.len == before.len + 1);
            kani::cover!(before.len > 0 && refill.eligible_ns < before.entries[0].eligible_ns);
        } else {
            // Full queue merged into the latest slot.
            let last = usize::from(before.len) - 1;
            let old_latest = before.entries[last];
            let new_latest = queue.entries[last];
            assert!(queue.len == before.len);
            assert!(new_latest.amount_ns == old_latest.amount_ns + refill.amount_ns);
            let contiguous_end = old_latest.eligible_ns.saturating_add(old_latest.amount_ns);
            if refill.eligible_ns <= contiguous_end {
                // Contiguous run preserves the run start without moving earlier.
                assert!(new_latest.eligible_ns == old_latest.eligible_ns);
                kani::cover!(refill.eligible_ns > old_latest.eligible_ns);
            } else {
                // Gap moves authority to the later eligibility point (never earlier).
                assert!(new_latest.eligible_ns == refill.eligible_ns);
                assert!(new_latest.eligible_ns > old_latest.eligible_ns);
                kani::cover!(true);
            }
        }
    } else {
        // Only refuses when full and the merged slot would overflow u64; leaves queue untouched.
        assert!(before.len == before.capacity);
        let last = usize::from(before.len) - 1;
        assert!(before.entries[last].amount_ns.checked_add(refill.amount_ns).is_none());
        assert!(queue.len == before.len);
        assert!(exact_total_u128(&queue) == before_total);
        kani::cover!(true);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn w3_kern_refill_queue_pop_eligible_is_monotone_and_conserving() {
    let mut queue = any_valid_queue(4);
    let before = queue;
    let before_total = exact_total_u128(&before);
    let now_ns: u64 = kani::any();

    match queue.pop_eligible(now_ns) {
        Some(popped) => {
            assert!(before.len > 0);
            assert!(popped.eligible_ns == before.entries[0].eligible_ns);
            assert!(popped.amount_ns == before.entries[0].amount_ns);
            assert!(popped.eligible_ns <= now_ns);
            assert!(queue.len == before.len - 1);
            assert_queue_well_formed(&queue);
            assert!(exact_total_u128(&queue) + u128::from(popped.amount_ns) == before_total);
            if let Some(next) = queue.next_eligible_ns() {
                assert!(next >= popped.eligible_ns);
                kani::cover!(next > popped.eligible_ns);
            }
            kani::cover!(queue.len == 0);
        }
        None => {
            assert!(before.len == 0 || before.entries[0].eligible_ns > now_ns);
            assert!(queue.len == before.len);
            assert!(exact_total_u128(&queue) == before_total);
            kani::cover!(before.len > 0);
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn w3_kern_refill_queue_multi_step_sequence_conserves_budget() {
    assert!(BoundedRefillQueue::new(0).is_none());
    assert!(BoundedRefillQueue::new((MAX_SCHEDULING_CONTEXT_REFILLS + 1) as u8).is_none());

    let mut queue = BoundedRefillQueue::new(2).unwrap();
    // Narrow to u32 widened to u64 here so CBMC checks the full multi-step
    // lifecycle in a few seconds; push/pop harnesses above cover full u64.
    let r0 = Refill { eligible_ns: u64::from(kani::any::<u32>()), amount_ns: u64::from(kani::any::<u32>()) };
    let r1 = Refill { eligible_ns: u64::from(kani::any::<u32>()), amount_ns: u64::from(kani::any::<u32>()) };
    let r2 = Refill { eligible_ns: u64::from(kani::any::<u32>()), amount_ns: u64::from(kani::any::<u32>()) };
    kani::assume(r0.amount_ns > 0 && r1.amount_ns > 0 && r2.amount_ns > 0);
    let mut expected_total = r0.amount_ns + r1.amount_ns + r2.amount_ns;

    // Empty -> partial -> full -> overflow-merge.
    assert!(queue.push_conservative(r0));
    assert!(queue.push_conservative(r1));
    assert!(queue.push_conservative(r2));
    assert_queue_well_formed(&queue);
    assert!(queue.total_ns() == Some(expected_total));
    kani::cover!(queue.len == 2 && r0.amount_ns > 0 && r1.amount_ns > 0 && r2.amount_ns > 0);

    // Drain eligible entries at an arbitrary timestamp and verify conservation.
    let now_ns = u64::from(kani::any::<u32>());
    if let Some(p0) = queue.pop_eligible(now_ns) {
        assert!(p0.eligible_ns <= now_ns);
        expected_total -= p0.amount_ns;
    }
    if let Some(p1) = queue.pop_eligible(now_ns) {
        assert!(p1.eligible_ns <= now_ns);
        expected_total -= p1.amount_ns;
    }
    assert_queue_well_formed(&queue);
    assert!(queue.total_ns() == Some(expected_total));
    assert!(queue.pop_eligible(now_ns).is_none());
    kani::cover!(queue.len == 0 && expected_total == 0);
    kani::cover!(queue.len == 1 && expected_total > 0);
}
