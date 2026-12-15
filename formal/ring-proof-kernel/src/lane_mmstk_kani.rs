//! Kani harnesses of lane_mmstk.
//!
//! Atomics are sequential under Kani; each harness proves a pure arithmetic or
//! single-threaded transition relation for arbitrary inputs. The interleavings
//! are the loom/shuttle tests' job.
use core::cell::Cell;
use core::sync::atomic::{AtomicU64, Ordering};

use rustos_kani_stubs::cas_u64;

use crate::lane_mmstk::kv::mm_guard_table::{
    PAGE_SIZE, PAGES_PER_SLOT, SLOT_SPAN_BYTES, chunk_step, max_slots_touched, page_mask,
};
use crate::lane_mmstk::kv::mmstk_protocol::{
    NO_FREE_SLOT, PTE_PHYS_MASK, PTE_PRESENT, VslotPool, demand_commit_pte, take_pte,
};

/// `page_mask(first, cnt)` is exactly bits `[first, first + cnt)` for every request
/// that fits one 64-page slot, and all ones for a full slot.
#[kani::proof]
fn guard_page_mask_is_exactly_the_requested_bits() {
    let first: u32 = kani::any();
    let count: u32 = kani::any();
    kani::assume(first < 64 && count >= 1 && count <= 64 - first);
    let bit: u32 = kani::any();
    kani::assume(bit < 64);
    let mask = page_mask(first, count);
    assert!(((mask >> bit) & 1 == 1) == (bit >= first && bit < first + count));
    if count == 64 {
        assert!(mask == u64::MAX);
    }
    kani::cover!(count == 64);
    kani::cover!(first == 63 && count == 1);
    kani::cover!(first > 0 && count > 1 && first + count < 64);
}

/// One `set_range` step: the piece stays inside its 64-page chunk and inside the
/// range, advances by at least a page, never wraps (a chunk at the top of the
/// address space is refused), and the slots a range overlaps never exceed what
/// `reserve_slots` provisions.
#[kani::proof]
fn guard_chunk_step_tiles_a_range_without_overflow_or_gaps() {
    let start_page: u64 = kani::any();
    let end_page: u64 = kani::any();
    kani::assume(start_page < end_page && end_page <= u64::MAX / PAGE_SIZE);
    let start = start_page * PAGE_SIZE;
    let end = end_page * PAGE_SIZE;
    let cursor_page: u64 = kani::any();
    kani::assume(cursor_page >= start_page && cursor_page < end_page);
    let cursor = cursor_page * PAGE_SIZE;
    match chunk_step(cursor, end) {
        None => {
            // Only a chunk whose top would wrap is refused.
            assert!((cursor & !(SLOT_SPAN_BYTES - 1)).checked_add(SLOT_SPAN_BYTES).is_none());
            kani::cover!(true);
        }
        Some(step) => {
            assert!(step.chunk_base % SLOT_SPAN_BYTES == 0);
            assert!(step.chunk_base <= cursor && cursor < step.chunk_end && step.chunk_end <= end);
            assert!(step.chunk_end <= step.chunk_base + SLOT_SPAN_BYTES);
            assert!(step.page_cnt >= 1);
            assert!(step.first_bit + step.page_cnt <= PAGES_PER_SLOT as u32);
            assert!(cursor + u64::from(step.page_cnt) * PAGE_SIZE == step.chunk_end);
            assert!(u64::from(step.first_bit) * PAGE_SIZE == cursor - step.chunk_base);
            // A step ends at the range end or on a chunk boundary, so a range takes one
            // step per overlapped chunk.
            assert!(step.chunk_end == end || step.chunk_end % SLOT_SPAN_BYTES == 0);
            kani::cover!(step.chunk_end == end && step.first_bit > 0);
            kani::cover!(step.chunk_end != end);
        }
    }
    let overlapped = (end - 1) / SLOT_SPAN_BYTES - start / SLOT_SPAN_BYTES + 1;
    assert!(overlapped <= max_slots_touched(start, end) as u64);
    kani::cover!(overlapped == max_slots_touched(start, end) as u64);
}

/// The vslot pool never hands out a slot at or beyond its bound or twice while
/// live, reissues a freed slot before bumping, and takes each link exactly once.
#[kani::proof]
#[kani::unwind(6)]
fn kstack_vslot_pool_stays_inside_its_bound() {
    const MAX: usize = 3;
    let links: [Cell<u32>; MAX] = [Cell::new(NO_FREE_SLOT), Cell::new(NO_FREE_SLOT), Cell::new(NO_FREE_SLOT)];
    let mut pool = VslotPool::new();
    let mut held = [false; MAX];
    let mut refused = false;
    for _ in 0..4 {
        match pool.alloc(MAX, |slot| links[slot].replace(NO_FREE_SLOT)) {
            Some(slot) => {
                assert!(slot < MAX && !held[slot]);
                held[slot] = true;
            }
            None => refused = true,
        }
    }
    assert!(refused, "three slots then a refusal");
    let victim: usize = kani::any();
    kani::assume(victim < MAX);
    pool.free(victim, |head| links[victim].set(head));
    assert!(links[victim].get() == NO_FREE_SLOT, "the first free links to the empty list");
    held[victim] = false;
    let again = pool.alloc(MAX, |slot| links[slot].replace(NO_FREE_SLOT));
    assert!(again == Some(victim), "a freed slot is reissued before any bump");
    assert!(pool.alloc(MAX, |slot| links[slot].replace(NO_FREE_SLOT)).is_none());
    kani::cover!(victim == 0);
    kani::cover!(victim == MAX - 1);
}

/// `take_pte` returns the frame field exactly for a present PTE with a nonzero
/// frame and always leaves the word empty; `demand_commit_pte` installs only into
/// an empty PTE and then stores `frame | flags`.
#[kani::proof]
#[kani::stub(AtomicU64::compare_exchange, cas_u64)]
fn kstack_pte_take_and_commit_follow_the_present_bit() {
    let raw: u64 = kani::any();
    let cell = AtomicU64::new(raw);
    let got = take_pte(&cell);
    let frame = raw & PTE_PHYS_MASK;
    if raw & PTE_PRESENT != 0 && frame != 0 {
        assert!(got == Some(frame));
    } else {
        assert!(got.is_none());
    }
    assert!(cell.load(Ordering::Relaxed) == 0);

    let current: u64 = kani::any();
    let new_frame: u64 = kani::any();
    let flags: u64 = kani::any();
    kani::assume(new_frame & !PTE_PHYS_MASK == 0 && flags & PTE_PHYS_MASK == 0);
    let pte = AtomicU64::new(current);
    match demand_commit_pte(&pte, new_frame, flags) {
        Ok(()) => {
            assert!(current == 0);
            assert!(pte.load(Ordering::Relaxed) == new_frame | flags);
        }
        Err(seen) => {
            assert!(current != 0 && seen == current);
            assert!(pte.load(Ordering::Relaxed) == current);
        }
    }
    kani::cover!(got.is_some());
    kani::cover!(raw & PTE_PRESENT != 0 && frame == 0);
    kani::cover!(current == 0);
}
