//! Exhaustive-enumeration tests of lane_mmstk: every short operation history is
//! replayed against the real (verbatim) state machine and a sequential model.

use std::cell::Cell;
use std::collections::BTreeSet;

use crate::lane_mmstk::kv::mm_guard_table::{GuardOwner, PAGE_SIZE, ProcessGuardTable};
use crate::lane_mmstk::kv::mmstk_protocol::{NO_FREE_SLOT, VslotPool};

const SPAN: u64 = 64 * PAGE_SIZE;
/// Successive incarnations of one table: a new process generation, then an exec
/// (same process, new address-space generation).
const OWNERS: [GuardOwner; 3] = [
    GuardOwner { process_generation: 1, mm_generation: 1 },
    GuardOwner { process_generation: 2, mm_generation: 1 },
    GuardOwner { process_generation: 2, mm_generation: 2 },
];
/// Page-aligned ranges: inside one slot, across the slot boundary, inside the second slot.
const RANGES: [(u64, u64); 3] = [(0, 2 * PAGE_SIZE), (SPAN - PAGE_SIZE, SPAN + PAGE_SIZE), (SPAN, SPAN + PAGE_SIZE)];
const PAGES: [u64; 4] = [0, PAGE_SIZE, SPAN - PAGE_SIZE, SPAN];

#[derive(Clone, Copy, Debug)]
enum GuardOp {
    Arm(usize, usize),
    Clear(usize, usize),
    Consume(usize, usize),
    Check(usize, usize),
}

fn guard_ops() -> Vec<GuardOp> {
    let mut ops = Vec::new();
    for owner in 0..OWNERS.len() {
        for range in 0..RANGES.len() {
            ops.push(GuardOp::Arm(owner, range));
            ops.push(GuardOp::Clear(owner, range));
        }
        for page in 0..PAGES.len() {
            ops.push(GuardOp::Consume(owner, page));
            ops.push(GuardOp::Check(owner, page));
        }
    }
    ops
}

fn guard_owner(op: GuardOp) -> usize {
    match op {
        GuardOp::Arm(owner, _) | GuardOp::Clear(owner, _) | GuardOp::Consume(owner, _) | GuardOp::Check(owner, _) => {
            owner
        }
    }
}

/// The table is per process slot; an owner is one incarnation of it. Incarnations
/// only move forward, and a newer incarnation never sees an older one's pages, even
/// while the older one's slots have not been recycled yet.
#[test]
fn guard_table_agrees_with_a_page_set_model_on_every_short_history() {
    const DEPTH: usize = 4;
    let ops = guard_ops();
    let mut histories = 0usize;
    let mut stack = vec![0usize; DEPTH];
    let total = ops.len().pow(DEPTH as u32);
    'next: for code in 0..total {
        let mut rest = code;
        for slot in stack.iter_mut() {
            *slot = rest % ops.len();
            rest /= ops.len();
        }
        let mut live = 0usize;
        for window in stack.iter().map(|&i| guard_owner(ops[i])) {
            if window < live {
                continue 'next;
            }
            live = window;
        }
        histories += 1;

        let table = ProcessGuardTable::empty();
        let mut model: BTreeSet<u64> = BTreeSet::new();
        let mut owner_now = 0usize;
        for &index in &stack {
            let op = ops[index];
            let owner = guard_owner(op);
            if owner != owner_now {
                // The older incarnation is dead: its pages no longer count.
                model.clear();
                owner_now = owner;
            }
            match op {
                GuardOp::Arm(_, range) => {
                    let (start, end) = RANGES[range];
                    assert!(table.set_range(OWNERS[owner], start, end), "{stack:?}: arm refused");
                    for page in (start..end).step_by(PAGE_SIZE as usize) {
                        model.insert(page);
                    }
                }
                GuardOp::Clear(_, range) => {
                    let (start, end) = RANGES[range];
                    table.clear_range(OWNERS[owner], start, end);
                    for page in (start..end).step_by(PAGE_SIZE as usize) {
                        model.remove(&page);
                    }
                }
                GuardOp::Consume(_, page) => {
                    let page = PAGES[page];
                    let got = table.check_or_consume(OWNERS[owner], page, true);
                    assert_eq!(got, Some(model.remove(&page)), "{stack:?}: consume {page:#x}");
                }
                GuardOp::Check(_, page) => {
                    let page = PAGES[page];
                    let got = table.check_or_consume(OWNERS[owner], page, false);
                    assert_eq!(got, Some(model.contains(&page)), "{stack:?}: check {page:#x}");
                }
            }
            // Range queries agree with the model as well.
            for (start, end) in RANGES {
                let want = (start..end).step_by(PAGE_SIZE as usize).any(|page| model.contains(&page));
                assert_eq!(table.check_range(OWNERS[owner_now], start, end), Some(want), "{stack:?}: range");
            }
        }
    }
    assert!(histories > 10_000, "the enumeration shrank to {histories} histories");
}

#[derive(Clone, Copy, Debug)]
enum PoolOp {
    Alloc,
    Free(usize),
}

/// The vslot pool is a bump allocator over a LIFO free list whose links live in
/// per-slot words. Every alloc/free history over three slots must match a model.
#[test]
fn kstack_vslot_pool_agrees_with_a_free_list_model_on_every_short_history() {
    const MAX: usize = 3;
    const DEPTH: usize = 8;
    let ops = [PoolOp::Alloc, PoolOp::Free(0), PoolOp::Free(1), PoolOp::Free(2)];
    let total = ops.len().pow(DEPTH as u32);
    let mut exhausted = 0usize;
    for code in 0..total {
        let links: [Cell<u32>; MAX] = core::array::from_fn(|_| Cell::new(NO_FREE_SLOT));
        let mut pool = VslotPool::new();
        let mut held = [false; MAX];
        let mut free: Vec<usize> = Vec::new(); // top is the last
        let mut bumped = 0usize;
        let mut rest = code;
        for _ in 0..DEPTH {
            let op = ops[rest % ops.len()];
            rest /= ops.len();
            match op {
                PoolOp::Alloc => {
                    let want = if let Some(slot) = free.pop() {
                        Some(slot)
                    } else if bumped < MAX {
                        bumped += 1;
                        Some(bumped - 1)
                    } else {
                        None
                    };
                    let got = pool.alloc(MAX, |slot| links[slot].replace(NO_FREE_SLOT));
                    assert_eq!(got, want, "code {code}");
                    match got {
                        Some(slot) => {
                            assert!(!held[slot], "slot {slot} handed out twice (code {code})");
                            held[slot] = true;
                        }
                        None => exhausted += 1,
                    }
                }
                PoolOp::Free(slot) => {
                    if !held[slot] {
                        continue; // only an owner can free
                    }
                    held[slot] = false;
                    free.push(slot);
                    pool.free(slot, |head| links[slot].set(head));
                }
            }
        }
    }
    assert!(exhausted > 0, "no history reached exhaustion");
}
