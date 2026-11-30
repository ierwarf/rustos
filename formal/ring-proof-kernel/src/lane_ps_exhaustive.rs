//! Exhaustive enumeration of the pure parts of the `kernel-ps` atomic modules,
//! run single-threaded over the verbatim (`kv`) copies of the production files.
//! Every operation sequence up to a fixed length is replayed against an abstract
//! model and the observable state is compared after each step.

use crate::lane_ps::kv::ps_request_word::{
    MAX_REQUEST_SEQUENCE, PENDING_BIT, RequestWord, request_sequence,
};
use crate::lane_ps::kv::ps_slot_dir::AtomicDir;
use crate::lane_ps::kv::ps_task_id::allocate_task_id_from;
use crate::lane_ps::kv::ps_vfork_table::{
    RESERVED_SLOT, TAG_CLAIMING, TAG_DONE, TAG_FREE, TAG_PENDING, VforkTable, state_gen, state_tag,
    state_word,
};
use core::sync::atomic::{AtomicU64, Ordering};

/// Every publish/claim sequence of length <= 12: the word equals the abstract
/// `(sequence, pending)`, a publication reports `newly_pending` exactly when no
/// edge was pending, and a claim returns the sequence of the edge it consumes.
#[test]
fn request_word_matches_the_abstract_edge_counter_for_every_op_sequence() {
    for len in 0..=12u32 {
        for bits in 0..(1u32 << len) {
            let word = RequestWord::new();
            let (mut sequence, mut pending) = (0u64, false);
            for step in 0..len {
                if bits >> step & 1 == 0 {
                    let published = word.publish();
                    sequence += 1;
                    assert_eq!(published.sequence, sequence);
                    assert_eq!(published.newly_pending, !pending);
                    pending = true;
                } else {
                    let claimed = word.claim();
                    assert_eq!(claimed, pending.then_some(sequence));
                    pending = false;
                }
                assert_eq!(word.sequence(), sequence);
                assert_eq!(word.pending(), pending);
                assert_eq!(word.load() & PENDING_BIT != 0, pending);
                assert_eq!(request_sequence(word.load()), sequence);
            }
        }
    }
}

/// Task ids are issued in order from the counter and never wrap: the last
/// refusal leaves the counter at `u64::MAX`, and `u64::MAX` itself is never an id.
#[test]
fn task_id_counter_issues_in_order_and_never_wraps() {
    for start in [
        0u64,
        1,
        2,
        u64::MAX / 2,
        u64::MAX - 3,
        u64::MAX - 2,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let counter = AtomicU64::new(start);
        let mut expected = start;
        for _ in 0..6 {
            let got = allocate_task_id_from(&counter);
            if expected == u64::MAX {
                assert_eq!(got, None);
                assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
            } else {
                assert_eq!(got, Some(expected));
                expected += 1;
                assert_eq!(counter.load(Ordering::Relaxed), expected);
            }
        }
    }
}

#[test]
fn vfork_state_word_round_trips_generation_and_tag() {
    for generation in [0u64, 1, 2, 3, 0xffff, 1 << 31, (1 << 62) - 1] {
        for tag in [TAG_FREE, TAG_CLAIMING, TAG_PENDING, TAG_DONE] {
            let word = state_word(generation, tag);
            assert_eq!(state_gen(word), generation);
            assert_eq!(state_tag(word), tag);
        }
    }
    assert_eq!(state_word(0, TAG_FREE), 0);
    // A tag outside 2 bits cannot leak into the generation.
    assert_eq!(state_gen(state_word(5, 7)), 5);
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Record {
    child: u64,
    parent: u64,
    done: bool,
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Begin(u64, u64),
    Complete(u64),
    Take(u64, u64),
    Cancel(u64, u64),
}

const CHILDREN: [u64; 2] = [1, 2];
/// Parent 8 is dead for the orphan sweep (`parent_alive`).
const PARENTS: [u64; 2] = [7, 8];

fn alive(parent: u64) -> bool {
    parent != 8
}

fn alphabet() -> std::vec::Vec<Op> {
    let mut ops = std::vec::Vec::new();
    for &child in &CHILDREN {
        ops.push(Op::Complete(child));
        for &parent in &PARENTS {
            ops.push(Op::Begin(child, parent));
            ops.push(Op::Take(child, parent));
            ops.push(Op::Cancel(child, parent));
        }
    }
    ops.push(Op::Cancel(CHILDREN[0], 0));
    ops
}

fn table_records(table: &VforkTable<1, 2>) -> std::vec::Vec<Record> {
    let mut out = std::vec::Vec::new();
    for slot in table.iter() {
        let tag = state_tag(slot.state.load(Ordering::Relaxed));
        assert!(
            tag == TAG_FREE || tag == TAG_PENDING || tag == TAG_DONE,
            "slot stuck in CLAIMING"
        );
        if tag != TAG_FREE {
            out.push(Record {
                child: slot.child_pid.load(Ordering::Relaxed),
                parent: slot.parent_tid.load(Ordering::Relaxed),
                done: tag == TAG_DONE,
            });
        } else {
            assert_eq!(
                slot.child_pid.load(Ordering::Relaxed),
                0,
                "FREE slot kept a child"
            );
            assert_eq!(
                slot.parent_tid.load(Ordering::Relaxed),
                0,
                "FREE slot kept a parent"
            );
        }
    }
    out.sort_by_key(|r| (r.child, r.parent, r.done));
    out
}

/// Every operation sequence of length <= 5 over a two-slot table, two children
/// and two parents (one dead): the records, the wake calls and every return value
/// match the abstract record set.
#[test]
fn vfork_table_matches_the_abstract_record_set_for_every_op_sequence() {
    let ops = alphabet();
    let mut sequences = 0u64;
    fn run(ops: &[Op], depth: u32, trail: &mut std::vec::Vec<Op>, sequences: &mut u64) {
        // Replay `trail` from scratch (the table cannot be cloned).
        let table = VforkTable::<1, 2>::new();
        let mut model: std::vec::Vec<Record> = std::vec::Vec::new();
        for &op in trail.iter() {
            match op {
                Op::Begin(child, parent) => {
                    if model.iter().any(|r| r.child == child) {
                        return; // a pid has one live vfork record
                    }
                    // The orphan sweep runs only when the table is full.
                    if model.len() >= 2 {
                        model.retain(|r| !(r.done && !alive(r.parent)));
                    }
                    let expected = model.len() < 2;
                    let got = table.begin(child, parent, alive);
                    assert_eq!(got, expected, "{trail:?}");
                    if got {
                        model.push(Record {
                            child,
                            parent,
                            done: false,
                        });
                    }
                }
                Op::Complete(child) => {
                    let mut woken = std::vec::Vec::new();
                    table.complete(child, |parent| woken.push(parent));
                    let mut expected = std::vec::Vec::new();
                    for r in model.iter_mut().filter(|r| r.child == child && !r.done) {
                        r.done = true;
                        expected.push(r.parent);
                    }
                    assert_eq!(woken, expected, "{trail:?}");
                }
                Op::Take(child, parent) => {
                    let got = table.take(child, parent);
                    let position = model
                        .iter()
                        .position(|r| r.child == child && r.parent == parent);
                    let expected = match position {
                        None => true,
                        Some(index) if model[index].done => {
                            model.remove(index);
                            true
                        }
                        Some(_) => false,
                    };
                    assert_eq!(got, expected, "{trail:?}");
                }
                Op::Cancel(child, parent) => {
                    table.cancel(child, parent);
                    model.retain(|r| !(r.child == child && (parent == 0 || r.parent == parent)));
                }
            }
            let mut sorted = model.clone();
            sorted.sort_by_key(|r| (r.child, r.parent, r.done));
            assert_eq!(table_records(&table), sorted, "{trail:?}");
        }
        *sequences += 1;
        if depth == 0 {
            return;
        }
        for &op in ops {
            trail.push(op);
            run(ops, depth - 1, trail, sequences);
            trail.pop();
        }
    }
    run(&ops, 5, &mut std::vec::Vec::new(), &mut sequences);
    assert!(sequences > 10_000, "enumerated only {sequences} sequences");
}

#[test]
fn vfork_table_refuses_reserved_and_zero_identities() {
    let table = VforkTable::<1, 2>::new();
    assert!(!table.begin(0, 7, alive));
    assert!(!table.begin(RESERVED_SLOT, 7, alive));
    assert!(!table.begin(3, 0, alive));
    assert!(table.take(0, 7) && table.take(3, 0) && table.take(RESERVED_SLOT, 7));
    assert!(
        table.iter().next().is_none(),
        "a refused begin allocated a chunk"
    );
}

/// Every subset of published chunks of a 3-element x 4-chunk directory: `get`
/// answers exactly for published chunks, `capacity` counts them, the contiguous
/// prefix stops at the first hole, and out-of-range indexes are refused.
#[test]
fn slot_dir_answers_exactly_for_published_chunks() {
    for subset in 0u32..16 {
        let dir = AtomicDir::<u8, 3, 4>::new();
        for chunk in 0..4usize {
            if subset >> chunk & 1 == 1 {
                assert!(dir.ensure(chunk * 3 + 1, || chunk as u8));
                assert!(
                    dir.ensure(chunk * 3, || 99),
                    "re-ensure of a published chunk must succeed"
                );
            }
        }
        for index in 0..12usize {
            let published = subset >> (index / 3) & 1 == 1;
            assert_eq!(
                dir.get(index).copied(),
                published.then_some((index / 3) as u8),
                "subset {subset} index {index}"
            );
        }
        assert_eq!(dir.capacity(), subset.count_ones() as usize * 3);
        assert_eq!(
            dir.contiguous_chunks(),
            subset.trailing_ones().min(4) as usize
        );
        assert!(dir.get(12).is_none() && dir.get(usize::MAX).is_none());
        assert!(!dir.ensure(12, || 0), "index past the ceiling accepted");
        assert_eq!(dir.iter().count(), subset.count_ones() as usize * 3);
    }
}
