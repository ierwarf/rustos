//! Exhaustive replay of the real `SlabQueue`, the exact scheduler handoff FIFO
//! built on it, and the chunk directory under the slab pool. Every operation
//! sequence up to a fixed length runs on host memory against a `Vec` reference,
//! starting from queues that already span one to three 32-entry slab nodes so
//! node-boundary removal, tail repair and node recycling are all reached.

use crate::lane_a_handoff::kv::a_handoff_irq_pool::{SlabPool, SlabQueue, SLAB_BLOCK_CAP};
use crate::lane_a_handoff::kv::a_handoff_queue::{FirstTurnHandoff, HandoffQueueFull, SlotHandoffQueue};
use crate::lane_a_handoff::kv::a_handoff_slot_dir::AtomicDir;

#[derive(Clone, Copy, Debug)]
enum QueueOp {
    Push(u64),
    Pop,
    PopMatch(u64),
    RetainAll,
    RetainWithout(u64),
    RetainNone,
}

fn queue_ops(prefill: u64) -> Vec<QueueOp> {
    let cap = SLAB_BLOCK_CAP as u64;
    let mut ops = vec![
        QueueOp::Push(prefill + 1),
        QueueOp::Push(prefill + 2),
        QueueOp::Pop,
        QueueOp::PopMatch(1),
        QueueOp::PopMatch(cap),
        QueueOp::PopMatch(cap + 1),
        QueueOp::PopMatch(prefill.max(1)),
        QueueOp::PopMatch(u64::MAX),
        QueueOp::RetainAll,
        QueueOp::RetainWithout(cap + 1),
        QueueOp::RetainWithout(prefill.max(1)),
        QueueOp::RetainNone,
    ];
    ops.dedup_by_key(|op| format!("{op:?}"));
    ops
}

fn assert_same(queue: &SlabQueue<u64>, pool: &SlabPool<u64>, model: &[u64], context: &str) {
    assert_eq!(queue.len(), model.len(), "{context}: len");
    assert_eq!(queue.is_empty(), model.is_empty(), "{context}: is_empty");
    assert_eq!(queue.front(pool), model.first().copied(), "{context}: front");
    let mut seen = Vec::new();
    queue.for_each(pool, |item| seen.push(*item));
    assert_eq!(seen.as_slice(), model, "{context}: contents");
}

#[test]
fn slab_queue_matches_a_reference_fifo_across_nodes() {
    let cap = SLAB_BLOCK_CAP as u64;
    // One pool across every sequence: recycled nodes must come back clean.
    let pool: SlabPool<u64> = SlabPool::new();
    for prefill in [0, 1, cap - 1, cap, cap + 1, 2 * cap, 2 * cap + 1, 3 * cap + 2] {
        let ops = queue_ops(prefill);
        let length = 5u32;
        let total = (ops.len() as u64).pow(length);
        for code in 0..total {
            let mut queue = SlabQueue::new();
            let mut model: Vec<u64> = Vec::new();
            for item in 1..=prefill {
                assert!(queue.push_back(&pool, item));
                model.push(item);
            }
            let mut digits = code;
            let mut trace = Vec::new();
            for _ in 0..length {
                let op = ops[(digits % ops.len() as u64) as usize];
                digits /= ops.len() as u64;
                trace.push(op);
                let context = format!("prefill={prefill} trace={trace:?}");
                match op {
                    QueueOp::Push(value) => {
                        assert!(queue.push_back(&pool, value), "{context}");
                        model.push(value);
                    }
                    QueueOp::Pop => {
                        let want = (!model.is_empty()).then(|| model.remove(0));
                        assert_eq!(queue.pop_front(&pool), want, "{context}");
                    }
                    QueueOp::PopMatch(value) => {
                        let want = model.iter().position(|item| *item == value).map(|at| model.remove(at));
                        assert_eq!(queue.pop_first_matching(&pool, |item| *item == value), want, "{context}");
                    }
                    QueueOp::RetainAll => {
                        assert_eq!(queue.retain(&pool, |_| true), 0, "{context}");
                    }
                    QueueOp::RetainWithout(value) => {
                        let before = model.len();
                        model.retain(|item| *item != value);
                        assert_eq!(queue.retain(&pool, |item| *item != value), before - model.len(), "{context}");
                    }
                    QueueOp::RetainNone => {
                        let before = model.len();
                        model.clear();
                        assert_eq!(queue.retain(&pool, |_| false), before, "{context}");
                    }
                }
                assert_same(&queue, &pool, &model, &context);
            }
            if code % 2 == 0 {
                for want in model.drain(..) {
                    assert_eq!(queue.pop_front(&pool), Some(want), "drain prefill={prefill} code={code}");
                }
                assert_eq!(queue.pop_front(&pool), None);
            } else {
                queue.clear(&pool);
            }
            assert!(queue.is_empty());
            assert_eq!(queue.front(&pool), None);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum HandoffOp {
    Enqueue(usize, u64),
    Pop,
    Remove(usize),
    RemoveExact(usize, u64),
}

fn id_of(slot: usize) -> u64 {
    1000 + slot as u64
}

fn handoff_ops(prefill: usize) -> Vec<HandoffOp> {
    let cap = SLAB_BLOCK_CAP;
    let tail = prefill.saturating_sub(1);
    let mut ops = vec![
        HandoffOp::Enqueue(prefill, id_of(prefill)),
        HandoffOp::Enqueue(prefill + 1, id_of(prefill + 1)),
        // Same slot, other incarnation: deduplicated by slot, never replaced.
        HandoffOp::Enqueue(0, id_of(0) + 1),
        HandoffOp::Enqueue(tail, id_of(tail)),
        HandoffOp::Pop,
        HandoffOp::Remove(0),
        HandoffOp::Remove(cap - 1),
        HandoffOp::Remove(cap),
        HandoffOp::Remove(tail),
        HandoffOp::RemoveExact(0, id_of(0)),
        HandoffOp::RemoveExact(cap, id_of(cap)),
        HandoffOp::RemoveExact(cap, id_of(cap) + 1),
        HandoffOp::RemoveExact(tail, id_of(tail)),
        HandoffOp::RemoveExact(9999, 1),
    ];
    ops.dedup_by_key(|op| format!("{op:?}"));
    ops
}

#[test]
fn handoff_queue_matches_a_reference_fifo_across_nodes() {
    let cap = SLAB_BLOCK_CAP;
    for prefill in [0, 1, cap, cap + 1, 2 * cap + 1] {
        for capacity in [prefill + 1, usize::MAX] {
            let ops = handoff_ops(prefill);
            let length = 4u32;
            let total = (ops.len() as u64).pow(length);
            for code in 0..total {
                let mut queue: SlotHandoffQueue<FirstTurnHandoff> = SlotHandoffQueue::new();
                queue.resize(capacity);
                let mut model: Vec<FirstTurnHandoff> = Vec::new();
                for slot in 0..prefill {
                    let entry = FirstTurnHandoff { slot, task_id: id_of(slot) };
                    assert_eq!(queue.enqueue(entry), Ok(true));
                    model.push(entry);
                }
                let mut digits = code;
                let mut trace = Vec::new();
                for _ in 0..length {
                    let op = ops[(digits % ops.len() as u64) as usize];
                    digits /= ops.len() as u64;
                    trace.push(op);
                    let context = format!("prefill={prefill} capacity={capacity} trace={trace:?}");
                    match op {
                        HandoffOp::Enqueue(slot, task_id) => {
                            let entry = FirstTurnHandoff { slot, task_id };
                            let want = if model.iter().any(|queued| queued.slot == slot) {
                                Ok(false)
                            } else if model.len() >= capacity {
                                Err(HandoffQueueFull)
                            } else {
                                model.push(entry);
                                Ok(true)
                            };
                            assert_eq!(queue.enqueue(entry), want, "{context}");
                        }
                        HandoffOp::Pop => {
                            let want = (!model.is_empty()).then(|| model.remove(0));
                            assert_eq!(queue.pop(), want, "{context}");
                        }
                        HandoffOp::Remove(slot) => {
                            let before = model.len();
                            model.retain(|queued| queued.slot != slot);
                            assert_eq!(queue.remove(slot), model.len() != before, "{context}");
                        }
                        HandoffOp::RemoveExact(slot, task_id) => {
                            let entry = FirstTurnHandoff { slot, task_id };
                            let want = model.iter().position(|queued| *queued == entry).map(|at| model.remove(at)).is_some();
                            assert_eq!(queue.remove_exact(entry), want, "{context}");
                        }
                    }
                    assert_eq!(queue.len(), model.len(), "{context}: len");
                    assert_eq!(queue.is_empty(), model.is_empty(), "{context}: is_empty");
                    assert_eq!(queue.front(), model.first().copied(), "{context}: front");
                }
                for want in model.drain(..) {
                    assert_eq!(queue.pop(), Some(want));
                }
                assert_eq!(queue.pop(), None);
                assert!(queue.is_empty());
            }
        }
    }
}

#[test]
fn slot_dir_publishes_each_chunk_once_and_reads_back() {
    const C: usize = 4;
    const D: usize = 3;
    let indices = [0usize, 3, 4, 7, 8, 11, 12, 100];
    for length in 0..=4u32 {
        for code in 0..(indices.len() as u64).pow(length) {
            let dir: AtomicDir<u64, C, D> = AtomicDir::new();
            let mut published = [false; D];
            let mut digits = code;
            let mut built = 0u64;
            for _ in 0..length {
                let index = indices[(digits % indices.len() as u64) as usize];
                digits /= indices.len() as u64;
                let ok = dir.ensure(index, || {
                    built += 1;
                    index as u64
                });
                assert_eq!(ok, index / C < D, "ensure({index})");
                if ok {
                    published[index / C] = true;
                }
                for probe in 0..(C * D + 2) {
                    assert_eq!(dir.get(probe).is_some(), probe / C < D && published[probe / C], "get({probe})");
                }
            }
            assert_eq!(dir.contiguous_chunks(), published.iter().take_while(|p| **p).count());
        }
    }
}
