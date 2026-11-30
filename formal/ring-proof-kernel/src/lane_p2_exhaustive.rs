//! Exhaustive-enumeration tests of lane_p2.
//!
//! Each test enumerates every input of a small domain through the shipped file
//! (`crate::lane_p2::kv::<source>`) and compares it with an independent oracle
//! written from the owner contract, never from the algorithm under test.

use crate::lane_p2::kv::p2_drain_ack::DrainAck;
use crate::lane_p2::kv::p2_retry_backoff::Backoff;
use crate::lane_p2::kv::p2_wake_audit::WakeAudit;
use std::vec::Vec;

/// Every sequence of up to six operations on a wake audit - a wait that ended
/// notified, expired short, or expired at the full backstop, then a read that
/// found the work finished or not - against the contract: a miss is reported
/// exactly once, by the first read after a full-backstop expiry that found the
/// work finished.
#[test]
fn wake_audit_matches_its_contract_for_every_wait_and_read_sequence() {
    #[derive(Clone, Copy, Debug)]
    enum Op {
        Wait { expired: bool, full: bool },
        Read { finished: bool },
    }
    const OPS: [Op; 6] = [
        Op::Wait { expired: false, full: true },
        Op::Wait { expired: true, full: false },
        Op::Wait { expired: true, full: true },
        Op::Wait { expired: false, full: false },
        Op::Read { finished: false },
        Op::Read { finished: true },
    ];
    let mut sequences: Vec<Vec<Op>> = std::vec![std::vec![]];
    let mut frontier = sequences.clone();
    for _ in 0..6 {
        let mut next = Vec::new();
        for prefix in &frontier {
            for op in OPS {
                let mut extended = prefix.clone();
                extended.push(op);
                next.push(extended);
            }
        }
        sequences.extend(next.iter().cloned());
        frontier = next;
    }
    assert!(sequences.len() > 50_000);
    for sequence in sequences {
        let mut audit = WakeAudit::new();
        // Oracle state: whether the latest wait was a full-backstop expiry that no
        // read has examined yet.
        let mut pending = false;
        for op in &sequence {
            match *op {
                Op::Wait { expired, full } => {
                    audit.after_wait(expired, if full { 1_000 } else { 400 }, 1_000);
                    pending = expired && full;
                }
                Op::Read { finished } => {
                    let expect = pending && finished;
                    assert_eq!(audit.observe(finished), expect, "{sequence:?}");
                    pending = false;
                }
            }
        }
    }
}

/// Every interleaving of up to eleven steps of a producer (enqueue one event, then
/// advance the sequence) and a drainer (sample the sequence, fetch, apply,
/// acknowledge), with the producer allowed to run between the drainer's sample
/// and its fetch: a skipped turn leaves only an event whose sequence bump is still pending, and every event is
/// applied exactly once and in order. Batch capacity is two.
#[test]
fn drain_ack_never_skips_with_queued_events_for_every_interleaving() {
    const CAPACITY: usize = 2;
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Enqueue,
        Bump,
        Sample,
        Fetch,
    }
    #[derive(Clone)]
    struct World {
        queue: Vec<u32>,
        published: u64,
        enqueued: u32,
        bumped: u32,
        sample: Option<u64>,
        in_turn: bool,
        applied: Vec<u32>,
    }
    fn step(world: &World, ack: &mut DrainAck, step: Step) -> Option<World> {
        let mut next = world.clone();
        match step {
            Step::Enqueue => {
                if next.enqueued >= 3 || next.enqueued > next.bumped {
                    return None;
                }
                next.queue.push(next.enqueued);
                next.enqueued += 1;
            }
            Step::Bump => {
                if next.bumped >= next.enqueued {
                    return None;
                }
                next.bumped += 1;
                next.published += 1;
            }
            Step::Sample => {
                if next.in_turn {
                    return None;
                }
                let sample = Some(next.published);
                if ack.is_current(sample) {
                    // Only an event whose bump has not happened yet may still be queued:
                    // its bump will move the sequence past this acknowledgement.
                    assert!(
                        next.queue.len() as u32 <= next.enqueued - next.bumped,
                        "a turn was skipped with an announced event queued: {:?}",
                        next.queue
                    );
                    next.sample = None;
                } else {
                    ack.begin_turn();
                    next.sample = sample;
                    next.in_turn = true;
                }
            }
            Step::Fetch => {
                if !next.in_turn {
                    return None;
                }
                let take = next.queue.len().min(CAPACITY);
                let batch: Vec<u32> = next.queue.drain(..take).collect();
                next.applied.extend_from_slice(&batch);
                ack.finish_turn(next.sample, batch.len(), CAPACITY);
                next.in_turn = false;
            }
        }
        Some(next)
    }
    // The acknowledgement lives inside `DrainAck`, so each path replays its steps
    // on a fresh cursor instead of cloning it.
    fn walk(path: &[Step]) -> Option<(World, DrainAck)> {
        let mut world = World {
            queue: Vec::new(),
            published: 0,
            enqueued: 0,
            bumped: 0,
            sample: None,
            in_turn: false,
            applied: Vec::new(),
        };
        let mut ack = DrainAck::new();
        for &s in path {
            world = step(&world, &mut ack, s)?;
        }
        Some((world, ack))
    }
    const STEPS: [Step; 4] = [Step::Enqueue, Step::Bump, Step::Sample, Step::Fetch];
    let mut frontier: Vec<Vec<Step>> = std::vec![std::vec![]];
    let mut checked = 0usize;
    for _ in 0..11 {
        let mut next = Vec::new();
        for prefix in &frontier {
            for s in STEPS {
                let mut path = prefix.clone();
                path.push(s);
                if let Some((world, _)) = walk(&path) {
                    checked += 1;
                    let mut seen = world.applied.clone();
                    seen.sort_unstable();
                    seen.dedup();
                    assert_eq!(seen.len(), world.applied.len(), "an event was applied twice");
                    assert!(world.applied.windows(2).all(|w| w[0] < w[1]), "events were reordered");
                    next.push(path);
                }
            }
        }
        frontier = next;
    }
    assert!(checked > 2_000, "the enumeration was too small: {checked}");
}

/// For every initial and cap up to 40 the delays are the doubling sequence
/// clamped to the cap, and a reset restores the initial delay.
#[test]
fn backoff_delays_double_to_the_cap_for_every_bound_pair() {
    for initial in 0..=40u64 {
        for cap in 0..=40u64 {
            let first = initial.max(1);
            let limit = cap.max(first);
            let mut backoff = Backoff::new(initial, cap);
            let mut expect = first;
            for _ in 0..10 {
                assert_eq!(backoff.next_delay_ms(), expect, "initial={initial} cap={cap}");
                expect = (expect * 2).min(limit);
            }
            backoff.reset();
            assert_eq!(backoff.next_delay_ms(), first);
        }
    }
}

#[test]
fn class_limit_matches_a_bounded_permit_count() {
    use crate::lane_p2::kv::p2_class_limit::ClassLimit;
    for limit in 0..=3 {
        for mask in 0..256u32 {
            let class = ClassLimit::new(limit);
            let mut permits = Vec::new();
            let (mut held, mut peak, mut refused) = (0, 0, 0);
            for step in 0..8 {
                if mask & (1 << step) == 0 {
                    let permit = class.try_acquire();
                    assert_eq!(permit.is_some(), held < limit);
                    if let Some(permit) = permit {
                        permits.push(permit);
                        held += 1;
                        peak = peak.max(held);
                    } else {
                        refused += 1;
                    }
                } else if permits.pop().is_some() {
                    held -= 1;
                }
                let stats = class.occupancy();
                assert_eq!((stats.in_flight, stats.high_water, stats.refused), (held, peak, refused));
            }
            drop(permits);
            assert_eq!(class.in_flight(), 0);
        }
    }
}

#[test]
fn bulk_plan_waits_only_on_an_incomplete_sample() {
    use crate::kani_src::bulk_plan::ChunkCursor;
    use core::cell::Cell;
    for chunks in 0..=8 {
        for initial_done in 0..=chunks {
            let cursor = ChunkCursor::new(chunks).unwrap();
            let wakes = Cell::new(0);
            let wake = |_: &core::sync::atomic::AtomicU32| wakes.set(wakes.get() + 1);
            for index in 0..initial_done {
                assert_eq!(cursor.claim(), Some(index));
                cursor.complete_and_wake(Ok(()), wake);
            }
            let mut parks = 0;
            cursor.wait_until_finished(|_, observed| {
                let index = initial_done + parks;
                assert_eq!(observed as usize, index);
                assert!(index < chunks, "parked on the terminal futex value");
                assert_eq!(cursor.claim(), Some(index));
                cursor.complete_and_wake(Ok(()), wake);
                parks += 1;
            });
            assert_eq!(parks, chunks - initial_done);
            assert_eq!(wakes.get(), usize::from(chunks != 0));
        }
    }
}

#[test]
fn pool_start_keeps_the_first_start_outcome_for_every_spawn_failure_position() {
    use crate::lane_p2::kv::p2_pool_start::PoolStart;
    use core::cell::Cell;
    for wanted in 0..=8 {
        for fail_at in 0..=wanted {
            let pool = PoolStart::new();
            let next = Cell::new(0);
            let wakes = Cell::new(0);
            let spawn = |index| {
                assert_eq!(index, next.get());
                next.set(index + 1);
                if index == fail_at { Err(11) } else { Ok(()) }
            };
            let wait = |_: &_, _| panic!("only the starter exists");
            assert_eq!(pool.ensure(wanted, spawn, wait, |_| wakes.set(wakes.get() + 1)), fail_at);
            assert_eq!(next.get(), wanted.min(fail_at + 1));
            assert_eq!(wakes.get(), 1);
            for later in 0..=8 {
                assert_eq!(pool.ensure(later, |_| panic!("respawn"), wait, |_| panic!("rewake")), fail_at);
            }
        }
    }
}

#[test]
fn read_pump_wake_publishes_each_submission_once() {
    use crate::lane_p2::kv::p2_read_pump_wake::{publish_submission, wait_until_read_work};
    use core::cell::Cell;
    for initial in 0..=8 {
        let mut in_flight = initial;
        let notifications = Cell::new(0);
        publish_submission(&mut in_flight, || notifications.set(notifications.get() + 1));
        assert_eq!(in_flight, initial + 1);
        assert_eq!(notifications.get(), 1);
        wait_until_read_work(in_flight, |count| *count != 0, |_| panic!("work is already visible"));
        for spurious in 0..=8u32 {
            let remaining = Cell::new(spurious);
            wait_until_read_work(0, |count| *count != 0, |mut count| {
                if let Some(next) = remaining.get().checked_sub(1) {
                    remaining.set(next);
                } else {
                    publish_submission(&mut count, || {});
                }
                count
            });
            assert_eq!(remaining.get(), 0);
        }
    }
}
