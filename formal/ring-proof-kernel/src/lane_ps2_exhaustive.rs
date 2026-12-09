//! Exhaustive enumeration of the scheduler wait protocol (`lane_ps2::kv`):
//! every owner word the packed encoding can name, every wait operation, and
//! every interleaving of the blocker's commit/return with the waker's
//! clear/claim, replayed against an independent abstract specification.

use crate::lane_ps2::kv::ps2_ownership::{
    BlockedReturn, BlockedWake, DutyKind, OwnerEvent, RunOwnerSnapshot, RunOwnerState,
    RunOwnerWord, WaitCommitOutcome,
};
use crate::lane_ps2::kv::ps2_wait_protocol::{self as wait, new_wait_epoch_leaf};
use core::sync::atomic::{AtomicU64, Ordering};

const ALL_STATES: [RunOwnerState; 10] = [
    RunOwnerState::Dormant,
    RunOwnerState::Local,
    RunOwnerState::RemoteQueued,
    RunOwnerState::Running,
    RunOwnerState::Migrating,
    RunOwnerState::Blocked,
    RunOwnerState::Retiring,
    RunOwnerState::Retired,
    RunOwnerState::DirectHandoff,
    RunOwnerState::Paired,
];

/// Every state, cpu, intent, reason kind and arm bit at a few generations.
fn all_snapshots() -> impl Iterator<Item = RunOwnerSnapshot> {
    ALL_STATES.into_iter().flat_map(|state| {
        [None, Some(0usize), Some(3), Some(254)].into_iter().flat_map(move |cpu| {
            [1u64, 2, 0xffff, 0x1_0000, (u64::MAX >> 17)].into_iter().flat_map(move |generation| {
                [false, true].into_iter().flat_map(move |runnable| {
                    [false, true].into_iter().flat_map(move |armed| {
                        (0u8..8).map(move |kind| RunOwnerSnapshot {
                            state,
                            cpu,
                            generation,
                            runnable,
                            wait_reason_kind: kind,
                            wait_armed: armed,
                        })
                    })
                })
            })
        })
    })
}

/// The packed encoding is a bijection on the fields it names.
#[test]
fn owner_word_encoding_round_trips_every_field_combination() {
    let mut seen = 0u32;
    for snapshot in all_snapshots() {
        let raw = snapshot.encode();
        assert!(RunOwnerSnapshot::decode(raw) == snapshot, "round trip lost {snapshot:?}");
        seen += 1;
    }
    assert_eq!(seen, 10 * 4 * 5 * 2 * 2 * 8);
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Arm,
    Cancel,
    Commit,
    Wake,
}

/// The specification of one wait operation on an owner word: the word it
/// leaves and the boolean/outcome it reports, written from the contract in
/// `protocol.rs` / `ownership.rs`, not from the code.
fn expected(snapshot: RunOwnerSnapshot, op: Op) -> (RunOwnerSnapshot, u8) {
    let editable = !matches!(
        snapshot.state,
        RunOwnerState::Dormant | RunOwnerState::Retiring | RunOwnerState::Retired
    );
    match op {
        // 1: armed, 0: refused
        Op::Arm => {
            if editable && snapshot.state == RunOwnerState::Running && snapshot.runnable {
                (RunOwnerSnapshot { wait_armed: true, wait_reason_kind: 1, ..snapshot }, 1)
            } else {
                (snapshot, 0)
            }
        }
        Op::Cancel => {
            if editable && (snapshot.wait_armed || snapshot.wait_reason_kind != 0) {
                (RunOwnerSnapshot { wait_armed: false, wait_reason_kind: 0, ..snapshot }, 1)
            } else {
                (snapshot, 1)
            }
        }
        // 0 invalid owner, 1 committed, 2 wake won
        Op::Commit => {
            if !editable || snapshot.state != RunOwnerState::Running || !snapshot.runnable {
                (snapshot, 0)
            } else if !snapshot.wait_armed {
                (snapshot, 2)
            } else {
                (RunOwnerSnapshot { runnable: false, wait_armed: false, ..snapshot }, 1)
            }
        }
        Op::Wake => {
            if !editable || snapshot.state == RunOwnerState::Paired {
                (snapshot, 1)
            } else {
                let runnable = snapshot.runnable || snapshot.state.holds_run_custody();
                (
                    RunOwnerSnapshot { runnable, wait_armed: false, wait_reason_kind: 0, ..snapshot },
                    1,
                )
            }
        }
    }
}

fn apply(word: &RunOwnerWord, op: Op) -> u8 {
    match op {
        Op::Arm => u8::from(word.publish_wait_arm(1)),
        Op::Cancel => {
            word.clear_wait_arm();
            1
        }
        Op::Commit => match word.commit_wait() {
            WaitCommitOutcome::InvalidOwner => 0,
            WaitCommitOutcome::Committed => 1,
            WaitCommitOutcome::WakeWon => 2,
        },
        Op::Wake => {
            word.wake_wait_locked();
            1
        }
    }
}

/// Every operation sequence of length three from every owner word equals the
/// specification step by step; no operation changes state, cpu or generation.
#[test]
fn owner_word_wait_operations_match_the_specification_for_every_word() {
    let ops = [Op::Arm, Op::Cancel, Op::Commit, Op::Wake];
    for start in all_snapshots().filter(|s| s.generation <= 2) {
        for a in ops {
            for b in ops {
                for c in ops {
                    let word = RunOwnerWord::from_snapshot(start);
                    let mut model = start;
                    for op in [a, b, c] {
                        let (next, result) = expected(model, op);
                        assert_eq!(apply(&word, op), result, "{op:?} result from {model:?}");
                        model = next;
                        assert!(word.load() == model, "{op:?} left {:?} want {model:?}", word.load());
                        assert!(
                            model.state == start.state
                                && model.cpu == start.cpu
                                && model.generation == start.generation,
                            "custody changed in place"
                        );
                    }
                }
            }
        }
    }
}

/// The wake of a task by owner state: only `Blocked` is claimed, into `Local`
/// at the next generation with the wait cleared; every other state is answered
/// without a write.
#[test]
fn blocked_wake_claims_only_a_blocked_task_and_advances_the_generation() {
    for start in all_snapshots().filter(|s| s.generation <= 2 && s.cpu != Some(254)) {
        let word = RunOwnerWord::from_snapshot(start);
        let outcome = word.claim_blocked_wake(0, 1, |_| {}, |_, _| {});
        match (start.state, outcome) {
            (RunOwnerState::Blocked, BlockedWake::Claimed(committed)) => {
                let next = committed.next;
                assert!(
                    next.state == RunOwnerState::Local
                        && next.cpu == Some(1)
                        && next.generation == start.generation + 1
                        && !next.wait_armed
                        && next.wait_reason_kind == 0,
                    "claim produced {next:?} from {start:?}"
                );
                assert!(word.load() == next);
                committed.into_duty().discharge(DutyKind::RunQueue);
            }
            (
                RunOwnerState::Local
                | RunOwnerState::RemoteQueued
                | RunOwnerState::Running
                | RunOwnerState::DirectHandoff,
                BlockedWake::AlreadyOwned { cpu },
            ) => {
                assert!(cpu == start.cpu);
                assert!(word.load() == start);
            }
            (RunOwnerState::Paired, BlockedWake::Paired { cpu, generation }) => {
                assert!(cpu == start.cpu && generation == start.generation);
                assert!(word.load() == start);
            }
            (
                RunOwnerState::Dormant
                | RunOwnerState::Retiring
                | RunOwnerState::Retired
                | RunOwnerState::Migrating,
                BlockedWake::Rejected,
            ) => assert!(word.load() == start),
            (state, _) => panic!("wake of {state:?} answered unexpectedly"),
        }
    }
}

/// Every interleaving of the blocker (`commit`, `return`) with the waker
/// (`clear`, `claim`) of one armed wait, with and without a local return: the
/// task is never left `Blocked`, `armed` or without run intent.
#[test]
fn wait_commit_return_and_wake_never_strand_the_task_in_any_interleaving() {
    // Orders of the four steps keeping commit < return and clear < claim.
    let orders: [[u8; 4]; 6] =
        [[0, 1, 2, 3], [0, 2, 1, 3], [0, 2, 3, 1], [2, 0, 1, 3], [2, 0, 3, 1], [2, 3, 0, 1]];
    for allow_local in [true, false] {
        for order in orders {
            let owner = RunOwnerWord::from_snapshot(RunOwnerSnapshot::new(
                RunOwnerState::Running,
                Some(0),
                7,
            ));
            let epoch = new_wait_epoch_leaf();
            let (reason, since) = (AtomicU64::new(0), AtomicU64::new(0));
            assert!(wait::try_publish_arm(&owner, &epoch, &reason, 1, 0));
            let mut committed = false;
            for step in order {
                match step {
                    0 => committed = owner.commit_wait() == WaitCommitOutcome::Committed,
                    1 if committed => {
                        match owner.return_blocked(0, 0, allow_local, |_| {}, |_, _| {}) {
                            BlockedReturn::Blocked { was_runnable: true } => {
                                if let BlockedWake::Claimed(claim) =
                                    owner.claim_blocked_wake(0, 0, |_| {}, |_, _| {})
                                {
                                    claim.into_duty().discharge(DutyKind::RunQueue);
                                }
                            }
                            BlockedReturn::Blocked { was_runnable: false }
                            | BlockedReturn::Local
                            | BlockedReturn::Terminal => {}
                        }
                    }
                    1 => {}
                    2 => assert!(wait::clear_wake(&owner, &epoch, &reason, &since)),
                    _ => {
                        if let BlockedWake::Claimed(claim) =
                            owner.claim_blocked_wake(1, 1, |_| {}, |_, _| {})
                        {
                            claim.into_duty().discharge(DutyKind::RunQueue);
                        }
                    }
                }
            }
            let end = owner.load();
            assert!(
                end.state != RunOwnerState::Blocked && end.runnable && !end.wait_armed,
                "order {order:?} local {allow_local} stranded {end:?}"
            );
            assert_eq!(reason.load(Ordering::Relaxed), 0, "reason payload outlived the wake");
        }
    }
}

/// An arm is refused, without touching the reason payload or the word, while a
/// typed wake is pending, once the epoch serial is exhausted, and for a task
/// that is not `Running` with intent; a refused arm restores the old reason id.
#[test]
fn wait_arm_refusals_leave_the_word_and_the_reason_payload_untouched() {
    let running = RunOwnerSnapshot::new(RunOwnerState::Running, Some(0), 3);

    let owner = RunOwnerWord::from_snapshot(running);
    let epoch = new_wait_epoch_leaf();
    let reason = AtomicU64::new(41);
    epoch.lock().pending = Some(0);
    assert!(!wait::try_publish_arm(&owner, &epoch, &reason, 1, 9));
    assert!(owner.load() == running && reason.load(Ordering::Relaxed) == 41);
    epoch.lock().pending = None;

    epoch.lock().serial = u64::MAX;
    assert!(!wait::try_publish_arm(&owner, &epoch, &reason, 1, 9));
    assert!(owner.load() == running && reason.load(Ordering::Relaxed) == 41);
    epoch.lock().serial = 0;

    let not_runnable = RunOwnerSnapshot::new(RunOwnerState::Running, Some(0), 3).with_runnable(false);
    let owner = RunOwnerWord::from_snapshot(not_runnable);
    assert!(!wait::try_publish_arm(&owner, &epoch, &reason, 1, 9));
    assert!(owner.load() == not_runnable);
    assert_eq!(reason.load(Ordering::Relaxed), 41, "refused arm kept its payload write");
    assert_eq!(epoch.lock().serial, 0, "a refused arm must not invalidate a live epoch");

    let owner = RunOwnerWord::from_snapshot(running);
    assert!(wait::try_publish_arm(&owner, &epoch, &reason, 1, 9));
    assert!(owner.load().wait_armed && reason.load(Ordering::Relaxed) == 9);
    assert_eq!(epoch.lock().serial, 1, "a published arm owns the next epoch");
}

/// The custody table keeps every blocked-return and wake row: `ReturnBlocked`
/// keeps the wait kind and clears intent, `WakeLocal` clears the wait.
#[test]
fn return_blocked_publishes_the_next_generation_and_keeps_the_wait_kind() {
    for kind in 0u8..8 {
        let committed = RunOwnerSnapshot::new(RunOwnerState::Running, Some(2), 5)
            .with_runnable(false)
            .with_wait(false, kind);
        let word = RunOwnerWord::from_snapshot(committed);
        let outcome = word.return_blocked(0, 2, true, |_| {}, |_, _| {});
        assert!(outcome == BlockedReturn::Blocked { was_runnable: false });
        let end = word.load();
        assert!(
            end.state == RunOwnerState::Blocked
                && end.cpu.is_none()
                && end.generation == 6
                && !end.runnable
                && end.wait_reason_kind == kind
                && !end.wait_armed
        );
        // a raised intent turns a local return into the queue path, untouched
        let raised = committed.with_runnable(true);
        let word = RunOwnerWord::from_snapshot(raised);
        assert!(word.return_blocked(0, 2, true, |_| {}, |_, _| {}) == BlockedReturn::Local);
        assert!(word.load() == raised);
        // the exit path: Withdraw is a table row from every live state
        let word = RunOwnerWord::from_snapshot(raised);
        let done = word
            .transition(0, raised, OwnerEvent::Withdraw, None, |_, _| {})
            .ok()
            .expect("withdraw row");
        let _ = done.settled();
        assert!(word.return_blocked(0, 2, true, |_| {}, |_, _| {}) == BlockedReturn::Terminal);
    }
}
