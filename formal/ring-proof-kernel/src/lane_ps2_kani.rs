//! Kani harnesses over the verbatim scheduler owner word (`lane_ps2::kv`).
//!
//! Kani models atomics sequentially and mis-reports `compare_exchange`, so the
//! harnesses that reach the in-place CAS carry the `cas_u64` stub. They prove
//! the wait-bit arithmetic for every packed word; interleavings are the
//! loom/shuttle tests' job.
use core::sync::atomic::AtomicU64;
use rustos_kani_stubs::cas_u64;

use crate::lane_ps2::kv::ps2_ownership::{
    BlockedReturn, RunOwnerSnapshot, RunOwnerState, RunOwnerWord, WaitCommitOutcome,
};

const GENERATION_SHIFT: u32 = 17;

/// Any raw word whose state is defined and whose generation is nonzero decodes
/// to a snapshot that encodes back to the same bits.
#[kani::proof]
fn owner_word_decode_then_encode_is_the_identity() {
    let raw: u64 = kani::any();
    kani::assume(raw & 0xf < 10);
    kani::assume(raw >> GENERATION_SHIFT != 0);
    let snapshot = RunOwnerSnapshot::decode(raw);
    assert!(snapshot.encode() == raw);
    kani::cover!(snapshot.wait_armed && snapshot.runnable);
    kani::cover!(snapshot.cpu.is_none());
}

fn any_word() -> (RunOwnerWord, RunOwnerSnapshot) {
    let raw: u64 = kani::any();
    kani::assume(raw & 0xf < 10);
    kani::assume(raw >> GENERATION_SHIFT != 0);
    let snapshot = RunOwnerSnapshot::decode(raw);
    (RunOwnerWord::from_snapshot(snapshot), snapshot)
}

/// A commit of any word: it commits exactly an armed, runnable `Running` word,
/// moving it to not-runnable and not-armed with the reason kind kept, reports a
/// lost race exactly for an unarmed runnable `Running` word, and writes nothing
/// otherwise.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(AtomicU64::compare_exchange, cas_u64)]
fn owner_word_commit_wait_commits_exactly_an_armed_running_word() {
    let (word, start) = any_word();
    let outcome = word.commit_wait();
    let end = word.load();
    let live = start.state == RunOwnerState::Running && start.runnable;
    let editable = !start.state.is_terminal() && start.state != RunOwnerState::Dormant;
    if editable && live && start.wait_armed {
        assert!(outcome == WaitCommitOutcome::Committed);
        assert!(!end.runnable && !end.wait_armed && end.wait_reason_kind == start.wait_reason_kind);
    } else if editable && live {
        assert!(outcome == WaitCommitOutcome::WakeWon);
        assert!(end == start);
    } else {
        assert!(outcome == WaitCommitOutcome::InvalidOwner);
        assert!(end == start);
    }
    assert!(end.state == start.state && end.cpu == start.cpu && end.generation == start.generation);
    kani::cover!(outcome == WaitCommitOutcome::Committed);
    kani::cover!(outcome == WaitCommitOutcome::WakeWon);
}

/// A wake of any word clears the arm and the reason kind and restores run
/// intent exactly where the state holds custody; custody never changes, and an
/// inactive pair member or settled word is left alone.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(AtomicU64::compare_exchange, cas_u64)]
fn owner_word_wake_clears_the_wait_and_restores_intent() {
    let (word, start) = any_word();
    word.wake_wait_locked();
    let end = word.load();
    let editable = !start.state.is_terminal() && start.state != RunOwnerState::Dormant;
    if editable && start.state != RunOwnerState::Paired {
        assert!(!end.wait_armed && end.wait_reason_kind == 0);
        assert!(end.runnable == (start.runnable || start.state.holds_run_custody()));
    } else {
        assert!(end == start);
    }
    assert!(end.state == start.state && end.cpu == start.cpu && end.generation == start.generation);
    kani::cover!(editable && start.state == RunOwnerState::Running && !start.runnable);
    kani::cover!(start.state == RunOwnerState::Paired);
}

/// The commit/wake orders of one armed wait: a wake after the commit but before
/// the return raises the intent again, so the return takes the local path; a
/// wake after the return finds `Blocked` (its clear leaves the intent down and
/// only the claim publishes it); a wake before the commit makes the commit
/// refuse to sleep.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(AtomicU64::compare_exchange, cas_u64)]
fn owner_word_commit_and_wake_are_ordered_by_the_arm_bit() {
    let kind: u8 = kani::any();
    kani::assume(kind != 0 && kind < 8);
    let armed = RunOwnerSnapshot::new(RunOwnerState::Running, Some(0), 1).with_wait(true, kind);

    let wake_between = RunOwnerWord::from_snapshot(armed);
    assert!(wake_between.commit_wait() == WaitCommitOutcome::Committed);
    wake_between.wake_wait_locked();
    let end = wake_between.load();
    assert!(end.state == RunOwnerState::Running && end.runnable && !end.wait_armed);
    assert!(wake_between.return_blocked(0, 0, true, |_| {}, |_, _| {}) == BlockedReturn::Local);

    let wake_after_return = RunOwnerWord::from_snapshot(armed);
    assert!(wake_after_return.commit_wait() == WaitCommitOutcome::Committed);
    assert!(
        wake_after_return.return_blocked(0, 0, true, |_| {}, |_, _| {})
            == BlockedReturn::Blocked { was_runnable: false }
    );
    wake_after_return.wake_wait_locked();
    let end = wake_after_return.load();
    assert!(end.state == RunOwnerState::Blocked && !end.runnable && !end.wait_armed);
    assert!(end.wait_reason_kind == 0);

    let wake_first = RunOwnerWord::from_snapshot(armed);
    wake_first.wake_wait_locked();
    assert!(wake_first.commit_wait() == WaitCommitOutcome::WakeWon);
    let end = wake_first.load();
    assert!(end.state == RunOwnerState::Running && end.runnable && !end.wait_armed);
    kani::cover!(kind == 3);
}

/// Cancellation succeeds only while the arm is still an uncommitted Current
/// wait, and never changes custody, run intent, or a committed wait's kind.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(AtomicU64::compare_exchange, cas_u64)]
fn owner_word_cancel_consumes_only_a_live_current_arm() {
    let (word, start) = any_word();
    let cancelled = word.try_cancel_arm();
    let valid = start.state == RunOwnerState::Running && start.runnable && start.wait_armed;
    assert!(cancelled == valid);
    let expected = if valid { start.with_wait(false, 0) } else { start };
    assert!(word.load() == expected);
    kani::cover!(cancelled);
    kani::cover!(!cancelled && start.state == RunOwnerState::Running && !start.runnable);
}
