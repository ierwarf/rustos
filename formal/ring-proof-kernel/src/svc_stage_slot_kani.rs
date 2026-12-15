//! Kani harnesses for `services/vfsd/src/stage_slot.rs`: every single-threaded
//! step order of the slot and stack words. Interleavings are the Loom/Shuttle
//! tests in `svc_stage_slot_concurrency.rs`.
use core::sync::atomic::{AtomicU32, Ordering};
use rustos_kani_stubs::cas_u32;

use crate::kani_src::svc_stage_slot::{
    begin_running, finish_done, observe, publish_ready, release_stack, reset_idle, rollback_start,
    run_stage, try_claim_stage_stack, STACK_BUSY, STACK_FREE, STAGE_DONE, STAGE_IDLE, STAGE_READY,
    STAGE_RUNNING,
};

/// A start needs a FREE stack and an IDLE slot at once; a refusal leaves both
/// words exactly as they were.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU32::compare_exchange, cas_u32)]
fn stage_claim_needs_free_stack_and_idle_slot() {
    let stack_before: u32 = kani::any();
    let stage_before: u32 = kani::any();
    kani::assume(stack_before <= STACK_BUSY && stage_before <= STAGE_DONE);
    let stack = AtomicU32::new(stack_before);
    let stage = AtomicU32::new(stage_before);
    let claimed = try_claim_stage_stack(&stack, &stage);
    assert!(claimed == (stack_before == STACK_FREE && stage_before == STAGE_IDLE));
    assert!(stage.load(Ordering::Relaxed) == stage_before, "the slot word is never written by a claim");
    if claimed {
        assert!(stack.load(Ordering::Relaxed) == STACK_BUSY);
    } else {
        assert!(stack.load(Ordering::Relaxed) == stack_before, "a refusal returns the stack word unchanged");
    }
    kani::cover!(claimed);
    kani::cover!(!claimed && stack_before == STACK_FREE && stage_before == STAGE_DONE);
    kani::cover!(!claimed && stack_before == STACK_BUSY);
}

/// Only the published generation can be run, exactly once; a second runner or
/// one that races a rollback gets nothing.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU32::compare_exchange, cas_u32)]
fn stage_run_claim_is_exactly_once_from_ready() {
    let before: u32 = kani::any();
    kani::assume(before <= STAGE_DONE);
    let stage = AtomicU32::new(before);
    let first = begin_running(&stage);
    assert!(first == (before == STAGE_READY));
    assert!(observe(&stage) == if first { STAGE_RUNNING } else { before });
    assert!(!begin_running(&stage), "a generation is run at most once");
    kani::cover!(first);
    kani::cover!(!first);
}

/// A full generation: the next start is refused until the joiner's IDLE reset
/// *and* the thread's FREE publication have both happened, in either order.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU32::compare_exchange, cas_u32)]
fn stage_next_start_waits_for_join_and_exit() {
    let stack = AtomicU32::new(STACK_FREE);
    let stage = AtomicU32::new(STAGE_IDLE);
    assert!(try_claim_stage_stack(&stack, &stage));
    publish_ready(&stage);
    assert!(begin_running(&stage));
    finish_done(&stage);
    let exit_first: bool = kani::any();
    if exit_first {
        release_stack(&stack);
        assert!(!try_claim_stage_stack(&stack, &stage), "the unjoined generation blocks the next start");
        assert!(stack.load(Ordering::Relaxed) == STACK_FREE, "the refused claim returned the stack");
        reset_idle(&stage);
    } else {
        reset_idle(&stage);
        assert!(!try_claim_stage_stack(&stack, &stage), "the exiting thread still owns the stack");
        release_stack(&stack);
    }
    assert!(try_claim_stage_stack(&stack, &stage), "both acknowledgements make the slot reusable");
    kani::cover!(exit_first);
    kani::cover!(!exit_first);
}

/// A refused `clone` returns both words so the next start succeeds.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU32::compare_exchange, cas_u32)]
fn stage_rollback_restores_a_claimable_slot() {
    let stack = AtomicU32::new(STACK_FREE);
    let stage = AtomicU32::new(STAGE_IDLE);
    assert!(try_claim_stage_stack(&stack, &stage));
    publish_ready(&stage);
    rollback_start(&stage, &stack);
    assert!(stage.load(Ordering::Relaxed) == STAGE_IDLE && stack.load(Ordering::Relaxed) == STACK_FREE);
    assert!(try_claim_stage_stack(&stack, &stage));
    kani::cover!(true);
}

/// A stage thread that won the READY claim always stores DONE, whether or not
/// it is fit to run the stage (a failed scheduling demotion must not end the
/// thread before DONE: the joiner waits for exactly that store). The task runs
/// exactly once with the verdict of `fit`; a thread that did not win the claim
/// runs nothing and writes nothing.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(AtomicU32::compare_exchange, cas_u32)]
fn stage_run_always_reaches_done_even_when_unfit() {
    use core::cell::Cell;
    let before: u32 = kani::any();
    kani::assume(before <= STAGE_DONE);
    let fit: bool = kani::any();
    let stage = AtomicU32::new(before);
    let fit_calls = Cell::new(0u32);
    let task_calls = Cell::new(0u32);
    let task_saw = Cell::new(false);
    let ran = run_stage(
        &stage,
        || {
            fit_calls.set(fit_calls.get() + 1);
            fit
        },
        |verdict| {
            task_calls.set(task_calls.get() + 1);
            task_saw.set(verdict);
        },
    );
    assert!(ran == (before == STAGE_READY));
    if ran {
        assert!(stage.load(Ordering::Relaxed) == STAGE_DONE, "a claimed generation always ends DONE");
        assert!(fit_calls.get() == 1 && task_calls.get() == 1);
        assert!(task_saw.get() == fit, "the task learns whether the thread is fit");
    } else {
        assert!(stage.load(Ordering::Relaxed) == before, "an unclaimed word is untouched");
        assert!(fit_calls.get() == 0 && task_calls.get() == 0);
    }
    kani::cover!(ran && fit);
    kani::cover!(ran && !fit);
    kani::cover!(!ran);
}
