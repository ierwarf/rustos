//! State words of one pipeline stage thread: the slot generation
//! (`IDLE -> READY -> RUNNING -> DONE -> IDLE`) and the static stack it runs on
//! (`FREE -> BUSY -> FREE`).
//!
//! - **Owner:** `bulk_lanes::StageThreads` includes this file; the task pointer
//!   cell and the thread/stack syscalls stay there. The file holds only the
//!   atomic transitions so the ring-proof lane (`svc_stage_slot`) can run them
//!   unmodified under Kani, Loom and Shuttle.
//! - **Invariant:** one slot generation's task cell has at most one accessor at
//!   a time. The starter writes it only after claiming a FREE stack *and*
//!   observing IDLE; the stage thread reads it only after winning
//!   `READY -> RUNNING`; the joiner clears it only after `DONE`. A next start
//!   needs both the previous joiner's IDLE reset and the previous thread's FREE
//!   publication, in whichever order they happen.
//! - **Ordering:** `publish_ready` (Release) pairs with `begin_running`
//!   (Acquire CAS); `finish_done` (Release) pairs with `observe` (Acquire) in
//!   the joiner; `reset_idle` and `release_stack` (Release) pair with the
//!   Acquire CAS / load in `try_claim_stage_stack`.

use core::sync::atomic::{AtomicU32, Ordering};

pub(crate) const STAGE_IDLE: u32 = 0;
pub(crate) const STAGE_READY: u32 = 1;
pub(crate) const STAGE_RUNNING: u32 = 2;
pub(crate) const STAGE_DONE: u32 = 3;

pub(crate) const STACK_FREE: u32 = 0;
pub(crate) const STACK_BUSY: u32 = 1;

/// A worker's exit and its parent's join are independent acknowledgements.
/// FREE proves the old thread no longer uses the stack; IDLE proves join has
/// cleared its task pointer and can no longer reset the next generation.
pub(crate) fn try_claim_stage_stack(stack: &AtomicU32, stage: &AtomicU32) -> bool {
    if stack.compare_exchange(STACK_FREE, STACK_BUSY, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return false;
    }
    // Check after claiming the stack: an IDLE observation before the CAS could
    // precede an entire competing task generation and become stale.
    if stage.load(Ordering::Acquire) == STAGE_IDLE {
        true
    } else {
        stack.store(STACK_FREE, Ordering::Release);
        false
    }
}

/// The starter wrote the task cell; the stage thread may now take it.
pub(crate) fn publish_ready(stage: &AtomicU32) {
    stage.store(STAGE_READY, Ordering::Release);
}

/// The stage thread's claim of the generation the starter published. A failure
/// means the thread must not touch the task.
pub(crate) fn begin_running(stage: &AtomicU32) -> bool {
    stage
        .compare_exchange(STAGE_READY, STAGE_RUNNING, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
}

/// The stage thread finished with the task; the joiner may reclaim it.
pub(crate) fn finish_done(stage: &AtomicU32) {
    stage.store(STAGE_DONE, Ordering::Release);
}

/// One stage thread's whole use of its claimed generation: claim READY ->
/// RUNNING, make the thread fit (`fit`, e.g. scheduling demotion), run the task
/// with the verdict and store DONE. DONE is stored on *every* path after the
/// claim, including an unfit thread (the task then only hands the stage back),
/// because a joiner waits for exactly that store. Returns whether this thread
/// owned the generation; when it did not, the task never runs and no word is
/// written.
pub(crate) fn run_stage(stage: &AtomicU32, fit: impl FnOnce() -> bool, task: impl FnOnce(bool)) -> bool {
    if !begin_running(stage) {
        return false;
    }
    let fit = fit();
    task(fit);
    finish_done(stage);
    true
}

/// The joiner's view of the slot.
pub(crate) fn observe(stage: &AtomicU32) -> u32 {
    stage.load(Ordering::Acquire)
}

/// The joiner cleared the task cell after `DONE`.
pub(crate) fn reset_idle(stage: &AtomicU32) {
    stage.store(STAGE_IDLE, Ordering::Release);
}

/// The thread is gone (the exit path stores the same word with one asm store).
pub(crate) fn release_stack(stack: &AtomicU32) {
    stack.store(STACK_FREE, Ordering::Release);
}

/// `clone` refused: no thread exists, so the starter returns both words.
pub(crate) fn rollback_start(stage: &AtomicU32, stack: &AtomicU32) {
    reset_idle(stage);
    release_stack(stack);
}
