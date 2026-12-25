//! Parallel storaged bulk-read lanes and the snapshot pipeline's stage threads.
//!
//! - **Owner:** vfsd owns how a big range is split across storaged calls;
//!   storaged owns caching and read-ahead of the device (`read_engine`).
//! - **Why:** one bulk read is a synchronous IPC call of just under 64 KiB, so a
//!   single caller pays the whole call and wake-up latency per chunk even when
//!   storaged answers from cache. Several lanes keep several calls in flight and
//!   overlap that latency.
//! - **Shape:** a caller builds one [`LaneJob`] on its own stack (a
//!   `ChunkCursor` plus the geometry of its buffer), publishes it in a free
//!   [`JobSlot`], runs a lane itself and waits until every chunk completed.
//!   Helper threads scan the slots, pin a published job and claim chunk indexes
//!   from its cursor, so adjacent chunks are read concurrently and the device
//!   sees one near-sequential stream. Chunks are disjoint ranges of the
//!   caller's buffer.
//! - **Concurrency:** `JOB_SLOTS` jobs run at once and the helpers serve
//!   whichever has unclaimed chunks. Only when every slot is taken does a read
//!   fall back to the caller's own thread (it never waits for a slot).
//! - **Lifetime:** the job lives in the caller's frame. A slot's `state` word
//!   holds a `PUBLISHED` bit and a pin count; a helper pins with one CAS that
//!   fails once the bit is gone, and the caller unpublishes then waits for the
//!   pin count to reach zero before returning, so no helper can touch a job
//!   after its frame is gone. The caller also never returns before every
//!   claimed chunk completed, including after an error.
//! - **Read-ahead:** none lives here. A sequential stream is overlapped by the
//!   snapshot pipeline (`vfsd::snapshot_pipeline`), which keeps whole windows
//!   in flight in its own bounded ring and reads each directly into its slot, so
//!   there is no private lookahead buffer, no extra copy, and no cached bytes
//!   that a volume write could make stale (every window is read under the
//!   source's own revalidation, and a write after the read invalidates the
//!   read map that the snapshot commit re-checks).
//! - **Stage threads:** the pipeline's writer and hasher stages run on transient
//!   threads (`StageThreads`) cloned onto a free static stack for one stage and
//!   gone when it ends, so an idle vfsd holds no stage thread (a service thread
//!   is a slot of the machine-wide task table that applications are admitted
//!   against).
//! - **Context:** lanes and stages are worker threads, never the receive owner.
//!   Lanes use only storaged IPC and kernel-direct futexes, so no lane can wait
//!   on syscalld.
//! - **Failure:** the first chunk error aborts unclaimed chunks and is
//!   returned; a lane pool that cannot start is reported as unavailable and
//!   callers read sequentially (stages then run on the snapshot thread).
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, StoragedBulkReadResponse,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK,
    COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED,
};
use vfsd::bulk_plan::{chunk_bytes, chunk_count, chunk_span, is_parallel_read, ChunkCursor};
use vfsd::pool_start::PoolStart;
use vfsd::snapshot_pipeline::{StageHost, StageStart, StageToken};

use super::block::{
    call_storaged_bulk, call_storaged_read_staged, storage_request, ReadStage, ReadStageSlotGuard,
};
use super::futex_park::{futex_wait, futex_wake, PARK_BACKSTOP_NS};

/// Helper threads; the caller is one more lane.
const HELPER_LANES: usize = 3;
/// Reads that can be in flight at once before one falls back to its own thread.
const JOB_SLOTS: usize = 4;
const THREAD_STACK_BYTES: usize = 128 * 1024;
const RESPONSE_WORDS: usize = size_of::<StoragedBulkReadResponse>().div_ceil(size_of::<u64>());
// timing(park): idle helper futex park; a publish bumps WORK and wakes it, so the bound only covers a lost wake
const HELPER_IDLE_WAIT_NS: i64 = 100_000_000;
/// Short bounded spin before parking so helpers stay hot across back-to-back
/// 4 MiB snapshot windows (~15-30 us gap) without futex sleep/wake churn.
// timing(park): spin count (not a time) that keeps helpers hot across back-to-back windows before they park
const HELPER_SPIN_BEFORE_PARK: u32 = 512;
/// Short spin while waiting for a just-completed helper to drop its pin.
// timing(park): spin count (not a time) while a just-completed helper drops its pin before the caller parks
const RETIRE_SPIN_BEFORE_PARK: u32 = 128;
/// Backstop for every park: a lost wake costs this much latency, never progress.
// timing(park): futex backstop for every lane park (the shared vfsd backstop); a wake ends it at once
const PARK_NS: i64 = PARK_BACKSTOP_NS;

/// Pipeline stage stacks: two stages per snapshot, two snapshots at a time.
const STAGE_THREADS: usize = 4;
/// Highest waiter count a wake needs to reach (caller plus both stages).
const MAX_WAITERS: usize = 4;

#[repr(C, align(16))]
struct ThreadStack([u8; THREAD_STACK_BYTES]);

struct LaneResponse(UnsafeCell<[u64; RESPONSE_WORDS]>);

// SAFETY: each helper owns exactly one response slot, chosen once at entry from
// `NEXT_LANE`; no two threads share a slot.
unsafe impl Sync for LaneResponse {}

static mut LANE_STACKS: [ThreadStack; HELPER_LANES] =
    [const { ThreadStack([0; THREAD_STACK_BYTES]) }; HELPER_LANES];
static LANE_RESPONSES: [LaneResponse; HELPER_LANES] =
    [const { LaneResponse(UnsafeCell::new([0; RESPONSE_WORDS])) }; HELPER_LANES];
static NEXT_LANE: AtomicUsize = AtomicUsize::new(0);
static mut STAGE_STACKS: [ThreadStack; STAGE_THREADS] =
    [const { ThreadStack([0; THREAD_STACK_BYTES]) }; STAGE_THREADS];

/// The lane pool: lazily started, never stopped. Its threads are process-
/// lifetime by design: their stacks are static memory, they park on a futex
/// when idle, and no job or buffer is owned by them beyond one claimed chunk,
/// so there is nothing to tear down.
static LANE_POOL: PoolStart = PoolStart::new();

/// One read: the caller's buffer split into storaged-call-sized chunks.
struct LaneJob {
    cursor: ChunkCursor,
    disk: u32,
    generation: u64,
    base_lba: u64,
    block_size: usize,
    chunk_blocks: u64,
    chunk_bytes: usize,
    out_ptr: *mut u8,
    out_len: usize,
    /// End of the operation this read serves (`CLOCK_MONOTONIC` ns, 0 = none).
    operation_end_ns: u64,
    /// Shared double-buffered read stage when running `DVM_BLOCK_READ_STAGED`.
    stage: Option<alloc::sync::Arc<ReadStage>>,
}

// Loom supplies a non-const constructor for the same slot implementation.
macro_rules! slot_constructor {
    () => {
        pub(super) const fn new() -> Self {
            Self {
                owned: AtomicBool::new(false),
                state: AtomicU32::new(0),
                job: AtomicPtr::new(core::ptr::null_mut()),
            }
        }
    };
}
#[path = "bulk_lanes_slot.rs"]
mod bulk_lanes_slot;
use bulk_lanes_slot::*;

static JOB_SLOTS_TABLE: [JobSlot; JOB_SLOTS] = [const { JobSlot::new() }; JOB_SLOTS];
/// Bumped on every publish; idle helpers park on it.
static WORK: AtomicU32 = AtomicU32::new(0);

/// Reads `out` (a whole number of blocks starting at `lba`) through parallel
/// lanes. `None` means lanes are unavailable right now and the caller must read
/// sequentially; the buffer is untouched in that case.
pub(super) fn read_parallel(
    disk: u32,
    generation: u64,
    block_size: usize,
    chunk_blocks: u64,
    lba: u64,
    out: &mut [u8],
    caller_response: &mut [u64],
    operation_end_ns: u64,
) -> Option<Result<(), i32>> {
    if !is_parallel_read(block_size, chunk_blocks, out.len()) {
        return None;
    }
    let chunk_bytes = chunk_bytes(block_size, chunk_blocks)?;
    let cursor = ChunkCursor::new(chunk_count(out.len(), chunk_bytes))?;
    if !ensure_helpers() {
        return None;
    }
    let slot = JOB_SLOTS_TABLE.iter().find_map(JobSlot::reserve)?;
    let job = LaneJob {
        cursor,
        disk,
        generation,
        base_lba: lba,
        block_size,
        chunk_blocks,
        chunk_bytes,
        out_ptr: out.as_mut_ptr(),
        out_len: out.len(),
        operation_end_ns,
        stage: None,
    };
    slot.with_job(&job, || {
        WORK.fetch_add(1, Ordering::Release);
        futex_wake(&WORK, HELPER_LANES);
        let mut caller_request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK);
        run_lane(&job, &mut caller_request, caller_response);
        job.cursor
            .wait_until_finished(|word, expected| futex_wait(word, expected, PARK_NS));
    });
    let error = job.cursor.error();
    Some(if error == 0 { Ok(()) } else { Err(error) })
}

/// Reads `out` in `chunk_blocks` (`1 MiB`) pieces through the shared
/// `ReadStage` (`STORAGED_READ_STAGE_SLOTS` disjoint slots): the caller holds
/// `caller_slot` and helper lanes claim the remaining slots so a `4 MiB`
/// snapshot window stays in flight in one wave. Degrades cleanly to fewer
/// slots if helpers or job slots are unavailable.
#[allow(clippy::too_many_arguments)]
pub(super) fn read_staged_parallel(
    stage: &alloc::sync::Arc<ReadStage>,
    caller_slot: ReadStageSlotGuard<'_>,
    disk: u32,
    generation: u64,
    block_size: usize,
    chunk_blocks: u64,
    lba: u64,
    out: &mut [u8],
    wait_end_ns: u64,
) -> Result<(), i32> {
    let chunk_bytes = chunk_bytes(block_size, chunk_blocks).ok_or(super::EINVAL)?;
    let cursor = ChunkCursor::new(chunk_count(out.len(), chunk_bytes)).ok_or(super::EINVAL)?;
    let job = LaneJob {
        cursor,
        disk,
        generation,
        base_lba: lba,
        block_size,
        chunk_blocks,
        chunk_bytes,
        out_ptr: out.as_mut_ptr(),
        out_len: out.len(),
        operation_end_ns: wait_end_ns,
        stage: Some(alloc::sync::Arc::clone(stage)),
    };
    let slot = if ensure_helpers() {
        JOB_SLOTS_TABLE.iter().find_map(JobSlot::reserve)
    } else {
        None
    };
    if let Some(slot) = slot {
        slot.with_job(&job, || {
            WORK.fetch_add(1, Ordering::Release);
            // Caller holds one slot; wake one helper per remaining stage slot
            // (bounded by `HELPER_LANES`) so a 4 MiB window fills in one wave.
            let extra_helpers =
                rustos_user_abi::syscall::STORAGED_READ_STAGE_SLOTS
                    .saturating_sub(1)
                    .min(HELPER_LANES);
            futex_wake(&WORK, extra_helpers);
            let mut caller_request =
                storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED);
            run_staged_lane(&job, stage, &caller_slot, &mut caller_request);
            job.cursor
                .wait_until_finished(|word, expected| futex_wait(word, expected, PARK_NS));
        });
    } else {
        let mut caller_request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED);
        run_staged_lane(&job, stage, &caller_slot, &mut caller_request);
    }
    let error = job.cursor.error();
    if error == 0 { Ok(()) } else { Err(error) }
}

fn run_staged_lane(
    job: &LaneJob,
    stage: &alloc::sync::Arc<ReadStage>,
    stage_slot: &ReadStageSlotGuard<'_>,
    request: &mut CommercialMaxProtocolRequest,
) {
    while let Some(index) = job.cursor.claim() {
        let result = if job.cursor.error() == 0 {
            let (offset, len) = chunk_span(index, job.chunk_bytes, job.out_len);
            let chunk_lba = job.base_lba + index as u64 * job.chunk_blocks;
            let block_count = (len / job.block_size) as u64;
            // SAFETY: chunk indexes are claimed exactly once so lanes touch
            // disjoint ranges of `out`, which stays borrowed until completion.
            let chunk = unsafe { core::slice::from_raw_parts_mut(job.out_ptr.add(offset), len) };
            call_storaged_read_staged(
                stage,
                stage_slot,
                request,
                job.disk,
                job.generation,
                chunk_lba,
                block_count,
                chunk,
                job.operation_end_ns,
            )
        } else {
            Ok(())
        };
        job.cursor
            .complete_and_wake(result, |word| futex_wake(word, 1));
    }
}

/// Claims and reads chunks of `job` until none are left.
/// `request` is pre-initialized with the calling thread's PID/TID so each chunk
/// updates only `arg0..=arg2` instead of zeroing 4 KiB and invoking `gettid`.
fn run_lane(job: &LaneJob, request: &mut CommercialMaxProtocolRequest, response: &mut [u64]) {
    request.header.set_storaged_disk(job.disk);
    request.arg0 = job.generation;
    while let Some(index) = job.cursor.claim() {
        let result = if job.cursor.error() == 0 {
            read_chunk(job, index, request, response)
        } else {
            // A claimed chunk is always completed, but not read after an error.
            Ok(())
        };
        job.cursor.complete_and_wake(result, |word| futex_wake(word, 1));
    }
}

fn read_chunk(
    job: &LaneJob,
    index: usize,
    request: &mut CommercialMaxProtocolRequest,
    response: &mut [u64],
) -> Result<(), i32> {
    let (offset, len) = chunk_span(index, job.chunk_bytes, job.out_len);
    request.arg1 = job.base_lba + index as u64 * job.chunk_blocks;
    request.arg2 = (len / job.block_size) as u64;
    // SAFETY: the chunk is a range of the caller's buffer, which stays borrowed
    // by `read_parallel` until every chunk completed and the slot is retired,
    // and chunk indexes are claimed exactly once so no two lanes hold the same
    // bytes.
    let chunk = unsafe { core::slice::from_raw_parts_mut(job.out_ptr.add(offset), len) };
    call_storaged_bulk(request, job.operation_end_ns, chunk, response)
}

fn ensure_helpers() -> bool {
    LANE_POOL.ensure(HELPER_LANES, |index| {
        // SAFETY: computes one static stack's one-past-the-end address without
        // dereferencing it; `PoolStart::ensure` spawns each index once.
        let stack_top = unsafe {
            core::ptr::addr_of_mut!(LANE_STACKS[index])
                .cast::<u8>()
                .add(THREAD_STACK_BYTES) as u64
        };
        super::snapshot_worker::spawn_thread_on_stack(stack_top, lane_entry)
    },
    |word, expected| futex_wait(word, expected, PARK_NS),
    |word| futex_wake(word, usize::MAX >> 33),
    ) != 0
}

extern "C" fn lane_entry() -> ! {
    let lane = NEXT_LANE.fetch_add(1, Ordering::AcqRel) % HELPER_LANES;
    // SAFETY: `lane` is unique to this helper (see `LaneResponse`).
    let response = unsafe { &mut *LANE_RESPONSES[lane].0.get() };
    // Initialize request envelopes once per helper thread so fixed PID/TID
    // fields are reused instead of calling `SYS_GETTID` and zeroing 4 KiB per chunk.
    let mut bulk_request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK);
    let mut staged_request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED);
    let mut demoted = false;
    loop {
        if !demoted && super::SNAPSHOT_WORKER_DEMOTED.load(Ordering::Acquire) {
            super::snapshot_worker::demote_current_thread_or_exit("bulk-lane");
            demoted = true;
        }
        let seen = WORK.load(Ordering::Acquire);
        let mut worked = false;
        for slot in &JOB_SLOTS_TABLE {
            if let Some(job) = slot.pin() {
                if job.cursor.has_unclaimed() {
                    if let Some(stage) = job.stage.as_ref() {
                        if let Some(stage_slot) = stage.try_claim_slot() {
                            run_staged_lane(&job, stage, &stage_slot, &mut staged_request);
                            worked = true;
                        }
                    } else {
                        run_lane(&job, &mut bulk_request, response);
                        worked = true;
                    }
                }
            }
        }
        if !worked {
            let mut next_published = false;
            for _ in 0..HELPER_SPIN_BEFORE_PARK {
                if WORK.load(Ordering::Acquire) != seen {
                    next_published = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !next_published {
                // A publish after the scan bumps `WORK`, so the wait returns at
                // once instead of sleeping through it.
                futex_wait(&WORK, seen, HELPER_IDLE_WAIT_NS);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Pipeline stage threads
// ---------------------------------------------------------------------------

#[path = "stage_slot.rs"]
mod stage_slot;
use stage_slot::{
    observe, publish_ready, reset_idle, rollback_start, run_stage, try_claim_stage_stack, STACK_FREE, STAGE_DONE, STAGE_IDLE,
};

#[derive(Clone, Copy)]
struct TaskPtr(*const (dyn Fn(StageStart) + Sync));

/// One started stage task: `IDLE -> READY -> RUNNING -> DONE -> IDLE`. The slot
/// index is also the index of the static stack the stage thread runs on.
struct StageSlot {
    state: AtomicU32,
    task: UnsafeCell<Option<TaskPtr>>,
}

// SAFETY: `task` is written only by the starter while it owns the stack (the
// stack FREE -> BUSY CAS) and the slot is IDLE, and read only by the one
// thread running on that stack; the Release store of READY and the Acquire CAS
// to RUNNING order the write before the read, and `join` clears it after DONE.
unsafe impl Sync for StageSlot {}

static STAGE_SLOTS: [StageSlot; STAGE_THREADS] = [const {
    StageSlot {
        state: AtomicU32::new(STAGE_IDLE),
        task: UnsafeCell::new(None),
    }
}; STAGE_THREADS];

/// A stage stack is BUSY from the starter's claim until the stage thread's last
/// instruction before `exit` (see [`exit_releasing_stack`]); only then may
/// another stage thread run on it.
static STAGE_STACK_STATE: [AtomicU32; STAGE_THREADS] =
    [const { AtomicU32::new(STACK_FREE) }; STAGE_THREADS];

/// The snapshot pipeline's helper threads.
///
/// A stage thread exists only while its stage runs: `start` claims a free
/// static stack and clones a thread onto it, the thread runs the stage once and
/// exits. A service thread is a slot of the machine-wide task table, and the
/// application launch policy reserves what is left, so threads that are only
/// needed for the ~0.5 s of one snapshot must not stay resident.
pub(super) struct StageThreads;

// SAFETY: `start` stores the task pointer in a slot that exactly one stage
// thread runs once; `join` returns only after that run reached DONE and the
// thread no longer touches the task, and the pipeline joins before the borrowed
// task is dropped (the `StageHost` contract).
unsafe impl StageHost for StageThreads {
    unsafe fn start(&self, task: &(dyn Fn(StageStart) + Sync)) -> Option<StageToken> {
        let index = STAGE_STACK_STATE.iter().enumerate().position(|(index, stack)| {
            try_claim_stage_stack(stack, &STAGE_SLOTS[index].state)
        })?;
        // SAFETY: the stack claim above makes this thread the slot's only
        // writer; the subsequent IDLE check acquired the prior join's reset.
        unsafe {
            *STAGE_SLOTS[index].task.get() = Some(TaskPtr(core::mem::transmute::<
                &(dyn Fn(StageStart) + Sync),
                *const (dyn Fn(StageStart) + Sync + 'static),
            >(task)));
        }
        publish_ready(&STAGE_SLOTS[index].state);
        // SAFETY: one static stack's one-past-the-end address, claimed above.
        let stack_top = unsafe {
            core::ptr::addr_of_mut!(STAGE_STACKS[index])
                .cast::<u8>()
                .add(THREAD_STACK_BYTES) as u64
        };
        if super::snapshot_worker::spawn_thread_on_stack(stack_top, stage_entry).is_err() {
            // SAFETY: no thread was started, so the slot is still ours alone.
            unsafe { *STAGE_SLOTS[index].task.get() = None };
            rollback_start(&STAGE_SLOTS[index].state, &STAGE_STACK_STATE[index]);
            return None;
        }
        Some(StageToken(index))
    }

    fn join(&self, token: StageToken) {
        let slot = &STAGE_SLOTS[token.0];
        loop {
            let state = observe(&slot.state);
            if state == STAGE_DONE {
                break;
            }
            futex_wait(&slot.state, state, PARK_NS);
        }
        // SAFETY: DONE means the stage thread is finished with the task. The
        // next start requires both this IDLE reset and the thread's FREE
        // publication, regardless of which acknowledgement happens first.
        unsafe { *slot.task.get() = None };
        reset_idle(&slot.state);
    }

    fn wait(&self, word: &AtomicU32, expected: u32) {
        futex_wait(word, expected, PARK_NS);
    }

    fn wake(&self, word: &AtomicU32) {
        futex_wake(word, MAX_WAITERS);
    }

    fn now_ns(&self) -> u64 {
        rustos_svc_runtime::syscall::monotonic_nanos()
    }
}

/// Index of the stage stack the calling thread runs on.
fn current_stage_index() -> usize {
    let sp: usize;
    // SAFETY: reads the stack pointer only.
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags)) };
    let base = core::ptr::addr_of!(STAGE_STACKS) as usize;
    // `sp` lies in `(base + index * SIZE, base + (index + 1) * SIZE]`.
    (sp - base - 1) / THREAD_STACK_BYTES
}

/// Marks the stack free and ends the calling thread without touching the stack
/// in between: one store, then the exit syscall, in a single asm block with no
/// push or call, so a thread cloned onto the same stack right after the store
/// can never be corrupted by this one.
#[cfg(not(test))]
fn exit_releasing_stack(state: &AtomicU32) -> ! {
    // SAFETY: `state` is a static; the store has release semantics on x86 and
    // the syscall terminates only this thread and returns no value.
    unsafe {
        core::arch::asm!(
            "mov dword ptr [{state}], {free}",
            "syscall",
            state = in(reg) state.as_ptr(),
            free = const STACK_FREE,
            in("rax") linux_abi::SYS_EXIT,
            in("rdi") 0_u64,
            options(noreturn),
        );
    }
}

#[cfg(test)]
fn exit_releasing_stack(_state: &AtomicU32) -> ! {
    unreachable!("stage threads never run in host tests")
}

extern "C" fn stage_entry() -> ! {
    let index = current_stage_index();
    let slot = &STAGE_SLOTS[index];
    // The starter published READY before the clone, so the claim cannot fail.
    // A failed demotion must not end the thread here: `join` would wait for a
    // DONE that never comes and the stack would stay BUSY. The thread hands the
    // stage back to the pipeline (`StageStart::Refused`) and finishes normally.
    let ran = run_stage(
        &slot.state,
        || {
            !super::SNAPSHOT_WORKER_DEMOTED.load(Ordering::Acquire)
                || super::snapshot_worker::demote_current_thread("snapshot-stage")
        },
        |fit| {
            // SAFETY: the READY -> RUNNING CAS made this thread the slot's sole
            // runner, and Acquire orders the starter's task store before it.
            let Some(task) = (unsafe { *slot.task.get() }) else {
                debug_assert!(false, "READY slot has a task");
                return;
            };
            let start = if fit { StageStart::Run } else { StageStart::Refused };
            // SAFETY: valid until `join` observes DONE (the `StageHost` contract).
            unsafe { (*task.0)(start) };
        },
    );
    if ran {
        futex_wake(&slot.state, 1);
    }
    exit_releasing_stack(&STAGE_STACK_STATE[index])
}

#[cfg(test)]
mod stage_reuse_tests {
    use super::*;
    use super::stage_slot::STACK_BUSY;

    #[test]
    fn exited_stack_cannot_be_reused_before_the_previous_join() {
        let stack = AtomicU32::new(STACK_FREE);
        let stage = AtomicU32::new(STAGE_DONE);
        assert!(!try_claim_stage_stack(&stack, &stage));
        assert_eq!(stack.load(Ordering::Acquire), STACK_FREE);
        stage.store(STAGE_IDLE, Ordering::Release);
        assert!(try_claim_stage_stack(&stack, &stage));
        assert_eq!(stack.load(Ordering::Acquire), STACK_BUSY);
        assert!(!try_claim_stage_stack(&stack, &stage));
    }

    #[test]
    fn joined_stage_cannot_reuse_its_stack_until_the_thread_exits() {
        let stack = AtomicU32::new(STACK_BUSY);
        let stage = AtomicU32::new(STAGE_IDLE);
        assert!(!try_claim_stage_stack(&stack, &stage));
        stack.store(STACK_FREE, Ordering::Release);
        assert!(try_claim_stage_stack(&stack, &stage));
    }
}
