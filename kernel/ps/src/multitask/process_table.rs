//! Generational process identity and address-space lifetime registry.
//!
//! - **Owner:** `kernel-ps` owns process generations and final retirement.
//! - **Boundary:** PIDs are labels; only a live `ProcessHandle` generation
//!   authorizes mutation or retained address-space access.
//! - **Lifecycle:** Reserve, publish, attach tasks, mark exiting, freeze final
//!   state, queue reap, and reclaim exactly once.
//! - **Concurrency:** Registry mutation is serialized; fallible allocation and
//!   cross-subsystem cleanup occur outside raw critical sections.
//! - **Failure:** Stale handles, exit races, capacity exhaustion, and duplicate
//!   retirement reject without aliasing a reused PID/slot.
//! - **Forbidden:** No “missing means exited,” leader-exit equals process-exit,
//!   or current-task state used to clean a foreign retired task.
//! - **Evidence:** `process-address-space-lifecycle`, `endpoint-lifecycle`, and
//!   `kernel-resource-lifecycle`.
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::process_state_lock::ProcessStateLock;
use super::slot_dir::{ChunkTable, SLOT_CEILING};
use crate::user::process_state::{ProcessStateBundle, UserProcessState};

static OCCUPIED_PROCESS_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Number of currently occupied (live or un-reaped) entries in the process table.
pub fn live_process_count() -> usize {
    OCCUPIED_PROCESS_COUNT.load(Ordering::Relaxed)
}

/// Process slots the system admits until policy says otherwise: the directory
/// ceiling `slot_dir::SLOT_CEILING` unless narrowed by the root Job's
/// `processes.max`. Each process also owns per-thread kernel memory (`Task` +
/// demand-committed kernel stack), so physical/virtual memory and Job limits
/// bound total processes and threads rather than an arbitrary table ratio.
static PROCESS_LIMIT: AtomicUsize = AtomicUsize::new(0);
/// Deferred reap handles held before the reaper falls back to a full scan.
const REAP_QUEUE_CAPACITY: usize = 64;
/// Processes reclaimed per table-lock hold by the reaper.
const REAP_BATCH: usize = 32;
/// Slots examined per table-lock hold during a full reap scan.
const REAP_SCAN_STRIDE: usize = 256;

/// The admitted number of process slots (the root job's `processes.max`).
pub fn process_limit() -> usize {
    match PROCESS_LIMIT.load(Ordering::Relaxed) {
        // Never narrowed by policy: the structural process directory ceiling.
        0 => SLOT_CEILING,
        limit => limit,
    }
}

/// Sets the admitted number of process slots, clamped to what the slot storage
/// can hold. Lowering it never evicts a live process: it only stops new slots
/// beyond the limit from being handed out. Returns the value now in force.
pub fn set_process_limit(limit: usize) -> usize {
    let limit = limit.clamp(1, SLOT_CEILING);
    PROCESS_LIMIT.store(limit, Ordering::Relaxed);
    limit
}
type ProcessTableLock = TrackedSpinLock<ProcessTable, { LockClass::ProcessTable as u8 }>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChildStateChange {
    Stopped(u8),
    Continued,
}


struct ProcessObject {
    process_id: u64,
    parent_process_id: Option<u64>,
    mm_owner: Option<ProcessHandle>,
    mm_borrowers: usize,
    ref_count: usize,
    thread_count: usize,
    mm_generation: u32,
    mm_execution: kernel_mm::api::address_space::ExecutionPin,
    lifecycle_transaction_id: u64,
    pending_exit_transaction_id: Option<u64>,
    exec_in_progress: bool,
    exec_commit_authorized: bool,
    exec_state_staged: bool,
    exit_pending: bool,
    pending_exit_status: Option<i32>,
    /// True when `exec` finished or cancelled with `exit_pending` and won the
    /// process termination election inside `kernel-ps`, so the compat cleanup
    /// worker owns running `finish_linux_process_termination` once.
    exec_exit_finalizer_owed: bool,
    exiting: bool,
    /// True when pre-activation creation rollback aborted this process before
    /// any user instruction ran; makes the slot immediately reclaimable and
    /// permanently invisible to `wait_for_child` and `note_process_exit_status`.
    aborted: bool,
    /// Write-once latch preventing a second `note_process_exit_status` call
    /// from overwriting the winning terminal status.
    exit_status_published: bool,
    /// First fatal user fault of the thread group: `(task_id, vector)`. Sealed
    /// in the same table critical section that first marks the process exiting.
    fault_termination: Option<(u64, u8)>,
    queued_for_reap: bool,
    exit_status: Option<i32>,
    child_state_change: Option<ChildStateChange>,
    waited: bool,
    /// The job this process was created into. Fixed for the process's life.
    job: jobs::JobId,
    /// Windows `KiUserExceptionDispatcher` user address (`0` when unset/non-Windows).
    windows_exception_dispatcher: u64,
    /// Kernel stack bytes billed to `job` for this process's live threads
    /// (`Class::Thread`); refunded one thread at a time and on drop.
    thread_kmem: u64,
    state_lock: Arc<ProcessStateLock<ProcessStateBundle>>,
    /// Retains an unshared prior lock across a `vfork` child's `exec` so any
    /// counted `ProcessRef` captured beforehand still points to live memory.
    retired_state_locks: Vec<Arc<ProcessStateLock<ProcessStateBundle>>>,
}

/// Kernel bytes one user thread pins: its heap-backed kernel stack. The
/// scheduler record is a fixed slot in a preallocated array, not an
/// allocation, so the stack is the only per-thread kernel allocation.
const THREAD_KMEM_BYTES: u64 = super::scheduler::TASK_STACK_SIZE as u64;

impl Drop for ProcessObject {
    fn drop(&mut self) {
        if let Some(owner_handle) = self.mm_owner {
            // Child never exec'd: remove its local state from the shared bundle
            // and drop its MM pin on the parent owner without nesting locks.
            let removed = {
                let mut bundle = self.state_lock.lock();
                bundle.remove_vfork_local(self.process_id)
            };
            drop(removed);
            release_mm_borrower_ref(owner_handle);
        }
        if self.thread_kmem != 0 {
            kernel_mm::api::kmem_charge::uncharge(
                kernel_mm::api::kmem_charge::Class::Thread,
                self.job.index() as usize,
                self.thread_kmem,
            );
        }
    }
}

impl ProcessObject {
    fn try_new(
        process_id: u64,
        parent_process_id: Option<u64>,
        state: UserProcessState,
        lifecycle_transaction_id: u64,
        job: jobs::JobId,
    ) -> Option<Self> {
        let mm_execution = state.address_space().pin_execution()?;
        let windows_exception_dispatcher = state
            .windows_runtime()
            .map(|r| r.ki_user_exception_dispatcher)
            .unwrap_or(0);
        Some(Self {
            process_id,
            parent_process_id,
            mm_owner: None,
            mm_borrowers: 0,
            ref_count: 1,
            thread_count: 1,
            mm_generation: 1,
            mm_execution,
            lifecycle_transaction_id,
            pending_exit_transaction_id: None,
            exec_in_progress: false,
            exec_commit_authorized: false,
            exec_state_staged: false,
            exit_pending: false,
            pending_exit_status: None,
            exec_exit_finalizer_owed: false,
            exiting: false,
            aborted: false,
            exit_status_published: false,
            fault_termination: None,
            queued_for_reap: false,
            exit_status: None,
            child_state_change: None,
            waited: parent_process_id.is_none(),
            job,
            windows_exception_dispatcher,
            thread_kmem: 0,
            state_lock: Arc::new(ProcessStateLock::new(ProcessStateBundle::new(
                process_id,
                state,
            ))),
            retired_state_locks: Vec::new(),
        })
    }

    #[cfg(test)]
    fn new(
        process_id: u64,
        parent_process_id: Option<u64>,
        state: UserProcessState,
        lifecycle_transaction_id: u64,
        job: jobs::JobId,
    ) -> Self {
        Self::try_new(
            process_id,
            parent_process_id,
            state,
            lifecycle_transaction_id,
            job,
        )
        .expect("test process missing MM execution owner")
    }

    #[allow(clippy::too_many_arguments)]
    fn new_vfork(
        process_id: u64,
        parent_process_id: Option<u64>,
        mm_generation: u32,
        mm_execution: kernel_mm::api::address_space::ExecutionPin,
        lifecycle_transaction_id: u64,
        job: jobs::JobId,
        state_lock: Arc<ProcessStateLock<ProcessStateBundle>>,
    ) -> Self {
        Self {
            process_id,
            parent_process_id,
            // Set by publication only once the owner's borrower count was taken;
            // `Drop` releases exactly that count, so an unpublished (refused)
            // object must not claim it.
            mm_owner: None,
            mm_borrowers: 0,
            ref_count: 1,
            thread_count: 1,
            mm_generation,
            mm_execution,
            lifecycle_transaction_id,
            pending_exit_transaction_id: None,
            exec_in_progress: false,
            exec_commit_authorized: false,
            exec_state_staged: false,
            exit_pending: false,
            pending_exit_status: None,
            exec_exit_finalizer_owed: false,
            exiting: false,
            aborted: false,
            exit_status_published: false,
            fault_termination: None,
            queued_for_reap: false,
            exit_status: None,
            child_state_change: None,
            waited: parent_process_id.is_none(),
            job,
            windows_exception_dispatcher: 0,
            thread_kmem: 0,
            state_lock,
            retired_state_locks: Vec::new(),
        }
    }

    fn state_ptr(&self) -> NonNull<ProcessStateLock<ProcessStateBundle>> {
        NonNull::from(&*self.state_lock)
    }
}

struct ProcessSlot {
    generation: u32,
    object: Option<Box<ProcessObject>>,
    spawn_transaction_id: Option<u64>,
    root_spawn: Option<spawn::RootSpawnKey>,
    /// Next slot (index + 1, 0 = end) in this slot's pid-hash chain. Meaningful
    /// only while `object` is `Some`; maintained under the table lock together
    /// with `ProcessTable::pid_buckets`.
    pid_next: u32,
}

impl ProcessSlot {
    const fn empty() -> Self {
        Self {
            generation: 1,
            object: None,
            spawn_transaction_id: None,
            root_spawn: None,
            pid_next: 0,
        }
    }
}

/// Buckets of the pid -> slot index. Chains are intrusive (`ProcessSlot::pid_next`)
/// so linking never allocates under the table lock; a power of two for the
/// multiplicative hash below.
const PID_BUCKET_BITS: u32 = 10;
const PID_BUCKETS: usize = 1 << PID_BUCKET_BITS;

fn pid_bucket(process_id: u64) -> usize {
    (process_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - PID_BUCKET_BITS)) as usize
}

const OCCUPIED_WORDS: usize = SLOT_CEILING.div_ceil(64);

struct ProcessTable {
    slots: ChunkTable<ProcessSlot>,
    occupied_mask: [u64; OCCUPIED_WORDS],
    /// Chain heads (slot index + 1, 0 = empty) of every slot holding a process
    /// object, keyed by its immutable `process_id`. Linked in `publish_inner`
    /// right after `slot.object` is stored and unlinked in `reclaim_slot` next
    /// to `slot.object.take()`, both under the table lock. A hit is never
    /// trusted: lookups re-read the slot's object and compare its pid.
    pid_buckets: [u32; PID_BUCKETS],
    jobs: [jobs::JobSlot; jobs::JOB_SLOTS],
    killing_jobs: u32,
    /// Kernel-owned exact-token resource custody. This survives a rootd
    /// process crash and cannot be forged by a guessed PID/JobId.
    session_tokens: [jobs::SessionToken; jobs::SESSION_TOKEN_SLOTS],
    session_owners: [jobs::SessionOwner; jobs::SESSION_OWNER_SLOTS],
    vfs_descriptions: jobs::DescriptionLedger,
    reap_queue: [Option<ProcessHandle>; REAP_QUEUE_CAPACITY],
    reap_len: usize,
    reap_scan_pending: bool,
}

impl ProcessTable {
    const fn new() -> Self {
        Self {
            slots: ChunkTable::new(),
            occupied_mask: [0; OCCUPIED_WORDS],
            pid_buckets: [0; PID_BUCKETS],
            jobs: {
                let mut jobs = [const { jobs::JobSlot::empty() }; jobs::JOB_SLOTS];
                jobs[0] = jobs::JobSlot::root();
                jobs
            },
            killing_jobs: 0,
            session_tokens: [jobs::SessionToken::EMPTY; jobs::SESSION_TOKEN_SLOTS],
            session_owners: [jobs::SessionOwner::EMPTY; jobs::SESSION_OWNER_SLOTS],
            vfs_descriptions: jobs::DescriptionLedger::new(),
            reap_queue: [None; REAP_QUEUE_CAPACITY],
            reap_len: 0,
            reap_scan_pending: false,
        }
    }

    fn mark_occupied(&mut self, index: usize, occupied: bool) {
        let word = index >> 6;
        let bit = 1_u64 << (index & 63);
        let Some(entry) = self.occupied_mask.get_mut(word) else {
            return;
        };
        let was = (*entry & bit) != 0;
        if occupied && !was {
            *entry |= bit;
            OCCUPIED_PROCESS_COUNT.fetch_add(1, Ordering::Relaxed);
        } else if !occupied && was {
            *entry &= !bit;
            OCCUPIED_PROCESS_COUNT.fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn lookup_slot(&self, handle: ProcessHandle) -> Option<&ProcessSlot> {
        let slot = self.slots.get(handle.index())?;
        (slot.generation == handle.generation()).then_some(slot)
    }

    fn lookup_object(&self, handle: ProcessHandle) -> Option<&ProcessObject> {
        self.lookup_slot(handle)?.object.as_deref()
    }

    fn lookup_slot_mut(&mut self, handle: ProcessHandle) -> Option<&mut ProcessSlot> {
        let slot = self.slots.get_mut(handle.index())?;
        (slot.generation == handle.generation()).then_some(slot)
    }

    fn lookup_object_mut(&mut self, handle: ProcessHandle) -> Option<&mut ProcessObject> {
        self.lookup_slot_mut(handle)?.object.as_deref_mut()
    }

    /// Link `index` (whose slot just received its object) into the pid index.
    fn pid_index_link(&mut self, index: usize, process_id: u64) {
        let bucket = pid_bucket(process_id);
        let head = self.pid_buckets[bucket];
        let Some(slot) = self.slots.get_mut(index) else {
            return;
        };
        debug_assert!(slot.object.is_some(), "pid index links only occupied slots");
        slot.pid_next = head;
        self.pid_buckets[bucket] = index as u32 + 1;
    }

    /// Unlink `index` from the chain of `process_id`. Idempotent: an index that
    /// is not on the chain leaves the index untouched.
    fn pid_index_unlink(&mut self, index: usize, process_id: u64) {
        let bucket = pid_bucket(process_id);
        let target = index as u32 + 1;
        let mut cursor = self.pid_buckets[bucket];
        if cursor == target {
            let next = self.slots.get(index).map_or(0, |slot| slot.pid_next);
            self.pid_buckets[bucket] = next;
        } else {
            let mut budget = self.slots.len();
            while cursor != 0 && budget != 0 {
                budget -= 1;
                let Some(prev) = self.slots.get(cursor as usize - 1) else {
                    break;
                };
                let next = prev.pid_next;
                if next == target {
                    let after = self.slots.get(index).map_or(0, |slot| slot.pid_next);
                    self.slots[cursor as usize - 1].pid_next = after;
                    break;
                }
                cursor = next;
            }
        }
        if let Some(slot) = self.slots.get_mut(index) {
            slot.pid_next = 0;
        }
    }

    /// Lowest slot index whose object has `process_id` and satisfies `accept`.
    /// Every chain entry is validated against the slot's own object, so a stale
    /// or aliased entry can never produce a hit; the lowest-index rule keeps the
    /// result identical to the full slot scan this index replaced.
    fn find_pid_slot(
        &self,
        process_id: u64,
        mut accept: impl FnMut(&ProcessObject) -> bool,
    ) -> Option<usize> {
        let mut cursor = self.pid_buckets[pid_bucket(process_id)];
        let mut budget = self.slots.len();
        let mut best: Option<usize> = None;
        while cursor != 0 && budget != 0 {
            budget -= 1;
            let index = cursor as usize - 1;
            let slot = self.slots.get(index)?;
            if let Some(object) = slot.object.as_deref()
                && object.process_id == process_id
                && best.is_none_or(|current| index < current)
                && accept(object)
            {
                best = Some(index);
            }
            cursor = slot.pid_next;
        }
        best
    }

    fn next_generation(current: u32) -> Option<u32> {
        current.checked_add(1).filter(|next| *next != 0)
    }

    fn push_reap_handle(&mut self, handle: ProcessHandle) {
        if self.reap_len >= self.reap_queue.len() {
            self.reap_scan_pending = true;
            return;
        }
        self.reap_queue[self.reap_len] = Some(handle);
        self.reap_len += 1;
    }
}


mod exec;
mod lifecycle;
mod queries;
mod termination;

pub use exec::{
    authorize_exec, begin_exec, cancel_exec, stage_exec_state, stage_exec_state_checked,
    ExecFinalize, ExecReservation, StageRefusal, StagedExec,
};
pub(in crate::multitask) use exec::{cancel_exec_owned, finalize_exec_state, ExecCancellation};
use exec::bind_process_root_charge;
#[cfg(test)]
pub(in crate::multitask) use exec::test_exec_stamp;
#[cfg(test)]
pub(in crate::multitask) use exec::{test_exec_cancellation, test_execution_mm};
#[cfg(test)]
use exec::{exec_commit_may_transfer, exec_may_replace};

pub use lifecycle::{
    attach_task, detach_task, live_process_incarnation, parent_process_id_of,
    process_generation_by_pid, reap_exited_processes, thread_count_by_pid, wait_for_child,
    WaitResult,
};
#[cfg(test)]
pub use lifecycle::{create_process, create_process_with_parent};
pub(in crate::multitask) use lifecycle::{prepare_vfork_attachment, VforkAttachment};
use lifecycle::{reclaim_slot, release_mm_borrower_ref};

pub use queries::{
    any_visible_process, for_each_visible_process, for_each_visible_process_state_mut,
    memory_account, memory_census, with_process_state, with_process_state_by_pid,
    with_process_state_by_pid_mut, with_process_state_for_teardown_mut, with_process_state_mut,
    MemoryAccount, MemoryCensusEntry,
};
#[cfg(test)]
pub use queries::try_with_process_state_mut;
#[cfg(test)]
use queries::insert_largest;

pub use termination::{
    is_process_exiting, mark_process_exiting_once, note_process_exit_status,
    pending_exit_status_of, try_claim_process_termination, ProcessTerminationClaim,
};
#[cfg(test)]
pub use termination::mark_process_exiting;
pub(in crate::multitask) use termination::{
    can_abort_process_for_handle, fault_termination_owner, is_exec_in_progress_for_handle,
    mark_exec_exit_finalizer_owed_for_handle, mark_process_aborted_for_handle,
    mark_process_exiting_for_handle, note_job_control, seal_fault_termination,
    set_pending_exit_status_if_absent, take_pending_exit_status_for_handle,
    take_terminal_exit_custody_for_handle, try_claim_process_termination_for_handle, FaultSeal,
};

mod identity;
pub mod jobs;
mod mm_execution;
pub(in crate::multitask) mod pin_owner;
pub(super) use identity::{
    mm_owner_identity, published_live_process_identity, published_mm_owner_identity,
    published_mm_vma_target, published_process_job, published_windows_exception_dispatcher,
};
#[cfg(test)]
use identity::{clear_publication_for_test, process_state_is_visible};
pub use identity::{
    live_process_identity, live_process_identity_by_pid, retain_all_visible_processes,
    retain_process, retain_process_by_pid,
    ProcessHandle, ProcessIdentity, ProcessRef,
};
pub(super) use identity::{
    own_process_ref, pin_process_object, publication_divergence_count, with_own_visible_state,
};
pub(in crate::multitask) use mm_execution::{pin_process_mm, MmActivationPin, MmExecutionPin};

/// Keep the exact-state lock bridge as an explicit process-table API instead
/// of leaking the private identity module through a re-export.
pub(super) fn with_own_exact_visible_state<R>(
    handle: ProcessHandle,
    expected: ProcessIdentity,
    f: impl FnOnce(&UserProcessState) -> R,
) -> Option<R> {
    identity::with_own_exact_visible_state(handle, expected, f)
}

pub(in crate::multitask) mod spawn;
pub use spawn::{cancel_spawn, reserve_spawn, reserve_spawn_in, SpawnReservation};
#[cfg(test)]
pub use spawn::{publish_spawn};

static PROCESS_TABLE: ProcessTableLock = ProcessTableLock::new(ProcessTable::new());

/// One namespace for spawn/exec/exit/reap transactions. IDs never wrap: after
/// the final u64 identity is consumed, new lifecycle admission fails closed
/// instead of letting a stale marker or one-shot token alias later work. At
/// 2^64 transactions that bound is unreachable in practice; it exists so the
/// failure mode is closed rather than an alias if it ever were reached.
static NEXT_LIFECYCLE_TRANSACTION_ID: AtomicU64 = AtomicU64::new(1);

fn allocate_lifecycle_transaction_id() -> Option<u64> {
    allocate_nonwrapping_lifecycle_transaction_id(&NEXT_LIFECYCLE_TRANSACTION_ID)
}

fn allocate_nonwrapping_lifecycle_transaction_id(counter: &AtomicU64) -> Option<u64> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            (current != 0 && current != u64::MAX).then(|| current + 1)
        })
        .ok()
}

/// A fixed lifecycle marker encodes all authority-bearing fields without
/// relying on PID labels: arg0 is `(process_generation << 32) | one_based_slot`
/// and arg1 is `(mm_generation << 32) | (transaction_id as u32)`. The trace
/// carries the low 32 bits of the id only; the authority-bearing comparisons in
/// the process table use the full u64.
#[cfg(rustos_lifecycle_trace)]
fn record_lifecycle_marker(
    name: &'static str,
    handle: ProcessHandle,
    mm_generation: u32,
    transaction_id: u64,
) {
    let Some(process_token) = handle.lifecycle_token_slot() else {
        return;
    };
    let mm_transaction = (u64::from(mm_generation) << 32) | (transaction_id & u64::from(u32::MAX));
    crate::debug::record_milestone(
        crate::debug::LogCategory::Process,
        name,
        process_token,
        mm_transaction,
    );
}

#[cfg(not(rustos_lifecycle_trace))]
#[inline]
fn record_lifecycle_marker(
    _name: &'static str,
    _handle: ProcessHandle,
    _mm_generation: u32,
    _transaction_id: u64,
) {
}

fn publish_slot_visibility(index: usize, slot: &ProcessSlot) {
    let publication = slot
        .object
        .as_deref()
        .map(|object| identity::SlotPublication {
            process_id: object.process_id,
            job: object.job,
            windows_exception_dispatcher: object.windows_exception_dispatcher,
            mm_generation: object.mm_generation,
            live: !object.exiting && !object.exec_in_progress && !object.exec_state_staged,
            mm_owner_live: (!object.exiting || object.mm_borrowers > 0)
                && !object.exec_in_progress
                && !object.exec_state_staged,
            mm_vma_owner: object.mm_owner,
            state: object.state_ptr().as_ptr(),
        });
    identity::publish_slot_visibility(index, slot.generation, publication);
}


/// Adds one chunk of process slots starting at slot index `expected_len`.
///
/// Runs in normal context with no lock held: every per-slot side array gets its
/// chunk published first, then the table chunk is built outside the lock and
/// installed under it without allocating. A slot therefore never becomes
/// allocatable before the storage that its index addresses exists. Two racing
/// growers both succeed; the loser's table chunk is dropped unused.
fn grow_slots(expected_len: usize) -> bool {
    if expected_len >= SLOT_CEILING {
        return false;
    }
    if !(identity::ensure_slot_storage(expected_len)
        && pin_owner::ensure_slot_storage(expected_len)
        && super::process_placement::ensure_slot_storage(expected_len)
        && super::pager_vma::ensure_slot_storage(expected_len))
    {
        return false;
    }
    let Some(chunk) = ChunkTable::<ProcessSlot>::build(ProcessSlot::empty) else {
        return false;
    };
    let mut table = PROCESS_TABLE.lock();
    if table.slots.len() != expected_len {
        // Someone else grew the table past `expected_len` meanwhile.
        return true;
    }
    table.slots.push_chunk(chunk)
}

#[cfg(test)]
fn reset_for_tests() {
    NEXT_LIFECYCLE_TRANSACTION_ID.store(1, Ordering::Relaxed);
    OCCUPIED_PROCESS_COUNT.store(0, Ordering::Relaxed);
    let retired = {
        let mut table = PROCESS_TABLE.lock();
        pin_owner::reset_for_tests();
        let retired = core::mem::replace(&mut *table, ProcessTable::new());
        jobs::reset_policy_for_tests();
        // The unlocked visibility words mirror the table, so a reset that left
        // them behind would let one test read another's slot as live.
        // The side arrays outlive the table, so republish every slot the old
        // table had grown as empty; the new table starts with none.
        let empty = ProcessSlot::empty();
        for index in 0..retired.slots.len() {
            publish_slot_visibility(index, &empty);
        }
        retired
    };
    // LIFECYCLE: address spaces and process-owned allocations may release
    // memory while being dropped, so test reset follows the production reaper
    // rule and destroys retired objects after releasing the process-table lock.
    drop(retired);
}


#[cfg(test)]
#[path = "process_table/exec_tests.rs"]
mod exec_tests;
#[cfg(test)]
pub(crate) mod tests;
