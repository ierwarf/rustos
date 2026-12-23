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

use kernel_object::api::identity::{ObjectIdentity, ObjectKind, ObjectOwner};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::process_state_lock::ProcessStateLock;
use super::slot_dir::{ChunkTable, SLOT_CEILING};
use crate::memory::paging::ProcessAddressSpace;
use crate::user::process_state::{ExecOldState, ProcessStateBundle, UserProcessState};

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

/// Generation-bound authority for one exec ownership transfer.
///
/// `begin_exec` seals thread attachment. `authorize_exec` is the linearization
/// point against process exit, and a scheduler commit carrying an authorized
/// reservation must be followed by an infallible process-state ownership
/// transfer even if exit is published immediately afterward.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecReservation {
    handle: ProcessHandle,
    expected_mm_generation: u32,
    next_mm_generation: u32,
    transaction_id: u64,
}

impl ExecReservation {
    /// One-shot lifecycle-token identity for this exact exec transaction.
    ///
    /// `handle` remains the process-table generation authority, while this
    /// token slot encodes the process-table slot and process generation, while
    /// its generation is a non-reusable transaction ID. The expected/next MM
    /// generations remain explicit fields, so none of the three identities is
    /// collapsed into another. Callers must still authorize or consume the
    /// reservation through the process table.
    #[cfg(test)]
    pub fn object_identity(self) -> Option<ObjectIdentity> {
        ObjectIdentity::new(
            ObjectOwner::Ps,
            ObjectKind::LifecycleToken,
            self.handle.lifecycle_token_slot()?,
            self.transaction_id,
        )
    }

    #[cfg(test)]
    pub const fn transaction_id(self) -> u64 {
        self.transaction_id
    }

    pub const fn process_handle(self) -> ProcessHandle {
        self.handle
    }

    #[cfg(test)]
    pub const fn expected_mm_generation(self) -> u32 {
        self.expected_mm_generation
    }

    #[cfg(test)]
    pub const fn next_mm_generation(self) -> u32 {
        self.next_mm_generation
    }
}

pub struct StagedExec {
    reservation: ExecReservation,
    new_root: u64,
    new_mm: MmExecutionPin,
    process_id: u64,
    closed: alloc::vec::Vec<crate::user::handles::KernelHandle>,
    old_state: ExecOldState,
    detached_owner: Option<ProcessHandle>,
}

impl StagedExec {
    pub(in crate::multitask) fn pin_execution_mm(
        &self,
        reservation: ExecReservation,
        root: u64,
    ) -> MmExecutionPin {
        assert_eq!(
            self.reservation, reservation,
            "foreign staged MM reservation"
        );
        assert_eq!(self.new_root, root, "foreign staged MM root");
        self.new_mm
            .try_clone()
            .expect("staged MM closed before image publication")
    }
}

pub struct ExecFinalize {
    intent: Option<super::current_identity::exec_intent::Credential>,
    process_id: u64,
    exit_pending: bool,
    pending_exit_status: Option<i32>,
    closed: alloc::vec::Vec<crate::user::handles::KernelHandle>,
    old_state: ExecOldState,
}

impl ExecFinalize {
    pub(in crate::multitask) fn intent(
        &self,
    ) -> Option<super::current_identity::exec_intent::Credential> {
        self.intent
    }
    pub(in crate::multitask) fn exit_pending(&self) -> bool {
        self.exit_pending
    }
    pub(in crate::multitask) fn pending_exit_status(&self) -> Option<i32> {
        self.pending_exit_status
    }
    pub fn into_parts(
        self,
    ) -> (
        u64,
        bool,
        alloc::vec::Vec<crate::user::handles::KernelHandle>,
        ExecOldState,
    ) {
        (
            self.process_id,
            self.exit_pending,
            self.closed,
            self.old_state,
        )
    }
}

pub(in crate::multitask) struct VforkAttachment {
    pub(in crate::multitask) owner_handle: ProcessHandle,
    pub(in crate::multitask) job_index: usize,
    pub(in crate::multitask) state_lock: Arc<ProcessStateLock<ProcessStateBundle>>,
    pub(in crate::multitask) mm_execution: kernel_mm::api::address_space::ExecutionPin,
    pub(in crate::multitask) address_space_root: u64,
}

pub(in crate::multitask) fn prepare_vfork_attachment(parent_pid: u64) -> Option<VforkAttachment> {
    let table = PROCESS_TABLE.lock();
    let parent_index = table.find_pid_slot(parent_pid, |object| {
        !object.exiting && !object.exec_in_progress && !object.exec_state_staged
    })?;
    let parent_handle = ProcessHandle::new(parent_index, table.slots[parent_index].generation);
    let parent_object = table.slots[parent_index].object.as_deref()?;
    let owner_handle = parent_object.mm_owner.unwrap_or(parent_handle);
    let owner_object = table.lookup_object(owner_handle)?;
    if owner_object.exiting || owner_object.exec_in_progress || owner_object.exec_state_staged {
        return None;
    }
    let mm_execution = owner_object.mm_execution.try_clone()?;
    let address_space_root = mm_execution.root_phys();
    Some(VforkAttachment {
        owner_handle,
        job_index: parent_object.job.index() as usize,
        state_lock: Arc::clone(&owner_object.state_lock),
        mm_execution,
        address_space_root,
    })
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
    fn new(
        process_id: u64,
        parent_process_id: Option<u64>,
        state: UserProcessState,
        lifecycle_transaction_id: u64,
        job: jobs::JobId,
    ) -> Self {
        let mm_execution = state
            .address_space()
            .pin_execution()
            .expect("new process missing MM execution owner");
        let windows_exception_dispatcher = state
            .windows_runtime()
            .map(|r| r.ki_user_exception_dispatcher)
            .unwrap_or(0);
        Self {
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
        }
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

fn release_mm_borrower_ref(owner_handle: ProcessHandle) {
    let mut table = PROCESS_TABLE.lock();
    let should_queue = {
        let Some(object) = table.lookup_object_mut(owner_handle) else {
            return;
        };
        object.mm_borrowers = object.mm_borrowers.saturating_sub(1);
        object.ref_count = object.ref_count.saturating_sub(1);
        let should_queue =
            object.thread_count == 0 && object.ref_count == 0 && !object.queued_for_reap;
        if should_queue {
            object.queued_for_reap = true;
        }
        should_queue
    };
    publish_slot_visibility(owner_handle.index(), &table.slots[owner_handle.index()]);
    if should_queue {
        table.push_reap_handle(owner_handle);
    }
    drop(table);
    if should_queue {
        super::kick_housekeeping();
    }
}

fn reclaim_slot(table: &mut ProcessTable, index: usize) -> Option<Box<ProcessObject>> {
    // A child whose parent is gone (or already exiting) can never be waited
    // for. Holding its object until then would pin the whole address space of
    // every orphan, so an OOM kill of a job (parent and children together)
    // would free nothing.
    let parent_gone = match table.slots.get(index)?.object.as_deref()?.parent_process_id {
        None => true,
        Some(parent) => table
            .find_pid_slot(parent, |o| !o.exiting && o.thread_count != 0)
            .is_none(),
    };
    let old_gen = {
        let slot = table.slots.get_mut(index)?;
        let object = slot.object.as_mut()?;
        if object.ref_count != 0 || object.thread_count != 0 {
            object.queued_for_reap = false;
            return None;
        }
        // A child with a live parent cannot be reclaimed before `wait_for_child`
        // consumes it, even in the window after its last thread detaches and
        // before the terminator publishes `exit_status`. An aborted creation
        // never became visible to its parent and is reclaimed immediately.
        if !object.waited && !object.aborted && !parent_gone {
            object.queued_for_reap = false;
            return None;
        }
        slot.generation
    };

    // Close-before-zero prevents a lock-free reader from entering between
    // the reaper's last reference observation and pointer revocation.
    if !pin_owner::close(index, old_gen) {
        return None;
    }
    let object = {
        let slot = table.slots.get_mut(index)?;
        let object = slot.object.take()?;
        // Generation exhaustion permanently retires this slot. Reusing generation
        // one would let a stale ProcessHandle alias a new process.
        slot.generation = ProcessTable::next_generation(slot.generation).unwrap_or(0);
        object
    };
    table.mark_occupied(index, false);
    // The pid index entry dies with the object, in the same locked section.
    table.pid_index_unlink(index, object.process_id);
    publish_slot_visibility(index, &table.slots[index]);
    Some(object)
}

#[cfg(test)]
pub fn create_process(process_id: u64, state: UserProcessState) -> Option<ProcessHandle> {
    create_process_with_parent(process_id, None, state)
}

#[cfg(test)]
pub fn create_process_with_parent(
    process_id: u64,
    parent_process_id: Option<u64>,
    state: UserProcessState,
) -> Option<ProcessHandle> {
    let reservation = reserve_spawn()?;
    let handle = publish_spawn(reservation, process_id, parent_process_id, state);
    if handle.is_none() {
        let _ = cancel_spawn(reservation);
    }
    handle
}

/// Charges one more thread to `handle`. Every refusal is a distinct typed
/// reason so a thread-create failure names the limit it hit instead of
/// collapsing into "task table full".
pub fn attach_task(handle: ProcessHandle) -> Result<(), super::SpawnTaskError> {
    use super::SpawnTaskError as Refusal;
    let mut table = PROCESS_TABLE.lock();
    if !pin_owner::is_open(handle) {
        return Err(Refusal::ProcessExiting);
    }
    let job_index = {
        let object = table.lookup_object_mut(handle).ok_or(Refusal::ProcessExiting)?;
        if object.exiting {
            return Err(Refusal::ProcessExiting);
        }
        if object.exec_in_progress {
            return Err(Refusal::ProcessExecInProgress);
        }
        object.job.index()
    };
    // Admission checks only Job policy (`threads.max`) across every ancestor
    // and `Class::Thread` kernel memory below; no fixed per-process thread cap.
    if !table.admits_thread(job_index) {
        return Err(Refusal::JobThreadLimit);
    }
    let object = table.lookup_object_mut(handle).ok_or(Refusal::ProcessExiting)?;
    let ref_count = object.ref_count.checked_add(1).ok_or(Refusal::JobThreadLimit)?;
    let thread_count = object.thread_count.checked_add(1).ok_or(Refusal::JobThreadLimit)?;
    // Bill the stack to the process's Job; a Job at its thread-memory budget
    // refuses the thread with its own reason (a memory, not a count, limit).
    // Lock-free.
    if !kernel_mm::api::kmem_charge::try_charge(
        kernel_mm::api::kmem_charge::Class::Thread,
        object.job.index() as usize,
        THREAD_KMEM_BYTES,
    ) {
        return Err(Refusal::JobThreadMemory);
    }
    object.thread_kmem += THREAD_KMEM_BYTES;
    object.ref_count = ref_count;
    object.thread_count = thread_count;
    Ok(())
}

pub fn detach_task(handle: ProcessHandle) -> Option<()> {
    let mut table = PROCESS_TABLE.lock();
    let (should_queue, exited_pid, exit_marker) = {
        let object = table.lookup_object_mut(handle)?;
        if object.thread_count == 0 || object.ref_count == 0 {
            return Some(());
        }
        let final_thread_starts_exit = object.thread_count == 1 && !object.exiting;
        if final_thread_starts_exit {
            object.lifecycle_transaction_id = allocate_lifecycle_transaction_id()?;
        }
        object.thread_count -= 1;
        object.ref_count -= 1;
        if object.thread_kmem >= THREAD_KMEM_BYTES {
            object.thread_kmem -= THREAD_KMEM_BYTES;
            kernel_mm::api::kmem_charge::uncharge(
                kernel_mm::api::kmem_charge::Class::Thread,
                object.job.index() as usize,
                THREAD_KMEM_BYTES,
            );
        }
        if object.thread_count == 0 {
            object.exiting = true;
        }
        let exited_pid = (object.thread_count == 0).then_some(object.process_id);
        let should_queue =
            object.thread_count == 0 && object.ref_count == 0 && !object.queued_for_reap;
        if should_queue {
            object.queued_for_reap = true;
        }
        (
            should_queue,
            exited_pid,
            final_thread_starts_exit
                .then_some((object.mm_generation, object.lifecycle_transaction_id)),
        )
    };
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    if should_queue {
        table.push_reap_handle(handle);
    }
    if exited_pid.is_some() {
        // Its children are now orphans that nothing will wait for.
        table.reap_scan_pending = true;
    }
    drop(table);
    if should_queue || exited_pid.is_some() {
        super::kick_housekeeping();
    }
    super::resource_wait::notify_resource(super::resource_wait::RES_SIBLING_EXIT);
    if let Some(pid) = exited_pid {
        super::vfork_wait::complete_vfork(pid);
    }
    if let Some((mm_generation, transaction_id)) = exit_marker {
        record_lifecycle_marker(
            "lifecycle-exit-final-thread",
            handle,
            mm_generation,
            transaction_id,
        );
    }
    Some(())
}

/// Opaque lifetime identity for lock-owner probes. Unlike an address-space
/// lookup, an exec reservation is not death: no state pointer is exposed.
/// Generation zero is retired, and exhausted slots never wrap into reuse.
pub fn live_process_incarnation(process_id: u64) -> Option<u64> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |object| !object.exiting)?;
    Some((u64::from(table.slots[index].generation) << 32) | index as u64)
}

/// Process-table generation of the slot that holds `process_id`, live or
/// already exiting. Retirement publishers use it to bind a terminal record to
/// the exact incarnation that ended: the slot is retained until the process is
/// reaped, which is after every lifecycle publication, so a reused PID cannot
/// answer for an earlier generation.
pub fn process_generation_by_pid(process_id: u64) -> Option<u32> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref()?;
    Some(table.slots[index].generation)
}

pub fn parent_process_id_of(process_id: u64) -> Option<u64> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref()?.parent_process_id
}

/// One live process in a memory census.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryCensusEntry {
    pub process_id: u64,
    pub parent_process_id: u64,
    /// Data leaves whose frames only this process maps (anonymous, and
    /// private-COW copies): what killing it returns. The victim score.
    pub private_pages: u64,
    /// Mapped data leaves whose frames outlive this process: fork-COW aliases
    /// with another mapper and file-backed private COW frames (`RssFile`/
    /// `RssShmem` analogues). Never freed by a kill.
    pub shared_pages: u64,
    /// Whole immutable backing pages (executable snapshots) this process still
    /// retains, mapped or not. Held by their provider; never freed by a kill.
    pub retained_pages: u64,
    /// Raw `JobId` of the process's job.
    pub job: u64,
}

/// Inserts `entry` into `out[..len]`, kept ordered by `private_pages`
/// (largest first, then larger `process_id`), dropping the smallest when full.
/// Returns the new length.
fn insert_largest(out: &mut [MemoryCensusEntry], len: usize, entry: MemoryCensusEntry) -> usize {
    let outranks = |a: &MemoryCensusEntry, b: &MemoryCensusEntry| {
        (a.private_pages, a.process_id) > (b.private_pages, b.process_id)
    };
    let mut at = len;
    while at > 0 && outranks(&entry, &out[at - 1]) {
        at -= 1;
    }
    if at == out.len() {
        return len;
    }
    let new_len = (len + 1).min(out.len());
    let mut index = new_len - 1;
    while index > at {
        out[index] = out[index - 1];
        index -= 1;
    }
    out[at] = entry;
    new_len
}

/// Fills `out` with live, non-exiting processes whose death would free the most
/// memory, largest `private_pages` first, and returns how many entries were
/// written.
///
/// This allocates nothing and reads each count from the frame descriptor ledger
/// and pinned-root backing counter without taking any process-state lock, so it
/// may run while a process is faulting, exiting, or being retired. Like Linux
/// `oom_badness()` it ranks by memory the victim alone holds and reports the
/// shared and retained parts beside it instead of in the score.
pub fn memory_census(out: &mut [MemoryCensusEntry]) -> usize {
    let table = PROCESS_TABLE.lock();
    let mut len = 0;
    for slot in table.slots.iter() {
        let Some(object) = slot.object.as_deref() else {
            continue;
        };
        if object.exiting || object.exit_pending {
            continue;
        }
        let leaves = kernel_mm::api::phys::data_leaf_census(object.mm_execution.root_phys())
            .unwrap_or_default();
        len = insert_largest(
            out,
            len,
            MemoryCensusEntry {
                process_id: object.process_id,
                parent_process_id: object.parent_process_id.unwrap_or(0),
                private_pages: leaves.private(),
                shared_pages: leaves.shared,
                retained_pages: object.mm_execution.retained_backing_pages(),
                job: object.job.to_raw(),
            },
        );
    }
    len
}

/// Whole-table totals of a memory census, for diagnostics only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MemoryAccount {
    pub processes: u64,
    pub private_pages: u64,
    pub shared_pages: u64,
}

/// Like [`memory_census`] but also totals every live process, so a boot log can
/// attribute used frames to process-private data, shared aliases and the rest
/// (page tables, executable snapshots, kernel pools).
pub fn memory_account(top: &mut [MemoryCensusEntry]) -> (MemoryAccount, usize) {
    let table = PROCESS_TABLE.lock();
    let mut len = 0;
    let mut total = MemoryAccount::default();
    for slot in table.slots.iter() {
        let Some(object) = slot.object.as_deref() else {
            continue;
        };
        let leaves = kernel_mm::api::phys::data_leaf_census(object.mm_execution.root_phys())
            .unwrap_or_default();
        total.processes += 1;
        total.private_pages += leaves.private();
        total.shared_pages += leaves.shared;
        len = insert_largest(
            top,
            len,
            MemoryCensusEntry {
                process_id: object.process_id,
                parent_process_id: object.parent_process_id.unwrap_or(0),
                private_pages: leaves.private(),
                shared_pages: leaves.shared,
                retained_pages: object.mm_execution.retained_backing_pages(),
                job: object.job.to_raw(),
            },
        );
    }
    (total, len)
}

pub enum WaitResult {
    Exited { pid: u64, status: i32 },
    StateChanged { pid: u64, status: i32 },
    Pending,
    NoMatchingChild,
}

pub fn with_process_state<R>(
    handle: ProcessHandle,
    f: impl FnOnce(u64, &UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process(handle)?;
    process.with_visible_state(f)
}

pub fn with_process_state_mut<R>(
    handle: ProcessHandle,
    f: impl FnOnce(u64, &mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process(handle)?;
    process.with_visible_state_mut(f)
}

/// Executes one nonblocking process-state mutation.
///
/// Exception recovery uses this instead of waiting on a task-owned lock: a
/// page fault may be interrupted by remote exec/exit, and parking the faulting
/// task before its exception frame has a committed continuation would lose the
/// sole recovery owner. `None` means either a stale process generation or
/// lock contention; both make the user fault fail closed without panicking the
/// kernel.
#[cfg(test)]
pub fn try_with_process_state_mut<R>(
    handle: ProcessHandle,
    f: impl FnOnce(u64, &mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process(handle)?;
    process.try_with_state_mut(f)
}

pub fn with_process_state_by_pid_mut<R>(
    process_id: u64,
    f: impl FnOnce(&mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process_by_pid(process_id)?;
    process.with_visible_state_mut(|_, state| f(state))
}

/// State access for the process's own teardown. `mark_process_exiting`
/// revokes visibility so nothing new is published, but the exit path still
/// owns the handle table and must drain it; the counted reference keeps the
/// state allocation alive and the lock serialises against late syscalls.
pub fn with_process_state_for_teardown_mut<R>(
    process_id: u64,
    f: impl FnOnce(&mut UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process_by_pid(process_id)?;
    Some(process.with_state_mut(|_, state| f(state)))
}

pub fn with_process_state_by_pid<R>(
    process_id: u64,
    f: impl FnOnce(&UserProcessState) -> R,
) -> Option<R> {
    let process = retain_process_by_pid(process_id)?;
    process.with_visible_state(|_, state| f(state))
}

pub fn any_visible_process(mut pred: impl FnMut(u64, u64, &UserProcessState) -> bool) -> bool {
    for process in retain_all_visible_processes() {
        let pid = process.process_id();
        let parent_pid = parent_process_id_of(pid).unwrap_or(0);
        if process.with_visible_state(|_, state| pred(pid, parent_pid, state)) == Some(true) {
            return true;
        }
    }
    false
}

pub fn for_each_visible_process(mut f: impl FnMut(u64, u64, &UserProcessState)) {
    for process in retain_all_visible_processes() {
        let pid = process.process_id();
        let parent_pid = parent_process_id_of(pid).unwrap_or(0);
        let _ = process.with_visible_state(|_, state| f(pid, parent_pid, state));
    }
}

pub fn for_each_visible_process_state_mut(mut f: impl FnMut(&mut UserProcessState)) {
    for process in retain_all_visible_processes() {
        process.with_visible_state_mut(|_, state| f(state));
    }
}

/// Why staging a new exec image was refused. `SealBusy` is transient: the old
/// address space still has an activation grant in flight and closing it would
/// strand the process, so the caller must cancel before any image effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageRefusal {
    /// The new address space could not take an execution pin.
    NewImagePin,
    /// The process generation is no longer retainable.
    ProcessGone,
    /// The exec reservation no longer authorizes the transfer.
    Transfer,
    /// The old address space refused to close admission (grant in flight).
    SealBusy,
    /// The replacement mapping metadata exceeds the Job budget.
    MappingQuota,
}

pub fn stage_exec_state(
    reservation: ExecReservation,
    address_space: ProcessAddressSpace,
    linux_process_state: crate::user::linux::LinuxProcessState,
    linux_memory_map: crate::user::linux::LinuxMemoryMapState,
    linux_runtime_profile: crate::user::linux::LinuxRuntimeProfile,
    exec_path: &str,
) -> Option<StagedExec> {
    stage_exec_state_checked(
        reservation,
        address_space,
        linux_process_state,
        linux_memory_map,
        linux_runtime_profile,
        exec_path,
    )
    .ok()
}

// Host process-table fixtures do not install the physical descriptor ledger.
fn bind_process_root_charge(space: &mut ProcessAddressSpace, job_index: usize) -> bool {
    #[cfg(not(test))]
    { space.bind_job_charge(job_index) }
    #[cfg(test)]
    { space.bind_job_charge_for_tests(job_index) }
}

pub fn stage_exec_state_checked(
    reservation: ExecReservation,
    mut address_space: ProcessAddressSpace,
    linux_process_state: crate::user::linux::LinuxProcessState,
    linux_memory_map: crate::user::linux::LinuxMemoryMapState,
    linux_runtime_profile: crate::user::linux::LinuxRuntimeProfile,
    exec_path: &str,
) -> Result<StagedExec, StageRefusal> {
    let new_root = address_space.root_phys().as_u64();
    let new_mm = MmExecutionPin::new(
        reservation.handle,
        reservation.next_mm_generation,
        address_space
            .pin_execution()
            .ok_or(StageRefusal::NewImagePin)?,
    );
    let _process = retain_process(reservation.handle).ok_or(StageRefusal::ProcessGone)?;
    let (process_id, job_index, detached_owner, state_lock, exec_memory_policy) = {
        let mut table = PROCESS_TABLE.lock();
        let Some(object) = table.lookup_object_mut(reservation.handle) else {
            return Err(StageRefusal::ProcessGone);
        };
        if !exec_commit_may_transfer(object, reservation) {
            return Err(StageRefusal::Transfer);
        }
        let job = object.job;
        let identity = (
            object.process_id,
            job.index() as usize,
            object.mm_owner,
            Arc::clone(&object.state_lock),
        );
        let policy = table.exec_memory_policy_for_job(job).ok_or(StageRefusal::Transfer)?;
        (identity.0, identity.1, identity.2, identity.3, policy)
    };
    if !address_space.bind_exec_memory_policy(exec_memory_policy) {
        return Err(StageRefusal::Transfer);
    }

    let staged = if let Some(owner_handle) = detached_owner {
        let replacement_mapping_kmem = kernel_mm::api::kmem_charge::SharedMeter::new(
            kernel_mm::api::kmem_charge::Class::Vma,
        );
        if !replacement_mapping_kmem.bind(
            job_index,
            address_space.immutable_mapping_metadata_bytes() as u64,
        ) {
            return Err(StageRefusal::MappingQuota);
        }
        address_space.set_mapping_meter(replacement_mapping_kmem.clone());
        if !bind_process_root_charge(&mut address_space, job_index) {
            return Err(StageRefusal::MappingQuota);
        }
        let mut bundle = state_lock.lock();
        let mut old_local = bundle
            .remove_vfork_local(process_id)
            .ok_or(StageRefusal::ProcessGone)?;
        drop(bundle);

        let (closed, fresh_state) = UserProcessState::replace_local_for_exec(
            &mut old_local,
            address_space,
            linux_process_state,
            linux_memory_map,
            linux_runtime_profile,
            exec_path,
            replacement_mapping_kmem,
        );
        let new_lock = Arc::new(ProcessStateLock::new(ProcessStateBundle::new(
            process_id,
            fresh_state,
        )));

        {
            let mut table = PROCESS_TABLE.lock();
            let object = table
                .lookup_object_mut(reservation.handle)
                .expect("authorized exec process disappeared before generation publication");
            assert!(
                exec_commit_may_transfer(object, reservation),
                "authorized exec reservation changed before generation publication"
            );
            let old_lock = core::mem::replace(&mut object.state_lock, new_lock);
            object.retired_state_locks.push(old_lock);
            object.mm_owner = None;
            object.mm_execution = new_mm.pin_for_publication();
            object.mm_generation = reservation.next_mm_generation;
            object.windows_exception_dispatcher = 0;
            object.exec_state_staged = true;
            let index = reservation.handle.index();
            let slot = &table.slots[index];
            publish_slot_visibility(index, slot);
        }

        Ok(StagedExec {
            reservation,
            new_root,
            new_mm,
            process_id,
            closed,
            old_state: ExecOldState::DetachedVfork(old_local),
            detached_owner: Some(owner_handle),
        })
    } else {
        let mut bundle = state_lock.lock();
        let replacement_mapping_kmem = bundle
            .reserve_exec_mapping_kmem(&address_space)
            .ok_or(StageRefusal::MappingQuota)?;
        // A later root-bind or seal refusal can still leave execution pins on
        // the staged root. Keep its meter until cold root reclamation too.
        address_space.set_mapping_meter(replacement_mapping_kmem.clone());
        if !bind_process_root_charge(&mut address_space, job_index) {
            return Err(StageRefusal::MappingQuota);
        }
        let result = bundle
            .with_state_for_pid(process_id, |state| {
                if !state.address_space().seal_execution() {
                    return Err(StageRefusal::SealBusy);
                }
                let (closed, old_state) = state.replace_for_exec(
                    address_space,
                    linux_process_state,
                    linux_memory_map,
                    linux_runtime_profile,
                    exec_path,
                    replacement_mapping_kmem,
                );
                Ok((closed, old_state))
            })
            .ok_or(StageRefusal::ProcessGone)?;
        drop(bundle);
        let (closed, old_state) = result?;

        {
            let mut table = PROCESS_TABLE.lock();
            let object = table
                .lookup_object_mut(reservation.handle)
                .expect("authorized exec process disappeared before generation publication");
            assert!(
                exec_commit_may_transfer(object, reservation),
                "authorized exec reservation changed before generation publication"
            );
            object.mm_execution = new_mm.pin_for_publication();
            object.mm_generation = reservation.next_mm_generation;
            object.windows_exception_dispatcher = 0;
            object.exec_state_staged = true;
            let index = reservation.handle.index();
            let slot = &table.slots[index];
            publish_slot_visibility(index, slot);
        }
        Ok(StagedExec {
            reservation,
            new_root,
            new_mm,
            process_id,
            closed,
            old_state: ExecOldState::Owned(old_state),
            detached_owner: None,
        })
    };
    if staged.is_ok() {
        record_lifecycle_marker(
            "lifecycle-exec-stage",
            reservation.handle,
            reservation.next_mm_generation,
            reservation.transaction_id,
        );
    }
    staged
}

pub(super) fn finalize_exec_state(
    staged: StagedExec,
    publication: super::scheduler::exec_transaction::ExecPublication,
) -> ExecFinalize {
    publication.assert_matches(staged.reservation, staged.new_root);
    let (exit_pending, pending_exit_status) = {
        let mut table = PROCESS_TABLE.lock();
        let object = table
            .lookup_object_mut(staged.reservation.handle)
            .expect("published exec process disappeared before finalization");
        assert!(
            object.exec_in_progress
                && object.exec_commit_authorized
                && object.exec_state_staged
                && object.lifecycle_transaction_id == staged.reservation.transaction_id
                && object.mm_generation == staged.reservation.next_mm_generation,
            "published exec transaction lost exact generation ownership"
        );
        object.exec_in_progress = false;
        object.exec_commit_authorized = false;
        object.exec_state_staged = false;
        let exit_pending = core::mem::take(&mut object.exit_pending);
        let pending_exit_status = if exit_pending {
            object.lifecycle_transaction_id = object
                .pending_exit_transaction_id
                .take()
                .expect("exec exit-pending latch lost its transaction identity");
            object.exiting = true;
            object.pending_exit_status
        } else {
            None
        };
        let index = staged.reservation.handle.index();
        publish_slot_visibility(index, &table.slots[index]);
        (exit_pending, pending_exit_status)
    };
    if let Some(owner_handle) = staged.detached_owner {
        release_mm_borrower_ref(owner_handle);
    }
    super::vfork_wait::complete_vfork(staged.process_id);
    record_lifecycle_marker(
        if exit_pending {
            "lifecycle-exec-publish-exit-pending"
        } else {
            "lifecycle-exec-publish"
        },
        staged.reservation.handle,
        staged.reservation.next_mm_generation,
        staged.reservation.transaction_id,
    );
    ExecFinalize {
        intent: publication.intent(),
        process_id: staged.process_id,
        exit_pending,
        pending_exit_status,
        closed: staged.closed,
        old_state: staged.old_state,
    }
}

fn exec_may_replace(object: &ProcessObject) -> bool {
    object.exec_in_progress
        && !object.exec_commit_authorized
        && !object.exiting
        && object.thread_count == 1
}

fn exec_reservation_matches(object: &ProcessObject, reservation: ExecReservation) -> bool {
    object.exec_in_progress
        && object.lifecycle_transaction_id == reservation.transaction_id
        && object.mm_generation == reservation.expected_mm_generation
        && ProcessTable::next_generation(object.mm_generation)
            == Some(reservation.next_mm_generation)
}

fn exec_commit_may_transfer(object: &ProcessObject, reservation: ExecReservation) -> bool {
    exec_reservation_matches(object, reservation)
        && object.exec_commit_authorized
        && !object.exec_state_staged
        && !object.exiting
}

pub fn begin_exec(handle: ProcessHandle) -> Option<ExecReservation> {
    let mut table = PROCESS_TABLE.lock();
    let object = table.lookup_object_mut(handle)?;
    if object.exiting || object.exec_in_progress {
        return None;
    }
    let next_mm_generation = ProcessTable::next_generation(object.mm_generation)?;
    let transaction_id = allocate_lifecycle_transaction_id()?;
    object.exec_in_progress = true;
    object.exec_commit_authorized = false;
    object.lifecycle_transaction_id = transaction_id;
    let reservation = ExecReservation {
        handle,
        expected_mm_generation: object.mm_generation,
        next_mm_generation,
        transaction_id,
    };
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    drop(table);
    record_lifecycle_marker(
        "lifecycle-exec-reserve",
        handle,
        reservation.expected_mm_generation,
        transaction_id,
    );
    Some(reservation)
}

pub fn authorize_exec(reservation: ExecReservation) -> bool {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(reservation.handle) else {
        return false;
    };
    if !exec_reservation_matches(object, reservation) || !exec_may_replace(object) {
        return false;
    }
    object.exec_commit_authorized = true;
    drop(table);
    record_lifecycle_marker(
        "lifecycle-exec-authorize",
        reservation.handle,
        reservation.expected_mm_generation,
        reservation.transaction_id,
    );
    true
}

pub fn cancel_exec(reservation: ExecReservation) -> bool {
    cancel_exec_owned(reservation).is_some()
}

/// Non-Copy evidence that this exact process reservation was cancelled.
pub(in crate::multitask) struct ExecCancellation {
    reservation: ExecReservation,
    terminal: bool,
    pending_exit_status: Option<i32>,
}
impl ExecCancellation {
    pub(in crate::multitask) fn terminal(&self) -> bool {
        self.terminal
    }
    pub(in crate::multitask) fn pending_exit_status(&self) -> Option<i32> {
        self.pending_exit_status
    }
    pub(in crate::multitask) fn matches(&self, reservation: ExecReservation) -> bool {
        self.reservation == reservation
    }
}
pub(in crate::multitask) fn cancel_exec_owned(
    reservation: ExecReservation,
) -> Option<ExecCancellation> {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(reservation.handle) else {
        return None;
    };
    if !exec_reservation_matches(object, reservation) {
        return None;
    }
    if object.exec_state_staged {
        panic!("exec invariant: staged process state cannot be cancelled after commit began");
    }
    object.exec_in_progress = false;
    object.exec_commit_authorized = false;
    object.exec_state_staged = false;
    let (exit_transaction, pending_exit_status) = if core::mem::take(&mut object.exit_pending) {
        let transaction_id = object
            .pending_exit_transaction_id
            .take()
            .expect("exec cancellation lost pending exit transaction identity");
        object.lifecycle_transaction_id = transaction_id;
        object.exiting = true;
        (
            Some((object.mm_generation, transaction_id)),
            object.pending_exit_status,
        )
    } else {
        (None, None)
    };
    let terminal = object.exiting;
    publish_slot_visibility(
        reservation.handle.index(),
        &table.slots[reservation.handle.index()],
    );
    drop(table);
    record_lifecycle_marker(
        "lifecycle-exec-cancel",
        reservation.handle,
        reservation.expected_mm_generation,
        reservation.transaction_id,
    );
    if let Some((mm_generation, transaction_id)) = exit_transaction {
        record_lifecycle_marker(
            "lifecycle-exit-after-exec-cancel",
            reservation.handle,
            mm_generation,
            transaction_id,
        );
    }
    Some(ExecCancellation {
        reservation,
        terminal,
        pending_exit_status,
    })
}

#[cfg(test)]
pub(in crate::multitask) fn test_exec_cancellation(
    reservation: ExecReservation,
) -> ExecCancellation {
    ExecCancellation {
        reservation,
        terminal: false,
        pending_exit_status: None,
    }
}

/// Write-once publication of a process's wait status. Returns `Some(true)` on
/// the first publication, `Some(false)` if a status was already published or
/// the process was aborted before activation, and `None` if no matching process
/// exists.
pub fn note_process_exit_status(process_id: u64, status: i32) -> Option<bool> {
    let mut table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    let object = table.slots[index].object.as_deref_mut()?;
    if object.aborted || object.exit_status_published {
        return Some(false);
    }
    object.exit_status = Some(status);
    object.exit_status_published = true;
    object.pending_exit_status = None;
    object.child_state_change = None;
    object.exiting = true;
    let parent = object.parent_process_id;
    publish_slot_visibility(index, &table.slots[index]);
    drop(table);
    super::vfork_wait::complete_vfork(process_id);
    // Publish first, wake second: a parent parked in `wait4` re-runs
    // `wait_for_child` and finds this status.
    if let Some(parent) = parent {
        super::wake_child_waiters(parent);
    }
    Some(true)
}

/// Result of an atomic first-wins process termination election.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessTerminationClaim {
    /// This call won the terminal election and marked the process exiting.
    Won,
    /// `exit_group`, a fault, abort, or another terminator already claimed it.
    AlreadyTerminated,
    /// An exec transaction currently owns the process; `exit_pending` is set
    /// and the first supplied wait status is preserved until exec completes or
    /// cancels.
    DeferredForExec,
    /// No matching process generation exists (or lifecycle IDs exhausted).
    Missing,
}

/// Atomically claims terminal ownership for `process_id`, preserving
/// `wait_status` if an exec transaction defers exit until completion/cancel.
pub fn try_claim_process_termination(
    process_id: u64,
    wait_status: i32,
) -> ProcessTerminationClaim {
    try_claim_process_termination_inner(process_id, None, Some(wait_status))
}

/// Exact-handle counterpart of [`try_claim_process_termination`].
pub(in crate::multitask) fn try_claim_process_termination_for_handle(
    handle: ProcessHandle,
    process_id: u64,
    wait_status: Option<i32>,
) -> ProcessTerminationClaim {
    try_claim_process_termination_inner(process_id, Some(handle), wait_status)
}

fn try_claim_process_termination_inner(
    process_id: u64,
    expected: Option<ProcessHandle>,
    wait_status: Option<i32>,
) -> ProcessTerminationClaim {
    let mut table = PROCESS_TABLE.lock();
    let index = if let Some(handle) = expected {
        let Some(slot) = table.slots.get(handle.index()) else {
            return ProcessTerminationClaim::Missing;
        };
        if slot.generation != handle.generation()
            || !slot
                .object
                .as_deref()
                .is_some_and(|o| o.process_id == process_id)
        {
            return ProcessTerminationClaim::Missing;
        }
        handle.index()
    } else {
        let Some(index) = table.find_pid_slot(process_id, |_| true) else {
            return ProcessTerminationClaim::Missing;
        };
        index
    };
    let handle = ProcessHandle::new(index, table.slots[index].generation);
    let Some(object) = table.slots[index].object.as_deref_mut() else {
        return ProcessTerminationClaim::Missing;
    };
    if object.exec_in_progress {
        let first = !object.exit_pending;
        if first {
            let Some(tx) = allocate_lifecycle_transaction_id() else {
                return ProcessTerminationClaim::Missing;
            };
            object.pending_exit_transaction_id = Some(tx);
        }
        object.exit_pending = true;
        if object.pending_exit_status.is_none() {
            object.pending_exit_status = wait_status;
        }
        let marker = if first {
            object
                .pending_exit_transaction_id
                .map(|tx| (object.mm_generation, tx))
        } else {
            None
        };
        publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
        drop(table);
        if let Some((mm_generation, transaction_id)) = marker {
            record_lifecycle_marker(
                "lifecycle-exit-pending",
                handle,
                mm_generation,
                transaction_id,
            );
        }
        return ProcessTerminationClaim::DeferredForExec;
    }
    if object.exiting {
        return ProcessTerminationClaim::AlreadyTerminated;
    }
    let Some(tx) = allocate_lifecycle_transaction_id() else {
        return ProcessTerminationClaim::Missing;
    };
    object.lifecycle_transaction_id = tx;
    object.exiting = true;
    if object.pending_exit_status.is_none() {
        object.pending_exit_status = wait_status;
    }
    let marker = (object.mm_generation, tx);
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    drop(table);
    super::vfork_wait::complete_vfork(process_id);
    record_lifecycle_marker("lifecycle-exit-seal", handle, marker.0, marker.1);
    ProcessTerminationClaim::Won
}

/// Returns the pending exit status stashed by a deferred exec exit or first
/// terminal claimant, if not yet consumed or published.
pub fn pending_exit_status_of(process_id: u64) -> Option<i32> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref()?.pending_exit_status
}

/// Takes the preserved pending exit status for the exact process generation.
pub(in crate::multitask) fn take_pending_exit_status_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> Option<i32> {
    let mut table = PROCESS_TABLE.lock();
    let object = table.lookup_object_mut(handle)?;
    if object.process_id != process_id || object.aborted || object.exit_status_published {
        return None;
    }
    object.pending_exit_status.take()
}

/// Records that an `exec` `exit_pending` termination won the process claim
/// inside `kernel-ps` and owes running the unified compat finalizer once.
pub(in crate::multitask) fn mark_exec_exit_finalizer_owed_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> bool {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return false;
    };
    if object.process_id != process_id || object.aborted || object.exit_status_published {
        return false;
    }
    object.exec_exit_finalizer_owed = true;
    true
}

/// Atomically resolves terminal exit-status custody for the exact `Turn::last()`
/// task.
///
/// Returns `(exit_wait_status, exec_exit_finalizer_owed)`:
/// - `exec_exit_finalizer_owed == true`: an `exec` `exit_pending` claim won
///   inside `kernel-ps` with no compat caller, so the cleanup worker must run
///   the unified finalizer once using the returned status.
/// - `object.exiting == true` (without `exec_exit_finalizer_owed`): another
///   claimant (`exit_group`, fault seal, `SIGKILL`, or foreign terminate) owns
///   status and finalization, so a racing `ExitedWithStatus` fallback is
///   suppressed.
/// - `object.exiting == false`: unclaimed last-thread `SYS_exit` or
///   `NtTerminateThread`; the returned status is claimed once by cleanup.
pub(in crate::multitask) fn take_terminal_exit_custody_for_handle(
    handle: ProcessHandle,
    process_id: u64,
    reason_status: Option<i32>,
) -> (Option<i32>, bool) {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return (reason_status, false);
    };
    if object.process_id != process_id || object.aborted || object.exit_status_published {
        return (None, false);
    }
    if object.exec_exit_finalizer_owed {
        object.exec_exit_finalizer_owed = false;
        return (
            Some(object.pending_exit_status.take().or(reason_status).unwrap_or(0)),
            true,
        );
    }
    if object.exiting {
        return (None, false);
    }
    (reason_status, false)
}

/// Preserves `status` on `pending_exit_status` only if no status, fault seal,
/// or abort has already claimed this exact process generation.
pub(in crate::multitask) fn set_pending_exit_status_if_absent(
    handle: ProcessHandle,
    process_id: u64,
    status: i32,
) -> bool {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return false;
    };
    if object.process_id != process_id
        || object.aborted
        || object.exit_status_published
        || object.fault_termination.is_some()
        || object.pending_exit_status.is_some()
    {
        return false;
    }
    object.pending_exit_status = Some(status);
    true
}

/// Whether an exec transaction currently holds `handle`.
pub(in crate::multitask) fn is_exec_in_progress_for_handle(handle: ProcessHandle) -> bool {
    let table = PROCESS_TABLE.lock();
    table
        .lookup_object(handle)
        .is_some_and(|object| object.exec_in_progress)
}

/// Checks whether a newly spawned, un-activated process may be aborted.
pub(in crate::multitask) fn can_abort_process_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> bool {
    let table = PROCESS_TABLE.lock();
    table.lookup_object(handle).is_some_and(|object| {
        object.process_id == process_id
            && !object.exec_in_progress
            && !object.exec_state_staged
            && !object.exiting
            && object.exit_status.is_none()
            && object.thread_count == 1
    })
}

/// Marks a newly spawned, un-activated process as aborted so it is never
/// waitable, refuses exit-status publication, and is reclaimed immediately once
/// its single thread detaches and service cleanup acknowledges it.
pub(in crate::multitask) fn mark_process_aborted_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> bool {
    let mut table = PROCESS_TABLE.lock();
    let Some(slot) = table.slots.get_mut(handle.index()) else {
        return false;
    };
    if slot.generation != handle.generation() {
        return false;
    }
    let Some(object) = slot.object.as_deref_mut() else {
        return false;
    };
    if object.process_id != process_id
        || object.exec_in_progress
        || object.exec_state_staged
        || object.exiting
        || object.exit_status.is_some()
        || object.thread_count != 1
    {
        return false;
    }
    let Some(transaction_id) = allocate_lifecycle_transaction_id() else {
        return false;
    };
    object.lifecycle_transaction_id = transaction_id;
    object.exiting = true;
    object.aborted = true;
    object.waited = true;
    object.child_state_change = None;
    object.exit_status = None;
    object.pending_exit_status = None;
    let mm_generation = object.mm_generation;
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    drop(table);
    super::vfork_wait::complete_vfork(process_id);
    record_lifecycle_marker("lifecycle-spawn-abort", handle, mm_generation, transaction_id);
    true
}

/// Record child state under the original census' physical process pin. The
/// parent PID is a notification hint, not authority over a parent allocation.
/// No process-table leaf spans recipient acquisition or signal/wake work.
pub(in crate::multitask) fn note_job_control(
    pin: &pin_owner::ProcessObjectPin,
    process_id: u64,
    stop_signal: Option<u8>,
) -> Option<Option<u64>> {
    let handle = pin.handle();
    let mut table = PROCESS_TABLE.lock();
    let slot = table.slots.get_mut(handle.index())?;
    if slot.generation != handle.generation() { return None; }
    let object = slot.object.as_deref_mut()?;
    if object.process_id != process_id || object.exiting { return None; }
    object.child_state_change = Some(match stop_signal {
        Some(signal) => ChildStateChange::Stopped(signal),
        None => ChildStateChange::Continued,
    });
    Some(object.parent_process_id)
}

/// Mark a process as exiting before callers tear down resources that it owns.
/// The object stays available until its tasks retire and its parent reaps it.
#[cfg(test)]
pub fn mark_process_exiting(process_id: u64) -> Option<()> {
    mark_process_exiting_inner(process_id, None)
}

/// Captured group commands must name the exact physical process generation,
/// not silently recover a foreign allocation through a copied PID.
pub(in crate::multitask) fn mark_process_exiting_for_handle(
    handle: ProcessHandle,
    process_id: u64,
) -> Option<()> {
    mark_process_exiting_inner(process_id, Some(handle))
}

fn mark_process_exiting_inner(process_id: u64, expected: Option<ProcessHandle>) -> Option<()> {
    match try_claim_process_termination_inner(process_id, expected, None) {
        ProcessTerminationClaim::Won | ProcessTerminationClaim::AlreadyTerminated => Some(()),
        ProcessTerminationClaim::DeferredForExec | ProcessTerminationClaim::Missing => None,
    }
}

/// Result of [`seal_fault_termination`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::multitask) enum FaultSeal {
    /// This fault is the first terminal event of the process: it published the
    /// exiting mark and owns the wait status and the group termination.
    First,
    /// The process was already exiting (exit_group, rootd/watchdog terminate or
    /// an earlier fault); the earlier terminal event owns status and group exit.
    Lost,
    /// Exec transition or exhausted lifecycle ids: no seal was taken.
    Unavailable,
}

/// A fatal user fault's atomic first-wins claim on the process's terminal
/// status. The exiting mark and the fault seal change under one `PROCESS_TABLE`
/// critical section, so concurrent faults, `exit_group` and external
/// terminators elect exactly one owner. Safe with IF clear: the table lock is
/// an ordinary leaf and nothing else is acquired while it is held.
pub(in crate::multitask) fn seal_fault_termination(
    handle: ProcessHandle,
    process_id: u64,
    task_id: u64,
    vector: u8,
) -> FaultSeal {
    let mut table = PROCESS_TABLE.lock();
    let Some(object) = table.lookup_object_mut(handle) else {
        return FaultSeal::Unavailable;
    };
    if object.process_id != process_id || object.exec_in_progress {
        return FaultSeal::Unavailable;
    }
    if object.exiting {
        return FaultSeal::Lost;
    }
    let Some(transaction_id) = allocate_lifecycle_transaction_id() else {
        return FaultSeal::Unavailable;
    };
    object.lifecycle_transaction_id = transaction_id;
    object.exiting = true;
    object.fault_termination = Some((task_id, vector));
    let marker = (object.mm_generation, transaction_id);
    publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
    drop(table);
    record_lifecycle_marker("lifecycle-exit-seal", handle, marker.0, marker.1);
    FaultSeal::First
}

/// Whether `task_id` holds the process's fault-status seal.
pub(in crate::multitask) fn fault_termination_owner(
    handle: ProcessHandle,
    task_id: u64,
) -> Option<u8> {
    let mut table = PROCESS_TABLE.lock();
    let object = table.lookup_object_mut(handle)?;
    object.fault_termination.filter(|&(owner, _)| owner == task_id).map(|(_, vector)| vector)
}

/// Atomically marks the process exiting and reports whether this call won the
/// transition. Resource owners use the `true` result to perform exactly-once
/// service-side open-description teardown under concurrent exit_group calls.
pub fn mark_process_exiting_once(process_id: u64) -> Option<bool> {
    match try_claim_process_termination_inner(process_id, None, None) {
        ProcessTerminationClaim::Won => Some(true),
        ProcessTerminationClaim::AlreadyTerminated | ProcessTerminationClaim::DeferredForExec => {
            Some(false)
        }
        ProcessTerminationClaim::Missing => None,
    }
}

pub fn is_process_exiting(process_id: u64) -> Option<bool> {
    // Every IPC syscall asks this several times, and it was the single busiest
    // acquisition site in the kernel: a global table lock plus a full slot walk
    // to read one bool. A live publication already means "not exiting", so the
    // affirmative answer needs no lock at all. Only the cases the publication
    // cannot distinguish -- exiting, mid-exec, or unknown -- reach the table.
    if identity::published_process_is_live_by_pid(process_id) {
        return Some(false);
    }
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref().map(|object| object.exiting)
}

pub fn thread_count_by_pid(process_id: u64) -> Option<usize> {
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref().map(|object| object.thread_count)
}

pub fn wait_for_child(
    parent_process_id: u64,
    target_pid: i64,
    include_stopped: bool,
    include_continued: bool,
) -> WaitResult {
    if target_pid == 0 || target_pid < -1 {
        return WaitResult::NoMatchingChild;
    }

    let mut table = PROCESS_TABLE.lock();
    let mut saw_child = false;
    let mut queued_handle = None;
    let mut queued_identity = None;
    let mut exited = None;

    let mut check_slot = |index: usize, slot: &mut ProcessSlot| -> bool {
        let generation = slot.generation;
        let Some(object) = slot.object.as_deref_mut() else {
            return false;
        };
        // Logical wait consumption is final even while references or threads
        // keep the physical process object alive for teardown.
        if object.parent_process_id != Some(parent_process_id) || object.waited || object.aborted {
            return false;
        }
        let pid = object.process_id;
        saw_child = true;
        if let Some(status) = object.exit_status {
            object.waited = true;
            if object.thread_count == 0 && object.ref_count == 0 && !object.queued_for_reap {
                object.queued_for_reap = true;
                let handle = ProcessHandle::new(index, generation);
                queued_handle = Some(handle);
                queued_identity = Some((
                    handle,
                    object.mm_generation,
                    object.lifecycle_transaction_id,
                ));
            }
            exited = Some(WaitResult::Exited { pid, status });
            return true;
        }
        let status = match object.child_state_change {
            Some(ChildStateChange::Stopped(signal)) if include_stopped => {
                Some((i32::from(signal) << 8) | 0x7f)
            }
            Some(ChildStateChange::Continued) if include_continued => Some(0xffff),
            _ => None,
        };
        if let Some(status) = status {
            object.child_state_change = None;
            exited = Some(WaitResult::StateChanged { pid, status });
            return true;
        }
        false
    };

    if target_pid > 0 {
        if let Some(index) = table.find_pid_slot(target_pid as u64, |object| {
            object.parent_process_id == Some(parent_process_id) && !object.waited && !object.aborted
        }) {
            if let Some(slot) = table.slots.get_mut(index) {
                let _ = check_slot(index, slot);
            }
        }
    } else {
        let word_limit = table.slots.len().div_ceil(64).min(OCCUPIED_WORDS);
        'scan: for word_idx in 0..word_limit {
            let mut bits = table.occupied_mask[word_idx];
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let index = word_idx * 64 + bit;
                if let Some(slot) = table.slots.get_mut(index) {
                    if check_slot(index, slot) {
                        break 'scan;
                    }
                }
            }
        }
    }

    if let Some(handle) = queued_handle {
        table.push_reap_handle(handle);
    }

    drop(table);
    if queued_handle.is_some() {
        super::kick_housekeeping();
    }
    if let Some((handle, mm_generation, transaction_id)) = queued_identity {
        record_lifecycle_marker(
            "lifecycle-reap-queued",
            handle,
            mm_generation,
            transaction_id,
        );
    }

    if let Some(result) = exited {
        // Another parent thread may have armed after the exit publication but
        // before this one consumed the last matching child. It must recheck
        // eligibility (and return ECHILD), not wait for physical reclamation.
        super::child_wait::wake_child_waiters(parent_process_id);
        return result;
    }

    if saw_child {
        return WaitResult::Pending;
    }
    WaitResult::NoMatchingChild
}

pub fn reap_exited_processes() -> usize {
    // Consume before scanning: a concurrent last-pin release survives for
    // this scan or the next one, never gets erased after the scan.
    let pin_reap_pending = pin_owner::take_reap_notification();
    let mut reaped = 0usize;
    let (queue, queue_len, scan_all) = {
        let mut table = PROCESS_TABLE.lock();
        let queue = core::mem::replace(&mut table.reap_queue, [None; REAP_QUEUE_CAPACITY]);
        let queue_len = core::mem::replace(&mut table.reap_len, 0);
        let scan_all = core::mem::replace(&mut table.reap_scan_pending, false) || pin_reap_pending;
        (queue, queue_len, scan_all)
    };
    let mut queue_next = 0usize;
    let mut scan_next = 0usize;
    loop {
        // Each pass reclaims a bounded batch, so the table lock is never held
        // across an unbounded number of slots and the stack never scales with
        // the number of process slots.
        let mut reclaimed: [Option<Box<ProcessObject>>; REAP_BATCH] =
            [const { None }; REAP_BATCH];
        let mut markers: [Option<(ProcessHandle, u32, u64)>; REAP_BATCH] =
            [const { None }; REAP_BATCH];
        let mut reclaimed_len = 0usize;
        let finished = {
            let mut table = PROCESS_TABLE.lock();
            while queue_next < queue_len && reclaimed_len < REAP_BATCH {
                let handle = queue[queue_next];
                queue_next += 1;
                let Some(handle) = handle else { continue };
                let index = handle.index();
                let Some(slot) = table.lookup_slot_mut(handle) else {
                    continue;
                };
                let identity = slot.object.as_deref().map(|object| {
                    (handle, object.mm_generation, object.lifecycle_transaction_id)
                });
                let Some(object) = reclaim_slot(&mut table, index) else {
                    continue;
                };
                markers[reclaimed_len] = identity;
                reclaimed[reclaimed_len] = Some(object);
                reclaimed_len += 1;
            }
            let mut scanned = 0usize;
            while scan_all
                && queue_next >= queue_len
                && scan_next < table.slots.len()
                && reclaimed_len < REAP_BATCH
                && scanned < REAP_SCAN_STRIDE
            {
                let index = scan_next;
                scan_next += 1;
                scanned += 1;
                let slot = &table.slots[index];
                let handle = ProcessHandle::new(index, slot.generation);
                let identity = slot.object.as_deref().map(|object| {
                    (handle, object.mm_generation, object.lifecycle_transaction_id)
                });
                let Some(object) = reclaim_slot(&mut table, index) else {
                    continue;
                };
                markers[reclaimed_len] = identity;
                reclaimed[reclaimed_len] = Some(object);
                reclaimed_len += 1;
            }
            queue_next >= queue_len && (!scan_all || scan_next >= table.slots.len())
        };
        reaped += reclaimed_len;
        for (handle, mm_generation, transaction_id) in
            markers.into_iter().take(reclaimed_len).flatten()
        {
            record_lifecycle_marker(
                "lifecycle-reap-complete",
                handle,
                mm_generation,
                transaction_id,
            );
        }
        // Objects are destroyed after the table lock is released.
        drop(reclaimed);
        if finished {
            break;
        }
    }
    kernel_mm::api::address_space::drain_retired_address_spaces(16);
    if reaped > 0 {
        super::resource_wait::notify_resource(
            super::resource_wait::RES_PROCESS_SLOT | super::resource_wait::RES_JOB_PROCESS,
        );
    }
    reaped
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

/// Fixture stamps carry no live process authority; production still uses begin_exec.
#[cfg(test)]
pub(super) fn test_exec_stamp(generation: u32, mm: u32, transaction: u64) -> ExecReservation {
    ExecReservation {
        handle: ProcessHandle::new(0, generation),
        expected_mm_generation: mm,
        next_mm_generation: mm + 1,
        transaction_id: transaction,
    }
}

/// Host-only image fixture; no live table/MM-generation publication authority.
#[cfg(test)]
pub(in crate::multitask) fn test_execution_mm(
    reservation: ExecReservation,
    mm: &ProcessAddressSpace,
) -> MmExecutionPin {
    MmExecutionPin::new(
        reservation.handle,
        reservation.next_mm_generation,
        mm.pin_execution().unwrap(),
    )
}
#[cfg(test)]
#[path = "process_table/exec_tests.rs"]
mod exec_tests;
#[cfg(test)]
pub(crate) mod tests {
    use core::sync::atomic::AtomicU64;

    use crate::multitask::SpawnTaskError;

    use super::{
        attach_task, begin_exec, cancel_exec, clear_publication_for_test, create_process,
        create_process_with_parent, detach_task, is_process_exiting, mark_process_exiting,
        note_job_control, note_process_exit_status, own_process_ref, process_state_is_visible,
        reap_exited_processes, retain_process, thread_count_by_pid, try_with_process_state_mut,
        wait_for_child, ExecReservation, LockClass, ProcessHandle, ProcessObject, ProcessTable,
        WaitResult, live_process_identity, pin_owner, process_limit, set_process_limit,
    };
    /// Structural process directory ceiling for test fixture resets.
    fn root_process_limit() -> usize {
        SLOT_CEILING
    }
    use crate::multitask::slot_dir::{SLOT_CEILING, SLOT_CHUNK};
    use crate::memory::paging::ProcessAddressSpace;
    use crate::user::process_state::UserProcessState;

    mod identity_tests;
    mod pid_index_tests;

    mod census_tests {
        use super::super::{MemoryCensusEntry, insert_largest};

        fn entry(process_id: u64, private_pages: u64) -> MemoryCensusEntry {
            MemoryCensusEntry {
                process_id,
                parent_process_id: 1,
                private_pages,
                shared_pages: 0,
                retained_pages: 0,
                job: 1,
            }
        }

        #[test]
        fn census_ranks_by_private_pages_and_ignores_shared_and_retained() {
            // A Chrome-like child: huge retained snapshot and shared aliases,
            // few private pages. It must rank below a plain private hog.
            let chrome = MemoryCensusEntry {
                shared_pages: 400_000,
                retained_pages: 450_000,
                ..entry(20, 100)
            };
            let hog = entry(21, 5_000);
            let mut out = [MemoryCensusEntry::default(); 2];
            let mut len = insert_largest(&mut out, 0, chrome);
            len = insert_largest(&mut out, len, hog);
            assert_eq!(len, 2);
            assert_eq!([out[0].process_id, out[1].process_id], [21, 20]);
        }

        #[test]
        fn census_keeps_the_largest_first_and_breaks_ties_toward_the_younger_pid() {
            let mut out = [MemoryCensusEntry::default(); 3];
            let mut len = 0;
            for (pid, pages) in [(10, 5), (11, 50), (12, 5), (13, 20)] {
                len = insert_largest(&mut out, len, entry(pid, pages));
            }
            assert_eq!(len, 3);
            assert_eq!(
                [out[0].process_id, out[1].process_id, out[2].process_id],
                [11, 13, 12]
            );
        }

        #[test]
        fn the_live_census_lists_a_process_until_it_is_marked_exiting() {
            use super::super::{
                create_process_with_parent, mark_process_exiting, memory_census,
            };
            use super::{isolate_process_table, new_state};
            let _isolation = isolate_process_table();
            create_process_with_parent(8_101, Some(1), new_state()).expect("process 8101");
            create_process_with_parent(8_102, Some(8_101), new_state()).expect("process 8102");
            let mut out = [MemoryCensusEntry::default(); 4];
            let count = memory_census(&mut out);
            let mut live: std::vec::Vec<(u64, u64)> = out[..count]
                .iter()
                .map(|entry| (entry.process_id, entry.parent_process_id))
                .collect();
            live.sort_unstable();
            assert_eq!(live, [(8_101, 1), (8_102, 8_101)]);

            mark_process_exiting(8_101).expect("mark exiting");
            let count = memory_census(&mut out);
            assert_eq!(count, 1);
            assert_eq!(out[0].process_id, 8_102);
        }

        #[test]
        fn census_includes_immutable_backing_not_present_in_owned_leaf_ledger() {
            use super::super::{create_process, detach_task, mark_process_exiting, memory_census, reap_exited_processes};
            use super::{isolate_process_table, new_state};
            let _isolation = isolate_process_table();
            let mut state = new_state();
            state.address_space_mut().add_immutable_metadata_for_tests();
            let handle = create_process(8_104, state).expect("immutable-backed process");
            let mut out = [MemoryCensusEntry::default(); 1];
            assert_eq!(memory_census(&mut out), 1);
            assert_eq!(out[0].process_id, 8_104);
            assert_eq!(
                (out[0].private_pages, out[0].shared_pages, out[0].retained_pages),
                (0, 0, 1),
                "retained immutable backing is reported but is not a private charge"
            );
            mark_process_exiting(8_104).expect("mark immutable process exiting");
            detach_task(handle).expect("detach modeled task");
            assert_eq!(reap_exited_processes(), 1);
            kernel_mm::api::address_space::drain_retired_address_spaces(128);
        }

        #[test]
        fn a_full_census_drops_an_entry_smaller_than_all_it_holds() {
            let mut out = [MemoryCensusEntry::default(); 2];
            let mut len = insert_largest(&mut out, 0, entry(1, 10));
            len = insert_largest(&mut out, len, entry(2, 20));
            len = insert_largest(&mut out, len, entry(3, 5));
            assert_eq!(len, 2);
            assert_eq!([out[0].process_id, out[1].process_id], [2, 1]);
        }
    }

    // These tests exercise the one global process table and call the global
    // reaper. Running them concurrently lets one test reap another test's
    // exited slot, turning exact lifecycle assertions into scheduler-order
    // flakes. Keep only this shared-state group serialized.
    pub(crate) static PROCESS_TABLE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Takes the shared-state lock, ignoring poisoning.
    ///
    /// The lock guards a group, so a poisoned lock fails every member of that
    /// group. One flaky test therefore reported as nineteen failures, all with
    /// the same `PoisonError` message and none of them naming the test that
    /// actually panicked -- the root cause was the only thing the output did not
    /// contain. Poisoning has nothing to protect here either: the guard's `Drop`
    /// calls `reset_for_tests`, so the next holder starts from a clean table
    /// whether or not the previous one unwound.
    pub(crate) fn lock_process_table_for_tests() -> std::sync::MutexGuard<'static, ()> {
        PROCESS_TABLE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) struct ProcessTableTestIsolation {
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for ProcessTableTestIsolation {
        fn drop(&mut self) {
            super::reset_for_tests();
        }
    }

    pub(crate) fn isolate_process_table() -> ProcessTableTestIsolation {
        let guard = lock_process_table_for_tests();
        super::reset_for_tests();
        ProcessTableTestIsolation { _guard: guard }
    }

    pub(super) fn new_state() -> UserProcessState {
        UserProcessState::new(
            ProcessAddressSpace::empty_for_tests(),
            None,
            None,
            None,
            None,
            false,
            "/test.elf",
        )
    }

    /// Acquisitions of one tracked lock class during `body`.
    ///
    /// A performance invariant needs a number, not a comment: a path that
    /// quietly reopens a global lock still produces correct bytes, so nothing
    /// but a count objects to it. The per-class census is charged on the host
    /// path for exactly this.
    fn process_table_acquisitions_during<R>(body: impl FnOnce() -> R) -> (R, u64) {
        let class = LockClass::ProcessTable as usize;
        let _ = nucleus_core::util::lockdep::work_budget::take_class_census();
        let value = body();
        let census = nucleus_core::util::lockdep::work_budget::take_class_census();
        (value, census[class])
    }

    /// The hot path's whole reason to exist. A running thread already pins its
    /// own process object, so binding it must not enter the one global table
    /// that every process shares; a counted retain enters it twice, once to
    /// take the count and once to give it back.
    #[test]
    fn an_own_thread_pin_enters_the_global_process_table_zero_times() {
        let _isolation = isolate_process_table();
        let handle = create_process(0x9101, new_state()).expect("test process");
        attach_task(handle).expect("test thread");

        let (counted, counted_acquisitions) = process_table_acquisitions_during(|| {
            let reference = retain_process(handle).expect("counted retain");
            let process_id = reference.process_id();
            drop(reference);
            process_id
        });
        assert_eq!(counted, 0x9101);
        assert_eq!(
            counted_acquisitions, 2,
            "a counted retain is exactly the retain and its release"
        );

        let (pinned, pinned_acquisitions) = process_table_acquisitions_during(|| {
            let reference = own_process_ref(handle, 0x9101).expect("own-thread pin");
            let process_id = reference.process_id();
            drop(reference);
            process_id
        });
        assert_eq!(pinned, 0x9101);
        assert_eq!(
            pinned_acquisitions, 0,
            "the own-thread pin must not enter the global process table"
        );
    }

    #[test]
    fn an_own_thread_pin_answers_from_the_published_state_pointer() {
        let _isolation = isolate_process_table();
        let handle = create_process(0x9201, new_state()).expect("test process");
        attach_task(handle).expect("test thread");
        let reference = own_process_ref(handle, 0x9201).expect("own-thread pin");
        assert!(reference.with_visible_state(|_, _| ()).is_some());

        // A slot with no committed identity cannot be pinned at all, and an
        // already-pinned reference stops answering rather than dereferencing a
        // payload whose lifecycle publication was revoked.
        clear_publication_for_test(handle.index());
        assert!(own_process_ref(handle, 0x9201).is_none());
        assert!(reference.with_visible_state(|_, _| ()).is_none());
    }

    #[test]
    fn process_generations_fail_closed_instead_of_aliasing_stale_handles() {
        assert_eq!(ProcessTable::next_generation(1), Some(2));
        assert_eq!(ProcessTable::next_generation(u32::MAX), None);
    }

    #[test]
    fn lifecycle_transaction_ids_are_nonzero_unique_and_fail_closed_at_exhaustion() {
        let counter = AtomicU64::new(1);
        assert_eq!(
            super::allocate_nonwrapping_lifecycle_transaction_id(&counter),
            Some(1)
        );
        assert_eq!(
            super::allocate_nonwrapping_lifecycle_transaction_id(&counter),
            Some(2)
        );

        // The old u32 ceiling is no longer an exhaustion point.
        let past_u32 = AtomicU64::new(u64::from(u32::MAX));
        assert_eq!(
            super::allocate_nonwrapping_lifecycle_transaction_id(&past_u32),
            Some(u64::from(u32::MAX))
        );
        assert_eq!(
            super::allocate_nonwrapping_lifecycle_transaction_id(&past_u32),
            Some(u64::from(u32::MAX) + 1)
        );

        let exhausted = AtomicU64::new(u64::MAX - 1);
        assert_eq!(
            super::allocate_nonwrapping_lifecycle_transaction_id(&exhausted),
            Some(u64::MAX - 1)
        );
        assert_eq!(
            super::allocate_nonwrapping_lifecycle_transaction_id(&exhausted),
            None
        );
    }

    #[test]
    fn stale_exec_transaction_id_cannot_authorize_or_cancel_live_reservation() {
        let _isolation = isolate_process_table();
        let handle = create_process(5_050, new_state()).expect("process handle");
        let reservation = begin_exec(handle).expect("exec reservation");
        let stale = ExecReservation {
            transaction_id: reservation.transaction_id.wrapping_add(1),
            ..reservation
        };
        assert!(!super::authorize_exec(stale));
        assert!(!cancel_exec(stale));
        assert!(cancel_exec(reservation));
    }

    #[test]
    fn exit_pending_wins_when_exec_is_cancelled() {
        let _isolation = isolate_process_table();
        let handle = create_process(5_051, new_state()).expect("process handle");
        let reservation = begin_exec(handle).expect("exec reservation");
        assert_eq!(mark_process_exiting(5_051), None);
        assert!(cancel_exec(reservation));
        assert_eq!(is_process_exiting(5_051), Some(true));
        assert_eq!(attach_task(handle), Err(SpawnTaskError::ProcessExiting));
        detach_task(handle).expect("detach exiting task");
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn parent_wait_is_required_before_child_reap() {
        let _isolation = isolate_process_table();
        let parent = create_process(5_060, new_state()).expect("parent");
        let child = create_process_with_parent(5_061, Some(5_060), new_state()).expect("child");
        note_process_exit_status(5_061, 0).expect("child exit status");
        detach_task(child).expect("child detach");
        assert_eq!(reap_exited_processes(), 0);
        assert!(matches!(
            wait_for_child(5_060, 5_061, false, false),
            WaitResult::Exited {
                pid: 5_061,
                status: 0
            }
        ));
        assert_eq!(reap_exited_processes(), 1);
        detach_task(parent).expect("parent detach");
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn child_is_not_reaped_before_exit_status_publication_and_parent_wait() {
        let _isolation = isolate_process_table();
        let parent = create_process(5_062, new_state()).expect("parent");
        let child = create_process_with_parent(5_063, Some(5_062), new_state()).expect("child");
        detach_task(child).expect("child detach");
        // Terminator retirement drops thread_count to 0 before note_process_exit_status runs.
        assert_eq!(reap_exited_processes(), 0);
        assert!(matches!(
            wait_for_child(5_062, 5_063, false, false),
            WaitResult::Pending
        ));
        note_process_exit_status(5_063, 9).expect("child kill status");
        assert!(matches!(
            wait_for_child(5_062, 5_063, false, false),
            WaitResult::Exited {
                pid: 5_063,
                status: 9
            }
        ));
        assert_eq!(reap_exited_processes(), 1);
        detach_task(parent).expect("parent detach");
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn exited_child_of_a_dead_parent_is_reaped_without_a_wait() {
        let _isolation = isolate_process_table();
        let parent = create_process(5_064, new_state()).expect("parent");
        let child = create_process_with_parent(5_065, Some(5_064), new_state()).expect("child");
        note_process_exit_status(5_065, 0).expect("child exit status");
        detach_task(child).expect("child detach");
        // The parent is alive: the zombie waits for its `wait4`.
        assert_eq!(reap_exited_processes(), 0);
        // The parent exits: nothing can ever wait for the zombie, so the next
        // reap pass (one scan, no queue entry exists for the child) frees both.
        detach_task(parent).expect("parent detach");
        assert_eq!(reap_exited_processes(), 2);
        assert_eq!(thread_count_by_pid(5_065), None, "the orphan object is gone");
    }

    #[test]
    fn orphan_is_reaped_while_its_exited_parent_is_still_an_unwaited_zombie() {
        let _isolation = isolate_process_table();
        let grandparent = create_process(5_066, new_state()).expect("grandparent");
        let parent =
            create_process_with_parent(5_067, Some(5_066), new_state()).expect("parent");
        let child = create_process_with_parent(5_068, Some(5_067), new_state()).expect("child");
        note_process_exit_status(5_068, 0).expect("child exit status");
        detach_task(child).expect("child detach");
        assert_eq!(reap_exited_processes(), 0);
        note_process_exit_status(5_067, 0).expect("parent exit status");
        detach_task(parent).expect("parent detach");
        // The parent stays as a zombie for the grandparent; the child does not.
        assert_eq!(reap_exited_processes(), 1);
        assert_eq!(thread_count_by_pid(5_068), None);
        assert_eq!(thread_count_by_pid(5_067), Some(0));
        assert!(matches!(
            wait_for_child(5_066, 5_067, false, false),
            WaitResult::Exited { pid: 5_067, status: 0 }
        ));
        assert_eq!(reap_exited_processes(), 1);
        detach_task(grandparent).expect("grandparent detach");
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn child_exiting_after_its_parent_died_is_reaped_on_its_own_exit() {
        let _isolation = isolate_process_table();
        let parent = create_process(5_069, new_state()).expect("parent");
        let child = create_process_with_parent(5_070, Some(5_069), new_state()).expect("child");
        detach_task(parent).expect("parent detach");
        assert_eq!(reap_exited_processes(), 1);
        detach_task(child).expect("child detach");
        assert_eq!(reap_exited_processes(), 1);
        assert_eq!(thread_count_by_pid(5_070), None);
    }

    #[test]
    fn a_child_of_a_live_parent_survives_scans_until_it_is_waited() {
        let _isolation = isolate_process_table();
        let parent = create_process(5_071, new_state()).expect("parent");
        let child = create_process_with_parent(5_072, Some(5_071), new_state()).expect("child");
        note_process_exit_status(5_072, 3).expect("child exit status");
        detach_task(child).expect("child detach");
        // An unrelated exit forces a full scan; the live parent's zombie stays.
        let other = create_process(5_073, new_state()).expect("other");
        detach_task(other).expect("other detach");
        assert_eq!(reap_exited_processes(), 1);
        assert_eq!(thread_count_by_pid(5_072), Some(0));
        assert!(matches!(
            wait_for_child(5_071, 5_072, false, false),
            WaitResult::Exited { pid: 5_072, status: 3 }
        ));
        assert_eq!(reap_exited_processes(), 1);
        detach_task(parent).expect("parent detach");
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn retained_ref_delays_reclaim_until_drop() {
        let _guard = lock_process_table_for_tests();
        let handle = create_process(42, new_state()).expect("process handle");
        let retained = retain_process(handle).expect("retained process");
        detach_task(handle).expect("detach");
        assert_eq!(reap_exited_processes(), 0);
        drop(retained);
        assert_eq!(reap_exited_processes(), 1);
    }

    /// Restores the boot default so a growth test cannot leak its limit.
    struct ProcessLimitGuard;
    impl ProcessLimitGuard {
        fn raise(limit: usize) -> Self {
            assert_eq!(set_process_limit(limit), limit);
            Self
        }
    }
    impl Drop for ProcessLimitGuard {
        fn drop(&mut self) {
            set_process_limit(root_process_limit());
        }
    }

    #[test]
    fn process_limit_defaults_to_directory_ceiling_and_enforces_narrowed_limit() {
        let _isolation = isolate_process_table();
        assert_eq!(process_limit(), SLOT_CEILING);
        let _limit = ProcessLimitGuard::raise(16);
        for pid in 0..16_u64 {
            create_process(10_000 + pid, new_state()).expect("a slot below the limit");
        }
        assert!(
            create_process(99_999, new_state()).is_none(),
            "the 17th process is refused at the configured limit"
        );
    }

    #[test]
    fn a_raised_limit_grows_the_slot_table_and_every_side_array_follows() {
        let _isolation = isolate_process_table();
        let _limit = ProcessLimitGuard::raise(100);
        let mut handles = std::vec::Vec::new();
        for pid in 0..100_u64 {
            let handle = create_process(20_000 + pid, new_state())
                .unwrap_or_else(|| panic!("process {pid} below the raised limit"));
            handles.push(handle);
        }
        assert!(create_process(29_999, new_state()).is_none(), "the limit is exact, not chunk-rounded");
        let highest = handles.iter().map(|handle| handle.index()).max().unwrap();
        assert!(highest >= 2 * SLOT_CHUNK, "slots past the second chunk are in use");
        for (offset, &handle) in handles.iter().enumerate() {
            // Identity publication, pins, placement and the VMA tables all
            // address the same slot index, so each must exist for every slot.
            let identity = live_process_identity(handle).expect("published identity");
            assert_eq!(identity.process_id(), 20_000 + offset as u64);
            assert!(pin_owner::pin(handle).is_some(), "pin cell for slot {}", handle.index());
            assert!(
                crate::multitask::process_placement::cell_exists_for_tests(handle),
                "placement cell for slot {}",
                handle.index()
            );
            assert!(
                crate::multitask::pager_vma::slot_storage_exists_for_tests(handle),
                "pager VMA storage for slot {}",
                handle.index()
            );
        }
    }

    #[test]
    fn lowering_the_limit_never_evicts_a_live_process_and_admission_resumes_only_below_it() {
        let _isolation = isolate_process_table();
        let _limit = ProcessLimitGuard::raise(70);
        let handles: std::vec::Vec<_> = (0..70_u64)
            .map(|pid| create_process(30_000 + pid, new_state()).expect("below 70"))
            .collect();
        set_process_limit(40);
        for &handle in &handles {
            assert!(live_process_identity(handle).is_some(), "lowering must not evict");
        }
        assert!(
            create_process(39_999, new_state()).is_none(),
            "70 live processes exceed the lowered limit of 40, so nothing is admitted"
        );
        // The limit counts processes: admission resumes only once usage drops
        // below it, not merely when some low-numbered slot frees up.
        let mut reaped = 0;
        for &handle in handles.iter().take(30) {
            detach_task(handle).expect("detach");
            reaped += reap_exited_processes();
        }
        assert_eq!(reaped, 30);
        assert!(create_process(39_998, new_state()).is_none(), "40 live processes still fill a limit of 40");
        let next = handles[30];
        detach_task(next).expect("detach");
        assert_eq!(reap_exited_processes(), 1);
        assert!(create_process(39_997, new_state()).is_some(), "39 live processes leave room for one");
    }

    #[test]
    fn the_limit_is_clamped_to_the_storage_ceiling_and_never_zero() {
        let _isolation = isolate_process_table();
        let _limit = ProcessLimitGuard::raise(root_process_limit());
        assert_eq!(set_process_limit(usize::MAX), SLOT_CEILING);
        assert_eq!(set_process_limit(0), 1);
        assert_eq!(process_limit(), 1);
    }

    #[test]
    fn one_reap_pass_reclaims_more_processes_than_a_batch_and_than_the_queue_holds() {
        let _isolation = isolate_process_table();
        let _limit = ProcessLimitGuard::raise(150);
        let handles: std::vec::Vec<_> = (0..150_u64)
            .map(|pid| create_process(40_000 + pid, new_state()).expect("below 150"))
            .collect();
        for &handle in &handles {
            detach_task(handle).expect("detach");
        }
        // 150 exceeds both REAP_BATCH and REAP_QUEUE_CAPACITY, so this pass
        // must fall back to the scan and still finish in one call.
        assert_eq!(reap_exited_processes(), 150);
        for &handle in &handles {
            assert!(live_process_identity(handle).is_none());
        }
        assert_eq!(reap_exited_processes(), 0);
    }

    #[test]
    fn async_broker_generation_commit_rejects_exec_exit_and_process_substitution() {
        let _isolation = isolate_process_table();
        let handle = create_process(4_243, new_state()).expect("process handle");
        let identity = live_process_identity(handle).unwrap();
        let commit = |process_generation, mm_generation| {
            crate::multitask::with_process_state_by_generation_mut(
                4_243, process_generation, mm_generation, |state| state.exec_path().len(),
            )
        };
        assert!(commit(identity.process_generation(), identity.mm_generation()).is_some());
        assert!(commit(identity.process_generation() + 1, identity.mm_generation()).is_none());
        assert!(commit(identity.process_generation(), identity.mm_generation() + 1).is_none());
        {
            let mut table = super::PROCESS_TABLE.lock();
            table.lookup_object_mut(handle).unwrap().mm_generation += 1;
            super::publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
        }
        assert!(commit(identity.process_generation(), identity.mm_generation()).is_none());
        let next = live_process_identity(handle).unwrap();
        assert!(commit(next.process_generation(), next.mm_generation()).is_some());
        mark_process_exiting(4_243).unwrap();
        assert!(commit(next.process_generation(), next.mm_generation()).is_none());
    }

    #[test]
    fn retained_ref_rejects_address_space_generation_substitution() {
        let _isolation = isolate_process_table();
        let handle = create_process(4_242, new_state()).expect("process handle");
        let retained = retain_process(handle).expect("retained process");
        let identity = retained.live_identity().expect("live identity");
        assert_eq!(
            retained.with_exact_visible_state(identity, |process_id, _| process_id),
            Some(4_242)
        );

        {
            let mut table = super::PROCESS_TABLE.lock();
            let object = table
                .lookup_object_mut(handle)
                .expect("live process object");
            object.mm_generation += 1;
            super::publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
        }
        assert_eq!(
            retained.with_exact_visible_state(identity, |process_id, _| process_id),
            None
        );
    }

    #[test]
    fn process_address_space_and_exec_exit_are_serialized() {
        let mut object = ProcessObject::new(7, None, new_state(), 41, super::jobs::ROOT_JOB);
        let held = object.state_lock.lock();
        assert!(object.state_lock.try_lock().is_none());
        drop(held);
        assert!(object.state_lock.try_lock().is_some());
        assert!(!super::exec_may_replace(&object));
        object.exec_in_progress = true;
        assert!(super::exec_may_replace(&object));
        object.exec_commit_authorized = true;
        assert!(!super::exec_may_replace(&object));
        let reservation = ExecReservation {
            handle: ProcessHandle::new(0, 1),
            expected_mm_generation: object.mm_generation,
            next_mm_generation: object.mm_generation + 1,
            transaction_id: object.lifecycle_transaction_id,
        };
        object.exit_pending = true;
        assert!(super::exec_commit_may_transfer(&object, reservation));
        object.exit_pending = false;
        object.exec_commit_authorized = false;
        object.thread_count = 2;
        assert!(!super::exec_may_replace(&object));
        object.thread_count = 1;
        object.exiting = true;
        assert!(!super::exec_may_replace(&object));
    }

    #[test]
    fn exception_process_state_try_lock_never_waits_on_contention() {
        let _isolation = isolate_process_table();
        let handle = create_process(49, new_state()).expect("process handle");
        let retained = retain_process(handle).expect("retained process");

        let contended = retained.with_state(|_, _| {
            try_with_process_state_mut(handle, |_, _| {
                panic!("contended exception mutation unexpectedly acquired process state")
            })
        });
        assert!(contended.is_none());

        detach_task(handle).expect("detach task");
        drop(retained);
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn exec_seal_rejects_thread_attachment_until_cancel() {
        let _isolation = isolate_process_table();
        let handle = create_process(48, new_state()).expect("process handle");

        let owner = super::live_process_incarnation(48).unwrap();
        assert_ne!(owner, 0);
        let reservation = begin_exec(handle).expect("begin exec");
        assert_eq!(super::live_process_incarnation(48), Some(owner));
        assert_eq!(attach_task(handle), Err(SpawnTaskError::ProcessExecInProgress));
        assert_eq!(thread_count_by_pid(48), Some(1));
        assert!(cancel_exec(reservation));
        assert_eq!(super::live_process_incarnation(48), Some(owner));
        attach_task(handle).expect("attach after exec cancellation");

        detach_task(handle).expect("detach sibling");
        detach_task(handle).expect("detach leader");
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn thread_stacks_are_billed_per_thread_and_a_job_budget_refuses_the_next() {
        use kernel_mm::api::kmem_charge::{self, Class};
        let _guard = lock_process_table_for_tests();
        let group = super::jobs::ROOT_JOB.charge_group();
        use super::THREAD_KMEM_BYTES;
        let baseline = kmem_charge::usage(Class::Thread, group);
        let handle = create_process(4901, new_state()).expect("process handle");
        assert_eq!(
            kmem_charge::usage(Class::Thread, group),
            baseline + THREAD_KMEM_BYTES,
            "the first thread is billed with the process"
        );
        kmem_charge::set_limit(Class::Thread, group, baseline + 2 * THREAD_KMEM_BYTES);
        attach_task(handle).expect("second thread fits the budget");
        assert_eq!(
            attach_task(handle),
            Err(SpawnTaskError::JobThreadMemory),
            "a third stack exceeds the Job's thread memory"
        );
        assert_eq!(kmem_charge::usage(Class::Thread, group), baseline + 2 * THREAD_KMEM_BYTES);
        detach_task(handle).expect("detach");
        assert_eq!(kmem_charge::usage(Class::Thread, group), baseline + THREAD_KMEM_BYTES);
        attach_task(handle).expect("a refunded stack can be billed again");
        detach_task(handle).expect("detach");
        detach_task(handle).expect("detach last");
        assert_eq!(reap_exited_processes(), 1);
        assert_eq!(kmem_charge::usage(Class::Thread, group), baseline, "every stack is refunded");
        kmem_charge::set_limit(Class::Thread, group, kernel_mm::api::charge::UNLIMITED);
    }

    #[test]
    fn mapping_records_bind_once_and_a_zero_vma_budget_refuses_admission() {
        use kernel_mm::api::kmem_charge::{self, Class};
        kmem_charge::init_group(44, None);
        let mut state = new_state();
        assert!(state.admit_mapping_records(1), "an unbound state admits everything");
        kmem_charge::set_limit(Class::Vma, 44, 0);
        assert!(state.bind_mapping_kmem(44), "an empty state binds under any budget");
        assert!(!state.bind_mapping_kmem(44), "a state binds once");
        assert!(!state.admit_mapping_records(1));
        kmem_charge::set_limit(Class::Vma, 44, kernel_mm::api::charge::UNLIMITED);
        assert!(state.admit_mapping_records(1));
        assert_eq!(state.mapping_kmem_charged(), 0);
        drop(state);
        assert_eq!(kmem_charge::usage(Class::Vma, 44), 0);
    }

    #[test]
    fn leader_thread_retirement_does_not_mark_live_process_exited() {
        let _guard = lock_process_table_for_tests();
        let handle = create_process(43, new_state()).expect("process handle");
        attach_task(handle).expect("second thread");
        assert_eq!(thread_count_by_pid(43), Some(2));

        detach_task(handle).expect("leader detach");

        assert_eq!(thread_count_by_pid(43), Some(1));
        assert_eq!(is_process_exiting(43), Some(false));
        detach_task(handle).expect("last thread detach");
        assert_eq!(is_process_exiting(43), Some(true));
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn exiting_process_rejects_new_thread_attachment() {
        let _guard = lock_process_table_for_tests();
        let handle = create_process(44, new_state()).expect("process handle");
        mark_process_exiting(44).expect("mark exiting");

        assert_eq!(attach_task(handle), Err(SpawnTaskError::ProcessExiting));
        assert_eq!(thread_count_by_pid(44), Some(1));
        assert_eq!(is_process_exiting(44), Some(true));

        detach_task(handle).expect("detach final thread");
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn one_process_is_not_capped_by_a_fixed_per_process_thread_ceiling() {
        let _guard = lock_process_table_for_tests();
        let handle = create_process(45, new_state()).expect("process handle");
        // Previously fixed at PROCESS_THREAD_LIMIT=512; attaching >600 threads
        // to one process succeeds when Job/memory budgets allow it.
        let target_threads = 640_usize;
        for _ in 1..target_threads {
            attach_task(handle).expect("thread without fixed per-process ceiling");
        }
        assert_eq!(thread_count_by_pid(45), Some(target_threads));
        detach_task(handle).expect("a thread exits");
        assert_eq!(thread_count_by_pid(45), Some(target_threads - 1));
        attach_task(handle).expect("the freed ref is reusable");
        for _ in 0..target_threads {
            detach_task(handle).expect("detach admitted thread");
        }
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn exited_child_is_consumed_once_even_while_pinned() {
        let _guard = lock_process_table_for_tests();
        let parent = create_process(5_070, new_state()).unwrap();
        let child = create_process_with_parent(5_071, Some(5_070), new_state()).unwrap();
        let pin = super::pin_owner::pin(child).unwrap();
        note_process_exit_status(5_071, 0x2a00).unwrap();
        detach_task(child).unwrap();
        assert!(matches!(
            wait_for_child(5_070, -1, false, false),
            WaitResult::Exited {
                pid: 5_071,
                status: 0x2a00
            }
        ));
        assert_eq!(reap_exited_processes(), 0);
        for target in [-1, 5_071] {
            assert!(matches!(
                wait_for_child(5_070, target, true, true),
                WaitResult::NoMatchingChild
            ));
        }
        drop(pin);
        assert_eq!(reap_exited_processes(), 1);
        detach_task(parent).unwrap();
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn signal_kill_status_reaches_the_waiter_unmodified() {
        let _guard = lock_process_table_for_tests();
        let parent = create_process(5_090, new_state()).unwrap();
        let child = create_process_with_parent(5_091, Some(5_090), new_state()).unwrap();
        // SIGSEGV, no core: WIFSIGNALED with WTERMSIG 11, never exit(0).
        note_process_exit_status(5_091, 11).unwrap();
        detach_task(child).unwrap();
        match wait_for_child(5_090, 5_091, false, false) {
            WaitResult::Exited { pid: 5_091, status } => {
                assert_eq!(status, 11);
                assert_ne!(status & 0x7f, 0);
            }
            _ => panic!("signal-killed child must be reported as exited with its status"),
        }
        assert_eq!(reap_exited_processes(), 1);
        detach_task(parent).unwrap();
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn concurrent_parent_waiters_cannot_replay_a_pinned_exit() {
        let _guard = lock_process_table_for_tests();
        let parent = create_process(5_080, new_state()).unwrap();
        let child = create_process_with_parent(5_081, Some(5_080), new_state()).unwrap();
        let pin = super::pin_owner::pin(child).unwrap();
        note_process_exit_status(5_081, 0x2a00).unwrap();
        detach_task(child).unwrap();
        let ready = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            let a = scope.spawn(|| {
                ready.wait();
                wait_for_child(5_080, -1, false, false)
            });
            let b = scope.spawn(|| {
                ready.wait();
                wait_for_child(5_080, 5_081, false, false)
            });
            ready.wait();
            let results = [a.join().unwrap(), b.join().unwrap()];
            assert_eq!(
                results
                    .iter()
                    .filter(|r| matches!(
                        r,
                        WaitResult::Exited {
                            pid: 5_081,
                            status: 0x2a00
                        }
                    ))
                    .count(),
                1
            );
            assert_eq!(
                results
                    .iter()
                    .filter(|r| matches!(r, WaitResult::NoMatchingChild))
                    .count(),
                1
            );
        });
        drop(pin);
        assert_eq!(reap_exited_processes(), 1);
        detach_task(parent).unwrap();
        assert_eq!(reap_exited_processes(), 1);
    }

    #[test]
    fn child_stop_and_continue_status_require_exact_wait_options() {
        let _guard = lock_process_table_for_tests();
        let parent = create_process(46, new_state()).expect("parent");
        let child =
            create_process_with_parent(47, Some(46), new_state()).expect("child process handle");

        let pin = super::pin_owner::pin(child).unwrap();
        assert_eq!(note_job_control(&pin, 999, Some(19)), None);
        note_job_control(&pin, 47, Some(19)).expect("record stopped");
        drop(pin);
        assert!(matches!(
            wait_for_child(46, 47, false, false),
            WaitResult::Pending
        ));
        assert!(matches!(
            wait_for_child(46, 47, true, false),
            WaitResult::StateChanged {
                pid: 47,
                status: 0x137f
            }
        ));

        let pin = super::pin_owner::pin(child).unwrap();
        note_job_control(&pin, 47, None).expect("record continued");
        drop(pin);
        assert!(matches!(
            wait_for_child(46, 47, true, false),
            WaitResult::Pending
        ));
        assert!(matches!(
            wait_for_child(46, 47, false, true),
            WaitResult::StateChanged {
                pid: 47,
                status: 0xffff
            }
        ));

        note_process_exit_status(47, 0).expect("record child exit");
        detach_task(child).expect("detach child");
        assert!(matches!(
            wait_for_child(46, 47, true, true),
            WaitResult::Exited { pid: 47, status: 0 }
        ));
        assert_eq!(reap_exited_processes(), 1);
        detach_task(parent).expect("detach parent");
        assert_eq!(reap_exited_processes(), 1);
    }

    /// The unlocked visibility word must track the slot through its whole
    /// lifecycle. A publication site missed by a future change shows up here
    /// rather than as a user copy reading a staged or reaped address space.
    #[test]
    fn unlocked_visibility_tracks_creation_exec_staging_and_reclamation() {
        let _isolation = isolate_process_table();
        let handle = create_process(910_001, new_state()).expect("create process");
        assert!(
            process_state_is_visible(handle),
            "a freshly created process must be visible"
        );

        let stale = ProcessHandle::new(handle.index(), handle.generation().wrapping_add(1));
        assert!(
            !process_state_is_visible(stale),
            "a handle from another generation must never read as visible"
        );

        detach_task(handle).expect("detach task");
        assert_eq!(reap_exited_processes(), 1);
        assert!(
            !process_state_is_visible(handle),
            "a reclaimed slot must not read as visible"
        );
    }

    #[test]
    fn vfork_child_shares_mm_and_unblocks_parent_only_on_exec_commit() {
        use super::{jobs, live_process_count, reserve_spawn, retain_process_by_pid, spawn};
        use crate::user::handles::FD_CLOEXEC;
        use crate::user::linux::{LinuxSigAction, SIG_IGN};
        let _isolation = isolate_process_table();

        let parent = create_process(930_001, new_state()).expect("parent");
        assert_eq!(live_process_count(), 1);
        let parent_ref = retain_process(parent).expect("retain parent");
        let (parent_ns, vfork_local) = parent_ref.with_state_mut(|_, state| {
            state.handles_mut().get_entry_mut(0).unwrap().set_fd_flags(FD_CLOEXEC);
            state.set_linux_signal_action(
                2,
                LinuxSigAction {
                    handler: 0x401000,
                    flags: 0,
                    restorer: 0,
                    mask: 0,
                },
            );
            state.set_linux_signal_action(
                13,
                LinuxSigAction {
                    handler: SIG_IGN,
                    flags: 0,
                    restorer: 0,
                    mask: 0,
                },
            );
            (
                state.futex_namespace_id(),
                state.fork_clone_vfork_local(true, None),
            )
        });
        let parent_id = parent_ref.live_identity().expect("parent live");
        drop(parent_ref);

        let spawn = reserve_spawn().expect("reserve vfork child");
        let child = spawn::publish_vfork_spawn(spawn, 930_002, 930_001, vfork_local)
            .expect("publish vfork child");
        assert_eq!(live_process_count(), 2);
        assert!(super::super::vfork_wait::begin_vfork_wait(930_002, 930_001));
        assert!(!super::super::vfork_wait::take_vfork_done(930_002, 930_001));

        let child_ref = retain_process_by_pid(930_002).expect("retain vfork child");
        assert_eq!(child_ref.vma_owner(), Some((parent, parent_id)));
        let old_child = child_ref.live_identity().expect("child live");
        let old_vma = (parent, parent_id);
        assert_eq!(child_ref.with_published_vma_state_mut(old_child, old_vma, |s| s.futex_namespace_id()), Some(parent_ns));
        child_ref.with_state(|_, state| {
            assert_eq!(state.futex_namespace_id(), parent_ns);
            assert_eq!(state.linux_signal_action(2).unwrap().handler, 0);
            assert_eq!(state.linux_signal_action(13).unwrap().handler, SIG_IGN);
        });

        // Failed exec stage must NOT unblock parent or detach child's shared MM.
        let mut denied_mm = ProcessAddressSpace::empty_for_tests();
        denied_mm.add_immutable_metadata_for_tests();
        jobs::job_set_kmem_class_limit(jobs::ROOT_JOB, kernel_mm::api::kmem_charge::Class::Vma, 0)
            .unwrap();
        let failed_res = begin_exec(child).expect("begin failed exec");
        assert!(super::authorize_exec(failed_res));
        assert!(matches!(
            super::stage_exec_state_checked(
                failed_res,
                denied_mm,
                crate::user::linux::LinuxProcessState::default(),
                crate::user::linux::LinuxMemoryMapState::new(),
                crate::user::linux::LinuxRuntimeProfile::new(),
                "/denied",
            ),
            Err(super::StageRefusal::MappingQuota)
        ));
        assert!(cancel_exec(failed_res));
        assert!(!super::super::vfork_wait::take_vfork_done(930_002, 930_001));
        assert_eq!(child_ref.vma_owner(), Some((parent, parent_id)));

        // Successful exec detaches child onto fresh Mm, keeps parent's Mm live, and completes vfork.
        let res = begin_exec(child).expect("begin exec");
        assert!(super::authorize_exec(res));
        let staged = super::stage_exec_state_checked(
            res,
            ProcessAddressSpace::empty_for_tests(),
            crate::user::linux::LinuxProcessState::default(),
            crate::user::linux::LinuxMemoryMapState::new(),
            crate::user::linux::LinuxRuntimeProfile::new(),
            "/execed.elf",
        )
        .expect("stage child vfork exec");
        let finalized = super::finalize_exec_state(
            staged,
            crate::multitask::scheduler::exec_transaction::test_publication(res, 0),
        );
        let (_, _, closed, old_state) = finalized.into_parts();
        assert_eq!(closed.len(), 1, "child CLOEXEC handle closed on exec");
        old_state.retire_execution_state();

        assert!(super::super::vfork_wait::take_vfork_done(930_002, 930_001));
        assert_ne!(child_ref.with_state(|_, s| s.futex_namespace_id()), parent_ns);
        let new_vma = child_ref.vma_owner().expect("child owns the committed image");
        let new_child = child_ref.live_identity().expect("exec committed");
        assert_eq!(new_vma, (child, new_child));
        assert_ne!(old_child, new_child);
        assert_eq!(child_ref.with_published_vma_state_mut(old_child, new_vma, |_| ()), None);
        assert_eq!(child_ref.with_published_vma_state_mut(new_child, old_vma, |_| ()), None);
        assert_eq!(child_ref.with_published_vma_state_mut(new_child, new_vma, |_| ()), Some(()));
        drop(child_ref);

        let parent_ref = retain_process(parent).expect("parent still live");
        assert_eq!(parent_ref.with_state(|_, s| s.futex_namespace_id()), parent_ns);
        assert!(parent_ref.with_state(|_, s| s.handles().get_entry(0).is_some()));
        drop(parent_ref);

        mark_process_exiting(930_002);
        note_process_exit_status(930_002, 0).unwrap();
        detach_task(child).unwrap();
        assert!(matches!(
            wait_for_child(930_001, 930_002, false, false),
            WaitResult::Exited { pid: 930_002, status: 0 }
        ));
        mark_process_exiting(930_001);
        detach_task(parent).unwrap();
        assert_eq!(reap_exited_processes(), 2);
        assert_eq!(live_process_count(), 0);
    }

    #[test]
    fn vfork_child_exit_without_exec_wakes_parent_and_unpins_exited_owner() {
        use super::{live_process_count, reserve_spawn, spawn};
        let _isolation = isolate_process_table();

        let parent = create_process(931_001, new_state()).expect("parent");
        let parent_ref = retain_process(parent).expect("retain parent");
        let parent_identity = parent_ref.live_identity().expect("parent id");
        let vfork_local = parent_ref.with_state(|_, s| s.fork_clone_vfork_local(false, None));
        drop(parent_ref);

        let spawn = reserve_spawn().expect("reserve");
        let child = spawn::publish_vfork_spawn(spawn, 931_002, 931_001, vfork_local)
            .expect("publish");
        assert!(super::super::vfork_wait::begin_vfork_wait(931_002, 931_001));

        // Even if parent exits first, parent stays pinned and mm_owner_identity
        // stays valid until child stops borrowing Mm and is reaped.
        mark_process_exiting(931_001);
        detach_task(parent).unwrap();
        assert_eq!(reap_exited_processes(), 0, "pinned owner must not be reaped early");
        assert_eq!(super::mm_owner_identity(parent), Some(parent_identity));
        let child_ref = retain_process(child).expect("pinned child still live");
        let child_id = child_ref.live_identity().expect("child live");
        assert_eq!(child_ref.with_published_vma_state_mut(child_id, (parent, parent_identity), |_| ()), Some(()));
        drop(child_ref);

        note_process_exit_status(931_002, 7 << 8).unwrap();
        detach_task(child).unwrap();
        assert!(super::super::vfork_wait::take_vfork_done(931_002, 931_001));

        assert!(matches!(
            wait_for_child(931_001, 931_002, false, false),
            WaitResult::Exited { pid: 931_002, status } if status == (7 << 8)
        ));
        assert_eq!(reap_exited_processes(), 1, "child reaped first");
        assert_eq!(reap_exited_processes(), 1, "unpinned parent reaped second");
        assert_eq!(live_process_count(), 0);
    }

    #[test]
    fn published_windows_exception_dispatcher_tracks_live_generation_and_revocation() {
        use super::published_windows_exception_dispatcher;
        use crate::user::process_state::WindowsProcessRuntimeState;

        let _isolation = isolate_process_table();

        let no_dispatcher_handle = create_process(940_001, new_state()).expect("linux handle");
        assert_eq!(
            published_windows_exception_dispatcher(no_dispatcher_handle),
            None,
            "non-Windows / zero dispatcher must read as None"
        );

        let dispatcher_addr = 0x0000_7ff8_1234_5678;
        let win_state = UserProcessState::new(
            ProcessAddressSpace::empty_for_tests(),
            None,
            None,
            None,
            Some(WindowsProcessRuntimeState {
                ki_user_exception_dispatcher: dispatcher_addr,
                ..WindowsProcessRuntimeState::default()
            }),
            false,
            "/test/win.exe",
        );
        let handle = create_process(940_002, win_state).expect("windows handle");
        assert_eq!(
            published_windows_exception_dispatcher(handle),
            Some(dispatcher_addr),
            "live Windows generation must publish dispatcher address"
        );

        let wrong_gen = ProcessHandle::new(handle.index(), handle.generation().wrapping_add(1));
        assert_eq!(
            published_windows_exception_dispatcher(wrong_gen),
            None,
            "wrong generation must return None"
        );

        // Cleared / revoked publication returns None, and republishing restores it.
        clear_publication_for_test(handle.index());
        assert_eq!(published_windows_exception_dispatcher(handle), None);
        {
            let table = super::PROCESS_TABLE.lock();
            super::publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
        }
        assert_eq!(
            published_windows_exception_dispatcher(handle),
            Some(dispatcher_addr)
        );

        // Exec staging / exiting hides publication.
        {
            let mut table = super::PROCESS_TABLE.lock();
            table.slots[handle.index()]
                .object
                .as_mut()
                .unwrap()
                .exec_in_progress = true;
            super::publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
        }
        assert_eq!(published_windows_exception_dispatcher(handle), None);
        {
            let mut table = super::PROCESS_TABLE.lock();
            table.slots[handle.index()]
                .object
                .as_mut()
                .unwrap()
                .exec_in_progress = false;
            super::publish_slot_visibility(handle.index(), &table.slots[handle.index()]);
        }
        assert_eq!(
            published_windows_exception_dispatcher(handle),
            Some(dispatcher_addr)
        );

        // Reaping clears the slot and advances generation so stale handle reads None.
        detach_task(handle).expect("detach win");
        detach_task(no_dispatcher_handle).expect("detach linux");
        assert_eq!(reap_exited_processes(), 2);
        assert_eq!(published_windows_exception_dispatcher(handle), None);
    }

    #[test]
    fn aborted_child_reclaims_without_wait_refuses_status_and_releases_job_and_vfork_owner() {
        use super::{
            jobs, live_process_count, mark_process_aborted_for_handle, reserve_spawn_in, spawn,
        };
        let _isolation = isolate_process_table();

        let job = jobs::job_create_child(jobs::ROOT_JOB).expect("child job");
        let object_size = core::mem::size_of::<ProcessObject>() as u64;
        jobs::job_set_kmem_process_limit(job, 2 * object_size).expect("kmem process limit");

        let parent_spawn = reserve_spawn_in(Some(job)).expect("reserve parent");
        let parent = spawn::publish_spawn(parent_spawn, 950_001, None, new_state()).expect("parent");
        let parent_ref = retain_process(parent).expect("retain parent");
        let vfork_local = parent_ref.with_state(|_, s| s.fork_clone_vfork_local(false, None));
        drop(parent_ref);

        let child_spawn = reserve_spawn_in(Some(job)).expect("reserve vfork child");
        let child = spawn::publish_vfork_spawn(child_spawn, 950_002, 950_001, vfork_local)
            .expect("publish vfork child");
        assert_eq!(jobs::job_info(job).unwrap().usage_processes, 2);
        assert_eq!(
            jobs::job_kmem_info(job).unwrap().usage_process_object_bytes,
            2 * object_size
        );
        assert!(super::super::vfork_wait::begin_vfork_wait(950_002, 950_001));
        {
            let table = super::PROCESS_TABLE.lock();
            assert_eq!(table.lookup_object(parent).unwrap().mm_borrowers, 1);
        }

        // Wrong generation / wrong PID must fail without aborting.
        let wrong_gen = ProcessHandle::new(child.index(), child.generation().wrapping_add(1));
        assert!(!mark_process_aborted_for_handle(wrong_gen, 950_002));
        assert!(!mark_process_aborted_for_handle(child, 950_999));

        assert!(mark_process_aborted_for_handle(child, 950_002));
        assert!(!mark_process_aborted_for_handle(child, 950_002));
        assert!(super::super::vfork_wait::take_vfork_done(950_002, 950_001));
        assert_eq!(note_process_exit_status(950_002, 0), Some(false));
        assert!(matches!(
            wait_for_child(950_001, 950_002, true, true),
            WaitResult::NoMatchingChild
        ));
        assert!(matches!(
            wait_for_child(950_001, -1, true, true),
            WaitResult::NoMatchingChild
        ));

        // Parent is still alive, yet the aborted child reclaims immediately
        // once its single thread detaches, refunding job limits and vfork borrower.
        detach_task(child).expect("detach aborted child");
        assert_eq!(reap_exited_processes(), 1);
        assert_eq!(live_process_count(), 1);
        assert_eq!(jobs::job_info(job).unwrap().usage_processes, 1);
        assert_eq!(
            jobs::job_kmem_info(job).unwrap().usage_process_object_bytes,
            object_size
        );
        {
            let table = super::PROCESS_TABLE.lock();
            assert_eq!(table.lookup_object(parent).unwrap().mm_borrowers, 0);
        }

        detach_task(parent).expect("detach parent");
        assert_eq!(reap_exited_processes(), 1);
        assert_eq!(live_process_count(), 0);
    }

    #[test]
    fn termination_claim_mutual_exclusion_and_status_write_once() {
        use super::{
            FaultSeal, ProcessTerminationClaim, mark_process_aborted_for_handle,
            seal_fault_termination, try_claim_process_termination,
            try_claim_process_termination_for_handle,
        };
        let _isolation = isolate_process_table();

        // exit_group claim wins over fault seal, abort, and second claim.
        let p1 = create_process(951_001, new_state()).expect("p1");
        assert_eq!(
            try_claim_process_termination(951_001, 42 << 8),
            ProcessTerminationClaim::Won
        );
        assert_eq!(
            try_claim_process_termination_for_handle(p1, 951_001, Some(9)),
            ProcessTerminationClaim::AlreadyTerminated
        );
        assert_eq!(
            seal_fault_termination(p1, 951_001, 951_001, 14),
            FaultSeal::Lost
        );
        assert!(!mark_process_aborted_for_handle(p1, 951_001));
        assert_eq!(super::pending_exit_status_of(951_001), Some(42 << 8));
        assert_eq!(note_process_exit_status(951_001, 42 << 8), Some(true));
        assert_eq!(note_process_exit_status(951_001, 9), Some(false));
        detach_task(p1).expect("detach p1");

        // Fault seal wins over exit_group claim and abort.
        let p2 = create_process(951_002, new_state()).expect("p2");
        assert_eq!(
            seal_fault_termination(p2, 951_002, 951_002, 11),
            FaultSeal::First
        );
        assert_eq!(
            try_claim_process_termination(951_002, 0),
            ProcessTerminationClaim::AlreadyTerminated
        );
        assert!(!mark_process_aborted_for_handle(p2, 951_002));
        detach_task(p2).expect("detach p2");

        // Abort wins over exit_group claim, fault seal, and note_process_exit_status.
        let p3 = create_process(951_003, new_state()).expect("p3");
        assert!(mark_process_aborted_for_handle(p3, 951_003));
        assert_eq!(
            try_claim_process_termination(951_003, 0),
            ProcessTerminationClaim::AlreadyTerminated
        );
        assert_eq!(
            seal_fault_termination(p3, 951_003, 951_003, 6),
            FaultSeal::Lost
        );
        assert_eq!(note_process_exit_status(951_003, 0), Some(false));
        detach_task(p3).expect("detach p3");

        assert_eq!(reap_exited_processes(), 3);
    }

    #[test]
    fn exec_in_progress_preserves_first_pending_exit_status_across_finalize_and_cancel() {
        use super::{
            ProcessTerminationClaim, cancel_exec_owned, finalize_exec_state, pending_exit_status_of,
            stage_exec_state, take_pending_exit_status_for_handle, try_claim_process_termination,
        };
        let _isolation = isolate_process_table();

        // Cancel path: first deferred status survives cancel_exec_owned.
        let p1 = create_process(952_001, new_state()).expect("p1");
        let res1 = begin_exec(p1).expect("exec1");
        assert_eq!(
            try_claim_process_termination(952_001, 15),
            ProcessTerminationClaim::DeferredForExec
        );
        assert_eq!(
            try_claim_process_termination(952_001, 9),
            ProcessTerminationClaim::DeferredForExec
        );
        assert_eq!(pending_exit_status_of(952_001), Some(15));
        let cancelled = cancel_exec_owned(res1).expect("cancel1");
        assert!(cancelled.terminal());
        assert_eq!(cancelled.pending_exit_status(), Some(15));
        assert_eq!(pending_exit_status_of(952_001), Some(15));
        assert_eq!(take_pending_exit_status_for_handle(p1, 952_001), Some(15));
        assert_eq!(take_pending_exit_status_for_handle(p1, 952_001), None);
        detach_task(p1).expect("detach p1");

        // Finalize path: first deferred status survives finalize_exec_state.
        let p2 = create_process(952_002, new_state()).expect("p2");
        let res2 = begin_exec(p2).expect("exec2");
        assert!(super::authorize_exec(res2));
        let staged = stage_exec_state(
            res2,
            ProcessAddressSpace::empty_for_tests(),
            crate::user::linux::LinuxProcessState::default(),
            crate::user::linux::LinuxMemoryMapState::new(),
            crate::user::linux::LinuxRuntimeProfile::new(),
            "/new.elf",
        )
        .expect("stage2");
        assert_eq!(
            try_claim_process_termination(952_002, 7 << 8),
            ProcessTerminationClaim::DeferredForExec
        );
        let finalized = finalize_exec_state(
            staged,
            crate::multitask::scheduler::exec_transaction::test_publication(res2, 0),
        );
        assert!(finalized.exit_pending());
        assert_eq!(finalized.pending_exit_status(), Some(7 << 8));
        assert_eq!(pending_exit_status_of(952_002), Some(7 << 8));
        let (_, _, _, old_state) = finalized.into_parts();
        drop(old_state);
        detach_task(p2).expect("detach p2");

        assert_eq!(reap_exited_processes(), 2);
    }
}
