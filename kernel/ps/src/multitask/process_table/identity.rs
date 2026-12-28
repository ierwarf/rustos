//! Lock-free process identity publication and retained process references.
//!
//! - **Owner:** the process-table lifecycle transaction is the only publisher;
//!   readers never mutate lifecycle or address-space generations.
//! - **Boundary:** a PID is only a label; a live identity includes the process
//!   slot generation and exact MM generation.
//! - **Publication:** writers revoke the committed word, update pointer/PID
//!   payloads, then release-store one generation word. Readers validate that
//!   word before and after reading the payload. A republish that would store
//!   exactly the committed payload (every non-final thread exit) writes
//!   nothing: user-copy binds and pager fault lookups have no locked fallback,
//!   so a revoke window that changes nothing turns a sibling thread's copyout
//!   into `EFAULT` and its page fault into a killed process.
//! - **Concurrency:** release/acquire payload bridges join replacement to prior
//!   revocation; IRQ masking alone does not exclude remote lifecycle writers.
//! - **Lifetime:** counted references or exact atomic allocation pins retain
//!   the state-lock box independently of directory guards/task membership.
//!   MM generation and visibility still gate every retained mapping access.
//! - **Failure:** an absent, stale, or torn publication falls back to the
//!   locked lifecycle authority. It is never interpreted as an exited process.
//! - **Forbidden:** this publication must not become a second lifecycle
//!   authority, keep an exec-visible stale MM, or permit slot-generation reuse.
//! - **Evidence:** process-address-space-lifecycle and the exact acquisition
//!   ceilings in process_table tests.

use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

#[path = "identity_word.rs"]
mod identity_word;

use kernel_object::api::identity::{ObjectIdentity, ObjectKind, ObjectOwner};

use super::PROCESS_TABLE;
use super::jobs::JobId;
use crate::multitask::slot_dir::AtomicDir;
use crate::multitask::process_state_lock::ProcessStateLock;
use crate::user::process_state::{ProcessStateBundle, UserProcessState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessHandle {
    index: usize,
    generation: u32,
}

/// Stable, live process authority used at capability boundaries. A PID is only
/// a routing label; callers retain both the process-table and address-space
/// generations so PID reuse and exec cannot inherit a prior grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    process_id: u64,
    process_generation: u32,
    mm_generation: u32,
}

impl ProcessIdentity {
    #[cfg(test)]
    pub(in crate::multitask) const fn from_parts(
        process_id: u64,
        process_generation: u32,
        mm_generation: u32,
    ) -> Self {
        Self {
            process_id,
            process_generation,
            mm_generation,
        }
    }

    pub const fn process_id(self) -> u64 {
        self.process_id
    }

    pub const fn process_generation(self) -> u32 {
        self.process_generation
    }

    pub const fn mm_generation(self) -> u32 {
        self.mm_generation
    }
}

impl ProcessHandle {
    pub const fn new(index: usize, generation: u32) -> Self {
        Self { index, generation }
    }

    pub const fn index(self) -> usize {
        self.index
    }

    pub const fn generation(self) -> u32 {
        self.generation
    }

    /// Typed process-table identity for capability boundaries.
    ///
    /// The table's zero-based slot is converted to the shared vocabulary's
    /// nonzero slot. This does not prove that the process remains live; users
    /// still retain or resolve this exact handle through the process table.
    pub fn object_identity(self) -> Option<ObjectIdentity> {
        let slot = u64::try_from(self.index).ok()?.checked_add(1)?;
        ObjectIdentity::new(
            ObjectOwner::Ps,
            ObjectKind::Process,
            slot,
            u64::from(self.generation),
        )
    }

    pub(super) fn lifecycle_token_slot(self) -> Option<u64> {
        let slot = u64::try_from(self.index).ok()?.checked_add(1)?;
        (self.generation != 0 && slot <= u64::from(u32::MAX))
            .then_some((u64::from(self.generation) << 32) | slot)
    }
}

pub struct ProcessRef {
    handle: ProcessHandle,
    process_id: u64,
    pin: ProcessRefPin,
}

/// What keeps a ProcessRef object reachable.
enum ProcessRefPin {
    Counted(NonNull<ProcessStateLock<ProcessStateBundle>>),
    Pinned {
        state: NonNull<ProcessStateLock<ProcessStateBundle>>,
        _allocation: super::pin_owner::ProcessObjectPin,
    },
}

/// Payload published with one process-table slot.
pub(super) struct SlotPublication {
    pub(super) process_id: u64,
    pub(super) job: JobId,
    pub(super) windows_exception_dispatcher: u64,
    pub(super) mm_generation: u32,
    pub(super) live: bool,
    pub(super) mm_owner_live: bool,
    pub(super) mm_vma_owner: Option<ProcessHandle>,
    pub(super) state: *mut ProcessStateLock<ProcessStateBundle>,
}

/// The committed generation pair. Zero means no live identity is published.
static PROCESS_IDENTITY: AtomicDir<AtomicU64> = AtomicDir::new();
/// Committed generation pair while either live OR holding live `vfork` borrowers.
static MM_OWNER_IDENTITY: AtomicDir<AtomicU64> = AtomicDir::new();
/// Encoded owner `ProcessHandle` when this slot borrows another slot's MM (`0` = self).
static MM_VMA_OWNER_HANDLE: AtomicDir<AtomicU64> = AtomicDir::new();
/// Payload committed by the release store to PROCESS_IDENTITY.
static PROCESS_ID: AtomicDir<AtomicU64> = AtomicDir::new();
/// Pure direct-mapped PID -> `slot + 1` hint (0 = empty). Never authority:
/// every lookup re-validates `PROCESS_IDENTITY` + `PROCESS_ID` seqlock style.
const PID_SLOT_HINT_LEN: usize = 256;
static PID_SLOT_HINT: [core::sync::atomic::AtomicUsize; PID_SLOT_HINT_LEN] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; PID_SLOT_HINT_LEN];
/// Immutable membership payload, committed with the exact process generation.
static PROCESS_JOB: AtomicDir<AtomicU64> = AtomicDir::new();
/// Windows `KiUserExceptionDispatcher` user address committed with the slot (`0` = none).
static WINDOWS_EXCEPTION_DISPATCHER: AtomicDir<AtomicU64> = AtomicDir::new();
/// State pointer committed by the release store to PROCESS_IDENTITY.
static PROCESS_STATE_PTR: AtomicDir<AtomicPtr<ProcessStateLock<ProcessStateBundle>>> =
    AtomicDir::new();

/// Publishes the identity chunks covering `index` before that slot can exist.
pub(super) fn ensure_slot_storage(index: usize) -> bool {
    PROCESS_IDENTITY.ensure(index, || AtomicU64::new(0))
        && MM_OWNER_IDENTITY.ensure(index, || AtomicU64::new(0))
        && MM_VMA_OWNER_HANDLE.ensure(index, || AtomicU64::new(0))
        && PROCESS_ID.ensure(index, || AtomicU64::new(0))
        && PROCESS_JOB.ensure(index, || AtomicU64::new(0))
        && WINDOWS_EXCEPTION_DISPATCHER.ensure(index, || AtomicU64::new(0))
        && PROCESS_STATE_PTR.ensure(index, || AtomicPtr::new(core::ptr::null_mut()))
}

#[inline]
const fn encode_owner_handle(handle: Option<ProcessHandle>) -> u64 {
    match handle {
        Some(handle) => ((handle.index() as u64 + 1) << 32) | (handle.generation() as u64),
        None => 0,
    }
}

#[inline]
const fn decode_owner_handle(word: u64) -> Option<ProcessHandle> {
    if word == 0 {
        None
    } else {
        Some(ProcessHandle::new(((word >> 32) - 1) as usize, word as u32))
    }
}

#[inline]
const fn encode_identity(process_generation: u32, mm_generation: u32) -> u64 {
    (process_generation as u64) << 32 | mm_generation as u64
}

#[inline]
fn decode_identity(word: u64, process_id: u64) -> ProcessIdentity {
    ProcessIdentity {
        process_id,
        process_generation: (word >> 32) as u32,
        mm_generation: word as u32,
    }
}

/// Republishes one slot from lifecycle authority.
///
/// Revocation is first so no reader can combine an old committed generation
/// with a new PID or pointer. The final release store is the only commit point.
///
/// A republish that would store exactly what is already committed is a no-op.
/// Lock-free readers (user-copy binds, exact-identity checks) refuse while the
/// identity word is revoked and have no fallback, so a revoke window that
/// changes nothing turns every concurrent copyout of an unrelated thread into
/// a spurious `EFAULT`. Thread exit republishes its slot on every detach, and
/// a service that runs short-lived helper threads exits one constantly.
/// Callers hold the process-table lock, which serializes every writer, so the
/// comparison below cannot race another publication.
pub(super) fn publish_slot_visibility(
    index: usize,
    generation: u32,
    publication: Option<SlotPublication>,
) {
    if publication.is_some() {
        super::pin_owner::bind(index, generation);
    }
    let (
        process_id,
        job,
        windows_exception_dispatcher,
        state,
        mm_vma_owner,
        committed,
        mm_owner_committed,
    ) = publication.map_or((0, 0, 0, core::ptr::null_mut(), 0, 0, 0), |publication| {
        let identity_word = encode_identity(generation, publication.mm_generation);
        let committed = publication.live.then_some(identity_word).unwrap_or(0);
        let mm_owner_committed = publication
            .mm_owner_live
            .then_some(identity_word)
            .unwrap_or(0);
        (
            publication.process_id,
            publication.job.to_raw(),
            publication.windows_exception_dispatcher,
            publication.state,
            encode_owner_handle(publication.mm_vma_owner),
            committed,
            mm_owner_committed,
        )
    });
    // ORDERING: Acquire pairs with the previous commit's Release store, and the
    // payload words below were written under the same table lock this caller
    // holds, so equality proves the committed publication is already exact.
    if PROCESS_IDENTITY[index].load(Ordering::Acquire) == committed
        && MM_OWNER_IDENTITY[index].load(Ordering::Acquire) == mm_owner_committed
        && PROCESS_JOB[index].load(Ordering::Relaxed) == job
        && WINDOWS_EXCEPTION_DISPATCHER[index].load(Ordering::Relaxed)
            == windows_exception_dispatcher
        && PROCESS_STATE_PTR[index].load(Ordering::Relaxed) == state
        && MM_VMA_OWNER_HANDLE[index].load(Ordering::Relaxed) == mm_vma_owner
        && PROCESS_ID[index].load(Ordering::Relaxed) == process_id
    {
        return;
    }
    #[cfg(test)]
    SLOT_REVOCATIONS.fetch_add(1, Ordering::Relaxed);
    identity_word::publish(&PROCESS_IDENTITY[index], committed, || {
        // ORDERING: withdraw MM-owner visibility too, before its payload changes.
        MM_OWNER_IDENTITY[index].store(0, Ordering::Release);
        identity_word::store_payload(&PROCESS_JOB[index], job);
        identity_word::store_payload(&WINDOWS_EXCEPTION_DISPATCHER[index], windows_exception_dispatcher);
        // ORDERING: the surrounding identity publication releases these fields.
        PROCESS_STATE_PTR[index].store(state, Ordering::Relaxed);
        MM_VMA_OWNER_HANDLE[index].store(mm_vma_owner, Ordering::Relaxed);
        PROCESS_ID[index].store(process_id, Ordering::Relaxed);
        // ORDERING: publish MM-owner state before the process commit.
        MM_OWNER_IDENTITY[index].store(mm_owner_committed, Ordering::Release);
        PID_SLOT_HINT[process_id as usize & (PID_SLOT_HINT_LEN - 1)]
            .store(index + 1, Ordering::Relaxed);
    });
}

/// Reads immutable membership through exact published process/MM generation.
/// Missing or transitioning publication refuses; this is not a membership
/// census and deliberately has no locked fallback during exec or retirement.
pub(in crate::multitask) fn published_process_job(handle: ProcessHandle) -> Option<JobId> {
    identity_word::read_payload(
        PROCESS_IDENTITY.get(handle.index())?,
        PROCESS_JOB.get(handle.index())?,
        handle.generation(),
    ).map(JobId::from_raw)
}

/// Reads the published `KiUserExceptionDispatcher` user address through exact
/// published process/MM generation. Missing, transitioning, or zero addresses
/// return `None`.
pub(in crate::multitask) fn published_windows_exception_dispatcher(
    handle: ProcessHandle,
) -> Option<u64> {
    identity_word::read_payload(
        PROCESS_IDENTITY.get(handle.index())?,
        WINDOWS_EXCEPTION_DISPATCHER.get(handle.index())?,
        handle.generation(),
    )
}

/// Reads a committed exact identity without consulting the table.
pub(in crate::multitask) fn published_live_process_identity(
    handle: ProcessHandle,
) -> Option<ProcessIdentity> {
    // A republish between the two identity reads is a seqlock miss, not an
    // answer: reread so a live process is not reported absent for the length of
    // one publication. A changed generation or a revoked word still ends the loop.
    const SEQLOCK_READS: usize = 8;
    for _ in 0..SEQLOCK_READS {
        // ORDERING: Acquire observes the committed process/MM incarnation before
        // reading its PID label; a second identity read rejects replacement.
        let before = PROCESS_IDENTITY
            .get(handle.index())?
            .load(Ordering::Acquire);
        if before == 0 || before >> 32 != u64::from(handle.generation()) {
            return None;
        }
        let process_id = PROCESS_ID[handle.index()].load(Ordering::Relaxed);
        // ORDERING: Acquire revalidates the exact identity after the PID read.
        let after = PROCESS_IDENTITY[handle.index()].load(Ordering::Acquire);
        if before == after {
            return Some(decode_identity(before, process_id));
        }
        core::hint::spin_loop();
    }
    None
}

/// `published_live_process_identity` for a handle the caller already observed
/// live and keeps pinned (the current task's own process): a revoke window of
/// a concurrent republish is waited out for a bounded number of reads instead
/// of being reported as an absent process. Never takes a lock, so it is safe
/// under the state lock; a process that really is gone still answers `None`.
pub(in crate::multitask) fn published_pinned_process_identity(
    handle: ProcessHandle,
) -> Option<ProcessIdentity> {
    const REVOKE_WINDOW_READS: usize = 4096;
    for _ in 0..REVOKE_WINDOW_READS {
        if let Some(identity) = published_live_process_identity(handle) {
            return Some(identity);
        }
        core::hint::spin_loop();
    }
    None
}

/// Reads a committed MM-owner identity (live or exited while `vfork` borrowers
/// remain attached) without consulting the table.
pub(in crate::multitask) fn published_mm_owner_identity(
    handle: ProcessHandle,
) -> Option<ProcessIdentity> {
    // ORDERING: Acquire pairs with the Release store that commits the owner
    // word; the same-word re-read below is the seqlock-style validation.
    let before = MM_OWNER_IDENTITY
        .get(handle.index())?
        .load(Ordering::Acquire);
    if before == 0 || before >> 32 != u64::from(handle.generation()) {
        return None;
    }
    let process_id = PROCESS_ID[handle.index()].load(Ordering::Relaxed);
    // ORDERING: Acquire re-read; equal words prove the Relaxed `PROCESS_ID`
    // belongs to the same committed owner generation.
    let after = MM_OWNER_IDENTITY[handle.index()].load(Ordering::Acquire);
    (before == after).then(|| decode_identity(before, process_id))
}

/// Resolves the MM VMA owner `(handle, identity)` for `handle` without locking.
/// For normal processes this is `(handle, own_identity)`; for a `vfork` child
/// it redirects to the pinned parent MM owner.
pub(in crate::multitask) fn published_mm_vma_target(
    handle: ProcessHandle,
) -> Option<(ProcessHandle, ProcessIdentity)> {
    // Acquire pairs with the Release store that publishes the process identity
    // word; the Relaxed owner and pid words are validated by re-reading it.
    // ORDERING: Acquire seqlock-style first read.
    let before = PROCESS_IDENTITY
        .get(handle.index())?
        .load(Ordering::Acquire);
    if before == 0 || before >> 32 != u64::from(handle.generation()) {
        return None;
    }
    let owner_word = MM_VMA_OWNER_HANDLE[handle.index()].load(Ordering::Relaxed);
    let process_id = PROCESS_ID[handle.index()].load(Ordering::Relaxed);
    // ORDERING: Acquire re-read; `before == after` proves no retirement or
    // republication raced the Relaxed reads above.
    let after = PROCESS_IDENTITY[handle.index()].load(Ordering::Acquire);
    if before != after {
        return None;
    }
    match decode_owner_handle(owner_word) {
        Some(owner_handle) => Some((owner_handle, published_mm_owner_identity(owner_handle)?)),
        None => Some((handle, decode_identity(before, process_id))),
    }
}

fn find_published_live_slot_by_pid(process_id: u64) -> Option<(usize, u64)> {
    if process_id == 0 {
        return None;
    }
    let check_slot = |index: usize| -> Option<u64> {
        let identity_cell = PROCESS_IDENTITY.get(index)?;
        let pid_cell = PROCESS_ID.get(index)?;
        // ORDERING: Acquire observes the committing release store before the
        // PID payload it commits; the re-read rejects a publication that was
        // revoked or replaced between the two reads.
        let before = identity_cell.load(Ordering::Acquire);
        if before == 0 || pid_cell.load(Ordering::Relaxed) != process_id {
            return None;
        }
        // ORDERING: Acquire revalidates the committed word after the PID read.
        (identity_cell.load(Ordering::Acquire) == before).then_some(before)
    };
    let hint_bucket = process_id as usize & (PID_SLOT_HINT_LEN - 1);
    let hinted = PID_SLOT_HINT[hint_bucket].load(Ordering::Relaxed);
    if hinted != 0
        && let Some(word) = check_slot(hinted - 1)
    {
        return Some((hinted - 1, word));
    }
    let limit = PROCESS_IDENTITY.scan_limit();
    for index in 0..limit {
        if let Some(word) = check_slot(index) {
            PID_SLOT_HINT[hint_bucket].store(index + 1, Ordering::Relaxed);
            return Some((index, word));
        }
    }
    None
}

/// Whether some slot publishes `process_id` as live, without taking the table.
///
/// A committed publication means `!exiting && !exec_in_progress &&
/// !exec_state_staged`, so a live publication *proves* the process is not
/// exiting. The converse does not hold -- an absent publication may be an
/// exiting process, an exec transition, or an unknown PID -- so only the
/// affirmative answer is served here and everything else defers to the
/// lifecycle authority. That asymmetry is what lets this be a pure accelerator
/// rather than a second authority.
pub(super) fn published_process_is_live_by_pid(process_id: u64) -> bool {
    find_published_live_slot_by_pid(process_id).is_some()
}

pub(super) fn published_live_process_identity_by_pid(process_id: u64) -> Option<ProcessIdentity> {
    let (_, word) = find_published_live_slot_by_pid(process_id)?;
    Some(decode_identity(word, process_id))
}

pub(super) fn published_process_job_by_pid(process_id: u64) -> Option<JobId> {
    let (index, word) = find_published_live_slot_by_pid(process_id)?;
    let generation = (word >> 32) as u32;
    identity_word::read_payload(
        PROCESS_IDENTITY.get(index)?,
        PROCESS_JOB.get(index)?,
        generation,
    )
    .map(JobId::from_raw)
}

fn locked_live_process_identity(handle: ProcessHandle) -> Option<ProcessIdentity> {
    let table = PROCESS_TABLE.lock();
    let slot = table
        .slots
        .get(handle.index())
        .filter(|slot| slot.generation == handle.generation())?;
    let object = slot.object.as_deref()?;
    (!object.exiting && !object.exec_in_progress && !object.exec_state_staged).then_some(
        ProcessIdentity {
            process_id: object.process_id,
            process_generation: handle.generation(),
            mm_generation: object.mm_generation,
        },
    )
}

fn locked_mm_owner_identity(handle: ProcessHandle) -> Option<ProcessIdentity> {
    let table = PROCESS_TABLE.lock();
    let slot = table
        .slots
        .get(handle.index())
        .filter(|slot| slot.generation == handle.generation())?;
    let object = slot.object.as_deref()?;
    ((!object.exiting || object.mm_borrowers > 0)
        && !object.exec_in_progress
        && !object.exec_state_staged)
        .then_some(ProcessIdentity {
            process_id: object.process_id,
            process_generation: handle.generation(),
            mm_generation: object.mm_generation,
        })
}

/// Resolves a handle through publication first and lifecycle authority only
/// when publication is absent, stale, revoked, or observed mid-transition.
pub fn live_process_identity(handle: ProcessHandle) -> Option<ProcessIdentity> {
    published_live_process_identity(handle).or_else(|| locked_live_process_identity(handle))
}

/// Resolves MM-owner identity (live or exited while `vfork` children still
/// borrow its address space/VMAs).
pub(in crate::multitask) fn mm_owner_identity(handle: ProcessHandle) -> Option<ProcessIdentity> {
    published_mm_owner_identity(handle).or_else(|| locked_mm_owner_identity(handle))
}

pub fn live_process_identity_by_pid(process_id: u64) -> Option<ProcessIdentity> {
    if let Some(identity) = published_live_process_identity_by_pid(process_id) {
        return Some(identity);
    }
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |object| {
        !object.exiting && !object.exec_in_progress && !object.exec_state_staged
    })?;
    let slot = &table.slots[index];
    let object = slot.object.as_deref()?;
    Some(ProcessIdentity {
        process_id,
        process_generation: slot.generation,
        mm_generation: object.mm_generation,
    })
}

#[inline]
pub(super) fn process_state_is_visible(handle: ProcessHandle) -> bool {
    PROCESS_IDENTITY
        .get(handle.index())
        .is_some_and(|identity| {
            // ORDERING: Acquire observes live publication for this incarnation;
            // a lifetime pin, not visibility alone, retains any state pointer.
            let word = identity.load(Ordering::Acquire);
            word != 0 && word >> 32 == u64::from(handle.generation())
        })
}

/// State pointer for a newly acquired own-thread pin.
fn published_process_state(
    handle: ProcessHandle,
) -> Option<NonNull<ProcessStateLock<ProcessStateBundle>>> {
    // ORDERING: Acquire observes the state payload's committed incarnation;
    // callers separately retain an allocation pin before dereferencing it.
    let before = PROCESS_IDENTITY
        .get(handle.index())?
        .load(Ordering::Acquire);
    if before == 0 || before >> 32 != u64::from(handle.generation()) {
        return None;
    }
    let state = PROCESS_STATE_PTR[handle.index()].load(Ordering::Relaxed);
    // ORDERING: Acquire rejects a pointer read spanning identity replacement.
    let after = PROCESS_IDENTITY[handle.index()].load(Ordering::Acquire);
    (before == after).then(|| NonNull::new(state)).flatten()
}

impl ProcessRef {
    pub const fn process_id(&self) -> u64 {
        self.process_id
    }

    /// Returns the retained exact table handle for an internal lifecycle owner.
    ///
    /// The handle is deliberately confined to `multitask`: public callers use
    /// PID labels and cannot mint process-table authority from this accessor.
    pub(in crate::multitask) const fn handle(&self) -> ProcessHandle {
        self.handle
    }

    pub fn live_identity(&self) -> Option<ProcessIdentity> {
        live_process_identity(self.handle)
    }

    /// Resolves the VMA authority `(handle, identity)` for this process: its own
    /// for a normal process, or its pinned parent MM owner during `vfork`.
    pub(in crate::multitask) fn vma_owner(&self) -> Option<(ProcessHandle, ProcessIdentity)> {
        if let Some(target) = published_mm_vma_target(self.handle) {
            return Some(target);
        }
        let table = PROCESS_TABLE.lock();
        let object = table.lookup_object(self.handle)?;
        if object.exiting || object.exec_in_progress || object.exec_state_staged {
            return None;
        }
        if let Some(owner_handle) = object.mm_owner {
            drop(table);
            return Some((owner_handle, mm_owner_identity(owner_handle)?));
        }
        Some((
            self.handle,
            ProcessIdentity {
                process_id: object.process_id,
                process_generation: self.handle.generation(),
                mm_generation: object.mm_generation,
            },
        ))
    }

    fn state(&self) -> Option<NonNull<ProcessStateLock<ProcessStateBundle>>> {
        match &self.pin {
            ProcessRefPin::Counted(state) | ProcessRefPin::Pinned { state, .. } => {
                // Always follow a republished state lock (e.g. a `vfork` child
                // replacing its shared bundle on `exec`); the retained pin keeps
                // the original allocation alive while publication is hidden.
                Some(published_process_state(self.handle).unwrap_or(*state))
            }
        }
    }

    #[track_caller]
    #[cfg(test)]
    pub fn with_state<R>(&self, f: impl FnOnce(u64, &UserProcessState) -> R) -> R {
        let site = core::panic::Location::caller();
        let Some(state) = self.state() else {
            panic!(
                "process_table::identity: retained process {:?} (pid={}) lost its state object",
                self.handle, self.process_id
            );
        };
        // SAFETY: this ProcessRef retains the state-lock allocation through its
        // counted reference or exact object pin; the lock guards the payload.
        let mut bundle = unsafe { state.as_ref() }.lock_at(site);
        let Some(result) = bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state)) else {
            panic!(
                "process_table::identity: process state missing for retained pid={} (handle={:?})",
                self.process_id, self.handle
            );
        };
        result
    }

    #[track_caller]
    pub fn with_state_mut<R>(&self, f: impl FnOnce(u64, &mut UserProcessState) -> R) -> R {
        let site = core::panic::Location::caller();
        let Some(state) = self.state() else {
            panic!(
                "process_table::identity: retained process {:?} (pid={}) lost its state object",
                self.handle, self.process_id
            );
        };
        // SAFETY: this ProcessRef retains the state-lock allocation through its
        // counted reference or exact object pin; the lock guards mutable access.
        let mut bundle = unsafe { state.as_ref() }.lock_at(site);
        let Some(result) = bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state)) else {
            panic!(
                "process_table::identity: process state missing for retained pid={} (handle={:?})",
                self.process_id, self.handle
            );
        };
        result
    }

    #[track_caller]
    pub fn with_visible_state<R>(&self, f: impl FnOnce(u64, &UserProcessState) -> R) -> Option<R> {
        // SAFETY: the reference's retained pin keeps the state-lock box alive;
        // the lock guards access, and visibility is checked before the callback.
        let mut bundle = unsafe { self.state()?.as_ref() }.lock_at(core::panic::Location::caller());
        if !process_state_is_visible(self.handle) {
            return None;
        }
        bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state))
    }

    /// Accesses state only while the exact process and MM generations retained
    /// by the caller remain the committed live identity.
    #[track_caller]
    pub fn with_exact_visible_state<R>(
        &self,
        expected: ProcessIdentity,
        f: impl FnOnce(u64, &UserProcessState) -> R,
    ) -> Option<R> {
        // SAFETY: the retained reference pins the state-lock allocation; the
        // locked exact-identity check gates the callback's MM generation.
        let mut bundle = unsafe { self.state()?.as_ref() }.lock_at(core::panic::Location::caller());
        if live_process_identity(self.handle) != Some(expected) {
            return None;
        }
        bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state))
    }

    /// Mutable counterpart of with_exact_visible_state. The process-state lock
    /// closes exec/exit replacement while the caller commits a generation-bound
    /// address-space transaction.
    #[track_caller]
    pub fn with_exact_visible_state_mut<R>(
        &self,
        expected: ProcessIdentity,
        f: impl FnOnce(u64, &mut UserProcessState) -> R,
    ) -> Option<R> {
        // SAFETY: the retained reference pins the allocation; the lock excludes
        // concurrent state mutation and exact identity gates the callback.
        let mut bundle = unsafe { self.state()?.as_ref() }.lock_at(core::panic::Location::caller());
        if live_process_identity(self.handle) != Some(expected) {
            return None;
        }
        bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state))
    }

    /// Takes ProcessState before revalidating both a live caller and its
    /// exact VMA owner. A borrowed vfork Mm keeps its owner pinned even if the
    /// owner exits. Never fall back to the lower-ranked process-table lock.
    #[track_caller]
    pub(in crate::multitask) fn with_published_vma_state_mut<R>(
        &self,
        expected: ProcessIdentity,
        vma_target: (ProcessHandle, ProcessIdentity),
        f: impl FnOnce(&mut UserProcessState) -> R,
    ) -> Option<R> {
        // SAFETY: the retained reference pins the allocation and this lock
        // guards the process state, including the borrowed Mm relationship.
        let mut bundle = unsafe { self.state()?.as_ref() }.lock_at(core::panic::Location::caller());
        if published_live_process_identity(self.handle) != Some(expected)
            || published_mm_vma_target(self.handle) != Some(vma_target)
        {
            return None;
        }
        bundle.with_state_for_pid(self.process_id, f)
    }

    /// Exact MM-owner counterpart permitting fault resolution while the MM
    /// owner has `vfork` borrowers even if the owner itself is exiting.
    #[track_caller]
    pub(in crate::multitask) fn with_exact_mm_owner_state_mut<R>(
        &self,
        expected: ProcessIdentity,
        f: impl FnOnce(u64, &mut UserProcessState) -> R,
    ) -> Option<R> {
        // SAFETY: `state()` returned the published, still-pinned state pointer
        // for this handle; the lock taken here serializes every access, and the
        // identity is re-validated under it before the closure runs.
        let mut bundle = unsafe { self.state()?.as_ref() }.lock_at(core::panic::Location::caller());
        if mm_owner_identity(self.handle) != Some(expected) {
            return None;
        }
        bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state))
    }

    #[track_caller]
    pub fn with_visible_state_mut<R>(
        &self,
        f: impl FnOnce(u64, &mut UserProcessState) -> R,
    ) -> Option<R> {
        // SAFETY: the retained reference pins the allocation; the lock guards
        // mutable state and publication visibility gates the callback.
        let mut bundle = unsafe { self.state()?.as_ref() }.lock_at(core::panic::Location::caller());
        if !process_state_is_visible(self.handle) {
            return None;
        }
        bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state))
    }

    #[cfg(test)]
    pub fn try_with_state_mut<R>(
        &self,
        f: impl FnOnce(u64, &mut UserProcessState) -> R,
    ) -> Option<R> {
        // SAFETY: the retained reference keeps the state-lock allocation alive;
        // successful try_lock supplies the exclusive guard before the callback.
        let mut bundle = unsafe { self.state()?.as_ref() }.try_lock()?;
        if !process_state_is_visible(self.handle) {
            return None;
        }
        bundle.with_state_for_pid(self.process_id, |state| f(self.process_id, state))
    }
}

impl Drop for ProcessRef {
    fn drop(&mut self) {
        if matches!(self.pin, ProcessRefPin::Counted(_)) {
            release_process_ref(self.handle);
        }
    }
}

fn retain_pinned_process(
    handle: ProcessHandle,
    expected_pid: Option<u64>,
) -> Option<ProcessRef> {
    let allocation = super::pin_owner::pin(handle)?;
    let state = published_process_state(handle)?;
    // ORDERING: Acquire validates the published PID after taking exact object
    // custody; the pin prevents generation and PID reuse until dropped.
    let process_id = PROCESS_ID.get(handle.index())?.load(Ordering::Acquire);
    if process_id == 0 || expected_pid.is_some_and(|expected| process_id != expected) {
        return None;
    }
    Some(ProcessRef {
        handle,
        process_id,
        pin: ProcessRefPin::Pinned {
            state,
            _allocation: allocation,
        },
    })
}

pub fn retain_process(handle: ProcessHandle) -> Option<ProcessRef> {
    if let Some(retained) = retain_pinned_process(handle, None) {
        return Some(retained);
    }
    let mut table = PROCESS_TABLE.lock();
    let object = table.lookup_object_mut(handle)?;
    object.ref_count = object.ref_count.checked_add(1)?;
    let process_id = object.process_id;
    let state_ptr = object.state_ptr();
    Some(ProcessRef {
        handle,
        process_id,
        pin: ProcessRefPin::Counted(state_ptr),
    })
}

/// Exact physical object lifetime, independent of task membership. Acquisition
/// precedes reading any state pointer; generation and PID cannot be rebound
/// while the atomic pin lives. Publication may be hidden during exec.
pub(in crate::multitask) fn pin_process_object(
    handle: ProcessHandle,
    process_id: u64,
) -> Option<super::pin_owner::ProcessObjectPin> {
    let allocation = super::pin_owner::pin(handle)?;
    // ORDERING: Acquire validates the published PID after taking exact object
    // custody; the pin prevents generation and PID reuse until dropped.
    (PROCESS_ID.get(handle.index())?.load(Ordering::Acquire) == process_id).then_some(allocation)
}

/// The current task's process, with independent atomic allocation custody and
/// no process-table acquisition. MM/visibility validation is still separate.
pub(in crate::multitask) fn own_process_ref(
    handle: ProcessHandle,
    process_id: u64,
) -> Option<ProcessRef> {
    retain_pinned_process(handle, Some(process_id))
}

pub fn retain_process_by_pid(process_id: u64) -> Option<ProcessRef> {
    if let Some((index, word)) = find_published_live_slot_by_pid(process_id) {
        let handle = ProcessHandle::new(index, (word >> 32) as u32);
        if let Some(retained) = retain_pinned_process(handle, Some(process_id)) {
            return Some(retained);
        }
    }
    let mut table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    let slot = &mut table.slots[index];
    let generation = slot.generation;
    let object = slot.object.as_deref_mut()?;
    object.ref_count = object.ref_count.checked_add(1)?;
    let state_ptr = object.state_ptr();
    Some(ProcessRef {
        handle: ProcessHandle::new(index, generation),
        process_id,
        pin: ProcessRefPin::Counted(state_ptr),
    })
}

pub fn retain_all_visible_processes() -> alloc::vec::Vec<ProcessRef> {
    let mut table = PROCESS_TABLE.lock();
    let mut refs = alloc::vec::Vec::new();
    for (index, slot) in table.slots.iter_mut().enumerate() {
        let generation = slot.generation;
        let Some(object) = slot.object.as_deref_mut() else {
            continue;
        };
        if object.exiting {
            continue;
        }
        let Some(next_refs) = object.ref_count.checked_add(1) else {
            continue;
        };
        object.ref_count = next_refs;
        let process_id = object.process_id;
        let state_ptr = object.state_ptr();
        refs.push(ProcessRef {
            handle: ProcessHandle::new(index, generation),
            process_id,
            pin: ProcessRefPin::Counted(state_ptr),
        });
    }
    refs
}

pub fn release_process_ref(handle: ProcessHandle) {
    let mut table = PROCESS_TABLE.lock();
    let should_queue = {
        let Some(object) = table.lookup_object_mut(handle) else {
            return;
        };
        if object.ref_count == 0 {
            return;
        }
        object.ref_count -= 1;
        let should_queue =
            object.thread_count == 0 && object.ref_count == 0 && !object.queued_for_reap;
        if should_queue {
            object.queued_for_reap = true;
        }
        should_queue
    };
    if should_queue {
        table.push_reap_handle(handle);
    }
    drop(table);
    if should_queue {
        crate::multitask::kick_housekeeping();
    }
}

/// Runs f against the current task's own process state without the table.
pub(in crate::multitask) fn with_own_visible_state<R>(
    handle: ProcessHandle,
    f: impl FnOnce(&UserProcessState) -> R,
) -> Option<R> {
    let _allocation = super::pin_owner::pin(handle)?;
    let identity = published_pinned_process_identity(handle)?;
    let state = published_process_state(handle)?;
    // SAFETY: _allocation pins the exact state-lock box until after the guard
    // and callback are dropped; the lock protects the state payload.
    let mut bundle = unsafe { state.as_ref() }.lock();
    if !process_state_is_visible(handle) {
        return None;
    }
    bundle.with_state_for_pid(identity.process_id(), |state| f(state))
}

/// Exact-generation counterpart for a running task. An atomic pin retains the
/// state-lock box; post-lock publication comparison closes exec/reuse without
/// recursively acquiring the global process table.
pub(in crate::multitask) fn with_own_exact_visible_state<R>(
    handle: ProcessHandle,
    expected: ProcessIdentity,
    f: impl FnOnce(&UserProcessState) -> R,
) -> Option<R> {
    let _allocation = super::pin_owner::pin(handle)?;
    let state = published_process_state(handle)?;
    // SAFETY: _allocation retains the state-lock box; the lock guards access
    // and exact publication revalidation gates this callback's MM generation.
    let mut bundle = unsafe { state.as_ref() }.lock();
    if published_pinned_process_identity(handle) != Some(expected) {
        return None;
    }
    bundle.with_state_for_pid(expected.process_id(), |state| f(state))
}

/// Counts publications that actually revoked the slot, so a test can prove a
/// no-change republish never opens a revoke window.
#[cfg(test)]
pub(in crate::multitask) static SLOT_REVOCATIONS: AtomicU64 = AtomicU64::new(0);

/// Compares publication with locked lifecycle authority. Called only from the
/// out-of-scheduler-guard profile drain; a zero result emits nothing.
pub(in crate::multitask) fn publication_divergence_count() -> u64 {
    let table = PROCESS_TABLE.lock();
    table
        .slots
        .iter()
        .enumerate()
        .filter(|(index, slot)| {
            let handle = ProcessHandle::new(*index, slot.generation);
            let expected = slot.object.as_deref().and_then(|object| {
                (!object.exiting && !object.exec_in_progress && !object.exec_state_staged)
                    .then_some(ProcessIdentity {
                        process_id: object.process_id,
                        process_generation: slot.generation,
                        mm_generation: object.mm_generation,
                    })
            });
            published_live_process_identity(handle) != expected
        })
        .count() as u64
}

#[cfg(test)]
pub(super) fn identity_word_for_test(index: usize) -> u64 {
    // ORDERING: the same Acquire a lock-free reader uses on this word.
    PROCESS_IDENTITY[index].load(Ordering::Acquire)
}

#[cfg(test)]
pub(super) fn set_identity_word_for_test(index: usize, word: u64) {
    // ORDERING: the same Release a writer uses to publish this word.
    PROCESS_IDENTITY[index].store(word, Ordering::Release);
}

#[cfg(test)]
pub(super) fn clear_publication_for_test(index: usize) {
    // ORDERING: Release models lifecycle revocation for subsequent readers.
    PROCESS_IDENTITY[index].store(0, Ordering::Release);
    MM_OWNER_IDENTITY[index].store(0, Ordering::Release);
}
