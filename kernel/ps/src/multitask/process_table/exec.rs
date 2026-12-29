//! Exec reservation, image staging, authorization, finalization, and cancel.
//!
//! - **Owner:** `kernel-ps` owns exec transaction and MM-generation authority.
//! - **Boundary:** Only a matching `ExecReservation` authorizes replacing a
//!   process image; PIDs never authorize exec state transfer.
//! - **Lifecycle:** `begin_exec` -> `authorize_exec` -> `stage_exec_state_checked`
//!   -> `finalize_exec_state`, or `cancel_exec_owned` before staging begins.
//! - **Concurrency:** `PROCESS_TABLE` serializes reservation/exit races; state
//!   replacement runs under `ProcessStateLock` outside the table leaf.
//! - **Failure:** Stale reservations, exiting processes, seal contention, and
//!   quota exhaustion refuse before mutating publication; post-commit invariant
//!   loss panics with context rather than aliasing an MM generation.
//! - **Forbidden:** No cancelling staged state, no publishing before sealing,
//!   and no dropping `exit_pending` across exec completion or cancellation.
//! - **Evidence:** `process-address-space-lifecycle`, `process_table::exec_tests`.

use alloc::sync::Arc;
#[cfg(test)]
use kernel_object::api::identity::{ObjectIdentity, ObjectKind, ObjectOwner};

use super::super::process_state_lock::ProcessStateLock;
use super::{
    allocate_lifecycle_transaction_id, publish_slot_visibility, record_lifecycle_marker,
    release_mm_borrower_ref, retain_process, MmExecutionPin, ProcessHandle, ProcessObject,
    ProcessTable, PROCESS_TABLE,
};
use crate::memory::paging::ProcessAddressSpace;
use crate::user::process_state::{ExecOldState, ProcessStateBundle, UserProcessState};

/// Generation-bound authority for one exec ownership transfer.
///
/// `begin_exec` seals thread attachment. `authorize_exec` is the linearization
/// point against process exit, and a scheduler commit carrying an authorized
/// reservation must be followed by an infallible process-state ownership
/// transfer even if exit is published immediately afterward.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecReservation {
    pub(super) handle: ProcessHandle,
    pub(super) expected_mm_generation: u32,
    pub(super) next_mm_generation: u32,
    pub(super) transaction_id: u64,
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
        let Some(mm) = self.new_mm.try_clone() else {
            panic!(
                "process_table::exec: staged MM (handle={:?}, root={:#x}, tx={}) closed before image publication",
                reservation.handle, root, reservation.transaction_id
            );
        };
        mm
    }
}

pub struct ExecFinalize {
    intent: Option<super::super::current_identity::exec_intent::Credential>,
    process_id: u64,
    exit_pending: bool,
    pending_exit_status: Option<i32>,
    closed: alloc::vec::Vec<crate::user::handles::KernelHandle>,
    old_state: ExecOldState,
}

impl ExecFinalize {
    pub(in crate::multitask) fn intent(
        &self,
    ) -> Option<super::super::current_identity::exec_intent::Credential> {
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
pub(super) fn bind_process_root_charge(space: &mut ProcessAddressSpace, job_index: usize) -> bool {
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
            let Some(object) = table.lookup_object_mut(reservation.handle) else {
                panic!(
                    "process_table::exec: authorized exec process {:?} (pid={}, tx={}) disappeared before generation publication",
                    reservation.handle, process_id, reservation.transaction_id
                );
            };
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
            let Some(object) = table.lookup_object_mut(reservation.handle) else {
                panic!(
                    "process_table::exec: authorized exec process {:?} (pid={}, tx={}) disappeared before generation publication",
                    reservation.handle, process_id, reservation.transaction_id
                );
            };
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

pub(in crate::multitask) fn finalize_exec_state(
    staged: StagedExec,
    publication: super::super::scheduler::exec_transaction::ExecPublication,
) -> ExecFinalize {
    publication.assert_matches(staged.reservation, staged.new_root);
    let (exit_pending, pending_exit_status) = {
        let mut table = PROCESS_TABLE.lock();
        let Some(object) = table.lookup_object_mut(staged.reservation.handle) else {
            panic!(
                "process_table::exec: published exec process {:?} (pid={}, tx={}) disappeared before finalization",
                staged.reservation.handle, staged.process_id, staged.reservation.transaction_id
            );
        };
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
            let Some(exit_tx) = object.pending_exit_transaction_id.take() else {
                panic!(
                    "process_table::exec: exit-pending latch lost transaction identity (handle={:?}, pid={})",
                    staged.reservation.handle, staged.process_id
                );
            };
            let was_exiting = object.exiting;
            let job_index = object.job.index();
            object.lifecycle_transaction_id = exit_tx;
            object.exiting = true;
            let pending = object.pending_exit_status;
            if !was_exiting {
                table.note_job_member_exiting(job_index);
            }
            pending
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
    super::super::vfork_wait::complete_vfork(staged.process_id);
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

pub(super) fn exec_may_replace(object: &ProcessObject) -> bool {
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

pub(super) fn exec_commit_may_transfer(object: &ProcessObject, reservation: ExecReservation) -> bool {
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
    let (exit_transaction, pending_exit_status, exiting_job) = if core::mem::take(&mut object.exit_pending) {
        let Some(transaction_id) = object.pending_exit_transaction_id.take() else {
            panic!(
                "process_table::exec: cancellation lost pending exit transaction identity (handle={:?}, tx={})",
                reservation.handle, reservation.transaction_id
            );
        };
        let was_exiting = object.exiting;
        let job_index = object.job.index();
        object.lifecycle_transaction_id = transaction_id;
        object.exiting = true;
        let pending = object.pending_exit_status;
        let mm_gen = object.mm_generation;
        (Some((mm_gen, transaction_id)), pending, (!was_exiting).then_some(job_index))
    } else {
        (None, None, None)
    };
    let terminal = object.exiting;
    if let Some(job_index) = exiting_job {
        table.note_job_member_exiting(job_index);
    }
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


/// Fixture stamps carry no live process authority; production still uses begin_exec.
#[cfg(test)]
pub(in crate::multitask) fn test_exec_stamp(generation: u32, mm: u32, transaction: u64) -> ExecReservation {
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
