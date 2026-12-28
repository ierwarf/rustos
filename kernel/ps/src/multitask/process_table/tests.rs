//! Unit and lifecycle-invariant tests for `process_table`.
//!
//! - **Owner:** `kernel-ps` test suite (compiled only under `#[cfg(test)]`).
//! - **Boundary:** Exercises the real global `PROCESS_TABLE` serialized by
//!   `PROCESS_TABLE_TEST_LOCK` via `isolate_process_table`.
//! - **Lifecycle:** Resets table, pin owners, jobs, and visibility words per test.
//! - **Concurrency:** Shared-state tests hold `PROCESS_TABLE_TEST_LOCK`.
//! - **Failure:** Test assertions fail loudly on lifecycle invariant drift.
//! - **Forbidden:** Never compiled into production kernels.
//! - **Evidence:** `cargo test -p kernel-ps process_table`.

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

/// A live published process is retained through its lock-free generation pin,
/// so `retain_process` and `own_process_ref` both enter the global table zero
/// times; only a hidden/exiting process falls back to the counted lock path.
#[test]
fn an_own_thread_pin_enters_the_global_process_table_zero_times() {
    let _isolation = isolate_process_table();
    let handle = create_process(0x9101, new_state()).expect("test process");
    attach_task(handle).expect("test thread");

    let (live_retain, live_acquisitions) = process_table_acquisitions_during(|| {
        let reference = retain_process(handle).expect("pinned retain");
        let process_id = reference.process_id();
        drop(reference);
        process_id
    });
    assert_eq!(live_retain, 0x9101);
    assert_eq!(
        live_acquisitions, 0,
        "a live published retain must not enter the global process table"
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
        "an own-thread pin must not enter the global process table"
    );

    assert_eq!(mark_process_exiting(0x9101), Some(()));
    let (exiting_retain, exiting_acquisitions) = process_table_acquisitions_during(|| {
        let reference = retain_process(handle).expect("counted fallback retain");
        let process_id = reference.process_id();
        drop(reference);
        process_id
    });
    assert_eq!(exiting_retain, 0x9101);
    assert_eq!(
        exiting_acquisitions, 2,
        "a hidden/exiting retain falls back to the locked count and release"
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
