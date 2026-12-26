//! Unit tests for `process_state`.
//!
//! - **Owner:** `kernel-ps` test suite (compiled only under `#[cfg(test)]`).
//! - **Boundary:** Exercises security context, mapping splits, fork pins, and
//!   `ProcessStateBundle` vfork locals.
//! - **Lifecycle:** Compiled solely under `#[cfg(test)]`.
//! - **Concurrency:** Test-local state; no shared global mutations.
//! - **Failure:** Assertions fail loudly on invariant drift.
//! - **Forbidden:** Never compiled into production kernels.
//! - **Evidence:** `cargo test -p kernel-ps process_state`.

use super::{
    DEFAULT_DESKTOP_GID, DEFAULT_DESKTOP_UID, ProcessSecurityContext,
    overlap_segment,
};

#[test]
fn device_buffer_mapping_custody_survives_split_and_releases_last() {
    use crate::user::handles::{app_buffer_pool, BufferOwner, BufferRights};
    use crate::user::process_state::UserProcessState;
    use alloc::vec;
    use kernel_mm::api::ProcessAddressSpace;
    let owner = BufferOwner { service_id: 4, generation: 0x7d_0001 };
    let cap = app_buffer_pool().allocate(owner, 2 * 4096, BufferRights::ALL).unwrap();
    let id = cap.identity();
    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(crate::user::linux::LinuxProcessState::default()),
        None, None, None, false, "/dmabuf",
    );
    let base = 0x4000_0000_u64;
    state.record_device_buffer_mapping(base, 2 * 4096, cap.admit_mapping(0, 2 * 4096, true).unwrap());
    assert_eq!(state.device_buffer_overlap_segments(base, base + 4096), vec![(base, base + 4096)]);
    {
        let mut pool = app_buffer_pool();
        pool.revoke(id).unwrap();
        pool.provider_retired(id).unwrap();
    }
    drop(cap);
    assert_eq!(app_buffer_pool().next_reclaimable(), None, "mapped range must stay quarantined");
    // Partial munmap keeps custody for the remaining page.
    state.release_device_buffer_mappings_in_range(base, base + 4096);
    assert_eq!(state.device_buffer_overlap_segments(base, base + 2 * 4096), vec![(base + 4096, base + 2 * 4096)]);
    assert_eq!(app_buffer_pool().next_reclaimable(), None);
    // Unrelated range changes nothing.
    state.release_device_buffer_mappings_in_range(base + 8 * 4096, base + 9 * 4096);
    assert_eq!(app_buffer_pool().next_reclaimable(), None);
    state.release_device_buffer_mappings_in_range(base + 4096, base + 2 * 4096);
    assert_eq!(app_buffer_pool().next_reclaimable(), Some(id));
    app_buffer_pool().reclaim_after_scrub(id).unwrap();
}

#[test]
fn overlap_segment_rejects_disjoint_ranges_without_unsigned_underflow() {
    assert_eq!(overlap_segment(0x1000, 0x2000, 0x3000, 0x4000), None);
    assert_eq!(overlap_segment(0x3000, 0x4000, 0x1000, 0x2000), None);
    assert_eq!(
        overlap_segment(0x1000, 0x3000, 0x2000, 0x4000),
        Some((0x2000, 0x3000))
    );
}

#[test]
fn process_security_context_assigns_default_posix_credentials() {
    let user = ProcessSecurityContext::new(false);
    assert_eq!(user.uid(), DEFAULT_DESKTOP_UID);
    assert_eq!(user.gid(), DEFAULT_DESKTOP_GID);
    assert_eq!(user.euid(), DEFAULT_DESKTOP_UID);
    assert_eq!(user.egid(), DEFAULT_DESKTOP_GID);

    let admin = ProcessSecurityContext::new(true);
    assert_eq!(admin.uid(), 0);
    assert_eq!(admin.gid(), 0);
    assert_eq!(admin.euid(), 0);
    assert_eq!(admin.egid(), 0);
}

#[test]
fn dropping_ids_updates_the_one_credential_store_and_ends_logical_admin() {
    use crate::user::process_state::UserProcessState;
    use kernel_mm::api::ProcessAddressSpace;
    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(crate::user::linux::LinuxProcessState::default()),
        None, None, None, true, "/p",
    );
    assert!(state.security().is_logical_admin());
    assert_eq!(state.security().ids(false), [0, 0, 0]);

    // Every consumer reads the same triple, so a privilege drop is seen by
    // peer credentials, /proc and the admin check alike.
    state.set_ids(false, [1000, 1000, 1000]);
    assert_eq!(state.security().ids(false), [1000, 1000, 1000]);
    assert_eq!(state.security().euid(), 1000);
    assert!(!state.security().is_logical_admin());

    // Saved ids survive exec and fork (copied by value) with the rest.
    state.set_ids(false, [1000, 1001, 1002]);
    let exec = state.security().for_exec();
    assert_eq!(exec.ids(false), [1000, 1001, 1002]);

    // Dropping only the group also ends root-equivalence.
    state.set_ids(false, [0, 0, 0]);
    assert!(state.security().is_logical_admin());
    state.set_ids(true, [1000, 1000, 1000]);
    assert!(!state.security().is_logical_admin());
}

#[test]
fn no_new_privs_is_one_way_and_survives_exec_dumpable_resets() {
    use crate::user::process_state::UserProcessState;
    use kernel_mm::api::ProcessAddressSpace;
    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(crate::user::linux::LinuxProcessState::default()),
        None, None, None, false, "/p",
    );
    assert!(!state.security().no_new_privs());
    assert!(state.security().dumpable());
    state.set_dumpable(false);
    state.set_no_new_privs();
    state.set_no_new_privs();
    assert!(state.security().no_new_privs());
    assert!(!state.security().dumpable());
    // Fork copies the context by value.
    let forked = state.security();
    assert!(forked.no_new_privs() && !forked.dumpable());
    // Exec keeps credentials and no_new_privs, resets dumpable.
    let exec = state.security().for_exec();
    assert!(exec.no_new_privs());
    assert!(exec.dumpable());
    assert_eq!(exec.uid(), state.security().uid());
    assert_eq!(exec.egid(), state.security().egid());
}

#[test]
fn oom_score_adj_is_range_checked_inherited_and_exec_preserved() {
    use crate::user::process_state::UserProcessState;
    use kernel_mm::api::ProcessAddressSpace;
    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(crate::user::linux::LinuxProcessState::default()),
        None, None, None, false, "/p",
    );
    assert_eq!(state.security().oom_score_adj(), 0);
    assert_eq!(state.set_oom_score_adj(1001), None);
    assert_eq!(state.set_oom_score_adj(-1001), None);
    assert_eq!(state.security().oom_score_adj(), 0);
    assert_eq!(state.set_oom_score_adj(-1000), Some(()));
    assert_eq!(state.security().oom_score_adj(), -1000);
    assert_eq!(state.security().for_exec().oom_score_adj(), -1000);
    assert_eq!(state.set_oom_score_adj(1000), Some(()));
    assert_eq!(state.security().oom_score_adj(), 1000);
}

#[test]
fn shared_memfd_object_ids_in_range_deduplicates_and_filters_by_overlap() {
    use crate::user::memfd::MemfdHandle;
    use crate::user::process_state::UserProcessState;
    use alloc::string::String;
    use kernel_mm::api::{PageTableFlags, ProcessAddressSpace};

    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(crate::user::linux::LinuxProcessState::default()),
        None, None, None, false, "/p",
    );
    let m1 = MemfdHandle::new(String::from("m1"), true, None);
    m1.truncate(4096).unwrap();
    let (_f1, _p1, h1) = m1.acquire_mapping_with_eof_guard(0, 4096, true).unwrap();
    let id1 = h1.object_id();
    let flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;

    state.record_shared_memfd_mapping(0x10000, 4096, 0, flags, h1.clone());
    state.record_shared_memfd_mapping(0x12000, 4096, 0, flags, h1);
    assert_eq!(state.shared_memfd_object_ids_in_range(0x10000, 0x13000), alloc::vec![id1]);
    assert!(state.shared_memfd_object_ids_in_range(0x11000, 0x12000).is_empty());
}

#[test]
fn mprotect_updates_shared_memfd_page_flags_across_split_ranges() {
    use crate::user::memfd::MemfdHandle;
    use crate::user::process_state::UserProcessState;
    use alloc::string::String;
    use kernel_mm::api::{PageTableFlags, ProcessAddressSpace};

    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(crate::user::linux::LinuxProcessState::default()),
        None, None, None, false, "/p",
    );
    let memfd = MemfdHandle::new(String::from("mprotect-split"), true, None);
    memfd.truncate(3 * 4096).unwrap();
    let (_f, _p, hold) = memfd
        .acquire_mapping_with_eof_guard(0, 3 * 4096, true)
        .unwrap();
    let rw = PageTableFlags::PRESENT
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE;
    let ro = PageTableFlags::PRESENT
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;

    state.record_shared_memfd_mapping(0x20000, 3 * 4096, 0, rw, hold);
    state.update_shared_memfd_page_flags_in_range(0x21000, 0x22000, ro);

    assert_eq!(state.mm.shared_memfd_mappings.len(), 3);
    let entries: alloc::vec::Vec<_> = state.mm.shared_memfd_mappings.values().collect();
    assert_eq!(
        (
            entries[0].start,
            entries[0].len,
            entries[0].backing_offset,
            entries[0].page_flags,
        ),
        (0x20000, 4096, 0, rw)
    );
    assert_eq!(
        (
            entries[1].start,
            entries[1].len,
            entries[1].backing_offset,
            entries[1].page_flags,
        ),
        (0x21000, 4096, 4096, ro)
    );
    assert_eq!(
        (
            entries[2].start,
            entries[2].len,
            entries[2].backing_offset,
            entries[2].page_flags,
        ),
        (0x22000, 4096, 8192, rw)
    );
    let holds = state.shared_memfd_holds();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].object_id(), entries[0].hold.object_id());
}

#[test]
fn anonymous_hint_is_mm_local_and_never_overrides_live_or_split_vmas() {
    use crate::user::process_state::{UserProcessState, UserVma, UserVmaKind};
    use kernel_mm::api::ProcessAddressSpace;
    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(), None, None, None, None, false, "/bin/test",
    );
    assert_eq!(state.vacant_anonymous_hint(), None);
    state.vmas_mut().insert_replacing(UserVma {
        start: 0x4000, end: 0x9000, prot: 3, mmap_flags: 0, kind: UserVmaKind::Anonymous,
    });
    state.note_automatic_anonymous_mapping(0x4000);
    assert_eq!(state.vacant_anonymous_hint(), None);
    state.vmas_mut().remove_range(0x4000, 0x6000);
    let hint = state.vacant_anonymous_hint().unwrap();
    assert_eq!(hint, 0x4000);
    assert_eq!(state.vmas().next_fit_with_wrap(0x1000, 0x10000, hint, 0x3000, 0x1000), Some(0x9000));
    let mut child = state.fork_clone(ProcessAddressSpace::empty_for_tests(), None);
    child.note_automatic_anonymous_mapping(0x9000);
    assert_eq!(state.vacant_anonymous_hint(), Some(0x4000));
    assert_eq!(child.vacant_anonymous_hint(), Some(0x9000));
}

#[test]
fn fork_handle_pin_defers_closed_handle_drops_until_last_fork_unpins() {
    use crate::user::epoll::EpollHandle;
    use crate::user::process_state::{KernelHandle, UserProcessState};
    use kernel_mm::api::ProcessAddressSpace;
    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        None,
        None,
        None,
        None,
        false,
        "/bin/test",
    );
    let epoll = EpollHandle::from_token(77);
    let fd = state
        .handles_mut()
        .install(KernelHandle::Epoll(epoll))
        .unwrap();
    state.begin_fork_handle_pin();
    state.begin_fork_handle_pin();

    let (_, release_now) = state.close_handle_respecting_fork_pin(fd).unwrap();
    assert!(!release_now);
    assert!(state.end_fork_handle_pin().is_empty());

    let deferred = state.end_fork_handle_pin();
    assert_eq!(deferred.len(), 1);
    assert!(matches!(deferred[0], KernelHandle::Epoll(ref e) if e.token_id() == 77));
}

#[test]
fn btree_mappings_support_ordered_overlap_split_unmap_and_vfork_locals() {
    use crate::user::memfd::MemfdHandle;
    use crate::user::process_state::{ProcessStateBundle, UserProcessState};
    use alloc::string::String;
    use alloc::vec;
    use kernel_mm::api::{PageTableFlags, ProcessAddressSpace};

    let mut state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(crate::user::linux::LinuxProcessState::default()),
        None,
        None,
        None,
        false,
        "/bin/btree",
    );

    // External physical mappings: insert out-of-order, query overlaps, middle-split, and release.
    state.record_external_physical_mapping(0x50000, 0x4000);
    state.record_external_physical_mapping(0x10000, 0x3000);
    state.record_external_physical_mapping(0x30000, 0x2000);
    assert!(!state.has_external_backing_in(0x13000, 0x30000));
    assert!(state.has_external_backing_in(0x12000, 0x13000));
    assert_eq!(
        state.external_physical_overlap_segments(0x11000, 0x51000),
        vec![(0x11000, 0x13000), (0x30000, 0x32000), (0x50000, 0x51000)]
    );
    // Punch a hole in the middle of [0x50000, 0x54000) -> splits into [0x50000, 0x51000) and [0x53000, 0x54000).
    state.release_external_physical_mappings_in_range(0x51000, 0x53000);
    assert_eq!(
        state.external_physical_overlap_segments(0x50000, 0x54000),
        vec![(0x50000, 0x51000), (0x53000, 0x54000)]
    );
    // Unmapping an unmapped gap changes nothing.
    state.release_external_physical_mappings_in_range(0x51000, 0x53000);
    assert_eq!(state.mm.external_physical_mappings.len(), 4);
    // Release spanning across multiple entries trims left & right and removes middle.
    state.release_external_physical_mappings_in_range(0x12000, 0x50800);
    assert_eq!(
        state.external_physical_overlap_segments(0x0, 0x60000),
        vec![(0x10000, 0x12000), (0x50800, 0x51000), (0x53000, 0x54000)]
    );

    // Shared memfd mappings: read-only write-upgrade guard + partial release.
    let memfd = MemfdHandle::new(String::from("ro-split"), true, None);
    memfd.truncate(4 * 4096).unwrap();
    let (_f, _p, ro_hold) = memfd.acquire_mapping_with_eof_guard(0, 4 * 4096, false).unwrap();
    let flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    state.record_shared_memfd_mapping(0x80000, 4 * 4096, 0, flags, ro_hold);
    assert!(state.shared_memfd_range_forbids_write_upgrade(0x81000, 0x82000));
    assert!(!state.shared_memfd_range_forbids_write_upgrade(0x84000, 0x85000));
    state.release_shared_memfd_mappings_in_range(0x81000, 0x83000);
    assert!(!state.shared_memfd_range_forbids_write_upgrade(0x81000, 0x83000));
    assert!(state.shared_memfd_range_forbids_write_upgrade(0x80000, 0x81000));
    assert!(state.shared_memfd_range_forbids_write_upgrade(0x83000, 0x84000));

    // Shared memfd opened writable (may_write=true) allows write upgrade while unsealed,
    // blocks F_SEAL_WRITE once upgraded, and refuses upgrade once sealed.
    let rw_memfd = MemfdHandle::new(String::from("rw-upgrade"), true, None);
    rw_memfd.truncate(2 * 4096).unwrap();
    let (_f, _p, rw_ro_hold) = rw_memfd
        .acquire_mapping_with_eof_guard_may_write(0, 2 * 4096, false, true)
        .unwrap();
    state.record_shared_memfd_mapping(0x90000, 2 * 4096, 0, flags, rw_ro_hold);
    assert!(!state.shared_memfd_range_forbids_write_upgrade(0x90000, 0x91000));
    let upgraded = state
        .prepare_shared_memfd_write_upgrade(0x90000, 0x91000)
        .unwrap();
    assert_eq!(upgraded.len(), 1);
    assert_eq!(
        rw_memfd.add_seals(crate::user::linux::F_SEAL_WRITE as u32),
        Err(crate::user::memfd::MemfdError::Busy)
    );
    state.update_shared_memfd_page_flags_with_upgrades(
        0x90000,
        0x91000,
        flags | PageTableFlags::WRITABLE,
        upgraded,
    );
    assert!(!state.shared_memfd_range_forbids_write_upgrade(0x91000, 0x92000));
    state.release_shared_memfd_mappings_in_range(0x90000, 0x91000);
    assert_eq!(rw_memfd.add_seals(crate::user::linux::F_SEAL_WRITE as u32), Ok(()));
    assert!(state.shared_memfd_range_forbids_write_upgrade(0x91000, 0x92000));
    assert!(state
        .prepare_shared_memfd_write_upgrade(0x91000, 0x92000)
        .is_none());

    // ProcessStateBundle vfork_locals BTreeMap lookup/replace/remove.
    let v1 = state.fork_clone_vfork_local(false, Some("/child1"));
    let v2 = state.fork_clone_vfork_local(false, Some("/child2"));
    let v1_replaced = state.fork_clone_vfork_local(false, Some("/child1b"));
    let mut bundle = ProcessStateBundle::new(100, state);
    bundle.insert_vfork_local(101, v1);
    bundle.insert_vfork_local(102, v2);
    bundle.insert_vfork_local(101, v1_replaced);
    assert_eq!(
        bundle.with_state_for_pid(101, |s| String::from(s.exec_path())),
        Some(String::from("/child1b"))
    );
    assert_eq!(
        bundle.remove_vfork_local(102).map(|l| String::from(l.exec_path())),
        Some(String::from("/child2"))
    );
    assert!(bundle.remove_vfork_local(102).is_none());
}
