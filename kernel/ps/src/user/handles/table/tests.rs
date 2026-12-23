use alloc::vec;

use super::{
    ConsoleStreamKind, FD_CLOEXEC, HandleEntry, HandleTable, KernelHandle, MAX_DYNAMIC_FD,
    VfsDirectoryHandle, max_dynamic_entries,
};
use crate::memory::paging::UserRegion;
use crate::user::linux as linux_abi;
use kernel_object::api::{
    handle::{FileHandleRights, HandleOwner, HandleRights, JobHandleRights},
    identity::{ObjectKind, ObjectOwner},
};
use x86_64::VirtAddr;

#[test]
fn job_rights_wire_bits_match_the_typed_kernel_rights() {
    use rustos_user_abi::syscall::*;
    for (wire, typed) in [
        (JOB_RIGHT_INSPECT, JobHandleRights::INSPECT), (JOB_RIGHT_WAIT, JobHandleRights::WAIT),
        (JOB_RIGHT_CREATE_JOB, JobHandleRights::CREATE_JOB), (JOB_RIGHT_CREATE_PROCESS, JobHandleRights::CREATE_PROCESS),
        (JOB_RIGHT_SET_LIMITS, JobHandleRights::SET_LIMITS), (JOB_RIGHT_SET_POLICY, JobHandleRights::SET_POLICY),
        (JOB_RIGHT_KILL, JobHandleRights::KILL), (JOB_RIGHT_SET_CRITICAL, JobHandleRights::SET_CRITICAL),
        (JOB_RIGHT_DUPLICATE, JobHandleRights::DUPLICATE), (JOB_RIGHT_TRANSFER, JobHandleRights::TRANSFER),
    ] { assert_eq!(wire, typed.bits()); }
}

#[test]
fn a_raw_job_identity_never_recreates_descriptor_authority() {
    let mut table = HandleTable::new();
    let fd = table.install(KernelHandle::Job(crate::multitask::ROOT_JOB)).unwrap();
    let entry = table.get_entry(fd).unwrap();
    assert_eq!(entry.rights(), HandleRights::Job(JobHandleRights::empty()));
    assert_eq!(entry.token().owner(), HandleOwner::Job);
    assert_eq!(entry.token().identity().unwrap().kind(), ObjectKind::Job);
    assert!(table.duplicate_for_transfer(fd).is_none());
    assert_eq!(table.duplicate_min(fd, 0, false), None);
}

#[test]
fn two_live_job_publications_keep_independent_reservations() {
    // Publication windows overlap, but each table mutation is serialized by
    // the process-state lock. Model both reverse commit and cancellation.
    for cancel_first in [false, true] {
        let mut table = HandleTable::new();
        let job = crate::multitask::ROOT_JOB;
        let earlier_fd = table.install(KernelHandle::Job(job)).unwrap();
        let (first, a) = table.reserve_slots(1).unwrap();
        // Lower the allocation hint so this reservation scans across `a`.
        assert!(table.close(earlier_fd).is_some());
        let (second, b) = table.reserve_slots(2).unwrap();
        assert_eq!(b, [earlier_fd, a[0] + 1]);
        assert_eq!(table.reserved.get(&a[0]), Some(&first), "a later reserve must not steal an invisible slot");
        assert_eq!(table.reserved.get(&b[0]), Some(&second));
        assert!(table.commit_reserved_job(second, b[0], job, JobHandleRights::INSPECT));
        table.cancel_reservations(second, &b[1..]);
        if cancel_first {
            table.cancel_reservations(first, &a);
            assert!(table.get_entry(a[0]).is_none());
        } else {
            assert!(table.commit_reserved_job(first, a[0], job, JobHandleRights::CREATE_PROCESS));
            assert_eq!(table.get_entry(a[0]).unwrap().rights(), HandleRights::Job(JobHandleRights::CREATE_PROCESS));
        }
        assert_eq!(table.get_entry(b[0]).unwrap().rights(), HandleRights::Job(JobHandleRights::INSPECT));
        assert!(table.reserved.is_empty(), "no unreachable reservation may remain");
    }
}

#[test]
fn a_job_descriptor_publishes_only_through_its_exact_live_reservation() {
    let mut table = HandleTable::new();
    let job = crate::multitask::ROOT_JOB;
    let (old, slots) = table.reserve_slots(1).unwrap();
    let fd = slots[0];
    assert!(table.get_entry(fd).is_none());
    table.cancel_reservations(old, &slots);
    let (current, reused) = table.reserve_slots(1).unwrap();
    assert_eq!(reused, slots);
    assert_ne!(current, old);
    table.cancel_reservations(old, &slots);
    assert!(!table.commit_reserved_job(old, fd, job, JobHandleRights::ALL));
    assert!(!table.commit_reserved_job(current, fd, crate::multitask::JobId::from_raw(0), JobHandleRights::ALL));
    assert!(table.get_entry(fd).is_none());
    assert!(table.commit_reserved_job(current, fd, job, JobHandleRights::INSPECT));
    assert!(!table.commit_reserved_job(current, fd, job, JobHandleRights::ALL));
    assert_eq!(table.get_entry(fd).unwrap().rights(), HandleRights::Job(JobHandleRights::INSPECT));
}

#[test]
fn explicit_job_duplicates_require_duplicate_and_preserve_attenuation() {
    let mut table = HandleTable::new();
    let handle = KernelHandle::Job(crate::multitask::ROOT_JOB);
    let inspect = HandleRights::Job(JobHandleRights::INSPECT);
    let fd = table.install_with_open_flags_and_rights(handle.clone(), 0, inspect).unwrap();
    let target = table.install(handle.clone()).unwrap();
    assert_eq!(table.duplicate_min(fd, 0, false), None);
    assert!(table.duplicate_exact_with_replaced(fd, target, false).is_none());
    assert_eq!(table.get_entry(target).unwrap().rights(), HandleRights::Job(JobHandleRights::empty()));
    // A no-op dup2 does not create another capability.
    assert_eq!(table.duplicate_exact(fd, fd, false), Some(fd));
    let rights = HandleRights::Job(JobHandleRights::INSPECT.union(JobHandleRights::DUPLICATE));
    let source = table.install_with_open_flags_and_rights(handle, 0, rights).unwrap();
    let copy = table.duplicate_min(source, 0, true).unwrap();
    assert_eq!(table.get_entry(copy).unwrap().rights(), rights);
    assert_eq!(table.get_entry(copy).unwrap().fd_flags(), FD_CLOEXEC);
    assert_eq!(table.duplicate_exact(source, target, false), Some(target));
    assert_eq!(table.get_entry(target).unwrap().rights(), rights);
    assert!(table.duplicate_for_transfer(source).is_none());
}

#[test]
fn job_transfer_and_fork_preserve_exact_rights_and_generation() {
    let mut source = HandleTable::new();
    let rights = HandleRights::Job(JobHandleRights::CREATE_PROCESS.union(JobHandleRights::TRANSFER));
    let job = crate::multitask::JobId::from_raw((7_u64 << 32) | 9);
    let fd = source.install_with_open_flags_and_rights(KernelHandle::Job(job), 0, rights).unwrap();
    let token = source.get_entry(fd).unwrap().token();
    assert_eq!(token.object_id(), job.to_raw());
    let identity = token.identity().unwrap();
    assert_eq!((identity.slot(), identity.generation()), (8, 9));
    let transferred = source.duplicate_for_transfer(fd).unwrap();
    let mut destination = HandleTable::new();
    let received = destination.install_transferred(transferred).unwrap();
    assert_eq!(destination.get_entry(received).unwrap().rights(), rights);
    assert_eq!(destination.get_entry(received).unwrap().token(), token);
    assert!(matches!(destination.get(received), Some(KernelHandle::Job(id)) if *id == job));
    // Fork inherits the existing table, not an explicit DUPLICATE request.
    let inherited = source.clone();
    assert_eq!(inherited.get_entry(fd).unwrap().rights(), rights);
    assert_eq!(inherited.get_entry(fd).unwrap().token(), token);
    let raw = destination.close(received).unwrap();
    let rewrapped = destination.install(raw).unwrap();
    assert_eq!(destination.get_entry(rewrapped).unwrap().rights(), HandleRights::Job(JobHandleRights::empty()));
}

#[test]
fn install_entry_min_keeps_existing_dynamic_fds() {
    let mut table = HandleTable::new();

    let fd0 = table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
        "/a".into(),
        vec![],
    )));
    let fd1 = table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
        "/b".into(),
        vec![],
    )));
    let fd2 = table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
        "/c".into(),
        vec![],
    )));

    assert_eq!(fd0, Some(3));
    assert_eq!(fd1, Some(4));
    assert_eq!(fd2, Some(5));
}

#[test]
fn standard_descriptors_are_real_unique_open_descriptions() {
    let table = HandleTable::new();
    let stdin = table.get(0).expect("stdin");
    let stdout = table.get(1).expect("stdout");
    let stderr = table.get(2).expect("stderr");
    assert_eq!(stdin.console_stream(), Some(ConsoleStreamKind::Input));
    assert_eq!(stdout.console_stream(), Some(ConsoleStreamKind::Output));
    assert_eq!(stderr.console_stream(), Some(ConsoleStreamKind::Error));
    assert_ne!(
        table.get_entry(0).expect("stdin entry").token(),
        table.get_entry(1).expect("stdout entry").token()
    );
    assert_ne!(
        table.get_entry(1).expect("stdout entry").token(),
        table.get_entry(2).expect("stderr entry").token()
    );
}

#[test]
fn nonreusable_console_descriptors_carry_the_open_description_identity_adapter() {
    let table = HandleTable::new();
    for fd in 0..3 {
        let token = table.get_entry(fd).expect("standard descriptor").token();
        let identity = token.identity().expect("console token adapter");
        assert_eq!(identity.owner(), ObjectOwner::Ps);
        assert_eq!(identity.kind(), ObjectKind::OpenDescription);
        assert_eq!(identity.slot(), token.object_id());
        assert_eq!(identity.generation(), 1);
    }
}

#[test]
fn close_and_dup_reuse_standard_slots_with_one_open_description() {
    let mut table = HandleTable::new();
    let stdin_token = table.get_entry(0).expect("stdin").token();
    let stdin_description_token = match table.get(0).expect("stdin") {
        KernelHandle::Console(console) => console.token_id(),
        _ => panic!("stdin must be a console"),
    };
    let closed = table.close(1).expect("close stdout");
    assert_eq!(closed.console_stream(), Some(ConsoleStreamKind::Output));

    assert_eq!(table.duplicate_min(0, 0, false), Some(1));
    assert_eq!(
        table.get_entry(1).expect("duplicated stdin").token(),
        stdin_token
    );

    let mut child = table.clone();
    assert_eq!(
        child.get_entry(0).expect("child stdin").token(),
        stdin_token
    );
    assert_eq!(
        child.get_entry(1).expect("child duplicated stdin").token(),
        stdin_token
    );

    let _ = table.close(0).expect("parent stdin");
    let _ = table.close(1).expect("parent duplicate");
    assert!(super::ConsoleHandle::token_is_live(stdin_description_token));
    let _ = child.close(0).expect("child stdin");
    assert!(super::ConsoleHandle::token_is_live(stdin_description_token));
    let final_ref = match child.close(1).expect("child duplicate") {
        KernelHandle::Console(console) => console,
        _ => panic!("child duplicate must be a console"),
    };
    assert!(final_ref.is_last_reference());
    assert!(!super::ConsoleHandle::token_is_live(
        stdin_description_token
    ));
}

#[test]
fn console_last_close_ignores_transient_handle_snapshot() {
    let mut table = HandleTable::new();
    let snapshot = match table.get(0).expect("stdin").clone() {
        KernelHandle::Console(console) => console,
        _ => panic!("stdin must be a console"),
    };
    let token = snapshot.token_id();

    let closed = match table.close(0).expect("close stdin") {
        KernelHandle::Console(console) => console,
        _ => panic!("closed stdin must be a console"),
    };
    assert!(closed.is_last_reference());
    assert!(!super::ConsoleHandle::token_is_live(token));
    assert_eq!(super::ConsoleHandle::stream_for_token(token), None);

    drop(snapshot);
    drop(closed);
}

#[test]
fn close_cloexec_removes_only_flagged_entries() {
    let mut table = HandleTable::new();

    let keep_fd = table.install_entry(HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/keep".into(), vec![])),
        0,
        0,
    ));
    let drop_fd = table.install_entry(HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/drop".into(), vec![])),
        FD_CLOEXEC,
        0,
    ));

    let closed = table.close_cloexec();

    assert!(table.get(keep_fd.expect("keep descriptor")).is_some());
    assert!(table.get(drop_fd.expect("cloexec descriptor")).is_none());
    assert_eq!(closed.len(), 1);
    assert!(matches!(
        &closed[0],
        KernelHandle::VfsDirectory(directory) if directory.path() == "/drop"
    ));
}

#[test]
fn lifecycle_snapshot_is_descriptor_exact_and_filters_cloexec() {
    let mut table = HandleTable::new();
    let keep_fd = table
        .install_entry(HandleEntry::new(
            KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/keep".into(), vec![])),
            0,
            0,
        ))
        .unwrap();
    let cloexec_fd = table
        .install_entry(HandleEntry::new(
            KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/exec".into(), vec![])),
            FD_CLOEXEC,
            0,
        ))
        .unwrap();

    let all = table.entries_snapshot(false);
    assert_eq!(
        all.iter()
            .map(|(fd, _)| *fd)
            .collect::<alloc::vec::Vec<_>>(),
        vec![0, 1, 2, keep_fd, cloexec_fd]
    );
    let cloexec = table.entries_snapshot(true);
    assert_eq!(cloexec.len(), 1);
    assert_eq!(cloexec[0].0, cloexec_fd);
}

#[test]
fn fd_numbers_list_open_descriptors_only_and_exclude_reservations() {
    let mut table = HandleTable::new();
    assert_eq!(table.fd_numbers(), vec![0, 1, 2]);
    let dir = || KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/d".into(), vec![]));
    let a = table.install_entry(HandleEntry::new(dir(), 0, 0)).unwrap();
    let b = table.install_entry(HandleEntry::new(dir(), 0, 0)).unwrap();
    assert_eq!(table.fd_numbers(), vec![0, 1, 2, a, b]);
    let _ = table.close(1).expect("close standard output");
    let _ = table.close(a).expect("close first dynamic fd");
    assert_eq!(table.fd_numbers(), vec![0, 2, b]);
    let (_, slots) = table.reserve_slots(1).expect("reserve one slot");
    assert!(!table.fd_numbers().contains(&slots[0]));
}

#[test]
fn receive_reservations_are_invisible_and_publish_atomically() {
    let mut table = HandleTable::new();
    let _ = table.close(0).expect("free standard descriptor");
    let (reservation_id, slots) = table.reserve_slots(2).expect("reserve receive slots");
    assert_eq!(slots, vec![0, 3]);
    assert!(table.is_reserved(0));
    assert!(table.is_reserved(3));
    assert!(table.get_entry(0).is_none());
    assert!(table.get_entry(3).is_none());
    assert!(table.duplicate_exact(1, 3, false).is_none());

    let mut child = table.clone();
    assert_eq!(
        child.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
            "/child".into(),
            vec![],
        ))),
        Some(0),
        "fork must not inherit a parent's in-flight receive transaction"
    );

    let unrelated = table
        .install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
            "/unrelated".into(),
            vec![],
        )))
        .expect("ordinary install must skip reservations");
    assert_eq!(unrelated, 4);

    let entries = ["/first", "/second"]
        .into_iter()
        .map(|path| {
            super::TransferredHandleEntry::from_entry(HandleEntry::new(
                KernelHandle::VfsDirectory(VfsDirectoryHandle::new(path.into(), vec![])),
                0,
                0,
            ))
            .expect("transferable directory")
        })
        .collect();
    table
        .commit_reserved_transfers(reservation_id, &slots, entries)
        .expect("commit reservations");
    assert!(table.get_entry(0).is_some());
    assert!(table.get_entry(3).is_some());
    assert!(!table.is_reserved(0));
    assert!(!table.is_reserved(3));
}

#[test]
fn handle_fault_boundaries_preserve_reservation_atomicity() {
    let mut table = HandleTable::new();
    assert!(
        table.reserve_slots_faultable(1, true).is_none(),
        "injected reserve failure must not allocate a reservation"
    );
    assert!(!table.is_reserved(3));

    let (reservation_id, slots) = table.reserve_slots(1).expect("reserve slot");
    let transferred = super::TransferredHandleEntry::from_entry(HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/faultable".into(), vec![])),
        0,
        0,
    ))
    .expect("transferable directory");
    let entries = table
        .commit_reserved_transfers_faultable(reservation_id, &slots, vec![transferred], true)
        .expect_err("injected commit failure");
    assert_eq!(entries.len(), 1);
    assert!(table.get_entry(slots[0]).is_none());
    assert!(table.is_reserved(slots[0]));

    table
        .commit_reserved_transfers(reservation_id, &slots, entries)
        .expect("retry exact reservation");
    assert!(table.get_entry(slots[0]).is_some());
    assert!(!table.is_reserved(slots[0]));
}

#[test]
fn cancelled_receive_reservation_is_reusable() {
    let mut table = HandleTable::new();
    let (reservation_id, slots) = table.reserve_slots(1).expect("reserve receive slot");
    assert_eq!(slots, vec![3]);
    table.cancel_reservations(reservation_id, &slots);
    assert_eq!(
        table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
            "/reuse".into(),
            vec![],
        ))),
        Some(3)
    );
}

#[test]
fn stale_reservation_cannot_cancel_or_commit_after_exec_boundary() {
    let mut table = HandleTable::new();
    let _ = table.close(0).expect("free standard descriptor");
    let (stale_id, stale_slots) = table.reserve_slots(1).expect("old reservation");
    assert_eq!(stale_slots, vec![0]);

    let _closed = table.close_all();
    let (live_id, live_slots) = table.reserve_slots(1).expect("new reservation");
    assert_eq!(live_slots, vec![0]);
    assert_ne!(stale_id, live_id);
    table.cancel_reservations(stale_id, &stale_slots);

    let entries = vec![
        super::TransferredHandleEntry::from_entry(HandleEntry::new(
            KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/received".into(), vec![])),
            0,
            0,
        ))
        .expect("transferable directory"),
    ];
    let entries = table
        .commit_reserved_transfers(stale_id, &stale_slots, entries)
        .expect_err("stale transaction must not commit");
    table
        .commit_reserved_transfers(live_id, &live_slots, entries)
        .expect("live transaction commits");
    assert!(table.get_entry(0).is_some());
}

#[test]
fn set_status_flags_preserves_access_mode_and_masks_unknown_bits() {
    let mut entry = HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/flags".into(), vec![])),
        0,
        linux_abi::O_RDWR | linux_abi::O_APPEND,
    );

    entry.set_status_flags(linux_abi::O_RDONLY | linux_abi::O_NONBLOCK | (1_u64 << 63));
    assert_eq!(
        entry.status_flags() & linux_abi::O_ACCMODE,
        linux_abi::O_RDWR
    );
    assert_ne!(entry.status_flags() & linux_abi::O_NONBLOCK, 0);
    assert_eq!(entry.status_flags() & linux_abi::O_APPEND, 0);
    assert_eq!(entry.status_flags() & (1_u64 << 63), 0);
}

#[test]
fn duplicate_exact_replaces_target_and_applies_cloexec_flag() {
    let mut table = HandleTable::new();
    let source_fd = table.install_entry(HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/source".into(), vec![])),
        0,
        linux_abi::O_RDONLY,
    ));
    let target_fd = table.install_entry(HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/target".into(), vec![])),
        0,
        linux_abi::O_RDONLY,
    ));

    let (duplicated_fd, retired) = table
        .duplicate_exact_with_replaced(
            source_fd.expect("source descriptor"),
            target_fd.expect("target descriptor"),
            true,
        )
        .expect("dup2-style replace");
    assert_eq!(Some(duplicated_fd), target_fd);
    match retired.expect("exact target must be returned") {
        KernelHandle::VfsDirectory(dir) => assert_eq!(dir.path(), "/target"),
        other => panic!("expected retired VfsDirectory, got {other:?}"),
    }
    let replaced = table
        .get_entry(target_fd.expect("target descriptor"))
        .expect("duplicated entry");
    assert_eq!(replaced.fd_flags() & FD_CLOEXEC, FD_CLOEXEC);
    match replaced.handle() {
        KernelHandle::VfsDirectory(dir) => assert_eq!(dir.path(), "/source"),
        other => panic!("expected VfsDirectory after dup2-style replace, got {other:?}"),
    }
}

#[test]
fn duplicate_exact_preserves_handle_rights() {
    let mut table = HandleTable::new();
    let rights = HandleRights::File(FileHandleRights::READ);
    let source_fd = table.install_entry(HandleEntry::new_with_rights(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/source".into(), vec![])),
        rights,
        0,
        linux_abi::O_RDONLY,
    ));

    let target_fd = table
        .duplicate_exact(source_fd.expect("source descriptor"), 10, false)
        .expect("dup");

    assert_eq!(table.get_entry(target_fd).expect("target").rights(), rights);
}

#[test]
fn duplication_rejects_sparse_descriptor_indices_above_the_ceiling() {
    let mut table = HandleTable::new();
    let source_fd = table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
        "/source".into(),
        vec![],
    )));

    assert_eq!(
        table.duplicate_exact(
            source_fd.expect("source descriptor"),
            MAX_DYNAMIC_FD + 1,
            false,
        ),
        None
    );
    assert_eq!(
        table.duplicate_min(
            source_fd.expect("source descriptor"),
            MAX_DYNAMIC_FD + 1,
            false,
        ),
        None
    );
    assert_eq!(table.entries.len(), 1);
}

#[test]
fn transfer_duplicate_requires_transfer_right() {
    let mut table = HandleTable::new();
    let source_fd = table.install_entry(HandleEntry::new_with_rights(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/source".into(), vec![])),
        HandleRights::File(FileHandleRights::READ),
        0,
        linux_abi::O_RDONLY,
    ));

    assert!(
        table
            .duplicate_for_transfer(source_fd.expect("source descriptor"))
            .is_none()
    );
}

#[test]
fn transfer_install_preserves_rights_and_flags() {
    let mut source = HandleTable::new();
    let source_fd = source.install_entry(HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/source".into(), vec![])),
        FD_CLOEXEC,
        linux_abi::O_RDONLY | linux_abi::O_NONBLOCK,
    ));
    let transferred = source
        .duplicate_for_transfer(source_fd.expect("source descriptor"))
        .expect("transferable source fd");
    assert!(transferred.ipc_descriptor(0).is_none());
    let descriptor = transferred
        .ipc_descriptor(99)
        .expect("ipc transfer descriptor");
    assert_eq!(descriptor.transfer_id(), 99);
    assert_eq!(descriptor.token().owner(), HandleOwner::Io);
    assert!(descriptor.rights().allows_transfer());

    let mut target = HandleTable::new();
    let target_fd = target
        .install_transferred(transferred)
        .expect("target descriptor");
    let target_entry = target.get_entry(target_fd).expect("target fd");
    assert_eq!(target_entry.fd_flags() & FD_CLOEXEC, FD_CLOEXEC);
    assert_ne!(target_entry.status_flags() & linux_abi::O_NONBLOCK, 0);
    assert!(target_entry.rights().allows_transfer());
}

#[test]
fn transferred_pipe_preserves_endpoint_and_access_mode() {
    let (read, write) = crate::user::pipe::PipeHandle::new_pair(None, true).unwrap();
    let mut source = HandleTable::new();
    let fd = source.install_with_open_flags(KernelHandle::Pipe(read.clone()), linux_abi::O_NONBLOCK).unwrap();
    let held = source.duplicate_for_transfer(fd).unwrap();
    let descriptor = held.ipc_descriptor(9).unwrap();
    assert!(descriptor.rights().allows_read());
    assert!(!descriptor.rights().allows_write());
    assert_eq!(descriptor.token().object_id(), read.token_id());

    let mut target = HandleTable::new();
    let received = target.install_transferred(held).unwrap();
    let entry = target.get_entry(received).unwrap();
    assert_eq!(entry.token(), descriptor.token());
    assert_eq!(entry.rights(), descriptor.rights());
    assert_ne!(entry.status_flags() & linux_abi::O_NONBLOCK, 0);
    drop(target);
    drop(source);
    read.release_descriptor_reference();
    write.release_descriptor_reference();
}

#[test]
fn directory_fds_are_file_caps_for_vfs_transfer() {
    let mut table = HandleTable::new();
    let dir_fd = table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
        "/dir".into(),
        vec![],
    )));

    let transferred = table
        .duplicate_for_transfer(dir_fd.expect("directory descriptor"))
        .expect("directory fd should be transferable");
    assert!(transferred.entry().rights().allows_transfer());
}

#[test]
fn device_fds_are_transferable_for_policy_brokers() {
    let mut table = HandleTable::new();
    let display_fd = table.install(KernelHandle::Device(
        crate::io::device::DeviceHandle::with_access(
            kernel_object::api::device::DeviceId::Display,
            crate::io::device::DeviceAccessKind::Native,
        ),
    ));

    let transferred = table
        .duplicate_for_transfer(display_fd.expect("device descriptor"))
        .expect("device fd should be transferable after policy approval");
    assert!(transferred.entry().rights().allows_transfer());
}

#[test]
fn display_surface_count_ignores_other_handle_kinds() {
    let mut table = HandleTable::new();
    assert_eq!(table.display_surface_count(), 0);

    table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
        "/file".into(),
        vec![],
    )));
    assert_eq!(table.display_surface_count(), 0);

    let surface = super::DisplaySurfaceHandle::new(
        16,
        16,
        crate::user::abi::device::PIXEL_FORMAT_BGRA8888,
        1,
    )
    .expect("surface");
    table.install(KernelHandle::DisplaySurface(surface));
    assert_eq!(table.display_surface_count(), 1);
}

#[test]
fn surface_overlap_segments_return_intersection_ranges() {
    let mut table = HandleTable::new();
    let mut surface = super::DisplaySurfaceHandle::new(
        1280,
        800,
        crate::user::abi::device::PIXEL_FORMAT_BGRA8888,
        1,
    )
    .expect("surface");
    surface.set_mapped_region(UserRegion {
        start: VirtAddr::new(0x4000_0000),
        page_count: 4,
    });
    table.install(KernelHandle::DisplaySurface(surface));

    let segments = table.surface_overlap_segments(0x4000_1000, 0x4000_5000);
    assert_eq!(segments, vec![(0x4000_1000, 0x4000_4000)]);

    let disjoint = table.surface_overlap_segments(0x5000_0000, 0x5000_1000);
    assert!(disjoint.is_empty());
}

#[test]
fn dynamic_install_never_exceeds_descriptor_ceiling() {
    let mut table = HandleTable::new();
    let occupied = HandleEntry::new(
        KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/occupied".into(), vec![])),
        0,
        linux_abi::O_RDONLY,
    );
    table.entries.resize(max_dynamic_entries(), Some(occupied));
    table.entries[max_dynamic_entries() - 1] = None;

    let last = table.install_entry_min(
        HandleEntry::new(
            KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/last".into(), vec![])),
            0,
            linux_abi::O_RDONLY,
        ),
        MAX_DYNAMIC_FD,
    );
    assert_eq!(last, Some(MAX_DYNAMIC_FD));
    assert_eq!(table.entries.len(), max_dynamic_entries());

    let rejected = table.install(KernelHandle::VfsDirectory(VfsDirectoryHandle::new(
        "/overflow".into(),
        vec![],
    )));
    assert_eq!(rejected, None);
    assert_eq!(table.entries.len(), max_dynamic_entries());
}

mod kmem_billing {
    use super::*;
    use kernel_mm::api::kmem_charge::{self, Class};
    use super::super::SLOT_BYTES;

    // The charge groups are process-wide statics: every test owns its indices.
    fn install_n(table: &mut HandleTable, n: usize) -> usize {
        (0..n)
            .take_while(|_| table.install(KernelHandle::Job(crate::multitask::ROOT_JOB)).is_some())
            .count()
    }

    #[test]
    fn a_bound_table_bills_growth_and_refunds_exactly_on_drop() {
        kmem_charge::init_group(58, None);
        let mut table = HandleTable::new();
        assert!(table.bind_kmem_group(58));
        assert_eq!(kmem_charge::usage(Class::HandleTable, 58), 0);
        assert_eq!(install_n(&mut table, 5), 5);
        let billed = table.kmem_charged_bytes();
        assert!(billed >= 2 * SLOT_BYTES && billed % SLOT_BYTES == 0);
        assert_eq!(kmem_charge::usage(Class::HandleTable, 58), billed);
        drop(table);
        assert_eq!(kmem_charge::usage(Class::HandleTable, 58), 0);
    }

    #[test]
    fn a_refused_charge_fails_the_install_and_leaves_the_table_unchanged() {
        kmem_charge::init_group(59, None);
        kmem_charge::set_limit(Class::HandleTable, 59, 2 * SLOT_BYTES);
        let mut table = HandleTable::new();
        assert!(table.bind_kmem_group(59));
        let installed = install_n(&mut table, 10);
        assert!(installed < 10, "the budget must stop descriptor growth");
        assert_eq!(table.kmem_charged_bytes(), kmem_charge::usage(Class::HandleTable, 59));
        assert!(table.kmem_charged_bytes() <= 2 * SLOT_BYTES);
        // Closing a descriptor frees a slot for reuse without new billing.
        let before = table.kmem_charged_bytes();
        let fd = crate::user::handles::FIRST_DYNAMIC_FD as u64;
        assert!(table.close(fd).is_some());
        assert!(table.install(KernelHandle::Job(crate::multitask::ROOT_JOB)).is_some());
        assert_eq!(table.kmem_charged_bytes(), before);
        drop(table);
        assert_eq!(kmem_charge::usage(Class::HandleTable, 59), 0);
    }

    #[test]
    fn binding_charges_existing_slots_atomically_or_not_at_all() {
        kmem_charge::init_group(60, None);
        let mut table = HandleTable::new();
        assert_eq!(install_n(&mut table, 6), 6);
        kmem_charge::set_limit(Class::HandleTable, 60, SLOT_BYTES);
        assert!(!table.bind_kmem_group(60), "existing slots exceed the budget");
        assert_eq!(kmem_charge::usage(Class::HandleTable, 60), 0);
        assert_eq!(table.kmem_charged_bytes(), 0);
        kmem_charge::set_limit(Class::HandleTable, 60, kernel_mm::api::charge::UNLIMITED);
        assert!(table.bind_kmem_group(60));
        assert!(!table.bind_kmem_group(60), "a table binds once");
        drop(table);
        assert_eq!(kmem_charge::usage(Class::HandleTable, 60), 0);
    }

    #[test]
    fn a_fork_clone_is_unbound_until_its_own_publication() {
        kmem_charge::init_group(61, None);
        let mut parent = HandleTable::new();
        assert!(parent.bind_kmem_group(61));
        assert_eq!(install_n(&mut parent, 3), 3);
        let billed = parent.kmem_charged_bytes();
        let child = parent.clone();
        assert_eq!(child.kmem_charged_bytes(), 0);
        drop(child);
        assert_eq!(kmem_charge::usage(Class::HandleTable, 61), billed, "a clone's drop refunds nothing");
        drop(parent);
        assert_eq!(kmem_charge::usage(Class::HandleTable, 61), 0);
    }
}

#[test]
fn fork_clone_leaves_a_stale_console_descriptor_closed_instead_of_panicking() {
    let mut table = HandleTable::new();
    let stale = super::ConsoleHandle::new(ConsoleStreamKind::Output);
    let fd = table.install(KernelHandle::Console(stale.clone())).unwrap();
    // Withdraw the table's reference behind its back: the description is now
    // dead although a slot still names it.
    assert!(stale.release_descriptor_reference());
    assert!(!super::ConsoleHandle::token_is_live(stale.token_id()));

    let child = table.clone();
    assert!(child.get_entry(fd).is_none(), "stale fd must not be inherited");
    assert!(child.get_entry(0).is_some(), "live stdin is inherited");
    // The parent keeps its own slot; its stale reference is not double-freed
    // by the child's drop.
    drop(child);
    assert!(table.get_entry(fd).is_some());
    // Leak the table so its drop does not release a description that was
    // already fully released above.
    core::mem::forget(table);
}

fn device_buffer(pool: &mut crate::user::handles::BufferPool, pages: u64) -> crate::user::handles::BufferCapability {
    use crate::user::handles::{BufferOwner, BufferRights};
    pool.allocate(BufferOwner { service_id: 4, generation: 9 }, pages * 4096, BufferRights::ALL)
        .expect("aperture space")
}

#[test]
fn a_device_buffer_publishes_only_through_its_exact_prepared_reservation() {
    let mut pool = crate::user::handles::BufferPool::new(8 * 4096);
    let cap = device_buffer(&mut pool, 1);
    let mut table = HandleTable::new();
    let (old, slots) = table.reserve_slots(1).unwrap();
    let fd = slots[0];

    assert!(!table.prepare_reserved_device_buffer(old + 1, fd), "foreign reservation id");
    assert!(!table.prepare_reserved_device_buffer(old, fd + 1), "slot not owned by the reservation");
    assert!(table.prepare_reserved_device_buffer(old, fd));
    assert!(table.get_entry(fd).is_none(), "prepared slot stays invisible");
    assert!(!table.commit_reserved_device_buffer(old + 1, fd, cap.clone()));
    assert!(table.get_entry(fd).is_none());

    // A cancelled reservation (timeout, lost lease, reused PID path) cannot
    // publish, even after the same descriptor number is reserved again.
    table.cancel_reservations(old, &slots);
    assert!(!table.commit_reserved_device_buffer(old, fd, cap.clone()));
    let (current, reused) = table.reserve_slots(1).unwrap();
    assert_eq!(reused, slots);
    assert_ne!(current, old);
    assert!(!table.commit_reserved_device_buffer(old, fd, cap.clone()), "stale reservation id");
    assert!(table.get_entry(fd).is_none());
    assert!(table.prepare_reserved_device_buffer(current, fd));

    assert!(table.commit_reserved_device_buffer(current, fd, cap.clone()));
    assert!(matches!(table.get_entry(fd).unwrap().handle(), KernelHandle::DeviceBuffer(_)));
    assert!(!table.commit_reserved_device_buffer(current, fd, cap.clone()), "commit is single-use");
    assert!(table.reserved.is_empty());
}

#[test]
fn held_device_buffer_bytes_count_distinct_allocations_once() {
    let mut pool = crate::user::handles::BufferPool::new(8 * 4096);
    let a = device_buffer(&mut pool, 2);
    let b = device_buffer(&mut pool, 1);
    let mut table = HandleTable::new();
    assert_eq!(table.device_buffer_held_bytes(), 0);
    let first = table.install(KernelHandle::DeviceBuffer(a.clone())).unwrap();
    table.install(KernelHandle::DeviceBuffer(a.clone())).unwrap();
    assert_eq!(table.device_buffer_held_bytes(), 2 * 4096, "duplicates of one allocation count once");
    table.install(KernelHandle::DeviceBuffer(b)).unwrap();
    assert_eq!(table.device_buffer_held_bytes(), 3 * 4096);
    table.close(first);
    assert_eq!(table.device_buffer_held_bytes(), 3 * 4096, "the duplicate keeps the allocation held");
}

#[test]
fn o_path_descriptors_hold_only_transfer_and_keep_the_flag_through_fcntl_and_dup() {
    use crate::user::handles::RemoteVfsHandleKind;
    let remote = |kind| {
        crate::user::handles::RemoteVfsHandle::new(7, kind, "/etc/hosts".into(), 0, 0).unwrap()
    };
    let mut table = HandleTable::new();
    let path_fd = table
        .install_with_open_flags(
            KernelHandle::RemoteVfs(remote(RemoteVfsHandleKind::File)),
            linux_abi::O_PATH | linux_abi::O_CLOEXEC,
        )
        .unwrap();
    let entry = table.get_entry(path_fd).unwrap();
    let HandleRights::File(rights) = entry.rights() else { panic!("file rights") };
    assert!(!rights.contains(FileHandleRights::READ));
    assert!(!rights.contains(FileHandleRights::WRITE));
    assert!(rights.contains(FileHandleRights::TRANSFER));
    assert_ne!(entry.status_flags() & linux_abi::O_PATH, 0);

    // F_SETFL cannot clear O_PATH or change the access mode.
    table.get_entry_mut(path_fd).unwrap().set_status_flags(linux_abi::O_NONBLOCK);
    let status = table.get_entry(path_fd).unwrap().status_flags();
    assert_ne!(status & linux_abi::O_PATH, 0);
    assert_ne!(status & linux_abi::O_NONBLOCK, 0);

    // dup keeps the restriction.
    let dup = table.duplicate_min(path_fd, 0, false).unwrap();
    let HandleRights::File(dup_rights) = table.get_entry(dup).unwrap().rights() else { panic!() };
    assert!(!dup_rights.contains(FileHandleRights::READ));

    // An O_PATH directory also loses READ, while a plain one keeps it.
    let dir_path = table
        .install_with_open_flags(
            KernelHandle::RemoteVfs(remote(RemoteVfsHandleKind::Directory)),
            linux_abi::O_PATH | linux_abi::O_DIRECTORY,
        )
        .unwrap();
    let dir_plain = table
        .install_with_open_flags(
            KernelHandle::RemoteVfs(remote(RemoteVfsHandleKind::Directory)),
            linux_abi::O_DIRECTORY,
        )
        .unwrap();
    let HandleRights::File(r) = table.get_entry(dir_path).unwrap().rights() else { panic!() };
    assert!(!r.contains(FileHandleRights::READ));
    let HandleRights::File(r) = table.get_entry(dir_plain).unwrap().rights() else { panic!() };
    assert!(r.contains(FileHandleRights::READ));
}

#[test]
fn o_path_remote_device_has_no_io_authority() {
    let remote = crate::user::handles::RemoteVfsHandle::new(
        7, crate::user::handles::RemoteVfsHandleKind::Device, "/dev/null".into(), 0, 0,
    ).unwrap();
    let mut table = HandleTable::new();
    let fd = table.install_with_open_flags(KernelHandle::RemoteVfs(remote), linux_abi::O_PATH).unwrap();
    let rights = table.get_entry(fd).unwrap().rights();
    assert!(!rights.allows_read());
    assert!(!rights.allows_write());
    assert!(rights.allows_transfer());
}

#[test]
fn remote_vfs_cursor_shared_across_dup_and_transfer_but_not_fresh_open() {
    use crate::user::handles::{RemoteVfsHandle, RemoteVfsHandleKind};
    let primary = RemoteVfsHandle::new_with_epoch(
        10,
        RemoteVfsHandleKind::File,
        "/tmp/data.bin".into(),
        4096,
        0,
        7,
    )
    .unwrap();
    let independent = RemoteVfsHandle::new_with_epoch(
        11,
        RemoteVfsHandleKind::File,
        "/tmp/data.bin".into(),
        4096,
        0,
        7,
    )
    .unwrap();

    let mut table = HandleTable::new();
    let fd1 = table
        .install_with_open_flags(KernelHandle::RemoteVfs(primary.clone()), linux_abi::O_RDWR)
        .unwrap();
    let fd2 = table.duplicate_min(fd1, 0, false).unwrap();

    // Clone / dup shares the open-description cursor and dirty state.
    assert!(!primary.is_dirty(7));
    assert_eq!(primary.advance_cursor(128), 128);
    let KernelHandle::RemoteVfs(dup_handle) = table.get_entry(fd2).unwrap().handle() else {
        panic!("expected RemoteVfs");
    };
    assert_eq!(dup_handle.cursor(), 128);
    assert!(dup_handle.is_dirty(7));
    assert_eq!(independent.cursor(), 0);

    // Transfer clone preserves shared open-description state while settle clears dirtiness.
    let transferred = dup_handle.clone();
    assert!(alloc::sync::Arc::ptr_eq(
        primary.description(),
        transferred.description()
    ));
    transferred.mark_settled(128, 7);
    assert!(!primary.is_dirty(7));
    // Service restart bumps endpoint epoch and marks the handle dirty for lazy resync.
    assert!(primary.is_dirty(8));

    transferred.set_synced_cursor(512, 8);
    assert_eq!(primary.cursor(), 512);
    assert_eq!(primary.durable_cursor(), 512);
    assert!(!primary.is_dirty(8));
    assert_eq!(independent.cursor(), 0);
}

#[test]
fn free_hint_and_occupied_count_stay_consistent_across_ops() {
    let mut table = HandleTable::new();
    let assert_invariants = |table: &HandleTable| {
        let actual_occupied = table.standard.iter().filter(|e| e.is_some()).count()
            + table.entries.iter().filter(|e| e.is_some()).count();
        assert_eq!(table.occupied_count, actual_occupied);
        for fd in 0..table.lowest_free_hint {
            assert!(
                table.get_entry(fd).is_some() || table.is_reserved(fd),
                "fd {fd} below lowest_free_hint {} must not be free",
                table.lowest_free_hint
            );
        }
    };

    assert_invariants(&table);
    let fd3 = table.install(KernelHandle::Job(crate::multitask::ROOT_JOB)).unwrap();
    let fd4 = table.install_with_open_flags(
        KernelHandle::Job(crate::multitask::ROOT_JOB),
        linux_abi::O_CLOEXEC,
    ).unwrap();
    assert_eq!((fd3, fd4), (3, 4));
    assert_invariants(&table);

    let (res_id, reserved) = table.reserve_slots(2).unwrap();
    assert_eq!(reserved, vec![5, 6]);
    assert_invariants(&table);

    assert!(table.close(1).is_some());
    assert_eq!(table.lowest_free_hint, 1);
    assert_invariants(&table);

    assert_eq!(table.duplicate_exact(0, 1, false), Some(1));
    assert_eq!(table.duplicate_exact(0, 7, false), Some(7));
    assert_invariants(&table);

    table.cancel_reservations(res_id, &reserved[..1]);
    assert!(table.lowest_free_hint <= 5);
    assert_invariants(&table);

    assert_eq!(table.install(KernelHandle::Job(crate::multitask::ROOT_JOB)), Some(5));
    assert_eq!(table.lowest_free_hint, 6);
    assert_invariants(&table);

    let _ = table.close_cloexec();
    assert_eq!(table.lowest_free_hint, 4);
    assert_invariants(&table);

    let cloned = table.clone();
    assert_invariants(&cloned);

    let _ = table.close_all();
    assert_eq!(table.occupied_count, 0);
    assert_eq!(table.lowest_free_hint, 0);
    assert_invariants(&table);
}

#[test]
fn console_final_release_report_identifies_only_the_closing_operation() {
    let mut table = HandleTable::new();
    let token_of = |table: &HandleTable, fd: u64| match table.get(fd).expect("console fd") {
        KernelHandle::Console(console) => console.token_id(),
        other => panic!("expected console on fd {fd}, got {other:?}"),
    };
    let stdin_token = token_of(&table, 0);
    let stdout_token = token_of(&table, 1);
    let stderr_token = token_of(&table, 2);

    let dup_stdin = table.duplicate_min(0, 0, false).unwrap();
    let closed_stdin = table.close_with_report(0).unwrap();
    assert_eq!(closed_stdin.final_console_token, None);

    let (replaced_fd, replaced) = table.duplicate_exact_with_report(1, dup_stdin, false).unwrap();
    assert_eq!(replaced_fd, dup_stdin);
    assert_eq!(
        replaced.unwrap().final_console_token,
        Some(stdin_token),
        "replacing the last stdin slot must report stdin's final release"
    );

    let _dup_stdout = table.duplicate_min(1, 0, false).unwrap();
    table.get_entry_mut(1).unwrap().set_fd_flags(FD_CLOEXEC);
    table.get_entry_mut(2).unwrap().set_fd_flags(FD_CLOEXEC);
    let cloexec_report = table.close_cloexec_with_report();
    assert_eq!(cloexec_report.closed.len(), 2);
    assert_eq!(
        cloexec_report.final_consoles,
        vec![stderr_token],
        "stdout stays live through its duplicate; only stderr closes finally"
    );

    let all_report = table.close_all_with_report();
    assert_eq!(all_report.final_consoles, vec![stdout_token]);
}
