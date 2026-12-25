//! Unit tests for `syscalld::linux_policy`.
use super::*;
use rustos_user_abi::syscall::{
    LinuxSyscallOffloadFastRequest, SYSCALL_OFFLOAD_ABI_VERSION, SYSCALL_OFFLOAD_OP_LINUX_GETUID,
};

fn find_free_region(state: &MmPolicyState, requested: u64, len: u64) -> Result<u64, i32> {
    let (lower_bound, hint) = free_region_bounds(state, requested)?;
    next_fit_with_wrap(
        &state.vmas,
        lower_bound,
        state.user_range_end,
        hint,
        len,
        PAGE_SIZE,
    )
    .ok_or(errno::ENOMEM)
}

use alloc::vec;
use alloc::vec::Vec;

fn reserved_segments(state: &MmPolicyState, start: u64, end: u64) -> Vec<(u64, u64)> {
    state
        .vmas
        .overlapping(start, end)
        .filter(|vma| vma.kind == MmVmaKind::Reserved)
        .map(|vma| (vma.start.max(start), vma.end.min(end)))
        .collect()
}

fn nonreserved_segments(state: &MmPolicyState, start: u64, end: u64) -> Vec<(u64, u64)> {
    state
        .vmas
        .overlapping(start, end)
        .filter(|vma| vma.kind != MmVmaKind::Reserved)
        .map(|vma| (vma.start.max(start), vma.end.min(end)))
        .collect()
}

use super::*;

fn vma_map(vmas: Vec<MmVma>) -> VmaMap<MmVma> {
    let mut map = VmaMap::new();
    for vma in vmas {
        map.insert_replacing(vma);
    }
    map
}

fn commit_status(status: i32) -> LinuxSyscallOffloadResponse {
    LinuxSyscallOffloadResponse { status, ..LinuxSyscallOffloadResponse::default() }
}

#[test]
fn file_map_commits_without_waiting_after_a_successful_prepare() {
    let mut modes = alloc::vec::Vec::new();
    let done = drive_file_map(1_000, || 10, || Ok(FileMapPreparation::Prepared), |no_wait| {
        modes.push(no_wait);
        commit_status(0)
    })
    .unwrap();
    assert_eq!((done.status, modes.as_slice()), (0, &[true][..]));
}

#[test]
fn file_map_without_a_prepared_range_commits_with_the_waiting_path_once() {
    let mut modes = alloc::vec::Vec::new();
    let done = drive_file_map(1_000, || 10, || Ok(FileMapPreparation::NotPrepared), |no_wait| {
        modes.push(no_wait);
        commit_status(0)
    })
    .unwrap();
    assert_eq!((done.status, modes.as_slice()), (0, &[false][..]));
}

#[test]
fn a_range_evicted_after_prepare_is_re_prepared_a_bounded_number_of_times() {
    let mut prepares = 0;
    let mut modes = alloc::vec::Vec::new();
    let done = drive_file_map(
        1_000,
        || 10,
        || {
            prepares += 1;
            Ok(FileMapPreparation::Prepared)
        },
        |no_wait| {
            modes.push(no_wait);
            // The no-wait commit keeps finding the range evicted; the
            // waiting commit finally serves it.
            if no_wait { commit_status(MM_BROKER_STATUS_NOT_RESIDENT) } else { commit_status(0) }
        },
    )
    .unwrap();
    assert_eq!(done.status, 0);
    // One initial prepare plus a bounded re-prepare, then the waiting path.
    assert_eq!(prepares, FILE_MAP_REPREPARE_LIMIT);
    assert_eq!(modes.last(), Some(&false));
    assert!(modes.len() <= FILE_MAP_REPREPARE_LIMIT + 1);
}

#[test]
fn a_spent_caller_budget_stops_the_file_map_before_the_next_attempt() {
    let mut clock = [10_u64, 10, 1_000].into_iter();
    let mut commits = 0;
    let outcome = drive_file_map(
        1_000,
        || clock.next().unwrap(),
        || Ok(FileMapPreparation::Prepared),
        |_| {
            commits += 1;
            commit_status(MM_BROKER_STATUS_NOT_RESIDENT)
        },
    );
    assert_eq!(outcome.err(), Some(errno::ETIMEDOUT));
    assert_eq!(commits, 1, "no further commit starts after the deadline");
}

#[test]
fn file_map_prepare_failure_never_commits_or_retries() {
    let mut commits = 0;
    let result = drive_file_map(1_000, || 10, || Err(errno::ETIMEDOUT), |_| {
        commits += 1;
        commit_status(0)
    });
    assert_eq!(result.err(), Some(errno::ETIMEDOUT));
    assert_eq!(commits, 0);
}

#[test]
fn failed_reprepare_after_eviction_does_not_fall_back_to_waiting_commit() {
    let mut prepares = 0;
    let mut commits = 0;
    let result = drive_file_map(1_000, || 10, || {
        prepares += 1;
        if prepares == 1 { Ok(FileMapPreparation::Prepared) } else { Err(errno::ETIMEDOUT) }
    }, |no_wait| {
        assert!(no_wait);
        commits += 1;
        commit_status(MM_BROKER_STATUS_NOT_RESIDENT)
    });
    assert_eq!(result.err(), Some(errno::ETIMEDOUT));
    assert_eq!((prepares, commits), (2, 1));
}

#[test]
fn expiration_during_prepare_prevents_commit() {
    let mut clock = [10, 1_000].into_iter();
    let result = drive_file_map(1_000, || clock.next().unwrap(),
        || Ok(FileMapPreparation::Prepared), |_| panic!("must not commit"));
    assert_eq!(result.err(), Some(errno::ETIMEDOUT));
}

#[test]
fn expired_file_map_never_starts_prepare() {
    let mut prepares = 0;
    let result = drive_file_map(1_000, || 1_000, || {
        prepares += 1;
        Ok(FileMapPreparation::Prepared)
    }, |_| panic!("must not commit"));
    assert_eq!(result.err(), Some(errno::ETIMEDOUT));
    assert_eq!(prepares, 0);
}

#[test]
fn a_commit_refusal_other_than_not_resident_is_final() {
    let mut commits = 0;
    let done = drive_file_map(1_000, || 10, || Ok(FileMapPreparation::Prepared), |_| {
        commits += 1;
        commit_status(NOT_ACCEPTED)
    })
    .unwrap();
    assert_eq!((done.status, commits), (NOT_ACCEPTED, 1));
}

fn seed_mm_state(pid: u64, state: MmPolicyState) {
    MM_POLICY.lock().seed(pid, state);
}

fn spans(state: &MmPolicyState) -> Vec<(u64, u64)> {
    state.vmas.iter().map(|vma| (vma.start, vma.end)).collect()
}

#[test]
fn exec_discards_cached_high_guard_before_fixed_and_nonfixed_mmap() {
    let pid = u64::MAX - 17;
    let old_guard = LINUX_USER_SPACE_END - 128 * 1024 * 1024;
    let new_guard = LINUX_USER_SPACE_END - 256 * 1024 * 1024;
    let layout = |ceiling| RustosMmLayoutBrokerResult {
        brk_start: LINUX_USER_SPACE_BASE + 4096,
        brk_current: LINUX_USER_SPACE_BASE + 4096,
        brk_mapped_end: LINUX_USER_SPACE_BASE + 4096,
        mmap_next: LINUX_USER_SPACE_BASE + 0x20_0000,
        user_range_start: LINUX_USER_SPACE_BASE,
        user_range_end: ceiling,
    };
    seed_mm_state(pid, mm_state_from_layout(layout(old_guard)));
    assert!(mmap_range_below_ceiling(
        MM_POLICY.lock().resident_ref(pid).unwrap(),
        new_guard,
        PAGE_SIZE
    ));
    handle_process_exec_pid(pid);
    assert!(!MM_POLICY.lock().contains(pid));
    // The next request rebuilds from the replacement MM's broker layout.
    let fresh = mm_state_from_layout(layout(new_guard));
    assert!(!mmap_range_below_ceiling(&fresh, new_guard, PAGE_SIZE));
    let selected = find_free_region(&fresh, new_guard, PAGE_SIZE).unwrap();
    assert!(selected < new_guard);
    assert!(mmap_range_below_ceiling(&fresh, selected, PAGE_SIZE));
    // Behavioral test of the shared lifecycle dispatcher (replaces brittle
    // `include_str!("main.rs")` substring anchor).
    seed_mm_state(pid, mm_state_from_layout(layout(old_guard)));
    crate::dispatch_lifecycle_event(&rustos_user_abi::syscall::LifecycleEventWire {
        event: rustos_user_abi::syscall::LIFECYCLE_EVENT_EXEC,
        pid,
        ..rustos_user_abi::syscall::LifecycleEventWire::default()
    });
    assert!(!MM_POLICY.lock().contains(pid));
}

#[test]
fn mm_policy_splits_and_removes_vmas() {
    let mut state = MmPolicyState {
        brk_start: 0,
        brk_current: 0,
        brk_mapped_end: 0,
        mmap_next: 0x4000,
        user_range_start: 0x1000,
        user_range_end: 0x20_0000,
        vmas: vma_map(vec![MmVma {
            start: 0x4000,
            end: 0x9000,
            prot: PROT_READ | PROT_WRITE,
            mmap_flags: MAP_PRIVATE,
            kind: MmVmaKind::Anonymous,
        }]),
    };

    remove_vma_range(&mut state, 0x5000, 0x7000);
    assert_eq!(spans(&state), vec![(0x4000, 0x5000), (0x7000, 0x9000)]);
    assert!(!range_is_covered(&state, 0x4000, 0x9000));
}

#[test]
fn mm_policy_reserved_mprotect_populates_state() {
    let mut state = MmPolicyState {
        brk_start: 0,
        brk_current: 0,
        brk_mapped_end: 0,
        mmap_next: 0x4000,
        user_range_start: 0x1000,
        user_range_end: 0x20_0000,
        vmas: vma_map(vec![MmVma {
            start: 0x4000,
            end: 0x8000,
            prot: 0,
            mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
            kind: MmVmaKind::Reserved,
        }]),
    };

    assert_eq!(
        reserved_segments(&state, 0x5000, 0x7000),
        vec![(0x5000, 0x7000)]
    );
    set_vma_prot(&mut state, 0x5000, 0x7000, PROT_READ);
    assert_eq!(state.vmas.len(), 3);
    let mid = state.vmas.iter().nth(1).unwrap();
    assert_eq!(mid.kind, MmVmaKind::Anonymous);
    assert_eq!(mid.prot, PROT_READ);
}

#[test]
fn mm_policy_protect_none_targets_only_populated_vmas() {
    let state = MmPolicyState {
        brk_start: 0,
        brk_current: 0,
        brk_mapped_end: 0,
        mmap_next: 0x4000,
        user_range_start: 0x1000,
        user_range_end: 0x20_0000,
        vmas: vma_map(vec![
            MmVma {
                start: 0x4000,
                end: 0x6000,
                prot: PROT_READ,
                mmap_flags: MAP_PRIVATE,
                kind: MmVmaKind::Anonymous,
            },
            MmVma {
                start: 0x6000,
                end: 0x8000,
                prot: 0,
                mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
                kind: MmVmaKind::Reserved,
            },
        ]),
    };

    assert_eq!(
        nonreserved_segments(&state, 0x4000, 0x8000),
        vec![(0x4000, 0x6000)]
    );
}

#[test]
fn lease_returns_state_on_every_exit_including_a_completed_fixed_hole() {
    let pid = u64::MAX - 23;
    let mut seed = mm_state_from_layout(RustosMmLayoutBrokerResult {
        brk_start: 0,
        brk_current: 0,
        brk_mapped_end: 0,
        mmap_next: 0x4000,
        user_range_start: 0x1000,
        user_range_end: 0x20_0000,
    });
    insert_vma(
        &mut seed,
        MmVma {
            start: 0x4000,
            end: 0x6000,
            prot: PROT_READ,
            mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
            kind: MmVmaKind::Anonymous,
        },
    );
    seed_mm_state(pid, seed);
    {
        let mut lease = mm_state_for(MmTarget { pid, ticket: 1, deadline_ns: 0, map_flags: 0 }).unwrap();
        assert!(
            MM_POLICY.lock().is_borrowed(pid),
            "state moves while its index slot stays allocated"
        );
        assert!(matches!(
            mm_state_for(MmTarget { pid, ticket: 1, deadline_ns: 0, map_flags: 0 }),
            Err(NOT_ACCEPTED)
        ));
        // A fixed unmap completed, then the replacement map was refused.
        let result: Result<(), i32> =
            unmap_range_with(&mut lease, 0x4000, 0x6000, |_, _| Ok(()));
        assert_eq!(result, Ok(()));
    }
    let lease = mm_state_for(MmTarget { pid, ticket: 1, deadline_ns: 0, map_flags: 0 }).unwrap();
    assert!(lease.vmas.is_empty(), "the hole was persisted by the lease");
    drop(lease);
    handle_process_exit_pid(pid);
}

#[test]
fn brk_shrink_releases_pages_above_the_new_break_only_on_success() {
    let base = LINUX_USER_SPACE_BASE + 0x10_0000;
    let mut state = mm_state_from_layout(RustosMmLayoutBrokerResult {
        brk_start: base,
        brk_current: base + 0x4000,
        brk_mapped_end: base + 0x4000,
        mmap_next: base + 0x20_0000,
        user_range_start: LINUX_USER_SPACE_BASE,
        user_range_end: LINUX_USER_SPACE_END,
    });
    assert_eq!(spans(&state), [(base, base + 0x4000)]);
    let mut revoked = None;
    assert_eq!(
        shrink_brk_mapping(&mut state, base + 0x2000, |start, end| {
            revoked = Some((start, end));
            Err(errno::ENOMEM)
        }),
        Err(errno::ENOMEM)
    );
    assert_eq!(revoked, Some((base + 0x2000, base + 0x4000)));
    assert_eq!(state.brk_mapped_end, base + 0x4000, "a refusal keeps the mapping");
    assert_eq!(spans(&state), [(base, base + 0x4000)]);
    assert_eq!(shrink_brk_mapping(&mut state, base + 0x2000, |_, _| Ok(())), Ok(()));
    assert_eq!(state.brk_mapped_end, base + 0x2000);
    assert_eq!(spans(&state), [(base, base + 0x2000)]);
    // Growing or keeping the break never reaches the broker.
    assert_eq!(
        shrink_brk_mapping(&mut state, base + 0x2000, |_, _| Err(errno::EIO)),
        Ok(())
    );
}

#[test]
fn madvise_policy_validates_arguments_and_distinguishes_advices() {
    let mut resp = LinuxSyscallOffloadResponse::default();
    let req = |arg0, arg1, flags| LinuxSyscallOffloadRequest {
        arg0,
        arg1,
        flags,
        ..LinuxSyscallOffloadRequest::default()
    };

    // Unaligned start is EINVAL even when length is 0.
    handle_madvise(&req(0x1001, 0, MADV_NORMAL), &mut resp);
    assert_eq!(resp.status, errno::EINVAL);
    handle_madvise(&req(0x1001, PAGE_SIZE, MADV_NORMAL), &mut resp);
    assert_eq!(resp.status, errno::EINVAL);

    // Overflowing length or end is EINVAL.
    handle_madvise(&req(0x2000, u64::MAX, MADV_NORMAL), &mut resp);
    assert_eq!(resp.status, errno::EINVAL);
    handle_madvise(&req(u64::MAX - PAGE_SIZE + 1, PAGE_SIZE, MADV_NORMAL), &mut resp);
    assert_eq!(resp.status, errno::EINVAL);

    // Valid advisory hints succeed on valid user ranges and ENOMEM past ceiling.
    for advice in [
        MADV_NORMAL,
        MADV_RANDOM,
        MADV_SEQUENTIAL,
        MADV_WILLNEED,
        MADV_HUGEPAGE,
        MADV_NOHUGEPAGE,
        MADV_DONTDUMP,
        MADV_DODUMP,
        MADV_COLD,
        MADV_PAGEOUT,
    ] {
        handle_madvise(&req(LINUX_USER_SPACE_BASE, PAGE_SIZE, advice), &mut resp);
        assert_eq!(resp.status, 0);
        handle_madvise(&req(LINUX_USER_SPACE_END, PAGE_SIZE, advice), &mut resp);
        assert_eq!(resp.status, errno::ENOMEM);
        handle_madvise(&req(LINUX_USER_SPACE_END, 0, advice), &mut resp);
        assert_eq!(resp.status, 0);
    }

    // Kernel-handled advices must never silently succeed in syscalld.
    for advice in [
        MADV_DONTNEED,
        MADV_DONTNEED_LOCKED,
        MADV_FREE,
        MADV_POPULATE_READ,
        MADV_POPULATE_WRITE,
    ] {
        handle_madvise(&req(LINUX_USER_SPACE_BASE, PAGE_SIZE, advice), &mut resp);
        assert_eq!(resp.status, errno::ENOSYS);
    }

    // Unimplemented semantic advices and unknown values return EINVAL.
    for advice in [
        MADV_REMOVE,
        MADV_DONTFORK,
        MADV_DOFORK,
        MADV_MERGEABLE,
        MADV_UNMERGEABLE,
        MADV_WIPEONFORK,
        MADV_KEEPONFORK,
        999,
    ] {
        handle_madvise(&req(LINUX_USER_SPACE_BASE, PAGE_SIZE, advice), &mut resp);
        assert_eq!(resp.status, errno::EINVAL);
    }
}

#[test]
fn fork_clones_parent_vmas_including_prot_none_and_backing_metadata() {
    let parent_pid = u64::MAX - 51;
    let child_pid = u64::MAX - 52;
    handle_process_exit_pid(parent_pid);
    handle_process_exit_pid(child_pid);

    let mut parent_state = MmPolicyState {
        brk_start: 0x20_0000,
        brk_current: 0x20_2000,
        brk_mapped_end: 0x20_2000,
        mmap_next: 0x50_0000,
        user_range_start: LINUX_USER_SPACE_BASE,
        user_range_end: LINUX_USER_SPACE_END,
        vmas: VmaMap::new(),
    };
    upsert_heap_vma(&mut parent_state);
    insert_vma(
        &mut parent_state,
        MmVma {
            start: 0x30_0000,
            end: 0x30_4000,
            prot: 0,
            mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
            kind: MmVmaKind::Reserved,
        },
    );
    insert_vma(
        &mut parent_state,
        MmVma {
            start: 0x31_0000,
            end: 0x31_2000,
            prot: PROT_READ,
            mmap_flags: MAP_PRIVATE,
            kind: MmVmaKind::FilePrivate,
        },
    );
    insert_vma(
        &mut parent_state,
        MmVma {
            start: 0x32_0000,
            end: 0x32_3000,
            prot: PROT_READ | PROT_WRITE,
            mmap_flags: MAP_SHARED,
            kind: MmVmaKind::MemfdShared,
        },
    );
    seed_mm_state(parent_pid, parent_state);

    // Drive fork through the shared lifecycle dispatcher (replaces brittle
    // `include_str!("main.rs")` substring anchor).
    crate::dispatch_lifecycle_event(&rustos_user_abi::syscall::LifecycleEventWire {
        event: rustos_user_abi::syscall::LIFECYCLE_EVENT_FORK,
        pid: child_pid,
        parent_pid,
        ..rustos_user_abi::syscall::LifecycleEventWire::default()
    });

    // Parent mutates and exits; child retains its exact fork snapshot.
    {
        let mut db = MM_POLICY.lock();
        let parent = db.resident_mut(parent_pid).unwrap();
        remove_vma_range(parent, 0x30_0000, 0x30_4000);
    }
    handle_process_exit_pid(parent_pid);

    let child_vmas: Vec<MmVma> = MM_POLICY
        .lock()
        .resident_ref(child_pid)
        .expect("child should inherit parent MM policy on fork")
        .vmas
        .iter()
        .cloned()
        .collect();
    assert_eq!(child_vmas.len(), 4);
    assert_eq!(child_vmas[0].kind, MmVmaKind::Heap);
    assert_eq!(
        child_vmas[1],
        MmVma {
            start: 0x30_0000,
            end: 0x30_4000,
            prot: 0,
            mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
            kind: MmVmaKind::Reserved,
        }
    );
    assert_eq!(child_vmas[2].kind, MmVmaKind::FilePrivate);
    assert_eq!(child_vmas[3].kind, MmVmaKind::MemfdShared);

    handle_process_exit_pid(child_pid);
}

#[test]
fn mprotect_refuses_write_on_private_memfd_view_and_across_fork() {
    let parent_pid = u64::MAX - 53;
    let child_pid = u64::MAX - 54;
    handle_process_exit_pid(parent_pid);
    handle_process_exit_pid(child_pid);

    let mut parent_state = MmPolicyState {
        brk_start: 0x20_0000,
        brk_current: 0x20_2000,
        brk_mapped_end: 0x20_2000,
        mmap_next: 0x50_0000,
        user_range_start: LINUX_USER_SPACE_BASE,
        user_range_end: LINUX_USER_SPACE_END,
        vmas: VmaMap::new(),
    };
    insert_vma(
        &mut parent_state,
        MmVma {
            start: 0x34_0000,
            end: 0x34_4000,
            prot: PROT_READ,
            mmap_flags: MAP_PRIVATE,
            kind: MmVmaKind::MemfdShared,
        },
    );
    seed_mm_state(parent_pid, parent_state);
    // Drive fork through the shared lifecycle dispatcher (replaces brittle
    // `include_str!("main.rs")` substring anchor).
    crate::dispatch_lifecycle_event(&rustos_user_abi::syscall::LifecycleEventWire {
        event: rustos_user_abi::syscall::LIFECYCLE_EVENT_FORK,
        pid: child_pid,
        parent_pid,
        ..rustos_user_abi::syscall::LifecycleEventWire::default()
    });

    for pid in [parent_pid, child_pid] {
        let req = LinuxSyscallOffloadRequest {
            pid,
            arg0: 0x34_0000,
            arg1: PAGE_SIZE,
            mask: (PROT_READ | PROT_WRITE) as u32,
            ..LinuxSyscallOffloadRequest::default()
        };
        let mut resp = LinuxSyscallOffloadResponse::default();
        handle_mprotect(&req, &mut resp);
        assert_eq!(resp.status, errno::EACCES, "pid {pid}");
    }

    handle_process_exit_pid(parent_pid);
    handle_process_exit_pid(child_pid);
}

#[test]
fn hinted_mmap_respects_below_brk_hints_and_keeps_near_elf_window_open() {
    let base = LINUX_USER_SPACE_BASE;
    let elf_start = base + 4 * 1024 * 1024 * 1024;
    let brk = elf_start + 512 * 1024 * 1024;
    let state = mm_state_from_layout(RustosMmLayoutBrokerResult {
        brk_start: brk,
        brk_current: brk,
        brk_mapped_end: brk,
        mmap_next: brk + 16 * 1024 * 1024,
        user_range_start: base,
        user_range_end: LINUX_USER_SPACE_END,
    });
    assert!(state.mmap_next >= brk + MMAP_NEAR_ELF_RESERVE);

    // An out-of-range Linux 47-bit hint lands at mmap_next, not inside [brk, brk + 2 GiB).
    let oob_selected = find_free_region(&state, 0x2f00_0000_0000, 512 * 1024 * 1024).unwrap();
    assert!(oob_selected >= state.mmap_next);

    // An in-range hint below Chrome ELF succeeds below brk instead of clamping above it.
    let low_hint = elf_start - 1024 * 1024 * 1024;
    let low_selected = find_free_region(&state, low_hint, 512 * 1024 * 1024).unwrap();
    assert_eq!(low_selected, low_hint);

    // An in-range hint colliding with the ELF skips past the ELF into the free near-ELF window.
    let skipped = choose_free_region_with_conflicts(
        &state,
        elf_start + 0x1000,
        512 * 1024 * 1024,
        |candidate| {
            if candidate < brk && candidate + 512 * 1024 * 1024 > elf_start {
                Ok(Some((elf_start, brk)))
            } else {
                Ok(None)
            }
        },
    )
    .unwrap();
    assert_eq!(skipped, brk);
}

#[test]
fn handle_fast_id_request_uses_and_invalidates_last_creds_cache() {
    // Use a dedicated PID and retire only that entry; clearing the global
    // tables would erase other tests' in-flight credential or MM state.
    let req = LinuxSyscallOffloadFastRequest {
        version: SYSCALL_OFFLOAD_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_LINUX_GETUID,
        pid: 77_001,
        tid: 77_002,
        uid: 1000,
        gid: 1000,
        euid: 0,
        egid: 0,
        ..LinuxSyscallOffloadFastRequest::default()
    };
    let resp1 = handle_fast_id_request(&req, req.pid, req.tid);
    assert_eq!(resp1.status, 0);
    assert_eq!(u32::from_le_bytes(resp1.payload[..4].try_into().unwrap()), 1000);

    // Repeated lookup hits the MRU cache for the same pid.
    let resp_cached = handle_fast_id_request(&req, req.pid, req.tid);
    assert_eq!(resp_cached.status, 0);
    assert_eq!(u32::from_le_bytes(resp_cached.payload[..4].try_into().unwrap()), 1000);

    // Process exit must clear cached credentials too.
    handle_process_exit_pid(req.pid);
    let reused = LinuxSyscallOffloadFastRequest { uid: 2000, ..req };
    let resp3 = handle_fast_id_request(&reused, req.pid, req.tid);
    assert_eq!(u32::from_le_bytes(resp3.payload[..4].try_into().unwrap()), 2000);
    handle_process_exit_pid(req.pid);
}
