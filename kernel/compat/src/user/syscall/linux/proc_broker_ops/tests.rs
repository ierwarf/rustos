use super::*;

#[test]
fn direct_supervisor_activation_is_self_bound() {
    assert!(activation_requester_allowed(false, Some(7), 7));
    assert!(!activation_requester_allowed(false, Some(7), 8));
    assert!(!activation_requester_allowed(false, None, 7));
    assert!(activation_requester_allowed(true, None, 8));
}

#[test]
fn broker_authority_identity_exhaustion_never_wraps() {
    let counter = AtomicU64::new(u64::MAX);
    assert_eq!(allocate_nonwrapping_broker_identity(&counter), None);
    assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
}

#[test]
fn file_mapping_len_must_fit_inside_memory_mapping() {
    assert_eq!(validate_file_mapping_len(4096, 4096), Ok(()));
    assert_eq!(validate_file_mapping_len(4096, 0), Ok(()));
    assert_eq!(validate_file_mapping_len(4096, 4097), Err(LINUX_EINVAL));
}

#[test]
fn immutable_file_sharing_never_exposes_partial_or_out_of_file_bytes() {
    assert_eq!(
        immutable_file_prefix(0x1000, 0x2345, PROC_BROKER_MAP_READ, 0x4000),
        Ok(0x2000)
    );
    assert_eq!(
        immutable_file_prefix(0x1001, 0x2000, PROC_BROKER_MAP_READ, 0x4000),
        Ok(0)
    );
    assert_eq!(
        immutable_file_prefix(0, 0xfff, PROC_BROKER_MAP_EXEC, 0xfff),
        Ok(0)
    );
    assert_eq!(
        immutable_file_prefix(0, 0x2000, PROC_BROKER_MAP_WRITE, 0x2000),
        Ok(0)
    );
    assert_eq!(
        immutable_file_prefix(0, 0x2001, PROC_BROKER_MAP_READ, 0x2000),
        Err(LINUX_EIO)
    );
    assert_eq!(
        immutable_file_prefix(u64::MAX - 4095, 4096, 0, u64::MAX),
        Err(LINUX_EIO)
    );
}

#[test]
fn truncated_file_mapping_never_commits_zero_filled_tail() {
    assert_eq!(validate_complete_file_copy(4096, 4096), Ok(()));
    assert_eq!(validate_complete_file_copy(4096, 4095), Err(LINUX_EIO));
    assert_eq!(validate_complete_file_copy(1, 0), Err(LINUX_EIO));
}

#[test]
fn process_fork_admits_libc_child_tid_contract_and_rejects_shared_state() {
    let mut args = RustosProcForkBrokerArgs {
        clone_flags: linux_abi::SIGCHLD
            | linux_abi::CLONE_CHILD_SETTID
            | linux_abi::CLONE_CHILD_CLEARTID,
        ctid_ptr: PROC_BROKER_USER_SPACE_BASE,
        ..RustosProcForkBrokerArgs::default()
    };
    assert!(valid_process_fork_plan_locally(&args));

    args.clone_flags |= linux_abi::CLONE_VM;
    assert!(!valid_process_fork_plan_locally(&args));
    args.clone_flags &= !linux_abi::CLONE_VM;
    args.ctid_ptr = PROC_BROKER_USER_SPACE_END_EXCLUSIVE;
    assert!(!valid_process_fork_plan_locally(&args));
}

#[test]
fn process_fork_rejects_non_canonical_child_registers() {
    let mut args = RustosProcForkBrokerArgs {
        clone_flags: linux_abi::SIGCHLD,
        ..RustosProcForkBrokerArgs::default()
    };
    assert!(valid_process_fork_plan_locally(&args));
    args.registers.rsp = 0x8000_0000_0000_0000;
    assert!(!valid_process_fork_plan_locally(&args));
    args.stack_ptr = PROC_BROKER_USER_SPACE_BASE;
    assert!(valid_process_fork_plan_locally(&args));
    args.registers.rip = 0x0001_0000_0000_0000;
    assert!(!valid_process_fork_plan_locally(&args));
}

#[test]
fn fork_broker_can_stage_but_only_the_matching_caller_can_activate() {
    let source = include_str!("fork.rs");
    let (preparation, publication) = source
        .split_once("pub(super) fn publish_and_activate_fork_child(")
        .unwrap();
    assert!(!preparation.contains("activate_suspended_user_task("));
    assert!(!preparation.contains("linux_thread_runnable_by_ids("));
    assert!(preparation.contains("if !fork_call::claim(&args)"));
    assert!(preparation.contains("!fork_call::stage(&args, child_pid)"));
    let vfork = preparation.split_once("fn spawn_vfork_child(").unwrap().1
        .split_once("fn acquire_cloned_service_handle_refs_from_table").unwrap().0;
    assert!(!vfork.contains("write_fork_tid("));
    let activate = publication.find("activate_suspended_user_task(").unwrap();
    for before in ["plan.ptid_ptr", "plan.ctid_ptr", "begin_vfork_wait(", "record_process_fork("] {
        assert!(publication.find(before).unwrap() < activate);
    }
    let call = include_str!("fork_call.rs");
    let accept = call.split_once("fn accept(").unwrap().1.split_once("impl Drop").unwrap().0;
    let publish = accept.find("fork::publish_and_activate_fork_child(").unwrap();
    for before in ["self.take()", "child.process_id() != pid", "current_user_ipc_identity()", "live_user_process_identity_by_pid(pid)"] {
        assert!(accept.find(before).unwrap() < publish);
    }
    let caller = include_str!("../service_ops/ipc_helpers/loader_exec.rs");
    let fork = caller.split_once("pub fn syscalld_fork(").unwrap().1.split_once("fn wait_for_vfork_completion").unwrap().0;
    assert!(fork.find("ForkCall::begin(").unwrap() < fork.find("call_syscalld_fork(&request)").unwrap());
    assert!(fork.find("Ok(response) if response.status == 0").unwrap() < fork.find("call.accept(").unwrap());
}

#[test]
fn process_fork_commits_child_tid_before_runnable_publication() {
    let source = include_str!("fork.rs");
    let broker = source
        .split("pub(super) fn syscall_linux_rustos_proc_fork_broker")
        .nth(1)
        .expect("fork broker");
    // The reservation is taken by the broker before either spawn flavour runs
    // (immediately for nonblocking inline fork, or after reclaim otherwise).
    let dispatch = broker
        .find("spawn_cow_fork_child(&args")
        .expect("COW fork dispatch");
    assert!(
        broker
            .find("try_reserve_spawn_immediate(args.source_pid)")
            .expect("pre-clone nonblocking lifecycle reservation")
            < dispatch
    );
    assert!(
        broker
            .find("match reserve_spawn_after_reclaim(args.source_pid)")
            .expect("pre-clone lifecycle reservation")
            < dispatch
    );
    let fork = broker
        .split("fn spawn_cow_fork_child")
        .nth(1)
        .expect("COW fork child");
    let logical_validate = fork
        .find("writable_committed_regions_cover")
        .expect("child TID VMA write prevalidation");
    let present_validate = fork
        .find("validate_user_read_buffer")
        .expect("child TID resident-page prevalidation");
    let eager_private = fork
        .find("eager_private_ranges.push")
        .expect("child TID eager-private span");
    let clone = fork
        .find("clone_user_space")
        .expect("child address-space clone");
    let suspended = fork
        .find("spawn_user_process_state_suspended_with_parent")
        .expect("suspended child publication");
    let published_reservation = fork
        .find("        spawn_reservation,\n")
        .expect("exact reserved lifecycle token publication");
    let write = fork.find("copy_into_user").expect("child TID commit");
    let activate = fork
        .find("activate_suspended_user_task")
        .expect("runnable child activation");
    assert!(logical_validate < present_validate);
    assert!(present_validate < eager_private);
    assert!(eager_private < clone);
    assert!(clone < suspended);
    assert!(suspended < published_reservation);
    assert!(suspended < write);
    assert!(write < activate);
}

#[test]
fn process_fork_inherits_the_parent_reservation_before_the_child_is_runnable() {
    let source = include_str!("fork.rs");
    let fork = source
        .split("fn spawn_cow_fork_child")
        .nth(1)
        .expect("COW fork child");
    let snapshot = fork
        .find("with_fork_parent_state")
        .expect("atomic parent VMA and page-table snapshot");
    let clone = fork
        .find("clone_user_space_cow")
        .expect("child COW address-space clone");
    let suspended = fork
        .find("spawn_user_process_state_suspended_with_parent_reservation")
        .expect("suspended child publication");
    let inherit = fork
        .find("inherit_pager_vmas")
        .expect("child reservation publication");
    let activate = fork
        .find("activate_suspended_user_task")
        .expect("runnable child activation");
    // The snapshot takes the publication writer lock, and the range edits that
    // lock guards take the process state lock inside it. Reading before the
    // clone is what keeps that order one-directional.
    assert!(snapshot < clone);
    // The child is addressed by pid, so its reservation cannot be published
    // before the child exists, and must be complete before anything runs on
    // it: a runnable child missing a range its parent held faults into no VMA.
    assert!(suspended < inherit);
    assert!(inherit < activate);
}

#[test]
fn loader_spawn_reserves_exact_identity_before_address_space_construction() {
    let source = include_str!("../proc_broker_ops.rs");
    let spawn = source
        .split("pub(super) fn syscall_linux_rustos_proc_commit_broker")
        .nth(1)
        .and_then(|rest| {
            rest.split("pub(super) fn syscall_linux_rustos_proc_activate_broker")
                .next()
        })
        .expect("loader spawn commit");
    let reserve = spawn
        .find("reserve_process_spawn_transaction")
        .expect("exact lifecycle reservation");
    let map = spawn
        .find("address_space_from_mappings")
        .expect("address-space construction");
    let bind = spawn
        .find("bind_prepared_spawn(prepared, spawn_transaction)")
        .expect("reserved token bound to prepared image");
    let publish = spawn
        .find("spawn_prepared_process_suspended_with_scheduling_context")
        .expect("scheduler publication");
    assert!(reserve < map && map < bind && bind < publish);
}

#[test]
fn exec_prepare_authority_is_exact_and_cannot_be_reused_as_spawn() {
    assert!(exec_prepare_ticket_matches(Some(41), 41));
    assert!(!exec_prepare_ticket_matches(None, 41));
    assert!(!exec_prepare_ticket_matches(Some(42), 41));
    assert!(!exec_prepare_ticket_matches(Some(41), 0));

    let source = include_str!("../proc_broker_ops.rs");
    let spawn_commit = source
        .split("pub(super) fn syscall_linux_rustos_proc_commit_broker")
        .nth(1)
        .and_then(|rest| {
            rest.split("pub(super) fn syscall_linux_rustos_proc_activate_broker")
                .next()
        })
        .expect("spawn commit broker");
    assert!(spawn_commit.contains("Some(s) if s.exec_ticket.is_some()"));
}

#[test]
fn executable_file_backing_requires_a_terminally_sealed_snapshot() {
    let snapshot = MemfdHandle::new(String::from("loader-test"), true, None);
    assert!(!executable_snapshot_is_immutable(&snapshot));
    snapshot
        .add_seals(
            (linux_abi::F_SEAL_WRITE | linux_abi::F_SEAL_GROW | linux_abi::F_SEAL_SHRINK) as u32,
        )
        .expect("partial seals");
    assert!(!executable_snapshot_is_immutable(&snapshot));
    snapshot
        .add_seals(linux_abi::F_SEAL_SEAL as u32)
        .expect("terminal seal");
    assert!(executable_snapshot_is_immutable(&snapshot));
}

#[test]
fn exited_prepare_owner_cannot_republish_after_cleanup() {
    assert_eq!(proc_prepare_publication_status(true, 0), Err(LINUX_ESRCH));
    assert_eq!(
        proc_prepare_publication_status(false, MAX_PROC_PREPARES),
        Err(LINUX_EAGAIN)
    );
    assert_eq!(
        proc_prepare_publication_status(false, MAX_PROC_PREPARES - 1),
        Ok(())
    );
}

#[test]
fn scheduling_context_grant_is_rootd_epoch_bound_and_terminally_consumed() {
    let source = include_str!("scheduling_context_grants.rs");
    assert!(source.contains("struct SchedulingContextGrant"));
    assert!(source.contains("rootd: multitask::ProcessIdentity"));
    assert!(source.contains("requester: multitask::ProcessIdentity"));
    assert!(source.contains("rootd_epoch: u64"));
    assert!(source.contains("grant.exec_path != exec_path"));
    assert!(source.contains("grant.policy != authority.policy"));
    assert!(source.contains(".remove(&authority.token)"));
    assert!(source.contains("consume_direct_bootstrap"));
    assert!(source.contains("if matched.next().is_some()"));
    assert!(source.contains("let grant = grants.remove(&token)"));
}

#[test]
fn deferred_activation_authority_is_exact_one_shot_and_nontransferable() {
    let source = include_str!("../proc_broker_ops.rs");
    assert!(source.contains("struct DeferredActivationAuthority"));
    assert!(source.contains("owner: multitask::ProcessIdentity"));
    assert!(source.contains("target: multitask::ProcessIdentity"));
    assert!(source.contains("deferred_spawn_authority_matches"));
    assert!(source.contains("deferred_activation_identities_match"));
    let legacy_pid_only = ["type DeferredActivationRegistry = FnvIndexMap<u64", ", u64"].concat();
    assert!(!source.contains(legacy_pid_only.as_str()));
}

#[test]
fn single_activation_resolves_claimed_requester_identity_not_loaderd_context() {
    const LOADERD_PID: u64 = 7;
    const REQUESTER_PID: u64 = 11;
    const TARGET_PID: u64 = 13;
    let mut looked_up = [0_u64; 2];
    let mut lookup_count = 0_usize;
    let identities = resolve_deferred_activation_identities(REQUESTER_PID, TARGET_PID, |pid| {
        assert_ne!(
            pid, LOADERD_PID,
            "loaderd context is not requester authority"
        );
        looked_up[lookup_count] = pid;
        lookup_count += 1;
        match pid {
            REQUESTER_PID => Some((REQUESTER_PID, 3_u32, 5_u32)),
            TARGET_PID => Some((TARGET_PID, 7_u32, 11_u32)),
            _ => None,
        }
    })
    .expect("live requester and target identities");
    assert_eq!(looked_up, [REQUESTER_PID, TARGET_PID]);
    assert_eq!(identities.0, (REQUESTER_PID, 3, 5));
    assert_eq!(identities.1, (TARGET_PID, 7, 11));
    let mut target_lookup_attempted = false;
    assert_eq!(
        resolve_deferred_activation_identities(REQUESTER_PID, TARGET_PID, |pid| {
            if pid == TARGET_PID {
                target_lookup_attempted = true;
                Some(TARGET_PID)
            } else {
                None
            }
        }),
        Err(LINUX_ESRCH),
        "no live requester must fail closed before target authority is considered"
    );
    assert!(!target_lookup_attempted);

    let source = include_str!("../proc_broker_ops.rs");
    let activation = source
        .split("pub(super) fn syscall_linux_rustos_proc_activate_broker")
        .nth(1)
        .and_then(|rest| {
            rest.split("pub(super) fn syscall_linux_rustos_proc_validate_deferred_spawn_broker")
                .next()
        })
        .expect("single activate broker");
    let loader_gate = activation
        .find("let loader = current_process_can_load()")
        .expect("loaderd capability gate");
    let service_gate = activation
        .find("if !activation_requester_allowed(loader, supervisor, args.requester_pid)")
        .expect("direct supervisor must match its own requester");
    assert!(loader_gate < service_gate);
    assert!(activation[..service_gate].contains("ServiceCapability::RootSupervisor"));
    let requester_identity = activation
        .find("resolve_deferred_activation_identities(")
        .expect("claimed requester identity resolution");
    let authority_match = activation
        .find("deferred_spawn_authority_matches(&activations, target_pid, owner, target)")
        .expect("exact owner and target authority match");
    assert!(service_gate < requester_identity);
    assert!(requester_identity < authority_match);
    assert!(!activation.contains("current_user_process_identity"));
    let resolver_args = &activation[requester_identity..authority_match];
    let requester_arg = resolver_args
        .find("requester_pid")
        .expect("requester PID passed to resolver");
    let target_arg = resolver_args
        .find("target_pid")
        .expect("target PID passed to resolver");
    assert!(requester_arg < target_arg);

    let validation = source
        .split("pub(super) fn syscall_linux_rustos_proc_validate_deferred_spawn_broker")
        .nth(1)
        .and_then(|rest| {
            rest.split("pub(super) fn syscall_linux_rustos_proc_signal_queue_broker")
                .next()
        })
        .expect("deferred spawn validation broker");
    assert!(validation.contains("live_user_process_identity_by_pid(args.requester_pid)"));

    let batch = include_str!("../proc_broker_ops/activation_batch.rs");
    assert!(batch.contains("live_user_process_identity_by_pid(args.requester_pid)"));
}

#[test]
fn deferred_activation_identity_matcher_rejects_stale_generation() {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Identity {
        pid: u64,
        process_generation: u32,
        mm_generation: u32,
    }

    let owner = Identity {
        pid: 11,
        process_generation: 3,
        mm_generation: 5,
    };
    let target = Identity {
        pid: 13,
        process_generation: 7,
        mm_generation: 11,
    };
    assert!(deferred_activation_identities_match(
        &owner, &target, &owner, &target
    ));
    let stale_owner = Identity {
        process_generation: owner.process_generation + 1,
        ..owner
    };
    assert!(!deferred_activation_identities_match(
        &owner,
        &target,
        &stale_owner,
        &target,
    ));
}

#[test]
fn loader_commit_revalidates_live_requester_role_before_consuming_authority() {
    let source = include_str!("../proc_broker_ops.rs");
    let spawn_commit = source
        .split("pub(super) fn syscall_linux_rustos_proc_commit_broker")
        .nth(1)
        .and_then(|rest| {
            rest.split("pub(super) fn syscall_linux_rustos_proc_activate_broker")
                .next()
        })
        .expect("spawn commit broker");
    let spawn_role = spawn_commit
        .find("requester_owns_live_spawn_role(args.requester_pid)")
        .expect("live spawn role recheck");
    let prepare_consume = spawn_commit
        .find("let state = {")
        .expect("prepare authority consumption");
    assert!(spawn_role < prepare_consume);

    let exec_source = include_str!("exec_broker.rs");
    let exec_commit = exec_source
        .split("pub(in crate::user::syscall::linux) fn syscall_linux_rustos_proc_exec_target_broker")
        .nth(1)
        .and_then(|rest| rest.split("fn exec_transition_from_prepared").next())
        .expect("exec target broker");
    let self_exec_guard = exec_commit
        .find("args.requester_pid != args.target_pid")
        .expect("self-exec requester equals target check");
    let ticket_consume = exec_commit
        .find("let mut tickets = EXEC_TICKETS.lock()")
        .expect("exec ticket consumption");
    assert!(self_exec_guard < ticket_consume);
}

#[test]
fn linux_runtime_addresses_must_stay_inside_the_user_window() {
    let base = PROC_BROKER_USER_SPACE_BASE;
    assert!(user_span_in_window(base, 1));
    assert!(!user_span_in_window(0xffff_8000_0000_0000, 1));
    assert!(!user_span_in_window(PROC_BROKER_USER_SPACE_END_EXCLUSIVE, 1));
    assert!(!user_span_in_window(u64::MAX, 2));

    let mut args = RustosProcSetLinuxRuntimeBrokerArgs::default();
    assert!(linux_tls_fields_valid(&args), "no TLS means nothing to check");
    args.has_tls = 1;
    assert!(!linux_tls_fields_valid(&args), "zero addresses are outside the window");
    args.tls_mapping_base = base;
    args.tls_mapping_size = 4096;
    args.tls_template_addr = base;
    args.tls_template_size = 16;
    args.tls_block_base = base;
    args.tls_tcb_base = base + 64;
    assert!(linux_tls_fields_valid(&args));
    args.tls_template_size = 8192;
    assert!(!linux_tls_fields_valid(&args), "template larger than its mapping");
    args.tls_template_size = 16;
    args.tls_tcb_base = 0xffff_8000_0000_0000;
    assert!(!linux_tls_fields_valid(&args), "non-canonical tcb would panic VirtAddr::new");
}

#[test]
fn exec_mapping_quota_is_enomem_not_missing_process() {
    assert_eq!(exec_refusal_errno(multitask::ExecRefusal::MappingQuota), LINUX_ENOMEM);
    assert_eq!(exec_refusal_errno(multitask::ExecRefusal::Stage), LINUX_ESRCH);
}

#[test]
fn spawn_quota_errors_keep_linux_errno_distinct() {
    assert_eq!(process_spawn_error_to_linux_errno(multitask::SpawnTaskError::MemoryQuota), LINUX_ENOMEM);
    assert_eq!(process_spawn_error_to_linux_errno(multitask::SpawnTaskError::NoFreeTaskSlot), LINUX_EAGAIN);
    assert_eq!(process_load_error_to_linux_errno(crate::user::process::ProcessLoadError::Spawn(multitask::SpawnTaskError::MemoryQuota)), LINUX_ENOMEM);
}

#[test]
fn thread_spawn_memory_failures_are_enomem_and_limits_are_eagain() {
    use multitask::SpawnTaskError as E;
    for memory in [E::ThreadStackAllocation, E::JobThreadMemory] {
        assert_eq!(process_spawn_error_to_linux_errno(memory), LINUX_ENOMEM, "{memory:?}");
    }
    for limit in [E::ProcessLimit, E::JobThreadLimit, E::ProcessExiting, E::ProcessExecInProgress] {
        assert_eq!(process_spawn_error_to_linux_errno(limit), LINUX_EAGAIN, "{limit:?}");
        assert_eq!(
            process_load_error_to_linux_errno(crate::user::process::ProcessLoadError::Spawn(limit)),
            LINUX_EAGAIN,
            "{limit:?}"
        );
    }
}

#[test]
fn elf_spawn_without_defer_publishes_regions_before_activation() {
    assert!(spawn_starts_suspended(PROC_BROKER_FORMAT_ELF64, 0));
    assert!(spawn_starts_suspended(
        PROC_BROKER_FORMAT_ELF64,
        LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF as u64
    ));
    assert!(!spawn_starts_suspended(PROC_BROKER_FORMAT_PE64, 0));
    assert!(spawn_starts_suspended(
        PROC_BROKER_FORMAT_PE64,
        LOADER_SPAWN_FLAG_DEFER_START as u64
    ));
    let source = include_str!("../proc_broker_ops.rs");
    let commit = source
        .split("pub(super) fn syscall_linux_rustos_proc_commit_broker")
        .nth(1)
        .and_then(|rest| rest.split("fn spawn_publishes_before_running").next())
        .expect("commit broker");
    let spawn = commit.find("spawn_fn(prepared").expect("spawn");
    let publish = commit.find("publish_exec_image_regions").expect("publish");
    let activate = commit.find("activate_published_spawn(").expect("activate");
    assert!(spawn < publish && publish < activate);
}

#[test]
fn published_spawn_activation_tears_down_once_on_failure() {
    use core::cell::RefCell;
    let log = RefCell::new(Vec::new());
    let r = activate_published_spawn(
        7,
        true,
        |p| {
            log.borrow_mut().push(("activate", p));
            false
        },
        |p| log.borrow_mut().push(("hint", p)),
        |p| log.borrow_mut().push(("terminate", p)),
    );
    assert_eq!(r, Err(LINUX_ESRCH));
    assert_eq!(*log.borrow(), [("activate", 7), ("terminate", 7)]);
    log.borrow_mut().clear();
    let r = activate_published_spawn(
        8,
        true,
        |p| {
            log.borrow_mut().push(("activate", p));
            true
        },
        |p| log.borrow_mut().push(("hint", p)),
        |p| log.borrow_mut().push(("terminate", p)),
    );
    assert_eq!(r, Ok(()));
    assert_eq!(*log.borrow(), [("activate", 8), ("hint", 8)]);
}

#[test]
fn exec_publishes_the_committed_initial_stack_so_fork_shares_it_copy_on_write() {
    let top = PROC_BROKER_USER_SPACE_END_EXCLUSIVE;
    let ranges = exec_private_ranges(&[], top);
    // 256 reserved pages minus the permanent guard are committed at exec; an
    // unpublished range would be copied byte for byte into every fork child.
    assert_eq!(
        ranges,
        [(top - 255 * PAGE_SIZE, top, linux_abi::PROT_READ | linux_abi::PROT_WRITE)]
    );
    assert!(exec_private_ranges(&[], top + PAGE_SIZE).is_empty());
    assert!(exec_private_ranges(&[], top - 1).is_empty());
    let (start, end) = crate::user::process::initial_stack_commit_range(top);
    assert_eq!((end - start) / PAGE_SIZE, 255);
}
