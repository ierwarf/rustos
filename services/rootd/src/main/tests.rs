    use super::*;
    use rustos_user_abi::syscall::{
        IPC_SERVICE_DEVMGRD, IPC_SERVICE_INPUTD, IPC_SERVICE_STORAGED, IPC_SERVICE_UISERVER,
    };

    #[test]
    fn only_main_pass_defers_full_provider_watch_without_delaying_other_opcodes() {
        let provider = CommercialMaxProtocolHeader {
            protocol: COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
            op: COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE,
            ..CommercialMaxProtocolHeader::default()
        };
        assert!(defer_request_watch(provider, false, true, false, false));
        assert!(!defer_request_watch(provider, false, false, false, false));
        assert!(!defer_request_watch(provider, false, true, false, true));
        assert!(!defer_request_watch(provider, true, true, true, false));
        assert!(!defer_request_watch(CommercialMaxProtocolHeader {
            protocol: COMMERCIAL_MAX_PROTOCOL_CAPABILITY, ..provider
        }, false, true, false, false));
        assert!(!defer_request_watch(CommercialMaxProtocolHeader {
            op: COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL, ..provider
        }, false, true, false, false));
    }

    #[test]
    fn refused_mutate_batch_reports_zero_committed_records() {
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH, 6), 0);
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH, 6), 0);
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE, 6), 0);
        assert_eq!(reply_preamble_value0(COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE, 6), 6);
    }

    #[test]
    fn restart_budget_replenishes_only_after_a_full_healthy_window() {
        const WINDOW_NS: u64 =
            rustos_user_abi::performance::SERVICE_HEALTHY_FORGIVENESS_MS * 1_000_000;
        let t0 = 5_000_000_000;
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        lease.state = ROOTD_LEASE_STATE_RUNNING;
        // A full budget is never timed.
        assert!(!replenish_healthy_budget(&mut lease, t0));
        assert_eq!(lease.healthy_since_ns, 0);

        // Spend two restarts; the observation starts at the first pass.
        lease.restart_budget = RESTART_BUDGET_MAX - 2;
        assert!(!replenish_healthy_budget(&mut lease, t0));
        assert_eq!(lease.healthy_since_ns, t0);
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS - 1));
        assert_eq!(lease.restart_budget, RESTART_BUDGET_MAX - 2);
        assert!(replenish_healthy_budget(&mut lease, t0 + WINDOW_NS));
        assert_eq!(lease.restart_budget, RESTART_BUDGET_MAX);
        assert_eq!(lease.healthy_since_ns, 0);

        // Leaving RUNNING restarts the window: no credit for time spent dead.
        lease.restart_budget = 1;
        assert!(!replenish_healthy_budget(&mut lease, t0));
        lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS / 2));
        assert_eq!(lease.healthy_since_ns, 0);
        lease.state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS));
        assert!(!replenish_healthy_budget(&mut lease, t0 + WINDOW_NS + WINDOW_NS - 1));
        assert_eq!(lease.restart_budget, 1);

        // A terminal lease is never revived, whatever its clock says.
        lease.state = ROOTD_LEASE_STATE_FAILED;
        lease.restart_budget = 0;
        assert!(!replenish_healthy_budget(&mut lease, t0 + 10 * WINDOW_NS));
        assert_eq!(lease.restart_budget, 0);
    }

    #[test]
    fn crash_loop_exhausts_but_a_long_lived_service_survives_many_crashes() {
        const WINDOW_NS: u64 =
            rustos_user_abi::performance::SERVICE_HEALTHY_FORGIVENESS_MS * 1_000_000;
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        let mut now = 1_000_000_000u64;
        // Ten crashes, each after a healthy window: never FAILED.
        for _ in 0..10 {
            lease.state = ROOTD_LEASE_STATE_RUNNING;
            replenish_healthy_budget(&mut lease, now);
            now += WINDOW_NS;
            replenish_healthy_budget(&mut lease, now);
            assert_eq!(lease.restart_budget, RESTART_BUDGET_MAX);
            // Restart consumes one budget unit as in restart_failed_leases.
            lease.restart_budget -= 1;
            lease.healthy_since_ns = 0;
            lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        }
        // A crash loop (short incarnations) exhausts the same lease.
        lease.restart_budget = RESTART_BUDGET_MAX;
        for _ in 0..RESTART_BUDGET_MAX {
            lease.state = ROOTD_LEASE_STATE_RUNNING;
            replenish_healthy_budget(&mut lease, now);
            now += WINDOW_NS / 4;
            replenish_healthy_budget(&mut lease, now);
            lease.restart_budget -= 1;
            lease.healthy_since_ns = 0;
        }
        assert_eq!(lease.restart_budget, 0);
    }

    #[test]
    fn restart_dependency_deferrals_preserve_budget_but_real_eagain_is_charged() {
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        lease.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        let budget = lease.restart_budget;
        for _ in 0..=RESTART_RETIRE_RETRY_MAX {
            account_restart_error(&mut lease, RestartError::DependenciesNotReady, |_| 42);
            assert_eq!(lease.restart_budget, budget);
            assert_eq!(lease.state, ROOTD_LEASE_STATE_RESTART_PENDING);
            assert_eq!(lease.restart_not_before_ns, 42);
        }
        for remaining in (0..budget).rev() {
            account_restart_error(&mut lease, RestartError::from(11), |_| 43);
            assert_eq!(lease.restart_budget, remaining);
            if remaining > 0 {
                assert_eq!(lease.state, ROOTD_LEASE_STATE_RESTART_PENDING);
                assert_eq!(lease.restart_not_before_ns, 43);
            } else {
                assert_eq!(lease.state, ROOTD_LEASE_STATE_FAILED);
                assert_eq!(lease.exit_status, -11);
            }
        }
    }

    #[test]
    fn initd_exit_fences_its_services_without_killing_them_and_replacement_adopts() {
        let old_initd = 41;
        let new_initd = 42;
        let mut leases = leases_with_live_initd(old_initd);
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = old_initd;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 74;
        post_init[1].reporter_pid = 73;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        let sender = |pid| IpcSenderIdentity { pid, tid: 1 };

        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        orphan_post_init_dependents(&mut post_init, old_initd, 1_000);
        // Nothing was terminated: both services are still RUNNING.
        assert_eq!(post_init[0].state, ROOTD_LEASE_STATE_RUNNING);
        assert_eq!(post_init[1].state, ROOTD_LEASE_STATE_RUNNING);
        assert_eq!(post_init[0].orphan_deadline_ns, 1_000 + ORPHAN_ADOPTION_GRACE_NS);
        // Only the direct dependent carries a deadline; the child hangs off it.
        assert_eq!(post_init[1].orphan_deadline_ns, 0);
        // Fenced: neither holds broker authority while the supervisor is dead.
        assert!(current_service_id_for_sender(&leases, &post_init, sender(73)).is_err());
        assert!(current_service_id_for_sender(&leases, &post_init, sender(74)).is_err());

        // A replacement initd is admitted and queries: the exact live lease is
        // rebound, authority is restored, the deadline is cleared.
        leases[INITD_LEASE_INDEX].pid = new_initd;
        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_RUNNING;
        let netd_like = post_init[0].service_id;
        assert!(adopt_orphaned_post_init_lease(&mut post_init, netd_like, new_initd));
        assert_eq!(post_init[0].reporter_pid, new_initd);
        assert_eq!(post_init[0].orphan_deadline_ns, 0);
        assert!(current_service_id_for_sender(&leases, &post_init, sender(73)).is_ok());
        assert!(current_service_id_for_sender(&leases, &post_init, sender(74)).is_ok());
        // Idempotent and not a rebind primitive for healthy leases.
        assert!(!adopt_orphaned_post_init_lease(&mut post_init, netd_like, 99));
    }

    #[test]
    fn unadopted_orphan_is_retired_with_its_closure_only_after_the_grace() {
        let old_initd = 41;
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = old_initd;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 74;
        post_init[1].reporter_pid = 73;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        orphan_post_init_dependents(&mut post_init, old_initd, 5);
        let deadline = post_init[0].orphan_deadline_ns;

        let mut terminated = std::vec::Vec::new();
        supervise_orphaned_post_init_with(
            &mut post_init, deadline - 1, |_| Ok(()), |pid| { terminated.push(pid); Ok(()) },
        );
        assert!(terminated.is_empty(), "inside the grace nothing is retired");
        assert_eq!(post_init[0].state, ROOTD_LEASE_STATE_RUNNING);

        supervise_orphaned_post_init_with(
            &mut post_init, deadline, |_| Ok(()), |pid| { terminated.push(pid); Ok(()) },
        );
        assert_eq!(terminated, [73, 74]);
        assert_eq!(post_init[0].state, rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY);
        assert_eq!(post_init[0].orphan_deadline_ns, 0);
        assert_eq!(post_init[1].state, rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY);
    }

    #[test]
    fn non_initd_reporter_exit_still_revokes_dependents_immediately() {
        // The orphan grace is initd-only: a dead runtimed cannot be re-adopted
        // by anyone, so uiserver must not outlive it.
        let src = include_str!("lifecycle.rs");
        let body = src
            .split("fn drain_lifecycle_events(")
            .nth(1)
            .unwrap()
            .split("fn adopt_running_bootstrap_services")
            .next()
            .unwrap();
        assert!(body.contains("orphan_post_init_dependents("));
        assert!(body.contains("revoke_post_init_dependents(post_init_leases, event.pid)"));
    }

    #[test]
    fn transient_ebusy_retire_defers_without_spending_restart_budget() {
        let mut lease = lease(BOOTSTRAP_MANIFEST[0]);
        let budget = lease.restart_budget;
        for n in 1..=RESTART_RETIRE_RETRY_MAX {
            assert!(!restart_retire_gate(&mut lease, |_| Err(11)));
            assert_eq!(lease.retire_retries, n);
            assert_eq!(lease.restart_budget, budget);
        }
        // Past the cap the failure proceeds and the caller charges the budget.
        assert!(restart_retire_gate(&mut lease, |_| Err(11)));
        // A completed retirement resets the counter.
        assert!(restart_retire_gate(&mut lease, |_| Ok(())));
        assert_eq!(lease.retire_retries, 0);
        assert!(!restart_retire_gate(&mut lease, |_| Err(11)));
        // Non-EBUSY errors are real failures and are charged.
        assert!(restart_retire_gate(&mut lease, |_| Err(22)));
    }

    // The kernel now decides lookups and registrations from the policy rootd
    // installs (`kernel_policy`) and the pid -> service bindings rootd makes
    // from this identity authentication. These oracles state, from rootd's own
    // lease tables, the answers that policy is built to reproduce, so the
    // identity edge cases (ambiguous or forged pids, dead reporter chains)
    // stay pinned where the identity is established.
    fn authorize_service_lookup_for_subject(
        leases: &[Lease],
        post_init_leases: &[PostInitLease],
        request: &CommercialMaxProtocolRequest,
    ) -> Result<(), i32> {
        let subject = current_service_id_for_sender(
            leases,
            post_init_leases,
            IpcSenderIdentity {
                pid: request.header.subject_pid,
                tid: request.header.subject_tid,
            },
        )?;
        if service_policy_capability(request.arg0).is_some()
            && component_policy::route_allowed(subject, request.arg0)
        {
            Ok(())
        } else {
            Err(13)
        }
    }

    fn post_init_reported_service_capability(
        leases: &[Lease],
        post_init_leases: &[PostInitLease],
        service_id: u64,
        subject_pid: u64,
    ) -> Option<rustos_user_abi::syscall::ServiceCapability> {
        let authenticated = current_service_id_for_sender(
            leases,
            post_init_leases,
            IpcSenderIdentity { pid: subject_pid, tid: 1 },
        )
        .ok()?;
        (authenticated == service_id)
            .then(|| service_policy_capability(service_id))
            .flatten()
    }

    fn service_capability_for_subject(
        leases: &[Lease],
        post_init_leases: &mut [PostInitLease],
        request: &CommercialMaxProtocolRequest,
    ) -> Result<rustos_user_abi::syscall::ServiceCapability, i32> {
        post_init_reported_service_capability(
            leases,
            post_init_leases,
            request.arg0,
            request.header.subject_pid,
        )
        .ok_or(13)
    }

    #[test]
    fn raw_entry_aligns_stack_before_calling_rust() {
        let source = include_str!("../main.rs");
        let trampoline = source
            .split("core::arch::global_asm!(")
            .nth(1)
            .and_then(|rest| rest.split(");").next())
            .expect("rootd raw entry trampoline");
        assert!(trampoline.contains("\"    and rsp, -16\""));
        assert!(trampoline.contains("\"    call __rustos_rootd_start\""));
    }

    #[test]
    fn production_root_installs_reclaiming_heap_before_first_allocation() {
        let source = include_str!("../main.rs");
        let entry = source
            .split("pub extern \"C\" fn __rustos_rootd_start() -> ! {")
            .nth(1)
            .expect("rootd production entry");
        let allocator = entry
            .find("rustos_svc_runtime::allocator::init")
            .expect("reclaiming allocator initialization");
        let first_service_action = entry
            .find("debug_line(b\"rootd: bootstrap enter")
            .expect("first rootd service action");
        assert!(allocator < first_service_action);
        assert!(!source.contains("RootdBumpAllocator"));
    }

    #[test]
    fn scheduling_policy_is_owned_by_the_immutable_service_manifest() {
        for service in BOOTSTRAP_MANIFEST {
            assert!(service.scheduling.is_canonical());
            assert_eq!(service.scheduling.domain, service.service_id);
            assert_eq!(
                scheduling_context_policy_for_exec(trim_nul(service.exec_path)),
                service.scheduling
            );
            assert_eq!(
                scheduling_context_policy_for_exec(service.exec_path),
                service.scheduling
            );
        }
        for service in POST_INIT_MANIFEST {
            assert!(service.scheduling.is_canonical());
            assert_eq!(service.scheduling.domain, service.service_id);
            assert_eq!(
                scheduling_context_policy_for_exec(trim_nul(service.exec_path)),
                service.scheduling
            );
            assert_eq!(
                scheduling_context_policy_for_exec(service.exec_path),
                service.scheduling
            );
        }
        let ordinary = scheduling_context_policy_for_exec(b"apps/ipcbench/ipcbench.elf");
        assert_eq!(ordinary, USER_WORKLOAD_SCHEDULING_POLICY);
        assert_eq!(ordinary.criticality, 0);

        let critical_budget_ns: u64 = BOOTSTRAP_MANIFEST
            .iter()
            .map(|service| service.scheduling)
            .chain(POST_INIT_MANIFEST.iter().map(|service| service.scheduling))
            .filter(|policy| policy.criticality == 2)
            .map(|policy| policy.budget_ns)
            .sum();
        assert!(critical_budget_ns <= 9_000_000);
    }

    #[test]
    fn post_init_supervisor_uses_bounded_message_or_timeout_receive() {
        let source = concat!(include_str!("../main.rs"), include_str!("ipc_server.rs"));
        assert!(source.contains("SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED"));
        assert!(source.lines().any(|line| line.trim() == "Some(idle_ms),"));
        assert!(
            !source
                .lines()
                .any(|line| line.trim() == "fn supervisor_idle()")
        );
    }

    /// The pressure thread parks on the kernel's free-page edge. A fixed
    /// sleep between census passes must not come back.
    #[test]
    fn pressure_thread_waits_on_the_kernel_edge_not_a_fixed_sleep() {
        let source = include_str!("memory_pressure.rs");
        let start = source.find("extern \"C\" fn pressure_thread_entry()").unwrap();
        let end = start + source[start..].find("fn subscribe_pressure").unwrap();
        let body = &source[start..end];
        assert!(body.contains("wake.wait(wait_ms)"));
        assert!(body.contains("pressure_gate::wait_ms"));
        assert!(body.contains("subscribe_pressure(wake.endpoint(), threshold)"));
        // The only sleep is the no-endpoint degraded branch, which is tagged.
        assert_eq!(body.matches("sleep_millis").count(), 1);
        assert!(body.contains("timing(backoff): no endpoint could be created"));
    }

    #[test]
    fn post_init_supervisor_picks_the_earliest_owned_deadline() {
        let mut leases = [lease(BOOTSTRAP_MANIFEST[0])];
        leases[0].state = ROOTD_LEASE_STATE_RESTART_PENDING;
        leases[0].restart_not_before_ns = 83;
        let mut checkpoints = ServiceCheckpointStore::new();
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, 90, 0, 120), 83);
        leases[0].restart_not_before_ns = u64::MAX;
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, 90, 0, 120), 90);
        let expires = checkpoints.health.report(IPC_SERVICE_SESSION_RUNTIME, 44, 1, 10).unwrap();
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, u64::MAX, 0, u64::MAX), expires + 1);
        leases[0].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(supervisor_due_ns(&leases, &[], &checkpoints, 90, 0, 120), 0);
    }

    #[test]
    fn post_init_supervisor_keeps_core_readiness_on_the_shared_cadence() {
        let source = include_str!("../main.rs");
        let steady_state = source
            .split("debug_line(b\"rootd: initd spawned")
            .nth(1)
            .and_then(|rest| rest.split("\nfn debug_line(").next())
            .expect("rootd steady-state supervisor loop");
        assert!(
            steady_state.contains(
                "supervise_core_readiness(&mut leases, &mut next_core_readiness_poll_ns);"
            )
        );
    }

    #[test]
    fn root_supervisor_requests_require_exact_sender_and_canonical_unused_fields() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
        request.header.op = COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST;
        request.header.subject_pid = 41;
        request.header.subject_tid = 7;
        let sender = IpcSenderIdentity { pid: 41, tid: 7 };
        assert_eq!(validate_commercial_max_request(&request, sender), Ok(()));

        assert_eq!(
            validate_commercial_max_request(&request, IpcSenderIdentity { pid: 42, tid: 7 }),
            Err(13)
        );
        request.arg0 = 1;
        assert_eq!(validate_commercial_max_request(&request, sender), Err(22));
    }

    #[test]
    fn retired_loader_completion_opcode_cannot_publish_a_result() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
        request.header.op = rustos_user_abi::syscall::COMMERCIAL_MAX_ROOTD_OP_LOADER_WORKER_COMPLETE;
        request.header.subject_pid = 41;
        request.header.subject_tid = 7;
        let sender = IpcSenderIdentity { pid: 41, tid: 7 };
        assert_eq!(validate_commercial_max_request(&request, sender), Err(22));
    }

    fn leases_with_live_initd(initd_pid: u64) -> [Lease; BOOTSTRAP_MANIFEST.len()] {
        let mut leases = BOOTSTRAP_MANIFEST.map(lease);
        leases[INITD_LEASE_INDEX].pid = initd_pid;
        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_RUNNING;
        leases
    }

    fn post_init_request(service_id: u64, pid: u64) -> CommercialMaxProtocolRequest {
        let mut request = CommercialMaxProtocolRequest {
            arg0: service_id,
            arg1: pid,
            ..CommercialMaxProtocolRequest::default()
        };
        let spec = POST_INIT_MANIFEST
            .iter()
            .find(|spec| spec.service_id == service_id)
            .expect("declared post-init service");
        let path = trim_nul(spec.exec_path);
        request.path[..path.len()].copy_from_slice(path);
        request.path_len = path.len() as u32;
        request
    }

    #[test]
    fn service_lookup_uses_the_declared_dependency_edge_not_generic_liveness() {
        let mut leases = leases_with_live_initd(41);
        leases[1].pid = 52;
        leases[1].state = ROOTD_LEASE_STATE_RUNNING;
        let post_init = [];
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.subject_pid = 52;
        request.header.subject_tid = 7;
        request.arg0 = IPC_SERVICE_DEVMGRD;
        assert_eq!(
            authorize_service_lookup_for_subject(&leases, &post_init, &request),
            Ok(())
        );
        request.arg0 = IPC_SERVICE_NETD;
        assert_eq!(
            authorize_service_lookup_for_subject(&leases, &post_init, &request),
            Err(13)
        );
    }

    #[test]
    fn vfsd_lookup_authority_includes_only_device_and_storage_policy() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_VFSD,
            IPC_SERVICE_DEVMGRD
        ));
        assert!(component_policy::route_allowed(
            IPC_SERVICE_VFSD,
            IPC_SERVICE_STORAGED
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_VFSD,
            IPC_SERVICE_NETD
        ));
    }

    #[test]
    fn pagerd_lookup_authority_is_only_the_vfs_library_source() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_PAGERD,
            IPC_SERVICE_VFSD
        ));
        // pagerd starts before vfsd: the edge is post-init, not a bootstrap
        // dependency, so it can never order pagerd behind the filesystem.
        assert!(!component_policy::bootstrap_route_allowed(
            IPC_SERVICE_PAGERD,
            IPC_SERVICE_VFSD
        ));
        for target in [IPC_SERVICE_STORAGED, IPC_SERVICE_DEVMGRD, IPC_SERVICE_LOADERD] {
            assert!(!component_policy::route_allowed(IPC_SERVICE_PAGERD, target));
        }
    }

    #[test]
    fn loaderd_lookup_authority_includes_only_immutable_vfs_source() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_VFSD
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_STORAGED
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_DEVMGRD
        ));
    }

    #[test]
    fn inputd_lookup_authority_is_only_the_netd_lifecycle_handoff() {
        assert!(component_policy::route_allowed(
            IPC_SERVICE_INPUTD,
            IPC_SERVICE_NETD
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_INPUTD,
            IPC_SERVICE_DEVMGRD
        ));
        assert!(!component_policy::route_allowed(
            IPC_SERVICE_INPUTD,
            IPC_SERVICE_UISERVER
        ));
    }

    #[test]
    fn initd_lookup_authority_includes_every_declared_bootstrap_dependency() {
        for service_id in [
            IPC_SERVICE_LINUX_SYSCALLD,
            IPC_SERVICE_VFSD,
            IPC_SERVICE_LOADERD,
            IPC_SERVICE_PAGERD,
        ] {
            assert!(component_policy::bootstrap_route_allowed(INITD_LEASE_ID, service_id));
            assert!(component_policy::route_allowed(INITD_LEASE_ID, service_id));
        }
        assert!(!component_policy::bootstrap_route_allowed(
            INITD_LEASE_ID,
            IPC_SERVICE_UISERVER
        ));
        assert!(!component_policy::route_allowed(
            INITD_LEASE_ID,
            IPC_SERVICE_UISERVER
        ));
    }

    #[test]
    fn checkpoint_namespace_is_bound_to_the_current_service_lease() {
        let mut leases = leases_with_live_initd(41);
        leases[1].pid = 52;
        leases[1].state = ROOTD_LEASE_STATE_RUNNING;
        let post_init = [];
        let sender = IpcSenderIdentity { pid: 52, tid: 7 };
        // The namespace holder is whatever service the sender's live lease
        // names; a different claimed service never matches it.
        assert_eq!(
            current_service_id_for_sender(&leases, &post_init, sender),
            Ok(IPC_SERVICE_VFSD)
        );
        assert_ne!(
            current_service_id_for_sender(&leases, &post_init, sender),
            Ok(IPC_SERVICE_LOADERD)
        );
    }

    #[test]
    fn post_init_lease_cannot_be_rebound_by_a_different_reporter() {
        let initd_pid = 41;
        let leases = leases_with_live_initd(initd_pid);
        let request = post_init_request(IPC_SERVICE_NETD, 71);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[0])];

        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &request,
                IpcSenderIdentity {
                    pid: initd_pid,
                    tid: 1,
                },
                true,
            ),
            Ok(())
        );
        assert_eq!(post_init[0].reporter_pid, initd_pid);

        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &request,
                IpcSenderIdentity { pid: 99, tid: 2 },
                true,
            ),
            Err(13)
        );
        assert_eq!(post_init[0].reporter_pid, initd_pid);
    }

    #[test]
    fn core_capability_denied_on_ambiguous_active_identity() {
        let mut core = leases_with_live_initd(41);
        core[0].pid = 61;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        let mut request = CommercialMaxProtocolRequest::default();
        request.arg0 = core[0].service_id;
        request.header.subject_pid = 61;
        request.header.subject_tid = 1;
        assert_eq!(
            service_capability_for_subject(&core, &mut [], &request),
            Ok(rustos_user_abi::syscall::ServiceCapability::LinuxSyscallPolicy),
        );
        core[1].pid = 61;
        core[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            service_capability_for_subject(&core, &mut [], &request),
            Err(13),
        );

        core[1].pid = 0;
        core[1].state = ROOTD_LEASE_STATE_EXITED;
        let mut post = [post_init_lease(POST_INIT_MANIFEST[0])];
        post[0].pid = 61;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            service_capability_for_subject(&core, &mut post, &request),
            Err(13),
        );
        post[0].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            service_capability_for_subject(&core, &mut post, &request),
            Ok(rustos_user_abi::syscall::ServiceCapability::LinuxSyscallPolicy),
        );
    }

    #[test]
    fn nested_reporter_chain_requires_a_unique_live_initd_ancestor() {
        let mut core = leases_with_live_initd(41);
        let mut post = [post_init_lease(POST_INIT_MANIFEST[4])];
        post[0].pid = 73;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(post_init_lease_reporter_is_live(&core, &post, 73));
        core[0].pid = 41;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!post_init_lease_reporter_is_live(&core, &post, 73));
        core[0].state = ROOTD_LEASE_STATE_EXITED;
        assert!(post_init_lease_reporter_is_live(&core, &post, 73));
        core[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!post_init_lease_reporter_is_live(&core, &post, 73));

        core[0].state = ROOTD_LEASE_STATE_EXITED;
        core[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_RUNNING;
        let other = post_init_lease(POST_INIT_MANIFEST[0]);
        let mut post2 = [post[0], other];
        post2[1].pid = 73;
        post2[1].reporter_pid = 41;
        post2[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert!(!post_init_lease_reporter_is_live(&core, &post2, 73));
    }

    #[test]
    fn manifest_parent_edge_denies_forged_live_reporter_and_ancestry() {
        let core = leases_with_live_initd(41);
        let mut post = [
            post_init_lease(POST_INIT_MANIFEST[0]), // netd
            post_init_lease(POST_INIT_MANIFEST[4]), // runtimed
            post_init_lease(POST_INIT_MANIFEST[5]), // uiserver
        ];
        post[0].pid = 70;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        post[1].pid = 71;
        post[1].reporter_pid = 41;
        post[1].state = ROOTD_LEASE_STATE_RUNNING;
        post[2].pid = 72;
        post[2].reporter_pid = 70; // live netd, not the declared runtimed
        post[2].state = ROOTD_LEASE_STATE_RUNNING;

        assert!(!post_init_lease_reporter_is_live(&core, &post, 72));
        assert_eq!(
            post_init_reported_service_capability(&core, &post, IPC_SERVICE_UISERVER, 72),
            None
        );
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core,
                &post,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 70, tid: 1 },
            ),
            Err(13)
        );
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core,
                &post,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 71, tid: 1 },
            ),
            Ok(())
        );
        post[2].reporter_pid = 71;
        assert!(post_init_lease_reporter_is_live(&core, &post, 72));
        assert_eq!(
            post_init_reported_service_capability(&core, &post, IPC_SERVICE_UISERVER, 72),
            Some(rustos_user_abi::syscall::ServiceCapability::UiPolicy)
        );
    }

    #[test]
    fn production_lease_snapshot_idl_verifies_initd_and_exact_reply() {
        let leases = leases_with_live_initd(41);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[0])];
        post_init[0].pid = 72;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[0].reporter_pid = 41;
        let frame = rustos_component_model::lease_snapshot::encode_query(
            IPC_SERVICE_NETD, 33,
        ).unwrap();
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
        request.header.op = COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL;
        request.header.subject_pid = 41;
        request.header.subject_tid = 1;
        request.payload[..frame.len()].copy_from_slice(&frame);
        request.payload_len = frame.len() as u32;
        let sender = IpcSenderIdentity { pid: 41, tid: 1 };
        let mut response = CommercialMaxProtocolResponse::default();
        let mut checkpoints = ServiceCheckpointStore::new();
        assert_eq!(
            fill_commercial_max_response(
                &request, &leases, &mut post_init, &mut checkpoints,
                &mut response, sender,
            ),
            Ok(())
        );
        assert_eq!((response.value0, response.value1), (0, 0));
        assert_eq!(
            rustos_component_model::lease_snapshot::decode_reply(
                &response.payload[..response.payload_len as usize],
                IPC_SERVICE_NETD, 33,
            ),
            Ok((72, ROOTD_LEASE_STATE_RUNNING))
        );
        assert!(rustos_component_model::lease_snapshot::decode_reply(
            &response.payload[..response.payload_len as usize],
            IPC_SERVICE_NETD, 34,
        ).is_err());
        assert_eq!(
            fill_commercial_max_response(
                &request, &leases, &mut post_init, &mut checkpoints,
                &mut response, IpcSenderIdentity { pid: 99, tid: 1 },
            ),
            Err(13)
        );
        request.arg0 = IPC_SERVICE_NETD;
        assert_eq!(
            fill_commercial_max_response(
                &request, &leases, &mut post_init, &mut checkpoints,
                &mut response, sender,
            ),
            Err(22)
        );
    }

    #[test]
    fn post_init_capability_never_resolves_a_duplicated_live_pid() {
        let core = leases_with_live_initd(41);
        let mut post = [post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[1])];
        post[0].pid = 77;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(post_init_reported_service_capability(
            &core, &post, IPC_SERVICE_NETD, 77),
            Some(rustos_user_abi::syscall::ServiceCapability::NetPolicy));
        post[1].pid = 77;
        post[1].reporter_pid = 41;
        post[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(post_init_reported_service_capability(
            &core, &post, IPC_SERVICE_NETD, 77), None);
        assert_eq!(post_init_reported_service_capability(
            &core, &post, IPC_SERVICE_DEVMGRD, 77), None);
    }

    #[test]
    fn service_namespace_lookup_refuses_ambiguous_active_pid() {
        let mut core = leases_with_live_initd(41);
        let mut post = [
            post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[2]),
        ];
        post[0].pid = 73;
        post[0].reporter_pid = 41;
        post[0].state = ROOTD_LEASE_STATE_RUNNING;
        let sender = IpcSenderIdentity { pid: 73, tid: 2 };
        assert_eq!(
            current_service_id_for_sender(&core, &post, sender),
            Ok(IPC_SERVICE_NETD)
        );

        // Two post-init services claiming one live PID must not inherit
        // whichever capability happens to appear first in the fixed array.
        post[1].pid = 73;
        post[1].reporter_pid = 41;
        post[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(current_service_id_for_sender(&core, &post, sender), Err(13));

        // The same protection covers an accidental core/post-init overlap.
        post[1].pid = 41;
        assert_eq!(
            current_service_id_for_sender(
                &core, &post, IpcSenderIdentity { pid: 41, tid: 2 }
            ), Err(13)
        );

        // A core-core collision is also fail-closed.
        post[1].state = ROOTD_LEASE_STATE_EXITED;
        core[0].pid = 41;
        core[0].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            current_service_id_for_sender(
                &core, &post, IpcSenderIdentity { pid: 41, tid: 2 }
            ), Err(13)
        );
    }

    #[test]
    fn post_init_live_service_pid_must_be_unique_across_namespaces() {
        let initd_pid = 41;
        let core = leases_with_live_initd(initd_pid);
        let sender = IpcSenderIdentity { pid: initd_pid, tid: 1 };
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[0]), // netd
            post_init_lease(POST_INIT_MANIFEST[2]), // inputd
        ];

        // A post-init service cannot impersonate its own reporter, nor
        // adopt a live core service PID that already has kernel authority.
        let self_pid = post_init_request(IPC_SERVICE_NETD, initd_pid);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &self_pid, sender, true
            ), Err(16)
        );
        assert_eq!(post_init[0].pid, 0);

        let net = post_init_request(IPC_SERVICE_NETD, 71);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &net, sender, true
            ), Ok(())
        );
        // Exactly matching reports are idempotent and preserve the reporter.
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &net, sender, true
            ), Ok(())
        );

        let input_same_pid = post_init_request(IPC_SERVICE_INPUTD, 71);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &input_same_pid, sender, true
            ), Err(16)
        );
        assert_eq!(post_init[1].pid, 0);
        assert_eq!(post_init[0].pid, 71);

        // Retirement releases the *live* binding, so the OS may safely
        // recycle the PID after the kernel admission proof is repeated.
        post_init[0].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &input_same_pid, sender, true
            ), Ok(())
        );
        assert_eq!(post_init[1].pid, 71);
    }

    #[test]
    fn ui_reporter_must_have_live_ancestor_chain() {
        let mut core = leases_with_live_initd(41);
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]), // runtimed
            post_init_lease(POST_INIT_MANIFEST[5]), // uiserver
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = 41;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        let session_sender = IpcSenderIdentity { pid: 73, tid: 1 };
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core, &post_init, IPC_SERVICE_UISERVER, session_sender
            ), Ok(())
        );
        core[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            authorize_post_init_lease_reporter(
                &core, &post_init, IPC_SERVICE_UISERVER, session_sender
            ), Err(13)
        );
        let request = post_init_request(IPC_SERVICE_UISERVER, 74);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &core, &mut post_init, &request, session_sender, true
            ), Err(13)
        );
        assert_eq!(post_init[1].state, rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY);
    }

    #[test]
    fn post_init_lease_requires_the_exact_declared_executable_path() {
        let initd_pid = 41;
        let leases = leases_with_live_initd(initd_pid);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[0])];
        let sender = IpcSenderIdentity {
            pid: initd_pid,
            tid: 1,
        };

        let mut missing = post_init_request(IPC_SERVICE_NETD, 71);
        missing.path_len = 0;
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &missing,
                sender,
                true,
            ),
            Err(22)
        );

        let mut foreign = post_init_request(IPC_SERVICE_NETD, 71);
        foreign.path[0] ^= 1;
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &foreign,
                sender,
                true,
            ),
            Err(13)
        );

        let exact = post_init_request(IPC_SERVICE_NETD, 71);
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut post_init,
                &exact,
                sender,
                true,
            ),
            Ok(())
        );
        let mut another = [post_init_lease(POST_INIT_MANIFEST[0])];
        assert_eq!(
            register_post_init_service_lease_with_provenance(
                &leases,
                &mut another,
                &exact,
                sender,
                false,
            ),
            Err(13)
        );
    }

    #[test]
    fn uiserver_admission_requires_its_live_runtimed_reporter() {
        let leases = leases_with_live_initd(41);
        let mut post_init = [post_init_lease(POST_INIT_MANIFEST[4])];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = 41;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;

        assert_eq!(
            authorize_post_init_lease_reporter(
                &leases,
                &post_init,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 73, tid: 1 },
            ),
            Ok(())
        );
        assert_eq!(
            authorize_post_init_lease_reporter(
                &leases,
                &post_init,
                IPC_SERVICE_UISERVER,
                IpcSenderIdentity { pid: 41, tid: 1 },
            ),
            Err(13)
        );
    }

    #[test]
    fn reporter_exit_cascades_and_capability_requires_live_reporter_chain() {
        let initd_pid = 41;
        let mut leases = leases_with_live_initd(initd_pid);
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 73;
        post_init[0].reporter_pid = initd_pid;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 74;
        post_init[1].reporter_pid = 73;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;

        assert_eq!(
            post_init_reported_service_capability(&leases, &post_init, IPC_SERVICE_UISERVER, 74,),
            Some(rustos_user_abi::syscall::ServiceCapability::UiPolicy)
        );
        leases[INITD_LEASE_INDEX].state = ROOTD_LEASE_STATE_EXITED;
        assert_eq!(
            post_init_reported_service_capability(&leases, &post_init, IPC_SERVICE_UISERVER, 74,),
            None
        );

        let mut terminated = [0_u64; 2];
        let mut terminated_count = 0_usize;
        let mut revoked = [0_u64; 2];
        let mut revoked_count = 0_usize;
        let event_order = core::cell::RefCell::new([(false, 0_u64); 4]);
        let events = core::cell::Cell::new(0_usize);
        assert_eq!(
            revoke_post_init_dependents_with(
                &mut post_init,
                initd_pid,
                |service_id| {
                    revoked[revoked_count] = service_id;
                    revoked_count += 1;
                    event_order.borrow_mut()[events.get()] = (false, service_id);
                    events.set(events.get() + 1);
                    Ok(())
                },
                |pid| {
                    terminated[terminated_count] = pid;
                    terminated_count += 1;
                    event_order.borrow_mut()[events.get()] = (true, pid);
                    events.set(events.get() + 1);
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(
            &revoked[..revoked_count],
            &[IPC_SERVICE_SESSION_RUNTIME, IPC_SERVICE_UISERVER]
        );
        assert_eq!(&terminated[..terminated_count], &[73, 74]);
        assert_eq!(
            *event_order.borrow(),
            [
                (false, IPC_SERVICE_SESSION_RUNTIME),
                (false, IPC_SERVICE_UISERVER),
                (true, 73),
                (true, 74),
            ]
        );
        assert!(
            post_init
                .iter()
                .all(|lease| lease.state == ROOTD_LEASE_STATE_EXITED)
        );
    }

    #[test]
    fn reclaim_revokes_entire_nested_subtree_before_termination() {
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
            post_init_lease(POST_INIT_MANIFEST[2]),
        ];
        post_init[0].pid = 71;
        post_init[0].reporter_pid = 41;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 72;
        post_init[1].reporter_pid = 71;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[2].pid = 73;
        post_init[2].reporter_pid = 72;
        post_init[2].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[3].pid = 88;
        post_init[3].reporter_pid = 41;
        post_init[3].state = ROOTD_LEASE_STATE_RUNNING;

        let events = core::cell::RefCell::new(alloc::vec::Vec::<(bool, u64)>::new());
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init,
                IPC_SERVICE_NETD,
                71,
                |service_id| {
                    events.borrow_mut().push((false, service_id));
                    Ok(())
                },
                |pid| {
                    events.borrow_mut().push((true, pid));
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(
            *events.borrow(),
            alloc::vec![
                (false, IPC_SERVICE_NETD),
                (false, IPC_SERVICE_SESSION_RUNTIME),
                (false, IPC_SERVICE_UISERVER),
                (true, 71),
                (true, 72),
                (true, 73),
            ]
        );
        assert!(post_init[..3].iter().all(|lease|
            lease.pid == 0
                && lease.reporter_pid == 0
                && lease.state == rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY
        ));
        assert_eq!(post_init[3].pid, 88);
        assert_eq!(post_init[3].state, ROOTD_LEASE_STATE_RUNNING);
    }

    #[test]
    fn reclaim_fails_before_mutation_on_stale_pid_or_cycle() {
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 72;
        post_init[0].reporter_pid = 73;
        post_init[0].state = ROOTD_LEASE_STATE_RUNNING;
        post_init[1].pid = 73;
        post_init[1].reporter_pid = 72;
        post_init[1].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_SESSION_RUNTIME, 99,
                |_| panic!("stale PID must not touch endpoints"),
                |_| panic!("stale PID must not terminate"),
            ),
            Err(16)
        );
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_SESSION_RUNTIME, 72,
                |_| panic!("cycle must fail preflight"),
                |_| panic!("cycle must fail preflight"),
            ),
            Err(71)
        );
        assert_eq!(post_init[0].pid, 72);
        assert_eq!(post_init[1].pid, 73);
    }

    #[test]
    fn reclaim_traverses_exited_intermediates_and_rejects_partial_success() {
        let mut post_init = [
            post_init_lease(POST_INIT_MANIFEST[0]),
            post_init_lease(POST_INIT_MANIFEST[4]),
            post_init_lease(POST_INIT_MANIFEST[5]),
        ];
        post_init[0].pid = 71;
        post_init[0].state = ROOTD_LEASE_STATE_EXITED;
        post_init[1].pid = 72;
        post_init[1].reporter_pid = 71;
        post_init[1].state = ROOTD_LEASE_STATE_EXITED;
        post_init[2].pid = 73;
        post_init[2].reporter_pid = 72;
        post_init[2].state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_NETD, 71,
                |_| Err(5),
                |_| panic!("failure must prevent process termination"),
            ),
            Err(5)
        );
        assert_eq!(post_init[0].pid, 71);
        assert_eq!(post_init[2].state, ROOTD_LEASE_STATE_RUNNING);
        let revoked = core::cell::Cell::new(0_u64);
        let terminated = core::cell::Cell::new(0_u64);
        assert_eq!(
            reclaim_post_init_lease_with(
                &mut post_init, IPC_SERVICE_NETD, 71,
                |id| { revoked.set(id); Ok(()) },
                |pid| { terminated.set(pid); Ok(()) },
            ),
            Ok(())
        );
        assert_eq!(revoked.get(), IPC_SERVICE_UISERVER);
        assert_eq!(terminated.get(), 73);
        assert!(post_init.iter().all(|l|
            l.state == rustos_user_abi::syscall::ROOTD_LEASE_STATE_EMPTY
        ));
    }

    #[test]
    fn failed_restart_activation_retires_exact_suspended_child() {
        let mut failed = lease(BOOTSTRAP_MANIFEST[INITD_LEASE_INDEX]);
        failed.pid = 77;
        failed.state = ROOTD_LEASE_STATE_RUNNING;
        failed.exit_status = 0;
        let mut terminated = 0;

        assert_eq!(
            cleanup_failed_restart_activation(&mut failed, |pid| {
                terminated = pid;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(terminated, 77);
        assert_eq!(failed.pid, 0);
        assert_eq!(failed.state, ROOTD_LEASE_STATE_RESTART_PENDING);
        assert_eq!(failed.exit_status, -11);

        let mut uncertain = lease(BOOTSTRAP_MANIFEST[INITD_LEASE_INDEX]);
        uncertain.pid = 88;
        uncertain.state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            cleanup_failed_restart_activation(&mut uncertain, |_| Err(5)),
            Err(5)
        );
        assert_eq!(uncertain.pid, 88);
        assert_eq!(uncertain.state, ROOTD_LEASE_STATE_RUNNING);

        let mut initial = lease(BOOTSTRAP_MANIFEST[INITD_LEASE_INDEX]);
        initial.pid = 91;
        initial.state = ROOTD_LEASE_STATE_RUNNING;
        assert_eq!(
            cleanup_failed_initial_activation(&mut initial, |pid| {
                assert_eq!(pid, 91);
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(initial.pid, 0);
        assert_eq!(initial.state, ROOTD_LEASE_STATE_FAILED);
        assert_eq!(initial.exit_status, -11);
    }

    /// The bootstrap readiness loop must keep serving its supervisor endpoint.
    /// The heartbeat of every core service is a 250 ms bounded call to rootd;
    /// a wait that does not receive for a whole readiness window expires all of
    /// them (the 0.64 s `ipc-service-reply-timeout` burst of the 4-vCPU boots).
    #[test]
    fn bootstrap_readiness_wait_serves_the_supervisor_endpoint_until_its_owned_deadline() {
        // Nothing drained: the boundary is one bounded receive, never a sleep.
        let mut received = None;
        bootstrap_idle_boundary(0, 37, |timeout| { received = Some(timeout); true },
            || panic!("an idle boundary must not merely yield"));
        assert_eq!(received, Some(37));
        // A drain that served requests yields; more may already be queued.
        let mut yielded = false;
        bootstrap_idle_boundary(3, 37, |_| panic!("a busy drain must not block"), || yielded = true);
        assert!(yielded);
        // The loop itself: no non-serving timer wait remains before initd.
        let source = concat!(include_str!("../main.rs"), include_str!("restart.rs"));
        let bootstrap = source
            .split("rootd: core services spawned, waiting for readiness")
            .nth(1)
            .and_then(|rest| rest.split("jobs::selfcheck(").next())
            .expect("bootstrap readiness loop");
        assert!(bootstrap.contains("bootstrap_idle_boundary("));
        assert!(bootstrap.contains("bootstrap_idle_ms("));
        assert!(!bootstrap.contains("wait_for_restart_backoff"));
        assert!(!bootstrap.contains("SYS_RUSTOS_ROOTD_WAIT_BROKER"));
        assert!(!source.contains(concat!("ROOTD_SUPERVISOR_IDLE_", "POLL_MS")),
            "a fixed idle slice would turn the bootstrap wait back into a poll");
    }

    #[test]
    fn bootstrap_idle_wait_is_the_nearest_owned_deadline_not_a_fixed_slice() {
        let mut pending = lease(BOOTSTRAP_MANIFEST[0]);
        pending.state = ROOTD_LEASE_STATE_RESTART_PENDING;
        pending.restart_not_before_ns = 5_000_000_000 + 120_000_000;
        let running = lease(BOOTSTRAP_MANIFEST[1]);
        let now = 5_000_000_000;
        // Readiness charge due first.
        assert_eq!(bootstrap_idle_ms(&[pending, running], now + 250_000_000, now), 120 - 0);
        assert_eq!(bootstrap_idle_ms(&[pending], now + 50_000_000, now), 50);
        // Only a pending restart owns a backoff deadline; a running lease does not.
        assert_eq!(bootstrap_idle_ms(&[running], now + 250_000_000, now), 250);
        // An already-due deadline still receives for the one-millisecond floor.
        assert_eq!(bootstrap_idle_ms(&[running], now, now + 9), 1);
        assert_eq!(bootstrap_idle_ms(&[running], now + 400_000, now), 1);
    }

    #[test]
    fn core_readiness_budget_is_twenty_time_charged_windows() {
        assert_eq!(
            u64::from(CORE_READINESS_POLL_INTERVAL_MS) * u64::from(CORE_READINESS_POLL_MAX),
            5_000
        );
    }

    #[test]
    fn postbootstrap_core_replacement_times_out_on_cadence_and_retires_exact_pid() {
        let mut leases = BOOTSTRAP_MANIFEST.map(lease);
        for (index, lease) in leases.iter_mut().enumerate() {
            lease.pid = 100 + index as u64;
            lease.state = ROOTD_LEASE_STATE_RUNNING;
        }
        // initd is alive: this is replacement supervision, not bootstrap.
        let replacement = 2;
        leases[replacement].pid = 777;
        leases[replacement].restart_budget = 2;
        let missing_endpoint = leases[replacement].service_id;
        let start_ns = 10_000_000_000;
        let mut next_poll_ns = start_ns;
        let deadline_ms = CORE_READINESS_POLL_INTERVAL_MS * CORE_READINESS_POLL_MAX;
        assert_eq!(deadline_ms, 5_000);

        // Even a control wake every millisecond must not shorten the budget.
        for elapsed_ms in 0..deadline_ms {
            assert_eq!(
                supervise_core_readiness_with(
                    &mut leases,
                    &mut next_poll_ns,
                    start_ns + u64::from(elapsed_ms) * 1_000_000,
                    |service_id| service_id != missing_endpoint,
                    |_| panic!("replacement terminated before its readiness deadline"),
                ),
                Ok(())
            );
            assert_eq!(leases[replacement].state, ROOTD_LEASE_STATE_RUNNING);
            assert_eq!(
                leases[replacement].readiness_polls_remaining,
                CORE_READINESS_POLL_MAX - (elapsed_ms / CORE_READINESS_POLL_INTERVAL_MS + 1),
            );
        }
        let mut terminated = alloc::vec::Vec::new();
        assert_eq!(
            supervise_core_readiness_with(
                &mut leases,
                &mut next_poll_ns,
                start_ns + u64::from(deadline_ms) * 1_000_000,
                |service_id| service_id != missing_endpoint,
                |pid| {
                    terminated.push(pid);
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(terminated, [777]);
        let retired = &leases[replacement];
        assert_eq!(retired.pid, 777);
        assert_eq!(retired.state, ROOTD_LEASE_STATE_EXITED);
        assert_eq!(retired.exit_status, -110);
        // restart_failed_leases admits EXITED leases with remaining budget,
        // preserving its existing backoff before the next spawn attempt.
        assert_eq!(retired.restart_budget, 2);
        assert!(leases.iter().enumerate().all(|(index, lease)| {
            index == replacement
                || (lease.pid == 100 + index as u64
                    && lease.state == ROOTD_LEASE_STATE_RUNNING
                    && lease.exit_status == 0)
        }));
        assert_eq!(
            supervise_core_readiness_with(
                &mut leases,
                &mut next_poll_ns,
                start_ns + u64::from(deadline_ms + CORE_READINESS_POLL_INTERVAL_MS) * 1_000_000,
                |service_id| service_id != missing_endpoint,
                |_| panic!("retired replacement must not be terminated twice"),
            ),
            Ok(())
        );
    }

    #[test]
    fn postbootstrap_core_readiness_preserves_published_endpoints_at_deadline() {
        let mut leases = BOOTSTRAP_MANIFEST.map(lease);
        for (index, lease) in leases.iter_mut().enumerate() {
            lease.pid = 200 + index as u64;
            lease.state = ROOTD_LEASE_STATE_RUNNING;
            lease.readiness_polls_remaining = 0;
        }
        let mut next_poll_ns = 0;
        for poll in 0..=CORE_READINESS_POLL_MAX {
            assert_eq!(
                supervise_core_readiness_with(
                    &mut leases,
                    &mut next_poll_ns,
                    u64::from(poll * CORE_READINESS_POLL_INTERVAL_MS) * 1_000_000,
                    |service_id| {
                        assert_ne!(service_id, INITD_LEASE_ID);
                        true
                    },
                    |_| panic!("published endpoints must preserve healthy processes"),
                ),
                Ok(())
            );
        }
        for (index, lease) in leases.iter().enumerate() {
            assert_eq!(lease.pid, 200 + index as u64);
            assert_eq!(lease.state, ROOTD_LEASE_STATE_RUNNING);
            assert_eq!(lease.exit_status, 0);
            assert_eq!(lease.restart_budget, 3);
            assert_eq!(
                lease.readiness_polls_remaining,
                if index == INITD_LEASE_INDEX {
                    0
                } else {
                    CORE_READINESS_POLL_MAX
                },
            );
        }
    }

    #[test]
    fn core_readiness_does_not_catch_up_missed_polls_against_a_replacement() {
        let mut replacement = [lease(BOOTSTRAP_MANIFEST[0])];
        replacement[0].pid = 301;
        replacement[0].state = ROOTD_LEASE_STATE_RUNNING;
        let mut next_poll_ns = 250_000_000;
        for now_ns in [60_000_000_000, 60_000_000_000, 59_000_000_000] {
            assert_eq!(
                supervise_core_readiness_with(
                    &mut replacement,
                    &mut next_poll_ns,
                    now_ns,
                    |_| false,
                    |_| panic!("a delayed supervisor turn must not spend a fresh budget"),
                ),
                Ok(())
            );
            assert_eq!(
                replacement[0].readiness_polls_remaining,
                CORE_READINESS_POLL_MAX - 1
            );
        }
    }

    #[test]
    fn core_readiness_cleanup_rejection_does_not_admit_restart() {
        let mut replacement = [lease(BOOTSTRAP_MANIFEST[0])];
        replacement[0].pid = 401;
        replacement[0].state = ROOTD_LEASE_STATE_RUNNING;
        replacement[0].readiness_polls_remaining = 0;
        assert_eq!(
            supervise_core_readiness_with(
                &mut replacement,
                &mut 0,
                0,
                |_| false,
                |pid| {
                    assert_eq!(pid, 401);
                    Err(5)
                },
            ),
            Err(5)
        );
        assert_eq!(replacement[0].pid, 401);
        assert_eq!(replacement[0].state, ROOTD_LEASE_STATE_RUNNING);
        assert_eq!(replacement[0].exit_status, 0);
        assert_eq!(replacement[0].restart_budget, 3);
    }

    #[test]
    fn core_readiness_budget_is_bounded_and_resets_only_on_readiness() {
        let mut core = lease(BOOTSTRAP_MANIFEST[0]);
        core.pid = 101;
        core.state = ROOTD_LEASE_STATE_RUNNING;

        for _ in 0..CORE_READINESS_POLL_MAX {
            assert!(!readiness_timeout_due(&mut core, false));
        }
        assert!(readiness_timeout_due(&mut core, false));

        assert!(!readiness_timeout_due(&mut core, true));
        assert_eq!(core.readiness_polls_remaining, CORE_READINESS_POLL_MAX);
        assert!(!readiness_timeout_due(&mut core, false));
    }
