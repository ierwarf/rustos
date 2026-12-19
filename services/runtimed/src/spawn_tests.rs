#[test]
    fn endpoint_lookup_preserves_real_libc_errno() {
        // This RustOS syscall is deliberately absent on the native Linux host.
        // Exercise libc's actual -1/errno boundary through the production call.
        assert_eq!(
            super::lookup_service_endpoint(super::IPC_SERVICE_LOADERD),
            -i64::from(libc::ENOSYS)
        );
    }

    #[test]
    fn argument_overflow_is_rejected_before_requesting_a_rootd_grant() {
        // On the host the grant lookup fails with a different errno, so E2BIG
        // proves the oversized argv was rejected before any grant request.
        let argv = [std::ffi::CString::new(vec![b'a'; 2048]).unwrap()];
        let err = super::build_loader_spawn_request(
            "/bin/app", &argv, &[], false, 0, 0, false, None,
            runtime_control::ApplicationRequest::NONE,
        )
        .unwrap_err();
        assert_eq!(err, libc::E2BIG);
    }

    #[test]
    fn syscall_status_preserves_timeout_and_nonerror_results() {
        // SAFETY: an invalid Linux syscall has no host effects or pointers.
        let status = unsafe { libc::syscall(-1 as libc::c_long) as i64 };
        assert_eq!(super::libc_syscall_status(status), -i64::from(libc::ENOSYS));
        assert_eq!(super::libc_syscall_status(-i64::from(libc::ETIMEDOUT)), -i64::from(libc::ETIMEDOUT));
        assert_eq!(super::libc_syscall_status(0), 0);
        assert_eq!(super::libc_syscall_status(73), 73);
    }

    #[test]
    fn child_exit_is_a_published_kernel_record_never_a_probe() {
        let source = include_str!("spawn.rs");
        let reap = source
            .split_once("pub(super) fn reap_children(")
            .expect("reap entry")
            .1
            .split_once("/// How long the broker may park")
            .expect("reap boundary")
            .0;
        assert!(reap.contains("exit_watch::take()"), "exits come from the kernel's published records");
        // `terminate_pid` legitimately sends SIGKILL; a signal-0 existence probe
        // or a wait4 sweep is what may not come back.
        for forbidden in ["SYS_wait4", "tgkill", "collect_exited_children", "pid, 0)", "WNOHANG"] {
            assert!(
                !source.contains(forbidden),
                "{forbidden}: no pid probe or wait4 sweep may rediscover an exit"
            );
        }
        assert!(!reap.contains("retry_deferred_cleanup()"),
            "deferred rootd/procd calls belong to the cleanup worker, not the receiver");
        assert!(!reap.contains("reap_due") && !reap.contains("REAP_INTERVAL"),
            "no timer paces exit discovery");
    }

    #[test]
    fn the_only_retry_clock_left_is_armed_by_a_cleanup_that_already_failed() {
        let source = include_str!("spawn.rs");
        let drive = source
            .split_once("fn drive_cleanup_worker(")
            .expect("cleanup driver")
            .1
            .split_once("/// Reap one exact kernel-published batch")
            .expect("cleanup driver boundary")
            .0;
        let guard = drive.find("if !pending && !busy").expect("idle guard");
        let request = drive.find("worker.request()").expect("cleanup request");
        assert!(guard < request, "an idle broker with no owed cleanup never asks the worker");
        assert!(drive.contains("&& pending &&"), "a retry is requested only while a cleanup is owed");
        let deadline = source
            .split_once("fn cleanup_retry_deadline(")
            .expect("retry deadline")
            .1
            .split_once("pub(super) fn spawn_exec(")
            .expect("retry deadline boundary")
            .0;
        assert!(deadline.contains("cleanup_pending()"), "the deadline is armed only by an owed cleanup");
        assert!(!deadline.contains("running"), "live children never arm a timer");
    }

    #[test]
    fn a_child_is_enrolled_for_exit_evidence_before_it_can_run() {
        let calls = RefCell::new(Vec::new());
        bind_then_activate_spawned_process(
            44,
            None,
            |pid| {
                assert_eq!(pid, 44);
                calls.borrow_mut().push("enroll");
                Ok(())
            },
            |_, _| unreachable!("no private contract"),
            |_| {
                calls.borrow_mut().push("activate");
                Ok(())
            },
        )
        .expect("enroll then activate");
        assert_eq!(&*calls.borrow(), &["enroll", "activate"]);

        let activations = RefCell::new(0_u32);
        let failure = bind_then_activate_spawned_process(
            45,
            Some(QUALIFICATION),
            |_| Err(libc::EAGAIN),
            |_, _| unreachable!("a refused watch stops before the bind"),
            |_| {
                *activations.borrow_mut() += 1;
                Ok(())
            },
        )
        .expect_err("an unwatchable child must not run");
        assert_eq!(failure, (super::PreActivationStage::ExitWatchEnroll, libc::EAGAIN));
        assert_eq!(*activations.borrow(), 0);
    }

    #[test]
    fn recording_a_child_retains_cancellation_without_waiting_for_rootd() {
        let source = include_str!("spawn.rs");
        let record = source.split_once("fn record_spawned_launch(").unwrap().1
            .split_once("fn finish_tracked_launch(").unwrap().0;
        assert!(!record.contains("session_accounting::charge("));
        let custody = record.find("state.charged_sessions.insert(token)").unwrap();
        let acknowledged = record.find("RecordAck::Recorded").unwrap();
        assert!(custody < acknowledged, "rootd may see admission only after cancellation custody exists");
    }

    /// The broker loop must not perform the launch's storage reads.
    ///
    /// `begin_tracked_launch` runs on the loop that is the console's only
    /// receiver; the worker exists so the blocking calls do not. The acceptance
    /// contract is the easiest one to put back by accident, because it looks
    /// like a cheap entry rewrite and is in fact a DVM-volume read that
    /// deliberately does not cache its failures - so before storaged is up it
    /// repeats once per launch attempt, and it measured 83 ms per attempt when
    /// it ran here.
    #[test]
    fn the_loop_side_of_a_launch_performs_no_storage_read() {
        let source = include_str!("spawn.rs");
        let body = source
            .split_once("pub(super) fn begin_tracked_launch(")
            .expect("the loop-side entry point exists")
            .1;
        let body = body
            .split_once("\n/// Apply whatever the launch worker has reported")
            .expect("it ends before the completion handler")
            .0;
        assert!(
            !body.contains("apply_kvm_acceptance_contract("),
            "the acceptance contract is a storage read and belongs to the worker"
        );
        assert!(
            !body.contains("load_kvm_acceptance_contract("),
            "nor may it be read directly here"
        );
        assert!(
            !body.contains("spawn_exec("),
            "the loader round trip belongs to the worker"
        );
    }

    use std::cell::RefCell;

    use super::{
        admitted_task_weight_micros, bind_then_activate_spawned_process, build_exec_argv,
        cleanup_failed_spawn, parse_kvm_acceptance_contract, smp_qualification_bind_args,
        upsert_env,
    };
    use crate::{
        kvm_smp_qualification::KvmSmpQualificationContract, MAX_UNTRUSTED_TASK_WEIGHT_MICROS,
        UI_SERVER_EXEC_PATH, UI_SERVER_TASK_WEIGHT_MICROS,
    };
    use rustos_user_abi::syscall::SMP_QUALIFICATION_BIND_ABI_VERSION;

    const QUALIFICATION: KvmSmpQualificationContract = KvmSmpQualificationContract {
        workers: 4,
        work_units: 1_000_000,
        deadline_ms: 5_000,
    };

    #[test]
    fn qualification_bind_is_exact_and_precedes_activation() {
        let args = smp_qualification_bind_args(41, QUALIFICATION).expect("valid bind wire");
        assert_eq!(args.abi_version, SMP_QUALIFICATION_BIND_ABI_VERSION);
        assert_eq!(args.target_pid, 41);
        assert_eq!(args.workers, 4);
        assert_eq!(args.work_units, 1_000_000);
        assert_eq!(args.deadline_ms, 5_000);
        assert_eq!(args.flags, 0);
        assert_eq!(args.reserved0, 0);
        assert_eq!(args.reserved1, 0);
        assert_eq!(args.reserved2, 0);
        assert!(smp_qualification_bind_args(0, QUALIFICATION).is_err());
        assert!(smp_qualification_bind_args(-1, QUALIFICATION).is_err());
        assert!(smp_qualification_bind_args(
            41,
            KvmSmpQualificationContract {
                deadline_ms: 5_001,
                ..QUALIFICATION
            }
        )
        .is_err());

        let calls = RefCell::new(Vec::new());
        bind_then_activate_spawned_process(
            41,
            Some(QUALIFICATION),
            |_| Ok(()),
            |pid, contract| {
                assert_eq!((pid, contract), (41, QUALIFICATION));
                calls.borrow_mut().push("bind");
                Ok(())
            },
            |pid| {
                assert_eq!(pid, 41);
                calls.borrow_mut().push("activate");
                Ok(())
            },
        )
        .expect("bind then activate");
        assert_eq!(&*calls.borrow(), &["bind", "activate"]);
    }

    #[test]
    fn qualification_bind_failure_never_activates_the_child() {
        let activation_count = RefCell::new(0_u32);
        let failure = bind_then_activate_spawned_process(
            42,
            Some(QUALIFICATION),
            |_| Ok(()),
            |_, _| Err(libc::EPERM),
            |_| {
                *activation_count.borrow_mut() += 1;
                Ok(())
            },
        )
        .expect_err("bind failure must be terminal");
        assert_eq!(failure.1, libc::EPERM);
        assert_eq!(*activation_count.borrow(), 0);
    }

    #[test]
    fn ordinary_launch_skips_private_bind_and_activates_once() {
        let bind_count = RefCell::new(0_u32);
        let activation_count = RefCell::new(0_u32);
        bind_then_activate_spawned_process(
            43,
            None,
            |_| Ok(()),
            |_, _| {
                *bind_count.borrow_mut() += 1;
                Ok(())
            },
            |pid| {
                assert_eq!(pid, 43);
                *activation_count.borrow_mut() += 1;
                Ok(())
            },
        )
        .expect("ordinary activation");
        assert_eq!(*bind_count.borrow(), 0);
        assert_eq!(*activation_count.borrow(), 1);
    }

    #[test]
    fn catalog_weight_cannot_promote_an_untrusted_program() {
        assert_eq!(
            admitted_task_weight_micros("apps/shell/shell.elf", u64::MAX),
            MAX_UNTRUSTED_TASK_WEIGHT_MICROS
        );
    }

    #[test]
    fn private_acceptance_contract_is_exact_and_boolean() {
        let contract = parse_kvm_acceptance_contract(
            "contract=rustos-kvm-acceptance-v1\nui_profile=1\nnetwork_exercise=0\n",
        )
        .expect("valid private acceptance contract");
        assert!(contract.ui_profile);
        assert!(!contract.network_exercise);
        assert!(!contract.google_ping);
        assert!(parse_kvm_acceptance_contract("ui_profile=1\nnetwork_exercise=0\n").is_none());
        assert!(parse_kvm_acceptance_contract(
            "contract=rustos-kvm-acceptance-v1\nui_profile=yes\nnetwork_exercise=0\n"
        )
        .is_none());
    }

    #[test]
    fn ui_pixel_probe_key_is_optional_exact_and_unique() {
        let base = "contract=rustos-kvm-acceptance-v1\nui_profile=0\nnetwork_exercise=0\n";
        assert!(!parse_kvm_acceptance_contract(base).unwrap().ui_pixel_probe);
        assert!(parse_kvm_acceptance_contract(&format!("{base}ui_pixel_probe=1\n")).unwrap().ui_pixel_probe);
        assert!(!parse_kvm_acceptance_contract(&format!("{base}ui_pixel_probe=0\n")).unwrap().ui_pixel_probe);
        for suffix in ["ui_pixel_probe=yes\n", "ui_pixel_probe=1\nui_pixel_probe=1\n"] {
            assert!(parse_kvm_acceptance_contract(&format!("{base}{suffix}")).is_none());
        }
    }

    #[test]
    fn net_bench_contract_is_opt_in_unique_and_requires_network_exercise() {
        let network = "contract=rustos-kvm-acceptance-v1\nui_profile=0\nnetwork_exercise=1\ngoogle_ping=0\n";
        assert!(!parse_kvm_acceptance_contract(network).unwrap().net_bench);
        assert!(parse_kvm_acceptance_contract(&format!("{network}net_bench=1\n")).unwrap().net_bench);
        assert!(!parse_kvm_acceptance_contract(&format!("{network}net_bench=0\n")).unwrap().net_bench);
        for suffix in ["net_bench=yes\n", "net_bench=1\nnet_bench=1\n"] {
            assert!(parse_kvm_acceptance_contract(&format!("{network}{suffix}")).is_none());
        }
        let offline = "contract=rustos-kvm-acceptance-v1\nui_profile=0\nnetwork_exercise=0\n";
        assert!(parse_kvm_acceptance_contract(&format!("{offline}net_bench=1\n")).is_none());
    }

    #[test]
    fn offline_dvm_tcp_peer_requires_one_canonical_bench_contract() {
        let base = "contract=rustos-kvm-acceptance-v1\nui_profile=0\nnetwork_exercise=1\n";
        let peer = "dvm_tcp_peer=43122:00000000000000ab\n";
        assert!(parse_kvm_acceptance_contract(&format!("{base}{peer}")).is_none());
        let base = format!("{base}net_bench=1\n");
        assert_eq!(parse_kvm_acceptance_contract(&format!("{base}{peer}")).unwrap().dvm_tcp_peer, Some((43122, 0xab)));
        for suffix in ["dvm_tcp_peer=0:00000000000000ab\n", "dvm_tcp_peer=65536:00000000000000ab\n",
            "dvm_tcp_peer=43122:ab\n", "dvm_tcp_peer=43122:0000000000000000\n"] {
            assert!(parse_kvm_acceptance_contract(&format!("{base}{suffix}")).is_none());
        }
        assert!(parse_kvm_acceptance_contract(&format!("{base}{peer}{peer}")).is_none());
    }

    #[test]
    fn google_ping_contract_is_opt_in_and_requires_network_exercise() {
        let base = "contract=rustos-kvm-acceptance-v1\nui_profile=0\nnetwork_exercise=1\n";
        assert!(!parse_kvm_acceptance_contract(base).unwrap().google_ping);
        assert!(!parse_kvm_acceptance_contract(&format!("{base}google_ping=0\n")).unwrap().google_ping);
        assert!(parse_kvm_acceptance_contract(&format!("{base}google_ping=1\n")).unwrap().google_ping);
        for suffix in ["google_ping=yes\n", "google_ping=1\ngoogle_ping=1\n", "google_ping=0\ngoogle_ping=1\n"] {
            assert!(parse_kvm_acceptance_contract(&format!("{base}{suffix}")).is_none());
        }
        assert!(parse_kvm_acceptance_contract("contract=rustos-kvm-acceptance-v1\nui_profile=0\nnetwork_exercise=0\ngoogle_ping=1\n").is_none());
    }

    #[test]
    fn acceptance_environment_replaces_manifest_default_once() {
        let mut env = vec![String::from("RUSTOS_UI_PROFILE=0"), String::from("A=1")];
        upsert_env(&mut env, "RUSTOS_UI_PROFILE=1");
        assert_eq!(
            env.iter()
                .filter(|value| value.starts_with("RUSTOS_UI_PROFILE="))
                .count(),
            1
        );
        assert!(env.iter().any(|value| value == "RUSTOS_UI_PROFILE=1"));
    }

    #[test]
    fn only_the_exact_ui_server_path_receives_system_weight() {
        assert_eq!(
            admitted_task_weight_micros(UI_SERVER_EXEC_PATH, 1),
            UI_SERVER_TASK_WEIGHT_MICROS
        );
        assert_eq!(
            admitted_task_weight_micros("services/uiserver/uiserver.elf.bak", 2_000),
            MAX_UNTRUSTED_TASK_WEIGHT_MICROS
        );
    }

    #[test]
    fn build_exec_argv_defaults_to_exec_path() {
        let argv = build_exec_argv("apps/demo/demo.elf", &[]).expect("valid default argv");
        assert_eq!(argv.len(), 1);
        assert_eq!(argv[0].to_str().unwrap(), "apps/demo/demo.elf");
    }

    #[test]
    fn build_exec_argv_rejects_invalid_input_instead_of_substituting_a_path() {
        assert_eq!(
            build_exec_argv("apps/demo\0demo.elf", &[]),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn failed_spawn_cleanup_accepts_only_exact_retirement_or_esrch() {
        let mut retired = 0;
        assert_eq!(
            cleanup_failed_spawn(77, |pid| {
                retired = pid;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(retired, 77);
        assert_eq!(cleanup_failed_spawn(78, |_| Err(libc::ESRCH)), Ok(()));
        assert_eq!(
            cleanup_failed_spawn(79, |_| Err(libc::EPERM)),
            Err(libc::EPERM)
        );
        assert_eq!(cleanup_failed_spawn(0, |_| Ok(())), Err(libc::EINVAL));
    }

    /// R5: a nested call is granted only what is left of the transaction.
    #[test]
    fn nested_calls_spend_only_the_remaining_deadline() {
        let hard = rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS;
        let now = runtime_control::monotonic_nanos().unwrap();
        // No transaction deadline (cleanup): the fixed hard limit.
        assert_eq!(super::bounded_timeout_ms(None), Ok(hard));
        // Plenty left: still capped by the hard limit, never raised.
        assert_eq!(super::bounded_timeout_ms(Some(now + 10 * hard * 1_000_000)), Ok(hard));
        // Little left: the call gets no more than that.
        let short = super::bounded_timeout_ms(Some(now + 40_000_000)).unwrap();
        assert!(short > 0 && short <= 40, "granted {short} ms of a 40 ms remainder");
        // Spent: refused rather than started with a fresh budget.
        assert_eq!(super::bounded_timeout_ms(Some(now.saturating_sub(1))), Err(libc::ETIMEDOUT));
        // And the remainder shrinks as the transaction ages.
        let deadline = now + 200_000_000;
        let first = super::bounded_timeout_ms(Some(deadline)).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(60));
        let second = super::bounded_timeout_ms(Some(deadline)).unwrap();
        assert!(second + 40 <= first, "remaining must fall with elapsed time: {first} -> {second}");
    }

    #[test]
    fn a_quiet_broker_waits_the_backstop_and_every_owned_deadline_shortens_it() {
        let now = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        let state = crate::BrokerState::default();
        // Nothing owed: the ceiling, and never a polling interval.
        assert_eq!(super::next_idle_delay(&state, None), crate::IDLE_BACKSTOP);

        // A watcher the broker parked owes its reply by its deadline.
        let delay = super::next_idle_delay(&state, Some(now + ms(40)));
        assert!(delay <= ms(40) && delay > std::time::Duration::ZERO);

        // The terminate worker's recreation backoff is a deadline the broker set.
        let mut state = crate::BrokerState::default();
        state.terminate_worker = None;
        state.terminate_worker_retry_at = Some(now + ms(25));
        assert!(super::next_idle_delay(&state, None) <= ms(25));

        // The launch worker's, likewise, but only while it is absent.
        let mut state = crate::BrokerState::default();
        state.launch_worker_retry_at = Some(now + ms(30));
        assert!(state.launch_worker.is_some() || super::next_idle_delay(&state, None) <= ms(30));
    }

    #[test]
    fn a_lapsed_retry_deadline_never_collapses_the_idle_wait() {
        let mut state = crate::BrokerState::default();
        let now = std::time::Instant::now();
        // A permanently failed or dependency-blocked launch keeps the deadline
        // of its last transient failure forever.
        state
            .retry_after
            .insert(String::from("stale.desktop"), now - std::time::Duration::from_secs(1));
        assert_eq!(
            super::next_idle_delay(&state, None),
            crate::IDLE_BACKSTOP
        );
        state.retry_after.insert(
            String::from("soon.desktop"),
            now + std::time::Duration::from_millis(3),
        );
        let delay = super::next_idle_delay(&state, None);
        assert!(delay > std::time::Duration::ZERO && delay <= std::time::Duration::from_millis(3));
    }
