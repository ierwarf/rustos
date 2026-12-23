use super::*;
use crate::launch_worker::{LaunchCalls, LaunchProgress};
use std::thread;

fn entry() -> LaunchEntry {
    LaunchEntry {
        package_id: String::from("pkg"),
        desktop_file_id: String::from("app.desktop"),
        display_name: String::from("App"),
        exec: String::from("app.elf"),
        runtime_deps: Vec::new(),
        restart: false,
        weight_micros: 100,
        logical_admin: false,
        console_hosted: false,
        args: Vec::new(),
        env: Vec::new(),
        application_request: runtime_control::ApplicationRequest::NONE,
        private_smp_qualification: None,
    }
}

fn state_with_worker() -> BrokerState {
    BrokerState {
        launches: crate::launch_pool::LaunchPool::new(LaunchCalls {
            spawn: |_, _, _| Ok(41),
            charge_session: |_, _, _| Ok(()),
            report_lease: |_, _, _| Ok(()),
            bind_and_activate: |_, _, _| panic!("a timed-out or duplicate child cannot activate"),
            await_endpoint: |_, _| panic!("an unactivated child has no endpoint"),
            retire: |pid, _| assert_eq!(pid, 41),
        }),
        ..BrokerState::default()
    }
}

fn wait_for_progress(state: &mut BrokerState) -> LaunchProgress {
    let deadline = Instant::now()
        + Duration::from_millis(IPC_BOOT_CONTROL_HARD_LIMIT_MS)
        + Duration::from_secs(2);
    loop {
        if let Some(Event::Progress(id, progress)) = state.launches.poll() {
            assert_eq!(id, LaunchId(1));
            return progress;
        }
        assert!(Instant::now() < deadline, "the worker reports progress");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn timeout_completion_removes_the_exact_record_even_after_a_late_ack() {
    let mut state = state_with_worker();
    begin_tracked_launch(&mut state, entry()).expect("launch begins");
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&mut state) else {
        panic!("the suspended child is reported");
    };
    assert_eq!(pid, 41);

    // Stall the broker beyond the real ACK budget, then apply its queued
    // Spawned and Finished messages in their original FIFO order.
    let LaunchProgress::Finished {
        pid: finished_pid,
        result,
    } = wait_for_progress(&mut state)
    else {
        panic!("the worker times out while the broker is stalled");
    };
    assert_eq!(finished_pid, Some(41));
    assert_eq!(result, Err(libc::ETIMEDOUT));
    record_spawned_launch(&mut state, LaunchId(1), pid, record_ack);
    assert!(
        state.running.contains_key(&41),
        "the late Spawned was recorded"
    );
    assert_eq!(
        state.launches.active().next().unwrap().recorded_pid,
        Some(41)
    );

    finish_tracked_launch(&mut state, LaunchId(1), finished_pid, result);
    assert!(
        !state.running.contains_key(&41),
        "no retired child record survives"
    );
    assert!(
        state.launches.active().next().is_none(),
        "the launch slot is released"
    );
    assert!(state.retry_after.contains_key("app.desktop"));
    assert_eq!(state.launch_failure_counts.get("app.desktop"), Some(&1));
    assert!(!state.launched_once.contains("pkg"));
}

#[test]
fn duplicate_completion_preserves_the_record_the_launch_did_not_insert() {
    let mut state = state_with_worker();
    state.running.insert(
        41,
        RunningProcess {
            pending_launch: None,
            pid: 41,
            package_id: String::from("original"),
            desktop_file_id: String::from("original.desktop"),
            display_name: String::from("Original"),
            exec: String::from("original.elf"),
            session_handle: 0,
            restart: false,
            logical_admin: false,
        },
    );
    begin_tracked_launch(&mut state, entry()).expect("launch begins");
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&mut state) else {
        panic!("the suspended child is reported");
    };
    record_spawned_launch(&mut state, LaunchId(1), pid, record_ack);
    assert_eq!(state.launches.active().next().unwrap().recorded_pid, None);
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&mut state) else {
        panic!("the duplicate is refused");
    };
    assert_eq!(pid, Some(41));
    assert_eq!(result, Err(libc::EOWNERDEAD));
    finish_tracked_launch(&mut state, LaunchId(1), pid, result);
    assert_eq!(state.running.get(&41).unwrap().package_id, "original");
    assert_eq!(state.permanent_launch_failures["app.desktop"], libc::EOWNERDEAD);
    assert!(state.launches.active().next().is_none());
}

#[test]
fn rpc_launch_is_not_committed_until_worker_finishes_and_is_replayable() {
    use crate::runtime_transactions::Outcome;
    use crate::{OP_REQUEST_LAUNCH_PATH, RuntimeRequest};
    for (exec, completed_once) in [("app.elf", true), ("services/daemon/daemon.elf", false)] {
        let mut state = BrokerState {
            launches: crate::launch_pool::LaunchPool::new(LaunchCalls {
                spawn: |_, _, _| Ok(41),
                charge_session: |_, _, _| Ok(()),
                report_lease: |_, _, _| Ok(()),
                bind_and_activate: |_, _, _| Ok(()),
                await_endpoint: |_, _| Ok(()),
                retire: |_, _| {},
            }),
            ..BrokerState::default()
        };
        let now = runtime_control::monotonic_nanos().unwrap();
        let request = RuntimeRequest {
            op: OP_REQUEST_LAUNCH_PATH,
            transaction_id_hi: now,
            transaction_id_lo: 1,
            transaction_deadline_ns: now + 2_000_000_000,
            ..RuntimeRequest::default()
        };
        let (key, outcome, fresh) = state
            .runtime_transactions
            .admit(42, request, now, false)
            .unwrap();
        assert!(fresh);
        assert_eq!(outcome, Outcome::Queued);
        let mut launch = entry();
        launch.exec = exec.into();
        begin_rpc_launch(
            &mut state,
            launch,
            key,
            Instant::now() + Duration::from_secs(2),
            request.transaction_deadline_ns,
        )
        .unwrap();
        assert!(matches!(wait_for_progress(&mut state), LaunchProgress::Started));
        state.runtime_transactions.finish(key, Outcome::Admitted);
        let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&mut state) else {
            panic!("spawned")
        };
        assert_eq!(
            state
                .runtime_transactions
                .admit(42, request, now + 1, true)
                .unwrap()
                .1,
            Outcome::Admitted
        );
        record_spawned_launch(&mut state, LaunchId(1), pid, record_ack);
        let LaunchProgress::Finished { pid, result } = wait_for_progress(&mut state) else {
            panic!("finished")
        };
        finish_tracked_launch(&mut state, LaunchId(1), pid, result);
        let (_, outcome, fresh) = state
            .runtime_transactions
            .admit(42, request, now + 3_000_000_000, true)
            .unwrap();
        assert_eq!(outcome, Outcome::Finished(Ok(())));
        assert!(!fresh);
        assert_eq!(state.launched_once.contains("pkg"), completed_once);
        assert!(
            !state.running.get(&41).unwrap().restart,
            "RPC service restart custody must not move back into runtimed"
        );
        state.running.remove(&41);
        assert_eq!(
            crate::catalog::runtime_deps_satisfied(
                &[String::from("pkg")],
                &crate::catalog::running_packages(&state),
                &state.launched_once,
            ),
            completed_once,
            "only committed one-shots satisfy dependencies after exit"
        );
    }
}

#[test]
fn reaped_before_finish_keeps_restart_backoff() {
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(LaunchCalls {
            spawn: |_, _, _| Ok(41),
            charge_session: |_, _, _| Ok(()),
            report_lease: |_, _, _| Ok(()),
            bind_and_activate: |_, _, _| Ok(()),
            await_endpoint: |_, _| Ok(()),
            retire: |_, _| {},
        }),
        ..BrokerState::default()
    };
    begin_tracked_launch(&mut state, LaunchEntry { restart: true, ..entry() }).unwrap();
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&mut state) else { panic!() };
    record_spawned_launch(&mut state, LaunchId(1), pid, record_ack);
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&mut state) else { panic!() };
    assert_eq!(result, Ok(()));
    apply_terminal_batch(&mut state, exit_watch::ExitBatch {
        exited: vec![(exit_watch::WatchIdentity { pid: 41, generation: 7 }, 0)],
        more: false,
    });
    let deadline = state.retry_after["app.desktop"];
    finish_tracked_launch(&mut state, LaunchId(1), pid, result);
    assert_eq!(state.retry_after["app.desktop"], deadline);
    assert_eq!(state.launch_failure_counts["app.desktop"], 1);
    assert!(!state.running.contains_key(&41));
}

#[test]
fn unknown_automatic_launch_is_held_and_never_automatically_recreated() {
    let launch = entry();
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(LaunchCalls {
            spawn: |_, _, _| Err(libc::EOWNERDEAD),
            charge_session: |_, _, _| unreachable!("no confirmed suspended child"),
            report_lease: |_, _, _| unreachable!("no confirmed suspended child"),
            bind_and_activate: |_, _, _| unreachable!("no confirmed suspended child"),
            await_endpoint: |_, _| unreachable!("no confirmed suspended child"),
            retire: |_, _| unreachable!("no identified child to retire"),
        }),
        launch_entries: vec![launch.clone()],
        ui_ready: true,
        ..BrokerState::default()
    };
    begin_tracked_launch(&mut state, launch).expect("first launch begins");
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&mut state) else {
        panic!("unconfirmed launch has no child record");
    };
    assert_eq!(result, Err(libc::EOWNERDEAD));
    finish_tracked_launch(&mut state, LaunchId(1), pid, result);
    assert_eq!(state.permanent_launch_failures.get("app.desktop"), Some(&libc::EOWNERDEAD));
    assert!(!state.retry_after.contains_key("app.desktop"));
    assert!(!state.launched_once.contains("pkg"));
    assert!(!super::super::socket::ensure_policy_launches(&mut state));
    assert!(state.launches.active().next().is_none());
}

#[test]
fn acceptance_snapshot_is_only_loaded_for_profile_targets() {
    let mut ordinary = entry();
    apply_kvm_acceptance_contract_with(&mut ordinary, || -> Option<KvmAcceptanceContract> {
        panic!("ordinary applications have no private KVM profile");
    });
    assert!(ordinary.env.is_empty());

    for (desktop_id, expected) in [
        ("uiserver.desktop", "RUSTOS_UI_BOOT_TRACE=1"),
        ("wayclick.desktop", "RUSTOS_WAYCLICK_PROFILE=1"),
        ("netprobe.desktop", "RUSTOS_NETPROBE_QEMU=1"),
    ] {
        let mut profile = entry();
        profile.desktop_file_id = desktop_id.into();
        // First attempt finds no mounted volume. The next still reads and
        // applies the profile, rather than treating the miss as permanent.
        apply_kvm_acceptance_contract_with(&mut profile, || None);
        assert!(profile.env.is_empty());
        apply_kvm_acceptance_contract_with(&mut profile, || Some(KvmAcceptanceContract {
            ui_profile: true, network_exercise: true, google_ping: false,
            net_bench: false, dvm_tcp_peer: None, ui_pixel_probe: false,
        }));
        assert!(profile.env.iter().any(|value| value == expected));
    }
}

#[test]
fn refused_child_retirement_holds_outcome_and_attaches_exact_session_refund() {
    const PID: i32 = 762_443;
    let mut launch = entry();
    launch.console_hosted = true;
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(LaunchCalls {
            spawn: |entry, _, _| Ok(if entry.package_id == "sibling" { PID + 1 } else { PID }),
            charge_session: |token, pid, _| {
                if pid == PID + 1 {
                    assert_eq!(token, 2);
                    return Ok(());
                }
                assert_eq!((token, pid), (1, PID));
                Err(libc::ETIMEDOUT) // The charge ACK may have been lost.
            },
            report_lease: |_, _, _| unreachable!("not a UI bootstrap"),
            bind_and_activate: |pid, _, _| {
                assert_eq!(pid, PID + 1, "unknown admission cannot activate");
                Ok(())
            },
            await_endpoint: |_, _| unreachable!("not a UI bootstrap"),
            retire: |pid, _| { assert!(UNRETIRED.record_watched(pid, 7)); },
        }),
        ..BrokerState::default()
    };
    begin_tracked_launch(&mut state, launch).expect("first launch begins");
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&mut state) else {
        panic!("suspended child must be recorded before the charge can run");
    };
    let session = state.launches.active().next().unwrap().session_handle.unwrap();
    record_spawned_launch(&mut state, LaunchId(1), pid, record_ack);
    assert!(state.charged_sessions.contains(&session));
    let key = crate::runtime_transactions::TransactionKey { peer_pid: 1, id_hi: 1, id_lo: 1 };
    for (kind, target) in [(crate::TERMINATE_TARGET_SESSION, session), (crate::TERMINATE_TARGET_PID, PID as u64)] {
        assert_eq!(crate::terminate_worker::begin(&mut state, key, kind, target,
            Instant::now() + Duration::from_secs(1)), Err(libc::EBUSY));
    }
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&mut state) else {
        panic!("failed cleanup must report the child");
    };
    assert_eq!(pid, Some(PID));
    assert_eq!(result, Err(libc::ETIMEDOUT));
    begin_tracked_launch(&mut state, LaunchEntry {
        package_id: "sibling".into(), desktop_file_id: "sibling.desktop".into(),
        console_hosted: true, ..entry()
    }).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while state.launches.active().count() == 2 {
        assert!(Instant::now() < deadline);
        service_launch_worker(&mut state);
        thread::yield_now();
    }
    finish_tracked_launch(&mut state, LaunchId(1), pid, result);
    finish_tracked_launch(&mut state, LaunchId(1), pid, result);
    assert_eq!(state.running[&(PID + 1)].session_handle, 2);
    assert_eq!(state.focused_session_handle, 2);
    assert_eq!(state.charged_sessions, std::collections::BTreeSet::from([2]));
    assert!(!state.charged_sessions.contains(&session));
    assert!(!state.running.contains_key(&PID));
    assert!(!state.retry_after.contains_key("app.desktop"));
    assert_eq!(state.permanent_launch_failures.get("app.desktop"), Some(&libc::EOWNERDEAD));
    // The token reaches the owner that confirms this child's retirement,
    // rather than going to an independent refund on a lost charge ACK.
    assert!(UNRETIRED.await_exit_after_signal(PID));
    assert!(!UNRETIRED.snapshot().contains(&PID));
    assert_eq!(UNRETIRED.retire(PID, None), None);
    assert_eq!(UNRETIRED.retire(PID, Some(6)), None);
    assert_eq!(UNRETIRED.retire(PID, Some(7)), Some(session));
    assert_eq!(UNRETIRED.retire(PID, Some(7)), None);
}

#[test]
fn a_late_failure_cannot_remove_a_successor_or_settle_its_launch() {
    let mut calls = launch_calls();
    calls.spawn = |_, _, _| Ok(71);
    calls.bind_and_activate = |_, _, _| Err(("loader-activate", libc::EIO));
    calls.retire = |_, _| {};
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(calls),
        ..BrokerState::default()
    };
    let first = begin_tracked_launch(&mut state, LaunchEntry { restart: true, ..entry() }).unwrap();
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&mut state) else { panic!() };
    record_spawned_launch(&mut state, first, pid, record_ack);
    let LaunchProgress::Finished { result, .. } = wait_for_progress(&mut state) else { panic!() };
    assert_eq!(result, Err(libc::EIO));
    apply_terminal_batch(&mut state, exit_watch::ExitBatch {
        exited: vec![(exit_watch::WatchIdentity { pid, generation: 1 }, 0)],
        more: false,
    });
    // Simulate a numeric PID collision after the old generation's exact TAKE.
    let second = begin_tracked_launch(&mut state, LaunchEntry {
        package_id: "second".into(), desktop_file_id: "second.desktop".into(), ..entry()
    }).unwrap();
    assert_ne!(first, second);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        assert!(Instant::now() < deadline);
        if let Some(Event::Progress(id, LaunchProgress::Spawned { pid, record_ack })) = state.launches.poll() {
            assert_eq!(id, second);
            record_spawned_launch(&mut state, id, pid, record_ack);
            break;
        }
        thread::yield_now();
    }
    finish_tracked_launch(&mut state, first, Some(pid), result);
    finish_tracked_launch(&mut state, first, Some(pid), Ok(()));
    assert!(owns_record(&state, second, pid));
    assert_eq!(state.launch_failure_counts["app.desktop"], 1);
    assert_eq!(state.launches.active().count(), 1);
    assert!(state.launched_once.is_empty());
    while state.launches.active().next().is_some() {
        assert!(Instant::now() < deadline);
        service_launch_worker(&mut state);
        thread::yield_now();
    }
    assert!(state.running.is_empty());
    assert_eq!(state.launch_failure_counts["second.desktop"], 1);
}

#[test]
fn one_lost_lane_holds_only_its_automatic_intent_and_arms_recovery() {
    let mut calls = launch_calls();
    calls.spawn = |entry, _, _| {
        if entry.package_id == "lost" { return Err(libc::EAGAIN); }
        Ok(91)
    };
    calls.bind_and_activate = |_, _, _| Ok(());
    calls.retire = |_, _| unreachable!();
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(calls),
        ui_ready: true,
        launch_entries: vec![
            LaunchEntry { package_id: "lost".into(), desktop_file_id: "lost.desktop".into(),
                exec: "services/lost".into(), ..entry() },
            LaunchEntry { exec: "services/ok".into(), ..entry() },
        ],
        ..BrokerState::default()
    };
    assert!(crate::socket::ensure_policy_launches(&mut state));
    assert!(crate::socket::ensure_policy_launches(&mut state));
    assert!(!crate::socket::ensure_policy_launches(&mut state));
    assert_eq!(state.launches.active().count(), 2);
    state.launches.disconnect_first_lane();
    let deadline = Instant::now() + Duration::from_secs(2);
    while state.launches.active().next().is_some() {
        assert!(Instant::now() < deadline);
        service_launch_worker(&mut state);
        thread::yield_now();
    }
    assert_eq!(state.permanent_launch_failures.get("lost.desktop"), Some(&libc::EOWNERDEAD));
    assert!(state.running.contains_key(&91));
    assert!(state.launches.has_capacity());
    assert!(state.launches.retry_deadline().is_some());
    assert!(next_idle_delay(&state, None) <= LAUNCH_WORKER_RETRY_BACKOFF);
    assert!(!crate::socket::ensure_policy_launches(&mut state));
}
