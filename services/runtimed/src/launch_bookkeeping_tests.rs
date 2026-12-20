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
        launch_worker: crate::launch_worker::start(LaunchCalls {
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

fn wait_for_progress(state: &BrokerState) -> LaunchProgress {
    let deadline = Instant::now()
        + Duration::from_millis(IPC_BOOT_CONTROL_HARD_LIMIT_MS)
        + Duration::from_secs(2);
    loop {
        if let Some(progress) = state.launch_worker.as_ref().expect("worker starts").poll() {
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
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&state) else {
        panic!("the suspended child is reported");
    };
    assert_eq!(pid, 41);

    // Stall the broker beyond the real ACK budget, then apply its queued
    // Spawned and Finished messages in their original FIFO order.
    let LaunchProgress::Finished {
        pid: finished_pid,
        result,
    } = wait_for_progress(&state)
    else {
        panic!("the worker times out while the broker is stalled");
    };
    assert_eq!(finished_pid, Some(41));
    assert_eq!(result, Err(libc::ETIMEDOUT));
    record_spawned_launch(&mut state, pid, record_ack);
    assert!(
        state.running.contains_key(&41),
        "the late Spawned was recorded"
    );
    assert_eq!(
        state.launch_in_flight.as_ref().unwrap().recorded_pid,
        Some(41)
    );

    finish_tracked_launch(&mut state, finished_pid, result);
    assert!(
        !state.running.contains_key(&41),
        "no retired child record survives"
    );
    assert!(
        state.launch_in_flight.is_none(),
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
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&state) else {
        panic!("the suspended child is reported");
    };
    record_spawned_launch(&mut state, pid, record_ack);
    assert_eq!(state.launch_in_flight.as_ref().unwrap().recorded_pid, None);
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&state) else {
        panic!("the duplicate is retired");
    };
    assert_eq!(pid, Some(41));
    assert_eq!(result, Err(libc::EEXIST));
    finish_tracked_launch(&mut state, pid, result);
    assert_eq!(state.running.get(&41).unwrap().package_id, "original");
    assert!(state.launch_in_flight.is_none());
}

#[test]
fn rpc_launch_is_not_committed_until_worker_finishes_and_is_replayable() {
    use crate::runtime_transactions::Outcome;
    use crate::{OP_REQUEST_LAUNCH_PATH, RuntimeRequest};
    for (exec, completed_once) in [("app.elf", true), ("services/daemon/daemon.elf", false)] {
        let mut state = BrokerState {
            launch_worker: crate::launch_worker::start(LaunchCalls {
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
        assert!(matches!(wait_for_progress(&state), LaunchProgress::Started));
        state.runtime_transactions.finish(key, Outcome::Admitted);
        let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&state) else {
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
        record_spawned_launch(&mut state, pid, record_ack);
        let LaunchProgress::Finished { pid, result } = wait_for_progress(&state) else {
            panic!("finished")
        };
        finish_tracked_launch(&mut state, pid, result);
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
        launch_worker: crate::launch_worker::start(LaunchCalls {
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
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&state) else { panic!() };
    record_spawned_launch(&mut state, pid, record_ack);
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&state) else { panic!() };
    assert_eq!(result, Ok(()));
    crate::session::remove_running_process(&mut state, 41).unwrap();
    crate::socket::schedule_launch_retry(&mut state, "app.desktop", libc::ECHILD);
    let deadline = state.retry_after["app.desktop"];
    finish_tracked_launch(&mut state, pid, result);
    assert_eq!(state.retry_after["app.desktop"], deadline);
    assert_eq!(state.launch_failure_counts["app.desktop"], 1);
}

#[test]
fn unknown_automatic_launch_is_held_and_never_automatically_recreated() {
    let launch = entry();
    let mut state = BrokerState {
        launch_worker: crate::launch_worker::start(LaunchCalls {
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
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&state) else {
        panic!("unconfirmed launch has no child record");
    };
    assert_eq!(result, Err(libc::EOWNERDEAD));
    finish_tracked_launch(&mut state, pid, result);
    assert_eq!(state.permanent_launch_failures.get("app.desktop"), Some(&libc::EOWNERDEAD));
    assert!(!state.retry_after.contains_key("app.desktop"));
    assert!(!state.launched_once.contains("pkg"));
    assert!(!super::super::socket::ensure_policy_launches(&mut state));
    assert!(state.launch_in_flight.is_none());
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
        launch_worker: crate::launch_worker::start(LaunchCalls {
            spawn: |_, _, _| Ok(PID),
            charge_session: |_, pid, _| {
                assert_eq!(pid, PID);
                Err(libc::ETIMEDOUT) // The charge ACK may have been lost.
            },
            report_lease: |_, _, _| unreachable!("not a UI bootstrap"),
            bind_and_activate: |_, _, _| unreachable!("unknown admission cannot activate"),
            await_endpoint: |_, _| unreachable!("not a UI bootstrap"),
            retire: |pid, _| { assert!(UNRETIRED.record_watched(pid, 7)); },
        }),
        ..BrokerState::default()
    };
    begin_tracked_launch(&mut state, launch).expect("first launch begins");
    let LaunchProgress::Spawned { pid, record_ack } = wait_for_progress(&state) else {
        panic!("suspended child must be recorded before the charge can run");
    };
    let session = state.launch_in_flight.as_ref().unwrap().session_handle.unwrap();
    record_spawned_launch(&mut state, pid, record_ack);
    assert!(state.charged_sessions.contains(&session));
    let LaunchProgress::Finished { pid, result } = wait_for_progress(&state) else {
        panic!("failed cleanup must report the child");
    };
    assert_eq!(pid, Some(PID));
    assert_eq!(result, Err(libc::ETIMEDOUT));
    finish_tracked_launch(&mut state, pid, result);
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
