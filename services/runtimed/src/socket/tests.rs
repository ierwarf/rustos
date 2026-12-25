//! Unit tests for `runtimed::socket`.
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::{
    bind_listener, dispatch_request, handle_ready, launch_may_precede_ui_ready,
    launch_retry_backoff, read_request_progress, runtime_request_role_authorized,
    PendingRuntimeClient, RequestReadProgress, RuntimeConnections,
    RuntimePeerCredentials, OP_NOTIFY_READY, OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE,
    OP_SNAPSHOT_RUNNING_PROGRAMS, OP_WATCH_RUNNING_PROGRAMS,
};
use crate::kvm_smp_qualification::{
    inject_kvm_smp_qualification_launch, KvmSmpQualificationContract,
};
use crate::{
    BrokerState, LaunchEntry, RunningProcess, RuntimeRequest, RuntimeResponse,
    DEFAULT_USER_TASK_WEIGHT_MICROS, MAX_LAUNCH_RETRY_BACKOFF,
    PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER, RETRY_BACKOFF, SERVICE_REQUEST_TIMEOUT,
    STORAGE_NOT_READY_RETRY_BACKOFF, UI_SERVER_EXEC_PATH,
};

mod volume_edge {
    use super::super::{schedule_launch_retry_after_dispatch, volume_wait_holds};
    use crate::volume_ready::set_for_test;
    use crate::BrokerState;
    use rustos_svc_runtime::mount_ready::Snapshot;
    use rustos_user_abi::syscall::VFS_MOUNT_READY_ROOT;

    const ID: &str = "chrome.desktop";

    fn state() -> BrokerState {
        BrokerState::default()
    }

    #[test]
    fn eagain_while_vfsd_says_not_mounted_waits_for_the_ready_edge_with_no_timer() {
        set_for_test(Some(Snapshot::new(5, 0, 1)));
        let mut state = state();
        schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(5));
        assert!(!state.retry_after.contains_key(ID), "a timer would be the poll we removed");
        assert!(state.volume_waiting.contains(ID));
        assert!(volume_wait_holds(&mut state.volume_waiting, ID), "still not ready");
        set_for_test(Some(Snapshot::new(6, VFS_MOUNT_READY_ROOT, 2)));
        assert!(!volume_wait_holds(&mut state.volume_waiting, ID), "the edge releases it");
        assert!(state.volume_waiting.is_empty());
        set_for_test(None);
    }

    #[test]
    fn eagain_on_a_ready_volume_is_capacity_and_keeps_the_failure_backoff() {
        set_for_test(Some(Snapshot::new(5, VFS_MOUNT_READY_ROOT, 1)));
        let mut state = state();
        schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(5));
        assert!(state.retry_after.contains_key(ID));
        assert!(state.volume_waiting.is_empty());
        set_for_test(None);
    }

    #[test]
    fn a_refusal_that_predates_the_ready_verdict_is_eligible_at_once() {
        set_for_test(Some(Snapshot::new(7, VFS_MOUNT_READY_ROOT, 2)));
        let mut state = state();
        schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(6));
        assert!(state.retry_after.is_empty() && state.volume_waiting.is_empty());
        set_for_test(None);
    }

    #[test]
    fn other_errors_and_a_dead_feed_keep_their_timers() {
        set_for_test(Some(Snapshot::new(5, 0, 1)));
        let mut state = state();
        schedule_launch_retry_after_dispatch(&mut state, ID, libc::EIO, Some(5));
        assert!(state.retry_after.contains_key(ID), "only EAGAIN is explained by the volume");
        set_for_test(None);
        let mut state = self::state();
        schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(0));
        assert!(state.retry_after.contains_key(ID), "no verdict is not a not-ready verdict");
    }

    #[test]
    fn losing_the_feed_never_strands_a_waiting_launch() {
        set_for_test(Some(Snapshot::new(5, 0, 1)));
        let mut state = state();
        schedule_launch_retry_after_dispatch(&mut state, ID, libc::EAGAIN, Some(5));
        set_for_test(None);
        assert!(!volume_wait_holds(&mut state.volume_waiting, ID));
    }
}

#[test]
fn a_running_program_response_coalesces_header_and_payload_into_one_write() {
    #[derive(Default)]
    struct Capture {
        calls: usize,
        bytes: Vec<u8>,
    }
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.calls += 1;
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    let mut program = runtime_control::RuntimeRunningProgram::default();
    program.pid = 41;
    program.session_handle = 7;
    let mut output = Capture::default();
    super::write_running_programs(&mut output, OP_WATCH_RUNNING_PROGRAMS, &[program]).unwrap();
    let header = RuntimeResponse {
        version: PROTOCOL_VERSION,
        op: OP_WATCH_RUNNING_PROGRAMS,
        status: 0,
        count: 1,
    };
    let header_bytes = crate::util::as_bytes(&header);
    assert_eq!(output.calls, 1);
    assert_eq!(&output.bytes[..header_bytes.len()], header_bytes);
    assert_eq!(&output.bytes[header_bytes.len()..], crate::util::as_bytes(&program));
}

#[test]
fn failed_mutation_reply_keeps_the_terminal_outcome_for_query() {
    let mut state = BrokerState::default();
    let now = runtime_control::monotonic_nanos().unwrap();
    let request = RuntimeRequest {
        op: OP_REQUEST_TERMINATE,
        target_kind: crate::TERMINATE_TARGET_PID,
        target_value: u64::MAX,
        transaction_id_hi: now,
        transaction_id_lo: 1,
        transaction_deadline_ns: now + 1_000_000_000,
        deadline_ns: now + 1_000_000_000,
        ..RuntimeRequest::default()
    };
    let (stream, peer) = UnixStream::pair().unwrap();
    drop(peer);
    let mut client = PendingRuntimeClient {
        stream,
        peer: RuntimePeerCredentials { pid: 42 },
        request,
        bytes_read: 0,
        deadline: Instant::now() + Duration::from_secs(1),
        permit: None,
    };
    super::service_mutation(&mut client, &mut state, now, &mut VecDeque::new());
    let (_, outcome, fresh) = state
        .runtime_transactions
        .admit(42, request, now + 1, true)
        .unwrap();
    assert_eq!(
        outcome,
        crate::runtime_transactions::Outcome::Finished(Err(libc::EINVAL))
    );
    assert!(!fresh);
}

#[test]
fn rpc_launch_preserves_transaction_deadline_past_short_socket_attempt_timeout() {
    static OBSERVED_DEADLINE_NS: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    OBSERVED_DEADLINE_NS.store(0, std::sync::atomic::Ordering::Relaxed);
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(crate::launch_worker::LaunchCalls {
            spawn: |_, _, deadline_ns| {
                OBSERVED_DEADLINE_NS.store(
                    deadline_ns.unwrap_or(0),
                    std::sync::atomic::Ordering::Relaxed,
                );
                Err(libc::ENOENT)
            },
            charge_session: |_, _, _| Ok(()),
            report_lease: |_, _, _| Ok(()),
            bind_and_activate: |_, _, _| Ok(()),
            await_endpoint: |_, _| Ok(()),
            retire: |_, _| {},
        }),
        ..BrokerState::default()
    };
    state.programs.insert(
        String::from("chrome.desktop"),
        crate::ProgramMetadata {
            package_id: String::from("chrome"),
            desktop_file_id: String::from("chrome.desktop"),
            display_name: String::from("Google Chrome"),
            exec: String::from("/apps/chrome/chrome"),
            startup: runtime_control::StartupMode::None,
            weight_micros: DEFAULT_USER_TASK_WEIGHT_MICROS,
            logical_admin: false,
            console_hosted: false,
            args: vec![String::from("/apps/chrome/chrome")],
            env: Vec::new(),
            runtime_deps: Vec::new(),
            application_request: runtime_control::ApplicationRequest::NONE,
        },
    );
    let now = runtime_control::monotonic_nanos().unwrap();
    let mut request = RuntimeRequest {
        version: PROTOCOL_VERSION,
        op: OP_REQUEST_LAUNCH_PATH,
        target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
        transaction_id_hi: now,
        transaction_id_lo: 1,
        transaction_deadline_ns: now + super::MAX_TRANSACTION_LIFETIME_NS,
        deadline_ns: now + 5_000_000_000,
        ..RuntimeRequest::default()
    };
    let target = b"chrome.desktop";
    request.text_len = target.len() as u32;
    request.text[..target.len()].copy_from_slice(target);
    let (peer, server) = UnixStream::pair().unwrap();
    let mut client = PendingRuntimeClient {
        stream: server,
        peer: RuntimePeerCredentials { pid: 42 },
        request,
        bytes_read: 0,
        deadline: Instant::now() + Duration::from_secs(5),
        permit: None,
    };
    super::service_mutation(&mut client, &mut state, now, &mut VecDeque::new());
    drop(client);
    let mut reply = peer;
    assert_eq!(read_ack(&mut reply).status, -libc::EINPROGRESS);

    let wait_until = Instant::now() + Duration::from_secs(2);
    while OBSERVED_DEADLINE_NS.load(std::sync::atomic::Ordering::Relaxed) == 0 {
        assert!(Instant::now() < wait_until, "worker must run");
        std::thread::sleep(Duration::from_millis(2));
    }
    let observed = OBSERVED_DEADLINE_NS.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        observed >= now + 120_000_000_000,
        "background launch job must inherit the transaction budget rather than the 5s socket attempt deadline (observed delta={}ns)",
        observed.saturating_sub(now),
    );
}

fn test_program(package: &str, deps: Vec<String>) -> crate::ProgramMetadata {
    crate::ProgramMetadata {
        package_id: package.to_owned(),
        desktop_file_id: format!("{package}.desktop"),
        display_name: package.to_owned(),
        exec: format!("/apps/{package}/{package}"),
        startup: runtime_control::StartupMode::None,
        weight_micros: DEFAULT_USER_TASK_WEIGHT_MICROS,
        logical_admin: false,
        console_hosted: false,
        args: Vec::new(),
        env: Vec::new(),
        runtime_deps: deps,
        application_request: runtime_control::ApplicationRequest::NONE,
    }
}

#[test]
fn a_stalled_launch_does_not_block_an_independent_rpc_or_admit_a_duplicate() {
    use super::{Outcome, TransactionKey};
    use std::sync::{Condvar, Mutex};

    static RELEASE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    static SPAWNS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let mut calls = crate::spawn::launch_calls();
    calls.spawn = |entry, _, _| {
        SPAWNS.lock().unwrap().push(entry.package_id.clone());
        Ok(match entry.package_id.as_str() {
            "slow" => 101,
            "fast" => 102,
            "next" => 103,
            "dependent" => 104,
            _ => unreachable!(),
        })
    };
    calls.bind_and_activate = |pid, _, _| {
        if pid == 101 {
            let (lock, ready) = &RELEASE;
            let (released, _) = ready.wait_timeout_while(
                lock.lock().unwrap(), Duration::from_secs(10), |released| !*released,
            ).unwrap();
            assert!(*released, "the other lane never completed");
        }
        Ok(())
    };
    calls.retire = |_, _| panic!("no launch should fail");
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(calls),
        ..BrokerState::default()
    };
    state.running.insert(42, RunningProcess {
        pending_launch: None, pid: 42, package_id: "admin".into(),
        desktop_file_id: "admin.desktop".into(), display_name: "Admin".into(),
        exec: "/admin".into(), session_handle: 0, restart: false, logical_admin: true,
    });
    let (_, mut connections) = test_connections();
    let now = runtime_control::monotonic_nanos().unwrap();
    let key = |id_lo| TransactionKey { peer_pid: 42, id_hi: now, id_lo };
    let deadline = Instant::now() + Duration::from_secs(5);
    for (id, name) in [(1, "slow"), (1, "slow"), (2, "fast"), (3, "dependent"), (4, "next")] {
        let deps = if name == "dependent" { vec!["slow".into()] } else { vec![] };
        let program = test_program(name, deps);
        let target = program.desktop_file_id.clone();
        state.programs.insert(target.clone(), program);
        let mut request = RuntimeRequest {
            op: OP_REQUEST_LAUNCH_PATH, target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
            transaction_id_hi: now, transaction_id_lo: id,
            transaction_deadline_ns: now + 10_000_000_000,
            text_len: target.len() as u32, ..RuntimeRequest::default()
        };
        request.text[..target.len()].copy_from_slice(target.as_bytes());
        let (mut remote, stream) = UnixStream::pair().unwrap();
        let mut client = PendingRuntimeClient {
            stream, request, peer: RuntimePeerCredentials { pid: 42 },
            bytes_read: 0, deadline, permit: None,
        };
        super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
        assert_eq!(read_ack(&mut remote).status, -libc::EINPROGRESS);
    }
    assert_eq!(state.launches.active().count(), 2);
    assert_eq!(connections.launch_queue.len(), 2);
    assert!(!state.launches.has_capacity());
    let done = Some(Outcome::Finished(Ok(())));
    while state.runtime_transactions.outcome(key(4)) != done || !state.running.contains_key(&101) {
        assert!(Instant::now() < deadline, "independent launch stalled");
        crate::spawn::service_launch_worker(&mut state);
        super::service_queued_rpc_launches(&mut connections, &mut state);
        std::thread::yield_now();
    }
    assert_eq!(state.runtime_transactions.outcome(key(1)), Some(Outcome::Admitted));
    assert_eq!(state.runtime_transactions.outcome(key(2)), done);
    assert_eq!(state.runtime_transactions.outcome(key(3)), Some(Outcome::Queued));
    assert_eq!(connections.launch_queue.len(), 1);
    assert!(!crate::catalog::running_packages(&state).contains("slow"));
    assert!(!state.running.wire().programs.iter().any(|p| p.pid == 101));
    *RELEASE.0.lock().unwrap() = true;
    RELEASE.1.notify_one();
    while state.runtime_transactions.outcome(key(3)) != done {
        assert!(Instant::now() < deadline, "dependency did not resume");
        crate::spawn::service_launch_worker(&mut state);
        super::service_queued_rpc_launches(&mut connections, &mut state);
        std::thread::yield_now();
    }
    assert_eq!(state.runtime_transactions.outcome(key(1)), done);
    assert!(state.running.wire().programs.iter().any(|p| p.pid == 101));
    let mut spawned = SPAWNS.lock().unwrap().clone();
    spawned.sort();
    assert_eq!(spawned, ["dependent", "fast", "next", "slow"]);
}

#[test]
fn a_launch_missing_its_dependency_waits_and_resumes_when_the_dependency_appears() {
    use super::Outcome;
    let (_, mut connections) = test_connections();
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(crate::launch_worker::LaunchCalls {
            spawn: |_, _, _| Err(libc::ENOENT),
            charge_session: |_, _, _| Ok(()),
            report_lease: |_, _, _| Ok(()),
            bind_and_activate: |_, _, _| Ok(()),
            await_endpoint: |_, _| Ok(()),
            retire: |_, _| {},
        }),
        ..BrokerState::default()
    };
    state.programs.insert(
        String::from("app.desktop"),
        test_program("app", vec![String::from("base")]),
    );
    let now = runtime_control::monotonic_nanos().unwrap();
    let mut request = RuntimeRequest {
        version: PROTOCOL_VERSION,
        op: OP_REQUEST_LAUNCH_PATH,
        target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
        transaction_id_hi: now,
        transaction_id_lo: 7,
        transaction_deadline_ns: now + 60_000_000_000,
        deadline_ns: now + 5_000_000_000,
        ..RuntimeRequest::default()
    };
    request.text_len = b"app.desktop".len() as u32;
    request.text[..b"app.desktop".len()].copy_from_slice(b"app.desktop");
    let (mut remote, stream) = UnixStream::pair().unwrap();
    let mut client = PendingRuntimeClient {
        stream,
        peer: RuntimePeerCredentials { pid: 42 },
        request,
        bytes_read: 0,
        deadline: Instant::now() + Duration::from_secs(5),
        permit: None,
    };
    let key = super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
    assert_eq!(key, None);
    let key = connections.launch_queue.front().unwrap().key;
    // Not an EAGAIN refusal the client must re-ask: the transaction is
    // queued and keeps its identity.
    assert_eq!(read_ack(&mut remote).status, -libc::EINPROGRESS);
    assert_eq!(connections.launch_queue.len(), 1);
    for _ in 0..3 {
        assert!(!super::service_queued_rpc_launches(&mut connections, &mut state));
        assert_eq!(connections.launch_queue.len(), 1);
        assert_eq!(state.runtime_transactions.outcome(key), Some(Outcome::Queued));
    }
    // The dependency's own launch finishing is the producer edge. Host
    // tests cannot authenticate the peer through the service registry, so
    // the resumed entry is finished by authorization; the point is that it
    // is only attempted once the dependency exists, and never as EAGAIN.
    state.launched_once.insert(String::from("base"));
    assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
    assert!(connections.launch_queue.is_empty());
    let outcome = state.runtime_transactions.outcome(key);
    assert!(matches!(outcome, Some(Outcome::Finished(Err(err))) if err != libc::EAGAIN), "{outcome:?}");
}

#[test]
fn a_queued_launch_revalidates_its_current_catalog_dependencies() {
    use super::{Outcome, QueuedRpcLaunch};
    let (_, mut connections) = test_connections();
    let mut state = BrokerState {
        launches: crate::launch_pool::LaunchPool::new(crate::launch_worker::LaunchCalls {
            spawn: |_, _, _| panic!("a stale dependency snapshot cannot authorize launch"),
            charge_session: |_, _, _| unreachable!(),
            report_lease: |_, _, _| unreachable!(),
            bind_and_activate: |_, _, _| unreachable!(),
            await_endpoint: |_, _| unreachable!(),
            retire: |_, _| unreachable!(),
        }),
        ..BrokerState::default()
    };
    state.running.insert(42, crate::RunningProcess {
        pending_launch: None,
        pid: 42, package_id: "requester".into(), desktop_file_id: "requester.desktop".into(),
        display_name: "Requester".into(), exec: "/requester".into(),
        session_handle: 0, restart: false, logical_admin: true,
    });
    state.programs.insert("app.desktop".into(), test_program("app", vec!["new".into()]));
    state.launched_once.insert("old".into());
    let now = runtime_control::monotonic_nanos().unwrap();
    let target = b"app.desktop";
    let mut request = RuntimeRequest {
        op: OP_REQUEST_LAUNCH_PATH,
        target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
        transaction_id_hi: now,
        transaction_id_lo: 1,
        transaction_deadline_ns: now + 5_000_000_000,
        text_len: target.len() as u32,
        ..RuntimeRequest::default()
    };
    request.text[..target.len()].copy_from_slice(target);
    let (key, _, _) = state.runtime_transactions.admit(42, request, now, false).unwrap();
    connections.launch_queue.push_back(QueuedRpcLaunch {
        request,
        peer: RuntimePeerCredentials { pid: 42 },
        key,
        deadline: Instant::now() + Duration::from_secs(5),
        package_id: "app".into(),
        desktop_file_id: "app.desktop".into(),
        runtime_deps: vec!["old".into()],
    });
    assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
    assert_eq!(state.runtime_transactions.outcome(key), Some(Outcome::Finished(Err(libc::EAGAIN))));
    assert!(state.launches.active().next().is_none());
}

#[test]
fn a_launch_waiting_for_a_dependency_never_outlives_its_transaction_deadline() {
    use super::Outcome;
    let (_, mut connections) = test_connections();
    let mut state = BrokerState::default();
    state.programs.insert(
        String::from("app.desktop"),
        test_program("app", vec![String::from("base")]),
    );
    let now = runtime_control::monotonic_nanos().unwrap();
    let mut request = RuntimeRequest {
        version: PROTOCOL_VERSION,
        op: OP_REQUEST_LAUNCH_PATH,
        target_kind: crate::LAUNCH_TARGET_NEW_SESSION,
        transaction_id_hi: now,
        transaction_id_lo: 8,
        transaction_deadline_ns: now + 60_000_000_000,
        deadline_ns: now + 5_000_000_000,
        ..RuntimeRequest::default()
    };
    request.text_len = b"app.desktop".len() as u32;
    request.text[..b"app.desktop".len()].copy_from_slice(b"app.desktop");
    let (_remote, stream) = UnixStream::pair().unwrap();
    let mut client = PendingRuntimeClient {
        stream,
        peer: RuntimePeerCredentials { pid: 42 },
        request,
        bytes_read: 0,
        deadline: Instant::now() + Duration::from_secs(5),
        permit: None,
    };
    super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
    let queued = connections.launch_queue.front_mut().unwrap();
    let key = queued.key;
    queued.deadline = Instant::now();
    assert!(connections.earliest_watch_deadline().is_some());
    assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
    assert_eq!(state.runtime_transactions.outcome(key), Some(Outcome::Finished(Err(libc::ETIMEDOUT))));
}

#[test]
fn malformed_listener_path_is_rejected_before_opening_any_socket() {
    assert_eq!(bind_listener("bad\0path").err(), Some(libc::EINVAL));
}

#[test]
fn dispatch_failure_classifies_prewrite_rejection_separately_from_started_reply() {
    let (mut stream, _peer) = UnixStream::pair().expect("socket pair");
    let mut state = BrokerState::default();
    let denied = RuntimeRequest {
        op: 0,
        target_kind: 0,
        ..RuntimeRequest::default()
    };
    assert_eq!(
        dispatch_request(&mut stream, denied, &mut state),
        Err((libc::EINVAL, false)),
        "policy rejection must still receive a terminal error envelope",
    );
    // Snapshot begins writing immediately. A disconnected peer is used
    // to force an I/O error after the response path is entered.
    drop(_peer);
    let snapshot = RuntimeRequest {
        op: OP_SNAPSHOT_RUNNING_PROGRAMS,
        ..RuntimeRequest::default()
    };
    assert!(
        matches!(
            dispatch_request(&mut stream, snapshot, &mut state),
            Err((_, true))
        ),
        "write failure must never trigger a second reply frame",
    );
}

#[test]
fn only_ui_bootstrap_or_private_smp_qualification_may_launch_before_ui_ready() {
    let ordinary = LaunchEntry {
        package_id: String::from("settings"),
        desktop_file_id: String::from("settings.desktop"),
        display_name: String::from("Settings"),
        exec: String::from("apps/settings/settings.elf"),
        runtime_deps: Vec::new(),
        restart: false,
        weight_micros: DEFAULT_USER_TASK_WEIGHT_MICROS,
        logical_admin: false,
        console_hosted: false,
        args: Vec::new(),
        env: Vec::new(),
        application_request: runtime_control::ApplicationRequest::NONE,
        private_smp_qualification: None,
    };
    assert!(!launch_may_precede_ui_ready(&ordinary));

    let mut ui_server = ordinary.clone();
    ui_server.exec = String::from(UI_SERVER_EXEC_PATH);
    assert!(launch_may_precede_ui_ready(&ui_server));

    let contract = KvmSmpQualificationContract {
        workers: 1,
        work_units: 1_000_000,
        deadline_ms: 5_000,
    };
    let mut entries = Vec::new();
    inject_kvm_smp_qualification_launch(&mut entries, Some(contract))
        .expect("inject exact private launch");
    let private = entries.pop().expect("private launch");
    assert!(launch_may_precede_ui_ready(&private));

    let mut forged = private;
    forged.exec = ordinary.exec;
    assert!(!launch_may_precede_ui_ready(&forged));
}

#[test]
fn partial_background_client_never_busy_waits_the_policy_loop() {
    let (mut sender, receiver) = UnixStream::pair().expect("socket pair");
    sender.set_nonblocking(true).expect("sender nonblocking");
    receiver
        .set_nonblocking(true)
        .expect("receiver nonblocking");
    let request = RuntimeRequest {
        op: OP_SNAPSHOT_RUNNING_PROGRAMS,
        ..RuntimeRequest::default()
    };
    let bytes = crate::util::as_bytes(&request);
    let split = bytes.len() / 2;
    sender
        .write_all(&bytes[..split])
        .expect("first request half");
    let mut client = PendingRuntimeClient {
        stream: receiver,
        peer: RuntimePeerCredentials {
            pid: std::process::id() as i32,
        },
        request: RuntimeRequest::default(),
        bytes_read: 0,
        deadline: Instant::now() + SERVICE_REQUEST_TIMEOUT,
        permit: None,
    };

    assert_eq!(
        read_request_progress(&mut client).expect("partial request"),
        RequestReadProgress::Pending
    );
    assert_eq!(client.bytes_read, split);

    sender
        .write_all(&bytes[split..])
        .expect("second request half");
    assert_eq!(
        read_request_progress(&mut client).expect("complete request"),
        RequestReadProgress::Complete
    );
    assert_eq!(client.request.op, OP_SNAPSHOT_RUNNING_PROGRAMS);
}

/// Build a watch request the way a client would, carrying the digest the
/// caller believes in.
fn watch_client(stream: UnixStream, known_digest: u64, wait_ms: u16) -> PendingRuntimeClient {
    PendingRuntimeClient {
        stream,
        peer: RuntimePeerCredentials {
            pid: std::process::id() as i32,
        },
        request: RuntimeRequest {
            op: OP_WATCH_RUNNING_PROGRAMS,
            target_value: known_digest,
            wait_ms,
            ..RuntimeRequest::default()
        },
        bytes_read: 0,
        deadline: Instant::now() + SERVICE_REQUEST_TIMEOUT,
        permit: None,
    }
}

fn state_running(pids: &[i32]) -> BrokerState {
    let mut state = BrokerState::default();
    for pid in pids {
        state.running.insert(
            *pid,
            RunningProcess {
                pending_launch: None,
                pid: *pid,
                package_id: format!("pkg{pid}"),
                desktop_file_id: format!("pkg{pid}.desktop"),
                display_name: format!("Program {pid}"),
                exec: format!("apps/pkg{pid}/pkg{pid}.elf"),
                session_handle: 0,
                restart: false,
                logical_admin: false,
            },
        );
    }
    state
}

#[test]
fn reused_watch_snapshot_drops_exited_processes_and_refreshes_live_fields() {
    let mut state = state_running(&[12, 11]);
    let original = state.running.wire();
    assert_eq!(original.programs.iter().map(|program| program.pid).collect::<Vec<_>>(), vec![11, 12]);
    assert!(std::ptr::eq(original, state.running.wire()));
    assert_eq!(original.digest, super::running_programs_digest(&original.programs));
    let digest = original.digest;
    state.running.remove(&11);
    let removed = state.running.wire();
    assert_eq!(removed.programs.len(), 1);
    assert_eq!(removed.programs[0].pid, 12);
    assert_ne!(removed.digest, digest);
    let digest = removed.digest;
    state.running.get_mut(&12).unwrap().display_name = String::from("Renamed");
    let changed = state.running.wire();
    assert_eq!(&changed.programs[0].display_name[..7], b"Renamed");
    assert_ne!(changed.digest, digest);
    assert_eq!(changed.digest, super::running_programs_digest(&changed.programs));
    state.running.clear();
    assert!(state.running.wire().programs.is_empty());
}

#[test]
fn cached_running_projection_preserves_wire_capacity_and_order_on_insert() {
    let pids: Vec<i32> = (2..=70).rev().collect();
    let mut state = state_running(&pids);
    assert_eq!(state.running.wire().programs.len(), super::MAX_RUNTIME_PROGRAMS);
    assert_eq!(state.running.wire().programs[0].pid, 2);
    let old = state.running.wire().digest;
    let mut earlier = state.running.get(&2).unwrap().clone();
    earlier.pid = 1;
    state.running.insert(1, earlier);
    let new = state.running.wire();
    assert_eq!(new.programs.len(), super::MAX_RUNTIME_PROGRAMS);
    assert_eq!(new.programs[0].pid, 1);
    assert_eq!(new.programs.last().unwrap().pid, super::MAX_RUNTIME_PROGRAMS as u64);
    assert_ne!(new.digest, old);
    assert_eq!(new.digest, super::running_programs_digest(&new.programs));
}

#[test]
#[ignore = "manual running-watch steady-state microbenchmark"]
fn running_watch_projection_benchmark() {
    const SAMPLES: usize = 4096;
    fn trial(mut work: impl FnMut()) -> [u128; 3] {
        let mut samples = [0; SAMPLES];
        for _ in 0..100 { work(); }
        for sample in &mut samples {
            let start = Instant::now();
            work();
            *sample = start.elapsed().as_nanos();
        }
        samples.sort_unstable();
        [samples[(SAMPLES * 50).div_ceil(100)-1],
         samples[(SAMPLES * 99).div_ceil(100)-1],
         samples[SAMPLES-1]]
    }
    for n in [1_i32, 8, super::MAX_RUNTIME_PROGRAMS as i32] {
        let pids: Vec<_> = (1..=n).collect();
        let state = state_running(&pids);
        let mut scratch = Vec::new();
        for reverse in [false, true] {
            let mut old = || {
                std::hint::black_box(&state.running).project_into(&mut scratch);
                std::hint::black_box(super::running_programs_digest(&scratch));
            };
            let mut cached = || {
                std::hint::black_box(std::hint::black_box(&state.running).wire().digest);
            };
            let (baseline, candidate) = if reverse {
                let c = trial(&mut cached); (trial(&mut old), c)
            } else {
                let b = trial(&mut old); (b, trial(&mut cached))
            };
            eprintln!("runtimed watch entries={n} reversed={reverse} base={baseline:?} cached={candidate:?} ns p50/p99/max");
        }
    }
}

fn peer_has_reply(stream: &UnixStream) -> bool {
    let mut probe = [0_u8; 1];
    stream.set_nonblocking(true).expect("nonblocking probe");
    !matches!(
        (&mut &*stream).read(&mut probe),
        Err(err) if err.kind() == ErrorKind::WouldBlock
    )
}

#[test]
fn a_watch_that_matches_the_running_set_is_held_rather_than_answered() {
    let state = state_running(&[11, 12]);
    let digest = super::running_programs_digest(&state.running.wire().programs);
    let (peer, server) = UnixStream::pair().expect("socket pair");
    let mut watchers = VecDeque::new();

    super::begin_running_program_watch(
        watch_client(server, digest, 1_000),
        &state,
        &mut watchers,
    );

    assert_eq!(watchers.len(), 1, "a matching watch must be retained");
    assert!(
        !peer_has_reply(&peer),
        "holding the reply is the whole point; answering it restores the poll"
    );
}

#[test]
fn a_watch_holding_a_stale_digest_is_answered_without_parking() {
    let state = state_running(&[11]);
    let (peer, server) = UnixStream::pair().expect("socket pair");
    let mut watchers = VecDeque::new();

    super::begin_running_program_watch(watch_client(server, 0, 1_000), &state, &mut watchers);

    assert!(watchers.is_empty(), "a ready answer must never park");
    assert!(peer_has_reply(&peer));
}

#[test]
fn a_change_to_the_running_set_answers_every_parked_watch() {
    let mut state = state_running(&[11]);
    let digest = super::running_programs_digest(&state.running.wire().programs);
    let (_acceptor, mut connections) = test_connections();
    let peers = (0..3)
        .map(|_| {
            let (peer, server) = UnixStream::pair().expect("socket pair");
            super::begin_running_program_watch(
                watch_client(server, digest, 60_000),
                &state,
                &mut connections.watchers,
            );
            peer
        })
        .collect::<Vec<_>>();
    assert_eq!(connections.watchers.len(), 3);
    assert!(
        !super::service_running_program_watchers(&mut connections, &state),
        "an unchanged set owes nobody an answer"
    );

    state = state_running(&[11, 12]);
    assert!(super::service_running_program_watchers(
        &mut connections,
        &state
    ));
    assert!(connections.watchers.is_empty());
    for peer in &peers {
        assert!(peer_has_reply(peer));
    }
}

#[test]
fn an_expired_park_re_arms_the_watcher_instead_of_holding_it_forever() {
    let state = state_running(&[11]);
    let digest = super::running_programs_digest(&state.running.wire().programs);
    let (_acceptor, mut connections) = test_connections();
    let (peer, server) = UnixStream::pair().expect("socket pair");
    // A zero budget is the shortest legal park: the caller is told nothing
    // changed rather than left unable to distinguish that from a hang.
    super::begin_running_program_watch(
        watch_client(server, digest, 0),
        &state,
        &mut connections.watchers,
    );
    assert_eq!(connections.watchers.len(), 1);

    assert!(super::service_running_program_watchers(
        &mut connections,
        &state
    ));
    assert!(connections.watchers.is_empty());
    assert!(peer_has_reply(&peer));
}

#[test]
fn the_watcher_budget_degrades_to_an_immediate_answer_rather_than_pinning_descriptors() {
    let state = state_running(&[11]);
    let digest = super::running_programs_digest(&state.running.wire().programs);
    let mut watchers = VecDeque::new();
    let _held = (0..super::MAX_RUNTIME_WATCHERS)
        .map(|_| {
            let (peer, server) = UnixStream::pair().expect("socket pair");
            super::begin_running_program_watch(
                watch_client(server, digest, 60_000),
                &state,
                &mut watchers,
            );
            peer
        })
        .collect::<Vec<_>>();
    assert_eq!(watchers.len(), super::MAX_RUNTIME_WATCHERS);

    let (peer, server) = UnixStream::pair().expect("socket pair");
    super::begin_running_program_watch(
        watch_client(server, digest, 60_000),
        &state,
        &mut watchers,
    );

    assert_eq!(
        watchers.len(),
        super::MAX_RUNTIME_WATCHERS,
        "the budget is a ceiling on pinned descriptors, not a queue"
    );
    assert!(peer_has_reply(&peer));
}

#[test]
fn runtime_control_mutations_require_live_uiserver_or_logical_admin() {
    for op in [
        OP_SNAPSHOT_RUNNING_PROGRAMS,
        OP_WATCH_RUNNING_PROGRAMS,
        OP_REQUEST_LAUNCH_PATH,
        OP_REQUEST_TERMINATE,
    ] {
        assert!(runtime_request_role_authorized(op, true, false));
        assert!(runtime_request_role_authorized(op, false, true));
        assert!(!runtime_request_role_authorized(op, false, false));
    }

    assert!(runtime_request_role_authorized(
        OP_NOTIFY_READY,
        true,
        false
    ));
    assert!(!runtime_request_role_authorized(
        OP_NOTIFY_READY,
        false,
        true
    ));
    assert!(!runtime_request_role_authorized(u16::MAX, true, true));
}

fn test_connections() -> (
    std::sync::mpsc::SyncSender<PendingRuntimeClient>,
    RuntimeConnections,
) {
    let (sender, receiver) =
        std::sync::mpsc::sync_channel(crate::classes::READY_QUEUE_CAPACITY);
    (sender, RuntimeConnections::from_receiver(receiver))
}

fn leaked_limits() -> &'static crate::classes::ClassLimits {
    Box::leak(Box::new(crate::classes::ClassLimits::new()))
}

/// A complete request whose client deadline has already lapsed, holding a
/// real class slot: the cheapest request the broker can serve (it answers
/// `ETIMEDOUT` without touching any service).
fn lapsed_ready_client(
    limits: &'static crate::classes::ClassLimits,
) -> (UnixStream, PendingRuntimeClient) {
    let (peer, server) = UnixStream::pair().expect("socket pair");
    let permit = limits
        .queue(crate::classes::RequestClass::Query)
        .try_acquire()
        .expect("query slot");
    (
        peer,
        PendingRuntimeClient {
            stream: server,
            peer: RuntimePeerCredentials { pid: 1 },
            request: RuntimeRequest::default(),
            bytes_read: 0,
            deadline: Instant::now() - Duration::from_millis(1),
            permit: Some(permit),
        },
    )
}

fn status_of(peer: &mut UnixStream) -> i32 {
    let mut response = RuntimeResponse::default();
    peer.read_exact(crate::util::as_bytes_mut(&mut response))
        .expect("reply frame");
    response.status
}

#[test]
fn exact_watch_ignores_other_transactions_and_replies_on_terminal_publication() {
    use super::{Outcome, REQUEST_FLAG_QUERY, TransactionWatch};
    let (_, mut connections) = test_connections();
    let mut state = BrokerState::default();
    let now = runtime_control::monotonic_nanos().unwrap() + 1;
    let mut request = RuntimeRequest {
        op: OP_REQUEST_TERMINATE,
        transaction_id_hi: now,
        transaction_id_lo: 1,
        transaction_deadline_ns: now + 1_000_000_000,
        ..RuntimeRequest::default()
    };
    let (key, _, true) = state.runtime_transactions.admit(7, request, now, false).unwrap() else {
        panic!("fresh request expected");
    };
    let other = RuntimeRequest { transaction_id_lo: 2, ..request };
    let (other_key, _, _) = state.runtime_transactions.admit(7, other, now, false).unwrap();
    request.flags = REQUEST_FLAG_QUERY;
    request.wait_ms = 500;
    assert_eq!(state.runtime_transactions.admit(7, request, now, true), Ok((key, Outcome::Queued, false)));
    assert_eq!(state.runtime_transactions.admit(8, request, now, true), Err(libc::ENOENT));
    let (mut peer, stream) = UnixStream::pair().unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    connections.transactions.push_back(TransactionWatch { stream, key, op: request.op, deadline });
    assert_eq!(connections.earliest_watch_deadline(), Some(deadline));
    state.runtime_transactions.finish(other_key, Outcome::Finished(Ok(())));
    assert!(!super::service_transaction_watchers(&mut connections, &state));
    state.runtime_transactions.finish(key, Outcome::Admitted);
    assert!(!super::service_transaction_watchers(&mut connections, &state));
    state.runtime_transactions.finish(key, Outcome::Finished(Err(libc::EPERM)));
    assert!(super::service_transaction_watchers(&mut connections, &state));
    let response = read_ack(&mut peer);
    assert_eq!(response.op, request.op);
    assert_eq!(response.status, -libc::EPERM);
    assert_eq!(connections.earliest_watch_deadline(), None);
}

#[test]
fn local_launch_contention_keeps_the_same_transaction_until_its_deadline() {
    use super::{Outcome, QueuedRpcLaunch};
    let (_, mut connections) = test_connections();
    let mut state = BrokerState::default();
    let now = runtime_control::monotonic_nanos().unwrap() + 1;
    let request = RuntimeRequest {
        op: OP_REQUEST_LAUNCH_PATH,
        transaction_id_hi: now,
        transaction_id_lo: 1,
        transaction_deadline_ns: now + 10_000_000_000,
        ..RuntimeRequest::default()
    };
    let (first, _, _) = state.runtime_transactions.admit(42, request, now, false).unwrap();
    let peer = RuntimePeerCredentials { pid: 42 };
    connections.launch_queue.push_back(QueuedRpcLaunch {
        request, peer, key: first, deadline: Instant::now(), runtime_deps: Vec::new(),
        package_id: "first".into(), desktop_file_id: "first.desktop".into(),
    });
    state.programs.insert(String::from("chrome.desktop"), test_program("chrome", Vec::new()));
    let mut request = request;
    request.target_kind = crate::LAUNCH_TARGET_NEW_SESSION;
    request.text_len = b"chrome.desktop".len() as u32;
    request.text[..b"chrome.desktop".len()].copy_from_slice(b"chrome.desktop");
    let second = RuntimeRequest { transaction_id_lo: 2, ..request };
    let (mut remote, stream) = UnixStream::pair().unwrap();
    let mut client = PendingRuntimeClient {
        stream, peer, request: second, bytes_read: 0,
        deadline: Instant::now() + Duration::from_secs(1), permit: None,
    };
    // Neither the initial submit nor a replay can overtake the first
    // queued launch or turn an exact pending identity into new work.
    for _ in 0..2 {
        super::service_mutation(&mut client, &mut state, now, &mut connections.launch_queue);
        assert_eq!(read_ack(&mut remote).status, -libc::EINPROGRESS);
        assert_eq!(connections.launch_queue.len(), 2);
    }
    let queued = connections.launch_queue.back_mut().unwrap();
    let second_key = queued.key;
    queued.deadline = Instant::now();
    assert!(super::service_queued_rpc_launches(&mut connections, &mut state));
    assert_eq!(state.runtime_transactions.outcome(first), Some(Outcome::Finished(Err(libc::ETIMEDOUT))));
    assert_eq!(state.runtime_transactions.outcome(second_key), Some(Outcome::Finished(Err(libc::ETIMEDOUT))));
    assert!(connections.launch_queue.is_empty());
    assert!(state.launches.active().next().is_none());
}

#[test]
fn an_empty_hand_over_never_holds_up_the_broker_turn() {
    // The ingress thread owns every wait. With nothing handed over, the
    // broker's phase returns at once and reports no work and no backlog.
    let (_ingress, receiver) = std::sync::mpsc::sync_channel(1);
    let mut connections = RuntimeConnections::from_receiver(receiver);
    let mut state = BrokerState::default();
    let started = Instant::now();
    assert_eq!(
        super::service_listener(&mut connections, &mut state),
        crate::turn::Served::IDLE
    );
    assert!(started.elapsed() < Duration::from_millis(250));
}

#[test]
fn a_served_request_releases_its_class_slot_and_is_answered() {
    let limits = leaked_limits();
    let (_ingress, receiver) =
        std::sync::mpsc::sync_channel(crate::classes::READY_QUEUE_CAPACITY);
    let mut connections = RuntimeConnections::from_receiver(receiver);
    let (mut peer, client) = lapsed_ready_client(limits);
    _ingress.send(client).expect("queue");
    let class = limits.queue(crate::classes::RequestClass::Query);
    assert_eq!(class.in_flight(), 1);
    let mut state = BrokerState::default();
    let served = super::service_listener(&mut connections, &mut state);
    assert!(served.did_work && !served.more);
    assert_eq!(status_of(&mut peer), -libc::ETIMEDOUT);
    assert_eq!(class.in_flight(), 0, "serving frees the slot for the next request");
}

#[test]
fn a_socket_burst_is_served_in_budgeted_turns_and_requeues() {
    let limits = leaked_limits();
    let (ingress, receiver) =
        std::sync::mpsc::sync_channel(crate::classes::READY_QUEUE_CAPACITY);
    let mut connections = RuntimeConnections::from_receiver(receiver);
    let total = crate::classes::SOCKET_REQUEST_BUDGET + 3;
    let mut peers = Vec::new();
    for _ in 0..total {
        let (peer, client) = lapsed_ready_client(limits);
        peers.push(peer);
        ingress.send(client).expect("queue");
    }
    let mut state = BrokerState::default();
    let first = super::service_listener(&mut connections, &mut state);
    assert_eq!(first, crate::turn::Served { did_work: true, more: true });
    let answered = peers.iter().filter(|peer| peer_has_reply(peer)).count();
    assert_eq!(
        answered,
        crate::classes::SOCKET_REQUEST_BUDGET,
        "one turn serves exactly its budget, so the other sources get their share"
    );
    let second = super::service_listener(&mut connections, &mut state);
    assert_eq!(second, crate::turn::Served { did_work: true, more: false });
    assert_eq!(
        limits.queue(crate::classes::RequestClass::Query).in_flight(),
        0
    );
}

fn ready_request() -> RuntimeRequest {
    RuntimeRequest {
        version: PROTOCOL_VERSION,
        op: OP_NOTIFY_READY,
        target_kind: READY_COMPONENT_UI_SERVER,
        ..RuntimeRequest::default()
    }
}

fn read_ack(peer: &mut UnixStream) -> RuntimeResponse {
    let mut response = RuntimeResponse::default();
    peer.read_exact(super::super::util::as_bytes_mut(&mut response))
        .expect("ack frame");
    response
}

#[test]
fn ui_ready_is_recorded_and_then_acknowledged() {
    let (mut peer, mut server) = UnixStream::pair().expect("socket pair");
    let mut state = BrokerState::default();
    assert!(!state.ui_ready);
    handle_ready(&mut server, &mut state, ready_request()).expect("handled");
    assert!(state.ui_ready, "the edge is recorded before the ack leaves");
    drop(server); // an absent ack must read as EOF, never as a hang
    let ack = read_ack(&mut peer);
    assert_eq!(ack.version, PROTOCOL_VERSION);
    assert_eq!(ack.op, OP_NOTIFY_READY);
    assert_eq!((ack.status, ack.count), (0, 0));
}

#[test]
fn a_retried_ui_ready_is_idempotent_and_acknowledged_again() {
    let mut state = BrokerState::default();
    for _ in 0..2 {
        let (mut peer, mut server) = UnixStream::pair().expect("socket pair");
        handle_ready(&mut server, &mut state, ready_request()).expect("handled");
        drop(server);
        assert_eq!(read_ack(&mut peer).status, 0);
        assert!(state.ui_ready);
    }
}

#[test]
fn a_client_that_closed_before_the_ack_still_leaves_the_edge_recorded() {
    let (peer, mut server) = UnixStream::pair().expect("socket pair");
    drop(peer);
    let mut state = BrokerState::default();
    handle_ready(&mut server, &mut state, ready_request()).expect("not fatal");
    assert!(state.ui_ready);
}

#[test]
fn ui_ready_for_an_unknown_component_is_refused_without_recording() {
    let (_peer, mut server) = UnixStream::pair().expect("socket pair");
    let mut state = BrokerState::default();
    let mut request = ready_request();
    request.target_kind = READY_COMPONENT_UI_SERVER + 1;
    assert_eq!(
        handle_ready(&mut server, &mut state, request),
        Err(libc::EOPNOTSUPP)
    );
    assert!(!state.ui_ready);
}

#[test]
fn storage_not_ready_launches_back_off_without_disabling_the_program() {
    assert_eq!(
        launch_retry_backoff(libc::EAGAIN, 1),
        STORAGE_NOT_READY_RETRY_BACKOFF
    );
    assert_eq!(launch_retry_backoff(libc::ETIMEDOUT, 1), RETRY_BACKOFF);
    assert_eq!(
        launch_retry_backoff(libc::EIO, 64),
        MAX_LAUNCH_RETRY_BACKOFF
    );
}
