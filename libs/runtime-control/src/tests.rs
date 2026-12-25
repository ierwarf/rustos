use super::{
    parse_desktop_program_entry, parse_desktop_registry_entry, parse_exec_tokens,
    ApplicationRequest,
    parse_startup_registry_entry, response_payload_len, RuntimeRequest,
    RuntimeResponse, StartupMode, MAX_RUNTIME_PROGRAMS, OP_REQUEST_LAUNCH_PATH,
    OP_SNAPSHOT_RUNNING_PROGRAMS, PROTOCOL_VERSION,
};
use std::path::Path;

fn runtime_rpc_outcome(result: Result<usize, i32>, request_op: u16) -> (&'static str, usize) {
    match result {
        Ok(bytes) => {
            let count = if request_op == OP_SNAPSHOT_RUNNING_PROGRAMS {
                bytes / std::mem::size_of::<super::RuntimeRunningProgram>()
            } else {
                0
            };
            ("success", count)
        }
        Err(errno) if errno == libc::EOVERFLOW => ("overflow", 0),
        Err(errno) if errno == libc::EPROTO => ("protocol", 0),
        Err(_) => ("server-error", 0),
    }
}

fn op_name(op: u16) -> &'static str {
    match op {
        super::OP_SNAPSHOT_RUNNING_PROGRAMS => "snapshot",
        super::OP_REQUEST_LAUNCH_PATH => "launch",
        super::OP_REQUEST_TERMINATE => "terminate",
        super::OP_NOTIFY_READY => "ready",
        _ => "unknown",
    }
}

#[test]
fn partial_progress_and_interrupts_do_not_remint_deadline() {
    use std::cell::Cell;
    let tick = Cell::new(0);
    let mut calls = 0;
    let result = super::transfer_until(
        8,
        |_| {
            calls += 1;
            tick.set(tick.get() + 1);
            if calls == 2 {
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            } else {
                Ok(1)
            }
        },
        || {
            if tick.get() >= 3 {
                Err(libc::ETIMEDOUT)
            } else {
                Ok(())
            }
        },
        || unreachable!(),
    );
    assert_eq!(result, Err(libc::ETIMEDOUT));
    assert_eq!(calls, 3);
}

#[test]
fn successive_phases_share_one_expiry() {
    use std::cell::Cell;
    let tick = Cell::new(0);
    let transfer = |_| {
        tick.set(tick.get() + 1);
        Ok(1)
    };
    let check = || {
        if tick.get() >= 3 {
            Err(libc::ETIMEDOUT)
        } else {
            Ok(())
        }
    };
    assert_eq!(
        super::transfer_until(2, transfer, check, || unreachable!()),
        Ok(())
    );
    let transfer = |_| {
        tick.set(tick.get() + 1);
        Ok(1)
    };
    let check = || {
        if tick.get() >= 3 {
            Err(libc::ETIMEDOUT)
        } else {
            Ok(())
        }
    };
    assert_eq!(
        super::transfer_until(2, transfer, check, || unreachable!()),
        Err(libc::ETIMEDOUT)
    );
}

#[test]
fn expired_deadline_rejects_ready_io_and_empty_completion() {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};
    let (mut client, mut peer) = UnixStream::pair().unwrap();
    use std::io::Write;
    peer.write_all(b"x").unwrap();
    let expired = Instant::now() - Duration::from_millis(1);
    let mut byte = [0];
    assert_eq!(
        super::read_exact_retry_until(&mut client, &mut byte, expired),
        Err(libc::ETIMEDOUT)
    );
    assert_eq!(
        super::write_all_retry_until(&mut client, b"x", expired),
        Err(libc::ETIMEDOUT)
    );
    assert_eq!(
        super::write_all_retry_until(&mut client, b"", expired),
        Err(libc::ETIMEDOUT)
    );
}

#[test]
fn watch_deadline_is_bounded_for_unbounded_waits() {
    let bound = super::watch_io_timeout(std::time::Duration::MAX);
    assert!(std::time::Instant::now().checked_add(bound).is_some());
}

#[test]
fn parse_exec_tokens_handles_quotes_and_placeholders() {
    let tokens = parse_exec_tokens("\"apps/shell/shell.elf\" --login %f");
    assert_eq!(tokens, vec!["apps/shell/shell.elf", "--login"]);
}

#[test]
fn parse_desktop_program_entry_reads_generated_metadata() {
    let entry = parse_desktop_program_entry(
        "[Desktop Entry]\nType=Application\nName=WayClick\nExec=apps/wayclick/wayclick.elf\nTerminal=false\nOnlyShowIn=RustOS;\nX-RustOS-PackageId=wayclick\nX-RustOS-Startup=none\nX-RustOS-Deps=runtimed,storaged\nX-RustOS-WeightMicros=100\nX-RustOS-LogicalAdmin=false\nX-RustOS-ConsoleHosted=false\nX-RustOS-Argv=apps/wayclick/wayclick.elf|--test\nX-RustOS-Env=A=1|B=2\n",
        Path::new("/usr/share/applications/wayclick.desktop"),
    )
    .expect("desktop entry");
    assert_eq!(entry.package_id, "wayclick");
    assert_eq!(entry.desktop_file_id, "wayclick.desktop");
    assert_eq!(entry.display_name, "WayClick");
    assert_eq!(entry.exec, "apps/wayclick/wayclick.elf");
    assert_eq!(entry.startup, StartupMode::None);
    assert!(!entry.terminal);
    assert!(!entry.console_hosted);
    assert_eq!(entry.args, vec!["apps/wayclick/wayclick.elf", "--test"]);
    assert_eq!(entry.env, vec!["A=1", "B=2"]);
    assert_eq!(entry.runtime_deps, vec!["runtimed", "storaged"]);
}

#[test]
fn disabled_autostart_does_not_hide_a_manual_entry() {
    let entry = parse_desktop_program_entry(
        "[Desktop Entry]\nType=Application\nName=UI Server\nExec=services/uiserver/uiserver.elf\nOnlyShowIn=RustOS;\nX-GNOME-Autostart-enabled=false\n",
        Path::new("/etc/xdg/autostart/uiserver.desktop"),
    );
    let entry = entry.expect("still a manually launchable entry");
    assert!(!entry.runtime_owns_automatic_launch());
}

#[test]
fn parse_startup_registry_entry_reads_desktop_id() {
    let entry = parse_startup_registry_entry(
        "desktop_id=runtimed.desktop\tpackage_id=runtimed\tmode=init\tdisplay_name=runtimed\texec=services/runtimed/runtimed.elf\tlaunch=none\tdeps=bootd,storaged",
    )
    .expect("startup entry");
    assert_eq!(entry.package_id, "runtimed");
    assert_eq!(entry.desktop_file_id, "runtimed.desktop");
    assert_eq!(entry.mode, StartupMode::Init);
    assert_eq!(entry.exec, "services/runtimed/runtimed.elf");
    assert_eq!(entry.runtime_deps, vec!["bootd", "storaged"]);
}

#[test]
fn parse_startup_registry_entry_rejects_missing_package_id() {
    let entry = parse_startup_registry_entry(
        "desktop_id=runtimed.desktop\tmode=init\tdisplay_name=runtimed\texec=services/runtimed/runtimed.elf\tlaunch=none",
    );
    assert!(entry.is_none());
}

const REGISTRY_PREFIX: &str = "desktop_id=chrome.desktop\tpackage_id=chrome\tstartup=none\tdisplay_name=Google Chrome\timage=apps/chrome/chrome\texec=/apps/chrome/chrome\tweight=1000\tlogical_admin=0\tconsole_hosted=0\tterminal=0\thidden=0\tno_display=0\tautostart_enabled=0\tlaunch=new-session\tdeps=\targs=/apps/chrome/chrome\tenv=";

fn registry_line(request: &str) -> String {
    format!("{REGISTRY_PREFIX}\t{request}")
}

#[test]
fn registry_entry_carries_the_application_request_as_written() {
    let entry = parse_desktop_registry_entry(&registry_line(
        "request_processes=24\trequest_threads=160\trequest_memory_pages=0",
    ))
    .expect("requested dimensions");
    assert_eq!(
        entry.application_request,
        ApplicationRequest { processes: 24, threads: 160, memory_pages_per_process: 0 }
    );
    let none = parse_desktop_registry_entry(&registry_line(
        "request_processes=0\trequest_threads=0\trequest_memory_pages=0",
    ))
    .expect("nothing requested");
    assert!(!none.application_request.is_declared());
}

#[test]
fn registry_carries_a_request_larger_than_any_capacity_because_it_knows_none() {
    let entry = parse_desktop_registry_entry(&registry_line(&format!(
        "request_processes={0}\trequest_threads={0}\trequest_memory_pages={0}",
        u64::MAX
    )))
    .expect("capacity is loaderd's judgement, not the registry's");
    assert_eq!(entry.application_request.threads, u64::MAX);
}

#[test]
fn registry_entry_rejects_missing_or_malformed_request_fields() {
    // The request fields are mandatory like every other policy field, so a
    // truncated line cannot be read as "defaults".
    assert!(parse_desktop_registry_entry(REGISTRY_PREFIX).is_none());
    for request in [
        "request_processes=x\trequest_threads=0\trequest_memory_pages=0",
        "request_processes=-1\trequest_threads=0\trequest_memory_pages=0",
        "request_processes=1.5\trequest_threads=0\trequest_memory_pages=0",
        "request_processes=0\trequest_threads=0",
    ] {
        assert!(parse_desktop_registry_entry(&registry_line(request)).is_none(), "{request}");
    }
}

#[test]
fn desktop_file_entry_carries_the_application_request() {
    let text = |extra: &str| {
        format!(
            "[Desktop Entry]\nType=Application\nName=Chrome\nExec=/apps/chrome/chrome\nOnlyShowIn=RustOS;\n{extra}"
        )
    };
    let path = Path::new("/usr/share/applications/chrome.desktop");
    let parse = |extra: &str| {
        parse_desktop_program_entry(&text(extra), path)
    };
    assert!(!parse("").unwrap().application_request.is_declared());
    let entry = parse("X-RustOS-RequestProcesses=24\nX-RustOS-RequestThreads=160\n").unwrap();
    assert_eq!(
        entry.application_request,
        ApplicationRequest { processes: 24, threads: 160, memory_pages_per_process: 0 }
    );
    let pages = parse("X-RustOS-RequestMemoryPagesPerProcess=4096\n").unwrap();
    assert_eq!(pages.application_request.memory_pages_per_process, 4096);
    // A present key asks for something: zero and non-numbers are malformed.
    assert!(parse("X-RustOS-RequestThreads=0\n").is_none());
    assert!(parse("X-RustOS-RequestProcesses=lots\n").is_none());
}

#[test]
fn the_stage_writer_and_both_readers_agree_on_the_request_spelling() {
    // The xtask stage writer emits these keys (tools/xtask/src/stage/mod.rs);
    // the registry reader and the desktop-file reader above parse them.
    let source = concat!(
        include_str!("../../../tools/xtask/src/stage/mod.rs"),
        "\n",
        include_str!("../../../tools/xtask/src/stage/desktop_registry.rs"),
    );
    for key in [
        "request_processes={}",
        "request_threads={}",
        "request_memory_pages={}",
        "X-RustOS-RequestProcesses",
        "X-RustOS-RequestThreads",
        "X-RustOS-RequestMemoryPagesPerProcess",
    ] {
        assert!(source.contains(key), "{key}");
    }
}

#[test]
fn parse_desktop_registry_entry_rejects_missing_policy_fields() {
    let entry = parse_desktop_registry_entry(
        "desktop_id=uiserver.desktop\tpackage_id=uiserver\tstartup=desktop\tdisplay_name=UI Server\texec=services/uiserver/uiserver.elf\tweight=100",
    );
    assert!(entry.is_none());
}

#[test]
fn successful_response_must_echo_the_request_opcode() {
    let request = RuntimeRequest {
        op: OP_REQUEST_LAUNCH_PATH,
        ..RuntimeRequest::default()
    };
    let response = RuntimeResponse {
        version: PROTOCOL_VERSION,
        op: OP_SNAPSHOT_RUNNING_PROGRAMS,
        status: 0,
        count: 0,
    };
    assert_eq!(response_payload_len(&request, &response), Err(libc::EPROTO));
}

#[test]
fn malformed_status_and_oversized_snapshot_fail_closed() {
    let launch = RuntimeRequest {
        op: OP_REQUEST_LAUNCH_PATH,
        ..RuntimeRequest::default()
    };
    let malformed_status = RuntimeResponse {
        version: PROTOCOL_VERSION,
        op: OP_REQUEST_LAUNCH_PATH,
        status: i32::MIN,
        count: 0,
    };
    assert_eq!(
        response_payload_len(&launch, &malformed_status),
        Err(libc::EPROTO)
    );

    let snapshot = RuntimeRequest {
        op: OP_SNAPSHOT_RUNNING_PROGRAMS,
        ..RuntimeRequest::default()
    };
    let oversized = RuntimeResponse {
        version: PROTOCOL_VERSION,
        op: OP_SNAPSHOT_RUNNING_PROGRAMS,
        status: 0,
        count: (MAX_RUNTIME_PROGRAMS + 1) as u32,
    };
    assert_eq!(
        response_payload_len(&snapshot, &oversized),
        Err(libc::EOVERFLOW)
    );

    let command_payload = RuntimeResponse {
        version: PROTOCOL_VERSION,
        op: OP_REQUEST_LAUNCH_PATH,
        status: 0,
        count: 1,
    };
    assert_eq!(
        response_payload_len(&launch, &command_payload),
        Err(libc::EPROTO)
    );
}

#[test]
fn emit_runtime_control_rpc_formal_trace() {
    let Some(output) = std::env::var_os("RUSTOS_FORMAL_TRACE_OUT") else {
        return;
    };
    let cases = [
        (
            OP_SNAPSHOT_RUNNING_PROGRAMS,
            OP_SNAPSHOT_RUNNING_PROGRAMS,
            0,
            2,
        ),
        (
            OP_SNAPSHOT_RUNNING_PROGRAMS,
            OP_SNAPSHOT_RUNNING_PROGRAMS,
            0,
            65,
        ),
        (OP_REQUEST_LAUNCH_PATH, OP_REQUEST_LAUNCH_PATH, 0, 0),
        (OP_REQUEST_LAUNCH_PATH, OP_REQUEST_LAUNCH_PATH, 0, 1),
        (OP_REQUEST_LAUNCH_PATH, OP_SNAPSHOT_RUNNING_PROGRAMS, 0, 0),
        (OP_REQUEST_LAUNCH_PATH, 0, -libc::EIO, 0),
    ];
    let mut trace = std::fs::File::create(output).expect("create formal trace");
    use std::io::Write as _;
    for (sequence, (request_op, response_op, status, count)) in cases.into_iter().enumerate() {
        let request = RuntimeRequest {
            op: request_op,
            ..RuntimeRequest::default()
        };
        let response = RuntimeResponse {
            version: PROTOCOL_VERSION,
            op: response_op,
            status,
            count,
        };
        let (outcome, payload_count) =
            runtime_rpc_outcome(response_payload_len(&request, &response), request_op);
        let status_kind = if status == 0 { "ok" } else { "server-error" };
        writeln!(
            trace,
            "{{\"schema\":\"rustos-formal-trace-v1\",\"model\":\"runtime-control-rpc/RuntimeControlRpc\",\"sequence\":{},\"action\":\"ReceiveResponse\",\"request_op\":\"{}\",\"response_op\":\"{}\",\"status\":\"{}\",\"version\":\"current\",\"count\":{},\"outcome\":\"{}\",\"payload_count\":{}}}",
            sequence,
            op_name(request_op),
            op_name(response_op),
            status_kind,
            count,
            outcome,
            payload_count,
        )
        .expect("write formal trace");
    }
}

mod ready_ack_tests {
    use super::super::protocol::{RuntimeRequest, RuntimeResponse};
    use super::super::{
        as_bytes, as_bytes_mut, RuntimeClient, OP_NOTIFY_READY, PROTOCOL_VERSION,
        READY_COMPONENT_UI_SERVER,
    };
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    /// A one-connection server: reads one request, then lets `reply` decide
    /// what, if anything, goes back before the stream closes.
    fn serve_once(
        name: &str,
        reply: impl FnOnce(&mut std::os::unix::net::UnixStream, RuntimeRequest) + Send + 'static,
    ) -> (RuntimeClient, std::thread::JoinHandle<()>) {
        let dir = std::env::temp_dir().join(format!("rc-ack-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let listener = UnixListener::bind(&dir).expect("bind");
        let path = dir.to_str().expect("utf8 path").to_owned();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = RuntimeRequest::default();
            stream
                .read_exact(as_bytes_mut(&mut request))
                .expect("request");
            reply(&mut stream, request);
            let _ = std::fs::remove_file(&dir);
        });
        (RuntimeClient::open(&path).expect("client"), server)
    }

    #[test]
    fn mutation_query_retains_identity_and_original_deadline() {
        let path = std::env::temp_dir().join(format!("rc-transaction-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let socket = path.to_str().unwrap().to_owned();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for status in [-libc::EINPROGRESS, 0] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = RuntimeRequest::default();
                stream.read_exact(as_bytes_mut(&mut request)).unwrap();
                requests.push(request);
                stream
                    .write_all(as_bytes(&RuntimeResponse {
                        version: PROTOCOL_VERSION,
                        op: request.op,
                        status,
                        count: 0,
                    }))
                    .unwrap();
            }
            let _ = std::fs::remove_file(path);
            requests
        });
        let client = RuntimeClient::open(&socket).unwrap();
        let transaction = client.launch_transaction("app.desktop").unwrap();
        assert_eq!(
            client.submit_transaction(&transaction),
            super::super::MutationOutcome::Pending
        );
        assert_eq!(
            client.query_transaction(&transaction),
            super::super::MutationOutcome::Committed
        );
        let requests = server.join().unwrap();
        assert_eq!(requests[0].transaction_id_hi, requests[1].transaction_id_hi);
        assert_eq!(requests[0].transaction_id_lo, requests[1].transaction_id_lo);
        assert_eq!(
            requests[0].transaction_deadline_ns,
            requests[1].transaction_deadline_ns
        );
        assert_eq!(
            requests[0].transaction_deadline_ns - requests[0].transaction_id_hi,
            super::super::protocol::MAX_TRANSACTION_LIFETIME_NS,
            "launch transactions must carry the full application launch lease"
        );
        assert!(
            requests[0].deadline_ns - requests[0].transaction_id_hi
                <= super::super::RPC_IO_TIMEOUT.as_nanos() as u64 + 1_000_000_000,
            "single-attempt socket deadline must stay bounded by RPC_IO_TIMEOUT"
        );
        assert_eq!(requests[0].flags, 0);
        assert_eq!(
            requests[1].flags,
            super::super::protocol::REQUEST_FLAG_QUERY
        );
    }

    #[test]
    fn outcomes_fold_into_the_shared_operation_phases() {
        use super::super::MutationOutcome::*;
        use rustos_user_abi::outcome::OperationPhase;
        assert_eq!(Committed.phase(), OperationPhase::Committed);
        assert_eq!(Pending.phase(), OperationPhase::Prepared);
        assert_eq!(Rejected(libc::EBUSY).phase(), OperationPhase::NotAccepted);
        assert_eq!(Unknown(libc::EOWNERDEAD).phase(), OperationPhase::Unknown);
        assert_eq!(Transport(libc::EPIPE).phase(), OperationPhase::Unknown);
        // The caller-facing consequences follow from the phase alone.
        assert!(Pending.phase().requires_query());
        assert!(Transport(libc::EPIPE).phase().requires_query());
        assert!(Rejected(libc::EINVAL).phase().resend_is_safe());
        assert!(!Unknown(libc::ETIMEDOUT).phase().resend_is_safe());
    }

    #[test]
    fn a_busy_refusal_of_a_submit_is_not_accepted_and_of_a_query_is_a_retryable_miss() {
        for (name, query, expected) in [
            ("busy-submit", false, super::super::MutationOutcome::Rejected(libc::EBUSY)),
            ("busy-query", true, super::super::MutationOutcome::Transport(libc::EBUSY)),
        ] {
            // Ingress refuses before it reads a request: op 0, status -EBUSY.
            let (client, server) = serve_once(name, |stream, _request| {
                stream
                    .write_all(as_bytes(&RuntimeResponse {
                        version: PROTOCOL_VERSION,
                        op: 0,
                        status: -libc::EBUSY,
                        count: 0,
                    }))
                    .unwrap();
            });
            let transaction = client.launch_transaction("app.desktop").unwrap();
            let outcome = if query {
                client.query_transaction(&transaction)
            } else {
                client.submit_transaction(&transaction)
            };
            assert_eq!(outcome, expected, "{name}");
            server.join().unwrap();
        }
        // Any other op-0 query refusal stays a server statement.
        let (client, server) = serve_once("query-unknown", |stream, _request| {
            stream
                .write_all(as_bytes(&RuntimeResponse {
                    version: PROTOCOL_VERSION,
                    op: 0,
                    status: -libc::ENOENT,
                    count: 0,
                }))
                .unwrap();
        });
        let transaction = client.launch_transaction("app.desktop").unwrap();
        assert_eq!(
            client.query_transaction(&transaction),
            super::super::MutationOutcome::Unknown(libc::ENOENT)
        );
        server.join().unwrap();
    }

    #[test]
    fn expired_resubmission_cannot_claim_an_earlier_attempt_failed() {
        let client = RuntimeClient::open("/unused").unwrap();
        let mut transaction = client.launch_transaction("app.desktop").unwrap();
        transaction.request.transaction_deadline_ns = 1;
        assert_eq!(
            client.submit_transaction(&transaction),
            super::super::MutationOutcome::Unknown(libc::ETIMEDOUT)
        );
    }

    #[test]
    fn mutation_distinguishes_validated_rejection_from_lost_reply() {
        let (client, server) = serve_once("mutation-reject", |stream, request| {
            stream
                .write_all(as_bytes(&RuntimeResponse {
                    version: PROTOCOL_VERSION,
                    op: request.op,
                    status: -libc::EINVAL,
                    count: 0,
                }))
                .unwrap();
        });
        let transaction = client.launch_transaction("app.desktop").unwrap();
        assert_eq!(
            client.submit_transaction(&transaction),
            super::super::MutationOutcome::Rejected(libc::EINVAL)
        );
        server.join().unwrap();

        let (client, server) = serve_once("mutation-lost", |_stream, _request| {});
        let transaction = client.launch_transaction("app.desktop").unwrap();
        assert_eq!(
            client.submit_transaction(&transaction),
            super::super::MutationOutcome::Transport(libc::EPIPE)
        );
        server.join().unwrap();
    }

    #[test]
    fn notify_ui_ready_succeeds_only_after_the_server_acknowledges() {
        let (client, server) = serve_once("ack", |stream, request| {
            assert_eq!(request.version, PROTOCOL_VERSION);
            assert_eq!(request.op, OP_NOTIFY_READY);
            assert_eq!(request.target_kind, READY_COMPONENT_UI_SERVER);
            let ack = RuntimeResponse {
                version: PROTOCOL_VERSION,
                op: OP_NOTIFY_READY,
                status: 0,
                count: 0,
            };
            stream.write_all(as_bytes(&ack)).expect("ack");
        });
        assert_eq!(client.notify_ui_ready(), Ok(()));
        server.join().expect("server");
    }

    #[test]
    fn a_write_that_is_never_acknowledged_is_not_delivery() {
        // The pre-v2 contract treated a completed write as success. A server
        // that reads the request and closes without replying must now be
        // reported as a failure so the caller retries.
        let (client, server) = serve_once("noack", |_stream, _request| {});
        assert_eq!(client.notify_ui_ready(), Err(libc::EPIPE));
        server.join().expect("server");
    }

    #[test]
    fn a_server_error_reply_is_surfaced_with_its_errno() {
        let (client, server) = serve_once("err", |stream, _request| {
            let error = RuntimeResponse {
                version: PROTOCOL_VERSION,
                op: 0,
                status: -libc::EACCES,
                count: 0,
            };
            stream.write_all(as_bytes(&error)).expect("error reply");
        });
        assert_eq!(client.notify_ui_ready(), Err(libc::EACCES));
        server.join().expect("server");
    }

    #[test]
    fn a_previous_wire_version_reply_is_refused() {
        let (client, server) = serve_once("v1", |stream, _request| {
            let old = RuntimeResponse {
                version: PROTOCOL_VERSION - 1,
                op: OP_NOTIFY_READY,
                status: 0,
                count: 0,
            };
            stream.write_all(as_bytes(&old)).expect("reply");
        });
        assert_eq!(client.notify_ui_ready(), Err(libc::EPROTO));
        server.join().expect("server");
    }
}
