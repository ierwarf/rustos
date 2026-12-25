//! Unit tests for `runtimed::session`.
use std::mem::size_of;

use super::{
    console_read_park_budget, session_ingress_identity_authorized, session_op_accepts_ioctl,
    ui_bootstrap_may_retry_immediately, ConsoleReadWaiter, SessionRuntime,
    MAX_PARKED_CONSOLE_READS, OUTPUT_BUFFER_CAPACITY,
};
use crate::{BrokerState, RunningProcess};
use keyboard_core::KeyCode;
use rustos_user_abi::console::{
    self as console_abi, ConsoleSessionInfo, ConsoleSnapshotSessionsRequest,
};
use rustos_user_abi::device::{InputEvent, INPUT_ACTION_PRESSED, INPUT_KIND_KEYBOARD};
use rustos_user_abi::linux::LinuxTermios;
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ, COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE,
    COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE, COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP,
    SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS, SESSIOND_CONSOLE_READ_WAIT_MAX_MS,
};
use std::time::{Duration, Instant};

#[test]
fn session_ingress_requires_exact_sender_or_narrow_devmgrd_delegation() {
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.subject_pid = 11;
    request.header.subject_tid = 13;
    assert!(session_ingress_identity_authorized(&request, 11, 13, false));
    assert!(!session_ingress_identity_authorized(
        &request, 17, 19, false
    ));
    assert!(session_ingress_identity_authorized(&request, 17, 19, true));
    request.header.op = COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP;
    assert!(!session_ingress_identity_authorized(&request, 17, 19, true));
}

#[test]
fn ui_bootstrap_retries_only_a_revoked_timeout_transaction_immediately() {
    assert!(ui_bootstrap_may_retry_immediately(libc::ETIMEDOUT));
    assert!(!ui_bootstrap_may_retry_immediately(libc::EAGAIN));
    assert!(!ui_bootstrap_may_retry_immediately(libc::EINVAL));
}

#[test]
fn console_read_parking_is_opt_in_bounded_and_read_only() {
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.op = COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE;
    request.arg0 = COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ;
    let response = CommercialMaxProtocolResponse::default();

    assert!(console_read_park_budget(&request, &response).is_none());
    request.arg1 = 17;
    assert_eq!(
        console_read_park_budget(&request, &response),
        Some(Duration::from_millis(17))
    );
    request.arg1 = u64::MAX;
    assert_eq!(
        console_read_park_budget(&request, &response),
        Some(Duration::from_millis(SESSIOND_CONSOLE_READ_WAIT_MAX_MS))
    );
    request.arg0 = COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE;
    assert!(console_read_park_budget(&request, &response).is_none());
}

#[test]
fn parked_console_read_capacity_and_deadline_are_explicit() {
    let mut runtime = SessionRuntime::default();
    for index in 0..MAX_PARKED_CONSOLE_READS {
        assert!(runtime.park_console_read(ConsoleReadWaiter {
            request: Box::new(CommercialMaxProtocolRequest::default()),
            reply_cap: index as u64 + 1,
            session: index as u64,
            deadline: Instant::now() + Duration::from_millis(index as u64 + 1),
        }));
    }
    assert!(!runtime.park_console_read(ConsoleReadWaiter {
        request: Box::new(CommercialMaxProtocolRequest::default()),
        reply_cap: 99,
        session: 99,
        deadline: Instant::now() + Duration::from_secs(1),
    }));
    assert!(runtime.earliest_console_read_deadline().is_some());
}

/// A keystroke echoed into an already-full output ring still moves the
/// console graph's change token.
///
/// # Why this is the case that matters
/// `push_output` evicts the oldest byte once the ring is full, so a session
/// past `OUTPUT_BUFFER_CAPACITY` bytes of output - a few screens for any
/// shell - has a permanently constant `output.len()`. Deriving the token
/// from that length made every later echo report "nothing changed", and the
/// compositor parked on the token then paid its whole re-arm budget for
/// each keystroke and rendered the backlog in one burst when some unrelated
/// event finally moved the token. The token has to come from the write, not
/// from a length that has stopped being able to move.
#[test]
fn an_echo_into_a_saturated_output_ring_still_advances_the_graph() {
    let mut runtime = SessionRuntime::default();
    let session = 1;
    runtime.create_session(session).unwrap();

    // Run the session past the ring's capacity, the way ordinary shell
    // output does within the first few screens.
    let filler = vec![b'x'; OUTPUT_BUFFER_CAPACITY + 64];
    assert_eq!(
        runtime.write_to_session(session, &filler),
        Some(filler.len())
    );
    let saturated_generation = runtime.graph_generation();
    let saturated_len = runtime
        .sessions
        .get(&session)
        .expect("session exists")
        .output
        .len();
    assert_eq!(
        saturated_len, OUTPUT_BUFFER_CAPACITY,
        "the ring must actually be full, or this test proves nothing"
    );

    assert_eq!(
        runtime.handle_input_event(session, key_event(30, b'a')),
        Ok(false),
        "an echoed key adds no pending input line, only visible output"
    );

    assert_eq!(
        runtime
            .sessions
            .get(&session)
            .expect("session exists")
            .output
            .len(),
        saturated_len,
        "the ring stays exactly full - which is precisely why its length \
         cannot be the change token"
    );
    assert_ne!(
        runtime.graph_generation(),
        saturated_generation,
        "the echo changed what the compositor draws, so the token it is \
         parked on has to move; leaving it still strands that observer for \
         the entire re-arm interval, once per keystroke"
    );
}

fn key_event(code: u32, text: u8) -> InputEvent {
    InputEvent {
        kind: INPUT_KIND_KEYBOARD,
        action: INPUT_ACTION_PRESSED,
        code,
        value0: 0,
        value1: 0,
        modifiers: 0,
        text: text as u32,
    }
}

#[test]
fn canonical_console_input_commits_text_on_enter() {
    let mut runtime = SessionRuntime::default();
    let session = 7;
    runtime.create_session(session).unwrap();

    for byte in b"pwd" {
        runtime
            .handle_input_event(session, key_event(30, *byte))
            .expect("text key should be accepted");
    }

    let mut before_enter = [0_u8; 8];
    assert_eq!(
        runtime.read_from_session(session, &mut before_enter),
        Some(0)
    );

    runtime
        .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
        .expect("enter should commit the edited line");

    let mut line = [0_u8; 8];
    let read = runtime
        .read_from_session(session, &mut line)
        .expect("live session read");
    assert_eq!(&line[..read], b"pwd\n");
}

#[test]
fn console_readiness_generation_advances_only_when_input_becomes_ready() {
    let mut runtime = SessionRuntime::default();
    let session = 9;
    runtime.create_session(session).unwrap();
    let initial = runtime.input_readiness_generation();

    assert!(!runtime
        .handle_input_event(session, key_event(30, b'x'))
        .expect("canonical edit is accepted but not readable"));
    assert_eq!(runtime.input_readiness_generation(), initial);
    assert!(runtime
        .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
        .expect("enter makes the canonical line readable"));
    assert_eq!(runtime.input_readiness_generation(), initial + 1);

    assert!(!runtime
        .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
        .expect("already-ready input does not republish"));
    assert_eq!(runtime.input_readiness_generation(), initial + 1);

    let mut drained = [0_u8; 8];
    assert_ne!(runtime.read_from_session(session, &mut drained), Some(0));
    assert!(runtime
        .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
        .expect("a new empty-to-ready transition republishes"));
    assert_eq!(runtime.input_readiness_generation(), initial + 2);
}

#[test]
fn console_close_revokes_readiness_without_resurrecting_the_session() {
    let mut runtime = SessionRuntime::default();
    let session = 10;
    runtime.create_session(session).unwrap();
    let generation = runtime.input_readiness_generation();
    assert_eq!(
        runtime.input_readiness_snapshot(session),
        (false, true, generation)
    );

    runtime.remove_session(session);
    assert_eq!(
        runtime.input_readiness_snapshot(session),
        (false, false, generation + 1)
    );
    assert!(!runtime.sessions.contains_key(&session));

    let mut input = [0_u8; 1];
    assert_eq!(runtime.read_from_session(session, &mut input), None);
    assert_eq!(runtime.write_to_session(session, b"stale"), None);
    assert!(runtime.termios(session).is_none());
    assert!(!runtime.set_termios(session, LinuxTermios::default_console(), false));
    assert_eq!(runtime.pending_input_len(session), None);
    assert_eq!(
        runtime.handle_input_event(session, key_event(30, b'x')),
        Err(libc::ENODEV)
    );
    assert_eq!(
        runtime.input_readiness_snapshot(session),
        (false, false, generation + 1)
    );
    assert!(!runtime.sessions.contains_key(&session));
}

/// Everything the compositor draws has to move the one token it waits on,
/// or it parks through a change it should have redrawn for.
#[test]
fn every_compositor_visible_mutation_advances_the_console_graph() {
    let mut runtime = SessionRuntime::default();
    let idle = runtime.graph_generation();

    runtime.create_session(3).unwrap();
    let after_create = runtime.graph_generation();
    assert_ne!(after_create, idle, "a new session is a new window");

    runtime.create_session(3).unwrap();
    assert_eq!(
        runtime.graph_generation(),
        after_create,
        "recreating a live session changes nothing to draw"
    );

    assert_eq!(runtime.write_to_session(3, b"hi"), Some(2));
    let after_write = runtime.graph_generation();
    assert_ne!(after_write, after_create, "output is the common case");

    runtime
        .handle_input_event(3, key_event(30, b'x'))
        .expect("an echoed key is drawn too");
    let after_key = runtime.graph_generation();
    assert_ne!(after_key, after_write);

    runtime.remove_session(3);
    assert_ne!(
        runtime.graph_generation(),
        after_key,
        "a closed session removes a window"
    );
}

fn console_process(pid: i32, session_handle: u64) -> RunningProcess {
    RunningProcess {
        pending_launch: None,
        pid,
        package_id: String::from("shell"),
        desktop_file_id: String::from("shell.desktop"),
        display_name: String::from("Shell"),
        exec: String::from("apps/shell/shell.elf"),
        session_handle,
        restart: false,
        logical_admin: false,
    }
}

#[test]
fn an_empty_graph_uses_the_same_token_on_the_wire_and_in_parked_waiters() {
    let mut state = BrokerState::default();
    let mut request = CommercialMaxProtocolRequest {
        arg0: COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
        arg1: 1_000,
        ..CommercialMaxProtocolRequest::default()
    };
    request.header.op = COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE;
    let mut response = CommercialMaxProtocolResponse::default();
    assert_eq!(super::handle_console_route_request(&request, &mut state, &mut response), 0);
    let empty_token = response.value1;
    assert_ne!(empty_token, 0);
    assert_eq!(empty_token, state.session_runtime.graph_generation());
    request.arg2 = empty_token;
    assert!(super::console_graph_wait_park_budget(&request, &response).is_some());

    state.session_runtime.create_session(7).unwrap();
    assert_eq!(super::handle_console_route_request(&request, &mut state, &mut response), 0);
    assert_eq!(response.value1, state.session_runtime.graph_generation());
    assert_ne!(response.value1, empty_token, "the first change must not alias the idle token");
    assert!(super::console_graph_wait_park_budget(&request, &response).is_none());
}

#[test]
fn running_membership_has_an_edge_even_when_tty_lifetime_has_already_moved() {
    let mut state = BrokerState::default();
    state.session_runtime.create_session(7).unwrap();
    let created_tty = state.session_runtime.graph_generation();
    super::insert_running_process(&mut state, console_process(41, 7));
    assert_ne!(state.session_runtime.graph_generation(), created_tty);

    // Termination can remove the TTY before the reaper learns the exit.
    state.session_runtime.remove_session(7);
    let removed_tty = state.session_runtime.graph_generation();
    assert!(super::remove_running_process(&mut state, 41).is_some());
    let removed_process = state.session_runtime.graph_generation();
    assert_ne!(removed_process, removed_tty, "the window must disappear without later output");
    assert!(super::remove_running_process(&mut state, 41).is_none());
    assert_eq!(state.session_runtime.graph_generation(), removed_process);

    super::insert_running_process(&mut state, console_process(42, 0));
    assert!(super::remove_running_process(&mut state, 42).is_some());
    assert_eq!(state.session_runtime.graph_generation(), removed_process,
        "non-console process changes use the separate runtime watch");
}

#[test]
fn focus_changes_publish_an_edge_without_inventing_output_or_noop_edges() {
    let mut state = BrokerState::default();
    super::insert_running_process(&mut state, console_process(41, 7));
    super::insert_running_process(&mut state, console_process(42, 9));
    let before = state.session_runtime.graph_generation();
    assert_eq!(super::set_focused_session_handle(&mut state, 7), 0);
    let focused = state.session_runtime.graph_generation();
    assert_ne!(focused, before);
    assert_eq!(super::set_focused_session_handle(&mut state, 7), 0);
    assert_eq!(super::set_focused_session_handle(&mut state, 99), libc::EINVAL);
    assert_eq!(state.session_runtime.graph_generation(), focused);

    super::focus_session_after_spawn(&mut state, 9);
    let spawned = state.session_runtime.graph_generation();
    assert_ne!(spawned, focused);
    super::clear_focused_session_if(&mut state, 9);
    let cleared = state.session_runtime.graph_generation();
    assert_ne!(cleared, spawned);
    assert_eq!(state.focused_session_handle, 7);
    super::clear_focused_session_if(&mut state, 9);
    assert_eq!(state.session_runtime.graph_generation(), cleared);
    assert!(state.session_runtime.sessions_is_empty_for_test());
}

/// A wait is held only while its answer would repeat what the caller
/// already has. Anything else must be answered at once, or the park adds
/// the latency it exists to remove.
#[test]
fn a_graph_wait_parks_only_while_it_would_say_nothing_new() {
    let mut request = CommercialMaxProtocolRequest {
        arg0: COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
        arg1: 1_000,
        arg2: 7,
        ..CommercialMaxProtocolRequest::default()
    };
    request.header.op = COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE;
    let unchanged = CommercialMaxProtocolResponse {
        value1: 7,
        ..CommercialMaxProtocolResponse::default()
    };

    let budget = super::console_graph_wait_park_budget(&request, &unchanged)
        .expect("an unchanged graph is exactly what a wait is for");
    assert_eq!(
        budget,
        std::time::Duration::from_millis(super::CONSOLE_GRAPH_PARK_BUDGET_CAP_MS),
        "an over-long request is clamped below the InteractiveControl deadline with headroom"
    );
    assert!(super::CONSOLE_GRAPH_PARK_BUDGET_CAP_MS < SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS);

    let moved = CommercialMaxProtocolResponse {
        value1: 8,
        ..CommercialMaxProtocolResponse::default()
    };
    assert!(
        super::console_graph_wait_park_budget(&request, &moved).is_none(),
        "news must never be held"
    );

    // Zero stays the immediate answer so a caller that predates parking
    // cannot silently acquire a stall.
    let mut immediate = request;
    immediate.arg1 = 0;
    assert!(super::console_graph_wait_park_budget(&immediate, &unchanged).is_none());

    let failed = CommercialMaxProtocolResponse {
        status: libc::EINVAL,
        value1: 7,
        ..CommercialMaxProtocolResponse::default()
    };
    assert!(
        super::console_graph_wait_park_budget(&request, &failed).is_none(),
        "a failure carries a reason the caller needs now"
    );
}

#[test]
fn console_route_admits_graph_readiness() {
    assert!(session_op_accepts_ioctl(
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
    ));
}

/// The reported console output generation is a change token, and observing
/// a change token must not change it.
///
/// This handler once raised the reported value to a counter it incremented
/// itself, so two snapshots taken with nothing in between disagreed. The
/// only consumer treats a disagreement as "this session produced output",
/// which meant it re-fetched every session's output on every pass, woke the
/// render loop each time, and never reached its idle wait - a spin whose
/// traffic lands on the same endpoint that carries shell keystrokes.
#[test]
fn graph_generation_exhaustion_refuses_reused_compositor_token() {
    let mut state = SessionRuntime::default();
    state.output_generation = u64::MAX - 1;
    assert_eq!(
        super::checked_next_graph_generation(state.output_generation),
        Some(u64::MAX)
    );
    state.advance_graph_generation();
    assert_eq!(state.graph_generation(), u64::MAX);
    assert_eq!(super::checked_next_graph_generation(state.graph_generation()), None);
}

#[test]
fn session_budget_is_bounded_idempotent_and_refunded_on_remove() {
    let mut state = SessionRuntime::default();
    assert_eq!(state.create_session(0), Err(libc::EINVAL));
    for session in 1..=super::MAX_LIVE_CONSOLE_SESSIONS as u64 {
        assert_eq!(state.create_session(session), Ok(()));
    }
    assert_eq!(state.sessions.len(), super::MAX_LIVE_CONSOLE_SESSIONS);
    let observed_generation = state.graph_generation();
    assert_eq!(state.create_session(1), Ok(()));
    assert_eq!(state.graph_generation(), observed_generation);
    assert_eq!(
        state.create_session(super::MAX_LIVE_CONSOLE_SESSIONS as u64 + 1),
        Err(libc::ENOSPC)
    );
    assert_eq!(state.graph_generation(), observed_generation);
    state.remove_session(2);
    assert_eq!(state.sessions.len(), super::MAX_LIVE_CONSOLE_SESSIONS - 1);
    assert_eq!(
        state.create_session(super::MAX_LIVE_CONSOLE_SESSIONS as u64 + 1),
        Ok(())
    );
    assert_eq!(state.sessions.len(), super::MAX_LIVE_CONSOLE_SESSIONS);
}

#[test]
fn snapshotting_the_console_never_advances_the_generation_it_reports() {
    let mut state = BrokerState::default();
    state.running.insert(
        41,
        RunningProcess {
            pending_launch: None,
            pid: 41,
            package_id: String::from("shell"),
            desktop_file_id: String::from("shell.desktop"),
            display_name: String::from("Shell"),
            exec: String::from("apps/shell/shell.elf"),
            session_handle: 7,
            restart: false,
            logical_admin: false,
        },
    );
    state.session_runtime.create_session(7).unwrap();

    let idle = snapshot_generation(&mut state);
    assert_eq!(
        snapshot_generation(&mut state),
        idle,
        "an idle console must look idle twice in a row"
    );

    assert_eq!(state.session_runtime.write_to_session(7, b"$ "), Some(2));
    let after_output = snapshot_generation(&mut state);
    assert_ne!(
        after_output, idle,
        "real output is the one thing that must move the token"
    );
    assert_eq!(snapshot_generation(&mut state), after_output);
}

/// Drive the real session-graph handler and return the output generation it
/// reports for the first session.
fn snapshot_generation(state: &mut BrokerState) -> u64 {
    let mut request = CommercialMaxProtocolRequest {
        arg0: console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSIONS,
        ..CommercialMaxProtocolRequest::default()
    };
    let snapshot = ConsoleSnapshotSessionsRequest {
        capacity: 4,
        count: 0,
        sessions_ptr: 0,
    };
    let header = crate::util::as_bytes(&snapshot);
    request.payload[..header.len()].copy_from_slice(header);
    request.payload_len = header.len() as u32;

    let mut response = CommercialMaxProtocolResponse::default();
    assert_eq!(
        super::handle_session_graph_request(&request, state, &mut response),
        0
    );
    let header_len = size_of::<ConsoleSnapshotSessionsRequest>();
    let reported =
        crate::util::read_unaligned::<ConsoleSnapshotSessionsRequest>(&response.payload);
    assert_eq!(reported.count, 1, "one session with a handle is reported");
    crate::util::read_unaligned::<ConsoleSessionInfo>(&response.payload[header_len..])
        .output_generation
}

#[test]
fn snapshot_session_output_clamps_capacity_to_remaining_response_payload() {
    let mut state = BrokerState::default();
    state.session_runtime.create_session(9).unwrap();
    let output = vec![b'x'; OUTPUT_BUFFER_CAPACITY];
    assert_eq!(
        state.session_runtime.write_to_session(9, &output),
        Some(output.len())
    );

    let mut request = CommercialMaxProtocolRequest {
        arg0: console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT,
        ..CommercialMaxProtocolRequest::default()
    };
    let mut response = CommercialMaxProtocolResponse::default();
    let header_len = size_of::<super::ConsoleSnapshotSessionOutputRequest>();
    let snapshot_req = super::ConsoleSnapshotSessionOutputRequest {
        session_handle: 9,
        capacity: response.payload.len() as u64,
        count: 0,
        bytes_ptr: 0,
    };
    request.payload[..header_len].copy_from_slice(crate::util::as_bytes(&snapshot_req));
    request.payload_len = header_len as u32;

    assert_eq!(
        super::handle_console_route_request(&request, &mut state, &mut response),
        0
    );
    let expected_count = response.payload.len() - header_len;
    let reported = crate::util::read_unaligned::<super::ConsoleSnapshotSessionOutputRequest>(
        &response.payload,
    );
    assert_eq!(reported.count, expected_count as u64);
    assert_eq!(response.value0, expected_count as u64);
    assert_eq!(
        response.payload_len as usize,
        header_len + expected_count
    );
    assert!(response.payload[header_len..response.payload_len as usize]
        .iter()
        .all(|&b| b == b'x'));
}

#[test]
fn tty_cursor_move_sequence_formats_without_heap_allocation() {
    let mut tty = super::TtySessionState::default();
    tty.write_cursor_move_sequence(1, b'D');
    tty.write_cursor_move_sequence(12, b'C');
    let mut out = [0_u8; 16];
    let count = tty.snapshot_output(&mut out);
    assert_eq!(&out[..count], b"\x1b[D\x1b[12C");
}

#[test]
fn ring_reads_and_snapshots_preserve_wrapped_order_and_destination_tail() {
    let mut ring = std::collections::VecDeque::with_capacity(8);
    ring.extend(b"abcdefgh");
    ring.drain(..5);
    ring.extend(b"ijklm");
    for start in 0..=ring.len() + 1 {
        for capacity in 0..=ring.len() + 2 {
            let expected: Vec<u8> = ring.iter().skip(start).take(capacity).copied().collect();
            let mut dest = vec![0xa5; capacity];
            let count = super::copy_ring_bytes(&ring, start, &mut dest);
            assert_eq!(count, expected.len());
            assert_eq!(&dest[..count], expected.as_slice());
            assert!(dest[count..].iter().all(|byte| *byte == 0xa5));
        }
    }
    let mut tty = super::TtySessionState::default();
    tty.input = ring.clone();
    tty.output = ring;
    let mut dest = [0_u8; 4];
    assert_eq!(tty.read_input(&mut dest), 4);
    assert_eq!(&dest, b"fghi");
    assert_eq!(tty.read_input(&mut dest), 4);
    assert_eq!(&dest, b"jklm");
    assert_eq!(tty.read_input(&mut dest), 0);
    assert_eq!(tty.snapshot_output(&mut dest), 4);
    assert_eq!(&dest, b"jklm");
}

#[test]
fn bulk_output_keeps_the_visible_suffix_and_counts_every_written_byte() {
    let mut tty = super::TtySessionState::default();
    tty.push_output_bytes(b"old output");
    tty.output_writes = u64::MAX - 1;
    let bytes: Vec<u8> = (0..OUTPUT_BUFFER_CAPACITY * 2 + 3)
        .map(|index| (index % 251) as u8).collect();
    tty.push_output_bytes(&bytes);
    let mut snapshot = vec![0; OUTPUT_BUFFER_CAPACITY];
    assert_eq!(tty.snapshot_output(&mut snapshot), OUTPUT_BUFFER_CAPACITY);
    assert_eq!(snapshot, bytes[bytes.len() - OUTPUT_BUFFER_CAPACITY..]);
    assert_eq!(tty.output_writes, (u64::MAX - 1).wrapping_add(bytes.len() as u64));
    tty.push_output_bytes(b"tail");
    tty.snapshot_output(&mut snapshot);
    assert_eq!(&snapshot[OUTPUT_BUFFER_CAPACITY - 4..], b"tail");
    assert_eq!(&snapshot[..OUTPUT_BUFFER_CAPACITY - 4],
        &bytes[bytes.len() - OUTPUT_BUFFER_CAPACITY + 4..]);
}

#[test]
fn bulk_newline_mapping_preserves_crlf_and_per_write_boundaries() {
    let mut tty = super::TtySessionState::default();
    assert_eq!(tty.write(b"a\nb\r\nc\n\n"), 8);
    tty.write(b"\r");
    tty.write(b"\n");
    let mut dest = [0_u8; 32];
    let count = tty.snapshot_output(&mut dest);
    assert_eq!(&dest[..count], b"a\r\nb\r\nc\r\n\r\n\r\r\n");
    assert_eq!(tty.output_writes, count as u64);
}

#[test]
fn canonical_commits_reuse_edit_storage_and_raw_transition_stays_bounded() {
    let mut tty = super::TtySessionState::default();
    tty.edit.extend_from_slice(b"command");
    tty.edit_cursor = tty.edit.len();
    let capacity = tty.edit.capacity();
    tty.commit_line();
    assert_eq!(tty.edit.capacity(), capacity);
    assert!(tty.edit.is_empty());
    let mut line = [0_u8; 8];
    assert_eq!(tty.read_input(&mut line), 8);
    assert_eq!(&line, b"command\n");

    tty.input.resize(super::INPUT_BUFFER_CAPACITY - 2, b'x');
    tty.edit.extend_from_slice(b"abcd");
    tty.edit_cursor = 4;
    let mut raw = tty.termios;
    raw.c_lflag &= !rustos_user_abi::linux::ICANON;
    tty.set_termios(raw, false);
    assert_eq!(tty.input.len(), super::INPUT_BUFFER_CAPACITY);
    assert_eq!(tty.input.pop_back(), Some(b'b'));
    assert_eq!(tty.input.pop_back(), Some(b'a'));
    assert!(tty.edit.is_empty());
    assert_eq!(tty.edit.capacity(), capacity);
    assert_eq!(tty.edit_cursor, 0);
}
