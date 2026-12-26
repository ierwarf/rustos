//! Session runtime IPC endpoint dispatch, console routing, and focus state.
//!
//! - **Owner:** `runtimed` owns session graph, TTY ioctl, focus, and console routing policy.
//! - **Boundary:** All IPC requests validate envelope version, protocol, sender identity, and ioctl.
//! - **Lifecycle:** Drain or bounded idle receive, authorize, handle or park, reply once.
//! - **Concurrency:** Win32 spawn/activate run on detached threads; broker loop owns `BrokerState`.
//! - **Failure:** Malformed requests, unauthorized senders, and unknown sessions return explicit errno.
//! - **Forbidden:** Advancing graph generation on read-only snapshots or accepting unauthenticated senders.
//! - **Evidence:** `runtimed::session::tests`.

use std::collections::{BTreeMap, VecDeque};
use std::mem::size_of;
use std::time::{Duration, Instant};

use keyboard_core::KeyCode;
use runtime_control::{
    load_runtime_default_env, RuntimeEnvScope, DEFAULT_RUNTIME_ENV_REGISTRY_PATH,
};
use rustos_user_abi::console::{
    self as console_abi, ConsoleSendInputEventRequest, ConsoleSessionInfo, ConsoleSetFocusRequest,
    ConsoleSnapshotSessionOutputRequest, ConsoleSnapshotSessionsRequest, ConsoleStateInfo,
};
use rustos_user_abi::device::{InputEvent, INPUT_ACTION_RELEASED, INPUT_KIND_KEYBOARD};
use rustos_user_abi::linux::LinuxTermios;
use rustos_user_abi::syscall::{
    CommercialMaxCapabilityLeaseWire, CommercialMaxProtocolDescriptorWire,
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, IpcRecvWithSenderArgs,
    WaitSetSignalBrokerArgs, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_SESSIOND,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ, COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE, COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
    COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS, COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH,
    COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD, COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD,
    COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE, COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP,
    IPC_SERVICE_DEVMGRD, IPC_SERVICE_SESSION_RUNTIME, SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS,
    SESSIOND_CONSOLE_READINESS_LIVE, SESSIOND_CONSOLE_READINESS_READY,
    SESSIOND_CONSOLE_READ_WAIT_MAX_MS,
    SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED, SYS_RUSTOS_IPC_REPLY,
    SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER, SYS_RUSTOS_WAITSET_SIGNAL_BROKER, WAITSET_ABI_VERSION,
    WAITSET_PROVIDER_SESSIOND,
};

use crate::{
    boot_line, CONSOLE_SESSION_STATE_RUNNING, LINUX_FIONREAD, LINUX_TCGETS, LINUX_TCSETS,
    LINUX_TCSETSF, LINUX_TCSETSW, UI_SERVER_BOOTSTRAP_ENV, UI_SERVER_DESKTOP_FILE_ID,
    UI_SERVER_DISPLAY_NAME, UI_SERVER_EXEC_PATH, UI_SERVER_TASK_WEIGHT_MICROS,
};
use crate::{BrokerState, LaunchEntry, RunningProcess};

use super::waiters::{
    console_graph_wait_park_budget, console_read_park_budget, publish_input_readiness,
    report_console_input_edge, ConsoleGraphWaiter, ConsoleInputEdge, ConsoleReadWaiter,
};

static LAST_SESSION_WAIT_NANOS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

pub(crate) fn take_last_session_wait() -> Option<Duration> {
    let nanos = LAST_SESSION_WAIT_NANOS.swap(u64::MAX, std::sync::atomic::Ordering::Relaxed);
    (nanos != u64::MAX).then(|| Duration::from_nanos(nanos))
}

fn record_last_session_wait(elapsed: Duration) {
    let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX - 1);
    LAST_SESSION_WAIT_NANOS.store(nanos.min(u64::MAX - 1), std::sync::atomic::Ordering::Relaxed);
}

/// Service one session request.
///
/// `wait` is `None` for a drain pass, which must never block because the caller
/// still has other sources to visit. It is `Some(budget)` for the broker's idle
/// wait, where blocking on this endpoint *is* the idle: an arriving request
/// wakes the broker at once, and the budget still bounds how long the sources
/// that have no wake object - child exits, the control socket, retry deadlines
/// - wait for their next visit.
pub(crate) fn service_session_endpoint(
    endpoint: Option<u64>,
    state: &mut BrokerState,
    wait: Option<Duration>,
) -> bool {
    let Some(endpoint) = endpoint else {
        return false;
    };
    let mut request = CommercialMaxProtocolRequest::default();
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let received = match wait {
        // SAFETY: `request`, `reply_cap`, `sender_pid`, and `sender_tid` are live,
        // exclusively borrowed locals valid for the duration of the syscall.
        None => unsafe {
            rustos_svc_runtime::syscall::syscall6(
                SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER,
                endpoint,
                (&mut request as *mut CommercialMaxProtocolRequest) as u64,
                size_of::<CommercialMaxProtocolRequest>() as u64,
                (&mut reply_cap as *mut u64) as u64,
                (&mut sender_pid as *mut u64) as u64,
                (&mut sender_tid as *mut u64) as u64,
            ) as i64
        },
        Some(budget) => {
            // The kernel rejects a zero budget, and a due deadline can round to
            // zero here. One millisecond is the floor that keeps an expired
            // timer from turning this wait into a spin.
            let budget_ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX).max(1);
            let args = IpcRecvWithSenderArgs {
                endpoint,
                request_ptr: (&mut request as *mut CommercialMaxProtocolRequest) as u64,
                request_capacity: size_of::<CommercialMaxProtocolRequest>() as u64,
                reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
            };
            let wait_started = Instant::now();
            // SAFETY: `args` and all referenced local output buffers remain live
            // and exclusively borrowed for the bounded blocking receive.
            let received = unsafe {
                rustos_svc_runtime::syscall::syscall2(
                    SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                    (&args as *const IpcRecvWithSenderArgs) as u64,
                    budget_ms,
                ) as i64
            };
            record_last_session_wait(wait_started.elapsed());
            received
        }
    };
    if received < 0 {
        return false;
    }
    rustos_svc_runtime::kcov::reset_local();
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let direct_sender = request.subject_is_exact_sender(sender_pid, sender_tid);
    let delegated_by_devmgrd = !direct_sender
        && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_DEVMGRD, sender_pid) >= 0;
    response.status = if received as usize != size_of::<CommercialMaxProtocolRequest>() {
        libc::EINVAL
    } else if !session_ingress_identity_authorized(
        &request,
        sender_pid,
        sender_tid,
        delegated_by_devmgrd,
    ) {
        libc::EACCES
    } else if matches!(
        request.header.op,
        COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD | COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD
    ) {
        if !request.has_valid_envelope()
            || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_SESSIOND
        {
            libc::EINVAL
        } else {
            let spawned = std::thread::Builder::new()
                .name(String::from("win32-proc-rpc"))
                .stack_size(128 * 1024)
                .spawn(move || {
                    let mut worker_resp = CommercialMaxProtocolResponse {
                        header: request.header,
                        ..CommercialMaxProtocolResponse::default()
                    };
                    worker_resp.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
                    worker_resp.descriptor_count = 1;
                    worker_resp.descriptors[0] =
                        session_descriptor("win32-proc", request.header.op, request.arg0, 0);
                    worker_resp.capability = session_capability("win32-proc", request.header.op);
                    worker_resp.status = match request.header.op {
                        COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD => {
                            let path_len = (request.path_len as usize).min(request.path.len());
                            let payload_len =
                                (request.payload_len as usize).min(request.payload.len());
                            let Ok(exec_path) = std::str::from_utf8(&request.path[..path_len])
                            else {
                                worker_resp.status = libc::EINVAL;
                                // SAFETY: `worker_resp` is a live initialized local valid for the reply call;
                                // `reply_cap` is owned by this detached worker thread.
                                let _ = unsafe {
                                    rustos_svc_runtime::kcov::flush_to_kernel();
                                    rustos_svc_runtime::syscall::syscall3(
                                        SYS_RUSTOS_IPC_REPLY,
                                        reply_cap,
                                        (&worker_resp as *const CommercialMaxProtocolResponse)
                                            as u64,
                                        size_of::<CommercialMaxProtocolResponse>() as u64,
                                    )
                                };
                                return;
                            };
                            let mut argv: Vec<String> = request.payload[..payload_len]
                                .split(|&b| b == 0)
                                .filter(|part| !part.is_empty())
                                .filter_map(|part| {
                                    std::str::from_utf8(part).ok().map(String::from)
                                })
                                .collect();
                            if argv.is_empty() {
                                argv.push(String::from(exec_path));
                            }
                            match crate::spawn::spawn_exec_with_deadline(
                                exec_path,
                                &argv,
                                &[],
                                false,
                                crate::DEFAULT_USER_TASK_WEIGHT_MICROS,
                                request.arg0,
                                request.arg1 != 0,
                                None,
                                runtime_control::ApplicationRequest::NONE,
                            ) {
                                Ok(child_pid) => {
                                    worker_resp.value0 = child_pid as u64;
                                    0
                                }
                                Err(errno) => errno,
                            }
                        }
                        COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD => {
                            let Ok(child_pid) = i32::try_from(request.arg0) else {
                                worker_resp.status = libc::EINVAL;
                                // SAFETY: `worker_resp` is a live initialized local valid for the reply call;
                                // `reply_cap` is owned by this detached worker thread.
                                let _ = unsafe {
                                    rustos_svc_runtime::kcov::flush_to_kernel();
                                    rustos_svc_runtime::syscall::syscall3(
                                        SYS_RUSTOS_IPC_REPLY,
                                        reply_cap,
                                        (&worker_resp as *const CommercialMaxProtocolResponse)
                                            as u64,
                                        size_of::<CommercialMaxProtocolResponse>() as u64,
                                    )
                                };
                                return;
                            };
                            match crate::spawn::activate_spawned_process_with_deadline(
                                child_pid, None,
                            ) {
                                Ok(()) => 0,
                                Err(errno) => errno,
                            }
                        }
                        _ => libc::EINVAL,
                    };
                    // SAFETY: `worker_resp` is a live initialized local valid for the reply call;
                    // `reply_cap` is owned exclusively by this worker thread.
                    let _ = unsafe {
                        rustos_svc_runtime::kcov::flush_to_kernel();
                        rustos_svc_runtime::syscall::syscall3(
                            SYS_RUSTOS_IPC_REPLY,
                            reply_cap,
                            (&worker_resp as *const CommercialMaxProtocolResponse) as u64,
                            size_of::<CommercialMaxProtocolResponse>() as u64,
                        )
                    };
                });
            if spawned.is_ok() {
                return true;
            }
            libc::EAGAIN
        }
    } else {
        handle_session_request(&request, state, &mut response)
    };
    // A console read that succeeded, found nothing, and whose caller asked to
    // wait is held instead of answered. Everything else - refusals, failures,
    // and reads that did find bytes - is answered right here, unchanged.
    // A graph wait whose answer would repeat what the caller already holds is
    // held instead of answered - the compositor asked to be told when the
    // picture changes, and "it has not" is not that answer.
    if let Some(budget) = console_graph_wait_park_budget(&request, &response) {
        let known_generation = request.arg2;
        let mut parked = Box::new(request);
        parked.arg1 = 0;
        if state
            .session_runtime
            .park_console_graph_wait(ConsoleGraphWaiter {
                request: parked,
                reply_cap,
                known_generation,
                deadline: Instant::now() + budget,
                parked_at: Instant::now(),
            })
        {
            return true;
        }
        // The park bound is full; fall through and answer now, which returns
        // this caller to the interval poll it used before parking existed.
    } else if let Some(budget) = console_read_park_budget(&request, &response) {
        let session = request.arg2;
        let mut parked = Box::new(request);
        parked.arg1 = 0;
        if state.session_runtime.park_console_read(ConsoleReadWaiter {
            request: parked,
            reply_cap,
            session,
            deadline: Instant::now() + budget,
        }) {
            return true;
        }
        // The park bound is full. Fall through and answer the empty snapshot,
        // which is exactly what this caller would have received before reads
        // could be parked at all.
    }
    // SAFETY: `response` is a live initialized local valid for the reply call;
    // `reply_cap` was received above and was not transferred to a waiter or worker.
    let reply = unsafe {
        rustos_svc_runtime::kcov::flush_to_kernel();
        rustos_svc_runtime::syscall::syscall3(
            SYS_RUSTOS_IPC_REPLY,
            reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        ) as i64
    };
    if reply < 0 {
        crate::spawn::debug_line("runtimed: session reply failed");
    }
    true
}


pub(super) fn session_ingress_identity_authorized(
    request: &CommercialMaxProtocolRequest,
    sender_pid: u64,
    sender_tid: u64,
    delegated_by_devmgrd: bool,
) -> bool {
    request.subject_is_exact_sender(sender_pid, sender_tid)
        || delegated_by_devmgrd
            && request.header.subject_pid != 0
            && request.header.subject_tid != 0
            && request.header.op != COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP
}

pub(super) fn handle_session_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_SESSIOND
    {
        return libc::EINVAL;
    }
    if !session_op_accepts_ioctl(request.header.op, request.arg0) {
        return libc::ENOTTY;
    }
    match request.header.op {
        COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH => {
            handle_session_graph_request(request, state, response)
        }
        COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE => {
            handle_tty_line_request(request, state, response)
        }
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE => {
            handle_console_route_request(request, state, response)
        }
        COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS => {
            let status = handle_foreground_focus_request(request, state, response);
            if status != 0 {
                return status;
            }
            response.descriptor_count = 1;
            response.descriptors[0] =
                session_descriptor("foreground-focus", request.header.op, response.value0, 0);
            response.capability = session_capability("foreground-focus", request.header.op);
            0
        }
        COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP => {
            response.value0 = u64::from(state.ui_ready);
            response.value1 = u64::from(state.launch_catalog_loaded);
            response.descriptor_count = 1;
            response.descriptors[0] = session_descriptor(
                "ui-bootstrap",
                request.header.op,
                response.value0,
                response.value1,
            );
            0
        }
        _ => libc::EINVAL,
    }
}

fn handle_foreground_focus_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    match request.arg0 {
        0 => {
            response.value0 = focused_session_handle(state);
            0
        }
        console_abi::CONSOLE_IOCTL_SET_FOCUS => {
            if request.payload_len as usize != size_of::<ConsoleSetFocusRequest>() {
                return libc::EINVAL;
            }
            let focus = crate::util::read_unaligned::<ConsoleSetFocusRequest>(&request.payload);
            set_focused_session_handle(state, focus.session_handle)
        }
        _ => libc::ENOTTY,
    }
}

pub(super) fn session_op_accepts_ioctl(op: u16, request_number: u64) -> bool {
    if request_number == 0 {
        return true;
    }
    match op {
        COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH => matches!(
            request_number,
            console_abi::CONSOLE_IOCTL_GET_STATE | console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSIONS
        ),
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE => matches!(
            request_number,
            console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
                | console_abi::CONSOLE_IOCTL_SEND_INPUT_EVENT
                | console_abi::CONSOLE_IOCTL_CREATE_SESSION
                | console_abi::CONSOLE_IOCTL_CLOSE_SESSION
                | console_abi::CONSOLE_IOCTL_BIND_CURRENT_SESSION
                | console_abi::CONSOLE_IOCTL_SET_SESSION_STATE
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE
        ),
        COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS => {
            request_number == console_abi::CONSOLE_IOCTL_SET_FOCUS
        }
        COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE => matches!(
            request_number,
            LINUX_TCGETS | LINUX_TCSETS | LINUX_TCSETSW | LINUX_TCSETSF | LINUX_FIONREAD
        ),
        COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP
        | COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD
        | COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD => false,
        _ => false,
    }
}

fn handle_tty_line_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    let session = request.arg2;
    if session == 0 {
        return libc::EINVAL;
    }
    response.descriptor_count = 1;
    response.descriptors[0] = session_descriptor("tty-line", request.header.op, session, 0);
    response.capability = session_capability("tty-line", request.header.op);
    match request.arg0 {
        LINUX_TCGETS => {
            let Some(termios) = state.session_runtime.termios(session) else {
                return libc::ENODEV;
            };
            copy_payload(response, crate::util::as_bytes(&termios))
        }
        LINUX_TCSETS | LINUX_TCSETSW | LINUX_TCSETSF => {
            if request.payload_len as usize != size_of::<LinuxTermios>() {
                return libc::EINVAL;
            }
            let termios = crate::util::read_unaligned::<LinuxTermios>(&request.payload);
            if !state
                .session_runtime
                .set_termios(session, termios, request.arg0 == LINUX_TCSETSF)
            {
                return libc::ENODEV;
            }
            0
        }
        LINUX_FIONREAD => {
            let Some(pending) = state.session_runtime.pending_input_len(session) else {
                return libc::ENODEV;
            };
            response.value0 = pending as u64;
            0
        }
        _ => libc::ENOTTY,
    }
}

pub(super) fn handle_console_route_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    response.descriptor_count = 1;
    response.descriptors[0] = session_descriptor(
        "console-route",
        request.header.op,
        request.arg2,
        request.arg0,
    );
    response.capability = session_capability("console-route", request.header.op);
    match request.arg0 {
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE => {
            let session = request.arg2;
            if session == 0 || request.payload_len as usize > request.payload.len() {
                return libc::EINVAL;
            }
            let payload_len = request.payload_len as usize;
            let Some(written) = state
                .session_runtime
                .write_to_session(session, &request.payload[..payload_len])
            else {
                return libc::ENODEV;
            };
            response.value0 = written as u64;
            0
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ => {
            let session = request.arg2;
            let capacity = request.arg3.min(response.payload.len() as u64) as usize;
            if session == 0 || capacity == 0 {
                return libc::EINVAL;
            }
            let Some(read) = state
                .session_runtime
                .read_from_session(session, &mut response.payload[..capacity])
            else {
                return libc::ENODEV;
            };
            response.payload_len = read as u32;
            response.value0 = read as u64;
            0
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS => {
            let session = request.arg2;
            if session == 0 || request.payload_len != 0 || request.arg3 != 0 {
                return libc::EINVAL;
            }
            let (ready, live, generation) = state.session_runtime.input_readiness_snapshot(session);
            response.value0 = if ready {
                SESSIOND_CONSOLE_READINESS_READY
            } else {
                0
            } | if live {
                SESSIOND_CONSOLE_READINESS_LIVE
            } else {
                0
            };
            response.value1 = generation;
            0
        }
        // The graph subject takes no session argument: its answer is about
        // every session at once, so naming one would be a lie about what
        // moved. `arg2` instead carries the generation the caller already
        // holds, which is what lets this reply be withheld until it would say
        // something new. `arg1` is the park budget, exactly as for a read.
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS => {
            if request.payload_len != 0 || request.arg3 != 0 {
                return libc::EINVAL;
            }
            // A console graph is live whenever the broker is answering, and it
            // is "ready" in the sense the compositor cares about whenever it
            // has ever produced anything to draw.
            let generation = state.session_runtime.graph_generation();
            response.value0 = SESSIOND_CONSOLE_READINESS_LIVE
                | if generation > 1 {
                    SESSIOND_CONSOLE_READINESS_READY
                } else {
                    0
                };
            response.value1 = generation;
            0
        }
        console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT => {
            if request.payload_len as usize != size_of::<ConsoleSnapshotSessionOutputRequest>() {
                return libc::EINVAL;
            }
            let mut snapshot = crate::util::read_unaligned::<ConsoleSnapshotSessionOutputRequest>(
                &request.payload,
            );
            let header_len = size_of::<ConsoleSnapshotSessionOutputRequest>();
            let max_output = response.payload.len().saturating_sub(header_len);
            let capacity = snapshot.capacity.min(max_output as u64) as usize;
            let Some(count) = state.session_runtime.snapshot_output(
                snapshot.session_handle,
                &mut response.payload[header_len..header_len + capacity],
            ) else {
                return libc::EINVAL;
            };
            snapshot.count = count as u64;
            let payload_len = header_len.saturating_add(count);
            response.payload[..header_len].copy_from_slice(crate::util::as_bytes(&snapshot));
            response.payload_len = payload_len as u32;
            response.value0 = count as u64;
            0
        }
        console_abi::CONSOLE_IOCTL_SEND_INPUT_EVENT => {
            if request.payload_len as usize != size_of::<ConsoleSendInputEventRequest>() {
                return libc::EINVAL;
            }
            let input =
                crate::util::read_unaligned::<ConsoleSendInputEventRequest>(&request.payload);
            let generation_before = state.session_runtime.graph_generation();
            let waiters_before = state.session_runtime.console_graph_waiters.len();
            let termios_before = state.session_runtime.termios(input.session_handle);
            let result = state
                .session_runtime
                .handle_input_event(input.session_handle, input.event);
            report_console_input_edge(
                &result,
                ConsoleInputEdge {
                    generation_before,
                    generation_after: state.session_runtime.graph_generation(),
                    waiters_before,
                    action: input.event.action,
                    text: input.event.text,
                    termios: termios_before,
                },
            );
            match result {
                Ok(became_ready) => {
                    if became_ready {
                        publish_input_readiness(
                            input.session_handle,
                            state.session_runtime.input_readiness_generation(),
                        );
                    }
                    0
                }
                Err(errno) => errno,
            }
        }
        _ => {
            response.value0 = state
                .running
                .values()
                .filter(|program| program.session_handle != 0)
                .count() as u64;
            0
        }
    }
}


pub(super) fn handle_session_graph_request(
    request: &CommercialMaxProtocolRequest,
    state: &BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    let session_count = state
        .running
        .values()
        .filter(|program| program.session_handle != 0)
        .count();
    response.value0 = focused_session_handle(state);
    response.value1 = session_count as u64;
    fill_session_program_descriptors(state, response);

    match request.arg0 {
        0 => 0,
        console_abi::CONSOLE_IOCTL_GET_STATE => {
            let info = ConsoleStateInfo {
                focused_session_handle: response.value0,
                session_count: session_count as u32,
                reserved: 0,
            };
            copy_payload(response, crate::util::as_bytes(&info))
        }
        console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSIONS => {
            if request.payload_len as usize != size_of::<ConsoleSnapshotSessionsRequest>() {
                return libc::EINVAL;
            }
            let mut snapshot =
                crate::util::read_unaligned::<ConsoleSnapshotSessionsRequest>(&request.payload);
            let capacity = snapshot
                .capacity
                .min(console_abi::MAX_CONSOLE_SESSIONS as u64) as usize;
            let mut payload_len = size_of::<ConsoleSnapshotSessionsRequest>();
            let max_payload_len = payload_len
                .saturating_add(capacity.saturating_mul(size_of::<ConsoleSessionInfo>()));
            if max_payload_len > response.payload.len() {
                return libc::EINVAL;
            }

            let focused = focused_session_handle(state);
            // The reported generation is a change token, so observing it must
            // not change it. It used to be raised to a counter incremented by
            // this very handler, which made every snapshot report a value the
            // caller had never seen: uiserver's refresh worker concluded that
            // every session had new output on every pass, re-fetched all of it,
            // woke the render loop, and skipped its idle wait entirely. Two
            // threads then spun, flooding this endpoint - the same one carrying
            // the shell's keystrokes and console reads.
            let generation = state.session_runtime.output_generation();
            let mut written = 0usize;
            for program in state.running.values() {
                if program.session_handle == 0 || written >= capacity {
                    continue;
                }
                let mut info = ConsoleSessionInfo {
                    session_handle: program.session_handle,
                    state: CONSOLE_SESSION_STATE_RUNNING,
                    focused: u16::from(program.session_handle == focused),
                    reserved: 0,
                    output_generation: generation,
                    ..ConsoleSessionInfo::default()
                };
                crate::util::copy_ascii_into(&mut info.title, &program.display_name);
                let bytes = crate::util::as_bytes(&info);
                response.payload[payload_len..payload_len + bytes.len()].copy_from_slice(bytes);
                payload_len += bytes.len();
                written += 1;
            }
            snapshot.count = written as u64;
            response.payload[..size_of::<ConsoleSnapshotSessionsRequest>()]
                .copy_from_slice(crate::util::as_bytes(&snapshot));
            response.payload_len = payload_len as u32;
            0
        }
        _ => 0,
    }
}

/// Publish running-set membership separately from TTY buffer creation. The
/// launch worker may spend time between those operations, and a termination
/// may remove the TTY before its process record is reaped. Both changes must
/// remain visible to a compositor that no longer polls unchanged graph waits.
pub(crate) fn insert_running_process(state: &mut BrokerState, process: RunningProcess) {
    let console_visible = process.session_handle != 0;
    let previous = state.running.insert(process.pid, process);
    if console_visible || previous.is_some_and(|process| process.session_handle != 0) {
        state.session_runtime.advance_graph_generation();
    }
}

pub(crate) fn remove_running_process(state: &mut BrokerState, pid: i32) -> Option<RunningProcess> {
    let process = state.running.remove(&pid)?;
    if process.session_handle != 0 {
        state.session_runtime.advance_graph_generation();
    }
    Some(process)
}

fn focused_session_handle(state: &BrokerState) -> u64 {
    if state.focused_session_handle != 0 && session_exists(state, state.focused_session_handle) {
        return state.focused_session_handle;
    }
    fallback_focused_session_handle_excluding(state, 0)
}

pub(super) fn set_focused_session_handle(state: &mut BrokerState, session_handle: u64) -> i32 {
    if session_handle == 0 || !session_exists(state, session_handle) {
        return libc::EINVAL;
    }
    publish_focused_session_handle(state, session_handle);
    0
}

pub(crate) fn focus_session_after_spawn(state: &mut BrokerState, session_handle: u64) {
    if session_handle != 0 {
        publish_focused_session_handle(state, session_handle);
    }
}

pub(crate) fn clear_focused_session_if(state: &mut BrokerState, session_handle: u64) {
    if session_handle != 0 && state.focused_session_handle == session_handle {
        let fallback = fallback_focused_session_handle_excluding(state, session_handle);
        publish_focused_session_handle(state, fallback);
    }
}

fn publish_focused_session_handle(state: &mut BrokerState, session_handle: u64) {
    if state.focused_session_handle != session_handle {
        state.focused_session_handle = session_handle;
        state.session_runtime.advance_graph_generation();
    }
}

fn session_exists(state: &BrokerState, session_handle: u64) -> bool {
    state
        .running
        .values()
        .any(|program| program.session_handle == session_handle)
}

fn fallback_focused_session_handle_excluding(state: &BrokerState, excluded_session: u64) -> u64 {
    state
        .running
        .values()
        .filter(|program| program.session_handle != 0 && program.session_handle != excluded_session)
        .map(|program| program.session_handle)
        .max()
        .unwrap_or(0)
}

fn copy_payload(response: &mut CommercialMaxProtocolResponse, bytes: &[u8]) -> i32 {
    if bytes.len() > response.payload.len() {
        return libc::EINVAL;
    }
    response.payload[..bytes.len()].copy_from_slice(bytes);
    response.payload_len = bytes.len() as u32;
    0
}

fn fill_session_program_descriptors(
    state: &BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) {
    let mut count = 0usize;
    for program in state.running.values() {
        if count >= response.descriptors.len() {
            break;
        }
        response.descriptors[count] = session_descriptor(
            program.desktop_file_id.as_str(),
            COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH,
            program.pid as u64,
            program.session_handle,
        );
        count += 1;
    }
    response.descriptor_count = count as u16;
}

fn session_descriptor(
    label: &str,
    op: u16,
    value0: u64,
    value1: u64,
) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_SESSIOND,
        op,
        flags: 0,
        service_id: IPC_SERVICE_SESSION_RUNTIME,
        value0,
        value1,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    crate::util::copy_label(label, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

fn session_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_SESSIOND as u64) << 32) | u64::from(op),
        service_id: IPC_SERVICE_SESSION_RUNTIME,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    crate::util::copy_label(label, &mut capability.label, &mut capability.label_len);
    capability
}

