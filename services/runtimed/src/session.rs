//! Session runtime, console TTY line discipline, waiters, and IPC dispatch.
//!
//! - **Owner:** `runtimed` owns console session buffers, graph/readiness tokens, focus, and UI bootstrap.
//! - **Boundary:** Session IPC requests, keyboard events, and parked wait budgets are untrusted.
//! - **Lifecycle:** Bootstrap UI server and session endpoint, create/mutate/remove sessions, drain waiters.
//! - **Concurrency:** Broker loop owns `SessionRuntime`; Win32 spawn/activate execute off-loop.
//! - **Failure:** Explicit errno for invalid input/capacity; non-wrapping generation counters fail closed.
//! - **Forbidden:** Advancing tokens on snapshots or dropping parked waiters without replying.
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


mod console_tty;
mod dispatch;
mod runtime;
#[cfg(test)]
mod tests;
mod waiters;

pub(crate) use dispatch::{
    clear_focused_session_if, focus_session_after_spawn, insert_running_process,
    remove_running_process, service_session_endpoint, take_last_session_wait,
};
pub(crate) use runtime::SessionRuntime;
pub(crate) use waiters::{service_console_graph_waiters, service_console_read_waiters};
#[cfg(test)]
use console_tty::{copy_ring_bytes, TtySessionState};
#[cfg(test)]
use dispatch::{
    handle_console_route_request, handle_session_graph_request,
    session_ingress_identity_authorized, session_op_accepts_ioctl, set_focused_session_handle,
};
#[cfg(test)]
use runtime::checked_next_graph_generation;
#[cfg(test)]
use waiters::{console_graph_wait_park_budget, console_read_park_budget, ConsoleReadWaiter};

const INPUT_BUFFER_CAPACITY: usize = 1024;
const EDIT_BUFFER_CAPACITY: usize = 256;
const OUTPUT_BUFFER_CAPACITY: usize = 4096;

/// How many console reads may sit parked at once.
///
/// # Why this is small
/// A parked read holds a reply capability, not an endpoint queue slot: the
/// request was already received, so it no longer counts against
/// `MAX_ENDPOINT_PENDING_MESSAGES`. What it does hold is broker memory - one
/// boxed request each - and a promise to answer. Real console readers are one
/// per foreground TTY session, so eight is generous. Overflow is not an error:
/// a ninth reader is answered immediately with the historical empty snapshot
/// and simply polls the way every reader did before.
/// Each live console session owns at least one input, edit and output
/// buffer. A caller must not grow this user-space service's heap without a
/// finite budget. Kernel Job resource admission remains separately
/// authoritative; this is a Ring3 defence-in-depth ceiling.
pub(crate) const MAX_LIVE_CONSOLE_SESSIONS: usize = 256;

const MAX_PARKED_CONSOLE_READS: usize = 8;

/// How many console-graph waits may sit parked at once. Its observers are
/// compositors, of which a running system has one, so this is bound-for-safety
/// rather than a working set. Overflow answers immediately, which returns that
/// caller to the interval poll it used before rather than failing it.
const MAX_PARKED_CONSOLE_GRAPH_WAITS: usize = 4;


pub(super) fn bootstrap_ui_server(state: &mut BrokerState) -> Result<(), i32> {
    boot_line("runtimed: waiting for devmgrd before ui bootstrap");
    wait_for_service_endpoint(IPC_SERVICE_DEVMGRD)?;
    match spawn_ui_server_once(state) {
        Err(errno) if ui_bootstrap_may_retry_immediately(errno) => {
            // Every bounded IPC layer revokes its reply capability before it
            // reports ETIMEDOUT, so the exact retry cannot overlap the first
            // environment/VFS/loader transaction. A second failure returns
            // to the ordinary bounded retry owner.
            boot_line("runtimed: ui bootstrap timed out; one immediate retry");
            spawn_ui_server_once(state)
        }
        result => result,
    }
}

fn spawn_ui_server_once(state: &mut BrokerState) -> Result<(), i32> {
    let (args, env) = ui_server_bootstrap_args_env()?;
    let entry = LaunchEntry {
        desktop_file_id: String::from(UI_SERVER_DESKTOP_FILE_ID),
        package_id: String::from("uiserver"),
        display_name: String::from(UI_SERVER_DISPLAY_NAME),
        exec: String::from(UI_SERVER_EXEC_PATH),
        runtime_deps: Vec::new(),
        restart: true,
        weight_micros: UI_SERVER_TASK_WEIGHT_MICROS,
        logical_admin: false,
        console_hosted: false,
        args,
        env,
        application_request: crate::UI_SERVER_APPLICATION_REQUEST,
        private_smp_qualification: None,
    };
    super::spawn::spawn_tracked_process(state, entry)
}

fn ui_bootstrap_may_retry_immediately(errno: i32) -> bool {
    errno == libc::ETIMEDOUT
}

fn wait_for_service_endpoint(service_id: u64) -> Result<(), i32> {
    // Initd's deferred-start contract publishes devmgrd before it activates
    // runtimed. Repeating policy lookup here can only amplify one unavailable
    // dependency into thousands of rootd IPC turns. A transient violation is
    // retried by the existing 500 ms UI-bootstrap owner.
    let endpoint = super::spawn::lookup_service_endpoint(service_id);
    if endpoint > 0 {
        Ok(())
    } else if endpoint < 0 {
        Err((-endpoint) as i32)
    } else {
        Err(libc::ENOENT)
    }
}

pub(super) fn create_session_endpoint() -> Option<u64> {
    let started_at = Instant::now();
    super::spawn::debug_line("runtimed: session endpoint create begin");
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(size_of::<CommercialMaxProtocolRequest>() as u64, 0);
    if endpoint < 0 {
        super::spawn::debug_line("runtimed: session endpoint create failed");
        return None;
    }
    super::spawn::debug_line(
        format!(
            "runtimed: session endpoint create done elapsed_ms={}",
            started_at.elapsed().as_millis()
        )
        .as_str(),
    );
    super::spawn::debug_line("runtimed: session endpoint register begin");
    let register =
        rustos_svc_runtime::ipc::register_service_endpoint(IPC_SERVICE_SESSION_RUNTIME, endpoint as u64);
    if register < 0 {
        super::spawn::debug_line(
            format!(
                "runtimed: session endpoint register failed errno={}",
                -register
            )
            .as_str(),
        );
        return None;
    }
    super::spawn::debug_line(
        format!(
            "runtimed: session policy endpoint registered endpoint={endpoint} elapsed_ms={}",
            started_at.elapsed().as_millis()
        )
        .as_str(),
    );
    Some(endpoint as u64)
}


/// Longest the broker itself holds a console-graph wait before answering.
///
/// Kernel compat issues `CONSOLE_ROUTE_GRAPH_READINESS` under
/// `InteractiveControl` (100 ms hard ceiling). Because `runtimed` runs in the
/// `User` scheduling class after UI bootstrap, parking for the full 80 ms ABI
/// cap leaves only 20 ms for arrival, idle-wait wakeup, and reply
/// under 16-vCPU contention. The separate internal cap leaves reply headroom
/// while still waking immediately on every edge.
// timing(expiry): cap of a parked console graph wait; every graph edge ends the park early, the cap is the reply deadline headroom
const CONSOLE_GRAPH_PARK_BUDGET_CAP_MS: u64 = 70;


fn ui_server_bootstrap_args_env() -> Result<(Vec<String>, Vec<String>), i32> {
    // Bootstrap happens before the full launch catalog is needed. Keep its
    // two sealed service-local defaults in the binary and validate them
    // against the generated catalog when that catalog is admitted. Scanning
    // every desktop entry here serializes UI startup behind DVM cold reads.
    boot_line("runtimed: ui bootstrap env load begin");
    let mut env =
        load_runtime_default_env(DEFAULT_RUNTIME_ENV_REGISTRY_PATH, RuntimeEnvScope::Init)
            .map_err(runtime_registry_errno)?;
    boot_line("runtimed: ui bootstrap env load done");
    let manifest_env = UI_SERVER_BOOTSTRAP_ENV
        .iter()
        .map(|value| String::from(*value))
        .collect::<Vec<_>>();
    merge_manifest_env_into(&mut env, manifest_env.as_slice());
    Ok((Vec::new(), env))
}

fn runtime_registry_errno(error: std::io::Error) -> i32 {
    match error.raw_os_error() {
        Some(errno) if errno > 0 => errno,
        _ => libc::EIO,
    }
}

fn merge_manifest_env_into(env: &mut Vec<String>, manifest_env: &[String]) {
    for value in manifest_env {
        let Some(eq) = value.find('=') else {
            continue;
        };
        let key_prefix = &value[..=eq];
        env.retain(|existing| !existing.starts_with(key_prefix));
        env.push(value.clone());
    }
}
