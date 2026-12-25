//! `sessiond` commercial RPC helpers, console routing, Win32 child lifecycle, and TTY ioctl.
//!
//! - **Owner:** Compat owns user-buffer copyin/copyout and caller-session
//!   binding; `sessiond`/`runtimed` own console routing, TTY discipline, and
//!   Win32 child activation policy.
//! - **Boundary:** Console session handles, response envelopes, readiness masks,
//!   read/write lengths, and TTY payloads are validated before returning or
//!   copying to userspace.
//! - **Lifecycle:** Validate caller snapshot and bounds, classify inline vs
//!   detachable reply authority, invoke bounded commercial RPC, then copy
//!   validated output chunk by chunk.
//! - **Concurrency:** Holds no local locks across IPC; blocking console reads
//!   park at the broker with a bounded unparked fallback sleep to prevent hot
//!   spins under park-queue saturation.
//! - **Failure:** System-session callers and malformed/mismatched responses fail
//!   closed with `EINVAL`/`EPERM`; partial read/write failures return already
//!   transferred byte counts.
//! - **Forbidden:** No elevating missing tasks into the system console, no
//!   rendezvous on detachable console/spawn ops, and no unbounded spin polling.
//! - **Evidence:** `service_ops/ipc_helpers/tests.rs` and `ipc-reply-deadline`.
use super::*;
use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY, COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD,
    COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD,
};

pub fn current_console_session_is_system() -> bool {
    multitask::current_user_snapshot()
        .map(|snapshot| snapshot.console_session().is_system())
        // A missing user task must not be elevated into the system console.
        .unwrap_or(false)
}

fn current_non_system_console_session() -> LinuxResult<u64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let session = snapshot.console_session();
    if session.is_system() {
        return Err(LINUX_EINVAL);
    }
    Ok(session.raw())
}

/// Matches `services/runtimed/src/session.rs`: Win32 spawn/activate spawn a
/// worker thread, and waitable console reads/graph-waits (`arg1 != 0`) may park
/// their reply capability. Every other session operation answers inline.
pub(in crate::user::syscall::linux::service_ops) const fn sessiond_reply_authority(
    op: u16,
    arg0: u64,
    arg1: u64,
) -> ipc_ops::ReplyAuthority {
    match op {
        COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD
        | COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD => ipc_ops::ReplyAuthority::Detachable,
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE
            if matches!(
                arg0,
                COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ
                    | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS
            ) && arg1 != 0 =>
        {
            ipc_ops::ReplyAuthority::Detachable
        }
        _ => ipc_ops::ReplyAuthority::ReceiveThread,
    }
}

fn call_sessiond_commercial(
    op: u16,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    payload: &[u8],
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    log_slow: bool,
) -> LinuxResult<alloc::boxed::Box<CommercialMaxProtocolResponse>> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let mut request = alloc_box_zeroed::<CommercialMaxProtocolRequest>();
    if payload.len() > request.payload.len() {
        return Err(LINUX_EINVAL);
    }
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_SESSIOND;
    request.header.op = op;
    request.header.service_id = IPC_SERVICE_SESSIOND;
    request.header.subject_pid = snapshot.process_id();
    request.header.subject_tid = snapshot.thread_id();
    request.arg0 = arg0;
    request.arg1 = arg1;
    request.arg2 = arg2;
    request.arg3 = arg3;
    request.payload[..payload.len()].copy_from_slice(payload);
    request.payload_len = payload.len() as u32;

    call_checked_service_rpc_boxed_with_authority::<
        CommercialMaxProtocolRequest,
        CommercialMaxProtocolResponse,
    >(
        "sessiond",
        IPC_SERVICE_SESSIOND,
        request.header.op,
        request.header.subject_pid,
        request.header.subject_tid,
        request.as_ref(),
        class,
        timeout_ms,
        sessiond_reply_authority(op, arg0, arg1),
        log_slow,
        None,
        |response: &CommercialMaxProtocolResponse| {
            ipc_ops::validate_commercial_response_envelope(&request, response)?;
            if response.descriptor_count != 1 {
                return Err(LINUX_EINVAL);
            }
            Ok(response.status)
        },
    )
}

pub(crate) fn win32_spawn_child_via_sessiond(
    exec_path: &str,
    argv_blob: &[u8],
    console_session: u64,
    defer_start: bool,
) -> LinuxResult<u64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let mut request = alloc_box_zeroed::<CommercialMaxProtocolRequest>();
    let path_bytes = exec_path.as_bytes();
    if path_bytes.is_empty()
        || path_bytes.len() > request.path.len()
        || argv_blob.len() > request.payload.len()
    {
        return Err(LINUX_EINVAL);
    }
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_SESSIOND;
    request.header.op = COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD;
    request.header.service_id = IPC_SERVICE_SESSIOND;
    request.header.subject_pid = snapshot.process_id();
    request.header.subject_tid = snapshot.thread_id();
    request.arg0 = console_session;
    request.arg1 = u64::from(defer_start);
    request.path[..path_bytes.len()].copy_from_slice(path_bytes);
    request.path_len = path_bytes.len() as u32;
    request.payload[..argv_blob.len()].copy_from_slice(argv_blob);
    request.payload_len = argv_blob.len() as u32;

    let response = call_checked_service_rpc_boxed::<
        CommercialMaxProtocolRequest,
        CommercialMaxProtocolResponse,
    >(
        "sessiond",
        IPC_SERVICE_SESSIOND,
        request.header.op,
        request.header.subject_pid,
        request.header.subject_tid,
        request.as_ref(),
        ipc_ops::ServiceIpcClass::BulkData,
        Some(10_000),
        true,
        None,
        |response: &CommercialMaxProtocolResponse| {
            ipc_ops::validate_commercial_response_envelope(&request, response)?;
            if response.descriptor_count != 1 {
                return Err(LINUX_EINVAL);
            }
            Ok(response.status)
        },
    )?;
    if response.status != 0 {
        return Err(i64::from(response.status.unsigned_abs()));
    }
    if response.value0 == 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(response.value0)
}

pub(crate) fn win32_activate_child_via_sessiond(child_pid: u64) -> LinuxResult<()> {
    let response = call_sessiond_commercial(
        COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD,
        child_pid,
        0,
        0,
        0,
        &[],
        ipc_ops::ServiceIpcClass::BulkData,
        Some(10_000),
        true,
    )?;
    if response.status != 0 {
        return Err(i64::from(response.status.unsigned_abs()));
    }
    Ok(())
}

pub(super) fn check_console_readiness_response(response: &CommercialMaxProtocolResponse) -> LinuxResult<()> {
    if response.payload_len != 0
        || response.value1 == 0
        || response.value0 & !SESSIOND_CONSOLE_READINESS_MASK != 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub fn console_readiness_via_sessiond_with_timeout(
    session_handle: u64,
    timeout_ms: u64,
) -> Result<(bool, bool, u64), i64> {
    if session_handle == 0 {
        return Err(LINUX_EINVAL);
    }
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    if snapshot.console_session().is_system() || snapshot.console_session().raw() != session_handle
    {
        return Err(LINUX_EPERM);
    }
    let response = call_sessiond_console_route(
        session_handle,
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS,
        0,
        0,
        &[],
        ipc_ops::ServiceIpcClass::ReadinessQuery,
        Some(timeout_ms),
        false,
    )?;
    Ok((
        response.value0 & SESSIOND_CONSOLE_READINESS_READY != 0,
        response.value0 & SESSIOND_CONSOLE_READINESS_LIVE != 0,
        response.value1,
    ))
}

/// Wait for the console graph to move past `known_generation`, for at most
/// `wait_ms`, and return the generation the broker reports.
///
/// # Why this does not go through devmgrd
/// Every other console ioctl is authorized by devmgrd and forwarded, which is
/// right for operations that mutate a device. This one only waits, and devmgrd
/// serves its clients from a single loop: a held reply there would stall every
/// unrelated device ioctl for the whole park. Console read, write, and
/// per-session readiness already route straight to the console broker for the
/// same reason, and this is that same rail.
///
/// # What authorizes it instead
/// The console-manager view is not session-bound, so there is no session to
/// check ownership of. The authority is the console handle itself: the caller
/// must already hold an open console description, which only a component the
/// device policy admitted to the console can obtain.
pub fn console_graph_readiness_via_sessiond(
    known_generation: u64,
    wait_ms: u64,
) -> Result<u64, i64> {
    let response = call_sessiond_console_route(
        known_generation,
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
        wait_ms.min(SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS),
        0,
        &[],
        ipc_ops::ServiceIpcClass::InteractiveControl,
        Some(rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS),
        false,
    )?;
    Ok(response.value1)
}

pub fn console_read_via_sessiond(
    user_ptr: u64,
    user_len: usize,
    nonblocking: bool,
) -> Result<u64, i64> {
    if user_len == 0 {
        return Ok(0);
    }
    validate_user_write_as(user_ptr, user_len)?;
    let session = current_non_system_console_session()?;

    let mut copied = 0usize;
    // A blocking console read is the shell's own wait for a keystroke. It used
    // to be a poll loop - ask, get "nothing yet", sleep a tick, ask again -
    // because runtimed answered `CONSOLE_ROUTE_READ` as an immediate snapshot
    // with no way to hold a reply until data arrived. Measured at 8 vCPU that
    // cost about 14.7 ms per empty pass, roughly 10.9 ms of it the round trip
    // itself, for a keystroke that had not happened yet.
    //
    // The read now carries a wait budget, so the broker holds it and answers
    // when a byte appears. The loop below still exists, but a well-behaved
    // broker drives it once per keystroke instead of once per tick.
    let mut empty_polls = 0u64;
    let mut route_ns = 0u64;
    let mut sleep_ns = 0u64;
    let waited_from_ns = crate::arch::rtc::monotonic_nanos();
    while copied < user_len {
        let chunk_len = (user_len - copied).min(COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY);
        // Only a reader that must wait, and has nothing to return yet, asks the
        // broker to hold the read. `empty_console_read_result` already answers
        // every other reader from what it has, so asking to wait would be a
        // budget nobody is waiting on.
        let wait_ms = if nonblocking || copied != 0 {
            0
        } else {
            SESSIOND_CONSOLE_READ_WAIT_MAX_MS
        };
        let route_started_ns = crate::arch::rtc::monotonic_nanos();
        let response = match call_sessiond_console_route(
            session,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ,
            wait_ms,
            chunk_len,
            &[],
            ipc_ops::ServiceIpcClass::BulkData,
            None,
            wait_ms == 0,
        ) {
            Ok(response) => response,
            Err(errno) => return if copied > 0 { Ok(copied as u64) } else { Err(errno) },
        };
        let route_elapsed_ns = crate::arch::rtc::monotonic_nanos().saturating_sub(route_started_ns);
        route_ns = route_ns.saturating_add(route_elapsed_ns);
        let read = response.payload_len as usize;
        if read == 0 {
            if let Some(result) = empty_console_read_result(nonblocking, copied) {
                return result;
            }
            empty_polls = empty_polls.saturating_add(1);
            // A parked read spends its whole budget before answering empty, so
            // re-asking immediately is right. An early empty answer means the
            // broker did not park it - its park bound is full, or it predates
            // parking - and re-asking immediately would be a hot spin against a
            // service that has nothing to give. Sleep exactly as the old loop
            // did in that case. This fallback is not dead code: it is the only
            // thing standing between a full park queue and a spinning kernel.
            if route_elapsed_ns < unparked_console_read_threshold_ns(wait_ms) {
                let sleep_started_ns = crate::arch::rtc::monotonic_nanos();
                multitask::yield_now();
                crate::arch::rtc::sleep(1);
                sleep_ns = sleep_ns.saturating_add(
                    crate::arch::rtc::monotonic_nanos().saturating_sub(sleep_started_ns),
                );
            }
            continue;
        }
        if empty_polls != 0 {
            record_console_read_wait(empty_polls, waited_from_ns, route_ns, sleep_ns);
        }
        let Some(dest) = user_ptr.checked_add(copied as u64) else {
            return if copied > 0 { Ok(copied as u64) } else { Err(LINUX_EINVAL) };
        };
        if let Err(errno) = write_user_bytes_as(dest, &response.payload[..read]) {
            return if copied > 0 { Ok(copied as u64) } else { Err(errno) };
        }
        copied += read;
        multitask::cond_resched();
        if read < chunk_len {
            break;
        }
    }
    Ok(copied as u64)
}

/// Publishes how long one blocking console read spun before data appeared.
///
/// Sampled on the same bounded schedule every high-frequency milestone in this
/// kernel uses: a debugcon line costs roughly 335 us fixed plus 11.1 us per
/// byte, and an idle shell polls about a thousand times a second, so an
/// unbounded record here would cost more than the thing it measures.
///
/// arg0=(empty poll passes, waited microseconds), arg1=running sample count.
fn record_console_read_wait(empty_polls: u64, waited_from_ns: u64, route_ns: u64, sleep_ns: u64) {
    use core::sync::atomic::{AtomicU64, Ordering};
    static CONSOLE_READ_WAITS: AtomicU64 = AtomicU64::new(0);
    const EARLY_CONSOLE_READ_WAIT_SAMPLES: u64 = 32;

    // ORDERING: Relaxed is exact; this counter owns diagnostics only and
    // orders nothing.
    let total = CONSOLE_READ_WAITS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_CONSOLE_READ_WAIT_SAMPLES && total % 256 != 0 {
        return;
    }
    let waited_us = crate::arch::rtc::monotonic_nanos().saturating_sub(waited_from_ns) / 1_000;
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "console-read-wait",
        ((empty_polls & 0xffff_ffff) << 32) | (waited_us & 0xffff_ffff),
        (((route_ns / 1_000) & 0xffff_ffff) << 32) | ((sleep_ns / 1_000) & 0xffff_ffff),
    );
}

/// Below this much elapsed time, an empty console read plainly did not wait,
/// whatever budget it asked for.
///
/// Half the requested budget is deliberately loose. It only has to separate
/// "the broker held this for a quarter second" from "the broker answered at
/// once", and those differ by orders of magnitude, so no plausible scheduling
/// jitter can move a read across this line. A zero budget gives a zero
/// threshold, which no caller can fall below - non-blocking readers never
/// reach the fallback.
fn unparked_console_read_threshold_ns(wait_ms: u64) -> u64 {
    wait_ms.saturating_mul(1_000_000) / 2
}

pub(super) fn empty_console_read_result(nonblocking: bool, copied: usize) -> Option<Result<u64, i64>> {
    if copied != 0 {
        Some(Ok(copied as u64))
    } else if nonblocking {
        Some(Err(LINUX_EAGAIN))
    } else {
        None
    }
}

pub fn console_write_via_sessiond(user_ptr: u64, user_len: usize) -> Result<u64, i64> {
    if user_len == 0 {
        return Ok(0);
    }
    let session = current_non_system_console_session()?;

    let mut copied = 0usize;
    let mut chunk = alloc::vec![0_u8; user_len.min(COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY)];
    while copied < user_len {
        let chunk_len = (user_len - copied).min(chunk.len());
        let Some(src) = user_ptr.checked_add(copied as u64) else {
            return if copied > 0 { Ok(copied as u64) } else { Err(LINUX_EINVAL) };
        };
        if let Err(errno) = read_user_bytes_as(src, &mut chunk[..chunk_len]) {
            return if copied > 0 { Ok(copied as u64) } else { Err(errno) };
        }
        let response = match call_sessiond_console_route(
            session,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE,
            0,
            0,
            &chunk[..chunk_len],
            ipc_ops::ServiceIpcClass::BulkData,
            None,
            true,
        ) {
            Ok(response) => response,
            Err(errno) => return if copied > 0 { Ok(copied as u64) } else { Err(errno) },
        };
        let written = response.value0 as usize;
        if written == 0 {
            break;
        }
        copied += written;
        multitask::cond_resched();
        if written < chunk_len {
            break;
        }
    }
    Ok(copied as u64)
}

/// `wait_ms` is how long the console broker may hold a read that finds no
/// bytes. Zero is the immediate snapshot every non-read route uses and every
/// caller used before reads could be parked.
#[allow(clippy::too_many_arguments)]
fn call_sessiond_console_route(
    session_handle: u64,
    route_request: u64,
    wait_ms: u64,
    read_capacity: usize,
    payload: &[u8],
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    log_slow: bool,
) -> Result<alloc::boxed::Box<CommercialMaxProtocolResponse>, i64> {
    let response = call_sessiond_commercial(
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
        route_request,
        wait_ms,
        session_handle,
        read_capacity as u64,
        payload,
        class,
        timeout_ms,
        log_slow,
    )?;
    match route_request {
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ => {
            if response.payload_len as usize > read_capacity
                || response.value0 != u64::from(response.payload_len)
            {
                return Err(LINUX_EINVAL);
            }
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE => {
            if response.payload_len != 0
                || usize::try_from(response.value0).map_or(true, |written| written > payload.len())
            {
                return Err(LINUX_EINVAL);
            }
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS
        | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS => {
            check_console_readiness_response(&response)?;
        }
        _ => return Err(LINUX_EINVAL),
    }
    Ok(response)
}

pub fn ioctl_tty_via_sessiond(fd: u64, request_number: u64, arg: u64) -> Result<u64, i64> {
    let snapshot = multitask::current_user_snapshot().ok_or(LINUX_EINVAL)?;
    let mut payload_buf = [0_u8; size_of::<linux_abi::LinuxTermios>()];
    let payload = if matches!(
        request_number,
        linux_abi::TCSETS | linux_abi::TCSETSW | linux_abi::TCSETSF
    ) {
        let termios = read_user_struct_as::<linux_abi::LinuxTermios>(arg)?;
        payload_buf.copy_from_slice(as_bytes(&termios));
        &payload_buf[..]
    } else {
        &[][..]
    };
    let response = call_sessiond_commercial(
        COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE,
        request_number,
        fd,
        snapshot.console_session().raw(),
        0,
        payload,
        ipc_ops::ServiceIpcClass::InteractiveControl,
        None,
        true,
    )?;

    match request_number {
        linux_abi::TCGETS => {
            copy_exact_payload_to_user_as(
                arg,
                &response.payload,
                response.payload_len,
                size_of::<linux_abi::LinuxTermios>(),
            )?;
            Ok(0)
        }
        linux_abi::TCSETS | linux_abi::TCSETSW | linux_abi::TCSETSF => {
            exact_payload(&response.payload, response.payload_len, 0)?;
            Ok(0)
        }
        linux_abi::FIONREAD => {
            exact_payload(&response.payload, response.payload_len, 0)?;
            let pending = response.value0.min(i32::MAX as u64) as i32;
            write_user_struct_as(arg, &pending)?;
            Ok(0)
        }
        _ => Err(LINUX_ENOTTY),
    }
}
