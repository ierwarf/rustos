//! Input transport consumer, validation, session policy, and readiness owner.
//!
//! - **Owner:** `inputd` owns DVM record validation, translation, session
//!   authority, policy queue, and readiness generation.
//! - **Boundary:** Transport records, session changes, reader authorization,
//!   and cross-service lifecycle replies are untrusted.
//! - **Lifecycle:** Acquire exact consumer lease, ingest bounded batches,
//!   validate/translate, publish generation, authorize/read, reset/revoke, and
//!   withdraw on owner exit.
//! - **Concurrency:** Ingestion uses atomic arm/recheck and bounded queue turns;
//!   local locks are released before netd/session authority calls.
//! - **Failure:** Malformed sequence/checksum/input, queue pressure, timeout,
//!   consumer exit, session reset, and transport revoke preserve edge events
//!   or fail explicitly.
//! - **Forbidden:** No ring0 decode, polling, lossy key/button coalescing,
//!   foreign reader, or native-device fallback.
//! - **Evidence:** `input-delivery-lifecycle`, `dvm-input-ingress`, and
//!   `waitset`.
use std::collections::VecDeque;
use std::io::Write;
use std::mem::size_of;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard};
use std::thread;
use std::time::Duration;

mod dvm_protocol;
mod dvm_session_sync;
mod queue_handoff;
mod service_loop;
#[path = "main/dvm_ingress.rs"]
mod dvm_ingress;
#[path = "main/ipc_policy.rs"]
mod ipc_policy;
#[path = "main/queue.rs"]
mod queue;

use dvm_ingress::*;
use ipc_policy::*;
use queue::*;

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
#[path = "main/tests.rs"]
mod tests;


use keyboard_core::{KeyAction, KeyboardDriver, KeyboardEvent};
use rustos_user_abi::syscall::{
    identity_is_exact_sender, CommercialMaxCapabilityLeaseWire,
    CommercialMaxProtocolDescriptorWire, CommercialMaxProtocolRequest,
    CommercialMaxProtocolResponse, InputDvmRecordWire, InputIngestBrokerArgs,
    InputPointerPacketWire, InputPointerPositionWire, InputStatsBrokerArgs, InputStatsWire,
    InputdIpcRequest, InputdIpcResponse, InputdReadCommitArgs, InputdReadHeader,
    NetdIpcRequest, NetdIpcResponse, COMMERCIAL_MAX_INPUTD_OP_DROP_POLICY,
    COMMERCIAL_MAX_INPUTD_OP_EVDEV_TRANSLATE, COMMERCIAL_MAX_INPUTD_OP_INPUT_READER,
    COMMERCIAL_MAX_INPUTD_OP_INPUT_STATS, COMMERCIAL_MAX_INPUTD_OP_LAYOUT_POLICY,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_INPUTD, INPUTD_ACCESS_EVDEV, INPUTD_ACCESS_NATIVE,
    INPUTD_INGEST_MAX_EVENTS, INPUTD_IPC_ABI_VERSION, INPUTD_READ_HEADER_BYTES,
    INPUTD_IPC_OP_PING, INPUTD_IPC_OP_READ, INPUTD_IPC_OP_STATS,
    INPUTD_READ_FLAG_NONBLOCK, INPUTD_READ_PAYLOAD_CAPACITY, IPC_MAX_INLINE_BYTES,
    IPC_SERVICE_INPUTD, NETD_DVM_SESSION_GRANT,
    NETD_DVM_SESSION_REVOKE, NETD_IPC_ABI_VERSION, NETD_IPC_OP_DVM_SESSION,
    NETD_IPC_REQUEST_HEADER_SIZE, SYS_RUSTOS_INPUT_INGEST_BROKER,
    SYS_RUSTOS_INPUT_STATS_BROKER, SYS_RUSTOS_INPUT_WAIT_BROKER,
};
#[cfg(not(test))]
use rustos_user_abi::syscall::{
    WaitSetSignalBrokerArgs, SYS_RUSTOS_WAITSET_SIGNAL_BROKER, WAITSET_ABI_VERSION,
    WAITSET_INPUT_EVDEV_OBJECT_ID, WAITSET_INPUT_NATIVE_OBJECT_ID, WAITSET_PROVIDER_INPUTD,
    WAITSET_SIGNAL_FLAG_READY,
};

// The DVM ingestion worker waits on the MSI-X-published ring and transfers
// bounded batches into this user-space queue independently of app reads. App
// requests still own reader authorization and event serialization; no polling
// client is allowed to become the liveness dependency for transport progress.
const INPUTD_QUEUE_MAX_EVENTS: usize = 4096;
static REPLY_FAILURE_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();
const INPUTD_MAX_NATIVE_READ_BYTES: u64 = input_evdev::MAX_NATIVE_READ_BYTES as u64;
const INPUTD_MAX_EVDEV_READ_BYTES: u64 = input_evdev::MAX_EVDEV_READ_BYTES as u64;

fn start_supervisor_heartbeat()->Result<(),std::io::Error>{
    // Exact-incarnation slow control. This independent worker does not own
    // service request locks, fd handles or a fast syscall path.
    thread::Builder::new().name("inputd-health".into())
        .spawn(||{
            let mut heartbeat=rustos_svc_runtime::heartbeat::Heartbeat::new(
                rustos_user_abi::syscall::IPC_SERVICE_INPUTD,
            );
            loop {
                let now=rustos_svc_runtime::syscall::monotonic_nanos();
                let _=heartbeat.poll(now);
                // timing(heartbeat): watchdog liveness proof at a fixed cadence independent of input traffic
                thread::sleep(Duration::from_millis(1_000));
            }
        }).map(|_|())
}

fn main() {
    rustos_svc_runtime::kcov::init_tag("inputd");
    observability_client::info!("inputd", service, "service started");
    service_loop::run();
}


fn dispatch(
    request: &InputdIpcRequest,
    response: &mut InputdIpcResponse,
    queue: &mut InputQueue,
) -> i32 {
    match request.op {
        INPUTD_IPC_OP_PING => {
            response.approved_len = request.requested_len;
            0
        }
        INPUTD_IPC_OP_STATS => match fetch_stats(queue) {
            Ok(stats) => {
                response.stats = stats;
                0
            }
            Err(errno) => errno,
        },
        _ => libc::EINVAL,
    }
}

fn dispatch_read(
    request: &InputdIpcRequest,
    queue: &mut InputQueue,
    payload: &mut [u8; INPUTD_READ_PAYLOAD_CAPACITY],
    copyout: impl FnOnce(&InputdIpcRequest, &[u8]) -> Result<(), i32>,
) -> Result<usize, i32> {
    // The service loop verified the stamped subject; the broker revalidates
    // the kernel permit and exact description at copyout. Queue custody does
    // not move until that one bounded, non-IPC copy returns successfully.
    let limit = match request.access {
        INPUTD_ACCESS_NATIVE => INPUTD_MAX_NATIVE_READ_BYTES,
        INPUTD_ACCESS_EVDEV => INPUTD_MAX_EVDEV_READ_BYTES,
        _ => return Err(libc::EINVAL),
    };
    let requested = request.requested_len.min(limit) as usize;
    let staged = match request.access {
        INPUTD_ACCESS_NATIVE => stage_native_payload(queue, payload, requested)?,
        INPUTD_ACCESS_EVDEV => stage_evdev_payload(queue, payload, requested)?,
        _ => return Err(libc::EINVAL),
    };
    copyout(request, &payload[..staged.bytes])?;
    let written = staged.bytes;
    staged.consume(queue);
    Ok(written)
}


fn publish_readiness(generation: u64, before: [bool; 2], after: [bool; 2]) {
    #[cfg(test)]
    let _ = (generation, before, after);
    #[cfg(not(test))]
    {
        for (index, object_id) in [WAITSET_INPUT_NATIVE_OBJECT_ID, WAITSET_INPUT_EVDEV_OBJECT_ID]
            .into_iter().enumerate()
        {
            if before[index] == after[index] { continue; }
            let flags = if after[index] { WAITSET_SIGNAL_FLAG_READY } else { 0 };
            let args = WaitSetSignalBrokerArgs {
                abi_version: WAITSET_ABI_VERSION,
                provider: WAITSET_PROVIDER_INPUTD,
                flags,
                object_id,
                generation,
                reserved0: 0,
            };
            let result = syscall1(
                SYS_RUSTOS_WAITSET_SIGNAL_BROKER,
                (&args as *const WaitSetSignalBrokerArgs) as u64,
            );
            if result < 0 {
                debug_line("inputd: readiness publication failed");
                std::process::exit(134);
            }
        }
    }
}


fn syscall0(number: u64) -> i64 {
    // SAFETY: raw `syscall(2)` with no pointer arguments; the number is one of the
    // RustOS broker numbers, which validate everything themselves.
    unsafe { libc::syscall(number as libc::c_long) as i64 }
}

fn syscall1(number: u64, arg0: u64) -> i64 {
    // SAFETY: raw `syscall(2)` whose one argument is either an integer or the address
    // of a broker args struct the caller keeps alive across the call; the kernel
    // copies it by value and validates every embedded pointer.
    unsafe { libc::syscall(number as libc::c_long, arg0) as i64 }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

fn debug_line(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1023);
    let mut line = [0_u8; 1024];
    line[..len].copy_from_slice(&bytes[..len]);
    line[len] = b'\n';
    rustos_svc_runtime::ipc::debug_bytes(&line[..len + 1]);
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
