//! Rootd publishes lease/update changes on a private latched endpoint.
use super::supervision_watch_state::{receive_action, ReceiveAction, WatchState};
use std::time::{Duration, Instant};
use rustos_svc_runtime::{ipc, syscall};
use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH, IPC_SERVICE_ROOTD,
    IpcRecvWithSenderArgs, SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
};

pub(super) const AUDIT_INTERVAL: Duration = Duration::from_secs(5);
static CHANGED: WatchState = WatchState::new();

pub(super) fn take_change() -> bool { CHANGED.take_change() }

fn changed() {
    CHANGED.changed(|| super::CHILD_HUB.note_supervisor_change());
}

pub(super) fn start() -> Result<(), i32> {
    let endpoint = ipc::endpoint_create_with_limits(1, 0);
    if endpoint <= 0 { return Err(if endpoint < 0 { -endpoint as i32 } else { libc::EIO }); }
    let endpoint = endpoint as u64;
    let allowed = ipc::allow_notify_service(endpoint, IPC_SERVICE_ROOTD);
    if allowed < 0 { return Err(-allowed as i32); }
    std::thread::Builder::new().name("initd-rootd-watch".into())
        .spawn(move || listen(endpoint)).map(|_| ()).map_err(|err| err.raw_os_error().unwrap_or(libc::EAGAIN))
}

fn listen(endpoint: u64) -> ! {
    let mut retry = rustos_svc_runtime::retry_backoff::Backoff::new(100, 5_000);
    let mut subscribed = false;
    loop {
        if super::call_rootd_supervisor_with_payload(
            COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH, endpoint, 0,
            rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS, &[],
        ).is_err() {
            // timing(backoff): failed subscription; keep the audit path running.
            std::thread::sleep(Duration::from_millis(retry.next_delay_ms()));
            continue;
        }
        if !subscribed {
            super::boot_line("initd: rootd supervision watch subscribed");
            subscribed = true;
        }
        changed();
        retry.reset();
        loop {
            let mut unused = 0u8;
            let mut reply_cap = 0u64;
            let mut sender_pid = 0u64;
            let mut sender_tid = 0u64;
            let args = IpcRecvWithSenderArgs {
                endpoint, request_capacity: 1,
                request_ptr: (&mut unused as *mut u8) as u64,
                reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
            };
            let start = Instant::now();
            // SAFETY: the initialized ABI block and all output buffers are
            // private to this thread and remain live for the bounded receive.
            let result = unsafe { syscall::syscall2(SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                (&args as *const IpcRecvWithSenderArgs) as u64, AUDIT_INTERVAL.as_millis() as u64) };
            if result >= 0 {
                rustos_svc_runtime::kcov::reset_local();
            }
            match receive_action(result == -i64::from(libc::EAGAIN), start.elapsed() < AUDIT_INTERVAL) {
                ReceiveAction::Notify => { changed(); continue; }
                ReceiveAction::ReRegister { backoff: true } => {
                    // timing(backoff): failed receive, not ordinary watch expiry.
                    std::thread::sleep(Duration::from_millis(retry.next_delay_ms()));
                }
                ReceiveAction::ReRegister { backoff: false } => {}
            }
            // EAGAIN is both a deadline and a notify in the current IPC ABI.
            // Always reconcile on re-enrollment, including the race where we
            // consumed a real wake but were scheduled after the deadline.
            break;
        }
    }
}
