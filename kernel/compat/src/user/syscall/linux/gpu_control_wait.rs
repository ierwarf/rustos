//! Display control and UI-work publications are only wake hints. Completion
//! ownership and identity checks remain in the authoritative display ioctl.
use super::{LINUX_EACCES, LINUX_EINVAL, ipc_ops, linux_errno, linux_result, multitask};
use crate::arch::rtc::Deadline;
use kernel_io_manager::api::gpu_control;
use rustos_user_abi::syscall::{
    DISPLAY_UI_NOTIFY_KICK, DISPLAY_UI_NOTIFY_WAIT, DISPLAY_UI_WAIT_MAX_NANOS, IPC_SERVICE_UISERVER,
};

type Owner = (u64, u64);

pub(super) fn wait(observed: u64, timeout_ms: u64) -> u64 {
    if !(1..=1000).contains(&timeout_ms) {
        return linux_errno(22);
    }
    wait_until(observed, || Deadline::after_millis(timeout_ms))
}

fn wait_until(observed: u64, deadline: impl FnOnce() -> Deadline) -> u64 {
    let Some(pid) = multitask::current_user_process_id() else {
        return linux_errno(22);
    };
    let Some(tid) = multitask::current_task_id() else {
        return linux_errno(22);
    };
    let Some(expected) = owner_of(pid) else {
        return linux_errno(13);
    };
    // A revoke followed by a republish by the same PID is still a new lease.
    let authorized = || still_authorized(expected);
    let end = deadline();
    loop {
        if !authorized() {
            return linux_errno(13);
        }
        let epoch = gpu_control::epoch();
        if epoch != observed {
            return epoch;
        }
        if end.reached() {
            return linux_errno(110);
        }
        if !multitask::arm_block_current_task() {
            return linux_errno(11);
        }
        if !gpu_control::arm(tid) {
            let _ = multitask::cancel_block_current_task();
            return linux_errno(16);
        }
        if gpu_control::epoch() != observed || !authorized() {
            gpu_control::disarm(tid);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if !crate::arch::rtc::arm_sleep_waiter_until(tid, end) {
            gpu_control::disarm(tid);
            let _ = multitask::cancel_block_current_task();
            return linux_errno(16);
        }
        let parked = multitask::commit_block_current_task_and_yield();
        gpu_control::disarm(tid);
        crate::arch::rtc::disarm_sleep_waiter(tid);
        if parked.is_none() {
            return linux_errno(22);
        }
    }
}

fn owner_of(pid: u64) -> Option<Owner> {
    ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_UISERVER)
        .filter(|(owner, _)| *owner == pid)
}

fn still_authorized(expected: Owner) -> bool {
    ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_UISERVER) == Some(expected)
}

pub(super) fn notify(op: u64, observed: u64, timeout_ns: u64) -> u64 {
    match op {
        DISPLAY_UI_NOTIFY_WAIT if valid_wait_shape(observed, timeout_ns) => {
            let end =
                Deadline::at_monotonic_nanos(Deadline::now().as_nanos().saturating_add(timeout_ns));
            wait_until(observed, || end)
        }
        DISPLAY_UI_NOTIFY_KICK if observed == 0 && timeout_ns == 0 => kick(),
        _ => linux_errno(LINUX_EINVAL),
    }
}

fn valid_wait_shape(observed: u64, timeout_ns: u64) -> bool {
    observed <= i64::MAX as u64 && timeout_ns <= DISPLAY_UI_WAIT_MAX_NANOS
}

fn kick() -> u64 {
    linux_result((|| {
        let pid = multitask::current_user_process_id().ok_or(LINUX_EACCES)?;
        // Publication (including capture of the possibly armed task) is
        // serialized with revocation of the exact current uiserver lease.
        // Do not call the scheduler while the raw registry guard is held.
        let tid = ipc_ops::with_owned_service_lease(pid, IPC_SERVICE_UISERVER, |_, _| {
            gpu_control::latch_owner_hint()
        })
        .ok_or(LINUX_EACCES)?;
        if tid != 0 {
            let _ = multitask::wake_task(tid);
        }
        Ok(0)
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_wait_bounds_allow_initial_snapshot_without_sleep() {
        assert!(valid_wait_shape(0, 0));
        assert!(valid_wait_shape(i64::MAX as u64, DISPLAY_UI_WAIT_MAX_NANOS));
        assert!(!valid_wait_shape(1, DISPLAY_UI_WAIT_MAX_NANOS + 1));
        assert!(!valid_wait_shape(1 << 63, 1));
    }
}
