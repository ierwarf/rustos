//! The display control IRQ is only a wake hint. Completion ownership and
//! identity checks remain in the display ioctl, not in this syscall.
use super::{ipc_ops, linux_errno, multitask};
use kernel_io_manager::api::gpu_control;
use rustos_user_abi::syscall::IPC_SERVICE_UISERVER;

pub(super) fn wait(observed: u64, timeout_ms: u64) -> u64 {
    if !(1..=1000).contains(&timeout_ms) { return linux_errno(22); }
    let Some(pid) = multitask::current_user_process_id() else { return linux_errno(22); };
    let Some(tid) = multitask::current_task_id() else { return linux_errno(22); };
    let Some(expected) = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_UISERVER)
        .filter(|(owner, _)| *owner == pid) else { return linux_errno(13); };
    // A revoke followed by a republish by the same PID is still a new lease.
    let authorized = || ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_UISERVER) == Some(expected);
    let ticks = crate::arch::rtc::ticks_per_second().max(1).saturating_mul(timeout_ms).div_ceil(1000);
    let end = crate::arch::rtc::ticks().saturating_add(ticks.max(1));
    loop {
        if !authorized() { return linux_errno(13); }
        let epoch = gpu_control::epoch();
        if epoch != observed { return epoch; }
        if crate::arch::rtc::ticks() >= end { return linux_errno(110); }
        if !multitask::arm_block_current_task() { return linux_errno(11); }
        if !gpu_control::arm(tid) {
            let _ = multitask::cancel_block_current_task();
            return linux_errno(16);
        }
        if gpu_control::epoch() != observed || !authorized() {
            gpu_control::disarm(tid);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if !crate::arch::rtc::arm_sleep_waiter_until_tick(tid, end) {
            gpu_control::disarm(tid);
            let _ = multitask::cancel_block_current_task();
            return linux_errno(16);
        }
        let parked = multitask::commit_block_current_task_and_yield();
        gpu_control::disarm(tid);
        crate::arch::rtc::disarm_sleep_waiter(tid);
        if parked.is_none() { return linux_errno(22); }
    }
}
