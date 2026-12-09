//! NT waitable timers (`NtCreateTimer`, `NtOpenTimer`, `NtSetTimer`,
//! `NtCancelTimer`, `NtQueryTimer`).
//!
//! - **Owner:** `kernel-ps` owns the object (`Win32SyncBody::Timer`); this
//!   module owns the operations. Handles, naming and lifetime follow the other
//!   sync objects (`objects.rs`).
//! - **State:** a timer stores its next expiry as an absolute monotonic time.
//!   A waiter latches an expiry that has passed when it probes the object, and
//!   the wait loop sleeps until the earliest armed expiry of the objects it
//!   waits on, so no timer interrupt callback exists.
//! - **Concurrency:** every update happens under `WIN32_SYNC_WAITERS`, like the
//!   other bodies. Re-arming or cancelling wakes the waiters of the timer so
//!   they recompute their sleep deadline.
//! - **Limit:** completion routines (the APC arguments of `NtSetTimer`) need
//!   user APC delivery, which does not exist; a non-null routine is refused
//!   with `STATUS_NOT_SUPPORTED` instead of being ignored.
use core::sync::atomic::Ordering;

use rustos_user_abi::windows::{
    STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
};

use super::super::super::SyscallFrame;
use super::super::nt_dispatch::{current_filetime_100ns, read_stack_arg, write_user_u32_checked};
use super::objects::{
    SyncKind, create_object, current_object, install_handle, object_name, open_object,
    timer_now_ns, timer_poll, waits_on,
};
use super::{SYNC_WAITERS_CAPACITY, WIN32_SYNC_WAITERS, collect_locked, wake_tasks};
use crate::user::process_state::{Win32SyncBody, Win32SyncObject};
use crate::user::sysops::usermem;

/// `TimerBasicInformation`: `LARGE_INTEGER RemainingTime; BOOLEAN TimerState`.
const TIMER_BASIC_INFORMATION_SIZE: u64 = 16;

pub(in crate::user::syscall::windows) fn nt_create_timer(
    frame: &SyscallFrame,
    is_create: bool,
) -> u64 {
    let (handle_ptr, _access, oa_ptr, timer_type) = (frame.r10, frame.rdx, frame.r8, frame.r9);
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name = object_name(oa_ptr);
    let object = if is_create {
        // TimerType: 0 = NotificationTimer, 1 = SynchronizationTimer.
        if timer_type > 1 {
            return STATUS_INVALID_PARAMETER;
        }
        let manual_reset = timer_type == 0;
        create_object(name, SyncKind::Timer, |name| Win32SyncObject::timer(name, manual_reset))
    } else {
        open_object(name, SyncKind::Timer)
    };
    match object {
        Ok(object) => install_handle(handle_ptr, object),
        Err(status) => status,
    }
}

/// Converts an NT due time (negative: relative 100 ns, positive: absolute
/// `FILETIME`) to an absolute monotonic time in nanoseconds.
fn due_to_monotonic_ns(due_100ns: i64) -> u64 {
    let delta_100ns = if due_100ns < 0 {
        due_100ns.unsigned_abs()
    } else {
        let now = current_filetime_100ns();
        u64::try_from(due_100ns - now).unwrap_or(0)
    };
    timer_now_ns().saturating_add(delta_100ns.saturating_mul(100)).max(1)
}

pub(in crate::user::syscall::windows) fn nt_set_timer(frame: &SyscallFrame) -> u64 {
    let (handle, due_ptr, apc_routine) = (frame.r10, frame.rdx, frame.r8);
    let (period_ms, prev_ptr) = (
        read_stack_arg(frame, 5).unwrap_or(0) as i32,
        read_stack_arg(frame, 6).unwrap_or(0),
    );
    if apc_routine != 0 {
        return STATUS_NOT_SUPPORTED;
    }
    if period_ms < 0 || due_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(due) = usermem::read_current_user_struct::<i64>(due_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Timer { fired, due_ns, period_ns, .. } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let due_at = due_to_monotonic_ns(due);
    let (was_signaled, wakes) = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        let was_signaled = timer_poll(object.body());
        // Setting a timer resets it: a signaled timer is cleared until it expires again.
        fired.store(false, Ordering::Relaxed);
        due_ns.store(due_at, Ordering::Relaxed);
        period_ns.store(u64::from(period_ms as u32) * 1_000_000, Ordering::Relaxed);
        let wakes = collect_locked(
            &mut table,
            |waiter| waits_on(waiter, object.id()),
            SYNC_WAITERS_CAPACITY,
        );
        (was_signaled, wakes)
    };
    // Waiters recompute their sleep deadline from the new expiry.
    wake_tasks(&wakes);
    if prev_ptr != 0 {
        return write_user_u32_checked(prev_ptr, u32::from(was_signaled));
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_cancel_timer(handle: u64, state_ptr: u64) -> u64 {
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Timer { due_ns, period_ns, .. } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let (was_signaled, wakes) = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        let was_signaled = timer_poll(object.body());
        due_ns.store(0, Ordering::Relaxed);
        period_ns.store(0, Ordering::Relaxed);
        let wakes = collect_locked(
            &mut table,
            |waiter| waits_on(waiter, object.id()),
            SYNC_WAITERS_CAPACITY,
        );
        (was_signaled, wakes)
    };
    // Waiters recompute their sleep deadline from the new expiry.
    wake_tasks(&wakes);
    if state_ptr != 0 && usermem::write_current_user_bytes(state_ptr, &[u8::from(was_signaled)]).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_query_timer(frame: &SyscallFrame) -> u64 {
    let (handle, class, buf_ptr, len) = (frame.r10, frame.rdx, frame.r8, frame.r9);
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    if class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if len < TIMER_BASIC_INFORMATION_SIZE {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Timer { due_ns, .. } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let (signaled, remaining_100ns) = {
        let _table = WIN32_SYNC_WAITERS.lock();
        let signaled = timer_poll(object.body());
        let due = due_ns.load(Ordering::Relaxed);
        let remaining = if due == 0 { 0 } else { due.saturating_sub(timer_now_ns()) / 100 };
        (signaled, remaining)
    };
    let mut out = [0_u8; TIMER_BASIC_INFORMATION_SIZE as usize];
    // RemainingTime is a negative relative interval for a pending timer.
    out[0..8].copy_from_slice(&(-(remaining_100ns as i64)).to_le_bytes());
    out[8] = u8::from(signaled);
    if usermem::write_current_user_bytes(buf_ptr, &out).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if ret_len_ptr != 0 {
        return write_user_u32_checked(ret_len_ptr, TIMER_BASIC_INFORMATION_SIZE as u32);
    }
    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::syscall::windows::sync::objects::{acquire, signaled, timer_due_ns};

    #[test]
    fn a_disarmed_timer_is_not_signaled_and_has_no_expiry() {
        let timer = Win32SyncObject::timer(None, false);
        assert!(!signaled(&timer, 1));
        assert_eq!(timer_due_ns(&timer), None);
    }

    #[test]
    fn a_latched_synchronization_timer_is_consumed_by_one_wait() {
        let timer = Win32SyncObject::timer(None, false);
        let Win32SyncBody::Timer { fired, .. } = timer.body() else { panic!("timer body") };
        fired.store(true, Ordering::Relaxed);
        assert!(signaled(&timer, 1));
        assert!(!acquire(&timer, 1));
        assert!(!signaled(&timer, 1));
    }

    #[test]
    fn a_notification_timer_stays_signaled_until_it_is_set_again() {
        let timer = Win32SyncObject::timer(None, true);
        let Win32SyncBody::Timer { fired, .. } = timer.body() else { panic!("timer body") };
        fired.store(true, Ordering::Relaxed);
        assert!(!acquire(&timer, 1));
        assert!(signaled(&timer, 1));
    }
}
