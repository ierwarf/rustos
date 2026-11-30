//! A private, unpublished endpoint that a kernel edge latches, and the bounded
//! receive that parks on it.
//!
//! A service thread that wants to sleep until the kernel reports something
//! (memory-pressure crossings today) creates one of these, hands the raw handle
//! to the kernel broker that owns the edge, and calls [`NotifyWait::wait`] in
//! its loop. The kernel latches the endpoint (`SYS_RUSTOS_IPC_ENDPOINT_NOTIFY`
//! semantics): a notification raised while the thread is busy is not lost, the
//! next `wait` returns at once. Nothing can send to the endpoint, so a return is
//! either the latch or the backstop expiring; the caller re-reads its counters
//! either way and never trusts the wake as data.
//!
//! Wait protocol (lost-wake safe): read the kernel state, act on it, then
//! `wait`. A transition after the read sets the latch before or while `wait`
//! runs, so the receive returns immediately.

use rustos_user_abi::syscall::{
    IpcRecvWithSenderArgs, SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
};

use crate::syscall::syscall2;

/// Largest request the endpoint accepts. The endpoint is never published, so
/// this only bounds a malformed sender.
const REQUEST_BYTES: usize = 8;

pub struct NotifyWait {
    endpoint: u64,
}

impl NotifyWait {
    /// Creates the endpoint; `Err` carries the negative errno.
    pub fn create() -> Result<Self, i64> {
        let handle = crate::ipc::endpoint_create_with_limits(REQUEST_BYTES as u64, 0);
        if handle < 0 {
            return Err(handle);
        }
        Ok(Self { endpoint: handle as u64 })
    }

    /// The raw handle to give the kernel producer.
    pub fn endpoint(&self) -> u64 {
        self.endpoint
    }

    /// Parks until the kernel latches the endpoint or `timeout_ms` (at least
    /// one) expires. A latch set earlier returns immediately and is consumed.
    pub fn wait(&self, timeout_ms: u64) {
        let mut request = [0_u8; REQUEST_BYTES];
        let mut reply_cap = 0_u64;
        let mut sender_pid = 0_u64;
        let mut sender_tid = 0_u64;
        let args = IpcRecvWithSenderArgs {
            endpoint: self.endpoint,
            request_ptr: request.as_mut_ptr() as u64,
            request_capacity: REQUEST_BYTES as u64,
            reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
            sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
            sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
        };
        // SAFETY: the argument block and its four output buffers live on this
        // frame for the whole blocking call and are disjoint.
        let _ = unsafe {
            syscall2(
                SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                (&args as *const IpcRecvWithSenderArgs) as u64,
                timeout_ms.max(1),
            )
        };
    }
}
