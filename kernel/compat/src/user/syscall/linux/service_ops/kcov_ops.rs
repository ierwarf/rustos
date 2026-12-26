//! Linux `/sys/kernel/debug/kcov` syscall adapter (enabled only with `RUSTOS_KCOV=1`).
//!
//! - **Owner:** `kernel-compat` owns the Linux path/ioctl envelope; `kernel-ps`
//!   owns `KcovHandle` and its sealed `MemfdHandle` backing buffer.
//! - **Boundary:** path strings, open flags, ioctl requests, and trace sizes
//!   are untrusted.
//! - **Lifecycle:** `open` installs a process-local `KernelHandle::Kcov`;
//!   `KCOV_INIT_TRACE64` allocates and seals the shared buffer; `KCOV_ENABLE`
//!   binds it to the calling task; `KCOV_DISABLE`, `close`, and thread exit
//!   deactivate it safely across all CPUs.
//! - **Failure:** unsupported modes/ioctls return `EOPNOTSUPP`/`ENOTTY`;
//!   invalid sizes or duplicate init/enable return `EINVAL`/`EBUSY`.

use super::*;
use kernel_ps::api::{
    KCOV_DISABLE, KCOV_ENABLE, KCOV_INIT_TRACE64, KcovError, KcovHandle, detach_current_kcov,
};

pub const KCOV_PATH: &str = "/sys/kernel/debug/kcov";

fn kcov_error_to_linux_errno(err: KcovError) -> i64 {
    match err {
        KcovError::Invalid => LINUX_EINVAL,
        KcovError::Busy => LINUX_EBUSY,
        KcovError::Unsupported => LINUX_EOPNOTSUPP,
        KcovError::NoMemory => LINUX_ENOMEM,
    }
}

pub fn try_open_kcov(path_ptr: u64, flags: u64) -> Option<u64> {
    #[cfg(not(rustos_kcov))]
    {
        let _ = (path_ptr, flags);
        None
    }
    #[cfg(rustos_kcov)]
    {
        let path = usermem::read_current_user_c_string(path_ptr, KCOV_PATH.len() + 2).ok()?;
        if path != KCOV_PATH {
            return None;
        }
        Some(linux_result((|| {
            let handle = KcovHandle::new();
            multitask::with_current_user_process_state_mut(|_, _, state| {
                state
                    .handles_mut()
                    .install_with_open_flags(multitask::KernelHandle::Kcov(handle), flags)
                    .ok_or(LINUX_EMFILE)
            })
            .unwrap_or(Err(LINUX_EBADF))
        })()))
    }
}

pub fn ioctl_kcov(handle: &KcovHandle, request_number: u64, arg: u64) -> u64 {
    #[cfg(not(rustos_kcov))]
    {
        let _ = (handle, request_number, arg);
        linux_errno(LINUX_ENOTTY)
    }
    #[cfg(rustos_kcov)]
    {
        let result = match request_number {
            KCOV_INIT_TRACE64 => handle
                .init_trace(arg, multitask::current_user_job_charge_group())
                .map_err(kcov_error_to_linux_errno),
            KCOV_ENABLE => handle.enable(arg).map_err(kcov_error_to_linux_errno),
            KCOV_DISABLE => handle.disable().map_err(kcov_error_to_linux_errno),
            _ => Err(LINUX_ENOTTY),
        };
        linux_unit_result(result)
    }
}

#[inline]
pub fn detach_current_task() {
    #[cfg(rustos_kcov)]
    detach_current_kcov();
    #[cfg(not(rustos_kcov))]
    let _ = detach_current_kcov;
}
