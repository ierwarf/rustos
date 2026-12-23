//! Initd forwarding of rootd-authored scheduling-context launch authority.
//!
//! Initd supplies its kernel-observed identity and exact executable path, then
//! accepts only a canonical, descriptor-free response bound to that request.

use super::*;

pub(super) fn request_scheduling_context_authority(
    exec_path: &str,
    deadline: Option<Instant>,
) -> Result<RustosSchedulingContextAuthority, i32> {
    use rustos_user_abi::syscall::{
        RustosSchedulingContextGrantBrokerArgs, ROOTD_EXEC_PATH_CAPACITY,
        SCHEDULING_CONTEXT_POLICY_ABI_VERSION, SCHEDULING_GRANT_FLAG_FROM_INSTALLED_POLICY,
        SYS_RUSTOS_SCHEDULING_CONTEXT_GRANT_BROKER,
    };

    let _ = startup_timeout_ms(deadline, IPC_BOOT_CONTROL_HARD_LIMIT_MS, Instant::now())?;
    let path = exec_path.as_bytes();
    if path.is_empty() || path.len() > ROOTD_EXEC_PATH_CAPACITY || path.contains(&0) {
        return Err(libc::EINVAL);
    }
    let mut args = RustosSchedulingContextGrantBrokerArgs {
        abi_version: SCHEDULING_CONTEXT_POLICY_ABI_VERSION,
        flags: SCHEDULING_GRANT_FLAG_FROM_INSTALLED_POLICY,
        requester_pid: u64::from(std::process::id()),
        exec_path_ptr: path.as_ptr() as u64,
        exec_path_len: path.len() as u64,
        ..RustosSchedulingContextGrantBrokerArgs::default()
    };
    // SAFETY: `args` and `path` remain live for the syscall; Ring 0 validates
    // caller ownership, live `rootd_epoch`, and writes back the sealed policy.
    let token = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_SCHEDULING_CONTEXT_GRANT_BROKER,
            (&mut args as *mut RustosSchedulingContextGrantBrokerArgs) as u64,
        )
    };
    if token < 0 {
        return Err((-token) as i32);
    }
    let authority = RustosSchedulingContextAuthority {
        token: token as u64,
        policy: args.policy,
    };
    if authority.token == 0 || !authority.policy.is_canonical() {
        return Err(libc::EINVAL);
    }
    Ok(authority)
}
