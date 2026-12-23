//! Direct kernel-authenticated `runtimed` Job-session accounting.
//!
//! Uses `SYS_RUSTOS_JOB_SESSION` (`JOB_SESSION_OP_PROVIDER_CHARGE`/`RELEASE`)
//! directly instead of bouncing through `rootd` IPC, matching `netd`'s
//! `0x8025`/`0x8026` pattern. The kernel enforces exact live
//! `IPC_SERVICE_SESSION_RUNTIME` ownership, monotonic per-provider nonces, and
//! crash-safe drain on `runtimed` exit.
use std::collections::BTreeMap;
use std::sync::Mutex;
use rustos_user_abi::syscall::{
    RustosJobSessionArgs, JOB_SESSION_ABI_VERSION, JOB_SESSION_OP_PROVIDER_CHARGE,
    JOB_SESSION_OP_PROVIDER_RELEASE, SYS_RUSTOS_JOB_SESSION,
};

/// Maps live `session_token -> kernel_charge_nonce`.
static DIRECT_NONCES: Mutex<BTreeMap<u64, u64>> = Mutex::new(BTreeMap::new());

fn nonces() -> std::sync::MutexGuard<'static, BTreeMap<u64, u64>> {
    DIRECT_NONCES.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn call_job_session(args: &mut RustosJobSessionArgs) -> Result<(), i32> {
    // SAFETY: `args` is a live exclusive `repr(C)` struct for the duration of
    // the syscall; the kernel validates the complete range before reading or
    // writing back nonce/usage fields.
    let rc = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_JOB_SESSION,
            (args as *mut RustosJobSessionArgs) as u64,
        )
    };
    if rc < 0 {
        Err((-rc) as i32)
    } else {
        Ok(())
    }
}

pub(super) fn charge(token: u64, pid: i32, deadline_ns: Option<u64>) -> Result<(), i32> {
    if token == 0 || pid <= 0 {
        return Err(libc::EINVAL);
    }
    let _ = super::bounded_timeout_ms(deadline_ns)?;
    let mut args = RustosJobSessionArgs {
        abi_version: JOB_SESSION_ABI_VERSION,
        op: JOB_SESSION_OP_PROVIDER_CHARGE,
        client_pid: pid as u64,
        ..RustosJobSessionArgs::default()
    };
    call_job_session(&mut args)?;
    nonces().insert(token, args.token);
    Ok(())
}

/// Tokens whose canonical release could not be confirmed. Retrying is safe
/// because `job_release_client_session_token` is idempotent by nonce.
static DEFERRED_RELEASES: Mutex<std::collections::BTreeSet<u64>> =
    Mutex::new(std::collections::BTreeSet::new());

fn deferred_releases() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<u64>> {
    DEFERRED_RELEASES.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) fn release_or_defer(token: u64) {
    let inserted = deferred_releases().insert(token);
    if inserted {
        crate::wake::handle().notify();
    }
}

pub(super) fn has_deferred() -> bool {
    !deferred_releases().is_empty()
}

pub(super) fn retry_deferred() {
    let tokens: Vec<u64> = deferred_releases().iter().copied().collect();
    for token in tokens {
        if release(token).is_ok() {
            deferred_releases().remove(&token);
        }
    }
}

pub(super) fn release(token: u64) -> Result<(), i32> {
    let Some(nonce) = nonces().remove(&token) else {
        return Ok(());
    };
    let mut args = RustosJobSessionArgs {
        abi_version: JOB_SESSION_ABI_VERSION,
        op: JOB_SESSION_OP_PROVIDER_RELEASE,
        token: nonce,
        ..RustosJobSessionArgs::default()
    };
    match call_job_session(&mut args) {
        Ok(()) => Ok(()),
        Err(err) => {
            // Preserve the nonce so retry_deferred can settle it later.
            nonces().insert(token, nonce);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_charge_rejects_invalid_inputs_and_spent_deadline() {
        assert_eq!(charge(0, 41, None), Err(libc::EINVAL));
        assert_eq!(charge(88, 0, None), Err(libc::EINVAL));
        let past = runtime_control::monotonic_nanos().unwrap() - 1;
        assert_eq!(charge(88, 41, Some(past)), Err(libc::ETIMEDOUT));
    }

    #[test]
    fn releasing_an_uncharged_token_is_a_noop() {
        assert_eq!(release(999_999), Ok(()));
    }
}
