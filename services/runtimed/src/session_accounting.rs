//! Authenticated slow sessiond -> rootd Job-accounting control using
//! generated IDL 519 inside a versioned supervisor IPC envelope.
//!
//! The kernel stamps the sender separately. The wire is not an authority.
use std::mem::size_of;
use rustos_component_model::client_session_wire::{
    self, SessionControl, CHARGE, RELEASE,
};
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
    COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE, COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE,
    IPC_SERVICE_ROOTD, SYS_RUSTOS_IPC_CALL_BOUNDED,
};

fn op_to_wire(op: u16) -> Result<u16, i32> {
    match op {
        COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE => Ok(CHARGE),
        COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE => Ok(RELEASE),
        _ => Err(libc::EINVAL),
    }
}

fn build_request(
    op: u16,
    token: u64,
    client_pid: u64,
    pid: u64,
    tid: u64,
) -> Result<(CommercialMaxProtocolRequest, SessionControl), i32> {
    if pid == 0 || tid == 0 {
        return Err(libc::EINVAL);
    }
    let operation = op_to_wire(op)?;
    let control = SessionControl::new(token, client_pid, operation)
        .map_err(|_| libc::EINVAL)?;
    let bytes = client_session_wire::encode_request(control)
        .map_err(|_| libc::EINVAL)?;
    let mut req = CommercialMaxProtocolRequest::default();
    if bytes.len() > req.payload.len() {
        return Err(libc::E2BIG);
    }
    req.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    req.header.protocol = COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR;
    req.header.op = op;
    req.header.subject_pid = pid;
    req.header.subject_tid = tid;
    req.payload_len = bytes.len() as u32;
    req.payload[..bytes.len()].copy_from_slice(&bytes);
    Ok((req, control))
}

fn call(op: u16, token: u64, client_pid: u64, timeout_ms: u64) -> Result<(), i32> {
    let endpoint = super::lookup_service_endpoint(IPC_SERVICE_ROOTD);
    if endpoint <= 0 {
        return Err(if endpoint == 0 { libc::EIO } else { (-endpoint) as i32 });
    }
    let pid = unsafe { libc::syscall(libc::SYS_getpid as libc::c_long) as i64 };
    let tid = unsafe { libc::syscall(libc::SYS_gettid as libc::c_long) as i64 };
    if pid <= 0 || tid <= 0 {
        return Err(libc::ESRCH);
    }
    let (req, control) = build_request(op, token, client_pid, pid as u64, tid as u64)?;
    let mut response = CommercialMaxProtocolResponse::default();
    let received = unsafe {
        rustos_svc_runtime::syscall::syscall6(
            SYS_RUSTOS_IPC_CALL_BOUNDED,
            endpoint as u64,
            (&req as *const CommercialMaxProtocolRequest) as u64,
            size_of::<CommercialMaxProtocolRequest>() as u64,
            (&mut response as *mut CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
            timeout_ms,
        )
    };
    if received < 0 {
        return Err((-received) as i32);
    }
    if received as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(&req)
        || response.descriptor_count != 0
        || response.value0 != 0
        || response.value1 != 0
    {
        return Err(libc::EPROTO);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    client_session_wire::decode_ack(
        &response.payload[..response.payload_len as usize],
        control,
    ).map_err(|_| libc::EPROTO)?;
    Ok(())
}

fn ambiguous(error: i32) -> bool {
    matches!(error, libc::ETIMEDOUT | libc::EINTR | libc::EAGAIN | libc::ENOMEM | libc::EPROTO)
}

/// Retries an ambiguous failure, but every attempt spends only what is left of
/// `deadline_ns` (the launch's absolute deadline). `None` is the cleanup path,
/// which has no caller to be late for and keeps the fixed per-attempt budget.
fn bounded_retry(op: u16, token: u64, pid: u64, deadline_ns: Option<u64>) -> Result<(), i32> {
    let mut last = libc::ETIMEDOUT;
    for _ in 0..3 {
        let timeout_ms = super::bounded_timeout_ms(deadline_ns)?;
        match call(op, token, pid, timeout_ms) {
            Ok(()) => return Ok(()),
            Err(error) if ambiguous(error) => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

pub(super) fn charge(token: u64, pid: i32, deadline_ns: Option<u64>) -> Result<(), i32> {
    if pid <= 0 {
        return Err(libc::EINVAL);
    }
    match bounded_retry(
        COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE,
        token,
        pid as u64,
        deadline_ns,
    ) {
        Ok(()) => Ok(()),
        Err(error) if ambiguous(error) => {
            // A lost ACK cannot be distinguished from a committed charge.
            // Canonical release writes a tombstone even if the request did
            // not reach rootd. Activation is forbidden until cancellation.
            // A refund that cannot be confirmed now is deferred and retried by
            // the cleanup worker; it must never take the whole service down.
            release_or_defer(token);
            Err(error)
        }
        Err(error) => Err(error),
    }
}

/// Tokens whose canonical release could not be confirmed. Release is
/// idempotent at rootd (it writes a tombstone), so retrying is always safe.
/// Bounded by the number of session handles ever issued to failed launches;
/// entries leave on the first confirmed release.
static DEFERRED_RELEASES: std::sync::Mutex<std::collections::BTreeSet<u64>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn deferred_releases() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<u64>> {
    DEFERRED_RELEASES.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Queue canonical release without waiting on rootd. The broker retains this
/// obligation until its cleanup worker confirms the idempotent tombstone.
pub(super) fn release_or_defer(token: u64) {
    let inserted = deferred_releases().insert(token);
    // The queue is published and unlocked before the broker's latched wake.
    if inserted {
        crate::wake::handle().notify();
    }
}

pub(super) fn has_deferred() -> bool {
    !deferred_releases().is_empty()
}

/// Retry every deferred release once; confirmed ones are forgotten.
pub(super) fn retry_deferred() {
    let tokens: Vec<u64> = deferred_releases().iter().copied().collect();
    for token in tokens {
        if release(token).is_ok() {
            deferred_releases().remove(&token);
        }
    }
}

pub(super) fn release(token: u64) -> Result<(), i32> {
    bounded_retry(COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE, token, 0, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_session_control_requires_exact_subject_and_canonical_payload() {
        let (req, control) = build_request(
            COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE, 88, 900, 41, 4,
        ).unwrap();
        assert_eq!(control.operation, CHARGE);
        assert_eq!((req.arg0, req.arg1, req.arg2, req.arg3), (0, 0, 0, 0));
        assert_eq!((req.header.subject_pid, req.header.subject_tid), (41, 4));
        let decoded = client_session_wire::decode_request(
            &req.payload[..req.payload_len as usize],
        );
        assert_eq!(decoded, Ok(control));
        assert!(build_request(
            COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE, 88, 900, 41, 4,
        ).is_err());
        let (_, refund) = build_request(
            COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE, 88, 0, 41, 4,
        ).unwrap();
        assert_eq!(refund.operation, RELEASE);
        assert!(build_request(COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE, 0, 900, 41, 4).is_err());
    }

    /// R5: a nested rootd call spends only what the launch has left. A spent
    /// deadline refuses before any message is built, so no rootd work starts
    /// on behalf of a caller who has already given up.
    #[test]
    fn a_spent_deadline_refuses_the_nested_call_before_it_starts() {
        let past = runtime_control::monotonic_nanos().unwrap() - 1;
        assert_eq!(
            bounded_retry(COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE, 88, 41, Some(past)),
            Err(libc::ETIMEDOUT)
        );
    }
}
