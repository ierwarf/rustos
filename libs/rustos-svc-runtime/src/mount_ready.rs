//! Client of vfsd's per-mount ready snapshot (boot-volume readiness edge).
//!
//! - **Owner:** each consumer thread owns one [`Watch`]; nothing here is
//!   shared between threads. vfsd owns the wire snapshot and its epoch; the
//!   client assigns a local change token across provider incarnations.
//! - **Boundary:** the notification is a content-free latch on a private
//!   endpoint. The only data and the only authority is the reply of
//!   `COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH` on the authenticated vfsd
//!   endpoint; a consumer never trusts a wake, it re-enrols and re-reads.
//! - **Lifecycle:** enrol (registers *and* samples under vfsd's lock) -> act on
//!   the snapshot -> park on the latch -> enrol again. Because enrolment
//!   precedes every check and the latch survives until a receive consumes it,
//!   a transition at any point between enrol and park either shows in the
//!   sample or leaves the latch set; it cannot be lost. The kernel also
//!   latches publication/revocation of the opted-in vfsd service, so restart
//!   recovery does not wait for the audit.
//! - **Failure:** a refused enrolment is returned; the caller owns the
//!   backoff for that real error. The park is bounded by the caller's deadline
//!   and by [`AUDIT_PARK_MS`], a liveness audit that re-enrols (this re-arms a
//!   subscription vfsd dropped after a refused notification) - an audit that
//!   finds a change is a lost wake and is not hidden by the loop.
//! - **Forbidden:** polling the volume's files to learn readiness, or treating
//!   a wake as the ready verdict.

use core::mem::size_of;

use rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS;
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse,
    COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_VFSD,
    COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH, IPC_SERVICE_VFSD,
    VFS_MOUNT_READY_DATA, VFS_MOUNT_READY_ROOT,
};

use crate::{ipc, syscall};

const EINVAL: i32 = 22;
const EPROTO: i32 = 71;
const EAGAIN: i32 = 11;
const SYS_GETPID: u64 = 39;
const SYS_GETTID: u64 = 186;

/// Longest single park. Every park ends earlier on a notification or on the
/// caller's deadline; this only bounds how long a silently dropped
/// subscription can go unnoticed.
// timing(park): liveness audit of the mount-ready latch; a change found only by the audit is a lost wake, and the re-enrolment re-arms vfsd's subscription
pub const AUDIT_PARK_MS: u64 = 5_000;

/// One published per-mount ready state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Change token in this source's lifetime. Production endpoints translate
    /// wire epochs so a replacement provider cannot reuse an old token.
    pub epoch: u64,
    flags: u64,
    /// The mount generation the flags were validated against.
    pub mount_generation: u64,
}

impl Snapshot {
    pub const fn new(epoch: u64, flags: u64, mount_generation: u64) -> Self {
        Self { epoch, flags, mount_generation }
    }

    /// The boot volume is mounted at `/` against the current storage provider.
    pub const fn root_ready(&self) -> bool {
        self.flags & VFS_MOUNT_READY_ROOT != 0
    }

    /// The optional data partition is mounted at `/data`.
    pub const fn data_ready(&self) -> bool {
        self.flags & VFS_MOUNT_READY_DATA != 0
    }
}

/// Why a wait ended without a satisfying snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitError {
    /// The caller's deadline passed.
    Deadline,
    /// Enrolment failed with this errno.
    Errno(i32),
}

/// What [`Watch`] needs from the outside world; faked in tests.
pub trait Source {
    /// Register this subscriber and sample the snapshot.
    fn enrol(&mut self) -> Result<Snapshot, i32>;
    /// Block until the latch is set or `timeout_ms` passes, consuming the latch.
    fn park(&mut self, timeout_ms: u64);
    fn now_ns(&self) -> u64;
}

pub struct Watch<S: Source> {
    source: S,
}

impl<S: Source> Watch<S> {
    pub fn new(source: S) -> Self {
        Self { source }
    }

    /// The current snapshot, registered for the next change.
    pub fn snapshot(&mut self) -> Result<Snapshot, i32> {
        self.source.enrol()
    }

    /// Wait for a snapshot whose epoch differs from `seen`, until `deadline_ns`
    /// (absolute, on the source clock). Check, arm, recheck: enrolment is both.
    pub fn wait_change(&mut self, seen: u64, deadline_ns: u64) -> Result<Snapshot, WaitError> {
        loop {
            let snapshot = self.source.enrol().map_err(WaitError::Errno)?;
            if snapshot.epoch != seen {
                return Ok(snapshot);
            }
            let remaining_ns = deadline_ns.saturating_sub(self.source.now_ns());
            if remaining_ns == 0 {
                return Err(WaitError::Deadline);
            }
            let remaining_ms = remaining_ns.div_ceil(1_000_000).max(1);
            self.source.park(remaining_ms.min(AUDIT_PARK_MS));
        }
    }

    /// Wait until the boot volume is ready at `/`. Returns the snapshot that
    /// said so. A not-ready snapshot is never an error; only the deadline or a
    /// refused enrolment ends the wait.
    pub fn wait_root_ready(&mut self, deadline_ns: u64) -> Result<Snapshot, WaitError> {
        let mut snapshot = self.source.enrol().map_err(WaitError::Errno)?;
        loop {
            if snapshot.root_ready() {
                return Ok(snapshot);
            }
            snapshot = self.wait_change(snapshot.epoch, deadline_ns)?;
        }
    }

    /// Park on the already-owned latch while recovering from a failed enrolment.
    /// Service publication and revocation can wake this even without a vfsd
    /// subscription; the audit covers failures without a lifecycle edge.
    pub fn park_recovery(&mut self, deadline_ns: u64) -> Result<(), WaitError> {
        let remaining_ns = deadline_ns.saturating_sub(self.source.now_ns());
        if remaining_ns == 0 {
            return Err(WaitError::Deadline);
        }
        self.source.park(remaining_ns.div_ceil(1_000_000).min(AUDIT_PARK_MS));
        Ok(())
    }

    pub fn now_ns(&self) -> u64 {
        self.source.now_ns()
    }
}

/// The production source: a private notify endpoint enrolled with vfsd.
pub struct Endpoint {
    endpoint: u64,
    last: Option<(u64, Snapshot)>,
    epoch: u64,
}

impl Endpoint {
    /// Create the latch endpoint and let vfsd (and only vfsd) notify it.
    pub fn new() -> Result<Self, i32> {
        let endpoint = ipc::endpoint_create_with_limits(1, 0);
        if endpoint <= 0 {
            return Err(if endpoint < 0 { (-endpoint) as i32 } else { EINVAL });
        }
        let endpoint = endpoint as u64;
        let allowed = ipc::allow_notify_service(endpoint, IPC_SERVICE_VFSD);
        if allowed < 0 {
            return Err((-allowed) as i32);
        }
        Ok(Self { endpoint, last: None, epoch: 0 })
    }

    /// Translate provider-local epochs into a watch-local token. A provider
    /// replacement or an observed loss of the feed must be a distinct edge.
    fn observe(&mut self, provider: u64, snapshot: Snapshot) -> Result<Snapshot, i32> {
        let observation = (provider, snapshot);
        if self.last != Some(observation) {
            // runtimed reserves two low bits when publishing this token.
            self.epoch = self.epoch.checked_add(1).filter(|epoch| *epoch <= u64::MAX >> 2).ok_or(75)?;
            self.last = Some(observation);
        }
        Ok(Snapshot { epoch: self.epoch, ..snapshot })
    }

    /// The latch endpoint, for tests and diagnostics.
    pub fn endpoint(&self) -> u64 {
        self.endpoint
    }
}

fn decode(request: &CommercialMaxProtocolRequest, response: &CommercialMaxProtocolResponse) -> Result<Snapshot, i32> {
    if !response.is_valid_envelope_for(request) {
        return Err(EPROTO);
    }
    if response.status != 0 {
        return Err(response.status);
    }
    if response.payload_len != 8 || response.descriptor_count != 0 {
        return Err(EPROTO);
    }
    let mut generation = [0_u8; 8];
    generation.copy_from_slice(&response.payload[..8]);
    Ok(Snapshot::new(response.value0, response.value1, u64::from_le_bytes(generation)))
}

impl Endpoint {
    fn enrol_remote(&self) -> Result<(u64, Snapshot), i32> {
        let vfsd = ipc::lookup_service_endpoint(IPC_SERVICE_VFSD);
        if vfsd <= 0 {
            return Err(if vfsd < 0 { (-vfsd) as i32 } else { EAGAIN });
        }
        // SAFETY: both syscalls take no pointers.
        let (pid, tid) = unsafe { (syscall::syscall0(SYS_GETPID), syscall::syscall0(SYS_GETTID)) };
        if pid <= 0 || tid <= 0 {
            return Err(EINVAL);
        }
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_VFSD;
        request.header.op = COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH;
        request.header.subject_pid = pid as u64;
        request.header.subject_tid = tid as u64;
        request.arg0 = self.endpoint;
        let mut response = CommercialMaxProtocolResponse::default();
        // SAFETY: both buffers are live locals for the synchronous call.
        let got = unsafe {
            ipc::call_bounded(
                vfsd as u64,
                (&request as *const CommercialMaxProtocolRequest).cast::<u8>(),
                size_of::<CommercialMaxProtocolRequest>(),
                (&mut response as *mut CommercialMaxProtocolResponse).cast::<u8>(),
                size_of::<CommercialMaxProtocolResponse>(),
                IPC_BOOT_CONTROL_HARD_LIMIT_MS,
            )
        };
        // Classify a replacement during the RPC before interpreting its result.
        // In particular, a stale endpoint can fail with an otherwise terminal
        // errno. Never hide that errno if the same provider remains published.
        if ipc::lookup_service_endpoint(IPC_SERVICE_VFSD) != vfsd {
            return Err(EAGAIN);
        }
        if got < 0 {
            return Err((-got) as i32);
        }
        if got as usize != size_of::<CommercialMaxProtocolResponse>() {
            return Err(EPROTO);
        }
        Ok((vfsd as u64, decode(&request, &response)?))
    }
}

impl Source for Endpoint {
    fn enrol(&mut self) -> Result<Snapshot, i32> {
        match self.enrol_remote() {
            Ok((provider, snapshot)) => self.observe(provider, snapshot),
            Err(errno) => {
                self.last = None;
                Err(errno)
            }
        }
    }

    fn park(&mut self, timeout_ms: u64) {
        ipc::park_on_notify(self.endpoint, timeout_ms);
    }

    fn now_ns(&self) -> u64 {
        syscall::monotonic_nanos()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    /// Scripted source: each `enrol` pops the next snapshot (the last one
    /// repeats); `park` advances the clock and may run a hook that changes the
    /// script, modelling a transition that lands while the consumer is parked.
    struct Fake {
        script: VecDeque<Snapshot>,
        now: u64,
        parks: alloc::vec::Vec<u64>,
        on_park: Option<alloc::boxed::Box<dyn FnMut(&mut VecDeque<Snapshot>)>>,
        enrol_error: Option<i32>,
    }

    impl Fake {
        fn new(script: &[Snapshot]) -> Self {
            Self { script: script.iter().copied().collect(), now: 0, parks: alloc::vec::Vec::new(), on_park: None, enrol_error: None }
        }
    }

    impl Source for Fake {
        fn enrol(&mut self) -> Result<Snapshot, i32> {
            if let Some(errno) = self.enrol_error {
                return Err(errno);
            }
            if self.script.len() > 1 {
                Ok(self.script.pop_front().unwrap())
            } else {
                Ok(*self.script.front().unwrap())
            }
        }
        fn park(&mut self, timeout_ms: u64) {
            self.parks.push(timeout_ms);
            self.now += timeout_ms * 1_000_000;
            if let Some(hook) = self.on_park.as_mut() {
                hook(&mut self.script);
            }
        }
        fn now_ns(&self) -> u64 {
            self.now
        }
    }

    const NOT_READY: Snapshot = Snapshot::new(1, 0, 1);
    const READY: Snapshot = Snapshot::new(2, VFS_MOUNT_READY_ROOT, 2);

    #[test]
    fn an_already_ready_volume_never_parks() {
        let mut watch = Watch::new(Fake::new(&[READY]));
        assert_eq!(watch.wait_root_ready(10_000_000_000), Ok(READY));
        assert!(watch.source.parks.is_empty());
    }

    #[test]
    fn a_transition_between_enrol_and_park_is_seen_on_the_next_enrol() {
        // Not ready at the first sample; the transition lands during the park
        // (before or after the latch is consumed - either way the re-enrol sees it).
        let mut fake = Fake::new(&[NOT_READY]);
        fake.on_park = Some(alloc::boxed::Box::new(|script| {
            script.clear();
            script.push_back(READY);
        }));
        let mut watch = Watch::new(fake);
        assert_eq!(watch.wait_root_ready(10_000_000_000), Ok(READY));
        assert_eq!(watch.source.parks.len(), 1, "exactly one park, no sleep schedule");
    }

    #[test]
    fn replacement_to_not_ready_then_ready_is_two_epochs_not_one_verdict() {
        let revoked = Snapshot::new(3, 0, 3);
        let again = Snapshot::new(4, VFS_MOUNT_READY_ROOT, 3);
        let mut watch = Watch::new(Fake::new(&[READY, revoked, again]));
        let first = watch.snapshot().unwrap();
        assert!(first.root_ready());
        let next = watch.wait_change(first.epoch, 10_000_000_000).unwrap();
        assert!(!next.root_ready(), "a revoke must be observable, not skipped");
        let last = watch.wait_change(next.epoch, 10_000_000_000).unwrap();
        assert_eq!((last.epoch, last.root_ready()), (4, true));
    }

    #[test]
    fn the_park_is_bounded_by_the_deadline_and_the_audit() {
        let mut watch = Watch::new(Fake::new(&[NOT_READY]));
        assert_eq!(watch.wait_root_ready(12_000_000_000), Err(WaitError::Deadline));
        assert_eq!(watch.source.parks, [AUDIT_PARK_MS, AUDIT_PARK_MS, 2_000]);
    }

    #[test]
    fn a_refused_enrolment_is_reported_not_polled() {
        let mut fake = Fake::new(&[NOT_READY]);
        fake.enrol_error = Some(13);
        let mut watch = Watch::new(fake);
        assert_eq!(watch.wait_root_ready(1_000_000_000), Err(WaitError::Errno(13)));
        assert!(watch.source.parks.is_empty());
    }

    #[test]
    fn provider_replacement_and_feed_loss_do_not_alias_wire_epochs() {
        let mut source = Endpoint { endpoint: 0, last: None, epoch: 0 };
        let wire = Snapshot::new(2, VFS_MOUNT_READY_ROOT, 1);
        let first = source.observe(100, wire).unwrap();
        assert_eq!(source.observe(100, wire).unwrap(), first);
        let replacement = source.observe(101, wire).unwrap();
        assert_ne!(replacement.epoch, first.epoch);
        source.last = None;
        assert_ne!(source.observe(101, wire).unwrap().epoch, replacement.epoch);
    }

    #[test]
    fn decode_requires_the_exact_eight_byte_generation() {
        let request = CommercialMaxProtocolRequest::default();
        let mut response = CommercialMaxProtocolResponse { header: request.header, ..CommercialMaxProtocolResponse::default() };
        response.value0 = 9;
        response.value1 = VFS_MOUNT_READY_ROOT | VFS_MOUNT_READY_DATA;
        assert_eq!(decode(&request, &response), Err(EPROTO), "missing generation payload");
        response.payload_len = 8;
        response.payload[..8].copy_from_slice(&5_u64.to_le_bytes());
        let snapshot = decode(&request, &response).unwrap();
        assert_eq!((snapshot.epoch, snapshot.mount_generation), (9, 5));
        assert!(snapshot.root_ready() && snapshot.data_ready());
        response.status = 13;
        assert_eq!(decode(&request, &response), Err(13));
    }
}
