//! DVM input transport ingestion worker, wait broker, and netd session client.
//!
//! - **Owner:** `inputd` ingestion worker owns transport draining and DVM session
//!   barrier synchronization with `netd`.
//! - **Boundary:** Transport records, broker wait errnos, and `netd` replies are
//!   untrusted until protocol, epoch, and deadline validation succeed.
//! - **Lifecycle:** Wait on MSI-X-backed broker edge, drain one bounded batch,
//!   decode, apply session barriers before events, and yield before retrying.
//! - **Concurrency:** Queue lock is never held across broker waits or `netd` IPC.
//! - **Failure:** Malformed records, revoked transports, sticky broker refusals,
//!   or missing timestamps fail explicitly without retry sleeps.
//! - **Forbidden:** No sleep/backoff polling in the wait loop and no unbounded
//!   drain batch.
//! - **Evidence:** `dvm-input-ingress`, `input-ingestion-worker`, and `waitset`.

use super::*;

#[derive(Default)]
pub(super) struct DvmIngressLogState {
    pub(super) keyboard: AtomicBool,
    pub(super) pointer: AtomicBool,
}

impl DvmIngressLogState {
    pub(super) fn claim(&self, keyboard: bool, pointer: bool) -> (bool, bool) {
        // ORDERING: these flags only elect the first log line per stream; no data rides
        // on them, and the AcqRel swap is atomic, so exactly one caller sees `false`.
        (
            keyboard && !self.keyboard.swap(true, Ordering::AcqRel),
            pointer && !self.pointer.swap(true, Ordering::AcqRel),
        )
    }
}


/// Runs at the input-service priority but has no policy authority beyond the
/// existing inputd capability. It sleeps on the MSI-X-associated wait broker,
/// drains at most one ABI-bounded batch, and yields before a recovery backlog
/// can take another batch. This is the QNX-style interrupt-to-service handoff:
/// device progress is independent of any application's read cadence.
pub(super) fn start_dvm_ingestion_worker(queue: SharedInputQueue, log_state: Arc<DvmIngressLogState>) {
    let result = thread::Builder::new()
        .name(String::from("inputd-dvm-ingress"))
        .spawn(move || {
            // Separates "the worker thread never ran" from "it never reached the
            // wait broker that admits the policy consumer".
            debug_line("inputd: DVM ingress worker running");
            let mut ingest_scratch = vec![InputDvmRecordWire::default(); INPUTD_INGEST_MAX_EVENTS];
            let mut outcomes = Vec::with_capacity(INPUTD_INGEST_MAX_EVENTS);
            let mut netd = DvmNetdSessionClient::default();
            let mut decoder = dvm_protocol::DvmDecoder::default();
            let mut retry_without_wait = false;
            let mut total_drained = 0_u64;
            let mut next_progress_report = 1_u64;
            let mut nonempty_batches = 0_u64;
            let mut arm_logged = false;
            let profile_turns = option_env!("RUSTOS_INPUTD_INGEST_PROFILE") == Some("1");
            loop {
                if !retry_without_wait {
                    if let Err(errno) = wait_for_dvm_ingress(&mut arm_logged) {
                        debug_line(&format!("inputd: DVM ingestion wait failed errno={errno}"));
                        std::process::exit(134);
                    }
                }
                // The consumer cursor is the only acknowledgement L0 sees and it
                // advances once per broker call, so the credit window is
                // governed by this whole turn rather than by the copy. Split
                // the turn so the dominant phase is a reading, not a guess.
                // Keep exact first-batch liveness lines, but do not insert
                // periodic synchronous debugcon I/O ahead of later input.
                let measure_turn = profile_turns || nonempty_batches == 0;
                let turn_started_ns = measure_turn.then(dvm_session_sync::monotonic_nanos);
                let drained = match drain_transport(&mut ingest_scratch) {
                    Ok(count) => count,
                    Err(errno) => {
                        debug_line(&format!("inputd: DVM ingestion drain failed errno={errno}"));
                        std::process::exit(134);
                    }
                };
                if drained == 0 {
                    retry_without_wait = false;
                    continue;
                }
                let drain_done_ns = measure_turn.then(dvm_session_sync::monotonic_nanos);
                outcomes.clear();
                outcomes.extend(
                    ingest_scratch[..drained]
                        .iter()
                        .map(|record| decoder.consume(record)),
                );
                let decode_done_ns = measure_turn.then(dvm_session_sync::monotonic_nanos);
                total_drained = total_drained.saturating_add(drained as u64);
                nonempty_batches = nonempty_batches.saturating_add(1);
                let report_progress = nonempty_batches == 1
                    || (profile_turns && total_drained >= next_progress_report);
                if report_progress {
                    debug_line(&format!(
                        "inputd: DVM transport progress records={total_drained} batch={drained} batch_seq={nonempty_batches} stage=decoded"
                    ));
                }
                // Start the sync clock after the stage line, not before it.
                // Reporting is record-count bounded, and a debugcon line is
                // a port write per byte; leaving it inside the window made the
                // sampled turn the only expensive one and charged its cost to
                // the phase under investigation. The stage lines still bracket
                // the sync so a hang leaves the same evidence it always did.
                let sync_started_ns = report_progress.then(dvm_session_sync::monotonic_nanos);
                let mut retained = dvm_session_sync::RetainedBatch::new(&outcomes);
                let mut session_sync_attempts = 0_u32;
                let observations = loop {
                    match retained.apply(&queue, |epoch, action, deadline| {
                        netd.notify(epoch, action, deadline)
                    }) {
                        Ok(observations) => break observations,
                        Err(errno) => {
                            session_sync_attempts = session_sync_attempts.saturating_add(1);
                            if session_sync_attempts == 1 || session_sync_attempts.is_power_of_two() {
                                debug_line(&format!(
                                    "inputd: DVM session authority sync retry errno={errno} attempt={session_sync_attempts}"
                                ));
                            }
                            let Some(backoff_ns) = retained.retry_backoff_ns(session_sync_attempts) else {
                                debug_line(&format!(
                                    "inputd: DVM session authority sync timed out errno={errno} attempts={session_sync_attempts}"
                                ));
                                std::process::exit(134);
                            };
                            // SESSION-CUSTODY: keep this decoded, bounded batch
                            // and its decoder epoch private until netd admits
                            // every ordered revoke/grant. Draining later ring
                            // records or resetting the decoder here would lose
                            // the sole authenticated SESSION_START and silently
                            // discard all subsequent input from the live epoch.
                            // timing(backoff): exponential (retry_backoff_for_attempt) and bounded by the
                            // absolute session-sync deadline. A missing endpoint has its own
                            // publication wake; an admitted peer's refusal does not.
                            thread::sleep(Duration::from_nanos(backoff_ns));
                        }
                    }
                };
                if let Some(sync_started_ns) = sync_started_ns {
                    let sync_done_ns = dvm_session_sync::monotonic_nanos();
                    let published = format!(
                        "inputd: DVM transport progress records={total_drained} batch={drained} batch_seq={nonempty_batches} stage=published"
                    );
                    let published_line_bytes = published.len();
                    debug_line(&published);
                    // `sync_done_ns` was taken immediately before that line, so
                    // this brackets exactly one `debug_line`. It is the price of
                    // a debugcon line in this topology, which is what decides
                    // whether any diagnostic belongs on a per-event path - and
                    // it was the whole of the 2 ms this split used to report as
                    // session sync.
                    let log_done_ns = dvm_session_sync::monotonic_nanos();
                    if total_drained >= next_progress_report {
                        next_progress_report = total_drained.saturating_add(256);
                    }
                    // report_progress implies measure_turn for this batch.
                    if let (Some(turn_started_ns), Some(drain_done_ns), Some(decode_done_ns)) =
                        (turn_started_ns, drain_done_ns, decode_done_ns)
                    {
                        let drain_ns = drain_done_ns.saturating_sub(turn_started_ns);
                        let decode_ns = decode_done_ns.saturating_sub(drain_done_ns);
                        let sync_ns = sync_done_ns.saturating_sub(sync_started_ns);
                        // The three phases sum to the turn. Wall time from the wake
                        // to here does not, because the stage lines above sit
                        // between them and are not work the other 255 turns do.
                        debug_line(&format!(
                            "inputd: DVM turn split records={total_drained} batch={drained} drain_us={} decode_us={} sync_us={} turn_us={} log_us={} log_bytes={published_line_bytes}",
                            drain_ns / 1_000,
                            decode_ns / 1_000,
                            sync_ns / 1_000,
                            drain_ns.saturating_add(decode_ns).saturating_add(sync_ns) / 1_000,
                            log_done_ns.saturating_sub(sync_done_ns) / 1_000,
                        ));
                    } else {
                        debug_line("inputd: DVM turn split skipped due to missing phase timestamps");
                    }
                }
                log_dvm_ingress_observation_flags(&log_state, observations);
                retry_without_wait = ingest_batch_needs_immediate_retry(drained);
                if retry_without_wait {
                    // A hostile or recovering producer cannot retain the
                    // interactive class across unbounded batches. Continue
                    // after the yield without waiting for another MSI-X edge:
                    // a full batch is proof that backlog may remain. L0 rings
                    // every committed record to close the stale-cursor wake
                    // race, but this worker does not depend on a later record
                    // arriving to finish an already-admitted batch.
                    // timing(pace): a bounded one-batch yield, not a wait on a condition.
                    thread::yield_now();
                }
            }
        });
    if let Err(error) = result {
        // The generic Rust thread panic only says EINVAL/ENOMEM; record the
        // syscall errno on debugcon so a failed clone is distinguishable
        // from a policy-consumer wait that never makes progress.
        debug_line(&format!(
            "inputd: DVM ingestion worker spawn failed errno={}",
            error.raw_os_error().unwrap_or(libc::EAGAIN),
        ));
        std::process::exit(134);
    }
}

pub(super) fn ingest_batch_needs_immediate_retry(drained: usize) -> bool {
    drained == INPUTD_INGEST_MAX_EVENTS
}

/// Startup expiry for DVM aperture admission, measured from the first wait
/// call. The kernel parks the worker on its admission-readiness epoch (woken by
/// aperture install, revoke quiescence, withdraw and driver-domain doorbells),
/// so this is a deadline handed to the broker, not a retry interval.
// timing(expiry): startup expiry of the DVM aperture admission wait; the
// broker parks on its admission epoch and no retry or backoff timer exists.
pub(super) const DVM_ADMISSION_TIMEOUT_NS: u64 = 30_000_000_000;

/// How the wait broker's refusal is handled. A signal-style interruption keeps
/// waiting for the remaining budget; the broker's `ETIMEDOUT` expiry and every
/// other errno (sticky `ENODEV` refusal, `EPERM`, ...) end the worker so the
/// supervisor sees the failure.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum DvmWaitOutcome {
    Continue,
    Expired,
    Refused,
}

pub(super) fn dvm_wait_outcome(errno: i32) -> DvmWaitOutcome {
    match errno {
        libc::EINTR => DvmWaitOutcome::Continue,
        libc::ETIMEDOUT => DvmWaitOutcome::Expired,
        _ => DvmWaitOutcome::Refused,
    }
}

/// Remaining admission budget; zero means the startup deadline has passed.
pub(super) fn dvm_admission_remaining_ns(started_ns: u64, now_ns: u64) -> u64 {
    DVM_ADMISSION_TIMEOUT_NS.saturating_sub(now_ns.saturating_sub(started_ns))
}

/// The inputd half of the input-ring arm handshake. RustOS sets
/// `POLICY_CONSUMER_READY` inside the first successful wait-broker call, so
/// this worker *is* the arm request; the L0 relay polls the flag (see
/// `InputArmWatch` in `rustos-driver-domain-host`). The outcome is logged once,
/// so a boot that never arms names the half that was missing instead of ending
/// in a silent deadline on either side.
pub(super) fn wait_for_dvm_ingress(armed_logged: &mut bool) -> Result<(), i32> {
    let started_ns = dvm_session_sync::monotonic_nanos();
    loop {
        let now_ns = dvm_session_sync::monotonic_nanos();
        let remaining_ns = dvm_admission_remaining_ns(started_ns, now_ns);
        if remaining_ns == 0 {
            debug_line(&format!(
                "inputd: DVM ingress arm state=failed errno={} waited_ms={}",
                libc::ETIMEDOUT,
                now_ns.saturating_sub(started_ns) / 1_000_000
            ));
            return Err(libc::ETIMEDOUT);
        }
        let result = syscall1(SYS_RUSTOS_INPUT_WAIT_BROKER, remaining_ns);
        if result >= 0 {
            if !*armed_logged {
                *armed_logged = true;
                let waited_ms = dvm_session_sync::monotonic_nanos().saturating_sub(started_ns)
                    / 1_000_000;
                debug_line(&format!(
                    "inputd: DVM ingress arm state=armed waited_ms={waited_ms}"
                ));
            }
            return Ok(());
        }
        let errno = last_errno();
        match dvm_wait_outcome(errno) {
            // A signal-style interruption is not loss of the ingress authority;
            // exiting here would drop the keyboard for the whole system.
            DvmWaitOutcome::Continue => {}
            DvmWaitOutcome::Expired => {
                debug_line(&format!(
                    "inputd: DVM ingress arm state=failed errno={errno} waited_ms={}",
                    dvm_session_sync::monotonic_nanos().saturating_sub(started_ns) / 1_000_000
                ));
                return Err(errno);
            }
            DvmWaitOutcome::Refused => {
                debug_line(&format!(
                    "inputd: DVM ingress arm state=failed errno={errno} permanent=true"
                ));
                return Err(errno);
            }
        }
    }
}

pub(super) fn log_dvm_ingress_observations(queue: &SharedInputQueue, state: &DvmIngressLogState) {
    if state.keyboard.load(Ordering::Relaxed) && state.pointer.load(Ordering::Relaxed) {
        return;
    }
    let observations = lock_input_queue(queue).take_dvm_ingress_observations();
    log_dvm_ingress_observation_flags(state, observations);
}

pub(super) fn log_dvm_ingress_observation_flags(
    state: &DvmIngressLogState,
    (dvm_keyboard, dvm_pointer): (bool, bool),
) {
    let (log_keyboard, log_pointer) = state.claim(dvm_keyboard, dvm_pointer);
    if log_keyboard {
        debug_line("inputd: DVM keyboard ingress observed");
    }
    if log_pointer {
        debug_line("inputd: DVM pointer ingress observed");
    }
}


pub(super) fn drain_transport(records: &mut [InputDvmRecordWire]) -> Result<usize, i32> {
    if records.len() != INPUTD_INGEST_MAX_EVENTS {
        debug_line(&format!(
            "inputd: invalid ingest scratch length={} expected={}",
            records.len(),
            INPUTD_INGEST_MAX_EVENTS
        ));
        return Err(libc::EINVAL);
    }
    let mut count = 0_u32;
    let args = InputIngestBrokerArgs {
        abi_version: INPUTD_IPC_ABI_VERSION,
        reserved0: 0,
        reserved1: 0,
        out_records_ptr: records.as_mut_ptr() as u64,
        out_capacity: records.len() as u32,
        reserved2: 0,
        out_count_ptr: (&mut count as *mut u32) as u64,
    };
    let result = syscall1(
        SYS_RUSTOS_INPUT_INGEST_BROKER,
        (&args as *const InputIngestBrokerArgs) as u64,
    );
    if result < 0 {
        let errno = last_errno();
        debug_line(&format!(
            "inputd: ingest broker syscall rejected raw={result} errno={errno}"
        ));
        return Err(errno);
    }
    Ok((count as usize).min(records.len()))
}

pub(super) fn netd_dvm_session_request_with_deadline(
    epoch: u32,
    action: u64,
    pid: u64,
    tid: u64,
    deadline: rustos_user_abi::deadline::AbsoluteDeadline,
    now_ns: u64,
) -> Result<(NetdIpcRequest, u64), i32> {
    // Preserve the immutable transaction end on the wire. The bounded IPC
    // syscall receives only this attempt's remaining interactive-control
    // budget; kernel and netd enforce the effective end as
    // `min(transaction_end, admission_time + class_cap)`.
    let timeout_ms = deadline
        .child_timeout_ms(now_ns, dvm_session_sync::CALL_DEADLINE_MS)
        .map_err(|_| libc::ETIMEDOUT)?;
    Ok((
        NetdIpcRequest {
            version: NETD_IPC_ABI_VERSION,
            op: NETD_IPC_OP_DVM_SESSION,
            pid,
            tid,
            arg0: u64::from(epoch),
            arg1: action,
            // Admission may tighten deadline_ns on each attempt; the immutable
            // transaction tag lets netd ACK an exact revoke whose reply was lost.
            operation_lo: deadline.end_ns(),
            deadline_ns: deadline.end_ns(),
            ..NetdIpcRequest::default()
        },
        timeout_ms,
    ))
}

/// Thread-local client for the serialized DVM ingestion worker. Its own
/// immutable PID/TID is safe to reuse; netd's endpoint is looked up again for
/// every authority attempt because netd may exit and publish a new incarnation.
#[derive(Default)]
pub(super) struct DvmNetdSessionClient {
    identity: Option<(u64, u64)>,
}

impl DvmNetdSessionClient {
    pub(super) fn notify(
        &mut self,
        epoch: u32,
        action: u64,
        deadline: rustos_user_abi::deadline::AbsoluteDeadline,
    ) -> Result<(), i32> {
        if epoch == 0 || !matches!(action, NETD_DVM_SESSION_GRANT | NETD_DVM_SESSION_REVOKE) {
            return Err(libc::EINVAL);
        }
        let endpoint = dvm_session_sync::resolve_netd_endpoint(deadline).inspect_err(|errno| {
            debug_line(&format!(
                "inputd: netd DVM session endpoint unavailable errno={errno}"
            ));
        })?;
        let (pid, tid) = match self.identity {
            Some(identity) => identity,
            None => {
                let pid = syscall0(rustos_user_abi::linux::SYS_GETPID);
                let tid = syscall0(rustos_user_abi::linux::SYS_GETTID);
                if pid <= 0 || tid <= 0 {
                    debug_line(&format!(
                        "inputd: netd DVM session identity failed pid={pid} tid={tid}"
                    ));
                    return Err(libc::ESRCH);
                }
                let identity = (pid as u64, tid as u64);
                self.identity = Some(identity);
                identity
            }
        };
        let (request, timeout_ms) = netd_dvm_session_request_with_deadline(
            epoch,
            action,
            pid,
            tid,
            deadline,
            dvm_session_sync::monotonic_nanos(),
        )?;
        let mut response = NetdIpcResponse::default();
        // SAFETY: `request` is readable for NETD_IPC_REQUEST_HEADER_SIZE bytes (the
        // header is a prefix of `NetdIpcRequest`, whose size is header + payload) and
        // `response` is writable for its full size; both outlive the call, which is
        // finitely bounded by `timeout_ms` and keeps no pointer after it returns.
        let received = unsafe {
            rustos_svc_runtime::ipc::call_bounded(
                endpoint,
                (&request as *const NetdIpcRequest).cast(),
                NETD_IPC_REQUEST_HEADER_SIZE,
                (&mut response as *mut NetdIpcResponse).cast(),
                size_of::<NetdIpcResponse>(),
                timeout_ms,
            )
        };
        if received < 0 {
            let errno = (-received).try_into().unwrap_or(libc::EIO);
            debug_line(&format!(
                "inputd: netd DVM session call failed errno={errno}"
            ));
            return Err(errno);
        }
        if received as usize != rustos_user_abi::syscall::NETD_IPC_RESPONSE_HEADER_SIZE
            || response.version != NETD_IPC_ABI_VERSION
            || response.op != NETD_IPC_OP_DVM_SESSION
        {
            debug_line(&format!(
                "inputd: netd DVM session response malformed received={received} version={} op={}",
                response.version, response.op
            ));
            return Err(libc::EPROTO);
        }
        if response.status != 0 {
            debug_line(&format!(
                "inputd: netd DVM session rejected status={} epoch={epoch} action={action}",
                response.status
            ));
            return Err(response.status);
        }
        Ok(())
    }
}

