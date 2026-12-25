//! Commercial-max root supervisor request dispatch, descriptors, and capabilities.
//!
//! - **Owner:** `rootd` owns the root service-authority graph and policy.
//! - **Boundary:** Kernel-stamped sender identity, loader results, child exits,
//!   readiness claims, and checkpoint records are untrusted until exact lease
//!   and generation admission.
//! - **Lifecycle:** Seal bootstrap owner, supervise core and post-init leases,
//!   revoke on exit, reconcile checkpoints/health, and fail closed on root loss.
//! - **Concurrency:** No local policy/state lock is held across discovery or
//!   synchronous service IPC; nested loader calls use the static worker mailbox.
//! - **Failure:** Malformed requests, foreign reporters, stale generations, and
//!   exhausted restart budgets return explicit errors or terminate cleanly.
//! - **Forbidden:** No executable-path authority, PID-only lease, infinite
//!   wait, undeclared bootstrap dependency, or weaker fallback service.
//! - **Evidence:** `service-bootstrap`, `service-restart`,
//!   `post-init-service-authority`, and `root-authority`.

use super::*;

pub(super) fn fill_commercial_max_response(
    request: &CommercialMaxProtocolRequest,
    leases: &[Lease],
    post_init_leases: &mut [PostInitLease],
    service_checkpoints: &mut ServiceCheckpointStore,
    response: &mut CommercialMaxProtocolResponse,
    sender: IpcSenderIdentity,
) -> Result<(), i32> {
    if request.header.protocol == COMMERCIAL_MAX_PROTOCOL_CAPABILITY {
        return fill_capability_response(request, leases, response);
    }
    match request.header.op {
        COMMERCIAL_MAX_ROOTD_OP_SUPERVISION_WATCH => {
            if request.arg0 == 0
                || !leases.iter().any(|l| l.service_id == INITD_LEASE_ID && l.pid == sender.pid
                    && l.state == ROOTD_LEASE_STATE_RUNNING)
                || rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_INITD, sender.pid) < 0
            {
                return Err(13);
            }
            // Verifies delegated notify authority and latches an initial
            // reconciliation even before the receiver enrolls with the kernel.
            if rustos_svc_runtime::ipc::notify_endpoint(request.arg0) < 0 {
                return Err(13);
            }
            service_checkpoints.supervision_watch.install(
                sender.pid, request.arg0, leases, post_init_leases, &service_checkpoints.updates,
            );
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_BOOTSTRAP_MANIFEST => {
            fill_manifest_descriptors(leases, response);
            response.payload_len = write_manifest_payload(leases, &mut response.payload) as u32;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE => {
            let lease = lease_by_index(leases, request.arg0 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = lease_descriptor(lease, request.header.op, 0);
            response.capability = lease_capability(lease);
            response.payload_len = write_payload_struct(&lease_wire(lease), &mut response.payload);
            response.value1 = lease.pid;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH => {
            fill_dependency_graph(leases, response);
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_RESTART_POLICY => {
            let lease = lease_by_index(leases, request.arg0 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = lease_descriptor(lease, request.header.op, 0);
            response.value0 = lease.restart_budget as u64;
            response.value1 = lease.backoff_ms as u64;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_READINESS_SIGNAL => {
            // The report is canonical IDL 522; the old scalar arg/path form is
            // a hard error. Decoding yields the one internal request the
            // lease and update paths already authenticate.
            if request.arg0 != 0 || request.arg1 != 0 || request.arg2 != 0
                || request.arg3 != 0 || request.path_len != 0 || request.payload_len == 0
            {
                return Err(22);
            }
            let report = rustos_component_model::lease_report::decode(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            let mut canonical = *request;
            canonical.payload_len = 0;
            canonical.arg0 = report.service;
            canonical.arg1 = report.pid;
            canonical.path_len = report.exec_path.len() as u32;
            canonical.path[..report.exec_path.len()].copy_from_slice(report.exec_path.as_bytes());
            let request = &canonical;
            // Pure update-state preflight MUST precede lease publication.
            // A declined update must not leave an accepted child with an
            // error reply and an ambiguous parent-ownership transaction.
            let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
            service_checkpoints.updates.may_publish(
                request.arg0, request.arg1, now_ns,
            )?;
            // An idempotent replay of the already-published incarnation passes
            // through; a fresh publication must be admitted by the single
            // activation owner (parent published, no live twin) BEFORE any
            // lease state changes.
            let replay = service_checkpoints.activation.is_active(request.arg0, request.arg1);
            if !replay {
                service_checkpoints.activation.check(request.arg0)?;
            }
            register_post_init_service_lease(leases, post_init_leases, request, sender)?;
            if !replay {
                // Job generation is the low half of the kernel JobId; it is
                // only recorded as witness metadata, never as authority.
                let job_generation = jobs::process_job(request.arg1)
                    .map(|job| job as u32)
                    .unwrap_or(1);
                service_checkpoints
                    .activation
                    .activate(request.arg0, request.arg1, job_generation)
                    .unwrap_or_else(|_| {
                        fail_closed(b"rootd: activation owner rejected a checked lease\n")
                    });
            }
            service_checkpoints.updates.published(
                request.arg0, request.arg1, now_ns,
            )?;
            response.value0 = request.arg0;
            response.value1 = request.arg1;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SLOW_REQUEST_AUTHORIZE => {
            // Canonical IDL 523. The subject is the kernel-stamped sender,
            // never a field of the request; the decision is the exact-
            // incarnation personality policy, not a role or a name.
            if request.arg0 != 0 || request.arg1 != 0 || request.arg2 != 0
                || request.arg3 != 0 || request.path_len != 0 || request.payload_len == 0
            {
                return Err(22);
            }
            let query = rustos_component_model::slow_authorization::decode(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            let service = authorize_sender_slow_grant(
                leases, post_init_leases, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::SpawnProcess,
            )?;
            let subject = personality_principal(sender.pid)?;
            let mut principals = alloc::vec::Vec::new();
            for lease in leases.iter().filter(|lease| {
                lease.pid != 0 && lease.state == ROOTD_LEASE_STATE_RUNNING
                    && service_policy::policy_of(lease.service_id)
                        .is_some_and(|row| !row.personalities.is_empty())
            }) {
                principals.try_reserve(1).map_err(|_| 12)?;
                principals.push((lease.service_id, personality_principal(lease.pid)?));
            }
            service_checkpoints.personality.refresh(&principals)?;
            let revision = service_checkpoints.personality.authorize(
                rustos_component_model::personality::PolicyKey {
                    personality: query.personality,
                    operation: query.request,
                    namespace: query.namespace,
                },
                subject,
            )?;
            response.value0 = revision;
            response.value1 = service;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SCHEDULING_CONTEXT_GRANT => {
            let authority = issue_scheduling_context_authority(request, sender)?;
            response.payload_len = write_payload_struct(&authority, &mut response.payload);
            response.value0 = authority.token;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_BATCH => {
            fill_post_init_lease_snapshot_batch(
                leases, post_init_leases, request, response, sender,
            )
        }
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_SNAPSHOT_IDL => {
            if request.path_len != 0
                || request.arg0 != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let query = rustos_component_model::lease_snapshot::decode_query(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            query_post_init_lease(leases, post_init_leases, query.service, sender)?;
            if adopt_orphaned_post_init_lease(post_init_leases, query.service, sender.pid) {
                debug_line(b"rootd: orphaned service rebound to current initd\n");
            }
            let lease = query_post_init_lease(
                leases, post_init_leases, query.service, sender,
            )?;
            let wire = rustos_component_model::lease_snapshot::encode_reply(
                query, lease.pid, lease.state,
            ).map_err(|_| 12)?;
            if wire.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..wire.len()].copy_from_slice(&wire);
            response.payload_len = wire.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_POST_INIT_LEASE_RECLAIM_IDL => {
            let ack = reclaim_post_init_lease(leases, post_init_leases, request, sender)?;
            // The canonical IDL ack is prepared and bounded before the
            // destructive revocation. No allocation happens after it commits.
            response.payload[..ack.len()].copy_from_slice(&ack);
            response.payload_len = ack.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE
        | COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE => {
            use rustos_component_model::client_session_wire::{
                self, CHARGE, RELEASE,
            };
            // There is no scalar fallback; old callers sending arg0/arg1
            // instead of a generated-IDL canonical frame are rejected.
            if request.arg0 != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
                || request.path_len != 0
            {
                return Err(22);
            }
            let control = client_session_wire::decode_request(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            if (request.header.op == COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_CHARGE
                    && control.operation != CHARGE)
                || (request.header.op == COMMERCIAL_MAX_ROOTD_OP_SESSION_ACCOUNT_RELEASE
                    && control.operation != RELEASE)
            {
                return Err(22);
            }
            authorize_service_slow_grant(
                leases, post_init_leases, IPC_SERVICE_SESSION_RUNTIME, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::ChargeClientSession,
            )?;
            service_checkpoints.sessions.bind_owner(
                sender.pid,
                |job, provider, token| jobs::release_client_session(job, provider, token)
                    .map(|_| ())
                    .map_err(|err| err as i32),
            )?;
            let job_id = if control.operation == CHARGE {
                service_checkpoints.sessions.charge(
                    control.token,
                    control.client_pid,
                    |pid| jobs::process_job(pid).map_err(|err| err as i32),
                    |pid, job| jobs::charge_client_session(pid, job, sender.pid, control.token)
                        .map(|_| ())
                        .map_err(|err| err as i32),
                )?
            } else {
                service_checkpoints.sessions.release_trusted(
                    control.token,
                    |job, provider, token| jobs::release_client_session(job, provider, token)
                        .map(|_| ())
                        .map_err(|err| err as i32),
                )?
            };
            let canonical = client_session_wire::encode_ack(control, job_id)
                .map_err(|_| 12)?;
            if canonical.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..canonical.len()].copy_from_slice(&canonical);
            response.payload_len = canonical.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE
        | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE
        | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL
        | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK => {
            let encoded = provider_control::execute(
                request, sender, leases, post_init_leases,
                &mut service_checkpoints.providers,
            )?;
            if encoded.len() > response.payload.len() { return Err(75); }
            response.payload[..encoded.len()].copy_from_slice(&encoded);
            response.payload_len = encoded.len() as u32;
            response.value0 = 0;
            response.value1 = 0;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH => {
            let (retired, count) = provider_control::execute_ack_batch(
                request, sender, leases, post_init_leases,
                &mut service_checkpoints.providers,
            )?;
            response.payload_len = 0;
            response.value0 = retired;
            response.value1 = count;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_HEARTBEAT => {
            use rustos_component_model::health_wire;
            if request.arg0 != 0 || request.arg1 != 0
                || request.arg2 != 0 || request.arg3 != 0 || request.path_len != 0
            {
                return Err(22);
            }
            let pulse = health_wire::decode_pulse(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            if pulse.incarnation_pid != sender.pid {
                return Err(13);
            }
            authorize_service_slow_grant(
                leases, post_init_leases, pulse.service, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::ReportComponentHealth,
            ).map_err(|errno| {
                if pulse.sequence == 1 {
                    // A service whose heartbeat is never accepted is otherwise
                    // invisible; name the first refusal once per attempt.
                    debug_line(
                        alloc::format!(
                            "rootd: health pulse refused service={} pid={} errno={}\n",
                            pulse.service, sender.pid, errno
                        )
                        .as_bytes(),
                    );
                }
                errno
            })?;
            // Prepare the reply first. Even if encoding/heap admission fails,
            // no health counter or expiry deadline has yet been modified.
            let ack = health_wire::encode_accept(pulse).map_err(|_| 12)?;
            if ack.len() > response.payload.len() {
                return Err(75);
            }
            let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
            // Avoid accepting fresh health while rejecting the same pulse's
            // update trial transition; no half-observed healthy candidate.
            service_checkpoints.updates.may_accept_health(
                pulse.service, sender.pid, now_ns,
            )?;
            let duplicate=service_checkpoints.health.is_duplicate(
                pulse.service,sender.pid,pulse.sequence,
            );
            let health_undo = service_checkpoints.health.snapshot(pulse.service);
            let deadline = service_checkpoints.health.report(
                pulse.service, sender.pid, pulse.sequence, now_ns,
            )?;
            if !duplicate {
                // A copyout-lost ACK may repeat an already accepted pulse.
                // Such a replay must never counterfeit 3 health witnesses
                // and seal a candidate update without new progress.
                // A failed update-journal write must not leave the report
                // committed: the retry would be a "duplicate" that never
                // advances the trial. Undo the report so it is re-evaluated.
                if let Err(errno) = service_checkpoints.updates.healthy(
                    pulse.service, sender.pid, now_ns,
                ) {
                    service_checkpoints.health.restore(health_undo);
                    return Err(errno);
                }
            }
            response.payload[..ack.len()].copy_from_slice(&ack);
            response.payload_len = ack.len() as u32;
            response.value0 = 0;
            response.value1 = deadline;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE
        | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM
        | COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK
        | COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL => {
            use rustos_component_model::update_wire;
            use rustos_component_model::policy_ops::SlowBrokerOperation as Op;
            if request.arg0 != 0 || request.arg1 != 0
                || request.arg2 != 0 || request.arg3 != 0
                || request.path_len != 0
            {
                return Err(22);
            }
            let approval = update_wire::decode(
                &request.payload[..request.payload_len as usize],
            ).map_err(|_| 22)?;
            // STAGE is a trusted loaderd attestation of the previously
            // validated signed image; all other mutations are initd's
            // exact principal. This digest alone is never execution proof.
            let (owner, operation) = if request.header.op == COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE {
                (IPC_SERVICE_LOADERD, Op::UpgradeComponent)
            } else if request.header.op == COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK {
                (service_manifest::INITD_LEASE_ID, Op::RollbackComponent)
            } else {
                (service_manifest::INITD_LEASE_ID, Op::UpgradeComponent)
            };
            authorize_service_slow_grant(
                leases, post_init_leases, owner, sender, operation,
            )?;
            let phase = match request.header.op {
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_STAGE => {
                    let current = post_init_leases.iter().find(|lease| {
                        lease.service_id == approval.service
                            && lease.state == ROOTD_LEASE_STATE_RUNNING
                            && lease.pid != 0
                    }).ok_or(116)?;
                    service_checkpoints.updates.stage(
                        approval, current.pid,
                        rustos_svc_runtime::syscall::monotonic_nanos(),
                    )?
                }
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_ARM => service_checkpoints.updates.arm(
                    approval, rustos_svc_runtime::syscall::monotonic_nanos(),
                )?,
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_ROLLBACK =>
                    service_checkpoints.updates.rollback(approval)?,
                COMMERCIAL_MAX_ROOTD_OP_UPDATE_SEAL =>
                    service_checkpoints.updates.seal(approval)?,
                _ => return Err(22),
            };
            response.value0 = approval.epoch;
            response.value1 = phase as u64;
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_UPDATE_INSPECT => {
            if request.arg0 == 0
                || request.arg1 != 0 || request.arg2 != 0
                || request.arg3 != 0 || request.path_len != 0
                || request.payload_len != 0
            {
                return Err(22);
            }
            authorize_current_initd(leases, sender)?;
            let snapshot = service_checkpoints.updates.inspect(request.arg0)?;
            response.value0 = snapshot.epoch;
            response.value1 = snapshot.phase as u64;
            // previous pid, candidate pid, candidate digest, trial deadline:
            // exactly what initd needs to name this transaction to SEAL.
            response.payload_len = 56;
            response.payload[..8].copy_from_slice(&snapshot.previous_pid.to_le_bytes());
            response.payload[8..16].copy_from_slice(&snapshot.candidate_pid.to_le_bytes());
            response.payload[16..48].copy_from_slice(&snapshot.digest);
            response.payload[48..56].copy_from_slice(&snapshot.deadline_ns.to_le_bytes());
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::WriteRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len == 0
                || request.payload_len as usize > request.payload.len()
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let record = rustos_svc_runtime::checkpoint_idl::decode(
                &request.payload[..request.payload_len as usize],
            )
            .map_err(|_| 22)?;
            // The supervisor validates the entire DAG mutation first (one
            // plan, reused for the commit). Kernel-resident journal
            // publication is the durable-within-boot commit point; no
            // in-memory state changes before that.
            let service = request.arg0;
            match service_checkpoints.mutate_batch(service, &[record], |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => {
                    response.value0 = record.revision;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    Err(failure.errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH => {
            // The reply preamble seeds value0 with an unrelated count; a
            // rejected batch must report exactly zero committed records.
            response.value0 = 0;
            response.value1 = 0;
            // One authorization (the same grant as single MUTATE) covers the
            // whole ordered batch; see the op's ABI doc for prefix semantics.
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::WriteRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len == 0
                || request.payload_len as usize > request.payload.len()
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            // Decode and bound every frame before the first record commits so
            // a malformed batch is rejected with nothing applied.
            let records = rustos_svc_runtime::checkpoint_idl::decode_framed(
                &request.payload[..request.payload_len as usize],
            )
            .map_err(|_| 22)?;
            if records.is_empty()
                || records.len() > rustos_user_abi::syscall::SERVICE_CHECKPOINT_BATCH_MAX_RECORDS
            {
                return Err(22);
            }
            let service = request.arg0;
            match service_checkpoints.mutate_batch(service, &records, |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => {
                    response.value0 = commit.applied as u64;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    // The committed prefix length must survive the error reply.
                    response.value0 = failure.applied as u64;
                    response.value1 = failure.duplicates as u64;
                    Err(failure.errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH => {
            use rustos_component_model::provider_wire::{self, Operation, Phase};
            response.value0 = 0;
            response.value1 = 0;
            response.payload_len = 0;
            if request.path_len != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let payload_len = request.payload_len as usize;
            if payload_len <= provider_wire::BYTES || payload_len > request.payload.len() {
                return Err(22);
            }
            let frame = provider_wire::decode(&request.payload[..provider_wire::BYTES])
                .map_err(|_| 22)?;
            if frame.operation != Operation::Charge
                || frame.phase != Phase::Request
                || frame.kernel_receipt != 0
                || frame.status != 0
            {
                return Err(22);
            }
            let records = rustos_svc_runtime::checkpoint_idl::decode_framed(
                &request.payload[provider_wire::BYTES..payload_len],
            )
            .map_err(|_| 22)?;
            if records.is_empty()
                || records.len() > rustos_user_abi::syscall::SERVICE_CHECKPOINT_BATCH_MAX_RECORDS
            {
                return Err(22);
            }
            let (service, kind) = provider_control::authorize_checkpoint_provider(
                sender, leases, post_init_leases, request.arg0,
            )?;
            provider_control::validate_control_frame(frame, sender.pid, service)?;
            let ack = provider_control::execute_authorized_frame(
                frame,
                sender.pid,
                service,
                kind,
                &mut service_checkpoints.providers,
            )?;
            let encoded_ack = provider_wire::encode(ack).map_err(|_| 12)?;
            if encoded_ack.len() != provider_wire::BYTES || encoded_ack.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..encoded_ack.len()].copy_from_slice(&encoded_ack);
            response.payload_len = encoded_ack.len() as u32;
            match service_checkpoints.mutate_batch(service, &records, |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => {
                    response.value0 = commit.applied as u64;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    response.value0 = failure.applied as u64;
                    response.value1 = failure.duplicates as u64;
                    Err(failure.errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE => {
            use rustos_component_model::provider_wire::{self, Operation, Phase};
            response.value0 = 0;
            response.value1 = 0;
            response.payload_len = 0;
            if request.path_len != 0
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let payload_len = request.payload_len as usize;
            if payload_len <= provider_wire::BYTES || payload_len > request.payload.len() {
                return Err(22);
            }
            let frame = provider_wire::decode(&request.payload[..provider_wire::BYTES])
                .map_err(|_| 22)?;
            if !matches!(frame.operation, Operation::Release | Operation::Cancel)
                || frame.phase != Phase::Request
                || frame.kernel_receipt != 0
                || frame.status != 0
            {
                return Err(22);
            }
            let record = rustos_svc_runtime::checkpoint_idl::decode(
                &request.payload[provider_wire::BYTES..payload_len],
            )
            .map_err(|_| 22)?;
            let (service, kind) = provider_control::authorize_checkpoint_provider(
                sender, leases, post_init_leases, request.arg0,
            )?;
            provider_control::validate_control_frame(frame, sender.pid, service)?;
            let commit = match service_checkpoints.mutate_batch(service, &[record], |record| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    record,
                )
                .map(|_| ())
            }) {
                Ok(commit) => commit,
                Err(failure) => {
                    if failure.after_journal {
                        fail_closed(b"rootd: fatal journaled checkpoint apply failed\n");
                    }
                    return Err(failure.errno);
                }
            };
            response.value0 = record.revision;
            match provider_control::execute_authorized_frame(
                frame,
                sender.pid,
                service,
                kind,
                &mut service_checkpoints.providers,
            ) {
                Ok(ack) => {
                    let encoded_ack = provider_wire::encode(ack).map_err(|_| 12)?;
                    if encoded_ack.len() > response.payload.len() {
                        response.value1 = 1;
                        return Err(75);
                    }
                    response.payload[..encoded_ack.len()].copy_from_slice(&encoded_ack);
                    response.payload_len = encoded_ack.len() as u32;
                    response.value1 = commit.duplicates as u64;
                    Ok(())
                }
                Err(errno) => {
                    response.value1 = 1;
                    Err(errno)
                }
            }
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::CompactRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len == 0
                || request.payload_len as usize > request.payload.len()
                || request.arg1 != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            let proof = rustos_svc_runtime::checkpoint_idl::decode(
                &request.payload[..request.payload_len as usize],
            )
            .map_err(|_| 22)?;
            let already_compacted = service_checkpoints.compact_journaled(request.arg0, proof, || {
                checkpoint_journal::append(
                    request.arg0,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_COMPACT,
                    proof,
                ).map(|_| ())
            })?;
            response.value0 = proof.revision;
            response.value1 = u64::from(already_compacted);
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::CompactRecoveryCheckpoint,
            )?;
            let len = request.payload_len as usize;
            if request.path_len != 0 || len == 0 || len > request.payload.len()
                || request.arg1 != 0 || request.arg2 != 0 || request.arg3 != 0
            {
                return Err(22);
            }
            // Decode the entire batch before touching any proof. Each bit
            // represents an independent exact journaled compaction; an invalid
            // or stale proof cannot authorize another proof's slot.
            let proofs = rustos_svc_runtime::checkpoint_idl::decode_framed(&request.payload[..len])
                .map_err(|_| 22)?;
            if proofs.is_empty() || proofs.len() > rustos_user_abi::syscall::VFS_CLOSE_ACK_BATCH_MAX {
                return Err(22);
            }
            let service = request.arg0;
            response.value0 = service_checkpoints.compact_batch(service, &proofs, |proof| {
                checkpoint_journal::append(
                    service,
                    rustos_user_abi::syscall::CHECKPOINT_JOURNAL_RECORD_COMPACT,
                    proof,
                ).map(|_| ())
            });
            Ok(())
        }
        COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN => {
            authorize_service_slow_grant(
                leases, post_init_leases, request.arg0, sender,
                rustos_component_model::policy_ops::SlowBrokerOperation::ReadRecoveryCheckpoint,
            )?;
            if request.path_len != 0
                || request.payload_len != 0
                || request.arg2 != 0
                || request.arg3 != 0
            {
                return Err(22);
            }
            // A canonical record is at most ~190 bytes; 16 per page leaves
            // headroom inside the 4 KiB reply payload.
            const SCAN_PAGE_RECORDS: usize = 16;
            let cursor = usize::try_from(request.arg1).map_err(|_| 22)?;
            let (records, next) =
                service_checkpoints.scan(request.arg0, cursor, SCAN_PAGE_RECORDS)?;
            let mut framed = alloc::vec::Vec::new();
            for record in records.iter() {
                rustos_svc_runtime::checkpoint_idl::append_framed(&mut framed, record)
                    .map_err(|_| 12)?;
            }
            if framed.len() > response.payload.len() {
                return Err(75);
            }
            response.payload[..framed.len()].copy_from_slice(&framed);
            response.value0 = next as u64;
            response.value1 = records.len() as u64;
            response.payload_len = framed.len() as u32;
            Ok(())
        }
        _ => Err(22),
    }
}

pub(super) fn fill_capability_response(
    request: &CommercialMaxProtocolRequest,
    leases: &[Lease],
    response: &mut CommercialMaxProtocolResponse,
) -> Result<(), i32> {
    match request.header.op {
        COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT => {
            if request.arg0 == 0 {
                fill_capability_descriptors(leases, response);
                return Ok(());
            }
            let lease = lease_by_service_or_index(leases, request.arg0, request.arg1 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = capability_descriptor(lease, request.header.op, 0);
            response.capability = service_capability_lease(lease);
            response.value0 = service_policy_capability(lease.service_id).map_or(0, |capability| capability as u64);
            response.value1 = lease.pid;
            Ok(())
        }
        COMMERCIAL_MAX_CAPABILITY_OP_LEASE_REVOKE => {
            let lease = lease_by_service_or_index(leases, request.arg0, request.arg1 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = capability_descriptor(lease, request.header.op, 0);
            response.value0 = u64::from(lease.state == ROOTD_LEASE_STATE_FAILED);
            response.value1 = lease.pid;
            Ok(())
        }
        COMMERCIAL_MAX_CAPABILITY_OP_LEASE_RENEW => {
            let lease = lease_by_service_or_index(leases, request.arg0, request.arg1 as usize)?;
            response.descriptor_count = 1;
            response.descriptors[0] = capability_descriptor(lease, request.header.op, 0);
            response.capability = service_capability_lease(lease);
            response.value0 = service_policy_capability(lease.service_id).map_or(0, |capability| capability as u64);
            response.value1 = u64::from(lease.state == ROOTD_LEASE_STATE_RUNNING);
            Ok(())
        }
        _ => Err(22),
    }
}

pub(super) fn lease_wire(lease: &Lease) -> CoreServiceLeaseWire {
    let mut wire = CoreServiceLeaseWire {
        service_id: lease.service_id,
        pid: lease.pid,
        restart_budget: lease.restart_budget,
        backoff_ms: lease.backoff_ms,
        state: lease.state,
        exit_status: lease.exit_status,
        ..CoreServiceLeaseWire::default()
    };
    let path = trim_nul(lease.exec_path);
    let len = path.len().min(wire.exec_path.len());
    wire.exec_path_len = len as u32;
    wire.exec_path[..len].copy_from_slice(&path[..len]);
    wire
}

pub(super) fn lease_by_index(leases: &[Lease], index: usize) -> Result<&Lease, i32> {
    if index < leases.len() {
        Ok(&leases[index])
    } else {
        Err(34)
    }
}

pub(super) fn lease_by_service_or_index(
    leases: &[Lease],
    service_id: u64,
    fallback_index: usize,
) -> Result<&Lease, i32> {
    if service_id != 0 {
        for lease in leases {
            if lease.service_id == service_id {
                return Ok(lease);
            }
        }
        return Err(34);
    }
    lease_by_index(leases, fallback_index)
}

pub(super) fn fill_manifest_descriptors(leases: &[Lease], response: &mut CommercialMaxProtocolResponse) {
    let count = leases.len().min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    let mut index = 0usize;
    while index < count {
        let lease = &leases[index];
        response.descriptors[index] = lease_descriptor(
            lease,
            COMMERCIAL_MAX_ROOTD_OP_CORE_SERVICE_LEASE,
            index as u64,
        );
        index += 1;
    }
}

pub(super) fn fill_dependency_graph(leases: &[Lease], response: &mut CommercialMaxProtocolResponse) {
    let count = leases.len().min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    let mut index = 0usize;
    while index < count {
        let lease = &leases[index];
        let mut descriptor = lease_descriptor(
            lease,
            COMMERCIAL_MAX_ROOTD_OP_DEPENDENCY_GRAPH,
            index as u64,
        );
        descriptor.value1 = BOOTSTRAP_MANIFEST[index].dependency_mask as u64;
        response.descriptors[index] = descriptor;
        index += 1;
    }
}

pub(super) fn fill_capability_descriptors(leases: &[Lease], response: &mut CommercialMaxProtocolResponse) {
    let count = leases.len().min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    let mut index = 0usize;
    while index < count {
        response.descriptors[index] = capability_descriptor(
            &leases[index],
            COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT,
            index as u64,
        );
        index += 1;
    }
}

pub(super) fn lease_descriptor(lease: &Lease, op: u16, index: u64) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR,
        op,
        service_id: lease.service_id,
        value0: index,
        value1: lease.pid,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

pub(super) fn lease_capability(lease: &Lease) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: lease.pid,
        service_id: lease.service_id,
        subject_pid: lease.pid,
        generation: lease.pid,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut capability.label, &mut capability.label_len);
    capability
}

pub(super) fn capability_descriptor(
    lease: &Lease,
    op: u16,
    index: u64,
) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_CAPABILITY,
        op,
        service_id: lease.service_id,
        value0: index,
        value1: lease.pid,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

pub(super) fn service_capability_lease(lease: &Lease) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_CAPABILITY as u64) << 32) | lease.service_id,
        service_id: lease.service_id,
        subject_pid: lease.pid,
        generation: lease.pid,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    let name = service_name(lease.exec_path);
    copy_label(name, &mut capability.label, &mut capability.label_len);
    capability
}

pub(super) fn service_policy_capability(service_id: u64) -> Option<rustos_user_abi::syscall::ServiceCapability> {
    component_policy::service_policy_capability(service_id)
}

