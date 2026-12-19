//! Retained DVM input-session authority handoff.
//!
//! - **Owner:** inputd owns decoded input batches; netd owns the matching
//!   network-session grant and revoke policy.
//! - **Boundary:** Input after a decoded SESSION_START/END is not publishable
//!   until that record's netd transitions have returned an exact success.
//! - **Lifecycle:** Publish preceding events, reset local provider state, ACK
//!   revoke then grant in record order, or retain the exact suffix for retry.
//! - **Concurrency:** No policy-queue guard crosses service lookup or IPC.
//! - **Failure:** Transient failure retains the bounded batch; the caller owns
//!   the five-second fail-closed deadline.
//! - **Forbidden:** No decoder reset followed by later-ring drain, event
//!   publication before grant, or replay of an already-ACKed transition.

use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI, NANOS_PER_SEC};
use rustos_user_abi::syscall::{
    IPC_SERVICE_NETD, IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS, NETD_DVM_SESSION_GRANT,
    NETD_DVM_SESSION_REVOKE,
};

use super::dvm_protocol::{DvmOutcome, DvmSessionBarrier};
use super::{lock_input_queue_for_ingestion, SharedInputQueue};

pub(super) const RETRY_BACKOFF_NS: u64 = 10 * NANOS_PER_MILLI;
pub(super) const RETRY_BACKOFF_MAX_NS: u64 = 160 * NANOS_PER_MILLI;
pub(super) const TIMEOUT_NS: u64 = 5 * NANOS_PER_SEC;
/// A grant/revoke changes authenticated cross-service policy and can enter the
/// net packet broker. It is not a non-consuming readiness query, so each
/// attempt owns the interactive control budget while the retained batch keeps
/// the aggregate fail-closed deadline bounded by [`TIMEOUT_NS`].
pub(super) const CALL_DEADLINE_MS: u64 =
    rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;

/// `CLOCK_MONOTONIC` in nanoseconds.
///
/// The same base the `no_std` services read through
/// `rustos_svc_runtime::syscall::monotonic_nanos`, so a deadline that crosses
/// a service boundary keeps one time base. `Instant` cannot be used here: it
/// exposes no absolute value, so it cannot express a deadline another service
/// is meant to honour.
pub(super) fn monotonic_nanos() -> u64 {
    // Use the same checked clock as every no_std authority owner. A broken
    // clock fails the service closed rather than extending retained grants.
    rustos_svc_runtime::syscall::monotonic_nanos()
}

pub(super) fn resolve_netd_endpoint(deadline: AbsoluteDeadline) -> Result<u64, i32> {
    resolve_endpoint_at(
        deadline,
        monotonic_nanos,
        || rustos_svc_runtime::ipc::lookup_service_endpoint(IPC_SERVICE_NETD),
        |ms| rustos_svc_runtime::ipc::wait_any_service_endpoint(IPC_SERVICE_NETD, ms),
    )
}

fn resolve_endpoint_at(
    deadline: AbsoluteDeadline,
    now: impl FnOnce() -> u64,
    lookup: impl FnOnce() -> i64,
    wait_published: impl FnOnce(u64) -> i64,
) -> Result<u64, i32> {
    let mut result = lookup();
    if result == -i64::from(libc::ENOSYS) || result == -i64::from(libc::ESRCH) {
        // An absent/exiting publication has a real kernel wake source. Keep
        // the fast lookup for a live grant, but don't rediscover a missing
        // service on a timer. Round down so this park cannot extend the
        // transaction's absolute end. Authority RPC admission rechecks it
        // again after the endpoint returns.
        let wait_ms = (deadline.remaining_ns(now()).ok_or(libc::ETIMEDOUT)? / NANOS_PER_MILLI)
            .min(IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS);
        if wait_ms == 0 {
            return Err(libc::ETIMEDOUT);
        }
        result = wait_published(wait_ms);
    }
    if result > 0 {
        Ok(result as u64)
    } else {
        Err(result
            .checked_neg()
            .and_then(|err| i32::try_from(err).ok())
            .filter(|&err| err != 0)
            .unwrap_or(libc::EIO))
    }
}

pub(super) fn retry_backoff_for_attempt(attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(4);
    RETRY_BACKOFF_NS
        .saturating_mul(1_u64 << shift)
        .min(RETRY_BACKOFF_MAX_NS)
}

/// Owns one ABI-bounded decoded batch until all authority steps finish.
/// Advance the slice only after local publication; on refusal only the
/// unfinished barrier stays in front of the unobserved suffix. Nothing
/// republishes an earlier event or resets input again while netd is stalled.
pub(super) struct RetainedBatch<'a> {
    unseen: &'a [DvmOutcome],
    waiting: Option<DvmSessionBarrier>,
    deadline: Option<AbsoluteDeadline>,
}

impl<'a> RetainedBatch<'a> {
    pub(super) fn new(outcomes: &'a [DvmOutcome]) -> Self {
        Self {
            unseen: outcomes,
            waiting: None,
            deadline: None,
        }
    }

    pub(super) fn retry_backoff_ns(&self, attempt: u32) -> Option<u64> {
        self.deadline?
            .retry_backoff_ns(monotonic_nanos(), retry_backoff_for_attempt(attempt))
            .ok()
    }

    pub(super) fn apply(
        &mut self,
        queue: &SharedInputQueue,
        notify_session: impl FnMut(u32, u64, AbsoluteDeadline) -> Result<(), i32>,
    ) -> Result<(bool, bool), i32> {
        self.apply_at(queue, monotonic_nanos, notify_session)
    }

    fn apply_at(
        &mut self,
        queue: &SharedInputQueue,
        now: impl Fn() -> u64,
        mut notify_session: impl FnMut(u32, u64, AbsoluteDeadline) -> Result<(), i32>,
    ) -> Result<(bool, bool), i32> {
        loop {
            if let Some(barrier) = &mut self.waiting {
                for (slot, action) in [
                    (&mut barrier.revoke, NETD_DVM_SESSION_REVOKE),
                    (&mut barrier.grant, NETD_DVM_SESSION_GRANT),
                ] {
                    let Some(epoch) = *slot else { continue };
                    // The local reset is already complete. The queue lock
                    // does not cross service lookup, IPC, retry, or expiry.
                    let now_ns = now();
                    let deadline = *self
                        .deadline
                        .get_or_insert_with(|| AbsoluteDeadline::after(now_ns, TIMEOUT_NS));
                    if deadline.remaining_ns(now_ns).is_none() {
                        return Err(libc::ETIMEDOUT);
                    }
                    notify_session(epoch, action, deadline)?;
                    *slot = None; // Only an exact ACK consumes this step.
                }
                self.waiting = None;
            }

            let boundary = self
                .unseen
                .iter()
                .position(|item| matches!(item, DvmOutcome::Barrier(_)))
                .unwrap_or(self.unseen.len());
            let (run, rest) = self.unseen.split_at(boundary);
            let mut queue = lock_input_queue_for_ingestion(queue);
            for item in run {
                if let DvmOutcome::Event(event) = *item {
                    queue.apply_dvm_event(event);
                }
            }
            match rest.split_first() {
                Some((DvmOutcome::Barrier(barrier), suffix)) => {
                    // This worker is the sole DVM ingress producer. Publish
                    // the preceding run and its release edges together before
                    // asking netd; the new session's suffix is still private.
                    queue.reset_dvm_input();
                    self.waiting = Some(*barrier);
                    self.unseen = suffix;
                }
                None => {
                    self.unseen = rest;
                    return Ok(queue.take_dvm_ingress_observations());
                }
                Some(_) => unreachable!("split at the first decoded DVM barrier"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustos_user_abi::syscall::{
        InputDvmRecordWire, InputPointerPacketWire, INPUTD_DVM_RECORD_BYTES,
        NETD_DVM_SESSION_GRANT, NETD_DVM_SESSION_REVOKE,
    };

    use super::{
        monotonic_nanos, retry_backoff_for_attempt, AbsoluteDeadline, RetainedBatch,
        CALL_DEADLINE_MS, RETRY_BACKOFF_MAX_NS, RETRY_BACKOFF_NS, TIMEOUT_NS,
    };
    use crate::dvm_protocol::{DvmDecoder, DvmEvent, DvmOutcome, DvmSessionBarrier};
    use crate::{lock_input_queue, lock_input_queue_for_ingestion, SharedInputQueueState};

    #[test]
    fn missing_or_exiting_netd_waits_for_publication_with_original_budget() {
        let deadline = AbsoluteDeadline::at(10 * super::NANOS_PER_MILLI + 999_999);
        for errno in [libc::ENOSYS, libc::ESRCH] {
            assert_eq!(
                super::resolve_endpoint_at(
                    deadline,
                    || 7 * super::NANOS_PER_MILLI,
                    || -i64::from(errno),
                    |ms| {
                        assert_eq!(ms, 3);
                        41
                    }
                ),
                Ok(41)
            );
        }
        assert_eq!(
            super::resolve_endpoint_at(
                deadline,
                || deadline.end_ns() - 1,
                || -i64::from(libc::ENOSYS),
                |_| panic!("less than a millisecond must not extend the parent deadline")
            ),
            Err(libc::ETIMEDOUT)
        );
        assert_eq!(
            super::resolve_endpoint_at(
                deadline,
                || panic!("live lookup needs no park clock"),
                || 47,
                |_| panic!("a live endpoint does not need a publication wait")
            ),
            Ok(47)
        );
        assert_eq!(
            super::resolve_endpoint_at(
                deadline,
                || panic!("policy refused before waiting"),
                || -i64::from(libc::EACCES),
                |_| panic!("policy refusal is not an absent service")
            ),
            Err(libc::EACCES)
        );
    }

    #[test]
    fn ordinary_batch_never_starts_a_peer_transaction() {
        let queue = Arc::new(SharedInputQueueState::new());
        let decoded = decode(&[record(0, 7, 0, &[]), record(1, 7, 1, &[0, 30, 1])]);
        let mut batch = RetainedBatch::new(&decoded[1..]);
        assert_eq!(
            batch.apply_at(
                &queue,
                || panic!("ordinary input read the authority clock"),
                |_, _, _| panic!("ordinary input called netd"),
            ),
            Ok((true, false))
        );
        assert_eq!(batch.deadline, None);
        assert_eq!(lock_input_queue(&queue).len(), 1);
    }

    fn pointer_motion(dx: i32, dy: i32) -> input_evdev::InputEvent {
        input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_POINTER_MOTION,
            action: input_evdev::INPUT_ACTION_NONE,
            code: 0,
            value0: dx,
            value1: dy,
            modifiers: 0,
            text: 0,
        }
    }

    fn record(kind: u8, epoch: u32, sequence: u32, payload: &[u8]) -> InputDvmRecordWire {
        let mut record = InputDvmRecordWire {
            transport_generation: 7,
            len: INPUTD_DVM_RECORD_BYTES as u16,
            ..InputDvmRecordWire::default()
        };
        record.bytes[..4].copy_from_slice(b"RDI1");
        record.bytes[4] = 3;
        record.bytes[5] = kind;
        record.bytes[8..12].copy_from_slice(&epoch.to_be_bytes());
        record.bytes[12..16].copy_from_slice(&sequence.to_be_bytes());
        record.bytes[16..16 + payload.len()].copy_from_slice(payload);
        let mut crc = !0_u32;
        for byte in &record.bytes[..28] {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ ((crc & 1).wrapping_neg() & 0xedb8_8320);
            }
        }
        record.bytes[28..32].copy_from_slice(&(!crc).to_be_bytes());
        record
    }

    fn decode(records: &[InputDvmRecordWire]) -> Vec<DvmOutcome> {
        let mut decoder = DvmDecoder::default();
        records
            .iter()
            .map(|record| decoder.consume(record))
            .collect()
    }

    fn assert_released_presses(queue: &crate::SharedInputQueue) {
        let mut queue = lock_input_queue(queue);
        let events = queue.events.drain(..).collect::<Vec<_>>();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(events[1].kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(events[2].kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(events[3].kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(events[0].action, input_evdev::INPUT_ACTION_PRESSED);
        assert_eq!(events[1].action, input_evdev::INPUT_ACTION_PRESSED);
        assert_eq!(events[2].action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(events[3].action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(events[1].code, events[2].code);
        assert_eq!(events[0].code, events[3].code);
        assert_eq!(queue.dvm_pointer_buttons, 0);
        // A second reset must not find any held keyboard or pointer state.
        queue.reset_dvm_input();
        assert!(queue.is_empty());
    }

    #[test]
    fn same_batch_session_end_releases_pressed_key_and_button_in_record_order() {
        let queue = Arc::new(SharedInputQueueState::new());
        let outcomes = decode(&[
            record(0, 7, 0, &[]),
            record(2, 7, 1, &[0, 0, 0, 0, 0, 0, 0, 0, 1]),
            record(1, 7, 2, &[0, 30, 1]),
            record(3, 7, 3, &[]),
        ]);
        let mut batch = RetainedBatch::new(&outcomes);
        let mut calls = Vec::new();
        assert_eq!(
            batch.apply(&queue, |epoch, action, _| {
                assert!(queue.queue_is_unlocked());
                calls.push((epoch, action));
                assert_eq!(
                    lock_input_queue(&queue).len(),
                    if calls.len() == 1 { 0 } else { 4 }
                );
                Ok(())
            }),
            Ok((true, true))
        );
        assert_eq!(
            calls,
            [(7, NETD_DVM_SESSION_GRANT), (7, NETD_DVM_SESSION_REVOKE)]
        );
        assert!(batch.unseen.is_empty());
        assert_eq!(batch.waiting, None);
        assert_released_presses(&queue);
    }

    #[test]
    fn refused_notifications_retry_only_the_unaccepted_ordered_suffix() {
        let queue = Arc::new(SharedInputQueueState::new());
        let outcomes = decode(&[
            record(0, 7, 0, &[]),
            record(2, 7, 1, &[0, 0, 0, 0, 0, 0, 0, 0, 1]),
            record(1, 7, 2, &[0, 30, 1]),
            record(0, 8, 0, &[]),
            record(2, 8, 1, &[0, 0, 0, 0, 0, 0, 0, 0, 1]),
            record(1, 8, 2, &[0, 31, 1]),
            record(3, 8, 3, &[]),
        ]);
        let mut batch = RetainedBatch::new(&outcomes);
        let mut accepted = Vec::new();
        for attempt in 0..2 {
            let mut calls = Vec::new();
            assert_eq!(
                batch.apply_at(
                    &queue,
                    || 100 + attempt,
                    |epoch, action, received| {
                        assert!(queue.queue_is_unlocked());
                        assert_eq!(received, AbsoluteDeadline::after(100, TIMEOUT_NS));
                        calls.push((epoch, action));
                        if (epoch, action) == (8, NETD_DVM_SESSION_GRANT) {
                            return Err(libc::EAGAIN);
                        }
                        accepted.push((epoch, action));
                        Ok(())
                    }
                ),
                Err(libc::EAGAIN)
            );
            if attempt == 0 {
                assert_eq!(
                    calls,
                    [
                        (7, NETD_DVM_SESSION_GRANT),
                        (7, NETD_DVM_SESSION_REVOKE),
                        (8, NETD_DVM_SESSION_GRANT)
                    ]
                );
                assert_released_presses(&queue);
            } else {
                assert_eq!(calls, [(8, NETD_DVM_SESSION_GRANT)]);
                assert!(lock_input_queue(&queue).is_empty());
            }
            assert_eq!(
                batch.waiting,
                Some(DvmSessionBarrier {
                    revoke: None,
                    grant: Some(8)
                })
            );
            assert_eq!(batch.unseen, &outcomes[4..]);
        }

        assert_eq!(
            batch.apply_at(
                &queue,
                || 302,
                |epoch, action, _| {
                    assert!(queue.queue_is_unlocked());
                    if action == NETD_DVM_SESSION_REVOKE {
                        assert_eq!(epoch, 8);
                        return Err(libc::ENOSYS);
                    }
                    accepted.push((epoch, action));
                    Ok(())
                }
            ),
            Err(libc::ENOSYS)
        );
        assert_released_presses(&queue);
        assert_eq!(
            batch.waiting,
            Some(DvmSessionBarrier {
                revoke: Some(8),
                grant: None
            })
        );
        assert!(batch.unseen.is_empty());
        assert_eq!(
            batch.apply_at(
                &queue,
                || 303,
                |epoch, action, _| {
                    accepted.push((epoch, action));
                    Ok(())
                }
            ),
            Ok((true, true))
        );
        assert_eq!(
            accepted,
            [
                (7, NETD_DVM_SESSION_GRANT),
                (7, NETD_DVM_SESSION_REVOKE),
                (8, NETD_DVM_SESSION_GRANT),
                (8, NETD_DVM_SESSION_REVOKE)
            ]
        );
        assert_eq!(
            batch.apply_at(&queue, || 305, |_, _, _| panic!("replayed ACK")),
            Ok((false, false))
        );
        assert!(lock_input_queue(&queue).is_empty());
    }

    #[test]
    fn expired_session_sync_resets_held_input_without_notifying_or_replaying() {
        let queue = Arc::new(SharedInputQueueState::new());
        {
            let mut queue = lock_input_queue_for_ingestion(&queue);
            queue.push_dvm_pointer_packet(InputPointerPacketWire {
                buttons: 1,
                ..InputPointerPacketWire::default()
            });
            queue.push_dvm_linux_key(30, input_evdev::INPUT_ACTION_PRESSED);
        }
        let outcomes = [DvmOutcome::Barrier(DvmSessionBarrier {
            revoke: Some(7),
            grant: None,
        })];
        let mut batch = RetainedBatch::new(&outcomes);
        batch.deadline = Some(AbsoluteDeadline::at(100));
        for _ in 0..2 {
            assert_eq!(
                batch.apply_at(&queue, || 100, |_, _, _| panic!("expired notification")),
                Err(libc::ETIMEDOUT)
            );
        }
        assert_eq!(
            batch.waiting,
            Some(DvmSessionBarrier {
                revoke: Some(7),
                grant: None
            })
        );
        assert_released_presses(&queue);
    }

    #[test]
    fn session_authority_sync_never_holds_the_policy_queue_lock() {
        let queue = Arc::new(SharedInputQueueState::new());
        let outcomes = [DvmOutcome::Barrier(DvmSessionBarrier {
            revoke: None,
            grant: Some(7),
        })];
        let mut batch = RetainedBatch::new(&outcomes);
        let mut observed_unlocked = false;
        assert_eq!(
            batch.apply_at(
                &queue,
                || 100,
                |epoch, action, deadline| {
                    observed_unlocked = queue.queue_is_unlocked();
                    assert_eq!((epoch, action), (7, NETD_DVM_SESSION_GRANT));
                    assert_eq!(deadline, AbsoluteDeadline::after(100, TIMEOUT_NS));
                    Ok(())
                }
            ),
            Ok((false, false))
        );
        assert!(observed_unlocked);
    }

    #[test]
    fn stalled_netd_leaves_releases_readable_but_new_session_events_private() {
        use std::sync::mpsc;
        use std::time::Duration;

        let queue = Arc::new(SharedInputQueueState::new());
        let outcomes = decode(&[
            record(0, 7, 0, &[]),
            record(1, 7, 1, &[0, 30, 1]),
            record(0, 8, 0, &[]),
            record(1, 8, 1, &[0, 31, 1]),
        ]);
        let (parked, wait_parked) = mpsc::channel();
        let (resume, wait_resume) = mpsc::channel();
        let bound = Duration::from_secs(2);
        std::thread::scope(|scope| {
            let ingress_queue = Arc::clone(&queue);
            let ingress = scope.spawn(move || {
                RetainedBatch::new(&outcomes).apply(&ingress_queue, |epoch, action, _| {
                    if (epoch, action) == (7, NETD_DVM_SESSION_REVOKE) {
                        parked.send(()).unwrap();
                        wait_resume.recv_timeout(bound).unwrap();
                    }
                    Ok(())
                })
            });
            wait_parked.recv_timeout(bound).unwrap();
            assert!(queue.queue_is_unlocked(), "peer wait held the input queue");
            {
                let mut input = lock_input_queue(&queue);
                let press = input.pop_front().unwrap();
                let release = input.pop_front().unwrap();
                assert_eq!(press.code, release.code);
                assert_eq!(press.action, input_evdev::INPUT_ACTION_PRESSED);
                assert_eq!(release.action, input_evdev::INPUT_ACTION_RELEASED);
                assert!(input.is_empty(), "the unadmitted epoch reached the reader");
            }
            resume.send(()).unwrap();
            assert_eq!(ingress.join().unwrap(), Ok((true, false)));
            let mut input = lock_input_queue(&queue);
            assert_eq!(
                input.pop_front().unwrap().action,
                input_evdev::INPUT_ACTION_PRESSED
            );
            assert!(input.is_empty());
        });
    }

    #[test]
    fn failed_session_authority_sync_resets_without_killing_ring_progress() {
        let queue = Arc::new(SharedInputQueueState::new());
        lock_input_queue_for_ingestion(&queue).push(pointer_motion(4, 2));
        let outcomes = [DvmOutcome::Barrier(DvmSessionBarrier {
            revoke: Some(9),
            grant: None,
        })];
        let mut batch = RetainedBatch::new(&outcomes);

        assert_eq!(
            batch.apply(&queue, |_, _, _| Err(libc::ETIMEDOUT)),
            Err(libc::ETIMEDOUT)
        );
        assert_eq!(lock_input_queue(&queue).len(), 1);
        assert!(batch.unseen.is_empty());
        assert!(batch.waiting.is_some());
    }

    #[test]
    fn failed_session_grant_is_retryable_without_losing_following_input() {
        let queue = Arc::new(SharedInputQueueState::new());
        let outcomes = [
            DvmOutcome::Barrier(DvmSessionBarrier {
                revoke: None,
                grant: Some(7),
            }),
            DvmOutcome::Event(DvmEvent::PointerPacket(InputPointerPacketWire {
                dx: 4,
                dy: 2,
                ..InputPointerPacketWire::default()
            })),
        ];
        let mut batch = RetainedBatch::new(&outcomes);

        assert_eq!(
            batch.apply(&queue, |_, _, _| Err(libc::ENOSYS)),
            Err(libc::ENOSYS)
        );
        assert_eq!(
            batch.waiting,
            Some(DvmSessionBarrier {
                revoke: None,
                grant: Some(7)
            })
        );
        assert_eq!(batch.unseen, &outcomes[1..]);
        assert_eq!(lock_input_queue(&queue).len(), 0);

        assert_eq!(
            batch.apply(&queue, |epoch, action, _| {
                assert_eq!((epoch, action), (7, NETD_DVM_SESSION_GRANT));
                Ok(())
            }),
            Ok((false, true))
        );
        assert_eq!(batch.waiting, None);
        assert!(batch.unseen.is_empty());
        assert_eq!(lock_input_queue(&queue).len(), 1);
    }

    #[test]
    fn session_authority_retry_deadline_is_bounded() {
        assert_eq!(retry_backoff_for_attempt(1), RETRY_BACKOFF_NS);
        assert_eq!(retry_backoff_for_attempt(32), RETRY_BACKOFF_MAX_NS);
        assert_eq!(
            CALL_DEADLINE_MS,
            rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS
        );
        assert!(CALL_DEADLINE_MS > rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS);
        // One per-call cap and one retry backoff must both fit inside the
        // transaction budget, or the aggregate can only be met by luck.
        assert!(CALL_DEADLINE_MS * super::NANOS_PER_MILLI < TIMEOUT_NS);
        assert!(RETRY_BACKOFF_MAX_NS < TIMEOUT_NS);

        // The budget is shared, not restarted: 37 ms of budget caps a 100 ms
        // call, and the exact end instant is terminal rather than a zero
        // timeout, which the call ABI reads as "no timeout".
        let deadline = AbsoluteDeadline::after(1_000, 37 * super::NANOS_PER_MILLI);
        assert_eq!(deadline.child_timeout_ms(1_000, 100), Ok(37));
        assert_eq!(
            deadline.retry_backoff_ns(1_000, 50 * super::NANOS_PER_MILLI),
            Ok(37 * super::NANOS_PER_MILLI)
        );
        assert!(deadline
            .child_timeout_ms(1_000 + 37 * super::NANOS_PER_MILLI, 100)
            .is_err());
    }

    #[test]
    fn the_monotonic_base_is_readable_and_never_moves_backwards() {
        let first = monotonic_nanos();
        let second = monotonic_nanos();
        assert!(first != 0, "CLOCK_MONOTONIC must be readable");
        assert!(second >= first);
    }
}
