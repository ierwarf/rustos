use super::with_isolated_ipc_test;

#[test]
fn fast_call_uses_fixed_frame_and_exact_receiver_caller_identities() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        assert_eq!(
            super::super::reserve_fast_endpoint_call(endpoint, 70, 7, b"getuid", None),
            Err(super::super::IpcError::NoMemory)
        );
        super::super::add_endpoint_receiver_waiter(endpoint, 7).expect("add self waiter");
        assert_eq!(
            super::super::reserve_fast_endpoint_call(endpoint, 70, 7, b"getuid", None),
            Err(super::super::IpcError::NoMemory)
        );
        assert_eq!(super::super::remove_endpoint_waiters_for_task(7), 1);
        super::super::add_endpoint_receiver_waiter(endpoint, 11).expect("add exact waiter");
        let (reply, receiver) =
            super::super::reserve_fast_endpoint_call(endpoint, 70, 7, b"getuid", None)
                .expect("reserve fixed call frame");
        assert_eq!(receiver, 11);
        assert_eq!(
            super::super::take_fast_endpoint_request(endpoint, 12),
            Err(super::super::IpcError::PermissionDenied)
        );
        let received = super::super::take_fast_endpoint_request(endpoint, 11)
            .expect("take fast request")
            .expect("published fast request");
        assert_eq!(received.reply, reply);
        assert_eq!(received.caller_process_id, 70);
        assert_eq!(received.caller_task_id, 7);
        assert_eq!(&received.request[..received.request_len], b"getuid");
        assert_eq!(
            super::super::complete_fast_endpoint_reply_for_task(reply, 12, b"1000"),
            Err(super::super::IpcError::PermissionDenied)
        );
        let completion = super::super::complete_fast_endpoint_reply_for_task(reply, 11, b"1000")
            .expect("complete fixed reply");
        assert_eq!(completion.completion.caller_task_id, 7);
        assert_eq!(completion.terminal_error, None);
        let response =
            super::super::take_fast_endpoint_response(reply, 7).expect("take fixed response");
        let super::super::FastEndpointResponseTake::Response {
            response_len,
            response,
        } = response
        else {
            panic!("completed fixed response remained pending");
        };
        assert_eq!(&response[..response_len], b"1000");
        assert_eq!(
            super::super::take_fast_endpoint_response(reply, 7),
            Err(super::super::IpcError::InvalidHandle)
        );
    });
}

#[test]
fn fast_calls_reuse_caller_reply_slot_without_reusing_authority() {
    with_isolated_ipc_test(|| {
        use super::super::*;
        let endpoint = create_endpoint().unwrap();
        let mut previous = None;
        for _ in 0..32 {
            add_endpoint_receiver_waiter(endpoint, 11).unwrap();
            let (reply, receiver) =
                reserve_fast_endpoint_call(endpoint, 70, 7, b"request", None).unwrap();
            assert_eq!(receiver, 11);
            if let Some(stale) = previous {
                assert_ne!(reply, stale);
                assert_eq!(
                    slab::slot_index::<MAX_REPLY_OBJECTS>(reply.raw()),
                    slab::slot_index::<MAX_REPLY_OBJECTS>(stale.raw()),
                );
                assert_eq!(
                    take_fast_endpoint_response(stale, 7),
                    Err(IpcError::InvalidHandle)
                );
            }
            take_fast_endpoint_request(endpoint, 11).unwrap().unwrap();
            complete_fast_endpoint_reply_for_task(reply, 11, b"response").unwrap();
            assert!(matches!(
                take_fast_endpoint_response(reply, 7),
                Ok(FastEndpointResponseTake::Response {
                    response_len: 8,
                    ..
                })
            ));
            previous = Some(reply);
        }
    });
}

#[test]
fn alternating_queued_and_fast_replies_preserve_exact_caller_custody() {
    with_isolated_ipc_test(|| {
        use super::super::*;

        let endpoint = create_endpoint().expect("create endpoint");
        for seq in 0..64_u8 {
            if seq % 2 == 0 {
                // The server has returned from reply but not re-entered recv:
                // the next call must stay queued, not borrow a stale waiter.
                let (reply, receiver) =
                    enqueue_endpoint_call(endpoint, 7, &[seq]).expect("queue slow call");
                assert!(receiver.is_none());
                let EndpointReceive::Queued((taken, request, handles, caller)) =
                    receive_or_wait(endpoint, 11, 256, 0, true).expect("take queued call")
                else {
                    panic!("queued call lost its receiver");
                };
                assert_eq!((taken, caller), (reply, 7));
                assert_eq!(request, [seq]);
                assert!(handles.is_empty());
                assert_eq!(complete_endpoint_reply(reply, &[seq]).expect("reply"), 7);
                assert_eq!(
                    take_endpoint_response(reply).expect("take reply"),
                    Some(alloc::vec![seq])
                );
            } else {
                assert!(matches!(
                    receive_or_wait(endpoint, 11, 256, 0, true),
                    Ok(EndpointReceive::Waiting)
                ));
                let (reply, receiver) = reserve_fast_endpoint_call(endpoint, 70, 7, &[seq], None)
                    .expect("reserve exact waiter");
                assert_eq!(receiver, 11);
                let EndpointReceive::Fast(taken) =
                    receive_or_wait(endpoint, 11, 256, 0, true).expect("take fast call")
                else {
                    panic!("fast call lost its receiver");
                };
                assert_eq!((taken.reply, taken.caller_task_id), (reply, 7));
                assert_eq!(&taken.request[..taken.request_len], &[seq]);
                complete_fast_endpoint_reply_for_task(reply, 11, &[seq]).expect("fast reply");
                assert!(matches!(
                    take_fast_endpoint_response(reply, 7),
                    Ok(FastEndpointResponseTake::Response {
                        response_len: 1,
                        ..
                    })
                ));
            }
            assert_eq!(remove_endpoint_waiter_for_task(endpoint, 11), 0);
        }
    });
}

#[test]
fn fast_call_rejects_oversize_and_ordinary_queue_without_partial_publication() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        assert_eq!(super::super::IPC_FAST_INLINE_BYTES, 256);
        super::super::add_endpoint_receiver_waiter_with_capacity(endpoint, 21, 3)
            .expect("add capacity-bounded waiter");
        assert_eq!(
            super::super::reserve_fast_endpoint_call(endpoint, 80, 8, b"four", None),
            Err(super::super::IpcError::NoMemory)
        );
        // Past the fast limit (not merely past the inline image) is the only shape
        // a rendezvous frame refuses.
        let oversized = std::vec![0_u8; super::super::IPC_FAST_MAX_BYTES + 1];
        assert_eq!(
            super::super::reserve_fast_endpoint_call(endpoint, 80, 8, &oversized, None),
            Err(super::super::IpcError::InvalidArgument)
        );
        let (_slow_reply, receiver) =
            super::super::enqueue_endpoint_call(endpoint, 8, b"slow").expect("slow enqueue");
        assert_eq!(receiver.as_ref().map(|claim| claim.task_id()), Some(21));
        assert_eq!(
            super::super::reserve_fast_endpoint_call(endpoint, 90, 9, b"fast", None),
            Err(super::super::IpcError::NoMemory)
        );
        let received = super::super::recv_endpoint(endpoint)
            .expect("slow receive")
            .expect("slow request retained");
        assert_eq!(received.1, b"slow");
    });
}

#[test]
fn fast_call_response_capacity_failure_is_terminal_and_wakes_the_caller() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter_with_capacity(endpoint, 51, 16)
            .expect("add waiter");
        let (reply, receiver) = super::super::reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 500, 50, b"request", 2, None,
        )
        .expect("reserve bounded response frame");
        assert_eq!(receiver, 51);
        super::super::take_fast_endpoint_request(endpoint, receiver)
            .expect("take request")
            .expect("request published");
        let published =
            super::super::complete_fast_endpoint_reply_for_task(reply, receiver, b"four")
                .expect("publish terminal capacity failure");
        assert_eq!(published.completion.caller_task_id, 50);
        assert_eq!(
            published.terminal_error,
            Some(super::super::IpcError::BufferTooSmall)
        );
        assert_eq!(
            super::super::take_fast_endpoint_response(reply, 50),
            Ok(super::super::FastEndpointResponseTake::Error(
                super::super::IpcError::BufferTooSmall
            ))
        );
    });
}

#[test]
fn fast_call_rollback_restores_exact_front_waiter_and_custody() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 42).expect("add deeper waiter");
        super::super::add_endpoint_receiver_waiter_with_capacity(endpoint, 41, 7)
            .expect("add front waiter");
        let custody = super::test_scheduling_custody(40);
        let (reply, receiver) =
            super::super::reserve_fast_endpoint_call(endpoint, 400, 40, b"seven12", Some(custody))
                .expect("reserve rollback frame");
        assert_eq!(receiver, 41);
        assert_eq!(
            super::super::rollback_fast_endpoint_call(endpoint, reply, 40, 42),
            Err(super::super::IpcError::PermissionDenied)
        );
        let rollback = super::super::rollback_fast_endpoint_call(endpoint, reply, 40, 41)
            .expect("rollback exact frame");
        assert_eq!(rollback.receiver_task_id, 41);
        assert_eq!(rollback.scheduling_context, Some(custody));
        assert_eq!(
            super::super::rollback_fast_endpoint_call(endpoint, reply, 40, 41),
            Err(super::super::IpcError::InvalidHandle)
        );

        assert_eq!(
            super::super::reserve_fast_endpoint_call(endpoint, 430, 43, b"eight123", None),
            Err(super::super::IpcError::NoMemory)
        );
        let (next_reply, next_receiver) =
            super::super::reserve_fast_endpoint_call(endpoint, 430, 43, b"seven12", None)
                .expect("retry uses restored front waiter");
        assert_eq!(next_receiver, 41);
        super::super::cancel_endpoint_call(next_reply, 43).expect("cancel retry");
    });
}

#[test]
fn fast_call_rollback_restores_exact_front_waiter_and_custody_after_withdrawal() {
    // The receiver left while its request was reserved: rollback must put it
    // back at the front with the capacity it advertised, not a default one.
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter_with_capacity(endpoint, 41, 7)
            .expect("add waiter");
        let (reply, receiver) =
            super::super::reserve_fast_endpoint_call(endpoint, 400, 40, b"seven12", None)
                .expect("reserve rollback frame");
        assert_eq!(receiver, 41);
        super::super::remove_endpoint_waiter_for_task(endpoint, 41);
        super::super::rollback_fast_endpoint_call(endpoint, reply, 40, 41)
            .expect("rollback after withdrawal");
        assert_eq!(
            super::super::reserve_fast_endpoint_call(endpoint, 430, 43, b"eight123", None),
            Err(super::super::IpcError::NoMemory),
            "the restored waiter keeps its advertised capacity"
        );
        let (next_reply, next_receiver) =
            super::super::reserve_fast_endpoint_call(endpoint, 430, 43, b"seven12", None)
                .expect("retry uses the restored waiter");
        assert_eq!(next_receiver, 41);
        super::super::cancel_endpoint_call(next_reply, 43).expect("cancel retry");
    });
}

#[test]
fn fast_call_cancel_and_endpoint_failure_have_one_terminal_owner() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint_for_task(Some(90)).expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 90).expect("add waiter");
        let (cancelled_reply, _) =
            super::super::reserve_fast_endpoint_call(endpoint, 310, 31, b"cancel", None)
                .expect("reserve cancellable frame");
        let cancelled = super::super::cancel_endpoint_call_with_transfers(cancelled_reply, 31)
            .expect("cancel exact fast frame");
        assert_eq!(
            cancelled.disposition,
            super::super::CancelledCallDisposition::Queued
        );
        assert_eq!(
            super::super::take_fast_endpoint_response(cancelled_reply, 31),
            Err(super::super::IpcError::InvalidHandle)
        );

        super::super::add_endpoint_receiver_waiter(endpoint, 90).expect("re-add waiter");
        let (failed_reply, _) =
            super::super::reserve_fast_endpoint_call(endpoint, 320, 32, b"fail", None)
                .expect("reserve fail frame");
        let wake =
            super::super::fail_endpoints_owned_by_task(90, super::super::IpcError::PeerClosed);
        assert_eq!(wake.callers(), &[32]);
        assert_eq!(
            super::super::take_fast_endpoint_response(failed_reply, 32),
            Ok(super::super::FastEndpointResponseTake::Error(
                super::super::IpcError::PeerClosed
            ))
        );
        assert_eq!(
            super::super::complete_fast_endpoint_reply_for_task(failed_reply, 90, b"late"),
            Err(super::super::IpcError::InvalidHandle)
        );
    });
}

/// Acquisitions of the endpoint slab lock during `body`.
///
/// A performance invariant needs a number: both forms below produce the same
/// waiter list, so nothing but a count distinguishes touching one object from
/// walking every slot of the slab.
fn endpoint_lock_acquisitions_during<R>(body: impl FnOnce() -> R) -> (R, u64) {
    let class = nucleus_core::util::lockdep::LockClass::IpcEndpoint as usize;
    let _ = nucleus_core::util::lockdep::work_budget::take_class_census();
    let value = body();
    let census = nucleus_core::util::lockdep::work_budget::take_class_census();
    (value, census[class])
}

/// The exact withdrawal enters the slab once; the whole-slab form walks every
/// occupied slot via the occupancy bitset while skipping empty slots.
#[test]
fn an_exact_waiter_withdrawal_enters_the_slab_once() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        let _idle_endpoints: [_; 9] =
            core::array::from_fn(|_| super::super::create_endpoint().expect("idle endpoint"));
        super::super::add_endpoint_receiver_waiter(endpoint, 31).expect("park");
        let (removed, exact) = endpoint_lock_acquisitions_during(|| {
            super::super::remove_endpoint_waiter_for_task(endpoint, 31)
        });
        assert_eq!(removed, 1);
        assert_eq!(exact, 1, "an exact withdrawal must enter the slab once");

        super::super::add_endpoint_receiver_waiter(endpoint, 31).expect("park again");
        let (removed, walked) = endpoint_lock_acquisitions_during(|| {
            super::super::remove_endpoint_waiters_for_task(31)
        });
        assert_eq!(removed, 1);
        assert!(
            walked > exact * 8 && walked < super::super::MAX_ENDPOINT_OBJECTS as u64,
            "the whole-slab form should visit only occupied slots (10), got {walked}"
        );
    });
}

/// A receive that abandons its own wait knows which endpoint it was parked on.
/// The whole-slab form acquires the slab lock once per slot -- 512 of them --
/// and exists for a retiring task that does not know; taking it on the receive
/// path made it the most-acquired endpoint site in the system for a removal
/// that touches one object.
#[test]
fn withdrawing_one_waiter_touches_only_its_own_endpoint() {
    with_isolated_ipc_test(|| {
        let parked = super::super::create_endpoint().expect("create endpoint");
        let other = super::super::create_endpoint().expect("create second endpoint");
        super::super::add_endpoint_receiver_waiter(parked, 21).expect("park on the first");
        super::super::add_endpoint_receiver_waiter(other, 21).expect("park on the second");

        assert_eq!(super::super::remove_endpoint_waiter_for_task(parked, 21), 1);
        // The exact form must not reach the endpoint it was not given.
        assert_eq!(super::super::remove_endpoint_waiter_for_task(parked, 21), 0);
        assert_eq!(super::super::remove_endpoint_waiters_for_task(21), 1);

        // An unknown endpoint is a no-op, not a panic and not a slab walk.
        assert_eq!(
            super::super::remove_endpoint_waiter_for_task(
                super::super::KernelEndpointHandle::from_raw(0xdead_beef),
                21
            ),
            0
        );
    });
}

#[test]
fn rollback_after_the_receiver_took_the_request_reports_receiver_ownership() {
    // A refused handoff races a receiver that re-polled between its receive
    // arm and block commit. Once it took the frame, rollback must fail and
    // the caller must wait for the response: neither report the executing
    // request as failed nor resend it through the slow path.
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 31).expect("park receiver");
        let (reply, receiver) =
            super::super::reserve_fast_endpoint_call(endpoint, 70, 7, b"op", None)
                .expect("reserve fast frame");
        assert!(!super::super::fast_endpoint_request_owned_by_receiver(reply, 7));
        super::super::take_fast_endpoint_request(endpoint, receiver)
            .expect("take")
            .expect("published request");
        assert!(super::super::fast_endpoint_request_owned_by_receiver(reply, 7));
        assert!(!super::super::fast_endpoint_request_owned_by_receiver(reply, 8));
        assert!(super::super::rollback_fast_endpoint_call(endpoint, reply, 7, receiver).is_err());
        // The response still reaches the waiting caller.
        super::super::complete_fast_endpoint_reply_for_task(reply, receiver, b"done")
            .expect("receiver completes the executed request");
        assert!(super::super::fast_endpoint_request_owned_by_receiver(reply, 7));
    });
}

#[test]
fn received_fast_request_retains_custody_until_its_response() {
    // A refused call handoff races a receiver that took the fast frame on its
    // own. The caller must keep waiting for that in-flight request instead of
    // cancelling it as lost custody (a service launch died this way).
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 31).expect("park receiver");
        let custody = super::test_scheduling_custody(7);
        let (reply, receiver) =
            super::super::reserve_fast_endpoint_call(endpoint, 70, 7, b"op", Some(custody))
                .expect("reserve fast frame");
        // Published but not yet taken: not a received request.
        assert!(!super::super::received_request_retains_custody(reply, 7));
        super::super::take_fast_endpoint_request(endpoint, receiver)
            .expect("take")
            .expect("published request");
        assert!(super::super::received_request_retains_custody(reply, 7));
        assert!(!super::super::received_request_retains_custody(reply, 8));
        super::super::complete_fast_endpoint_reply_for_task(reply, receiver, b"done")
            .expect("receiver completes the executed request");
        // Answered: no longer a pending received request, but still the
        // caller's to collect, which the receiver-ownership proof keeps.
        assert!(!super::super::received_request_retains_custody(reply, 7));
        assert!(super::super::fast_endpoint_request_owned_by_receiver(reply, 7));
    });
}

#[test]
fn queued_request_keeps_custody_from_publication_until_its_reply() {
    // A refused directed handoff leaves the request queued with admitted
    // custody, served by the next receive; it must not read as lost custody.
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint_for_process(10).expect("create endpoint");
        let (uncustodied, _) = super::super::enqueue_endpoint_call(endpoint, 40, b"ordinary")
            .expect("enqueue ordinary call without custody");
        assert!(!super::super::published_request_retains_custody(uncustodied, 40));
        let custody = super::test_scheduling_custody(41);
        let (reply, _) = super::super::enqueue_endpoint_call_with_handles_priority_and_custody(
            endpoint,
            41,
            b"request",
            &[],
            super::super::EndpointCallPriority::Ordinary,
            custody,
        )
        .expect("enqueue call with custody");
        assert!(super::super::published_request_retains_custody(reply, 41));
        assert!(!super::super::published_request_retains_custody(reply, 42));
        assert!(!super::super::received_request_retains_custody(reply, 41));
        // `recv_endpoint` copies rather than takes the request bytes, so the
        // taken-bytes proof cannot see this receive; the live-request proof
        // still holds across it.
        let _ = super::super::recv_endpoint(endpoint).expect("receive request");
        assert!(super::super::published_request_retains_custody(reply, 41));
        super::super::complete_endpoint_reply_for_process_with_custody(reply, 10, b"response")
            .expect("complete reply with custody");
        assert!(!super::super::published_request_retains_custody(reply, 41));
        assert!(super::super::endpoint_reply_custody_returned(reply, 41));
    });
}

#[test]
fn a_message_larger_than_the_inline_image_rides_the_same_frame_in_both_directions() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        let inline = super::super::IPC_FAST_INLINE_BYTES;
        for len in [inline + 1, 1000, super::super::IPC_FAST_MAX_BYTES] {
            super::super::add_endpoint_receiver_waiter_with_capacity(endpoint, 61, len)
                .expect("add waiter");
            let request: std::vec::Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let (reply, receiver) = super::super::reserve_fast_endpoint_call_with_response_capacity(
                endpoint, 600, 60, &request, len, None,
            )
            .expect("a large request still reserves a rendezvous frame");
            assert_eq!(receiver, 61);
            let taken = super::super::take_fast_endpoint_request_inline::<256>(endpoint, 61, len)
                .expect("take")
                .expect("published");
            assert_eq!(taken.request_len, len);
            assert_eq!(taken.bytes(), request.as_slice());
            let response: std::vec::Vec<u8> = request.iter().map(|b| b ^ 0x5a).collect();
            let published = super::super::complete_fast_endpoint_reply_for_task(reply, 61, &response)
                .expect("a large response fits the caller's declared capacity");
            assert_eq!(published.terminal_error, None);
            match super::super::take_fast_endpoint_response_inline::<256>(reply, 60) {
                Ok(super::super::FastEndpointResponseTake::Spilled(bytes)) => assert_eq!(bytes.as_slice(), response),
                other => panic!("large response did not spill: {other:?}"),
            }
        }
    });
}

#[test]
fn a_register_sized_receiver_cannot_take_a_spilled_request_and_a_short_capacity_is_terminal() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        let len = super::super::IPC_FAST_INLINE_BYTES + 8;
        super::super::add_endpoint_receiver_waiter_with_capacity(endpoint, 71, len)
            .expect("add waiter");
        let request = std::vec![7_u8; len];
        let (reply, _) = super::super::reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 700, 70, &request, 300, None,
        )
        .expect("reserve");
        assert_eq!(
            super::super::take_fast_endpoint_request_inline::<16>(endpoint, 71, len).unwrap_err(),
            super::super::IpcError::BufferTooSmall
        );
        super::super::take_fast_endpoint_request_inline::<256>(endpoint, 71, len)
            .expect("take")
            .expect("published");
        // 301 > the caller's declared 300: terminal, exactly as for an inline frame.
        let published = super::super::complete_fast_endpoint_reply_for_task(
            reply, 71, &std::vec![1_u8; 301],
        )
        .expect("publish");
        assert_eq!(published.terminal_error, Some(super::super::IpcError::BufferTooSmall));
    });
}

#[test]
fn an_inline_sized_reply_longer_than_the_callers_capacity_is_terminal() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 81).expect("add waiter");
        let (reply, _) = super::super::reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 800, 80, &[3; 17], 4, None,
        )
        .expect("reserve");
        assert!(!super::super::virtual_rendezvous::is_virtual_reply_token(reply.raw()));
        super::super::take_fast_endpoint_request(endpoint, 81)
            .expect("take")
            .expect("published");
        // The reply fits the inline frame, so only the commit transition can
        // enforce the caller's declared 4-byte capacity.
        let published = super::super::complete_fast_endpoint_reply_for_task(
            reply, 81, &[1_u8; 5],
        )
        .expect("publish");
        assert_eq!(published.terminal_error, Some(super::super::IpcError::BufferTooSmall));
    });
}


#[test]
fn fast_rollback_releases_the_claim_on_the_same_waiter_entry() {
    use super::super::*;
    super::with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter_with_capacity(endpoint, 100, 37).unwrap();
        add_endpoint_receiver_waiter_with_capacity(endpoint, 101, 37).unwrap();
        let (reply, receiver) = reserve_fast_endpoint_call(endpoint, 1, 1, b"call", None).unwrap();
        assert_eq!(receiver, 101, "LIFO picks the most recently parked receiver");
        ENDPOINTS.with(endpoint.raw(), |object| {
            assert_eq!(object.waiting_receivers.len(), 2, "the claim keeps the entry");
            assert_eq!(object.waiting_receivers[0].reservation, reply.raw());
        }).unwrap();
        rollback_fast_endpoint_call(endpoint, reply, 1, receiver).unwrap();
        ENDPOINTS.with(endpoint.raw(), |object| {
            assert_eq!(object.waiting_receivers.len(), 2);
            assert_eq!(object.waiting_receivers[0].task_id, receiver);
            assert_eq!(object.waiting_receivers[0].request_capacity, 37);
            assert_eq!(object.waiting_receivers[0].reservation, 0);
        }).unwrap();
    });
}

#[test]
fn the_receiver_that_takes_a_fast_request_withdraws_its_claimed_entry() {
    use super::super::*;
    super::with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter_with_capacity(endpoint, 100, 37).unwrap();
        let (_reply, receiver) = reserve_fast_endpoint_call(endpoint, 1, 1, b"call", None).unwrap();
        assert_eq!(receiver, 100);
        assert!(take_fast_endpoint_request(endpoint, receiver).unwrap().is_some());
        ENDPOINTS.with(endpoint.raw(), |object| {
            assert!(object.waiting_receivers.is_empty());
        }).unwrap();
    });
}

#[test]
fn owner_exit_fails_fast_call_after_receiver_takes_request() {
    use super::super::*;
    super::with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_task(Some(90)).unwrap();
        add_endpoint_receiver_waiter(endpoint, 90).unwrap();
        let (reply, _) = reserve_fast_endpoint_call(endpoint, 1, 1, b"call", None).unwrap();
        assert!(take_fast_endpoint_request(endpoint, 90).unwrap().is_some());
        let wake = fail_endpoints_owned_by_task(90, IpcError::PeerClosed);
        assert_eq!(wake.callers(), &[1]);
        assert!(matches!(take_fast_endpoint_response(reply, 1),
            Ok(FastEndpointResponseTake::Error(IpcError::PeerClosed))));
        assert!(complete_fast_endpoint_reply_for_task(reply, 90, b"late").is_err());
    });
}

#[test]
fn spilled_reply_requires_live_exact_receiver_and_returns_custody_once() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let custody = super::test_scheduling_custody(7);
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"request", IPC_FAST_INLINE_BYTES + 1, Some(custody),
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let response = std::vec![42; IPC_FAST_INLINE_BYTES + 1];
        assert_eq!(complete_fast_endpoint_reply_for_task(reply, 32, &response),
                   Err(IpcError::PermissionDenied));
        let completion = complete_fast_endpoint_reply_for_task(reply, 31, &response).unwrap();
        assert_eq!(completion.completion.scheduling_context, Some(custody));
        assert_eq!(complete_fast_endpoint_reply_for_task(reply, 31, &response),
                   Err(IpcError::InvalidArgument));
        assert_eq!(take_fast_endpoint_response(reply, 7),
                   Ok(FastEndpointResponseTake::Spilled(EndpointPayload::from_vec(response.clone()))));
        assert_eq!(complete_fast_endpoint_reply_for_task(reply, 31, &response),
                   Err(IpcError::InvalidHandle));
    });
}

#[test]
fn fast_reservation_rejects_foreign_scheduling_custody_without_popping_waiter() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let foreign = super::test_scheduling_custody(8);
        assert_eq!(reserve_fast_endpoint_call(endpoint, 70, 7, b"call", Some(foreign)),
                   Err(IpcError::InvalidArgument));
        let (reply, receiver) = reserve_fast_endpoint_call(endpoint, 70, 7, b"call", None).unwrap();
        assert_eq!(receiver, 31);
        cancel_endpoint_call_with_transfers(reply, 7).unwrap();
    });
}

#[test]
fn concurrent_spilled_replies_publish_and_return_custody_only_once() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let custody = super::test_scheduling_custody(7);
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"request", IPC_FAST_INLINE_BYTES + 1, Some(custody),
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let barrier = std::sync::Barrier::new(3);
        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                barrier.wait();
                complete_fast_endpoint_reply_for_task(reply, 31, &[1; IPC_FAST_INLINE_BYTES + 1])
            });
            let second = scope.spawn(|| {
                barrier.wait();
                complete_fast_endpoint_reply_for_task(reply, 31, &[2; IPC_FAST_INLINE_BYTES + 1])
            });
            barrier.wait();
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|r| matches!(r, Err(IpcError::InvalidArgument))).count(), 1);
        let completion = results.into_iter().find_map(Result::ok).unwrap();
        assert_eq!(completion.completion.scheduling_context, Some(custody));
        let FastEndpointResponseTake::Spilled(bytes) = take_fast_endpoint_response(reply, 7).unwrap() else {
            panic!("missing spilled response");
        };
        assert!(bytes.as_slice() == [1; IPC_FAST_INLINE_BYTES + 1] || bytes.as_slice() == [2; IPC_FAST_INLINE_BYTES + 1]);
    });
}

#[test]
fn moving_spill_is_taken_only_on_publication_and_returned_on_exact_rollback() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        let mut request = EndpointPayload::try_from_slice(&[0xa5; 32_768]).unwrap();
        let original = request.as_ptr();
        let reserve = |payload: &mut EndpointPayload| {
            reserve_fast_call(endpoint, 70, 7, &mut FastBytes::Moving(payload), IPC_FAST_MAX_BYTES, None)
        };
        assert_eq!(reserve(&mut request), Err(IpcError::NoMemory));
        assert_eq!(request.as_ptr(), original);
        add_endpoint_receiver_waiter_with_capacity(endpoint, 31, 32_767).unwrap();
        assert_eq!(reserve(&mut request), Err(IpcError::NoMemory));
        assert_eq!(request.as_ptr(), original);
        remove_endpoint_waiter_for_task(endpoint, 31);
        add_endpoint_receiver_waiter_with_capacity(endpoint, 31, 32_768).unwrap();
        let (first, _) = reserve(&mut request).unwrap();
        assert!(request.is_empty());
        assert_eq!(rollback_fast_endpoint_call(endpoint, first, 8, 31), Err(IpcError::PermissionDenied));
        request = rollback_fast_endpoint_call(endpoint, first, 7, 31).unwrap().request_spill.unwrap();
        assert_eq!(request.as_ptr(), original);
        let (second, _) = reserve(&mut request).unwrap();
        let received = take_fast_endpoint_request_within(endpoint, 31, IPC_FAST_MAX_BYTES).unwrap().unwrap();
        assert!(request.is_empty());
        assert_eq!(received.bytes().as_ptr(), original);
        assert_eq!(received.bytes(), &[0xa5; 32_768]);
        assert!(rollback_fast_endpoint_call(endpoint, second, 7, 31).is_err());
        let mut response = EndpointPayload::try_from_slice(&[0x59; 4097]).unwrap();
        let reply_ptr = response.as_ptr();
        complete_fast_endpoint_reply_moving(second, 31, &mut response).unwrap();
        let FastEndpointResponseTake::Spilled(bytes) = take_fast_endpoint_response(second, 7).unwrap() else {
            panic!("missing response spill");
        };
        assert_eq!(bytes.as_ptr(), reply_ptr);
        assert_eq!(bytes.as_slice(), &[0x59; 4097]);
    });
}

#[test]
fn moved_large_reply_becomes_the_spill_exactly_and_empties_the_callers_payload() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        let len = IPC_FAST_MAX_BYTES;
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"request", len, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let mut response = EndpointPayload::from_vec((0..len).map(|i| (i % 253) as u8).collect());
        let expected = response.clone();
        let ptr = response.as_ptr();
        let completion = complete_fast_endpoint_reply_moving(reply, 31, &mut response).unwrap();
        assert_eq!(completion.terminal_error, None);
        assert!(response.is_empty(), "accepted response must be moved, not copied");
        let FastEndpointResponseTake::Spilled(bytes) = take_fast_endpoint_response(reply, 7).unwrap() else {
            panic!("missing spilled response");
        };
        assert_eq!(bytes.len(), len);
        assert_eq!(bytes, expected);
        assert_eq!(bytes.as_ptr(), ptr, "the caller's allocation is the spill");
    });
}

#[test]
fn rejected_moved_reply_returns_the_callers_bytes_untouched() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"request", IPC_FAST_INLINE_BYTES + 1, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let mut response = EndpointPayload::try_from_slice(&[9_u8; IPC_FAST_INLINE_BYTES + 1]).unwrap();
        // Wrong receiver: rejected under the lock before moving the payload.
        assert_eq!(complete_fast_endpoint_reply_moving(reply, 32, &mut response).unwrap_err(),
                   IpcError::PermissionDenied);
        assert_eq!(response.as_slice(), &[9_u8; IPC_FAST_INLINE_BYTES + 1]);
        // The same reply still completes afterwards.
        complete_fast_endpoint_reply_moving(reply, 31, &mut response).unwrap();
        assert!(response.is_empty());
        // A consumed reply is rejected and the new bytes stay with the caller.
        let mut late = EndpointPayload::try_from_slice(&[5_u8; IPC_FAST_INLINE_BYTES + 1]).unwrap();
        assert!(complete_fast_endpoint_reply_moving(reply, 31, &mut late).is_err());
        assert_eq!(late.len(), IPC_FAST_INLINE_BYTES + 1);
    });
}

#[test]
fn moved_reply_longer_than_capacity_is_terminal_and_short_reply_keeps_exact_length() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"request", IPC_FAST_INLINE_BYTES + 4, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let mut too_big = EndpointPayload::try_from_slice(&[1_u8; IPC_FAST_INLINE_BYTES + 5]).unwrap();
        let completion = complete_fast_endpoint_reply_moving(reply, 31, &mut too_big).unwrap();
        assert_eq!(completion.terminal_error, Some(IpcError::BufferTooSmall));
        assert_eq!(too_big.as_slice(), &[1_u8; IPC_FAST_INLINE_BYTES + 5]);
        assert!(matches!(take_fast_endpoint_response(reply, 7),
            Ok(FastEndpointResponseTake::Error(IpcError::BufferTooSmall))));
        assert!(take_fast_endpoint_response(reply, 7).is_err());

        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"request", IPC_FAST_MAX_BYTES, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        // A reply much shorter than the caller's capacity reads back exactly.
        let mut short = std::vec![3_u8; IPC_FAST_INLINE_BYTES + 1];
        short.reserve_exact(4096);
        let mut short = EndpointPayload::from_vec(short);
        complete_fast_endpoint_reply_moving(reply, 31, &mut short).unwrap();
        let FastEndpointResponseTake::Spilled(bytes) = take_fast_endpoint_response(reply, 7).unwrap() else {
            panic!("missing spilled response");
        };
        assert_eq!(bytes.as_slice(), &[3_u8; IPC_FAST_INLINE_BYTES + 1]);
    });
}

#[test]
fn reply_diagnostic_reports_fast_frame_state_for_slab_and_virtual_replies() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        // Slab fast frame (> VIRTUAL_MAX_BYTES): covers the full lifecycle and
        // ensures response-present (bit 2) plus exact FastCallState bits (0/5/6/7)
        // are reported atomically alongside used (bit 1) and fast_frame (bit 4).
        let endpoint = create_endpoint().unwrap();
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let slab_req = [0x5a_u8; 32];
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, &slab_req, 64, None,
        ).unwrap();
        assert!(!virtual_rendezvous::is_virtual_reply_token(reply.raw()));
        assert_eq!(reply_diagnostic(reply), Some((endpoint.raw(), 0, 0x11)));

        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        assert_eq!(reply_diagnostic(reply), Some((endpoint.raw(), 0, 0x30)));

        complete_fast_endpoint_reply_for_task(reply, 31, b"ok").unwrap();
        assert_eq!(reply_diagnostic(reply), Some((endpoint.raw(), 0, 0x56)));
        assert!(matches!(
            take_fast_endpoint_response_inline::<64>(reply, 7).unwrap(),
            FastEndpointResponseTake::Response { response_len: 2, .. }
        ));
        assert_eq!(reply_diagnostic(reply), None);

        // Slab fast frame terminal ErrorReady (response oversized for caller capacity).
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, &slab_req, 2, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let completion = complete_fast_endpoint_reply_for_task(reply, 31, b"toolong").unwrap();
        assert_eq!(completion.terminal_error, Some(IpcError::BufferTooSmall));
        assert_eq!(reply_diagnostic(reply), Some((endpoint.raw(), 0, 0x96)));
        assert_eq!(
            take_fast_endpoint_response_inline::<64>(reply, 7).unwrap(),
            FastEndpointResponseTake::Error(IpcError::BufferTooSmall)
        );
        assert_eq!(reply_diagnostic(reply), None);

        // Virtual rendezvous slot (<= VIRTUAL_MAX_BYTES) uses the exact same bit layout.
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (vreply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"tiny", 16, None,
        ).unwrap();
        assert!(virtual_rendezvous::is_virtual_reply_token(vreply.raw()));
        assert_eq!(reply_diagnostic(vreply), Some((endpoint.raw(), 0, 0x11)));

        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        assert_eq!(reply_diagnostic(vreply), Some((endpoint.raw(), 0, 0x30)));

        complete_fast_endpoint_reply_for_task(vreply, 31, b"done").unwrap();
        assert_eq!(reply_diagnostic(vreply), Some((endpoint.raw(), 0, 0x56)));
        assert!(matches!(
            take_fast_endpoint_response_inline::<16>(vreply, 7).unwrap(),
            FastEndpointResponseTake::Response { response_len: 4, .. }
        ));
        assert_eq!(reply_diagnostic(vreply), None);
    });
}

#[test]
fn fast_frame_prepared_reply_handles_deliver_reject_and_reclaim_cleanly() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let handle = super::transferable_file_handle(41);
        let foreign = super::transferable_file_handle(42);
        let endpoint = create_endpoint_for_process(10).unwrap();
        let req = [0x5a_u8; 32];

        // 1. Happy path: bind on RequestTaken, reply, take with handle_capacity=1.
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, &req, 64, None,
        ).unwrap();
        assert!(!virtual_rendezvous::is_virtual_reply_token(reply.raw()));
        // Cannot bind before RequestTaken.
        let rejected = bind_prepared_reply_handles_for_process(reply, 10, alloc::vec![handle])
            .unwrap_err();
        assert_eq!(rejected.error, IpcError::InvalidArgument);
        let handle = rejected.handles[0];

        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let rejected = bind_prepared_reply_handles_for_process(reply, 11, alloc::vec![foreign])
            .unwrap_err();
        assert_eq!(rejected.error, IpcError::PermissionDenied);
        let foreign = rejected.handles[0];

        bind_prepared_reply_handles_for_process(reply, 10, alloc::vec![handle]).unwrap();
        let dup = bind_prepared_reply_handles_for_process(reply, 10, alloc::vec![foreign])
            .unwrap_err();
        assert_eq!(dup.error, IpcError::InvalidArgument);
        let foreign = dup.handles[0];

        complete_fast_endpoint_reply_for_task(reply, 31, b"ok").unwrap();
        // Byte-only take and insufficient handle_capacity keep the reply live.
        assert_eq!(
            take_fast_endpoint_response_inline::<256>(reply, 7),
            Err(IpcError::BufferTooSmall)
        );
        assert_eq!(
            take_fast_endpoint_response_with_handles(reply, 7, 0),
            Err(IpcError::BufferTooSmall)
        );
        let FastEndpointResponseWithHandlesTake::Response {
            response_len,
            response,
            spill,
            handles,
        } = take_fast_endpoint_response_with_handles(reply, 7, 1).unwrap()
        else {
            panic!("expected handle-bearing fast response");
        };
        assert_eq!((response_len, &response[..2], spill, handles), (2, &b"ok"[..], None, alloc::vec![handle]));

        // 2. Virtual rendezvous token refuses handle bind without losing custody.
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (vreply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, b"tiny", 16, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        let vreject = bind_prepared_reply_handles_for_process(vreply, 10, alloc::vec![foreign])
            .unwrap_err();
        assert_eq!(vreject.error, IpcError::InvalidHandle);
        let foreign = vreject.handles[0];
        let _ = cancel_endpoint_call_with_transfers(vreply, 7).unwrap();

        // 3. ErrorReady returns bound handles on handle-capable take; byte-only preserves for cancel.
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (ereply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, &req, 2, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        bind_prepared_reply_handles_for_process(ereply, 10, alloc::vec![foreign]).unwrap();
        complete_fast_endpoint_reply_for_task(ereply, 31, b"toolong").unwrap();
        assert_eq!(
            take_fast_endpoint_response_inline::<256>(ereply, 7),
            Err(IpcError::BufferTooSmall)
        );
        assert_eq!(
            take_fast_endpoint_response_with_handles(ereply, 7, 1).unwrap(),
            FastEndpointResponseWithHandlesTake::Error {
                error: IpcError::BufferTooSmall,
                handles: alloc::vec![foreign],
            }
        );

        // 4. Caller task exit cancellation returns bound handles to release_transfers.
        add_endpoint_receiver_waiter(endpoint, 31).unwrap();
        let (creply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint, 70, 7, &req, 64, None,
        ).unwrap();
        take_fast_endpoint_request(endpoint, 31).unwrap().unwrap();
        bind_prepared_reply_handles_for_process(creply, 10, alloc::vec![handle]).unwrap();
        let mut released = alloc::vec::Vec::new();
        let cancelled = cancel_endpoint_calls_for_task(
            7,
            |handles| released.extend_from_slice(handles),
            |_, _| {},
        );
        assert_eq!((cancelled, released), (1, alloc::vec![handle]));
    });
}

#[test]
fn slab_fast_reply_reports_custody_returned_after_completion() {
    use super::super::*;
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(10).unwrap();
        let req = [0x42_u8; IPC_FAST_INLINE_BYTES + 16];
        let custody = super::test_scheduling_custody(7);
        add_endpoint_receiver_waiter_with_capacity(endpoint, 31, req.len()).unwrap();
        let (reply, _) = reserve_fast_endpoint_call_with_response_capacity(
            endpoint,
            70,
            7,
            &req,
            64,
            Some(custody),
        )
        .unwrap();
        assert!(
            !virtual_rendezvous::is_virtual_reply_token(reply.raw()),
            "request exceeding inline bytes must allocate a slab REPLIES handle"
        );
        assert!(!endpoint_reply_custody_returned(reply, 7));
        take_fast_endpoint_request_inline::<256>(endpoint, 31, req.len()).unwrap().unwrap();
        assert!(!endpoint_reply_custody_returned(reply, 7));
        let completed = complete_fast_endpoint_reply_for_task(reply, 31, b"ok").unwrap();
        assert_eq!(completed.completion.scheduling_context, Some(custody));
        assert!(endpoint_reply_custody_returned(reply, 7));
        assert!(!endpoint_reply_custody_returned(reply, 8));
        let _ = take_fast_endpoint_response_inline::<64>(reply, 7).unwrap();
    });
}
