use super::super::*;
use super::with_isolated_ipc_test;

fn counted_receive(
    endpoint: KernelEndpointHandle,
    receiver: u64,
    capacity: usize,
    may_wait: bool,
) -> Result<EndpointReceive, IpcError> {
    let class = LockClass::IpcEndpoint as usize;
    let _ = nucleus_core::util::lockdep::work_budget::take_class_census();
    let result = receive_or_wait(endpoint, receiver, capacity, 0, may_wait);
    let census = nucleus_core::util::lockdep::work_budget::take_class_census();
    assert_eq!(
        census[class], 1,
        "receive-or-wait must enter the endpoint once"
    );
    result
}

#[test]
fn receive_or_wait_is_one_endpoint_transaction_for_empty_queued_and_fast() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        assert!(matches!(
            counted_receive(endpoint, 11, 16, false),
            Ok(EndpointReceive::Empty)
        ));
        assert!(matches!(
            counted_receive(endpoint, 11, 16, true),
            Ok(EndpointReceive::Waiting)
        ));
        let (reply, receiver) = enqueue_endpoint_call(endpoint, 7, b"queued").unwrap();
        assert_eq!(receiver.as_ref().map(|claim| claim.task_id()), Some(11));
        let EndpointReceive::Queued((received_reply, bytes, handles, sender)) =
            counted_receive(endpoint, 11, 16, true).unwrap()
        else {
            panic!("queued request was not delivered")
        };
        assert_eq!((received_reply, sender), (reply, 7));
        assert_eq!(bytes, b"queued");
        assert!(handles.is_empty());
        // The sender's wake was delivered; settling its claim withdraws the
        // entry, and a successful receive never publishes a phantom waiter.
        receiver.unwrap().commit();
        assert_eq!(remove_endpoint_waiter_for_task(endpoint, 11), 0);
        assert!(matches!(
            counted_receive(endpoint, 11, 16, true),
            Ok(EndpointReceive::Waiting)
        ));
        let (fast_reply, receiver) =
            reserve_fast_endpoint_call(endpoint, 70, 7, b"fast", None).unwrap();
        assert_eq!(receiver, 11);
        let EndpointReceive::Fast(received) = counted_receive(endpoint, 11, 16, true).unwrap()
        else {
            panic!("reserved fast request was not delivered")
        };
        assert_eq!(received.reply, fast_reply);
        assert_eq!(&received.request[..received.request_len], b"fast");
        assert_eq!(
            (received.caller_process_id, received.caller_task_id),
            (70, 7)
        );
    });
}

#[test]
fn receive_rejection_preserves_exact_fast_frame_and_publishes_no_waiter() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        assert!(matches!(
            receive_or_wait(endpoint, 11, 16, 0, true),
            Ok(EndpointReceive::Waiting)
        ));
        reserve_fast_endpoint_call(endpoint, 70, 7, b"four", None).unwrap();
        assert!(matches!(
            counted_receive(endpoint, 12, 16, true),
            Ok(EndpointReceive::Waiting)
        ));
        assert!(matches!(
            counted_receive(endpoint, 11, 3, true),
            Err(IpcError::BufferTooSmall)
        ));
        assert_eq!(remove_endpoint_waiter_for_task(endpoint, 12), 1);
        // The rejected receive neither consumed nor re-registered anything: the
        // original entry stays claimed by the pinned fast frame.
        assert_eq!(
            ENDPOINTS.with(endpoint.raw(), |object| object.waiting_receivers.len()),
            Some(1)
        );
        assert!(matches!(
            counted_receive(endpoint, 11, 4, false),
            Ok(EndpointReceive::Fast(_))
        ));
        assert_eq!(remove_endpoint_waiter_for_task(endpoint, 11), 0, "taking the frame withdraws the claim");
    });
}

#[test]
fn unrelated_receiver_can_take_queued_work_while_an_exact_fast_frame_is_pinned() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        assert!(matches!(receive_or_wait(endpoint, 11, 16, 0, true), Ok(EndpointReceive::Waiting)));
        let (fast, receiver) = reserve_fast_endpoint_call(endpoint, 70, 7, b"fast", None).unwrap();
        assert_eq!(receiver, 11);
        let (queued, _) = enqueue_endpoint_call(endpoint, 8, b"queued").unwrap();
        let EndpointReceive::Queued((reply, request, _, caller)) = receive_or_wait(endpoint, 12, 16, 0, false).unwrap() else { panic!("other receiver must take queued work"); };
        assert_eq!((reply, caller), (queued, 8));
        assert_eq!(request, b"queued");
        let EndpointReceive::Fast(received) = receive_or_wait(endpoint, 11, 16, 0, false).unwrap() else { panic!("pinned receiver must retain its exact fast frame"); };
        assert_eq!(received.reply, fast);
        assert_eq!(&received.request[..received.request_len], b"fast");
    });
}

#[test]
fn insufficient_handle_capacity_preserves_request_and_allows_a_later_capable_receiver() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        let handle = super::transferable_file_handle(11);
        let (reply, _) = enqueue_endpoint_call_with_handles(endpoint, 7, b"open", &[handle]).unwrap();
        assert!(matches!(receive_or_wait(endpoint, 11, 16, 0, false), Err(IpcError::BufferTooSmall)));
        let EndpointReceive::Queued((taken_reply, bytes, handles, caller)) = receive_or_wait(endpoint, 12, 16, 1, false).unwrap() else { panic!("refused request was lost"); };
        assert_eq!((taken_reply, caller), (reply, 7));
        assert_eq!(bytes, b"open");
        assert_eq!(handles, alloc::vec![handle]);
        assert!(matches!(receive_or_wait(endpoint, 12, 16, 1, false), Ok(EndpointReceive::Empty)));
    });
}

#[test]
fn byte_only_admission_rejects_attachments_without_wedging_the_next_call() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process_with_limits(10, 16, 0, None).unwrap();
        assert!(matches!(receive_or_wait(endpoint, 10, 16, 0, true), Ok(EndpointReceive::Waiting)));
        let handle = super::transferable_file_handle(11);
        assert_eq!(validate_endpoint_request_shape(endpoint, 6, 1), Err(IpcError::InvalidArgument));
        assert_eq!(validate_endpoint_request_shape(endpoint, 17, 0), Err(IpcError::InvalidArgument));
        assert_eq!(enqueue_endpoint_call(endpoint, 41, b"0123456789abcdefg").map(|_| ()), Err(IpcError::InvalidArgument));
        assert_eq!(reserve_fast_endpoint_call(endpoint, 41, 41, b"0123456789abcdefg", None), Err(IpcError::InvalidArgument));
        assert_eq!(enqueue_endpoint_call_with_handles_priority_and_custody(endpoint, 41, b"attack", &[handle], EndpointCallPriority::Ordinary, super::test_scheduling_custody(41)).map(|_| ()), Err(IpcError::InvalidArgument));
        assert!(REPLIES.find_handle(|_| true).is_none());
        assert!(ENDPOINT_MESSAGES.find_handle(|_| true).is_none());
        assert_eq!(ENDPOINTS.with(endpoint.raw(), |object| object.waiting_receivers.len()), Some(1));
        let (reply, receiver) = enqueue_endpoint_call(endpoint, 41, b"legitimate").unwrap();
        assert_eq!(receiver.as_ref().map(|claim| claim.task_id()), Some(10));
        let EndpointReceive::Queued((received, bytes, handles, _)) = receive_or_wait(endpoint, 10, 16, 0, false).unwrap() else { panic!("legitimate request was blocked"); };
        assert_eq!(received, reply);
        assert_eq!(bytes, b"legitimate");
        assert!(handles.is_empty());
    });
}

#[test]
fn declared_handle_limit_preserves_generic_receivers_but_rejects_oversized_batches() {
    with_isolated_ipc_test(|| {
        assert_eq!(create_endpoint_for_process_with_limits(10, 16, MAX_ENDPOINT_TRANSFER_HANDLES + 1, None), Err(IpcError::InvalidArgument));
        assert_eq!(create_endpoint_for_process_with_limits(10, 0, 0, None), Err(IpcError::InvalidArgument));
        assert_eq!(create_endpoint_for_process_with_limits(10, MAX_ENDPOINT_INLINE_MESSAGE_BYTES + 1, 0, None), Err(IpcError::InvalidArgument));
        let endpoint = create_endpoint_for_process_with_limits(10, 16, 1, None).unwrap();
        let handle = super::transferable_file_handle(11);
        assert_eq!(enqueue_endpoint_call_with_handles(endpoint, 41, b"too many", &[handle, handle]).map(|_| ()), Err(IpcError::InvalidArgument));
        let (reply, _) = enqueue_endpoint_call_with_handles(endpoint, 41, b"placement", &[handle]).unwrap();
        assert!(matches!(receive_or_wait(endpoint, 10, 16, 0, false), Err(IpcError::BufferTooSmall)));
        let EndpointReceive::Queued((received, _, handles, _)) = receive_or_wait(endpoint, 11, 16, 1, false).unwrap() else { panic!("capable receiver lost the request"); };
        assert_eq!(received, reply);
        assert_eq!(handles, alloc::vec![handle]);
    });
}

#[test]
fn receive_expiry_still_delivers_queued_request_without_registering_waiter() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        enqueue_endpoint_call(endpoint, 7, b"four").unwrap();
        assert!(matches!(
            counted_receive(endpoint, 11, 3, true),
            Err(IpcError::BufferTooSmall)
        ));
        assert!(matches!(
            counted_receive(endpoint, 11, 4, false),
            Ok(EndpointReceive::Queued(_))
        ));
        assert!(matches!(
            counted_receive(endpoint, 11, 4, false),
            Ok(EndpointReceive::Empty)
        ));
        assert_eq!(remove_endpoint_waiter_for_task(endpoint, 11), 0);
    });
}

#[test]
fn receiver_registration_is_bounded_deduplicated_and_refreshes_capacity() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint().unwrap();
        for receiver in 1..=MAX_ENDPOINT_WAITERS as u64 {
            assert!(matches!(
                receive_or_wait(endpoint, receiver, 1, 0, true),
                Ok(EndpointReceive::Waiting)
            ));
        }
        let front = MAX_ENDPOINT_WAITERS as u64;
        assert!(matches!(
            counted_receive(endpoint, front, 4, true),
            Ok(EndpointReceive::Waiting)
        ));
        assert!(matches!(
            counted_receive(endpoint, 10000, 4, true),
            Err(IpcError::NoMemory)
        ));
        let (_, receiver) = reserve_fast_endpoint_call(endpoint, 70, 7000, b"four", None).unwrap();
        assert_eq!(receiver, front);
    });
}

#[test]
fn received_request_custody_observation_requires_actual_dequeue_and_exact_live_reply() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(10).unwrap();
        let custody = super::test_scheduling_custody(41);
        let (reply, _) = enqueue_endpoint_call_with_handles_priority_and_custody(
            endpoint, 41, b"original", &[], EndpointCallPriority::Ordinary, custody).unwrap();
        assert!(!received_request_retains_custody(reply, 41));
        assert_eq!(receive_or_wait(endpoint, 10, 1, 0, false).unwrap_err(), IpcError::BufferTooSmall);
        assert!(!received_request_retains_custody(reply, 41));
        assert!(matches!(receive_or_wait(endpoint, 10, 16, 0, false).unwrap(), EndpointReceive::Queued(_)));
        assert!(received_request_retains_custody(reply, 41));
        assert!(!received_request_retains_custody(reply, 42));
        assert!(!received_request_retains_custody(KernelReplyHandle::from_raw(reply.raw() ^ (1 << 48)), 41));

        let (other, _) = enqueue_endpoint_call_with_handles_priority_and_custody(
            endpoint, 41, b"other", &[], EndpointCallPriority::Ordinary, custody).unwrap();
        assert!(matches!(receive_or_wait(endpoint, 10, 16, 0, false).unwrap(), EndpointReceive::Queued(_)));
        let original_message = REPLIES.with(reply.raw(), |object| object.message_id).unwrap();
        let other_message = REPLIES.with(other.raw(), |object| object.message_id).unwrap();
        // Explicit earlier malformed-candidate input for a NEGATIVE observer
        // test, never a transport/SC grant. Restore before real cancellation.
        REPLIES.with_mut(reply.raw(), |object| object.message_id = other_message).unwrap();
        assert!(!received_request_retains_custody(reply, 41));
        REPLIES.with_mut(reply.raw(), |object| object.message_id = original_message).unwrap();
        cancel_endpoint_call_with_transfers(other, 41).unwrap();
        assert!(!received_request_retains_custody(other, 41));

        // Exercise the SAME production cancel mark before physical removal.
        assert!(mark_endpoint_call_consumed(original_message, reply.raw(), 41));
        assert!(!received_request_retains_custody(reply, 41));
        drop(ENDPOINT_MESSAGES.remove(original_message));
        drop(REPLIES.remove(reply.raw()));
        assert!(!received_request_retains_custody(reply, 41));

        // Enqueue itself refuses a foreign SC caller. Inject that malformed
        // earlier input only into the NEGATIVE read-only observer fixture,
        // after a real, valid enqueue/dequeue, then restore before cancellation.
        let (mismatched, _) = enqueue_endpoint_call_with_handles_priority_and_custody(
            endpoint, 41, b"mismatch", &[], EndpointCallPriority::Ordinary, custody).unwrap();
        assert!(matches!(receive_or_wait(endpoint, 10, 16, 0, false).unwrap(), EndpointReceive::Queued(_)));
        REPLIES.with_mut(mismatched.raw(), |object|
            object.scheduling_context = Some(super::test_scheduling_custody(42))).unwrap();
        assert!(!received_request_retains_custody(mismatched, 41));
        assert!(!received_request_retains_custody(mismatched, 42));
        REPLIES.with_mut(mismatched.raw(), |object| object.scheduling_context = Some(custody)).unwrap();
        cancel_endpoint_call_with_transfers(mismatched, 41).unwrap();
    });
}

#[test]
fn concurrent_enqueue_and_receive_have_no_unowned_empty_window() {
    with_isolated_ipc_test(|| {
        for _ in 0..64 {
            let endpoint = create_endpoint().unwrap();
            let barrier = std::sync::Barrier::new(2);
            let (received, enqueued) = std::thread::scope(|scope| {
                let receiver = scope.spawn(|| {
                    barrier.wait();
                    receive_or_wait(endpoint, 11, 16, 0, true).unwrap()
                });
                barrier.wait();
                let sent = enqueue_endpoint_call(endpoint, 7, b"request").unwrap();
                (receiver.join().unwrap(), sent)
            });
            let (enqueued_reply, claim) = enqueued;
            match received {
                EndpointReceive::Waiting => {
                    assert_eq!(claim.as_ref().map(|claim| claim.task_id()), Some(11), "published wait must be woken");
                    claim.unwrap().commit();
                    assert!(matches!(
                        receive_or_wait(endpoint, 11, 16, 0, false),
                        Ok(EndpointReceive::Queued(_))
                    ));
                }
                EndpointReceive::Queued((reply, bytes, _, sender)) => {
                    assert!(claim.is_none(), "delivery must not leave a waiter");
                    assert_eq!(reply, enqueued_reply);
                    assert_eq!(sender, 7);
                    assert_eq!(bytes, b"request");
                }
                other => panic!("unexpected receive result: {other:?}"),
            }
            assert_eq!(remove_endpoint_waiter_for_task(endpoint, 11), 0);
        }
    });
}

const OWNER: u64 = 41;

fn notifiable(
    endpoint: KernelEndpointHandle,
    receiver: u64,
    may_wait: bool,
) -> Result<EndpointReceivePayload<IPC_FAST_INLINE_BYTES>, IpcError> {
    receive_or_wait_notifiable_inline_payload::<IPC_FAST_INLINE_BYTES>(
        endpoint, receiver, 16, 0, may_wait,
    )
}

#[test]
fn notification_ends_one_bounded_receive_and_never_publishes_a_waiter() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(OWNER).unwrap();
        // Latched before the receiver parks: not lost, and coalesced.
        assert!(notify_endpoint(endpoint, OWNER, 0).unwrap().receivers().is_empty());
        assert!(notify_endpoint(endpoint, OWNER, 0).unwrap().receivers().is_empty());
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Empty)));
        assert_eq!(remove_endpoint_waiter_for_task(endpoint, 11), 0, "no phantom waiter");
        // Consumed once: the next bounded receive parks normally.
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
    });
}

#[test]
fn notification_names_parked_receivers_and_is_consumed_by_their_next_receive() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(OWNER).unwrap();
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
        assert!(matches!(
            receive_or_wait_inline_payload::<IPC_FAST_INLINE_BYTES>(endpoint, 12, 16, 0, true),
            Ok(EndpointReceivePayload::Waiting)
        ));
        let wake = notify_endpoint(endpoint, OWNER, 0).unwrap();
        assert_eq!(wake.receivers(), &[12, 11]);
        // The woken receiver withdraws itself like a timer wake, then re-receives.
        remove_endpoint_waiter_for_task(endpoint, 11);
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Empty)));
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
    });
}

#[test]
fn a_request_is_always_offered_before_the_notification() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(OWNER).unwrap();
        let (reply, _) = enqueue_endpoint_call(endpoint, 7, b"first").unwrap();
        notify_endpoint(endpoint, OWNER, 0).unwrap();
        let Ok(EndpointReceivePayload::Queued((got, _, _, sender))) = notifiable(endpoint, 11, true)
        else {
            panic!("a queued request must not be hidden by a notification")
        };
        assert_eq!((got, sender), (reply, 7));
        // The latch survives delivery and ends the next bounded receive once.
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Empty)));
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
    });
}

#[test]
fn an_unbounded_receive_never_consumes_the_notification() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(OWNER).unwrap();
        notify_endpoint(endpoint, OWNER, 0).unwrap();
        assert!(matches!(
            receive_or_wait_inline_payload::<IPC_FAST_INLINE_BYTES>(endpoint, 11, 16, 0, true),
            Ok(EndpointReceivePayload::Waiting)
        ));
        remove_endpoint_waiter_for_task(endpoint, 11);
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Empty)));
    });
}

#[test]
fn notifying_a_dead_endpoint_is_an_invalid_handle() {
    with_isolated_ipc_test(|| {
        assert!(matches!(
            notify_endpoint(KernelEndpointHandle::from_raw(0xdead_beef), OWNER, 0),
            Err(IpcError::InvalidHandle)
        ));
    });
}

#[test]
fn an_allowed_service_owner_may_notify_but_an_unlisted_one_may_not() {
    with_isolated_ipc_test(|| {
        let owned = create_endpoint_for_process(OWNER).unwrap();
        let provider = 1u64 << 2;
        assert!(matches!(
            notify_endpoint(owned, OWNER + 1, provider),
            Err(IpcError::PermissionDenied)
        ));
        // Only the owning process may grant, and the id must fit the set.
        assert!(matches!(
            allow_notify_service(owned, OWNER + 1, 2),
            Err(IpcError::PermissionDenied)
        ));
        assert!(matches!(
            allow_notify_service(owned, OWNER, 64),
            Err(IpcError::InvalidArgument)
        ));
        allow_notify_service(owned, OWNER, 2).unwrap();
        allow_notify_service(owned, OWNER, 2).unwrap();
        assert_eq!(notify_services(owned), provider);
        notify_endpoint(owned, OWNER + 1, provider).unwrap();
        // The right belongs to the service, not to whoever asks: another
        // service's owner and a caller that owns none stay refused.
        assert!(matches!(
            notify_endpoint(owned, OWNER + 1, 1 << 3),
            Err(IpcError::PermissionDenied)
        ));
        assert!(matches!(
            notify_endpoint(owned, OWNER + 1, 0),
            Err(IpcError::PermissionDenied)
        ));
        assert_eq!(notify_services(KernelEndpointHandle::from_raw(0xdead_beef)), 0);
    });
}

#[test]
fn service_lifecycle_latches_only_opted_in_live_endpoints() {
    with_isolated_ipc_test(|| {
        let first = create_endpoint_for_process(OWNER).unwrap();
        let second = create_endpoint_for_process(OWNER + 1).unwrap();
        let other = create_endpoint_for_process(OWNER + 2).unwrap();
        allow_notify_service(first, OWNER, 2).unwrap();
        allow_notify_service(second, OWNER + 1, 2).unwrap();
        allow_notify_service(other, OWNER + 2, 3).unwrap();
        assert!(matches!(notifiable(first, 11, true), Ok(EndpointReceivePayload::Waiting)));
        let mut woken = alloc::vec::Vec::new();
        notify_service_lifecycle(2, |wake| {
            // Calling back into the endpoint slot would deadlock if delivery
            // were still under that slot's guard.
            assert_eq!(notify_services(first), 1 << 2);
            woken.extend_from_slice(wake.receivers());
        });
        assert_eq!(woken, [11]);
        remove_endpoint_waiter_for_task(first, 11);
        assert!(matches!(notifiable(first, 11, true), Ok(EndpointReceivePayload::Empty)));
        assert!(matches!(notifiable(second, 12, true), Ok(EndpointReceivePayload::Empty)));
        assert!(matches!(notifiable(other, 13, true), Ok(EndpointReceivePayload::Waiting)));
        assert!(matches!(notifiable(second, 12, true), Ok(EndpointReceivePayload::Waiting)));
    });
}

#[test]
fn only_the_owning_process_may_notify_an_endpoint() {
    with_isolated_ipc_test(|| {
        let owned = create_endpoint_for_process(OWNER).unwrap();
        assert!(matches!(
            notify_endpoint(owned, OWNER + 1, 0),
            Err(IpcError::PermissionDenied)
        ));
        // Kernel-owned and task-owned endpoints are never notifiable from ring3.
        for endpoint in [create_endpoint().unwrap(), create_endpoint_for_task(Some(OWNER)).unwrap()] {
            assert!(matches!(
                notify_endpoint(endpoint, OWNER, 0),
                Err(IpcError::PermissionDenied)
            ));
            assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
        }
        // A refused notification latched nothing.
        assert!(matches!(notifiable(owned, 11, true), Ok(EndpointReceivePayload::Waiting)));
    });
}

#[test]
fn notifications_between_requests_neither_hide_nor_reorder_them() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(OWNER).unwrap();
        let (first, _) = enqueue_endpoint_call(endpoint, 7, b"first").unwrap();
        notify_endpoint(endpoint, OWNER, 0).unwrap();
        let (second, _) = enqueue_endpoint_call(endpoint, 8, b"second").unwrap();
        notify_endpoint(endpoint, OWNER, 0).unwrap();
        // Both requests precede the (coalesced) notification, in arrival order.
        for (expected, sender) in [(first, 7), (second, 8)] {
            let Ok(EndpointReceivePayload::Queued((got, _, _, from))) = notifiable(endpoint, 11, true)
            else {
                panic!("a queued request must be offered before the notification")
            };
            assert_eq!((got, from), (expected, sender));
        }
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Empty)));
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
    });
}

#[test]
fn an_expired_bounded_receive_clears_the_latch_with_its_empty_result() {
    with_isolated_ipc_test(|| {
        let endpoint = create_endpoint_for_process(OWNER).unwrap();
        notify_endpoint(endpoint, OWNER, 0).unwrap();
        // Deadline already passed: Empty either way, and the latch is spent.
        assert!(matches!(notifiable(endpoint, 11, false), Ok(EndpointReceivePayload::Empty)));
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
    });
}

#[test]
fn kernel_notify_endpoint_blocks_user_notify_and_allows_granted_service() {
    with_isolated_ipc_test(|| {
        let endpoint = create_kernel_notify_endpoint(OWNER).unwrap();
        let loaderd = 1u64 << 4;
        assert!(!is_owned_by_process(endpoint, OWNER));
        assert!(matches!(notify_endpoint(endpoint, OWNER, 0), Err(IpcError::PermissionDenied)));
        assert_eq!(
            allow_notify_service(endpoint, OWNER, 4),
            Err(IpcError::PermissionDenied)
        );
        assert_eq!(
            allow_notify_service_for_kernel_notify(endpoint, OWNER + 1, 4),
            Err(IpcError::PermissionDenied)
        );
        assert_eq!(
            allow_notify_service_for_kernel_notify(endpoint, OWNER, 64),
            Err(IpcError::InvalidArgument)
        );
        assert_eq!(validate_endpoint_request_shape(endpoint, 1, 0), Err(IpcError::InvalidArgument));
        assert!(matches!(
            enqueue_endpoint_call(endpoint, 7, b"x"),
            Err(IpcError::InvalidArgument)
        ));
        assert!(matches!(
            reserve_fast_endpoint_call(endpoint, OWNER, 7, b"x", None),
            Err(IpcError::InvalidArgument)
        ));
        allow_notify_service_for_kernel_notify(endpoint, OWNER, 4).unwrap();
        assert_eq!(notify_services(endpoint), loaderd);
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Waiting)));
        let wake = notify_endpoint(endpoint, OWNER + 1, loaderd).unwrap();
        assert_eq!(wake.receivers(), &[11]);
        assert!(matches!(
            notify_endpoint(endpoint, OWNER, 1 << 5),
            Err(IpcError::PermissionDenied)
        ));
        // Consume the latched notification before verifying compact waiter cap.
        remove_endpoint_waiter_for_task(endpoint, 11);
        assert!(matches!(notifiable(endpoint, 11, true), Ok(EndpointReceivePayload::Empty)));
        // Compact waiter capacity is bounded at KERNEL_NOTIFY_MAX_WAITERS.
        for task in 11..(11 + KERNEL_NOTIFY_MAX_WAITERS as u64) {
            assert!(matches!(notifiable(endpoint, task, true), Ok(EndpointReceivePayload::Waiting)));
        }
        assert!(matches!(
            notifiable(endpoint, 99, true),
            Err(IpcError::NoMemory)
        ));
        // Message queues remain unallocated.
        ENDPOINTS.with(endpoint.raw(), |object| {
            assert_eq!(object.pending_messages.capacity(), 0);
            assert_eq!(object.pending_system_messages.capacity(), 0);
            assert_eq!(object.max_request_bytes, 0);
            assert_eq!(object.max_request_handles, 0);
        }).unwrap();
    });
}

#[test]
fn kernel_notify_quota_is_isolated_and_reclaimed_on_destroy_and_process_exit() {
    with_isolated_ipc_test(|| {
        // Fill the full per-process user endpoint quota first.
        let mut user_endpoints = alloc::vec::Vec::new();
        for _ in 0..MAX_ENDPOINTS_PER_PROCESS {
            user_endpoints.push(create_endpoint_for_process(OWNER).unwrap());
        }
        assert_eq!(create_endpoint_for_process(OWNER), Err(IpcError::NoMemory));
        // KernelNotify still allocates in its separate quota pool.
        let mut notify_endpoints = alloc::vec::Vec::new();
        for _ in 0..MAX_KERNEL_NOTIFY_ENDPOINTS_PER_PROCESS {
            notify_endpoints.push(create_kernel_notify_endpoint(OWNER).unwrap());
        }
        assert_eq!(create_kernel_notify_endpoint(OWNER), Err(IpcError::NoMemory));
        // Wrong owner (including Process(OWNER)) fails without destroying.
        let target = notify_endpoints.pop().unwrap();
        assert_eq!(
            destroy_endpoint(target, EndpointOwner::Process(OWNER)),
            Err(IpcError::PermissionDenied)
        );
        assert_eq!(
            destroy_endpoint(target, EndpointOwner::KernelNotify { process_id: OWNER + 1 }),
            Err(IpcError::PermissionDenied)
        );
        allow_notify_service_for_kernel_notify(target, OWNER, 4).unwrap();
        assert!(matches!(notifiable(target, 77, true), Ok(EndpointReceivePayload::Waiting)));
        let wake = destroy_endpoint(target, EndpointOwner::KernelNotify { process_id: OWNER }).unwrap();
        assert_eq!(wake.receivers(), &[77]);
        // Generation retired and quota refunded.
        assert_eq!(
            destroy_endpoint(target, EndpointOwner::KernelNotify { process_id: OWNER }),
            Err(IpcError::InvalidHandle)
        );
        assert!(matches!(notify_endpoint(target, OWNER + 1, 1 << 4), Err(IpcError::InvalidHandle)));
        let replacement = create_kernel_notify_endpoint(OWNER).unwrap();
        assert_ne!(replacement, target);
        // Process exit reclaims both Process and KernelNotify endpoints.
        let exit_wake = fail_endpoints_owned_by_process(OWNER, IpcError::PeerClosed);
        assert!(exit_wake.receivers().is_empty());
        assert_eq!(create_endpoint_for_process(OWNER).is_ok(), true);
        assert_eq!(create_kernel_notify_endpoint(OWNER).is_ok(), true);
        // Clean check: user_endpoints are all dead.
        for ep in user_endpoints {
            assert_eq!(
                destroy_endpoint(ep, EndpointOwner::Process(OWNER)),
                Err(IpcError::InvalidHandle)
            );
        }
    });
}

#[test]
fn destroy_endpoint_fails_pending_calls_and_retires_process_endpoint() {
    with_isolated_ipc_test(|| {
        let ep = create_endpoint_for_process(OWNER).unwrap();
        let (reply, _) = enqueue_endpoint_call(ep, 22, b"req").unwrap();
        assert!(matches!(notifiable(ep, 33, true), Ok(EndpointReceivePayload::Waiting) | Ok(EndpointReceivePayload::Queued(_))));
        let wake = destroy_endpoint(ep, EndpointOwner::Process(OWNER)).unwrap();
        assert_eq!(wake.callers(), &[22]);
        assert!(matches!(
            take_endpoint_response_detailed(reply, 0),
            Ok(EndpointResponseTake::Error { error: IpcError::PeerClosed, .. })
        ));
        assert_eq!(destroy_endpoint(ep, EndpointOwner::Process(OWNER)), Err(IpcError::InvalidHandle));
    });
}
