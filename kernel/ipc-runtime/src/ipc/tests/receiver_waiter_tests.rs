use super::with_isolated_ipc_test;

#[test]
fn endpoint_receiver_waiter_is_woken_by_next_call() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 99).expect("add waiter");
        let (_reply, receiver) =
            super::super::enqueue_endpoint_call(endpoint, 1, b"request").expect("enqueue call");
        assert_eq!(receiver.as_ref().map(|claim| claim.task_id()), Some(99));
        receiver.unwrap().commit();
    });
}

#[test]
fn endpoint_pending_message_does_not_publish_stale_receiver_waiter() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::enqueue_endpoint_call(endpoint, 1, b"first").expect("enqueue first call");

        assert_eq!(
            super::super::add_endpoint_receiver_waiter(endpoint, 99),
            Ok(true)
        );
        let (_reply, receiver) = super::super::enqueue_endpoint_call(endpoint, 2, b"second")
            .expect("enqueue second call");
        assert!(receiver.is_none());
    });
}

#[test]
fn endpoint_system_calls_bypass_backlog_without_starving_ordinary_lane() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        let enqueue = |task_id, request: &'static [u8], priority| {
            super::super::enqueue_endpoint_call_with_handles_and_priority(
                endpoint,
                task_id,
                request,
                &[],
                priority,
            )
            .expect("enqueue prioritized endpoint call")
        };

        enqueue(
            1,
            b"ordinary-a",
            super::super::EndpointCallPriority::Ordinary,
        );
        enqueue(2, b"system-a", super::super::EndpointCallPriority::System);
        enqueue(3, b"system-b", super::super::EndpointCallPriority::System);
        enqueue(4, b"system-c", super::super::EndpointCallPriority::System);
        enqueue(
            5,
            b"ordinary-b",
            super::super::EndpointCallPriority::Ordinary,
        );

        let mut received = alloc::vec::Vec::new();
        for _ in 0..5 {
            let (_reply, request) = super::super::recv_endpoint(endpoint)
                .expect("receive result")
                .expect("queued request");
            received.push(request);
        }
        assert_eq!(
            received,
            [
                b"system-a".to_vec(),
                b"system-b".to_vec(),
                b"ordinary-a".to_vec(),
                b"system-c".to_vec(),
                b"ordinary-b".to_vec(),
            ]
        );
    });
}

fn waiters(endpoint: super::super::KernelEndpointHandle) -> alloc::vec::Vec<(u64, u64)> {
    super::super::ENDPOINTS
        .with(endpoint.raw(), |object| {
            object.waiting_receivers.iter().map(|w| (w.task_id, w.reservation)).collect()
        })
        .unwrap()
}

fn claimed(receiver: &Option<super::super::ReceiverReservation>) -> Option<u64> {
    receiver.as_ref().map(|claim| claim.task_id())
}

#[test]
fn a_claimed_receiver_stays_published_and_is_skipped_by_the_next_sender() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 98).expect("add waiter");
        super::super::add_endpoint_receiver_waiter(endpoint, 99).expect("add waiter");
        let (_first, first) =
            super::super::enqueue_endpoint_call(endpoint, 1, b"one").expect("enqueue");
        assert_eq!(claimed(&first), Some(99), "LIFO picks the most recently parked receiver");
        assert_eq!(waiters(endpoint).len(), 2, "a claim never removes the entry");
        let (_second, second) =
            super::super::enqueue_endpoint_call(endpoint, 2, b"two").expect("enqueue");
        assert_eq!(claimed(&second), Some(98), "a claimed entry is skipped");
        let (_third, third) =
            super::super::enqueue_endpoint_call(endpoint, 3, b"three").expect("enqueue");
        assert!(third.is_none(), "every parked receiver is already being woken");
        first.unwrap().commit();
        assert_eq!(waiters(endpoint).iter().map(|w| w.0).collect::<alloc::vec::Vec<_>>(), [98]);
        second.unwrap().commit();
        assert!(waiters(endpoint).is_empty());
    });
}

#[test]
fn a_refused_wake_keeps_a_waiting_receiver_reachable_for_the_next_call() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 99).expect("add waiter");
        let (reply, receiver) =
            super::super::enqueue_endpoint_call(endpoint, 1, b"refused").expect("enqueue call");
        assert_eq!(claimed(&receiver), Some(99));
        // The scheduler refused that wake while the receiver still waits.
        receiver.unwrap().abort(true);
        super::super::cancel_endpoint_call_with_transfers(reply, 1).expect("cancel");
        assert_eq!(waiters(endpoint), [(99, 0)]);
        let (_next, receiver) =
            super::super::enqueue_endpoint_call(endpoint, 3, b"next").expect("enqueue next");
        assert_eq!(claimed(&receiver), Some(99), "the next call must wake the same receiver");
    });
}

#[test]
fn an_aborted_claim_on_a_receiver_that_no_longer_waits_withdraws_the_stale_entry() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 99).expect("add waiter");
        let (_reply, receiver) =
            super::super::enqueue_endpoint_call(endpoint, 1, b"stale").expect("enqueue call");
        receiver.unwrap().abort(false);
        assert!(waiters(endpoint).is_empty());
    });
}

#[test]
fn a_dropped_claim_releases_the_receiver() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 99).expect("add waiter");
        let (_reply, receiver) =
            super::super::enqueue_endpoint_call(endpoint, 1, b"dropped").expect("enqueue call");
        drop(receiver);
        assert_eq!(waiters(endpoint), [(99, 0)]);
    });
}

#[test]
fn a_late_commit_never_removes_the_entry_the_receiver_registered_again() {
    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 99).expect("add waiter");
        let (_reply, receiver) =
            super::super::enqueue_endpoint_call(endpoint, 1, b"late").expect("enqueue call");
        // The receiver took the request itself and parked again before the
        // sender's wake returned; registering clears the sender's claim.
        let taken = super::super::receive_or_wait(endpoint, 99, 64, 0, true).expect("take");
        assert!(matches!(taken, super::super::EndpointReceive::Queued(_)));
        let parked = super::super::receive_or_wait(endpoint, 99, 64, 0, true).expect("park");
        assert!(matches!(parked, super::super::EndpointReceive::Waiting));
        assert_eq!(waiters(endpoint), [(99, 0)]);
        receiver.unwrap().commit();
        assert_eq!(waiters(endpoint), [(99, 0)], "the fresh entry survives the late commit");
    });
}

#[test]
fn a_late_reservation_cannot_settle_a_reused_endpoint_slot() {
    use super::super::{ENDPOINTS, KernelEndpointHandle};

    with_isolated_ipc_test(|| {
        let endpoint = super::super::create_endpoint().expect("create endpoint");
        super::super::add_endpoint_receiver_waiter(endpoint, 99).expect("add waiter");
        let (_reply, reservation) =
            super::super::enqueue_endpoint_call(endpoint, 1, b"late").expect("enqueue call");
        let identity = endpoint.identity().unwrap();
        let claims = waiters(endpoint);
        assert_eq!(claims.len(), 1);
        assert_ne!(claims[0].1, 0);
        // Re-use the same contents on purpose: only the generation, not the
        // task or claim token, distinguishes this successor from the old slot.
        let object = ENDPOINTS.remove(endpoint.raw()).expect("retire endpoint slot");
        let successor = ENDPOINTS
            .insert_with_hint(object, identity.slot() - 1)
            .ok()
            .map(KernelEndpointHandle::from_raw)
            .expect("reuse endpoint slot");
        assert_eq!(successor.identity().unwrap().slot(), identity.slot());
        assert_ne!(successor.identity().unwrap().generation(), identity.generation());
        reservation.unwrap().commit();
        assert_eq!(waiters(successor), claims);
    });
}
