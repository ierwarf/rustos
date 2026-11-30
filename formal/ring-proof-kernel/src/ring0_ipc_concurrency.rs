// loom and shuttle tests of `endpoint_priority.rs`: the receiver-claim protocol
// under the endpoint slot guard, modelled as a Mutex around the real object.
// Production takes the guard per call, never across the wake, so each protocol
// step below locks separately, exactly where the interleavings can land.

macro_rules! ring0_endpoint_concurrency {
    ($name:ident, $tool:ident, $run:path) => {
        mod $name {
            use super::super::EndpointOwner;
            use super::super::endpoint_priority::{EndpointObject, EndpointReceiverWaiter};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            use alloc::collections::VecDeque;

            fn object_with_receiver(task: u64) -> Arc<Mutex<EndpointObject>> {
                let mut waiters = VecDeque::new();
                waiters.push_back(EndpointReceiverWaiter { task_id: task, request_capacity: 64, reservation: 0 });
                Arc::new(Mutex::new(EndpointObject::new(
                    Some(EndpointOwner::Process(1)),
                    VecDeque::new(),
                    VecDeque::new(),
                    waiters,
                )))
            }

            /// One sender: claim, then end the claim by task (wake delivered
            /// or aborted) or by token (fast request taken or cancelled).
            fn sender(object: &Mutex<EndpointObject>, token: u64, remove: bool, by_token: bool) {
                let claimed = object.lock().unwrap().reserve_receiver(token, 0);
                if let Some(task) = claimed {
                    let mut guard = object.lock().unwrap();
                    if by_token {
                        guard.settle_reservation_by_token(token, remove);
                    } else {
                        guard.settle_reservation(task, token, remove);
                    }
                }
            }

            fn check_no_leaked_claim(object: &Mutex<EndpointObject>) {
                let guard = object.lock().unwrap();
                assert!(guard.waiting_receivers.len() <= 1, "receiver published twice");
                for waiter in &guard.waiting_receivers {
                    assert_eq!(waiter.reservation, 0, "a settled sender left its claim on the receiver");
                }
            }

            /// Two senders race for one receiver while the receiver itself
            /// re-registers (which replaces the entry and so its claim). No
            /// interleaving leaves a claim behind, and a stale settle never
            /// touches the receiver's fresh entry.
            #[test]
            fn two_senders_and_a_re_registering_receiver_never_leak_a_claim() {
                $run(|| {
                    let object = object_with_receiver(7);
                    let a = {
                        let object = object.clone();
                        thread::spawn(move || sender(&object, 11, true, false))
                    };
                    let b = {
                        let object = object.clone();
                        thread::spawn(move || sender(&object, 12, false, false))
                    };
                    {
                        let mut guard = object.lock().unwrap();
                        guard.waiting_receivers.retain(|waiter| waiter.task_id != 7);
                        guard.waiting_receivers.push_back(EndpointReceiverWaiter {
                            task_id: 7,
                            request_capacity: 64,
                            reservation: 0,
                        });
                    }
                    a.join().unwrap();
                    b.join().unwrap();
                    check_no_leaked_claim(&object);
                });
            }

            /// The same race with the token-addressed settle used when a fast
            /// request is taken or cancelled without the claiming sender.
            #[test]
            fn token_addressed_settles_never_leak_a_claim_either() {
                $run(|| {
                    let object = object_with_receiver(7);
                    let a = {
                        let object = object.clone();
                        thread::spawn(move || sender(&object, 11, true, true))
                    };
                    let b = {
                        let object = object.clone();
                        thread::spawn(move || sender(&object, 12, false, true))
                    };
                    a.join().unwrap();
                    b.join().unwrap();
                    check_no_leaked_claim(&object);
                    // One sender wakes the receiver (removing it) or both abort:
                    // exactly one claimant at a time held it.
                    let guard = object.lock().unwrap();
                    assert!(guard.waiting_receivers.len() <= 1);
                });
            }
        }
    };
}

#[cfg(test)]
ring0_endpoint_concurrency!(loom_endpoint, loom, crate::ring3_concurrency::loom_run);
#[cfg(test)]
ring0_endpoint_concurrency!(shuttle_endpoint, shuttle, crate::ring3_concurrency::shuttle_run);
