// Exhaustive bounded enumeration over the real `EndpointObject`: every operation
// sequence up to a fixed length, checked after each step. Kani cannot take the
// `VecDeque` queues (CBMC exceeded 9 GB on a 4-step harness), and the state
// space here is small enough to enumerate outright.

#[cfg(test)]
mod exhaustive {
    use super::super::EndpointOwner;
    use super::super::endpoint_priority::{
        EndpointCallPriority, EndpointObject, EndpointQueueLane, EndpointReceiverWaiter,
    };
    use alloc::collections::VecDeque;

    fn endpoint() -> EndpointObject {
        EndpointObject::new(
            Some(EndpointOwner::Process(1)),
            VecDeque::with_capacity(8),
            VecDeque::with_capacity(8),
            VecDeque::with_capacity(8),
        )
    }

    /// At most two System deliveries precede an Ordinary one while Ordinary
    /// waits, each lane is FIFO, `next_pending` always names a head that
    /// `consume_pending` accepts, and `has_pending` is exact.
    #[test]
    fn priority_lanes_never_starve_the_ordinary_lane_and_stay_fifo() {
        const STEPS: u32 = 9;
        let mut sequences = 0u64;
        for code in 0..3u64.pow(STEPS) {
            let mut object = endpoint();
            let (mut ordinary, mut system, mut run) = (1u64, 1_000u64, 0u32);
            let mut rest = code;
            for _ in 0..STEPS {
                let op = rest % 3;
                rest /= 3;
                match op {
                    0 => {
                        object.push_pending(EndpointCallPriority::Ordinary, ordinary);
                        ordinary += 1;
                    }
                    1 => {
                        object.push_pending(EndpointCallPriority::System, system);
                        system += 1;
                    }
                    _ => {
                        let ordinary_waiting = !object.pending_messages.is_empty();
                        match object.next_pending() {
                            Some((EndpointQueueLane::System, id)) => {
                                run += 1;
                                assert!(!ordinary_waiting || run <= 2, "ordinary starved: code {code}");
                                assert_eq!(object.pending_system_messages.front(), Some(&id));
                                object.consume_pending(EndpointQueueLane::System, id);
                            }
                            Some((EndpointQueueLane::Ordinary, id)) => {
                                run = 0;
                                assert_eq!(object.pending_messages.front(), Some(&id));
                                object.consume_pending(EndpointQueueLane::Ordinary, id);
                            }
                            None => assert!(!object.has_pending()),
                        }
                    }
                }
                assert_eq!(
                    object.has_pending(),
                    object.pending_len() != 0,
                    "has_pending disagrees with the queues: code {code}"
                );
            }
            sequences += 1;
        }
        assert_eq!(sequences, 3u64.pow(STEPS));
    }

    /// Two senders (tokens 10, 11) over two parked receivers: a receiver is
    /// claimed by one sender at a time, never an excluded one, a refusal means
    /// no unclaimed eligible receiver existed, settle with the right token ends
    /// exactly that claim, and a wrong token touches nothing.
    #[test]
    fn waiter_reservations_are_exclusive_and_settle_exactly() {
        const STEPS: u32 = 5;
        const OPS: u64 = 2 * 3 * 3; // sender x action x excluded task
        for code in 0..OPS.pow(STEPS) {
            let mut object = endpoint();
            for task in 1..=2u64 {
                object
                    .waiting_receivers
                    .push_back(EndpointReceiverWaiter { task_id: task, request_capacity: 64, reservation: 0 });
            }
            let mut claims = [0u64; 2];
            let mut rest = code;
            for _ in 0..STEPS {
                let op = rest % OPS;
                rest /= OPS;
                let who = (op % 2) as usize;
                let action = (op / 2) % 3;
                let excluded = op / 6;
                let token = 10 + who as u64;
                match action {
                    0 if claims[who] == 0 => {
                        match object.reserve_receiver(token, excluded) {
                            Some(task) => {
                                assert!(task != excluded, "excluded receiver claimed");
                                assert!(task != claims[1 - who], "receiver claimed twice");
                                claims[who] = task;
                            }
                            None => assert!(
                                !object
                                    .waiting_receivers
                                    .iter()
                                    .any(|w| w.reservation == 0 && w.task_id != excluded),
                                "refused although an unclaimed receiver existed"
                            ),
                        }
                    }
                    1 if claims[who] != 0 => {
                        let remove = excluded % 2 == 0;
                        let before = object.waiting_receivers.len();
                        assert!(object.settle_reservation(claims[who], token, remove));
                        assert_eq!(object.waiting_receivers.len(), before - usize::from(remove));
                        claims[who] = 0;
                    }
                    2 if claims[who] != 0 => {
                        let before = object.waiting_receivers.len();
                        assert!(!object.settle_reservation(claims[who], 99, true));
                        assert_eq!(object.waiting_receivers.len(), before, "a wrong token removed an entry");
                    }
                    _ => {}
                }
                for waiter in &object.waiting_receivers {
                    let held = claims.contains(&waiter.task_id);
                    assert_eq!(waiter.reservation != 0, held, "a claim exists exactly while its sender holds it");
                }
            }
        }
    }
}
