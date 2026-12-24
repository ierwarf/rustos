use super::*;

#[test]
fn local_socket_dup_releases_only_the_last_reference_to_the_provider() {
    let mut registry = Registry::<4>::new();
    assert_eq!(registry.reserve(11, 7, 1), Ok(()));
    assert_eq!(registry.acquire(11), Ok(7)); // fork/dup
    assert_eq!(registry.acquire(11), Ok(7)); // SCM_RIGHTS, TX syscall or epoll pin
    assert_eq!(registry.release(11), Ok(false));
    assert_eq!(registry.release(11), Ok(false));
    assert!(registry.claim(Phase::Close, 0, None).is_none());
    assert_eq!(registry.release(11), Ok(true));
    assert_eq!(registry.acquire(11), Err(LINUX_EBADF));
    let work = registry.claim(Phase::Close, 0, None).unwrap();
    assert_eq!((work.token, work.epoch, work.operation), (11, 7, 1));
    assert!(registry.claim(Phase::Close, 0, None).is_none());
    registry.confirmed_close(work);
    let ack = registry.claim(Phase::Ack, 0, None).unwrap();
    registry.complete(ack);
    assert_eq!(registry.len, 0);
}

#[test]
fn final_close_and_ack_keep_initial_capacity_even_while_in_flight() {
    let mut registry = Registry::<2>::new();
    registry.reserve(11, 7, 1).unwrap();
    registry.reserve(12, 7, 2).unwrap();
    registry.release(11).unwrap();
    let close = registry.claim(Phase::Close, 0, None).unwrap();
    assert_eq!(registry.reserve(13, 7, 3), Err(LINUX_ENOSPC));
    registry.release(12).unwrap();
    registry.confirmed_close(close); // no fresh admission despite a full ledger
    let ack = registry.claim(Phase::Ack, 0, None).unwrap();
    assert_eq!(registry.reserve(13, 7, 3), Err(LINUX_ENOSPC));
    registry.retry(ack, 0); // lost ACK reply retains exactly the same slot
    assert_eq!(registry.len, 2);
    assert!(registry.claim(Phase::Ack, 0, None).is_none());
    let retry = registry.claim(Phase::Ack, retry_delay_ns(1), None).unwrap();
    assert_eq!(retry.index, ack.index);
    assert_eq!(retry.operation, ack.operation);
    registry.complete(retry);
    assert_eq!(registry.reserve(13, 7, 3), Ok(()));
}

#[test]
fn failed_close_rotates_without_blocking_a_ready_neighbour() {
    let mut registry = Registry::<4>::new();
    for token in 1..=3 {
        registry.reserve(token, 7, token).unwrap();
        registry.release(token).unwrap();
    }
    let failed = registry.claim(Phase::Close, 0, None).unwrap();
    assert_eq!(failed.token, 1);
    registry.retry(failed, 0);
    let second = registry.claim(Phase::Close, 0, None).unwrap();
    let third = registry.claim(Phase::Close, 0, None).unwrap();
    assert_eq!((second.token, third.token), (2, 3));
    assert!(registry.claim(Phase::Close, 0, None).is_none());
    let retried = registry.claim(Phase::Close, retry_delay_ns(1), None).unwrap();
    assert_eq!((retried.token, retried.operation), (failed.token, failed.operation));
    assert_eq!(retry_delay_ns(u8::MAX), 1_024_000_000);
}

#[test]
fn pipelined_turn_separates_epochs_and_never_acks_a_close_in_its_own_reply() {
    let mut registry = Registry::<16>::new();
    for token in 1..=11 {
        registry.reserve(token, if token == 2 { 8 } else { 7 }, token + 100).unwrap();
        registry.release(token).unwrap();
    }
    let first = Turn::claim(&mut registry, 0).unwrap();
    assert_eq!((first.len, first.acks), (8, 0));
    assert!(first.work[..8].iter().all(|work| work.epoch == 7));
    let mut statuses = [0u8; 32];
    statuses[..4].copy_from_slice(&(LINUX_EBADF as i32).to_le_bytes());
    statuses[4..8].copy_from_slice(&(LINUX_ESTALE as i32).to_le_bytes());
    assert_eq!(first.settle(&mut registry, 0, Ok((8, &statuses))), 7);
    assert_eq!(registry.len, 11);
    let next = Turn::claim(&mut registry, 1).unwrap();
    assert_eq!((next.len, next.acks), (9, 7));
    assert!(next.work[..9].iter().all(|work| work.epoch == 7));
    let frame = next.request(42, 12345);
    assert_eq!((frame.pid, frame.tid, frame.deadline_ns), (0, 42, 12345));
    assert_eq!((frame.arg0, frame.arg1, frame.payload_len), (9, 7, 9 * 32));
    assert_eq!(frame.wire_bytes().unwrap().len(), NETD_IPC_REQUEST_HEADER_SIZE + 9 * 32);
    assert_eq!(next.settle(&mut registry, 1, Ok((9, &[0; 36]))), 9);
    assert_eq!(registry.len, 4); // two new ACKs, backed-off close, old provider
    let acks = Turn::claim(&mut registry, 2).unwrap();
    assert_eq!((acks.len, acks.acks), (2, 2));
    assert_eq!(acks.settle(&mut registry, 2, Ok((2, &[0; 8]))), 2);
    let stale = Turn::claim(&mut registry, 3).unwrap();
    assert_eq!((stale.len, stale.work[0].epoch), (1, 8));
    assert_eq!(stale.settle(&mut registry, 3, Err(LINUX_ESTALE)), 1);
    let retry = Turn::claim(&mut registry, retry_delay_ns(1)).unwrap();
    assert_eq!((retry.len, retry.work[0].operation), (1, 103));
}

#[test]
fn lost_or_malformed_turn_requeues_both_lanes_without_releasing_capacity() {
    for failure in [Err(LINUX_ETIMEDOUT), Ok((2, &[0u8; 4][..])), Ok((1, &[0u8; 8][..]))] {
        let mut registry = Registry::<2>::new();
        for token in 1..=2 {
            registry.reserve(token, 7, token).unwrap();
            registry.release(token).unwrap();
        }
        let close = registry.claim(Phase::Close, 0, None).unwrap();
        registry.confirmed_close(close);
        let turn = Turn::claim(&mut registry, 0).unwrap();
        assert_eq!(turn.settle(&mut registry, 0, failure), 0);
        assert_eq!(registry.reserve(3, 7, 3), Err(LINUX_ENOSPC));
        assert!(Turn::claim(&mut registry, 0).is_none());
        let retry = Turn::claim(&mut registry, retry_delay_ns(1)).unwrap();
        assert_eq!((retry.len, retry.acks), (2, 1));
        assert_eq!((retry.work[0].operation, retry.work[1].operation), (1, 2));
        let mut statuses = [0; 8];
        statuses[..4].copy_from_slice(&(LINUX_EBADF as i32).to_le_bytes());
        assert_eq!(retry.settle(&mut registry, 1, Ok((2, &statuses))), 1);
        assert_eq!(registry.len, 2); // EBADF is not a successful ACK
    }
}

#[test]
fn rejected_initial_publication_returns_its_slot_without_provider_close() {
    let mut registry = Registry::<2>::new();
    registry.reserve(11, 7, 1).unwrap();
    registry.cancel_unpublished(11, 7);
    assert!(registry.claim(Phase::Close, 0, None).is_none());
    assert!(registry.claim(Phase::Ack, 0, None).is_none());
    assert_eq!(registry.len, 0);
    assert_eq!(registry.reserve(11, 8, 2), Ok(()));
}

#[test]
fn old_provider_token_cannot_alias_a_new_publication_until_custody_finishes() {
    let mut registry = Registry::<2>::new();
    registry.reserve(11, 7, 1).unwrap();
    assert_eq!(registry.reserve(11, 8, 2), Err(LINUX_EEXIST));
    registry.release(11).unwrap();
    let work = registry.claim(Phase::Close, 0, None).unwrap();
    assert_eq!(registry.reserve(11, 8, 2), Err(LINUX_EEXIST));
    // The epoch-bound IPC helper proved that the old provider was revoked.
    registry.complete(work);
    assert_eq!(registry.reserve(11, 8, 2), Ok(()));
    assert_eq!(registry.slots[registry.find(11).unwrap()].epoch, 8);
}

#[test]
fn socket_churn_unlinks_hash_entries_and_reuses_stable_slots_without_tombstones() {
    let mut registry = Registry::<4>::new();
    for token in 1..=128 {
        registry.reserve(token, 7, token).unwrap();
        registry.cancel_unpublished(token, 7);
        assert_eq!(registry.next_unused, 1);
        assert!(registry.buckets.iter().all(|head| *head == NO_SLOT));
        assert!(registry.find(token).is_none());
    }
    // Collisions do not move the in-flight owner's slot when a neighbour is
    // removed from the middle/head of the independent bucket chain.
    let first = 1;
    let second = (2..=128).find(|token|
        Registry::<4>::bucket(*token) == Registry::<4>::bucket(first)).unwrap();
    registry.reserve(first, 7, 1).unwrap();
    registry.release(first).unwrap();
    let held = registry.claim(Phase::Close, 0, None).unwrap();
    registry.reserve(second, 7, 2).unwrap();
    registry.cancel_unpublished(second, 7);
    assert_eq!(registry.find(first), Some(held.index as usize));
    registry.confirmed_close(held);
    let ack = registry.claim(Phase::Ack, 0, None).unwrap();
    registry.complete(ack);
    assert!(registry.buckets.iter().all(|head| *head == NO_SLOT));
}

#[test]
fn initial_publication_reserves_custody_before_transfer_and_rolls_back_both_failures() {
    // Static integration witness only: no service or scheduler is executed.
    let source = include_str!("../../../net_broker_ops.rs");
    let body = source.split_once("fn broker_prepare_socket_publication(").unwrap().1
        .split_once("fn transfer_registry_error_to_linux_errno").unwrap().0;
    assert!(body.find("reserve_initial_netd_socket_ref").unwrap()
        < body.find("register_new_inet_socket_transfer").unwrap());
    assert_eq!(body.matches("cancel_initial_netd_socket_ref").count(), 2);
    assert!(body.find("reclaim_unbound_socket_transfers").unwrap()
        < body.rfind("cancel_initial_netd_socket_ref").unwrap());
}

#[test]
fn published_wait_generations_follow_live_custody_not_historical_tokens() {
    let mut registry = Registry::<32>::new();
    for token in 1..=32 {
        registry.reserve(token, 7, token).unwrap();
        registry.note_wait_generation(token, 7, token + 100);
        registry.note_wait_generation(token, 7, 2); // delayed seed/older publication
    }
    for token in 1..=32 {
        assert_eq!(registry.wait_generation(token, 7), Some(token + 100));
        assert_eq!(registry.wait_generation(token, 8), None);
    }
    registry.release(32).unwrap();
    assert_eq!(registry.wait_generation(32, 7), None);
    let work = registry.claim(Phase::Close, 0, None).unwrap();
    registry.complete(work); // exact authority already proved the epoch dead
    registry.reserve(32, 8, 33).unwrap();
    registry.note_wait_generation(32, 7, 9999);
    assert_eq!(registry.wait_generation(32, 8), Some(1));
    registry.note_wait_generation(32, 8, 8);
    assert_eq!(registry.wait_generation(32, 8), Some(8));
    assert_eq!(registry.wait_generation(31, 7), Some(131));
}

#[test]
fn release_lane_clear_allows_less_than_one_batch_and_throttles_at_high_water() {
    let mut registry = Registry::<16>::new();
    assert!(registry.release_lane_clear());
    for token in 1..CLOSES_PER_TURN as u64 {
        registry.reserve(token, 7, token).unwrap();
        registry.release(token).unwrap();
        assert!(registry.release_lane_clear(), "token={token} below batch watermark");
    }
    let last = CLOSES_PER_TURN as u64;
    registry.reserve(last, 7, last).unwrap();
    registry.release(last).unwrap();
    assert!(!registry.release_lane_clear(), "full close batch disables rendezvous");
    let claimed = registry.claim(Phase::Close, 0, None).unwrap();
    assert_eq!(claimed.token, 1);
    assert!(registry.release_lane_clear());
    registry.confirmed_close(claimed);
    assert!(registry.release_lane_clear());
}

#[test]
fn close_ring_cq_retires_in_one_round_trip_and_ignores_mismatched_entries() {
    let mut registry = Registry::<8>::new();
    registry.reserve(10, 7, 100).unwrap();
    registry.reserve(11, 7, 101).unwrap();
    registry.reserve(12, 7, 102).unwrap();
    assert_eq!(registry.release_with_epoch(10), Ok(Some(7)));
    assert_eq!(registry.release_with_epoch(11), Ok(Some(7)));
    assert_eq!(registry.release_with_epoch(12), Ok(Some(7)));
    assert_eq!(registry.pending_close_count_for_epoch(7), 3);

    let mut claimed = [Work::EMPTY; CLOSES_PER_TURN];
    let n = registry.try_claim_closes_for_epoch(7, 0, &mut claimed);
    assert_eq!(n, 3);
    assert_eq!(registry.closing_in_flight, 3);
    assert_eq!(registry.pending_close_count_for_epoch(7), 3);

    // Wrong epoch, wrong operation, and unqueued token are ignored safely.
    assert!(!registry.complete_from_cq(
        close_ring_wire::CqEntry { epoch: 8, operation: 100, socket_token: 10, status: 0, reserved: 0 },
        0,
    ));
    assert!(!registry.complete_from_cq(
        close_ring_wire::CqEntry { epoch: 7, operation: 999, socket_token: 10, status: 0, reserved: 0 },
        0,
    ));
    assert!(!registry.complete_from_cq(
        close_ring_wire::CqEntry { epoch: 7, operation: 1, socket_token: 99, status: 0, reserved: 0 },
        0,
    ));
    assert_eq!(registry.len, 3);

    // Status 0 and EBADF retire directly without pushing onto the Ack lane.
    assert!(registry.complete_from_cq(
        close_ring_wire::CqEntry { epoch: 7, operation: 100, socket_token: 10, status: 0, reserved: 0 },
        0,
    ));
    assert!(registry.complete_from_cq(
        close_ring_wire::CqEntry {
            epoch: 7,
            operation: 101,
            socket_token: 11,
            status: LINUX_EBADF as i32,
            reserved: 0,
        },
        0,
    ));
    assert_eq!(registry.acks.len(), 0);
    assert_eq!(registry.len, 1);
    assert_eq!(registry.pending_close_count_for_epoch(7), 1);

    // Transient error retries with backoff while keeping custody.
    assert!(!registry.complete_from_cq(
        close_ring_wire::CqEntry { epoch: 7, operation: 102, socket_token: 12, status: -11, reserved: 0 },
        0,
    ));
    assert_eq!(registry.closing_in_flight, 0);
    assert_eq!(registry.closes.len(), 1);
    assert_eq!(registry.pending_close_count_for_epoch(7), 1);
    assert_eq!(registry.try_claim_closes_for_epoch(7, 0, &mut claimed), 0);
    assert_eq!(registry.try_claim_closes_for_epoch(7, retry_delay_ns(1), &mut claimed), 1);
    assert_eq!(claimed[0].token, 12);
    registry.requeue_unpushed(claimed[0]);
    assert_eq!(registry.closing_in_flight, 0);
    assert_eq!(registry.closes.len(), 1);
    assert_eq!(registry.slots[claimed[0].index as usize].phase, Phase::Close);
}

#[test]
fn retire_stale_epochs_drops_old_lanes_and_tracks_exact_pending_counts() {
    let mut registry = Registry::<16>::new();
    registry.reserve(1, 7, 1).unwrap();
    registry.reserve(2, 7, 2).unwrap();
    registry.reserve(3, 7, 3).unwrap();
    registry.reserve(4, 8, 4).unwrap();
    registry.release(1).unwrap();
    registry.release(2).unwrap();
    registry.release(3).unwrap();
    registry.release(4).unwrap();
    assert!(registry.mixed_close_epochs);
    assert_eq!(registry.pending_close_count_for_epoch(7), 3);
    assert_eq!(registry.pending_close_count_for_epoch(8), 1);

    // Move slot 1 into Closing and slot 2 into Ack for epoch 7.
    let w1 = registry.claim(Phase::Close, 0, Some(7)).unwrap();
    let w2 = registry.claim(Phase::Close, 0, Some(7)).unwrap();
    registry.confirmed_close(w2);
    assert_eq!((w1.token, w2.token), (1, 2));
    assert_eq!(registry.pending_close_count_for_epoch(7), 2);
    assert_eq!(registry.pending_close_count_for_epoch(8), 1);

    assert_eq!(registry.retire_stale_epochs(8), 3);
    assert!(!registry.mixed_close_epochs);
    assert_eq!(registry.last_close_epoch, 8);
    assert_eq!(registry.pending_closes_total, 1);
    assert_eq!(registry.closing_in_flight, 0);
    assert_eq!(registry.acks.len(), 0);
    assert_eq!(registry.pending_close_count_for_epoch(7), 0);
    assert_eq!(registry.pending_close_count_for_epoch(8), 1);
    assert_eq!(registry.len, 1);
}
