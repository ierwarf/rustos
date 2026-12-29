//! Block transport submodule: block transport unit tests.
//!
//! - **Owner:** `vfsd` owns its client-side block transport, staging slots, and
//!   cache-invalidation tracking against `storaged`.
//! - **Boundary:** All `storaged` IPC replies, generations, byte counts, and
//!   stage handles are untrusted and checked before trusting data or retrying.
//! - **Lifecycle:** Stages are lazily created and registered per generation;
//!   uncertain write failures latch `uncertain_batch` to prevent stale replay.
//! - **Concurrency:** Write staging uses `try_lock` (never spinning across
//!   IPC); read staging uses generation-bound slot guards.
//! - **Failure:** Ambiguous or timed-out mutations fail closed without blind
//!   retry to a replacement provider; transient readiness returns `EAGAIN`.
//! - **Forbidden:** Unchecked reply slices, replaying uncertain writes, or
//!   sharing mutable staging buffers across overlapping IPC calls.
//! - **Evidence:** `block::tests`, `DvmVolumeIo`, and `DvmReadCache`.

use super::*;

#[test]
fn ambiguous_write_is_never_submitted_to_a_replacement() {
    let cache = AtomicU64::new(5);
    let calls = core::cell::Cell::new(0);
    for errno in [110, 32, 9] {
        cache.store(5, Ordering::Relaxed);
        let result = submit_storage_mutation_once(&cache, 5, || {
            calls.set(calls.get() + 1);
            // Simulate concurrent publication of a new endpoint while the
            // previous mutation is still awaiting its reply.
            cache.store(9, Ordering::Relaxed);
            -i64::from(errno)
        });
        assert_eq!(result, Err(errno));
        assert_eq!(cache.load(Ordering::Relaxed), 9);
    }
    assert_eq!(calls.get(), 3);
    cache.store(5, Ordering::Relaxed);
    assert_eq!(submit_storage_mutation_once(&cache, 5, || -110), Err(110));
    assert_eq!(cache.load(Ordering::Relaxed), 0);
    for transient in [28, 11] {
        cache.store(5, Ordering::Relaxed);
        assert_eq!(
            submit_storage_mutation_once(&cache, 5, || -i64::from(transient)),
            Err(transient)
        );
        assert_eq!(
            cache.load(Ordering::Relaxed),
            5,
            "transient IPC admission error {transient} must keep cached endpoint"
        );
    }
}

#[test]
fn storage_requests_are_versioned_and_target_storaged() {
    let request = storage_request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK);
    assert_eq!(request.header.version, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION);
    assert_eq!(request.header.protocol, COMMERCIAL_MAX_PROTOCOL_STORAGED);
    assert_eq!(request.payload_len, 0);
}

#[test]
fn bulk_read_chunk_is_block_aligned_and_strictly_inside_inline_capacity() {
    let block_size = 4096;
    let max_blocks = STORAGED_BULK_READ_PAYLOAD_CAPACITY / block_size;
    assert_eq!(max_blocks, 15);
    assert_eq!(max_blocks * block_size, 60 * 1024);
    assert!(max_blocks * block_size <= STORAGED_BULK_READ_PAYLOAD_CAPACITY);
    assert!((max_blocks + 1) * block_size > STORAGED_BULK_READ_PAYLOAD_CAPACITY);
}

#[test]
fn bulk_cooperative_yield_batches_four_inline_replies() {
    let inline = 60 * 1024;
    let (after_one, yielded) =
        cooperative_bulk_yield_state(inline, BULK_COOPERATIVE_YIELD_BYTES);
    assert_eq!(after_one, inline);
    assert!(!yielded);

    let (after_four, yielded) =
        cooperative_bulk_yield_state(inline * 4, BULK_COOPERATIVE_YIELD_BYTES);
    assert_eq!(after_four, inline * 4);
    assert!(!yielded);

    let (remainder, yielded) =
        cooperative_bulk_yield_state(inline * 5, BULK_COOPERATIVE_YIELD_BYTES);
    assert_eq!(remainder, inline * 5 - BULK_COOPERATIVE_YIELD_BYTES);
    assert!(yielded);
}

#[test]
fn only_startup_storage_absence_is_diagnostic_rate_limited() {
    assert!(is_transient_storage_not_ready(EAGAIN));
    assert!(is_transient_storage_not_ready(ENODEV));
    assert!(is_transient_storage_not_ready(ENOSYS));
    assert!(!is_transient_storage_not_ready(EIO));
}

#[test]
fn bulk_read_eagain_backoff_is_bounded_and_respects_wait_end() {
    assert_eq!(bulk_read_eagain_backoff_ms(0, 0, 100_000_000), Some(1));
    assert_eq!(bulk_read_eagain_backoff_ms(1, 0, 100_000_000), Some(1));
    assert_eq!(bulk_read_eagain_backoff_ms(2, 0, 100_000_000), Some(2));
    assert_eq!(bulk_read_eagain_backoff_ms(4, 0, 100_000_000), Some(4));
    assert_eq!(bulk_read_eagain_backoff_ms(8, 0, 100_000_000), Some(8));
    assert_eq!(bulk_read_eagain_backoff_ms(8, 0, 3_000_000), Some(3));
    assert_eq!(bulk_read_eagain_backoff_ms(1, 0, 500_000), None);
    assert_eq!(bulk_read_eagain_backoff_ms(1, 100, 100), None);
    assert_eq!(
        bulk_read_eagain_backoff_ms(BULK_READ_EAGAIN_MAX_RETRIES, 0, 100_000_000),
        None
    );
}

#[test]
fn read_stage_slots_are_disjoint_and_exclusive() {
    let mut backing = alloc::vec![0_u8; STORAGED_READ_STAGE_BYTES];
    let stage = alloc::sync::Arc::new(ReadStage::new_for_test(backing.as_mut_ptr(), 7));
    let mut claimed = alloc::vec::Vec::with_capacity(STORAGED_READ_STAGE_SLOTS);
    for index in 0..STORAGED_READ_STAGE_SLOTS {
        let slot = stage.try_claim_slot().expect("stage slot");
        assert_eq!(slot.offset(), index * STORAGED_READ_STAGE_SLOT_BYTES);
        claimed.push(slot);
    }
    assert!(stage.try_claim_slot().is_none(), "all stage slots claimed");
    let s0 = claimed.remove(0);
    drop(s0);
    let s0_reused = stage.try_claim_slot().expect("released slot reusable");
    assert_eq!(s0_reused.offset(), 0);
    drop(s0_reused);
    drop(claimed);
    // Prevent Drop from unmapping the Vec-backed test slice.
    let mut owned = alloc::sync::Arc::try_unwrap(stage).ok().expect("unique");
    owned.clear_base_for_test();
}
