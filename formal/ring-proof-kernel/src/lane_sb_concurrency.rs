//! loom and shuttle tests of the store-buffering sweep (`lane_sb`).
//!
//! Both findings are model-level defects: the shipped x86-64 instructions
//! (a locked RMW between the store and the load) already order the accesses,
//! but the Rust memory model does not, and the code relies on "the CAS is a
//! full barrier". Each shape has two tests:
//!
//! - `*_weak_*`: the production orderings (Release/AcqRel/Acquire), loom only.
//!   loom exhausts the schedules and must find the lost interleaving, so the
//!   test is `should_panic`. The same body under shuttle would pass (shuttle is
//!   sequentially consistent) and therefore proves nothing; it is not run.
//! - `*_fixed_*`: the proposed orderings (a `fence(SeqCst)` pair, or SeqCst
//!   flags). loom models `fence(SeqCst)` as strongly as the C++ fence rule
//!   needs, so the fence-based fix runs under loom and shuttle; a SeqCst-only
//!   fix needs the single total order and is shuttle-only (loom 0.7 treats
//!   SeqCst as acquire/release).

use crate::lane_sb::lv as loom_src;
use crate::lane_sb::sv as shuttle_src;
use crate::ring3_concurrency::{loom_run, shuttle_run};

/// R1 - input-ring consumer-wake handshake with the L0 producer.
///
/// Producer half (`libs/driver-domain-host`, `push_input_frame`): store the
/// producer cursor, `fence(SeqCst)`, load the consumer wake generation, ring
/// the doorbell when it changed. Consumer half (`dvm_ring::arm_consumer_wake`,
/// then the broker's `has_pending_records` recheck): `AcqRel` CAS raising the
/// wake generation, then an `Acquire` load of the producer cursor. Neither
/// side may miss the other: either the producer rings or the recheck sees the
/// record. A protocol model: `dvm_ring.rs` depends on the whole kernel and is
/// not extractable, so its ordering constants are pinned by `mirror` rows.
macro_rules! sb_input_ring {
    ($tool:ident, $consumer_fence:expr) => {{
        use $tool::sync::atomic::{fence, AtomicU64, Ordering};
        use $tool::sync::Arc;
        use $tool::thread;
        let cursor = Arc::new(AtomicU64::new(0));
        let generation = Arc::new(AtomicU64::new(0));
        let producer = {
            let (cursor, generation) = (cursor.clone(), generation.clone());
            thread::spawn(move || {
                // ORDERING: model of `store_shared_u64(PRODUCER, Release)`.
                cursor.store(1, Ordering::Release);
                // ORDERING: model of the producer's `fence(SeqCst)`.
                fence(Ordering::SeqCst);
                // ORDERING: model of the Acquire load of the wake generation.
                generation.load(Ordering::Acquire) != 0
            })
        };
        // ORDERING: model of `raise_shared_u64` (`AcqRel` CAS, shared_control_update_order).
        let _ = generation.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
        if $consumer_fence {
            // ORDERING: the proposed consumer-side fence between arm and recheck.
            fence(Ordering::SeqCst);
        }
        // ORDERING: model of the recheck's Acquire load of the producer cursor.
        let sees_record = cursor.load(Ordering::Acquire) != 0;
        let rang = producer.join().unwrap();
        assert!(rang || sees_record, "input ring: arm and doorbell both missed the record");
    }};
}

/// R2 - GUI-DVM `revoke_transport` racing `service_gpu_epoch_reset_locked`,
/// over the real `TransportLifecycle`.
///
/// Revoker: `TRANSPORT_REVOKED.store(Release)`, `request_drain`,
/// `GPU_EPOCH_RESET_PENDING.store(Release)`. Resetter (holds the reset guard,
/// lifecycle already `Draining`): `finish_drain`, `TRANSPORT_REVOKED` check,
/// `activate`, `TRANSPORT_REVOKED` re-check, `PENDING` check; each hit drains
/// again. Invariant: once the revoke flag is published, no schedule ends with
/// the lifecycle Active (revoked transport still admitting claims).
macro_rules! sb_revoke_reset {
    ($tool:ident, $src:ident, $order:expr, $strict:expr) => {{
        use $src::sb_transport::TransportLifecycle;
        use $tool::sync::atomic::{AtomicBool, Ordering};
        use $tool::sync::Arc;
        use $tool::thread;
        let lifecycle = Arc::new(TransportLifecycle::detached());
        assert!(lifecycle.activate(1));
        lifecycle.request_drain();
        let revoked = Arc::new(AtomicBool::new(false));
        let pending = Arc::new(AtomicBool::new(false));
        let resetter = {
            let (lifecycle, revoked, pending) = (lifecycle.clone(), revoked.clone(), pending.clone());
            thread::spawn(move || {
                let order: (Ordering, Ordering) = $order;
                assert_eq!(lifecycle.finish_drain(), Some(1));
                if revoked.load(order.1) {
                    return;
                }
                if $strict {
                    // The production caller asserts the activation succeeded.
                    assert!(lifecycle.activate(2), "gui-dvm lifecycle failed to activate replacement epoch");
                } else if !lifecycle.activate(2) {
                    // A revoke closed the epoch between begin and commit.
                    return;
                }
                if revoked.load(order.1) || pending.load(order.1) {
                    lifecycle.request_drain();
                    let _ = lifecycle.finish_drain();
                }
            })
        };
        let order: (Ordering, Ordering) = $order;
        revoked.store(true, order.0);
        lifecycle.request_drain();
        pending.store(true, order.0);
        resetter.join().unwrap();
        assert!(
            lifecycle.try_claim(1).is_none() && lifecycle.try_claim(2).is_none(),
            "revoked transport left Active by the epoch reset"
        );
    }};
}

#[cfg(test)]
mod loom_weak {
    use super::*;

    #[test]
    #[should_panic(expected = "arm and doorbell both missed")]
    fn input_ring_weak_arm_loses_the_record() {
        loom_run(|| sb_input_ring!(loom, false));
    }

    #[test]
    #[should_panic(expected = "revoked transport left Active")]
    fn gpu_revoke_weak_reset_leaves_revoked_transport_active() {
        loom_run(|| sb_revoke_reset!(loom, loom_src, (Ordering::Release, Ordering::Acquire), false));
    }
}

macro_rules! sb_fixed {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        #[cfg(test)]
        mod $name {
            use super::*;

            /// The consumer fence pairs with the producer fence (C++ fence-fence
            /// rule): the arm or the record is always seen.
            #[test]
            fn input_ring_fenced_arm_never_misses_the_record() {
                $run(|| sb_input_ring!($tool, true));
            }
        }
    };
}

sb_fixed!(loom_fixed, loom, loom_src, loom_run);
sb_fixed!(shuttle_fixed, shuttle, shuttle_src, shuttle_run);

/// SeqCst flags and lifecycle reads need the total order: shuttle only.
#[cfg(test)]
mod shuttle_sc {
    use super::*;

    #[test]
    fn gpu_revoke_seqcst_reset_never_leaves_revoked_transport_active() {
        shuttle_run(|| {
            sb_revoke_reset!(shuttle, shuttle_src, (Ordering::SeqCst, Ordering::SeqCst), false)
        });
    }
}

/// The production resetter asserts `activate` succeeded, but `revoke_transport`
/// calls `request_drain` without the reset guard: a drain landing between
/// `activate_begin` and `commit` makes `activate` return false, and the
/// assertion panics the kernel. Reachable with sequentially consistent memory.
#[cfg(test)]
mod shuttle_activation {
    use super::*;

    #[test]
    #[should_panic(expected = "failed to activate replacement epoch")]
    fn gpu_reset_activation_assert_fires_under_concurrent_revoke() {
        shuttle_run(|| {
            sb_revoke_reset!(shuttle, shuttle_src, (Ordering::SeqCst, Ordering::SeqCst), true)
        });
    }
}
