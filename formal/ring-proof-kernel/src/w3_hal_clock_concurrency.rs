//! Production cross-CPU TSC warp rendezvous and clocksource publication proofs
//! (`kernel/hal/src/arch/clock_protocol.rs`).
macro_rules! w3_hal_clock_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::w3_hal_clock::{
                SOURCE_HPET, SOURCE_INVARIANT_TSC, SOURCE_UNINITIALIZED, TscWarpRendezvous,
                nanos_mult_from_hz, promote_hpet_to_tsc, publish_hpet_source, publish_tsc_source,
                read_tsc_snapshot,
            };
            use $tool::sync::Arc;
            use $tool::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
            use $tool::thread;

            fn spin_wait_state(state: &AtomicU64, expected: u64) -> bool {
                while state.load(Ordering::Acquire) != expected {
                    thread::yield_now();
                }
                true
            }

            #[test]
            fn w3_hal_clock_tsc_warp_handoff_detects_skew_both_ways() {
                // Subcase A: shared monotonic clock -> strictly zero false positives.
                $run(|| {
                    let sync = Arc::new(TscWarpRendezvous::new());
                    let global_tsc = Arc::new(AtomicU64::new(100));
                    let ap_sync = sync.clone();
                    let ap_tsc = global_tsc.clone();
                    let ap = thread::spawn(move || {
                        while !ap_sync.participate(1, || {
                            thread::yield_now();
                            ap_tsc.fetch_add(1, Ordering::SeqCst)
                        }) {
                            thread::yield_now();
                        }
                    });
                    let bsp_tsc = global_tsc.clone();
                    let warp = sync.measure_with(
                        1,
                        || bsp_tsc.fetch_add(1, Ordering::SeqCst),
                        spin_wait_state,
                        |rendezvous, read_tsc| {
                            rendezvous.step(&mut *read_tsc);
                        },
                    );
                    ap.join().unwrap();
                    assert_eq!(warp, Some(0), "monotonic clock must never report warp");
                    assert!(sync.is_idle());
                });

                // Subcase B: AP trails BSP by 50 ticks -> BSP must observe warp >= 50.
                $run(|| {
                    let sync = Arc::new(TscWarpRendezvous::new());
                    let ap_sync = sync.clone();
                    let ap = thread::spawn(move || {
                        while !ap_sync.participate(1, || {
                            thread::yield_now();
                            150
                        }) {
                            thread::yield_now();
                        }
                    });
                    let warp = sync.measure_with(
                        1,
                        || 200,
                        spin_wait_state,
                        |_, _| {},
                    );
                    ap.join().unwrap();
                    assert!(
                        warp.is_some_and(|w| w >= 50),
                        "AP-behind-BSP warp missed: {warp:?}"
                    );
                    assert!(sync.is_idle());
                });

                // Subcase C: BSP trails AP by 80 ticks, even with zero window iterations
                // (models AP preempted during BSP's window, then final BSP step catches it).
                $run(|| {
                    let sync = Arc::new(TscWarpRendezvous::new());
                    let ap_sync = sync.clone();
                    let ap = thread::spawn(move || {
                        while !ap_sync.participate(1, || {
                            thread::yield_now();
                            200
                        }) {
                            thread::yield_now();
                        }
                    });
                    let mut bsp_step = 0u64;
                    let warp = sync.measure_with(
                        1,
                        || {
                            bsp_step += 1;
                            if bsp_step == 1 { 100 } else { 120 }
                        },
                        spin_wait_state,
                        |_, _| {},
                    );
                    ap.join().unwrap();
                    assert!(
                        warp.is_some_and(|w| w >= 80),
                        "BSP-behind-AP warp missed: {warp:?}"
                    );
                    assert!(sync.is_idle());
                });
            }

            #[test]
            fn w3_hal_clock_tsc_warp_blocks_ap_reentry_and_cross_ap_leak() {
                $run(|| {
                    let sync = Arc::new(TscWarpRendezvous::new());

                    // AP 1 joins its own rendezvous and immediately attempts a
                    // second `participate(1)` (modeling the OnlineParked loop)
                    // that races BSP finishing AP 1 and starting AP 2.
                    let ap1_sync = sync.clone();
                    let ap1 = thread::spawn(move || {
                        while !ap1_sync.participate(1, || {
                            thread::yield_now();
                            100
                        }) {
                            thread::yield_now();
                        }
                        let reentered = ap1_sync.participate(1, || 100);
                        assert!(!reentered, "AP 1 must not re-enter a closed or other-AP window");
                    });

                    let w1 = sync.measure_with(1, || 100, spin_wait_state, |_, _| {});

                    // AP 2 participates in the next rendezvous with a 40-tick warp behind BSP,
                    // while AP 1's re-entry attempt may still be in flight.
                    let ap2_sync = sync.clone();
                    let ap2 = thread::spawn(move || {
                        while !ap2_sync.participate(2, || {
                            thread::yield_now();
                            160
                        }) {
                            thread::yield_now();
                        }
                    });
                    let w2 = sync.measure_with(2, || 200, spin_wait_state, |_, _| {});

                    ap1.join().unwrap();
                    ap2.join().unwrap();
                    assert_eq!(w1, Some(0));
                    assert!(
                        w2.is_some_and(|w| w >= 40),
                        "AP 1 re-entry corrupted AP 2's warp measurement: {w2:?}"
                    );
                    assert!(sync.is_idle());
                });
            }

            #[test]
            fn w3_hal_clock_tsc_warp_timeout_cancel_is_fail_closed() {
                $run(|| {
                    let sync = Arc::new(TscWarpRendezvous::new());
                    let ap1_sync = sync.clone();
                    // AP 1 tries to participate once, racing BSP's immediate join timeout.
                    let ap1 = thread::spawn(move || {
                        ap1_sync.participate(1, || {
                            thread::yield_now();
                            100
                        })
                    });

                    // Join wait times out immediately (returns false on first check),
                    // while exit wait (if AP 1 won the race) drains AP 1 cleanly.
                    let mut saw_first_wait = false;
                    let w1 = sync.measure_with(
                        1,
                        || 200,
                        |state, expected| {
                            if !saw_first_wait {
                                saw_first_wait = true;
                                false
                            } else {
                                spin_wait_state(state, expected)
                            }
                        },
                        |_, _| {},
                    );
                    let _ap1_joined = ap1.join().unwrap();
                    assert_eq!(w1, None, "timed-out rendezvous must fail closed");
                    assert!(
                        sync.is_idle(),
                        "cancelled or drained timeout must leave rendezvous IDLE"
                    );

                    // Next AP's rendezvous must succeed cleanly with exact warp detection.
                    let ap2_sync = sync.clone();
                    let ap2 = thread::spawn(move || {
                        while !ap2_sync.participate(2, || {
                            thread::yield_now();
                            170
                        }) {
                            thread::yield_now();
                        }
                    });
                    let w2 = sync.measure_with(2, || 200, spin_wait_state, |_, _| {});
                    ap2.join().unwrap();
                    assert!(
                        w2.is_some_and(|w| w >= 30),
                        "subsequent rendezvous after timeout must stay exact: {w2:?}"
                    );
                });
            }

            #[test]
            fn w3_hal_clock_source_publication_and_promotion_not_torn() {
                // Direct TSC publication.
                $run(|| {
                    let source = Arc::new(AtomicU8::new(SOURCE_UNINITIALIZED));
                    let tsc_hz = Arc::new(AtomicU64::new(0));
                    let tsc_mult = Arc::new(AtomicU64::new(0));
                    let tsc_base = Arc::new(AtomicU64::new(0));

                    let w_source = source.clone();
                    let w_hz = tsc_hz.clone();
                    let w_mult = tsc_mult.clone();
                    let w_base = tsc_base.clone();
                    let writer = thread::spawn(move || {
                        let hz = 2_500_000_000_u64;
                        w_hz.store(hz, Ordering::Relaxed);
                        w_mult.store(nanos_mult_from_hz(hz), Ordering::Relaxed);
                        publish_tsc_source(&w_source, &w_base, 0x1234_5678);
                    });

                    if let Some(snap) = read_tsc_snapshot(&source, &tsc_hz, &tsc_mult, &tsc_base) {
                        assert_eq!(snap.hz, 2_500_000_000);
                        assert_eq!(snap.base, 0x1234_5678);
                        assert_eq!(snap.mult, nanos_mult_from_hz(2_500_000_000));
                    }
                    writer.join().unwrap();
                    assert_eq!(source.load(Ordering::Acquire), SOURCE_INVARIANT_TSC);
                });

                // HPET -> TSC SMP promotion.
                $run(|| {
                    let source = Arc::new(AtomicU8::new(SOURCE_UNINITIALIZED));
                    let hpet_base = Arc::new(AtomicU64::new(0));
                    let hpet_period = Arc::new(AtomicU64::new(0));
                    let hpet_mult = Arc::new(AtomicU64::new(0));
                    let hpet_counter = Arc::new(AtomicU64::new(0));
                    let tsc_hz = Arc::new(AtomicU64::new(0));
                    let tsc_mult = Arc::new(AtomicU64::new(0));
                    let tsc_base = Arc::new(AtomicU64::new(0));

                    let hz = 2_000_000_000_u64;
                    tsc_hz.store(hz, Ordering::Relaxed);
                    tsc_mult.store(nanos_mult_from_hz(hz), Ordering::Relaxed);
                    publish_hpet_source(
                        &source,
                        &hpet_base,
                        &hpet_period,
                        &hpet_mult,
                        &hpet_counter,
                        0xfed0_0000,
                        100_000_000,
                        10,
                    );
                    assert_eq!(source.load(Ordering::Acquire), SOURCE_HPET);

                    let p_source = source.clone();
                    let p_hz = tsc_hz.clone();
                    let p_base = tsc_base.clone();
                    let promoter = thread::spawn(move || {
                        promote_hpet_to_tsc(&p_source, &p_hz, &p_base, 0, || 5_000, || 100_000)
                    });

                    if let Some(snap) = read_tsc_snapshot(&source, &tsc_hz, &tsc_mult, &tsc_base) {
                        assert_eq!(snap.hz, hz);
                        assert_eq!(snap.base, 90_000);
                        assert_eq!(snap.mult, nanos_mult_from_hz(hz));
                    }
                    assert_eq!(promoter.join().unwrap(), Some(hz));
                    // Second promotion must be rejected (one-way upgrade).
                    assert_eq!(
                        promote_hpet_to_tsc(&source, &tsc_hz, &tsc_base, 0, || 6_000, || 200_000),
                        None
                    );
                });
            }
        }
    };
}

w3_hal_clock_cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.check(f);
});
w3_hal_clock_cases!(shuttle_case, shuttle, shuttle_src, |f| {
    shuttle::check_random(f, 500)
});
