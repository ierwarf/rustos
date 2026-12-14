//! Stream B: the anonymous pager's frame-shortage episode word.
//!
//! Every faulting CPU decides from the episode start it read, and the frame
//! supply recovering clears that start. The production source
//! (`pager/shortage.rs`) publishes a decision only if the start is still the
//! value it was computed from; these tests run it against a concurrent recovery
//! and against a concurrent second fault.

const STEP_NS: u64 = 190_000_000;
const START: u64 = 1_000;

macro_rules! b_pager_shortage_tests {
    ($name:ident, $tool:ident, $variant:ident, $run:path) => {
        mod $name {
            use super::{START, STEP_NS};
            use crate::lane_b_pager::$variant::b_pager_geometry::FRAME_SHORTAGE_GRACE_NS;
            use crate::lane_b_pager::$variant::b_pager_shortage::ShortageEpisode;
            use $tool::sync::Arc;
            use $tool::thread;

            /// An episode that has been open for 1.9 s with a fault every 190 ms,
            /// so the next fault is inside the 250 ms gap and 100 ms short of the
            /// 2 s grace.
            fn open_episode() -> Arc<ShortageEpisode> {
                let episode = Arc::new(ShortageEpisode::new());
                for step in 0..=10 {
                    let (since, within) = episode.record_empty_supply(START + step * STEP_NS);
                    assert_eq!(since, START);
                    assert!(within);
                }
                episode
            }

            #[test]
            fn b_pager_shortage_recovery_is_not_undone() {
                $run(|| {
                    let episode = open_episode();
                    let fault = {
                        let episode = episode.clone();
                        thread::spawn(move || episode.record_empty_supply(START + 10 * STEP_NS + 50_000_000))
                    };
                    let recovery = {
                        let episode = episode.clone();
                        thread::spawn(move || episode.recovered())
                    };
                    let (_, within) = fault.join().unwrap();
                    assert!(within, "a fault inside the grace was refused");
                    recovery.join().unwrap();
                    // The frame supply recovered and ran dry again 150 ms after the
                    // last fault: a new episode with its whole grace, however the
                    // recovery interleaved with the earlier fault.
                    let (since, within) = episode.record_empty_supply(START + 10 * STEP_NS + 200_000_000);
                    assert!(
                        within,
                        "recovery was undone: the new shortage continued the old episode from {since}"
                    );
                });
            }

            #[test]
            fn b_pager_shortage_concurrent_faults_keep_one_episode() {
                $run(|| {
                    let episode = Arc::new(ShortageEpisode::new());
                    let first = START + 1_000_000;
                    let second = first + 100_000_000;
                    let a = {
                        let episode = episode.clone();
                        thread::spawn(move || episode.record_empty_supply(first))
                    };
                    let b = {
                        let episode = episode.clone();
                        thread::spawn(move || episode.record_empty_supply(second))
                    };
                    for (since, within) in [a.join().unwrap(), b.join().unwrap()] {
                        assert!(since == first || since == second, "episode start {since} was never a fault time");
                        assert!(within);
                    }
                    let (since, within) = episode.record_empty_supply(second + 100_000_000);
                    assert!(since == first || since == second);
                    assert!(within);
                });
            }

            #[test]
            fn b_pager_shortage_exhaustion_refuses_concurrent_faults() {
                $run(|| {
                    let episode = open_episode();
                    // Real exhaustion: the supply stayed empty past the grace, with
                    // faults arriving inside the gap all the way. Every fault that
                    // decides now must be refused, whatever the interleaving.
                    let mut now = START + 10 * STEP_NS;
                    while now - START < FRAME_SHORTAGE_GRACE_NS {
                        now += STEP_NS;
                        let _ = episode.record_empty_supply(now);
                    }
                    let faults = [1_u64, 2].map(|extra| {
                        let episode = episode.clone();
                        let at = now + extra * 1_000_000;
                        thread::spawn(move || episode.record_empty_supply(at))
                    });
                    for fault in faults {
                        let (since, within) = fault.join().unwrap();
                        assert_eq!(since, START, "an exhausted episode was restarted");
                        assert!(!within, "a fault past the grace was retried");
                    }
                });
            }
        }
    };
}

b_pager_shortage_tests!(loom_b_pager_shortage, loom, lv, crate::ring3_concurrency::loom_run);
b_pager_shortage_tests!(shuttle_b_pager_shortage, shuttle, sv, crate::ring3_concurrency::shuttle_run);
