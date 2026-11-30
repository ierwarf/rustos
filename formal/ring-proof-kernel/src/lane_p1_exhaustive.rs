//! Exhaustive-enumeration tests of lane_p1.
//!
//! Single-threaded replays over the verbatim (`kv`) copies of the production
//! files, compared against an abstract model after every step.

use crate::lane_p1::kv::p1_child_signals::ChildSignals;
use core::sync::atomic::Ordering;

/// For epochs around the `u32` wrap and up to four bumps between a snapshot and
/// the wait, the wait parks exactly when no bump happened since the snapshot
/// (a count that is a multiple of 2^32 cannot occur within four bumps), on
/// both words, and parks on exactly the snapshotted value.
#[test]
fn child_signals_decisions_hold_across_epoch_wraparound() {
    for start in [0u32, 1, u32::MAX - 4, u32::MAX - 1, u32::MAX] {
        for bumps in 0..=4u32 {
            for exit_word in [true, false] {
                let signals = ChildSignals::new();
                let word = if exit_word { &signals.exits } else { &signals.spawns };
                word.store(start, Ordering::Relaxed);
                let seen = if exit_word { signals.exit_epoch() } else { signals.spawn_epoch() };
                assert_eq!(seen, start);
                for _ in 0..bumps {
                    if exit_word {
                        signals.publish_exit(|_| {});
                    } else {
                        signals.announce_spawn(|_| {});
                    }
                }
                assert_eq!(word.load(Ordering::Relaxed), start.wrapping_add(bumps));
                let mut parked_on = None;
                let record = |_: &core::sync::atomic::AtomicU32, expected: u32, _: u64| {
                    parked_on = Some(expected);
                };
                if exit_word {
                    signals.wait_exit(seen, 1, record);
                } else {
                    signals.wait_spawn(seen, 1, record);
                }
                assert_eq!(parked_on.is_some(), bumps == 0, "start={start} bumps={bumps}");
                if let Some(expected) = parked_on {
                    assert_eq!(expected, start);
                }
            }
        }
    }
}
