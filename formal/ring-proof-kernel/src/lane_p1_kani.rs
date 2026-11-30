//! Kani harnesses of lane_p1 over the verbatim `lane_p1::kv` copies.
use core::sync::atomic::Ordering;

use crate::lane_p1::kv::p1_child_signals::ChildSignals;

/// From any epoch, a publish moves it by exactly one (wrapping): a wait with
/// the pre-publish snapshot never parks, and a wait with the current snapshot
/// parks on exactly that value.
#[kani::proof]
fn child_signals_park_exactly_when_the_epoch_is_unchanged() {
    let start: u32 = kani::any();
    let signals = ChildSignals::new();
    signals.exits.store(start, Ordering::Relaxed);
    let before = signals.exit_epoch();
    assert!(before == start);
    signals.publish_exit(|_| {});
    assert!(signals.exit_epoch() == start.wrapping_add(1));
    let mut parked = false;
    signals.wait_exit(before, 1, |_, _, _| parked = true);
    assert!(!parked);
    let now = signals.exit_epoch();
    let mut parked_on = None;
    signals.wait_exit(now, 1, |_, expected, _| parked_on = Some(expected));
    assert!(parked_on == Some(start.wrapping_add(1)));
    kani::cover!(start == u32::MAX);
}

/// The two words are separate: a spawn never moves the exit epoch and an exit
/// never moves the spawn epoch.
#[kani::proof]
fn child_signals_exit_and_spawn_words_do_not_alias() {
    let exits: u32 = kani::any();
    let spawns: u32 = kani::any();
    let signals = ChildSignals::new();
    signals.exits.store(exits, Ordering::Relaxed);
    signals.spawns.store(spawns, Ordering::Relaxed);
    signals.announce_spawn(|_| {});
    assert!(signals.exit_epoch() == exits);
    assert!(signals.spawn_epoch() == spawns.wrapping_add(1));
    signals.publish_exit(|_| {});
    assert!(signals.exit_epoch() == exits.wrapping_add(1));
    assert!(signals.spawn_epoch() == spawns.wrapping_add(1));
    kani::cover!(exits == u32::MAX && spawns == u32::MAX);
}
