//! The two wake words of initd's child supervision.
//!
//! - **Owner:** `child_events::ChildHub` owns the one instance; this module owns
//!   only the epoch protocol, so it is testable and provable on the host
//!   (`formal/ring-proofs.d/p1.tsv`, `p1-child-signals-*`).
//! - **Boundary:** two futex words and no data. The exit records themselves
//!   live under the hub's lock; a word only says "something changed since you
//!   last looked". It does no syscall: the caller passes how to park and wake.
//! - **Lifecycle:** each word is a wrapping epoch. A producer publishes its data
//!   first, then bumps the epoch and wakes; a sleeper reads the epoch *before*
//!   it looks at the data and parks only while the epoch is still the one it
//!   read.
//! - **Concurrency:** park is compare-then-sleep inside the kernel against a
//!   waker that changed the word first, so a bump landing between the sleeper's
//!   data check and its park makes the park return at once. Release on the bump
//!   and Acquire on the epoch read make the producer's data visible to a sleeper
//!   that observed the new epoch. No total order between different words is
//!   needed.
//! - **Failure:** a wake with no sleeper costs one wasted syscall; a stale
//!   epoch costs one spurious pass, never a missed event. A sleeper that gives
//!   up on its own deadline loses nothing: epochs are not consumed.
//! - **Forbidden:** parking without having read the epoch before the data check,
//!   bumping before the data is published, and treating a returned park as proof
//!   that data exists.
//! - **Evidence:** `child_events` host tests and the p1 ring proofs.

use core::sync::atomic::{AtomicU32, Ordering};

pub(crate) struct ChildSignals {
    /// Bumped once per published child exit.
    exits: AtomicU32,
    /// Bumped once per announced child spawn.
    spawns: AtomicU32,
}

impl ChildSignals {
    pub(crate) const fn new() -> Self {
        Self { exits: AtomicU32::new(0), spawns: AtomicU32::new(0) }
    }

    /// The supervisor's snapshot. Read it before consuming the exit records.
    pub(crate) fn exit_epoch(&self) -> u32 {
        // ORDERING: Acquire pairs with the Release bump in `publish_exit`, so a
        // supervisor that sees the new epoch also sees the pushed record.
        self.exits.load(Ordering::Acquire)
    }

    /// Announces one exit record the caller already pushed.
    pub(crate) fn publish_exit(&self, wake: impl FnOnce(&AtomicU32)) {
        // ORDERING: Release publishes the record pushed before this bump.
        self.exits.fetch_add(1, Ordering::Release);
        wake(&self.exits);
    }

    /// Parks the supervisor unless an exit was published since `seen`.
    pub(crate) fn wait_exit(
        &self,
        seen: u32,
        timeout_ns: u64,
        park: impl FnOnce(&AtomicU32, u32, u64),
    ) {
        if self.exit_epoch() == seen {
            park(&self.exits, seen, timeout_ns);
        }
    }

    /// The reaper's snapshot. Read it before the blocking `wait4`.
    pub(crate) fn spawn_epoch(&self) -> u32 {
        // ORDERING: Acquire pairs with the Release bump in `announce_spawn`;
        // the child exists before the epoch changes.
        self.spawns.load(Ordering::Acquire)
    }

    /// Announces one child the caller has already created.
    pub(crate) fn announce_spawn(&self, wake: impl FnOnce(&AtomicU32)) {
        // ORDERING: Release publishes the child created before this bump.
        self.spawns.fetch_add(1, Ordering::Release);
        wake(&self.spawns);
    }

    /// Parks the reaper unless a spawn was announced since `seen`.
    pub(crate) fn wait_spawn(
        &self,
        seen: u32,
        timeout_ns: u64,
        park: impl FnOnce(&AtomicU32, u32, u64),
    ) {
        if self.spawn_epoch() == seen {
            park(&self.spawns, seen, timeout_ns);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bump_after_the_snapshot_prevents_the_park() {
        let signals = ChildSignals::new();
        let seen = signals.exit_epoch();
        signals.publish_exit(|_| {});
        signals.wait_exit(seen, 1, |_, _, _| panic!("must not park after a publish"));
    }

    #[test]
    fn an_unchanged_epoch_parks_on_exactly_the_snapshot() {
        let signals = ChildSignals::new();
        let seen = signals.spawn_epoch();
        let mut parked = false;
        signals.wait_spawn(seen, 7, |word, expected, timeout| {
            parked = true;
            assert_eq!((word.load(Ordering::Relaxed), expected, timeout), (seen, seen, 7));
        });
        assert!(parked);
    }

    #[test]
    fn the_two_words_are_independent() {
        let signals = ChildSignals::new();
        let (exits, spawns) = (signals.exit_epoch(), signals.spawn_epoch());
        signals.announce_spawn(|_| {});
        signals.wait_exit(exits, 1, |_, _, _| {});
        signals.wait_spawn(spawns, 1, |_, _, _| panic!("spawn epoch moved"));
    }
}
