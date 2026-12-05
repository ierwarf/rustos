//! The broker's view of vfsd's boot-volume ready snapshot.
//!
//! - **Owner:** one watcher thread owns the enrolled latch endpoint and the
//!   packed word below; the broker loop only reads the word.
//! - **Boundary:** the word is a cached copy of vfsd's verdict. It says only
//!   "the boot volume is mounted at `/` for the provider generation vfsd
//!   validated" or "it is not"; it never says why a launch failed.
//! - **Lifecycle:** enrol -> publish the word -> wake the broker when the epoch
//!   moved -> park on the latch -> enrol again. The word is stored before the
//!   wake, so the broker always reads the state that woke it.
//! - **Failure:** a refused enrolment leaves the feed not live; the broker then
//!   keeps the explicit failure backoff for launch retries (reported once)
//!   instead of waiting for an edge that cannot arrive. The watcher re-enrols on
//!   its own failure backoff.

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};

use rustos_svc_runtime::mount_ready::{Endpoint, Snapshot, Source, WaitError, Watch};
use rustos_svc_runtime::retry_backoff::Backoff;

const STATE_BITS: u64 = 2;
const STATE_MASK: u64 = (1 << STATE_BITS) - 1;
const NOT_LIVE: u64 = 0;
const LIVE_NOT_READY: u64 = 1;
const LIVE_READY: u64 = 2;

// timing(backoff): re-enrolment spacing after vfsd refused or failed a readiness enrolment, doubling to the cap; the readiness wait itself is event-driven
const ENROL_RETRY_INITIAL_MS: u64 = 100;
// timing(backoff): cap of the enrolment retry doubling above
const ENROL_RETRY_CAP_MS: u64 = 5_000;
/// The wait has no deadline of its own; every park is still bounded by the
/// watch's audit interval, which re-enrols.
const NO_DEADLINE_NS: u64 = u64::MAX / 2;

#[cfg(not(test))]
static WORD: AtomicU64 = AtomicU64::new(NOT_LIVE);

// Tests install verdicts with `set_for_test`; one process-wide word would let
// concurrently running tests overwrite each other's verdict.
#[cfg(test)]
thread_local! {
    static WORD: AtomicU64 = const { AtomicU64::new(NOT_LIVE) };
}

#[cfg(not(test))]
fn word_store(value: u64) {
    WORD.store(value, Ordering::Release);
}

#[cfg(not(test))]
fn word_load() -> u64 {
    WORD.load(Ordering::Acquire)
}

#[cfg(test)]
fn word_store(value: u64) {
    WORD.with(|w| w.store(value, Ordering::Release));
}

#[cfg(test)]
fn word_load() -> u64 {
    WORD.with(|w| w.load(Ordering::Acquire))
}

fn pack(epoch: u64, state: u64) -> u64 {
    (epoch << STATE_BITS) | state
}

fn publish(snapshot: Option<Snapshot>) {
    let word = match snapshot {
        None => NOT_LIVE,
        Some(s) if s.root_ready() => pack(s.epoch, LIVE_READY),
        Some(s) => pack(s.epoch, LIVE_NOT_READY),
    };
    word_store(word);
}

/// Test hook: install a verdict without a watcher thread.
#[cfg(test)]
pub(crate) fn set_for_test(snapshot: Option<Snapshot>) {
    publish(snapshot);
}

/// Whether the watcher currently holds a verdict from vfsd.
pub(crate) fn feed_live() -> bool {
    word_load() & STATE_MASK != NOT_LIVE
}

/// vfsd says the boot volume is mounted and ready.
pub(crate) fn root_ready() -> bool {
    word_load() & STATE_MASK == LIVE_READY
}

/// vfsd says the boot volume is not mounted for the current provider. False
/// when the feed is not live: no verdict is not a "not ready" verdict.
pub(crate) fn confirmed_not_ready() -> bool {
    word_load() & STATE_MASK == LIVE_NOT_READY
}

/// The epoch of the last published verdict (zero before the first).
pub(crate) fn epoch() -> u64 {
    word_load() >> STATE_BITS
}

/// Drive `watch` until `apply` breaks. `apply(Some)` receives each verdict
/// change, `apply(None)` a lost feed; `pause` is the failure backoff.
pub(crate) fn run<S: Source>(
    watch: &mut Watch<S>,
    mut apply: impl FnMut(Option<Snapshot>) -> ControlFlow<()>,
    mut pause: impl FnMut(u64),
) {
    let mut retry = Backoff::new(ENROL_RETRY_INITIAL_MS, ENROL_RETRY_CAP_MS);
    loop {
        let mut current = match watch.snapshot() {
            Ok(snapshot) => snapshot,
            Err(_) => {
                if apply(None).is_break() {
                    return;
                }
                pause(retry.next_delay_ms());
                continue;
            }
        };
        retry.reset();
        loop {
            if apply(Some(current)).is_break() {
                return;
            }
            let deadline = watch.now_ns().saturating_add(NO_DEADLINE_NS);
            match watch.wait_change(current.epoch, deadline) {
                Ok(next) => current = next,
                Err(WaitError::Deadline) => continue,
                Err(WaitError::Errno(_)) => {
                    if apply(None).is_break() {
                        return;
                    }
                    pause(retry.next_delay_ms());
                    break;
                }
            }
        }
    }
}

/// Start the watcher. Must run after the session endpoint is published: vfsd
/// admits subscribers by that service ownership.
pub(crate) fn start(wake: crate::wake::Wake) {
    let spawned = std::thread::Builder::new()
        .name("runtimed-volume-ready".into())
        .spawn(move || {
            let endpoint = match Endpoint::new() {
                Ok(endpoint) => endpoint,
                Err(errno) => {
                    crate::boot_line(&format!(
                        "runtimed: boot-volume readiness feed unavailable errno={errno}"
                    ));
                    return;
                }
            };
            let latch = endpoint.endpoint();
            let mut watch = Watch::new(endpoint);
            let mut last_epoch = None;
            let mut reported_loss = false;
            run(
                &mut watch,
                |snapshot| {
                    publish(snapshot);
                    match snapshot {
                        Some(s) => {
                            reported_loss = false;
                            if last_epoch != Some(s.epoch) {
                                last_epoch = Some(s.epoch);
                                wake.notify();
                            }
                        }
                        None => {
                            last_epoch = None;
                            if !std::mem::replace(&mut reported_loss, true) {
                                crate::boot_line(
                                    "runtimed: boot-volume readiness feed lost; launch retries use their failure backoff",
                                );
                            }
                            wake.notify();
                        }
                    }
                    ControlFlow::Continue(())
                },
                // timing(backoff): failed enrolment only; service publication
                // can end the backoff immediately through the existing latch.
                |ms| rustos_svc_runtime::ipc::park_on_notify(latch, ms),
            );
        });
    if spawned.is_err() {
        crate::boot_line("runtimed: boot-volume readiness watcher thread failed to start");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::VFS_MOUNT_READY_ROOT;
    use std::collections::VecDeque;

    struct Script {
        enrol: VecDeque<Result<Snapshot, i32>>,
        now: u64,
    }

    impl Source for Script {
        fn enrol(&mut self) -> Result<Snapshot, i32> {
            if self.enrol.len() > 1 { self.enrol.pop_front().unwrap() } else { self.enrol.front().cloned().unwrap() }
        }
        fn park(&mut self, timeout_ms: u64) {
            self.now += timeout_ms * 1_000_000;
        }
        fn now_ns(&self) -> u64 {
            self.now
        }
    }

    #[test]
    fn every_verdict_change_is_applied_in_order_and_a_lost_feed_is_reported() {
        let not_ready = Snapshot::new(1, 0, 1);
        let ready = Snapshot::new(2, VFS_MOUNT_READY_ROOT, 2);
        let revoked = Snapshot::new(3, 0, 3);
        let script = Script {
            enrol: VecDeque::from([Ok(not_ready), Ok(not_ready), Ok(ready), Ok(revoked), Err(13)]),
            now: 0,
        };
        let mut watch = Watch::new(script);
        let mut seen = Vec::new();
        let mut pauses = Vec::new();
        run(
            &mut watch,
            |s| {
                seen.push(s.map(|s| (s.epoch, s.root_ready())));
                if seen.len() == 5 { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
            },
            |ms| pauses.push(ms),
        );
        assert_eq!(
            seen,
            [Some((1, false)), Some((2, true)), Some((3, false)), None, None],
            "ready then revoked is two observable edges; a refused enrolment is a lost feed"
        );
        assert_eq!(pauses, [ENROL_RETRY_INITIAL_MS], "only the real error backs off");
    }

    #[test]
    fn the_packed_word_separates_no_verdict_from_not_ready() {
        publish(None);
        assert!(!feed_live() && !root_ready() && !confirmed_not_ready());
        publish(Some(Snapshot::new(7, 0, 1)));
        assert!(feed_live() && !root_ready() && confirmed_not_ready());
        assert_eq!(epoch(), 7);
        publish(Some(Snapshot::new(8, VFS_MOUNT_READY_ROOT, 1)));
        assert!(root_ready() && !confirmed_not_ready());
        assert_eq!(epoch(), 8);
        publish(None);
    }

    #[test]
    fn production_part_has_no_readiness_timer() {
        let production = include_str!("volume_ready.rs").split("#[cfg(test)]\nmod tests").next().unwrap();
        // Recovery backoff is interruptible by provider publication as well.
        assert!(!production.contains("thread::sleep"));
        assert!(production.contains("park_on_notify(latch, ms)"));
    }
}
