//! Lock-free startup and endpoint-publication state machine for vfsd's
//! boot-volume readiness watcher (`services/vfsd/src/volume_watch.rs`).
//!
//! - **Owner:** `volume_watch` owns the single static `WatchLauncher` and the
//!   exclusive static `WATCH_STACK`.
//! - **Boundary:** `core` only so the ring-proof lane runs this file verbatim
//!   (`formal/ring-proofs.d/w3_svc_volume_watch.tsv`).
//! - **Concurrency:** `started` CAS (`false -> true`, `AcqRel`/`Acquire`)
//!   admits at most one starter at a time. Once the watcher endpoint is
//!   created and configured, it is published with `Ordering::Release`. If
//!   thread creation fails, `started` is reset with `Ordering::Release` so the
//!   next retrying starter's `AcqRel` CAS observes the already-published
//!   endpoint and never creates a duplicate or aliases `WATCH_STACK`. Once
//!   thread creation succeeds, `started` remains `true` permanently.
//! - **Evidence:** `w3-svc-volume-watch-*` Loom/Shuttle proofs and the
//!   `w3-svc-volume-watch-endpoint-publish` / `w3-svc-volume-watch-retry-handoff`
//!   herd7 RC11 litmus pairs.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// timing(backoff): after a failed launch retry once per 32 service turns, not per request.
const RETRY_STRIDE: u32 = 32;
const EINVAL: i64 = 22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartAttempt {
    /// Watcher is already started (or a concurrent starter owns the window).
    AlreadyStarted,
    /// Retry attempt skipped by the attempt-stride throttle.
    Throttled,
    /// Watcher thread was spawned on the published endpoint.
    Started(u64),
    /// Endpoint setup or thread creation failed; `started` was released.
    Failed(i64),
}

/// Coordinates single-stack watcher startup and once-only endpoint publication.
pub struct WatchLauncher {
    endpoint: AtomicU64,
    started: AtomicBool,
    attempts: AtomicU32,
}

impl WatchLauncher {
    pub const fn new() -> Self {
        Self {
            endpoint: AtomicU64::new(0),
            started: AtomicBool::new(false),
            attempts: AtomicU32::new(0),
        }
    }

    /// Attempts to start the single watcher thread. `create_endpoint` is
    /// called at most once across retries once it returns a non-zero endpoint;
    /// `spawn` is called exclusively (never concurrently) and at most once
    /// successfully.
    pub fn ensure_started<C, S>(&self, create_endpoint: C, spawn: S) -> StartAttempt
    where
        C: FnOnce() -> Result<u64, i64>,
        S: FnOnce(u64) -> Result<(), i64>,
    {
        if self.started.load(Ordering::Relaxed) {
            return StartAttempt::AlreadyStarted;
        }
        if self.attempts.fetch_add(1, Ordering::Relaxed) % RETRY_STRIDE != 0 {
            return StartAttempt::Throttled;
        }
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return StartAttempt::AlreadyStarted;
        }
        let mut endpoint = self.endpoint.load(Ordering::Acquire);
        if endpoint == 0 {
            let created = match create_endpoint() {
                Ok(value) if value != 0 => value,
                Ok(_) => {
                    self.started.store(false, Ordering::Release);
                    return StartAttempt::Failed(EINVAL);
                }
                Err(errno) => {
                    self.started.store(false, Ordering::Release);
                    return StartAttempt::Failed(errno);
                }
            };
            // ORDERING: Release publishes endpoint initialization before
            // signalers or the watcher thread can observe the non-zero handle.
            self.endpoint.store(created, Ordering::Release);
            endpoint = created;
        }
        match spawn(endpoint) {
            Ok(()) => StartAttempt::Started(endpoint),
            Err(errno) => {
                // ORDERING: Release publishes `self.endpoint` (if created in
                // this attempt) to the next starter that wins `started` CAS.
                self.started.store(false, Ordering::Release);
                StartAttempt::Failed(errno)
            }
        }
    }

    /// Returns the published watcher endpoint for non-blocking signaling, or
    /// `None` if no endpoint has been published yet.
    pub fn signal_endpoint(&self) -> Option<u64> {
        // ORDERING: Acquire pairs with the Release publication in `ensure_started`.
        let endpoint = self.endpoint.load(Ordering::Acquire);
        (endpoint != 0).then_some(endpoint)
    }

    /// Returns the published watcher endpoint for the spawned watcher thread.
    pub fn watcher_endpoint(&self) -> u64 {
        self.endpoint.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_spawn_failure_reuses_published_endpoint() {
        let launcher = WatchLauncher::new();
        let mut creates = 0usize;
        let mut spawns = 0usize;

        let first = launcher.ensure_started(
            || {
                creates += 1;
                Ok(42)
            },
            |ep| {
                assert_eq!(ep, 42);
                spawns += 1;
                Err(38)
            },
        );
        assert_eq!(first, StartAttempt::Failed(38));
        assert_eq!(launcher.signal_endpoint(), Some(42));
        assert_eq!(creates, 1);
        assert_eq!(spawns, 1);

        // Next 31 attempts are throttled; 32nd retries and reuses endpoint 42.
        for _ in 0..31 {
            assert_eq!(
                launcher.ensure_started(|| unreachable!(), |_| unreachable!()),
                StartAttempt::Throttled
            );
        }
        let retry = launcher.ensure_started(
            || {
                creates += 1;
                Ok(99)
            },
            |ep| {
                assert_eq!(ep, 42);
                spawns += 1;
                Ok(())
            },
        );
        assert_eq!(retry, StartAttempt::Started(42));
        assert_eq!(creates, 1);
        assert_eq!(spawns, 2);
        assert_eq!(
            launcher.ensure_started(|| unreachable!(), |_| unreachable!()),
            StartAttempt::AlreadyStarted
        );
    }
}
