//! The broker loop's wake handle.
//!
//! - **Owner:** `main` binds it once, to the session endpoint the loop parks
//!   on; every producer thread only holds a clone.
//! - **Boundary:** it carries no data. A producer queues its result on its own
//!   channel *first* and only then calls [`Wake::notify`]; the loop reads the
//!   channel, never the notification.
//! - **Lifecycle:** notifications coalesce into one latched bit in the kernel,
//!   so a burst of completions costs the loop one early return, not one each.
//! - **Failure:** a lost notification costs at most the loop's backstop wait
//!   ([`crate::IDLE_BACKSTOP`]), never a lost result, because the result is in
//!   the channel and every turn drains the channels before it parks.
//!
//! # Why the loop has exactly one wait point
//! Everything the broker must react to arrives on one of four paths: an IPC
//! request, a socket becoming ready, a worker finishing, or a deadline. The
//! first is the endpoint itself. The kernel's bounded receive ends on a
//! request or its deadline, so the other two were discovered by shortening that
//! deadline to a polling interval. `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY` lets any
//! thread of this process end that receive early without calling the endpoint:
//! no reply is owed and no thread blocks, so a worker can never deadlock
//! against the loop it is waking.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

struct Inner {
    /// The endpoint to notify; zero is "detached" (tests, or no endpoint yet).
    endpoint: u64,
    notifications: AtomicU64,
}

/// A cheap clone-able handle on the loop's wake point.
#[derive(Clone)]
pub(crate) struct Wake {
    inner: Arc<Inner>,
}

static INSTALLED: OnceLock<Wake> = OnceLock::new();

impl Wake {
    /// A handle that counts notifications but reaches no endpoint.
    pub(crate) fn detached() -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint: 0,
                notifications: AtomicU64::new(0),
            }),
        }
    }

    fn bound(endpoint: u64) -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint,
                notifications: AtomicU64::new(0),
            }),
        }
    }

    /// Ends the loop's current or next bounded receive. Never blocks.
    pub(crate) fn notify(&self) {
        // ORDERING: Relaxed - a statistic; the kernel latch orders the wake.
        self.inner.notifications.fetch_add(1, Ordering::Relaxed);
        if self.inner.endpoint == 0 {
            return;
        }
        let result = rustos_svc_runtime::ipc::notify_endpoint(self.inner.endpoint);
        if result < 0 {
            // Reported once per process: the backstop keeps the loop correct,
            // but a refused notification is a wiring defect worth seeing.
            static REPORTED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !REPORTED.swap(true, Ordering::Relaxed) {
                crate::debug_line(&format!(
                    "runtimed: wake notify refused errno={}; loop falls back to its backstop",
                    -result
                ));
            }
        }
    }

    /// Notifications issued through this handle and its clones.
    #[cfg(test)]
    pub(crate) fn notifications(&self) -> u64 {
        self.inner.notifications.load(Ordering::Relaxed)
    }
}

/// Binds the process-wide handle to the loop's endpoint. Called once by `main`
/// before any producer thread starts.
pub(crate) fn install(endpoint: u64) {
    let _ = INSTALLED.set(Wake::bound(endpoint));
}

/// The endpoint the loop parks on, or zero when none is bound. Exit watches
/// name it as the endpoint the kernel notifies.
pub(crate) fn bound_endpoint() -> u64 {
    INSTALLED.get().map_or(0, |wake| wake.inner.endpoint)
}

/// The installed handle, or a detached one when `main` has not bound an
/// endpoint (host tests, and a broker that failed to publish its endpoint).
pub(crate) fn handle() -> Wake {
    INSTALLED.get().cloned().unwrap_or_else(Wake::detached)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_detached_handle_counts_and_never_reaches_a_syscall() {
        let wake = Wake::detached();
        let clone = wake.clone();
        clone.notify();
        clone.notify();
        assert_eq!(wake.notifications(), 2, "clones share one counter");
    }
}
