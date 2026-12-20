//! Publication state shared by the UI owner and its worker threads.
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

pub(crate) struct UiWakeEpoch(AtomicU64);

impl UiWakeEpoch {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(crate) fn snapshot(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    /// Publish durable work first, then advance the epoch and deliver the
    /// coalescing park token. The token is needed even if the UI already
    /// sampled the epoch: it may be about to commit its sleep.
    pub(crate) fn signal(&self, unpark: impl FnOnce()) {
        self.0.fetch_add(1, Ordering::Release);
        unpark();
    }

    pub(crate) fn changed(&self, observed: &mut u64) -> bool {
        let published = self.snapshot();
        let previous = core::mem::replace(observed, published);
        previous != published
    }
}

/// One UI owner arms the software kick only while preparing its sleep.
/// Producers publish the work epoch before testing this gate. The two fences
/// make it impossible for the owner to miss the epoch AND the producer to
/// miss the arm (store-buffering); the kernel hint covers the park window.
// TEST-HARNESS: compiled into the proof harness, even without the comparison backend.
#[allow(dead_code)]
pub(crate) struct UiEventArm(AtomicBool);

// TEST-HARNESS: compiled into the proof harness, even without the comparison backend.
#[allow(dead_code)]
impl UiEventArm {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub(crate) fn arm(&self) {
        self.0.store(true, Ordering::Release);
        // ORDERING: pair with the producer's fence in should_signal.
        fence(Ordering::SeqCst);
    }

    pub(crate) fn should_signal(&self) -> bool {
        // ORDERING: the producer already published its epoch.
        fence(Ordering::SeqCst);
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn disarm(&self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(crate) struct WaylandReadinessEdge(AtomicBool);

#[must_use = "an exact readiness claim must be acknowledged after dispatch"]
pub(crate) struct WaylandDispatchPermit(());

impl WaylandDispatchPermit {
    pub(crate) fn acknowledge<T>(self, rearm: impl FnOnce() -> T) -> T {
        rearm()
    }
}

impl WaylandReadinessEdge {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// One producer, which must wait for acknowledgement before publishing
    /// another edge. Only the UI owner may claim and acknowledge it.
    pub(crate) fn publish(&self) {
        self.0.store(true, Ordering::Release);
    }

    pub(crate) fn pending(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub(crate) fn claim(&self) -> Option<WaylandDispatchPermit> {
        self.0.compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .ok().map(|_| WaylandDispatchPermit(()))
    }
}
