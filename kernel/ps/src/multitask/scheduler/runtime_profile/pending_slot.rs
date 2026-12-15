//! Single-slot lock-free publication cell (`EMPTY -> BUSY -> READY -> BUSY -> EMPTY`).
//!
//! - **Owner:** `kernel-ps` scheduler runtime-profile handoff.
//! - **Concurrency:** `state` grants exclusive non-atomic access to `payload`.
//!   A producer claims `EMPTY -> BUSY` (AcqRel) to synchronize with the prior
//!   consumer's `EMPTY` release, writes the payload, then Release-stores
//!   `READY`. A consumer claims `READY -> BUSY` (Acquire) to observe the
//!   complete payload, takes it out, then Release-stores `EMPTY`.
//! - **Failure:** Contended `publish` returns `false` without overwriting the
//!   live or in-flight payload; contended or empty `take` returns `None`.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU8, Ordering};

pub(super) const PROFILE_EMPTY: u8 = 0;
pub(super) const PROFILE_BUSY: u8 = 1;
pub(super) const PROFILE_READY: u8 = 2;

pub(super) struct PendingSlot<T> {
    state: AtomicU8,
    payload: UnsafeCell<Option<T>>,
}

// SAFETY: `state` grants exclusive access to `payload`. A producer owns BUSY
// after EMPTY->BUSY and release-publishes READY only after the write. The
// consumer owns BUSY after READY->BUSY with Acquire before reading and clears
// to EMPTY only after the read completes.
unsafe impl<T: Send> Sync for PendingSlot<T> {}

impl<T> PendingSlot<T> {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU8::new(PROFILE_EMPTY),
            payload: UnsafeCell::new(None),
        }
    }

    fn with_payload<R>(&self, f: impl FnOnce(&mut Option<T>) -> R) -> R {
        // SAFETY: callers hold exclusive BUSY custody via `state`.
        f(unsafe { &mut *self.payload.get() })
    }

    pub(super) fn publish(&self, value: T) -> bool {
        if self
            .state
            .compare_exchange(
                PROFILE_EMPTY,
                PROFILE_BUSY,
                // ORDERING: claim exclusive producer custody after prior consumer release.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        self.with_payload(|slot| *slot = Some(value));
        // ORDERING: publish the complete non-atomic payload to the consumer.
        self.state.store(PROFILE_READY, Ordering::Release);
        true
    }

    pub(super) fn take(&self) -> Option<T> {
        self.state
            .compare_exchange(
                PROFILE_READY,
                PROFILE_BUSY,
                // ORDERING: observe READY payload while excluding another consumer.
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .ok()?;
        let value = self.with_payload(Option::take);
        // ORDERING: payload removal precedes reopening exclusive producer custody.
        self.state.store(PROFILE_EMPTY, Ordering::Release);
        value
    }

    #[cfg(test)]
    pub(super) fn state_raw(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }
}
