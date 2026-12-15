//! Userspace-display mode word: BOOT_CONSOLE -> USER_TRANSITION -> USER_ACTIVE.
//!
//! - **Owner:** `io::gui` owns the single `USERSPACE_DISPLAY_MODE` word; the
//!   present paths call this file so the transitions run unchanged under the
//!   ring-proof model checkers (`formal/ring-proofs.d/gui_display_mode.tsv`).
//! - **Lifecycle:** the first presenter claims BOOT_CONSOLE -> USER_TRANSITION
//!   (`begin`). A successful present of any presenter publishes USER_ACTIVE
//!   (`finish`). A claimant whose present failed hands the claim back
//!   (`abort`) only while its own USER_TRANSITION is still current.
//! - **Concurrency:** presenters may overlap: one claims the transition while
//!   another, which lost the claim, presents and finishes. USER_ACTIVE is
//!   absorbing; a failed claimant must never roll an activated display back to
//!   the boot console, so `abort` is a compare-exchange, not a store.
//! - **Forbidden:** storing BOOT_CONSOLE unconditionally after a claim.

use core::sync::atomic::{AtomicU8, Ordering};

pub(super) const BOOT_CONSOLE: u8 = 0;
pub(super) const USER_TRANSITION: u8 = 1;
pub(super) const USER_ACTIVE: u8 = 2;

pub(super) struct DisplayMode(AtomicU8);

impl DisplayMode {
    pub(super) const fn new() -> Self {
        Self(AtomicU8::new(BOOT_CONSOLE))
    }

    /// Claims BOOT_CONSOLE -> USER_TRANSITION; `true` for the one claimant.
    pub(super) fn begin(&self) -> bool {
        self.0
            .compare_exchange(
                BOOT_CONSOLE,
                USER_TRANSITION,
                // ORDERING: AcqRel claims the transition; failure Acquire only reports that it is taken.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Publishes USER_ACTIVE after a successful present; `true` when this call
    /// activated the display (it was not active before).
    pub(super) fn finish(&self) -> bool {
        // ORDERING: AcqRel swap: Release publishes the active display to `is_active` readers.
        self.0.swap(USER_ACTIVE, Ordering::AcqRel) != USER_ACTIVE
    }

    /// Hands the claim back after a failed present. Only this claimant's own
    /// USER_TRANSITION is reverted; an activation by an overlapping presenter stays.
    pub(super) fn abort(&self) {
        // ORDERING: AcqRel CAS; failure means another presenter already activated the display and the claim is moot.
        let _ = self.0.compare_exchange(
            USER_TRANSITION,
            BOOT_CONSOLE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(super) fn is_active(&self) -> bool {
        // ORDERING: Acquire pairs with the Release publication of the transition/active state.
        self.0.load(Ordering::Acquire) != BOOT_CONSOLE
    }

    // TEST-HARNESS: only the ring-proof harness reads the raw word.
    #[allow(dead_code)]
    pub(super) fn raw(&self) -> u8 {
        // ORDERING: Acquire read.
        self.0.load(Ordering::Acquire)
    }
}
