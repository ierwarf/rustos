//! Core-only GUI-DVM install, rejection, and revocation gate state machine.
//!
//! - **Owner:** `dvm_display` and `dvm_display::installation` own the four
//!   atomic gate words (`INSTALLING`, `INSTALLED`, `INSTALL_REJECTED`,
//!   `TRANSPORT_REVOKED`); this module contains the exact transitions so Loom,
//!   Shuttle, and herd7 RC11 check the shipped state machine
//!   (`formal/ring-proofs.d/w3_dvm_install_gate.tsv`).
//! - **Lifecycle:** `INSTALLING` serializes at most one active installer via an
//!   AcqRel CAS. `INSTALL_REJECTED` is a sticky one-way refusal latch.
//!   `TRANSPORT_REVOKED` is a sticky one-way revocation latch: once set by
//!   `revoke_transport` or `on_framebuffer_installed` (`revoke_and_unpublish`),
//!   no later install or retry can re-admit the transport or clear revocation.
//! - **Concurrency:** Geometry and mapping addresses are Release-stored before
//!   `INSTALLED.store(true, Ordering::Release)`, so any Acquire reader of
//!   `INSTALLED` observes the published geometry. `publish_installed` and
//!   `revoke_and_unpublish` form a SeqCst store-buffering pair so a concurrent
//!   framebuffer replacement cannot leave `INSTALLED == true` while the
//!   installer believes publication succeeded.
//! - **Forbidden:** Clearing `TRANSPORT_REVOKED` or `INSTALL_REJECTED`,
//!   admitting a second install after `INSTALLED` or `TRANSPORT_REVOKED`, or
//!   retaining permanent interrupts when `publish_installed` returns `false`.

use core::sync::atomic::{AtomicBool, Ordering, fence};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum InstallClaim {
    /// Transport was already published; inner bool is `!revoked`.
    AlreadyInstalled(bool),
    /// Installation was permanently refused or transport was revoked.
    Refused,
    /// Another CPU currently holds the exclusive `INSTALLING` claim.
    Busy,
    /// Exclusive `INSTALLING` claim acquired; caller must call `release_install_claim`.
    Claimed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SerializedCheck {
    /// Transport was already published before this serialized turn; inner bool is `!revoked`.
    AlreadyInstalled(bool),
    /// Installation was permanently refused or transport was revoked.
    Refused,
    /// Caller may proceed with one-shot hardware setup and publication.
    Proceed,
}

/// Fast-path gate and exclusive `INSTALLING` admission for `try_install`.
pub(super) fn try_claim_install(
    installing: &AtomicBool,
    installed: &AtomicBool,
    rejected: &AtomicBool,
    revoked: &AtomicBool,
) -> InstallClaim {
    // ORDERING: Acquire loads pair with the Release store that publishes INSTALLED
    // (after all aperture/geometry words) and with the SeqCst stores of TRANSPORT_REVOKED
    // in revoke_transport / revoke_and_unpublish.
    if installed.load(Ordering::Acquire) {
        return InstallClaim::AlreadyInstalled(!revoked.load(Ordering::Acquire));
    }
    // ORDERING: Acquire loads pair with the sticky Release store in mark_rejected and
    // the sticky SeqCst revocation stores; neither latch is ever cleared.
    if rejected.load(Ordering::Acquire) || revoked.load(Ordering::Acquire) {
        return InstallClaim::Refused;
    }
    if installing
        // ORDERING: AcqRel CAS is the one-installer admission. Acquire sees the
        // previous installer's Release store of INSTALLING=false (and so its
        // INSTALL_REJECTED, INSTALLED, and static writes); the failure Acquire
        // only makes this caller bail out.
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return InstallClaim::Busy;
    }
    InstallClaim::Claimed
}

/// Release the exclusive `INSTALLING` claim after `try_install_serialized`.
pub(super) fn release_install_claim(installing: &AtomicBool) {
    // ORDERING: Release ends the exclusive install transaction and publishes every
    // write `try_install_serialized` made to the next admitted installer.
    installing.store(false, Ordering::Release);
}

/// Re-check the gate words inside the exclusive `INSTALLING` transaction.
pub(super) fn recheck_serialized(
    installed: &AtomicBool,
    rejected: &AtomicBool,
    revoked: &AtomicBool,
) -> SerializedCheck {
    // ORDERING: Acquire pairs with the Release store of INSTALLED; SeqCst load of
    // TRANSPORT_REVOKED pairs with the SeqCst stores in revoke_transport and
    // revoke_and_unpublish.
    if installed.load(Ordering::Acquire) {
        return SerializedCheck::AlreadyInstalled(!revoked.load(Ordering::SeqCst));
    }
    // ORDERING: Acquire pairs with the sticky Release store in mark_rejected;
    // SeqCst load of TRANSPORT_REVOKED prevents re-installing a revoked transport
    // even after revoke_and_unpublish cleared INSTALLED.
    if rejected.load(Ordering::Acquire) || revoked.load(Ordering::SeqCst) {
        return SerializedCheck::Refused;
    }
    SerializedCheck::Proceed
}

/// Permanently refuse GUI-DVM installation for this boot.
pub(super) fn mark_rejected(rejected: &AtomicBool) {
    // ORDERING: Release sets the sticky rejection that try_claim_install,
    // recheck_serialized, and should_retry_install Acquire.
    rejected.store(true, Ordering::Release);
}

/// Publish `INSTALLED` via `store_installed` (which performs
/// `INSTALLED.store(true, Ordering::Release)`) and verify no concurrent
/// revocation raced ahead of publication.
///
/// If `TRANSPORT_REVOKED` is observed either before or after the SeqCst fence,
/// `INSTALLED` is rolled back to `false` and `false` is returned so the caller
/// does not retain permanent resources.
pub(super) fn publish_installed(
    installed: &AtomicBool,
    revoked: &AtomicBool,
    store_installed: impl FnOnce(),
) -> bool {
    if revoked.load(Ordering::SeqCst) {
        return false;
    }
    store_installed();
    // ORDERING: SeqCst fence pairs with `revoke_and_unpublish` (`revoked = true (SeqCst)`
    // then `installed = false (SeqCst)`). In RC11, if `revoke_and_unpublish` ordered its
    // `installed = false` before `store_installed()`, this SeqCst re-load of `revoked`
    // MUST observe `true` and roll `installed` back to `false`.
    fence(Ordering::SeqCst);
    if revoked.load(Ordering::SeqCst) {
        installed.store(false, Ordering::Release);
        return false;
    }
    true
}

/// Permanently revoke the transport and unpublish `INSTALLED` when a
/// replacement display provider takes over the primary framebuffer.
pub(super) fn revoke_and_unpublish(installed: &AtomicBool, revoked: &AtomicBool) {
    // ORDERING: SeqCst revocation precedes SeqCst unpublish so both `publish_installed`
    // (store-buffering re-check) and concurrent readers see revocation before or with
    // unpublication, and `try_claim_install` / `recheck_serialized` can never re-admit.
    revoked.store(true, Ordering::SeqCst);
    installed.store(false, Ordering::SeqCst);
}

/// Whether the transport is currently installed and not revoked.
pub(super) fn is_active(installed: &AtomicBool, revoked: &AtomicBool) -> bool {
    // ORDERING: Acquire load of INSTALLED pairs with the Release publication after
    // geometry writes; Acquire load of TRANSPORT_REVOKED pairs with the SeqCst
    // revocation stores.
    installed.load(Ordering::Acquire) && !revoked.load(Ordering::Acquire)
}

/// Fast-path retry gate for `ensure_installed_before_present`: retries only
/// before installation, rejection, or permanent revocation.
pub(super) fn should_retry_install(
    installed: &AtomicBool,
    rejected: &AtomicBool,
    revoked: &AtomicBool,
) -> bool {
    // ORDERING: Acquire loads are a retry gate only; try_claim_install /
    // recheck_serialized re-validate under the INSTALLING claim.
    !installed.load(Ordering::Acquire)
        && !rejected.load(Ordering::Acquire)
        && !revoked.load(Ordering::Acquire)
}
