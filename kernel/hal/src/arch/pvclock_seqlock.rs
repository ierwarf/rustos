//! Reader side of the KVM pvclock per-vCPU seqlock.
//!
//! - **Owner:** `clock` owns the pvclock slots; the writer is the hypervisor
//!   (`version` odd while it updates, even and larger afterwards).
//! - **Boundary:** `core` only. The caller supplies the payload accessors
//!   (volatile reads of the guest-RAM page) and the version word.
//! - **Concurrency:** one attempt is accepted only when the version was
//!   non-zero and even before the payload reads and is unchanged after them. An
//!   Acquire fence separates the payload reads from the re-read, so a payload
//!   read that observed an in-progress update forces the re-read to observe
//!   the update's odd version.
//! - **Failure:** an unregistered slot (`0`), an update in progress, or a
//!   version change reports `None`; the caller retries within its bound.
//! - **Evidence:** `hal-pvclock-seqlock-*` Loom proofs.

use core::sync::atomic::{AtomicU32, Ordering, fence};

/// One validated sample, or `None` when the slot is unregistered, being
/// updated, or changed while it was read.
pub(super) fn read_validated<T>(
    version: &AtomicU32,
    read_payload: impl FnOnce() -> T,
) -> Option<T> {
    // ORDERING: Acquire reads the even seqlock version before loading pvclock fields.
    let v1 = version.load(Ordering::Acquire);
    if v1 == 0 || (v1 & 1) != 0 {
        return None;
    }
    let payload = read_payload();
    // ORDERING: Acquire orders all payload reads before the re-read of `version`.
    fence(Ordering::Acquire);
    let v2 = version.load(Ordering::Acquire);
    (v1 == v2).then_some(payload)
}
