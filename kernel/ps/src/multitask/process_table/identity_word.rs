//! The exact identity/checked scalar protocol used by lock-free process job
//! and Windows exception-dispatcher readers. The process-table lock owns all
//! writers; a borrowed scalar is not a process pin or permission to dispatch.
use core::sync::atomic::{AtomicU64, Ordering};

pub(super) fn publish(
    identity: &AtomicU64,
    committed: u64,
    publish_payloads: impl FnOnce(),
) {
    // ORDERING: revoke the old identity before releasing replacement payloads.
    identity.store(0, Ordering::Release);
    publish_payloads();
    // ORDERING: publish the exact new identity and all its payloads together.
    identity.store(committed, Ordering::Release);
}

pub(super) fn store_payload(field: &AtomicU64, value: u64) {
    // ORDERING: a reader that acquires this payload must also observe at
    // least the preceding revocation when it revalidates the identity.
    field.store(value, Ordering::Release);
}

pub(super) fn read_payload(identity: &AtomicU64, field: &AtomicU64, generation: u32) -> Option<u64> {
    // ORDERING: enter an exact published incarnation.
    let before = identity.load(Ordering::Acquire);
    if before == 0 || before >> 32 != u64::from(generation) {
        return None;
    }
    // ORDERING: observing a replacement payload acquires its revocation.
    let value = field.load(Ordering::Acquire);
    // ORDERING: revalidate both slot and MM generation after the payload.
    let after = identity.load(Ordering::Acquire);
    (before == after && value != 0).then_some(value)
}
