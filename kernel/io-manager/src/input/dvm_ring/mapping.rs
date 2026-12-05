//! Input aperture admission: a lifecycle claim pins the published mapping.
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use crate::transport_lifecycle::{TransportClaim, TransportLifecycle};

pub(super) fn try_claim_drain(owner: &AtomicBool) -> bool {
    owner.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

pub(super) fn release_drain(owner: &AtomicBool) {
    owner.store(false, Ordering::Release);
}

pub(super) fn claim_mapping<'a>(
    installed: &AtomicBool,
    generation: &AtomicU64,
    address: &AtomicUsize,
    lifecycle: &'a TransportLifecycle,
) -> Option<(TransportClaim<'a>, u64, usize)> {
    if !installed.load(Ordering::Acquire) {
        return None;
    }
    let epoch = generation.load(Ordering::Acquire);
    let claim = lifecycle.try_claim(epoch)?;
    let mapped = address.load(Ordering::Acquire);
    if mapped == 0
        || !installed.load(Ordering::Acquire)
        || generation.load(Ordering::Acquire) != epoch
        || !claim.validate_current()
    {
        return None;
    }
    Some((claim, epoch, mapped))
}
