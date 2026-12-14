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

/// Only the serialized finisher may reuse or remove the aperture. A claimed
/// drain is not sufficient: the last payload access precedes the final claim
/// release, which `finish_drain` acquires.
pub(super) fn finish_retirement(lifecycle: &TransportLifecycle, retire: impl FnOnce(u64)) {
    if let Some(epoch) = lifecycle.finish_drain() {
        retire(epoch);
    }
}

/// Only called by the current retirement owner. Keep admission closed until
/// the old mapping is removed and the retirement barrier is published.
pub(super) fn unpublish_mapping(
    address: &AtomicUsize,
    installed: &AtomicBool,
    retire: impl FnOnce(usize),
) {
    let mapped = address.swap(0, Ordering::AcqRel);
    retire(mapped);
    installed.store(false, Ordering::Release);
}
