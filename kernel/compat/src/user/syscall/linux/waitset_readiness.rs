//! Lock-free provider readiness publication and the wait-set signal epoch.
//!
//! - **Owner:** Compat owns the published readiness table and the signal epoch;
//!   providers own readiness itself and advance its generation.
//! - **Boundary:** Publication is accepted only from the exact live provider
//!   service (checked by the broker before it calls here); readers are any task
//!   scanning a wait set and trust nothing but the strictly monotonic word.
//! - **Lifecycle:** A slot is claimed once for one `(provider, object)` pair and
//!   never released or retargeted; its state word only moves to a newer
//!   `generation << 1 | ready`.
//! - **Concurrency:** Claims are serialized by the caller (the registry lock) so
//!   a slot is never retargeted; readers are lock-free. The object id is
//!   written before the Release claim of the provider word, so an Acquire reader
//!   that matches the provider also sees the object id.
//! - **Failure:** A full table drops the publication and readers fall back to
//!   the provider query; a generation that is not newer is ignored.
//! - **Forbidden:** Releasing or retargeting a slot, publishing a generation
//!   that moves backwards, and sampling the readiness generation of an
//!   observation after the readiness it describes was computed.
//! - **Evidence:** `b-waitset-*` Loom/Shuttle proofs in `formal/ring-proofs.d`
//!   and the broker unit tests.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Monotonic count of every waitset signal or provider revocation delivered
/// through the broker. Sampled before a blocking `epoll_wait` scan and
/// re-checked after `register_waitset_waiters`'s `SeqCst` fence so an
/// undisturbed wait skips the redundant second readiness scan without risking
/// a lost wakeup.
pub(super) struct SignalEpoch {
    value: AtomicU64,
}

impl SignalEpoch {
    pub(super) const fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
        }
    }

    pub(super) fn load(&self) -> u64 {
        // ORDERING: Acquire pairs with `SeqCst` increments in `bump` and follows the
        // `SeqCst` fence in `register_waitset_waiters`.
        self.value.load(Ordering::Acquire)
    }

    pub(super) fn bump(&self) {
        // ORDERING: SeqCst participates in the total order with
        // `register_waitset_waiters`'s `SeqCst` fence so a waiter either sees the
        // bumped epoch or has its registration visible to the wake that follows.
        self.value.fetch_add(1, Ordering::SeqCst);
    }
}

/// The last readiness a provider published for one object.
///
/// Answering "is this object readable" used to require an IPC round trip to the
/// owning service on every wait-set scan, bounded at
/// `WAITSET_PROVIDER_QUERY_TIMEOUT_MS`. That bound races the same service's
/// bulk work, and losing the race once is permanent: the caller cancels its
/// reply, the service's late reply is rejected, and from then on every reply
/// answers an abandoned question. The provider already publishes a signal on
/// every transition, so the readiness it implies is a fact ring0 can keep.
///
/// Slots are claimed once and never released: a slot that could be recycled
/// would let a stale generation reappear under a new identity.
struct PublishedReadiness {
    /// Non-zero once claimed. Written last, with release ordering, so a reader
    /// that observes it also observes `object_id`.
    provider: AtomicU32,
    object_id: AtomicU64,
    /// `generation << 1 | ready`. One word so the pair cannot be torn.
    state: AtomicU64,
}

impl PublishedReadiness {
    const fn new() -> Self {
        Self {
            provider: AtomicU32::new(0),
            object_id: AtomicU64::new(0),
            state: AtomicU64::new(0),
        }
    }
}

const PUBLISHED_READINESS_CAPACITY: usize = 16;

pub(super) struct PublishedReadinessTable {
    slots: [PublishedReadiness; PUBLISHED_READINESS_CAPACITY],
}

impl PublishedReadinessTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { PublishedReadiness::new() }; PUBLISHED_READINESS_CAPACITY],
        }
    }

    /// Records the readiness a provider published for one object.
    ///
    /// Slot claiming is a two-word write (object id, then provider). Two
    /// publishers for different objects of one provider could both pass the
    /// `claimed == 0` test on the same free slot, and the CAS loser's object-id
    /// store would retarget the winner's slot to a different object. The caller
    /// therefore serializes publications (the registry lock); readers stay
    /// lock-free.
    pub(super) fn publish(&self, provider: u16, object_id: u64, generation: u64, ready: bool) {
        let state = (generation << 1) | u64::from(ready);
        for slot in self.slots.iter() {
            // ORDERING: Acquire pairs with the Release claim below, so a reader
            // that sees the provider also sees the object id it was claimed for.
            let claimed = slot.provider.load(Ordering::Acquire);
            if claimed == u32::from(provider) && slot.object_id.load(Ordering::Relaxed) == object_id
            {
                store_readiness_if_newer(slot, state);
                return;
            }
            if claimed != 0 {
                continue;
            }
            // ORDERING: Relaxed is exact here; the Release in the claim below is
            // what publishes this store to any reader that observes the provider.
            slot.object_id.store(object_id, Ordering::Relaxed);
            // ORDERING: AcqRel claims the slot and releases the object id written
            // above; Acquire on failure observes the winner's claim.
            if slot
                .provider
                .compare_exchange(0, u32::from(provider), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                store_readiness_if_newer(slot, state);
                return;
            }
        }
    }

    /// The readiness and generation a provider last published, if it has
    /// published at all. `None` means the wait set must fall back to asking the
    /// service.
    pub(super) fn observe(&self, provider: u16, object_id: u64) -> Option<(bool, u64)> {
        for slot in self.slots.iter() {
            // ORDERING: Acquire on the provider pairs with the claim's Release, so
            // a slot that matches has its object id already visible; Relaxed is
            // therefore exact for the id.
            if slot.provider.load(Ordering::Acquire) == u32::from(provider)
                && slot.object_id.load(Ordering::Relaxed) == object_id
            {
                // ORDERING: Acquire pairs with the publisher's AcqRel so readiness
                // is never read older than the generation it is reported with.
                let state = slot.state.load(Ordering::Acquire);
                let generation = state >> 1;
                if generation == 0 {
                    return None;
                }
                return Some((state & 1 != 0, generation));
            }
        }
        None
    }
}

/// A generation never moves backwards, so a publication that lost a race to a
/// newer one must not overwrite it.
fn store_readiness_if_newer(slot: &PublishedReadiness, state: u64) {
    // ORDERING: Acquire pairs with the AcqRel publication below so a competing
    // publisher's newer generation is never overwritten by an older one.
    let mut current = slot.state.load(Ordering::Acquire);
    while state > current {
        // ORDERING: AcqRel publishes the readiness word; Acquire on failure
        // observes the concurrent publication and re-tests the generation.
        match slot
            .state
            .compare_exchange(current, state, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}
