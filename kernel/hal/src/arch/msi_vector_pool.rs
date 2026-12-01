//! Core-only bounded MSI/MSI-X vector pool and lease protocol.
//!
//! `arch::msi` owns the x86 parts (local-APIC programming, IDT dispatch, EOI)
//! and the single system pool. This file owns the slot protocol: which vector a
//! lease claims, which exact leaf handler is published on it, and when a
//! revoked vector may be claimed again. It depends only on `core`, so the
//! ring-proof lane runs this same file under loom and shuttle
//! (`formal/ring-proofs.d/lf_b.tsv`).
//!
//! - **Claim:** one CAS per slot; a failed claim leaves the slot untouched.
//! - **Publish:** the handler word is installed once, by the claim holder, and
//!   read by dispatch with SeqCst.
//! - **Revoke:** release CASes the exact handler word to zero (SeqCst), then
//!   waits for in-flight dispatches of that vector to drain (SeqCst count). The
//!   slot becomes claimable again only after the drain. A bounded wait that
//!   expires quarantines the slot: it stays claimed with no handler.
//! - **Model:** `formal/msi-vector-lifecycle` (failed leases revoke before
//!   bounded reuse; committed vectors carry their exact handler).

use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const MSI_VECTOR_FIRST: u8 = 0x40;
pub const MSI_VECTOR_LAST: u8 = 0xdf;
const MSI_VECTOR_COUNT: usize = (MSI_VECTOR_LAST - MSI_VECTOR_FIRST + 1) as usize;
/// Upper bound on quiesce spins. A handler is a bounded leaf callback, so a
/// healthy drain is a few hundred cycles; exceeding this means the release is
/// running inside that vector's own dispatch (IRQ context) or a handler is
/// wedged, and the vector is quarantined instead of reused.
const QUIESCE_MAX_SPINS: u32 = 1 << 22;

/// A leaf interrupt callback. It must only set a lock-free pending flag or
/// acknowledge a bounded device register.
pub type MsiHandler = fn(u8);

/// The bounded vector table: one slot per MSI vector.
pub struct MsiVectorPool {
    handlers: [AtomicUsize; MSI_VECTOR_COUNT],
    allocated: [AtomicBool; MSI_VECTOR_COUNT],
    /// Handler invocations currently executing (or about to load the handler)
    /// per vector. Release waits for this to drain after revoking the handler
    /// so a vector is never reusable while a prior-generation dispatch on
    /// another CPU can still run the old handler.
    in_flight: [AtomicUsize; MSI_VECTOR_COUNT],
    cursor: AtomicUsize,
}

pub const fn vector_is_valid(vector: u8) -> bool {
    vector >= MSI_VECTOR_FIRST && vector <= MSI_VECTOR_LAST
}

fn vector_index(vector: u8) -> Option<usize> {
    if !vector_is_valid(vector) {
        return None;
    }
    Some((vector - MSI_VECTOR_FIRST) as usize)
}

const fn vector_has_registration_authority(vector: u8, allocated: bool) -> bool {
    vector_is_valid(vector) && allocated
}

impl MsiVectorPool {
    pub const fn new() -> Self {
        Self {
            handlers: [const { AtomicUsize::new(0) }; MSI_VECTOR_COUNT],
            allocated: [const { AtomicBool::new(false) }; MSI_VECTOR_COUNT],
            in_flight: [const { AtomicUsize::new(0) }; MSI_VECTOR_COUNT],
            cursor: AtomicUsize::new(0),
        }
    }

    /// Claims a free slot and returns its vector, or `None` when every slot is
    /// claimed or quarantined.
    pub fn claim(&self) -> Option<u8> {
        // ORDERING: AcqRel on the scan cursor is only a start-index spread hint; slot
        // ownership is decided by the per-slot CAS below, so no data depends on it.
        let start = self.cursor.fetch_add(1, Ordering::AcqRel) % MSI_VECTOR_COUNT;
        for offset in 0..MSI_VECTOR_COUNT {
            let index = (start + offset) % MSI_VECTOR_COUNT;
            if self.allocated[index]
                // ORDERING: AcqRel CAS claims the slot exclusively (one winner per vector);
                // Acquire pairs with `revoke_and_release`'s Release store so the previous
                // owner's revoked handler and drained dispatch are visible before reuse.
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(MSI_VECTOR_FIRST + index as u8);
            }
        }
        None
    }

    /// Publishes `raw` as the handler of a claimed `vector`. Succeeds once per
    /// claim: the handler word goes from 0 to `raw` and never changes otherwise.
    pub fn install_handler(&self, vector: u8, raw: usize) -> bool {
        let Some(index) = vector_index(vector) else {
            return false;
        };
        // ORDERING: Acquire pairs with the AcqRel claim CAS in `claim`; the lease
        // may register only against a slot that is really reserved.
        if !vector_has_registration_authority(vector, self.allocated[index].load(Ordering::Acquire))
        {
            return false;
        }
        self.handlers[index]
            // ORDERING: AcqRel CAS installs the handler word 0 -> raw exactly once; the
            // SeqCst load in `dispatch` observes it, and a failed CAS means another owner.
            .compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Whether `vector` is still claimed and `raw` is its published handler.
    /// A zero `raw` never matches.
    pub fn holds_handler(&self, vector: u8, raw: usize) -> bool {
        let Some(index) = vector_index(vector) else {
            return false;
        };
        // ORDERING: Acquire loads pair with the AcqRel handler CAS and the claim CAS,
        // so the answer reflects this lease's live handler and slot.
        raw != 0
            && self.allocated[index].load(Ordering::Acquire)
            && self.handlers[index].load(Ordering::Acquire) == raw
    }

    /// Runs one interrupt on `vector`. `invoke` receives the published handler
    /// word, and only when one is published. The in-flight count covers the
    /// whole call, so a concurrent release cannot recycle the vector under it.
    pub fn dispatch(&self, vector: u8, invoke: impl FnOnce(usize)) {
        let Some(index) = vector_index(vector) else {
            return;
        };
        // ORDERING: SeqCst increment is published before the handler load; pairs
        // with the SeqCst revoke + in-flight check in `revoke_and_release`.
        self.in_flight[index].fetch_add(1, Ordering::SeqCst);
        let raw = self.handlers[index].load(Ordering::SeqCst);
        if raw != 0 {
            invoke(raw);
        }
        // ORDERING: Release orders the handler's effects before the releaser
        // can observe the drained count and recycle the vector.
        self.in_flight[index].fetch_sub(1, Ordering::Release);
    }

    /// Revokes `handler` from `vector` and returns the slot for reuse only after
    /// any in-flight `dispatch` of the prior generation has drained.
    ///
    /// Must not be called from within a handler for the same vector (IRQ context
    /// on the dispatching CPU): that dispatch can never drain, so the bounded
    /// wait expires and the vector is quarantined (stays claimed, handler already
    /// revoked) rather than risking reuse. This fails closed and never deadlocks.
    pub fn revoke_and_release(&self, vector: u8, handler: usize) {
        let Some(index) = vector_index(vector) else {
            return;
        };
        // ORDERING: SeqCst pairs with the SeqCst in-flight increment in `dispatch`
        // (store/load Dekker pattern): either dispatch observes the revoked handler
        // or this release observes the in-flight count.
        let handler_released = if handler == 0 {
            self.handlers[index].load(Ordering::SeqCst) == 0
        } else {
            // ORDERING: SeqCst revoke, see the Dekker pairing above.
            self.handlers[index]
                .compare_exchange(handler, 0, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        };
        if handler_released && self.quiesce_in_flight(index, QUIESCE_MAX_SPINS) {
            // ORDERING: release makes handler revocation and the drained dispatch
            // visible before another allocator may successfully claim this vector.
            self.allocated[index].store(false, Ordering::Release);
        }
    }

    /// Spin until no dispatch is in flight on `index`; false when `max_spins`
    /// expires first.
    fn quiesce_in_flight(&self, index: usize, max_spins: u32) -> bool {
        for _ in 0..max_spins {
            // ORDERING: SeqCst (>= Acquire) observes the dispatch's Release decrement so the
            // old handler's effects happen-before vector reuse.
            if self.in_flight[index].load(Ordering::SeqCst) == 0 {
                return true;
            }
            spin_loop();
        }
        // ORDERING: final SeqCst re-check after the last spin, same pairing as above.
        self.in_flight[index].load(Ordering::SeqCst) == 0
    }
}

/// A not-yet-published interrupt vector. Failed MSI-X setup drops the lease,
/// clears its exact handler, and returns the slot to the bounded pool. Only a
/// fully programmed, still-masked device may commit the reservation.
pub struct MsiVectorLease {
    pool: &'static MsiVectorPool,
    vector: u8,
    handler: usize,
    committed: bool,
}

/// Revocable ownership of one published vector and its exact handler.
///
/// Device drivers keep this guard until every later transport publication has
/// succeeded. Dropping it revokes handler authority and returns the bounded
/// vector; `retain_permanent` is the final one-way commit for boot-lifetime
/// devices.
pub struct CommittedMsiVector {
    pool: &'static MsiVectorPool,
    vector: u8,
    handler: usize,
    retained: bool,
}

impl MsiVectorLease {
    /// Reserve one vector of `pool` without publishing any registration authority.
    pub fn allocate_from(pool: &'static MsiVectorPool) -> Option<Self> {
        let vector = pool.claim()?;
        Some(Self {
            pool,
            vector,
            handler: 0,
            committed: false,
        })
    }

    pub const fn vector(&self) -> u8 {
        self.vector
    }

    /// Bind exactly one leaf handler to this unpublished lease.
    pub fn register_handler(&mut self, handler: MsiHandler) -> bool {
        if self.handler != 0 {
            return false;
        }
        let raw = handler as usize;
        if !self.pool.install_handler(self.vector, raw) {
            return false;
        }
        self.handler = raw;
        true
    }

    /// Whether this lease's registered handler is still the live one for its
    /// claimed vector. A lease without a handler is never live.
    pub fn is_live(&self) -> bool {
        self.pool.holds_handler(self.vector, self.handler)
    }

    /// Transfer the reservation into revocable committed ownership. The lease
    /// must already hold its exact handler: a committed vector with no handler
    /// would be a silently dead interrupt source.
    pub fn commit(mut self) -> CommittedMsiVector {
        assert_ne!(
            self.handler, 0,
            "MSI vector committed without a registered handler"
        );
        self.committed = true;
        CommittedMsiVector {
            pool: self.pool,
            vector: self.vector,
            handler: self.handler,
            retained: false,
        }
    }
}

impl CommittedMsiVector {
    pub const fn vector(&self) -> u8 {
        self.vector
    }

    /// Permanently retain the vector only after the complete device and
    /// transport transaction is externally visible and cannot fail.
    pub fn retain_permanent(mut self) -> u8 {
        self.retained = true;
        self.vector
    }
}

impl Drop for CommittedMsiVector {
    fn drop(&mut self) {
        if !self.retained {
            self.pool.revoke_and_release(self.vector, self.handler);
        }
    }
}

impl Drop for MsiVectorLease {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        self.pool.revoke_and_release(self.vector, self.handler);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msi_vector_pool_excludes_exceptions_pic_and_spurious_vectors() {
        assert!(!vector_is_valid(0x1f));
        assert_eq!(vector_index(0x1f), None);
        assert!(vector_is_valid(MSI_VECTOR_FIRST));
        assert!(vector_is_valid(MSI_VECTOR_LAST));
        assert!(!vector_is_valid(0xe0));
        assert_eq!(vector_index(0xe0), None);
    }

    #[test]
    fn unallocated_vector_has_no_registration_authority() {
        assert!(!vector_has_registration_authority(MSI_VECTOR_FIRST, false));
        assert!(vector_has_registration_authority(MSI_VECTOR_FIRST, true));
        assert!(!vector_has_registration_authority(0x20, true));
    }

    fn handler(_vector: u8) {}

    #[test]
    fn failed_unpublished_vector_lease_revokes_exact_handler_and_slot() {
        static POOL: MsiVectorPool = MsiVectorPool::new();
        let mut lease = MsiVectorLease::allocate_from(&POOL).expect("bounded test vector");
        let index = vector_index(lease.vector()).expect("allocated vector index");
        // ORDERING: single-threaded test read; same Acquire as production `is_live`.
        assert!(POOL.allocated[index].load(Ordering::Acquire));
        assert!(lease.register_handler(handler));
        assert!(!lease.register_handler(handler), "one handler per lease");
        assert_eq!(
            POOL.handlers[index].load(Ordering::Acquire),
            handler as *const () as usize
        );
        assert!(lease.is_live());

        drop(lease);
        // ORDERING: single-threaded test check that drop released handler and slot.
        assert_eq!(POOL.handlers[index].load(Ordering::Acquire), 0);
        assert!(!POOL.allocated[index].load(Ordering::Acquire));
    }

    #[test]
    fn committed_vector_remains_revocable_until_permanent_publication() {
        static POOL: MsiVectorPool = MsiVectorPool::new();
        let mut lease = MsiVectorLease::allocate_from(&POOL).expect("bounded test vector");
        let index = vector_index(lease.vector()).expect("allocated vector index");
        assert!(lease.register_handler(handler));
        let committed = lease.commit();
        assert_eq!(committed.vector(), MSI_VECTOR_FIRST + index as u8);
        // ORDERING: single-threaded test read, same strength as production observers.
        assert!(POOL.allocated[index].load(Ordering::Acquire));

        drop(committed);
        assert_eq!(POOL.handlers[index].load(Ordering::Acquire), 0);
        // ORDERING: single-threaded test check that the slot was released after drop.
        assert!(!POOL.allocated[index].load(Ordering::Acquire));
    }

    #[test]
    fn retained_vector_is_never_released() {
        static POOL: MsiVectorPool = MsiVectorPool::new();
        let mut lease = MsiVectorLease::allocate_from(&POOL).expect("bounded test vector");
        let index = vector_index(lease.vector()).expect("allocated vector index");
        assert!(lease.register_handler(handler));
        let vector = lease.commit().retain_permanent();
        assert_eq!(vector, MSI_VECTOR_FIRST + index as u8);
        assert_eq!(
            POOL.handlers[index].load(Ordering::Acquire),
            handler as *const () as usize
        );
        assert!(POOL.allocated[index].load(Ordering::Acquire));
    }

    #[test]
    fn release_frees_vector_only_when_no_dispatch_in_flight() {
        static POOL: MsiVectorPool = MsiVectorPool::new();
        let mut lease = MsiVectorLease::allocate_from(&POOL).expect("vector");
        assert!(lease.register_handler(handler));
        let index = usize::from(lease.vector() - MSI_VECTOR_FIRST);
        assert!(POOL.quiesce_in_flight(index, 1));
        drop(lease);
        // ORDERING: test-only observation after the single-threaded release.
        assert_eq!(POOL.in_flight[index].load(Ordering::SeqCst), 0);
        assert!(!POOL.allocated[index].load(Ordering::Acquire));
    }

    #[test]
    fn dispatch_balances_in_flight_counter() {
        static POOL: MsiVectorPool = MsiVectorPool::new();
        let mut lease = MsiVectorLease::allocate_from(&POOL).expect("vector");
        assert!(lease.register_handler(handler));
        let index = usize::from(lease.vector() - MSI_VECTOR_FIRST);
        let mut calls = 0;
        POOL.dispatch(lease.vector(), |raw| {
            assert_eq!(raw, handler as *const () as usize);
            calls += 1;
        });
        assert_eq!(calls, 1);
        assert!(POOL.quiesce_in_flight(index, 1));
        // ORDERING: test-only in-flight observation after the dispatch returned.
        assert_eq!(POOL.in_flight[index].load(Ordering::SeqCst), 0);
    }

    #[test]
    fn dispatch_of_an_unregistered_or_revoked_vector_runs_no_handler() {
        static POOL: MsiVectorPool = MsiVectorPool::new();
        let mut lease = MsiVectorLease::allocate_from(&POOL).expect("vector");
        let vector = lease.vector();
        POOL.dispatch(vector, |_| panic!("no handler registered yet"));
        assert!(lease.register_handler(handler));
        let stale = lease.vector();
        drop(lease);
        POOL.dispatch(stale, |_| panic!("revoked handler must not run"));
        assert!(!POOL.holds_handler(stale, handler as *const () as usize));
    }

    #[test]
    fn release_quarantines_vector_when_dispatch_never_drains() {
        static POOL: MsiVectorPool = MsiVectorPool::new();
        let mut lease = MsiVectorLease::allocate_from(&POOL).expect("vector");
        assert!(lease.register_handler(handler));
        let vector = lease.vector();
        let index = usize::from(vector - MSI_VECTOR_FIRST);
        // ORDERING: test-only stand-in for a dispatch that never drains.
        POOL.in_flight[index].fetch_add(1, Ordering::SeqCst);
        // Bounded wait expires: this is the release-from-own-handler case.
        assert!(!POOL.quiesce_in_flight(index, 1000));
        POOL.revoke_and_release(vector, lease.handler);
        lease.committed = true; // avoid second release in Drop
        // ORDERING: test-only observation after the single-threaded release.
        assert!(POOL.allocated[index].load(Ordering::Acquire), "quarantined");
        assert_eq!(POOL.handlers[index].load(Ordering::Acquire), 0);
        // Test cleanup: drain and free the slot.
        // ORDERING: test-only counter drain mirroring the dispatch decrement.
        POOL.in_flight[index].fetch_sub(1, Ordering::SeqCst);
        POOL.allocated[index].store(false, Ordering::Release);
    }
}
