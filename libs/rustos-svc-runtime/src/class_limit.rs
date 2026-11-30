//! The counters of one bounded work class: admission, occupancy and refusals.
//!
//! - **Owner:** `admission` owns the process-global registry and reporting;
//!   this module owns only the per-class state machine, so it runs unmodified
//!   in the p2 source proofs (`formal/ring-proofs.d/p2.tsv`).
//! - **Concurrency:** `in_flight` never exceeds `limit`; a refused caller never
//!   blocks and never changes `in_flight`.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Bounded concurrent executions of one work class.
///
/// Every class counts its own high-water occupancy and refusals, so a pool size
/// can be derived from a measured run instead of guessed. The admission
/// registry reports named classes.
pub struct ClassLimit {
    name: &'static str,
    in_flight: AtomicU32,
    limit: u32,
    /// Highest `in_flight` ever admitted.
    high_water: AtomicU32,
    /// Requests refused because the class was at its limit.
    refused: AtomicU64,
    pub(crate) reported_high_water: AtomicU32,
    pub(crate) reported_refused: AtomicU64,
}

/// What one class measured; the figures a capacity manifest entry cites.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Occupancy {
    pub name: &'static str,
    pub limit: u32,
    pub in_flight: u32,
    pub high_water: u32,
    pub refused: u64,
}

/// RAII execution slot; dropping it releases the slot.
#[must_use = "dropping the permit immediately releases the slot"]
pub struct Permit<'a> {
    class: &'a ClassLimit,
}

impl ClassLimit {
    pub const fn new(limit: u32) -> Self {
        Self::named("", limit)
    }

    /// A class that is reported by name once registered.
    pub const fn named(name: &'static str, limit: u32) -> Self {
        Self {
            name,
            in_flight: AtomicU32::new(0),
            limit,
            high_water: AtomicU32::new(0),
            refused: AtomicU64::new(0),
            reported_high_water: AtomicU32::new(0),
            reported_refused: AtomicU64::new(0),
        }
    }

    pub fn occupancy(&self) -> Occupancy {
        // ORDERING: Relaxed; counters are telemetry and order nothing.
        Occupancy {
            name: self.name,
            limit: self.limit,
            in_flight: self.in_flight.load(Ordering::Relaxed),
            high_water: self.high_water.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
        }
    }

    /// Claims a slot, or `None` when the class is at its limit. Never blocks.
    pub fn try_acquire(&self) -> Option<Permit<'_>> {
        // ORDERING: successful claims and drops change this same atomic, so
        // an admission cannot exceed the limit. Acquire observes the effects
        // published by a released permit; refusal is not a wait for capacity.
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= self.limit {
                // ORDERING: Relaxed telemetry counter.
                self.refused.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // ORDERING: Relaxed; a monotonic high-water mark.
                    self.high_water.fetch_max(current + 1, Ordering::Relaxed);
                    return Some(Permit { class: self });
                }
                Err(seen) => current = seen,
            }
        }
    }

    pub fn in_flight(&self) -> u32 {
        self.in_flight.load(Ordering::Acquire)
    }

    pub const fn limit(&self) -> u32 {
        self.limit
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        // ORDERING: Release publishes the work's effects before the slot reads free.
        self.class.in_flight.fetch_sub(1, Ordering::Release);
    }
}
