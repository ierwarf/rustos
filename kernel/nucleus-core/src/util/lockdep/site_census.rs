//! Pure core-only lock-free caller-site census table and budget-delta math.
//!
//! - **Owner:** `work_budget` owns the global lock-site and CPU-identity-site
//!   census tables and budget guards; this module owns the lock-free slot
//!   registration/deduplication protocol and counter delta arithmetic.
//! - **Boundary:** `core` only, so Loom, Shuttle, and Kani execute this exact
//!   source unchanged.
//! - **Concurrency:** Each caller key claims at most one slot via
//!   `CAS(null -> key, Release, Acquire)`. A thread whose CAS fails with
//!   `Err(existing)` checks `existing == key` before probing further so two
//!   concurrent first-time callers for the same site never register duplicate
//!   slots. Every charge executes `counts[slot].fetch_add(1, Release)` after
//!   confirming or publishing `callers[slot] == key`, pairing with `take_raw`'s
//!   `counts[slot].swap(0, Acquire)` so a non-zero count always observes its
//!   non-null caller pointer.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

pub const SITE_CENSUS_SLOTS: usize = 32;
const _: () = assert!(SITE_CENSUS_SLOTS.is_power_of_two());

/// Fibonacci hash bucket in `0..slots` (requires `slots.is_power_of_two()`).
#[inline]
pub const fn site_hash_slot(key_addr: usize, slots: usize) -> usize {
    let mixed = (key_addr as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed >> 32) as usize) & (slots - 1)
}

/// Linear-probe slot index in `0..slots` (requires `slots.is_power_of_two()`).
#[inline]
pub const fn probe_slot(first: usize, probe: usize, slots: usize) -> usize {
    first.wrapping_add(probe) & (slots - 1)
}

/// Wrapping 32-bit counter delta across a budget scope's lifetime.
#[inline]
pub const fn budget_delta(current: u32, entry: u32) -> u32 {
    current.wrapping_sub(entry)
}

/// TEST-HARNESS: check the wrapped counter delta against the scope's ceiling.
#[allow(dead_code)]
#[inline]
pub const fn budget_exceeded(current: u32, entry: u32, ceiling: u32) -> bool {
    budget_delta(current, entry) > ceiling
}

/// Fixed-size lock-free direct-mapped caller-site census table.
pub struct SiteCensusTable<T, const SLOTS: usize> {
    callers: [AtomicPtr<T>; SLOTS],
    counts: [AtomicU64; SLOTS],
}

impl<T, const SLOTS: usize> SiteCensusTable<T, SLOTS> {
    pub const fn new() -> Self {
        Self {
            callers: [const { AtomicPtr::new(core::ptr::null_mut()) }; SLOTS],
            counts: [const { AtomicU64::new(0) }; SLOTS],
        }
    }

    /// Charges one observation for `key`, starting linear probe at `first`.
    /// Returns the claimed/matched slot index, or `None` if `key` is null or
    /// the table is full with other keys.
    #[inline]
    pub fn charge_from_bucket(&self, key: *mut T, first: usize) -> Option<usize> {
        if key.is_null() || SLOTS == 0 || !SLOTS.is_power_of_two() {
            return None;
        }
        for probe in 0..SLOTS {
            let slot = probe_slot(first, probe, SLOTS);
            // ORDERING: Acquire observes a claim published by whichever CPU
            // first registered this site.
            let current = self.callers[slot].load(Ordering::Acquire);
            if current == key {
                // ORDERING: Release pairs with `take_raw`'s Acquire swap so
                // every observer of a non-zero count also observes `key`.
                self.counts[slot].fetch_add(1, Ordering::Release);
                return Some(slot);
            }
            if current.is_null() {
                // ORDERING: Release publishes `key` before its count is
                // incremented; failure Acquire observes a competing winner so
                // a same-key race shares the winner's slot instead of claiming
                // a duplicate slot on the next probe step.
                match self.callers[slot].compare_exchange(
                    core::ptr::null_mut(),
                    key,
                    Ordering::Release,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        self.counts[slot].fetch_add(1, Ordering::Release);
                        return Some(slot);
                    }
                    Err(existing) if existing == key => {
                        self.counts[slot].fetch_add(1, Ordering::Release);
                        return Some(slot);
                    }
                    Err(_) => {}
                }
            }
        }
        None
    }

    /// Charges one observation for `key` using Fibonacci pointer hashing.
    #[inline]
    pub fn charge(&self, key: *mut T) -> Option<usize> {
        if SLOTS == 0 || !SLOTS.is_power_of_two() {
            return None;
        }
        let first = site_hash_slot(key as usize, SLOTS);
        self.charge_from_bucket(key, first)
    }

    /// Atomically drains per-slot counts and returns `(caller_ptr, count)` for
    /// every slot whose drained count was non-zero.
    pub fn take_raw(&self) -> [(*mut T, u64); SLOTS] {
        let mut census = [(core::ptr::null_mut(), 0_u64); SLOTS];
        for slot in 0..SLOTS {
            // ORDERING: Acquire pairs with `charge_from_bucket`'s Release
            // `fetch_add`, ensuring the slot's published caller pointer is
            // visible whenever `count != 0`.
            let count = self.counts[slot].swap(0, Ordering::Acquire);
            if count == 0 {
                continue;
            }
            // ORDERING: Acquire pairs with the slot claim CAS.
            let caller = self.callers[slot].load(Ordering::Acquire);
            census[slot] = (caller, count);
        }
        census
    }

    /// Clears counts before caller slots for an idle phase switch.
    pub fn clear(&self) {
        for count in &self.counts {
            count.store(0, Ordering::Relaxed);
        }
        for caller in &self.callers {
            caller.store(core::ptr::null_mut(), Ordering::Release);
        }
    }

    // TEST-HARNESS: check unique caller identity after colliding insertions.
    #[allow(dead_code)]
    pub fn slot_caller(&self, slot: usize) -> *mut T {
        self.callers[slot].load(Ordering::Acquire)
    }

    // TEST-HARNESS: check exact accounting after colliding insertions.
    #[allow(dead_code)]
    pub fn slot_count(&self, slot: usize) -> u64 {
        self.counts[slot].load(Ordering::Acquire)
    }
}
