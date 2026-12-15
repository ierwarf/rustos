//! Kani harness over verbatim lockdep site-census hashing, linear probing, and
//! wrapping 32-bit budget-delta arithmetic (`kernel/nucleus-core/src/util/lockdep/site_census.rs`).

use crate::kani_src::w3_hal_site_census::{
    SITE_CENSUS_SLOTS, budget_delta, budget_exceeded, probe_slot, site_hash_slot,
};

/// `site_hash_slot` and `probe_slot` always stay within `[0, slots)`, probe
/// visits distinct slots for `0..slots`, and `budget_delta`/`budget_exceeded`
/// are exact across arbitrary 32-bit counter wraparound.
#[kani::proof]
fn w3_hal_census_hash_probe_and_budget_delta_invariants() {
    let key_addr: usize = kani::any();
    let first = site_hash_slot(key_addr, SITE_CENSUS_SLOTS);
    assert!(first < SITE_CENSUS_SLOTS);

    let p1: usize = kani::any();
    let p2: usize = kani::any();
    kani::assume(p1 < SITE_CENSUS_SLOTS && p2 < SITE_CENSUS_SLOTS);
    let s1 = probe_slot(first, p1, SITE_CENSUS_SLOTS);
    let s2 = probe_slot(first, p2, SITE_CENSUS_SLOTS);
    assert!(s1 < SITE_CENSUS_SLOTS && s2 < SITE_CENSUS_SLOTS);
    if p1 != p2 {
        assert!(s1 != s2);
        kani::cover!(s1 < s2);
    }

    // Wrapping 32-bit budget delta: adding `inc` charges to `entry` yields exact `inc`.
    let entry: u32 = kani::any();
    let inc: u32 = kani::any();
    let ceiling: u32 = kani::any();
    let current = entry.wrapping_add(inc);
    assert!(budget_delta(current, entry) == inc);
    assert!(budget_exceeded(current, entry, ceiling) == (inc > ceiling));
    kani::cover!(current < entry && inc <= ceiling);
    kani::cover!(current < entry && inc > ceiling);
}
