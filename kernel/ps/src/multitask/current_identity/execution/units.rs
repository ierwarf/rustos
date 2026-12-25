//! Core-only execution-unit words: the per-task reference count and the per-CPU
//! bank cells. `execution.rs` keeps identity, reap and admission policy;
//! `banks.rs` keeps the bank roles. Every atomic transition on these words lives here.
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Takes one unit. `false` only when the count would overflow.
pub fn acquire(count: &AtomicU32) -> bool {
    // ORDERING: AcqRel pairs with the zero-reference teardown checks.
    count.fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| count.checked_add(1)).is_ok()
}

/// Gives one unit back and returns the count it left. Exactly one releaser sees
/// `1`: the last release, which alone may request the reap.
pub fn release(count: &AtomicU32) -> u32 {
    // ORDERING: AcqRel release pairs with zero-ref teardown checks.
    let Ok(previous) = count
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| count.checked_sub(1))
    else {
        panic!("current_identity::execution::units: execution permit released twice");
    };
    previous
}

/// Encodes a unit parked in a bank cell (`0` is empty).
pub fn encode(slot: usize) -> usize {
    slot + 1
}

/// Decodes a bank cell word; `None` for an empty cell.
pub fn decode(encoded: usize) -> Option<usize> {
    (encoded != 0).then(|| encoded - 1)
}

/// Moves a unit into a bank cell and returns the word it displaced. Only the
/// IRQ-excluded owning CPU writes a bank cell, so this is a load and a store.
pub fn bank_put(cell: &AtomicUsize, encoded: usize) -> usize {
    let previous = cell.load(Ordering::Relaxed);
    cell.store(encoded, Ordering::Release);
    previous
}

/// Empties a bank cell and returns the word it held.
pub fn bank_take(cell: &AtomicUsize) -> usize {
    let previous = cell.load(Ordering::Relaxed);
    if previous != 0 {
        cell.store(0, Ordering::Release);
    }
    previous
}
