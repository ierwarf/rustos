//! Core-only atomic words of cohort publication.
//!
//! Each root task keeps a batch word `epoch << 2 | phase` (phase: idle, PENDING,
//! COMPLETE or POISON). Each member slot keeps a cookie: `epoch << 32 | (root + 1)`
//! while sealed, `0` when free. `cohort.rs` keeps the pins, the writer leaves and
//! the quarantine; every compare-exchange on these two words lives here.
use core::sync::atomic::{AtomicU64, Ordering};

pub const PENDING: u64 = 1;
pub const COMPLETE: u64 = 2;
pub const POISON: u64 = 3;
/// The cookie keeps `root + 1` (1..=u32::MAX) in its low 32 bits, so 32-bit root
/// indices never alias the epoch.
pub const COOKIE_ROOT_BITS: u32 = 32;
pub const COOKIE_ROOT_MASK: u64 = (1 << COOKIE_ROOT_BITS) - 1;

/// The sealed cookie of `root` in `epoch`.
pub fn cookie(epoch: u64, root: usize) -> u64 {
    epoch << COOKIE_ROOT_BITS | (root as u64 + 1)
}

/// The batch word of `epoch` in `phase`.
pub fn phase(epoch: u64, phase: u64) -> u64 {
    epoch << 2 | phase
}

/// Starts a cohort: idle -> PENDING of the next epoch. `None` while a cohort is
/// pending, complete or poisoned on this root, or when the epoch would overflow.
pub fn begin(batch: &AtomicU64) -> Option<u64> {
    let old = batch.load(Ordering::Acquire);
    if old & 3 != 0 {
        return None;
    }
    let epoch = (old >> 2)
        .checked_add(1)
        .filter(|epoch| *epoch <= u64::MAX >> COOKIE_ROOT_BITS)?;
    batch
        .compare_exchange(old, phase(epoch, PENDING), Ordering::AcqRel, Ordering::Acquire)
        .ok()?;
    Some(epoch)
}

/// Publishes the complete phase: PENDING -> COMPLETE of exactly `epoch`.
pub fn publish(batch: &AtomicU64, epoch: u64) {
    let Ok(_) = batch.compare_exchange(
        phase(epoch, PENDING),
        phase(epoch, COMPLETE),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) else {
        panic!("current_identity::cohort_word: cohort lost exact completion epoch ({epoch})");
    };
}

/// The single release point: PENDING or COMPLETE of `epoch` -> idle of `epoch`.
pub fn release(batch: &AtomicU64, epoch: u64) {
    let current = batch.load(Ordering::Acquire);
    assert!(current == phase(epoch, PENDING) || current == phase(epoch, COMPLETE));
    let Ok(_) = batch.compare_exchange(
        current,
        phase(epoch, 0),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) else {
        panic!("current_identity::cohort_word: cohort release lost producer (epoch={epoch}, current={current:#x})");
    };
}

/// Poisons `epoch` after partial effects: PENDING or COMPLETE -> POISON.
pub fn poison(batch: &AtomicU64, epoch: u64) {
    let current = batch.load(Ordering::Acquire);
    assert!(current == phase(epoch, PENDING) || current == phase(epoch, COMPLETE));
    let Ok(_) = batch.compare_exchange(
        current,
        phase(epoch, POISON),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) else {
        panic!("current_identity::cohort_word: cohort poison lost producer (epoch={epoch}, current={current:#x})");
    };
}

/// Seals a member with its cookie. The caller holds the slot's writer leaf.
pub fn seal(member: &AtomicU64, cookie: u64) {
    // ORDERING: Release publishes cohort cookie membership under the writer leaf.
    member.store(cookie, Ordering::Release);
}

/// Unseals a member: clears exactly `cookie`, never a foreign seal.
pub fn unseal(member: &AtomicU64, cookie: u64) {
    let Ok(_) = member.compare_exchange(cookie, 0, Ordering::AcqRel, Ordering::Acquire) else {
        panic!("current_identity::cohort_word: cohort unsealed a foreign slot epoch (cookie={cookie:#x})");
    };
}

/// Whether a member word admits work: free, or sealed by a cohort whose root batch
/// is COMPLETE for the sealed epoch. A PENDING, poisoned or released cohort refuses.
pub fn admissible(member: u64, batch_of_root: impl FnOnce(usize) -> Option<&'static AtomicU64>) -> bool {
    if member == 0 {
        return true;
    }
    let root = ((member & COOKIE_ROOT_MASK) - 1) as usize;
    batch_of_root(root).is_some_and(|batch| {
        // ORDERING: Acquire pairs with the publish/release CAS on the batch word.
        batch.load(Ordering::Acquire) == phase(member >> COOKIE_ROOT_BITS, COMPLETE)
    })
}
