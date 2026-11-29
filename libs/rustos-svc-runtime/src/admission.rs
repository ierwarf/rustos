//! Per-class execution limits for services whose reply authority is bound to
//! the receiving thread.
//!
//! A request cannot be queued to another thread to reply, so overload is
//! handled at the receiving thread: it takes a [`Permit`] before running slow
//! work, or answers a cheap typed refusal that carries no side effect
//! (`OperationPhase::NotAccepted`). The refusal keeps the receiver free for
//! SHORT work; the caller retries inside its own remaining deadline.
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

/// Bounded concurrent executions of one work class.
///
/// Every class counts its own high-water occupancy and refusals, so a pool size
/// can be derived from a measured run instead of guessed. A class registered
/// with [`register`] is reported by [`report_changes`].
pub struct ClassLimit {
    name: &'static str,
    in_flight: AtomicU32,
    limit: u32,
    /// Highest `in_flight` ever admitted.
    high_water: AtomicU32,
    /// Requests refused because the class was at its limit.
    refused: AtomicU64,
    reported_high_water: AtomicU32,
    reported_refused: AtomicU64,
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
        // ORDERING: AcqRel makes the claim and its release totally ordered, so
        // `in_flight` never exceeds `limit` and a refused caller observes the
        // slots other permits have already returned.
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

const MAX_REGISTERED: usize = 16;
static REGISTERED: [AtomicPtr<ClassLimit>; MAX_REGISTERED] =
    [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_REGISTERED];

/// Adds a named static class to the set [`report_changes`] covers. A class
/// registered twice, or past the table, is ignored: reporting is evidence, not
/// authority, and never affects admission.
pub fn register(class: &'static ClassLimit) {
    let pointer = core::ptr::from_ref(class).cast_mut();
    for slot in &REGISTERED {
        match slot.compare_exchange(
            core::ptr::null_mut(),
            pointer,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return,
            Err(existing) if existing == pointer => return,
            Err(_) => {}
        }
    }
}

/// Calls `emit` for every registered class whose high-water mark grew, or
/// whose refusal count reached the next power of two, since it was last
/// reported. Allocation-free; meant for a service's periodic housekeeping.
pub fn report_changes(mut emit: impl FnMut(Occupancy)) {
    for slot in &REGISTERED {
        let pointer = slot.load(Ordering::Acquire);
        if pointer.is_null() {
            return;
        }
        // SAFETY: only `register` stores here and it takes `&'static`.
        let class = unsafe { &*pointer };
        let seen = class.occupancy();
        let grown = seen.high_water > class.reported_high_water.load(Ordering::Relaxed);
        let reported_refused = class.reported_refused.load(Ordering::Relaxed);
        let refused = if reported_refused == 0 {
            seen.refused > 0
        } else {
            seen.refused >= reported_refused.saturating_mul(2)
        };
        if grown || refused {
            class.reported_high_water.store(seen.high_water, Ordering::Relaxed);
            class.reported_refused.store(seen.refused, Ordering::Relaxed);
            emit(seen);
        }
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        // ORDERING: Release publishes the work's effects before the slot reads free.
        self.class.in_flight.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_is_never_exceeded_and_release_restores_capacity() {
        let class = ClassLimit::new(2);
        let a = class.try_acquire().expect("first");
        let _b = class.try_acquire().expect("second");
        assert!(class.try_acquire().is_none(), "third must be refused, not queued");
        assert_eq!(class.in_flight(), 2);
        drop(a);
        assert!(class.try_acquire().is_some());
    }

    #[test]
    fn occupancy_records_high_water_and_refusals() {
        let class = ClassLimit::named("test", 2);
        let a = class.try_acquire().unwrap();
        let b = class.try_acquire().unwrap();
        assert!(class.try_acquire().is_none());
        assert!(class.try_acquire().is_none());
        drop((a, b));
        let seen = class.occupancy();
        assert_eq!((seen.limit, seen.in_flight, seen.high_water, seen.refused), (2, 0, 2, 2));
    }

    #[test]
    fn a_registered_class_is_reported_when_it_grows_and_at_doubling_refusals() {
        static CLASS: ClassLimit = ClassLimit::named("reported", 1);
        register(&CLASS);
        register(&CLASS);
        let mut lines = alloc::vec::Vec::new();
        report_changes(|seen| lines.push(seen));
        assert!(lines.iter().all(|seen| seen.name != "reported"), "nothing happened yet");
        let permit = CLASS.try_acquire().unwrap();
        report_changes(|seen| lines.push(seen));
        assert_eq!(lines.iter().filter(|seen| seen.name == "reported").count(), 1);
        let _ = CLASS.try_acquire(); // refusal 1
        let _ = CLASS.try_acquire(); // refusal 2
        let _ = CLASS.try_acquire(); // refusal 3
        let before = lines.len();
        report_changes(|seen| lines.push(seen));
        assert_eq!(lines.len(), before + 1, "first refusal burst is reported once");
        report_changes(|seen| lines.push(seen));
        assert_eq!(lines.len(), before + 1, "no change, no line");
        drop(permit);
    }

    #[test]
    fn zero_limit_admits_nothing() {
        assert!(ClassLimit::new(0).try_acquire().is_none());
    }
}
