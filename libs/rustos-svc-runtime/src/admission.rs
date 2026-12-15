//! Per-class execution limits for services whose reply authority is bound to
//! the receiving thread.
//!
//! A request cannot be queued to another thread to reply, so overload is
//! handled at the receiving thread: it takes a [`Permit`] before running slow
//! work, or answers a cheap typed refusal that carries no side effect
//! (`OperationPhase::NotAccepted`). The refusal keeps the receiver free for
//! SHORT work; the caller retries inside its own remaining deadline.
use crate::admission_registry::Registry;
pub use crate::class_limit::{ClassLimit, Occupancy, Permit};

const MAX_REGISTERED: usize = 16;
static REGISTERED: Registry<MAX_REGISTERED> = Registry::new();

/// Adds a named static class to the set [`report_changes`] covers. A class
/// registered twice, or past the table, is ignored: reporting is evidence, not
/// authority, and never affects admission.
pub fn register(class: &'static ClassLimit) {
    REGISTERED.register(class);
}

/// Calls `emit` for every registered class whose high-water mark grew, or
/// whose refusal count reached the next power of two, since it was last
/// reported. Allocation-free; meant for a service's periodic housekeeping.
pub fn report_changes(emit: impl FnMut(Occupancy)) {
    REGISTERED.report_changes(emit);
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
