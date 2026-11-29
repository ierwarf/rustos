//! Per-class execution limits for services whose reply authority is bound to
//! the receiving thread.
//!
//! A request cannot be queued to another thread to reply, so overload is
//! handled at the receiving thread: it takes a [`Permit`] before running slow
//! work, or answers a cheap typed refusal that carries no side effect
//! (`OperationPhase::NotAccepted`). The refusal keeps the receiver free for
//! SHORT work; the caller retries inside its own remaining deadline.
use core::sync::atomic::{AtomicU32, Ordering};

/// Bounded concurrent executions of one work class.
pub struct ClassLimit {
    in_flight: AtomicU32,
    limit: u32,
}

/// RAII execution slot; dropping it releases the slot.
#[must_use = "dropping the permit immediately releases the slot"]
pub struct Permit<'a> {
    class: &'a ClassLimit,
}

impl ClassLimit {
    pub const fn new(limit: u32) -> Self {
        Self { in_flight: AtomicU32::new(0), limit }
    }

    /// Claims a slot, or `None` when the class is at its limit. Never blocks.
    pub fn try_acquire(&self) -> Option<Permit<'_>> {
        // ORDERING: AcqRel makes the claim and its release totally ordered, so
        // `in_flight` never exceeds `limit` and a refused caller observes the
        // slots other permits have already returned.
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= self.limit {
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Permit { class: self }),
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
    fn zero_limit_admits_nothing() {
        assert!(ClassLimit::new(0).try_acquire().is_none());
    }
}
