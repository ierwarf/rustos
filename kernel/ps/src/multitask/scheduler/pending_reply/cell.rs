//! CPU-private deferred reply storage. Callers hold the local IRQ mask.
use super::Pending;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub(super) struct Cell {
    present: AtomicBool,
    value: UnsafeCell<Option<Pending>>,
}

// SAFETY: each cell is accessed only by its owning CPU with IRQs masked.
unsafe impl Sync for Cell {}

impl Cell {
    pub(super) const fn new() -> Self {
        Self {
            present: AtomicBool::new(false),
            value: UnsafeCell::new(None),
        }
    }

    pub(super) fn present(&self) -> bool {
        self.present.load(Ordering::Relaxed)
    }

    pub(super) fn stash(&self, pending: Pending, eligible: impl FnOnce() -> bool) -> bool {
        self.with_value(|slot| {
            if slot.is_some() || !eligible() {
                return false;
            }
            *slot = Some(pending);
            self.present.store(true, Ordering::Relaxed);
            true
        })
    }

    pub(super) fn take(&self, only_for: Option<u64>) -> Option<Pending> {
        self.with_value(|slot| {
            let pending = (*slot)?;
            if only_for.is_some_and(|task| task != pending.replier) {
                return None;
            }
            *slot = None;
            self.present.store(false, Ordering::Relaxed);
            Some(pending)
        })
    }

    fn with_value<R>(&self, f: impl FnOnce(&mut Option<Pending>) -> R) -> R {
        // SAFETY: the caller owns the masked CPU cell, or is doing boot reset.
        f(unsafe { &mut *self.value.get() })
    }

    pub(super) fn reset(&self) {
        // SAFETY: reset is called before CPUs publish or access cells.
        self.with_value(|slot| *slot = None);
        self.present.store(false, Ordering::Relaxed);
    }
}
