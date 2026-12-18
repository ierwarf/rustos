//! Descriptor retirement detached from the VFS namespace lock.
use alloc::vec::Vec;

/// Removing a cache entry is the linearization point. Its now unobservable
/// descriptor remains owned by this batch until the releasing thread closes it.
pub struct RetiredSnapshotFds {
    first: Option<i32>,
    extra: Vec<i32>,
}

impl RetiredSnapshotFds {
    pub const fn new() -> Self {
        Self { first: None, extra: Vec::new() }
    }

    /// The common one-file eviction needs no allocation. On heap exhaustion
    /// the caller still owns the excess descriptor and must close it.
    pub fn try_push(&mut self, fd: i32) -> Result<(), i32> {
        if self.first.is_none() {
            self.first = Some(fd);
        } else {
            self.extra.try_reserve(1).map_err(|_| fd)?;
            self.extra.push(fd);
        }
        Ok(())
    }

    pub fn release_then_close(self, release: impl FnOnce(), mut close: impl FnMut(i32)) {
        release();
        for fd in self.first.into_iter().chain(self.extra) {
            close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn an_eviction_batch_closes_exact_descriptors_only_after_unlock() {
        let mut batch = RetiredSnapshotFds::new();
        batch.try_push(20).unwrap();
        assert!(batch.extra.is_empty());
        batch.try_push(40).unwrap();
        batch.try_push(10).unwrap();
        let released = Cell::new(false);
        let mut closed = Vec::new();
        batch.release_then_close(|| released.set(true), |fd| {
            assert!(released.get());
            closed.push(fd);
        });
        assert_eq!(closed, [20, 40, 10]);
    }
}
