use super::*;

/// Rendezvous between one caller and the helpers for one [`LaneJob`].
pub(super) struct JobSlot {
    /// The slot is reserved by a caller (published or not).
    owned: AtomicBool,
    /// `PUBLISHED` bit plus the number of pinned helpers; also the futex word a
    /// retiring caller waits on.
    state: AtomicU32,
    job: AtomicPtr<LaneJob>,
}

pub(super) const PUBLISHED: u32 = 1 << 31;

/// A helper's pin on a published job; the caller cannot retire while it lives.
pub(super) struct Pinned<'a> {
    slot: &'a JobSlot,
    job: &'a LaneJob,
}

impl Deref for Pinned<'_> {
    type Target = LaneJob;
    fn deref(&self) -> &LaneJob {
        self.job
    }
}

impl Drop for Pinned<'_> {
    fn drop(&mut self) {
        // ORDERING: Release orders every access to the job before the caller's
        // Acquire observation of a zero pin count.
        let previous = self.slot.state.fetch_sub(1, Ordering::AcqRel);
        if previous & !PUBLISHED == 1 {
            futex_wake(&self.slot.state, 1);
        }
    }
}

/// Exclusive owner of a slot, before it lends a job to the helpers.
pub(super) struct Reservation<'a>(&'a JobSlot);

impl Reservation<'_> {
    /// Keep the job borrowed until all helpers have dropped their pins. The
    /// callback cannot forget the reservation or retire the slot prematurely.
    pub(super) fn with_job<R>(self, job: &LaneJob, run: impl FnOnce() -> R) -> R {
        self.0.publish(job);
        let result = run();
        drop(self);
        result
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.0.retire();
    }
}

impl JobSlot {
    slot_constructor!();

    pub(super) fn reserve(&self) -> Option<Reservation<'_>> {
        self.owned
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Reservation(self))
    }

    fn publish(&self, job: &LaneJob) {
        self.job
            .store(core::ptr::from_ref(job).cast_mut(), Ordering::Relaxed);
        // ORDERING: Release publishes the job pointer and its fields to a
        // helper whose pinning CAS Acquires this state.
        self.state.fetch_or(PUBLISHED, Ordering::Release);
    }

    pub(super) fn pin(&self) -> Option<Pinned<'_>> {
        loop {
            let state = self.state.load(Ordering::Acquire);
            if state & PUBLISHED == 0 || state == u32::MAX {
                return None;
            }
            if self
                .state
                .compare_exchange(state, state + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // SAFETY: the pin was taken while PUBLISHED was set, and the
                // owner keeps the job alive until the pin count is zero.
                let job = unsafe { &*self.job.load(Ordering::Acquire) };
                return Some(Pinned { slot: self, job });
            }
        }
    }

    /// Unpublishes, waits for every pinned helper to let go, and frees the slot.
    fn retire(&self) {
        self.state.fetch_and(!PUBLISHED, Ordering::AcqRel);
        for _ in 0..RETIRE_SPIN_BEFORE_PARK {
            if self.state.load(Ordering::Acquire) == 0 {
                self.owned.store(false, Ordering::Release);
                return;
            }
            core::hint::spin_loop();
        }
        loop {
            let state = self.state.load(Ordering::Acquire);
            if state == 0 {
                break;
            }
            futex_wait(&self.state, state, PARK_NS);
        }
        self.owned.store(false, Ordering::Release);
    }
}
