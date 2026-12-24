// SIMD payload implementation shared with the scheduler proof harness.
struct SimdImage {
    task_id: Option<u64>,
    register_ipc: bool,
    epoch: u64,
    state: SimdState,
}
pub(in crate::multitask) struct SlotSimdState {
    busy: AtomicBool,
    image: UnsafeCell<SimdImage>,
}
// SAFETY: all image access is enclosed by the exclusive guard. Its production
// callers exclude local IRQs throughout access and own the slot's Current or
// Prepared bank, which is what excludes every other CPU.
unsafe impl Sync for SlotSimdState {}
struct SimdAccess<'a>(&'a SlotSimdState);
impl Drop for SimdAccess<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        self.0.busy.store(false, Ordering::Release);
        #[cfg(not(test))]
        {
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            self.0.busy.store(false, Ordering::Relaxed);
        }
    }
}
impl SlotSimdState {
    #[cfg(test)] pub(in crate::multitask) const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            image: UnsafeCell::new(SimdImage {
                task_id: None,
                register_ipc: false,
                epoch: 0,
                state: SimdState::new(),
            }),
        }
    }

    fn claim(&self) -> SimdAccess<'_> {
        // Native tests run many threads as one modeled CPU, so they keep the
        // atomic exclusion. A shipping image has IRQs masked here and the bank
        // that excludes other CPUs, which makes the guard an assertion of that
        // contract; a lock-prefixed compare-exchange (a store-buffer barrier,
        // eight times per register-IPC round trip) is not needed to hold it.
        #[cfg(test)]
        assert!(
            self.busy
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok(),
            "overlapping live SIMD access"
        );
        #[cfg(not(test))]
        {
            assert!(!self.busy.load(Ordering::Relaxed), "overlapping live SIMD access");
            self.busy.store(true, Ordering::Relaxed);
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
        }
        SimdAccess(self)
    }
    fn with<R>(&self, f: impl FnOnce(&mut SimdImage) -> R) -> R {
        let _access = self.claim();
        // SAFETY: only this consume-once guard can expose the image.
        f(unsafe { &mut *self.image.get() })
    }
    fn initialize(&self, task_id: u64) {
        self.with(|image| {
            assert!(
                image.task_id.is_none(),
                "live SIMD image rebound without terminal release"
            );
            image.state = SimdState::new();
            image.register_ipc = false;
            image.epoch = image.epoch.wrapping_add(1).max(1);
            image.task_id = Some(task_id);
        });
    }
    fn bound<R>(&self, task_id: u64, f: impl FnOnce(&mut SimdState) -> R) -> R {
        self.with(|image| {
            assert_eq!(image.task_id, Some(task_id), "foreign SIMD task identity");
            f(&mut image.state)
        })
    }
    fn replace(&self, task_id: u64, terminal: bool) {
        self.with(|image| {
            assert_eq!(
                image.task_id,
                Some(task_id),
                "foreign SIMD replacement identity"
            );
            image.state = SimdState::new();
            image.register_ipc = false;
            image.epoch = image.epoch.wrapping_add(1).max(1);
            if terminal {
                image.task_id = None;
            }
        });
    }
}

fn set_register_ipc(image: &mut SimdImage, task_id: u64, active: bool) {
    assert_eq!(
        image.task_id,
        Some(task_id),
        "foreign register IPC SIMD identity"
    );
    assert_ne!(
        image.register_ipc, active,
        "unpaired register IPC SIMD boundary"
    );
    image.register_ipc = active;
}


fn access_has_custody(current: bool, prepared: bool, restoring: bool) -> bool {
    current || (restoring && prepared)
}
