//! Snapshot worker startup and slot handoff transitions.
use core::sync::atomic::{AtomicU8, Ordering};
use vfsd::SnapshotWorkerAdmission;

const STOPPED: u8 = 0;
const STARTING: u8 = 1;
const RUNNING: u8 = 2;

pub(super) struct Startup(AtomicU8);

impl Startup {
    pub(super) const fn new() -> Self {
        Self(AtomicU8::new(STOPPED))
    }

    // A caller must not report success while another caller can still roll
    // startup back. Refuse concurrent admission rather than wait in ring 3.
    pub(super) fn ensure(
        &self,
        spawn: impl FnOnce() -> Result<(), i64>,
        busy: i64,
    ) -> Result<(), i64> {
        match self
            .0
            .compare_exchange(STOPPED, STARTING, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                let result = spawn();
                self.0.store(
                    if result.is_ok() { RUNNING } else { STOPPED },
                    Ordering::Release,
                );
                result
            }
            Err(RUNNING) => Ok(()),
            Err(_) => Err(busy),
        }
    }
}

pub(super) fn publish(admission: &SnapshotWorkerAdmission, write: impl FnOnce()) -> bool {
    if !admission.try_reserve() {
        return false;
    }
    write();
    admission.publish_ready();
    true
}

pub(super) fn claim<T>(admission: &SnapshotWorkerAdmission, read: impl FnOnce() -> T) -> Option<T> {
    if !admission.try_claim() {
        return None;
    }
    Some(read())
}
