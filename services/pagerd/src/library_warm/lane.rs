//! A single outstanding warm job. The helper owns the first row of a pair;
//! the coordinator keeps the manifest, both ranks, reporting and custody.
//! Each has its own chunk, VFS wires and stack. No fault worker participates.
use super::{inspect, publish, Entry, Outcome, VfsFileIdentityWire, WarmHost};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, Ordering};
use rustos_library_cache_policy::MAX_PATH_BYTES;
use rustos_svc_runtime::syscall;

const STARTING: u32 = 0;
const READY: u32 = 1;
const IDLE: u32 = 2;
const QUEUED: u32 = 3;
const BUILDING: u32 = 4;
const DONE: u32 = 5;
const STOPPED: u32 = 6;

/// Copy only the bounded row, never a reference into retryable manifest storage.
struct Job {
    endpoint: u64,
    path: [u8; MAX_PATH_BYTES],
    len: usize,
    bytes: u64,
    sha256: [u8; 32],
}

pub struct WarmLane {
    phase: AtomicU32,
    job: UnsafeCell<MaybeUninit<Job>>,
    building: UnsafeCell<MaybeUninit<VfsFileIdentityWire>>,
    outcome: UnsafeCell<MaybeUninit<Outcome>>,
}

// SAFETY: one serve and one connect can win their startup transitions. QUEUED
// hands the job to serve; BUILDING publishes immutable identity, which stays
// untouched even after DONE publishes the separate terminal result. Only the
// coordinator can take DONE and it cannot queue again until then.
unsafe impl Sync for WarmLane {}

/// Unique coordinator endpoint; dropping it stops the helper before reclaim.
pub struct WarmHelper<'a>(&'a WarmLane);

impl WarmLane {
    pub const fn new() -> Self {
        Self {
            phase: AtomicU32::new(STARTING),
            job: UnsafeCell::new(MaybeUninit::uninit()),
            building: UnsafeCell::new(MaybeUninit::uninit()),
            outcome: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    fn wake(&self) {
        // SAFETY: phase is a live aligned private futex. A lost wake costs
        // at most the backstop; it never hands out ownership.
        unsafe { syscall::futex_wake_private(self.phase.as_ptr(), 1) };
    }

    // ORDERING: each release hands off this phase's data to wait_for's
    // acquire. The bounded futex only parks; it does not order the cells.
    fn set(&self, phase: u32) {
        self.phase.store(phase, Ordering::Release);
        self.wake();
    }

    fn wait_for(&self, ready: impl Fn(u32) -> bool) -> u32 {
        loop {
            let phase = self.phase.load(Ordering::Acquire);
            if ready(phase) {
                return phase;
            }
            // timing(park): bound a lost wake, not the job's VFS deadline.
            let timeout = syscall::KTimespec {
                tv_sec: 1,
                tv_nsec: 0,
            };
            // SAFETY: both arguments remain live for the private futex call.
            let status = unsafe {
                syscall::futex_wait_private_timeout(self.phase.as_ptr(), phase, &timeout)
            };
            if !matches!(status, 0 | -4 | -11 | -110) {
                // timing(backoff): a refused park must not turn into a spin loop.
                syscall::sleep_millis(1);
            }
        }
    }

    /// Only called after successful spawn. A helper denied background priority
    /// or thread identity reports STOPPED; the coordinator proceeds serially.
    pub fn connect(&self) -> Option<WarmHelper<'_>> {
        self.wait_for(|phase| phase != STARTING);
        self.phase
            .compare_exchange(READY, IDLE, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| WarmHelper(self))
    }

    pub fn serve<H: WarmHost>(
        &self,
        host: Option<&mut H>,
        chunk: &mut [u8],
        bind_endpoint: impl Fn(&mut H, u64),
    ) {
        let start = if host.is_some() { READY } else { STOPPED };
        if self
            .phase
            .compare_exchange(STARTING, start, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        self.wake();
        let Some(host) = host else { return };
        while self.wait_for(|phase| matches!(phase, QUEUED | STOPPED)) == QUEUED {
            // SAFETY: acquire of QUEUED transfers one initialized row to the
            // only worker. It cannot be overwritten until the result is taken.
            let job = unsafe { (*self.job.get()).assume_init_read() };
            bind_endpoint(host, job.endpoint);
            let result = match core::str::from_utf8(&job.path[..job.len]) {
                Ok(path) => {
                    let entry = Entry {
                        path,
                        bytes: job.bytes,
                        sha256: job.sha256,
                    };
                    inspect(host, &entry, chunk).and_then(|first| {
                        publish(host, &entry, first, chunk, || {
                            // SAFETY: the worker owns this cell until BUILDING and
                            // leaves it unchanged through collection of DONE.
                            unsafe { (*self.building.get()).write(first.identity) };
                            self.set(BUILDING);
                        })
                    })
                }
                Err(_) => Err(super::Refusal::Skip(super::Skip {
                    stage: super::Stage::NotCanonical,
                    code: 0,
                })),
            };
            // SAFETY: the worker exclusively owns the outcome until DONE.
            unsafe { (*self.outcome.get()).write(result) };
            self.set(DONE);
        }
    }
}

impl WarmHelper<'_> {
    pub(super) fn submit(&mut self, endpoint: u64, entry: Entry<'_>) -> Pending<'_> {
        let mut path = [0; MAX_PATH_BYTES];
        let len = entry.path.len();
        path[..len].copy_from_slice(entry.path.as_bytes());
        let job = Job {
            endpoint,
            path,
            len,
            bytes: entry.bytes,
            sha256: entry.sha256,
        };
        // SAFETY: only connect's winner can submit. Never overwrite an
        // outstanding job, even if a Pending was accidentally forgotten.
        assert_eq!(self.0.phase.load(Ordering::Acquire), IDLE);
        unsafe { (*self.0.job.get()).write(job) };
        self.0.set(QUEUED);
        Pending(self.0)
    }
}

impl Drop for WarmHelper<'_> {
    fn drop(&mut self) {
        assert_eq!(self.0.phase.load(Ordering::Acquire), IDLE);
        self.0.set(STOPPED);
    }
}

#[must_use]
pub(super) struct Pending<'a>(&'a WarmLane);

impl Pending<'_> {
    /// The registry rejects even a *building* file as EEXIST, irrespective of
    /// path or digest. Only different files can stream concurrently. For an
    /// alias, wait for seal/retire before attempting the second create.
    pub(super) fn independent_of(&self, file: VfsFileIdentityWire) -> bool {
        if self.0.wait_for(|phase| matches!(phase, BUILDING | DONE)) == DONE {
            return false;
        }
        // SAFETY: BUILDING acquired its own immutable cell. This Pending's
        // borrow excludes a new job while the helper finishes this one.
        unsafe { *(*self.0.building.get()).assume_init_ref() != file }
    }

    pub(super) fn join(self) -> Outcome {
        self.0.wait_for(|phase| phase == DONE);
        // SAFETY: DONE hands this result to the sole non-copy Pending.
        let result = unsafe { (*self.0.outcome.get()).assume_init_read() };
        self.0.phase.store(IDLE, Ordering::Release);
        result
    }
}
