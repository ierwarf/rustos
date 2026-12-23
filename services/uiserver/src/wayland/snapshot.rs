//! Off-thread, budgeted wl_shm snapshots.
//!
//! A wl_shm pool fd is chosen by the client. The compositor never maps it (a
//! truncate would SIGBUS the compositor); it `pread`s owned copies instead, and
//! on RustOS a vfsd-backed file makes that `pread` one service call that can
//! take a whole IPC deadline. Doing it on the UI thread let one slow or hostile
//! client stall input, presentation and every other client. This module moves
//! the read, BGRA conversion and opacity proof to a small bounded worker pool:
//!
//! * the UI thread only *plans* a commit and later *applies* the finished pixels
//!   (a memcpy), so it never waits on a client fd;
//! * [`FairQueue`] enforces per-client and global in-flight byte budgets, at
//!   most one running job per client (a stuck client pins one worker, never
//!   the pool), FIFO fairness across clients, per-job age expiry and
//!   cancellation;
//! * a job holds an `Arc<OwnedFd>`, so closing the pool cannot recycle the fd
//!   number under a running `pread`.
//!
//! Prior art and invariants: `docs/ai/ui-startup-readiness.md`.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::*;

/// Largest in-flight snapshot bytes one client may hold. Two maximum-size
/// buffers (`MAX_WAYLAND_SHM_POOL_BYTES` each).
pub(super) const SNAPSHOT_CLIENT_BYTES: usize = 2 * MAX_WAYLAND_SHM_POOL_BYTES;
/// In-flight snapshot bytes across all clients.
pub(super) const SNAPSHOT_TOTAL_BYTES: usize = 4 * MAX_WAYLAND_SHM_POOL_BYTES;
/// Jobs one client may have queued or running. A client commits at most once
/// per surface per snapshot (later commits coalesce), so this bounds surfaces.
pub(super) const SNAPSHOT_CLIENT_JOBS: usize = 16;
/// Workers are spawned on demand up to this cap. Together with one running job
/// per client, a stalled client pins one worker and `cap` stalled clients are
/// needed to starve the pool.
pub(super) const SNAPSHOT_MAX_WORKERS: usize = 4;
/// Age after which a job is cancelled and its client told the buffer was
/// unreadable. Larger than two worst-case service calls
/// (`IPC_BOOT_CONTROL_HARD_LIMIT_MS`).
pub(super) const SNAPSHOT_JOB_BUDGET: Duration = Duration::from_secs(12);

use super::snapshot_queue::{FairQueue, Finish, JobId, Limits, Refused};
use super::snapshot_releases::SnapshotReleases;

/// What to read, fully planned on the UI thread and executable anywhere.
pub(super) struct SnapshotSpec {
    pub(super) fd: Arc<OwnedFd>,
    pub(super) read_start: usize,
    pub(super) read_len: usize,
    pub(super) layout: SnapshotLayout,
    /// Output mapping to compute on the worker for a full snapshot, so the UI
    /// thread only applies the result.
    pub(super) premap: Option<PremapSpec>,
}

/// Every input of `map_buffer_for_output` besides the pixels. The UI thread
/// uses a premapped result only if these still equal its own at apply time.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct PremapSpec {
    pub(super) mapping: BufferMapping,
    pub(super) viewport: ViewportState,
    pub(super) output_scale: usize,
}

/// `map_buffer_for_output` computed off the UI thread. `output` is `None` for
/// the zero-copy identity mapping.
#[derive(Debug)]
pub(super) struct Premapped {
    pub(super) spec: PremapSpec,
    pub(super) output: Option<(Vec<u32>, usize, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SnapshotLayout {
    Full {
        width: usize,
        height: usize,
        stride: usize,
        has_alpha: bool,
    },
    Damage {
        damage: Rect,
        stride: usize,
        has_alpha: bool,
    },
}

#[derive(Debug)]
pub(super) enum SnapshotPixels {
    Full {
        pixels: Vec<u32>,
        width: usize,
        height: usize,
        opaque: bool,
        premapped: Option<Premapped>,
    },
    Damage(DamageSnapshot),
}

/// The proof belongs to exactly these packed rows, not the whole surface.
#[derive(Debug)]
pub(super) struct DamageSnapshot {
    pub(super) damage: Rect,
    pub(super) rows: Vec<u32>,
    pub(super) opaque: bool,
}

/// Worker-side cost of one snapshot job. Filled only while the UI profiler is
/// enabled; otherwise every field stays at its default and no clock is read.
#[derive(Clone, Copy, Default)]
pub(super) struct SnapshotTiming {
    pub(super) run_start: Option<Instant>,
    pub(super) run_end: Option<Instant>,
    /// Time inside `pread` calls, and how many were issued.
    pub(super) read: Duration,
    pub(super) reads: u32,
}

thread_local! {
    /// `pread` time of the job a worker thread is running; taken by `worker`.
    static READ_STATS: std::cell::Cell<(Duration, u32)> = const { std::cell::Cell::new((Duration::ZERO, 0)) };
}

/// Run one positioned read, charging its wall time to the current job when the
/// profiler is on.
fn timed_read<T>(read: impl FnOnce() -> T) -> T {
    if !crate::profile::enabled() {
        return read();
    }
    let started = Instant::now();
    let result = read();
    let elapsed = started.elapsed();
    READ_STATS.with(|stats| {
        let (total, count) = stats.get();
        stats.set((total.saturating_add(elapsed), count.saturating_add(1)));
    });
    result
}

fn take_read_stats() -> (Duration, u32) {
    READ_STATS.with(|stats| stats.replace((Duration::ZERO, 0)))
}

/// Largest staging buffer a snapshot worker keeps between jobs.
const MAX_RETAINED_SCRATCH_BYTES: usize = 32 * 1024 * 1024;

/// Sparse patches should not read many full-width rows just to extract a few
/// pixels. Keep the extra positioned-read count bounded, and only choose it
/// when the avoided padding is substantial; tall/dense buffers keep one read.
const MAX_SPARSE_ROW_READS: usize = 8;
const MIN_SPARSE_PADDING_BYTES: usize = 64 * 1024;

fn read_sparse_rows(width_bytes: usize, height: usize, stride: usize, read_len: usize) -> bool {
    height > 1
        && height <= MAX_SPARSE_ROW_READS
        && stride > width_bytes
        && width_bytes.checked_mul(height).is_some_and(|tight| {
            tight.checked_mul(4).is_some_and(|four| read_len >= four)
                && read_len.saturating_sub(tight) >= MIN_SPARSE_PADDING_BYTES
        })
}

impl SnapshotSpec {
    /// Read and convert. Pure with respect to compositor state: nothing here
    /// touches a surface, so a failure or a cancellation leaves no trace.
    #[cfg(test)]
    pub(super) fn run(self) -> io::Result<SnapshotPixels> {
        let mut scratch = Vec::new();
        self.run_with_scratch(&mut scratch)
    }

    fn run_with_scratch(self, scratch: &mut Vec<u8>) -> io::Result<SnapshotPixels> {
        let (width, height, stride, has_alpha) = match self.layout {
            SnapshotLayout::Full {
                width,
                height,
                stride,
                has_alpha,
            } => (width, height, stride, has_alpha),
            SnapshotLayout::Damage {
                damage,
                stride,
                has_alpha,
            } => (damage.width, damage.height, stride, has_alpha),
        };
        let pixels = self.read_pixels(width, height, stride, has_alpha, scratch)?;
        // Prove opacity on these exact owned pixels, not on the client fd or
        // just the visible viewport. Any crop, rotation or bilinear remap of
        // a fully opaque original remains opaque. A patch proves only its rows.
        let opaque = !has_alpha || crate::simd::all_pixels_opaque_u32(&pixels);
        Ok(match self.layout {
            SnapshotLayout::Full { .. } => {
                // A mapping error is not reported here: the UI thread maps again
                // and posts the protocol error to the client exactly as before.
                let premapped = self.premap.and_then(|spec| {
                    let started = crate::profile::enabled().then(Instant::now);
                    let mapped = super::viewport::map_buffer_for_output(
                        &pixels,
                        width,
                        height,
                        spec.mapping,
                        &spec.viewport,
                        spec.output_scale,
                    );
                    if let Some(started) = started {
                        crate::profile::record_snapshot_map(started.elapsed());
                    }
                    mapped.ok().map(|output| Premapped { spec, output })
                });
                SnapshotPixels::Full {
                    pixels,
                    width,
                    height,
                    opaque,
                    premapped,
                }
            }
            SnapshotLayout::Damage { damage, .. } => SnapshotPixels::Damage(DamageSnapshot {
                damage,
                rows: pixels,
                opaque,
            }),
        })
    }

    fn read_pixels(
        &self,
        width: usize,
        height: usize,
        stride: usize,
        has_alpha: bool,
        scratch: &mut Vec<u8>,
    ) -> io::Result<Vec<u32>> {
        let bad = || io::Error::from(io::ErrorKind::InvalidData);
        let width_bytes = width.checked_mul(4).ok_or_else(bad)?;
        let count = checked_wayland_pixel_count(width, height).ok_or_else(bad)?;
        let tight_len = count.checked_mul(4).ok_or_else(bad)?;
        let needed = (height - 1)
            .checked_mul(stride)
            .and_then(|prefix| prefix.checked_add(width_bytes))
            .ok_or_else(bad)?;
        if stride < width_bytes || needed > self.read_len {
            return Err(bad());
        }
        let mut pixels: Vec<u32> = Vec::new();
        pixels
            .try_reserve_exact(count)
            .map_err(|_| io::Error::from_raw_os_error(libc::ENOMEM))?;
        let sparse_rows = read_sparse_rows(width_bytes, height, stride, self.read_len);
        if (self.read_len == tight_len && (stride == width_bytes || height == 1)) || sparse_rows {
            // Tight damage and single-row patches have the same native pixel
            // layout as a full tight buffer. Sparse patches read each short
            // row into that same final allocation. Neither needs a staging
            // copy or a preliminary zero fill.
            // SAFETY: capacity is at least `count` u32s, and MaybeUninit<u8>
            // permits pread to initialize the allocation before publication.
            let spare_bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    pixels.as_mut_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                    tight_len,
                )
            };
            if sparse_rows {
                for (row, dst) in spare_bytes.chunks_exact_mut(width_bytes).enumerate() {
                    let offset = row.checked_mul(stride)
                        .and_then(|offset| self.read_start.checked_add(offset))
                        .ok_or_else(bad)?;
                    timed_read(|| {
                        super::shm::read_shm_snapshot_into_uninit(self.fd.as_raw_fd(), offset, dst)
                    })?;
                }
            } else {
                timed_read(|| {
                    super::shm::read_shm_snapshot_into_uninit(
                        self.fd.as_raw_fd(),
                        self.read_start,
                        spare_bytes,
                    )
                })?;
            }
            // SAFETY: pread initialized every byte, and all u32 bit patterns
            // are valid. No partially read allocation is ever published.
            unsafe {
                pixels.set_len(count);
            }
            if !has_alpha {
                for pixel in &mut pixels {
                    *pixel |= 0xff00_0000;
                }
            }
        } else {
            timed_read(|| {
                super::shm::read_shm_snapshot_into(
                    self.fd.as_raw_fd(),
                    self.read_start,
                    self.read_len,
                    scratch,
                )
            })?;
            let spare = &mut pixels.spare_capacity_mut()[..count];
            for (row, dst) in spare.chunks_exact_mut(width).enumerate() {
                let start = row * stride;
                let src = &scratch[start..start + width_bytes];
                if !copy_wayland_bgra_row_uninit(src, dst, has_alpha) {
                    return Err(bad());
                }
            }
            // SAFETY: the row helper initialized all `width * height` slots;
            // no u32 reference was formed while any slot was uninitialized.
            unsafe {
                pixels.set_len(count);
            }
        }
        Ok(pixels)
    }
}

/// Copy a finished damage patch into the retained surface pixels. Returns
/// false, leaving `dst` untouched, when the patch does not fit.
pub(super) fn blit_damage(
    dst: &mut Arc<Vec<u32>>,
    dst_width: usize,
    dst_height: usize,
    damage: Rect,
    rows: &[u32],
) -> bool {
    if dst_width.checked_mul(dst_height) != Some(dst.len())
        || damage.x.checked_add(damage.width).is_none_or(|end| end > dst_width)
        || damage.y.checked_add(damage.height).is_none_or(|end| end > dst_height)
        || damage.width.checked_mul(damage.height) != Some(rows.len())
    {
        return false;
    }
    if damage.is_empty() {
        return true;
    }
    let pixels = Arc::make_mut(dst);
    if damage.x == 0 && damage.width == dst_width {
        let start = damage.y * dst_width;
        pixels[start..start + rows.len()].copy_from_slice(rows);
        return true;
    }
    for row in 0..damage.height {
        let dst_start = (damage.y + row) * dst_width + damage.x;
        pixels[dst_start..dst_start + damage.width]
            .copy_from_slice(&rows[row * damage.width..(row + 1) * damage.width]);
    }
    true
}

pub(super) struct Completion {
    pub(super) id: JobId,
    pub(super) result: io::Result<SnapshotPixels>,
    pub(super) timing: SnapshotTiming,
}

struct Shared {
    state: Mutex<ServiceState>,
    work: Condvar,
    epoch: Instant,
}

struct ServiceState {
    queue: FairQueue<ClientId, SnapshotSpec>,
    done: Vec<Completion>,
    releases: SnapshotReleases<wl_buffer::WlBuffer>,
    workers: usize,
    running: usize,
    waker: Option<UiWakeSender>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, ServiceState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }
}

pub(super) struct SnapshotService {
    shared: Arc<Shared>,
}

impl SnapshotService {
    pub(super) fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(ServiceState {
                    queue: FairQueue::new(Limits {
                        client_jobs: SNAPSHOT_CLIENT_JOBS,
                        client_bytes: SNAPSHOT_CLIENT_BYTES,
                        total_bytes: SNAPSHOT_TOTAL_BYTES,
                    }),
                    done: Vec::new(),
                    releases: SnapshotReleases::new(),
                    workers: 0,
                    running: 0,
                    waker: None,
                }),
                work: Condvar::new(),
                epoch: Instant::now(),
            }),
        }
    }

    pub(super) fn set_waker(&self, waker: UiWakeSender) {
        self.shared.lock().waker = Some(waker);
    }

    pub(super) fn submit(&self, client: ClientId, spec: SnapshotSpec) -> Result<JobId, Refused> {
        let bytes = spec.read_len;
        let mut state = self.shared.lock();
        let now = self.shared.now();
        let id = state.queue.submit(client, spec, bytes, now)?;
        // An idle or starting worker can service one runnable client. In
        // particular, a just-notified sleeper is not idle capacity for every
        // subsequent submit in the same burst.
        let spawn = state.workers < SNAPSHOT_MAX_WORKERS
            && state.queue.has_worker_demand(state.workers - state.running);
        if spawn {
            // Counted before the spawn so concurrent submits cannot overshoot.
            state.workers += 1;
        }
        drop(state);
        if spawn {
            let shared = Arc::clone(&self.shared);
            let spawned = crate::sys::spawn_ui_thread(
                crate::sys::UiThreadRole::Background,
                "uiserver-shm-snapshot",
                move || {
                    let mut scratch = Vec::new();
                    worker(shared, move |spec| {
                        let result = spec.run_with_scratch(&mut scratch);
                        // Keep the staging buffer across frames, but never pin
                        // a one-off huge pool read for the thread's lifetime.
                        scratch.clear();
                        scratch.shrink_to(MAX_RETAINED_SCRATCH_BYTES);
                        result
                    });
                },
            );
            if spawned.is_err() {
                // The job stays queued for an existing worker; with none at all
                // it expires and the client is told, rather than hanging.
                self.shared.lock().workers -= 1;
                diag_line("uiserver: shm snapshot worker failed to start");
            }
        }
        self.shared.work.notify_one();
        Ok(id)
    }

    /// A running read still uses the client buffer after cancellation. Keep
    /// its release on the UI thread until that read has actually returned.
    pub(super) fn cancel_with_release(&self, id: JobId, release: Option<wl_buffer::WlBuffer>) -> Option<wl_buffer::WlBuffer> {
        let mut state = self.shared.lock();
        let ServiceState { queue, releases, .. } = &mut *state;
        super::snapshot_custody::cancel(queue, releases, id, release)
    }

    pub(super) fn take_cancelled_releases(&self) -> Vec<wl_buffer::WlBuffer> {
        self.shared.lock().releases.take()
    }

    pub(super) fn take_completions(&self) -> Vec<Completion> {
        std::mem::take(&mut self.shared.lock().done)
    }

    /// Return the drained allocation after applying completions without
    /// holding the worker lock. A worker may already have queued another
    /// batch; in that case its live entries and allocation take precedence.
    pub(super) fn recycle_completions(&self, completions: Vec<Completion>) {
        debug_assert!(completions.is_empty());
        if completions.capacity() == 0 {
            return;
        }
        let mut state = self.shared.lock();
        if state.done.is_empty() && state.done.capacity() < completions.capacity() {
            state.done = completions;
        }
    }

    /// Cancel and return every job past its age budget.
    pub(super) fn reap_expired(&self) -> Vec<JobId> {
        let mut state = self.shared.lock();
        let expired = state.queue.expired(self.shared.now(), SNAPSHOT_JOB_BUDGET);
        for id in &expired {
            state.queue.cancel(*id);
        }
        expired
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        let oldest = self.shared.lock().queue.oldest_submitted_at?;
        self.shared.epoch.checked_add(oldest + SNAPSHOT_JOB_BUDGET)
    }

    /// Completion and expiry readiness share one lock. A cached oldest live
    /// submission makes the common no-completion path independent of job count.
    pub(super) fn needs_service(&self) -> bool {
        let state = self.shared.lock();
        !state.done.is_empty() || state.releases.has_ready()
            || state.queue.has_expired(self.shared.now(), SNAPSHOT_JOB_BUDGET)
    }
}

fn worker(shared: Arc<Shared>, mut run: impl FnMut(SnapshotSpec) -> io::Result<SnapshotPixels>) {
    loop {
        let (id, spec) = {
            let mut state = shared.lock();
            loop {
                if let Some(job) = state.queue.next() {
                    state.running += 1;
                    break job;
                }
                state = shared
                    .work
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        let run_start = crate::profile::enabled().then(Instant::now);
        let result = run(spec);
        let timing = match run_start {
            Some(run_start) => {
                let (read, reads) = take_read_stats();
                SnapshotTiming { run_start: Some(run_start), run_end: Some(Instant::now()), read, reads }
            }
            None => SnapshotTiming::default(),
        };
        let mut state = shared.lock();
        state.running -= 1;
        let ServiceState { queue, releases, .. } = &mut *state;
        let (finish, release_ready) = super::snapshot_custody::finish(queue, releases, id, shared.now());
        let result = match finish {
            Finish::Wanted => Some(result),
            Finish::Expired => Some(Err(io::ErrorKind::TimedOut.into())),
            Finish::Cancelled => None,
        };
        let mut notify = false;
        if let Some(result) = result {
            state.done.push(Completion { id, result, timing });
            notify = true;
        }
        if release_ready {
            notify = true;
        }
        let waker = notify.then(|| state.waker.clone()).flatten();
        let more = state.queue.has_queued();
        drop(state);
        if more {
            // Finishing frees this client's running slot; its next job (or
            // another client's) may now be runnable. Only one client slot
            // was freed, so waking the entire pool adds no parallel work.
            shared.work.notify_one();
        }
        if let Some(waker) = waker {
            waker.signal();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            client_jobs: 3,
            client_bytes: 100,
            total_bytes: 150,
        }
    }

    #[test]
    fn worker_completion_cannot_turn_overdue_work_into_success() {
        let mut queue = FairQueue::new(limits());
        let on_time = queue.submit(1, (), 1, secs(0)).unwrap();
        assert_eq!(queue.next(), Some((on_time, ())));
        assert_eq!(queue.finish(on_time, SNAPSHOT_JOB_BUDGET - Duration::from_nanos(1)), Finish::Wanted);

        let boundary = queue.submit(1, (), 1, secs(0)).unwrap();
        assert_eq!(queue.next(), Some((boundary, ())));
        assert_eq!(queue.finish(boundary, SNAPSHOT_JOB_BUDGET), Finish::Expired);
        assert!(queue.expired(SNAPSHOT_JOB_BUDGET, SNAPSHOT_JOB_BUDGET).is_empty());

        let reaped = queue.submit(1, (), 1, secs(0)).unwrap();
        assert_eq!(queue.next(), Some((reaped, ())));
        assert_eq!(queue.expired(SNAPSHOT_JOB_BUDGET, SNAPSHOT_JOB_BUDGET), vec![reaped]);
        queue.cancel(reaped);
        assert_eq!(queue.held_bytes(), 1);
        assert_eq!(queue.finish(reaped, SNAPSHOT_JOB_BUDGET), Finish::Cancelled);
        assert_eq!(queue.held_bytes(), 0);
    }

    #[test]
    fn one_notified_worker_does_not_cover_a_burst_of_distinct_clients() {
        let mut queue = FairQueue::new(limits());
        queue.submit(1, (), 1, secs(0)).unwrap();
        queue.submit(1, (), 1, secs(0)).unwrap();
        assert!(!queue.has_worker_demand(1));
        queue.submit(2, (), 1, secs(0)).unwrap();
        assert!(queue.has_worker_demand(1));
        queue.next().unwrap();
        assert!(queue.has_worker_demand(0));
        assert!(!queue.has_worker_demand(1));
    }

    fn secs(value: u64) -> Duration {
        Duration::from_secs(value)
    }

    #[test]
    fn a_client_runs_one_job_at_a_time_and_others_are_not_blocked() {
        let mut queue = FairQueue::<u32, &str>::new(limits());
        queue.submit(1, "a1", 10, secs(0)).unwrap();
        queue.submit(1, "a2", 10, secs(0)).unwrap();
        queue.submit(2, "b1", 10, secs(0)).unwrap();
        let (first, payload) = queue.next().unwrap();
        assert_eq!(payload, "a1");
        // Client 1 is running, so its second job is skipped and client 2 runs.
        assert_eq!(queue.next().map(|(_, p)| p), Some("b1"));
        assert!(queue.next().is_none(), "a2 waits for a1");
        assert_eq!(queue.finish(first, Duration::ZERO), Finish::Wanted);
        assert_eq!(queue.next().map(|(_, p)| p), Some("a2"));
    }

    #[test]
    fn budgets_refuse_the_job_that_would_exceed_them() {
        let mut queue = FairQueue::<u32, ()>::new(limits());
        queue.submit(1, (), 60, secs(0)).unwrap();
        assert_eq!(queue.submit(1, (), 41, secs(0)), Err(Refused::ClientBytes));
        queue.submit(2, (), 60, secs(0)).unwrap();
        assert_eq!(queue.submit(3, (), 40, secs(0)), Err(Refused::TotalBytes));
        let mut jobs = FairQueue::<u32, ()>::new(limits());
        for _ in 0..3 {
            jobs.submit(1, (), 1, secs(0)).unwrap();
        }
        assert_eq!(jobs.submit(1, (), 1, secs(0)), Err(Refused::ClientJobs));
        assert!(jobs.submit(2, (), 1, secs(0)).is_ok(), "other clients are unaffected");
    }

    #[test]
    fn cancelling_a_queued_job_releases_its_budget_immediately() {
        let mut queue = FairQueue::<u32, ()>::new(limits());
        let id = queue.submit(1, (), 80, secs(0)).unwrap();
        queue.cancel(id);
        assert_eq!(queue.held_bytes(), 0);
        assert!(!queue.has_queued());
        queue.submit(1, (), 80, secs(0)).unwrap();
    }

    #[test]
    fn cancelling_a_running_job_keeps_its_budget_until_the_read_returns() {
        let mut queue = FairQueue::<u32, ()>::new(limits());
        let id = queue.submit(1, (), 80, secs(0)).unwrap();
        let (running, ()) = queue.next().unwrap();
        assert_eq!(running, id);
        queue.cancel(id);
        // The blocked read still owns its buffer and its client's worker slot.
        assert_eq!(queue.held_bytes(), 80);
        assert_eq!(queue.submit(1, (), 30, secs(0)), Err(Refused::ClientBytes));
        queue.submit(1, (), 10, secs(0)).unwrap();
        assert!(queue.next().is_none(), "client 1 still has a running job");
        assert_eq!(queue.finish(id, secs(20)), Finish::Cancelled);
        assert_eq!(queue.held_bytes(), 10);
        assert!(queue.next().is_some());
    }

    #[test]
    fn jobs_expire_by_age_whether_queued_or_running_and_only_once() {
        let mut queue = FairQueue::<u32, ()>::new(limits());
        let running = queue.submit(1, (), 1, secs(0)).unwrap();
        let queued = queue.submit(2, (), 1, secs(1)).unwrap();
        assert_eq!(queue.next().map(|(id, ())| id), Some(running));
        assert!(queue.expired(secs(5), secs(10)).is_empty());
        let mut expired = queue.expired(secs(11), secs(10));
        expired.sort_unstable();
        assert_eq!(expired, vec![running, queued]);
        for id in &expired {
            queue.cancel(*id);
        }
        assert!(
            queue.expired(secs(100), secs(10)).is_empty(),
            "cancelled jobs are not reported again"
        );
    }

    #[test]
    fn abandoned_running_snapshot_defers_buffer_release_until_finish() {
        assert_running_snapshot_defers_buffer_release(false);
    }

    #[test]
    fn expired_running_snapshot_defers_buffer_release_until_finish() {
        assert_running_snapshot_defers_buffer_release(true);
    }

    fn assert_running_snapshot_defers_buffer_release(expire_first: bool) {
        use wayland_server::protocol::wl_buffer::WlBuffer;
        let display = super::super::tests::test_display();
        let mut handle = display.handle();
        let (server, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let client = handle.insert_client(server, Arc::new(WaylandClientState::default())).unwrap();
        let buffer = client.create_resource::<WlBuffer, _, WaylandState>(
            &handle, 1, super::super::dmabuf::RefusedDmabufBuffer,
        ).unwrap();
        let service = SnapshotService::new();
        let fd = Arc::new(tempfile_with(&[0; 4]));
        let id = {
            let mut state = service.shared.lock();
            let spec = SnapshotSpec { fd, read_start: 0, read_len: 4,
                layout: SnapshotLayout::Full { width: 1, height: 1, stride: 4, has_alpha: true },
                premap: None };
            let id = state.queue.submit(client.id(), spec, 4, Duration::ZERO).unwrap();
            assert!(state.queue.next().is_some());
            id
        };
        if expire_first {
            let mut state = service.shared.lock();
            let expired = state.queue.expired(SNAPSHOT_JOB_BUDGET, SNAPSHOT_JOB_BUDGET);
            assert_eq!(expired, vec![id]);
            assert!(state.queue.cancel(id));
        }
        assert!(service.cancel_with_release(id, Some(buffer)).is_none());
        assert!(service.take_cancelled_releases().is_empty());
        {
            let mut state = service.shared.lock();
            assert_eq!(state.queue.finish(id, Duration::ZERO), Finish::Cancelled);
            assert!(state.releases.finished(id));
        }
        assert!(service.needs_service());
        assert_eq!(service.take_cancelled_releases().len(), 1);
        assert!(service.take_cancelled_releases().is_empty());
    }

    #[test]
    fn blit_damage_is_transactional() {
        let mut dst = Arc::new(vec![0_u32; 4 * 4]);
        let damage = Rect { x: 1, y: 1, width: 2, height: 2 };
        assert!(blit_damage(&mut dst, 4, 4, damage, &[1, 2, 3, 4]));
        assert_eq!(&dst[5..7], &[1, 2]);
        assert_eq!(&dst[9..11], &[3, 4]);
        let before = dst.as_ref().clone();
        let outside = Rect { x: 3, y: 3, width: 2, height: 2 };
        assert!(!blit_damage(&mut dst, 4, 4, outside, &[9, 9, 9, 9]));
        assert!(!blit_damage(&mut dst, 4, 4, damage, &[9, 9, 9]));
        assert_eq!(*dst, before);
    }

    #[test]
    fn a_parked_read_does_not_hold_up_the_pool_or_other_clients() {
        // A read that never returns (a stalled vfsd call) is modelled by a
        // runner that parks on a channel for one particular offset. The "UI
        // thread" (this test) keeps making progress, a second client's snapshot
        // completes meanwhile, and cancelling the parked job drops its result
        // and returns its budget once the read finally returns.
        let display = super::super::tests::test_display();
        let stuck_client = super::super::tests::test_client(&display);
        let good_client = super::super::tests::test_client(&display);
        let (release, parked) = std::sync::mpsc::channel::<()>();
        let parked = Arc::new(Mutex::new(parked));
        let shared = Arc::new(Shared {
            state: Mutex::new(ServiceState {
                queue: FairQueue::new(limits_big()),
                done: Vec::new(),
                releases: SnapshotReleases::new(),
                workers: 0,
                running: 0,
                waker: None,
            }),
            work: Condvar::new(),
            epoch: Instant::now(),
        });
        const PARKED_OFFSET: usize = 999;
        for _ in 0..2 {
            let shared = Arc::clone(&shared);
            let parked = Arc::clone(&parked);
            let _ = crate::sys::spawn_ui_thread(crate::sys::UiThreadRole::Background, "test-snapshot-worker", move || {
                worker(shared, move |spec| {
                    if spec.read_start == PARKED_OFFSET {
                        let _ = parked.lock().unwrap().recv();
                    }
                    Ok(SnapshotPixels::Full {
                        pixels: vec![spec.read_start as u32],
                        width: 1,
                        height: 1,
                        opaque: false,
                        premapped: None,
                    })
                })
            });
        }
        let fd = Arc::new(tempfile_with(&[0; 4]));
        let spec = |read_start| SnapshotSpec {
            fd: Arc::clone(&fd),
            read_start,
            read_len: 4,
            layout: SnapshotLayout::Full {
                width: 1,
                height: 1,
                stride: 4,
                has_alpha: true,
            },
            premap: None,
        };
        let (stuck, good) = {
            let mut state = shared.lock();
            let stuck = state
                .queue
                .submit(stuck_client, spec(PARKED_OFFSET), 4, Duration::ZERO)
                .unwrap();
            let good = state
                .queue
                .submit(good_client, spec(7), 4, Duration::ZERO)
                .unwrap();
            (stuck, good)
        };
        shared.work.notify_all();
        let started = Instant::now();
        let position = loop {
            if let Some(position) = shared.lock().done.iter().position(|c| c.id == good) {
                break position;
            }
            assert!(
                started.elapsed() < secs(5),
                "healthy client starved by a parked read"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(shared.lock().done.remove(position).result.is_ok());
        assert!(!shared.lock().done.iter().any(|c| c.id == stuck));
        shared.lock().queue.cancel(stuck);
        assert_eq!(shared.lock().queue.held_bytes(), 4, "the parked read still owns its buffer");
        release.send(()).unwrap();
        let released = Instant::now();
        while shared.lock().queue.held_bytes() != 0 {
            assert!(
                released.elapsed() < secs(5),
                "budget not released after the read returned"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            shared.lock().done.iter().all(|c| c.id != stuck),
            "a cancelled job's result is never delivered"
        );
    }

    #[test]
    fn full_snapshot_reads_tight_and_strided_layouts_and_forces_opaque_alpha() {
        // 2x2 pixels, 4 bytes each, tight: little-endian BGRA with alpha 0.
        let tight: Vec<u8> = (0..4_u8).flat_map(|i| [i, 0, 0, 0]).collect();
        let fd = Arc::new(tempfile_with(&tight));
        let run = |has_alpha, stride, read_len, fd: &Arc<OwnedFd>| {
            SnapshotSpec {
                fd: Arc::clone(fd),
                read_start: 0,
                read_len,
                layout: SnapshotLayout::Full { width: 2, height: 2, stride, has_alpha },
                premap: None,
            }
            .run()
            .unwrap()
        };
        let SnapshotPixels::Full { pixels, opaque: true, .. } = run(false, 8, 16, &fd) else { panic!() };
        assert_eq!(pixels, [0xff00_0000, 0xff00_0001, 0xff00_0002, 0xff00_0003]);
        let SnapshotPixels::Full { pixels, opaque: false, .. } = run(true, 8, 16, &fd) else { panic!() };
        assert_eq!(pixels, [0, 1, 2, 3]);

        // Rows padded to 12 bytes: the padding must not leak into pixels.
        let mut padded = Vec::new();
        for row in 0..2_u8 {
            padded.extend_from_slice(&[row * 2, 0, 0, 0, row * 2 + 1, 0, 0, 0, 0xee, 0xee, 0xee, 0xee]);
        }
        let fd = Arc::new(tempfile_with(&padded));
        let SnapshotPixels::Full { pixels, .. } = run(true, 12, 20, &fd) else { panic!() };
        assert_eq!(pixels, [0, 1, 2, 3]);

        // A short pool is an error, never uninitialised pixels.
        let fd = Arc::new(tempfile_with(&tight[..8]));
        let spec = SnapshotSpec {
            fd,
            read_start: 0,
            read_len: 16,
            layout: SnapshotLayout::Full { width: 2, height: 2, stride: 8, has_alpha: true },
            premap: None,
        };
        assert!(spec.run().is_err());
    }

    #[test]
    fn sparse_row_policy_bounds_calls_and_requires_substantial_padding() {
        assert!(read_sparse_rows(8, 8, 16384, 7 * 16384 + 8));
        assert!(!read_sparse_rows(8, 9, 16384, 8 * 16384 + 8));
        assert!(!read_sparse_rows(8, 1, 16384, 8));
        assert!(!read_sparse_rows(8, 8, 16, 7 * 16 + 8));
        assert!(!read_sparse_rows(8192, 8, 16384, 7 * 16384 + 8192));
        assert!(!read_sparse_rows(usize::MAX, 8, usize::MAX, usize::MAX));
    }

    #[test]
    fn sparse_rows_read_only_pixel_spans_and_publish_nothing_after_a_short_row() {
        const STRIDE: usize = 16384;
        const HEIGHT: usize = 8;
        const START: usize = 12;
        const READ_LEN: usize = (HEIGHT - 1) * STRIDE + 8;
        let mut contents = vec![0xee; START + READ_LEN];
        for row in 0..HEIGHT {
            for column in 0..2 {
                let value = (row * 2 + column) as u32;
                let offset = START + row * STRIDE + column * 4;
                contents[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        let spec = |fd| SnapshotSpec {
            fd: Arc::new(fd),
            read_start: START,
            read_len: READ_LEN,
            layout: SnapshotLayout::Damage {
                damage: Rect { x: 5, y: 7, width: 2, height: HEIGHT },
                stride: STRIDE,
                has_alpha: false,
            },
            premap: None,
        };
        let mut scratch = vec![0x5a; 32];
        let SnapshotPixels::Damage(DamageSnapshot { damage, rows, opaque }) =
            spec(tempfile_with(&contents)).run_with_scratch(&mut scratch).unwrap()
        else { panic!("damage remains damage") };
        assert!(opaque);
        assert_eq!((damage.x, damage.y), (5, 7));
        assert_eq!(rows, (0..16_u32).map(|value| value | 0xff00_0000).collect::<Vec<_>>());
        assert_eq!(scratch, vec![0x5a; 32], "sparse reads never stage full padded rows");
        assert!(spec(tempfile_with(&contents[..contents.len() - 1])).run().is_err());
    }

    #[test]
    fn a_full_snapshot_carries_its_output_mapping_and_it_matches_the_ui_thread_result() {
        let tight: Vec<u8> = (0..16_u8).collect();
        let fd = Arc::new(tempfile_with(&tight));
        let premap = PremapSpec {
            mapping: BufferMapping { transform: 0, scale: 1 },
            viewport: ViewportState::default(),
            output_scale: 2,
        };
        let spec = || SnapshotSpec {
            fd: Arc::clone(&fd),
            read_start: 0,
            read_len: 16,
            layout: SnapshotLayout::Full { width: 2, height: 2, stride: 8, has_alpha: true },
            premap: Some(premap),
        };
        let SnapshotPixels::Full { pixels, width, height, premapped, .. } = spec().run().unwrap() else { panic!() };
        let premapped = premapped.expect("a mappable full snapshot is premapped");
        assert!(premapped.spec == premap);
        let expected = super::super::viewport::map_buffer_for_output(
            &pixels, width, height, premap.mapping, &premap.viewport, premap.output_scale,
        )
        .unwrap();
        assert_eq!(premapped.output, expected, "same function, same pixels");
        assert!(expected.is_some(), "a 1x buffer on a 2x output is resampled");

        let mut unmappable = spec();
        unmappable.premap = Some(PremapSpec { mapping: BufferMapping { transform: 9, scale: 1 }, ..premap });
        let SnapshotPixels::Full { premapped, .. } = unmappable.run().unwrap() else { panic!() };
        assert!(premapped.is_none(), "a mapping error is left for the UI thread to report");

        let mut plain = spec();
        plain.premap = None;
        let SnapshotPixels::Full { premapped, .. } = plain.run().unwrap() else { panic!() };
        assert!(premapped.is_none());
    }

    fn limits_big() -> Limits {
        Limits { client_jobs: 4, client_bytes: 1 << 20, total_bytes: 1 << 20 }
    }

    fn tempfile_with(contents: &[u8]) -> OwnedFd {
        let name = std::ffi::CString::new("snapshot-test").unwrap();
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let written = unsafe { libc::write(fd, contents.as_ptr().cast(), contents.len()) };
        assert_eq!(written as usize, contents.len());
        unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) }
    }
}
