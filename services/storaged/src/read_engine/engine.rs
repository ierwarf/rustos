//! Demand read path, speculative read-ahead submission, and range invalidation.
//!
//! - **Owner:** `storaged::read_engine` owns single-flight window submission,
//!   demand/speculative slot reservation, and write invalidation.
//! - **Boundary:** Untrusted client LBA ranges and geometry are checked before
//!   submitting any transport ticket; completion copying runs outside the lock.
//! - **Lifecycle:** Submit window once, wait on `ready` condvar without holding
//!   the lock across waits, pin `Arc` segments, copy bytes, and release pins.
//! - **Concurrency:** Engine mutex protects state and non-blocking `submit_read`
//!   only; waiters drop the lock inside `Condvar::wait` and recheck deadlines.
//! - **Failure:** Transport errors fail the window without caching; late
//!   deadlines return `ETIMEDOUT`; write invalidation marks in-flight windows
//!   stale before they can complete into cache.
//! - **Forbidden:** No lock held across waits/copies, no duplicate fetch of an
//!   in-flight window, and no write-raced stale cache entry.
//! - **Evidence:** `dvm-read-cache` and `dvm-volume-io`.

use super::*;

impl Engine {
    pub(crate) const fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::new()),
            ready: Condvar::new(),
            work: Condvar::new(),
            topup_hint: AtomicBool::new(false),
            stats: Stats {
                reads: AtomicU64::new(0),
                waited: AtomicU64::new(0),
                stall_ns: AtomicU64::new(0),
                demand_windows: AtomicU64::new(0),
                ahead_windows: AtomicU64::new(0),
                in_flight_peak: AtomicU64::new(0),
            },
        }
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Submits window `index`. The caller holds the engine lock.
    pub(super) fn submit<T: Transport + ?Sized>(
        &self,
        inner: &mut Inner,
        transport: &T,
        index: u64,
        demand: bool,
    ) -> Result<(), i32> {
        debug_assert!(inner.in_flight < if demand { IN_FLIGHT_LIMIT } else { AHEAD_IN_FLIGHT_LIMIT });
        let geometry = inner.geometry.ok_or(libc::ESTALE)?;
        let (start, blocks) = geometry.window_extent(index);
        let byte_len = blocks as usize * geometry.block_size;
        let victim = inner.eviction_candidate(demand)?;
        let ticket = transport.submit_read(geometry.generation, start, blocks, byte_len)?;
        // Transport admission can refuse under pressure. Keep cached data
        // and read-ahead feedback intact unless the request was accepted.
        if let Some(victim) = victim {
            inner.evict_window(victim);
        }
        let buf = inner.take_buffer(byte_len);
        let stamp = inner.next_stamp();
        let submitted_seq = inner.next_submit_seq();
        inner.windows.insert(
            index,
            Window {
                state: State::InFlight {
                    ticket,
                    buf: Some(buf),
                    stale: false,
                    submitted_seq,
                    waited: demand,
                },
                ahead: !demand,
                stamp,
                submitted: Instant::now(),
            },
        );
        publish_submission(&mut inner.in_flight, || self.work.notify_one());
        self.stats
            .in_flight_peak
            .fetch_max(inner.in_flight as u64, Ordering::Relaxed);
        let counter = if demand {
            &self.stats.demand_windows
        } else {
            &self.stats.ahead_windows
        };
        counter.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Submits the windows `stream_id` should have in flight ahead of its read
    /// position. Best effort: any refusal just ends the read-ahead. Returns
    /// `true` if `budget` was reached with more read-ahead still desired.
    pub(super) fn read_ahead<T: Transport + ?Sized>(
        &self,
        inner: &mut Inner,
        transport: &T,
        stream_id: u64,
        only_when_low: bool,
        budget: usize,
    ) -> bool {
        let Some(geometry) = inner.geometry else {
            return false;
        };
        let Some(stream) = inner.streams.iter().find(|s| s.id == stream_id) else {
            return false;
        };
        if stream.depth == 0 {
            return false;
        }
        let depth = inner.effective_stream_depth(stream);
        if depth == 0 {
            return false;
        }
        let lead = stream.ahead_end.saturating_sub(stream.last_window);
        let low_watermark = depth.saturating_sub((depth / 4).max(1));
        if only_when_low && lead >= low_watermark {
            return false;
        }
        let target = (stream.last_window + depth).min(geometry.last_window());
        let mut next = stream.ahead_end.max(stream.last_window) + 1;
        let mut submitted = 0usize;
        while next <= target && inner.in_flight < AHEAD_IN_FLIGHT_LIMIT && submitted < budget {
            if !inner.windows.contains_key(&next) {
                if self.submit(inner, transport, next, false).is_err() {
                    break;
                }
                submitted += 1;
            }
            next += 1;
        }
        if let Some(stream) = inner.streams.iter_mut().find(|s| s.id == stream_id) {
            stream.ahead_end = stream.ahead_end.max(next - 1);
        }
        submitted >= budget && next <= target && inner.in_flight < AHEAD_IN_FLIGHT_LIMIT
    }

    /// Reads `block_count` blocks at `lba` into `out`, returning the byte count.
    /// Missing windows are fetched; a window already in flight is waited for, not
    /// fetched again.
    #[cfg(test)]
    pub(crate) fn read<T: Transport + ?Sized>(
        &self,
        transport: &T,
        geometry: Geometry,
        lba: u64,
        block_count: u64,
        out: &mut [u8],
    ) -> Result<usize, i32> {
        self.read_before(
            transport,
            geometry,
            lba,
            block_count,
            out,
            Instant::now() + COMPLETION_TIMEOUT,
        )
    }

    /// [`Self::read`] bounded by `deadline`, the instant the requester stops
    /// waiting. Waiting for a window past it reports `ETIMEDOUT`; the window
    /// itself stays in flight and is reused or reaped by its own ceiling.
    pub(crate) fn read_before<T: Transport + ?Sized>(
        &self,
        transport: &T,
        geometry: Geometry,
        lba: u64,
        block_count: u64,
        out: &mut [u8],
        deadline: Instant,
    ) -> Result<usize, i32> {
        let end = lba
            .checked_add(block_count)
            .filter(|end| *end <= geometry.capacity_blocks && block_count != 0)
            .ok_or(libc::EINVAL)?;
        let total = usize::try_from(block_count)
            .ok()
            .and_then(|blocks| blocks.checked_mul(geometry.block_size))
            .ok_or(libc::EINVAL)?;
        if total > out.len() {
            return Err(libc::EOVERFLOW);
        }
        let first = lba / geometry.window_blocks;
        let last = (end - 1) / geometry.window_blocks;
        let mut waited_since = None;
        let segments;
        let mut inner = self.lock();
        inner.bind(geometry);
        let stream_id = inner.note_access(first, last);
        loop {
            let mut ready = true;
            let mut fetched = false;
            for index in first..=last {
                match inner.windows.get(&index).map(|w| &w.state) {
                    Some(State::Ready(_)) => {}
                    Some(State::InFlight { .. }) => ready = false,
                    Some(State::Failed(errno)) => {
                        let errno = *errno;
                        inner.windows.remove(&index);
                        return Err(errno);
                    }
                    // A staged read can span more windows than the remaining
                    // demand headroom. Wait for the pump's capacity wakeup and
                    // resume under the original deadline, without taking slots
                    // reserved for writes or hiding transport errors.
                    None if inner.in_flight >= IN_FLIGHT_LIMIT => ready = false,
                    None => {
                        self.submit(&mut inner, transport, index, true)?;
                        ready = false;
                        fetched = true;
                    }
                }
            }
            if fetched {
                if self.read_ahead(&mut inner, transport, stream_id, false, TOP_UP_BATCH_LIMIT) {
                    self.topup_hint.store(true, Ordering::Relaxed);
                }
            }
            if ready {
                segments = self
                    .pin_segments(&mut inner, geometry, stream_id, lba, end, first, last)
                    .ok_or(libc::EIO)?;
                break;
            }
            for index in first..=last {
                if let Some(Window {
                    state: State::InFlight { waited, .. },
                    ..
                }) = inner.windows.get_mut(&index)
                {
                    *waited = true;
                }
            }
            let now = Instant::now();
            let Some(remaining) = deadline
                .checked_duration_since(now)
                .filter(|d| !d.is_zero())
            else {
                return Err(libc::ETIMEDOUT);
            };
            waited_since.get_or_insert(now);
            inner = match self.ready.wait_timeout(inner, remaining) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
            if inner.geometry != Some(geometry) {
                return Err(libc::ESTALE);
            }
        }
        drop(inner);
        // The copy runs without the engine lock: each segment pins its window's
        // buffer, so eviction, invalidation or a write racing this read only
        // drops the cache's reference. The read observes either side of such a
        // write, as a read concurrent with it always could.
        for segment in segments.iter() {
            out[segment.dst..segment.dst + segment.len]
                .copy_from_slice(&segment.bytes[segment.src..segment.src + segment.len]);
        }
        drop(segments);
        self.stats.reads.fetch_add(1, Ordering::Relaxed);
        if let Some(since) = waited_since {
            self.stats.waited.fetch_add(1, Ordering::Relaxed);
            self.stats.stall_ns.fetch_add(
                u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        self.report_if_due();
        Ok(total)
    }

    /// Pins the `Ready` windows `first..=last` for the copy of `lba..end` and
    /// updates their recency. The caller holds the engine lock and has just
    /// seen every window `Ready`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pin_segments(
        &self,
        inner: &mut Inner,
        geometry: Geometry,
        stream_id: u64,
        lba: u64,
        end: u64,
        first: u64,
        last: u64,
    ) -> Option<PinnedSegments> {
        let streaming = inner
            .streams
            .iter()
            .any(|s| s.id == stream_id && s.depth > 0);
        let low = inner.streams.iter().any(|s| {
            let depth = inner.effective_stream_depth(s);
            s.id == stream_id
                && depth > 0
                && s.ahead_end.saturating_sub(s.last_window)
                    < depth.saturating_sub((depth / 4).max(1))
        });
        if low {
            // ORDERING: Relaxed; `top_up` re-reads the state under the lock.
            self.topup_hint.store(true, Ordering::Relaxed);
        }
        let expected = (last - first + 1) as usize;
        let mut segments = PinnedSegments::with_capacity(expected);
        let mut used = 0;
        for index in first..=last {
            let (start, blocks) = geometry.window_extent(index);
            let from = lba.max(start);
            let to = end.min(start + blocks);
            let consumed = to == start + blocks;
            let stamp = if streaming && consumed {
                0
            } else {
                inner.next_stamp()
            };
            if let Some(window) = inner.windows.get_mut(&index) {
                if let State::Ready(bytes) = &window.state {
                    segments.push(Segment {
                        bytes: Arc::clone(bytes),
                        src: (from - start) as usize * geometry.block_size,
                        dst: (from - lba) as usize * geometry.block_size,
                        len: (to - from) as usize * geometry.block_size,
                    });
                }
                window.stamp = stamp;
                if window.ahead {
                    window.ahead = false;
                    used += 1;
                }
            }
        }
        if used != 0 {
            inner.resolve_ahead(used, 0);
        }
        // Every window was `Ready` under this same lock hold, so a gap is an
        // engine bug; never report success with bytes missing from `out`.
        (segments.len() == expected).then_some(segments)
    }

    /// Whether a stream's read-ahead lead or freed in-flight slots want `top_up`.
    pub(crate) fn needs_top_up(&self) -> bool {
        self.topup_hint.load(Ordering::Relaxed)
    }

    /// Runs after a reply has been sent (or after the pump completes a batch):
    /// refills the read-ahead of streams whose lead has run low, bounded per
    /// lock hold so submit syscalls never starve concurrent readers.
    pub(crate) fn top_up<T: Transport + ?Sized>(&self, transport: &T) {
        // ORDERING: Relaxed; the stream state itself is read under the lock.
        if !self.topup_hint.swap(false, Ordering::Relaxed) {
            return;
        }
        let mut inner = self.lock();
        let mut ids = [0_u64; STREAM_LIMIT];
        let count = inner.streams.len();
        for (slot, stream) in ids.iter_mut().zip(&inner.streams) {
            *slot = stream.id;
        }
        let mut more_needed = false;
        for &id in &ids[..count] {
            if self.read_ahead(&mut inner, transport, id, true, TOP_UP_BATCH_LIMIT) {
                more_needed = true;
            }
        }
        if more_needed {
            self.topup_hint.store(true, Ordering::Relaxed);
        }
    }

    /// Drops cached bytes overlapping a write and flags overlapping fetches stale.
    pub(crate) fn invalidate_range(&self, generation: u64, lba: u64, block_count: u64) {
        let mut inner = self.lock();
        let Some(geometry) = inner.geometry.filter(|g| g.generation == generation) else {
            return;
        };
        if block_count == 0 {
            return;
        }
        let first = lba / geometry.window_blocks;
        let last = lba.saturating_add(block_count - 1) / geometry.window_blocks;
        let last = last.min(geometry.last_window());
        let indices: Vec<u64> = inner.windows.range(first..=last).map(|(i, _)| *i).collect();
        for index in indices {
            let Some(window) = inner.windows.get_mut(&index) else {
                continue;
            };
            match &mut window.state {
                State::InFlight { stale, .. } => *stale = true,
                State::Ready(_) | State::Failed(_) => {
                    if let Some(Window {
                        state: State::Ready(bytes),
                        ..
                    }) = inner.windows.remove(&index)
                    {
                        inner.release(bytes);
                    }
                }
            }
        }
        drop(inner);
        self.ready.notify_all();
    }

    #[cfg(test)]
    pub(crate) fn seed_ready(&self, geometry: Geometry, index: u64, bytes: Vec<u8>) {
        let mut inner = self.lock();
        inner.bind(geometry);
        let stamp = inner.next_stamp();
        inner.windows.insert(
            index,
            Window {
                state: State::Ready(Arc::new(bytes)),
                ahead: false,
                stamp,
                submitted: Instant::now(),
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn has_ready(&self, index: u64) -> bool {
        matches!(
            self.lock().windows.get(&index).map(|w| &w.state),
            Some(State::Ready(_))
        )
    }

    /// Drops every cached window and forgets every stream.
    pub(crate) fn clear(&self) {
        self.lock().reset();
        self.ready.notify_all();
    }
}
