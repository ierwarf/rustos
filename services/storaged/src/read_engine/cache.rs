//! Window cache buffer pool, LRU/stream eviction, and AIMD read-ahead feedback.
//!
//! - **Owner:** `storaged::read_engine` owns cache residency and stream tracking.
//! - **Boundary:** All callers hold `Engine::lock` when mutating `Inner`.
//! - **Lifecycle:** Buffers are taken for in-flight windows, pinned by readers
//!   as `Arc<Vec<u8>>`, released back to the bounded pool, or evicted on demand.
//! - **Concurrency:** Pure state mutations under the engine mutex; no transport
//!   waits or blocking syscalls occur inside this module.
//! - **Failure:** Generation mismatch or capacity exhaustion returns explicit
//!   errors or drops stale state without corrupting live pinned buffers.
//! - **Forbidden:** No cross-generation reuse, no unbounded free-buffer pool,
//!   and no eviction of `InFlight` or pinned windows.
//! - **Evidence:** `dvm-read-cache` and `dvm-volume-io`.

use super::*;

impl Inner {
    pub(super) const fn new() -> Self {
        Self {
            depth_cap: MAX_DEPTH,
            epoch_used: 0,
            epoch_wasted: 0,
            ahead_used_total: 0,
            ahead_wasted_total: 0,
            geometry: None,
            windows: BTreeMap::new(),
            streams: Vec::new(),
            free_buffers: Vec::new(),
            in_flight: 0,
            stamp: 0,
            next_submit_seq: 1,
            next_stream_id: 1,
        }
    }

    pub(super) fn next_stamp(&mut self) -> u64 {
        self.stamp += 1;
        self.stamp
    }

    pub(super) fn next_submit_seq(&mut self) -> u64 {
        let seq = self.next_submit_seq;
        self.next_submit_seq = self.next_submit_seq.wrapping_add(1).max(1);
        seq
    }

    pub(super) fn take_buffer(&mut self, len: usize) -> Vec<u8> {
        match self.free_buffers.iter().position(|b| b.capacity() >= len) {
            Some(index) => {
                let mut buf = self.free_buffers.swap_remove(index);
                buf.resize(len, 0);
                buf
            }
            None => vec![0_u8; len],
        }
    }

    /// Returns a cache-owned window buffer to the free list when no reader still
    /// pins it. A pinned buffer is simply released: its last reader frees it,
    /// so it can never be reused (and overwritten) under a reader's copy.
    pub(super) fn release(&mut self, bytes: Arc<Vec<u8>>) {
        if let Ok(buf) = Arc::try_unwrap(bytes) {
            self.recycle(buf);
        }
    }

    pub(super) fn recycle(&mut self, buf: Vec<u8>) {
        if self.free_buffers.len() < FREE_BUFFER_LIMIT && buf.capacity() > 0 {
            // The whole slice is overwritten before a successful collect can
            // publish it. Retain initialized bytes so take_buffer's resize is
            // a no-op for the usual full window, instead of zeroing 64 KiB.
            self.free_buffers.push(buf);
        }
    }

    /// Drops everything cached and flags everything in flight stale.
    pub(super) fn reset(&mut self) {
        let windows = core::mem::take(&mut self.windows);
        for (index, mut window) in windows {
            match window.state {
                State::InFlight {
                    ticket,
                    buf,
                    submitted_seq,
                    waited,
                    ..
                } => {
                    window.state = State::InFlight {
                        ticket,
                        buf,
                        stale: true,
                        submitted_seq,
                        waited,
                    };
                    self.windows.insert(index, window);
                }
                State::Ready(bytes) => {
                    if window.ahead {
                        self.resolve_ahead(0, 1);
                    }
                    self.release(bytes);
                }
                State::Failed(_) => {}
            }
        }
        self.streams.clear();
    }

    /// Feeds speculative-window outcomes back into the depth cap using AIMD
    /// with a wide hysteresis deadband (`> 50%` wasted shrinks gently by 25%;
    /// `<= 12.5%` wasted grows additively by `DEPTH_STEP_UP`) to avoid
    /// `MAX_DEPTH <-> INITIAL_DEPTH` oscillation under multi-stream startup.
    pub(super) fn resolve_ahead(&mut self, used: u64, wasted: u64) {
        self.epoch_used += used;
        self.epoch_wasted += wasted;
        self.ahead_used_total += used;
        self.ahead_wasted_total += wasted;
        let total = self.epoch_used + self.epoch_wasted;
        if total < FEEDBACK_EPOCH {
            return;
        }
        if self.epoch_wasted * 2 > total {
            self.depth_cap = (self.depth_cap * 3 / 4).max(INITIAL_DEPTH);
        } else if self.epoch_wasted * 8 <= total {
            self.depth_cap = (self.depth_cap + DEPTH_STEP_UP).min(MAX_DEPTH);
        }
        self.epoch_used = 0;
        self.epoch_wasted = 0;
    }

    /// Effective read-ahead depth for one stream, capped by both the global
    /// feedback `depth_cap` and a fair share of `AHEAD_IN_FLIGHT_LIMIT` across
    /// concurrently active sequential streams.
    pub(super) fn effective_stream_depth(&self, stream: &Stream) -> u64 {
        let active = self.streams.iter().filter(|s| s.depth > 0).count().max(1) as u64;
        // INITIAL_DEPTH is a stream's ramp-up target, not a reservation.
        // Eight streams at that floor would compete for 64 of 40 tickets.
        let fair_share = AHEAD_IN_FLIGHT_LIMIT as u64 / active;
        stream.depth.min(self.depth_cap).min(fair_share)
    }

    /// Rebinds to `geometry`, dropping state of any other generation or shape.
    pub(super) fn bind(&mut self, geometry: Geometry) {
        if self.geometry != Some(geometry) {
            self.reset();
            self.depth_cap = MAX_DEPTH;
            self.epoch_used = 0;
            self.epoch_wasted = 0;
            self.geometry = Some(geometry);
        }
    }

    /// Plan one eviction without changing cache state. Already-consumed stream
    /// windows carry `stamp == 0` so they are evicted before live demand or
    /// unconsumed read-ahead windows (`stamp > 0`). Speculative read-ahead may
    /// only evict consumed streaming windows (`stamp == 0`) or other
    /// speculative windows (`ahead == true`), never hot demand working-set
    /// entries. The ticket cap is smaller than the cache, so a full cache
    /// always has a demand-eligible victim.
    pub(super) fn eviction_candidate(&self, demand: bool) -> Result<Option<u64>, i32> {
        if self.windows.len() < WINDOW_LIMIT {
            return Ok(None);
        }
        let victim = self
            .windows
            .iter()
            .filter(|(_, w)| {
                matches!(w.state, State::Ready(_) | State::Failed(_))
                    && (demand || w.stamp == 0 || w.ahead)
            })
            .min_by_key(|(_, w)| w.stamp)
            .map(|(index, _)| *index);
        if victim.is_none() && !demand {
            return Err(libc::EAGAIN);
        }
        Ok(victim)
    }

    /// Commit the candidate while holding the same guard as its selection.
    pub(super) fn evict_window(&mut self, index: u64) {
        if let Some(Window {
            state: State::Ready(bytes),
            ahead,
            ..
        }) = self.windows.remove(&index)
        {
            if ahead {
                self.resolve_ahead(0, 1);
            }
            self.release(bytes);
        }
    }

    /// Records a read of windows `first..=last`; returns its stream id.
    pub(super) fn note_access(&mut self, first: u64, last: u64) -> u64 {
        let stamp = self.next_stamp();
        let cap = self.depth_cap;
        let matched = self
            .streams
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                let backward = if s.depth > 0 {
                    STREAM_ACTIVE_BACKWARD_WINDOWS
                } else {
                    STREAM_COLD_BACKWARD_WINDOWS
                };
                first + backward >= s.last_window
                    && first <= s.last_window + STREAM_FORWARD_REORDER_WINDOWS
            })
            .min_by_key(|(_, s)| first.abs_diff(s.last_window))
            .map(|(index, _)| index);
        if let Some(index) = matched {
            let stream = &mut self.streams[index];
            stream.stamp = stamp;
            stream.last_window = last.max(stream.last_window);
            // Record any windows read beyond `contiguous_end` into the reorder
            // bitmap, advancing `contiguous_end` across contiguous coverage.
            let advanced_contiguous = if first <= stream.contiguous_end + 1 {
                if last > stream.contiguous_end {
                    let shift = last - stream.contiguous_end;
                    stream.contiguous_end = last;
                    stream.seen_ahead = if shift >= 64 {
                        0
                    } else {
                        stream.seen_ahead >> shift
                    };
                    while stream.seen_ahead & 1 != 0 {
                        stream.contiguous_end += 1;
                        stream.seen_ahead >>= 1;
                    }
                    true
                } else {
                    false
                }
            } else {
                for w in first..=last {
                    let offset = w.saturating_sub(stream.contiguous_end + 1);
                    if offset < 64 {
                        stream.seen_ahead |= 1_u64 << offset;
                    }
                }
                false
            };
            let gap = stream.last_window.saturating_sub(stream.contiguous_end);
            if gap > STREAM_REORDER_TOLERANCE {
                // Ramp-down: windows were genuinely skipped beyond parallel-lane
                // reorder slack, so the stream is striding rather than reading
                // sequentially. Halve the depth; below the initial depth stop
                // reading ahead until sequential order returns.
                stream.depth /= 2;
                if stream.depth < INITIAL_DEPTH {
                    stream.depth = 0;
                    stream.run = 1;
                }
                stream.contiguous_end = stream.last_window;
                stream.seen_ahead = 0;
                stream.ahead_end = stream.ahead_end.min(stream.last_window);
            } else if advanced_contiguous {
                stream.run = stream.run.saturating_add(1);
                if stream.run >= 2 {
                    stream.depth = if stream.depth == 0 {
                        INITIAL_DEPTH
                    } else {
                        stream.depth * 2
                    }
                    .min(cap);
                }
            }
            return stream.id;
        }
        if self.streams.len() == STREAM_LIMIT {
            if let Some(oldest) = self
                .streams
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.stamp)
                .map(|(index, _)| index)
            {
                self.streams.swap_remove(oldest);
            }
        }
        let id = self.next_stream_id;
        self.next_stream_id += 1;
        self.streams.push(Stream {
            id,
            contiguous_end: last,
            seen_ahead: 0,
            last_window: last,
            ahead_end: last,
            depth: 0,
            run: 1,
            stamp,
        });
        id
    }
}

