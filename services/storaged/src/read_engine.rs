//! Windowed block-read engine: cache, in-flight tracking and stream read-ahead.
//!
//! - **Owner:** `storaged` owns read caching and read-ahead policy. The DVM
//!   transport (`block.rs`) only submits, collects and cancels tickets.
//! - **Boundary:** client ranges, provider generation and completions are
//!   untrusted; geometry is validated before any window is requested.
//! - **Lifecycle:** a window is requested, completed (or failed), consumed and
//!   evicted; a write or generation change drops it before reuse.
//! - **Unit:** the device is cached and fetched in aligned `WINDOW_BYTES`
//!   windows. A window is `Ready`, `InFlight` (one transport ticket) or
//!   `Failed`; a window is requested from the transport at most once, so
//!   concurrent readers of the same range share one fetch.
//! - **Streams:** a small table of sequential streams. A read that starts at or
//!   just past the previous read's last window continues that stream; from the
//!   second sequential read on the stream reads ahead, and its depth doubles per
//!   sequential read up to the current cap (Linux readahead ramp-up). A read
//!   that skips windows ahead of its stream halves the depth and, below
//!   `INITIAL_DEPTH`, stops read-ahead until sequential order is seen again
//!   (ramp-down): a stream that jumps around fetches nothing speculative.
//!   Interleaved streams, such as several parallel readers of one file, are
//!   tracked independently instead of resetting one shared frontier.
//! - **Feedback:** every speculative window is tagged. Consuming it counts as
//!   used; being evicted or dropped unread counts as wasted. Each epoch of
//!   resolved windows moves a global depth cap down when most were wasted and
//!   back up when nearly all were used, so a workload whose access pattern
//!   merely looks sequential (many processes faulting one big file) cannot keep
//!   the device busy with data nobody reads.
//! - **Completion:** exactly one pump thread collects completed tickets and
//!   wakes the readers waiting on them, so readers never contend for transport
//!   waits and a read-ahead window completes without any reader asking for it.
//! - **Concurrency:** the engine lock covers state and non-blocking transport
//!   submits only. It is never held across a completion wait or a blocking
//!   transport call; the pump collects outside the lock with the buffer moved out
//!   of the window.
//!   A `Ready` window's bytes are shared (`Arc`): a reader pins the windows it
//!   needs under the lock and copies them out after releasing it, so the large
//!   memcpy never serializes other readers. Eviction or invalidation only drops
//!   the cache's reference; a pinned buffer is recycled only after its last
//!   reader lets go, so it cannot be overwritten under a copy.
//! - **Invalidation:** a write marks overlapping `InFlight` windows stale. A
//!   stale window is collected and dropped, never cached, so bytes read before a
//!   write cannot repopulate the cache after it.
//! - **Failure:** a transport error fails the window, is returned to the waiting
//!   reader and is not cached. A ticket past `COMPLETION_TIMEOUT` is reported to
//!   the transport (quarantine) and its window dropped.
//! - **Forbidden:** no cache across generation, no window cached after a failed
//!   or stale completion, no unbounded read-ahead, no lock held across a wait.
//! - **Evidence:** `dvm-read-cache` and `dvm-volume-io`.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use crate::read_pump_wake::{publish_submission, wait_until_read_work};
use std::time::{Duration, Instant};

use rustos_user_abi::syscall::{DvmBlockTicketWire, BLOCK_BROKER_MAX_IO_BYTES};

mod cache;
mod engine;
mod pump;
#[cfg(test)]
mod tests;


pub(crate) const WINDOW_BYTES: usize = BLOCK_BROKER_MAX_IO_BYTES;
pub(crate) const COMPLETION_TIMEOUT: Duration =
    Duration::from_millis(rustos_user_abi::timeouts::STORAGED_COMPLETION_CEILING_MS);

/// Upper bound, not a preallocation. Partial-window demand reads retain
/// their working set while sequential streams turn over consumed windows.
pub(super) const WINDOW_LIMIT: usize = 128 * 1024 * 1024 / WINDOW_BYTES;
/// Read-ahead and demand fetches together stay below the transport's 64 data
/// slots so writes and flushes are never starved of a slot.
pub(super) const IN_FLIGHT_LIMIT: usize = 54;
/// Speculative read-ahead stops below `IN_FLIGHT_LIMIT` so demand reads always
/// retain 14 dedicated slots without competing behind queued read-ahead.
pub(super) const AHEAD_IN_FLIGHT_LIMIT: usize = 40;
pub(super) const _: () = assert!(AHEAD_IN_FLIGHT_LIMIT < IN_FLIGHT_LIMIT);
pub(super) const _: () = assert!(IN_FLIGHT_LIMIT < WINDOW_LIMIT);
pub(super) const STREAM_LIMIT: usize = 8;
pub(super) const _: () = assert!(STREAM_LIMIT <= AHEAD_IN_FLIGHT_LIMIT);
pub(super) const INITIAL_DEPTH: u64 = 8;
pub(super) const MAX_DEPTH: u64 = 48;
/// Additive step when increasing `depth_cap` on a low-waste epoch (AIMD).
pub(super) const DEPTH_STEP_UP: u64 = 4;
/// Parallel lanes reading one multi-megabyte window arrive out of order. A
/// cold stream only accepts tight reordering; once sequential motion is proven
/// (`depth > 0`) a lagging lane may fall further behind without splitting into
/// a phantom stream.
pub(super) const STREAM_COLD_BACKWARD_WINDOWS: u64 = 6;
pub(super) const STREAM_ACTIVE_BACKWARD_WINDOWS: u64 = 24;
pub(super) const STREAM_FORWARD_REORDER_WINDOWS: u64 = 6;
/// Maximum forward gap beyond `contiguous_end` absorbed as parallel-lane
/// reordering before treating the stream as genuinely strided and ramping down.
pub(super) const STREAM_REORDER_TOLERANCE: u64 = 5;
/// Bound each `top_up` lock hold so one refill burst never stalls concurrent
/// readers or the completion pump behind dozens of submit syscalls.
pub(super) const TOP_UP_BATCH_LIMIT: usize = 16;
/// Once a bounded pump pass has collected at least one completion and checked
/// every waited window, stop after this many consecutive pending speculative
/// tickets so still-pending read-ahead does not trigger dozens of wasted
/// kernel collect syscalls per wakeup.
pub(super) const EARLY_STOP_CONSECUTIVE_PENDING: usize = 3;
pub(super) const FREE_BUFFER_LIMIT: usize = 64;
// timing(pace): diagnostic report spacing counted in reads, not a wait
pub(super) const REPORT_INTERVAL_READS: u64 = 1024;
/// Resolved speculative windows per feedback epoch. Larger than `MAX_DEPTH`
/// so a single stream burst or phase change cannot collapse `depth_cap`.
pub(super) const FEEDBACK_EPOCH: u64 = 64;

/// Device geometry a read is validated against. A change of any field drops
/// every cached and in-flight window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Geometry {
    pub generation: u64,
    pub block_size: usize,
    pub capacity_blocks: u64,
    pub(super) window_blocks: u64,
}

impl Geometry {
    pub(crate) fn new(generation: u64, block_size: usize, capacity_blocks: u64) -> Option<Self> {
        if generation == 0
            || block_size == 0
            || block_size > WINDOW_BYTES
            || WINDOW_BYTES % block_size != 0
            || capacity_blocks == 0
        {
            return None;
        }
        Some(Self {
            generation,
            block_size,
            capacity_blocks,
            window_blocks: (WINDOW_BYTES / block_size) as u64,
        })
    }

    pub(super) fn last_window(&self) -> u64 {
        (self.capacity_blocks - 1) / self.window_blocks
    }

    /// First block and block count of window `index` (the last one may be short).
    pub(super) fn window_extent(&self, index: u64) -> (u64, u64) {
        let start = index * self.window_blocks;
        (start, self.window_blocks.min(self.capacity_blocks - start))
    }
}

/// The transport the engine fetches through. `block.rs` implements it with the
/// DVM block broker; tests implement it in memory.
pub(crate) trait Transport {
    fn submit_read(
        &self,
        generation: u64,
        lba: u64,
        block_count: u64,
        byte_len: usize,
    ) -> Result<DvmBlockTicketWire, i32>;
    /// One non-blocking collect: `Ok(true)` only after this exact ticket has
    /// overwritten the entire supplied slice. Recycled buffers may retain
    /// prior contents; pending or failed collects must never publish them.
    fn try_collect(&self, ticket: DvmBlockTicketWire, buf: &mut [u8]) -> Result<bool, i32>;
    fn cancel(&self, ticket: DvmBlockTicketWire);
    /// A ticket outlived `COMPLETION_TIMEOUT`. Runs without the engine lock; may
    /// call back into `clear`.
    fn timed_out(&self, ticket: DvmBlockTicketWire);
}

pub(super) enum State {
    InFlight {
        ticket: DvmBlockTicketWire,
        /// `None` while the pump is collecting into it.
        buf: Option<Vec<u8>>,
        stale: bool,
        /// Monotonic submission sequence so the pump polls oldest-first
        /// (matching FIFO DVM completions) and can stop early on pending tails.
        submitted_seq: u64,
        /// At least one reader is actively blocked waiting for this window.
        waited: bool,
    },
    /// Shared so a reader can pin the bytes and copy them out without the
    /// engine lock; eviction or invalidation only drops the cache's reference.
    Ready(Arc<Vec<u8>>),
    Failed(i32),
}

/// One run of a read served from one pinned window. `bytes` keeps the window's
/// buffer alive (and un-recycled) while the reader copies after dropping the
/// engine lock.
pub(super) struct Segment {
    pub(super) bytes: Arc<Vec<u8>>,
    pub(super) src: usize,
    pub(super) dst: usize,
    pub(super) len: usize,
}

/// A broker read is at most one window in bytes and therefore intersects at
/// most two cache windows. Keep those pins on the reader's stack; retain a
/// general overflow path for larger internal reads and the engine tests.
pub(super) struct PinnedSegments {
    pub(super) inline: [Option<Segment>; 2],
    pub(super) overflow: Vec<Segment>,
    pub(super) len: usize,
}

impl PinnedSegments {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            inline: [None, None],
            overflow: Vec::with_capacity(capacity.saturating_sub(2)),
            len: 0,
        }
    }

    pub(super) fn push(&mut self, segment: Segment) {
        if self.len < self.inline.len() {
            self.inline[self.len] = Some(segment);
        } else {
            self.overflow.push(segment);
        }
        self.len += 1;
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Segment> {
        self.inline.iter().filter_map(Option::as_ref).chain(&self.overflow)
    }
}

pub(super) struct Collection {
    pub(super) index: u64,
    pub(super) ticket: DvmBlockTicketWire,
    pub(super) buf: Vec<u8>,
    pub(super) submitted_seq: u64,
    pub(super) waited: bool,
    pub(super) polled: bool,
    pub(super) result: Result<bool, i32>,
}

/// Owned by the single completion pump, outside the engine mutex. Reusing the
/// lists also avoids a second allocation to turn submissions into results.
#[derive(Default)]
pub(crate) struct PumpScratch {
    pub(super) batch: Vec<Collection>,
    pub(super) expired: Vec<(u64, DvmBlockTicketWire)>,
}

pub(super) struct Window {
    pub(super) state: State,
    /// Fetched speculatively and not read yet.
    pub(super) ahead: bool,
    /// Larger is more recent; zero marks consumed streaming data, evicted first.
    pub(super) stamp: u64,
    pub(super) submitted: Instant,
}

pub(super) struct Stream {
    pub(super) id: u64,
    /// Highest window index sequentially covered in the current run.
    pub(super) contiguous_end: u64,
    /// Bit `k` (`0 <= k < 64`) marks window `contiguous_end + 1 + k` as
    /// already observed out-of-order from a parallel lane.
    pub(super) seen_ahead: u64,
    pub(super) last_window: u64,
    pub(super) ahead_end: u64,
    pub(super) depth: u64,
    pub(super) run: u32,
    pub(super) stamp: u64,
}

pub(super) struct Inner {
    /// Current ceiling of any stream's depth, moved by used/wasted feedback.
    pub(super) depth_cap: u64,
    pub(super) epoch_used: u64,
    pub(super) epoch_wasted: u64,
    pub(super) ahead_used_total: u64,
    pub(super) ahead_wasted_total: u64,
    pub(super) geometry: Option<Geometry>,
    pub(super) windows: BTreeMap<u64, Window>,
    pub(super) streams: Vec<Stream>,
    pub(super) free_buffers: Vec<Vec<u8>>,
    pub(super) in_flight: usize,
    pub(super) stamp: u64,
    pub(super) next_submit_seq: u64,
    pub(super) next_stream_id: u64,
}

#[derive(Default)]
pub(super) struct Stats {
    pub(super) reads: AtomicU64,
    pub(super) waited: AtomicU64,
    pub(super) stall_ns: AtomicU64,
    pub(super) demand_windows: AtomicU64,
    pub(super) ahead_windows: AtomicU64,
    pub(super) in_flight_peak: AtomicU64,
}

pub(crate) struct PumpStatus {
    pub in_flight: usize,
    pub progressed: usize,
    pub truncated: bool,
    pub has_waited: bool,
}

pub(crate) struct Engine {
    pub(super) inner: Mutex<Inner>,
    /// A window changed state: waiting readers re-check.
    pub(super) ready: Condvar,
    /// A window went in flight: the parked pump has work.
    pub(super) work: Condvar,
    /// A stream's read-ahead lead may have run low, or the pump freed
    /// in-flight capacity, since the last `top_up`. Lets `top_up` skip the
    /// engine lock when nothing changed.
    pub(super) topup_hint: AtomicBool,
    pub(super) stats: Stats,
}
