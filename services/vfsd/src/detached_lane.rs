//! Shared runtime wrapper for detached `ReplyLane` workers in `vfsd`.
//!
//! Centralizes the duplicated worker startup, saturation telemetry, wake,
//! scheduling demotion, park loop, and one-shot `reply_detached_logged`
//! contract so individual lanes (`fsync_lane`, `read_lane`) contain only
//! their request-specific execution logic.

use core::sync::atomic::{AtomicU32, Ordering};

use rustos_svc_runtime::ipc;
use vfsd::reply_lane::{Claim, ReplyLane};

use super::lane_threads::LaneThreads;
use super::{futex_park, snapshot_worker};

/// Resident worker pool backed by a bounded `ReplyLane` using detached replies.
pub(super) struct DetachedLane<J, S, const W: usize, const SLOTS: usize> {
    threads: LaneThreads<W>,
    queue: ReplyLane<J, S, SLOTS>,
    saturated: AtomicU32,
    saturated_message: &'static str,
    reply_refused_message: &'static str,
}

impl<J: Send + 'static, S: Send + 'static, const W: usize, const SLOTS: usize>
    DetachedLane<J, S, W, SLOTS>
{
    pub(super) const fn new(
        saturated_message: &'static str,
        reply_refused_message: &'static str,
    ) -> Self {
        Self {
            threads: LaneThreads::new(),
            queue: ReplyLane::new(),
            saturated: AtomicU32::new(0),
            saturated_message,
            reply_refused_message,
        }
    }

    /// Ensures workers are started and submits `job`, waking one parked worker.
    /// On startup failure or queue saturation, returns `job` unchanged so the
    /// receive owner executes the same work inline.
    pub(super) fn submit(&'static self, entry: extern "C" fn() -> !, job: J) -> Result<(), J> {
        if self.threads.ensure_started(entry).is_err() {
            return Err(job);
        }
        match self.queue.submit(job) {
            Ok(word) => {
                futex_park::futex_wake(word, 1);
                Ok(())
            }
            Err(refused) => {
                // ORDERING: Relaxed telemetry; the counter publishes no state.
                if self.saturated.fetch_add(1, Ordering::Relaxed) == 0 {
                    ipc::debug_line(self.saturated_message);
                }
                Err(refused)
            }
        }
    }

    /// Worker thread loop: demotes the calling thread, claims jobs, and passes
    /// a one-shot detached reply closure whose slice remains live for the call.
    pub(super) fn run_worker<State>(
        &'static self,
        role: &str,
        mut state: State,
        mut handle: impl FnMut(&mut Claim<'_, J, S>, &mut State, &mut dyn FnMut(u64, &[u8])),
    ) -> ! {
        snapshot_worker::demote_current_thread_or_exit(role);
        let refused_msg = self.reply_refused_message;
        let mut send_reply = |reply_cap: u64, bytes: &[u8]| {
            // SAFETY: callers only enter `DetachedLane` on queued
            // (`ReplyAuthority::Detachable`) operations whose one-shot reply
            // capability was exclusively transferred to this worker, and `bytes`
            // remains borrowed for the duration of the syscall.
            let _ = unsafe {
                ipc::reply_detached_logged(reply_cap, bytes.as_ptr(), bytes.len(), refused_msg)
            };
        };
        loop {
            let Some(mut claim) = self.queue.claim_or_wait(|word, seen| {
                futex_park::futex_wait(word, seen, futex_park::PARK_BACKSTOP_NS)
            }) else {
                continue;
            };
            handle(&mut claim, &mut state, &mut send_reply);
            // Dropping `claim` returns the slot to the receive owner.
        }
    }
}
