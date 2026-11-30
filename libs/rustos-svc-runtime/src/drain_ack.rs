//! The acknowledgement rule of a notification-driven queue drain.
//!
//! - **Owner:** `lifecycle::DrainCursor` keeps one [`DrainAck`]; this module
//!   owns only when a sampled sequence may be acknowledged, so it runs
//!   unmodified under the ring-proof lane (`lane_p2`).
//! - **Boundary:** the kernel queue stays authoritative. A producer enqueues an
//!   event and then advances the published sequence (Release); the drainer
//!   samples the sequence (Acquire) *before* it fetches, so anything enqueued
//!   after the sample advances the sequence past the sample.
//! - **Lifecycle:** a turn whose sample equals the acknowledged one does nothing.
//!   Otherwise the turn clears the acknowledgement, fetches, and acknowledges the
//!   sample only when the fetch returned fewer events than the batch holds.
//! - **Concurrency:** one drainer at a time (the owner serializes `drain`).
//! - **Failure:** a full batch or a failed fetch never acknowledges: older events
//!   may still be queued although no producer will bump the sequence again.
//! - **Forbidden:** acknowledging a sequence sampled after the fetch, or after a
//!   full batch, or when no sample exists.
//! - **Evidence:** `p2-drain-ack-*` in `formal/ring-proofs.d/p2.tsv`.

#[derive(Default)]
pub struct DrainAck {
    acknowledged: Option<u64>,
}

impl DrainAck {
    pub const fn new() -> Self {
        Self { acknowledged: None }
    }

    /// Whether `seq` is the sequence of the last complete drain. Without a
    /// sample (no notification word) a drain always runs.
    pub fn is_current(&self, seq: Option<u64>) -> bool {
        seq.is_some() && self.acknowledged == seq
    }

    /// Starts a fetching turn: nothing is acknowledged until it completes.
    pub fn begin_turn(&mut self) {
        self.acknowledged = None;
    }

    /// Ends a fetching turn that returned `count` events of at most `capacity`.
    pub fn finish_turn(&mut self, seq: Option<u64>, count: usize, capacity: usize) {
        if count < capacity {
            self.acknowledged = seq;
        }
    }

    #[cfg(test)]
    pub fn acknowledged(&self) -> Option<u64> {
        self.acknowledged
    }
}
