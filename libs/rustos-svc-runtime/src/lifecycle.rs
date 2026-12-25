//! Read-only notification for the kernel's per-consumer lifecycle queue.
//!
//! The queue remains authoritative. A single owner (or an external lock)
//! must serialize `drain` and the policy updates it calls. A full batch,
//! or a failed drain, must not acknowledge the sampled sequence: older work
//! may still be pending even if no producer publishes a new sequence.
use core::sync::atomic::{AtomicU64, Ordering};
use rustos_user_abi::syscall::{
    LifecycleDrainBrokerArgs, LifecycleEventWire, LIFECYCLE_BROKER_MODE_MAP_NOTIFY,
    LIFECYCLE_DRAIN_BROKER_ABI_VERSION, LIFECYCLE_DRAIN_MAX_EVENTS,
    SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER,
};

pub struct DrainCursor {
    notify_addr: u64,
    ack: crate::drain_ack::DrainAck,
}

impl DrainCursor {
    pub const fn new() -> Self {
        Self { notify_addr: 0, ack: crate::drain_ack::DrainAck::new() }
    }

    /// Try once at startup. Older kernels and mapping failures leave the
    /// ordinary drain path in use; no notification is fabricated.
    pub fn init(&mut self) -> bool {
        if self.notify_addr != 0 {
            return true;
        }
        let mut addr = 0_u64;
        let args = LifecycleDrainBrokerArgs {
            abi_version: LIFECYCLE_DRAIN_BROKER_ABI_VERSION,
            mode: LIFECYCLE_BROKER_MODE_MAP_NOTIFY,
            out_events_ptr: (&mut addr as *mut u64) as u64,
            out_capacity: 1,
            ..LifecycleDrainBrokerArgs::default()
        };
        // SAFETY: both wire buffers are live for the synchronous broker.
        let rc = unsafe { crate::syscall::syscall1(SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER, &args as *const _ as u64) };
        if rc > 0 && addr == rc as u64 && addr.is_multiple_of(8) {
            self.notify_addr = addr;
        }
        self.notify_addr != 0
    }

    pub fn drain(&mut self, apply: impl FnMut(&LifecycleEventWire)) -> Result<(), i64> {
        let seq = if self.notify_addr == 0 {
            None
        } else {
            // SAFETY: the successful broker mapped a permanent aligned
            // read-only AtomicU64; the kernel publishes after enqueue.
            Some(unsafe { &*(self.notify_addr as *const AtomicU64) }.load(Ordering::Acquire))
        };
        self.drain_observed(seq, drain_batch, apply)
    }

    fn drain_observed(
        &mut self,
        seq: Option<u64>,
        mut fetch: impl FnMut(&mut [LifecycleEventWire; LIFECYCLE_DRAIN_MAX_EVENTS]) -> Result<usize, i64>,
        mut apply: impl FnMut(&LifecycleEventWire),
    ) -> Result<(), i64> {
        const MAX_DRAIN_BATCHES: usize = 8;
        if self.ack.is_current(seq) {
            return Ok(());
        }
        self.ack.begin_turn();
        let mut events = [LifecycleEventWire::default(); LIFECYCLE_DRAIN_MAX_EVENTS];
        let mut last_count = 0usize;
        for _ in 0..MAX_DRAIN_BATCHES {
            let count = fetch(&mut events)?;
            for event in events.get(..count).ok_or(71)? {
                apply(event);
            }
            last_count = count;
            if count < events.len() {
                break;
            }
        }
        // A later notification (even if seen during copyout) must be checked
        // next turn. Never sample again to acknowledge this turn; only a short
        // final batch acknowledges `seq`.
        self.ack.finish_turn(seq, last_count, events.len());
        Ok(())
    }
}

impl Default for DrainCursor {
    fn default() -> Self { Self::new() }
}

fn drain_batch(events: &mut [LifecycleEventWire; LIFECYCLE_DRAIN_MAX_EVENTS]) -> Result<usize, i64> {
    let mut count = 0_u32;
    let args = LifecycleDrainBrokerArgs {
        abi_version: LIFECYCLE_DRAIN_BROKER_ABI_VERSION,
        out_events_ptr: events.as_mut_ptr() as u64,
        out_capacity: LIFECYCLE_DRAIN_MAX_EVENTS as u32,
        out_count_ptr: (&mut count as *mut u32) as u64,
        ..LifecycleDrainBrokerArgs::default()
    };
    // SAFETY: all buffers are exclusive/disjoint and live over the broker.
    let rc = unsafe { crate::syscall::syscall1(SYS_RUSTOS_LIFECYCLE_DRAIN_BROKER, &args as *const _ as u64) };
    if rc < 0 { Err(-rc) } else if rc == i64::from(count) { Ok(count as usize) } else { Err(71) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_short_successful_drain_makes_the_next_unchanged_turn_local() {
        let mut cursor = DrainCursor::new();
        let seq = Some(9);
        assert_eq!(cursor.drain_observed(seq, |_| Err(75), |_| {}), Err(75));
        let mut applied = 0;
        cursor.drain_observed(seq, |_| Ok(LIFECYCLE_DRAIN_MAX_EVENTS), |_| applied += 1).unwrap();
        cursor.drain_observed(seq, |_| Ok(1), |_| applied += 1).unwrap();
        assert_eq!(applied, 8 * LIFECYCLE_DRAIN_MAX_EVENTS + 1);
        cursor.drain_observed(seq, |_| panic!("unneeded broker round trip"), |_| {}).unwrap();
        cursor.drain_observed(Some(10), |_| Ok(1), |_| applied += 1).unwrap();
        assert_eq!(applied, 8 * LIFECYCLE_DRAIN_MAX_EVENTS + 2);
    }

    #[test]
    fn no_mapping_or_malformed_reply_never_acknowledges_a_sequence() {
        let mut cursor = DrainCursor::new();
        for _ in 0..2 { cursor.drain_observed(None, |_| Ok(1), |_| {}).unwrap(); }
        assert_eq!(cursor.drain_observed(Some(1), |_| Ok(LIFECYCLE_DRAIN_MAX_EVENTS + 1), |_| unreachable!()), Err(71));
        assert_eq!(cursor.ack.acknowledged(), None);
    }

    #[test]
    fn full_batch_burst_drains_multiple_batches_and_acks_only_short_tail() {
        let mut cursor = DrainCursor::new();
        let mut calls = 0usize;
        let mut applied = 0usize;
        cursor
            .drain_observed(
                Some(42),
                |_| {
                    calls += 1;
                    Ok(if calls < 3 { LIFECYCLE_DRAIN_MAX_EVENTS } else { 5 })
                },
                |_| applied += 1,
            )
            .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(applied, 2 * LIFECYCLE_DRAIN_MAX_EVENTS + 5);
        assert_eq!(cursor.ack.acknowledged(), Some(42));
        // A sustained full burst stops at the bounded budget without acking `seq`.
        let mut calls2 = 0usize;
        cursor
            .drain_observed(Some(43), |_| { calls2 += 1; Ok(LIFECYCLE_DRAIN_MAX_EVENTS) }, |_| {})
            .unwrap();
        assert_eq!(calls2, 8);
        assert_eq!(cursor.ack.acknowledged(), None);
    }
}
