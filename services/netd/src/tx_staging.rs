//! Bounded FIFO between a smoltcp transmit token and the DVM transport.
//!
//! Owned by the stack state lock. Only an accepted prefix transfers custody;
//! full/partial TX retains the exact suffix, and lease replacement retires it.

use rustos_user_abi::syscall::{
    NET_BROKER_BATCH_BUFFER_BYTES, NET_BROKER_BATCH_MAX_FRAMES, NET_BROKER_BATCH_RECORD_HEADER,
    net_broker_batch_frame, net_broker_batch_record_len,
};

pub(crate) struct TxStaging {
    pub(crate) records: Vec<u8>,
    pub(crate) frames: usize,
    pub(crate) generation: u64,
    pub(crate) blocked: bool,
}

impl TxStaging {
    pub(crate) fn new(generation: u64) -> Self {
        Self { records: Vec::with_capacity(NET_BROKER_BATCH_BUFFER_BYTES), frames: 0, generation, blocked: false }
    }

    fn clear(&mut self) {
        self.records.clear();
        self.frames = 0;
        self.blocked = false;
    }

    fn retire_stale(&mut self, generation: u64) {
        if self.generation != generation {
            self.clear();
            self.generation = generation;
        }
    }

    /// `Some(0)` means backpressure; `None` is a permanent refusal, which
    /// cannot be resolved by waiting for cursor movement.
    pub(crate) fn flush(&mut self, generation: u64, submit: impl FnOnce(&[u8], usize) -> Option<usize>) {
        self.retire_stale(generation);
        if self.frames == 0 { return; }
        match submit(&self.records, self.frames) {
            Some(accepted) if accepted < self.frames => {
                if accepted != 0 {
                    let mut offset = 0;
                    for _ in 0..accepted {
                        offset = net_broker_batch_frame(&self.records, offset).unwrap().1;
                    }
                    self.records.copy_within(offset.., 0);
                    self.records.truncate(self.records.len() - offset);
                    self.frames -= accepted;
                }
                self.blocked = true;
            }
            _ => self.clear(),
        }
    }

    pub(crate) fn offer(&mut self, generation: u64, submit: impl FnOnce(&[u8], usize) -> Option<usize>) -> bool {
        self.retire_stale(generation);
        if self.blocked { return false; }
        if self.frames == NET_BROKER_BATCH_MAX_FRAMES { self.flush(generation, submit); }
        !self.blocked
    }

    /// `build` reflects a loopback frame in-process by returning `false` for
    /// retention. The same reserved staging slot is used for that scratch.
    pub(crate) fn stage<R>(&mut self, len: usize, build: impl FnOnce(&mut [u8]) -> (R, bool)) -> R {
        assert!(!self.blocked && self.frames < NET_BROKER_BATCH_MAX_FRAMES);
        let start = self.records.len();
        let body = start + NET_BROKER_BATCH_RECORD_HEADER;
        let end = start + net_broker_batch_record_len(len);
        assert!(end <= NET_BROKER_BATCH_BUFFER_BYTES);
        // Clear padding and reserved bytes before exposing them to the stack.
        self.records.resize(end, 0);
        self.records[start..body].copy_from_slice(&(len as u32).to_le_bytes());
        let (result, retain) = build(&mut self.records[body..body + len]);
        if retain { self.frames += 1; } else { self.records.truncate(start); }
        result
    }
}
