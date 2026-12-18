//! Optional, netd-owned socket option projection. Missing is not a default.
use core::sync::atomic::{AtomicU64, Ordering};

pub const SLOTS: usize = 8192;
pub const REGION_BYTES: usize = SLOTS * size_of::<Slot>();

pub const fn index(token: u64) -> usize {
    let hash = token ^ (token >> 32);
    (hash.wrapping_mul(0x9e3779b97f4a7c15) >> (64 - SLOTS.trailing_zeros())) as usize
}

/// Readers never wait for a userspace writer. Serialize writes under the
/// owning shard and a slot stripe (the latter also covers hash collisions).
#[repr(C, align(32))]
pub struct Slot {
    sequence: AtomicU64,
    token: AtomicU64,
    recv_buffer: AtomicU64,
    _padding: AtomicU64,
}

const _: () = assert!(size_of::<Slot>() == 32 && 4096 % size_of::<Slot>() == 0);

impl Slot {
    pub const fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            token: AtomicU64::new(0),
            recv_buffer: AtomicU64::new(0),
            _padding: AtomicU64::new(0),
        }
    }

    pub fn store(&self, token: u64, value: Option<i32>) {
        let value = value.filter(|&n| n > 0);
        if token == 0 || (value.is_none() && self.token.load(Ordering::SeqCst) != token) {
            return;
        }
        let version = self.sequence.load(Ordering::SeqCst);
        // The exhausted slot remains odd forever rather than allowing ABA.
        if version >= u64::MAX - 1 {
            self.sequence.store(u64::MAX, Ordering::SeqCst);
            return;
        }
        self.sequence.store(version + 1, Ordering::SeqCst);
        self.token
            .store(if value.is_some() { token } else { 0 }, Ordering::SeqCst);
        self.recv_buffer
            .store(value.unwrap_or(0) as u64, Ordering::SeqCst);
        self.sequence.store(version + 2, Ordering::SeqCst);
    }

    pub fn load(&self, token: u64) -> Option<i32> {
        let version = self.sequence.load(Ordering::SeqCst);
        if token == 0
            || version == 0
            || version & 1 != 0
            || self.token.load(Ordering::SeqCst) != token
        {
            return None;
        }
        let value = i32::try_from(self.recv_buffer.load(Ordering::SeqCst)).ok()?;
        (value > 0 && self.sequence.load(Ordering::SeqCst) == version).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_only_removes_the_exact_token_and_reuse_gets_fresh_value() {
        let s = Slot::new();
        assert_eq!(s.load(1), None);
        s.store(1, Some(4096));
        assert_eq!(s.load(1), Some(4096));
        s.store(2, Some(8192));
        s.store(1, None);
        assert_eq!(s.load(1), None);
        assert_eq!(s.load(2), Some(8192));
        s.store(2, None);
        assert_eq!(s.load(2), None);
        s.store(2, Some(65536));
        assert_eq!(s.load(2), Some(65536));
    }

    #[test]
    fn malformed_and_exhausted_slots_fail_closed() {
        let s = Slot::new();
        s.store(1, Some(0));
        assert_eq!(s.load(1), None);
        s.store(1, Some(1));
        s.recv_buffer.store(1 << 34, Ordering::SeqCst);
        assert_eq!(s.load(1), None);
        s.sequence.store(u64::MAX - 1, Ordering::SeqCst);
        s.store(1, Some(8192));
        assert_eq!(s.load(1), None);
    }
}
