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
    // First eight sockaddr_in bytes; zero means no stable binding.
    local_v4: AtomicU64,
}

const _: () = assert!(size_of::<Slot>() == 32 && 4096 % size_of::<Slot>() == 0);

impl Slot {
    pub const fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0),
            token: AtomicU64::new(0),
            recv_buffer: AtomicU64::new(0),
            local_v4: AtomicU64::new(0),
        }
    }

    pub fn store(&self, token: u64, value: Option<i32>) {
        self.store_bound(token, value, [0; 8]);
    }

    pub fn store_bound(&self, token: u64, value: Option<i32>, name: [u8; 8]) {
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
        self.local_v4.store(u64::from_ne_bytes(name), Ordering::SeqCst);
        self.sequence.store(version + 2, Ordering::SeqCst);
    }

    fn read<T>(&self, token: u64, sample: impl FnOnce() -> Option<T>) -> Option<T> {
        let version = self.sequence.load(Ordering::SeqCst);
        if token == 0
            || version == 0
            || version & 1 != 0
            || self.token.load(Ordering::SeqCst) != token
        {
            return None;
        }
        let value = sample()?;
        (self.sequence.load(Ordering::SeqCst) == version).then_some(value)
    }

    pub fn load(&self, token: u64) -> Option<i32> {
        self.read(token, || {
            i32::try_from(self.recv_buffer.load(Ordering::SeqCst)).ok().filter(|&n| n > 0)
        })
    }

    pub fn local_v4(&self, token: u64) -> Option<[u8; 16]> {
        self.read(token, || {
            let bytes = self.local_v4.load(Ordering::SeqCst).to_ne_bytes();
            if bytes[..2] != 2u16.to_ne_bytes() || bytes[2..4] == [0; 2] || bytes[4..] == [0; 4] {
                return None;
            }
            let mut name = [0; 16];
            name[..8].copy_from_slice(&bytes);
            Some(name)
        })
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
    fn binding_is_exact_and_never_survives_replacement() {
        let s = Slot::new();
        let mut name = [2, 0, 12, 34, 127, 0, 0, 1];
        name[..2].copy_from_slice(&2u16.to_ne_bytes());
        s.store_bound(1, Some(8192), name);
        assert_eq!(s.load(1), Some(8192));
        assert_eq!(s.local_v4(1).unwrap()[..8], name);
        assert_eq!(s.local_v4(2), None);
        s.store(2, Some(4096));
        assert_eq!(s.local_v4(1), None);
        assert_eq!(s.local_v4(2), None);
        name[4..].fill(0);
        s.store_bound(2, Some(4096), name);
        assert_eq!(s.local_v4(2), None);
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
