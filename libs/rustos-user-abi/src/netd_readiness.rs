//! Netd-owned immediate epoll levels in a size-sealed, read-only-to-compat arena.
//! A miss, in-flight write or unknown shape is not evidence of non-readiness.

use core::sync::atomic::{AtomicU64, Ordering};

pub const SLOTS: usize = 8192;
pub const HEADER_BYTES: usize = 4096;
pub const SHARDS: usize = 8;
pub const REGION_BYTES: usize = HEADER_BYTES + SLOTS * size_of::<Slot>();
pub const SHARD_SHIFT: u32 = 24;
const SHARD_MASK: u32 = ((SHARDS as u32) - 1) << SHARD_SHIFT;

/// A busy shard can be moving bytes between stack and ring, even if its
/// eventual level is unchanged. A reader must not sample that intermediate
/// state (or read old stack-ready after a completed ring receive).
#[repr(C)]
pub struct Header {
    shards: [AtomicU64; SHARDS],
}

impl Header {
    pub const fn new() -> Self {
        Self { shards: [const { AtomicU64::new(0) }; SHARDS] }
    }

    /// Exactly one writer per shard, under its existing NetState mutex.
    pub fn begin(&self, shard: usize) {
        let version = self.shards[shard].load(Ordering::SeqCst);
        self.shards[shard].store(version.saturating_add(1), Ordering::SeqCst);
    }

    pub fn end(&self, shard: usize) {
        let version = self.shards[shard].load(Ordering::SeqCst);
        if version != u64::MAX {
            self.shards[shard].store(version + 1, Ordering::SeqCst);
        }
    }

    pub fn stable(&self, shard: usize) -> Option<u64> {
        let version = self.shards.get(shard)?.load(Ordering::SeqCst);
        (version & 1 == 0).then_some(version)
    }
}
pub const PRESENT: u32 = 1 << 16;
pub const TCP: u32 = 1 << 17;
pub const TCP_RING: u32 = 1 << 18;
/// Netd permits sending; live ring credit still decides POLLOUT.
pub const TCP_RING_WRITE: u32 = 1 << 19;
pub const UDP: u32 = 1 << 20;
pub const UDP_RING: u32 = 1 << 21;
pub const IN: u32 = 0x0001;
pub const OUT: u32 = 0x0004;
pub const ERR: u32 = 0x0008;
pub const HUP: u32 = 0x0010;
pub const RDHUP: u32 = 0x2000;
pub const EVENT_MASK: u32 = IN | OUT | ERR | HUP | RDHUP;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Level {
    pub generation: u64,
    pub bits: u32,
}

impl Level {
    pub fn shard(self) -> usize { ((self.bits & SHARD_MASK) >> SHARD_SHIFT) as usize }

    pub fn valid(self) -> bool {
        let bits = self.bits;
        self.generation != 0 && self.generation >> 63 == 0
            && bits & PRESENT != 0
            && bits & !(PRESENT | TCP | TCP_RING | TCP_RING_WRITE | UDP | UDP_RING | EVENT_MASK | SHARD_MASK) == 0
            && (bits & (TCP_RING | TCP_RING_WRITE) == 0 || bits & TCP != 0)
            && (bits & TCP_RING_WRITE == 0 || bits & TCP_RING != 0)
            && (bits & UDP_RING == 0 || bits & UDP != 0)
            && !(bits & TCP != 0 && bits & UDP != 0)
    }
}

#[repr(C, align(32))]
pub struct Slot {
    sequence: AtomicU64,
    token: AtomicU64,
    generation: AtomicU64,
    bits: AtomicU64,
}

const _: () = assert!(size_of::<Slot>() == 32 && 4096 % size_of::<Slot>() == 0);

pub const fn index(token: u64) -> usize {
    let hash = token ^ (token >> 32);
    (hash.wrapping_mul(0x9e3779b97f4a7c15) >> (64 - SLOTS.trailing_zeros())) as usize
}

impl Slot {
    pub const fn new() -> Self {
        Self {
            sequence: AtomicU64::new(0), token: AtomicU64::new(0),
            generation: AtomicU64::new(0), bits: AtomicU64::new(0),
        }
    }

    /// Caller serializes writers to this slot. Every word is atomic because
    /// an unsuccessful reader can overlap any of the stores. SeqCst gives
    /// the same total order for the version and payload, including collision
    /// replacement. Never wait for a userspace writer from Ring 0.
    pub fn store(&self, token: u64, level: Option<Level>) {
        if level.is_none() && self.token.load(Ordering::SeqCst) != token {
            return;
        }
        let version = self.sequence.load(Ordering::SeqCst);
        if version >= u64::MAX - 1 {
            // Fail closed for this slot; never recycle a reader's version.
            self.sequence.store(u64::MAX, Ordering::SeqCst);
            return;
        }
        self.sequence.store(version + 1, Ordering::SeqCst);
        self.token.store(if level.is_some() { token } else { 0 }, Ordering::SeqCst);
        self.generation.store(level.map_or(0, |l| l.generation), Ordering::SeqCst);
        self.bits.store(u64::from(level.map_or(0, |l| l.bits)), Ordering::SeqCst);
        self.sequence.store(version + 2, Ordering::SeqCst);
    }

    /// A read stamp permits a later validation after sampling live ring levels.
    pub fn load(&self, token: u64) -> Option<(Level, u64)> {
        let version = self.sequence.load(Ordering::SeqCst);
        if version == 0 || version & 1 != 0 || token == 0
            || self.token.load(Ordering::SeqCst) != token
        {
            return None;
        }
        let level = Level {
            generation: self.generation.load(Ordering::SeqCst),
            bits: u32::try_from(self.bits.load(Ordering::SeqCst)).ok()?,
        };
        (self.matches(version) && level.valid()).then_some((level, version))
    }

    pub fn matches(&self, version: u64) -> bool {
        self.sequence.load(Ordering::SeqCst) == version
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_level_is_distinct_from_miss_and_collision() {
        let slot = Slot {
            sequence: AtomicU64::new(0), token: AtomicU64::new(0),
            generation: AtomicU64::new(0), bits: AtomicU64::new(0),
        };
        let empty = Level { generation: 2, bits: PRESENT | TCP };
        assert_eq!(slot.load(1), None);
        slot.store(1, Some(empty));
        let (value, version) = slot.load(1).unwrap();
        assert_eq!(value, empty);
        slot.store(2, Some(Level { generation: 3, bits: PRESENT | IN }));
        slot.store(1, None); // A displaced identity cannot clear its successor.
        assert!(!slot.matches(version));
        assert_eq!(slot.load(1), None);
        assert_ne!(slot.load(2), None);
        slot.store(2, None);
        assert_eq!(slot.load(2), None);
    }

    #[test]
    fn odd_version_and_bad_wire_shape_are_not_false_levels() {
        let slot = Slot {
            sequence: AtomicU64::new(1), token: AtomicU64::new(2),
            generation: AtomicU64::new(3), bits: AtomicU64::new(u64::from(PRESENT | TCP_RING_WRITE)),
        };
        assert_eq!(slot.load(2), None);
        slot.sequence.store(2, Ordering::SeqCst);
        assert_eq!(slot.load(2), None);
    }
}
