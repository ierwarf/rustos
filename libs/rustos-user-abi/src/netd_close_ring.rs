//! Bounded shared-memory paired SPSC close ring between Ring 0 `netd_refs`
//! and `netd`'s dedicated `netd-close-reap` worker.
//!
//! - **Owner:** `rustos-user-abi` owns the wire layout; `netd` owns the sealed
//!   memfd mapping lifetime; Ring 0 `netd_refs` remains the authoritative
//!   custody table (`Empty -> Live -> Close/Closing -> Ack/Acking -> Empty`).
//! - **Boundary:** Single kernel producer -> single `netd` consumer on `SQ`,
//!   single `netd` producer -> single kernel consumer on `CQ`. Bound strictly
//!   to `(netd_pid, netd_epoch)`.
//! - **Concurrency:** Monotonic wrapping `u64` head/tail cursors with
//!   `Acquire`/`Release` payload publication and `SeqCst` Dekker wakeup flags
//!   (`netd_waiter_armed`, `kernel_waiter_armed`).
//! - **Failure:** Full `SQ` leaves excess closes queued in Ring 0's `Registry`
//!   (foreground `close()` stays strictly non-blocking). Dead/restarted `netd`
//!   epoch retires old-epoch entries without reusing the stale ring.

use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

pub const SLOTS: usize = 256;
pub const SLOT_MASK: usize = SLOTS - 1;
const _: () = assert!(SLOTS.is_power_of_two());

pub const HEADER_BYTES: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SqEntry {
    pub epoch: u64,
    pub operation: u64,
    pub socket_token: u64,
    pub op: u16,
    pub flags: u16,
    pub reserved: u32,
}

const _: () = assert!(size_of::<SqEntry>() == 32);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CqEntry {
    pub epoch: u64,
    pub operation: u64,
    pub socket_token: u64,
    pub status: i32,
    pub reserved: u32,
}

const _: () = assert!(size_of::<CqEntry>() == 32);

pub const SQ_OFFSET: usize = HEADER_BYTES;
pub const SQ_BYTES: usize = SLOTS * size_of::<SqEntry>();
pub const CQ_OFFSET: usize = SQ_OFFSET + SQ_BYTES;
pub const CQ_BYTES: usize = SLOTS * size_of::<CqEntry>();
pub const REGION_BYTES: usize = CQ_OFFSET + CQ_BYTES;
const _: () = assert!(REGION_BYTES == 20 * 1024);

/// Cache-line-separated monotonic cursors and Dekker wakeup flags.
#[repr(C, align(64))]
pub struct Header {
    pub sq_tail: AtomicU64,
    _pad0: [u8; 56],
    pub sq_head: AtomicU64,
    _pad1: [u8; 56],
    pub cq_tail: AtomicU64,
    _pad2: [u8; 56],
    pub cq_head: AtomicU64,
    _pad3: [u8; 56],
    pub netd_waiter_armed: AtomicU32,
    pub kernel_waiter_armed: AtomicU32,
    pub ring_epoch: AtomicU64,
    _pad4: [u8; 48],
}

const _: () = assert!(size_of::<Header>() <= HEADER_BYTES);

impl Header {
    pub const fn new(epoch: u64) -> Self {
        Self {
            sq_tail: AtomicU64::new(0),
            _pad0: [0; 56],
            sq_head: AtomicU64::new(0),
            _pad1: [0; 56],
            cq_tail: AtomicU64::new(0),
            _pad2: [0; 56],
            cq_head: AtomicU64::new(0),
            _pad3: [0; 56],
            netd_waiter_armed: AtomicU32::new(0),
            kernel_waiter_armed: AtomicU32::new(0),
            ring_epoch: AtomicU64::new(epoch),
            _pad4: [0; 48],
        }
    }

    /// Returns `(tail, index)` when `SQ` has free capacity (single producer).
    #[inline]
    pub fn sq_push_slot(&self) -> Option<(u64, usize)> {
        let tail = self.sq_tail.load(Ordering::Relaxed);
        let head = self.sq_head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= SLOTS as u64 {
            return None;
        }
        Some((tail, (tail as usize) & SLOT_MASK))
    }

    /// Publishes `tail + 1` and returns whether `netd` armed its wake flag.
    #[inline]
    pub fn sq_publish(&self, tail: u64) -> bool {
        self.sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        fence(Ordering::SeqCst);
        self.netd_waiter_armed.load(Ordering::Relaxed) != 0
    }

    /// Returns `(head, index)` when `SQ` has a ready entry (single consumer).
    #[inline]
    pub fn sq_pop_slot(&self) -> Option<(u64, usize)> {
        let head = self.sq_head.load(Ordering::Relaxed);
        let tail = self.sq_tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        Some((head, (head as usize) & SLOT_MASK))
    }

    #[inline]
    pub fn sq_consume(&self, head: u64) {
        self.sq_head.store(head.wrapping_add(1), Ordering::Release);
    }

    /// Returns `(tail, index)` when `CQ` has free capacity (single producer).
    #[inline]
    pub fn cq_push_slot(&self) -> Option<(u64, usize)> {
        let tail = self.cq_tail.load(Ordering::Relaxed);
        let head = self.cq_head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= SLOTS as u64 {
            return None;
        }
        Some((tail, (tail as usize) & SLOT_MASK))
    }

    /// Publishes `tail + 1` and returns whether Ring 0 armed its wake flag.
    #[inline]
    pub fn cq_publish(&self, tail: u64) -> bool {
        self.cq_tail.store(tail.wrapping_add(1), Ordering::Release);
        fence(Ordering::SeqCst);
        self.kernel_waiter_armed.load(Ordering::Relaxed) != 0
    }

    /// Returns `(head, index)` when `CQ` has a completion (single consumer).
    #[inline]
    pub fn cq_pop_slot(&self) -> Option<(u64, usize)> {
        let head = self.cq_head.load(Ordering::Relaxed);
        let tail = self.cq_tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        Some((head, (head as usize) & SLOT_MASK))
    }

    #[inline]
    pub fn cq_consume(&self, head: u64) {
        self.cq_head.store(head.wrapping_add(1), Ordering::Release);
    }

    /// Dekker arm for `netd-close-reap`: returns `true` if `SQ` is still empty
    /// after arming `netd_waiter_armed`.
    #[inline]
    pub fn arm_netd_waiter(&self) -> bool {
        self.netd_waiter_armed.store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let empty = self.sq_head.load(Ordering::Acquire) == self.sq_tail.load(Ordering::Acquire);
        if !empty {
            self.netd_waiter_armed.store(0, Ordering::Release);
        }
        empty
    }

    #[inline]
    pub fn clear_netd_waiter(&self) {
        self.netd_waiter_armed.store(0, Ordering::Release);
    }

    /// Dekker arm for Ring 0 waiters: returns `true` if `CQ` is still empty
    /// after arming `kernel_waiter_armed`.
    #[inline]
    pub fn arm_kernel_waiter(&self) -> bool {
        self.kernel_waiter_armed.store(1, Ordering::Relaxed);
        fence(Ordering::SeqCst);
        let empty = self.cq_head.load(Ordering::Acquire) == self.cq_tail.load(Ordering::Acquire);
        if !empty {
            self.kernel_waiter_armed.store(0, Ordering::Release);
        }
        empty
    }

    #[inline]
    pub fn clear_kernel_waiter(&self) {
        self.kernel_waiter_armed.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sq_and_cq_bounded_fifo_and_dekker_arm_recheck() {
        let hdr = Header::new(42);
        assert_eq!(hdr.ring_epoch.load(Ordering::Relaxed), 42);
        assert!(hdr.arm_netd_waiter());
        for i in 0..SLOTS as u64 {
            let (tail, idx) = hdr.sq_push_slot().expect("sq slot");
            assert_eq!((tail, idx), (i, i as usize));
            let notify = hdr.sq_publish(tail);
            if i == 0 {
                assert!(notify);
                hdr.clear_netd_waiter();
            }
        }
        assert!(hdr.sq_push_slot().is_none());
        assert!(!hdr.arm_netd_waiter());
        for i in 0..SLOTS as u64 {
            let (head, idx) = hdr.sq_pop_slot().expect("sq entry");
            assert_eq!((head, idx), (i, i as usize));
            hdr.sq_consume(head);
        }
        assert!(hdr.sq_pop_slot().is_none());
        assert!(hdr.arm_kernel_waiter());
        let (ctail, cidx) = hdr.cq_push_slot().expect("cq slot");
        assert_eq!((ctail, cidx), (0, 0));
        assert!(hdr.cq_publish(ctail));
        hdr.clear_kernel_waiter();
        assert!(!hdr.arm_kernel_waiter());
        let (chead, chidx) = hdr.cq_pop_slot().expect("cq entry");
        assert_eq!((chead, chidx), (0, 0));
        hdr.cq_consume(chead);
        assert!(hdr.cq_pop_slot().is_none());
    }
}
