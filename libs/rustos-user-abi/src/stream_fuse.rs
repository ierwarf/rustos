//! Custody of a fused local TCP connection's stream rings.
//!
//! When both ends of an established TCP connection belong to this host, netd
//! may fuse their stream-ring slots: Ring 0 then moves bytes from one end's TX
//! ring (or straight from the writer) into the other end's RX ring, and netd
//! neither drains that TX ring nor fills that RX ring. netd keeps every policy
//! decision: it fuses only a quiescent pair and unfuses before any detach.
//!
//! One transfer direction owns two cursors: the source's TX consumer cursor and
//! the destination's RX producer cursor. A transfer claims both under the slot
//! registry lock and copies outside it. Unfusing waits until no transfer holds
//! a claim on either end, so once it succeeds no Ring 0 copy can still advance
//! a cursor netd is about to own again. Unfusing first marks both ends
//! closing, which refuses new claims: a transfer that releases and re-plans in
//! one critical section would otherwise keep the pair busy indefinitely.

/// Fusion state of one stream slot. `peer` is the slot index of the other end.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FuseEnd {
    pub peer: Option<usize>,
    /// A Ring 0 transfer owns this slot's TX consumer cursor (`tx_tail`).
    pub tx_drain_busy: bool,
    /// A Ring 0 transfer owns this slot's RX producer cursor (`rx_head`).
    pub rx_fill_busy: bool,
    /// Unfusing: no new transfer may claim either direction.
    pub closing: bool,
}

impl FuseEnd {
    pub const UNFUSED: Self = Self { peer: None, tx_drain_busy: false, rx_fill_busy: false, closing: false };

    #[inline]
    pub fn is_fused(&self) -> bool {
        self.peer.is_some()
    }

    #[inline]
    pub fn idle(&self) -> bool {
        !self.tx_drain_busy && !self.rx_fill_busy
    }
}

/// Links two distinct, unfused, idle ends. The caller has already checked the
/// ring-level quiescence (both TX rings empty, no terminal flags).
pub fn fuse(a: &mut FuseEnd, a_idx: usize, b: &mut FuseEnd, b_idx: usize) -> bool {
    if a_idx == b_idx || a.is_fused() || b.is_fused() || !a.idle() || !b.idle() {
        return false;
    }
    a.peer = Some(b_idx);
    b.peer = Some(a_idx);
    true
}

/// Starts unfusing a linked pair: refuses every later claim, so at most the
/// transfers already in flight remain. `false` if the pair is not linked.
pub fn begin_unfuse(a: &mut FuseEnd, a_idx: usize, b: &mut FuseEnd, b_idx: usize) -> bool {
    if a.peer != Some(b_idx) || b.peer != Some(a_idx) {
        return false;
    }
    a.closing = true;
    b.closing = true;
    true
}

/// Gives up an unfuse that could not finish; transfers may claim again.
pub fn abort_unfuse(a: &mut FuseEnd, b: &mut FuseEnd) {
    a.closing = false;
    b.closing = false;
}

/// Unlinks a fused pair. `false` means a transfer still holds a claim and the
/// caller must retry after it releases; the link is left untouched.
pub fn unfuse(a: &mut FuseEnd, a_idx: usize, b: &mut FuseEnd, b_idx: usize) -> bool {
    if a.peer != Some(b_idx) || b.peer != Some(a_idx) {
        return false;
    }
    if !a.idle() || !b.idle() {
        return false;
    }
    *a = FuseEnd::UNFUSED;
    *b = FuseEnd::UNFUSED;
    true
}

/// Claims the `src -> dst` direction for one transfer. Only a linked pair with
/// both direction cursors free can be claimed.
pub fn claim(src: &mut FuseEnd, src_idx: usize, dst: &mut FuseEnd, dst_idx: usize) -> bool {
    if src.peer != Some(dst_idx)
        || dst.peer != Some(src_idx)
        || src.closing
        || dst.closing
        || src.tx_drain_busy
        || dst.rx_fill_busy
    {
        return false;
    }
    src.tx_drain_busy = true;
    dst.rx_fill_busy = true;
    true
}

/// Returns the claim taken by [`claim`]. The link itself cannot have changed:
/// [`unfuse`] refuses while either flag is set.
pub fn release(src: &mut FuseEnd, dst: &mut FuseEnd) {
    debug_assert!(src.tx_drain_busy && dst.rx_fill_busy);
    src.tx_drain_busy = false;
    dst.rx_fill_busy = false;
}

/// Bytes one transfer may move: what the source holds, bounded by the free
/// space of the destination ring. Used counts above capacity are corrupt and
/// move nothing.
pub fn transfer_len(available: usize, dst_used: usize, dst_capacity: usize) -> usize {
    if dst_used > dst_capacity {
        return 0;
    }
    available.min(dst_capacity - dst_used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuse_links_only_distinct_idle_unfused_ends() {
        let (mut a, mut b) = (FuseEnd::UNFUSED, FuseEnd::UNFUSED);
        assert!(!fuse(&mut a, 3, &mut b, 3));
        assert!(fuse(&mut a, 3, &mut b, 5));
        assert_eq!((a.peer, b.peer), (Some(5), Some(3)));
        let mut c = FuseEnd::UNFUSED;
        assert!(!fuse(&mut a, 3, &mut c, 7), "a fused end cannot gain a second peer");
    }

    #[test]
    fn claims_are_exclusive_per_cursor_and_block_unfuse() {
        let (mut a, mut b) = (FuseEnd::UNFUSED, FuseEnd::UNFUSED);
        assert!(fuse(&mut a, 0, &mut b, 1));
        assert!(claim(&mut a, 0, &mut b, 1));
        assert!(!claim(&mut a, 0, &mut b, 1), "one transfer per direction");
        assert!(claim(&mut b, 1, &mut a, 0), "the reverse direction owns other cursors");
        assert!(!unfuse(&mut a, 0, &mut b, 1));
        release(&mut a, &mut b);
        assert!(!unfuse(&mut a, 0, &mut b, 1));
        release(&mut b, &mut a);
        assert!(unfuse(&mut a, 0, &mut b, 1));
        assert_eq!((a, b), (FuseEnd::UNFUSED, FuseEnd::UNFUSED));
        assert!(!claim(&mut a, 0, &mut b, 1), "an unfused pair cannot be claimed");
    }

    #[test]
    fn begin_unfuse_refuses_new_claims_until_aborted() {
        let (mut a, mut b) = (FuseEnd::UNFUSED, FuseEnd::UNFUSED);
        assert!(fuse(&mut a, 0, &mut b, 1));
        assert!(claim(&mut a, 0, &mut b, 1));
        assert!(begin_unfuse(&mut a, 0, &mut b, 1));
        release(&mut a, &mut b);
        assert!(!claim(&mut a, 0, &mut b, 1), "a closing pair takes no new transfer");
        abort_unfuse(&mut a, &mut b);
        assert!(claim(&mut a, 0, &mut b, 1));
        release(&mut a, &mut b);
        assert!(begin_unfuse(&mut a, 0, &mut b, 1));
        assert!(unfuse(&mut a, 0, &mut b, 1));
        assert!(!begin_unfuse(&mut a, 0, &mut b, 1));
    }

    #[test]
    fn claim_requires_the_exact_link() {
        let (mut a, mut b, mut c) = (FuseEnd::UNFUSED, FuseEnd::UNFUSED, FuseEnd::UNFUSED);
        assert!(fuse(&mut a, 0, &mut b, 1));
        assert!(!claim(&mut a, 0, &mut c, 2));
        assert!(!unfuse(&mut a, 0, &mut c, 2));
    }

    #[test]
    fn transfer_len_is_bounded_by_destination_space() {
        assert_eq!(transfer_len(10, 0, 8), 8);
        assert_eq!(transfer_len(3, 6, 8), 2);
        assert_eq!(transfer_len(3, 8, 8), 0);
        assert_eq!(transfer_len(3, 9, 8), 0);
    }
}
