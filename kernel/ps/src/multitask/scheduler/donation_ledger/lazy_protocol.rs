//! Core-only lock-free protocol of lazily published donation edges.
//!
//! `lazy.rs` supplies the task-table edges, the dirty-bitmap statics, the ledger
//! operations ([`Sink`]) and the receiver borrowed-context words ([`Token`]). This
//! file owns every atomic transition, so the ring-proof lane retargets exactly the
//! code production runs (`formal/ring-proofs.d/lf_e.tsv`).
//!
//! - **Slot word:** `IDLE -> RESERVED -> BOUND -> IDLE` by CAS, with `SETTLING`
//!   held only by `settle` (under the ledger leaf). A lock-free step that observes
//!   `SETTLING` loses and takes the locked path.
//! - **Dirty bitmap:** a writer sets `L1`, then `L0`, then `ROOT`; a drain swaps
//!   `ROOT`, then `L0`, then `L1`, all SeqCst. See [`Dirty::mark`] for the argument.
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

pub const IDLE: u64 = 0;
pub const RESERVED: u64 = 1;
pub const BOUND: u64 = 2;
/// Held only by `settle` under the ledger leaf; lock-free steps treat it as a loss.
pub const SETTLING: u64 = 3;

/// The lazy edge of one donor slot.
pub struct Edge {
    pub state: AtomicU64,
    pub donor_id: AtomicU64,
    pub reply: AtomicU64,
    pub receiver_slot: AtomicUsize,
    pub receiver_id: AtomicU64,
}

impl Edge {
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(IDLE),
            donor_id: AtomicU64::new(0),
            reply: AtomicU64::new(0),
            receiver_slot: AtomicUsize::new(0),
            receiver_id: AtomicU64::new(0),
        }
    }
}

/// Three-level radix-64 dirty-donor bitmap. `root` bit `i` names word `l0[i]`;
/// `l0[w]` bit `b` names word `l1[w * 64 + b]`; `l1[v]` bit `b` names slot `v * 64 + b`.
pub struct Dirty<'a> {
    pub root: &'a AtomicU64,
    pub l0: &'a [AtomicU64],
    pub l1: &'a [AtomicU64],
}

impl Dirty<'_> {
    /// Sets the three bits bottom-up, `L1`, `L0`, `ROOT`, all SeqCst.
    ///
    /// Why no mark is lost. Let `W` mark a slot with bits `a` (L1), `b` (L0) and
    /// `c` (ROOT), in that program order, and let `D` be any drain.
    ///
    /// - If `D`'s ROOT swap consumes `c`, then `c < D.root < D.L0 < D.L1` in the
    ///   SeqCst total order and `b < c` by program order. So `D`'s L0 swap consumes
    ///   `b` (or an earlier drain already consumed it and visited the slot), and its
    ///   L1 swap consumes `a`: the slot is visited.
    /// - If `D`'s ROOT swap does not consume `c`, then `c` is set after that swap and
    ///   survives to the next drain, which reaches `b` and `a` through it.
    ///
    /// The L1 bit alone never decides the visit: a drain reaches L1 only through its
    /// L0 swap, so an L1 bit set before the drain's L1 swap is still missed when the
    /// L0 swap ran first. That case is covered by the survival of `c`.
    pub fn mark(&self, slot: usize) {
        let l1_idx = slot >> 6;
        let l1_bit = 1_u64 << (slot & 63);
        let l0_idx = l1_idx >> 6;
        let l0_bit = 1_u64 << (l1_idx & 63);
        let root_bit = 1_u64 << l0_idx;
        // ORDERING: SeqCst bottom-up pairs with the top-down SeqCst drain.
        self.l1[l1_idx].fetch_or(l1_bit, Ordering::SeqCst);
        self.l0[l0_idx].fetch_or(l0_bit, Ordering::SeqCst);
        self.root.fetch_or(root_bit, Ordering::SeqCst);
    }

    /// Visits every marked slot, consuming the bits it swaps out. A visit may
    /// re-mark its own slot; the re-mark lands in words this drain has already
    /// swapped, so it survives for the next drain.
    pub fn drain(&self, mut visit: impl FnMut(usize)) {
        // ORDERING: SeqCst top-down drain pairs with the bottom-up SeqCst `mark`.
        let mut root = self.root.swap(0, Ordering::SeqCst);
        while root != 0 {
            let l0_idx = root.trailing_zeros() as usize;
            root &= root - 1;
            let mut l0 = self.l0[l0_idx].swap(0, Ordering::SeqCst);
            while l0 != 0 {
                let l1_off = l0.trailing_zeros() as usize;
                l0 &= l0 - 1;
                let l1_idx = l0_idx * 64 + l1_off;
                let mut l1 = self.l1[l1_idx].swap(0, Ordering::SeqCst);
                while l1 != 0 {
                    let bit = l1.trailing_zeros() as usize;
                    l1 &= l1 - 1;
                    visit(l1_idx * 64 + bit);
                }
            }
        }
    }

    /// Whether any slot is marked, by an Acquire load of the root.
    pub fn is_clean(&self) -> bool {
        // ORDERING: Acquire pairs with the SeqCst `fetch_or` on the root.
        self.root.load(Ordering::Acquire) == 0
    }
}

/// The ledger operations `settle` performs for a lazy edge. The caller holds the
/// ledger leaf. Both return `false` when the ledger refuses the entry.
pub trait Sink {
    /// The eager `reserve_locked` for `slot`/`id`.
    fn reserve(&mut self, slot: usize, id: u64) -> bool;
    /// The eager bound entry for a reply, receiver and donor.
    fn bound(&mut self, slot: usize, donor_id: u64, reply: u64, receiver_slot: usize, receiver_id: u64) -> bool;
}

/// The receiver's borrowed-context words for a lazy bind.
pub trait Token {
    /// Publish the words before the edge is visible as `BOUND`.
    fn publish(&self, receiver_slot: usize, donor_slot: usize, reply: u64);
    /// Withdraw the words if they still name this edge.
    fn withdraw(&self, receiver_slot: usize, donor_slot: usize, reply: u64);
}

/// Reserve the donor's single edge without touching the ledger. `false` leaves
/// the decision to the eager path.
// TEST-HARNESS: only the boot and test configurations build the
// `lazy::reserve` caller; the host library still builds the protocol.
#[allow(dead_code)]
pub fn reserve(edge: &Edge, slot: usize, id: u64, dirty: &Dirty<'_>) -> bool {
    if edge.state.load(Ordering::Relaxed) != IDLE {
        return false;
    }
    edge.donor_id.store(id, Ordering::Relaxed);
    if edge.state.compare_exchange(IDLE, RESERVED, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        return false;
    }
    // ORDERING: the slot word is published before the dirty path so `settle`
    // draining the path always observes `RESERVED` (or a later state).
    dirty.mark(slot);
    true
}

/// Bind the donor's reserved edge to `reply` and the receiver. `receiver_ok` is the
/// receiver precondition (exists, no borrowed context). `None`: not reserved, lost
/// a race, or refused; the caller binds through the ledger.
pub fn bind(
    edge: &Edge,
    donor: (usize, u64),
    reply: u64,
    receiver: (usize, u64),
    receiver_ok: impl FnOnce() -> bool,
    token: &impl Token,
) -> Option<bool> {
    let (donor_slot, donor_id) = donor;
    let (receiver_slot, receiver_id) = receiver;
    if edge.state.load(Ordering::Acquire) != RESERVED
        || edge.donor_id.load(Ordering::Relaxed) != donor_id
        || !receiver_ok()
    {
        return None;
    }
    edge.reply.store(reply, Ordering::Relaxed);
    edge.receiver_slot.store(receiver_slot, Ordering::Relaxed);
    edge.receiver_id.store(receiver_id, Ordering::Relaxed);
    // The token is published with the bind and withdrawn if the slot was settled
    // (or re-bound) meanwhile.
    token.publish(receiver_slot, donor_slot, reply);
    if edge.state.compare_exchange(RESERVED, BOUND, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        token.withdraw(receiver_slot, donor_slot, reply);
        return None;
    }
    Some(true)
}

/// Release the donor's bound edge for `reply`. `false`: not lazily bound (or already
/// settled); the caller releases through the ledger.
pub fn release(edge: &Edge, donor: (usize, u64), reply: u64, token: &impl Token) -> bool {
    let (donor_slot, donor_id) = donor;
    if edge.state.load(Ordering::Acquire) != BOUND
        || edge.reply.load(Ordering::Relaxed) != reply
        || edge.donor_id.load(Ordering::Relaxed) != donor_id
    {
        return false;
    }
    let receiver_slot = edge.receiver_slot.load(Ordering::Relaxed);
    if edge.state.compare_exchange(BOUND, IDLE, Ordering::AcqRel, Ordering::Relaxed).is_err() {
        return false;
    }
    token.withdraw(receiver_slot, donor_slot, reply);
    true
}

/// Make every marked lazy edge a ledger entry. The caller holds the ledger leaf.
/// Visits only dirty donor slots, `O(dirty)`.
pub fn settle<'a, S: Sink>(dirty: &Dirty<'_>, edge_for: impl Fn(usize) -> Option<&'a Edge>, sink: &mut S) {
    // ORDERING: Acquire fast-path check avoids locked RMW when no lazy edges exist.
    if dirty.is_clean() {
        return;
    }
    dirty.drain(|slot| {
        let Some(edge) = edge_for(slot) else { return };
        for _ in 0..4 {
            match edge.state.load(Ordering::Acquire) {
                IDLE => break,
                RESERVED => {
                    if edge
                        .state
                        .compare_exchange(RESERVED, SETTLING, Ordering::AcqRel, Ordering::Relaxed)
                        .is_err()
                    {
                        continue;
                    }
                    let id = edge.donor_id.load(Ordering::Relaxed);
                    let reserved = sink.reserve(slot, id);
                    debug_assert!(reserved, "lazy reservation lost its ledger entry");
                    edge.state.store(IDLE, Ordering::Release);
                    break;
                }
                BOUND => {
                    if edge
                        .state
                        .compare_exchange(BOUND, SETTLING, Ordering::AcqRel, Ordering::Relaxed)
                        .is_err()
                    {
                        continue;
                    }
                    let id = edge.donor_id.load(Ordering::Relaxed);
                    let receiver_slot = edge.receiver_slot.load(Ordering::Relaxed);
                    let inserted = sink.bound(
                        slot,
                        id,
                        edge.reply.load(Ordering::Relaxed),
                        receiver_slot,
                        edge.receiver_id.load(Ordering::Relaxed),
                    );
                    debug_assert!(inserted, "lazy binding lost its ledger entry");
                    edge.state.store(IDLE, Ordering::Release);
                    break;
                }
                _ => break,
            }
        }
        if edge.state.load(Ordering::Relaxed) != IDLE {
            dirty.mark(slot);
        }
    });
}
