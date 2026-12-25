//! Lazily published own-funded IPC donation edges.
//!
//! - **Owner:** this module for the *publication* of an ordinary-class, self-funded
//!   register-IPC edge; the ledger stays the only authority for every other reader.
//!   The atomic protocol (slot word CAS, dirty bitmap, settle drain) lives in
//!   `lazy_protocol.rs`, which the ring-proof lane retargets verbatim.
//! - **Lifecycle:** `reserve` (call side) -> `bind` (lane call) -> `release` (lane reply),
//!   all lock-free, or `settle` at the first ledger operation of any kind, which
//!   inserts exactly the entries `reserve_own` and `bind_own_funding` would have
//!   inserted and leaves the state idle.
//! - **Concurrency:** one slot per donor. Lane and call side move a slot with CAS;
//!   `settle` runs under the ledger leaf, so a lock-free step and a settle exclude each
//!   other through the slot word, and the loser takes the locked path.
//! - **Failure:** any refusal changes nothing and the caller continues on the eager
//!   path, which settles first; no edge is ever dropped.
//! - **Forbidden:** a class or priority edge (never lazy), a receiver that already
//!   carries a borrowed context, reading or writing the ledger without `settle`.
//! - **Evidence:** `tests::lazy_edge_settles_to_the_eager_entries`, and the loom and
//!   shuttle proofs `lfe_*` in `formal/ring-proof-kernel/src/lane_lf_e_concurrency.rs`.
use crate::multitask::task_table;
use super::lazy_protocol::{self as protocol, Dirty, Sink, Token};
pub(in crate::multitask) use super::lazy_protocol::Edge;
use super::{
    publish_charge_token, reserve_locked, namespace_tag,
    DonationLedger, DonationNamespace, FundingBasis, IpcDonationTarget, IpcPriorityDonation,
    LedgerEntry,
};
use core::sync::atomic::{AtomicU64, Ordering};

#[inline]
fn edge_for(slot: usize) -> Option<&'static Edge> {
    task_table::try_get(slot).map(|task| &*task.lazy_edge)
}

/// 3-level lock-free radix-64 dirty-donor bitmap covering all `MAX_TASK_SLOTS`
/// (262,144 slots = 4096 L1 words = 64 L0 words = 1 root word). The mark and drain
/// protocol and its no-loss argument are documented on `lazy_protocol::Dirty`.
const L1_WORDS: usize = task_table::MAX_TASK_SLOTS / 64;
const L0_WORDS: usize = L1_WORDS / 64;

static DIRTY_ROOT: AtomicU64 = AtomicU64::new(0);
static DIRTY_L0: [AtomicU64; L0_WORDS] = [const { AtomicU64::new(0) }; L0_WORDS];
static DIRTY_L1: [AtomicU64; L1_WORDS] = [const { AtomicU64::new(0) }; L1_WORDS];

#[inline]
fn dirty() -> Dirty<'static> {
    Dirty { root: &DIRTY_ROOT, l0: &DIRTY_L0, l1: &DIRTY_L1 }
}

fn own_basis(slot: usize, id: u64) -> FundingBasis {
    FundingBasis { donor_slot: slot, donor_id: id, root_slot: slot, root_id: id, source: None }
}

/// Reserve the donor's single edge without touching the ledger. `false` leaves
/// the decision to `reserve_own`.
#[cfg(any(rustos_boot_image, test))]
pub(in super::super) fn reserve(slot: usize, id: u64) -> bool {
    let Some(edge) = edge_for(slot) else { return false };
    protocol::reserve(edge, slot, id, &dirty())
}

/// Receiver borrowed-context words of a lazy bind: published before `BOUND` is
/// visible, withdrawn when the bind loses or the edge is released.
struct ReceiverToken;

impl Token for ReceiverToken {
    fn publish(&self, receiver_slot: usize, donor_slot: usize, reply: u64) {
        publish_charge_token(receiver_slot, donor_slot, reply, DonationNamespace::IpcReply);
    }

    fn withdraw(&self, receiver_slot: usize, owner_slot: usize, reply: u64) {
        clear_token(receiver_slot, owner_slot, reply);
    }
}

/// Bind the donor's lazily reserved edge to `reply` and the receiver. `None`: not
/// lazily reserved or lost a race; the caller binds through the ledger.
pub(in super::super) fn bind(
    donor_slot: usize,
    donor_id: u64,
    reply: u64,
    receiver_slot: usize,
    receiver_id: u64,
) -> Option<bool> {
    let edge = edge_for(donor_slot)?;
    protocol::bind(
        edge,
        (donor_slot, donor_id),
        reply,
        (receiver_slot, receiver_id),
        || {
            task_table::try_get(receiver_slot).is_some()
                && super::borrowed_context_charge_token(receiver_slot).is_none()
        },
        &ReceiverToken,
    )
}

/// Release the donor's bound edge for `reply`. `false`: not lazily bound (or already
/// settled); the caller releases through the ledger.
pub(in super::super) fn release(donor_slot: usize, donor_id: u64, reply: u64) -> bool {
    let Some(edge) = edge_for(donor_slot) else { return false };
    protocol::release(edge, (donor_slot, donor_id), reply, &ReceiverToken)
}

/// Withdraw the receiver's borrowed-context words if they still name this edge, the
/// no-replacement case of `restore_context_owner_after_release` (a lazy bind requires
/// the receiver to carry no other context, and any other writer settles us first).
fn clear_token(receiver_slot: usize, owner_slot: usize, reply: u64) {
    let Ok(encoded) = u32::try_from(owner_slot) else {
        panic!("scheduler::donation_ledger::lazy: context owner slot {owner_slot} exceeds u32");
    };
    let Some(receiver) = task_table::try_get(receiver_slot) else {
        return;
    };
    if receiver.borrowed_ctx_owner.load(Ordering::Relaxed) == encoded
        && receiver.borrowed_ctx_namespace.load(Ordering::Relaxed)
            == namespace_tag(DonationNamespace::IpcReply)
        && receiver.borrowed_ctx_reply.load(Ordering::Relaxed) == reply
    {
        receiver
            .borrowed_ctx_owner
            .store(task_table::NO_BORROWED_OWNER, Ordering::Relaxed);
        receiver.borrowed_ctx_namespace.store(0, Ordering::Relaxed);
        // ORDERING: Release clears borrowed-context reply word after owner/namespace clear.
        receiver.borrowed_ctx_reply.store(0, Ordering::Release);
    }
}

/// Ledger side of `settle`: the eager `reserve_locked` and the bound entry.
struct LedgerSink<'a>(&'a mut DonationLedger);

impl Sink for LedgerSink<'_> {
    fn reserve(&mut self, slot: usize, id: u64) -> bool {
        reserve_locked(self.0, id, id, slot, false, Some(own_basis(slot, id)))
    }

    fn bound(
        &mut self,
        slot: usize,
        donor_id: u64,
        reply: u64,
        receiver_slot: usize,
        receiver_id: u64,
    ) -> bool {
        self.0.insert(LedgerEntry {
            donation: IpcPriorityDonation {
                reply,
                namespace: DonationNamespace::IpcReply,
                donor_task_id: donor_id,
                context_owner_task_id: donor_id,
                context_owner_slot: slot,
                priority_donated: false,
                custody_active: true,
                target: IpcDonationTarget::BoundWorker(receiver_id),
            },
            receiver_slot: Some(receiver_slot),
            funding: Some(own_basis(slot, donor_id)),
        })
    }
}

/// Make every lazy edge a ledger entry. Called with the ledger leaf held by every
/// ledger operation, so the operation sees exactly the entries the eager protocol
/// would have produced up to now. Visits only dirty donor slots (`O(dirty)`).
pub(super) fn settle(ledger: &mut DonationLedger) {
    protocol::settle(&dirty(), edge_for, &mut LedgerSink(ledger));
}

/// Forget every lazy edge (ledger reset).
pub(super) fn reset() {
    for slot in task_table::allocated_slots() {
        if let Some(edge) = edge_for(slot) {
            // ORDERING: Release resets edge state before re-enabling ledger tests.
            edge.state.store(protocol::IDLE, Ordering::Release);
        }
    }
    dirty().drain(|_| {});
}

/// Whether `slot` currently holds a lazy edge (native witnesses).
#[cfg(test)]
pub(in super::super) fn state(slot: usize) -> u64 {
    // ORDERING: Acquire pairs with edge publication/settle Release stores.
    edge_for(slot).map_or(protocol::IDLE, |edge| edge.state.load(Ordering::Acquire))
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::protocol::{BOUND, IDLE, RESERVED, SETTLING};

    #[test]
    fn slot_words_are_distinct() {
        assert_eq!([IDLE, RESERVED, BOUND, SETTLING], [0, 1, 2, 3]);
    }

    #[test]
    fn dirty_donor_bitmap_tracks_sparse_high_and_low_slots_without_full_scan() {
        let _cpu = crate::multitask::cpu_local::test_publication_lock();
        let _queue = crate::multitask::scheduler::runqueue::test_serial_guard();
        reset();
        assert!(dirty().is_clean());

        let slots = [1_usize, 63, 64, 4095, 4096, 65535, task_table::MAX_TASK_SLOTS - 1];
        let bitmap = dirty();
        for &s in &slots {
            bitmap.mark(s);
        }
        assert!(!bitmap.is_clean());

        let mut drained = alloc::vec::Vec::new();
        bitmap.drain(|slot| drained.push(slot));
        assert_eq!(drained, slots);
        assert!(bitmap.is_clean());
    }
}
