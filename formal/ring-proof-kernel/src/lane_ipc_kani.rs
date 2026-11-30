//! Kani harnesses of lane_ipc.
//!
//! Kani 0.67 models atomics sequentially and mis-reports `compare_exchange`
//! (see `rustos-kani-stubs`), so a harness that reaches a CAS carries the
//! stub. These cover the index/generation arithmetic and the single-threaded
//! state transitions; interleavings are the loom/shuttle tests' job.
use core::sync::atomic::AtomicU64;
use rustos_kani_stubs::{cas_u64, spin_loop};

mod ipc {
    use super::*;
    use crate::lane_ipc::kv::ipc_reply_mirror::ReplyMirror;
    use crate::lane_ipc::kv::ipc_slab::{
        GenerationalSlab, INDEX_BITS, MAX_GENERATION, Slot, decode_handle, slot_index,
    };

    /// Every (slot, generation) a slab can issue decodes back to itself, and
    /// the handle's low bits are exactly the one-based slot index.
    #[kani::proof]
    fn ipc_slab_handle_codec_round_trips() {
        const N: usize = 4096;
        let index: usize = kani::any();
        kani::assume(index < N);
        let generation: u64 = kani::any();
        kani::assume(generation >= 1 && generation <= MAX_GENERATION);
        let slot = Slot::<u8> { generation, value: None };
        let handle = slot.handle(index);
        assert!(decode_handle::<N>(handle) == Some((index, generation)));
        assert!(slot_index::<N>(handle) == Some(index));
        assert!((handle >> INDEX_BITS) == generation);
        kani::cover!(generation == MAX_GENERATION && index == N - 1);
    }

    /// Retiring a generation advances it by exactly one, and the last
    /// generation retires to the permanently-dead zero instead of wrapping to
    /// a value a stale handle could still carry.
    #[kani::proof]
    fn ipc_slab_generation_retire_never_wraps() {
        let generation: u64 = kani::any();
        kani::assume(generation >= 1 && generation <= MAX_GENERATION);
        let mut slot = Slot::<u8> { generation, value: None };
        slot.retire_generation();
        if generation == MAX_GENERATION {
            assert!(slot.generation == 0);
            kani::cover!(true);
        } else {
            assert!(slot.generation == generation + 1);
            assert!(slot.generation <= MAX_GENERATION);
        }
        // A retired-to-zero slot has no decodable handle.
        let zero = Slot::<u8> { generation: 0, value: None };
        assert!(decode_handle::<4096>(zero.handle(0)).is_none());
    }

    /// One slot: insert, remove, insert again. The stale handle neither reads
    /// nor removes the new occupant, and the handles differ.
    #[kani::proof]
    // The 16 occupancy words are built and counted by loops of that length.
    #[kani::unwind(18)]
    #[kani::stub(core::hint::spin_loop, spin_loop)]
    fn ipc_slab_reused_slot_rejects_the_stale_handle() {
        let slab = GenerationalSlab::<u8, 1, 5>::new();
        let first_value: u8 = kani::any();
        let second_value: u8 = kani::any();
        let old = match slab.insert(first_value) {
            Ok(handle) => handle,
            Err(_) => panic!("empty slab refused an insert"),
        };
        assert!(slab.remove(old) == Some(first_value));
        let new = match slab.insert(second_value) {
            Ok(handle) => handle,
            Err(_) => panic!("freed slot refused an insert"),
        };
        assert!(old != new);
        assert!(slab.with(old, |v| *v).is_none());
        assert!(slab.remove(old).is_none());
        assert!(slab.with(new, |v| *v) == Some(second_value));
        assert!(slab.occupied_count() == 1);
        kani::cover!(first_value == second_value);
    }

    /// A delayed clear of any other generation's handle leaves a live
    /// generation's pending/terminal state alone.
    #[kani::proof]
    #[kani::stub(AtomicU64::compare_exchange, cas_u64)]
    fn ipc_reply_mirror_clear_touches_only_its_own_handle() {
        let mirror = ReplyMirror::<2>::new();
        let live: u64 = kani::any();
        let stale: u64 = kani::any();
        let message: u64 = kani::any();
        kani::assume(live != 0 && stale != 0 && live != stale && message != 0);
        let published: bool = kani::any();
        mirror.insert(1, live, message);
        if published {
            mirror.note_published(1, live);
        }
        mirror.clear(1, stale);
        assert!(mirror.is_known_pending(1, live) == !published);
        assert!(mirror.published_message_id(1) == Some(message));
        mirror.clear(1, live);
        assert!(!mirror.is_known_pending(1, live));
        kani::cover!(published);
        kani::cover!(!published);
    }
}
