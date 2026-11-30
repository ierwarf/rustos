//! Exhaustive-enumeration tests of lane_ipc.
//!
//! Plain `#[test]`s over the verbatim (`kv`) modules: every operation sequence
//! up to a depth is run against a reference model written from the contract,
//! not from the code.

mod exhaustive {
    use crate::lane_ipc::kv::ipc_ingestion_waiter::IngestionWaiter;
    use crate::lane_ipc::kv::ipc_reply_mirror::ReplyMirror;
    use crate::lane_ipc::kv::ipc_slab::{GenerationalSlab, decode_handle, identity_components, slot_index};

    #[derive(Clone, Copy, Debug)]
    enum SlabOp {
        Insert,
        InsertHinted(u64),
        Remove(usize),
        With(usize),
        RemoveIf(usize, bool),
    }

    fn slab_ops() -> std::vec::Vec<SlabOp> {
        let mut ops = std::vec![SlabOp::Insert, SlabOp::InsertHinted(1), SlabOp::InsertHinted(5)];
        for k in 0..4 {
            ops.push(SlabOp::Remove(k));
            ops.push(SlabOp::With(k));
            ops.push(SlabOp::RemoveIf(k, true));
            ops.push(SlabOp::RemoveIf(k, false));
        }
        ops
    }

    /// Every sequence of up to six operations on a two-slot slab agrees with a
    /// reference model: handles are never reused, a stale handle never resolves
    /// or removes, a full slab refuses and returns the value, and the occupancy
    /// bitmap counts exactly the live values.
    #[test]
    fn ipc_slab_every_sequence_matches_the_reference_model() {
        let ops = slab_ops();
        let depth = 6;
        let mut checked = 0u64;
        let mut stack = std::vec![0usize; depth];
        // Odometer over `ops.len()^depth` sequences.
        'outer: loop {
            let slab = GenerationalSlab::<u64, 2, 5>::new();
            let mut issued: std::vec::Vec<u64> = std::vec::Vec::new();
            let mut live: std::vec::Vec<(u64, u64)> = std::vec::Vec::new();
            let mut next_value = 100u64;
            for &i in &stack {
                match ops[i] {
                    SlabOp::Insert | SlabOp::InsertHinted(_) => {
                        let value = next_value;
                        next_value += 1;
                        let result = match ops[i] {
                            SlabOp::InsertHinted(h) => slab.insert_with_hint(value, h),
                            _ => slab.insert(value),
                        };
                        if live.len() == 2 {
                            assert_eq!(result, Err(value), "a full slab must return the value");
                        } else {
                            let handle = result.expect("a free slot exists");
                            assert!(!issued.contains(&handle), "handle {handle:#x} issued twice");
                            issued.push(handle);
                            live.push((handle, value));
                        }
                    }
                    SlabOp::Remove(k) | SlabOp::RemoveIf(k, true) => {
                        let Some(&handle) = issued.get(k) else { continue };
                        let expect = live.iter().position(|(h, _)| *h == handle);
                        let got = match ops[i] {
                            SlabOp::RemoveIf(..) => slab
                                .with_mut_remove_if(handle, |v| (*v, true))
                                .map(|(value, _retired)| value),
                            _ => slab.remove(handle),
                        };
                        match (expect, got) {
                            (Some(pos), Some(_)) => {
                                live.remove(pos);
                            }
                            (None, None) => {}
                            other => panic!("remove of {handle:#x}: {other:?}"),
                        }
                    }
                    SlabOp::With(k) | SlabOp::RemoveIf(k, false) => {
                        let Some(&handle) = issued.get(k) else { continue };
                        let want = live.iter().find(|(h, _)| *h == handle).map(|(_, v)| *v);
                        assert_eq!(slab.with(handle, |v| *v), want, "stale or lost handle {handle:#x}");
                    }
                }
                assert_eq!(slab.occupied_count(), live.len(), "bitmap disagrees with the slots");
                checked += 1;
            }
            for position in 0..depth {
                stack[position] += 1;
                if stack[position] < ops.len() {
                    continue 'outer;
                }
                stack[position] = 0;
            }
            break;
        }
        assert!(checked > 1_000_000, "enumeration shrank: {checked}");
    }

    /// Handle codec: every in-range slot and generation round-trips, and a
    /// handle with a zero index, zero generation or out-of-range index never
    /// decodes. Only the low index bits and the generation select a slot.
    #[test]
    fn ipc_slab_handle_codec_rejects_every_malformed_handle() {
        for index in 0..70usize {
            for generation in [1u64, 2, 3, (1 << 20) + 5, (1 << 48) - 1] {
                let handle = (generation << 16) | (index as u64 + 1);
                let decoded = decode_handle::<64>(handle);
                if index < 64 {
                    assert_eq!(decoded, Some((index, generation)));
                    assert_eq!(slot_index::<64>(handle), Some(index));
                    assert_eq!(identity_components::<64>(handle), Some((index as u64 + 1, generation)));
                } else {
                    assert_eq!(decoded, None, "index {index} outside a 64-slot pool decoded");
                }
            }
            assert_eq!(decode_handle::<64>(index as u64 + 1), None, "generation zero decoded");
        }
        assert_eq!(decode_handle::<64>(1 << 16), None, "index zero decoded");
        assert_eq!(decode_handle::<64>(0), None);
    }

    #[derive(Clone, Copy, Debug)]
    enum MirrorOp {
        /// Reuse the slot for the next generation (legal only once the previous
        /// generation is terminal, which the slab guarantees by retiring first).
        Insert,
        Publish,
        /// Delayed clear for generation `n` (stale or current).
        Clear(usize),
    }

    /// Every lifecycle of one reply slot up to six operations, including a
    /// delayed clear of any older generation after the slot was reused: a
    /// handle is reported pending exactly while it is the live, unpublished
    /// owner and carries a message id.
    #[test]
    fn ipc_reply_mirror_every_lifecycle_matches_the_contract() {
        const GENERATIONS: usize = 4;
        let ops = [MirrorOp::Insert, MirrorOp::Publish, MirrorOp::Clear(0), MirrorOp::Clear(1), MirrorOp::Clear(2), MirrorOp::Clear(3)];
        let depth = 7;
        let mut stack = std::vec![0usize; depth];
        let mut sequences = 0u64;
        'outer: loop {
            let mirror = ReplyMirror::<2>::new();
            let id = |g: usize| 1000 + g as u64;
            // Model: generation currently in the slot, and each generation's state.
            let mut current: Option<usize> = None;
            let mut pending = [false; GENERATIONS];
            let mut terminal_ok = true; // a generation may be inserted over a terminal one
            let mut legal = true;
            for &i in &stack {
                match ops[i] {
                    MirrorOp::Insert => {
                        let next = current.map_or(0, |g| g + 1);
                        if next >= GENERATIONS || !terminal_ok {
                            legal = false;
                            break;
                        }
                        mirror.insert(0, id(next), 7 + next as u64);
                        current = Some(next);
                        pending[next] = true;
                        terminal_ok = false;
                    }
                    MirrorOp::Publish => {
                        let Some(g) = current else { legal = false; break };
                        if !pending[g] {
                            legal = false;
                            break;
                        }
                        mirror.note_published(0, id(g));
                        pending[g] = false;
                        terminal_ok = true;
                    }
                    MirrorOp::Clear(g) => {
                        if g > current.map_or(0, |c| c) || current.is_none() {
                            legal = false;
                            break;
                        }
                        mirror.clear(0, id(g));
                        pending[g] = false;
                        if Some(g) == current {
                            terminal_ok = true;
                        }
                    }
                }
                for g in 0..GENERATIONS {
                    assert_eq!(
                        mirror.is_known_pending(0, id(g)),
                        pending[g],
                        "generation {g} after {stack:?}"
                    );
                }
                if let Some(g) = current {
                    assert_eq!(mirror.published_message_id(0), Some(7 + g as u64));
                }
            }
            if legal {
                sequences += 1;
            }
            for position in 0..depth {
                stack[position] += 1;
                if stack[position] < ops.len() {
                    continue 'outer;
                }
                stack[position] = 0;
            }
            break;
        }
        assert!(sequences > 100, "no legal sequences explored: {sequences}");
    }

    /// The ingestion slot against its contract over every claimant/liveness
    /// combination: a live holder refuses others, a dead one is reclaimed, only
    /// the holder releases, task zero never claims, and `take` empties it.
    #[test]
    fn ipc_ingestion_slot_follows_its_claim_table() {
        for holder in [0u64, 1, 2] {
            for holder_alive in [false, true] {
                for claimant in [0u64, 1, 2, 3] {
                    let slot = IngestionWaiter::new();
                    if holder != 0 {
                        assert!(slot.arm(holder, |_| true));
                    }
                    let alive = |task: u64| task == holder && holder_alive;
                    let won = slot.arm(claimant, alive);
                    let expect = claimant != 0 && (holder == 0 || holder == claimant || !holder_alive);
                    assert_eq!(won, expect, "holder {holder} alive {holder_alive} claimant {claimant}");
                    let after = if won { claimant } else { holder };
                    for releaser in [0u64, 1, 2, 3] {
                        let probe = IngestionWaiter::new();
                        if after != 0 {
                            assert!(probe.arm(after, |_| true));
                        }
                        assert_eq!(probe.disarm(releaser), releaser != 0 && releaser == after);
                        assert_eq!(probe.take(), if releaser == after { 0 } else { after });
                        assert_eq!(probe.take(), 0, "a swept slot wakes nobody twice");
                    }
                }
            }
        }
    }
}
