//! Kani harnesses (stream A) over the verbatim `PublishedPagerVma`
//! (kernel/ps/src/multitask/pager_vma/slot.rs): the field mapping of one
//! publication and the sequence arithmetic around the writer guards. Kani
//! models the atomics sequentially, so these cover single-threaded behaviour;
//! the concurrent interleavings and memory orders are the Loom/Shuttle witness.

use crate::lane_a_pager_slot::kv::a_pager_slot::PublishedPagerVma;
use crate::lane_a_pager_slot::kv::{MAX_PUBLICATION_SEQUENCE, PagerVmaError};
use rustos_user_abi::pager::PagerVmRegionWire;

fn any_region() -> PagerVmRegionWire {
    let mut region = PagerVmRegionWire::default();
    region.start = kani::any();
    kani::assume(region.start != 0);
    region.end = kani::any();
    region.object.object_type = kani::any();
    region.object.rights = kani::any();
    region.object.backing_service = kani::any();
    region.object.slot = kani::any();
    region.object.generation = kani::any();
    region.object.pager_epoch = kani::any();
    region.object.backing_generation = kani::any();
    region.object_offset = kani::any();
    region.prot = kani::any();
    region.sharing = kani::any();
    region.commit_state = kani::any();
    region.vma_generation = kani::any();
    region.process_handle = kani::any();
    region.process_generation = kani::any();
    region.mm_generation = kani::any();
    region.fault_endpoint.slot = kani::any();
    region.fault_endpoint.generation = kani::any();
    region.fault_endpoint.rights = kani::any();
    region
}

fn same_region(a: &PagerVmRegionWire, b: &PagerVmRegionWire) -> bool {
    a.start == b.start
        && a.end == b.end
        && a.object.object_type == b.object.object_type
        && a.object.reserved0 == b.object.reserved0
        && a.object.rights == b.object.rights
        && a.object.backing_service == b.object.backing_service
        && a.object.slot == b.object.slot
        && a.object.generation == b.object.generation
        && a.object.pager_epoch == b.object.pager_epoch
        && a.object.backing_generation == b.object.backing_generation
        && a.object_offset == b.object_offset
        && a.prot == b.prot
        && a.sharing == b.sharing
        && a.commit_state == b.commit_state
        && a.vma_generation == b.vma_generation
        && a.process_handle == b.process_handle
        && a.process_generation == b.process_generation
        && a.mm_generation == b.mm_generation
        && a.fault_endpoint.slot == b.fault_endpoint.slot
        && a.fault_endpoint.generation == b.fault_endpoint.generation
        && a.fault_endpoint.rights == b.fault_endpoint.rights
        && a.reserved1[0] == b.reserved1[0]
        && a.reserved1[1] == b.reserved1[1]
}

/// Every wire field survives one publication and is read back from its own
/// atomic (no two fields cross, none is narrowed away), and a withdrawal
/// reads back as an empty slot. The Loom tests tag every field alike, so they
/// cannot see a crossed pair; this one gives each field its own value.
#[kani::proof]
#[kani::unwind(4)]
fn pager_slot_publication_round_trips_every_field() {
    let slot = PublishedPagerVma::empty();
    let region = any_region();
    assert!(slot.publish(Some(region)).is_ok());
    assert!(slot.sequence.load(core::sync::atomic::Ordering::Relaxed) == 2);
    match slot.snapshot() {
        Ok(Some(seen)) => {
            kani::cover!(seen.object.object_type != 0 && seen.fault_endpoint.rights != 0);
            assert!(same_region(&seen, &region));
        }
        _ => panic!("a stable publication must read back as itself"),
    }
    assert!(slot.publish(None).is_ok());
    assert!(slot.snapshot() == Ok(None));
    assert!(slot.sequence.load(core::sync::atomic::Ordering::Relaxed) == 4);
}

/// From any even sequence the writer guard admits, a publication, a fork hold
/// and its release stay even-after-completion, never wrap, and a refused
/// guard leaves the word untouched.
#[kani::proof]
#[kani::unwind(20)]
fn pager_slot_sequence_never_wraps_or_changes_parity() {
    use core::sync::atomic::Ordering::Relaxed;
    let slot = PublishedPagerVma::empty();
    let start: u64 = kani::any();
    slot.sequence.store(start, Relaxed);
    let region = any_region();
    match slot.publish(Some(region)) {
        Ok(()) => {
            assert!(start & 1 == 0 && start <= MAX_PUBLICATION_SEQUENCE);
            assert!(slot.sequence.load(Relaxed) == start + 2);
            match slot.begin_fork_hold(region) {
                Ok(before) => {
                    kani::cover!(start + 2 > 0);
                    assert!(before == start + 2 && before & 1 == 0);
                    assert!(slot.sequence.load(Relaxed) == before + 1);
                    // Mid-hold a reader must retry rather than accept the payload.
                    assert!(slot.snapshot() == Err(PagerVmaError::Unstable));
                    slot.finish_fork_hold(before);
                    assert!(slot.sequence.load(Relaxed) == before + 2);
                    assert!(slot.sequence.load(Relaxed) & 1 == 0);
                }
                Err(error) => {
                    kani::cover!(start + 2 > MAX_PUBLICATION_SEQUENCE - 2);
                    assert!(error == PagerVmaError::Stale);
                    assert!(slot.sequence.load(Relaxed) == start + 2);
                }
            }
        }
        Err(error) => {
            kani::cover!(start & 1 == 1);
            assert!(error == PagerVmaError::Pressure);
            assert!(start & 1 != 0 || start > MAX_PUBLICATION_SEQUENCE);
            assert!(slot.sequence.load(Relaxed) == start);
        }
    }
}
