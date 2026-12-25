use super::*;
use crate::memory::paging::ProcessAddressSpace;
use crate::user::process_state::UserProcessState;
use kernel_mm::api::address_space::ExecMemoryPolicy;
use rustos_user_abi::pager::{
    apply_region_edit, PagerEndpointCapabilityWire, PagerObjectIdentityWire, PagerRangeEdit,
    PAGER_MAX_REGION_GROWTH_PER_PROTECT, PAGER_MAX_REGION_GROWTH_PER_UNMAP, PAGER_PAGE_BYTES,
    VM_ACCESS_EXECUTE, VM_ACCESS_READ, VM_ACCESS_WRITE, VM_COMMIT_COMMITTED, VM_COMMIT_RESERVED,
    VM_OBJECT_ANONYMOUS, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE, VM_SHARING_PRIVATE,
    VM_SHARING_SHARED,
};
use std::sync::Mutex;

/// The publication table is a process-wide bounded array whose free slots
/// are shared by every test in this module. Two tests publishing at once
/// can land on the same slot and make a healthy reader observe the other
/// writer's odd invalidation as `Unstable`, so the suite serializes here.
static TEST_GUARD: Mutex<()> = Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    let guard = TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Fake handles in this suite name the first process chunk. Standalone
    // witnesses must not depend on another test having grown its side tables.
    assert!(ensure_slot_storage(crate::multitask::slot_dir::SLOT_CHUNK - 1));
    guard
}

fn identity(generation: u32, mm_generation: u32) -> ProcessIdentity {
    ProcessIdentity::from_parts(41, generation, mm_generation)
}

fn template(start: u64) -> PagerVmRegionWire {
    PagerVmRegionWire {
        start,
        end: start + PAGER_PAGE_BYTES * 2,
        object: PagerObjectIdentityWire {
            object_type: VM_OBJECT_ANONYMOUS,
            rights: VM_PROT_READ | VM_PROT_WRITE,
            backing_service: 0,
            slot: 17,
            generation: 19,
            pager_epoch: 23,
            backing_generation: 29,
            ..PagerObjectIdentityWire::default()
        },
        object_offset: 0,
        prot: VM_PROT_READ | VM_PROT_WRITE,
        sharing: VM_SHARING_PRIVATE,
        commit_state: rustos_user_abi::pager::VM_COMMIT_COMMITTED,
        fault_endpoint: PagerEndpointCapabilityWire {
            slot: 31,
            generation: 37,
            rights: 1,
        },
        ..PagerVmRegionWire::default()
    }
}

fn process_state() -> UserProcessState {
    UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        None,
        None,
        None,
        None,
        false,
        "/pager-vma-test.elf",
    )
}

#[test]
fn private_anonymous_rwx_publication_and_rewrite_require_application_policy() {
    let _guard = guard();
    let handle = ProcessHandle::new(29, 151);
    let identity = identity(151, 153);
    let mut request = template(0x80_000);
    let rwx = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
    request.prot = rwx;
    request.object.rights = rwx;
    assert_eq!(publish_for_policy(handle, identity, request, MAX_PAGER_VMAS_PER_PROCESS, ExecMemoryPolicy::StrictWx), Err(PagerVmaError::Denied));
    let shared = PagerVmRegionWire { sharing: VM_SHARING_SHARED, ..request };
    assert_eq!(publish_for_policy(handle, identity, shared, MAX_PAGER_VMAS_PER_PROCESS, ExecMemoryPolicy::AllowRwx), Err(PagerVmaError::Denied));
    let published = publish_for_policy(handle, identity, request, MAX_PAGER_VMAS_PER_PROCESS, ExecMemoryPolicy::AllowRwx).unwrap();
    assert!(lookup(handle, identity, published.start, VM_ACCESS_EXECUTE).is_ok());
    assert!(lookup(handle, identity, published.start, VM_ACCESS_WRITE).is_ok());
    let mut mutated = false;
    assert_eq!(rewrite_range_for_policy(handle, identity, published.start, published.end, Some(rwx), None, MAX_PAGER_VMAS_PER_PROCESS, build_default_vma_chunk, ExecMemoryPolicy::StrictWx, || { mutated = true; Ok(()) }), Err(PagerVmaError::Denied));
    assert!(!mutated);
    assert_eq!(rewrite_range_for_policy(handle, identity, published.start, published.end, Some(VM_PROT_READ), None, MAX_PAGER_VMAS_PER_PROCESS, build_default_vma_chunk, ExecMemoryPolicy::AllowRwx, || Ok(())), Ok(true));
    assert_eq!(rewrite_range_for_policy(handle, identity, published.start, published.end, Some(rwx), None, MAX_PAGER_VMAS_PER_PROCESS, build_default_vma_chunk, ExecMemoryPolicy::AllowRwx, || Ok(())), Ok(true));
    assert_eq!(rewrite_attenuated_range(handle, identity, published.start, published.end, None, || Ok(())), Ok(true));
}

#[test]
fn extent_prefilter_cannot_reject_from_bounds_republished_during_its_read() {
    let _guard = guard();
    let slot = PublishedPagerVma::empty();
    let address = 0x8_000;
    assert!(!slot.may_cover(address));
    assert!(!slot.may_overlap(address, address + PAGER_PAGE_BYTES));
    assert!(!slot.may_overlap_or_touch(address, address + PAGER_PAGE_BYTES));

    // Deterministic interleaving: the reader sampled an empty *even* slot;
    // the writer committed the VMA before the reader checked its sequence.
    // Old one-sided filters concluded the address was absent and returned
    // Stale despite the later full snapshot being able to see this region.
    let before = slot.sequence.load(Ordering::Acquire);
    let old_start = slot.start.load(Ordering::Relaxed);
    let old_end = slot.end.load(Ordering::Relaxed);
    slot.publish(Some(template(address))).unwrap();
    let after = slot.sequence.load(Ordering::Acquire);
    assert_ne!(before, after);
    assert_eq!(
        PublishedPagerVma::stable_extent_from_samples(before, after, old_start, old_end),
        None,
        "stale bounds may not reject a concurrently published VMA"
    );
    assert!(slot.may_cover(address));
    assert!(slot.may_overlap(address, address + PAGER_PAGE_BYTES));
    assert!(slot.may_overlap_or_touch(address, address + PAGER_PAGE_BYTES));
    assert!(!slot.may_cover(address + PAGER_PAGE_BYTES * 2));
}

#[test]
fn actual_range_rewrite_gap_is_retryable_until_commit_or_original_rollback() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 91);
    let identity = identity(91, 97);
    for refuse_mutation in [false, true] {
        let region = publish(
            handle,
            identity,
            template(0x30_000),
            MAX_PAGER_VMAS_PER_PROCESS,
        )
        .unwrap();
        let untouched_page = region.start + PAGER_PAGE_BYTES;
        let mut during = None;
        let result = rewrite_attenuated_range(
            handle,
            identity,
            region.start,
            untouched_page,
            Some(0),
            || {
                // Execute the production lookup at the real withdrawal/PTE
                // callback boundary. This page is OUTSIDE the edited range;
                // its original VMA is temporarily absent, not unmapped.
                during = Some(lookup(handle, identity, untouched_page, VM_ACCESS_WRITE));
                if refuse_mutation {
                    Err(PagerVmaError::Pressure)
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(
            result,
            if refuse_mutation {
                Err(PagerVmaError::Pressure)
            } else {
                Ok(true)
            }
        );
        let retained = lookup(handle, identity, untouched_page, VM_ACCESS_WRITE).unwrap();
        assert_eq!(retained.vma_generation, region.vma_generation);
        assert_eq!(
            lookup(handle, identity, region.start, VM_ACCESS_WRITE).is_ok(),
            refuse_mutation
        );
        for live in snapshot_regions(handle, identity).unwrap() {
            revoke(handle, identity, live.start, live.vma_generation).unwrap();
        }
        assert_eq!(
            during,
            Some(Err(PagerVmaError::Unstable)),
            "a temporary publication hole must not terminate a valid first touch"
        );
        assert_eq!(
            lookup(handle, identity, untouched_page, VM_ACCESS_WRITE),
            Err(PagerVmaError::Stale),
            "a committed real unmap must still fail"
        );
    }
}

#[test]
fn actual_lookup_rechecks_whole_rewrite_epoch_after_the_scan() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 93);
    let identity = identity(93, 99);
    let original = publish(
        handle,
        identity,
        template(0x34_000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    for old_result in [
        Ok(original),
        Err(PagerVmaError::Stale),
        Err(PagerVmaError::Denied),
    ] {
        let observed = read_rewrite_epoch(handle, || {
            // The same production read envelope is used around lookup_slot's
            // entire scan. Complete a real range edit between its two samples.
            assert_eq!(
                rewrite_attenuated_range(
                    handle,
                    identity,
                    original.start,
                    original.end,
                    Some(VM_PROT_READ | VM_PROT_WRITE),
                    || Ok(())
                ),
                Ok(true)
            );
            old_result
        });
        assert_eq!(observed, Err(PagerVmaError::Unstable));
        assert_eq!(
            lookup(handle, identity, original.start, VM_ACCESS_WRITE),
            Ok(original)
        );
    }
    revoke(handle, identity, original.start, original.vma_generation).unwrap();
}

#[test]
fn actual_exhausted_range_rewrite_epoch_refuses_before_withdrawal_or_pte_mutation() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 95);
    let identity = identity(95, 101);
    let original = publish(
        handle,
        identity,
        template(0x38_000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    // Native exhausted-counter input only, not a production reset/reuse path.
    let sequence = &rewrite_epoch::REWRITE_EPOCHS[handle.index()];
    let before = sequence.swap(u64::MAX - 1, Ordering::AcqRel);
    let mut mutated = false;
    let result = rewrite_attenuated_range(
        handle,
        identity,
        original.start,
        original.end,
        Some(0),
        || {
            mutated = true;
            Ok(())
        },
    );
    sequence.store(before, Ordering::Release);
    assert_eq!(result, Err(PagerVmaError::Pressure));
    assert!(!mutated);
    assert_eq!(
        lookup(handle, identity, original.start, VM_ACCESS_WRITE),
        Ok(original)
    );
    revoke(handle, identity, original.start, original.vma_generation).unwrap();
}

#[test]
fn publication_stamps_exact_process_mm_and_nonzero_vma_generation() {
    let _guard = guard();
    let handle = ProcessHandle::new(29, 43);
    let identity = identity(43, 47);
    let published = publish(
        handle,
        identity,
        template(0x4000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    assert_eq!(published.process_handle, 30);
    assert_eq!(published.process_generation, 43);
    assert_eq!(published.mm_generation, 47);
    assert_ne!(published.vma_generation, 0);
    assert_eq!(
        lookup(handle, identity, 0x5000, VM_ACCESS_WRITE),
        Ok(published)
    );
    revoke(handle, identity, published.start, published.vma_generation).unwrap();
}

#[test]
fn overlap_and_permission_escalation_fail_closed() {
    let _guard = guard();
    let handle = ProcessHandle::new(28, 53);
    let identity = identity(53, 59);
    let published = publish(
        handle,
        identity,
        template(0x8000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    assert_eq!(
        publish(
            handle,
            identity,
            template(0x9000),
            MAX_PAGER_VMAS_PER_PROCESS
        ),
        Err(PagerVmaError::Overlap)
    );
    assert_eq!(
        lookup(handle, identity, 0x8000, VM_ACCESS_EXECUTE),
        Err(PagerVmaError::Denied)
    );
    revoke(handle, identity, published.start, published.vma_generation).unwrap();
}

#[test]
fn protection_attenuation_and_unmap_rewrite_before_mutation() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 61);
    let identity = identity(61, 67);
    let published = publish(
        handle,
        identity,
        template(0x20_000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    let mut protection_mutated = false;
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            published.start,
            published.start + PAGER_PAGE_BYTES,
            Some(0),
            || {
                protection_mutated = true;
                Ok(())
            },
        ),
        Ok(true)
    );
    assert!(protection_mutated);
    assert_eq!(
        lookup(handle, identity, published.start, VM_ACCESS_READ),
        Err(PagerVmaError::Denied)
    );
    let right = lookup(
        handle,
        identity,
        published.start + PAGER_PAGE_BYTES,
        VM_ACCESS_WRITE,
    )
    .unwrap();
    assert_eq!(right.vma_generation, published.vma_generation);
    assert_eq!(right.object_offset, PAGER_PAGE_BYTES);
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            right.start,
            right.end,
            Some(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE),
            || Ok(()),
        ),
        Err(PagerVmaError::Denied)
    );

    let mut unmapped = false;
    assert_eq!(
        rewrite_attenuated_range(handle, identity, right.start, right.end, None, || {
            unmapped = true;
            Ok(())
        }),
        Ok(true)
    );
    assert!(unmapped);
    assert_eq!(
        lookup(handle, identity, right.start, VM_ACCESS_READ),
        Err(PagerVmaError::Stale)
    );
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            published.start,
            published.start + PAGER_PAGE_BYTES,
            None,
            || Ok(()),
        ),
        Ok(true)
    );
}

#[test]
fn sparse_unmap_is_idempotent_and_protect_commit_still_require_coverage() {
    let _guard = guard();
    let handle = ProcessHandle::new(25, 201);
    let identity = identity(201, 301);
    let mut region = template(0x40_000);
    region.end = region.start + 3 * PAGER_PAGE_BYTES;
    let region = publish(handle, identity, region, MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    let hole_start = region.start + PAGER_PAGE_BYTES;
    let hole_end = hole_start + PAGER_PAGE_BYTES;
    assert_eq!(
        rewrite_attenuated_range(handle, identity, hole_start, hole_end, None, || Ok(())),
        Ok(true)
    );
    assert_eq!(
        rewrite_attenuated_range(handle, identity, hole_start, hole_end, None, || panic!(
            "touching neighbors do not authorize mutation of the hole"
        )),
        Ok(false)
    );
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            region.start,
            region.end,
            Some(VM_PROT_READ),
            || panic!("protection must reject the gap before mutation")
        ),
        Err(PagerVmaError::Stale)
    );
    assert_eq!(
        rewrite_range(
            handle,
            identity,
            region.start,
            region.end,
            None,
            Some(VM_COMMIT_RESERVED),
            MAX_PAGER_VMAS_PER_PROCESS,
            build_default_vma_chunk,
            || panic!("commit state still requires complete coverage")
        ),
        Err(PagerVmaError::Stale)
    );
    for address in [region.start, hole_end] {
        assert_eq!(
            lookup(handle, identity, address, VM_ACCESS_WRITE)
                .unwrap()
                .prot,
            VM_PROT_READ | VM_PROT_WRITE
        );
    }
    let mut mutations = 0;
    assert_eq!(
        rewrite_attenuated_range(handle, identity, region.start, region.end, None, || {
            mutations += 1;
            Ok(())
        }),
        Ok(true)
    );
    assert_eq!(
        mutations, 1,
        "one whole-range preflight/commit, not partial segment mutations"
    );
    for address in [region.start, hole_start, hole_end] {
        assert_eq!(
            lookup(handle, identity, address, VM_ACCESS_READ),
            Err(PagerVmaError::Stale)
        );
    }
}

#[test]
fn unmap_partially_initialized_range_and_touching_only_preserve_exact_authority() {
    let _guard = guard();
    let handle = ProcessHandle::new(25, 202);
    let identity = identity(202, 302);
    let mut region = template(0x48_000);
    region.end = region.start + PAGER_PAGE_BYTES;
    let region = publish(handle, identity, region, MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            region.end,
            region.end + PAGER_PAGE_BYTES,
            None,
            || panic!("an adjacent range is not an intersection")
        ),
        Ok(false)
    );
    assert_eq!(
        lookup(handle, identity, region.start, VM_ACCESS_WRITE).unwrap(),
        region
    );
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            region.start,
            region.end + 2 * PAGER_PAGE_BYTES,
            None,
            || Ok(())
        ),
        Ok(true)
    );
    assert_eq!(
        lookup(handle, identity, region.start, VM_ACCESS_READ),
        Err(PagerVmaError::Stale)
    );
}

#[test]
fn reservation_commit_state_splits_and_gates_fault_access() {
    let _guard = guard();
    let handle = ProcessHandle::new(28, 62);
    let identity = identity(62, 68);
    let published = publish(
        handle,
        identity,
        template(0x24_000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    let first_end = published.start + PAGER_PAGE_BYTES;

    assert_eq!(
        rewrite_range(
            handle,
            identity,
            published.start,
            first_end,
            None,
            Some(VM_COMMIT_RESERVED),
            MAX_PAGER_VMAS_PER_PROCESS,
            build_default_vma_chunk,
            || Ok(()),
        ),
        Ok(true)
    );
    assert_eq!(
        lookup(handle, identity, published.start, VM_ACCESS_READ),
        Err(PagerVmaError::Denied)
    );
    assert!(lookup(handle, identity, first_end, VM_ACCESS_WRITE).is_ok());

    assert_eq!(
        rewrite_range(
            handle,
            identity,
            published.start,
            first_end,
            None,
            Some(VM_COMMIT_COMMITTED),
            MAX_PAGER_VMAS_PER_PROCESS,
            build_default_vma_chunk,
            || Ok(()),
        ),
        Ok(true)
    );
    assert!(lookup(handle, identity, published.start, VM_ACCESS_READ).is_ok());
    assert_eq!(published_spans(handle, identity).len(), 1);

    for (start, end, _) in published_spans(handle, identity) {
        assert_eq!(
            rewrite_attenuated_range(handle, identity, start, end, None, || Ok(())),
            Ok(true)
        );
    }
}

#[test]
fn prot_none_reserved_and_committed_regions_publish_but_never_admit_access() {
    let _guard = guard();
    let handle = ProcessHandle::new(29, 63);
    let identity = identity(63, 69);
    for (index, commit_state) in [VM_COMMIT_RESERVED, VM_COMMIT_COMMITTED]
        .into_iter()
        .enumerate()
    {
        let mut guard_region = template(0x2a_000 + index as u64 * 0x20_000);
        guard_region.prot = 0;
        guard_region.commit_state = commit_state;
        let published = publish(handle, identity, guard_region, MAX_PAGER_VMAS_PER_PROCESS)
            .expect("PROT_NONE is still an authoritative VMA");
        assert_eq!(
            lookup(handle, identity, published.start, VM_ACCESS_READ),
            Err(PagerVmaError::Denied)
        );
        assert_eq!(
            lookup(handle, identity, published.start, VM_ACCESS_WRITE),
            Err(PagerVmaError::Denied)
        );
        revoke(handle, identity, published.start, published.vma_generation).unwrap();
    }
}

#[test]
fn per_process_vma_bound_admits_product_envelope_and_rejects_the_next_region() {
    let _guard = guard();
    let handle = ProcessHandle::new(26, 71);
    let identity = identity(71, 73);
    let mut published = alloc::vec::Vec::new();
    published
        .try_reserve_exact(MAX_PAGER_VMAS_PER_PROCESS)
        .unwrap();
    for index in 0..MAX_PAGER_VMAS_PER_PROCESS {
        let start = 0x40_000 + (index as u64) * PAGER_PAGE_BYTES * 2;
        published.push(
            publish(
                handle,
                identity,
                template(start),
                MAX_PAGER_VMAS_PER_PROCESS,
            )
            .unwrap(),
        );
    }
    assert_eq!(
        publish(
            handle,
            identity,
            template(0x40_000 + (MAX_PAGER_VMAS_PER_PROCESS as u64) * PAGER_PAGE_BYTES * 2),
            MAX_PAGER_VMAS_PER_PROCESS,
        ),
        Err(PagerVmaError::Pressure)
    );
    for region in published {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
}

#[test]
fn exec_generation_change_and_revoked_region_never_match() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 61);
    let exact_identity = identity(61, 67);
    let published = publish(
        handle,
        exact_identity,
        template(0xc000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    assert_eq!(
        lookup(handle, identity(61, 68), 0xc000, VM_ACCESS_READ),
        Err(PagerVmaError::Stale)
    );
    assert_eq!(
        revoke(
            handle,
            exact_identity,
            published.start,
            published.vma_generation + 1,
        ),
        Err(PagerVmaError::Stale)
    );
    assert_eq!(
        lookup(handle, exact_identity, 0xc000, VM_ACCESS_READ),
        Ok(published)
    );
    revoke(
        handle,
        exact_identity,
        published.start,
        published.vma_generation,
    )
    .unwrap();
    assert_eq!(
        lookup(handle, exact_identity, 0xc000, VM_ACCESS_READ),
        Err(PagerVmaError::Stale)
    );
}

/// Fork inherits the reservation, so it needs every region at once - and
/// must not pick up residue a previous occupant of these slots left, which
/// process-slot reclamation does not purge.
/// The ceiling is ring3 policy that this table only enforces. It may
/// narrow the fixed array, never widen it.
#[test]
fn a_published_ceiling_narrows_the_fixed_table_and_cannot_widen_it() {
    let _guard = guard();
    let handle = ProcessHandle::new(25, 79);
    let identity = identity(79, 83);
    let first = publish(handle, identity, template(0x60_000), 2).unwrap();
    let second = publish(handle, identity, template(0x70_000), 2).unwrap();
    // Third region refused by policy, not by a full array.
    assert_eq!(
        publish(handle, identity, template(0x80_000), 2),
        Err(PagerVmaError::Pressure)
    );
    // A ceiling past the fixed array is clamped, not honoured, so a caller
    // cannot publish into storage that does not exist.
    assert_eq!(
        publish(
            handle,
            identity,
            template(0x80_000),
            MAX_PAGER_VMAS_PER_PROCESS + 4096,
        )
        .map(|region| region.start),
        Ok(0x80_000)
    );
    let third = lookup(handle, identity, 0x80_000, VM_ACCESS_READ).unwrap();
    // A zero ceiling admits nothing.
    assert_eq!(
        publish(handle, identity, template(0x90_000), 0),
        Err(PagerVmaError::Pressure)
    );
    for region in [first, second, third] {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
}

#[test]
fn a_reservation_snapshot_returns_every_live_region_and_no_stale_residue() {
    let _guard = guard();
    let handle = ProcessHandle::new(26, 71);
    let live = identity(71, 73);
    let first = publish(handle, live, template(0x40_000), MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    let second = publish(handle, live, template(0x50_000), MAX_PAGER_VMAS_PER_PROCESS).unwrap();

    let mut regions = snapshot_regions(handle, live).expect("reservation snapshot");
    regions.sort_by_key(|region| region.start);
    assert_eq!(regions, alloc::vec![first, second]);

    // Same slots, moved-on MM generation: nothing is inheritable.
    assert_eq!(snapshot_regions(handle, identity(71, 74)), Ok(Vec::new()));
    // A handle whose generation disagrees with the identity is refused
    // rather than answered from the slot contents.
    assert_eq!(
        snapshot_regions(ProcessHandle::new(26, 72), live),
        Err(PagerVmaError::Stale)
    );

    revoke(handle, live, first.start, first.vma_generation).unwrap();
    assert_eq!(
        snapshot_regions(handle, live).map(|regions| regions.len()),
        Ok(1)
    );
    revoke(handle, live, second.start, second.vma_generation).unwrap();
    assert_eq!(snapshot_regions(handle, live), Ok(Vec::new()));
}

#[test]
fn fork_hold_makes_fault_readers_retry_without_publishing_a_hole() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 81);
    let live = identity(81, 83);
    let region = publish(handle, live, template(0x60_000), MAX_PAGER_VMAS_PER_PROCESS).unwrap();

    let held = with_held_regions(handle, live, None, |regions| {
        assert_eq!(regions, &[region]);
        assert_eq!(
            lookup(handle, live, region.start, VM_ACCESS_READ),
            Err(PagerVmaError::Unstable)
        );
        regions.len()
    });
    assert_eq!(held, Ok(1));
    assert_eq!(
        lookup(handle, live, region.start, VM_ACCESS_READ),
        Ok(region)
    );
    revoke(handle, live, region.start, region.vma_generation).unwrap();
}

#[test]
fn range_hold_blocks_only_faults_in_intersecting_vmas_and_preserves_metadata() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 82);
    let live = identity(82, 84);
    let a = publish(handle, live, template(0x60_000), MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    let b = publish(handle, live, template(0x80_000), MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    let held = with_held_regions(handle, live, Some((a.start, a.start + PAGER_PAGE_BYTES)), |regions| {
        assert_eq!(regions, &[a]);
        assert_eq!(lookup(handle, live, a.start, VM_ACCESS_READ), Err(PagerVmaError::Unstable));
        assert_eq!(lookup(handle, live, b.start, VM_ACCESS_READ), Ok(b));
    });
    assert_eq!(held, Ok(()));
    assert_eq!(snapshot_regions(handle, live), Ok(alloc::vec![a, b]));
    revoke(handle, live, a.start, a.vma_generation).unwrap();
    revoke(handle, live, b.start, b.vma_generation).unwrap();
}

#[test]
fn rejected_installer_after_registration_does_not_pin_vma_slot() {
    let slot = Box::leak(Box::new(PublishedPagerVma::empty()));
    let old = template(0x60_000);
    slot.publish(Some(old)).unwrap();
    assert!(matches!(slot.try_acquire_fault_install_with_recheck(old, || Err(PagerVmaError::Unstable)),
        Err(PagerVmaError::Unstable)));
    slot.publish(None).expect("recheck failure must return the exact installer");
    let new = template(0x62_000);
    slot.publish(Some(new)).unwrap();
    let permit = slot.try_acquire_fault_install(new).unwrap();
    drop(permit);
    assert_eq!(slot.publish(None), Ok(()));
}

#[test]
fn old_image_mapping_plan_cannot_publish_over_replacement_stack_guard() {
    use rustos_user_abi::linux::{LinuxMemoryMapState, LinuxProcessState, LinuxRuntimeProfile};
    let _guard = guard();
    let _isolation = super::super::process_table::tests::isolate_process_table();
    let pid = 4_241;
    let old_guard = rustos_user_abi::syscall::PROC_BROKER_USER_SPACE_END_EXCLUSIVE - (128 << 20);
    let new_guard = old_guard - (128 << 20);
    let state = UserProcessState::new(
        ProcessAddressSpace::empty_for_tests(),
        Some(LinuxProcessState {
            mapping_limit: old_guard,
            ..LinuxProcessState::default()
        }),
        None,
        None,
        None,
        false,
        "/old-image.elf",
    );
    let handle = super::super::process_table::create_process(pid, state).unwrap();
    let retained = super::super::process_table::retain_process(handle).unwrap();
    let plan = template(new_guard);
    // Pause a sibling's service-side request after old-image policy admission.
    assert!(
        retained.with_state_mut(|_, state| state.mapping_below_stack_guard(plan.start, plan.end))
    );
    retained.with_state_mut(|_, state| {
        let replacement = ProcessAddressSpace::empty_for_tests();
        let meter = state.reserve_exec_mapping_kmem(&replacement).unwrap();
        let _retired = state.replace_for_exec(
            replacement,
            LinuxProcessState {
                mapping_limit: new_guard,
                ..LinuxProcessState::default()
            },
            LinuxMemoryMapState::default(),
            LinuxRuntimeProfile::default(),
            "/replacement.elf",
            meter,
        );
    });
    // Resume the old plan against actual VMA admission. It must refuse before
    // even inspecting the replacement page tables, let alone publishing.
    assert_eq!(
        super::super::publish_pager_vma_for_process(pid, None, plan, MAX_PAGER_VMAS_PER_PROCESS),
        Err(PagerVmaError::Denied),
    );
    assert!(
        !retained.with_state_mut(|_, state| state.mapping_below_stack_guard(plan.start, plan.end))
    );
}

#[test]
fn target_process_publication_is_generation_bound_and_revocable() {
    let _guard = guard();
    let _isolation = super::super::process_table::tests::isolate_process_table();
    let handle = super::super::process_table::create_process(4_242, process_state())
        .expect("test process handle");
    let identity =
        super::super::process_table::live_process_identity(handle).expect("test process identity");

    // This unit owns only the lock-free VMA publication protocol.  The
    // normal-time facade prepares real page-table leaves first, while this
    // test deliberately uses an empty host-test address space.
    let published = publish(
        handle,
        identity,
        template(0x1_0000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .expect("target publication");
    assert_eq!(
        published.process_generation,
        u64::from(identity.process_generation())
    );
    assert_eq!(published.mm_generation, u64::from(identity.mm_generation()));
    assert_eq!(
        lookup(handle, identity, 0x1_0000, VM_ACCESS_READ),
        Ok(published)
    );
    assert_eq!(
        super::super::revoke_pager_vma_for_process(
            4_242,
            published.start,
            published.vma_generation,
        ),
        Ok(published)
    );
    assert_eq!(
        lookup(handle, identity, 0x1_0000, VM_ACCESS_READ),
        Err(PagerVmaError::Stale)
    );
}

#[test]
fn publication_reclaims_stale_process_generation_before_slot_reuse() {
    let _guard = guard();
    let _isolation = super::super::process_table::tests::isolate_process_table();
    let stale = super::super::process_table::create_process(5_001, process_state())
        .expect("stale process handle");
    let stale_identity =
        super::super::process_table::live_process_identity(stale).expect("stale process identity");
    publish(
        stale,
        stale_identity,
        template(0x2_0000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .expect("stale generation publication");
    publish(
        stale,
        stale_identity,
        template(0x4_0000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .expect("second stale generation publication");
    super::super::process_table::detach_task(stale).expect("retire stale process");
    assert_eq!(super::super::process_table::reap_exited_processes(), 1);

    let replacement = super::super::process_table::create_process(5_002, process_state())
        .expect("replacement process handle");
    assert_eq!(replacement.index(), stale.index());
    assert_ne!(replacement.generation(), stale.generation());
    let replacement_identity = super::super::process_table::live_process_identity(replacement)
        .expect("replacement process identity");
    let published = publish(
        replacement,
        replacement_identity,
        template(0x2_0000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .expect("replacement must reclaim stale VMA generation");
    let occupied: Vec<_> = process_slots(replacement)
        .expect("replacement publication slots")
        .iter()
        .filter_map(|slot| slot.snapshot().expect("stable publication slot"))
        .collect();
    assert_eq!(
        occupied.len(),
        1,
        "stale generations must not consume capacity"
    );
    assert_eq!(occupied[0], published);
    assert_eq!(
        published.process_generation,
        replacement.generation() as u64
    );
    revoke(
        replacement,
        replacement_identity,
        published.start,
        published.vma_generation,
    )
    .expect("replacement VMA cleanup");
    super::super::process_table::detach_task(replacement).expect("retire replacement process");
    assert_eq!(super::super::process_table::reap_exited_processes(), 1);
}

/// A wide template, so an edit can land strictly inside it and split.
fn wide_template(start: u64, pages: u64) -> PagerVmRegionWire {
    PagerVmRegionWire {
        end: start + PAGER_PAGE_BYTES * pages,
        ..template(start)
    }
}

fn published_spans(
    handle: ProcessHandle,
    identity: ProcessIdentity,
) -> alloc::vec::Vec<(u64, u64, u64)> {
    let mut spans: alloc::vec::Vec<(u64, u64, u64)> = process_slots(handle)
        .unwrap()
        .iter()
        .filter_map(|slot| slot.snapshot().unwrap())
        .filter(|region| {
            region.process_generation == u64::from(identity.process_generation())
                && region.mm_generation == u64::from(identity.mm_generation())
        })
        .map(|region| (region.start, region.end, region.object_offset))
        .collect();
    spans.sort_unstable();
    spans
}

fn rule_spans(region: PagerVmRegionWire, edit: PagerRangeEdit) -> alloc::vec::Vec<(u64, u64, u64)> {
    let (fragments, len) = apply_region_edit(region, edit).fragments();
    let mut spans: alloc::vec::Vec<(u64, u64, u64)> = fragments[..len]
        .iter()
        .map(|fragment| (fragment.start, fragment.end, fragment.object_offset))
        .collect();
    spans.sort_unstable();
    spans
}

/// Ring0's rewrite must equal the shared ABI rule exactly.
///
/// This is one half of the replica binding: pagerd is tested against the
/// same rule, so proving each side equals it proves the two sides agree.
/// They previously derived their own remainders, and an interior `munmap`
/// left ring0 holding two mappings that pagerd had deleted - so the next
/// fault in a surviving remainder passed ring0's VMA check, matched no
/// pagerd region, and killed the thread.
#[test]
fn ring0_rewrite_matches_the_shared_range_edit_rule() {
    let _guard = guard();
    let handle = ProcessHandle::new(25, 79);
    let identity = identity(79, 83);
    let base = 0x8_0000;
    for (edit_start, edit_end) in [
        (base, base + PAGER_PAGE_BYTES), // trim head
        (base + PAGER_PAGE_BYTES * 3, base + PAGER_PAGE_BYTES * 4), // trim tail
        (base + PAGER_PAGE_BYTES, base + PAGER_PAGE_BYTES * 2), // interior split
        (base, base + PAGER_PAGE_BYTES * 4), // full remove
    ] {
        let published = publish(
            handle,
            identity,
            wide_template(base, 4),
            MAX_PAGER_VMAS_PER_PROCESS,
        )
        .unwrap();
        assert_eq!(
            rewrite_attenuated_range(handle, identity, edit_start, edit_end, None, || Ok(())),
            Ok(true)
        );
        assert_eq!(
            published_spans(handle, identity),
            rule_spans(published, PagerRangeEdit::unmap(edit_start, edit_end)),
            "unmap {edit_start:#x}..{edit_end:#x} must equal the shared rule"
        );
        for (start, end, _) in published_spans(handle, identity) {
            assert_eq!(
                rewrite_attenuated_range(handle, identity, start, end, None, || Ok(())),
                Ok(true)
            );
        }
        assert!(published_spans(handle, identity).is_empty());
    }
}

/// An interior unmap costs exactly one extra VMA slot, and no more - the
/// capacity claim `PAGER_MAX_REGION_GROWTH_PER_UNMAP` states and that
/// pagerd's table is sized against.
#[test]
fn an_interior_unmap_costs_exactly_one_extra_vma_slot() {
    let _guard = guard();
    let handle = ProcessHandle::new(24, 89);
    let identity = identity(89, 97);
    let base = 0x9_0000;
    let published = publish(
        handle,
        identity,
        wide_template(base, 4),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    let before = published_spans(handle, identity).len();
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            base + PAGER_PAGE_BYTES,
            base + PAGER_PAGE_BYTES * 2,
            None,
            || Ok(()),
        ),
        Ok(true)
    );
    let after = published_spans(handle, identity).len();
    assert_eq!(after - before, PAGER_MAX_REGION_GROWTH_PER_UNMAP);
    assert!(after - before <= PAGER_MAX_REGION_GROWTH_PER_PROTECT);
    // Every surviving page still faults, and the removed one does not.
    assert!(lookup(handle, identity, base, VM_ACCESS_WRITE).is_ok());
    assert!(
        lookup(
            handle,
            identity,
            base + PAGER_PAGE_BYTES * 2,
            VM_ACCESS_WRITE
        )
        .is_ok()
    );
    assert_eq!(
        lookup(handle, identity, base + PAGER_PAGE_BYTES, VM_ACCESS_WRITE),
        Err(PagerVmaError::Stale)
    );
    let _ = published;
    for (start, end, _) in published_spans(handle, identity) {
        assert_eq!(
            rewrite_attenuated_range(handle, identity, start, end, None, || Ok(())),
            Ok(true)
        );
    }
}

/// A split with no free VMA slot must refuse before it withdraws anything.
/// Withdrawing first and failing to republish would lose a live mapping.
#[test]
fn a_split_with_no_free_vma_slot_refuses_and_keeps_every_region() {
    let _guard = guard();
    let handle = ProcessHandle::new(23, 101);
    let identity = identity(101, 103);
    let base = 0xa_0000;
    let mut published = alloc::vec::Vec::new();
    for index in 0..MAX_PAGER_VMAS_PER_PROCESS as u64 {
        let start = base + index * PAGER_PAGE_BYTES * 4;
        published.push(
            publish(
                handle,
                identity,
                wide_template(start, 3),
                MAX_PAGER_VMAS_PER_PROCESS,
            )
            .unwrap(),
        );
    }
    let before = published_spans(handle, identity);
    assert_eq!(before.len(), MAX_PAGER_VMAS_PER_PROCESS);
    // Every slot is taken, so an interior split has nowhere to put its
    // second fragment. It must refuse with `Pressure` and leave the whole
    // table exactly as it was; the mutation closure must never run.
    let mut mutated = false;
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            base + PAGER_PAGE_BYTES,
            base + PAGER_PAGE_BYTES * 2,
            None,
            || {
                mutated = true;
                Ok(())
            },
        ),
        Err(PagerVmaError::Pressure)
    );
    assert!(!mutated, "no PTE may change before the split is admitted");
    assert_eq!(published_spans(handle, identity), before);
    for region in published {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
}

#[test]
fn rewrite_reclaims_previous_exec_incarnation_instead_of_mutating_its_range() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 101);
    let before_exec = identity(101, 103);
    let after_exec = identity(101, 104);
    let stale = publish(
        handle,
        before_exec,
        template(0x50_000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();

    // The new image maps the same addresses again. The old incarnation's region
    // has no authority over them, so unmapping must neither run the PTE
    // mutation for it nor report the range as a pager-managed edit.
    let mut mutated = false;
    let result = rewrite_attenuated_range(handle, after_exec, stale.start, stale.end, None, || {
        mutated = true;
        Err(PagerVmaError::Stale)
    });
    assert_eq!(result, Ok(false));
    assert!(
        !mutated,
        "a previous incarnation's region must not drive the mutation"
    );

    // The residue was reclaimed, so the new incarnation can publish the range.
    let fresh = publish(
        handle,
        after_exec,
        template(0x50_000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    assert_ne!(fresh.mm_generation, stale.mm_generation);
    revoke(handle, after_exec, fresh.start, fresh.vma_generation).unwrap();
}

#[test]
fn an_expected_incarnation_refuses_every_other_process_or_mm_generation() {
    let live = identity(61, 67);
    assert_eq!(ExpectedMm::check(None, live), Ok(()));
    let exact = ExpectedMm {
        process_generation: 61,
        mm_generation: 67,
    };
    assert_eq!(ExpectedMm::check(Some(exact), live), Ok(()));
    for stale in [
        ExpectedMm {
            mm_generation: 68,
            ..exact
        },
        ExpectedMm {
            process_generation: 62,
            ..exact
        },
    ] {
        assert_eq!(
            ExpectedMm::check(Some(stale), live),
            Err(PagerVmaError::Stale),
            "an exec'd or reused process must not inherit a captured request"
        );
    }
}

#[test]
fn owned_anonymous_jit_may_flip_rw_to_rx_and_back_but_never_to_write_execute() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 71);
    let identity = identity(71, 73);
    let published = publish(
        handle,
        identity,
        template(0x60_000),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    let whole = (published.start, published.end);
    let rx = VM_PROT_READ | VM_PROT_EXECUTE;
    assert_eq!(
        rewrite_attenuated_range(handle, identity, whole.0, whole.1, Some(rx), || Ok(())),
        Ok(true)
    );
    assert!(lookup(handle, identity, whole.0, VM_ACCESS_EXECUTE).is_ok());
    assert_eq!(
        lookup(handle, identity, whole.0, VM_ACCESS_WRITE),
        Err(PagerVmaError::Denied),
        "the code span must not stay writable"
    );
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            whole.0,
            whole.1,
            Some(VM_PROT_WRITE | VM_PROT_EXECUTE),
            || Ok(())
        ),
        Err(PagerVmaError::Denied)
    );
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            whole.0,
            whole.1,
            Some(VM_PROT_READ | VM_PROT_WRITE),
            || Ok(())
        ),
        Ok(true)
    );
    assert!(lookup(handle, identity, whole.0, VM_ACCESS_WRITE).is_ok());
    revoke(handle, identity, whole.0, lookup(handle, identity, whole.0, VM_ACCESS_READ).unwrap().vma_generation).unwrap();
}

#[test]
fn a_delegated_file_object_stays_attenuation_only() {
    let _guard = guard();
    let handle = ProcessHandle::new(27, 75);
    let identity = identity(75, 77);
    let mut file = template(0x70_000);
    file.object.object_type = rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE;
    file.object.backing_service = 2;
    file.object.rights = VM_PROT_READ;
    file.prot = VM_PROT_READ;
    let published = publish(handle, identity, file, MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            published.start,
            published.end,
            Some(VM_PROT_READ | VM_PROT_WRITE),
            || Ok(())
        ),
        Err(PagerVmaError::Denied),
        "delegated source rights must never be widened by the process"
    );
    revoke(handle, identity, published.start, published.vma_generation).unwrap();
}

#[test]
fn relocation_plan_splits_edges_and_translates_clipped_pieces() {
    let page = PAGER_PAGE_BYTES;
    let base = 0x40_0000;
    let handle = ProcessHandle::new(22, 103);
    let region = stamped_region(
        handle,
        identity(103, 107),
        PagerVmRegionWire {
            object_offset: 4 * page,
            ..wide_template(base, 8)
        },
        5,
    )
    .unwrap();
    // Move the middle [2, 5) pages of one region to a lower, disjoint window.
    let (remainders, moved) =
        plan_relocation(&[region], base + 2 * page, base + 5 * page, base - 16 * page).unwrap();
    let mut left_right: alloc::vec::Vec<(u64, u64, u64)> = remainders
        .iter()
        .map(|piece| (piece.start, piece.end, piece.object_offset))
        .collect();
    left_right.sort_unstable();
    assert_eq!(
        left_right,
        [
            (base, base + 2 * page, 4 * page),
            (base + 5 * page, base + 8 * page, 9 * page),
        ],
        "the outside pieces keep their address and object offsets"
    );
    assert_eq!(moved.len(), 1);
    assert_eq!((moved[0].start, moved[0].end), (base - 16 * page, base - 13 * page));
    assert_eq!(moved[0].object_offset, 6 * page, "offset follows the clipped start");
    assert_eq!(
        (moved[0].vma_generation, moved[0].process_handle, moved[0].process_generation),
        (0, 0, 0),
        "a moved piece is an unstamped template; ring0 stamps it"
    );
    // A region wholly inside the range leaves no remainder; one spanning only
    // the tail contributes just the clipped head.
    let (remainders, moved) =
        plan_relocation(&[region], base, base + 8 * page, base + 64 * page).unwrap();
    assert!(remainders.is_empty());
    assert_eq!((moved[0].start, moved[0].end), (base + 64 * page, base + 72 * page));
    // A region that does not intersect the range is a caller bug.
    assert_eq!(
        plan_relocation(&[region], base + 8 * page, base + 9 * page, base + 64 * page),
        Err(PagerVmaError::Stale)
    );
}

#[test]
fn relocation_moves_authority_atomically_and_refuses_an_occupied_destination() {
    let _guard = guard();
    let handle = ProcessHandle::new(21, 97);
    let identity = identity(97, 101);
    let page = PAGER_PAGE_BYTES;
    let source = publish(handle, identity, wide_template(0x80_0000, 4), MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    let blocker = publish(handle, identity, wide_template(0xc0_0000, 2), MAX_PAGER_VMAS_PER_PROCESS).unwrap();

    // Destination overlaps another VMA: nothing changes and `mutate` never runs.
    let mut ran = false;
    assert_eq!(
        relocate_range(handle, identity, source.start, source.end, 0xc0_0000 - page, || {
            ran = true;
            Ok(())
        }),
        Err(PagerVmaError::Overlap)
    );
    assert!(!ran);
    assert_eq!(lookup(handle, identity, source.start, VM_ACCESS_READ).unwrap().vma_generation, source.vma_generation);

    // A refused `mutate` restores the very publication it withdrew.
    assert_eq!(
        relocate_range(handle, identity, source.start, source.end, 0x100_0000, || Err(PagerVmaError::Denied)),
        Err(PagerVmaError::Denied)
    );
    assert_eq!(lookup(handle, identity, source.start, VM_ACCESS_READ), Ok(source));

    // A successful move: the old window faults as unmapped, the new one maps the
    // same object bytes at the translated address under a fresh generation, and
    // `mutate` observed the old region already withdrawn.
    let mut withdrawn_during_mutate = false;
    assert_eq!(
        relocate_range(handle, identity, source.start, source.end, 0x100_0000, || {
            withdrawn_during_mutate = lookup(handle, identity, source.start, VM_ACCESS_READ).is_err();
            Ok(())
        }),
        Ok(1)
    );
    assert!(withdrawn_during_mutate);
    assert_eq!(lookup(handle, identity, source.start, VM_ACCESS_READ), Err(PagerVmaError::Stale));
    let moved = lookup(handle, identity, 0x100_0000 + 3 * page, VM_ACCESS_WRITE).unwrap();
    assert_eq!((moved.start, moved.end, moved.object_offset), (0x100_0000, 0x100_0000 + 4 * page, 0));
    assert_eq!(moved.object, source.object);
    assert_eq!(moved.prot, source.prot);
    assert_ne!(moved.process_generation, 0);
    assert_eq!(lookup(handle, identity, blocker.start, VM_ACCESS_READ), Ok(blocker));

    // A partial move leaves both remainders published and costs exactly one
    // extra slot; an interior page moves under the shared edit rule.
    assert_eq!(
        relocate_range(handle, identity, 0x100_0000 + page, 0x100_0000 + 2 * page, 0x200_0000, || Ok(())),
        Ok(1)
    );
    let spans = published_spans(handle, identity);
    for expected in [
        (0x100_0000, 0x100_0000 + page, 0),
        (0x100_0000 + 2 * page, 0x100_0000 + 4 * page, 2 * page),
        (0x200_0000, 0x200_0000 + page, page),
    ] {
        assert!(spans.contains(&expected), "{expected:x?} missing from {spans:x?}");
    }
    // Moving a hole publishes nothing but still runs the leaf mutation.
    let mut hole_ran = false;
    assert_eq!(
        relocate_range(handle, identity, 0x300_0000, 0x300_0000 + page, 0x400_0000, || {
            hole_ran = true;
            Ok(())
        }),
        Ok(0)
    );
    assert!(hole_ran);
    // Overlapping source/destination and a stale identity refuse up front.
    assert_eq!(
        relocate_range(handle, identity, 0x100_0000, 0x100_0000 + 2 * page, 0x100_0000 + page, || Ok(())),
        Err(PagerVmaError::Overlap)
    );
    assert_eq!(
        relocate_range(handle, ProcessIdentity::from_parts(41, 96, 101), 0x100_0000, 0x100_0000 + page, 0x500_0000, || Ok(())),
        Err(PagerVmaError::Stale)
    );
}

#[test]
fn vma_slots_grow_lazily_in_chunks_and_reuse_freed_slots() {
    let _guard = guard();
    let handle = ProcessHandle::new(30, 111);
    let identity = identity(111, 113);
    let slots = process_slots(handle).unwrap();
    assert_eq!(slots.capacity(), 0, "new process must not preallocate VMA chunks");
    assert_eq!(lookup(handle, identity, 0x40_000, VM_ACCESS_READ), Err(PagerVmaError::Stale));

    let mut published = alloc::vec::Vec::new();
    for index in 0..VMA_SLOT_CHUNK as u64 {
        let start = 0x100_000 + index * PAGER_PAGE_BYTES * 2;
        published.push(publish(handle, identity, template(start), MAX_PAGER_VMAS_PER_PROCESS).unwrap());
    }
    assert_eq!(slots.capacity(), VMA_SLOT_CHUNK);

    // Revoke one slot and confirm a new publish reuses it without growing.
    let reused_old = published.pop().unwrap();
    revoke(handle, identity, reused_old.start, reused_old.vma_generation).unwrap();
    let reused_new = publish(
        handle,
        identity,
        template(0x100_000 + (VMA_SLOT_CHUNK as u64) * PAGER_PAGE_BYTES * 2),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    assert_eq!(slots.capacity(), VMA_SLOT_CHUNK);
    published.push(reused_new);

    // Next publish spills into chunk 2.
    let spilled = publish(
        handle,
        identity,
        template(0x100_000 + ((VMA_SLOT_CHUNK + 1) as u64) * PAGER_PAGE_BYTES * 2),
        MAX_PAGER_VMAS_PER_PROCESS,
    )
    .unwrap();
    assert_eq!(slots.capacity(), VMA_SLOT_CHUNK * 2);
    published.push(spilled);

    for region in published {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
}

#[test]
fn policy_ceiling_and_oom_fail_without_touching_existing_mappings() {
    let _guard = guard();
    let handle = ProcessHandle::new(31, 127);
    let identity = identity(127, 131);
    let slots = process_slots(handle).unwrap();
    assert_eq!(slots.capacity(), 0);
    let page = PAGER_PAGE_BYTES;

    // Fill exactly one chunk (32 slots), each 3 pages wide so an interior split is valid.
    let mut published = alloc::vec::Vec::new();
    for index in 0..VMA_SLOT_CHUNK as u64 {
        let start = 0x400_000 + index * page * 4;
        published.push(
            publish(handle, identity, wide_template(start, 3), VMA_SLOT_CHUNK).unwrap(),
        );
    }
    assert_eq!(slots.capacity(), VMA_SLOT_CHUNK);
    let before = published_spans(handle, identity);

    // 1) Policy ceiling refuses both publish and interior split without growing or mutating.
    let fail_build: fn() -> Option<VmaChunkBox> = || None;
    assert_eq!(
        publish(handle, identity, template(0x800_000), VMA_SLOT_CHUNK),
        Err(PagerVmaError::Pressure)
    );
    let mut mutated = false;
    assert_eq!(
        rewrite_range(
            handle,
            identity,
            published[0].start + page,
            published[0].start + page * 2,
            Some(VM_PROT_READ),
            None,
            VMA_SLOT_CHUNK,
            build_default_vma_chunk,
            || {
                mutated = true;
                Ok(())
            },
        ),
        Err(PagerVmaError::Pressure)
    );
    assert!(!mutated);
    assert_eq!(slots.capacity(), VMA_SLOT_CHUNK);
    assert_eq!(published_spans(handle, identity), before);

    // 2) Simulated OOM with a higher policy ceiling also refuses publish, split,
    // and move growth without touching existing mappings or calling `mutate`.
    assert_eq!(
        publish_with_builder(
            handle,
            identity,
            template(0x800_000),
            MAX_PAGER_VMAS_PER_PROCESS,
            fail_build,
        ),
        Err(PagerVmaError::Pressure)
    );
    assert_eq!(
        rewrite_range(
            handle,
            identity,
            published[0].start + page,
            published[0].start + page * 2,
            Some(VM_PROT_READ),
            None,
            MAX_PAGER_VMAS_PER_PROCESS,
            fail_build,
            || {
                mutated = true;
                Ok(())
            },
        ),
        Err(PagerVmaError::Pressure)
    );
    assert_eq!(
        relocate_range_with(
            handle,
            identity,
            published[0].start + page,
            published[0].start + page * 2,
            0x900_000,
            MAX_PAGER_VMAS_PER_PROCESS,
            fail_build,
            || {
                mutated = true;
                Ok(())
            },
        ),
        Err(PagerVmaError::Pressure)
    );
    assert!(!mutated);
    assert_eq!(slots.capacity(), VMA_SLOT_CHUNK);
    assert_eq!(published_spans(handle, identity), before);
    for region in published {
        assert_eq!(lookup(handle, identity, region.start, VM_ACCESS_READ), Ok(region));
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
}

#[test]
fn btree_stress_matches_reference_map_and_preserves_invariants() {
    use alloc::collections::BTreeMap;

    let _guard = guard();
    let handle = ProcessHandle::new(20, 149);
    let identity = identity(149, 151);
    let page = PAGER_PAGE_BYTES;
    let slots = process_slots(handle).unwrap();
    let mut reference: BTreeMap<u64, PagerVmRegionWire> = BTreeMap::new();

    // Publish 2048 4-page VMAs in pseudo-random non-monotonic order to exercise
    // B-tree node splits across multiple levels.
    let total = 2048_u64;
    for step in 0..total {
        // Bijection mod 2048 (step * 733 + 17) & 2047 visits every slot once.
        let slot_id = (step.wrapping_mul(733).wrapping_add(17)) & (total - 1);
        let start = 0x100_0000 + slot_id * page * 8;
        let published = publish(
            handle,
            identity,
            wide_template(start, 4),
            MAX_PAGER_VMAS_PER_PROCESS,
        )
        .unwrap();
        reference.insert(published.start, published);
    }

    let (count, height) = slots.index().unwrap().verify_invariants();
    assert_eq!(count, total as usize);
    assert!(height <= 4, "2048 VMAs must fit in height <= 4, got {height}");

    // Verify O(log N) lookups match every region and holes between them.
    for (&start, &expected) in &reference {
        assert_eq!(lookup(handle, identity, start, VM_ACCESS_READ), Ok(expected));
        assert_eq!(
            lookup(handle, identity, start + 3 * page, VM_ACCESS_WRITE),
            Ok(expected)
        );
        assert_eq!(
            lookup(handle, identity, start + 4 * page, VM_ACCESS_READ),
            Err(PagerVmaError::Stale)
        );
    }

    // Exercise interior mprotect splits (+2 each), partial unmap trims, and
    // full removals across the B-tree, checking structural invariants throughout.
    let keys: Vec<u64> = reference.keys().copied().collect();
    for (i, &start) in keys.iter().enumerate() {
        match i % 4 {
            0 => {
                // Interior protect split: 1 region -> 3 regions.
                assert_eq!(
                    rewrite_attenuated_range(
                        handle,
                        identity,
                        start + page,
                        start + 2 * page,
                        Some(VM_PROT_READ),
                        || Ok(()),
                    ),
                    Ok(true)
                );
                assert_eq!(
                    lookup(handle, identity, start + page, VM_ACCESS_WRITE),
                    Err(PagerVmaError::Denied)
                );
                assert!(lookup(handle, identity, start + page, VM_ACCESS_READ).is_ok());
                // Re-protect back to RW -> merges back to 1 region!
                assert_eq!(
                    rewrite_attenuated_range(
                        handle,
                        identity,
                        start + page,
                        start + 2 * page,
                        Some(VM_PROT_READ | VM_PROT_WRITE),
                        || Ok(()),
                    ),
                    Ok(true)
                );
                let merged = lookup(handle, identity, start, VM_ACCESS_WRITE).unwrap();
                assert_eq!((merged.start, merged.end), (start, start + 4 * page));
            }
            1 => {
                // Interior unmap split: 1 region -> 2 regions.
                assert_eq!(
                    rewrite_attenuated_range(
                        handle,
                        identity,
                        start + page,
                        start + 2 * page,
                        None,
                        || Ok(()),
                    ),
                    Ok(true)
                );
                assert_eq!(
                    lookup(handle, identity, start + page, VM_ACCESS_READ),
                    Err(PagerVmaError::Stale)
                );
                assert!(lookup(handle, identity, start + 2 * page, VM_ACCESS_WRITE).is_ok());
            }
            2 => {
                // Relocate to high disjoint address.
                let dest = 0x8000_0000 + (i as u64) * page * 8;
                assert_eq!(
                    relocate_range(handle, identity, start, start + 4 * page, dest, || Ok(())),
                    Ok(1)
                );
                assert_eq!(
                    lookup(handle, identity, start, VM_ACCESS_READ),
                    Err(PagerVmaError::Stale)
                );
                assert!(lookup(handle, identity, dest + 2 * page, VM_ACCESS_WRITE).is_ok());
            }
            _ => {
                // Direct exact revoke.
                let region = reference[&start];
                revoke(handle, identity, region.start, region.vma_generation).unwrap();
                assert_eq!(
                    lookup(handle, identity, start, VM_ACCESS_READ),
                    Err(PagerVmaError::Stale)
                );
            }
        }
    }

    let (mid_count, mid_height) = slots.index().unwrap().verify_invariants();
    assert_eq!(mid_count, snapshot_regions(handle, identity).unwrap().len());
    assert!(mid_height <= 4);

    // Clean up every surviving region and verify empty root & zero live count.
    for region in snapshot_regions(handle, identity).unwrap() {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
    let (final_count, final_height) = slots.index().unwrap().verify_invariants();
    assert_eq!((final_count, final_height), (0, 0));
}

#[test]
fn scale_65536_vmas_descending_insert_lookup_split_and_revoke() {
    let _guard = guard();
    assert_eq!(MAX_PAGER_VMAS_PER_PROCESS, 65_536);
    let handle = ProcessHandle::new(19, 157);
    let identity = identity(157, 163);
    let page = PAGER_PAGE_BYTES;
    let slots = process_slots(handle).unwrap();

    // Insert all 65,536 VMAs in DESCENDING address order (worst case for flat arrays).
    let mut published = Vec::new();
    published
        .try_reserve_exact(MAX_PAGER_VMAS_PER_PROCESS)
        .unwrap();
    for index in (0..MAX_PAGER_VMAS_PER_PROCESS as u64).rev() {
        let start = 0x100_0000 + index * page * 4;
        published.push(
            publish(
                handle,
                identity,
                wide_template(start, 3),
                MAX_PAGER_VMAS_PER_PROCESS,
            )
            .unwrap(),
        );
    }

    // 65,537th must be refused with Pressure.
    assert_eq!(
        publish(
            handle,
            identity,
            template(0x100_0000 + (MAX_PAGER_VMAS_PER_PROCESS as u64) * page * 4),
            MAX_PAGER_VMAS_PER_PROCESS,
        ),
        Err(PagerVmaError::Pressure)
    );

    let (tree_count, tree_height) = slots.index().unwrap().verify_invariants();
    assert_eq!(tree_count, 65_536);
    assert!(
        tree_height <= 5,
        "65,536 VMAs in degree-16 B-tree must have height <= 5, got {tree_height}"
    );

    // O(log N) lookup verification across all 65,536 VMAs + adjacent holes.
    for region in &published {
        assert_eq!(
            lookup(handle, identity, region.start + page, VM_ACCESS_WRITE),
            Ok(*region)
        );
        assert_eq!(
            lookup(handle, identity, region.end, VM_ACCESS_READ),
            Err(PagerVmaError::Stale)
        );
    }

    // Free 2 slots, then perform an interior mprotect split (+2 fragments) to
    // return to exactly 65,536 live VMAs.
    let freed_a = published.pop().unwrap();
    let freed_b = published.pop().unwrap();
    revoke(handle, identity, freed_a.start, freed_a.vma_generation).unwrap();
    revoke(handle, identity, freed_b.start, freed_b.vma_generation).unwrap();

    let target = published[published.len() / 2];
    assert_eq!(
        rewrite_attenuated_range(
            handle,
            identity,
            target.start + page,
            target.start + 2 * page,
            Some(VM_PROT_READ),
            || Ok(()),
        ),
        Ok(true)
    );
    let (after_split_count, _) = slots.index().unwrap().verify_invariants();
    assert_eq!(after_split_count, 65_536);
    assert_eq!(
        lookup(handle, identity, target.start + page, VM_ACCESS_WRITE),
        Err(PagerVmaError::Denied)
    );
    assert!(lookup(handle, identity, target.start + page, VM_ACCESS_READ).is_ok());
    assert!(lookup(handle, identity, target.start + 2 * page, VM_ACCESS_WRITE).is_ok());

    // Revoke every live VMA in B-tree order and confirm clean reclamation.
    for region in snapshot_regions(handle, identity).unwrap() {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
    let (final_count, final_height) = slots.index().unwrap().verify_invariants();
    assert_eq!((final_count, final_height), (0, 0));
}

#[test]
fn concurrent_fault_lookups_during_vma_mutations_never_observe_torn_authority() {
    use core::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let _guard = guard();
    let handle = ProcessHandle::new(18, 167);
    let identity = identity(167, 173);
    let page = PAGER_PAGE_BYTES;

    // Seed 256 persistent regions that remain valid throughout, plus a churn
    // window where the writer continuously publishes, splits, and revokes.
    let mut persistent = Vec::new();
    for i in 0..256_u64 {
        let start = 0x200_0000 + i * page * 4;
        persistent.push(
            publish(handle, identity, wide_template(start, 2), MAX_PAGER_VMAS_PER_PROCESS).unwrap(),
        );
    }

    let done = Arc::new(AtomicBool::new(false));
    let mut readers = Vec::new();
    for reader_id in 0..2_u64 {
        let done = Arc::clone(&done);
        readers.push(std::thread::spawn(move || {
            let mut iter = 0_u64;
            while !done.load(Ordering::Acquire) {
                // Probe a persistent VMA: must be Ok(exact) or Err(Unstable), NEVER Stale/Denied!
                let p_idx = ((iter + reader_id * 17) % 256) as usize;
                let p_start = 0x200_0000 + (p_idx as u64) * page * 4;
                match lookup(handle, identity, p_start + page, VM_ACCESS_WRITE) {
                    Ok(region) => {
                        assert_eq!(region.start, p_start);
                        assert_eq!(region.end, p_start + 2 * page);
                        assert_eq!(region.prot, VM_PROT_READ | VM_PROT_WRITE);
                    }
                    Err(PagerVmaError::Unstable) => {}
                    Err(other) => panic!("persistent VMA lookup returned unexpected {other:?}"),
                }
                // Probe the churn window: any Ok region must be canonical and contain the address.
                let c_idx = (iter.wrapping_mul(13) + reader_id) % 128;
                let c_addr = 0x400_0000 + c_idx * page * 4 + page;
                match lookup(handle, identity, c_addr, VM_ACCESS_READ) {
                    Ok(region) => {
                        assert!(region.is_canonical());
                        assert!(region.contains(c_addr));
                        assert!(region.prot & VM_PROT_READ != 0);
                    }
                    Err(PagerVmaError::Stale | PagerVmaError::Unstable | PagerVmaError::Denied) => {}
                    Err(other) => panic!("churn VMA lookup returned unexpected {other:?}"),
                }
                iter += 1;
            }
        }));
    }

    for round in 0..16_u64 {
        let mut batch = Vec::new();
        for i in 0..128_u64 {
            let idx = if round & 1 == 0 { i } else { 127 - i };
            let start = 0x400_0000 + idx * page * 4;
            batch.push(
                publish(handle, identity, wide_template(start, 3), MAX_PAGER_VMAS_PER_PROCESS)
                    .unwrap(),
            );
        }
        for region in batch.iter().step_by(4) {
            assert_eq!(
                rewrite_attenuated_range(
                    handle,
                    identity,
                    region.start + page,
                    region.start + 2 * page,
                    Some(VM_PROT_READ),
                    || Ok(()),
                ),
                Ok(true)
            );
        }
        for i in 0..128_u64 {
            let start = 0x400_0000 + i * page * 4;
            let _ = rewrite_attenuated_range(handle, identity, start, start + 3 * page, None, || {
                Ok(())
            })
            .unwrap();
        }
    }

    done.store(true, Ordering::Release);
    for reader in readers {
        reader.join().unwrap();
    }
    for region in persistent {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
    let (final_count, final_height) = process_slots(handle)
        .unwrap()
        .index()
        .unwrap()
        .verify_invariants();
    assert_eq!((final_count, final_height), (0, 0));
}

#[test]
fn an_inherited_batch_publishes_every_region_or_none_of_them() {
    let _guard = guard();
    let handle = ProcessHandle::new(26, 67);
    let identity = identity(67, 71);
    let strict = ExecMemoryPolicy::StrictWx;
    let existing = publish(handle, identity, template(0x40000), MAX_PAGER_VMAS_PER_PROCESS).unwrap();
    let before = published_spans(handle, identity);

    // A region overlapping a live one refuses the whole batch.
    assert_eq!(
        publish_batch_for_policy(
            handle, identity, &[template(0x10000), template(0x40000)], MAX_PAGER_VMAS_PER_PROCESS, strict,
        ),
        Err(PagerVmaError::Overlap)
    );
    // So does an overlap inside the batch.
    assert_eq!(
        publish_batch_for_policy(
            handle, identity, &[template(0x10000), template(0x11000)], MAX_PAGER_VMAS_PER_PROCESS, strict,
        ),
        Err(PagerVmaError::Overlap)
    );
    // And a batch that would cross the ceiling.
    assert_eq!(
        publish_batch_for_policy(handle, identity, &[template(0x10000), template(0x20000)], 2, strict),
        Err(PagerVmaError::Pressure)
    );
    assert_eq!(published_spans(handle, identity), before, "a refused batch leaves no region behind");

    publish_batch_for_policy(
        handle, identity, &[template(0x20000), template(0x10000)], MAX_PAGER_VMAS_PER_PROCESS, strict,
    )
    .unwrap();
    let first = lookup(handle, identity, 0x10000, VM_ACCESS_WRITE).unwrap();
    let second = lookup(handle, identity, 0x20000, VM_ACCESS_WRITE).unwrap();
    assert_eq!((first.start, second.start), (0x10000, 0x20000));
    assert_eq!(published_spans(handle, identity).len(), before.len() + 2);

    for region in [first, second, existing] {
        revoke(handle, identity, region.start, region.vma_generation).unwrap();
    }
}
