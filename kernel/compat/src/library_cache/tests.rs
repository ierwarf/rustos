//! Unit tests for `library_cache`.
//!
//! - **Owner:** `kernel-compat::library_cache`.
//! - **Boundary:** Substitutes an in-memory `Model` for `kernel_mm::api::frame_source`.
//! - **Lifecycle:** Exercises warm (create/supply/seal/retire) and demand (claim/supply/evict) objects.
//! - **Concurrency:** Models concurrent gap claims and race-free sparse chunk budgeting.
//! - **Failure:** Verifies quota refusal, lease turnover, generation mismatch, and EOF validation.
//! - **Forbidden:** Depending on real physical frames or renaming `formal/`-referenced tests.
//! - **Evidence:** `formal/run-source-conformance.sh` and `library_cache::tests::*`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use kernel_mm::api::kmem_charge::Class;
use rustos_user_abi::syscall::{
    LIBRARY_DEMAND_MAX_OBJECT_PAGES, LIBRARY_OBJECT_MAX_OBJECTS, LIBRARY_OBJECT_MAX_PAGES,
    LibraryIdentityWire,
};

extern crate std;
use super::*;
use rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME;
use std::cell::RefCell;
use std::collections::BTreeMap;

/// Model of the frame-source table: live tokens keyed by value.
#[derive(Default)]
struct Model {
    live: RefCell<BTreeMap<u64, (FrameSourceOwner, FrameSourceKey, Vec<u8>)>>,
    next: RefCell<u64>,
    fail_supply_after: RefCell<Option<u64>>,
}
struct ModelPin;
impl PageSources for Model {
    type Pin = ModelPin;
    fn supply(
        &self,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        _group: usize,
        bytes: &[u8],
    ) -> Result<u64, FrameSourceError> {
        if let Some(limit) = *self.fail_supply_after.borrow() {
            if self.live.borrow().len() as u64 >= limit {
                return Err(FrameSourceError::Quota);
            }
        }
        let mut page = bytes.to_vec();
        page.resize(4096, 0);
        *self.next.borrow_mut() += 1;
        let token = *self.next.borrow();
        self.live.borrow_mut().insert(token, (owner, key, page));
        Ok(token)
    }
    fn supply_owned(
        &self,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        _group: usize,
        frame_phys: u64,
    ) -> Result<u64, FrameSourceError> {
        if frame_phys == 0 || !frame_phys.is_multiple_of(4096) {
            return Err(FrameSourceError::Invalid);
        }
        if let Some(limit) = *self.fail_supply_after.borrow() {
            if self.live.borrow().len() as u64 >= limit {
                return Err(FrameSourceError::Quota);
            }
        }
        *self.next.borrow_mut() += 1;
        let token = *self.next.borrow();
        let marker = frame_phys.to_le_bytes();
        let mut page = std::vec![0_u8; 4096];
        page[..8].copy_from_slice(&marker);
        self.live.borrow_mut().insert(token, (owner, key, page));
        Ok(token)
    }
    fn pin(
        &self,
        token: u64,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
    ) -> Result<ModelPin, FrameSourceError> {
        match self.live.borrow().get(&token) {
            None => Err(FrameSourceError::Stale),
            Some((o, _, _)) if *o != owner => Err(FrameSourceError::Authority),
            Some((_, k, _)) if *k != key => Err(FrameSourceError::Mismatch),
            Some(_) => Ok(ModelPin),
        }
    }
    fn retire(&self, token: u64, owner: FrameSourceOwner) {
        let mut live = self.live.borrow_mut();
        if live.get(&token).is_some_and(|(o, _, _)| *o == owner) {
            live.remove(&token);
        }
    }
}

fn owner(generation: u64) -> FrameSourceOwner {
    FrameSourceOwner { service_slot: 3, service_generation: generation }
}
fn file(object: u64, len: u64) -> VfsFileIdentityWire {
    VfsFileIdentityWire {
        volume: 1,
        object,
        generation: 4,
        storage_epoch: 6,
        mount_generation: 2,
        len,
        flags: VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
    }
}
fn identity(object: u64, len: u64) -> LibraryIdentityWire {
    LibraryIdentityWire { file: file(object, len), content_hash: [9; 32] }
}
fn fill(registry: &mut Registry, model: &Model, handle: u64, o: FrameSourceOwner, len: u64) {
    let pages = len.div_ceil(4096);
    for page in 0..pages {
        let bytes = std::vec![page as u8 + 1; ((len - page * 4096).min(4096)) as usize];
        registry.supply_page(model, handle, o, page, 0, &bytes).unwrap();
    }
}

#[test]
fn an_object_serves_only_after_every_page_is_supplied_and_sealed() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, 0, identity(7, 5000)).unwrap();
    assert!(registry.find(&file(7, 5000)).is_none(), "building objects are invisible");
    assert!(!registry.has_sealed_objects());
    registry.supply_page(&model, handle, o, 0, 0, &[1; 4096]).unwrap();
    assert_eq!(registry.seal(handle, o), Err(LibraryError::Incomplete));
    registry.supply_page(&model, handle, o, 1, 0, &[2; 904]).unwrap();
    registry.seal(handle, o).unwrap();
    let found = registry.find(&file(7, 5000)).unwrap();
    assert_eq!(found.handle, handle);
    assert_eq!(found.len, 5000);
    assert!(registry.has_sealed_objects());
    assert_eq!(registry.seal(handle, o), Err(LibraryError::Sealed));
    assert_eq!(
        registry.supply_page(&model, handle, o, 0, 0, &[1; 4096]),
        Err(LibraryError::Sealed)
    );
}

#[test]
fn eof_page_must_carry_exactly_the_bytes_that_exist_and_is_zero_filled() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, 0, identity(7, 4096 + 10)).unwrap();
    registry.supply_page(&model, handle, o, 0, 0, &[1; 4096]).unwrap();
    // Short, long and empty tails are all refused; a pager cannot smuggle
    // bytes past EOF nor leave the page's valid bytes unwritten.
    for wrong in [9_usize, 11, 4096, 0] {
        assert_eq!(
            registry.supply_page(&model, handle, o, 1, 0, &std::vec![5; wrong]),
            Err(LibraryError::Invalid)
        );
    }
    let token = registry.supply_page(&model, handle, o, 1, 0, &[5; 10]).unwrap();
    let live = model.live.borrow();
    let page = &live[&token].2;
    assert_eq!(&page[..10], &[5; 10]);
    assert!(page[10..].iter().all(|byte| *byte == 0));
    assert_eq!(live[&token].1.page_offset, 4096);
}

#[test]
fn page_supply_is_once_only_in_range_and_owner_bound() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, 0, identity(7, 8192)).unwrap();
    registry.supply_page(&model, handle, o, 0, 0, &[1; 4096]).unwrap();
    assert_eq!(registry.supply_page(&model, handle, o, 0, 0, &[1; 4096]), Err(LibraryError::Invalid));
    assert_eq!(registry.supply_page(&model, handle, o, 2, 0, &[1; 4096]), Err(LibraryError::Invalid));
    assert_eq!(
        registry.supply_page(&model, handle, owner(2), 1, 0, &[1; 4096]),
        Err(LibraryError::Authority)
    );
    assert_eq!(registry.seal(handle, owner(2)), Err(LibraryError::Authority));
    assert_eq!(registry.retire(&model, handle, owner(2)), Err(LibraryError::Authority));
}

#[test]
fn identity_is_exact_in_every_field_and_duplicates_are_refused() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, 0, identity(7, 4096)).unwrap();
    assert_eq!(registry.create(o, 0, identity(7, 4096)), Err(LibraryError::Exists));
    fill(&mut registry, &model, handle, o, 4096);
    registry.seal(handle, o).unwrap();
    let exact = file(7, 4096);
    assert!(registry.find(&exact).is_some());
    let variants = [
        VfsFileIdentityWire { volume: 2, ..exact },
        VfsFileIdentityWire { object: 8, ..exact },
        VfsFileIdentityWire { generation: 5, ..exact },
        VfsFileIdentityWire { storage_epoch: 7, ..exact },
        VfsFileIdentityWire { mount_generation: 3, ..exact },
        VfsFileIdentityWire { len: 4095, ..exact },
    ];
    for variant in variants {
        assert!(registry.find(&variant).is_none(), "{variant:?} must not match");
    }
    // A mutable-mount report can never be constructed into an object.
    let mutable = LibraryIdentityWire { file: VfsFileIdentityWire { flags: 0, ..exact }, ..identity(9, 4096) };
    assert_eq!(registry.create(o, 0, mutable), Err(LibraryError::Invalid));
}

#[test]
fn handles_are_generation_exact_and_slots_never_reuse_a_generation() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let first = registry.create(o, 0, identity(7, 4096)).unwrap();
    fill(&mut registry, &model, first, o, 4096);
    registry.seal(first, o).unwrap();
    assert!(registry.view(first).is_ok());
    registry.retire(&model, first, o).unwrap();
    assert_eq!(registry.view(first), Err(LibraryError::Stale));
    let second = registry.create(o, 0, identity(7, 4096)).unwrap();
    assert_ne!(first, second, "the same slot carries a new generation");
    assert_eq!(registry.view(first), Err(LibraryError::Stale));
    assert_eq!(registry.view(second), Err(LibraryError::Stale), "unsealed");
    assert_eq!(registry.view(0), Err(LibraryError::Invalid));
    assert_eq!(registry.view(u64::MAX), Err(LibraryError::Invalid));
}

#[test]
fn pinning_a_range_is_all_or_nothing_and_respects_withdrawal() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, 0, identity(7, 3 * 4096)).unwrap();
    fill(&mut registry, &model, handle, o, 3 * 4096);
    assert_eq!(registry.pin_range(&model, handle, 0, 3).err(), Some(LibraryError::Stale));
    registry.seal(handle, o).unwrap();
    assert_eq!(registry.pin_range(&model, handle, 1, 2).unwrap().len(), 2);
    for (first, count) in [(0, 0), (2, 2), (3, 1), (u64::MAX, 2)] {
        assert_eq!(registry.pin_range(&model, handle, first, count).err(), Some(LibraryError::Invalid));
    }
    // Withdraw one page's source (the pager lease ended mid-life): the
    // range fails as a whole instead of mapping a prefix.
    let token = *model.live.borrow().keys().nth(1).unwrap();
    model.live.borrow_mut().remove(&token);
    assert_eq!(
        registry.pin_range(&model, handle, 0, 3).err(),
        Some(LibraryError::Source(FrameSourceError::Stale))
    );
    assert!(registry.pin_range(&model, handle, 2, 1).is_ok());
}

#[test]
fn retiring_withdraws_every_page_and_returns_the_budget() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, 0, identity(7, 2 * 4096)).unwrap();
    fill(&mut registry, &model, handle, o, 2 * 4096);
    registry.seal(handle, o).unwrap();
    let epoch = registry.epoch();
    assert_eq!(model.live.borrow().len(), 2);
    registry.retire(&model, handle, o).unwrap();
    assert!(model.live.borrow().is_empty());
    assert!(registry.epoch() > epoch, "negative bindings must be revalidated");
    assert!(registry.find(&file(7, 2 * 4096)).is_none());
    assert_eq!(registry.reserved_pages, 0);
    assert_eq!(registry.retire(&model, handle, o), Err(LibraryError::Stale));
}

#[test]
fn a_new_pager_lease_discards_objects_of_the_old_one() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let old = owner(1);
    let handle = registry.create(old, 0, identity(7, 4096)).unwrap();
    fill(&mut registry, &model, handle, old, 4096);
    registry.seal(handle, old).unwrap();
    let fresh = owner(2);
    let replacement = registry.create(fresh, 0, identity(7, 4096)).unwrap();
    assert_ne!(replacement, handle);
    assert_eq!(registry.view(handle), Err(LibraryError::Stale));
    assert_eq!(registry.reserved_pages, 1, "the old object's reservation is released");
}

#[test]
fn registry_bounds_objects_pages_and_quota_failures_publish_nothing() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let mut handles = Vec::new();
    for index in 0..LIBRARY_OBJECT_MAX_OBJECTS as u64 {
        handles.push(registry.create(o, 0, identity(100 + index, 4096)).unwrap());
    }
    assert_eq!(
        registry.create(o, 0, identity(100 + LIBRARY_OBJECT_MAX_OBJECTS as u64, 4096)),
        Err(LibraryError::NoSlots)
    );
    for handle in handles.drain(..) {
        registry.retire(&model, handle, o).unwrap();
    }
    // Page budget: 12 objects of the full 1024 pages exhaust it.
    for index in 0..(MAX_RESERVED_PAGES / LIBRARY_OBJECT_MAX_PAGES) {
        registry.create(o, 0, identity(200 + index, LIBRARY_OBJECT_MAX_PAGES * 4096)).unwrap();
    }
    assert_eq!(
        registry.create(o, 0, identity(300, LIBRARY_OBJECT_MAX_PAGES * 4096)),
        Err(LibraryError::Budget)
    );
    // A supply the kernel quota refuses records no token and leaves the
    // page suppliable once the pressure clears.
    let mut small = Registry::new();
    let handle = small.create(o, 0, identity(5, 2 * 4096)).unwrap();
    *model.fail_supply_after.borrow_mut() = Some(0);
    assert_eq!(
        small.supply_page(&model, handle, o, 0, 0, &[1; 4096]),
        Err(LibraryError::Source(FrameSourceError::Quota))
    );
    *model.fail_supply_after.borrow_mut() = None;
    assert!(small.supply_page(&model, handle, o, 0, 0, &[1; 4096]).is_ok());
    assert_eq!(small.seal(handle, o), Err(LibraryError::Incomplete));
}

#[test]
fn page_keys_bind_slot_generation_and_offset_and_never_a_path() {
    let first = page_key(0, 1, 0);
    assert_eq!(first.namespace, LIBRARY_OBJECT_BACKING_NAMESPACE);
    assert!(first.is_valid());
    assert_ne!(page_key(0, 1, 1), first);
    assert_ne!(page_key(1, 1, 0), first);
    assert_ne!(page_key(0, 2, 0), first);
    assert_eq!(page_key(0, 1, 3).page_offset, 3 * 4096);
}

#[test]
fn bind_requires_the_exact_attested_file_on_an_immutable_mount() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, 0, identity(7, 5000)).unwrap();
    let exact = file(7, 5000);
    // Unsealed: not eligible, and the verdict names the epoch it saw.
    let early = decide_bind(&registry, &exact, 5000);
    assert!(matches!(early, BindDecision::NotEligible { .. }));
    fill(&mut registry, &model, handle, o, 5000);
    registry.seal(handle, o).unwrap();
    assert_eq!(decide_bind(&registry, &exact, 5000), BindDecision::Bound(handle));
    let epoch = registry.epoch();
    let not_eligible = BindDecision::NotEligible { registry_epoch: epoch };
    // Forged/stale attestations: wrong length, other file, other mount
    // generation, mutable mount, or a guest length vfsd did not attest.
    assert_eq!(decide_bind(&registry, &exact, 4999), not_eligible);
    assert_eq!(decide_bind(&registry, &VfsFileIdentityWire { object: 8, ..exact }, 5000), not_eligible);
    assert_eq!(decide_bind(&registry, &VfsFileIdentityWire { mount_generation: 3, ..exact }, 5000), not_eligible);
    assert_eq!(decide_bind(&registry, &VfsFileIdentityWire { flags: 0, ..exact }, 5000), not_eligible);
    assert_eq!(decide_bind(&registry, &VfsFileIdentityWire { storage_epoch: 0, ..exact }, 5000), not_eligible);
    // After retirement the same attestation no longer binds, and the epoch
    // moved so a cached "not eligible" verdict is revalidated.
    registry.retire(&model, handle, o).unwrap();
    assert!(matches!(decide_bind(&registry, &exact, 5000), BindDecision::NotEligible { registry_epoch } if registry_epoch > epoch));
}

fn lib_usage(group: usize) -> u64 {
    kernel_mm::api::kmem_charge::usage(Class::LibraryObject, group)
}

#[test]
fn create_charges_the_owning_job_and_retire_refunds_exactly_once() {
    const G: usize = 52;
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create(o, G, identity(7, 3 * 4096)).unwrap();
    assert_eq!(lib_usage(G), 3 * 8, "one token word per page");
    // Supplying pages allocates no registry heap, so it charges no more.
    fill(&mut registry, &model, handle, o, 3 * 4096);
    registry.seal(handle, o).unwrap();
    assert_eq!(lib_usage(G), 3 * 8);
    registry.retire(&model, handle, o).unwrap();
    assert_eq!(lib_usage(G), 0);
    assert_eq!(registry.retire(&model, handle, o), Err(LibraryError::Stale));
    assert_eq!(lib_usage(G), 0, "a second retire must not refund again");
}

#[test]
fn refused_charge_leaves_no_partial_object() {
    const G: usize = 53;
    let mut registry = Registry::new();
    let o = owner(1);
    kernel_mm::api::kmem_charge::set_limit(Class::LibraryObject, G, 2 * 8);
    assert_eq!(registry.create(o, G, identity(7, 3 * 4096)), Err(LibraryError::Budget));
    assert_eq!(lib_usage(G), 0, "refusal charges nothing");
    assert_eq!(registry.census(), (0, 0), "no reserved pages");
    assert!(registry.slots.iter().all(Option::is_none), "no slot published");
    // The same file fits once the limit allows it; no stale Exists record.
    let handle = registry.create(o, G, identity(8, 2 * 4096)).unwrap();
    assert_eq!(lib_usage(G), 2 * 8);
    registry.retire(&Model::default(), handle, o).unwrap();
    assert_eq!(lib_usage(G), 0);
    kernel_mm::api::kmem_charge::set_limit(Class::LibraryObject, G, kernel_mm::api::charge::UNLIMITED);
}

#[test]
fn replaced_pager_lease_refunds_dropped_objects_once() {
    const G: usize = 54;
    let (mut registry, model) = (Registry::new(), Model::default());
    let old = owner(1);
    registry.create(old, G, identity(7, 4096)).unwrap();
    registry.create(old, G, identity(8, 2 * 4096)).unwrap();
    assert_eq!(lib_usage(G), 3 * 8);
    // A new lease drops the old objects; the charge follows them.
    let fresh = owner(2);
    let handle = registry.create(fresh, G + 1, identity(7, 4096)).unwrap();
    assert_eq!(lib_usage(G), 0);
    assert_eq!(lib_usage(G + 1), 8);
    registry.retire(&model, handle, fresh).unwrap();
    assert_eq!(lib_usage(G + 1), 0);
}

fn demand_file(object: u64, len: u64) -> VfsFileIdentityWire {
    file(object, len)
}
/// Reads a whole range the way the broker does: claim, supply, repeat.
fn demand_fill(
    registry: &mut Registry,
    model: &Model,
    handle: u64,
    o: FrameSourceOwner,
    len: u64,
    first: u64,
    end: u64,
) {
    let mut from = first;
    loop {
        match registry.claim_gap(model, handle, from, end, 4).unwrap() {
            GapClaim::Done => return,
            GapClaim::Wait { .. } => panic!("no other filler exists"),
            GapClaim::Run { start, pages, resume } => {
                from = resume;
                for page in start..start + pages {
                    let bytes = std::vec![(page as u8).wrapping_add(1); ((len - page * 4096).min(4096)) as usize];
                    registry.supply_claimed(model, handle, o, page, 0, &bytes).unwrap();
                }
            }
        }
    }
}

#[test]
fn a_demand_object_serves_a_range_only_when_every_page_is_resident() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let len = 100 * 4096 + 10;
    let handle = registry.create_demand(&model, o, 0, &demand_file(7, len)).unwrap();
    assert_eq!(registry.view(handle).unwrap().len, len);
    // Demand objects are found by exact identity but pin nothing until filled.
    assert_eq!(registry.find(&demand_file(7, len)).unwrap().handle, handle);
    assert!(matches!(registry.pin_range(&model, handle, 10, 3), Err(LibraryError::Incomplete)));
    demand_fill(&mut registry, &model, handle, o, len, 10, 13);
    assert_eq!(registry.pin_range(&model, handle, 10, 3).unwrap().len(), 3);
    assert!(matches!(registry.pin_range(&model, handle, 9, 4), Err(LibraryError::Incomplete)));
    assert_eq!(registry.demand_census(), (1, 3), "only the mapped pages are resident");
    // A second range is filled independently; the first stays untouched.
    demand_fill(&mut registry, &model, handle, o, len, 99, 101);
    assert_eq!(registry.demand_census(), (1, 5));
    // The last page carries exactly the bytes that exist and a zero tail.
    let live = model.live.borrow();
    let tail = live.values().find(|(_, key, _)| key.page_offset == 100 * 4096).unwrap();
    assert_eq!(&tail.2[..10], &[101_u8; 10]);
    assert!(tail.2[10..].iter().all(|byte| *byte == 0));
}

#[test]
fn concurrent_fillers_never_claim_the_same_page_twice() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let handle = registry.create_demand(&model, o, 0, &demand_file(7, 16 * 4096)).unwrap();
    let first = registry.claim_gap(&model, handle, 0, 16, 8).unwrap();
    assert_eq!(first, GapClaim::Run { start: 0, pages: 8, resume: 0 });
    // The second mapper takes the next run, and once nothing is left to
    // claim it must wait for the first, not read the pages again.
    let second = registry.claim_gap(&model, handle, 0, 16, 8).unwrap();
    assert_eq!(second, GapClaim::Run { start: 8, pages: 8, resume: 0 });
    assert_eq!(registry.claim_gap(&model, handle, 0, 16, 8).unwrap(), GapClaim::Wait { resume: 0 });
    // Claimed pages are not resident: they cannot be pinned or supplied twice.
    assert!(matches!(registry.pin_range(&model, handle, 0, 1), Err(LibraryError::Incomplete)));
    let page = [1_u8; 4096];
    registry.supply_claimed(&model, handle, o, 0, 0, &page).unwrap();
    assert_eq!(registry.supply_claimed(&model, handle, o, 0, 0, &page), Err(LibraryError::Invalid));
    assert_eq!(registry.supply_claimed(&model, handle, o, 17, 0, &page), Err(LibraryError::Invalid));
    // A failed filler gives its claim back and the next mapper retries it.
    registry.unclaim(handle, 8, 8);
    assert_eq!(registry.demand_census().1, 8, "unclaimed pages stop counting as resident");
    assert_eq!(
        registry.claim_gap(&model, handle, 0, 16, 8).unwrap(),
        GapClaim::Run { start: 8, pages: 8, resume: 1 }
    );
    // Unclaim never touches a page that already holds a frame.
    registry.unclaim(handle, 0, 8);
    assert_eq!(registry.claim_gap(&model, handle, 0, 1, 8).unwrap(), GapClaim::Done);
}

#[test]
fn demand_objects_are_exact_immutable_pager_lease_bound_and_never_pager_filled() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let mutable = VfsFileIdentityWire { flags: 0, ..demand_file(7, 4096) };
    assert_eq!(registry.create_demand(&model, o, 0, &mutable), Err(LibraryError::Invalid));
    let too_big = demand_file(8, (LIBRARY_DEMAND_MAX_OBJECT_PAGES + 1) * 4096);
    assert_eq!(registry.create_demand(&model, o, 0, &too_big), Err(LibraryError::Invalid));
    let handle = registry.create_demand(&model, o, 0, &demand_file(7, 4096)).unwrap();
    assert_eq!(registry.create_demand(&model, o, 0, &demand_file(7, 4096)), Err(LibraryError::Exists));
    // The pager supply/seal path never reaches a demand object.
    assert_eq!(registry.supply_page(&model, handle, o, 0, 0, &[1; 4096]), Err(LibraryError::Sealed));
    assert_eq!(registry.seal(handle, o), Err(LibraryError::Sealed));
    // A filler from another pager lease is refused.
    registry.claim_gap(&model, handle, 0, 1, 1).unwrap();
    assert_eq!(
        registry.supply_claimed(&model, handle, owner(2), 0, 0, &[1; 4096]),
        Err(LibraryError::Authority)
    );
    // A new lease drops the old lease's demand objects like any other, and
    // the residency they held is returned.
    assert_eq!(registry.demand_census(), (1, 1));
    registry.retire_owner(o);
    assert_eq!(registry.demand_census(), (0, 0));
    assert_eq!(registry.view(handle), Err(LibraryError::Stale));
}

#[test]
fn mutable_demand_objects_require_demand_flag_and_generation_match() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let plain_mutable = VfsFileIdentityWire {
        flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
        ..demand_file(7, 4096)
    };
    assert_eq!(registry.create_demand(&model, o, 0, &plain_mutable), Err(LibraryError::Invalid));
    let guarded_mutable = VfsFileIdentityWire {
        flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME
            | rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_DEMAND_MAP,
        generation: 10,
        ..demand_file(9, 4096)
    };
    let mut_handle = registry.create_demand(&model, o, 0, &guarded_mutable).unwrap();
    assert_eq!(decide_bind(&registry, &guarded_mutable, 4096), BindDecision::Bound(mut_handle));
    let revoked_mutable = VfsFileIdentityWire { generation: 11, ..guarded_mutable };
    assert!(matches!(decide_bind(&registry, &revoked_mutable, 4096), BindDecision::NotEligible { .. }));
}

#[test]
fn demand_residency_is_bounded_and_evicts_least_recently_used_objects_first() {
    let (mut registry, model) = (Registry::new(), Model::default());
    registry.demand_resident_limit = 8;
    registry.demand_object_limit = 2;
    let o = owner(1);
    let a = registry.create_demand(&model, o, 0, &demand_file(1, 4 * 4096)).unwrap();
    let b = registry.create_demand(&model, o, 0, &demand_file(2, 4 * 4096)).unwrap();
    demand_fill(&mut registry, &model, a, o, 4 * 4096, 0, 4);
    demand_fill(&mut registry, &model, b, o, 4 * 4096, 0, 4);
    assert_eq!(registry.demand_census(), (2, 8));
    let live_before = model.live.borrow().len();
    // Touch `a` so `b` is the least recently used, then ask for room.
    registry.view(a).unwrap();
    let c = registry.create_demand(&model, o, 0, &demand_file(3, 4 * 4096)).unwrap();
    assert_eq!(registry.view(b), Err(LibraryError::Stale), "LRU object evicted by the object bound");
    assert!(registry.view(a).is_ok());
    assert_eq!(model.live.borrow().len(), live_before - 4, "its frame sources were withdrawn");
    assert_eq!(registry.demand_census(), (2, 4));
    demand_fill(&mut registry, &model, c, o, 4 * 4096, 0, 4);
    // Residency bound: a fourth object's pages evict the older one, never the
    // object being filled.
    registry.touch_for_test(c);
    let d = registry.create_demand(&model, o, 0, &demand_file(4, 4 * 4096)).unwrap();
    assert_eq!(registry.view(a), Err(LibraryError::Stale));
    demand_fill(&mut registry, &model, d, o, 4 * 4096, 0, 4);
    assert_eq!(registry.demand_census(), (2, 8));
    // One object larger than the whole bound cannot be filled.
    let mut tiny = Registry::new();
    tiny.demand_resident_limit = 2;
    let e = tiny.create_demand(&model, o, 0, &demand_file(5, 8 * 4096)).unwrap();
    assert_eq!(tiny.claim_gap(&model, e, 0, 8, 8), Err(LibraryError::Budget));
    assert_eq!(tiny.demand_census(), (1, 0), "a refused claim holds nothing");
}

#[test]
fn demand_token_words_are_allocated_per_mapped_chunk_and_billed() {
    const G: usize = 61;
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    // A 306 MB file: 74,900 pages, 147 chunks of 512 token words.
    let len = 306_789_704;
    let handle = registry.create_demand(&model, o, G, &demand_file(7, len)).unwrap();
    let table = len.div_ceil(4096).div_ceil(512) * core::mem::size_of::<Option<Box<[u64]>>>() as u64;
    assert_eq!(lib_usage(G), table, "only the chunk table exists before any page is claimed");
    demand_fill(&mut registry, &model, handle, o, len, 600, 700);
    assert_eq!(lib_usage(G), table + 4096, "one 512-page chunk covers pages 512..1024");
    demand_fill(&mut registry, &model, handle, o, len, 1000, 1030);
    assert_eq!(lib_usage(G), table + 2 * 4096);
    registry.retire(&model, handle, o).unwrap();
    assert_eq!(lib_usage(G), 0, "retire refunds the table and every chunk");
    assert!(model.live.borrow().is_empty());
}

#[test]
fn a_demand_object_binds_later_mappers_of_the_same_attested_file() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let exact = demand_file(7, 5000);
    assert!(matches!(decide_bind(&registry, &exact, 5000), BindDecision::NotEligible { .. }));
    let handle = registry.create_demand(&model, o, 0, &exact).unwrap();
    assert_eq!(decide_bind(&registry, &exact, 5000), BindDecision::Bound(handle));
    let epoch = registry.epoch();
    assert_eq!(
        decide_bind(&registry, &VfsFileIdentityWire { generation: 5, ..exact }, 5000),
        BindDecision::NotEligible { registry_epoch: epoch },
        "a different generation of the file is a different file"
    );
    assert!(registry.has_sealed_objects(), "a demand object counts as servable");
}

#[test]
fn create_demand_evicts_lru_when_warm_objects_fill_remaining_slots() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    // Fill all but 2 slots with warm objects so demand_object_count() stays
    // below demand_object_limit (32), yet the slot table itself fills up.
    for index in 0..(LIBRARY_OBJECT_MAX_OBJECTS as u64 - 2) {
        registry.create(o, 0, identity(1000 + index, 4096)).unwrap();
    }
    let first = registry.create_demand(&model, o, 0, &demand_file(1, 4096)).unwrap();
    let second = registry.create_demand(&model, o, 0, &demand_file(2, 4096)).unwrap();
    registry.touch_for_test(second);
    let third = registry.create_demand(&model, o, 0, &demand_file(3, 4096)).unwrap();
    assert_eq!(registry.view(first), Err(LibraryError::Stale), "LRU demand object evicted to free a slot");
    assert!(registry.view(second).is_ok());
    assert!(registry.view(third).is_ok());
}

#[test]
fn pin_resident_prefix_clamps_to_eof_and_gaps() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let len = 5 * 4096;
    let handle = registry.create_demand(&model, o, 0, &demand_file(11, len)).unwrap();
    // Supply pages 0..3 and 4..5, leaving page 3 absent.
    demand_fill(&mut registry, &model, handle, o, len, 0, 3);
    demand_fill(&mut registry, &model, handle, o, len, 4, 5);
    // Requesting 8 pages from page 0 stops at the gap (page 3).
    let prefix = registry.pin_resident_prefix(&model, handle, 0, 8).unwrap();
    assert_eq!(prefix.len(), 3);
    // Requesting 8 pages from page 4 clamps to EOF (1 page).
    let tail = registry.pin_resident_prefix(&model, handle, 4, 8).unwrap();
    assert_eq!(tail.len(), 1);
    // Starting at a missing page reports Incomplete.
    assert!(matches!(registry.pin_resident_prefix(&model, handle, 3, 4), Err(LibraryError::Incomplete)));
}

#[test]
fn warm_sealed_object_supersedes_early_demand_object_without_breaking_existing_handle() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let file = demand_file(19, 8192);
    let demand = registry.create_demand(&model, o, 0, &file).unwrap();
    assert_eq!(registry.find(&file).map(|v| v.handle), Some(demand));

    // Pager warm worker may create and seal the manifest object for the same file.
    let sealed = registry.create(o, 0, LibraryIdentityWire { file, content_hash: [0x5a; 32] }).unwrap();
    assert_ne!(sealed, demand);
    // While Building, find still resolves the live Demand object.
    assert_eq!(registry.find(&file).map(|v| v.handle), Some(demand));
    fill(&mut registry, &model, sealed, o, 8192);
    registry.seal(sealed, o).unwrap();
    // Once Sealed, new mappers bind the sealed object while existing demand handles stay valid.
    assert_eq!(registry.find(&file).map(|v| v.handle), Some(sealed));
    assert!(registry.view(demand).is_ok());
    assert_eq!(registry.create(o, 0, LibraryIdentityWire { file, content_hash: [0x5a; 32] }), Err(LibraryError::Exists));
}

#[test]
fn supply_demand_page_if_missing_bridges_clean_pages_and_respects_claims() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let len = 4096 + 321;
    let handle = registry.create_demand(&model, o, 0, &demand_file(41, len)).unwrap();
    let p0 = [0xaa_u8; 4096];
    let p1 = [0xbb_u8; 321];

    // First supply succeeds and publishes page 0.
    assert_eq!(
        registry.supply_demand_page_if_missing(&model, handle, o, 0, 0, &p0),
        Ok(true)
    );
    // Repeating page 0 is a no-op (GapClaim::Done).
    assert_eq!(
        registry.supply_demand_page_if_missing(&model, handle, o, 0, 0, &p0),
        Ok(false)
    );
    // A mismatched EOF tail fails cleanly and leaves page 1 unclaimed.
    assert_eq!(
        registry.supply_demand_page_if_missing(&model, handle, o, 1, 0, &[0xcc; 100]),
        Err(LibraryError::Invalid)
    );
    assert_eq!(registry.demand_census(), (1, 1));
    // Retrying page 1 with the exact EOF length succeeds.
    assert_eq!(
        registry.supply_demand_page_if_missing(&model, handle, o, 1, 0, &p1),
        Ok(true)
    );
    assert_eq!(registry.demand_census(), (1, 2));
    assert_eq!(registry.pin_range(&model, handle, 0, 2).unwrap().len(), 2);
}

#[test]
fn supply_demand_page_owned_transfers_missing_pages_and_preserves_unconsumed() {
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let len = 3 * 4096 + 512;
    let handle = registry.create_demand(&model, o, 0, &demand_file(47, len)).unwrap();
    assert_eq!(registry.missing_page_mask(handle, 0, 8), 0b1111);

    // Page 0 transfers zero-copy.
    assert_eq!(
        registry.supply_demand_page_owned_if_missing(&model, handle, o, 0, 0, 0x20_0000, 4096),
        Ok(true)
    );
    assert_eq!(registry.missing_page_mask(handle, 0, 4), 0b1110);

    // Already-resident page 0 returns Ok(false) without consuming frame.
    let live_before = model.live.borrow().len();
    assert_eq!(
        registry.supply_demand_page_owned_if_missing(&model, handle, o, 0, 0, 0x30_0000, 4096),
        Ok(false)
    );
    assert_eq!(model.live.borrow().len(), live_before);

    // Misaligned frame fails closed and leaves page 1 unclaimed.
    assert_eq!(
        registry.supply_demand_page_owned_if_missing(&model, handle, o, 1, 0, 0x30_0010, 4096),
        Err(LibraryError::Source(FrameSourceError::Invalid))
    );
    assert_eq!(registry.missing_page_mask(handle, 0, 4), 0b1110);

    // Quota refusal leaves page 1 unclaimed and consumes no source slot.
    *model.fail_supply_after.borrow_mut() = Some(1);
    assert_eq!(
        registry.supply_demand_page_owned_if_missing(&model, handle, o, 1, 0, 0x20_1000, 4096),
        Err(LibraryError::Source(FrameSourceError::Quota))
    );
    *model.fail_supply_after.borrow_mut() = None;
    assert_eq!(registry.missing_page_mask(handle, 0, 4), 0b1110);

    // Short EOF length mismatch fails cleanly; exact EOF length succeeds.
    assert_eq!(
        registry.supply_demand_page_owned_if_missing(&model, handle, o, 3, 0, 0x20_3000, 4096),
        Err(LibraryError::Invalid)
    );
    assert_eq!(
        registry.supply_demand_page_owned_if_missing(&model, handle, o, 3, 0, 0x20_3000, 512),
        Ok(true)
    );
    assert_eq!(registry.missing_page_mask(handle, 0, 4), 0b0110);
    assert_eq!(registry.demand_census(), (1, 2));
}

#[test]
fn budget_refusal_before_chunk_alloc_never_orphans_frame_source_token() {
    const G: usize = 59;
    let (mut registry, model) = (Registry::new(), Model::default());
    let o = owner(1);
    let file = demand_file(51, 2 * 4096);
    let handle = registry.create_demand(&model, o, G, &file).unwrap();
    let charged = lib_usage(G);
    // Deny the first sparse chunk allocation before calling `supply_owned`.
    kernel_mm::api::kmem_charge::set_limit(Class::LibraryObject, G, charged);
    let live_before = model.live.borrow().len();
    assert_eq!(
        registry.supply_demand_page_owned_if_missing(&model, handle, o, 0, G, 0x40_0000, 4096),
        Err(LibraryError::Budget)
    );
    assert_eq!(
        model.live.borrow().len(),
        live_before,
        "budget refusal must happen before transferring frame ownership"
    );
    assert_eq!(registry.missing_page_mask(handle, 0, 2), 0b11);
    kernel_mm::api::kmem_charge::set_limit(
        Class::LibraryObject,
        G,
        kernel_mm::api::charge::UNLIMITED,
    );
}
