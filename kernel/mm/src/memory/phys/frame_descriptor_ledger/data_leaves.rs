//! Exclusive data-leaf claim/publish/cancel/release, private-file cache
//! custody, COW-mapping replacement claims, and `mremap` descriptor re-keying.
//!
//! - **Owner:** `kernel-mm::phys::frame_descriptor_ledger` owns every
//!   exclusive data-frame descriptor transition and COW claim handoff.
//! - **Boundary:** All `(root_phys, va, frame_phys)` tuples are validated via
//!   `valid_mapping` before charging or mutating descriptors.
//! - **Lifecycle:** Claim (`ROLE_EXCLUSIVE_DATA_CLAIMED`) -> publish (`LIVE`)
//!   or cancel (`FREE`); shared COW writes lock via `try_claim_cow_mapping`,
//!   then cancel, promote in place, or commit and settle root counts/charges.
//! - **Concurrency:** Role CAS serializes claim/release/rekey against
//!   concurrent ownership readers; `rekey_data_run` rolls back in reverse on
//!   failure.
//! - **Failure:** Invalid keys, contention, or quota denials leave live state
//!   untouched; vanished live descriptors during commit/cancel panic fail-stop.
//! - **Forbidden:** No releasing a frame before role withdrawal and root
//!   uncharge, no rekeying an exclusive huge head holding a deposit, and no
//!   in-place promotion of `PrivateFileSection`.
//! - **Evidence:** `CowFrameLifecycle`, `memory-charge-conservation`, and
//!   `frame_descriptor_ledger::tests`.

use core::hint::spin_loop;
use core::sync::atomic::Ordering;

use super::{
    CowFrameKind, CowMappingClaim, DESCRIPTOR_ACQ_REL, DESCRIPTOR_ACQUIRE, DESCRIPTOR_RELEASE,
    DataClaim, DataLeafRelease, FrameDescriptorLedger, FrameDescriptorRecord, MAPPING_STATE_LIVE,
    MAPPING_STATE_REPLACING, PAGE_SIZE, ROLE_EXCLUSIVE_DATA_CLAIMED, ROLE_EXCLUSIVE_DATA_LIVE,
    ROLE_FREE, ROLE_SHARED_ANONYMOUS_LIVE, ROLE_SHARED_ANONYMOUS_LOCKED,
    ROLE_SHARED_PRIVATE_FILE_LIVE, ROLE_SHARED_PRIVATE_FILE_LOCKED, RekeyRequest,
    SHARED_LOCK_SPINS, notify_cow_mappings_returned, pack_mapping_va, pack_shared, shared_count,
    shared_head, shared_live_role, valid_mapping,
};

impl FrameDescriptorLedger {
    pub(super) fn claim_exclusive_data(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
        reserve: bool,
    ) -> DataClaim {
        if !valid_mapping(root_phys, va, frame_phys) || self.verify_root(root_phys).is_none() {
            return DataClaim::Invalid;
        }
        let Some(frame) = self.record(frame_phys) else {
            return DataClaim::Invalid;
        };
        if frame
            .role
            .compare_exchange(
                ROLE_FREE,
                ROLE_EXCLUSIVE_DATA_CLAIMED,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            )
            .is_err()
        {
            return DataClaim::Invalid;
        }
        if reserve && !self.try_charge_root(root_phys, 1) {
            frame.role.store(ROLE_FREE, DESCRIPTOR_RELEASE);
            return DataClaim::Quota;
        }
        frame
            .owner_or_table_head
            .store(root_phys, Ordering::Relaxed);
        frame.next_or_virtual_address.store(va, Ordering::Relaxed);
        DataClaim::Claimed
    }

    pub(super) fn publish_exclusive_data(&self, root_phys: u64, va: u64, frame_phys: u64) {
        let Some(root) = self.verify_root(root_phys) else {
            panic!("missing data-leaf root {root_phys:#x} for va={va:#x} frame={frame_phys:#x}");
        };
        let Some(frame) = self.record(frame_phys) else {
            panic!("data leaf {frame_phys:#x} is outside frame descriptors (root={root_phys:#x})");
        };
        assert_eq!(frame.owner_or_table_head.load(Ordering::Relaxed), root_phys);
        assert_eq!(frame.next_or_virtual_address.load(Ordering::Relaxed), va);
        root.data_leaf_count_or_map_head
            .fetch_add(1, DESCRIPTOR_ACQ_REL);
        assert_eq!(
            frame.role.compare_exchange(
                ROLE_EXCLUSIVE_DATA_CLAIMED,
                ROLE_EXCLUSIVE_DATA_LIVE,
                DESCRIPTOR_RELEASE,
                DESCRIPTOR_ACQUIRE,
            ),
            Ok(ROLE_EXCLUSIVE_DATA_CLAIMED),
            "data-leaf publication lost its descriptor claim"
        );
    }

    pub(super) fn cancel_exclusive_data(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
        reserved: bool,
    ) {
        let Some(frame) = self.record(frame_phys) else {
            panic!(
                "cancelled data leaf {frame_phys:#x} is outside frame descriptors (root={root_phys:#x})"
            );
        };
        assert_eq!(frame.owner_or_table_head.load(Ordering::Relaxed), root_phys);
        assert_eq!(frame.next_or_virtual_address.load(Ordering::Relaxed), va);
        assert_eq!(
            frame.shared_backing_identity.load(Ordering::Relaxed),
            0,
            "cancelled anonymous huge leaf retained its split-table deposit"
        );
        frame.owner_or_table_head.store(0, Ordering::Relaxed);
        frame.next_or_virtual_address.store(0, Ordering::Relaxed);
        assert_eq!(
            frame.role.compare_exchange(
                ROLE_EXCLUSIVE_DATA_CLAIMED,
                ROLE_FREE,
                DESCRIPTOR_RELEASE,
                DESCRIPTOR_ACQUIRE,
            ),
            Ok(ROLE_EXCLUSIVE_DATA_CLAIMED)
        );
        if reserved {
            let Some(root) = self.verify_root(root_phys) else {
                panic!("missing data-leaf root {root_phys:#x} while cancelling {frame_phys:#x}");
            };
            self.uncharge_root(root, 1);
        }
    }

    pub(super) fn claim_private_file_cache(&self, frame_phys: u64, backing_identity: u64) -> bool {
        if frame_phys == 0 || !frame_phys.is_multiple_of(PAGE_SIZE) || backing_identity == 0 {
            return false;
        }
        let Some(frame) = self.record(frame_phys) else {
            return false;
        };
        if frame
            .role
            .compare_exchange(
                ROLE_FREE,
                ROLE_SHARED_PRIVATE_FILE_LOCKED,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            )
            .is_err()
        {
            return false;
        }
        frame.owner_or_table_head.store(0, Ordering::Relaxed);
        frame.next_or_virtual_address.store(0, Ordering::Relaxed);
        frame
            .data_leaf_count_or_map_head
            .store(pack_shared(1, 0), Ordering::Relaxed);
        frame
            .shared_backing_identity
            .store(backing_identity, Ordering::Relaxed);
        frame
            .role
            .store(ROLE_SHARED_PRIVATE_FILE_LIVE, DESCRIPTOR_RELEASE);
        true
    }

    pub(super) fn release_private_file_cache(
        &self,
        frame_phys: u64,
        backing_identity: u64,
    ) -> Option<DataLeafRelease> {
        if backing_identity == 0 {
            return None;
        }
        let frame = self.record(frame_phys)?;
        if !self.lock_shared(frame, CowFrameKind::PrivateFileSection, false) {
            return None;
        }
        if frame.shared_backing_identity.load(Ordering::Relaxed) != backing_identity
            || frame.owner_or_table_head.load(Ordering::Relaxed) != 0
            || frame.next_or_virtual_address.load(Ordering::Relaxed) != 0
        {
            frame
                .role
                .store(ROLE_SHARED_PRIVATE_FILE_LIVE, DESCRIPTOR_RELEASE);
            return None;
        }
        Some(self.remove_shared_mapping_locked(
            frame,
            0,
            0,
            0,
            CowFrameKind::PrivateFileSection,
            true,
        ))
    }

    #[cfg(test)]
    pub(super) fn claim_private_file_data(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
        backing_identity: u64,
    ) -> DataClaim {
        if backing_identity == 0
            || !valid_mapping(root_phys, va, frame_phys)
            || self.verify_root(root_phys).is_none()
        {
            return DataClaim::Invalid;
        }
        let Some(frame) = self.record(frame_phys) else {
            return DataClaim::Invalid;
        };
        if frame
            .role
            .compare_exchange(
                ROLE_FREE,
                ROLE_SHARED_PRIVATE_FILE_LOCKED,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            )
            .is_err()
        {
            return DataClaim::Invalid;
        }
        if !self.try_charge_root(root_phys, 1) {
            frame.role.store(ROLE_FREE, DESCRIPTOR_RELEASE);
            return DataClaim::Quota;
        }
        frame
            .owner_or_table_head
            .store(root_phys, Ordering::Relaxed);
        frame.next_or_virtual_address.store(va, Ordering::Relaxed);
        frame
            .data_leaf_count_or_map_head
            .store(pack_shared(1, 0), Ordering::Relaxed);
        frame
            .shared_backing_identity
            .store(backing_identity, Ordering::Relaxed);
        DataClaim::Claimed
    }

    #[cfg(test)]
    pub(super) fn publish_private_file_data(&self, root_phys: u64, va: u64, frame_phys: u64) {
        let root = self
            .verify_root(root_phys)
            .expect("missing private-file root");
        let frame = self
            .record(frame_phys)
            .expect("private-file frame is outside descriptors");
        assert_eq!(frame.owner_or_table_head.load(Ordering::Relaxed), root_phys);
        assert_eq!(frame.next_or_virtual_address.load(Ordering::Relaxed), va);
        assert_ne!(frame.shared_backing_identity.load(Ordering::Relaxed), 0);
        root.data_leaf_count_or_map_head
            .fetch_add(1, DESCRIPTOR_ACQ_REL);
        root.shared_backing_identity
            .fetch_add(1, DESCRIPTOR_ACQ_REL);
        assert_eq!(
            frame
                .role
                .swap(ROLE_SHARED_PRIVATE_FILE_LIVE, DESCRIPTOR_RELEASE),
            ROLE_SHARED_PRIVATE_FILE_LOCKED
        );
    }

    pub(super) fn try_exclusive_data_is_owned(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
    ) -> Option<bool> {
        let Some(frame) = self.record(frame_phys) else {
            return Some(false);
        };
        match frame.role.load(DESCRIPTOR_ACQUIRE) {
            ROLE_EXCLUSIVE_DATA_LIVE => Some(
                frame.owner_or_table_head.load(Ordering::Relaxed) == root_phys
                    && frame.next_or_virtual_address.load(Ordering::Relaxed) == va,
            ),
            ROLE_SHARED_ANONYMOUS_LIVE
            | ROLE_SHARED_PRIVATE_FILE_LIVE
            | ROLE_EXCLUSIVE_DATA_CLAIMED
            | ROLE_SHARED_ANONYMOUS_LOCKED
            | ROLE_SHARED_PRIVATE_FILE_LOCKED => None,
            _ => Some(false),
        }
    }

    pub(super) fn data_is_owned(&self, root_phys: u64, va: u64, frame_phys: u64) -> bool {
        let Some(frame) = self.record(frame_phys) else {
            return false;
        };
        for _ in 0..SHARED_LOCK_SPINS {
            match frame.role.load(DESCRIPTOR_ACQUIRE) {
                ROLE_EXCLUSIVE_DATA_LIVE => {
                    return frame.owner_or_table_head.load(Ordering::Relaxed) == root_phys
                        && frame.next_or_virtual_address.load(Ordering::Relaxed) == va;
                }
                ROLE_SHARED_ANONYMOUS_LIVE => {
                    if self.lock_shared(frame, CowFrameKind::AnonymousFork, false) {
                        let exact = self.shared_mapping_is_exact_locked(frame, root_phys, va);
                        frame
                            .role
                            .store(ROLE_SHARED_ANONYMOUS_LIVE, DESCRIPTOR_RELEASE);
                        return exact;
                    }
                }
                ROLE_SHARED_PRIVATE_FILE_LIVE => {
                    if self.lock_shared(frame, CowFrameKind::PrivateFileSection, false) {
                        let exact = self.shared_mapping_is_exact_locked(frame, root_phys, va);
                        frame
                            .role
                            .store(ROLE_SHARED_PRIVATE_FILE_LIVE, DESCRIPTOR_RELEASE);
                        return exact;
                    }
                }
                ROLE_EXCLUSIVE_DATA_CLAIMED
                | ROLE_SHARED_ANONYMOUS_LOCKED
                | ROLE_SHARED_PRIVATE_FILE_LOCKED => spin_loop(),
                _ => return false,
            }
        }
        false
    }

    pub(super) fn cow_identity(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
    ) -> Option<(CowFrameKind, u64)> {
        let frame = self.record(frame_phys)?;
        for _ in 0..SHARED_LOCK_SPINS {
            let (kind, live_role) = match frame.role.load(DESCRIPTOR_ACQUIRE) {
                ROLE_SHARED_ANONYMOUS_LIVE => {
                    (CowFrameKind::AnonymousFork, ROLE_SHARED_ANONYMOUS_LIVE)
                }
                ROLE_SHARED_PRIVATE_FILE_LIVE => (
                    CowFrameKind::PrivateFileSection,
                    ROLE_SHARED_PRIVATE_FILE_LIVE,
                ),
                ROLE_SHARED_ANONYMOUS_LOCKED | ROLE_SHARED_PRIVATE_FILE_LOCKED => {
                    spin_loop();
                    continue;
                }
                _ => return None,
            };
            if !self.lock_shared(frame, kind, false) {
                continue;
            }
            let identity = if self.shared_mapping_is_exact_locked(frame, root_phys, va) {
                Some((kind, frame.shared_backing_identity.load(Ordering::Relaxed)))
            } else {
                None
            };
            frame.role.store(live_role, DESCRIPTOR_RELEASE);
            return identity;
        }
        None
    }

    pub(super) fn try_claim_cow_mapping(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
    ) -> Option<CowMappingClaim> {
        let frame = self.record(frame_phys)?;
        let kind = match frame.role.load(DESCRIPTOR_ACQUIRE) {
            ROLE_SHARED_ANONYMOUS_LIVE => CowFrameKind::AnonymousFork,
            ROLE_SHARED_PRIVATE_FILE_LIVE => CowFrameKind::PrivateFileSection,
            _ => return None,
        };
        if !self.lock_shared(frame, kind, true) {
            return None;
        }
        let Some(mapping_id) = self.find_shared_mapping_locked(frame, root_phys, va) else {
            frame.role.store(shared_live_role(kind), DESCRIPTOR_RELEASE);
            return None;
        };
        if mapping_id != 0 {
            let Some(mapping) = self.mapping(mapping_id) else {
                frame.role.store(shared_live_role(kind), DESCRIPTOR_RELEASE);
                return None;
            };
            if mapping
                .root_and_state
                .compare_exchange(
                    root_phys | MAPPING_STATE_LIVE,
                    root_phys | MAPPING_STATE_REPLACING,
                    DESCRIPTOR_ACQ_REL,
                    DESCRIPTOR_ACQUIRE,
                )
                .is_err()
            {
                frame.role.store(shared_live_role(kind), DESCRIPTOR_RELEASE);
                return None;
            }
        }
        Some(CowMappingClaim {
            frame_phys,
            root_phys,
            virtual_address: va,
            mapping_id,
            kind,
            mapping_count: shared_count(frame.data_leaf_count_or_map_head.load(Ordering::Relaxed)),
        })
    }

    pub(super) fn cancel_cow_mapping(&self, claim: CowMappingClaim) {
        let Some(frame) = self.record(claim.frame_phys) else {
            panic!("cancelled COW frame {:#x} disappeared", claim.frame_phys);
        };
        if claim.mapping_id != 0 {
            let Some(mapping) = self.mapping(claim.mapping_id) else {
                panic!("cancelled COW mapping {} disappeared", claim.mapping_id);
            };
            assert_eq!(
                mapping.root_and_state.compare_exchange(
                    claim.root_phys | MAPPING_STATE_REPLACING,
                    claim.root_phys | MAPPING_STATE_LIVE,
                    DESCRIPTOR_RELEASE,
                    DESCRIPTOR_ACQUIRE,
                ),
                Ok(claim.root_phys | MAPPING_STATE_REPLACING)
            );
        }
        frame
            .role
            .store(shared_live_role(claim.kind), DESCRIPTOR_RELEASE);
    }

    pub(super) fn commit_cow_mapping(&self, claim: CowMappingClaim) -> DataLeafRelease {
        let Some(frame) = self.record(claim.frame_phys) else {
            panic!("committed COW frame {:#x} disappeared", claim.frame_phys);
        };
        let result = self.remove_shared_mapping_locked(
            frame,
            claim.root_phys,
            claim.virtual_address,
            claim.mapping_id,
            claim.kind,
            true,
        );
        let Some(root) = self.verify_root(claim.root_phys) else {
            panic!(
                "COW mapping root {:#x} disappeared (frame={:#x})",
                claim.root_phys, claim.frame_phys
            );
        };
        let previous = root
            .data_leaf_count_or_map_head
            .fetch_sub(1, DESCRIPTOR_ACQ_REL);
        assert!(previous != 0, "data-leaf root count underflow");
        if result == DataLeafRelease::FrameRetained {
            notify_cow_mappings_returned();
        }
        result
    }

    pub(super) fn promote_cow_mapping_in_place(&self, claim: CowMappingClaim) {
        assert!(claim.can_promote_in_place());
        assert_eq!(claim.mapping_id, 0);
        let Some(frame) = self.record(claim.frame_phys) else {
            panic!("promoted COW frame {:#x} disappeared", claim.frame_phys);
        };
        assert_eq!(
            frame.owner_or_table_head.load(Ordering::Relaxed),
            claim.root_phys
        );
        assert_eq!(
            frame.next_or_virtual_address.load(Ordering::Relaxed),
            claim.virtual_address
        );
        assert_eq!(
            shared_count(frame.data_leaf_count_or_map_head.load(Ordering::Relaxed)),
            1
        );
        frame
            .data_leaf_count_or_map_head
            .store(0, Ordering::Relaxed);
        frame.shared_backing_identity.store(0, Ordering::Relaxed);
        assert_eq!(
            frame
                .role
                .swap(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE),
            ROLE_SHARED_ANONYMOUS_LOCKED
        );
    }

    pub(super) fn release_exclusive(
        frame: &FrameDescriptorRecord,
        root_phys: u64,
        va: u64,
    ) -> Result<bool, u64> {
        frame.role.compare_exchange(
            ROLE_EXCLUSIVE_DATA_LIVE,
            ROLE_EXCLUSIVE_DATA_CLAIMED,
            DESCRIPTOR_ACQ_REL,
            DESCRIPTOR_ACQUIRE,
        )?;
        if frame.owner_or_table_head.load(Ordering::Relaxed) != root_phys
            || frame.next_or_virtual_address.load(Ordering::Relaxed) != va
            || frame.shared_backing_identity.load(Ordering::Relaxed) != 0
        {
            frame
                .role
                .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
            return Ok(false);
        }
        frame.owner_or_table_head.store(0, Ordering::Relaxed);
        frame.next_or_virtual_address.store(0, Ordering::Relaxed);
        frame.role.store(ROLE_FREE, DESCRIPTOR_RELEASE);
        Ok(true)
    }

    pub(super) fn release_data_deferred(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
    ) -> Option<DataLeafRelease> {
        let frame = self.record(frame_phys)?;
        for _ in 0..SHARED_LOCK_SPINS {
            match frame.role.load(DESCRIPTOR_ACQUIRE) {
                ROLE_EXCLUSIVE_DATA_LIVE => match Self::release_exclusive(frame, root_phys, va) {
                    Ok(true) => return Some(DataLeafRelease::FrameReusable),
                    Ok(false) => return None,
                    Err(_) => continue,
                },
                ROLE_SHARED_ANONYMOUS_LIVE => {
                    if self.lock_shared(frame, CowFrameKind::AnonymousFork, false) {
                        return self.release_locked_shared_deferred(
                            frame,
                            root_phys,
                            va,
                            CowFrameKind::AnonymousFork,
                        );
                    }
                }
                ROLE_SHARED_PRIVATE_FILE_LIVE => {
                    if self.lock_shared(frame, CowFrameKind::PrivateFileSection, false) {
                        return self.release_locked_shared_deferred(
                            frame,
                            root_phys,
                            va,
                            CowFrameKind::PrivateFileSection,
                        );
                    }
                }
                ROLE_EXCLUSIVE_DATA_CLAIMED
                | ROLE_SHARED_ANONYMOUS_LOCKED
                | ROLE_SHARED_PRIVATE_FILE_LOCKED => spin_loop(),
                _ => return None,
            }
        }
        None
    }

    pub(super) fn release_data(
        &self,
        root_phys: u64,
        va: u64,
        frame_phys: u64,
    ) -> Option<DataLeafRelease> {
        let root = self.verify_root(root_phys)?;
        let result = self.release_data_deferred(root_phys, va, frame_phys)?;
        self.decrement_root_data_count_with(root);
        Some(result)
    }

    pub(super) fn rekey_data(
        &self,
        root_phys: u64,
        old_va: u64,
        new_va: u64,
        frame_phys: u64,
    ) -> bool {
        if self.verify_root(root_phys).is_none() {
            return false;
        }
        let frame_count = self.frame_count.load(DESCRIPTOR_ACQUIRE);
        let records = self.records.load(DESCRIPTOR_ACQUIRE);
        if records.is_null() || frame_count == 0 {
            return false;
        }
        self.rekey_data_with_table(root_phys, records, frame_count, old_va, new_va, frame_phys)
    }

    pub(super) fn rekey_data_run(
        &self,
        root_phys: u64,
        entries: &[RekeyRequest],
    ) -> Result<(), usize> {
        if entries.is_empty() {
            return Ok(());
        }
        if self.verify_root(root_phys).is_none() {
            return Err(0);
        }
        let frame_count = self.frame_count.load(DESCRIPTOR_ACQUIRE);
        let records = self.records.load(DESCRIPTOR_ACQUIRE);
        if records.is_null() || frame_count == 0 {
            return Err(0);
        }
        for (idx, req) in entries.iter().enumerate() {
            if !self.rekey_data_with_table(
                root_phys,
                records,
                frame_count,
                req.old_va,
                req.new_va,
                req.frame_phys,
            ) {
                for undo in entries[..idx].iter().rev() {
                    assert!(
                        self.rekey_data_with_table(
                            root_phys,
                            records,
                            frame_count,
                            undo.new_va,
                            undo.old_va,
                            undo.frame_phys,
                        ),
                        "rekey_data_run rollback lost a re-keyed descriptor"
                    );
                }
                return Err(idx);
            }
        }
        Ok(())
    }

    fn rekey_data_with_table(
        &self,
        root_phys: u64,
        records: *mut FrameDescriptorRecord,
        frame_count: usize,
        old_va: u64,
        new_va: u64,
        frame_phys: u64,
    ) -> bool {
        if !valid_mapping(root_phys, new_va, frame_phys) || !frame_phys.is_multiple_of(PAGE_SIZE) {
            return false;
        }
        let Ok(index) = usize::try_from(frame_phys / PAGE_SIZE) else {
            return false;
        };
        if index >= frame_count {
            return false;
        }
        // SAFETY: bootstrap permanently reserves this whole array; caller loaded
        // `records` and `frame_count` with Acquire after verifying `root_phys`.
        let frame = unsafe { &*records.add(index) };
        for _ in 0..SHARED_LOCK_SPINS {
            match frame.role.load(DESCRIPTOR_ACQUIRE) {
                ROLE_EXCLUSIVE_DATA_LIVE => {
                    if frame.owner_or_table_head.load(Ordering::Relaxed) != root_phys
                        || frame.next_or_virtual_address.load(Ordering::Relaxed) != old_va
                    {
                        return false;
                    }
                    if frame
                        .role
                        .compare_exchange(
                            ROLE_EXCLUSIVE_DATA_LIVE,
                            ROLE_EXCLUSIVE_DATA_CLAIMED,
                            DESCRIPTOR_ACQ_REL,
                            DESCRIPTOR_ACQUIRE,
                        )
                        .is_err()
                    {
                        continue;
                    }
                    if frame.shared_backing_identity.load(Ordering::Relaxed) != 0 {
                        frame
                            .role
                            .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
                        return false;
                    }
                    frame
                        .next_or_virtual_address
                        .store(new_va, Ordering::Relaxed);
                    frame
                        .role
                        .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
                    return true;
                }
                role @ (ROLE_SHARED_ANONYMOUS_LIVE | ROLE_SHARED_PRIVATE_FILE_LIVE) => {
                    let kind = if role == ROLE_SHARED_ANONYMOUS_LIVE {
                        CowFrameKind::AnonymousFork
                    } else {
                        CowFrameKind::PrivateFileSection
                    };
                    if !self.lock_shared(frame, kind, false) {
                        continue;
                    }
                    let updated = match self.find_shared_mapping_locked(frame, root_phys, old_va) {
                        Some(0) => {
                            frame
                                .next_or_virtual_address
                                .store(new_va, Ordering::Relaxed);
                            true
                        }
                        Some(id) => match self.mapping(id) {
                            Some(mapping) => {
                                if old_va != new_va {
                                    let packed =
                                        frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
                                    let count = shared_count(packed);
                                    let head = shared_head(packed);
                                    let without =
                                        self.avl_remove_locked(head, (root_phys, old_va, id));
                                    mapping
                                        .virtual_address
                                        .store(pack_mapping_va(new_va, 1), Ordering::Relaxed);
                                    let reinserted = self.avl_insert_locked(
                                        without,
                                        id,
                                        (root_phys, new_va, id),
                                    );
                                    frame
                                        .data_leaf_count_or_map_head
                                        .store(pack_shared(count, reinserted), Ordering::Relaxed);
                                }
                                true
                            }
                            None => false,
                        },
                        None => false,
                    };
                    frame.role.store(role, DESCRIPTOR_RELEASE);
                    return updated;
                }
                ROLE_EXCLUSIVE_DATA_CLAIMED
                | ROLE_SHARED_ANONYMOUS_LOCKED
                | ROLE_SHARED_PRIVATE_FILE_LOCKED => spin_loop(),
                _ => return false,
            }
        }
        false
    }
}
