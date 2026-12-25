//! Shared-alias preparation, batched fork alias runs, publication,
//! cancellation, rollback, and shared mapping lookup/removal.
//!
//! - **Owner:** `kernel-mm::phys::frame_descriptor_ledger` owns multi-root
//!   shared frame role locks, alias AVL insertion/removal, and census updates.
//! - **Boundary:** `prepare_shared_alias_run` pre-validates every request,
//!   charges the run once, and locks distinct frames in ascending physical
//!   address order to prevent AB-BA deadlocks.
//! - **Lifecycle:** Prepare (`LOCKED` + `CLAIMED`) -> publish (`LIVE` +
//!   count/census update) or cancel/rollback returning records to the pool.
//! - **Concurrency:** Role CAS (`SHARED_LOCK_SPINS`) serializes every mutation
//!   to a frame's inline mapping and AVL tree.
//! - **Failure:** Validation, quota, pool, or lock failure unwinds the entire
//!   prepared run in reverse lock order and refunds its charge.
//! - **Forbidden:** No freeing a shared frame before its final mapping ends,
//!   no mixed roots in one run, and no converting an exclusive huge head that
//!   still holds a split-table deposit.
//! - **Evidence:** `CowFrameLifecycle`, `memory-charge-conservation`, and
//!   `frame_descriptor_ledger::tests`.

use core::hint::spin_loop;
use core::sync::atomic::Ordering;

use super::{
    AVL_MAX_HEIGHT, CowFrameKind, DESCRIPTOR_ACQ_REL, DESCRIPTOR_ACQUIRE, DESCRIPTOR_RELEASE,
    DataLeafRelease, FrameDescriptorLedger, FrameDescriptorRecord, MAPPING_STATE_CLAIMED,
    MAPPING_STATE_LIVE, MAPPING_STATE_MASK, MAPPING_STATE_REPLACING, ROLE_EXCLUSIVE_DATA_CLAIMED,
    ROLE_EXCLUSIVE_DATA_LIVE, ROLE_FREE, ROLE_SHARED_ANONYMOUS_LIVE, ROLE_SHARED_ANONYMOUS_LOCKED,
    ROLE_SHARED_PRIVATE_FILE_LIVE, ROLE_SHARED_PRIVATE_FILE_LOCKED, SHARED_ALIAS_RUN_MAX,
    SHARED_LOCK_SPINS, SharedAliasMode, SharedAliasRequest, SharedAliasRunError,
    SharedAliasTicket, mapping_left, mapping_right, mapping_va, notify_cow_mappings_returned,
    pack_mapping_links, pack_mapping_va, pack_shared, shared_count, shared_head, shared_live_role,
    shared_locked_role, valid_mapping,
};

impl FrameDescriptorLedger {
    pub(super) fn prepare_shared_alias(
        &self,
        owner_root: u64,
        owner_va: u64,
        new_root: u64,
        new_va: u64,
        frame_phys: u64,
        kind: CowFrameKind,
        backing_identity: u64,
    ) -> Option<SharedAliasTicket> {
        let cache_owner =
            owner_root == 0 && owner_va == 0 && kind == CowFrameKind::PrivateFileSection;
        if (!cache_owner && !valid_mapping(owner_root, owner_va, frame_phys))
            || !valid_mapping(new_root, new_va, frame_phys)
            || (!cache_owner && self.verify_root(owner_root).is_none())
            || self.verify_root(new_root).is_none()
            || kind == CowFrameKind::PrivateFileSection && backing_identity == 0
            || kind == CowFrameKind::AnonymousFork && backing_identity != 0
        {
            return None;
        }
        let frame = self.record(frame_phys)?;
        let mapping_id = self.claim_mapping(new_root, new_va)?;
        let live_role = shared_live_role(kind);
        let locked_role = shared_locked_role(kind);
        let role = frame.role.load(DESCRIPTOR_ACQUIRE);
        let converted_exclusive = if !cache_owner
            && matches!(role, ROLE_EXCLUSIVE_DATA_LIVE | ROLE_EXCLUSIVE_DATA_CLAIMED)
            && frame.owner_or_table_head.load(Ordering::Relaxed) == owner_root
            && frame.next_or_virtual_address.load(Ordering::Relaxed) == owner_va
        {
            let mut acquired = false;
            for _ in 0..SHARED_LOCK_SPINS {
                match frame.role.compare_exchange(
                    ROLE_EXCLUSIVE_DATA_LIVE,
                    locked_role,
                    DESCRIPTOR_ACQ_REL,
                    DESCRIPTOR_ACQUIRE,
                ) {
                    Ok(_) => {
                        acquired = true;
                        break;
                    }
                    Err(ROLE_EXCLUSIVE_DATA_CLAIMED) => spin_loop(),
                    Err(_) => break,
                }
            }
            if !acquired {
                self.release_mapping_record(mapping_id);
                notify_cow_mappings_returned();
                return None;
            }
            if frame.shared_backing_identity.load(Ordering::Relaxed) != 0 {
                frame
                    .role
                    .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
                self.release_mapping_record(mapping_id);
                notify_cow_mappings_returned();
                return None;
            }
            frame
                .data_leaf_count_or_map_head
                .store(pack_shared(1, 0), Ordering::Relaxed);
            frame
                .shared_backing_identity
                .store(backing_identity, Ordering::Relaxed);
            true
        } else if matches!(role, r if r == live_role || r == locked_role) {
            if !self.lock_shared(frame, kind, false) {
                self.release_mapping_record(mapping_id);
                notify_cow_mappings_returned();
                return None;
            }
            if frame.shared_backing_identity.load(Ordering::Relaxed) != backing_identity
                || !self.shared_mapping_is_exact_locked(frame, owner_root, owner_va)
            {
                frame.role.store(live_role, DESCRIPTOR_RELEASE);
                self.release_mapping_record(mapping_id);
                notify_cow_mappings_returned();
                return None;
            }
            false
        } else {
            self.release_mapping_record(mapping_id);
            notify_cow_mappings_returned();
            return None;
        };

        let packed = frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
        let count = shared_count(packed);
        let head = shared_head(packed);
        let Some(next_count) = count.checked_add(1) else {
            if converted_exclusive {
                frame
                    .data_leaf_count_or_map_head
                    .store(0, Ordering::Relaxed);
                frame.shared_backing_identity.store(0, Ordering::Relaxed);
                frame
                    .role
                    .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
            } else {
                frame.role.store(live_role, DESCRIPTOR_RELEASE);
            }
            self.release_mapping_record(mapping_id);
            notify_cow_mappings_returned();
            return None;
        };
        let new_head = self.avl_insert_locked(head, mapping_id, (new_root, new_va, mapping_id));
        frame
            .data_leaf_count_or_map_head
            .store(pack_shared(next_count, new_head), Ordering::Relaxed);
        let ticket = SharedAliasTicket {
            frame_phys,
            root_phys: new_root,
            virtual_address: new_va,
            mapping_id,
            kind,
            converted_exclusive,
            owns_frame_lock: true,
            bump_owner_root: Self::bump_owner(owner_root, kind, converted_exclusive, count),
        };
        if !self.try_charge_root(new_root, 1) {
            self.cancel_shared_alias_inner(ticket);
            notify_cow_mappings_returned();
            return None;
        }
        Some(ticket)
    }

    pub(super) fn prepare_shared_alias_run(
        &self,
        owner_root: u64,
        new_root: u64,
        requests: &[SharedAliasRequest],
        tickets_out: &mut [SharedAliasTicket],
    ) -> Result<(), SharedAliasRunError> {
        let len = requests.len();
        if len == 0 {
            return Ok(());
        }
        if len > SHARED_ALIAS_RUN_MAX || tickets_out.len() < len {
            return Err(SharedAliasRunError::InvalidFrameOwnership);
        }
        if self.verify_root(owner_root).is_none() {
            return Err(SharedAliasRunError::InvalidFrameOwnership);
        }
        let Some(new_root_record) = self.verify_root(new_root) else {
            return Err(SharedAliasRunError::InvalidFrameOwnership);
        };

        let mut strictly_ascending = true;
        let mut prev_phys = 0_u64;
        for (idx, req) in requests.iter().enumerate() {
            if !valid_mapping(owner_root, req.owner_va, req.frame_phys)
                || !valid_mapping(new_root, req.new_va, req.frame_phys)
                || self.record(req.frame_phys).is_none()
            {
                return Err(SharedAliasRunError::InvalidFrameOwnership);
            }
            if let SharedAliasMode::Explicit {
                kind,
                backing_identity,
            } = req.mode
                && ((kind == CowFrameKind::PrivateFileSection && backing_identity == 0)
                    || (kind == CowFrameKind::AnonymousFork && backing_identity != 0))
            {
                return Err(SharedAliasRunError::InvalidFrameOwnership);
            }
            if idx != 0 && req.frame_phys <= prev_phys {
                strictly_ascending = false;
            }
            prev_phys = req.frame_phys;
        }

        let pages = len as u64;
        if !self.try_charge_root(new_root, pages) {
            return Err(SharedAliasRunError::RootQuota);
        }

        let mut mapping_ids = [0_u32; SHARED_ALIAS_RUN_MAX];
        if !self.claim_mapping_run(new_root, &mut mapping_ids[..len]) {
            self.uncharge_root(new_root_record, pages);
            return Err(SharedAliasRunError::MappingPoolExhausted);
        }

        let mut order = [0_u16; SHARED_ALIAS_RUN_MAX];
        for (pos, slot) in order[..len].iter_mut().enumerate() {
            *slot = pos as u16;
        }
        if !strictly_ascending {
            for i in 1..len {
                let key_idx = order[i];
                let key_phys = requests[key_idx as usize].frame_phys;
                let mut j = i;
                while j > 0 && requests[order[j - 1] as usize].frame_phys > key_phys {
                    order[j] = order[j - 1];
                    j -= 1;
                }
                order[j] = key_idx;
            }
        }

        for pos in 0..len {
            let idx = order[pos] as usize;
            let req = requests[idx];
            let same_as_prev =
                pos > 0 && requests[order[pos - 1] as usize].frame_phys == req.frame_phys;
            let prev_kind = if same_as_prev {
                Some(tickets_out[order[pos - 1] as usize].kind)
            } else {
                None
            };
            match self.prepare_shared_alias_run_entry(
                owner_root,
                new_root,
                req,
                mapping_ids[pos],
                prev_kind,
            ) {
                Ok(ticket) => {
                    tickets_out[idx] = ticket;
                }
                Err(error) => {
                    self.release_mapping_run(&mapping_ids[pos..len]);
                    for undo_pos in (0..pos).rev() {
                        let undo_ticket = tickets_out[order[undo_pos] as usize];
                        if undo_ticket.owns_frame_lock {
                            self.cancel_shared_alias_inner(undo_ticket);
                        } else {
                            self.cancel_shared_alias_duplicate_head(undo_ticket);
                        }
                    }
                    self.uncharge_root(new_root_record, pages);
                    notify_cow_mappings_returned();
                    return Err(error);
                }
            }
        }

        Ok(())
    }

    fn prepare_shared_alias_run_entry(
        &self,
        owner_root: u64,
        new_root: u64,
        req: SharedAliasRequest,
        mapping_id: u32,
        already_locked_kind: Option<CowFrameKind>,
    ) -> Result<SharedAliasTicket, SharedAliasRunError> {
        let frame = self
            .record(req.frame_phys)
            .ok_or(SharedAliasRunError::InvalidFrameOwnership)?;
        let Some(mapping) = self.mapping(mapping_id) else {
            panic!(
                "claimed COW mapping {mapping_id} disappeared (root={new_root:#x} frame={:#x})",
                req.frame_phys
            );
        };

        let (kind, converted_exclusive, owns_frame_lock) =
            if let Some(locked_kind) = already_locked_kind {
                let backing = frame.shared_backing_identity.load(Ordering::Relaxed);
                let mode_ok = match req.mode {
                    SharedAliasMode::InheritShared => true,
                    SharedAliasMode::AnonymousFork => {
                        locked_kind == CowFrameKind::AnonymousFork && backing == 0
                    }
                    SharedAliasMode::Explicit {
                        kind,
                        backing_identity,
                    } => kind == locked_kind && backing == backing_identity,
                };
                if !mode_ok
                    || !self.shared_mapping_is_exact_locked(frame, owner_root, req.owner_va)
                {
                    return Err(SharedAliasRunError::InvalidFrameOwnership);
                }
                (locked_kind, false, false)
            } else {
                let (kind, backing_identity) = match req.mode {
                    SharedAliasMode::InheritShared => {
                        let role = frame.role.load(DESCRIPTOR_ACQUIRE);
                        let kind = match role {
                            ROLE_SHARED_ANONYMOUS_LIVE | ROLE_SHARED_ANONYMOUS_LOCKED => {
                                CowFrameKind::AnonymousFork
                            }
                            ROLE_SHARED_PRIVATE_FILE_LIVE | ROLE_SHARED_PRIVATE_FILE_LOCKED => {
                                CowFrameKind::PrivateFileSection
                            }
                            _ => return Err(SharedAliasRunError::InvalidFrameOwnership),
                        };
                        if !self.lock_shared(frame, kind, false) {
                            return Err(SharedAliasRunError::InvalidFrameOwnership);
                        }
                        if !self.shared_mapping_is_exact_locked(frame, owner_root, req.owner_va) {
                            frame
                                .role
                                .store(shared_live_role(kind), DESCRIPTOR_RELEASE);
                            return Err(SharedAliasRunError::InvalidFrameOwnership);
                        }
                        let packed = frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
                        let count = shared_count(packed);
                        let head = shared_head(packed);
                        let Some(next_count) = count.checked_add(1) else {
                            frame
                                .role
                                .store(shared_live_role(kind), DESCRIPTOR_RELEASE);
                            return Err(SharedAliasRunError::AliasCountOverflow);
                        };
                        mapping
                            .next
                            .store(pack_mapping_links(0, 0), Ordering::Relaxed);
                        mapping
                            .virtual_address
                            .store(pack_mapping_va(req.new_va, 1), Ordering::Relaxed);
                        let new_head = self.avl_insert_locked(
                            head,
                            mapping_id,
                            (new_root, req.new_va, mapping_id),
                        );
                        frame
                            .data_leaf_count_or_map_head
                            .store(pack_shared(next_count, new_head), Ordering::Relaxed);
                        return Ok(SharedAliasTicket {
                            frame_phys: req.frame_phys,
                            root_phys: new_root,
                            virtual_address: req.new_va,
                            mapping_id,
                            kind,
                            converted_exclusive: false,
                            owns_frame_lock: true,
                            bump_owner_root: Self::bump_owner(owner_root, kind, false, count),
                        });
                    }
                    SharedAliasMode::AnonymousFork => (CowFrameKind::AnonymousFork, 0),
                    SharedAliasMode::Explicit {
                        kind,
                        backing_identity,
                    } => (kind, backing_identity),
                };
                let live_role = shared_live_role(kind);
                let locked_role = shared_locked_role(kind);
                let role = frame.role.load(DESCRIPTOR_ACQUIRE);
                let converted = if matches!(
                    role,
                    ROLE_EXCLUSIVE_DATA_LIVE | ROLE_EXCLUSIVE_DATA_CLAIMED
                ) && frame.owner_or_table_head.load(Ordering::Relaxed)
                    == owner_root
                    && frame.next_or_virtual_address.load(Ordering::Relaxed) == req.owner_va
                {
                    let mut acquired = false;
                    for _ in 0..SHARED_LOCK_SPINS {
                        match frame.role.compare_exchange(
                            ROLE_EXCLUSIVE_DATA_LIVE,
                            locked_role,
                            DESCRIPTOR_ACQ_REL,
                            DESCRIPTOR_ACQUIRE,
                        ) {
                            Ok(_) => {
                                acquired = true;
                                break;
                            }
                            Err(ROLE_EXCLUSIVE_DATA_CLAIMED) => spin_loop(),
                            Err(_) => break,
                        }
                    }
                    if !acquired {
                        return Err(SharedAliasRunError::InvalidFrameOwnership);
                    }
                    if frame.shared_backing_identity.load(Ordering::Relaxed) != 0 {
                        frame
                            .role
                            .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
                        return Err(SharedAliasRunError::InvalidFrameOwnership);
                    }
                    frame
                        .data_leaf_count_or_map_head
                        .store(pack_shared(1, 0), Ordering::Relaxed);
                    frame
                        .shared_backing_identity
                        .store(backing_identity, Ordering::Relaxed);
                    true
                } else if role == live_role || role == locked_role {
                    if !self.lock_shared(frame, kind, false) {
                        return Err(SharedAliasRunError::InvalidFrameOwnership);
                    }
                    if frame.shared_backing_identity.load(Ordering::Relaxed) != backing_identity
                        || !self.shared_mapping_is_exact_locked(frame, owner_root, req.owner_va)
                    {
                        frame.role.store(live_role, DESCRIPTOR_RELEASE);
                        return Err(SharedAliasRunError::InvalidFrameOwnership);
                    }
                    false
                } else {
                    return Err(SharedAliasRunError::InvalidFrameOwnership);
                };
                (kind, converted, true)
            };

        let packed = frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
        let count = shared_count(packed);
        let head = shared_head(packed);
        let Some(next_count) = count.checked_add(1) else {
            if owns_frame_lock {
                if converted_exclusive {
                    frame
                        .data_leaf_count_or_map_head
                        .store(0, Ordering::Relaxed);
                    frame.shared_backing_identity.store(0, Ordering::Relaxed);
                    frame
                        .role
                        .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
                } else {
                    frame
                        .role
                        .store(shared_live_role(kind), DESCRIPTOR_RELEASE);
                }
            }
            return Err(SharedAliasRunError::AliasCountOverflow);
        };
        mapping
            .next
            .store(pack_mapping_links(0, 0), Ordering::Relaxed);
        mapping
            .virtual_address
            .store(pack_mapping_va(req.new_va, 1), Ordering::Relaxed);
        let new_head =
            self.avl_insert_locked(head, mapping_id, (new_root, req.new_va, mapping_id));
        frame
            .data_leaf_count_or_map_head
            .store(pack_shared(next_count, new_head), Ordering::Relaxed);
        Ok(SharedAliasTicket {
            frame_phys: req.frame_phys,
            root_phys: new_root,
            virtual_address: req.new_va,
            mapping_id,
            kind,
            converted_exclusive,
            owns_frame_lock,
            bump_owner_root: if owns_frame_lock {
                Self::bump_owner(owner_root, kind, converted_exclusive, count)
            } else {
                0
            },
        })
    }

    pub(super) fn publish_shared_alias_run(&self, tickets: &[SharedAliasTicket]) {
        let Some(first) = tickets.first() else {
            return;
        };
        let root_phys = first.root_phys;
        let Some(root) = self.verify_root(root_phys) else {
            panic!("shared alias root {root_phys:#x} disappeared");
        };
        for ticket in tickets {
            assert_eq!(ticket.root_phys, root_phys, "mixed roots in shared alias run");
            let Some(mapping) = self.mapping(ticket.mapping_id) else {
                panic!(
                    "shared alias mapping {} disappeared (root={root_phys:#x})",
                    ticket.mapping_id
                );
            };
            assert_eq!(
                mapping.root_and_state.compare_exchange(
                    ticket.root_phys | MAPPING_STATE_CLAIMED,
                    ticket.root_phys | MAPPING_STATE_LIVE,
                    DESCRIPTOR_RELEASE,
                    DESCRIPTOR_ACQUIRE,
                ),
                Ok(ticket.root_phys | MAPPING_STATE_CLAIMED)
            );
        }
        root.data_leaf_count_or_map_head
            .fetch_add(tickets.len() as u64, DESCRIPTOR_ACQ_REL);
        root.shared_backing_identity
            .fetch_add(tickets.len() as u64, DESCRIPTOR_ACQ_REL);
        let mut pending_owner = 0_u64;
        let mut pending_bump = 0_u64;
        for ticket in tickets {
            let owner = ticket.bump_owner_root;
            if owner == 0 {
                continue;
            }
            if owner == pending_owner {
                pending_bump += 1;
            } else {
                if pending_bump != 0 {
                    self.adjust_shared_leaves(pending_owner, pending_bump as i64);
                }
                pending_owner = owner;
                pending_bump = 1;
            }
        }
        if pending_bump != 0 {
            self.adjust_shared_leaves(pending_owner, pending_bump as i64);
        }
        for ticket in tickets {
            if ticket.owns_frame_lock {
                let Some(frame) = self.record(ticket.frame_phys) else {
                    panic!(
                        "shared alias frame {:#x} disappeared (root={root_phys:#x})",
                        ticket.frame_phys
                    );
                };
                assert_eq!(
                    frame
                        .role
                        .swap(shared_live_role(ticket.kind), DESCRIPTOR_RELEASE),
                    shared_locked_role(ticket.kind)
                );
            }
        }
    }

    pub(super) fn cancel_shared_alias_run(&self, tickets: &[SharedAliasTicket]) {
        let Some(first) = tickets.first() else {
            return;
        };
        let root_phys = first.root_phys;
        let Some(root) = self.verify_root(root_phys) else {
            panic!("missing alias root {root_phys:#x} during run cancel");
        };
        self.uncharge_root(root, tickets.len() as u64);
        for ticket in tickets {
            assert_eq!(ticket.root_phys, root_phys, "mixed roots in shared alias run");
            if !ticket.owns_frame_lock {
                self.cancel_shared_alias_duplicate_any(*ticket);
            }
        }
        for ticket in tickets {
            if ticket.owns_frame_lock {
                self.cancel_shared_alias_inner(*ticket);
            }
        }
        notify_cow_mappings_returned();
    }

    fn cancel_shared_alias_duplicate_head(&self, ticket: SharedAliasTicket) {
        self.cancel_shared_alias_duplicate_any(ticket);
    }

    fn cancel_shared_alias_duplicate_any(&self, ticket: SharedAliasTicket) {
        let Some(frame) = self.record(ticket.frame_phys) else {
            panic!(
                "cancelled shared alias frame {:#x} disappeared",
                ticket.frame_phys
            );
        };
        let packed = frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
        let count = shared_count(packed);
        let head = shared_head(packed);
        assert!(count >= 2);
        let new_head = self.avl_remove_locked(
            head,
            (ticket.root_phys, ticket.virtual_address, ticket.mapping_id),
        );
        frame
            .data_leaf_count_or_map_head
            .store(pack_shared(count - 1, new_head), Ordering::Relaxed);
        self.release_mapping_record(ticket.mapping_id);
    }

    pub(super) fn publish_shared_alias(&self, ticket: SharedAliasTicket) {
        let Some(root) = self.verify_root(ticket.root_phys) else {
            panic!("shared alias root {:#x} disappeared", ticket.root_phys);
        };
        let Some(frame) = self.record(ticket.frame_phys) else {
            panic!("shared alias frame {:#x} disappeared", ticket.frame_phys);
        };
        let Some(mapping) = self.mapping(ticket.mapping_id) else {
            panic!(
                "shared alias mapping {} disappeared (root={:#x})",
                ticket.mapping_id, ticket.root_phys
            );
        };
        assert_eq!(
            mapping.root_and_state.compare_exchange(
                ticket.root_phys | MAPPING_STATE_CLAIMED,
                ticket.root_phys | MAPPING_STATE_LIVE,
                DESCRIPTOR_RELEASE,
                DESCRIPTOR_ACQUIRE,
            ),
            Ok(ticket.root_phys | MAPPING_STATE_CLAIMED)
        );
        root.data_leaf_count_or_map_head
            .fetch_add(1, DESCRIPTOR_ACQ_REL);
        root.shared_backing_identity
            .fetch_add(1, DESCRIPTOR_ACQ_REL);
        self.adjust_shared_leaves(ticket.bump_owner_root, 1);
        assert_eq!(
            frame
                .role
                .swap(shared_live_role(ticket.kind), DESCRIPTOR_RELEASE),
            shared_locked_role(ticket.kind)
        );
    }

    pub(super) fn cancel_shared_alias(&self, ticket: SharedAliasTicket) {
        let Some(root) = self.verify_root(ticket.root_phys) else {
            panic!(
                "missing alias root {:#x} during single cancel",
                ticket.root_phys
            );
        };
        self.uncharge_root(root, 1);
        self.cancel_shared_alias_inner(ticket);
        notify_cow_mappings_returned();
    }

    fn cancel_shared_alias_inner(&self, ticket: SharedAliasTicket) {
        let Some(frame) = self.record(ticket.frame_phys) else {
            panic!(
                "cancelled shared alias frame {:#x} disappeared",
                ticket.frame_phys
            );
        };
        let packed = frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
        let count = shared_count(packed);
        let head = shared_head(packed);
        assert!(count >= 2);
        let new_head = self.avl_remove_locked(
            head,
            (ticket.root_phys, ticket.virtual_address, ticket.mapping_id),
        );
        if ticket.converted_exclusive {
            assert_eq!(count, 2);
            assert_eq!(new_head, 0);
            frame
                .data_leaf_count_or_map_head
                .store(0, Ordering::Relaxed);
            frame.shared_backing_identity.store(0, Ordering::Relaxed);
            frame
                .role
                .store(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE);
        } else {
            frame
                .data_leaf_count_or_map_head
                .store(pack_shared(count - 1, new_head), Ordering::Relaxed);
            frame
                .role
                .store(shared_live_role(ticket.kind), DESCRIPTOR_RELEASE);
        }
        self.release_mapping_record(ticket.mapping_id);
    }

    pub(super) fn rollback_shared_alias(&self, ticket: SharedAliasTicket) -> bool {
        let Some(root) = self.verify_root(ticket.root_phys) else {
            return false;
        };
        let Some(frame) = self.record(ticket.frame_phys) else {
            return false;
        };
        if !self.lock_shared(frame, ticket.kind, false) {
            return false;
        }
        let current =
            self.find_shared_mapping_locked(frame, ticket.root_phys, ticket.virtual_address);
        if current == Some(0) && !ticket.converted_exclusive {
            let released = self.release_locked_shared_deferred(
                frame,
                ticket.root_phys,
                ticket.virtual_address,
                ticket.kind,
            );
            if released.is_some() {
                self.decrement_root_data_count_with(root);
            }
            return released == Some(DataLeafRelease::FrameRetained);
        }
        if current != Some(ticket.mapping_id) {
            frame
                .role
                .store(shared_live_role(ticket.kind), DESCRIPTOR_RELEASE);
            return false;
        }
        let Some(mapping) = self.mapping(ticket.mapping_id) else {
            panic!(
                "rolled-back shared alias mapping {} disappeared",
                ticket.mapping_id
            );
        };
        if mapping
            .root_and_state
            .compare_exchange(
                ticket.root_phys | MAPPING_STATE_LIVE,
                ticket.root_phys | MAPPING_STATE_REPLACING,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            )
            .is_err()
        {
            frame
                .role
                .store(shared_live_role(ticket.kind), DESCRIPTOR_RELEASE);
            return false;
        }
        let result = self.remove_shared_mapping_locked(
            frame,
            ticket.root_phys,
            ticket.virtual_address,
            ticket.mapping_id,
            ticket.kind,
            !ticket.converted_exclusive,
        );
        assert_eq!(result, DataLeafRelease::FrameRetained);
        self.decrement_root_data_count_with(root);
        if ticket.converted_exclusive {
            assert_eq!(
                shared_count(frame.data_leaf_count_or_map_head.load(Ordering::Relaxed)),
                1
            );
            if ticket.kind == CowFrameKind::PrivateFileSection {
                let survivor = frame.owner_or_table_head.load(Ordering::Relaxed);
                self.adjust_shared_leaves(survivor, -1);
            }
            frame
                .data_leaf_count_or_map_head
                .store(0, Ordering::Relaxed);
            frame.shared_backing_identity.store(0, Ordering::Relaxed);
            assert_eq!(
                frame
                    .role
                    .swap(ROLE_EXCLUSIVE_DATA_LIVE, DESCRIPTOR_RELEASE),
                shared_locked_role(ticket.kind)
            );
        }
        notify_cow_mappings_returned();
        true
    }

    pub(super) fn release_locked_shared_deferred(
        &self,
        frame: &FrameDescriptorRecord,
        root_phys: u64,
        va: u64,
        kind: CowFrameKind,
    ) -> Option<DataLeafRelease> {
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
        Some(self.remove_shared_mapping_locked(frame, root_phys, va, mapping_id, kind, true))
    }

    pub(super) fn remove_shared_mapping_locked(
        &self,
        frame: &FrameDescriptorRecord,
        root_phys: u64,
        va: u64,
        mapping_id: u32,
        kind: CowFrameKind,
        unlock: bool,
    ) -> DataLeafRelease {
        let packed = frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
        let count = shared_count(packed);
        let head = shared_head(packed);
        assert!(count != 0, "shared mapping count underflow");
        if kind == CowFrameKind::PrivateFileSection || count >= 2 {
            self.adjust_shared_leaves(root_phys, -1);
        }
        if kind == CowFrameKind::AnonymousFork && count == 2 {
            let survivor = if mapping_id == 0 {
                self.mapping(head)
                    .map(|m| m.root_and_state.load(DESCRIPTOR_ACQUIRE) & !MAPPING_STATE_MASK)
                    .unwrap_or(0)
            } else {
                frame.owner_or_table_head.load(Ordering::Relaxed)
            };
            self.adjust_shared_leaves(survivor, -1);
        }
        if mapping_id == 0 {
            assert_eq!(frame.owner_or_table_head.load(Ordering::Relaxed), root_phys);
            assert_eq!(frame.next_or_virtual_address.load(Ordering::Relaxed), va);
            if count == 1 {
                self.clear_shared_frame(frame);
                return DataLeafRelease::FrameReusable;
            }
            let Some(promoted) = self.mapping(head) else {
                panic!("shared primary promotion lost its head record {head}");
            };
            let promoted_root_state = promoted.root_and_state.load(DESCRIPTOR_ACQUIRE);
            assert_eq!(promoted_root_state & MAPPING_STATE_MASK, MAPPING_STATE_LIVE);
            let promoted_root = promoted_root_state & !MAPPING_STATE_MASK;
            let promoted_va = mapping_va(promoted.virtual_address.load(Ordering::Relaxed));
            let new_head = self.avl_remove_locked(head, (promoted_root, promoted_va, head));
            frame
                .owner_or_table_head
                .store(promoted_root, Ordering::Relaxed);
            frame
                .next_or_virtual_address
                .store(promoted_va, Ordering::Relaxed);
            frame
                .data_leaf_count_or_map_head
                .store(pack_shared(count - 1, new_head), Ordering::Relaxed);
            self.release_mapping_record(head);
        } else {
            let new_head = self.avl_remove_locked(head, (root_phys, va, mapping_id));
            frame
                .data_leaf_count_or_map_head
                .store(pack_shared(count - 1, new_head), Ordering::Relaxed);
            self.release_mapping_record(mapping_id);
        }
        if unlock {
            frame.role.store(shared_live_role(kind), DESCRIPTOR_RELEASE);
        }
        DataLeafRelease::FrameRetained
    }

    pub(super) fn shared_mapping_is_exact_locked(
        &self,
        frame: &FrameDescriptorRecord,
        root_phys: u64,
        va: u64,
    ) -> bool {
        self.find_shared_mapping_locked(frame, root_phys, va)
            .is_some()
    }

    pub(super) fn find_shared_mapping_locked(
        &self,
        frame: &FrameDescriptorRecord,
        root_phys: u64,
        va: u64,
    ) -> Option<u32> {
        if frame.owner_or_table_head.load(Ordering::Relaxed) == root_phys
            && frame.next_or_virtual_address.load(Ordering::Relaxed) == va
        {
            return Some(0);
        }
        let head = shared_head(frame.data_leaf_count_or_map_head.load(Ordering::Relaxed));
        let mut current = head;
        let mut depth = 0_usize;
        while current != 0 {
            depth += 1;
            if depth > AVL_MAX_HEIGHT {
                return None;
            }
            let mapping = self.mapping(current)?;
            let root_state = mapping.root_and_state.load(DESCRIPTOR_ACQUIRE);
            let node_root = root_state & !MAPPING_STATE_MASK;
            let node_va = mapping_va(mapping.virtual_address.load(Ordering::Relaxed));
            match (root_phys, va).cmp(&(node_root, node_va)) {
                core::cmp::Ordering::Less => {
                    current = mapping_left(mapping.next.load(Ordering::Relaxed));
                }
                core::cmp::Ordering::Greater => {
                    current = mapping_right(mapping.next.load(Ordering::Relaxed));
                }
                core::cmp::Ordering::Equal => {
                    let state = root_state & MAPPING_STATE_MASK;
                    if state == MAPPING_STATE_LIVE || state == MAPPING_STATE_REPLACING {
                        return Some(current);
                    }
                    return self.find_equal_live_mapping_locked(head, root_phys, va);
                }
            }
        }
        None
    }

    fn find_equal_live_mapping_locked(
        &self,
        head: u32,
        root_phys: u64,
        va: u64,
    ) -> Option<u32> {
        let mut stack = [0_u32; AVL_MAX_HEIGHT];
        let mut sp = 0_usize;
        let mut cur = head;
        while cur != 0 {
            let mapping = self.mapping(cur)?;
            let node_root = mapping.root_and_state.load(DESCRIPTOR_ACQUIRE) & !MAPPING_STATE_MASK;
            let node_va = mapping_va(mapping.virtual_address.load(Ordering::Relaxed));
            if (node_root, node_va) >= (root_phys, va) {
                if sp >= AVL_MAX_HEIGHT {
                    return None;
                }
                stack[sp] = cur;
                sp += 1;
                cur = mapping_left(mapping.next.load(Ordering::Relaxed));
            } else {
                cur = mapping_right(mapping.next.load(Ordering::Relaxed));
            }
        }
        while sp > 0 {
            sp -= 1;
            let id = stack[sp];
            let mapping = self.mapping(id)?;
            let root_state = mapping.root_and_state.load(DESCRIPTOR_ACQUIRE);
            let node_root = root_state & !MAPPING_STATE_MASK;
            let node_va = mapping_va(mapping.virtual_address.load(Ordering::Relaxed));
            if (node_root, node_va) != (root_phys, va) {
                break;
            }
            let state = root_state & MAPPING_STATE_MASK;
            if state == MAPPING_STATE_LIVE || state == MAPPING_STATE_REPLACING {
                return Some(id);
            }
            let mut next = mapping_right(mapping.next.load(Ordering::Relaxed));
            while next != 0 {
                if sp >= AVL_MAX_HEIGHT {
                    return None;
                }
                stack[sp] = next;
                sp += 1;
                next = mapping_left(self.mapping(next)?.next.load(Ordering::Relaxed));
            }
        }
        None
    }

    pub(super) fn lock_shared(
        &self,
        frame: &FrameDescriptorRecord,
        kind: CowFrameKind,
        try_only: bool,
    ) -> bool {
        let live = shared_live_role(kind);
        let locked = shared_locked_role(kind);
        let attempts = if try_only { 1 } else { SHARED_LOCK_SPINS };
        for _ in 0..attempts {
            match frame
                .role
                .compare_exchange(live, locked, DESCRIPTOR_ACQ_REL, DESCRIPTOR_ACQUIRE)
            {
                Ok(_) => return true,
                Err(observed) if observed == locked => spin_loop(),
                Err(_) => return false,
            }
        }
        false
    }

    fn clear_shared_frame(&self, frame: &FrameDescriptorRecord) {
        frame.owner_or_table_head.store(0, Ordering::Relaxed);
        frame.next_or_virtual_address.store(0, Ordering::Relaxed);
        frame
            .data_leaf_count_or_map_head
            .store(0, Ordering::Relaxed);
        frame.shared_backing_identity.store(0, Ordering::Relaxed);
        frame.role.store(ROLE_FREE, DESCRIPTOR_RELEASE);
    }
}
