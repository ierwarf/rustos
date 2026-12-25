//! Root lifecycle, lazy page-table intrusive lists, charge-group binding,
//! and per-root shared-leaf census tracking for `FrameDescriptorLedger`.
//!
//! - **Owner:** `kernel-mm::phys::frame_descriptor_ledger` owns every root
//!   role transition, lazy-table list link, and charge/census conservation.
//! - **Boundary:** `root_phys` and `table_phys` must address valid descriptor
//!   entries; table claims bill `kmem_charge::Class::PageTable` before role
//!   CAS and refund on cancel/pop/remove.
//! - **Lifecycle:** `register_root` -> `claim_table`/`publish_table` (or
//!   `cancel_table`) -> `remove_table`/`pop_table` -> `unregister_root`.
//! - **Concurrency:** `publish_table` CAS-pushes onto `owner_or_table_head`;
//!   `pop_table` runs only during exclusive retirement; `remove_table` requires
//!   externally serialized removals while tolerating concurrent pushes.
//! - **Failure:** Unusable root/table or quota refusal returns `TableClaim`
//!   without mutating the descriptor; corrupted live metadata panics with
//!   identifying addresses.
//! - **Forbidden:** No allocation or sleepable lock inside descriptor updates,
//!   no retiring a root with live tables or data leaves, and no silent charge
//!   leak or underflow.
//! - **Evidence:** `PageTableMapTransaction`, `memory-charge-conservation`, and
//!   `frame_descriptor_ledger::tests`.

use core::sync::atomic::Ordering;

use super::{
    CowFrameKind, DESCRIPTOR_ACQ_REL, DESCRIPTOR_ACQUIRE, DESCRIPTOR_RELEASE, DataLeafCensus,
    FrameDescriptorLedger, FrameDescriptorRecord, PAGE_SIZE, ROLE_FREE, ROLE_LAZY_TABLE,
    ROLE_ROOT, TableClaim, charge, kmem_charge, pack_table_head, table_head_count, table_head_pfn,
};

impl FrameDescriptorLedger {
    pub(super) fn register_root(&self, root_phys: u64) {
        let Some(root) = self.record(root_phys) else {
            panic!("new address-space root {root_phys:#x} is outside frame descriptors");
        };
        assert_eq!(root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE), 0);
        assert_eq!(root.next_or_virtual_address.load(Ordering::Relaxed), 0);
        assert_eq!(root.data_leaf_count_or_map_head.load(DESCRIPTOR_ACQUIRE), 0);
        assert_eq!(root.shared_backing_identity.load(Ordering::Relaxed), 0);
        assert_eq!(
            root.role.compare_exchange(
                ROLE_FREE,
                ROLE_ROOT,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE
            ),
            Ok(ROLE_FREE),
            "reused root retained frame-descriptor state"
        );
    }

    pub(super) fn verify_root(&self, root_phys: u64) -> Option<&FrameDescriptorRecord> {
        let root = self.record(root_phys)?;
        (root.role.load(DESCRIPTOR_ACQUIRE) == ROLE_ROOT).then_some(root)
    }

    pub(super) fn unregister_root(&self, root_phys: u64) {
        let Some(root) = self.verify_root(root_phys) else {
            panic!("retired root {root_phys:#x} lost its frame-descriptor identity");
        };
        assert_eq!(root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE), 0);
        assert_eq!(
            root.data_leaf_count_or_map_head.load(DESCRIPTOR_ACQUIRE),
            0,
            "retired root still owns data leaves"
        );
        debug_assert_eq!(root.shared_backing_identity.load(Ordering::Relaxed), 0);
        root.shared_backing_identity.store(0, Ordering::Relaxed);
        if let Some(group) = Self::root_group(root) {
            kmem_charge::uncharge(kmem_charge::Class::PageTable, group, PAGE_SIZE);
        }
        root.next_or_virtual_address.store(0, Ordering::Relaxed);
        assert_eq!(
            root.role.compare_exchange(
                ROLE_ROOT,
                ROLE_FREE,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE
            ),
            Ok(ROLE_ROOT)
        );
    }

    pub(super) fn claim_table(&self, root_phys: u64, table_phys: u64) -> TableClaim {
        if root_phys == 0 || root_phys == table_phys {
            return TableClaim::Invalid;
        }
        let Some(root) = self.verify_root(root_phys) else {
            return TableClaim::Invalid;
        };
        let Some(table) = self.record(table_phys) else {
            return TableClaim::Invalid;
        };
        let group = Self::root_group(root);
        if let Some(group) = group
            && !kmem_charge::try_charge(kmem_charge::Class::PageTable, group, PAGE_SIZE)
        {
            return TableClaim::Quota;
        }
        if table
            .role
            .compare_exchange(
                ROLE_FREE,
                ROLE_LAZY_TABLE,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            )
            .is_err()
        {
            if let Some(group) = group {
                kmem_charge::uncharge(kmem_charge::Class::PageTable, group, PAGE_SIZE);
            }
            return TableClaim::Invalid;
        }
        table
            .owner_or_table_head
            .store(root_phys, Ordering::Relaxed);
        TableClaim::Claimed
    }

    pub(super) fn publish_table(&self, root_phys: u64, table_phys: u64) {
        let Some(root) = self.verify_root(root_phys) else {
            panic!("missing table root {root_phys:#x} for table {table_phys:#x}");
        };
        let Some(table) = self.record(table_phys) else {
            panic!("lazy table {table_phys:#x} is outside frame descriptors");
        };
        assert_eq!(table.role.load(DESCRIPTOR_ACQUIRE), ROLE_LAZY_TABLE);
        assert_eq!(table.owner_or_table_head.load(Ordering::Relaxed), root_phys);
        let Ok(table_pfn) = u32::try_from(table_phys / PAGE_SIZE) else {
            panic!("lazy-table frame index overflow: table_phys={table_phys:#x}");
        };
        let mut packed = root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE);
        loop {
            let head_phys = u64::from(table_head_pfn(packed)) * PAGE_SIZE;
            let Some(next_count) = table_head_count(packed).checked_add(1) else {
                panic!("lazy-table count overflow: root={root_phys:#x} table={table_phys:#x}");
            };
            table
                .next_or_virtual_address
                .store(head_phys, Ordering::Relaxed);
            match root.owner_or_table_head.compare_exchange_weak(
                packed,
                pack_table_head(next_count, table_pfn),
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            ) {
                Ok(_) => return,
                Err(observed) => packed = observed,
            }
        }
    }

    pub(super) fn cancel_table(&self, root_phys: u64, table_phys: u64) {
        let Some(table) = self.record(table_phys) else {
            panic!("cancelled lazy table {table_phys:#x} is outside frame descriptors");
        };
        assert_eq!(table.owner_or_table_head.load(Ordering::Relaxed), root_phys);
        assert_eq!(table.next_or_virtual_address.load(Ordering::Relaxed), 0);
        table.owner_or_table_head.store(0, Ordering::Relaxed);
        assert_eq!(
            table.role.compare_exchange(
                ROLE_LAZY_TABLE,
                ROLE_FREE,
                DESCRIPTOR_RELEASE,
                DESCRIPTOR_ACQUIRE,
            ),
            Ok(ROLE_LAZY_TABLE),
            "only an unpublished table claim may be cancelled"
        );
        self.refund_tables(root_phys, 1);
    }

    pub(super) fn refund_tables(&self, root_phys: u64, tables: u64) {
        if let Some(group) = self.verify_root(root_phys).and_then(Self::root_group) {
            kmem_charge::uncharge(kmem_charge::Class::PageTable, group, tables * PAGE_SIZE);
        }
    }

    pub(super) fn table_count(&self, root_phys: u64) -> usize {
        let Some(root) = self.verify_root(root_phys) else {
            panic!("retired root {root_phys:#x} is outside frame descriptors");
        };
        table_head_count(root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE)) as usize
    }

    #[cfg(test)]
    pub(super) fn walk_table_count(&self, root_phys: u64) -> usize {
        let root = self
            .verify_root(root_phys)
            .expect("retired root is outside frame descriptors");
        let maximum = self.frame_count.load(DESCRIPTOR_ACQUIRE);
        let mut current =
            u64::from(table_head_pfn(root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE)))
                * PAGE_SIZE;
        let mut count = 0;
        while current != 0 {
            assert!(count < maximum, "frame-descriptor table cycle");
            let table = self
                .record(current)
                .expect("table descriptor points outside metadata");
            current = table.next_or_virtual_address.load(Ordering::Relaxed);
            count += 1;
        }
        count
    }

    pub(super) fn table_is_owned(&self, root_phys: u64, table_phys: u64) -> bool {
        self.record(table_phys).is_some_and(|table| {
            table.role.load(DESCRIPTOR_ACQUIRE) == ROLE_LAZY_TABLE
                && table.owner_or_table_head.load(Ordering::Relaxed) == root_phys
        })
    }

    pub(super) fn pop_table(&self, root_phys: u64) -> Option<u64> {
        let Some(root) = self.verify_root(root_phys) else {
            panic!("retired root {root_phys:#x} is outside frame descriptors");
        };
        let packed = root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE);
        let head_pfn = table_head_pfn(packed);
        if head_pfn == 0 {
            assert_eq!(
                table_head_count(packed),
                0,
                "empty lazy-table list retained a nonzero count"
            );
            return None;
        }
        let count = table_head_count(packed);
        assert!(count != 0, "nonempty lazy-table list lost its count");
        let current = u64::from(head_pfn) * PAGE_SIZE;
        let Some(table) = self.record(current) else {
            panic!("table descriptor {current:#x} points outside metadata (root={root_phys:#x})");
        };
        assert_eq!(table.role.load(DESCRIPTOR_ACQUIRE), ROLE_LAZY_TABLE);
        assert_eq!(table.owner_or_table_head.load(Ordering::Relaxed), root_phys);
        let next = table.next_or_virtual_address.swap(0, DESCRIPTOR_ACQ_REL);
        let Ok(next_pfn) = u32::try_from(next / PAGE_SIZE) else {
            panic!("next lazy-table frame index overflow: next={next:#x} root={root_phys:#x}");
        };
        assert_eq!(
            root.owner_or_table_head.compare_exchange(
                packed,
                pack_table_head(count - 1, next_pfn),
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE
            ),
            Ok(packed),
            "retiring root published a table during retirement"
        );
        table.owner_or_table_head.store(0, Ordering::Relaxed);
        table.role.store(ROLE_FREE, DESCRIPTOR_RELEASE);
        self.refund_tables(root_phys, 1);
        Some(current)
    }

    pub(super) fn remove_table(&self, root_phys: u64, table_phys: u64) -> bool {
        let Some(root) = self.verify_root(root_phys) else {
            return false;
        };
        let Some(table) = self.record(table_phys) else {
            return false;
        };
        if table.role.load(DESCRIPTOR_ACQUIRE) != ROLE_LAZY_TABLE
            || table.owner_or_table_head.load(Ordering::Relaxed) != root_phys
        {
            return false;
        }
        let Ok(target_pfn) = u32::try_from(table_phys / PAGE_SIZE) else {
            return false;
        };
        if target_pfn == 0 {
            return false;
        }
        let maximum = self.frame_count.load(DESCRIPTOR_ACQUIRE);
        loop {
            let packed = root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE);
            let head_pfn = table_head_pfn(packed);
            if head_pfn == 0 {
                return false;
            }
            if head_pfn == target_pfn {
                let count = table_head_count(packed);
                assert!(count != 0, "nonempty lazy-table list lost its count");
                let next = table.next_or_virtual_address.load(Ordering::Relaxed);
                let Ok(next_pfn) = u32::try_from(next / PAGE_SIZE) else {
                    panic!(
                        "next lazy-table frame index overflow: next={next:#x} root={root_phys:#x}"
                    );
                };
                // ORDERING: AcqRel unlinks the head atomically with its count;
                // Acquire retries observe any concurrent `publish_table` push.
                if root
                    .owner_or_table_head
                    .compare_exchange(
                        packed,
                        pack_table_head(count - 1, next_pfn),
                        DESCRIPTOR_ACQ_REL,
                        DESCRIPTOR_ACQUIRE,
                    )
                    .is_ok()
                {
                    break;
                }
                continue;
            }
            let mut prev_phys = u64::from(head_pfn) * PAGE_SIZE;
            let mut steps = 0usize;
            loop {
                assert!(steps < maximum, "frame-descriptor table cycle");
                let Some(prev) = self.record(prev_phys) else {
                    panic!(
                        "table descriptor {prev_phys:#x} points outside metadata (root={root_phys:#x})"
                    );
                };
                let next_phys = prev.next_or_virtual_address.load(Ordering::Relaxed);
                if next_phys == 0 {
                    return false;
                }
                if next_phys == table_phys {
                    let after = table.next_or_virtual_address.load(Ordering::Relaxed);
                    // ORDERING: Release publishes the bypassed link before the
                    // count drops and before `table` returns to `ROLE_FREE`.
                    prev.next_or_virtual_address
                        .store(after, DESCRIPTOR_RELEASE);
                    let mut count_packed = root.owner_or_table_head.load(DESCRIPTOR_ACQUIRE);
                    loop {
                        let count = table_head_count(count_packed);
                        assert!(count != 0, "nonempty lazy-table list lost its count");
                        let cur_head = table_head_pfn(count_packed);
                        match root.owner_or_table_head.compare_exchange_weak(
                            count_packed,
                            pack_table_head(count - 1, cur_head),
                            DESCRIPTOR_ACQ_REL,
                            DESCRIPTOR_ACQUIRE,
                        ) {
                            Ok(_) => break,
                            Err(observed) => count_packed = observed,
                        }
                    }
                    break;
                }
                prev_phys = next_phys;
                steps += 1;
            }
            break;
        }
        table.next_or_virtual_address.store(0, Ordering::Relaxed);
        table.owner_or_table_head.store(0, Ordering::Relaxed);
        table.role.store(ROLE_FREE, DESCRIPTOR_RELEASE);
        self.refund_tables(root_phys, 1);
        true
    }

    pub(super) fn root_group(root: &FrameDescriptorRecord) -> Option<usize> {
        let word = root.next_or_virtual_address.load(Ordering::Relaxed);
        word.checked_sub(1).map(|group| group as usize)
    }

    pub(super) fn try_charge_root(&self, root_phys: u64, pages: u64) -> bool {
        self.verify_root(root_phys)
            .and_then(Self::root_group)
            .is_none_or(|group| charge::try_charge(group, pages))
    }

    pub(super) fn uncharge_root(&self, root: &FrameDescriptorRecord, pages: u64) {
        if let Some(group) = Self::root_group(root) {
            charge::uncharge(group, pages);
        }
    }

    pub(super) fn bind_charge(&self, root_phys: u64, group: usize) -> bool {
        let Some(root) = self.verify_root(root_phys) else {
            return false;
        };
        let held = root.data_leaf_count_or_map_head.load(DESCRIPTOR_ACQUIRE);
        if !charge::try_charge(group, held) {
            return false;
        }
        if root
            .next_or_virtual_address
            .compare_exchange(0, group as u64 + 1, DESCRIPTOR_ACQ_REL, DESCRIPTOR_ACQUIRE)
            .is_err()
        {
            charge::uncharge(group, held);
            return false;
        }
        let tables = 1 + self.table_count(root_phys) as u64;
        kmem_charge::charge_forced(kmem_charge::Class::PageTable, group, tables * PAGE_SIZE);
        true
    }

    pub(super) fn root_admits(&self, root_phys: u64, pages: u64) -> bool {
        self.verify_root(root_phys)
            .and_then(Self::root_group)
            .is_none_or(|group| charge::would_admit(group, pages))
    }

    #[cfg(test)]
    pub(super) fn decrement_root_data_count(&self, root_phys: u64) {
        let root = self
            .verify_root(root_phys)
            .expect("COW mapping root disappeared");
        self.decrement_root_data_count_with(root);
    }

    pub(super) fn leaf_census(&self, root_phys: u64) -> Option<DataLeafCensus> {
        let root = self.verify_root(root_phys)?;
        let mapped = root.data_leaf_count_or_map_head.load(DESCRIPTOR_ACQUIRE);
        let shared = root.shared_backing_identity.load(DESCRIPTOR_ACQUIRE);
        Some(DataLeafCensus { mapped, shared })
    }

    pub(super) fn bump_owner(
        owner_root: u64,
        kind: CowFrameKind,
        converted: bool,
        count_before: u32,
    ) -> u64 {
        let owner_turns_shared =
            converted || (kind == CowFrameKind::AnonymousFork && count_before == 1);
        if owner_turns_shared { owner_root } else { 0 }
    }

    pub(super) fn adjust_shared_leaves(&self, root_phys: u64, delta: i64) {
        if root_phys == 0 {
            return;
        }
        let Some(root) = self.verify_root(root_phys) else {
            return;
        };
        if delta >= 0 {
            root.shared_backing_identity
                .fetch_add(delta as u64, DESCRIPTOR_ACQ_REL);
        } else {
            let sub = delta.unsigned_abs();
            let result = root.shared_backing_identity.fetch_update(
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
                |value| Some(value.saturating_sub(sub)),
            );
            debug_assert!(
                matches!(result, Ok(v) if v >= sub),
                "shared-leaf count underflow"
            );
        }
    }

    pub(super) fn settle_released_data_leaves_with(
        &self,
        root: &FrameDescriptorRecord,
        released: u64,
    ) {
        if released == 0 {
            return;
        }
        let previous = root
            .data_leaf_count_or_map_head
            .fetch_sub(released, DESCRIPTOR_ACQ_REL);
        assert!(previous >= released, "data-leaf root count underflow");
        self.uncharge_root(root, released);
    }

    pub(super) fn settle_released_data_leaves(&self, root_phys: u64, released: u64) {
        if released == 0 {
            return;
        }
        let Some(root) = self.verify_root(root_phys) else {
            panic!("released data-leaf root {root_phys:#x} disappeared (released={released})");
        };
        self.settle_released_data_leaves_with(root, released);
    }

    pub(super) fn decrement_root_data_count_with(&self, root: &FrameDescriptorRecord) {
        self.settle_released_data_leaves_with(root, 1);
    }
}
