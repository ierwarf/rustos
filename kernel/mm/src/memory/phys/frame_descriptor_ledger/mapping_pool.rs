//! Lock-free COW mapping record pool (growable Treiber stack) and intrusive
//! AVL tree balancing for per-frame shared-alias sets.
//!
//! - **Owner:** `kernel-mm::phys::frame_descriptor_ledger` owns mapping-record
//!   allocation/reclaim and AVL tree structural invariants.
//! - **Boundary:** `grow_mapping_pool` is the only allocating entry point and
//!   runs strictly outside fork/mutation locks; every AVL operation runs under
//!   its owning frame's locked shared role.
//! - **Lifecycle:** Free node -> `claim_mapping`/`claim_mapping_run`
//!   (`CLAIMED`) -> inserted into frame AVL -> removed -> released once back
//!   to `free_mapping_head`.
//! - **Concurrency:** Generation-tagged `free_mapping_head` handles ABA on
//!   single and batched Treiber pops/pushes; AVL trees never race across CPUs
//!   because the parent frame role lock serializes them.
//! - **Failure:** Empty pool returns `None`/`false` without mutation; any
//!   in-tree mapping ID escaping the pool panics fail-stop with the ID.
//! - **Forbidden:** No allocation in claim/release/AVL helpers, no recursion
//!   in production AVL paths, and no panicking wrap on the ABA tag.
//! - **Evidence:** `CowFrameLifecycle` and `frame_descriptor_ledger::tests`.

use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    AVL_MAX_HEIGHT, CowMappingRecord, DESCRIPTOR_ACQ_REL, DESCRIPTOR_ACQUIRE, DESCRIPTOR_RELEASE,
    FrameDescriptorLedger, GROWTH_RECORDS, MAPPING_STATE_CLAIMED, MAPPING_STATE_FREE,
    MAPPING_STATE_MASK, MappingGrowth, free_head_generation, free_head_id, mapping_height,
    mapping_left, mapping_right, mapping_va, pack_free_head, pack_mapping_links, pack_mapping_va,
    prepend_chain,
};
#[cfg(test)]
use super::{shared_count, shared_head};

impl FrameDescriptorLedger {
    pub(super) fn grow_mapping_pool(&self) -> MappingGrowth {
        use alloc::vec::Vec;
        let boot_count = self.mapping_count.load(DESCRIPTOR_ACQUIRE);
        if boot_count == 0 {
            return MappingGrowth::Unavailable;
        }
        self.growth.try_grow(|slot| {
            let first = boot_count + slot * GROWTH_RECORDS + 1;
            let Ok(last) = u32::try_from(first + GROWTH_RECORDS - 1) else {
                return false;
            };
            let first = first as u32;
            let mut nodes = Vec::new();
            if nodes.try_reserve_exact(GROWTH_RECORDS).is_err() {
                return false;
            }
            for id in first..=last {
                nodes.push(CowMappingRecord {
                    root_and_state: AtomicU64::new(MAPPING_STATE_FREE),
                    virtual_address: AtomicU64::new(0),
                    next: AtomicU64::new(if id == last { 0 } else { u64::from(id) + 1 }),
                });
            }
            let nodes: &[CowMappingRecord] = nodes.leak();
            self.growth.publish(slot, nodes.as_ptr().cast_mut());
            prepend_chain(
                &self.free_mapping_head,
                &nodes[GROWTH_RECORDS - 1].next,
                first,
                free_head_id,
                |head, id| pack_free_head(free_head_generation(head).wrapping_add(1), id),
            );
            true
        })
    }

    #[inline]
    fn avl_node_key(&self, id: u32) -> (u64, u64, u32) {
        let Some(mapping) = self.mapping(id) else {
            panic!("shared mapping id {id} escaped pool");
        };
        let root = mapping.root_and_state.load(DESCRIPTOR_ACQUIRE) & !MAPPING_STATE_MASK;
        let va = mapping_va(mapping.virtual_address.load(Ordering::Relaxed));
        (root, va, id)
    }

    #[inline]
    fn avl_node_height(&self, id: u32) -> i32 {
        if id == 0 {
            return 0;
        }
        let Some(mapping) = self.mapping(id) else {
            panic!("shared mapping id {id} escaped pool");
        };
        mapping_height(mapping.virtual_address.load(Ordering::Relaxed)) as i32
    }

    #[inline]
    fn avl_update_height(&self, id: u32) {
        let Some(mapping) = self.mapping(id) else {
            panic!("shared mapping id {id} escaped pool");
        };
        let links = mapping.next.load(Ordering::Relaxed);
        let lh = self.avl_node_height(mapping_left(links));
        let rh = self.avl_node_height(mapping_right(links));
        let h = (1 + lh.max(rh)) as u8;
        let va = mapping_va(mapping.virtual_address.load(Ordering::Relaxed));
        mapping
            .virtual_address
            .store(pack_mapping_va(va, h), Ordering::Relaxed);
    }

    #[inline]
    fn avl_set_child(&self, parent: u32, is_right: bool, child: u32) {
        let Some(mapping) = self.mapping(parent) else {
            panic!("shared mapping parent {parent} escaped pool");
        };
        let links = mapping.next.load(Ordering::Relaxed);
        let updated = if is_right {
            pack_mapping_links(mapping_left(links), child)
        } else {
            pack_mapping_links(child, mapping_right(links))
        };
        mapping.next.store(updated, Ordering::Relaxed);
    }

    fn avl_rotate_left(&self, x: u32) -> u32 {
        let Some(xm) = self.mapping(x) else {
            panic!("shared mapping {x} escaped pool");
        };
        let x_links = xm.next.load(Ordering::Relaxed);
        let y = mapping_right(x_links);
        let Some(ym) = self.mapping(y) else {
            panic!("shared mapping right child {y} escaped pool (parent={x})");
        };
        let y_links = ym.next.load(Ordering::Relaxed);
        let t2 = mapping_left(y_links);
        xm.next
            .store(pack_mapping_links(mapping_left(x_links), t2), Ordering::Relaxed);
        ym.next
            .store(pack_mapping_links(x, mapping_right(y_links)), Ordering::Relaxed);
        self.avl_update_height(x);
        self.avl_update_height(y);
        y
    }

    fn avl_rotate_right(&self, y: u32) -> u32 {
        let Some(ym) = self.mapping(y) else {
            panic!("shared mapping {y} escaped pool");
        };
        let y_links = ym.next.load(Ordering::Relaxed);
        let x = mapping_left(y_links);
        let Some(xm) = self.mapping(x) else {
            panic!("shared mapping left child {x} escaped pool (parent={y})");
        };
        let x_links = xm.next.load(Ordering::Relaxed);
        let t2 = mapping_right(x_links);
        ym.next
            .store(pack_mapping_links(t2, mapping_right(y_links)), Ordering::Relaxed);
        xm.next
            .store(pack_mapping_links(mapping_left(x_links), y), Ordering::Relaxed);
        self.avl_update_height(y);
        self.avl_update_height(x);
        x
    }

    fn avl_rebalance(&self, id: u32) -> u32 {
        self.avl_update_height(id);
        let Some(mapping) = self.mapping(id) else {
            panic!("shared mapping {id} escaped pool");
        };
        let links = mapping.next.load(Ordering::Relaxed);
        let left = mapping_left(links);
        let right = mapping_right(links);
        let balance = self.avl_node_height(left) - self.avl_node_height(right);
        if balance > 1 {
            let Some(left_mapping) = self.mapping(left) else {
                panic!("shared mapping left {left} escaped pool (parent={id})");
            };
            let l_links = left_mapping.next.load(Ordering::Relaxed);
            if self.avl_node_height(mapping_left(l_links))
                < self.avl_node_height(mapping_right(l_links))
            {
                let rotated = self.avl_rotate_left(left);
                self.avl_set_child(id, false, rotated);
            }
            return self.avl_rotate_right(id);
        }
        if balance < -1 {
            let Some(right_mapping) = self.mapping(right) else {
                panic!("shared mapping right {right} escaped pool (parent={id})");
            };
            let r_links = right_mapping.next.load(Ordering::Relaxed);
            if self.avl_node_height(mapping_right(r_links))
                < self.avl_node_height(mapping_left(r_links))
            {
                let rotated = self.avl_rotate_right(right);
                self.avl_set_child(id, true, rotated);
            }
            return self.avl_rotate_left(id);
        }
        id
    }

    pub(super) fn avl_insert_locked(&self, root: u32, id: u32, key: (u64, u64, u32)) -> u32 {
        let Some(node) = self.mapping(id) else {
            panic!("claimed shared mapping {id} escaped pool");
        };
        node.next.store(pack_mapping_links(0, 0), Ordering::Relaxed);
        node.virtual_address
            .store(pack_mapping_va(key.1, 1), Ordering::Relaxed);
        if root == 0 {
            return id;
        }
        let mut path = [(0_u32, false); AVL_MAX_HEIGHT];
        let mut depth = 0_usize;
        let mut cur = root;
        while cur != 0 {
            assert!(depth < AVL_MAX_HEIGHT, "shared mapping AVL depth exceeded");
            let cur_key = self.avl_node_key(cur);
            let go_right = match key.cmp(&cur_key) {
                core::cmp::Ordering::Less => false,
                core::cmp::Ordering::Greater => true,
                core::cmp::Ordering::Equal => panic!("duplicate shared mapping id in AVL tree"),
            };
            path[depth] = (cur, go_right);
            depth += 1;
            let Some(cur_mapping) = self.mapping(cur) else {
                panic!("shared mapping id {cur} escaped pool");
            };
            let links = cur_mapping.next.load(Ordering::Relaxed);
            cur = if go_right {
                mapping_right(links)
            } else {
                mapping_left(links)
            };
        }
        let (parent, go_right) = path[depth - 1];
        self.avl_set_child(parent, go_right, id);
        let mut new_root = root;
        for i in (0..depth).rev() {
            let balanced = self.avl_rebalance(path[i].0);
            if i == 0 {
                new_root = balanced;
            } else {
                let (anc, anc_right) = path[i - 1];
                self.avl_set_child(anc, anc_right, balanced);
            }
        }
        new_root
    }

    pub(super) fn avl_remove_locked(&self, root: u32, key: (u64, u64, u32)) -> u32 {
        let mut path = [(0_u32, false); AVL_MAX_HEIGHT];
        let mut depth = 0_usize;
        let mut cur = root;
        while cur != 0 {
            let cur_key = self.avl_node_key(cur);
            match key.cmp(&cur_key) {
                core::cmp::Ordering::Equal => break,
                core::cmp::Ordering::Less => {
                    assert!(depth < AVL_MAX_HEIGHT, "shared mapping AVL cycle");
                    path[depth] = (cur, false);
                    depth += 1;
                    let Some(cur_mapping) = self.mapping(cur) else {
                        panic!("shared mapping id {cur} escaped pool");
                    };
                    cur = mapping_left(cur_mapping.next.load(Ordering::Relaxed));
                }
                core::cmp::Ordering::Greater => {
                    assert!(depth < AVL_MAX_HEIGHT, "shared mapping AVL cycle");
                    path[depth] = (cur, true);
                    depth += 1;
                    let Some(cur_mapping) = self.mapping(cur) else {
                        panic!("shared mapping id {cur} escaped pool");
                    };
                    cur = mapping_right(cur_mapping.next.load(Ordering::Relaxed));
                }
            }
        }
        assert_ne!(cur, 0, "shared mapping claim was not linked");
        let Some(cur_mapping) = self.mapping(cur) else {
            panic!("shared mapping claim {cur} escaped pool");
        };
        let cur_links = cur_mapping.next.load(Ordering::Relaxed);
        let cur_left = mapping_left(cur_links);
        let cur_right = mapping_right(cur_links);
        cur_mapping
            .next
            .store(pack_mapping_links(0, 0), Ordering::Relaxed);

        let mut new_root = root;
        if cur_left == 0 || cur_right == 0 {
            let replacement = if cur_left != 0 { cur_left } else { cur_right };
            if depth == 0 {
                return replacement;
            }
            let (parent, go_right) = path[depth - 1];
            self.avl_set_child(parent, go_right, replacement);
            for i in (0..depth).rev() {
                let balanced = self.avl_rebalance(path[i].0);
                if i == 0 {
                    new_root = balanced;
                } else {
                    let (anc, anc_right) = path[i - 1];
                    self.avl_set_child(anc, anc_right, balanced);
                }
            }
            return new_root;
        }

        let cur_pos = depth;
        assert!(depth < AVL_MAX_HEIGHT, "shared mapping AVL depth exceeded");
        path[depth] = (cur, true);
        depth += 1;
        let mut succ = cur_right;
        loop {
            let Some(succ_node) = self.mapping(succ) else {
                panic!("shared mapping successor {succ} escaped pool");
            };
            let succ_left = mapping_left(succ_node.next.load(Ordering::Relaxed));
            if succ_left == 0 {
                break;
            }
            assert!(depth < AVL_MAX_HEIGHT, "shared mapping AVL depth exceeded");
            path[depth] = (succ, false);
            depth += 1;
            succ = succ_left;
        }
        let Some(succ_mapping) = self.mapping(succ) else {
            panic!("shared mapping successor {succ} escaped pool");
        };
        let succ_right = mapping_right(succ_mapping.next.load(Ordering::Relaxed));
        if depth == cur_pos + 1 {
            succ_mapping
                .next
                .store(pack_mapping_links(cur_left, succ_right), Ordering::Relaxed);
            path[cur_pos] = (succ, true);
        } else {
            let (succ_parent, succ_is_right) = path[depth - 1];
            self.avl_set_child(succ_parent, succ_is_right, succ_right);
            succ_mapping
                .next
                .store(pack_mapping_links(cur_left, cur_right), Ordering::Relaxed);
            path[cur_pos] = (succ, true);
        }
        for i in (0..depth).rev() {
            let balanced = self.avl_rebalance(path[i].0);
            if i == 0 {
                new_root = balanced;
            } else {
                let (anc, anc_right) = path[i - 1];
                self.avl_set_child(anc, anc_right, balanced);
            }
        }
        new_root
    }

    #[cfg(test)]
    pub(super) fn assert_shared_tree_valid(&self, frame_phys: u64) -> usize {
        fn verify(
            ledger: &FrameDescriptorLedger,
            id: u32,
            min_key: Option<(u64, u64, u32)>,
            max_key: Option<(u64, u64, u32)>,
        ) -> (usize, i32) {
            if id == 0 {
                return (0, 0);
            }
            let key = ledger.avl_node_key(id);
            if let Some(lo) = min_key {
                assert!(key > lo, "AVL ordering violated: {key:?} <= {lo:?}");
            }
            if let Some(hi) = max_key {
                assert!(key < hi, "AVL ordering violated: {key:?} >= {hi:?}");
            }
            let mapping = ledger.mapping(id).expect("AVL node escaped pool");
            let links = mapping.next.load(Ordering::Relaxed);
            let left = mapping_left(links);
            let right = mapping_right(links);
            let (lc, lh) = verify(ledger, left, min_key, Some(key));
            let (rc, rh) = verify(ledger, right, Some(key), max_key);
            assert!(
                (lh - rh).abs() <= 1,
                "AVL balance factor violated at node {id}: lh={lh} rh={rh}"
            );
            let stored_h = mapping_height(mapping.virtual_address.load(Ordering::Relaxed)) as i32;
            let expected_h = 1 + lh.max(rh);
            assert_eq!(stored_h, expected_h, "AVL stored height mismatch at node {id}");
            (1 + lc + rc, expected_h)
        }
        let frame = self.record(frame_phys).expect("missing frame");
        let packed = frame.data_leaf_count_or_map_head.load(Ordering::Relaxed);
        let total = shared_count(packed) as usize;
        let head = shared_head(packed);
        let (tree_nodes, height) = verify(self, head, None, None);
        assert_eq!(tree_nodes + 1, total, "AVL node count disagrees with shared_count");
        height as usize
    }

    pub(super) fn claim_mapping(&self, root_phys: u64, va: u64) -> Option<u32> {
        let mut head = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
        loop {
            let id = free_head_id(head);
            if id == 0 {
                return None;
            }
            let mapping = self.mapping(id)?;
            let Ok(next) = u32::try_from(mapping.next.load(Ordering::Relaxed)) else {
                let current = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
                assert!(current != head, "free COW mapping list node holds in-use links");
                head = current;
                continue;
            };
            let generation = free_head_generation(head).wrapping_add(1);
            let desired = pack_free_head(generation, next);
            match self.free_mapping_head.compare_exchange_weak(
                head,
                desired,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            ) {
                Ok(_) => {
                    assert_eq!(
                        mapping.root_and_state.load(DESCRIPTOR_ACQUIRE),
                        MAPPING_STATE_FREE
                    );
                    mapping
                        .next
                        .store(pack_mapping_links(0, 0), Ordering::Relaxed);
                    mapping
                        .virtual_address
                        .store(pack_mapping_va(va, 1), Ordering::Relaxed);
                    mapping
                        .root_and_state
                        .store(root_phys | MAPPING_STATE_CLAIMED, DESCRIPTOR_RELEASE);
                    return Some(id);
                }
                Err(observed) => head = observed,
            }
        }
    }

    pub(super) fn claim_mapping_run(&self, root_phys: u64, out: &mut [u32]) -> bool {
        let want = out.len();
        if want == 0 {
            return true;
        }
        let mut head = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
        'retry: loop {
            let mut cur = free_head_id(head);
            if cur == 0 {
                return false;
            }
            let mut collected = 0_usize;
            while collected < want {
                if cur == 0 {
                    let current = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
                    if current != head {
                        head = current;
                        continue 'retry;
                    }
                    return false;
                }
                let Some(mapping) = self.mapping(cur) else {
                    let current = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
                    assert!(
                        current != head,
                        "free COW mapping list references invalid node id"
                    );
                    head = current;
                    continue 'retry;
                };
                if mapping.root_and_state.load(DESCRIPTOR_ACQUIRE) != MAPPING_STATE_FREE {
                    let current = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
                    assert!(current != head, "free COW mapping list node is not free");
                    head = current;
                    continue 'retry;
                }
                let Ok(next) = u32::try_from(mapping.next.load(Ordering::Relaxed)) else {
                    let current = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
                    assert!(
                        current != head,
                        "free COW mapping list node holds in-use links"
                    );
                    head = current;
                    continue 'retry;
                };
                out[collected] = cur;
                collected += 1;
                cur = next;
                if collected < want && self.free_mapping_head.load(Ordering::Relaxed) != head {
                    head = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
                    continue 'retry;
                }
            }
            let generation = free_head_generation(head).wrapping_add(1);
            let desired = pack_free_head(generation, cur);
            match self.free_mapping_head.compare_exchange_weak(
                head,
                desired,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            ) {
                Ok(_) => {
                    for &id in out.iter() {
                        let Some(mapping) = self.mapping(id) else {
                            panic!("claimed COW mapping {id} escaped its pool");
                        };
                        debug_assert_eq!(
                            mapping.root_and_state.load(DESCRIPTOR_ACQUIRE),
                            MAPPING_STATE_FREE
                        );
                        mapping
                            .next
                            .store(pack_mapping_links(0, 0), Ordering::Relaxed);
                        mapping
                            .root_and_state
                            .store(root_phys | MAPPING_STATE_CLAIMED, DESCRIPTOR_RELEASE);
                    }
                    return true;
                }
                Err(observed) => head = observed,
            }
        }
    }

    pub(super) fn release_mapping_run(&self, ids: &[u32]) {
        let Some((&first, rest)) = ids.split_first() else {
            return;
        };
        let mut prev = first;
        for &id in rest {
            let Some(mapping) = self.mapping(prev) else {
                panic!("released COW mapping {prev} escaped its pool");
            };
            mapping.virtual_address.store(0, Ordering::Relaxed);
            mapping
                .root_and_state
                .store(MAPPING_STATE_FREE, DESCRIPTOR_RELEASE);
            mapping.next.store(u64::from(id), Ordering::Relaxed);
            prev = id;
        }
        let Some(tail) = self.mapping(prev) else {
            panic!("released COW mapping {prev} escaped its pool");
        };
        tail.virtual_address.store(0, Ordering::Relaxed);
        tail.root_and_state
            .store(MAPPING_STATE_FREE, DESCRIPTOR_RELEASE);
        prepend_chain(
            &self.free_mapping_head,
            &tail.next,
            first,
            free_head_id,
            |head, id| pack_free_head(free_head_generation(head).wrapping_add(1), id),
        );
    }

    pub(super) fn release_mapping_record(&self, id: u32) {
        let Some(mapping) = self.mapping(id) else {
            panic!("released COW mapping {id} escaped its pool");
        };
        mapping.virtual_address.store(0, Ordering::Relaxed);
        mapping
            .root_and_state
            .store(MAPPING_STATE_FREE, DESCRIPTOR_RELEASE);
        let mut head = self.free_mapping_head.load(DESCRIPTOR_ACQUIRE);
        loop {
            mapping
                .next
                .store(u64::from(free_head_id(head)), Ordering::Relaxed);
            let generation = free_head_generation(head).wrapping_add(1);
            let desired = pack_free_head(generation, id);
            match self.free_mapping_head.compare_exchange_weak(
                head,
                desired,
                DESCRIPTOR_ACQ_REL,
                DESCRIPTOR_ACQUIRE,
            ) {
                Ok(_) => return,
                Err(observed) => head = observed,
            }
        }
    }
}
