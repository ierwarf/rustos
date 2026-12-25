//! All-atomic B-tree indexing non-overlapping pager VMA intervals.
//!
//! - **Owner:** `kernel-ps` owns node allocation, writer updates, and lookup.
//! - **Boundary:** Nodes live in a grow-only `AtomicDir`; exception-time readers
//!   traverse strictly via atomics under `read_rewrite_epoch`.
//! - **Lifecycle:** Chunks are appended lazily under the writer lock before
//!   `RangeRewrite`, never moved or freed; deleted nodes return to `free_nodes`.
//! - **Concurrency:** Writers hold the per-process writer spinlock and an odd
//!   `REWRITE_EPOCHS` hold; readers are step-bounded by `BTREE_MAX_WALK_STEPS`.
//! - **Failure:** Torn or out-of-bounds reads fail closed as `PagerVmaError::Unstable`;
//!   OOM or directory exhaustion returns `PagerVmaError::Pressure`.
//! - **Forbidden:** No allocation or blocking inside `RangeRewrite`, no plain-data
//!   node mutation, and no treating the index alone as VMA authority.
//! - **Evidence:** `pager_vma::tests` and `pager-vma-publication-*`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::{MAX_PAGER_VMAS_PER_PROCESS, PagerVmaError, VmaWriterState};
use crate::multitask::slot_dir::AtomicDir;

use super::*;

pub(super) const BTREE_DEGREE: usize = 16;
pub(super) const BTREE_MIN_KEYS: usize = BTREE_DEGREE - 1; // 15
pub(super) const BTREE_MAX_KEYS: usize = 2 * BTREE_DEGREE - 1; // 31
pub(super) const BTREE_MAX_CHILDREN: usize = 2 * BTREE_DEGREE; // 32
pub(super) const BTREE_NODE_CHUNK: usize = 32;
pub(super) const BTREE_NODE_DIR: usize = 256;
pub(super) const BTREE_MAX_NODES: usize = BTREE_NODE_CHUNK * BTREE_NODE_DIR; // 8192
pub(super) const BTREE_NO_NODE: u32 = u32::MAX;
/// Mathematical max height for 65,536 keys at degree 16 is 5; 8 gives
/// headroom while bounding torn concurrent walks to O(1) steps.
pub(super) const BTREE_MAX_WALK_STEPS: usize = 8;

const _: () = assert!(
    BTREE_MAX_NODES >= 2 + (MAX_PAGER_VMAS_PER_PROCESS / BTREE_MIN_KEYS) + BTREE_MAX_WALK_STEPS,
    "B-tree node directory must cover worst-case minimum fill at full VMA ceiling"
);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct BTreeEntry {
    pub start: u64,
    pub end: u64,
    pub slot: u32,
}

pub(super) struct BTreeNode {
    /// Low 16 bits: key count `0..=BTREE_MAX_KEYS`. Bit 16: `1` if leaf.
    header: AtomicU32,
    starts: [AtomicU64; BTREE_MAX_KEYS],
    ends: [AtomicU64; BTREE_MAX_KEYS],
    slots: [AtomicU32; BTREE_MAX_KEYS],
    children: [AtomicU32; BTREE_MAX_CHILDREN],
}

impl BTreeNode {
    const fn empty() -> Self {
        Self {
            header: AtomicU32::new(1 << 16),
            starts: [const { AtomicU64::new(0) }; BTREE_MAX_KEYS],
            ends: [const { AtomicU64::new(0) }; BTREE_MAX_KEYS],
            slots: [const { AtomicU32::new(0) }; BTREE_MAX_KEYS],
            children: [const { AtomicU32::new(BTREE_NO_NODE) }; BTREE_MAX_CHILDREN],
        }
    }

    #[inline]
    const fn decode_header(header: u32) -> (usize, bool) {
        ((header & 0xFFFF) as usize, (header >> 16) != 0)
    }

    #[inline]
    const fn encode_header(len: usize, is_leaf: bool) -> u32 {
        (len as u32) | ((is_leaf as u32) << 16)
    }

    #[inline]
    fn len(&self) -> usize {
        Self::decode_header(self.header.load(Ordering::Relaxed)).0
    }

    #[inline]
    fn is_leaf(&self) -> bool {
        Self::decode_header(self.header.load(Ordering::Relaxed)).1
    }

    #[inline]
    fn set_header(&self, len: usize, is_leaf: bool) {
        debug_assert!(len <= BTREE_MAX_KEYS);
        self.header
            .store(Self::encode_header(len, is_leaf), Ordering::Relaxed);
    }

    #[inline]
    fn key(&self, idx: usize) -> BTreeEntry {
        BTreeEntry {
            start: self.starts[idx].load(Ordering::Relaxed),
            end: self.ends[idx].load(Ordering::Relaxed),
            slot: self.slots[idx].load(Ordering::Relaxed),
        }
    }

    #[inline]
    fn set_key(&self, idx: usize, entry: BTreeEntry) {
        self.starts[idx].store(entry.start, Ordering::Relaxed);
        self.ends[idx].store(entry.end, Ordering::Relaxed);
        self.slots[idx].store(entry.slot, Ordering::Relaxed);
    }

    #[inline]
    fn child(&self, idx: usize) -> u32 {
        self.children[idx].load(Ordering::Relaxed)
    }

    #[inline]
    fn set_child(&self, idx: usize, child: u32) {
        self.children[idx].store(child, Ordering::Relaxed);
    }

    /// First index in `0..len` with `starts[idx] >= target`.
    #[inline]
    fn lower_bound_start(&self, target: u64, len: usize) -> usize {
        let mut lo = 0_usize;
        let mut hi = len;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.starts[mid].load(Ordering::Relaxed) < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// First index in `0..len` with `ends[idx] > target` (or `>= target` if `inclusive`).
    #[inline]
    fn lower_bound_end(&self, target: u64, len: usize, inclusive: bool) -> usize {
        let mut lo = 0_usize;
        let mut hi = len;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let end = self.ends[mid].load(Ordering::Relaxed);
            let skip = if inclusive {
                end < target
            } else {
                end <= target
            };
            if skip {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
}

#[expect(
    clippy::declare_interior_mutable_const,
    reason = "initializer for lazily allocated all-atomic B-tree node chunks"
)]
const EMPTY_BTREE_NODE: BTreeNode = BTreeNode::empty();

pub(super) struct VmaIndex {
    root: AtomicU32,
    nodes: AtomicDir<BTreeNode, BTREE_NODE_CHUNK, BTREE_NODE_DIR>,
}

impl VmaIndex {
    pub(super) const fn empty() -> Self {
        Self {
            root: AtomicU32::new(BTREE_NO_NODE),
            nodes: AtomicDir::new(),
        }
    }

    #[inline]
    fn node(&self, idx: u32) -> &BTreeNode {
        &self.nodes[idx as usize]
    }

    /// Ensures enough B-tree node chunks exist so subsequent mutations up
    /// to `peak_live` keys are infallible inside `RangeRewrite`.
    pub(super) fn ensure_node_headroom(
        &self,
        writer: &mut VmaWriterState,
        peak_live: usize,
    ) -> Result<(), PagerVmaError> {
        let needed_for_peak = if peak_live == 0 {
            0
        } else {
            2 + (peak_live / BTREE_MIN_KEYS) + BTREE_MAX_WALK_STEPS
        };
        let used = writer.nodes_initialized.saturating_sub(writer.free_nodes.len());
        let target = needed_for_peak
            .max(used.saturating_add(BTREE_MAX_WALK_STEPS + 2))
            .min(BTREE_MAX_NODES);
        if writer.nodes_initialized >= target {
            return Ok(());
        }
        let extra_chunks = (target - writer.nodes_initialized).div_ceil(BTREE_NODE_CHUNK);
        let base_chunk = writer.nodes_initialized / BTREE_NODE_CHUNK;
        if base_chunk.checked_add(extra_chunks).is_none_or(|end| end > BTREE_NODE_DIR) {
            return Err(PagerVmaError::Pressure);
        }
        writer
            .free_nodes
            .try_reserve(extra_chunks * BTREE_NODE_CHUNK)
            .map_err(|_| PagerVmaError::Pressure)?;
        let mut built = Vec::new();
        built
            .try_reserve_exact(extra_chunks)
            .map_err(|_| PagerVmaError::Pressure)?;
        for _ in 0..extra_chunks {
            let chunk = AtomicDir::<BTreeNode, BTREE_NODE_CHUNK, BTREE_NODE_DIR>::build_chunk(
                || EMPTY_BTREE_NODE,
            )
            .ok_or(PagerVmaError::Pressure)?;
            built.push(chunk);
        }
        for (offset, chunk) in built.into_iter().enumerate() {
            if self.nodes.publish_chunk(base_chunk + offset, chunk).is_err() {
                return Err(PagerVmaError::Pressure);
            }
        }
        let first = writer.nodes_initialized;
        let count = extra_chunks * BTREE_NODE_CHUNK;
        for node_idx in (first..first + count).rev() {
            writer.free_nodes.push(node_idx as u32);
        }
        writer.nodes_initialized += count;
        Ok(())
    }

    /// Lock-free O(log N) lookup of the slot index whose interval covers
    /// `address`. Must be enclosed in `read_rewrite_epoch`.
    pub(super) fn find_containing(&self, address: u64) -> Result<Option<usize>, PagerVmaError> {
        // ORDERING: Acquire pairs with the writer's Release commit on
        // `REWRITE_EPOCHS` (checked by `read_rewrite_epoch`) before
        // traversing any B-tree node reachable from `root`.
        let mut node_idx = self.root.load(Ordering::Acquire);
        if node_idx == BTREE_NO_NODE {
            return Ok(None);
        }
        for _ in 0..BTREE_MAX_WALK_STEPS {
            let Some(node) = self.nodes.get(node_idx as usize) else {
                return Err(PagerVmaError::Unstable);
            };
            // ORDERING: Acquire observes the node header published prior
            // to the enclosing rewrite epoch's Release before reading
            // Relaxed key/child arrays; a concurrent mutation is rejected
            // by `read_rewrite_epoch`.
            let (len, is_leaf) = BTreeNode::decode_header(node.header.load(Ordering::Acquire));
            if len > BTREE_MAX_KEYS {
                return Err(PagerVmaError::Unstable);
            }
            let mut lo = 0_usize;
            let mut hi = len;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                if node.starts[mid].load(Ordering::Relaxed) <= address {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo > 0 {
                let end = node.ends[lo - 1].load(Ordering::Relaxed);
                if address < end {
                    return Ok(Some(node.slots[lo - 1].load(Ordering::Relaxed) as usize));
                }
            }
            if is_leaf {
                return Ok(None);
            }
            let child = node.children[lo].load(Ordering::Relaxed);
            if child == BTREE_NO_NODE {
                return Err(PagerVmaError::Unstable);
            }
            node_idx = child;
        }
        Err(PagerVmaError::Unstable)
    }

    /// Writer-locked O(log N) lookup for an exact `start` address.
    pub(super) fn find_exact(&self, start: u64) -> Option<BTreeEntry> {
        let mut node_idx = self.root.load(Ordering::Relaxed);
        while node_idx != BTREE_NO_NODE {
            let node = self.node(node_idx);
            let len = node.len();
            let pos = node.lower_bound_start(start, len);
            if pos < len && node.starts[pos].load(Ordering::Relaxed) == start {
                return Some(node.key(pos));
            }
            if node.is_leaf() {
                return None;
            }
            node_idx = node.child(pos);
        }
        None
    }

    /// Writer-locked O(log N) lookup of the minimum-`start` entry whose
    /// `end > query_start`. Because intervals are non-overlapping, `end`
    /// is strictly increasing in in-order traversal, so a single root-to-
    /// leaf descent finds the unique earliest candidate.
    pub(super) fn first_ending_after(&self, query_start: u64) -> Option<BTreeEntry> {
        let mut best = None;
        let mut node_idx = self.root.load(Ordering::Relaxed);
        while node_idx != BTREE_NO_NODE {
            let node = self.node(node_idx);
            let len = node.len();
            let pos = node.lower_bound_end(query_start, len, false);
            if pos < len {
                best = Some(node.key(pos));
            }
            if node.is_leaf() {
                break;
            }
            node_idx = node.child(pos);
        }
        best
    }

    /// Writer-locked O(log N + K) in-order traversal of all entries
    /// intersecting `[start, end)` (`inclusive == false`) or intersecting
    /// or touching `[start, end]` (`inclusive == true`).
    pub(super) fn visit_range(
        &self,
        start: u64,
        end: u64,
        inclusive: bool,
        f: &mut impl FnMut(BTreeEntry) -> Result<(), PagerVmaError>,
    ) -> Result<(), PagerVmaError> {
        let root = self.root.load(Ordering::Relaxed);
        if root != BTREE_NO_NODE {
            self.visit_range_node(root, start, end, inclusive, f)?;
        }
        Ok(())
    }

    fn visit_range_node(
        &self,
        node_idx: u32,
        start: u64,
        end: u64,
        inclusive: bool,
        f: &mut impl FnMut(BTreeEntry) -> Result<(), PagerVmaError>,
    ) -> Result<(), PagerVmaError> {
        let node = self.node(node_idx);
        let len = node.len();
        let is_leaf = node.is_leaf();
        let first = node.lower_bound_end(start, len, inclusive);
        for i in first..len {
            if !is_leaf {
                self.visit_range_node(node.child(i), start, end, inclusive, f)?;
            }
            let entry = node.key(i);
            let past = if inclusive {
                entry.start > end
            } else {
                entry.start >= end
            };
            if past {
                return Ok(());
            }
            f(entry)?;
        }
        if !is_leaf {
            self.visit_range_node(node.child(len), start, end, inclusive, f)?;
        }
        Ok(())
    }

    /// Writer-locked O(log N + K) in-order collection of all entries
    /// intersecting `[start, end)` (`inclusive == false`) or intersecting
    /// or touching `[start, end]` (`inclusive == true`).
    pub(super) fn collect_range(
        &self,
        start: u64,
        end: u64,
        inclusive: bool,
        out: &mut Vec<BTreeEntry>,
    ) -> Result<(), PagerVmaError> {
        self.visit_range(start, end, inclusive, &mut |entry| {
            out.try_reserve(1).map_err(|_| PagerVmaError::Pressure)?;
            out.push(entry);
            Ok(())
        })
    }

    /// Writer-locked O(L) in-order collection of every live entry.
    pub(super) fn collect_all(&self, out: &mut Vec<BTreeEntry>) -> Result<(), PagerVmaError> {
        let root = self.root.load(Ordering::Relaxed);
        if root != BTREE_NO_NODE {
            self.collect_all_node(root, out)?;
        }
        Ok(())
    }

    fn collect_all_node(
        &self,
        node_idx: u32,
        out: &mut Vec<BTreeEntry>,
    ) -> Result<(), PagerVmaError> {
        let node = self.node(node_idx);
        let len = node.len();
        let is_leaf = node.is_leaf();
        for i in 0..len {
            if !is_leaf {
                self.collect_all_node(node.child(i), out)?;
            }
            out.try_reserve(1).map_err(|_| PagerVmaError::Pressure)?;
            out.push(node.key(i));
        }
        if !is_leaf {
            self.collect_all_node(node.child(len), out)?;
        }
        Ok(())
    }

    /// Writer-locked O(log N) top-down B-tree insert (infallible once
    /// `ensure_node_headroom` has run).
    pub(super) fn insert(&self, writer: &mut VmaWriterState, entry: BTreeEntry) {
        let root_idx = self.root.load(Ordering::Relaxed);
        if root_idx == BTREE_NO_NODE {
            let new_root = writer.pop_free_node();
            let node = self.node(new_root);
            node.set_key(0, entry);
            node.set_child(0, BTREE_NO_NODE);
            node.set_header(1, true);
            self.root.store(new_root, Ordering::Relaxed);
            return;
        }
        if self.node(root_idx).len() == BTREE_MAX_KEYS {
            let new_root = writer.pop_free_node();
            let root_node = self.node(new_root);
            root_node.set_child(0, root_idx);
            root_node.set_header(0, false);
            self.root.store(new_root, Ordering::Relaxed);
            self.split_child(writer, new_root, 0);
            self.insert_non_full(writer, new_root, entry);
        } else {
            self.insert_non_full(writer, root_idx, entry);
        }
    }

    fn split_child(&self, writer: &mut VmaWriterState, parent_idx: u32, child_pos: usize) {
        let parent = self.node(parent_idx);
        let parent_len = parent.len();
        let child_idx = parent.child(child_pos);
        let child = self.node(child_idx);
        let child_is_leaf = child.is_leaf();
        let right_idx = writer.pop_free_node();
        let right = self.node(right_idx);

        let mid = BTREE_MIN_KEYS;
        for j in 0..BTREE_MIN_KEYS {
            right.set_key(j, child.key(mid + 1 + j));
        }
        if !child_is_leaf {
            for j in 0..=BTREE_MIN_KEYS {
                right.set_child(j, child.child(mid + 1 + j));
                child.set_child(mid + 1 + j, BTREE_NO_NODE);
            }
        }
        right.set_header(BTREE_MIN_KEYS, child_is_leaf);
        let median = child.key(mid);
        child.set_header(BTREE_MIN_KEYS, child_is_leaf);

        for j in (child_pos + 1..=parent_len).rev() {
            parent.set_child(j + 1, parent.child(j));
        }
        parent.set_child(child_pos + 1, right_idx);
        for j in (child_pos..parent_len).rev() {
            parent.set_key(j + 1, parent.key(j));
        }
        parent.set_key(child_pos, median);
        parent.set_header(parent_len + 1, false);
    }

    fn insert_non_full(
        &self,
        writer: &mut VmaWriterState,
        mut node_idx: u32,
        entry: BTreeEntry,
    ) {
        loop {
            let node = self.node(node_idx);
            let len = node.len();
            let is_leaf = node.is_leaf();
            let mut pos = node.lower_bound_start(entry.start, len);
            if is_leaf {
                for j in (pos..len).rev() {
                    node.set_key(j + 1, node.key(j));
                }
                node.set_key(pos, entry);
                node.set_header(len + 1, true);
                return;
            }
            let child_idx = node.child(pos);
            if self.node(child_idx).len() == BTREE_MAX_KEYS {
                self.split_child(writer, node_idx, pos);
                if entry.start > node.key(pos).start {
                    pos += 1;
                }
            }
            node_idx = node.child(pos);
        }
    }

    /// Writer-locked O(log N) top-down B-tree deletion with borrow/merge
    /// rebalancing so every non-root node keeps at least `BTREE_MIN_KEYS`.
    pub(super) fn remove(&self, writer: &mut VmaWriterState, start: u64) -> Option<BTreeEntry> {
        let root_idx = self.root.load(Ordering::Relaxed);
        if root_idx == BTREE_NO_NODE {
            return None;
        }
        let removed = self.remove_from_node(writer, root_idx, start);
        let root_node = self.node(root_idx);
        if root_node.len() == 0 {
            if root_node.is_leaf() {
                self.root.store(BTREE_NO_NODE, Ordering::Relaxed);
            } else {
                self.root.store(root_node.child(0), Ordering::Relaxed);
            }
            writer.push_free_node(root_idx);
        }
        removed
    }

    fn remove_from_node(
        &self,
        writer: &mut VmaWriterState,
        node_idx: u32,
        start: u64,
    ) -> Option<BTreeEntry> {
        let node = self.node(node_idx);
        let len = node.len();
        let is_leaf = node.is_leaf();
        let mut idx = node.lower_bound_start(start, len);

        if idx < len && node.starts[idx].load(Ordering::Relaxed) == start {
            let target = node.key(idx);
            if is_leaf {
                for j in idx + 1..len {
                    node.set_key(j - 1, node.key(j));
                }
                node.set_header(len - 1, true);
                return Some(target);
            }
            let left_idx = node.child(idx);
            let right_idx = node.child(idx + 1);
            if self.node(left_idx).len() >= BTREE_DEGREE {
                let pred = self.max_key(left_idx);
                node.set_key(idx, pred);
                let _ = self.remove_from_node(writer, left_idx, pred.start);
                return Some(target);
            }
            if self.node(right_idx).len() >= BTREE_DEGREE {
                let succ = self.min_key(right_idx);
                node.set_key(idx, succ);
                let _ = self.remove_from_node(writer, right_idx, succ.start);
                return Some(target);
            }
            self.merge_children(writer, node_idx, idx);
            let _ = self.remove_from_node(writer, left_idx, start);
            return Some(target);
        }

        if is_leaf {
            return None;
        }

        if self.node(node.child(idx)).len() < BTREE_DEGREE {
            if idx > 0 && self.node(node.child(idx - 1)).len() >= BTREE_DEGREE {
                self.borrow_from_prev(node_idx, idx);
            } else if idx < len && self.node(node.child(idx + 1)).len() >= BTREE_DEGREE {
                self.borrow_from_next(node_idx, idx);
            } else if idx < len {
                self.merge_children(writer, node_idx, idx);
            } else {
                self.merge_children(writer, node_idx, idx - 1);
                idx -= 1;
            }
        }
        self.remove_from_node(writer, node.child(idx), start)
    }

    fn min_key(&self, mut node_idx: u32) -> BTreeEntry {
        loop {
            let node = self.node(node_idx);
            if node.is_leaf() {
                return node.key(0);
            }
            node_idx = node.child(0);
        }
    }

    fn max_key(&self, mut node_idx: u32) -> BTreeEntry {
        loop {
            let node = self.node(node_idx);
            let len = node.len();
            if node.is_leaf() {
                return node.key(len - 1);
            }
            node_idx = node.child(len);
        }
    }

    fn borrow_from_prev(&self, parent_idx: u32, idx: usize) {
        let parent = self.node(parent_idx);
        let child = self.node(parent.child(idx));
        let sibling = self.node(parent.child(idx - 1));
        let child_len = child.len();
        let child_is_leaf = child.is_leaf();
        let sib_len = sibling.len();
        let sib_is_leaf = sibling.is_leaf();

        for j in (0..child_len).rev() {
            child.set_key(j + 1, child.key(j));
        }
        if !child_is_leaf {
            for j in (0..=child_len).rev() {
                child.set_child(j + 1, child.child(j));
            }
            child.set_child(0, sibling.child(sib_len));
            sibling.set_child(sib_len, BTREE_NO_NODE);
        }
        child.set_key(0, parent.key(idx - 1));
        parent.set_key(idx - 1, sibling.key(sib_len - 1));
        child.set_header(child_len + 1, child_is_leaf);
        sibling.set_header(sib_len - 1, sib_is_leaf);
    }

    fn borrow_from_next(&self, parent_idx: u32, idx: usize) {
        let parent = self.node(parent_idx);
        let child = self.node(parent.child(idx));
        let sibling = self.node(parent.child(idx + 1));
        let child_len = child.len();
        let child_is_leaf = child.is_leaf();
        let sib_len = sibling.len();
        let sib_is_leaf = sibling.is_leaf();

        child.set_key(child_len, parent.key(idx));
        if !child_is_leaf {
            child.set_child(child_len + 1, sibling.child(0));
        }
        parent.set_key(idx, sibling.key(0));
        for j in 1..sib_len {
            sibling.set_key(j - 1, sibling.key(j));
        }
        if !child_is_leaf {
            for j in 1..=sib_len {
                sibling.set_child(j - 1, sibling.child(j));
            }
            sibling.set_child(sib_len, BTREE_NO_NODE);
        }
        child.set_header(child_len + 1, child_is_leaf);
        sibling.set_header(sib_len - 1, sib_is_leaf);
    }

    fn merge_children(&self, writer: &mut VmaWriterState, parent_idx: u32, idx: usize) {
        let parent = self.node(parent_idx);
        let parent_len = parent.len();
        let left_idx = parent.child(idx);
        let right_idx = parent.child(idx + 1);
        let left = self.node(left_idx);
        let right = self.node(right_idx);
        let left_len = left.len();
        let left_is_leaf = left.is_leaf();
        let right_len = right.len();

        left.set_key(left_len, parent.key(idx));
        for j in 0..right_len {
            left.set_key(left_len + 1 + j, right.key(j));
        }
        if !left_is_leaf {
            for j in 0..=right_len {
                left.set_child(left_len + 1 + j, right.child(j));
            }
        }
        left.set_header(left_len + 1 + right_len, left_is_leaf);

        for j in idx + 1..parent_len {
            parent.set_key(j - 1, parent.key(j));
        }
        for j in idx + 2..=parent_len {
            parent.set_child(j - 1, parent.child(j));
        }
        parent.set_child(parent_len, BTREE_NO_NODE);
        parent.set_header(parent_len - 1, false);
        writer.push_free_node(right_idx);
    }

    #[cfg(test)]
    pub(super) fn verify_invariants(&self) -> (usize, usize) {
        let root = self.root.load(Ordering::Relaxed);
        if root == BTREE_NO_NODE {
            return (0, 0);
        }
        let mut count = 0;
        let mut prev_end = 0_u64;
        let height = self.verify_node(root, true, &mut prev_end, &mut count);
        (count, height)
    }

    #[cfg(test)]
    fn verify_node(
        &self,
        node_idx: u32,
        is_root: bool,
        prev_end: &mut u64,
        count: &mut usize,
    ) -> usize {
        let node = self.node(node_idx);
        let len = node.len();
        let is_leaf = node.is_leaf();
        assert!(len <= BTREE_MAX_KEYS);
        if is_root {
            assert!(len >= 1);
        } else {
            assert!(len >= BTREE_MIN_KEYS);
        }
        let mut child_height = None;
        for i in 0..len {
            if !is_leaf {
                let h = self.verify_node(node.child(i), false, prev_end, count);
                if let Some(expected) = child_height {
                    assert_eq!(h, expected, "B-tree leaves must be at equal depth");
                } else {
                    child_height = Some(h);
                }
            }
            let entry = node.key(i);
            assert!(entry.start < entry.end);
            assert!(*prev_end <= entry.start, "B-tree keys must be strictly non-overlapping");
            *prev_end = entry.end;
            *count += 1;
        }
        if !is_leaf {
            let h = self.verify_node(node.child(len), false, prev_end, count);
            if let Some(expected) = child_height {
                assert_eq!(h, expected, "B-tree leaves must be at equal depth");
            }
            h + 1
        } else {
            1
        }
    }
}
