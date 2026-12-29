//! In-memory state tables, open-addressing hash index, and pin batch guard.
//!
//! - **Owner:** `kernel-compat::vfs_clean_cache` owns slot lifetimes, file
//!   lists, remote bindings, dirty index, retired tombstones, and clock eviction.
//! - **Boundary:** Pure metadata operations over `CacheState`; no frame
//!   allocation/free, no `memory_pressure` calls, and no user copies.
//! - **Lifecycle:** Slots transition `Free -> Filling -> Resident <-> Dirty`,
//!   detaching to `Free` (when `pin_count == 0`) or `RetiredPinned` (until the
//!   final unpin). Epoch changes preserve dirty slots across `vfsd`-only restarts.
//! - **Concurrency:** All `CacheState` mutations execute while holding `CACHE`.
//!   `PinBatchGuard` holds slot pins outside `CACHE` and releases them on drop.
//! - **Failure:** Dirty-identity mismatches fail closed via
//!   `dirty_identity_allows_rebind`; hash tables refuse insertion when full.
//! - **Forbidden:** Dropping or freeing a `FrameBacking` inside `CacheState`
//!   methods, or clearing dirty slots on a `vfsd`-only epoch transition.
//! - **Evidence:** `formal/vfs-clean-cache-audit.md` and
//!   `vfs_clean_cache::tests::epoch_change_and_inotify_and_hash_eviction_preserve_invariants`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use super::backing::FrameBacking;
use super::{
    CACHE, DirtyIdentity, EMPTY_BUCKET, MAX_RETIRED_TOMBSTONES, NO_SLOT, PIN_BATCH,
    dirty_identity_allows_rebind,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SlotState {
    Free,
    Filling,
    Resident,
    Dirty,
    RetiredPinned,
}

pub(super) struct Slot {
    pub(super) frame: Option<FrameBacking>,
    pub(super) volume: u64,
    pub(super) object: u64,
    pub(super) page_index: u64,
    pub(super) generation: u64,
    pub(super) proof_serial: u64,
    pub(super) write_seq: u64,
    pub(super) valid_bytes: u16,
    pub(super) pin_count: u32,
    pub(super) state: SlotState,
    pub(super) referenced: bool,
    pub(super) file_prev: u32,
    pub(super) file_next: u32,
}

impl Slot {
    pub(super) fn new(frame: FrameBacking) -> Self {
        Self {
            frame: Some(frame),
            volume: 0,
            object: 0,
            page_index: 0,
            generation: 0,
            proof_serial: 0,
            write_seq: 0,
            valid_bytes: 0,
            pin_count: 0,
            state: SlotState::Free,
            referenced: false,
            file_prev: NO_SLOT,
            file_next: NO_SLOT,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct FileMeta {
    pub(super) vfsd_epoch: u64,
    pub(super) generation: u64,
    pub(super) dvm_generation: u64,
    pub(super) proof_serial: u64,
    pub(super) file_len: u64,
    pub(super) writable_len: u64,
    pub(super) head: u32,
}

#[derive(Clone, Copy)]
pub(super) struct RemoteBinding {
    pub(super) vfsd_epoch: u64,
    pub(super) volume: u64,
    pub(super) object: u64,
    pub(super) writable: bool,
}

pub(super) struct RetiredTombstones {
    map: BTreeMap<(u64, u64), u64>,
    order: VecDeque<(u64, u64)>,
}

impl RetiredTombstones {
    const fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn record(&mut self, key: (u64, u64), through_generation: u64) {
        if through_generation == 0 {
            return;
        }
        if let Some(existing) = self.map.get_mut(&key) {
            *existing = (*existing).max(through_generation);
            return;
        }
        if self.map.len() >= MAX_RETIRED_TOMBSTONES
            && let Some(evict) = self.order.pop_front()
        {
            self.map.remove(&evict);
        }
        self.map.insert(key, through_generation);
        self.order.push_back(key);
    }

    pub(super) fn retired_through(&self, key: (u64, u64)) -> u64 {
        self.map.get(&key).copied().unwrap_or(0)
    }
}

pub(super) struct CacheState {
    pub(super) last_vfsd_epoch: u64,
    pub(super) clock_hand: usize,
    next_write_seq: u64,
    pub(super) indexed_count: usize,
    pub(super) backed_frames: usize,
    pub(super) buckets: Vec<u32>,
    pub(super) slots: Vec<Slot>,
    pub(super) free_slots: Vec<u32>,
    pub(super) unbacked_slots: Vec<u32>,
    pub(super) dirty_index: BTreeMap<(u64, u64, u64), u32>,
    pub(super) files: BTreeMap<(u64, u64), FileMeta>,
    pub(super) bindings: BTreeMap<u64, RemoteBinding>,
    pub(super) tombstones: RetiredTombstones,
}

impl CacheState {
    pub(super) const fn new() -> Self {
        Self {
            last_vfsd_epoch: 0,
            clock_hand: 0,
            next_write_seq: 1,
            indexed_count: 0,
            backed_frames: 0,
            buckets: Vec::new(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            unbacked_slots: Vec::new(),
            dirty_index: BTreeMap::new(),
            files: BTreeMap::new(),
            bindings: BTreeMap::new(),
            tombstones: RetiredTombstones::new(),
        }
    }

    #[inline]
    pub(super) fn can_hash_insert(&self) -> bool {
        !self.buckets.is_empty() && self.indexed_count < self.buckets.len()
    }

    pub(super) fn insert_index(&mut self, slot_idx: u32) {
        debug_assert!(self.can_hash_insert());
        hash_insert(&mut self.buckets, &self.slots, slot_idx);
        self.indexed_count += 1;
    }

    pub(super) fn remove_index(&mut self, volume: u64, object: u64, page_index: u64) {
        if hash_remove(&mut self.buckets, &self.slots, volume, object, page_index) {
            self.indexed_count = self.indexed_count.saturating_sub(1);
        }
    }

    /// Installs `new_buckets` and returns the displaced bucket table so the
    /// caller drops the old heap buffer outside `CACHE.lock()`.
    pub(super) fn install_buckets(&mut self, mut new_buckets: Vec<u32>) -> Option<Vec<u32>> {
        if !new_buckets.len().is_power_of_two() || new_buckets.len() <= self.buckets.len() {
            return Some(new_buckets);
        }
        let mut count = 0usize;
        for (idx, slot) in self.slots.iter().enumerate() {
            if matches!(slot.state, SlotState::Resident | SlotState::Dirty) {
                hash_insert(&mut new_buckets, &self.slots, idx as u32);
                count += 1;
            }
        }
        let old = core::mem::replace(&mut self.buckets, new_buckets);
        self.indexed_count = count;
        (!old.is_empty()).then_some(old)
    }

    pub(super) fn alloc_write_seq(&mut self) -> u64 {
        let seq = self.next_write_seq;
        self.next_write_seq = self.next_write_seq.wrapping_add(1).max(1);
        seq
    }

    pub(super) fn sync_epoch(&mut self, vfsd_epoch: u64) {
        if vfsd_epoch != 0 && self.last_vfsd_epoch != vfsd_epoch {
            if self.dirty_index.is_empty() {
                self.clear_all(vfsd_epoch);
            } else {
                // Preserve buffered dirty frames across a vfsd-only restart so the
                // replacement vfsd incarnation can drain them instead of losing data.
                self.last_vfsd_epoch = vfsd_epoch;
                self.bindings.clear();
                self.tombstones.clear();
                for idx in 0..self.slots.len() {
                    if self.slots[idx].state == SlotState::Resident {
                        self.detach_slot(idx as u32, false);
                    }
                }
                let dirty_index = &self.dirty_index;
                self.files.retain(|&(vol, obj), meta| {
                    let has_dirty = dirty_index
                        .range((vol, obj, 0)..=(vol, obj, u64::MAX))
                        .next()
                        .is_some();
                    if has_dirty {
                        meta.vfsd_epoch = vfsd_epoch;
                        meta.writable_len = 0;
                        true
                    } else {
                        false
                    }
                });
            }
        }
    }

    pub(super) fn clear_all(&mut self, new_epoch: u64) {
        self.last_vfsd_epoch = new_epoch;
        self.files.clear();
        self.bindings.clear();
        self.tombstones.clear();
        self.dirty_index.clear();
        self.free_slots.clear();
        self.unbacked_slots.clear();
        self.indexed_count = 0;
        if !self.buckets.is_empty() {
            self.buckets.fill(EMPTY_BUCKET);
        }
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            slot.file_prev = NO_SLOT;
            slot.file_next = NO_SLOT;
            match slot.state {
                SlotState::Resident | SlotState::Dirty if slot.pin_count > 0 => {
                    slot.state = SlotState::RetiredPinned;
                }
                SlotState::Resident | SlotState::Dirty => {
                    slot.state = SlotState::Free;
                    slot.volume = 0;
                    slot.object = 0;
                    slot.generation = 0;
                    slot.proof_serial = 0;
                    slot.valid_bytes = 0;
                    slot.referenced = false;
                    if slot.frame.is_some() {
                        self.free_slots.push(idx as u32);
                    } else {
                        self.unbacked_slots.push(idx as u32);
                    }
                }
                SlotState::Free => {
                    if slot.frame.is_some() {
                        self.free_slots.push(idx as u32);
                    } else {
                        self.unbacked_slots.push(idx as u32);
                    }
                }
                SlotState::Filling | SlotState::RetiredPinned => {}
            }
        }
    }

    pub(super) fn dirty_identity_allows(&self, key: (u64, u64), requested: DirtyIdentity) -> bool {
        let mut dirty = self.dirty_index.range((key.0, key.1, 0)..=(key.0, key.1, u64::MAX));
        let Some((_, &first)) = dirty.next() else { return true };
        let Some(meta) = self.files.get(&key) else { return false };
        let existing = DirtyIdentity {
            generation: meta.generation,
            dvm_generation: meta.dvm_generation,
            proof_serial: meta.proof_serial,
        };
        let matches = |idx: u32| {
            let slot = &self.slots[idx as usize];
            slot.state == SlotState::Dirty
                && slot.generation == requested.generation
                && slot.proof_serial == requested.proof_serial
        };
        dirty_identity_allows_rebind(
            existing,
            requested,
            matches(first) && dirty.all(|(_, &idx)| matches(idx)),
        )
    }

    pub(super) fn retire_file(
        &mut self,
        volume: u64,
        object: u64,
        generation: u64,
        discard_dirty: bool,
    ) {
        let key = (volume, object);
        let prev_gen = self.files.get(&key).map_or(0, |meta| meta.generation);
        let through = generation.max(prev_gen);
        let has_dirty = !discard_dirty
            && self
                .dirty_index
                .range((volume, object, 0)..=(volume, object, u64::MAX))
                .next()
                .is_some();
        if !has_dirty {
            self.tombstones.record(key, through);
        }
        if let Some(meta) = self.files.get(&key).copied() {
            let mut cur = meta.head;
            while cur != NO_SLOT {
                let next = self.slots[cur as usize].file_next;
                if discard_dirty || self.slots[cur as usize].state == SlotState::Resident {
                    self.detach_slot(cur, discard_dirty);
                }
                cur = next;
            }
            if !has_dirty {
                self.files.remove(&key);
            } else if let Some(entry) = self.files.get_mut(&key) {
                entry.writable_len = 0;
            }
        }
    }

    pub(super) fn detach_slot(&mut self, slot_idx: u32, allow_dirty: bool) {
        let s_idx = slot_idx as usize;
        let (volume, object, page_index, state, prev, next) = {
            let slot = &self.slots[s_idx];
            let valid = slot.state == SlotState::Resident
                || (allow_dirty && slot.state == SlotState::Dirty);
            if !valid {
                return;
            }
            (
                slot.volume,
                slot.object,
                slot.page_index,
                slot.state,
                slot.file_prev,
                slot.file_next,
            )
        };
        if state == SlotState::Dirty {
            self.dirty_index.remove(&(volume, object, page_index));
        }
        // Unlink from hash table first.
        self.remove_index(volume, object, page_index);
        // Unlink from file doubly-linked list if still attached.
        if prev != NO_SLOT {
            self.slots[prev as usize].file_next = next;
        } else if let Some(file) = self.files.get_mut(&(volume, object))
            && file.head == slot_idx
        {
            file.head = next;
        }
        if next != NO_SLOT {
            self.slots[next as usize].file_prev = prev;
        }
        let slot = &mut self.slots[s_idx];
        slot.file_prev = NO_SLOT;
        slot.file_next = NO_SLOT;
        slot.referenced = false;
        if slot.pin_count == 0 {
            slot.state = SlotState::Free;
            slot.volume = 0;
            slot.object = 0;
            slot.generation = 0;
            slot.proof_serial = 0;
            slot.valid_bytes = 0;
            self.free_slots.push(slot_idx);
        } else {
            slot.state = SlotState::RetiredPinned;
        }
    }

    pub(super) fn link_slot_to_file(&mut self, volume: u64, object: u64, slot_idx: u32) {
        let old_head = self
            .files
            .get(&(volume, object))
            .map_or(NO_SLOT, |meta| meta.head);
        {
            let slot = &mut self.slots[slot_idx as usize];
            slot.file_prev = NO_SLOT;
            slot.file_next = old_head;
        }
        if old_head != NO_SLOT {
            self.slots[old_head as usize].file_prev = slot_idx;
        }
        if let Some(meta) = self.files.get_mut(&(volume, object)) {
            meta.head = slot_idx;
        }
    }

    pub(super) fn acquire_free_or_evict(&mut self) -> Option<u32> {
        if let Some(idx) = self.free_slots.pop() {
            debug_assert_eq!(self.slots[idx as usize].state, SlotState::Free);
            debug_assert_eq!(self.slots[idx as usize].pin_count, 0);
            return Some(idx);
        }
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        // Two passes suffice for clock second-chance eviction.
        for _ in 0..(len * 2) {
            let idx = self.clock_hand % len;
            self.clock_hand = (idx + 1) % len;
            let slot = &mut self.slots[idx];
            if slot.state != SlotState::Resident || slot.pin_count > 0 {
                continue;
            }
            if slot.referenced {
                slot.referenced = false;
                continue;
            }
            self.detach_slot(idx as u32, false);
            return self.free_slots.pop();
        }
        None
    }

    pub(super) fn unpin_slot(&mut self, slot_idx: u32) {
        let slot = &mut self.slots[slot_idx as usize];
        debug_assert!(slot.pin_count > 0);
        slot.pin_count -= 1;
        if slot.pin_count == 0 && slot.state == SlotState::RetiredPinned {
            slot.state = SlotState::Free;
            slot.volume = 0;
            slot.object = 0;
            slot.generation = 0;
            slot.proof_serial = 0;
            slot.valid_bytes = 0;
            slot.file_prev = NO_SLOT;
            slot.file_next = NO_SLOT;
            self.free_slots.push(slot_idx);
        }
    }

    pub(super) fn unpin_slices(&mut self, slices: &[PinnedSlice]) {
        for item in slices {
            self.unpin_slot(item.slot_idx);
        }
    }
}

#[inline]
fn hash_key(volume: u64, object: u64, page_index: u64) -> usize {
    let mut h = volume.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= object.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = h.rotate_left(27).wrapping_add(page_index);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    (h ^ (h >> 31)) as usize
}

pub(super) fn hash_lookup(
    buckets: &[u32],
    slots: &[Slot],
    volume: u64,
    object: u64,
    page_index: u64,
) -> Option<u32> {
    if buckets.is_empty() {
        return None;
    }
    let mask = buckets.len() - 1;
    let mut pos = hash_key(volume, object, page_index) & mask;
    loop {
        let idx = buckets[pos];
        if idx == EMPTY_BUCKET {
            return None;
        }
        let slot = &slots[idx as usize];
        if slot.volume == volume && slot.object == object && slot.page_index == page_index {
            return Some(idx);
        }
        pos = (pos + 1) & mask;
    }
}

fn hash_insert(buckets: &mut [u32], slots: &[Slot], slot_idx: u32) {
    let mask = buckets.len() - 1;
    let slot = &slots[slot_idx as usize];
    let mut pos = hash_key(slot.volume, slot.object, slot.page_index) & mask;
    while buckets[pos] != EMPTY_BUCKET {
        pos = (pos + 1) & mask;
    }
    buckets[pos] = slot_idx;
}

fn hash_remove(
    buckets: &mut [u32],
    slots: &[Slot],
    volume: u64,
    object: u64,
    page_index: u64,
) -> bool {
    if buckets.is_empty() {
        return false;
    }
    let mask = buckets.len() - 1;
    let mut pos = hash_key(volume, object, page_index) & mask;
    loop {
        let idx = buckets[pos];
        if idx == EMPTY_BUCKET {
            return false;
        }
        let slot = &slots[idx as usize];
        if slot.volume == volume && slot.object == object && slot.page_index == page_index {
            break;
        }
        pos = (pos + 1) & mask;
    }
    let mut gap = pos;
    let mut cur = (pos + 1) & mask;
    loop {
        let idx = buckets[cur];
        if idx == EMPTY_BUCKET {
            buckets[gap] = EMPTY_BUCKET;
            break;
        }
        let s = &slots[idx as usize];
        let home = hash_key(s.volume, s.object, s.page_index) & mask;
        let dist_home_cur = cur.wrapping_sub(home) & mask;
        let dist_gap_cur = cur.wrapping_sub(gap) & mask;
        if dist_home_cur >= dist_gap_cur {
            buckets[gap] = idx;
            gap = cur;
        }
        cur = (cur + 1) & mask;
    }
    true
}

#[derive(Clone, Copy)]
pub(super) struct PinnedSlice {
    pub(super) slot_idx: u32,
    pub(super) frame_token: u64,
    pub(super) page_off: usize,
    pub(super) len: usize,
}

pub(super) struct PinBatchGuard {
    pub(super) slices: [core::mem::MaybeUninit<PinnedSlice>; PIN_BATCH],
    pub(super) count: usize,
    pub(super) active: bool,
}

impl PinBatchGuard {
    pub(super) fn new() -> Self {
        Self {
            slices: [const { core::mem::MaybeUninit::uninit() }; PIN_BATCH],
            count: 0,
            active: false,
        }
    }

    #[inline(never)]
    pub(super) fn release(&mut self) {
        if !self.active || self.count == 0 {
            self.active = false;
            self.count = 0;
            return;
        }
        let count = self.count;
        // SAFETY: callers initialize `slices[0..self.count]` before setting `active = true`.
        let slices = unsafe {
            core::slice::from_raw_parts(self.slices.as_ptr().cast::<PinnedSlice>(), count)
        };
        CACHE.lock().unpin_slices(slices);
        self.active = false;
        self.count = 0;
    }
}

impl Drop for PinBatchGuard {
    fn drop(&mut self) {
        if self.active && self.count > 0 {
            self.release();
        }
    }
}
