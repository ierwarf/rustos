//! Ring 0 clean file-page cache data plane.
//!
//! - **Owner:** `vfsd` (`VfsPolicy`) owns namespace lookup, permissions, FAT
//!   extent planning, writes, and invalidation policy. `kernel-compat` owns
//!   this bounded clean frame pool, `remote_id -> file` bindings, pin/copyout,
//!   and failover on DVM or service epoch changes.
//! - **Boundary:** All callers, offsets, lengths, file/volume IDs, and page
//!   generations come from `VfsPolicy`-authenticated `vfsd` or Ring 0 VFS read
//!   paths. No paths or filesystem semantics live here.
//! - **Lifecycle:** Frames grow on demand in 64-frame batches up to a dynamic
//!   ceiling derived from usable physical RAM (8 MiB on tiny guests, 256 MiB at
//!   4 GiB, capped at 512 MiB), and shrink via `reclaim_clean_pages` /
//!   `reclaim_under_pressure` when `memory_pressure` or free-frame watermarks
//!   report low memory. Hash buckets grow dynamically (power of 2, load <= 0.5).
//!   A pinned frame cannot be evicted, reclaimed, or overwritten until its
//!   copyout finishes.
//! - **Concurrency:** One `spin::Mutex<CacheState>`; never held across frame
//!   allocation/free, bucket allocation, `memory_pressure` checks, user
//!   copyin/copyout, DVM checks, or service lease lookups.
//! - **Failure:** Allocation pressure caps growth cleanly and reclaims unpinned
//!   clean pages without touching dirty or pinned pages; stale proof/epoch,
//!   active `inotify` watches, dirty files, or retired generations fail closed
//!   to `Miss` so reads fall back to `vfsd` / `pagerd`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use spin::Mutex;

#[path = "vfs_clean_cache_identity.rs"]
mod identity;
use identity::{DirtyIdentity, dirty_identity_allows_rebind};

pub(crate) const PAGE_SIZE: usize = 4096;
pub(crate) const MIN_CLEAN_PAGES: usize = 2048; // 8 MiB floor for tiny RAM guests.
pub(crate) const DEFAULT_CLEAN_PAGES: usize = 8192; // 32 MiB fallback when usable RAM is unknown/tests.
pub(crate) const HARD_MAX_CLEAN_PAGES: usize = 131_072; // 512 MiB hard ceiling.
pub(crate) const MAX_DIRTY_PAGES: usize = 2048;
const SLAB_ALLOC_PAGES: usize = 64;
const RECLAIM_BATCH: usize = 256;
const INITIAL_BUCKET_COUNT: usize = 1024; // Power of 2; grows dynamically to keep load <= 0.5.
const EMPTY_BUCKET: u32 = u32::MAX;
const NO_SLOT: u32 = u32::MAX;
const PIN_BATCH: usize = 64;
const DRAIN_BATCH: usize = rustos_user_abi::syscall::VFS_CLEAN_CACHE_MAX_DRAIN_PAGES;
const MAX_RETIRED_TOMBSTONES: usize = 1024;
#[cfg(test)]
const MIB: u64 = 1024 * 1024;
static POOL_AT_CAPACITY: AtomicBool = AtomicBool::new(false);
static CACHED_MAX_CLEAN_PAGES: AtomicUsize = AtomicUsize::new(0);

/// Dynamic clean-page ceiling derived from total usable physical RAM:
/// 1/16 of usable RAM rounded down to a `SLAB_ALLOC_PAGES` multiple, clamped
/// to `[MIN_CLEAN_PAGES, HARD_MAX_CLEAN_PAGES]` (8 MiB ..= 512 MiB).
/// - < 256 MiB: 2,048 pages (8 MiB)
/// - 256 MiB: 4,096 pages (16 MiB)
/// - 512 MiB: 8,192 pages (32 MiB)
/// - 1 GiB: 16,384 pages (64 MiB)
/// - 2 GiB: 32,768 pages (128 MiB)
/// - 4 GiB: 65,536 pages (256 MiB)
/// - >= 8 GiB: 131,072 pages (512 MiB)
pub(crate) fn max_clean_pages_for_usable(usable_bytes: u64) -> usize {
    if usable_bytes == 0 {
        return DEFAULT_CLEAN_PAGES;
    }
    let raw = usable_bytes / (16 * PAGE_SIZE as u64);
    let clamped = usize::try_from(raw)
        .unwrap_or(HARD_MAX_CLEAN_PAGES)
        .clamp(MIN_CLEAN_PAGES, HARD_MAX_CLEAN_PAGES);
    (clamped / SLAB_ALLOC_PAGES) * SLAB_ALLOC_PAGES
}

#[inline]
const fn bucket_count_for(slot_capacity: usize) -> usize {
    let min_for_load = slot_capacity.saturating_mul(2);
    let base = if min_for_load < INITIAL_BUCKET_COUNT {
        INITIAL_BUCKET_COUNT
    } else {
        min_for_load
    };
    base.next_power_of_two()
}

/// Computes how many *additional* frames may be allocated right now without
/// exceeding the usable-RAM ceiling or eating into `2 * min_free_bytes`.
pub(crate) fn compute_additional_growth_pages(
    backed_frames: usize,
    usable_bytes: u64,
    free_bytes: u64,
    min_free_bytes: u64,
) -> usize {
    let ceiling = max_clean_pages_for_usable(usable_bytes);
    let cap_headroom = ceiling.saturating_sub(backed_frames);
    if cap_headroom == 0 || (free_bytes == 0 && min_free_bytes == 0) {
        return cap_headroom;
    }
    let reserve = min_free_bytes.saturating_mul(2);
    if free_bytes <= reserve {
        return 0;
    }
    let free_headroom =
        usize::try_from((free_bytes - reserve) / PAGE_SIZE as u64).unwrap_or(cap_headroom);
    cap_headroom.min(free_headroom)
}

#[inline]
fn low_pressure_from_watermarks(free_bytes: u64, min_free_bytes: u64, subscriber_low: bool) -> bool {
    subscriber_low || (min_free_bytes > 0 && free_bytes <= min_free_bytes.saturating_mul(2))
}

#[cfg(not(test))]
fn memory_snapshot() -> (u64, u64, u64, bool) {
    let usable = kernel_mm::api::phys::usable_bytes();
    let free = kernel_mm::api::phys::free_bytes();
    let min_free = kernel_mm::api::phys::min_free_bytes();
    let sub_low = crate::memory_pressure::is_low(crate::memory_pressure::Subscriber::Pager)
        || crate::memory_pressure::is_low(crate::memory_pressure::Subscriber::Rootd);
    (usable, free, min_free, sub_low)
}

#[cfg(test)]
struct TestMemOverride {
    active: AtomicBool,
    usable_bytes: core::sync::atomic::AtomicU64,
    free_bytes: core::sync::atomic::AtomicU64,
    min_free_bytes: core::sync::atomic::AtomicU64,
    subscriber_low: AtomicBool,
}

#[cfg(test)]
static TEST_MEM_OVERRIDE: TestMemOverride = TestMemOverride {
    active: AtomicBool::new(false),
    usable_bytes: core::sync::atomic::AtomicU64::new(0),
    free_bytes: core::sync::atomic::AtomicU64::new(0),
    min_free_bytes: core::sync::atomic::AtomicU64::new(0),
    subscriber_low: AtomicBool::new(false),
};

#[cfg(test)]
fn memory_snapshot() -> (u64, u64, u64, bool) {
    if TEST_MEM_OVERRIDE.active.load(Ordering::Acquire) {
        (
            TEST_MEM_OVERRIDE.usable_bytes.load(Ordering::Acquire),
            TEST_MEM_OVERRIDE.free_bytes.load(Ordering::Acquire),
            TEST_MEM_OVERRIDE.min_free_bytes.load(Ordering::Acquire),
            TEST_MEM_OVERRIDE.subscriber_low.load(Ordering::Acquire),
        )
    } else {
        (0, 0, 0, false)
    }
}

pub(crate) fn max_clean_pages() -> usize {
    #[cfg(test)]
    if TEST_MEM_OVERRIDE.active.load(Ordering::Acquire) {
        return max_clean_pages_for_usable(TEST_MEM_OVERRIDE.usable_bytes.load(Ordering::Acquire));
    }
    let cached = CACHED_MAX_CLEAN_PAGES.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let (usable, _, _, _) = memory_snapshot();
    let computed = max_clean_pages_for_usable(usable);
    if usable != 0 {
        CACHED_MAX_CLEAN_PAGES.store(computed, Ordering::Relaxed);
    }
    computed
}

#[inline]
pub(crate) fn is_under_pressure() -> bool {
    let (_, free, min_free, sub_low) = memory_snapshot();
    low_pressure_from_watermarks(free, min_free, sub_low)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CleanCacheError {
    Invalid,
    Fault(i64),
}

static INOTIFY_WATCHES_ACTIVE: AtomicBool = AtomicBool::new(false);
static CACHE: Mutex<CacheState> = Mutex::new(CacheState::new());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CacheReadOutcome {
    Miss,
    Hit { copied: usize, eof: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CacheWriteOutcome {
    Miss,
    Hit { written: usize },
}

/// Canonical identity for read-only demand-map lookups into Ring 0 clean pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CleanFileKey {
    pub volume: u64,
    pub object: u64,
    pub generation: u64,
    pub storage_epoch: u64,
    pub file_len: u64,
}

impl CleanFileKey {
    pub(crate) const fn from_vfs_identity(
        file: &rustos_user_abi::syscall::VfsFileIdentityWire,
    ) -> Option<Self> {
        if !file.is_canonical() || !file.allows_demand_map() || file.volume == 0 {
            return None;
        }
        Some(Self {
            volume: file.volume,
            object: file.object,
            generation: file.generation,
            storage_epoch: file.storage_epoch,
            file_len: file.len,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SlotState {
    Free,
    Filling,
    Resident,
    Dirty,
    RetiredPinned,
}

#[cfg(not(test))]
pub(crate) struct FrameBacking {
    phys: x86_64::PhysAddr,
}

#[cfg(not(test))]
impl FrameBacking {
    #[inline]
    pub(crate) fn from_phys(phys: x86_64::PhysAddr) -> Self {
        Self { phys }
    }

    #[inline]
    pub(crate) fn into_phys(self) -> x86_64::PhysAddr {
        self.phys
    }

    #[inline]
    fn addr_token(&self) -> u64 {
        kernel_mm::api::virt::higher_half_addr(self.phys.as_u64())
    }

    #[inline]
    pub(crate) unsafe fn slice_from_token<'a>(token: u64) -> &'a [u8] {
        unsafe { core::slice::from_raw_parts(token as *const u8, PAGE_SIZE) }
    }

    #[inline]
    unsafe fn mut_slice_from_token<'a>(token: u64) -> &'a mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(token as *mut u8, PAGE_SIZE) }
    }

    fn alloc_batch(max_needed: usize, out: &mut Vec<Self>) {
        let want = max_needed.clamp(1, SLAB_ALLOC_PAGES);
        let mut phys = [x86_64::PhysAddr::zero(); SLAB_ALLOC_PAGES];
        let got = kernel_mm::api::phys::alloc_frames_batch_user(&mut phys[..want]);
        out.reserve(got);
        for addr in &phys[..got] {
            out.push(Self { phys: *addr });
        }
    }

    fn release(self) {
        kernel_mm::api::phys::free_frame(self.phys);
    }
}

#[cfg(test)]
pub(crate) struct FrameBacking {
    ptr: *mut [u8; PAGE_SIZE],
}

// SAFETY: host test backing helper transfers only its owned page allocation between test threads.
#[cfg(test)]
unsafe impl Send for FrameBacking {}

#[cfg(test)]
impl FrameBacking {
    #[inline]
    fn addr_token(&self) -> u64 {
        self.ptr as usize as u64
    }

    #[inline]
    pub(crate) unsafe fn slice_from_token<'a>(token: u64) -> &'a [u8] {
        let ptr = token as usize as *const u8;
        unsafe { core::slice::from_raw_parts(ptr, PAGE_SIZE) }
    }

    #[inline]
    unsafe fn mut_slice_from_token<'a>(token: u64) -> &'a mut [u8] {
        let ptr = token as usize as *mut u8;
        unsafe { core::slice::from_raw_parts_mut(ptr, PAGE_SIZE) }
    }

    fn alloc_batch(max_needed: usize, out: &mut Vec<Self>) {
        let want = max_needed.clamp(1, SLAB_ALLOC_PAGES);
        out.reserve(want);
        for _ in 0..want {
            let boxed = alloc::boxed::Box::new([0_u8; PAGE_SIZE]);
            out.push(Self {
                ptr: alloc::boxed::Box::into_raw(boxed),
            });
        }
    }

    fn release(mut self) {
        let ptr = core::mem::replace(&mut self.ptr, core::ptr::null_mut());
        if !ptr.is_null() {
            unsafe {
                drop(alloc::boxed::Box::from_raw(ptr));
            }
        }
    }
}

#[cfg(test)]
impl Drop for FrameBacking {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            let ptr = core::mem::replace(&mut self.ptr, core::ptr::null_mut());
            unsafe {
                drop(alloc::boxed::Box::from_raw(ptr));
            }
        }
    }
}

struct Slot {
    frame: Option<FrameBacking>,
    volume: u64,
    object: u64,
    page_index: u64,
    generation: u64,
    proof_serial: u64,
    write_seq: u64,
    valid_bytes: u16,
    pin_count: u32,
    state: SlotState,
    referenced: bool,
    file_prev: u32,
    file_next: u32,
}

impl Slot {
    fn new(frame: FrameBacking) -> Self {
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
struct FileMeta {
    vfsd_epoch: u64,
    generation: u64,
    dvm_generation: u64,
    proof_serial: u64,
    file_len: u64,
    writable_len: u64,
    head: u32,
}

#[derive(Clone, Copy)]
struct RemoteBinding {
    vfsd_epoch: u64,
    volume: u64,
    object: u64,
    writable: bool,
}

struct RetiredTombstones {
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

    fn retired_through(&self, key: (u64, u64)) -> u64 {
        self.map.get(&key).copied().unwrap_or(0)
    }
}

struct CacheState {
    last_vfsd_epoch: u64,
    clock_hand: usize,
    next_write_seq: u64,
    indexed_count: usize,
    backed_frames: usize,
    buckets: Vec<u32>,
    slots: Vec<Slot>,
    free_slots: Vec<u32>,
    unbacked_slots: Vec<u32>,
    dirty_index: BTreeMap<(u64, u64, u64), u32>,
    files: BTreeMap<(u64, u64), FileMeta>,
    bindings: BTreeMap<u64, RemoteBinding>,
    tombstones: RetiredTombstones,
}

impl CacheState {
    const fn new() -> Self {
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
    fn can_hash_insert(&self) -> bool {
        !self.buckets.is_empty() && self.indexed_count < self.buckets.len()
    }

    fn insert_index(&mut self, slot_idx: u32) {
        debug_assert!(self.can_hash_insert());
        hash_insert(&mut self.buckets, &self.slots, slot_idx);
        self.indexed_count += 1;
    }

    fn remove_index(&mut self, volume: u64, object: u64, page_index: u64) {
        if hash_remove(&mut self.buckets, &self.slots, volume, object, page_index) {
            self.indexed_count = self.indexed_count.saturating_sub(1);
        }
    }

    fn install_buckets(&mut self, mut new_buckets: Vec<u32>) {
        if !new_buckets.len().is_power_of_two() || new_buckets.len() <= self.buckets.len() {
            return;
        }
        let mut count = 0usize;
        for (idx, slot) in self.slots.iter().enumerate() {
            if matches!(slot.state, SlotState::Resident | SlotState::Dirty) {
                hash_insert(&mut new_buckets, &self.slots, idx as u32);
                count += 1;
            }
        }
        self.buckets = new_buckets;
        self.indexed_count = count;
    }

    fn alloc_write_seq(&mut self) -> u64 {
        let seq = self.next_write_seq;
        self.next_write_seq = self.next_write_seq.wrapping_add(1).max(1);
        seq
    }

    fn sync_epoch(&mut self, vfsd_epoch: u64) {
        if vfsd_epoch != 0 && self.last_vfsd_epoch != vfsd_epoch {
            if self.dirty_index.is_empty() {
                self.clear_all(vfsd_epoch);
            } else {
                // Preserve buffered dirty frames across a vfsd-only restart so the
                // replacement vfsd incarnation can drain them instead of losing data.
                self.last_vfsd_epoch = vfsd_epoch;
                self.bindings.clear();
                self.tombstones.clear();
                let resident_slots: Vec<u32> = self
                    .slots
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| (s.state == SlotState::Resident).then_some(i as u32))
                    .collect();
                for idx in resident_slots {
                    self.detach_slot(idx, false);
                }
                let dirty_keys: Vec<(u64, u64)> = self
                    .dirty_index
                    .keys()
                    .map(|&(v, o, _)| (v, o))
                    .collect();
                self.files.retain(|key, meta| {
                    if dirty_keys.binary_search(key).is_ok() {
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

    fn clear_all(&mut self, new_epoch: u64) {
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

    fn dirty_identity_allows(&self, key: (u64, u64), requested: DirtyIdentity) -> bool {
        let mut dirty = self.dirty_index.range((key.0, key.1, 0)..=(key.0, key.1, u64::MAX));
        let Some((_, &first)) = dirty.next() else { return true };
        let Some(meta) = self.files.get(&key) else { return false };
        let existing = DirtyIdentity { generation: meta.generation, dvm_generation: meta.dvm_generation, proof_serial: meta.proof_serial };
        let matches = |idx: u32| {
            let slot = &self.slots[idx as usize];
            slot.state == SlotState::Dirty && slot.generation == requested.generation && slot.proof_serial == requested.proof_serial
        };
        dirty_identity_allows_rebind(existing, requested, matches(first) && dirty.all(|(_, &idx)| matches(idx)))
    }

    fn retire_file(&mut self, volume: u64, object: u64, generation: u64, discard_dirty: bool) {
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

    fn detach_slot(&mut self, slot_idx: u32, allow_dirty: bool) {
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

    fn link_slot_to_file(&mut self, volume: u64, object: u64, slot_idx: u32) {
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

    fn acquire_free_or_evict(&mut self) -> Option<u32> {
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

    fn unpin_slices(&mut self, slices: &[PinnedSlice]) {
        for item in slices {
            let slot_idx = item.slot_idx;
            let slot = &mut self.slots[slot_idx as usize];
            debug_assert!(slot.pin_count > 0);
            slot.pin_count -= 1;
            if slot.pin_count == 0 && slot.state == SlotState::RetiredPinned {
                slot.state = SlotState::Free;
                slot.volume = 0;
                slot.object = 0;
                slot.generation = 0;
                slot.proof_serial = 0;
                slot.file_prev = NO_SLOT;
                slot.file_next = NO_SLOT;
                self.free_slots.push(slot_idx);
            }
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

fn hash_lookup(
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
struct PreparedPage {
    slot_idx: u32,
    frame_token: u64,
    page_index: u64,
    valid_bytes: usize,
    src_offset: usize,
}

#[derive(Clone, Copy)]
struct PinnedSlice {
    slot_idx: u32,
    frame_token: u64,
    page_off: usize,
    len: usize,
}

struct PinBatchGuard {
    slices: [core::mem::MaybeUninit<PinnedSlice>; PIN_BATCH],
    count: usize,
    active: bool,
}

impl PinBatchGuard {
    fn new() -> Self {
        Self {
            slices: [const { core::mem::MaybeUninit::uninit() }; PIN_BATCH],
            count: 0,
            active: false,
        }
    }

    #[inline(never)]
    fn release(&mut self) {
        if !self.active || self.count == 0 {
            self.active = false;
            self.count = 0;
            return;
        }
        let count = self.count;
        // SAFETY: `try_read_range` initialized `slices[0..self.count]` before setting `active = true`.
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

pub(crate) fn set_inotify_active(active: bool) {
    // Serialize the admission boundary with writes committing under CACHE
    // and reads acquiring a new batch of pins. In-flight, admitted reads may
    // finish copying their pins, but no new batch bypasses an active watch.
    let _cache = CACHE.lock();
    INOTIFY_WATCHES_ACTIVE.store(active, Ordering::Release);
}

#[inline]
pub(crate) fn inotify_active() -> bool {
    INOTIFY_WATCHES_ACTIVE.load(Ordering::Acquire)
}

pub(crate) fn retire(vfsd_epoch: u64, volume: u64, object: u64, generation: u64) {
    let mut cache = CACHE.lock();
    cache.sync_epoch(vfsd_epoch);
    if volume == 0 && object == 0 {
        // Global retirement is not an acknowledgement: dirty pages must stay
        // drainable, and pinned readers must retain their frames until unpin.
        cache.bindings.clear();
        let keys: Vec<(u64, u64)> = cache.files.keys().copied().collect();
        for (volume, object) in keys {
            cache.retire_file(volume, object, 0, false);
            if let Some(meta) = cache.files.get_mut(&(volume, object)) {
                // Reject a fill already copying outside the lock.
                meta.proof_serial = 0;
            }
        }
        return;
    }
    cache.retire_file(volume, object, generation, false);
}

#[cfg(test)]
pub(crate) fn bind_remote(
    vfsd_epoch: u64,
    remote_id: u64,
    volume: u64,
    object: u64,
    generation: u64,
    proof_serial: u64,
    file_len: u64,
) -> Result<(), CleanCacheError> {
    bind_remote_with_mode(
        vfsd_epoch,
        remote_id,
        volume,
        object,
        generation,
        1,
        proof_serial,
        file_len,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn bind_remote_with_mode(
    vfsd_epoch: u64,
    remote_id: u64,
    volume: u64,
    object: u64,
    generation: u64,
    dvm_generation: u64,
    proof_serial: u64,
    file_len: u64,
    writable: bool,
) -> Result<(), CleanCacheError> {
    if vfsd_epoch == 0
        || remote_id == 0
        || volume == 0
        || object == 0
        || generation == 0
        || dvm_generation == 0
        || proof_serial == 0
    {
        return Err(CleanCacheError::Invalid);
    }
    let mut cache = CACHE.lock();
    cache.sync_epoch(vfsd_epoch);
    let key = (volume, object);
    if generation <= cache.tombstones.retired_through(key) {
        return Ok(());
    }
    if !cache.dirty_identity_allows(key, DirtyIdentity { generation, dvm_generation, proof_serial }) {
        return Err(CleanCacheError::Invalid);
    }
    if let Some(existing) = cache.files.get(&key).copied() {
        if existing.generation != generation
            || existing.dvm_generation != dvm_generation
            || existing.proof_serial != proof_serial
        {
            cache.retire_file(volume, object, existing.generation, false);
            let surviving_head = cache.files.get(&key).map_or(NO_SLOT, |meta| meta.head);
            cache.files.insert(
                key,
                FileMeta {
                    vfsd_epoch,
                    generation,
                    dvm_generation,
                    proof_serial,
                    file_len,
                    writable_len: if writable { file_len } else { 0 },
                    head: surviving_head,
                },
            );
        } else if let Some(entry) = cache.files.get_mut(&key) {
            entry.file_len = file_len;
            if writable {
                entry.writable_len = file_len;
            }
        }
    } else {
        cache.files.insert(
            key,
            FileMeta {
                vfsd_epoch,
                generation,
                dvm_generation,
                proof_serial,
                file_len,
                writable_len: if writable { file_len } else { 0 },
                head: NO_SLOT,
            },
        );
    }
    cache.bindings.insert(
        remote_id,
        RemoteBinding {
            vfsd_epoch,
            volume,
            object,
            writable,
        },
    );
    Ok(())
}

fn ensure_pool_frames(
    vfsd_epoch: u64,
    min_free: usize,
    target_total: usize,
    retired_check: Option<((u64, u64), u64)>,
) -> bool {
    enum Step {
        Done,
        GrowBuckets(usize),
        AllocFrames(usize),
    }

    loop {
        let (usable, free, min_free_bytes, sub_low) = memory_snapshot();
        let ceiling = max_clean_pages_for_usable(usable);
        let under_pressure = low_pressure_from_watermarks(free, min_free_bytes, sub_low);
        if under_pressure {
            let _ = reclaim_clean_pages(RECLAIM_BATCH);
            return true;
        }
        let limit = target_total.min(ceiling);
        let step = {
            let mut cache = CACHE.lock();
            cache.sync_epoch(vfsd_epoch);
            if let Some((key, generation)) = retired_check {
                if generation <= cache.tombstones.retired_through(key) {
                    return false;
                }
            }
            let free_deficit = min_free.saturating_sub(cache.free_slots.len());
            let total_deficit = limit.saturating_sub(cache.backed_frames);
            let headroom =
                compute_additional_growth_pages(cache.backed_frames, usable, free, min_free_bytes);
            if cache.backed_frames >= ceiling {
                POOL_AT_CAPACITY.store(true, Ordering::Release);
            } else {
                POOL_AT_CAPACITY.store(false, Ordering::Release);
            }
            let need_alloc = if headroom == 0 || (free_deficit == 0 && total_deficit == 0) {
                0
            } else if free_deficit == 0 {
                total_deficit.min(headroom).min(SLAB_ALLOC_PAGES)
            } else {
                headroom.min(SLAB_ALLOC_PAGES)
            };
            let extra_slots = need_alloc.saturating_sub(cache.unbacked_slots.len());
            let desired_slot_cap = cache.slots.len().saturating_add(extra_slots);
            let want_buckets = if desired_slot_cap == 0 && cache.buckets.is_empty() {
                0
            } else {
                bucket_count_for(desired_slot_cap)
            };
            if want_buckets > cache.buckets.len() {
                Step::GrowBuckets(want_buckets)
            } else if need_alloc > 0 {
                Step::AllocFrames(need_alloc)
            } else {
                Step::Done
            }
        };
        match step {
            Step::Done => return true,
            Step::GrowBuckets(new_len) => {
                let mut new_buckets = Vec::new();
                if new_buckets.try_reserve_exact(new_len).is_err() {
                    return true;
                }
                new_buckets.resize(new_len, EMPTY_BUCKET);
                let mut cache = CACHE.lock();
                cache.sync_epoch(vfsd_epoch);
                cache.install_buckets(new_buckets);
            }
            Step::AllocFrames(need_alloc) => {
                let mut batch = Vec::new();
                FrameBacking::alloc_batch(need_alloc, &mut batch);
                if batch.is_empty() {
                    return true;
                }
                let mut overflow = Vec::new();
                {
                    let mut cache = CACHE.lock();
                    cache.sync_epoch(vfsd_epoch);
                    for frame in batch {
                        if cache.backed_frames >= ceiling {
                            overflow.push(frame);
                            continue;
                        }
                        if let Some(idx) = cache.unbacked_slots.pop() {
                            let slot = &mut cache.slots[idx as usize];
                            debug_assert_eq!(slot.state, SlotState::Free);
                            debug_assert!(slot.frame.is_none());
                            slot.frame = Some(frame);
                            cache.free_slots.push(idx);
                            cache.backed_frames += 1;
                        } else {
                            let idx = cache.slots.len() as u32;
                            cache.slots.push(Slot::new(frame));
                            cache.free_slots.push(idx);
                            cache.backed_frames += 1;
                        }
                    }
                    if cache.backed_frames >= ceiling {
                        POOL_AT_CAPACITY.store(true, Ordering::Release);
                    }
                }
                for frame in overflow {
                    frame.release();
                }
            }
        }
    }
}

/// Reclaims up to `max_pages` unpinned clean or free frames back to the
/// physical allocator. Never touches `Dirty`, `Filling`, `RetiredPinned`, or
/// pinned (`pin_count > 0`) slots, and never frees frames under `CACHE.lock()`.
pub(crate) fn reclaim_clean_pages(max_pages: usize) -> usize {
    if max_pages == 0 {
        return 0;
    }
    let mut total_reclaimed = 0usize;
    while total_reclaimed < max_pages {
        let want = (max_pages - total_reclaimed).min(RECLAIM_BATCH);
        let mut chunk = Vec::with_capacity(want);
        {
            let mut cache = CACHE.lock();
            while chunk.len() < want {
                let Some(idx) = cache.free_slots.pop() else {
                    break;
                };
                let slot = &mut cache.slots[idx as usize];
                debug_assert_eq!(slot.state, SlotState::Free);
                debug_assert_eq!(slot.pin_count, 0);
                if let Some(frame) = slot.frame.take() {
                    cache.unbacked_slots.push(idx);
                    cache.backed_frames = cache.backed_frames.saturating_sub(1);
                    chunk.push(frame);
                }
            }
            let len = cache.slots.len();
            if chunk.len() < want && len > 0 {
                let max_steps = len * 2;
                let mut steps = 0usize;
                while chunk.len() < want && steps < max_steps {
                    steps += 1;
                    let idx = cache.clock_hand % len;
                    cache.clock_hand = (idx + 1) % len;
                    let (is_victim, referenced) = {
                        let slot = &cache.slots[idx];
                        (
                            slot.state == SlotState::Resident && slot.pin_count == 0,
                            slot.referenced,
                        )
                    };
                    if !is_victim {
                        continue;
                    }
                    if referenced {
                        cache.slots[idx].referenced = false;
                        continue;
                    }
                    cache.detach_slot(idx as u32, false);
                    let pos = cache.free_slots.iter().rposition(|&s| s == idx as u32);
                    if let Some(free_pos) = pos {
                        let free_idx = cache.free_slots.swap_remove(free_pos);
                        let slot = &mut cache.slots[free_idx as usize];
                        if let Some(frame) = slot.frame.take() {
                            cache.unbacked_slots.push(free_idx);
                            cache.backed_frames = cache.backed_frames.saturating_sub(1);
                            chunk.push(frame);
                        }
                    }
                }
            }
            if !chunk.is_empty() {
                POOL_AT_CAPACITY.store(false, Ordering::Release);
            }
        }
        let got = chunk.len();
        for frame in chunk {
            frame.release();
        }
        if got == 0 {
            break;
        }
        total_reclaimed += got;
    }
    total_reclaimed
}

/// Reclaims up to `max_pages` clean unpinned frames only when `memory_pressure`
/// or physical free-page watermarks report low memory.
pub(crate) fn reclaim_under_pressure(max_pages: usize) -> usize {
    if is_under_pressure() {
        reclaim_clean_pages(max_pages)
    } else {
        0
    }
}

pub(crate) fn prewarm(vfsd_epoch: u64, target_pages: usize) -> Result<(), CleanCacheError> {
    if vfsd_epoch == 0 {
        return Err(CleanCacheError::Invalid);
    }
    let _ = ensure_pool_frames(vfsd_epoch, 0, target_pages, None);
    Ok(())
}

pub(crate) fn unbind_remote(remote_id: u64) {
    if remote_id == 0 {
        return;
    }
    let _ = CACHE.lock().bindings.remove(&remote_id);
}

/// Populates up to `MAX_SUPPLY_PAGES` pages cleanly using `copy_from_src(src_off, dst)`
/// outside the cache mutex. `offset` must be 4 KiB-aligned.
#[allow(clippy::too_many_arguments)]
pub(crate) fn supply_pages(
    vfsd_epoch: u64,
    volume: u64,
    object: u64,
    generation: u64,
    dvm_generation: u64,
    proof_serial: u64,
    file_len: u64,
    offset: u64,
    data_len: usize,
    remote_id: u64,
    mut copy_from_src: impl FnMut(usize, &mut [u8]) -> Result<(), i64>,
) -> Result<(), CleanCacheError> {
    let end = offset.checked_add(data_len as u64).ok_or(CleanCacheError::Invalid)?;
    if vfsd_epoch == 0
        || volume == 0
        || object == 0
        || generation == 0
        || dvm_generation == 0
        || proof_serial == 0
        || !offset.is_multiple_of(PAGE_SIZE as u64)
        || data_len == 0
        || data_len > 512 * 1024
        || end > file_len
        || (!data_len.is_multiple_of(PAGE_SIZE) && end != file_len)
    {
        return Err(CleanCacheError::Invalid);
    }

    let page_count = data_len.div_ceil(PAGE_SIZE);
    let start_page = offset / PAGE_SIZE as u64;
    let key = (volume, object);

    // Ensure enough frames exist in the pool before acquiring Filling slots.
    if !ensure_pool_frames(vfsd_epoch, page_count, 0, Some((key, generation))) {
        return Ok(());
    }

    let mut prepared: Vec<PreparedPage> = Vec::with_capacity(page_count);
    {
        let mut cache = CACHE.lock();
        cache.sync_epoch(vfsd_epoch);
        if generation <= cache.tombstones.retired_through(key) {
            return Ok(());
        }
        if !cache.dirty_identity_allows(key, DirtyIdentity { generation, dvm_generation, proof_serial }) {
            return Err(CleanCacheError::Invalid);
        }
        if let Some(existing) = cache.files.get(&key).copied() {
            if existing.generation != generation
                || existing.dvm_generation != dvm_generation
                || existing.proof_serial != proof_serial
            {
                cache.retire_file(volume, object, existing.generation, false);
            }
        }
        let surviving_head = cache.files.get(&key).map_or(NO_SLOT, |meta| meta.head);
        cache
            .files
            .entry(key)
            .and_modify(|meta| {
                meta.vfsd_epoch = vfsd_epoch;
                meta.file_len = file_len;
                meta.generation = generation;
                meta.dvm_generation = dvm_generation;
                meta.proof_serial = proof_serial;
            })
            .or_insert(FileMeta {
                vfsd_epoch,
                generation,
                dvm_generation,
                proof_serial,
                file_len,
                writable_len: 0,
                head: surviving_head,
            });
        if remote_id != 0 {
            let keep_writable = cache
                .bindings
                .get(&remote_id)
                .is_some_and(|b| b.writable && b.volume == volume && b.object == object);
            cache.bindings.insert(
                remote_id,
                RemoteBinding {
                    vfsd_epoch,
                    volume,
                    object,
                    writable: keep_writable,
                },
            );
        }

        for page_i in 0..page_count {
            let page_index = start_page + page_i as u64;
            let src_offset = page_i * PAGE_SIZE;
            let valid_bytes = (data_len - src_offset).min(PAGE_SIZE);
            if let Some(existing_idx) =
                hash_lookup(&cache.buckets, &cache.slots, volume, object, page_index)
            {
                let slot = &mut cache.slots[existing_idx as usize];
                if slot.state == SlotState::Dirty {
                    continue;
                }
                if slot.state == SlotState::Resident
                    && slot.generation == generation
                    && slot.proof_serial == proof_serial
                    && valid_bytes == PAGE_SIZE
                {
                    slot.referenced = true;
                    continue;
                }
                cache.detach_slot(existing_idx, false);
            }
            let Some(slot_idx) = cache.acquire_free_or_evict() else {
                break;
            };
            let slot = &mut cache.slots[slot_idx as usize];
            let Some(frame) = slot.frame.as_ref() else {
                continue;
            };
            let frame_token = frame.addr_token();
            slot.state = SlotState::Filling;
            slot.volume = volume;
            slot.object = object;
            slot.page_index = page_index;
            slot.generation = generation;
            slot.proof_serial = proof_serial;
            slot.valid_bytes = valid_bytes as u16;
            slot.pin_count = 0;
            slot.referenced = false;
            prepared.push(PreparedPage {
                slot_idx,
                frame_token,
                page_index,
                valid_bytes,
                src_offset,
            });
        }
    }

    if prepared.is_empty() {
        return Ok(());
    }

    let mut copy_err: Option<i64> = None;
    for item in &prepared {
        // Safety: slot_idx is in `Filling`, unreachable from index/eviction/readers.
        let buf = unsafe { FrameBacking::mut_slice_from_token(item.frame_token) };
        if let Err(errno) = copy_from_src(item.src_offset, &mut buf[..item.valid_bytes]) {
            copy_err = Some(errno);
            break;
        }
        if item.valid_bytes < PAGE_SIZE {
            buf[item.valid_bytes..PAGE_SIZE].fill(0);
        }
    }

    let mut cache_guard = CACHE.lock();
    let cache = &mut *cache_guard;
    let aborted = copy_err.is_some()
        || cache.last_vfsd_epoch != vfsd_epoch
        || generation <= cache.tombstones.retired_through(key)
        || cache
            .files
            .get(&key)
            .is_none_or(|m| m.generation != generation || m.proof_serial != proof_serial);

    if aborted {
        for item in prepared {
            let slot = &mut cache.slots[item.slot_idx as usize];
            slot.state = SlotState::Free;
            slot.volume = 0;
            slot.object = 0;
            slot.generation = 0;
            slot.proof_serial = 0;
            slot.file_prev = NO_SLOT;
            slot.file_next = NO_SLOT;
            cache.free_slots.push(item.slot_idx);
        }
        return match copy_err {
            Some(errno) => Err(CleanCacheError::Fault(errno)),
            None => Ok(()),
        };
    }

    for item in prepared {
        if let Some(dup_idx) =
            hash_lookup(&cache.buckets, &cache.slots, volume, object, item.page_index)
        {
            if cache.slots[dup_idx as usize].state == SlotState::Dirty {
                let slot = &mut cache.slots[item.slot_idx as usize];
                slot.state = SlotState::Free;
                slot.volume = 0;
                slot.object = 0;
                slot.generation = 0;
                slot.proof_serial = 0;
                slot.valid_bytes = 0;
                slot.file_prev = NO_SLOT;
                slot.file_next = NO_SLOT;
                cache.free_slots.push(item.slot_idx);
                continue;
            }
            cache.detach_slot(dup_idx, false);
        }
        if !cache.can_hash_insert() {
            let slot = &mut cache.slots[item.slot_idx as usize];
            slot.state = SlotState::Free;
            slot.volume = 0;
            slot.object = 0;
            slot.generation = 0;
            slot.proof_serial = 0;
            slot.valid_bytes = 0;
            slot.file_prev = NO_SLOT;
            slot.file_next = NO_SLOT;
            cache.free_slots.push(item.slot_idx);
            continue;
        }
        {
            let slot = &mut cache.slots[item.slot_idx as usize];
            slot.state = SlotState::Resident;
            slot.valid_bytes = item.valid_bytes as u16;
            slot.referenced = true;
        }
        cache.insert_index(item.slot_idx);
        cache.link_slot_to_file(volume, object, item.slot_idx);
    }
    Ok(())
}

/// Maximum contiguous pages transferred or pinned in one clean-cache ->
/// `library_cache` bridge pass.
pub(crate) const CLEAN_BRIDGE_MAX_PAGES: usize = 8;

/// One clean page prepared for bridging into a `library_cache` demand object.
pub(crate) enum BridgedCleanPage {
    /// Exclusively detached clean frame owned by the caller until either
    /// transferred into `frame_source::supply_frame_source_owned` or restored
    /// via [`restore_unbacked_frames`]. Zero 4 KiB memcpy and zero frame alloc.
    Owned {
        page_index: u64,
        valid_bytes: usize,
        frame: FrameBacking,
    },
    /// Pinned clean frame that could not be detached (e.g. a concurrent reader
    /// holds another pin). Valid until the owning [`CleanBridgeBatch`] drops.
    Copy {
        page_index: u64,
        frame_token: u64,
        valid_bytes: usize,
    },
}

/// Allocation-free batch of clean pages prepared for `library_cache` bridging.
/// Dropping unpins every `Copy` slot and restores any unconsumed `Owned`
/// frames outside any `library_cache` lock.
pub(crate) struct CleanBridgeBatch {
    pages: [Option<BridgedCleanPage>; CLEAN_BRIDGE_MAX_PAGES],
    count: usize,
    copy_slots: [u32; CLEAN_BRIDGE_MAX_PAGES],
    copy_count: usize,
}

impl CleanBridgeBatch {
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub(crate) fn take(&mut self, index: usize) -> Option<BridgedCleanPage> {
        self.pages.get_mut(index).and_then(Option::take)
    }
}

impl Drop for CleanBridgeBatch {
    fn drop(&mut self) {
        if self.copy_count > 0 {
            let mut cache = CACHE.lock();
            for &slot_idx in &self.copy_slots[..self.copy_count] {
                let slot = &mut cache.slots[slot_idx as usize];
                debug_assert!(slot.pin_count > 0);
                slot.pin_count -= 1;
                if slot.pin_count == 0 && slot.state == SlotState::RetiredPinned {
                    slot.state = SlotState::Free;
                    slot.volume = 0;
                    slot.object = 0;
                    slot.generation = 0;
                    slot.proof_serial = 0;
                    slot.file_prev = NO_SLOT;
                    slot.file_next = NO_SLOT;
                    cache.free_slots.push(slot_idx);
                }
            }
            self.copy_count = 0;
        }
        let mut leftovers = [const { None::<FrameBacking> }; CLEAN_BRIDGE_MAX_PAGES];
        let mut n = 0;
        for slot in &mut self.pages[..self.count] {
            if let Some(BridgedCleanPage::Owned { frame, .. }) = slot.take() {
                leftovers[n] = Some(frame);
                n += 1;
            }
        }
        if n > 0 {
            restore_unbacked_frames(&mut leftovers[..n]);
        }
    }
}

/// Returns unconsumed or rejected detached frames back to `vfs_clean_cache`'s
/// free frame pool (respecting the usable-RAM ceiling) and frees any overflow
/// strictly outside `CACHE.lock()`.
pub(crate) fn restore_unbacked_frames(frames: &mut [Option<FrameBacking>]) {
    let mut overflow = [const { None::<FrameBacking> }; CLEAN_BRIDGE_MAX_PAGES];
    let mut overflow_len = 0;
    let ceiling = max_clean_pages();
    {
        let mut cache = CACHE.lock();
        for item in frames.iter_mut() {
            let Some(frame) = item.take() else { continue };
            if cache.backed_frames >= ceiling {
                if overflow_len < overflow.len() {
                    overflow[overflow_len] = Some(frame);
                    overflow_len += 1;
                } else {
                    drop(cache);
                    frame.release();
                    cache = CACHE.lock();
                }
                continue;
            }
            if let Some(idx) = cache.unbacked_slots.pop() {
                let slot = &mut cache.slots[idx as usize];
                debug_assert_eq!(slot.state, SlotState::Free);
                debug_assert!(slot.frame.is_none());
                slot.frame = Some(frame);
                cache.free_slots.push(idx);
                cache.backed_frames += 1;
            } else {
                let idx = cache.slots.len() as u32;
                cache.slots.push(Slot::new(frame));
                cache.free_slots.push(idx);
                cache.backed_frames += 1;
            }
        }
        if cache.backed_frames < ceiling {
            POOL_AT_CAPACITY.store(false, Ordering::Release);
        }
    }
    for slot in &mut overflow[..overflow_len] {
        if let Some(frame) = slot.take() {
            frame.release();
        }
    }
}

/// Prepares up to `max_pages` (capped at [`CLEAN_BRIDGE_MAX_PAGES`]) clean
/// resident pages for zero-copy transfer into `library_cache`.
///
/// Only pages whose bit is set in `missing_mask` are detached or returned.
/// When a page has no competing reader (`pin_count == 1`), its exclusive
/// `FrameBacking` is detached directly (`BridgedCleanPage::Owned`) so
/// `library_cache` adopts the physical frame with zero 4 KiB memcpy and zero
/// `alloc_frame()`. Concurrent-reader pages fall back cleanly to
/// `BridgedCleanPage::Copy`. Never holds `CACHE.lock()` across
/// `verify_live_proof` or any `library_cache` operation.
pub(crate) fn prepare_clean_bridge_batch(
    key: CleanFileKey,
    first_page: u64,
    max_pages: usize,
    missing_mask: u8,
    mut verify_live_proof: impl FnMut(u64, u64, u64) -> bool,
) -> Option<CleanBridgeBatch> {
    if max_pages == 0
        || missing_mask == 0
        || inotify_active()
        || key.volume == 0
        || key.object == 0
        || key.generation == 0
        || key.storage_epoch == 0
        || key.file_len == 0
    {
        return None;
    }
    let start_offset = first_page.checked_mul(PAGE_SIZE as u64)?;
    if start_offset >= key.file_len {
        return None;
    }
    let limit = max_pages.min(CLEAN_BRIDGE_MAX_PAGES);
    let mut guard = PinBatchGuard::new();

    let batch_meta = {
        let mut cache = CACHE.lock();
        if inotify_active() {
            return None;
        }
        let fkey = (key.volume, key.object);
        if key.generation <= cache.tombstones.retired_through(fkey) {
            return None;
        }
        if cache
            .dirty_index
            .range((key.volume, key.object, 0)..=(key.volume, key.object, u64::MAX))
            .next()
            .is_some()
        {
            return None;
        }
        let file = cache.files.get(&fkey).copied()?;
        if file.vfsd_epoch == 0
            || file.vfsd_epoch != cache.last_vfsd_epoch
            || file.generation != key.generation
            || file.dvm_generation != key.storage_epoch
            || file.proof_serial == 0
            || file.file_len != key.file_len
        {
            return None;
        }
        let mut count = 0usize;
        while count < limit {
            let Some(page_index) = first_page.checked_add(count as u64) else {
                break;
            };
            let Some(page_offset) = page_index.checked_mul(PAGE_SIZE as u64) else {
                break;
            };
            if page_offset >= key.file_len {
                break;
            }
            let expected_valid = (key.file_len - page_offset).min(PAGE_SIZE as u64) as usize;
            let Some(slot_idx) =
                hash_lookup(&cache.buckets, &cache.slots, key.volume, key.object, page_index)
            else {
                break;
            };
            let slot = &mut cache.slots[slot_idx as usize];
            if slot.state != SlotState::Resident
                || slot.generation != key.generation
                || slot.proof_serial != file.proof_serial
                || slot.valid_bytes as usize != expected_valid
            {
                break;
            }
            let Some(frame) = slot.frame.as_ref() else {
                break;
            };
            slot.pin_count += 1;
            slot.referenced = true;
            guard.slices[count].write(PinnedSlice {
                slot_idx,
                frame_token: frame.addr_token(),
                page_off: 0,
                len: expected_valid,
            });
            count += 1;
        }
        if count == 0 {
            None
        } else {
            guard.count = count;
            guard.active = true;
            Some((file.vfsd_epoch, file.dvm_generation, file.proof_serial))
        }
    };

    let (vfsd_epoch, dvm_generation, proof_serial) = batch_meta?;
    if !verify_live_proof(vfsd_epoch, dvm_generation, proof_serial) {
        guard.release();
        return None;
    }

    let pinned_count = guard.count;
    // Take ownership of the pin batch manually so each slot is either detached
    // (dropping our pin to 0), retained in `batch.copy_slots`, or unpinned here.
    guard.active = false;
    guard.count = 0;

    let mut batch = CleanBridgeBatch {
        pages: [const { None }; CLEAN_BRIDGE_MAX_PAGES],
        count: 0,
        copy_slots: [0; CLEAN_BRIDGE_MAX_PAGES],
        copy_count: 0,
    };

    let mut unpin_only = [0_u32; CLEAN_BRIDGE_MAX_PAGES];
    let mut unpin_only_count = 0;

    {
        let mut cache = CACHE.lock();
        let fkey = (key.volume, key.object);
        let still_valid = !inotify_active()
            && cache.last_vfsd_epoch == vfsd_epoch
            && key.generation > cache.tombstones.retired_through(fkey)
            && cache
                .dirty_index
                .range((key.volume, key.object, 0)..=(key.volume, key.object, u64::MAX))
                .next()
                .is_none()
            && cache.files.get(&fkey).is_some_and(|file| {
                file.vfsd_epoch == vfsd_epoch
                    && file.generation == key.generation
                    && file.dvm_generation == dvm_generation
                    && file.proof_serial == proof_serial
                    && file.file_len == key.file_len
            });

        for i in 0..pinned_count {
            // SAFETY: `0..pinned_count` were initialized under `CACHE.lock()`.
            let item = unsafe { guard.slices[i].assume_init() };
            let want = (missing_mask & (1_u8 << i)) != 0;
            if !still_valid || !want {
                unpin_only[unpin_only_count] = item.slot_idx;
                unpin_only_count += 1;
                continue;
            }
            let can_steal = {
                let slot = &cache.slots[item.slot_idx as usize];
                slot.state == SlotState::Resident
                    && slot.pin_count == 1
                    && slot.generation == key.generation
                    && slot.proof_serial == proof_serial
                    && slot.valid_bytes as usize == item.len
                    && slot.frame.is_some()
            };
            if can_steal {
                let (vol, obj, page_idx, prev, next) = {
                    let slot = &cache.slots[item.slot_idx as usize];
                    (slot.volume, slot.object, slot.page_index, slot.file_prev, slot.file_next)
                };
                cache.remove_index(vol, obj, page_idx);
                if prev != NO_SLOT {
                    cache.slots[prev as usize].file_next = next;
                } else if let Some(file) = cache.files.get_mut(&(vol, obj))
                    && file.head == item.slot_idx
                {
                    file.head = next;
                }
                if next != NO_SLOT {
                    cache.slots[next as usize].file_prev = prev;
                }
                let frame = {
                    let slot = &mut cache.slots[item.slot_idx as usize];
                    slot.pin_count = 0;
                    slot.state = SlotState::Free;
                    slot.volume = 0;
                    slot.object = 0;
                    slot.generation = 0;
                    slot.proof_serial = 0;
                    slot.valid_bytes = 0;
                    slot.referenced = false;
                    slot.file_prev = NO_SLOT;
                    slot.file_next = NO_SLOT;
                    slot.frame.take().expect("checked above")
                };
                cache.unbacked_slots.push(item.slot_idx);
                cache.backed_frames = cache.backed_frames.saturating_sub(1);
                batch.pages[batch.count] = Some(BridgedCleanPage::Owned {
                    page_index: first_page + i as u64,
                    valid_bytes: item.len,
                    frame,
                });
                batch.count += 1;
            } else {
                let can_copy = {
                    let slot = &cache.slots[item.slot_idx as usize];
                    slot.state == SlotState::Resident
                        && slot.generation == key.generation
                        && slot.proof_serial == proof_serial
                        && slot.valid_bytes as usize == item.len
                };
                if can_copy {
                    batch.copy_slots[batch.copy_count] = item.slot_idx;
                    batch.copy_count += 1;
                    batch.pages[batch.count] = Some(BridgedCleanPage::Copy {
                        page_index: first_page + i as u64,
                        frame_token: item.frame_token,
                        valid_bytes: item.len,
                    });
                    batch.count += 1;
                } else {
                    unpin_only[unpin_only_count] = item.slot_idx;
                    unpin_only_count += 1;
                }
            }
        }

        for &slot_idx in &unpin_only[..unpin_only_count] {
            let slot = &mut cache.slots[slot_idx as usize];
            debug_assert!(slot.pin_count > 0);
            slot.pin_count -= 1;
            if slot.pin_count == 0 && slot.state == SlotState::RetiredPinned {
                slot.state = SlotState::Free;
                slot.volume = 0;
                slot.object = 0;
                slot.generation = 0;
                slot.proof_serial = 0;
                slot.file_prev = NO_SLOT;
                slot.file_next = NO_SLOT;
                cache.free_slots.push(slot_idx);
            }
        }
        if cache.backed_frames < max_clean_pages() {
            POOL_AT_CAPACITY.store(false, Ordering::Release);
        }
    }

    // Defense-in-depth: guarantee any short EOF tail is strictly zeroed on our
    // now-exclusively-owned detached frame before handing it to `frame_source`.
    for slot in &batch.pages[..batch.count] {
        if let Some(BridgedCleanPage::Owned {
            valid_bytes, frame, ..
        }) = slot
            && *valid_bytes < PAGE_SIZE
        {
            // SAFETY: detached exclusively owned frame; no other reader can reach it.
            let buf = unsafe { FrameBacking::mut_slice_from_token(frame.addr_token()) };
            buf[*valid_bytes..PAGE_SIZE].fill(0);
        }
    }

    if batch.count == 0 {
        None
    } else {
        Some(batch)
    }
}

pub(crate) fn try_read_range(
    remote_id: u64,
    offset: u64,
    len: usize,
    mut verify_live_proof: impl FnMut(u64, u64, u64) -> bool,
    mut copy_to_caller: impl FnMut(usize, &[u8]) -> Result<(), i64>,
) -> Result<CacheReadOutcome, i64> {
    if len == 0 || inotify_active() {
        return Ok(CacheReadOutcome::Miss);
    }

    let mut total_copied = 0usize;
    let mut guard = PinBatchGuard::new();

    while total_copied < len {
        let cur_offset = match offset.checked_add(total_copied as u64) {
            Some(v) => v,
            None => break,
        };
        let remaining = len - total_copied;

        let (batch_meta, eof_after_batch) = {
            let mut cache = CACHE.lock();
            if inotify_active() {
                break;
            }
            let Some(binding) = cache.bindings.get(&remote_id).copied() else {
                break;
            };
            let Some(file) = cache.files.get(&(binding.volume, binding.object)).copied() else {
                break;
            };
            if file.vfsd_epoch != binding.vfsd_epoch
                || file.generation == 0
                || file.dvm_generation == 0
                || file.proof_serial == 0
            {
                break;
            }
            if cur_offset >= file.file_len {
                (
                    Some((file.vfsd_epoch, file.dvm_generation, file.proof_serial)),
                    true,
                )
            } else {
                let avail = (file.file_len - cur_offset).min(remaining as u64) as usize;
                let mut batch_bytes = 0usize;
                let mut count = 0usize;
                while batch_bytes < avail && count < PIN_BATCH {
                    let pos = cur_offset + batch_bytes as u64;
                    let page_index = pos / PAGE_SIZE as u64;
                    let page_off = (pos % PAGE_SIZE as u64) as usize;
                    let take = (avail - batch_bytes).min(PAGE_SIZE - page_off);
                    let Some(slot_idx) = hash_lookup(
                        &cache.buckets,
                        &cache.slots,
                        binding.volume,
                        binding.object,
                        page_index,
                    ) else {
                        break;
                    };
                    let slot = &mut cache.slots[slot_idx as usize];
                    if !matches!(slot.state, SlotState::Resident | SlotState::Dirty)
                        || slot.generation != file.generation
                        || slot.proof_serial != file.proof_serial
                    {
                        break;
                    }
                    let Some(frame) = slot.frame.as_ref() else {
                        break;
                    };
                    let frame_token = frame.addr_token();
                    slot.pin_count += 1;
                    slot.referenced = true;
                    guard.slices[count].write(PinnedSlice {
                        slot_idx,
                        frame_token,
                        page_off,
                        len: take,
                    });
                    count += 1;
                    batch_bytes += take;
                }
                if count == 0 {
                    (None, false)
                } else {
                    guard.count = count;
                    guard.active = true;
                    let hit_eof = cur_offset + batch_bytes as u64 >= file.file_len;
                    (
                        Some((file.vfsd_epoch, file.dvm_generation, file.proof_serial)),
                        hit_eof,
                    )
                }
            }
        };

        let Some((vfsd_epoch, dvm_generation, proof_serial)) = batch_meta else {
            break;
        };

        if !verify_live_proof(vfsd_epoch, dvm_generation, proof_serial) {
            guard.release();
            if total_copied == 0 {
                return Ok(CacheReadOutcome::Miss);
            }
            return Ok(CacheReadOutcome::Hit {
                copied: total_copied,
                eof: false,
            });
        }

        if guard.count == 0 && eof_after_batch {
            return Ok(CacheReadOutcome::Hit {
                copied: total_copied,
                eof: true,
            });
        }

        for i in 0..guard.count {
            // SAFETY: indices `0..guard.count` were initialized under `CACHE.lock()`.
            let item = unsafe { guard.slices[i].assume_init() };
            let page = unsafe { FrameBacking::slice_from_token(item.frame_token) };
            if let Err(errno) =
                copy_to_caller(total_copied, &page[item.page_off..item.page_off + item.len])
            {
                if total_copied > 0 {
                    return Ok(CacheReadOutcome::Hit {
                        copied: total_copied,
                        eof: false,
                    });
                }
                return Err(errno);
            }
            total_copied += item.len;
        }
        guard.release();

        if eof_after_batch {
            return Ok(CacheReadOutcome::Hit {
                copied: total_copied,
                eof: true,
            });
        }
    }

    if total_copied == 0 {
        Ok(CacheReadOutcome::Miss)
    } else {
        Ok(CacheReadOutcome::Hit {
            copied: total_copied,
            eof: false,
        })
    }
}

pub(crate) fn try_write_range(
    remote_id: u64,
    offset: u64,
    len: usize,
    mut verify_live_proof: impl FnMut(u64, u64, u64) -> bool,
    mut read_from_caller: impl FnMut(usize, &mut [core::mem::MaybeUninit<u8>]) -> Result<(), i64>,
) -> Result<CacheWriteOutcome, i64> {
    if len == 0 || inotify_active() {
        return Ok(CacheWriteOutcome::Miss);
    }

    let (vfsd_epoch, volume, object, generation, dvm_generation, proof_serial) = {
        let cache = CACHE.lock();
        let Some(binding) = cache.bindings.get(&remote_id).copied() else {
            return Ok(CacheWriteOutcome::Miss);
        };
        if !binding.writable {
            return Ok(CacheWriteOutcome::Miss);
        }
        let Some(file) = cache.files.get(&(binding.volume, binding.object)).copied() else {
            return Ok(CacheWriteOutcome::Miss);
        };
        if file.vfsd_epoch != binding.vfsd_epoch
            || file.vfsd_epoch != cache.last_vfsd_epoch
            || file.generation == 0
            || file.dvm_generation == 0
            || file.proof_serial == 0
            || file.writable_len == 0
            || offset.checked_add(len as u64).is_none_or(|end| end > file.writable_len)
        {
            return Ok(CacheWriteOutcome::Miss);
        }
        (
            file.vfsd_epoch,
            binding.volume,
            binding.object,
            file.generation,
            file.dvm_generation,
            file.proof_serial,
        )
    };

    if !verify_live_proof(vfsd_epoch, dvm_generation, proof_serial) {
        return Ok(CacheWriteOutcome::Miss);
    }

    if !POOL_AT_CAPACITY.load(Ordering::Acquire) {
        let max_pages =
            (offset + len as u64 - 1) / PAGE_SIZE as u64 - (offset / PAGE_SIZE as u64) + 1;
        let _ = ensure_pool_frames(
            vfsd_epoch,
            usize::try_from(max_pages).unwrap_or(16).min(16),
            0,
            None,
        );
    }

    let mut written = 0usize;
    let mut page_buf = [const { core::mem::MaybeUninit::<u8>::uninit() }; PAGE_SIZE];
    while written < len {
        let Some(pos) = offset.checked_add(written as u64) else {
            break;
        };
        let page_index = pos / PAGE_SIZE as u64;
        let page_off = (pos % PAGE_SIZE as u64) as usize;
        let take = (len - written).min(PAGE_SIZE - page_off);
        if let Err(errno) = read_from_caller(written, &mut page_buf[..take]) {
            return if written > 0 {
                Ok(CacheWriteOutcome::Hit { written })
            } else {
                Err(errno)
            };
        }
        // SAFETY: `read_from_caller` succeeded and initialized the exact prefix
        // `&mut page_buf[..take]`.
        let page_slice =
            unsafe { core::slice::from_raw_parts(page_buf.as_ptr().cast::<u8>(), take) };

        let mut cache_guard = CACHE.lock();
        let cache = &mut *cache_guard;
        if inotify_active() || cache.last_vfsd_epoch != vfsd_epoch {
            break;
        }
        let Some(binding) = cache.bindings.get(&remote_id).copied() else {
            break;
        };
        if !binding.writable || binding.volume != volume || binding.object != object {
            break;
        }
        let Some(file) = cache.files.get(&(volume, object)).copied() else {
            break;
        };
        if file.vfsd_epoch != vfsd_epoch
            || file.generation != generation
            || file.proof_serial != proof_serial
            || file.writable_len < pos + take as u64
        {
            break;
        }

        if let Some(slot_idx) =
            hash_lookup(&cache.buckets, &cache.slots, volume, object, page_index)
        {
            let can_write = {
                let slot = &cache.slots[slot_idx as usize];
                slot.pin_count == 0
                    && matches!(slot.state, SlotState::Resident | SlotState::Dirty)
                    && slot.generation == generation
                    && slot.proof_serial == proof_serial
            };
            if !can_write {
                break;
            }
            let was_dirty = cache.slots[slot_idx as usize].state == SlotState::Dirty;
            if !was_dirty && cache.dirty_index.len() >= MAX_DIRTY_PAGES {
                break;
            }
            let seq = cache.alloc_write_seq();
            let slot = &mut cache.slots[slot_idx as usize];
            let Some(frame) = slot.frame.as_ref() else {
                break;
            };
            let frame_slice =
                unsafe { FrameBacking::mut_slice_from_token(frame.addr_token()) };
            frame_slice[page_off..page_off + take].copy_from_slice(page_slice);
            slot.valid_bytes = slot.valid_bytes.max((page_off + take) as u16);
            slot.write_seq = seq;
            slot.state = SlotState::Dirty;
            slot.referenced = true;
            if !was_dirty {
                cache.dirty_index.insert((volume, object, page_index), slot_idx);
            }
            written += take;
            continue;
        }

        if page_off != 0
            || take != PAGE_SIZE
            || cache.dirty_index.len() >= MAX_DIRTY_PAGES
            || !cache.can_hash_insert()
        {
            break;
        }
        let Some(slot_idx) = cache.acquire_free_or_evict() else {
            break;
        };
        let seq = cache.alloc_write_seq();
        {
            let slot = &mut cache.slots[slot_idx as usize];
            let Some(frame) = slot.frame.as_ref() else {
                break;
            };
            let frame_slice =
                unsafe { FrameBacking::mut_slice_from_token(frame.addr_token()) };
            frame_slice.copy_from_slice(page_slice);
            slot.state = SlotState::Dirty;
            slot.volume = volume;
            slot.object = object;
            slot.page_index = page_index;
            slot.generation = generation;
            slot.proof_serial = proof_serial;
            slot.write_seq = seq;
            slot.valid_bytes = PAGE_SIZE as u16;
            slot.pin_count = 0;
            slot.referenced = true;
        }
        cache.insert_index(slot_idx);
        cache.link_slot_to_file(volume, object, slot_idx);
        cache.dirty_index.insert((volume, object, page_index), slot_idx);
        written += take;
    }

    if written == 0 {
        Ok(CacheWriteOutcome::Miss)
    } else {
        Ok(CacheWriteOutcome::Hit { written })
    }
}

pub(crate) fn drain_dirty(
    vfsd_epoch: u64,
    filter_volume: u64,
    filter_object: u64,
    max_pages: usize,
    mut emit_page: impl FnMut(
        usize,
        rustos_user_abi::syscall::RustosVfsCleanDirtyEntry,
        &[u8],
    ) -> Result<(), i64>,
) -> Result<usize, CleanCacheError> {
    if vfsd_epoch == 0 || max_pages == 0 {
        return Err(CleanCacheError::Invalid);
    }
    let limit = max_pages.min(DRAIN_BATCH);
    let mut entries = [rustos_user_abi::syscall::RustosVfsCleanDirtyEntry::default(); DRAIN_BATCH];
    let mut slices = [PinnedSlice {
        slot_idx: NO_SLOT,
        frame_token: 0,
        page_off: 0,
        len: 0,
    }; DRAIN_BATCH];
    let count = {
        let mut cache = CACHE.lock();
        cache.sync_epoch(vfsd_epoch);
        let mut picked = 0usize;
        let range = if filter_volume == 0 && filter_object == 0 {
            cache.dirty_index.range(..)
        } else {
            cache
                .dirty_index
                .range((filter_volume, filter_object, 0)..=(filter_volume, filter_object, u64::MAX))
        };
        let keys: Vec<(u64, u64, u64, u32)> = range
            .take(limit)
            .map(|(&(v, o, p), &idx)| (v, o, p, idx))
            .collect();
        for (v, o, p, slot_idx) in keys {
            let slot = &mut cache.slots[slot_idx as usize];
            if slot.state != SlotState::Dirty {
                continue;
            }
            let Some(frame) = slot.frame.as_ref() else {
                continue;
            };
            let frame_token = frame.addr_token();
            let valid = (slot.valid_bytes as usize).clamp(1, PAGE_SIZE);
            slot.pin_count += 1;
            entries[picked] = rustos_user_abi::syscall::RustosVfsCleanDirtyEntry {
                volume: v,
                object: o,
                page_index: p,
                write_seq: slot.write_seq,
                valid_bytes: valid as u32,
                flags: 0,
            };
            slices[picked] = PinnedSlice {
                slot_idx,
                frame_token,
                page_off: 0,
                len: valid,
            };
            picked += 1;
        }
        picked
    };

    if count == 0 {
        return Ok(0);
    }

    let mut emit_err: Option<i64> = None;
    for i in 0..count {
        let page = unsafe { FrameBacking::slice_from_token(slices[i].frame_token) };
        if let Err(errno) = emit_page(i, entries[i], &page[..slices[i].len]) {
            emit_err = Some(errno);
            break;
        }
    }

    CACHE.lock().unpin_slices(&slices[..count]);
    if let Some(errno) = emit_err {
        return Err(CleanCacheError::Fault(errno));
    }
    Ok(count)
}

pub(crate) fn ack_dirty(
    vfsd_epoch: u64,
    entries: &[rustos_user_abi::syscall::RustosVfsCleanDirtyEntry],
) -> Result<(), CleanCacheError> {
    if vfsd_epoch == 0 {
        return Err(CleanCacheError::Invalid);
    }
    let mut cache = CACHE.lock();
    cache.sync_epoch(vfsd_epoch);
    for entry in entries {
        let dkey = (entry.volume, entry.object, entry.page_index);
        let Some(&slot_idx) = cache.dirty_index.get(&dkey) else {
            continue;
        };
        let matches = {
            let slot = &cache.slots[slot_idx as usize];
            slot.state == SlotState::Dirty && slot.write_seq == entry.write_seq
        };
        if matches {
            let slot = &cache.slots[slot_idx as usize];
            let live_file = cache.files.get(&(entry.volume, entry.object)).is_some_and(|meta| {
                meta.proof_serial != 0 && meta.proof_serial == slot.proof_serial
                    && meta.generation == slot.generation
            });
            if live_file {
                cache.dirty_index.remove(&dkey);
                cache.slots[slot_idx as usize].state = SlotState::Resident;
                cache.slots[slot_idx as usize].referenced = true;
            } else {
                // A retired page may still be pinned by a concurrent drain.
                cache.detach_slot(slot_idx, true);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    static TEST_SERIAL: spin::Mutex<()> = spin::Mutex::new(());

    fn reset_test_cache() -> spin::MutexGuard<'static, ()> {
        let guard = TEST_SERIAL.lock();
        set_inotify_active(false);
        POOL_AT_CAPACITY.store(false, Ordering::Release);
        CACHED_MAX_CLEAN_PAGES.store(0, Ordering::Relaxed);
        TEST_MEM_OVERRIDE.active.store(false, Ordering::Release);
        TEST_MEM_OVERRIDE.usable_bytes.store(0, Ordering::Release);
        TEST_MEM_OVERRIDE.free_bytes.store(0, Ordering::Release);
        TEST_MEM_OVERRIDE.min_free_bytes.store(0, Ordering::Release);
        TEST_MEM_OVERRIDE.subscriber_low.store(false, Ordering::Release);
        let mut cache = CACHE.lock();
        cache.clear_all(1);
        cache.last_vfsd_epoch = 0;
        cache.slots.clear();
        cache.free_slots.clear();
        cache.unbacked_slots.clear();
        cache.buckets.clear();
        cache.indexed_count = 0;
        cache.backed_frames = 0;
        cache.clock_hand = 0;
        guard
    }

    fn set_test_memory(usable_bytes: u64, free_bytes: u64, min_free_bytes: u64, sub_low: bool) {
        TEST_MEM_OVERRIDE.usable_bytes.store(usable_bytes, Ordering::Release);
        TEST_MEM_OVERRIDE.free_bytes.store(free_bytes, Ordering::Release);
        TEST_MEM_OVERRIDE.min_free_bytes.store(min_free_bytes, Ordering::Release);
        TEST_MEM_OVERRIDE.subscriber_low.store(sub_low, Ordering::Release);
        TEST_MEM_OVERRIDE.active.store(true, Ordering::Release);
    }

    #[test]
    fn overflowing_supply_is_rejected_before_copying_or_publishing() {
        // Saturating addition used to admit this range when file_len == MAX.
        // The copy callback must not run, and no backing allocation is needed.
        assert!(matches!(
            supply_pages(7, 10, 20, 3, 1, 5, u64::MAX,
                u64::MAX - 4095, 4096, 0, |_, _| {
                    panic!("overflowing supply reached the copy callback")
                }),
            Err(CleanCacheError::Invalid)
        ));
        assert!(matches!(
            supply_pages(7, 10, 20, 3, 1, 5, u64::MAX,
                u64::MAX - 4095, 4097, 0, |_, _| {
                    panic!("overflowing short EOF supply reached the copy callback")
                }),
            Err(CleanCacheError::Invalid)
        ));
    }

    #[test]
    fn supply_bind_read_and_retire_roundtrip() {
        let _test_guard = reset_test_cache();
        let mut page0 = vec![0x11_u8; 4096];
        page0[42] = 0xab;
        let mut page1 = vec![0x22_u8; 4096];
        page1[4095] = 0xcd;
        let mut joined = Vec::with_capacity(8192);
        joined.extend_from_slice(&page0);
        joined.extend_from_slice(&page1);

        supply_pages(
            7,
            10,
            20,
            3,
            1,
            5,
            5000,
            0,
            5000,
            900,
            |off, dst| {
                dst.copy_from_slice(&joined[off..off + dst.len()]);
                Ok(())
            },
        )
        .unwrap();

        let mut out = Vec::new();
        let res = try_read_range(
            900,
            40,
            5000,
            |e, g, s| (e, g, s) == (7, 1, 5),
            |copied, bytes| {
                assert_eq!(copied, out.len());
                out.extend_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            res,
            CacheReadOutcome::Hit {
                copied: 4960,
                eof: true
            }
        );
        assert_eq!(&out[..4960], &joined[40..5000]);

        // Unbind stops lookup for closed remote_id, while binding a fresh open sees cached pages.
        unbind_remote(900);
        let res = try_read_range(900, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
        assert_eq!(res, CacheReadOutcome::Miss);

        bind_remote(7, 901, 10, 20, 3, 5, 5000).unwrap();
        let mut out2 = Vec::new();
        let res = try_read_range(
            901,
            0,
            4096,
            |e, g, s| (e, g, s) == (7, 1, 5),
            |_, bytes| {
                out2.extend_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            res,
            CacheReadOutcome::Hit {
                copied: 4096,
                eof: false
            }
        );
        assert_eq!(&out2[..], &page0[..]);

        // Retire blocks stale generation re-supply, but accepts a newer generation.
        retire(7, 10, 20, 3);
        supply_pages(7, 10, 20, 3, 1, 5, 5000, 0, 5000, 901, |off, dst| {
            dst.copy_from_slice(&joined[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();
        let res = try_read_range(901, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
        assert_eq!(res, CacheReadOutcome::Miss);

        // Stale proof fails closed.
        supply_pages(7, 10, 20, 4, 1, 5, 5000, 0, 5000, 901, |off, dst| {
            dst.copy_from_slice(&joined[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();
        let res = try_read_range(901, 0, 4096, |_, _, _| false, |_, _| Ok(())).unwrap();
        assert_eq!(res, CacheReadOutcome::Miss);

        // Inotify active bypasses clean cache hits.
        set_inotify_active(true);
        let res = try_read_range(901, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
        assert_eq!(res, CacheReadOutcome::Miss);
        set_inotify_active(false);
    }

    #[test]
    fn retire_while_pinned_reclaims_frame_on_drop_without_corrupting_copyout() {
        let _test_guard = reset_test_cache();
        let data = vec![0x5a_u8; 4096];
        supply_pages(3, 1, 2, 1, 1, 9, 4096, 0, data.len(), 77, |off, dst| {
            dst.copy_from_slice(&data[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();

        let mut seen = Vec::new();
        let res = try_read_range(
            77,
            0,
            4096,
            |_, _, _| true,
            |_, bytes| {
                // Simulate concurrent write/retire while reader holds pinned frame across copyout.
                retire(3, 1, 2, 1);
                seen.extend_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            res,
            CacheReadOutcome::Hit {
                copied: 4096,
                eof: true
            }
        );
        assert_eq!(&seen[..], &data[..]);
        let cache = CACHE.lock();
        assert_eq!(cache.free_slots.len(), cache.slots.len());
    }

    #[test]
    fn epoch_change_and_inotify_and_hash_eviction_preserve_invariants() {
        let _test_guard = reset_test_cache();
        let page = vec![0x7c_u8; 4096];
        supply_pages(3, 1, 1, 1, 1, 1, 4096, 0, page.len(), 50, |off, dst| {
            dst.copy_from_slice(&page[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();
        // vfsd restart changes epoch -> drops prior entries cleanly.
        bind_remote(4, 51, 1, 2, 1, 1, 4096).unwrap();
        let res = try_read_range(50, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
        assert_eq!(res, CacheReadOutcome::Miss);

        // Stress hash backward-shift deletions across 300 distinct pages.
        for p in 0..300_u64 {
            let buf = [p as u8; 4096];
            supply_pages(4, 9, p + 1, 1, 1, 1, 4096, 0, buf.len(), 0, |off, dst| {
                dst.copy_from_slice(&buf[off..off + dst.len()]);
                Ok(())
            })
            .unwrap();
        }
        for p in (0..300_u64).step_by(2) {
            retire(4, 9, p + 1, 1);
        }
        for p in (1..300_u64).step_by(2) {
            bind_remote(4, 1000 + p, 9, p + 1, 1, 1, 4096).unwrap();
            let mut got = Vec::new();
            let res = try_read_range(
                1000 + p,
                0,
                4096,
                |_, _, _| true,
                |_, bytes| {
                    got.extend_from_slice(bytes);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(
                res,
                CacheReadOutcome::Hit {
                    copied: 4096,
                    eof: true
                }
            );
            assert!(got.iter().all(|b| *b == p as u8));
        }
    }

    #[test]
    fn global_retire_preserves_dirty_and_pinned_frames() {
        let _test_guard = reset_test_cache();
        let page = vec![0x5a_u8; 4096];
        bind_remote_with_mode(5, 88, 10, 30, 42, 1, 9, 4096, true).unwrap();
        assert_eq!(try_write_range(88, 0, 4096, |_, _, _| true, |off, dst| {
            let len = dst.len();
            for (d, &s) in dst.iter_mut().zip(&page[off..off + len]) {
                d.write(s);
            }
            Ok(())
        }).unwrap(), CacheWriteOutcome::Hit { written: 4096 });
        let mut seen = Vec::new();
        assert_eq!(try_read_range(88, 0, 4096, |_, _, _| true, |_, bytes| {
            retire(5, 0, 0, 0);
            seen.extend_from_slice(bytes);
            Ok(())
        }).unwrap(), CacheReadOutcome::Hit { copied: 4096, eof: true });
        assert_eq!(seen, page);
        assert_eq!(try_read_range(88, 0, 1, |_, _, _| true, |_, _| Ok(())).unwrap(), CacheReadOutcome::Miss);
        let mut entries = Vec::new();
        assert_eq!(drain_dirty(5, 0, 0, 8, |_, entry, bytes| {
            assert_eq!(bytes, &page);
            entries.push(entry);
            Ok(())
        }).unwrap(), 1);
        ack_dirty(5, &entries).unwrap();
        assert_eq!(drain_dirty(5, 0, 0, 8, |_, _, _| Ok(())).unwrap(), 0);
    }

    #[test]
    fn retired_dirty_ack_keeps_concurrent_drain_pin() {
        let _test_guard = reset_test_cache();
        bind_remote_with_mode(5, 88, 10, 30, 42, 1, 9, 4096, true).unwrap();
        assert_eq!(try_write_range(88, 0, 4096, |_, _, _| true, |_, dst| {
            for byte in dst { byte.write(0x71); }
            Ok(())
        }).unwrap(), CacheWriteOutcome::Hit { written: 4096 });
        retire(5, 0, 0, 0);
        assert_eq!(drain_dirty(5, 0, 0, 8, |_, entry, bytes| {
            ack_dirty(5, &[entry]).unwrap();
            let cache = CACHE.lock();
            assert!(cache.slots.iter().any(|slot| slot.state == SlotState::RetiredPinned && slot.pin_count == 1));
            drop(cache);
            assert!(bytes.iter().all(|&byte| byte == 0x71));
            Ok(())
        }).unwrap(), 1);
        let cache = CACHE.lock();
        assert!(cache.slots.iter().all(|slot| slot.pin_count == 0));
        assert!(cache.slots.iter().all(|slot| slot.state == SlotState::Free));
    }

    #[test]
    fn epoch_reset_keeps_a_pinned_clean_frame() {
        let _test_guard = reset_test_cache();
        let page = vec![0x3c; 4096];
        supply_pages(5, 10, 30, 42, 1, 9, 4096, 0, 4096, 88, |off, dst| {
            dst.copy_from_slice(&page[off..off + dst.len()]);
            Ok(())
        }).unwrap();
        assert_eq!(try_read_range(88, 0, 4096, |_, _, _| true, |_, bytes| {
            bind_remote(6, 89, 11, 31, 1, 9, 4096).unwrap();
            let cache = CACHE.lock();
            assert!(cache.slots.iter().any(|slot| slot.state == SlotState::RetiredPinned && slot.pin_count == 1));
            drop(cache);
            assert_eq!(bytes, &page);
            Ok(())
        }).unwrap(), CacheReadOutcome::Hit { copied: 4096, eof: true });
    }

    #[test]
    fn dirty_write_read_drain_ack_and_epoch_recovery() {
        let _test_guard = reset_test_cache();
        // Bind writable 8 KiB file (map file_gen=42, dvm_gen=1).
        bind_remote_with_mode(5, 88, 10, 30, 42, 1, 9, 8192, true).unwrap();

        // Cold partial sub-page write misses cleanly so vfsd handles RMW.
        let miss = try_write_range(
            88,
            10,
            64,
            |_, _, _| true,
            |_, _| Ok(()),
        )
        .unwrap();
        assert_eq!(miss, CacheWriteOutcome::Miss);

        // Full 4 KiB page overwrite hits directly in Ring 0 and is readable before drain.
        let mut p1 = vec![0x33_u8; 4096];
        p1[17] = 0x7e;
        let hit = try_write_range(
            88,
            4096,
            4096,
            |_, _, _| true,
            |off, dst| {
                let src = &p1[off..off + dst.len()];
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    d.write(s);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(hit, CacheWriteOutcome::Hit { written: 4096 });

        // Partial overwrite on an already-dirty page succeeds in place.
        let patch = [0x99_u8; 4];
        let hit2 = try_write_range(
            88,
            4096 + 100,
            4,
            |_, _, _| true,
            |off, dst| {
                let src = &patch[off..off + dst.len()];
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    d.write(s);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(hit2, CacheWriteOutcome::Hit { written: 4 });

        let mut expected = p1.clone();
        expected[100..104].copy_from_slice(&patch);
        let mut read_back = Vec::new();
        let read_res = try_read_range(
            88,
            4096,
            4096,
            |_, _, _| true,
            |_, bytes| {
                read_back.extend_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            read_res,
            CacheReadOutcome::Hit {
                copied: 4096,
                eof: true
            }
        );
        assert_eq!(read_back, expected);

        // Drain dirty pages, simulate a concurrent newer write before ACK, and verify ACK preserves newer dirty seq.
        let mut drained = Vec::new();
        let mut drained_bytes = Vec::new();
        let count = drain_dirty(5, 10, 30, 8, |_, entry, bytes| {
            drained.push(entry);
            drained_bytes.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(drained[0].page_index, 1);
        assert_eq!(drained_bytes, expected);

        let overwrite = [0x55_u8; 8];
        let hit3 = try_write_range(
            88,
            4096,
            8,
            |_, _, _| true,
            |off, dst| {
                let src = &overwrite[off..off + dst.len()];
                for (d, &s) in dst.iter_mut().zip(src.iter()) {
                    d.write(s);
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(hit3, CacheWriteOutcome::Hit { written: 8 });

        // Stale write_seq ACK does not clear newer Dirty state.
        ack_dirty(5, &drained).unwrap();
        let mut after_stale_ack = Vec::new();
        let c2 = drain_dirty(5, 10, 30, 8, |_, entry, bytes| {
            after_stale_ack.push((entry, bytes.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(c2, 1);
        assert_eq!(&after_stale_ack[0].1[..8], &overwrite);

        // A restart cannot relabel dirty bytes as a different generation or proof.
        assert_eq!(bind_remote_with_mode(6, 99, 10, 30, 43, 1, 9, 8192, true), Err(CleanCacheError::Invalid));
        assert_eq!(bind_remote_with_mode(6, 99, 10, 30, 42, 2, 9, 8192, true), Err(CleanCacheError::Invalid));
        assert_eq!(bind_remote_with_mode(6, 99, 10, 30, 42, 1, 10, 8192, true), Err(CleanCacheError::Invalid));
        assert_eq!(supply_pages(6, 10, 30, 43, 1, 9, 8192, 0, 4096, 99, |_, _| Ok(())), Err(CleanCacheError::Invalid));
        assert_eq!(supply_pages(6, 10, 30, 42, 2, 9, 8192, 0, 4096, 99, |_, _| Ok(())), Err(CleanCacheError::Invalid));
        assert_eq!(supply_pages(6, 10, 30, 42, 1, 10, 8192, 0, 4096, 99, |_, _| Ok(())), Err(CleanCacheError::Invalid));
        bind_remote_with_mode(6, 99, 10, 30, 42, 1, 9, 8192, true).unwrap();
        let mut after_restart = Vec::new();
        let c3 = drain_dirty(6, 0, 0, 8, |_, entry, bytes| {
            after_restart.push((entry, bytes.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(c3, 1);
        assert_eq!(&after_restart[0].1[..8], &overwrite);

        let ack_entries: Vec<_> = after_restart.into_iter().map(|(e, _)| e).collect();
        ack_dirty(6, &ack_entries).unwrap();
        assert_eq!(drain_dirty(6, 0, 0, 8, |_, _, _| Ok(())).unwrap(), 0);
    }

    #[test]
    fn dynamic_capacity_scales_with_ram_and_respects_watermarks() {
        let _test_guard = reset_test_cache();
        assert_eq!(max_clean_pages(), DEFAULT_CLEAN_PAGES);
        assert_eq!(max_clean_pages_for_usable(0), DEFAULT_CLEAN_PAGES);
        assert_eq!(max_clean_pages_for_usable(64 * MIB), MIN_CLEAN_PAGES);
        assert_eq!(max_clean_pages_for_usable(128 * MIB), MIN_CLEAN_PAGES);
        assert_eq!(max_clean_pages_for_usable(256 * MIB), 4096); // 16 MiB
        assert_eq!(max_clean_pages_for_usable(512 * MIB), 8192); // 32 MiB
        assert_eq!(max_clean_pages_for_usable(1024 * MIB), 16_384); // 64 MiB
        assert_eq!(max_clean_pages_for_usable(2048 * MIB), 32_768); // 128 MiB
        assert_eq!(max_clean_pages_for_usable(4096 * MIB), 65_536); // 256 MiB
        assert_eq!(max_clean_pages_for_usable(8192 * MIB), HARD_MAX_CLEAN_PAGES); // 512 MiB
        assert_eq!(max_clean_pages_for_usable(32_768 * MIB), HARD_MAX_CLEAN_PAGES);

        for pages in [MIN_CLEAN_PAGES, 4096, 8192, 16_384, 65_536, HARD_MAX_CLEAN_PAGES] {
            let b = bucket_count_for(pages);
            assert!(b.is_power_of_two());
            assert!(pages * 2 <= b);
        }

        // Watermark headroom prevents cache growth into 2 * min_free_bytes.
        let four_gib = 4096 * MIB;
        assert_eq!(compute_additional_growth_pages(0, four_gib, 16 * MIB, 8 * MIB), 0);
        assert_eq!(
            compute_additional_growth_pages(0, four_gib, 16 * MIB + 10 * 4096, 8 * MIB),
            10
        );
        assert_eq!(
            compute_additional_growth_pages(65_536, four_gib, 2048 * MIB, 8 * MIB),
            0
        );

        // Dynamic bucket rehash grows cleanly above INITIAL_BUCKET_COUNT (1024 -> 2048).
        set_test_memory(512 * MIB, 400 * MIB, 8 * MIB, false);
        assert_eq!(max_clean_pages(), 8192);
        prewarm(1, 600).unwrap();
        {
            let cache = CACHE.lock();
            assert!(cache.backed_frames >= 600);
            assert!(cache.buckets.len() >= 2048);
            assert!(cache.buckets.len().is_power_of_two());
            assert!(cache.indexed_count * 2 <= cache.buckets.len());
        }
    }

    #[test]
    fn low_memory_reclaim_keeps_dirty_and_pinned_pages_intact() {
        let _test_guard = reset_test_cache();
        set_test_memory(512 * MIB, 400 * MIB, 8 * MIB, false);

        // Populate 2 clean pages on file (1, 10) and 1 dirty page on file (1, 20).
        let clean0 = vec![0xa1_u8; 4096];
        let clean1 = vec![0xb2_u8; 4096];
        let dirty0 = vec![0xc3_u8; 4096];
        let mut clean_joined = Vec::with_capacity(8192);
        clean_joined.extend_from_slice(&clean0);
        clean_joined.extend_from_slice(&clean1);
        supply_pages(9, 1, 10, 1, 2, 5, 8192, 0, 8192, 501, |off, dst| {
            dst.copy_from_slice(&clean_joined[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();
        bind_remote_with_mode(9, 502, 1, 20, 1, 2, 5, 4096, true).unwrap();
        assert_eq!(
            try_write_range(
                502,
                0,
                4096,
                |_, _, _| true,
                |off, dst| {
                    let len = dst.len();
                    for (d, &s) in dst.iter_mut().zip(&dirty0[off..off + len]) {
                        d.write(s);
                    }
                    Ok(())
                }
            )
            .unwrap(),
            CacheWriteOutcome::Hit { written: 4096 }
        );

        // Trigger low-memory reclaim while clean0 is pinned by an active reader.
        let mut seen_clean0 = Vec::new();
        let before_backed = CACHE.lock().backed_frames;
        assert!(before_backed >= 64);

        set_test_memory(512 * MIB, 12 * MIB, 8 * MIB, true);
        let read_res = try_read_range(
            501,
            0,
            4096,
            |_, _, _| true,
            |_, bytes| {
                // Reclaim everything possible while page 0 of file (1, 10) is pinned.
                let reclaimed = reclaim_under_pressure(512);
                assert!(reclaimed >= before_backed - 2);
                seen_clean0.extend_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            read_res,
            CacheReadOutcome::Hit {
                copied: 4096,
                eof: false
            }
        );
        assert_eq!(seen_clean0, clean0);

        // Only the dirty page and the previously pinned clean page survived.
        {
            let cache = CACHE.lock();
            assert!(cache.backed_frames <= 2, "backed={}", cache.backed_frames);
            assert_eq!(cache.dirty_index.len(), 1);
            assert_eq!(
                cache.backed_frames + cache.unbacked_slots.len(),
                cache.slots.len()
            );
        }

        // Dirty page contents remain intact and drainable.
        let mut drained = Vec::new();
        let count = drain_dirty(9, 1, 20, 4, |_, entry, bytes| {
            assert_eq!(bytes, &dirty0);
            drained.push(entry);
            Ok(())
        })
        .unwrap();
        assert_eq!(count, 1);

        // Pool does not allocate new frames while under pressure, and reclaims
        // the now-unpinned clean page while keeping the dirty page intact.
        let backed_during_pressure = CACHE.lock().backed_frames;
        assert_eq!(backed_during_pressure, 2);
        prewarm(9, 256).unwrap();
        assert_eq!(CACHE.lock().backed_frames, 1);
        assert_eq!(CACHE.lock().dirty_index.len(), 1);

        // Once pressure clears, unbacked slots are reused without inflating slots.len().
        let slots_before = CACHE.lock().slots.len();
        set_test_memory(512 * MIB, 400 * MIB, 8 * MIB, false);
        prewarm(9, 64).unwrap();
        {
            let cache = CACHE.lock();
            assert!(cache.backed_frames >= 64);
            assert_eq!(cache.slots.len(), slots_before);
            assert_eq!(
                cache.backed_frames + cache.unbacked_slots.len(),
                cache.slots.len()
            );
        }
    }

    #[test]
    fn clean_bridge_rechecks_identity_proof_dirty_state_and_inotify() {
        let _test_guard = reset_test_cache();
        let mut p0 = vec![0x12_u8; 4096];
        p0[7] = 0xfe;
        let p1 = vec![0x34_u8; 500];
        let mut joined = Vec::with_capacity(4596);
        joined.extend_from_slice(&p0);
        joined.extend_from_slice(&p1);
        supply_pages(11, 42, 99, 7, 3, 19, 4596, 0, 4596, 0, |off, dst| {
            dst.copy_from_slice(&joined[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();

        let wire = rustos_user_abi::syscall::VfsFileIdentityWire {
            volume: 42,
            object: 99,
            generation: 7,
            storage_epoch: 3,
            mount_generation: 1,
            len: 4596,
            flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
        };
        let key = CleanFileKey::from_vfs_identity(&wire).expect("immutable identity is eligible");

        // Plain mutable without DEMAND_MAP is refused.
        let mut_wire = rustos_user_abi::syscall::VfsFileIdentityWire {
            flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
            ..wire
        };
        assert_eq!(CleanFileKey::from_vfs_identity(&mut_wire), None);

        // Exercise the actual transfer path, including races during its
        // off-lock proof check, rather than a second test-only lookup.
        let lookup = |key| prepare_clean_bridge_batch(key, 0, 2, 0b11, |_, _, _| true);
        for bad in [
            CleanFileKey { volume: 43, ..key },
            CleanFileKey { object: 100, ..key },
            CleanFileKey { generation: 8, ..key },
            CleanFileKey { storage_epoch: 4, ..key },
            CleanFileKey { file_len: 4595, ..key },
        ] {
            assert!(lookup(bad).is_none());
        }
        assert!(prepare_clean_bridge_batch(key, 0, 2, 0b11, |_, _, _| false).is_none());
        assert!(prepare_clean_bridge_batch(key, 0, 2, 0b11, |e, g, s| {
            assert_eq!((e, g, s), (11, 3, 19));
            set_inotify_active(true);
            true
        }).is_none());
        assert!(inotify_active());
        assert!(lookup(key).is_none());
        set_inotify_active(false);

        // A file with any dirty buffered page fails closed to Miss.
        bind_remote_with_mode(11, 600, 42, 99, 7, 3, 19, 4596, true).unwrap();
        assert_eq!(
            try_write_range(
                600,
                0,
                4,
                |_, _, _| true,
                |_, dst| {
                    for b in dst {
                        b.write(0xff);
                    }
                    Ok(())
                }
            )
            .unwrap(),
            CacheWriteOutcome::Hit { written: 4 }
        );
        assert!(lookup(key).is_none());
        retire(11, 42, 99, 7);
        assert!(lookup(key).is_none());
    }

    #[test]
    fn clean_bridge_batch_detaches_uncontended_pages_falls_back_when_pinned_and_restores_unused() {
        let _guard = reset_test_cache();
        let p0 = alloc::vec![0x11_u8; PAGE_SIZE];
        let p1 = alloc::vec![0x22_u8; 777];
        let mut raw = Vec::with_capacity(PAGE_SIZE + 777);
        raw.extend_from_slice(&p0);
        raw.extend_from_slice(&p1);
        supply_pages(13, 50, 100, 9, 4, 21, raw.len() as u64, 0, raw.len(), 700, |off, dst| {
            dst.copy_from_slice(&raw[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();

        let key = CleanFileKey {
            volume: 50,
            object: 100,
            generation: 9,
            storage_epoch: 4,
            file_len: raw.len() as u64,
        };
        let (backed_before, unbacked_before) = {
            let c = CACHE.lock();
            (c.backed_frames, c.unbacked_slots.len())
        };

        // Hold a simulated concurrent reader pin on page 0 so page 0 must fall
        // back to `Copy`, while page 1 (pin_count == 1) detaches zero-copy!
        let p0_slot = {
            let mut c = CACHE.lock();
            let idx = hash_lookup(&c.buckets, &c.slots, 50, 100, 0).unwrap();
            c.slots[idx as usize].pin_count += 1;
            idx
        };

        let mut batch = prepare_clean_bridge_batch(key, 0, 4, 0b11, |e, g, s| {
            (e, g, s) == (13, 4, 21)
        })
        .expect("bridge batch succeeds");
        assert_eq!(batch.len(), 2);

        match batch.take(0).expect("page 0") {
            BridgedCleanPage::Copy {
                page_index,
                frame_token,
                valid_bytes,
            } => {
                assert_eq!(page_index, 0);
                assert_eq!(valid_bytes, PAGE_SIZE);
                let slice = unsafe { FrameBacking::slice_from_token(frame_token) };
                assert_eq!(&slice[..valid_bytes], &p0[..]);
            }
            BridgedCleanPage::Owned { .. } => panic!("concurrently pinned page must fall back to Copy"),
        }

        let detached_p1 = match batch.take(1).expect("page 1") {
            BridgedCleanPage::Owned {
                page_index,
                valid_bytes,
                frame,
            } => {
                assert_eq!(page_index, 1);
                assert_eq!(valid_bytes, 777);
                let slice = unsafe { FrameBacking::slice_from_token(frame.addr_token()) };
                assert_eq!(&slice[..777], &p1[..]);
                assert!(slice[777..].iter().all(|&b| b == 0), "EOF tail must stay zeroed");
                frame
            }
            BridgedCleanPage::Copy { .. } => panic!("uncontended page should detach zero-copy"),
        };

        {
            let c = CACHE.lock();
            assert_eq!(c.backed_frames, backed_before - 1);
            assert_eq!(c.unbacked_slots.len(), unbacked_before + 1);
        }

        // Dropping batch unpins page 0's copy borrow; release our extra pin.
        drop(batch);
        {
            let mut c = CACHE.lock();
            c.slots[p0_slot as usize].pin_count -= 1;
            assert_eq!(c.slots[p0_slot as usize].pin_count, 0);
        }

        // Restore the detached frame back to the pool: accounting returns exactly.
        let mut back = [Some(detached_p1)];
        restore_unbacked_frames(&mut back);
        assert!(back[0].is_none());
        {
            let c = CACHE.lock();
            assert_eq!(c.backed_frames, backed_before);
            assert_eq!(c.unbacked_slots.len(), unbacked_before);
        }

        // missing_mask = 0 skips everything cleanly and leaves page 0 resident.
        assert!(prepare_clean_bridge_batch(key, 0, 2, 0, |_, _, _| true).is_none());
        // Stale proof fails closed and leaves page 0 unpinned and resident.
        assert!(prepare_clean_bridge_batch(key, 0, 2, 1, |_, _, _| false).is_none());
        {
            let c = CACHE.lock();
            assert_eq!(c.slots[p0_slot as usize].pin_count, 0);
            assert!(hash_lookup(&c.buckets, &c.slots, 50, 100, 0).is_some());
        }

        // Uncontended page 0 now detaches zero-copy too, and dropping the
        // batch without taking it automatically restores the frame!
        let auto_batch = prepare_clean_bridge_batch(key, 0, 1, 1, |_, _, _| true)
            .expect("uncontended page 0 detaches");
        assert_eq!(auto_batch.len(), 1);
        assert_eq!(CACHE.lock().backed_frames, backed_before - 1);
        drop(auto_batch);
        assert_eq!(CACHE.lock().backed_frames, backed_before);
    }
}
