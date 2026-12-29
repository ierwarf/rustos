//! Bounded kernel heap and allocation-lifecycle diagnostics.
//!
//! - **Owner:** `kernel-mm` owns backing frames, buddy state, and allocation
//!   provenance; callers own only returned live spans.
//! - **Boundary:** Layout, pointer, capacity, and physical-frame ranges are
//!   checked before tracker or allocator mutation.
//! - **Lifecycle:** Allocate backing, publish one tracked live span, validate
//!   exact layout on free, quarantine its address, then return it to the buddy.
//! - **Zero invariant:** Every free class block (at most [`MAX_CLASS_BYTES`]) is
//!   all zero: blocks are zeroed when they leave the buddy and when they are
//!   freed. A cached block that is not zero was written after free; a nonzero
//!   byte between the requested size and the class size at free was written past
//!   the allocation. Both stop the kernel (`heap_corruption`). Allocations are
//!   born zeroed, so `alloc_zeroed` skips its memset for class blocks. Spans
//!   served straight from the buddy are neither zeroed nor checked.
//! - **Reuse order:** A cache pops one of its newest [`REUSE_WINDOW`] blocks
//!   chosen by a per-CPU, boot-seeded stream, not strict LIFO.
//! - **Violations:** A free the provenance table rejects (double, invalid or
//!   mismatched layout) panics in `GlobalAlloc::dealloc`; the span is never
//!   recycled.
//! - **Concurrency:** Allocation runs with interrupts disabled. Small blocks
//!   (at most [`MAX_CLASS_BYTES`]) are served from per-CPU size-class
//!   magazines; the buddy lock is taken once per refill or drain *batch*, never
//!   per allocation. The lock order is CPU cache slot -> buddy, one slot at a
//!   time, and a busy slot is bypassed rather than waited on. Provenance lives
//!   in [`TRACKER_SHARDS`] independent tracker shards chosen by pointer hash;
//!   a tracker shard is a leaf: it is never held across the buddy, a cache
//!   slot, or another shard, and the normal path performs no quarantine scan.
//! - **Failure:** Exhaustion, invalid free, double free, and layout mismatch
//!   fail without freeing an unowned span. A tracker shard that passes half
//!   load swaps to a table twice the size, taken from the backend outside the
//!   shard lock (`grow_tracker`); the allocation fails for tracking only when
//!   the backend has no block for that table and the shard is completely full.
//! - **Forbidden:** No unbounded scan on successful allocation, allocator
//!   recursion, free-before-validation, fabricated span, or policy work. A
//!   cached block is never tracked live and never handed out twice. Before
//!   reporting exhaustion, the heap attempts to drain each cache, but skips
//!   busy slots to avoid deadlock; their idle blocks may remain unavailable.
//! - **Evidence:** `kernel-resource-lifecycle` and `physical-frame-lifecycle`.

#[cfg(not(test))]
use buddy_system_allocator::LockedHeap;
#[cfg(not(test))]
use core::alloc::GlobalAlloc;
use core::alloc::Layout;
use core::ptr;
use nucleus_core::util::cache_padded::CachePadded;
use nucleus_core::util::lockdep::MAX_TRACKED_CPUS;
use spin::Mutex;
#[cfg(not(test))]
use spin::Once;
#[cfg(not(test))]
use x86_64::PhysAddr;
#[cfg(not(test))]
use x86_64::instructions::interrupts;
#[cfg(all(not(test), rustos_debug_print_enabled))]
use x86_64::instructions::port::Port;

use crate::memory::kernel_vm;
#[cfg(not(test))]
use crate::memory::phys;

#[cfg(not(test))]
const HEAP_ORDER: usize = 32;
const PAGE_SIZE: usize = 4096;
#[cfg(not(test))]
const MIN_HEAP_SIZE: usize = 64 * 1024 * 1024;
#[cfg(not(test))]
/// Initial boot heap ceiling; additional physical chunks are added on demand by
/// `BuddyBackend::grow` when task objects, page tables, or IPC state outgrow
/// the initial pool.
const INITIAL_BOOT_HEAP_BYTES: usize = 256 * 1024 * 1024;
const MIN_GROW_CHUNK_BYTES: usize = 4 * 1024 * 1024;
mod tracker;
#[cfg(test)]
use tracker::home_slot;
use tracker::{AllocationTracker, TRACKER_SHARDS, TrackerOccupancy, tracker_shard};
#[cfg(test)]
use tracker::ACTIVE_ALLOCATION_SLOTS;
pub(crate) use tracker::HeapViolationKind;

/// Smallest and largest block served from a CPU cache. Larger requests, and
/// any request whose alignment exceeds its class, go straight to the buddy.
const MIN_CLASS_SHIFT: u32 = 4;
const MAX_CLASS_SHIFT: u32 = 11;
const MIN_CLASS_BYTES: usize = 1 << MIN_CLASS_SHIFT;
const MAX_CLASS_BYTES: usize = 1 << MAX_CLASS_SHIFT;
const SIZE_CLASSES: usize = (MAX_CLASS_SHIFT - MIN_CLASS_SHIFT + 1) as usize;
/// Bytes one CPU may park per size class, and the hard magazine capacity.
/// Linux slab per-CPU partial lists and tcmalloc/jemalloc thread caches bound
/// idle memory the same way: by bytes, so large classes hold few blocks.
const CLASS_CACHE_BYTES: usize = 16 * 1024;
const MAGAZINE_CAPACITY: usize = 64;
const MIN_MAGAZINE_CAPACITY: usize = 8;
const HEAP_CACHE_SLOTS: usize = MAX_TRACKED_CPUS;
#[cfg(all(not(test), rustos_debug_print_enabled))]
const DEBUGCON_PORT: u16 = 0x00e9;

#[cfg(not(test))]
static HEAP_INIT: Once<()> = Once::new();
/// Bytes donated to the heap by `init_heap`; zero before it ran (and in host
/// tests, which never initialize the production heap).
static HEAP_PROVISIONED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(not(test))]
static HEAP: LockedHeap<HEAP_ORDER> = LockedHeap::<HEAP_ORDER>::new();
#[cfg(not(test))]
static HEAP_GROW_LOCK: Mutex<()> = Mutex::new(());
#[cfg(not(test))]
static HEAP_CORE: HeapCore<BuddyBackend> = HeapCore::new(BuddyBackend);


pub struct KernelAllocator;

/// Where blocks ultimately come from. Production is the buddy allocator; the
/// host tests substitute a counting system-allocator backend so the cache tier
/// can be stress-tested across threads.
trait BlockBackend {
    /// One block, or null.
    fn alloc(&self, layout: Layout) -> *mut u8;
    /// Up to `out.len()` blocks under one backend critical section; returns
    /// the number written.
    fn alloc_batch(&self, layout: Layout, out: &mut [usize]) -> usize;
    /// Bytes the backend really reserves for a span of `layout` (at least
    /// `layout.size()`); the difference is slack the tail canary lives in.
    fn usable_size(&self, layout: Layout) -> usize {
        layout.size()
    }
    /// Expands backing memory for at least `min_bytes` when current storage is
    /// exhausted.
    fn grow(&self, _min_bytes: usize) -> bool {
        false
    }
    /// # Safety
    /// `ptr` came from this backend with exactly `layout` and is not in use.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout);
    /// # Safety
    /// Every pointer came from this backend with exactly `layout` and is not
    /// in use.
    unsafe fn dealloc_batch(&self, layout: Layout, ptrs: &[usize]);
}

fn try_grow_chunks(min_bytes: usize, mut try_alloc: impl FnMut(usize) -> Option<bool>) -> bool {
    if min_bytes == 0 || min_bytes > kernel_vm::DIRECT_MAP_PHYS_LIMIT as usize {
        return false;
    }
    let min_pages = min_bytes.max(PAGE_SIZE).div_ceil(PAGE_SIZE);
    let desired_pages = min_bytes
        .checked_next_power_of_two()
        .unwrap_or(min_bytes)
        .max(MIN_GROW_CHUNK_BYTES)
        .div_ceil(PAGE_SIZE)
        .max(min_pages);
    let mut chunk_pages = desired_pages;
    while chunk_pages >= min_pages {
        if let Some(outcome) = try_alloc(chunk_pages) {
            return outcome;
        }
        if chunk_pages == min_pages {
            break;
        }
        chunk_pages = (chunk_pages / 2).max(min_pages);
    }
    false
}

#[cfg(not(test))]
struct BuddyBackend;

#[cfg(not(test))]
impl BlockBackend for BuddyBackend {
    fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: `LockedHeap::alloc` takes the buddy lock itself and accepts
        // any non-zero-size layout; callers never pass a zero-size layout.
        unsafe { HEAP.alloc(layout) }
    }

    fn usable_size(&self, layout: Layout) -> usize {
        // The buddy's own rounding (`buddy_system_allocator::Heap::alloc`).
        layout
            .size()
            .next_power_of_two()
            .max(layout.align())
            .max(size_of::<usize>())
    }

    fn alloc_batch(&self, layout: Layout, out: &mut [usize]) -> usize {
        let mut heap = HEAP.lock();
        let mut filled = 0;
        while filled < out.len() {
            match heap.alloc(layout) {
                Ok(block) => {
                    out[filled] = block.as_ptr() as usize;
                    filled += 1;
                }
                Err(()) => break,
            }
        }
        filled
    }

    fn grow(&self, min_bytes: usize) -> bool {
        if min_bytes == 0 || min_bytes > kernel_vm::DIRECT_MAP_PHYS_LIMIT as usize {
            return false;
        }
        let _grow_guard = HEAP_GROW_LOCK.lock();
        try_grow_chunks(min_bytes, |chunk_pages| {
            let chunk_phys = phys::alloc_contiguous(chunk_pages)?;
            let chunk_bytes = chunk_pages * PAGE_SIZE;
            let end_phys = chunk_phys.as_u64().saturating_add(chunk_bytes as u64);
            if end_phys > kernel_vm::DIRECT_MAP_PHYS_LIMIT {
                for page in 0..chunk_pages {
                    let _ = phys::try_free_frame(chunk_phys + (page as u64) * (PAGE_SIZE as u64));
                }
                return Some(false);
            }
            let chunk_start = kernel_vm::higher_half_addr(chunk_phys.as_u64()) as usize;
            let chunk_end = chunk_start + chunk_bytes;
            let mut heap = HEAP.lock();
            // SAFETY: `chunk_phys..chunk_phys + chunk_bytes` was uniquely allocated from
            // `phys::alloc_contiguous` inside `DIRECT_MAP_PHYS_LIMIT`, is direct-mapped RW,
            // and has not yet been exposed to the buddy allocator.
            unsafe { heap.add_to_heap(chunk_start, chunk_end) };
            drop(heap);
            HEAP_PROVISIONED.fetch_add(chunk_bytes, core::sync::atomic::Ordering::Relaxed);
            Some(true)
        })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the trait contract: `ptr` is an unused block of `layout`
        // that this buddy handed out.
        unsafe { HEAP.dealloc(ptr, layout) };
    }

    unsafe fn dealloc_batch(&self, layout: Layout, ptrs: &[usize]) {
        let mut heap = HEAP.lock();
        for &block in ptrs {
            if let Some(block) = core::ptr::NonNull::new(block as *mut u8) {
                // SAFETY: the trait contract: each block is an unused
                // allocation of `layout` from this buddy.
                unsafe { heap.dealloc(block, layout) };
            }
        }
    }
}

/// A bounded LIFO of free blocks of one size class.
struct Magazine {
    len: usize,
    blocks: [usize; MAGAZINE_CAPACITY],
}

impl Magazine {
    const fn new() -> Self {
        Self {
            len: 0,
            blocks: [0; MAGAZINE_CAPACITY],
        }
    }

    fn push(&mut self, block: usize) {
        self.blocks[self.len] = block;
        self.len += 1;
    }

    /// Pops one of the newest [`REUSE_WINDOW`] blocks, chosen by `rng`, so a
    /// freed block is not handed back to the very next allocation of its class
    /// in a predictable order. LIFO locality is kept: the window is small.
    fn pop_randomized(&mut self, rng: &mut XorShift) -> Option<usize> {
        let top = self.len.checked_sub(1)?;
        let pick = top - (rng.next() as usize) % self.len.min(REUSE_WINDOW);
        self.blocks.swap(pick, top);
        self.len = top;
        Some(self.blocks[top])
    }
}

/// Slack bytes a buddy-served span gives up to its overflow canary.
const TAIL_CANARY_BYTES: usize = 8;

/// How many of the newest cached blocks a pop may choose among.
const REUSE_WINDOW: usize = 8;

/// Per-CPU xorshift64* state for allocation-order randomisation. Not a
/// security-grade generator: it only has to be unpredictable to an attacker
/// who cannot read kernel memory, and it is reseeded per boot from the
/// KASLR entropy in `init_heap`.
struct XorShift(u64);

impl XorShift {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed })
    }

    #[inline]
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32
    }
}

struct CpuCache {
    magazines: [Magazine; SIZE_CLASSES],
    rng: XorShift,
}

impl CpuCache {
    const fn new() -> Self {
        Self {
            magazines: [const { Magazine::new() }; SIZE_CLASSES],
            rng: XorShift::new(0),
        }
    }
}

/// How a class block was found damaged. Every kind is fatal: the corruption
/// already happened, and continuing would hand the damaged block out again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Corruption {
    /// A byte of a free block changed while it sat in a cache (write after
    /// free, or a stale pointer scribbling on a recycled block).
    WriteAfterFree,
    /// The bytes between the requested size and the class size changed while
    /// the block was live (linear heap overflow into the class slack).
    SlackOverwritten,
    /// The canary behind a buddy-served span changed (linear overflow of a
    /// large allocation).
    TailCanaryOverwritten,
}

impl Corruption {
    const fn name(self) -> &'static str {
        match self {
            Self::WriteAfterFree => "write-after-free",
            Self::SlackOverwritten => "slack-overwritten",
            Self::TailCanaryOverwritten => "tail-canary-overwritten",
        }
    }
}

/// Offset of the first byte in `len` bytes at `ptr` that differs from `fill`.
///
/// # Safety
/// `ptr..ptr + len` is readable memory this allocator owns.
unsafe fn first_not_byte(ptr: *const u8, len: usize, fill: u8) -> Option<usize> {
    // SAFETY: the caller's contract.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    // SAFETY: reinterpreting initialised bytes as `u64` words is always valid.
    let (head, words, tail) = unsafe { bytes.align_to::<u64>() };
    let expected = u64::from_ne_bytes([fill; 8]);
    if head.iter().all(|&b| b == fill) {
        let mut chunks = words.chunks_exact(4);
        let all_quads_match = chunks
            .all(|c| ((c[0] ^ expected) | (c[1] ^ expected) | (c[2] ^ expected) | (c[3] ^ expected)) == 0);
        if all_quads_match
            && chunks.remainder().iter().all(|&w| w == expected)
            && tail.iter().all(|&b| b == fill)
        {
            return None;
        }
    }
    bytes.iter().position(|&b| b != fill)
}

/// Offset of the first non-zero byte in `len` bytes at `ptr`, if any.
///
/// # Safety
/// `ptr..ptr + len` is readable memory this allocator owns.
unsafe fn first_nonzero(ptr: *const u8, len: usize) -> Option<usize> {
    // SAFETY: identical contract forwarded to `first_not_byte`.
    unsafe { first_not_byte(ptr, len, 0) }
}

/// Stops the kernel on a damaged heap block. The panic path is allocation-free
/// and takes no heap lock, so it is safe to reach with the cache lock held.
#[cold]
#[inline(never)]
fn heap_corruption(kind: Corruption, ptr: usize, size: usize, class_bytes: usize, offset: usize) -> ! {
    panic!(
        "heap corruption: {} block={:#x} size={} class={} offset={}",
        kind.name(),
        ptr,
        size,
        class_bytes,
        offset
    );
}

/// Size class (index and block size) a layout is served from, or `None` for
/// the buddy. A block of class size `c` is `c`-aligned, so any layout whose
/// size and alignment are at most `c` fits it.
#[inline]
fn size_class(layout: Layout) -> Option<(usize, usize)> {
    let need = layout.size().max(layout.align()).max(MIN_CLASS_BYTES);
    if need > MAX_CLASS_BYTES {
        return None;
    }
    let bytes = need.next_power_of_two();
    Some(((bytes.trailing_zeros() - MIN_CLASS_SHIFT) as usize, bytes))
}

/// Magazine capacity of a class: a byte budget, clamped.
#[inline]
const fn magazine_capacity(class_bytes: usize) -> usize {
    let by_bytes = CLASS_CACHE_BYTES / class_bytes;
    if by_bytes < MIN_MAGAZINE_CAPACITY {
        MIN_MAGAZINE_CAPACITY
    } else if by_bytes > MAGAZINE_CAPACITY {
        MAGAZINE_CAPACITY
    } else {
        by_bytes
    }
}

/// The heap proper: sharded provenance tracker plus per-CPU size-class caches
/// in front of a [`BlockBackend`].
struct HeapCore<B: BlockBackend> {
    backend: B,
    shards: [CachePadded<Mutex<AllocationTracker>>; TRACKER_SHARDS],
    caches: [CachePadded<Mutex<CpuCache>>; HEAP_CACHE_SLOTS],
    /// Per-boot secret mixed with a span's address into its tail canary.
    canary_secret: core::sync::atomic::AtomicU64,
    #[cfg(debug_assertions)]
    debug_quarantine: Mutex<DebugBuddyQuarantine>,
}

impl<B: BlockBackend> HeapCore<B> {
    const fn new(backend: B) -> Self {
        Self {
            backend,
            shards: [const { CachePadded::new(Mutex::new(AllocationTracker::new())) }; TRACKER_SHARDS],
            caches: [const { CachePadded::new(Mutex::new(CpuCache::new())) }; HEAP_CACHE_SLOTS],
            canary_secret: core::sync::atomic::AtomicU64::new(0x5EC0_DE5E_C0DE_5EC0),
            #[cfg(debug_assertions)]
            debug_quarantine: Mutex::new(DebugBuddyQuarantine::new()),
        }
    }

    /// Where a buddy-served span's canary sits, if its slack has room: the
    /// first `TAIL_CANARY_BYTES` past the requested size.
    fn tail_canary_slot(&self, ptr: *mut u8, layout: Layout) -> Option<*mut u64> {
        let room = self.backend.usable_size(layout).saturating_sub(layout.size());
        (room >= TAIL_CANARY_BYTES).then(|| ptr.wrapping_add(layout.size()).cast::<u64>())
    }

    fn tail_canary(&self, ptr: *mut u8) -> u64 {
        // ORDERING: the secret is written once at init, before any CPU relies on it.
        (self.canary_secret.load(core::sync::atomic::Ordering::Relaxed) ^ ptr as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    fn plant_tail_canary(&self, ptr: *mut u8, layout: Layout) {
        if let Some(slot) = self.tail_canary_slot(ptr, layout) {
            // SAFETY: the slot lies inside the span's slack, which this span owns.
            unsafe { slot.write_unaligned(self.tail_canary(ptr)) };
            // Full-debug (Tier 3 / fuzz) redzone: fill the remainder of the
            // buddy slack past the 8-byte canary to catch strided OOB writes.
            #[cfg(debug_assertions)]
            {
                let usable = self.backend.usable_size(layout);
                let tail_start = layout.size().saturating_add(TAIL_CANARY_BYTES);
                if usable > tail_start {
                    // SAFETY: `tail_start..usable` is exclusively owned slack.
                    unsafe {
                        ptr::write_bytes(
                            ptr.wrapping_add(tail_start),
                            0x5A,
                            usable - tail_start,
                        );
                    }
                }
            }
        }
    }

    fn check_tail_canary(&self, ptr: *mut u8, layout: Layout) {
        let Some(slot) = self.tail_canary_slot(ptr, layout) else {
            return;
        };
        // SAFETY: as in `plant_tail_canary`.
        if unsafe { slot.read_unaligned() } != self.tail_canary(ptr) {
            heap_corruption(
                Corruption::TailCanaryOverwritten,
                ptr as usize,
                layout.size(),
                self.backend.usable_size(layout),
                layout.size(),
            );
        }
        #[cfg(debug_assertions)]
        {
            let usable = self.backend.usable_size(layout);
            let tail_start = layout.size().saturating_add(TAIL_CANARY_BYTES);
            if usable > tail_start {
                // SAFETY: `tail_start..usable` lies inside the span we own.
                let tail = unsafe {
                    core::slice::from_raw_parts(ptr.wrapping_add(tail_start), usable - tail_start)
                };
                if let Some(off) = tail.iter().position(|&b| b != 0x5A) {
                    heap_corruption(
                        Corruption::TailCanaryOverwritten,
                        ptr as usize,
                        layout.size(),
                        usable,
                        tail_start + off,
                    );
                }
            }
        }
    }

    fn block_layout(class_bytes: usize) -> Option<Layout> {
        Layout::from_size_align(class_bytes, class_bytes).ok()
    }

    /// Allocates and records one span; null on exhaustion or tracker
    /// saturation. `cpu` only chooses a cache slot, so any value is correct.
    fn alloc(&self, cpu: usize, layout: Layout) -> *mut u8 {
        let ptr = match size_class(layout) {
            Some((class, bytes)) => self.alloc_small(cpu, class, bytes),
            None => self.alloc_large(layout),
        };
        if ptr.is_null() {
            return ptr;
        }
        if size_class(layout).is_none() {
            // Full-debug (Tier 3 / fuzz) uninit poison for fresh buddy spans.
            // `alloc_zeroed` clears `[0..size]` immediately after `alloc()`.
            #[cfg(debug_assertions)]
            // SAFETY: `ptr` is a freshly allocated, exclusively owned buddy span of `layout.size()` bytes.
            unsafe {
                ptr::write_bytes(ptr, 0xAA, layout.size());
            }
            self.plant_tail_canary(ptr, layout);
        }
        // The block is unreachable by any other CPU until it is returned, so
        // it can be recorded after every allocator lock is gone.
        let shard = tracker_shard(ptr as usize);
        let mut tracker = self.shards[shard].lock();
        if tracker.record_alloc(ptr as usize, layout) {
            #[cfg(debug_assertions)]
            DEBUG_SIZE_BUCKETS[debug_size_bucket(layout.size())]
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let crowded = tracker.wants_growth();
            drop(tracker);
            if crowded {
                self.grow_tracker(shard);
            }
            return ptr;
        }
        drop(tracker);
        // A full table is a capacity problem, not a reason to fail the caller:
        // grow it once and retry before refusing.
        if self.grow_tracker(shard) && self.shards[shard].lock().record_alloc(ptr as usize, layout) {
            #[cfg(debug_assertions)]
            DEBUG_SIZE_BUCKETS[debug_size_bucket(layout.size())]
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return ptr;
        }
        let occupancy = self.shards[shard].lock().occupancy();
        heap_tracker_overflow_log(ptr as usize, layout, occupancy);
        self.release_block(cpu, ptr, layout);
        ptr::null_mut()
    }

    /// Replaces one shard's table with one twice the size, taking the block
    /// straight from the backend (the table is not a tracked span). Runs
    /// outside the shard lock except for the swap itself. `false` when no
    /// larger table exists or the backend has no block for it.
    fn grow_tracker(&self, shard: usize) -> bool {
        let Some(layout) = self.shards[shard].lock().next_table_layout() else {
            return false;
        };
        let block = self.alloc_large(layout);
        if block.is_null() {
            return false;
        }
        let mut tracker = self.shards[shard].lock();
        if tracker.next_table_layout() != Some(layout) {
            // Another CPU grew this shard first; its table is at least as big.
            drop(tracker);
            // SAFETY: `block` came from `alloc_large(layout)` and was never
            // published.
            unsafe { self.backend.dealloc(block, layout) };
            return true;
        }
        // SAFETY: `block` is a fresh exclusive allocation of exactly the
        // layout `next_table_layout` just reported under this lock.
        let retired = unsafe { tracker.install_grown(block) };
        drop(tracker);
        if let Some((old, old_layout)) = retired {
            // SAFETY: the retired table came from this path and the swap above
            // removed the tracker's only reference to it.
            unsafe { self.backend.dealloc(old, old_layout) };
        }
        true
    }

    /// Live tracked spans and the slots that hold them, summed over shards
    /// that are not locked at the moment (telemetry only; never waits).
    fn tracker_census(&self) -> (usize, usize) {
        self.shards
            .iter()
            .filter_map(|shard| shard.try_lock())
            .fold((0, 0), |(live, slots), tracker| {
                (live + tracker.active_count, slots + tracker.capacity())
            })
    }

    fn alloc_large(&self, layout: Layout) -> *mut u8 {
        let ptr = self.backend.alloc(layout);
        if !ptr.is_null() {
            return ptr;
        }
        // Idle cached blocks keep the buddy from coalescing; attempt to
        // reclaim available slots before growing or reporting exhaustion.
        self.drain_all();
        let ptr = self.backend.alloc(layout);
        if !ptr.is_null() {
            return ptr;
        }
        if self.backend.grow(layout.size().max(layout.align())) {
            return self.backend.alloc(layout);
        }
        ptr::null_mut()
    }

    /// A class block: always zero-filled and verified untouched since it was
    /// scrubbed (see [`Self::scrub`]).
    fn alloc_small(&self, cpu: usize, class: usize, bytes: usize) -> *mut u8 {
        let Some(block_layout) = Self::block_layout(bytes) else {
            return ptr::null_mut();
        };
        if let Some(mut cache) = self.caches[cpu % HEAP_CACHE_SLOTS].try_lock() {
            let CpuCache { magazines, rng } = &mut *cache;
            let magazine = &mut magazines[class];
            if let Some(block) = magazine.pop_randomized(rng) {
                Self::verify_untouched(block, bytes);
                return block as *mut u8;
            }
            // Refill: one buddy hold for a half magazine.
            let batch = magazine_capacity(bytes) / 2;
            let mut fresh = [0usize; MAGAZINE_CAPACITY];
            let got = self.backend.alloc_batch(block_layout, &mut fresh[..batch]);
            if got != 0 {
                for &block in &fresh[..got] {
                    Self::zero_fresh(block, bytes);
                }
                for &block in &fresh[1..got] {
                    magazine.push(block);
                }
                return fresh[0] as *mut u8;
            }
        } else {
            // Slot busy (re-entry or a CPU index shared during early boot):
            // bypass it instead of waiting.
            let ptr = self.backend.alloc(block_layout);
            if !ptr.is_null() {
                Self::zero_fresh(ptr as usize, bytes);
                return ptr;
            }
        }
        self.drain_all();
        let ptr = self.backend.alloc(block_layout);
        if !ptr.is_null() {
            Self::zero_fresh(ptr as usize, bytes);
            return ptr;
        }
        if self.backend.grow(bytes) {
            let ptr = self.backend.alloc(block_layout);
            if !ptr.is_null() {
                Self::zero_fresh(ptr as usize, bytes);
            }
            return ptr;
        }
        ptr::null_mut()
    }

    /// Zeroes a block that just left the backend, whose bytes are whatever the
    /// buddy left there (free-list links, a previous owner's data).
    fn zero_fresh(block: usize, bytes: usize) {
        // SAFETY: `block` is a whole `bytes`-byte block this heap just took
        // from the backend and nothing else references.
        unsafe { ptr::write_bytes(block as *mut u8, 0, bytes) };
    }

    /// A cached block must still be all zero: anything else was written after
    /// its free.
    fn verify_untouched(block: usize, bytes: usize) {
        // SAFETY: a cached block is a whole `bytes`-byte block owned by the cache.
        if let Some(offset) = unsafe { first_nonzero(block as *const u8, bytes) } {
            heap_corruption(Corruption::WriteAfterFree, block, 0, bytes, offset);
        }
    }

    /// Checks the class slack of a returned span and clears the bytes the
    /// owner may have written. Together with [`Self::verify_untouched`] this
    /// keeps the invariant that every free class block is zero, so the slack
    /// past the requested size doubles as an overflow canary and every
    /// allocation is born zeroed.
    fn scrub(ptr: *mut u8, size: usize, bytes: usize) {
        // SAFETY: the span is a validated live (or never-published) block of
        // `bytes` bytes; its owner has returned it.
        unsafe {
            if let Some(offset) = first_nonzero(ptr.add(size), bytes - size) {
                heap_corruption(Corruption::SlackOverwritten, ptr as usize, size, bytes, size + offset);
            }
            ptr::write_bytes(ptr, 0, size);
        }
    }

    /// Validates `layout` against provenance, then returns the span.
    ///
    /// # Safety
    /// `ptr` must be a pointer this heap returned for `layout` or an invalid
    /// one; validation rejects the latter before any block moves.
    unsafe fn dealloc(
        &self,
        cpu: usize,
        ptr: *mut u8,
        layout: Layout,
    ) -> Result<(), HeapViolationKind> {
        let mut tracker = self.shards[tracker_shard(ptr as usize)].lock();
        match tracker.begin_dealloc(ptr as usize, layout) {
            Ok(()) => {
                #[cfg(debug_assertions)]
                DEBUG_SIZE_BUCKETS[debug_size_bucket(layout.size())]
                    .fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                drop(tracker);
                self.release_block(cpu, ptr, layout);
                Ok(())
            }
            Err(kind) => {
                let expected = tracker.expected_layout(ptr as usize);
                drop(tracker);
                heap_violation_log(kind, ptr as usize, layout, expected);
                Err(kind)
            }
        }
    }

    /// Returns an already-validated, untracked block to a cache or the
    /// backend.
    fn release_block(&self, cpu: usize, ptr: *mut u8, layout: Layout) {
        let Some((class, bytes)) = size_class(layout) else {
            self.check_tail_canary(ptr, layout);
            // Full-debug (Tier 3 / fuzz): quarantine small-to-medium buddy
            // spans poisoned with `0xDD` and verify untouched on eviction to
            // catch use-after-free writes; larger spans poison before release.
            #[cfg(debug_assertions)]
            {
                // SAFETY: `ptr` is exclusively owned for `layout.size()` bytes.
                unsafe { ptr::write_bytes(ptr, 0xDD, layout.size()) };
                if layout.size() <= DEBUG_BUDDY_QUARANTINE_MAX_BYTES {
                    let evict = if let Some(mut ring) = self.debug_quarantine.try_lock() {
                        ring.push(ptr as usize, layout)
                    } else {
                        Some((ptr as usize, layout))
                    };
                    if let Some((evict_ptr, evict_layout)) = evict {
                        self.verify_and_release_quarantined(evict_ptr, evict_layout);
                    }
                    return;
                }
            }
            // SAFETY: the span was validated (or never recorded) and is no
            // longer reachable; `layout` is the one it was allocated with.
            unsafe { self.backend.dealloc(ptr, layout) };
            return;
        };
        let Some(block_layout) = Self::block_layout(bytes) else {
            return;
        };
        Self::scrub(ptr, layout.size(), bytes);
        let Some(mut cache) = self.caches[cpu % HEAP_CACHE_SLOTS].try_lock() else {
            // SAFETY: as above; the block was allocated with `block_layout`.
            unsafe { self.backend.dealloc(ptr, block_layout) };
            return;
        };
        let magazine = &mut cache.magazines[class];
        let capacity = magazine_capacity(bytes);
        if magazine.len == capacity {
            // Spill a half magazine in one buddy hold.
            let keep = capacity / 2;
            // SAFETY: the spilled blocks are free, were allocated with
            // `block_layout`, and leave the magazine before the call returns.
            unsafe {
                self.backend
                    .dealloc_batch(block_layout, &magazine.blocks[keep..capacity]);
            }
            magazine.len = keep;
        }
        magazine.push(ptr as usize);
    }

    /// Returns cached blocks from currently available slots to the backend,
    /// one slot at a time. Busy slots are skipped, even on exhaustion.
    fn drain_all(&self) {
        for slot in &self.caches {
            let Some(mut cache) = slot.try_lock() else {
                continue;
            };
            for (class, magazine) in cache.magazines.iter_mut().enumerate() {
                if magazine.len == 0 {
                    continue;
                }
                let Some(block_layout) = Self::block_layout(MIN_CLASS_BYTES << class) else {
                    continue;
                };
                // SAFETY: cached blocks are free and were allocated with this
                // class layout; the magazine is emptied right after.
                unsafe {
                    self.backend
                        .dealloc_batch(block_layout, &magazine.blocks[..magazine.len]);
                }
                magazine.len = 0;
            }
        }
        #[cfg(debug_assertions)]
        self.drain_debug_quarantine();
    }

    #[cfg(debug_assertions)]
    fn verify_and_release_quarantined(&self, evict_ptr: usize, evict_layout: Layout) {
        // SAFETY: evicted span was poisoned with `0xDD` on free and never reused.
        if let Some(off) =
            unsafe { first_not_byte(evict_ptr as *const u8, evict_layout.size(), 0xDD) }
        {
            heap_corruption(
                Corruption::WriteAfterFree,
                evict_ptr,
                evict_layout.size(),
                self.backend.usable_size(evict_layout),
                off,
            );
        }
        // SAFETY: validated original `(ptr, layout)` pair owned by quarantine.
        unsafe { self.backend.dealloc(evict_ptr as *mut u8, evict_layout) };
    }

    #[cfg(debug_assertions)]
    fn drain_debug_quarantine(&self) {
        let Some(mut ring) = self.debug_quarantine.try_lock() else {
            return;
        };
        let mut items = [(0usize, Layout::new::<u8>()); DEBUG_BUDDY_QUARANTINE_SLOTS];
        let count = ring.drain_into(&mut items);
        drop(ring);
        for &(ptr, layout) in &items[..count] {
            self.verify_and_release_quarantined(ptr, layout);
        }
    }
}

#[cfg(debug_assertions)]
const DEBUG_BUDDY_QUARANTINE_SLOTS: usize = 64;
#[cfg(debug_assertions)]
const DEBUG_BUDDY_QUARANTINE_MAX_BYTES: usize = 64 * 1024;

#[cfg(debug_assertions)]
struct DebugBuddyQuarantine {
    slots: [(usize, Layout); DEBUG_BUDDY_QUARANTINE_SLOTS],
    cursor: usize,
    filled: usize,
}

#[cfg(debug_assertions)]
impl DebugBuddyQuarantine {
    const fn new() -> Self {
        Self {
            slots: [(0, Layout::new::<u8>()); DEBUG_BUDDY_QUARANTINE_SLOTS],
            cursor: 0,
            filled: 0,
        }
    }

    fn push(&mut self, ptr: usize, layout: Layout) -> Option<(usize, Layout)> {
        let idx = self.cursor;
        self.cursor = (idx + 1) % DEBUG_BUDDY_QUARANTINE_SLOTS;
        if self.filled < DEBUG_BUDDY_QUARANTINE_SLOTS {
            self.slots[idx] = (ptr, layout);
            self.filled += 1;
            None
        } else {
            let evicted = self.slots[idx];
            self.slots[idx] = (ptr, layout);
            Some(evicted)
        }
    }

    fn drain_into(&mut self, out: &mut [(usize, Layout); DEBUG_BUDDY_QUARANTINE_SLOTS]) -> usize {
        let mut count = 0;
        for slot in &mut self.slots {
            if slot.0 != 0 {
                out[count] = *slot;
                count += 1;
                *slot = (0, Layout::new::<u8>());
            }
        }
        self.cursor = 0;
        self.filled = 0;
        count
    }
}

#[cfg(not(test))]
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        interrupts::without_interrupts(|| {
            HEAP_CORE.alloc(nucleus_core::util::lockdep::current_cpu_index(), layout)
        })
    }

    /// Class blocks are zero by construction (see `HeapCore::scrub`), so only
    /// spans served straight from the buddy need clearing.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded under `GlobalAlloc::alloc_zeroed`'s contract.
        let ptr = unsafe { self.alloc(layout) };
        if !ptr.is_null() && size_class(layout).is_none() {
            // SAFETY: `ptr` is a fresh, exclusively owned span of `layout.size()` bytes.
            unsafe { ptr::write_bytes(ptr, 0, layout.size()) };
        }
        ptr
    }

    /// A free the provenance table rejects is a kernel lifetime bug that has
    /// already happened; the span is never returned to a cache (it could be
    /// handed out twice), and the kernel stops rather than run on with a
    /// confused owner.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded unchanged under `GlobalAlloc::dealloc`'s contract.
        if let Err(kind) = unsafe { try_dealloc(ptr, layout) } {
            heap_violation_panic(kind, ptr as usize, layout);
        }
    }
}

#[cfg(not(test))]
#[cold]
#[inline(never)]
fn heap_violation_panic(kind: HeapViolationKind, ptr: usize, layout: Layout) -> ! {
    let name = match kind {
        HeapViolationKind::DoubleFree => "double-free",
        HeapViolationKind::InvalidFree => "invalid-free",
        HeapViolationKind::LayoutMismatch => "layout-mismatch",
    };
    panic!(
        "heap violation: {name} block={ptr:#x} size={} align={}",
        layout.size(),
        layout.align()
    );
}

#[cfg(not(test))]
pub(crate) unsafe fn try_dealloc(ptr: *mut u8, layout: Layout) -> Result<(), HeapViolationKind> {
    if ptr.is_null() {
        return Ok(());
    }

    interrupts::without_interrupts(|| {
        // SAFETY: the caller's contract; validation precedes any block move.
        unsafe {
            HEAP_CORE.dealloc(
                nucleus_core::util::lockdep::current_cpu_index(),
                ptr,
                layout,
            )
        }
    })
}

#[cfg(all(not(test), rustos_debug_print_enabled))]
fn heap_violation_log(
    kind: HeapViolationKind,
    ptr: usize,
    layout: Layout,
    expected: Option<(usize, usize)>,
) {
    interrupts::without_interrupts(|| {
        let mut port = Port::new(DEBUGCON_PORT);
        write_literal(&mut port, b"heap violation: ");
        match kind {
            HeapViolationKind::DoubleFree => write_literal(&mut port, b"double-free"),
            HeapViolationKind::InvalidFree => write_literal(&mut port, b"invalid-free"),
            HeapViolationKind::LayoutMismatch => write_literal(&mut port, b"layout-mismatch"),
        }
        write_literal(&mut port, b" ptr=0x");
        write_hex(&mut port, ptr as u64);
        write_literal(&mut port, b" size=0x");
        write_hex(&mut port, layout.size() as u64);
        write_literal(&mut port, b" align=0x");
        write_hex(&mut port, layout.align() as u64);
        if let Some((expected_size, expected_align)) = expected {
            write_literal(&mut port, b" expected_size=0x");
            write_hex(&mut port, expected_size as u64);
            write_literal(&mut port, b" expected_align=0x");
            write_hex(&mut port, expected_align as u64);
        }
        write_literal(&mut port, b"\r\n");
    });
}

#[cfg(any(test, not(rustos_debug_print_enabled)))]
fn heap_violation_log(
    _kind: HeapViolationKind,
    _ptr: usize,
    _layout: Layout,
    _expected: Option<(usize, usize)>,
) {
}

#[cfg(all(not(test), rustos_debug_print_enabled))]
fn heap_tracker_overflow_log(ptr: usize, layout: Layout, occupancy: TrackerOccupancy) {
    let overflow_count = occupancy.overflow_count as u64;
    if overflow_count > 8 && !overflow_count.is_power_of_two() {
        return;
    }
    interrupts::without_interrupts(|| {
        let mut port = Port::new(DEBUGCON_PORT);
        write_literal(&mut port, b"heap violation: tracker-overflow");
        write_literal(&mut port, b" ptr=0x");
        write_hex(&mut port, ptr as u64);
        write_literal(&mut port, b" size=0x");
        write_hex(&mut port, layout.size() as u64);
        write_literal(&mut port, b" align=0x");
        write_hex(&mut port, layout.align() as u64);
        write_literal(&mut port, b" overflow_count=");
        write_hex(&mut port, overflow_count);
        write_literal(&mut port, b" active=");
        write_hex(&mut port, occupancy.active_count as u64);
        write_literal(&mut port, b" peak=");
        write_hex(&mut port, occupancy.peak_active_count as u64);
        write_literal(&mut port, b" occupied=");
        write_hex(&mut port, occupancy.occupied_slots as u64);
        write_literal(&mut port, b" empty=");
        write_hex(&mut port, occupancy.empty_slots as u64);
        write_literal(&mut port, b"\r\n");
    });
}

#[cfg(any(test, not(rustos_debug_print_enabled)))]
fn heap_tracker_overflow_log(_ptr: usize, _layout: Layout, _occupancy: TrackerOccupancy) {}

#[cfg(all(not(test), rustos_debug_print_enabled))]
fn write_literal(port: &mut Port<u8>, bytes: &[u8]) {
    for &byte in bytes {
        // SAFETY: port 0xe9 is the debug console; a byte write has no memory effect.
        unsafe { port.write(byte) };
    }
}

#[cfg(all(not(test), rustos_debug_print_enabled))]
fn write_hex(port: &mut Port<u8>, value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut started = false;
    for shift in (0..16).rev() {
        let nibble = ((value >> (shift * 4)) & 0xf) as usize;
        if nibble != 0 || started || shift == 0 {
            started = true;
            // SAFETY: port 0xe9 is the debug console; a byte write has no memory effect.
            unsafe { port.write(HEX[nibble]) };
        }
    }
}

#[cfg(not(test))]
pub fn init_heap() {
    // SAFETY: `call_once` runs this once; the chunks come from the physical
    // allocator, are direct-mapped, and are donated to the buddy exactly once.
    HEAP_INIT.call_once(|| unsafe {
        let usable_bytes = phys::usable_bytes() as usize;
        let target_bytes = usable_bytes
            .saturating_div(16)
            .clamp(MIN_HEAP_SIZE, INITIAL_BOOT_HEAP_BYTES);
        let mut remaining_pages = target_bytes.div_ceil(PAGE_SIZE);
        let mut heap = HEAP.lock();
        let mut initialized = false;
        let mut added_bytes = 0usize;

        while remaining_pages != 0 {
            let Some((chunk_phys, chunk_pages)) = allocate_heap_chunk(remaining_pages) else {
                break;
            };

            let chunk_bytes = chunk_pages * PAGE_SIZE;
            let chunk_start = kernel_vm::higher_half_addr(chunk_phys.as_u64()) as usize;
            let chunk_end = chunk_start + chunk_bytes;

            if !initialized {
                heap.init(chunk_start, chunk_bytes);
                initialized = true;
            } else {
                heap.add_to_heap(chunk_start, chunk_end);
            }

            added_bytes = added_bytes.saturating_add(chunk_bytes);
            remaining_pages = remaining_pages.saturating_sub(chunk_pages);
        }

        if !initialized || added_bytes < target_bytes {
            panic!(
                "failed to initialize kernel heap: requested={} bytes, provisioned={} bytes",
                target_bytes, added_bytes
            );
        }
        // ORDERING: Release publishes the final size with the completed heap.
        HEAP_PROVISIONED.store(added_bytes, core::sync::atomic::Ordering::Release);
        // Every CPU cache picks its reuse order from its own boot-seeded stream.
        let mut random = nucleus_core::util::random::Random::new();
        let mut secret = [0u8; 8];
        random.fill_bytes(&mut secret);
        // ORDERING: Relaxed. Nothing can allocate before `init_heap` returns,
        // so no span exists whose canary used the build-time default.
        HEAP_CORE
            .canary_secret
            .store(u64::from_le_bytes(secret), core::sync::atomic::Ordering::Relaxed);
        for slot in &HEAP_CORE.caches {
            let mut seed = [0u8; 8];
            random.fill_bytes(&mut seed);
            slot.lock().rng = XorShift::new(u64::from_le_bytes(seed));
        }
    });
}

/// Bytes the kernel heap was provisioned with at boot (stable for the life of
/// the kernel). Zero until `init_heap` completes. Sizing input for boot-time
/// tables that scale with the heap, such as the scheduler task table.
pub fn provisioned_bytes() -> usize {
    // ORDERING: Acquire pairs with the Release store in `init_heap`.
    HEAP_PROVISIONED.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(test)]
pub fn init_heap() {}

/// Buddy heap occupancy in bytes: `(total, allocated)`. Telemetry only; `None`
/// when the buddy lock is contended (never waits) or in host tests.
#[cfg(not(test))]
pub fn usage_bytes() -> Option<(usize, usize)> {
    let heap = HEAP.try_lock()?;
    Some((heap.stats_total_bytes(), heap.stats_alloc_actual()))
}

#[cfg(test)]
pub fn usage_bytes() -> Option<(usize, usize)> {
    None
}

/// Live heap spans and the provenance-table slots that hold them
/// `(live, slots)`. Telemetry only; shards locked at the moment are skipped.
#[cfg(not(test))]
pub fn tracked_allocations() -> (usize, usize) {
    HEAP_CORE.tracker_census()
}

#[cfg(test)]
pub fn tracked_allocations() -> (usize, usize) {
    (0, 0)
}

#[cfg(debug_assertions)]
/// Live allocation counts per size bucket (full-debug leak triage only).
/// Buckets: `<=32, 64, 128, 256, 512, 1K, 2K, 4K, 8K, 16K, 32K, 64K, 128K, 256K, 512K, >512K`.
static DEBUG_SIZE_BUCKETS: [core::sync::atomic::AtomicUsize; 16] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; 16];

#[cfg(debug_assertions)]
#[inline]
fn debug_size_bucket(size: usize) -> usize {
    if size <= 32 {
        0
    } else {
        let bits = usize::BITS - (size - 1).leading_zeros();
        (bits as usize).saturating_sub(5).min(15)
    }
}

/// Live allocation counts across the 16 power-of-two size buckets
/// (`<=32B` .. `>512KiB`) in full-debug builds.
pub fn debug_size_buckets() -> [usize; 16] {
    #[cfg(debug_assertions)]
    {
        core::array::from_fn(|i| DEBUG_SIZE_BUCKETS[i].load(core::sync::atomic::Ordering::Relaxed))
    }
    #[cfg(not(debug_assertions))]
    {
        [0; 16]
    }
}

#[cfg(not(test))]
pub fn is_initialized() -> bool {
    HEAP_INIT.is_completed()
}

#[cfg(test)]
pub fn is_initialized() -> bool {
    true
}

pub fn handle_alloc_error(layout: Layout) -> ! {
    if !is_initialized() {
        panic!(
            "kernel heap allocation before heap initialization: size={}, align={}",
            layout.size(),
            layout.align()
        );
    }

    // Allocation-free: the usage probes never wait and never allocate.
    let (heap_pages, used_pages) = usage_bytes()
        .map(|(total, used)| (total / PAGE_SIZE, used / PAGE_SIZE))
        .unwrap_or((0, 0));
    let (live_spans, tracker_slots) = tracked_allocations();
    panic!(
        "kernel heap allocation failed: size={}, align={} heap_pages={heap_pages} \
         used_pages={used_pages} live_spans={live_spans} tracker_slots={tracker_slots}",
        layout.size(),
        layout.align()
    );
}

#[cfg(not(test))]
fn allocate_heap_chunk(max_pages: usize) -> Option<(PhysAddr, usize)> {
    let mut chunk_pages = max_pages;
    while chunk_pages != 0 {
        if let Some(phys) = phys::alloc_contiguous(chunk_pages) {
            return Some((phys, chunk_pages));
        }
        chunk_pages /= 2;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_rejects_double_free_without_touching_allocator() {
        let mut tracker = AllocationTracker::new();
        let layout = Layout::from_size_align(128, 16).unwrap();
        assert!(tracker.record_alloc(0x1000, layout));
        assert_eq!(tracker.begin_dealloc(0x1000, layout), Ok(()));
        assert_eq!(
            tracker.begin_dealloc(0x1000, layout),
            Err(HeapViolationKind::DoubleFree)
        );
    }

    #[test]
    fn quarantine_reports_the_newest_layout_of_a_twice_freed_pointer() {
        let mut tracker = AllocationTracker::new();
        let first = Layout::from_size_align(32, 8).unwrap();
        let second = Layout::from_size_align(64, 16).unwrap();
        assert!(tracker.record_alloc(0x5000, first));
        assert_eq!(tracker.begin_dealloc(0x5000, first), Ok(()));
        assert!(tracker.record_alloc(0x5000, second));
        assert_eq!(tracker.begin_dealloc(0x5000, second), Ok(()));
        assert_eq!(tracker.recent_freed_layout(0x5000), Some((64, 16)));
        assert_eq!(tracker.expected_layout(0x5000), Some((64, 16)));
    }

    #[test]
    fn tracker_rejects_layout_mismatch() {
        let mut tracker = AllocationTracker::new();
        let layout = Layout::from_size_align(256, 32).unwrap();
        let wrong = Layout::from_size_align(128, 32).unwrap();
        assert!(tracker.record_alloc(0x2000, layout));
        assert_eq!(
            tracker.begin_dealloc(0x2000, wrong),
            Err(HeapViolationKind::LayoutMismatch)
        );
        assert!(tracker.find_active_slot(0x2000).is_some());
    }

    #[test]
    fn tracker_reuse_keeps_quarantine_cold_and_live_state_authoritative() {
        let mut tracker = AllocationTracker::new();
        let layout = Layout::from_size_align(64, 8).unwrap();
        assert!(tracker.record_alloc(0x3000, layout));
        let occupancy = tracker.occupancy();
        assert_eq!(occupancy.active_count, 1);
        assert_eq!(occupancy.peak_active_count, 1);
        assert_eq!(occupancy.occupied_slots, 1);
        assert_eq!(occupancy.empty_slots, ACTIVE_ALLOCATION_SLOTS - 1);
        assert_eq!(occupancy.overflow_count, 0);
        assert_eq!(tracker.begin_dealloc(0x3000, layout), Ok(()));
        assert!(tracker.is_recently_freed(0x3000));
        assert_eq!(tracker.recent_freed_layout(0x3000), Some((64, 8)));
        assert_eq!(tracker.expected_layout(0x3000), Some((64, 8)));
        assert!(tracker.record_alloc(0x3000, layout));
        // The quarantine ring is checked only after active lookup fails. It
        // need not be scanned and cleared on the successful allocation path.
        assert!(tracker.is_recently_freed(0x3000));
        assert!(tracker.find_active_slot(0x3000).is_some());
        assert_eq!(tracker.begin_dealloc(0x3000, layout), Ok(()));
    }

    #[test]
    fn tracker_churn_returns_every_slot_to_empty() {
        let mut tracker = AllocationTracker::new();
        let layout = Layout::from_size_align(32, 8).unwrap();
        for round in 0..4 {
            for index in 0..ACTIVE_ALLOCATION_SLOTS {
                let ptr = 0x10_0000 + round * 0x10_0000 + index * 0x40;
                assert!(tracker.record_alloc(ptr, layout));
            }
            for index in 0..ACTIVE_ALLOCATION_SLOTS {
                let ptr = 0x10_0000 + round * 0x10_0000 + index * 0x40;
                assert_eq!(tracker.begin_dealloc(ptr, layout), Ok(()));
            }
            // Deletion leaves no residue: a later lookup or insert terminates
            // at its first empty slot instead of scanning the whole table.
            assert_eq!(tracker.occupancy().empty_slots, ACTIVE_ALLOCATION_SLOTS);
        }
        assert!(tracker.record_alloc(0x20_0000, layout));
    }

    #[test]
    fn tracker_spreads_pointers_from_one_small_window() {
        // Half the table filled from one 8 KiB window. The previous hash gave
        // every pointer below 128 KiB the same home slot, so the last insert
        // probed past every earlier one.
        let mut tracker = AllocationTracker::new();
        let layout = Layout::from_size_align(16, 16).unwrap();
        let count = ACTIVE_ALLOCATION_SLOTS / 2;
        let mut max_displacement = 0;
        for index in 0..count {
            let ptr = 0x40_0000 + index * 0x40;
            assert!(tracker.record_alloc(ptr, layout));
            let slot = tracker.find_active_slot(ptr).unwrap();
            let displacement = slot.wrapping_sub(home_slot(ptr)) & (ACTIVE_ALLOCATION_SLOTS - 1);
            max_displacement = max_displacement.max(displacement);
        }
        assert!(
            max_displacement < count / 4,
            "max displacement {max_displacement}"
        );
        // Removing from the middle of a cluster keeps every survivor reachable.
        for index in (0..count).step_by(3) {
            assert_eq!(
                tracker.begin_dealloc(0x40_0000 + index * 0x40, layout),
                Ok(())
            );
        }
        for index in 0..count {
            let live = tracker.find_active_slot(0x40_0000 + index * 0x40).is_some();
            assert_eq!(live, index % 3 != 0);
        }
    }

    extern crate std;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// System-allocator backend that counts critical sections (one per
    /// `alloc`, `alloc_batch`, `dealloc`, `dealloc_batch`) and enforces a byte
    /// limit, standing in for the buddy lock.
    struct TestBackend {
        sections: AtomicUsize,
        outstanding: AtomicUsize,
        limit: usize,
    }

    impl TestBackend {
        fn new(limit: usize) -> Self {
            Self {
                sections: AtomicUsize::new(0),
                outstanding: AtomicUsize::new(0),
                limit,
            }
        }

        /// The buddy's rounding: spans past the size classes get a power of
        /// two, so they have slack for the tail canary.
        fn reserved(layout: Layout) -> Layout {
            Layout::from_size_align(
                layout.size().next_power_of_two().max(layout.align()),
                layout.align(),
            )
            .unwrap()
        }

        fn take(&self, layout: Layout) -> *mut u8 {
            let layout = Self::reserved(layout);
            let mut current = self.outstanding.load(Ordering::Relaxed);
            loop {
                if current + layout.size() > self.limit {
                    return ptr::null_mut();
                }
                match self.outstanding.compare_exchange(
                    current,
                    current + layout.size(),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(seen) => current = seen,
                }
            }
            // SAFETY: the layout has non-zero size.
            unsafe { std::alloc::alloc(layout) }
        }
    }

    impl BlockBackend for TestBackend {
        fn usable_size(&self, layout: Layout) -> usize {
            Self::reserved(layout).size()
        }

        fn alloc(&self, layout: Layout) -> *mut u8 {
            self.sections.fetch_add(1, Ordering::Relaxed);
            self.take(layout)
        }

        fn alloc_batch(&self, layout: Layout, out: &mut [usize]) -> usize {
            self.sections.fetch_add(1, Ordering::Relaxed);
            let mut filled = 0;
            while filled < out.len() {
                let block = self.take(layout);
                if block.is_null() {
                    break;
                }
                out[filled] = block as usize;
                filled += 1;
            }
            filled
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let layout = Self::reserved(layout);
            self.sections.fetch_add(1, Ordering::Relaxed);
            self.outstanding.fetch_sub(layout.size(), Ordering::Relaxed);
            // SAFETY: trait contract.
            unsafe { std::alloc::dealloc(ptr, layout) };
        }

        unsafe fn dealloc_batch(&self, layout: Layout, ptrs: &[usize]) {
            let layout = Self::reserved(layout);
            self.sections.fetch_add(1, Ordering::Relaxed);
            for &block in ptrs {
                self.outstanding.fetch_sub(layout.size(), Ordering::Relaxed);
                // SAFETY: trait contract.
                unsafe { std::alloc::dealloc(block as *mut u8, layout) };
            }
        }
    }

    fn core_with_limit(limit: usize) -> &'static HeapCore<TestBackend> {
        std::boxed::Box::leak(std::boxed::Box::new(HeapCore::new(TestBackend::new(limit))))
    }

    fn sections(core: &HeapCore<TestBackend>) -> usize {
        core.backend.sections.load(Ordering::Relaxed)
    }

    fn live_total(core: &HeapCore<TestBackend>) -> usize {
        core.shards
            .iter()
            .map(|shard| shard.lock().active_count)
            .sum()
    }

    fn free(core: &HeapCore<TestBackend>, cpu: usize, ptr: *mut u8, layout: Layout) {
        // SAFETY: tests pass pointers this core returned, or exercise rejection.
        assert_eq!(unsafe { core.dealloc(cpu, ptr, layout) }, Ok(()));
    }

    #[test]
    fn size_classes_cover_size_and_alignment() {
        let class = |size, align| size_class(Layout::from_size_align(size, align).unwrap());
        assert_eq!(class(1, 1), Some((0, 16)));
        assert_eq!(class(16, 16), Some((0, 16)));
        assert_eq!(class(17, 1), Some((1, 32)));
        assert_eq!(class(24, 64), Some((2, 64)));
        assert_eq!(class(2048, 8), Some((SIZE_CLASSES - 1, 2048)));
        assert_eq!(class(2049, 8), None);
        assert_eq!(class(8, 4096), None);
        assert_eq!(magazine_capacity(16), MAGAZINE_CAPACITY);
        assert_eq!(magazine_capacity(2048), MIN_MAGAZINE_CAPACITY);
    }

    #[test]
    fn tracker_shards_are_independent_of_home_slots_and_spread() {
        let mut per_shard = [0usize; TRACKER_SHARDS];
        for index in 0..8192usize {
            per_shard[tracker_shard(0x1000_0000 + index * 0x40)] += 1;
        }
        let expected = 8192 / TRACKER_SHARDS;
        assert!(
            per_shard
                .iter()
                .all(|&n| n > expected / 2 && n < expected * 3 / 2),
            "{per_shard:?}"
        );
    }

    #[test]
    fn small_traffic_takes_the_backend_once_per_batch_not_per_call() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(48, 8).unwrap();
        let mut held = std::vec::Vec::new();
        for _ in 0..200 {
            let ptr = core.alloc(0, layout);
            assert!(!ptr.is_null());
            held.push(ptr);
        }
        for ptr in held.drain(..) {
            free(core, 0, ptr, layout);
        }
        for _ in 0..200 {
            let ptr = core.alloc(0, layout);
            assert!(!ptr.is_null());
            held.push(ptr);
        }
        // 400 operations; a cache-less heap needs 400 backend critical
        // sections, the magazine needs refills plus a few spills.
        assert!(sections(core) < 40, "sections={}", sections(core));
        for ptr in held.drain(..) {
            free(core, 0, ptr, layout);
        }
        assert_eq!(live_total(core), 0);
        core.drain_all();
        assert_eq!(core.backend.outstanding.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn violations_are_rejected_before_any_block_moves() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(100, 8).unwrap();
        let wrong = Layout::from_size_align(60, 8).unwrap();
        let ptr = core.alloc(2, layout);
        assert!(!ptr.is_null());
        // SAFETY: deliberately invalid frees; validation must reject them.
        unsafe {
            assert_eq!(
                core.dealloc(2, ptr, wrong),
                Err(HeapViolationKind::LayoutMismatch)
            );
            assert_eq!(
                core.dealloc(2, 0x1230 as *mut u8, layout),
                Err(HeapViolationKind::InvalidFree)
            );
        }
        free(core, 2, ptr, layout);
        // SAFETY: as above; the span is quarantined, not reusable twice.
        assert_eq!(
            unsafe { core.dealloc(2, ptr, layout) },
            Err(HeapViolationKind::DoubleFree)
        );
        // The rejected frees never put a block in a magazine twice.
        let first = core.alloc(2, layout);
        let second = core.alloc(2, layout);
        assert_ne!(first, second);
        free(core, 2, first, layout);
        free(core, 2, second, layout);
    }

    #[test]
    fn exhaustion_drains_idle_caches_before_failing() {
        let core = core_with_limit(20 * 1024);
        let small = Layout::from_size_align(500, 8).unwrap();
        let mut held = std::vec::Vec::new();
        for _ in 0..30 {
            held.push(core.alloc(0, small));
        }
        for ptr in held.drain(..) {
            free(core, 0, ptr, small);
        }
        // About 16 KiB of 512-byte blocks idle in magazines; the 8 KiB request
        // fits only once they are returned to the backend.
        let big = Layout::from_size_align(8 * 1024, 8).unwrap();
        let ptr = core.alloc(1, big);
        assert!(!ptr.is_null(), "idle cached blocks must be reclaimed");
        free(core, 1, ptr, big);
        // True exhaustion still fails.
        let huge = Layout::from_size_align(64 * 1024, 8).unwrap();
        assert!(core.alloc(1, huge).is_null());
    }

    /// `count` distinct fake span addresses that all hash to `shard`.
    fn pointers_in_shard(shard: usize, count: usize) -> std::vec::Vec<usize> {
        (0x1000_0000usize..)
            .step_by(16)
            .filter(|&ptr| tracker_shard(ptr) == shard)
            .take(count)
            .collect()
    }

    /// Backend bytes currently outstanding, tracker tables included.
    fn table_bytes(core: &HeapCore<TestBackend>) -> usize {
        core.backend.outstanding.load(Ordering::Relaxed)
    }

    /// Bytes held by the grown tracker tables (the inline table costs none).
    fn grown_table_bytes(core: &HeapCore<TestBackend>) -> usize {
        core.shards
            .iter()
            .map(|shard| {
                let tracker = shard.lock();
                if tracker.capacity() == ACTIVE_ALLOCATION_SLOTS {
                    0
                } else {
                    tracker.capacity() * size_of::<tracker::ActiveAllocEntry>()
                }
            })
            .sum()
    }

    #[test]
    fn a_crowded_tracker_grows_instead_of_failing_the_allocation() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(16, 16).unwrap();
        let mut held = std::vec::Vec::new();
        // 16 shards x 128 inline slots hold 2048 spans; the old fixed table
        // refused the allocation (a kernel panic in production) past that.
        for _ in 0..6000 {
            let ptr = core.alloc(0, layout);
            assert!(!ptr.is_null(), "growth must absorb {} live spans", held.len());
            held.push(ptr);
        }
        assert_eq!(live_total(core), 6000);
        let capacity: usize = core.shards.iter().map(|shard| shard.lock().capacity()).sum();
        assert!(capacity > TRACKER_SHARDS * ACTIVE_ALLOCATION_SLOTS, "capacity {capacity}");
        for ptr in held.drain(..) {
            free(core, 0, ptr, layout);
        }
        core.drain_all();
        assert_eq!(live_total(core), 0);
        // Only the live tables remain outstanding: one block per grown shard.
        let tables = grown_table_bytes(core);
        assert_eq!(table_bytes(core), tables, "retired tables must return to the backend");
    }

    #[test]
    fn growing_a_shard_keeps_every_span_findable_and_retires_the_old_table() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(32, 16).unwrap();
        let spans = pointers_in_shard(0, ACTIVE_ALLOCATION_SLOTS * 3);
        let mut recorded = 0;
        for &ptr in &spans[..ACTIVE_ALLOCATION_SLOTS / 2] {
            assert!(core.shards[0].lock().record_alloc(ptr, layout));
            recorded += 1;
        }
        assert!(core.shards[0].lock().wants_growth());
        assert!(core.grow_tracker(0));
        assert_eq!(core.shards[0].lock().capacity(), 2 * ACTIVE_ALLOCATION_SLOTS);
        let first = table_bytes(core);
        for &ptr in &spans[recorded..ACTIVE_ALLOCATION_SLOTS * 3 / 2] {
            assert!(core.shards[0].lock().record_alloc(ptr, layout));
            recorded += 1;
        }
        assert!(core.grow_tracker(0));
        assert_eq!(core.shards[0].lock().capacity(), 4 * ACTIVE_ALLOCATION_SLOTS);
        assert_eq!(table_bytes(core), 2 * first, "the 2x table was returned, the 4x one kept");
        for &ptr in &spans[..recorded] {
            assert!(core.shards[0].lock().find_active_slot(ptr).is_some());
            assert_eq!(core.shards[0].lock().begin_dealloc(ptr, layout), Ok(()));
        }
        assert_eq!(core.shards[0].lock().active_count, 0);
        assert_eq!(core.shards[0].lock().occupancy().empty_slots, 4 * ACTIVE_ALLOCATION_SLOTS);
    }

    #[test]
    fn a_refused_table_block_leaves_the_tracker_intact_and_the_allocation_failing() {
        let core = core_with_limit(100);
        let layout = Layout::from_size_align(32, 16).unwrap();
        let spans = pointers_in_shard(0, ACTIVE_ALLOCATION_SLOTS + 1);
        for &ptr in &spans[..ACTIVE_ALLOCATION_SLOTS] {
            assert!(core.shards[0].lock().record_alloc(ptr, layout));
        }
        assert!(!core.grow_tracker(0), "the backend has no block for a larger table");
        let mut tracker = core.shards[0].lock();
        assert_eq!(tracker.capacity(), ACTIVE_ALLOCATION_SLOTS);
        assert!(!tracker.record_alloc(spans[ACTIVE_ALLOCATION_SLOTS], layout));
        for &ptr in &spans[..ACTIVE_ALLOCATION_SLOTS] {
            assert_eq!(tracker.begin_dealloc(ptr, layout), Ok(()));
        }
    }

    /// Every class block is born zero, whatever its previous owner wrote and
    /// whatever the backend handed over.
    #[test]
    fn class_blocks_are_zero_on_every_allocation_path() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(100, 8).unwrap();
        let mut seen = std::collections::HashSet::new();
        let mut reused = false;
        for round in 0..400 {
            let ptr = core.alloc(round % 3, layout);
            assert!(!ptr.is_null());
            // SAFETY: a live class block of at least 128 bytes.
            let block = unsafe { core::slice::from_raw_parts_mut(ptr, 100) };
            assert!(block.iter().all(|&b| b == 0), "round {round} reused dirty memory");
            block.fill(0xA5);
            reused |= !seen.insert(ptr as usize);
            free(core, round % 3, ptr, layout);
        }
        assert!(reused, "the test must exercise block reuse");
        let (live, slots) = core.tracker_census();
        assert_eq!(live, 0);
        assert!(slots >= TRACKER_SHARDS * ACTIVE_ALLOCATION_SLOTS);
    }

    #[test]
    #[should_panic(expected = "slack-overwritten")]
    fn an_overflow_into_the_class_slack_stops_the_kernel_at_free() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(17, 1).unwrap();
        let ptr = core.alloc(0, layout);
        // SAFETY: 17 requested bytes in a 32-byte block; byte 17 is class slack
        // and the write stands in for a one-byte heap overflow.
        unsafe { ptr.add(17).write(1) };
        free(core, 0, ptr, layout);
    }

    #[test]
    fn a_block_filled_to_its_class_size_has_no_slack_to_check() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(32, 1).unwrap();
        let ptr = core.alloc(0, layout);
        // SAFETY: the whole 32-byte block belongs to this allocation.
        unsafe { ptr::write_bytes(ptr, 0xFF, 32) };
        free(core, 0, ptr, layout);
    }

    #[test]
    #[should_panic(expected = "write-after-free")]
    fn a_write_to_a_cached_block_is_caught_when_it_is_next_allocated() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(24, 8).unwrap();
        let ptr = core.alloc(0, layout);
        free(core, 0, ptr, layout);
        // SAFETY: deliberately stale: the block sits in this CPU's magazine.
        unsafe { ptr.add(8).write(0x41) };
        for _ in 0..4 * MAGAZINE_CAPACITY {
            core.alloc(0, layout);
        }
    }

    #[test]
    fn cached_blocks_are_reused_in_a_shuffled_order_within_a_small_window() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(64, 8).unwrap();
        let mut non_lifo = 0;
        for _ in 0..16 {
            let blocks: std::vec::Vec<_> = (0..REUSE_WINDOW).map(|_| core.alloc(0, layout)).collect();
            for &ptr in &blocks {
                free(core, 0, ptr, layout);
            }
            // LIFO would hand them back in exactly reverse free order.
            let again: std::vec::Vec<_> = (0..REUSE_WINDOW).map(|_| core.alloc(0, layout)).collect();
            if again.iter().rev().ne(blocks.iter()) {
                non_lifo += 1;
            }
            // The window slides as blocks leave it, so older cached blocks may
            // be drawn too; none may be handed out twice.
            let distinct: std::collections::HashSet<_> = again.iter().copied().collect();
            assert_eq!(distinct.len(), again.len(), "a block was handed out twice");
            assert!(again.iter().all(|ptr| !ptr.is_null()));
            for ptr in again {
                free(core, 0, ptr, layout);
            }
        }
        assert!(non_lifo > 0, "reuse order never left strict LIFO");
    }

    #[test]
    fn first_nonzero_finds_a_byte_in_the_head_the_words_and_the_tail() {
        let mut buffer = [0u64; 8];
        // SAFETY: viewing the aligned buffer as bytes.
        let bytes = unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr() as *mut u8, 64) };
        // SAFETY: offset 3 plus 40 bytes stays inside the 64-byte buffer.
        assert_eq!(unsafe { first_nonzero(bytes.as_ptr().add(3), 40) }, None);
        for offset in [3usize, 9, 20, 41] {
            bytes[offset] = 7;
            // SAFETY: offset 3 plus 41 bytes stays inside the 64-byte buffer.
            assert_eq!(unsafe { first_nonzero(bytes.as_ptr().add(3), 41) }.map(|o| o + 3), Some(offset.max(3)));
            bytes[offset] = 0;
        }
        bytes.fill(0xDD);
        // SAFETY: offset 3 plus 41 bytes stays inside the 64-byte buffer.
        assert_eq!(unsafe { first_not_byte(bytes.as_ptr().add(3), 41, 0xDD) }, None);
        for offset in [3usize, 9, 20, 41] {
            bytes[offset] = 0xDE;
            // SAFETY: offset 3 plus 41 bytes stays inside the 64-byte buffer.
            assert_eq!(unsafe { first_not_byte(bytes.as_ptr().add(3), 41, 0xDD) }.map(|o| o + 3), Some(offset));
            bytes[offset] = 0xDD;
        }
    }

    #[test]
    #[should_panic(expected = "tail-canary-overwritten")]
    fn an_overflow_past_a_large_span_stops_the_kernel_at_free() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(5000, 8).unwrap();
        let ptr = core.alloc(0, layout);
        assert!(!ptr.is_null());
        // SAFETY: 5000 requested bytes in an 8192-byte buddy block; the write
        // stands in for a one-byte overflow into the slack.
        unsafe { ptr.add(5000).write(0x41) };
        free(core, 0, ptr, layout);
    }

    #[test]
    fn large_spans_keep_working_with_and_without_slack() {
        let core = core_with_limit(usize::MAX);
        for size in [2049usize, 4096, 5000, 8192, 70_000, 1 << 17] {
            let layout = Layout::from_size_align(size, 8).unwrap();
            let ptr = core.alloc(0, layout);
            assert!(!ptr.is_null());
            // SAFETY: the span owns `size` bytes; a full-size write never
            // touches the canary behind it.
            unsafe { ptr::write_bytes(ptr, 0xEE, size) };
            free(core, 0, ptr, layout);
        }
        assert_eq!(live_total(core), 0);
    }

    /// Threads allocate mixed sizes and alignments, stamp each span with a
    /// pattern, and free spans other threads allocated, across shared and
    /// private cache slots. Overlap would corrupt a stamp; a lost or doubled
    /// block would break the closing accounting.
    #[test]
    fn threaded_stress_keeps_spans_disjoint_and_accounting_exact() {
        use std::sync::Mutex as StdMutex;
        const THREADS: usize = 8;
        const ROUNDS: usize = 3000;
        let core = core_with_limit(usize::MAX);
        let exchange: StdMutex<std::vec::Vec<(usize, Layout)>> =
            StdMutex::new(std::vec::Vec::new());
        let exchange = &exchange;
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                scope.spawn(move || {
                    let cpu = thread % 5;
                    let mut seed = 0x2545_F491_4F6C_DD1D_u64 ^ ((thread as u64 + 1) << 17);
                    let mut next = move || {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        seed
                    };
                    let mut own: std::vec::Vec<(usize, Layout)> = std::vec::Vec::new();
                    for _ in 0..ROUNDS {
                        let r = next();
                        if r % 8 < 5 {
                            let size = match r % 13 {
                                0 => 2049 + (r >> 8) as usize % 6000,
                                1..=3 => 200 + (r >> 8) as usize % 1800,
                                _ => 1 + (r >> 8) as usize % 200,
                            };
                            let align = 1usize << ((r >> 32) % 7);
                            let layout = Layout::from_size_align(size, align).unwrap();
                            let ptr = core.alloc(cpu, layout);
                            if ptr.is_null() {
                                // Test-sized tracker shards saturate; the
                                // refused block must not leak (checked below).
                                continue;
                            }
                            assert_eq!(ptr as usize % align, 0);
                            let stamp = (ptr as usize >> 4) as u8;
                            // SAFETY: a fresh span of `size` bytes owned by this thread.
                            unsafe { ptr.write_bytes(stamp, size) };
                            own.push((ptr as usize, layout));
                        } else if r % 8 < 7 && !own.is_empty() {
                            let index = (r >> 8) as usize % own.len();
                            let (ptr, layout) = own.swap_remove(index);
                            check_and_free(core, cpu, ptr, layout);
                        } else if r % 2 == 0 {
                            exchange
                                .lock()
                                .unwrap()
                                .extend(own.drain(..own.len().min(4)));
                        } else {
                            let taken = exchange.lock().unwrap().pop();
                            if let Some((ptr, layout)) = taken {
                                check_and_free(core, cpu, ptr, layout);
                            }
                        }
                    }
                    for (ptr, layout) in own {
                        check_and_free(core, cpu, ptr, layout);
                    }
                });
            }
        });
        for (ptr, layout) in exchange.lock().unwrap().drain(..) {
            check_and_free(core, 0, ptr, layout);
        }
        assert_eq!(live_total(core), 0);
        core.drain_all();
        assert_eq!(table_bytes(core), grown_table_bytes(core), "only tracker tables stay outstanding");

        fn check_and_free(core: &HeapCore<TestBackend>, cpu: usize, ptr: usize, layout: Layout) {
            let stamp = (ptr >> 4) as u8;
            // SAFETY: the span is live and `layout.size()` bytes long.
            let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, layout.size()) };
            assert!(
                bytes.iter().all(|&b| b == stamp),
                "span at {ptr:#x} was overwritten"
            );
            free(core, cpu, ptr as *mut u8, layout);
        }
    }

    #[test]
    fn oversized_or_zero_grow_returns_false_without_panicking() {
        let mut attempts = 0usize;
        assert!(!try_grow_chunks(0, |_| {
            attempts += 1;
            Some(true)
        }));
        assert!(!try_grow_chunks(
            (kernel_vm::DIRECT_MAP_PHYS_LIMIT as usize) + 1,
            |_| {
                attempts += 1;
                Some(true)
            }
        ));
        assert!(!try_grow_chunks(usize::MAX, |_| {
            attempts += 1;
            Some(true)
        }));
        assert_eq!(attempts, 0);

        // At the exact limit, `checked_next_power_of_two` fits without overflow
        // and falls back cleanly when the physical allocator has no chunk.
        let mut seen_pages = std::vec::Vec::new();
        assert!(!try_grow_chunks(
            kernel_vm::DIRECT_MAP_PHYS_LIMIT as usize,
            |pages| {
                seen_pages.push(pages);
                None
            }
        ));
        assert_eq!(
            seen_pages,
            [(kernel_vm::DIRECT_MAP_PHYS_LIMIT as usize) / PAGE_SIZE]
        );
    }

    #[test]
    fn exhaustion_can_skip_busy_cache_and_recover_after_unlock() {
        let core = core_with_limit(8 * 1024);
        let small = Layout::from_size_align(512, 8).unwrap();
        let block = core.alloc(0, small);
        assert!(!block.is_null());
        free(core, 0, block, small);

        let held_slot = core.caches[0].lock();
        let large = Layout::from_size_align(8 * 1024, 8).unwrap();
        assert!(core.alloc(1, large).is_null(), "busy cache cannot be drained");
        drop(held_slot);

        let block = core.alloc(1, large);
        assert!(!block.is_null(), "unlocked cache must be reclaimed");
        free(core, 1, block, large);
        #[cfg(debug_assertions)]
        core.drain_debug_quarantine();
        assert_eq!(core.backend.outstanding.load(Ordering::Relaxed), 0);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "heap corruption: write-after-free")]
    fn full_debug_quarantine_catches_buddy_use_after_free() {
        let core = core_with_limit(usize::MAX);
        let large = Layout::from_size_align(4096, 8).unwrap();
        let block = core.alloc(0, large);
        assert!(!block.is_null());
        // SAFETY: freshly allocated buddy span is initialized to 0xAA in full debug.
        assert_eq!(unsafe { *block }, 0xAA);
        free(core, 0, block, large);
        // Simulate a stale pointer writing after free while quarantined.
        // SAFETY: `block` is a live quarantined buddy allocation of at least 129 bytes in this test.
        unsafe { *block.add(128) = 0x42 };
        core.drain_debug_quarantine();
    }

    #[test]
    fn drain_all_skips_already_locked_cache_slot_without_deadlocking() {
        let core = core_with_limit(usize::MAX);
        let layout = Layout::from_size_align(64, 8).unwrap();
        let a = core.alloc(0, layout);
        let b = core.alloc(1, layout);
        free(core, 0, a, layout);
        free(core, 1, b, layout);

        let held_slot0 = core.caches[0].lock();
        core.drain_all();
        drop(held_slot0);

        // Slot 1 was drained; slot 0 kept its cached magazine until unlocked.
        assert_eq!(core.caches[1].lock().magazines[2].len, 0);
        assert_eq!(
            core.caches[0].lock().magazines[2].len,
            magazine_capacity(64) / 2
        );
        core.drain_all();
        assert_eq!(core.backend.outstanding.load(Ordering::Relaxed), 0);
    }
}
