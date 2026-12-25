//! Physical-frame admission, reservation, allocation, and one-time release.
//!
//! - **Owner:** `kernel-mm` owns the global physical-frame lifecycle.
//! - **Boundary:** Boot memory-map ranges are untrusted until trimmed,
//!   canonicalized, nonoverlapping, and reserved around kernel assets.
//! - **Lifecycle:** Reserved or free frames become allocated, then return once
//!   to the free set; reserved frames never enter ordinary allocation.
//! - **Concurrency:** The central bitmap mutation boundary is bounded and must
//!   not invoke callbacks or services. Single-frame traffic is absorbed by
//!   per-CPU frame caches (magazines). Lock order is cache slot -> central
//!   allocator, one slot at a time.
//! - **Failure:** Exhaustion is explicit; invalid, double, partial, and
//!   reserved-range frees are rejected before mutation where the current
//!   allocation state identifies them.
//! - **Forbidden:** No fixed 4 KiB policy outside architecture page size, silent
//!   wrap, or best-effort double free.
//! - **Evidence:** `physical-frame-lifecycle`.
use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::PhysAddr;
#[cfg(all(rustos_boot_image, not(test)))]
use x86_64::instructions::interrupts;

const PAGE_SIZE: u64 = 4096;
const BITS_PER_WORD: usize = 64;

/// Fixed, small anonymous folio order. The PTEs remain 4 KiB; the physical
/// allocation is naturally aligned and the frames can retire independently.
pub(crate) const ANON_FOLIO_PAGES: usize = 16;

/// Number of ordinary physical frames backing one hardware 2 MiB user leaf.
pub(crate) const ANON_HUGE_PAGE_COUNT: usize = 512;

/// Floor and ceiling of the kernel-only reserve: 1 MiB to 64 MiB.
const MIN_FREE_FLOOR_FRAMES: usize = 256;
const MIN_FREE_CEILING_FRAMES: usize = 16 * 1024;
/// The reserve is one 128th of free memory at boot (about 0.8%).
const MIN_FREE_DIVISOR: usize = 128;

/// Times a user-class allocation was refused, or cut short, by the watermark.
static USER_WATERMARK_DENIALS: AtomicU64 = AtomicU64::new(0);

/// Size of the kernel-only reserve for a machine with `free_frames` free at
/// boot.
pub(crate) const fn min_free_for(free_frames: usize) -> usize {
    let scaled = free_frames / MIN_FREE_DIVISOR;
    let clamped = if scaled < MIN_FREE_FLOOR_FRAMES {
        MIN_FREE_FLOOR_FRAMES
    } else if scaled > MIN_FREE_CEILING_FRAMES {
        MIN_FREE_CEILING_FRAMES
    } else {
        scaled
    };
    let small_machine_cap = free_frames / 8;
    if clamped > small_machine_cap {
        small_machine_cap
    } else {
        clamped
    }
}

mod allocator_state;
mod bitmap;
mod boot_init;
mod cache_custody;
mod frame_batch_profile;
mod frame_cache;
mod frame_descriptor_ledger;
mod free_word_index;
mod refill_transition;
mod zero_pool;
mod zero_pool_ops;

use allocator_state::{PhysAllocatorState, frame_is_boot_usable};
pub use bitmap::{FixedRangeClaimError, FreeFrameError};
use bitmap::{BitmapView, FrameScanKind, FrameScanProfile, Geometry, PHYS_ALLOC_SCAN_MILESTONE_FRAMES};
#[cfg(test)]
use bitmap::{FrameScanWork, MAX_USABLE_RANGES, UsableFrameRange};
pub use boot_init::init;
#[cfg(test)]
use boot_init::{find_usable_span_excluding_range, find_usable_span_excluding_ranges, usable_region_spans};
use frame_cache::{FRAME_CACHE_SLOTS, PHYS_POOL};
pub use frame_descriptor_ledger::{
    CowFrameKind, CowMappingClaim, DataClaim, DataLeafCensus, DataLeafRelease, MappingGrowth,
    RekeyRequest, SHARED_ALIAS_RUN_MAX, SharedAliasMode, SharedAliasRequest, SharedAliasRunError,
    SharedAliasTicket, TableClaim, anon_huge_table, bind_root_charge, cancel_cow_mapping,
    cancel_cow_replacement, cancel_data_leaf, cancel_data_leaf_run, cancel_lazy_table_record,
    cancel_shared_alias, cancel_shared_alias_run, claim_cow_replacement, claim_data_leaf,
    claim_data_leaf_run, claim_lazy_table_record, claim_private_file_cache_frame,
    commit_cow_mapping, data_leaf_census, data_leaf_count, data_leaf_cow_identity,
    data_leaf_is_owned, deposit_anon_huge_table, grow_cow_mapping_pool, lazy_table_record_count,
    lazy_table_record_is_owned, pop_lazy_table_record, prepare_shared_alias,
    prepare_shared_alias_run, promote_cow_mapping_in_place, publish_data_leaf,
    publish_data_leaf_run, publish_lazy_table_record, publish_shared_alias,
    publish_shared_alias_run, register_data_leaf_root, register_lazy_table_root, rekey_data_leaf,
    rekey_data_leaf_run, release_data_leaf, release_private_file_cache_frame, rollback_shared_alias,
    root_admits, take_anon_huge_table, try_claim_cow_mapping, unregister_data_leaf_root,
};
pub(crate) use frame_descriptor_ledger::{DeferredDataRelease, remove_lazy_table_record};
#[cfg(test)]
use free_word_index::FreeRunIndex;
pub use zero_pool::{ZERO_HUGE_POOL_CAPACITY, ZERO_POOL_CAPACITY, ZeroPoolStats};
pub(super) use zero_pool_ops::zero_pool_len;
pub(crate) use zero_pool_ops::try_pop_zeroed_huge_block_nonblocking;
pub use zero_pool_ops::{
    drain_zero_huge_pool, drain_zero_pool, try_pop_zeroed_frame, try_pop_zeroed_frames_batch,
    try_pop_zeroed_huge_block, zero_huge_pool_scrub_step, zero_huge_pool_stats,
    zero_pool_scrub_step, zero_pool_stats,
};
#[cfg(test)]
use boot_protocol::{BootMemoryKind, BootMemoryRegion};
use crate::memory::kernel_vm::DIRECT_MAP_PHYS_LIMIT;

#[inline]
pub(super) fn irq_safe<T>(f: impl FnOnce() -> T) -> T {
    // A dependent crate's test binary links this with `cfg(test)` false, which
    // would put `cli`/`sti` in a host process. `rustos_boot_image` is the fact
    // that decides whether we own the CPU.
    #[cfg(all(rustos_boot_image, not(test)))]
    {
        interrupts::without_interrupts(f)
    }

    #[cfg(any(not(rustos_boot_image), test))]
    {
        f()
    }
}

/// Reports whether every frame of an exact range is withheld from ordinary
/// allocation, either by an explicit claim or by never having been usable.
pub fn range_is_withheld_from_allocation(phys_start: u64, byte_len: u64) -> bool {
    if byte_len == 0 || !phys_start.is_multiple_of(PAGE_SIZE) || !byte_len.is_multiple_of(PAGE_SIZE)
    {
        return false;
    }
    irq_safe(|| {
        let state = PHYS_POOL.state.lock();
        if !state.initialized {
            return false;
        }
        let Ok(start_frame) = usize::try_from(phys_start / PAGE_SIZE) else {
            return false;
        };
        let Ok(pages) = usize::try_from(byte_len / PAGE_SIZE) else {
            return false;
        };
        (start_frame..start_frame.saturating_add(pages)).all(|frame| {
            frame >= state.geo.frame_count
                || !frame_is_boot_usable(&state, frame)
                || (state.is_used(frame) && !state.geo.cached.get_acquire(frame))
        })
    })
}

/// Atomically remove one exact page-aligned boot-usable range from the general
/// allocator.
pub fn claim_fixed_range(phys_start: u64, byte_len: u64) -> Result<(), FixedRangeClaimError> {
    irq_safe(|| PHYS_POOL.claim_fixed_range(phys_start, byte_len))
}

/// True when any frame of the page-aligned range is boot-usable RAM that the
/// allocator may hand out.
pub fn range_overlaps_boot_usable(phys_start: u64, byte_len: u64) -> bool {
    irq_safe(|| {
        let state = PHYS_POOL.state.lock();
        range_overlaps_boot_usable_locked(&state, phys_start, byte_len)
    })
}

/// End of the highest boot-usable RAM frame, `None` before the allocator is
/// initialised.
pub fn boot_ram_top() -> Option<u64> {
    irq_safe(|| {
        let state = PHYS_POOL.state.lock();
        state
            .initialized
            .then(|| state.geo.frame_count as u64 * PAGE_SIZE)
    })
}

fn range_overlaps_boot_usable_locked(
    state: &PhysAllocatorState,
    phys_start: u64,
    byte_len: u64,
) -> bool {
    if !state.initialized
        || byte_len == 0
        || !phys_start.is_multiple_of(PAGE_SIZE)
        || !byte_len.is_multiple_of(PAGE_SIZE)
    {
        return true;
    }
    let Some(end) = phys_start.checked_add(byte_len) else {
        return true;
    };
    if phys_start == 0 {
        return true;
    }
    let first = phys_start / PAGE_SIZE;
    let last = end / PAGE_SIZE;
    let limit = (state.geo.frame_count as u64).min(last);
    if first >= limit {
        return false;
    }
    state
        .geo
        .overlaps_boot_usable(first as usize, limit as usize)
}

#[inline]
fn current_cache_slot() -> usize {
    nucleus_core::util::lockdep::current_cpu_index() % FRAME_CACHE_SLOTS
}

pub fn alloc_frame() -> Option<PhysAddr> {
    alloc_frame_with_fault_gate(
        nucleus_core::util::fault_injection::should_fail("alloc.frame"),
        || crate::debug::warn!(memory, "fault injection: alloc.frame failed"),
        || alloc_contiguous(1),
    )
}

/// Allocates one frame for a user-driven mapping, refusing to dip into the
/// kernel reserve.
pub fn alloc_frame_user() -> Option<PhysAddr> {
    let mut out = [PhysAddr::new(0)];
    (alloc_frames_batch_user(&mut out) == 1).then_some(out[0])
}

fn alloc_frame_with_fault_gate(
    faulted: bool,
    on_fault: impl FnOnce(),
    allocate: impl FnOnce() -> Option<PhysAddr>,
) -> Option<PhysAddr> {
    if faulted {
        on_fault();
        None
    } else {
        allocate()
    }
}

pub fn alloc_contiguous(page_count: usize) -> Option<PhysAddr> {
    irq_safe(|| PHYS_POOL.alloc_contiguous(current_cache_slot(), page_count))
}

#[inline]
fn notify_frames_returned_always() {
    // ORDERING: Freed frames have already been committed back to `PHYS_POOL`
    // under the allocator/cache lock (which released before this call) and
    // `irq_safe` has already exited. Pairs with a waiter's post-arm `SeqCst` fence.
    if nucleus_core::util::lockdep::held_spin_lock_depth() == 0
        && nucleus_core::util::lockdep::irq_context_depth() == 0
    {
        kernel_hal::api::notify_resource_returned(kernel_hal::api::RES_FRAMES);
    }
}

#[inline]
fn notify_frames_returned_if_pressured() {
    // ORDERING: Relaxed advisory reads avoid an `mfence` on steady-state single-frame
    // frees well above reserve pressure. The freed frame is already visible.
    let min_free = PHYS_POOL.min_free.load(Ordering::Relaxed);
    let threshold = min_free.saturating_mul(2).max(2048);
    if PHYS_POOL.central_free_advisory() <= threshold {
        notify_frames_returned_always();
    }
}

pub fn try_free_frame(phys: PhysAddr) -> Result<(), FreeFrameError> {
    let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree)];
    let frames = [phys];
    let result = match irq_safe(|| PHYS_POOL.release_frames(current_cache_slot(), &frames, &mut failures)) {
        0 => Ok(()),
        _ => Err(failures[0].1),
    };
    if result.is_ok() {
        notify_frames_returned_if_pressured();
    }
    result
}

/// A nonblocking user-class allocation for the IRQ-off first-touch path.
pub(crate) fn try_alloc_anon_folio() -> Option<PhysAddr> {
    if nucleus_core::util::fault_injection::should_fail("alloc.frame") {
        return None;
    }
    irq_safe(|| PHYS_POOL.try_alloc_anon_folio())
}

/// Tries one naturally aligned, user-class 2 MiB span without waiting on the
/// central lock.
pub(crate) fn try_alloc_anon_huge_frame() -> Option<PhysAddr> {
    if nucleus_core::util::fault_injection::should_fail("alloc.frame") {
        return None;
    }
    irq_safe(|| PHYS_POOL.try_alloc_anon_huge_frame())
}

/// Fills `out` with independent (not necessarily adjacent) user-class frames,
/// no more than the frames above the kernel reserve.
pub fn alloc_frames_batch_user(out: &mut [PhysAddr]) -> usize {
    let filled = irq_safe(|| {
        PHYS_POOL.alloc_frames(current_cache_slot(), out, true, || {
            nucleus_core::util::fault_injection::should_fail("alloc.frame")
        })
    });
    frame_batch_profile::record_allocation(out.len(), filled);
    filled
}

/// Maintenance owns no user fault: keep the user watermark without driving
/// the governor's user-allocation denial count from its own refill attempts.
pub(super) fn alloc_frames_batch_for_pager_refill(out: &mut [PhysAddr]) -> usize {
    let filled = irq_safe(|| {
        PHYS_POOL.alloc_pager_refill_frames(current_cache_slot(), out, || {
            nucleus_core::util::fault_injection::should_fail("alloc.frame")
        })
    });
    frame_batch_profile::record_allocation(out.len(), filled);
    filled
}

/// Frames the kernel withholds from user-class allocation.
pub fn min_free_bytes() -> u64 {
    // ORDERING: Relaxed; immutable after allocator initialization.
    PHYS_POOL.min_free.load(Ordering::Relaxed) as u64 * PAGE_SIZE
}

/// Count of user-class allocations refused or truncated by the watermark.
pub fn user_watermark_denials() -> u64 {
    USER_WATERMARK_DENIALS.load(Ordering::Relaxed)
}

/// Frees every frame in `frames`. Returns the number of failures.
pub fn try_free_frames_batch(
    frames: &[PhysAddr],
    failures: &mut [(PhysAddr, FreeFrameError)],
) -> usize {
    try_free_frames_batch_profiled(frames, failures, false)
}

/// Rollback-only counterpart to [`try_free_frames_batch`].
pub fn try_free_frames_batch_rollback(
    frames: &[PhysAddr],
    failures: &mut [(PhysAddr, FreeFrameError)],
) -> usize {
    try_free_frames_batch_profiled(frames, failures, true)
}

fn try_free_frames_batch_profiled(
    frames: &[PhysAddr],
    failures: &mut [(PhysAddr, FreeFrameError)],
    rollback: bool,
) -> usize {
    let failed = irq_safe(|| PHYS_POOL.release_frames(current_cache_slot(), frames, failures));
    frame_batch_profile::record_free(frames.len(), failed, rollback);
    if frames.len() > failed {
        notify_frames_returned_always();
    }
    failed
}

/// Emits and clears one bounded count window.
pub fn drain_frame_batch_profile(now_tick: u64, window_ticks: u64) -> usize {
    frame_batch_profile::drain(now_tick, window_ticks)
}

/// Normal-context companion to the batch profile.
fn drain_frame_scan_profile() -> usize {
    let Some(profiles) = irq_safe(|| {
        let mut state = PHYS_POOL.state.try_lock()?;
        Some(core::mem::replace(
            &mut state.scan_profiles,
            [FrameScanProfile::EMPTY; 3],
        ))
    }) else {
        return 0;
    };
    let classes = [
        (
            FrameScanKind::Independent,
            "phys-frame-scan-total",
            "phys-frame-scan-work",
        ),
        (
            FrameScanKind::CacheRefill,
            "phys-cache-scan-total",
            "phys-cache-scan-work",
        ),
        (
            FrameScanKind::Contiguous,
            "phys-run-scan-total",
            "phys-run-scan-work",
        ),
    ];
    let mut emitted = 0;
    for (profile, (kind, total_name, work_name)) in profiles.into_iter().zip(classes) {
        if profile.scans == 0 {
            continue;
        }
        if profile.max_distance >= PHYS_ALLOC_SCAN_MILESTONE_FRAMES {
            crate::debug::record_milestone(
                crate::debug::LogCategory::Memory,
                "phys-contig-scan",
                profile.max_distance as u64,
                profile.sample_free as u64,
            );
            emitted += 1;
        }
        crate::debug::record_milestone(
            crate::debug::LogCategory::Memory,
            "phys-scan-word-work",
            ((kind as u64) << 56) | profile.sample_pages as u64,
            ((profile.sample_bitmap_words.min(u32::MAX as usize) as u64) << 32)
                | profile.sample_index_words.min(u32::MAX as usize) as u64,
        );
        crate::debug::record_milestone(
            crate::debug::LogCategory::Memory,
            total_name,
            profile.scans,
            profile.distance_sum,
        );
        crate::debug::record_milestone(
            crate::debug::LogCategory::Memory,
            work_name,
            profile.bitmap_words,
            profile.index_words,
        );
        emitted += 3;
    }
    emitted
}

pub fn free_frame(phys: PhysAddr) {
    if let Err(err) = try_free_frame(phys) {
        let phys_addr = phys.as_u64();
        match err {
            FreeFrameError::NonPageAligned => {
                panic!("attempted to free non-page-aligned frame: {:#x}", phys_addr)
            }
            FreeFrameError::OutsideAllocatorRange => {
                panic!(
                    "attempted to free frame outside allocator range: {:#x}",
                    phys_addr
                )
            }
            FreeFrameError::Reserved => {
                panic!("attempted to free reserved frame: {:#x}", phys_addr)
            }
            FreeFrameError::BitmapBacking => {
                panic!("attempted to free physical allocator bitmap backing")
            }
            FreeFrameError::AlreadyFree => {
                panic!("attempted to free already-free frame: {:#x}", phys_addr)
            }
        }
    }
}

pub fn usable_bytes() -> u64 {
    irq_safe(|| PHYS_POOL.state.lock().usable_frames as u64 * PAGE_SIZE)
}

// DIAGNOSTIC: Release kernels omit the physical-memory status printer.
#[cfg_attr(not(rustos_debug_print_enabled), allow(dead_code))]
pub fn free_bytes() -> u64 {
    PHYS_POOL.free_total() as u64 * PAGE_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn test_state(bitmap: &mut [u64], page_count: usize, next_hint: usize) -> PhysAllocatorState {
        bitmap.fill(u64::MAX);
        let mut state = PhysAllocatorState::new();
        state.initialized = true;
        state.geo.frame_count = page_count;
        state.geo.used = BitmapView::from_raw(bitmap.as_mut_ptr(), bitmap.len());
        let summary = alloc::boxed::Box::leak(
            alloc::vec![0_u64; FreeRunIndex::backing_words(bitmap.len()).unwrap()].into_boxed_slice(),
        );
        // SAFETY: leaked zeroed test backing is exclusively owned by this state.
        state.free_words = unsafe { FreeRunIndex::from_raw(summary.as_mut_ptr(), bitmap.len()) };
        state.usable_frames = page_count;
        state.free_frames = page_count;
        state.next_hint = next_hint;
        state.geo.usable_range_count = 1;
        state.geo.usable_ranges[0] = UsableFrameRange {
            start_frame: 0,
            page_count,
        };
        state.mark_range_free(0, page_count);
        state
    }

    pub(super) fn assert_index_matches_bitmap(state: &PhysAllocatorState) {
        state.free_words.assert_matches_bitmap(state.geo.used);
    }

    #[test]
    fn freed_island_does_not_rescan_the_intervening_full_bitmap_words() {
        const FRAMES: usize = 400_129;
        const LIVE_PREFIX: usize = 380_000;
        let mut bitmap = alloc::vec![u64::MAX; FRAMES.div_ceil(BITS_PER_WORD)];
        let mut state = test_state(&mut bitmap, FRAMES, 0);
        state.claim_fixed_range_locked(0, LIVE_PREFIX as u64 * PAGE_SIZE).unwrap();
        state.free_frame_locked(PhysAddr::new(7 * PAGE_SIZE)).unwrap();
        let mut one = [PhysAddr::new(0)];
        assert_eq!(state.alloc_frames_locked(&mut one), 1);
        assert_eq!(one[0].as_u64(), 7 * PAGE_SIZE);

        let mut work = FrameScanWork::default();
        assert_eq!(state.next_free_frame_in_range(8, FRAMES, &mut work), Some(LIVE_PREFIX));
        assert_eq!(work.bitmap_words, 2);
        assert!(work.index_words <= 7);
        assert_eq!(state.alloc_frames_locked(&mut one), 1);
        assert_eq!(one[0].as_u64(), LIVE_PREFIX as u64 * PAGE_SIZE);
    }

    #[test]
    fn indexed_contiguous_search_matches_required_runs_with_fragmentation_and_wrap() {
        const FRAMES: usize = 137;
        for pattern in 0..32 {
            let mut bitmap = [u64::MAX; FRAMES.div_ceil(BITS_PER_WORD)];
            let mut state = test_state(&mut bitmap, FRAMES, (pattern * 41) % FRAMES);
            for frame in 0..FRAMES {
                if (frame * 17 + pattern * 13) % 23 < 7 {
                    state.reserve_phys_range(frame as u64 * PAGE_SIZE, PAGE_SIZE);
                }
            }
            assert_index_matches_bitmap(&state);
            for pages in 1..=70 {
                let last = FRAMES - pages + 1;
                let hint = state.next_hint.min(last - 1);
                let expected = (hint..last).chain(0..hint)
                    .find(|start| (*start..*start + pages).all(|frame| !state.is_used(frame)));
                assert_eq!(state.find_alloc_start_locked(pages, FrameScanKind::Contiguous), expected);
            }
        }
    }

    #[test]
    fn scan_profile_keeps_work_totals_and_exact_max_distance_sample_without_rendering() {
        let mut bitmap = [u64::MAX; 4];
        let mut state = test_state(&mut bitmap, 256, 0);
        state.record_scan_milestone(380_000, 1, FrameScanKind::Independent,
            &FrameScanWork { bitmap_words: 2, index_words: 7 });
        state.record_scan_milestone(70_000, 1, FrameScanKind::Independent,
            &FrameScanWork { bitmap_words: 2, index_words: 3 });
        state.record_scan_milestone(8, 64, FrameScanKind::Contiguous,
            &FrameScanWork { bitmap_words: 1100, index_words: 2 });
        let ordinary = state.scan_profiles[FrameScanKind::Independent as usize - 1];
        assert_eq!((ordinary.scans, ordinary.distance_sum), (2, 450_000));
        assert_eq!((ordinary.bitmap_words, ordinary.index_words), (4, 10));
        assert_eq!((ordinary.max_distance, ordinary.sample_free), (380_000, 256));
        assert_eq!((ordinary.sample_bitmap_words, ordinary.sample_index_words), (2, 7));
        let contiguous = state.scan_profiles[FrameScanKind::Contiguous as usize - 1];
        assert_eq!((contiguous.scans, contiguous.sample_pages), (1, 64));
        assert_eq!((contiguous.bitmap_words, contiguous.index_words), (1100, 2));
        assert_eq!(state.scan_profiles[FrameScanKind::CacheRefill as usize - 1].scans, 0);
    }

    #[test]
    fn anonymous_folio_is_aligned_owned_and_individually_releasable() {
        let mut words = [0_u64; 4];
        let mut state = test_state(&mut words, 256, 17);
        assert_eq!(state.reserve_phys_range(ANON_FOLIO_PAGES as u64 * PAGE_SIZE, PAGE_SIZE), 1);
        let head = state.try_alloc_anon_folio_locked().unwrap();
        let start = (head.as_u64() / PAGE_SIZE) as usize;
        assert_eq!(start, 32);
        assert!((start..start + ANON_FOLIO_PAGES).all(|p| state.is_used(p)));
        state.free_frame_locked(PhysAddr::new(head.as_u64() + PAGE_SIZE)).unwrap();
        assert!(!state.is_used(start + 1));
        assert!(state.is_used(start) && state.is_used(start + 2));
    }

    #[test]
    fn anonymous_folio_bounds_the_search_and_preserves_the_watermark() {
        let mut words = [0_u64; 16];
        let mut state = test_state(&mut words, 1024, 0);
        for frame in (0..512).step_by(ANON_FOLIO_PAGES) {
            assert_eq!(state.reserve_phys_range(frame as u64 * PAGE_SIZE, PAGE_SIZE), 1);
        }
        let before = state.free_frames;
        assert!(state.try_alloc_anon_folio_locked().is_none());
        assert_eq!(state.free_frames, before);
        state.next_hint = 512;
        state.min_free_frames = before - ANON_FOLIO_PAGES + 1;
        assert!(state.try_alloc_anon_folio_locked().is_none());
        assert_eq!(state.free_frames, before);
        state.min_free_frames -= 1;
        assert_eq!(state.try_alloc_anon_folio_locked(), Some(PhysAddr::new(512 * PAGE_SIZE)));
        assert_eq!(state.free_frames, state.min_free_frames);
    }

    #[test]
    fn anonymous_huge_frame_is_aligned_and_keeps_independent_frame_ownership() {
        let mut words = [0_u64; 32];
        let mut state = test_state(&mut words, 2048, 17);
        state.reserve_phys_range((ANON_HUGE_PAGE_COUNT as u64 + 7) * PAGE_SIZE, PAGE_SIZE);
        let before = state.free_frames;
        let head = state.try_alloc_anon_huge_frame_locked().unwrap();
        assert_eq!(head.as_u64(), 2 * ANON_HUGE_PAGE_COUNT as u64 * PAGE_SIZE);
        assert_eq!(state.free_frames, before - ANON_HUGE_PAGE_COUNT);
        let start = (head.as_u64() / PAGE_SIZE) as usize;
        assert!((start..start + ANON_HUGE_PAGE_COUNT).all(|frame| state.is_used(frame)));
        state.free_frame_locked(PhysAddr::new(head.as_u64() + 137 * PAGE_SIZE)).unwrap();
        assert!(!state.is_used(start + 137));
        assert!(state.is_used(start + 136) && state.is_used(start + 138));
        assert_eq!(state.free_frames, before - ANON_HUGE_PAGE_COUNT + 1);
    }

    #[test]
    fn anonymous_huge_scan_is_bounded_and_advances_past_fragmented_blocks() {
        let mut words = [0_u64; 35 * 8];
        let mut state = test_state(&mut words, 35 * ANON_HUGE_PAGE_COUNT, 73);
        for block in 1..=32 {
            state.reserve_phys_range((block * ANON_HUGE_PAGE_COUNT) as u64 * PAGE_SIZE, PAGE_SIZE);
        }
        let before = state.free_frames;
        assert_eq!(state.try_alloc_anon_huge_frame_locked(), None);
        assert_eq!(state.free_frames, before);
        assert_eq!(state.next_hint, 73, "a failed probe must not disturb small allocations");
        assert_eq!(state.huge_next_block, 33);
        assert_eq!(state.try_alloc_anon_huge_frame_locked(),
            Some(PhysAddr::new(33 * ANON_HUGE_PAGE_COUNT as u64 * PAGE_SIZE)));
    }

    #[test]
    fn freeing_low_2m_block_rewinds_huge_next_block_to_reuse_hot_ram() {
        let mut words = [0_u64; 10 * 8];
        let mut state = test_state(&mut words, 10 * ANON_HUGE_PAGE_COUNT, 0);
        let first = state.try_alloc_anon_huge_frame_locked().expect("first 2M block");
        let second = state.try_alloc_anon_huge_frame_locked().expect("second 2M block");
        assert_eq!(first.as_u64(), ANON_HUGE_PAGE_COUNT as u64 * PAGE_SIZE);
        assert_eq!(second.as_u64(), 2 * ANON_HUGE_PAGE_COUNT as u64 * PAGE_SIZE);
        assert_eq!(state.huge_next_block, 3);
        let base_frame = (first.as_u64() / PAGE_SIZE) as usize;
        for offset in 0..ANON_HUGE_PAGE_COUNT {
            state.return_to_central_locked(base_frame + offset);
        }
        assert_eq!(state.huge_next_block, 1);
        assert_eq!(state.try_alloc_anon_huge_frame_locked(), Some(first));
    }

    #[test]
    fn anonymous_huge_probe_honors_watermark_and_rejects_incomplete_tail() {
        let mut words = [0_u64; 24];
        let mut state = test_state(&mut words, 1535, 0);
        let before = state.free_frames;
        state.min_free_frames = before - ANON_HUGE_PAGE_COUNT + 1;
        assert_eq!(state.try_alloc_anon_huge_frame_locked(), None);
        assert_eq!(state.free_frames, before);
        state.min_free_frames -= 1;
        assert_eq!(state.try_alloc_anon_huge_frame_locked(), Some(PhysAddr::new(512 * PAGE_SIZE)));
        assert_eq!(state.free_frames, state.min_free_frames);
        state.min_free_frames = 0;
        assert_eq!(state.try_alloc_anon_huge_frame_locked(), None,
            "block zero and an incomplete final block are never huge candidates");
    }

    #[test]
    fn device_aperture_overlap_check_is_fail_closed() {
        let mut words = [0_u64; 4];
        let state = test_state(&mut words, 256, 0);
        let page = PAGE_SIZE;
        assert!(range_overlaps_boot_usable_locked(&state, 0, page));
        assert!(range_overlaps_boot_usable_locked(&state, 255 * page, 4 * page));
        assert!(!range_overlaps_boot_usable_locked(&state, 256 * page, 4 * page));
        assert!(range_overlaps_boot_usable_locked(&state, 3, page));
        assert!(range_overlaps_boot_usable_locked(&state, 0, 0));
        assert!(range_overlaps_boot_usable_locked(&state, u64::MAX - page + 1, 2 * page));
        let mut uninit = test_state(&mut words, 256, 0);
        uninit.initialized = false;
        assert!(range_overlaps_boot_usable_locked(&uninit, 512 * page, page));
    }

    #[test]
    fn word_granular_range_marking_matches_per_bit_marking() {
        let mut words = [0_u64; 4];
        let mut state = test_state(&mut words, 256, 0);
        for (start, count) in [(0, 1), (3, 61), (60, 8), (64, 64), (100, 100), (255, 1), (10, 0)] {
            state.mark_range_free(0, 256);
            state.mark_range_used(start, count);
            for frame in 0..256 {
                assert_eq!(state.is_used(frame), (start..start + count).contains(&frame));
            }
            state.mark_range_free(start, count);
            assert!((0..256).all(|frame| !state.is_used(frame)));
        }
    }

    #[test]
    fn usable_region_spans_filter_and_trim_to_direct_map() {
        let regions = [
            BootMemoryRegion {
                phys_start: 0,
                page_count: 2,
                kind: BootMemoryKind::Reserved,
                _reserved0: 0,
            },
            BootMemoryRegion {
                phys_start: 0x2000,
                page_count: 3,
                kind: BootMemoryKind::Usable,
                _reserved0: 0,
            },
            BootMemoryRegion {
                phys_start: DIRECT_MAP_PHYS_LIMIT - PAGE_SIZE,
                page_count: 4,
                kind: BootMemoryKind::Usable,
                _reserved0: 0,
            },
        ];

        let spans: alloc::vec::Vec<_> = usable_region_spans(&regions).collect();
        assert_eq!(
            spans,
            alloc::vec![(0x2000, 3), (DIRECT_MAP_PHYS_LIMIT - PAGE_SIZE, 1)]
        );
    }

    #[test]
    fn usable_region_spans_exclude_overlapping_withheld_ranges() {
        let region = |phys_start, page_count, kind| BootMemoryRegion {
            phys_start,
            page_count,
            kind,
            _reserved0: 0,
        };
        let regions = [
            region(0x10_000, 16, BootMemoryKind::Usable),
            // Interior hole, a range reaching past the end, a range that
            // starts before the usable entry, and an unsorted duplicate.
            region(0x13_000, 2, BootMemoryKind::AcpiReclaim),
            region(0x1e_000, 4, BootMemoryKind::Mmio),
            region(0x0f_000, 2, BootMemoryKind::Reserved),
            region(0x13_000, 1, BootMemoryKind::Reserved),
            region(0x40_000, 0, BootMemoryKind::Reserved),
        ];

        let spans: alloc::vec::Vec<_> = usable_region_spans(&regions).collect();
        assert_eq!(spans, alloc::vec![(0x11_000, 2), (0x15_000, 9)]);
    }

    #[test]
    fn usable_region_spans_fully_covered_entry_yields_nothing() {
        let regions = [
            BootMemoryRegion {
                phys_start: 0x20_000,
                page_count: 4,
                kind: BootMemoryKind::Usable,
                _reserved0: 0,
            },
            BootMemoryRegion {
                phys_start: 0x1f_000,
                page_count: 8,
                kind: BootMemoryKind::Reserved,
                _reserved0: 0,
            },
        ];
        assert_eq!(usable_region_spans(&regions).count(), 0);
    }

    #[test]
    fn firmware_usable_page_zero_is_never_allocatable() {
        let regions = [BootMemoryRegion {
            phys_start: 0,
            page_count: 3,
            kind: BootMemoryKind::Usable,
            _reserved0: 0,
        }];
        let spans: alloc::vec::Vec<_> = usable_region_spans(&regions).collect();
        assert_eq!(spans, [(PAGE_SIZE, 2)]);
        assert_eq!(find_usable_span_excluding_ranges(&regions, 1, &[]), Some(PAGE_SIZE));
        assert_eq!(find_usable_span_excluding_ranges(&regions, 3, &[]), None);
    }

    #[test]
    fn bitmap_allocator_reuses_freed_frames() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 8, 0);

        let first = state.alloc_contiguous_locked(2).unwrap();
        assert_eq!(first.as_u64(), 0);
        let second = state.alloc_contiguous_locked(1).unwrap();
        assert_eq!(second.as_u64(), PAGE_SIZE * 2);

        let _ = state.free_frame_locked(first);
        let reused = state.alloc_contiguous_locked(1).unwrap();
        assert_eq!(reused.as_u64(), 0);
    }

    #[test]
    fn fixed_range_claim_is_atomic_exact_and_not_reallocatable() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 16, 0);
        let free_before = state.free_frames;

        assert_eq!(
            state.claim_fixed_range_locked(PAGE_SIZE * 4, PAGE_SIZE * 2),
            Ok(())
        );
        assert_eq!(state.free_frames, free_before - 2);
        assert!(state.is_used(4));
        assert!(state.is_used(5));
        assert_eq!(
            state.claim_fixed_range_locked(PAGE_SIZE * 4, PAGE_SIZE),
            Err(FixedRangeClaimError::AlreadyOwned)
        );
        assert_eq!(
            state.claim_fixed_range_locked(PAGE_SIZE * 8 + 1, PAGE_SIZE),
            Err(FixedRangeClaimError::InvalidRange)
        );

        let allocated: alloc::vec::Vec<_> = (0..state.free_frames)
            .map(|_| {
                state
                    .alloc_contiguous_locked(1)
                    .expect("remaining frame must allocate")
                    .as_u64()
            })
            .collect();
        assert!(!allocated.contains(&(PAGE_SIZE * 4)));
        assert!(!allocated.contains(&(PAGE_SIZE * 5)));
    }

    #[test]
    fn allocation_fault_gate_prevents_allocator_mutation() {
        let allocation_called = core::cell::Cell::new(false);
        let fault_reported = core::cell::Cell::new(false);
        assert_eq!(
            alloc_frame_with_fault_gate(
                true,
                || fault_reported.set(true),
                || {
                    allocation_called.set(true);
                    Some(PhysAddr::new(PAGE_SIZE))
                },
            ),
            None
        );
        assert!(fault_reported.get());
        assert!(!allocation_called.get());
    }

    #[test]
    fn bounded_allocator_stays_under_limit() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 8, 6);

        // `last_start_exclusive = 5` clamps `start_hint = 6` to `4`, taking `[4..8)`.
        let first = state
            .alloc_contiguous_locked(4)
            .expect("contiguous allocation within pool limit should succeed");
        assert_eq!(first.as_u64(), PAGE_SIZE * 4);
        assert_eq!(state.free_frames, 4);

        // Split the remaining [0..4) range into [0] and [2..4) so no 3-frame run fits.
        assert_eq!(state.claim_fixed_range_locked(PAGE_SIZE, PAGE_SIZE), Ok(()));
        assert_eq!(state.free_frames, 3);
        assert_eq!(state.alloc_contiguous_locked(3), None);
        assert_eq!(state.free_frames, 3);

        let second = state
            .alloc_contiguous_locked(2)
            .expect("remaining 2-frame run within limit should succeed");
        assert_eq!(second.as_u64(), PAGE_SIZE * 2);
        assert_eq!(state.free_frames, 1);
        assert_eq!(state.alloc_contiguous_locked(2), None);

        let last = state
            .alloc_contiguous_locked(1)
            .expect("final free frame within limit should succeed");
        assert_eq!(last.as_u64(), 0);
        assert_eq!(state.free_frames, 0);
        assert_eq!(state.alloc_contiguous_locked(1), None);
    }

    #[test]
    fn allocator_can_use_last_possible_contiguous_block() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 8, 6);

        let allocated = state
            .alloc_contiguous_locked(2)
            .expect("allocator should use the last valid contiguous range");
        assert_eq!(allocated.as_u64(), PAGE_SIZE * 6);
    }

    #[test]
    fn batch_alloc_fills_distinct_frames_under_one_lock_hold() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 8, 0);

        let mut out = [PhysAddr::new(0); 5];
        let filled = state.alloc_frames_locked(&mut out);
        assert_eq!(filled, 5);

        let mut seen: alloc::vec::Vec<u64> = out.iter().map(|frame| frame.as_u64()).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 5, "batch must not repeat a frame");
        assert_eq!(state.free_frames, 3);
    }

    #[test]
    fn batch_word_walk_handles_fragmentation_wrap_and_partial_final_word() {
        let mut bitmap = [0_u64; 3];
        let mut state = test_state(&mut bitmap, 149, 130);
        for frame in (0..149).step_by(7) {
            state.reserve_phys_range(frame as u64 * PAGE_SIZE, PAGE_SIZE);
        }
        let expected = state.free_frames;
        let mut out = [PhysAddr::new(0); 154];
        assert_eq!(state.alloc_frames_locked_with_fault_gate(&mut out, || false), expected);
        assert_eq!(state.free_frames, 0);
        let mut seen = [false; 149];
        for frame in &out[..expected] {
            let index = (frame.as_u64() / PAGE_SIZE) as usize;
            assert!(index < 149 && !index.is_multiple_of(7));
            assert!(!seen[index], "batch returned one physical frame twice");
            seen[index] = true;
        }
        for (frame, seen) in seen.into_iter().enumerate() {
            assert_eq!(seen, !frame.is_multiple_of(7));
        }
    }

    #[test]
    fn reserve_scales_with_memory_and_is_clamped() {
        // 8 GiB of frames: one 128th exceeds 64 MiB, so the ceiling holds.
        assert_eq!(min_free_for(2 * 1024 * 1024), MIN_FREE_CEILING_FRAMES);
        // 256 MiB: one 128th is 2 MiB, between the floor and the ceiling.
        assert_eq!(min_free_for(64 * 1024), 512);
        // 16 MiB: one 128th is below the floor, and an eighth is above it.
        assert_eq!(min_free_for(4096), MIN_FREE_FLOOR_FRAMES);
        // A tiny machine reserves an eighth, never the whole floor.
        assert_eq!(min_free_for(512), 64);
        assert_eq!(min_free_for(0), 0);
    }

    #[test]
    fn user_allocation_stops_at_the_reserve_and_kernel_allocation_does_not() {
        let mut bitmap = [0_u64; 1];
        let mut state = test_state(&mut bitmap, 16, 0);
        state.min_free_frames = 4;
        let denials = core::cell::Cell::new(0);

        let mut out = [PhysAddr::new(0); 16];
        // Twelve frames sit above the reserve; the request is cut short there.
        assert_eq!(
            state.alloc_user_frames_locked(&mut out, 0, || false, || denials.set(denials.get() + 1)),
            12
        );
        assert_eq!(state.free_frames, 4);
        assert_eq!(denials.get(), 1);

        // At the watermark user allocation yields nothing...
        assert_eq!(state.alloc_user_frames_locked(&mut out[..1], 0, || false, || {}), 0);
        assert_eq!(state.free_frames, 4);
        // ...while the kernel class still reaches the reserve.
        assert_eq!(state.alloc_frames_locked(&mut out[..4]), 4);
        assert_eq!(state.free_frames, 0);
    }

    #[test]
    fn user_allocation_below_the_reserve_recovers_after_frames_are_freed() {
        let mut bitmap = [0_u64; 1];
        let mut state = test_state(&mut bitmap, 8, 0);
        state.min_free_frames = 2;
        let mut out = [PhysAddr::new(0); 8];
        assert_eq!(state.alloc_user_frames_locked(&mut out, 0, || false, || {}), 6);
        assert_eq!(state.alloc_user_frames_locked(&mut out[..1], 0, || false, || {}), 0);
        state.free_frame_locked(out[0]).unwrap();
        state.free_frame_locked(out[1]).unwrap();
        assert_eq!(state.alloc_user_frames_locked(&mut out[..2], 0, || false, || {}), 2);
        assert_eq!(state.free_frames, 2);
    }

    #[test]
    fn batch_alloc_short_fills_when_the_allocator_runs_out() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 3, 0);

        let mut out = [PhysAddr::new(0); 5];
        let filled = state.alloc_frames_locked(&mut out);
        assert_eq!(filled, 3, "only 3 frames exist to give");
        assert_eq!(state.free_frames, 0);
    }

    #[test]
    fn partial_batch_fault_returns_every_acquired_frame_exactly_once() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 16, 0);
        let free_before = state.free_frames;
        let mut out = [PhysAddr::new(0); 8];
        let mut attempts = 0;
        let filled = state.alloc_frames_locked_with_fault_gate(&mut out, || {
            attempts += 1;
            attempts == 4
        });
        assert_eq!(filled, 3);
        assert_eq!(state.free_frames, free_before - filled);

        let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 8];
        assert_eq!(state.free_frames_locked(&out[..filled], &mut failures), 0);
        assert_eq!(state.free_frames, free_before);
        assert_eq!(
            state.free_frames_locked(&out[..filled], &mut failures),
            filled,
            "a second rollback must reject every already-returned frame"
        );
    }

    #[test]
    fn word_release_preserves_neighbour_claims_and_falls_back_at_reserved_or_free_bits() {
        let mut bitmap = [0; 4];
        let mut cached = [0; 4];
        let mut state = test_state(&mut bitmap, 256, 0);
        state.geo.cached = BitmapView::from_raw(cached.as_mut_ptr(), cached.len());
        state.geo.bitmap_phys_start = 130 * PAGE_SIZE;
        state.geo.bitmap_page_count = 1;
        state.mark_range_used(0, 256);
        state.free_frames = 0;
        state.next_hint = 200;
        assert!(!state.geo.cached.test_and_set(1));
        assert!(!state.geo.cached.test_and_set(133));
        let frames: alloc::vec::Vec<_> = (2..144).map(|i| PhysAddr::new(i * PAGE_SIZE)).collect();
        let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 2];
        assert_eq!(state.free_frames_locked(&frames, &mut failures), 2);
        assert_eq!(failures[0], (PhysAddr::new(130 * PAGE_SIZE), FreeFrameError::BitmapBacking));
        assert_eq!(failures[1], (PhysAddr::new(133 * PAGE_SIZE), FreeFrameError::AlreadyFree));
        assert_eq!(state.free_frames, frames.len() - 2);
        assert_eq!(state.next_hint, 2);
        assert!(state.geo.cached.get(1) && state.geo.cached.get(133));
        assert_eq!(state.free_frames_locked(&frames, &mut []), frames.len());
        assert_eq!(state.free_frames, frames.len() - 2);
        assert_index_matches_bitmap(&state);
    }

    #[test]
    fn batch_free_returns_every_frame_and_reports_every_failure() {
        let mut bitmap = [u64::MAX; 1];
        let mut state = test_state(&mut bitmap, 8, 0);

        let mut allocated = [PhysAddr::new(0); 4];
        assert_eq!(state.alloc_frames_locked(&mut allocated), 4);
        assert_eq!(state.free_frames, 4);

        // Free three real frames plus one already-free frame, which must be
        // reported as a failure without aborting the rest of the batch.
        let already_free = PhysAddr::new(PAGE_SIZE * 7);
        let to_free = [allocated[0], allocated[1], already_free, allocated[2]];
        let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
        let failed = state.free_frames_locked(&to_free, &mut failures);

        assert_eq!(failed, 1);
        assert_eq!(failures[0], (already_free, FreeFrameError::AlreadyFree));
        // The three real frees landed even though one entry in the batch failed.
        assert_eq!(state.free_frames, 7);
        assert!(!state.is_used((allocated[0].as_u64() / PAGE_SIZE) as usize));
        assert!(!state.is_used((allocated[1].as_u64() / PAGE_SIZE) as usize));
        assert!(!state.is_used((allocated[2].as_u64() / PAGE_SIZE) as usize));
        // The fourth allocated frame was never included in the free batch.
        assert!(state.is_used((allocated[3].as_u64() / PAGE_SIZE) as usize));
    }

    #[test]
    fn bitmap_backing_skips_reserved_kernel_image() {
        let regions = [BootMemoryRegion {
            phys_start: 0x900000,
            page_count: 0x6000,
            kind: BootMemoryKind::Usable,
            _reserved0: 0,
        }];

        let bitmap = find_usable_span_excluding_range(&regions, 1, 0x200000, 0x5e6f000)
            .expect("bitmap backing should fit after kernel image");
        assert_eq!(bitmap, 0x5e6f000);
    }

    #[test]
    fn bitmap_backing_skips_kernel_image_and_early_system() {
        let regions = [BootMemoryRegion {
            phys_start: 0x900000,
            page_count: 0x6000,
            kind: BootMemoryKind::Usable,
            _reserved0: 0,
        }];

        let bitmap = find_usable_span_excluding_ranges(
            &regions,
            2,
            &[(0x200000, 0x5e6f000), (0x5e6f000, 0x5e71000)],
        )
        .expect("bitmap backing should fit after reserved boot inputs");
        assert_eq!(bitmap, 0x5e71000);
    }

    #[test]
    fn reserve_phys_range_removes_kernel_image_from_free_set() {
        let mut bitmap = [u64::MAX; 2];
        let mut state = test_state(&mut bitmap, 128, 0);

        let reserved = state.reserve_phys_range(PAGE_SIZE * 4 + 1, PAGE_SIZE * 2);
        assert_eq!(reserved, 3);
        assert_eq!(state.free_frames, 125);
        assert!(state.is_used(4));
        assert!(state.is_used(5));
        assert!(state.is_used(6));
    }

    /// The AP startup pages must leave the free set, and stay out of it.
    ///
    /// `ap_trampoline::seal` makes this exact range read-only in the direct
    /// map once the APs are up, so a frame handed out of it panics the kernel
    /// on its first write. Boot claims the range immediately after
    /// `init_phys`; this pins the two properties that claim depends on - that
    /// the range is claimable from a fresh allocator, and that claiming it
    /// actually removes both frames.
    #[test]
    fn ap_trampoline_range_is_claimable_and_leaves_the_free_set() {
        let mut bitmap = [u64::MAX; 2];
        let mut state = test_state(&mut bitmap, 128, 0);

        let start = nucleus_core::ap_trampoline::TRAMPOLINE_PHYS;
        let bytes = nucleus_core::ap_trampoline::RESERVED_BYTES;
        let first = usize::try_from(start / PAGE_SIZE).expect("trampoline frame index");
        let pages = usize::try_from(bytes / PAGE_SIZE).expect("trampoline page count");
        assert_eq!(pages, 2, "the seal covers exactly the claimed range");

        state
            .claim_fixed_range_locked(start, bytes)
            .expect("fresh allocator must be able to claim the AP startup pages");
        for frame in first..first + pages {
            assert!(state.is_used(frame), "frame {frame} stayed allocatable");
        }
        assert_eq!(state.free_frames, 128 - pages);

        // A second claim must report the range as taken rather than silently
        // handing the trampoline to two owners.
        assert_eq!(
            state.claim_fixed_range_locked(start, bytes),
            Err(FixedRangeClaimError::AlreadyOwned)
        );
    }

    #[test]
    fn usable_ranges_sort_merge_and_binary_search_match_linear_oracle() {
        let mut geo = Geometry::new();
        // Insert unsorted, overlapping, adjacent, and gapped ranges (up to MAX_USABLE_RANGES).
        let raw = [
            (500, 40),
            (10, 20),
            (30, 15),   // adjacent to [10, 30) -> merges to [10, 45)
            (25, 30),   // overlaps [10, 45) -> merges to [10, 55)
            (1000, 1),
            (100, 10),
            (510, 50),  // overlaps [500, 540) -> merges to [500, 560)
            (500, 0),   // empty ignored
        ];
        for (idx, &(start_frame, page_count)) in raw.iter().enumerate() {
            geo.usable_ranges[idx] = UsableFrameRange {
                start_frame,
                page_count,
            };
        }
        geo.usable_range_count = raw.len();
        geo.sort_and_merge_usable_ranges();

        assert_eq!(geo.usable_range_count, 4);
        let merged = &geo.usable_ranges[..geo.usable_range_count];
        assert_eq!(
            merged.iter().map(|r| (r.start_frame, r.page_count)).collect::<alloc::vec::Vec<_>>(),
            alloc::vec![(10, 45), (100, 10), (500, 60), (1000, 1)]
        );

        let oracle_usable = |f: usize| {
            raw.iter()
                .any(|&(s, n)| n > 0 && (s..s + n).contains(&f))
        };
        for f in 0..1024 {
            assert_eq!(geo.is_boot_usable(f), oracle_usable(f), "frame {f}");
        }
        for start in [0, 9, 10, 54, 55, 99, 100, 109, 110, 499, 500, 559, 560, 999, 1000, 1001] {
            for len in [0, 1, 2, 10, 50, 200] {
                let end = start + len;
                let expected_overlap = (start..end).any(oracle_usable);
                let expected_contains = (start..end).all(oracle_usable);
                assert_eq!(
                    geo.overlaps_boot_usable(start, end),
                    expected_overlap,
                    "overlap [{start}, {end})"
                );
                assert_eq!(
                    geo.contains_boot_usable_range(start, end),
                    expected_contains,
                    "contains [{start}, {end})"
                );
            }
        }

        // Stress MAX_USABLE_RANGES disjoint ranges inserted in reverse order.
        let mut many = Geometry::new();
        for i in 0..MAX_USABLE_RANGES {
            let rev = MAX_USABLE_RANGES - 1 - i;
            many.usable_ranges[i] = UsableFrameRange {
                start_frame: rev * 16 + 4,
                page_count: 8,
            };
        }
        many.usable_range_count = MAX_USABLE_RANGES;
        many.sort_and_merge_usable_ranges();
        assert_eq!(many.usable_range_count, MAX_USABLE_RANGES);
        for f in 0..(MAX_USABLE_RANGES * 16 + 16) {
            let expected = (f % 16) >= 4 && (f % 16) < 12 && f < MAX_USABLE_RANGES * 16;
            assert_eq!(many.is_boot_usable(f), expected, "128-range frame {f}");
        }
    }

    #[test]
    fn fragmented_multi_page_contiguous_search_skips_islands_with_bounded_reads() {
        const FRAMES: usize = 400_128;
        let words = FRAMES.div_ceil(BITS_PER_WORD);
        let mut bitmap = alloc::vec![u64::MAX; words];
        let mut state = test_state(&mut bitmap, FRAMES, 0);

        // Fill the first 380,000 frames with alternating used/free single frames
        // (190,000 isolated 1-frame free islands — the worst case for linear hopping).
        for w in 0..(380_000 / BITS_PER_WORD) {
            let before = state.geo.used.load_word(w);
            state.store_used_word(w, before, 0x5555_5555_5555_5555);
        }
        // Leave one qualifying 512-page run starting at an unaligned boundary (380,003).
        let target_start = 380_003;
        let target_len = 512;
        state.mark_range_used(380_000, FRAMES - 380_000);
        state.mark_range_free(target_start, target_len);
        // Also place sub-threshold 256-page and 63-page islands before target_start
        // (starting at odd frames so the preceding even frame in 0x5555.. is used,
        // and sealing the trailing frame so island lengths are exact).
        state.mark_range_free(64_001, 63);
        state.set_used(64_001 + 63);
        state.mark_range_free(128_001, 256);
        state.set_used(128_001 + 256);

        for (pages, expected, max_bitmap_reads, max_index_reads) in [
            (2, 64_001, 4, 16),
            (3, 64_001, 4, 16),
            (4, 64_001, 4, 16),
            (16, 64_001, 4, 16),
            (32, 64_001, 4, 16),
            (63, 64_001, 4, 16),
            (64, 128_001, 4, 16),
            (127, 128_001, 4, 16),
            (256, 128_001, 8, 16),
            (257, target_start, 16, 32),
            (512, target_start, 16, 32),
        ] {
            let mut work = FrameScanWork::default();
            let mut scanned = 0;
            let found = state.find_contiguous_free_range_with_work(
                0,
                FRAMES - pages + 1,
                pages,
                &mut scanned,
                &mut work,
            );
            assert_eq!(found, Some(expected), "pages={pages}");
            assert!(
                work.bitmap_words <= max_bitmap_reads,
                "pages={pages} read too many bitmap words: {}",
                work.bitmap_words
            );
            assert!(
                work.index_words <= max_index_reads,
                "pages={pages} read too many index words: {}",
                work.index_words
            );
        }
    }

    #[test]
    fn multi_page_contiguous_search_matches_oracle_across_large_and_unaligned_runs() {
        const FRAMES: usize = 1600;
        let words = FRAMES.div_ceil(BITS_PER_WORD);
        let mut bitmap = alloc::vec![u64::MAX; words];
        let mut state = test_state(&mut bitmap, FRAMES, 0);
        // Carve non-trivial runs spanning word boundaries, including unaligned
        // 63, 64, 65, 126, 127, 128, 255, 256, 512-page runs.
        state.mark_range_used(0, FRAMES);
        for (start, len) in [
            (3, 2),
            (62, 5),      // crosses word 0 -> 1
            (129, 64),    // crosses word 2 -> 3
            (255, 126),   // crosses word 3 -> 5 (max without guaranteed full word)
            (449, 127),   // crosses word 7 -> 9 (1 full word)
            (703, 256),   // unaligned 256-page run
            (1027, 512),  // unaligned 512-page run (exactly 7 full words + edges)
        ] {
            state.mark_range_free(start, len);
        }
        state.free_frames = (0..FRAMES).filter(|&f| !state.is_used(f)).count();
        assert_index_matches_bitmap(&state);

        for hint in [0, 1, 63, 64, 256, 450, 704, 1028, 1500] {
            state.next_hint = hint;
            for pages in [1, 2, 3, 4, 5, 7, 16, 32, 63, 64, 65, 126, 127, 128, 190, 191, 255, 256, 319, 511, 512, 513] {
                let last = FRAMES - pages + 1;
                let clamped = hint.min(last - 1);
                let expected = (clamped..last)
                    .chain(0..clamped)
                    .find(|start| (*start..*start + pages).all(|frame| !state.is_used(frame)));
                assert_eq!(
                    state.find_alloc_start_locked(pages, FrameScanKind::Contiguous),
                    expected,
                    "hint={hint} pages={pages}"
                );
            }
        }
    }
}
