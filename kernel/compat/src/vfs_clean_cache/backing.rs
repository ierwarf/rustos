//! Dynamic clean-cache capacity policy, memory watermark sampling, and frame backing.
//!
//! - **Owner:** `kernel-compat::vfs_clean_cache` owns pool sizing policy and
//!   owned physical frame wrappers; `kernel_mm::api::phys` owns physical allocation.
//! - **Boundary:** Pure arithmetic over physical RAM snapshots plus the minimal
//!   unsafe slice views over exclusively owned or pinned 4 KiB frames.
//! - **Lifecycle:** `FrameBacking` frames are allocated in `SLAB_ALLOC_PAGES`
//!   batches outside `CACHE` and released outside `CACHE` (host tests drop
//!   boxed 4 KiB buffers).
//! - **Concurrency:** Lock-free atomic caching of usable-RAM ceiling and test
//!   watermark overrides; never locks `CACHE`.
//! - **Failure:** Unknown usable RAM falls back to `DEFAULT_CLEAN_PAGES`; low
//!   free-memory watermarks return zero growth headroom and signal pressure.
//! - **Forbidden:** Calling `kernel_mm` frame allocation/free while holding
//!   `CACHE`, or forging a slice token for an unpinned/unowned frame.
//! - **Evidence:** `vfs_clean_cache::tests::dynamic_capacity_scales_with_ram_and_respects_watermarks`
//!   and `low_memory_reclaim_keeps_dirty_and_pinned_pages_intact`.

use alloc::vec::Vec;
#[cfg(test)]
use core::sync::atomic::{AtomicBool, AtomicU64};
use core::sync::atomic::Ordering;

use super::{
    CACHED_MAX_CLEAN_PAGES, DEFAULT_CLEAN_PAGES, HARD_MAX_CLEAN_PAGES, INITIAL_BUCKET_COUNT,
    MIN_CLEAN_PAGES, PAGE_SIZE, SLAB_ALLOC_PAGES,
};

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
pub(super) const fn bucket_count_for(slot_capacity: usize) -> usize {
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
pub(super) fn low_pressure_from_watermarks(
    free_bytes: u64,
    min_free_bytes: u64,
    subscriber_low: bool,
) -> bool {
    subscriber_low || (min_free_bytes > 0 && free_bytes <= min_free_bytes.saturating_mul(2))
}

#[cfg(not(test))]
pub(super) fn memory_snapshot() -> (u64, u64, u64, bool) {
    let usable = kernel_mm::api::phys::usable_bytes();
    let free = kernel_mm::api::phys::free_bytes();
    let min_free = kernel_mm::api::phys::min_free_bytes();
    let sub_low = crate::memory_pressure::is_low(crate::memory_pressure::Subscriber::Pager)
        || crate::memory_pressure::is_low(crate::memory_pressure::Subscriber::Rootd);
    (usable, free, min_free, sub_low)
}

#[cfg(test)]
pub(super) struct TestMemOverride {
    pub(super) active: AtomicBool,
    pub(super) usable_bytes: AtomicU64,
    pub(super) free_bytes: AtomicU64,
    pub(super) min_free_bytes: AtomicU64,
    pub(super) subscriber_low: AtomicBool,
}

#[cfg(test)]
pub(super) static TEST_MEM_OVERRIDE: TestMemOverride = TestMemOverride {
    active: AtomicBool::new(false),
    usable_bytes: AtomicU64::new(0),
    free_bytes: AtomicU64::new(0),
    min_free_bytes: AtomicU64::new(0),
    subscriber_low: AtomicBool::new(false),
};

#[cfg(test)]
pub(super) fn memory_snapshot() -> (u64, u64, u64, bool) {
    // ORDERING: pairs with Release store of `active` in `set_test_memory`.
    if TEST_MEM_OVERRIDE.active.load(Ordering::Acquire) {
        (
            // ORDERING: fields are published before `active` is set with Release.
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
    // ORDERING: pairs with Release store of `active` in `set_test_memory`.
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
    pub(super) fn addr_token(&self) -> u64 {
        kernel_mm::api::virt::higher_half_addr(self.phys.as_u64())
    }

    #[inline]
    pub(crate) unsafe fn slice_from_token<'a>(token: u64) -> &'a [u8] {
        // SAFETY: caller guarantees `token` is a live higher-half frame address
        // kept pinned or exclusively owned for lifetime `'a`.
        unsafe { core::slice::from_raw_parts(token as *const u8, PAGE_SIZE) }
    }

    #[inline]
    pub(super) unsafe fn mut_slice_from_token<'a>(token: u64) -> &'a mut [u8] {
        // SAFETY: caller guarantees exclusive access to the live higher-half
        // frame at `token` for lifetime `'a`.
        unsafe { core::slice::from_raw_parts_mut(token as *mut u8, PAGE_SIZE) }
    }

    pub(super) fn alloc_batch(max_needed: usize, out: &mut Vec<Self>) {
        let want = max_needed.clamp(1, SLAB_ALLOC_PAGES);
        let mut phys = [x86_64::PhysAddr::zero(); SLAB_ALLOC_PAGES];
        let got = kernel_mm::api::phys::alloc_frames_batch_user(&mut phys[..want]);
        out.reserve(got);
        for addr in &phys[..got] {
            out.push(Self { phys: *addr });
        }
    }

    pub(super) fn release(self) {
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
    pub(super) fn addr_token(&self) -> u64 {
        self.ptr as usize as u64
    }

    #[inline]
    pub(crate) unsafe fn slice_from_token<'a>(token: u64) -> &'a [u8] {
        let ptr = token as usize as *const u8;
        // SAFETY: caller guarantees `token` came from a live pinned or owned test frame.
        unsafe { core::slice::from_raw_parts(ptr, PAGE_SIZE) }
    }

    #[inline]
    pub(super) unsafe fn mut_slice_from_token<'a>(token: u64) -> &'a mut [u8] {
        let ptr = token as usize as *mut u8;
        // SAFETY: caller guarantees exclusive access to this live test frame for `'a`.
        unsafe { core::slice::from_raw_parts_mut(ptr, PAGE_SIZE) }
    }

    pub(super) fn alloc_batch(max_needed: usize, out: &mut Vec<Self>) {
        let want = max_needed.clamp(1, SLAB_ALLOC_PAGES);
        out.reserve(want);
        for _ in 0..want {
            let boxed = alloc::boxed::Box::new([0_u8; PAGE_SIZE]);
            out.push(Self {
                ptr: alloc::boxed::Box::into_raw(boxed),
            });
        }
    }

    pub(super) fn release(mut self) {
        let ptr = core::mem::replace(&mut self.ptr, core::ptr::null_mut());
        if !ptr.is_null() {
            // SAFETY: `ptr` was created via `Box::into_raw` and nulled out once.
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
            // SAFETY: `ptr` was created via `Box::into_raw` and has not been released yet.
            unsafe {
                drop(alloc::boxed::Box::from_raw(ptr));
            }
        }
    }
}
