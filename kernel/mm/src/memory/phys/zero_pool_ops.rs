//! Background pre-zeroed 4 KiB and 2 MiB frame-pool operations wired to the
//! physical allocator and reserve watermark.
//!
//! - **Owner:** `kernel-mm::phys` owns pop, drain, and idle scrub admission
//!   for `ZERO_POOL` and `ZERO_HUGE_POOL`.
//! - **Boundary:** Every popped frame honors the `alloc.frame` fault gate and
//!   the kernel-reserve watermark (`min_free`).
//! - **Lifecycle:** Allocated exclusively -> zeroed strictly outside allocator
//!   locks -> published into the zero pool -> popped or drained back once.
//! - **Concurrency:** Normal-context drain/scrub may enter `PHYS_POOL`; the
//!   fault-context `try_pop_zeroed_huge_block_nonblocking` never acquires
//!   allocator locks or triggers a drain.
//! - **Failure:** Pressure drains pooled frames back to `PHYS_POOL` and wakes
//!   waiters; returning an unowned pooled frame fails stop via assertion.
//! - **Forbidden:** No zeroing under allocator locks, no publishing non-zeroed
//!   frames, and no locking from the nonblocking fault variant.
//! - **Evidence:** `physical-frame-lifecycle` and `zero_pool` tests.

use core::ptr;
use core::sync::atomic::Ordering;

use x86_64::PhysAddr;

use crate::memory::kernel_vm::higher_half_addr;

use super::bitmap::FreeFrameError;
use super::frame_cache::PHYS_POOL;
use super::zero_pool::{
    ZERO_HUGE_BLOCK_BYTES, ZERO_HUGE_POOL, ZERO_HUGE_POOL_CAPACITY, ZERO_HUGE_POOL_HIGH_HEADROOM,
    ZERO_HUGE_POOL_LOW_HEADROOM, ZERO_POOL, ZeroPoolStats,
};
use super::{
    ANON_HUGE_PAGE_COUNT, PAGE_SIZE, current_cache_slot, irq_safe, notify_frames_returned_always,
};

/// Current advisory occupancy (in 4 KiB frames) across both the 4 KiB and
/// 2 MiB background pre-zeroed pools.
#[inline]
pub(crate) fn zero_pool_len() -> usize {
    ZERO_POOL.queued() + ZERO_HUGE_POOL.queued().saturating_mul(ANON_HUGE_PAGE_COUNT)
}

/// Diagnostic snapshot of the background pre-zeroed 4 KiB frame pool.
pub fn zero_pool_stats() -> ZeroPoolStats {
    ZERO_POOL.stats()
}

/// Diagnostic snapshot of the background pre-zeroed 2 MiB contiguous block pool.
pub fn zero_huge_pool_stats() -> ZeroPoolStats {
    ZERO_HUGE_POOL.stats()
}

/// Pops one already-zeroed 4 KiB frame from the background pool.
pub fn try_pop_zeroed_frame() -> Option<PhysAddr> {
    if nucleus_core::util::fault_injection::should_fail("alloc.frame") {
        return None;
    }
    let min_free = PHYS_POOL.min_free.load(Ordering::Relaxed);
    if min_free != 0 && PHYS_POOL.free_total() <= min_free {
        drain_zero_pool();
        return None;
    }
    ZERO_POOL.try_pop_zeroed()
}

/// Pops up to `out.len()` already-zeroed 4 KiB frames from the background pool.
pub fn try_pop_zeroed_frames_batch(out: &mut [PhysAddr]) -> usize {
    if out.is_empty() || nucleus_core::util::fault_injection::should_fail("alloc.frame") {
        return 0;
    }
    let min_free = PHYS_POOL.min_free.load(Ordering::Relaxed);
    if min_free != 0 && PHYS_POOL.free_total() <= min_free {
        drain_zero_pool();
        return 0;
    }
    ZERO_POOL.try_pop_zeroed_batch(out)
}

/// Pops one pre-zeroed, naturally aligned 2 MiB contiguous block from the
/// background pool.
pub fn try_pop_zeroed_huge_block() -> Option<PhysAddr> {
    if nucleus_core::util::fault_injection::should_fail("alloc.frame") {
        return None;
    }
    let min_free = PHYS_POOL.min_free.load(Ordering::Relaxed);
    if min_free != 0 && PHYS_POOL.free_total() <= min_free {
        drain_zero_huge_pool();
        return None;
    }
    ZERO_HUGE_POOL.try_pop_zeroed()
}

/// Non-blocking fault-context variant of [`try_pop_zeroed_huge_block`]: never
/// acquires allocator locks or triggers a drain.
pub(crate) fn try_pop_zeroed_huge_block_nonblocking() -> Option<PhysAddr> {
    if nucleus_core::util::fault_injection::should_fail("alloc.frame") {
        return None;
    }
    let min_free = PHYS_POOL.min_free.load(Ordering::Relaxed);
    if min_free != 0 && PHYS_POOL.free_total() <= min_free {
        return None;
    }
    ZERO_HUGE_POOL.try_pop_zeroed()
}

/// Drains pre-zeroed 2 MiB contiguous blocks directly back into the central
/// bitmap.
pub fn drain_zero_huge_pool() -> usize {
    if ZERO_HUGE_POOL.queued() == 0 {
        return 0;
    }
    let blocks = ZERO_HUGE_POOL.drain_with(|blocks| {
        for &block in blocks {
            irq_safe(|| PHYS_POOL.release_huge_block(block));
        }
    });
    if blocks != 0 {
        notify_frames_returned_always();
    }
    blocks
}

/// Drains both the 2 MiB and 4 KiB pre-zeroed pools back into `PHYS_POOL`.
pub fn drain_zero_pool() -> usize {
    let huge_blocks = drain_zero_huge_pool();
    let small_frames = if ZERO_POOL.queued() == 0 {
        0
    } else {
        ZERO_POOL.drain_with(|frames| {
            let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
            let failed =
                irq_safe(|| PHYS_POOL.release_frames(current_cache_slot(), frames, &mut failures));
            assert_eq!(failed, 0, "zero pool drain rejected an owned frame");
        })
    };
    if small_frames != 0 {
        notify_frames_returned_always();
    }
    small_frames.saturating_add(huge_blocks.saturating_mul(ANON_HUGE_PAGE_COUNT))
}

/// Advances background 2 MiB block zeroing by at most `max_blocks` blocks.
pub fn zero_huge_pool_scrub_step(max_blocks: usize) -> usize {
    let min_free = PHYS_POOL.min_free.load(Ordering::Relaxed);
    let mut returned_any = false;
    let scrubbed = ZERO_HUGE_POOL.scrub_step_with(
        max_blocks,
        || PHYS_POOL.free_total(),
        min_free,
        |out| {
            let mut filled = 0;
            for slot in out.iter_mut() {
                if nucleus_core::util::fault_injection::should_fail("alloc.frame") {
                    break;
                }
                let Some(head) = irq_safe(|| PHYS_POOL.try_alloc_anon_huge_frame(current_cache_slot())) else {
                    break;
                };
                *slot = head;
                filled += 1;
            }
            filled
        },
        |block| {
            // SAFETY: `block` is an exclusively owned direct-mapped 2 MiB span
            // allocated above and not published until `try_push_zeroed`.
            unsafe {
                ptr::write_bytes(
                    higher_half_addr(block.as_u64()) as *mut u8,
                    0,
                    ZERO_HUGE_BLOCK_BYTES as usize,
                );
            }
        },
        |blocks| {
            for &block in blocks {
                irq_safe(|| PHYS_POOL.release_huge_block(block));
                returned_any = true;
            }
        },
    );
    if returned_any {
        notify_frames_returned_always();
    }
    scrubbed
}

/// Advances background frame zeroing by at most `max_frames` 4 KiB pages, and
/// gently maintains (or drains on low memory) the 2 MiB contiguous zeroed-block
/// pool when free RAM is well above its watermark.
pub fn zero_pool_scrub_step(max_frames: usize) -> usize {
    if max_frames == 0 {
        return 0;
    }
    let min_free = PHYS_POOL.min_free.load(Ordering::Relaxed);
    let mut returned_any = false;
    let scrubbed = ZERO_POOL.scrub_step_with(
        max_frames,
        || PHYS_POOL.free_total(),
        min_free,
        |out| {
            irq_safe(|| {
                PHYS_POOL.alloc_zero_scrub_frames(current_cache_slot(), out, || {
                    nucleus_core::util::fault_injection::should_fail("alloc.frame")
                })
            })
        },
        |frame| {
            // SAFETY: `frame` is an exclusively owned direct-mapped 4 KiB page
            // allocated above and not published until `try_push_zeroed`.
            unsafe {
                ptr::write_bytes(
                    higher_half_addr(frame.as_u64()) as *mut u8,
                    0,
                    PAGE_SIZE as usize,
                );
            }
        },
        |frames| {
            let mut failures = [(PhysAddr::new(0), FreeFrameError::AlreadyFree); 4];
            let failed =
                irq_safe(|| PHYS_POOL.release_frames(current_cache_slot(), frames, &mut failures));
            assert_eq!(failed, 0, "zero pool scrub rejected an owned frame");
            if !frames.is_empty() {
                returned_any = true;
            }
        },
    );
    if returned_any {
        notify_frames_returned_always();
    }
    let free = PHYS_POOL.free_total();
    let huge_queued = ZERO_HUGE_POOL.queued();
    let huge_low = min_free.saturating_add(ZERO_HUGE_POOL_LOW_HEADROOM);
    let huge_high = min_free.saturating_add(ZERO_HUGE_POOL_HIGH_HEADROOM);
    if (huge_queued > 0 && free < huge_low)
        || (huge_queued < ZERO_HUGE_POOL_CAPACITY
            && free > huge_high.saturating_add(ANON_HUGE_PAGE_COUNT))
    {
        let _ = zero_huge_pool_scrub_step(1);
    }
    scrubbed
}
