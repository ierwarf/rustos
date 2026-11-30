//! One-shot, generation-bound frame grants for user-pager replies.
//!
//! - **Owner:** `kernel-mm` owns physical frames and grant custody; pagerd may
//!   return only the opaque handle created for the exact kernel fault.
//! - **Boundary:** A grant binds fault, process/MM/VMA, pager epoch, and rights.
//! - **Lifecycle:** Allocate and zero, publish one grant, then either consume
//!   exactly once into a PTE transaction or cancel and return the frame.
//! - **Concurrency:** The bounded registry uses all-atomic slot publication;
//!   normal allocation is outside that registry and fault-time claim never
//!   waits on an allocator or a raw lock.
//! - **Failure:** Malformed, stale, exhausted, or mismatched grants fail closed
//!   without exposing a physical address or aliasing a reused slot.
//! - **Forbidden:** No physical-frame-number wire authority, generation wrap,
//!   W+X grant, duplicate consume, or frame leak on publication failure.
//! - **Evidence:** Exact unit tests and `pager-frame-grant-*` mutations.

use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};
use x86_64::PhysAddr;

use super::{kernel_vm, phys};

mod registry;
pub use registry::{
    FrameGrantBinding, FrameGrantError, MAX_PAGER_FRAME_GRANTS, MAX_PREALLOCATED_PAGER_FAULT_FRAMES,
};
pub(super) use registry::{
    FRAME_RIGHT_EXECUTE, FRAME_RIGHT_KNOWN, FRAME_RIGHT_READ, FRAME_RIGHT_WRITE,
};
use registry::{FRAME_BYTES, FaultFramePool, FrameGrantTable};


static FIRST_FAULT_FRAME_REPLENISHMENT: AtomicBool = AtomicBool::new(false);
/// Frames one producer pass may publish before it yields.
///
/// Refilling the whole pool in a single turn is what a producer *wants*, and it
/// is exactly wrong: every frame costs an allocator acquisition and a 4 KiB
/// zeroing, so a full 2048-frame pass is 8 MiB of memset holding its CPU for
/// about a millisecond. Measured, that showed up as a 1.2 ms p99 on a probe
/// that does one `mmap` and one `munmap` and takes no fault at all - the
/// producer was simply in front of it. The request bit survives a partial
/// pass, so a bounded budget costs more turns and no throughput, while keeping
/// the producer off the tail of unrelated work.
const PAGER_FAULT_REFILL_PASS_BUDGET: usize = 128;

/// Diagnostic for the first and every 1024th empty-reserve refusal; it carries
/// no authority and the registry only calls it, never reads anything back.
fn note_fault_reserve_empty(empty: u64) {
    crate::debug::record_milestone(
        crate::debug::LogCategory::Memory,
        "pager-pressure-fault-frame-reserve-empty",
        empty,
        MAX_PREALLOCATED_PAGER_FAULT_FRAMES as u64,
    );
}

/// Wired fault frames left after the most recent reservation.
pub fn pager_fault_reserve_depth() -> Option<usize> {
    FAULT_FRAME_POOL.observed_depth()
}

static FRAME_GRANTS: FrameGrantTable = FrameGrantTable::new();
static FAULT_FRAME_POOL: FaultFramePool = FaultFramePool::new();

/// Wires the bounded reserve before user tasks exist. Allocation and zeroing
/// stay outside fault context; the pool owns rollback and final publication.
pub fn preallocate_pager_fault_frames() -> Result<(), FrameGrantError> {
    FAULT_FRAME_POOL.initialize(
        || {
            let frame = phys::alloc_frame()?;
            // SAFETY: this callback exclusively owns the fresh physical frame
            // until initialize publishes its fully zeroed contents.
            unsafe {
                ptr::write_bytes(
                    kernel_vm::higher_half_addr(frame.as_u64()) as *mut u8,
                    0,
                    FRAME_BYTES,
                );
            }
            Some(frame.as_u64())
        },
        |frame_phys| phys::free_frame(PhysAddr::new(frame_phys)),
    )
}

const REPLENISH_BATCH_CHUNK: usize = 64;

/// Replenishes a bounded number of consumed wired fault frames from normal
/// housekeeping context, then release-publishes them to empty reserve slots.
/// A successful reserve draw is allocation-free; direct fault handling can
/// still use the ordinary IRQ-safe allocator if the reserve is empty.
pub fn replenish_pager_fault_frames(budget: usize) -> usize {
    // A replenisher never observes a pool that is still filling.
    if budget == 0 || !FAULT_FRAME_POOL.is_ready() {
        return 0;
    }
    // Observe published frames and in-flight claims before sizing a refill.
    let available = FAULT_FRAME_POOL.available();
    let mut remaining_want =
        budget.min(MAX_PREALLOCATED_PAGER_FAULT_FRAMES.saturating_sub(available));
    let mut replenished = 0;
    let mut batch = [PhysAddr::new(0); REPLENISH_BATCH_CHUNK];
    while remaining_want != 0 {
        let chunk_want = remaining_want.min(REPLENISH_BATCH_CHUNK);
        let allocated = phys::alloc_frames_batch_user(&mut batch[..chunk_want]);
        if allocated == 0 {
            break;
        }
        let mut pool_full = false;
        for index in 0..allocated {
            let frame = batch[index];
            // SAFETY: this normal-time owner holds the fresh physical frame until
            // `publish` release-publishes its fully zeroed contents.
            unsafe {
                ptr::write_bytes(
                    kernel_vm::higher_half_addr(frame.as_u64()) as *mut u8,
                    0,
                    FRAME_BYTES,
                );
            }
            if FAULT_FRAME_POOL.publish(frame.as_u64()).is_err() {
                let mut failures =
                    [(PhysAddr::new(0), phys::FreeFrameError::AlreadyFree); REPLENISH_BATCH_CHUNK];
                let failed =
                    phys::try_free_frames_batch(&batch[index..allocated], &mut failures);
                assert_eq!(failed, 0, "replenish rejected freshly allocated user frames");
                pool_full = true;
                break;
            }
            replenished += 1;
        }
        if pool_full || allocated < chunk_want {
            break;
        }
        // Observe concurrent producer and consumer updates between batches.
        let available = FAULT_FRAME_POOL.available();
        let room = MAX_PREALLOCATED_PAGER_FAULT_FRAMES.saturating_sub(available);
        remaining_want = (remaining_want - allocated).min(room);
    }
    if replenished != 0
        && FIRST_FAULT_FRAME_REPLENISHMENT
            // ORDERING: AcqRel makes exactly one caller the first replenisher;
            // the Acquire failure edge lets every loser observe that the
            // milestone is already published instead of emitting a duplicate.
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Memory,
            "pager-fault-frame-replenishment-started",
            replenished as u64,
            budget as u64,
        );
    }
    replenished
}

/// Reports whether an IRQ-off consumer crossed the reserve low-water mark.
///
/// IRQ code may read this bit to force its next *user-frame* timer boundary
/// through the scheduler.  It must not call the producer itself.
pub fn pager_fault_frame_refill_requested() -> bool {
    // Pairs with the IRQ consumer's Release low-water publication before a
    // timer decides whether it may retain user execution.
    FAULT_FRAME_POOL.refill_requested()
}

/// Refill the wired anonymous-fault reserve from its dedicated normal-context
/// producer task.
///
/// This is intentionally separate from generic housekeeping: a burst of
/// first-touch faults requests the producer at 75% reserve. Each producer pass
/// refills a bounded batch and retains the wake request if more slots remain.
/// The fault that set the bit was already resolved by its
/// leaf CAS; no page fault waits for this function.
pub fn service_pager_fault_frame_refill() -> usize {
    // Consumes one producer request while preserving a new IRQ-side request
    // that races with this producer pass.
    if !FAULT_FRAME_POOL.take_refill_request() {
        return 0;
    }
    let replenished = replenish_pager_fault_frames(PAGER_FAULT_REFILL_PASS_BUDGET);
    if FAULT_FRAME_POOL.has_empty_slot() {
        // Allocation pressure is observable and retryable.  Retain the wake
        // reason rather than silently treating a partial producer pass as a
        // full reserve.
        FAULT_FRAME_POOL.request_refill();
    }
    replenished
}

/// Takes one pre-zeroed wired frame for a fault ring0 answers by itself.
///
/// This is the exception-entry source for anonymous first touch. Ring0 maps
/// the frame into the faulting task's own address space and never hands it to
/// a pager, so there is no grant to mint, publish, and claim back: the grant
/// registry exists to carry a frame *across* a round trip to another process,
/// and this path has no round trip. A successful draw returns a wired,
/// already-zeroed frame without entering the physical allocator; an empty
/// pool returns `None` so the caller can use its explicit fallback.
///
/// The caller owns the frame outright. It must either map it or hand it back
/// through [`return_pager_fault_frame`].
pub fn take_pager_fault_frame() -> Option<PhysAddr> {
    FAULT_FRAME_POOL.reserve().ok().map(PhysAddr::new)
}

/// Returns a frame from [`take_pager_fault_frame`] that was never mapped.
///
/// False means the reserve would not accept it; the caller must then free the
/// frame to the ordinary allocator rather than leak it.
pub fn return_pager_fault_frame(frame: PhysAddr) -> bool {
    FAULT_FRAME_POOL.return_frame(frame.as_u64())
}

/// Allocates and zeroes one ordinary frame, with no grant and no reserve draw.
///
/// Used in normal context and as the IRQ-safe fallback when a fault consumes
/// the last pre-zeroed reserve frame. User-class allocation retains the kernel
/// watermark; the returned frame is owned by this caller until mapped or freed.
pub fn allocate_zeroed_frame() -> Option<PhysAddr> {
    let frame = phys::alloc_frame_user()?;
    // SAFETY: `alloc_frame` returns one live page below the direct-map ceiling
    // and this caller owns it exclusively until it is mapped or freed.
    unsafe {
        ptr::write_bytes(
            kernel_vm::higher_half_addr(frame.as_u64()) as *mut u8,
            0,
            FRAME_BYTES,
        );
    }
    Some(frame)
}

/// Allocates and zeroes the returned prefix under one user-frame batch request.
///
/// Best-effort fault-around uses this supply without consuming the wired
/// demand/table reserve. A short prefix reflects pressure or fault injection;
/// every returned frame is independently owned and must be mapped or freed.
pub fn allocate_zeroed_frames_batch(out: &mut [PhysAddr]) -> usize {
    let allocated = phys::alloc_frames_batch_user(out);
    let mut first = 0;
    while first < allocated {
        let mut end = first + 1;
        // Consecutive physical frames are common in one bitmap-word batch.
        // Coalesce only their memset; no contiguity is required for admission.
        while end < allocated && out[end].as_u64() == out[end - 1].as_u64() + FRAME_BYTES as u64 {
            end += 1;
        }
        // SAFETY: the allocator returned exclusive direct-mapped frames for
        // this exact adjacent run; none are published before zeroing finishes.
        unsafe {
            ptr::write_bytes(
                kernel_vm::higher_half_addr(out[first].as_u64()) as *mut u8,
                0,
                (end - first) * FRAME_BYTES,
            );
        }
        first = end;
    }
    allocated
}

/// Allocates one frame, copies `bytes` into the prefix, and zeroes only the tail.
pub fn allocate_filled_frame(bytes: &[u8]) -> Option<PhysAddr> {
    if bytes.len() > FRAME_BYTES {
        return None;
    }
    let frame = phys::alloc_frame_user()?;
    let dest = kernel_vm::higher_half_addr(frame.as_u64()) as *mut u8;
    // SAFETY: `alloc_frame_user` returns one exclusively owned page below the
    // direct-map ceiling, and `bytes.len() <= FRAME_BYTES`.
    unsafe {
        if !bytes.is_empty() {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dest, bytes.len());
        }
        let tail = FRAME_BYTES - bytes.len();
        if tail > 0 {
            ptr::write_bytes(dest.add(bytes.len()), 0, tail);
        }
    }
    Some(frame)
}

/// Mints one opaque grant from a pre-zeroed wired fault-frame reserve.
///
/// This is the exception-safe form of a zeroed grant: it neither invokes the
/// physical allocator nor takes a raw registry lock. Cancellation returns the frame to the same
/// bounded reserve; successful PTE adoption consumes it as ordinary process
/// frame ownership.
pub fn reserve_preallocated_zeroed_frame_grant(
    binding: FrameGrantBinding,
    rights: u64,
) -> Result<u64, FrameGrantError> {
    let frame_phys = FAULT_FRAME_POOL.reserve()?;
    match FRAME_GRANTS.publish(frame_phys, binding, rights, true) {
        Ok(handle) => Ok(handle),
        Err(error) => {
            if !FAULT_FRAME_POOL.return_frame(frame_phys) {
                phys::free_frame(PhysAddr::new(frame_phys));
            }
            Err(error)
        }
    }
}

pub fn take_frame_grant(
    handle: u64,
    binding: FrameGrantBinding,
    required_rights: u64,
) -> Result<PhysAddr, FrameGrantError> {
    if required_rights == 0 {
        return Err(FrameGrantError::Malformed);
    }
    FRAME_GRANTS
        .take(handle, binding, required_rights)
        .map(|grant| PhysAddr::new(grant.frame_phys))
}

pub fn cancel_frame_grant(handle: u64, binding: FrameGrantBinding) -> Result<(), FrameGrantError> {
    let grant = FRAME_GRANTS.take(handle, binding, 0)?;
    if !grant.from_fault_pool || !FAULT_FRAME_POOL.return_frame(grant.frame_phys) {
        phys::free_frame(PhysAddr::new(grant.frame_phys));
    }
    Ok(())
}
