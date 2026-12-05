//! Block broker waiter registrations; chunks live for the table lifetime.
//!
//! - **Owner:** The block broker owns the table and selects the wake callback.
//! - **Boundary:** Stores local task IDs, not device or peer-supplied data.
//! - **Lifecycle:** Arm before readiness recheck; wake or disarm removes a slot.
//! - **Concurrency:** Atomic slots and paired fences order arm and wake scans.
//! - **Failure:** Invalid IDs or capacity exhaustion refuse registration.
//! - **Forbidden:** No allocation in the IRQ wake path; no reuse of live chunks.
//! - **Evidence:** `dvm` ring proofs and native waiter growth tests.
use alloc::boxed::Box;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering, fence};

const WAITER_CHUNK_LEN: usize = 64;
pub(super) const MAX_WAITER_CHUNKS: usize = 4096;
type WaiterChunk = [AtomicU64; WAITER_CHUNK_LEN];

pub(super) struct WaiterTable {
    pub(super) chunks: [AtomicPtr<WaiterChunk>; MAX_WAITER_CHUNKS],
    pub(super) chunk_count: AtomicUsize,
}

impl WaiterTable {
    pub(super) const fn new() -> Self {
        Self {
            chunks: [const { AtomicPtr::new(ptr::null_mut()) }; MAX_WAITER_CHUNKS],
            chunk_count: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn chunk_count(&self) -> usize {
        // ORDERING: Acquire pairs with AcqRel bound publication in `arm_inner`.
        self.chunk_count.load(Ordering::Acquire).min(MAX_WAITER_CHUNKS)
    }

    #[inline]
    fn chunk(&self, idx: usize) -> Option<&WaiterChunk> {
        // ORDERING: Acquire pairs with AcqRel chunk pointer publication in `arm_inner`.
        let ptr = self.chunks.get(idx)?.load(Ordering::Acquire);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: chunks remain live for at least the lifetime of `&self`.
        Some(unsafe { &*ptr })
    }

    pub(super) fn arm(&self, task_id: u64, is_alive: impl Fn(u64) -> bool) -> bool {
        let armed = self.arm_inner(task_id, is_alive);
        if armed {
            // ORDERING: Pair with wake_all: registration (including the chunk bound)
            // must precede the caller's readiness recheck.
            fence(Ordering::SeqCst);
        }
        armed
    }

    fn arm_inner(&self, task_id: u64, is_alive: impl Fn(u64) -> bool) -> bool {
        if task_id == 0 {
            return false;
        }
        loop {
            let chunks = self.chunk_count();
            for idx in 0..chunks {
                let Some(chunk) = self.chunk(idx) else {
                    continue;
                };
                for slot in chunk.iter() {
                    // ORDERING: Acquire/AcqRel on waiter slots. A slot holds only a task id;
                    // arm's CAS precedes the caller's recheck of the ring, and
                    // block_ring_interrupt stores IRQ_PENDING (Release) before swapping slots.
                    let existing = slot.load(Ordering::Acquire);
                    if existing == task_id {
                        return true;
                    }
                    if existing != 0 && !is_alive(existing) {
                        // ORDERING: AcqRel CAS frees a slot whose task died.
                        let _ = slot.compare_exchange(
                            existing,
                            0,
                            Ordering::AcqRel,
                            // ORDERING: On failure, observe the winning update.
                            Ordering::Acquire,
                        );
                    }
                }
            }
            for idx in 0..chunks {
                let Some(chunk) = self.chunk(idx) else {
                    continue;
                };
                for slot in chunk.iter() {
                    // ORDERING: AcqRel CAS claims a free waiter slot before ring recheck.
                    if slot
                        .compare_exchange(0, task_id, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return true;
                    }
                }
            }
            if chunks >= MAX_WAITER_CHUNKS {
                return false;
            }
            let Ok(fresh): Result<Box<WaiterChunk>, _> =
                Box::try_new([const { AtomicU64::new(0) }; WAITER_CHUNK_LEN])
            else {
                // A waiter allocation failure must be a bounded refusal,
                // never an allocator abort in the device wait path.
                return false;
            };
            // ORDERING: Relaxed initialization inside uniquely owned chunk before publication.
            fresh[0].store(task_id, Ordering::Relaxed);
            let raw = Box::into_raw(fresh);
            // ORDERING: AcqRel publishes initialized chunk pointer; Acquire reads concurrent winner.
            if self.chunks[chunks]
                .compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // ORDERING: AcqRel raises published chunk bound so scanners/wakers see this chunk.
                self.chunk_count.fetch_max(chunks + 1, Ordering::AcqRel);
                return true;
            }
            // SAFETY: lost chunk-publication race before publishing `raw`; reclaim unique allocation.
            drop(unsafe { Box::from_raw(raw) });
        }
    }

    pub(super) fn disarm(&self, task_id: u64) -> bool {
        if task_id == 0 {
            return false;
        }
        let mut removed = false;
        for idx in 0..self.chunk_count() {
            let Some(chunk) = self.chunk(idx) else {
                continue;
            };
            for slot in chunk.iter() {
                removed |= slot
                    // ORDERING: AcqRel CAS removes this task's registration.
                    .compare_exchange(task_id, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
            }
        }
        removed
    }

    pub(super) fn wake_all(&self, wake_task: impl Fn(u64) -> bool) -> bool {
        // ORDERING: Pair with arm: publish the event before looking up registrations.
        fence(Ordering::SeqCst);
        let mut woke = false;
        for idx in 0..self.chunk_count() {
            let Some(chunk) = self.chunk(idx) else {
                continue;
            };
            for slot in chunk.iter() {
                // ORDERING: AcqRel swap takes each waiter registration once.
                let task_id = slot.swap(0, Ordering::AcqRel);
                if task_id != 0 {
                    woke |= wake_task(task_id);
                }
            }
        }
        woke
    }
}
