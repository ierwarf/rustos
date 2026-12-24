//! Per-CPU pool for queued IPC payloads (17 B..64 KiB) and rendezvous spills.
//!
//! - **Owner:** `kernel-ipc-runtime` owns idle pooled slots; each popped buffer
//!   is uniquely owned by one [`PooledPayload`] or [`PooledPayloadWriter`]
//!   until dropped or converted into a `Vec<u8>`.
//! - **Boundary:** Sizes above [`super::IPC_QUEUED_INLINE_BYTES`] and up to
//!   [`MAX_POOLED_BYTES`] (64 KiB) map to six power-of-two size classes. A
//!   pool miss allocates storage for the class; failure returns `NoMemory`.
//! - **Lifecycle:** `acquire(len)` pops one slot from the current CPU's class
//!   array (`swap(null)`) or allocates an uninitialized `Vec<u8>` outside any
//!   pool state; `Drop` pushes the pointer back (`compare_exchange(null, ptr)`)
//!   or returns it to the kernel allocator if the class array is full.
//! - **Confidentiality:** Callers must overwrite all `len` bytes before calling
//!   `finish`; readers only ever observe `&buf[..len]`, never stale bytes past
//!   `len`.
//! - **Concurrency:** Wait-free single-pointer `AtomicPtr` slots. Because each
//!   pointer is uniquely owned while live and no linked-list node is
//!   dereferenced, ABA, double-free, and lock-order inversion are impossible.
//! - **Failure:** Allocation failure returns `IpcError::NoMemory` with no slot
//!   mutation or leak.
//! - **Forbidden:** Exposing bytes past `len`, storing non-pool capacities, or
//!   blocking inside acquire/release.
//! - **Evidence:** `payload_pool::tests` and `ipc_rt_queued_{256b,32k}` KVM
//!   benchmarks.

use alloc::vec::Vec;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};

use nucleus_core::util::cache_padded::CachePadded;
use nucleus_core::util::lockdep::{MAX_TRACKED_CPUS, current_cpu_index};

use super::IpcError;

/// Largest payload served from the pool (matches `IPC_MAX_INLINE_BYTES`).
pub(super) const MAX_POOLED_BYTES: usize = rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES;

const CLASS_COUNT: usize = 6;
const CLASS_BYTES: [usize; CLASS_COUNT] = [256, 1024, 4096, 16_384, 32_768, 65_536];
const CLASS_SLOTS: [usize; CLASS_COUNT] = [4, 4, 4, 2, 2, 2];
const MAX_SLOTS_PER_CLASS: usize = 4;

struct CpuPool {
    classes: [[AtomicPtr<u8>; MAX_SLOTS_PER_CLASS]; CLASS_COUNT],
}

impl CpuPool {
    const fn new() -> Self {
        Self {
            classes: [const { [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_SLOTS_PER_CLASS] };
                CLASS_COUNT],
        }
    }
}

static POOLS: [CachePadded<CpuPool>; MAX_TRACKED_CPUS] =
    [const { CachePadded::new(CpuPool::new()) }; MAX_TRACKED_CPUS];

#[inline]
const fn size_class_for(len: usize) -> Option<usize> {
    let mut class = 0;
    while class < CLASS_COUNT {
        if len <= CLASS_BYTES[class] {
            return Some(class);
        }
        class += 1;
    }
    None
}

#[inline]
fn pool_index() -> usize {
    current_cpu_index() % MAX_TRACKED_CPUS
}

fn try_pop_raw(class: usize) -> Option<NonNull<u8>> {
    let slots = &POOLS[pool_index()].classes[class];
    let limit = CLASS_SLOTS[class];
    for slot in &slots[..limit] {
        // ORDERING: Fast skip avoids cache-line invalidation on empty slots;
        // the `AcqRel` swap below transfers exclusive ownership when non-null.
        if slot.load(Ordering::Relaxed).is_null() {
            continue;
        }
        // ORDERING: AcqRel acquires ownership written by the previous owner's
        // Release push and clears the slot so no second consumer can take it.
        let ptr = slot.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if let Some(nn) = NonNull::new(ptr) {
            return Some(nn);
        }
    }
    None
}

/// Returns `ptr` (originally allocated with `Vec<u8>::try_reserve_exact(CLASS_BYTES[class])`)
/// to the current CPU's pool, or frees it immediately when the class is full.
unsafe fn push_or_free(ptr: NonNull<u8>, class: usize) {
    let cap = CLASS_BYTES[class];
    let slots = &POOLS[pool_index()].classes[class];
    let limit = CLASS_SLOTS[class];
    for slot in &slots[..limit] {
        // ORDERING: Relaxed hint only; `compare_exchange` with `AcqRel`
        // performs the authoritative ownership handoff into the empty slot.
        if !slot.load(Ordering::Relaxed).is_null() {
            continue;
        }
        // ORDERING: AcqRel publishes exclusive ownership of `ptr` and prevents
        // prior writes from reordering after slot publication.
        if slot
            .compare_exchange(
                core::ptr::null_mut(),
                ptr.as_ptr(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            return;
        }
    }
    // SAFETY: `ptr` was allocated via `Vec<u8>` with capacity `cap` (alignment 1)
    // and is exclusively owned here because every slot insertion failed.
    unsafe {
        drop(Vec::from_raw_parts(ptr.as_ptr(), 0, cap));
    }
}

fn alloc_class_raw(class: usize) -> Result<NonNull<u8>, IpcError> {
    if let Some(ptr) = try_pop_raw(class) {
        return Ok(ptr);
    }
    let cap = CLASS_BYTES[class];
    let mut vec = Vec::<u8>::new();
    vec.try_reserve_exact(cap).map_err(|_| IpcError::NoMemory)?;
    let mut vec = ManuallyDrop::new(vec);
    NonNull::new(vec.as_mut_ptr()).ok_or(IpcError::NoMemory)
}

/// Exclusively owned pooled payload buffer (`size_of == 16`).
pub struct PooledPayload {
    ptr: NonNull<u8>,
    len: u32,
    class: u8,
}

// SAFETY: `PooledPayload` uniquely owns its heap buffer, identical to `Vec<u8>`.
unsafe impl Send for PooledPayload {}
// SAFETY: Shared references only expose `&[u8]` with no interior mutability.
unsafe impl Sync for PooledPayload {}

impl PooledPayload {
    #[inline]
    pub fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: Construction initialized `[0..self.len]` inside an exclusive
        // allocation of `CLASS_BYTES[self.class] >= self.len` bytes.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len as usize) }
    }

    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, IpcError> {
        let class = size_class_for(bytes.len()).ok_or(IpcError::InvalidArgument)?;
        let ptr = alloc_class_raw(class)?;
        if !bytes.is_empty() {
            // SAFETY: `ptr` owns `CLASS_BYTES[class] >= bytes.len()` exclusive bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.as_ptr(), bytes.len()) };
        }
        Ok(Self {
            ptr,
            len: bytes.len() as u32,
            class: class as u8,
        })
    }

    pub fn into_vec(self) -> Vec<u8> {
        let this = ManuallyDrop::new(self);
        let len = this.len as usize;
        let cap = CLASS_BYTES[usize::from(this.class)];
        // SAFETY: `this.ptr` was allocated via `Vec<u8>::try_reserve_exact(cap)`
        // and `[0..len]` is initialized; `ManuallyDrop` prevents pool return.
        unsafe { Vec::from_raw_parts(this.ptr.as_ptr(), len, cap) }
    }
}

impl Drop for PooledPayload {
    fn drop(&mut self) {
        // SAFETY: `self` uniquely owns `self.ptr` from class `self.class`.
        unsafe { push_or_free(self.ptr, usize::from(self.class)) };
    }
}

/// Owned uninitialized payload builder used by user-copy paths to fill a pooled
/// buffer directly without zero-initialization or a second copy.
pub struct PooledPayloadWriter {
    ptr: NonNull<u8>,
    len: usize,
    class: u8,
}

impl PooledPayloadWriter {
    pub fn try_reserve(len: usize) -> Result<Option<Self>, IpcError> {
        let Some(class) = size_class_for(len) else {
            return Ok(None);
        };
        let ptr = alloc_class_raw(class)?;
        Ok(Some(Self {
            ptr,
            len,
            class: class as u8,
        }))
    }

    #[inline]
    pub fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<u8>] {
        // SAFETY: `self.ptr` owns `CLASS_BYTES[self.class] >= self.len` exclusive bytes.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr().cast::<MaybeUninit<u8>>(), self.len) }
    }

    /// Commits the buffer as initialized.
    ///
    /// # Safety
    /// Every byte in [`Self::spare_capacity_mut`] must have been initialized.
    #[inline]
    pub unsafe fn finish(self) -> PooledPayload {
        let this = ManuallyDrop::new(self);
        PooledPayload {
            ptr: this.ptr,
            len: this.len as u32,
            class: this.class,
        }
    }
}

impl Drop for PooledPayloadWriter {
    fn drop(&mut self) {
        // SAFETY: `finish` did not run, so `self` still uniquely owns `self.ptr`.
        unsafe { push_or_free(self.ptr, usize::from(self.class)) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A concurrent IPC test can take a just-returned slot between Drop and
    // the reuse assertion. Serialize with the payload consumers, too.
    use super::super::tests::IPC_TEST_GUARD as POOL_TEST_LOCK;

    #[test]
    fn size_classes_cover_pooled_range_and_keep_payload_compact() {
        assert_eq!(core::mem::size_of::<PooledPayload>(), 16);
        assert_eq!(size_class_for(17), Some(0));
        assert_eq!(size_class_for(256), Some(0));
        assert_eq!(size_class_for(257), Some(1));
        assert_eq!(size_class_for(32_768), Some(4));
        assert_eq!(size_class_for(65_536), Some(5));
        assert_eq!(size_class_for(65_537), None);
    }

    #[test]
    fn pooled_round_trip_reuses_slot_without_leaking_stale_tail() {
        let _guard = POOL_TEST_LOCK.lock();
        let first = PooledPayload::try_from_slice(&[0xaa_u8; 256]).unwrap();
        let first_ptr = first.ptr.as_ptr();
        drop(first);

        let mut writer = PooledPayloadWriter::try_reserve(200).unwrap().unwrap();
        for (i, byte) in writer.spare_capacity_mut().iter_mut().enumerate() {
            byte.write(i as u8);
        }
        // SAFETY: loop initialized all 200 bytes.
        let second = unsafe { writer.finish() };
        assert_eq!(second.ptr.as_ptr(), first_ptr);
        assert_eq!(second.len(), 200);
        assert_eq!(second.as_slice()[0], 0);
        assert_eq!(second.as_slice()[199], 199);

        let vec = second.into_vec();
        assert_eq!(vec.len(), 200);
        assert_eq!(vec.capacity(), 256);
    }

    #[test]
    fn writer_drop_returns_slot_on_copy_error() {
        let _guard = POOL_TEST_LOCK.lock();
        let mut writer = PooledPayloadWriter::try_reserve(32_768).unwrap().unwrap();
        let ptr = writer.ptr.as_ptr();
        writer.spare_capacity_mut()[0].write(7);
        drop(writer);

        let reused = PooledPayload::try_from_slice(&[9_u8; 32_768]).unwrap();
        assert_eq!(reused.ptr.as_ptr(), ptr);
    }

    #[test]
    fn pool_overflow_frees_extra_buffers_without_corrupting_existing() {
        let _guard = POOL_TEST_LOCK.lock();
        let held: Vec<_> = (0..6)
            .map(|i| PooledPayload::try_from_slice(&[i as u8; 1024]).unwrap())
            .collect();
        drop(held);
        let check = PooledPayload::try_from_slice(&[0x55_u8; 1024]).unwrap();
        assert!(check.as_slice().iter().all(|&b| b == 0x55));
    }
}
