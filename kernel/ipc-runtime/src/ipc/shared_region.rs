//! Generational shared-memory region objects, per-process quota accounting,
//! and bounded deferred physical-frame reclamation.
//!
//! - **Owner:** `kernel-ipc-runtime::ipc` owns shared-region lifecycle,
//!   reference counts, quota admission, and deferred backing reclaim.
//! - **Boundary:** Requested byte lengths are checked against per-region,
//!   per-process, and global caps before contiguous physical frames are allocated.
//! - **Lifecycle:** Reserve admission/quota -> zero and insert generational
//!   slot -> retain/map while live -> release final ref -> enqueue deferred
//!   reclaim -> return quota only after all backing pages are freed.
//! - **Concurrency:** Region slots, reclaim queue, and quota table each hold
//!   independent tracked spinlocks; frame zeroing and freeing run outside all
//!   locks.
//! - **Failure:** Exhaustion returns `IpcError::NoMemory` and rolls back
//!   admission/quota without leaking backing frames.
//! - **Forbidden:** No freeing frames while any mapping hold remains, no
//!   returning quota before backing reclaim completes, and no allocation under
//!   the reclaim or quota locks.
//! - **Evidence:** `kernel-resource-lifecycle`,
//!   `shared_region_quota_survives_deferred_reclaim`, and
//!   `process_shared_region_quota_is_bounded_until_reclaim_completes`.

use alloc::vec::Vec;
#[cfg(not(test))]
use core::ptr;

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

#[cfg(not(test))]
use crate::memory::{kernel_vm, phys};

use super::region_admission::{RegionAdmission, RegionRefs};
use super::slab::GenerationalSlab;
#[cfg(not(test))]
use super::PAGE_SIZE;
use super::{
    IpcError, KernelSharedRegionHandle, KernelSharedRegionMappingHold,
    MAX_PROCESS_RESOURCE_OWNERS, MAX_SHARED_REGION_BYTES, MAX_SHARED_REGION_BYTES_PER_PROCESS,
    MAX_SHARED_REGION_OBJECTS, MAX_SHARED_REGION_TOTAL_BYTES, MAX_SHARED_REGIONS_PER_PROCESS,
};

#[cfg(test)]
pub(super) struct SharedRegionObject {
    byte_len: usize,
    owner_process_id: Option<u64>,
    bytes: Vec<u8>,
    references: RegionRefs,
}

#[cfg(not(test))]
pub(super) struct SharedRegionObject {
    byte_len: usize,
    owner_process_id: Option<u64>,
    phys_start: u64,
    page_count: usize,
    references: RegionRefs,
}

impl SharedRegionObject {
    fn try_retain(&self) -> bool {
        self.references.try_retain()
    }

    fn release(&self) -> bool {
        self.references.release()
    }
}

pub(super) struct SharedRegionReclaimQueue {
    entries: [Option<SharedRegionObject>; MAX_SHARED_REGION_OBJECTS],
    head: usize,
    len: usize,
}

impl SharedRegionReclaimQueue {
    const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_SHARED_REGION_OBJECTS],
            head: 0,
            len: 0,
        }
    }

    fn push(&mut self, object: SharedRegionObject) {
        assert!(
            self.len < MAX_SHARED_REGION_OBJECTS,
            "shared-region reclaim admission invariant violated"
        );
        let tail = (self.head + self.len) % MAX_SHARED_REGION_OBJECTS;
        self.entries[tail] = Some(object);
        self.len += 1;
    }

    fn pop_front(&mut self) -> Option<SharedRegionObject> {
        if self.len == 0 {
            return None;
        }
        let object = self.entries[self.head].take();
        self.head = (self.head + 1) % MAX_SHARED_REGION_OBJECTS;
        self.len -= 1;
        object
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        for slot in &mut self.entries {
            *slot = None;
        }
        self.head = 0;
        self.len = 0;
    }
}

#[derive(Clone, Copy)]
struct SharedRegionQuota {
    process_id: u64,
    object_count: usize,
    byte_count: usize,
}

pub(super) struct SharedRegionQuotaTable {
    // Dense prefix `entries[..active_len]` holds every live owner so reserve
    // and release avoid scanning all MAX_PROCESS_RESOURCE_OWNERS slots.
    entries: [Option<SharedRegionQuota>; MAX_PROCESS_RESOURCE_OWNERS],
    active_len: usize,
}

impl SharedRegionQuotaTable {
    const fn new() -> Self {
        Self {
            entries: [None; MAX_PROCESS_RESOURCE_OWNERS],
            active_len: 0,
        }
    }

    fn reserve(&mut self, process_id: u64, byte_len: usize) -> Result<(), IpcError> {
        if let Some(entry) = self.entries[..self.active_len]
            .iter_mut()
            .flatten()
            .find(|entry| entry.process_id == process_id)
        {
            if entry.object_count >= MAX_SHARED_REGIONS_PER_PROCESS
                || entry
                    .byte_count
                    .checked_add(byte_len)
                    .is_none_or(|bytes| bytes > MAX_SHARED_REGION_BYTES_PER_PROCESS)
            {
                return Err(IpcError::NoMemory);
            }
            entry.object_count += 1;
            entry.byte_count += byte_len;
            return Ok(());
        }
        if byte_len > MAX_SHARED_REGION_BYTES_PER_PROCESS {
            return Err(IpcError::NoMemory);
        }
        if self.active_len >= self.entries.len() {
            return Err(IpcError::NoMemory);
        }
        self.entries[self.active_len] = Some(SharedRegionQuota {
            process_id,
            object_count: 1,
            byte_count: byte_len,
        });
        self.active_len += 1;
        Ok(())
    }

    fn release(&mut self, process_id: u64, byte_len: usize) {
        for idx in 0..self.active_len {
            let clear = if let Some(entry) = self.entries[idx].as_mut()
                && entry.process_id == process_id
            {
                if entry.object_count == 0 || entry.byte_count < byte_len {
                    panic!(
                        "shared-region quota accounting underflow for process {process_id}"
                    );
                }
                entry.object_count -= 1;
                entry.byte_count -= byte_len;
                if entry.object_count == 0 {
                    assert_eq!(
                        entry.byte_count, 0,
                        "shared-region object/byte accounting diverged"
                    );
                    true
                } else {
                    false
                }
            } else {
                continue;
            };
            if clear {
                let last = self.active_len - 1;
                let moved = self.entries[last].take();
                if idx != last {
                    self.entries[idx] = moved;
                }
                self.active_len = last;
            }
            return;
        }
        panic!("shared-region quota release lost process accounting for process {process_id}");
    }

    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.entries[..self.active_len].fill(None);
        self.active_len = 0;
    }
}

pub(super) static SHARED_REGIONS: GenerationalSlab<
    SharedRegionObject,
    MAX_SHARED_REGION_OBJECTS,
    { LockClass::IpcRegion as u8 },
> = GenerationalSlab::new();
pub(super) static SHARED_REGION_RECLAIMS: TrackedSpinLock<
    SharedRegionReclaimQueue,
    { LockClass::IpcRegionReclaim as u8 },
> = TrackedSpinLock::new(SharedRegionReclaimQueue::new());
pub(super) static SHARED_REGION_ADMISSION: RegionAdmission = RegionAdmission::new();
pub(super) static SHARED_REGION_QUOTAS: TrackedSpinLock<
    SharedRegionQuotaTable,
    { LockClass::IpcRegionQuota as u8 },
> = TrackedSpinLock::new(SharedRegionQuotaTable::new());

fn reserve_shared_region_admission(
    owner_process_id: Option<u64>,
    byte_len: usize,
) -> Result<(), IpcError> {
    if !SHARED_REGION_ADMISSION.reserve(
        MAX_SHARED_REGION_OBJECTS,
        MAX_SHARED_REGION_TOTAL_BYTES,
        byte_len,
    ) {
        return Err(IpcError::NoMemory);
    }
    if let Some(process_id) = owner_process_id
        && let Err(error) = SHARED_REGION_QUOTAS.lock().reserve(process_id, byte_len)
    {
        SHARED_REGION_ADMISSION.release(byte_len);
        return Err(error);
    }
    Ok(())
}

fn release_shared_region_admission(owner_process_id: Option<u64>, byte_len: usize) {
    if let Some(process_id) = owner_process_id {
        SHARED_REGION_QUOTAS.lock().release(process_id, byte_len);
    }
    SHARED_REGION_ADMISSION.release(byte_len);
}

#[cfg(test)]
pub fn create_shared_region(byte_len: usize) -> Result<KernelSharedRegionHandle, IpcError> {
    create_shared_region_with_owner(None, byte_len)
}

pub fn create_shared_region_for_process(
    owner_process_id: u64,
    byte_len: usize,
) -> Result<KernelSharedRegionHandle, IpcError> {
    create_shared_region_with_owner(Some(owner_process_id), byte_len)
}

fn create_shared_region_with_owner(
    owner_process_id: Option<u64>,
    byte_len: usize,
) -> Result<KernelSharedRegionHandle, IpcError> {
    if byte_len == 0 || byte_len > MAX_SHARED_REGION_BYTES {
        return Err(IpcError::InvalidArgument);
    }
    reserve_shared_region_admission(owner_process_id, byte_len)?;

    #[cfg(test)]
    let object_result = Ok::<SharedRegionObject, IpcError>(SharedRegionObject {
        byte_len,
        owner_process_id,
        bytes: alloc::vec![0_u8; byte_len],
        references: RegionRefs::new(1),
    });

    #[cfg(not(test))]
    let object_result = (|| {
        let page_count = byte_len
            .checked_add(PAGE_SIZE - 1)
            .map(|len| len / PAGE_SIZE)
            .ok_or(IpcError::InvalidArgument)?;
        let alloc_len = page_count
            .checked_mul(PAGE_SIZE)
            .ok_or(IpcError::InvalidArgument)?;
        let Some(phys_start) = phys::alloc_contiguous(page_count) else {
            return Err(IpcError::NoMemory);
        };
        // SAFETY: `phys_start..+alloc_len` was just returned by `alloc_contiguous` for
        // `page_count` frames, so it is exclusively owned and no handle exists yet. The
        // higher-half direct map covers all RAM; `u8` writes need no alignment.
        unsafe {
            ptr::write_bytes(
                kernel_vm::higher_half_addr(phys_start.as_u64()) as *mut u8,
                0,
                alloc_len,
            );
        }
        Ok(SharedRegionObject {
            byte_len,
            owner_process_id,
            phys_start: phys_start.as_u64(),
            page_count,
            references: RegionRefs::new(1),
        })
    })();

    let object = match object_result {
        Ok(object) => object,
        Err(error) => {
            release_shared_region_admission(owner_process_id, byte_len);
            return Err(error);
        }
    };
    match SHARED_REGIONS.insert(object) {
        Ok(raw) => Ok(KernelSharedRegionHandle::from_raw(raw)),
        Err(object) => {
            enqueue_shared_region_reclaim(object);
            Err(IpcError::NoMemory)
        }
    }
}

pub fn retain_shared_region(region: KernelSharedRegionHandle) -> bool {
    SHARED_REGIONS
        .with(region.raw(), SharedRegionObject::try_retain)
        .unwrap_or(false)
}

pub fn release_shared_region(region: KernelSharedRegionHandle) {
    if let Some(((), Some(removed))) =
        SHARED_REGIONS.with_mut_remove_if(region.raw(), |object| ((), object.release()))
    {
        enqueue_shared_region_reclaim(removed);
    }
}

pub fn acquire_shared_region_mapping(
    region: KernelSharedRegionHandle,
) -> Option<KernelSharedRegionMappingHold> {
    retain_shared_region(region).then(|| KernelSharedRegionMappingHold::new(region))
}

fn enqueue_shared_region_reclaim(object: SharedRegionObject) {
    SHARED_REGION_RECLAIMS.lock().push(object);
}

pub fn service_deferred_shared_region_reclaims(max_pages: usize) -> usize {
    if max_pages == 0 {
        return 0;
    }
    let Some(mut object) = SHARED_REGION_RECLAIMS.lock().pop_front() else {
        return 0;
    };

    #[cfg(test)]
    let reclaimed = {
        object.bytes.clear();
        1
    };

    #[cfg(not(test))]
    let reclaimed = {
        let count = max_pages.min(object.page_count);
        for _ in 0..count {
            object.page_count -= 1;
            phys::free_frame(x86_64::PhysAddr::new(
                object.phys_start + object.page_count as u64 * PAGE_SIZE as u64,
            ));
        }
        count
    };

    #[cfg(test)]
    let complete = object.bytes.is_empty();
    #[cfg(not(test))]
    let complete = object.page_count == 0;

    if complete {
        release_shared_region_admission(object.owner_process_id, object.byte_len);
    } else {
        enqueue_shared_region_reclaim(object);
    }
    reclaimed
}

#[cfg(test)]
pub fn shared_region_len(region: KernelSharedRegionHandle) -> Option<usize> {
    SHARED_REGIONS.with(region.raw(), |object| object.byte_len)
}

pub fn map_shared_region(region: KernelSharedRegionHandle) -> Option<(*mut u8, usize)> {
    SHARED_REGIONS.with(region.raw(), |object| {
        #[cfg(test)]
        {
            (object.bytes.as_ptr() as *mut u8, object.byte_len)
        }

        #[cfg(not(test))]
        {
            (
                kernel_vm::higher_half_addr(object.phys_start) as *mut u8,
                object.byte_len,
            )
        }
    })
}

pub fn shared_region_frames(region: KernelSharedRegionHandle) -> Option<Vec<u64>> {
    #[cfg(test)]
    {
        let _ = region;
        None
    }

    #[cfg(not(test))]
    {
        let (phys_start, page_count) = SHARED_REGIONS.with(region.raw(), |object| {
            (object.phys_start, object.page_count)
        })?;
        let mut frames = Vec::new();
        frames.try_reserve_exact(page_count).ok()?;
        for page_index in 0..page_count {
            frames.push(phys_start + page_index as u64 * PAGE_SIZE as u64);
        }
        Some(frames)
    }
}
