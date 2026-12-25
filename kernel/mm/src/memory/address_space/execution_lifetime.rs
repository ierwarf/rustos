//! Physical root ownership, distinct from process-state box ownership.
//! Last release only enqueues preallocated storage. Reclamation (including HAL
//! inactive-root/shootdown) runs in an explicit cold drain, never a pin Drop.
use alloc::{boxed::Box, vec::Vec};
use core::{
    cell::UnsafeCell,
    ptr::{self, NonNull},
    sync::atomic::{AtomicPtr, AtomicU64, Ordering},
};
mod refs;
#[cfg(test)]
use refs::{CLOSED, COUNT};
use refs::{Queue, Refs, Retired};
struct Root {
    root: u64,
    refs: Refs,
    next: AtomicPtr<Root>,
    queue: &'static Queue<Root>,
    reclaim: bool,
    payload: UnsafeCell<Option<Box<dyn Send>>>,
    // Installed by the unique mutable MM owner before external PTE publication.
    // Pins never access this list; the cold consumer drops it after reclaim.
    backings: UnsafeCell<Backings>,
    // Lock-free census mirror; observers never access the mutable lease list.
    retained_pages: AtomicU64,
    mapping_meter: UnsafeCell<Option<crate::memory::kmem_charge::SharedMeter>>,
}
struct Backings {
    leases: Vec<super::ImmutableBacking>,
    group: Option<usize>,
    charged: u64,
}
impl Drop for Root {
    fn drop(&mut self) {
        // Release any retired process payload before returning backing charges.
        drop(self.payload.get_mut().take());
        let backings = self.backings.get_mut();
        // Backing pages remain billed until all root custody is dropped.
        backings.leases.clear();
        if let Some(group) = backings.group {
            crate::memory::charge::uncharge(group, backings.charged);
        }
    }
}
impl Retired for Root {
    fn link(&self) -> &AtomicPtr<Root> {
        &self.next
    }
    fn refs(&self) -> &Refs {
        &self.refs
    }
}
static RETIRED: Queue<Root> = Queue::new();
#[derive(Debug)]
pub(super) struct Owner {
    root: NonNull<Root>,
}
/// Cold owner transfer retains old mapping/backing metadata with the root.
pub struct RetirementOwner {
    pub(super) owner: Owner,
}
impl RetirementOwner {
    pub fn retire<T: Send + 'static>(self, payload: T) {
        let payload: Box<dyn Send> = Box::new(payload);
        // SAFETY: the unique original Owner still holds its initial reference,
        // so the drain cannot see this node until after payload installation.
        unsafe {
            *self.owner.root.as_ref().payload.get() = Some(payload);
        }
        drop(self.owner);
    }
}

#[derive(Debug)]
pub struct ExecutionPin {
    root: NonNull<Root>,
}

/// A transient activation grant, separate from physical execution references.
/// Admission and close share the activation CAS. Drop releases admission before
/// its retained physical ref; it never allocates, locks, or performs HAL work.
#[derive(Debug)]
pub struct ActivationPin {
    pin: ExecutionPin,
}
// SAFETY: the grant owns one checked activation unit and one physical ref;
// cross-thread transfer does not confer CPU/register authority.
unsafe impl Send for ActivationPin {}
// SAFETY: shared access only reads immutable root identity/atomic close state.
unsafe impl Sync for ActivationPin {}
impl ActivationPin {
    pub fn root_phys(&self) -> u64 {
        self.pin.root_phys()
    }
    pub fn is_open(&self) -> bool {
        self.pin.is_open()
    }
}
impl Drop for ActivationPin {
    fn drop(&mut self) {
        release_activation(self.pin.root);
        // The physical ExecutionPin field drops only after admission release.
    }
}
fn release_activation(root: NonNull<Root>) {
    // SAFETY: the caller's activation grant retains the node.
    unsafe { root.as_ref() }.refs.release_activation();
}
// SAFETY: Owner holds one reference to an atomically managed allocation;
// sealing/release are atomic and expose no mutable PTE borrow.
unsafe impl Send for Owner {}
// SAFETY: shared Owner access only seals or atomically pins that allocation.
unsafe impl Sync for Owner {}
// SAFETY: each non-Copy pin owns one atomic reference, released once on Drop.
unsafe impl Send for ExecutionPin {}
// SAFETY: shared pin access reads immutable root identity or atomic state only.
unsafe impl Sync for ExecutionPin {}
impl Owner {
    pub(super) fn new(root: u64, reclaim: bool) -> Self {
        Self::with_queue(root, reclaim, &RETIRED)
    }
    fn with_queue(root: u64, reclaim: bool, queue: &'static Queue<Root>) -> Self {
        Self {
            root: NonNull::from(Box::leak(Box::new(Root {
                root,
                refs: Refs::new(),
                next: AtomicPtr::new(ptr::null_mut()),
                queue,
                reclaim,
                payload: UnsafeCell::new(None),
                backings: UnsafeCell::new(Backings { leases: Vec::new(), group: None, charged: 0 }),
                retained_pages: AtomicU64::new(0),
                mapping_meter: UnsafeCell::new(None),
            }))),
        }
    }
    pub(super) fn set_mapping_meter(&mut self, meter: crate::memory::kmem_charge::SharedMeter) {
        unsafe { *self.root.as_ref().mapping_meter.get() = Some(meter); }
    }
    pub(super) fn retain_backing(
        &mut self,
        backing: super::ImmutableBacking,
    ) -> Result<bool, super::AddressSpaceError> {
        // Only the unique mutable owner touches this list; pins do not access it.
        let backings = unsafe { &mut *self.root.as_ref().backings.get() };
        if let Some(existing) = backings.leases.iter().find(|old| old.same_identity(&backing)) {
            if existing.pages != backing.pages {
                return Err(super::AddressSpaceError::InvalidFrameOwnership);
            }
            return Ok(false);
        }
        backings.leases.try_reserve(1).map_err(|_| super::AddressSpaceError::OutOfFrames)?;
        let Some(total) = backings.charged.checked_add(backing.pages) else {
            return Err(super::AddressSpaceError::OutOfFrames);
        };
        if backings.group.is_some_and(|group| !crate::memory::charge::try_charge(group, backing.pages)) {
            return Err(super::AddressSpaceError::OutOfFrames);
        }
        backings.charged = total;
        backings.leases.push(backing);
        // SAFETY: the unique owner retains this root allocation across the store.
        // ORDERING: Relaxed; this is standalone census data, not publication.
        unsafe { self.root.as_ref() }.retained_pages.store(total, Ordering::Relaxed);
        Ok(true)
    }
    pub(super) fn cancel_backing(&mut self, backing: super::ImmutableBacking) {
        let backings = unsafe { &mut *self.root.as_ref().backings.get() };
        let Some(index) = backings
            .leases
            .iter()
            .position(|old| old.same_identity(&backing))
        else {
            panic!("execution_lifetime::cancel_backing: missing staged backing");
        };
        let lease = backings.leases.swap_remove(index);
        let pages = lease.pages;
        drop(lease);
        drop(backing);
        let Some(remaining) = backings.charged.checked_sub(pages) else {
            panic!(
                "execution_lifetime::cancel_backing: charged page count underflow (charged={}, pages={pages})",
                backings.charged
            );
        };
        backings.charged = remaining;
        // SAFETY: the unique owner retains this root allocation across the store.
        // ORDERING: Relaxed; census uses the scalar only, never lease contents.
        unsafe { self.root.as_ref() }.retained_pages.store(backings.charged, Ordering::Relaxed);
        if let Some(group) = backings.group {
            crate::memory::charge::uncharge(group, pages);
        }
    }
    pub(super) fn backings_bound(&self) -> bool {
        unsafe { (&*self.root.as_ref().backings.get()).group.is_some() }
    }
    pub(super) fn bind_backings(&mut self, group: usize) -> bool {
        let backings = unsafe { &mut *self.root.as_ref().backings.get() };
        if backings.group.is_some() || !crate::memory::charge::try_charge(group, backings.charged) {
            return false;
        }
        backings.group = Some(group);
        true
    }
    pub(super) fn unbind_backings(&mut self) {
        let backings = unsafe { &mut *self.root.as_ref().backings.get() };
        if let Some(group) = backings.group.take() {
            crate::memory::charge::uncharge(group, backings.charged);
        }
    }
    pub(super) fn backing_metadata_bytes(&self) -> usize {
        (unsafe { (&*self.root.as_ref().backings.get()).leases.capacity() })
            * core::mem::size_of::<super::ImmutableBacking>()
    }
    pub(super) fn pin(&self) -> Option<ExecutionPin> {
        acquire(self.root)
    }
    pub(super) fn seal(&self) {
        // SAFETY: the owner's reference retains the node.
        unsafe { self.root.as_ref() }.refs.seal();
    }

    /// No partial close on refusal: an in-flight claim/architecture/RSP grant
    /// retains open admission until its CPU completes or explicitly cancels it.
    pub(super) fn try_seal_activation(&self) -> bool {
        // SAFETY: the owner's reference retains the node.
        unsafe { self.root.as_ref() }.refs.try_seal_activation()
    }
}
impl ExecutionPin {
    /// Whole immutable backing pages retained by this root, counted once per
    /// backing identity, including pages retained after partial/full unmap.
    pub fn retained_backing_pages(&self) -> u64 {
        // SAFETY: this pin retains the root until the method returns.
        // ORDERING: Relaxed; no pointer or mapping authority is derived here.
        unsafe { self.root.as_ref() }.retained_pages.load(Ordering::Relaxed)
    }
    pub fn root_phys(&self) -> u64 {
        unsafe { self.root.as_ref().root }
    }
    pub fn is_open(&self) -> bool {
        // SAFETY: this pin retains the root until the method returns.
        unsafe { self.root.as_ref() }.refs.is_open()
    }
    pub fn try_clone(&self) -> Option<Self> {
        acquire(self.root)
    }

    /// Capture an activation grant while this physical ref retains the node.
    /// Losing close/saturation refuses without consuming any other grant.
    pub fn try_activate(&self) -> Option<ActivationPin> {
        // SAFETY: this physical ref retains the node.
        let node = unsafe { self.root.as_ref() };
        // On success the grant also took the physical reference the pin owns.
        node.refs.try_activate().then(|| ActivationPin {
            pin: ExecutionPin { root: self.root },
        })
    }
}
fn acquire(root: NonNull<Root>) -> Option<ExecutionPin> {
    // SAFETY: the caller holds a reference or the unique owner retains the node.
    let node = unsafe { root.as_ref() };
    node.refs.acquire().then(|| ExecutionPin { root })
}
fn release(root: NonNull<Root>) {
    // SAFETY: the releasing holder still owns one reference until it returns.
    let node = unsafe { root.as_ref() };
    if node.refs.release() {
        // SAFETY: the last release hands the node to the queue exactly once;
        // only `drain` frees it.
        unsafe { node.queue.push(root) };
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.seal();
        release(self.root);
    }
}
impl Drop for ExecutionPin {
    fn drop(&mut self) {
        release(self.root);
    }
}
/// Caller must run outside scheduler/process-state/leaf owners and IRQ-return
/// publication. Existing HAL inactive-root/global-shootdown retirement is kept.
pub fn drain_retired_address_spaces(limit: usize) -> usize {
    #[cfg(rustos_boot_image)]
    if !x86_64::instructions::interrupts::are_enabled() {
        return 0;
    }
    RETIRED.drain(limit, |node| {
        if node.reclaim {
            super::retirement::reclaim_root(node.root);
        }
    })
}
#[cfg(test)]
mod activation_tests;
#[cfg(test)]
mod tests;
