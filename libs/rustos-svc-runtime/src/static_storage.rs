//! Typed ownership wrappers for process-lifetime static stacks and buffers.
//!
//! Replaces raw `static mut` + prose-only `// SAFETY:` comments across Ring 3
//! services with atomic runtime-enforced exclusivity:
//!
//! - [`ThreadStacks`] enforces at-most-one live permanent thread per stack slot
//!   (releasing the bit only when spawn fails), provides bounds-checked stack
//!   top computation for externally gated transient stacks, and computes the
//!   calling thread's slot index from `rsp`.
//! - [`SingleOwnerCell`] hands out a static buffer to exactly one thread via a
//!   one-shot atomic claim.
//! - [`StaticSlots`] hands out each slot of a fixed array to at most one owner.
//! - [`OwnerSlot`] guards a single-owner scratch buffer against accidental
//!   re-entrant borrows with an atomic busy flag and RAII [`OwnerGuard`].
//! - [`StaticHeap`] hands out a page-aligned bootstrap heap region exactly once.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const EBUSY: i64 = 16;
const EINVAL: i64 = 22;

#[repr(C, align(16))]
struct AlignedStack<const BYTES: usize>([u8; BYTES]);

/// Fixed pool of 16-byte-aligned static stacks for raw `clone` worker threads.
///
/// Supports up to 64 slots (`N <= 64`) with a single `AtomicU64` claim bitmask.
pub struct ThreadStacks<const N: usize, const BYTES: usize> {
    stacks: UnsafeCell<[AlignedStack<BYTES>; N]>,
    claimed: AtomicU64,
}

// SAFETY: `claim_once` / `try_spawn_once` guarantee at most one live permanent
// claimant per slot via `claimed`. `stack_top_unchecked` requires the caller to
// hold an external atomic slot gate that prevents aliasing.
unsafe impl<const N: usize, const BYTES: usize> Sync for ThreadStacks<N, BYTES> {}

impl<const N: usize, const BYTES: usize> ThreadStacks<N, BYTES> {
    pub const fn new() -> Self {
        const {
            assert!(N > 0 && N <= 64, "ThreadStacks supports 1..=64 slots");
            assert!(BYTES > 0 && BYTES.is_multiple_of(16), "stack size must be a positive multiple of 16");
        }
        Self {
            claimed: AtomicU64::new(0),
            stacks: UnsafeCell::new([const { AlignedStack([0; BYTES]) }; N]),
        }
    }

    /// Computes the 16-byte-aligned one-past-the-end address for `slot`.
    ///
    /// # Safety
    /// The caller must hold exclusive ownership of `slot` for the full lifetime
    /// of any thread running on it (typically via an atomic slot state machine
    /// whose `FREE` store occurs in the same asm block as `SYS_EXIT`).
    pub unsafe fn stack_top_unchecked(&self, slot: usize) -> u64 {
        assert!(slot < N, "ThreadStacks slot out of bounds");
        // SAFETY: `slot < N`, and pointer arithmetic yields the end of this
        // slot's backing array without creating a reference or dereferencing.
        unsafe {
            self.stacks
                .get()
                .cast::<AlignedStack<BYTES>>()
                .add(slot)
                .cast::<u8>()
                .add(BYTES) as u64
        }
    }

    /// Atomically claims `slot` permanently and returns its aligned stack top.
    /// Returns `None` if `slot >= N` or `slot` was already claimed.
    pub fn claim_once_top(&self, slot: usize) -> Option<u64> {
        if slot >= N {
            return None;
        }
        let bit = 1_u64 << slot;
        // ORDERING: AcqRel serializes the one-shot claim per slot index.
        if self.claimed.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
            return None;
        }
        // SAFETY: winning `fetch_or` above grants permanent exclusive ownership
        // of `slot` to this caller.
        Some(unsafe { self.stack_top_unchecked(slot) })
    }

    /// Claims `slot` permanently and invokes `spawn(stack_top)`.
    ///
    /// If `spawn` returns `Err(errno)`, no thread was started on this stack and
    /// the claim bit is released so a later attempt may retry `slot`.
    /// On `Ok(())`, the claim bit remains set for the process lifetime so no
    /// second thread can ever alias the live stack.
    pub fn try_spawn_once(
        &self,
        slot: usize,
        spawn: impl FnOnce(u64) -> Result<(), i64>,
    ) -> Result<(), i64> {
        if slot >= N {
            return Err(EINVAL);
        }
        let Some(top) = self.claim_once_top(slot) else {
            return Err(EBUSY);
        };
        match spawn(top) {
            Ok(()) => Ok(()),
            Err(errno) => {
                // ORDERING: Release clears the bit after the failed spawn
                // attempt returned, making `slot` retryable.
                self.claimed.fetch_and(!(1_u64 << slot), Ordering::Release);
                Err(errno)
            }
        }
    }

    /// Returns the index of the stack slot containing the calling thread's `rsp`.
    #[cfg(all(target_arch = "x86_64", not(test)))]
    pub fn current_slot(&self) -> usize {
        let sp: usize;
        // SAFETY: reads only the stack pointer register with no memory access.
        unsafe {
            core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        let base = self.stacks.get() as usize;
        let offset = sp.checked_sub(base + 1).expect("rsp below ThreadStacks base");
        let slot = offset / core::mem::size_of::<AlignedStack<BYTES>>();
        assert!(slot < N, "rsp above ThreadStacks end");
        slot
    }
}

impl<const N: usize, const BYTES: usize> Default for ThreadStacks<N, BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

/// Process-lifetime static value handed exclusively to a single thread once.
pub struct SingleOwnerCell<T> {
    claimed: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `claim_once` uses a single `compare_exchange` to hand out `&mut T`
// at most once for the lifetime of the cell.
unsafe impl<T: Send> Sync for SingleOwnerCell<T> {}

impl<T> SingleOwnerCell<T> {
    pub const fn new(value: T) -> Self {
        Self {
            claimed: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Claims unique mutable access to the inner value. Succeeds at most once.
    pub fn claim_once(&self) -> Option<&mut T> {
        // ORDERING: AcqRel guarantees at most one caller observes `false`.
        if self
            .claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // SAFETY: the winning CAS guarantees no other reference can ever exist.
        Some(unsafe { &mut *self.value.get() })
    }
}

/// Fixed array of up to 64 process-lifetime static slots, each claimable once.
pub struct StaticSlots<T, const N: usize> {
    claimed: AtomicU64,
    slots: [UnsafeCell<T>; N],
}

// SAFETY: each slot index is handed out at most once via atomic `claimed` bit.
unsafe impl<T: Send, const N: usize> Sync for StaticSlots<T, N> {}

impl<T, const N: usize> StaticSlots<T, N> {
    pub const fn new(slots: [T; N]) -> Self {
        const {
            assert!(N > 0 && N <= 64, "StaticSlots supports 1..=64 slots");
            assert!(
                core::mem::size_of::<[T; N]>() == core::mem::size_of::<[UnsafeCell<T>; N]>(),
                "UnsafeCell must preserve array layout"
            );
        }
        let src = core::mem::ManuallyDrop::new(slots);
        Self {
            claimed: AtomicU64::new(0),
            // SAFETY: `UnsafeCell<T>` is `#[repr(transparent)]` over `T`, so
            // `[T; N]` and `[UnsafeCell<T>; N]` have identical layout and
            // `ManuallyDrop` prevents double drop.
            slots: unsafe { core::mem::transmute_copy(&src) },
        }
    }

    /// Creates a zero-initialized slot array.
    ///
    /// # Safety
    /// All-zero bytes must be a valid bit pattern for `T`.
    pub const unsafe fn new_zeroed() -> Self {
        const {
            assert!(N > 0 && N <= 64, "StaticSlots supports 1..=64 slots");
        }
        Self {
            claimed: AtomicU64::new(0),
            // SAFETY: caller guarantees all-zero bytes are valid for `T`.
            slots: unsafe { MaybeUninit::zeroed().assume_init() },
        }
    }

    /// Claims unique mutable access to `slot` permanently. Returns `None` if
    /// `slot >= N` or `slot` was already claimed.
    pub fn claim_slot(&self, slot: usize) -> Option<&mut T> {
        if slot >= N {
            return None;
        }
        let bit = 1_u64 << slot;
        // ORDERING: AcqRel guarantees at most one caller claims `slot`.
        if self.claimed.fetch_or(bit, Ordering::AcqRel) & bit != 0 {
            return None;
        }
        // SAFETY: winning `fetch_or` permanently grants exclusive access.
        Some(unsafe { &mut *self.slots[slot].get() })
    }
}

/// Externally synchronized cell whose caller holds a proven lock guard.
///
/// Preferred over `static mut` when an existing lock type (such as a formally
/// proven `PagerStateLock`) cannot own `T` directly as a `Mutex<T>`.
pub struct LockedCell<T>(UnsafeCell<T>);

// SAFETY: mutable access is only available through the `unsafe` method
// `with_mut`, requiring the caller to hold the matching lock.
unsafe impl<T: Send> Sync for LockedCell<T> {}

impl<T> LockedCell<T> {
    pub const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    /// Accesses the inner value mutably while holding the external lock.
    ///
    /// # Safety
    /// The caller must hold the dedicated lock that serializes all access to
    /// this cell for the entire duration of `f`.
    pub unsafe fn with_mut<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: caller guarantees exclusive serialized access via external lock.
        f(unsafe { &mut *self.0.get() })
    }
}

/// Single-owner scratch buffer guarded against accidental re-entrant aliasing.
pub struct OwnerSlot<T> {
    busy: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: `try_borrow` grants exclusive `&mut T` access only while `busy` is
// transitioned `false -> true`, and `OwnerGuard::drop` releases it with `Release`.
unsafe impl<T: Send> Sync for OwnerSlot<T> {}

/// Exclusive borrow guard for an [`OwnerSlot`].
pub struct OwnerGuard<'a, T> {
    slot: &'a OwnerSlot<T>,
}

impl<T> Deref for OwnerGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        // SAFETY: `OwnerGuard` holds exclusive `busy = true` ownership.
        unsafe { &*self.slot.value.get() }
    }
}

impl<T> DerefMut for OwnerGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: `OwnerGuard` holds exclusive `busy = true` ownership.
        unsafe { &mut *self.slot.value.get() }
    }
}

impl<T> Drop for OwnerGuard<'_, T> {
    fn drop(&mut self) {
        // ORDERING: Release publishes all writes before the next `Acquire` borrow.
        self.slot.busy.store(false, Ordering::Release);
    }
}

impl<T> OwnerSlot<T> {
    pub const fn new(value: T) -> Self {
        Self {
            busy: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Creates a zero-initialized single-owner slot.
    ///
    /// # Safety
    /// All-zero bytes must be a valid bit pattern for `T`.
    pub const unsafe fn new_zeroed() -> Self {
        Self {
            busy: AtomicBool::new(false),
            // SAFETY: caller guarantees all-zero bytes are valid for `T`.
            value: UnsafeCell::new(unsafe { MaybeUninit::zeroed().assume_init() }),
        }
    }

    /// Acquires exclusive mutable access if not already borrowed.
    pub fn try_borrow(&self) -> Option<OwnerGuard<'_, T>> {
        // ORDERING: Acquire observes all writes from the previous guard drop.
        self.busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| OwnerGuard { slot: self })
    }

    /// Runs `f` with exclusive access to the slot, guaranteeing release on
    /// scope exit (including early returns) so callers cannot hold the borrow
    /// across unrelated operations such as receive loops or drains.
    pub fn with_borrow<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let mut guard = self.try_borrow()?;
        Some(f(&mut guard))
    }
}

/// Page-aligned bootstrap heap buffer claimed once before allocator init.
#[repr(C, align(4096))]
pub struct StaticHeap<const BYTES: usize> {
    bytes: UnsafeCell<[u8; BYTES]>,
    claimed: AtomicBool,
}

// SAFETY: `claim_once` returns the backing region at most once.
unsafe impl<const BYTES: usize> Sync for StaticHeap<BYTES> {}

impl<const BYTES: usize> StaticHeap<BYTES> {
    pub const fn new() -> Self {
        const {
            assert!(BYTES > 0 && BYTES.is_multiple_of(4096), "StaticHeap must be page-sized");
        }
        Self {
            claimed: AtomicBool::new(false),
            bytes: UnsafeCell::new([0; BYTES]),
        }
    }

    /// Claims the raw `(base, len)` region exactly once.
    pub fn claim_once(&self) -> Option<(*mut u8, usize)> {
        // ORDERING: AcqRel guarantees at most one caller receives the heap.
        if self
            .claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        Some((self.bytes.get().cast::<u8>(), BYTES))
    }
}

impl<const BYTES: usize> Default for StaticHeap<BYTES> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_stacks_claim_once_and_release_only_on_spawn_failure() {
        let stacks: ThreadStacks<2, 4096> = ThreadStacks::new();
        let err = stacks.try_spawn_once(0, |top| {
            assert_eq!(top % 16, 0);
            Err(11)
        });
        assert_eq!(err, Err(11));
        assert_eq!(stacks.try_spawn_once(0, |_| Ok(())), Ok(()));
        assert_eq!(stacks.try_spawn_once(0, |_| Ok(())), Err(EBUSY));
        assert_eq!(stacks.try_spawn_once(2, |_| Ok(())), Err(EINVAL));
        assert_eq!(stacks.try_spawn_once(1, |_| Ok(())), Ok(()));
    }

    #[test]
    fn single_owner_cell_and_static_slots_are_exclusive() {
        let cell = SingleOwnerCell::new(7_u32);
        let first = cell.claim_once().expect("first claim");
        *first = 42;
        assert!(cell.claim_once().is_none());

        let slots = StaticSlots::new([10_u32, 20_u32]);
        let s0 = slots.claim_slot(0).expect("slot 0");
        *s0 = 99;
        assert!(slots.claim_slot(0).is_none());
        assert!(slots.claim_slot(2).is_none());
        let s1 = slots.claim_slot(1).expect("slot 1");
        assert_eq!(*s1, 20);
    }

    #[test]
    fn owner_slot_blocks_reentry_and_releases_on_drop() {
        let slot = OwnerSlot::new(0_u32);
        let mut g = slot.try_borrow().expect("borrow");
        *g = 123;
        assert!(slot.try_borrow().is_none());
        assert!(slot.with_borrow(|_| 1).is_none());
        drop(g);
        let next = slot.with_borrow(|v| {
            assert!(slot.try_borrow().is_none());
            *v + 1
        });
        assert_eq!(next, Some(124));
        assert_eq!(*slot.try_borrow().expect("reborrow"), 123);
    }

    #[test]
    fn static_heap_is_page_aligned_and_claimed_once() {
        let heap: StaticHeap<4096> = StaticHeap::new();
        let (base, len) = heap.claim_once().expect("first heap claim");
        assert_eq!((base as usize) % 4096, 0);
        assert_eq!(len, 4096);
        assert!(heap.claim_once().is_none());
    }
}
