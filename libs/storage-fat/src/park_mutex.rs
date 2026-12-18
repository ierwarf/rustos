//! A mutex whose contended waiters park instead of polling.
//!
//! - **Owner:** `FatDisk` (the device cell) and `FatVolume` (the filesystem)
//!   each own one lock; this module owns only the acquire/release protocol, so
//!   it runs unmodified under the ring-proof lane (`lane_p2`: Kani, loom,
//!   shuttle).
//! - **Why:** the lock used to be a `spin::Mutex` polled with an embedder
//!   callback (a 1 ms sleep in vfsd). A holder blocked in storaged IPC made every
//!   other thread wake once per millisecond to find the lock still taken. A
//!   waiter now sleeps until the release that frees it.
//! - **Boundary:** the sleep and wake primitives belong to the embedder
//!   ([`Park`]); nothing here reaches a syscall. [`FnPark::SPIN`] is the
//!   explicit host/test default and busy-waits; a Ring 3 service must pass a
//!   parking implementation.
//! - **Lifecycle:** `UNLOCKED -> LOCKED` on an uncontended acquire. A waiter
//!   that exhausts its spin budget swaps in `CONTENDED` and parks while the word
//!   reads `CONTENDED`; `unlock` swaps `UNLOCKED` in and wakes one waiter only
//!   when it displaced `CONTENDED`.
//! - **Concurrency:** Acquire on every successful acquire and Release on the
//!   unlock publish the critical section. [`Park::wait`] must return at once
//!   when the word no longer equals `expected` (futex compare-then-sleep), so a
//!   release that lands between the swap and the sleep is not lost.
//! - **Failure:** a spurious or timed-out wait just re-runs the swap. A waiter
//!   left asleep after the last unlock is a lost wake (a model deadlock).
//! - **Forbidden:** a wake without the preceding `CONTENDED` swap, a wait that
//!   does not re-check the word, a sleeping wait inside the critical section's
//!   own lock order (the holder may be blocked in device IPC).
//! - **Evidence:** `p2-park-mutex-*` in `formal/ring-proofs.d/p2.tsv`.
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

const UNLOCKED: u32 = 0;
const LOCKED: u32 = 1;
/// Locked with at least one waiter (or one about to park).
const CONTENDED: u32 = 2;
/// Optimistic acquire attempts before a waiter marks the lock contended.
const SPINS_BEFORE_PARK: u32 = 64;

/// How a waiter sleeps and how a releaser wakes it.
///
/// # Safety
/// The backend must not modify the mutex word or retain access to it after the
/// call. Only the mutex may transition its word and grant ownership.
pub unsafe trait Park {
    /// Blocks while `word == expected`; may return spuriously or after a
    /// bounded backstop. Must not block when the word already differs.
    fn wait(&self, word: &AtomicU32, expected: u32);
    /// Wakes one thread parked in [`Park::wait`] on `word`.
    fn wake(&self, word: &AtomicU32);
}

/// Function-pointer parking, for embedders that supply raw futex calls.
#[derive(Clone, Copy)]
pub struct FnPark {
    wait: fn(&AtomicU32, u32),
    wake: fn(&AtomicU32),
}

// SAFETY: only the checked constructor or internal read-only backend can supply callbacks.
unsafe impl Park for FnPark {
    fn wait(&self, word: &AtomicU32, expected: u32) {
        (self.wait)(word, expected);
    }
    fn wake(&self, word: &AtomicU32) {
        (self.wake)(word);
    }
}

fn spin_wait(_word: &AtomicU32, _expected: u32) {
    core::hint::spin_loop();
}

fn spin_wake(_word: &AtomicU32) {}

impl FnPark {
    /// # Safety
    /// Both callbacks must obey [`Park`]'s safety contract.
    pub const unsafe fn new(wait: fn(&AtomicU32, u32), wake: fn(&AtomicU32)) -> Self {
        Self { wait, wake }
    }

    /// Busy-waiting default for host tools and single-threaded tests. A Ring 3
    /// service must pass a parking implementation instead.
    pub const SPIN: FnPark = FnPark { wait: spin_wait, wake: spin_wake };
}

pub struct ParkMutex<T, P: Park> {
    word: AtomicU32,
    park: P,
    data: UnsafeCell<T>,
}

// SAFETY: the word serializes every access to `data`; a guard exists for
// exactly the span between a successful acquire and the releasing swap.
unsafe impl<T: Send, P: Park + Send> Send for ParkMutex<T, P> {}
// SAFETY: as above; `&ParkMutex` only hands out `data` through the lock.
unsafe impl<T: Send, P: Park + Sync> Sync for ParkMutex<T, P> {}

/// A guard may only be shared between threads when `T` itself is `Sync`.
///
/// ```compile_fail
/// use core::cell::Cell;
/// use storage_fat::{FnPark, ParkGuard};
/// fn require_sync<T: Sync>() {}
/// require_sync::<ParkGuard<'static, Cell<u32>, FnPark>>();
/// ```
pub struct ParkGuard<'a, T, P: Park> {
    lock: &'a ParkMutex<T, P>,
    data: PhantomData<&'a mut T>,
}

impl<T, P: Park> ParkMutex<T, P> {
    pub const fn new(data: T, park: P) -> Self {
        Self { word: AtomicU32::new(UNLOCKED), park, data: UnsafeCell::new(data) }
    }

    pub fn lock(&self) -> ParkGuard<'_, T, P> {
        // ORDERING: Acquire on success makes the previous holder's writes to
        // the protected data visible; the failure path publishes nothing.
        if self
            .word
            .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.lock_contended();
        }
        ParkGuard { lock: self, data: PhantomData }
    }

    /// Takes the lock only if immediately available. A refused attempt
    /// must not mark the lock contended or arm a waiter.
    pub fn try_lock(&self) -> Option<ParkGuard<'_, T, P>> {
        self.word
            .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| ParkGuard { lock: self, data: PhantomData })
    }

    #[cold]
    fn lock_contended(&self) {
        for _ in 0..SPINS_BEFORE_PARK {
            // ORDERING: the Relaxed load is only a hint; the acquiring
            // compare-exchange below is what takes the lock.
            if self.word.load(Ordering::Relaxed) == UNLOCKED
                && self
                    .word
                    // ORDERING: Acquire on success, as in `lock`; the Relaxed
                    // failure path publishes and reads nothing.
                    .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
            core::hint::spin_loop();
        }
        // Mark the lock contended before parking so the holder's unlock wakes
        // us; the swap also takes the lock when it was released meanwhile.
        // ORDERING: Acquire when the swap observes UNLOCKED, as in `lock`.
        while self.word.swap(CONTENDED, Ordering::Acquire) != UNLOCKED {
            self.park.wait(&self.word, CONTENDED);
        }
    }

    fn unlock(&self) {
        // ORDERING: Release publishes the critical section's writes to the next
        // acquirer; CONTENDED means someone may be parked.
        if self.word.swap(UNLOCKED, Ordering::Release) == CONTENDED {
            self.park.wake(&self.word);
        }
    }

    /// Exclusive access through `&mut self`: no other thread can hold the lock.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    /// Takes the data back from an unshared lock.
    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T, P: Park> Deref for ParkGuard<'_, T, P> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock, so no other access to `data` exists.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T, P: Park> DerefMut for ParkGuard<'_, T, P> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock exclusively.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T, P: Park> Drop for ParkGuard<'_, T, P> {
    fn drop(&mut self) {
        self.lock.unlock();
    }
}

#[cfg(test)]
mod try_lock_tests {
    use super::*;

    #[test]
    fn refused_try_lock_does_not_park_or_mark_waiters() {
        fn unexpected_wait(_: &AtomicU32, _: u32) {
            panic!("nonblocking check registered a waiter");
        }
        fn unexpected_wake(_: &AtomicU32) {
            panic!("failed try_lock must not mark a holder contended");
        }
        // SAFETY: callbacks inspect/mutate no shared state and never retain addresses.
        let park = unsafe { FnPark::new(unexpected_wait, unexpected_wake) };
        let lock = ParkMutex::new(1, park);
        let mut guard = lock.lock();
        assert!(lock.try_lock().is_none());
        *guard = 2;
        drop(guard);
        assert_eq!(*lock.try_lock().unwrap(), 2);
    }
}
