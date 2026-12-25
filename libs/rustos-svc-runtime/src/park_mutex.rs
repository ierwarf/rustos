//! Futex-backed parking mutex for `no_std` Ring 3 services.
//!
//! Replaces ad-hoc `spin::Mutex` copies across freestanding services so a
//! contended waiter sleeps on a private futex instead of burning CPU while the
//! owner is preempted or performs a bounded operation.
//!
//! - **Protocol:** identical 3-state protocol (`UNLOCKED`, `LOCKED`,
//!   `CONTENDED`) to `storage_fat::ParkMutex`, proven in `p2-park-mutex-*`.
//! - **Failure:** every futex wait carries a 1 s backstop so a lost wake costs
//!   bounded latency rather than deadlock. Callers must still keep critical
//!   sections as short as possible and avoid holding locks across slow I/O.

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

const UNLOCKED: u32 = 0;
const LOCKED: u32 = 1;
const CONTENDED: u32 = 2;
// timing(park): short bounded optimistic spin before marking the futex contended.
const SPINS_BEFORE_PARK: u32 = 64;

#[cfg(all(target_arch = "x86_64", not(test)))]
fn park_wait(word: &AtomicU32, expected: u32) {
    // timing(park): bounded futex backstop; a release wake ends the wait at once.
    let timeout = crate::syscall::KTimespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    // SAFETY: `word` and `timeout` remain live for the `SYS_FUTEX` call.
    let status = unsafe {
        crate::syscall::futex_wait_private_timeout(word.as_ptr(), expected, &timeout)
    };
    if !matches!(status, 0 | -11 | -4 | -110) {
        // timing(backoff): refused futex wait must not degenerate into a busy spin.
        crate::syscall::sleep_millis(1);
    }
}

#[cfg(all(target_arch = "x86_64", not(test)))]
fn park_wake(word: &AtomicU32) {
    // SAFETY: `word` is a live aligned private futex word.
    let _ = unsafe { crate::syscall::futex_wake_private(word.as_ptr(), 1) };
}

#[cfg(all(test, not(all(target_arch = "x86_64", not(test)))))]
fn park_wait(word: &AtomicU32, expected: u32) {
    extern crate std;
    if word.load(Ordering::Acquire) == expected {
        // timing(park): host test fallback yields to contended threads without target futex.
        std::thread::yield_now();
    }
}

#[cfg(all(not(test), not(target_arch = "x86_64")))]
fn park_wait(_word: &AtomicU32, _expected: u32) {
    core::hint::spin_loop();
}

#[cfg(not(all(target_arch = "x86_64", not(test))))]
fn park_wake(_word: &AtomicU32) {}

pub struct ParkMutex<T> {
    word: AtomicU32,
    data: UnsafeCell<T>,
}

// SAFETY: `word` serializes every access to `data`; a `ParkGuard` exists only
// between a successful acquiring transition and its releasing swap.
unsafe impl<T: Send> Send for ParkMutex<T> {}
// SAFETY: `&ParkMutex<T>` exposes `data` exclusively through `lock`/`try_lock`.
unsafe impl<T: Send> Sync for ParkMutex<T> {}

pub struct ParkGuard<'a, T> {
    lock: &'a ParkMutex<T>,
    data: PhantomData<&'a mut T>,
}

impl<T> ParkMutex<T> {
    pub const fn new(data: T) -> Self {
        Self {
            word: AtomicU32::new(UNLOCKED),
            data: UnsafeCell::new(data),
        }
    }

    /// Acquires the mutex, parking on a private futex if contended.
    #[inline]
    pub fn lock(&self) -> ParkGuard<'_, T> {
        // ORDERING: Acquire publishes the previous holder's critical section.
        if self
            .word
            .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.lock_contended();
        }
        ParkGuard {
            lock: self,
            data: PhantomData,
        }
    }

    /// Attempts to acquire the mutex without parking or marking it contended.
    #[inline]
    pub fn try_lock(&self) -> Option<ParkGuard<'_, T>> {
        self.word
            .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| ParkGuard {
                lock: self,
                data: PhantomData,
            })
    }

    #[cold]
    fn lock_contended(&self) {
        for _ in 0..SPINS_BEFORE_PARK {
            // ORDERING: Relaxed load is a hint only; the CAS acquires.
            if self.word.load(Ordering::Relaxed) == UNLOCKED
                && self
                    .word
                    .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
            core::hint::spin_loop();
        }
        // ORDERING: Acquire when displacing `UNLOCKED` matches `lock`.
        while self.word.swap(CONTENDED, Ordering::Acquire) != UNLOCKED {
            park_wait(&self.word, CONTENDED);
        }
    }

    #[inline]
    fn unlock(&self) {
        // ORDERING: Release publishes critical-section writes before waking.
        if self.word.swap(UNLOCKED, Ordering::Release) == CONTENDED {
            park_wake(&self.word);
        }
    }

    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }

    pub fn into_inner(self) -> T {
        self.data.into_inner()
    }
}

impl<T: Default> Default for ParkMutex<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> Deref for ParkGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: the guard holds exclusive ownership of `data`.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for ParkGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds exclusive ownership of `data`.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for ParkGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.unlock();
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::sync::Arc;
    use std::vec::Vec;

    #[test]
    fn try_lock_and_exclusive_updates_preserve_protocol() {
        let m = ParkMutex::new(1_u32);
        {
            let mut g = m.lock();
            assert!(m.try_lock().is_none());
            *g = 9;
        }
        assert_eq!(*m.try_lock().unwrap(), 9);
        assert_eq!(m.into_inner(), 9);
    }

    #[test]
    fn contended_threads_serialize_exact_updates() {
        let m = Arc::new(ParkMutex::new(0_usize));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let m = m.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..5_000 {
                    *m.lock() += 1;
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(*m.lock(), 20_000);
    }
}
