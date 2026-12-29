//! Task-owned serialization for one process's mutable address-space state.
//!
//! Process state operations may clone page tables, allocate handle snapshots,
//! or fault in bookkeeping. They are therefore forbidden from using a raw
//! spin lock: a descheduled owner would pin a waiter CPU and make a fixed spin
//! count depend on hypervisor scheduling. This lock spins only for a short
//! handoff window and then parks a schedulable task on a bounded wait queue.

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ops::{Deref, DerefMut};
use core::panic::Location;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::process_state_word::LockWord;
use super::process_state_wait::{self, Publication, WaitOperations};

use spin::Mutex as RawSpinMutex;
use x86_64::instructions::interrupts;

use nucleus_core::util::lockdep::{self, LockClass};

/// Tag bit on `SleepGuard::owner` indicating a shipping fast-path acquisition
/// tracked via `lockdep::begin_sleepable_hold` rather than `TASK_HELD_STACKS`.
#[cfg(all(rustos_boot_image, not(rustos_lock_phase_profile)))]
const FAST_OWNER_BIT: usize = 1usize << (usize::BITS - 1);
const PRE_BLOCK_SPINS: usize = 256;
const IRQ_OFF_SPIN_LIMIT: usize = 100_000;
const SCHED_SPIN_LIMIT: usize = 1_000_000;
use crate::multitask::irq_pool::{SlabPool, SlabQueue};

static WAIT_POOL: SlabPool<u64> = SlabPool::new();

pub(in crate::multitask) fn preallocate_pool(min_free: usize) {
    SlabQueue::<u64>::preallocate_for_pool(&WAIT_POOL, min_free);
}

pub struct SleepLock<T: ?Sized, const CLASS: u8> {
    /// Lock word and the count of tasks inside `block_until_woken_or_acquired`.
    word: LockWord,
    owner: AtomicUsize,
    owner_acquire_file_ptr: AtomicUsize,
    owner_acquire_file_len: AtomicUsize,
    owner_acquire_line: AtomicUsize,
    waiters: RawSpinMutex<WaitQueue>,
    value: UnsafeCell<T>,
}

pub struct SleepGuard<'a, T: ?Sized, const CLASS: u8> {
    lock: &'a SleepLock<T, CLASS>,
    owner: usize,
}

pub(super) type ProcessStateLock<T> = SleepLock<T, { LockClass::ProcessState as u8 }>;
pub(super) type ProcessStateGuard<'a, T> = SleepGuard<'a, T, { LockClass::ProcessState as u8 }>;

impl<T: ?Sized, const CLASS: u8> core::fmt::Debug for SleepLock<T, CLASS> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SleepLock")
            .field("class", &CLASS)
            .finish_non_exhaustive()
    }
}

struct WaitingGuard<'a>(&'a LockWord);

impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.0.waiter_leave();
    }
}

struct WaitQueue {
    tasks: SlabQueue<u64>,
}

struct BlockPublication<'a, T: ?Sized, const CLASS: u8> {
    lock: &'a SleepLock<T, CLASS>,
    task_id: u64,
    owner: usize,
    acquire_site: &'static Location<'static>,
}

impl<T: ?Sized, const CLASS: u8> WaitOperations for BlockPublication<'_, T, CLASS> {
    fn arm(&self) -> bool { super::arm_block_current_task() }
    fn enqueue(&self) -> bool { self.lock.waiters.lock().push_unique(self.task_id) }
    fn acquire(&self) -> bool { self.lock.try_acquire(self.owner, self.acquire_site) }
    fn remove(&self) { self.lock.waiters.lock().remove(self.task_id); }
    fn cancel(&self) { let _ = super::cancel_block_current_task(); }
}

impl WaitQueue {
    const fn new() -> Self {
        Self {
            tasks: SlabQueue::new(),
        }
    }

    fn push_unique(&mut self, task_id: u64) -> bool {
        if self.tasks.any(&WAIT_POOL, |&queued| queued == task_id) {
            return true;
        }
        self.tasks.push_back(&WAIT_POOL, task_id)
    }

    fn remove(&mut self, task_id: u64) {
        self.tasks.retain(&WAIT_POOL, |&mut queued| queued != task_id);
    }

    fn pop_front(&mut self) -> Option<u64> {
        self.tasks.pop_front(&WAIT_POOL)
    }
}

// SAFETY: the owner word and scheduler wake protocol provide exclusive access
// to T; the Send bound permits that exclusive ownership to move across CPUs.
unsafe impl<T: ?Sized + Send, const CLASS: u8> Send for SleepLock<T, CLASS> {}
unsafe impl<T: ?Sized + Send, const CLASS: u8> Sync for SleepLock<T, CLASS> {}

impl<T, const CLASS: u8> SleepLock<T, CLASS> {
    pub const fn new(value: T) -> Self {
        Self {
            word: LockWord::new(),
            owner: AtomicUsize::new(0),
            owner_acquire_file_ptr: AtomicUsize::new(0),
            owner_acquire_file_len: AtomicUsize::new(0),
            owner_acquire_line: AtomicUsize::new(0),
            waiters: RawSpinMutex::new(WaitQueue::new()),
            value: UnsafeCell::new(value),
        }
    }
}

impl<T: ?Sized, const CLASS: u8> SleepLock<T, CLASS> {
    #[track_caller]
    pub fn lock(&self) -> SleepGuard<'_, T, CLASS> {
        self.lock_at(Location::caller())
    }

    /// Acquires while attributing the acquisition to an explicit `acquire_site`.
    ///
    /// Every observed contention panic named
    /// `process_table/identity.rs` for both the owner and the waiter - the one
    /// file that is never at fault, because it holds nothing but the thin
    /// `with_*` accessors. That attribution identifies neither the subsystem
    /// that took the lock nor the one that could not wait for it, which is the
    /// only thing the panic exists to tell you. The accessors now capture
    /// their own `#[track_caller]` location and hand it here, so the site
    /// survives the accessor layer no matter how the wrappers above it are
    /// annotated.
    pub(super) fn lock_at(
        &self,
        acquire_site: &'static Location<'static>,
    ) -> SleepGuard<'_, T, CLASS> {
        let owner = current_owner_token();
        // Shipping images avoid the full `TASK_HELD_STACKS` / `DEPENDENCIES`
        // walk on uncontended acquires, but MUST still publish both the
        // O(1) sleepable-hold counter (so sibling teardown in `group_exit`/
        // `exec` never retires a holder and strands the lock) and `self.owner`
        // (so recursive acquires still panic instead of self-deadlocking).
        #[cfg(all(rustos_boot_image, not(rustos_lock_phase_profile)))]
        {
            lockdep::begin_sleepable_hold(owner as u64);
            if self.word.try_acquire() {
                // ORDERING: Release publishes ownership for recursive-acquire detection.
                self.owner.store(owner, Ordering::Release);
                return SleepGuard {
                    lock: self,
                    owner: owner | FAST_OWNER_BIT,
                };
            }
            lockdep::end_sleepable_hold(owner as u64);
        }
        self.assert_not_recursive(owner, acquire_site);
        let mut spins = 0usize;

        loop {
            if self.try_acquire(owner, acquire_site) {
                return SleepGuard { lock: self, owner };
            }

            spins = spins.saturating_add(1);
            if can_block_current_task() && spins >= PRE_BLOCK_SPINS {
                if self.block_until_woken_or_acquired(owner, acquire_site) {
                    return SleepGuard { lock: self, owner };
                }
                spins = 0;
                continue;
            }

            let spin_limit = if interrupts::are_enabled() {
                SCHED_SPIN_LIMIT
            } else {
                IRQ_OFF_SPIN_LIMIT
            };
            if spins >= spin_limit {
                let (owner_file, owner_line) = self.owner_acquire_site();
                panic!(
                    "ProcessStateLock contention cannot block: waiter={} current_owner={} owner_acquire={}:{} wait_at={}:{} spins={} limit={} irq_enabled={} current_task={:?}",
                    owner,
                    self.owner.load(Ordering::Acquire),
                    owner_file,
                    owner_line,
                    acquire_site.file(),
                    acquire_site.line(),
                    spins,
                    spin_limit,
                    interrupts::are_enabled(),
                    super::current_task_id(),
                );
            }
            spin_loop();
        }
    }

    #[track_caller]
    #[cfg(test)]
    pub(super) fn try_lock(&self) -> Option<SleepGuard<'_, T, CLASS>> {
        #[cfg(all(rustos_boot_image, not(rustos_lock_phase_profile)))]
        {
            let owner = current_owner_token();
            lockdep::begin_sleepable_hold(owner as u64);
            if self.word.try_acquire() {
                self.owner.store(owner, Ordering::Release);
                return Some(SleepGuard {
                    lock: self,
                    owner: owner | FAST_OWNER_BIT,
                });
            }
            lockdep::end_sleepable_hold(owner as u64);
            return None;
        }
        #[allow(unreachable_code)]
        let acquire_site = Location::caller();
        let owner = current_owner_token();
        if self.try_acquire(owner, acquire_site) {
            Some(SleepGuard { lock: self, owner })
        } else {
            None
        }
    }

    /// Admits the wait context, takes the word, and records the acquisition
    /// against one derived logical CPU index.
    ///
    /// The admission check and `record_sleepable_acquire` ask the same two
    /// per-CPU questions, and each question used to derive this CPU's index
    /// from architectural state on its own -- five derivations for one
    /// acquisition, which is what made binding an address space cost more than
    /// the copy it was binding for. Interrupts stay masked across the whole
    /// step so the one index remains this CPU's for every use of it.
    fn try_acquire(&self, owner: usize, acquire_site: &'static Location<'static>) -> bool {
        with_interrupts_masked(|| {
            let cpu = lockdep::current_cpu_index();
            let _identity_budget = lockdep::work_budget::declare_identity_derivations_on(
                cpu,
                lockdep::work_budget::LOCK_ACQUIRE_MAX_EXTRA_CPU_IDENTITY_DERIVATIONS,
            );
            assert_process_state_wait_context(cpu, acquire_site);
            if !self.word.try_acquire() {
                return false;
            }
            lockdep::record_sleepable_acquire_on(cpu, owner as u64, CLASS);
            self.record_owner(owner, acquire_site);
            true
        })
    }

    fn block_until_woken_or_acquired(
        &self,
        owner: usize,
        acquire_site: &'static Location<'static>,
    ) -> bool {
        let Some(task_id) = super::current_task_id() else {
            return false;
        };
        // Registered before the queue push; pairs with the release in `unlock`.
        self.word.waiter_enter();
        let _waiting = WaitingGuard(&self.word);
        let publication = interrupts::without_interrupts(|| {
            let publication = process_state_wait::publish(&BlockPublication {
                lock: self, task_id, owner, acquire_site,
            });
            if publication == Publication::QueueFull {
                panic!(
                    "ProcessStateLock waiter queue full task_id={} wait_at={}:{}",
                    task_id, acquire_site.file(), acquire_site.line()
                );
            }
            publication
        });
        match publication {
            Publication::Acquired => return true,
            Publication::NotArmed => return false,
            Publication::QueueFull => unreachable!(),
            Publication::Queued => {}
        }
        let _ = super::commit_block_current_task_and_yield();
        // Unrelated wakes and retired waiters make removal necessarily
        // idempotent. Never leave a stale entry to steal a later unlock.
        interrupts::without_interrupts(|| self.waiters.lock().remove(task_id));
        false
    }

    fn unlock(&self, owner: usize) {
        #[cfg(all(rustos_boot_image, not(rustos_lock_phase_profile)))]
        if owner & FAST_OWNER_BIT != 0 {
            let raw_owner = owner & !FAST_OWNER_BIT;
            // ORDERING: Clear owner before releasing the lock word so a
            // concurrent acquirer does not observe stale ownership.
            self.owner.store(0, Ordering::Release);
            // Either a blocker's CAS sees UNLOCKED or this release sees its
            // `waiting` increment (see `process_state_word.rs`).
            let wake_waiter = self.word.release();
            lockdep::end_sleepable_hold(raw_owner as u64);
            if wake_waiter {
                wake_first_live_waiter(&self.waiters);
            }
            return;
        }
        // ORDERING: Acquire observes diagnostic ownership from record_owner.
        assert_eq!(
            self.owner.load(Ordering::Acquire),
            owner,
            "ProcessStateLock released by foreign task"
        );
        self.clear_owner();
        let wake_waiter = self.word.release();
        lockdep::release_sleepable_lock(owner as u64, CLASS);
        if wake_waiter {
            wake_first_live_waiter(&self.waiters);
        }
    }

    fn record_owner(&self, owner: usize, acquire_site: &'static Location<'static>) {
        let file = acquire_site.file();
        self.owner_acquire_file_len
            .store(file.len(), Ordering::Relaxed);
        self.owner_acquire_line
            .store(acquire_site.line() as usize, Ordering::Relaxed);
        self.owner_acquire_file_ptr
            .store(file.as_ptr() as usize, Ordering::Relaxed);
        // ORDERING: Release publishes all acquisition metadata after the lock
        // Acquire and before a contending waiter diagnoses its owner.
        self.owner.store(owner, Ordering::Release);
    }

    fn clear_owner(&self) {
        // ORDERING: Release clears diagnostic ownership before the protected
        // value is made available by the lock-state Release.
        self.owner.store(0, Ordering::Release);
        self.owner_acquire_file_ptr.store(0, Ordering::Relaxed);
        self.owner_acquire_file_len.store(0, Ordering::Relaxed);
        self.owner_acquire_line.store(0, Ordering::Relaxed);
    }

    fn assert_not_recursive(&self, owner: usize, acquire_site: &'static Location<'static>) {
        // ORDERING: Acquire observes the owner and its acquisition-site data.
        if self.owner.load(Ordering::Acquire) != owner {
            return;
        }
        let (owner_file, owner_line) = self.owner_acquire_site();
        panic!(
            "ProcessStateLock recursive acquire owner={} owner_acquire={}:{} wait_at={}:{}",
            owner,
            owner_file,
            owner_line,
            acquire_site.file(),
            acquire_site.line(),
        );
    }

    fn owner_acquire_site(&self) -> (&'static str, usize) {
        // ORDERING: The owner Acquire above admits the relaxed metadata fields
        // published before its Release store.
        let ptr = self.owner_acquire_file_ptr.load(Ordering::Relaxed);
        let len = self.owner_acquire_file_len.load(Ordering::Relaxed);
        let line = self.owner_acquire_line.load(Ordering::Relaxed);
        if ptr == 0 || len == 0 {
            return ("<unknown>", line);
        }
        let file = unsafe {
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr as *const u8, len))
        };
        (file, line)
    }
}

impl<T: ?Sized, const CLASS: u8> Deref for SleepGuard<'_, T, CLASS> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.value.get() }
    }
}

impl<T: ?Sized, const CLASS: u8> DerefMut for SleepGuard<'_, T, CLASS> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T: ?Sized, const CLASS: u8> Drop for SleepGuard<'_, T, CLASS> {
    fn drop(&mut self) {
        self.lock.unlock(self.owner);
    }
}

/// Runs `f` with interrupts masked, where there are interrupts to mask.
///
/// `cli` is privileged, so calling it unconditionally makes the host unit tests
/// take SIGSEGV in ring 3 -- which is exactly what happened, and which
/// `cargo check` in both configurations does not catch because it is a runtime
/// fault, not a type error. Everything the mask protects here is behind the
/// same cfg.
#[inline]
fn with_interrupts_masked<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(rustos_boot_image)]
    {
        interrupts::without_interrupts(f)
    }
    #[cfg(not(rustos_boot_image))]
    {
        f()
    }
}

/// `cpu` must be this CPU's index, derived with interrupts masked and still
/// masked here.
fn assert_process_state_wait_context(cpu: usize, acquire_site: &'static Location<'static>) {
    assert_eq!(
        lockdep::irq_context_depth_on(cpu),
        0,
        "ProcessStateLock acquired from IRQ context at {}:{}",
        acquire_site.file(),
        acquire_site.line()
    );
    assert_eq!(
        lockdep::held_spin_lock_depth_on(cpu),
        0,
        "ProcessStateLock acquired while raw-spin class held at {}:{} class={:?}",
        acquire_site.file(),
        acquire_site.line(),
        lockdep::current_lock_class(),
    );
}

fn wake_first_live_waiter(waiters: &RawSpinMutex<WaitQueue>) {
    loop {
        // Mask local interrupts while holding the raw waiter-queue spinlock so
        // timer preemption cannot strand an IRQ-masked contender on the same CPU.
        let Some(task_id) = with_interrupts_masked(|| waiters.lock().pop_front()) else {
            return;
        };
        if super::wake_task(task_id) {
            return;
        }
    }
}

fn can_block_current_task() -> bool {
    #[cfg(test)]
    {
        false
    }
    #[cfg(not(test))]
    {
        interrupts::are_enabled() && super::is_initialized() && super::current_task_id().is_some()
    }
}

fn current_owner_token() -> usize {
    #[cfg(not(rustos_boot_image))]
    {
        extern crate std;
        static NEXT_TEST_OWNER: AtomicUsize = AtomicUsize::new(1);
        std::thread_local! {
            static TEST_OWNER: usize = NEXT_TEST_OWNER.fetch_add(1, Ordering::Relaxed);
        }
        TEST_OWNER.with(|owner| *owner)
    }
    #[cfg(rustos_boot_image)]
    {
        super::current_task_id()
            .map(|task_id| task_id.saturating_add(1) as usize)
            .unwrap_or(1)
    }
}

#[cfg(test)]
mod tests {
    use super::{RawSpinMutex, WaitQueue};

    #[test]
    fn waiter_queue_removal_is_idempotent_and_ordered() {
        let waiters = RawSpinMutex::new(WaitQueue::new());
        assert!(waiters.lock().push_unique(11));
        assert!(waiters.lock().push_unique(12));
        assert!(waiters.lock().push_unique(12));
        waiters.lock().remove(99);
        assert_eq!(waiters.lock().pop_front(), Some(11));
        assert_eq!(waiters.lock().pop_front(), Some(12));
        assert_eq!(waiters.lock().pop_front(), None);
    }

    #[test]
    fn waiter_capacity_grows_with_dynamic_tasks() {
        let waiters = RawSpinMutex::new(WaitQueue::new());
        for tid in 1..=128 {
            assert!(waiters.lock().push_unique(tid));
        }
        for tid in 1..=128 {
            assert_eq!(waiters.lock().pop_front(), Some(tid));
        }
    }
}
