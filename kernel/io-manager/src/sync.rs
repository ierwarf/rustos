use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ops::{Deref, DerefMut};
use core::panic::Location;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use spin::Mutex as RawSpinMutex;
use x86_64::instructions::interrupts;

mod wait_protocol;
use wait_protocol::{LOCKED, UNLOCKED, WaitNode, WaitQueue};
const PRE_BLOCK_SPINS: usize = 256;
const IRQ_OFF_SPIN_LIMIT: usize = 100_000;
const SCHED_SPIN_LIMIT: usize = 1_000_000;

#[cfg(test)]
static NEXT_TEST_LOCK_OWNER: AtomicUsize = AtomicUsize::new(1);

#[cfg(test)]
std::thread_local! {
    /// Host unit tests execute concurrently without RustOS task identities.
    /// Giving every host thread token 1 makes ordinary contention look like a
    /// recursive acquire and can drive the diagnostic path through guest-only
    /// scheduler state. Preserve recursive-acquire detection with one stable,
    /// nonzero token per host test thread instead.
    static TEST_LOCK_OWNER: usize = NEXT_TEST_LOCK_OWNER.fetch_add(1, Ordering::Relaxed);
}

pub(crate) struct KernelWaitLock<T: ?Sized, const CLASS: u8> {
    state: AtomicUsize,
    /// Number of tasks inside `block_until_woken_or_acquired`; lets uncontended
    /// unlocks skip masking IRQs and taking `self.waiters`.
    waiter_count: AtomicUsize,
    owner: AtomicUsize,
    owner_depth: AtomicUsize,
    owner_acquire_site: AtomicPtr<Location<'static>>,
    owner_acquire_tsc: AtomicU64,
    waiters: RawSpinMutex<WaitQueue>,
    value: UnsafeCell<T>,
}

struct WaiterCountGuard<'a>(&'a AtomicUsize);

impl Drop for WaiterCountGuard<'_> {
    fn drop(&mut self) {
        // ORDERING: Release pairs with unlock's SeqCst observation.
        self.0.fetch_sub(1, Ordering::Release);
    }
}

pub(crate) struct KernelWaitGuard<'a, T: ?Sized, const CLASS: u8> {
    lock: &'a KernelWaitLock<T, CLASS>,
    owner: usize,
    external_raw: Option<nucleus_core::util::lockdep::ExternalRawLockGuard>,
    acquire_site: &'static Location<'static>,
    acquire_tsc: u64,
}

// SAFETY: the raw-spin state plus scheduler-owned waiter handoff serializes
// access to T, and the Send bound permits unique ownership to cross CPUs.
unsafe impl<T: ?Sized + Send, const CLASS: u8> Send for KernelWaitLock<T, CLASS> {}
unsafe impl<T: ?Sized + Send, const CLASS: u8> Sync for KernelWaitLock<T, CLASS> {}

impl<T, const CLASS: u8> KernelWaitLock<T, CLASS> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            state: AtomicUsize::new(UNLOCKED),
            waiter_count: AtomicUsize::new(0),
            owner: AtomicUsize::new(0),
            owner_depth: AtomicUsize::new(0),
            owner_acquire_site: AtomicPtr::new(core::ptr::null_mut()),
            owner_acquire_tsc: AtomicU64::new(0),
            waiters: RawSpinMutex::new(WaitQueue::new()),
            value: UnsafeCell::new(value),
        }
    }
}

#[inline]
fn without_interrupts<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    #[cfg(all(rustos_boot_image, not(test)))]
    {
        interrupts::without_interrupts(f)
    }
    #[cfg(any(not(rustos_boot_image), test))]
    {
        f()
    }
}

impl<T: ?Sized, const CLASS: u8> KernelWaitLock<T, CLASS> {
    #[track_caller]
    pub(crate) fn lock(&self) -> KernelWaitGuard<'_, T, CLASS> {
        let acquire_site = Location::caller();
        assert_sleepable_lock_context(acquire_site);
        let owner = current_lock_owner_token();
        let wait_start_tsc = read_tsc();
        self.assert_not_recursive(owner, acquire_site);
        let mut spins = 0usize;
        loop {
            if let Some(acquire_tsc) = self.try_acquire_at(owner, acquire_site) {
                maybe_report_lock_wait(
                    "KernelWaitLock",
                    core::any::type_name::<T>(),
                    acquire_site,
                    wait_start_tsc,
                    acquire_tsc,
                    spins,
                );
                return KernelWaitGuard {
                    lock: self,
                    owner,
                    external_raw: None,
                    acquire_site,
                    acquire_tsc,
                };
            }

            spins = spins.saturating_add(1);
            if can_block_current_task() && spins >= PRE_BLOCK_SPINS {
                if let Some(acquire_tsc) = self.block_until_woken_or_acquired(owner, acquire_site) {
                    maybe_report_lock_wait(
                        "KernelWaitLock",
                        core::any::type_name::<T>(),
                        acquire_site,
                        wait_start_tsc,
                        acquire_tsc,
                        spins,
                    );
                    return KernelWaitGuard {
                        lock: self,
                        owner,
                        external_raw: None,
                        acquire_site,
                        acquire_tsc,
                    };
                }
                spins = 0;
                continue;
            }

            let limit = if interrupts::are_enabled() {
                SCHED_SPIN_LIMIT
            } else {
                IRQ_OFF_SPIN_LIMIT
            };
            if spins >= limit {
                let (owner_file, owner_line) = self.owner_acquire_site();
                panic!(
                    "KernelWaitLock contention exceeded bounded spin limit: type={} waiter={} current_owner={} owner_depth={} owner_acquire={}:{} wait_at={}:{} spins={} limit={} irq_enabled={} scheduler_initialized={} current_task={:?}",
                    core::any::type_name::<T>(),
                    owner,
                    self.owner.load(Ordering::Acquire),
                    self.owner_depth.load(Ordering::Acquire),
                    owner_file,
                    owner_line,
                    acquire_site.file(),
                    acquire_site.line(),
                    spins,
                    limit,
                    interrupts::are_enabled(),
                    crate::multitask::is_initialized(),
                    crate::multitask::current_task_id(),
                );
            }
            spin_loop();
        }
    }

    #[track_caller]
    pub(crate) fn try_lock(&self) -> Option<KernelWaitGuard<'_, T, CLASS>> {
        let acquire_site = Location::caller();
        let in_irq = nucleus_core::util::lockdep::irq_context_depth() != 0;
        let holds_raw = nucleus_core::util::lockdep::held_spin_lock_depth() != 0;
        if in_irq || holds_raw {
            let acquire_tsc = self
                .state
                .compare_exchange(UNLOCKED, LOCKED, Ordering::Acquire, Ordering::Relaxed)
                .ok()
                .map(|_| read_tsc())?;
            // Do not register a sleepable `CLASS` as IRQ-safe when `try_lock`
            // runs in IRQ context: normal `lock()` marks `CLASS` IRQ-unsafe,
            // and a non-blocking `try_lock` cannot deadlock with an interrupted holder.
            let external_raw = if in_irq {
                None
            } else {
                Some(nucleus_core::util::lockdep::record_external_raw_lock(CLASS))
            };
            self.record_owner_metadata(0, acquire_site, acquire_tsc);
            return Some(KernelWaitGuard {
                lock: self,
                owner: 0,
                external_raw,
                acquire_site,
                acquire_tsc,
            });
        }
        assert_sleepable_lock_context(acquire_site);
        let owner = current_lock_owner_token();
        self.try_acquire_at(owner, Location::caller())
            .map(|acquire_tsc| KernelWaitGuard {
                lock: self,
                owner,
                external_raw: None,
                acquire_site,
                acquire_tsc,
            })
    }

    fn try_acquire_at(
        &self,
        owner: usize,
        acquire_site: &'static Location<'static>,
    ) -> Option<u64> {
        // Mask interrupts across acquiring the lock word and registering the
        // owner in lockdep's sleepable-lock table so a timer preemption cannot
        // expose a held lock without an active owner record to group-exit.
        #[cfg(all(rustos_boot_image, not(test)))]
        {
            interrupts::without_interrupts(|| {
                wait_protocol::try_acquire(&self.state)
                    .then(|| self.record_acquire(owner, acquire_site))
            })
        }
        #[cfg(any(not(rustos_boot_image), test))]
        {
            wait_protocol::try_acquire(&self.state)
                .then(|| self.record_acquire(owner, acquire_site))
        }
    }

    fn block_until_woken_or_acquired(
        &self,
        owner: usize,
        acquire_site: &'static Location<'static>,
    ) -> Option<u64> {
        let task_id = crate::multitask::current_task_id()?;
        // Preallocate the waiter node in preemptible context so the IRQ-masked
        // wait-queue insertion never invokes the heap allocator.
        let preallocated = Box::new(WaitNode::new(task_id));
        // ORDERING: SeqCst increment before `prepare`'s `try_acquire` pairs with
        // `unlock`'s SeqCst fence + `waiter_count` load (Dekker protocol).
        self.waiter_count.fetch_add(1, Ordering::SeqCst);
        let _waiting = WaiterCountGuard(&self.waiter_count);

        struct Preparation<'a, T: ?Sized, const CLASS: u8> {
            lock: &'a KernelWaitLock<T, CLASS>,
            task_id: u64,
            owner: usize,
            site: &'static Location<'static>,
            unused: Option<Box<WaitNode>>,
            removed: Option<Box<WaitNode>>,
        }
        impl<T: ?Sized, const CLASS: u8> wait_protocol::PrepareWait for Preparation<'_, T, CLASS> {
            type Acquired = u64;
            fn arm(&mut self) -> bool {
                crate::multitask::arm_block_current_task()
            }
            fn publish(&mut self) {
                let Some(spare) = self.unused.take() else {
                    panic!(
                        "KernelWaitLock waiter publication lost preallocated node: task={}",
                        self.task_id
                    );
                };
                let mut waiters = self.lock.waiters.lock();
                self.unused = waiters.push_unique_with_spare(self.task_id, spare);
                if self.unused.is_none() {
                    self.unused = waiters.take_retired_spare();
                }
            }
            fn try_acquire(&mut self) -> Option<u64> {
                self.lock.try_acquire_at(self.owner, self.site)
            }
            fn remove(&mut self) {
                self.removed = self.lock.waiters.lock().remove(self.task_id);
            }
            fn cancel(&mut self) {
                let _ = crate::multitask::cancel_block_current_task();
            }
        }
        let mut preparation = Preparation {
            lock: self,
            task_id,
            owner,
            site: acquire_site,
            unused: Some(preallocated),
            removed: None,
        };
        let prepared = without_interrupts(|| wait_protocol::prepare(&mut preparation));
        drop(preparation);
        let waiter_published = match prepared {
            wait_protocol::Prepared::Acquired(tsc) => return Some(tsc),
            wait_protocol::Prepared::Refused => false,
            wait_protocol::Prepared::Published => true,
        };
        if waiter_published {
            let _ = crate::multitask::commit_block_current_task_and_yield();
            // A racing unlock, unrelated wake, or resumed lock waiter may have
            // consumed this entry already, so removal is idempotent.
            // A task can also be woken for a reason unrelated to this lock.
            // Do not leave that wake as a stale queue entry which later steals
            // an unlock from a live waiter.
            let mut drained = None;
            let mut spare = None;
            without_interrupts(|| {
                let mut waiters = self.waiters.lock();
                drained = waiters.remove(task_id);
                spare = waiters.take_retired_spare();
            });
            drop(drained);
            drop(spare);
        }
        None
    }

    fn unlock(&self) -> bool {
        self.clear_owner();
        wait_protocol::unlock(&self.state);
        // ORDERING: SeqCst fence ensures `state = UNLOCKED` is globally visible
        // before observing `waiter_count` (pairs with `waiter_count.fetch_add(SeqCst)`
        // before `try_acquire` in `block_until_woken_or_acquired`).
        core::sync::atomic::fence(Ordering::SeqCst);
        self.waiter_count.load(Ordering::SeqCst) != 0
    }

    fn wake_waiter(&self) {
        // IRQ-context try_lock guards also wake on drop. Prevent such an IRQ
        // from interrupting a task while it holds the same raw waiter lock.
        #[cfg(all(rustos_boot_image, not(test)))]
        interrupts::without_interrupts(|| {
            wake_first_live_waiter(&self.waiters, crate::multitask::wake_task);
        });
        #[cfg(any(not(rustos_boot_image), test))]
        wake_first_live_waiter(&self.waiters, crate::multitask::wake_task);
    }

    fn record_acquire(&self, owner: usize, acquire_site: &'static Location<'static>) -> u64 {
        nucleus_core::util::lockdep::record_sleepable_acquire(owner as u64, CLASS);
        let acquire_tsc = read_tsc();
        self.record_owner_metadata(owner, acquire_site, acquire_tsc);
        acquire_tsc
    }

    fn record_owner_metadata(
        &self,
        owner: usize,
        acquire_site: &'static Location<'static>,
        acquire_tsc: u64,
    ) {
        self.owner_acquire_site.store(
            core::ptr::from_ref(acquire_site).cast_mut(),
            Ordering::Release,
        );
        self.owner_acquire_tsc.store(acquire_tsc, Ordering::Release);
        self.owner_depth.store(1, Ordering::Release);
        self.owner.store(owner, Ordering::Release);
    }

    fn clear_owner(&self) {
        self.owner.store(0, Ordering::Release);
        self.owner_depth.store(0, Ordering::Release);
        self.owner_acquire_site
            .store(core::ptr::null_mut(), Ordering::Release);
        self.owner_acquire_tsc.store(0, Ordering::Release);
    }

    fn assert_not_recursive(&self, owner: usize, acquire_site: &'static Location<'static>) {
        if self.owner.load(Ordering::Acquire) != owner {
            return;
        }
        let (owner_file, owner_line) = self.owner_acquire_site();
        panic!(
            "KernelWaitLock recursive acquire: type={} owner={} depth={} owner_acquire={}:{} wait_at={}:{} irq_enabled={} scheduler_initialized={} current_task={:?}",
            core::any::type_name::<T>(),
            owner,
            self.owner_depth.load(Ordering::Acquire),
            owner_file,
            owner_line,
            acquire_site.file(),
            acquire_site.line(),
            interrupts::are_enabled(),
            crate::multitask::is_initialized(),
            crate::multitask::current_task_id(),
        );
    }

    fn owner_acquire_site(&self) -> (&'static str, usize) {
        let ptr = self.owner_acquire_site.load(Ordering::Acquire);
        if ptr.is_null() {
            return ("<unknown>", 0);
        }
        // Each published pointer refers to a static caller location. Reading
        // it atomically keeps its file and line together even across unlock
        // and a concurrent acquisition at a different call site.
        let site = unsafe { &*ptr };
        (site.file(), site.line() as usize)
    }
}

fn assert_sleepable_lock_context(acquire_site: &'static Location<'static>) {
    assert_eq!(
        nucleus_core::util::lockdep::irq_context_depth(),
        0,
        "KernelWaitLock acquired from IRQ context at {}:{}",
        acquire_site.file(),
        acquire_site.line()
    );
    assert_eq!(
        nucleus_core::util::lockdep::held_spin_lock_depth(),
        0,
        "KernelWaitLock acquired while a tracked raw-spin lock is held at {}:{} class={:?}",
        acquire_site.file(),
        acquire_site.line(),
        nucleus_core::util::lockdep::current_lock_class(),
    );
}

fn wake_first_live_waiter(
    waiters: &RawSpinMutex<WaitQueue>,
    mut wake: impl FnMut(u64) -> bool,
) -> usize {
    wait_protocol::wake_first_live_waiter(|| waiters.lock().pop_front_to_freelist(), &mut wake)
}

impl<T: ?Sized, const CLASS: u8> Deref for KernelWaitGuard<'_, T, CLASS> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        unsafe { &*self.lock.value.get() }
    }
}

impl<T: ?Sized, const CLASS: u8> DerefMut for KernelWaitGuard<'_, T, CLASS> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T: ?Sized, const CLASS: u8> Drop for KernelWaitGuard<'_, T, CLASS> {
    fn drop(&mut self) {
        let has_waiters = self.lock.unlock();
        if let Some(external_raw) = self.external_raw.take() {
            drop(external_raw);
        } else if self.owner != 0 {
            nucleus_core::util::lockdep::release_sleepable_lock(self.owner as u64, CLASS);
        }
        if has_waiters {
            self.lock.wake_waiter();
        }
        maybe_report_lock_hold(
            "KernelWaitLock",
            core::any::type_name::<T>(),
            self.acquire_site,
            self.acquire_tsc,
        );
    }
}

fn read_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        unsafe { core::arch::x86_64::_rdtsc() }
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

#[cfg(rustos_lock_telemetry_enabled)]
fn maybe_report_lock_wait(
    kind: &str,
    type_name: &str,
    acquire_site: &'static Location<'static>,
    wait_start_tsc: u64,
    acquire_tsc: u64,
    spins: usize,
) {
    let wait_cycles = acquire_tsc.saturating_sub(wait_start_tsc);
    let threshold = lock_telemetry_warn_wait_cycles();
    if spins == 0 || wait_cycles < threshold {
        return;
    }
    crate::debug::println_fmt(format_args!(
        "lock-telemetry: wait kind={} type={} wait_cycles={} threshold={} spins={} wait_at={}:{} irq_enabled={} task={:?}",
        kind,
        type_name,
        wait_cycles,
        threshold,
        spins,
        acquire_site.file(),
        acquire_site.line(),
        interrupts::are_enabled(),
        crate::multitask::current_task_id(),
    ));
}

#[cfg(not(rustos_lock_telemetry_enabled))]
fn maybe_report_lock_wait(
    _kind: &str,
    _type_name: &str,
    _acquire_site: &'static Location<'static>,
    _wait_start_tsc: u64,
    _acquire_tsc: u64,
    _spins: usize,
) {
}

#[cfg(rustos_lock_telemetry_enabled)]
fn maybe_report_lock_hold(
    kind: &str,
    type_name: &str,
    acquire_site: &'static Location<'static>,
    acquire_tsc: u64,
) {
    let hold_cycles = read_tsc().saturating_sub(acquire_tsc);
    let threshold = lock_telemetry_warn_hold_cycles();
    if hold_cycles < threshold {
        return;
    }
    crate::debug::println_fmt(format_args!(
        "lock-telemetry: hold kind={} type={} hold_cycles={} threshold={} held_from={}:{} irq_enabled={} task={:?}",
        kind,
        type_name,
        hold_cycles,
        threshold,
        acquire_site.file(),
        acquire_site.line(),
        interrupts::are_enabled(),
        crate::multitask::current_task_id(),
    ));
}

#[cfg(not(rustos_lock_telemetry_enabled))]
fn maybe_report_lock_hold(
    _kind: &str,
    _type_name: &str,
    _acquire_site: &'static Location<'static>,
    _acquire_tsc: u64,
) {
}

#[cfg(rustos_lock_telemetry_enabled)]
fn lock_telemetry_warn_wait_cycles() -> u64 {
    option_env!("RUSTOS_LOCK_TELEMETRY_WARN_WAIT_CYCLES")
        .and_then(parse_u64)
        .unwrap_or(250_000)
}

#[cfg(rustos_lock_telemetry_enabled)]
fn lock_telemetry_warn_hold_cycles() -> u64 {
    option_env!("RUSTOS_LOCK_TELEMETRY_WARN_HOLD_CYCLES")
        .and_then(parse_u64)
        .unwrap_or(250_000)
}

#[cfg(rustos_lock_telemetry_enabled)]
fn parse_u64(value: &str) -> Option<u64> {
    let mut parsed = 0u64;
    for byte in value.as_bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        parsed = parsed
            .saturating_mul(10)
            .saturating_add(u64::from(*byte - b'0'));
    }
    Some(parsed)
}

fn can_block_current_task() -> bool {
    #[cfg(test)]
    {
        false
    }

    #[cfg(not(test))]
    {
        interrupts::are_enabled()
            && crate::multitask::is_initialized()
            && crate::multitask::current_task_id().is_some()
    }
}

fn current_lock_owner_token() -> usize {
    #[cfg(test)]
    {
        TEST_LOCK_OWNER.with(|owner| *owner)
    }

    #[cfg(not(test))]
    {
        crate::multitask::current_task_id()
            .map(|task_id| task_id.saturating_add(1) as usize)
            .unwrap_or(1)
    }
}

#[cfg(test)]
mod tests {
    use super::{RawSpinMutex, WaitQueue, wake_first_live_waiter};

    #[test]
    fn wait_lock_owner_site_is_published_and_cleared_as_one_location() {
        let lock = super::KernelWaitLock::<(), 0>::new(());
        let site = core::panic::Location::caller();
        lock.record_owner_metadata(1, site, 1);
        assert_eq!(
            lock.owner_acquire_site(),
            (site.file(), site.line() as usize)
        );
        lock.clear_owner();
        assert_eq!(lock.owner_acquire_site(), ("<unknown>", 0));
    }

    #[test]
    fn wait_lock_unlock_skips_retired_front_waiters() {
        let waiters = RawSpinMutex::new(WaitQueue::new());
        assert!(waiters.lock().push_unique(11));
        assert!(waiters.lock().push_unique(12));
        assert!(waiters.lock().push_unique(13));

        let mut attempted = [0_u64; 3];
        let mut count = 0usize;
        let stale = wake_first_live_waiter(&waiters, |task_id| {
            attempted[count] = task_id;
            count += 1;
            task_id == 13
        });

        assert_eq!(stale, 2);
        assert_eq!(&attempted[..count], &[11, 12, 13]);
        assert_eq!(waiters.lock().len, 0);
    }

    #[test]
    fn wait_lock_queue_scales_past_legacy_task_ceilings() {
        let waiters = RawSpinMutex::new(WaitQueue::new());
        for i in 1..=1500_u64 {
            assert!(waiters.lock().push_unique(i));
        }
        assert_eq!(waiters.lock().len, 1500);
        for i in 1..=1500_u64 {
            assert_eq!(waiters.lock().pop_front_to_freelist(), Some(i));
        }
        assert_eq!(waiters.lock().len, 0);
    }
}
