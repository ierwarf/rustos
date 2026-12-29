//! Sleepable cursor ownership for a single local tmpfs open description.
//! Normal contention parks a scheduler task, not a CPU. No waiter-queue
//! lock may span allocation, a scheduler wake/commit, or user memory access.

#[cfg(test)]
extern crate std;

use alloc::collections::VecDeque;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::super::multitask;
#[cfg(not(test))]
use super::super::{LINUX_EINTR, LINUX_ENOMEM};

pub(super) struct TmpDirCursor {
    state: TrackedSpinLock<CursorState, { LockClass::CompatKernelVfsDirCursor as u8 }>,
}

struct CursorState {
    held: bool,
    waiters: VecDeque<u64>,
}

pub(super) struct TmpDirCursorGuard<'a> {
    cursor: &'a TmpDirCursor,
    owner: u64,
}

fn with_local_irqs_masked<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(rustos_boot_image)]
    {
        x86_64::instructions::interrupts::without_interrupts(f)
    }
    #[cfg(not(rustos_boot_image))]
    {
        f()
    }
}

enum Register {
    Acquired,
    Parked,
    Grow(usize),
}

impl CursorState {
    fn acquire_or_register(&mut self, task: u64, spare: &mut VecDeque<u64>) -> Register {
        if !self.held {
            self.held = true;
            return Register::Acquired;
        }
        if self.waiters.len() == self.waiters.capacity() {
            if spare.capacity() <= self.waiters.len() {
                return Register::Grow(self.waiters.len().saturating_mul(2).max(8));
            }
            // Already reserved by the caller outside the raw waiter lock.
            spare.append(&mut self.waiters);
            core::mem::swap(spare, &mut self.waiters);
        }
        self.waiters.push_back(task);
        Register::Parked
    }

    fn release_and_pop_first(&mut self) -> Option<u64> {
        debug_assert!(self.held);
        self.held = false;
        self.waiters.pop_front()
    }
}

impl TmpDirCursor {
    pub(super) const fn new() -> Self {
        Self {
            state: TrackedSpinLock::new(CursorState {
                held: false,
                waiters: VecDeque::new(),
            }),
        }
    }

    pub(super) fn lock(&self) -> Result<TmpDirCursorGuard<'_>, i64> {
        let owner = multitask::current_task_id()
            .map(|id| id.saturating_add(1))
            .unwrap_or(0);
        #[cfg(not(test))]
        let mut spare = VecDeque::new();
        loop {
            // Publish hold before taking the cursor gate so sibling teardown
            // never forcibly retires a holder and strands `state.held = true`.
            nucleus_core::util::lockdep::begin_sleepable_hold(owner);
            let acquired = with_local_irqs_masked(|| {
                let mut state = self.state.lock();
                if state.held {
                    false
                } else {
                    state.held = true;
                    true
                }
            });
            if acquired {
                return Ok(TmpDirCursorGuard { cursor: self, owner });
            }
            nucleus_core::util::lockdep::end_sleepable_hold(owner);

            #[cfg(test)]
            {
                // Host tests have no guest task identity. They still use the
                // same exclusion and release state for the cursor.
                std::thread::yield_now();
                continue;
            }
            #[cfg(not(test))]
            {
                let task = multitask::current_task_id().ok_or(LINUX_EINTR)?;
                if !multitask::arm_block_current_task() {
                    return Err(LINUX_EINTR);
                }
                nucleus_core::util::lockdep::begin_sleepable_hold(owner);
                let registration = with_local_irqs_masked(|| {
                    self.state.lock().acquire_or_register(task, &mut spare)
                });
                match registration {
                    Register::Acquired => {
                        let _ = multitask::cancel_block_current_task();
                        return Ok(TmpDirCursorGuard { cursor: self, owner });
                    }
                    Register::Grow(cap) => {
                        nucleus_core::util::lockdep::end_sleepable_hold(owner);
                        let _ = multitask::cancel_block_current_task();
                        spare.try_reserve_exact(cap).map_err(|_| LINUX_ENOMEM)?;
                    }
                    Register::Parked => {
                        nucleus_core::util::lockdep::end_sleepable_hold(owner);
                        // The owner either saw the registration and issued a
                        // wake (which also cancels a merely armed wait), or
                        // still owns the gate and must wake when releasing it.
                        let result = multitask::commit_block_current_task_and_yield();
                        // Remove a registration after a signal/spurious wake;
                        // a true handoff has already removed it in Drop.
                        with_local_irqs_masked(|| {
                            self.state.lock().waiters.retain(|&id| id != task);
                        });
                        if result.is_none() {
                            let _ = multitask::cancel_block_current_task();
                            return Err(LINUX_EINTR);
                        }
                    }
                }
            }
        }
    }
}

impl Drop for TmpDirCursorGuard<'_> {
    fn drop(&mut self) {
        let mut next = with_local_irqs_masked(|| self.cursor.state.lock().release_and_pop_first());
        nucleus_core::util::lockdep::end_sleepable_hold(self.owner);
        // Wake one live waiter at a time (skipping retired tasks) instead of
        // thundering-herding every queued waiter and dropping the VecDeque buffer.
        while let Some(task) = next {
            if multitask::wake_task(task) {
                return;
            }
            next = with_local_irqs_masked(|| self.cursor.state.lock().waiters.pop_front());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmpfs_getdents_wait_queue_rechecks_unlocked_state_before_enqueue() {
        let mut q = CursorState {
            held: true,
            waiters: VecDeque::new(),
        };
        let mut spare = VecDeque::new();
        let Register::Grow(cap) = q.acquire_or_register(10, &mut spare) else {
            panic!()
        };
        assert_eq!(cap, 8);
        assert_eq!(q.release_and_pop_first(), None);
        assert!(matches!(
            q.acquire_or_register(10, &mut spare),
            Register::Acquired
        ));
        assert_eq!(q.release_and_pop_first(), None);

        assert!(matches!(
            q.acquire_or_register(10, &mut spare),
            Register::Acquired
        ));
        spare.reserve_exact(8);
        assert!(matches!(
            q.acquire_or_register(10, &mut spare),
            Register::Parked
        ));
        assert!(matches!(
            q.acquire_or_register(11, &mut spare),
            Register::Parked
        ));
        assert_eq!(q.release_and_pop_first(), Some(10));
        assert_eq!(q.waiters.pop_front(), Some(11));
        assert!(q.waiters.is_empty());
        assert!(q.waiters.capacity() >= 8);
    }
}
