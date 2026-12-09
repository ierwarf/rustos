//! User-mode APC queue (`NtQueueApcThread*`) behind alertable waits.
//!
//! One lock-free pool of 256 slots is shared by all Windows threads. Queue
//! order among published APCs is by nonreused ticket; taking or discarding a
//! slot requires the exact ticket. The lock-free check lets an alertable wait
//! recheck under `WIN32_SYNC_WAITERS` without taking another lock.
//!
//! Only user APCs aimed at threads in the caller's process are supported.
//! Special user APCs, kernel APCs and timer/I/O completion routines are not.

mod pool;
pub(in crate::user::syscall::windows) use pool::Apc;
use pool::ApcPool;

const POOL: usize = 256;
static SLOTS: ApcPool<POOL> = ApcPool::new();
const STATUS_QUOTA_EXCEEDED: u64 = 0xc000_0044;

pub(in crate::user::syscall::windows) fn queue_then_notify(
    tid: u64,
    apc: Apc,
    is_alive: impl Fn(u64) -> bool,
    notify: impl FnOnce(),
) -> Result<(), u64> {
    if SLOTS.queue_then_notify(tid, apc, is_alive, notify) {
        Ok(())
    } else {
        Err(STATUS_QUOTA_EXCEEDED)
    }
}

/// Requeue during delivery on the target itself; no other waiter needs waking.
pub(in crate::user::syscall::windows) fn queue(
    tid: u64, apc: Apc, is_alive: impl Fn(u64) -> bool,
) -> Result<(), u64> {
    queue_then_notify(tid, apc, is_alive, || {})
}

pub(in crate::user::syscall::windows) fn has_pending(tid: u64) -> bool {
    SLOTS.has_pending(tid)
}

pub(in crate::user::syscall::windows) fn take(tid: u64) -> Option<Apc> {
    SLOTS.take(tid)
}

pub(in crate::user::syscall::windows) fn discard_thread(tid: u64) {
    SLOTS.discard_thread(tid);
}

/// Serializes tests that use the process-global pool: one of them fills it.
#[cfg(test)]
pub(in crate::user::syscall::windows) struct PoolTestGuard;

#[cfg(test)]
impl PoolTestGuard {
    pub(in crate::user::syscall::windows) fn acquire() -> Self {
        use core::sync::atomic::Ordering;
        while TEST_HELD
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

#[cfg(test)]
impl Drop for PoolTestGuard {
    fn drop(&mut self) {
        TEST_HELD.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
static TEST_HELD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
mod tests {
    use super::*;

    fn apc(func: u64) -> Apc {
        Apc { func, args: [func + 1, func + 2, func + 3] }
    }

    #[test]
    fn queue_order_per_thread_and_dead_thread_reclaim() {
        let _pool = PoolTestGuard::acquire();
        let tid = 9_000_001;
        assert!(!has_pending(tid));
        queue(tid, apc(0x10), |_| true).unwrap();
        queue(9_000_002, apc(0x99), |_| true).unwrap();
        queue(tid, apc(0x20), |_| true).unwrap();
        assert!(has_pending(tid));
        assert_eq!(take(tid), Some(apc(0x10)));
        assert_eq!(take(tid), Some(apc(0x20)));
        assert_eq!(take(tid), None);
        assert!(!has_pending(tid));
        assert!(has_pending(9_000_002), "another thread's APC is untouched");
        discard_thread(9_000_002);
        assert!(!has_pending(9_000_002));

        let live = 9_100_000;
        for index in 0..POOL as u64 {
            queue(9_100_001 + index, apc(index), |_| true).unwrap();
        }
        assert_eq!(queue(live, apc(0x1), |_| true), Err(STATUS_QUOTA_EXCEEDED));
        queue(live, apc(0x2), |tid| tid == live).unwrap();
        assert_eq!(take(live), Some(apc(0x2)));
        discard_thread(live);
    }
}
