//! Shared NT synchronization objects (event, mutant, semaphore).
//!
//! - **Owner:** `kernel-ps` owns the object type and its lifetime; the Windows
//!   compat layer owns the wait/wake policy and the name registry.
//! - **Lifecycle:** one `Arc<Win32SyncObject>` is the object. Every handle
//!   record holds a strong reference, so `NtDuplicateObject`, fork/inheritance,
//!   exec retirement, process teardown and `NtClose` all keep the exact holder
//!   count with no explicit hook. The object dies with its last handle.
//! - **Concurrency:** signal-state writes for multi-object waits are serialized
//!   by the compat sync lock (`WIN32_SYNC_WAITERS`), hence `Relaxed` body atomics.
//!   IOCP packet custody is independent: each port has one queue lock, always
//!   released before compat registers or wakes a waiter.
//! - **Teardown:** no waiter list or global packet registry is owned here.
//!   Dropping the last handle frees its queued packets without acquiring a
//!   wait or packet-queue lock.
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

/// Unique for the life of the kernel; waiters name objects by this id.
static NEXT_OBJECT_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32IoCompletionPacket {
    pub key: u64,
    pub apc_ctx: u64,
    pub status: i32,
    pub info: u64,
}

pub struct Win32IoCompletionQueue {
    packets: TrackedSpinLock<VecDeque<Win32IoCompletionPacket>, { LockClass::CompatWaitset as u8 }>,
}

impl core::fmt::Debug for Win32IoCompletionQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Debug formatting may be called from a handle or wait critical section.
        f.debug_struct("Win32IoCompletionQueue").finish_non_exhaustive()
    }
}

impl Win32IoCompletionQueue {
    const fn new() -> Self {
        Self {
            packets: TrackedSpinLock::new(VecDeque::new()),
        }
    }

    pub fn push(&self, packet: Win32IoCompletionPacket) {
        self.packets.lock().push_back(packet);
    }

    pub fn pop_batch(&self, max: usize) -> Vec<Win32IoCompletionPacket> {
        if max == 0 {
            return Vec::new();
        }
        let mut packets = self.packets.lock();
        let count = packets.len().min(max);
        packets.drain(..count).collect()
    }

    /// Restore an undelivered prefix ahead of packets posted after the dequeue.
    pub fn requeue_front(&self, prefix: &[Win32IoCompletionPacket]) {
        let mut packets = self.packets.lock();
        for packet in prefix.iter().rev() {
            packets.push_front(*packet);
        }
    }

    pub fn depth(&self) -> u32 {
        self.packets.lock().len().min(u32::MAX as usize) as u32
    }
}

#[derive(Debug)]
pub enum Win32SyncBody {
    Event {
        manual_reset: bool,
        signaled: AtomicBool,
    },
    Mutant {
        /// Owning thread id, `0` when unowned.
        owner_tid: AtomicU64,
        recursion: AtomicU32,
        abandoned: AtomicBool,
    },
    Semaphore {
        max_count: i32,
        count: AtomicI32,
    },
    IoCompletion {
        max_concurrency: u32,
        queue: Win32IoCompletionQueue,
    },
    /// A waitable timer. Its signal state is derived from `due_ns`, so no
    /// kernel timer callback is needed: a waiter observes it lazily and the
    /// wait loop sleeps until the earliest armed `due_ns` of its objects.
    Timer {
        /// `NotificationTimer` (stays signaled) rather than `SynchronizationTimer`.
        manual_reset: bool,
        fired: AtomicBool,
        /// Absolute monotonic nanoseconds of the next expiry; `0` when disarmed.
        due_ns: AtomicU64,
        /// Repeat period in nanoseconds; `0` for a one-shot timer.
        period_ns: AtomicU64,
    },
}

#[derive(Debug)]
pub struct Win32SyncObject {
    id: u64,
    name: Option<String>,
    body: Win32SyncBody,
}

impl PartialEq for Win32SyncObject {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Win32SyncObject {}

impl Win32SyncObject {
    fn new(name: Option<String>, body: Win32SyncBody) -> Arc<Self> {
        Arc::new(Self {
            // ORDERING: Relaxed; only uniqueness is required.
            id: NEXT_OBJECT_ID.fetch_add(1, Ordering::Relaxed),
            name,
            body,
        })
    }

    pub fn event(name: Option<String>, manual_reset: bool, signaled: bool) -> Arc<Self> {
        Self::new(
            name,
            Win32SyncBody::Event {
                manual_reset,
                signaled: AtomicBool::new(signaled),
            },
        )
    }

    pub fn mutant(name: Option<String>, owner_tid: Option<u64>) -> Arc<Self> {
        Self::new(
            name,
            Win32SyncBody::Mutant {
                owner_tid: AtomicU64::new(owner_tid.unwrap_or(0)),
                recursion: AtomicU32::new(u32::from(owner_tid.is_some())),
                abandoned: AtomicBool::new(false),
            },
        )
    }

    pub fn semaphore(name: Option<String>, count: i32, max_count: i32) -> Arc<Self> {
        Self::new(
            name,
            Win32SyncBody::Semaphore {
                max_count,
                count: AtomicI32::new(count),
            },
        )
    }

    pub fn io_completion(name: Option<String>, max_concurrency: u32) -> Arc<Self> {
        Self::new(
            name,
            Win32SyncBody::IoCompletion {
                max_concurrency,
                queue: Win32IoCompletionQueue::new(),
            },
        )
    }

    pub fn completion_queue(&self) -> Option<&Win32IoCompletionQueue> {
        match &self.body {
            Win32SyncBody::IoCompletion { queue, .. } => Some(queue),
            _ => None,
        }
    }

    pub fn timer(name: Option<String>, manual_reset: bool) -> Arc<Self> {
        Self::new(
            name,
            Win32SyncBody::Timer {
                manual_reset,
                fired: AtomicBool::new(false),
                due_ns: AtomicU64::new(0),
                period_ns: AtomicU64::new(0),
            },
        )
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn body(&self) -> &Win32SyncBody {
        &self.body
    }
}

/// One handle of one process to a shared sync object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32SyncHandle {
    pub handle: u64,
    pub object: Arc<Win32SyncObject>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_ports_share_packets_but_unrelated_ports_have_no_queue_dependency() {
        let port = Win32SyncObject::io_completion(None, 0);
        let duplicate = port.clone();
        let other = Win32SyncObject::io_completion(None, 0);
        let packet = Win32IoCompletionPacket {
            key: 7,
            apc_ctx: 8,
            status: 9,
            info: 10,
        };
        port.completion_queue().unwrap().push(packet);
        assert_eq!(other.completion_queue().unwrap().depth(), 0);
        drop(port);
        assert!(duplicate.completion_queue().unwrap().pop_batch(0).is_empty());
        assert_eq!(duplicate.completion_queue().unwrap().pop_batch(2), [packet]);
    }

    #[test]
    fn a_handle_clone_shares_the_object_and_the_last_drop_frees_it() {
        let object = Win32SyncObject::event(None, true, false);
        let weak = Arc::downgrade(&object);
        let first = Win32SyncHandle { handle: 1, object };
        let second = first.clone();
        assert!(Arc::ptr_eq(&first.object, &second.object));
        assert_eq!(first, second.clone());
        drop(first);
        assert!(weak.upgrade().is_some(), "a duplicate keeps the object alive");
        drop(second);
        assert!(weak.upgrade().is_none(), "the last handle frees the object");
    }

    #[test]
    fn ids_are_unique_and_a_new_mutant_records_its_creator() {
        let a = Win32SyncObject::mutant(None, Some(7));
        let b = Win32SyncObject::mutant(None, None);
        assert_ne!(a.id(), b.id());
        let Win32SyncBody::Mutant { owner_tid, recursion, .. } = a.body() else {
            panic!("mutant body");
        };
        assert_eq!(owner_tid.load(Ordering::Relaxed), 7);
        assert_eq!(recursion.load(Ordering::Relaxed), 1);
        let Win32SyncBody::Mutant { owner_tid, recursion, .. } = b.body() else {
            panic!("mutant body");
        };
        assert_eq!(owner_tid.load(Ordering::Relaxed), 0);
        assert_eq!(recursion.load(Ordering::Relaxed), 0);
    }
}
