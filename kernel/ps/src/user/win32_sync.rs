//! Shared NT synchronization objects (event, mutant, semaphore).
//!
//! - **Owner:** `kernel-ps` owns the object type and its lifetime; the Windows
//!   compat layer owns the wait/wake policy and the name registry.
//! - **Lifecycle:** one `Arc<Win32SyncObject>` is the object. Every handle
//!   record holds a strong reference, so `NtDuplicateObject`, fork/inheritance,
//!   exec retirement, process teardown and `NtClose` all keep the exact holder
//!   count with no explicit hook. The object dies with its last handle.
//! - **Concurrency:** the body fields are atomics only so the object can be
//!   shared without an interior lock. A multi-object wait must observe and
//!   consume several objects as one step, so every read-modify-write of a body
//!   is serialized by the compat sync lock (`WIN32_SYNC_WAITERS`); ordering
//!   inside that critical section is the lock's, hence `Relaxed`.
//! - **Forbidden:** the object holds no waiter list and takes no lock, so
//!   dropping a handle record from teardown or exec retirement never acquires
//!   one either.
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};

/// Unique for the life of the kernel; waiters name objects by this id.
static NEXT_OBJECT_ID: AtomicU64 = AtomicU64::new(1);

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
        Self::new(name, Win32SyncBody::IoCompletion { max_concurrency })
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
