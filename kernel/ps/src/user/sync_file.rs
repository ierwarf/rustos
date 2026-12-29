//! Linux `sync_file` open description.
//!
//! Supports both immutable pre-completed points and pending GPU RPC fences
//! whose real status is polled/waited through a [`FenceSource`]. Descriptor
//! transfer retains this exact object.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::local_wait::{
    self, LocalDescription, LocalReadiness, LocalRelease, LocalReleaseEffects, LocalWaitable,
};
use super::page_lease::PageLease;
use crate::user::linux as linux_abi;

static ACTIVE_DYNAMIC_SYNC_FILES: AtomicUsize = AtomicUsize::new(0);

/// Fast O(1) check used by `poll`/`epoll_wait` to decide whether to arm GPU
/// fence IRQ wakeups.
pub fn has_dynamic_sync_files() -> bool {
    ACTIVE_DYNAMIC_SYNC_FILES.load(Ordering::Acquire) != 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceState {
    Pending,
    Signaled { timestamp_ns: u64 },
    Failed { errno: i32 },
}

/// Combines two fence states so failure dominates pending and signaled takes
/// the latest completion timestamp.
pub fn combine_fence_states(first: FenceState, second: FenceState) -> FenceState {
    match (first, second) {
        (FenceState::Failed { errno }, _) | (_, FenceState::Failed { errno }) => {
            FenceState::Failed { errno }
        }
        (FenceState::Pending, _) | (_, FenceState::Pending) => FenceState::Pending,
        (
            FenceState::Signaled { timestamp_ns: a },
            FenceState::Signaled { timestamp_ns: b },
        ) => FenceState::Signaled {
            timestamp_ns: a.max(b),
        },
    }
}

/// Provider backing for a pending `sync_file` descriptor.
pub trait FenceSource: Send + Sync {
    fn poll_state(&self) -> FenceState;
    fn wait_state(&self) -> FenceState;
}

enum SyncFileBacking {
    Completed { timestamp_ns: u64 },
    Dynamic(Arc<dyn FenceSource>),
}

struct SyncFileObject {
    description: LocalDescription,
    _lease: PageLease,
    name: [u8; 32],
    backing: SyncFileBacking,
}

impl SyncFileObject {
    fn poll_state(&self) -> FenceState {
        match &self.backing {
            SyncFileBacking::Completed { timestamp_ns } => FenceState::Signaled {
                timestamp_ns: *timestamp_ns,
            },
            SyncFileBacking::Dynamic(source) => source.poll_state(),
        }
    }

    fn wait_state(&self) -> FenceState {
        match &self.backing {
            SyncFileBacking::Completed { timestamp_ns } => FenceState::Signaled {
                timestamp_ns: *timestamp_ns,
            },
            SyncFileBacking::Dynamic(source) => source.wait_state(),
        }
    }

    fn is_dynamic(&self) -> bool {
        matches!(self.backing, SyncFileBacking::Dynamic(_))
    }
}

impl LocalWaitable for SyncFileObject {
    fn readiness(&self) -> Option<LocalReadiness> {
        if self.description.is_closed() {
            return None;
        }
        let readiness = match self.poll_state() {
            FenceState::Pending => LocalReadiness::uniform(0, 1).with_pending_fence(),
            FenceState::Signaled { .. } => LocalReadiness::uniform(linux_abi::EPOLLIN, 2),
            FenceState::Failed { .. } => {
                LocalReadiness::uniform(linux_abi::EPOLLIN | linux_abi::EPOLLERR, 2)
            }
        };
        Some(readiness)
    }
}

impl Drop for SyncFileObject {
    /// Safety net for a handle dropped without a final descriptor release.
    /// Normal paths must call `release_descriptor_reference_effects` or
    /// `release_descriptor_reference` so epoll purge runs outside all locks.
    fn drop(&mut self) {
        if self.is_dynamic() {
            ACTIVE_DYNAMIC_SYNC_FILES.fetch_sub(1, Ordering::Release);
        }
        if !self.description.is_closed() {
            local_wait::unregister(self.description.token());
        }
    }
}

#[derive(Clone)]
pub struct SyncFileHandle(Arc<SyncFileObject>);

impl SyncFileHandle {
    pub fn completed(
        mut name: [u8; 32],
        timestamp_ns: u64,
        charge_group: Option<usize>,
    ) -> Option<Self> {
        name[31] = 0;
        let lease = PageLease::acquire(charge_group, 1)?;
        let token = local_wait::allocate_token()?;
        let object = Arc::new(SyncFileObject {
            description: LocalDescription::new(token, false),
            _lease: lease,
            name,
            backing: SyncFileBacking::Completed { timestamp_ns },
        });
        let waitable: Arc<dyn LocalWaitable> = object.clone();
        local_wait::register(token, Arc::downgrade(&waitable)).then_some(Self(object))
    }

    pub fn pending(
        mut name: [u8; 32],
        source: Arc<dyn FenceSource>,
        charge_group: Option<usize>,
    ) -> Option<Self> {
        name[31] = 0;
        let lease = PageLease::acquire(charge_group, 1)?;
        let token = local_wait::allocate_token()?;
        ACTIVE_DYNAMIC_SYNC_FILES.fetch_add(1, Ordering::Release);
        let object = Arc::new(SyncFileObject {
            description: LocalDescription::new(token, false),
            _lease: lease,
            name,
            backing: SyncFileBacking::Dynamic(source),
        });
        let waitable: Arc<dyn LocalWaitable> = object.clone();
        local_wait::register(token, Arc::downgrade(&waitable)).then_some(Self(object))
    }

    pub fn token_id(&self) -> u64 {
        self.0.description.token()
    }

    pub fn name(&self) -> [u8; 32] {
        self.0.name
    }

    pub fn poll_state(&self) -> FenceState {
        self.0.poll_state()
    }

    pub fn wait_state(&self) -> FenceState {
        self.0.wait_state()
    }

    pub fn timestamp_ns(&self) -> u64 {
        match self.0.poll_state() {
            FenceState::Signaled { timestamp_ns } => timestamp_ns,
            FenceState::Pending | FenceState::Failed { .. } => 0,
        }
    }

    pub fn status_flags(&self) -> u64 {
        linux_abi::O_RDWR
            | if self.0.description.nonblocking() {
                linux_abi::O_NONBLOCK
            } else {
                0
            }
    }

    pub fn set_nonblocking(&self, value: bool) {
        self.0.description.set_nonblocking(value);
    }

    pub fn mark_epoll_registered(&self) {
        self.0.description.mark_epoll_registered();
    }

    pub fn epoll_registered(&self) -> bool {
        self.0.description.epoll_registered()
    }

    pub fn try_acquire_descriptor_reference(&self) -> bool {
        self.0.description.try_acquire()
    }

    pub fn release_descriptor_reference(&self) -> LocalRelease {
        let last = self.0.description.release();
        if last {
            local_wait::unregister(self.token_id());
        }
        LocalRelease { last, wake: None }
    }

    pub fn release_descriptor_reference_effects(&self) -> LocalReleaseEffects {
        LocalReleaseEffects::from_local_release(
            self.release_descriptor_reference(),
            self.epoll_registered(),
            self.token_id(),
        )
    }
}

impl core::fmt::Debug for SyncFileHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncFileHandle")
            .field("token", &self.token_id())
            .finish()
    }
}

impl PartialEq for SyncFileHandle {
    fn eq(&self, other: &Self) -> bool {
        self.token_id() == other.token_id()
    }
}

impl Eq for SyncFileHandle {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicated_completed_fence_stays_readable_and_keeps_its_timestamp() {
        let fence = SyncFileHandle::completed([b'x'; 32], 17, None).unwrap();
        let descriptor = crate::user::handles::KernelHandle::SyncFile(fence.clone());
        assert!(
            descriptor
                .supports_descriptor_transfer(descriptor.default_rights(fence.status_flags()))
        );
        assert!(fence.try_acquire_descriptor_reference());
        let duplicate = fence.clone();
        assert!(!fence.release_descriptor_reference().last);
        assert_eq!(
            local_wait::readiness_of(duplicate.token_id())
                .unwrap()
                .events,
            linux_abi::EPOLLIN
        );
        assert!(!local_wait::readiness_of(duplicate.token_id()).unwrap().pending_fence);
        assert_eq!(duplicate.timestamp_ns(), 17);
        assert_eq!(duplicate.name()[31], 0);
        assert!(duplicate.release_descriptor_reference().last);
        assert!(local_wait::readiness_of(duplicate.token_id()).is_none());
        assert!(!duplicate.try_acquire_descriptor_reference());
    }

    #[test]
    fn dynamic_sync_file_reports_pending_fence_only_while_pending() {
        struct ToggleFence(core::sync::atomic::AtomicU8);
        impl FenceSource for ToggleFence {
            fn poll_state(&self) -> FenceState {
                match self.0.load(Ordering::Acquire) {
                    0 => FenceState::Pending,
                    1 => FenceState::Signaled { timestamp_ns: 99 },
                    _ => FenceState::Failed { errno: 5 },
                }
            }
            fn wait_state(&self) -> FenceState {
                self.poll_state()
            }
        }

        let source = Arc::new(ToggleFence(core::sync::atomic::AtomicU8::new(0)));
        let fence = SyncFileHandle::pending([b'd'; 32], source.clone(), None).unwrap();
        let pending = local_wait::readiness_of(fence.token_id()).unwrap();
        assert_eq!(pending.events, 0);
        assert!(pending.pending_fence);

        source.0.store(1, Ordering::Release);
        let signaled = local_wait::readiness_of(fence.token_id()).unwrap();
        assert_eq!(signaled.events, linux_abi::EPOLLIN);
        assert!(!signaled.pending_fence);

        source.0.store(2, Ordering::Release);
        let failed = local_wait::readiness_of(fence.token_id()).unwrap();
        assert_eq!(failed.events, linux_abi::EPOLLIN | linux_abi::EPOLLERR);
        assert!(!failed.pending_fence);

        assert!(fence.release_descriptor_reference().last);
    }
}
