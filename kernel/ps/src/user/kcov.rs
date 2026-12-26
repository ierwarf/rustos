//! Per-task kernel code-coverage (KCOV) handle and lifecycle.
//!
//! - **Owner:** `kernel-ps` owns `KcovHandle`, its sealed `MemfdHandle` backing
//!   buffer, and per-task attachment (`Task::kcov_view`).
//! - **Boundary:** Linux `KCOV_INIT_TRACE64`, `KCOV_ENABLE`, `KCOV_DISABLE`
//!   parameters are untrusted until mode, size, and single-owner checks pass.
//! - **Lifecycle:** `new` -> `init_trace` (allocates & seals `MemfdHandle`) ->
//!   `enable` (attaches to current task & CPU slot) -> `disable` / `detach` /
//!   `Drop` (clears task & every CPU slot and drains `in_trace` before freeing
//!   pages).
//! - **Concurrency:** `KcovInner::state` (`LocalFdObject` leaf) serializes
//!   init/enable/disable transitions on one handle; `deactivate_view` drains
//!   every CPU outside the lock before dropping `KcovBuffer`.
//! - **Failure:** invalid sizes, double-init, foreign disable, unsupported
//!   modes, and busy tasks return typed `KcovError` without mutating state.
//! - **Forbidden:** no buffer reallocation/shrink after init, no freeing
//!   backing frames before `nucleus_core::kcov::deactivate_view` completes.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(rustos_kcov)]
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use nucleus_core::kcov::{self, KcovBufferView};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use crate::user::linux as linux_abi;
use crate::user::memfd::{MemfdError, MemfdHandle};

pub const KCOV_INIT_TRACE64: u64 = 0x8008_6301;
pub const KCOV_ENABLE: u64 = 0x6364;
pub const KCOV_DISABLE: u64 = 0x6365;
pub const KCOV_TRACE_PC: u64 = 0;

/// Maximum trace buffer entries (`1 Mi * 8 = 8 MiB`, covering Syzkaller's `kCoverSize` and `kExtraCoverSize`).
pub const KCOV_MAX_ENTRIES: u64 = 1024 << 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KcovError {
    Invalid,
    Busy,
    Unsupported,
    NoMemory,
}

impl From<MemfdError> for KcovError {
    fn from(err: MemfdError) -> Self {
        match err {
            MemfdError::NoMemory => Self::NoMemory,
            MemfdError::Busy => Self::Busy,
            MemfdError::InvalidArgument => Self::Invalid,
            MemfdError::PermissionDenied => Self::Invalid,
        }
    }
}

struct KcovBuffer {
    memfd: MemfdHandle,
    _pages: Box<[u64]>,
    view: Box<KcovBufferView>,
}

impl KcovBuffer {
    fn view_ptr(&self) -> *mut KcovBufferView {
        (&*self.view) as *const KcovBufferView as *mut KcovBufferView
    }
}

impl Drop for KcovBuffer {
    fn drop(&mut self) {
        // Guarantee no CPU is writing into `_pages` / `memfd` before they drop.
        kcov::deactivate_view(self.view_ptr());
    }
}

// SAFETY: `KcovBuffer` owns `Arc`-backed `MemfdHandle` frames that stay sealed
// for its entire lifetime, and `Drop` drains every CPU via `deactivate_view`.
unsafe impl Send for KcovBuffer {}
unsafe impl Sync for KcovBuffer {}

struct KcovState {
    buffer: Option<KcovBuffer>,
    /// Slot of the task currently enabled on this handle, if any.
    attached_slot: Option<usize>,
}

impl core::fmt::Debug for KcovState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KcovState")
            .field("initialized", &self.buffer.is_some())
            .field("attached_slot", &self.attached_slot)
            .finish()
    }
}

static NEXT_KCOV_TOKEN_ID: AtomicU64 = AtomicU64::new(1);

struct KcovInner {
    token_id: u64,
    state: TrackedSpinLock<KcovState, { LockClass::LocalFdObject as u8 }>,
}

impl core::fmt::Debug for KcovInner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KcovInner").finish()
    }
}

impl Drop for KcovInner {
    fn drop(&mut self) {
        // Attached tasks hold an `Arc<KcovInner>` in `Task::kcov_owner` until
        // `disable()` or `detach_current_task()` finishes, so `Drop` only runs
        // once no task or CPU can observe this buffer.
        debug_assert!(self.state.get_mut().attached_slot.is_none());
    }
}

#[derive(Clone, Debug)]
pub struct KcovHandle {
    inner: Arc<KcovInner>,
}

impl Default for KcovHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl KcovHandle {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(KcovInner {
                token_id: NEXT_KCOV_TOKEN_ID.fetch_add(1, Ordering::Relaxed),
                state: TrackedSpinLock::new(KcovState {
                    buffer: None,
                    attached_slot: None,
                }),
            }),
        }
    }

    pub fn token_id(&self) -> u64 {
        self.inner.token_id
    }

    pub fn memfd(&self) -> Option<MemfdHandle> {
        self.inner
            .state
            .lock()
            .buffer
            .as_ref()
            .map(|buf| buf.memfd.clone())
    }

    pub fn init_trace(&self, entries: u64, charge_group: Option<usize>) -> Result<(), KcovError> {
        if !(2..=KCOV_MAX_ENTRIES).contains(&entries) {
            return Err(KcovError::Invalid);
        }
        let byte_len = entries
            .checked_mul(8)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or(KcovError::Invalid)?;
        if self.inner.state.lock().buffer.is_some() {
            return Err(KcovError::Invalid);
        }
        let memfd = MemfdHandle::new(String::from("kcov"), true, charge_group);
        memfd.truncate(byte_len)?;
        memfd.add_seals(
            (linux_abi::F_SEAL_SEAL | linux_abi::F_SEAL_SHRINK | linux_abi::F_SEAL_GROW) as u32,
        )?;
        let pages: Vec<u64> = memfd.frame_virt_addrs();
        let expected_pages = byte_len.div_ceil(4096);
        #[cfg(not(test))]
        if pages.len() < expected_pages {
            return Err(KcovError::NoMemory);
        }
        #[cfg(test)]
        let _ = expected_pages;
        let pages_box = pages.into_boxed_slice();
        let view = Box::new(KcovBufferView {
            pages_ptr: pages_box.as_ptr(),
            max_entries: entries,
        });
        #[cfg_attr(not(rustos_kcov), allow(unused_mut))]
        let mut state = self.inner.state.lock();
        if state.buffer.is_some() {
            return Err(KcovError::Invalid);
        }
        state.buffer = Some(KcovBuffer {
            memfd,
            _pages: pages_box,
            view,
        });
        Ok(())
    }

    pub fn enable(&self, mode: u64) -> Result<(), KcovError> {
        if mode != KCOV_TRACE_PC {
            return Err(KcovError::Unsupported);
        }
        let Some(slot) = crate::multitask::current_cpu_task_slot() else {
            return Err(KcovError::Invalid);
        };
        #[cfg_attr(not(rustos_kcov), allow(unused_mut))]
        let mut state = self.inner.state.lock();
        if state.attached_slot.is_some() {
            return Err(KcovError::Busy);
        }
        let Some(buffer) = state.buffer.as_ref() else {
            return Err(KcovError::Invalid);
        };
        let view_ptr = buffer.view_ptr();
        #[cfg(rustos_kcov)]
        {
            let Some((kcov_view, kcov_owner)) = crate::multitask::kcov_slots_for_task(slot) else {
                return Err(KcovError::Invalid);
            };
            if kcov_view
                .compare_exchange(
                    ptr::null_mut(),
                    view_ptr,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return Err(KcovError::Busy);
            }
            // Pin `self.inner` on the task so `close(fd)` while attached keeps
            // `KcovBuffer` alive until `disable()` or `detach_current_task()`.
            let prev_owner =
                kcov_owner.swap(Arc::into_raw(self.inner.clone()) as *mut (), Ordering::AcqRel);
            debug_assert!(prev_owner.is_null());
            state.attached_slot = Some(slot);
            drop(state);
            kcov::note_enabled();
            #[cfg(not(test))]
            x86_64::instructions::interrupts::without_interrupts(|| {
                let cpu = nucleus_core::util::lockdep::current_cpu_index();
                kcov::set_cpu_view(cpu, view_ptr);
            });
            #[cfg(test)]
            {
                let cpu = nucleus_core::util::lockdep::current_cpu_index();
                kcov::set_cpu_view(cpu, view_ptr);
            }
            Ok(())
        }
        #[cfg(not(rustos_kcov))]
        {
            let _ = (slot, view_ptr);
            Err(KcovError::Unsupported)
        }
    }

    pub fn disable(&self) -> Result<(), KcovError> {
        let Some(slot) = crate::multitask::current_cpu_task_slot() else {
            return Err(KcovError::Invalid);
        };
        if !self.detach_for_slot(slot) {
            return Err(KcovError::Invalid);
        }
        Ok(())
    }

    /// Detaches this handle if it is currently attached to `slot`.
    /// Returns `true` when this call performed the single active->detached transition.
    fn detach_for_slot(&self, slot: usize) -> bool {
        #[cfg(rustos_kcov)]
        {
            let view_ptr = {
                let mut state = self.inner.state.lock();
                if state.attached_slot != Some(slot) {
                    return false;
                }
                state.attached_slot = None;
                state
                    .buffer
                    .as_ref()
                    .map_or(ptr::null_mut(), KcovBuffer::view_ptr)
            };
            let mut released_owner = ptr::null_mut();
            let mut cleared_view = false;
            if let Some((kcov_view, kcov_owner)) = crate::multitask::kcov_slots_for_task(slot) {
                cleared_view = kcov_view
                    .compare_exchange(
                        view_ptr,
                        ptr::null_mut(),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok();
                if cleared_view {
                    released_owner = kcov_owner.swap(ptr::null_mut(), Ordering::AcqRel);
                }
            }
            kcov::deactivate_view(view_ptr);
            if cleared_view {
                kcov::note_disabled();
            }
            if !released_owner.is_null() {
                // SAFETY: single-winner transfer paired with `Arc::into_raw` in `enable()`.
                // Deactivation completed above, so no CPU or task still reads this view.
                unsafe {
                    drop(Arc::from_raw(released_owner as *const KcovInner));
                }
            }
            true
        }
        #[cfg(not(rustos_kcov))]
        {
            let _ = slot;
            false
        }
    }
}

/// Clears any KCOV attachment owned by `slot` (sibling quiesce or slot reclaim).
/// Uses a single-winner `kcov_owner.swap(null)` so concurrent callers can never
/// double-free the pinned `Arc<KcovInner>` or double-decrement `KCOV_GLOBAL_ENABLED`.
#[cfg(rustos_kcov)]
pub(crate) fn detach_task_slot(slot: usize) {
    let Some((kcov_view, kcov_owner)) = crate::multitask::kcov_slots_for_task(slot) else {
        return;
    };
    let owner_ptr = kcov_owner.swap(ptr::null_mut(), Ordering::AcqRel);
    if owner_ptr.is_null() {
        return;
    }
    // SAFETY: single-winner transfer paired with `Arc::into_raw` in `enable()`.
    let handle = KcovHandle {
        inner: unsafe { Arc::from_raw(owner_ptr as *const KcovInner) },
    };
    let view_ptr = {
        let mut state = handle.inner.state.lock();
        if state.attached_slot != Some(slot) {
            return;
        }
        state.attached_slot = None;
        state
            .buffer
            .as_ref()
            .map_or(ptr::null_mut(), KcovBuffer::view_ptr)
    };
    let cleared_view = kcov_view
        .compare_exchange(
            view_ptr,
            ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_ok();
    kcov::deactivate_view(view_ptr);
    if cleared_view {
        kcov::note_disabled();
    }
}

/// Clears any KCOV attachment owned by the currently exiting task.
pub fn detach_current_task() {
    #[cfg(rustos_kcov)]
    {
        if !kcov::is_globally_enabled() {
            return;
        }
        let Some(slot) = crate::multitask::current_cpu_task_slot() else {
            return;
        };
        detach_task_slot(slot);
    }
}

/// Updates `KCOV_CPU_SLOTS[cpu]` to match the incoming task after a context switch.
#[cfg(rustos_kcov)]
#[inline]
pub(crate) fn sync_current_cpu(cpu: usize) {
    if !kcov::is_globally_enabled() {
        kcov::set_cpu_view(cpu, ptr::null_mut());
        return;
    }
    let view = crate::multitask::current_cpu_task_slot()
        .and_then(crate::multitask::kcov_view_for_slot)
        .map_or(ptr::null_mut(), |slot| slot.load(Ordering::Acquire));
    kcov::set_cpu_view(cpu, view);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kcov_init_seals_backing_memfd_and_rejects_invalid_or_double_init() {
        let handle = KcovHandle::new();
        assert!(handle.memfd().is_none());
        assert_eq!(handle.init_trace(0, None), Err(KcovError::Invalid));
        assert_eq!(handle.init_trace(1, None), Err(KcovError::Invalid));
        assert_eq!(
            handle.init_trace(KCOV_MAX_ENTRIES + 1, None),
            Err(KcovError::Invalid)
        );
        assert_eq!(handle.init_trace(64, None), Ok(()));
        let memfd = handle.memfd().expect("initialized kcov memfd");
        assert_eq!(
            memfd.seals()
                & (linux_abi::F_SEAL_SEAL | linux_abi::F_SEAL_SHRINK | linux_abi::F_SEAL_GROW)
                    as u32,
            (linux_abi::F_SEAL_SEAL | linux_abi::F_SEAL_SHRINK | linux_abi::F_SEAL_GROW) as u32
        );
        assert_eq!(handle.init_trace(64, None), Err(KcovError::Invalid));
        assert_eq!(handle.enable(1), Err(KcovError::Unsupported));
    }
}
