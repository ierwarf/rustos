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
#[cfg(rustos_kcov)]
use alloc::sync::Weak;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(rustos_kcov)]
use core::ptr;
#[cfg(rustos_kcov)]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use nucleus_core::kcov::{self, KcovBufferView};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use crate::user::linux as linux_abi;
use crate::user::memfd::{MemfdError, MemfdHandle};

pub const KCOV_INIT_TRACE64: u64 = 0x8008_6301;
pub const KCOV_ENABLE: u64 = 0x6364;
pub const KCOV_DISABLE: u64 = 0x6365;
pub const KCOV_RESET_TRACE: u64 = 0x6368;
pub const KCOV_TRACE_PC: u64 = kcov::KCOV_MODE_TRACE_PC;
pub const KCOV_TRACE_CMP: u64 = kcov::KCOV_MODE_TRACE_CMP;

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

#[cfg(rustos_kcov)]
static ACTIVE_KCOV_BY_TASK: TrackedSpinLock<
    Vec<(u64, Weak<KcovInner>)>,
    { LockClass::LocalFdObject as u8 },
> = TrackedSpinLock::new(Vec::new());

struct KcovInner {
    token_id: u64,
    #[cfg(rustos_kcov)]
    active: AtomicBool,
    proxy_count: AtomicU32,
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
                #[cfg(rustos_kcov)]
                active: AtomicBool::new(false),
                proxy_count: AtomicU32::new(0),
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
        memfd.ensure_backed(byte_len)?;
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
            mode: AtomicU64::new(KCOV_TRACE_PC),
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
        if mode != KCOV_TRACE_PC && mode != KCOV_TRACE_CMP {
            return Err(KcovError::Unsupported);
        }
        let Some(slot) = crate::multitask::current_cpu_task_slot() else {
            return Err(KcovError::Invalid);
        };
        #[cfg_attr(not(rustos_kcov), allow(unused_mut))]
        let mut state = self.inner.state.lock();
        if state.attached_slot.is_some() || self.inner.proxy_count.load(Ordering::Acquire) != 0 {
            return Err(KcovError::Busy);
        }
        let Some(buffer) = state.buffer.as_ref() else {
            return Err(KcovError::Invalid);
        };
        // ORDERING: Release sets the mode before `view_ptr` is published to
        // the task slot or any CPU slot.
        buffer.view.mode.store(mode, Ordering::Release);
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
            // Bit 0 is 0 for the primary owner and 1 for IPC proxy attachments.
            let prev_owner =
                kcov_owner.swap(Arc::into_raw(self.inner.clone()) as *mut (), Ordering::AcqRel);
            debug_assert!(prev_owner.is_null());
            self.inner.active.store(true, Ordering::Release);
            state.attached_slot = Some(slot);
            drop(state);
            if let Some(tid) = crate::multitask::current_task_id() {
                let mut reg = ACTIVE_KCOV_BY_TASK.lock();
                reg.retain(|(existing_tid, weak)| *existing_tid != tid && weak.strong_count() != 0);
                reg.push((tid, Arc::downgrade(&self.inner)));
            }
            kcov::note_enabled();
            if mode == KCOV_TRACE_CMP {
                kcov::note_cmp_enabled();
            }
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

    /// Resets the trace buffer's entry count word in page 0 (`KCOV_RESET_TRACE`).
    pub fn reset_trace(&self) -> Result<(), KcovError> {
        let state = self.inner.state.lock();
        let Some(buffer) = state.buffer.as_ref() else {
            return Err(KcovError::Invalid);
        };
        let Some(&page0) = buffer._pages.first() else {
            return Err(KcovError::Invalid);
        };
        let page0 = page0 as *mut u64;
        if page0.is_null() {
            return Err(KcovError::Invalid);
        }
        // SAFETY: `buffer._pages[0]` is a live, sealed kernel-writable page
        // owned by `KcovBuffer` while `self.inner.state` is held.
        unsafe { core::ptr::write_volatile(page0, 0) };
        Ok(())
    }

    /// Detaches this handle if it is currently attached to `slot`.
    /// Returns `true` when this call performed the single active->detached transition.
    fn detach_for_slot(&self, slot: usize) -> bool {
        #[cfg(rustos_kcov)]
        {
            let (view_ptr, is_cmp) = {
                let mut state = self.inner.state.lock();
                if state.attached_slot != Some(slot) {
                    return false;
                }
                self.inner.active.store(false, Ordering::Release);
                state.attached_slot = None;
                state.buffer.as_ref().map_or((ptr::null_mut(), false), |buf| {
                    (
                        buf.view_ptr(),
                        buf.view.mode.load(Ordering::Acquire) == KCOV_TRACE_CMP,
                    )
                })
            };
            unregister_active_inner(&self.inner);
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
                if is_cmp {
                    kcov::note_cmp_disabled();
                }
            }
            if !released_owner.is_null() {
                debug_assert_eq!(released_owner as usize & 1, 0);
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

#[cfg(rustos_kcov)]
fn unregister_active_inner(inner: &Arc<KcovInner>) {
    let target_ptr = Arc::as_ptr(inner);
    let mut reg = ACTIVE_KCOV_BY_TASK.lock();
    reg.retain(|(_, weak)| weak.strong_count() != 0 && weak.as_ptr() != target_ptr);
}

#[cfg(rustos_kcov)]
const KCOV_PROXY_TAG: usize = 1;

/// Clears any KCOV attachment owned by `slot` (sibling quiesce or slot reclaim).
/// Handles both primary owners (`tag == 0`) and IPC proxy attachments
/// (`tag == 1`) with a single-winner `kcov_owner.swap(null)`.
#[cfg(rustos_kcov)]
pub(crate) fn detach_task_slot(slot: usize) {
    let Some((kcov_view, kcov_owner)) = crate::multitask::kcov_slots_for_task(slot) else {
        return;
    };
    let raw_owner = kcov_owner.swap(ptr::null_mut(), Ordering::AcqRel);
    if raw_owner.is_null() {
        return;
    }
    let is_proxy = (raw_owner as usize & KCOV_PROXY_TAG) != 0;
    let owner_ptr = (raw_owner as usize & !KCOV_PROXY_TAG) as *const KcovInner;
    // SAFETY: single-winner transfer paired with `Arc::into_raw` in `enable()`
    // or `attach_proxy_for_ipc()`.
    let inner = unsafe { Arc::from_raw(owner_ptr) };
    if is_proxy {
        let view_ptr = kcov_view.swap(ptr::null_mut(), Ordering::AcqRel);
        if !view_ptr.is_null() {
            #[cfg(not(test))]
            x86_64::instructions::interrupts::without_interrupts(|| {
                let cpu = nucleus_core::util::lockdep::current_cpu_index();
                kcov::clear_cpu_view_if_matches(cpu, view_ptr);
            });
            #[cfg(test)]
            {
                let cpu = nucleus_core::util::lockdep::current_cpu_index();
                kcov::clear_cpu_view_if_matches(cpu, view_ptr);
            }
        }
        inner.proxy_count.fetch_sub(1, Ordering::Release);
        drop(inner);
        return;
    }
    let (view_ptr, is_cmp) = {
        let mut state = inner.state.lock();
        if state.attached_slot != Some(slot) {
            return;
        }
        inner.active.store(false, Ordering::Release);
        state.attached_slot = None;
        state.buffer.as_ref().map_or((ptr::null_mut(), false), |buf| {
            (
                buf.view_ptr(),
                buf.view.mode.load(Ordering::Acquire) == KCOV_TRACE_CMP,
            )
        })
    };
    unregister_active_inner(&inner);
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
        if is_cmp {
            kcov::note_cmp_disabled();
        }
    }
}

/// Attaches the sender task's active `KCOV` buffer to the currently executing
/// Ring 3 service task as a proxy so both Ring 0 syscalls made by the service
/// and Ring 3 PCs flushed via `SYS_RUSTOS_KCOV_SUBMIT` feed the caller's cover.
pub fn attach_proxy_for_ipc(donor_task_id: u64, receiver_task_id: u64) {
    #[cfg(rustos_kcov)]
    {
        if !kcov::is_globally_enabled()
            || donor_task_id == 0
            || donor_task_id == receiver_task_id
            || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
            || nucleus_core::util::lockdep::irq_context_depth() != 0
        {
            return;
        }
        if crate::multitask::current_task_id() != Some(receiver_task_id) {
            return;
        }
        let Some(server_slot) = crate::multitask::current_cpu_task_slot() else {
            return;
        };
        let Some((kcov_view, kcov_owner)) = crate::multitask::kcov_slots_for_task(server_slot)
        else {
            return;
        };
        if !kcov_view.load(Ordering::Acquire).is_null()
            || !kcov_owner.load(Ordering::Acquire).is_null()
        {
            return;
        }
        let inner = {
            let reg = ACTIVE_KCOV_BY_TASK.lock();
            reg.iter()
                .find(|(tid, _)| *tid == donor_task_id)
                .and_then(|(_, weak)| weak.upgrade())
        };
        let Some(inner) = inner else {
            return;
        };
        if !inner.active.load(Ordering::Acquire) {
            return;
        }
        let view_ptr = {
            let state = inner.state.lock();
            state
                .buffer
                .as_ref()
                .map_or(ptr::null_mut(), KcovBuffer::view_ptr)
        };
        if view_ptr.is_null() {
            return;
        }
        inner.proxy_count.fetch_add(1, Ordering::AcqRel);
        if kcov_view
            .compare_exchange(
                ptr::null_mut(),
                view_ptr,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            inner.proxy_count.fetch_sub(1, Ordering::Release);
            return;
        }
        let tagged = (Arc::into_raw(inner) as usize | KCOV_PROXY_TAG) as *mut ();
        let prev = kcov_owner.swap(tagged, Ordering::AcqRel);
        debug_assert!(prev.is_null());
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
    }
    #[cfg(not(rustos_kcov))]
    let _ = (donor_task_id, receiver_task_id);
}

/// Detaches any proxy `KCOV` attachment held by the current service task.
/// Primary owners (bit 0 == 0) are left untouched.
pub fn detach_proxy_current_task() {
    #[cfg(rustos_kcov)]
    {
        if !kcov::is_globally_enabled() {
            return;
        }
        let Some(slot) = crate::multitask::current_cpu_task_slot() else {
            return;
        };
        let Some((kcov_view, kcov_owner)) = crate::multitask::kcov_slots_for_task(slot) else {
            return;
        };
        let observed = kcov_owner.load(Ordering::Acquire);
        if observed.is_null() || (observed as usize & KCOV_PROXY_TAG) == 0 {
            return;
        }
        let raw_owner = kcov_owner.swap(ptr::null_mut(), Ordering::AcqRel);
        if raw_owner.is_null() || (raw_owner as usize & KCOV_PROXY_TAG) == 0 {
            if !raw_owner.is_null() {
                kcov_owner.store(raw_owner, Ordering::Release);
            }
            return;
        }
        let view_ptr = kcov_view.swap(ptr::null_mut(), Ordering::AcqRel);
        if !view_ptr.is_null() {
            #[cfg(not(test))]
            x86_64::instructions::interrupts::without_interrupts(|| {
                let cpu = nucleus_core::util::lockdep::current_cpu_index();
                kcov::clear_cpu_view_if_matches(cpu, view_ptr);
            });
            #[cfg(test)]
            {
                let cpu = nucleus_core::util::lockdep::current_cpu_index();
                kcov::clear_cpu_view_if_matches(cpu, view_ptr);
            }
        }
        let owner_ptr = (raw_owner as usize & !KCOV_PROXY_TAG) as *const KcovInner;
        // SAFETY: paired with `Arc::into_raw` in `attach_proxy_for_ipc()`.
        let inner = unsafe { Arc::from_raw(owner_ptr) };
        inner.proxy_count.fetch_sub(1, Ordering::Release);
        drop(inner);
    }
}

/// Returns `true` when at least one task currently has `KCOV_TRACE_CMP` enabled.
#[inline]
pub fn has_active_cmp() -> bool {
    #[cfg(rustos_kcov)]
    {
        kcov::has_active_cmp()
    }
    #[cfg(not(rustos_kcov))]
    {
        false
    }
}

/// Appends Ring 3 tagged trace entries (`TRACE_PC` PCs or 4-word `TRACE_CMP`
/// records) from a static-PIE service into the calling task's currently
/// attached `KCOV` buffer (proxy or primary). Returns the number of entries
/// appended (PCs for `KCOV_TRACE_PC`, comparison records for `KCOV_TRACE_CMP`).
pub fn submit_user_trace(mode: u64, words: &[u64]) -> usize {
    #[cfg(rustos_kcov)]
    {
        if !kcov::is_globally_enabled()
            || words.is_empty()
            || (mode != KCOV_TRACE_PC && mode != KCOV_TRACE_CMP)
        {
            return 0;
        }
        let Some(slot) = crate::multitask::current_cpu_task_slot() else {
            return 0;
        };
        let Some((kcov_view, kcov_owner)) = crate::multitask::kcov_slots_for_task(slot) else {
            return 0;
        };
        let raw_owner = kcov_owner.load(Ordering::Acquire);
        if raw_owner.is_null() {
            return 0;
        }
        let view_ptr = kcov_view.load(Ordering::Acquire);
        if view_ptr.is_null() {
            return 0;
        }
        let owner_ptr = (raw_owner as usize & !KCOV_PROXY_TAG) as *const KcovInner;
        // SAFETY: `kcov_owner` stays pinned on this executing task across the
        // non-yielding syscall body, so `inner` and its `KcovBuffer` remain
        // alive for the full `append_ring3_*_batch` call.
        let inner = unsafe { &*owner_ptr };
        if !inner.active.load(Ordering::Acquire) {
            return 0;
        }
        if mode == KCOV_TRACE_PC {
            unsafe { kcov::append_ring3_pc_batch(view_ptr, words) }
        } else {
            unsafe { kcov::append_ring3_cmp_batch(view_ptr, words) }
        }
    }
    #[cfg(not(rustos_kcov))]
    {
        let _ = (mode, words);
        0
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
        assert_eq!(handle.enable(99), Err(KcovError::Unsupported));
        // On host tests without `rustos_kcov`, valid modes pass mode
        // validation before returning `Unsupported` (or `Invalid` without a task).
        assert!(matches!(
            handle.enable(KCOV_TRACE_CMP),
            Err(KcovError::Invalid | KcovError::Unsupported)
        ));
    }
}
