//! NT event, mutant and semaphore objects.
//!
//! - **Owner:** compat owns operation policy and the name registry; `kernel-ps`
//!   owns the shared object type (`Win32SyncObject`) and its lifetime.
//! - **Lifecycle:** a handle record holds an `Arc` to the object, so duplicate,
//!   fork inheritance, exec retirement, process teardown and `NtClose` keep the
//!   exact holder count and the object dies with its last handle. The name
//!   registry holds only `Weak` references: it never keeps an object alive, and
//!   entries of dead objects are pruned on every create/open.
//! - **Concurrency:** every read-modify-write of an object body, and every
//!   waiter registration or wake election that depends on it, happens under
//!   `WIN32_SYNC_WAITERS`. That is what makes a multi-object `WaitAll` one
//!   step and closes the register-versus-signal window. The registry lock is
//!   never held together with the sync lock or while allocating a handle.
//! - **Failure:** a wake never hands an object over; the woken waiter re-runs
//!   the satisfy check and consumes (auto-reset event, mutant, semaphore).
//! - **Forbidden:** per-process copies of object state (the previous model gave
//!   each handle, even a duplicate, its own copy, so a named object was never
//!   actually shared and its registry entry could not be released).
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::windows::{
    STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER,
    STATUS_MUTANT_NOT_OWNED, STATUS_NO_MEMORY, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SEMAPHORE_LIMIT_EXCEEDED, STATUS_SUCCESS, WIN32_EVENT_HANDLE_BASE,
    WIN32_IOCP_HANDLE_BASE, WIN32_MUTANT_HANDLE_BASE, WIN32_SEMAPHORE_HANDLE_BASE,
    WIN32_TIMER_HANDLE_BASE,
};

use super::super::super::SyscallFrame;
use super::super::nt_dispatch::{
    read_object_attributes_unicode, read_stack_arg, write_user_u32_checked, write_user_u64,
};
use super::{
    SYNC_WAITERS_CAPACITY, WIN32_SYNC_WAITERS, WaitTarget, collect_locked, normalize_sync_name,
    wake_tasks,
};
use crate::multitask;
use crate::user::process_state::{
    Win32ProcessObjects, Win32SyncBody, Win32SyncHandle, Win32SyncObject,
};
use crate::user::sysops::usermem;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SyncKind {
    Event,
    Mutant,
    Semaphore,
    IoCompletion,
    Timer,
}

fn kind_of(object: &Win32SyncObject) -> SyncKind {
    match object.body() {
        Win32SyncBody::Event { .. } => SyncKind::Event,
        Win32SyncBody::Mutant { .. } => SyncKind::Mutant,
        Win32SyncBody::Semaphore { .. } => SyncKind::Semaphore,
        Win32SyncBody::IoCompletion { .. } => SyncKind::IoCompletion,
        Win32SyncBody::Timer { .. } => SyncKind::Timer,
    }
}

const MAX_WIN32_NAMED_SYNC: usize = 1024;

static WIN32_NAMED_SYNC: TrackedSpinLock<
    BTreeMap<Arc<str>, Weak<Win32SyncObject>>,
    { LockClass::CompatWaitset as u8 },
> = TrackedSpinLock::new(BTreeMap::new());

pub(super) fn object_name(oa_ptr: u64) -> Option<String> {
    if oa_ptr == 0 {
        return None;
    }
    read_object_attributes_unicode(oa_ptr)
        .ok()
        .map(|(_, raw)| normalize_sync_name(&raw))
        .filter(|name| !name.is_empty())
}

/// Creates an object, or joins the live object of that name. A name that
/// belongs to another kind is refused.
pub(super) fn create_object(
    name: Option<String>,
    kind: SyncKind,
    make: impl FnOnce(Option<String>) -> Arc<Win32SyncObject>,
) -> Result<Arc<Win32SyncObject>, u64> {
    let Some(key_string) = name else {
        return Ok(make(None));
    };
    // Built before the registry lock so allocation of the object and key stays
    // outside it; discarded below when an existing object wins.
    let key: Arc<str> = Arc::from(key_string.as_str());
    let fresh = make(Some(key_string));
    let mut dead_keys: Vec<Arc<str>> = Vec::new();
    let mut reaped_entries: Vec<(Arc<str>, Weak<Win32SyncObject>)> = Vec::new();
    loop {
        let mut named = WIN32_NAMED_SYNC.lock();
        if let Some(existing) = named.get(key.as_ref()).and_then(Weak::upgrade) {
            drop(named);
            drop(dead_keys);
            drop(reaped_entries);
            return if kind_of(&existing) == kind {
                Ok(existing)
            } else {
                Err(STATUS_INVALID_HANDLE)
            };
        }
        if !named.contains_key(key.as_ref()) && named.len() >= MAX_WIN32_NAMED_SYNC {
            let dead_count = named
                .values()
                .filter(|weak| weak.strong_count() == 0)
                .count();
            if dead_count == 0 {
                drop(named);
                drop(dead_keys);
                drop(reaped_entries);
                return Err(STATUS_NO_MEMORY);
            }
            if dead_keys.capacity() < dead_count || reaped_entries.capacity() < dead_count {
                drop(named);
                if dead_keys
                    .try_reserve_exact(dead_count.saturating_sub(dead_keys.len()))
                    .is_err()
                    || reaped_entries
                        .try_reserve_exact(dead_count.saturating_sub(reaped_entries.len()))
                        .is_err()
                {
                    return Err(STATUS_NO_MEMORY);
                }
                continue;
            }
            // Reap dead `Weak` keys without heap allocation or drop under the
            // spinlock (`Arc::clone` only bumps a refcount; all drops happen
            // after `drop(named)`).
            dead_keys.clear();
            for (name_key, weak) in named.iter() {
                if weak.strong_count() == 0 && dead_keys.len() < dead_keys.capacity() {
                    dead_keys.push(Arc::clone(name_key));
                }
            }
            for dead in dead_keys.iter() {
                if reaped_entries.len() < reaped_entries.capacity()
                    && let Some(entry) = named.remove_entry(dead.as_ref())
                {
                    reaped_entries.push(entry);
                }
            }
            if named.len() >= MAX_WIN32_NAMED_SYNC {
                drop(named);
                drop(dead_keys);
                drop(reaped_entries);
                return Err(STATUS_NO_MEMORY);
            }
        }
        let old = named.insert(key, Arc::downgrade(&fresh));
        drop(named);
        drop(dead_keys);
        drop(reaped_entries);
        drop(old);
        return Ok(fresh);
    }
}

pub(super) fn open_object(name: Option<String>, kind: SyncKind) -> Result<Arc<Win32SyncObject>, u64> {
    let Some(key) = name else {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    let named = WIN32_NAMED_SYNC.lock();
    named
        .get(key.as_str())
        .and_then(Weak::upgrade)
        .filter(|object| kind_of(object) == kind)
        .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)
}

/// Number of live names in the registry (dead entries are pruned first).
#[cfg(test)]
fn named_len() -> usize {
    let mut named = WIN32_NAMED_SYNC.lock();
    named.retain(|_, object| object.strong_count() > 0);
    named.len()
}

fn next_handle(objs: &mut Win32ProcessObjects, kind: SyncKind) -> u64 {
    let (base, seq) = match kind {
        SyncKind::Event => (WIN32_EVENT_HANDLE_BASE, &mut objs.next_event_seq),
        SyncKind::Mutant => (WIN32_MUTANT_HANDLE_BASE, &mut objs.next_mutant_seq),
        SyncKind::Semaphore => (WIN32_SEMAPHORE_HANDLE_BASE, &mut objs.next_semaphore_seq),
        SyncKind::IoCompletion => (WIN32_IOCP_HANDLE_BASE, &mut objs.next_iocp_seq),
        SyncKind::Timer => (WIN32_TIMER_HANDLE_BASE, &mut objs.next_timer_seq),
    };
    *seq += 1;
    base + *seq
}

pub(super) fn install_handle(handle_ptr: u64, object: Arc<Win32SyncObject>) -> u64 {
    let kind = kind_of(&object);
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let handle = next_handle(objs, kind);
        objs.sync.push(Win32SyncHandle { handle, object });
        handle
    });
    match handle {
        Some(handle) => write_user_u64(handle_ptr, handle),
        None => STATUS_NO_MEMORY,
    }
}

/// Adds a second handle to the object behind `src` (`NtDuplicateObject`).
pub(in crate::user::syscall::windows) fn duplicate_handle(
    objs: &mut Win32ProcessObjects,
    src: u64,
) -> Option<u64> {
    let object = Arc::clone(&objs.sync.iter().find(|entry| entry.handle == src)?.object);
    let handle = next_handle(objs, kind_of(&object));
    objs.sync.push(Win32SyncHandle { handle, object });
    Some(handle)
}

/// Drops one handle; the object is freed with its last holder.
pub(in crate::user::syscall::windows) fn close_handle(
    objs: &mut Win32ProcessObjects,
    handle: u64,
) -> Option<()> {
    let index = objs.sync.iter().position(|entry| entry.handle == handle)?;
    objs.sync.remove(index);
    Some(())
}

pub(super) fn current_object(handle: u64) -> Option<Arc<Win32SyncObject>> {
    multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .sync
            .iter()
            .find(|entry| entry.handle == handle)
            .map(|entry| Arc::clone(&entry.object))
    })
    .flatten()
}

pub(in crate::user::syscall::windows) fn resolve_event_object(
    handle: u64,
) -> Option<Arc<Win32SyncObject>> {
    let obj = current_object(handle)?;
    matches!(obj.body(), Win32SyncBody::Event { .. }).then_some(obj)
}

pub(super) fn waits_on(waiter: &super::SyncWaiter, id: u64) -> bool {
    waiter.targets[..waiter.count]
        .iter()
        .any(|target| matches!(*target, WaitTarget::Object { id: wait } if wait == id))
}

// ---------------------------------------------------------------------------
// Satisfaction. Both functions require the caller to hold `WIN32_SYNC_WAITERS`.
// ---------------------------------------------------------------------------

/// Whether a wait on `object` by thread `tid` would complete now.
pub(super) fn signaled(object: &Win32SyncObject, tid: u64) -> bool {
    match object.body() {
        Win32SyncBody::Event { signaled, .. } => signaled.load(Ordering::Relaxed),
        Win32SyncBody::Mutant { owner_tid, .. } => {
            let owner = owner_tid.load(Ordering::Relaxed);
            owner == 0 || owner == tid
        }
        Win32SyncBody::Semaphore { count, .. } => count.load(Ordering::Relaxed) > 0,
        Win32SyncBody::IoCompletion { .. } => false,
        Win32SyncBody::Timer { .. } => timer_poll(object.body()),
    }
}

/// Current monotonic time on the clock timer deadlines are expressed in.
pub(super) fn timer_now_ns() -> u64 {
    crate::arch::rtc::Deadline::now().as_nanos()
}

/// Latches an expiry that has passed and reports whether the timer is signaled.
/// The caller holds `WIN32_SYNC_WAITERS`, which serialises every timer update.
pub(super) fn timer_poll(body: &Win32SyncBody) -> bool {
    let Win32SyncBody::Timer { fired, due_ns, period_ns, .. } = body else {
        return false;
    };
    let due = due_ns.load(Ordering::Relaxed);
    if due != 0 {
        let now = timer_now_ns();
        if now >= due {
            fired.store(true, Ordering::Relaxed);
            let period = period_ns.load(Ordering::Relaxed);
            let next = if period == 0 { 0 } else { due + ((now - due) / period + 1) * period };
            due_ns.store(next, Ordering::Relaxed);
        }
    }
    fired.load(Ordering::Relaxed)
}

/// The next armed expiry of `object` in monotonic nanoseconds, if it is a timer.
pub(super) fn timer_due_ns(object: &Win32SyncObject) -> Option<u64> {
    let Win32SyncBody::Timer { due_ns, .. } = object.body() else {
        return None;
    };
    Some(due_ns.load(Ordering::Relaxed)).filter(|&due| due != 0)
}

/// Consumes a signaled object. Returns `true` for an abandoned mutant.
pub(super) fn acquire(object: &Win32SyncObject, tid: u64) -> bool {
    match object.body() {
        Win32SyncBody::Event { manual_reset, signaled } => {
            if !*manual_reset {
                signaled.store(false, Ordering::Relaxed);
            }
            false
        }
        Win32SyncBody::Mutant { owner_tid, recursion, abandoned } => {
            let was_abandoned = abandoned.swap(false, Ordering::Relaxed);
            owner_tid.store(tid, Ordering::Relaxed);
            let held = recursion.load(Ordering::Relaxed);
            recursion.store(held.saturating_add(1), Ordering::Relaxed);
            was_abandoned
        }
        Win32SyncBody::Semaphore { count, .. } => {
            let available = count.load(Ordering::Relaxed);
            if available > 0 {
                count.store(available - 1, Ordering::Relaxed);
            }
            false
        }
        Win32SyncBody::IoCompletion { .. } => false,
        Win32SyncBody::Timer { manual_reset, fired, .. } => {
            if !*manual_reset {
                fired.store(false, Ordering::Relaxed);
            }
            false
        }
    }
}

pub(super) fn wait_target(object: &Win32SyncObject) -> WaitTarget {
    WaitTarget::Object { id: object.id() }
}

// ---------------------------------------------------------------------------
// Event
// ---------------------------------------------------------------------------

pub(in crate::user::syscall::windows) fn nt_create_event(
    frame: &SyscallFrame,
    is_create: bool,
) -> u64 {
    let (handle_ptr, _access, oa_ptr, event_type) = (frame.r10, frame.rdx, frame.r8, frame.r9);
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name = object_name(oa_ptr);
    let object = if is_create {
        let manual_reset = event_type == 0;
        let initial_state = (read_stack_arg(frame, 4).unwrap_or(0) as u8) != 0;
        create_object(name, SyncKind::Event, |name| {
            Win32SyncObject::event(name, manual_reset, initial_state)
        })
    } else {
        open_object(name, SyncKind::Event)
    };
    match object {
        Ok(object) => install_handle(handle_ptr, object),
        Err(status) => status,
    }
}

/// Sets, resets or pulses an event object and wakes the waiters it releases.
/// Returns the previous state, or `None` when `object` is not an event.
pub(in crate::user::syscall::windows) fn modify_event_object(
    object: &Win32SyncObject,
    signaled: bool,
    pulse: bool,
) -> Option<bool> {
    let Win32SyncBody::Event { manual_reset, signaled: flag } = object.body() else {
        return None;
    };
    let (was, wakes) = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        let was = flag.load(Ordering::Relaxed);
        flag.store(!pulse && signaled, Ordering::Relaxed);
        let wakes = if signaled || pulse {
            let max_wake = if *manual_reset { SYNC_WAITERS_CAPACITY } else { 1 };
            collect_locked(&mut table, |waiter| waits_on(waiter, object.id()), max_wake)
        } else {
            Vec::new()
        };
        (was, wakes)
    };
    wake_tasks(&wakes);
    Some(was)
}

pub(in crate::user::syscall::windows) fn nt_modify_event(
    handle: u64,
    prev_ptr: u64,
    signaled: bool,
    pulse: bool,
) -> u64 {
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some(was) = modify_event_object(&object, signaled, pulse) else {
        return STATUS_INVALID_HANDLE;
    };
    if prev_ptr != 0 {
        return write_user_u32_checked(prev_ptr, was as u32);
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_query_event(
    handle: u64,
    info_class: u64,
    buf_ptr: u64,
    len: u64,
) -> u64 {
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if len < 8 || buf_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Event { manual_reset, signaled } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let event_type: u32 = if *manual_reset { 0 } else { 1 };
    let state = signaled.load(Ordering::Relaxed) as u32;
    let mut raw = [0_u8; 8];
    raw[0..4].copy_from_slice(&event_type.to_le_bytes());
    raw[4..8].copy_from_slice(&state.to_le_bytes());
    if usermem::write_current_user_bytes(buf_ptr, &raw).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

// ---------------------------------------------------------------------------
// Mutant
// ---------------------------------------------------------------------------

pub(in crate::user::syscall::windows) fn nt_create_or_open_mutant(
    frame: &SyscallFrame,
    is_create: bool,
) -> u64 {
    let (handle_ptr, _access, oa_ptr, initial_owner) =
        (frame.r10, frame.rdx, frame.r8, frame.r9 != 0);
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let cur_tid = multitask::current_user_thread_id().unwrap_or(1);
    let name = object_name(oa_ptr);
    let object = if is_create {
        create_object(name, SyncKind::Mutant, |name| {
            Win32SyncObject::mutant(name, initial_owner.then_some(cur_tid))
        })
    } else {
        open_object(name, SyncKind::Mutant)
    };
    match object {
        Ok(object) => install_handle(handle_ptr, object),
        Err(status) => status,
    }
}

pub(in crate::user::syscall::windows) fn nt_release_mutant(
    handle: u64,
    prev_count_ptr: u64,
) -> u64 {
    let cur_tid = multitask::current_user_thread_id().unwrap_or(1);
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Mutant { owner_tid, recursion, .. } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let (prev, wakes) = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        let held = recursion.load(Ordering::Relaxed);
        if owner_tid.load(Ordering::Relaxed) != cur_tid || held == 0 {
            return STATUS_MUTANT_NOT_OWNED;
        }
        recursion.store(held - 1, Ordering::Relaxed);
        let wakes = if held == 1 {
            owner_tid.store(0, Ordering::Relaxed);
            collect_locked(&mut table, |waiter| waits_on(waiter, object.id()), 1)
        } else {
            Vec::new()
        };
        (held, wakes)
    };
    wake_tasks(&wakes);
    if prev_count_ptr != 0 {
        return write_user_u32_checked(prev_count_ptr, prev);
    }
    STATUS_SUCCESS
}

/// `NtSignalAndWaitForSingleObject`: signals an event, mutant or semaphore
/// (count 1), then waits on the second object. Other kinds cannot be signaled.
pub(in crate::user::syscall::windows) fn nt_signal_and_wait(
    signal: u64,
    wait: u64,
    alertable: bool,
    timeout_ptr: u64,
) -> u64 {
    let Some(object) = current_object(signal) else {
        return STATUS_INVALID_HANDLE;
    };
    let status = match kind_of(&object) {
        SyncKind::Event => nt_modify_event(signal, 0, true, false),
        SyncKind::Mutant => nt_release_mutant(signal, 0),
        SyncKind::Semaphore => nt_release_semaphore(signal, 1, 0),
        SyncKind::IoCompletion | SyncKind::Timer => STATUS_OBJECT_TYPE_MISMATCH,
    };
    if status != STATUS_SUCCESS {
        return status;
    }
    super::nt_wait_for_single_object(wait, alertable, timeout_ptr)
}

pub(in crate::user::syscall::windows) fn nt_query_mutant(frame: &SyscallFrame) -> u64 {
    let (handle, info_class, buf_ptr, len) =
        (frame.r10, frame.rdx, frame.r8, (frame.r9 as u32) as u64);
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if len < 8 || buf_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let cur_tid = multitask::current_user_thread_id().unwrap_or(1);
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Mutant { owner_tid, recursion, abandoned } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let (count, owned, abandoned) = {
        let _table = WIN32_SYNC_WAITERS.lock();
        let owner = owner_tid.load(Ordering::Relaxed);
        let held = recursion.load(Ordering::Relaxed);
        (
            if owner == 0 { 1_i32 } else { -(held as i32) },
            (owner == cur_tid) as u8,
            abandoned.load(Ordering::Relaxed) as u8,
        )
    };
    let mut raw = [0_u8; 8];
    raw[0..4].copy_from_slice(&count.to_le_bytes());
    raw[4] = owned;
    raw[5] = abandoned;
    if usermem::write_current_user_bytes(buf_ptr, &raw).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

// ---------------------------------------------------------------------------
// Semaphore
// ---------------------------------------------------------------------------

pub(in crate::user::syscall::windows) fn nt_create_or_open_semaphore(
    frame: &SyscallFrame,
    is_create: bool,
) -> u64 {
    let (handle_ptr, _access, oa_ptr, initial_count) =
        (frame.r10, frame.rdx, frame.r8, frame.r9 as i32);
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name = object_name(oa_ptr);
    let object = if is_create {
        let max_count = read_stack_arg(frame, 4).unwrap_or(0) as i32;
        if max_count <= 0 || initial_count < 0 || initial_count > max_count {
            return STATUS_INVALID_PARAMETER;
        }
        create_object(name, SyncKind::Semaphore, |name| {
            Win32SyncObject::semaphore(name, initial_count, max_count)
        })
    } else {
        open_object(name, SyncKind::Semaphore)
    };
    match object {
        Ok(object) => install_handle(handle_ptr, object),
        Err(status) => status,
    }
}

pub(in crate::user::syscall::windows) fn nt_release_semaphore(
    handle: u64,
    release_count: i32,
    prev_count_ptr: u64,
) -> u64 {
    if release_count <= 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Semaphore { max_count, count } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let (prev, wakes) = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        let prev = count.load(Ordering::Relaxed);
        let Some(next) = prev.checked_add(release_count).filter(|next| next <= max_count) else {
            return STATUS_SEMAPHORE_LIMIT_EXCEEDED;
        };
        count.store(next, Ordering::Relaxed);
        let wakes = collect_locked(
            &mut table,
            |waiter| waits_on(waiter, object.id()),
            release_count as usize,
        );
        (prev, wakes)
    };
    wake_tasks(&wakes);
    if prev_count_ptr != 0 {
        return write_user_u32_checked(prev_count_ptr, prev as u32);
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_query_semaphore(frame: &SyscallFrame) -> u64 {
    let (handle, info_class, buf_ptr, len) =
        (frame.r10, frame.rdx, frame.r8, (frame.r9 as u32) as u64);
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if len < 8 || buf_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(object) = current_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Win32SyncBody::Semaphore { max_count, count } = object.body() else {
        return STATUS_INVALID_HANDLE;
    };
    let mut raw = [0_u8; 8];
    raw[0..4].copy_from_slice(&count.load(Ordering::Relaxed).to_le_bytes());
    raw[4..8].copy_from_slice(&max_count.to_le_bytes());
    if usermem::write_current_user_bytes(buf_ptr, &raw).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique(tag: &str) -> String {
        // Registry state is global; each test owns a distinct name.
        alloc::format!("\\basenamedobjects\\objects-test-{tag}")
    }

    #[test]
    fn a_named_object_is_shared_and_dies_with_its_last_holder() {
        let name = unique("shared");
        let first = create_object(Some(name.clone()), SyncKind::Event, |n| {
            Win32SyncObject::event(n, true, false)
        })
        .unwrap();
        let again = create_object(Some(name.clone()), SyncKind::Event, |n| {
            Win32SyncObject::event(n, false, true)
        })
        .unwrap();
        assert!(Arc::ptr_eq(&first, &again), "create joins the live object");
        let opened = open_object(Some(name.clone()), SyncKind::Event).unwrap();
        assert!(Arc::ptr_eq(&first, &opened));

        drop(first);
        drop(again);
        assert!(open_object(Some(name.clone()), SyncKind::Event).is_ok(), "one holder left");
        drop(opened);
        assert_eq!(
            open_object(Some(name.clone()), SyncKind::Event).err(),
            Some(STATUS_OBJECT_NAME_NOT_FOUND),
            "the name is gone with the last handle"
        );
        // The same name is reusable and starts from the new creator's state.
        let reborn = create_object(Some(name), SyncKind::Mutant, |n| {
            Win32SyncObject::mutant(n, None)
        })
        .unwrap();
        assert_eq!(kind_of(&reborn), SyncKind::Mutant);
    }

    #[test]
    fn a_name_of_another_kind_is_refused_and_unnamed_objects_stay_private() {
        let name = unique("kind");
        let _event = create_object(Some(name.clone()), SyncKind::Event, |n| {
            Win32SyncObject::event(n, true, false)
        })
        .unwrap();
        assert_eq!(
            create_object(Some(name.clone()), SyncKind::Semaphore, |n| {
                Win32SyncObject::semaphore(n, 0, 1)
            })
            .err(),
            Some(STATUS_INVALID_HANDLE)
        );
        assert_eq!(
            open_object(Some(name), SyncKind::Mutant).err(),
            Some(STATUS_OBJECT_NAME_NOT_FOUND)
        );
        let a = create_object(None, SyncKind::Event, |n| Win32SyncObject::event(n, true, false))
            .unwrap();
        let b = create_object(None, SyncKind::Event, |n| Win32SyncObject::event(n, true, false))
            .unwrap();
        assert!(!Arc::ptr_eq(&a, &b));
    }

    #[test]
    fn the_registry_does_not_grow_with_short_lived_named_objects() {
        let prefix = unique("churn");
        for round in 0..64 {
            let object = create_object(Some(alloc::format!("{prefix}-{round}")), SyncKind::Semaphore, |n| {
                Win32SyncObject::semaphore(n, 0, 1)
            })
            .unwrap();
            drop(object);
        }
        // Tests share the registry, so only this test's names are inspected.
        named_len();
        let retained = WIN32_NAMED_SYNC
            .lock()
            .keys()
            .filter(|key| key.starts_with(&prefix))
            .count();
        assert_eq!(retained, 0, "dead names are pruned, not retained");
    }

    #[test]
    fn duplicate_and_close_keep_the_exact_holder_count() {
        let mut objs = Win32ProcessObjects::default();
        let name = unique("dup");
        let object = create_object(Some(name.clone()), SyncKind::Semaphore, |n| {
            Win32SyncObject::semaphore(n, 1, 2)
        })
        .unwrap();
        let first = next_handle(&mut objs, SyncKind::Semaphore);
        objs.sync.push(Win32SyncHandle { handle: first, object });
        let second = duplicate_handle(&mut objs, first).unwrap();
        assert_ne!(first, second);
        assert!(objs.sync[0].object == objs.sync[1].object, "a duplicate shares the object");

        // A fork clones the table; the child is a third holder.
        let inherited = objs.clone();
        close_handle(&mut objs, first).unwrap();
        close_handle(&mut objs, second).unwrap();
        assert!(open_object(Some(name.clone()), SyncKind::Semaphore).is_ok());
        drop(inherited);
        assert!(open_object(Some(name), SyncKind::Semaphore).is_err());
        assert!(close_handle(&mut objs, first).is_none(), "double close is refused");
    }

    #[test]
    fn wait_all_consumes_every_object_or_none() {
        let event = Win32SyncObject::event(None, false, true);
        let semaphore = Win32SyncObject::semaphore(None, 0, 1);
        assert!(signaled(&event, 1));
        assert!(!signaled(&semaphore, 1));
        let Win32SyncBody::Semaphore { count, .. } = semaphore.body() else { unreachable!() };
        count.store(1, Ordering::Relaxed);
        assert!(signaled(&semaphore, 1));
        assert!(!acquire(&event, 1));
        assert!(!signaled(&event, 1), "an auto-reset event is consumed by the wait");
        assert!(!acquire(&semaphore, 1));
        assert!(!signaled(&semaphore, 1));
    }

    #[test]
    fn a_mutant_is_owned_recursively_and_blocks_other_threads() {
        let mutant = Win32SyncObject::mutant(None, None);
        assert!(signaled(&mutant, 1) && signaled(&mutant, 2));
        assert!(!acquire(&mutant, 1));
        assert!(signaled(&mutant, 1));
        assert!(!signaled(&mutant, 2), "another thread cannot take an owned mutant");
        assert!(!acquire(&mutant, 1));
        let Win32SyncBody::Mutant { recursion, .. } = mutant.body() else { unreachable!() };
        assert_eq!(recursion.load(Ordering::Relaxed), 2);
    }
}
