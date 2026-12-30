//! Windows NT `NtNotifyChangeDirectoryFile` (`ReadDirectoryChangesW`).
//!
//! Arms per-directory watches in `vfsd` over `VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL`
//! and formats `FILE_NOTIFY_INFORMATION` records inside the owning Win32
//! process's own address-space context. Asynchronous requests arm wait/event/APC
//! completion and wake through `WAITSET_PROVIDER_VFSD` notifications.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::windows::{
    STATUS_CANCELLED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY,
    STATUS_NOTIFY_ENUM_DIR, STATUS_PENDING, STATUS_SUCCESS,
};

use super::super::SyscallFrame;
use super::super::linux::service_ops::vfs_socket::{
    self, Win32DirNotifyPollResult,
};
use super::nt_dispatch::{
    current_win32_pid, linux_errno_to_ntstatus, map_win32_file_handle, read_stack_arg,
    write_io_status,
};
use super::sync;
use crate::multitask;
use crate::user::process_state::Win32SyncObject;
use crate::user::sysops::usermem;

const FILE_NOTIFY_VALID_MASK: u32 = 0x0000_01ff;
const MAX_WIN32_DIR_WATCHES: usize = 256;
const MAX_WIN32_PENDING_DIR_NOTIFIES: usize = 256;

struct PendingDirNotify {
    pid: u64,
    tid: u64,
    fd: u64,
    remote_id: u64,
    local_dir_path: Option<String>,
    file_handle: u64,
    filter: u32,
    watch_tree: bool,
    buffer: u64,
    buffer_size: usize,
    io_status_ptr: u64,
    event_obj: Option<Arc<Win32SyncObject>>,
    apc_routine: u64,
    apc_ctx: u64,
    ready: bool,
}

struct LocalDirWatch {
    pid: u64,
    fd: u64,
    dir_path: String,
    filter: u32,
    watch_tree: bool,
    /// `(action, backslash_normalized_full_path, rel_start_offset)` so
    /// `notify_local_dir_change` allocates once outside the spinlock.
    events: VecDeque<(u32, Arc<str>, usize)>,
    /// Synchronous `NtNotifyChangeDirectoryFile` waiters parked on this watch.
    sync_waiters: Vec<u64>,
    overflowed: bool,
}

struct DirNotifyState {
    pending: Vec<PendingDirNotify>,
    local_watches: Vec<LocalDirWatch>,
}

static WIN32_PENDING_DIR_NOTIFIES: TrackedSpinLock<
    DirNotifyState,
    { LockClass::CompatWaitset as u8 },
> = TrackedSpinLock::new(DirNotifyState {
    pending: Vec::new(),
    local_watches: Vec::new(),
});

/// Lock-free counters so Linux `tmpfs`/`/dev/shm`/`/run` mutations and VFS
/// directory notifications skip acquiring `WIN32_PENDING_DIR_NOTIFIES` when
/// no Win32 watch or pending notification exists.
static LOCAL_WATCH_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static PENDING_NOTIFY_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[inline]
fn sync_counts(state: &DirNotifyState) {
    LOCAL_WATCH_COUNT.store(
        state.local_watches.len(),
        core::sync::atomic::Ordering::Release,
    );
    PENDING_NOTIFY_COUNT.store(
        state.pending.len(),
        core::sync::atomic::Ordering::Release,
    );
}

fn local_rel_offset(dir_path: &str, changed_path: &str, watch_tree: bool) -> Option<usize> {
    let dir = dir_path.trim_end_matches('/');
    let rest = if dir.is_empty() {
        changed_path.strip_prefix('/')?
    } else {
        changed_path.strip_prefix(dir)?.strip_prefix('/')?
    };
    if rest.is_empty() || (!watch_tree && rest.contains('/')) {
        return None;
    }
    Some(changed_path.len() - rest.len())
}

/// Drains events fitting in `max_payload` into caller-preallocated `out`
/// under `WIN32_PENDING_DIR_NOTIFIES.lock()`, returning `overflowed`.
/// Serialization and `Arc<str>` drops happen outside the spinlock.
fn take_local_events_locked(
    watch: &mut LocalDirWatch,
    max_payload: usize,
    out: &mut Vec<(u32, Arc<str>, usize)>,
) -> bool {
    let mut overflowed = watch.overflowed;
    let mut payload_len = 0usize;
    while let Some((_, full, rel_start)) = watch.events.front() {
        let name_len = full.len().saturating_sub(*rel_start);
        let rec_len = 6usize.saturating_add(name_len);
        if payload_len.saturating_add(rec_len) > max_payload {
            if payload_len == 0 {
                overflowed = true;
                if let Some(ev) = watch.events.pop_front() {
                    out.push(ev);
                }
            }
            break;
        }
        payload_len = payload_len.saturating_add(rec_len);
        if let Some(ev) = watch.events.pop_front() {
            out.push(ev);
        }
    }
    watch.overflowed = false;
    overflowed
}

fn serialize_taken_local_events(
    taken: Vec<(u32, Arc<str>, usize)>,
    max_payload: usize,
    overflowed: bool,
) -> Win32DirNotifyPollResult {
    let mut payload = Vec::new();
    for (action, full, rel_start) in taken {
        let rel = &full[rel_start..];
        let name_bytes = rel.as_bytes();
        let rec_len = 6usize.saturating_add(name_bytes.len());
        if payload.len().saturating_add(rec_len) > max_payload {
            break;
        }
        payload.extend_from_slice(&action.to_le_bytes());
        payload.extend_from_slice(&(name_bytes.len().min(u16::MAX as usize) as u16).to_le_bytes());
        payload.extend_from_slice(name_bytes);
    }
    Win32DirNotifyPollResult {
        remote_id: 0,
        ready: true,
        overflowed,
        payload,
    }
}

fn encode_file_notify_records(payload: &[u8], buffer_size: usize) -> Result<Vec<u8>, ()> {
    if buffer_size < 16 {
        return Err(());
    }
    let mut records: Vec<(u32, Vec<u16>)> = Vec::new();
    let mut off = 0usize;
    while off + 6 <= payload.len() {
        let action = u32::from_le_bytes(payload[off..off + 4].try_into().unwrap_or([0; 4]));
        let name_len = u16::from_le_bytes(payload[off + 4..off + 6].try_into().unwrap_or([0; 2]))
            as usize;
        off += 6;
        if off + name_len > payload.len() {
            break;
        }
        if let Ok(rel) = core::str::from_utf8(&payload[off..off + name_len]) {
            let utf16: Vec<u16> = rel.encode_utf16().collect();
            records.push((action, utf16));
        }
        off += name_len;
    }
    if records.is_empty() {
        return Err(());
    }

    let mut out = Vec::new();
    let mut last_entry_start = None;
    for (action, utf16) in records {
        let name_byte_len = utf16.len() * 2;
        let raw_len = 12 + name_byte_len;
        let aligned_len = raw_len.next_multiple_of(4);
        if out.len() + aligned_len > buffer_size {
            if last_entry_start.is_none() {
                return Err(());
            }
            break;
        }
        if let Some(prev_start) = last_entry_start {
            let delta = (out.len() - prev_start) as u32;
            out[prev_start..prev_start + 4].copy_from_slice(&delta.to_le_bytes());
        }
        let start = out.len();
        out.extend_from_slice(&0_u32.to_le_bytes()); // NextEntryOffset (patched if another follows)
        out.extend_from_slice(&action.to_le_bytes());
        out.extend_from_slice(&(name_byte_len as u32).to_le_bytes());
        for ch in utf16 {
            out.extend_from_slice(&ch.to_le_bytes());
        }
        out.resize(start + aligned_len, 0);
        last_entry_start = Some(start);
    }
    Ok(out)
}

fn deliver_poll_result_to_current_user(
    result: &Win32DirNotifyPollResult,
    buffer: u64,
    buffer_size: usize,
    io_status_ptr: u64,
    event_obj: Option<&Arc<Win32SyncObject>>,
    apc_routine: u64,
    apc_ctx: u64,
    tid: u64,
) -> (u64, u64) {
    let (iosb_status, iosb_info) = if buffer == 0 || result.overflowed || result.payload.is_empty() {
        (STATUS_NOTIFY_ENUM_DIR, 0)
    } else if let Ok(bytes) = encode_file_notify_records(&result.payload, buffer_size) {
        if usermem::write_current_user_bytes(buffer, &bytes).is_err() {
            (STATUS_INVALID_PARAMETER, 0)
        } else {
            (STATUS_SUCCESS, bytes.len() as u64)
        }
    } else {
        (STATUS_NOTIFY_ENUM_DIR, 0)
    };
    write_io_status(io_status_ptr, iosb_status, iosb_info);
    if let Some(ev) = event_obj {
        let _ = sync::modify_event_object(ev, true, false);
    }
    if apc_routine != 0 && tid != 0 {
        let _ = sync::queue_user_apc(tid, apc_routine, [apc_ctx, io_status_ptr, 0]);
    }
    (iosb_status, iosb_info)
}

pub(super) fn notify_vfs_dir_change(remote_id: u64) {
    if PENDING_NOTIFY_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let mut handle_wakes: Vec<(u64, u64)> = Vec::with_capacity(8);
    let mut alert_tids: Vec<u64> = Vec::with_capacity(8);
    let mut events_to_signal: Vec<Arc<Win32SyncObject>> = Vec::with_capacity(8);
    {
        let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
        for entry in state.pending.iter_mut() {
            if entry.local_dir_path.is_none() && entry.remote_id == remote_id && !entry.ready {
                entry.ready = true;
                handle_wakes.push((entry.pid, entry.file_handle));
                if let Some(ev) = entry.event_obj.clone() {
                    events_to_signal.push(ev);
                }
                if entry.apc_routine != 0 && entry.tid != 0 {
                    alert_tids.push(entry.tid);
                }
            }
        }
    }
    for ev in events_to_signal {
        let _ = sync::modify_event_object(&ev, true, false);
    }
    for (pid, handle) in handle_wakes {
        sync::wake_handle_waiters(pid, handle);
    }
    for tid in alert_tids {
        sync::wake_alert_waiter(tid);
    }
}

pub(super) fn notify_local_dir_change(path: &str, action: u32, filter: u32) {
    if LOCAL_WATCH_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    // Replacing ASCII `/` with ASCII `\` preserves every UTF-8 byte offset.
    let win_path: Arc<str> = Arc::from(path.replace('/', "\\"));
    let mut handle_wakes: Vec<(u64, u64)> = Vec::with_capacity(8);
    let mut alert_tids: Vec<u64> = Vec::with_capacity(8);
    let mut sync_wake_tids: Vec<u64> = Vec::with_capacity(8);
    let mut events_to_signal: Vec<Arc<Win32SyncObject>> = Vec::with_capacity(8);
    let mut matched: Vec<(u64, u64)> = Vec::with_capacity(8);
    {
        let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
        for watch in state.local_watches.iter_mut() {
            if (watch.filter & filter) == 0 {
                continue;
            }
            if let Some(rel_start) = local_rel_offset(&watch.dir_path, path, watch.watch_tree) {
                if watch.events.len() < 256 {
                    watch.events.push_back((action, win_path.clone(), rel_start));
                } else {
                    watch.overflowed = true;
                }
                while let Some(tid) = watch.sync_waiters.pop() {
                    if sync_wake_tids.len() < sync_wake_tids.capacity() {
                        sync_wake_tids.push(tid);
                    }
                }
                matched.push((watch.pid, watch.fd));
            }
        }
        if !matched.is_empty() {
            for entry in state.pending.iter_mut() {
                if entry.local_dir_path.is_some()
                    && !entry.ready
                    && matched.iter().any(|&(p, f)| p == entry.pid && f == entry.fd)
                {
                    entry.ready = true;
                    handle_wakes.push((entry.pid, entry.file_handle));
                    if let Some(ev) = entry.event_obj.clone() {
                        events_to_signal.push(ev);
                    }
                    if entry.apc_routine != 0 && entry.tid != 0 {
                        alert_tids.push(entry.tid);
                    }
                }
            }
        }
    }
    drop(win_path);
    for tid in sync_wake_tids {
        let _ = multitask::wake_task(tid);
    }
    for ev in events_to_signal {
        let _ = sync::modify_event_object(&ev, true, false);
    }
    for (pid, handle) in handle_wakes {
        sync::wake_handle_waiters(pid, handle);
    }
    for tid in alert_tids {
        sync::wake_alert_waiter(tid);
    }
}

pub(super) fn has_pending_for_handle(pid: u64, handle: u64) -> bool {
    if PENDING_NOTIFY_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return false;
    }
    WIN32_PENDING_DIR_NOTIFIES
        .lock()
        .pending
        .iter()
        .any(|p| p.pid == pid && p.file_handle == handle)
}

pub(super) fn is_ready_for_handle(pid: u64, handle: u64) -> bool {
    if PENDING_NOTIFY_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return true;
    }
    let state = WIN32_PENDING_DIR_NOTIFIES.lock();
    let mut found = false;
    for p in state
        .pending
        .iter()
        .filter(|p| p.pid == pid && p.file_handle == handle)
    {
        found = true;
        if p.ready {
            return true;
        }
    }
    !found
}

pub(super) fn flush_ready_for_current_process() {
    if PENDING_NOTIFY_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let cur_pid = current_win32_pid();
    let ready_entries: Vec<PendingDirNotify> = {
        let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
        let mut drained = Vec::new();
        let mut i = 0;
        while i < state.pending.len() {
            if state.pending[i].pid == cur_pid && state.pending[i].ready {
                drained.push(state.pending.remove(i));
            } else {
                i += 1;
            }
        }
        sync_counts(&state);
        drained
    };
    for entry in ready_entries {
        let max_payload = if entry.buffer == 0 {
            0
        } else {
            entry.buffer_size.min(4096)
        };
        if entry.local_dir_path.is_some() {
            let mut taken = Vec::with_capacity(16);
            let local_overflowed = {
                let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                if let Some(watch) = state
                    .local_watches
                    .iter_mut()
                    .find(|w| w.pid == entry.pid && w.fd == entry.fd)
                    && (!watch.events.is_empty() || watch.overflowed)
                {
                    Some(take_local_events_locked(watch, max_payload, &mut taken))
                } else {
                    None
                }
            };
            let local_res = local_overflowed
                .map(|ov| serialize_taken_local_events(taken, max_payload, ov));
            if let Some(res) = local_res {
                deliver_poll_result_to_current_user(
                    &res,
                    entry.buffer,
                    entry.buffer_size,
                    entry.io_status_ptr,
                    entry.event_obj.as_ref(),
                    entry.apc_routine,
                    entry.apc_ctx,
                    entry.tid,
                );
                sync::wake_handle_waiters(entry.pid, entry.file_handle);
            } else {
                let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                state.pending.push(PendingDirNotify {
                    ready: false,
                    ..entry
                });
                sync_counts(&state);
            }
            continue;
        }
        match vfs_socket::kernel_vfs_win32_dir_notify_poll(
            entry.fd,
            entry.filter,
            entry.watch_tree,
            true,
            max_payload,
        ) {
            Ok(res) if res.ready => {
                deliver_poll_result_to_current_user(
                    &res,
                    entry.buffer,
                    entry.buffer_size,
                    entry.io_status_ptr,
                    entry.event_obj.as_ref(),
                    entry.apc_routine,
                    entry.apc_ctx,
                    entry.tid,
                );
                sync::wake_handle_waiters(entry.pid, entry.file_handle);
            }
            Ok(_) => {
                // Coalesced or consumed by another waiter; re-arm silently.
                let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                state.pending.push(PendingDirNotify {
                    ready: false,
                    ..entry
                });
                sync_counts(&state);
            }
            Err(_) => {
                write_io_status(entry.io_status_ptr, STATUS_CANCELLED, 0);
                if let Some(ev) = entry.event_obj.as_ref() {
                    let _ = sync::modify_event_object(ev, true, false);
                }
            }
        }
    }
}

pub(super) fn cancel_for_handle(pid: u64, file_handle: u64, io_status_filter: u64) -> usize {
    if PENDING_NOTIFY_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return 0;
    }
    let cancelled: Vec<PendingDirNotify> = {
        let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
        let mut out = Vec::new();
        let mut i = 0;
        while i < state.pending.len() {
            let matches = state.pending[i].pid == pid
                && state.pending[i].file_handle == file_handle
                && (io_status_filter == 0 || state.pending[i].io_status_ptr == io_status_filter);
            if matches {
                out.push(state.pending.remove(i));
            } else {
                i += 1;
            }
        }
        sync_counts(&state);
        out
    };
    let count = cancelled.len();
    for entry in cancelled {
        write_io_status(entry.io_status_ptr, STATUS_CANCELLED, 0);
        if let Some(ev) = entry.event_obj.as_ref() {
            let _ = sync::modify_event_object(ev, true, false);
        }
        if entry.apc_routine != 0 && entry.tid != 0 {
            let _ = sync::queue_user_apc(entry.tid, entry.apc_routine, [entry.apc_ctx, entry.io_status_ptr, 0]);
        }
    }
    if count > 0 {
        sync::wake_handle_waiters(pid, file_handle);
    }
    count
}

pub(super) fn forget_process(pid: u64) {
    if LOCAL_WATCH_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0
        && PENDING_NOTIFY_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0
    {
        return;
    }
    let mut dropped_pending = Vec::with_capacity(8);
    let mut dropped_watches = Vec::with_capacity(8);
    {
        let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
        let mut i = 0;
        while i < state.pending.len() {
            if state.pending[i].pid == pid {
                dropped_pending.push(state.pending.swap_remove(i));
            } else {
                i += 1;
            }
        }
        let mut j = 0;
        while j < state.local_watches.len() {
            if state.local_watches[j].pid == pid {
                dropped_watches.push(state.local_watches.swap_remove(j));
            } else {
                j += 1;
            }
        }
        sync_counts(&state);
    }
    drop(dropped_pending);
    for watch in &dropped_watches {
        for &tid in &watch.sync_waiters {
            let _ = multitask::wake_task(tid);
        }
    }
    drop(dropped_watches);
}

pub(super) fn nt_notify_change_directory_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, event_handle, apc_routine, apc_ctx) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let io_status_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let buffer = read_stack_arg(frame, 5).unwrap_or(0);
    let buffer_size = read_stack_arg(frame, 6).unwrap_or(0) as u32 as usize;
    let filter = read_stack_arg(frame, 7).unwrap_or(0) as u32;
    let watch_tree = (read_stack_arg(frame, 8).unwrap_or(0) as u8) != 0;

    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if io_status_ptr == 0 || filter == 0 || (filter & !FILE_NOTIFY_VALID_MASK) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if buffer != 0 && buffer_size < 16 {
        return STATUS_INVALID_PARAMETER;
    }
    let event_obj = if event_handle != 0 {
        let Some(obj) = sync::resolve_event_object(event_handle) else {
            return STATUS_INVALID_HANDLE;
        };
        let _ = sync::modify_event_object(&obj, false, false);
        Some(obj)
    } else {
        None
    };

    let cur_pid = current_win32_pid();
    let cur_tid = multitask::current_user_thread_id().unwrap_or(0);
    // On Windows NT, synchronous vs asynchronous directory notification is
    // governed by `FILE_SYNCHRONOUS_IO_{ALERT,NONALERT}` on the directory
    // handle, NOT by whether Event/ApcRoutine were supplied. Wine's
    // `FindFirstChangeNotificationW` / `FindNextChangeNotification` also open
    // the directory synchronously and call `NtNotifyChangeDirectoryFile` with
    // `Event=NULL`, `ApcRoutine=NULL`, and `Buffer=NULL` expecting immediate
    // arming (`STATUS_PENDING`) so the caller can wait on the directory handle.
    let is_sync_dir = multitask::with_current_user_process_state(|_, _, st| {
        st.win32_objects().sync_dir_fds.contains(&fd)
    })
    .unwrap_or(false);
    let is_async = !is_sync_dir || event_obj.is_some() || apc_routine != 0 || buffer == 0;
    let max_payload = if buffer == 0 {
        0
    } else {
        buffer_size.min(4096)
    };

    match vfs_socket::kernel_vfs_local_dir_path(fd) {
        Ok(Some(local_path)) => {
            let mut taken = Vec::with_capacity(16);
            let mut new_watch = Some(LocalDirWatch {
                pid: cur_pid,
                fd,
                dir_path: local_path.clone(),
                filter,
                watch_tree,
                events: VecDeque::new(),
                sync_waiters: Vec::new(),
                overflowed: false,
            });
            let mut old_dir_path = None;
            let immediate_overflowed = {
                let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                if let Some(watch) = state
                    .local_watches
                    .iter_mut()
                    .find(|w| w.pid == cur_pid && w.fd == fd)
                {
                    if let Some(mut fresh) = new_watch.take() {
                        old_dir_path = Some(core::mem::replace(&mut watch.dir_path, core::mem::take(&mut fresh.dir_path)));
                    }
                    watch.filter = filter;
                    watch.watch_tree = watch_tree;
                    if !watch.events.is_empty() || watch.overflowed {
                        Some(take_local_events_locked(watch, max_payload, &mut taken))
                    } else {
                        None
                    }
                } else {
                    if state.local_watches.len() >= MAX_WIN32_DIR_WATCHES {
                        drop(state);
                        drop(old_dir_path);
                        drop(new_watch);
                        return STATUS_NO_MEMORY;
                    }
                    if let Some(fresh) = new_watch.take() {
                        state.local_watches.push(fresh);
                    }
                    sync_counts(&state);
                    None
                }
            };
            drop(old_dir_path);
            drop(new_watch);
            let immediate = immediate_overflowed
                .map(|ov| serialize_taken_local_events(taken, max_payload, ov));
            if let Some(res) = immediate {
                let (iosb_status, _) = deliver_poll_result_to_current_user(
                    &res,
                    buffer,
                    buffer_size,
                    io_status_ptr,
                    event_obj.as_ref(),
                    apc_routine,
                    apc_ctx,
                    cur_tid,
                );
                return iosb_status;
            }
            if is_async {
                let pending_entry = PendingDirNotify {
                    pid: cur_pid,
                    tid: cur_tid,
                    fd,
                    remote_id: 0,
                    local_dir_path: Some(local_path),
                    file_handle,
                    filter,
                    watch_tree,
                    buffer,
                    buffer_size,
                    io_status_ptr,
                    event_obj,
                    apc_routine,
                    apc_ctx,
                    ready: false,
                };
                let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                if state.pending.len() >= MAX_WIN32_PENDING_DIR_NOTIFIES {
                    drop(state);
                    drop(pending_entry);
                    return STATUS_NO_MEMORY;
                }
                state.pending.push(pending_entry);
                sync_counts(&state);
                return STATUS_PENDING;
            }
            let mut taken = Vec::with_capacity(16);
            loop {
                if cur_tid == 0 || !multitask::is_user_task_alive(cur_tid) {
                    return STATUS_CANCELLED;
                }
                let armed = multitask::arm_block_current_task();
                if !armed {
                    return STATUS_CANCELLED;
                }
                taken.clear();
                let wait_outcome = {
                    let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                    if let Some(watch) = state
                        .local_watches
                        .iter_mut()
                        .find(|w| w.pid == cur_pid && w.fd == fd)
                    {
                        if !watch.events.is_empty() || watch.overflowed {
                            watch.sync_waiters.retain(|&id| id != cur_tid);
                            Ok(Some(take_local_events_locked(
                                watch,
                                max_payload,
                                &mut taken,
                            )))
                        } else {
                            if !watch.sync_waiters.contains(&cur_tid)
                                && watch.sync_waiters.len() < 64
                            {
                                watch.sync_waiters.push(cur_tid);
                            }
                            Ok(None)
                        }
                    } else {
                        Err(())
                    }
                };
                match wait_outcome {
                    Ok(Some(ov)) => {
                        let _ = multitask::cancel_block_current_task();
                        let res = serialize_taken_local_events(taken, max_payload, ov);
                        let (iosb_status, _) = deliver_poll_result_to_current_user(
                            &res,
                            buffer,
                            buffer_size,
                            io_status_ptr,
                            None,
                            0,
                            0,
                            cur_tid,
                        );
                        return iosb_status;
                    }
                    Err(()) => {
                        let _ = multitask::cancel_block_current_task();
                        return STATUS_CANCELLED;
                    }
                    Ok(None) => {}
                }
                let committed = multitask::commit_block_current_task_and_yield();
                {
                    let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                    if let Some(watch) = state
                        .local_watches
                        .iter_mut()
                        .find(|w| w.pid == cur_pid && w.fd == fd)
                    {
                        watch.sync_waiters.retain(|&id| id != cur_tid);
                    }
                }
                if committed.is_none() || !multitask::is_user_task_alive(cur_tid) {
                    let _ = multitask::cancel_block_current_task();
                    return STATUS_CANCELLED;
                }
            }
        }
        Ok(None) => {}
        Err(errno) => return linux_errno_to_ntstatus(errno),
    }

    let initial = match vfs_socket::kernel_vfs_win32_dir_notify_poll(
        fd,
        filter,
        watch_tree,
        true,
        max_payload,
    ) {
        Ok(res) => res,
        Err(errno) => return linux_errno_to_ntstatus(errno),
    };

    if initial.ready {
        let (iosb_status, _) = deliver_poll_result_to_current_user(
            &initial,
            buffer,
            buffer_size,
            io_status_ptr,
            event_obj.as_ref(),
            apc_routine,
            apc_ctx,
            cur_tid,
        );
        return iosb_status;
    }

    if is_async {
        let pending_entry = PendingDirNotify {
            pid: cur_pid,
            tid: cur_tid,
            fd,
            remote_id: initial.remote_id,
            local_dir_path: None,
            file_handle,
            filter,
            watch_tree,
            buffer,
            buffer_size,
            io_status_ptr,
            event_obj: event_obj.clone(),
            apc_routine,
            apc_ctx,
            ready: false,
        };
        {
            let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
            if state.pending.len() >= MAX_WIN32_PENDING_DIR_NOTIFIES {
                drop(state);
                drop(pending_entry);
                return STATUS_NO_MEMORY;
            }
            state.pending.push(pending_entry);
            sync_counts(&state);
        }
        // Re-poll after registration so events arriving concurrently are never missed.
        match vfs_socket::kernel_vfs_win32_dir_notify_poll(
            fd,
            filter,
            watch_tree,
            true,
            max_payload,
        ) {
            Ok(recheck) if recheck.ready => {
                let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                if let Some(pos) = state.pending.iter().position(|e| {
                    e.pid == cur_pid && e.fd == fd && e.io_status_ptr == io_status_ptr
                }) {
                    let removed = state.pending.remove(pos);
                    sync_counts(&state);
                    drop(state);
                    let (iosb_status, _) = deliver_poll_result_to_current_user(
                        &recheck,
                        removed.buffer,
                        removed.buffer_size,
                        removed.io_status_ptr,
                        removed.event_obj.as_ref(),
                        removed.apc_routine,
                        removed.apc_ctx,
                        removed.tid,
                    );
                    return iosb_status;
                }
                STATUS_PENDING
            }
            Ok(_) => STATUS_PENDING,
            Err(errno) => {
                let mut dropped = Vec::with_capacity(2);
                {
                    let mut state = WIN32_PENDING_DIR_NOTIFIES.lock();
                    let mut i = 0;
                    while i < state.pending.len() {
                        let e = &state.pending[i];
                        if e.pid == cur_pid && e.fd == fd && e.io_status_ptr == io_status_ptr {
                            dropped.push(state.pending.swap_remove(i));
                        } else {
                            i += 1;
                        }
                    }
                    sync_counts(&state);
                }
                drop(dropped);
                linux_errno_to_ntstatus(errno)
            }
        }
    } else {
        // Synchronous call with neither Event nor ApcRoutine: wait for the next directory change.
        match vfs_socket::kernel_vfs_win32_dir_notify_wait(fd, filter, watch_tree, max_payload) {
            Ok(res) => {
                let (iosb_status, _) = deliver_poll_result_to_current_user(
                    &res,
                    buffer,
                    buffer_size,
                    io_status_ptr,
                    None,
                    0,
                    0,
                    cur_tid,
                );
                iosb_status
            }
            Err(errno) => linux_errno_to_ntstatus(errno),
        }
    }
}
