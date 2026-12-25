//! Win32 thread/process handle resolution, suspend/resume, open/enumerate,
//! same-process VM read/write, LUID allocation, and minimal security descriptor.
//!
//! - **Owner:** `windows::process_thread` maps Win32 handle tokens to `kernel-ps`
//!   process/thread IDs and coordinates suspend counts and deferred activation.
//! - **Boundary:** Validates handles, target ABI (`UserAbi::Windows`), user
//!   buffer lengths (`<= 16 MiB` for VM read/write), and `usermem` copies.
//! - **Lifecycle:** Handle objects live in `st.win32_objects()`; `nt_open_*`
//!   and `nt_get_next_thread` allocate sequential handle IDs; `nt_resume_thread`
//!   clears `deferred_activation` after `sessiond` activation succeeds.
//! - **Concurrency:** Releases process-state locks before `sessiond` IPC or
//!   self-park; `NEXT_LUID` uses `Relaxed` atomic increment.
//! - **Failure:** Returns `NTSTATUS` (`STATUS_INVALID_HANDLE`,
//!   `STATUS_INVALID_PARAMETER`, `STATUS_ACCESS_DENIED`,
//!   `STATUS_SUSPEND_COUNT_EXCEEDED`, `STATUS_NO_MORE_ENTRIES`,
//!   `STATUS_NO_MEMORY`, `STATUS_BUFFER_TOO_SMALL`, `STATUS_UNSUCCESSFUL`).
//! - **Forbidden:** Never permit cross-process VM access in
//!   `nt_read_or_write_virtual_memory`; never open non-Windows threads via
//!   `nt_open_thread`.
//! - **Evidence:** Exercised by Win32 runtime and scheduler suspend/resume paths.

use alloc::vec::Vec;
use rustos_user_abi::windows::{
    HANDLE_CURRENT_PROCESS, HANDLE_CURRENT_THREAD, STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NO_MORE_ENTRIES,
    STATUS_SUCCESS, STATUS_SUSPEND_COUNT_EXCEEDED, WIN32_PROCESS_HANDLE_BASE,
    WIN32_THREAD_HANDLE_BASE,
};

use super::super::super::SyscallFrame;
use super::super::super::linux::service_ops::ipc_helpers;
use super::super::nt_dispatch::{
    linux_errno_to_ntstatus, read_stack_arg, write_user_u32_checked, write_user_u64,
};
use super::{ClientId64, STATUS_UNSUCCESSFUL};
use crate::multitask;
use crate::user::abi::UserAbi;
use crate::user::process_state::{Win32ProcessHandleObject, Win32ThreadHandleObject};
use crate::user::sysops::usermem;

pub(in crate::user::syscall::windows) fn resolve_thread_target(handle: u64) -> Option<(u64, u64, bool)> {
    if handle == HANDLE_CURRENT_THREAD {
        return Some((
            multitask::current_user_process_id()?,
            multitask::current_user_thread_id()?,
            false,
        ));
    }
    multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .threads
            .iter()
            .find(|t| t.handle == handle)
            .map(|t| (t.owner_pid, t.tid, t.deferred_activation))
    })
    .flatten()
}

pub(in crate::user::syscall::windows) fn resolve_thread_id(handle: u64) -> Option<u64> {
    resolve_thread_target(handle).map(|(_, tid, _)| tid)
}

pub(in crate::user::syscall::windows) fn resolve_process_id(handle: u64) -> Option<u64> {
    if handle == HANDLE_CURRENT_PROCESS {
        return multitask::current_user_process_id();
    }
    multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .processes
            .iter()
            .find(|p| p.handle == handle)
            .map(|p| p.pid)
    })
    .flatten()
}

fn win32_suspend_err_to_status(err: multitask::Win32SuspendError) -> u64 {
    match err {
        multitask::Win32SuspendError::CountExceeded => STATUS_SUSPEND_COUNT_EXCEEDED,
        multitask::Win32SuspendError::InvalidTarget => STATUS_INVALID_HANDLE,
        multitask::Win32SuspendError::Busy => STATUS_UNSUCCESSFUL,
    }
}

/// `NtResumeThread`: drops one suspension for any unstarted, blocked, ready, or
/// running thread and schedules it when the per-thread count hits zero.
pub(in crate::user::syscall::windows) fn nt_resume_thread(thread_handle: u64, prev_count_ptr: u64) -> u64 {
    let Some((owner_pid, tid, deferred_activation)) = resolve_thread_target(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let previous = if deferred_activation
        && multitask::win32_suspend_count(owner_pid, tid) == Some(1)
    {
        if let Err(errno) = ipc_helpers::win32_activate_child_via_sessiond(owner_pid) {
            return linux_errno_to_ntstatus(errno);
        }
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            for t in st.win32_objects_mut().threads.iter_mut() {
                if t.tid == tid {
                    t.deferred_activation = false;
                }
            }
        });
        1
    } else {
        match multitask::win32_resume_thread(owner_pid, tid) {
            Ok(prev) => prev,
            Err(err) => return win32_suspend_err_to_status(err),
        }
    };
    if prev_count_ptr != 0 {
        return write_user_u32_checked(prev_count_ptr, previous);
    }
    STATUS_SUCCESS
}

/// `NtSuspendThread`: increments the target thread's suspend count (up to 127),
/// parks running/ready/self threads off CPU cleanly via the scheduler, and
/// publishes their stopped context for `NtGetContextThread`/`NtSetContextThread`.
pub(in crate::user::syscall::windows) fn nt_suspend_thread(thread_handle: u64, prev_count_ptr: u64) -> u64 {
    let Some((owner_pid, tid, _)) = resolve_thread_target(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let previous = match multitask::win32_suspend_thread(owner_pid, tid) {
        Ok(prev) => prev,
        Err(err) => return win32_suspend_err_to_status(err),
    };
    if prev_count_ptr != 0 {
        let write_status = write_user_u32_checked(prev_count_ptr, previous);
        if write_status != STATUS_SUCCESS {
            return write_status;
        }
    }
    if Some(tid) == multitask::current_user_thread_id() {
        multitask::win32_park_if_self_suspended();
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_open_thread(frame: &SyscallFrame) -> u64 {
    let (handle_ptr, _access, _oa_ptr, client_id_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    if handle_ptr == 0 || client_id_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(cid) = usermem::read_current_user_struct::<ClientId64>(client_id_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let tid = cid.unique_thread;
    let cur_pid = multitask::current_user_process_id().unwrap_or(0);
    let target_pid = if cid.unique_process != 0 {
        cid.unique_process
    } else {
        cur_pid
    };
    if tid == 0
        // abi(identity): Windows process and thread creation
        || multitask::user_target_abi_if_alive(target_pid, tid) != Some(UserAbi::Windows)
    {
        return STATUS_INVALID_HANDLE;
    }
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_THREAD_HANDLE_BASE + objs.next_thread_seq + 1;
        objs.next_thread_seq += 1;
        objs.threads.push(Win32ThreadHandleObject {
            handle: h,
            owner_pid: target_pid,
            tid,
            teb_address: 0,
            start_address: 0,
            deferred_activation: false,
        });
        h
    });
    match handle {
        Some(h) => write_user_u64(handle_ptr, h),
        None => STATUS_NO_MEMORY,
    }
}

pub(in crate::user::syscall::windows) fn nt_open_process(frame: &SyscallFrame) -> u64 {
    let (handle_ptr, _access, _oa_ptr, client_id_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    if handle_ptr == 0 || client_id_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(cid) = usermem::read_current_user_struct::<ClientId64>(client_id_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let pid = cid.unique_process;
    if pid == 0 || multitask::user_target_abi_if_alive(pid, 0).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_PROCESS_HANDLE_BASE + objs.next_process_seq + 1;
        objs.next_process_seq += 1;
        objs.processes.push(Win32ProcessHandleObject { handle: h, pid });
        h
    });
    match handle {
        Some(h) => write_user_u64(handle_ptr, h),
        None => STATUS_NO_MEMORY,
    }
}

pub(in crate::user::syscall::windows) fn nt_read_or_write_virtual_memory(frame: &SyscallFrame, is_write: bool) -> u64 {
    let (proc_handle, base_addr, buf_ptr, num_bytes) =
        (frame.r10, frame.rdx, frame.r8, frame.r9 as usize);
    let ret_bytes_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let Some(target_pid) = resolve_process_id(proc_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if multitask::current_user_process_id() != Some(target_pid) {
        return STATUS_ACCESS_DENIED;
    }
    if num_bytes > 16 * 1024 * 1024 {
        return STATUS_INVALID_PARAMETER;
    }
    if num_bytes > 0 {
        let mut tmp = Vec::new();
        if tmp.try_reserve_exact(num_bytes).is_err() {
            return STATUS_NO_MEMORY;
        }
        tmp.resize(num_bytes, 0);
        if is_write {
            if usermem::copy_from_current_user_exact(buf_ptr, &mut tmp).is_err()
                || usermem::write_current_user_bytes(base_addr, &tmp).is_err()
            {
                return STATUS_ACCESS_DENIED;
            }
        } else if usermem::copy_from_current_user_exact(base_addr, &mut tmp).is_err()
            || usermem::write_current_user_bytes(buf_ptr, &tmp).is_err()
        {
            return STATUS_ACCESS_DENIED;
        }
    }
    if ret_bytes_ptr != 0 {
        let _ = write_user_u64(ret_bytes_ptr, num_bytes as u64);
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_allocate_locally_unique_id(luid_ptr: u64) -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT_LUID: AtomicU64 = AtomicU64::new(0x1000);
    if luid_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let val = NEXT_LUID.fetch_add(1, Ordering::Relaxed);
    write_user_u64(luid_ptr, val)
}

pub(in crate::user::syscall::windows) fn nt_query_security_object(frame: &SyscallFrame) -> u64 {
    let (_handle, _sec_info, buf_ptr, length) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as usize,
    );
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    // Minimal self-relative SECURITY_DESCRIPTOR (20 bytes).
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, 20);
    }
    if length < 20 || buf_ptr == 0 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mut sd = [0_u8; 20];
    sd[0] = 1; // Revision
    sd[2..4].copy_from_slice(&0x8000_u16.to_le_bytes()); // SE_SELF_RELATIVE
    if usermem::write_current_user_bytes(buf_ptr, &sd).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// Enumerates live Win32 threads of `process_handle` (`NtGetNextThread`).
pub(in crate::user::syscall::windows) fn nt_get_next_thread(frame: &SyscallFrame) -> u64 {
    let (proc_handle, cur_thread_handle, _access, _attrs) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let _flags = read_stack_arg(frame, 4).unwrap_or(0);
    let Ok(out_handle_ptr) = read_stack_arg(frame, 5) else {
        return STATUS_INVALID_PARAMETER;
    };
    if out_handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(target_pid) = resolve_process_id(proc_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let cur_pid = multitask::current_user_process_id().unwrap_or(0);
    if target_pid != cur_pid {
        return STATUS_NO_MORE_ENTRIES;
    }
    let prev_tid = if cur_thread_handle == 0 {
        None
    } else {
        let Some(tid) = resolve_thread_id(cur_thread_handle) else {
            return STATUS_INVALID_HANDLE;
        };
        Some(tid)
    };
    let snapshot = multitask::with_current_user_process_state(|_, _, st| {
        let main_teb = st.windows_runtime().map(|r| r.teb_address).unwrap_or(0);
        let mut candidates: Vec<(u64, u64)> = Vec::new();
        candidates.push((cur_pid, main_teb));
        for entry in &st.win32_objects().threads {
            if entry.tid != 0 && !candidates.iter().any(|(tid, _)| *tid == entry.tid) {
                candidates.push((entry.tid, entry.teb_address));
            }
        }
        candidates
    });
    let Some(candidates) = snapshot else {
        return STATUS_INVALID_HANDLE;
    };
    let live_tids: Vec<(u64, u64)> = candidates
        .into_iter()
        .filter(|(tid, _)| multitask::is_user_task_alive(*tid))
        .collect();
    let next = match prev_tid {
        None => live_tids.first().copied(),
        Some(prev) => live_tids
            .iter()
            .position(|(tid, _)| *tid == prev)
            .and_then(|pos| live_tids.get(pos + 1).copied()),
    };
    let Some((next_tid, teb_addr)) = next else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let next_handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_THREAD_HANDLE_BASE + objs.next_thread_seq + 1;
        objs.next_thread_seq += 1;
        objs.threads.push(Win32ThreadHandleObject {
            handle: h,
            owner_pid: cur_pid,
            tid: next_tid,
            teb_address: teb_addr,
            start_address: 0,
            deferred_activation: false,
        });
        h
    });
    match next_handle {
        Some(h) => write_user_u64(out_handle_ptr, h),
        None => STATUS_INVALID_HANDLE,
    }
}
