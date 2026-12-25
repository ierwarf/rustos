//! Windows NT I/O Completion Port (IOCP) objects and packet queues.

use alloc::sync::Arc;
use alloc::vec::Vec;

use rustos_user_abi::windows::{
    STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS, STATUS_TIMEOUT,
};

use super::super::super::SyscallFrame;

/// `STATUS_ACCESS_VIOLATION`: a completion could not be written to user memory.
const STATUS_ACCESS_VIOLATION: u64 = 0xC000_0005;
use super::super::nt_dispatch::{read_stack_arg, write_user_u32_checked, write_user_u64};
use super::objects::{
    SyncKind, create_object, current_object, install_handle, object_name, open_object,
};
use super::{
    SyncWaiter, WAIT_TARGET_SLOTS, WIN32_SYNC_WAITERS, WaitTarget, clear_sync_waiter,
    collect_locked, deadline_from_nt_timeout, register_sync_waiter, wake_tasks,
};
use crate::multitask;
use crate::user::process_state::{Win32IoCompletionPacket, Win32IoCompletionQueue, Win32SyncObject};
use crate::user::sysops::usermem;

fn port_queue(object: &Win32SyncObject) -> Option<&Win32IoCompletionQueue> {
    object.completion_queue()
}

/// Return undelivered packets before waking a replacement waiter. The queue
/// lock and the wait-table lock must never be nested.
fn requeue_front(object: &Win32SyncObject, packets: &[Win32IoCompletionPacket]) {
    let Some(queue) = port_queue(object) else {
        debug_assert!(false, "requeue_front called on non-IOCP sync object");
        return;
    };
    queue.requeue_front(packets);
    wake_iocp_waiter(object.id());
}

pub(in crate::user::syscall::windows) fn current_iocp_object(
    handle: u64,
) -> Option<Arc<Win32SyncObject>> {
    let obj = current_object(handle)?;
    obj.completion_queue().is_some().then_some(obj)
}

pub(in crate::user::syscall::windows) fn post_completion(
    object: &Arc<Win32SyncObject>,
    key: u64,
    apc_ctx: u64,
    status: i32,
    info: u64,
) {
    let Some(queue) = port_queue(object) else {
        debug_assert!(false, "post_completion called on non-IOCP sync object");
        return;
    };
    queue.push(Win32IoCompletionPacket {
        key,
        apc_ctx,
        status,
        info,
    });
    wake_iocp_waiter(object.id());
}

fn wake_iocp_waiter(id: u64) {
    let wakes = {
        let mut table = WIN32_SYNC_WAITERS.lock();
        collect_locked(
            &mut table,
            |waiter| {
                waiter.targets[..waiter.count]
                    .iter()
                    .any(|t| *t == WaitTarget::Object { id })
            },
            1,
        )
    };
    wake_tasks(&wakes);
}

fn dequeue_blocking(
    object: &Arc<Win32SyncObject>,
    max_packets: usize,
    timeout_ptr: u64,
) -> Result<Option<Vec<Win32IoCompletionPacket>>, u64> {
    let deadline = deadline_from_nt_timeout(timeout_ptr)?;
    let id = object.id();
    let queue = port_queue(object).ok_or(STATUS_INVALID_HANDLE)?;
    let cur_tid = multitask::current_user_thread_id().unwrap_or(0);
    if cur_tid == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }

    loop {
        let popped = queue.pop_batch(max_packets);
        if !popped.is_empty() {
            return Ok(Some(popped));
        }
        if matches!(deadline, Some((_, true))) {
            return Ok(None);
        }
        while !multitask::arm_block_current_task() {
            if let Some((tick, _)) = deadline
                && tick.reached()
            {
                return Ok(None);
            }
            multitask::cond_resched();
        }

        let mut targets = [WaitTarget::None; WAIT_TARGET_SLOTS];
        targets[0] = WaitTarget::Object { id };
        if !register_sync_waiter(SyncWaiter {
            task_id: cur_tid,
            count: 1,
            targets,
            completed: false,
        }) {
            let _ = multitask::cancel_block_current_task();
            return Err(STATUS_NO_MEMORY);
        }

        // Re-check queue after waiter registration to prevent lost wakeups.
        let recheck = queue.pop_batch(max_packets);
        if !recheck.is_empty() {
            clear_sync_waiter(cur_tid);
            let _ = multitask::cancel_block_current_task();
            return Ok(Some(recheck));
        }

        if let Some((tick, _)) = deadline {
            if tick.reached() {
                clear_sync_waiter(cur_tid);
                let _ = multitask::cancel_block_current_task();
                return Ok(None);
            }
            if !crate::arch::rtc::arm_sleep_waiter_until(cur_tid, tick) {
                clear_sync_waiter(cur_tid);
                let _ = multitask::cancel_block_current_task();
                return Err(STATUS_NO_MEMORY);
            }
        }

        let committed = multitask::commit_block_current_task_and_yield();
        clear_sync_waiter(cur_tid);
        if deadline.is_some() {
            crate::arch::rtc::disarm_sleep_waiter(cur_tid);
        }
        if committed.is_none() {
            return Err(STATUS_INVALID_PARAMETER);
        }

        if let Some((tick, _)) = deadline
            && tick.reached()
        {
            let final_pop = queue.pop_batch(max_packets);
            if !final_pop.is_empty() {
                return Ok(Some(final_pop));
            }
            return Ok(None);
        }
    }
}

pub(in crate::user::syscall::windows) fn nt_create_io_completion(
    frame: &SyscallFrame,
    is_create: bool,
) -> u64 {
    let (handle_ptr, _access, oa_ptr) = (frame.r10, frame.rdx, frame.r8);
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let name = object_name(oa_ptr);
    let object = if is_create {
        let max_concurrency = frame.r9 as u32;
        create_object(name, SyncKind::IoCompletion, |name| {
            Win32SyncObject::io_completion(name, max_concurrency)
        })
    } else {
        open_object(name, SyncKind::IoCompletion)
    };
    match object {
        Ok(object) => install_handle(handle_ptr, object),
        Err(status) => status,
    }
}

pub(in crate::user::syscall::windows) fn nt_query_io_completion(frame: &SyscallFrame) -> u64 {
    let (handle, info_class, buf_ptr, len) = (frame.r10, (frame.rdx as u32) as u64, frame.r8, frame.r9 as u32);
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let Some(object) = current_iocp_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, 4);
    }
    if len < 4 || buf_ptr == 0 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let Some(queue) = port_queue(&object) else {
        return STATUS_INVALID_HANDLE;
    };
    let depth = queue.depth();
    write_user_u32_checked(buf_ptr, depth)
}

pub(in crate::user::syscall::windows) fn nt_set_io_completion(
    frame: &SyscallFrame,
    is_ex: bool,
) -> u64 {
    let (handle, key, apc_ctx, status, info) = if is_ex {
        let (handle, _reserve, key, apc_ctx) = (frame.r10, frame.rdx, frame.r8, frame.r9);
        let status = read_stack_arg(frame, 4).unwrap_or(0) as i32;
        let info = read_stack_arg(frame, 5).unwrap_or(0);
        (handle, key, apc_ctx, status, info)
    } else {
        let (handle, key, apc_ctx, status) = (frame.r10, frame.rdx, frame.r8, frame.r9 as i32);
        let info = read_stack_arg(frame, 4).unwrap_or(0);
        (handle, key, apc_ctx, status, info)
    };
    let Some(object) = current_iocp_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    post_completion(&object, key, apc_ctx, status, info);
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_remove_io_completion(frame: &SyscallFrame) -> u64 {
    let (handle, key_ptr, apc_ptr, io_status_ptr) = (frame.r10, frame.rdx, frame.r8, frame.r9);
    let timeout_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let Some(object) = current_iocp_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if key_ptr == 0 || apc_ptr == 0 || io_status_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    match dequeue_blocking(&object, 1, timeout_ptr) {
        Ok(Some(pkts)) => {
            let pkt = pkts[0];
            let mut io_status = [0u8; 16];
            io_status[..8].copy_from_slice(&(pkt.status as u64).to_le_bytes());
            io_status[8..].copy_from_slice(&pkt.info.to_le_bytes());
            if write_user_u64(key_ptr, pkt.key) != STATUS_SUCCESS
                || write_user_u64(apc_ptr, pkt.apc_ctx) != STATUS_SUCCESS
                || usermem::write_current_user_bytes(io_status_ptr, &io_status).is_err()
            {
                requeue_front(&object, &pkts);
                return STATUS_ACCESS_VIOLATION;
            }
            STATUS_SUCCESS
        }
        Ok(None) => {
            let _ = write_user_u64(apc_ptr, 0);
            STATUS_TIMEOUT
        }
        Err(status) => status,
    }
}

pub(in crate::user::syscall::windows) fn nt_remove_io_completion_ex(frame: &SyscallFrame) -> u64 {
    let (handle, entries_ptr, count, removed_ptr) = (frame.r10, frame.rdx, frame.r8 as u32, frame.r9);
    let timeout_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let Some(object) = current_iocp_object(handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if entries_ptr == 0 || removed_ptr == 0 || count == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let max = (count as usize).min(1024);
    match dequeue_blocking(&object, max, timeout_ptr) {
        Ok(Some(pkts)) => {
            for (idx, pkt) in pkts.iter().enumerate() {
                let mut entry = [0_u8; 32];
                entry[0..8].copy_from_slice(&pkt.key.to_le_bytes());
                entry[8..16].copy_from_slice(&pkt.apc_ctx.to_le_bytes());
                entry[16..24].copy_from_slice(&(pkt.status as i64).to_le_bytes());
                entry[24..32].copy_from_slice(&pkt.info.to_le_bytes());
                let written = entries_ptr
                    .checked_add((idx * 32) as u64)
                    .is_some_and(|at| usermem::write_current_user_bytes(at, &entry).is_ok());
                if !written {
                    requeue_front(&object, &pkts);
                    return STATUS_ACCESS_VIOLATION;
                }
            }
            let status = write_user_u32_checked(removed_ptr, pkts.len() as u32);
            if status != STATUS_SUCCESS {
                requeue_front(&object, &pkts);
            }
            status
        }
        Ok(None) => {
            let _ = write_user_u32_checked(removed_ptr, 0);
            STATUS_TIMEOUT
        }
        Err(status) => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoring_failed_copyout_precedes_packets_posted_during_copyout() {
        let port = Win32SyncObject::io_completion(None, 2);
        post_completion(&port, 11, 0x1000, 0, 42);
        post_completion(&port, 22, 0x2000, -1, 0);
        let Some(queue) = port_queue(&port) else {
            panic!("io completion object must expose a queue");
        };
        let first = queue.pop_batch(2);
        post_completion(&port, 33, 0x3000, 0, 4);
        requeue_front(&port, &first);
        assert_eq!(queue.depth(), 3);
        let delivered = queue.pop_batch(4);
        assert_eq!(
            delivered.iter().map(|packet| packet.key).collect::<Vec<_>>(),
            [11, 22, 33],
        );
        assert_eq!(delivered[0].info, 42);
        assert_eq!(queue.depth(), 0);
    }
}
