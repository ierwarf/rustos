//! Windows NT threads, cross-process memory, security tokens, and SEH exceptions.
//!
//! Replaces `wineserver` / `ntdll/unix` thread, context, process-inspection,
//! and exception-dispatch paths using RustOS `kernel-ps` task creation.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::windows::{
    HANDLE_CURRENT_PROCESS, HANDLE_CURRENT_THREAD, PAGE_READWRITE, PAGE_SIZE, STATUS_ACCESS_DENIED,
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NO_MORE_ENTRIES, STATUS_NO_SUCH_FILE,
    STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    STATUS_SUSPEND_COUNT_EXCEEDED, STATUS_THREAD_IS_TERMINATING, WIN32_PROCESS_HANDLE_BASE,
    WIN32_THREAD_HANDLE_BASE,
};
use x86_64::VirtAddr;
use x86_64::structures::paging::PageTableFlags;

use super::super::linux::service_ops::{ipc_helpers, vfs_meta};
use super::super::{
    SyscallFrame, USER_RFLAGS_FORBIDDEN_MASK, USER_RFLAGS_RESERVED_BIT_1, current_syscall_xmm_mut,
    stopped_syscall_frame_and_xmm, syscall_return_contract,
};
use super::nt_dispatch::{
    alloc_win32_zeroed_pages, current_win32_pid, find_ntdll_export_address, linux_errno_to_ntstatus,
    map_win32_file_handle, read_stack_arg, read_user_u64, translate_dos_path,
    write_user_u32_checked, write_user_u64,
};
use crate::io::session::ConsoleSessionHandle;
use crate::memory::paging;
use crate::multitask;
use crate::user::abi::UserAbi;
use crate::user::process_state::{
    Win32ProcessHandleObject, Win32ThreadHandleObject, WindowsThreadRuntimeState,
};
use crate::user::sysops::usermem;

/// `THREAD_CREATE_FLAGS_CREATE_SUSPENDED` of `winternl.h`. Wine's `CreateRemoteThread` always
/// creates the thread suspended with this flag and resumes it afterwards, so a wrong value
/// starts every thread at creation (0x4 is `HIDE_FROM_DEBUGGER`).
const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u64 = 0x0000_0001;
const PS_ATTRIBUTE_CLIENT_ID: u64 = 0x0001_0003;
const PS_ATTRIBUTE_TEB_ADDRESS: u64 = 0x0001_0004;
const DEFAULT_THREAD_STACK_RESERVE: u64 = 1024 * 1024;
const DEFAULT_THREAD_STACK_COMMIT: u64 = 64 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ClientId64 {
    unique_process: u64,
    unique_thread: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PsAttribute64 {
    attribute: u64,
    size: u64,
    value: u64,
    return_length: u64,
}

pub(super) fn resolve_thread_target(handle: u64) -> Option<(u64, u64, bool)> {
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

pub(super) fn resolve_thread_id(handle: u64) -> Option<u64> {
    resolve_thread_target(handle).map(|(_, tid, _)| tid)
}

pub(super) fn resolve_process_id(handle: u64) -> Option<u64> {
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

/// Populate baseline x64 TEB fields (Tib, Peb, activation context stack, static unicode buffer).
fn write_child_teb(
    teb_va: u64,
    teb_size: u64,
    peb_va: u64,
    stack_base: u64,
    stack_top: u64,
) -> Result<(), u64> {
    let lcid = super::platform::lcid()?;
    let mut teb_page = vec![0_u8; teb_size as usize];
    teb_page[0x00..0x08].copy_from_slice(&u64::MAX.to_le_bytes()); // ExceptionList = -1
    teb_page[0x08..0x10].copy_from_slice(&stack_top.to_le_bytes()); // Tib.StackBase
    teb_page[0x10..0x18].copy_from_slice(&stack_base.to_le_bytes()); // Tib.StackLimit
    teb_page[0x20..0x28].copy_from_slice(&0x1e00_u64.to_le_bytes()); // FiberData
    teb_page[0x30..0x38].copy_from_slice(&teb_va.to_le_bytes()); // Tib.Self
    teb_page[0x60..0x68].copy_from_slice(&peb_va.to_le_bytes()); // Peb
    teb_page[0x108..0x10c].copy_from_slice(&u32::from(lcid).to_le_bytes()); // CurrentLocale
    let frame_cache = teb_va + 0x298;
    teb_page[0x298..0x2a0].copy_from_slice(&frame_cache.to_le_bytes()); // FrameListCache.Flink
    teb_page[0x2a0..0x2a8].copy_from_slice(&frame_cache.to_le_bytes()); // FrameListCache.Blink
    teb_page[0x2c8..0x2d0].copy_from_slice(&(teb_va + 0x290).to_le_bytes()); // ActivationContextStackPointer
    teb_page[0x125a..0x125c].copy_from_slice(&((261_u16 * 2).to_le_bytes())); // StaticUnicodeString.MaximumLength
    teb_page[0x1260..0x1268].copy_from_slice(&(teb_va + 0x1268).to_le_bytes()); // StaticUnicodeString.Buffer
    if stack_base != 0 {
        teb_page[0x1478..0x1480].copy_from_slice(&stack_base.to_le_bytes()); // DeallocationStack
    }
    usermem::write_current_user_bytes(teb_va, &teb_page).map_err(|_| STATUS_NO_MEMORY)
}

pub(super) fn nt_create_thread_ex(frame: &SyscallFrame) -> u64 {
    let (handle_ptr, _access, _oa_ptr, proc_handle) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let start_routine = read_stack_arg(frame, 4).unwrap_or(0);
    let argument = read_stack_arg(frame, 5).unwrap_or(0);
    let create_flags = read_stack_arg(frame, 6).unwrap_or(0);
    let _zero_bits = read_stack_arg(frame, 7).unwrap_or(0);
    let stack_commit = read_stack_arg(frame, 8).unwrap_or(0);
    let stack_reserve = read_stack_arg(frame, 9).unwrap_or(0);
    let attr_list_ptr = read_stack_arg(frame, 10).unwrap_or(0);

    if handle_ptr == 0 || start_routine == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if proc_handle != HANDLE_CURRENT_PROCESS {
        let cur_pid = multitask::current_user_process_id();
        if resolve_process_id(proc_handle) != cur_pid {
            return STATUS_INVALID_HANDLE;
        }
    }
    let Some(pid) = multitask::current_user_process_id() else {
        return STATUS_INVALID_PARAMETER;
    };
    let console_session = multitask::current_user_snapshot()
        .map(|s| s.console_session())
        .unwrap_or(ConsoleSessionHandle::from_raw(0));

    let reserve = stack_reserve
        .max(DEFAULT_THREAD_STACK_RESERVE)
        .next_multiple_of(PAGE_SIZE)
        .min(16 * 1024 * 1024);
    let commit = stack_commit
        .max(DEFAULT_THREAD_STACK_COMMIT)
        .next_multiple_of(PAGE_SIZE)
        .min(reserve);

    let rw_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;

    let Some(stack_base) = alloc_win32_zeroed_pages(reserve, PAGE_READWRITE as u32, rw_flags)
    else {
        return STATUS_NO_MEMORY;
    };
    let stack_top = stack_base + reserve;
    let _ = commit;

    let teb_size = 4 * PAGE_SIZE;
    let Some(teb_va) = alloc_win32_zeroed_pages(teb_size, PAGE_READWRITE as u32, rw_flags) else {
        return STATUS_NO_MEMORY;
    };

    let peb_va = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.windows_runtime().map(|r| r.peb_address).unwrap_or(0)
    })
    .unwrap_or(0);
    if let Err(err) = write_child_teb(teb_va, teb_size, peb_va, stack_base, stack_top) {
        return err;
    }

    let (ntdll_ldr_init, ntdll_rtl_start) = multitask::with_current_user_process_state_mut(|_, _, st| {
        (
            find_ntdll_export_address(st, "LdrInitializeThunk"),
            find_ntdll_export_address(st, "RtlUserThreadStart"),
        )
    })
    .unwrap_or((None, None));

    // Reserve shadow space + return slot cleanly aligned on x64 ABI (rsp % 16 == 8 before entry).
    let target_rsp = stack_top - 0x28;
    let (entry_rip, child_rsp, rcx_arg, rdx_arg) =
        if let (Some(ldr_init), Some(rtl_start)) = (ntdll_ldr_init, ntdll_rtl_start) {
            // Place a full x64 CONTEXT above the initial LdrInitializeThunk stack frame so
            // loader_init() runs alloc_thread_tls(), fls_alloc_data(), and DLL_THREAD_ATTACH
            // before handing off to RtlUserThreadStart(start_routine, argument).
            let ctx_va = stack_top - 0x500;
            let mut ctx_buf = [0_u8; 1232];
            ctx_buf[0x30..0x34].copy_from_slice(&0x0010_000b_u32.to_le_bytes()); // CONTEXT_FULL (ctrl|int)
            ctx_buf[0x38..0x3a].copy_from_slice(&user_code_selector().to_le_bytes()); // SegCs
            ctx_buf[0x42..0x44].copy_from_slice(&user_data_selector().to_le_bytes()); // SegSs
            ctx_buf[0x44..0x48].copy_from_slice(&0x0000_0202_u32.to_le_bytes()); // EFlags
            ctx_buf[0x80..0x88].copy_from_slice(&start_routine.to_le_bytes()); // Rcx
            ctx_buf[0x88..0x90].copy_from_slice(&argument.to_le_bytes()); // Rdx
            ctx_buf[0x98..0xa0].copy_from_slice(&target_rsp.to_le_bytes()); // Rsp
            ctx_buf[0xf8..0x100].copy_from_slice(&rtl_start.to_le_bytes()); // Rip
            if usermem::write_current_user_bytes(ctx_va, &ctx_buf).is_err() {
                return STATUS_NO_MEMORY;
            }
            (ldr_init, ctx_va - 0x28, ctx_va, 0)
        } else if let Some(rtl_start) = ntdll_rtl_start {
            (rtl_start, target_rsp, start_routine, argument)
        } else {
            (start_routine, target_rsp, argument, 0)
        };

    let mut bootstrap = multitask::UserTaskBootstrap::new(
        // abi(identity): Windows process and thread creation
        UserAbi::Windows,
        VirtAddr::new(entry_rip),
        VirtAddr::new(child_rsp),
    );
    bootstrap.console_session = console_session;
    bootstrap.windows_thread_state = Some(WindowsThreadRuntimeState::new(0, teb_va));
    bootstrap.registers = multitask::UserTaskRegisters {
        rcx: rcx_arg,
        rdx: rdx_arg,
        r11: 0x202,
        ..multitask::UserTaskRegisters::default()
    };

    let child_tid = match multitask::spawn_user_thread_suspended(bootstrap) {
        Ok(tid) => tid,
        Err(_) => return STATUS_NO_MEMORY,
    };

    // Stamp ClientId + RealClientId in child TEB (+0x40..+0x50, +0x07d8..+0x07e8).
    // Note: +0x17c8 is FlsSlots and must remain zero-initialized for RtlFlsGetValue.
    let mut cid_bytes = [0_u8; 16];
    cid_bytes[0..8].copy_from_slice(&pid.to_le_bytes());
    cid_bytes[8..16].copy_from_slice(&child_tid.to_le_bytes());
    let _ = usermem::write_current_user_bytes(teb_va + 0x40, &cid_bytes);
    let _ = usermem::write_current_user_bytes(teb_va + 0x07d8, &cid_bytes);

    let cur_pid = current_win32_pid();
    let suspended = (create_flags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
    let thread_handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_THREAD_HANDLE_BASE + objs.next_thread_seq + 1;
        objs.next_thread_seq += 1;
        objs.threads.push(Win32ThreadHandleObject {
            handle: h,
            owner_pid: cur_pid,
            tid: child_tid,
            teb_address: teb_va,
            start_address: start_routine,
            deferred_activation: false,
        });
        h
    });
    let Some(thread_handle) = thread_handle else {
        let _ = multitask::terminate_user_task(child_tid);
        return STATUS_NO_MEMORY;
    };

    if write_user_u64(handle_ptr, thread_handle) != STATUS_SUCCESS {
        let _ = multitask::terminate_user_task(child_tid);
        return STATUS_INVALID_PARAMETER;
    }

    if attr_list_ptr != 0
        && let Ok(total_len) = read_user_u64(attr_list_ptr)
        && total_len >= 8 + size_of::<PsAttribute64>() as u64
    {
        let count = ((total_len as usize) - 8) / size_of::<PsAttribute64>();
        for i in 0..count.min(8) {
            let off = attr_list_ptr + 8 + (i * size_of::<PsAttribute64>()) as u64;
            let Ok(attr) = usermem::read_current_user_struct::<PsAttribute64>(off) else {
                break;
            };
            if attr.attribute == PS_ATTRIBUTE_CLIENT_ID && attr.value != 0 && attr.size >= 16 {
                let _ = usermem::write_current_user_bytes(attr.value, &cid_bytes);
            } else if attr.attribute == PS_ATTRIBUTE_TEB_ADDRESS
                && attr.value != 0
                && attr.size >= 8
            {
                let _ = write_user_u64(attr.value, teb_va);
            }
        }
    }

    if !suspended {
        if !multitask::activate_suspended_user_task(child_tid) {
            let _ = multitask::terminate_user_task(child_tid);
            return STATUS_NO_MEMORY;
        }
        multitask::set_next_spawn_pick_hint(child_tid);
        multitask::request_deferred_reschedule();
    }

    STATUS_SUCCESS
}

pub(super) fn nt_create_thread(frame: &SyscallFrame) -> u64 {
    // Legacy NtCreateThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
    //   ClientId, ThreadContext, InitialTeb, CreateSuspended)
    let (handle_ptr, _access, _oa_ptr, proc_handle) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let client_id_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let context_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let initial_teb_ptr = read_stack_arg(frame, 6).unwrap_or(0);
    let create_suspended = (read_stack_arg(frame, 7).unwrap_or(0) as u8) != 0;
    if handle_ptr == 0 || context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if proc_handle != HANDLE_CURRENT_PROCESS
        && resolve_process_id(proc_handle) != multitask::current_user_process_id()
    {
        return STATUS_INVALID_HANDLE;
    }
    let Some(pid) = multitask::current_user_process_id() else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut ctx_buf = [0_u8; 1232];
    if usermem::copy_from_current_user_exact(context_ptr, &mut ctx_buf).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    let rip = u64::from_le_bytes(ctx_buf[0xf8..0x100].try_into().unwrap_or([0; 8]));
    let rsp = u64::from_le_bytes(ctx_buf[0x98..0xa0].try_into().unwrap_or([0; 8]));
    let rcx = u64::from_le_bytes(ctx_buf[0x80..0x88].try_into().unwrap_or([0; 8]));
    let rdx = u64::from_le_bytes(ctx_buf[0x88..0x90].try_into().unwrap_or([0; 8]));
    if rip < paging::USER_SPACE_BASE || rsp < paging::USER_SPACE_BASE {
        return STATUS_INVALID_PARAMETER;
    }
    let _ = initial_teb_ptr;
    let rw_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    let teb_size = 4 * PAGE_SIZE;
    let Some(teb_va) = alloc_win32_zeroed_pages(teb_size, PAGE_READWRITE as u32, rw_flags)
    else {
        return STATUS_NO_MEMORY;
    };
    let peb_va = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.windows_runtime().map(|r| r.peb_address).unwrap_or(0)
    })
    .unwrap_or(0);
    if let Err(err) = write_child_teb(teb_va, teb_size, peb_va, 0, rsp) {
        return err;
    }

    let mut bootstrap =
        // abi(identity): Windows process and thread creation
        multitask::UserTaskBootstrap::new(UserAbi::Windows, VirtAddr::new(rip), VirtAddr::new(rsp));
    bootstrap.windows_thread_state = Some(WindowsThreadRuntimeState::new(0, teb_va));
    bootstrap.registers = multitask::UserTaskRegisters {
        rcx,
        rdx,
        r11: 0x202,
        ..multitask::UserTaskRegisters::default()
    };
    let Ok(child_tid) = multitask::spawn_user_thread_suspended(bootstrap) else {
        return STATUS_NO_MEMORY;
    };
    let mut cid_bytes = [0_u8; 16];
    cid_bytes[0..8].copy_from_slice(&pid.to_le_bytes());
    cid_bytes[8..16].copy_from_slice(&child_tid.to_le_bytes());
    let _ = usermem::write_current_user_bytes(teb_va + 0x40, &cid_bytes);
    let _ = usermem::write_current_user_bytes(teb_va + 0x07d8, &cid_bytes);
    if client_id_ptr != 0 {
        let _ = usermem::write_current_user_bytes(client_id_ptr, &cid_bytes);
    }

    let cur_pid = current_win32_pid();
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_THREAD_HANDLE_BASE + objs.next_thread_seq + 1;
        objs.next_thread_seq += 1;
        objs.threads.push(Win32ThreadHandleObject {
            handle: h,
            owner_pid: cur_pid,
            tid: child_tid,
            teb_address: teb_va,
            start_address: rip,
            deferred_activation: false,
        });
        h
    });
    let Some(handle) = handle else {
        let _ = multitask::terminate_user_task(child_tid);
        return STATUS_NO_MEMORY;
    };
    if !create_suspended {
        let _ = multitask::activate_suspended_user_task(child_tid);
        multitask::request_deferred_reschedule();
    }
    write_user_u64(handle_ptr, handle)
}

const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
const CONTEXT_AMD64: u32 = 0x0010_0000;
const CONTEXT_CONTROL_BIT: u32 = 0x0000_0001;
const CONTEXT_INTEGER_BIT: u32 = 0x0000_0002;
const CONTEXT_SEGMENTS_BIT: u32 = 0x0000_0004;
const CONTEXT_FLOATING_POINT_BIT: u32 = 0x0000_0008;
const CONTEXT_DEBUG_REGISTERS_BIT: u32 = 0x0000_0010;

fn win32_suspend_err_to_status(err: multitask::Win32SuspendError) -> u64 {
    match err {
        multitask::Win32SuspendError::CountExceeded => STATUS_SUSPEND_COUNT_EXCEEDED,
        multitask::Win32SuspendError::InvalidTarget => STATUS_INVALID_HANDLE,
        multitask::Win32SuspendError::Busy => STATUS_UNSUCCESSFUL,
    }
}

/// `NtResumeThread`: drops one suspension for any unstarted, blocked, ready, or
/// running thread and schedules it when the per-thread count hits zero.
pub(super) fn nt_resume_thread(thread_handle: u64, prev_count_ptr: u64) -> u64 {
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
pub(super) fn nt_suspend_thread(thread_handle: u64, prev_count_ptr: u64) -> u64 {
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

pub(super) fn nt_open_thread(frame: &SyscallFrame) -> u64 {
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

pub(super) fn nt_open_process(frame: &SyscallFrame) -> u64 {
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

pub(super) fn nt_read_or_write_virtual_memory(frame: &SyscallFrame, is_write: bool) -> u64 {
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
        let mut tmp = vec![0_u8; num_bytes];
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

struct RawRegView {
    rax: u64,
    rcx: u64,
    rdx: u64,
    rbx: u64,
    rsp: u64,
    rbp: u64,
    rsi: u64,
    rdi: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

fn read_u16(ctx: &[u8; 1232], off: usize) -> u16 {
    u16::from_le_bytes(ctx[off..off + 2].try_into().unwrap())
}

fn read_u32(ctx: &[u8; 1232], off: usize) -> u32 {
    u32::from_le_bytes(ctx[off..off + 4].try_into().unwrap())
}

fn read_u64(ctx: &[u8; 1232], off: usize) -> u64 {
    u64::from_le_bytes(ctx[off..off + 8].try_into().unwrap())
}

fn fill_win32_context(
    ctx: &mut [u8; 1232],
    regs: &RawRegView,
    fcw: u16,
    mxcsr: u32,
    xmm: &[u8; 256],
    dr: &[u64; 6],
) {
    let flags = read_u32(ctx, 0x30);
    if flags & CONTEXT_CONTROL_BIT != 0 {
        ctx[0x38..0x3a].copy_from_slice(&user_code_selector().to_le_bytes());
        ctx[0x42..0x44].copy_from_slice(&user_data_selector().to_le_bytes());
        ctx[0x44..0x48].copy_from_slice(&(regs.rflags as u32).to_le_bytes());
        ctx[0x98..0xa0].copy_from_slice(&regs.rsp.to_le_bytes());
        ctx[0xf8..0x100].copy_from_slice(&regs.rip.to_le_bytes());
    }
    if flags & CONTEXT_SEGMENTS_BIT != 0 {
        let ss = user_data_selector().to_le_bytes();
        ctx[0x3a..0x3c].copy_from_slice(&ss);
        ctx[0x3c..0x3e].copy_from_slice(&ss);
        ctx[0x3e..0x40].copy_from_slice(&0x53_u16.to_le_bytes());
        ctx[0x40..0x42].copy_from_slice(&ss);
    }
    if flags & CONTEXT_INTEGER_BIT != 0 {
        ctx[0x78..0x80].copy_from_slice(&regs.rax.to_le_bytes());
        ctx[0x80..0x88].copy_from_slice(&regs.rcx.to_le_bytes());
        ctx[0x88..0x90].copy_from_slice(&regs.rdx.to_le_bytes());
        ctx[0x90..0x98].copy_from_slice(&regs.rbx.to_le_bytes());
        ctx[0xa0..0xa8].copy_from_slice(&regs.rbp.to_le_bytes());
        ctx[0xa8..0xb0].copy_from_slice(&regs.rsi.to_le_bytes());
        ctx[0xb0..0xb8].copy_from_slice(&regs.rdi.to_le_bytes());
        ctx[0xb8..0xc0].copy_from_slice(&regs.r8.to_le_bytes());
        ctx[0xc0..0xc8].copy_from_slice(&regs.r9.to_le_bytes());
        ctx[0xc8..0xd0].copy_from_slice(&regs.r10.to_le_bytes());
        ctx[0xd0..0xd8].copy_from_slice(&regs.r11.to_le_bytes());
        ctx[0xd8..0xe0].copy_from_slice(&regs.r12.to_le_bytes());
        ctx[0xe0..0xe8].copy_from_slice(&regs.r13.to_le_bytes());
        ctx[0xe8..0xf0].copy_from_slice(&regs.r14.to_le_bytes());
        ctx[0xf0..0xf8].copy_from_slice(&regs.r15.to_le_bytes());
    }
    if flags & CONTEXT_FLOATING_POINT_BIT != 0 {
        ctx[0x34..0x38].copy_from_slice(&mxcsr.to_le_bytes());
        ctx[0x100..0x102].copy_from_slice(&fcw.to_le_bytes());
        ctx[0x118..0x11c].copy_from_slice(&mxcsr.to_le_bytes());
        ctx[0x1a0..0x2a0].copy_from_slice(xmm);
    }
    if flags & CONTEXT_DEBUG_REGISTERS_BIT != 0 {
        ctx[0x48..0x50].copy_from_slice(&dr[0].to_le_bytes());
        ctx[0x50..0x58].copy_from_slice(&dr[1].to_le_bytes());
        ctx[0x58..0x60].copy_from_slice(&dr[2].to_le_bytes());
        ctx[0x60..0x68].copy_from_slice(&dr[3].to_le_bytes());
        ctx[0x68..0x70].copy_from_slice(&dr[4].to_le_bytes());
        ctx[0x70..0x78].copy_from_slice(&dr[5].to_le_bytes());
    }
}

fn sanitize_debug_regs(ctx: &[u8; 1232], dr: &mut [u64; 6]) {
    for (idx, off) in [0x48_usize, 0x50, 0x58, 0x60].into_iter().enumerate() {
        let addr = read_u64(ctx, off);
        dr[idx] = if addr < paging::USER_SPACE_END_EXCLUSIVE {
            addr
        } else {
            0
        };
    }
    dr[4] = read_u64(ctx, 0x68);
    // Keep only user local breakpoint enables, condition/len, and bit 10.
    dr[5] = (read_u64(ctx, 0x70) & 0xffff_20ff) | 0x0400;
}

fn apply_win32_context(
    ctx: &[u8; 1232],
    regs: &mut RawRegView,
    simd_bytes: Option<&mut [u8; 512]>,
    xmm: &mut [u8; 256],
    dr: &mut [u64; 6],
) -> Result<(), u64> {
    let flags = read_u32(ctx, 0x30);
    if flags & CONTEXT_AMD64 == 0 && (flags & 0x1f) == 0 {
        return Ok(());
    }
    if flags & CONTEXT_CONTROL_BIT != 0 {
        let candidate_rsp = read_u64(ctx, 0x98);
        let candidate_rip = read_u64(ctx, 0xf8);
        let candidate_rflags = (u64::from(read_u32(ctx, 0x44)) & !USER_RFLAGS_FORBIDDEN_MASK)
            | USER_RFLAGS_RESERVED_BIT_1
            | (1 << 9);
        let probe = SyscallFrame {
            user_rsp: candidate_rsp,
            rax: 0,
            rbx: 0,
            user_rip: candidate_rip,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            user_rflags: candidate_rflags,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        if syscall_return_contract(&probe).is_none() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        regs.rsp = candidate_rsp;
        regs.rip = candidate_rip;
        regs.rflags = candidate_rflags;
    }
    if flags & CONTEXT_INTEGER_BIT != 0 {
        regs.rax = read_u64(ctx, 0x78);
        regs.rcx = read_u64(ctx, 0x80);
        regs.rdx = read_u64(ctx, 0x88);
        regs.rbx = read_u64(ctx, 0x90);
        regs.rbp = read_u64(ctx, 0xa0);
        regs.rsi = read_u64(ctx, 0xa8);
        regs.rdi = read_u64(ctx, 0xb0);
        regs.r8 = read_u64(ctx, 0xb8);
        regs.r9 = read_u64(ctx, 0xc0);
        regs.r10 = read_u64(ctx, 0xc8);
        regs.r11 = read_u64(ctx, 0xd0);
        regs.r12 = read_u64(ctx, 0xd8);
        regs.r13 = read_u64(ctx, 0xe0);
        regs.r14 = read_u64(ctx, 0xe8);
        regs.r15 = read_u64(ctx, 0xf0);
    }
    if flags & CONTEXT_FLOATING_POINT_BIT != 0 {
        let fcw = read_u16(ctx, 0x100);
        let mxcsr = read_u32(ctx, 0x118);
        xmm.copy_from_slice(&ctx[0x1a0..0x2a0]);
        if let Some(simd) = simd_bytes {
            simd[0..2].copy_from_slice(&fcw.to_le_bytes());
            simd[24..28].copy_from_slice(&mxcsr.to_le_bytes());
            simd[160..416].copy_from_slice(&ctx[0x1a0..0x2a0]);
        }
    }
    if flags & CONTEXT_DEBUG_REGISTERS_BIT != 0 {
        sanitize_debug_regs(ctx, dr);
    }
    Ok(())
}

pub(super) fn nt_get_context_thread(
    frame: &mut SyscallFrame,
    thread_handle: u64,
    context_ptr: u64,
) -> u64 {
    let Some((target_pid, target_tid, _)) = resolve_thread_target(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut ctx = [0_u8; 1232];
    if usermem::copy_from_current_user_exact(context_ptr, &mut ctx).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if Some(target_tid) == multitask::current_user_thread_id() {
        let regs = RawRegView {
            rax: frame.rax,
            rcx: frame.user_rip,
            rdx: frame.rdx,
            rbx: frame.rbx,
            rsp: frame.user_rsp,
            rbp: frame.rbp,
            rsi: frame.rsi,
            rdi: frame.rdi,
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r11: frame.user_rflags,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
            rip: frame.user_rip,
            rflags: frame.user_rflags,
        };
        let dr = multitask::current_debug_regs();
        let xmm = unsafe { current_syscall_xmm_mut(frame) }
            .map(|s| &*s)
            .unwrap_or(&[0_u8; 256]);
        fill_win32_context(&mut ctx, &regs, 0x037f, 0x1f80, xmm, &dr);
        return if usermem::write_current_user_bytes(context_ptr, &ctx).is_err() {
            STATUS_INVALID_PARAMETER
        } else {
            STATUS_SUCCESS
        };
    }

    let res = multitask::win32_with_stopped_context(target_pid, target_tid, |stopped| {
        let fcw = u16::from_le_bytes(stopped.simd_bytes[0..2].try_into().unwrap());
        let mxcsr = u32::from_le_bytes(stopped.simd_bytes[24..28].try_into().unwrap());
        if stopped.saved.cs == u64::from(user_code_selector()) {
            let regs = RawRegView {
                rax: stopped.saved.rax,
                rcx: stopped.saved.rcx,
                rdx: stopped.saved.rdx,
                rbx: stopped.saved.rbx,
                rsp: stopped.saved.rsp,
                rbp: stopped.saved.rbp,
                rsi: stopped.saved.rsi,
                rdi: stopped.saved.rdi,
                r8: stopped.saved.r8,
                r9: stopped.saved.r9,
                r10: stopped.saved.r10,
                r11: stopped.saved.r11,
                r12: stopped.saved.r12,
                r13: stopped.saved.r13,
                r14: stopped.saved.r14,
                r15: stopped.saved.r15,
                rip: stopped.saved.rip,
                rflags: stopped.saved.rflags,
            };
            let xmm: [u8; 256] =
                unsafe { core::mem::transmute::<[[u8; 16]; 16], [u8; 256]>(stopped.saved.xmm) };
            fill_win32_context(&mut ctx, &regs, fcw, mxcsr, &xmm, stopped.debug_regs);
            Ok(())
        } else if let Some((sys, xmm_tail)) = unsafe {
            stopped_syscall_frame_and_xmm(
                stopped.kernel_stack_base,
                stopped.kernel_stack_top,
                stopped.saved as *const _ as usize,
            )
        } {
            let regs = RawRegView {
                rax: stopped.override_rax.unwrap_or(sys.rax),
                rcx: sys.user_rip,
                rdx: sys.rdx,
                rbx: sys.rbx,
                rsp: sys.user_rsp,
                rbp: sys.rbp,
                rsi: sys.rsi,
                rdi: sys.rdi,
                r8: sys.r8,
                r9: sys.r9,
                r10: sys.r10,
                r11: sys.user_rflags,
                r12: sys.r12,
                r13: sys.r13,
                r14: sys.r14,
                r15: sys.r15,
                rip: sys.user_rip,
                rflags: sys.user_rflags,
            };
            fill_win32_context(&mut ctx, &regs, fcw, mxcsr, xmm_tail, stopped.debug_regs);
            Ok(())
        } else {
            Err(STATUS_UNSUCCESSFUL)
        }
    });
    match res {
        Some(Ok(())) => {
            if usermem::write_current_user_bytes(context_ptr, &ctx).is_err() {
                STATUS_INVALID_PARAMETER
            } else {
                STATUS_SUCCESS
            }
        }
        Some(Err(err)) => err,
        None => STATUS_UNSUCCESSFUL,
    }
}

pub(super) fn nt_set_context_thread(
    frame: &mut SyscallFrame,
    thread_handle: u64,
    context_ptr: u64,
) -> u64 {
    let Some((target_pid, target_tid, _)) = resolve_thread_target(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut ctx = [0_u8; 1232];
    if usermem::copy_from_current_user_exact(context_ptr, &mut ctx).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if Some(target_tid) == multitask::current_user_thread_id() {
        let flags = read_u32(&ctx, 0x30);
        let mut regs = RawRegView {
            rax: frame.rax,
            rcx: frame.user_rip,
            rdx: frame.rdx,
            rbx: frame.rbx,
            rsp: frame.user_rsp,
            rbp: frame.rbp,
            rsi: frame.rsi,
            rdi: frame.rdi,
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r11: frame.user_rflags,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
            rip: frame.user_rip,
            rflags: frame.user_rflags,
        };
        let mut dr = multitask::current_debug_regs();
        let mut dummy_xmm = [0_u8; 256];
        let xmm_ref = unsafe { current_syscall_xmm_mut(frame) }.unwrap_or(&mut dummy_xmm);
        let prev_rip = frame.user_rip;
        let prev_rsp = frame.user_rsp;
        if let Err(err) = apply_win32_context(&ctx, &mut regs, None, xmm_ref, &mut dr) {
            return err;
        }
        if flags & CONTEXT_CONTROL_BIT != 0 {
            frame.user_rip = regs.rip;
            frame.user_rsp = regs.rsp;
            frame.user_rflags = regs.rflags;
        }
        if flags & CONTEXT_INTEGER_BIT != 0 {
            frame.rax = regs.rax;
            frame.rbx = regs.rbx;
            frame.rdx = regs.rdx;
            frame.rbp = regs.rbp;
            frame.rsi = regs.rsi;
            frame.rdi = regs.rdi;
            frame.r8 = regs.r8;
            frame.r9 = regs.r9;
            frame.r10 = regs.r10;
            frame.r12 = regs.r12;
            frame.r13 = regs.r13;
            frame.r14 = regs.r14;
            frame.r15 = regs.r15;
        }
        if flags & CONTEXT_DEBUG_REGISTERS_BIT != 0 {
            multitask::set_current_debug_regs(dr);
        }
        if (flags & CONTEXT_CONTROL_BIT != 0) && (regs.rip != prev_rip || regs.rsp != prev_rsp) {
            return frame.rax;
        }
        return STATUS_SUCCESS;
    }

    let flags = read_u32(&ctx, 0x30);
    let res = multitask::win32_with_stopped_context(target_pid, target_tid, |stopped| {
        if stopped.saved.cs == u64::from(user_code_selector()) {
            let mut regs = RawRegView {
                rax: stopped.saved.rax,
                rcx: stopped.saved.rcx,
                rdx: stopped.saved.rdx,
                rbx: stopped.saved.rbx,
                rsp: stopped.saved.rsp,
                rbp: stopped.saved.rbp,
                rsi: stopped.saved.rsi,
                rdi: stopped.saved.rdi,
                r8: stopped.saved.r8,
                r9: stopped.saved.r9,
                r10: stopped.saved.r10,
                r11: stopped.saved.r11,
                r12: stopped.saved.r12,
                r13: stopped.saved.r13,
                r14: stopped.saved.r14,
                r15: stopped.saved.r15,
                rip: stopped.saved.rip,
                rflags: stopped.saved.rflags,
            };
            let mut xmm: [u8; 256] =
                unsafe { core::mem::transmute::<[[u8; 16]; 16], [u8; 256]>(stopped.saved.xmm) };
            apply_win32_context(&ctx, &mut regs, Some(stopped.simd_bytes), &mut xmm, stopped.debug_regs)?;
            stopped.saved.rax = regs.rax;
            stopped.saved.rcx = regs.rcx;
            stopped.saved.rdx = regs.rdx;
            stopped.saved.rbx = regs.rbx;
            stopped.saved.rsp = regs.rsp;
            stopped.saved.rbp = regs.rbp;
            stopped.saved.rsi = regs.rsi;
            stopped.saved.rdi = regs.rdi;
            stopped.saved.r8 = regs.r8;
            stopped.saved.r9 = regs.r9;
            stopped.saved.r10 = regs.r10;
            stopped.saved.r11 = regs.r11;
            stopped.saved.r12 = regs.r12;
            stopped.saved.r13 = regs.r13;
            stopped.saved.r14 = regs.r14;
            stopped.saved.r15 = regs.r15;
            stopped.saved.rip = regs.rip;
            stopped.saved.rflags = regs.rflags;
            stopped.saved.xmm = unsafe { core::mem::transmute::<[u8; 256], [[u8; 16]; 16]>(xmm) };
            Ok(())
        } else if let Some((sys, xmm_tail)) = unsafe {
            stopped_syscall_frame_and_xmm(
                stopped.kernel_stack_base,
                stopped.kernel_stack_top,
                stopped.saved as *const _ as usize,
            )
        } {
            let mut regs = RawRegView {
                rax: stopped.override_rax.unwrap_or(sys.rax),
                rcx: sys.user_rip,
                rdx: sys.rdx,
                rbx: sys.rbx,
                rsp: sys.user_rsp,
                rbp: sys.rbp,
                rsi: sys.rsi,
                rdi: sys.rdi,
                r8: sys.r8,
                r9: sys.r9,
                r10: sys.r10,
                r11: sys.user_rflags,
                r12: sys.r12,
                r13: sys.r13,
                r14: sys.r14,
                r15: sys.r15,
                rip: sys.user_rip,
                rflags: sys.user_rflags,
            };
            apply_win32_context(&ctx, &mut regs, Some(stopped.simd_bytes), xmm_tail, stopped.debug_regs)?;
            if flags & CONTEXT_CONTROL_BIT != 0 {
                sys.user_rip = regs.rip;
                sys.user_rsp = regs.rsp;
                sys.user_rflags = regs.rflags;
            }
            if flags & CONTEXT_INTEGER_BIT != 0 {
                *stopped.override_rax = Some(regs.rax);
                sys.rbx = regs.rbx;
                sys.rdx = regs.rdx;
                sys.rbp = regs.rbp;
                sys.rsi = regs.rsi;
                sys.rdi = regs.rdi;
                sys.r8 = regs.r8;
                sys.r9 = regs.r9;
                sys.r10 = regs.r10;
                sys.r12 = regs.r12;
                sys.r13 = regs.r13;
                sys.r14 = regs.r14;
                sys.r15 = regs.r15;
            }
            Ok(())
        } else {
            Err(STATUS_UNSUCCESSFUL)
        }
    });
    match res {
        Some(Ok(())) => STATUS_SUCCESS,
        Some(Err(err)) => err,
        None => STATUS_UNSUCCESSFUL,
    }
}

/// `NtQueueApcThread`, `NtQueueApcThreadEx` and `NtQueueApcThreadEx2`: queues a
/// user APC for a thread of the calling process. The routine runs the next time
/// that thread enters an alertable wait or calls `NtTestAlert`.
///
/// Special user APCs (`QUEUE_USER_APC_SPECIAL_USER_APC`) and the callback-data
/// form need delivery outside an alertable wait and are refused rather than
/// queued with different semantics.
pub(super) fn nt_queue_apc_thread(frame: &SyscallFrame, api: super::api::WineNtApi) -> u64 {
    use super::api::WineNtApi;
    let stack = |index| read_stack_arg(frame, index).unwrap_or(0);
    let (flags, func, args) = match api {
        WineNtApi::NtQueueApcThread => (0, frame.rdx, [frame.r8, frame.r9, stack(4)]),
        WineNtApi::NtQueueApcThreadEx => (0, frame.r8, [frame.r9, stack(4), stack(5)]),
        _ => (frame.r8 as u32, frame.r9, [stack(4), stack(5), stack(6)]),
    };
    if flags != 0 {
        return STATUS_NOT_SUPPORTED;
    }
    if func == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(tid) = resolve_thread_id(frame.r10) else {
        return STATUS_INVALID_HANDLE;
    };
    if !multitask::is_user_task_alive(tid) {
        return STATUS_THREAD_IS_TERMINATING;
    }
    super::sync::queue_user_apc(tid, func, args)
}

const KI_USER_APC_FRAME_SIZE: u64 = 0x560;
/// APCs run by one delivery. More stay queued for the next alertable wait.
const MAX_APC_BATCH: usize = 8;

/// The live ring-3 code and data selectors (`gdt.rs` fixes their order).
fn user_code_selector() -> u16 {
    crate::arch::gdt::user_code_selector().0
}

fn user_data_selector() -> u16 {
    crate::arch::gdt::user_data_selector().0
}

/// The user state a syscall returns to: what an APC's `CONTEXT` restores.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ApcReturnState {
    rip: u64,
    rsp: u64,
    rflags: u64,
    rax: u64,
    rbx: u64,
    rdx: u64,
    rbp: u64,
    rsi: u64,
    rdi: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
}

impl ApcReturnState {
    fn from_syscall(frame: &SyscallFrame, status: u64) -> Self {
        Self {
            rip: frame.user_rip,
            rsp: frame.user_rsp,
            rflags: frame.user_rflags,
            rax: status,
            rbx: frame.rbx,
            rdx: frame.rdx,
            rbp: frame.rbp,
            rsi: frame.rsi,
            rdi: frame.rdi,
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
        }
    }

    /// Entering `KiUserApcDispatcher` for the next APC: the dispatcher reads
    /// only its own frame at `rsp`, so every register is zero.
    fn into_dispatcher(dispatcher: u64, rsp: u64) -> Self {
        Self {
            rip: dispatcher,
            rsp,
            rflags: 0x202,
            rax: 0,
            rbx: 0,
            rdx: 0,
            rbp: 0,
            rsi: 0,
            rdi: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        }
    }
}

/// One Wine x64 `apc_stack_layout`: `CONTEXT` with `P1Home..P3Home` = the three
/// arguments and `P4Home` = the routine, `continue_arg` at `+0x4f0` (zero:
/// `KCONTINUE_UNWIND`, no flags) and the machine frame at `+0x530`.
fn build_apc_frame(
    apc: &super::sync::apc::Apc,
    returns_to: &ApcReturnState,
    cs: u16,
    ss: u16,
) -> [u8; KI_USER_APC_FRAME_SIZE as usize] {
    let mut frame = [0_u8; KI_USER_APC_FRAME_SIZE as usize];
    let mut put = |offset: usize, value: u64| {
        frame[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(0x00, apc.args[0]);
    put(0x08, apc.args[1]);
    put(0x10, apc.args[2]);
    put(0x18, apc.func);
    put(0x78, returns_to.rax);
    put(0x80, returns_to.rip); // rcx holds the return address across `syscall`
    put(0x88, returns_to.rdx);
    put(0x90, returns_to.rbx);
    put(0x98, returns_to.rsp);
    put(0xa0, returns_to.rbp);
    put(0xa8, returns_to.rsi);
    put(0xb0, returns_to.rdi);
    put(0xb8, returns_to.r8);
    put(0xc0, returns_to.r9);
    put(0xc8, returns_to.r10);
    put(0xd0, returns_to.rflags); // r11 holds the flags across `syscall`
    put(0xd8, returns_to.r12);
    put(0xe0, returns_to.r13);
    put(0xe8, returns_to.r14);
    put(0xf0, returns_to.r15);
    put(0xf8, returns_to.rip);
    put(0x530, returns_to.rip);
    put(0x538, u64::from(cs));
    put(0x540, returns_to.rflags);
    put(0x548, returns_to.rsp);
    put(0x550, u64::from(ss));
    // CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS
    frame[0x30..0x34].copy_from_slice(&0x0010_0007_u32.to_le_bytes());
    frame[0x34..0x38].copy_from_slice(&0x1f80_u32.to_le_bytes()); // MxCsr
    frame[0x38..0x3a].copy_from_slice(&cs.to_le_bytes()); // SegCs
    for offset in [0x3a, 0x3c, 0x40, 0x42] {
        frame[offset..offset + 2].copy_from_slice(&ss.to_le_bytes());
    }
    frame[0x3e..0x40].copy_from_slice(&0x53_u16.to_le_bytes()); // SegFs
    frame[0x44..0x48].copy_from_slice(&(returns_to.rflags as u32).to_le_bytes());
    frame
}

/// The stack image for running `apcs` in order and then resuming `original`.
///
/// Frame `j` sits at `top - (n - j) * FRAME`, so the first APC has the lowest
/// address, which is where the thread enters. Each frame's `CONTEXT` returns into
/// the dispatcher of the next frame (rax, rbx, ... are zero there); the highest
/// one returns to `original`. This is the nesting `KiDeliverApc` produces on
/// Windows. Returns the image and the address of the first frame.
fn build_apc_stack(
    apcs: &[super::sync::apc::Apc],
    original: &ApcReturnState,
    dispatcher: u64,
    top: u64,
    cs: u16,
    ss: u16,
) -> (Vec<u8>, u64) {
    let frame = KI_USER_APC_FRAME_SIZE;
    let count = apcs.len() as u64;
    let first = top - count * frame;
    let mut image = Vec::with_capacity((count * frame) as usize);
    for (index, apc) in apcs.iter().enumerate() {
        let returns_to = if index + 1 == apcs.len() {
            *original
        } else {
            let next = first + (index as u64 + 1) * frame;
            ApcReturnState::into_dispatcher(dispatcher, next)
        };
        image.extend_from_slice(&build_apc_frame(apc, &returns_to, cs, ss));
    }
    (image, first)
}

/// Runs the queued user APCs of the calling thread (at most [`MAX_APC_BATCH`])
/// when the syscall in `frame` returns: the thread resumes in
/// `ntdll!KiUserApcDispatcher`, which calls each routine in queue order and then
/// `NtContinueEx`s back to the instruction after the syscall with `status` in
/// `rax`. Returns whether an APC was delivered.
pub(super) fn deliver_pending_user_apc(frame: &mut SyscallFrame, status: u64) -> bool {
    use super::sync::apc;
    let Some(tid) = multitask::current_user_thread_id() else {
        return false;
    };
    if !apc::has_pending(tid) {
        return false;
    }
    let dispatcher = multitask::with_current_user_process_state_mut(|_, _, st| {
        find_ntdll_export_address(st, "KiUserApcDispatcher")
    })
    .flatten();
    let top = frame.user_rsp & !0xf;
    let span = MAX_APC_BATCH as u64 * KI_USER_APC_FRAME_SIZE;
    let stack_ok = frame.user_rsp >= paging::USER_SPACE_BASE + span + 0x100
        && frame.user_rsp <= paging::USER_SPACE_END_EXCLUSIVE
        && prefault_user_write(top - span, span);
    let (Some(dispatcher), true) = (dispatcher, stack_ok) else {
        // The routine cannot run; dropping it keeps the wait from reporting the
        // same APC forever.
        let _ = apc::take(tid);
        nucleus_core::debug::println_serialized(format_args!(
            "WIN_APC_DROP tid={tid} dispatcher={dispatcher:?} rsp={:#x}",
            frame.user_rsp
        ));
        return false;
    };
    let mut queued = Vec::with_capacity(MAX_APC_BATCH);
    while queued.len() < MAX_APC_BATCH {
        match apc::take(tid) {
            Some(next) => queued.push(next),
            None => break,
        }
    }
    if queued.is_empty() {
        return false;
    }
    let (image, first) = build_apc_stack(
        &queued,
        &ApcReturnState::from_syscall(frame, status),
        dispatcher,
        top,
        user_code_selector(),
        user_data_selector(),
    );
    if usermem::write_current_user_bytes(first, &image).is_err() {
        // The stack was prefaulted, so this is a racing unmap; keep the APCs.
        for lost in queued {
            let _ = apc::queue(tid, lost, multitask::is_user_task_alive);
        }
        return false;
    }
    frame.user_rsp = first;
    frame.user_rip = dispatcher;
    // Clear TF and DF as the exception path does; the originals live in the CONTEXT.
    frame.user_rflags = (frame.user_rflags & !0x500) | 0x202;
    true
}

const KI_USER_EXCEPTION_CONTEXT_SIZE: usize = 1232;
const KI_USER_EXCEPTION_RECORD_SIZE: usize = 152;
const KI_USER_EXCEPTION_RECORD_OFFSET: usize = 0x4f0;
const KI_USER_EXCEPTION_FRAME_SIZE: usize = 0x5c0;
const KI_USER_EXCEPTION_DISPATCHER_GUARD_SPAN: u64 = 0x80;

static WIN_EXC_DISPATCH_LOG_COUNT: AtomicU32 = AtomicU32::new(0);

fn pack_ki_user_exception_stack_frame(
    ctx_buf: &[u8; KI_USER_EXCEPTION_CONTEXT_SIZE],
    rec_buf: &[u8; KI_USER_EXCEPTION_RECORD_SIZE],
    orig_rip: u64,
    orig_cs: u64,
    orig_eflags: u64,
    orig_rsp: u64,
    orig_ss: u64,
) -> [u8; KI_USER_EXCEPTION_FRAME_SIZE] {
    let mut stack_frame = [0_u8; KI_USER_EXCEPTION_FRAME_SIZE];
    stack_frame[0..KI_USER_EXCEPTION_CONTEXT_SIZE].copy_from_slice(ctx_buf);
    stack_frame
        [KI_USER_EXCEPTION_RECORD_OFFSET..KI_USER_EXCEPTION_RECORD_OFFSET + KI_USER_EXCEPTION_RECORD_SIZE]
        .copy_from_slice(rec_buf);
    stack_frame[0x590..0x598].copy_from_slice(&orig_rip.to_le_bytes());
    stack_frame[0x598..0x5a0].copy_from_slice(&orig_cs.to_le_bytes());
    stack_frame[0x5a0..0x5a8].copy_from_slice(&orig_eflags.to_le_bytes());
    stack_frame[0x5a8..0x5b0].copy_from_slice(&orig_rsp.to_le_bytes());
    stack_frame[0x5b0..0x5b8].copy_from_slice(&orig_ss.to_le_bytes());
    stack_frame
}

fn windows_exception_for_x86_vector(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    guard_page: bool,
    rip: u64,
) -> Option<(u32, u32, u64, u64, u64)> {
    const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x8000_0001;
    const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;
    const STATUS_BREAKPOINT: u32 = 0x8000_0003;
    const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
    const STATUS_ARRAY_BOUNDS_EXCEEDED: u32 = 0xC000_008C;
    const STATUS_FLOAT_INVALID_OPERATION: u32 = 0xC000_0090;
    const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xC000_0094;
    const STATUS_INTEGER_OVERFLOW: u32 = 0xC000_0095;
    const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;

    match vector {
        0 => Some((STATUS_INTEGER_DIVIDE_BY_ZERO, 0, 0, 0, rip)),
        1 => Some((STATUS_SINGLE_STEP, 0, 0, 0, rip)),
        3 => Some((STATUS_BREAKPOINT, 0, 0, 0, rip.wrapping_sub(1))),
        4 => Some((STATUS_INTEGER_OVERFLOW, 0, 0, 0, rip)),
        5 => Some((STATUS_ARRAY_BOUNDS_EXCEEDED, 0, 0, 0, rip)),
        6 | 7 => Some((STATUS_ILLEGAL_INSTRUCTION, 0, 0, 0, rip)),
        11 | 12 => Some((STATUS_ACCESS_VIOLATION, 2, 0, u64::MAX, rip)),
        13 => {
            if error_code == Some(0) {
                Some((STATUS_PRIVILEGED_INSTRUCTION, 0, 0, 0, rip))
            } else {
                Some((STATUS_ACCESS_VIOLATION, 2, 0, u64::MAX, rip))
            }
        }
        14 => {
            let err = error_code.unwrap_or(0);
            let access = if (err & 0x10) != 0 {
                8
            } else if (err & 0x02) != 0 {
                1
            } else {
                0
            };
            let code = if guard_page {
                STATUS_GUARD_PAGE_VIOLATION
            } else {
                STATUS_ACCESS_VIOLATION
            };
            Some((code, 2, access, cr2, rip))
        }
        16 | 19 => Some((STATUS_FLOAT_INVALID_OPERATION, 0, 0, 0, rip)),
        17 => Some((STATUS_DATATYPE_MISALIGNMENT, 0, 0, 0, rip)),
        _ => None,
    }
}

fn build_windows_exception_payload(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    guard_page: bool,
    frame: &kernel_hal::api::UserExceptionFrame,
    xmm: &[u8; 256],
    mxcsr: u32,
) -> Option<(
    [u8; KI_USER_EXCEPTION_CONTEXT_SIZE],
    [u8; KI_USER_EXCEPTION_RECORD_SIZE],
    u64,
)> {
    let (exc_code, num_params, param0, param1, exc_rip) =
        windows_exception_for_x86_vector(vector, error_code, cr2, guard_page, frame.rip)?;

    let mut ctx = [0_u8; KI_USER_EXCEPTION_CONTEXT_SIZE];
    // CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS
    ctx[0x30..0x34].copy_from_slice(&0x0010_001F_u32.to_le_bytes());
    ctx[0x34..0x38].copy_from_slice(&mxcsr.to_le_bytes());
    let cs = (frame.cs as u16).to_le_bytes();
    let ss = (frame.ss as u16).to_le_bytes();
    ctx[0x38..0x3a].copy_from_slice(&cs); // SegCs
    ctx[0x3a..0x3c].copy_from_slice(&ss); // SegDs
    ctx[0x3c..0x3e].copy_from_slice(&ss); // SegEs
    ctx[0x3e..0x40].copy_from_slice(&0x53_u16.to_le_bytes()); // SegFs
    ctx[0x40..0x42].copy_from_slice(&ss); // SegGs
    ctx[0x42..0x44].copy_from_slice(&ss); // SegSs
    ctx[0x44..0x48].copy_from_slice(&(frame.rflags as u32).to_le_bytes());

    ctx[0x78..0x80].copy_from_slice(&frame.rax.to_le_bytes());
    ctx[0x80..0x88].copy_from_slice(&frame.rcx.to_le_bytes());
    ctx[0x88..0x90].copy_from_slice(&frame.rdx.to_le_bytes());
    ctx[0x90..0x98].copy_from_slice(&frame.rbx.to_le_bytes());
    ctx[0x98..0xa0].copy_from_slice(&frame.user_rsp.to_le_bytes());
    ctx[0xa0..0xa8].copy_from_slice(&frame.rbp.to_le_bytes());
    ctx[0xa8..0xb0].copy_from_slice(&frame.rsi.to_le_bytes());
    ctx[0xb0..0xb8].copy_from_slice(&frame.rdi.to_le_bytes());
    ctx[0xb8..0xc0].copy_from_slice(&frame.r8.to_le_bytes());
    ctx[0xc0..0xc8].copy_from_slice(&frame.r9.to_le_bytes());
    ctx[0xc8..0xd0].copy_from_slice(&frame.r10.to_le_bytes());
    ctx[0xd0..0xd8].copy_from_slice(&frame.r11.to_le_bytes());
    ctx[0xd8..0xe0].copy_from_slice(&frame.r12.to_le_bytes());
    ctx[0xe0..0xe8].copy_from_slice(&frame.r13.to_le_bytes());
    ctx[0xe8..0xf0].copy_from_slice(&frame.r14.to_le_bytes());
    ctx[0xf0..0xf8].copy_from_slice(&frame.r15.to_le_bytes());
    ctx[0xf8..0x100].copy_from_slice(&exc_rip.to_le_bytes());
    ctx[0x100..0x102].copy_from_slice(&0x027f_u16.to_le_bytes());
    ctx[0x118..0x11c].copy_from_slice(&mxcsr.to_le_bytes());
    // XMM_SAVE_AREA32.XmmRegisters, which CONTEXT also exposes as Xmm0..Xmm15.
    ctx[0x1a0..0x2a0].copy_from_slice(xmm);

    let mut rec = [0_u8; KI_USER_EXCEPTION_RECORD_SIZE];
    rec[0x00..0x04].copy_from_slice(&exc_code.to_le_bytes());
    rec[0x10..0x18].copy_from_slice(&exc_rip.to_le_bytes());
    rec[0x18..0x1c].copy_from_slice(&num_params.to_le_bytes());
    if num_params >= 1 {
        rec[0x20..0x28].copy_from_slice(&param0.to_le_bytes());
    }
    if num_params >= 2 {
        rec[0x28..0x30].copy_from_slice(&param1.to_le_bytes());
    }
    Some((ctx, rec, exc_rip))
}

/// True when the instruction bytes at a faulting `rip` are privileged or I/O
/// instructions, which raise `#GP(0)` from Ring3 by design.
fn is_privileged_instruction(code: &[u8; 8]) -> bool {
    let mut at = 0;
    // Legacy and REX prefixes do not change the privilege of the opcode.
    while at < 4 && matches!(code[at], 0x66 | 0x67 | 0xf2 | 0xf3 | 0x2e | 0x36 | 0x3e | 0x26 | 0x64 | 0x65 | 0x40..=0x4f) {
        at += 1;
    }
    match code[at] {
        0xf4 | 0xfa | 0xfb | 0xe4..=0xe7 | 0xec..=0xef | 0x6c..=0x6f => true,
        0x0f => matches!(
            code[at + 1],
            0x00 | 0x01 | 0x06 | 0x08 | 0x09 | 0x20..=0x23 | 0x30..=0x33 | 0x35 | 0x07 | 0x78 | 0x79
        ),
        _ => false,
    }
}

/// `#GP(0)` is not always a privileged instruction: a non-canonical operand or
/// an unaligned `movaps` raises it too and Windows reports those as access
/// violations.
fn reclassify_general_protection(rec: &mut [u8; KI_USER_EXCEPTION_RECORD_SIZE], code: &[u8; 8]) {
    const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
    const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
    let current = u32::from_le_bytes(rec[0..4].try_into().unwrap_or([0; 4]));
    if current != STATUS_PRIVILEGED_INSTRUCTION || is_privileged_instruction(code) {
        return;
    }
    rec[0..4].copy_from_slice(&STATUS_ACCESS_VIOLATION.to_le_bytes());
    rec[0x18..0x1c].copy_from_slice(&2_u32.to_le_bytes());
    rec[0x20..0x28].copy_from_slice(&0_u64.to_le_bytes());
    rec[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
}

/// Makes `[start, start + len)` writable by resolving demand-zero faults up
/// front. The exception frame lands just below the user stack pointer, usually
/// on a page that was never touched, and the `IF=0` copy itself cannot fault in.
fn prefault_user_write(start: u64, len: u64) -> bool {
    use kernel_hal::api::{AnonymousPopulateStatus, populate_current_anonymous_page};
    let first = start & !0xfff;
    let last = (start + len - 1) & !0xfff;
    let mut page = first;
    loop {
        let mut writable = false;
        for _ in 0..4 {
            if kernel_hal::api::arch::user_access::probe_write(page, 1) {
                writable = true;
                break;
            }
            match populate_current_anonymous_page(page, true) {
                AnonymousPopulateStatus::Resident | AnonymousPopulateStatus::Retry => {}
                AnonymousPopulateStatus::NotPopulatable | AnonymousPopulateStatus::NoMemory => break,
            }
        }
        if !writable {
            return false;
        }
        if page == last {
            return true;
        }
        page += 0x1000;
    }
}

/// Attempts lock-free redirection of a user-mode hardware exception onto
/// `ntdll!KiUserExceptionDispatcher` for SEH/VEH handling.
///
/// Called from the IDT entry path with `IF=0`: reads only published atomic
/// process ABI / dispatcher metadata and writes the user exception frame via
/// `copy_to_user` (`RUSTOS_USER_EXTABLE`-protected, zero locks).
pub(crate) fn try_dispatch_windows_user_exception(
    vector: u8,
    error_code: Option<u64>,
    cr2: u64,
    guard_page: bool,
    frame: &mut kernel_hal::api::UserExceptionFrame,
    xmm: &[u8; 256],
) -> bool {
    // abi(identity): Windows process and thread creation
    if multitask::current_user_abi() != Some(UserAbi::Windows) {
        return false;
    }
    let Some(ki_disp) = multitask::current_windows_exception_dispatcher() else {
        return false;
    };
    if frame.rip >= ki_disp
        && frame.rip < ki_disp.saturating_add(KI_USER_EXCEPTION_DISPATCHER_GUARD_SPAN)
    {
        return false;
    }
    let frame_size = KI_USER_EXCEPTION_FRAME_SIZE as u64;
    if frame.user_rsp < paging::USER_SPACE_BASE + frame_size + 0x100
        || frame.user_rsp > paging::USER_SPACE_END_EXCLUSIVE
    {
        return false;
    }
    let base_rsp = (frame.user_rsp & !0xf) - frame_size;
    if base_rsp < paging::USER_SPACE_BASE
        || base_rsp.saturating_add(frame_size) > paging::USER_SPACE_END_EXCLUSIVE
    {
        return false;
    }
    // SAFETY: reads MXCSR only; the entry stub has not changed it since the fault.
    #[allow(deprecated)]
    let mxcsr = unsafe { core::arch::x86_64::_mm_getcsr() };
    let Some((ctx_buf, mut rec_buf, exc_rip)) =
        build_windows_exception_payload(vector, error_code, cr2, guard_page, frame, xmm, mxcsr)
    else {
        return false;
    };
    if vector == 13 {
        let mut code = [0_u8; 8];
        if kernel_hal::api::arch::user_access::copy_from_user(&mut code, frame.rip) {
            reclassify_general_protection(&mut rec_buf, &code);
        }
    }
    let stack_frame = pack_ki_user_exception_stack_frame(
        &ctx_buf,
        &rec_buf,
        exc_rip,
        frame.cs,
        frame.rflags,
        frame.user_rsp,
        frame.ss,
    );
    if !prefault_user_write(base_rsp, frame_size)
        || !kernel_hal::api::arch::user_access::copy_to_user(base_rsp, &stack_frame)
    {
        return false;
    }
    if WIN_EXC_DISPATCH_LOG_COUNT.load(Ordering::Relaxed) < 8
        && WIN_EXC_DISPATCH_LOG_COUNT.fetch_add(1, Ordering::Relaxed) < 8
    {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Compat,
            "win-user-exc-dispatch",
            ((vector as u64) << 48) | (frame.rip & 0xffff_ffff_ffff),
            cr2,
        );
    }
    frame.user_rsp = base_rsp;
    frame.rip = ki_disp;
    frame.rcx = base_rsp + KI_USER_EXCEPTION_RECORD_OFFSET as u64;
    frame.rdx = base_rsp;
    // Clear TF (0x100) and DF (0x400) before entering KiUserExceptionDispatcher;
    // original flags stay preserved inside the user CONTEXT and machine frame.
    frame.rflags = (frame.rflags & !0x500) | 0x202;
    true
}

/// Dispatches a first-chance user exception raised via `NtRaiseException` onto
/// `ntdll!KiUserExceptionDispatcher` using Wine's x64 signal-frame stack layout:
/// `[RSP + 0x000] = CONTEXT`, `[RSP + 0x4f0] = EXCEPTION_RECORD`,
/// `[RSP + 0x590] = machine frame (Rip, CS, EFlags, Rsp, SS)`.
pub(super) fn nt_raise_exception(
    frame: &mut SyscallFrame,
    exc_record_ptr: u64,
    context_ptr: u64,
    first_chance: u64,
) -> u64 {
    if exc_record_ptr == 0 || context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let mut rec_buf = [0_u8; KI_USER_EXCEPTION_RECORD_SIZE];
    let mut ctx_buf = [0_u8; KI_USER_EXCEPTION_CONTEXT_SIZE];
    if usermem::copy_from_current_user_exact(exc_record_ptr, &mut rec_buf).is_err()
        || usermem::copy_from_current_user_exact(context_ptr, &mut ctx_buf).is_err()
    {
        return STATUS_INVALID_PARAMETER;
    }
    let exc_code = u32::from_le_bytes(rec_buf[0..4].try_into().unwrap_or([0; 4]));

    let dispatcher = if first_chance != 0 {
        multitask::current_windows_exception_dispatcher().or_else(|| {
            multitask::with_current_user_process_state_mut(|_, _, st| {
                find_ntdll_export_address(st, "KiUserExceptionDispatcher")
            })
            .flatten()
        })
    } else {
        None
    };

    if let Some(ki_disp) = dispatcher {
        let orig_rip = u64::from_le_bytes(ctx_buf[0xf8..0x100].try_into().unwrap_or([0; 8]));
        let orig_rsp = u64::from_le_bytes(ctx_buf[0x98..0xa0].try_into().unwrap_or([0; 8]));
        let orig_eflags = u32::from_le_bytes(ctx_buf[0x44..0x48].try_into().unwrap_or([0; 4]));
        // Wine's KiUserExceptionDispatcher reserves 0x590 bytes before the machine frame,
        // placing CONTEXT at [rsp+0x000] and EXCEPTION_RECORD at [rsp+0x4f0].
        let frame_size = KI_USER_EXCEPTION_FRAME_SIZE as u64;
        let base_rsp = if orig_rsp >= paging::USER_SPACE_BASE + frame_size + 0x100 {
            (orig_rsp & !0xf) - frame_size
        } else {
            (frame.user_rsp & !0xf) - frame_size
        };
        let stack_frame = pack_ki_user_exception_stack_frame(
            &ctx_buf,
            &rec_buf,
            orig_rip,
            u64::from(user_code_selector()),
            orig_eflags as u64,
            orig_rsp,
            u64::from(user_data_selector()),
        );
        if usermem::write_current_user_bytes(base_rsp, &stack_frame).is_ok() {
            frame.user_rsp = base_rsp;
            frame.user_rip = ki_disp;
            frame.rdx = base_rsp;
            return frame.rax;
        }
    }

    if let Some(pid) = multitask::current_user_process_id() {
        super::super::linux::record_linux_process_termination(pid, ((exc_code & 0xff) << 8) as i32);
    }
    multitask::exit_current_user_process()
}

pub(super) fn nt_allocate_locally_unique_id(luid_ptr: u64) -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static NEXT_LUID: AtomicU64 = AtomicU64::new(0x1000);
    if luid_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let val = NEXT_LUID.fetch_add(1, Ordering::Relaxed);
    write_user_u64(luid_ptr, val)
}

pub(super) fn nt_query_security_object(frame: &SyscallFrame) -> u64 {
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
        return rustos_user_abi::windows::STATUS_BUFFER_TOO_SMALL;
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
pub(super) fn nt_get_next_thread(frame: &SyscallFrame) -> u64 {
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

const ATOM_MAX_ENTRIES: usize = 4096;
const ATOM_STRING_BASE: u16 = 0xC000;

struct AtomEntry {
    name_utf16: Vec<u16>,
    refs: u16,
}

struct GlobalAtomTable {
    next_id: u16,
    by_key: BTreeMap<String, u16>,
    by_atom: BTreeMap<u16, AtomEntry>,
}

impl GlobalAtomTable {
    const fn new() -> Self {
        Self {
            next_id: ATOM_STRING_BASE,
            by_key: BTreeMap::new(),
            by_atom: BTreeMap::new(),
        }
    }

    fn add_utf16(&mut self, units: &[u16]) -> Result<u16, u64> {
        let (key, clean) = normalize_atom_units(units)?;
        if let Some(int_atom) = parse_integer_atom(units) {
            return Ok(int_atom);
        }
        if let Some(&atom) = self.by_key.get(&key) {
            if let Some(entry) = self.by_atom.get_mut(&atom) {
                entry.refs = entry.refs.saturating_add(1);
            }
            return Ok(atom);
        }
        if self.by_atom.len() >= ATOM_MAX_ENTRIES {
            return Err(STATUS_NO_MEMORY);
        }
        let mut candidate = self.next_id;
        loop {
            if candidate < ATOM_STRING_BASE {
                candidate = ATOM_STRING_BASE;
            }
            if !self.by_atom.contains_key(&candidate) {
                break;
            }
            candidate = candidate.wrapping_add(1);
            if candidate == self.next_id {
                return Err(STATUS_NO_MEMORY);
            }
        }
        self.next_id = candidate.wrapping_add(1).max(ATOM_STRING_BASE);
        self.by_key.insert(key, candidate);
        self.by_atom.insert(
            candidate,
            AtomEntry {
                name_utf16: clean,
                refs: 1,
            },
        );
        Ok(candidate)
    }

    fn find_utf16(&self, units: &[u16]) -> Result<u16, u64> {
        let (key, _) = normalize_atom_units(units)?;
        if let Some(int_atom) = parse_integer_atom(units) {
            return Ok(int_atom);
        }
        self.by_key
            .get(&key)
            .copied()
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)
    }

    fn delete(&mut self, atom: u16) -> u64 {
        if atom == 0 {
            return STATUS_INVALID_HANDLE;
        }
        if atom < ATOM_STRING_BASE {
            return STATUS_SUCCESS;
        }
        let Some(entry) = self.by_atom.get_mut(&atom) else {
            return STATUS_INVALID_HANDLE;
        };
        if entry.refs > 1 {
            entry.refs -= 1;
            return STATUS_SUCCESS;
        }
        let removed = self.by_atom.remove(&atom);
        if let Some(removed) = removed {
            let key = atom_key_from_units(&removed.name_utf16);
            self.by_key.remove(&key);
        }
        STATUS_SUCCESS
    }

    fn query_basic(&self, atom: u16) -> Option<(u16, &[u16])> {
        let entry = self.by_atom.get(&atom)?;
        Some((entry.refs, entry.name_utf16.as_slice()))
    }
}

fn atom_key_from_units(units: &[u16]) -> String {
    let mut s = String::new();
    for &u in units {
        let ch = char::from_u32(u as u32).unwrap_or('\u{FFFD}');
        for lc in ch.to_lowercase() {
            s.push(lc);
        }
    }
    s
}

fn normalize_atom_units(units: &[u16]) -> Result<(String, Vec<u16>), u64> {
    let trimmed = units.split(|&u| u == 0).next().unwrap_or(&[]);
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok((atom_key_from_units(trimmed), trimmed.to_vec()))
}

fn parse_integer_atom(units: &[u16]) -> Option<u16> {
    let trimmed = units.split(|&u| u == 0).next().unwrap_or(&[]);
    if trimmed.len() < 2 || trimmed[0] != b'#' as u16 {
        return None;
    }
    let mut val = 0_u32;
    for &u in &trimmed[1..] {
        if !(b'0' as u16..=b'9' as u16).contains(&u) {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((u - b'0' as u16) as u32)?;
    }
    u16::try_from(val).ok().filter(|&v| v > 0 && v < ATOM_STRING_BASE)
}

static GLOBAL_ATOM_TABLE: TrackedSpinLock<GlobalAtomTable, { LockClass::CompatWaitset as u8 }> =
    TrackedSpinLock::new(GlobalAtomTable::new());

fn read_atom_name_units(name_ptr: u64, len_bytes: u64) -> Result<Vec<u16>, u64> {
    let len = len_bytes as u32 as usize;
    if name_ptr == 0 || len == 0 || len > 512 || (len % 2) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut raw = vec![0_u8; len];
    if usermem::copy_from_current_user_exact(name_ptr, &mut raw).is_err() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect())
}

pub(super) fn nt_add_atom(name_ptr: u64, len_bytes: u64, atom_ptr: u64) -> u64 {
    let units = match read_atom_name_units(name_ptr, len_bytes) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let atom = match GLOBAL_ATOM_TABLE.lock().add_utf16(&units) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if atom_ptr != 0 && usermem::write_current_user_bytes(atom_ptr, &atom.to_le_bytes()).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_find_atom(name_ptr: u64, len_bytes: u64, atom_ptr: u64) -> u64 {
    let units = match read_atom_name_units(name_ptr, len_bytes) {
        Ok(u) => u,
        Err(e) => return e,
    };
    let atom = match GLOBAL_ATOM_TABLE.lock().find_utf16(&units) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if atom_ptr != 0 && usermem::write_current_user_bytes(atom_ptr, &atom.to_le_bytes()).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_delete_atom(atom: u64) -> u64 {
    GLOBAL_ATOM_TABLE.lock().delete(atom as u16)
}

pub(super) fn nt_query_information_atom(frame: &SyscallFrame) -> u64 {
    let (atom, info_class, buf_ptr, length) = (
        frame.r10 as u16,
        frame.rdx as u32,
        frame.r8,
        frame.r9 as u32 as usize,
    );
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    let table = GLOBAL_ATOM_TABLE.lock();
    let Some((refs, name_units)) = table.query_basic(atom) else {
        return STATUS_INVALID_HANDLE;
    };
    let name_bytes = name_units.len() * 2;
    let total_need = 6 + name_bytes + 2;
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, total_need as u32);
    }
    if length < total_need || buf_ptr == 0 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let mut out = vec![0_u8; total_need];
    out[0..2].copy_from_slice(&refs.to_le_bytes());
    out[2..4].copy_from_slice(&0_u16.to_le_bytes());
    out[4..6].copy_from_slice(&(name_bytes as u16).to_le_bytes());
    for (idx, &u) in name_units.iter().enumerate() {
        let off = 6 + idx * 2;
        out[off..off + 2].copy_from_slice(&u.to_le_bytes());
    }
    drop(table);
    if usermem::write_current_user_bytes(buf_ptr, &out).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn decode_utf16_slice(raw: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let code = u16::from_le_bytes([pair[0], pair[1]]);
        if code == 0 {
            break;
        }
        u16s.push(code);
    }
    String::from_utf16_lossy(&u16s)
}

fn read_process_param_unicode(params_ptr: u64, field_offset: u64, normalized: bool) -> String {
    let Some(us_va) = params_ptr.checked_add(field_offset) else {
        return String::new();
    };
    let mut us_raw = [0_u8; 16];
    if usermem::copy_from_current_user_exact(us_va, &mut us_raw).is_err() {
        return String::new();
    }
    let byte_len = u16::from_le_bytes([us_raw[0], us_raw[1]]) as usize;
    let buf_field = u64::from_le_bytes(us_raw[8..16].try_into().unwrap_or([0; 8]));
    if byte_len < 2 || buf_field == 0 {
        return String::new();
    }
    let ptr = if normalized || buf_field >= PAGE_SIZE {
        buf_field
    } else if let Some(rel) = params_ptr.checked_add(buf_field) {
        rel
    } else {
        return String::new();
    };
    let capped = byte_len.min(4096) & !1;
    let mut buf = vec![0_u8; capped];
    if usermem::copy_from_current_user_exact(ptr, &mut buf).is_err() {
        return String::new();
    }
    decode_utf16_slice(&buf)
}

fn resolve_win32_executable_path(raw: &str) -> Result<String, u64> {
    let trimmed = raw.trim().trim_matches('\0');
    let mut normalized = trimmed.replace('\\', "/");
    for prefix in ["/??/", "//?/"] {
        if let Some(rest) = normalized.strip_prefix(prefix) {
            normalized = String::from(rest);
            break;
        }
    }
    if normalized.is_empty() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (primary, secondary) = translate_dos_path(&normalized);
    if vfs_meta::kernel_vfs_statx_path(&primary).is_ok() {
        return Ok(primary);
    }
    if let Some(alt) = secondary
        && vfs_meta::kernel_vfs_statx_path(&alt).is_ok()
    {
        return Ok(alt);
    }
    if let Some(idx) = normalized.find(":/")
        && idx == 1
    {
        let root_rel = &normalized[2..];
        if vfs_meta::kernel_vfs_statx_path(root_rel).is_ok() {
            return Ok(String::from(root_rel));
        }
    }
    if normalized.starts_with('/') && vfs_meta::kernel_vfs_statx_path(&normalized).is_ok() {
        return Ok(normalized);
    }
    Err(STATUS_NO_SUCH_FILE)
}

fn split_win32_command_line(cmdline: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut chars = cmdline.chars().peekable();
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        let mut arg = String::new();
        let mut in_quotes = false;
        while let Some(&c) = chars.peek() {
            if !in_quotes && c.is_ascii_whitespace() {
                break;
            }
            chars.next();
            if c == '"' {
                in_quotes = !in_quotes;
            } else {
                arg.push(c);
            }
        }
        args.push(arg);
    }
    args
}

pub(super) fn nt_create_user_process(frame: &SyscallFrame) -> u64 {
    const PS_ATTRIBUTE_IMAGE_NAME: u64 = 0x0002_0005;
    const CREATE_SUSPENDED_THREAD: u64 = THREAD_CREATE_FLAGS_CREATE_SUSPENDED;
    const PROCESS_PARAMS_FLAG_NORMALIZED: u32 = 1;

    let (proc_handle_ptr, thread_handle_ptr) = (frame.r10, frame.rdx);
    let proc_flags = read_stack_arg(frame, 6).unwrap_or(0);
    let thread_flags = read_stack_arg(frame, 7).unwrap_or(0);
    let params_ptr = read_stack_arg(frame, 8).unwrap_or(0);
    let create_info_ptr = read_stack_arg(frame, 9).unwrap_or(0);
    let attr_list_ptr = read_stack_arg(frame, 10).unwrap_or(0);

    if proc_handle_ptr == 0 || thread_handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let mut image_name = String::new();
    let mut client_id_out_ptr = 0_u64;
    if attr_list_ptr != 0 {
        let Ok(total_len) = read_user_u64(attr_list_ptr) else {
            return STATUS_INVALID_PARAMETER;
        };
        let count = ((total_len.saturating_sub(8)) as usize / size_of::<PsAttribute64>()).min(32);
        for idx in 0..count {
            let entry_va = attr_list_ptr + 8 + (idx * size_of::<PsAttribute64>()) as u64;
            let Ok(attr) = usermem::read_current_user_struct::<PsAttribute64>(entry_va) else {
                break;
            };
            if attr.attribute == PS_ATTRIBUTE_IMAGE_NAME && attr.value != 0 && attr.size >= 2 {
                let len = (attr.size as usize).min(4096) & !1;
                let mut buf = vec![0_u8; len];
                if usermem::copy_from_current_user_exact(attr.value, &mut buf).is_ok() {
                    image_name = decode_utf16_slice(&buf);
                }
            } else if attr.attribute == PS_ATTRIBUTE_CLIENT_ID
                && attr.value != 0
                && attr.size >= size_of::<ClientId64>() as u64
            {
                client_id_out_ptr = attr.value;
            }
        }
    }

    let (cmd_line, std_in_h, std_out_h, std_err_h) = if params_ptr != 0 {
        let mut header = [0_u8; 56];
        let normalized = usermem::copy_from_current_user_exact(params_ptr, &mut header)
            .map(|_| u32::from_le_bytes(header[8..12].try_into().unwrap_or([0; 4]))
                & PROCESS_PARAMS_FLAG_NORMALIZED
                != 0)
            .unwrap_or(true);
        if image_name.is_empty() {
            image_name = read_process_param_unicode(params_ptr, 0x60, normalized);
        }
        let cmd = read_process_param_unicode(params_ptr, 0x70, normalized);
        let h_in = u64::from_le_bytes(header[0x20..0x28].try_into().unwrap_or([0; 8]));
        let h_out = u64::from_le_bytes(header[0x28..0x30].try_into().unwrap_or([0; 8]));
        let h_err = u64::from_le_bytes(header[0x30..0x38].try_into().unwrap_or([0; 8]));
        (cmd, h_in, h_out, h_err)
    } else {
        (String::new(), 0, 0, 0)
    };

    if image_name.is_empty() && !cmd_line.is_empty() {
        if let Some(first) = split_win32_command_line(&cmd_line).into_iter().next() {
            image_name = first;
        }
    }
    let exec_path = match resolve_win32_executable_path(&image_name) {
        Ok(path) => path,
        Err(status) => return status,
    };

    let mut args = if cmd_line.trim().is_empty() {
        vec![exec_path.clone()]
    } else {
        split_win32_command_line(&cmd_line)
    };
    if args.is_empty() {
        args.push(exec_path.clone());
    }
    let mut argv_blob = Vec::new();
    for a in &args {
        if a.contains('\0') {
            return STATUS_INVALID_PARAMETER;
        }
        argv_blob.extend_from_slice(a.as_bytes());
        argv_blob.push(0);
    }

    let cur_pid = current_win32_pid();
    let console_session = multitask::current_user_snapshot()
        .map(|s| s.console_session().raw())
        .unwrap_or(0);

    let mut stdio_clones: [Option<(usize, multitask::HandleEntry)>; 3] =
        multitask::with_current_user_process_state_mut(|_, _, st| {
            let clone_one = |slot: usize, h: u64| -> Option<(usize, multitask::HandleEntry)> {
                if h == 0 || h == u64::MAX {
                    return None;
                }
                let fd = map_win32_file_handle(h)?;
                if fd == slot as u64 {
                    return None;
                }
                st.handles()
                    .clone_transferable_stdio_entry(fd)
                    .map(|entry| (slot, entry))
            };
            [
                clone_one(0, std_in_h),
                clone_one(1, std_out_h),
                clone_one(2, std_err_h),
            ]
        })
        .unwrap_or([None, None, None]);

    let child_pid = match ipc_helpers::win32_spawn_child_via_sessiond(
        &exec_path,
        &argv_blob,
        console_session,
        true,
    ) {
        Ok(pid) => pid,
        Err(errno) => {
            drop(stdio_clones);
            return linux_errno_to_ntstatus(errno);
        }
    };

    let replaced_prev: [Option<multitask::HandleEntry>; 3] =
        multitask::with_process_state_by_pid_mut(child_pid, |child_state| {
            let mut prevs: [Option<multitask::HandleEntry>; 3] = [None, None, None];
            for slot_opt in stdio_clones.iter_mut() {
                if let Some((slot, entry)) = slot_opt.take() {
                    prevs[slot] = child_state.handles_mut().replace_standard_entry(slot, entry);
                }
            }
            prevs
        })
        .unwrap_or([None, None, None]);
    drop(stdio_clones);
    drop(replaced_prev);

    let child_tid = multitask::live_user_thread_ids(child_pid)
        .into_iter()
        .next()
        .unwrap_or(child_pid);

    super::job::assign_inherited_job_if_any(cur_pid, child_pid, proc_flags);

    let create_suspended = (thread_flags & CREATE_SUSPENDED_THREAD) != 0;
    let allocated_handles = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        objs.next_process_seq += 1;
        let ph = WIN32_PROCESS_HANDLE_BASE + objs.next_process_seq;
        objs.processes.push(Win32ProcessHandleObject {
            handle: ph,
            pid: child_pid,
        });
        objs.next_thread_seq += 1;
        let th = WIN32_THREAD_HANDLE_BASE + objs.next_thread_seq;
        objs.threads.push(Win32ThreadHandleObject {
            handle: th,
            owner_pid: child_pid,
            tid: child_tid,
            teb_address: 0,
            start_address: 0,
            deferred_activation: create_suspended,
        });
        (ph, th)
    });
    let Some((proc_handle, thread_handle)) = allocated_handles else {
        super::job::terminate_foreign_process(child_pid, 1);
        return STATUS_NO_MEMORY;
    };

    if write_user_u64(proc_handle_ptr, proc_handle) != STATUS_SUCCESS
        || write_user_u64(thread_handle_ptr, thread_handle) != STATUS_SUCCESS
    {
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            objs.processes.retain(|p| p.handle != proc_handle);
            objs.threads.retain(|t| t.handle != thread_handle);
        });
        super::job::terminate_foreign_process(child_pid, 1);
        return STATUS_INVALID_PARAMETER;
    }

    if client_id_out_ptr != 0 {
        let mut cid_bytes = [0_u8; 16];
        cid_bytes[0..8].copy_from_slice(&child_pid.to_le_bytes());
        cid_bytes[8..16].copy_from_slice(&child_tid.to_le_bytes());
        let _ = usermem::write_current_user_bytes(client_id_out_ptr, &cid_bytes);
    }
    if create_info_ptr != 0 {
        // PS_CREATE_INFO.State = PsCreateSuccess (0) at offset 8.
        let _ = write_user_u32_checked(create_info_ptr + 8, 0);
    }

    if !create_suspended {
        if let Err(errno) = ipc_helpers::win32_activate_child_via_sessiond(child_pid) {
            let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                let objs = st.win32_objects_mut();
                objs.processes.retain(|p| p.handle != proc_handle);
                objs.threads.retain(|t| t.handle != thread_handle);
            });
            super::job::terminate_foreign_process(child_pid, 1);
            return linux_errno_to_ntstatus(errno);
        }
    }

    STATUS_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::{
        KI_USER_EXCEPTION_CONTEXT_SIZE, KI_USER_EXCEPTION_FRAME_SIZE,
        KI_USER_EXCEPTION_RECORD_OFFSET, KI_USER_EXCEPTION_RECORD_SIZE,
        build_windows_exception_payload, pack_ki_user_exception_stack_frame,
        windows_exception_for_x86_vector,
    };
    use kernel_hal::api::UserExceptionFrame;

    #[test]
    fn windows_exception_mapping_matches_x86_vectors_and_pf_bits() {
        assert_eq!(
            windows_exception_for_x86_vector(14, Some(0x04), 0x0, false, 0x14000_1000),
            Some((0xC000_0005, 2, 0, 0x0, 0x14000_1000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(14, Some(0x06), 0x1234, false, 0x14000_1000),
            Some((0xC000_0005, 2, 1, 0x1234, 0x14000_1000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(14, Some(0x06), 0x1234, true, 0x14000_1000),
            Some((0x8000_0001, 2, 1, 0x1234, 0x14000_1000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(14, Some(0x14), 0x5678, false, 0x14000_1000),
            Some((0xC000_0005, 2, 8, 0x5678, 0x14000_1000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(3, None, 0, false, 0x14000_2001),
            Some((0x8000_0003, 0, 0, 0, 0x14000_2000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(1, None, 0, false, 0x14000_3000),
            Some((0x8000_0004, 0, 0, 0, 0x14000_3000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(6, None, 0, false, 0x14000_4000),
            Some((0xC000_001D, 0, 0, 0, 0x14000_4000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(0, None, 0, false, 0x14000_5000),
            Some((0xC000_0094, 0, 0, 0, 0x14000_5000))
        );
        assert_eq!(
            windows_exception_for_x86_vector(13, Some(0), 0, false, 0x14000_6000),
            Some((0xC000_0096, 0, 0, 0, 0x14000_6000))
        );
    }

    #[test]
    fn windows_exception_payload_and_stack_frame_offsets_match_wine_x64() {
        let frame = UserExceptionFrame {
            r15: 0x15,
            r14: 0x14,
            r13: 0x13,
            r12: 0x12,
            r11: 0x11,
            r10: 0x10,
            r9: 0x09,
            r8: 0x08,
            rbp: 0x06,
            rdi: 0x07,
            rsi: 0x05,
            rdx: 0x02,
            rcx: 0x01,
            rbx: 0x03,
            rax: 0xAA,
            error_code: 0x06,
            rip: 0x14335_4100,
            cs: 0x33,
            rflags: 0x10246,
            user_rsp: 0x7000_1000,
            ss: 0x2b,
        };
        let (ctx, rec, exc_rip) = build_windows_exception_payload(
            14,
            Some(0x06),
            0xDEAD_BEEF,
            false,
            &frame,
            &[0; 256],
            0x1f80,
        )
        .unwrap();
        assert_eq!(exc_rip, frame.rip);
        assert_eq!(ctx.len(), KI_USER_EXCEPTION_CONTEXT_SIZE);
        assert_eq!(rec.len(), KI_USER_EXCEPTION_RECORD_SIZE);
        assert_eq!(u32::from_le_bytes(ctx[0x30..0x34].try_into().unwrap()), 0x0010_001F);
        assert_eq!(u16::from_le_bytes(ctx[0x38..0x3a].try_into().unwrap()), 0x33);
        assert_eq!(u16::from_le_bytes(ctx[0x42..0x44].try_into().unwrap()), 0x2b);
        assert_eq!(u32::from_le_bytes(ctx[0x44..0x48].try_into().unwrap()), 0x10246);
        assert_eq!(u64::from_le_bytes(ctx[0x78..0x80].try_into().unwrap()), 0xAA);
        assert_eq!(u64::from_le_bytes(ctx[0x80..0x88].try_into().unwrap()), 0x01);
        assert_eq!(u64::from_le_bytes(ctx[0x98..0xa0].try_into().unwrap()), 0x7000_1000);
        assert_eq!(u64::from_le_bytes(ctx[0xd0..0xd8].try_into().unwrap()), 0x11);
        assert_eq!(u64::from_le_bytes(ctx[0xf8..0x100].try_into().unwrap()), 0x14335_4100);
        assert_eq!(u32::from_le_bytes(rec[0x00..0x04].try_into().unwrap()), 0xC000_0005);
        assert_eq!(u64::from_le_bytes(rec[0x10..0x18].try_into().unwrap()), 0x14335_4100);
        assert_eq!(u32::from_le_bytes(rec[0x18..0x1c].try_into().unwrap()), 2);
        assert_eq!(u64::from_le_bytes(rec[0x20..0x28].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(rec[0x28..0x30].try_into().unwrap()), 0xDEAD_BEEF);

        let stacked = pack_ki_user_exception_stack_frame(
            &ctx,
            &rec,
            exc_rip,
            frame.cs,
            frame.rflags,
            frame.user_rsp,
            frame.ss,
        );
        assert_eq!(stacked.len(), KI_USER_EXCEPTION_FRAME_SIZE);
        assert_eq!(&stacked[0..KI_USER_EXCEPTION_CONTEXT_SIZE], &ctx[..]);
        assert_eq!(
            &stacked[KI_USER_EXCEPTION_RECORD_OFFSET
                ..KI_USER_EXCEPTION_RECORD_OFFSET + KI_USER_EXCEPTION_RECORD_SIZE],
            &rec[..]
        );
        assert_eq!(u64::from_le_bytes(stacked[0x590..0x598].try_into().unwrap()), 0x14335_4100);
        assert_eq!(u64::from_le_bytes(stacked[0x598..0x5a0].try_into().unwrap()), 0x33);
        assert_eq!(u64::from_le_bytes(stacked[0x5a0..0x5a8].try_into().unwrap()), 0x10246);
        assert_eq!(u64::from_le_bytes(stacked[0x5a8..0x5b0].try_into().unwrap()), 0x7000_1000);
        assert_eq!(u64::from_le_bytes(stacked[0x5b0..0x5b8].try_into().unwrap()), 0x2b);
    }

    #[test]
    fn global_atom_table_handles_case_insensitive_strings_refcounts_and_ints() {
        let mut table = super::GlobalAtomTable::new();
        let hello: alloc::vec::Vec<u16> = "HelloAtom".encode_utf16().collect();
        let hello_lower: alloc::vec::Vec<u16> = "helloatom".encode_utf16().chain([0]).collect();
        let a1 = table.add_utf16(&hello).unwrap();
        let a2 = table.add_utf16(&hello_lower).unwrap();
        assert_eq!(a1, a2);
        assert!(a1 >= 0xC000);
        assert_eq!(table.find_utf16(&hello_lower), Ok(a1));
        assert_eq!(table.query_basic(a1).map(|(r, _)| r), Some(2));
        assert_eq!(table.delete(a1), super::STATUS_SUCCESS);
        assert_eq!(table.query_basic(a1).map(|(r, _)| r), Some(1));
        assert_eq!(table.delete(a1), super::STATUS_SUCCESS);
        assert!(table.query_basic(a1).is_none());

        let int_atom: alloc::vec::Vec<u16> = "#1234".encode_utf16().collect();
        assert_eq!(table.add_utf16(&int_atom), Ok(1234));
    }

    #[test]
    fn apc_stack_runs_the_apcs_in_order_then_resumes_the_original_context() {
        use super::super::sync::apc::Apc;
        use super::{ApcReturnState, KI_USER_APC_FRAME_SIZE, build_apc_stack};
        let apcs = [
            Apc { func: 0x1000, args: [1, 2, 3] },
            Apc { func: 0x2000, args: [4, 5, 6] },
            Apc { func: 0x3000, args: [7, 8, 9] },
        ];
        let original = ApcReturnState {
            rip: 0x7000_0010,
            rsp: 0x9000_0000,
            rflags: 0x246,
            rax: 0xc0,
            rbx: 11,
            rdx: 12,
            rbp: 13,
            rsi: 14,
            rdi: 15,
            r8: 16,
            r9: 17,
            r10: 18,
            r12: 19,
            r13: 20,
            r14: 21,
            r15: 22,
        };
        let (dispatcher, top) = (0x5000_0000_u64, 0x8000_0000_u64);
        let (image, first) = build_apc_stack(&apcs, &original, dispatcher, top, 0x23, 0x1b);
        let frame = KI_USER_APC_FRAME_SIZE as usize;
        assert_eq!(first, top - 3 * KI_USER_APC_FRAME_SIZE);
        assert_eq!(first % 16, 0, "the dispatcher is entered with a 16-byte aligned stack");
        assert_eq!(image.len(), 3 * frame);
        let word = |frame_index: usize, offset: usize| {
            u64::from_le_bytes(image[frame_index * frame + offset..][..8].try_into().unwrap())
        };
        for (index, apc) in apcs.iter().enumerate() {
            assert_eq!(
                (word(index, 0), word(index, 8), word(index, 0x10), word(index, 0x18)),
                (apc.args[0], apc.args[1], apc.args[2], apc.func),
                "frame {index} carries its own routine"
            );
            assert_eq!(
                u16::from_le_bytes(image[index * frame + 0x38..][..2].try_into().unwrap()),
                0x23,
                "SegCs is the live user selector, not 0x33"
            );
        }
        // Frames 0 and 1 return into the dispatcher of the frame above them.
        for index in 0..2 {
            assert_eq!(word(index, 0xf8), dispatcher);
            assert_eq!(word(index, 0x98), first + (index as u64 + 1) * KI_USER_APC_FRAME_SIZE);
        }
        // The last one resumes the interrupted code with the wait's status.
        assert_eq!((word(2, 0xf8), word(2, 0x98), word(2, 0x78)), (0x7000_0010, 0x9000_0000, 0xc0));
        assert_eq!((word(2, 0x80), word(2, 0xd0)), (0x7000_0010, 0x246), "rcx and r11 as after `syscall`");
        assert_eq!((word(2, 0x90), word(2, 0xf0)), (11, 22));
    }
}
