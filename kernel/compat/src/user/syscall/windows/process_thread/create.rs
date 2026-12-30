//! Windows NT thread and user-process creation (`NtCreateThreadEx`,
//! `NtCreateThread`, `NtCreateUserProcess`).
//!
//! - **Owner:** `windows::process_thread` creates Win32 threads directly in
//!   `kernel-ps` and delegates child process spawning/activation to `sessiond`.
//! - **Boundary:** Copies attribute lists, `RTL_USER_PROCESS_PARAMETERS`, and
//!   legacy `CONTEXT` structs via checked `usermem` helpers; enforces
//!   `USER_SPACE_BASE` on legacy entry/stack pointers.
//! - **Lifecycle:** Allocates stack/TEB pages, spawns suspended tasks, stamps
//!   `ClientId`/`RealClientId`, installs handle objects, and rolls back on any
//!   failure before activation.
//! - **Concurrency:** Releases process-state locks before blocking `sessiond`
//!   IPC or user-memory copies; child stdio clones drop outside target locks.
//! - **Failure:** Returns `NTSTATUS` codes (`STATUS_INVALID_PARAMETER`,
//!   `STATUS_INVALID_HANDLE`, `STATUS_NO_MEMORY`, `STATUS_NO_SUCH_FILE`, or
//!   mapped Linux errno).
//! - **Forbidden:** Never activate a child thread or publish a handle without
//!   initializing its TEB; never leave freshly allocated stack/TEB mappings on
//!   spawn rollback.
//! - **Evidence:** Exercised by Windows compat runtime and process-creation
//!   tests.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;
use rustos_user_abi::windows::{
    HANDLE_CURRENT_PROCESS, PAGE_READWRITE, PAGE_SIZE, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NO_SUCH_FILE, STATUS_SUCCESS,
    WIN32_PROCESS_HANDLE_BASE, WIN32_THREAD_HANDLE_BASE,
};
use x86_64::VirtAddr;
use x86_64::structures::paging::PageTableFlags;

use super::super::super::SyscallFrame;
use super::super::super::linux::service_ops::{ipc_helpers, vfs_meta};
use super::super::nt_dispatch::{
    alloc_win32_zeroed_pages, current_win32_pid, find_ntdll_export_address,
    linux_errno_to_ntstatus, map_win32_file_handle, read_stack_arg, read_user_u64,
    translate_dos_path, write_user_u32_checked, write_user_u64,
};
use super::lifecycle::resolve_process_id;
use super::{
    ClientId64, PS_ATTRIBUTE_CLIENT_ID, PsAttribute64, THREAD_CREATE_FLAGS_CREATE_SUSPENDED,
    user_code_selector, user_data_selector,
};
use crate::io::session::ConsoleSessionHandle;
use crate::memory::paging;
use crate::multitask;
use crate::user::abi::UserAbi;
use crate::user::process_state::{
    Win32ProcessHandleObject, Win32ThreadHandleObject, WindowsThreadRuntimeState,
};
use crate::user::sysops::usermem;

const PS_ATTRIBUTE_TEB_ADDRESS: u64 = 0x0001_0004;
const DEFAULT_THREAD_STACK_RESERVE: u64 = 1024 * 1024;
const DEFAULT_THREAD_STACK_COMMIT: u64 = 64 * 1024;

/// Populate baseline x64 TEB fields (Tib, Peb, activation context stack, static unicode buffer).
fn write_child_teb(
    teb_va: u64,
    teb_size: u64,
    peb_va: u64,
    stack_base: u64,
    stack_top: u64,
) -> Result<(), u64> {
    let lcid = super::super::platform::lcid()?;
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

pub(in crate::user::syscall::windows) fn nt_create_thread_ex(frame: &SyscallFrame) -> u64 {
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
        release_win32_thread_allocation(pid, stack_base, reserve);
        return STATUS_NO_MEMORY;
    };

    let peb_va = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.windows_runtime().map(|r| r.peb_address).unwrap_or(0)
    })
    .unwrap_or(0);
    if let Err(err) = write_child_teb(teb_va, teb_size, peb_va, stack_base, stack_top) {
        release_win32_thread_allocation(pid, teb_va, teb_size);
        release_win32_thread_allocation(pid, stack_base, reserve);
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
                release_win32_thread_allocation(pid, teb_va, teb_size);
                release_win32_thread_allocation(pid, stack_base, reserve);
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
        Err(_) => {
            release_win32_thread_allocation(pid, teb_va, teb_size);
            release_win32_thread_allocation(pid, stack_base, reserve);
            return STATUS_NO_MEMORY;
        }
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
        if multitask::abort_suspended_user_thread(child_tid, pid) {
            release_win32_thread_allocation(pid, teb_va, teb_size);
            release_win32_thread_allocation(pid, stack_base, reserve);
        }
        return STATUS_NO_MEMORY;
    };

    if write_user_u64(handle_ptr, thread_handle) != STATUS_SUCCESS {
        remove_win32_thread_handle(thread_handle);
        if multitask::abort_suspended_user_thread(child_tid, pid) {
            release_win32_thread_allocation(pid, teb_va, teb_size);
            release_win32_thread_allocation(pid, stack_base, reserve);
        }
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
            remove_win32_thread_handle(thread_handle);
            if multitask::abort_suspended_user_thread(child_tid, pid) {
                release_win32_thread_allocation(pid, teb_va, teb_size);
                release_win32_thread_allocation(pid, stack_base, reserve);
            }
            return STATUS_NO_MEMORY;
        }
        multitask::set_next_spawn_pick_hint(child_tid);
        multitask::request_deferred_reschedule();
    }

    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_create_thread(frame: &SyscallFrame) -> u64 {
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
        release_win32_thread_allocation(pid, teb_va, teb_size);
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
        release_win32_thread_allocation(pid, teb_va, teb_size);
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
        if multitask::abort_suspended_user_thread(child_tid, pid) {
            release_win32_thread_allocation(pid, teb_va, teb_size);
        }
        return STATUS_NO_MEMORY;
    };
    if !create_suspended {
        let _ = multitask::activate_suspended_user_task(child_tid);
        multitask::request_deferred_reschedule();
    }
    write_user_u64(handle_ptr, handle)
}

fn remove_win32_thread_handle(handle: u64) {
    let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects_mut()
            .threads
            .retain(|t| t.handle != handle);
    });
}

/// Rolls back a freshly allocated Win32 thread stack or TEB mapping in the
/// current process before the unstarted thread has ever been activated.
fn release_win32_thread_allocation(pid: u64, base: u64, size: u64) {
    let Some(end) = base.checked_add(size) else {
        return;
    };
    let Some(identity) = multitask::current_user_process_identity() else {
        return;
    };
    if identity.process_id() != pid {
        return;
    }
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };
    let matches_exact = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects().vmas.allocation_end(base) == Some(end)
    })
    .unwrap_or(false);
    if !matches_exact {
        return;
    }
    let pages = usize::try_from(size / PAGE_SIZE).unwrap_or(0);
    let _ = multitask::unmap_pager_vma_for_process_with_ceiling(
        pid,
        Some(expected),
        base,
        end,
        crate::pager_policy::anonymous_policy().process_vma_ceiling as usize,
        |state| {
            if pages > 0 {
                let _ = state
                    .address_space_mut()
                    .unmap_present_user_pages_at(VirtAddr::new(base), pages);
            }
            Ok(())
        },
        |state| {
            let _ = state.win32_objects_mut().vmas.remove_allocation(base);
        },
    );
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

pub(in crate::user::syscall::windows) fn nt_create_user_process(frame: &SyscallFrame) -> u64 {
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

    if let Err(status) = super::super::job::assign_inherited_job_if_any(cur_pid, child_pid, proc_flags) {
        super::super::job::terminate_foreign_process(child_pid, 1);
        return status;
    }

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
        super::super::job::terminate_foreign_process(child_pid, 1);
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
        super::super::job::terminate_foreign_process(child_pid, 1);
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
        if let Some(state_ptr) = create_info_ptr.checked_add(8) {
            let _ = write_user_u32_checked(state_ptr, 0);
        }
    }

    if !create_suspended {
        if let Err(errno) = ipc_helpers::win32_activate_child_via_sessiond(child_pid) {
            let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                let objs = st.win32_objects_mut();
                objs.processes.retain(|p| p.handle != proc_handle);
                objs.threads.retain(|t| t.handle != thread_handle);
            });
            super::super::job::terminate_foreign_process(child_pid, 1);
            return linux_errno_to_ntstatus(errno);
        }
    }

    STATUS_SUCCESS
}
