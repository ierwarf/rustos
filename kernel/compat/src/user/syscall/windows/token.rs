//! Thin Ring 0 handle & user-copy bridge to `syscalld::win32_token`.
//!
//! SID/DACL/group formatting and privilege state transition policy live in
//! Ring 3 (`services/syscalld/src/win32_token.rs`). Ring 0 keeps only the
//! per-process token handle table and user-memory copies.

use alloc::vec::Vec;
use rustos_user_abi::syscall::{
    WIN32_COMPAT_OP_TOKEN_ADJUST_PRIVILEGES, WIN32_COMPAT_OP_TOKEN_QUERY_INFO,
};
use rustos_user_abi::windows::{
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_NOT_ALL_ASSIGNED, STATUS_NO_MEMORY, STATUS_NO_TOKEN, STATUS_SUCCESS,
    WIN32_EVENT_HANDLE_BASE, WIN32_TOKEN_HANDLE_BASE,
};

use super::super::SyscallFrame;
use super::api::WineNtApi;
use super::dispatch::call_win32_compat_bulk;
use super::nt_dispatch::{read_stack_arg, write_user_u32_checked, write_user_u64};
use crate::multitask;
use crate::user::process_state::{
    Win32ProcessObjects, Win32TokenHandleObject, Win32TokenKind, Win32TokenPrivileges,
};
use crate::user::sysops::usermem;

const TOKEN_IMPERSONATION: u32 = 2;
const SECURITY_IMPERSONATION: u32 = 2;

const PSEUDO_PROCESS_TOKEN: u64 = -4_i64 as u64;
const PSEUDO_THREAD_TOKEN: u64 = -5_i64 as u64;
const PSEUDO_EFFECTIVE_TOKEN: u64 = -6_i64 as u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TokenView {
    impersonation_level: Option<u32>,
    privileges: Win32TokenPrivileges,
}

fn pack_privileges(p: Win32TokenPrivileges) -> u64 {
    u64::from(p.enabled) | (u64::from(p.removed) << 32)
}

fn unpack_privileges(packed: u64) -> Win32TokenPrivileges {
    Win32TokenPrivileges {
        enabled: packed as u32,
        removed: (packed >> 32) as u32,
    }
}

fn token_kind(objs: &Win32ProcessObjects, handle: u64) -> Result<Win32TokenKind, u64> {
    match handle {
        PSEUDO_PROCESS_TOKEN | PSEUDO_EFFECTIVE_TOKEN => Ok(Win32TokenKind::Process),
        PSEUDO_THREAD_TOKEN => Err(STATUS_NO_TOKEN),
        _ => objs
            .tokens
            .iter()
            .find(|token| token.handle == handle)
            .map(|token| token.kind)
            .ok_or(STATUS_INVALID_HANDLE),
    }
}

fn view_of(objs: &Win32ProcessObjects, handle: u64) -> Result<TokenView, u64> {
    Ok(match token_kind(objs, handle)? {
        Win32TokenKind::Process => TokenView {
            impersonation_level: None,
            privileges: objs.primary_token,
        },
        Win32TokenKind::Copy {
            impersonation_level,
            privileges,
        } => TokenView {
            impersonation_level,
            privileges,
        },
    })
}

fn privileges_mut(
    objs: &mut Win32ProcessObjects,
    handle: u64,
) -> Result<&mut Win32TokenPrivileges, u64> {
    match token_kind(objs, handle)? {
        Win32TokenKind::Process => Ok(&mut objs.primary_token),
        Win32TokenKind::Copy { .. } => {
            let token = objs.tokens.iter_mut().find(|token| token.handle == handle);
            match token.map(|token| &mut token.kind) {
                Some(Win32TokenKind::Copy { privileges, .. }) => Ok(privileges),
                _ => Err(STATUS_INVALID_HANDLE),
            }
        }
    }
}

fn install_token(objs: &mut Win32ProcessObjects, kind: Win32TokenKind) -> u64 {
    objs.next_token_seq += 1;
    let handle = WIN32_TOKEN_HANDLE_BASE + objs.next_token_seq * 4;
    objs.tokens.push(Win32TokenHandleObject { handle, kind });
    handle
}

pub(super) fn is_token_handle(handle: u64) -> bool {
    (WIN32_TOKEN_HANDLE_BASE..WIN32_EVENT_HANDLE_BASE).contains(&handle)
}

pub(super) fn close_token(handle: u64) -> u64 {
    multitask::with_current_user_process_state_mut(|_, _, st| {
        let tokens = &mut st.win32_objects_mut().tokens;
        let index = tokens.iter().position(|token| token.handle == handle)?;
        tokens.remove(index);
        Some(STATUS_SUCCESS)
    })
    .flatten()
    .unwrap_or(STATUS_INVALID_HANDLE)
}

pub(super) fn nt_open_token(frame: &SyscallFrame, api: WineNtApi) -> u64 {
    let (handle_ptr, thread) = match api {
        WineNtApi::NtOpenProcessToken => (frame.r8, false),
        WineNtApi::NtOpenProcessTokenEx => (frame.r9, false),
        WineNtApi::NtOpenThreadToken => (frame.r9, true),
        WineNtApi::NtOpenThreadTokenEx => (read_stack_arg(frame, 4).unwrap_or(0), true),
        _ => (frame.r8, false),
    };
    if handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if thread {
        return match super::process_thread::resolve_thread_id(frame.r10) {
            Some(_) => STATUS_NO_TOKEN,
            None => STATUS_INVALID_HANDLE,
        };
    }
    if super::process_thread::resolve_process_id(frame.r10).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    let Some(handle) = multitask::with_current_user_process_state_mut(|_, _, st| {
        install_token(st.win32_objects_mut(), Win32TokenKind::Process)
    }) else {
        return STATUS_NO_MEMORY;
    };
    let status = write_user_u64(handle_ptr, handle);
    if status != STATUS_SUCCESS {
        let _ = close_token(handle);
    }
    status
}

pub(super) fn nt_query_information_token(frame: &SyscallFrame) -> u64 {
    let (handle, class, info_ptr, length) =
        (frame.r10, frame.rdx as u32, frame.r8, frame.r9 as u32 as usize);
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let view = match multitask::with_current_user_process_state_mut(|_, _, st| {
        view_of(st.win32_objects(), handle)
    }) {
        Some(Ok(view)) => view,
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    };
    let imp_encoded = view.impersonation_level.map_or(0_u64, |lvl| u64::from(lvl) + 1);
    let arg1 = u64::from(class) | (imp_encoded << 32);
    let (_, bytes) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_TOKEN_QUERY_INFO,
        pack_privileges(view.privileges),
        arg1,
        info_ptr,
        &[],
    ) {
        Ok(res) => res,
        Err(status) => return status,
    };
    if ret_len_ptr != 0 && write_user_u32_checked(ret_len_ptr, bytes.len() as u32) != STATUS_SUCCESS {
        return STATUS_INVALID_PARAMETER;
    }
    if length < bytes.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if usermem::write_current_user_bytes(info_ptr, &bytes).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_adjust_privileges_token(frame: &SyscallFrame) -> u64 {
    const MAX_REQUESTED: usize = 64;
    let (handle, disable_all, new_state_ptr, buffer_len) =
        (frame.r10, (frame.rdx as u8) != 0, frame.r8, frame.r9 as u32 as usize);
    let previous_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let ret_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);

    let mut raw = Vec::new();
    if !disable_all {
        if new_state_ptr == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let Ok(count) = usermem::read_current_user_struct::<u32>(new_state_ptr) else {
            return STATUS_INVALID_PARAMETER;
        };
        if count as usize > MAX_REQUESTED {
            return STATUS_INVALID_PARAMETER;
        }
        raw = alloc::vec![0_u8; count as usize * 12];
        if usermem::copy_from_current_user_exact(new_state_ptr + 4, &mut raw).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    }

    let current_privs = match multitask::with_current_user_process_state_mut(|_, _, st| {
        view_of(st.win32_objects(), handle).map(|v| v.privileges)
    }) {
        Some(Ok(privs)) => privs,
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    };

    let (resp, prev_bytes) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_TOKEN_ADJUST_PRIVILEGES,
        pack_privileges(current_privs),
        u64::from(disable_all),
        0,
        &raw,
    ) {
        Ok(res) => res,
        Err(status) => return status,
    };
    let needed = prev_bytes.len();
    if previous_ptr != 0 && buffer_len < needed {
        if ret_len_ptr != 0 {
            let _ = write_user_u32_checked(ret_len_ptr, needed as u32);
        }
        return STATUS_BUFFER_TOO_SMALL;
    }

    let new_privs = unpack_privileges(resp.value0);
    let all_assigned = resp.value1 != 0;
    let commit = multitask::with_current_user_process_state_mut(|_, _, st| {
        let privileges = privileges_mut(st.win32_objects_mut(), handle)?;
        *privileges = new_privs;
        Ok(())
    });
    match commit {
        Some(Ok(())) => {}
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    }
    if previous_ptr != 0 {
        if usermem::write_current_user_bytes(previous_ptr, &prev_bytes).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        if ret_len_ptr != 0 {
            let _ = write_user_u32_checked(ret_len_ptr, needed as u32);
        }
    }
    if all_assigned {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_ALL_ASSIGNED
    }
}

pub(super) fn nt_duplicate_token(frame: &SyscallFrame) -> u64 {
    const OBJECT_ATTRIBUTES_QOS: u64 = 0x28;
    let (handle, attributes_ptr) = (frame.r10, frame.r8);
    let token_type = read_stack_arg(frame, 4).unwrap_or(0) as u32;
    let new_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    if new_ptr == 0 || !matches!(token_type, 1 | TOKEN_IMPERSONATION) {
        return STATUS_INVALID_PARAMETER;
    }
    let level = if token_type == TOKEN_IMPERSONATION {
        let qos_ptr = if attributes_ptr == 0 {
            0
        } else {
            usermem::read_current_user_struct::<u64>(attributes_ptr + OBJECT_ATTRIBUTES_QOS)
                .unwrap_or(0)
        };
        let level = if qos_ptr == 0 {
            SECURITY_IMPERSONATION
        } else {
            usermem::read_current_user_struct::<u32>(qos_ptr + 4).unwrap_or(SECURITY_IMPERSONATION)
        };
        if level > 3 {
            return STATUS_INVALID_PARAMETER;
        }
        Some(level)
    } else {
        None
    };
    let new_handle = match multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let source = view_of(objs, handle)?;
        Ok(install_token(
            objs,
            Win32TokenKind::Copy {
                impersonation_level: level,
                privileges: source.privileges,
            },
        ))
    }) {
        Some(Ok(handle)) => handle,
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    };
    let status = write_user_u64(new_ptr, new_handle);
    if status != STATUS_SUCCESS {
        let _ = close_token(new_handle);
    }
    status
}
