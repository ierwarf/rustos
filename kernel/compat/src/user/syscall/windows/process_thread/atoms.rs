//! Win32 global UTF-16 atom table proxies (`NtAddAtom`, `NtFindAtom`,
//! `NtDeleteAtom`, `NtQueryInformationAtom`).
//!
//! - **Owner:** Global atom table policy and storage live in Ring 3
//!   `syscalld::win32_compat`; this module only validates and forwards.
//! - **Boundary:** Enforces non-null, non-empty, even-length, `<= 512`-byte
//!   UTF-16 names and checked `usermem` copies before bulk IPC.
//! - **Lifecycle:** Stateless RPC wrappers.
//! - **Concurrency:** Holds no kernel locks across `call_win32_compat_bulk`.
//! - **Failure:** Returns `NTSTATUS` (`STATUS_INVALID_PARAMETER`,
//!   `STATUS_INVALID_INFO_CLASS`, `STATUS_BUFFER_TOO_SMALL`, or service status).
//! - **Forbidden:** Never keep global atom table state in Ring 0.
//! - **Evidence:** Proxied directly to `syscalld::win32_compat` handlers.

use alloc::vec;
use alloc::vec::Vec;
use rustos_user_abi::windows::{
    STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

use super::super::super::SyscallFrame;
use super::super::dispatch::call_win32_compat_bulk;
use super::super::nt_dispatch::{read_stack_arg, write_user_u32_checked};
use crate::user::sysops::usermem;

fn read_atom_name_bytes(name_ptr: u64, len_bytes: u64) -> Result<Vec<u8>, u64> {
    let len = len_bytes as u32 as usize;
    if name_ptr == 0 || len == 0 || len > 512 || (len % 2) != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut raw = vec![0_u8; len];
    if usermem::copy_from_current_user_exact(name_ptr, &mut raw).is_err() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(raw)
}

pub(in crate::user::syscall::windows) fn nt_add_atom(name_ptr: u64, len_bytes: u64, atom_ptr: u64) -> u64 {
    let raw = match read_atom_name_bytes(name_ptr, len_bytes) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let (resp, _) = match call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_ADD_ATOM,
        0,
        0,
        0,
        &raw,
    ) {
        Ok(r) if r.0.ntstatus == STATUS_SUCCESS => r,
        Ok((hdr, _)) => return hdr.ntstatus,
        Err(status) => return status,
    };
    let atom = resp.value0 as u16;
    if atom_ptr != 0 && usermem::write_current_user_bytes(atom_ptr, &atom.to_le_bytes()).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_find_atom(name_ptr: u64, len_bytes: u64, atom_ptr: u64) -> u64 {
    let raw = match read_atom_name_bytes(name_ptr, len_bytes) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let (resp, _) = match call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_FIND_ATOM,
        0,
        0,
        0,
        &raw,
    ) {
        Ok(r) if r.0.ntstatus == STATUS_SUCCESS => r,
        Ok((hdr, _)) => return hdr.ntstatus,
        Err(status) => return status,
    };
    let atom = resp.value0 as u16;
    if atom_ptr != 0 && usermem::write_current_user_bytes(atom_ptr, &atom.to_le_bytes()).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_delete_atom(atom: u64) -> u64 {
    match call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_DELETE_ATOM,
        u64::from(atom as u16),
        0,
        0,
        &[],
    ) {
        Ok((hdr, _)) => hdr.ntstatus,
        Err(status) => status,
    }
}

pub(in crate::user::syscall::windows) fn nt_query_information_atom(frame: &SyscallFrame) -> u64 {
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
    let (_resp, data) = match call_win32_compat_bulk(
        rustos_user_abi::syscall::WIN32_COMPAT_OP_QUERY_ATOM,
        u64::from(atom),
        0,
        0,
        &[],
    ) {
        Ok(r) if r.0.ntstatus == STATUS_SUCCESS => r,
        Ok((hdr, _)) => return hdr.ntstatus,
        Err(status) => return status,
    };
    let total_need = data.len();
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, total_need as u32);
    }
    if length < total_need || buf_ptr == 0 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if usermem::write_current_user_bytes(buf_ptr, &data).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
