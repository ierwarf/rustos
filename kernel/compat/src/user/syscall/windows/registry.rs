//! Thin Ring 0 handle & user-copy bridge to `syscalld::win32_registry`.
//!
//! All registry state, seeding, platform rendering, symlink resolution, and
//! info-class serialization live in Ring 3 (`services/syscalld/src/win32_registry.rs`),
//! accessed over `syscalld`'s chunked bulk transport (no 544-byte cap).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rustos_user_abi::platform::WindowsPlatform;
use rustos_user_abi::syscall::{
    WIN32_COMPAT_OP_OBJ_DIR_QUERY, WIN32_COMPAT_OP_REG_APPLY_PLATFORM,
    WIN32_COMPAT_OP_REG_DELETE_KEY, WIN32_COMPAT_OP_REG_DELETE_VALUE,
    WIN32_COMPAT_OP_REG_ENUM_KEY, WIN32_COMPAT_OP_REG_ENUM_VALUE,
    WIN32_COMPAT_OP_REG_OPEN_OR_CREATE_KEY, WIN32_COMPAT_OP_REG_QUERY_KEY,
    WIN32_COMPAT_OP_REG_QUERY_VALUE, WIN32_COMPAT_OP_REG_SET_VALUE,
    WIN32_COMPAT_OP_SYMLINK_OPEN,
};
use rustos_user_abi::windows::{
    STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    WIN32_KEY_HANDLE_BASE, WIN32_OBJ_DIR_HANDLE_BASE, WIN32_SYMLINK_HANDLE_BASE,
};

use super::super::SyscallFrame;
use super::dispatch::call_win32_compat_bulk;
use super::drive_map;
use super::nt_dispatch::{
    read_object_attributes_unicode, read_stack_arg, write_user_u32_checked, write_user_u64,
    ObjectAttributes64, UnicodeString64,
};
use super::platform;
use crate::multitask;
use crate::user::process_state::{
    Win32KeyHandleObject, Win32ObjDirHandleObject, Win32SymlinkHandleObject,
};
use crate::user::sysops::usermem;

const REG_OPTION_CREATE_LINK: u32 = 0x0000_0002;
const REG_OPTION_OPEN_LINK: u32 = 0x0000_0008;
const OBJ_OPENLINK: u32 = 0x0000_0100;

static PLATFORM_SYNCED: AtomicBool = AtomicBool::new(false);

pub(super) fn apply_platform(platform: &WindowsPlatform) {
    #[cfg(test)]
    {
        let _ = platform;
    }
    #[cfg(not(test))]
    {
        let encoded = platform.encode();
        if call_win32_compat_bulk(WIN32_COMPAT_OP_REG_APPLY_PLATFORM, 0, 0, 0, &encoded).is_ok() {
            PLATFORM_SYNCED.store(true, Ordering::Release);
        }
    }
}

fn ensure_platform_synced() {
    if PLATFORM_SYNCED.load(Ordering::Acquire) {
        return;
    }
    if let Some(published) = platform::get() {
        apply_platform(&published);
    }
}

fn pack_prefixed(a: &str, b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + a.len() + b.len());
    out.extend_from_slice(&(a.len() as u32).to_le_bytes());
    out.extend_from_slice(a.as_bytes());
    out.extend_from_slice(b);
    out
}

fn normalize_join(base: Option<&str>, raw_name: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if let Some(prefix) = base {
        parts.extend(prefix.split('\\').filter(|s| !s.is_empty()));
    } else if !raw_name.starts_with('\\') {
        parts.push("Registry");
    }
    parts.extend(raw_name.split('\\').filter(|s| !s.is_empty()));
    if parts.is_empty() {
        String::from("\\Registry")
    } else {
        alloc::format!("\\{}", parts.join("\\"))
    }
}

fn resolve_key_path(oa_ptr: u64) -> Result<String, u64> {
    let (root_handle, raw_name) = read_object_attributes_unicode(oa_ptr)?;
    if root_handle != 0 {
        let base = multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects()
                .keys
                .iter()
                .find(|k| k.handle == root_handle)
                .map(|k| k.path.clone())
        })
        .flatten()
        .ok_or(STATUS_INVALID_HANDLE)?;
        return Ok(normalize_join(Some(&base), &raw_name));
    }
    Ok(normalize_join(None, &raw_name))
}

fn lookup_key_path(handle: u64) -> Option<String> {
    multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .keys
            .iter()
            .find(|k| k.handle == handle)
            .map(|k| k.path.clone())
    })
    .flatten()
}

fn read_unicode_string_ptr(us_ptr: u64) -> Result<String, u64> {
    if us_ptr == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let us = usermem::read_current_user_struct::<UnicodeString64>(us_ptr)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let len = usize::from(us.length);
    if len == 0 {
        return Ok(String::new());
    }
    if us.buffer == 0 || (len & 1) != 0 || len > 4096 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let mut raw = vec![0_u8; len];
    usermem::copy_from_current_user_exact(us.buffer, &mut raw)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let u16s: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&u16s))
}

fn utf16_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn write_value_info_bytes(
    header_min: usize,
    full_buf: &[u8],
    info_ptr: u64,
    length: usize,
    res_len_ptr: u64,
) -> u64 {
    let needed = full_buf.len();
    if res_len_ptr != 0 {
        let _ = write_user_u32_checked(res_len_ptr, needed as u32);
    }
    if length < header_min {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let copy_len = needed.min(length);
    if info_ptr == 0 || usermem::write_current_user_bytes(info_ptr, &full_buf[..copy_len]).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if length < needed {
        STATUS_BUFFER_OVERFLOW
    } else {
        STATUS_SUCCESS
    }
}

pub(super) fn nt_open_or_create_key(
    frame: &SyscallFrame,
    is_create: bool,
    is_open_ex: bool,
) -> u64 {
    ensure_platform_synced();
    let (handle_ptr, _access, oa_ptr) = (frame.r10, frame.rdx, frame.r8);
    if handle_ptr == 0 || oa_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let path = match resolve_key_path(oa_ptr) {
        Ok(p) => p,
        Err(status) => return status,
    };
    let oa_attrs = usermem::read_current_user_struct::<ObjectAttributes64>(oa_ptr)
        .map(|oa| oa.attributes)
        .unwrap_or(0);
    let options = if is_create {
        read_stack_arg(frame, 5).unwrap_or(0) as u32
    } else if is_open_ex {
        frame.r9 as u32
    } else {
        0
    };
    let open_link = (oa_attrs & OBJ_OPENLINK) != 0
        || (options & (REG_OPTION_OPEN_LINK | REG_OPTION_CREATE_LINK)) != 0;
    let flags = u64::from(is_create) | (u64::from(open_link) << 1);
    let (resp, data) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_REG_OPEN_OR_CREATE_KEY,
        flags,
        0,
        0,
        path.as_bytes(),
    ) {
        Ok(r) => r,
        Err(status) => return status,
    };
    let canonical = match String::from_utf8(data) {
        Ok(s) => s,
        Err(_) => return STATUS_INVALID_PARAMETER,
    };
    if is_create
        && let Ok(disp_ptr) = read_stack_arg(frame, 6)
        && disp_ptr != 0
    {
        let _ = write_user_u32_checked(disp_ptr, if resp.value0 != 0 { 1 } else { 2 });
    }
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_KEY_HANDLE_BASE + objs.next_key_seq + 1;
        objs.next_key_seq += 1;
        objs.keys.push(Win32KeyHandleObject {
            handle: h,
            path: canonical,
        });
        h
    });
    match handle {
        Some(h) => write_user_u64(handle_ptr, h),
        None => STATUS_NO_MEMORY,
    }
}

pub(super) fn nt_set_value_key(frame: &SyscallFrame) -> u64 {
    ensure_platform_synced();
    let (key_handle, value_name_ptr, _title_idx, kind) =
        (frame.r10, frame.rdx, frame.r8, frame.r9 as u32);
    let data_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let data_len = (read_stack_arg(frame, 5).unwrap_or(0) as u32) as usize;
    if data_len > 1024 * 1024 || (data_len != 0 && data_ptr == 0) {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let name = match read_unicode_string_ptr(value_name_ptr) {
        Ok(n) => n,
        Err(status) => return status,
    };
    let mut data = vec![0_u8; data_len];
    if data_len != 0 && usermem::copy_from_current_user_exact(data_ptr, &mut data).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    let inner = pack_prefixed(&name, &data);
    let payload = pack_prefixed(&path, &inner);
    match call_win32_compat_bulk(WIN32_COMPAT_OP_REG_SET_VALUE, u64::from(kind), 0, 0, &payload) {
        Ok(_) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

pub(super) fn nt_query_value_key(frame: &SyscallFrame) -> u64 {
    ensure_platform_synced();
    let (key_handle, value_name_ptr, info_class, info_ptr) =
        (frame.r10, frame.rdx, (frame.r8 as u32) as u64, frame.r9);
    let length = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as usize;
    let res_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let name = match read_unicode_string_ptr(value_name_ptr) {
        Ok(n) => n,
        Err(status) => return status,
    };
    let payload = pack_prefixed(&path, name.as_bytes());
    let (resp, buf) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_REG_QUERY_VALUE,
        info_class,
        0,
        0,
        &payload,
    ) {
        Ok(r) => r,
        Err(status) => return status,
    };
    write_value_info_bytes(resp.value0 as usize, &buf, info_ptr, length, res_len_ptr)
}

pub(super) fn nt_enumerate_value_key(frame: &SyscallFrame) -> u64 {
    ensure_platform_synced();
    let (key_handle, index, info_class, info_ptr) = (
        frame.r10,
        (frame.rdx as u32) as u64,
        (frame.r8 as u32) as u64,
        frame.r9,
    );
    let length = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as usize;
    let res_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let (resp, buf) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_REG_ENUM_VALUE,
        index,
        info_class,
        0,
        path.as_bytes(),
    ) {
        Ok(r) => r,
        Err(status) => return status,
    };
    write_value_info_bytes(resp.value0 as usize, &buf, info_ptr, length, res_len_ptr)
}

pub(super) fn nt_enumerate_key(frame: &SyscallFrame) -> u64 {
    ensure_platform_synced();
    let (key_handle, index, info_class, info_ptr) = (
        frame.r10,
        (frame.rdx as u32) as u64,
        (frame.r8 as u32) as u64,
        frame.r9,
    );
    let length = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as usize;
    let res_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let (_, buf) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_REG_ENUM_KEY,
        index,
        info_class,
        0,
        path.as_bytes(),
    ) {
        Ok(r) => r,
        Err(status) => return status,
    };
    if res_len_ptr != 0 {
        let _ = write_user_u32_checked(res_len_ptr, buf.len() as u32);
    }
    if length < buf.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if info_ptr == 0 || usermem::write_current_user_bytes(info_ptr, &buf).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_query_key(frame: &SyscallFrame) -> u64 {
    ensure_platform_synced();
    let (key_handle, info_class, info_ptr, length) = (
        frame.r10,
        (frame.rdx as u32) as u64,
        frame.r8,
        (frame.r9 as u32) as usize,
    );
    let res_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let (_, buf) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_REG_QUERY_KEY,
        info_class,
        0,
        0,
        path.as_bytes(),
    ) {
        Ok(r) => r,
        Err(status) => return status,
    };
    if res_len_ptr != 0 {
        let _ = write_user_u32_checked(res_len_ptr, buf.len() as u32);
    }
    if length < buf.len() {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if info_ptr == 0 || usermem::write_current_user_bytes(info_ptr, &buf).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_delete_key(key_handle: u64) -> u64 {
    ensure_platform_synced();
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    match call_win32_compat_bulk(WIN32_COMPAT_OP_REG_DELETE_KEY, 0, 0, 0, path.as_bytes()) {
        Ok(_) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

pub(super) fn nt_delete_value_key(key_handle: u64, value_name_ptr: u64) -> u64 {
    ensure_platform_synced();
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let name = match read_unicode_string_ptr(value_name_ptr) {
        Ok(n) => n,
        Err(status) => return status,
    };
    let payload = pack_prefixed(&path, name.as_bytes());
    match call_win32_compat_bulk(WIN32_COMPAT_OP_REG_DELETE_VALUE, 0, 0, 0, &payload) {
        Ok(_) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

pub(super) fn nt_open_or_create_directory_object(frame: &SyscallFrame, is_create: bool) -> u64 {
    let (handle_ptr, _access, oa_ptr) = (frame.r10, frame.rdx, frame.r8);
    if handle_ptr == 0 || oa_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok((_, raw_name)) = read_object_attributes_unicode(oa_ptr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let norm = raw_name.trim_end_matches('\\');
    let path = if norm.is_empty() {
        String::from("\\")
    } else {
        String::from(norm)
    };
    let lower = path.to_ascii_lowercase();
    if !matches!(
        lower.as_str(),
        "\\" | "\\??" | "\\dosdevices" | "\\device" | "\\basenamedobjects" | "\\registry"
            | "\\registry\\machine" | "\\registry\\user"
    ) && !is_create
    {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_OBJ_DIR_HANDLE_BASE + objs.next_obj_dir_seq + 1;
        objs.next_obj_dir_seq += 1;
        objs.obj_dirs.push(Win32ObjDirHandleObject { handle: h, path });
        h
    });
    match handle {
        Some(h) => write_user_u64(handle_ptr, h),
        None => STATUS_NO_MEMORY,
    }
}

pub(super) fn nt_query_directory_object(frame: &SyscallFrame) -> u64 {
    let (dir_handle, buf_ptr, length, _single_entry) = (
        frame.r10,
        frame.rdx,
        (frame.r8 as u32) as usize,
        frame.r9 != 0,
    );
    let _restart = read_stack_arg(frame, 4).unwrap_or(0) != 0;
    let context_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let ret_len_ptr = read_stack_arg(frame, 6).unwrap_or(0);

    let dir_path = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .obj_dirs
            .iter()
            .find(|d| d.handle == dir_handle)
            .map(|d| d.path.clone())
    })
    .flatten();
    let Some(dir_path) = dir_path else {
        return STATUS_INVALID_HANDLE;
    };
    let lower_dir = dir_path.to_ascii_lowercase();
    let drives = match lower_dir.as_str() {
        "\\??" | "\\dosdevices" | "\\device" => drive_map::mounted_drive_map(),
        _ => 0,
    };
    let start_idx = if context_ptr != 0 {
        usermem::read_current_user_struct::<u32>(context_ptr).unwrap_or(0) as u64
    } else {
        0
    };
    let (resp, raw) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_OBJ_DIR_QUERY,
        start_idx,
        u64::from(drives),
        0,
        lower_dir.as_bytes(),
    ) {
        Ok(r) => r,
        Err(status) => return status,
    };
    let Some(name_len_bytes) = raw.first_chunk::<4>() else {
        return STATUS_INVALID_PARAMETER;
    };
    let name_len = u32::from_le_bytes(*name_len_bytes) as usize;
    let Some(end) = 4usize.checked_add(name_len).filter(|&e| e <= raw.len()) else {
        return STATUS_INVALID_PARAMETER;
    };
    let (Ok(name), Ok(kind)) = (
        core::str::from_utf8(&raw[4..end]),
        core::str::from_utf8(&raw[end..]),
    ) else {
        return STATUS_INVALID_PARAMETER;
    };
    let name_u16 = utf16_bytes(name);
    let kind_u16 = utf16_bytes(kind);
    let header_sz = 32usize;
    let needed = header_sz + name_u16.len() + 2 + kind_u16.len() + 2;
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, needed as u32);
    }
    if buf_ptr == 0 || length < needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let name_va = buf_ptr + header_sz as u64;
    let kind_va = name_va + name_u16.len() as u64 + 2;
    let mut buf = vec![0_u8; needed];
    buf[0..2].copy_from_slice(&(name_u16.len() as u16).to_le_bytes());
    buf[2..4].copy_from_slice(&((name_u16.len() + 2) as u16).to_le_bytes());
    buf[8..16].copy_from_slice(&name_va.to_le_bytes());
    buf[16..18].copy_from_slice(&(kind_u16.len() as u16).to_le_bytes());
    buf[18..20].copy_from_slice(&((kind_u16.len() + 2) as u16).to_le_bytes());
    buf[24..32].copy_from_slice(&kind_va.to_le_bytes());
    buf[header_sz..header_sz + name_u16.len()].copy_from_slice(&name_u16);
    let kind_off = header_sz + name_u16.len() + 2;
    buf[kind_off..kind_off + kind_u16.len()].copy_from_slice(&kind_u16);
    if usermem::write_current_user_bytes(buf_ptr, &buf).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if context_ptr != 0 {
        let _ = write_user_u32_checked(context_ptr, resp.value0 as u32);
    }
    STATUS_SUCCESS
}

pub(super) fn nt_open_symbolic_link_object(frame: &SyscallFrame) -> u64 {
    ensure_platform_synced();
    let (handle_ptr, _access, oa_ptr) = (frame.r10, frame.rdx, frame.r8);
    if handle_ptr == 0 || oa_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok((_, raw_name)) = read_object_attributes_unicode(oa_ptr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let drives = drive_map::mounted_drive_map();
    let (_, raw) = match call_win32_compat_bulk(
        WIN32_COMPAT_OP_SYMLINK_OPEN,
        u64::from(drives),
        0,
        0,
        raw_name.as_bytes(),
    ) {
        Ok(r) => r,
        Err(status) => return status,
    };
    let Some(path_len_bytes) = raw.first_chunk::<4>() else {
        return STATUS_INVALID_PARAMETER;
    };
    let path_len = u32::from_le_bytes(*path_len_bytes) as usize;
    let Some(end) = 4usize.checked_add(path_len).filter(|&e| e <= raw.len()) else {
        return STATUS_INVALID_PARAMETER;
    };
    let (Ok(path), Ok(target)) = (
        String::from_utf8(raw[4..end].to_vec()),
        String::from_utf8(raw[end..].to_vec()),
    ) else {
        return STATUS_INVALID_PARAMETER;
    };
    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_SYMLINK_HANDLE_BASE + objs.next_symlink_seq + 1;
        objs.next_symlink_seq += 1;
        objs.symlinks.push(Win32SymlinkHandleObject {
            handle: h,
            path,
            target,
        });
        h
    });
    match handle {
        Some(h) => write_user_u64(handle_ptr, h),
        None => STATUS_NO_MEMORY,
    }
}

pub(super) fn nt_query_symbolic_link_object(
    link_handle: u64,
    target_us_ptr: u64,
    ret_len_ptr: u64,
) -> u64 {
    if target_us_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let target = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .symlinks
            .iter()
            .find(|s| s.handle == link_handle)
            .map(|s| s.target.clone())
    })
    .flatten();
    let Some(target) = target else {
        return STATUS_INVALID_HANDLE;
    };
    let Ok(us) = usermem::read_current_user_struct::<UnicodeString64>(target_us_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let bytes = utf16_bytes(&target);
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, bytes.len() as u32);
    }
    if usize::from(us.maximum_length) < bytes.len() || us.buffer == 0 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if usermem::write_current_user_bytes(us.buffer, &bytes).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut us_raw = [0_u8; core::mem::size_of::<UnicodeString64>()];
    us_raw[0..2].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
    us_raw[2..4].copy_from_slice(&us.maximum_length.to_le_bytes());
    us_raw[8..16].copy_from_slice(&us.buffer.to_le_bytes());
    if usermem::write_current_user_bytes(target_us_ptr, &us_raw).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
