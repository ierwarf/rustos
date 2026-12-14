//! Windows NT Object Directory, Symbolic Links, and native Registry substrate.
//!
//! Replaces `wineserver`'s registry/object-namespace RPCs with a native Ring0
//! key-value tree and NT path directory seeded with Windows 10 / Wine defaults.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::platform::{layout, WindowsPlatform};
use rustos_user_abi::registry_seed::{self, paths, Data, Scope};
use rustos_user_abi::windows::{
    STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_HANDLE,
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_NO_MORE_ENTRIES,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, WIN32_KEY_HANDLE_BASE, WIN32_OBJ_DIR_HANDLE_BASE,
    WIN32_SYMLINK_HANDLE_BASE,
};

use super::super::SyscallFrame;
use super::drive_map;
use super::nt_dispatch::{
    read_object_attributes_unicode, read_stack_arg, write_user_u32_checked, write_user_u64,
    ObjectAttributes64, UnicodeString64,
};
use crate::multitask;
use crate::user::process_state::{
    Win32KeyHandleObject, Win32ObjDirHandleObject, Win32SymlinkHandleObject,
};
use crate::user::sysops::usermem;

/// Both user hives the seeded profile lives in: `.Default` and the active
/// TokenUser SID (`S-1-5-21-0-0-0-1000`).
const USER_ROOTS: [&str; 2] = [
    "\\Registry\\User\\.Default",
    "\\Registry\\User\\S-1-5-21-0-0-0-1000",
];

const MACHINE_ROOT: &str = "\\Registry\\Machine";

const REG_SZ: u32 = 1;
const REG_MULTI_SZ: u32 = 7;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_LINK: u32 = 6;
const REG_OPTION_CREATE_LINK: u32 = 0x0000_0002;
const REG_OPTION_OPEN_LINK: u32 = 0x0000_0008;
const OBJ_OPENLINK: u32 = 0x0000_0100;

#[derive(Clone, Debug, Eq, PartialEq)]
struct RegValue {
    name: String,
    kind: u32,
    data: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct RegKey {
    canonical_path: String,
    values: BTreeMap<String, RegValue>,
}

struct RegistryStore {
    initialized: bool,
    keys: BTreeMap<String, RegKey>,
    symlinks: BTreeMap<String, (String, String)>,
}

impl RegistryStore {
    const fn new() -> Self {
        Self {
            initialized: false,
            keys: BTreeMap::new(),
            symlinks: BTreeMap::new(),
        }
    }

    fn ensure_seeded(&mut self) {
        if self.initialized {
            return;
        }
        self.initialized = true;

        for &(link, target) in registry_seed::SYMLINKS {
            self.insert_symlink(link, target);
        }
        for key in registry_seed::KEYS {
            match key.scope {
                Scope::Machine => self.render_key(MACHINE_ROOT, key),
                Scope::User => {
                    for root in USER_ROOTS {
                        self.render_key(root, key);
                    }
                }
            }
        }
    }

    /// Writes one seed key below `root`.
    fn render_key(&mut self, root: &str, key: &registry_seed::Key) {
        let path = format!("{root}\\{}", key.path);
        self.ensure_key(&path);
        for value in key.values {
            match value.data {
                Data::Sz(text) => self.set_sz(&path, value.name, text),
                Data::ExpandSz(text) => self.set_expand_sz(&path, value.name, text),
                Data::Dword(number) => self.set_dword(&path, value.name, number),
                Data::Binary(bytes) => self.set_raw(&path, value.name, REG_BINARY, bytes.to_vec()),
                Data::MultiSz(entries) => self.set_multi_sz(&path, value.name, entries),
            }
        }
        for &(name, text) in key.strings {
            self.set_sz(&path, name, text);
        }
    }

    fn insert_symlink(&mut self, path: &str, target: &str) {
        self.symlinks.insert(
            path.to_ascii_lowercase(),
            (String::from(path), String::from(target)),
        );
    }

    /// Renders the published platform profile. Every value a Windows process
    /// can read about locale, time zone and DPI comes from here.
    fn apply_platform(&mut self, platform: &WindowsPlatform) {
        let lcid = format!("{:04x}", platform.lcid);
        let cp = machine_path(paths::CODE_PAGE);
        let cp = cp.as_str();
        self.set_sz(cp, "ACP", &format!("{}", platform.ansi_codepage));
        self.set_sz(cp, "OEMCP", &format!("{}", platform.oem_codepage));
        let lang = machine_path(paths::NLS_LANGUAGE);
        let lang = lang.as_str();
        self.set_sz(lang, "Default", &lcid);
        self.set_sz(lang, "InstallLanguage", &lcid);

        let zone = platform.zone();
        let bias = (-i32::from(platform.utc_offset_minutes)) as u32;
        let tz = machine_path(paths::TIME_ZONE_INFORMATION);
        let tz = tz.as_str();
        self.set_dword(tz, "Bias", bias);
        self.set_dword(tz, "ActiveTimeBias", bias);
        self.set_dword(tz, "StandardBias", 0);
        self.set_dword(tz, "DaylightBias", 0);
        self.set_dword(tz, "DynamicDaylightTimeDisabled", 1);
        self.set_sz(tz, "StandardName", zone);
        self.set_sz(tz, "DaylightName", zone);
        self.set_sz(tz, "TimeZoneKeyName", zone);

        let sign = if platform.utc_offset_minutes < 0 { '-' } else { '+' };
        let magnitude = i32::from(platform.utc_offset_minutes).unsigned_abs();
        let display = format!("(UTC{sign}{:02}:{:02}) {zone}", magnitude / 60, magnitude % 60);
        let zone_key = machine_path(&format!("{}\\{zone}", paths::TIME_ZONES));
        self.set_sz(&zone_key, "Display", &display);
        self.set_sz(&zone_key, "Std", zone);
        self.set_sz(&zone_key, "Dlt", zone);
        self.set_sz(&zone_key, "MUI_Std", zone);
        self.set_sz(&zone_key, "MUI_Dlt", zone);
        // TIME_ZONE_INFORMATION without daylight rules: Bias, StdBias, DltBias
        // and two zeroed SYSTEMTIMEs.
        let mut tzi = alloc::vec![0_u8; 44];
        tzi[0..4].copy_from_slice(&bias.to_le_bytes());
        self.set_raw(&zone_key, "TZI", REG_BINARY, tzi);

        for root in USER_ROOTS {
            self.set_dword(
                &format!("{root}\\{}", paths::USER_DESKTOP),
                "LogPixels",
                u32::from(platform.system_dpi),
            );
        }
        self.apply_identity(platform);
    }

    /// Renders the account, machine name and `C:` layout (`platform::layout`)
    /// that the profile names.
    fn apply_identity(&mut self, platform: &WindowsPlatform) {
        let render = |template: &str| {
            let mut text = String::new();
            // Writing into a `String` cannot fail.
            let _ = platform.expand(template, &mut text);
            text
        };
        let env = machine_path(paths::MACHINE_ENVIRONMENT);
        for (name, template) in layout::MACHINE_ENV {
            self.set_expand_sz(&env, name, &render(template));
        }

        let computer = platform.computer();
        let cn_base = machine_path(paths::COMPUTER_NAME);
        self.set_sz(&format!("{cn_base}\\ActiveComputerName"), "ComputerName", computer);
        self.set_sz(&format!("{cn_base}\\ComputerName"), "ComputerName", computer);
        self.set_sz(&machine_path(paths::TCPIP_PARAMETERS), "Hostname", &render("{hostname}"));

        for rel in paths::SHELL_FOLDERS {
            let key = machine_path(rel);
        for (name, template) in layout::COMMON_SHELL_FOLDERS {
                self.set_sz(&key, name, &render(template));
            }
        }
        for root in USER_ROOTS {
            let volatile = format!("{root}\\{}", paths::USER_VOLATILE_ENVIRONMENT);
            for (name, template) in layout::VOLATILE_ENV {
                self.set_sz(&volatile, name, &render(template));
            }
            let user_env = format!("{root}\\{}", paths::USER_ENVIRONMENT);
            for (name, template) in layout::USER_ENV {
                self.set_expand_sz(&user_env, name, &render(template));
            }
            for rel in paths::SHELL_FOLDERS {
                let key = format!("{root}\\{rel}");
                for (name, template) in layout::USER_SHELL_FOLDERS {
                    self.set_sz(&key, name, &render(template));
                }
            }
        }
    }

    fn ensure_key(&mut self, path: &str) {
        let mut cur = String::new();
        for part in path.split('\\').filter(|s| !s.is_empty()) {
            cur.push('\\');
            cur.push_str(part);
            let norm = cur.to_ascii_lowercase();
            self.keys.entry(norm).or_insert_with(|| RegKey {
                canonical_path: cur.clone(),
                values: BTreeMap::new(),
            });
        }
    }

    fn set_sz(&mut self, path: &str, name: &str, value: &str) {
        self.set_utf16(path, name, REG_SZ, value);
    }

    fn set_expand_sz(&mut self, path: &str, name: &str, value: &str) {
        self.set_utf16(path, name, REG_EXPAND_SZ, value);
    }

    fn set_utf16(&mut self, path: &str, name: &str, kind: u32, value: &str) {
        let mut data = Vec::with_capacity((value.len() + 1) * 2);
        for u in value.encode_utf16() {
            data.extend_from_slice(&u.to_le_bytes());
        }
        data.extend_from_slice(&0_u16.to_le_bytes());
        self.set_raw(path, name, kind, data);
    }

    fn set_multi_sz(&mut self, path: &str, name: &str, values: &[&str]) {
        let mut data = Vec::new();
        for value in values {
            for u in value.encode_utf16() {
                data.extend_from_slice(&u.to_le_bytes());
            }
            data.extend_from_slice(&0_u16.to_le_bytes());
        }
        data.extend_from_slice(&0_u16.to_le_bytes());
        self.set_raw(path, name, REG_MULTI_SZ, data);
    }

    fn set_dword(&mut self, path: &str, name: &str, value: u32) {
        self.set_raw(path, name, REG_DWORD, value.to_le_bytes().to_vec());
    }

    fn set_raw(&mut self, path: &str, name: &str, kind: u32, data: Vec<u8>) {
        self.ensure_key(path);
        let norm = path.to_ascii_lowercase();
        if let Some(key) = self.keys.get_mut(&norm) {
            key.values.insert(
                name.to_ascii_lowercase(),
                RegValue {
                    name: String::from(name),
                    kind,
                    data,
                },
            );
        }
    }

    fn child_keys(&self, parent_norm: &str) -> Vec<&RegKey> {
        let prefix = if parent_norm == "\\" {
            String::from("\\")
        } else {
            alloc::format!("{parent_norm}\\")
        };
        self.keys
            .iter()
            .filter_map(|(k, v)| {
                let tail = k.strip_prefix(&prefix)?;
                if tail.is_empty() || tail.contains('\\') {
                    None
                } else {
                    Some(v)
                }
            })
            .collect()
    }

    fn resolve_symlink_chain(&self, start_path: &str) -> Result<String, u64> {
        let mut cur = normalize_registry_path(None, start_path);
        for _ in 0..8 {
            let norm = cur.to_ascii_lowercase();
            let Some(key) = self.keys.get(&norm) else {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            };
            let Some(sym) = key.values.get("symboliclinkvalue") else {
                return Ok(key.canonical_path.clone());
            };
            if sym.kind != REG_LINK || sym.data.len() < 2 || (sym.data.len() & 1) != 0 {
                return Ok(key.canonical_path.clone());
            }
            let u16s: Vec<u16> = sym
                .data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let target_raw = String::from_utf16_lossy(&u16s);
            let target_trimmed = target_raw.trim_end_matches('\0');
            if target_trimmed.is_empty() {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            let next = normalize_registry_path(None, target_trimmed);
            if next.eq_ignore_ascii_case(&cur) {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            cur = next;
        }
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    }
}

/// Absolute NT path of a `Machine`-hive key given its hive-relative path.
fn machine_path(relative: &str) -> String {
    format!("{MACHINE_ROOT}\\{relative}")
}

/// Normalize an NT registry key path by collapsing consecutive backslashes
/// (matching `RegistryStore::ensure_key`) and anchoring relative paths under `\Registry`.
fn normalize_registry_path(base: Option<&str>, raw_name: &str) -> String {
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

/// Seeds the registry (if still unseeded) and renders `platform` into it.
pub(super) fn apply_platform(platform: &WindowsPlatform) {
    let mut store = WIN32_REGISTRY.lock();
    store.ensure_seeded();
    store.apply_platform(platform);
}

static WIN32_REGISTRY: TrackedSpinLock<RegistryStore, { LockClass::CompatWaitset as u8 }> =
    TrackedSpinLock::new(RegistryStore::new());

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
        return Ok(normalize_registry_path(Some(&base), &raw_name));
    }
    Ok(normalize_registry_path(None, &raw_name))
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

fn key_leaf_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

fn utf16_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

pub(super) fn nt_open_or_create_key(
    frame: &SyscallFrame,
    is_create: bool,
    is_open_ex: bool,
) -> u64 {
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
    let norm = path.to_ascii_lowercase();
    let mut created = false;
    let canonical = {
        let mut reg = WIN32_REGISTRY.lock();
        reg.ensure_seeded();
        if let Some(existing) = reg.keys.get(&norm) {
            if !open_link {
                match reg.resolve_symlink_chain(&existing.canonical_path) {
                    Ok(target) => target,
                    Err(status) => return status,
                }
            } else {
                existing.canonical_path.clone()
            }
        } else if is_create {
            reg.ensure_key(&path);
            created = true;
            reg.keys
                .get(&norm)
                .map(|k| k.canonical_path.clone())
                .unwrap_or(path)
        } else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
    };
    if is_create && let Ok(disp_ptr) = read_stack_arg(frame, 6)
        && disp_ptr != 0
    {
        let _ = write_user_u32_checked(disp_ptr, if created { 1 } else { 2 });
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
    let (key_handle, value_name_ptr, _title_idx, kind) =
        (frame.r10, frame.rdx, frame.r8, frame.r9 as u32);
    let data_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let data_len = (read_stack_arg(frame, 5).unwrap_or(0) as u32) as usize;
    if data_len > 64 * 1024 || (data_len != 0 && data_ptr == 0) {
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
    let mut reg = WIN32_REGISTRY.lock();
    reg.ensure_seeded();
    reg.set_raw(&path, &name, kind, data);
    STATUS_SUCCESS
}

pub(super) fn nt_query_value_key(frame: &SyscallFrame) -> u64 {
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
    let val = {
        let mut reg = WIN32_REGISTRY.lock();
        reg.ensure_seeded();
        let Some(k) = reg.keys.get(&path.to_ascii_lowercase()) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        let Some(v) = k.values.get(&name.to_ascii_lowercase()) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        v.clone()
    };
    write_value_info(info_class, info_ptr, length, res_len_ptr, &val)
}

pub(super) fn nt_enumerate_value_key(frame: &SyscallFrame) -> u64 {
    let (key_handle, index, info_class, info_ptr) = (
        frame.r10,
        (frame.rdx as u32) as usize,
        (frame.r8 as u32) as u64,
        frame.r9,
    );
    let length = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as usize;
    let res_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let val = {
        let mut reg = WIN32_REGISTRY.lock();
        reg.ensure_seeded();
        let Some(k) = reg.keys.get(&path.to_ascii_lowercase()) else {
            return STATUS_INVALID_HANDLE;
        };
        let Some(v) = k.values.values().nth(index) else {
            return STATUS_NO_MORE_ENTRIES;
        };
        v.clone()
    };
    write_value_info(info_class, info_ptr, length, res_len_ptr, &val)
}

fn build_value_info_bytes(info_class: u64, val: &RegValue) -> Option<(usize, Vec<u8>)> {
    let name_bytes = utf16_bytes(&val.name);
    match info_class {
        0 /* KeyValueBasicInformation */ => {
            let needed = 12 + name_bytes.len();
            let mut buf = vec![0_u8; needed];
            buf[4..8].copy_from_slice(&val.kind.to_le_bytes());
            buf[8..12].copy_from_slice(&(name_bytes.len() as u32).to_le_bytes());
            buf[12..].copy_from_slice(&name_bytes);
            Some((12, buf))
        }
        1 /* KeyValueFullInformation */ => {
            let data_off = (20 + name_bytes.len() + 3) & !3;
            let needed = data_off + val.data.len();
            let mut buf = vec![0_u8; needed];
            buf[4..8].copy_from_slice(&val.kind.to_le_bytes());
            buf[8..12].copy_from_slice(&(data_off as u32).to_le_bytes());
            buf[12..16].copy_from_slice(&(val.data.len() as u32).to_le_bytes());
            buf[16..20].copy_from_slice(&(name_bytes.len() as u32).to_le_bytes());
            buf[20..20 + name_bytes.len()].copy_from_slice(&name_bytes);
            buf[data_off..].copy_from_slice(&val.data);
            Some((20, buf))
        }
        2 /* KeyValuePartialInformation */ => {
            let needed = 12 + val.data.len();
            let mut buf = vec![0_u8; needed];
            buf[4..8].copy_from_slice(&val.kind.to_le_bytes());
            buf[8..12].copy_from_slice(&(val.data.len() as u32).to_le_bytes());
            buf[12..].copy_from_slice(&val.data);
            Some((12, buf))
        }
        _ => None,
    }
}

fn write_value_info(
    info_class: u64,
    info_ptr: u64,
    length: usize,
    res_len_ptr: u64,
    val: &RegValue,
) -> u64 {
    let Some((header_min, full_buf)) = build_value_info_bytes(info_class, val) else {
        return STATUS_INVALID_INFO_CLASS;
    };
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

pub(super) fn nt_enumerate_key(frame: &SyscallFrame) -> u64 {
    let (key_handle, index, info_class, info_ptr) = (
        frame.r10,
        (frame.rdx as u32) as usize,
        (frame.r8 as u32) as u64,
        frame.r9,
    );
    let length = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as usize;
    let res_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let child_path = {
        let mut reg = WIN32_REGISTRY.lock();
        reg.ensure_seeded();
        let norm = path.to_ascii_lowercase();
        let children = reg.child_keys(&norm);
        let Some(child) = children.get(index) else {
            return STATUS_NO_MORE_ENTRIES;
        };
        child.canonical_path.clone()
    };
    write_key_info(info_class, info_ptr, length, res_len_ptr, &child_path, 0, 0)
}

pub(super) fn nt_query_key(frame: &SyscallFrame) -> u64 {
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
    let (canonical, subkeys, values) = {
        let mut reg = WIN32_REGISTRY.lock();
        reg.ensure_seeded();
        let norm = path.to_ascii_lowercase();
        let subkeys = reg.child_keys(&norm).len();
        let Some(k) = reg.keys.get(&norm) else {
            return STATUS_INVALID_HANDLE;
        };
        (k.canonical_path.clone(), subkeys, k.values.len())
    };
    write_key_info(info_class, info_ptr, length, res_len_ptr, &canonical, subkeys, values)
}

fn write_key_info(
    info_class: u64,
    info_ptr: u64,
    length: usize,
    res_len_ptr: u64,
    canonical_path: &str,
    subkeys: usize,
    values: usize,
) -> u64 {
    let leaf = utf16_bytes(key_leaf_name(canonical_path));
    let full = utf16_bytes(canonical_path);
    let payload = match info_class {
        0 /* KeyBasicInformation */ => {
            let needed = 16 + leaf.len();
            if res_len_ptr != 0 {
                let _ = write_user_u32_checked(res_len_ptr, needed as u32);
            }
            if length < needed {
                return STATUS_BUFFER_TOO_SMALL;
            }
            let mut buf = vec![0_u8; needed];
            buf[12..16].copy_from_slice(&(leaf.len() as u32).to_le_bytes());
            buf[16..].copy_from_slice(&leaf);
            buf
        }
        1 /* KeyNodeInformation */ => {
            let needed = 24 + leaf.len();
            if res_len_ptr != 0 {
                let _ = write_user_u32_checked(res_len_ptr, needed as u32);
            }
            if length < needed {
                return STATUS_BUFFER_TOO_SMALL;
            }
            let mut buf = vec![0_u8; needed];
            buf[12..16].copy_from_slice(&(needed as u32).to_le_bytes());
            buf[20..24].copy_from_slice(&(leaf.len() as u32).to_le_bytes());
            buf[24..].copy_from_slice(&leaf);
            buf
        }
        2 /* KeyFullInformation */ => {
            let needed = 44;
            if res_len_ptr != 0 {
                let _ = write_user_u32_checked(res_len_ptr, needed as u32);
            }
            if length < needed {
                return STATUS_BUFFER_TOO_SMALL;
            }
            let mut buf = vec![0_u8; needed];
            buf[12..16].copy_from_slice(&44_u32.to_le_bytes());
            buf[20..24].copy_from_slice(&(subkeys as u32).to_le_bytes());
            buf[28..32].copy_from_slice(&(values as u32).to_le_bytes());
            buf
        }
        3 /* KeyNameInformation */ => {
            let needed = 4 + full.len();
            if res_len_ptr != 0 {
                let _ = write_user_u32_checked(res_len_ptr, needed as u32);
            }
            if length < needed {
                return STATUS_BUFFER_TOO_SMALL;
            }
            let mut buf = vec![0_u8; needed];
            buf[0..4].copy_from_slice(&(full.len() as u32).to_le_bytes());
            buf[4..].copy_from_slice(&full);
            buf
        }
        _ => return STATUS_INVALID_INFO_CLASS,
    };
    if info_ptr == 0 || usermem::write_current_user_bytes(info_ptr, &payload).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_delete_key(key_handle: u64) -> u64 {
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let mut reg = WIN32_REGISTRY.lock();
    reg.ensure_seeded();
    if reg.keys.remove(&path.to_ascii_lowercase()).is_some() {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

pub(super) fn nt_delete_value_key(key_handle: u64, value_name_ptr: u64) -> u64 {
    let Some(path) = lookup_key_path(key_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let name = match read_unicode_string_ptr(value_name_ptr) {
        Ok(n) => n,
        Err(status) => return status,
    };
    let mut reg = WIN32_REGISTRY.lock();
    reg.ensure_seeded();
    let Some(key) = reg.keys.get_mut(&path.to_ascii_lowercase()) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if key.values.remove(&name.to_ascii_lowercase()).is_some() {
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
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

pub(super) fn nt_open_or_create_directory_object(frame: &SyscallFrame, _is_create: bool) -> u64 {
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
    ) && !_is_create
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
    let (dir_handle, buf_ptr, length, single_entry) = (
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
    // Only the two drive directories depend on what vfsd has mounted, so only
    // they pay for probing the mount roots.
    let drives = match lower_dir.as_str() {
        "\\??" | "\\dosdevices" | "\\device" => drive_map::mounted_drive_map(),
        _ => 0,
    };
    let entries = object_directory_entries(&lower_dir, drives);
    let start_idx = if context_ptr != 0 {
        usermem::read_current_user_struct::<u32>(context_ptr).unwrap_or(0) as usize
    } else {
        0
    };
    let Some((name, kind)) = entries.get(start_idx) else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let _ = single_entry;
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
        let _ = write_user_u32_checked(context_ptr, (start_idx + 1) as u32);
    }
    STATUS_SUCCESS
}

/// Children of the object directory `lower_dir` (lower-case path). `drives`
/// is the mounted drive map, which decides the `\??` and `\Device` volumes.
fn object_directory_entries(lower_dir: &str, drives: drive_map::DriveMap) -> Vec<(String, &'static str)> {
    let fixed = |entries: &[(&str, &'static str)]| {
        entries.iter().map(|&(name, kind)| (String::from(name), kind)).collect::<Vec<_>>()
    };
    match lower_dir {
        "\\" => fixed(&[
            ("??", "Directory"),
            ("Device", "Directory"),
            ("BaseNamedObjects", "Directory"),
            ("Registry", "Directory"),
            ("SystemRoot", "SymbolicLink"),
        ]),
        "\\??" | "\\dosdevices" => {
            let mut entries: Vec<_> = drive_map::dos_device_entries(drives)
                .into_iter()
                .map(|name| (name, "SymbolicLink"))
                .collect();
            entries.push((String::from("Nsi"), "Device"));
            entries
        }
        "\\device" => {
            let mut entries = fixed(&[("Afd", "Device")]);
            entries.extend(
                drive_map::volume_device_entries(drives).into_iter().map(|name| (name, "Device")),
            );
            entries.push((String::from("Nsi"), "Device"));
            entries
        }
        "\\registry" => fixed(&[("Machine", "Key"), ("User", "Key")]),
        _ => Vec::new(),
    }
}

pub(super) fn nt_open_symbolic_link_object(frame: &SyscallFrame) -> u64 {
    let (handle_ptr, _access, oa_ptr) = (frame.r10, frame.rdx, frame.r8);
    if handle_ptr == 0 || oa_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok((_, raw_name)) = read_object_attributes_unicode(oa_ptr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let lower = raw_name.to_ascii_lowercase();
    let entry = {
        let mut reg = WIN32_REGISTRY.lock();
        reg.ensure_seeded();
        reg.symlinks.get(&lower).cloned()
    };
    // `\??\D:` and later exist only while vfsd has the volume mounted, so
    // they are answered from the live drive map instead of the static seed.
    let entry = entry.or_else(|| {
        let letter = drive_map::dos_device_letter(&raw_name)?;
        (drive_map::mounted_drive_map() & drive_map::letter_bit(letter) != 0)
            .then(|| (raw_name.clone(), drive_map::device_for_letter(letter)))
    });
    let Some((path, target)) = entry else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_device_directory_follows_the_drive_map() {
        let none = object_directory_entries("\\??", drive_map::drive_map_with(|_| false));
        assert_eq!(none, [(String::from("C:"), "SymbolicLink"), (String::from("Nsi"), "Device")]);
        let two = drive_map::drive_map_with(|letter| letter == 'd');
        let dos = object_directory_entries("\\dosdevices", two);
        assert_eq!(dos.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["C:", "D:", "Nsi"]);
        let device = object_directory_entries("\\device", two);
        assert_eq!(
            device.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
            ["Afd", "HarddiskVolume1", "HarddiskVolume2", "Nsi"]
        );
        assert_eq!(object_directory_entries("\\", two).len(), 5);
        assert!(object_directory_entries("\\nowhere", two).is_empty());
    }

    #[test]
    fn registry_seeds_defaults_and_supports_set_query_and_enum() {
        let mut store = RegistryStore::new();
        store.ensure_seeded();
        let ntv = "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion"
            .to_ascii_lowercase();
        let key = store.keys.get(&ntv).expect("seeded CurrentVersion");
        assert!(key.values.contains_key("productname"));
        assert!(key.values.contains_key("systemroot"));

        store.set_dword("\\Registry\\Machine\\Software\\RustOS", "Version", 42);
        let custom = store
            .keys
            .get(&"\\Registry\\Machine\\Software\\RustOS".to_ascii_lowercase())
            .expect("custom key created");
        assert_eq!(custom.values["version"].data, 42_u32.to_le_bytes().to_vec());
        let children = store.child_keys("\\registry\\machine\\software");
        assert!(children.iter().any(|c| c.canonical_path.ends_with("RustOS")));
    }

    /// The registry is a rendering of the platform profile; it must agree with
    /// the profile's own view (the one uiserver and the driver use) for the
    /// shipped `ui.conf`.
    #[test]
    fn registry_renders_the_shipped_platform_profile() {
        let text = include_str!("../../../../../../assets/ui/bundle/ui.conf");
        let profile = platform_profile::parse_text(text).expect("shipped ui.conf parses");
        let windows = profile.to_windows().expect("profile fits the Windows view");
        let mut store = RegistryStore::new();
        store.ensure_seeded();
        store.apply_platform(&windows);

        let value = |path: &str, name: &str| -> Vec<u8> {
            store
                .keys
                .get(&path.to_ascii_lowercase())
                .unwrap_or_else(|| panic!("missing key {path}"))
                .values
                .get(&name.to_ascii_lowercase())
                .unwrap_or_else(|| panic!("missing value {path}\\{name}"))
                .data
                .clone()
        };
        let dword = |path: &str, name: &str| {
            u32::from_le_bytes(value(path, name)[..4].try_into().expect("dword"))
        };
        let sz = |path: &str, name: &str| {
            let raw = value(path, name);
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|u| *u != 0)
                .collect();
            String::from_utf16(&units).expect("utf16")
        };

        let tz = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\TimeZoneInformation";
        let cp = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\CodePage";
        let lang = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\Language";
        assert_eq!(
            dword(tz, "Bias") as i32,
            -profile.utc_offset_minutes
        );
        assert_eq!(sz(tz, "TimeZoneKeyName"), profile.zone_name);
        assert_eq!(sz(cp, "ACP"), format!("{}", windows.ansi_codepage));
        assert_eq!(sz(cp, "OEMCP"), format!("{}", windows.oem_codepage));
        assert_eq!(sz(lang, "Default"), format!("{:04x}", windows.lcid));
        for root in USER_ROOTS {
            assert_eq!(
                dword(&format!("{root}\\Control Panel\\Desktop"), "LogPixels"),
                profile.system_dpi()
            );
        }
        // The Wayland output scale and the Win32 DPI are the same factor.
        assert_eq!(profile.system_dpi(), 96 * profile.output_scale());
    }

    /// Both font-name keys and the Hangul fallback link are renderings of the
    /// one table in `registry_seed::fonts`.
    #[test]
    fn registry_renders_font_aliases_and_system_links_from_the_seed() {
        let mut store = RegistryStore::new();
        store.ensure_seeded();
        let values = |path: &str| {
            store
                .keys
                .get(&path.to_ascii_lowercase())
                .unwrap_or_else(|| panic!("missing key {path}"))
                .values
                .clone()
        };

        let substitutes = values(
            "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes",
        );
        assert_eq!(substitutes.len(), registry_seed::fonts::ALIASES.len());
        for root in USER_ROOTS {
            let replacements = values(&format!("{root}\\Software\\Wine\\Fonts\\Replacements"));
            assert_eq!(replacements, substitutes);
        }
        assert_eq!(
            substitutes["malgun gothic"].data,
            utf16_bytes(&format!("{}\0", registry_seed::fonts::CJK_SANS_KR))
        );

        let link = values(
            "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontLink\\SystemLink",
        );
        let sans = &link["noto sans regular"];
        assert_eq!(sans.kind, REG_MULTI_SZ);
        assert_eq!(
            sans.data,
            utf16_bytes(&format!("{}\0\0", registry_seed::fonts::CJK_SANS_LINK))
        );
    }

    #[test]
    fn registry_normalizes_double_backslashes_and_follows_symlinks() {
        let mut store = RegistryStore::new();
        let target = "\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\System\\Video\\Sources\\output0";
        store.set_dword(target, "Dpi", 192);

        // Wine constructs SymbolicLinkValue paths with a double backslash (`Current\\System`).
        let link = "\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\System\\CurrentControlSet\\Control\\Video\\0000";
        let link_target_with_double_slash = "\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\\\System\\Video\\Sources\\output0";
        store.set_raw(
            link,
            "SymbolicLinkValue",
            REG_LINK,
            utf16_bytes(link_target_with_double_slash),
        );

        let normalized = normalize_registry_path(None, link_target_with_double_slash);
        assert_eq!(normalized, target);
        let resolved = store
            .resolve_symlink_chain(link)
            .expect("symlink resolves despite double backslash");
        assert_eq!(resolved, target);
    }

    #[test]
    fn registry_seeds_shell_folders_and_volatile_env_for_active_sid() {
        let windows = platform_profile::parse_text(include_str!(
            "../../../../../../assets/ui/bundle/ui.conf"
        ))
        .and_then(|profile| profile.to_windows().map_err(|error| alloc::format!("{error:?}")))
        .expect("shipped ui.conf is a platform");
        let user = windows.user();
        let mut store = RegistryStore::new();
        store.ensure_seeded();
        store.apply_platform(&windows);
        let usf = "\\Registry\\User\\S-1-5-21-0-0-0-1000\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders"
            .to_ascii_lowercase();
        let key = store.keys.get(&usf).expect("seeded User Shell Folders");
        let val = key.values.get("local appdata").expect("Local AppData");
        assert_eq!(
            val.data,
            utf16_bytes(&format!("C:\\users\\{user}\\AppData\\Local\0"))
        );

        let vol = "\\Registry\\User\\S-1-5-21-0-0-0-1000\\Volatile Environment"
            .to_ascii_lowercase();
        let vkey = store.keys.get(&vol).expect("seeded Volatile Environment");
        assert_eq!(
            vkey.values["userprofile"].data,
            utf16_bytes(&format!("C:\\users\\{user}\0"))
        );

        let prov_val = store
            .keys
            .get(&"\\Registry\\Machine\\Software\\Microsoft\\Cryptography\\Defaults\\Provider Types\\Type 001".to_ascii_lowercase())
            .expect("Type 001")
            .values
            .get("name")
            .expect("Name");
        let (min_hdr, partial) = build_value_info_bytes(2, prov_val).expect("partial info");
        assert_eq!(min_hdr, 12);
        assert_eq!(u32::from_le_bytes(partial[4..8].try_into().unwrap()), REG_SZ);
        assert_eq!(
            u32::from_le_bytes(partial[8..12].try_into().unwrap()) as usize,
            prov_val.data.len()
        );
    }
}
