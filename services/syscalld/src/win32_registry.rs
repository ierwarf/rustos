//! Windows NT Registry, Object Directory, and Symbolic Link store hosted in
//! Ring 3 (`syscalld`).
//!
//! Moved out of Ring 0 (`kernel/compat/src/user/syscall/windows/registry.rs`)
//! so the full key-value tree, platform profile rendering, symlink resolution,
//! and value/key info encoding live outside the kernel TCB. Supports
//! arbitrarily large values through `syscalld`'s chunked bulk transport.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustos_user_abi::platform::{layout, WindowsPlatform};
use rustos_user_abi::registry_seed::{self, paths, Data, Scope};
use rustos_user_abi::windows::{
    STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY,
    STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};
use core::sync::atomic::{AtomicBool, Ordering};
use rustos_svc_runtime::park_mutex::ParkMutex;

const USER_ROOTS: [&str; 2] = [
    "\\Registry\\User\\.Default",
    "\\Registry\\User\\S-1-5-21-0-0-0-1000",
];
const MACHINE_ROOT: &str = "\\Registry\\Machine";

const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_LINK: u32 = 6;
const REG_MULTI_SZ: u32 = 7;

const MAX_REGISTRY_KEYS: usize = 4096;
const MAX_VALUES_PER_KEY: usize = 256;
const MAX_VALUE_BYTES: usize = 1024 * 1024;
const MAX_TOTAL_REGISTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_KEY_PATH_LEN: usize = 1024;
const MAX_VALUE_NAME_LEN: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
struct RegValue {
    name: String,
    kind: u32,
    data: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct RegKey {
    canonical_path: String,
    children: BTreeSet<String>,
    values: BTreeMap<String, RegValue>,
}

struct RegistryStore {
    initialized: bool,
    keys: BTreeMap<String, RegKey>,
    symlinks: BTreeMap<String, (String, String)>,
    total_value_bytes: usize,
}

impl RegistryStore {
    const fn new() -> Self {
        Self {
            initialized: false,
            keys: BTreeMap::new(),
            symlinks: BTreeMap::new(),
            total_value_bytes: 0,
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

    fn apply_platform(&mut self, platform: &WindowsPlatform) {
        let lcid = format!("{:04x}", platform.lcid);
        let cp = machine_path(paths::CODE_PAGE);
        self.set_sz(&cp, "ACP", &format!("{}", platform.ansi_codepage));
        self.set_sz(&cp, "OEMCP", &format!("{}", platform.oem_codepage));
        let lang = machine_path(paths::NLS_LANGUAGE);
        self.set_sz(&lang, "Default", &lcid);
        self.set_sz(&lang, "InstallLanguage", &lcid);

        let zone = platform.zone();
        let bias = (-i32::from(platform.utc_offset_minutes)) as u32;
        let tz = machine_path(paths::TIME_ZONE_INFORMATION);
        self.set_dword(&tz, "Bias", bias);
        self.set_dword(&tz, "ActiveTimeBias", bias);
        self.set_dword(&tz, "StandardBias", 0);
        self.set_dword(&tz, "DaylightBias", 0);
        self.set_dword(&tz, "DynamicDaylightTimeDisabled", 1);
        self.set_sz(&tz, "StandardName", zone);
        self.set_sz(&tz, "DaylightName", zone);
        self.set_sz(&tz, "TimeZoneKeyName", zone);

        let sign = if platform.utc_offset_minutes < 0 { '-' } else { '+' };
        let magnitude = i32::from(platform.utc_offset_minutes).unsigned_abs();
        let display = format!("(UTC{sign}{:02}:{:02}) {zone}", magnitude / 60, magnitude % 60);
        let zone_key = machine_path(&format!("{}\\{zone}", paths::TIME_ZONES));
        self.set_sz(&zone_key, "Display", &display);
        self.set_sz(&zone_key, "Std", zone);
        self.set_sz(&zone_key, "Dlt", zone);
        self.set_sz(&zone_key, "MUI_Std", zone);
        self.set_sz(&zone_key, "MUI_Dlt", zone);
        let mut tzi = vec![0_u8; 44];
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

    fn apply_identity(&mut self, platform: &WindowsPlatform) {
        let render = |template: &str| {
            let mut text = String::new();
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

    fn count_missing_keys(&self, path: &str) -> usize {
        let mut cur = String::new();
        let mut missing = 0usize;
        for part in path.split('\\').filter(|s| !s.is_empty()) {
            cur.push('\\');
            cur.push_str(part);
            let norm = cur.to_ascii_lowercase();
            if !self.keys.contains_key(&norm) {
                missing += 1;
            }
        }
        missing
    }

    fn try_ensure_key(&mut self, path: &str) -> Result<(), u64> {
        if path.len() > MAX_KEY_PATH_LEN {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let missing = self.count_missing_keys(path);
        if self.keys.len().saturating_add(missing) > MAX_REGISTRY_KEYS {
            return Err(STATUS_NO_MEMORY);
        }
        self.ensure_key(path);
        Ok(())
    }

    fn ensure_key(&mut self, path: &str) {
        let mut cur = String::new();
        let mut parent_norm: Option<String> = None;
        for part in path.split('\\').filter(|s| !s.is_empty()) {
            cur.push('\\');
            cur.push_str(part);
            let norm = cur.to_ascii_lowercase();
            if let Some(parent) = parent_norm.as_deref() {
                if let Some(parent_key) = self.keys.get_mut(parent) {
                    parent_key.children.insert(norm.clone());
                }
            }
            self.keys.entry(norm.clone()).or_insert_with(|| RegKey {
                canonical_path: cur.clone(),
                children: BTreeSet::new(),
                values: BTreeMap::new(),
            });
            parent_norm = Some(norm);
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

    fn try_set_raw(
        &mut self,
        path: &str,
        name: &str,
        kind: u32,
        data: Vec<u8>,
    ) -> Result<(), u64> {
        if path.len() > MAX_KEY_PATH_LEN || name.len() > MAX_VALUE_NAME_LEN {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if data.len() > MAX_VALUE_BYTES {
            return Err(STATUS_NO_MEMORY);
        }
        let norm = path.to_ascii_lowercase();
        let name_norm = name.to_ascii_lowercase();
        let existing_len = self
            .keys
            .get(&norm)
            .and_then(|k| k.values.get(&name_norm))
            .map_or(0, |v| v.data.len());
        let is_new_value = self
            .keys
            .get(&norm)
            .is_none_or(|k| !k.values.contains_key(&name_norm));
        if is_new_value
            && self
                .keys
                .get(&norm)
                .is_some_and(|k| k.values.len() >= MAX_VALUES_PER_KEY)
        {
            return Err(STATUS_NO_MEMORY);
        }
        let next_total = self
            .total_value_bytes
            .saturating_sub(existing_len)
            .saturating_add(data.len());
        if next_total > MAX_TOTAL_REGISTRY_BYTES {
            return Err(STATUS_NO_MEMORY);
        }
        self.try_ensure_key(path)?;
        self.set_raw(path, name, kind, data);
        Ok(())
    }

    fn set_raw(&mut self, path: &str, name: &str, kind: u32, data: Vec<u8>) {
        self.ensure_key(path);
        let norm = path.to_ascii_lowercase();
        let new_len = data.len();
        if let Some(key) = self.keys.get_mut(&norm) {
            let prev = key.values.insert(
                name.to_ascii_lowercase(),
                RegValue {
                    name: String::from(name),
                    kind,
                    data,
                },
            );
            let old_len = prev.map_or(0, |v| v.data.len());
            self.total_value_bytes = self
                .total_value_bytes
                .saturating_sub(old_len)
                .saturating_add(new_len);
        }
    }

    fn resolve_symlink_chain(&self, start_path: &str) -> Result<String, u64> {
        let mut cur = normalize_registry_path(start_path);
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
            let next = normalize_registry_path(target_trimmed);
            if next.eq_ignore_ascii_case(&cur) {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            cur = next;
        }
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    }
}

static WIN32_REGISTRY: ParkMutex<RegistryStore> = ParkMutex::new(RegistryStore::new());
static WIN32_REGISTRY_SEEDED: AtomicBool = AtomicBool::new(false);

fn ensure_registry_seeded() {
    // ORDERING: Acquire pairs with the Release store after `ensure_seeded`.
    if WIN32_REGISTRY_SEEDED.load(Ordering::Acquire) {
        return;
    }
    WIN32_REGISTRY.lock().ensure_seeded();
    WIN32_REGISTRY_SEEDED.store(true, Ordering::Release);
}

fn parent_norm_of(norm: &str) -> Option<&str> {
    let idx = norm.rfind('\\')?;
    (idx > 0).then_some(&norm[..idx])
}

fn machine_path(relative: &str) -> String {
    format!("{MACHINE_ROOT}\\{relative}")
}

pub fn normalize_registry_path(raw_name: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !raw_name.starts_with('\\') {
        parts.push("Registry");
    }
    parts.extend(raw_name.split('\\').filter(|s| !s.is_empty()));
    if parts.is_empty() {
        String::from("\\Registry")
    } else {
        format!("\\{}", parts.join("\\"))
    }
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

fn build_value_info_bytes(info_class: u64, val: &RegValue) -> Option<(u64, Vec<u8>)> {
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

fn build_key_info_bytes(
    info_class: u64,
    canonical_path: &str,
    subkeys: usize,
    values: usize,
) -> Result<Vec<u8>, u64> {
    let leaf = utf16_bytes(key_leaf_name(canonical_path));
    let full = utf16_bytes(canonical_path);
    Ok(match info_class {
        0 /* KeyBasicInformation */ => {
            let needed = 16 + leaf.len();
            let mut buf = vec![0_u8; needed];
            buf[12..16].copy_from_slice(&(leaf.len() as u32).to_le_bytes());
            buf[16..].copy_from_slice(&leaf);
            buf
        }
        1 /* KeyNodeInformation */ => {
            let needed = 24 + leaf.len();
            let mut buf = vec![0_u8; needed];
            buf[12..16].copy_from_slice(&(needed as u32).to_le_bytes());
            buf[20..24].copy_from_slice(&(leaf.len() as u32).to_le_bytes());
            buf[24..].copy_from_slice(&leaf);
            buf
        }
        2 /* KeyFullInformation */ => {
            let mut buf = vec![0_u8; 44];
            buf[12..16].copy_from_slice(&44_u32.to_le_bytes());
            buf[20..24].copy_from_slice(&(subkeys as u32).to_le_bytes());
            buf[28..32].copy_from_slice(&(values as u32).to_le_bytes());
            buf
        }
        3 /* KeyNameInformation */ => {
            let needed = 4 + full.len();
            let mut buf = vec![0_u8; needed];
            buf[0..4].copy_from_slice(&(full.len() as u32).to_le_bytes());
            buf[4..].copy_from_slice(&full);
            buf
        }
        _ => return Err(STATUS_INVALID_INFO_CLASS),
    })
}

/// Splits a length-prefixed UTF-8 pair `[u32 len_a][a][b]`.
fn split_prefixed_pair(payload: &[u8]) -> Result<(&str, &[u8]), u64> {
    let Some(len_bytes) = payload.get(0..4) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let len_a = u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    let end_a = 4usize.checked_add(len_a).ok_or(STATUS_INVALID_PARAMETER)?;
    if end_a > payload.len() {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let a = core::str::from_utf8(&payload[4..end_a]).map_err(|_| STATUS_INVALID_PARAMETER)?;
    Ok((a, &payload[end_a..]))
}

fn letter_bit(letter: char) -> u32 {
    let lower = letter.to_ascii_lowercase();
    if ('a'..='z').contains(&lower) {
        1_u32 << (lower as u8 - b'a')
    } else {
        0
    }
}

fn dos_device_entries(drives: u32) -> Vec<String> {
    let mut entries = vec![String::from("C:")];
    for idx in 0..26_u8 {
        let letter = (b'a' + idx) as char;
        if letter == 'c' {
            continue;
        }
        if drives & (1_u32 << idx) != 0 {
            entries.push(format!("{}:", letter.to_ascii_uppercase()));
        }
    }
    entries
}

fn volume_device_entries(drives: u32) -> Vec<String> {
    let mut entries = vec![String::from("HarddiskVolume1")];
    let mut next_vol = 2_u32;
    for idx in 0..26_u8 {
        let letter = (b'a' + idx) as char;
        if letter == 'c' {
            continue;
        }
        if drives & (1_u32 << idx) != 0 {
            entries.push(format!("HarddiskVolume{next_vol}"));
            next_vol += 1;
        }
    }
    entries
}

pub fn object_directory_entries(lower_dir: &str, drives: u32) -> Vec<(String, &'static str)> {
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
            let mut entries: Vec<_> = dos_device_entries(drives)
                .into_iter()
                .map(|name| (name, "SymbolicLink"))
                .collect();
            entries.push((String::from("Nsi"), "Device"));
            entries
        }
        "\\device" => {
            let mut entries = fixed(&[("Afd", "Device")]);
            entries.extend(
                volume_device_entries(drives).into_iter().map(|name| (name, "Device")),
            );
            entries.push((String::from("Nsi"), "Device"));
            entries
        }
        "\\registry" => fixed(&[("Machine", "Key"), ("User", "Key")]),
        _ => Vec::new(),
    }
}

pub fn apply_platform_bytes(bytes: &[u8]) -> u64 {
    let Ok(platform) = WindowsPlatform::decode(bytes) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut reg = WIN32_REGISTRY.lock();
    reg.ensure_seeded();
    WIN32_REGISTRY_SEEDED.store(true, Ordering::Release);
    reg.apply_platform(&platform);
    STATUS_SUCCESS
}

/// Returns `(ntstatus, created_flag, canonical_path_utf8)`.
pub fn open_or_create_key(
    is_create: bool,
    open_link: bool,
    raw_path: &str,
) -> (u64, u64, Vec<u8>) {
    ensure_registry_seeded();
    let path = normalize_registry_path(raw_path);
    let norm = path.to_ascii_lowercase();
    if !is_create {
        let reg = WIN32_REGISTRY.lock();
        let Some(existing) = reg.keys.get(&norm) else {
            return (STATUS_OBJECT_NAME_NOT_FOUND, 0, Vec::new());
        };
        let canonical = if !open_link {
            match reg.resolve_symlink_chain(&existing.canonical_path) {
                Ok(target) => target,
                Err(status) => return (status, 0, Vec::new()),
            }
        } else {
            existing.canonical_path.clone()
        };
        return (STATUS_SUCCESS, 0, canonical.into_bytes());
    }
    let mut reg = WIN32_REGISTRY.lock();
    if let Some(existing) = reg.keys.get(&norm) {
        let canonical = if !open_link {
            match reg.resolve_symlink_chain(&existing.canonical_path) {
                Ok(target) => target,
                Err(status) => return (status, 0, Vec::new()),
            }
        } else {
            existing.canonical_path.clone()
        };
        (STATUS_SUCCESS, 0, canonical.into_bytes())
    } else {
        if let Err(status) = reg.try_ensure_key(&path) {
            return (status, 0, Vec::new());
        }
        let canonical = reg
            .keys
            .get(&norm)
            .map(|k| k.canonical_path.clone())
            .unwrap_or(path);
        (STATUS_SUCCESS, 1, canonical.into_bytes())
    }
}

/// Payload: `[u32 path_len][path_utf8][u32 name_len][name_utf8][raw_value_bytes]`.
pub fn set_value(kind: u32, payload: &[u8]) -> u64 {
    let Ok((path, rest)) = split_prefixed_pair(payload) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok((name, data)) = split_prefixed_pair(rest) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut reg = WIN32_REGISTRY.lock();
    reg.ensure_seeded();
    WIN32_REGISTRY_SEEDED.store(true, Ordering::Release);
    match reg.try_set_raw(path, name, kind, data.to_vec()) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// Payload: `[u32 path_len][path_utf8][name_utf8]`.
/// Returns `(ntstatus, header_min, encoded_value_info)`.
pub fn query_value(info_class: u64, payload: &[u8]) -> (u64, u64, Vec<u8>) {
    let Ok((path, name_bytes)) = split_prefixed_pair(payload) else {
        return (STATUS_INVALID_PARAMETER, 0, Vec::new());
    };
    let Ok(name) = core::str::from_utf8(name_bytes) else {
        return (STATUS_INVALID_PARAMETER, 0, Vec::new());
    };
    ensure_registry_seeded();
    let reg = WIN32_REGISTRY.lock();
    let Some(k) = reg.keys.get(&path.to_ascii_lowercase()) else {
        return (STATUS_OBJECT_NAME_NOT_FOUND, 0, Vec::new());
    };
    let Some(v) = k.values.get(&name.to_ascii_lowercase()) else {
        return (STATUS_OBJECT_NAME_NOT_FOUND, 0, Vec::new());
    };
    match build_value_info_bytes(info_class, v) {
        Some((min_hdr, bytes)) => (STATUS_SUCCESS, min_hdr, bytes),
        None => (STATUS_INVALID_INFO_CLASS, 0, Vec::new()),
    }
}

pub fn enum_value(index: usize, info_class: u64, path: &str) -> (u64, u64, Vec<u8>) {
    ensure_registry_seeded();
    let reg = WIN32_REGISTRY.lock();
    let Some(k) = reg.keys.get(&path.to_ascii_lowercase()) else {
        return (STATUS_OBJECT_NAME_NOT_FOUND, 0, Vec::new());
    };
    let Some(v) = k.values.values().nth(index) else {
        return (STATUS_NO_MORE_ENTRIES, 0, Vec::new());
    };
    match build_value_info_bytes(info_class, v) {
        Some((min_hdr, bytes)) => (STATUS_SUCCESS, min_hdr, bytes),
        None => (STATUS_INVALID_INFO_CLASS, 0, Vec::new()),
    }
}

pub fn enum_key(index: usize, info_class: u64, path: &str) -> (u64, Vec<u8>) {
    ensure_registry_seeded();
    let reg = WIN32_REGISTRY.lock();
    let norm = path.to_ascii_lowercase();
    let Some(parent) = reg.keys.get(&norm) else {
        return (STATUS_NO_MORE_ENTRIES, Vec::new());
    };
    let Some(child_norm) = parent.children.iter().nth(index) else {
        return (STATUS_NO_MORE_ENTRIES, Vec::new());
    };
    let Some(child) = reg.keys.get(child_norm) else {
        return (STATUS_NO_MORE_ENTRIES, Vec::new());
    };
    let canonical = child.canonical_path.clone();
    drop(reg);
    match build_key_info_bytes(info_class, &canonical, 0, 0) {
        Ok(bytes) => (STATUS_SUCCESS, bytes),
        Err(status) => (status, Vec::new()),
    }
}

pub fn query_key(info_class: u64, path: &str) -> (u64, Vec<u8>) {
    ensure_registry_seeded();
    let reg = WIN32_REGISTRY.lock();
    let norm = path.to_ascii_lowercase();
    let Some(k) = reg.keys.get(&norm) else {
        return (STATUS_OBJECT_NAME_NOT_FOUND, Vec::new());
    };
    let (canonical, subkeys, values) = (k.canonical_path.clone(), k.children.len(), k.values.len());
    drop(reg);
    match build_key_info_bytes(info_class, &canonical, subkeys, values) {
        Ok(bytes) => (STATUS_SUCCESS, bytes),
        Err(status) => (status, Vec::new()),
    }
}

pub fn delete_key(path: &str) -> u64 {
    let mut reg = WIN32_REGISTRY.lock();
    reg.ensure_seeded();
    WIN32_REGISTRY_SEEDED.store(true, Ordering::Release);
    let norm = path.to_ascii_lowercase();
    if let Some(removed) = reg.keys.remove(&norm) {
        let freed: usize = removed.values.values().map(|v| v.data.len()).sum();
        reg.total_value_bytes = reg.total_value_bytes.saturating_sub(freed);
        if let Some(parent_norm) = parent_norm_of(&norm) {
            if let Some(parent) = reg.keys.get_mut(parent_norm) {
                parent.children.remove(&norm);
            }
        }
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

pub fn delete_value(payload: &[u8]) -> u64 {
    let Ok((path, name_bytes)) = split_prefixed_pair(payload) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(name) = core::str::from_utf8(name_bytes) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut reg = WIN32_REGISTRY.lock();
    reg.ensure_seeded();
    WIN32_REGISTRY_SEEDED.store(true, Ordering::Release);
    let Some(key) = reg.keys.get_mut(&path.to_ascii_lowercase()) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if let Some(removed) = key.values.remove(&name.to_ascii_lowercase()) {
        reg.total_value_bytes = reg.total_value_bytes.saturating_sub(removed.data.len());
        STATUS_SUCCESS
    } else {
        STATUS_OBJECT_NAME_NOT_FOUND
    }
}

/// Returns `(ntstatus, name_len_bytes_u16_count, utf8_name_nul_utf8_kind)`.
pub fn query_object_dir(start_idx: usize, drives: u32, dir_path: &str) -> (u64, u64, Vec<u8>) {
    let lower_dir = dir_path.to_ascii_lowercase();
    let entries = object_directory_entries(&lower_dir, drives);
    let Some((name, kind)) = entries.get(start_idx) else {
        return (STATUS_NO_MORE_ENTRIES, 0, Vec::new());
    };
    let mut out = Vec::with_capacity(4 + name.len() + kind.len());
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(kind.as_bytes());
    (STATUS_SUCCESS, (start_idx + 1) as u64, out)
}

/// Returns `(ntstatus, canonical_path_and_target)` encoded as `[u32 path_len][path][target]`.
pub fn open_symlink(raw_name: &str, drives: u32) -> (u64, Vec<u8>) {
    ensure_registry_seeded();
    let lower = raw_name.to_ascii_lowercase();
    let entry = WIN32_REGISTRY.lock().symlinks.get(&lower).cloned();
    let entry = entry.or_else(|| {
        let bytes = raw_name.as_bytes();
        let letter = if bytes.len() == 6
            && bytes[..4].eq_ignore_ascii_case(b"\\??\\")
            && bytes[5] == b':'
            && bytes[4].is_ascii_alphabetic()
        {
            (bytes[4] as char).to_ascii_lowercase()
        } else {
            return None;
        };
        let bit = letter_bit(letter);
        if letter == 'c' || (drives & bit) == 0 {
            return None;
        }
        let mut vol = 2_u32;
        for idx in 0..26_u8 {
            let cur = (b'a' + idx) as char;
            if cur == 'c' || cur == letter {
                if cur == letter {
                    break;
                }
                continue;
            }
            if drives & (1_u32 << idx) != 0 {
                vol += 1;
            }
        }
        Some((String::from(raw_name), format!("\\Device\\HarddiskVolume{vol}")))
    });
    let Some((path, target)) = entry else {
        return (STATUS_OBJECT_NAME_NOT_FOUND, Vec::new());
    };
    let mut out = Vec::with_capacity(4 + path.len() + target.len());
    out.extend_from_slice(&(path.len() as u32).to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(target.as_bytes());
    (STATUS_SUCCESS, out)
}

/// Returns NUL-separated absolute directories under `drive_c()` to create.
pub fn drive_c_dirs_payload(platform_bytes: &[u8]) -> (u64, Vec<u8>) {
    let Ok(platform) = WindowsPlatform::decode(platform_bytes) else {
        return (STATUS_INVALID_PARAMETER, Vec::new());
    };
    let root = platform.drive_c();
    let mut out = Vec::new();
    out.extend_from_slice(root.as_bytes());
    for template in layout::DRIVE_C_DIRS {
        let mut rel = String::new();
        let _ = platform.expand(template, &mut rel);
        out.push(0);
        out.extend_from_slice(root.as_bytes());
        out.push(b'/');
        out.extend_from_slice(rel.as_bytes());
    }
    (STATUS_SUCCESS, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::platform::PlatformSpec;

    fn sample_platform() -> WindowsPlatform {
        WindowsPlatform::new(PlatformSpec {
            lcid: 0x0412,
            ansi_codepage: 949,
            oem_codepage: 949,
            system_dpi: 96,
            utc_offset_minutes: 540,
            zone: "Korea Standard Time",
            user: "rustos",
            computer: "RUSTOS-PC",
            drive_c: "/partitions/C",
        })
        .expect("valid sample platform")
    }

    #[test]
    fn registry_seeds_defaults_and_supports_set_query_enum_and_large_values() {
        let mut store = RegistryStore::new();
        store.ensure_seeded();
        let ntv = "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion"
            .to_ascii_lowercase();
        assert!(store.keys.contains_key(&ntv));

        // Values larger than the old 544-byte compact envelope round-trip cleanly.
        let large = vec![0xAB_u8; 70 * 1024];
        store.set_raw("\\Registry\\Machine\\Software\\RustOS", "CertBlob", REG_BINARY, large.clone());
        let custom = store
            .keys
            .get(&"\\Registry\\Machine\\Software\\RustOS".to_ascii_lowercase())
            .expect("custom key created");
        assert_eq!(custom.values["certblob"].data.len(), 70 * 1024);
        assert_eq!(custom.values["certblob"].data, large);
    }

    #[test]
    fn registry_renders_platform_profile_and_drive_c_dirs() {
        let platform = sample_platform();
        let encoded = platform.encode();
        assert_eq!(apply_platform_bytes(&encoded), STATUS_SUCCESS);
        let (st, bytes) = drive_c_dirs_payload(&encoded);
        assert_eq!(st, STATUS_SUCCESS);
        let list: Vec<&str> = core::str::from_utf8(&bytes).unwrap().split('\0').collect();
        assert_eq!(list[0], "/partitions/C");
        assert!(list.iter().any(|p| p.contains("users/rustos")));
    }

    #[test]
    fn dos_device_directory_follows_drive_map() {
        let two = letter_bit('d');
        let dos = object_directory_entries("\\dosdevices", two);
        assert_eq!(
            dos.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
            ["C:", "D:", "Nsi"]
        );
        let device = object_directory_entries("\\device", two);
        assert_eq!(
            device.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
            ["Afd", "HarddiskVolume1", "HarddiskVolume2", "Nsi"]
        );
    }

    #[test]
    fn symlink_resolution_handles_double_backslashes() {
        let mut store = RegistryStore::new();
        let target = "\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\System\\Video\\Sources\\output0";
        store.set_dword(target, "Dpi", 192);
        let link = "\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\System\\CurrentControlSet\\Control\\Video\\0000";
        let dbl = "\\Registry\\Machine\\System\\CurrentControlSet\\Hardware Profiles\\Current\\\\System\\Video\\Sources\\output0";
        store.set_raw(link, "SymbolicLinkValue", REG_LINK, utf16_bytes(dbl));
        assert_eq!(store.resolve_symlink_chain(link), Ok(String::from(target)));
    }

    #[test]
    fn registry_enforces_value_size_and_per_key_caps() {
        let mut store = RegistryStore::new();
        assert_eq!(
            store.try_set_raw(
                "\\Registry\\Machine\\Software\\CapTest",
                "TooBig",
                REG_BINARY,
                vec![0_u8; MAX_VALUE_BYTES + 1],
            ),
            Err(STATUS_NO_MEMORY)
        );
        for idx in 0..MAX_VALUES_PER_KEY {
            assert_eq!(
                store.try_set_raw(
                    "\\Registry\\Machine\\Software\\CapTest",
                    &format!("v{idx}"),
                    REG_DWORD,
                    vec![1, 2, 3, 4],
                ),
                Ok(())
            );
        }
        assert_eq!(
            store.try_set_raw(
                "\\Registry\\Machine\\Software\\CapTest",
                "overflow",
                REG_DWORD,
                vec![1, 2, 3, 4],
            ),
            Err(STATUS_NO_MEMORY)
        );
    }
}
