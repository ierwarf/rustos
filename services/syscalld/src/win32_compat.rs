//! Win32 compatibility policy state and formatters hosted inside the
//! general-purpose `syscalld` service.
//!
//! Moved out of Ring 0 (`kernel/compat/src/user/syscall/windows/`) so pure
//! compatibility databases and firmware table formatters live in Ring 3:
//! - Global UTF-16 Atom Table (`NtAddAtom`/`NtFindAtom`/`NtDeleteAtom`/`NtQueryInformationAtom`)
//! - Synthetic SMBIOS `RSMB` firmware table (`NtQuerySystemInformation(SystemFirmwareTableInformation)`)

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustos_user_abi::syscall::{
    Win32CompatBulkHeader, Win32CompatBulkResponseHeader, WIN32_COMPAT_BULK_ABI_VERSION,
    WIN32_COMPAT_BULK_MAGIC, WIN32_COMPAT_BULK_MAX_CHUNK, WIN32_COMPAT_OP_ADD_ATOM,
    WIN32_COMPAT_OP_BULK_FETCH_RESULT, WIN32_COMPAT_OP_DELETE_ATOM,
    WIN32_COMPAT_OP_DRIVE_C_DIRS, WIN32_COMPAT_OP_ENCODE_DEVICE_MAP,
    WIN32_COMPAT_OP_FIND_ATOM, WIN32_COMPAT_OP_LOCK_RANGE, WIN32_COMPAT_OP_OBJ_DIR_QUERY,
    WIN32_COMPAT_OP_QUERY_ATOM, WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB,
    WIN32_COMPAT_OP_REG_APPLY_PLATFORM, WIN32_COMPAT_OP_REG_DELETE_KEY,
    WIN32_COMPAT_OP_REG_DELETE_VALUE, WIN32_COMPAT_OP_REG_ENUM_KEY,
    WIN32_COMPAT_OP_REG_ENUM_VALUE, WIN32_COMPAT_OP_REG_OPEN_OR_CREATE_KEY,
    WIN32_COMPAT_OP_REG_QUERY_KEY, WIN32_COMPAT_OP_REG_QUERY_VALUE,
    WIN32_COMPAT_OP_REG_SET_VALUE, WIN32_COMPAT_OP_RELEASE_FD_LOCKS,
    WIN32_COMPAT_OP_SYMLINK_OPEN, WIN32_COMPAT_OP_TOKEN_ADJUST_PRIVILEGES,
    WIN32_COMPAT_OP_TOKEN_QUERY_INFO, WIN32_COMPAT_OP_UNLOCK_RANGE,
    WIN32_COMPAT_OP_WILDCARD_MATCH,
};
pub use rustos_user_abi::windows::wildcard_match_ci;
use rustos_user_abi::windows::{
    encode_device_map, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY,
    STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
};
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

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
        if let Some(removed) = self.by_atom.remove(&atom) {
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

fn decode_utf16_payload(payload: &[u8], len: usize) -> Result<Vec<u16>, u64> {
    if len == 0 || len > 512 || len > payload.len() || len % 2 != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(payload[..len]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect())
}

fn push_smbios_struct(out: &mut Vec<u8>, body: &[u8], strings: &[&str]) {
    out.extend_from_slice(body);
    if strings.is_empty() {
        out.push(0);
    } else {
        for s in strings {
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
    }
    out.push(0);
}

pub fn build_rsmb_firmware_table() -> Vec<u8> {
    let mut table = Vec::with_capacity(256);
    // Type 0: BIOS Information (length 0x18)
    let mut bios = [0_u8; 0x18];
    bios[0] = 0;
    bios[1] = 0x18;
    bios[2..4].copy_from_slice(&0x0000_u16.to_le_bytes());
    bios[4] = 1;
    bios[5] = 2;
    bios[6..8].copy_from_slice(&0xE800_u16.to_le_bytes());
    bios[8] = 3;
    bios[0x14] = 1;
    bios[0x15] = 0;
    bios[0x16] = 1;
    bios[0x17] = 0;
    push_smbios_struct(&mut table, &bios, &["RustOS", "1.0", "01/01/2026"]);

    // Type 1: System Information (length 0x1b, with non-0xff UUID)
    let mut sys = [0_u8; 0x1b];
    sys[0] = 1;
    sys[1] = 0x1b;
    sys[2..4].copy_from_slice(&0x0001_u16.to_le_bytes());
    sys[4] = 1;
    sys[5] = 2;
    sys[6] = 3;
    sys[7] = 4;
    sys[8..24].copy_from_slice(&[
        0x52, 0x55, 0x53, 0x54, 0x4f, 0x53, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ]);
    push_smbios_struct(
        &mut table,
        &sys,
        &["RustOS", "RustOS PC", "1.0", "RUSTOS-SYS-0001"],
    );

    // Type 2: Baseboard Information (length 0x08)
    let mut board = [0_u8; 8];
    board[0] = 2;
    board[1] = 8;
    board[2..4].copy_from_slice(&0x0002_u16.to_le_bytes());
    board[4] = 1;
    board[5] = 2;
    board[6] = 3;
    board[7] = 4;
    push_smbios_struct(
        &mut table,
        &board,
        &["RustOS", "VirtualBoard", "1.0", "RUSTOS-MB-0001"],
    );

    // Type 127: End of Table
    push_smbios_struct(&mut table, &[127, 4, 0x7f, 0x00], &[]);

    let table_len = table.len() as u32;
    let mut out = Vec::with_capacity(8 + table.len());
    out.push(0); // Used20CallingMethod
    out.push(2); // SMBIOSMajorVersion
    out.push(7); // SMBIOSMinorVersion
    out.push(0); // DmiRevision
    out.extend_from_slice(&table_len.to_le_bytes());
    out.extend_from_slice(&table);
    out
}

const STATUS_LOCK_NOT_GRANTED: u64 = 0xC000_0055;
const STATUS_RANGE_NOT_LOCKED: u64 = 0xC000_007E;

#[derive(Clone, PartialEq, Eq)]
struct Win32FileRangeLock {
    path: String,
    pid: u64,
    fd: u64,
    start: u64,
    end: u64,
    exclusive: bool,
}

const MAX_FILE_RANGE_LOCK_PATHS: usize = 1024;
const MAX_FILE_RANGE_LOCKS_PER_PATH: usize = 256;
const MAX_FILE_RANGE_LOCKS_TOTAL: usize = 4096;

static FILE_RANGE_LOCKS: Mutex<BTreeMap<String, Vec<Win32FileRangeLock>>> =
    Mutex::new(BTreeMap::new());
static FILE_RANGE_LOCK_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

fn acquire_file_range_lock(
    path: &str,
    pid: u64,
    fd: u64,
    start: u64,
    length: u64,
    exclusive: bool,
) -> Result<(), u64> {
    if length == 0 {
        return Ok(());
    }
    let end = start.saturating_add(length);
    // Pre-allocate outside the lock so heap growth does not extend hold time.
    let key = String::from(path);
    let record = Win32FileRangeLock {
        path: String::from(path),
        pid,
        fd,
        start,
        end,
        exclusive,
    };
    let mut guard = FILE_RANGE_LOCKS.lock();
    let is_new_path = !guard.contains_key(&key);
    if is_new_path && guard.len() >= MAX_FILE_RANGE_LOCK_PATHS {
        drop(guard);
        return Err(STATUS_NO_MEMORY);
    }
    let existing_same = guard.get(&key).is_some_and(|bucket| {
        bucket
            .iter()
            .any(|lock| lock.pid == pid && lock.fd == fd && lock.start == start && lock.end == end)
    });
    if !existing_same {
        if FILE_RANGE_LOCK_COUNT.load(core::sync::atomic::Ordering::Acquire)
            >= MAX_FILE_RANGE_LOCKS_TOTAL
        {
            drop(guard);
            return Err(STATUS_NO_MEMORY);
        }
        if guard
            .get(&key)
            .is_some_and(|bucket| bucket.len() >= MAX_FILE_RANGE_LOCKS_PER_PATH)
        {
            drop(guard);
            return Err(STATUS_NO_MEMORY);
        }
    }
    let bucket = guard.entry(key).or_default();
    let conflict = bucket.iter().any(|lock| {
        (lock.pid != pid || lock.fd != fd)
            && (exclusive || lock.exclusive)
            && lock.start < end
            && start < lock.end
    });
    if conflict {
        drop(guard);
        return Err(STATUS_LOCK_NOT_GRANTED);
    }
    let before = bucket.len();
    bucket.retain(|lock| !(lock.pid == pid && lock.fd == fd && lock.start == start && lock.end == end));
    bucket.push(record);
    let added = bucket.len().saturating_sub(before);
    if added > 0 {
        FILE_RANGE_LOCK_COUNT.fetch_add(added, core::sync::atomic::Ordering::Release);
    }
    Ok(())
}

fn release_file_range_lock(pid: u64, fd: u64, start: u64, length: u64) -> Result<(), u64> {
    if length == 0 {
        return Ok(());
    }
    if FILE_RANGE_LOCK_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return Err(STATUS_RANGE_NOT_LOCKED);
    }
    let end = start.saturating_add(length);
    let mut guard = FILE_RANGE_LOCKS.lock();
    let mut removed_path: Option<String> = None;
    let mut found = false;
    for (path, bucket) in guard.iter_mut() {
        if let Some(idx) = bucket
            .iter()
            .position(|lock| lock.pid == pid && lock.fd == fd && lock.start == start && lock.end == end)
        {
            bucket.remove(idx);
            FILE_RANGE_LOCK_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
            if bucket.is_empty() {
                removed_path = Some(path.clone());
            }
            found = true;
            break;
        }
    }
    if let Some(path) = removed_path {
        guard.remove(&path);
    }
    if found {
        Ok(())
    } else {
        Err(STATUS_RANGE_NOT_LOCKED)
    }
}

pub fn release_all_file_range_locks_for_fd(pid: u64, fd: u64) {
    if FILE_RANGE_LOCK_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let mut dropped_buckets = Vec::new();
    let removed = {
        let mut guard = FILE_RANGE_LOCKS.lock();
        let mut removed = 0_usize;
        guard.retain(|_, bucket| {
            let before = bucket.len();
            bucket.retain(|lock| !(lock.pid == pid && lock.fd == fd));
            removed += before.saturating_sub(bucket.len());
            if bucket.is_empty() {
                dropped_buckets.push(core::mem::take(bucket));
                false
            } else {
                true
            }
        });
        removed
    };
    drop(dropped_buckets);
    if removed > 0 {
        FILE_RANGE_LOCK_COUNT.fetch_sub(removed, core::sync::atomic::Ordering::Release);
    }
}

pub fn handle_process_exit_pid(dead_pid: u64) {
    if FILE_RANGE_LOCK_COUNT.load(core::sync::atomic::Ordering::Acquire) != 0 {
        let mut dropped = Vec::new();
        let removed = {
            let mut guard = FILE_RANGE_LOCKS.lock();
            let mut removed = 0_usize;
            guard.retain(|_, bucket| {
                let before = bucket.len();
                bucket.retain(|lock| lock.pid != dead_pid);
                removed += before.saturating_sub(bucket.len());
                if bucket.is_empty() {
                    dropped.push(core::mem::take(bucket));
                    false
                } else {
                    true
                }
            });
            removed
        };
        drop(dropped);
        if removed > 0 {
            FILE_RANGE_LOCK_COUNT.fetch_sub(removed, core::sync::atomic::Ordering::Release);
        }
    }
    if PENDING_BULK_UPLOAD_COUNT.load(core::sync::atomic::Ordering::Acquire) != 0 {
        let dropped = {
            let mut uploads = PENDING_BULK_UPLOADS.lock();
            let keys: Vec<u64> = uploads
                .iter()
                .filter_map(|(&id, entry)| (entry.pid == dead_pid).then_some(id))
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for id in keys {
                if let Some(entry) = uploads.remove(&id) {
                    out.push(entry);
                }
            }
            out
        };
        let removed = dropped.len();
        if removed > 0 {
            PENDING_BULK_UPLOAD_COUNT.fetch_sub(removed, core::sync::atomic::Ordering::Release);
        }
        // Free multi-megabyte upload buffers outside the lock.
        drop(dropped);
    }
    if PENDING_BULK_RESULT_COUNT.load(core::sync::atomic::Ordering::Acquire) != 0 {
        let dropped = {
            let mut results = PENDING_BULK_RESULTS.lock();
            let keys: Vec<u64> = results
                .iter()
                .filter_map(|(&id, entry)| (entry.pid == dead_pid).then_some(id))
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for id in keys {
                if let Some(entry) = results.remove(&id) {
                    out.push(entry);
                }
            }
            out
        };
        let removed = dropped.len();
        if removed > 0 {
            PENDING_BULK_RESULT_COUNT.fetch_sub(removed, core::sync::atomic::Ordering::Release);
        }
        // Free multi-megabyte result buffers outside the lock.
        drop(dropped);
    }
}

const STATUS_MORE_PROCESSING_REQUIRED: u64 = 0xC000_0016;
const MAX_PENDING_BULK_ENTRIES: usize = 64;
const MAX_PENDING_BULK_PER_PID: usize = 8;

/// The receive thread drains before admission. Even a tiny registry query
/// can publish a per-PID result, and a chunk of a stateless op owns upload
/// state. Only known single-frame operations can skip the lifecycle check.
pub fn bulk_needs_lifecycle_drain(header: &Win32CompatBulkHeader) -> bool {
    if header.offset != 0 || header.total_len != header.chunk_len {
        return true;
    }
    !matches!(
        header.op,
        WIN32_COMPAT_OP_DRIVE_C_DIRS
            | WIN32_COMPAT_OP_OBJ_DIR_QUERY
            | WIN32_COMPAT_OP_SYMLINK_OPEN
            | WIN32_COMPAT_OP_TOKEN_QUERY_INFO
            | WIN32_COMPAT_OP_TOKEN_ADJUST_PRIVILEGES
            | WIN32_COMPAT_OP_WILDCARD_MATCH
            | WIN32_COMPAT_OP_ADD_ATOM
            | WIN32_COMPAT_OP_FIND_ATOM
            | WIN32_COMPAT_OP_DELETE_ATOM
            | WIN32_COMPAT_OP_QUERY_ATOM
            | WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB
            | WIN32_COMPAT_OP_ENCODE_DEVICE_MAP
    )
}

struct PendingBulkUpload {
    pid: u64,
    op: u16,
    arg0: u64,
    total_len: usize,
    data: Vec<u8>,
}

struct PendingBulkResult {
    pid: u64,
    op: u16,
    value0: u64,
    data: Vec<u8>,
}

static NEXT_BULK_TRANSFER_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
static PENDING_BULK_UPLOADS: Mutex<BTreeMap<u64, PendingBulkUpload>> = Mutex::new(BTreeMap::new());
static PENDING_BULK_RESULTS: Mutex<BTreeMap<u64, PendingBulkResult>> = Mutex::new(BTreeMap::new());
static PENDING_BULK_UPLOAD_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static PENDING_BULK_RESULT_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// The kernel ends a transfer on any failed frame; there is no retry or
/// explicit cancel RPC. Drop only the authenticated caller's unfinished
/// transport state, never roll back an operation that already ran.
pub(crate) fn discard_unfinished_request(header: &Win32CompatBulkHeader) {
    if header.op == WIN32_COMPAT_OP_BULK_FETCH_RESULT {
        discard_result(header.pid, header.arg0);
    } else if header.offset != 0 {
        discard_upload(header.pid, header.arg2, header.offset);
    }
}

pub(crate) fn discard_undelivered_response(pid: u64, response: &[u8]) {
    assert!(response.len() >= core::mem::size_of::<Win32CompatBulkResponseHeader>());
    // SAFETY: the local encoder always emits a full integer-only wire header.
    let header = unsafe {
        core::ptr::read_unaligned(response.as_ptr().cast::<Win32CompatBulkResponseHeader>())
    };
    if header.ntstatus == STATUS_MORE_PROCESSING_REQUIRED {
        discard_upload(pid, header.value1, header.value0 as u32);
    } else if header.offset + header.chunk_len < header.total_len {
        discard_result(pid, header.value1);
    }
}

fn discard_upload(pid: u64, id: u64, offset: u32) {
    let dropped = {
        let mut uploads = PENDING_BULK_UPLOADS.lock();
        if uploads.get(&id).is_some_and(|entry| entry.pid == pid && entry.data.len() == offset as usize) {
            uploads.remove(&id)
        } else {
            None
        }
    };
    if dropped.is_some() {
        PENDING_BULK_UPLOAD_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
        drop(dropped);
    }
}

fn discard_result(pid: u64, id: u64) {
    let dropped = {
        let mut results = PENDING_BULK_RESULTS.lock();
        if results.get(&id).is_some_and(|entry| entry.pid == pid) {
            results.remove(&id)
        } else {
            None
        }
    };
    if dropped.is_some() {
        PENDING_BULK_RESULT_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
        drop(dropped);
    }
}

fn dispatch_bulk_op(
    header: &Win32CompatBulkHeader,
    payload: &[u8],
) -> (u64, u64, u64, Vec<u8>) {
    match header.op {
        WIN32_COMPAT_OP_DRIVE_C_DIRS => {
            let (st, data) = crate::win32_registry::drive_c_dirs_payload(payload);
            (st, 0, 0, data)
        }
        WIN32_COMPAT_OP_REG_APPLY_PLATFORM => {
            (crate::win32_registry::apply_platform_bytes(payload), 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_REG_OPEN_OR_CREATE_KEY => {
            let Ok(path) = core::str::from_utf8(payload) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let is_create = (header.arg0 & 1) != 0;
            let open_link = (header.arg0 & 2) != 0;
            let (st, created, data) =
                crate::win32_registry::open_or_create_key(is_create, open_link, path);
            (st, created, 0, data)
        }
        WIN32_COMPAT_OP_REG_SET_VALUE => {
            let st = crate::win32_registry::set_value(header.arg0 as u32, payload);
            (st, 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_REG_QUERY_VALUE => {
            let (st, min_hdr, data) = crate::win32_registry::query_value(header.arg0, payload);
            (st, min_hdr, 0, data)
        }
        WIN32_COMPAT_OP_REG_ENUM_VALUE => {
            let Ok(path) = core::str::from_utf8(payload) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let (st, min_hdr, data) =
                crate::win32_registry::enum_value(header.arg0 as usize, header.arg1, path);
            (st, min_hdr, 0, data)
        }
        WIN32_COMPAT_OP_REG_ENUM_KEY => {
            let Ok(path) = core::str::from_utf8(payload) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let (st, data) =
                crate::win32_registry::enum_key(header.arg0 as usize, header.arg1, path);
            (st, 0, 0, data)
        }
        WIN32_COMPAT_OP_REG_QUERY_KEY => {
            let Ok(path) = core::str::from_utf8(payload) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let (st, data) = crate::win32_registry::query_key(header.arg0, path);
            (st, 0, 0, data)
        }
        WIN32_COMPAT_OP_REG_DELETE_KEY => {
            let Ok(path) = core::str::from_utf8(payload) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            (crate::win32_registry::delete_key(path), 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_REG_DELETE_VALUE => {
            (crate::win32_registry::delete_value(payload), 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_OBJ_DIR_QUERY => {
            let Ok(dir_path) = core::str::from_utf8(payload) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let (st, next_idx, data) = crate::win32_registry::query_object_dir(
                header.arg0 as usize,
                header.arg1 as u32,
                dir_path,
            );
            (st, next_idx, 0, data)
        }
        WIN32_COMPAT_OP_SYMLINK_OPEN => {
            let Ok(name) = core::str::from_utf8(payload) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let (st, data) = crate::win32_registry::open_symlink(name, header.arg0 as u32);
            (st, 0, 0, data)
        }
        WIN32_COMPAT_OP_TOKEN_QUERY_INFO => {
            let (st, data) =
                crate::win32_token::query_information(header.arg0, header.arg1, header.arg2);
            (st, 0, 0, data)
        }
        WIN32_COMPAT_OP_TOKEN_ADJUST_PRIVILEGES => {
            let (st, new_privs, all_assigned, prev_bytes) =
                crate::win32_token::adjust_privileges(header.arg0, header.arg1 != 0, payload);
            (st, new_privs, all_assigned, prev_bytes)
        }
        WIN32_COMPAT_OP_WILDCARD_MATCH => {
            let Some(len_bytes) = payload.get(0..4) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let pat_len =
                u32::from_le_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]])
                    as usize;
            let Some(end) = 4usize.checked_add(pat_len).filter(|&e| e <= payload.len()) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let (Ok(pat), Ok(text)) = (
                core::str::from_utf8(&payload[4..end]),
                core::str::from_utf8(&payload[end..]),
            ) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            (STATUS_SUCCESS, u64::from(wildcard_match_ci(pat, text)), 0, Vec::new())
        }
        WIN32_COMPAT_OP_ADD_ATOM => match decode_utf16_payload(payload, payload.len()) {
            Ok(units) => match GLOBAL_ATOM_TABLE.lock().add_utf16(&units) {
                Ok(atom) => (STATUS_SUCCESS, u64::from(atom), 0, Vec::new()),
                Err(status) => (status, 0, 0, Vec::new()),
            },
            Err(status) => (status, 0, 0, Vec::new()),
        },
        WIN32_COMPAT_OP_FIND_ATOM => match decode_utf16_payload(payload, payload.len()) {
            Ok(units) => match GLOBAL_ATOM_TABLE.lock().find_utf16(&units) {
                Ok(atom) => (STATUS_SUCCESS, u64::from(atom), 0, Vec::new()),
                Err(status) => (status, 0, 0, Vec::new()),
            },
            Err(status) => (status, 0, 0, Vec::new()),
        },
        WIN32_COMPAT_OP_DELETE_ATOM => {
            (GLOBAL_ATOM_TABLE.lock().delete(header.arg0 as u16), 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_QUERY_ATOM => {
            let table = GLOBAL_ATOM_TABLE.lock();
            let Some((refs, name_units)) = table.query_basic(header.arg0 as u16) else {
                return (STATUS_INVALID_HANDLE, 0, 0, Vec::new());
            };
            let name_bytes = name_units.len() * 2;
            let mut out = vec![0_u8; 6 + name_bytes + 2];
            out[0..2].copy_from_slice(&refs.to_le_bytes());
            out[2..4].copy_from_slice(&0_u16.to_le_bytes());
            out[4..6].copy_from_slice(&(name_bytes as u16).to_le_bytes());
            for (idx, &u) in name_units.iter().enumerate() {
                let off = 6 + idx * 2;
                out[off..off + 2].copy_from_slice(&u.to_le_bytes());
            }
            (STATUS_SUCCESS, 0, 0, out)
        }
        WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB => {
            (STATUS_SUCCESS, 0, 0, build_rsmb_firmware_table())
        }
        WIN32_COMPAT_OP_LOCK_RANGE => {
            let (Some(start_bytes), Some(len_bytes), Some(&exclusive_byte), Some(path_bytes)) = (
                payload.get(0..8),
                payload.get(8..16),
                payload.get(16),
                payload.get(17..),
            ) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let start = u64::from_le_bytes([
                start_bytes[0], start_bytes[1], start_bytes[2], start_bytes[3],
                start_bytes[4], start_bytes[5], start_bytes[6], start_bytes[7],
            ]);
            let length = u64::from_le_bytes([
                len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3],
                len_bytes[4], len_bytes[5], len_bytes[6], len_bytes[7],
            ]);
            let exclusive = exclusive_byte != 0;
            let Ok(path) = core::str::from_utf8(path_bytes) else {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            };
            let st = match acquire_file_range_lock(path, header.pid, header.arg0, start, length, exclusive) {
                Ok(()) => STATUS_SUCCESS,
                Err(status) => status,
            };
            (st, 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_UNLOCK_RANGE => {
            if payload.len() != 16 {
                return (STATUS_INVALID_PARAMETER, 0, 0, Vec::new());
            }
            let start = u64::from_le_bytes([
                payload[0], payload[1], payload[2], payload[3],
                payload[4], payload[5], payload[6], payload[7],
            ]);
            let length = u64::from_le_bytes([
                payload[8], payload[9], payload[10], payload[11],
                payload[12], payload[13], payload[14], payload[15],
            ]);
            let st = match release_file_range_lock(header.pid, header.arg0, start, length) {
                Ok(()) => STATUS_SUCCESS,
                Err(status) => status,
            };
            (st, 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_RELEASE_FD_LOCKS => {
            release_all_file_range_locks_for_fd(header.pid, header.arg0);
            (STATUS_SUCCESS, 0, 0, Vec::new())
        }
        WIN32_COMPAT_OP_ENCODE_DEVICE_MAP => {
            (STATUS_SUCCESS, 0, 0, encode_device_map(header.arg0 as u32).to_vec())
        }
        _ => (STATUS_INVALID_PARAMETER, 0, 0, Vec::new()),
    }
}

/// Executes a bulk compatibility frame (single-frame or multi-chunk upload /
/// download up to `WIN32_COMPAT_BULK_MAX_TOTAL`).
pub fn handle_bulk_request(header: &Win32CompatBulkHeader, payload: &[u8]) -> Vec<u8> {
    if header.op == WIN32_COMPAT_OP_BULK_FETCH_RESULT {
        let transfer_id = header.arg0;
        let offset = header.offset as usize;
        let mut results = PENDING_BULK_RESULTS.lock();
        let Some(entry) = results.get(&transfer_id) else {
            return crate::win32_lane::status_reply(header.op, STATUS_INVALID_HANDLE);
        };
        if entry.pid != header.pid || offset >= entry.data.len() {
            return crate::win32_lane::status_reply(header.op, STATUS_INVALID_PARAMETER);
        }
        let end = (offset + WIN32_COMPAT_BULK_MAX_CHUNK).min(entry.data.len());
        let total_len = entry.data.len() as u32;
        let chunk = entry.data[offset..end].to_vec();
        let value0 = entry.value0;
        let op = entry.op;
        if end == entry.data.len() {
            results.remove(&transfer_id);
            PENDING_BULK_RESULT_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
        }
        let resp = Win32CompatBulkResponseHeader {
            magic: WIN32_COMPAT_BULK_MAGIC,
            version: WIN32_COMPAT_BULK_ABI_VERSION,
            op,
            ntstatus: STATUS_SUCCESS,
            value0,
            value1: transfer_id,
            total_len,
            offset: offset as u32,
            chunk_len: chunk.len() as u32,
            flags: 0,
        };
        return crate::win32_lane::encode_response(&resp, &chunk);
    }

    let total_len = header.total_len as usize;
    let offset = header.offset as usize;
    let assembled;
    let payload = if total_len > payload.len() {
        let mut uploads = PENDING_BULK_UPLOADS.lock();
        let transfer_id = if offset == 0 {
            let pid_count = uploads.values().filter(|e| e.pid == header.pid).count();
            if uploads.len() >= MAX_PENDING_BULK_ENTRIES || pid_count >= MAX_PENDING_BULK_PER_PID {
                return crate::win32_lane::status_reply(header.op, STATUS_NO_MEMORY);
            }
            let id = NEXT_BULK_TRANSFER_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            uploads.insert(
                id,
                PendingBulkUpload {
                    pid: header.pid,
                    op: header.op,
                    arg0: header.arg0,
                    total_len,
                    data: Vec::with_capacity(total_len),
                },
            );
            PENDING_BULK_UPLOAD_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
            id
        } else {
            header.arg2
        };
        let Some(entry) = uploads.get_mut(&transfer_id) else {
            return crate::win32_lane::status_reply(header.op, STATUS_INVALID_HANDLE);
        };
        if entry.pid != header.pid {
            return crate::win32_lane::status_reply(header.op, STATUS_INVALID_PARAMETER);
        }
        if entry.op != header.op
            || entry.arg0 != header.arg0
            || entry.total_len != total_len
            || entry.data.len() != offset
        {
            uploads.remove(&transfer_id);
            PENDING_BULK_UPLOAD_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
            return crate::win32_lane::status_reply(header.op, STATUS_INVALID_PARAMETER);
        }
        entry.data.extend_from_slice(payload);
        if entry.data.len() < total_len {
            let resp = Win32CompatBulkResponseHeader {
                magic: WIN32_COMPAT_BULK_MAGIC,
                version: WIN32_COMPAT_BULK_ABI_VERSION,
                op: header.op,
                ntstatus: STATUS_MORE_PROCESSING_REQUIRED,
                value0: entry.data.len() as u64,
                value1: transfer_id,
                total_len: total_len as u32,
                offset: offset as u32,
                chunk_len: 0,
                flags: 0,
            };
            return crate::win32_lane::encode_response(&resp, &[]);
        }
        let Some(completed) = uploads.remove(&transfer_id) else {
            return crate::win32_lane::status_reply(header.op, STATUS_INVALID_HANDLE);
        };
        assembled = completed.data;
        PENDING_BULK_UPLOAD_COUNT.fetch_sub(1, core::sync::atomic::Ordering::Release);
        assembled.as_slice()
    } else {
        payload
    };

    let (ntstatus, value0, value1, data) = dispatch_bulk_op(header, payload);
    if data.len() <= WIN32_COMPAT_BULK_MAX_CHUNK {
        let resp = Win32CompatBulkResponseHeader {
            magic: WIN32_COMPAT_BULK_MAGIC,
            version: WIN32_COMPAT_BULK_ABI_VERSION,
            op: header.op,
            ntstatus,
            value0,
            value1,
            total_len: data.len() as u32,
            offset: 0,
            chunk_len: data.len() as u32,
            flags: 0,
        };
        return crate::win32_lane::encode_response(&resp, &data);
    }
    let mut results = PENDING_BULK_RESULTS.lock();
    let pid_count = results.values().filter(|e| e.pid == header.pid).count();
    if results.len() >= MAX_PENDING_BULK_ENTRIES || pid_count >= MAX_PENDING_BULK_PER_PID {
        return crate::win32_lane::status_reply(header.op, STATUS_NO_MEMORY);
    }
    let transfer_id = NEXT_BULK_TRANSFER_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let total = data.len() as u32;
    let first_chunk = data[..WIN32_COMPAT_BULK_MAX_CHUNK].to_vec();
    results.insert(
        transfer_id,
        PendingBulkResult {
            pid: header.pid,
            op: header.op,
            value0,
            data,
        },
    );
    PENDING_BULK_RESULT_COUNT.fetch_add(1, core::sync::atomic::Ordering::Release);
    let resp = Win32CompatBulkResponseHeader {
        magic: WIN32_COMPAT_BULK_MAGIC,
        version: WIN32_COMPAT_BULK_ABI_VERSION,
        op: header.op,
        ntstatus,
        value0,
        value1: transfer_id,
        total_len: total,
        offset: 0,
        chunk_len: first_chunk.len() as u32,
        flags: 0,
    };
    crate::win32_lane::encode_response(&resp, &first_chunk)
}

static GLOBAL_ATOM_TABLE: Mutex<GlobalAtomTable> = Mutex::new(GlobalAtomTable::new());

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::windows::DRIVE_FIXED;

    fn bulk_call(op: u16, pid: u64, arg0: u64, payload: &[u8]) -> (Win32CompatBulkResponseHeader, Vec<u8>) {
        let header = Win32CompatBulkHeader {
            magic: WIN32_COMPAT_BULK_MAGIC,
            version: WIN32_COMPAT_BULK_ABI_VERSION,
            op,
            pid,
            tid: pid + 1,
            arg0,
            total_len: payload.len() as u32,
            chunk_len: payload.len() as u32,
            ..Win32CompatBulkHeader::default()
        };
        let bytes = handle_bulk_request(&header, payload);
        let hdr_len = core::mem::size_of::<Win32CompatBulkResponseHeader>();
        let resp = unsafe {
            core::ptr::read_unaligned(bytes.as_ptr().cast::<Win32CompatBulkResponseHeader>())
        };
        (resp, bytes[hdr_len..].to_vec())
    }

    fn utf16_bytes(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    #[test]
    fn lifecycle_drain_covers_pending_transfers_and_lock_cleanup() {
        let mut header = Win32CompatBulkHeader {
            op: WIN32_COMPAT_OP_WILDCARD_MATCH,
            total_len: 32,
            chunk_len: 32,
            ..Default::default()
        };
        assert!(!bulk_needs_lifecycle_drain(&header));
        header.chunk_len = 16;
        assert!(bulk_needs_lifecycle_drain(&header));
        for op in [WIN32_COMPAT_OP_REG_QUERY_VALUE, WIN32_COMPAT_OP_BULK_FETCH_RESULT,
                   WIN32_COMPAT_OP_LOCK_RANGE, WIN32_COMPAT_OP_RELEASE_FD_LOCKS] {
            assert!(bulk_needs_lifecycle_drain(&Win32CompatBulkHeader { op, ..Default::default() }));
        }
    }

    #[test]
    fn global_atom_table_handles_case_insensitive_refcount_and_delete() {
        let (add1, _) = bulk_call(WIN32_COMPAT_OP_ADD_ATOM, 50, 0, &utf16_bytes("RustOsAtom"));
        assert_eq!(add1.ntstatus, STATUS_SUCCESS);
        let atom = add1.value0 as u16;
        assert!(atom >= ATOM_STRING_BASE);

        let (find, _) = bulk_call(WIN32_COMPAT_OP_FIND_ATOM, 50, 0, &utf16_bytes("rustosatom"));
        assert_eq!((find.ntstatus, find.value0 as u16), (STATUS_SUCCESS, atom));

        let (query, qdata) = bulk_call(WIN32_COMPAT_OP_QUERY_ATOM, 50, u64::from(atom), &[]);
        assert_eq!(query.ntstatus, STATUS_SUCCESS);
        assert_eq!(u16::from_le_bytes([qdata[0], qdata[1]]), 1);

        assert_eq!(bulk_call(WIN32_COMPAT_OP_DELETE_ATOM, 50, u64::from(atom), &[]).0.ntstatus, STATUS_SUCCESS);
        assert_eq!(bulk_call(WIN32_COMPAT_OP_DELETE_ATOM, 50, u64::from(atom), &[]).0.ntstatus, STATUS_INVALID_HANDLE);
    }

    #[test]
    fn firmware_rsmb_table_has_smbios_header() {
        let (resp, data) = bulk_call(WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB, 50, 0, &[]);
        assert_eq!(resp.ntstatus, STATUS_SUCCESS);
        assert!(data.len() > 8);
        assert_eq!(data[1], 2); // SMBIOSMajorVersion
        assert_eq!(data[2], 7); // SMBIOSMinorVersion
        let body_len = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
        assert_eq!(8 + body_len, data.len());
    }

    #[test]
    fn file_range_locks_track_shared_exclusive_and_exit_cleanup() {
        const PID1: u64 = 900_001;
        const PID2: u64 = 900_002;
        assert_eq!(acquire_file_range_lock("/tmp/lock.db", PID1, 3, 0, 10, false), Ok(()));
        assert_eq!(acquire_file_range_lock("/tmp/lock.db", PID2, 4, 0, 10, false), Ok(()));
        assert_eq!(
            acquire_file_range_lock("/tmp/lock.db", PID2, 5, 5, 4, true),
            Err(STATUS_LOCK_NOT_GRANTED)
        );
        assert_eq!(release_file_range_lock(PID2, 4, 0, 10), Ok(()));
        assert_eq!(acquire_file_range_lock("/tmp/lock.db", PID1, 3, 0, 10, true), Ok(()));
        assert_eq!(
            acquire_file_range_lock("/tmp/lock.db", PID2, 5, 0, 10, false),
            Err(STATUS_LOCK_NOT_GRANTED)
        );
        handle_process_exit_pid(PID1);
        assert_eq!(acquire_file_range_lock("/tmp/lock.db", PID2, 5, 0, 10, true), Ok(()));
        release_all_file_range_locks_for_fd(PID2, 5);
        assert_eq!(release_file_range_lock(PID2, 5, 0, 10), Err(STATUS_RANGE_NOT_LOCKED));
    }

    #[test]
    fn device_map_encoding_sets_fixed_drive_bytes() {
        let (resp, data) = bulk_call(WIN32_COMPAT_OP_ENCODE_DEVICE_MAP, 50, 0b1_0100, &[]);
        assert_eq!(resp.ntstatus, STATUS_SUCCESS);
        assert_eq!(data.len(), 36);
        assert_eq!(data[4 + 2], DRIVE_FIXED);
        assert_eq!(data[4 + 4], DRIVE_FIXED);
        assert_eq!(data[4 + 3], 0);
    }
}
