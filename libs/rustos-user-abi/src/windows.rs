//! Canonical values shared by the PE64 loader, the Win32 policy service, and
//! the narrow ring0 syscall-frame adapter.
//!
//! - **Owner:** rustos-user-abi owns fixed Windows-compatible wire values and
//!   layouts; policy and mechanism remain in their named owners.
//! - **Boundary:** PE64 guests, winsys C shims, syscalld, loaderd, and ring0
//!   must agree on every value and byte layout.
//! - **Lifecycle:** constants are immutable; ABI versions change only with
//!   coordinated producers, consumers, probes, and retirement rules.
//! - **Concurrency:** this module contains immutable values and has no mutable
//!   runtime state.
//! - **Failure:** differential and layout tests reject host/reference drift
//!   before artifacts are admitted.
//! - **Forbidden:** no host-dependent typedef inference, reserved-field reuse,
//!   undocumented alias, or silent ABI widening.
//! - **Evidence:** `cpu-affinity-observation`, `task-affinity-lifecycle`, and
//!   `formal/run-abi-differential.sh`.

pub const ERROR_INVALID_FUNCTION: u32 = 1;
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub const ERROR_INVALID_LEVEL: u32 = 124;

pub const STATUS_SUCCESS: u64 = 0;
pub const STATUS_WAIT_0: u64 = 0;
pub const STATUS_ABANDONED_WAIT_0: u64 = 0x0000_0080;
pub const STATUS_USER_APC: u64 = 0x0000_00c0;
pub const STATUS_ALERTED: u64 = 0x0000_0101;
pub const STATUS_TIMEOUT: u64 = 0x0000_0102;
pub const STATUS_PENDING: u64 = 0x0000_0103;
pub const STATUS_NO_MORE_FILES: u64 = 0x8000_0006;
pub const STATUS_NO_MORE_ENTRIES: u64 = 0x8000_001a;
pub const STATUS_IMAGE_NOT_AT_BASE: u64 = 0x4000_0003;
pub const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
pub const STATUS_NOT_SUPPORTED: u64 = 0xc000_00bb;
pub const STATUS_NOT_FOUND: u64 = 0xc000_0225;
pub const STATUS_INVALID_DEVICE_REQUEST: u64 = 0xc000_0010;
pub const STATUS_NOT_A_REPARSE_POINT: u64 = 0xc000_0275;
pub const STATUS_NOT_ALL_ASSIGNED: u64 = 0x0000_0106;
pub const STATUS_NO_TOKEN: u64 = 0xc000_007c;
pub const STATUS_NO_SUCH_LOGON_SESSION: u64 = 0xc000_005f;
pub const STATUS_THREAD_IS_TERMINATING: u64 = 0xc000_004b;
pub const STATUS_INVALID_INFO_CLASS: u64 = 0xc000_0003;
pub const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xc000_0004;
pub const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
pub const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;
pub const STATUS_NO_SUCH_FILE: u64 = 0xc000_000f;
pub const STATUS_END_OF_FILE: u64 = 0xc000_0011;
pub const STATUS_NO_MEMORY: u64 = 0xc000_0017;
pub const STATUS_INVALID_SYSTEM_SERVICE: u64 = 0xc000_001c;
pub const STATUS_ACCESS_DENIED: u64 = 0xc000_0022;
pub const STATUS_SECTION_PROTECTION: u64 = 0xc000_004e;
pub const STATUS_MAPPED_ALIGNMENT: u64 = 0xc000_0220;
pub const STATUS_BUFFER_TOO_SMALL: u64 = 0xc000_0023;
pub const STATUS_OBJECT_TYPE_MISMATCH: u64 = 0xc000_0024;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xc000_0034;
pub const STATUS_OBJECT_NAME_COLLISION: u64 = 0xc000_0035;
pub const STATUS_OBJECT_PATH_NOT_FOUND: u64 = 0xc000_003a;
pub const STATUS_MUTANT_NOT_OWNED: u64 = 0xc000_0046;
pub const STATUS_SEMAPHORE_LIMIT_EXCEEDED: u64 = 0xc000_0047;
pub const STATUS_GUARD_PAGE_VIOLATION: u64 = 0x8000_0001;
pub const STATUS_BUFFER_OVERFLOW: u64 = 0x8000_0005;
pub const STATUS_NOTIFY_ENUM_DIR: u64 = 0x0000_010c;
pub const STATUS_PROCESS_NOT_IN_JOB: u64 = 0x0000_0123;
pub const STATUS_PROCESS_IN_JOB: u64 = 0x0000_0124;
pub const STATUS_OBJECT_NAME_EXISTS: u64 = 0x4000_0000;
pub const STATUS_NOT_COMMITTED: u64 = 0xc000_002d;
pub const STATUS_SUSPEND_COUNT_EXCEEDED: u64 = 0xc000_004a;
pub const STATUS_STACK_OVERFLOW: u64 = 0xc000_00fd;
pub const STATUS_ACCESS_VIOLATION: u64 = 0xc000_0005;
pub const STATUS_CANCELLED: u64 = 0xc000_0120;

pub const HANDLE_STDIN: u64 = 0x1000_0001;
pub const HANDLE_STDOUT: u64 = 0x1000_0002;
pub const HANDLE_STDERR: u64 = 0x1000_0003;
pub const WIN32_FD_HANDLE_BASE: u64 = 0x1001_0000;
pub const WIN32_SECTION_HANDLE_BASE: u64 = 0x2001_0000;
pub const WIN32_TOKEN_HANDLE_BASE: u64 = 0x3000_0000;
pub const WIN32_EVENT_HANDLE_BASE: u64 = 0x3001_0000;
pub const WIN32_MUTANT_HANDLE_BASE: u64 = 0x3002_0000;
pub const WIN32_SEMAPHORE_HANDLE_BASE: u64 = 0x3003_0000;
pub const WIN32_TIMER_HANDLE_BASE: u64 = 0x3004_0000;
pub const WIN32_IOCP_HANDLE_BASE: u64 = 0x3005_0000;
pub const WIN32_THREAD_HANDLE_BASE: u64 = 0x4001_0000;
pub const WIN32_PROCESS_HANDLE_BASE: u64 = 0x4002_0000;
pub const WIN32_JOB_HANDLE_BASE: u64 = 0x4003_0000;
pub const WIN32_KEY_HANDLE_BASE: u64 = 0x5001_0000;
pub const WIN32_OBJ_DIR_HANDLE_BASE: u64 = 0x5002_0000;
pub const WIN32_SYMLINK_HANDLE_BASE: u64 = 0x5003_0000;
pub const WIN32_AFD_HANDLE_BASE: u64 = 0x6001_0000;
pub const WIN32_NSI_HANDLE_BASE: u64 = 0x6002_0000;
pub const WIN32_HANDLE_ALLOCATED_END: u64 = 0x7000_0000;
pub const HANDLE_CURRENT_PROCESS: u64 = u64::MAX;
pub const HANDLE_CURRENT_THREAD: u64 = u64::MAX - 1;

pub const BOOL_FALSE: u64 = 0;
pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_NOACCESS: u64 = 0x0001;
pub const PAGE_READONLY: u64 = 0x0002;
pub const PAGE_READWRITE: u64 = 0x0004;
pub const PAGE_WRITECOPY: u64 = 0x0008;
pub const PAGE_EXECUTE: u64 = 0x0010;
pub const PAGE_EXECUTE_READ: u64 = 0x0020;
pub const PAGE_EXECUTE_READWRITE: u64 = 0x0040;
pub const PAGE_EXECUTE_WRITECOPY: u64 = 0x0080;
pub const PAGE_GUARD: u64 = 0x0100;
pub const PAGE_NOCACHE: u64 = 0x0200;
pub const PAGE_WRITECOMBINE: u64 = 0x0400;
pub const MEM_COMMIT: u64 = 0x1000;
pub const MEM_RESERVE: u64 = 0x2000;
pub const MEM_DECOMMIT: u64 = 0x4000;
pub const MEM_RELEASE: u64 = 0x8000;
pub const MEM_FREE: u64 = 0x1_0000;
pub const MEM_PRIVATE: u64 = 0x2_0000;
pub const MEM_MAPPED: u64 = 0x4_0000;
pub const MEM_RESET: u64 = 0x8_0000;
pub const MEM_TOP_DOWN: u64 = 0x10_0000;
pub const MEM_WRITE_WATCH: u64 = 0x20_0000;
pub const MEM_IMAGE: u64 = 0x100_0000;
pub const WRITE_WATCH_FLAG_RESET: u64 = 0x0000_0001;

/// `SYSTEM_BASIC_INFORMATION` as laid out by Windows x86_64 and Wine
/// (`winternl.h`). Every field is a standard Windows value: the page size, the
/// 64 KiB allocation granularity and the user address range are what
/// `GetSystemInfo` reports, and PE code (Wine's `win32u`, `kernelbase`, the
/// heap) divides by them. No RustOS-private topology is carried here: the
/// processor count and affinity mask describe the online CPUs exactly as
/// Windows does.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowsSystemBasicInformation {
    pub reserved: u32,
    pub timer_resolution: u32,
    pub page_size: u32,
    pub number_of_physical_pages: u32,
    pub lowest_physical_page_number: u32,
    pub highest_physical_page_number: u32,
    pub allocation_granularity: u32,
    pub padding: u32,
    pub lowest_user_address: u64,
    pub highest_user_address: u64,
    pub active_processors_affinity_mask: u64,
    pub number_of_processors: i8,
    pub reserved3: [u8; 7],
}

impl WindowsSystemBasicInformation {
    pub const BYTES: usize = 64;
    pub const PAGE_SIZE: u32 = 0x1000;
    pub const ALLOCATION_GRANULARITY: u32 = 0x1_0000;
    pub const LOWEST_USER_ADDRESS: u64 = 0x1_0000;
    pub const HIGHEST_USER_ADDRESS: u64 = 0x7FFF_FFFE_FFFF;
    /// `KeMaximumIncrement`: 15.625 ms in 100 ns units.
    pub const TIMER_RESOLUTION: u32 = 156_250;

    /// Windows reports at most one 64-CPU processor group through this class.
    /// A larger count is clamped so the signed `CCHAR` processor count can
    /// never go negative and always equals the number of bits in the mask.
    pub const fn from_online_count(online_count: u8) -> Self {
        let online_count = if online_count > 64 { 64 } else { online_count };
        let mask = if online_count >= 64 {
            u64::MAX
        } else {
            (1u64 << online_count) - 1
        };
        Self {
            reserved: 0,
            timer_resolution: Self::TIMER_RESOLUTION,
            page_size: Self::PAGE_SIZE,
            number_of_physical_pages: 0,
            lowest_physical_page_number: 0,
            highest_physical_page_number: 0,
            allocation_granularity: Self::ALLOCATION_GRANULARITY,
            padding: 0,
            lowest_user_address: Self::LOWEST_USER_ADDRESS,
            highest_user_address: Self::HIGHEST_USER_ADDRESS,
            active_processors_affinity_mask: mask,
            number_of_processors: online_count as i8,
            reserved3: [0; 7],
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<WindowsSystemBasicInformation>() == 64);
    assert!(core::mem::offset_of!(WindowsSystemBasicInformation, page_size) == 8);
    assert!(core::mem::offset_of!(WindowsSystemBasicInformation, allocation_granularity) == 24);
    assert!(core::mem::offset_of!(WindowsSystemBasicInformation, lowest_user_address) == 32);
    assert!(core::mem::offset_of!(WindowsSystemBasicInformation, highest_user_address) == 40);
    assert!(
        core::mem::offset_of!(WindowsSystemBasicInformation, active_processors_affinity_mask) == 48
    );
    assert!(core::mem::offset_of!(WindowsSystemBasicInformation, number_of_processors) == 56);
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WindowsSystemInfo {
    pub processor_architecture: u16,
    pub reserved: u16,
    pub page_size: u32,
    pub minimum_application_address: u64,
    pub maximum_application_address: u64,
    pub active_processor_mask: u64,
    pub number_of_processors: u32,
    pub processor_type: u32,
    pub allocation_granularity: u32,
    pub processor_level: u16,
    pub processor_revision: u16,
}

const _: () = {
    assert!(core::mem::size_of::<WindowsSystemInfo>() == 48);
    assert!(core::mem::offset_of!(WindowsSystemInfo, active_processor_mask) == 24);
    assert!(core::mem::offset_of!(WindowsSystemInfo, number_of_processors) == 32);
};

/// `PROCESS_DEVICEMAP_INFORMATION.Query`: 4-byte drive bitmap followed by
/// one `DRIVE_*` byte per letter slot (`A`..`Z`) plus trailing reserved bytes.
pub const DEVICE_MAP_QUERY_BYTES: usize = 36;
pub const DRIVE_FIXED: u8 = 3;

pub fn encode_device_map(map: u32) -> [u8; DEVICE_MAP_QUERY_BYTES] {
    let mut out = [0_u8; DEVICE_MAP_QUERY_BYTES];
    out[0..4].copy_from_slice(&map.to_le_bytes());
    for (index, slot) in out[4..].iter_mut().enumerate().take(26) {
        if map & (1 << index) != 0 {
            *slot = DRIVE_FIXED;
        }
    }
    out
}

/// Allocation-free, ASCII-case-insensitive Windows wildcard match (`*`, `?`).
/// Operates on UTF-8 character boundaries so multi-byte filenames never split.
pub fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" {
        return true;
    }
    let pb = pattern.as_bytes();
    let tb = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;
    let next_char = |s: &str, idx: usize| -> Option<(char, usize)> {
        let ch = s[idx..].chars().next()?;
        Some((ch.to_ascii_lowercase(), idx + ch.len_utf8()))
    };
    while ti < tb.len() {
        if pi < pb.len() {
            if let (Some((pc, pnext)), Some((tc, tnext))) = (next_char(pattern, pi), next_char(text, ti)) {
                if pc == '?' || pc == tc {
                    pi = pnext;
                    ti = tnext;
                    continue;
                }
                if pc == '*' {
                    star_p = Some(pi);
                    star_t = ti;
                    pi = pnext;
                    continue;
                }
            }
        }
        if let Some(sp) = star_p {
            let Some((_, next_ti)) = next_char(text, star_t) else {
                return false;
            };
            star_t = next_ti;
            ti = star_t;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_windows_helpers_match_device_map_and_wildcards() {
        let encoded = encode_device_map(0b1_0100);
        assert_eq!(u32::from_le_bytes(encoded[0..4].try_into().unwrap()), 0b1_0100);
        assert_eq!(encoded[4 + 2], DRIVE_FIXED);
        assert_eq!(encoded[4 + 4], DRIVE_FIXED);
        assert_eq!(encoded[4 + 3], 0);
        assert!(wildcard_match_ci("*", "ntdll.dll"));
        assert!(wildcard_match_ci("*.*", "README.md"));
        assert!(wildcard_match_ci("*.EXE", "userdemo2.exe"));
        assert!(wildcard_match_ci("userdemo?.exe", "userdemo2.exe"));
        assert!(!wildcard_match_ci("*.dll", "userdemo2.exe"));
        assert!(wildcard_match_ci("한*.txt", "한글파일.txt"));
        assert!(!wildcard_match_ci("한?.txt", "한글파일.txt"));
    }

    #[test]
    fn basic_information_never_reports_more_processors_than_the_mask_holds() {
        for count in [0_u8, 1, 16, 63, 64, 65, 127, 128, 255] {
            let info = WindowsSystemBasicInformation::from_online_count(count);
            assert!(info.number_of_processors >= 0);
            assert_eq!(
                info.active_processors_affinity_mask.count_ones(),
                u32::from(info.number_of_processors as u8)
            );
        }
        let clamped = WindowsSystemBasicInformation::from_online_count(200);
        assert_eq!(clamped.number_of_processors, 64);
        assert_eq!(clamped.active_processors_affinity_mask, u64::MAX);
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// `SystemBasicInformation` is derived from one untrusted-width count. The
    /// reported processor count must be a non-negative Windows `CCHAR` that
    /// agrees with the 64-bit affinity mask for every possible input.
    #[kani::proof]
    fn basic_information_count_and_mask_agree_for_every_online_count() {
        let online_count: u8 = kani::any();
        let info = WindowsSystemBasicInformation::from_online_count(online_count);
        kani::cover!(online_count == 0);
        kani::cover!(online_count > 0 && online_count < 64);
        kani::cover!(online_count == 64);
        kani::cover!(online_count > 64 && online_count < 128);
        kani::cover!(online_count >= 128);
        assert!(info.number_of_processors >= 0);
        assert_eq!(
            info.active_processors_affinity_mask.count_ones(),
            info.number_of_processors as u32
        );
        assert_eq!(info.active_processors_affinity_mask.trailing_ones(), info.number_of_processors as u32);
        if online_count <= 64 {
            assert_eq!(info.number_of_processors as u8, online_count);
        }
        assert_eq!(info.page_size, WindowsSystemBasicInformation::PAGE_SIZE);
        assert_eq!(info.padding, 0);
        assert_eq!(info.reserved3, [0u8; 7]);
    }
}
