//! Device-manager (`devmgrd`) and core service-lease wire constants and structures.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

pub const DEVMGRD_IPC_ABI_VERSION: u16 = 1;
pub const DEVMGRD_IPC_OP_LOOKUP: u16 = 1;
pub const DEVMGRD_IPC_OP_READDIR: u16 = 2;
pub const DEVMGRD_IPC_OP_OPEN: u16 = 3;
pub const DEVMGRD_IPC_OP_IOCTL_AUTHORIZE: u16 = 4;
pub const DEVMGRD_IPC_OP_IOCTL_ROUTE: u16 = 5;
pub const DEVMGRD_IOCTL_ROUTE_DIRECT: u64 = 0;
pub const DEVMGRD_IOCTL_ROUTE_DEVMGRD: u64 = 1;
pub const DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY: u64 = 2;
pub const DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT: u64 = 3;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCGETS: u64 = 0x5401;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCSETS: u64 = 0x5402;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCSETSW: u64 = 0x5403;
pub const DEVMGRD_IOCTL_LINUX_TTY_TCSETSF: u64 = 0x5404;
pub const DEVMGRD_IOCTL_LINUX_TTY_FIONREAD: u64 = 0x541b;

/// True when the ioctl targets the console runtime's TTY policy handler.
pub const fn devmgrd_ioctl_uses_runtime_tty_policy(request_number: u64) -> bool {
    matches!(
        request_number,
        DEVMGRD_IOCTL_LINUX_TTY_TCGETS
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETS
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETSW
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETSF
            | DEVMGRD_IOCTL_LINUX_TTY_FIONREAD
    )
}

/// Pure static ioctl route table shared between Ring 0 and `devmgrd`.
/// Authorization (caller-sensitive) still runs on the forwarded path.
pub const fn devmgrd_ioctl_route(request_number: u64) -> u64 {
    if devmgrd_ioctl_uses_runtime_tty_policy(request_number) {
        return DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY;
    }
    if crate::device::display_ioctl_is_present_path(request_number) {
        return DEVMGRD_IOCTL_ROUTE_DIRECT;
    }
    if matches!(
        request_number,
        crate::console::CONSOLE_IOCTL_GET_STATE
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS
            | crate::console::CONSOLE_IOCTL_SET_FOCUS
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
            | crate::console::CONSOLE_IOCTL_SEND_INPUT_EVENT
    ) {
        return DEVMGRD_IOCTL_ROUTE_DEVMGRD;
    }
    if crate::console::console_ioctl_commits_session(request_number) {
        return DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT;
    }
    DEVMGRD_IOCTL_ROUTE_DIRECT
}

/// Whether `DEVMGRD_IPC_OP_IOCTL_AUTHORIZE` forwards `request_number` to a
/// delegated worker (`uiserver` or `runtimed`). Shared between Ring 0's reply
/// authority chooser and `devmgrd` so a delegated ioctl never pins a
/// receive-thread rendezvous frame.
pub const fn devmgrd_ioctl_delegates_to_worker(request_number: u64) -> bool {
    matches!(
        request_number,
        crate::device::DISPLAY_IOCTL_GET_INFO
            | crate::device::DISPLAY_IOCTL_GPU_GET_INFO
            | crate::console::CONSOLE_IOCTL_GET_STATE
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS
            | crate::console::CONSOLE_IOCTL_SET_FOCUS
            | crate::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
            | crate::console::CONSOLE_IOCTL_SEND_INPUT_EVENT
    )
}
pub const DEVMGRD_NODE_KIND_NONE: u16 = 0;
pub const DEVMGRD_NODE_KIND_DIR: u16 = 1;
pub const DEVMGRD_NODE_KIND_DEVICE: u16 = 2;

/// Static `/dev` node lookup shared between `vfsd` and `devmgrd`.
/// Returns `None` for unknown paths so callers fall back to `devmgrd` IPC for
/// future dynamic/hotplug device nodes.
pub fn devmgrd_static_lookup(path: &str) -> Option<u16> {
    match path {
        "/dev" | "/dev/input" | "/dev/dri" => Some(DEVMGRD_NODE_KIND_DIR),
        "/dev/console0"
        | "/dev/display0"
        | "/dev/input0"
        | "/dev/input/event0"
        | "/dev/dri/card0"
        | "/dev/dri/renderD128"
        | "/dev/null"
        | "/dev/zero"
        | "/dev/full"
        | "/dev/urandom"
        | "/dev/random" => Some(DEVMGRD_NODE_KIND_DEVICE),
        _ => None,
    }
}

/// Static `/dev/*` open policy shared between Ring 0 (when `rootd` has
/// installed service policy) and `devmgrd`. Returns:
/// - `Ok(Some((device_id, access, rights)))` for an allowed static node,
/// - `Err(13)` (`EACCES`) when a static input node is opened for write,
/// - `Ok(None)` for unknown/dynamic paths so callers fall back to `devmgrd`.
pub fn devmgrd_static_open_policy(
    path: &str,
    open_flags: u64,
) -> Result<Option<(u16, u16, u64)>, i32> {
    const O_ACCMODE: u64 = 3;
    const O_RDONLY: u64 = 0;
    const EACCES: i32 = 13;
    let writable = open_flags & O_ACCMODE != O_RDONLY;
    let native_rights = DEVMGRD_DEVICE_RIGHT_READ
        | DEVMGRD_DEVICE_RIGHT_WRITE
        | DEVMGRD_DEVICE_RIGHT_IOCTL
        | DEVMGRD_DEVICE_RIGHT_ADMIN
        | DEVMGRD_DEVICE_RIGHT_MAP
        | DEVMGRD_DEVICE_RIGHT_TRANSFER;
    let render_rights = DEVMGRD_DEVICE_RIGHT_READ
        | DEVMGRD_DEVICE_RIGHT_WRITE
        | DEVMGRD_DEVICE_RIGHT_IOCTL
        | DEVMGRD_DEVICE_RIGHT_MAP;
    let input_rights = DEVMGRD_DEVICE_RIGHT_READ | DEVMGRD_DEVICE_RIGHT_TRANSFER;
    match path {
        "/dev/console0" => Ok(Some((
            DEVMGRD_DEVICE_ID_CONSOLE,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            native_rights,
        ))),
        "/dev/display0" | "/dev/dri/card0" => Ok(Some((
            DEVMGRD_DEVICE_ID_DISPLAY,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            native_rights,
        ))),
        "/dev/dri/renderD128" => Ok(Some((
            DEVMGRD_DEVICE_ID_DISPLAY,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            render_rights,
        ))),
        "/dev/input0" if !writable => Ok(Some((
            DEVMGRD_DEVICE_ID_INPUT,
            DEVMGRD_DEVICE_ACCESS_NATIVE,
            input_rights,
        ))),
        "/dev/input/event0" if !writable => Ok(Some((
            DEVMGRD_DEVICE_ID_INPUT,
            DEVMGRD_DEVICE_ACCESS_EVDEV,
            input_rights,
        ))),
        "/dev/input0" | "/dev/input/event0" => Err(EACCES),
        _ => Ok(None),
    }
}

/// Static `/dev` directory entries shared between `vfsd` and `devmgrd`.
/// Returns `None` for unknown directories so callers fall back to `devmgrd` IPC.
pub fn devmgrd_static_readdir(path: &str) -> Option<&'static [(&'static str, u16)]> {
    match path {
        "/dev" => Some(&[
            ("console0", DEVMGRD_NODE_KIND_DEVICE),
            ("display0", DEVMGRD_NODE_KIND_DEVICE),
            ("input0", DEVMGRD_NODE_KIND_DEVICE),
            ("null", DEVMGRD_NODE_KIND_DEVICE),
            ("zero", DEVMGRD_NODE_KIND_DEVICE),
            ("full", DEVMGRD_NODE_KIND_DEVICE),
            ("urandom", DEVMGRD_NODE_KIND_DEVICE),
            ("random", DEVMGRD_NODE_KIND_DEVICE),
            ("input", DEVMGRD_NODE_KIND_DIR),
            ("dri", DEVMGRD_NODE_KIND_DIR),
        ]),
        "/dev/input" => Some(&[("event0", DEVMGRD_NODE_KIND_DEVICE)]),
        "/dev/dri" => Some(&[
            ("card0", DEVMGRD_NODE_KIND_DEVICE),
            ("renderD128", DEVMGRD_NODE_KIND_DEVICE),
        ]),
        _ => None,
    }
}
pub const DEVMGRD_DEVICE_ID_CONSOLE: u16 = 1;
pub const DEVMGRD_DEVICE_ID_DISPLAY: u16 = 2;
pub const DEVMGRD_DEVICE_ID_INPUT: u16 = 3;
pub const DEVMGRD_DEVICE_ACCESS_NATIVE: u16 = 1;
pub const DEVMGRD_DEVICE_ACCESS_EVDEV: u16 = 2;
pub const DEVMGRD_DEVICE_RIGHT_READ: u64 = 1 << 0;
pub const DEVMGRD_DEVICE_RIGHT_WRITE: u64 = 1 << 1;
pub const DEVMGRD_DEVICE_RIGHT_IOCTL: u64 = 1 << 2;
pub const DEVMGRD_DEVICE_RIGHT_ADMIN: u64 = 1 << 3;
pub const DEVMGRD_DEVICE_RIGHT_MAP: u64 = 1 << 4;
pub const DEVMGRD_DEVICE_RIGHT_TRANSFER: u64 = 1 << 5;
pub const DEVMGRD_MAX_DIR_ENTRIES: usize = 16;
pub const DEVMGRD_NAME_CAPACITY: usize = 32;
pub const ROOTD_MAX_LEASES: usize = 8;
pub const ROOTD_EXEC_PATH_CAPACITY: usize = 256;
pub const ROOTD_LEASE_STATE_EMPTY: u16 = 0;
pub const ROOTD_LEASE_STATE_RUNNING: u16 = 1;
pub const ROOTD_LEASE_STATE_EXITED: u16 = 2;
pub const ROOTD_LEASE_STATE_RESTART_PENDING: u16 = 3;
pub const ROOTD_LEASE_STATE_FAILED: u16 = 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosDeviceIoctlBrokerArgs {
    pub process_id: u64,
    pub fd: u64,
    pub request: u64,
    pub arg: u64,
    pub reserved0: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosDeviceOpenBrokerArgs {
    pub abi_version: u16,
    pub device_id: u16,
    pub access: u16,
    pub reserved0: u16,
    pub rights: u64,
    pub open_flags: u64,
    pub reserved1: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdNodeEntry {
    pub name_len: u16,
    pub kind: u16,
    pub reserved0: u32,
    pub name: [u8; DEVMGRD_NAME_CAPACITY],
}

impl Default for DevmgrdNodeEntry {
    fn default() -> Self {
        Self {
            name_len: 0,
            kind: DEVMGRD_NODE_KIND_NONE,
            reserved0: 0,
            name: [0; DEVMGRD_NAME_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub path_len: u32,
    pub reserved0: u32,
    pub path: [u8; VFS_IPC_PATH_CAPACITY],
}

impl Default for DevmgrdIpcRequest {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_LOOKUP,
            flags: 0,
            path_len: 0,
            reserved0: 0,
            path: [0; VFS_IPC_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub kind: u16,
    pub reserved0: u16,
    pub entry_count: u32,
    pub entries: [DevmgrdNodeEntry; DEVMGRD_MAX_DIR_ENTRIES],
}

impl Default for DevmgrdIpcResponse {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_LOOKUP,
            status: 0,
            kind: DEVMGRD_NODE_KIND_NONE,
            reserved0: 0,
            entry_count: 0,
            entries: [DevmgrdNodeEntry::default(); DEVMGRD_MAX_DIR_ENTRIES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdDeviceOpenRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub open_flags: u64,
    pub access: u16,
    pub reserved0: u16,
    pub path_len: u32,
    pub path: [u8; VFS_IPC_PATH_CAPACITY],
}

impl Default for DevmgrdDeviceOpenRequest {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_OPEN,
            flags: 0,
            pid: 0,
            tid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            open_flags: 0,
            access: 0,
            reserved0: 0,
            path_len: 0,
            path: [0; VFS_IPC_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DevmgrdDeviceOpenResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub device_id: u16,
    pub access: u16,
    pub reserved0: u32,
    pub rights: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdDeviceIoctlRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub fd: u64,
    pub request: u64,
    pub arg: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub reserved0: u64,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for DevmgrdDeviceIoctlRequest {
    fn default() -> Self {
        Self {
            version: DEVMGRD_IPC_ABI_VERSION,
            op: DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
            flags: 0,
            pid: 0,
            tid: 0,
            session_handle: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            fd: 0,
            request: 0,
            arg: 0,
            payload_len: 0,
            reserved1: 0,
            reserved0: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DevmgrdDeviceIoctlResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub value: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub reserved0: u64,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for DevmgrdDeviceIoctlResponse {
    fn default() -> Self {
        Self {
            version: 0,
            op: 0,
            status: 0,
            value: 0,
            payload_len: 0,
            reserved1: 0,
            reserved0: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreServiceLeaseWire {
    pub service_id: u64,
    pub pid: u64,
    pub restart_budget: u32,
    pub backoff_ms: u32,
    pub state: u16,
    pub reserved0: u16,
    pub exit_status: i32,
    pub exec_path_len: u32,
    pub reserved1: u32,
    pub exec_path: [u8; ROOTD_EXEC_PATH_CAPACITY],
}

impl Default for CoreServiceLeaseWire {
    fn default() -> Self {
        Self {
            service_id: 0,
            pid: 0,
            restart_budget: 0,
            backoff_ms: 0,
            state: ROOTD_LEASE_STATE_EMPTY,
            reserved0: 0,
            exit_status: 0,
            exec_path_len: 0,
            reserved1: 0,
            exec_path: [0; ROOTD_EXEC_PATH_CAPACITY],
        }
    }
}

