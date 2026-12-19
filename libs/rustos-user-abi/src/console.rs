use crate::{device::InputEvent, ioctl};

pub const CONSOLE_PATH: &str = "/dev/console0";
pub const MAX_CONSOLE_SESSIONS: usize = 32;
pub const CONSOLE_SESSION_TITLE_CAPACITY: usize = 48;
pub const CONSOLE_SESSION_PATH_CAPACITY: usize = 64;
pub const CONSOLE_IOCTL_TYPE: u8 = b'C';

pub const CONSOLE_SESSION_STATE_QUEUED: u16 = 1;
pub const CONSOLE_SESSION_STATE_LOADING_IMAGE: u16 = 2;
pub const CONSOLE_SESSION_STATE_SPAWNING: u16 = 3;
pub const CONSOLE_SESSION_STATE_RUNNING: u16 = 4;
pub const CONSOLE_SESSION_STATE_CLOSING: u16 = 5;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleStateInfo {
    pub focused_session_handle: u64,
    pub session_count: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsoleSessionInfo {
    pub session_handle: u64,
    pub state: u16,
    pub focused: u16,
    pub reserved: u32,
    pub output_generation: u64,
    pub title: [u8; CONSOLE_SESSION_TITLE_CAPACITY],
}

impl Default for ConsoleSessionInfo {
    fn default() -> Self {
        Self {
            session_handle: 0,
            state: 0,
            focused: 0,
            reserved: 0,
            output_generation: 0,
            title: [0; CONSOLE_SESSION_TITLE_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleSnapshotSessionsRequest {
    pub sessions_ptr: u64,
    pub capacity: u64,
    pub count: u64,
}

impl ConsoleSnapshotSessionsRequest {
    pub const fn new(sessions_ptr: u64, capacity: u64) -> Self {
        Self {
            sessions_ptr,
            capacity,
            count: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleSnapshotSessionOutputRequest {
    pub session_handle: u64,
    pub bytes_ptr: u64,
    pub capacity: u64,
    pub count: u64,
}

impl ConsoleSnapshotSessionOutputRequest {
    pub const fn new(session_handle: u64, bytes_ptr: u64, capacity: u64) -> Self {
        Self {
            session_handle,
            bytes_ptr,
            capacity,
            count: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleSetFocusRequest {
    pub session_handle: u64,
}

impl ConsoleSetFocusRequest {
    pub const fn new(session_handle: u64) -> Self {
        Self { session_handle }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleSendInputEventRequest {
    pub session_handle: u64,
    pub event: InputEvent,
}

impl ConsoleSendInputEventRequest {
    pub const fn new(session_handle: u64, event: InputEvent) -> Self {
        Self {
            session_handle,
            event,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleCreateSessionRequest {
    pub program_id: u32,
    pub reserved: u32,
    pub title_ptr: u64,
    pub title_len: u64,
    pub exec_path_ptr: u64,
    pub exec_path_len: u64,
    pub session_handle: u64,
}

impl ConsoleCreateSessionRequest {
    pub const fn new(
        program_id: u32,
        title_ptr: u64,
        title_len: u64,
        exec_path_ptr: u64,
        exec_path_len: u64,
    ) -> Self {
        Self {
            program_id,
            reserved: 0,
            title_ptr,
            title_len,
            exec_path_ptr,
            exec_path_len,
            session_handle: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleCloseSessionRequest {
    pub session_handle: u64,
}

impl ConsoleCloseSessionRequest {
    pub const fn new(session_handle: u64) -> Self {
        Self { session_handle }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleBindCurrentSessionRequest {
    pub session_handle: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleSetSessionStateRequest {
    pub session_handle: u64,
    pub state: u16,
    pub reserved: u16,
}

impl ConsoleSetSessionStateRequest {
    pub const fn new(session_handle: u64, state: u16) -> Self {
        Self {
            session_handle,
            state,
            reserved: 0,
        }
    }
}

pub const CONSOLE_IOCTL_GET_STATE: u64 = ioctl::ior::<ConsoleStateInfo>(CONSOLE_IOCTL_TYPE, 1);
pub const CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT: u64 =
    ioctl::iowr::<ConsoleSnapshotSessionOutputRequest>(CONSOLE_IOCTL_TYPE, 2);
pub const CONSOLE_IOCTL_SET_FOCUS: u64 =
    ioctl::iow::<ConsoleSetFocusRequest>(CONSOLE_IOCTL_TYPE, 3);
pub const CONSOLE_IOCTL_SEND_INPUT_EVENT: u64 =
    ioctl::iow::<ConsoleSendInputEventRequest>(CONSOLE_IOCTL_TYPE, 4);
pub const CONSOLE_IOCTL_SNAPSHOT_SESSIONS: u64 =
    ioctl::iowr::<ConsoleSnapshotSessionsRequest>(CONSOLE_IOCTL_TYPE, 5);
pub const CONSOLE_IOCTL_CREATE_SESSION: u64 =
    ioctl::iowr::<ConsoleCreateSessionRequest>(CONSOLE_IOCTL_TYPE, 6);
pub const CONSOLE_IOCTL_CLOSE_SESSION: u64 =
    ioctl::iow::<ConsoleCloseSessionRequest>(CONSOLE_IOCTL_TYPE, 7);
pub const CONSOLE_IOCTL_BIND_CURRENT_SESSION: u64 =
    ioctl::iow::<ConsoleBindCurrentSessionRequest>(CONSOLE_IOCTL_TYPE, 8);
pub const CONSOLE_IOCTL_SET_SESSION_STATE: u64 =
    ioctl::iow::<ConsoleSetSessionStateRequest>(CONSOLE_IOCTL_TYPE, 9);
/// Fixed wire class for the runtime's native session lifecycle broker.
/// This is not an authorization check. The broker independently requires the
/// live session role, the exact current process, and an ioctl-capable fd.
pub const fn console_ioctl_commits_session(request: u64) -> bool {
    matches!(
        request,
        CONSOLE_IOCTL_CREATE_SESSION
            | CONSOLE_IOCTL_CLOSE_SESSION
            | CONSOLE_IOCTL_BIND_CURRENT_SESSION
            | CONSOLE_IOCTL_SET_SESSION_STATE
    )
}

/// Block until the console graph differs from the generation the caller holds,
/// or the requested wait elapses.
///
/// This is the console's asynchronous-notification surface for a manager: the
/// compositor registers the token it has and is answered on the edge. It
/// replaces a fixed-interval snapshot loop, which was the last timer between a
/// shell writing and a pixel changing.
pub const CONSOLE_IOCTL_WAIT_GRAPH: u64 =
    ioctl::iowr::<ConsoleWaitGraphRequest>(CONSOLE_IOCTL_TYPE, 10);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ConsoleWaitGraphRequest {
    /// In: the generation the caller already observed, or zero when it has
    /// none. Out: the generation the broker reports.
    pub generation: u64,
    /// In: the longest the caller is willing to be held, in milliseconds. The
    /// broker clamps it; zero asks for an immediate answer.
    pub wait_ms: u32,
    pub reserved: u32,
}

// Copy-out safety: no padding bytes (see `wire`).
crate::user_wire!(ConsoleStateInfo { focused_session_handle: u64, session_count: u32, reserved: u32 });
crate::user_wire!(ConsoleSnapshotSessionsRequest { sessions_ptr: u64, capacity: u64, count: u64 });
crate::user_wire!(ConsoleSnapshotSessionOutputRequest { session_handle: u64, bytes_ptr: u64, capacity: u64, count: u64 });
crate::user_wire!(ConsoleWaitGraphRequest { generation: u64, wait_ms: u32, reserved: u32 });
