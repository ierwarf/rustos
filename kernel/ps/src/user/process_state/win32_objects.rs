//! Per-process Windows runtime and Win32 kernel-object handle metadata.
//!
//! - **Owner:** `kernel-ps` owns storage for Windows runtime pointers and object
//!   metadata; Windows personality handlers enforce NT semantics over it.
//! - **Boundary:** All records live under the owning process's `ProcessStateLock`.
//! - **Lifecycle:** Inherited across fork as snapshots, replaced/dropped at exec
//!   or process retirement.
//! - **Concurrency:** Serialized by the owning `ProcessStateLock`.
//! - **Failure:** Allocation failure is handled at callers; no panics here.
//! - **Forbidden:** No cross-process object aliasing or policy in this substrate.
//! - **Evidence:** `process_state::tests` and Windows runtime witnesses.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub use crate::user::win32_vma::Win32VmaMap;
use super::{WINDOWS_TLS_SLOT_COUNT, Win32SyncHandle};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsLoadedModule {
    pub base_address: u64,
    pub image_size: u64,
    pub entry_point: u64,
    pub full_path: String,
    pub base_name: String,
}

impl WindowsLoadedModule {
    pub fn new(
        base_address: u64,
        image_size: u64,
        entry_point: u64,
        full_path: &str,
        base_name: &str,
    ) -> Self {
        Self {
            base_address,
            image_size,
            entry_point,
            full_path: String::from(full_path),
            base_name: String::from(base_name),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WindowsProcessRuntimeState {
    pub image_base: u64,
    pub image_size: u64,
    pub allocation_base_hint: u64,
    pub public_runtime_address: u64,
    pub peb_address: u64,
    pub teb_address: u64,
    pub process_parameters_address: u64,
    pub loader_data_address: u64,
    pub loader_module_array_address: u64,
    pub loader_module_count: u32,
    pub loader_reserved: u32,
    pub main_module_entry_address: u64,
    pub bootstrap_entry_point: u64,
    pub kuser_shared_data_address: u64,
    pub command_line_w_ptr: u64,
    pub command_line_a_ptr: u64,
    pub environment_w_ptr: u64,
    pub environment_a_ptr: u64,
    pub module_path_w_ptr: u64,
    pub module_path_a_ptr: u64,
    pub module_directory_w_ptr: u64,
    pub module_directory_a_ptr: u64,
    pub main_module_base_name_w_ptr: u64,
    pub main_module_base_name_a_ptr: u64,
    pub argc: i32,
    pub argc_ptr: u64,
    pub argv_ptr_ptr: u64,
    pub environ_ptr_ptr: u64,
    pub argv_ptr: u64,
    pub environ_ptr: u64,
    pub initial_narrow_environment_ptr: u64,
    pub initenv_ptr: u64,
    pub errno_ptr: u64,
    pub last_error_ptr: u64,
    pub commode_ptr: u64,
    pub fmode_ptr: u64,
    pub iob_array_ptr: u64,
    pub stdin_file_ptr: u64,
    pub stdout_file_ptr: u64,
    pub stderr_file_ptr: u64,
    pub localeconv_ptr: u64,
    pub strerror_einval_ptr: u64,
    pub strerror_enomem_ptr: u64,
    pub strerror_eio_ptr: u64,
    pub strerror_erange_ptr: u64,
    pub strerror_unknown_ptr: u64,
    pub ki_user_exception_dispatcher: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32SectionObject {
    pub handle: u64,
    pub fd: Option<u64>,
    pub size: u64,
    pub protect: u64,
    pub is_image: bool,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32ThreadHandleObject {
    pub handle: u64,
    pub owner_pid: u64,
    pub tid: u64,
    pub teb_address: u64,
    pub start_address: u64,
    pub deferred_activation: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32ProcessHandleObject {
    pub handle: u64,
    pub pid: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32JobHandleObject {
    pub handle: u64,
    pub job_id: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32KeyHandleObject {
    pub handle: u64,
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32ObjDirHandleObject {
    pub handle: u64,
    pub path: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32SymlinkHandleObject {
    pub handle: u64,
    pub path: String,
    pub target: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32DirEntrySnapshot {
    pub name: String,
    pub d_type: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32DirEnumCursor {
    pub fd: u64,
    pub dir_path: String,
    pub pattern: String,
    pub entries: Vec<Win32DirEntrySnapshot>,
    pub cursor: usize,
    pub exhausted: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32AfdSocketObject {
    pub handle: u64,
    pub fd: Option<u64>,
    pub family: i32,
    pub sock_type: i32,
    pub protocol: i32,
    pub flags: u32,
    pub nonblocking: bool,
    pub event_handle: u64,
    pub event_mask: u32,
    pub connect_error: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32NsiHandleObject {
    pub handle: u64,
}

/// Enabled and removed privileges of one token: bit `n` of each mask is entry
/// `n` of the table the Windows token owner (`kernel-compat` `token.rs`) defines.
/// A fresh token holds its default-enabled privileges (`SeChangeNotifyPrivilege`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Win32TokenPrivileges {
    pub enabled: u32,
    pub removed: u32,
}

impl Win32TokenPrivileges {
    /// Bit 1 is `SeChangeNotifyPrivilege`, the only privilege a standard user
    /// token enables by default.
    pub const DEFAULT_ENABLED: u32 = 0b0_0010;
}

impl Default for Win32TokenPrivileges {
    fn default() -> Self {
        Self { enabled: Self::DEFAULT_ENABLED, removed: 0 }
    }
}

/// An open token handle. A handle of the process's own token names the shared
/// `Win32ProcessObjects::primary_token`; a duplicate carries its own copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32TokenHandleObject {
    pub handle: u64,
    pub kind: Win32TokenKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Win32TokenKind {
    /// The process token itself.
    Process,
    /// `NtDuplicateToken` result. `impersonation_level` is `None` for a primary token.
    Copy { impersonation_level: Option<u32>, privileges: Win32TokenPrivileges },
}


#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Win32MappedView {
    pub base: u64,
    pub size: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub state: u32,
    pub protect: u32,
    pub mem_type: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Win32ProcessObjects {
    /// File identity `(st_dev, st_ino)` behind each section view, keyed by the
    /// view's allocation base. A view of a volume-backed file is a private copy,
    /// so `NtAreMappedFilesTheSame` can only tell two views of one file apart
    /// from two files by this record. Removed with the view.
    pub view_backing: alloc::collections::BTreeMap<u64, (u64, u64)>,
    pub next_section_seq: u64,
    pub next_event_seq: u64,
    pub next_mutant_seq: u64,
    pub next_semaphore_seq: u64,
    pub next_iocp_seq: u64,
    pub next_timer_seq: u64,
    pub next_thread_seq: u64,
    pub next_process_seq: u64,
    pub next_job_seq: u64,
    pub next_key_seq: u64,
    pub next_obj_dir_seq: u64,
    pub next_symlink_seq: u64,
    pub next_afd_seq: u64,
    pub next_nsi_seq: u64,
    pub next_token_seq: u64,
    /// `ProcessDefaultHardErrorMode` (`SetErrorMode`).
    pub default_hard_error_mode: u32,
    /// Resolution (100 ns) this process asked of the system timer through
    /// `NtSetTimerResolution`; `0` when it asked for none.
    pub timer_resolution_request: u32,
    /// Privilege state shared by every handle of the process token.
    pub primary_token: Win32TokenPrivileges,
    pub tokens: Vec<Win32TokenHandleObject>,
    pub sections: Vec<Win32SectionObject>,
    /// Event, mutant and semaphore handles; the handle range selects the kind.
    pub sync: Vec<Win32SyncHandle>,
    pub threads: Vec<Win32ThreadHandleObject>,
    /// Exit status a thread passed to `NtTerminateThread`, keyed by thread id,
    /// for `GetExitCodeThread` after it ended. Dropped with the last handle of
    /// the thread.
    pub thread_exit_codes: BTreeMap<u64, u32>,
    pub processes: Vec<Win32ProcessHandleObject>,
    pub jobs: Vec<Win32JobHandleObject>,
    pub keys: Vec<Win32KeyHandleObject>,
    pub obj_dirs: Vec<Win32ObjDirHandleObject>,
    pub symlinks: Vec<Win32SymlinkHandleObject>,
    pub dir_cursors: Vec<Win32DirEnumCursor>,
    pub dir_paths: Vec<(u64, String)>,
    /// Directory fds opened with `FILE_SYNCHRONOUS_IO_ALERT` or
    /// `FILE_SYNCHRONOUS_IO_NONALERT` (for `NtNotifyChangeDirectoryFile`).
    pub sync_dir_fds: Vec<u64>,
    pub afd_sockets: Vec<Win32AfdSocketObject>,
    pub nsi_handles: Vec<Win32NsiHandleObject>,
    pub write_watch_regions: Vec<(u64, u64)>,
    pub vmas: Win32VmaMap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindowsThreadRuntimeState {
    pub thread_id: u64,
    pub teb_address: u64,
    pub tls_values: [u64; WINDOWS_TLS_SLOT_COUNT],
}


impl WindowsThreadRuntimeState {
    pub const fn new(thread_id: u64, teb_address: u64) -> Self {
        Self {
            thread_id,
            teb_address,
            tls_values: [0; WINDOWS_TLS_SLOT_COUNT],
        }
    }
}
