//! Per-process ABI, VMA backing, and descriptor-adjacent lifetime state.
//!
//! - **Owner:** `kernel-ps` owns kernel process substrate; service-owned policy
//!   enters only through validated plans.
//! - **Boundary:** Linux/Windows ABI state and remote backing tokens are valid
//!   only under the exact process generation.
//! - **Lifecycle:** Fork clones retained backing, unmap releases exact spans,
//!   and exec replaces state transactionally before old-state retirement.
//! - **Concurrency:** Mutation requires the process-state owner lock and never
//!   performs synchronous service IPC while partially changed.
//! - **Failure:** Partial map/exec/fork failure restores the prior state and
//!   releases staged holds exactly once.
//! - **Forbidden:** No descriptor close as backing release, stale process
//!   snapshot, or policy implementation in this substrate.
//! - **Evidence:** `memory-map` and `process-address-space-lifecycle`.
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicU64, Ordering};


use crate::memory::paging::ProcessAddressSpace;
use crate::user::handles::{HandleTable, KernelHandle};
pub use crate::user::win32_sync::{
    Win32IoCompletionPacket, Win32IoCompletionQueue, Win32SyncBody, Win32SyncHandle, Win32SyncObject,
};
use crate::user::linux::{
    LinuxMemoryMapState, LinuxProcessState, LinuxRuntimeProfile, LinuxSigAction, MAX_SIGNAL_NUMBER,
};
#[cfg(test)]
use crate::user::mapping_range::overlap_segment;
use crate::user::memlock::MemlockLedger;
#[cfg(test)]
use crate::user::vma_map::{UserVma, UserVmaKind};
use crate::user::vma_map::UserVmaMap;

const PAGE_SIZE: u64 = 4096;
static NEXT_FUTEX_NAMESPACE_ID: AtomicU64 = AtomicU64::new(1);
const DEFAULT_MAPPING_GAP: u64 = 16 * 1024 * 1024;
const PROCESS_EXEC_PATH_CAPACITY: usize = 192;
pub const WINDOWS_TLS_SLOT_COUNT: usize = 64;
pub const DEFAULT_DESKTOP_UID: u32 = rustos_user_abi::desktop_session::DESKTOP_SESSION_UID;
pub const DEFAULT_DESKTOP_GID: u32 = rustos_user_abi::desktop_session::DESKTOP_SESSION_GID;


mod lifecycle;
mod mappings;
mod security;
mod win32_objects;

use mappings::{DeviceBufferMapping, PoolMapping, SharedRegionMapping};
pub use mappings::{SharedFutexBackingKey, SharedMemfdMapping};
pub use security::{
    LINUX_DEFAULT_UMASK, LINUX_RLIMIT_COUNT, LinuxCapabilities, LinuxPosixPolicy,
    ProcessSecurityContext,
};
pub use win32_objects::{
    Win32AfdSocketObject, Win32DirEntrySnapshot, Win32DirEnumCursor, Win32JobHandleObject,
    Win32KeyHandleObject, Win32MappedView, Win32NsiHandleObject, Win32ObjDirHandleObject,
    Win32ProcessHandleObject, Win32ProcessObjects, Win32SectionObject, Win32SymlinkHandleObject,
    Win32ThreadHandleObject, Win32TokenHandleObject, Win32TokenKind, Win32TokenPrivileges,
    Win32VmaMap, WindowsLoadedModule, WindowsProcessRuntimeState, WindowsThreadRuntimeState,
};


pub struct UserMmState {
    pub(super) address_space: ProcessAddressSpace,
    pub(super) futex_namespace_id: u64,
    pub(super) linux_process_state: Option<LinuxProcessState>,
    pub(super) linux_memory_map: Option<LinuxMemoryMapState>,
    pub(super) linux_runtime_profile: Option<LinuxRuntimeProfile>,
    pub(super) mapping_cursor: u64,
    /// Last allocator-selected private anonymous start, never evidence of a gap.
    pub(super) last_anonymous_start: Option<u64>,
    pub(super) shared_memfd_mappings: BTreeMap<u64, SharedMemfdMapping>,
    pub(super) shared_region_mappings: BTreeMap<u64, SharedRegionMapping>,
    /// App DMA-BUF mappings. Not inherited by fork (the child has no PTEs for
    /// them and holds no custody); the child must import its own capability.
    pub(super) device_buffer_mappings: BTreeMap<u64, DeviceBufferMapping>,
    /// GPU pool mappings leased from the DVM. Not inherited by fork, like the
    /// DMA-BUF mappings. The hold is released after the unmap's TLB shootdown,
    /// or by retirement of this state.
    pub(super) pool_mappings: BTreeMap<u64, PoolMapping>,
    /// Fixed physical windows (scanout/GPU surfaces) mapped into this process.
    /// They have no shared region to hold, and the surface handle's own record
    /// dies with the fd, so this map is the only thing that keeps the PTEs
    /// visible to `unmap` as external backing after the fd is closed.
    /// Keyed by start virtual address, value is byte length.
    pub(super) external_physical_mappings: BTreeMap<u64, u64>,
    /// `mlock` ranges and the `mlockall(MCL_FUTURE)` request. Not inherited by
    /// fork (Linux clears `VM_LOCKED` in the child) and replaced by exec.
    pub(super) memlock: MemlockLedger,
    /// Bytes of the two mapping lists above, billed to the Job as
    /// `Class::Vma` once the process is published.
    pub(super) mapping_kmem: kernel_mm::api::kmem_charge::SharedMeter,
    pub(super) vmas: UserVmaMap,
    pub(super) mmap_next_initialized: bool,
    pub(super) mm_op_busy: bool,
    pub(super) mm_op_waiters: Vec<u64>,
}



pub struct UserProcessLocal {
    pub(super) linux_sigactions: [LinuxSigAction; MAX_SIGNAL_NUMBER + 1],
    pub(super) linux_posix: LinuxPosixPolicy,
    pub(super) windows_runtime: Option<WindowsProcessRuntimeState>,
    pub(super) win32_objects: Win32ProcessObjects,
    pub(super) handles: HandleTable,
    pub(super) cwd: String,
    pub(super) fork_handle_pins: usize,
    pub(super) deferred_fork_handle_drops: Vec<KernelHandle>,
    pub(super) security: ProcessSecurityContext,
    pub(super) exec_path: [u8; PROCESS_EXEC_PATH_CAPACITY],
    pub(super) exec_path_len: usize,
    /// Monotonic nanoseconds when the process was created. A fork child starts
    /// at its own creation; `exec` keeps the value (same process). Reported as
    /// `starttime` by procfs.
    pub(super) start_ns: u64,
}

impl UserProcessLocal {
    pub fn handles(&self) -> &HandleTable {
        &self.handles
    }

    pub fn handles_mut(&mut self) -> &mut HandleTable {
        &mut self.handles
    }

    pub fn cwd(&self) -> &str {
        self.cwd.as_str()
    }

    pub fn set_cwd(&mut self, cwd: String) {
        self.cwd = cwd;
    }

    pub fn linux_posix(&self) -> &LinuxPosixPolicy {
        &self.linux_posix
    }

    pub fn linux_posix_mut(&mut self) -> &mut LinuxPosixPolicy {
        &mut self.linux_posix
    }

    pub fn security(&self) -> ProcessSecurityContext {
        self.security
    }

    pub fn exec_path(&self) -> &str {
        core::str::from_utf8(&self.exec_path[..self.exec_path_len]).unwrap_or("")
    }

    pub(super) fn set_exec_path(&mut self, exec_path: &str) {
        self.exec_path.fill(0);
        self.exec_path_len = 0;
        for byte in exec_path.bytes() {
            if self.exec_path_len == self.exec_path.len() {
                break;
            }
            self.exec_path[self.exec_path_len] = match byte {
                b' '..=b'~' => byte,
                _ => b'?',
            };
            self.exec_path_len += 1;
        }
    }
}

pub struct UserProcessState {
    pub(super) mm: Box<UserMmState>,
    pub(super) local: Box<UserProcessLocal>,
}

/// Old process state captured across `exec` until post-switch retirement.
pub enum ExecOldState {
    /// Standard exec replaced an owned address space that must be retired.
    Owned(UserProcessState),
    /// `vfork` exec detached a child from the parent's shared `Mm`; the parent's
    /// address space remains live, so only child-local state is dropped.
    DetachedVfork(Box<UserProcessLocal>),
}

impl ExecOldState {
    pub fn retire_execution_state(self) {
        match self {
            Self::Owned(state) => state.retire_execution_state(),
            Self::DetachedVfork(local) => drop(local),
        }
    }
}

/// Shared execution-state container keyed by owner MM and any live `vfork`
/// children borrowing that MM under the same `ProcessStateLock`.
pub(crate) struct ProcessStateBundle {
    owner_pid: u64,
    mm: Option<Box<UserMmState>>,
    owner_local: Option<Box<UserProcessLocal>>,
    vfork_locals: BTreeMap<u64, Box<UserProcessLocal>>,
}

struct BundleRestoreGuard<'a> {
    bundle: &'a mut ProcessStateBundle,
    process_id: u64,
    state: ManuallyDrop<UserProcessState>,
}

impl Drop for BundleRestoreGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `state` is moved out exactly once on drop and restored to its
        // owning `mm` / `local` slots in `bundle`.
        let UserProcessState { mm, local } = unsafe { ManuallyDrop::take(&mut self.state) };
        self.bundle.restore_for_pid(self.process_id, mm, local);
    }
}

impl ProcessStateBundle {
    pub(crate) fn new(owner_pid: u64, state: UserProcessState) -> Self {
        Self {
            owner_pid,
            mm: Some(state.mm),
            owner_local: Some(state.local),
            vfork_locals: BTreeMap::new(),
        }
    }

    pub(crate) fn insert_vfork_local(&mut self, child_pid: u64, local: Box<UserProcessLocal>) {
        self.vfork_locals.insert(child_pid, local);
    }

    pub(crate) fn remove_vfork_local(&mut self, child_pid: u64) -> Option<Box<UserProcessLocal>> {
        self.vfork_locals.remove(&child_pid)
    }

    fn take_local_for_pid(&mut self, process_id: u64) -> Option<Box<UserProcessLocal>> {
        if process_id == self.owner_pid {
            self.owner_local.take()
        } else {
            self.remove_vfork_local(process_id)
        }
    }

    fn restore_for_pid(
        &mut self,
        process_id: u64,
        mm: Box<UserMmState>,
        local: Box<UserProcessLocal>,
    ) {
        self.mm = Some(mm);
        if process_id == self.owner_pid {
            self.owner_local = Some(local);
        } else {
            self.vfork_locals.insert(process_id, local);
        }
    }

    pub(crate) fn with_state_for_pid<R>(
        &mut self,
        process_id: u64,
        f: impl FnOnce(&mut UserProcessState) -> R,
    ) -> Option<R> {
        let mm = self.mm.take()?;
        let Some(local) = self.take_local_for_pid(process_id) else {
            self.mm = Some(mm);
            return None;
        };
        let mut guard = BundleRestoreGuard {
            bundle: self,
            process_id,
            state: ManuallyDrop::new(UserProcessState { mm, local }),
        };
        Some(f(&mut guard.state))
    }

    /// Reads the shared MM's mapping charge meter without taking `owner_local`.
    pub(crate) fn reserve_exec_mapping_kmem(
        &self,
        address_space: &ProcessAddressSpace,
    ) -> Option<kernel_mm::api::kmem_charge::SharedMeter> {
        self.mm
            .as_ref()?
            .mapping_kmem
            .try_peer(address_space.immutable_mapping_metadata_bytes() as u64)
    }
}


fn align_up(value: u64) -> u64 {
    value.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

fn allocate_futex_namespace_id() -> u64 {
    // ORDERING: the counter only allocates unique, never-reused identity; it
    // does not publish process or page-table contents.
    NEXT_FUTEX_NAMESPACE_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1).filter(|next| *next != 0)
        })
        .unwrap_or_else(|_| panic!("futex address-space identity exhausted"))
}


#[cfg(test)]
mod tests;
