//! `UserProcessState` construction, accessors, fork cloning, exec, and retire.
//!
//! - **Owner:** `kernel-ps` owns process-state initialization, handle fork
//!   pinning, exec replacement, and exhaustive cold retirement transfer.
//! - **Boundary:** `replace_for_exec` returns prior state so callers retire it
//!   only after activating the replacement MM; `set_capabilities` refuses escalation.
//! - **Lifecycle:** `new` -> active mutations/fork -> `replace_for_exec` /
//!   `retire_execution_state` (exhaustive destructuring).
//! - **Concurrency:** Serialized by `ProcessStateLock`; `fork_handle_pins`
//!   defers handle drops until the last concurrent fork releases its snapshot.
//! - **Failure:** Invalid bootstrap topology or fork-pin overflow panics with
//!   context rather than corrupting address-space or handle custody.
//! - **Forbidden:** No dropping live shared backing during execution, no
//!   silently swallowing new `UserMmState`/`UserProcessLocal` fields at retire.
//! - **Evidence:** `process-address-space-lifecycle`, `process_state::tests`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::convert::TryFrom;

use super::{
    DEFAULT_MAPPING_GAP, LinuxCapabilities, LinuxPosixPolicy, PROCESS_EXEC_PATH_CAPACITY,
    ProcessSecurityContext, UserMmState, UserProcessLocal, UserProcessState, Win32ProcessObjects,
    WindowsProcessRuntimeState, align_up, allocate_futex_namespace_id,
};
use crate::memory::paging::{self, ProcessAddressSpace};
use crate::user::handles::{HandleTable, KernelHandle};
use crate::user::linux::{
    LinuxMemoryMapState, LinuxProcessState, LinuxRuntimeProfile, LinuxSigAction,
    MAX_SIGNAL_NUMBER, SIG_IGN,
};
use crate::user::memlock::MemlockLedger;
use crate::user::vma_map::{UserVma, UserVmaKind, UserVmaMap};

impl UserProcessState {
    pub fn new(
        address_space: ProcessAddressSpace,
        linux_process_state: Option<LinuxProcessState>,
        linux_memory_map: Option<LinuxMemoryMapState>,
        linux_runtime_profile: Option<LinuxRuntimeProfile>,
        windows_runtime: Option<WindowsProcessRuntimeState>,
        logical_admin: bool,
        exec_path: &str,
    ) -> Self {
        let default_cursor = if let Some(state) = linux_process_state {
            align_up(state.mmap_next)
        } else if let Some(runtime) = windows_runtime {
            align_up(runtime.allocation_base_hint)
        } else {
            let highest_region_end = match address_space.highest_user_mapping_end() {
                Ok(end) => end.unwrap_or(paging::USER_SPACE_BASE),
                Err(err) => panic!(
                    "process_state::lifecycle: bootstrap address-space topology invalid for {exec_path:?}: {err:?}"
                ),
            };
            align_up(highest_region_end.saturating_add(DEFAULT_MAPPING_GAP))
        };

        let mut mm = Box::new(UserMmState {
            address_space,
            futex_namespace_id: allocate_futex_namespace_id(),
            linux_process_state,
            linux_memory_map,
            linux_runtime_profile,
            mapping_cursor: default_cursor,
            last_anonymous_start: None,
            shared_memfd_mappings: BTreeMap::new(),
            shared_region_mappings: BTreeMap::new(),
            device_buffer_mappings: BTreeMap::new(),
            pool_mappings: BTreeMap::new(),
            external_physical_mappings: BTreeMap::new(),
            memlock: MemlockLedger::new(),
            mapping_kmem: kernel_mm::api::kmem_charge::SharedMeter::new(
                kernel_mm::api::kmem_charge::Class::Vma,
            ),
            vmas: UserVmaMap::new(),
            mmap_next_initialized: false,
            mm_op_busy: false,
            mm_op_waiters: Vec::new(),
        });
        mm.address_space.set_mapping_meter(mm.mapping_kmem.clone());

        let security = ProcessSecurityContext::new(logical_admin);
        let mut local = Box::new(UserProcessLocal {
            linux_sigactions: [LinuxSigAction::default(); MAX_SIGNAL_NUMBER + 1],
            linux_posix: LinuxPosixPolicy::new(),
            windows_runtime,
            win32_objects: Win32ProcessObjects::default(),
            handles: HandleTable::new(),
            cwd: String::from("/"),
            fork_handle_pins: 0,
            deferred_fork_handle_drops: Vec::new(),
            security,
            exec_path: [0; PROCESS_EXEC_PATH_CAPACITY],
            exec_path_len: 0,
            start_ns: crate::arch::clock::monotonic_nanos(),
        });
        local.set_exec_path(exec_path);

        let mut state = Self { mm, local };
        state.sync_linux_mapping_cursor();
        state
    }

    pub fn address_space(&self) -> &ProcessAddressSpace {
        &self.mm.address_space
    }

    pub fn address_space_root(&self) -> u64 {
        self.mm.address_space.root_phys().as_u64()
    }

    /// Never-reused address-space generation used by private futex keys.
    pub const fn futex_namespace_id(&self) -> u64 {
        self.mm.futex_namespace_id
    }

    pub fn address_space_mut(&mut self) -> &mut ProcessAddressSpace {
        &mut self.mm.address_space
    }

    pub fn linux_process_state(&self) -> Option<&LinuxProcessState> {
        self.mm.linux_process_state.as_ref()
    }

    /// Immutable stack ownership is checked under the same state lock as a
    /// mapping/VMA publication, even when a service planned against an old MM.
    pub fn mapping_below_stack_guard(&self, start: u64, end: u64) -> bool {
        self.mm
            .linux_process_state
            .as_ref()
            .is_none_or(|state| state.mapping_below_stack_guard(start, end))
    }

    pub fn linux_memory_map(&self) -> Option<&LinuxMemoryMapState> {
        self.mm.linux_memory_map.as_ref()
    }

    pub fn linux_memory_map_mut(&mut self) -> Option<&mut LinuxMemoryMapState> {
        self.mm.linux_memory_map.as_mut()
    }

    pub fn linux_runtime_profile(&self) -> Option<&LinuxRuntimeProfile> {
        self.mm.linux_runtime_profile.as_ref()
    }

    pub fn address_space_and_linux_process_state_mut(
        &mut self,
    ) -> (&mut ProcessAddressSpace, &mut Option<LinuxProcessState>) {
        (&mut self.mm.address_space, &mut self.mm.linux_process_state)
    }

    pub fn vmas(&self) -> &UserVmaMap {
        &self.mm.vmas
    }

    pub fn vmas_mut(&mut self) -> &mut UserVmaMap {
        &mut self.mm.vmas
    }

    pub fn try_begin_mm_op(&mut self) -> bool {
        if self.mm.mm_op_busy {
            false
        } else {
            self.mm.mm_op_busy = true;
            true
        }
    }

    pub fn register_mm_op_waiter(&mut self, task_id: u64) {
        const MAX_MM_OP_WAITERS: usize = 256;
        if task_id != 0
            && !self.mm.mm_op_waiters.contains(&task_id)
            && self.mm.mm_op_waiters.len() < MAX_MM_OP_WAITERS
        {
            self.mm.mm_op_waiters.push(task_id);
        }
    }

    pub fn unregister_mm_op_waiter(&mut self, task_id: u64) {
        self.mm.mm_op_waiters.retain(|&id| id != task_id);
    }

    pub fn drain_mm_op_waiters(&mut self, out: &mut [u64; 16]) -> usize {
        let mut count = 0usize;
        while count < out.len() {
            let Some(tid) = self.mm.mm_op_waiters.pop() else {
                break;
            };
            out[count] = tid;
            count += 1;
        }
        count
    }

    pub fn finish_mm_op(&mut self) {
        self.mm.mm_op_busy = false;
    }

    pub fn ensure_mmap_layout_initialized(&mut self) {
        if self.mm.mmap_next_initialized {
            return;
        }
        self.mm.mmap_next_initialized = true;
        const MMAP_NEAR_ELF_RESERVE: u64 = 2 * 1024 * 1024 * 1024;
        if let Some(linux) = self.mm.linux_process_state.as_mut() {
            let limit = linux.brk_limit();
            if limit.saturating_sub(linux.brk_mapped_end) >= 4 * 1024 * 1024 * 1024 {
                linux.mmap_next = linux
                    .mmap_next
                    .max(linux.brk_mapped_end.saturating_add(MMAP_NEAR_ELF_RESERVE));
            }
            if linux.brk_start != 0 && linux.brk_mapped_end > linux.brk_start {
                self.mm.vmas.insert_in_gaps(UserVma {
                    start: linux.brk_start,
                    end: linux.brk_mapped_end,
                    prot: (rustos_user_abi::linux::PROT_READ | rustos_user_abi::linux::PROT_WRITE),
                    mmap_flags: (rustos_user_abi::linux::MAP_PRIVATE
                        | rustos_user_abi::linux::MAP_ANONYMOUS),
                    kind: UserVmaKind::Heap,
                });
            }
            self.mm.mapping_cursor = self.mm.mapping_cursor.max(linux.mmap_next);
        }
    }

    pub fn upsert_linux_heap_vma(&mut self) {
        self.mm.vmas.remove_where(|vma| vma.kind == UserVmaKind::Heap);
        if let Some(linux) = self.mm.linux_process_state
            && linux.brk_start != 0
            && linux.brk_mapped_end > linux.brk_start
        {
            self.mm.vmas.insert_in_gaps(UserVma {
                start: linux.brk_start,
                end: linux.brk_mapped_end,
                prot: (rustos_user_abi::linux::PROT_READ | rustos_user_abi::linux::PROT_WRITE),
                mmap_flags: (rustos_user_abi::linux::MAP_PRIVATE
                    | rustos_user_abi::linux::MAP_ANONYMOUS),
                kind: UserVmaKind::Heap,
            });
        }
    }

    /// Reuse page-table locality after a transient mapping is removed. The
    /// caller still performs its ordinary bounded next-fit and backing checks.
    pub fn vacant_anonymous_hint(&self) -> Option<u64> {
        self.mm.last_anonymous_start.filter(|&addr| !self.mm.vmas.contains_addr(addr))
    }

    pub fn note_automatic_anonymous_mapping(&mut self, start: u64) {
        self.mm.last_anonymous_start = Some(start);
    }

    pub fn advance_linux_mmap_next(&mut self, end: u64) {
        if let Some(linux) = self.mm.linux_process_state.as_mut() {
            linux.mmap_next = linux.mmap_next.max(end);
            self.mm.mapping_cursor = self.mm.mapping_cursor.max(linux.mmap_next);
        }
    }

    pub fn handles(&self) -> &HandleTable {
        &self.local.handles
    }

    pub fn handles_mut(&mut self) -> &mut HandleTable {
        &mut self.local.handles
    }

    pub fn cwd(&self) -> &str {
        self.local.cwd.as_str()
    }

    pub fn set_cwd(&mut self, cwd: String) {
        self.local.cwd = cwd;
    }

    pub fn linux_signal_action(&self, signal: u64) -> Option<LinuxSigAction> {
        let index = usize::try_from(signal).ok()?;
        self.local.linux_sigactions.get(index).copied()
    }

    pub fn windows_runtime(&self) -> Option<WindowsProcessRuntimeState> {
        self.local.windows_runtime
    }

    pub fn win32_objects(&self) -> &Win32ProcessObjects {
        &self.local.win32_objects
    }

    pub fn win32_objects_mut(&mut self) -> &mut Win32ProcessObjects {
        &mut self.local.win32_objects
    }

    pub fn set_linux_signal_action(&mut self, signal: u64, action: LinuxSigAction) -> Option<()> {
        let index = usize::try_from(signal).ok()?;
        *self.local.linux_sigactions.get_mut(index)? = action;
        Some(())
    }

    pub fn linux_posix(&self) -> &LinuxPosixPolicy {
        &self.local.linux_posix
    }

    pub fn linux_posix_mut(&mut self) -> &mut LinuxPosixPolicy {
        &mut self.local.linux_posix
    }

    pub fn inherit_linux_posix_group_from_parent(&mut self, parent_pid: u64) {
        if self.local.linux_posix.pgid == 0 {
            self.local.linux_posix.pgid = parent_pid;
        }
        if self.local.linux_posix.sid == 0 {
            self.local.linux_posix.sid = parent_pid;
        }
    }

    pub fn security(&self) -> ProcessSecurityContext {
        self.local.security
    }

    /// Monotonic creation time of the process in nanoseconds.
    pub fn start_ns(&self) -> u64 {
        self.local.start_ns
    }

    pub fn exec_path(&self) -> &str {
        self.local.exec_path()
    }

    /// Replaces the user (`group == false`) or group id triple of the process.
    pub fn set_ids(&mut self, group: bool, ids: [u32; 3]) {
        self.local.security.set_ids(group, ids);
    }

    /// One-way: there is deliberately no way to clear the flag.
    pub fn set_no_new_privs(&mut self) {
        self.local.security.no_new_privs = true;
    }

    pub fn set_dumpable(&mut self, dumpable: bool) {
        self.local.security.dumpable = dumpable;
    }

    /// Restrict per-process Linux capabilities without allowing escalation.
    pub fn set_capabilities(&mut self, next: LinuxCapabilities) -> bool {
        let Some(updated) = self.local.security.capabilities.restrict_to(next) else {
            return false;
        };
        self.local.security.capabilities = updated;
        true
    }

    /// Records `/proc/<pid>/oom_score_adj`; `None` when outside `-1000..=1000`.
    pub fn set_oom_score_adj(&mut self, value: i64) -> Option<()> {
        self.local.security.oom_score_adj = i16::try_from(value).ok().filter(|v| (-1000..=1000).contains(v))?;
        Some(())
    }

    /// Pin open-description reference drops while a concurrent `fork` acquires
    /// inherited references for the snapshotted child handle table.
    pub fn begin_fork_handle_pin(&mut self) {
        let Some(next_pins) = self.local.fork_handle_pins.checked_add(1) else {
            panic!(
                "process_state::lifecycle: fork handle pin count overflow for {:?}",
                self.local.exec_path()
            );
        };
        self.local.fork_handle_pins = next_pins;
    }

    pub fn end_fork_handle_pin(&mut self) -> Vec<KernelHandle> {
        self.local.fork_handle_pins = self.local.fork_handle_pins.saturating_sub(1);
        if self.local.fork_handle_pins == 0 {
            core::mem::take(&mut self.local.deferred_fork_handle_drops)
        } else {
            Vec::new()
        }
    }

    pub fn defer_handle_drop_if_pinned(&mut self, handle: KernelHandle) -> (KernelHandle, bool) {
        if self.local.fork_handle_pins > 0 {
            self.local.deferred_fork_handle_drops.push(handle.clone());
            (handle, false)
        } else {
            (handle, true)
        }
    }

    pub fn close_handle_respecting_fork_pin(&mut self, fd: u64) -> Option<(KernelHandle, bool)> {
        let handle = self.local.handles.close(fd)?;
        Some(self.defer_handle_drop_if_pinned(handle))
    }

    pub fn take_deferred_fork_handle_drops(&mut self) -> Vec<KernelHandle> {
        core::mem::take(&mut self.local.deferred_fork_handle_drops)
    }

    pub fn fork_clone(
        &self,
        address_space: ProcessAddressSpace,
        exec_path_override: Option<&str>,
    ) -> Self {
        let mut mm = Box::new(UserMmState {
            address_space,
            futex_namespace_id: allocate_futex_namespace_id(),
            linux_process_state: self.mm.linux_process_state,
            linux_memory_map: self.mm.linux_memory_map.clone(),
            linux_runtime_profile: self.mm.linux_runtime_profile.clone(),
            mapping_cursor: self.mm.mapping_cursor,
            last_anonymous_start: self.mm.last_anonymous_start,
            shared_memfd_mappings: self.mm.shared_memfd_mappings.clone(),
            shared_region_mappings: self.mm.shared_region_mappings.clone(),
            device_buffer_mappings: BTreeMap::new(),
            pool_mappings: BTreeMap::new(),
            external_physical_mappings: self.mm.external_physical_mappings.clone(),
            memlock: MemlockLedger::new(),
            // A fork child is billed when it is published, not when cloned.
            mapping_kmem: kernel_mm::api::kmem_charge::SharedMeter::new(
                kernel_mm::api::kmem_charge::Class::Vma,
            ),
            vmas: self.mm.vmas.clone(),
            mmap_next_initialized: self.mm.mmap_next_initialized,
            mm_op_busy: false,
            mm_op_waiters: Vec::new(),
        });
        mm.address_space.set_mapping_meter(mm.mapping_kmem.clone());
        let local = self.fork_clone_vfork_local(false, exec_path_override);
        Self { mm, local }
    }

    /// Clones only process-local metadata (handles, credentials, signal
    /// dispositions) for a `vfork` child that borrows the parent's `Mm`.
    pub fn fork_clone_vfork_local(
        &self,
        clear_sighand: bool,
        exec_path_override: Option<&str>,
    ) -> Box<UserProcessLocal> {
        let mut linux_sigactions = self.local.linux_sigactions;
        if clear_sighand {
            for action in &mut linux_sigactions {
                if action.handler != SIG_IGN {
                    *action = LinuxSigAction::default();
                }
            }
        }
        let mut local = Box::new(UserProcessLocal {
            linux_sigactions,
            linux_posix: self.local.linux_posix,
            windows_runtime: self.local.windows_runtime,
            win32_objects: self.local.win32_objects.clone(),
            handles: self.local.handles.clone(),
            cwd: self.local.cwd.clone(),
            fork_handle_pins: 0,
            deferred_fork_handle_drops: Vec::new(),
            security: self.local.security,
            exec_path: [0; PROCESS_EXEC_PATH_CAPACITY],
            exec_path_len: 0,
            start_ns: crate::arch::clock::monotonic_nanos(),
        });
        local.set_exec_path(exec_path_override.unwrap_or(self.exec_path()));
        local
    }

    pub fn set_mapping_cursor(&mut self, addr: u64) {
        self.mm.mapping_cursor = align_up(addr);
        self.sync_linux_mapping_cursor();
    }

    pub fn retire_execution_state(self) {
        // Destructure exhaustively: adding an owned field must decide its cold
        // retirement custody, not silently drop shared backing during execution.
        let UserMmState {
            address_space,
            futex_namespace_id,
            linux_process_state,
            linux_memory_map,
            linux_runtime_profile,
            mapping_cursor,
            last_anonymous_start: _,
            shared_memfd_mappings,
            shared_region_mappings,
            device_buffer_mappings,
            pool_mappings,
            external_physical_mappings,
            memlock,
            mapping_kmem,
            vmas,
            mmap_next_initialized: _,
            mm_op_busy: _,
            mm_op_waiters: _,
        } = *self.mm;
        let UserProcessLocal {
            linux_sigactions,
            linux_posix: _,
            windows_runtime,
            win32_objects,
            handles,
            cwd,
            fork_handle_pins,
            deferred_fork_handle_drops,
            security,
            exec_path,
            exec_path_len,
            start_ns,
        } = *self.local;
        address_space.into_retirement_owner().retire((
            futex_namespace_id,
            linux_process_state,
            linux_memory_map,
            linux_runtime_profile,
            vmas,
            linux_sigactions,
            windows_runtime,
            win32_objects,
            handles,
            cwd,
            fork_handle_pins,
            deferred_fork_handle_drops,
            security,
            mapping_cursor,
            shared_memfd_mappings,
            shared_region_mappings,
            device_buffer_mappings,
            pool_mappings,
            external_physical_mappings,
            memlock,
            mapping_kmem,
            exec_path,
            exec_path_len,
            start_ns,
        ));
    }

    pub fn replace_for_exec(
        &mut self,
        address_space: ProcessAddressSpace,
        linux_process_state: LinuxProcessState,
        linux_memory_map: LinuxMemoryMapState,
        linux_runtime_profile: LinuxRuntimeProfile,
        exec_path: &str,
        replacement_mapping_kmem: kernel_mm::api::kmem_charge::SharedMeter,
    ) -> (Vec<KernelHandle>, Self) {
        let (closed, fresh) = Self::replace_local_for_exec(
            &mut self.local,
            address_space,
            linux_process_state,
            linux_memory_map,
            linux_runtime_profile,
            exec_path,
            replacement_mapping_kmem,
        );

        // Return the old bundle so the exec coordinator can retain its MM and
        // other generation-owned state until the scheduler has activated the
        // new root/context. Dropping it before that publication can reclaim an
        // address space that is still current on the executing CPU.
        let old = core::mem::replace(self, fresh);
        (closed, old)
    }

    pub(crate) fn replace_local_for_exec(
        old_local: &mut UserProcessLocal,
        address_space: ProcessAddressSpace,
        linux_process_state: LinuxProcessState,
        linux_memory_map: LinuxMemoryMapState,
        linux_runtime_profile: LinuxRuntimeProfile,
        exec_path: &str,
        replacement_mapping_kmem: kernel_mm::api::kmem_charge::SharedMeter,
    ) -> (Vec<KernelHandle>, Self) {
        let preserved_ignored = old_local
            .linux_sigactions
            .map(|action| action.handler == SIG_IGN);
        let security = old_local.security.for_exec();
        let mut handles = core::mem::take(&mut old_local.handles);
        let mut closed = handles.close_cloexec();
        closed.append(&mut old_local.deferred_fork_handle_drops);

        let mut fresh = Self::new(
            address_space,
            Some(linux_process_state),
            Some(linux_memory_map),
            Some(linux_runtime_profile),
            None,
            security.logical_admin,
            exec_path,
        );
        fresh.local.handles = handles;
        if !old_local.cwd.is_empty() {
            fresh.local.cwd = core::mem::take(&mut old_local.cwd);
        }
        fresh.local.linux_posix = old_local.linux_posix;
        fresh.local.start_ns = old_local.start_ns;
        // The old meter remains in old_state until its root is reclaimed.
        fresh.mm.mapping_kmem = replacement_mapping_kmem;
        fresh
            .mm
            .address_space
            .set_mapping_meter(fresh.mm.mapping_kmem.clone());
        fresh.local.security = security;
        for (signal, ignored) in preserved_ignored
            .iter()
            .enumerate()
            .take(MAX_SIGNAL_NUMBER + 1)
            .skip(1)
        {
            if *ignored {
                fresh.local.linux_sigactions[signal] = old_local.linux_sigactions[signal];
            }
        }
        (closed, fresh)
    }

    fn sync_linux_mapping_cursor(&mut self) {
        if let Some(linux_process_state) = self.mm.linux_process_state.as_mut() {
            linux_process_state.mmap_next = self.mm.mapping_cursor;
        }
    }
}
