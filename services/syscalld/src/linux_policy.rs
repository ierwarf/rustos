//! Linux application-ABI policy owned by `syscalld`.
//!
//! - **Owner:** `syscalld` owns the supported Linux process, memory, entropy,
//!   and identity policy subset; the kernel only transports and applies admitted
//!   mechanism requests.
//! - **Boundary:** Syscall numbers, flags, ranges, broker results, credentials,
//!   and process generations are untrusted until operation-specific admission.
//! - **Lifecycle:** Decode a versioned request, validate caller and state,
//!   construct an immutable plan, commit through the narrow broker, update
//!   service state only after success, then encode one bounded response.
//! - **Concurrency:** Policy state is serialized without holding its lock across
//!   a kernel broker call; address-space commits use generation-aware plans.
//! - **Failure:** Unsupported ABI, malformed flags, stale process identity,
//!   partial broker failure, and capacity exhaustion return explicit errno.
//! - **Forbidden:** No raw kernel pointer, PID-only authority, accept-by-default
//!   syscall fallback, or compatibility outside the documented modern ABI.
//! - **Evidence:** `linux-syscall-offload`, `mm-broker`, `process-lifecycle`,
//!   `entropy-readiness`, and `service-call-authority`.

use core::mem::{size_of, ManuallyDrop};

use rustos_user_abi::syscall::{
    LinuxSyscallOffloadRequest, LinuxSyscallOffloadResponse,
    RustosMmBrokerArgs, RustosMmConflictBrokerResult, RustosMmFdBrokerResult,
    RustosMmLayoutBrokerResult, RustosMmLibraryBindBrokerResult, RustosMmMapBrokerResult,
    MM_BROKER_ABI_VERSION,
    MM_BROKER_BIND_FLAG_DEMAND, MM_BROKER_FD_KIND_DEVICE, MM_BROKER_FD_KIND_DEVICE_BUFFER,
    MM_BROKER_FD_KIND_DISPLAY_SURFACE, MM_BROKER_FD_KIND_FILE, MM_BROKER_FD_KIND_MEMFD,
    MM_BROKER_FD_RIGHT_READ, MM_BROKER_FD_RIGHT_WRITE, MM_BROKER_FLAG_NO_STORAGE_WAIT,
    MM_BROKER_STATUS_NOT_RESIDENT,
    MM_BROKER_OP_BIND_LIBRARY, MM_BROKER_OP_PREPARE_RESIDENT,
    MM_BROKER_OP_DESCRIBE_FD, MM_BROKER_OP_MAP_ANON, MM_BROKER_OP_MAP_DEVICE_SHARED,
    MM_BROKER_OP_MAP_FILE_PRIVATE, MM_BROKER_OP_MAP_FILE_SHARED, MM_BROKER_OP_MAP_MEMFD_SHARED,
    MM_BROKER_OP_PROTECT, MM_BROKER_OP_QUERY_CONFLICT, MM_BROKER_OP_QUERY_LAYOUT,
    MM_BROKER_OP_UNMAP, PROC_BROKER_USER_SPACE_BASE, PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
    SYSCALL_OFFLOAD_PAYLOAD_CAPACITY, SYS_RUSTOS_MM_BROKER,
};
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

use crate::errno;
use crate::mm_table::{Acquire, MmTable};
use crate::mmap_policy::{
    library_bind_candidate, library_demand_candidate, parse_mmap_sharing, plan_mmap_with_write,
    MmapFdKind, MmapPlan, MmapPlanError, MAP_PRIVATE, MAP_SHARED, MAP_TYPE,
};
use crate::vma_policy::{next_fit_with_wrap, AddressRange, VmaEntry, VmaMap};

mod broker;
mod creds;
#[path = "file_map_transition.rs"]
mod file_map_transition;
mod mm_ops;
#[path = "mremap_policy.rs"]
mod mremap_policy;
#[cfg(test)]
mod tests;

use broker::*;
#[cfg(test)]
use creds::*;
pub use creds::{handle_fast_id_request, IdKind};
use file_map_transition::{drive_file_map, FileMapPreparation};
#[cfg(test)]
use file_map_transition::FILE_MAP_REPREPARE_LIMIT;
pub use mm_ops::{
    handle_brk, handle_file_map, handle_madvise, handle_mmap, handle_mprotect, handle_munmap,
};
#[cfg(test)]
use mm_ops::*;
pub use mremap_policy::handle_mremap;

/// `NotAccepted` as a handler status: refused before any side effect, always
/// safe to retry the same operation (see `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED`).
pub const NOT_ACCEPTED: i32 = rustos_user_abi::syscall::SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED;
const PAGE_SIZE: u64 = 4096;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MAP_DENYWRITE: u64 = 0x0800;
const MAP_EXECUTABLE: u64 = 0x1000;
const PROT_READ: u64 = 0x1;
const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;
const LINUX_USER_SPACE_BASE: u64 = PROC_BROKER_USER_SPACE_BASE;
const LINUX_USER_SPACE_END: u64 = PROC_BROKER_USER_SPACE_END_EXCLUSIVE;

/// Most VMA records one process may hold in this service. Records are not
/// merged when adjacent, so the bound is above Linux's `max_map_count`; it
/// exists so a hostile process cannot grow syscalld's heap without limit by
/// issuing many small distinct mappings or protection splits.
const MAX_VMA_RECORDS: usize = 262_144;
/// One mprotect can split at most the two boundary records.
const VMA_SPLIT_HEADROOM: usize = 2;


// A borrowed state leaves its tree slot allocated. Repeated MM requests must
// not remove/reallocate a B-tree node just to transfer exclusive ownership.
// Ownership across concurrent SHORT and SLOW requests is `mm_table`'s contract.
static MM_POLICY: Mutex<MmTable<MmPolicyState>> = Mutex::new(MmTable::new());

#[derive(Clone, Debug)]
struct MmPolicyState {
    brk_start: u64,
    brk_current: u64,
    brk_mapped_end: u64,
    mmap_next: u64,
    user_range_start: u64,
    user_range_end: u64,
    vmas: VmaMap<MmVma>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct MmVma {
    start: u64,
    end: u64,
    prot: u64,
    mmap_flags: u64,
    kind: MmVmaKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MmVmaKind {
    Heap,
    Anonymous,
    Reserved,
    FilePrivate,
    MemfdShared,
    DeviceShared,
}

impl AddressRange for MmVma {
    fn start(&self) -> u64 {
        self.start
    }

    fn end(&self) -> u64 {
        self.end
    }
}

impl VmaEntry for MmVma {
    fn set_start(&mut self, start: u64) {
        self.start = start;
    }

    fn set_end(&mut self, end: u64) {
        self.end = end;
    }
}

/// Exclusive ownership of one process's policy state for the span of a request.
///
/// The state is moved out of `MM_POLICY` (no copy of the VMA table) and moved
/// back into its retained slot when the lease drops, on success and error paths
/// alike. An occupied slot containing None is already borrowed. Handlers only
/// mutate the state after the kernel broker accepted the change, so the stored
/// state is always consistent with the live address space. The receive loop is
/// single threaded; an accidental second lease for an already borrowed slot
/// is refused rather than rebuilding competing state from the kernel layout.
/// The process a request mutates plus the kernel-issued ticket proving that
/// request is still live. Every MM broker call echoes the ticket; the kernel
/// refuses operations whose ticket is absent, stale, or another process's.
#[derive(Clone, Copy)]
struct MmTarget {
    pid: u64,
    ticket: u64,
    /// Absolute `CLOCK_MONOTONIC` end of the caller's budget; every broker wait
    /// on vfsd/storaged spends only what remains of it. Zero: no deadline (the
    /// SHORT receive-thread path, whose broker operations never wait on a peer).
    deadline_ns: u64,
    /// `MM_BROKER_FLAG_*` for map operations of this request.
    map_flags: u32,
}

impl MmTarget {
    /// Address-space requests carry the ticket in `arg3` (see
    /// `expand_mem_request`); a full-form request has none and is refused by
    /// the kernel rather than served unbound.
    fn of(request: &LinuxSyscallOffloadRequest) -> Self {
        Self { pid: request.pid, ticket: request.arg3, deadline_ns: 0, map_flags: 0 }
    }

    /// The same request on the SLOW lane: its waits end at the caller's deadline.
    fn bounded(self, deadline_ns: u64) -> Self {
        Self { deadline_ns, ..self }
    }

    /// COMMIT form: the map must not wait on storage (see
    /// `MM_BROKER_FLAG_NO_STORAGE_WAIT`).
    fn committing_without_storage_wait(self) -> Self {
        Self { map_flags: self.map_flags | MM_BROKER_FLAG_NO_STORAGE_WAIT, ..self }
    }
}

struct MmLease {
    pid: u64,
    state: ManuallyDrop<MmPolicyState>,
}

impl core::ops::Deref for MmLease {
    type Target = MmPolicyState;

    fn deref(&self) -> &MmPolicyState {
        &self.state
    }
}

impl core::ops::DerefMut for MmLease {
    fn deref_mut(&mut self) -> &mut MmPolicyState {
        &mut self.state
    }
}

impl Drop for MmLease {
    fn drop(&mut self) {
        // SAFETY: `Drop::drop` runs once and nothing accesses `self.state` afterwards.
        let state = unsafe { ManuallyDrop::take(&mut self.state) };
        save_mm_state(self.pid, state);
    }
}

fn copy_payload<T>(response: &mut LinuxSyscallOffloadResponse, value: &T) {
    let len = size_of::<T>();
    debug_assert!(len <= SYSCALL_OFFLOAD_PAYLOAD_CAPACITY);
    // SAFETY: `value` is a live `&T` and the view covers exactly `size_of::<T>()`
    // bytes of it, read-only for the copy below. Every caller passes a `repr(C)`
    // wire value without padding (utsname, rlimit, u64 addresses).
    let bytes = unsafe { core::slice::from_raw_parts((value as *const T).cast::<u8>(), len) };
    response.status = 0;
    response.payload_len = len as u32;
    response.payload[..len].copy_from_slice(bytes);
}


fn mm_state_for(target: MmTarget) -> Result<MmLease, i32> {
    let pid = target.pid;
    let acquired = MM_POLICY.lock().acquire(pid);
    match acquired {
        Acquire::Taken(state) => return Ok(MmLease { pid, state: ManuallyDrop::new(state) }),
        // NotAccepted: another request owns this process's state. No side
        // effect happened; the caller retries inside its own deadline.
        Acquire::Busy => return Err(NOT_ACCEPTED),
        Acquire::Fresh => {}
    }
    let mut layout = RustosMmLayoutBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_QUERY_LAYOUT,
        target_pid: pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        out_ptr: (&mut layout as *mut RustosMmLayoutBrokerResult) as u64,
        out_len: size_of::<RustosMmLayoutBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    if let Err(errno) = mm_broker_call(&args) {
        MM_POLICY.lock().abandon(pid);
        return Err(errno);
    }
    Ok(MmLease { pid, state: ManuallyDrop::new(mm_state_from_layout(layout)) })
}

const MMAP_NEAR_ELF_RESERVE: u64 = 2 * 1024 * 1024 * 1024;

fn mm_state_from_layout(layout: RustosMmLayoutBrokerResult) -> MmPolicyState {
    let user_range_start = if layout.user_range_start == 0 {
        PAGE_SIZE
    } else {
        layout.user_range_start.max(PAGE_SIZE)
    };
    let user_range_end = if layout.user_range_end == 0 {
        LINUX_USER_SPACE_END
    } else {
        layout.user_range_end
    };
    let mut mmap_next = layout.mmap_next.max(layout.brk_mapped_end).max(PAGE_SIZE);
    // Keep a 2 GiB near-image window open for V8 CodeRange JIT hints when the
    // process address space has ample headroom above brk_mapped_end.
    if user_range_end.saturating_sub(layout.brk_mapped_end) >= 4 * 1024 * 1024 * 1024 {
        mmap_next = mmap_next.max(layout.brk_mapped_end.saturating_add(MMAP_NEAR_ELF_RESERVE));
    }
    let mut state = MmPolicyState {
        brk_start: layout.brk_start,
        brk_current: layout.brk_current,
        brk_mapped_end: layout.brk_mapped_end,
        mmap_next,
        user_range_start,
        user_range_end,
        vmas: VmaMap::new(),
    };
    upsert_heap_vma(&mut state);
    state
}


fn save_mm_state(pid: u64, state: MmPolicyState) {
    // A process retired while this request owned its state discards it.
    MM_POLICY.lock().release(pid, state);
}

pub fn handle_process_fork_pid(child_pid: u64, parent_pid: u64) {
    if child_pid == 0 || parent_pid == 0 || child_pid == parent_pid {
        return;
    }
    creds::fork_creds(child_pid, parent_pid);
    MM_POLICY.lock().fork(parent_pid, child_pid);
}

pub fn handle_process_exec_pid(pid: u64) {
    // Credentials/umask survive exec; image-specific brk/VMA/guard state does not.
    MM_POLICY.lock().retire(pid);
}

pub fn handle_process_exit_pid(dead_pid: u64) {
    creds::remove_creds(dead_pid);
    MM_POLICY.lock().retire(dead_pid);
}

pub fn clear_process_policy() {
    creds::clear_creds();
    MM_POLICY.lock().clear();
}

fn upsert_heap_vma(state: &mut MmPolicyState) {
    if state.brk_start == 0 || state.brk_mapped_end <= state.brk_start {
        return;
    }
    remove_kind(state, MmVmaKind::Heap);
    // The heap never clobbers a record the kernel already owns inside its range.
    state.vmas.insert_in_gaps(MmVma {
        start: state.brk_start,
        end: state.brk_mapped_end,
        prot: PROT_READ | PROT_WRITE,
        mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
        kind: MmVmaKind::Heap,
    });
}

fn remove_kind(state: &mut MmPolicyState, kind: MmVmaKind) {
    state.vmas.remove_where(|vma| vma.kind == kind);
}

fn insert_vma(state: &mut MmPolicyState, vma: MmVma) {
    state.vmas.insert_replacing(vma);
}

fn range_is_covered(state: &MmPolicyState, start: u64, end: u64) -> bool {
    state.vmas.is_covered(start, end)
}

fn remove_vma_range(state: &mut MmPolicyState, start: u64, end: u64) {
    state.vmas.remove_range(start, end);
}

fn set_vma_prot(state: &mut MmPolicyState, start: u64, end: u64, prot: u64) {
    state.vmas.modify_range(start, end, |vma| {
        if vma.kind == MmVmaKind::Reserved && prot != 0 {
            vma.kind = MmVmaKind::Anonymous;
        }
        vma.prot = prot;
    });
}
