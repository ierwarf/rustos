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

use alloc::collections::btree_map::BTreeMap;
use core::mem::size_of;
use core::ops::Deref;

use rustos_user_abi::syscall::{
    identity_is_exact_sender, LinuxSyscallOffloadFastRequest,
    LinuxSyscallOffloadFastResponse, LinuxSyscallOffloadRequest, LinuxSyscallOffloadResponse,
    RustosMmBrokerArgs, RustosMmConflictBrokerResult, RustosMmFdBrokerResult,
    RustosMmLayoutBrokerResult, RustosMmLibraryBindBrokerResult, RustosMmMapBrokerResult,
    MM_BROKER_ABI_VERSION,
    MM_BROKER_BIND_FLAG_DEMAND, MM_BROKER_FD_KIND_DEVICE, MM_BROKER_FD_KIND_DEVICE_BUFFER,
    MM_BROKER_FD_KIND_DISPLAY_SURFACE, MM_BROKER_FD_KIND_FILE, MM_BROKER_FD_KIND_MEMFD,
    MM_BROKER_FD_RIGHT_READ, MM_BROKER_FD_RIGHT_WRITE, MM_BROKER_FLAG_NO_STORAGE_WAIT, MM_BROKER_STATUS_NOT_RESIDENT,
    MM_BROKER_OP_BIND_LIBRARY, MM_BROKER_OP_PREPARE_RESIDENT,
    MM_BROKER_OP_DESCRIBE_FD, MM_BROKER_OP_MAP_ANON, MM_BROKER_OP_MAP_DEVICE_SHARED,
    MM_BROKER_OP_MAP_FILE_PRIVATE, MM_BROKER_OP_MAP_FILE_SHARED, MM_BROKER_OP_MAP_MEMFD_SHARED,
    MM_BROKER_OP_PROTECT, MM_BROKER_OP_QUERY_CONFLICT, MM_BROKER_OP_QUERY_LAYOUT,
    MM_BROKER_OP_UNMAP, PROC_BROKER_USER_SPACE_BASE, PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
    SYSCALL_OFFLOAD_ABI_VERSION, SYSCALL_OFFLOAD_OP_LINUX_GETEGID,
    SYSCALL_OFFLOAD_OP_LINUX_GETEUID, SYSCALL_OFFLOAD_OP_LINUX_GETGID,
    SYSCALL_OFFLOAD_OP_LINUX_GETUID, SYSCALL_OFFLOAD_PAYLOAD_CAPACITY,
    SYS_RUSTOS_MM_BROKER,
};
use spin::Mutex;

use crate::errno;
use crate::mm_table::{Acquire, MmTable};
use crate::mmap_policy::{
    library_bind_candidate, library_demand_candidate, parse_mmap_sharing, plan_mmap_with_write, MmapFdKind, MmapPlan,
    MmapPlanError, MAP_PRIVATE, MAP_SHARED, MAP_TYPE,
};
use crate::vma_policy::{next_fit_with_wrap, AddressRange, VmaEntry, VmaMap};

#[path = "mremap_policy.rs"]
mod mremap_policy;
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
// Linux madvise constants used by the service-side policy subset.
const MADV_NORMAL: u64 = 0;
const MADV_RANDOM: u64 = 1;
const MADV_SEQUENTIAL: u64 = 2;
const MADV_WILLNEED: u64 = 3;
const MADV_DONTNEED: u64 = 4;
const MADV_FREE: u64 = 8;
const MADV_REMOVE: u64 = 9;
const MADV_DONTFORK: u64 = 10;
const MADV_DOFORK: u64 = 11;
const MADV_MERGEABLE: u64 = 12;
const MADV_UNMERGEABLE: u64 = 13;
const MADV_HUGEPAGE: u64 = 14;
const MADV_NOHUGEPAGE: u64 = 15;
const MADV_DONTDUMP: u64 = 16;
const MADV_DODUMP: u64 = 17;
const MADV_WIPEONFORK: u64 = 18;
const MADV_KEEPONFORK: u64 = 19;
const MADV_COLD: u64 = 20;
const MADV_PAGEOUT: u64 = 21;
const MADV_POPULATE_READ: u64 = 22;
const MADV_POPULATE_WRITE: u64 = 23;
const MADV_DONTNEED_LOCKED: u64 = 24;
/// Most VMA records one process may hold in this service. Records are not
/// merged when adjacent, so the bound is above Linux's `max_map_count`; it
/// exists so a hostile process cannot grow syscalld's heap without limit by
/// issuing many small distinct mappings or protection splits.
const MAX_VMA_RECORDS: usize = 262_144;
/// One mprotect can split at most the two boundary records.
const VMA_SPLIT_HEADROOM: usize = 2;

#[derive(Clone, Copy, Debug)]
struct LinuxPolicyState {
    credentials: Credentials,
    parent_pid: u64,
}

#[derive(Clone, Copy, Debug)]
struct Credentials {
    uid: u32,
    gid: u32,
    euid: u32,
    egid: u32,
}

#[derive(Clone, Copy, Debug)]
pub enum IdKind {
    Uid,
    Gid,
    Euid,
    Egid,
}

struct ProcessPolicyTable {
    map: BTreeMap<u64, LinuxPolicyState>,
    last_id: Option<(u64, Credentials)>,
}

impl ProcessPolicyTable {
    const fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            last_id: None,
        }
    }

    fn insert(&mut self, pid: u64, state: LinuxPolicyState) -> Option<LinuxPolicyState> {
        if self.last_id.is_some_and(|(cached, _)| cached == pid) {
            self.last_id = None;
        }
        self.map.insert(pid, state)
    }

    fn remove(&mut self, pid: &u64) -> Option<LinuxPolicyState> {
        if self.last_id.is_some_and(|(cached, _)| cached == *pid) {
            self.last_id = None;
        }
        self.map.remove(pid)
    }

    fn clear(&mut self) {
        self.last_id = None;
        self.map.clear();
    }
}

impl Deref for ProcessPolicyTable {
    type Target = BTreeMap<u64, LinuxPolicyState>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

static PROCESS_POLICY: Mutex<ProcessPolicyTable> = Mutex::new(ProcessPolicyTable::new());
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
    state: Option<MmPolicyState>,
}

impl core::ops::Deref for MmLease {
    type Target = MmPolicyState;

    fn deref(&self) -> &MmPolicyState {
        self.state.as_ref().expect("live mm lease")
    }
}

impl core::ops::DerefMut for MmLease {
    fn deref_mut(&mut self) -> &mut MmPolicyState {
        self.state.as_mut().expect("live mm lease")
    }
}

impl Drop for MmLease {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            save_mm_state(self.pid, state);
        }
    }
}

fn lookup_or_init_creds(
    policy: &mut ProcessPolicyTable,
    pid: u64,
    default_creds: impl FnOnce(&mut ProcessPolicyTable) -> Credentials,
) -> Credentials {
    if let Some((cached_pid, creds)) = policy.last_id {
        if cached_pid == pid {
            return creds;
        }
    }
    let creds = if let Some(state) = policy.map.get(&pid) {
        state.credentials
    } else {
        default_creds(policy)
    };
    policy.last_id = Some((pid, creds));
    creds
}

/// Fast path for compact ID getters (`getuid`/`getgid`/`geteuid`/`getegid`).
/// Operates directly on the 40-byte request and 32-byte response without
/// zero-filling full ~1 KiB offload frames.
pub fn handle_fast_id_request(
    request: &LinuxSyscallOffloadFastRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> LinuxSyscallOffloadFastResponse {
    let mut fast = LinuxSyscallOffloadFastResponse {
        version: SYSCALL_OFFLOAD_ABI_VERSION,
        op: request.op,
        ..LinuxSyscallOffloadFastResponse::default()
    };
    if request.version != SYSCALL_OFFLOAD_ABI_VERSION || request.reserved0 != 0 {
        fast.status = errno::EINVAL;
        return fast;
    }
    if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
        fast.status = errno::EACCES;
        return fast;
    }
    let kind = match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_GETUID => IdKind::Uid,
        SYSCALL_OFFLOAD_OP_LINUX_GETGID => IdKind::Gid,
        SYSCALL_OFFLOAD_OP_LINUX_GETEUID => IdKind::Euid,
        SYSCALL_OFFLOAD_OP_LINUX_GETEGID => IdKind::Egid,
        _ => {
            fast.status = errno::EINVAL;
            return fast;
        }
    };
    let mut policy = policy_db().lock();
    let creds = lookup_or_init_creds(&mut policy, request.pid, |db| {
        let state = LinuxPolicyState {
            credentials: Credentials {
                uid: request.uid,
                gid: request.gid,
                euid: request.euid,
                egid: request.egid,
            },
            parent_pid: 0,
        };
        let creds = state.credentials;
        db.map.insert(request.pid, state);
        creds
    });
    let value = match kind {
        IdKind::Uid => creds.uid,
        IdKind::Gid => creds.gid,
        IdKind::Euid => creds.euid,
        IdKind::Egid => creds.egid,
    };
    fast.payload_len = size_of::<u32>() as u32;
    fast.payload[..size_of::<u32>()].copy_from_slice(&value.to_le_bytes());
    fast
}

fn policy_db() -> &'static Mutex<ProcessPolicyTable> {
    &PROCESS_POLICY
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

pub fn handle_madvise(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let start = request.arg0;
    let user_len = request.arg1;
    let advice = request.flags;
    if start & (PAGE_SIZE - 1) != 0 {
        response.status = errno::EINVAL;
        return;
    }
    let Some(aligned) = align_up(user_len) else {
        response.status = errno::EINVAL;
        return;
    };
    if user_len != 0 && aligned == 0 {
        response.status = errno::EINVAL;
        return;
    }
    let Some(end) = start.checked_add(aligned) else {
        response.status = errno::EINVAL;
        return;
    };
    match advice {
        // Purely advisory paging/dump/THP hints: no semantic side effect on
        // mapping contents or fork behavior, so returning 0 on a valid user
        // range is honest.
        MADV_NORMAL
        | MADV_RANDOM
        | MADV_SEQUENTIAL
        | MADV_WILLNEED
        | MADV_HUGEPAGE
        | MADV_NOHUGEPAGE
        | MADV_DONTDUMP
        | MADV_DODUMP
        | MADV_COLD
        | MADV_PAGEOUT => {
            if end != start && end > LINUX_USER_SPACE_END {
                response.status = errno::ENOMEM;
                return;
            }
            response.status = 0;
            response.payload_len = 0;
        }
        // Kernel-compat queries whether `[start, end)` is covered by syscalld's
        // VMA map (including `MmVmaKind::Reserved` `PROT_NONE` cages that have
        // no Ring0 `pager_vma` entry) before failing `MADV_DONTNEED`/`MADV_FREE`
        // with `ENOMEM`.
        advice if advice == (MADV_DONTNEED | (1_u64 << 63)) => {
            let state = match mm_state_for(MmTarget::of(request)) {
                Ok(state) => state,
                Err(errno) => {
                    response.status = errno;
                    return;
                }
            };
            response.status = if range_is_covered(&state, start, end) {
                0
            } else {
                errno::ENOMEM
            };
            response.payload_len = 0;
        }
        // Handled directly in caller context (kernel-compat `mm_query_ops`)
        // because they mutate/fault caller page tables and check MemlockLedger.
        MADV_DONTNEED
        | MADV_DONTNEED_LOCKED
        | MADV_FREE
        | MADV_POPULATE_READ
        | MADV_POPULATE_WRITE => {
            response.status = errno::ENOSYS;
        }
        // Advices whose semantics cannot be silently faked (fork-inheritance
        // exclusions/wiping, shared hole punching, KSM) or unknown values.
        MADV_REMOVE
        | MADV_DONTFORK
        | MADV_DOFORK
        | MADV_MERGEABLE
        | MADV_UNMERGEABLE
        | MADV_WIPEONFORK
        | MADV_KEEPONFORK
        | _ => {
            response.status = errno::EINVAL;
        }
    }
}

pub fn handle_brk(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let mut state = match mm_state_for(MmTarget::of(request)) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };

    let requested = request.arg0;
    if requested == 0 {
        copy_payload(response, &state.brk_current);
        return;
    }
    if requested < state.brk_start {
        copy_payload(response, &state.brk_current);
        return;
    }

    let requested_end = align_up(requested).unwrap_or(u64::MAX);
    let brk_limit = state.user_range_end.saturating_sub(0x20_0000);
    if requested_end > brk_limit || requested_end > state.mmap_next {
        copy_payload(response, &state.brk_current);
        return;
    }

    if requested_end > state.brk_mapped_end {
        let delta = requested_end - state.brk_mapped_end;
        let overlaps_kernel = match query_conflict(MmTarget::of(request), state.brk_mapped_end, delta) {
            Ok(conflict) => conflict.is_some(),
            Err(_) => true,
        };
        if state.vmas.overlapping(state.brk_mapped_end, requested_end).next().is_some()
            || overlaps_kernel
        {
            copy_payload(response, &state.brk_current);
            return;
        }
        if broker_simple(
            MmTarget::of(request),
            MM_BROKER_OP_MAP_ANON,
            state.brk_mapped_end,
            delta,
            PROT_READ | PROT_WRITE,
            0,
            u64::MAX,
            0,
        )
        .is_err()
        {
            copy_payload(response, &state.brk_current);
            return;
        }
        state.brk_mapped_end = requested_end;
        state.brk_current = requested;
        upsert_heap_vma(&mut state);
    } else {
        // Pages above the new break are released, as in Linux: a later grow
        // must hand out fresh zero pages, never the previous heap contents
        // (glibc `calloc` relies on that for memory extended with `brk`).
        let target = MmTarget::of(request);
        let shrunk = shrink_brk_mapping(&mut state, requested_end, |start, end| {
            broker_simple(target, MM_BROKER_OP_UNMAP, start, end - start, 0, 0, u64::MAX, 0)
        });
        if shrunk.is_err() {
            copy_payload(response, &state.brk_current);
            return;
        }
        state.brk_current = requested;
    }
    copy_payload(response, &state.brk_current);
}

/// Releases `[new_end, brk_mapped_end)` through `revoke`; policy records and
/// `brk_mapped_end` change only after the revocation succeeded.
fn shrink_brk_mapping(
    state: &mut MmPolicyState,
    new_end: u64,
    revoke: impl FnOnce(u64, u64) -> Result<(), i32>,
) -> Result<(), i32> {
    if new_end >= state.brk_mapped_end {
        return Ok(());
    }
    let old_end = state.brk_mapped_end;
    unmap_range_with(state, new_end, old_end, revoke)?;
    state.brk_mapped_end = new_end;
    upsert_heap_vma(state);
    Ok(())
}

pub fn handle_mmap(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    handle_mmap_with(request, response, MmTarget::of(request));
}

/// One `mmap` attempt against a fixed request target (deadline and commit
/// flags included). SHORT requests use `MmTarget::of`; the SLOW file-map lane
/// uses `handle_file_map`, which owns the PREPARE/COMMIT sequence.
fn handle_mmap_with(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
    target: MmTarget,
) {
    let requested_addr = request.arg0;
    let len = request.arg1;
    let prot = request.mask as u64;
    let flags = request.flags & !(MAP_DENYWRITE | MAP_EXECUTABLE);
    let fd = request.dirfd;
    let offset = mmap_offset(request);
    if flags & MAP_ANONYMOUS == 0 && !offset.is_multiple_of(PAGE_SIZE) {
        response.status = errno::EINVAL;
        return;
    }

    let mut state = match mm_state_for(target) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let map_len = match validate_mmap_len(len) {
        Ok(len) => len,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    if let Err(errno) = validate_prot(prot) {
        response.status = errno;
        return;
    }
    // A MAP_FIXED replacement can split two boundary records and add one.
    if state.vmas.len().saturating_add(1 + VMA_SPLIT_HEADROOM) > MAX_VMA_RECORDS {
        response.status = errno::ENOMEM;
        return;
    }
    let fixed = flags & MAP_FIXED != 0;
    // MAP_FIXED_NOREPLACE: the address is mandatory like MAP_FIXED, but an
    // existing mapping in the range is an error (EEXIST), never replaced.
    // MAP_FIXED wins when both are given, as in Linux.
    let noreplace = !fixed && flags & MAP_FIXED_NOREPLACE != 0;
    let addr = if fixed || noreplace {
        if requested_addr == 0 || !requested_addr.is_multiple_of(PAGE_SIZE) {
            response.status = errno::EINVAL;
            return;
        }
        if noreplace {
            let Some(end) = requested_addr.checked_add(map_len) else {
                response.status = errno::EEXIST;
                return;
            };
            if state.vmas.overlapping(requested_addr, end).next().is_some() {
                response.status = errno::EEXIST;
                return;
            }
            match query_conflict(target, requested_addr, map_len) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    response.status = errno::EEXIST;
                    return;
                }
                Err(errno) => {
                    response.status = errno;
                    return;
                }
            }
        }
        requested_addr
    } else {
        match find_current_free_region(target, &state, requested_addr, map_len) {
            Ok(addr) => addr,
            Err(errno) => {
                response.status = errno;
                return;
            }
        }
    };
    if !mmap_range_below_ceiling(&state, addr, map_len) {
        response.status = errno::ENOMEM;
        return;
    }

    let anonymous = flags & MAP_ANONYMOUS != 0;
    let sharing = match parse_mmap_sharing(flags) {
        Ok(sharing) => sharing,
        Err(_) => {
            response.status = errno::EINVAL;
            return;
        }
    };
    let (fd_kind, fd_rights) = if !anonymous {
        let fd_info = match describe_fd(target, fd) {
            Ok(info) => info,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        (Some(mmap_fd_kind(fd_info.kind)), fd_info.rights)
    } else {
        (None, 0)
    };
    let plan = match plan_mmap_with_write(
        anonymous,
        sharing,
        prot == 0,
        prot & PROT_WRITE != 0,
        fd_kind,
    ) {
        Ok(plan) => plan,
        Err(MmapPlanError::AccessDenied) => {
            response.status = errno::EACCES;
            return;
        }
        Err(MmapPlanError::InvalidFlags | MmapPlanError::InvalidBacking) => {
            response.status = errno::EINVAL;
            return;
        }
    };
    if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0
        && !matches!(plan, MmapPlan::Anonymous | MmapPlan::FilePrivate) {
        response.status = errno::EACCES;
        return;
    }
    if matches!(plan, MmapPlan::FilePrivate | MmapPlan::FileShared | MmapPlan::MemfdShared)
        && (fd_rights & MM_BROKER_FD_RIGHT_READ == 0
            || (matches!(plan, MmapPlan::FileShared | MmapPlan::MemfdShared)
                && prot & PROT_WRITE != 0
                && fd_rights & MM_BROKER_FD_RIGHT_WRITE == 0))
    {
        response.status = errno::EACCES;
        return;
    }

    if fixed {
        if let Err(errno) = replace_fixed_range_after_prevalidation(
            target,
            &mut state,
            addr,
            addr + map_len,
            plan,
        ) {
            response.status = errno;
            return;
        }
    }

    let use_cursor = !fixed
        && !noreplace
        && !in_hint_window(&state, requested_addr);
    let (op, kind) = match plan {
        MmapPlan::Reserved => {
            insert_vma(
                &mut state,
                MmVma {
                    start: addr,
                    end: addr + map_len,
                    prot,
                    mmap_flags: flags,
                    kind: MmVmaKind::Reserved,
                },
            );
            if use_cursor {
                state.mmap_next = state.mmap_next.max(addr + map_len);
            }
            copy_payload(response, &addr);
            return;
        }
        MmapPlan::Anonymous => (MM_BROKER_OP_MAP_ANON, MmVmaKind::Anonymous),
        MmapPlan::FilePrivate => (MM_BROKER_OP_MAP_FILE_PRIVATE, MmVmaKind::FilePrivate),
        MmapPlan::FileShared => (MM_BROKER_OP_MAP_FILE_SHARED, MmVmaKind::MemfdShared),
        MmapPlan::MemfdShared => (MM_BROKER_OP_MAP_MEMFD_SHARED, MmVmaKind::MemfdShared),
        MmapPlan::DeviceShared => (MM_BROKER_OP_MAP_DEVICE_SHARED, MmVmaKind::DeviceShared),
    };

    if library_bind_candidate(plan, prot, offset) {
        // Advisory: the kernel binds this description to a sealed shared
        // library object only after vfsd attests its backing file, and the map
        // below aliases that object's frames. Any refusal or failure here is
        // "not eligible", never an mmap error; the eager copy path is exact.
        let demand_len = if library_demand_candidate(plan, prot, offset, map_len) {
            map_len
        } else {
            0
        };
        let _ = broker_bind_library(target, fd, demand_len);
    }

    match broker_map(target, op, addr, map_len, prot, flags, fd, offset) {
        Ok(mapped_addr) => {
            insert_vma(
                &mut state,
                MmVma {
                    start: mapped_addr,
                    end: mapped_addr.saturating_add(map_len),
                    prot,
                    mmap_flags: flags,
                    kind,
                },
            );
            if use_cursor {
                state.mmap_next = state.mmap_next.max(mapped_addr.saturating_add(map_len));
            }
            copy_payload(response, &mapped_addr);
        }
        Err(errno) => {
            response.status = errno;
        }
    }
}

fn mmap_fd_kind(kind: u16) -> MmapFdKind {
    match kind {
        MM_BROKER_FD_KIND_FILE => MmapFdKind::File,
        MM_BROKER_FD_KIND_MEMFD => MmapFdKind::Memfd,
        MM_BROKER_FD_KIND_DISPLAY_SURFACE => MmapFdKind::DisplaySurface,
        MM_BROKER_FD_KIND_DEVICE => MmapFdKind::Device,
        MM_BROKER_FD_KIND_DEVICE_BUFFER => MmapFdKind::DeviceBuffer,
        _ => MmapFdKind::Other,
    }
}

#[path = "file_map_transition.rs"]
mod file_map_transition;
use file_map_transition::{drive_file_map, FileMapPreparation};
#[cfg(test)]
use file_map_transition::FILE_MAP_REPREPARE_LIMIT;

/// SLOW-lane `mmap` of a descriptor: PREPARE, then COMMIT.
///
/// - PREPARE holds no process-policy lease: it attests the file with vfsd and
///   makes the library pages the mapping will alias resident, every wait bounded
///   by `deadline_ns`. It maps nothing, so abandoning it (caller timeout, exit,
///   exec) needs no undo: the residue is shared cache fill.
/// - COMMIT is the ordinary `mmap` under the process lease with
///   `MM_BROKER_FLAG_NO_STORAGE_WAIT`: it re-validates the descriptor, the
///   library binding, the lease ticket's process/MM generations and the
///   residency, and refuses with `MM_BROKER_STATUS_NOT_RESIDENT` before any
///   side effect when the range was evicted, which re-prepares.
/// - A mapping that cannot be prepared (not a bound library: eager private
///   copy, shared TmpFs backing, declined fill) commits with the waiting path.
///   That wait is on this executor, never the policy receive thread, but it
///   holds the process lease: see docs/ai/address-space-lifecycle-contract.md.
pub fn handle_file_map(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
    deadline_ns: u64,
) {
    let target = MmTarget::of(request).bounded(deadline_ns);
    let attempt = drive_file_map(
        deadline_ns,
        rustos_svc_runtime::syscall::monotonic_nanos,
        || prepare_file_map(target, request),
        |no_storage_wait| {
            let commit = if no_storage_wait { target.committing_without_storage_wait() } else { target };
            let mut attempt =
                LinuxSyscallOffloadResponse { op: request.op, ..LinuxSyscallOffloadResponse::default() };
            handle_mmap_with(request, &mut attempt, commit);
            attempt
        },
    );
    match attempt {
        Ok(done) => *response = done,
        Err(status) => response.status = status,
    }
}

/// A declined optimization is distinct from a failed broker operation.
fn prepare_file_map(target: MmTarget, request: &LinuxSyscallOffloadRequest) -> Result<FileMapPreparation, i32> {
    let flags = request.flags & !(MAP_DENYWRITE | MAP_EXECUTABLE);
    let prot = request.mask as u64;
    let offset = mmap_offset(request);
    if flags & MAP_ANONYMOUS != 0 || !offset.is_multiple_of(PAGE_SIZE) {
        return Ok(FileMapPreparation::NotPrepared);
    }
    // Leave ordinary request validation to COMMIT so its error precedence is
    // unchanged; these are only eligibility checks for the optimization.
    let Ok(map_len) = validate_mmap_len(request.arg1) else { return Ok(FileMapPreparation::NotPrepared) };
    if validate_prot(prot).is_err() { return Ok(FileMapPreparation::NotPrepared); }
    let Ok(sharing) = parse_mmap_sharing(flags) else { return Ok(FileMapPreparation::NotPrepared) };
    let fd_info = describe_fd(target, request.dirfd)?;
    if fd_info.rights & MM_BROKER_FD_RIGHT_READ == 0 {
        return Ok(FileMapPreparation::NotPrepared);
    }
    let Ok(plan) = plan_mmap_with_write(
        false,
        sharing,
        prot == 0,
        prot & PROT_WRITE != 0,
        Some(mmap_fd_kind(fd_info.kind)),
    ) else { return Ok(FileMapPreparation::NotPrepared) };
    if !library_bind_candidate(plan, prot, offset) {
        return Ok(FileMapPreparation::NotPrepared);
    }
    let demand_len = if library_demand_candidate(plan, prot, offset, map_len) { map_len } else { 0 };
    if !broker_bind_library(target, request.dirfd, demand_len)? {
        return Ok(FileMapPreparation::NotPrepared);
    }
    match broker_prepare_resident(target, request.dirfd, offset, map_len) {
        Ok(()) => Ok(FileMapPreparation::Prepared),
        Err(NOT_ACCEPTED) => Ok(FileMapPreparation::NotPrepared),
        Err(status) => Err(status),
    }
}

fn broker_prepare_resident(target: MmTarget, fd: u64, offset: u64, len: u64) -> Result<(), i32> {
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_PREPARE_RESIDENT,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        fd,
        offset,
        len,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)
}

pub fn handle_mprotect(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let start = request.arg0;
    let len = request.arg1;
    let prot = request.mask as u64;
    if start == 0 || !start.is_multiple_of(PAGE_SIZE) {
        response.status = errno::EINVAL;
        return;
    }
    let map_len = match validate_mmap_len(len) {
        Ok(len) => len,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    if let Err(errno) = validate_prot(prot) {
        response.status = errno;
        return;
    }
    let mut state = match mm_state_for(MmTarget::of(request)) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let end = match start.checked_add(map_len) {
        Some(end) => end,
        None => {
            response.status = errno::EINVAL;
            return;
        }
    };
    if state.vmas.len().saturating_add(VMA_SPLIT_HEADROOM) > MAX_VMA_RECORDS {
        response.status = errno::ENOMEM;
        return;
    }
    if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0
        && state.vmas.overlapping(start, end).any(|vma| {
            !matches!(vma.kind, MmVmaKind::Anonymous | MmVmaKind::Reserved | MmVmaKind::FilePrivate)
                || (vma.mmap_flags & MAP_TYPE) == MAP_SHARED
        }) {
        response.status = errno::EACCES;
        return;
    }
    if prot & PROT_WRITE != 0
        && state
            .vmas
            .overlapping(start, end)
            .any(|vma| vma.kind == MmVmaKind::FilePrivate && (vma.mmap_flags & MAP_TYPE) == MAP_SHARED)
    {
        response.status = errno::EACCES;
        return;
    }
    // A MAP_PRIVATE memfd view is admitted read-only and aliases the memfd
    // frames: adding PROT_WRITE would write through to the memfd, not copy.
    if prot & PROT_WRITE != 0
        && state
            .vmas
            .overlapping(start, end)
            .any(|vma| vma.kind == MmVmaKind::MemfdShared && (vma.mmap_flags & MAP_TYPE) == MAP_PRIVATE)
    {
        response.status = errno::EACCES;
        return;
    }
    if prot != 0 {
        for vma in state
            .vmas
            .overlapping(start, end)
            .filter(|vma| vma.kind == MmVmaKind::Reserved)
        {
            let seg_start = vma.start.max(start);
            let seg_end = vma.end.min(end);
            if let Err(errno) = broker_simple(
                MmTarget::of(request),
                MM_BROKER_OP_MAP_ANON,
                seg_start,
                seg_end - seg_start,
                prot,
                0,
                u64::MAX,
                0,
            ) {
                response.status = errno;
                return;
            }
        }
    }
    if !range_is_covered(&state, start, end) {
        // The range may have been mapped directly by the kernel (e.g. the main
        // ELF binary's PT_LOAD segments, possibly adjacent to tracked VMAs).
        // Materialized any Reserved sub-segments above first; now protect the
        // live page tables and synchronize any tracked VMA records on success.
        if let Err(errno) = broker_simple(
            MmTarget::of(request),
            MM_BROKER_OP_PROTECT,
            start,
            map_len,
            prot,
            0,
            u64::MAX,
            0,
        ) {
            response.status = errno;
            return;
        }
        set_vma_prot(&mut state, start, end, prot);
        response.status = 0;
        response.payload_len = 0;
        return;
    }

    // Only non-Reserved segments exist in Ring0's `pager_vma` table and page
    // tables: if `prot != 0`, any Reserved segments in `[start, end)` were
    // materialized by `MM_BROKER_OP_MAP_ANON` above (with `prot` already set),
    // and if `prot == 0`, Reserved segments are already inaccessible holes in
    // Ring0. Calling `MM_BROKER_OP_PROTECT` across a span that still contains
    // a `Reserved` hole would fail in Ring0 (`PagerVmaError::Stale` -> `EFAULT`)
    // because `pager_vma::rewrite_range` requires contiguous Ring0 VMA coverage.
    for vma in state
        .vmas
        .overlapping(start, end)
        .filter(|vma| vma.kind != MmVmaKind::Reserved)
    {
        let seg_start = vma.start.max(start);
        let seg_end = vma.end.min(end);
        if let Err(errno) = broker_simple(
            MmTarget::of(request),
            MM_BROKER_OP_PROTECT,
            seg_start,
            seg_end - seg_start,
            prot,
            0,
            u64::MAX,
            0,
        ) {
            response.status = errno;
            return;
        }
    }
    set_vma_prot(&mut state, start, end, prot);
    response.status = 0;
    response.payload_len = 0;
}

pub fn handle_munmap(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let start = request.arg0;
    let len = request.arg1;
    if start == 0 || !start.is_multiple_of(PAGE_SIZE) {
        response.status = errno::EINVAL;
        return;
    }
    let map_len = match validate_mmap_len(len) {
        Ok(len) => len,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let mut state = match mm_state_for(MmTarget::of(request)) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let end = match start.checked_add(map_len) {
        Some(end) => end,
        None => {
            response.status = errno::EINVAL;
            return;
        }
    };
    match unmap_populated_range(MmTarget::of(request), &mut state, start, end) {
        Ok(()) => {
            response.status = 0;
            response.payload_len = 0;
        }
        Err(errno) => response.status = errno,
    }
}

fn mm_state_for(target: MmTarget) -> Result<MmLease, i32> {
    let pid = target.pid;
    let acquired = MM_POLICY.lock().acquire(pid);
    match acquired {
        Acquire::Taken(state) => return Ok(MmLease { pid, state: Some(state) }),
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
    Ok(MmLease { pid, state: Some(mm_state_from_layout(layout)) })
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

fn mmap_range_below_ceiling(state: &MmPolicyState, addr: u64, len: u64) -> bool {
    addr.checked_add(len)
        .is_some_and(|end| end <= state.user_range_end)
}

fn save_mm_state(pid: u64, state: MmPolicyState) {
    // A process retired while this request owned its state discards it.
    MM_POLICY.lock().release(pid, state);
}

/// `demand_len` is the length of the large private mapping about to be made, or
/// zero when this mapping should only join an object that already exists.
fn broker_bind_library(target: MmTarget, fd: u64, demand_len: u64) -> Result<bool, i32> {
    let mut result = RustosMmLibraryBindBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_BIND_LIBRARY,
        flags: if demand_len != 0 { MM_BROKER_BIND_FLAG_DEMAND } else { 0 },
        len: demand_len,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        fd,
        out_ptr: (&mut result as *mut RustosMmLibraryBindBrokerResult) as u64,
        out_len: size_of::<RustosMmLibraryBindBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    Ok(result.bound != 0)
}

fn describe_fd(target: MmTarget, fd: u64) -> Result<RustosMmFdBrokerResult, i32> {
    let mut info = RustosMmFdBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_DESCRIBE_FD,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        fd,
        out_ptr: (&mut info as *mut RustosMmFdBrokerResult) as u64,
        out_len: size_of::<RustosMmFdBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
fn broker_simple(
    target: MmTarget,
    op: u16,
    addr: u64,
    len: u64,
    prot: u64,
    mmap_flags: u64,
    fd: u64,
    offset: u64,
) -> Result<(), i32> {
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        addr,
        len,
        prot,
        mmap_flags,
        fd,
        offset,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)
}

#[allow(clippy::too_many_arguments)]
fn broker_map(
    target: MmTarget,
    op: u16,
    addr: u64,
    len: u64,
    prot: u64,
    mmap_flags: u64,
    fd: u64,
    offset: u64,
) -> Result<u64, i32> {
    let mut result = RustosMmMapBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op,
        flags: target.map_flags,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        addr,
        len,
        prot,
        mmap_flags,
        fd,
        offset,
        out_ptr: (&mut result as *mut RustosMmMapBrokerResult) as u64,
        out_len: size_of::<RustosMmMapBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    Ok(result.addr)
}

fn unmap_populated_range(
    target: MmTarget,
    state: &mut MmPolicyState,
    start: u64,
    end: u64,
) -> Result<(), i32> {
    unmap_range_with(state, start, end, |start, end| {
        // One complete sparse/mixed interval, not one mutation per VMA.
        // Ring0 preflights every present leaf before removing any prefix.
        broker_simple(
            target,
            MM_BROKER_OP_UNMAP,
            start,
            end - start,
            0,
            0,
            u64::MAX,
            0,
        )
    })
}

fn unmap_range_with(
    state: &mut MmPolicyState,
    start: u64,
    end: u64,
    revoke: impl FnOnce(u64, u64) -> Result<(), i32>,
) -> Result<(), i32> {
    // Even a policy-table hole is valid munmap and may contain legacy leaves.
    // Commit policy removal only after the whole kernel transaction succeeds.
    crate::vma_policy::unmap_range_with(state, start, end, revoke, remove_vma_range)
}

fn replace_fixed_range_after_prevalidation(
    target: MmTarget,
    state: &mut MmPolicyState,
    start: u64,
    end: u64,
    _validated_plan: MmapPlan,
) -> Result<(), i32> {
    // `state` is the request's lease: a completed unmap that is followed by a
    // refused replacement mapping is stored as a hole when the lease drops.
    unmap_populated_range(target, state, start, end)
}

fn mm_broker_call(args: &RustosMmBrokerArgs) -> Result<(), i32> {
    // SAFETY: `args` is borrowed for the whole call, so the pointer stays valid and
    // aligned; the kernel copies the struct by value (read_current_user_struct)
    // and keeps no reference. Output pointers inside it are user addresses the
    // kernel validates, so a bad one yields an errno, not a fault.
    let ret = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_MM_BROKER,
            (args as *const RustosMmBrokerArgs) as u64,
        )
    };
    if ret < 0 { Err((-ret) as i32) } else { Ok(()) }
}

pub fn handle_process_fork_pid(child_pid: u64, parent_pid: u64) {
    if child_pid == 0 || parent_pid == 0 || child_pid == parent_pid {
        return;
    }
    {
        let mut policy = PROCESS_POLICY.lock();
        if let Some(mut parent) = policy.get(&parent_pid).copied() {
            parent.parent_pid = parent_pid;
            policy.insert(child_pid, parent);
        } else {
            policy.remove(&child_pid);
        }
    }
    MM_POLICY.lock().fork(parent_pid, child_pid);
}

pub fn handle_process_exec_pid(pid: u64) {
    // Credentials/umask survive exec; image-specific brk/VMA/guard state does not.
    MM_POLICY.lock().retire(pid);
}

pub fn handle_process_exit_pid(dead_pid: u64) {
    PROCESS_POLICY.lock().remove(&dead_pid);
    MM_POLICY.lock().retire(dead_pid);
}

pub fn clear_process_policy() {
    PROCESS_POLICY.lock().clear();
    MM_POLICY.lock().clear();
}

fn mmap_offset(request: &LinuxSyscallOffloadRequest) -> u64 {
    if request.path_len as usize >= size_of::<u64>() {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&request.path[..8]);
        u64::from_ne_bytes(bytes)
    } else {
        request.arg2
    }
}

fn validate_mmap_len(len: u64) -> Result<u64, i32> {
    if len == 0 {
        return Err(errno::EINVAL);
    }
    align_up(len).ok_or(errno::ENOMEM)
}

fn validate_prot(prot: u64) -> Result<(), i32> {
    let supported = PROT_READ | PROT_WRITE | PROT_EXEC;
    if prot & !supported != 0 {
        return Err(errno::EINVAL);
    }
    Ok(())
}

fn align_up(value: u64) -> Option<u64> {
    value
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value & !(PAGE_SIZE - 1))
}

fn query_conflict(target: MmTarget, address: u64, len: u64) -> Result<Option<(u64, u64)>, i32> {
    let mut result = RustosMmConflictBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_QUERY_CONFLICT,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        addr: address,
        len,
        out_ptr: (&mut result as *mut RustosMmConflictBrokerResult) as u64,
        out_len: size_of::<RustosMmConflictBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    if result.start == 0 && result.end == 0 {
        Ok(None)
    } else {
        Ok(Some((result.start, result.end)))
    }
}

fn in_hint_window(state: &MmPolicyState, requested: u64) -> bool {
    requested != 0
        && requested >= state.user_range_start.saturating_sub(MMAP_NEAR_ELF_RESERVE)
        && requested < state.user_range_end
}

fn free_region_bounds(state: &MmPolicyState, requested: u64) -> Result<(u64, u64), i32> {
    if in_hint_window(state, requested) {
        let lower_bound = align_up(state.user_range_start).ok_or(errno::ENOMEM)?;
        Ok((lower_bound, requested.max(lower_bound)))
    } else {
        let lower_bound =
            align_up(state.brk_mapped_end.max(state.user_range_start)).ok_or(errno::ENOMEM)?;
        Ok((lower_bound, state.mmap_next))
    }
}

fn find_current_free_region(target: MmTarget, state: &MmPolicyState, requested: u64, len: u64) -> Result<u64, i32> {
    choose_free_region_with_conflicts(state, requested, len, |address| {
        query_conflict(target, address, len)
    })
}

/// Policy remains here. Native queries report geometry only; they do not
/// reserve this selection or replace the installer's final overlap check.
fn choose_free_region_with_conflicts(
    state: &MmPolicyState,
    requested: u64,
    len: u64,
    mut query: impl FnMut(u64) -> Result<Option<(u64, u64)>, i32>,
) -> Result<u64, i32> {
    let (lower_bound, hint) = free_region_bounds(state, requested)?;
    let first = next_fit_with_wrap(
        &state.vmas,
        lower_bound,
        state.user_range_end,
        hint,
        len,
        PAGE_SIZE,
    )
    .ok_or(errno::ENOMEM)?;
    let mut candidate = first;
    let mut wrapped = false;
    loop {
        let Some((start, end)) = query(candidate)? else { return Ok(candidate); };
        let limit = candidate.checked_add(len).ok_or(errno::ENOMEM)?;
        if start >= end || end <= candidate || start >= limit
            || !start.is_multiple_of(PAGE_SIZE) || !end.is_multiple_of(PAGE_SIZE)
        { return Err(errno::EIO); }
        let next = next_fit_with_wrap(
            &state.vmas,
            lower_bound,
            state.user_range_end,
            end,
            len,
            PAGE_SIZE,
        )
        .ok_or(errno::ENOMEM)?;
        if next <= candidate {
            if wrapped { return Err(errno::ENOMEM); }
            wrapped = true;
        }
        if wrapped && next >= first { return Err(errno::ENOMEM); }
        candidate = next;
    }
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

#[cfg(test)]
mod tests {
    fn find_free_region(state: &MmPolicyState, requested: u64, len: u64) -> Result<u64, i32> {
        let (lower_bound, hint) = free_region_bounds(state, requested)?;
        next_fit_with_wrap(
            &state.vmas,
            lower_bound,
            state.user_range_end,
            hint,
            len,
            PAGE_SIZE,
        )
        .ok_or(errno::ENOMEM)
    }

    use alloc::vec;
    use alloc::vec::Vec;

    fn reserved_segments(state: &MmPolicyState, start: u64, end: u64) -> Vec<(u64, u64)> {
        state
            .vmas
            .overlapping(start, end)
            .filter(|vma| vma.kind == MmVmaKind::Reserved)
            .map(|vma| (vma.start.max(start), vma.end.min(end)))
            .collect()
    }

    fn nonreserved_segments(state: &MmPolicyState, start: u64, end: u64) -> Vec<(u64, u64)> {
        state
            .vmas
            .overlapping(start, end)
            .filter(|vma| vma.kind != MmVmaKind::Reserved)
            .map(|vma| (vma.start.max(start), vma.end.min(end)))
            .collect()
    }

    use super::*;

    fn vma_map(vmas: Vec<MmVma>) -> VmaMap<MmVma> {
        let mut map = VmaMap::new();
        for vma in vmas {
            map.insert_replacing(vma);
        }
        map
    }

    fn commit_status(status: i32) -> LinuxSyscallOffloadResponse {
        LinuxSyscallOffloadResponse { status, ..LinuxSyscallOffloadResponse::default() }
    }

    #[test]
    fn file_map_commits_without_waiting_after_a_successful_prepare() {
        let mut modes = alloc::vec::Vec::new();
        let done = drive_file_map(1_000, || 10, || Ok(FileMapPreparation::Prepared), |no_wait| {
            modes.push(no_wait);
            commit_status(0)
        })
        .unwrap();
        assert_eq!((done.status, modes.as_slice()), (0, &[true][..]));
    }

    #[test]
    fn file_map_without_a_prepared_range_commits_with_the_waiting_path_once() {
        let mut modes = alloc::vec::Vec::new();
        let done = drive_file_map(1_000, || 10, || Ok(FileMapPreparation::NotPrepared), |no_wait| {
            modes.push(no_wait);
            commit_status(0)
        })
        .unwrap();
        assert_eq!((done.status, modes.as_slice()), (0, &[false][..]));
    }

    #[test]
    fn a_range_evicted_after_prepare_is_re_prepared_a_bounded_number_of_times() {
        let mut prepares = 0;
        let mut modes = alloc::vec::Vec::new();
        let done = drive_file_map(
            1_000,
            || 10,
            || {
                prepares += 1;
                Ok(FileMapPreparation::Prepared)
            },
            |no_wait| {
                modes.push(no_wait);
                // The no-wait commit keeps finding the range evicted; the
                // waiting commit finally serves it.
                if no_wait { commit_status(MM_BROKER_STATUS_NOT_RESIDENT) } else { commit_status(0) }
            },
        )
        .unwrap();
        assert_eq!(done.status, 0);
        // One initial prepare plus a bounded re-prepare, then the waiting path.
        assert_eq!(prepares, FILE_MAP_REPREPARE_LIMIT);
        assert_eq!(modes.last(), Some(&false));
        assert!(modes.len() <= FILE_MAP_REPREPARE_LIMIT + 1);
    }

    #[test]
    fn a_spent_caller_budget_stops_the_file_map_before_the_next_attempt() {
        let mut clock = [10_u64, 10, 1_000].into_iter();
        let mut commits = 0;
        let outcome = drive_file_map(
            1_000,
            || clock.next().unwrap(),
            || Ok(FileMapPreparation::Prepared),
            |_| {
                commits += 1;
                commit_status(MM_BROKER_STATUS_NOT_RESIDENT)
            },
        );
        assert_eq!(outcome.err(), Some(errno::ETIMEDOUT));
        assert_eq!(commits, 1, "no further commit starts after the deadline");
    }

    #[test]
    fn file_map_prepare_failure_never_commits_or_retries() {
        let mut commits = 0;
        let result = drive_file_map(1_000, || 10, || Err(errno::ETIMEDOUT), |_| {
            commits += 1;
            commit_status(0)
        });
        assert_eq!(result.err(), Some(errno::ETIMEDOUT));
        assert_eq!(commits, 0);
    }

    #[test]
    fn failed_reprepare_after_eviction_does_not_fall_back_to_waiting_commit() {
        let mut prepares = 0;
        let mut commits = 0;
        let result = drive_file_map(1_000, || 10, || {
            prepares += 1;
            if prepares == 1 { Ok(FileMapPreparation::Prepared) } else { Err(errno::ETIMEDOUT) }
        }, |no_wait| {
            assert!(no_wait);
            commits += 1;
            commit_status(MM_BROKER_STATUS_NOT_RESIDENT)
        });
        assert_eq!(result.err(), Some(errno::ETIMEDOUT));
        assert_eq!((prepares, commits), (2, 1));
    }

    #[test]
    fn expiration_during_prepare_prevents_commit() {
        let mut clock = [10, 1_000].into_iter();
        let result = drive_file_map(1_000, || clock.next().unwrap(),
            || Ok(FileMapPreparation::Prepared), |_| panic!("must not commit"));
        assert_eq!(result.err(), Some(errno::ETIMEDOUT));
    }

    #[test]
    fn expired_file_map_never_starts_prepare() {
        let mut prepares = 0;
        let result = drive_file_map(1_000, || 1_000, || {
            prepares += 1;
            Ok(FileMapPreparation::Prepared)
        }, |_| panic!("must not commit"));
        assert_eq!(result.err(), Some(errno::ETIMEDOUT));
        assert_eq!(prepares, 0);
    }

    #[test]
    fn a_commit_refusal_other_than_not_resident_is_final() {
        let mut commits = 0;
        let done = drive_file_map(1_000, || 10, || Ok(FileMapPreparation::Prepared), |_| {
            commits += 1;
            commit_status(NOT_ACCEPTED)
        })
        .unwrap();
        assert_eq!((done.status, commits), (NOT_ACCEPTED, 1));
    }

    fn seed_mm_state(pid: u64, state: MmPolicyState) {
        MM_POLICY.lock().seed(pid, state);
    }

    fn spans(state: &MmPolicyState) -> Vec<(u64, u64)> {
        state.vmas.iter().map(|vma| (vma.start, vma.end)).collect()
    }

    #[test]
    fn exec_discards_cached_high_guard_before_fixed_and_nonfixed_mmap() {
        let pid = u64::MAX - 17;
        let old_guard = LINUX_USER_SPACE_END - 128 * 1024 * 1024;
        let new_guard = LINUX_USER_SPACE_END - 256 * 1024 * 1024;
        let layout = |ceiling| RustosMmLayoutBrokerResult {
            brk_start: LINUX_USER_SPACE_BASE + 4096,
            brk_current: LINUX_USER_SPACE_BASE + 4096,
            brk_mapped_end: LINUX_USER_SPACE_BASE + 4096,
            mmap_next: LINUX_USER_SPACE_BASE + 0x20_0000,
            user_range_start: LINUX_USER_SPACE_BASE,
            user_range_end: ceiling,
        };
        seed_mm_state(pid, mm_state_from_layout(layout(old_guard)));
        assert!(mmap_range_below_ceiling(
            MM_POLICY.lock().resident_ref(pid).unwrap(),
            new_guard,
            PAGE_SIZE
        ));
        handle_process_exec_pid(pid);
        assert!(!MM_POLICY.lock().contains(pid));
        // The next request rebuilds from the replacement MM's broker layout.
        let fresh = mm_state_from_layout(layout(new_guard));
        assert!(!mmap_range_below_ceiling(&fresh, new_guard, PAGE_SIZE));
        let selected = find_free_region(&fresh, new_guard, PAGE_SIZE).unwrap();
        assert!(selected < new_guard);
        assert!(mmap_range_below_ceiling(&fresh, selected, PAGE_SIZE));
        // Behavioral test of the shared lifecycle dispatcher (replaces brittle
        // `include_str!("main.rs")` substring anchor).
        seed_mm_state(pid, mm_state_from_layout(layout(old_guard)));
        crate::dispatch_lifecycle_event(&rustos_user_abi::syscall::LifecycleEventWire {
            event: rustos_user_abi::syscall::LIFECYCLE_EVENT_EXEC,
            pid,
            ..rustos_user_abi::syscall::LifecycleEventWire::default()
        });
        assert!(!MM_POLICY.lock().contains(pid));
    }

    #[test]
    fn mm_policy_splits_and_removes_vmas() {
        let mut state = MmPolicyState {
            brk_start: 0,
            brk_current: 0,
            brk_mapped_end: 0,
            mmap_next: 0x4000,
            user_range_start: 0x1000,
            user_range_end: 0x20_0000,
            vmas: vma_map(vec![MmVma {
                start: 0x4000,
                end: 0x9000,
                prot: PROT_READ | PROT_WRITE,
                mmap_flags: MAP_PRIVATE,
                kind: MmVmaKind::Anonymous,
            }]),
        };

        remove_vma_range(&mut state, 0x5000, 0x7000);
        assert_eq!(spans(&state), vec![(0x4000, 0x5000), (0x7000, 0x9000)]);
        assert!(!range_is_covered(&state, 0x4000, 0x9000));
    }

    #[test]
    fn mm_policy_reserved_mprotect_populates_state() {
        let mut state = MmPolicyState {
            brk_start: 0,
            brk_current: 0,
            brk_mapped_end: 0,
            mmap_next: 0x4000,
            user_range_start: 0x1000,
            user_range_end: 0x20_0000,
            vmas: vma_map(vec![MmVma {
                start: 0x4000,
                end: 0x8000,
                prot: 0,
                mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
                kind: MmVmaKind::Reserved,
            }]),
        };

        assert_eq!(
            reserved_segments(&state, 0x5000, 0x7000),
            vec![(0x5000, 0x7000)]
        );
        set_vma_prot(&mut state, 0x5000, 0x7000, PROT_READ);
        assert_eq!(state.vmas.len(), 3);
        let mid = state.vmas.iter().nth(1).unwrap();
        assert_eq!(mid.kind, MmVmaKind::Anonymous);
        assert_eq!(mid.prot, PROT_READ);
    }

    #[test]
    fn mm_policy_protect_none_targets_only_populated_vmas() {
        let state = MmPolicyState {
            brk_start: 0,
            brk_current: 0,
            brk_mapped_end: 0,
            mmap_next: 0x4000,
            user_range_start: 0x1000,
            user_range_end: 0x20_0000,
            vmas: vma_map(vec![
                MmVma {
                    start: 0x4000,
                    end: 0x6000,
                    prot: PROT_READ,
                    mmap_flags: MAP_PRIVATE,
                    kind: MmVmaKind::Anonymous,
                },
                MmVma {
                    start: 0x6000,
                    end: 0x8000,
                    prot: 0,
                    mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
                    kind: MmVmaKind::Reserved,
                },
            ]),
        };

        assert_eq!(
            nonreserved_segments(&state, 0x4000, 0x8000),
            vec![(0x4000, 0x6000)]
        );
    }

    #[test]
    fn lease_returns_state_on_every_exit_including_a_completed_fixed_hole() {
        let pid = u64::MAX - 23;
        let mut seed = mm_state_from_layout(RustosMmLayoutBrokerResult {
            brk_start: 0,
            brk_current: 0,
            brk_mapped_end: 0,
            mmap_next: 0x4000,
            user_range_start: 0x1000,
            user_range_end: 0x20_0000,
        });
        insert_vma(
            &mut seed,
            MmVma {
                start: 0x4000,
                end: 0x6000,
                prot: PROT_READ,
                mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
                kind: MmVmaKind::Anonymous,
            },
        );
        seed_mm_state(pid, seed);
        {
            let mut lease = mm_state_for(MmTarget { pid, ticket: 1, deadline_ns: 0, map_flags: 0 }).unwrap();
            assert!(
                MM_POLICY.lock().is_borrowed(pid),
                "state moves while its index slot stays allocated"
            );
            assert!(matches!(
                mm_state_for(MmTarget { pid, ticket: 1, deadline_ns: 0, map_flags: 0 }),
                Err(NOT_ACCEPTED)
            ));
            // A fixed unmap completed, then the replacement map was refused.
            let result: Result<(), i32> =
                unmap_range_with(&mut lease, 0x4000, 0x6000, |_, _| Ok(()));
            assert_eq!(result, Ok(()));
        }
        let lease = mm_state_for(MmTarget { pid, ticket: 1, deadline_ns: 0, map_flags: 0 }).unwrap();
        assert!(lease.vmas.is_empty(), "the hole was persisted by the lease");
        drop(lease);
        handle_process_exit_pid(pid);
    }

    #[test]
    fn brk_shrink_releases_pages_above_the_new_break_only_on_success() {
        let base = LINUX_USER_SPACE_BASE + 0x10_0000;
        let mut state = mm_state_from_layout(RustosMmLayoutBrokerResult {
            brk_start: base,
            brk_current: base + 0x4000,
            brk_mapped_end: base + 0x4000,
            mmap_next: base + 0x20_0000,
            user_range_start: LINUX_USER_SPACE_BASE,
            user_range_end: LINUX_USER_SPACE_END,
        });
        assert_eq!(spans(&state), [(base, base + 0x4000)]);
        let mut revoked = None;
        assert_eq!(
            shrink_brk_mapping(&mut state, base + 0x2000, |start, end| {
                revoked = Some((start, end));
                Err(errno::ENOMEM)
            }),
            Err(errno::ENOMEM)
        );
        assert_eq!(revoked, Some((base + 0x2000, base + 0x4000)));
        assert_eq!(state.brk_mapped_end, base + 0x4000, "a refusal keeps the mapping");
        assert_eq!(spans(&state), [(base, base + 0x4000)]);
        assert_eq!(shrink_brk_mapping(&mut state, base + 0x2000, |_, _| Ok(())), Ok(()));
        assert_eq!(state.brk_mapped_end, base + 0x2000);
        assert_eq!(spans(&state), [(base, base + 0x2000)]);
        // Growing or keeping the break never reaches the broker.
        assert_eq!(
            shrink_brk_mapping(&mut state, base + 0x2000, |_, _| Err(errno::EIO)),
            Ok(())
        );
    }

    #[test]
    fn madvise_policy_validates_arguments_and_distinguishes_advices() {
        let mut resp = LinuxSyscallOffloadResponse::default();
        let req = |arg0, arg1, flags| LinuxSyscallOffloadRequest {
            arg0,
            arg1,
            flags,
            ..LinuxSyscallOffloadRequest::default()
        };

        // Unaligned start is EINVAL even when length is 0.
        handle_madvise(&req(0x1001, 0, MADV_NORMAL), &mut resp);
        assert_eq!(resp.status, errno::EINVAL);
        handle_madvise(&req(0x1001, PAGE_SIZE, MADV_NORMAL), &mut resp);
        assert_eq!(resp.status, errno::EINVAL);

        // Overflowing length or end is EINVAL.
        handle_madvise(&req(0x2000, u64::MAX, MADV_NORMAL), &mut resp);
        assert_eq!(resp.status, errno::EINVAL);
        handle_madvise(&req(u64::MAX - PAGE_SIZE + 1, PAGE_SIZE, MADV_NORMAL), &mut resp);
        assert_eq!(resp.status, errno::EINVAL);

        // Valid advisory hints succeed on valid user ranges and ENOMEM past ceiling.
        for advice in [
            MADV_NORMAL,
            MADV_RANDOM,
            MADV_SEQUENTIAL,
            MADV_WILLNEED,
            MADV_HUGEPAGE,
            MADV_NOHUGEPAGE,
            MADV_DONTDUMP,
            MADV_DODUMP,
            MADV_COLD,
            MADV_PAGEOUT,
        ] {
            handle_madvise(&req(LINUX_USER_SPACE_BASE, PAGE_SIZE, advice), &mut resp);
            assert_eq!(resp.status, 0);
            handle_madvise(&req(LINUX_USER_SPACE_END, PAGE_SIZE, advice), &mut resp);
            assert_eq!(resp.status, errno::ENOMEM);
            handle_madvise(&req(LINUX_USER_SPACE_END, 0, advice), &mut resp);
            assert_eq!(resp.status, 0);
        }

        // Kernel-handled advices must never silently succeed in syscalld.
        for advice in [
            MADV_DONTNEED,
            MADV_DONTNEED_LOCKED,
            MADV_FREE,
            MADV_POPULATE_READ,
            MADV_POPULATE_WRITE,
        ] {
            handle_madvise(&req(LINUX_USER_SPACE_BASE, PAGE_SIZE, advice), &mut resp);
            assert_eq!(resp.status, errno::ENOSYS);
        }

        // Unimplemented semantic advices and unknown values return EINVAL.
        for advice in [
            MADV_REMOVE,
            MADV_DONTFORK,
            MADV_DOFORK,
            MADV_MERGEABLE,
            MADV_UNMERGEABLE,
            MADV_WIPEONFORK,
            MADV_KEEPONFORK,
            999,
        ] {
            handle_madvise(&req(LINUX_USER_SPACE_BASE, PAGE_SIZE, advice), &mut resp);
            assert_eq!(resp.status, errno::EINVAL);
        }
    }

    #[test]
    fn fork_clones_parent_vmas_including_prot_none_and_backing_metadata() {
        let parent_pid = u64::MAX - 51;
        let child_pid = u64::MAX - 52;
        handle_process_exit_pid(parent_pid);
        handle_process_exit_pid(child_pid);

        let mut parent_state = MmPolicyState {
            brk_start: 0x20_0000,
            brk_current: 0x20_2000,
            brk_mapped_end: 0x20_2000,
            mmap_next: 0x50_0000,
            user_range_start: LINUX_USER_SPACE_BASE,
            user_range_end: LINUX_USER_SPACE_END,
            vmas: VmaMap::new(),
        };
        upsert_heap_vma(&mut parent_state);
        insert_vma(
            &mut parent_state,
            MmVma {
                start: 0x30_0000,
                end: 0x30_4000,
                prot: 0,
                mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
                kind: MmVmaKind::Reserved,
            },
        );
        insert_vma(
            &mut parent_state,
            MmVma {
                start: 0x31_0000,
                end: 0x31_2000,
                prot: PROT_READ,
                mmap_flags: MAP_PRIVATE,
                kind: MmVmaKind::FilePrivate,
            },
        );
        insert_vma(
            &mut parent_state,
            MmVma {
                start: 0x32_0000,
                end: 0x32_3000,
                prot: PROT_READ | PROT_WRITE,
                mmap_flags: MAP_SHARED,
                kind: MmVmaKind::MemfdShared,
            },
        );
        seed_mm_state(parent_pid, parent_state);

        // Drive fork through the shared lifecycle dispatcher (replaces brittle
        // `include_str!("main.rs")` substring anchor).
        crate::dispatch_lifecycle_event(&rustos_user_abi::syscall::LifecycleEventWire {
            event: rustos_user_abi::syscall::LIFECYCLE_EVENT_FORK,
            pid: child_pid,
            parent_pid,
            ..rustos_user_abi::syscall::LifecycleEventWire::default()
        });

        // Parent mutates and exits; child retains its exact fork snapshot.
        {
            let mut db = MM_POLICY.lock();
            let parent = db.resident_mut(parent_pid).unwrap();
            remove_vma_range(parent, 0x30_0000, 0x30_4000);
        }
        handle_process_exit_pid(parent_pid);

        let child_vmas: Vec<MmVma> = MM_POLICY
            .lock()
            .resident_ref(child_pid)
            .expect("child should inherit parent MM policy on fork")
            .vmas
            .iter()
            .cloned()
            .collect();
        assert_eq!(child_vmas.len(), 4);
        assert_eq!(child_vmas[0].kind, MmVmaKind::Heap);
        assert_eq!(
            child_vmas[1],
            MmVma {
                start: 0x30_0000,
                end: 0x30_4000,
                prot: 0,
                mmap_flags: MAP_PRIVATE | MAP_ANONYMOUS,
                kind: MmVmaKind::Reserved,
            }
        );
        assert_eq!(child_vmas[2].kind, MmVmaKind::FilePrivate);
        assert_eq!(child_vmas[3].kind, MmVmaKind::MemfdShared);

        handle_process_exit_pid(child_pid);
    }

    #[test]
    fn mprotect_refuses_write_on_private_memfd_view_and_across_fork() {
        let parent_pid = u64::MAX - 53;
        let child_pid = u64::MAX - 54;
        handle_process_exit_pid(parent_pid);
        handle_process_exit_pid(child_pid);

        let mut parent_state = MmPolicyState {
            brk_start: 0x20_0000,
            brk_current: 0x20_2000,
            brk_mapped_end: 0x20_2000,
            mmap_next: 0x50_0000,
            user_range_start: LINUX_USER_SPACE_BASE,
            user_range_end: LINUX_USER_SPACE_END,
            vmas: VmaMap::new(),
        };
        insert_vma(
            &mut parent_state,
            MmVma {
                start: 0x34_0000,
                end: 0x34_4000,
                prot: PROT_READ,
                mmap_flags: MAP_PRIVATE,
                kind: MmVmaKind::MemfdShared,
            },
        );
        seed_mm_state(parent_pid, parent_state);
        // Drive fork through the shared lifecycle dispatcher (replaces brittle
        // `include_str!("main.rs")` substring anchor).
        crate::dispatch_lifecycle_event(&rustos_user_abi::syscall::LifecycleEventWire {
            event: rustos_user_abi::syscall::LIFECYCLE_EVENT_FORK,
            pid: child_pid,
            parent_pid,
            ..rustos_user_abi::syscall::LifecycleEventWire::default()
        });

        for pid in [parent_pid, child_pid] {
            let req = LinuxSyscallOffloadRequest {
                pid,
                arg0: 0x34_0000,
                arg1: PAGE_SIZE,
                mask: (PROT_READ | PROT_WRITE) as u32,
                ..LinuxSyscallOffloadRequest::default()
            };
            let mut resp = LinuxSyscallOffloadResponse::default();
            handle_mprotect(&req, &mut resp);
            assert_eq!(resp.status, errno::EACCES, "pid {pid}");
        }

        handle_process_exit_pid(parent_pid);
        handle_process_exit_pid(child_pid);
    }

    #[test]
    fn hinted_mmap_respects_below_brk_hints_and_keeps_near_elf_window_open() {
        let base = LINUX_USER_SPACE_BASE;
        let elf_start = base + 4 * 1024 * 1024 * 1024;
        let brk = elf_start + 512 * 1024 * 1024;
        let state = mm_state_from_layout(RustosMmLayoutBrokerResult {
            brk_start: brk,
            brk_current: brk,
            brk_mapped_end: brk,
            mmap_next: brk + 16 * 1024 * 1024,
            user_range_start: base,
            user_range_end: LINUX_USER_SPACE_END,
        });
        assert!(state.mmap_next >= brk + MMAP_NEAR_ELF_RESERVE);

        // An out-of-range Linux 47-bit hint lands at mmap_next, not inside [brk, brk + 2 GiB).
        let oob_selected = find_free_region(&state, 0x2f00_0000_0000, 512 * 1024 * 1024).unwrap();
        assert!(oob_selected >= state.mmap_next);

        // An in-range hint below Chrome ELF succeeds below brk instead of clamping above it.
        let low_hint = elf_start - 1024 * 1024 * 1024;
        let low_selected = find_free_region(&state, low_hint, 512 * 1024 * 1024).unwrap();
        assert_eq!(low_selected, low_hint);

        // An in-range hint colliding with the ELF skips past the ELF into the free near-ELF window.
        let skipped = choose_free_region_with_conflicts(
            &state,
            elf_start + 0x1000,
            512 * 1024 * 1024,
            |candidate| {
                if candidate < brk && candidate + 512 * 1024 * 1024 > elf_start {
                    Ok(Some((elf_start, brk)))
                } else {
                    Ok(None)
                }
            },
        )
        .unwrap();
        assert_eq!(skipped, brk);
    }

    #[test]
    fn handle_fast_id_request_uses_and_invalidates_last_creds_cache() {
        // Use a dedicated PID and retire only that entry; clearing the global
        // tables would erase other tests' in-flight credential or MM state.
        let req = LinuxSyscallOffloadFastRequest {
            version: SYSCALL_OFFLOAD_ABI_VERSION,
            op: SYSCALL_OFFLOAD_OP_LINUX_GETUID,
            pid: 77_001,
            tid: 77_002,
            uid: 1000,
            gid: 1000,
            euid: 0,
            egid: 0,
            ..LinuxSyscallOffloadFastRequest::default()
        };
        let resp1 = handle_fast_id_request(&req, req.pid, req.tid);
        assert_eq!(resp1.status, 0);
        assert_eq!(u32::from_le_bytes(resp1.payload[..4].try_into().unwrap()), 1000);

        // Repeated lookup hits the MRU cache for the same pid.
        let resp_cached = handle_fast_id_request(&req, req.pid, req.tid);
        assert_eq!(resp_cached.status, 0);
        assert_eq!(u32::from_le_bytes(resp_cached.payload[..4].try_into().unwrap()), 1000);

        // Process exit must clear cached credentials too.
        handle_process_exit_pid(req.pid);
        let reused = LinuxSyscallOffloadFastRequest { uid: 2000, ..req };
        let resp3 = handle_fast_id_request(&reused, req.pid, req.tid);
        assert_eq!(u32::from_le_bytes(resp3.payload[..4].try_into().unwrap()), 2000);
        handle_process_exit_pid(req.pid);
    }
}
