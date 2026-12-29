//! Allocation-free lock-class dependency tracking for ring0 leaf locks.
//!
//! The tracker records observed class ordering before a spin acquisition and
//! rejects recursion or a dependency edge that closes a cycle. Raw-spin state
//! is CPU-owned and interrupt-atomic. Sleepable state follows task identity
//! across blocking/resumption, never leaking into the next dispatched task.
//! Dense release-published CPU identities index arrays; raw APIC IDs never do.
//!
//! - **Owner:** `nucleus-core` owns raw/sleepable lock-class accounting and
//!   the dense CPU/APIC identity used by ring0 lock diagnostics.
//! - **Boundary:** kernel owners supply one stable class and may enter only
//!   bounded nonblocking critical sections; scheduler policy is not admitted.
//! - **Lifecycle:** validate dependency → pin CPU/task and preemption depth →
//!   acquire → release class → restore the exact same CPU's depth.
//! - **Concurrency:** raw state is CPU-local, sleepable state is task-local,
//!   and the dependency graph is allocation-free and globally atomic.
//! - **Failure:** recursion, order cycles, IRQ-mode conflicts, cross-CPU/APIC
//!   release, or preemption underflow panic before broken authority proceeds.
//! - **Forbidden:** blocking, allocation, migration, dispatch, or foreign
//!   release while a raw guard remains live.
//! - **Evidence:** `scheduler-cpu-ownership`, `cpu-online-lifecycle`, and
//!   source-conformance witnesses in `formal/run-source-conformance.sh`.

use core::ops::{Deref, DerefMut};
#[cfg(rustos_boot_image)]
use core::{
    cell::UnsafeCell,
    hint::spin_loop,
    panic::Location,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use spin::{Mutex, MutexGuard};

#[cfg(rustos_boot_image)] use super::cache_padded::CachePadded;

mod cpu_counter;
mod cpu_identity;
mod guard_release;
mod lean_acquire;
#[cfg(any(rustos_boot_image, test))]
mod dependency_graph;
#[cfg(test)]
use dependency_graph::graph_reaches;
#[cfg(rustos_boot_image)]
use dependency_graph::{
    DEPENDENCIES, EdgeRejection, VALIDATED_RAW_EDGES, VALIDATED_TASK_EDGES, admit_edge,
    irq_dependency_conflicts, record_irq_usage,
};
pub(super) mod lock_profile;
mod preemption;
#[cfg(rustos_boot_image)]
mod raw_diag;
mod scheduler_diag;
#[cfg(any(rustos_boot_image, test))]
mod spin_budget;
pub mod work_budget;
pub use lock_profile::drain_lock_profile;
pub use preemption::{
    DispatchPreemption, PreemptionSnapshot, preemption_depth, preemption_disabled,
    preemption_snapshot, raw_preemption_depth_on,
};
#[cfg(rustos_boot_image)]
use preemption::{
    cancel_pending_acquire_and_enable, disable_preemption, enable_preemption, enable_preemption_on,
};
// Anchored tests reach these directly; production callers moved into `preemption`.
pub use cpu_identity::{
    bind_current_cpu_identity, current_apic_id, current_cpu_index, finalize_cpu_identities,
    hardware_apic_id, register_cpu_identity};
#[cfg(all(not(rustos_boot_image), feature = "native-cpu-model"))]
pub use cpu_identity::with_native_cpu;
#[cfg(test)]
use preemption::{preemption_release_is_admissible, preemption_units_match};
pub use scheduler_diag::{
    SchedulerDispatchWitness, SchedulerObservation, SchedulerObservationKind,
    SchedulerObservationWitness, record_scheduler_dispatch, record_scheduler_observation,
    scheduler_dispatch_witness, scheduler_observation_witness,
};
#[cfg(rustos_boot_image)]
use spin_budget::{RAW_SPIN_CYCLE_LIMIT, raw_spin_wait_exceeded};

pub const MAX_LOCK_CLASSES: usize = 128;
pub const MAX_TRACKED_CPUS: usize = 16;
#[cfg(rustos_boot_image)]
const MAX_HELD_LOCK_DEPTH: usize = 16;
#[cfg(rustos_boot_image)]
const MAX_TRACKED_TASK_LOCK_STACKS: usize = 512;
#[cfg(rustos_boot_image)]
const TASK_STACK_OCCUPANCY_WORDS: usize = MAX_TRACKED_TASK_LOCK_STACKS.div_ceil(64);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LockClass {
    IpcEndpoint = 1,
    IpcMessage = 2,
    IpcReply = 3,
    IpcRegion = 4,
    ProcessTable = 5,
    ConsoleRegistry = 6,
    IpcTransferRegistry = 7,
    IpcDeferredDrop = 8,
    CompatLifecycle = 9,
    IpcRegionReclaim = 10,
    CompatWaitset = 11,
    InputOpenDescription = 12,
    NetdDeferredRef = 13,
    RemoteVfsRegistry = 14,
    VfsDeferredMutation = 15,
    ProcBrokerRegistry = 16,
    ProcessState = 17,
    PhysicalAllocator = 18,
    KernelPageTable = 19,
    DirectMapUpdate = 20,
    ServiceEndpointRegistry = 21,
    ServiceCallGrant = 22,
    ServiceEndpointWaiter = 23,
    FutexWaiter = 24,
    InputWaiter = 25,
    RtcSleepWaiter = 26,
    LegacyPic = 27,
    IpcEndpointQuota = 28,
    IpcRegionQuota = 29,
    ConsoleWait = 30,
    TtyWait = 31,
    DvmBlockWait = 32,
    DvmNetworkStateWait = 33,
    DvmNetworkLeaseWait = 34,
    MmioRegistryWait = 35,
    DisplayBackendWait = 36,
    Scheduler = 37,
    TlbShootdown = 38,
    LinuxThreadState = 39,
    SchedulerRunQueue = 40,
    SchedulerMailbox = 41,
    SchedulerPolicy = 42,
    PciConfigTransaction = 43,
    DeviceIoctlRouteMemo = 44,
    /// Reply-edge ledger: inheritance independent of task-directory state.
    SchedulerDonation = 45,
    /// TCP FIFO custody; may follow ServiceEndpointRegistry. No allocation, user copy or wake.
    NetdStreamTx = 46,
    /// Serializes pager VMA writers; exception-time readers never acquire it.
    PagerVmaPublication = 47,
    /// Context budget/refill runtime: catalog/runqueue → context → domain.
    SchedulerContextBudget = 48,
    SchedulerDomainBudget = 49, // shared domain budget/refill; after context budget
    /// Per-slot terminal custody: directory → cell; no external work/user copy.
    SchedulerRetirementCleanup = 50,
    TaskIdentityLifecycle = 51, // lifecycle leaf; no allocation/user copy/external work
    CpuExecutionInterval = 52,
    TaskStackResources = 53,
    TaskAffinityAdmission = 54, // exact affinity versus Running CAS; no nested work
    ProcessPlacement = 55,      // scalar group leaf; only atomic cohort release may join
    SchedulerDiagnostics = 56,  // per-CPU counters/per-slot history; never nested
    SchedulerDomainAdmission = 57, // cold registry → context48 → domain49; IDs are not rank
    TaskWaitEpoch = 58, // per-slot payload/arm arbitration; no frame/queue/hardware work
    /// Per-CPU physical-frame magazine: one slot at a time, before `PhysicalAllocator`.
    PhysicalFrameCache = 59,
    /// Kernel-local fd object state (pipe, eventfd, unix socket) and the readiness registry:
    /// bounded, allocation-free leaves; never nested, no user copy or wake.
    LocalFdObject = 60,
    /// Global AF_UNIX socket bind namespace (abstract and filesystem-inode keys):
    /// leaf lock; never held across vfsd IPC, user copy, `LocalFdObject`, or wakes.
    UnixSocketNamespace = 61,
    /// Kernel-local epoll interest, report, and reverse-index registry:
    /// never acquired while holding `LocalFdObject` or `ProcessState`, and
    /// never calls `wake_local_fd_object` or provider IPC while held.
    KernelEpollRegistry = 62,
    /// Virtual kernel-stack window allocator (`PML4[259]`); never nested across
    /// frame allocation, heap allocation, or TLB shootdown.
    KernelStackVm = 63,
    /// Sleepable memfd truncate/reconcile/mmap serializer:
    /// `MemfdReconcile -> ProcessState -> MemfdState`.
    MemfdReconcile = 64,
    /// Per-memfd object metadata and frame vector leaf.
    MemfdState = 65,
    /// Per-memfd open description cursor/object handle; may acquire `MemfdState`.
    MemfdOpen = 66,
    /// Per-open-description opaque compat device state.
    RemoteVfsDeviceState = 67,
    /// Per-open-description VFS attribute cache leaf.
    RemoteVfsAttrCache = 68,
    /// Job/session token index leaf.
    SessionIndex = 69,
    /// Process POSIX alarm table leaf.
    KernelAlarm = 70,
    /// GPU/DMA pool lease table leaf.
    PoolLease = 71,
    /// App-buffer device aperture pool leaf.
    DeviceBufferPool = 72,
    /// Shared kernel memory charge meter leaf.
    KmemChargeMeter = 73,
    /// Early boot/platform HAL hardware state (`ACPI`, `TSC`, `CMOS`).
    HalFirmware = 74,
    /// Boot-volume early catalog cache and wait list.
    BootVolumeCache = 75,
    /// DVM display app-buffer mailbox leaf.
    DvmAppBufferMailbox = 76,
    /// DVM display GPU slot PRIME hold array leaf.
    DvmDisplayPrimeHold = 77,
    /// DVM GPU RPC transport state.
    DvmGpuRpcState = 78,
    /// DVM GPU RPC deferred PRIME/pool release queue leaf.
    DvmGpuRpcReleaseQueue = 79,
    /// Compat library cache registry.
    CompatLibraryCache = 80,
    /// Compat VFS clean-page cache state.
    CompatVfsCleanCache = 81,
    /// Compat app-buffer broker state (sleepable `SleepLock`).
    CompatAppBufferBroker = 82,
    /// Compat block read-proof cache leaf.
    CompatBlockReadProof = 83,
    /// Compat input read permit map.
    CompatInputReads = 84,
    /// Compat input read permit outcome leaf.
    CompatInputReadOutcome = 85,
    /// Compat direct-charge monotonic nonce leaf.
    CompatDirectChargeNonce = 86,
    /// Compat net-broker scratch buffer pool leaf.
    CompatBrokerScratch = 87,
    /// Compat VFS directory EOF hint cache leaf.
    CompatDirEofHint = 88,
    /// Compat VFS path metadata cache shard leaf.
    CompatVfsPathCache = 89,
    /// Compat stream-tx close ring leaf.
    CompatCloseRing = 90,
    /// Compat render device inner state (`amdgpu` / `virtgpu`).
    CompatGpuRenderState = 91,
    /// Compat virtgpu render profile leaf.
    CompatGpuRenderProfile = 92,
    /// Compat virtgpu dead-context queue leaf.
    CompatGpuDeadContexts = 93,
    /// Compat kernel-VFS description cursor / library binding leaf.
    CompatKernelVfsDesc = 94,
    /// Compat kernel-VFS directory cursor leaf.
    CompatKernelVfsDirCursor = 95,
    /// Compat kernel-VFS early image index cache leaf.
    CompatKernelVfsEarlyImage = 96,
    /// Compat kernel-VFS inotify table leaf.
    CompatKernelVfsInotify = 97,
    /// Compat kernel-VFS byte-range lock table leaf.
    CompatKernelVfsLocks = 98,
    /// Compat kernel-VFS tmpfs state (sleepable `SleepLock`).
    CompatKernelVfsTmpfs = 99,
    /// Win32 delete-on-close fd set leaf.
    Win32DeleteOnClose = 100,
    /// DVM display app-buffer / GPU state (extra distinct leaf if needed).
    BootVolumeWaiters = 101,
    /// Per-open-description library binding leaf inside kernel-VFS.
    CompatKernelVfsLibBinding = 102,
    /// DVM GPU RPC completion-doorbell suppression sleeper counter leaf.
    DvmGpuRpcCmpSuppress = 103,
    /// DVM block completion-doorbell suppression sleeper counter leaf.
    DvmBlockCmpSuppress = 104,
    /// Second (higher-index) futex waiter shard during cross-bucket requeue.
    FutexWaiterPeer = 105,
}
#[cfg(rustos_boot_image)]
#[derive(Clone, Copy)]
struct HeldLockStack {
    classes: [u8; MAX_HELD_LOCK_DEPTH],
    len: usize,
}

#[cfg(rustos_boot_image)]
impl HeldLockStack {
    const fn new() -> Self {
        Self {
            classes: [0; MAX_HELD_LOCK_DEPTH],
            len: 0,
        }
    }
}

#[cfg(rustos_boot_image)]
struct PerCpuHeldStacks([CachePadded<UnsafeCell<HeldLockStack>>; MAX_TRACKED_CPUS]);

#[cfg(rustos_boot_image)]
// SAFETY: each UnsafeCell has one dense CPU owner, and accessors validate that
// CPU/APIC identity while local preemption rules prevent cross-CPU aliasing.
unsafe impl Sync for PerCpuHeldStacks {}

#[cfg(rustos_boot_image)]
struct TaskHeldStack {
    owner: AtomicU64,
    stack: UnsafeCell<HeldLockStack>,
}

#[cfg(rustos_boot_image)]
impl TaskHeldStack {
    const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
            stack: UnsafeCell::new(HeldLockStack::new()),
        }
    }
}

#[cfg(rustos_boot_image)]
// SAFETY: every task-owned stack is serialized by its atomic owner identity;
// lockdep rejects reuse or release by a foreign task/CPU generation.
unsafe impl Sync for TaskHeldStack {}

#[cfg(rustos_boot_image)]
static HELD_STACKS: PerCpuHeldStacks =
    PerCpuHeldStacks([const { CachePadded::new(UnsafeCell::new(HeldLockStack::new())) }; MAX_TRACKED_CPUS]);
#[cfg(rustos_boot_image)]
static TASK_HELD_STACKS: [TaskHeldStack; MAX_TRACKED_TASK_LOCK_STACKS] =
    [const { TaskHeldStack::new() }; MAX_TRACKED_TASK_LOCK_STACKS];
/// Registered-slot bitmap for `TASK_HELD_STACKS`.
///
/// A slot is registered only while a task holds a sleepable class, which is
/// rare, but `before_acquire` consults the table on every tracked spin
/// acquisition. Scanning every owner word touches one cache line per slot to
/// answer "not registered" almost every time. This answers the same question
/// by visiting only registered slots, and the owner word is still compared, so
/// the check keeps its exact strength.
#[cfg(rustos_boot_image)]
static TASK_STACK_OCCUPANCY: [AtomicU64; TASK_STACK_OCCUPANCY_WORDS] =
    [const { AtomicU64::new(0) }; TASK_STACK_OCCUPANCY_WORDS];
/// Lock-free O(1) hold-count buckets for shipping fast-path sleepable locks
/// (`SleepLock`, `TmpDirCursor`). A false-positive hash collision merely defers
/// sibling teardown for one turn; a false negative is impossible while a guard
/// is live because `begin_sleepable_hold` executes before the lock word CAS.
#[cfg(rustos_boot_image)]
const FAST_SLEEPABLE_BUCKETS: usize = 1024;
#[cfg(rustos_boot_image)]
static FAST_SLEEPABLE_HOLD_COUNTS: [AtomicU32; FAST_SLEEPABLE_BUCKETS] =
    [const { AtomicU32::new(0) }; FAST_SLEEPABLE_BUCKETS];

#[cfg(rustos_boot_image)]
#[inline]
fn fast_sleepable_bucket(owner: u64) -> usize {
    ((owner.wrapping_mul(0x9E37_79B9_7F4A_7C15)) >> 54) as usize
}
// The per-CPU statics contract in `formal/smp-source-contracts.toml` pins these
// declarations to this file; `preemption` reads them through `super`.
/// Context switches this CPU has published, for a work budget to notice one.
///
/// A budget compares the running task at its declaration against the one at its
/// close. That catches a scope switched away and never resumed, but not one
/// switched away and switched back: the owner word reads the same on both
/// sides while the counters in between belong to whoever ran. This epoch
/// changes twice across that window, so the scope declines to judge instead of
/// charging itself another task's work.
/// One CPU's lock bookkeeping in one private cache line: dense per-word arrays
/// false-shared each line across CPUs; one padded line per word made every
/// lock operation touch five lines.
#[cfg(rustos_boot_image)]
#[repr(align(64))]
struct CpuLockState {
    preempt_disable_depth: AtomicUsize,
    preempt_pending_depth: AtomicUsize,
    irq_context_depth: AtomicUsize,
    current_task_owner: AtomicU64,
    current_task_epoch: AtomicU32,
}
#[cfg(rustos_boot_image)]
static CPU_LOCK_STATE: [CpuLockState; MAX_TRACKED_CPUS] = [const { CpuLockState {
    preempt_disable_depth: AtomicUsize::new(0), preempt_pending_depth: AtomicUsize::new(0),
    irq_context_depth: AtomicUsize::new(0), current_task_owner: AtomicU64::new(0),
    current_task_epoch: AtomicU32::new(0),
} }; MAX_TRACKED_CPUS];
#[cfg(rustos_boot_image)]
static CPU_APIC_IDENTITIES: [AtomicU64; MAX_TRACKED_CPUS] =
    [const { AtomicU64::new(0) }; MAX_TRACKED_CPUS];
#[cfg(rustos_boot_image)]
static CPU_IDENTITY_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(rustos_boot_image)]
static CPU_IDENTITIES_PUBLISHED: AtomicBool = AtomicBool::new(false);
#[derive(Clone, Copy)]
struct PendingAcquire {
    #[cfg(rustos_boot_image)]
    class: u8,
}

/// A raw spin lock with an allocation-free runtime lock-class contract.
///
/// `CLASS` is a stable class identifier, not an object identity. Different
/// instances of one class therefore contribute to the same dependency graph,
/// matching the useful lockdep property that one observed inverse ordering
/// invalidates every instance of that logical lock type.
///
/// Every target-kernel guard disables task preemption on its acquisition CPU
/// for the complete lifetime without globally masking device interrupts. A
/// guard is CPU-affine: releasing it after task migration is an immediate
/// invariant failure. Locks shared with an IRQ leaf must additionally use the
/// local `without_interrupts` wrapper at process-context call sites.
#[repr(transparent)]
pub struct TrackedSpinLock<T: ?Sized, const CLASS: u8> {
    inner: Mutex<T>,
}

impl<T: ?Sized, const CLASS: u8> core::fmt::Debug for TrackedSpinLock<T, CLASS> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TrackedSpinLock")
            .field("class", &CLASS)
            .finish_non_exhaustive()
    }
}

pub struct TrackedSpinGuard<'a, T: ?Sized, const CLASS: u8> {
    guard: Option<MutexGuard<'a, T>>,
    owner_cpu: usize,
    owner_apic_id: u32,
    #[cfg(rustos_boot_image)]
    acquire_site: Option<&'static Location<'static>>,
    #[cfg(rustos_boot_image)]
    acquire_preemption_depth: usize,
    /// Acquired through `lock_masked`: IRQs stay masked until release, so the
    /// release knows IF without reading it.
    #[cfg(rustos_boot_image)]
    irqs_masked: bool,
    /// Acquired through the IRQ-masked lean path: release is the matching
    /// minimal pop, not the full admissibility proof.
    #[cfg(rustos_boot_image)]
    lean: bool,
}

/// An interrupt handler's entry into IRQ context.
///
/// The guard carries this CPU's index and the identity-derivation count it
/// found there. A handler derives that index several times of its own accord,
/// and every one of those lands in the same CPU-private counter an interrupted
/// scope is measuring itself against -- the first run of the ceiling below
/// attributed six of them to a lock acquisition that made none. Restoring the
/// count on the way out is what keeps a budget about its own work.
pub struct IrqContextGuard {
    #[cfg(rustos_boot_image)]
    cpu: usize,
    #[cfg(rustos_boot_image)]
    entry_identity_count: u32,
}

/// Tracks a successful, non-blocking acquisition of an externally implemented
/// lock while the caller already owns a raw-spin class or runs in IRQ context.
/// This is deliberately not available for blocking acquisition: its only
/// purpose is to keep try-lock ordering in the same dependency graph without
/// pretending that an atomic, fail-fast probe can sleep.
pub struct ExternalRawLockGuard {
    #[cfg(rustos_boot_image)]
    class: u8,
}

#[inline]
pub fn enter_irq_context() -> IrqContextGuard {
    #[cfg(rustos_boot_image)]
    {
        // Uncharged, and read before the snapshot: charging the derivation that
        // takes the snapshot would leave exactly one of the handler's own reads
        // inside the interrupted scope's delta.
        let cpu = cpu_identity::current_cpu_index_uncharged();
        let entry_identity_count = work_budget::identity_count_on(cpu);
        // ORDERING: CPU-private nesting; same-CPU program order publishes it.
        let previous = cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].irq_context_depth, 1);
        assert!(
            previous < MAX_HELD_LOCK_DEPTH,
            "interrupt-context nesting exceeded bound"
        );
        #[cfg(rustos_kcov)]
        crate::kcov::irq_enter(cpu);
        return IrqContextGuard {
            cpu,
            entry_identity_count,
        };
    }
    #[cfg(not(rustos_boot_image))]
    IrqContextGuard {}
}

#[inline]
pub fn irq_context_depth() -> usize {
    #[cfg(rustos_boot_image)]
    {
        return irq_context_depth_on(current_cpu_index());
    }
    #[cfg(not(rustos_boot_image))]
    {
        0
    }
}

/// `irq_context_depth` for a caller that already derived its logical index.
///
/// Deriving the index reads CPU-local architectural state, so a path that asks
/// the same question twice pays for it twice. The sleepable acquire path asked
/// four times: its own wait-context assertion and `record_sleepable_acquire`
/// checked the same two depths from the same two per-CPU words.
///
/// # Contract
///
/// `cpu` must be this CPU's index, derived with interrupts masked and still
/// masked here. A stale index reads another CPU's nesting and admits a wait
/// the local context forbids.
#[cfg(rustos_boot_image)]
#[inline]
pub fn irq_context_depth_on(cpu: usize) -> usize {
    // ORDERING: Acquire observes the CPU-local entry/release transition
    // before deciding whether task-owned lock state may be consulted.
    CPU_LOCK_STATE[cpu].irq_context_depth.load(Ordering::Acquire)
}

#[cfg(not(rustos_boot_image))]
#[inline]
pub fn irq_context_depth_on(_cpu: usize) -> usize {
    0
}

/// Number of tracked raw-spin classes held by the current CPU. Sleepable
/// locks use this as a hard boundary: waiting while a raw spin lock is held
/// can block the owner needed to release it and turns IRQ exclusion into an
/// unbounded critical section.
#[inline]
pub fn held_spin_lock_depth() -> usize {
    #[cfg(rustos_boot_image)]
    {
        return with_current_stack(|stack| stack.len);
    }
    #[cfg(not(rustos_boot_image))]
    {
        0
    }
}

/// `held_spin_lock_depth` for a caller that already masked interrupts and
/// derived its logical index. See [`irq_context_depth_on`] for the contract.
#[cfg(rustos_boot_image)]
#[inline]
pub fn held_spin_lock_depth_on(cpu: usize) -> usize {
    with_current_stack_on(cpu, |stack| stack.len)
}

#[cfg(not(rustos_boot_image))]
#[inline]
pub fn held_spin_lock_depth_on(_cpu: usize) -> usize {
    0
}

/// Publish the task currently executing in process context on this CPU.
///
/// The scheduler updates this immediately before a context switch becomes
/// visible. Interrupt entry deliberately retains the interrupted task token;
/// raw-lock acquisition ignores the task-owned stack while IRQ context is
/// active.
#[inline]
pub fn set_current_task_owner(owner: u64) {
    #[cfg(rustos_boot_image)]
    {
        assert!(owner != 0, "lockdep current task owner must be nonzero");
        let cpu = current_cpu_index();
        // The epoch moves on every publication, including a republication of
        // the same owner, which is what makes a switched-away-and-back scope
        // detectable at all.
        CPU_LOCK_STATE[cpu].current_task_epoch.store(
            CPU_LOCK_STATE[cpu].current_task_epoch
                .load(Ordering::Relaxed)
                .wrapping_add(1),
            Ordering::Relaxed,
        );
        // ORDERING: Release publishes scheduler current-task ownership before
        // subsequent lock acquisitions load it with Acquire.
        CPU_LOCK_STATE[cpu].current_task_owner.store(owner, Ordering::Release);
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = owner;
    }
}

/// Return the scheduler-published task owner for diagnostics on this CPU.
#[inline]
pub fn current_task_owner() -> Option<u64> {
    #[cfg(rustos_boot_image)]
    {
        // ORDERING: Acquire observes the scheduler's Release publication
        // before an invariant report attributes the fault to a task.
        let owner = CPU_LOCK_STATE[current_cpu_index()].current_task_owner.load(Ordering::Acquire);
        return (owner != 0).then_some(owner);
    }
    #[cfg(not(rustos_boot_image))]
    {
        None
    }
}

/// Record acquisition of one task-owned sleepable lock class.
///
/// Sleepable classes share the dependency graph with raw-spin classes.
/// Blocking acquisition while a raw class is held is forbidden; a bounded raw
/// leaf acquired after a sleepable lock contributes an ordinary dependency
/// edge and must not close a cycle. This prevents sleeping while owning
/// IRQ-relevant raw state without rejecting legitimate mutex-to-leaf ordering.
#[inline]
pub fn record_sleepable_acquire(owner: u64, class: u8) {
    #[cfg(rustos_boot_image)]
    {
        x86_64::instructions::interrupts::without_interrupts(|| {
            record_sleepable_acquire_on(current_cpu_index(), owner, class);
        });
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = owner;
        let _ = validate_class(class);
    }
}

/// `record_sleepable_acquire` for a caller that already masked interrupts and
/// derived its logical index.
///
/// A sleepable lock's own admission check asks the same two questions this
/// does, immediately before the acquisition it is admitting. Sharing one
/// derived index across both is the difference between one read of CPU-local
/// architectural state per acquire and five.
///
/// # Contract
///
/// `cpu` must be this CPU's index and interrupts must stay masked until this
/// returns. See [`irq_context_depth_on`].
#[cfg(rustos_boot_image)]
#[inline]
#[track_caller]
pub fn record_sleepable_acquire_on(cpu: usize, owner: u64, class: u8) {
    {
        assert!(owner != 0, "sleepable lock owner must be nonzero");
        assert_eq!(
            irq_context_depth_on(cpu),
            0,
            "sleepable lock acquired from interrupt context class={}",
            class
        );
        assert_eq!(
            held_spin_lock_depth_on(cpu),
            0,
            "sleepable lock acquired while raw-spin class is held class={}",
            class
        );
        let class_index = validate_class(class);
        // A sleepable acquisition is charged to the CPU that made it. The two
        // assertions above already established that this is task context with
        // no raw class held, which is exactly the condition a declared ceiling
        // on a sleepable class relies on.
        work_budget::charge_acquire(cpu, class_index);
        work_budget::charge_site(class_index, Location::caller());
        dependency_graph::mark_class_irq_unsafe(class_index);
        if with_task_stack(owner, true, |stack| {
            assert!(
                !stack.classes[..stack.len].contains(&class),
                "recursive sleepable lock-class acquisition class={}",
                class
            );
            for held in &stack.classes[..stack.len] {
                let held_index = usize::from(*held);
                let admitted = admit_edge(
                    &DEPENDENCIES,
                    &VALIDATED_TASK_EDGES,
                    held_index,
                    class_index,
                    || false,
                );
                assert!(
                    admitted != Err(EdgeRejection::Cycle),
                    "sleepable lock-class dependency cycle {} -> {}",
                    held,
                    class
                );
            }
            assert!(
                stack.len < stack.classes.len(),
                "sleepable lock-class nesting exceeds {}",
                MAX_HELD_LOCK_DEPTH
            );
            stack.classes[stack.len] = class;
            stack.len += 1;
        })
        .is_none()
        {
            panic!(
                "sleepable lock-class stack capacity exhausted (cpu={cpu}, owner={owner:#x}, class={class})"
            );
        }
    }
}

/// The build without lockdep still owns the class-validity check, so a caller
/// that threads its index compiles in both configurations. Every check this
/// performs lives behind the cfg, exactly as `record_sleepable_acquire` does.
#[cfg(not(rustos_boot_image))]
#[inline]
pub fn record_sleepable_acquire_on(_cpu: usize, owner: u64, class: u8) {
    let _ = owner;
    let _ = validate_class(class);
}

/// Marks `owner` (`task_id + 1`) as holding a sleepable kernel lock on the
/// shipping fast path so `task_holds_sleepable_lock` stays exact without
/// walking `TASK_HELD_STACKS` or `DEPENDENCIES`. Call before taking the lock
/// word and pair with [`end_sleepable_hold`] on unlock or failed try-acquire.
#[inline]
pub fn begin_sleepable_hold(owner: u64) {
    #[cfg(rustos_boot_image)]
    if owner != 0 {
        // ORDERING: AcqRel publishes hold entry before the caller takes the
        // lock word so sibling teardown cannot observe zero while held.
        FAST_SLEEPABLE_HOLD_COUNTS[fast_sleepable_bucket(owner)].fetch_add(1, Ordering::AcqRel);
    }
    #[cfg(not(rustos_boot_image))]
    let _ = owner;
}

/// Pairs with [`begin_sleepable_hold`] after releasing the sleepable lock word
/// (or after a speculative try-acquire fails).
#[inline]
pub fn end_sleepable_hold(owner: u64) {
    #[cfg(rustos_boot_image)]
    if owner != 0 {
        // ORDERING: Release publishes lock-word release before clearing the
        // hold count observed by `task_holds_sleepable_lock`.
        let prev = FAST_SLEEPABLE_HOLD_COUNTS[fast_sleepable_bucket(owner)]
            .fetch_sub(1, Ordering::Release);
        debug_assert!(prev != 0, "fast sleepable hold count underflow");
    }
    #[cfg(not(rustos_boot_image))]
    let _ = owner;
}

/// Returns true when `owner` (`task_id + 1`) currently holds at least one
/// registered sleepable kernel lock (`KernelWaitLock`, `SleepLock`, or
/// `TmpDirCursor`).
///
/// Sibling teardown paths must not forcibly retire a task while it holds a
/// sleepable lock, or the guard's `Drop` never runs and strands the lock.
#[inline]
pub fn task_holds_sleepable_lock(owner: u64) -> bool {
    #[cfg(rustos_boot_image)]
    {
        owner != 0
            && (FAST_SLEEPABLE_HOLD_COUNTS[fast_sleepable_bucket(owner)].load(Ordering::Acquire)
                != 0
                || find_task_stack(owner).is_some())
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = owner;
        false
    }
}

#[inline]
pub fn release_sleepable_lock(owner: u64, class: u8) {
    #[cfg(rustos_boot_image)]
    {
        // One lookup for the release and, when it empties the stack, for the
        // deregistration too. Finding the slot again to free it scanned the
        // registry a second time for an index this frame already held.
        let Some((index, entry)) = find_task_stack(owner) else {
            panic!("sleepable lock-class owner is not registered (owner={owner:#x}, class={class})");
        };
        // SAFETY: a task cannot execute concurrently on two CPUs, and its
        // stack stays registered until the last held class is released.
        let stack = unsafe { &mut *entry.stack.get() };
        assert!(
            stack.len != 0,
            "sleepable lock-class release without acquisition"
        );
        let top = stack.classes[stack.len - 1];
        assert_eq!(
            top, class,
            "sleepable lock-class release order violation held={} released={}",
            top, class
        );
        stack.len -= 1;
        stack.classes[stack.len] = 0;
        if stack.len == 0 {
            release_task_stack_at(index, entry);
        }
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = (owner, class);
    }
}

impl Drop for IrqContextGuard {
    fn drop(&mut self) {
        #[cfg(rustos_boot_image)]
        {
            // ORDERING: CPU-private nesting; see the matching entry increment.
            let previous = cpu_counter::dec(&CPU_LOCK_STATE[self.cpu].irq_context_depth);
            assert!(previous != 0, "interrupt-context depth underflow");
            #[cfg(rustos_kcov)]
            crate::kcov::irq_exit(self.cpu);
            // Every identity derivation this handler made belongs to the
            // handler, not to whatever it interrupted.
            work_budget::restore_identity_count_on(self.cpu, self.entry_identity_count);
        }
    }
}

impl<T, const CLASS: u8> TrackedSpinLock<T, CLASS> {
    pub const fn new(value: T) -> Self {
        Self {
            inner: Mutex::new(value),
        }
    }
}

impl<T: ?Sized, const CLASS: u8> TrackedSpinLock<T, CLASS> {
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }

    /// Acquires two distinct locks of the same class in a caller-established
    /// strict total order (e.g., ascending shard index), tracking the second
    /// lock under `PEER_CLASS` so lockdep enforces `CLASS -> PEER_CLASS`
    /// without false recursion.
    ///
    /// # Panics
    /// Panics if `first` and `second` alias or `PEER_CLASS == CLASS`.
    #[track_caller]
    pub fn lock_ordered_pair<'a, const PEER_CLASS: u8>(
        first: &'a Self,
        second: &'a Self,
    ) -> (TrackedSpinGuard<'a, T, CLASS>, TrackedSpinGuard<'a, T, PEER_CLASS>)
    where
        T: Sized,
    {
        assert!(
            !core::ptr::eq(first, second),
            "lock_ordered_pair requires two distinct lock instances"
        );
        assert!(
            PEER_CLASS != CLASS,
            "lock_ordered_pair requires a distinct peer lock class"
        );
        let first_guard = first.lock();
        // SAFETY: `TrackedSpinLock<T, C>` is `#[repr(transparent)]` over
        // `spin::Mutex<T>`, so reinterpreting the const-generic lock class tag
        // preserves layout, alignment, and aliasing for the exact same mutex.
        let second_peer = unsafe {
            &*(core::ptr::from_ref(second).cast::<TrackedSpinLock<T, PEER_CLASS>>())
        };
        let second_guard = second_peer.lock();
        (first_guard, second_guard)
    }

    #[track_caller]
    pub fn lock(&self) -> TrackedSpinGuard<'_, T, CLASS> {
        #[cfg(rustos_boot_image)]
        {
            let irq_enabled = x86_64::instructions::interrupts::are_enabled();
            // IF clear: nothing can interleave with the bookkeeping.
            if !irq_enabled {
                return self.lock_lean();
            }
            // Shipping images keep only the enforcement state (preemption depth,
            // held-class stack, the spin); the order graph and IRQ-usage
            // classification run in host, test and phase-profile builds.
            #[cfg(not(rustos_lock_phase_profile))]
            return self.lock_lean_irq();
            #[cfg(rustos_lock_phase_profile)]
            return self.lock_with(irq_enabled);
        }
        #[cfg(not(rustos_boot_image))]
        self.lock_with(false)
    }

    /// `lock` for a caller whose local IRQs are already masked. Reading IF is
    /// a `pushf`, measured at seventeen TSC ticks in the guest, and an IRQ
    /// leaf paid three of them per acquisition and release to rediscover it.
    ///
    /// # Safety
    /// Local interrupts are disabled now and stay disabled until the returned
    /// guard is dropped (an `IrqLeaf` mask or an enclosing masked closure).
    #[track_caller]
    pub unsafe fn lock_masked(&self) -> TrackedSpinGuard<'_, T, CLASS> {
        #[cfg(rustos_boot_image)]
        return self.lock_lean();
        #[cfg(not(rustos_boot_image))]
        self.lock_with(false)
    }


    #[track_caller]
    // DIAGNOSTIC: the full-validation acquire; shipping images use the lean paths.
    #[cfg_attr(all(rustos_boot_image, not(rustos_lock_phase_profile)), allow(dead_code))]
    fn lock_with(&self, irq_enabled: bool) -> TrackedSpinGuard<'_, T, CLASS> {
        #[cfg(not(rustos_boot_image))]
        let _ = irq_enabled;
        #[cfg(rustos_boot_image)]
        let acquire_site = Location::caller();
        #[cfg(not(rustos_boot_image))]
        let acquire_site = ();
        // Preemption is disabled for the guard's whole lifetime, so the index
        // derived here is stable until release -- the invariant the release
        // admissibility check independently confirms. Deriving it once is what
        // keeps the acquire cheap.
        // IF is read once by the caller and threaded through every masked step
        // below; each step used to read it again with its own `pushf`.
        #[cfg(rustos_boot_image)]
        let acquire_cpu = preemption::disable_preemption_with(irq_enabled);
        #[cfg(rustos_boot_image)]
        work_budget::charge_acquire_for_class::<CLASS>(acquire_cpu);
        let profile_entry = lock_profile::now();
        #[cfg(rustos_boot_image)]
        let pending =
            before_acquire_with_irq_tracking(acquire_cpu, CLASS, acquire_site, true, irq_enabled);
        #[cfg(not(rustos_boot_image))]
        let pending = before_acquire(CLASS, acquire_site);
        let profile_checked =
            lock_profile::charge(lock_profile::LockPhase::BeforeAcquire, profile_entry);
        #[cfg(rustos_boot_image)]
        let guard = {
            // The wait clock starts at the first *failed* attempt, not before
            // the first attempt. An uncontended acquire -- which is nearly all
            // of them, and the shape the IPC round trip is made of -- therefore
            // issues no `RDTSC` at all, where it previously paid one on a path
            // that never read the result. The deadline below still measures a
            // real wait: it is only ever sampled after a failure has already
            // set this.
            let mut wait_start_tsc = 0_u64;
            let mut spins = 0usize;
            loop {
                // TTAS: retry the CAS only after a shared read shows the word free.
                if (spins == 0 || !self.inner.is_locked())
                    && let Some(guard) = self.inner.try_lock()
                {
                    break guard;
                }
                if spins == 0 {
                    wait_start_tsc = read_tsc();
                }
                spins += 1;
                let wait_cycles = if spins & 0x3ff == 0 {
                    read_tsc().saturating_sub(wait_start_tsc)
                } else {
                    0
                };
                if raw_spin_wait_exceeded(wait_cycles, spins) {
                    panic!(
                        "tracked spin lock contention exceeded duration bound class={} wait_at={}:{} spins={} wait_cycles={} cycle_limit={} preempt_depth={}",
                        CLASS,
                        acquire_site.file(),
                        acquire_site.line(),
                        spins,
                        wait_cycles,
                        RAW_SPIN_CYCLE_LIMIT,
                        preemption_depth()
                    );
                }
                spin_loop();
            }
        };
        #[cfg(not(rustos_boot_image))]
        let guard = self.inner.lock();
        let profile_taken = lock_profile::charge(lock_profile::LockPhase::Spin, profile_checked);
        #[cfg(rustos_boot_image)]
        let owner_apic_id = preemption::masked(irq_enabled, || {
            after_acquire_on(acquire_cpu, pending);
            cpu_identity::guard_apic_id(acquire_cpu)
        });
        #[cfg(not(rustos_boot_image))]
        after_acquire(pending);
        lock_profile::charge(lock_profile::LockPhase::AfterAcquire, profile_taken);
        TrackedSpinGuard {
            guard: Some(guard),
            #[cfg(rustos_boot_image)]
            owner_cpu: acquire_cpu,
            #[cfg(not(rustos_boot_image))]
            owner_cpu: tracked_guard_owner_cpu(),
            #[cfg(rustos_boot_image)]
            owner_apic_id,
            #[cfg(not(rustos_boot_image))]
            owner_apic_id: current_apic_id(),
            #[cfg(rustos_boot_image)]
            acquire_site: Some(acquire_site),
            // ORDERING: Acquire observes completed guard/pending transitions
            // before the depth this guard must match on release is recorded.
            #[cfg(rustos_boot_image)]
            acquire_preemption_depth: CPU_LOCK_STATE[acquire_cpu].preempt_disable_depth.load(Ordering::Acquire),
            #[cfg(rustos_boot_image)]
            irqs_masked: !irq_enabled,
            #[cfg(rustos_boot_image)]
            lean: false,
        }
    }

    /// Non-blocking unlocked peek for retry-backoff paths that want to avoid
    /// bouncing an outer shared gate while the inner lock is visibly held.
    #[inline]
    pub fn is_locked(&self) -> bool {
        self.inner.is_locked()
    }

    #[track_caller]
    pub fn try_lock(&self) -> Option<TrackedSpinGuard<'_, T, CLASS>> {
        // Peek unlocked before disabling preemption, recording lockdep state,
        // or issuing an RFO `lock cmpxchg` under contention.
        if self.inner.is_locked() {
            return None;
        }
        #[cfg(all(rustos_boot_image, not(rustos_lock_phase_profile)))]
        return self.try_lock_lean();
        #[cfg(any(not(rustos_boot_image), rustos_lock_phase_profile))]
        {
        // The index is taken from the preemption disable itself. Reading it
        // first left a window in which the task could migrate before the
        // disable, and the failed-try-lock admissibility check below would
        // then compare a stale CPU against the one it actually ran on.
        #[cfg(rustos_boot_image)]
        let acquire_cpu = disable_preemption();
        #[cfg(rustos_boot_image)]
        let acquire_apic_id = current_apic_id();
        #[cfg(rustos_boot_image)]
        let acquire_site = Location::caller();
        #[cfg(not(rustos_boot_image))]
        let acquire_site = ();
        let pending = before_acquire(CLASS, acquire_site);
        if let Some(guard) = self.inner.try_lock() {
            after_acquire(pending);
            Some(TrackedSpinGuard {
                guard: Some(guard),
                #[cfg(rustos_boot_image)]
                owner_cpu: acquire_cpu,
                #[cfg(not(rustos_boot_image))]
                owner_cpu: tracked_guard_owner_cpu(),
                #[cfg(rustos_boot_image)]
                owner_apic_id: acquire_apic_id,
                #[cfg(not(rustos_boot_image))]
                owner_apic_id: current_apic_id(),
                #[cfg(rustos_boot_image)]
                acquire_site: Some(acquire_site),
                // Effective depth adds DispatchPreemption and would mismatch drop_full.
                #[cfg(rustos_boot_image)]
                acquire_preemption_depth: CPU_LOCK_STATE[acquire_cpu]
                    .preempt_disable_depth
                    // ORDERING: Observe completed transitions before recording raw depth.
                    .load(Ordering::Acquire),
                #[cfg(rustos_boot_image)]
                irqs_masked: false,
                #[cfg(rustos_boot_image)]
                lean: false,
            })
        } else {
            #[cfg(rustos_boot_image)]
            {
                let release_cpu = current_cpu_index();
                let release_apic_id = current_apic_id();
                // ORDERING: Acquire observes completed guard/pending transitions
                // before checking raw preemption ownership.
                let depth = CPU_LOCK_STATE[release_cpu]
                    .preempt_disable_depth
                    .load(Ordering::Acquire);
                assert!(
                    guard_release_is_admissible(
                        acquire_cpu,
                        acquire_apic_id,
                        release_cpu,
                        release_apic_id,
                        depth,
                    ),
                    "raw-spin failed try-lock lost preemption ownership class={} acquired_at={}:{} acquire_cpu={} acquire_apic={:#x} release_cpu={} release_apic={:#x} preempt_depth={} held_depth={} top_class={:?}",
                    CLASS,
                    acquire_site.file(),
                    acquire_site.line(),
                    acquire_cpu,
                    acquire_apic_id,
                    release_cpu,
                    release_apic_id,
                    depth,
                    held_spin_lock_depth(),
                    current_lock_class()
                );
                cancel_pending_acquire_and_enable(CLASS);
            }
            None
        }
        }
    }
}

#[cfg(rustos_boot_image)]
#[inline]
fn read_tsc() -> u64 {
    // SAFETY: RDTSC has no memory operand or privilege requirement.
    unsafe { core::arch::x86_64::_rdtsc() }
}

impl<T: ?Sized, const CLASS: u8> Deref for TrackedSpinGuard<'_, T, CLASS> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        match self.guard.as_deref() {
            Some(target) => target,
            None => panic!(
                "tracked spin guard missing before drop (class={CLASS}, owner_cpu={})",
                self.owner_cpu
            ),
        }
    }
}

impl<T: ?Sized, const CLASS: u8> DerefMut for TrackedSpinGuard<'_, T, CLASS> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self.guard.as_deref_mut() {
            Some(target) => target,
            None => panic!(
                "tracked spin guard missing before drop (class={CLASS}, owner_cpu={})",
                self.owner_cpu
            ),
        }
    }
}

/// A raw guard is CPU-affine and owns at least one nonzero nesting unit until
/// release. Checking both facts before unlocking keeps a broken handoff
/// fail-closed instead of exposing protected state and panicking afterwards.
#[inline]
#[cfg(any(rustos_boot_image, test))]
const fn guard_release_is_admissible(
    owner_cpu: usize,
    owner_apic_id: u32,
    release_cpu: usize,
    release_apic_id: u32,
    preemption_depth: usize,
) -> bool {
    owner_cpu == release_cpu && owner_apic_id == release_apic_id && preemption_depth != 0
}

#[cfg(not(rustos_boot_image))]
#[inline]
fn tracked_guard_owner_cpu() -> usize {
    0
}

/// The outermost tracked raw-spin class this CPU holds that is not `except`.
///
/// A CPU that waits on a remote CPU's acknowledgement must hold no raw lock
/// the remote CPU can be spinning on with interrupts masked, or neither side
/// can progress; this names the first such lock for the waiter's diagnostics.
#[inline]
pub fn first_held_spin_class_except(except: u8) -> Option<u8> {
    #[cfg(rustos_boot_image)]
    {
        with_current_stack(|stack| {
            stack.classes[..stack.len].iter().copied().find(|class| *class != except)
        })
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = except;
        None
    }
}

#[inline]
pub fn current_lock_class() -> Option<u8> {
    #[cfg(rustos_boot_image)]
    {
        with_current_stack(|stack| stack.len.checked_sub(1).map(|index| stack.classes[index]))
    }
    #[cfg(not(rustos_boot_image))]
    {
        None
    }
}

/// `current_lock_class` for a caller that already masked interrupts and derived
/// its logical index. See [`irq_context_depth_on`] for the contract.
#[cfg(rustos_boot_image)]
#[inline]
pub fn current_lock_class_on(cpu: usize) -> Option<u8> {
    with_current_stack_on(cpu, |stack| {
        stack.len.checked_sub(1).map(|index| stack.classes[index])
    })
}

#[cfg(not(rustos_boot_image))]
#[inline]
pub fn current_lock_class_on(_cpu: usize) -> Option<u8> {
    None
}

/// Record an already successful external try-lock as a raw, non-sleeping
/// acquisition. The caller must release the underlying lock before dropping
/// the returned guard.
#[inline]
#[track_caller]
pub fn record_external_raw_lock(class: u8) -> ExternalRawLockGuard {
    #[cfg(rustos_boot_image)]
    {
        disable_preemption();
        let pending = before_acquire(class, Location::caller());
        after_acquire(pending);
        ExternalRawLockGuard { class }
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = validate_class(class);
        ExternalRawLockGuard {}
    }
}

impl Drop for ExternalRawLockGuard {
    fn drop(&mut self) {
        #[cfg(rustos_boot_image)]
        {
            x86_64::instructions::interrupts::without_interrupts(|| {
                release(self.class);
                enable_preemption(self.class);
            });
        }
    }
}

fn validate_class(class: u8) -> usize {
    let class = usize::from(class);
    assert!(
        class != 0 && class < MAX_LOCK_CLASSES,
        "invalid lock class {}",
        class
    );
    class
}

#[cfg(rustos_boot_image)]
fn before_acquire(class: u8, acquire_site: &'static Location<'static>) -> PendingAcquire {
    let cpu = current_cpu_index();
    let class_index = validate_class(class);
    work_budget::charge_acquire(cpu, class_index);
    before_acquire_with_irq_tracking(cpu, class, acquire_site, true,
        x86_64::instructions::interrupts::are_enabled())
}

#[cfg(rustos_boot_image)]
/// `cpu` is the index the caller already derived; preemption is disabled for
/// the guard's lifetime, so it is stable for the whole acquire.
fn before_acquire_with_irq_tracking(
    cpu: usize,
    class: u8,
    acquire_site: &'static Location<'static>,
    track_irq_usage: bool,
    irq_enabled: bool,
) -> PendingAcquire {
    // `cpu` was derived once by the caller and is stable for the guard's whole
    // lifetime; everything below takes it as an argument, and `record_irq_usage`
    // used to ask the hardware again from right here. This scope runs with
    // interrupts enabled, so the property is held by
    // `the_raw_acquire_path_never_rederives_the_cpu_index` rather than by a
    // declared ceiling -- see `work_budget::declare_identity_derivations_on`.
    let class_index = validate_class(class);
    work_budget::charge_site(class_index, acquire_site);
    let profile_entry = lock_profile::now();
    if track_irq_usage {
        record_irq_usage(cpu, class_index, acquire_site, irq_enabled);
    }
    let profile_irq = lock_profile::charge(lock_profile::LockPhase::BeforeIrqUsage, profile_entry);
    // ORDERING: Acquire observes the CPU-local entry/release transition before
    // deciding whether task-owned lock state may be consulted.
    if CPU_LOCK_STATE[cpu].irq_context_depth.load(Ordering::Acquire) == 0 {
        // ORDERING: Acquire observes the scheduler's task-owner publication
        // before attributing any sleepable-to-raw dependency.
        let owner = CPU_LOCK_STATE[cpu].current_task_owner.load(Ordering::Acquire);
        if owner != 0 {
            with_task_stack(owner, false, |stack| {
                for held in &stack.classes[..stack.len] {
                    let held_index = usize::from(*held);
                    let admitted = admit_edge(
                        &DEPENDENCIES,
                        &VALIDATED_TASK_EDGES,
                        held_index,
                        class_index,
                        || false,
                    );
                    assert!(
                        admitted != Err(EdgeRejection::Cycle),
                        "sleepable-to-raw lock-class dependency cycle {} -> {} acquire={}:{}",
                        held,
                        class,
                        acquire_site.file(),
                        acquire_site.line(),
                    );
                }
            });
        }
    }
    let profile_task = lock_profile::charge(lock_profile::LockPhase::BeforeTaskEdges, profile_irq);
    with_current_stack_on(cpu, |stack| {
        assert!(
            !stack.classes[..stack.len].contains(&class),
            "recursive lock-class acquisition class={} acquire={}:{}",
            class,
            acquire_site.file(),
            acquire_site.line()
        );
        for held in &stack.classes[..stack.len] {
            let held_index = usize::from(*held);
            let admitted = admit_edge(
                &DEPENDENCIES,
                &VALIDATED_RAW_EDGES,
                held_index,
                class_index,
                || irq_dependency_conflicts(held_index, class_index),
            );
            assert!(
                admitted != Err(EdgeRejection::IrqConflict),
                "lock-class IRQ dependency conflict {} -> {}",
                held,
                class
            );
            assert!(
                admitted != Err(EdgeRejection::Cycle),
                "lock-class dependency cycle {} -> {}",
                held,
                class
            );
        }
    });
    lock_profile::charge(lock_profile::LockPhase::BeforeRawEdges, profile_task);
    PendingAcquire { class }
}

#[cfg(not(rustos_boot_image))]
fn before_acquire(class: u8, _acquire_site: ()) -> PendingAcquire {
    let class_index = validate_class(class);
    // Charged on the host path too, which is what makes a lock-acquisition
    // ceiling a unit-testable property rather than only a runtime census. A
    // path that quietly reopens a global lock produces bytes nothing objects
    // to; only a count does. See `work_budget::take_class_census`.
    work_budget::charge_acquire(current_cpu_index(), class_index);
    PendingAcquire {}
}

#[cfg(rustos_boot_image)]
fn after_acquire(pending: PendingAcquire) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        after_acquire_on(current_cpu_index(), pending)
    });
}

/// `after_acquire` for a caller that already masked interrupts and derived its
/// logical index.
#[cfg(rustos_boot_image)]
fn after_acquire_on(cpu: usize, pending: PendingAcquire) {
    {
        with_current_stack_on(cpu, |stack| {
            assert!(
                stack.len < stack.classes.len(),
                "lock-class nesting exceeds {}",
                MAX_HELD_LOCK_DEPTH
            );
            stack.classes[stack.len] = pending.class;
            stack.len += 1;
        });
        let previous = cpu_counter::dec(&CPU_LOCK_STATE[cpu].preempt_pending_depth);
        assert!(previous != 0, "raw-spin pending-acquire depth underflow");
    }
}

#[cfg(not(rustos_boot_image))]
fn after_acquire(_pending: PendingAcquire) {}

#[cfg(rustos_boot_image)]
fn release(class: u8) {
    x86_64::instructions::interrupts::without_interrupts(|| release_on(current_cpu_index(), class));
}

/// `release` for a caller that already masked interrupts and derived its index.
#[cfg(rustos_boot_image)]
fn release_on(cpu: usize, class: u8) {
    with_current_stack_on(cpu, |stack| {
        assert!(stack.len != 0, "lock-class release without acquisition");
        let top = stack.classes[stack.len - 1];
        assert_eq!(
            top, class,
            "lock-class release order violation held={} released={}",
            top, class
        );
        stack.len -= 1;
        stack.classes[stack.len] = 0;
    });
}

#[cfg(not(rustos_boot_image))]
fn release(_class: u8) {}

#[cfg(rustos_boot_image)]
fn with_current_stack<R>(f: impl FnOnce(&mut HeldLockStack) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| {
        with_current_stack_on(current_cpu_index(), f)
    })
}

/// The held-stack accessor for a caller that already masked interrupts and
/// derived its logical index.
///
/// The masking and the derivation are the caller's obligation here, which is
/// the point: the release path masks once and derived the same index six
/// times, at roughly two hundred cycles apiece.
#[cfg(rustos_boot_image)]
fn with_current_stack_on<R>(cpu: usize, f: impl FnOnce(&mut HeldLockStack) -> R) -> R {
    // SAFETY: one CPU owns its stack and the caller holds interrupts masked for
    // the complete mutation. RustOS does not migrate a running kernel frame.
    f(unsafe { &mut *HELD_STACKS.0[cpu].get() })
}

/// Finds `owner`'s registered stack slot, visiting only registered slots.
#[cfg(rustos_boot_image)]
fn find_task_stack(owner: u64) -> Option<(usize, &'static TaskHeldStack)> {
    for (word_index, word) in TASK_STACK_OCCUPANCY.iter().enumerate() {
        // ORDERING: Acquire observes the owner publication that preceded this
        // occupancy bit being set.
        let mut bits = word.load(Ordering::Acquire);
        while let Some(bit) = next_occupied_bit(&mut bits) {
            let index = word_index * 64 + bit;
            let entry = &TASK_HELD_STACKS[index];
            // ORDERING: Acquire observes the complete task-owned lock stack
            // published before its owner slot was released or retained.
            if entry.owner.load(Ordering::Acquire) == owner {
                return Some((index, entry));
            }
        }
    }
    None
}

#[cfg(rustos_boot_image)]
fn with_task_stack<R>(
    owner: u64,
    create: bool,
    f: impl FnOnce(&mut HeldLockStack) -> R,
) -> Option<R> {
    if let Some((_, entry)) = find_task_stack(owner) {
        // SAFETY: a task cannot execute concurrently on two CPUs, and its
        // stack remains registered until the last held class is released.
        return Some(f(unsafe { &mut *entry.stack.get() }));
    }
    if !create {
        return None;
    }
    let (index, entry) = TASK_HELD_STACKS.iter().enumerate().find(|(_, entry)| {
        // ORDERING: AcqRel claims one empty stack exclusively; Acquire failure
        // observes the winning task owner before another slot is considered.
        entry
            .owner
            .compare_exchange(0, owner, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    })?;
    // ORDERING: Release publishes the owner word before a scan can observe the
    // slot, so a reader that sees the bit also sees the owner it belongs to.
    TASK_STACK_OCCUPANCY[index / 64].fetch_or(1_u64 << (index % 64), Ordering::Release);
    // SAFETY: the successful owner publication gives this task exclusive
    // ownership of the empty stack until release_task_stack().
    Some(f(unsafe { &mut *entry.stack.get() }))
}

/// Deregisters the slot the caller already located.
#[cfg(rustos_boot_image)]
fn release_task_stack_at(index: usize, entry: &'static TaskHeldStack) {
    // SAFETY: the task owns this entry and has just observed an empty stack.
    assert_eq!(unsafe { (*entry.stack.get()).len }, 0);
    // ORDERING: the occupancy bit clears before the owner word, so the slot
    // leaves every scan while it is still unclaimable. Clearing in the other
    // order would let this release erase a new owner's freshly set bit.
    TASK_STACK_OCCUPANCY[index / 64].fetch_and(!(1_u64 << (index % 64)), Ordering::AcqRel);
    // ORDERING: Release publishes all final stack mutations before a new task
    // may acquire and reuse this owner slot.
    entry.owner.store(0, Ordering::Release);
}

/// Takes the lowest set bit out of an occupancy word.
#[cfg(any(rustos_boot_image, test))]
#[inline]
fn next_occupied_bit(bits: &mut u64) -> Option<usize> {
    if *bits == 0 {
        return None;
    }
    let bit = bits.trailing_zeros() as usize;
    *bits &= *bits - 1;
    Some(bit)
}

#[cfg(test)]
mod tests;
