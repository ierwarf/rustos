//! Generation-bound x86_64 TLB shootdown and address-space activation.
//!
//! - **Owner:** `kernel-hal` owns CR3/PCID activation, the active-CPU registry,
//!   the sender-by-target request mailboxes, the paravirtual flush hint and the
//!   acknowledgement deadline.
//! - **Boundary:** `kernel-mm` must hold an `AddressSpaceMutationGuard` across
//!   every page-table edit and frame-reclaim decision.
//! - **Lifecycle:** admit a mutation (per-space stripe lock under a shared
//!   gate; global and retirement mutations take the gate exclusively) → bump
//!   the space's `tlb_gen` → publish an exact request to every CPU that is
//!   running the space (or every eligible CPU for a global mutation) → flush
//!   locally and remotely → acknowledge → permit reuse. A CPU that is not
//!   running the space owes a flush only at its next activation of it.
//! - **Concurrency:** mutations of different address spaces proceed together.
//!   Every wait a sender performs also services the requests addressed to its
//!   own CPU, so two senders waiting on each other cannot deadlock whether or
//!   not interrupts are enabled. No IRQ-time path acquires a protocol lock.
//! - **Failure:** missing eligibility, root mismatch, generation wrap, stale
//!   mailbox, or acknowledgement timeout is an immediate kernel panic.
//! - **Forbidden:** no CR3 write outside this module after SMP admission, no
//!   frame reclaim before guard completion, and no handler-side lock.
//! - **Evidence:** `tlb-shootdown-lifecycle`.
//!
//! # Delivery contract
//!
//! Every target has either performed, or durably owes before it next runs the
//! space, a flush covering this generation. Three mechanisms satisfy it and are
//! interchangeable under that one contract: an acknowledged IPI; a PCID binding
//! whose applied generation is behind the space's `tlb_gen`, which forces a
//! flush at the next activation; and the KVM paravirtual hint, where the host
//! flushes a preempted vCPU before it runs again.
//!
//! # Unacknowledged-target policy
//!
//! The supported envelope has no CPU hot-remove, so a target that does not
//! acknowledge within `ACK_LIVENESS_TIMEOUT_NS` cannot be retired and its
//! outstanding translation cannot be proven dead. The chosen policy is
//! therefore **system fail-stop**, not CPU quarantine: the watchdog panics
//! while the frame is still held behind its mutation guard. No timeout on this
//! path may ever authorize reuse, since that would free a frame a live CPU may
//! still translate.
//!
//! The deadline is a dead-owner horizon, not a latency budget. A virtualized
//! target can be descheduled by its host for a long time while remaining
//! healthy; the paravirtual hint removes exactly that case from the wait, and
//! the retry IPI carries liveness for what remains.

#[cfg(rustos_boot_image)]
use core::hint::spin_loop;
#[cfg(rustos_boot_image)]
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize};
#[cfg(any(rustos_boot_image, test))]
use core::sync::atomic::{AtomicU64, Ordering};

use nucleus_core::util::lockdep::{LockClass, TrackedSpinGuard, TrackedSpinLock};
use nucleus_core::util::cache_padded::CachePadded;
use x86_64::PhysAddr;
#[cfg(rustos_boot_image)]
use x86_64::instructions::interrupts;
#[cfg(rustos_boot_image)]
use x86_64::instructions::tlb;

#[cfg(rustos_boot_image)]
use super::acpi::MAX_SUPPORTED_CPUS;

const PAGE_SIZE: u64 = 4096;
#[cfg(any(rustos_boot_image, test))]
const GLOBAL_SCOPE: u64 = 0;
#[cfg(any(rustos_boot_image, test))]
/// A delayed virtual CPU may legitimately miss one host scheduling quantum.
/// Retry notification at this bound; it is not a CPU-failure verdict.
const ACK_RETRY_NS: u64 = 100_000_000;
/// The boot-static SMP envelope is fail-stop. Only this longer liveness
/// watchdog may classify a target as unable to participate in safe reclaim.
#[cfg(rustos_boot_image)]
const ACK_LIVENESS_TIMEOUT_NS: u64 = 2_000_000_000;
#[cfg(rustos_boot_image)]
const PROTOCOL_ACQUIRE_TIMEOUT_NS: u64 = ACK_LIVENESS_TIMEOUT_NS;

/// Address spaces hash onto this many mutation locks and generation counters.
/// A collision only serializes two spaces and makes one of them flush once
/// more; it can never skip a flush.
const STRIPES: usize = 256;
/// Exclusive gate for full global and CPU-admission mutations.
/// Per-space mutations read this fast-path flag (which stays Shared in L1
/// when no global mutation is active) and publish occupancy strictly in their
/// own `SHARED_ACTIVE[cpu]` cache line (Dekker `SeqCst` pair).
#[cfg(rustos_boot_image)]
static GLOBAL_GATE: CachePadded<AtomicBool> = CachePadded::new(AtomicBool::new(false));
/// Per-CPU count of in-flight shared mutations (per-space edits and inactive
/// root retirements). Only the owning CPU modifies its slot while interrupts
/// are disabled.
#[cfg(rustos_boot_image)]
static SHARED_ACTIVE: [CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS] =
    [const { CachePadded::new(AtomicU64::new(0)) }; MAX_SUPPORTED_CPUS];

type ProtocolLock = TrackedSpinLock<(), { LockClass::TlbShootdown as u8 }>;
type ProtocolGuard = TrackedSpinGuard<'static, (), { LockClass::TlbShootdown as u8 }>;

/// Serializes global, retirement and admission mutations among themselves.
static GLOBAL_LOCK: ProtocolLock = TrackedSpinLock::new(());
/// Serializes mutations of the spaces that hash to one stripe.
/// Independent stripes and CPU-owned hot words occupy separate cache lines:
/// an unrelated switch or allocation must not invalidate their neighbours.
static SPACE_LOCKS: [CachePadded<ProtocolLock>; STRIPES] =
    [const { CachePadded::new(TrackedSpinLock::new(())) }; STRIPES];
/// `tlb_gen` of each stripe: the number of mutations whose flush is owed.
#[cfg(rustos_boot_image)]
static SPACE_GEN: [CachePadded<AtomicU64>; STRIPES] =
    [const { CachePadded::new(AtomicU64::new(0)) }; STRIPES];
/// Each sender's own monotonic request generation; only the sender writes it.
#[cfg(rustos_boot_image)]
static SENDER_GEN: [CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS] =
    [const { CachePadded::new(AtomicU64::new(0)) }; MAX_SUPPORTED_CPUS];
/// Bit `s` of `PENDING[t]` is set while sender `s` has an unserviced request
/// for target `t`.
#[cfg(rustos_boot_image)]
static PENDING: [CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS] =
    [const { CachePadded::new(AtomicU64::new(0)) }; MAX_SUPPORTED_CPUS];
#[cfg(rustos_boot_image)]
type Mailbox = [[CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS]; MAX_SUPPORTED_CPUS];
#[cfg(rustos_boot_image)]
const fn mailbox() -> Mailbox {
    [const { [const { CachePadded::new(AtomicU64::new(0)) }; MAX_SUPPORTED_CPUS] }; MAX_SUPPORTED_CPUS]
}
/// `[sender][target]` request payload. A request is valid once its generation
/// is published; the sender owns the slot until the target acknowledges it.
#[cfg(rustos_boot_image)]
static REQUEST_ROOT: Mailbox = mailbox();
#[cfg(rustos_boot_image)]
static REQUEST_SPACE_GEN: Mailbox = mailbox();
#[cfg(rustos_boot_image)]
static REQUEST_GENERATION: Mailbox = mailbox();
#[cfg(rustos_boot_image)]
static ACK_GENERATION: Mailbox = mailbox();

#[cfg(rustos_boot_image)]
static ACTIVE_ROOT: [CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS] =
    [const { CachePadded::new(AtomicU64::new(0)) }; MAX_SUPPORTED_CPUS];
#[cfg(rustos_boot_image)]
static SHOOTDOWN_ELIGIBLE: [AtomicBool; MAX_SUPPORTED_CPUS] =
    [const { AtomicBool::new(false) }; MAX_SUPPORTED_CPUS];

// ---------------------------------------------------------------------------
// PCID: dynamic address-space identifiers with per-CPU bindings.
// ---------------------------------------------------------------------------

/// Dynamic identifiers per CPU. Identifier `k` is PCID `k + 1`; PCID 0 is the
/// one every pre-admission CR3 write used and is never bound.
#[cfg(rustos_boot_image)]
const ASID_SLOTS: usize = 6;
/// CR4.PGE (Page Global Enable).
#[cfg(rustos_boot_image)]
const CR4_PGE_BIT: u64 = 1 << 7;
/// CR4.PCIDE.
#[cfg(rustos_boot_image)]
const CR4_PCIDE_BIT: u64 = 1 << 17;
/// CR3 bit 63: keep the target PCID's translations.
#[cfg(any(rustos_boot_image, test))]
const CR3_NOFLUSH: u64 = 1 << 63;

#[cfg(rustos_boot_image)]
static CPU_PCID: [AtomicBool; MAX_SUPPORTED_CPUS] =
    [const { AtomicBool::new(false) }; MAX_SUPPORTED_CPUS];
#[cfg(rustos_boot_image)]
static ASID_ROOT: [CachePadded<[AtomicU64; ASID_SLOTS]>; MAX_SUPPORTED_CPUS] =
    [const { CachePadded::new([const { AtomicU64::new(0) }; ASID_SLOTS]) }; MAX_SUPPORTED_CPUS];
/// Space generation this CPU's tagged translations are known to include.
#[cfg(rustos_boot_image)]
static ASID_APPLIED: [CachePadded<[AtomicU64; ASID_SLOTS]>; MAX_SUPPORTED_CPUS] =
    [const { CachePadded::new([const { AtomicU64::new(0) }; ASID_SLOTS]) }; MAX_SUPPORTED_CPUS];
#[cfg(rustos_boot_image)]
static ASID_NEXT_VICTIM: [CachePadded<AtomicUsize>; MAX_SUPPORTED_CPUS] =
    [const { CachePadded::new(AtomicUsize::new(0)) }; MAX_SUPPORTED_CPUS];

// ---------------------------------------------------------------------------
// KVM paravirtual TLB flush.
// ---------------------------------------------------------------------------

/// `MSR_KVM_STEAL_TIME`.
#[cfg(rustos_boot_image)]
const MSR_KVM_STEAL_TIME: u32 = 0x4b56_4d03;
/// CPUID.0x40000001:EAX feature bits.
#[cfg(rustos_boot_image)]
const KVM_FEATURE_STEAL_TIME: u32 = 1 << 5;
#[cfg(rustos_boot_image)]
const KVM_FEATURE_PV_TLB_FLUSH: u32 = 1 << 9;
/// The host sets this while the vCPU is scheduled out.
#[cfg(any(rustos_boot_image, test))]
const KVM_VCPU_PREEMPTED: u8 = 1 << 0;
/// The guest sets this to ask the host to flush before the vCPU runs again.
#[cfg(any(rustos_boot_image, test))]
const KVM_VCPU_FLUSH_TLB: u8 = 1 << 1;

/// `struct kvm_steal_time`: 64 bytes, 64-byte aligned, shared with the host,
/// which updates it asynchronously, so every field is atomic.
#[cfg(rustos_boot_image)]
#[repr(C, align(64))]
struct StealTime {
    steal: AtomicU64,
    version: AtomicU32,
    flags: AtomicU32,
    preempted: AtomicU8,
    pad: [AtomicU8; 3],
    reserved: [AtomicU32; 11],
}
#[cfg(rustos_boot_image)]
const _: [(); 64] = [(); core::mem::size_of::<StealTime>()];
#[cfg(rustos_boot_image)]
const _: [(); 16] = [(); core::mem::offset_of!(StealTime, preempted)];
#[cfg(rustos_boot_image)]
#[allow(clippy::declare_interior_mutable_const)]
const STEAL_TIME_INIT: StealTime = StealTime {
    steal: AtomicU64::new(0),
    version: AtomicU32::new(0),
    flags: AtomicU32::new(0),
    preempted: AtomicU8::new(0),
    pad: [const { AtomicU8::new(0) }; 3],
    reserved: [const { AtomicU32::new(0) }; 11],
};
#[cfg(rustos_boot_image)]
static STEAL_TIME: [StealTime; MAX_SUPPORTED_CPUS] = [STEAL_TIME_INIT; MAX_SUPPORTED_CPUS];
#[cfg(rustos_boot_image)]
static PV_FLUSH: [AtomicBool; MAX_SUPPORTED_CPUS] =
    [const { AtomicBool::new(false) }; MAX_SUPPORTED_CPUS];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MutationScope {
    AddressSpace(u64),
    Global,
}

/// How a mutation hold participates in the global/shared mutation gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HoldKind {
    /// Per-space mutation (or inactive-root retirement): holds `SHARED_ACTIVE[slot]`
    /// plus a `SPACE_LOCKS` stripe.
    SharedGate { slot: usize },
    /// Full global/admission mutation: holds `GLOBAL_LOCK` plus `GLOBAL_GATE = true`.
    ExclusiveGate,
    /// Higher-half kernel-stack (`PML4[259]`) leaf reclaim: holds `GLOBAL_LOCK`
    /// only, serializing against other global mutations without stalling
    /// unrelated user `SPACE_LOCKS` mutations.
    KernelGlobal,
}

/// What a mutation holds: its serialization lock and gate participation mode.
struct Hold {
    guard: ProtocolGuard,
    kind: HoldKind,
}

pub struct AddressSpaceMutationGuard {
    scope: MutationScope,
    hold: Option<Hold>,
    restore_interrupts: bool,
}

/// A mutation whose exact shootdown quorum has completed.  Holding this value
/// retains serialization while the caller removes ownership metadata and
/// releases frames, but dropping it only unlocks the protocol; it cannot issue
/// a second shootdown for the same mutation generation.
pub struct FlushedAddressSpaceMutationGuard {
    hold: Option<Hold>,
    restore_interrupts: bool,
}

impl AddressSpaceMutationGuard {
    /// Publish an additive mapping transaction and release its serialization
    /// without advancing the TLB generation or sending a shootdown.
    ///
    /// x86 does not retain a translation for a non-present entry. Publishing
    /// freshly initialized child tables and non-present-to-present leaves can
    /// therefore retain every existing translation, including inactive PCIDs.
    /// This is also the completion path for a transaction that changed nothing.
    ///
    /// # Safety
    /// Every changed entry must have been non-present throughout this
    /// transaction, and any older present incarnation must already have had
    /// its required invalidation completed. No present translation, permission,
    /// page size, cache attribute or ancestor permission may change. The caller
    /// must not reclaim a frame or table reachable through an old translation.
    /// Child tables and backing contents must be initialized before publishing
    /// the entry that makes them present.
    pub unsafe fn finish_without_flush(mut self) {
        let Some(hold) = self.hold.take() else {
            panic!(
                "TLB invariant: additive mutation guard completed twice (scope={:?})",
                self.scope
            );
        };
        let restore_interrupts = self.restore_interrupts;
        // The consumed guard no longer owes a flush. Move its one protocol
        // hold to `release`; the dirty-state destructor must not run as well.
        core::mem::forget(self);
        release(hold, restore_interrupts);
    }

    /// Complete a shootdown while retaining mutation serialization.
    ///
    /// Call this after removing a mapping and before releasing or reassigning
    /// any frame that a stale translation could still reach.
    pub fn flush_for_reclaim(mut self) -> FlushedAddressSpaceMutationGuard {
        assert!(
            self.hold.is_some(),
            "TLB invariant: inactive mutation guard attempted a flush"
        );
        #[cfg(rustos_boot_image)]
        finish_shootdown(self.scope, self.restore_interrupts);
        let Some(hold) = self.hold.take() else {
            panic!(
                "TLB invariant: flushed mutation guard lost its protocol lock (scope={:?})",
                self.scope
            );
        };
        let flushed = FlushedAddressSpaceMutationGuard {
            hold: Some(hold),
            restore_interrupts: self.restore_interrupts,
        };
        // `AddressSpaceMutationGuard` has a Drop implementation for the dirty
        // state. Ownership of its protocol guard has moved into the flushed
        // typestate, so suppress that dirty-state destructor exactly once.
        core::mem::forget(self);
        flushed
    }
}

impl Drop for FlushedAddressSpaceMutationGuard {
    fn drop(&mut self) {
        let Some(hold) = self.hold.take() else {
            panic!("TLB invariant: flushed mutation guard completed twice");
        };
        release(hold, self.restore_interrupts);
    }
}

pub fn begin_address_space_mutation(root: PhysAddr) -> AddressSpaceMutationGuard {
    let root = root.as_u64();
    assert!(
        root != 0 && root.is_multiple_of(PAGE_SIZE),
        "TLB invariant: address-space mutation root is invalid"
    );
    let (hold, restore_interrupts) = acquire_space(root);
    AddressSpaceMutationGuard {
        scope: MutationScope::AddressSpace(root),
        hold: Some(hold),
        restore_interrupts,
    }
}

/// Attempts to enter the address-space mutation protocol from an
/// interrupt-disabled synchronous exception path.
///
/// A page fault must not wait for a mutation gate or stripe: it would stall a
/// CPU that a sender may be waiting on. A single try is safe. Failure means the
/// faulting instruction must be restarted so `iretq` restores interrupts and
/// lets the in-flight work finish. Success needs no further proof of absence,
/// because every wait a sender performs services requests addressed to its own
/// CPU, so interrupts staying clear cannot hold up another sender.
pub fn try_begin_address_space_mutation_from_exception(
    root: PhysAddr,
) -> Option<AddressSpaceMutationGuard> {
    let root = root.as_u64();
    assert!(
        root != 0 && root.is_multiple_of(PAGE_SIZE),
        "TLB invariant: exception-time mutation root is invalid"
    );
    #[cfg(rustos_boot_image)]
    {
        assert!(
            !interrupts::are_enabled(),
            "TLB invariant: exception-time mutation entered with interrupts enabled"
        );
    }
    let hold = try_space(root)?;
    Some(AddressSpaceMutationGuard {
        scope: MutationScope::AddressSpace(root),
        hold: Some(hold),
        restore_interrupts: false,
    })
}

pub fn begin_global_mapping_mutation() -> AddressSpaceMutationGuard {
    let (hold, restore_interrupts) = acquire_global();
    AddressSpaceMutationGuard {
        scope: MutationScope::Global,
        hold: Some(hold),
        restore_interrupts,
    }
}

/// Begin a global TLB shootdown strictly for supervisor-only `PML4[259]`
/// kernel-stack leaf reclamation. Serializes against other global mutations
/// via `GLOBAL_LOCK` and still flushes every eligible CPU with `GLOBAL_SCOPE`,
/// but does not assert `GATE_EXCLUSIVE` so unrelated user address-space
/// mutations (`SPACE_LOCKS`) proceed concurrently.
///
/// # Safety
/// Caller must modify only higher-half kernel-stack (`PML4[259]`) leaf PTEs
/// and must never touch user `PML4[0..256]`, admission, or root retirement state.
pub unsafe fn begin_kernel_global_reclaim() -> AddressSpaceMutationGuard {
    let (hold, restore_interrupts) = acquire_kernel_reclaim();
    AddressSpaceMutationGuard {
        scope: MutationScope::Global,
        hold: Some(hold),
        restore_interrupts,
    }
}

/// Hold the space's stripe lock and a shared gate slot (excluding concurrent
/// mutations of `root` as well as global/admission transitions) from the final
/// inactive-root check through the global shootdown completed by the returned
/// guard, without stalling mutations of unrelated address spaces.
pub fn begin_address_space_retirement(root: PhysAddr) -> AddressSpaceMutationGuard {
    let root_raw = root.as_u64();
    assert!(
        root_raw != 0 && root_raw.is_multiple_of(PAGE_SIZE),
        "TLB invariant: retired address-space root is invalid"
    );
    let (hold, restore_interrupts) = acquire_space(root_raw);
    #[cfg(rustos_boot_image)]
    assert_address_space_inactive_locked(root_raw);
    AddressSpaceMutationGuard {
        scope: MutationScope::Global,
        hold: Some(hold),
        restore_interrupts,
    }
}

impl Drop for AddressSpaceMutationGuard {
    fn drop(&mut self) {
        assert!(
            self.hold.is_some(),
            "TLB invariant: mutation guard completed twice"
        );
        #[cfg(rustos_boot_image)]
        finish_shootdown(self.scope, self.restore_interrupts);
        #[cfg(not(rustos_boot_image))]
        let _ = (self.scope, self.restore_interrupts);
        let Some(hold) = self.hold.take() else {
            panic!(
                "TLB invariant: mutation guard lost its protocol lock (scope={:?})",
                self.scope
            );
        };
        release(hold, self.restore_interrupts);
    }
}

/// The stripe an address space hashes onto.
const fn stripe(root: u64) -> usize {
    // Roots are page aligned; mix the frame number so consecutive frames do
    // not walk the stripes in lockstep with allocation order.
    let frame = root >> 12;
    ((frame ^ (frame >> 8) ^ (frame >> 16)) as usize) & (STRIPES - 1)
}

/// Check whether any per-CPU shared mutation slot is still active.
#[cfg(any(rustos_boot_image, test))]
fn any_shared_slot_active(slots: &[CachePadded<AtomicU64>]) -> bool {
    // ORDERING: SeqCst pairs with each entering CPU's SeqCst increment and
    // fence in the Dekker exclusion protocol against `GLOBAL_GATE`.
    slots.iter().any(|slot| slot.load(Ordering::SeqCst) != 0)
}

/// One non-blocking attempt at a per-space mutation: publish occupancy in this
/// CPU's own cache line, re-check `GLOBAL_GATE` (`SeqCst` Dekker pair), then
/// take the stripe lock. A failed check or stripe attempt releases the slot.
fn try_space(root: u64) -> Option<Hold> {
    #[cfg(rustos_boot_image)]
    {
        // Fast path: keep `GLOBAL_GATE` in Shared state when no global writer
        // is active, and avoid touching our own slot if the stripe is busy.
        // ORDERING: Acquire pairs with exclusive gate Release so fast-path readers observe no stale global mutation.
        if GLOBAL_GATE.load(Ordering::Acquire) {
            return None;
        }
        if SPACE_LOCKS[stripe(root)].is_locked() {
            return None;
        }
        let slot = current_cpu_index();
        // ORDERING: SeqCst `fetch_add` (full barrier) + SeqCst load of `GLOBAL_GATE`
        // form the Dekker pair against `acquire_global`. Interrupts are masked
        // for the whole guard lifetime so this CPU cannot migrate off `slot`.
        SHARED_ACTIVE[slot].fetch_add(1, Ordering::SeqCst);
        // ORDERING: SeqCst completes the Dekker pair against `acquire_global`'s scan of `SHARED_ACTIVE`.
        if GLOBAL_GATE.load(Ordering::SeqCst) {
            // ORDERING: Release withdraws occupancy before returning None.
            SHARED_ACTIVE[slot].fetch_sub(1, Ordering::Release);
            return None;
        }
        match SPACE_LOCKS[stripe(root)].try_lock() {
            Some(guard) => Some(Hold {
                guard,
                kind: HoldKind::SharedGate { slot },
            }),
            None => {
                // ORDERING: Release returns the slot to a draining global
                // mutation only after this attempt touched nothing.
                SHARED_ACTIVE[slot].fetch_sub(1, Ordering::Release);
                None
            }
        }
    }
    #[cfg(not(rustos_boot_image))]
    {
        SPACE_LOCKS[stripe(root)].try_lock().map(|guard| Hold {
            guard,
            kind: HoldKind::SharedGate { slot: 0 },
        })
    }
}

/// Block until a per-space mutation is admitted. Returns whether interrupts
/// were enabled on entry and must be restored by `release`.
fn acquire_space(root: u64) -> (Hold, bool) {
    #[cfg(rustos_boot_image)]
    {
        assert_eq!(
            nucleus_core::util::lockdep::irq_context_depth(),
            0,
            "TLB invariant: mutation protocol entered from IRQ context"
        );
        let restore_interrupts = interrupts::are_enabled();
        let mut deadline = super::clock::SpinDeadline::start();
        let mut backoff = 1_u32;
        loop {
            if !GLOBAL_GATE.load(Ordering::Relaxed) && !SPACE_LOCKS[stripe(root)].is_locked() {
                if restore_interrupts {
                    interrupts::disable();
                }
                if let Some(hold) = try_space(root) {
                    return (hold, restore_interrupts);
                }
                if restore_interrupts {
                    // A sender holding the gate or the stripe may need this CPU's
                    // acknowledgement; keep the interrupt window open between
                    // attempts so contention cannot suppress the IPI that lets
                    // that sender finish.
                    interrupts::enable();
                }
            }
            // A caller that entered with interrupts off cannot take the IPI,
            // so it answers its own requests here instead. When interrupts are
            // enabled, skip `without_interrupts` unless a request is pending.
            if !restore_interrupts || PENDING[current_cpu_index()].load(Ordering::Relaxed) != 0 {
                service_requests();
            }
            if deadline.elapsed_nanos() >= PROTOCOL_ACQUIRE_TIMEOUT_NS {
                panic!("TLB invariant: protocol lock acquisition timed out");
            }
            for _ in 0..backoff {
                spin_loop();
            }
            backoff = (backoff << 1).min(64);
        }
    }
    #[cfg(not(rustos_boot_image))]
    {
        (
            Hold {
                guard: SPACE_LOCKS[stripe(root)].lock(),
                kind: HoldKind::SharedGate { slot: 0 },
            },
            false,
        )
    }
}

/// Block until a global mutation holds the gate exclusively: no per-space
/// mutation is in flight and none is admitted until release.
fn acquire_global() -> (Hold, bool) {
    #[cfg(rustos_boot_image)]
    {
        assert_eq!(
            nucleus_core::util::lockdep::irq_context_depth(),
            0,
            "TLB invariant: mutation protocol entered from IRQ context"
        );
        let restore_interrupts = interrupts::are_enabled();
        let mut deadline = super::clock::SpinDeadline::start();
        let mut backoff = 1usize;
        let guard = loop {
            if restore_interrupts {
                interrupts::disable();
            }
            if let Some(guard) = GLOBAL_LOCK.try_lock() {
                break guard;
            }
            if restore_interrupts {
                interrupts::enable();
            }
            service_requests();
            if deadline.elapsed_nanos() >= PROTOCOL_ACQUIRE_TIMEOUT_NS {
                panic!("TLB invariant: protocol lock acquisition timed out");
            }
            for _ in 0..backoff {
                spin_loop();
            }
            backoff = (backoff << 1).min(16);
        };
        // Only this CPU holds `GLOBAL_LOCK`, so `GLOBAL_GATE` is ours alone.
        // ORDERING: SeqCst store + fence precede scanning `SHARED_ACTIVE` in
        // the Dekker pair against `try_space`.
        GLOBAL_GATE.store(true, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        // Drain in-flight shared mutations across all CPU slots. They may be
        // waiting for this CPU's acknowledgement, so the drain keeps servicing
        // requests and, when the caller permits, an interrupt window.
        loop {
            if !any_shared_slot_active(&SHARED_ACTIVE) {
                break;
            }
            if restore_interrupts {
                interrupts::enable();
                spin_loop();
                interrupts::disable();
            }
            service_requests();
            if deadline.elapsed_nanos() >= PROTOCOL_ACQUIRE_TIMEOUT_NS {
                panic!("TLB invariant: protocol drain timed out");
            }
            spin_loop();
        }
        (
            Hold {
                guard,
                kind: HoldKind::ExclusiveGate,
            },
            restore_interrupts,
        )
    }
    #[cfg(not(rustos_boot_image))]
    {
        (
            Hold {
                guard: GLOBAL_LOCK.lock(),
                kind: HoldKind::ExclusiveGate,
            },
            false,
        )
    }
}

/// Acquire `GLOBAL_LOCK` without asserting `GATE_EXCLUSIVE` (see
/// `begin_kernel_global_reclaim`). Still services incoming TLB requests while
/// contending so concurrent senders cannot deadlock.
fn acquire_kernel_reclaim() -> (Hold, bool) {
    #[cfg(rustos_boot_image)]
    {
        assert_eq!(
            nucleus_core::util::lockdep::irq_context_depth(),
            0,
            "TLB invariant: mutation protocol entered from IRQ context"
        );
        let restore_interrupts = interrupts::are_enabled();
        let mut deadline = super::clock::SpinDeadline::start();
        let mut backoff = 1usize;
        let guard = loop {
            if restore_interrupts {
                interrupts::disable();
            }
            if let Some(guard) = GLOBAL_LOCK.try_lock() {
                break guard;
            }
            if restore_interrupts {
                interrupts::enable();
            }
            if !restore_interrupts || PENDING[current_cpu_index()].load(Ordering::Relaxed) != 0 {
                service_requests();
            }
            if deadline.elapsed_nanos() >= PROTOCOL_ACQUIRE_TIMEOUT_NS {
                panic!("TLB invariant: protocol lock acquisition timed out");
            }
            for _ in 0..backoff {
                spin_loop();
            }
            backoff = (backoff << 1).min(16);
        };
        (
            Hold {
                guard,
                kind: HoldKind::KernelGlobal,
            },
            restore_interrupts,
        )
    }
    #[cfg(not(rustos_boot_image))]
    {
        (
            Hold {
                guard: GLOBAL_LOCK.lock(),
                kind: HoldKind::KernelGlobal,
            },
            false,
        )
    }
}

fn release(hold: Hold, restore_interrupts: bool) {
    let Hold { guard, kind } = hold;
    #[cfg(rustos_boot_image)]
    {
        match kind {
            HoldKind::ExclusiveGate => {
                // Keep GLOBAL_LOCK until GLOBAL_GATE is clear. Otherwise a
                // succeeding global owner can raise it before this owner clears
                // it, admitting shared mutations into its critical section.
                // ORDERING: Release publishes the finished global mutation to every
                // per-space mutation admitted after the flag clears.
                GLOBAL_GATE.store(false, Ordering::Release);
                drop(guard);
            }
            HoldKind::KernelGlobal => {
                drop(guard);
            }
            HoldKind::SharedGate { slot } => {
                drop(guard);
                // ORDERING: Release publishes this shared mutation before a global
                // owner's gate drain observes every slot reaching zero.
                SHARED_ACTIVE[slot].fetch_sub(1, Ordering::Release);
            }
        }
        if restore_interrupts {
            // The matching acquisition disabled local interrupts only after
            // recording that they were enabled on entry.
            interrupts::enable();
        }
    }
    #[cfg(not(rustos_boot_image))]
    {
        drop(guard);
        let _ = (kind, restore_interrupts);
    }
}

// ---------------------------------------------------------------------------
// Activation.
// ---------------------------------------------------------------------------

/// The CR3 image for one PCID.
#[cfg(any(rustos_boot_image, test))]
const fn cr3_image(root: u64, pcid: u64, keep_translations: bool) -> u64 {
    root | pcid | if keep_translations { CR3_NOFLUSH } else { 0 }
}

/// Whether a binding's tagged translations may be kept across an activation.
#[cfg(any(rustos_boot_image, test))]
const fn binding_is_current(bound: bool, applied_generation: u64, space_generation: u64) -> bool {
    bound && applied_generation >= space_generation
}

/// Load one address-space root and publish it as this CPU's active root.
///
/// This path runs in timer/software-schedule IRQ context and therefore must
/// never wait for a mutation lock.
///
/// Without PCID a changed activation writes CR3 (discarding every non-global
/// translation) before release-publishing the new root, so a sender either
/// observes the old matching root and targets it, or a root whose preceding CR3
/// write already discarded translations.
///
/// With PCID translations survive a switch, so the order inverts: the root is
/// published first and the space's `tlb_gen` is read afterwards. A sender bumps
/// the generation before it samples roots, hence either it sees this CPU as
/// running the space and sends the request, or this CPU reads the new
/// generation, finds its binding behind, and flushes. Both orders cover a
/// mutation concurrent with the switch.
pub fn activate_address_space(root: PhysAddr) {
    let root_raw = root.as_u64();
    assert!(
        root_raw != 0 && root_raw.is_multiple_of(PAGE_SIZE),
        "TLB invariant: active CR3 root is invalid"
    );
    #[cfg(rustos_boot_image)]
    interrupts::without_interrupts(|| {
        let logical_index = current_cpu_index();
        // ORDERING: Acquire observes this CPU's previous Release publication.
        let active_root = ACTIVE_ROOT[logical_index].load(Ordering::Acquire);
        if !activation_requires_cr3_write(active_root, root_raw) {
            return;
        }
        if CPU_PCID[logical_index].load(Ordering::Relaxed) {
            activate_tagged(logical_index, root_raw);
            return;
        }
        write_cr3_raw(root_raw);
        // ORDERING: Release publishes the active root only after CR3 accepted
        // the same frame. A sender's Acquire may use this value for exact-root
        // target selection only because every changed untagged activation
        // flushes via CR3 before this publication.
        // ORDERING: Release pairs with sender Acquire reads for exact-root target selection.
        ACTIVE_ROOT[logical_index].store(root_raw, Ordering::Release);
    });
}

#[cfg(rustos_boot_image)]
fn activate_tagged(logical_index: usize, root_raw: u64) {
    // ORDERING: SeqCst on the publication and the fence below make this store
    // precede the generation read in the single total order a sender's
    // generation bump and root sampling also participate in.
    ACTIVE_ROOT[logical_index].store(root_raw, Ordering::SeqCst);
    // ORDERING: SeqCst orders the root store ahead of reading `SPACE_GEN`.
    core::sync::atomic::fence(Ordering::SeqCst);
    // ORDERING: SeqCst; read after the root publication above.
    let generation = SPACE_GEN[stripe(root_raw)].load(Ordering::SeqCst);
    let bound = (0..ASID_SLOTS)
        .find(|slot| ASID_ROOT[logical_index][*slot].load(Ordering::Relaxed) == root_raw);
    let keep = binding_is_current(
        bound.is_some(),
        bound.map_or(0, |slot| {
            ASID_APPLIED[logical_index][slot].load(Ordering::Relaxed)
        }),
        generation,
    );
    let slot = bound.unwrap_or_else(|| {
        let victim = ASID_NEXT_VICTIM[logical_index].load(Ordering::Relaxed) % ASID_SLOTS;
        ASID_NEXT_VICTIM[logical_index].store((victim + 1) % ASID_SLOTS, Ordering::Relaxed);
        ASID_ROOT[logical_index][victim].store(root_raw, Ordering::Relaxed);
        victim
    });
    // Interrupts are off, so no request lands between this record and the CR3
    // write that makes it true.
    ASID_APPLIED[logical_index][slot].store(generation, Ordering::Relaxed);
    write_cr3_raw(cr3_image(root_raw, slot as u64 + 1, keep));
}

/// Whether the hardware supports `INVPCID` (valid for type 2 even without PCID).
#[cfg(rustos_boot_image)]
fn invpcid_supported() -> bool {
    // SAFETY: CPUID is unprivileged and side-effect free.
    #[allow(unused_unsafe)]
    let leaf7 = unsafe { core::arch::x86_64::__cpuid_count(7, 0) };
    leaf7.ebx & (1 << 10) != 0
}

/// Whether the hardware supports global page table entries (`CR4.PGE`).
#[cfg(rustos_boot_image)]
fn pge_supported() -> bool {
    // SAFETY: CPUID is unprivileged and side-effect free.
    #[allow(unused_unsafe)]
    let leaf1 = unsafe { core::arch::x86_64::__cpuid(1) };
    leaf1.edx & (1 << 13) != 0
}

/// Whether the hardware can run tagged address spaces under this design.
#[cfg(rustos_boot_image)]
fn pcid_supported() -> bool {
    // SAFETY: CPUID is unprivileged and side-effect free.
    #[allow(unused_unsafe)]
    let leaf1 = unsafe { core::arch::x86_64::__cpuid(1) };
    let pcid = leaf1.ecx & (1 << 17) != 0;
    pcid && invpcid_supported()
}

#[cfg(rustos_boot_image)]
fn read_cr4() -> u64 {
    let cr4: u64;
    // SAFETY: reading CR4 has no side effects and takes no operand.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    cr4
}

/// `INVPCID` types.
#[cfg(rustos_boot_image)]
#[derive(Clone, Copy)]
enum Invpcid {
    /// One PCID, global entries retained.
    SingleContext(u64),
    /// Every PCID including global entries.
    AllContexts,
}

#[cfg(rustos_boot_image)]
fn invpcid(kind: Invpcid) {
    let (ty, pcid): (u64, u64) = match kind {
        Invpcid::SingleContext(pcid) => (1, pcid),
        Invpcid::AllContexts => (2, 0),
    };
    let descriptor: [u64; 2] = [pcid, 0];
    // SAFETY: either CR4.PCIDE is set (with INVPCID), or `kind` is
    // `AllContexts` (type 2) which is valid whenever CPUID reports INVPCID;
    // the descriptor is a valid 128-bit operand for types 1 and 2.
    unsafe {
        core::arch::asm!(
            "invpcid {ty}, [{desc}]",
            ty = in(reg) ty,
            desc = in(reg) descriptor.as_ptr(),
            options(nostack, preserves_flags)
        );
    }
}

/// Discard every translation on this CPU, including global entries when `CR4.PGE` is set.
#[cfg(rustos_boot_image)]
fn flush_all_including_global() {
    let cr4 = read_cr4();
    if cr4 & CR4_PGE_BIT != 0 {
        if invpcid_supported() {
            invpcid(Invpcid::AllContexts);
        } else {
            // SAFETY: toggling CR4.PGE off then back on with IRQs disabled
            // invalidates all global and non-global TLB entries.
            unsafe {
                core::arch::asm!(
                    "mov cr4, {off}",
                    "mov cr4, {on}",
                    off = in(reg) cr4 & !CR4_PGE_BIT,
                    on = in(reg) cr4,
                    options(nostack, preserves_flags),
                );
            }
        }
    } else {
        tlb::flush_all();
    }
}

/// Discard this CPU's translations that a request covers, then record how far
/// the space is applied. Runs on the target (IPI or polling) and on the sender.
#[cfg(rustos_boot_image)]
fn invalidate_local(logical_index: usize, root: u64, space_generation: u64) {
    debug_assert!(!interrupts::are_enabled());
    // ORDERING: Acquire pairs with the Release that published tagged mode after its CR3 load.
    if !CPU_PCID[logical_index].load(Ordering::Acquire) {
        if root == GLOBAL_SCOPE {
            flush_all_including_global();
        } else {
            tlb::flush_all();
        }
        return;
    }
    if root == GLOBAL_SCOPE {
        // Read the generations before the flush: a bump that lands after the
        // read is not covered by it and must stay owed.
        let mut seen = [0u64; ASID_SLOTS];
        for (slot, value) in seen.iter_mut().enumerate() {
            let bound = ASID_ROOT[logical_index][slot].load(Ordering::Relaxed);
            *value = if bound == 0 {
                0
            } else {
                // ORDERING: SeqCst reads the generation in the total order a mutation bumps it in; read before the flush so a later bump stays owed.
                SPACE_GEN[stripe(bound)].load(Ordering::SeqCst)
            };
        }
        invpcid(Invpcid::AllContexts);
        for (slot, value) in seen.iter().enumerate() {
            record_applied_generation(logical_index, slot, *value);
        }
        return;
    }
    for slot in 0..ASID_SLOTS {
        if ASID_ROOT[logical_index][slot].load(Ordering::Relaxed) == root {
            invpcid(Invpcid::SingleContext(slot as u64 + 1));
            record_applied_generation(logical_index, slot, space_generation);
        }
    }
}

#[cfg(rustos_boot_image)]
fn record_applied_generation(logical_index: usize, slot: usize, generation: u64) {
    // ORDERING: Relaxed; only this CPU accesses its PCID binding, with local
    // interrupts masked by activation, admission, or the request-service
    // bracket. Preserve monotonicity without a locked read-modify-write.
    let applied = &ASID_APPLIED[logical_index][slot];
    applied.store(applied.load(Ordering::Relaxed).max(generation), Ordering::Relaxed);
}

/// Complete the pre-dispatch admission barrier for the current CPU.
///
/// An AP is not a shootdown target before this call. Enabling tagged address
/// spaces and reloading CR3 immediately before eligibility closes the
/// parked-to-online window without requiring a generation token in the
/// no-payload reschedule protocol.
pub fn admit_current_cpu_online() {
    #[cfg(rustos_boot_image)]
    {
        let (hold, restore_interrupts) = acquire_global();
        let logical_index = current_cpu_index();
        // ORDERING: Acquire observes the root published by activation.
        let root = ACTIVE_ROOT[logical_index].load(Ordering::Acquire);
        assert_ne!(
            root, 0,
            "TLB invariant: CPU admitted online without an active root"
        );
        if pcid_supported() {
            enable_tagged_address_spaces(logical_index, root);
        } else {
            write_cr3_raw(root);
        }
        // Enable global kernel mappings only after cache/MTRR initialization
        // (which checks CR4.PGE == 0) and after the admission flush above.
        if pge_supported() {
            enable_global_pages();
        }
        super::fsgsbase::enable_for_cpu(logical_index);
        // ORDERING: Release/AcqRel publishes eligibility only after the admission
        // reload discarded every translation acquired while parked; failure
        // Acquire reads the current state.
        assert!(
            SHOOTDOWN_ELIGIBLE[logical_index]
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "TLB invariant: CPU admitted to shootdowns twice"
        );
        release(hold, restore_interrupts);
    }
}

#[cfg(rustos_boot_image)]
fn enable_global_pages() {
    let cr4 = read_cr4();
    if cr4 & CR4_PGE_BIT != 0 {
        return;
    }
    // SAFETY: CPUID.01H:EDX[13] reported PGE, IRQs are disabled, and only
    // supervisor-only kernel image, direct-map, MMIO-window, and
    // globally-shot-down kernel stack leaves carry `PageTableFlags::GLOBAL`.
    unsafe {
        core::arch::asm!(
            "mov cr4, {value}",
            value = in(reg) cr4 | CR4_PGE_BIT,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(rustos_boot_image)]
fn enable_tagged_address_spaces(logical_index: usize, root: u64) {
    assert_eq!(
        read_cr4() & CR4_PCIDE_BIT,
        0,
        "TLB invariant: CR4.PCIDE was already set at admission"
    );
    // SAFETY: CR4.PCIDE may be set only while CR3[11:0] is zero, which every
    // pre-admission CR3 write guaranteed; PCID and INVPCID were checked.
    unsafe {
        core::arch::asm!(
            "mov {tmp}, cr4",
            "or {tmp}, {bit}",
            "mov cr4, {tmp}",
            tmp = out(reg) _,
            bit = in(reg) CR4_PCIDE_BIT,
            options(nostack)
        );
    }
    // ORDERING: SeqCst; admission records the generation this first binding is current with.
    let generation = SPACE_GEN[stripe(root)].load(Ordering::SeqCst);
    ASID_ROOT[logical_index][0].store(root, Ordering::Relaxed);
    ASID_APPLIED[logical_index][0].store(generation, Ordering::Relaxed);
    ASID_NEXT_VICTIM[logical_index].store(1, Ordering::Relaxed);
    // Flush the entire TLB, including entries tagged with the pre-admission
    // PCID 0, then load the root under its first dynamic PCID.
    invpcid(Invpcid::AllContexts);
    write_cr3_raw(cr3_image(root, 1, false));
    // ORDERING: Release publishes the mode only after the root is loaded in it.
    CPU_PCID[logical_index].store(true, Ordering::Release);
}

#[cfg(rustos_boot_image)]
fn assert_address_space_inactive_locked(root_raw: u64) {
    for logical_index in 0..MAX_SUPPORTED_CPUS {
        // ORDERING: Acquire pairs with activation publication and online
        // admission while the exclusive gate excludes a concurrent mutation.
        if SHOOTDOWN_ELIGIBLE[logical_index].load(Ordering::Acquire)
            && ACTIVE_ROOT[logical_index].load(Ordering::Acquire) == root_raw
        {
            panic!(
                "TLB invariant: address-space root {root_raw:#x} reclaimed while active on logical CPU {logical_index}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Paravirtual flush.
// ---------------------------------------------------------------------------

#[cfg(rustos_boot_image)]
struct StackLine {
    buf: [u8; 384],
    len: usize,
}

#[cfg(rustos_boot_image)]
impl StackLine {
    const fn new() -> Self {
        Self {
            buf: [0; 384],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[cfg(rustos_boot_image)]
impl core::fmt::Write for StackLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let copy_len = bytes.len().min(self.buf.len().saturating_sub(self.len));
        self.buf[self.len..self.len + copy_len].copy_from_slice(&bytes[..copy_len]);
        self.len += copy_len;
        Ok(())
    }
}

#[cfg(rustos_boot_image)]
#[derive(Clone, Copy)]
struct KvmPvFlushProbe {
    offered: bool,
    hypervisor_present: bool,
    kvm: bool,
    max_leaf: u32,
    features_eax: u32,
}

#[cfg(rustos_boot_image)]
fn kvm_paravirtual_flush_probe() -> KvmPvFlushProbe {
    // SAFETY: CPUID is unprivileged and side-effect free.
    #[allow(unused_unsafe)]
    let (leaf1, hypervisor) = unsafe {
        (
            core::arch::x86_64::__cpuid(1),
            core::arch::x86_64::__cpuid(0x4000_0000),
        )
    };
    let hypervisor_present = leaf1.ecx & (1 << 31) != 0;
    let kvm = hypervisor_present
        && hypervisor.ebx == 0x4b4d_564b
        && hypervisor.ecx == 0x564b_4d56
        && hypervisor.edx == 0x4d;
    let features_eax = if kvm && hypervisor.eax >= 0x4000_0001 {
        // SAFETY: as above, a supported hypervisor leaf.
        #[allow(unused_unsafe)]
        unsafe {
            core::arch::x86_64::__cpuid(0x4000_0001).eax
        }
    } else {
        0
    };
    let offered = kvm
        && hypervisor.eax >= 0x4000_0001
        && features_eax & KVM_FEATURE_STEAL_TIME != 0
        && features_eax & KVM_FEATURE_PV_TLB_FLUSH != 0;
    KvmPvFlushProbe {
        offered,
        hypervisor_present,
        kvm,
        max_leaf: hypervisor.eax,
        features_eax,
    }
}

#[cfg(rustos_boot_image)]
fn log_paravirtual_flush_capability_once(logical_index: usize, probe: KvmPvFlushProbe) {
    static PV_CAP_LOGGED: AtomicBool = AtomicBool::new(false);
    // ORDERING: Relaxed/AcqRel one-shot latch; lock-free across boot CPUs.
    if PV_CAP_LOGGED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let mut line = StackLine::new();
    let _ = core::fmt::write(
        &mut line,
        format_args!(
            "tlb-pv-flush-cap: cpu={} offered={} hv={} kvm={} max_leaf={:#x} features={:#x} steal_time={} pv_tlb_flush={}",
            logical_index,
            probe.offered,
            probe.hypervisor_present,
            probe.kvm,
            probe.max_leaf,
            probe.features_eax,
            probe.features_eax & KVM_FEATURE_STEAL_TIME != 0,
            probe.features_eax & KVM_FEATURE_PV_TLB_FLUSH != 0,
        ),
    );
    crate::debug::write_debugcon_only_line(line.as_bytes());
    crate::debug::record_milestone(
        crate::debug::LogCategory::Sched,
        "tlb-pv-flush-cap",
        u64::from(probe.offered),
        (u64::from(probe.features_eax) << 32) | u64::from(probe.max_leaf),
    );
}

/// Offer this CPU's steal-time area to a KVM host so the host reports when the
/// vCPU is preempted and can flush its TLB on resume. Feature-detected: on any
/// other hypervisor, or bare metal, this does nothing and shootdowns use IPIs.
///
/// `translate` maps a kernel virtual address to its guest-physical address.
pub fn enable_paravirtual_flush(translate: fn(u64) -> u64) {
    #[cfg(rustos_boot_image)]
    {
        let logical_index = current_cpu_index();
        let probe = kvm_paravirtual_flush_probe();
        log_paravirtual_flush_capability_once(logical_index, probe);
        if !probe.offered {
            return;
        }
        let area = &STEAL_TIME[logical_index] as *const StealTime as u64;
        let physical = translate(area);
        assert!(
            physical.is_multiple_of(64),
            "TLB invariant: steal-time area is not 64-byte aligned"
        );
        // SAFETY: the CPUID leaf advertised steal time; bit 0 enables it and
        // the area is a static the host may write for the rest of the boot.
        unsafe {
            x86_64::registers::model_specific::Msr::new(MSR_KVM_STEAL_TIME).write(physical | 1);
        }
        // ORDERING: Release publishes the enabled state after the MSR write.
        PV_FLUSH[logical_index].store(true, Ordering::Release);
    }
    #[cfg(not(rustos_boot_image))]
    let _ = translate;
}

/// Whether a mutation of this scope may leave a preempted target to its host.
///
/// Address-space mutations free frames that a target's IRQ-off software walk
/// (the lock-free fault walk) may still be about to read; a host flush on
/// resume does not exclude that, an acknowledgement does. Global and retirement
/// mutations free no frame reachable by such a walk.
#[cfg(any(rustos_boot_image, test))]
const fn paravirtual_skip_admissible(mutation_root: u64) -> bool {
    mutation_root == GLOBAL_SCOPE
}

/// Ask the host to flush a preempted vCPU instead of interrupting it.
///
/// Returns true when the target was marked: the host flushes its TLB before the
/// vCPU runs again, so the sender need not wait for it. A vCPU that is running,
/// or halted rather than preempted, is not marked and gets the IPI.
#[cfg(any(rustos_boot_image, test))]
fn paravirtual_flush_claimed(preempted: &core::sync::atomic::AtomicU8) -> bool {
    // ORDERING: Acquire observes the host's preempted byte before deciding to claim a flush.
    let state = preempted.load(Ordering::Acquire);
    state & KVM_VCPU_PREEMPTED != 0
        && preempted
            .compare_exchange(
                state,
                state | KVM_VCPU_FLUSH_TLB,
                // ORDERING: AcqRel claims the host flush before the sender stops waiting for this target.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
}

// ---------------------------------------------------------------------------
// The shootdown.
// ---------------------------------------------------------------------------

#[cfg(rustos_boot_image)]
fn finish_shootdown(scope: MutationScope, caller_had_interrupts: bool) {
    let current = current_cpu_index();
    let mutation_root = scope_root(scope);
    // The space's generation moves before any root is sampled, so an activation
    // racing with this mutation either is seen below or reads the new
    // generation and flushes.
    let space_generation = match scope {
        MutationScope::AddressSpace(root) => {
            // ORDERING: SeqCst pairs with the activation's published root and
            // generation read; see `activate_address_space`.
            let previous = SPACE_GEN[stripe(root)].fetch_add(1, Ordering::SeqCst);
            let Some(next) = previous.checked_add(1) else {
                panic!(
                    "TLB invariant: address-space generation wrapped (root={root:#x}, stripe={})",
                    stripe(root)
                );
            };
            next
        }
        MutationScope::Global => 0,
    };
    // ORDERING: SeqCst fence between the generation bump and the root samples.
    core::sync::atomic::fence(Ordering::SeqCst);
    // A shootdown-eligible CPU necessarily passed lifecycle publication and
    // TLB admission (which precedes the final Online state). Before that
    // registry exists there is only the local
    // boot CPU. Read its immutable count directly instead of taking the ACPI
    // mutex and copying the full topology on every address-space mutation.
    let cpu_count = super::smp::cpu_count();
    if cpu_count == 0 {
        flush_all_including_global();
        return;
    }
    // ORDERING: only this sender writes its counter.
    let current_gen = SENDER_GEN[current].load(Ordering::Relaxed);
    let Some(generation) = current_gen.checked_add(1) else {
        panic!("TLB invariant: shootdown generation wrapped (sender={current})");
    };
    // ORDERING: only this sender writes its counter.
    SENDER_GEN[current].store(generation, Ordering::Relaxed);

    let mut targets = [false; MAX_SUPPORTED_CPUS];
    let mut target_apic_ids = [0_u32; MAX_SUPPORTED_CPUS];
    for target in 0..cpu_count {
        // ORDERING: Acquire observes online admission before target selection.
        let eligible = SHOOTDOWN_ELIGIBLE[target].load(Ordering::Acquire);
        // ORDERING: SeqCst pairs with the activation publication above.
        let active_root = ACTIVE_ROOT[target].load(Ordering::SeqCst);
        if target == current || !shootdown_target_is_required(eligible, active_root, mutation_root)
        {
            continue;
        }
        let Some(target_cpu) = super::smp::snapshot(target as u8) else {
            panic!(
                "TLB invariant: admitted target lost its lifecycle descriptor (sender={current}, target={target}, generation={generation})"
            );
        };
        target_apic_ids[target] = target_cpu.apic_id;
        assert_ne!(
            active_root, 0,
            "TLB invariant: eligible target has no active root"
        );
        // A preempted vCPU is flushed by its host before it runs again; the
        // edit being flushed for happened before this point. Only a global or
        // retirement mutation may use this: an address-space mutation frees
        // frames that an IRQ-off software walk on the target may be about to
        // read, and only the target's acknowledgement (which needs it to leave
        // that section) excludes that walk. The host's flush does not.
        if paravirtual_skip_admissible(mutation_root)
            // ORDERING: Acquire pairs with the Release published after the steal-time MSR write.
            && PV_FLUSH[target].load(Ordering::Acquire)
            && paravirtual_flush_claimed(&STEAL_TIME[target].preempted)
        {
            continue;
        }
        // ORDERING: These Relaxed payload fields are not authority on their
        // own; the following Release request generation publishes them all.
        REQUEST_ROOT[current][target].store(mutation_root, Ordering::Relaxed);
        REQUEST_SPACE_GEN[current][target].store(space_generation, Ordering::Relaxed);
        // ORDERING: Release publishes the complete request slot.
        REQUEST_GENERATION[current][target].store(generation, Ordering::Release);
        // ORDERING: Release orders the slot before the target can see the bit.
        PENDING[target].fetch_or(1 << current, Ordering::Release);
        targets[target] = true;
    }

    for target in 0..cpu_count {
        if targets[target] {
            let apic_id = target_apic_ids[target];
            super::msi::send_tlb_shootdown_ipi(apic_id).unwrap_or_else(|error| {
                panic!(
                    "TLB invariant: generation {generation} IPI to logical CPU {} APIC {} failed: {error:?}",
                    target, apic_id
                )
            });
        }
    }

    // The sender flushes unconditionally because it owns the page-table edit
    // even when its current root changed during the mutation transaction. It
    // does so after the IPIs are out, so its own flush overlaps the targets'
    // (Amit et al., concurrent local and remote flush); reclaim still waits for
    // every acknowledgement below.
    invalidate_local(current, mutation_root, space_generation);

    if let Some(class) =
        nucleus_core::util::lockdep::first_held_spin_class_except(LockClass::TlbShootdown as u8)
    {
        note_wait_under_lock(class);
    }
    // One batched deadline spans the complete acknowledgement quorum, so the
    // liveness horizon still covers the whole shootdown rather than resetting
    // per target. The wait services this CPU's own requests, so two senders
    // that target each other cannot deadlock, and opens an interrupt window when
    // the caller had interrupts enabled so the IPI path is live too.
    let mut deadline = super::clock::SpinDeadline::start();
    let mut retry_after = ACK_RETRY_NS;
    for target in 0..cpu_count {
        if !targets[target] {
            continue;
        }
        let apic_id = target_apic_ids[target];
        loop {
            // ORDERING: Acquire observes the target flush preceding its exact
            // acknowledgement publication.
            if ACK_GENERATION[current][target].load(Ordering::Acquire) == generation {
                break;
            }
            service_requests();
            let elapsed = deadline.elapsed_nanos();
            if elapsed >= ACK_LIVENESS_TIMEOUT_NS {
                fail_ack_liveness_timeout(
                    current,
                    target,
                    apic_id,
                    generation,
                    mutation_root,
                    deadline.exact_elapsed_nanos(),
                );
            }
            if advance_retry_deadline(elapsed, &mut retry_after) {
                // The slot remains generation-owned and the frame remains
                // quarantined behind this guard. A duplicate IPI is only a
                // notification retry; the exact generation ACK is idempotent.
                super::msi::send_tlb_shootdown_ipi(apic_id).unwrap_or_else(|error| {
                    panic!(
                        "TLB invariant: generation {generation} retry IPI to logical CPU {} APIC {} failed: {error:?}",
                        target, apic_id
                    )
                });
            }
            if caller_had_interrupts {
                // The mutation disabled interrupts at admission; open a window
                // so a timer or reschedule IPI is not held off for the wait.
                interrupts::enable();
                spin_loop();
                interrupts::disable();
            } else {
                spin_loop();
            }
        }
    }
    let mut acknowledgements = [0u64; MAX_SUPPORTED_CPUS];
    for (target, slot) in acknowledgements.iter_mut().enumerate() {
        // ORDERING: Acquire observes each target flush preceding its exact acknowledgement.
        *slot = ACK_GENERATION[current][target].load(Ordering::Acquire);
    }
    assert!(
        acknowledgements_complete(&targets, &acknowledgements, generation),
        "TLB invariant: reclaim reached without every exact acknowledgement"
    );
}

/// Records, once per lock class, that a shootdown acknowledgement wait began
/// while the sender held another raw lock. Bounded, so it costs one bit test.
#[cfg(rustos_boot_image)]
fn note_wait_under_lock(class: u8) {
    static SEEN: AtomicU64 = AtomicU64::new(0);
    let bit = 1u64 << (class & 63);
    // ORDERING: Relaxed; a once-per-class telemetry latch.
    if SEEN.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Sched,
            "tlb-wait-under-lock",
            u64::from(class),
            0,
        );
    }
}

#[cfg(rustos_boot_image)]
#[cold]
fn write_raw_debugcon_line(bytes: &[u8]) {
    for &byte in core::iter::once(&b'\n')
        .chain(bytes.iter())
        .chain(core::iter::once(&b'\n'))
    {
        // SAFETY: port 0xE9 is the debug console; a single byte write touches
        // no memory or stack, preserves flags, and is ignored if absent.
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") 0x00e9_u16,
                in("al") byte,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}

#[cfg(rustos_boot_image)]
static NMI_DIAG_ARMED: AtomicBool = AtomicBool::new(false);
#[cfg(rustos_boot_image)]
static NMI_DIAG_DONE: AtomicBool = AtomicBool::new(false);
#[cfg(rustos_boot_image)]
static NMI_DIAG_TARGET_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);
#[cfg(rustos_boot_image)]
static NMI_DIAG_RIP: AtomicU64 = AtomicU64::new(0);
#[cfg(rustos_boot_image)]
static NMI_DIAG_RFLAGS: AtomicU64 = AtomicU64::new(0);
#[cfg(rustos_boot_image)]
static NMI_DIAG_RSP: AtomicU64 = AtomicU64::new(0);
#[cfg(rustos_boot_image)]
static NMI_DIAG_CS: AtomicU64 = AtomicU64::new(0);
#[cfg(rustos_boot_image)]
static NMI_DIAG_CR3: AtomicU64 = AtomicU64::new(0);
#[cfg(rustos_boot_image)]
static NMI_DIAG_APIC: [AtomicU64; 7] = [const { AtomicU64::new(0) }; 7];

/// Lock-free NMI snapshot capture invoked only when the fatal TLB liveness
/// watchdog arms an NMI to identify a non-acknowledging CPU.
pub(super) fn capture_nmi_diagnostic(rip: u64, rflags: u64, rsp: u64, cs: u64) -> bool {
    #[cfg(rustos_boot_image)]
    {
        // ORDERING: Acquire pairs with the Release store arming the one-shot NMI diagnostic.
        if !NMI_DIAG_ARMED.load(Ordering::Acquire) {
            return false;
        }
        // ORDERING: Acquire pairs with the Release store publishing the target CPU index.
        let target = NMI_DIAG_TARGET_CPU.load(Ordering::Acquire);
        if target != usize::MAX && current_cpu_index() == target {
            let cr3: u64;
            // SAFETY: reading CR3 has no side effects.
            unsafe {
                core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
            }
            NMI_DIAG_RIP.store(rip, Ordering::Relaxed);
            NMI_DIAG_RFLAGS.store(rflags, Ordering::Relaxed);
            NMI_DIAG_RSP.store(rsp, Ordering::Relaxed);
            NMI_DIAG_CS.store(cs, Ordering::Relaxed);
            NMI_DIAG_CR3.store(cr3, Ordering::Relaxed);
            let apic = super::msi::read_nmi_apic_snapshot();
            for (slot, val) in NMI_DIAG_APIC.iter().zip(apic) {
                slot.store(val, Ordering::Relaxed);
            }
            // ORDERING: Release publishes the captured Relaxed snapshot words before signaling completion.
            NMI_DIAG_DONE.store(true, Ordering::Release);
            return true;
        }
    }
    #[cfg(not(rustos_boot_image))]
    let _ = (rip, rflags, rsp, cs);
    false
}

#[cfg(rustos_boot_image)]
#[cold]
fn fail_ack_liveness_timeout(
    sender_cpu: usize,
    target: usize,
    apic_id: u32,
    generation: u64,
    mutation_root: u64,
    exact_elapsed_ns: u64,
) -> ! {
    // ORDERING: Acquire reads observe the latest published target root and pending IPI mask.
    let target_active_root = ACTIVE_ROOT[target].load(Ordering::Acquire);
    let target_pending = PENDING[target].load(Ordering::Acquire);
    // ORDERING: Acquire reads observe host preemption state and PV flush enable flag before panicking.
    let target_preempted = STEAL_TIME[target].preempted.load(Ordering::Acquire);
    let target_pv_flush = PV_FLUSH[target].load(Ordering::Acquire);
    let target_lock_depth = nucleus_core::util::lockdep::raw_preemption_depth_on(target);
    let target_irq_depth = nucleus_core::util::lockdep::irq_context_depth_on(target);
    let sender_lock_class =
        nucleus_core::util::lockdep::first_held_spin_class_except(LockClass::TlbShootdown as u8);
    // Capture the wedged CPU's live RIP/RFLAGS/RSP/CR3 via one-shot NMI using
    // pure atomic stores (no locks or allocation in the NMI handler).
    NMI_DIAG_DONE.store(false, Ordering::Relaxed);
    // ORDERING: Release publishes target CPU before arming the one-shot NMI handler.
    NMI_DIAG_TARGET_CPU.store(target, Ordering::Release);
    // ORDERING: Release publishes the armed flag after `NMI_DIAG_TARGET_CPU` and `NMI_DIAG_DONE`.
    NMI_DIAG_ARMED.store(true, Ordering::Release);
    let nmi_send = super::msi::send_nmi_ipi(apic_id);
    let mut nmi_captured = false;
    if nmi_send.is_ok() {
        let mut wait = super::clock::SpinDeadline::start();
        while wait.elapsed_nanos() < 200_000_000 {
            // ORDERING: Acquire pairs with the NMI handler's Release store so snapshot words are visible.
            if NMI_DIAG_DONE.load(Ordering::Acquire) {
                nmi_captured = true;
                break;
            }
            spin_loop();
        }
    }
    let nmi_rip = NMI_DIAG_RIP.load(Ordering::Relaxed);
    let nmi_rflags = NMI_DIAG_RFLAGS.load(Ordering::Relaxed);
    let nmi_rsp = NMI_DIAG_RSP.load(Ordering::Relaxed);
    let nmi_cs = NMI_DIAG_CS.load(Ordering::Relaxed);
    let nmi_cr3 = NMI_DIAG_CR3.load(Ordering::Relaxed);
    let nmi_if = u8::from(nmi_rflags & (1 << 9) != 0);
    let apic_id_reg = NMI_DIAG_APIC[0].load(Ordering::Relaxed);
    let apic_tpr = NMI_DIAG_APIC[1].load(Ordering::Relaxed);
    let apic_ppr = NMI_DIAG_APIC[2].load(Ordering::Relaxed);
    let apic_svr = NMI_DIAG_APIC[3].load(Ordering::Relaxed);
    let apic_isr7 = NMI_DIAG_APIC[4].load(Ordering::Relaxed);
    let apic_irr7 = NMI_DIAG_APIC[5].load(Ordering::Relaxed);
    let apic_cr8 = NMI_DIAG_APIC[6].load(Ordering::Relaxed);
    // The panic text below is lost when another CPU, blocked behind the lock
    // this CPU still holds, panics concurrently and prints a nested panic. Emit
    // directly to port 0xE9 instead of `write_debugcon_only_line` so this fatal
    // marker cannot be dropped under debugcon lock contention.
    let mut diag = StackLine::new();
    let _ = core::fmt::write(
        &mut diag,
        format_args!(
            "tlb-ack-liveness-timeout: sender={} target={} apic={:#x} gen={} mutation_root={:#x} active_root={:#x} pending={:#x} preempted={:#x} pv_flush={} target_lock_depth={} target_irq_depth={} sender_lock_class={:?} nmi={} rip={:#x} rflags={:#x} if={} rsp={:#x} cs={:#x} cr3={:#x} aid={:#x} tpr={:#x} ppr={:#x} svr={:#x} isr7={:#x} irr7={:#x} cr8={:#x}",
            sender_cpu,
            target,
            apic_id,
            generation,
            mutation_root,
            target_active_root,
            target_pending,
            target_preempted,
            target_pv_flush,
            target_lock_depth,
            target_irq_depth,
            sender_lock_class,
            nmi_captured,
            nmi_rip,
            nmi_rflags,
            nmi_if,
            nmi_rsp,
            nmi_cs,
            nmi_cr3,
            apic_id_reg,
            apic_tpr,
            apic_ppr,
            apic_svr,
            apic_isr7,
            apic_irr7,
            apic_cr8,
        ),
    );
    write_raw_debugcon_line(diag.as_bytes());
    crate::debug::record_milestone(
        crate::debug::LogCategory::Sched,
        "tlb-ack-liveness-timeout",
        ((target as u64) << 32) | u64::from(apic_id),
        generation,
    );
    panic!(
        "TLB liveness watchdog: generation {generation} retained reclaim quarantine while logical CPU {target} APIC {apic_id} failed to acknowledge after {exact_elapsed_ns}ns (sender={sender_cpu} mutation_root={mutation_root:#x} active_root={target_active_root:#x} pending={target_pending:#x} preempted={target_preempted:#x} pv_flush={target_pv_flush} target_lock_depth={target_lock_depth} target_irq_depth={target_irq_depth} sender_lock_class={sender_lock_class:?})",
    );
}

/// Answer every request addressed to this CPU. Called by the IPI leaf and by
/// each wait a sender performs; either may run first and the other finds the
/// pending set empty, so a duplicate IPI is harmless.
#[cfg(rustos_boot_image)]
fn service_requests() {
    // Acquisition waiters can enter with IRQs enabled. Pin the executing CPU
    // and its PCID bindings until every claimed request has been acknowledged;
    // otherwise a timer switch or nested shootdown could replace a binding
    // between its generation read and INVPCID/applied-generation publication.
    interrupts::without_interrupts(|| {
        let logical_index = current_cpu_index();
        // ORDERING: Acquire observes published requests. A zero is only a
        // polling fast path: a racing sender retains its bit and sends its IPI.
        // Avoid a locked exchange on every empty protocol-wait iteration.
        if PENDING[logical_index].load(Ordering::Acquire) == 0 {
            return;
        }
        // ORDERING: Acquire claims each sender's complete slot behind its bit.
        let mut pending = PENDING[logical_index].swap(0, Ordering::Acquire);
        while pending != 0 {
            let sender = pending.trailing_zeros() as usize;
            pending &= pending - 1;
            // ORDERING: Acquire pairs with the sender's Release generation.
            let generation = REQUEST_GENERATION[sender][logical_index].load(Ordering::Acquire);
            assert_ne!(
                generation, 0,
                "TLB invariant: target received an unpublished shootdown"
            );
            let request_root = REQUEST_ROOT[sender][logical_index].load(Ordering::Relaxed);
            assert!(
                request_root == GLOBAL_SCOPE || request_root.is_multiple_of(PAGE_SIZE),
                "TLB invariant: runtime shootdown scope is invalid"
            );
            let space_generation = REQUEST_SPACE_GEN[sender][logical_index].load(Ordering::Relaxed);
            invalidate_local(logical_index, request_root, space_generation);
            // ORDERING: Release publishes flush completion for the exact generation.
            ACK_GENERATION[sender][logical_index].store(generation, Ordering::Release);
        }
    });
}

pub(super) fn on_interrupt() {
    #[cfg(rustos_boot_image)]
    service_requests();
    super::msi::local_apic_eoi();
}

#[cfg(any(rustos_boot_image, test))]
fn advance_retry_deadline(elapsed: u64, retry_after: &mut u64) -> bool {
    if elapsed >= *retry_after {
        *retry_after = elapsed.saturating_add(ACK_RETRY_NS);
        true
    } else {
        false
    }
}

#[cfg(any(rustos_boot_image, test))]
const fn scope_root(scope: MutationScope) -> u64 {
    match scope {
        MutationScope::AddressSpace(root) => root,
        MutationScope::Global => GLOBAL_SCOPE,
    }
}

#[cfg(any(rustos_boot_image, test))]
const fn shootdown_target_is_required(
    eligible: bool,
    active_root: u64,
    mutation_root: u64,
) -> bool {
    eligible && (mutation_root == GLOBAL_SCOPE || active_root == mutation_root)
}

#[cfg(any(rustos_boot_image, test))]
const fn activation_requires_cr3_write(active_root: u64, requested_root: u64) -> bool {
    active_root != requested_root
}

#[cfg(any(rustos_boot_image, test))]
fn acknowledgements_complete(targets: &[bool], acknowledgements: &[u64], generation: u64) -> bool {
    targets.len() == acknowledgements.len()
        && targets
            .iter()
            .zip(acknowledgements)
            .all(|(target, acknowledgement)| !*target || *acknowledgement == generation)
}

#[cfg(rustos_boot_image)]
fn current_cpu_index() -> usize {
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    assert!(
        logical_index < MAX_SUPPORTED_CPUS,
        "TLB invariant: current logical CPU exceeds capacity"
    );
    logical_index
}

#[cfg(rustos_boot_image)]
fn write_cr3_raw(image: u64) {
    // SAFETY: the root is page-aligned and owned by kernel-mm. Activation
    // excludes local interrupts; online admission additionally owns the
    // exclusive gate before its mandatory parked-to-online flush. With
    // CR4.PCIDE clear the PCID and no-flush bits of `image` are zero.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) image, options(nostack, preserves_flags));
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicU8, Ordering};

    use super::{
        ACK_RETRY_NS, CR3_NOFLUSH, KVM_VCPU_FLUSH_TLB, KVM_VCPU_PREEMPTED, MutationScope,
        STRIPES, acknowledgements_complete, activation_requires_cr3_write, advance_retry_deadline,
        any_shared_slot_active, binding_is_current, cr3_image, paravirtual_flush_claimed,
        paravirtual_skip_admissible, scope_root, shootdown_target_is_required, stripe,
    };
    use core::sync::atomic::AtomicU64;
    use nucleus_core::util::cache_padded::CachePadded;

    #[test]
    fn global_gate_is_cleared_before_releasing_its_owner_lock() {
        let source = include_str!("tlb_shootdown.rs");
        let release = source.split_once("fn release(hold: Hold").unwrap().1
            .split_once("// Activation.").unwrap().0;
        let exclusive = release.split_once("HoldKind::ExclusiveGate => {").unwrap().1
            .split_once("HoldKind::KernelGlobal => {").unwrap().0;
        assert!(
            exclusive.find("GLOBAL_GATE.store(false, Ordering::Release)").unwrap()
                < exclusive.find("drop(guard)").unwrap()
        );
        let kernel_global = release.split_once("HoldKind::KernelGlobal => {").unwrap().1
            .split_once("HoldKind::SharedGate { slot } => {").unwrap().0;
        assert!(!kernel_global.contains("GLOBAL_GATE."));
        assert!(!kernel_global.contains("SHARED_ACTIVE"));
        let shared = release.split_once("HoldKind::SharedGate { slot } => {").unwrap().1;
        assert!(shared.find("drop(guard)").unwrap() < shared.find("SHARED_ACTIVE[slot].fetch_sub").unwrap());
    }

    #[test]
    fn same_root_activation_preserves_tlb_but_root_change_reloads_cr3() {
        assert!(!activation_requires_cr3_write(0x4000, 0x4000));
        assert!(activation_requires_cr3_write(0, 0x4000));
        assert!(activation_requires_cr3_write(0x4000, 0x5000));
    }

    #[test]
    fn tagged_activation_keeps_translations_only_for_a_current_binding() {
        // A missing binding, or one behind the space's generation, must flush.
        assert!(!binding_is_current(false, 9, 3));
        assert!(!binding_is_current(true, 2, 3));
        assert!(binding_is_current(true, 3, 3));
        assert!(binding_is_current(true, 4, 3));
        assert_eq!(cr3_image(0x4000, 2, true), 0x4000 | 2 | CR3_NOFLUSH);
        assert_eq!(cr3_image(0x4000, 2, false), 0x4002);
        assert_eq!(CR3_NOFLUSH, 1 << 63);
    }

    #[test]
    fn address_space_shootdown_targets_only_matching_active_roots() {
        let root = MutationScope::AddressSpace(0x4000);
        assert_eq!(scope_root(root), 0x4000);
        assert_eq!(scope_root(MutationScope::Global), 0);
        assert!(shootdown_target_is_required(true, 0x4000, 0x4000));
        assert!(!shootdown_target_is_required(true, 0x5000, 0x4000));
        assert!(shootdown_target_is_required(true, 0x5000, 0));
        assert!(!shootdown_target_is_required(false, 0x4000, 0x4000));
    }

    #[test]
    fn reclaim_requires_every_target_to_acknowledge_the_exact_generation() {
        let targets = [false, true, true];
        let mut acknowledgements = [0u64, 7, 6];
        assert!(!acknowledgements_complete(&targets, &acknowledgements, 7));
        acknowledgements[2] = 7;
        assert!(acknowledgements_complete(&targets, &acknowledgements, 7));
        assert!(!acknowledgements_complete(
            &targets[..2],
            &acknowledgements,
            7
        ));
    }

    #[test]
    fn global_drain_waits_for_every_per_cpu_shared_slot() {
        let slots = [
            CachePadded::new(AtomicU64::new(0)),
            CachePadded::new(AtomicU64::new(0)),
            CachePadded::new(AtomicU64::new(0)),
        ];
        assert!(!any_shared_slot_active(&slots));
        slots[2].store(1, Ordering::Release);
        assert!(any_shared_slot_active(&slots));
        slots[0].store(2, Ordering::Release);
        slots[2].store(0, Ordering::Release);
        assert!(any_shared_slot_active(&slots));
        slots[0].store(0, Ordering::Release);
        assert!(!any_shared_slot_active(&slots));
    }

    #[test]
    fn stripes_are_in_range_and_page_neighbours_do_not_share_one() {
        for frame in 0..4096u64 {
            assert!(stripe(frame << 12) < STRIPES);
        }
        let mut used = [false; STRIPES];
        for frame in 0..STRIPES as u64 {
            used[stripe((0x1000 + frame) << 12)] = true;
        }
        assert!(used.iter().filter(|used| **used).count() > STRIPES / 2);
    }

    #[test]
    fn only_global_and_retirement_mutations_may_skip_a_preempted_target() {
        // An address-space mutation frees frames an IRQ-off walk on the target
        // may still read, so it must wait for that target's acknowledgement.
        assert!(paravirtual_skip_admissible(0));
        assert!(!paravirtual_skip_admissible(0x4000));
    }

    #[test]
    fn the_paravirtual_hint_marks_only_a_preempted_vcpu_and_only_once() {
        let running = AtomicU8::new(0);
        assert!(!paravirtual_flush_claimed(&running));
        assert_eq!(running.load(Ordering::Relaxed), 0);

        let preempted = AtomicU8::new(KVM_VCPU_PREEMPTED);
        assert!(paravirtual_flush_claimed(&preempted));
        assert_eq!(
            preempted.load(Ordering::Relaxed),
            KVM_VCPU_PREEMPTED | KVM_VCPU_FLUSH_TLB
        );
        // The flag is idempotent for a second sender.
        assert!(paravirtual_flush_claimed(&preempted));

        // Once the host resumed the vCPU and cleared the byte, it gets an IPI.
        preempted.store(0, Ordering::Relaxed);
        assert!(!paravirtual_flush_claimed(&preempted));
    }

    #[test]
    fn retry_after_progresses_monotonically_across_targets() {
        let mut retry_after = ACK_RETRY_NS;
        // Target 1 waits past the first retry interval and triggers one retry.
        assert!(!advance_retry_deadline(ACK_RETRY_NS - 1, &mut retry_after));
        assert!(advance_retry_deadline(ACK_RETRY_NS + 50_000_000, &mut retry_after));
        assert_eq!(retry_after, 2 * ACK_RETRY_NS + 50_000_000);

        // Moving to target 2 at the same elapsed time must NOT reset retry_after
        // to ACK_RETRY_NS or immediately re-fire; it waits until the monotonic deadline.
        assert!(!advance_retry_deadline(ACK_RETRY_NS + 50_000_000, &mut retry_after));
        assert!(!advance_retry_deadline(2 * ACK_RETRY_NS + 49_999_999, &mut retry_after));
        assert!(advance_retry_deadline(2 * ACK_RETRY_NS + 50_000_000, &mut retry_after));
        assert_eq!(retry_after, 3 * ACK_RETRY_NS + 50_000_000);
    }
}
