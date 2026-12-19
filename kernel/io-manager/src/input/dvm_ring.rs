//! Single-consumer DVM input-ring transport and generation lease.
//!
//! - **Owner:** `kernel-io-manager` owns bounded ingress mechanics; `inputd`
//!   owns decode, focus/session policy, and delivery.
//! - **Boundary:** Shared cursors, sequence, checksum-bearing records, and
//!   consumer identity are untrusted.
//! - **Lifecycle:** Install transport, grant one exact consumer generation,
//!   drain bounded records, revoke/withdraw, and reject old-owner access.
//! - **Concurrency:** MSI-X only advances pending/wake state; normal context
//!   performs bounded copies under explicit producer/consumer ordering.
//! - **Failure:** Malformed record, overrun, owner exit, capacity, and stale
//!   generation terminate or withdraw the exact lease.
//! - **Forbidden:** No decode, focus policy, native-device fallback, multiple
//!   consumers, or polling loop in ring0.
//! - **Evidence:** `dvm-input-ingress` and `input-delivery-lifecycle`.
// RING3-MIGRATION-REFERENCE START: DVM input transport substrate.
// L0 is the sole producer of this fixed ivshmem ring. Ring0 maps the exact
// launch-created aperture, arms one MSI-X wake vector, and drains bounded
// records only for inputd's capability-gated broker. inputd retains all input
// policy, translation, modifier state, and client-read ownership.
mod mapping;

use core::mem::{align_of, size_of};
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence,
};

use driver_domain_protocol::{
    DVM_HOST_SESSION_OBSERVATION_OFFSET, DVM_INPUT_RING_HEADER_BYTES, DvmHostSessionObservation,
    DVM_INPUT_RING_APERTURE_BYTES, DVM_INPUT_RING_CONSUMER_OFFSET,
    DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET, DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY,
    DVM_INPUT_RING_FLAG_RUSTOS_READY, DVM_INPUT_RING_FLAGS_OFFSET, DVM_INPUT_RING_PRODUCER_OFFSET,
    DVM_INPUT_RING_RECORD_BYTES, DVM_INPUT_RING_SLOT_COUNT, DvmInputRingHeader,
};
use crate::io::dvm_cursor::{drain_count, input_cursor_mismatch, outstanding_u64, ring_entry_start};
use rustos_user_abi::syscall::{
    INPUTD_DVM_RECORD_BYTES, INPUTD_DVM_RECORD_FLAG_RESET, InputDvmRecordWire,
};

const IVSHMEM_VENDOR_ID: u16 = 0x1af4;
const IVSHMEM_DEVICE_ID: u16 = 0x1110;
const IVSHMEM_REGISTERS_BAR: usize = 0;
const IVSHMEM_SHARED_MEMORY_BAR: usize = 2;
const IVSHMEM_DOORBELL_OFFSET: usize = 12;
const INPUT_RING_MSIX_VECTOR_COUNT: u16 = 1;
const MSIX_ENTRY_BYTES: usize = 16;
const MSIX_ENTRY_ADDRESS_LOW_OFFSET: usize = 0;
const MSIX_ENTRY_ADDRESS_HIGH_OFFSET: usize = 4;
const MSIX_ENTRY_DATA_OFFSET: usize = 8;
const MSIX_ENTRY_VECTOR_CONTROL_OFFSET: usize = 12;
const MSIX_ENTRY_VECTOR_MASKED: u32 = 1;
const MAX_RECORDS_PER_BROKER_TURN: u64 = 256;
const MAX_ATTACH_ATTEMPTS_PER_BOOT: u8 = 8;

/// Every shared control word is addressed through `Atomic*::from_ptr`; the
/// encoded ring layout remains bytes-on-the-wire rather than a Rust struct.
const fn input_ring_atomic_control_layout_is_valid() -> bool {
    DVM_HOST_SESSION_OBSERVATION_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_HOST_SESSION_OBSERVATION_OFFSET >= DvmInputRingHeader::encoded_len()
        && DVM_HOST_SESSION_OBSERVATION_OFFSET + size_of::<AtomicU64>() <= DVM_INPUT_RING_HEADER_BYTES as usize
        && DVM_INPUT_RING_FLAGS_OFFSET % align_of::<AtomicU32>() == 0
        && DVM_INPUT_RING_PRODUCER_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_CONSUMER_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_FLAGS_OFFSET + size_of::<AtomicU32>() <= DVM_INPUT_RING_PRODUCER_OFFSET
        && DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<AtomicU64>() <= DVM_INPUT_RING_CONSUMER_OFFSET
        && DVM_INPUT_RING_CONSUMER_OFFSET + size_of::<AtomicU64>()
            <= DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET
        && DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<AtomicU64>()
            <= DvmInputRingHeader::encoded_len()
        && size_of::<AtomicU32>() == size_of::<u32>()
        && size_of::<AtomicU64>() == size_of::<u64>()
}

const _: () = assert!(input_ring_atomic_control_layout_is_valid());

const fn shared_control_load_order() -> Ordering {
    // ORDERING: the one load order for shared control words (flags, producer, consumer, wake generation).
    // Acquire pairs with L0's Release publication, so record bytes written before a producer commit are visible.
    Ordering::Acquire
}

const fn shared_control_publish_order() -> Ordering {
    // ORDERING: the one store order for shared control words. Release makes this side's earlier record reads
    // and cursor retirement complete before L0's Acquire load of the word can let it reuse a slot.
    Ordering::Release
}

const fn shared_control_update_order() -> Ordering {
    // ORDERING: read-modify-write order for the flags word and wake generation: acquire L0's latest state and release ours.
    Ordering::AcqRel
}

const fn shared_control_update_failure_order() -> Ordering {
    // ORDERING: failure order of those CAS loops; only reloads the current word for the retry, nothing was stored.
    Ordering::Acquire
}

static INSTALLED: AtomicBool = AtomicBool::new(false);
/// Serialize first attachment and recovery attachment. A concurrent init and
/// inputd broker turn must never reserve two permanent MSI vectors.
static INSTALLING: AtomicBool = AtomicBool::new(false);
// MSI vectors are deliberately permanent once allocated. If a discovered ring
// fails exact MSI-X arming, retrying the same malformed topology would only
// leak vectors; hold it fail-closed until the next boot instead.
static INSTALL_REJECTED: AtomicBool = AtomicBool::new(false);
static INSTALL_REJECTION: AtomicU8 = AtomicU8::new(INSTALL_REJECTION_NONE);
static INSTALL_REJECTION_REPORTED: AtomicBool = AtomicBool::new(false);
static DISCOVERY_REJECTION: AtomicU8 = AtomicU8::new(DISCOVERY_REJECTION_NONE);
static DISCOVERY_IVSHMEM_CANDIDATES: AtomicUsize = AtomicUsize::new(0);
static DISCOVERY_EXACT_APERTURES: AtomicUsize = AtomicUsize::new(0);
static DISCOVERY_EXACT_APERTURE_START: AtomicU64 = AtomicU64::new(0);
/// Both first attach and post-revoke recovery are bounded per boot. A missing
/// or malformed provider must not turn every input poll into a PCI/MMIO probe.
static ATTACH_ATTEMPTS: AtomicU8 = AtomicU8::new(0);
/// A successful revoke may reattach only to the same launch-created PCI
/// aperture. Its fixed leaf vector remains registered and is reused; a new
/// exact-looking ivshmem function is not allowed to inherit that authority.
static MSIX_ARMED: AtomicBool = AtomicBool::new(false);
static ARMED_RESOURCE_START: AtomicU64 = AtomicU64::new(0);
static REVERSE_DOORBELL: AtomicUsize = AtomicUsize::new(0);
static IRQ_PENDING: AtomicBool = AtomicBool::new(false);
/// Admission-readiness epoch: the durable predicate behind inputd's wait for
/// the DVM aperture to be admitted. Every event that can change the answer of
/// `mark_policy_consumer_ready` (install commit, sticky rejection, lifecycle
/// quiescence after revoke or withdraw, a doorbell while no aperture is
/// installed) increments it AFTER publishing its state and BEFORE the waiter
/// sweep, so a waiter that snapshots it before inspecting state and rechecks it
/// after registering cannot sleep through the change.
static ADMISSION_EPOCH: AtomicU64 = AtomicU64::new(0);
static SHARED_ADDR: AtomicUsize = AtomicUsize::new(0);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static CONSUMER: AtomicU64 = AtomicU64::new(0);
static CONSUMER_WAKE_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Non-zero when inputd must observe a revocation barrier before any record
/// from a later transport generation. The broker consumes this atomically.
static RESET_PENDING_GENERATION: AtomicU64 = AtomicU64::new(0);
/// Process capabilities are intentionally process-wide, so two authorized
/// threads can enter the broker concurrently. The shared consumer cursor has
/// exactly one linearization owner per drain turn.
static DRAIN_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static INPUT_LIFECYCLE: crate::transport_lifecycle::TransportLifecycle =
    crate::transport_lifecycle::TransportLifecycle::detached();
static WITHDRAW_PENDING: AtomicBool = AtomicBool::new(false);
static REVOKE_PENDING: AtomicBool = AtomicBool::new(false);
static LIFECYCLE_FINISH_LOCK: AtomicBool = AtomicBool::new(false);
static BROKER_CALLS: AtomicU64 = AtomicU64::new(0);
static RECORDS_COPIED: AtomicU64 = AtomicU64::new(0);
// Bounded drain observability. The host relay fails closed when the ring stays
// full past its credit window, and total record counts cannot distinguish a
// stalled consumer from one that is merely behind. These record how deep the
// backlog actually got and how often a turn lost the single-flight claim, so
// the failure is attributable without re-running with ad-hoc probes.
static OUTSTANDING_HIGH_WATER: AtomicU64 = AtomicU64::new(0);
static OUTSTANDING_HIGH_WATER_REPORTED: AtomicU64 = AtomicU64::new(0);
static DRAIN_CLAIM_LOST: AtomicU64 = AtomicU64::new(0);
static MAPPING_CLAIM_FAILURES: AtomicU64 = AtomicU64::new(0);
static READINESS_POLLS: AtomicU64 = AtomicU64::new(0);
/// Report only when the backlog high-water grows by a full broker turn, which
/// bounds output to at most one line per turn-sized step of the ring.
const OUTSTANDING_REPORT_STEP: u64 = MAX_RECORDS_PER_BROKER_TURN;
static REVOKE_COUNT: AtomicU64 = AtomicU64::new(0);
/// Turns skipped because the aperture prefix was not published yet. Counted so
/// a persistent unpublished region is visible instead of looking like an idle
/// ring.
static UNPUBLISHED_HEADER_TURNS: AtomicU64 = AtomicU64::new(0);

const INSTALL_REJECTION_NONE: u8 = 0;
const INSTALL_REJECTION_ATTACH_BUDGET: u8 = 1;
const INSTALL_REJECTION_APERTURE_CHANGED: u8 = 2;
const INSTALL_REJECTION_MSIX_CAPABILITY: u8 = 3;
const INSTALL_REJECTION_MSIX_VECTOR_COUNT: u8 = 4;
const INSTALL_REJECTION_MSIX_TABLE_RESOURCE: u8 = 5;
const INSTALL_REJECTION_MSIX_TABLE_LENGTH: u8 = 6;
const INSTALL_REJECTION_MSIX_TABLE_OFFSET: u8 = 7;
const INSTALL_REJECTION_MSIX_TABLE_BOUNDS: u8 = 8;
const INSTALL_REJECTION_VECTOR_ALLOCATION: u8 = 9;
const INSTALL_REJECTION_HANDLER_REGISTRATION: u8 = 10;
const INSTALL_REJECTION_MESSAGE: u8 = 11;
const INSTALL_REJECTION_TABLE_MAPPING: u8 = 12;
const INSTALL_REJECTION_DEVICE_CLAIM: u8 = 13;
const INSTALL_REJECTION_NO_DEVICE: u8 = 14;

const DISCOVERY_REJECTION_NONE: u8 = 0;
const DISCOVERY_REJECTION_NO_IVSHMEM: u8 = 1;
const DISCOVERY_REJECTION_SHARED_BAR: u8 = 2;
const DISCOVERY_REJECTION_REGISTER_BAR: u8 = 3;
const DISCOVERY_REJECTION_APERTURE_GEOMETRY: u8 = 4;
const DISCOVERY_REJECTION_REGISTER_GEOMETRY: u8 = 5;
const DISCOVERY_REJECTION_LENGTH: u8 = 6;
const DISCOVERY_REJECTION_MAPPING: u8 = 7;
const DISCOVERY_REJECTION_HEADER: u8 = 8;
const DISCOVERY_REJECTION_REGION: u8 = 9;

struct DrainGuard;

impl Drop for DrainGuard {
    fn drop(&mut self) {
        // ORDERING: Release publishes every cursor/reset mutation before a
        // later broker caller may become the sole drain owner.
        mapping::release_drain(&DRAIN_IN_PROGRESS);
        finish_pending_lifecycle();
    }
}

struct LifecycleFinishGuard;

impl LifecycleFinishGuard {
    fn acquire() -> Self {
        // ORDERING: AcqRel serializes lifecycle drain/withdraw/revoke finish
        // transitions across callers without waiting on in-flight claims.
        while LIFECYCLE_FINISH_LOCK
            .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for LifecycleFinishGuard {
    fn drop(&mut self) {
        // ORDERING: Release publishes all lifecycle/cursor/mapping cleanup to
        // the next finisher.
        LIFECYCLE_FINISH_LOCK.store(false, Ordering::Release);
    }
}

use mapping::try_claim_drain;

struct MappedInputRing {
    device: crate::arch::pci::PciDevice,
    resource_start: u64,
    mapped: *mut u8,
    header: DvmInputRingHeader,
}

/// The shared aperture address is usable only while this exact lifecycle
/// generation holds an admitted claim. The drain owner may inspect and unmap
/// the pointer after `finish_drain`, but ordinary broker/readiness paths must
/// never load or dereference `SHARED_ADDR` without this guard.
struct TransportMappingClaim<'a> {
    lifecycle: Option<crate::transport_lifecycle::TransportClaim<'a>>,
    generation: u64,
    mapped: *mut u8,
}

impl TransportMappingClaim<'_> {
    fn mapped(&self) -> *mut u8 {
        self.mapped
    }

    fn generation(&self) -> u64 {
        self.generation
    }

    fn validate_current(&self) -> bool {
        self.lifecycle
            .as_ref()
            .is_some_and(crate::transport_lifecycle::TransportClaim::validate_current)
    }

    fn epoch(&self) -> u64 {
        self.lifecycle
            .as_ref()
            .map_or(0, crate::transport_lifecycle::TransportClaim::epoch)
    }
}

impl Drop for TransportMappingClaim<'_> {
    fn drop(&mut self) {
        // Release the aperture claim before asking the transport-specific
        // drain owner to observe zero claims and unmap the retired generation.
        drop(self.lifecycle.take());
        finish_pending_lifecycle();
    }
}

fn claim_installed_mapping() -> Option<TransportMappingClaim<'static>> {
    // The claim pins the published mapping until the wrapper's Drop runs.
    let (lifecycle, generation, mapped) = mapping::claim_mapping(
        &INSTALLED, &GENERATION, &SHARED_ADDR, &INPUT_LIFECYCLE,
    )?;
    let mapped = mapped as *mut u8;
    Some(TransportMappingClaim {
        lifecycle: Some(lifecycle),
        generation,
        mapped,
    })
}

/// Independent L0 lifecycle observation. This path does not consume input,
/// trust the DVM-writable network BAR, or grant/retire packet authority.
pub(crate) fn host_session_observation() -> Option<DvmHostSessionObservation> {
    let mapping = claim_installed_mapping()?;
    let word = load_shared_u64(mapping.mapped(), DVM_HOST_SESSION_OBSERVATION_OFFSET);
    if !mapping.validate_current() { return None; }
    DvmHostSessionObservation::decode(word)
}

pub(crate) fn init() {
    let _ = try_install();
}

/// Snapshot of the admission-readiness epoch. A waiter takes this BEFORE it
/// inspects admission state and parks only while it is unchanged.
pub(crate) fn admission_epoch() -> u64 {
    // ORDERING: Acquire pairs with the Release increment in
    // publish_admission_change, so the state published before the bump is
    // visible to the waiter's recheck once it observes the new epoch.
    ADMISSION_EPOCH.load(Ordering::Acquire)
}

/// True once the aperture was refused for a reason that no later event can
/// repair (sticky per boot). The wait broker fails closed instead of parking.
pub(crate) fn install_refused() -> bool {
    // ORDERING: Acquire pairs with the Release store in reject_install.
    INSTALL_REJECTED.load(Ordering::Acquire)
}

/// Publish an admission-state change: bump the epoch, then wake every waiter.
/// Callers publish their state first and hold no lock here; this is the only
/// producer edge of the admission wait and is safe from the MSI-X leaf (it
/// takes no sleeping lock and allocates nothing).
fn publish_admission_change() {
    // ORDERING: Release increment publishes the state written by the caller
    // before any waiter can observe the new epoch.
    ADMISSION_EPOCH.fetch_add(1, Ordering::Release);
    // ORDERING: SeqCst fence closes the store(epoch) -> load(waiter slot)
    // half of the Dekker pair with the waiter's register -> load(epoch).
    fence(Ordering::SeqCst);
    super::wait_queue::wake_input_waiters();
}

fn try_install() -> bool {
    // ORDERING: Acquire pairs with the Release store of INSTALLED (install) and INSTALL_REJECTED (reject_install).
    if INSTALLED.load(Ordering::Acquire) {
        return true;
    }
    if INSTALL_REJECTED.load(Ordering::Acquire) {
        report_install_rejection_once();
        return false;
    }
    // ORDERING: AcqRel CAS admits exactly one installer; Acquire sees the previous installer's Release unlock below,
    // failure Acquire only makes this caller report not-installed.
    if INSTALLING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    let installed = try_install_serialized();
    // ORDERING: Release ends the exclusive install transaction and publishes its writes to the next installer.
    INSTALLING.store(false, Ordering::Release);
    installed
}

fn try_install_serialized() -> bool {
    // ORDERING: Acquire rechecks INSTALLED and INSTALL_REJECTED under the INSTALLING admission, same pairing as try_install.
    if INSTALLED.load(Ordering::Acquire) {
        return true;
    }
    if INSTALL_REJECTED.load(Ordering::Acquire) {
        report_install_rejection_once();
        return false;
    }
    if !consume_attach_attempt() {
        reject_install(INSTALL_REJECTION_ATTACH_BUDGET);
        return false;
    }
    let Some(ring) = find_input_ring() else {
        // PCI enumeration is complete before inputd runs, so a bus with no ivshmem device can never gain one; fail closed now instead of leaving the admission waiter to its expiry. A present device with an unpublished header stays retryable.
        if no_ivshmem_device_discovered() {
            reject_install(INSTALL_REJECTION_NO_DEVICE);
        }
        return false;
    };
    // ORDERING: Acquire pairs with the Release stores of MSIX_ARMED and ARMED_RESOURCE_START below (written by a previous install under INSTALLING).
    if MSIX_ARMED.load(Ordering::Acquire) {
        if ARMED_RESOURCE_START.load(Ordering::Acquire) != ring.resource_start {
            release_mapping(ring.mapped);
            reject_install(INSTALL_REJECTION_APERTURE_CHANGED);
            return false;
        }
    } else {
        if let Err(rejection) = arm_input_ring_interrupt(ring.device) {
            release_mapping(ring.mapped);
            reject_install(rejection);
            return false;
        }
        // ORDERING: Release publishes the armed aperture identity before MSIX_ARMED, so a re-install that Acquires MSIX_ARMED sees the start address.
        ARMED_RESOURCE_START.store(ring.resource_start, Ordering::Release);
        MSIX_ARMED.store(true, Ordering::Release);
    }
    let Some(activation) = INPUT_LIFECYCLE.activate_begin(ring.header.generation) else {
        release_mapping(ring.mapped);
        return false;
    };
    let (previous_flags, _) = update_shared_flags(ring.mapped, |flags| {
        Some(
            (flags & !DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY) | DVM_INPUT_RING_FLAG_RUSTOS_READY,
        )
    })
    .expect("fixed input-ring flag update is unconditional");
    // ORDERING: AcqRel reads the L0-published READY state and releases this
    // RustOS-ready/policy-clear transition to the producer before activation.
    // Install requires the next policy owner to re-publish, so it clears the
    // policy bit. On a re-install that bit was set and an L0 producer is live,
    // and the relay reads the cleared window as a terminal revocation.
    if previous_flags & DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY != 0 {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Input,
            "dvm-input-policy-cleared-by-install",
            ring.header.generation,
            u64::from(previous_flags),
        );
    }
    // ORDERING: Release stores of the mapping address, generation, cursor and wake generation precede the final
    // Release store of INSTALLED; consumers Acquire INSTALLED (or claim through the lifecycle) before using them.
    SHARED_ADDR.store(ring.mapped as usize, Ordering::Release);
    GENERATION.store(ring.header.generation, Ordering::Release);
    CONSUMER.store(ring.header.consumer, Ordering::Release);
    // ORDERING: Release store of the wake generation, part of the install publication ahead of INSTALLED.
    CONSUMER_WAKE_GENERATION.store(ring.header.consumer_wake_generation, Ordering::Release);
    if !activation.commit() {
        // The transport-ready bit was published above; no consumer will ever
        // drain this mapping, so withdraw it before the aperture is released.
        let _ = update_shared_flags(ring.mapped, |flags| {
            Some(
                flags
                    & !(DVM_INPUT_RING_FLAG_RUSTOS_READY
                        | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY),
            )
        });
        // ORDERING: failed activation rolls the words back with Release; INSTALLED was never published, so no reader acts on them.
        SHARED_ADDR.store(0, Ordering::Release);
        GENERATION.store(0, Ordering::Release);
        CONSUMER.store(0, Ordering::Release);
        CONSUMER_WAKE_GENERATION.store(0, Ordering::Release);
        release_mapping(ring.mapped);
        return false;
    }
    // ORDERING: Release publishes INSTALLED after the lifecycle activation committed and every word above was stored.
    INSTALLED.store(true, Ordering::Release);
    signal_input_producer();
    publish_admission_change();
    crate::debug::info!(
        input,
        "DVM input ring ready: fixed {}-slot MSI-X ingress",
        DVM_INPUT_RING_SLOT_COUNT
    );
    true
}

/// Admit DVM production only after inputd's capability-gated ingestion worker
/// has armed its kernel waiter. The transport-ready flag above proves only
/// that MSI-X is armed; it does not prove that the sole ring consumer can
/// advance the cursor.
pub(crate) fn mark_policy_consumer_ready() -> bool {
    finish_pending_lifecycle();
    // ORDERING: Acquire pairs with the Release store of INSTALLED; the lifecycle claim below is the authority.
    if !INSTALLED.load(Ordering::Acquire) && !try_install() {
        return false;
    }
    // ORDERING: serialize with service_pending across reading the header and
    // validating/advancing CONSUMER so concurrent drain turns cannot observe a
    // stale header.consumer vs CONSUMER and falsely revoke the transport.
    while !try_claim_drain(&DRAIN_IN_PROGRESS) {
        core::hint::spin_loop();
    }
    let _drain_guard = DrainGuard;
    let Some(mapping) = claim_installed_mapping() else {
        return false;
    };
    let mapped = mapping.mapped();
    let header = match read_header(mapped) {
        Ok(header) => header,
        Err(HeaderRejection::Unpublished) => {
            UNPUBLISHED_HEADER_TURNS.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        Err(HeaderRejection::Invalid) => {
            revoke("policy-ready-header-invalid");
            return false;
        }
    };
    // ORDERING: Acquire load of the software consumer cursor, which only this broker path (under the drain claim or
    // lifecycle admission) advances with Release (drain owner, policy-ready, withdrawal, install);
    // it is compared against the header's consumer word.
    if header.generation != mapping.generation()
        || header.consumer != CONSUMER.load(Ordering::Acquire)
    {
        revoke("policy-ready-lifecycle-invalid");
        return false;
    }
    let flags = load_shared_flags(mapped);
    let Some(admitted_flags) = admitted_policy_ready_flags(flags) else {
        revoke("policy-ready-transport-not-ready");
        return false;
    };
    if admitted_flags == flags {
        return true;
    }
    // A replacement inputd must never inherit records committed for a dead
    // policy owner. The producer is required to stop while the policy-ready
    // bit is clear, but one already-admitted commit may race that withdrawal.
    // Retire all pre-admission records before publishing the new owner.
    if header.producer != header.consumer {
        // ORDERING: Release retires the prior owner's records before the
        // policy-ready AcqRel update admits L0 production for this owner.
        store_shared_u64(
            mapped,
            DVM_INPUT_RING_CONSUMER_OFFSET,
            header.producer,
            shared_control_publish_order(),
        );
        // ORDERING: Release publishes the retired cursor and the generation-stamped reset barrier for inputd's next drain turn (AcqRel swap).
        CONSUMER.store(header.producer, Ordering::Release);
        RESET_PENDING_GENERATION.store(header.generation, Ordering::Release);
    }
    if update_shared_flags(mapped, |current| {
        (current & DVM_INPUT_RING_FLAG_RUSTOS_READY != 0)
            .then_some(current | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY)
    })
    .is_none()
    {
        revoke("policy-ready-transport-not-ready");
        return false;
    }
    signal_input_producer();
    // ORDERING: AcqRel publishes the exact policy-consumer admission after
    // the retired cursor is visible to the L0 producer.
    crate::debug::record_milestone(
        crate::debug::LogCategory::Input,
        "dvm-input-policy-ready",
        header.generation,
        header.producer,
    );
    true
}

/// Withdraw inputd's policy-consumer lease without reallocating the pinned
/// transport or MSI-X vector.
///
/// Process-exit cleanup invokes this after revoking inputd's service endpoint.
/// Clearing the shared ready bit first stops new L0 admission; advancing the
/// consumer cursor then retires records that no longer have a live semantic
/// owner. A replacement inputd receives a generation-stamped reset barrier
/// before it may publish policy readiness again.
pub(crate) fn withdraw_policy_consumer() {
    // ORDERING: Acquire pairs with the Release store of INSTALLED.
    if !INSTALLED.load(Ordering::Acquire) {
        publish_admission_change();
        return;
    }
    let Some(mapping) = claim_installed_mapping() else {
        publish_admission_change();
        return;
    };
    let mapped = mapping.mapped();
    let (flags, _) = update_shared_flags(mapped, |current| {
        Some(current & !DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY)
    })
    .expect("fixed input-ring policy withdrawal is unconditional");
    // ORDERING: AcqRel withdraws policy readiness before the lifecycle drain
    // publishes its reset barrier and wakes the former policy consumer.
    signal_input_producer();
    let generation = mapping.generation();
    crate::debug::record_milestone(
        crate::debug::LogCategory::Input,
        "dvm-input-policy-withdrawn",
        generation,
        u64::from(flags),
    );
    INPUT_LIFECYCLE.request_drain();
    // ORDERING: the Release pending bit publishes the retired generation and
    // shared-ready withdrawal before any quiescent finisher resets cursors.
    WITHDRAW_PENDING.store(true, Ordering::Release);
    RESET_PENDING_GENERATION.store(generation.max(1), Ordering::Release);
    publish_admission_change();
    drop(mapping);
    wait_for_lifecycle_quiescence("policy-consumer-withdraw");
    crate::debug::warn!(
        input,
        "dvm-input-ring: policy consumer withdrawn generation={}",
        generation
    );
}

fn admitted_policy_ready_flags(flags: u32) -> Option<u32> {
    (flags & DVM_INPUT_RING_FLAG_RUSTOS_READY != 0)
        .then_some(flags | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY)
}

/// Drain a bounded batch only on inputd's broker call. The interrupt callback
/// merely wakes a sleeping poll waiter; it cannot parse a DVM frame or acquire
/// the decoder lock.
pub(crate) fn service_pending(dest: &mut [InputDvmRecordWire]) -> usize {
    BROKER_CALLS.fetch_add(1, Ordering::Relaxed);
    if dest.is_empty() {
        return 0;
    }
    // ORDERING: AcqRel is the one-drain linearization point and observes the
    // prior owner's cursor publication. A losing caller leaves all records and
    // reset authority untouched for the admitted owner or a later turn.
    if !try_claim_drain(&DRAIN_IN_PROGRESS) {
        DRAIN_CLAIM_LOST.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    let _drain_guard = DrainGuard;
    // ORDERING: AcqRel swap takes the pending reset barrier exactly once, pairing with the Release stores that
    // publish a retired generation (revoke, withdraw, install rollback).
    let reset_generation = RESET_PENDING_GENERATION.swap(0, Ordering::AcqRel);
    let mut written = 0;
    if reset_generation != 0 {
        dest[0] = InputDvmRecordWire {
            transport_generation: reset_generation,
            flags: INPUTD_DVM_RECORD_FLAG_RESET,
            len: 0,
            reserved0: 0,
            bytes: [0; INPUTD_DVM_RECORD_BYTES],
        };
        written = 1;
        if written == dest.len() {
            RECORDS_COPIED.fetch_add(1, Ordering::Relaxed);
            return written;
        }
    }
    // ORDERING: Acquire pairs with the Release store of INSTALLED; try_install re-admits under INSTALLING.
    if !INSTALLED.load(Ordering::Acquire) && !try_install() {
        RECORDS_COPIED.fetch_add(written as u64, Ordering::Relaxed);
        return written;
    }
    let Some(mapping) = claim_installed_mapping() else {
        RECORDS_COPIED.fetch_add(written as u64, Ordering::Relaxed);
        return written;
    };
    let mapped = mapping.mapped();
    let generation = mapping.generation();
    let reset_written = written;
    // ORDERING: AcqRel swap clears the interrupt-pending hint before the header is read, so an edge arriving later re-arms it and is not lost.
    let _ = IRQ_PENDING.swap(false, Ordering::AcqRel);
    let header = match read_header(mapped) {
        Ok(header) => header,
        Err(HeaderRejection::Unpublished) => {
            UNPUBLISHED_HEADER_TURNS.fetch_add(1, Ordering::Relaxed);
            RECORDS_COPIED.fetch_add(reset_written as u64, Ordering::Relaxed);
            return reset_written;
        }
        Err(HeaderRejection::Invalid) => {
            revoke("header-invalid");
            RECORDS_COPIED.fetch_add(reset_written as u64, Ordering::Relaxed);
            return reset_written;
        }
    };
    // ORDERING: Acquire of the software cursor, written with Release only by the sole drain owner (this turn) or the lifecycle finisher.
    let mut consumer = CONSUMER.load(Ordering::Acquire);
    // Four independent conditions used to answer with one reason code, and the
    // run said only "cursor-or-generation-invalid". That is the same dead end
    // `report_invalid_header` was written to end for the header checks: a
    // single name over several checks costs a full acceptance run per candidate
    // and can still name none of them. Publish which one fired, with the values
    // that made it fire, before deciding whether it is transient or terminal.
    let mismatch = cursor_generation_mismatch(&header, generation, consumer);
    if mismatch != 0 {
        report_cursor_generation_mismatch(mismatch, &header, generation, consumer);
        revoke("cursor-or-generation-invalid");
        RECORDS_COPIED.fetch_add(reset_written as u64, Ordering::Relaxed);
        return reset_written;
    }
    // ORDERING: the Acquire producer-cursor load in `read_header` pairs with
    // L0's Release cursor publication. No record bytes may be observed before
    // the validated cursor becomes visible.
    // `cursor_generation_mismatch` returned 0, so the producer is not behind the
    // consumer and at most one full ring is outstanding.
    let Some(available) = outstanding_u64(header.producer, consumer, u64::from(DVM_INPUT_RING_SLOT_COUNT))
    else {
        revoke("cursor-or-generation-invalid");
        RECORDS_COPIED.fetch_add(reset_written as u64, Ordering::Relaxed);
        return reset_written;
    };
    record_outstanding_high_water(available);
    let capacity = (dest.len() - written) as u64;
    let count = drain_count(available, MAX_RECORDS_PER_BROKER_TURN, capacity);
    for _ in 0..count {
        let Some(offset) = ring_entry_start(
            DvmInputRingHeader::records_offset(),
            consumer,
            u64::from(DVM_INPUT_RING_SLOT_COUNT),
            DVM_INPUT_RING_RECORD_BYTES as u64,
            DVM_INPUT_RING_APERTURE_BYTES,
        )
        .and_then(|offset| usize::try_from(offset).ok()) else {
            revoke("record-offset-invalid");
            RECORDS_COPIED.fetch_add(reset_written as u64, Ordering::Relaxed);
            return reset_written;
        };
        // SAFETY: `offset + DVM_INPUT_RING_RECORD_BYTES <= DVM_INPUT_RING_APERTURE_BYTES` was just checked and the admitted
        // mapping is exactly that large (fixed BAR shape, header region match), pinned by `mapping`'s lifecycle claim until
        // it drops. The slot lies in [consumer, producer), committed by L0 and not rewritten until we publish the new consumer.
        let record = unsafe { copy_record_volatile(mapped, offset) };
        dest[written] = InputDvmRecordWire {
            transport_generation: generation,
            flags: 0,
            len: DVM_INPUT_RING_RECORD_BYTES as u16,
            reserved0: 0,
            bytes: record,
        };
        written += 1;
        consumer = consumer.saturating_add(1);
    }
    if !mapping.validate_current() || mapping.epoch() != generation {
        // ORDERING: publish the rejected generation for inputd's reset barrier
        // before this claim is dropped and another epoch may activate.
        RESET_PENDING_GENERATION.store(generation.max(1), Ordering::Release);
        RECORDS_COPIED.fetch_add(reset_written as u64, Ordering::Relaxed);
        return reset_written;
    }
    // ORDERING: Release publishes copied-record ownership retirement before
    // L0 acquires the consumer cursor and reuses the slot for a later frame.
    store_shared_u64(
        mapped,
        DVM_INPUT_RING_CONSUMER_OFFSET,
        consumer,
        shared_control_publish_order(),
    );
    // ORDERING: Release publishes the advanced software cursor; paired with the Acquire loads of CONSUMER in
    // the readiness and next-turn paths (the shared consumer word was stored above with the same Release).
    CONSUMER.store(consumer, Ordering::Release);
    RECORDS_COPIED.fetch_add(written as u64, Ordering::Relaxed);
    if consumer != header.consumer {
        signal_input_producer();
    }
    if header.producer > consumer {
        // The turn is bounded to `MAX_RECORDS_PER_BROKER_TURN` and left records
        // behind. Re-arm on the backlog rather than on the producer's next
        // interrupt: this function clears `IRQ_PENDING` on entry, so without
        // this a consumer that fills one turn goes back to sleep holding a full
        // ring, and drain throughput becomes one turn per interrupt regardless
        // of how far behind it is.
        //
        // That is what the L0 relay was reporting: "fixed input-ring credit
        // timeout outstanding=1279 limit=1279" after 1692 forwarded events -
        // the outstanding count pinned exactly at the ring size, which is a
        // consumer that stopped rather than one that is merely slow.
        //
        // ORDERING: Release publishes the advanced consumer cursor above before
        // a woken reader observes the pending flag.
        IRQ_PENDING.store(true, Ordering::Release);
        super::wait_queue::wake_input_waiters();
    }
    written
}

/// Publish the consumer side of the inputd check-arm-recheck contract.
///
/// The waiter must already be registered before this generation is written.
/// L0 samples it only after committing a producer cursor and rings at most
/// once per generation. This gives batching under load without relying on a
/// stale empty/nonempty snapshot or an interrupt for every record.
pub(crate) fn arm_consumer_wake() -> bool {
    // ORDERING: Acquire pairs with the Release store of INSTALLED.
    if !INSTALLED.load(Ordering::Acquire) {
        return false;
    }
    let Some(mapping) = claim_installed_mapping() else {
        return false;
    };
    let mapped = mapping.mapped();
    let generation = mapping.generation();
    if !mapping.validate_current() || mapping.epoch() != generation {
        return false;
    }
    // Claim a unique, strictly increasing generation so concurrent armers can
    // never hand out the same value or publish out of order.
    let Some(next) = super::wake_generation::claim_next_generation(&CONSUMER_WAKE_GENERATION) else {
        revoke("consumer-wake-generation-wrapped");
        return false;
    };
    debug_assert!(shared_control_words_are_aligned(mapped));
    // SAFETY: same mapping and alignment contract as `store_shared_u64`.
    let word = unsafe {
        AtomicU64::from_ptr(
            mapped.add(DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET).cast::<u64>(),
        )
    };
    // The shared word is only ever raised (max), so a slower armer holding a
    // smaller claimed value cannot move L0's view of the generation backwards.
    // The publish orders the registered waiter before L0's generation read and
    // fences the generation store before the caller's ring recheck.
    super::wake_generation::publish_armed_generation(word, next);
    true
}

/// Read-only poll recheck for the arm/recheck/commit protocol. An MSI-X edge
/// can arrive after inputd's STATS request drained the previous batch but
/// before the caller registers as an input waiter. Readiness must therefore
/// include the raw producer/consumer state, not only the decoded ingress
/// queue; otherwise that edge is lost and a finite poll can sleep forever.
pub(crate) fn has_pending_records() -> bool {
    READINESS_POLLS.fetch_add(1, Ordering::Relaxed);
    // ORDERING: Acquire loads of the reset barrier and interrupt-pending flag pair with their Release stores
    // (revoke/withdraw/drain and input_ring_interrupt); a pending barrier or edge forces a broker turn.
    if RESET_PENDING_GENERATION.load(Ordering::Acquire) != 0 {
        return true;
    }
    // ORDERING: Acquire pairs with the Release store of the pending hint in input_ring_interrupt and the broker turns.
    if IRQ_PENDING.load(Ordering::Acquire) {
        return true;
    }
    // ORDERING: Acquire pairs with the Release store of INSTALLED.
    if !INSTALLED.load(Ordering::Acquire) {
        return false;
    }
    let Some(mapping) = claim_installed_mapping() else {
        // An installed transport whose lifecycle claim cannot be taken is
        // mid activation or drain. Reporting "nothing pending" here lets the
        // sole consumer sleep through that transition even though records may
        // already be committed, and no later edge is owed to it. Force a
        // broker turn instead, exactly as the malformed-header case below
        // does, so the authoritative path observes the exact lifecycle state.
        report_mapping_claim_failure();
        return true;
    };
    let mapped = mapping.mapped();
    let Ok(header) = read_header(mapped) else {
        // Force a broker turn to perform the authoritative revoke rather than
        // letting a malformed live transport strand a sleeping reader.
        return true;
    };
    let generation = mapping.generation();
    // ORDERING: Acquire of the software cursor, published with Release by the drain owner.
    let consumer = CONSUMER.load(Ordering::Acquire);
    header.generation != generation
        || header.consumer != consumer
        || header.producer < consumer
        || header.producer.saturating_sub(consumer) > u64::from(DVM_INPUT_RING_SLOT_COUNT)
        || header.producer != consumer
}

/// Publishes a new backlog high-water mark at a bounded cadence.
fn record_outstanding_high_water(available: u64) {
    let previous = OUTSTANDING_HIGH_WATER.fetch_max(available, Ordering::Relaxed);
    if available <= previous {
        return;
    }
    let reported = OUTSTANDING_HIGH_WATER_REPORTED.load(Ordering::Relaxed);
    if available < reported.saturating_add(OUTSTANDING_REPORT_STEP) {
        return;
    }
    OUTSTANDING_HIGH_WATER_REPORTED.store(available, Ordering::Relaxed);
    crate::debug::warn!(
        input,
        "dvm-input-ring: backlog high-water outstanding={} turns={} polls={} claim_lost={} mapping_claim_failed={} copied={}",
        available,
        BROKER_CALLS.load(Ordering::Relaxed),
        READINESS_POLLS.load(Ordering::Relaxed),
        DRAIN_CLAIM_LOST.load(Ordering::Relaxed),
        MAPPING_CLAIM_FAILURES.load(Ordering::Relaxed),
        RECORDS_COPIED.load(Ordering::Relaxed)
    );
}

/// Publishes the exact lifecycle state that refused a readiness claim.
///
/// A claim failure on an installed transport is the one state in which the
/// sole consumer can neither drain nor be owed a later edge, so it must be
/// attributable without re-running with ad-hoc probes. Output is bounded to
/// the first failure and then to exponentially spaced counts.
fn report_mapping_claim_failure() {
    let failures = MAPPING_CLAIM_FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
    if failures != 1 && !failures.is_power_of_two() {
        return;
    }
    crate::debug::warn!(
        input,
        "dvm-input-ring: readiness claim refused failures={} generation={} lifecycle_epoch={} in_flight={} installed={} polls={} turns={} copied={}",
        failures,
        // ORDERING: diagnostic-only snapshot; Acquire matches the Release stores of GENERATION and INSTALLED, and no decision depends on it.
        GENERATION.load(Ordering::Acquire),
        INPUT_LIFECYCLE.epoch(),
        INPUT_LIFECYCLE.in_flight(),
        INSTALLED.load(Ordering::Acquire),
        READINESS_POLLS.load(Ordering::Relaxed),
        BROKER_CALLS.load(Ordering::Relaxed),
        RECORDS_COPIED.load(Ordering::Relaxed)
    );
}

fn signal_input_producer() {
    let doorbell = REVERSE_DOORBELL.load(Ordering::Acquire);
    if doorbell == 0 { return; }
    // Publish shared state before notifying the fixed peer 1, vector 0.
    fence(Ordering::SeqCst);
    // SAFETY: permanent uncached BAR0 mapping covers the doorbell register.
    unsafe { ((doorbell as *mut u8).add(IVSHMEM_DOORBELL_OFFSET).cast::<u32>())
        .write_volatile((1_u32 << 16).to_le()) };
}

fn input_ring_interrupt(_vector: u8) {
    // A host setup probe is acknowledged even with an empty ring.
    signal_input_producer();
    // ORDERING: Release sets the interrupt-pending hint; readers Acquire it in has_pending_records and swap it in service_pending.
    IRQ_PENDING.store(true, Ordering::Release);
    // This is a wake-only leaf. It does not inspect shared bytes, consume a
    // record, allocate, or execute input policy in interrupt context.
    // ORDERING: Acquire pairs with the Release store of INSTALLED.
    if INSTALLED.load(Ordering::Acquire) {
        super::wait_queue::wake_input_waiters();
    } else {
        // A doorbell while no aperture is installed is the driver domain
        // announcing a (re)published aperture: the admission edge.
        publish_admission_change();
    }
}

/// Numeric identity of each revoke reason, in the order they appear above.
///
/// The reason reached only `debug::warn!`, which the product configuration does
/// not route to the debug transport, so a transport revocation mid-relay left
/// no record at all. The L0 relay bailed with "RustOS revoked input-ring
/// transport or policy-consumer readiness" and nothing on this side said which
/// check fired.
fn revoke_reason_code(reason: &str) -> u64 {
    match reason {
        "policy-ready-header-invalid" => 1,
        "policy-ready-lifecycle-invalid" => 2,
        "policy-ready-transport-not-ready" => 3,
        "header-invalid" => 4,
        "cursor-or-generation-invalid" => 5,
        "record-offset-invalid" => 6,
        "consumer-wake-generation-wrapped" => 7,
        _ => 0,
    }
}


/// Which of the four cursor/generation admission checks reject this snapshot.
///
/// Returns a bitmap rather than a bool so a caller can tell a lifecycle change
/// apart from a stale cursor read. They are not the same kind of event: a
/// generation change means the mapping this drain claimed is no longer the
/// installed one, while a consumer mismatch means the shared snapshot and this
/// CPU's cursor were read at different instants.
fn cursor_generation_mismatch(header: &DvmInputRingHeader, generation: u64, consumer: u64) -> u64 {
    input_cursor_mismatch(
        header.generation,
        header.consumer,
        header.producer,
        generation,
        consumer,
        u64::from(DVM_INPUT_RING_SLOT_COUNT),
    )
}

/// Publishes the exact check and the exact cursors behind one revocation.
///
/// arg0=(mismatch bitmap, claimed generation), arg1=(header consumer delta from
/// this CPU's cursor, outstanding record count). The deltas are published rather
/// than the raw 64-bit cursors because the question these answer is "by how far
/// did the two observations disagree" - a disagreement of one record is a read
/// straddling a concurrent advance, and a large or negative one is not.
fn report_cursor_generation_mismatch(
    mismatch: u64,
    header: &DvmInputRingHeader,
    generation: u64,
    consumer: u64,
) {
    let consumer_delta = header.consumer.wrapping_sub(consumer);
    let outstanding = header.producer.wrapping_sub(consumer);
    crate::debug::record_milestone(
        crate::debug::LogCategory::Input,
        "dvm-input-cursor-mismatch",
        (mismatch << 32) | (generation & 0xffff_ffff),
        ((consumer_delta & 0xffff_ffff) << 32) | (outstanding & 0xffff_ffff),
    );
}

fn revoke(reason: &str) {
    crate::debug::record_milestone(
        crate::debug::LogCategory::Input,
        "dvm-input-transport-revoked",
        // ORDERING: Acquire pairs with the Release store of GENERATION at install; used only to label the revoke milestone.
        GENERATION.load(Ordering::Acquire),
        revoke_reason_code(reason),
    );
    let _finish_guard = LifecycleFinishGuard::acquire();
    INPUT_LIFECYCLE.request_drain();
    // ORDERING: drain closes admission before Release publishes revoke work;
    // the generation and waiter wake follow that publication.
    REVOKE_PENDING.store(true, Ordering::Release);
    let generation = GENERATION.load(Ordering::Acquire).max(1);
    RESET_PENDING_GENERATION.store(generation, Ordering::Release);
    publish_admission_change();
    crate::debug::warn!(
        input,
        "dvm-input-ring: transport drain requested reason={}",
        reason
    );
    finish_pending_lifecycle_locked();
}

fn finish_pending_lifecycle() {
    // ORDERING: Acquire observes the drain request and its generation before
    // taking the lifecycle finish lock.
    if !WITHDRAW_PENDING.load(Ordering::Acquire) && !REVOKE_PENDING.load(Ordering::Acquire) {
        return;
    }
    let _finish_guard = LifecycleFinishGuard::acquire();
    finish_pending_lifecycle_locked();
}

fn finish_pending_lifecycle_locked() {
    if !WITHDRAW_PENDING.load(Ordering::Acquire) && !REVOKE_PENDING.load(Ordering::Acquire) {
        return;
    }
    if REVOKE_PENDING.load(Ordering::Acquire) {
        INPUT_LIFECYCLE.request_drain();
    }
    mapping::finish_retirement(&INPUT_LIFECYCLE, settle_retired_mapping);
}

fn settle_retired_mapping(retired_generation: u64) {
    if !REVOKE_PENDING.load(Ordering::Acquire) && WITHDRAW_PENDING.load(Ordering::Acquire) {
        // ORDERING: Acquire observes the mapping and cursor state published by
        // the final claim before retirement.
        let mapped = SHARED_ADDR.load(Ordering::Acquire) as *mut u8;
        let valid = if mapped.is_null() {
            false
        } else if let Ok(header) = read_header(mapped) {
            // ORDERING: Acquire of the software cursor, whose Release writers are excluded after the zero-claim finish_drain.
            let consumer = CONSUMER.load(Ordering::Acquire);
            if header.generation == retired_generation
                && header.consumer == consumer
                && header.producer >= consumer
                && header.producer.saturating_sub(consumer) <= u64::from(DVM_INPUT_RING_SLOT_COUNT)
            {
                // ORDERING: Release publishes withdrawal's retired cursor
                // before reactivating the retired generation for replacement inputd.
                store_shared_u64(
                    mapped,
                    DVM_INPUT_RING_CONSUMER_OFFSET,
                    header.producer,
                    shared_control_publish_order(),
                );
                // ORDERING: Release publishes the withdrawal cursor and clears the interrupt hint; the shared consumer word above was already published with Release.
                CONSUMER.store(header.producer, Ordering::Release);
                IRQ_PENDING.store(false, Ordering::Release);
                true
            } else {
                false
            }
        } else {
            false
        };
        if valid && INPUT_LIFECYCLE.activate(retired_generation) {
            // ORDERING: Release clears WITHDRAW_PENDING only after the lifecycle
            // is reactivated so wait_for_lifecycle_quiescence never returns with
            // INPUT_LIFECYCLE still Revoked.
            WITHDRAW_PENDING.store(false, Ordering::Release);
            // The retired generation is admissible again: a replacement
            // inputd parked on admission must re-run its claim.
            publish_admission_change();
            return;
        }
        // ORDERING: Release hands malformed withdrawal or failed reactivation to
        // the stronger revoke branch before this finisher relinquishes ownership.
        REVOKE_PENDING.store(true, Ordering::Release);
    }
    WITHDRAW_PENDING.store(false, Ordering::Release);
    if !REVOKE_PENDING.load(Ordering::Acquire) {
        return;
    }
    mapping::unpublish_mapping(&SHARED_ADDR, &INSTALLED, |mapped| {
        retire_aperture(mapped as *mut u8, retired_generation);
    });
    REVOKE_PENDING.store(false, Ordering::Release);
    publish_admission_change();
    crate::debug::warn!(input, "dvm-input-ring: transport revoked after quiescence");
}

fn retire_aperture(mapped: *mut u8, retired_generation: u64) {
    if !mapped.is_null() {
        let _ = update_shared_flags(mapped, |flags| {
            Some(
                flags
                    & !(DVM_INPUT_RING_FLAG_RUSTOS_READY
                        | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY),
            )
        });
        // ORDERING: AcqRel withdraws both RustOS-owned ready bits before this
        // mapping can be released and L0 observes a terminal revocation.
        // The flags are published; ring the fixed peer so an L0 relay parked on
        // its reverse eventfd (credit wait) sees the revocation now instead of
        // at its credit deadline. The permanent BAR0 doorbell mapping is
        // independent of the released aperture mapping.
        signal_input_producer();
    }
    release_mapping(mapped);
    IRQ_PENDING.store(false, Ordering::Release);
    // ORDERING: Release resets the wake generation after the mapping was released, before the reset barrier below is published.
    CONSUMER_WAKE_GENERATION.store(0, Ordering::Release);
    // The kernel does not decode or own input/network policy. Publish a
    // generation-stamped barrier so inputd can revoke its state and notify
    // netd before accepting records from any replacement generation.
    // ORDERING: Release publishes the exact retired epoch to policy consumers
    // before their waiter wake can observe transport absence.
    RESET_PENDING_GENERATION.store(retired_generation.max(1), Ordering::Release);
    REVOKE_COUNT.fetch_add(1, Ordering::Relaxed);
}

fn wait_for_lifecycle_quiescence(reason: &str) {
    const QUIESCE_TIMEOUT_NS: u64 = 2_000_000_000;
    let started = crate::arch::clock::monotonic_nanos();
    loop {
        finish_pending_lifecycle();
        // ORDERING: Acquire observes both pending-bit clear operations after
        // the lifecycle's zero-claim finish transition.
        if INPUT_LIFECYCLE.in_flight() == 0
            && !WITHDRAW_PENDING.load(Ordering::Acquire)
            && !REVOKE_PENDING.load(Ordering::Acquire)
        {
            return;
        }
        if crate::arch::clock::monotonic_nanos().saturating_sub(started) >= QUIESCE_TIMEOUT_NS {
            panic!(
                "DVM input lifecycle failed to quiesce reason={} generation={} in_flight={}",
                reason,
                INPUT_LIFECYCLE.epoch(),
                INPUT_LIFECYCLE.in_flight()
            );
        }
        core::hint::spin_loop();
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct InputTransportDebugSnapshot {
    pub broker_calls: u64,
    pub records_copied: u64,
    pub queued: usize,
    pub revoke_count: u64,
}

pub(crate) fn debug_snapshot() -> InputTransportDebugSnapshot {
    InputTransportDebugSnapshot {
        broker_calls: BROKER_CALLS.load(Ordering::Relaxed),
        records_copied: RECORDS_COPIED.load(Ordering::Relaxed),
        queued: usize::from(has_pending_records()),
        revoke_count: REVOKE_COUNT.load(Ordering::Relaxed),
    }
}

fn no_ivshmem_device_discovered() -> bool {
    // ORDERING: Acquire pairs with the Release stores of the discovery diagnostics in find_input_ring, written by the same installer under INSTALLING.
    DISCOVERY_IVSHMEM_CANDIDATES.load(Ordering::Acquire) == 0
        && DISCOVERY_REJECTION.load(Ordering::Acquire) == DISCOVERY_REJECTION_NO_IVSHMEM
}

fn reject_install(reason: u8) {
    // ORDERING: Release stores publish the rejection reason before the sticky rejected flag; readers Acquire the flag, then the reason.
    INSTALL_REJECTION.store(reason, Ordering::Release);
    INSTALL_REJECTED.store(true, Ordering::Release);
    // A parked admission waiter must observe the sticky refusal and fail closed.
    publish_admission_change();
    crate::debug::warn!(
        input,
        "dvm-input-ring: transport rejected reason={}",
        install_rejection_name(reason)
    );
}

fn report_install_rejection_once() {
    // ORDERING: AcqRel swap reports the sticky rejection once; the Acquire loads below pair with the Release stores in reject_install and find_input_ring.
    if INSTALL_REJECTION_REPORTED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::debug::println_serialized(format_args!(
        "DVM input ring rejected: reason={} discovery={} ivshmem_candidates={} exact_apertures={} aperture_start={:#x}",
        // ORDERING: these Acquire loads pair with Release stores of the rejection and discovery diagnostics; they are report-only.
        install_rejection_name(INSTALL_REJECTION.load(Ordering::Acquire)),
        discovery_rejection_name(DISCOVERY_REJECTION.load(Ordering::Acquire)),
        DISCOVERY_IVSHMEM_CANDIDATES.load(Ordering::Acquire),
        DISCOVERY_EXACT_APERTURES.load(Ordering::Acquire),
        // ORDERING: Acquire pairs with the Release store of the exact-aperture start in find_input_ring; report-only.
        DISCOVERY_EXACT_APERTURE_START.load(Ordering::Acquire),
    ));
    crate::debug::warn!(
        input,
        "dvm-input-ring: persistent rejection reported to runtime"
    );
}

fn discovery_rejection_name(reason: u8) -> &'static str {
    match reason {
        DISCOVERY_REJECTION_NO_IVSHMEM => "no-ivshmem-device",
        DISCOVERY_REJECTION_SHARED_BAR => "missing-shared-memory-bar",
        DISCOVERY_REJECTION_REGISTER_BAR => "missing-register-bar",
        DISCOVERY_REJECTION_APERTURE_GEOMETRY => "aperture-geometry-mismatch",
        DISCOVERY_REJECTION_REGISTER_GEOMETRY => "register-bar-geometry-mismatch",
        DISCOVERY_REJECTION_LENGTH => "aperture-length-overflow",
        DISCOVERY_REJECTION_MAPPING => "aperture-map-failed",
        DISCOVERY_REJECTION_HEADER => "header-invalid",
        DISCOVERY_REJECTION_REGION => "header-region-mismatch",
        _ => "unknown-discovery-rejection",
    }
}

fn install_rejection_name(reason: u8) -> &'static str {
    match reason {
        INSTALL_REJECTION_ATTACH_BUDGET => "attach-retry-budget-exhausted",
        INSTALL_REJECTION_APERTURE_CHANGED => "recovery-aperture-changed",
        INSTALL_REJECTION_MSIX_CAPABILITY => "msix-capability-missing",
        INSTALL_REJECTION_MSIX_VECTOR_COUNT => "msix-vector-count-mismatch",
        INSTALL_REJECTION_MSIX_TABLE_RESOURCE => "msix-table-resource-invalid",
        INSTALL_REJECTION_MSIX_TABLE_LENGTH => "msix-table-length-overflow",
        INSTALL_REJECTION_MSIX_TABLE_OFFSET => "msix-table-offset-overflow",
        INSTALL_REJECTION_MSIX_TABLE_BOUNDS => "msix-table-out-of-bounds",
        INSTALL_REJECTION_VECTOR_ALLOCATION => "msi-vector-allocation-failed",
        INSTALL_REJECTION_HANDLER_REGISTRATION => "msi-handler-registration-failed",
        INSTALL_REJECTION_MESSAGE => "msi-message-unavailable",
        INSTALL_REJECTION_TABLE_MAPPING => "msix-table-map-failed",
        INSTALL_REJECTION_DEVICE_CLAIM => "device-already-claimed",
        INSTALL_REJECTION_NO_DEVICE => "no-ivshmem-device",
        _ => "unknown-install-rejection",
    }
}

fn consume_attach_attempt() -> bool {
    // ORDERING: AcqRel bounded attach-attempt budget; the counter publishes no data, atomicity of the budget decrement is what matters.
    ATTACH_ATTEMPTS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |attempts| {
            if attempts >= MAX_ATTACH_ATTEMPTS_PER_BOOT {
                return None;
            }
            Some(attempts + 1)
        })
        .is_ok()
}

fn release_mapping(mapped: *mut u8) {
    if !mapped.is_null() {
        crate::driver::mmio::unmap(mapped.cast());
    }
}

const fn fixed_input_shared_bar_shape(is_io: bool, prefetchable: bool, size: u64) -> bool {
    !is_io && prefetchable && size == DVM_INPUT_RING_APERTURE_BYTES
}

fn find_input_ring() -> Option<MappedInputRing> {
    let mut found = None;
    let mut ivshmem_candidates = 0_u32;
    let mut exact_aperture_candidates = 0_u32;
    let mut last_rejection = DISCOVERY_REJECTION_NO_IVSHMEM;
    let mut exact_aperture_rejection = DISCOVERY_REJECTION_NONE;
    crate::arch::pci::visit_devices(|device| {
        if device.vendor_id() != IVSHMEM_VENDOR_ID || device.device_id() != IVSHMEM_DEVICE_ID {
            return false;
        }
        ivshmem_candidates = ivshmem_candidates.saturating_add(1);
        let Some(resource) = device.resource(IVSHMEM_SHARED_MEMORY_BAR) else {
            last_rejection = DISCOVERY_REJECTION_SHARED_BAR;
            return false;
        };
        let Some(registers) = device.resource(IVSHMEM_REGISTERS_BAR) else {
            last_rejection = DISCOVERY_REJECTION_REGISTER_BAR;
            return false;
        };
        if !fixed_input_shared_bar_shape(resource.is_io, resource.prefetchable, resource.size) {
            last_rejection = DISCOVERY_REJECTION_APERTURE_GEOMETRY;
            return false;
        }
        exact_aperture_candidates = exact_aperture_candidates.saturating_add(1);
        // ORDERING: Release store of the aperture start for the diagnostic report and later recovery identity check.
        DISCOVERY_EXACT_APERTURE_START.store(resource.start, Ordering::Release);
        if registers.is_io || registers.size < (IVSHMEM_DOORBELL_OFFSET + size_of::<u32>()) as u64 {
            last_rejection = DISCOVERY_REJECTION_REGISTER_GEOMETRY;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        let Ok(resource_len) = usize::try_from(resource.size) else {
            last_rejection = DISCOVERY_REJECTION_LENGTH;
            exact_aperture_rejection = last_rejection;
            return false;
        };
        // The L0 producer maps the launch-owned file as ordinary shared RAM.
        // Match it with WB here: this ring uses acquire/release atomics, not a
        // write-mostly framebuffer contract.
        let mapped =
            crate::driver::mmio::map_shared_write_back(resource.start, resource_len).cast::<u8>();
        if mapped.is_null() {
            last_rejection = DISCOVERY_REJECTION_MAPPING;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        if !shared_control_words_are_aligned(mapped) {
            release_mapping(mapped);
            last_rejection = DISCOVERY_REJECTION_MAPPING;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        let Ok(header) = read_header(mapped) else {
            release_mapping(mapped);
            last_rejection = DISCOVERY_REJECTION_HEADER;
            exact_aperture_rejection = last_rejection;
            return false;
        };
        if header.region_bytes != resource.size {
            release_mapping(mapped);
            last_rejection = DISCOVERY_REJECTION_REGION;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        found = Some(MappedInputRing {
            device,
            resource_start: resource.start,
            mapped,
            header,
        });
        true
    });
    if found.is_none() {
        let rejection = if exact_aperture_candidates == 0 {
            last_rejection
        } else {
            exact_aperture_rejection
        };
        // ORDERING: Release stores of the discovery diagnostics, read with Acquire by report_install_rejection_once; report-only.
        DISCOVERY_REJECTION.store(rejection, Ordering::Release);
        DISCOVERY_IVSHMEM_CANDIDATES.store(ivshmem_candidates as usize, Ordering::Release);
        DISCOVERY_EXACT_APERTURES.store(exact_aperture_candidates as usize, Ordering::Release);
        crate::debug::warn!(
            input,
            "DVM input ring unavailable: ivshmem_candidates={} exact_apertures={} reason={}",
            ivshmem_candidates,
            exact_aperture_candidates,
            discovery_rejection_name(rejection),
        );
    }
    found
}

/// Why a header read did not yield a usable header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeaderRejection {
    /// The aperture has not published its immutable prefix yet. Skip the turn.
    Unpublished,
    /// The header is present and wrong. Revoke.
    Invalid,
}

fn read_header(mapped: *const u8) -> Result<DvmInputRingHeader, HeaderRejection> {
    let mut bytes = [0_u8; DvmInputRingHeader::encoded_len()];
    copy_immutable_header_bytes(mapped, &mut bytes);
    if header_is_unpublished(&bytes) {
        return Err(HeaderRejection::Unpublished);
    }
    // The mutable control words have independent atomic owners. Copying them
    // bytewise would be a non-atomic race with a valid cursor/ready update.
    write_control_words_to_header_bytes(mapped, &mut bytes);
    // Geometry is immutable for the boot, but the two cursors are independent
    // concurrent writers. Atomic consumer-before-producer loads preserve the
    // monotonic cursor invariant without a torn byte snapshot.
    let Some(header) = DvmInputRingHeader::decode(&bytes) else {
        report_invalid_header(mapped, &bytes);
        return Err(HeaderRejection::Invalid);
    };
    // Read the consumer first. `is_valid` requires `producer >= consumer`, and
    // the pair cannot be sampled atomically: L0 advances the producer while a
    // lifecycle retire on another CPU advances the consumer. Sampling the
    // producer first admits the window where the consumer moves past the
    // already-read producer, which `is_valid` cannot distinguish from a corrupt
    // header - and the caller answers a corrupt header by revoking the whole
    // transport. At 8 vCPU that fired mid-relay after about 140 events, clearing
    // both ready bits, and the L0 relay failed the FPS proof with
    // "RustOS revoked input-ring transport or policy-consumer readiness".
    //
    // In this order the invariant holds by construction rather than by luck.
    // Both cursors advance monotonically, so a producer read strictly after a
    // consumer read is at least the producer value that bounded that consumer,
    // which is at least the consumer itself. The outstanding bound survives the
    // same way: L0 admits at most a full ring beyond whatever consumer it last
    // observed, and that observation cannot be newer than this one.
    if header.is_valid() {
        Ok(header)
    } else {
        report_invalid_header(mapped, &bytes);
        Err(HeaderRejection::Invalid)
    }
}

/// Publishes which admission check rejected a header before the caller answers
/// by revoking the transport.
///
/// The revoke reason said only `header-invalid`, which covers a magic, version,
/// geometry, padding, flag, and generation check across a snapshot read
/// byte-by-byte while other CPUs write some of those fields. Two candidate
/// explanations were each worth a full 90-second acceptance run and neither was
/// it. The failing field is cheap to publish and ends the guessing.
/// Whether the header is unpublished rather than corrupt.
///
/// The magic is written once by L0 when it creates the aperture and never
/// changes, so an all-zero magic is not a damaged header - it is a region whose
/// publication this read got in front of. The field-level rejection record
/// distinguished the two: `arg1=0x5f` failed magic, version, header size, slot
/// count, record size, and region size together while the padding-must-be-zero
/// check passed and a re-read of flags and generation returned 0x7 and 1. Only
/// an all-zero prefix produces that combination.
///
/// Revoking on it is the transient-as-terminal defect again, and an expensive
/// one: revocation clears both ready bits and retires every undelivered record,
/// which is what the L0 relay reports as
/// "RustOS revoked input-ring transport or policy-consumer readiness".
fn header_is_unpublished(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[0..8].iter().all(|byte| *byte == 0)
}

fn report_invalid_header(mapped: *const u8, bytes: &[u8]) {
    let flags = load_shared_flags(mapped);
    let generation = read_immutable_u64(mapped, 56);
    let region_bytes = u64::from_le_bytes(bytes[16..24].try_into().unwrap_or_default());
    let mut checks = 0_u64;
    let mut set = |ok: bool, bit: u32| {
        if !ok {
            checks |= 1 << bit;
        }
    };
    set(
        bytes[0..8] == driver_domain_protocol::DVM_INPUT_RING_MAGIC,
        0,
    );
    set(
        u32::from_le_bytes(bytes[8..12].try_into().unwrap_or_default())
            == driver_domain_protocol::DVM_INPUT_RING_VERSION,
        1,
    );
    set(
        u32::from_le_bytes(bytes[12..16].try_into().unwrap_or_default())
            == driver_domain_protocol::DVM_INPUT_RING_HEADER_BYTES,
        2,
    );
    set(
        u32::from_le_bytes(bytes[24..28].try_into().unwrap_or_default())
            == DVM_INPUT_RING_SLOT_COUNT,
        3,
    );
    set(
        u32::from_le_bytes(bytes[28..32].try_into().unwrap_or_default())
            == DVM_INPUT_RING_RECORD_BYTES as u32,
        4,
    );
    set(bytes[36..56].iter().all(|byte| *byte == 0), 5);
    set(
        region_bytes >= driver_domain_protocol::DVM_INPUT_RING_MIN_REGION_BYTES
            && region_bytes <= DVM_INPUT_RING_APERTURE_BYTES,
        6,
    );
    set(
        flags & !driver_domain_protocol::DVM_INPUT_RING_KNOWN_FLAGS == 0,
        7,
    );
    set(
        flags & driver_domain_protocol::DVM_INPUT_RING_FLAG_READY != 0,
        8,
    );
    set(generation != 0, 9);
    crate::debug::record_milestone(
        crate::debug::LogCategory::Input,
        "dvm-input-header-rejected",
        (u64::from(flags) << 32) | (generation & 0xffff_ffff),
        checks,
    );
}

fn arm_input_ring_interrupt(device: crate::arch::pci::PciDevice) -> Result<(), u8> {
    let registers = device.resource(IVSHMEM_REGISTERS_BAR).ok_or(INSTALL_REJECTION_DEVICE_CLAIM)?;
    let register_len = usize::try_from(registers.size).map_err(|_| INSTALL_REJECTION_DEVICE_CLAIM)?;
    // Claim the function before the first configuration write; this transport
    // owns its ivshmem function outright for the rest of the boot.
    let attach = crate::arch::pci::attach(device, crate::arch::pci::PciAttachMode::Exclusive)
        .ok_or(INSTALL_REJECTION_DEVICE_CLAIM)?;
    let capability = device
        .msix_capability()
        .ok_or(INSTALL_REJECTION_MSIX_CAPABILITY)?;
    if capability.table_entries() != INPUT_RING_MSIX_VECTOR_COUNT {
        return Err(INSTALL_REJECTION_MSIX_VECTOR_COUNT);
    }
    let table_resource = capability
        .table_resource(device)
        .ok_or(INSTALL_REJECTION_MSIX_TABLE_RESOURCE)?;
    let table_len =
        usize::try_from(table_resource.size).map_err(|_| INSTALL_REJECTION_MSIX_TABLE_LENGTH)?;
    let table_offset = usize::try_from(capability.table_offset())
        .map_err(|_| INSTALL_REJECTION_MSIX_TABLE_OFFSET)?;
    if table_offset
        .checked_add(MSIX_ENTRY_BYTES)
        .is_none_or(|end| end > table_len)
    {
        return Err(INSTALL_REJECTION_MSIX_TABLE_BOUNDS);
    }
    capability.set_function_masked(&attach, true);
    capability.set_enabled(&attach, false);
    let mut vector_lease =
        crate::arch::msi::MsiVectorLease::allocate().ok_or(INSTALL_REJECTION_VECTOR_ALLOCATION)?;
    if !vector_lease.register_handler(input_ring_interrupt) {
        return Err(INSTALL_REJECTION_HANDLER_REGISTRATION);
    }
    let message = vector_lease.message().ok_or(INSTALL_REJECTION_MESSAGE)?;
    let table = crate::driver::mmio::map_uncached(table_resource.start, table_len).cast::<u8>();
    if table.is_null() {
        return Err(INSTALL_REJECTION_TABLE_MAPPING);
    }
    // SAFETY: `table` maps `table_len` bytes of uncached MSI-X table and table_offset + MSIX_ENTRY_BYTES <= table_len was
    // checked above; the entry offsets are 4-byte aligned, volatile MMIO, and the mapping outlives the block.
    unsafe {
        program_msix_entry(table.add(table_offset), message);
        // ORDERING: SeqCst fence completes programming the entry before it is unmasked.
        fence(Ordering::SeqCst);
        table
            .add(table_offset + MSIX_ENTRY_VECTOR_CONTROL_OFFSET)
            .cast::<u32>()
            .write_volatile(0);
    }
    // ORDERING: SeqCst fence completes the unmask before MSI-X is enabled in PCI config space.
    fence(Ordering::SeqCst);
    let doorbell = crate::driver::mmio::map_uncached(registers.start, register_len).cast::<u8>();
    if doorbell.is_null() {
        crate::driver::mmio::unmap(table.cast());
        return Err(INSTALL_REJECTION_TABLE_MAPPING);
    }
    // Permanent mapping accompanies the permanent device and vector leases.
    REVERSE_DOORBELL.store(doorbell as usize, Ordering::Release);
    capability.set_enabled(&attach, true);
    capability.set_function_masked(&attach, false);
    crate::driver::mmio::unmap(table.cast());
    vector_lease.commit().retain_permanent();
    attach.retain_permanent();
    Ok(())
}

unsafe fn program_msix_entry(entry: *mut u8, message: crate::arch::msi::MsiMessage) {
    // SAFETY: `entry` is a 16-byte, 4-byte aligned MSI-X table entry in uncached MMIO (see the call site's bounds check).
    unsafe {
        entry
            .add(MSIX_ENTRY_VECTOR_CONTROL_OFFSET)
            .cast::<u32>()
            .write_volatile(MSIX_ENTRY_VECTOR_MASKED.to_le());
        entry
            .add(MSIX_ENTRY_ADDRESS_LOW_OFFSET)
            .cast::<u32>()
            .write_volatile((message.address as u32).to_le());
        entry
            .add(MSIX_ENTRY_ADDRESS_HIGH_OFFSET)
            .cast::<u32>()
            .write_volatile(((message.address >> 32) as u32).to_le());
        entry
            .add(MSIX_ENTRY_DATA_OFFSET)
            .cast::<u32>()
            .write_volatile(message.data.to_le());
    }
}

fn shared_control_words_are_aligned(base: *const u8) -> bool {
    let base = base as usize;
    base != 0
        && base
            .checked_add(DVM_INPUT_RING_FLAGS_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU32>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_PRODUCER_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_CONSUMER_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
}

fn load_shared_flags(base: *const u8) -> u32 {
    load_shared_u32(base, DVM_INPUT_RING_FLAGS_OFFSET)
}

fn load_shared_u32(base: *const u8, offset: usize) -> u32 {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU32`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU32::from_ptr(base.cast_mut().add(offset).cast::<u32>()) };
    u32::from_le(word.load(shared_control_load_order()))
}

fn load_shared_u64(base: *const u8, offset: usize) -> u64 {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU64`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU64::from_ptr(base.cast_mut().add(offset).cast::<u64>()) };
    u64::from_le(word.load(shared_control_load_order()))
}

fn store_shared_u64(base: *mut u8, offset: usize, value: u64, ordering: Ordering) {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU64`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU64::from_ptr(base.add(offset).cast::<u64>()) };
    word.store(value.to_le(), ordering);
}

fn update_shared_flags(
    base: *mut u8,
    mut update: impl FnMut(u32) -> Option<u32>,
) -> Option<(u32, u32)> {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU32`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU32::from_ptr(base.add(DVM_INPUT_RING_FLAGS_OFFSET).cast::<u32>()) };
    let mut observed = word.load(shared_control_load_order());
    loop {
        let previous = u32::from_le(observed);
        let next = update(previous)?;
        match word.compare_exchange_weak(
            observed,
            next.to_le(),
            shared_control_update_order(),
            shared_control_update_failure_order(),
        ) {
            Ok(_) => return Some((previous, next)),
            Err(current) => observed = current,
        }
    }
}

fn copy_immutable_header_bytes(mapped: *const u8, bytes: &mut [u8]) {
    for range in [
        0..DVM_INPUT_RING_FLAGS_OFFSET,
        DVM_INPUT_RING_FLAGS_OFFSET + size_of::<u32>()..DVM_INPUT_RING_PRODUCER_OFFSET,
        DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<u64>()..DVM_INPUT_RING_CONSUMER_OFFSET,
        DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<u64>()..bytes.len(),
    ] {
        for index in range {
            // SAFETY: `read_header` is called only for an admitted fixed-size
            // mapping, and these ranges exclude every concurrently mutable word.
            bytes[index] = unsafe { mapped.add(index).read_volatile() };
        }
    }
}

fn write_control_words_to_header_bytes(mapped: *const u8, bytes: &mut [u8]) {
    let flags = load_shared_flags(mapped);
    // ORDERING: consumer first, then producer, makes the monotonic ring bound
    // valid for this non-atomic composite snapshot.
    let consumer = load_shared_u64(mapped, DVM_INPUT_RING_CONSUMER_OFFSET);
    let producer = load_shared_u64(mapped, DVM_INPUT_RING_PRODUCER_OFFSET);
    let wake_generation = load_shared_u64(mapped, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET);
    bytes[DVM_INPUT_RING_FLAGS_OFFSET..DVM_INPUT_RING_FLAGS_OFFSET + size_of::<u32>()]
        .copy_from_slice(&flags.to_le_bytes());
    bytes[DVM_INPUT_RING_PRODUCER_OFFSET..DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<u64>()]
        .copy_from_slice(&producer.to_le_bytes());
    bytes[DVM_INPUT_RING_CONSUMER_OFFSET..DVM_INPUT_RING_CONSUMER_OFFSET + size_of::<u64>()]
        .copy_from_slice(&consumer.to_le_bytes());
    bytes[DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET
        ..DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<u64>()]
        .copy_from_slice(&wake_generation.to_le_bytes());
}

/// Copy one committed ring record out of shared memory exactly once.
///
/// Uses naturally aligned 8-byte volatile loads when the slot is 8-aligned
/// (the fixed layout guarantees it for a page-aligned aperture) and falls back
/// to byte loads otherwise. The copy is then the only view of the record; inputd
/// validates it, so a concurrent L0 rewrite cannot be observed twice.
///
/// # Safety
/// `base.add(offset)..+DVM_INPUT_RING_RECORD_BYTES` must lie inside a live
/// mapping that stays valid for the call.
unsafe fn copy_record_volatile(base: *const u8, offset: usize) -> [u8; DVM_INPUT_RING_RECORD_BYTES] {
    let mut record = [0_u8; DVM_INPUT_RING_RECORD_BYTES];
    let start = base as usize + offset;
    if start % align_of::<u64>() == 0 && DVM_INPUT_RING_RECORD_BYTES % size_of::<u64>() == 0 {
        for (index, chunk) in record.chunks_exact_mut(size_of::<u64>()).enumerate() {
            // SAFETY: caller contract bounds the record; `start` is 8-aligned and each chunk advances by 8.
            let word = unsafe {
                base.add(offset + index * size_of::<u64>())
                    .cast::<u64>()
                    .read_volatile()
            };
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
    } else {
        for (index, byte) in record.iter_mut().enumerate() {
            // SAFETY: caller contract bounds the record.
            *byte = unsafe { base.add(offset + index).read_volatile() };
        }
    }
    record
}

fn read_immutable_u64(base: *const u8, offset: usize) -> u64 {
    let mut bytes = [0_u8; size_of::<u64>()];
    for (index, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: generation is immutable after L0 initializes the admitted
        // aperture; callers use this only for header diagnostics.
        *byte = unsafe { base.add(offset + index).read_volatile() };
    }
    u64::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `service_pending` addresses records through `ring_entry_start` (the Kani-proved
    /// `io::dvm_cursor` arithmetic); it must agree with the protocol's own record offset
    /// for every sequence, and the ring geometry must keep the power-of-two slot count
    /// the old mask-based offset relied on.
    #[test]
    fn drained_record_offset_matches_the_protocol_record_offset() {
        assert!(DVM_INPUT_RING_SLOT_COUNT.is_power_of_two());
        let slots = u64::from(DVM_INPUT_RING_SLOT_COUNT);
        for sequence in (0..3 * slots).chain([u64::MAX - 1, u64::MAX, 1 << 63, (1 << 32) - 1, 1 << 32]) {
            assert_eq!(
                ring_entry_start(
                    DvmInputRingHeader::records_offset(),
                    sequence,
                    slots,
                    DVM_INPUT_RING_RECORD_BYTES as u64,
                    DVM_INPUT_RING_APERTURE_BYTES,
                ),
                Some(DvmInputRingHeader::record_offset(sequence)),
                "sequence {sequence}"
            );
        }
    }

    #[test]
    fn admission_change_advances_epoch_and_drains_registered_waiters() {
        let _serial = super::super::wait_queue::INPUT_WAIT_TEST_LOCK.lock().unwrap();
        let task = u64::MAX - 733;
        let before = admission_epoch();
        // Check-arm-recheck: snapshot, register, then a publication must be
        // visible to the recheck AND must sweep the registration.
        assert!(super::super::wait_queue::arm_input_waiter(task));
        publish_admission_change();
        assert_ne!(admission_epoch(), before);
        assert!(
            !super::super::wait_queue::disarm_input_waiter(task),
            "the publication wake sweep must have consumed the registration"
        );
    }

    #[test]
    fn doorbell_without_installed_aperture_is_an_admission_edge() {
        let _serial = super::super::wait_queue::INPUT_WAIT_TEST_LOCK.lock().unwrap();
        assert!(!INSTALLED.load(Ordering::Acquire));
        let before = admission_epoch();
        input_ring_interrupt(0);
        assert_ne!(admission_epoch(), before);
        IRQ_PENDING.store(false, Ordering::Release);
    }

    #[test]
    fn doorbell_with_installed_aperture_only_wakes_the_ring_waiter() {
        let _serial = super::super::wait_queue::INPUT_WAIT_TEST_LOCK.lock().unwrap();
        INSTALLED.store(true, Ordering::Release);
        let before = admission_epoch();
        input_ring_interrupt(0);
        let after = admission_epoch();
        INSTALLED.store(false, Ordering::Release);
        IRQ_PENDING.store(false, Ordering::Release);
        assert_eq!(after, before, "record doorbells must not look like admission changes");
    }

    #[test]
    fn sticky_rejection_publishes_so_a_parked_waiter_can_fail_closed() {
        let _serial = super::super::wait_queue::INPUT_WAIT_TEST_LOCK.lock().unwrap();
        let before = admission_epoch();
        assert!(!install_refused());
        reject_install(INSTALL_REJECTION_ATTACH_BUDGET);
        let observed = (admission_epoch(), install_refused());
        INSTALL_REJECTED.store(false, Ordering::Release);
        INSTALL_REJECTION.store(INSTALL_REJECTION_NONE, Ordering::Release);
        assert_ne!(observed.0, before);
        assert!(observed.1);
    }

    #[test]
    fn only_an_empty_ivshmem_bus_is_a_permanent_no_device_rejection() {
        let _serial = super::super::wait_queue::INPUT_WAIT_TEST_LOCK.lock().unwrap();
        let saved = (
            DISCOVERY_IVSHMEM_CANDIDATES.load(Ordering::Acquire),
            DISCOVERY_REJECTION.load(Ordering::Acquire),
        );
        DISCOVERY_IVSHMEM_CANDIDATES.store(0, Ordering::Release);
        DISCOVERY_REJECTION.store(DISCOVERY_REJECTION_NO_IVSHMEM, Ordering::Release);
        let empty_bus = no_ivshmem_device_discovered();
        // A present device whose header is not published yet must stay retryable.
        DISCOVERY_IVSHMEM_CANDIDATES.store(1, Ordering::Release);
        DISCOVERY_REJECTION.store(DISCOVERY_REJECTION_HEADER, Ordering::Release);
        let unpublished_header = no_ivshmem_device_discovered();
        DISCOVERY_IVSHMEM_CANDIDATES.store(saved.0, Ordering::Release);
        DISCOVERY_REJECTION.store(saved.1, Ordering::Release);
        assert!(empty_bus);
        assert!(!unpublished_header);
        assert_eq!(install_rejection_name(INSTALL_REJECTION_NO_DEVICE), "no-ivshmem-device");
    }

    #[test]
    fn every_admission_state_change_publishes_the_epoch() {
        // Source guard: the install commit, revoke quiescence, withdraw
        // request/reactivation, rejection and the not-installed doorbell are
        // the producer edges; a bare wake sweep without the epoch would be a
        // lost wake for a waiter that snapshotted before the change.
        let production = include_str!("dvm_ring.rs");
        let production = production.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert!(!production.contains("super::wait_queue::wake_input_waiters();\n    crate::debug::warn!(input, \"dvm-input-ring: transport revoked"));
        assert!(production.matches("publish_admission_change();").count() >= 8);
    }

    #[test]
    fn concurrent_broker_callers_have_exactly_one_drain_owner() {
        let owner = AtomicBool::new(false);
        assert!(try_claim_drain(&owner));
        assert!(!try_claim_drain(&owner));
        // ORDERING: Release models the DrainGuard publication between turns.
        owner.store(false, Ordering::Release);
        assert!(try_claim_drain(&owner));
    }

    #[test]
    fn input_ring_control_words_are_atomic_and_ordered() {
        assert!(input_ring_atomic_control_layout_is_valid());
        // ORDERING: pins the documented orderings of the shared control words: Acquire load, Release publish, AcqRel update, Acquire failure.
        assert_eq!(shared_control_load_order(), Ordering::Acquire);
        assert_eq!(shared_control_publish_order(), Ordering::Release);
        assert_eq!(shared_control_update_order(), Ordering::AcqRel);
        assert_eq!(shared_control_update_failure_order(), Ordering::Acquire);

        let mut backing = [0_u64; 32];
        let base = backing.as_mut_ptr().cast::<u8>();
        assert!(shared_control_words_are_aligned(base));

        let header = DvmInputRingHeader::new(DVM_INPUT_RING_APERTURE_BYTES, 9).encode();
        for (index, byte) in header.iter().enumerate() {
            // SAFETY: this test initializes private backing before any atomic
            // view exists, so there is no concurrent shared-memory access.
            unsafe { base.add(index).write_volatile(*byte) };
        }
        assert_eq!(
            load_shared_flags(base),
            driver_domain_protocol::DVM_INPUT_RING_FLAG_READY
        );

        store_shared_u64(
            base,
            DVM_INPUT_RING_PRODUCER_OFFSET,
            7,
            shared_control_publish_order(),
        );
        store_shared_u64(
            base,
            DVM_INPUT_RING_CONSUMER_OFFSET,
            3,
            shared_control_publish_order(),
        );
        store_shared_u64(
            base,
            DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET,
            11,
            shared_control_publish_order(),
        );
        assert_eq!(load_shared_u64(base, DVM_INPUT_RING_PRODUCER_OFFSET), 7);
        assert_eq!(load_shared_u64(base, DVM_INPUT_RING_CONSUMER_OFFSET), 3);
        assert_eq!(
            load_shared_u64(base, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET),
            11
        );
        let snapshot = read_header(base).unwrap();
        assert_eq!(
            (
                snapshot.producer,
                snapshot.consumer,
                snapshot.consumer_wake_generation
            ),
            (7, 3, 11)
        );

        let production = include_str!("dvm_ring.rs")
            .split_once("#[cfg(test)]")
            .expect("input-ring tests remain below production")
            .0;
        assert!(production.contains("AtomicU32::from_ptr"));
        assert!(production.contains("AtomicU64::from_ptr"));
        assert!(production.contains("fn write_control_words_to_header_bytes"));
        assert!(!production.contains(".write_volatile(consumer.to_le())"));
        assert!(!production.contains(
            "DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET)\n            .cast::<u64>()"
        ));
    }

    #[test]
    fn policy_consumer_readiness_requires_transport_and_is_idempotent() {
        let provider_ready = driver_domain_protocol::DVM_INPUT_RING_FLAG_READY;
        assert_eq!(admitted_policy_ready_flags(provider_ready), None);

        let transport_ready = provider_ready | DVM_INPUT_RING_FLAG_RUSTOS_READY;
        let admitted = transport_ready | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY;
        assert_eq!(admitted_policy_ready_flags(transport_ready), Some(admitted));
        assert_eq!(admitted_policy_ready_flags(admitted), Some(admitted));
    }

    #[test]
    fn input_shared_ring_requires_prefetchable_write_back_atomic_memory() {
        assert!(fixed_input_shared_bar_shape(
            false,
            true,
            DVM_INPUT_RING_APERTURE_BYTES
        ));
        assert!(!fixed_input_shared_bar_shape(
            false,
            false,
            DVM_INPUT_RING_APERTURE_BYTES
        ));
        assert!(!fixed_input_shared_bar_shape(
            true,
            true,
            DVM_INPUT_RING_APERTURE_BYTES
        ));

        let production = include_str!("dvm_ring.rs")
            .split_once("#[cfg(test)]")
            .expect("input-ring tests must remain below production")
            .0;
        assert_eq!(
            production.matches("mmio::map_shared_write_back(").count(),
            1
        );
        assert!(!production.contains("mmio::map_write_combining(resource.start, resource_len)"));
    }

    #[test]
    fn policy_consumer_withdrawal_preserves_transport_but_stops_production() {
        let provider_ready = driver_domain_protocol::DVM_INPUT_RING_FLAG_READY;
        let transport_ready = provider_ready | DVM_INPUT_RING_FLAG_RUSTOS_READY;
        let admitted = transport_ready | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY;
        assert_eq!(
            admitted & !DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY,
            transport_ready
        );
        assert_eq!(
            admitted_policy_ready_flags(admitted & !DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY),
            Some(admitted)
        );
    }

    #[test]
    fn withdraw_drain_reactivates_generation_and_falls_back_to_revoke_when_invalid() {
        let _serial = super::super::wait_queue::INPUT_WAIT_TEST_LOCK.lock().unwrap();
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                INSTALLED.store(false, Ordering::Release);
                SHARED_ADDR.store(0, Ordering::Release);
                GENERATION.store(0, Ordering::Release);
                CONSUMER.store(0, Ordering::Release);
                CONSUMER_WAKE_GENERATION.store(0, Ordering::Release);
                RESET_PENDING_GENERATION.store(0, Ordering::Release);
                WITHDRAW_PENDING.store(false, Ordering::Release);
                REVOKE_PENDING.store(false, Ordering::Release);
                IRQ_PENDING.store(false, Ordering::Release);
                INPUT_LIFECYCLE.request_drain();
                let _ = INPUT_LIFECYCLE.finish_drain();
            }
        }
        let _restore = Restore;

        let mut backing = [0_u64; 32];
        let base = backing.as_mut_ptr().cast::<u8>();
        let mut header = DvmInputRingHeader::new(DVM_INPUT_RING_APERTURE_BYTES, 9).encode();
        for (index, byte) in header.iter().enumerate() {
            // SAFETY: private test backing with no concurrent shared access.
            unsafe { base.add(index).write_volatile(*byte) };
        }
        store_shared_u64(
            base,
            DVM_INPUT_RING_PRODUCER_OFFSET,
            5,
            shared_control_publish_order(),
        );
        store_shared_u64(
            base,
            DVM_INPUT_RING_CONSUMER_OFFSET,
            2,
            shared_control_publish_order(),
        );

        let _ = INPUT_LIFECYCLE.finish_drain();
        assert!(INPUT_LIFECYCLE.activate(9));
        SHARED_ADDR.store(base as usize, Ordering::Release);
        GENERATION.store(9, Ordering::Release);
        CONSUMER.store(2, Ordering::Release);
        INSTALLED.store(true, Ordering::Release);

        // Withdraw retires consumer to producer=5 and reactivates generation 9.
        INPUT_LIFECYCLE.request_drain();
        WITHDRAW_PENDING.store(true, Ordering::Release);
        let epoch_before_withdraw = admission_epoch();
        finish_pending_lifecycle();
        assert_ne!(
            admission_epoch(),
            epoch_before_withdraw,
            "withdraw quiescence must publish an admission change for a parked replacement"
        );
        assert!(!WITHDRAW_PENDING.load(Ordering::Acquire));
        assert!(!REVOKE_PENDING.load(Ordering::Acquire));
        assert_eq!(CONSUMER.load(Ordering::Acquire), 5);
        assert_eq!(load_shared_u64(base, DVM_INPUT_RING_CONSUMER_OFFSET), 5);
        assert!(INPUT_LIFECYCLE.try_claim(9).is_some());

        // Invalid withdrawal (header generation mismatch) falls back to revoke.
        header = DvmInputRingHeader::new(DVM_INPUT_RING_APERTURE_BYTES, 10).encode();
        for (index, byte) in header.iter().enumerate() {
            // SAFETY: private test backing with no concurrent shared access.
            unsafe { base.add(index).write_volatile(*byte) };
        }
        INPUT_LIFECYCLE.request_drain();
        WITHDRAW_PENDING.store(true, Ordering::Release);
        let mut doorbell_registers = [0_u32; 8];
        let saved_doorbell = REVERSE_DOORBELL
            .swap(doorbell_registers.as_mut_ptr() as usize, Ordering::AcqRel);
        finish_pending_lifecycle();
        REVERSE_DOORBELL.store(saved_doorbell, Ordering::Release);
        assert_eq!(
            u32::from_le(doorbell_registers[IVSHMEM_DOORBELL_OFFSET / 4]),
            1_u32 << 16,
            "revocation must ring the L0 peer after clearing the ready flags"
        );
        assert!(!WITHDRAW_PENDING.load(Ordering::Acquire));
        assert!(!REVOKE_PENDING.load(Ordering::Acquire));
        assert!(!INSTALLED.load(Ordering::Acquire));
        assert_eq!(SHARED_ADDR.load(Ordering::Acquire), 0);
        assert!(INPUT_LIFECYCLE.try_claim(9).is_none());
    }
}
