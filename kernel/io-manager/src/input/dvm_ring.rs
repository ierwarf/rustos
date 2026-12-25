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
mod discovery;
mod lifecycle;
mod mapping;
mod shared_control;

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};

use driver_domain_protocol::{
    DVM_HOST_SESSION_OBSERVATION_OFFSET, DVM_INPUT_RING_APERTURE_BYTES,
    DVM_INPUT_RING_CONSUMER_OFFSET, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET,
    DVM_INPUT_RING_PRODUCER_OFFSET,
    DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY, DVM_INPUT_RING_FLAG_RUSTOS_READY,
    DVM_INPUT_RING_RECORD_BYTES, DVM_INPUT_RING_SLOT_COUNT, DvmHostSessionObservation,
    DvmInputRingHeader,
};
use rustos_user_abi::syscall::{
    INPUTD_DVM_RECORD_BYTES, INPUTD_DVM_RECORD_FLAG_RESET, InputDvmRecordWire,
};

use crate::io::dvm_cursor::{drain_count, outstanding_u64, ring_entry_start};

use discovery::{
    INSTALL_REJECTED, INSTALL_REJECTION_APERTURE_CHANGED, INSTALL_REJECTION_ATTACH_BUDGET,
    INSTALL_REJECTION_NO_DEVICE, IVSHMEM_DOORBELL_OFFSET, arm_input_ring_interrupt,
    consume_attach_attempt, find_input_ring, no_ivshmem_device_discovered, reject_install,
    release_mapping, report_install_rejection_once,
};
pub(crate) use lifecycle::withdraw_policy_consumer;
use lifecycle::{
    DrainGuard, claim_installed_mapping, cursor_generation_mismatch, finish_pending_lifecycle,
    record_outstanding_high_water, report_cursor_generation_mismatch, report_mapping_claim_failure,
    revoke,
};
use mapping::try_claim_drain;
use shared_control::{
    HeaderRejection, copy_record_volatile, load_shared_flags, load_shared_u64, read_header,
    shared_control_publish_order, shared_control_words_are_aligned, store_shared_u64,
    update_shared_flags, update_shared_flags_unconditional,
};

const MAX_RECORDS_PER_BROKER_TURN: u64 = 256;
/// Report only when the backlog high-water grows by a full broker turn, which
/// bounds output to at most one line per turn-sized step of the ring.
const OUTSTANDING_REPORT_STEP: u64 = MAX_RECORDS_PER_BROKER_TURN;

static INSTALLED: AtomicBool = AtomicBool::new(false);
/// Serialize first attachment and recovery attachment. A concurrent init and
/// inputd broker turn must never reserve two permanent MSI vectors.
static INSTALLING: AtomicBool = AtomicBool::new(false);
/// A successful revoke may reattach only to the same launch-created PCI
/// aperture. Its fixed leaf vector remains registered and is reused; a new
/// exact-looking ivshmem function is not allowed to inherit that authority.
static MSIX_ARMED: AtomicBool = AtomicBool::new(false);
static ARMED_RESOURCE_START: AtomicU64 = AtomicU64::new(0);
static REVERSE_DOORBELL: AtomicUsize = AtomicUsize::new(0);
static IRQ_PENDING: AtomicBool = AtomicBool::new(false);
/// Admission-readiness epoch: the durable predicate behind inputd's wait for
/// the DVM aperture to be admitted. Every event that can change the answer of
/// `mark_policy_consumer_ready` increments it AFTER publishing its state and
/// BEFORE the waiter sweep.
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
static OUTSTANDING_HIGH_WATER: AtomicU64 = AtomicU64::new(0);
static OUTSTANDING_HIGH_WATER_REPORTED: AtomicU64 = AtomicU64::new(0);
static DRAIN_CLAIM_LOST: AtomicU64 = AtomicU64::new(0);
static MAPPING_CLAIM_FAILURES: AtomicU64 = AtomicU64::new(0);
static READINESS_POLLS: AtomicU64 = AtomicU64::new(0);
static REVOKE_COUNT: AtomicU64 = AtomicU64::new(0);
/// Turns skipped because the aperture prefix was not published yet.
static UNPUBLISHED_HEADER_TURNS: AtomicU64 = AtomicU64::new(0);

/// Independent L0 lifecycle observation. This path does not consume input,
/// trust the DVM-writable network BAR, or grant/retire packet authority.
pub(crate) fn host_session_observation() -> Option<DvmHostSessionObservation> {
    let mapping = claim_installed_mapping()?;
    let word = load_shared_u64(mapping.mapped(), DVM_HOST_SESSION_OBSERVATION_OFFSET);
    if !mapping.validate_current() {
        return None;
    }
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
    // ORDERING: AcqRel admits exactly one installer; Acquire sees the previous installer's Release unlock below,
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
    // ORDERING: AcqRel reads the L0-published READY state and releases this
    // RustOS-ready/policy-clear transition to the producer before activation.
    // Install requires the next policy owner to re-publish, so it clears the
    // policy bit. On a re-install that bit was set and an L0 producer is live,
    // and the relay reads the cleared window as a terminal revocation.
    let (previous_flags, _) = update_shared_flags_unconditional(ring.mapped, |flags| {
        (flags & !DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY) | DVM_INPUT_RING_FLAG_RUSTOS_READY
    });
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
        let _ = update_shared_flags_unconditional(ring.mapped, |flags| {
            flags
                & !(DVM_INPUT_RING_FLAG_RUSTOS_READY | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY)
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
    // ORDERING: AcqRel publishes the exact policy-consumer admission after
    // the retired cursor is visible to the L0 producer.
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
    crate::debug::record_milestone(
        crate::debug::LogCategory::Input,
        "dvm-input-policy-ready",
        header.generation,
        header.producer,
    );
    true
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
    let Some(available) =
        outstanding_u64(header.producer, consumer, u64::from(DVM_INPUT_RING_SLOT_COUNT))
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
        // interrupt.
        // ORDERING: Release publishes the advanced consumer cursor above before
        // a woken reader observes the pending flag.
        IRQ_PENDING.store(true, Ordering::Release);
        super::wait_queue::wake_input_waiters();
    }
    written
}

/// Publish the consumer side of the inputd check-arm-recheck contract.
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
            mapped
                .add(DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET)
                .cast::<u64>(),
        )
    };
    super::wake_generation::publish_armed_generation(word, next);
    true
}

/// Read-only poll recheck for the arm/recheck/commit protocol.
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
        // mid activation or drain. Force a broker turn so the authoritative
        // path observes the exact lifecycle state.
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

fn signal_input_producer() {
    let doorbell = REVERSE_DOORBELL.load(Ordering::Acquire);
    if doorbell == 0 {
        return;
    }
    // Publish shared state before notifying the fixed peer 1, vector 0.
    fence(Ordering::SeqCst);
    // SAFETY: permanent uncached BAR0 mapping covers the doorbell register.
    unsafe {
        ((doorbell as *mut u8)
            .add(IVSHMEM_DOORBELL_OFFSET)
            .cast::<u32>())
        .write_volatile((1_u32 << 16).to_le())
    };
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

#[cfg(test)]
mod tests {
    use super::discovery::{
        DISCOVERY_IVSHMEM_CANDIDATES, DISCOVERY_REJECTION, DISCOVERY_REJECTION_HEADER,
        DISCOVERY_REJECTION_NO_IVSHMEM, INSTALL_REJECTION, INSTALL_REJECTION_NONE,
        fixed_input_shared_bar_shape, install_rejection_name,
    };
    use super::shared_control::{
        input_ring_atomic_control_layout_is_valid, shared_control_load_order,
        shared_control_publish_order, shared_control_update_failure_order,
        shared_control_update_order,
    };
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
        let parts = [
            include_str!("dvm_ring.rs")
                .split("#[cfg(test)]\nmod tests")
                .next()
                .unwrap(),
            include_str!("dvm_ring/lifecycle.rs"),
            include_str!("dvm_ring/discovery.rs"),
        ];
        assert!(parts.iter().all(|part| {
            !part.contains(
                "super::wait_queue::wake_input_waiters();\n    crate::debug::warn!(input, \"dvm-input-ring: transport revoked",
            )
        }));
        assert!(
            parts
                .iter()
                .map(|part| part.matches("publish_admission_change();").count())
                .sum::<usize>()
                >= 8
        );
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

        let control = include_str!("dvm_ring/shared_control.rs");
        let hub = include_str!("dvm_ring.rs")
            .split_once("#[cfg(test)]")
            .expect("input-ring tests remain below production")
            .0;
        let lifecycle = include_str!("dvm_ring/lifecycle.rs");
        let discovery = include_str!("dvm_ring/discovery.rs");
        assert!(control.contains("AtomicU32::from_ptr"));
        assert!(control.contains("AtomicU64::from_ptr"));
        assert!(control.contains("fn write_control_words_to_header_bytes"));
        for part in [control, hub, lifecycle, discovery] {
            assert!(!part.contains(".write_volatile(consumer.to_le())"));
            assert!(!part.contains(
                "DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET)\n            .cast::<u64>()"
            ));
        }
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

        let discovery = include_str!("dvm_ring/discovery.rs");
        let hub = include_str!("dvm_ring.rs")
            .split_once("#[cfg(test)]")
            .expect("input-ring tests must remain below production")
            .0;
        let lifecycle = include_str!("dvm_ring/lifecycle.rs");
        let control = include_str!("dvm_ring/shared_control.rs");
        assert_eq!(
            [discovery, hub, lifecycle, control]
                .iter()
                .map(|part| part.matches("mmio::map_shared_write_back(").count())
                .sum::<usize>(),
            1
        );
        for part in [discovery, hub, lifecycle, control] {
            assert!(!part.contains("mmio::map_write_combining(resource.start, resource_len)"));
        }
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
        let saved_doorbell =
            REVERSE_DOORBELL.swap(doorbell_registers.as_mut_ptr() as usize, Ordering::AcqRel);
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
