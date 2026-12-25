//! Lifecycle guards, withdrawal, revocation, quiescence, and bounded backlog
//! diagnostics for the DVM input ring.
//!
//! - **Owner:** `kernel-io-manager::input::dvm_ring` owns generation pinning,
//!   policy-consumer withdrawal, and aperture retirement after zero claims.
//! - **Boundary:** `SHARED_ADDR` is dereferenced only under a live
//!   `TransportMappingClaim` or after `finish_drain` observes zero claims.
//! - **Lifecycle:** Admit claims while active, drain on withdraw/revoke,
//!   reactivate the exact generation on valid withdrawal, or unpublish and
//!   release the aperture on revoke.
//! - **Concurrency:** `LIFECYCLE_FINISH_LOCK` serializes drain finish without
//!   blocking in-flight claim holders; pending flags use Acquire/Release.
//! - **Failure:** Malformed headers, cursor mismatches, or failed reactivation
//!   escalate withdrawal to full revocation; quiescence timeout panics.
//! - **Forbidden:** No aperture unmap while any claim is live, no missed
//!   `publish_admission_change` edge, and no silent swallow of revoke reasons.
//! - **Evidence:** `dvm-input-revocation` and
//!   `withdraw_drain_reactivates_generation_and_falls_back_to_revoke_when_invalid`.

use core::sync::atomic::Ordering;

use driver_domain_protocol::{
    DVM_INPUT_RING_CONSUMER_OFFSET, DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY,
    DVM_INPUT_RING_FLAG_RUSTOS_READY, DVM_INPUT_RING_SLOT_COUNT, DvmInputRingHeader,
};

use crate::io::dvm_cursor::input_cursor_mismatch;

use super::discovery::release_mapping;
use super::mapping;
use super::shared_control::{
    load_shared_u64, read_header, shared_control_publish_order, store_shared_u64,
    update_shared_flags_unconditional,
};
use super::{
    BROKER_CALLS, CONSUMER, CONSUMER_WAKE_GENERATION, DRAIN_CLAIM_LOST, DRAIN_IN_PROGRESS,
    GENERATION, INPUT_LIFECYCLE, INSTALLED, IRQ_PENDING, LIFECYCLE_FINISH_LOCK,
    MAPPING_CLAIM_FAILURES, OUTSTANDING_HIGH_WATER, OUTSTANDING_HIGH_WATER_REPORTED,
    OUTSTANDING_REPORT_STEP, READINESS_POLLS, RECORDS_COPIED, RESET_PENDING_GENERATION,
    REVOKE_COUNT, REVOKE_PENDING, SHARED_ADDR, WITHDRAW_PENDING, publish_admission_change,
    signal_input_producer,
};

pub(super) struct DrainGuard;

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

/// The shared aperture address is usable only while this exact lifecycle
/// generation holds an admitted claim. The drain owner may inspect and unmap
/// the pointer after `finish_drain`, but ordinary broker/readiness paths must
/// never load or dereference `SHARED_ADDR` without this guard.
pub(super) struct TransportMappingClaim<'a> {
    lifecycle: Option<crate::transport_lifecycle::TransportClaim<'a>>,
    generation: u64,
    mapped: *mut u8,
}

impl TransportMappingClaim<'_> {
    pub(super) fn mapped(&self) -> *mut u8 {
        self.mapped
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn validate_current(&self) -> bool {
        self.lifecycle
            .as_ref()
            .is_some_and(crate::transport_lifecycle::TransportClaim::validate_current)
    }

    pub(super) fn epoch(&self) -> u64 {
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

pub(super) fn claim_installed_mapping() -> Option<TransportMappingClaim<'static>> {
    // The claim pins the published mapping until the wrapper's Drop runs.
    let (lifecycle, generation, mapped) =
        mapping::claim_mapping(&INSTALLED, &GENERATION, &SHARED_ADDR, &INPUT_LIFECYCLE)?;
    let mapped = mapped as *mut u8;
    Some(TransportMappingClaim {
        lifecycle: Some(lifecycle),
        generation,
        mapped,
    })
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
    // ORDERING: AcqRel withdraws policy readiness before the lifecycle drain
    // publishes its reset barrier and wakes the former policy consumer.
    let (flags, _) = update_shared_flags_unconditional(mapped, |current| {
        current & !DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY
    });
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

/// Publishes a new backlog high-water mark at a bounded cadence.
pub(super) fn record_outstanding_high_water(available: u64) {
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
pub(super) fn report_mapping_claim_failure() {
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

/// Numeric identity of each revoke reason, in the order they appear above.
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
pub(super) fn cursor_generation_mismatch(
    header: &DvmInputRingHeader,
    generation: u64,
    consumer: u64,
) -> u64 {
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
pub(super) fn report_cursor_generation_mismatch(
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

pub(super) fn revoke(reason: &str) {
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

pub(super) fn finish_pending_lifecycle() {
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
        // ORDERING: AcqRel withdraws both RustOS-owned ready bits before this
        // mapping can be released and L0 observes a terminal revocation.
        let _ = update_shared_flags_unconditional(mapped, |flags| {
            flags
                & !(DVM_INPUT_RING_FLAG_RUSTOS_READY | DVM_INPUT_RING_FLAG_POLICY_CONSUMER_READY)
        });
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
