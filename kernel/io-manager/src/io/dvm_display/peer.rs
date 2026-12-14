//! GUI-DVM peer readiness, shared control records and epoch revocation.
//!
//! - **Owner:** kernel-io-manager owns fixed control mechanics; the DVM owns
//!   GPU execution and uiserver owns scene policy.
//! - **Boundary:** Invitations, prime proofs and releases are untrusted.
//! - **Lifecycle:** Admit exact prime context/fence, confirm invitation, drain
//!   exact releases, revoke old epoch, then re-prime replacement context.
//! - **Concurrency:** IRQ leaves mark pending; normal consumers drain records.
//! - **Failure:** Malformed/stale records revoke rather than revive authority.
//! - **Forbidden:** No forged frame, stale completion or GPU policy in ring0.
//! - **Evidence:** `dvm-display-ingress` and `gpu-frame-lifecycle`.

use super::*;

struct ControlDrainGuard;

impl Drop for ControlDrainGuard {
    fn drop(&mut self) {
        // ORDERING: Release publishes every acknowledgement and slot release
        // before another CPU may become the control-record owner.
        GUI_DVM_CONTROL_DRAIN.store(false, Ordering::Release);
    }
}

static GPU_EPOCH_RESET_LOCK: AtomicBool = AtomicBool::new(false);

struct GpuEpochResetGuard;

impl GpuEpochResetGuard {
    fn acquire() -> Self {
        while GPU_EPOCH_RESET_LOCK
            .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for GpuEpochResetGuard {
    fn drop(&mut self) {
        GPU_EPOCH_RESET_LOCK.store(false, Ordering::Release);
    }
}

/// Handle the DVM's one fixed return record. A guest cannot free a writing
/// slot, invent a generation, or advance the sequence more than once without
/// a host acknowledgement. Unsupported focus changes fail closed because the
/// current single-domain input broker has no multi-domain focus authority.
pub(super) fn drain_dvm_control() {
    // IRQs can arrive after the vectors are unmasked but before the initial
    // lifecycle activation. Leave both pending bits untouched until the install
    // publication makes the mapping and lifecycle available to the drainer.
    // A provider replacement may also clear INSTALLED; this check does not
    // serialize a drainer that already observed the old installation.
    if !INSTALLED.load(Ordering::Acquire) {
        return;
    }
    // ORDERING: AcqRel swap claims the offline pending bit exactly once; Release partner is the store in
    // gui_dvm_offline_interrupt. The IRQ leaf carries no data: the DVM's own shared-memory writes are read via volatile accesses.
    if GUI_DVM_OFFLINE_IRQ_PENDING.swap(false, Ordering::AcqRel) {
        let _reset_guard = GpuEpochResetGuard::acquire();
        GPU_LIFECYCLE.request_drain();
        // ORDERING: drain closes new claims before Release publishes pending
        // reset and peer-unready state.
        GPU_EPOCH_RESET_PENDING.store(true, Ordering::Release);
        GUI_DVM_PEER_READY.store(false, Ordering::Release);
        GUI_DVM_EXPECTED_INVITATION.store(0, Ordering::Release);
        // ORDERING: Release clears logged-rebind state and session counters
        // before the replacement epoch can re-invite the same generation.
        GUI_DVM_LOGGED_INVITATION.store(0, Ordering::Release);
        GPU_PRIME_DURATION_NS.store(0, Ordering::Release);
        GPU_SUBMIT_FLAGS.store(0, Ordering::Release);
        // ORDERING: Release reset of the session counter for the replacement epoch; the next submitter reads it under
        // GpuSubmitGuard after its AcqRel CAS. The offline IRQ has already cleared PEER_READY and requested the lifecycle drain.
        GPU_SESSION_SUBMISSIONS.store(0, Ordering::Release);
        // A future relay must not mistake an old confirmation for approval of
        // a reused generation after DVM restart.
        write_u64(DVM_GUI_SURFACE_POOL_READY_CONFIRMATION_OFFSET, 0);
        write_bytes(
            DVM_GPU_ATLAS_PRIME_COMPLETION_OFFSET,
            &[0; DVM_GPU_PRIME_COMPLETION_BYTES],
        );
        if !service_gpu_epoch_reset_locked() {
            return;
        }
    }
    // ORDERING: AcqRel swap claims the control pending bit; Release partner is gui_dvm_control_interrupt, so a record
    // published by the DVM before its interrupt is processed by exactly one drainer.
    if !GUI_DVM_CONTROL_IRQ_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    // The control record is single-consumer: two concurrent drains would both
    // validate one release against its pre-free slot state, and the loser would
    // then see the freed slot and revoke the transport as an unauthorized
    // release. ORDERING: AcqRel is the admission edge; Acquire on failure
    // observes the owner's progress. A loser re-arms the pending bit so a
    // record that arrived after the owner read the sequence is not lost.
    if GUI_DVM_CONTROL_DRAIN
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // ORDERING: Release re-arms the pending bit for the next drainer.
        GUI_DVM_CONTROL_IRQ_PENDING.store(true, Ordering::Release);
        return;
    }
    let _control_drain = ControlDrainGuard;
    // ORDERING: Acquire pairs with the Release store of the expected invitation in signal_gui_dvm and the Release clears here and in revoke_transport.
    let expected = GUI_DVM_EXPECTED_INVITATION.load(Ordering::Acquire);
    let ready_ack = read_u64(DVM_GUI_SURFACE_POOL_READY_ACK_OFFSET);
    if expected != 0 && expected == ready_ack {
        let Some(prime) = read_gpu_prime_completion() else {
            revoke_transport("gpu-prime-completion-invalid", ready_ack);
            return;
        };
        // ORDERING: the prime proof fields are Release-stored before PEER_READY below; gpu_atlas_info_snapshot
        // Acquire-loads PEER_READY first, so a ready peer always exposes the validated duration and submit flags.
        GPU_PRIME_DURATION_NS.store(prime.duration_ns, Ordering::Release);
        GPU_SUBMIT_FLAGS.store(prime.submit_flags, Ordering::Release);
        GUI_DVM_PEER_READY.store(true, Ordering::Release);
        write_u64(DVM_GUI_SURFACE_POOL_READY_CONFIRMATION_OFFSET, expected);
        // Log the rebind once per invitation. The confirmation itself is
        // idempotent and re-runs on every control interrupt, which produced 928
        // identical lines in one acceptance run - about 55 KB of debugcon port
        // writes, each one a host exit taken under a global lock with
        // interrupts disabled, on the same transport the acceptance proof reads
        // its per-second windows from. The protocol path below is unchanged.
        let already_confirmed =
            // ORDERING: once-per-invitation log gate. Nothing is published through it; AcqRel is stronger than the diagnostic needs.
            GUI_DVM_LOGGED_INVITATION.swap(expected, Ordering::AcqRel) == expected;
        if !already_confirmed {
            nucleus_core::debug::write_debugcon_only_line(
                alloc::format!(
                    "gui-dvm: peer ready lease rebound invitation={} context_epoch={}",
                    expected,
                    // ORDERING: Peer-ready Release publication precedes this
                    // diagnostic Acquire snapshot; the value is evidence only.
                    GPU_CONTEXT_EPOCH.load(Ordering::Acquire)
                )
                .as_bytes(),
            );
        }
        // The first host present can legitimately precede Linux-DVM boot. In
        // that order its original doorbell is unobservable, so confirmation
        // is also the single replay-safe wakeup that lets the DVM consume the
        // already committed slot. `GUI_DVM_PEER_READY` is set first, therefore
        // `signal_gui_dvm` cannot rewrite the accepted invitation.
        signal_gui_dvm(expected);
    }
    let sequence = read_u64(DVM_GUI_SURFACE_POOL_DVM_SEQUENCE_OFFSET);
    // ORDERING: Acquire read of the acknowledged sequence; stored (Release) only by the exclusive CONTROL_DRAIN owner, revoke_transport or install.
    let acknowledged = GUI_DVM_ACKED_CONTROL_SEQUENCE.load(Ordering::Acquire);
    if sequence == 0 || sequence <= acknowledged {
        return;
    }
    let Some(message) = read_dvm_record() else {
        revoke_transport("malformed-dvm-control-record", sequence);
        return;
    };
    let valid_release = matches!(message.kind, DvmGuiSurfaceMessageKind::Release)
        && message.is_valid_for_dimensions(
            // ORDERING: Acquire loads pair with the install-time Release stores of the pool dimensions.
            POOL_WIDTH.load(Ordering::Acquire),
            POOL_HEIGHT.load(Ordering::Acquire),
        )
        && usize::try_from(message.slot).ok().is_some_and(|slot| {
            slot < GUI_SLOT_COUNT
                // ORDERING: Acquire of READY then the generation pairs with publish_frame's Release stores, which store the
                // generation before READY; a slot the host never published, or that is WRITING/FREE, cannot be released by the DVM.
                && SLOT_STATE[slot].load(Ordering::Acquire) == GUI_SLOT_READY
                && SLOT_GENERATION[slot].load(Ordering::Acquire) == message.generation
        });
    if !valid_release {
        revoke_transport("unauthorized-dvm-slot-release", sequence);
        return;
    }
    let slot = message.slot as usize;
    // ORDERING: the DVM release is validated; generation is cleared, then Release FREE pairs with reserve_free_slot's
    // AcqRel claim CAS, and the acknowledged sequence is Released last so the host ack below reflects the freed slot.
    SLOT_GENERATION[slot].store(0, Ordering::Release);
    SLOT_STATE[slot].store(GUI_SLOT_FREE, Ordering::Release);
    GUI_DVM_ACKED_CONTROL_SEQUENCE.store(sequence, Ordering::Release);
    write_u64(DVM_GUI_SURFACE_POOL_HOST_ACK_OFFSET, sequence);
}

pub(super) fn revoke_transport(reason: &str, sequence: u64) {
    // ORDERING: SeqCst revocation precedes the drain request and the reset
    // service's reads of it in one total order (store-buffering with the epoch
    // reset's lifecycle activation and `TRANSPORT_REVOKED` recheck), and is
    // visible before every peer-ready or acknowledgement field is cleared.
    TRANSPORT_REVOKED.store(true, Ordering::SeqCst);
    publish_gpu_wake();
    app_buffer_event::publish();
    GPU_LIFECYCLE.request_drain();
    GPU_EPOCH_RESET_PENDING.store(true, Ordering::Release);
    // ORDERING: revocation clears submit flags, peer readiness and the expected invitation with Release after the
    // TRANSPORT_REVOKED store above, so no later consumer observes readiness for a revoked transport.
    GPU_SUBMIT_FLAGS.store(0, Ordering::Release);
    GUI_DVM_PEER_READY.store(false, Ordering::Release);
    GUI_DVM_EXPECTED_INVITATION.store(0, Ordering::Release);
    // ORDERING: Release resets rebind logging and host ack sequence together.
    GUI_DVM_LOGGED_INVITATION.store(0, Ordering::Release);
    GUI_DVM_ACKED_CONTROL_SEQUENCE.store(sequence, Ordering::Release);
    write_u64(DVM_GUI_SURFACE_POOL_HOST_ACK_OFFSET, sequence);
    let _ = service_gpu_epoch_reset();
    crate::debug::warn!(display, "gui-dvm: transport revoked reason={}", reason);
}

pub(super) fn service_gpu_epoch_reset() -> bool {
    // ORDERING: Acquire fast-path skips taking the reset guard when no reset
    // is pending and no reset is actively draining/reactivating.
    if !GPU_EPOCH_RESET_PENDING.load(Ordering::Acquire)
        && !GPU_EPOCH_RESET_LOCK.load(Ordering::Acquire)
    {
        return true;
    }
    let _reset_guard = GpuEpochResetGuard::acquire();
    service_gpu_epoch_reset_locked()
}

fn service_gpu_epoch_reset_locked() -> bool {
    loop {
        // ORDERING: AcqRel swap claims the pending reset before finishing drain
        // and checking/rearming; a concurrent offline IRQ setting true after
        // this point is observed on the recheck below without being overwritten.
        if !GPU_EPOCH_RESET_PENDING.swap(false, Ordering::AcqRel) {
            return true;
        }
        let Some(retired_epoch) = GPU_LIFECYCLE.finish_drain() else {
            // ORDERING: revocation may publish a redundant request after a
            // previous turn finished the terminal drain. Do not re-arm it.
            if TRANSPORT_REVOKED.load(Ordering::SeqCst) && GPU_LIFECYCLE.is_revoked() {
                return true;
            }
            // ORDERING: claims are still in flight (or lifecycle not yet Draining);
            // restore the pending bit so a later turn retries once quiescent.
            GPU_EPOCH_RESET_PENDING.store(true, Ordering::Release);
            return false;
        };
        reset_gpu_slots();
        let Some(next_epoch) = retired_epoch
            .checked_add(1)
            .and_then(|epoch| u32::try_from(epoch).ok())
            .filter(|epoch| *epoch != 0)
        else {
            // ORDERING: epoch exhaustion publishes permanent revoke (SeqCst, same
            // total order as `revoke_transport`); the pending reset bit was
            // already claimed above.
            TRANSPORT_REVOKED.store(true, Ordering::SeqCst);
            return false;
        };
        // ORDERING: Release publishes the new epoch before shared invitation and
        // reset-complete publication can make the replacement usable.
        GPU_CONTEXT_EPOCH.store(next_epoch, Ordering::Release);
        write_u32(DVM_GPU_ATLAS_CONTEXT_EPOCH_OFFSET, next_epoch);
        // ORDERING: SeqCst prevents reactivation after a concurrent permanent
        // revoke publication (store-buffering with `revoke_transport`).
        if TRANSPORT_REVOKED.load(Ordering::SeqCst) {
            return true;
        }
        // A `revoke_transport` drain request landing between activation begin
        // and commit makes the activation fail closed; that revoke has set the
        // reset-pending bit, so the next loop turn finishes its drain.
        if !GPU_LIFECYCLE.activate(u64::from(next_epoch)) {
            continue;
        }
        // ORDERING: SeqCst, second half of the revoke/activate pair.
        if TRANSPORT_REVOKED.load(Ordering::SeqCst) {
            GPU_LIFECYCLE.request_drain();
            // ORDERING: hand the replacement drain back to the same loop.
            // A claim can already own this epoch; retain pending until its
            // release allows finish_drain to retire and scrub the slots.
            GPU_EPOCH_RESET_PENDING.store(true, Ordering::Release);
            continue;
        }
        if GPU_EPOCH_RESET_PENDING.load(Ordering::Acquire) {
            GPU_LIFECYCLE.request_drain();
            continue;
        }
        nucleus_core::debug::write_debugcon_only_line(
            alloc::format!(
                "gui-dvm: peer offline lease revoked context_epoch={}",
                next_epoch
            )
            .as_bytes(),
        );
        // ORDERING: Release clears prior epoch rebind logging before re-inviting
        // the newest ready slot into the replacement context epoch.
        GUI_DVM_LOGGED_INVITATION.store(0, Ordering::Release);
        // Recovery must not depend on unrelated cursor or client damage.
        reinvite_newest_ready_slot();
        return true;
    }
}

fn reset_gpu_slots() {
    // Only the serialized reset after the successful drain calls this. The
    // counter may already include a speculative increment that will fail its
    // epoch recheck; it is not evidence of a live operation in this state.
    debug_assert!(GPU_LIFECYCLE.is_revoked());
    for slot in 0..GPU_SLOT_STATE.len() {
        // ORDERING: no admitted claim since the drain closed the epoch. Capability words are cleared, then the Release FREE
        // store at the end pairs with the next submitter's AcqRel claim CAS on FREE.
        GPU_SLOT_GENERATION[slot].store(0, Ordering::Release);
        GPU_SLOT_SEQUENCE[slot].store(0, Ordering::Release);
        GPU_SLOT_CONTEXT_ID[slot].store(0, Ordering::Release);
        // ORDERING: remaining capability words cleared with Release; see the group above.
        GPU_SLOT_CONTEXT_EPOCH[slot].store(0, Ordering::Release);
        GPU_SLOT_SUBMIT_VALUE[slot].store(0, Ordering::Release);
        let reset_primes = core::mem::take(&mut *GPU_SLOT_PRIME_HOLDS[slot].lock());
        // ORDERING: Release FREE last, pairs with the AcqRel claim CAS in try_submit_gpu_atlas.
        GPU_SLOT_STATE[slot].store(GPU_SLOT_FREE, Ordering::Release);
        drop(reset_primes);
        if let Some(offset) = dvm_gpu_atlas_invitation_offset(slot as u32) {
            write_u64(offset, 0);
        }
        if let Some(offset) = dvm_gpu_atlas_completion_sequence_offset(slot as u32) {
            write_u64(offset, 0);
        }
        if let Some(offset) = dvm_gpu_atlas_completion_ack_offset(slot as u32) {
            write_u64(offset, 0);
        }
    }
}

pub(super) fn read_gpu_prime_completion() -> Option<DvmGpuPrimeCompletion> {
    let mut bytes = [0_u8; DVM_GPU_PRIME_COMPLETION_BYTES];
    read_bytes(DVM_GPU_ATLAS_PRIME_COMPLETION_OFFSET, &mut bytes)?;
    let completion = DvmGpuPrimeCompletion::decode(&bytes)?;
    (completion.context_id == GPU_CONTEXT_ID
        // ORDERING: Acquire pairs with the Release store of the context epoch in service_gpu_epoch_reset/install; a prime proof for another epoch is rejected.
        && completion.context_epoch == GPU_CONTEXT_EPOCH.load(Ordering::Acquire)
        && completion.status == DvmGpuPrimeCompletionStatus::Ready
        && completion.fence_value == GPU_PRIME_FENCE_VALUE)
        .then_some(completion)
}

pub(super) fn signal_gui_dvm(generation: u64) {
    // ORDERING: Acquire loads pair with the install-time Release store of the doorbell address and the Release PEER_READY stores.
    let doorbell = SHARED_DOORBELL_ADDR.load(Ordering::Acquire);
    if doorbell == 0 || generation == 0 || generation & 1 != 0 {
        return;
    }
    // ORDERING: Acquire PEER_READY; only an unready peer is told the invitation, written before EXPECTED_INVITATION is Released.
    if !GUI_DVM_PEER_READY.load(Ordering::Acquire) {
        write_u64(DVM_GUI_SURFACE_POOL_INVITATION_OFFSET, generation);
        // ORDERING: Release publishes the expected invitation after the invitation word was written; drain_dvm_control Acquire-loads it before comparing the DVM's ready ack.
        GUI_DVM_EXPECTED_INVITATION.store(generation, Ordering::Release);
    }
    // ORDERING: SeqCst fence orders the invitation and every earlier shared-memory store ahead of the doorbell MMIO write.
    fence(Ordering::SeqCst);
    let value = (GUI_DVM_PEER_ID << 16).to_le();
    // SAFETY: `doorbell` is the non-zero BAR0 register mapping published at install and never unmapped;
    // find_ivshmem_gui_pool checked registers.size covers the 4-byte write at IVSHMEM_DOORBELL_OFFSET, and the
    // mapping is page aligned, so this is an aligned volatile MMIO store.
    unsafe {
        (doorbell as *mut u8)
            .add(IVSHMEM_DOORBELL_OFFSET)
            .cast::<u32>()
            .write_volatile(value);
    }
}

pub(super) fn reinvite_newest_ready_slot() {
    // ORDERING: the PEER_READY Acquire load pairs with its Release store; the SeqCst TRANSPORT_REVOKED load pairs with the SeqCst revoke store; a ready or revoked transport is not re-invited.
    if GUI_DVM_PEER_READY.load(Ordering::Acquire) || TRANSPORT_REVOKED.load(Ordering::SeqCst) {
        return;
    }
    let mut newest = 0_u64;
    for slot in 0..GUI_SLOT_COUNT {
        // ORDERING: Acquire of READY then the generation pairs with publish_frame's Release stores (generation before READY).
        if SLOT_STATE[slot].load(Ordering::Acquire) == GUI_SLOT_READY {
            newest = newest.max(SLOT_GENERATION[slot].load(Ordering::Acquire));
        }
    }
    if newest == 0 || newest & 1 != 0 {
        return;
    }
    // ORDERING: Acquire pairs with the Release store of the expected invitation in signal_gui_dvm.
    if GUI_DVM_EXPECTED_INVITATION.load(Ordering::Acquire) != newest {
        signal_gui_dvm(newest);
    }
}

pub(super) fn write_host_record(slot: usize, message: DvmGuiSurfaceMessage) {
    let Some(offset) = DVM_GUI_SURFACE_POOL_HOST_RECORD_OFFSET
        .checked_add(slot.saturating_mul(DvmGuiSurfaceMessage::encoded_len()))
    else {
        return;
    };
    write_bytes(offset, &message.encode());
}

pub(super) fn read_dvm_record() -> Option<DvmGuiSurfaceMessage> {
    let mut bytes = [0_u8; DvmGuiSurfaceMessage::encoded_len()];
    read_bytes(DVM_GUI_SURFACE_POOL_DVM_RECORD_OFFSET, &mut bytes)?;
    DvmGuiSurfaceMessage::decode(&bytes)
}

pub(super) fn write_u64(offset: usize, value: u64) {
    write_bytes(offset, &value.to_le_bytes());
}

pub(super) fn write_u32(offset: usize, value: u32) {
    write_bytes(offset, &value.to_le_bytes());
}

pub(super) fn read_u64(offset: usize) -> u64 {
    let mut bytes = [0_u8; size_of::<u64>()];
    if read_bytes(offset, &mut bytes).is_none() {
        return 0;
    }
    u64::from_le_bytes(bytes)
}

/// Size of the uncached control mapping every shared-control access lives in.
const CONTROL_HEADER_BYTES: usize = DVM_GUI_SURFACE_POOL_HEADER_BYTES as usize;

/// Whether `[offset, offset + len)` lies inside the control-header mapping.
fn control_range_in_bounds(offset: usize, len: usize) -> bool {
    offset
        .checked_add(len)
        .is_some_and(|end| end <= CONTROL_HEADER_BYTES)
}

/// Width of the next volatile access for the byte at `address` with
/// `remaining` bytes left: the widest naturally aligned power-of-two unit.
///
/// Sequence/ack words are written and read by the DVM as whole 64-bit words, so
/// reading them one byte at a time can observe a torn value (for example a low
/// byte from the old word and a high byte from the new one) and the control
/// protocol would then acknowledge a sequence that was never published. Wide
/// aligned accesses also make each uncached access cover 8 bytes rather than 1.
fn control_access_width(address: usize, remaining: usize) -> usize {
    if remaining >= 8 && address % 8 == 0 {
        8
    } else if remaining >= 4 && address % 4 == 0 {
        4
    } else {
        1
    }
}

pub(super) fn write_bytes(offset: usize, bytes: &[u8]) {
    // ORDERING: Acquire pairs with the install-time Release store of the control header address (zeroed on replacement).
    let header = SHARED_HEADER_ADDR.load(Ordering::Acquire);
    if header == 0 {
        return;
    }
    if !control_range_in_bounds(offset, bytes.len()) {
        // Every caller passes a fixed protocol offset; reaching this is a
        // programming error and must never become an out-of-bounds MMIO write.
        debug_assert!(false, "control write outside the 4096-byte header");
        return;
    }
    // SAFETY: `header` is the uncached control mapping of DVM_GUI_SURFACE_POOL_HEADER_BYTES (4096), never unmapped
    // after install, so a pointer loaded before a racing replacement stays valid. `offset + len` was bounds-checked
    // above; each access is naturally aligned for its width (control_access_width), so it is a single volatile access.
    unsafe {
        let mut index = 0;
        while index < bytes.len() {
            let address = header + offset + index;
            let width = control_access_width(address, bytes.len() - index);
            match width {
                8 => {
                    let mut word = [0_u8; 8];
                    word.copy_from_slice(&bytes[index..index + 8]);
                    (address as *mut u64).write_volatile(u64::from_ne_bytes(word));
                }
                4 => {
                    let mut word = [0_u8; 4];
                    word.copy_from_slice(&bytes[index..index + 4]);
                    (address as *mut u32).write_volatile(u32::from_ne_bytes(word));
                }
                _ => (address as *mut u8).write_volatile(bytes[index]),
            }
            index += width;
        }
    }
    // ORDERING: SeqCst fence orders these volatile control-header stores ahead of later stores, notably the doorbell write and slot publication.
    fence(Ordering::SeqCst);
}

pub(super) fn read_bytes(offset: usize, bytes: &mut [u8]) -> Option<()> {
    // ORDERING: Acquire pairs with the install-time Release store of the control header address.
    let header = SHARED_HEADER_ADDR.load(Ordering::Acquire);
    if header == 0 || !control_range_in_bounds(offset, bytes.len()) {
        return None;
    }
    // SAFETY: same control-header mapping as write_bytes; the range was bounds-checked and each access is naturally aligned.
    unsafe {
        let mut index = 0;
        while index < bytes.len() {
            let address = header + offset + index;
            let width = control_access_width(address, bytes.len() - index);
            match width {
                8 => bytes[index..index + 8]
                    .copy_from_slice(&(address as *const u64).read_volatile().to_ne_bytes()),
                4 => bytes[index..index + 4]
                    .copy_from_slice(&(address as *const u32).read_volatile().to_ne_bytes()),
                _ => bytes[index] = (address as *const u8).read_volatile(),
            }
            index += width;
        }
    }
    Some(())
}

pub(super) fn slot_offset(slot: usize) -> Option<usize> {
    if slot >= GUI_SLOT_COUNT {
        return None;
    }
    // ORDERING: Acquire pairs with the install-time Release store of the slot size.
    let slot_bytes = usize::try_from(POOL_SLOT_BYTES.load(Ordering::Acquire)).ok()?;
    (DVM_GUI_SURFACE_POOL_HEADER_BYTES as usize).checked_add(slot.checked_mul(slot_bytes)?)
}

/// Whether a registered scanout buffer lies inside the pixel region this
/// kernel published.
///
/// A display provider registers an address only so the present path can blit
/// through it; the provenance of that memory is the kernel's, never the
/// caller's. Linux DRM removes the ambiguity outright by taking a GEM handle
/// instead of an address, so the kernel resolves memory it already owns. This
/// is the same rule expressed as a containment check: an address the kernel
/// did not publish is not a scanout buffer, whatever the caller says.
pub(crate) fn scanout_region_contains(addr: u64, size: u64) -> bool {
    // Bound against the region the kernel owns by construction, not against
    // whatever the pool handshake has published so far. Provenance is a
    // property of the memory, so it must not depend on how much of the
    // transport happens to be installed when a provider registers.
    let Some(region_phys) = gui_dvm_pixel_region_phys_addr() else {
        return false;
    };
    let region_start = crate::memory::higher_half_addr(region_phys);
    if size == 0 {
        return false;
    }
    let (Some(end), Some(region_end)) = (
        addr.checked_add(size),
        region_start.checked_add(GUI_DVM_PIXEL_REGION_BYTES),
    ) else {
        return false;
    };
    addr >= region_start && end <= region_end
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_accesses_are_naturally_aligned_wide_units() {
        // A 64-bit protocol word is one access, never eight byte reads that
        // could straddle a concurrent DVM update.
        assert_eq!(control_access_width(2208, 8), 8);
        assert_eq!(control_access_width(2144, 4), 4);
        assert_eq!(control_access_width(2148, 12), 4);
        assert_eq!(control_access_width(2149, 8), 1);
        assert_eq!(control_access_width(2208, 7), 4);
        assert_eq!(control_access_width(2208, 3), 1);
    }

    #[test]
    fn control_range_rejects_out_of_header_and_overflowing_spans() {
        assert!(control_range_in_bounds(0, CONTROL_HEADER_BYTES));
        assert!(control_range_in_bounds(CONTROL_HEADER_BYTES - 8, 8));
        assert!(!control_range_in_bounds(CONTROL_HEADER_BYTES - 7, 8));
        assert!(!control_range_in_bounds(usize::MAX, 2));
        assert!(!control_range_in_bounds(0, CONTROL_HEADER_BYTES + 1));
    }
}
