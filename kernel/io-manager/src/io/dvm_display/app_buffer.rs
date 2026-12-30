//! Host-authorized app-buffer mailbox. The payload is never an authority: the
//! retained kernel capability supplies identity and range. Publication leases,
//! service policy and timeout cancellation belong to the caller.
//!
//! - **Owner:** io-manager owns the one-slot request/response mailbox shared
//!   with the display provider; the broker in kernel-compat owns policy.
//! - **Boundary:** responses come from a provider and are untrusted; a response
//!   is matched to its request by the retained capability and exact epoch, and
//!   a payload field never selects a range.
//! - **Lifecycle:** a request is published once, answered at most once, and
//!   retired by the caller on completion, timeout or provider restart.
//! - **Concurrency:** the mailbox mutex is taken before the app-buffer pool and
//!   is never held across a wait or a callback.
//! - **Failure:** a stale, duplicate or mismatched response changes nothing and
//!   leaves the request for the caller's timeout path.
//! - **Forbidden:** treating payload bytes as identity, blocking while holding
//!   the mailbox, and completing a request the caller already cancelled.
//! - **Evidence:** `formal/app-buffer-custody`, host tests in this module, and
//!   `kvm-smoke --app-dmabuf-probe`.
use super::*;
use driver_domain_protocol::{
    DVM_APP_BUFFER_APERTURE_BYTES, DVM_APP_BUFFER_PAGE_BYTES,
    DVM_APP_BUFFER_REQUEST_EXPORT, DVM_APP_BUFFER_REQUEST_KIND_OFFSET,
    DVM_APP_BUFFER_REQUEST_RECORD_OFFSET, DVM_APP_BUFFER_REQUEST_REVOKE,
    DVM_APP_BUFFER_REQUEST_SEQUENCE_OFFSET, DVM_APP_BUFFER_RESPONSE_SEQUENCE_OFFSET,
    DVM_APP_BUFFER_RESPONSE_STATUS_OFFSET, DvmAppBuffer,
};
use kernel_ps::api::handles::{BufferCapability, app_buffer_pool};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

#[path = "app_buffer_state.rs"]
mod state;

pub use state::AppBufferTransportError;
use state::{ApertureLatch, MailboxState, next_scrub_chunk, scrub_commit_fence};

const _: () = assert!(state::APP_BUFFER_APERTURE_BYTES == DVM_APP_BUFFER_APERTURE_BYTES);
const _: () = assert!(state::APP_BUFFER_PAGE_BYTES == DVM_APP_BUFFER_PAGE_BYTES);

static APERTURE: ApertureLatch = ApertureLatch::new();

/// The app aperture begins exactly where the atlas pixel pool ends; both bases
/// follow the end of guest RAM (see `gui_dvm_pixel_region_phys_addr`).
fn app_buffer_phys_addr() -> Option<u64> {
    driver_domain_protocol::dvm_app_buffer_phys_addr(gui_dvm_pixel_region_phys_addr()?)
}

/// Called only under the display installation claim. The fixed window must
/// not alias allocatable RAM and must exactly match one virtio-pmem function's
/// configuration. The function may map registers; user mapping never does.
pub(super) fn verify_aperture() {
    let Some(aperture_base) = app_buffer_phys_addr() else {
        return;
    };
    if !ApertureLatch::is_valid_base(aperture_base) {
        return;
    }
    let overlaps = kernel_mm::api::phys::range_overlaps_boot_usable(
        aperture_base,
        DVM_APP_BUFFER_APERTURE_BYTES,
    );
    let exact = !overlaps
        && super::pmem_config::has_exact_range(aperture_base, DVM_APP_BUFFER_APERTURE_BYTES);
    let _ = APERTURE.try_verify(aperture_base, overlaps, exact);
}

/// Physical base for a verified aperture offset range, or `None`.
pub fn aperture_phys(offset: u64, len: u64) -> Option<u64> {
    if !APERTURE.is_verified() {
        return None;
    }
    APERTURE.resolve_phys(app_buffer_phys_addr(), offset, len)
}

/// Bounded copy out of the verified aperture. The caller holds a mapping hold
/// on the owning capability, so the range cannot be scrubbed or reused.
pub fn read_range(offset: u64, dst: &mut [u8]) -> bool {
    let Some(phys) = aperture_phys(offset, dst.len() as u64) else {
        return false;
    };
    let src = crate::memory::higher_half_addr(phys) as *const u8;
    // ORDERING: Acquire fence keeps the bulk reads below after the caller's earlier Acquire observation that the
    // provider finished writing this range (the caller holds a mapping hold on the capability);
    // the aperture itself is plain shared RAM, so no atomic covers these bytes.
    fence(Ordering::Acquire);
    // SAFETY: verified reserved WB aperture; `dst` is a distinct kernel buffer.
    unsafe { ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), dst.len()) };
    true
}

/// Kernel zeroing of a quarantined aperture range, used only after custody
/// proves provider retirement, no capability references and no mappings.
/// The caller supplies a range obtained from `reclaimable_range`.
pub fn scrub_range(offset: u64, len: u64) -> bool {
    let Some(phys) = aperture_phys(offset, len) else {
        return false;
    };
    let base = crate::memory::higher_half_addr(phys) as *mut u8;
    let mut done = 0u64;
    while let Some(chunk) = next_scrub_chunk(done, len) {
        // SAFETY: the verified aperture is reserved WB memory outside the
        // allocator, and this range is exclusively quarantined by custody.
        unsafe { ptr::write_bytes(base.add(done as usize), 0, chunk as usize) };
        done += chunk;
    }
    scrub_commit_fence();
    true
}

static MAILBOX: TrackedSpinLock<MailboxState<BufferCapability>, { LockClass::DvmAppBufferMailbox as u8 }> =
    TrackedSpinLock::new(MailboxState::new());

/// The caller holds the exact live service-publication lease until this
/// operation has published. Geometry is policy-selected; range and identity
/// must match the independently retained kernel capability.
pub fn begin(
    capability: &BufferCapability,
    record: DvmAppBuffer,
    revoke: bool,
) -> Result<u64, AppBufferTransportError> {
    service_gpu_epoch_reset();
    // ORDERING: Acquire pairs with the Release store of INSTALLED in install; a drainer that sees it also sees the mapping.
    if INSTALLED.load(Ordering::Acquire) {
        drain_dvm_control();
    }
    let mut mailbox = MAILBOX.lock();
    let (sequence, context_epoch) = mailbox.admit_begin(
        &INSTALLED,
        &TRANSPORT_REVOKED,
        &GUI_DVM_PEER_READY,
        &GPU_CONTEXT_EPOCH,
        &APERTURE,
    )?;
    let id = capability.identity();
    if id.owner.generation != record.provider_generation || id.allocation != record.allocation {
        return Err(AppBufferTransportError::Invalid);
    }
    let mut pool = app_buffer_pool();
    let range = if revoke { pool.range_including_revoked(id) } else { pool.range(id) }
        .map_err(|_| AppBufferTransportError::Stale)?;
    if range != (record.offset, record.length) {
        return Err(AppBufferTransportError::Invalid);
    }
    let bytes = record.encode().ok_or(AppBufferTransportError::Invalid)?;
    // Every fallible step precedes the revoke so a failure never leaves the
    // capability revoked with no request published to the provider.
    if revoke {
        pool.revoke(id)
            .map_err(|_| AppBufferTransportError::Stale)?;
    }
    drop(pool);
    let kind = if revoke {
        DVM_APP_BUFFER_REQUEST_REVOKE
    } else {
        DVM_APP_BUFFER_REQUEST_EXPORT
    };
    mailbox.commit_begin(sequence, kind, context_epoch, capability.clone());
    write_bytes(DVM_APP_BUFFER_REQUEST_RECORD_OFFSET, &bytes);
    write_u64(DVM_APP_BUFFER_REQUEST_KIND_OFFSET, kind);
    write_u64(DVM_APP_BUFFER_REQUEST_SEQUENCE_OFFSET, sequence);
    // ORDERING: Acquire pairs with the Release store in signal_gui_dvm; the generation is re-validated there (non-zero, even).
    signal_gui_dvm(GUI_DVM_EXPECTED_INVITATION.load(Ordering::Acquire));
    // Proof markers for `kvm-smoke --app-dmabuf-probe`; the range is the
    // kernel's own record, never provider or client text.
    // Only the milestone channel reaches debugcon in the product build; the
    // range is packed as (offset pages << 32) | length pages.
    crate::debug::record_milestone(
        crate::debug::LogCategory::Display,
        if revoke { "app-dmabuf-revoke-published" } else { "app-dmabuf-export-published" },
        sequence,
        ((record.offset / 4096) << 32) | (record.length / 4096),
    );
    Ok(sequence)
}

/// Observe the exact mailbox transaction without consuming its response.
pub fn pending(sequence: u64) -> Result<bool, AppBufferTransportError> {
    service_gpu_epoch_reset();
    // ORDERING: Acquire pairs with the Release store of INSTALLED in install (see begin).
    if INSTALLED.load(Ordering::Acquire) { drain_dvm_control(); }
    let mailbox = MAILBOX.lock();
    mailbox.check_pending(
        sequence,
        &TRANSPORT_REVOKED,
        &GUI_DVM_PEER_READY,
        &GPU_CONTEXT_EPOCH,
    )?;
    Ok(read_u64(DVM_APP_BUFFER_RESPONSE_SEQUENCE_OFFSET) != sequence)
}

/// A missing, stale or failed response never manufactures provider retirement.
/// The retained capability cannot disappear while a response is outstanding.
pub fn take(sequence: u64) -> Result<Option<BufferCapability>, AppBufferTransportError> {
    service_gpu_epoch_reset();
    // ORDERING: Acquire pairs with the Release store of INSTALLED in install (see begin).
    if INSTALLED.load(Ordering::Acquire) {
        drain_dvm_control();
    }
    let mut mailbox = MAILBOX.lock();
    let Some((pending, status)) = mailbox.try_take(
        sequence,
        &TRANSPORT_REVOKED,
        &GUI_DVM_PEER_READY,
        &GPU_CONTEXT_EPOCH,
        || read_u64(DVM_APP_BUFFER_RESPONSE_SEQUENCE_OFFSET) == sequence,
        || read_u64(DVM_APP_BUFFER_RESPONSE_STATUS_OFFSET) as i64,
    )?
    else {
        return Ok(None);
    };
    crate::debug::record_milestone(
        crate::debug::LogCategory::Display,
        if pending.kind == DVM_APP_BUFFER_REQUEST_REVOKE {
            "app-dmabuf-revoke-ack"
        } else {
            "app-dmabuf-export-ack"
        },
        sequence,
        status as u64,
    );
    if status != 0 {
        return Err(AppBufferTransportError::Provider(status));
    }
    if pending.kind == DVM_APP_BUFFER_REQUEST_REVOKE {
        // The provider acknowledges only after its final dma-buf reference has
        // disappeared. Host mapping/TLB/capability custody still gates reuse.
        let mut pool = app_buffer_pool();
        pool.provider_retired(pending.capability.identity())
            .map_err(|_| AppBufferTransportError::Stale)?;
    }
    Ok(Some(pending.capability))
}

#[cfg(test)]
pub(super) fn insert_pending_for_test(
    sequence: u64,
    context_epoch: u32,
    capability: &BufferCapability,
) -> u64 {
    let mut mailbox = MAILBOX.lock();
    mailbox.commit_begin(
        sequence,
        DVM_APP_BUFFER_REQUEST_EXPORT,
        context_epoch,
        capability.clone(),
    );
    sequence
}

#[cfg(test)]
pub(super) fn has_pending_for_test() -> bool {
    MAILBOX.lock().pending.is_some()
}

#[cfg(test)]
pub(super) fn clear_stale_pending_for_test() {
    let mut mailbox = MAILBOX.lock();
    mailbox.clear_stale_pending(&TRANSPORT_REVOKED, &GPU_CONTEXT_EPOCH);
}

#[cfg(test)]
pub(super) fn clear_pending_for_test() {
    let old = MAILBOX.lock().pending.take();
    drop(old);
}
