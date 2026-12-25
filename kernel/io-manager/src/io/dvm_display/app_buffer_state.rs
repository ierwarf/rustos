//! Core-only aperture verification, physical bounds math, scrub fence, and
//! mailbox admission/retirement state machine for the DVM app-buffer transport.
//!
//! - **Owner:** `dvm_display::app_buffer` owns the static `ApertureLatch` and
//!   mutex-guarded `MailboxState`; this module contains only `core` primitives
//!   so the exact shipped transitions run unchanged under Loom, Shuttle, and
//!   Kani (`formal/ring-proofs.d/w3_dvm_app_buffer.tsv`).
//! - **Boundary:** `offset`, `len`, `aperture_base`, and peer response status
//!   are untrusted inputs; every range is bounded within the verified 512 MiB
//!   aperture without `u64` overflow.
//! - **Lifecycle:** `ApertureLatch` is a one-way Release/Acquire publication
//!   latch (never cleared once verified). A mailbox transaction is admitted
//!   only after reading `GPU_CONTEXT_EPOCH` ahead of `GUI_DVM_PEER_READY` (and
//!   re-confirming the epoch) so an offline epoch advance cannot stamp an
//!   unready epoch with stale peer readiness.
//! - **Concurrency:** `MailboxState` transitions run under the caller's mailbox
//!   mutex; cross-thread visibility against `INSTALLED`, `TRANSPORT_REVOKED`,
//!   `GUI_DVM_PEER_READY`, `GPU_CONTEXT_EPOCH`, and `APERTURE_VERIFIED` uses
//!   Acquire/Release ordering, plus a SeqCst fence after scrubbing and an
//!   Acquire fence between response sequence and response status reads.
//! - **Failure:** Unverified apertures, zero lengths, out-of-range/overflowing
//!   spans, revoked transports, unready peers, and epoch mismatches fail closed
//!   and retire stale pending slots.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};

pub(super) const APP_BUFFER_APERTURE_BYTES: u64 = 512 * 1024 * 1024;
pub(super) const APP_BUFFER_PAGE_BYTES: u64 = 4096;
pub(super) const SCRUB_CHUNK_MAX_BYTES: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppBufferTransportError {
    Unavailable,
    Busy,
    Invalid,
    Stale,
    Exhausted,
    Provider(i64),
}

/// One-way Release/Acquire verification latch for the fixed app-buffer
/// virtio-pmem aperture.
pub(super) struct ApertureLatch {
    verified: AtomicBool,
}

impl ApertureLatch {
    pub(super) const fn new() -> Self {
        Self {
            verified: AtomicBool::new(false),
        }
    }

    /// The aperture base must be page-aligned and the full 512 MiB window must
    /// not wrap `u64`.
    pub(super) const fn is_valid_base(aperture_base: u64) -> bool {
        aperture_base.is_multiple_of(APP_BUFFER_PAGE_BYTES)
            && aperture_base.checked_add(APP_BUFFER_APERTURE_BYTES).is_some()
    }

    /// Publish verification once the caller has proven the fixed window is
    /// page-aligned, non-overflowing, disjoint from boot-usable RAM, and
    /// matches one virtio-pmem device's exact range.
    pub(super) fn try_verify(
        &self,
        aperture_base: u64,
        overlaps_boot_usable: bool,
        has_exact_pmem_range: bool,
    ) -> bool {
        if !Self::is_valid_base(aperture_base) || overlaps_boot_usable || !has_exact_pmem_range {
            return false;
        }
        // ORDERING: Release publishes the one-way verified latch after the alignment,
        // non-overflow, overlap, and exact-range checks above; it is stored once under
        // the display installation claim and never cleared, so an Acquire reader
        // (resolve_phys, admit_begin) that sees `true` may compute the physical base.
        self.verified.store(true, Ordering::Release);
        true
    }

    pub(super) fn is_verified(&self) -> bool {
        // ORDERING: Acquire pairs with the Release store in try_verify; an unverified
        // aperture yields no physical address and admits no mailbox export.
        self.verified.load(Ordering::Acquire)
    }

    /// Compute the verified physical start address for `[offset, offset + len)`,
    /// guaranteeing `len != 0`, `offset + len <= APP_BUFFER_APERTURE_BYTES`,
    /// and `[phys, phys + len)` fits in `u64` without wrapping.
    pub(super) fn resolve_phys(
        &self,
        aperture_base: Option<u64>,
        offset: u64,
        len: u64,
    ) -> Option<u64> {
        if !self.is_verified() || len == 0 {
            return None;
        }
        let end = offset.checked_add(len)?;
        if end > APP_BUFFER_APERTURE_BYTES {
            return None;
        }
        let phys = aperture_base?.checked_add(offset)?;
        phys.checked_add(len)?;
        Some(phys)
    }
}

/// Bounded chunk length for `scrub_range`: `None` once `done >= len`, otherwise
/// a non-zero chunk of at most `SCRUB_CHUNK_MAX_BYTES` with `done + chunk <= len`.
pub(super) const fn next_scrub_chunk(done: u64, len: u64) -> Option<u64> {
    if done >= len {
        return None;
    }
    let remaining = len - done;
    Some(if remaining < SCRUB_CHUNK_MAX_BYTES {
        remaining
    } else {
        SCRUB_CHUNK_MAX_BYTES
    })
}

/// Complete all prior zeroing stores before custody returns the scrubbed range
/// to the pool, so no subsequent allocator can observe pre-scrub bytes.
pub(super) fn scrub_commit_fence() {
    // ORDERING: SeqCst fence completes the zeroing stores before the caller's later
    // custody transition that returns the range to the pool, so no reuse can observe
    // pre-scrub bytes.
    fence(Ordering::SeqCst);
}

pub(super) struct PendingSlot<Cap> {
    pub(super) sequence: u64,
    pub(super) kind: u64,
    pub(super) context_epoch: u32,
    pub(super) capability: Cap,
}

pub(super) struct MailboxState<Cap> {
    pub(super) sequence: u64,
    pub(super) pending: Option<PendingSlot<Cap>>,
}

impl<Cap> MailboxState<Cap> {
    pub(super) const fn new() -> Self {
        Self {
            sequence: 0,
            pending: None,
        }
    }

    pub(super) fn clear_stale_pending(
        &mut self,
        revoked: &AtomicBool,
        gpu_epoch: &AtomicU32,
    ) -> bool {
        // ORDERING: Acquire loads pair with the Release/SeqCst stores of TRANSPORT_REVOKED
        // (revoke_transport, on_framebuffer_installed) and the Release store of
        // GPU_CONTEXT_EPOCH (epoch reset); the pending slot is dropped only under the
        // mailbox lock.
        if let Some(pending) = self.pending.as_ref()
            && (revoked.load(Ordering::Acquire)
                || gpu_epoch.load(Ordering::Acquire) != pending.context_epoch)
        {
            let _ = self.pending.take();
            return true;
        }
        false
    }

    /// Admit a new single-slot mailbox transaction and compute its next
    /// monotonic sequence and authenticated context epoch.
    ///
    /// `gpu_epoch` is read BEFORE `peer_ready` (opposite to the offline reset's
    /// `peer_ready = false` -> `gpu_epoch = next` Release order) and re-checked
    /// afterward so a racing offline reset cannot pair stale `peer_ready == true`
    /// from epoch `E` with the newly bumped, unready epoch `E + 1`.
    pub(super) fn admit_begin(
        &mut self,
        installed: &AtomicBool,
        revoked: &AtomicBool,
        peer_ready: &AtomicBool,
        gpu_epoch: &AtomicU32,
        aperture: &ApertureLatch,
    ) -> Result<(u64, u32), AppBufferTransportError> {
        self.clear_stale_pending(revoked, gpu_epoch);
        if self.pending.is_some() {
            return Err(AppBufferTransportError::Busy);
        }
        // ORDERING: Acquire load of GPU_CONTEXT_EPOCH precedes the Acquire load of
        // GUI_DVM_PEER_READY; offline reset Release-clears PEER_READY before Release-
        // advancing GPU_CONTEXT_EPOCH, so seeing the new epoch guarantees PEER_READY
        // cannot observe the retired epoch's readiness.
        let context_epoch = gpu_epoch.load(Ordering::Acquire);
        // ORDERING: Acquire loads pair with the Release/SeqCst stores of INSTALLED,
        // TRANSPORT_REVOKED, GUI_DVM_PEER_READY, and APERTURE_VERIFIED; a revoked,
        // unready, or unverified transport admits no request.
        if !installed.load(Ordering::Acquire)
            || revoked.load(Ordering::Acquire)
            || !peer_ready.load(Ordering::Acquire)
            || !aperture.is_verified()
        {
            return Err(AppBufferTransportError::Unavailable);
        }
        // ORDERING: re-check GPU_CONTEXT_EPOCH and TRANSPORT_REVOKED after observing
        // peer readiness so an offline reset + re-prime between the first epoch load
        // and the readiness check is rejected cleanly rather than stamped with a
        // retired epoch.
        if revoked.load(Ordering::Acquire) || gpu_epoch.load(Ordering::Acquire) != context_epoch {
            return Err(AppBufferTransportError::Unavailable);
        }
        let next_sequence = self
            .sequence
            .checked_add(1)
            .ok_or(AppBufferTransportError::Exhausted)?;
        Ok((next_sequence, context_epoch))
    }

    pub(super) fn commit_begin(
        &mut self,
        sequence: u64,
        kind: u64,
        context_epoch: u32,
        capability: Cap,
    ) {
        self.pending = Some(PendingSlot {
            sequence,
            kind,
            context_epoch,
            capability,
        });
        self.sequence = sequence;
    }

    pub(super) fn check_pending(
        &self,
        sequence: u64,
        revoked: &AtomicBool,
        peer_ready: &AtomicBool,
        gpu_epoch: &AtomicU32,
    ) -> Result<(), AppBufferTransportError> {
        let pending = self.pending.as_ref().ok_or(AppBufferTransportError::Stale)?;
        if pending.sequence != sequence {
            return Err(AppBufferTransportError::Stale);
        }
        // ORDERING: Acquire loads pair with the stores in revoke_transport,
        // drain_dvm_control, and the epoch reset; this read-only observation
        // consumes nothing.
        if revoked.load(Ordering::Acquire) || !peer_ready.load(Ordering::Acquire) {
            return Err(AppBufferTransportError::Unavailable);
        }
        if gpu_epoch.load(Ordering::Acquire) != pending.context_epoch {
            return Err(AppBufferTransportError::Stale);
        }
        Ok(())
    }

    pub(super) fn try_take(
        &mut self,
        sequence: u64,
        revoked: &AtomicBool,
        peer_ready: &AtomicBool,
        gpu_epoch: &AtomicU32,
        response_matches: impl FnOnce() -> bool,
        read_status: impl FnOnce() -> i64,
    ) -> Result<Option<(PendingSlot<Cap>, i64)>, AppBufferTransportError> {
        let pending = self.pending.as_ref().ok_or(AppBufferTransportError::Stale)?;
        if pending.sequence != sequence {
            return Err(AppBufferTransportError::Stale);
        }
        // ORDERING: Acquire loads pair with the Release/SeqCst stores in revoke_transport
        // and the epoch reset; a response from a revoked or prior-epoch peer is never
        // accepted and drops the stalled mailbox slot.
        if revoked.load(Ordering::Acquire) {
            let _ = self.pending.take();
            return Err(AppBufferTransportError::Unavailable);
        }
        if gpu_epoch.load(Ordering::Acquire) != pending.context_epoch {
            let _ = self.pending.take();
            return Err(AppBufferTransportError::Stale);
        }
        // ORDERING: Acquire pairs with the Release PEER_READY stores in drain_dvm_control
        // and revoke_transport; an unready peer's response region is not read, and the
        // request stays pending for the caller's timeout path.
        if !peer_ready.load(Ordering::Acquire) {
            return Err(AppBufferTransportError::Unavailable);
        }
        if !response_matches() {
            return Ok(None);
        }
        // ORDERING: Acquire fence between the response sequence read and the status read;
        // pairs with the provider publishing the status word before its sequence word, so
        // status is read only for a completed response.
        fence(Ordering::Acquire);
        let status = read_status();
        let pending = self.pending.take().ok_or(AppBufferTransportError::Stale)?;
        Ok(Some((pending, status)))
    }
}
