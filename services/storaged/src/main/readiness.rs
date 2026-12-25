//! DVM block readiness supervision, generation invalidation, and disk selection.
//!
//! - **Owner:** `storaged` owns the readiness worker that proves a DVM block
//!   generation via a read-only media barrier before admitting requests.
//! - **Boundary:** DVM geometry, readiness notifications, and disk indices are
//!   untrusted until checked against the live proven generation.
//! - **Lifecycle:** Wait for DVM readiness events, verify boot and extra disk
//!   geometry, publish `PROVEN`, emit transition diagnostics, and revoke on loss.
//! - **Concurrency:** `EXTRA_DISK_INFO` is written once per generation and
//!   never held across IPC or blocking waits.
//! - **Failure:** Transient `EAGAIN`/`ENODEV` uses bounded exponential backoff
//!   with deduplicated diagnostics; revoke drops cached proofs immediately.
//! - **Forbidden:** No request served on an unproven generation and no silent
//!   cross-generation geometry reuse.
//! - **Evidence:** `dvm-volume-io` and `storage-stale-generation`.

use super::*;

pub(super) static DVM_NOT_READY_DIAGNOSTIC_EMITTED: AtomicBool = AtomicBool::new(false);
// The readiness owner may legitimately observe the same unavailable state
// many times before a fixed DVM transport appears. Emit only errno
// transitions; a successful generation resets the witness.
pub(super) static DVM_READINESS_LAST_ERRNO: AtomicU64 = AtomicU64::new(0);


pub(super) fn supervise_dvm_block_readiness() {
    let mut proven_generation = 0_u64;
    let mut retry = rustos_svc_runtime::retry_backoff::Backoff::new(
        READINESS_RETRY_INITIAL_MS,
        READINESS_RETRY_CAP_MS,
    );
    loop {
        let deadline = Instant::now() + Duration::from_millis(DVM_STORAGE_BOOT_READY_HARD_LIMIT_MS);
        match block::wait_until_ready(deadline).and_then(|info| {
            if info.generation == proven_generation {
                return Ok(info);
            }
            invalidate_dvm_readiness(&PROVEN, &mut proven_generation);
            block::clear_quarantine_for_new_generation(info.generation);
            // wait_until_ready already supplied the exact live geometry.
            // Submit independently checks its generation; keep the post-
            // barrier INFO, since publishing admission needs current state.
            // A same-generation recovery can overlap the tail of a revoked
            // request. Its proof barrier must not split a boot-disk batch.
            let _turn = MEDIA_ADMISSION.mutation(info.disk, Some(deadline))?;
            block::flush_with_info_before(info, info.generation, deadline)?;
            let confirmed = block::info()?;
            if confirmed.generation != info.generation {
                return Err(libc::ESTALE);
            }
            Ok(confirmed)
        }) {
            Ok(info) => {
                let generation = info.generation;
                if generation != proven_generation {
                    if let Err(errno) = block::cache_proof(generation, true, false) {
                        back_off_readiness_error(errno, &mut retry);
                        continue;
                    }
                    PROVEN.publish(info);
                    // The proof is fully visible; only now tell the subscriber.
                    readiness_subscription::publish_proven_generation(generation);
                    note_dvm_request_ready();
                    proven_generation = generation;
                    retry.reset();
                    debug_line(dvm_block_e2e_marker(generation).as_str());
                    let _ = rustos_svc_runtime::ipc::product_milestone(
                        PRODUCT_MILESTONE_STORAGE_READY,
                        generation,
                        0,
                    );
                }
            }
            Err(errno) => {
                invalidate_dvm_readiness(&PROVEN, &mut proven_generation);
                back_off_readiness_error(errno, &mut retry);
                continue;
            }
        }
        // Completion IRQs may wake the kernel, but cannot satisfy this epoch predicate.
        match block::wait_for_readiness_change(proven_generation, Instant::now() + DVM_E2E_EVENT_WAIT) {
            Ok(()) | Err(libc::ETIMEDOUT) => retry.reset(),
            Err(errno) => back_off_readiness_error(errno, &mut retry),
        }
    }
}

pub(super) fn back_off_readiness_error(errno: i32, retry: &mut rustos_svc_runtime::retry_backoff::Backoff) {
    log_dvm_readiness_failure(errno);
    // timing(backoff): only a failed startup/barrier or rejected park enters this path
    thread::sleep(Duration::from_millis(retry.next_delay_ms()));
}

pub(super) fn invalidate_dvm_readiness(
    proven: &proven_block::ProvenCell<block::BlockInfo>,
    proven_generation: &mut u64,
) {
    #[cfg(not(test))]
    if block::cache_proof(*proven_generation, false, false).is_err() {
        std::process::exit(125);
    }
    proven.revoke();
    // Recovery of the same generation must run the barrier and republish it.
    *proven_generation = 0;
    // The old proof is gone before the subscriber is told.
    readiness_subscription::revoke_proven_generation();
}

/// Geometry of the disk a storaged block request names. `boot` is the proven
/// geometry of disk 0, which also carries the epoch every disk shares; a disk
/// outside that epoch's table is `ENODEV`, never another disk.
pub(super) fn select_disk(disk: u32, boot: block::BlockInfo) -> Result<block::BlockInfo, i32> {
    if disk == 0 {
        return Ok(boot);
    }
    if disk >= boot.disk_count {
        return Err(libc::ENODEV);
    }
    if let Ok(cache) = EXTRA_DISK_INFO.read() {
        if cache.0 == boot.generation {
            if let Some(info) = cache.1[disk as usize] {
                return Ok(info);
            }
        }
    }
    let info = block::info_for_disk(disk)?;
    if info.generation != boot.generation || info.disk != disk {
        return Err(libc::ESTALE);
    }
    if let Ok(mut cache) = EXTRA_DISK_INFO.write() {
        if cache.0 != boot.generation {
            *cache = (boot.generation, [None; block::MAX_DISKS as usize]);
        }
        cache.1[disk as usize] = Some(info);
    }
    Ok(info)
}

/// Lock-free read-side cache for the receive threads; see `proven_block`.
pub(super) fn dvm_e2e_ready_cached(
    cache: &mut Option<(u64, block::BlockInfo)>,
) -> Result<block::BlockInfo, i32> {
    PROVEN.cached(cache, block::info)
}

pub(super) fn transient_dvm_not_ready(errno: i32) -> bool {
    matches!(errno, libc::EAGAIN | libc::ENODEV | libc::ENOSYS)
}

pub(super) fn log_dvm_readiness_failure(errno: i32) {
    let encoded = readiness_errno_witness(errno);
    // ORDERING: AcqRel serializes deduplicated readiness-errno transition logs.
    if DVM_READINESS_LAST_ERRNO.swap(encoded, Ordering::AcqRel) != encoded {
        debug_line(format!("storaged: dvm-block readiness wait failed errno={errno}").as_str());
    }
}

pub(super) const fn readiness_errno_witness(errno: i32) -> u64 {
    (errno as u32 as u64).saturating_add(1)
}

pub(super) fn log_dvm_request_rejection(stage: &str, op: u16, errno: i32) {
    // ORDERING: AcqRel elects a single transient not-ready diagnostic emitter.
    if !transient_dvm_not_ready(errno)
        || !DVM_NOT_READY_DIAGNOSTIC_EMITTED.swap(true, Ordering::AcqRel)
    {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: request rejected stage={stage} op={op} errno={errno}"
        );
    }
}

pub(super) fn note_dvm_request_ready() {
    // ORDERING: Release resets diagnostic latches after a proven ready request.
    DVM_NOT_READY_DIAGNOSTIC_EMITTED.store(false, Ordering::Release);
    DVM_READINESS_LAST_ERRNO.store(0, Ordering::Release);
}

pub(super) fn dvm_block_e2e_marker(generation: u64) -> String {
    format!(
        "storaged: dvm-block e2e media barrier completed generation={generation} \
         path=vfs-policy->block-broker->shared-ring->linux-dvm->media-barrier"
    )
}

/// One receive thread's bulk-read reply slot. Only `reply_len()` bytes of it
/// are ever sent, so bytes past `payload_len` (left by earlier replies) are
/// never exposed and the slot is never cleared.
pub(super) struct BulkReplySlot {
    pub(super) response: Box<StoragedBulkReadResponse>,
}

impl BulkReplySlot {
    pub(super) fn new() -> Self {
        Self {
            response: Box::new(StoragedBulkReadResponse::zeroed()),
        }
    }
}

pub(super) fn log_reply_recv_failure(message: &'static str) {
    debug_line(format!("storaged: {message}").as_str());
}

