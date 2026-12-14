//! Claim and hand-back for a physical frame shared by the central allocator
//! and the per-CPU caches. A caller with a raw stale frame number still cannot
//! identify its previous allocation after the frame is allocated again.
//!
//! - **Owner:** the physical allocator (`phys.rs`) and the frame cache
//!   (`frame_cache.rs`) call these steps; the bitmap and claim words stay theirs.
//! - **Boundary:** the steps only sequence caller-supplied closures, so no
//!   frame state lives here and no caller can skip the claim.
//! - **Lifecycle:** allocated -> release-claimed -> central free. A refused
//!   claim returns the frame to its previous owner unchanged.
//! - **Concurrency:** `return_claim` runs under the central lock; the free
//!   state is published before the claim is cleared, so a racing duplicate
//!   release sees the claim held or the frame free, never allocated.
//! - **Failure:** a duplicate or not-allocated release returns `false` and
//!   clears only the provisional claim this call took.
//! - **Forbidden:** clearing a claim bit owned by a cache, refill or another
//!   release; clearing the claim before the central free state is published.
//! - **Evidence:** `physical-frame-lifecycle/PhysicalFrameLifecycle` and the
//!   `memory::phys` allocator tests.

/// Claim an allocated frame for release. On refusal, clear our own provisional
/// claim only; never clear the bit belonging to a cache, refill or other release.
#[inline]
pub(super) fn claim_release(
    already_claimed: impl FnOnce() -> bool,
    is_used: impl FnOnce() -> bool,
    clear_claim: impl FnOnce(),
) -> bool {
    if already_claimed() {
        return false;
    }
    if !is_used() {
        clear_claim();
        return false;
    }
    true
}

/// Return a cache-owned (or bulk-release-owned) frame to the central bitmap.
/// The caller holds the central lock. Publish the updated bitmap/accounting
/// before releasing the claim so a competing release cannot see allocated.
#[inline]
pub(super) fn return_claim(
    frame: usize,
    commit_central_free: impl FnOnce(usize),
    clear_claim: impl FnOnce(usize),
) {
    commit_central_free(frame);
    clear_claim(frame);
}
