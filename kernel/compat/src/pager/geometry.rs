//! Pure fault-geometry and shortage-window decisions of the anonymous pager.
//!
//! - **Owner:** `compat::pager` owns the fault flow; this module owns only the
//!   arithmetic that decides what block or retry window one fault may use.
//! - **Boundary:** Functions of wire values and clock readings; no allocation,
//!   no mapping, no global state.
//! - **Lifecycle:** Evaluated per fault under the VMA permit; nothing persists.
//! - **Concurrency:** None; callers own the shortage statics.
//! - **Failure:** A block that is not fully inside one committed private VMA
//!   yields `None`; an exhausted grace refuses instead of retrying forever.
//! - **Forbidden:** Authority beyond the exact VMA that the fault carries.
//! - **Evidence:** `compat::pager` unit tests and the `lane_mm2` ring proofs.

use rustos_user_abi::pager::PagerVmRegionWire;

use super::mm_api;

/// How long, in nanoseconds, a fault whose frame supply is empty is resumed to
/// re-fault instead of being refused.
///
/// Refusing at the first empty allocation retires the faulting thread with
/// SIGSEGV, which makes the *asker* the victim: a renderer that merely needed
/// one more page dies while the process holding hundreds of megabytes lives.
/// Linux blocks such an allocation while the OOM killer picks the process
/// holding the most memory. Here the policy owner is `rootd`'s governor, which
/// reacts to the same watermark denials this retry keeps generating, so the
/// fault only has to survive long enough for it to run (its pass is 10 ms, its
/// cooldown 200 ms). The window is an episode: it starts at the first empty
/// supply, ends at the first fault that finds a frame, and a gap longer than
/// `SHORTAGE_EPISODE_GAP_NS` between two empty supplies starts a new one. A
/// supply that stays empty past the grace is real exhaustion and refuses.
pub(super) const FRAME_SHORTAGE_GRACE_NS: u64 = 2_000_000_000;
pub(super) const SHORTAGE_EPISODE_GAP_NS: u64 = 250_000_000;

/// Decides one empty-supply fault: returns the episode start to remember and
/// whether the fault is still inside its grace window.
pub(super) fn shortage_window(since: u64, last: u64, now: u64) -> (u64, bool) {
    let since = if since == 0 || now.saturating_sub(last) > SHORTAGE_EPISODE_GAP_NS {
        now
    } else {
        since
    };
    (since, now.saturating_sub(since) < FRAME_SHORTAGE_GRACE_NS)
}

/// One exact VMA must authorize the entire 2 MiB block. First-touch writes are
/// the only candidates; reads, protection/COW faults and VMA fringes retain
/// the ordinary page path. The held VMA permit pins this decision until the
/// directory publication completes.
pub(super) fn anon_huge_start(
    region: PagerVmRegionWire,
    fault: u64,
    access: u16,
    fault_flags: u16,
    enabled: u32,
) -> Option<u64> {
    use rustos_user_abi::pager::{
        PAGER_PAGE_BYTES, VM_ACCESS_WRITE, VM_OBJECT_ANONYMOUS, VM_PROT_EXECUTE,
        VM_PROT_WRITE, VM_SHARING_PRIVATE,
    };

    const BYTES: u64 = mm_api::paging::ANON_HUGE_BYTES;
    let start = fault & !(BYTES - 1);
    let end = start.checked_add(BYTES)?;
    (enabled == 1
        && fault_flags == 0
        && access == VM_ACCESS_WRITE
        && fault.is_multiple_of(PAGER_PAGE_BYTES)
        && region.prot & VM_PROT_WRITE != 0
        && region.prot & VM_PROT_EXECUTE == 0
        && region.object.object_type == VM_OBJECT_ANONYMOUS
        && region.sharing == VM_SHARING_PRIVATE
        && region.is_committed()
        && region.start <= start
        && end <= region.end)
        .then_some(start)
}

pub(super) fn anon_folio_start(region: PagerVmRegionWire, fault: u64, access: u16, run_pages: u32) -> Option<u64> {
    use rustos_user_abi::pager::{
        PAGER_PAGE_BYTES, VM_ACCESS_WRITE, VM_OBJECT_ANONYMOUS, VM_PROT_WRITE, VM_SHARING_PRIVATE,
    };
    const BYTES: u64 = mm_api::paging::ANON_FOLIO_BYTES;
    const MIN_REGION: u64 = 2 * 1024 * 1024;
    let start = fault & !(BYTES - 1);
    let end = start.checked_add(BYTES)?;
    // Match the mapper's demand-page alignment. The pagerd run policy is
    // the upper bound; don't expand small mappings, reads, shared mappings,
    // or blocks intersecting the VMA fringe.
    (u64::from(run_pages) * PAGER_PAGE_BYTES == BYTES
        && access == VM_ACCESS_WRITE
        && fault.is_multiple_of(PAGER_PAGE_BYTES)
        && region.prot & VM_PROT_WRITE != 0
        && region.object.object_type == VM_OBJECT_ANONYMOUS
        && region.sharing == VM_SHARING_PRIVATE
        && region.is_committed()
        && region.end.saturating_sub(region.start) >= MIN_REGION
        && region.start <= start
        && end <= region.end)
        .then_some(start)
}

