//! Generic immutable frame-source capabilities, used by external pagers.
//!
//! No file names, image formats, cache replacement, or I/O policy live here.
//! A source owns one descriptor/cache reference and one resident charge. A
//! short-lived pin prevents withdrawal from freeing that reference while a
//! normal-context installer publishes its own exact leaf descriptor. Withdrawal
//! rejects new pins immediately; the last pin only enqueues cold reclamation.
//! Existing mapped leaves independently retain their physical frame until TLB
//! reclamation completes. Source residency stays charged until cold cleanup.
//!
//! Supply and reclamation require normal syscall/cold context. Withdrawal and
//! pin Drop are allocation-free and perform no physical/descriptor reclamation,
//! including provider-exit cleanup from exception context. Keys are immutable between the
//! release publication and final pin release. Per-field relaxed accesses below
//! are protected by that publication and the packed generation/reference word.
//!
//! - **Owner:** kernel-mm owns source slots, pins and the resident charge; an
//!   external pager owns what a source contains and when it is withdrawn.
//! - **Boundary:** callers present a key and owner; neither is trusted beyond an
//!   exact match, and a pin is the only way to read a source's frame.
//! - **Lifecycle:** supply, pin, publish a leaf, unpin, withdraw, then cold
//!   reclamation once the last pin drops; mapped leaves outlive withdrawal.
//! - **Concurrency:** publication and revoke serialize on the packed
//!   generation/reference word; withdrawal and pin Drop never allocate.
//! - **Failure:** a stale key, owner or generation yields no pin; exhaustion
//!   refuses supply and never evicts a pinned source.
//! - **Forbidden:** file names, cache policy, I/O, and reclamation from
//!   exception context.
//! - **Evidence:** `formal/frame-source-lifecycle` and the native table and
//!   descriptor tests below.
use super::{charge, frame_capability, phys};
use x86_64::PhysAddr;

mod table;
pub use table::{FrameSourceError, FrameSourceKey, FrameSourceOwner, MAX_FRAME_SOURCES};
use table::{FRAME_BYTES, Pin, Table, handle};

// Keep the table all-zero at boot: embedding a cleanup function pointer here
// would make the linker serialize all 81,920 empty slots into the signed ELF.
static SOURCES: Table<MAX_FRAME_SOURCES> = Table::new();

fn release_source(frame: u64, token: u64, group: usize) {
    let Some(release) = phys::release_private_file_cache_frame(frame, token) else {
        panic!(
            "frame_source: source descriptor custody lost frame={frame:#x} token={token:#x} group={group}"
        );
    };
    match release {
        phys::DataLeafRelease::FrameReusable => phys::free_frame(PhysAddr::new(frame)),
        phys::DataLeafRelease::FrameRetained => {}
    }
    charge::uncharge(group, 1);
}

/// Copies a bounded payload once into an immutable source frame; the rest of
/// its page is zero. Source rights are READ and optional EXECUTE, never WRITE;
/// a writable private target is a different, COW-owned frame, not a source edit.
/// Caller must authenticate owner/key and derive `group`
/// from the supplying service, not from an untrusted syscall field.
pub fn supply_frame_source(
    owner: FrameSourceOwner,
    key: FrameSourceKey,
    rights: u64,
    group: usize,
    bytes: &[u8],
) -> Result<u64, FrameSourceError> {
    if bytes.len() > FRAME_BYTES as usize {
        return Err(FrameSourceError::Invalid);
    }
    SOURCES.publish(owner, key, rights, group, |token| {
        if !charge::try_charge(group, 1) {
            return Err(FrameSourceError::Quota);
        }
        let Some(frame) = frame_capability::allocate_filled_frame(bytes) else {
            charge::uncharge(group, 1);
            return Err(FrameSourceError::NoMemory);
        };
        assert!(
            phys::claim_private_file_cache_frame(frame.as_u64(), token),
            "allocated source frame has a conflicting descriptor"
        );
        Ok(frame.as_u64())
    })
}

/// Claims exclusive source custody over an already-allocated, aligned,
/// nonzero 4 KiB frame whose contents are already finalized (any tail beyond
/// EOF must already be zeroed) and whose descriptor role is `ROLE_FREE`.
///
/// On `Ok(token)`, `frame_source` owns `frame_phys`, has charged `group`, and
/// will release and free `frame_phys` after retirement and cold reclamation.
/// On `Err(_)`, `frame_source` did not consume `frame_phys`, did not charge
/// `group`, and left the descriptor unchanged; the caller retains ownership.
pub fn supply_frame_source_owned(
    owner: FrameSourceOwner,
    key: FrameSourceKey,
    rights: u64,
    group: usize,
    frame_phys: u64,
) -> Result<u64, FrameSourceError> {
    if frame_phys == 0 || !frame_phys.is_multiple_of(FRAME_BYTES) {
        return Err(FrameSourceError::Invalid);
    }
    SOURCES.publish(owner, key, rights, group, |token| {
        if !charge::try_charge(group, 1) {
            return Err(FrameSourceError::Quota);
        }
        if !phys::claim_private_file_cache_frame(frame_phys, token) {
            charge::uncharge(group, 1);
            return Err(FrameSourceError::Invalid);
        }
        Ok(frame_phys)
    })
}

/// A normal-context source borrow. Keep it until leaf publication has either
/// acquired independent descriptor custody or completely failed.
#[must_use]
pub struct FrameSourcePin {
    pin: Pin<'static, MAX_FRAME_SOURCES>,
}
impl FrameSourcePin {
    pub(crate) fn frame_phys(&self) -> u64 {
        self.pin.source.frame
    }
    pub(crate) fn permits(&self, rights: u64) -> bool {
        rights != 0 && rights & !self.pin.source.rights == 0
    }
    pub(crate) fn backing_identity(&self) -> u64 {
        handle(self.pin.index, self.pin.generation)
    }
}
pub fn pin_frame_source(
    token: u64,
    owner: FrameSourceOwner,
    key: FrameSourceKey,
    rights: u64,
) -> Result<FrameSourcePin, FrameSourceError> {
    SOURCES
        .pin(token, owner, key, rights)
        .map(|pin| FrameSourcePin { pin })
}
pub fn retire_frame_source(token: u64, owner: FrameSourceOwner) -> Result<(), FrameSourceError> {
    SOURCES.retire(token, owner)
}
/// Close an exact provider-service lease. This is allocation-free, does not
/// wait for installers or TLBs, and is safe on the exit/exception cleanup path.
/// Already admitted installers and mapped leaves retain their own custody.
pub fn retire_frame_sources_for_owner(owner: FrameSourceOwner) -> usize {
    SOURCES.retire_owner(owner)
}

/// Ordinary-context, bounded cold cleanup. Never call while holding a service
/// registry, process-state, or scheduler lock: descriptor retirement can wait
/// for a concurrent MM mutation to finish its TLB reclamation.
pub fn reclaim_frame_sources(budget: usize) -> usize {
    SOURCES.reclaim(budget, release_source)
}

#[cfg(test)]
#[path = "frame_source/tests.rs"]
mod tests;

#[cfg(test)]
mod owned_tests {
    use super::*;

    fn test_owner() -> FrameSourceOwner {
        FrameSourceOwner {
            service_slot: 9,
            service_generation: 3,
        }
    }

    fn test_key() -> FrameSourceKey {
        FrameSourceKey {
            namespace: 5,
            object: 7,
            object_generation: 2,
            content_generation: 1,
            page_offset: 0,
        }
    }

    #[test]
    fn supply_owned_rejects_invalid_address_and_write_rights_without_charging() {
        const GROUP: usize = 61;
        let before = charge::usage(GROUP);
        assert_eq!(
            supply_frame_source_owned(
                test_owner(),
                test_key(),
                frame_capability::FRAME_RIGHT_READ,
                GROUP,
                0,
            ),
            Err(FrameSourceError::Invalid)
        );
        assert_eq!(
            supply_frame_source_owned(
                test_owner(),
                test_key(),
                frame_capability::FRAME_RIGHT_READ,
                GROUP,
                FRAME_BYTES + 16,
            ),
            Err(FrameSourceError::Invalid)
        );
        assert_eq!(
            supply_frame_source_owned(
                test_owner(),
                test_key(),
                frame_capability::FRAME_RIGHT_READ | frame_capability::FRAME_RIGHT_WRITE,
                GROUP,
                FRAME_BYTES,
            ),
            Err(FrameSourceError::Invalid)
        );
        assert_eq!(charge::usage(GROUP), before);
    }
}
