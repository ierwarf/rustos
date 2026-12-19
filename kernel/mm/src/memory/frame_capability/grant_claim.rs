//! Claim or cancel a published one-shot frame grant.
//! Cancellation returns pool frames or frees them when the pool cannot accept them.

use super::*;

pub fn take_frame_grant(
    handle: u64,
    binding: FrameGrantBinding,
    required_rights: u64,
) -> Result<PhysAddr, FrameGrantError> {
    if required_rights == 0 {
        return Err(FrameGrantError::Malformed);
    }
    let grant = FRAME_GRANTS.take(handle, binding, required_rights)?;
    Ok(PhysAddr::new(grant.frame_phys))
}

pub fn cancel_frame_grant(handle: u64, binding: FrameGrantBinding) -> Result<(), FrameGrantError> {
    let grant = FRAME_GRANTS.take(handle, binding, 0)?;
    if !grant.from_fault_pool || !return_pager_fault_frame(PhysAddr::new(grant.frame_phys)) {
        phys::free_frame(PhysAddr::new(grant.frame_phys));
    }
    Ok(())
}
