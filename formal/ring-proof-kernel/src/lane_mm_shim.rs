// Items the lane_mm sources reach through `super::`. Included once per variant.
// `mm_lease_table` and the execution-lifetime core reach nothing outside themselves.

/// `frame_capability::note_fault_reserve_empty`: a diagnostic hook with no authority.
pub fn note_fault_reserve_empty(_empty: u64) {}

#[cfg(test)]
pub(crate) static FRAME_GRANTS: crate::ProofTable<mm_grant_registry::FrameGrantTable> = crate::ProofTable::new();
#[cfg(test)]
pub(crate) static FAULT_FRAME_POOL: crate::ProofTable<mm_grant_registry::FaultFramePool> = crate::ProofTable::new();

// The grant-claim model checks exclusive receipt and return. Actual byte
// sanitation before publication is checked in kernel-mm's frame tests.
#[cfg(test)]
fn return_pager_fault_frame(frame: PhysAddr) -> bool {
    FAULT_FRAME_POOL.table().return_frame(frame.as_u64())
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysAddr(u64);
#[cfg(test)]
impl PhysAddr {
    pub fn new(value: u64) -> Self { Self(value) }
    pub fn as_u64(self) -> u64 { self.0 }
}
#[cfg(test)]
pub mod phys {
    use super::PhysAddr;
    pub fn free_frame(_: PhysAddr) { panic!("test uses pool frames and an empty pool") }
}
