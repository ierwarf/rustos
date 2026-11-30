// Items the lane_mm sources reach through `super::`. Included once per variant.
// `mm_lease_table` and the execution-lifetime core reach nothing outside themselves.

/// `frame_capability::note_fault_reserve_empty`: a diagnostic hook with no authority.
pub fn note_fault_reserve_empty(_empty: u64) {}
