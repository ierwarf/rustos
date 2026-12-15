// Minimal `gui.rs` items imported via `use crate::*;` by `libs/driver-domain-protocol/src/gpu.rs`.
// All three constants are verified against `libs/driver-domain-protocol/src/gui.rs` by mirror rows in `w3_dvm_gpu.tsv`.

pub const DVM_GUI_SURFACE_SLOT_COUNT: u32 = 3;
pub const DVM_GUI_SURFACE_SLOT_ALIGNMENT: u32 = 4096;
pub const DVM_GUI_SURFACE_POOL_HEADER_BYTES: u32 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmGuiSurfacePoolHeader {
    pub region_bytes: u64,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub slot_bytes: u64,
    pub flags: u32,
}

impl DvmGuiSurfacePoolHeader {
    pub fn is_valid(self) -> bool {
        if self.width == 0
            || self.height == 0
            || self.width > u16::MAX.into()
            || self.height > u16::MAX.into()
            || self.flags != 1
            || self.stride_bytes < self.width.saturating_mul(4)
            || !self.stride_bytes.is_multiple_of(4)
            || self.slot_bytes != u64::from(self.stride_bytes).saturating_mul(u64::from(self.height))
            || !self.slot_bytes.is_multiple_of(u64::from(DVM_GUI_SURFACE_SLOT_ALIGNMENT))
        {
            return false;
        }
        let Some(pixel_bytes) = self.slot_bytes.checked_mul(u64::from(DVM_GUI_SURFACE_SLOT_COUNT)) else {
            return false;
        };
        let Some(required) = u64::from(DVM_GUI_SURFACE_POOL_HEADER_BYTES).checked_add(pixel_bytes) else {
            return false;
        };
        required <= self.region_bytes
    }

    pub fn slot_offset(self, slot: u32) -> Option<u64> {
        if slot >= DVM_GUI_SURFACE_SLOT_COUNT {
            return None;
        }
        u64::from(DVM_GUI_SURFACE_POOL_HEADER_BYTES)
            .checked_add(self.slot_bytes.checked_mul(u64::from(slot))?)
    }
}
