//! Shared PCI ivshmem discovery helper for DVM transport modules.
//!
//! All DVM transports (input, network, block, display, GPU RPC) match the same
//! `0x1af4:0x1110` ivshmem PCI function. Centralizing the ID constants and
//! visitor prevents duplicated bus-scan filters across `io-manager`.

pub(crate) const IVSHMEM_VENDOR_ID: u16 = 0x1af4;
pub(crate) const IVSHMEM_DEVICE_ID: u16 = 0x1110;

/// Invokes `visitor` for every PCI device matching `IVSHMEM_VENDOR_ID:IVSHMEM_DEVICE_ID`.
/// Iteration stops as soon as `visitor` returns `true`.
pub(crate) fn visit_ivshmem_devices(mut visitor: impl FnMut(crate::arch::pci::PciDevice) -> bool) {
    crate::arch::pci::visit_devices(|device| {
        if device.vendor_id() != IVSHMEM_VENDOR_ID || device.device_id() != IVSHMEM_DEVICE_ID {
            return false;
        }
        visitor(device)
    });
}
