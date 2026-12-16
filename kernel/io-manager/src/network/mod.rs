//! RustOS network transport is DVM-only. Linux owns the virtio-net device;
//! RustOS consumes only the fixed, validated shared-memory frame ring.

pub const PACKET_MTU: usize = rustos_user_abi::syscall::NET_BROKER_PACKET_MTU;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum PacketTransportStatus {
    Unavailable = rustos_user_abi::syscall::NET_BROKER_PACKET_STATUS_UNAVAILABLE,
    AwaitingAuthenticatedControl =
        rustos_user_abi::syscall::NET_BROKER_PACKET_STATUS_AWAITING_AUTHENTICATED_CONTROL,
    Active = rustos_user_abi::syscall::NET_BROKER_PACKET_STATUS_ACTIVE,
}

/// How the attached transport signals receive progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum PacketReceiveMode {
    /// Valid single-vector MSI-X and doorbell registers: `wait_receive` parks.
    Doorbell = rustos_user_abi::syscall::NET_BROKER_PACKET_RX_MODE_DOORBELL,
    /// Mapped ring without a receive interrupt: the consumer must poll the ring.
    PollingOnly = rustos_user_abi::syscall::NET_BROKER_PACKET_RX_MODE_POLLING_ONLY,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketError {
    Unsupported,
    NoDevice,
    Invalid,
    Busy,
    TooLarge,
    WouldBlock,
    Revoked,
}

pub fn transport_status(authorize: impl FnOnce() -> bool) -> Result<PacketTransportStatus, PacketError> {
    crate::io::dvm_network::transport_status(authorize)
}

pub fn receive_mode(authorize: impl FnOnce() -> bool) -> Result<PacketReceiveMode, PacketError> {
    crate::io::dvm_network::receive_mode(authorize)
}

pub fn tx_caps(authorize: impl FnOnce() -> bool) -> Result<u64, PacketError> {
    crate::io::dvm_network::tx_caps(authorize)
}

pub fn transmit_batch(records: &[u8], frames: usize, authorize: impl FnOnce() -> bool) -> Result<usize, PacketError> {
    crate::io::dvm_network::transmit_batch(records, frames, authorize)
}

pub fn transmit_batch_pages(
    pages: &[*mut u8],
    base: usize,
    bytes: usize,
    frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<usize, PacketError> {
    if bytes == 0 {
        return Err(PacketError::Invalid);
    }
    crate::io::dvm_network::transmit_batch_pages(pages, base, bytes, frames, authorize)
}

pub fn receive_batch(
    out: &mut [u8],
    max_frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<(usize, usize), PacketError> {
    if out.is_empty() || max_frames == 0 {
        return Err(PacketError::Invalid);
    }
    crate::io::dvm_network::receive_batch(out, max_frames, authorize)
}

pub fn receive_batch_pages(
    pages: &[*mut u8],
    base: usize,
    cap: usize,
    max_frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<(usize, usize), PacketError> {
    if cap == 0 || max_frames == 0 {
        return Err(PacketError::Invalid);
    }
    crate::io::dvm_network::receive_batch_pages(pages, base, cap, max_frames, authorize)
}
