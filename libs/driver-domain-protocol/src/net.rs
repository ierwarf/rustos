// SPDX-License-Identifier: MIT
//! Moved verbatim from the former single-file crate root; see `lib.rs`.

#[allow(unused_imports)]
use crate::*;

/// A fixed two-ring Ethernet transport. RustOS is the producer of `tx` and
/// consumer of `rx`; the Linux DVM has the inverse ownership. No peer may
/// select an address, descriptor chain, or allocation outside this aperture.
pub const DVM_NET_MAGIC: [u8; 8] = *b"RSDVMNT2";
pub const DVM_NET_VERSION: u32 = 2;
pub const DVM_NET_HEADER_BYTES: u32 = 4096;
pub const DVM_NET_RECORD_BYTES: usize = 64;
/// Consumer-owned wake hints in the mutable header page, outside the record.
/// A producer may consume (clear) an arm only after publishing its cursor.
pub const DVM_NET_TX_WAIT_ARMED_OFFSET: usize = 64;
pub const DVM_NET_RX_WAIT_ARMED_OFFSET: usize = 68;
/// RustOS arms for TX credits; Linux clears it after advancing the TX tail.
pub const DVM_NET_TX_SPACE_ARMED_OFFSET: usize = 72;
/// Linux DVM advertises supported TX offloads here (`Release`) before setting `DVM_NET_FLAG_DVM_READY`.
pub const DVM_NET_TX_CAPS_OFFSET: usize = 76;
pub const DVM_NET_TX_CAP_GSO_TCPV4: u32 = 1 << 0;
pub const DVM_NET_TX_KNOWN_CAPS: u32 = DVM_NET_TX_CAP_GSO_TCPV4;
pub const DVM_NET_SLOT_COUNT: u32 = 256;
pub const DVM_NET_SLOT_BYTES: u32 = 2048;
pub const DVM_NET_MTU: u32 = 1514;
/// Set only by the host when it has created a valid, fixed-layout aperture.
pub const DVM_NET_FLAG_READY: u32 = 1;
/// Set by the Linux relay only after it has opened both the aperture and its
/// DVM-owned NIC. RustOS must not regard the transport as usable before this.
pub const DVM_NET_FLAG_DVM_READY: u32 = 1 << 1;
pub const DVM_NET_KNOWN_FLAGS: u32 = DVM_NET_FLAG_READY | DVM_NET_FLAG_DVM_READY;
pub const DVM_NET_MIN_REGION_BYTES: u64 =
    DVM_NET_HEADER_BYTES as u64 + 2 * DVM_NET_SLOT_COUNT as u64 * DVM_NET_SLOT_BYTES as u64;
/// PCI BARs must be powers of two. This leaves the tail reserved while keeping
/// the two fixed rings bounded to `DVM_NET_MIN_REGION_BYTES`.
pub const DVM_NET_APERTURE_BYTES: u64 = 2 * 1024 * 1024;
/// Fixed 64 KiB TX GSO superpacket pool carved from the BAR2 tail above the two rings.
pub const DVM_NET_TX_GSO_POOL_OFFSET: u64 = DVM_NET_MIN_REGION_BYTES;
pub const DVM_NET_TX_GSO_POOL_SLOTS: u32 = 15;
pub const DVM_NET_TX_GSO_SLOT_BYTES: u32 = 65_536;
pub const DVM_NET_TX_GSO_META_BYTES: usize = 12;
pub const DVM_NET_TX_GSO_SLOT_DESC_BYTES: usize = 20;
/// High bit of a TX ring slot's 4-byte length word indicating a `DvmNetTxGsoSlotDesc`
/// referencing a superpacket in the BAR2 TX GSO pool.
pub const DVM_NET_TX_SLOT_GSO_BIT: u32 = 1 << 31;
pub const DVM_NET_TX_GSO_FLAG_TCPV4: u16 = 1 << 0;
pub const DVM_NET_GSO_VALIDATE_PREFIX_BYTES: usize = ETHERNET_HEADER_BYTES + 60 + 60;

const _: () = assert!(
    DVM_NET_TX_GSO_POOL_OFFSET
        + (DVM_NET_TX_GSO_POOL_SLOTS as u64) * (DVM_NET_TX_GSO_SLOT_BYTES as u64)
        <= DVM_NET_APERTURE_BYTES
);
const _: () = assert!(DVM_NET_TX_CAPS_OFFSET + 4 <= DVM_NET_HEADER_BYTES as usize);
const _: () = assert!(DVM_NET_TX_CAPS_OFFSET % 4 == 0);
const _: () = assert!(4 + DVM_NET_TX_GSO_SLOT_DESC_BYTES <= DVM_NET_SLOT_BYTES as usize);

pub const fn dvm_net_tx_gso_pool_slot_offset(pool_slot: u32) -> Option<u64> {
    if pool_slot >= DVM_NET_TX_GSO_POOL_SLOTS {
        return None;
    }
    Some(DVM_NET_TX_GSO_POOL_OFFSET + (pool_slot as u64) * (DVM_NET_TX_GSO_SLOT_BYTES as u64))
}

pub(crate) const ETHERNET_HEADER_BYTES: usize = 14;
pub(crate) const ETHERTYPE_IPV4: u16 = 0x0800;
pub(crate) const ETHERTYPE_ARP: u16 = 0x0806;
pub(crate) const IPV4_MIN_HEADER_BYTES: usize = 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EthernetFrameError {
    Length,
    UnsupportedEtherType,
    InvalidArp,
    InvalidIpv4,
    InvalidIpv4Checksum,
    FragmentedIpv4,
}

pub const DVM_NET_FRAME_VALIDATE_PREFIX_BYTES: usize = ETHERNET_HEADER_BYTES + 60;

/// Validate the complete Ethernet payload accepted by the enabled RustOS
/// network topology.  The netd stack is IPv4-only, so admitting an unknown
/// EtherType or fragmented datagram would create an unmodelled payload path.
/// Ethernet padding is allowed after the IPv4 total length.
pub fn validate_dvm_ethernet_frame(frame: &[u8]) -> Result<(), EthernetFrameError> {
    validate_dvm_ethernet_frame_prefix(frame, frame.len())
}

/// Prefix-only counterpart to [`validate_dvm_ethernet_frame`]: checks the
/// exact frame length plus the bounded Ethernet/ARP/IPv4 header prefix
/// (`<= DVM_NET_FRAME_VALIDATE_PREFIX_BYTES`) without touching trailing payload.
pub fn validate_dvm_ethernet_frame_prefix(
    prefix: &[u8],
    frame_len: usize,
) -> Result<(), EthernetFrameError> {
    if !(ETHERNET_HEADER_BYTES..=DVM_NET_MTU as usize).contains(&frame_len)
        || prefix.len() < frame_len.min(DVM_NET_FRAME_VALIDATE_PREFIX_BYTES)
    {
        return Err(EthernetFrameError::Length);
    }
    let ethertype = u16::from_be_bytes([prefix[12], prefix[13]]);
    let payload = &prefix[ETHERNET_HEADER_BYTES..];
    let payload_len = frame_len - ETHERNET_HEADER_BYTES;
    match ethertype {
        ETHERTYPE_ARP => validate_arp_payload(payload, payload_len),
        ETHERTYPE_IPV4 => validate_ipv4_payload(payload, payload_len),
        _ => Err(EthernetFrameError::UnsupportedEtherType),
    }
}

pub(crate) fn validate_arp_payload(prefix: &[u8], payload_len: usize) -> Result<(), EthernetFrameError> {
    if payload_len < 28
        || prefix.len() < 8
        || prefix[0..2] != 1_u16.to_be_bytes()
        || prefix[2..4] != ETHERTYPE_IPV4.to_be_bytes()
        || prefix[4] != 6
        || prefix[5] != 4
        || !matches!(u16::from_be_bytes([prefix[6], prefix[7]]), 1 | 2)
    {
        return Err(EthernetFrameError::InvalidArp);
    }
    Ok(())
}

pub(crate) fn validate_ipv4_payload(prefix: &[u8], payload_len: usize) -> Result<(), EthernetFrameError> {
    if payload_len < IPV4_MIN_HEADER_BYTES
        || prefix.len() < IPV4_MIN_HEADER_BYTES
        || prefix[0] >> 4 != 4
    {
        return Err(EthernetFrameError::InvalidIpv4);
    }
    let header_len = usize::from(prefix[0] & 0x0f) * 4;
    if header_len < IPV4_MIN_HEADER_BYTES
        || header_len > payload_len
        || header_len > prefix.len()
    {
        return Err(EthernetFrameError::InvalidIpv4);
    }
    let total_len = usize::from(u16::from_be_bytes([prefix[2], prefix[3]]));
    if total_len < header_len || total_len > payload_len {
        return Err(EthernetFrameError::InvalidIpv4);
    }
    let fragment = u16::from_be_bytes([prefix[6], prefix[7]]);
    if fragment & 0x3fff != 0 {
        return Err(EthernetFrameError::FragmentedIpv4);
    }
    let mut sum = 0_u32;
    for chunk in prefix[..header_len].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum != 0xffff {
        return Err(EthernetFrameError::InvalidIpv4Checksum);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmNetHeader {
    pub region_bytes: u64,
    pub slot_count: u32,
    pub slot_bytes: u32,
    pub mtu: u32,
    pub flags: u32,
    pub generation: u64,
}

impl DvmNetHeader {
    pub const fn new(region_bytes: u64, generation: u64) -> Self {
        Self {
            region_bytes,
            slot_count: DVM_NET_SLOT_COUNT,
            slot_bytes: DVM_NET_SLOT_BYTES,
            mtu: DVM_NET_MTU,
            flags: DVM_NET_FLAG_READY,
            generation,
        }
    }

    pub const fn encoded_len() -> usize {
        DVM_NET_RECORD_BYTES
    }

    pub const fn ring_bytes(self) -> u64 {
        self.slot_count as u64 * self.slot_bytes as u64
    }

    pub const fn tx_ring_offset() -> u64 {
        DVM_NET_HEADER_BYTES as u64
    }

    pub fn rx_ring_offset(self) -> Option<u64> {
        Self::tx_ring_offset().checked_add(self.ring_bytes())
    }

    pub fn encode(self) -> [u8; DVM_NET_RECORD_BYTES] {
        let mut bytes = [0_u8; DVM_NET_RECORD_BYTES];
        bytes[0..8].copy_from_slice(&DVM_NET_MAGIC);
        bytes[8..12].copy_from_slice(&DVM_NET_VERSION.to_le_bytes());
        bytes[12..16].copy_from_slice(&DVM_NET_HEADER_BYTES.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.region_bytes.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.slot_count.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.slot_bytes.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mtu.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.flags.to_le_bytes());
        bytes[56..64].copy_from_slice(&self.generation.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8; DVM_NET_RECORD_BYTES]) -> Option<Self> {
        if bytes[0..8] != DVM_NET_MAGIC
            || read_u32(bytes, 8)? != DVM_NET_VERSION
            || read_u32(bytes, 12)? != DVM_NET_HEADER_BYTES
        {
            return None;
        }
        let header = Self {
            region_bytes: read_u64(bytes, 16)?,
            slot_count: read_u32(bytes, 24)?,
            slot_bytes: read_u32(bytes, 28)?,
            mtu: read_u32(bytes, 32)?,
            flags: read_u32(bytes, 36)?,
            generation: read_u64(bytes, 56)?,
        };
        header.is_valid().then_some(header)
    }

    pub fn is_valid(self) -> bool {
        if self.flags & DVM_NET_FLAG_READY == 0
            || self.flags & !DVM_NET_KNOWN_FLAGS != 0
            || self.generation == 0
            || self.slot_count != DVM_NET_SLOT_COUNT
            || self.slot_bytes != DVM_NET_SLOT_BYTES
            || self.mtu != DVM_NET_MTU
            || self.slot_bytes <= self.mtu
        {
            return false;
        }
        self.region_bytes >= DVM_NET_MIN_REGION_BYTES
    }

    pub const fn dvm_ready(self) -> bool {
        self.flags & DVM_NET_FLAG_DVM_READY != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxGsoError {
    Length,
    InvalidMeta,
    UnsupportedEtherType,
    InvalidIpv4,
    InvalidIpv4Checksum,
    FragmentedIpv4,
    UnsupportedProtocol,
    InvalidTcp,
    InvalidSegmentMath,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmNetTxGsoMeta {
    pub gso_size: u16,
    pub hdr_len: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub flags: u16,
    pub reserved: u16,
}

const _: () = assert!(core::mem::size_of::<DvmNetTxGsoMeta>() == DVM_NET_TX_GSO_META_BYTES);

impl DvmNetTxGsoMeta {
    pub const fn is_valid(self) -> bool {
        if self.flags != DVM_NET_TX_GSO_FLAG_TCPV4 || self.reserved != 0 || self.gso_size == 0 {
            return false;
        }
        let hdr_len = self.hdr_len as usize;
        let gso_size = self.gso_size as usize;
        let csum_start = self.csum_start as usize;
        let csum_offset = self.csum_offset as usize;
        if hdr_len < ETHERNET_HEADER_BYTES + IPV4_MIN_HEADER_BYTES + 20
            || hdr_len + gso_size > DVM_NET_MTU as usize
            || csum_start < ETHERNET_HEADER_BYTES + IPV4_MIN_HEADER_BYTES
            || csum_offset != 16
        {
            return false;
        }
        csum_start + csum_offset + 2 <= hdr_len
    }

    pub fn encode(self) -> [u8; DVM_NET_TX_GSO_META_BYTES] {
        let mut bytes = [0_u8; DVM_NET_TX_GSO_META_BYTES];
        bytes[0..2].copy_from_slice(&self.gso_size.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        bytes[4..6].copy_from_slice(&self.csum_start.to_le_bytes());
        bytes[6..8].copy_from_slice(&self.csum_offset.to_le_bytes());
        bytes[8..10].copy_from_slice(&self.flags.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.reserved.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8; DVM_NET_TX_GSO_META_BYTES]) -> Option<Self> {
        let meta = Self {
            gso_size: u16::from_le_bytes([bytes[0], bytes[1]]),
            hdr_len: u16::from_le_bytes([bytes[2], bytes[3]]),
            csum_start: u16::from_le_bytes([bytes[4], bytes[5]]),
            csum_offset: u16::from_le_bytes([bytes[6], bytes[7]]),
            flags: u16::from_le_bytes([bytes[8], bytes[9]]),
            reserved: u16::from_le_bytes([bytes[10], bytes[11]]),
        };
        meta.is_valid().then_some(meta)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmNetTxGsoSlotDesc {
    pub pool_slot: u32,
    pub frame_len: u32,
    pub meta: DvmNetTxGsoMeta,
}

const _: () = assert!(core::mem::size_of::<DvmNetTxGsoSlotDesc>() == DVM_NET_TX_GSO_SLOT_DESC_BYTES);

impl DvmNetTxGsoSlotDesc {
    pub const fn is_valid(self) -> bool {
        if self.pool_slot >= DVM_NET_TX_GSO_POOL_SLOTS
            || self.frame_len > DVM_NET_TX_GSO_SLOT_BYTES
            || !self.meta.is_valid()
        {
            return false;
        }
        (self.frame_len as usize) > (self.meta.hdr_len as usize) + (self.meta.gso_size as usize)
    }

    pub fn encode(self) -> [u8; DVM_NET_TX_GSO_SLOT_DESC_BYTES] {
        let mut bytes = [0_u8; DVM_NET_TX_GSO_SLOT_DESC_BYTES];
        bytes[0..4].copy_from_slice(&self.pool_slot.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.frame_len.to_le_bytes());
        bytes[8..20].copy_from_slice(&self.meta.encode());
        bytes
    }

    pub fn decode(bytes: &[u8; DVM_NET_TX_GSO_SLOT_DESC_BYTES]) -> Option<Self> {
        let meta_bytes: &[u8; DVM_NET_TX_GSO_META_BYTES] = bytes[8..20].try_into().ok()?;
        let desc = Self {
            pool_slot: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            frame_len: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            meta: DvmNetTxGsoMeta::decode(meta_bytes)?,
        };
        desc.is_valid().then_some(desc)
    }
}

pub fn validate_dvm_tx_gso_record(
    frame: &[u8],
    meta: DvmNetTxGsoMeta,
) -> Result<(), TxGsoError> {
    validate_dvm_tx_gso_record_prefix(frame, frame.len(), meta)
}

pub fn validate_dvm_tx_gso_record_prefix(
    prefix: &[u8],
    frame_len: usize,
    meta: DvmNetTxGsoMeta,
) -> Result<(), TxGsoError> {
    if !meta.is_valid() {
        return Err(TxGsoError::InvalidMeta);
    }
    let hdr_len = usize::from(meta.hdr_len);
    let gso_size = usize::from(meta.gso_size);
    if frame_len > DVM_NET_TX_GSO_SLOT_BYTES as usize
        || frame_len <= hdr_len
        || prefix.len() < frame_len.min(DVM_NET_GSO_VALIDATE_PREFIX_BYTES)
    {
        return Err(TxGsoError::Length);
    }
    if frame_len - hdr_len <= gso_size {
        return Err(TxGsoError::InvalidSegmentMath);
    }
    if u16::from_be_bytes([prefix[12], prefix[13]]) != ETHERTYPE_IPV4 {
        return Err(TxGsoError::UnsupportedEtherType);
    }
    let ip = &prefix[ETHERNET_HEADER_BYTES..];
    if ip.len() < IPV4_MIN_HEADER_BYTES || ip[0] >> 4 != 4 {
        return Err(TxGsoError::InvalidIpv4);
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER_BYTES
        || ETHERNET_HEADER_BYTES + ihl + 20 > frame_len
        || ETHERNET_HEADER_BYTES + ihl + 20 > prefix.len()
    {
        return Err(TxGsoError::InvalidIpv4);
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len != frame_len - ETHERNET_HEADER_BYTES {
        return Err(TxGsoError::InvalidSegmentMath);
    }
    let fragment = u16::from_be_bytes([ip[6], ip[7]]);
    if fragment & 0x3fff != 0 {
        return Err(TxGsoError::FragmentedIpv4);
    }
    if ip[9] != 6 {
        return Err(TxGsoError::UnsupportedProtocol);
    }
    let mut sum = 0_u32;
    for chunk in ip[..ihl].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if sum != 0xffff {
        return Err(TxGsoError::InvalidIpv4Checksum);
    }
    let tcp = &prefix[ETHERNET_HEADER_BYTES + ihl..];
    let tcp_doff = usize::from(tcp[12] >> 4) * 4;
    if tcp_doff < 20
        || ETHERNET_HEADER_BYTES + ihl + tcp_doff > frame_len
        || ETHERNET_HEADER_BYTES + ihl + tcp_doff > prefix.len()
    {
        return Err(TxGsoError::InvalidTcp);
    }
    if usize::from(meta.csum_start) != ETHERNET_HEADER_BYTES + ihl
        || hdr_len != ETHERNET_HEADER_BYTES + ihl + tcp_doff
    {
        return Err(TxGsoError::InvalidSegmentMath);
    }
    // SYN (0x02), RST (0x04), and URG (0x20) must never be segmented via GSO.
    if tcp[13] & (0x02 | 0x04 | 0x20) != 0 {
        return Err(TxGsoError::InvalidTcp);
    }
    Ok(())
}
