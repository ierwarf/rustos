//! The netd-owned UDP receive queue shared with compat. One record occupies
//! one aligned cell; the two cursors count records, including empty datagrams.

use core::sync::atomic::{AtomicU32, Ordering};

pub const SLOTS: usize = 32;
pub const CELLS: usize = 256;
pub const TX_CELLS: usize = 64;
pub const PAGE_BYTES: usize = 4096;
pub const CELL_BYTES: usize = 2048;
pub const TX_OFFSET: usize = PAGE_BYTES + CELLS * CELL_BYTES;
pub const REGION_BYTES: usize = TX_OFFSET + TX_CELLS * CELL_BYTES;
pub const ADDRESS_BYTES: usize = 28;
pub const META_BYTES: usize = 4 + ADDRESS_BYTES;
pub const TX_META_BYTES: usize = 8 + ADDRESS_BYTES;
pub const PAYLOAD_MAX: usize = 1500;
pub const FLAG_POLICY: u32 = 1;
pub const FLAG_RECV_TIMEOUT: u32 = 1 << 1;

pub const TX_HEADER_OFFSET: usize = 64;
pub const TX_FLAG_POLICY: u32 = 1 << 0;
pub const TX_FLAG_CONNECTED: u32 = 1 << 1;
pub const TX_FLAG_SND_TIMEOUT: u32 = 1 << 2;
pub const TX_FLAG_RETIRED: u32 = 1 << 3;

const _: () = assert!(CELLS.is_power_of_two() && TX_CELLS.is_power_of_two() && PAGE_BYTES % CELL_BYTES == 0);
const _: () = assert!(META_BYTES + PAYLOAD_MAX <= CELL_BYTES && TX_META_BYTES + PAYLOAD_MAX <= CELL_BYTES);

#[repr(C)]
pub struct Header {
    /// netd stores Release after initializing the cells.
    head: AtomicU32,
    /// Ring 0 stores Release when the reader relinquishes a cell.
    tail: AtomicU32,
    /// netd can require IPC (e.g. when IP_RECVERR is enabled).
    pub flags: AtomicU32,
    pub space_armed: AtomicU32,
}

impl Header {
    pub fn new() -> Self {
        Self {
            head: AtomicU32::new(0),
            tail: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            space_armed: AtomicU32::new(0),
        }
    }

    pub fn published_head(&self) -> u32 {
        // ORDERING: observing head exposes the populated metadata and payload.
        self.head.load(Ordering::Acquire)
    }

    pub fn released_tail(&self) -> u32 {
        // ORDERING: observing tail gives the producer exclusive cell reuse.
        self.tail.load(Ordering::Acquire)
    }

    pub fn publish_head(&self, head: u32) {
        // ORDERING: every record in the published prefix is initialized.
        self.head.store(head, Ordering::Release);
    }

    pub fn release_tail(&self, tail: u32) {
        // ORDERING: the consumer is done accessing every released cell.
        self.tail.store(tail, Ordering::Release);
    }
}

impl Default for Header {
    fn default() -> Self {
        Self::new()
    }
}

#[repr(C)]
pub struct TxHeader {
    /// Ring 0 stores Release after writing TX cells.
    pub head: AtomicU32,
    /// netd stores Release after consuming TX cells.
    pub tail: AtomicU32,
    /// Socket/policy flags (`TX_FLAG_*`).
    pub flags: AtomicU32,
    /// netd arms when TX ring is empty; Ring 0 takes and notifies shard endpoint.
    pub work_armed: AtomicU32,
    /// Ring 0 arms when TX ring is full; netd takes and wakes credit waiters.
    pub wait_armed: AtomicU32,
}

impl TxHeader {
    pub fn new() -> Self {
        Self {
            head: AtomicU32::new(0),
            tail: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            work_armed: AtomicU32::new(0),
            wait_armed: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn published_head(&self) -> u32 {
        self.head.load(Ordering::Acquire)
    }

    #[inline]
    pub fn released_tail(&self) -> u32 {
        self.tail.load(Ordering::Acquire)
    }

    #[inline]
    pub fn publish_head(&self, head: u32) {
        self.head.store(head, Ordering::Release);
    }

    #[inline]
    pub fn release_tail(&self, tail: u32) {
        self.tail.store(tail, Ordering::Release);
    }
}

impl Default for TxHeader {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = assert!(
    TX_HEADER_OFFSET >= core::mem::size_of::<Header>()
        && TX_HEADER_OFFSET + core::mem::size_of::<TxHeader>() <= PAGE_BYTES
);

pub fn used(head: u32, tail: u32) -> Option<usize> {
    let count = head.wrapping_sub(tail) as usize;
    (count <= CELLS).then_some(count)
}

pub fn tx_used(head: u32, tail: u32) -> Option<usize> {
    let count = head.wrapping_sub(tail) as usize;
    (count <= TX_CELLS).then_some(count)
}

pub fn cell_offset(sequence: u32) -> usize {
    PAGE_BYTES + (sequence as usize & (CELLS - 1)) * CELL_BYTES
}

pub fn tx_cell_offset(sequence: u32) -> usize {
    TX_OFFSET + (sequence as usize & (TX_CELLS - 1)) * CELL_BYTES
}

/// The wire layout is `[u16 LE data_len][u16 LE address_len][sockaddr][padding]`
/// followed by payload at `META_BYTES`. Netd encodes the address in Linux ABI
/// form; its exact family and length are validated before user copy.
pub fn encode_meta(len: usize, address: &[u8]) -> Option<[u8; META_BYTES]> {
    if len > PAYLOAD_MAX || !valid_address(address) {
        return None;
    }
    let mut meta = [0; META_BYTES];
    meta[..2].copy_from_slice(&(len as u16).to_le_bytes());
    meta[2..4].copy_from_slice(&(address.len() as u16).to_le_bytes());
    meta[4..4 + address.len()].copy_from_slice(address);
    Some(meta)
}

pub fn decode_meta(meta: &[u8; META_BYTES]) -> Option<(usize, &[u8])> {
    let len = u16::from_le_bytes([meta[0], meta[1]]) as usize;
    let address_len = u16::from_le_bytes([meta[2], meta[3]]) as usize;
    let address = meta.get(4..4 + address_len)?;
    (len <= PAYLOAD_MAX && valid_address(address)).then_some((len, address))
}

/// TX wire layout: `[u16 LE data_len][u16 LE address_len][u32 LE msg_flags][sockaddr 28 B]`
/// followed by payload at `TX_META_BYTES`. `address_len == 0` uses the connected peer.
pub fn encode_tx_meta(len: usize, address: &[u8], msg_flags: u32) -> Option<[u8; TX_META_BYTES]> {
    if len > PAYLOAD_MAX || (!address.is_empty() && !valid_address(address)) {
        return None;
    }
    let mut meta = [0; TX_META_BYTES];
    meta[..2].copy_from_slice(&(len as u16).to_le_bytes());
    meta[2..4].copy_from_slice(&(address.len() as u16).to_le_bytes());
    meta[4..8].copy_from_slice(&msg_flags.to_le_bytes());
    if !address.is_empty() {
        meta[8..8 + address.len()].copy_from_slice(address);
    }
    Some(meta)
}

pub fn decode_tx_meta(meta: &[u8; TX_META_BYTES]) -> Option<(usize, &[u8], u32)> {
    let len = u16::from_le_bytes([meta[0], meta[1]]) as usize;
    let address_len = u16::from_le_bytes([meta[2], meta[3]]) as usize;
    let msg_flags = u32::from_le_bytes([meta[4], meta[5], meta[6], meta[7]]);
    let address = meta.get(8..8 + address_len)?;
    (len <= PAYLOAD_MAX && (address.is_empty() || valid_address(address)))
        .then_some((len, address, msg_flags))
}

fn valid_address(address: &[u8]) -> bool {
    match address {
        [2, 0, ..] => address.len() == 16,
        [10, 0, ..] => address.len() == 28,
        _ => false,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn used_and_cell_offset_handle_wraparound_bounds_and_alignment() {
        let head: u32 = kani::any();
        let tail: u32 = kani::any();
        match used(head, tail) {
            Some(count) => {
                kani::cover!();
                assert!(count <= CELLS);
                assert_eq!(count, head.wrapping_sub(tail) as usize);
                if tail > head {
                    kani::cover!();
                }
            }
            None => {
                kani::cover!();
                assert!(head.wrapping_sub(tail) as usize > CELLS);
            }
        }

        match tx_used(head, tail) {
            Some(count) => {
                kani::cover!();
                assert!(count <= TX_CELLS);
                assert_eq!(count, head.wrapping_sub(tail) as usize);
                if tail > head {
                    kani::cover!();
                }
            }
            None => {
                kani::cover!();
                assert!(head.wrapping_sub(tail) as usize > TX_CELLS);
            }
        }

        let seq: u32 = kani::any();
        let off = cell_offset(seq);
        assert!(off >= PAGE_BYTES);
        assert!(off + CELL_BYTES <= TX_OFFSET);
        assert_eq!((off - PAGE_BYTES) % CELL_BYTES, 0);

        let tx_off = tx_cell_offset(seq);
        assert!(tx_off >= TX_OFFSET);
        assert!(tx_off + CELL_BYTES <= REGION_BYTES);
        assert_eq!((tx_off - TX_OFFSET) % CELL_BYTES, 0);
    }

    #[kani::proof]
    fn valid_address_accepts_only_exact_ipv4_and_ipv6_families() {
        let addr_len: usize = kani::any();
        kani::assume(addr_len <= ADDRESS_BYTES + 2);
        let raw: [u8; ADDRESS_BYTES + 2] = kani::any();
        let addr = &raw[..addr_len];
        let valid = valid_address(addr);
        let is_v4 = addr_len == 16 && raw[0] == 2 && raw[1] == 0;
        let is_v6 = addr_len == 28 && raw[0] == 10 && raw[1] == 0;
        assert_eq!(valid, is_v4 || is_v6);
        if is_v4 {
            kani::cover!();
        }
        if is_v6 {
            kani::cover!();
        }
        if !valid {
            kani::cover!();
        }
    }

    fn assert_bytes_eq<const N: usize>(actual: &[u8], expected: &[u8; N]) {
        assert_eq!(actual.len(), N);
        let mut i = 0;
        while i < N {
            assert_eq!(actual[i], expected[i]);
            i += 1;
        }
    }

    #[kani::proof]
    fn rx_meta_round_trips_and_rejects_invalid_lengths_or_addresses() {
        let len: usize = kani::any();
        let mode: u8 = kani::any();
        kani::assume(mode < 4);
        match mode {
            0 => {
                // Empty address is always rejected.
                assert!(encode_meta(len, &[]).is_none());
                kani::cover!();
            }
            1 => {
                // 1-byte address is always rejected.
                let b: u8 = kani::any();
                assert!(encode_meta(len, &[b]).is_none());
                kani::cover!();
            }
            2 => {
                // Exact 16-byte address (valid iff family == AF_INET (2, 0) and len <= PAYLOAD_MAX).
                let addr: [u8; 16] = kani::any();
                match encode_meta(len, &addr) {
                    Some(meta) => {
                        assert!(len <= PAYLOAD_MAX && addr[0] == 2 && addr[1] == 0);
                        let (dec_len, dec_addr) = decode_meta(&meta).unwrap();
                        assert_eq!(dec_len, len);
                        assert_bytes_eq(dec_addr, &addr);
                        kani::cover!();
                    }
                    None => {
                        assert!(len > PAYLOAD_MAX || !(addr[0] == 2 && addr[1] == 0));
                        kani::cover!();
                    }
                }
            }
            _ => {
                // Exact 28-byte address (valid iff family == AF_INET6 (10, 0) and len <= PAYLOAD_MAX).
                let addr: [u8; 28] = kani::any();
                match encode_meta(len, &addr) {
                    Some(meta) => {
                        assert!(len <= PAYLOAD_MAX && addr[0] == 10 && addr[1] == 0);
                        let (dec_len, dec_addr) = decode_meta(&meta).unwrap();
                        assert_eq!(dec_len, len);
                        assert_bytes_eq(dec_addr, &addr);
                        kani::cover!();
                    }
                    None => {
                        assert!(len > PAYLOAD_MAX || !(addr[0] == 10 && addr[1] == 0));
                        kani::cover!();
                    }
                }
            }
        }
    }

    #[kani::proof]
    fn tx_meta_round_trips_and_rejects_invalid_lengths_or_addresses() {
        let len: usize = kani::any();
        let msg_flags: u32 = kani::any();
        let mode: u8 = kani::any();
        kani::assume(mode < 4);
        match mode {
            0 => {
                // Empty address (connected peer) valid iff len <= PAYLOAD_MAX.
                match encode_tx_meta(len, &[], msg_flags) {
                    Some(meta) => {
                        assert!(len <= PAYLOAD_MAX);
                        let (dec_len, dec_addr, dec_flags) = decode_tx_meta(&meta).unwrap();
                        assert_eq!(dec_len, len);
                        assert_eq!(dec_addr.len(), 0);
                        assert_eq!(dec_flags, msg_flags);
                        kani::cover!();
                    }
                    None => {
                        assert!(len > PAYLOAD_MAX);
                        kani::cover!();
                    }
                }
            }
            1 => {
                let b: u8 = kani::any();
                assert!(encode_tx_meta(len, &[b], msg_flags).is_none());
                kani::cover!();
            }
            2 => {
                let addr: [u8; 16] = kani::any();
                match encode_tx_meta(len, &addr, msg_flags) {
                    Some(meta) => {
                        assert!(len <= PAYLOAD_MAX && addr[0] == 2 && addr[1] == 0);
                        let (dec_len, dec_addr, dec_flags) = decode_tx_meta(&meta).unwrap();
                        assert_eq!(dec_len, len);
                        assert_bytes_eq(dec_addr, &addr);
                        assert_eq!(dec_flags, msg_flags);
                        kani::cover!();
                    }
                    None => {
                        assert!(len > PAYLOAD_MAX || !(addr[0] == 2 && addr[1] == 0));
                        kani::cover!();
                    }
                }
            }
            _ => {
                let addr: [u8; 28] = kani::any();
                match encode_tx_meta(len, &addr, msg_flags) {
                    Some(meta) => {
                        assert!(len <= PAYLOAD_MAX && addr[0] == 10 && addr[1] == 0);
                        let (dec_len, dec_addr, dec_flags) = decode_tx_meta(&meta).unwrap();
                        assert_eq!(dec_len, len);
                        assert_bytes_eq(dec_addr, &addr);
                        assert_eq!(dec_flags, msg_flags);
                        kani::cover!();
                    }
                    None => {
                        assert!(len > PAYLOAD_MAX || !(addr[0] == 10 && addr[1] == 0));
                        kani::cover!();
                    }
                }
            }
        }
    }

    #[kani::proof]
    fn decode_meta_and_tx_meta_never_accept_unvalidated_bytes() {
        let rx_meta: [u8; META_BYTES] = kani::any();
        match decode_meta(&rx_meta) {
            Some((dec_len, dec_addr)) => {
                assert!(dec_len <= PAYLOAD_MAX);
                assert!(valid_address(dec_addr));
                kani::cover!();
            }
            None => {
                kani::cover!();
            }
        }

        let tx_meta: [u8; TX_META_BYTES] = kani::any();
        match decode_tx_meta(&tx_meta) {
            Some((dec_len, dec_addr, _)) => {
                assert!(dec_len <= PAYLOAD_MAX);
                assert!(dec_addr.is_empty() || valid_address(dec_addr));
                kani::cover!();
            }
            None => {
                kani::cover!();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_and_zero_length_are_not_empty() {
        assert_eq!(used(0, u32::MAX), Some(1));
        assert_eq!(used((CELLS + 1) as u32, 0), None);
        assert_eq!(tx_used(0, u32::MAX), Some(1));
        assert_eq!(tx_used((TX_CELLS + 1) as u32, 0), None);
        assert_eq!(cell_offset(u32::MAX), TX_OFFSET - CELL_BYTES);
        assert_eq!(tx_cell_offset(u32::MAX), REGION_BYTES - CELL_BYTES);
        let mut address = [0; 16];
        address[0] = 2;
        let meta = encode_meta(0, &address).unwrap();
        assert_eq!(decode_meta(&meta), Some((0, address.as_slice())));
        assert!(encode_meta(PAYLOAD_MAX + 1, &address).is_none());
        let mut bad = meta;
        bad[3] = 1;
        assert_eq!(decode_meta(&bad), None);

        let tx_meta_conn = encode_tx_meta(128, &[], 0x40).unwrap();
        assert_eq!(decode_tx_meta(&tx_meta_conn), Some((128, &[][..], 0x40)));
        let tx_meta_addr = encode_tx_meta(0, &address, 0).unwrap();
        assert_eq!(decode_tx_meta(&tx_meta_addr), Some((0, address.as_slice(), 0)));
    }
}
