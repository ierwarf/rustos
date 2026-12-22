//! Compact 16-byte `netd` register IPC wire, bounded net-register receive
//! flags, and UDP TX slot staging definitions.

use super::{
    IPC_REGISTER_BYTES, SYS_RUSTOS_IPC_REGISTER_RECV, SYS_RUSTOS_IPC_REGISTER_REPLY_RECV,
};

pub const NETD_COMPACT_ABI_VERSION: u8 = 1;
pub const NETD_COMPACT_OP_POLL_ONE: u8 = 1;
pub const NETD_COMPACT_OP_UDP_TX_SLOT: u8 = 2;

/// Register-IPC mode bit in `R9` selecting bounded `netd` register receive /
/// reply-receive with spill-buffer fallback.
pub const IPC_REGISTER_NET_MODE: u64 = 1 << 63;
pub const NET_REGISTER_RECV_WITH_NET: u64 = 1 << 62;
pub const NET_REGISTER_RECV_WAIT_TX_SPACE: u64 = 1 << 61;
pub const NET_REGISTER_RECV_WAIT_STREAM_TX_ONLY: u64 = 1 << 60;
pub const NET_REGISTER_RECV_BOUNDED: u64 = 1 << 59;
pub const NET_REGISTER_RECV_TRY: u64 = 1 << 58;
const NET_REGISTER_RECV_RESERVED_BITS_MASK: u64 =
    ((1_u64 << 58) - 1) & !(u32::MAX as u64);

/// Returned in `RAX` when a received request exceeded 16 bytes and was copied
/// into the thread's pre-registered RX spill buffer instead of `RDX`/`R10`.
pub const NET_RECV_SPILL_FLAG: u64 = 1 << 33;

/// Register the calling `netd` receiver thread's 32 KiB spill buffer (`arg0`
/// user pointer, `arg1` byte length).
pub const NET_BROKER_OP_REGISTER_RX_BUFFER: u16 = 0x801f;
/// Register `netd`'s sealed `NETD_UDP_TX_REGION_BYTES` memfd (`arg0` fd) for
/// compact synchronous UDP TX staging.
pub const NET_BROKER_OP_REGISTER_TX_BUFFER: u16 = 0x8020;

pub const NETD_UDP_TX_SLOTS: usize = 16;
pub const NETD_UDP_TX_SLOT_BYTES: usize = 4096;
pub const NETD_UDP_TX_REGION_BYTES: usize = NETD_UDP_TX_SLOTS * NETD_UDP_TX_SLOT_BYTES;
pub const NETD_UDP_TX_HEADER_BYTES: usize = 64;
pub const NETD_UDP_TX_MAX_ADDR_BYTES: usize = 28;
pub const NETD_UDP_TX_MAX_DATA_BYTES: usize = 2048;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdUdpTxSlotHeader {
    pub version: u16,
    pub flags: u16,
    pub data_len: u32,
    pub addr_len: u32,
    pub msg_flags: u32,
    pub seq: u64,
    pub pid: u64,
    pub tid: u64,
    pub socket_token: u64,
    pub consumed_seq: u64,
    pub reserved: u64,
}

const _: () = assert!(core::mem::size_of::<NetdUdpTxSlotHeader>() == NETD_UDP_TX_HEADER_BYTES);
pub const NETD_UDP_TX_CONSUMED_SEQ_OFFSET: usize =
    core::mem::offset_of!(NetdUdpTxSlotHeader, consumed_seq);

#[cfg(feature = "linux-compat-state")]
const _: () = {
    assert!(crate::linux::MSG_DONTWAIT <= u16::MAX as u64);
    assert!(crate::linux::MSG_NOSIGNAL <= u16::MAX as u64);
    assert!(crate::linux::MSG_MORE <= u16::MAX as u64);
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdCompactRequest {
    pub words: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<NetdCompactRequest>() == IPC_REGISTER_BYTES);
const _: () = assert!(core::mem::align_of::<NetdCompactRequest>() == 8);

impl NetdCompactRequest {
    #[inline]
    pub const fn new(op: u8, budget_ms: u16, arg: u32, socket_token: u64) -> Self {
        let word0 = (NETD_COMPACT_ABI_VERSION as u64)
            | ((op as u64) << 8)
            | ((budget_ms as u64) << 16)
            | ((arg as u64) << 32);
        Self {
            words: [word0, socket_token],
        }
    }

    #[inline]
    pub const fn poll_one(socket_token: u64, events: u32, budget_ms: u16) -> Self {
        Self::new(NETD_COMPACT_OP_POLL_ONE, budget_ms, events, socket_token)
    }

    #[inline]
    pub const fn udp_tx_slot(
        socket_token: u64,
        slot_idx: u16,
        msg_flags: u16,
        budget_ms: u16,
    ) -> Self {
        let arg = (slot_idx as u32) | ((msg_flags as u32) << 16);
        Self::new(NETD_COMPACT_OP_UDP_TX_SLOT, budget_ms, arg, socket_token)
    }

    #[inline]
    pub const fn version(self) -> u8 {
        (self.words[0] & 0xff) as u8
    }

    #[inline]
    pub const fn op(self) -> u8 {
        ((self.words[0] >> 8) & 0xff) as u8
    }

    #[inline]
    pub const fn budget_ms(self) -> u16 {
        ((self.words[0] >> 16) & 0xffff) as u16
    }

    #[inline]
    pub const fn arg(self) -> u32 {
        (self.words[0] >> 32) as u32
    }

    #[inline]
    pub const fn events(self) -> u32 {
        self.arg()
    }

    #[inline]
    pub const fn udp_tx_slot_and_flags(self) -> (u16, u16) {
        let arg = self.arg();
        ((arg & 0xffff) as u16, (arg >> 16) as u16)
    }

    #[inline]
    pub const fn socket_token(self) -> u64 {
        self.words[1]
    }

    #[inline]
    pub fn to_bytes(self) -> [u8; IPC_REGISTER_BYTES] {
        let mut bytes = [0_u8; IPC_REGISTER_BYTES];
        bytes[..8].copy_from_slice(&self.words[0].to_le_bytes());
        bytes[8..].copy_from_slice(&self.words[1].to_le_bytes());
        bytes
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != IPC_REGISTER_BYTES {
            return None;
        }
        Some(Self {
            words: [
                u64::from_le_bytes(bytes[..8].try_into().ok()?),
                u64::from_le_bytes(bytes[8..].try_into().ok()?),
            ],
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdCompactResponse {
    pub words: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<NetdCompactResponse>() == IPC_REGISTER_BYTES);
const _: () = assert!(core::mem::align_of::<NetdCompactResponse>() == 8);

impl NetdCompactResponse {
    #[inline]
    pub const fn new(op: u8, status: u16, value: u32, detail: u64) -> Self {
        let word0 = (NETD_COMPACT_ABI_VERSION as u64)
            | ((op as u64) << 8)
            | ((status as u64) << 16)
            | ((value as u64) << 32);
        Self {
            words: [word0, detail],
        }
    }

    #[inline]
    pub const fn version(self) -> u8 {
        (self.words[0] & 0xff) as u8
    }

    #[inline]
    pub const fn op(self) -> u8 {
        ((self.words[0] >> 8) & 0xff) as u8
    }

    #[inline]
    pub const fn status(self) -> u16 {
        ((self.words[0] >> 16) & 0xffff) as u16
    }

    #[inline]
    pub const fn value(self) -> u32 {
        (self.words[0] >> 32) as u32
    }

    #[inline]
    pub const fn detail(self) -> u64 {
        self.words[1]
    }

    #[inline]
    pub fn to_bytes(self) -> [u8; IPC_REGISTER_BYTES] {
        let mut bytes = [0_u8; IPC_REGISTER_BYTES];
        bytes[..8].copy_from_slice(&self.words[0].to_le_bytes());
        bytes[8..].copy_from_slice(&self.words[1].to_le_bytes());
        bytes
    }

    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != IPC_REGISTER_BYTES {
            return None;
        }
        Some(Self {
            words: [
                u64::from_le_bytes(bytes[..8].try_into().ok()?),
                u64::from_le_bytes(bytes[8..].try_into().ok()?),
            ],
        })
    }
}

/// Encodes `R9` for `IPC_REGISTER_NET_MODE`.
/// - `timeout_ms == None`: unbounded blocking wait
/// - `timeout_ms == Some(0)`: non-blocking try-receive
/// - `timeout_ms == Some(ms > 0)`: bounded blocking wait up to `ms`
#[inline]
pub const fn net_register_recv_reserved(
    with_net: bool,
    tx_space: bool,
    stream_only: bool,
    timeout_ms: Option<u32>,
) -> u64 {
    let mut reserved = IPC_REGISTER_NET_MODE;
    if with_net {
        reserved |= NET_REGISTER_RECV_WITH_NET;
        if tx_space {
            reserved |= NET_REGISTER_RECV_WAIT_TX_SPACE;
        }
        if stream_only {
            reserved |= NET_REGISTER_RECV_WAIT_STREAM_TX_ONLY;
        }
    }
    match timeout_ms {
        None => reserved,
        Some(0) => reserved | NET_REGISTER_RECV_TRY,
        Some(ms) => reserved | NET_REGISTER_RECV_BOUNDED | (ms as u64),
    }
}

/// Validates register-IPC shape when `reserved & IPC_REGISTER_NET_MODE != 0`.
#[inline]
pub const fn net_register_recv_shape_valid(
    operation: u64,
    len: u64,
    word0: u64,
    word1: u64,
    reply: u64,
    reserved: u64,
) -> bool {
    if reserved & IPC_REGISTER_NET_MODE == 0
        || reserved & NET_REGISTER_RECV_RESERVED_BITS_MASK != 0
        || len > IPC_REGISTER_BYTES as u64
    {
        return false;
    }
    let with_net = reserved & NET_REGISTER_RECV_WITH_NET != 0;
    let tx_space = reserved & NET_REGISTER_RECV_WAIT_TX_SPACE != 0;
    let stream_only = reserved & NET_REGISTER_RECV_WAIT_STREAM_TX_ONLY != 0;
    let bounded = reserved & NET_REGISTER_RECV_BOUNDED != 0;
    let try_only = reserved & NET_REGISTER_RECV_TRY != 0;
    let timeout_ms = (reserved & (u32::MAX as u64)) as u32;
    if (!with_net && (tx_space || stream_only))
        || (tx_space && stream_only)
        || (bounded && try_only)
        || (!bounded && timeout_ms != 0)
        || (bounded && timeout_ms == 0)
    {
        return false;
    }
    match operation {
        SYS_RUSTOS_IPC_REGISTER_RECV => len == 0 && word0 == 0 && word1 == 0 && reply == 0,
        SYS_RUSTOS_IPC_REGISTER_REPLY_RECV => reply != 0,
        _ => false,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn compact_request_packs_orthogonally_and_round_trips_bytes() {
        let op: u8 = kani::any();
        let budget_ms: u16 = kani::any();
        let arg: u32 = kani::any();
        let socket_token: u64 = kani::any();
        let req = NetdCompactRequest::new(op, budget_ms, arg, socket_token);
        assert_eq!(req.version(), NETD_COMPACT_ABI_VERSION);
        assert_eq!(req.op(), op);
        assert_eq!(req.budget_ms(), budget_ms);
        assert_eq!(req.arg(), arg);
        assert_eq!(req.events(), arg);
        assert_eq!(req.socket_token(), socket_token);

        let bytes = req.to_bytes();
        let decoded = NetdCompactRequest::from_bytes(&bytes);
        assert_eq!(decoded, Some(req));
        kani::cover!();

        let slot_idx: u16 = kani::any();
        let msg_flags: u16 = kani::any();
        let tx_req = NetdCompactRequest::udp_tx_slot(socket_token, slot_idx, msg_flags, budget_ms);
        assert_eq!(tx_req.op(), NETD_COMPACT_OP_UDP_TX_SLOT);
        assert_eq!(tx_req.udp_tx_slot_and_flags(), (slot_idx, msg_flags));
        assert_eq!(tx_req.budget_ms(), budget_ms);
        assert_eq!(tx_req.socket_token(), socket_token);
        assert_eq!(NetdCompactRequest::from_bytes(&tx_req.to_bytes()), Some(tx_req));
        kani::cover!();
    }

    #[kani::proof]
    fn compact_response_packs_orthogonally_and_round_trips_bytes() {
        let op: u8 = kani::any();
        let status: u16 = kani::any();
        let value: u32 = kani::any();
        let detail: u64 = kani::any();
        let resp = NetdCompactResponse::new(op, status, value, detail);
        assert_eq!(resp.version(), NETD_COMPACT_ABI_VERSION);
        assert_eq!(resp.op(), op);
        assert_eq!(resp.status(), status);
        assert_eq!(resp.value(), value);
        assert_eq!(resp.detail(), detail);
        assert_eq!(NetdCompactResponse::from_bytes(&resp.to_bytes()), Some(resp));
        kani::cover!();
    }

    #[kani::proof]
    fn compact_from_bytes_rejects_every_non_register_length() {
        let len: usize = kani::any();
        kani::assume(len <= IPC_REGISTER_BYTES + 4);
        let raw: [u8; IPC_REGISTER_BYTES + 4] = kani::any();
        let slice = &raw[..len];
        let req = NetdCompactRequest::from_bytes(slice);
        let resp = NetdCompactResponse::from_bytes(slice);
        if len == IPC_REGISTER_BYTES {
            kani::cover!();
            assert!(req.is_some());
            assert!(resp.is_some());
        } else {
            kani::cover!();
            assert!(req.is_none());
            assert!(resp.is_none());
        }
    }

    #[kani::proof]
    fn net_register_recv_reserved_encoding_always_validates_for_admitted_modes() {
        let with_net: bool = kani::any();
        let tx_space: bool = kani::any();
        let stream_only: bool = kani::any();
        let timeout_ms: Option<u32> = if kani::any() {
            Some(kani::any())
        } else {
            None
        };
        let reserved = net_register_recv_reserved(with_net, tx_space, stream_only, timeout_ms);
        let reply: u64 = kani::any();
        kani::assume(reply != 0);
        let valid = net_register_recv_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_REPLY_RECV,
            16,
            0,
            0,
            reply,
            reserved,
        );
        let legal_flags = !(with_net && tx_space && stream_only);
        // Note: `net_register_recv_reserved` drops `tx_space`/`stream_only` when `!with_net`.
        assert_eq!(valid, legal_flags);
        if valid {
            kani::cover!();
        } else {
            kani::cover!();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{
        IPC_REGISTER_BUFFER_MODE, SYS_RUSTOS_IPC_REGISTER_CALL, SYS_RUSTOS_IPC_REGISTER_REPLY,
        ipc_register_shape_valid,
    };

    #[test]
    fn compact_request_and_response_round_trip() {
        let req = NetdCompactRequest::poll_one(0x1122_3344_5566_7788, 0x001d, 16);
        let decoded = NetdCompactRequest::from_bytes(&req.to_bytes()).unwrap();
        assert_eq!(decoded, req);
        assert_eq!(decoded.version(), NETD_COMPACT_ABI_VERSION);
        assert_eq!(decoded.op(), NETD_COMPACT_OP_POLL_ONE);
        assert_eq!(decoded.budget_ms(), 16);
        assert_eq!(decoded.events(), 0x001d);
        assert_eq!(decoded.socket_token(), 0x1122_3344_5566_7788);

        let tx_req = NetdCompactRequest::udp_tx_slot(0x9988_7766, 7, 0x4040, 5000);
        let tx_decoded = NetdCompactRequest::from_bytes(&tx_req.to_bytes()).unwrap();
        assert_eq!(tx_decoded.op(), NETD_COMPACT_OP_UDP_TX_SLOT);
        assert_eq!(tx_decoded.budget_ms(), 5000);
        assert_eq!(tx_decoded.udp_tx_slot_and_flags(), (7, 0x4040));

        let resp = NetdCompactResponse::new(NETD_COMPACT_OP_POLL_ONE, 0, 0x0005, 42);
        let resp_decoded = NetdCompactResponse::from_bytes(&resp.to_bytes()).unwrap();
        assert_eq!(resp_decoded, resp);
        assert_eq!(resp_decoded.version(), NETD_COMPACT_ABI_VERSION);
        assert_eq!(resp_decoded.op(), NETD_COMPACT_OP_POLL_ONE);
        assert_eq!(resp_decoded.status(), 0);
        assert_eq!(resp_decoded.value(), 0x0005);
        assert_eq!(resp_decoded.detail(), 42);
    }

    #[test]
    fn net_register_recv_shape_is_closed_and_distinct_from_buffer_mode() {
        let unbounded = net_register_recv_reserved(true, false, false, None);
        let bounded = net_register_recv_reserved(true, true, false, Some(10));
        let try_once = net_register_recv_reserved(false, false, false, Some(0));
        assert!(ipc_register_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_RECV,
            0,
            0,
            0,
            0,
            unbounded
        ));
        assert!(ipc_register_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_REPLY_RECV,
            16,
            1,
            2,
            3,
            bounded
        ));
        assert!(ipc_register_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_RECV,
            0,
            0,
            0,
            0,
            try_once
        ));
        assert!(!ipc_register_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_CALL,
            16,
            1,
            2,
            0,
            unbounded
        ));
        assert!(!ipc_register_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_REPLY,
            16,
            1,
            2,
            0,
            unbounded
        ));
        assert!(!ipc_register_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_RECV,
            0,
            0,
            0,
            0,
            2
        ));
        assert!(ipc_register_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_RECV,
            0,
            0,
            0,
            0,
            IPC_REGISTER_BUFFER_MODE
        ));
        // Conflicting tx_space + stream_only or reserved bits must fail.
        assert!(!net_register_recv_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_RECV,
            0,
            0,
            0,
            0,
            IPC_REGISTER_NET_MODE | NET_REGISTER_RECV_WITH_NET | NET_REGISTER_RECV_WAIT_TX_SPACE | NET_REGISTER_RECV_WAIT_STREAM_TX_ONLY
        ));
        assert!(!net_register_recv_shape_valid(
            SYS_RUSTOS_IPC_REGISTER_RECV,
            0,
            0,
            0,
            0,
            u64::MAX
        ));
    }
}
