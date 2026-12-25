//! Networking (`netd`) IPC wire constants, batch framing, and socket-publication validators.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

pub const NETD_IPC_ABI_VERSION: u16 = 12;
pub const NETD_IPC_PAYLOAD_CAPACITY: usize = 32 * 1024;
/// Netd v12 pipelines final releases with preceding acknowledgements.
/// v11 added the opt-in stream RX ring handoff; v10 added exact batched
/// reference acknowledgements and authenticated kernel maintenance identities.
/// Only the header plus `payload_len` is sent; the unused tail of
/// the in-memory transport buffer is not copied through the kernel IPC path.
pub const NETD_IPC_REQUEST_HEADER_SIZE: usize =
    core::mem::size_of::<NetdIpcRequest>() - NETD_IPC_PAYLOAD_CAPACITY;
pub const NETD_IPC_RESPONSE_HEADER_SIZE: usize =
    core::mem::size_of::<NetdIpcResponse>() - NETD_IPC_PAYLOAD_CAPACITY;
/// Trusted netd sets this only when completing an event-driven local-socket
/// wait or a successful local-socket data transfer. The kernel may grant the
/// awakened caller one bounded cross-class turn to finish the causal chain.
pub const NETD_IPC_RESPONSE_FLAG_LATENCY_HANDOFF: u32 = 1 << 0;
/// A receive that already tried the fast path can accept a byte-free handoff
/// if netd attached its ring before the IPC request was handled.
pub const NETD_IPC_REQUEST_FLAG_RX_RING_HANDOFF: u32 = 1 << 0;
pub const NETD_IPC_RESPONSE_FLAG_RX_RING_HANDOFF: u32 = 1 << 1;
/// Query readiness without waiting. This is the compatible default for the
/// previously reserved `NetdIpcRequest::arg2` field on socket-poll requests.
pub const NETD_POLL_MODE_QUERY: u64 = 0;
/// Wait for a readiness transition inside netd. The wait is internally
/// bounded and may return EAGAIN so the kernel can revalidate the descriptor.
pub const NETD_POLL_MODE_WAIT: u64 = 1;
/// One `NETD_IPC_OP_POLL_BATCH` request entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdPollQueryWire {
    pub socket_token: u64,
    /// `POLL*` bits the caller wants evaluated (`POLLERR`/`POLLHUP` are always
    /// reported).
    pub events: u32,
    pub reserved0: u32,
}

/// One `NETD_IPC_OP_POLL_BATCH` reply entry. `generation` is the socket's own
/// readiness generation (never zero when `status == 0`); it only advances when
/// that socket's readiness may have changed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdPollResultWire {
    pub generation: u64,
    pub revents: u32,
    /// `0` or a positive errno for this socket only.
    pub status: i32,
}
pub const NETD_SENDMSG_PAYLOAD_HEADER_SIZE: usize = 16;
pub const NETD_RECVMSG_PAYLOAD_HEADER_SIZE: usize = 16;
pub const NET_BROKER_OP_PACKET_STATUS: u16 = 0x8001;
/// Queue a batch of Ethernet frames for the DVM relay. `arg0` is a user buffer
/// of `arg1` bytes holding `arg2` records (`NET_BROKER_BATCH_RECORD_HEADER`-byte
/// little-endian length, then the frame, padded to 4 bytes). The kernel
/// validates every frame, publishes the accepted prefix with one producer store
/// and rings the doorbell once. Returns the number of frames accepted; a full
/// ring accepts a prefix, or none (`EAGAIN`).
pub const NET_BROKER_OP_PACKET_TX_BATCH: u16 = 0x8002;
/// Dequeue up to `arg2` validated frames into the user buffer `arg0` of `arg1`
/// bytes, in the record format of `NET_BROKER_OP_PACKET_TX_BATCH`. Returns
/// `bytes_used << 32 | frame_count`; `EAGAIN` when the ring is empty. A frame
/// that fails validation is consumed and dropped, never delivered.
pub const NET_BROKER_OP_PACKET_RX_BATCH: u16 = 0x8003;
/// Bytes of the little-endian length that starts every batch record.
pub const NET_BROKER_BATCH_RECORD_HEADER: usize = 4;
/// Most frames one batch call may carry.
pub const NET_BROKER_BATCH_MAX_FRAMES: usize = 256;
/// Bytes one record occupies in a batch buffer: header plus the frame padded
/// to a 4-byte boundary, so every record starts 4-byte aligned.
pub const fn net_broker_batch_record_len(frame_len: usize) -> usize {
    NET_BROKER_BATCH_RECORD_HEADER + ((frame_len + 3) & !3)
}
/// Parses the batch record starting at `offset`: the frame's byte range and the
/// offset of the next record. `None` for a truncated record, a zero or oversized
/// frame, or a record that leaves `buf`.
pub fn net_broker_batch_frame(buf: &[u8], offset: usize) -> Option<(core::ops::Range<usize>, usize)> {
    let header_end = offset.checked_add(NET_BROKER_BATCH_RECORD_HEADER)?;
    let len = u32::from_le_bytes(buf.get(offset..header_end)?.try_into().ok()?) as usize;
    if len == 0 || len > NET_BROKER_PACKET_MTU {
        return None;
    }
    let frame_end = header_end.checked_add(len)?;
    let next = offset.checked_add(net_broker_batch_record_len(len))?;
    (frame_end <= buf.len() && next <= buf.len()).then_some((header_end..frame_end, next))
}
/// Batch buffer size that always holds `NET_BROKER_BATCH_MAX_FRAMES` frames.
pub const NET_BROKER_BATCH_BUFFER_BYTES: usize =
    NET_BROKER_BATCH_MAX_FRAMES * net_broker_batch_record_len(NET_BROKER_PACKET_MTU);
/// Grant or revoke the kernel-enforced generation lease for the bounded DVM
/// Ethernet aperture. Only netd's service capability may invoke these broker
/// operations; the lifecycle policy that chooses a generation stays in netd.
pub const NET_BROKER_OP_PACKET_LEASE_GRANT: u16 = 0x8004;
pub const NET_BROKER_OP_PACKET_LEASE_REVOKE: u16 = 0x8005;
pub const NET_BROKER_OP_PACKET_LEASE_RESET: u16 = 0x8006;
// 0x8007 was the standalone packet wait; do not reuse its wire number.
/// Declare how the attachment signals receive progress (all arguments zero).
/// Returns `NET_BROKER_PACKET_RX_MODE_*`; `NoDevice` while no aperture exists.
pub const NET_BROKER_OP_PACKET_RX_MODE: u16 = 0x8008;
/// Query DVM TX offload capabilities (all arguments zero).
/// Returns a bitmask of `NET_BROKER_TX_CAP_*`.
pub const NET_BROKER_OP_PACKET_TX_CAPS: u16 = 0x8009;
/// Read the L0-only session observation independently of inputd. All args
/// zero; zero result when no versioned observation exists. This is not a
/// transport lease, an egress fence, or a proof of packet completion.
pub const NET_BROKER_OP_PACKET_HOST_SESSION: u16 = 0x800a;
pub const NET_BROKER_TX_CAP_GSO_TCPV4: u64 = 1 << 0;
/// Bit 31 of the batch record length word marks a TX GSO superpacket record:
/// `[len | NET_BROKER_BATCH_FLAG_GSO: u32][NetBrokerTxGsoHeader][frame][0..3 pad]`.
pub const NET_BROKER_BATCH_FLAG_GSO: u32 = 1 << 31;
pub const NET_BROKER_PACKET_GSO_MAX_BYTES: usize = 65_536;
pub const NET_BROKER_TX_GSO_HEADER_BYTES: usize = 12;
pub const NET_BROKER_TX_GSO_FLAG_TCPV4: u16 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetBrokerTxGsoHeader {
    pub gso_size: u16,
    pub hdr_len: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
    pub flags: u16,
    pub reserved: u16,
}

const _: () = assert!(size_of::<NetBrokerTxGsoHeader>() == NET_BROKER_TX_GSO_HEADER_BYTES);

impl NetBrokerTxGsoHeader {
    pub fn encode(self) -> [u8; NET_BROKER_TX_GSO_HEADER_BYTES] {
        let mut bytes = [0_u8; NET_BROKER_TX_GSO_HEADER_BYTES];
        bytes[0..2].copy_from_slice(&self.gso_size.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        bytes[4..6].copy_from_slice(&self.csum_start.to_le_bytes());
        bytes[6..8].copy_from_slice(&self.csum_offset.to_le_bytes());
        bytes[8..10].copy_from_slice(&self.flags.to_le_bytes());
        bytes[10..12].copy_from_slice(&self.reserved.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8; NET_BROKER_TX_GSO_HEADER_BYTES]) -> Self {
        Self {
            gso_size: u16::from_le_bytes([bytes[0], bytes[1]]),
            hdr_len: u16::from_le_bytes([bytes[2], bytes[3]]),
            csum_start: u16::from_le_bytes([bytes[4], bytes[5]]),
            csum_offset: u16::from_le_bytes([bytes[6], bytes[7]]),
            flags: u16::from_le_bytes([bytes[8], bytes[9]]),
            reserved: u16::from_le_bytes([bytes[10], bytes[11]]),
        }
    }
}

pub const fn net_broker_tx_gso_record_len(frame_len: usize) -> usize {
    NET_BROKER_BATCH_RECORD_HEADER + NET_BROKER_TX_GSO_HEADER_BYTES + ((frame_len + 3) & !3)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetBrokerTxRecord {
    Frame(core::ops::Range<usize>),
    Gso {
        header: NetBrokerTxGsoHeader,
        frame: core::ops::Range<usize>,
    },
}

/// Parses either a standard frame record or a GSO superpacket record starting
/// at `offset` in a TX batch buffer.
pub fn net_broker_tx_batch_record(
    buf: &[u8],
    offset: usize,
) -> Option<(NetBrokerTxRecord, usize)> {
    let header_end = offset.checked_add(NET_BROKER_BATCH_RECORD_HEADER)?;
    let raw_len = u32::from_le_bytes(buf.get(offset..header_end)?.try_into().ok()?);
    if raw_len & NET_BROKER_BATCH_FLAG_GSO == 0 {
        let len = raw_len as usize;
        if len == 0 || len > NET_BROKER_PACKET_MTU {
            return None;
        }
        let frame_end = header_end.checked_add(len)?;
        let next = offset.checked_add(net_broker_batch_record_len(len))?;
        return (frame_end <= buf.len() && next <= buf.len())
            .then_some((NetBrokerTxRecord::Frame(header_end..frame_end), next));
    }
    let len = (raw_len & !NET_BROKER_BATCH_FLAG_GSO) as usize;
    if len == 0 || len > NET_BROKER_PACKET_GSO_MAX_BYTES {
        return None;
    }
    let gso_end = header_end.checked_add(NET_BROKER_TX_GSO_HEADER_BYTES)?;
    let gso_bytes: &[u8; NET_BROKER_TX_GSO_HEADER_BYTES] =
        buf.get(header_end..gso_end)?.try_into().ok()?;
    let header = NetBrokerTxGsoHeader::decode(gso_bytes);
    let frame_end = gso_end.checked_add(len)?;
    let next = offset.checked_add(net_broker_tx_gso_record_len(len))?;
    (frame_end <= buf.len() && next <= buf.len())
        .then_some((NetBrokerTxRecord::Gso { header, frame: gso_end..frame_end }, next))
}
/// Valid single-vector MSI-X and doorbell relay; bounded netd receive can opt in.
pub const NET_BROKER_PACKET_RX_MODE_DOORBELL: u64 = 1;
/// No receive interrupt: only a declared bounded polling cadence can drain RX.
pub const NET_BROKER_PACKET_RX_MODE_POLLING_ONLY: u64 = 2;
/// Prepare initial socket descriptors attached to the current netd reply.
/// This is deliberately a prepare operation: it never installs an fd into the
/// target process before that caller accepts the exact reply capability.
pub const NET_BROKER_OP_PREPARE_SOCKET_PUBLICATION: u16 = 0x8011;
/// Shared-memory TCP stream ring constants and broker operations.
/// Each active stream slot maps a sealed memfd of `STREAM_RING_REGION_BYTES`:
/// page 0 holds `StreamRingHeader`, followed by `STREAM_RING_RX_BYTES` and
/// `STREAM_RING_TX_BYTES`.
pub const NET_BROKER_OP_STREAM_SLOT_MAP: u16 = 0x8015;
pub const NET_BROKER_OP_STREAM_ATTACH: u16 = 0x8016;
pub const NET_BROKER_OP_STREAM_DETACH: u16 = 0x8017;
pub const NET_BROKER_OP_STREAM_WAKE: u16 = 0x8018;
/// Fuses two attached stream slots of one local TCP connection (`arg0` slot A,
/// `arg1` token A, `arg2` slot B, `arg3` token B). Ring 0 then moves A's TX
/// bytes into B's RX ring and B's into A's; netd neither drains nor fills them.
/// Refused with `EBUSY` unless both TX rings are empty, no copy is in flight and
/// no terminal flag is set. See `stream_fuse`.
pub const NET_BROKER_OP_STREAM_FUSE: u16 = 0x801a;
/// Unfuses the pair (same arguments as FUSE). Returns once no Ring 0 transfer
/// can still advance either end's cursors; `DETACH` refuses a fused slot.
pub const NET_BROKER_OP_STREAM_UNFUSE: u16 = 0x801b;
/// Separate bounded UDP RX/TX datagram arena. Slots never alias TCP byte rings.
pub const NET_BROKER_OP_UDP_RX_MAP: u16 = 0x801c;
pub const NET_BROKER_OP_UDP_RX_ATTACH: u16 = 0x801d;
pub const NET_BROKER_OP_UDP_RX_CONTROL: u16 = 0x801e;
pub const NET_BROKER_OP_UDP_LOCAL_ROUTE: u16 = 0x8021;
/// Installs netd's exact-epoch, size-sealed immediate epoll levels.
pub const NET_BROKER_OP_READINESS_MAP: u16 = 0x8022;
/// Installs netd's size-sealed exact-epoch socket option projection.
pub const NET_BROKER_OP_SOCKET_OPTIONS_MAP: u16 = 0x8023;
/// Prepare an unbound TCP/UDP socket and publish its initial waitset
/// generation in the same broker turn. The normal version-2 descriptor
/// request is in arg0 and arg1 holds the nonzero initial generation.
pub const NET_BROKER_OP_PREPARE_SOCKET_SEEDED: u16 = 0x8024;
/// Charge one netd socket session directly to `args.process_id`'s live Job.
/// Caller must hold `ServiceCapability::NetPolicy` and be the live
/// `IPC_SERVICE_NETD` owner. `arg0` is the nonzero socket token; `arg1..=arg5`
/// must be zero. Returns the kernel-issued monotonic charge nonce.
pub const NET_BROKER_OP_JOB_SESSION_CHARGE: u16 = 0x8025;
/// Release one netd socket session previously charged by this exact provider
/// incarnation. `args.process_id` must equal the calling netd PID; `arg0` is
/// the nonzero charge nonce returned by `NET_BROKER_OP_JOB_SESSION_CHARGE`;
/// `arg1` is an optional expected `JobId` raw (0 means any); `arg2..=arg5`
/// must be zero. Returns 1 if refunded, 0 if already absent.
pub const NET_BROKER_OP_JOB_SESSION_RELEASE: u16 = 0x8026;
/// Fused `JOB_SESSION_CHARGE` + `PREPARE_SOCKET_PUBLICATION`/`SEEDED`:
/// `arg0` points to `NetBrokerPrepareSocketPublication`, `arg1` is the optional
/// nonzero initial waitset generation (0 means unseeded), `arg2..=arg5` must
/// be zero. Charges `args.process_id`'s live Job, reserves custody, binds the
/// descriptor to the reply capability, rolls back charge on any failure, and
/// returns the monotonic charge nonce.
pub const NET_BROKER_OP_PREPARE_SOCKET_CHARGED: u16 = 0x8027;
/// Fused `UDP_RX_ATTACH` + `UDP_LOCAL_ROUTE`: `arg0 = idx`, `arg1 = token`,
/// `arg2 = rx_flags`, `arg3 = notify_endpoint`, `arg4 = &UdpLocalRouteWire`,
/// `arg5 = tx_flags`. Attaches the slot and publishes its local route atomically.
pub const NET_BROKER_OP_UDP_RX_ATTACH_AND_ROUTE: u16 = 0x8028;
/// Registers `netd`'s sealed `netd_close_ring::REGION_BYTES` memfd (`arg0 = fd`,
/// `arg1 = notify_endpoint`, `arg2..=arg5 = 0`) bound to exact `(netd_pid, epoch)`.
pub const NET_BROKER_OP_CLOSE_RING_MAP: u16 = 0x8029;
/// Doorbell `netd -> kernel` after publishing `CQ` completions while
/// `kernel_waiter_armed != 0` (`arg0..=arg5 = 0`).
pub const NET_BROKER_OP_CLOSE_RING_WAKE: u16 = 0x802a;
pub const UDP_RX_FREEZE: u64 = 0;
pub const UDP_RX_THAW: u64 = 1;
pub const UDP_RX_RETIRE: u64 = 2;
pub const UDP_TX_PAUSE: u64 = 3;
pub const UDP_TX_RESUME: u64 = 4;
pub const UDP_RX_LOCAL_ON: u64 = 5;
pub const UDP_RX_LOCAL_OFF: u64 = 6;

pub const UDP_LOCAL_FLAG_LOOPBACK: u8 = 1 << 0;
pub const UDP_LOCAL_FLAG_WILDCARD: u8 = 1 << 1;
pub const UDP_LOCAL_FLAG_HAS_PEER: u8 = 1 << 2;
pub const UDP_LOCAL_FLAG_RX_FUSED: u8 = 1 << 3;
pub const UDP_LOCAL_FLAG_IPV6_ONLY: u8 = 1 << 4;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpLocalRouteWire {
    pub local_port: u16,
    pub peer_port: u16,
    pub family: u8,
    pub flags: u8,
    pub reserved: [u8; 2],
    pub local_ip: [u8; 16],
    pub peer_ip: [u8; 16],
}
const _: () = assert!(core::mem::size_of::<UdpLocalRouteWire>() == 40);
/// Registers a pinned sealed memfd of `NET_BROKER_BATCH_REGION_BYTES` for
/// direct-map RX/TX packet batch copies (`arg0 = fd`, remaining args zero).
/// Subsequent `NET_BROKER_OP_PACKET_RX_BATCH`/`TX_BATCH` calls with `arg0 == 0`
/// target `NET_BROKER_BATCH_RX_OFFSET` and `NET_BROKER_BATCH_TX_OFFSET`.
pub const NET_BROKER_OP_PACKET_BATCH_MAP: u16 = 0x8019;
pub const NET_BROKER_BATCH_HALF_BYTES: usize =
    (NET_BROKER_BATCH_BUFFER_BYTES + 4095) & !4095;
pub const NET_BROKER_BATCH_REGION_BYTES: usize = 2 * NET_BROKER_BATCH_HALF_BYTES;
pub const NET_BROKER_BATCH_RX_OFFSET: usize = 0;
pub const NET_BROKER_BATCH_TX_OFFSET: usize = NET_BROKER_BATCH_HALF_BYTES;
pub const NET_STREAM_DETACH_RETIRE: u64 = 0;
pub const NET_STREAM_DETACH_PAUSE_TX: u64 = 1;
pub const NET_STREAM_DETACH_RESUME_TX: u64 = 2;
pub const NET_STREAM_DETACH_PAUSE_RX: u64 = 3;
pub const NET_STREAM_DETACH_RESUME_RX: u64 = 4;
pub const STREAM_RING_SLOTS: usize = 64;
pub const STREAM_RING_HEADER_BYTES: usize = 4096;
pub const STREAM_RING_RX_BYTES: usize = 512 * 1024;
pub const STREAM_RING_TX_BYTES: usize = 512 * 1024;
pub const STREAM_RING_REGION_BYTES: usize =
    STREAM_RING_HEADER_BYTES + STREAM_RING_RX_BYTES + STREAM_RING_TX_BYTES;
pub const STREAM_RING_PAGES: usize = STREAM_RING_REGION_BYTES / 4096;
pub const STREAM_RX_FLAG_EOF: u32 = 1 << 0;
pub const STREAM_RX_FLAG_RESET: u32 = 1 << 1;
pub const STREAM_RX_FLAG_RETIRED: u32 = 1 << 2;
pub const STREAM_TX_FLAG_CLOSED: u32 = 1 << 0;
pub const STREAM_TX_FLAG_RESET: u32 = 1 << 1;
pub const STREAM_TX_FLAG_RETIRED: u32 = 1 << 2;

#[repr(C)]
pub struct StreamRingHeader {
    pub rx_head: core::sync::atomic::AtomicU32,
    pub rx_flags: core::sync::atomic::AtomicU32,
    pub rx_space_armed: core::sync::atomic::AtomicU32,
    _pad0: [u32; 13],
    pub rx_tail: core::sync::atomic::AtomicU32,
    pub rx_wait_armed: core::sync::atomic::AtomicU32,
    _pad1: [u32; 14],
    pub tx_head: core::sync::atomic::AtomicU32,
    pub tx_wait_armed: core::sync::atomic::AtomicU32,
    _pad2: [u32; 14],
    pub tx_tail: core::sync::atomic::AtomicU32,
    pub tx_flags: core::sync::atomic::AtomicU32,
    pub tx_work_armed: core::sync::atomic::AtomicU32,
    _pad3: [u32; 13],
}

const _: () = assert!(core::mem::size_of::<StreamRingHeader>() == 256);
pub const NET_BROKER_SOCKET_PUBLICATION_VERSION: u16 = 2;
/// Kernel-only acknowledgement that retires one completed replay-safe
/// dup/close operation from netd's bounded reconciliation table.
pub const NETD_IPC_OP_REF_ACK: u16 = 0x8004;
/// inputd-to-netd authenticated DVM lifecycle notification. `arg0` is the
/// non-zero transport epoch and `arg1` is one of `NETD_DVM_SESSION_*`.
pub const NETD_IPC_OP_DVM_SESSION: u16 = 0x8005;
/// Batched socket readiness. The payload is `n` `NetdPollQueryWire` entries
/// (`1 <= n <= NETD_POLL_BATCH_MAX`); the reply payload is `n`
/// `NetdPollResultWire` entries in the same order. One entry failing (for
/// example `EBADF`) is reported in that entry's `status`, not as the reply's.
pub const NETD_IPC_OP_POLL_BATCH: u16 = 0x8006;
pub const NETD_POLL_BATCH_MAX: usize = WAITSET_MAX_INTERESTS;
/// Retire up to 32 exact completed reference operations in one IPC. `arg0`
/// equals the number of `NetdRefAckWire` payload entries; the reply has one
/// positive errno (or zero) as a little-endian i32 per entry in the same order.
/// Unknown identities acknowledge successfully; an alias or incomplete result
/// affects only that entry and does not prevent progress of its neighbours.
pub const NETD_IPC_OP_REF_ACK_BATCH: u16 = 0x8007;
pub const NETD_REF_ACK_BATCH_MAX: usize = 32;

/// Kernel-only maintenance turn. `arg0` counts all NetdRefAckWire keys;
/// `arg1` counts the ACK prefix for previously confirmed CLOSEs. The suffix
/// requests new/retried CLOSEs. All keys have one nonzero provider epoch,
/// distinct operations and tokens. Reply: `value=arg0` and one little-endian
/// i32 errno per key in order. No operation is acknowledged by its own turn.
pub const NETD_IPC_OP_REF_MAINTENANCE: u16 = 0x8008;
pub const NETD_REF_CLOSE_MAX: usize = 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetdRefAckWire {
    pub operation_hi: u64,
    pub operation_lo: u64,
    pub socket_token: u64,
    pub op: u16,
    pub reserved0: u16,
    pub reserved1: u32,
}
const _: () = assert!(size_of::<NetdRefAckWire>() == 32);
const _: () = assert!(size_of::<NetdPollQueryWire>() == 16 && size_of::<NetdPollResultWire>() == 16);
const _: () = assert!(size_of::<WaitSetClaimWire>() == 32 && size_of::<WaitSetSnapshotWire>() == 64);
pub const NETD_DVM_SESSION_GRANT: u64 = 1;
pub const NETD_DVM_SESSION_REVOKE: u64 = 2;
pub const NET_BROKER_PACKET_MTU: usize = 1514;
/// No validated DVM Ethernet aperture is currently mapped.
pub const NET_BROKER_PACKET_STATUS_UNAVAILABLE: u64 = 0;
/// A validated aperture exists, but L0 has not authenticated a live control
/// epoch. Packet operations remain fail-closed until it becomes active.
pub const NET_BROKER_PACKET_STATUS_AWAITING_AUTHENTICATED_CONTROL: u64 = 1;
/// Both a validated aperture and its L0-authenticated control epoch are live.
pub const NET_BROKER_PACKET_STATUS_ACTIVE: u64 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosNetBrokerArgs {
    pub process_id: u64,
    pub op: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
}

/// Versioned, address-free payload for
/// [`NET_BROKER_OP_PREPARE_SOCKET_PUBLICATION`].
///
/// `reply_cap` is the exact live endpoint reply received by netd, while
/// `caller_pid` is the process that will take the descriptor.  The outer
/// broker record names the same caller and points to this record through
/// `arg0`; all remaining outer arguments stay zero.  This prevents a service
/// from publishing a socket into an arbitrary process or from reusing a
/// reply capability for a different caller.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetBrokerPrepareSocketPublication {
    pub version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub reply_cap: u64,
    pub caller_pid: u64,
    pub socket_token: u64,
    pub domain: u64,
    pub socket_type: u64,
    pub protocol: u64,
    pub reserved2: u64,
    pub reserved3: u64,
    pub operation: u64,
    pub reserved4: u64,
    pub reserved5: u64,
}

// These are the fixed x86_64 Linux socket ABI values carried by this wire.
// `syscall` is also compiled without the optional Linux state module, so keep
// the shape predicate available there and verify the values against that
// module whenever the compatibility feature is selected.
pub(super) const NET_BROKER_PUBLICATION_AF_INET: u64 = 2;
pub(super) const NET_BROKER_PUBLICATION_AF_INET6: u64 = 10;
pub(super) const NET_BROKER_PUBLICATION_SOCK_STREAM: u64 = 1;
pub(super) const NET_BROKER_PUBLICATION_SOCK_DGRAM: u64 = 2;
/// `AF_NETLINK`/`SOCK_RAW` or `SOCK_DGRAM`: published sockets that netd owns in Ring3.
pub const NET_BROKER_PUBLICATION_AF_NETLINK: u64 = 16;
pub const NET_BROKER_PUBLICATION_SOCK_RAW: u64 = 3;
const NET_BROKER_PUBLICATION_SOCK_TYPE_MASK: u64 = 0xf;
pub(super) const NET_BROKER_PUBLICATION_SOCK_NONBLOCK: u64 = 0o4000;
pub(super) const NET_BROKER_PUBLICATION_SOCK_CLOEXEC: u64 = 0o2000000;
pub(super) const NET_BROKER_PUBLICATION_ALLOWED_SOCKET_FLAGS: u64 =
    NET_BROKER_PUBLICATION_SOCK_NONBLOCK | NET_BROKER_PUBLICATION_SOCK_CLOEXEC;

#[cfg(feature = "linux-compat-state")]
const _: () = {
    assert!(NET_BROKER_PUBLICATION_AF_INET == crate::linux::AF_INET);
    assert!(NET_BROKER_PUBLICATION_AF_INET6 == crate::linux::AF_INET6);
    assert!(NET_BROKER_PUBLICATION_SOCK_STREAM == crate::linux::SOCK_STREAM);
    assert!(NET_BROKER_PUBLICATION_SOCK_DGRAM == crate::linux::SOCK_DGRAM);
    assert!(NET_BROKER_PUBLICATION_SOCK_TYPE_MASK == crate::linux::SOCK_TYPE_MASK);
    assert!(NET_BROKER_PUBLICATION_SOCK_NONBLOCK == crate::linux::SOCK_NONBLOCK);
    assert!(NET_BROKER_PUBLICATION_SOCK_CLOEXEC == crate::linux::SOCK_CLOEXEC);
};

/// Closed, non-raw IPv4/IPv6 socket envelope shared by publication and handle admission.
/// Datagram ICMP permits echo only; netd enforces the packet policy in Ring3.
pub const fn net_broker_inet_socket_shape_valid(domain: u64, socket_type: u64, protocol: u64) -> bool {
    let base_type = socket_type & NET_BROKER_PUBLICATION_SOCK_TYPE_MASK;
    (domain == NET_BROKER_PUBLICATION_AF_INET || domain == NET_BROKER_PUBLICATION_AF_INET6)
        && socket_type & !(NET_BROKER_PUBLICATION_SOCK_TYPE_MASK | NET_BROKER_PUBLICATION_ALLOWED_SOCKET_FLAGS) == 0
        && match base_type {
            NET_BROKER_PUBLICATION_SOCK_STREAM => protocol == 0 || protocol == 6,
            NET_BROKER_PUBLICATION_SOCK_DGRAM => protocol == 0 || protocol == 17 || protocol == 1,
            _ => false,
        }
}

/// `AF_NETLINK` `NETLINK_ROUTE` (protocol 0) or `NETLINK_KOBJECT_UEVENT` (protocol 15) over
/// `SOCK_RAW` or `SOCK_DGRAM`. Other netlink families are refused with `EPROTONOSUPPORT` by netd.
pub const fn net_broker_netlink_socket_shape_valid(domain:u64, socket_type:u64, protocol:u64)->bool {
    domain == NET_BROKER_PUBLICATION_AF_NETLINK
        && (protocol == 0 || protocol == 15)
        && match socket_type & NET_BROKER_PUBLICATION_SOCK_TYPE_MASK {
            NET_BROKER_PUBLICATION_SOCK_RAW | NET_BROKER_PUBLICATION_SOCK_DGRAM => true,
            _ => false,
        }
        && socket_type & !NET_BROKER_PUBLICATION_SOCK_TYPE_MASK & !NET_BROKER_PUBLICATION_ALLOWED_SOCKET_FLAGS == 0
}

/// Intrinsic shape of one reply-bound socket publication.
/// The broker separately binds caller identity and the exact live reply owner.
pub const fn net_broker_socket_publication_shape_valid(
    publication: &NetBrokerPrepareSocketPublication,
) -> bool {
    publication.version == NET_BROKER_SOCKET_PUBLICATION_VERSION
        && publication.reserved0 == 0
        && publication.reserved1 == 0
        && publication.reserved2 == 0
        && publication.reserved3 == 0
        && publication.reserved4 == 0
        && publication.reserved5 == 0
        && publication.reply_cap != 0
        && publication.caller_pid != 0
        && publication.socket_token != 0
        && publication.operation == SYSCALL_OFFLOAD_OP_LINUX_SOCKET as u64
        && (net_broker_inet_socket_shape_valid(publication.domain, publication.socket_type, publication.protocol)
            || net_broker_netlink_socket_shape_valid(publication.domain, publication.socket_type, publication.protocol))
}

/// Additional shape of the seeded prepare operation. The base reply-bound
/// descriptor shape and live authority must also be checked separately.
pub const fn net_broker_socket_seed_valid(
    publication: &NetBrokerPrepareSocketPublication, generation: u64,
) -> bool {
    generation != 0 && generation >> 63 == 0
        && net_broker_inet_socket_shape_valid(
            publication.domain, publication.socket_type, publication.protocol)
        && publication.protocol != 1 // ICMP remains on the legacy path.
}

#[cfg(kani)]
mod net_broker_socket_publication_verification {
    use super::*;
    fn arbitrary_publication()->NetBrokerPrepareSocketPublication {
        NetBrokerPrepareSocketPublication {
            version:kani::any(), reserved0:kani::any(), reserved1:kani::any(),
            reply_cap:kani::any(), caller_pid:kani::any(), socket_token:kani::any(),
            domain:kani::any(), socket_type:kani::any(), protocol:kani::any(),
            reserved2:kani::any(), reserved3:kani::any(), operation:kani::any(),
            reserved4:kani::any(), reserved5:kani::any(),
        }
    }
    #[kani::proof]
    fn accepted_socket_publication_has_every_exact_intrinsic_property() {
        let p=arbitrary_publication();
        let accepted=net_broker_socket_publication_shape_valid(&p);
        kani::cover!(accepted);
        if accepted {
            assert_eq!(p.version,NET_BROKER_SOCKET_PUBLICATION_VERSION);
            assert_eq!((p.reserved0,p.reserved1,p.reserved2,p.reserved3,p.reserved4,p.reserved5),(0,0,0,0,0,0));
            assert!(p.reply_cap!=0 && p.caller_pid!=0 && p.socket_token!=0);
            assert_eq!(p.operation, SYSCALL_OFFLOAD_OP_LINUX_SOCKET as u64);
            assert!(net_broker_inet_socket_shape_valid(p.domain,p.socket_type,p.protocol)
                || net_broker_netlink_socket_shape_valid(p.domain,p.socket_type,p.protocol));
        }
    }
    #[kani::proof]
    fn malformed_socket_publication_intrinsic_field_is_rejected() {
        let p=arbitrary_publication();
        let malformed=p.version!=NET_BROKER_SOCKET_PUBLICATION_VERSION
            || p.reserved0!=0 || p.reserved1!=0 || p.reserved2!=0 || p.reserved3!=0
            || p.reserved4!=0 || p.reserved5!=0
            || p.reply_cap==0 || p.caller_pid==0 || p.socket_token==0
            || !(net_broker_inet_socket_shape_valid(p.domain,p.socket_type,p.protocol)
                || net_broker_netlink_socket_shape_valid(p.domain,p.socket_type,p.protocol))
            || p.operation!=SYSCALL_OFFLOAD_OP_LINUX_SOCKET as u64;
        kani::assume(malformed);
        kani::cover!(p.version != NET_BROKER_SOCKET_PUBLICATION_VERSION);
        kani::cover!(p.version == NET_BROKER_SOCKET_PUBLICATION_VERSION && p.socket_token == 0);
        assert!(!net_broker_socket_publication_shape_valid(&p));
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetdIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub payload_len: u32,
    pub reserved1: u32,
    pub pid: u64,
    pub tid: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
    pub operation_hi: u64,
    pub operation_lo: u64,
    /// Caller-owned absolute `CLOCK_MONOTONIC` deadline in nanoseconds.
    /// Zero is reserved for an uninitialized request and is rejected by netd.
    pub deadline_ns: u64,
    pub socket_token: u64,
    pub status_flags: u64,
    pub payload: [u8; NETD_IPC_PAYLOAD_CAPACITY],
}

impl Default for NetdIpcRequest {
    fn default() -> Self {
        Self {
            version: 0,
            op: 0,
            flags: 0,
            payload_len: 0,
            reserved1: 0,
            pid: 0,
            tid: 0,
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
            operation_hi: 0,
            operation_lo: 0,
            deadline_ns: 0,
            socket_token: 0,
            status_flags: 0,
            payload: [0; NETD_IPC_PAYLOAD_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetdIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub reserved0: u32,
    pub reserved2: u32,
    pub value: u64,
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; NETD_IPC_PAYLOAD_CAPACITY],
}

impl Default for NetdIpcResponse {
    fn default() -> Self {
        Self {
            version: 0,
            op: 0,
            status: 0,
            reserved0: 0,
            reserved2: 0,
            value: 0,
            payload_len: 0,
            reserved1: 0,
            payload: [0; NETD_IPC_PAYLOAD_CAPACITY],
        }
    }
}

