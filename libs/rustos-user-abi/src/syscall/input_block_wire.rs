//! Input, lifecycle-drain, block-broker, and early-system-broker wire structures.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputStatsWire {
    pub pointer_packet_submits: u64,
    pub read_calls: u64,
    pub read_events: u64,
    pub lock_active: u64,
    pub lock_last_seq: u64,
    pub queued: u64,
    pub dropped_discrete: u64,
    pub dropped_lossy: u64,
    pub flags: u32,
    pub reserved0: u32,
    /// inputd-owned monotonic generation of its policy queue readiness.
    /// Consumers must recheck `queued` after arming a wait token; this value
    /// is never itself treated as proof that an event remains consumable.
    pub readiness_generation: u64,
}

pub const INPUT_STATS_FLAG_PENDING_COALESCED: u32 = 1 << 0;
pub const INPUT_STATS_FLAG_PENDING_POINTER_POSITION: u32 = 1 << 1;
/// Version 5 makes the MSI-X-woken inputd worker the sole transport consumer.
/// Client STATS/READ operations observe only the service-owned policy queue
/// and can no longer advance the DVM ring. The kernel broker transfers only
/// fixed, generation-stamped transport records. Mixed images fail closed at
/// the broker version gate.
pub const INPUTD_IPC_ABI_VERSION: u16 = 7;
pub const INPUTD_IPC_OP_PING: u16 = 1;
pub const INPUTD_IPC_OP_STATS: u16 = 2;
// Operation 3 (AUTHORIZE_READ) was retired in v6. READ is one transaction.
/// Retired in ABI v5; stale requests receive `EINVAL`.
pub const INPUTD_IPC_OP_DRAIN_INGEST: u16 = 4;
pub const INPUTD_IPC_OP_READ: u16 = 5;
// Operation 6 (SET_POINTER_SURFACE) is retired; display geometry belongs to the compositor.
pub const INPUTD_ACCESS_NATIVE: u16 = 1;
pub const INPUTD_ACCESS_EVDEV: u16 = 2;
pub const INPUTD_READ_PAYLOAD_CAPACITY: usize = 32 * 1024;
pub const INPUTD_INGEST_MAX_EVENTS: usize = 256;
pub const INPUTD_DVM_RECORD_BYTES: usize = 32;
pub const INPUTD_DVM_RECORD_FLAG_RESET: u32 = 1 << 0;
pub const INPUTD_READ_FLAG_NONBLOCK: u32 = 1 << 0;
pub const INPUTD_INGRESS_KIND_POINTER_PACKET: u16 = 2;
pub const INPUTD_INGRESS_KIND_POINTER_POSITION: u16 = 3;
/// Linux evdev key transition normalized by an authenticated driver domain.
/// `keyboard.code` is a Linux `KEY_*` value and `keyboard.action` uses the
/// RustOS pressed/released/repeated action constants.
pub const INPUTD_INGRESS_KIND_DVM_LINUX_KEY: u16 = 10;
pub const INPUTD_INGRESS_FLAG_RESET_STATE: u32 = 1 << 0;
/// The ingress packet was normalized by the authenticated Linux driver-domain
/// relay. `inputd` accepts only this authenticated DVM provenance.
pub const INPUTD_INGRESS_FLAG_DVM_SOURCE: u32 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputStatsBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub out_stats_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputKeyboardEventWire {
    pub action: u16,
    pub reserved0: u16,
    pub code: u32,
    pub modifiers: u32,
    pub text: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputPointerPacketWire {
    pub buttons: u8,
    pub reserved0: [u8; 3],
    pub dx: i16,
    pub dy: i16,
    pub wheel_vertical: i16,
    pub wheel_horizontal: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputPointerPositionWire {
    pub buttons: u8,
    pub reserved0: [u8; 3],
    pub x: i32,
    pub y: i32,
    pub wheel_vertical: i16,
    pub wheel_horizontal: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputIngressWire {
    pub kind: u16,
    pub access: u16,
    pub flags: u32,
    pub keyboard: InputKeyboardEventWire,
    pub pointer_packet: InputPointerPacketWire,
    pub pointer_position: InputPointerPositionWire,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputDvmRecordWire {
    /// Kernel-observed generation of the fixed shared-memory transport.
    pub transport_generation: u64,
    pub flags: u32,
    pub len: u16,
    pub reserved0: u16,
    pub bytes: [u8; INPUTD_DVM_RECORD_BYTES],
}

impl Default for InputDvmRecordWire {
    fn default() -> Self {
        Self {
            transport_generation: 0,
            flags: 0,
            len: 0,
            reserved0: 0,
            bytes: [0; INPUTD_DVM_RECORD_BYTES],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputIngestBrokerArgs {
    pub abi_version: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub out_records_ptr: u64,
    pub out_capacity: u32,
    pub reserved2: u32,
    pub out_count_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputdIpcRequest {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub pid: u64,
    pub tid: u64,
    pub fd: u64,
    pub access: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub requested_len: u64,
    /// One exact kernel-issued READ attempt. Zero for non-READ operations.
    pub read_permit: u64,
}

/// Inputd stages this source prefix in its own memory. The destination,
/// descriptor identity and deadline never come from the daemon.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputdReadCommitArgs {
    pub request: InputdIpcRequest,
    pub source_ptr: u64,
    pub source_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InputdIpcResponse {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub flags: u32,
    pub approved_len: u64,
    pub stats: InputStatsWire,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputdReadHeader {
    pub version: u16,
    pub op: u16,
    pub status: i32,
    pub flags: u32,
    /// Already copied into the calling process by the READ commit broker.
    pub copied_len: u32,
}

pub const INPUTD_READ_HEADER_BYTES: usize = core::mem::size_of::<InputdReadHeader>();

impl Default for InputdReadHeader {
    fn default() -> Self {
        Self {
            version: INPUTD_IPC_ABI_VERSION,
            op: INPUTD_IPC_OP_READ,
            status: 0,
            flags: 0,
            copied_len: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LifecycleEventWire {
    pub event: u16,
    pub reserved0: u16,
    pub exit_status: i32,
    pub pid: u64,
    pub parent_pid: u64,
    pub tid: u64,
}

const _: () = assert!(core::mem::size_of::<LifecycleEventWire>() == 32);

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LifecycleDrainBrokerArgs {
    pub abi_version: u16,
    /// `LIFECYCLE_BROKER_MODE_*`. Zero (the value every earlier caller sent in
    /// this then-reserved slot) is the drain.
    pub mode: u16,
    pub reserved1: u32,
    pub out_events_ptr: u64,
    pub out_capacity: u32,
    pub reserved2: u32,
    pub out_count_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosBlockBrokerArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub lba: u64,
    pub block_count: u64,
    pub buffer_ptr: u64,
    pub buffer_len: u64,
    pub timeout_ms: u64,
    /// Nonzero expected transport epoch for submissions; zero for other operations.
    pub expected_generation: u64,
    pub ticket: DvmBlockTicketWire,
    pub out_ticket_ptr: u64,
    pub out_info_ptr: u64,
    /// Target disk of INFO and submissions (`0` is the boot disk); zero for
    /// every other operation, which names its disk through its ticket.
    pub disk: u32,
    pub reserved0: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EarlySystemBrokerArgs {
    pub abi_version: u16,
    pub op: u16,
    pub path_len: u32,
    pub offset: u64,
    pub buffer_ptr: u64,
    pub buffer_len: u64,
    pub out_file_len_ptr: u64,
    pub reserved0: u64,
    pub path: [u8; EARLY_SYSTEM_BROKER_PATH_CAPACITY],
}

impl Default for EarlySystemBrokerArgs {
    fn default() -> Self {
        Self {
            abi_version: 0,
            op: 0,
            path_len: 0,
            offset: 0,
            buffer_ptr: 0,
            buffer_len: 0,
            out_file_len_ptr: 0,
            reserved0: 0,
            path: [0; EARLY_SYSTEM_BROKER_PATH_CAPACITY],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmBlockTicketWire {
    pub generation: u64,
    pub request_id: u64,
    pub data_slot: u32,
    pub reserved0: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmBlockInfoWire {
    pub generation: u64,
    pub capacity_sectors: u64,
    pub features: u64,
    pub logical_block_size: u32,
    pub physical_block_size: u32,
    pub flags: u32,
    /// Disks behind the transport, disk 0 included; the other fields describe
    /// the disk the query named.
    pub disk_count: u32,
}

