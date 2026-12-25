//! Commercial-max protocol headers, rootd checkpoint journaling, and storaged bulk I/O wires.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.

use super::*;

pub const SERVICE_CHECKPOINT_ABI_VERSION: u16 = 1;
pub const SERVICE_CHECKPOINT_FLAG_TOMBSTONE: u16 = 1 << 0;
pub const SERVICE_CHECKPOINT_VALUE_CAPACITY: usize = 64;
pub const SERVICE_CHECKPOINT_MAX_RECORDS: usize = 32 * 1024;
// Procd operation 1 (process-prepare) is retired. Image admission belongs to
// loaderd and the PROCESS_LOADER-gated broker owns only prepare mechanism.
pub const COMMERCIAL_MAX_PROCD_OP_EXEC_TICKET: u16 = 2;
pub const COMMERCIAL_MAX_PROCD_OP_FORK_PLAN: u16 = 3;
pub const COMMERCIAL_MAX_PROCD_OP_THREAD_PLAN: u16 = 4;
// Procd commercial op 5 (signal-policy) is permanently retired.
pub const COMMERCIAL_MAX_PROCD_OP_WAIT_NAMESPACE: u16 = 6;
pub const COMMERCIAL_MAX_PROCD_OP_SESSION_MEMBERSHIP: u16 = 7;
pub const COMMERCIAL_MAX_LOADERD_OP_IMAGE_PROBE: u16 = 1;
pub const COMMERCIAL_MAX_LOADERD_OP_ELF_RUNTIME_PLAN: u16 = 2;
pub const COMMERCIAL_MAX_LOADERD_OP_PE_RUNTIME_PLAN: u16 = 3;
pub const COMMERCIAL_MAX_LOADERD_OP_INTERPRETER_PLAN: u16 = 4;
pub const COMMERCIAL_MAX_LOADERD_OP_IMPORT_POLICY: u16 = 5;
pub const COMMERCIAL_MAX_LOADERD_OP_MAP_PLAN: u16 = 6;
pub const COMMERCIAL_MAX_LOADERD_OP_AUXV_PLAN: u16 = 7;
/// Verify a signed release bundle read from a sealed read-only volume file and
/// stage its digest with rootd. `path` is the bundle, `arg0` the service id,
/// `arg1` the release epoch, `arg2` the absolute trial deadline in rootd's
/// monotonic nanoseconds and `arg3` the durable anti-rollback floor. Only the
/// live initd principal may issue it; the keyring is sealed into loaderd.
pub const COMMERCIAL_MAX_LOADERD_OP_STAGE_RELEASE: u16 = 8;
pub const COMMERCIAL_MAX_SYSCALLD_OP_LINUX_POLICY: u16 = 1;
pub const COMMERCIAL_MAX_SYSCALLD_OP_WIN32_POLICY: u16 = 2;
pub const COMMERCIAL_MAX_SYSCALLD_OP_MM_POLICY: u16 = 3;
pub const COMMERCIAL_MAX_SYSCALLD_OP_CREDS_LIMITS: u16 = 4;
pub const COMMERCIAL_MAX_SYSCALLD_OP_CLOCK_POLICY: u16 = 5;
pub const COMMERCIAL_MAX_SYSCALLD_OP_RANDOM_POLICY: u16 = 6;
pub const COMMERCIAL_MAX_SYSCALLD_OP_COLD_SYSCALL_OFFLOAD: u16 = 7;
pub const COMMERCIAL_MAX_VFSD_OP_MOUNT_GRAPH: u16 = 1;
pub const COMMERCIAL_MAX_VFSD_OP_PATH_RESOLVE: u16 = 2;
pub const COMMERCIAL_MAX_VFSD_OP_FD_TABLE_PLAN: u16 = 3;
pub const COMMERCIAL_MAX_VFSD_OP_DIRECTORY_CURSOR: u16 = 4;
pub const COMMERCIAL_MAX_VFSD_OP_FILE_CURSOR: u16 = 5;
pub const COMMERCIAL_MAX_VFSD_OP_METADATA_POLICY: u16 = 6;
/// Enrol the caller's notify-only endpoint (`arg0`) for boot-volume readiness
/// changes and return the current per-mount ready snapshot: `value0` is the
/// monotonic ready epoch, `value1` the `VFS_MOUNT_READY_*` bits, and the first
/// eight payload bytes (`payload_len == 8`) the mount generation the bits were
/// validated against. Idempotent: enrolling again re-reads the snapshot.
pub const COMMERCIAL_MAX_VFSD_OP_MOUNT_READY_WATCH: u16 = 7;
/// The boot volume is mounted at `/` against the current storaged generation.
pub const VFS_MOUNT_READY_ROOT: u64 = 1;
/// The optional second partition is mounted at `/data`.
pub const VFS_MOUNT_READY_DATA: u64 = 2;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_REGISTRY: u16 = 1;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_OPEN: u16 = 2;
pub const COMMERCIAL_MAX_DEVMGRD_OP_IOCTL_AUTHORIZE: u16 = 3;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_MAP: u16 = 4;
pub const COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_EVENT_SUBSCRIBE: u16 = 5;
/// Retired in inputd ABI v5. Kept as a numeric tombstone so a stale client is
/// rejected instead of being reinterpreted as another operation.
pub const COMMERCIAL_MAX_INPUTD_OP_INPUT_INGEST: u16 = 1;
pub const COMMERCIAL_MAX_INPUTD_OP_INPUT_READER: u16 = 2;
pub const COMMERCIAL_MAX_INPUTD_OP_EVDEV_TRANSLATE: u16 = 3;
pub const COMMERCIAL_MAX_INPUTD_OP_LAYOUT_POLICY: u16 = 4;
pub const COMMERCIAL_MAX_INPUTD_OP_DROP_POLICY: u16 = 5;
pub const COMMERCIAL_MAX_INPUTD_OP_INPUT_STATS: u16 = 6;
// Inputd operation 11 (POINTER_SURFACE_POLICY) is retired.
pub const COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY: u16 = 1;
pub const COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN: u16 = 2;
pub const COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT: u16 = 3;
pub const COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA: u16 = 5;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO: u16 = 8;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ: u16 = 9;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE: u16 = 10;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH: u16 = 11;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK: u16 = 12;
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK: u16 = 13;
/// vfsd-only. Enrol the caller's notify-only endpoint (`arg0`) for DVM block
/// readiness changes and return the current proof: `value0` is the proven
/// generation (0 while unproven or revoked) and `value1` the availability
/// sequence, which advances on every publish and revoke so a same-generation
/// recovery is distinguishable from no change. Valid while unready.
pub const COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH: u16 = 14;
/// vfsd-only. Register a sealed write-staging memfd (`arg0 == STORAGED_WRITE_STAGE_BYTES`,
/// 1 transferred memfd fd) for large pipelined `DVM_BLOCK_WRITE_BULK` batches.
pub const COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE: u16 = 15;
pub const STORAGED_WRITE_STAGE_BYTES: usize = 2 * 1024 * 1024;
/// vfsd-only. Register a sealed read-staging memfd (`arg0 == STORAGED_READ_STAGE_BYTES`,
/// 1 transferred memfd fd) so large `DVM_BLOCK_READ_STAGED` reads fill shared
/// memory directly instead of ~60 KiB inline IPC replies.
pub const COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE: u16 = 16;
/// vfsd-only. Read `arg2` blocks starting at `arg1` (generation `arg0`,
/// monotonic deadline `arg3`) into the registered read-staging memfd named by
/// payload `[stage_gen: u64 LE, stage_offset: u64 LE]`.
pub const COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED: u16 = 17;
/// Size of one staging slot inside the shared read-staging memfd.
pub const STORAGED_READ_STAGE_SLOT_BYTES: usize = 1024 * 1024;
/// Number of disjoint read-staging slots. Kept at 2 so 4 MiB snapshot windows
/// do not burst 64 × 64 KiB demand reads into `storaged` (`IN_FLIGHT_LIMIT = 54`)
/// and starve sequential read-ahead on the single-FIFO DVM block worker.
pub const STORAGED_READ_STAGE_SLOTS: usize = 2;
/// Total size of the shared read-staging memfd (`SLOTS * SLOT_BYTES`).
pub const STORAGED_READ_STAGE_BYTES: usize =
    STORAGED_READ_STAGE_SLOT_BYTES * STORAGED_READ_STAGE_SLOTS;

/// Maps a staged-read `(offset, len)` pair to its exclusive slot index.
/// Requests must stay inside one slot and start on a slot boundary so
/// concurrent storaged receive threads write only disjoint regions.
pub const fn storaged_read_stage_slot(offset: usize, len: usize) -> Option<usize> {
    if len == 0
        || len > STORAGED_READ_STAGE_SLOT_BYTES
        || !offset.is_multiple_of(STORAGED_READ_STAGE_SLOT_BYTES)
    {
        return None;
    }
    let slot = offset / STORAGED_READ_STAGE_SLOT_BYTES;
    if slot < STORAGED_READ_STAGE_SLOTS {
        Some(slot)
    } else {
        None
    }
}
pub const COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA: u64 = 1 << 0;
/// Grouped non-FUA writeback uses the bulk envelope, `lba=0`, `block_count`
/// as run count, and an interleaved descriptor/data payload.
/// Fixed bytes preceding `StoragedBulkReadResponse::payload`.
pub const STORAGED_BULK_READ_RESPONSE_HEADER_BYTES: usize = 80;
/// The largest block-aligned read reply that fits in one inline IPC message.
pub const STORAGED_BULK_READ_PAYLOAD_CAPACITY: usize =
    IPC_MAX_INLINE_BYTES - STORAGED_BULK_READ_RESPONSE_HEADER_BYTES;
/// Fixed bytes preceding `StoragedBulkWriteRequest::payload`.
pub const STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES: usize = 80;
/// The largest block-aligned write request that fits in one inline IPC message.
pub const STORAGED_BULK_WRITE_PAYLOAD_CAPACITY: usize =
    IPC_MAX_INLINE_BYTES - STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES;
pub const COMMERCIAL_MAX_NETD_OP_SOCKET_NAMESPACE: u16 = 1;
pub const COMMERCIAL_MAX_NETD_OP_SOCKET_OPTIONS: u16 = 2;
pub const COMMERCIAL_MAX_NETD_OP_ADDRESS_BIND: u16 = 3;
pub const COMMERCIAL_MAX_NETD_OP_ROUTE_POLICY: u16 = 4;
pub const COMMERCIAL_MAX_NETD_OP_PACKET_LEASE: u16 = 5;
pub const COMMERCIAL_MAX_NETD_OP_FD_TRANSFER: u16 = 6;
pub const COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH: u16 = 1;
pub const COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE: u16 = 2;
pub const COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE: u16 = 3;
pub const COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS: u16 = 4;
pub const COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP: u16 = 5;
pub const COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD: u16 = 6;
pub const COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD: u16 = 7;
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ: u64 = 0x100;
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE: u64 = 0x101;
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS: u64 = 0x102;
/// Readiness of the console *graph* - the manager's view of every session's
/// title, state, focus, and produced output - rather than of one session's
/// input.
///
/// # Why the console needs a second readiness subject
/// A console has two independent observers with opposite interests. A shell
/// waits to *read* its own session; a compositor waits for *anything it draws*
/// to change. Only the first had a readiness subject, so the compositor had no
/// edge to wait on and ran a fixed-interval snapshot loop instead - the last
/// timer in the keystroke-to-pixel path. This is the same object-signal shape
/// commercial microkernels use for exactly this problem: Genode's
/// `Terminal::Session::read_avail_sigh`, Zircon's readable signal on a PTY
/// observed through a port, QNX's `ionotify` armed pulse.
pub const COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS: u64 = 0x103;
pub const SESSIOND_CONSOLE_READINESS_READY: u64 = 1 << 0;
pub const SESSIOND_CONSOLE_READINESS_LIVE: u64 = 1 << 1;
pub const SESSIOND_CONSOLE_READINESS_MASK: u64 =
    SESSIOND_CONSOLE_READINESS_READY | SESSIOND_CONSOLE_READINESS_LIVE;
/// Wait-set object identity of the console graph.
///
/// Session readiness is published under the session handle, and a live session
/// handle is never zero, so zero is free and unambiguous for the one object
/// that is not a session.
pub const SESSIOND_CONSOLE_GRAPH_OBJECT_ID: u64 = 0;
/// Longest the console broker may hold a graph-readiness reply while the graph
/// has not moved.
///
/// # Why this bound is a correctness invariant
/// Kernel compat issues this query in the `InteractiveControl` class, so it
/// abandons the reply capability after `IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS`.
/// Parking past that would let the broker answer a capability compat had
/// already cancelled, turning every wait into a timeout. Nothing is consumed
/// into this reply, so unlike a parked read a lost answer costs a re-arm
/// rather than lost keystrokes.
///
/// # Why this budget is not the latency
/// It is the re-arm interval of an idle compositor, not the delay before it
/// sees a change. A graph edge answers every parked wait in the pass that
/// produced it, so shell output reaches the screen on the edge; this bound
/// only decides how often a compositor with nothing happening asks again.
pub const SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS: u64 = 80;
const _: () = assert!(
    SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS < crate::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS
);
/// Wait budget, in milliseconds, that a `CONSOLE_ROUTE_READ` caller may park
/// inside the console broker. It travels in the otherwise-unused `arg1` of the
/// console-route request.
///
/// # Why a parked read is not a timeout ABI
/// This is not a public `IPC_CALL` timeout: no Linux ELF or Windows PE caller
/// can reach it. It is the console broker's *reply* schedule for a read that
/// kernel compat already issues on a blocked shell's behalf, and it is the
/// difference between one IPC round trip per keystroke and one per poll tick.
///
/// # Why zero must keep meaning "answer now"
/// Every console-route caller that predates this field leaves `arg1` at its
/// `Default` zero. Zero therefore has to stay the immediate snapshot, or those
/// callers silently acquire a quarter-second stall.
pub const SESSIOND_CONSOLE_READ_WAIT_MAX_MS: u64 = 250;
/// # Why this bound is a correctness invariant, not tuning
/// A parked read consumes the session's input bytes into its reply *before* it
/// can know the reply landed. That is only safe while the caller is still
/// blocked waiting for it. Kernel compat issues console reads in the
/// `BulkData` class, so compat abandons the reply capability after
/// `IPC_BULK_DATA_HARD_LIMIT_MS`. Parking for longer than that would let the
/// broker hand consumed keystrokes to a capability compat had already
/// cancelled - keystrokes that no longer exist anywhere. Keep this strict.
const _: () =
    assert!(SESSIOND_CONSOLE_READ_WAIT_MAX_MS < crate::performance::IPC_BULK_DATA_HARD_LIMIT_MS);
pub const COMMERCIAL_MAX_PAGERD_OP_BACKING_OBJECT: u16 = 1;
pub const COMMERCIAL_MAX_PAGERD_OP_PAGE_CACHE_POLICY: u16 = 2;
pub const COMMERCIAL_MAX_PAGERD_OP_FAULT_RESOLVE: u16 = 3;
pub const COMMERCIAL_MAX_PAGERD_OP_WRITEBACK_POLICY: u16 = 4;
/// Releases the pager's tracking for one exact process range.
///
/// Ring0 frees its own VMA slot on unmap; without this the pager would keep a
/// dead region forever, refuse to re-admit that range as an overlap, and
/// eventually exhaust its table and silently fall back to eager mapping.
pub const COMMERCIAL_MAX_PAGERD_OP_RELEASE_OBJECT: u16 = 5;
/// Narrows the pager's tracked protection over one exact process range.
///
/// `mprotect` on part of a region splits it on ring0's side. The pager answers
/// faults with the protection it holds, so without this notification it keeps
/// the original rights for the narrowed span and the two replicas disagree
/// about what the process may do with a page.
pub const COMMERCIAL_MAX_PAGERD_OP_PROTECT_OBJECT: u16 = 6;
pub const COMMERCIAL_MAX_UISERVER_OP_DISPLAY_READINESS: u16 = 1;
pub const COMMERCIAL_MAX_UISERVER_OP_DISPLAY_METADATA: u16 = 2;
pub const COMMERCIAL_MAX_UISERVER_OP_SURFACE_POLICY: u16 = 3;
pub const COMMERCIAL_MAX_UISERVER_OP_PRESENT_POLICY: u16 = 4;
pub const COMMERCIAL_MAX_UISERVER_OP_TERMINAL_PRESENT_POLICY: u16 = 5;
/// Reports whether a trusted prompt may use the current presentation/input
/// path. A caller may treat the path as trusted only when `value0 == 0`.
pub const COMMERCIAL_MAX_UISERVER_OP_TRUSTED_UI_STATUS: u16 = 6;
pub const UISERVER_TRUSTED_UI_STATUS_UNATTESTED_SCANOUT: u64 = 1 << 0;
pub const UISERVER_TRUSTED_UI_STATUS_UNATTESTED_INPUT: u64 = 1 << 1;
pub const UISERVER_TRUSTED_UI_STATUS_DVM_SCANOUT: u64 = 1 << 2;
pub const COMMERCIAL_MAX_CAPABILITY_OP_LEASE_GRANT: u16 = 1;
pub const COMMERCIAL_MAX_CAPABILITY_OP_LEASE_REVOKE: u16 = 2;
pub const COMMERCIAL_MAX_CAPABILITY_OP_LEASE_RENEW: u16 = 3;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommercialMaxProtocolHeader {
    pub version: u16,
    pub protocol: u16,
    pub op: u16,
    pub flags: u16,
    pub service_id: u64,
    pub subject_pid: u64,
    pub subject_tid: u64,
    pub ticket: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommercialMaxProtocolDescriptorWire {
    pub protocol: u16,
    pub op: u16,
    pub flags: u32,
    pub service_id: u64,
    pub value0: u64,
    pub value1: u64,
    pub name_len: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub name: [u8; COMMERCIAL_MAX_PROTOCOL_NAME_CAPACITY],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommercialMaxCapabilityLeaseWire {
    pub lease_id: u64,
    pub service_id: u64,
    pub subject_pid: u64,
    pub subject_tid: u64,
    pub expires_at_mono_ns: u64,
    pub generation: u64,
    pub label_len: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub label: [u8; COMMERCIAL_MAX_PROTOCOL_NAME_CAPACITY],
}

impl Default for CommercialMaxCapabilityLeaseWire {
    fn default() -> Self {
        Self {
            lease_id: 0,
            service_id: 0,
            subject_pid: 0,
            subject_tid: 0,
            expires_at_mono_ns: 0,
            generation: 0,
            label_len: 0,
            reserved0: 0,
            reserved1: 0,
            label: [0; COMMERCIAL_MAX_PROTOCOL_NAME_CAPACITY],
        }
    }
}

/// Opaque, rootd-retained service checkpoint record. `(key_hi, key_lo)` is
/// unique inside one service namespace. A non-zero parent makes child records
/// depend on that parent; tombstoning a parent atomically tombstones every
/// child so a partially replayed object cannot be revived. `revision`
/// advances by exactly one and the 128-bit operation id makes retries safe.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceCheckpointRecordWire {
    pub version: u16,
    pub flags: u16,
    pub value_len: u32,
    pub key_hi: u64,
    pub key_lo: u64,
    pub parent_hi: u64,
    pub parent_lo: u64,
    pub operation_hi: u64,
    pub operation_lo: u64,
    pub revision: u64,
    pub value: [u8; SERVICE_CHECKPOINT_VALUE_CAPACITY],
}

impl Default for ServiceCheckpointRecordWire {
    fn default() -> Self {
        Self {
            version: SERVICE_CHECKPOINT_ABI_VERSION,
            flags: 0,
            value_len: 0,
            key_hi: 0,
            key_lo: 0,
            parent_hi: 0,
            parent_lo: 0,
            operation_hi: 0,
            operation_lo: 0,
            revision: 0,
            value: [0; SERVICE_CHECKPOINT_VALUE_CAPACITY],
        }
    }
}

pub const CHECKPOINT_JOURNAL_ABI_VERSION: u16 = 2;
pub const CHECKPOINT_JOURNAL_OP_APPEND: u16 = 1;
pub const CHECKPOINT_JOURNAL_OP_READ: u16 = 2;
pub const CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN: u16 = 3;
pub const CHECKPOINT_JOURNAL_OP_SNAPSHOT_SEED: u16 = 4;
pub const CHECKPOINT_JOURNAL_OP_SNAPSHOT_COMMIT: u16 = 5;
pub const CHECKPOINT_JOURNAL_RECORD_MUTATE: u16 = 1;
pub const CHECKPOINT_JOURNAL_RECORD_COMPACT: u16 = 2;
/// A complete rootd-owned replay baseline, not an ordinary DAG mutation.
pub const CHECKPOINT_JOURNAL_RECORD_SEED: u16 = 3;
pub const CHECKPOINT_JOURNAL_CAPACITY: usize = 48 * 1024;
pub const CHECKPOINT_JOURNAL_SNAPSHOT_THRESHOLD: usize = 40 * 1024;

/// The journal stays in kernel memory across rootd process restarts. It is
/// not block-device durability and does not survive a machine power cycle.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct RustosCheckpointJournalArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    pub cursor: u64,
    pub next_cursor: u64,
    pub service_id: u64,
    pub record_kind: u16,
    pub done: u16,
    pub reserved: u32,
    /// Current journal change generation. READ starts at cursor=epoch=0;
    /// staged replacement is admitted only against the exact current epoch.
    pub epoch: u64,
    /// Exact staging transaction; assigned by BEGIN and echoed by SEED/COMMIT.
    pub ticket: u64,
    /// Number of records promised at BEGIN; zero for other request kinds.
    pub snapshot_rows: u64,
    pub record: ServiceCheckpointRecordWire,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommercialMaxProtocolRequest {
    pub header: CommercialMaxProtocolHeader,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub path_len: u32,
    pub payload_len: u32,
    pub path: [u8; COMMERCIAL_MAX_PROTOCOL_PATH_CAPACITY],
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for CommercialMaxProtocolRequest {
    fn default() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
                ..CommercialMaxProtocolHeader::default()
            },
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            path_len: 0,
            payload_len: 0,
            path: [0; COMMERCIAL_MAX_PROTOCOL_PATH_CAPACITY],
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

/// `CommercialMaxProtocolHeader::flags` of a storaged DVM block operation
/// selects the target disk (0 is the boot disk). No other operation or
/// protocol has header flags.
pub const COMMERCIAL_MAX_STORAGED_DISK_MASK: u16 = 0x7;
const _: () = assert!(COMMERCIAL_MAX_STORAGED_DISK_MASK as u32 + 1 >= 8);

pub const fn storaged_op_selects_disk(protocol: u16, op: u16) -> bool {
    protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
        && matches!(
            op,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK
                | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED
        )
}

impl CommercialMaxProtocolHeader {
    /// Target disk of a storaged block operation.
    pub const fn storaged_disk(&self) -> u32 {
        (self.flags & COMMERCIAL_MAX_STORAGED_DISK_MASK) as u32
    }

    /// Select `disk` (at most 7) on a storaged block operation header.
    pub fn set_storaged_disk(&mut self, disk: u32) {
        debug_assert!(disk <= COMMERCIAL_MAX_STORAGED_DISK_MASK as u32);
        self.flags = (self.flags & !COMMERCIAL_MAX_STORAGED_DISK_MASK)
            | (disk as u16 & COMMERCIAL_MAX_STORAGED_DISK_MASK);
    }
}

impl CommercialMaxProtocolRequest {
    /// Validates the transport envelope shared by every commercial protocol.
    /// Protocol and operation-specific fields remain the service's responsibility.
    pub fn has_valid_envelope(&self) -> bool {
        let allowed_flags = if storaged_op_selects_disk(self.header.protocol, self.header.op) {
            COMMERCIAL_MAX_STORAGED_DISK_MASK
        } else {
            0
        };
        self.header.version == COMMERCIAL_MAX_PROTOCOL_ABI_VERSION
            && self.header.flags & !allowed_flags == 0
            && self.path_len as usize <= self.path.len()
            && self.payload_len as usize <= self.payload.len()
    }

    /// Binds caller-controlled subject fields to the identity stamped by the
    /// kernel at receive time. A zero identity is never a wildcard.
    pub fn subject_is_exact_sender(&self, sender_pid: u64, sender_tid: u64) -> bool {
        identity_is_exact_sender(
            self.header.subject_pid,
            self.header.subject_tid,
            sender_pid,
            sender_tid,
        )
    }
}

/// Common zero-trust identity rule for service ingress.
pub const fn identity_is_exact_sender(
    claimed_pid: u64,
    claimed_tid: u64,
    sender_pid: u64,
    sender_tid: u64,
) -> bool {
    claimed_pid != 0 && claimed_tid != 0 && claimed_pid == sender_pid && claimed_tid == sender_tid
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommercialMaxProtocolResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub descriptor_count: u16,
    pub reserved0: u16,
    pub value0: u64,
    pub value1: u64,
    pub capability: CommercialMaxCapabilityLeaseWire,
    pub descriptors: [CommercialMaxProtocolDescriptorWire; COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS],
    pub payload_len: u32,
    pub reserved1: u32,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl Default for CommercialMaxProtocolResponse {
    fn default() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
                ..CommercialMaxProtocolHeader::default()
            },
            status: 0,
            descriptor_count: 0,
            reserved0: 0,
            value0: 0,
            value1: 0,
            capability: CommercialMaxCapabilityLeaseWire::default(),
            descriptors: [CommercialMaxProtocolDescriptorWire::default();
                COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS],
            payload_len: 0,
            reserved1: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }
}

impl CommercialMaxProtocolResponse {
    /// Validates the transport envelope shared by every commercial protocol.
    /// Operation-specific response fields remain the caller's responsibility.
    pub fn is_valid_envelope_for(&self, request: &CommercialMaxProtocolRequest) -> bool {
        let descriptor_count = usize::from(self.descriptor_count);
        self.header == request.header
            && self.reserved0 == 0
            && self.reserved1 == 0
            && self.payload_len as usize <= self.payload.len()
            && descriptor_count <= self.descriptors.len()
            && self.capability.label_len as usize <= self.capability.label.len()
            && self.capability.reserved0 == 0
            && self.capability.reserved1 == 0
            && !self.descriptors[..descriptor_count]
                .iter()
                .any(|descriptor| {
                    descriptor.name_len as usize > descriptor.name.len()
                        || descriptor.reserved0 != 0
                        || descriptor.reserved1 != 0
                })
    }
}

/// Short rootd checkpoint/provider frames are distinguished from the legacy
/// envelope by their exact wire length. They carry no path, descriptors or capabilities.
/// Only the prefix through the declared payload is transmitted.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RootdCheckpointRequestPrefix {
    pub header: CommercialMaxProtocolHeader,
    pub service: u64,
    pub cursor: u64,
    pub payload_len: u32,
    pub reserved: u32,
}

impl RootdCheckpointRequestPrefix {
    pub const fn standalone_provider_op(op: u16) -> bool {
        matches!(op,
            COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CHARGE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_RELEASE
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_SESSION_CANCEL
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK
            | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_RECEIPT_ACK_BATCH)
    }

    pub fn allows(header: CommercialMaxProtocolHeader) -> bool {
        header.protocol == COMMERCIAL_MAX_PROTOCOL_ROOTD_SUPERVISOR
            && (Self::standalone_provider_op(header.op) || matches!(header.op,
                COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE_BATCH
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT_BATCH
                | COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_SCAN
                | COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH
                | COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE))
    }

    pub fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        let payload = bytes.get(core::mem::size_of::<Self>()..)?;
        // SAFETY: The preceding length check covers the prefix. Its fields
        // are all integers (any bit pattern is valid); alignment is not required.
        let prefix = unsafe { bytes.as_ptr().cast::<Self>().read_unaligned() };
        (Self::allows(prefix.header)
            && prefix.reserved == 0
            // For standalone accounting the canonical IDL payload, not
            // checkpoint addressing fields, carries the exact ticket.
            && (!Self::standalone_provider_op(prefix.header.op)
                || (prefix.service == 0 && prefix.cursor == 0))
            && checkpoint_frame_len(core::mem::size_of::<Self>(), prefix.payload_len)
                == Some(bytes.len()))
            .then_some((prefix, payload))
    }
}

#[repr(C)]
pub struct RootdCheckpointRequest {
    pub prefix: RootdCheckpointRequestPrefix,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl RootdCheckpointRequest {
    pub fn new(header: CommercialMaxProtocolHeader, service: u64) -> Self {
        Self {
            prefix: RootdCheckpointRequestPrefix {
                header, service, cursor: 0, payload_len: 0, reserved: 0,
            },
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }

    pub fn wire_len(&self) -> Option<usize> {
        checkpoint_frame_len(core::mem::offset_of!(Self, payload), self.prefix.payload_len)
    }
}

#[repr(C)]
pub struct RootdCheckpointResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub payload_len: u32,
    pub value0: u64,
    pub value1: u64,
    pub payload: [u8; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
}

impl RootdCheckpointResponse {
    pub const PREFIX_LEN: usize = core::mem::offset_of!(Self, payload);

    pub fn new(header: CommercialMaxProtocolHeader) -> Self {
        Self {
            header, status: 0, payload_len: 0, value0: 0, value1: 0,
            payload: [0; COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY],
        }
    }

    pub fn wire_len(&self) -> Option<usize> {
        checkpoint_frame_len(Self::PREFIX_LEN, self.payload_len)
    }
}

fn checkpoint_frame_len(prefix_len: usize, payload_len: u32) -> Option<usize> {
    let payload_len = payload_len as usize;
    (payload_len <= COMMERCIAL_MAX_PROTOCOL_PAYLOAD_CAPACITY).then(|| prefix_len + payload_len)
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<CommercialMaxProtocolHeader>() == 40);
    assert!(size_of::<RootdCheckpointRequestPrefix>() == 64);
    assert!(offset_of!(RootdCheckpointRequest, payload) == 64);
    assert!(RootdCheckpointResponse::PREFIX_LEN == 64);
    assert!(size_of::<RootdCheckpointRequest>() < size_of::<CommercialMaxProtocolRequest>());
};

/// Fixed, payload-free ACK for `DVM_BLOCK_WRITE_BULK`, including grouped
/// writes. `value0` is the admitted generation; `value1` is the confirmed
/// byte count (single write) or committed run prefix (group).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct StoragedBulkWriteResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub reserved: u32,
    pub value0: u64,
    pub value1: u64,
}

const _: () = assert!(core::mem::size_of::<StoragedBulkWriteResponse>() == 64);

/// Dedicated large reply for storaged reads.
///
/// The request keeps using `CommercialMaxProtocolRequest`; only the response
/// is specialized.  This preserves the generic control ABI while allowing a
/// block-aligned read to use the full inline IPC budget.  Callers must validate
/// every binding field before exposing the payload to a filesystem parser.
#[repr(C)]
pub struct StoragedBulkReadResponse {
    pub header: CommercialMaxProtocolHeader,
    pub status: i32,
    pub payload_len: u32,
    pub generation: u64,
    pub lba: u64,
    pub block_count: u64,
    pub reserved0: u64,
    pub payload: [u8; STORAGED_BULK_READ_PAYLOAD_CAPACITY],
}

impl StoragedBulkReadResponse {
    /// A const zero value for a response slot. Only the first
    /// `reply_len()` bytes of a slot are ever sent, so bytes past `payload_len`
    /// (stale data of earlier replies) never reach a caller and need no clearing.
    pub const fn zeroed() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: 0,
                protocol: 0,
                op: 0,
                flags: 0,
                service_id: 0,
                subject_pid: 0,
                subject_tid: 0,
                ticket: 0,
            },
            status: 0,
            payload_len: 0,
            generation: 0,
            lba: 0,
            block_count: 0,
            reserved0: 0,
            payload: [0; STORAGED_BULK_READ_PAYLOAD_CAPACITY],
        }
    }

    pub fn is_valid_envelope_for(&self, request: &CommercialMaxProtocolRequest) -> bool {
        self.header == request.header
            && self.reserved0 == 0
            && self.payload_len as usize <= self.payload.len()
    }

    /// Wire length of a reply carrying `payload_len` payload bytes: the fixed
    /// header plus exactly the payload. `None` when it exceeds the capacity.
    pub const fn reply_len_for(payload_len: usize) -> Option<usize> {
        if payload_len <= STORAGED_BULK_READ_PAYLOAD_CAPACITY {
            Some(STORAGED_BULK_READ_RESPONSE_HEADER_BYTES + payload_len)
        } else {
            None
        }
    }

    /// Bytes the service must send for this response (header + `payload_len`).
    pub fn reply_len(&self) -> Option<usize> {
        Self::reply_len_for(self.payload_len as usize)
    }

    /// The payload of a reply that arrived as `received` bytes, or `None` when
    /// `received` is not exactly header + `payload_len`. Bytes of the receive
    /// buffer past `received` are never exposed.
    ///
    /// The caller must still check `is_valid_envelope_for` (and the generation,
    /// LBA and block-count binding) before trusting the payload.
    pub fn payload_of_reply(&self, received: usize) -> Option<&[u8]> {
        if received < STORAGED_BULK_READ_RESPONSE_HEADER_BYTES
            || self.reply_len() != Some(received)
        {
            return None;
        }
        self.payload.get(..self.payload_len as usize)
    }
}

impl Default for StoragedBulkReadResponse {
    fn default() -> Self {
        let mut response = Self::zeroed();
        response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
        response
    }
}

/// Full-inline-IPC write request for `COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK`.
///
/// Mirrors `StoragedBulkReadResponse` so multi-block writes (such as directory/file
/// zero-fill and FAT updates) amortize DVM and IPC round-trips across up to
/// `STORAGED_BULK_WRITE_PAYLOAD_CAPACITY` bytes per call.
#[repr(C)]
pub struct StoragedBulkWriteRequest {
    pub header: CommercialMaxProtocolHeader,
    pub flags: u32,
    pub payload_len: u32,
    pub generation: u64,
    pub lba: u64,
    pub block_count: u64,
    /// `CLOCK_MONOTONIC` instant at which the requester stops waiting, or 0 when
    /// it supplies none. storaged answers `ETIMEDOUT` without writing when the
    /// request is dequeued at or after it, so a write the requester already
    /// abandoned (and may have reported as outcome-unknown) never executes late.
    pub end_ns: u64,
    pub payload: [u8; STORAGED_BULK_WRITE_PAYLOAD_CAPACITY],
}

impl StoragedBulkWriteRequest {
    pub const fn zeroed() -> Self {
        Self {
            header: CommercialMaxProtocolHeader {
                version: 0,
                protocol: 0,
                op: 0,
                flags: 0,
                service_id: 0,
                subject_pid: 0,
                subject_tid: 0,
                ticket: 0,
            },
            flags: 0,
            payload_len: 0,
            generation: 0,
            lba: 0,
            block_count: 0,
            end_ns: 0,
            payload: [0; STORAGED_BULK_WRITE_PAYLOAD_CAPACITY],
        }
    }

    pub fn has_valid_shape(&self) -> bool {
        self.header.version == COMMERCIAL_MAX_PROTOCOL_ABI_VERSION
            && self.header.protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
            && self.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK
            && self.header.flags & !COMMERCIAL_MAX_STORAGED_DISK_MASK == 0
            && (if self.flags == storage_write_batch::FLAG {
                self.lba == 0 && (2..=storage_write_batch::MAX_RUNS as u64).contains(&self.block_count)
            } else if self.flags == storage_write_batch::STAGED_FLAG {
                self.lba != 0 && (1..=storage_write_batch::MAX_RUNS as u64).contains(&self.block_count)
            } else {
                (self.flags as u64) & !COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA == 0
            })
            && self.generation != 0
            && self.block_count != 0
            && self.payload_len != 0
            && (self.payload_len as usize) <= self.payload.len()
    }
}

impl StoragedBulkWriteRequest {
    /// Wire length of a request carrying `payload_len` payload bytes: the fixed
    /// header plus exactly the payload. `None` when it exceeds the capacity.
    pub const fn request_len_for(payload_len: usize) -> Option<usize> {
        if payload_len <= STORAGED_BULK_WRITE_PAYLOAD_CAPACITY {
            Some(STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES + payload_len)
        } else {
            None
        }
    }

    /// The payload of a request that arrived as `received` bytes, or `None`
    /// when `received` is not exactly header + `payload_len`. Bytes of the
    /// receive buffer past `received` are never exposed.
    pub fn payload_of_request(&self, received: usize) -> Option<&[u8]> {
        if received < STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES
            || Self::request_len_for(self.payload_len as usize) != Some(received)
        {
            return None;
        }
        self.payload.get(..self.payload_len as usize)
    }
}

impl Default for StoragedBulkWriteRequest {
    fn default() -> Self {
        let mut request = Self::zeroed();
        request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_STORAGED;
        request.header.op = COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE_BULK;
        request
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageBlockDescriptorWire {
    pub id: u32,
    pub transport: u32,
    pub flags: u32,
    pub logical_block_size: u32,
    pub start_block: u64,
    pub block_count: u64,
    pub path_len: u32,
    pub reserved0: u32,
    pub path: [u8; STORAGE_LIST_PATH_CAPACITY],
}

impl Default for StorageBlockDescriptorWire {
    fn default() -> Self {
        Self {
            id: 0,
            transport: 0,
            flags: 0,
            logical_block_size: 0,
            start_block: 0,
            block_count: 0,
            path_len: 0,
            reserved0: 0,
            path: [0; STORAGE_LIST_PATH_CAPACITY],
        }
    }
}

