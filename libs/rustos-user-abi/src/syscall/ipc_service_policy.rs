//! IPC handle-transfer tickets, service identities, and service-policy capability wires.
//!
//! - **Owner:** `rustos-user-abi` owns the `no_std` integer/wire ABI definitions re-exported from `crate::syscall`.
//! - **Boundary:** All structs and validators represent untrusted Ring3/service wire bytes crossing syscall or IPC boundaries.
//! - **Lifecycle:** Compile-time constants, `#[repr(C)]` wire records, and pure shape/bounds validators; zero heap or runtime ownership.
//! - **Concurrency:** Pure types and const/pure functions with no mutable global state.
//! - **Failure:** Malformed lengths, nonzero reserved fields, unknown flags, or zero authority return `None`/`false`.
//! - **Forbidden:** No implicit defaults bypassing validation, no pointers/enums in wire records, and no `std` dependency.
//! - **Evidence:** `libs/rustos-user-abi/src/syscall/syscall_tests.rs`, `formal/check-native-syscall-numbers.py`, and Kani proofs.


/// Exact integer-only service wire for one kernel-owned handle-transfer
/// ticket. Typed kernel descriptors, enum discriminants, pointers, and Rust
/// padding must never cross the ring3 boundary.
pub const IPC_TRANSFER_TICKET_WIRE_BYTES: usize = 24;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpcTransferTicketWire {
    transfer_id: u64,
    nonce: u64,
    batch_generation: u64,
}

impl IpcTransferTicketWire {
    pub const fn new(transfer_id: u64, nonce: u64, batch_generation: u64) -> Option<Self> {
        if transfer_id == 0 || nonce == 0 || batch_generation == 0 {
            return None;
        }
        Some(Self {
            transfer_id,
            nonce,
            batch_generation,
        })
    }

    pub const fn transfer_id(self) -> u64 {
        self.transfer_id
    }

    pub const fn nonce(self) -> u64 {
        self.nonce
    }

    pub const fn batch_generation(self) -> u64 {
        self.batch_generation
    }

    pub fn encode(self) -> [u8; IPC_TRANSFER_TICKET_WIRE_BYTES] {
        let mut bytes = [0_u8; IPC_TRANSFER_TICKET_WIRE_BYTES];
        bytes[..8].copy_from_slice(&self.transfer_id.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.nonce.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.batch_generation.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != IPC_TRANSFER_TICKET_WIRE_BYTES {
            return None;
        }
        let transfer_id = u64::from_le_bytes(bytes[..8].try_into().ok()?);
        let nonce = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let batch_generation = u64::from_le_bytes(bytes[16..24].try_into().ok()?);
        Self::new(transfer_id, nonce, batch_generation)
    }
}

#[cfg(kani)]
mod ipc_transfer_ticket_verification {
    use super::*;
    #[kani::proof]
    fn accepted_ticket_is_nonzero_and_canonical() {
        let bytes: [u8; IPC_TRANSFER_TICKET_WIRE_BYTES] = kani::any();
        let parsed = IpcTransferTicketWire::decode(&bytes);
        kani::cover!(parsed.is_some());
        kani::cover!(parsed.is_none());
        if let Some(ticket) = parsed {
            assert_ne!(ticket.transfer_id(), 0);
            assert_ne!(ticket.nonce(), 0);
            assert_eq!(ticket.encode(), bytes);
        }
    }

    #[kani::proof]
    fn every_nonzero_ticket_round_trips() {
        let transfer_id: u64 = kani::any();
        let nonce: u64 = kani::any();
        let batch_generation: u64 = kani::any();
        kani::assume(transfer_id != 0 && nonce != 0 && batch_generation != 0);
        kani::cover!(transfer_id == 1 && nonce == 1);
        let ticket = IpcTransferTicketWire::new(transfer_id, nonce, batch_generation)
            .expect("nonzero ticket");
        assert_eq!(
            IpcTransferTicketWire::decode(&ticket.encode()),
            Some(ticket)
        );
    }

    #[kani::proof]
    fn either_zero_field_is_rejected() {
        let transfer_id: u64 = kani::any();
        let nonce: u64 = kani::any();
        let batch_generation: u64 = kani::any();
        kani::assume(transfer_id == 0 || nonce == 0 || batch_generation == 0);
        kani::cover!(transfer_id == 0 && nonce != 0 && batch_generation != 0);
        kani::cover!(transfer_id != 0 && nonce == 0 && batch_generation != 0);
        kani::cover!(transfer_id != 0 && nonce != 0 && batch_generation == 0);
        let mut bytes = [0_u8; IPC_TRANSFER_TICKET_WIRE_BYTES];
        bytes[..8].copy_from_slice(&transfer_id.to_le_bytes());
        bytes[8..16].copy_from_slice(&nonce.to_le_bytes());
        bytes[16..24].copy_from_slice(&batch_generation.to_le_bytes());
        assert!(IpcTransferTicketWire::decode(&bytes).is_none());
    }
}

/// Explicit admission bit for latency-critical display/input tasks.  The low
/// bits remain the ordinary CFS load weight in microseconds; callers must not
/// infer strict scheduling class from a numerically large weight.
pub const TASK_WEIGHT_INTERACTIVE_FLAG: u64 = 1 << 63;
pub const TASK_WEIGHT_VALUE_MASK: u64 = !TASK_WEIGHT_INTERACTIVE_FLAG;

pub const IPC_ABI_VERSION: u16 = 1;
pub const IPC_MAX_INLINE_BYTES: usize = 64 * 1024;
pub const IPC_MAX_TRANSFER_HANDLES: usize = 16;
pub const IPC_SERVICE_LINUX_SYSCALLD: u64 = 1;
pub const IPC_SERVICE_VFSD: u64 = 2;
pub const IPC_SERVICE_NETD: u64 = 3;
pub const IPC_SERVICE_DEVMGRD: u64 = 4;
// Service identity 5 is permanently unassigned.
pub const IPC_SERVICE_LOADERD: u64 = 6;
pub const IPC_SERVICE_STORAGED: u64 = 7;
pub const IPC_SERVICE_INPUTD: u64 = 8;
// Service identity 9 is permanently unassigned (procd retired).
pub const IPC_SERVICE_ROOTD: u64 = 10;
/// Session policy endpoint published by runtimed. The standalone launcher is retired.
pub const IPC_SERVICE_SESSION_RUNTIME: u64 = 11;
/// Historical name retained for source and wire compatibility.
pub const IPC_SERVICE_SESSIOND: u64 = IPC_SERVICE_SESSION_RUNTIME;
pub const IPC_SERVICE_PAGERD: u64 = 12;
// Service identity 13 is permanently unassigned.
pub const IPC_SERVICE_UISERVER: u64 = 14;
/// Identity-only publication for the current rootd-supervised init policy
/// process.  The endpoint is not a request API: it gives brokers a
/// restart-sensitive, kernel-verified owner identity for privileged launch
/// authorization.
pub const IPC_SERVICE_INITD: u64 = 15;
/// A privilege a supervised service endpoint may hold. Each variant owns one
/// fixed wire bit; bits 4 and 12 are permanently unassigned. Kernel code
/// authorizes with this type (never a raw mask), and any mask received from
/// rootd is validated by `ServiceCapabilitySet::from_wire`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ServiceCapability {
    LinuxSyscallPolicy = 0,
    VfsPolicy = 1,
    NetPolicy = 2,
    DevicePolicy = 3,
    ProcessLoader = 5,
    StoragePolicy = 6,
    InputPolicy = 7,
    ProcessPolicy = 8,
    RootSupervisor = 9,
    SessionPolicy = 10,
    PagerPolicy = 11,
    UiPolicy = 13,
    InitPolicy = 14,
    /// Allows the published VFS provider to commit its own description checkpoints.
    VfsDescriptionCustody = 15,
}

impl ServiceCapability {
    /// The capability named by a wire discriminant, or `None` for a value that
    /// names no assigned capability (bits 4 and 12 are permanently unassigned).
    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|capability| *capability as u8 == id)
    }

    pub const ALL: [ServiceCapability; 14] = [
        Self::LinuxSyscallPolicy,
        Self::VfsPolicy,
        Self::NetPolicy,
        Self::DevicePolicy,
        Self::ProcessLoader,
        Self::StoragePolicy,
        Self::InputPolicy,
        Self::ProcessPolicy,
        Self::RootSupervisor,
        Self::SessionPolicy,
        Self::PagerPolicy,
        Self::UiPolicy,
        Self::InitPolicy,
        Self::VfsDescriptionCustody,
    ];
    /// The fixed wire bit of this capability.
    pub const fn bit(self) -> u64 {
        1 << (self as u8)
    }
}

/// A set of `ServiceCapability` values; the wire form is a `u64` mask.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceCapabilitySet(u64);

impl ServiceCapabilitySet {
    pub const EMPTY: Self = Self(0);
    const KNOWN: u64 = {
        let mut mask = 0;
        let mut index = 0;
        while index < ServiceCapability::ALL.len() {
            mask |= ServiceCapability::ALL[index].bit();
            index += 1;
        }
        mask
    };
    /// Accepts a wire mask only if it names no unassigned capability bit.
    pub const fn from_wire(mask: u64) -> Option<Self> {
        if mask & !Self::KNOWN != 0 { None } else { Some(Self(mask)) }
    }
    pub const fn to_wire(self) -> u64 {
        self.0
    }
    pub const fn with(self, capability: ServiceCapability) -> Self {
        Self(self.0 | capability.bit())
    }
    pub const fn contains(self, capability: ServiceCapability) -> bool {
        self.0 & capability.bit() != 0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

pub const SERVICE_POLICY_ABI_VERSION: u16 = 1;
/// Replace the whole routing + capability policy (generation must increase).
pub const SERVICE_POLICY_OP_INSTALL: u16 = 1;
/// Bind one live process to the service identity rootd authenticated for it.
pub const SERVICE_POLICY_OP_BIND_PRINCIPAL: u16 = 2;
/// Check whether the calling live principal holds a typed executable
/// personality launch grant installed by `rootd`.
pub const SERVICE_POLICY_OP_CHECK_PERSONALITY: u16 = 3;
pub const SERVICE_PERSONALITY_LINUX: u8 = 1;
pub const SERVICE_PERSONALITY_WINDOWS: u8 = 2;
pub const SERVICE_PERSONALITY_NATIVE: u8 = 3;
pub const SERVICE_POLICY_MAX_PERSONALITY_GRANTS: usize = 16;
pub const SERVICE_POLICY_MAX_ROUTES: usize = 64;
pub const SERVICE_POLICY_MAX_SERVICES: usize = 16;
pub const SERVICE_POLICY_MAX_CAPABILITIES: usize = 14;

/// One typed personality launch grant: `service` may launch `personality`
/// executable images in the default namespace.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServicePersonalityGrantWire {
    pub service: u8,
    pub personality: u8,
}

/// One directed lookup offer: `subject` may obtain `target`'s endpoint.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceRouteWire {
    pub subject: u8,
    pub target: u8,
}

/// The typed capabilities one service may hold, as discriminants. There is no
/// mask on this wire: each entry is a `ServiceCapability::from_id` value.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ServiceCapabilityListWire {
    pub service: u8,
    pub count: u8,
    pub capabilities: [u8; SERVICE_POLICY_MAX_CAPABILITIES],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustosServicePolicyArgs {
    pub abi_version: u16,
    pub op: u16,
    pub route_count: u16,
    pub capability_count: u16,
    pub personality_grant_count: u16,
    pub reserved0: [u16; 3],
    /// INSTALL: the new policy generation. BIND_PRINCIPAL: the generation the
    /// binding was authenticated under (must equal the installed one).
    pub generation: u64,
    pub principal_pid: u64,
    pub principal_service: u64,
    pub routes: [ServiceRouteWire; SERVICE_POLICY_MAX_ROUTES],
    pub capabilities: [ServiceCapabilityListWire; SERVICE_POLICY_MAX_SERVICES],
    pub personality_grants: [ServicePersonalityGrantWire; SERVICE_POLICY_MAX_PERSONALITY_GRANTS],
}

impl Default for RustosServicePolicyArgs {
    fn default() -> Self {
        Self {
            abi_version: SERVICE_POLICY_ABI_VERSION,
            op: 0,
            route_count: 0,
            capability_count: 0,
            personality_grant_count: 0,
            reserved0: [0; 3],
            generation: 0,
            principal_pid: 0,
            principal_service: 0,
            routes: [ServiceRouteWire::default(); SERVICE_POLICY_MAX_ROUTES],
            capabilities: [ServiceCapabilityListWire::default(); SERVICE_POLICY_MAX_SERVICES],
            personality_grants: [ServicePersonalityGrantWire::default();
                SERVICE_POLICY_MAX_PERSONALITY_GRANTS],
        }
    }
}

