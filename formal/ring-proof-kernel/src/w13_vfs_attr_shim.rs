use crate::ProofTable;
use shuttle::sync::atomic::AtomicU64;

pub const IPC_SERVICE_VFSD: u64 = 1;
pub const VOLUME_SLOTS: usize = 16;

pub mod linux_abi {
    pub const O_CREAT: u64 = 0o100;
    pub const O_TRUNC: u64 = 0o1000;
    pub const O_TMPFILE: u64 = 0o20000000;
}

pub mod multitask {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct RemoteVfsAttrStamp {
        pub generation: u64,
        pub scope_generation: u64,
        pub provider_epoch: u64,
    }
}

pub mod ipc_ops {
    pub fn service_endpoint_epoch(_service: u64) -> Option<u64> {
        Some(1)
    }
}

pub struct RemoteVfsHandle;
impl RemoteVfsHandle {
    pub fn remote_id(&self) -> u64 {
        0
    }
    pub fn path_str(&self) -> &str {
        ""
    }
}

pub fn current_remote_vfs_handle(_fd: u64) -> Option<RemoteVfsHandle> {
    None
}

pub struct VfsIpcRequest {
    pub op: u16,
    pub fd: u64,
    pub remote_id: u64,
    pub arg0: u64,
    pub path_len: u32,
    pub path: [u8; 64],
    pub payload_len: u32,
    pub payload: [u8; 64],
}

pub struct VfsAttrTable {
    pub generations: [AtomicU64; VOLUME_SLOTS + 1],
    pub in_flight: [AtomicU64; VOLUME_SLOTS + 1],
    pub sequence: AtomicU64,
    pub unsettled_since: AtomicU64,
}

impl VfsAttrTable {
    pub fn new() -> Self {
        Self {
            generations: core::array::from_fn(|_| AtomicU64::new(1)),
            in_flight: core::array::from_fn(|_| AtomicU64::new(0)),
            sequence: AtomicU64::new(1),
            unsettled_since: AtomicU64::new(0),
        }
    }
}

pub static VFS_ATTR_STATE: ProofTable<VfsAttrTable> = ProofTable::new();
