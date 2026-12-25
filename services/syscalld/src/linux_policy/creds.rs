//! Per-process Linux credential policy cache owned by `syscalld`.
//!
//! - **Owner:** `syscalld` holds cached uid/gid/euid/egid state for compact
//!   fast-id getters; authoritative credentials and limits remain in Ring0.
//! - **Boundary:** Request identity is verified against kernel-stamped sender
//!   pid/tid before reading or initializing credential state.
//! - **Lifecycle:** Lazily populated on first getter, cloned on fork, removed
//!   on exit, cleared on uncertain lifecycle drain baseline.
//! - **Concurrency:** Serialized under `PROCESS_POLICY` spin mutex; never held
//!   across IPC or broker syscalls.
//! - **Failure:** Malformed envelopes or mismatched sender identities return
//!   explicit `EINVAL`/`EACCES`.
//! - **Forbidden:** No PID-only authority or stale MRU cache survival past
//!   process exit or policy clear.
//! - **Evidence:** `linux-syscall-offload`, `service-call-authority`.

use alloc::collections::btree_map::BTreeMap;
use core::mem::size_of;
use core::ops::Deref;

use rustos_user_abi::syscall::{
    identity_is_exact_sender, LinuxSyscallOffloadFastRequest, LinuxSyscallOffloadFastResponse,
    SYSCALL_OFFLOAD_ABI_VERSION, SYSCALL_OFFLOAD_OP_LINUX_GETEGID,
    SYSCALL_OFFLOAD_OP_LINUX_GETEUID, SYSCALL_OFFLOAD_OP_LINUX_GETGID,
    SYSCALL_OFFLOAD_OP_LINUX_GETUID,
};
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

use crate::errno;

#[derive(Clone, Copy, Debug)]
pub(super) struct LinuxPolicyState {
    credentials: Credentials,
    parent_pid: u64,
}

#[derive(Clone, Copy, Debug)]
struct Credentials {
    uid: u32,
    gid: u32,
    euid: u32,
    egid: u32,
}

#[derive(Clone, Copy, Debug)]
pub enum IdKind {
    Uid,
    Gid,
    Euid,
    Egid,
}

pub(super) struct ProcessPolicyTable {
    map: BTreeMap<u64, LinuxPolicyState>,
    last_id: Option<(u64, Credentials)>,
}

impl ProcessPolicyTable {
    const fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            last_id: None,
        }
    }

    fn insert(&mut self, pid: u64, state: LinuxPolicyState) -> Option<LinuxPolicyState> {
        if self.last_id.is_some_and(|(cached, _)| cached == pid) {
            self.last_id = None;
        }
        self.map.insert(pid, state)
    }

    fn remove(&mut self, pid: &u64) -> Option<LinuxPolicyState> {
        if self.last_id.is_some_and(|(cached, _)| cached == *pid) {
            self.last_id = None;
        }
        self.map.remove(pid)
    }

    fn clear(&mut self) {
        self.last_id = None;
        self.map.clear();
    }
}

impl Deref for ProcessPolicyTable {
    type Target = BTreeMap<u64, LinuxPolicyState>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

pub(super) static PROCESS_POLICY: Mutex<ProcessPolicyTable> = Mutex::new(ProcessPolicyTable::new());

fn lookup_or_init_creds(
    policy: &mut ProcessPolicyTable,
    pid: u64,
    default_creds: impl FnOnce(&mut ProcessPolicyTable) -> Credentials,
) -> Credentials {
    if let Some((cached_pid, creds)) = policy.last_id {
        if cached_pid == pid {
            return creds;
        }
    }
    let creds = if let Some(state) = policy.map.get(&pid) {
        state.credentials
    } else {
        default_creds(policy)
    };
    policy.last_id = Some((pid, creds));
    creds
}

/// Fast path for compact ID getters (`getuid`/`getgid`/`geteuid`/`getegid`).
/// Operates directly on the 40-byte request and 32-byte response without
/// zero-filling full ~1 KiB offload frames.
pub fn handle_fast_id_request(
    request: &LinuxSyscallOffloadFastRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> LinuxSyscallOffloadFastResponse {
    let mut fast = LinuxSyscallOffloadFastResponse {
        version: SYSCALL_OFFLOAD_ABI_VERSION,
        op: request.op,
        ..LinuxSyscallOffloadFastResponse::default()
    };
    if request.version != SYSCALL_OFFLOAD_ABI_VERSION || request.reserved0 != 0 {
        fast.status = errno::EINVAL;
        return fast;
    }
    if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
        fast.status = errno::EACCES;
        return fast;
    }
    let kind = match request.op {
        SYSCALL_OFFLOAD_OP_LINUX_GETUID => IdKind::Uid,
        SYSCALL_OFFLOAD_OP_LINUX_GETGID => IdKind::Gid,
        SYSCALL_OFFLOAD_OP_LINUX_GETEUID => IdKind::Euid,
        SYSCALL_OFFLOAD_OP_LINUX_GETEGID => IdKind::Egid,
        _ => {
            fast.status = errno::EINVAL;
            return fast;
        }
    };
    let mut policy = policy_db().lock();
    let creds = lookup_or_init_creds(&mut policy, request.pid, |db| {
        let state = LinuxPolicyState {
            credentials: Credentials {
                uid: request.uid,
                gid: request.gid,
                euid: request.euid,
                egid: request.egid,
            },
            parent_pid: 0,
        };
        let creds = state.credentials;
        db.map.insert(request.pid, state);
        creds
    });
    let value = match kind {
        IdKind::Uid => creds.uid,
        IdKind::Gid => creds.gid,
        IdKind::Euid => creds.euid,
        IdKind::Egid => creds.egid,
    };
    fast.payload_len = size_of::<u32>() as u32;
    fast.payload[..size_of::<u32>()].copy_from_slice(&value.to_le_bytes());
    fast
}

pub(super) fn policy_db() -> &'static Mutex<ProcessPolicyTable> {
    &PROCESS_POLICY
}


pub(super) fn fork_creds(child_pid: u64, parent_pid: u64) {
    let mut policy = PROCESS_POLICY.lock();
    if let Some(mut parent) = policy.get(&parent_pid).copied() {
        parent.parent_pid = parent_pid;
        policy.insert(child_pid, parent);
    } else {
        policy.remove(&child_pid);
    }
}

pub(super) fn remove_creds(dead_pid: u64) {
    PROCESS_POLICY.lock().remove(&dead_pid);
}

pub(super) fn clear_creds() {
    PROCESS_POLICY.lock().clear();
}
