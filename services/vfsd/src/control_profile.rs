//! Compile-time diagnostic only. Every 64th operation per family gets wall
//! intervals; logging happens after the intervals. Never a shipping timing run.

use core::sync::atomic::{AtomicU32, Ordering};
use rustos_svc_runtime::syscall::monotonic_nanos;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Seek,
    Getdents,
}

static TICKETS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

pub(super) fn ticket(id: u64) -> u64 {
    if option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some()
        && rustos_user_abi::syscall::vfs_sample_control_description(id)
    {
        id
    } else {
        0
    }
}

pub(super) fn root_exchange(op: u16, id: u64, start: Option<u64>, received: i64) {
    let Some(start) = start else { return };
    let end = monotonic_nanos();
    super::debug_line(&alloc::format!(
        "vfs-turn stage=root-client op={op} id={id:016x} begin={start} end={end} reply={received}"
    ));
}

pub(super) struct Turn {
    op: u16,
    id: u64,
    pid: u64,
    begin: u64,
}

impl Turn {
    pub(super) fn begin(request: &rustos_user_abi::syscall::VfsIpcRequest) -> Option<Self> {
        use rustos_user_abi::syscall::*;
        let id = ticket(match request.op {
            VFS_IPC_OP_OPENAT => request.arg3,
            VFS_IPC_OP_CLOSE | VFS_IPC_OP_CHECKPOINT_ACK => request.remote_id,
            _ => return None,
        });
        (id != 0).then(|| Self {
            op: request.op, id, pid: request.pid, begin: monotonic_nanos(),
        })
    }

    pub(super) fn finish(self, end: u64, reply_recv: i64) {
        super::debug_line(&alloc::format!(
            "vfs-turn stage=provider op={} id={:016x} pid={} begin={} end={end} next={reply_recv}",
            self.op, self.id, self.pid, self.begin,
        ));
    }
}

pub(super) struct Span {
    kind: Kind,
    pid: u64,
    start: Option<u64>,
    first: Option<u64>,
}

impl Span {
    #[inline]
    pub(super) fn new(kind: Kind, pid: u64) -> Self {
        let start = (option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some()
            && TICKETS[kind as usize].fetch_add(1, Ordering::Relaxed) % 64 == 0)
            .then(monotonic_nanos);
        Self {
            kind,
            pid,
            start,
            first: None,
        }
    }

    #[inline]
    pub(super) fn mark(&mut self) {
        if self.start.is_some() {
            self.first = Some(monotonic_nanos());
        }
    }

}

impl Drop for Span {
    fn drop(&mut self) {
        let Some(start) = self.start else { return };
        let end = monotonic_nanos();
        let (Some(total), Some(first)) = (
            end.checked_sub(start),
            self.first.unwrap_or(start).checked_sub(start),
        ) else {
            return;
        };
        let kind = match self.kind {
            Kind::Seek => "seek",
            Kind::Getdents => "getdents",
        };
        super::debug_line(&alloc::format!(
            "vfsd: control-profile op={kind} pid={} first_ns={first} total_ns={total}",
            self.pid
        ));
    }
}
