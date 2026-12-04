//! Compile-time diagnostic only. Every 64th operation per family gets wall
//! intervals; logging happens after the intervals. Never a shipping timing run.

use core::sync::atomic::{AtomicU32, Ordering};
use rustos_svc_runtime::syscall::monotonic_nanos;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Open,
    Close,
    Seek,
    Getdents,
    RootOpen,
    RootClose,
    RootMutate,
    RootCompact,
}

static TICKETS: [AtomicU32; 8] = [const { AtomicU32::new(0) }; 8];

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

    pub(super) fn rootd(op: u16) -> Option<Self> {
        use rustos_user_abi::syscall::*;
        if option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_none() {
            return None;
        }
        Some(Self::new(
            match op {
                COMMERCIAL_MAX_ROOTD_OP_PROVIDER_CHARGE_CHECKPOINT_BATCH => Kind::RootOpen,
                COMMERCIAL_MAX_ROOTD_OP_CHECKPOINT_MUTATE_PROVIDER_RELEASE => Kind::RootClose,
                COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_MUTATE => Kind::RootMutate,
                COMMERCIAL_MAX_ROOTD_OP_SERVICE_CHECKPOINT_COMPACT => Kind::RootCompact,
                _ => return None,
            },
            0,
        ))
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
            Kind::Open => "open",
            Kind::Close => "close",
            Kind::Seek => "seek",
            Kind::Getdents => "getdents",
            Kind::RootOpen => "rootd-open",
            Kind::RootClose => "rootd-close",
            Kind::RootMutate => "rootd-mutate",
            Kind::RootCompact => "rootd-compact",
        };
        super::debug_line(&alloc::format!(
            "vfsd: control-profile op={kind} pid={} first_ns={first} total_ns={total}",
            self.pid
        ));
    }
}
