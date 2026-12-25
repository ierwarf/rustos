//! Process security credentials, capabilities, and POSIX policy defaults.
//!
//! - **Owner:** `kernel-ps` stores per-process credentials, capabilities, and
//!   POSIX policy; personalities enforce transitions through these types.
//! - **Boundary:** `LinuxCapabilities::restrict_to` rejects any escalation;
//!   `logical_admin` tracks `[uid, gid, euid, egid] == 0`.
//! - **Lifecycle:** Created at spawn, carried across fork, filtered by
//!   `for_exec` across exec (`dumpable` resets; `no_new_privs` sticks).
//! - **Concurrency:** Value types mutated only under the owning `ProcessStateLock`.
//! - **Failure:** Disallowed capability transitions return `None`.
//! - **Forbidden:** No clearing `no_new_privs`, no stale duplicate credential copy.
//! - **Evidence:** `process_state::tests`.

use super::{DEFAULT_DESKTOP_GID, DEFAULT_DESKTOP_UID};
use crate::user::linux::{
    LinuxRlimit, RLIMIT_CORE, RLIMIT_MEMLOCK, RLIMIT_NOFILE, RLIMIT_NPROC, RLIMIT_STACK,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxCapabilities {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
}

impl LinuxCapabilities {
    pub const EMPTY: Self = Self {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    };

    /// Validate a Linux `capset` transition against the process's current sets:
    /// permitted may only drop bits, effective must be a subset of permitted,
    /// and inheritable cannot gain bits outside the existing inheritable | permitted.
    pub const fn restrict_to(self, next: Self) -> Option<Self> {
        if (next.permitted & !self.permitted) != 0
            || (next.effective & !next.permitted) != 0
            || (next.inheritable & !(self.inheritable | self.permitted)) != 0
        {
            return None;
        }
        Some(next)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessSecurityContext {
    pub(super) logical_admin: bool,
    uid: u32,
    gid: u32,
    euid: u32,
    egid: u32,
    /// Saved set-user/group ids (`setresuid`). The single owner of every
    /// process id a personality observes: Linux `setuid` and friends write
    /// here, so credential consumers (peer credentials, `/proc`, IPC stamps,
    /// `logical_admin`) never see a stale copy.
    suid: u32,
    sgid: u32,
    /// `PR_SET_NO_NEW_PRIVS`: one-way per-process flag. Inherited by fork and
    /// preserved across exec (`for_exec`); RustOS has no setuid/file-capability
    /// exec path, so recording it is the whole truthful behavior today.
    pub(super) no_new_privs: bool,
    /// `PR_SET_DUMPABLE` (0/1). Defaults to dumpable, inherited by fork and
    /// reset to dumpable by exec (`for_exec`), as Linux does for a process whose
    /// credentials did not change. RustOS produces no core dumps or ptrace
    /// attach checks that consume it yet.
    pub(super) dumpable: bool,
    /// `/proc/<pid>/oom_score_adj` in `-1000..=1000`. Inherited by fork and
    /// preserved across exec, as Linux does. RustOS ranks nothing by it: the
    /// job-group memory limit has no victim selection, so the value is
    /// recorded and read back but has no policy effect.
    pub(super) oom_score_adj: i16,
    pub(super) capabilities: LinuxCapabilities,
}

impl ProcessSecurityContext {
    pub const fn new(logical_admin: bool) -> Self {
        let uid = if logical_admin {
            0
        } else {
            DEFAULT_DESKTOP_UID
        };
        let gid = if logical_admin {
            0
        } else {
            DEFAULT_DESKTOP_GID
        };
        Self {
            logical_admin,
            uid,
            gid,
            euid: uid,
            egid: gid,
            suid: uid,
            sgid: gid,
            no_new_privs: false,
            dumpable: true,
            oom_score_adj: 0,
            capabilities: LinuxCapabilities::EMPTY,
        }
    }

    pub const fn new_with_credentials(
        logical_admin: bool,
        uid: u32,
        gid: u32,
        euid: u32,
        egid: u32,
    ) -> Self {
        Self {
            logical_admin,
            uid,
            gid,
            euid,
            egid,
            suid: euid,
            sgid: egid,
            no_new_privs: false,
            dumpable: true,
            oom_score_adj: 0,
            capabilities: LinuxCapabilities::EMPTY,
        }
    }

    /// Security context of the same process after a successful exec:
    /// credentials and `no_new_privs` carry over, everything image-specific
    /// (dumpable) is reset.
    pub const fn for_exec(self) -> Self {
        let mut next = Self::new_with_credentials(
            self.logical_admin,
            self.uid,
            self.gid,
            self.euid,
            self.egid,
        );
        next.suid = self.suid;
        next.sgid = self.sgid;
        next.no_new_privs = self.no_new_privs;
        next.oom_score_adj = self.oom_score_adj;
        next.capabilities = self.capabilities;
        next
    }

    pub const fn capabilities(self) -> LinuxCapabilities {
        self.capabilities
    }

    pub const fn oom_score_adj(self) -> i16 {
        self.oom_score_adj
    }

    pub const fn no_new_privs(self) -> bool {
        self.no_new_privs
    }

    pub const fn dumpable(self) -> bool {
        self.dumpable
    }

    pub fn is_logical_admin(self) -> bool {
        self.logical_admin
    }

    pub fn uid(self) -> u32 {
        self.uid
    }

    pub fn gid(self) -> u32 {
        self.gid
    }

    pub fn euid(self) -> u32 {
        self.euid
    }

    pub fn egid(self) -> u32 {
        self.egid
    }

    pub fn suid(self) -> u32 {
        self.suid
    }

    pub fn sgid(self) -> u32 {
        self.sgid
    }

    /// `(real, effective, saved)` of the user or the group id.
    pub fn ids(self, group: bool) -> [u32; 3] {
        if group {
            [self.gid, self.egid, self.sgid]
        } else {
            [self.uid, self.euid, self.suid]
        }
    }

    /// Replaces the user or group id triple. `logical_admin` follows the ids:
    /// a process that drops root is no longer root-equivalent for kernel policy.
    pub(super) fn set_ids(&mut self, group: bool, [real, effective, saved]: [u32; 3]) {
        if group {
            (self.gid, self.egid, self.sgid) = (real, effective, saved);
        } else {
            (self.uid, self.euid, self.suid) = (real, effective, saved);
        }
        self.logical_admin = self.uid == 0 && self.gid == 0 && self.euid == 0 && self.egid == 0;
    }
}

pub const LINUX_RLIMIT_COUNT: usize = 10;
pub const LINUX_DEFAULT_UMASK: u32 = 0o022;

#[derive(Clone, Copy, Debug)]
pub struct LinuxPosixPolicy {
    pub rlimits: [LinuxRlimit; LINUX_RLIMIT_COUNT],
    pub umask: u32,
    pub nice: i32,
    /// `0` means "own process_id" until explicitly inherited or modified.
    pub pgid: u64,
    /// `0` means "own process_id" until explicitly inherited or modified.
    pub sid: u64,
}

impl LinuxPosixPolicy {
    pub fn default_rlimits() -> [LinuxRlimit; LINUX_RLIMIT_COUNT] {
        let unlimited = LinuxRlimit {
            rlim_cur: u64::MAX,
            rlim_max: u64::MAX,
        };
        let mut limits = [unlimited; LINUX_RLIMIT_COUNT];
        let stack_bytes = rustos_user_abi::syscall::LINUX_DEFAULT_STACK_RLIMIT_BYTES;
        limits[RLIMIT_STACK as usize] = LinuxRlimit {
            rlim_cur: stack_bytes,
            rlim_max: stack_bytes,
        };
        limits[RLIMIT_CORE as usize] = LinuxRlimit {
            rlim_cur: 0,
            rlim_max: u64::MAX,
        };
        limits[RLIMIT_NPROC as usize] = LinuxRlimit {
            rlim_cur: 4096,
            rlim_max: 4096,
        };
        limits[RLIMIT_NOFILE as usize] = LinuxRlimit {
            rlim_cur: 1024,
            rlim_max: 4096,
        };
        limits[RLIMIT_MEMLOCK as usize] = LinuxRlimit {
            rlim_cur: stack_bytes,
            rlim_max: stack_bytes,
        };
        limits
    }

    pub fn new() -> Self {
        Self {
            rlimits: Self::default_rlimits(),
            umask: LINUX_DEFAULT_UMASK,
            nice: 0,
            pgid: 0,
            sid: 0,
        }
    }

    pub const fn effective_pgid(&self, own_pid: u64) -> u64 {
        if self.pgid == 0 { own_pid } else { self.pgid }
    }

    pub const fn effective_sid(&self, own_pid: u64) -> u64 {
        if self.sid == 0 { own_pid } else { self.sid }
    }
}
