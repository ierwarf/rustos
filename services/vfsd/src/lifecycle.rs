//! Per-process cwd policy on authenticated, boot-unique process IDs.
//!
//! Production PIDs come from the same non-recycling checked task ID allocator
//! as the process's first task. Losing an EXIT can retain an unreachable row,
//! not transfer its cwd to a successor. A lost FORK still loses inheritance
//! evidence: neither the child's current parent nor its parent's current path
//! can recover the exact fork-time cwd. Only a received FIFO fork applies it.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};

use rustos_user_abi::syscall::{
    LifecycleEventWire, LIFECYCLE_EVENT_EXIT, LIFECYCLE_EVENT_FORK, VFS_IPC_PATH_CAPACITY,
};

use crate::EINVAL;

const ENOSPC: i32 = 28;

/// One path per supported process slot, including any unreachable rows whose
/// EXIT evidence was lost. The VFS must never grow without bound or evict a
/// live process's cwd to admit another.
const MAX_CWD_ROWS: usize = 4096;

pub struct CwdTable {
    rows: BTreeMap<u64, String>,
    evidence_losses: u64,
    // The exceptional case where an observed fork cannot store its inherited
    // path. A conservative fixed-size range can refuse unseen results rather
    // than silently inventing root; established rows override the range.
    refused_forks: Option<(u64, u64)>,
}

impl CwdTable {
    pub const fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            evidence_losses: 0,
            refused_forks: None,
        }
    }

    fn refuse_fork(&mut self, pid: u64) {
        self.refused_forks = Some(
            self.refused_forks
                .map_or((pid, pid), |(first, last)| (first.min(pid), last.max(pid))),
        );
    }

    fn at_refused_fork(&self, pid: u64) -> bool {
        self.refused_forks
            .is_some_and(|(first, last)| (first..=last).contains(&pid))
    }

    /// An ordinary absent row means the default root. A fork that was known
    /// but could not be admitted does not get that guess.
    pub fn override_for(&self, pid: u64) -> Result<Option<&str>, i32> {
        if let Some(path) = self.rows.get(&pid) {
            Ok(Some(path.as_str()))
        } else if self.at_refused_fork(pid) {
            Err(ENOSPC)
        } else {
            Ok(None)
        }
    }

    pub fn path_for(&self, pid: u64) -> Result<&str, i32> {
        Ok(self.override_for(pid)?.unwrap_or("/"))
    }

    pub fn set_path(&mut self, pid: u64, path: &str) -> Result<(), i32> {
        if pid == 0 || !path.starts_with('/') || path.len() > VFS_IPC_PATH_CAPACITY {
            return Err(EINVAL);
        }
        if path == "/" && !self.at_refused_fork(pid) {
            self.rows.remove(&pid);
            return Ok(());
        }
        if self.rows.len() >= MAX_CWD_ROWS && !self.rows.contains_key(&pid) {
            return Err(ENOSPC);
        }
        self.rows.insert(pid, path.to_string());
        Ok(())
    }

    /// Overflow invalidates future inheritance from *missing* fork events,
    /// not the authoritative cwd already retained for known process IDs.
    /// Do not infer death from a failed/zero state probe; a live process can
    /// be temporarily invisible while replacing its address space in exec.
    pub fn note_evidence_loss(&mut self) -> u64 {
        self.evidence_losses = self.evidence_losses.saturating_add(1);
        self.evidence_losses
    }

    pub fn apply(&mut self, event: &LifecycleEventWire) {
        if event.pid == 0 {
            return;
        }
        match event.event {
            LIFECYCLE_EVENT_EXIT => {
                self.rows.remove(&event.pid);
            }
            LIFECYCLE_EVENT_FORK if event.parent_pid != 0 && event.parent_pid != event.pid => {
                match self.path_for(event.parent_pid).map(ToString::to_string) {
                    Ok(path) if self.set_path(event.pid, &path).is_ok() => {}
                    _ => self.refuse_fork(event.pid),
                }
            }
            _ => {}
        }
    }
}

impl Default for CwdTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::LIFECYCLE_EVENT_EXEC;

    fn event(kind: u16, pid: u64, parent_pid: u64) -> LifecycleEventWire {
        LifecycleEventWire {
            event: kind,
            pid,
            parent_pid,
            ..LifecycleEventWire::default()
        }
    }

    #[test]
    fn retained_cwd_survives_overflow_and_exec_but_not_exact_exit() {
        let mut cwd = CwdTable::new();
        cwd.set_path(10, "/usr/lib").unwrap();
        cwd.apply(&event(LIFECYCLE_EVENT_FORK, 11, 10));

        assert_eq!(cwd.note_evidence_loss(), 1);
        cwd.apply(&event(LIFECYCLE_EVENT_EXEC, 10, 0));
        assert_eq!(cwd.note_evidence_loss(), 2);
        assert_eq!(cwd.path_for(10), Ok("/usr/lib"));
        assert_eq!(cwd.path_for(11), Ok("/usr/lib"));

        // A fork not present in the evidence was never recovered or attached
        // to a parent's current cwd.
        cwd.set_path(10, "/tmp").unwrap();
        assert_eq!(cwd.path_for(12), Ok("/"));
        assert_eq!(cwd.path_for(11), Ok("/usr/lib"));
        cwd.apply(&event(LIFECYCLE_EVENT_EXIT, 10, 0));
        assert_eq!(cwd.path_for(10), Ok("/"));
        assert_eq!(cwd.path_for(11), Ok("/usr/lib"));
    }

    #[test]
    fn reads_and_root_only_children_do_not_materialize_default_rows() {
        let mut cwd = CwdTable::new();
        for pid in 1..=MAX_CWD_ROWS as u64 + 1 {
            assert_eq!(cwd.path_for(pid), Ok("/"));
        }
        cwd.apply(&event(LIFECYCLE_EVENT_FORK, 8000, 1));
        assert!(cwd.rows.is_empty());
        cwd.set_path(10, "/tmp").unwrap();
        assert_eq!(cwd.rows.len(), 1);
        cwd.set_path(10, "/").unwrap();
        assert!(cwd.rows.is_empty());
    }

    #[test]
    fn full_table_does_not_reset_a_known_cwd_or_invent_root_for_a_refused_fork() {
        let mut cwd = CwdTable::new();
        for pid in 1..=MAX_CWD_ROWS as u64 {
            cwd.set_path(pid, "/non-root").unwrap();
        }
        let new_pid = MAX_CWD_ROWS as u64 + 10;
        assert_eq!(cwd.set_path(new_pid, "/elsewhere"), Err(ENOSPC));
        assert_eq!(cwd.path_for(1), Ok("/non-root"));
        cwd.apply(&event(LIFECYCLE_EVENT_FORK, new_pid, 1));
        assert_eq!(cwd.path_for(new_pid), Err(ENOSPC));
        assert_eq!(cwd.path_for(new_pid + 1), Ok("/"));
        // An authenticated exit makes room; an explicit chdir can restore
        // even a refused child's known root directory.
        cwd.apply(&event(LIFECYCLE_EVENT_EXIT, 2, 0));
        assert_eq!(cwd.set_path(new_pid, "/"), Ok(()));
        assert_eq!(cwd.path_for(new_pid), Ok("/"));
        assert_eq!(cwd.rows.len(), MAX_CWD_ROWS);
    }

    #[test]
    fn malformed_events_do_not_rewrite_known_entries() {
        let mut cwd = CwdTable::new();
        cwd.set_path(10, "/a").unwrap();
        cwd.apply(&event(LIFECYCLE_EVENT_EXIT, 0, 0));
        cwd.apply(&event(LIFECYCLE_EVENT_FORK, 10, 10));
        assert_eq!(cwd.path_for(10), Ok("/a"));
    }
}
