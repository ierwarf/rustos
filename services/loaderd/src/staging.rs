//! Prepare-stage policy for loader image staging.
//!
//! - **Owner:** loaderd. These are the pure decisions of the prepare phase that
//!   `image_staging` executes: which waits belong to PREPARE, what budget each
//!   spends, and what the bounded record table reports about its occupancy.
//! - **Boundary:** the main and ELF interpreter snapshot waits are PREPARE
//!   stages, driven by the receive owner's wake or bounded timer. A caller
//!   POLL only drives VFS in compatibility mode. COMMIT does not open these
//!   two snapshots. PE import snapshots, release staging and image probes
//!   are not converted; see
//!   `docs/ai/abi/loader-scheduling.md`.
//! - **Lifecycle:** an active record holds the thread-bound VFS ticket, whereas
//!   `Prepared` holds the sealed results or terminal error with no active
//!   ticket. An image can only commit in the exact caller POLL that takes the
//!   prepared record out of the table; every other exit (timeout,
//!   CANCEL, owner reply failure, loader restart, refusal) drops the record,
//!   which closes the fds and cancels the vfsd job, so undo is exact and
//!   idempotent.
//! - **Concurrency:** single receive owner; the table is never shared.
//! - **Failure:** a full table is the typed cheap refusal `NotAccepted`
//!   (`LOADER_WORK_BUSY`), never a queue.
//! - **Forbidden:** a nested blocking `open` of the interpreter inside the
//!   commit turn, a fresh full-length timeout per stage, and any stage budget
//!   that outlives the request deadline.
use rustos_user_abi::performance::{
    EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS, IPC_BOOT_CONTROL_HARD_LIMIT_MS,
};
use rustos_user_abi::syscall::{
    LOADER_OP_VALIDATE_IMAGE, VFS_EXECUTABLE_SNAPSHOT_MAX_LEASE_MS,
};

const NANOS_PER_MILLI: u64 = 1_000_000;

/// PREPARE completion is receiver-owned only when both clients and the
/// loader enabled their authenticated notification path.
pub fn receiver_completion_endpoint(requested: bool, loader_endpoint: u64) -> u64 {
    if requested { loader_endpoint } else { 0 }
}

/// A coalesced wake prompts a pass over active records; a timer probes only
/// due records. Neither hint can advance an expired or already terminal lease.
pub fn preparation_due(now: u64, lease_end: u64, poll_at: Option<u64>, hinted: bool) -> bool {
    now < lease_end && poll_at.is_some_and(|end| hinted || end <= now)
}

/// Absolute end instant of one snapshot PREPARE stage started at `now_ns`.
///
/// The stage spends only what is left of the request deadline, capped by the
/// per-snapshot lease. A request that is itself short (a boot-critical caller)
/// uses the hard transfer limit so a tiny remainder cannot be widened.
pub fn snapshot_stage_end(now_ns: u64, request_deadline_ns: u64) -> u64 {
    let remaining = request_deadline_ns.saturating_sub(now_ns);
    let cap_ms = if remaining <= IPC_BOOT_CONTROL_HARD_LIMIT_MS * NANOS_PER_MILLI {
        EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS
    } else {
        VFS_EXECUTABLE_SNAPSHOT_MAX_LEASE_MS
    };
    request_deadline_ns.min(now_ns.saturating_add(cap_ms * NANOS_PER_MILLI))
}

/// What the PREPARE phase does once the primary snapshot has arrived.
#[derive(Debug, Eq, PartialEq)]
pub enum AfterMain<'a> {
    /// Nothing else to wait for; the next step is the commit turn.
    Complete,
    /// The dynamic linker must become resident first (one more PREPARE stage).
    StageInterpreter(&'a str),
}

/// Decides whether an interpreter stage is needed. A validate-only request and
/// an operation that will refuse the image format never spend a vfsd job.
pub fn after_main(op: u16, format_allowed: bool, interpreter: Option<&str>) -> AfterMain<'_> {
    match interpreter {
        Some(path) if op != LOADER_OP_VALIDATE_IMAGE && format_allowed => {
            AfterMain::StageInterpreter(path)
        }
        _ => AfterMain::Complete,
    }
}

/// Occupancy and refusal evidence for the bounded record table. Counters let a
/// measurement distinguish "table too small" from "storage is slow" instead of
/// adding capacity blindly.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StageStats {
    pub begun: u64,
    pub refused_full: u64,
    pub interpreter_stages: u64,
    pub committed: u64,
    pub undone: u64,
    /// PREPARE probes that reached a vfsd ticket, and how many of those found
    /// the job still running. The second is the empty-poll count of the wake
    /// design: it should stay near zero when vfsd's completion wake is wired.
    pub polls: u64,
    pub pending_polls: u64,
    pub high_water: u32,
}

impl StageStats {
    pub const fn new() -> Self {
        Self { begun: 0, refused_full: 0, interpreter_stages: 0, committed: 0, undone: 0, polls: 0, pending_polls: 0, high_water: 0 }
    }
    pub fn note_begun(&mut self, in_use: u32) {
        self.begun += 1;
        self.high_water = self.high_water.max(in_use);
    }
    /// Returns whether this refusal should be logged (first, then powers of two).
    pub fn note_refused_full(&mut self) -> bool {
        self.refused_full += 1;
        self.refused_full.is_power_of_two()
    }
    pub fn note_interpreter_stage(&mut self) {
        self.interpreter_stages += 1;
    }
    pub fn note_committed(&mut self) {
        self.committed += 1;
    }
    pub fn note_poll(&mut self, pending: bool) {
        self.polls += 1;
        self.pending_polls += u64::from(pending);
    }
    pub fn note_undone(&mut self) {
        self.undone += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{LOADER_OP_EXEC_TARGET, LOADER_OP_SPAWN_EXEC};

    const MS: u64 = NANOS_PER_MILLI;

    #[test]
    fn absent_opt_in_or_loader_grant_preserves_direct_wake() {
        assert_eq!(receiver_completion_endpoint(false, 23), 0);
        assert_eq!(receiver_completion_endpoint(true, 0), 0);
        assert_eq!(receiver_completion_endpoint(true, 23), 23);
    }

    #[test]
    fn only_hints_or_due_timers_probe_live_waiting_records() {
        assert!(preparation_due(12, 100, Some(50), true));
        assert!(preparation_due(12, 100, Some(55), true)); // same hint, second slot
        assert!(!preparation_due(12, 100, Some(50), false));
        assert!(preparation_due(50, 100, Some(50), false));
        assert!(!preparation_due(100, 100, Some(50), true));
        assert!(!preparation_due(12, 100, None, true)); // terminal or legacy
    }

    #[test]
    fn a_stage_never_outlives_the_request_deadline() {
        let now = 10_000 * MS;
        // Short request: capped by the request, not by the snapshot lease.
        assert_eq!(snapshot_stage_end(now, now + 100 * MS), now + 100 * MS);
        // Short request with room above the hard limit still uses the hard limit.
        assert_eq!(
            snapshot_stage_end(now, now + IPC_BOOT_CONTROL_HARD_LIMIT_MS * MS),
            now + EXECUTABLE_SNAPSHOT_HARD_LIMIT_MS * MS
        );
        // Long request: the per-snapshot lease cap applies.
        let long = now + 3 * VFS_EXECUTABLE_SNAPSHOT_MAX_LEASE_MS * MS;
        assert_eq!(
            snapshot_stage_end(now, long),
            now + VFS_EXECUTABLE_SNAPSHOT_MAX_LEASE_MS * MS
        );
        // Expired request yields an already-expired end, never a fresh budget.
        assert!(snapshot_stage_end(now, now - 1) <= now);
    }

    #[test]
    fn the_interpreter_stage_spends_only_the_remaining_budget() {
        let start = 1_000 * MS;
        let deadline = start + 300 * MS;
        let main_end = snapshot_stage_end(start, deadline);
        // The main stage consumed 250 ms; the interpreter has 50 ms left.
        let later = start + 250 * MS;
        let interp_end = snapshot_stage_end(later, deadline);
        assert!(main_end <= deadline && interp_end <= deadline);
        assert_eq!(interp_end, deadline);
    }

    #[test]
    fn interpreter_stage_only_when_a_commit_will_need_it() {
        assert_eq!(
            after_main(LOADER_OP_SPAWN_EXEC, true, Some("/lib/ld.so")),
            AfterMain::StageInterpreter("/lib/ld.so")
        );
        assert_eq!(after_main(LOADER_OP_EXEC_TARGET, true, None), AfterMain::Complete);
        assert_eq!(
            after_main(LOADER_OP_VALIDATE_IMAGE, true, Some("/lib/ld.so")),
            AfterMain::Complete
        );
        assert_eq!(
            after_main(LOADER_OP_EXEC_TARGET, false, Some("/lib/ld.so")),
            AfterMain::Complete
        );
    }

    #[test]
    fn refusal_logging_is_sampled_and_occupancy_is_a_high_water_mark() {
        let mut stats = StageStats::new();
        let mut logged = [false; 6];
        for slot in &mut logged {
            *slot = stats.note_refused_full();
        }
        assert_eq!(logged, [true, true, false, true, false, false]);
        stats.note_begun(1);
        stats.note_begun(2);
        stats.note_begun(1);
        assert_eq!((stats.begun, stats.high_water), (3, 2));
    }
}
