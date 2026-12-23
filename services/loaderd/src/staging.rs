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
//!   ticket. When every required stage is already local (`TicketState::Local`),
//!   `begin` fast-forwards inline and commits in the caller's initial RPC
//!   without consuming a lease slot or emitting a notification. Otherwise, an
//!   image can only commit in the exact caller POLL that takes the prepared
//!   record out of the table; every other exit (timeout, CANCEL, owner reply
//!   failure, loader restart, refusal) drops the record, which closes the fds
//!   and cancels the vfsd job, so undo is exact and idempotent.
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
    LOADER_OP_POLL_WORK, LOADER_OP_VALIDATE_IMAGE, LOADER_WORK_BUSY,
    VFS_EXECUTABLE_SNAPSHOT_MAX_LEASE_MS,
};

const NANOS_PER_MILLI: u64 = 1_000_000;

/// Maximum synchronous prepare transitions permitted in one turn: primary
/// image admission plus at most one optional ELF interpreter stage.
pub const MAX_INLINE_PREPARE_STEPS: usize = 2;

/// Current execution state of a staging record's active ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageProgress {
    /// Waiting on a remote `vfsd` job; do not poll again in this turn.
    WaitingRemote,
    /// Ticket is already local and ready to advance synchronously.
    ReadyLocal,
    /// Terminal prepared image or error; no active ticket remains.
    Prepared,
}

/// Whether `begin` commits inline or parks a remote stage under a lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeginDisposition {
    /// All required stages completed inline; reply now without a lease slot.
    InlineReady,
    /// A remote stage remains active; store a lease and reply `PENDING`.
    LeasePending,
}

/// Drives one PREPARE turn within [`MAX_INLINE_PREPARE_STEPS`].
///
/// - When `poll_initial` is `false` (`begin`), only [`StageProgress::ReadyLocal`]
///   stages advance so remote `vfsd` tickets are never polled synchronously
///   during admission.
/// - When `poll_initial` is `true` (`pump` or compatibility `POLL_WORK`), the
///   active non-prepared stage is polled once, then any newly ready successor
///   advances inline within the same step bound.
///
/// Returns `true` iff this turn newly reached [`StageProgress::Prepared`] and
/// `notify_client` is `true`, guaranteeing at most one completion wake.
pub fn advance_prepare_turn(
    initial: StageProgress,
    poll_initial: bool,
    notify_client: bool,
    mut prepare_one: impl FnMut() -> StageProgress,
) -> bool {
    let mut state = initial;
    if state == StageProgress::Prepared {
        return false;
    }
    let mut steps = 0;
    if poll_initial {
        state = prepare_one();
        steps = 1;
    }
    while steps < MAX_INLINE_PREPARE_STEPS && state == StageProgress::ReadyLocal {
        state = prepare_one();
        steps += 1;
    }
    notify_client && state == StageProgress::Prepared
}

pub fn begin_disposition(progress: StageProgress) -> BeginDisposition {
    if progress == StageProgress::Prepared {
        BeginDisposition::InlineReady
    } else {
        BeginDisposition::LeasePending
    }
}

/// Byte-progress counters reported in a `LoaderSpawnResponse`.
///
/// On an initial `BEGIN` reply, `loader_client` only retries `LOADER_WORK_BUSY`
/// when zero progress is reported, so suppress partial main-image progress on
/// that exact refusal while keeping continuation `POLL_WORK` counters intact.
pub fn response_progress_bytes(
    reply_op: u16,
    status: i32,
    completed: u64,
    total: u64,
) -> (u64, u64) {
    if reply_op != LOADER_OP_POLL_WORK && status == LOADER_WORK_BUSY {
        (0, 0)
    } else {
        (completed, total)
    }
}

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
    use crate::launch_leases::{LaunchLeases, LeaseError};
    use rustos_user_abi::syscall::{LOADER_OP_EXEC_TARGET, LOADER_OP_SPAWN_EXEC};

    const MS: u64 = NANOS_PER_MILLI;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum FakeTicket {
        Local(u64),
        Remote { ready: bool, bytes: u64 },
    }

    impl FakeTicket {
        fn progress(self) -> StageProgress {
            match self {
                Self::Local(_) | Self::Remote { ready: true, .. } => StageProgress::ReadyLocal,
                Self::Remote { ready: false, .. } => StageProgress::WaitingRemote,
            }
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum FakeStage {
        Main(FakeTicket),
        Interpreter { main_bytes: u64, ticket: FakeTicket },
        Prepared(Result<u64, i32>),
    }

    struct FakeHarness {
        leases: LaunchLeases<FakeStage, 2>,
        stats: StageStats,
        notifies: usize,
        vfs_polls: usize,
        interp: Option<FakeTicket>,
    }

    impl FakeHarness {
        fn new(interp: Option<FakeTicket>) -> Self {
            Self {
                leases: LaunchLeases::new(),
                stats: StageStats::new(),
                notifies: 0,
                vfs_polls: 0,
                interp,
            }
        }

        fn progress(stage: &FakeStage) -> StageProgress {
            match stage {
                FakeStage::Main(FakeTicket::Local(_))
                | FakeStage::Interpreter { ticket: FakeTicket::Local(_), .. } => {
                    StageProgress::ReadyLocal
                }
                FakeStage::Main(FakeTicket::Remote { .. })
                | FakeStage::Interpreter { ticket: FakeTicket::Remote { .. }, .. } => {
                    StageProgress::WaitingRemote
                }
                FakeStage::Prepared(_) => StageProgress::Prepared,
            }
        }

        fn step(stage: &mut FakeStage, interp: Option<FakeTicket>, vfs_polls: &mut usize, stats: &mut StageStats) -> StageProgress {
            let next = match core::mem::replace(stage, FakeStage::Prepared(Err(22))) {
                FakeStage::Main(FakeTicket::Local(bytes)) => {
                    stats.note_poll(false);
                    match interp {
                        Some(ticket) => {
                            stats.note_interpreter_stage();
                            FakeStage::Interpreter { main_bytes: bytes, ticket }
                        }
                        None => FakeStage::Prepared(Ok(bytes)),
                    }
                }
                FakeStage::Main(FakeTicket::Remote { ready: false, bytes }) => {
                    *vfs_polls += 1;
                    stats.note_poll(true);
                    FakeStage::Main(FakeTicket::Remote { ready: false, bytes })
                }
                FakeStage::Main(FakeTicket::Remote { ready: true, bytes }) => {
                    *vfs_polls += 1;
                    stats.note_poll(false);
                    match interp {
                        Some(ticket) => {
                            stats.note_interpreter_stage();
                            FakeStage::Interpreter { main_bytes: bytes, ticket }
                        }
                        None => FakeStage::Prepared(Ok(bytes)),
                    }
                }
                FakeStage::Interpreter { main_bytes, ticket: FakeTicket::Local(_) } => {
                    stats.note_poll(false);
                    FakeStage::Prepared(Ok(main_bytes))
                }
                FakeStage::Interpreter { main_bytes, ticket: FakeTicket::Remote { ready: false, bytes } } => {
                    *vfs_polls += 1;
                    stats.note_poll(true);
                    FakeStage::Interpreter { main_bytes, ticket: FakeTicket::Remote { ready: false, bytes } }
                }
                FakeStage::Interpreter { main_bytes, ticket: FakeTicket::Remote { ready: true, .. } } => {
                    *vfs_polls += 1;
                    stats.note_poll(false);
                    FakeStage::Prepared(Ok(main_bytes))
                }
                ready @ FakeStage::Prepared(_) => ready,
            };
            *stage = next;
            Self::progress(stage)
        }

        fn begin(&mut self, owner: (u64, u64), deadline: u64, main: FakeTicket) -> Result<u64, u64> {
            let mut stage = FakeStage::Main(main);
            let interp = self.interp;
            let notify = advance_prepare_turn(Self::progress(&stage), false, false, || {
                Self::step(&mut stage, interp, &mut self.vfs_polls, &mut self.stats)
            });
            assert!(!notify);
            if begin_disposition(Self::progress(&stage)) == BeginDisposition::InlineReady {
                self.stats.note_begun(self.leases.in_use());
                self.stats.note_committed();
                return match stage {
                    FakeStage::Prepared(Ok(bytes)) => Ok(bytes),
                    other => panic!("unexpected inline stage: {other:?}"),
                };
            }
            let id = self.leases.insert(owner, deadline, stage).ok().unwrap();
            self.stats.note_begun(self.leases.in_use());
            Err(id)
        }

        fn pump(&mut self, now: u64, hinted: bool, loader_endpoint: u64) {
            let receiver_ep = receiver_completion_endpoint(true, loader_endpoint);
            let interp = self.interp;
            let vfs_polls = &mut self.vfs_polls;
            let stats = &mut self.stats;
            let notifies = &mut self.notifies;
            self.leases.for_each_value_mut(|_, _, end, stage| {
                let poll_at = match stage {
                    FakeStage::Prepared(_) => None,
                    _ => Some(end),
                };
                if preparation_due(now, end, poll_at, hinted) {
                    let notify = advance_prepare_turn(
                        Self::progress(stage),
                        true,
                        receiver_ep != 0,
                        || Self::step(stage, interp, vfs_polls, stats),
                    );
                    if notify {
                        *notifies += 1;
                    }
                }
            });
        }

        fn mark_remote_ready(&mut self, id: u64, owner: (u64, u64), deadline: u64) {
            let stage = self.leases.get_mut(id, owner, deadline).unwrap();
            match stage {
                FakeStage::Main(FakeTicket::Remote { ready, .. })
                | FakeStage::Interpreter { ticket: FakeTicket::Remote { ready, .. }, .. } => {
                    *ready = true;
                }
                other => panic!("expected remote stage, got {other:?}"),
            }
        }
    }

    #[test]
    fn inline_local_static_completes_in_begin_without_lease_or_notify() {
        let mut h = FakeHarness::new(None);
        assert_eq!(h.begin((10, 1), 100 * MS, FakeTicket::Local(4096)), Ok(4096));
        assert_eq!(h.leases.in_use(), 0);
        assert_eq!(h.notifies, 0);
        assert_eq!(h.vfs_polls, 0);
        assert_eq!((h.stats.begun, h.stats.committed, h.stats.high_water), (1, 1, 0));
    }

    #[test]
    fn inline_local_dynamic_completes_in_begin_without_extra_poll() {
        let mut h = FakeHarness::new(Some(FakeTicket::Local(2048)));
        assert_eq!(h.begin((10, 2), 100 * MS, FakeTicket::Local(8192)), Ok(8192));
        assert_eq!(h.leases.in_use(), 0);
        assert_eq!(h.notifies, 0);
        assert_eq!(h.vfs_polls, 0);
        assert_eq!(h.stats.interpreter_stages, 1);
        assert_eq!((h.stats.begun, h.stats.committed, h.stats.high_water), (1, 1, 0));
    }

    #[test]
    fn hybrid_local_main_remote_interp_skips_main_and_wakes_once() {
        let owner = (11, 3);
        let deadline = 100 * MS;
        let mut h = FakeHarness::new(Some(FakeTicket::Remote { ready: false, bytes: 2048 }));
        let id = h.begin(owner, deadline, FakeTicket::Local(4096)).unwrap_err();
        assert_eq!(h.leases.in_use(), 1);
        assert_eq!(h.notifies, 0);
        assert_eq!(h.vfs_polls, 0);
        assert_eq!(h.stats.interpreter_stages, 1);
        assert!(matches!(
            h.leases.get_mut(id, owner, deadline),
            Ok(FakeStage::Interpreter { main_bytes: 4096, ticket: FakeTicket::Remote { ready: false, .. } })
        ));
        h.mark_remote_ready(id, owner, deadline);
        h.pump(10 * MS, true, 23);
        assert_eq!(h.notifies, 1);
        assert_eq!(h.vfs_polls, 1);
        assert_eq!(
            h.leases.take_ready(id, owner, deadline, |s| matches!(s, FakeStage::Prepared(_))).unwrap().unwrap().value,
            FakeStage::Prepared(Ok(4096))
        );
        // Repeat wake after terminal take does not notify again.
        h.pump(11 * MS, true, 23);
        assert_eq!(h.notifies, 1);
    }

    #[test]
    fn remote_main_local_interp_advances_straight_to_prepared() {
        let owner = (12, 4);
        let deadline = 100 * MS;
        let mut h = FakeHarness::new(Some(FakeTicket::Local(1024)));
        let id = h.begin(owner, deadline, FakeTicket::Remote { ready: false, bytes: 6144 }).unwrap_err();
        assert_eq!(h.leases.in_use(), 1);
        assert_eq!(h.notifies, 0);
        assert_eq!(h.vfs_polls, 0);
        // Completion wake for Main(Remote) advances both Main and local Interpreter in one turn.
        h.mark_remote_ready(id, owner, deadline);
        h.pump(20 * MS, true, 23);
        assert_eq!(h.notifies, 1);
        assert_eq!(h.vfs_polls, 1);
        assert_eq!(h.stats.interpreter_stages, 1);
        assert_eq!(
            h.leases.take_ready(id, owner, deadline, |s| matches!(s, FakeStage::Prepared(_))).unwrap().unwrap().value,
            FakeStage::Prepared(Ok(6144))
        );
    }

    #[test]
    fn cancel_expiry_owner_mismatch_and_step_bound_remain_intact() {
        let owner = (13, 5);
        let deadline = 50 * MS;
        let mut h = FakeHarness::new(Some(FakeTicket::Remote { ready: false, bytes: 1024 }));
        let id = h.begin(owner, deadline, FakeTicket::Local(4096)).unwrap_err();
        // Wrong work id, owner, or lease deadline cannot inspect or take the lease.
        assert_eq!(h.leases.get_mut(id + 1, owner, deadline), Err(LeaseError::Unknown));
        assert_eq!(h.leases.get_mut(id, (13, 6), deadline), Err(LeaseError::Owner));
        assert_eq!(h.leases.get_mut(id, owner, deadline + 1), Err(LeaseError::Lease));
        assert!(h.leases.cancel_owner(id, (13, 6)).is_none());
        // Expired hint cannot advance a lease.
        h.mark_remote_ready(id, owner, deadline);
        h.pump(deadline, true, 23);
        assert_eq!(h.notifies, 0);
        assert_eq!(h.vfs_polls, 0);
        // Exact cancel removes it once and expiry sees nothing left.
        assert!(h.leases.cancel_owner(id, owner).is_some());
        assert!(h.leases.cancel_owner(id, owner).is_none());
        assert!(h.leases.expire_one(deadline).is_none());

        // Even a buggy ticket that stays ReadyLocal forever stops after MAX_INLINE_PREPARE_STEPS.
        let mut steps = 0;
        let notify = advance_prepare_turn(StageProgress::ReadyLocal, false, true, || {
            steps += 1;
            StageProgress::ReadyLocal
        });
        assert_eq!((steps, notify), (MAX_INLINE_PREPARE_STEPS, false));
        let mut poll_steps = 0;
        let poll_notify = advance_prepare_turn(StageProgress::WaitingRemote, true, true, || {
            poll_steps += 1;
            StageProgress::ReadyLocal
        });
        assert_eq!((poll_steps, poll_notify), (MAX_INLINE_PREPARE_STEPS, false));

        // BEGIN suppresses progress on LOADER_WORK_BUSY so loader_client can retry cleanly.
        assert_eq!(response_progress_bytes(LOADER_OP_EXEC_TARGET, LOADER_WORK_BUSY, 4096, 4096), (0, 0));
        assert_eq!(response_progress_bytes(LOADER_OP_SPAWN_EXEC, LOADER_WORK_BUSY, 4096, 4096), (0, 0));
        assert_eq!(response_progress_bytes(LOADER_OP_POLL_WORK, LOADER_WORK_BUSY, 4096, 4096), (4096, 4096));
        assert_eq!(response_progress_bytes(LOADER_OP_EXEC_TARGET, 0, 4096, 4096), (4096, 4096));
        assert_eq!(FakeTicket::Local(1).progress(), StageProgress::ReadyLocal);
    }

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
