//! Owner: Class55 exact group-exit membership census, separate from exec's epoch.
//! Boundary: freezes publication/collection; not image, CPU, MM or terminal effect permission.
//! Lifecycle: Reserved -> Effects -> Finished; explicit suspension retains original census/pin.
//! Abandonment poisons; suspension is not rollback/recollection or creation reopen.
//! Concurrency: joins must drain before capture; no leaf spans identity/table callbacks or pin Drop.
//! Failure: duplicate/foreign/exhausted admissions refuse without effects; stopped binding ACK is exact.
//! Forbidden: copied slots, metadata absence or process PID alone never grant group withdrawal.
//! Target: `target_by_pid` is the leader member, else the lowest live non-leader member of the exact handle.
//! Evidence: native real ledger/identity/pin witnesses; bounded lifecycle models remain projections.
use super::*;
use process_table::pin_owner::ProcessObjectPin;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Waiting,
    Reserved,
    Effects,
    Suspended,
    Poisoned,
}
#[derive(Clone, Copy)]
pub(super) struct Record {
    nonce: u64,
    phase: Phase,
    queued: bool,
}

impl Record {
    pub(super) fn permits_captured_join(&self) -> bool {
        self.phase == Phase::Waiting
    }

    fn claim_ready(&self, s: &State) -> bool {
        self.queued
            && matches!(self.phase, Phase::Waiting | Phase::Suspended)
            && s.joins == 0
            && s.terminal.is_none()
            && s.phase == 0
    }
}

/// Short, non-yielding admission loan. Publication transfers its physical
/// process pin to the row; a caller may yield only with the Copy Receipt.
pub(in crate::multitask) struct PendingExit {
    handle: ProcessHandle,
    nonce: u64,
    live: bool,
    process: Option<ProcessObjectPin>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::multitask) enum Reason {
    Exited {
        slot: usize,
        task_id: u64,
        process_id: u64,
        logical_cpu: usize,
    },
    Terminated {
        requested_by_pid: Option<u64>,
    },
}

/// Durable row custody, never a caller-owned stack or a replacement global lock.
pub(super) struct Work {
    nonce: u64,
    process_id: u64,
    process: ProcessObjectPin,
    reason: Reason,
    captured: Option<Captured>,
}

/// The original census payload travels with its original process pin. Never
/// recollect live members after a terminal competitor forced a suspension.
struct Captured {
    members: Vec<Member>,
    effects: bool,
}

/// Read-only completion credential. It owns no references across rescheduling.
/// Row nonces and their completed watermark persist across process generations;
/// only an exact queued census ACK advances the watermark, never absence/reuse.
#[derive(Clone, Copy)]
pub(in crate::multitask) struct Receipt {
    handle: ProcessHandle,
    nonce: u64,
}
impl Receipt {
    pub(in crate::multitask) fn complete(self) -> bool {
        cell(self.handle).is_some_and(|cell| cell.with(|s| s.exit_done_nonce >= self.nonce))
    }
}

pub(in crate::multitask) fn queued_for(handle: ProcessHandle) -> Option<Receipt> {
    cell(handle)?.with(|s| {
        let r = s.exit?;
        (s.handle == Some(handle)
            && s.exit_nonce == r.nonce
            && r.queued
            && r.phase != Phase::Poisoned)
            .then_some(Receipt {
                handle,
                nonce: r.nonce,
            })
    })
}

/// True while another admission holds the unpublished Waiting seal of `handle`.
/// That window is non-yielding on its owner's CPU and ends either in
/// publication (then `queued_for` answers) or in rollback (the seal reopens), so
/// a self-exit that finds neither a receipt nor a free seal waits it out instead
/// of mistaking a concurrent terminator for a lost seal.
pub(in crate::multitask) fn publication_in_flight(handle: ProcessHandle) -> bool {
    cell(handle).is_some_and(|cell| {
        cell.with(|s| {
            s.handle == Some(handle)
                && s.exit
                    .is_some_and(|r| !r.queued && r.phase == Phase::Waiting)
        })
    })
}

/// Resolves the exit target of process `pid`: its live leader member when the
/// leader is still a member, otherwise the first live non-leader member (lowest
/// membership index, deterministic). A leader that already retired (e.g.
/// `pthread_exit`, a leader-thread fault) must not make a process with live
/// siblings unterminatable. Absent only when no live member exists.
///
/// The fallback resolves pid -> exact handle under the process-table leaf with
/// no cell leaf held, drops that reference, then reads the cell alone, so no new
/// lock-order edge exists. The returned `(handle, member)` is revalidated
/// against the cell generation and member list by `PendingExit::begin`.
pub(in crate::multitask) fn target_by_pid(pid: u64) -> Option<(ProcessHandle, Member)> {
    for cell in CELLS.iter() {
        if let Some(target) = cell.with(|s| {
            let h = s.handle?;
            let row = s
                .rows
                .iter()
                .find(|row| row.member.1 == pid && !row.stopped)?;
            Some((h, row.member))
        }) {
            return Some(target);
        }
    }
    let handle = process_table::retain_process_by_pid(pid)?.handle();
    live_member_of(handle).map(|m| (handle, m))
}

/// First member of `handle`'s exact generation that is neither stopped nor
/// detached (a detached row is a tombstone of a thread that already left).
fn live_member_of(handle: ProcessHandle) -> Option<Member> {
    cell(handle)?.with(|s| {
        if s.handle != Some(handle) {
            return None;
        }
        s.rows.iter().find_map(|row| {
            (!row.stopped && !row.exit_detached && !row.exec_detached && !row.terminal_detached)
                .then_some(row.member)
        })
    })
}

/// Non-allocating snapshot of `handle`'s Class55 member rows for the off-CPU
/// sibling quiesce barrier. Returns:
/// - `Ok(None)` when no Class55 cell exists for `handle` (all rows removed),
/// - `Ok(Some(true))` when `joins != 0` (a creator is still joining),
/// - `Ok(Some(false))` with `out` populated for every member except `exclude`,
/// - `Err(needed)` when `out` must be grown outside masked context.
pub(in crate::multitask) fn snapshot_members(
    handle: ProcessHandle,
    exclude: Option<Member>,
    out: &mut Vec<(Member, bool)>,
) -> Result<Option<bool>, usize> {
    let Some(cell) = cell(handle) else {
        out.clear();
        return Ok(None);
    };
    cell.with(|s| {
        if s.handle != Some(handle) {
            out.clear();
            return Ok(None);
        }
        if s.joins != 0 {
            out.clear();
            return Ok(Some(true));
        }
        let needed = s
            .rows
            .iter()
            .filter(|row| Some(row.member) != exclude)
            .count();
        if out.capacity() < needed {
            return Err(needed);
        }
        out.clear();
        for row in &s.rows {
            if Some(row.member) != exclude {
                out.push((row.member, row.stopped));
            }
        }
        Ok(Some(false))
    })
}

static CLAIM_CURSOR: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn try_claim_cell(cell: &Cell) -> Option<(ExitMembership, Reason)> {
    let (handle, prev_phase, work) = cell.with(|s| {
        let r = s.exit?;
        if !r.claim_ready(s) {
            return None;
        }
        let Some(handle) = s.handle else {
            panic!("process_placement::exit_membership: queued exit lost process generation (nonce={})", r.nonce);
        };
        let Some(work) = s.exit_work.take() else {
            panic!("process_placement::exit_membership: queued exit lost durable process custody (handle={handle:?}, nonce={})", r.nonce);
        };
        assert!(
            s.exit_nonce == r.nonce && work.nonce == r.nonce && work.process.handle() == handle,
            "queued exit lost exact row owner"
        );
        let prev_phase = r.phase;
        let Some(exit) = s.exit.as_mut() else {
            panic!("process_placement::exit_membership: exit record vanished on claim (handle={handle:?}, nonce={})", r.nonce);
        };
        // Reserve before dropping the leaf so no concurrent claimant observes
        // `exit_work == None` while this owner runs `mark_process_exiting`.
        // Reuse `work.process` instead of taking a second `pin_owner::pin`:
        // if `reap_exited_processes` already closed the pin cell waiting on
        // this very pin, acquiring a second pin would deadlock forever.
        exit.phase = Phase::Reserved;
        Some((handle, prev_phase, work))
    })?;
    let nonce = work.nonce;
    let process_id = work.process_id;
    let reason = work.reason;
    // No Class55 leaf spans the process-table command or its diagnostic.
    // `work.process` already keeps this exact generation's allocation live.
    if process_table::mark_process_exiting_for_handle(handle, process_id).is_none() {
        let mut rejected_work = None;
        cell.with(|s| {
            if s.handle == Some(handle) && s.exit_nonce == nonce {
                assert!(
                    s.exit_work.replace(work).is_none(),
                    "exit rollback duplicated durable process custody"
                );
                if let Some(exit) = s.exit.as_mut() {
                    exit.phase = prev_phase;
                }
            } else {
                rejected_work = Some(work);
            }
        });
        drop(rejected_work);
        return None;
    }
    cell.with(|s| {
        let Some(exit) = s.exit.as_mut() else {
            panic!("process_placement::exit_membership: exit record vanished after mark (handle={handle:?}, nonce={nonce})");
        };
        assert!(
            s.handle == Some(handle) && s.exit_nonce == nonce && exit.phase == Phase::Reserved,
            "exit claim lost reserved row owner"
        );
        let Captured { members, effects } = work.captured.unwrap_or_else(|| {
            let Some(mut members) = s.spare_exit.take() else {
                panic!("process_placement::exit_membership: exit snapshot buffer missing (handle={handle:?}, nonce={nonce})");
            };
            members.clear();
            assert!(
                members.capacity() >= s.rows.len(),
                "exit snapshot buffer smaller than live rows"
            );
            for row in &s.rows {
                members.push(row.member);
            }
            assert!(!members.is_empty(), "queued exit lost complete stopped membership");
            Captured { members, effects: false }
        });
        if effects {
            exit.phase = Phase::Effects;
        }
        Some((
            ExitMembership {
                handle,
                nonce,
                members,
                effects,
                live: true,
                _process: Some(work.process),
                queued_reason: Some((process_id, reason)),
            },
            reason,
        ))
    })
}

pub(in crate::multitask) fn claim_next() -> Option<(ExitMembership, Reason)> {
    // Round-robin across published cells so a `Suspended` census waiting on a
    // busy/in-flight sibling cannot head-of-line starve later exiting processes.
    let start = CLAIM_CURSOR.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let mut count = 0usize;
    let mut deferred_prefix: Option<&Cell> = None;
    for (idx, cell) in CELLS.iter().enumerate() {
        count = idx + 1;
        let ready = cell.with(|s| s.exit.is_some_and(|r| r.claim_ready(s)));
        if !ready {
            continue;
        }
        if idx >= start {
            if let Some(claim) = try_claim_cell(cell) {
                CLAIM_CURSOR.store(idx + 1, core::sync::atomic::Ordering::Relaxed);
                return Some(claim);
            }
        } else if deferred_prefix.is_none() {
            deferred_prefix = Some(cell);
        }
    }
    if count != 0 && start >= count {
        CLAIM_CURSOR.store(0, core::sync::atomic::Ordering::Relaxed);
    }
    if deferred_prefix.is_some() {
        for (idx, cell) in CELLS.iter().enumerate() {
            if idx >= start {
                break;
            }
            if let Some(claim) = try_claim_cell(cell) {
                CLAIM_CURSOR.store(idx + 1, core::sync::atomic::Ordering::Relaxed);
                return Some(claim);
            }
        }
    }
    None
}

impl PendingExit {
    pub(in crate::multitask) fn begin(handle: ProcessHandle, target: Member) -> Option<Self> {
        let process = process_table::pin_owner::pin(handle)?;
        let nonce = cell(handle)?.with(|s| {
            if s.handle != Some(handle)
                || s.exit.is_some()
                || !s.rows.iter().any(|row| row.member == target)
            {
                return None;
            }
            let nonce = s.exit_nonce.checked_add(1)?;
            s.exit_nonce = nonce;
            s.exit = Some(Record {
                nonce,
                phase: Phase::Waiting,
                queued: false,
            });
            Some(nonce)
        })?;
        Some(Self {
            handle,
            nonce,
            live: true,
            process: Some(process),
        })
    }
    fn exact(&self, s: &State) -> bool {
        self.live
            && s.handle == Some(self.handle)
            && s.exit_nonce == self.nonce
            && s.exit
                .is_some_and(|r| !r.queued && r.nonce == self.nonce && r.phase == Phase::Waiting)
    }

    pub(in crate::multitask) fn publish(mut self, process_id: u64, reason: Reason) -> Receipt {
        #[cfg(not(test))]
        assert!(
            nucleus_core::util::lockdep::preemption_disabled(),
            "exit admission may not yield before durable publication"
        );
        let Some(process) = self.process.take() else {
            panic!(
                "process_placement::exit_membership: exit publication lost process pin (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        let receipt = Receipt {
            handle: self.handle,
            nonce: self.nonce,
        };
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during publish (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        row.with(|s| {
            assert!(
                self.exact(s) && s.exit_work.is_none(),
                "exit publication lost exact waiting seal"
            );
            s.exit_work = Some(Work {
                nonce: self.nonce,
                process_id,
                process,
                reason,
                captured: None,
            });
            let Some(exit) = s.exit.as_mut() else {
                panic!(
                    "process_placement::exit_membership: missing exit record during publish (handle={:?}, nonce={})",
                    self.handle, self.nonce
                );
            };
            exit.queued = true;
        });
        self.live = false;
        receipt
    }
    #[cfg(test)]
    pub(in crate::multitask) fn try_capture(mut self) -> Result<ExitMembership, Self> {
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during try_capture (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        let captured = row.with(|s| {
            assert!(self.exact(s), "pending exit lost exact creation seal");
            if s.joins != 0 || s.terminal.is_some() {
                return None;
            }
            let Some(mut members) = s.spare_exit.take() else {
                panic!(
                    "process_placement::exit_membership: exit snapshot buffer missing during try_capture (handle={:?})",
                    self.handle
                );
            };
            members.clear();
            assert!(
                members.capacity() >= s.rows.len(),
                "exit snapshot buffer smaller than live rows"
            );
            for row in &s.rows {
                members.push(row.member);
            }
            let Some(exit) = s.exit.as_mut() else {
                panic!(
                    "process_placement::exit_membership: missing exit record during try_capture (handle={:?})",
                    self.handle
                );
            };
            exit.phase = Phase::Reserved;
            Some(members)
        });
        let Some(members) = captured else {
            return Err(self);
        };
        let Some(process) = self.process.take() else {
            panic!(
                "process_placement::exit_membership: pending exit lost process pin (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        self.live = false;
        Ok(ExitMembership {
            handle: self.handle,
            nonce: self.nonce,
            members,
            effects: false,
            live: true,
            _process: Some(process),
            queued_reason: None,
        })
    }
}
impl Drop for PendingExit {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during PendingExit::drop (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        row.with(|s| {
            assert!(self.exact(s), "pending exit rollback lost exact seal");
            s.exit = None;
            s.prune_exit_detached();
            s.release_empty();
        });
    }
}
pub(in crate::multitask) struct ExitMembership {
    handle: ProcessHandle,
    nonce: u64,
    members: Vec<Member>,
    effects: bool,
    live: bool,
    _process: Option<ProcessObjectPin>,
    queued_reason: Option<(u64, Reason)>,
}
impl ExitMembership {
    #[cfg(test)]
    pub(in crate::multitask) fn begin(handle: ProcessHandle, target: Member) -> Option<Self> {
        let process = process_table::pin_owner::pin(handle)?;
        let cell = cell(handle)?;
        let (nonce, members) = cell.with(|s| {
            if s.handle != Some(handle)
                || s.exit.is_some()
                || s.terminal.is_some()
                || s.joins != 0
                || !s.rows.iter().any(|row| row.member == target)
            {
                return None;
            }
            let nonce = s.exit_nonce.checked_add(1)?;
            let mut members = s
                .spare_exit
                .take()
                .expect("exit snapshot buffer must be reserved at join");
            members.clear();
            assert!(
                members.capacity() >= s.rows.len(),
                "exit snapshot buffer smaller than live rows"
            );
            for row in &s.rows {
                members.push(row.member);
            }
            s.exit_nonce = nonce;
            s.exit = Some(Record {
                nonce,
                phase: Phase::Reserved,
                queued: false,
            });
            Some((nonce, members))
        })?;
        Some(Self {
            handle,
            nonce,
            members,
            effects: false,
            live: true,
            _process: Some(process),
            queued_reason: None,
        })
    }
    fn exact(&self, s: &State) -> bool {
        self.live
            && s.handle == Some(self.handle)
            && s.exit_nonce == self.nonce
            && s.exit
                .is_some_and(|r| r.nonce == self.nonce && r.queued == self.queued_reason.is_some())
    }
    pub(in crate::multitask) fn members(&self) -> &[Member] {
        &self.members
    }

    pub(in crate::multitask) fn handle(&self) -> ProcessHandle {
        self.handle
    }

    pub(in crate::multitask) fn member_stopped(&self, member: Member) -> bool {
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during member_stopped (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        row.with(|s| {
            assert!(
                self.exact(s),
                "group exit stopped observation lost exact census"
            );
            s.rows
                .iter()
                .any(|row| row.member == member && row.stopped)
        })
    }
    pub(in crate::multitask) fn effects_started(&self) -> bool {
        self.effects
    }

    /// Explicit non-yielding handback, not Drop recovery. The row retains the
    /// SAME pin, nonce, captured UIDs and effect phase until the next worker.
    pub(in crate::multitask) fn suspend(mut self) {
        let Some((process_id, reason)) = self.queued_reason else {
            panic!(
                "process_placement::exit_membership: unqueued exit cannot suspend (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        let Some(process) = self._process.take() else {
            panic!(
                "process_placement::exit_membership: exit suspension lost original process pin (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        let work = Work {
            nonce: self.nonce,
            process_id,
            process,
            reason,
            captured: Some(Captured {
                members: core::mem::take(&mut self.members),
                effects: self.effects,
            }),
        };
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during suspend (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        row.with(|s| {
            assert!(self.exact(s) && s.exit_work.is_none(), "exit suspension lost original census");
            let Some(exit) = s.exit.as_mut() else {
                panic!(
                    "process_placement::exit_membership: missing exit record during suspend (handle={:?}, nonce={})",
                    self.handle, self.nonce
                );
            };
            assert!(matches!(exit.phase, Phase::Reserved | Phase::Effects));
            assert!(s.exit_work.replace(work).is_none(), "exit handback duplicated original pin");
            exit.phase = Phase::Suspended;
        });
        self.live = false;
    }

    pub(in crate::multitask) fn begin_effects(&mut self) {
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during begin_effects (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        row.with(|s| {
            let is_exact = self.exact(s);
            let Some(exit) = s.exit.as_mut() else {
                panic!(
                    "process_placement::exit_membership: missing exit record during begin_effects (handle={:?}, nonce={})",
                    self.handle, self.nonce
                );
            };
            assert!(
                is_exact && !self.effects && exit.phase == Phase::Reserved,
                "group exit lost exact effect admission"
            );
            exit.phase = Phase::Effects;
        });
        self.effects = true;
    }
    pub(in crate::multitask) fn finish(mut self) {
        assert!(self.effects, "group exit ACK lacks effects");
        assert!(
            self.members()
                .iter()
                .all(|&(slot, id)| self.member_stopped((slot, id))
                    || current_identity::terminal_retired_matches(slot, id)),
            "group exit ACK lacks exact desired terminal bindings"
        );
        let mut members = core::mem::take(&mut self.members);
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during finish (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        row.with(|s| {
            let Some(exit) = s.exit else {
                panic!(
                    "process_placement::exit_membership: missing exit record during finish (handle={:?}, nonce={})",
                    self.handle, self.nonce
                );
            };
            assert!(
                self.exact(s) && exit.phase == Phase::Effects,
                "group exit ACK lost exact census"
            );
            if exit.queued {
                assert!(s.exit_work.is_none(), "exit ACK still has unclaimed work");
                s.exit_done_nonce = self.nonce;
            }
            s.exit = None;
            members.clear();
            s.spare_exit = Some(members);
            s.prune_exit_detached();
            s.release_empty();
        });
        self.live = false;
    }
}
impl Drop for ExitMembership {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let retained = self.queued_reason.map(|(process_id, reason)| {
            let Some(process) = self._process.take() else {
                panic!(
                    "process_placement::exit_membership: queued exit abandonment lost process pin (handle={:?}, nonce={})",
                    self.handle, self.nonce
                );
            };
            Work {
                nonce: self.nonce,
                process_id,
                process,
                reason,
                captured: Some(Captured {
                    members: core::mem::take(&mut self.members),
                    effects: self.effects,
                }),
            }
        });
        let mut spare = (retained.is_none() && !self.effects)
            .then(|| core::mem::take(&mut self.members));
        let Some(row) = cell(self.handle) else {
            panic!(
                "process_placement::exit_membership: missing row during ExitMembership::drop (handle={:?}, nonce={})",
                self.handle, self.nonce
            );
        };
        row.with(|s| {
            assert!(self.exact(s), "group exit rollback lost exact census");
            if self.effects || retained.is_some() {
                let Some(exit) = s.exit.as_mut() else {
                    panic!(
                        "process_placement::exit_membership: missing exit record during rollback (handle={:?}, nonce={})",
                        self.handle, self.nonce
                    );
                };
                exit.phase = Phase::Poisoned;
                if let Some(work) = retained {
                    assert!(
                        s.exit_work.is_none(),
                        "abandoned exit duplicated row custody"
                    );
                    s.exit_work = Some(work);
                } else {
                    let mut members = core::mem::take(&mut self.members);
                    members.clear();
                    s.spare_exit = Some(members);
                }
            } else {
                s.exit = None;
                if let Some(mut members) = spare.take() {
                    members.clear();
                    s.spare_exit = Some(members);
                }
                s.prune_exit_detached();
                s.release_empty();
            }
        });
    }
}
#[cfg(test)]
mod tests;
