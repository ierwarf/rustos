//! Kernel-issued lease binding one live address-space request to its MM.
//!
//! - **Owner:** Compat. `syscalld` decides placement and protection, but the
//!   authority to mutate a process is the kernel's own record that *this exact
//!   caller task is still blocked in this exact request* against the process and
//!   MM generations it had when it asked.
//! - **Boundary:** `syscalld` echoes the ticket it received. The echo is
//!   untrusted: it is honoured only if the ticket names a live lease whose pid is
//!   the broker's `target_pid`. A guessed, stale, cross-process, or zero ticket
//!   confers nothing.
//! - **Lifecycle:** the caller opens a lease before the IPC call and closes it
//!   when the call returns for any reason (reply, timeout, interruption). Close
//!   first retires the ticket so no new apply can start, then waits for appliers
//!   that already passed validation. After close returns the request has no
//!   further effect: a timed-out `mmap` cannot land late, and a late `munmap`
//!   cannot hit the image `exec` installed meanwhile.
//! - **Concurrency:** lock-free slots (the protocol lives in `table.rs`). An
//!   apply increments `appliers`, then re-reads the ticket; close stores a
//!   non-matching sentinel before waiting for `appliers` to reach zero, so
//!   either the applier sees the retirement or close sees the applier.
//! - **Failure:** table exhaustion refuses the request (`EAGAIN`) instead of
//!   issuing an unbound ticket. Nothing here retries or falls back to by-PID.
//! - **Forbidden:** PID-only authority, tickets that outlive the call, and any
//!   wait on IPC or the process-state lock while holding a slot claim.
//! - **Evidence:** the tests below, `table.rs` and the `mm-lease-*` proofs in
//!   `formal/ring-proofs.d/mm.tsv`; a timed-out request's effects are *not*
//!   rolled back (the outcome of a timed-out call is unknown, as for any IPC).

mod table;

use table::{LeaseTable, MAX_LEASE_CHUNKS, OpenRefusal};
pub(super) use table::{LeaseRefusal, MmTarget};

impl MmTarget {
    /// The exact incarnation, for the process-state primitives that revalidate
    /// it under their own lock.
    pub(super) fn expected(self) -> crate::multitask::ExpectedMm {
        crate::multitask::ExpectedMm {
            process_generation: self.process_generation,
            mm_generation: self.mm_generation,
        }
    }
}

/// The process-wide lease table. All protocol state lives in [`LeaseTable`]; the
/// wrappers below only add RAII and the scheduler yield.
static LEASES: LeaseTable = LeaseTable::new();

/// Waits for one empty poll of a draining slot by yielding the CPU (tests spin).
fn yield_for_applier() {
    #[cfg(not(test))]
    crate::multitask::yield_now();
    #[cfg(test)]
    core::hint::spin_loop();
}

/// Open lease held by the caller across its `syscalld` call.
pub(super) struct RequestLease {
    index: usize,
    ticket: u64,
}

impl RequestLease {
    /// Opens a lease for `target`; `None` when every slot is in flight.
    ///
    /// A caller whose task was destroyed while blocked never runs its `Drop`,
    /// so a full table first reclaims leases whose process/MM incarnation is no
    /// longer live (their tickets already authorize nothing, because every
    /// effect revalidates the generations) and then retries once.
    pub(super) fn open(target: MmTarget) -> Option<Self> {
        Self::open_with(target, |dead| {
            crate::multitask::with_process_state_by_generation_mut(
                dead.pid,
                dead.process_generation,
                dead.mm_generation,
                |_| (),
            )
            .is_some()
        })
    }

    fn open_with(target: MmTarget, is_live: impl Fn(MmTarget) -> bool) -> Option<Self> {
        Self::open_with_chunks(target, is_live, MAX_LEASE_CHUNKS)
    }

    fn open_with_chunks(
        target: MmTarget,
        is_live: impl Fn(MmTarget) -> bool,
        max_chunks: usize,
    ) -> Option<Self> {
        match Self::try_open_in(target, max_chunks) {
            Ok(lease) => Some(lease),
            Err(OpenRefusal::PerPidLimit) => {
                LEASES.reclaim_dead(&is_live, Some(target.pid), max_chunks);
                Self::try_open_in(target, max_chunks).ok()
            }
            Err(OpenRefusal::TableFull) => {
                LEASES.reclaim_dead(&is_live, None, max_chunks);
                Self::try_open_in(target, max_chunks).ok()
            }
        }
    }

    fn try_open_in(target: MmTarget, max_chunks: usize) -> Result<Self, OpenRefusal> {
        let (index, ticket) = LEASES.try_open(target, max_chunks)?;
        Ok(Self { index, ticket })
    }

    pub(super) fn ticket(&self) -> u64 {
        self.ticket
    }
}

#[cfg(test)]
impl RequestLease {
    /// Step one of close: no apply may begin after this returns. False when
    /// the lease was already reclaimed (its incarnation died first).
    fn retire(&self) -> bool {
        LEASES.retire(self.index, self.ticket)
    }

    /// Appliers that validated before retirement and have not finished.
    fn active_appliers(&self) -> u32 {
        LEASES.active_appliers(self.index)
    }
}

impl Drop for RequestLease {
    fn drop(&mut self) {
        // Retire first: appliers arriving from here on fail validation, then
        // drain those that validated earlier. A false result means the lease
        // was reclaimed after this owner's incarnation died; the slot belongs
        // to someone else now and is not ours to retire or free.
        LEASES.retire_and_drain(self.index, self.ticket, yield_for_applier);
    }
}

/// Held for the duration of one broker effect; proves the lease was live when
/// the effect began and keeps the caller's close from completing until it ends.
pub(super) struct ApplyGuard {
    index: usize,
    target: MmTarget,
}

impl ApplyGuard {
    pub(super) fn target(&self) -> MmTarget {
        self.target
    }
}

impl Drop for ApplyGuard {
    fn drop(&mut self) {
        LEASES.end_apply(self.index);
    }
}

/// Validates `ticket` for `target_pid` and begins one effect.
pub(super) fn begin_apply(ticket: u64, target_pid: u64) -> Result<ApplyGuard, LeaseRefusal> {
    let (index, target) = LEASES.begin_apply(ticket, target_pid)?;
    Ok(ApplyGuard { index, target })
}

pub(super) fn current_mm_target() -> Option<MmTarget> {
    let pid = crate::multitask::current_user_process_id()?;
    let identity = crate::multitask::current_user_process_identity()?;
    Some(MmTarget {
        pid,
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    })
}

#[cfg(test)]
mod tests {
    use super::table::{LEASE_CHUNK_LEN, MAX_LEASES_PER_PID};
    use super::*;

    /// The table is global; the exhaustion test must not starve the others.
    static TABLE_GUARD: spin::Mutex<()> = spin::Mutex::new(());

    fn target(pid: u64) -> MmTarget {
        MmTarget {
            pid,
            process_generation: 3,
            mm_generation: 5,
        }
    }

    #[test]
    fn a_live_ticket_binds_exactly_its_process_and_generations() {
        let _table = TABLE_GUARD.lock();
        let lease = RequestLease::open(target(9_001)).unwrap();
        let apply = begin_apply(lease.ticket(), 9_001).unwrap();
        assert_eq!(apply.target(), target(9_001));
        drop(apply);
        assert_eq!(
            begin_apply(lease.ticket(), 9_002).err(),
            Some(LeaseRefusal::WrongProcess)
        );
    }

    #[test]
    fn zero_sentinel_and_unissued_tickets_confer_nothing() {
        let _table = TABLE_GUARD.lock();
        let _lease = RequestLease::open(target(9_003)).unwrap();
        for ticket in [0, u64::MAX, u64::MAX - 7] {
            assert_eq!(
                begin_apply(ticket, 9_003).err(),
                Some(LeaseRefusal::NoRequest)
            );
        }
    }

    #[test]
    fn a_closed_request_cannot_apply_late() {
        let _table = TABLE_GUARD.lock();
        let lease = RequestLease::open(target(9_004)).unwrap();
        let ticket = lease.ticket();
        drop(lease);
        assert_eq!(
            begin_apply(ticket, 9_004).err(),
            Some(LeaseRefusal::NoRequest)
        );
    }

    #[test]
    fn retirement_refuses_new_effects_while_an_began_effect_still_blocks_close() {
        let _table = TABLE_GUARD.lock();
        let lease = RequestLease::open(target(9_005)).unwrap();
        let ticket = lease.ticket();
        let apply = begin_apply(ticket, 9_005).unwrap();
        assert!(lease.retire());
        // A late effect is refused, but the one that began keeps close waiting:
        // the caller must not observe the end of its call mid-effect.
        assert_eq!(
            begin_apply(ticket, 9_005).err(),
            Some(LeaseRefusal::NoRequest)
        );
        assert_eq!(lease.active_appliers(), 1);
        drop(apply);
        assert_eq!(lease.active_appliers(), 0);
        // Finish the close by hand: `retire` already ran, so Drop must not.
        LEASES.drain_and_free(lease.index, yield_for_applier);
        core::mem::forget(lease);
    }

    #[test]
    fn slots_are_reused_with_fresh_tickets_and_full_table_is_reported() {
        const TEST_CHUNKS: usize = 4;
        const TEST_SLOTS: usize = TEST_CHUNKS * LEASE_CHUNK_LEN;
        let _table = TABLE_GUARD.lock();
        let first = RequestLease::open(target(9_006)).unwrap();
        let first_ticket = first.ticket();
        drop(first);
        let second = RequestLease::open(target(9_007)).unwrap();
        assert_ne!(second.ticket(), first_ticket);
        assert_eq!(
            begin_apply(first_ticket, 9_006).err(),
            Some(LeaseRefusal::NoRequest)
        );
        drop(second);
        // Growth past the legacy 256-slot limit succeeds dynamically across chunks.
        let mut wide = alloc::vec::Vec::new();
        for idx in 0..400_usize {
            wide.push(
                RequestLease::open_with(target(8_000 + (idx / MAX_LEASES_PER_PID) as u64), |_| true)
                    .expect("chunk table grows past 256 concurrent leases"),
            );
        }
        drop(wide);
        // Bounded chunk exhaustion refuses; it never yields an unbound ticket.
        let mut held = alloc::vec::Vec::new();
        // Spread over pids so the per-pid cap does not end the fill early.
        while let Some(lease) = RequestLease::open_with_chunks(
            target(9_300 + (held.len() / MAX_LEASES_PER_PID) as u64),
            |_| true,
            TEST_CHUNKS,
        ) {
            held.push(lease);
            assert!(held.len() <= TEST_SLOTS);
        }
        assert_eq!(held.len(), TEST_SLOTS);
        assert!(RequestLease::open_with_chunks(target(9_999), |_| true, TEST_CHUNKS).is_none());
    }

    #[test]
    fn a_full_table_reclaims_only_leases_of_dead_incarnations() {
        const TEST_CHUNKS: usize = 4;
        let _table = TABLE_GUARD.lock();
        let mut held = alloc::vec::Vec::new();
        let mut pid = 9_100;
        while let Some(lease) = RequestLease::open_with_chunks(target(pid), |_| true, TEST_CHUNKS) {
            held.push((pid, lease));
            pid += 1;
        }
        let (victim_pid, victim) = held.pop().unwrap();
        let victim_ticket = victim.ticket();
        // The victim's task died blocked: its Drop never ran (modelled by
        // leaking it; the slot is reclaimed through the liveness predicate).
        core::mem::forget(victim);
        let fresh = RequestLease::open_with_chunks(
            target(9_999),
            |t| t.pid != victim_pid,
            TEST_CHUNKS,
        )
        .expect("a dead owner's slot is reclaimed instead of leaking forever");
        assert_ne!(fresh.ticket(), victim_ticket);
        assert_eq!(
            begin_apply(victim_ticket, victim_pid).err(),
            Some(LeaseRefusal::NoRequest),
            "the dead owner's ticket authorizes nothing after reclamation"
        );
        // Live owners keep their leases; a reclaimed owner that does run Drop
        // later must not disturb the slot's new tenant.
        let (live_pid, live) = &held[0];
        assert!(begin_apply(live.ticket(), *live_pid).is_ok());
        assert!(begin_apply(fresh.ticket(), 9_999).is_ok());
    }

    #[test]
    fn one_pid_at_its_cap_does_not_block_another_and_close_frees_it() {
        let _table = TABLE_GUARD.lock();
        let mut held = alloc::vec::Vec::new();
        for _ in 0..MAX_LEASES_PER_PID {
            held.push(RequestLease::open_with(target(9_200), |_| true).unwrap());
        }
        assert!(RequestLease::open_with(target(9_200), |_| true).is_none());
        let other = RequestLease::open_with(target(9_201), |_| true)
            .expect("another pid is not starved by a capped pid");
        drop(other);
        held.pop();
        let again = RequestLease::open_with(target(9_200), |_| true)
            .expect("closing a lease frees the pid's cap");
        assert!(begin_apply(again.ticket(), 9_200).is_ok());
    }

    #[test]
    fn a_capped_pid_reclaims_its_dead_incarnation_leases() {
        let _table = TABLE_GUARD.lock();
        let mut held = alloc::vec::Vec::new();
        for _ in 0..MAX_LEASES_PER_PID {
            held.push(RequestLease::open_with(target(9_210), |_| true).unwrap());
        }
        let stale: alloc::vec::Vec<u64> = held.iter().map(RequestLease::ticket).collect();
        // The incarnation died (execed/exited) with callers blocked: their
        // Drop never ran, so the cap must not leak them forever.
        for lease in held {
            core::mem::forget(lease);
        }
        let fresh = RequestLease::open_with(
            MmTarget {
                pid: 9_210,
                process_generation: 4,
                mm_generation: 6,
            },
            |t| t.process_generation != 3,
        )
        .expect("dead-incarnation leases are reclaimed under the per-pid cap");
        for ticket in stale {
            assert_eq!(
                begin_apply(ticket, 9_210).err(),
                Some(LeaseRefusal::NoRequest)
            );
        }
        assert!(begin_apply(fresh.ticket(), 9_210).is_ok());
    }
}
