//! Cross-service timeout manifest.
//!
//! - **Owner:** this module owns every limit whose value must stay ordered
//!   against another service's limit, and the diagnostic scale applied to the
//!   IPC classes. Class ceilings are spelled in [`crate::performance`]; this
//!   module holds the named sub-limits inside them and the declared ordering
//!   between pairs.
//! - **Boundary:** a service reads a shared limit from here instead of
//!   spelling the number. Purely local pacing (a retry backoff inside one
//!   service) stays local but carries a `timing(<tag>)` comment that
//!   `cargo xtask timeouts` checks.
//! - **Failure:** an ordering that stops holding is a compile error. An
//!   ordering known to be violated is listed as open with the phase that closes
//!   it; closing it without removing the marker is also a compile error, so
//!   the list cannot go stale.
//! - **Forbidden:** a callee minting a fresh limit larger than what its caller
//!   still has left (`docs/ai/timeout-recovery.md`, "One operation, one
//!   admitted deadline"). Reading `TIMEOUT_EXPOSE_SCALE` anywhere but through
//!   [`scaled_ms`].
//!
//! # Diagnostic scale
//!
//! `RUSTOS_TIMEOUT_EXPOSE_SCALE=<n>` at build time multiplies the IPC classes
//! and the named limits below by `n`. The ordering between them is preserved
//! because every one scales together. A path that only works because a timer
//! expires then stalls for `n` times longer, which is how a lost wake or a
//! polled completion becomes visible. It scales only what is routed through
//! this module; `cargo xtask timeouts` lists what is not. Product targets
//! (`BOOT_TO_UI_*`, frame limits) are acceptance numbers and are not scaled, so
//! evidence collected with a scale other than 1 is not product evidence.

use crate::deadline::AbsoluteDeadline;
use crate::performance::{IPC_BOOT_CONTROL_HARD_LIMIT_MS, IPC_BULK_DATA_HARD_LIMIT_MS};

include!(concat!(env!("OUT_DIR"), "/timeout_scale.rs"));

/// A timeout in milliseconds under the diagnostic scale of this build.
///
/// Overflow is a compile error: a silently wrapped limit would read as an
/// expired one.
#[must_use]
pub const fn scaled_ms(base_ms: u64) -> u64 {
    match base_ms.checked_mul(TIMEOUT_EXPOSE_SCALE) {
        Some(value) => value,
        None => panic!("scaled timeout overflows u64"),
    }
}

/// Whether this build runs the product timeouts. Evidence that claims product
/// behavior must require this.
pub const PRODUCT_TIMEOUTS: bool = TIMEOUT_EXPOSE_SCALE == 1;


/// How long a callee may work on one request.
///
/// `end_ns` is the instant at which the caller stops waiting
/// (`CLOCK_MONOTONIC`, shared by every Ring 3 service), or 0 when the caller
/// supplied none. The result is `min(ceiling, remaining)`; a caller that
/// supplied nothing gets the callee's class `ceiling_ns`, never an unlimited
/// budget. `None` means the caller already stopped waiting: the callee drops
/// the request without touching its device or state.
#[must_use]
pub const fn callee_budget_ns(now_ns: u64, end_ns: u64, ceiling_ns: u64) -> Option<u64> {
    if end_ns == 0 {
        return Some(ceiling_ns);
    }
    match AbsoluteDeadline::at(end_ns).remaining_ns(now_ns) {
        None => None,
        Some(remaining) if remaining < ceiling_ns => Some(remaining),
        Some(_) => Some(ceiling_ns),
    }
}

/// The instant a caller that starts a call at `now_ns` stops waiting: the
/// sooner of its own operation end (0 when it has none) and its call limit.
#[must_use]
pub const fn caller_wait_end_ns(now_ns: u64, operation_end_ns: u64, call_limit_ns: u64) -> u64 {
    let limit_end = now_ns.saturating_add(call_limit_ns);
    if operation_end_ns != 0 && operation_end_ns < limit_end {
        operation_end_ns
    } else {
        limit_end
    }
}

/// Longest a storaged block ticket may stay outstanding before it is reported
/// as timed out. It is the ceiling for a request that carries no end; a bulk
/// read from vfsd carries the end at which vfsd stops waiting and is bounded by
/// that instead (`callee_budget_ns`).
pub const STORAGED_COMPLETION_CEILING_MS: u64 = scaled_ms(15_000);
/// The most vfsd waits for one storaged bulk-read round trip when its own
/// operation has no sooner end. The end it stamps on the request is
/// `caller_wait_end_ns(now, operation_end, this)`, so one chunk call can neither
/// outlast the operation it serves nor be outlived by the storaged ticket.
pub const VFS_STORAGED_CALL_LIMIT_MS: u64 = IPC_BOOT_CONTROL_HARD_LIMIT_MS;
/// Spacing of service health pulses.
pub const HEARTBEAT_INTERVAL_MS: u64 = scaled_ms(2_000);
/// One health pulse call; a control call far below the boot-control class.
pub const HEARTBEAT_CALL_LIMIT_MS: u64 = scaled_ms(250);
/// How long rootd waits without a pulse before it treats a service as stuck.
pub const SERVICE_HEALTH_TIMEOUT_MS: u64 = scaled_ms(30_000);
/// Missed pulses rootd must tolerate before health expiry.
pub const SERVICE_HEALTH_TOLERATED_MISSES: u64 = 2;
/// initd's release-stage call into loaderd.
pub const STAGE_RELEASE_CALL_LIMIT_MS: u64 = scaled_ms(15_000);
/// The longest an event-driven wait parks before it re-reads its source anyway.
/// A provider's notification is the normal wake; this bounds the cost of a lost
/// or never-wired one, and the waiter falls back to its poll cadence when it is
/// reached. It is a backstop, not a poll interval: a wired wait that works never
/// sees it. Scaled so a lost wake becomes visible under `TIMEOUT_EXPOSE_SCALE`.
pub const COMPLETION_WAIT_BACKSTOP_MS: u64 = scaled_ms(250);
/// One pager library-warm chunk read from vfsd. Shorter than the bulk class
/// so a stuck read frees the warm actor early.
pub const PAGER_LIBRARY_READ_CALL_LIMIT_MS: u64 = scaled_ms(5_000);

/// A declared ordering: `inner` is waited on while `outer` is running, so
/// `inner` must not exceed `outer`.
#[derive(Clone, Copy, Debug)]
pub struct Nesting {
    pub name: &'static str,
    pub inner_ms: u64,
    pub outer_ms: u64,
    /// `Some(reason)` while the ordering is known not to hold. The reason
    /// names the phase of `docs/ai/performance/ring3-redesign-plan.md` that
    /// closes it.
    pub open: Option<&'static str>,
}

pub const NESTINGS: &[Nesting] = &[
    Nesting {
        name: "heartbeat call fits inside its interval",
        inner_ms: HEARTBEAT_CALL_LIMIT_MS,
        outer_ms: HEARTBEAT_INTERVAL_MS,
        open: None,
    },
    Nesting {
        name: "heartbeat call is a boot-control call",
        inner_ms: HEARTBEAT_CALL_LIMIT_MS,
        outer_ms: IPC_BOOT_CONTROL_HARD_LIMIT_MS,
        open: None,
    },
    Nesting {
        name: "health expiry tolerates missed pulses",
        inner_ms: HEARTBEAT_INTERVAL_MS * SERVICE_HEALTH_TOLERATED_MISSES,
        outer_ms: SERVICE_HEALTH_TIMEOUT_MS,
        open: None,
    },
    Nesting {
        name: "release stage call is bulk data",
        inner_ms: STAGE_RELEASE_CALL_LIMIT_MS,
        outer_ms: IPC_BULK_DATA_HARD_LIMIT_MS,
        open: None,
    },
    Nesting {
        name: "pager library read is bulk data",
        inner_ms: PAGER_LIBRARY_READ_CALL_LIMIT_MS,
        outer_ms: IPC_BULK_DATA_HARD_LIMIT_MS,
        open: None,
    },
    Nesting {
        name: "storaged ticket is bulk data",
        inner_ms: STORAGED_COMPLETION_CEILING_MS,
        outer_ms: IPC_BULK_DATA_HARD_LIMIT_MS,
        open: None,
    },
    Nesting {
        name: "vfsd storaged call ceiling is a boot-control call",
        inner_ms: VFS_STORAGED_CALL_LIMIT_MS,
        outer_ms: IPC_BOOT_CONTROL_HARD_LIMIT_MS,
        open: None,
    },
];

/// Whether every declared ordering holds exactly as its `open` marker says.
const fn manifest_consistent() -> bool {
    let mut index = 0;
    while index < NESTINGS.len() {
        let nesting = &NESTINGS[index];
        let holds = nesting.inner_ms <= nesting.outer_ms;
        // A closed entry must hold; an open entry must still be violated, so a
        // fix that lands without removing the marker is caught.
        if holds != nesting.open.is_none() {
            return false;
        }
        index += 1;
    }
    true
}

const _: () = assert!(
    manifest_consistent(),
    "a timeout ordering in timeouts::NESTINGS no longer matches its open marker"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_nesting_matches_its_open_marker() {
        for nesting in NESTINGS {
            assert_eq!(
                nesting.inner_ms <= nesting.outer_ms,
                nesting.open.is_none(),
                "{}",
                nesting.name
            );
        }
    }

    #[test]
    fn nesting_names_are_unique() {
        for (index, left) in NESTINGS.iter().enumerate() {
            for right in &NESTINGS[index + 1..] {
                assert_ne!(left.name, right.name);
            }
        }
    }

    #[test]
    fn callee_budget_is_the_sooner_of_ceiling_and_remaining() {
        const MS: u64 = 1_000_000;
        // No end supplied: the class ceiling, never unlimited.
        assert_eq!(callee_budget_ns(10 * MS, 0, 15_000 * MS), Some(15_000 * MS));
        // A sooner end shortens the budget; a later one cannot lengthen it.
        assert_eq!(callee_budget_ns(10 * MS, 110 * MS, 15_000 * MS), Some(100 * MS));
        assert_eq!(callee_budget_ns(0, 20_000 * MS, 15_000 * MS), Some(15_000 * MS));
        // The exact end instant and anything past it admit nothing.
        assert_eq!(callee_budget_ns(110 * MS, 110 * MS, 15_000 * MS), None);
        assert_eq!(callee_budget_ns(200 * MS, 110 * MS, 15_000 * MS), None);
    }

    #[test]
    fn caller_wait_end_never_passes_the_operation_end() {
        const MS: u64 = 1_000_000;
        let limit = 5_000 * MS;
        // No operation end: the call limit decides.
        assert_eq!(caller_wait_end_ns(100, 0, limit), 100 + limit);
        // A sooner operation end wins; a later one cannot extend the call.
        assert_eq!(caller_wait_end_ns(100, 4_000 * MS, limit), 4_000 * MS);
        assert_eq!(caller_wait_end_ns(100, 9_000 * MS, limit), 100 + limit);
        // A saturated start cannot wrap into an earlier end.
        assert_eq!(caller_wait_end_ns(u64::MAX - 1, 0, limit), u64::MAX);
    }

    #[test]
    fn a_storaged_ticket_ends_no_later_than_the_vfsd_wait_that_stamped_it() {
        // The invariant the two former open orderings stood for, now by
        // construction: for every start and operation end, the callee budget
        // derived from the stamped end does not outlast the caller's wait.
        const MS: u64 = 1_000_000;
        for now in [0, 7 * MS, 4_000 * MS] {
            for operation_end in [0, 1 * MS, 3_000 * MS, 4_000 * MS, 60_000 * MS] {
                let wait_end = caller_wait_end_ns(now, operation_end, VFS_STORAGED_CALL_LIMIT_MS * MS);
                if let Some(budget) = callee_budget_ns(now, wait_end, STORAGED_COMPLETION_CEILING_MS * MS) {
                    assert!(now + budget <= wait_end);
                    if operation_end != 0 {
                        assert!(now + budget <= operation_end.max(now));
                    }
                }
            }
        }
    }

    #[test]
    fn scale_multiplies_exactly() {
        assert_eq!(scaled_ms(0), 0);
        assert_eq!(scaled_ms(250), 250 * TIMEOUT_EXPOSE_SCALE);
    }
}
