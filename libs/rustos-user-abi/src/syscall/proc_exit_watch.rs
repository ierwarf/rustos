//! Exact process-exit evidence for the creator of a start-suspended child.
//!
//! - **Owner:** `rustos-user-abi` owns the fixed wire vocabulary; kernel-compat
//!   owns the watch registry, the deferred-activation authority check and the
//!   publication from both process-retirement paths.
//! - **Boundary:** a creator that still holds the one-shot deferred-activation
//!   authority of a suspended child enrolls a watch bound to that child's exact
//!   process generation and to an endpoint the creator owns. Retirement
//!   publishes `(pid, generation, wait status)` and then notifies that
//!   endpoint; the creator drains the records with `OP_TAKE`.
//! - **Lifecycle:** enroll (before activation) -> terminal record -> take.
//!   `OP_CANCEL` withdraws a watch whose child never ran or whose retirement
//!   the creator already observed another way.
//! - **Failure:** a stale generation, a foreign endpoint, a consumed or foreign
//!   activation authority, a duplicate target and a full table are refused
//!   before any state changes. There is no PID-only subscription and no
//!   `wait4`-parent assumption.
//! - **Forbidden:** enrolling after activation, watching a process the caller
//!   did not create, reserved-field reuse, unbounded take batches.

/// Enroll, take or cancel one exit watch; the argument is
/// `RustosProcExitWatchArgs`. `OP_ENROLL` returns the target's exact process
/// generation, `OP_TAKE` returns the number of `RustosProcExitRecord`s written,
/// `OP_CANCEL` returns 0.
pub const SYS_RUSTOS_PROC_EXIT_WATCH: u64 = 0x5255_0074;

pub const PROC_EXIT_WATCH_ABI_VERSION: u16 = 1;
pub const PROC_EXIT_WATCH_OP_ENROLL: u16 = 1;
pub const PROC_EXIT_WATCH_OP_TAKE: u16 = 2;
pub const PROC_EXIT_WATCH_OP_CANCEL: u16 = 3;
/// Most records one `OP_TAKE` may return; the kernel table is larger, so a
/// consumer simply takes again when it filled its batch.
pub const PROC_EXIT_WATCH_TAKE_MAX: u32 = 16;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcExitWatchArgs {
    pub abi_version: u16,
    pub op: u16,
    pub flags: u32,
    /// `OP_ENROLL` / `OP_CANCEL`: the suspended child.
    pub target_pid: u64,
    /// `OP_ENROLL`: an endpoint owned by the caller, notified on retirement.
    pub endpoint: u64,
    /// `OP_TAKE`: user array of `RustosProcExitRecord`.
    pub out_ptr: u64,
    pub out_capacity: u32,
    pub reserved0: u32,
}

/// One terminal observation. `status` is the Linux wait status the kernel
/// recorded for the retired process (a fixed SIGKILL status for a supervisor
/// kill), never a value supplied by another process.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustosProcExitRecord {
    pub pid: u64,
    pub generation: u32,
    pub status: i32,
}

const _: () = assert!(core::mem::size_of::<RustosProcExitRecord>() == 16);
const _: () = assert!(core::mem::size_of::<RustosProcExitWatchArgs>() == 40);

crate::user_wire!(RustosProcExitRecord { pid: u64, generation: u32, status: i32 });

/// Pure wire shape of one request. Authority (creator identity, suspended
/// child, endpoint ownership) is kernel-derived and lives outside this
/// predicate.
pub const fn proc_exit_watch_shape_valid(args: &RustosProcExitWatchArgs) -> bool {
    if args.abi_version != PROC_EXIT_WATCH_ABI_VERSION || args.flags != 0 || args.reserved0 != 0 {
        return false;
    }
    match args.op {
        PROC_EXIT_WATCH_OP_ENROLL => {
            args.target_pid != 0 && args.endpoint != 0 && args.out_ptr == 0 && args.out_capacity == 0
        }
        PROC_EXIT_WATCH_OP_TAKE => {
            args.target_pid == 0
                && args.endpoint == 0
                && args.out_ptr != 0
                && args.out_capacity != 0
                && args.out_capacity <= PROC_EXIT_WATCH_TAKE_MAX
        }
        PROC_EXIT_WATCH_OP_CANCEL => {
            args.target_pid != 0 && args.endpoint == 0 && args.out_ptr == 0 && args.out_capacity == 0
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enroll() -> RustosProcExitWatchArgs {
        RustosProcExitWatchArgs {
            abi_version: PROC_EXIT_WATCH_ABI_VERSION,
            op: PROC_EXIT_WATCH_OP_ENROLL,
            target_pid: 7,
            endpoint: 9,
            ..RustosProcExitWatchArgs::default()
        }
    }

    #[test]
    fn each_operation_accepts_only_its_own_fields() {
        assert!(proc_exit_watch_shape_valid(&enroll()));
        let mut take = RustosProcExitWatchArgs {
            op: PROC_EXIT_WATCH_OP_TAKE,
            out_ptr: 0x1000,
            out_capacity: PROC_EXIT_WATCH_TAKE_MAX,
            ..RustosProcExitWatchArgs::default()
        };
        take.abi_version = PROC_EXIT_WATCH_ABI_VERSION;
        assert!(proc_exit_watch_shape_valid(&take));
        take.out_capacity = PROC_EXIT_WATCH_TAKE_MAX + 1;
        assert!(!proc_exit_watch_shape_valid(&take));
        take.out_capacity = 1;
        take.target_pid = 7;
        assert!(!proc_exit_watch_shape_valid(&take));
        let cancel = RustosProcExitWatchArgs {
            abi_version: PROC_EXIT_WATCH_ABI_VERSION,
            op: PROC_EXIT_WATCH_OP_CANCEL,
            target_pid: 7,
            ..RustosProcExitWatchArgs::default()
        };
        assert!(proc_exit_watch_shape_valid(&cancel));
        assert!(!proc_exit_watch_shape_valid(&RustosProcExitWatchArgs { endpoint: 1, ..cancel }));
    }

    #[test]
    fn version_flags_reserved_zero_ids_and_unknown_ops_are_refused() {
        let good = enroll();
        for bad in [
            RustosProcExitWatchArgs { abi_version: 0, ..good },
            RustosProcExitWatchArgs { flags: 1, ..good },
            RustosProcExitWatchArgs { reserved0: 1, ..good },
            RustosProcExitWatchArgs { target_pid: 0, ..good },
            RustosProcExitWatchArgs { endpoint: 0, ..good },
            RustosProcExitWatchArgs { op: 0, ..good },
            RustosProcExitWatchArgs { op: 4, ..good },
            RustosProcExitWatchArgs { out_ptr: 1, ..good },
        ] {
            assert!(!proc_exit_watch_shape_valid(&bad));
        }
    }
}
