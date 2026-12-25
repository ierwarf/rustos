//! Static-stack worker threads of one reply lane.
//!
//! - **Owner:** each lane keeps one [`LaneThreads`]; the slot protocol lives in
//!   `vfsd::reply_lane`, which this module does not know.
//! - **Lifecycle:** the first caller of [`LaneThreads::ensure_started`] clones
//!   `W` raw threads, each on its own fixed stack from [`ThreadStacks`], and
//!   records that the lane is running. A lane whose first clone fails stays
//!   stopped and reports the errno; a later partial failure keeps the workers
//!   already started, since any one worker can serve every slot.
//! - **Concurrency:** startup is claimed by compare-exchange, and each stack
//!   slot is permanently claimed by [`ThreadStacks::try_spawn_once`].
//! - **Forbidden:** two threads on one stack, a worker entry that returns.

use rustos_svc_runtime::static_storage::ThreadStacks;

use super::{snapshot_handoff, snapshot_worker, EAGAIN};

pub(super) const STACK_BYTES: usize = 128 * 1024;

pub(super) struct LaneThreads<const W: usize> {
    started: snapshot_handoff::Startup,
    stacks: ThreadStacks<W, STACK_BYTES>,
}

impl<const W: usize> LaneThreads<W> {
    pub(super) const fn new() -> Self {
        Self {
            started: snapshot_handoff::Startup::new(),
            stacks: ThreadStacks::new(),
        }
    }

    pub(super) fn ensure_started(&'static self, entry: extern "C" fn() -> !) -> Result<(), i64> {
        self.started.ensure(
            || {
                for index in 0..W {
                    if let Err(errno) = self.stacks.try_spawn_once(index, |top| {
                        snapshot_worker::spawn_thread_on_stack(top, entry)
                    }) {
                        if index == 0 {
                            return Err(errno);
                        }
                        // A started worker can claim every slot in this lane.
                        break;
                    }
                }
                Ok(())
            },
            i64::from(EAGAIN),
        )
    }
}
