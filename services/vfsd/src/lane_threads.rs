//! Static-stack worker threads of one reply lane.
//!
//! - **Owner:** each lane keeps one [`LaneThreads`]; the slot protocol lives in
//!   `vfsd::reply_lane`, which this module does not know.
//! - **Lifecycle:** the first caller of [`LaneThreads::ensure_started`] clones
//!   `W` raw threads, each on its own fixed stack, and records that the lane is
//!   running. A lane whose first clone fails stays stopped and reports the
//!   errno; a later partial failure keeps the workers already started, since
//!   any one worker can serve every slot.
//! - **Concurrency:** startup is claimed by compare-exchange. A caller that
//!   loses the claim gets `EAGAIN` rather than waiting in ring 3.
//! - **Why not TLS threads:** the clone children have no TLS block and run on
//!   caller-owned stacks, like the snapshot and bulk-read workers.
//! - **Forbidden:** two threads on one stack, a worker entry that returns.

use core::cell::UnsafeCell;

use super::{snapshot_handoff, snapshot_worker, EAGAIN};

pub(super) const STACK_BYTES: usize = 128 * 1024;

#[repr(align(16))]
struct Stack([u8; STACK_BYTES]);

pub(super) struct LaneThreads<const W: usize> {
    started: snapshot_handoff::Startup,
    stacks: UnsafeCell<[Stack; W]>,
}

// SAFETY: only startup's winning caller hands out the fixed stacks, one to
// each spawned thread, and never reuses a stack while its thread can run.
unsafe impl<const W: usize> Sync for LaneThreads<W> {}

impl<const W: usize> LaneThreads<W> {
    pub(super) const fn new() -> Self {
        Self {
            started: snapshot_handoff::Startup::new(),
            stacks: UnsafeCell::new([const { Stack([0; STACK_BYTES]) }; W]),
        }
    }

    pub(super) fn ensure_started(&'static self, entry: extern "C" fn() -> !) -> Result<(), i64> {
        self.started.ensure(
            || {
                for index in 0..W {
                    // SAFETY: startup owns the unique stack of each index and
                    // never spawns a second worker on a live stack.
                    let top = unsafe {
                        core::ptr::addr_of_mut!((*self.stacks.get())[index].0)
                            .cast::<u8>()
                            .add(STACK_BYTES)
                    };
                    if let Err(errno) = snapshot_worker::spawn_thread_on_stack(top as u64, entry) {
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
