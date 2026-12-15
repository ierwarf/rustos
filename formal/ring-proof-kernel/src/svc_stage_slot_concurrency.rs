//! Loom and Shuttle witnesses for vfsd's pipeline stage-thread slot
//! (`services/vfsd/src/stage_slot.rs`, shared with `bulk_lanes::StageThreads`).
//!
//! The model runs the production transitions with the production roles: a
//! starter (claim stack, write the task cell, publish READY), the stage thread
//! (win READY -> RUNNING, read the task, DONE, free the stack) and the joiner
//! (see DONE, clear the task, IDLE). Two starters race for one slot/stack pair
//! with a generation each; the task cell is a Loom tracked cell, so a starter
//! that writes it while the previous generation's thread or joiner still
//! touches it is a data race Loom reports. Shuttle checks the task *values*.
//! Not modelled: the `clone`/exit syscalls, the asm release store (modelled by
//! `release_stack`, which is the same single Release store), and multiple
//! slots (indexes are independent words).

struct LoomPayload(loom::cell::UnsafeCell<u32>);
impl LoomPayload {
    fn new(v: u32) -> Self { Self(loom::cell::UnsafeCell::new(v)) }
    fn load(&self) -> u32 { self.0.with(|p| unsafe { *p }) }
    fn store(&self, v: u32) { self.0.with_mut(|p| unsafe { *p = v }); }
}

struct ShuttlePayload(shuttle::sync::atomic::AtomicU32);
impl ShuttlePayload {
    fn new(v: u32) -> Self { Self(shuttle::sync::atomic::AtomicU32::new(v)) }
    fn load(&self) -> u32 { self.0.load(shuttle::sync::atomic::Ordering::Relaxed) }
    fn store(&self, v: u32) { self.0.store(v, shuttle::sync::atomic::Ordering::Relaxed); }
}

macro_rules! svc_stage_slot_tests {
    ($module:ident, $tool:ident, $src:ident, $payload:ident, $run:path) => {
        mod $module {
            use super::$payload as Payload;
            use crate::$src::svc_stage_slot::{
                begin_running, finish_done, observe, publish_ready, release_stack, reset_idle,
                rollback_start, try_claim_stage_stack, STACK_BUSY, STACK_FREE, STAGE_DONE,
                STAGE_IDLE,
            };
            use $tool::sync::atomic::AtomicU32;
            use $tool::sync::Arc;
            use $tool::thread;

            struct Slot {
                state: AtomicU32,
                stack: AtomicU32,
                task: Payload,
            }

            /// One start/run/join generation. `None` when the stack or the
            /// previous generation's acknowledgement is still outstanding.
            fn generation(slot: &Arc<Slot>, id: u32) -> bool {
                if !try_claim_stage_stack(&slot.stack, &slot.state) {
                    return false;
                }
                assert_eq!(observe(&slot.state), STAGE_IDLE, "a claimed stack implies a joined slot");
                // The stage thread already exists and waits for READY: the
                // model must not borrow ordering from thread creation (the
                // production `clone` provides it too, but the slot protocol is
                // meant to stand on its own words).
                let runner = {
                    let slot = slot.clone();
                    thread::spawn(move || {
                        while !begin_running(&slot.state) {
                            thread::yield_now();
                        }
                        assert_eq!(slot.task.load(), id, "the thread reads its own starter's task");
                        finish_done(&slot.state);
                        release_stack(&slot.stack);
                    })
                };
                slot.task.store(id);
                publish_ready(&slot.state);
                while observe(&slot.state) != STAGE_DONE {
                    thread::yield_now();
                }
                slot.task.store(0);
                reset_idle(&slot.state);
                runner.join().unwrap();
                true
            }

            #[test]
            fn svc_stage_slot_generations_never_share_the_task_cell() {
                $run(|| {
                    let slot = Arc::new(Slot {
                        state: AtomicU32::new(STAGE_IDLE),
                        stack: AtomicU32::new(STACK_FREE),
                        task: Payload::new(0),
                    });
                    let second = {
                        let slot = slot.clone();
                        thread::spawn(move || generation(&slot, 2))
                    };
                    let first = generation(&slot, 1);
                    let second = second.join().unwrap();
                    assert!(first || second, "the free slot is claimed by someone");
                    // Both words are back to their initial values once every
                    // generation was joined, so the pair is reusable.
                    assert_eq!(observe(&slot.state), STAGE_IDLE);
                    assert_eq!(slot.stack.load($tool::sync::atomic::Ordering::Acquire), STACK_FREE);
                    assert!(generation(&slot, 3), "a quiescent slot is claimable again");
                });
            }

            #[test]
            fn svc_stage_slot_rollback_returns_both_words() {
                $run(|| {
                    let slot = Arc::new(Slot {
                        state: AtomicU32::new(STAGE_IDLE),
                        stack: AtomicU32::new(STACK_FREE),
                        task: Payload::new(0),
                    });
                    let racer = {
                        let slot = slot.clone();
                        thread::spawn(move || generation(&slot, 2))
                    };
                    // A starter whose clone is refused: no thread ever ran.
                    if try_claim_stage_stack(&slot.stack, &slot.state) {
                        slot.task.store(1);
                        publish_ready(&slot.state);
                        slot.task.store(0);
                        rollback_start(&slot.state, &slot.stack);
                    }
                    let _ = racer.join().unwrap();
                    assert_eq!(observe(&slot.state), STAGE_IDLE);
                    assert_eq!(slot.stack.load($tool::sync::atomic::Ordering::Acquire), STACK_FREE);
                    assert!(generation(&slot, 3));
                });
            }
        }
    };
}

svc_stage_slot_tests!(loom_svc_stage_slot, loom, loom_src, LoomPayload, crate::ring3_concurrency::loom_run);
svc_stage_slot_tests!(shuttle_svc_stage_slot, shuttle, shuttle_src, ShuttlePayload, crate::ring3_concurrency::shuttle_run);
