//! One queue owner models masked nonmigrating CPU custody. The competing
//! thread is a remote wake, not another user of the local queue.
macro_rules! witness {
    ($name:ident, $tool:ident, $src:ident, $run:expr) => {
        mod $name {
            use crate::lane_wake_retry_audit::$src::{SlabPool, RunOwnerWord, wake_retry_queue_audit::{Queue, Token}, wake_retry_wait_protocol as wait};
            use crate::lane_ps2::$src::ps2_ownership::OwnerEvent;
            use $tool::sync::{Arc, atomic::{AtomicU64, Ordering}};
            use $tool::thread;

            fn run_witness() {
                ($run)(|| {
                    struct Task {
                        owner: RunOwnerWord,
                        epoch: wait::WaitEpochLeaf,
                        reason: AtomicU64,
                    }
                    let task = Arc::new(Task { owner: RunOwnerWord::new(), epoch: wait::new_wait_epoch_leaf(), reason: AtomicU64::new(0) });
                    let initial = task.owner.load();
                    let _ = task.owner.transition(0, initial, OwnerEvent::AdmitRunning, Some(0), |_, _| {}).ok().unwrap().settled();
                    assert!(wait::try_publish_arm(&task.owner, &task.epoch, &task.reason, 4, 77));
                    let serial = wait::with_epoch(&task.epoch, |state| state.serial);
                    let token = Token { task_id: 1, slot: 0, serial, kind: 4, id: 77, expires_tick: 10 };
                    let pool = SlabPool::new();
                    pool.preallocate_reserve(1);
                    let mut queue = Queue::new();
                    let remote = task.clone();
                    let wake = thread::spawn(move || wait::wake(&remote.owner, &remote.epoch));
                    // All queue activity is on the single masked owner. A
                    // duplicate may not refresh its diagnostic deadline.
                    assert!(queue.insert(&pool, token));
                    assert!(queue.insert(&pool, Token { expires_tick: 20, ..token }));
                    assert_eq!(queue.tokens.len(), 1);
                    assert_eq!(queue.pop_front(&pool), Some(token));
                    assert!(queue.pop_front(&pool).is_none());
                    wake.join().unwrap();
                    let after = wait::with_epoch(&task.epoch, |state| state.serial);
                    assert!(after > serial, "remote wake must invalidate the observed epoch");
                    assert!(wait::try_publish_arm(&task.owner, &task.epoch, &task.reason, 4, 77));
                    let next_serial = wait::with_epoch(&task.epoch, |state| state.serial);
                    assert!(next_serial > after);
                    let next = Token { serial: next_serial, expires_tick: 30, ..token };
                    assert!(queue.insert(&pool, next));
                    assert!(queue.insert(&pool, token));
                    assert_eq!(queue.tokens.len(), 1);
                    assert_eq!(queue.pop_front(&pool), Some(next), "late old epoch must not displace the new retry");
                    assert!(queue.tokens.is_empty());
                });
            }
            #[test]
            fn retry_queue_retirement_races_remote_wake_epoch() { run_witness(); }
            #[test]
            fn retry_wait_epoch_advances_under_remote_wake() { run_witness(); }
        }
    }
}
fn loom_run(f: impl Fn() + Send + Sync + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
}
fn shuttle_run(f: impl Fn() + Send + Sync + 'static) {
    shuttle::check_random(f, 3000);
}
witness!(loom_case, loom, lv, super::loom_run);
witness!(shuttle_case, shuttle, sv, super::shuttle_run);
