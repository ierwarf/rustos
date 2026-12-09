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
            struct PairedWait {
                owner: RunOwnerWord,
                epoch: wait::WaitEpochLeaf,
                reason: AtomicU64,
            }

            impl PairedWait {
                fn new() -> Self {
                    let task = Self { owner: RunOwnerWord::new(), epoch: wait::new_wait_epoch_leaf(), reason: AtomicU64::new(0) };
                    task.transition(OwnerEvent::AdmitRunning, Some(0));
                    assert!(wait::try_publish_arm(&task.owner, &task.epoch, &task.reason, 3, 77));
                    let _ = task.owner.commit_wait();
                    task.transition(OwnerEvent::PairPark, Some(0));
                    task
                }

                fn transition(&self, event: OwnerEvent, cpu: Option<usize>) {
                    let _ = self.owner.transition(0, self.owner.load(), event, cpu, |_, _| {}).ok().unwrap().settled();
                }

                fn observe(&self) -> (u64, u8, u64) {
                    wait::with_epoch(&self.epoch, |state| {
                        // ORDERING: exact identity observation holds the same model leaf.
                        (state.serial, self.owner.load().wait_reason_kind, self.reason.load(Ordering::Acquire))
                    })
                }

                fn restore(&self, id: u64) {
                    wait::restore_paired_wait(&self.owner, &self.epoch, &self.reason, 3, id, || {
                        self.transition(OwnerEvent::PairBreakBlocked, None);
                    });
                }
            }

            #[test]
            fn paired_wait_survives_dissolution_without_changing_retry_identity() {
                ($run)(|| {
                    let task = Arc::new(PairedWait::new());
                    let before = task.observe();
                    let remote = task.clone();
                    let token = thread::spawn(move || remote.observe());
                    task.restore(77);
                    assert_eq!(token.join().unwrap(), before);
                    assert_eq!(task.observe(), before);
                    let mut queue = Queue::new();
                    let pool = SlabPool::new();
                    pool.preallocate_reserve(1);
                    let (serial, kind, id) = before;
                    assert!(queue.insert(&pool, Token { task_id: 1, slot: 0, serial, kind, id, expires_tick: 10 }));
                    let retry = queue.pop_front(&pool).unwrap();
                    assert_eq!(task.observe(), (retry.serial, retry.kind, retry.id));
                    wait::wake(&task.owner, &task.epoch);
                    assert_ne!(task.observe().0, serial);

                    let replacement = PairedWait::new();
                    let old = replacement.observe();
                    replacement.restore(78);
                    assert_eq!(replacement.observe(), (old.0 + 1, 3, 78));
                });
            }

            #[test]
            fn refused_arm_preserves_existing_paired_wait() {
                ($run)(|| {
                    let task = Arc::new(PairedWait::new());
                    let before = task.observe();
                    let remote = task.clone();
                    let attempt = thread::spawn(move || {
                        assert!(!wait::try_publish_arm(&remote.owner, &remote.epoch, &remote.reason, 3, 78));
                    });
                    task.restore(77);
                    attempt.join().unwrap();
                    assert_eq!(task.observe(), before, "refused arm invalidated the existing wait");
                });
            }

            #[test]
            fn refused_wake_preserves_existing_paired_wait() {
                ($run)(|| {
                    let task = Arc::new(PairedWait::new());
                    let before = task.observe();
                    let remote = task.clone();
                    thread::spawn(move || wait::wake(&remote.owner, &remote.epoch)).join().unwrap();
                    assert_eq!(task.observe(), before, "refused wake invalidated the existing wait");
                    task.restore(77);
                    assert_eq!(task.observe(), before);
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
