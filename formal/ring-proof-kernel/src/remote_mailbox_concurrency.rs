//! Actual owner rows and slab mailbox. A model mutex is the mailbox leaf;
//! actual runqueue insertion and IPI delivery are modeled obligations.
macro_rules! mailbox_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::lane_ps2::$src::ps2_ownership::{DutyKind, OwnerEvent, RunOwnerState};
            use crate::lane_wake_retry_audit::$src::{
                RunOwnerWord, SlabPool, remote_mailbox::{RemoteWakeMailbox, RunTransfer},
            };
            use $tool::sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}};
            use $tool::thread;

            const EMPTY: RunTransfer = RunTransfer { slot: 0, generation: 0, weight: 0 };
            struct Mailbox {
                queue: Mutex<RemoteWakeMailbox>,
                pool: SlabPool<RunTransfer>,
                pending: AtomicU64,
            }
            impl Mailbox {
                fn new() -> Self {
                    let pool = SlabPool::new();
                    pool.preallocate_reserve(1);
                    Self { queue: Mutex::new(RemoteWakeMailbox::new()), pool, pending: AtomicU64::new(0) }
                }
                fn publish(&self, record: RunTransfer) -> bool {
                    self.queue.lock().unwrap().publish(&self.pool, &self.pending, record, |_| {} )
                }
                fn drain_one(&self) -> (Option<RunTransfer>, bool) {
                    let mut batch = [EMPTY];
                    let (n, empty) = self.queue.lock().unwrap().drain_batch(&self.pool, &self.pending, &mut batch, |_| {});
                    ((n == 1).then_some(batch[0]), empty)
                }
                fn edge(&self) -> bool {
                    self.pending.load(Ordering::Acquire) != 0
                }
            }

            #[test]
            fn late_old_duty_cannot_displace_reused_slots_mailbox_record() {
                $run(|| {
                    let owner = RunOwnerWord::new();
                    let event = |event, cpu| owner.transition(0, owner.load(), event, cpu, |_, _| {}).unwrap();
                    event(OwnerEvent::Admit, None).settled();
                    let old = event(OwnerEvent::WakeRemote, Some(0)).into_duty();
                    event(OwnerEvent::Withdraw, None).settled();
                    event(OwnerEvent::CompleteRetire, None).settled();
                    event(OwnerEvent::Release, None).settled();
                    event(OwnerEvent::Admit, None).settled();
                    let live = event(OwnerEvent::WakeRemote, Some(0)).into_duty();
                    let old_record = RunTransfer { generation: old.generation(), weight: 1, ..EMPTY };
                    let live_record = RunTransfer { generation: live.generation(), weight: 2, ..EMPTY };
                    assert!(live_record.generation > old_record.generation);
                    let mailbox = Arc::new(Mailbox::new());
                    let late = mailbox.clone();
                    let producer = thread::spawn(move || late.publish(old_record));
                    let notified = mailbox.publish(live_record);
                    assert_ne!(notified, producer.join().unwrap(), "one producer owns the edge");
                    old.discharge(DutyKind::Mailbox);
                    live.discharge(DutyKind::Mailbox);
                    assert!(mailbox.edge());
                    let (record, empty) = mailbox.drain_one();
                    assert_eq!(record, Some(live_record), "later publisher discarded exact live custody");
                    assert!(empty && !mailbox.edge());
                    assert_eq!(owner.load().generation, record.unwrap().generation);
                    event(OwnerEvent::Adopt, Some(0)).into_duty().discharge(DutyKind::RunQueue);
                    assert_eq!(owner.load().state, RunOwnerState::Local);
                    assert_eq!(mailbox.drain_one().0, None);
                });
            }

            #[test]
            fn partial_drain_and_concurrent_publish_leave_an_edge_or_a_record() {
                $run(|| {
                    let mailbox = Arc::new(Mailbox::new());
                    let first = RunTransfer { slot: 1, generation: 1, weight: 2 };
                    let second = RunTransfer { slot: 2, generation: 1, weight: 3 };
                    assert!(mailbox.publish(first));
                    let peer = mailbox.clone();
                    let producer = thread::spawn(move || peer.publish(second));
                    let (record, was_empty) = mailbox.drain_one();
                    assert_eq!(record, Some(first));
                    assert_eq!(producer.join().unwrap(), was_empty, "a cleared edge must be reissued");
                    assert!(mailbox.edge());
                    assert_eq!(mailbox.drain_one(), (Some(second), true));
                    assert!(!mailbox.edge());
                });
            }
        }
    };
}
mailbox_tests!(loom_mailbox, loom, lv, crate::ring3_concurrency::loom_run);
mailbox_tests!(shuttle_mailbox, shuttle, sv, crate::ring3_concurrency::shuttle_run);
