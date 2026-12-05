//! Models compare-and-park/wake as a mutex-serialized kernel boundary, not a
//! futex implementation. The exit Vec remains the production queue.
macro_rules! initd_custody {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_initd_custody::$variant::initd_child_events::{ChildHub, Wait4};
            use crate::lane_initd_custody::$variant::initd_watch_state::{receive_action, ReceiveAction, WatchState};
            use $tool::sync::{Arc, Mutex};
            use $tool::sync::atomic::Ordering;
            use $tool::thread;
            use std::time::Duration;

            #[test]
            fn initd_watch_dispositions_and_flag() {
                $run(|| {
                    let watch = WatchState::new();
                    assert!(watch.take_change());
                    assert!(!watch.take_change());
                    watch.changed(|| {});
                    assert!(watch.take_change());
                    assert_eq!(receive_action(true, false), ReceiveAction::ReRegister { backoff: false });
                    assert_eq!(receive_action(false, false), ReceiveAction::ReRegister { backoff: true });
                });
            }

            #[test]
            fn initd_single_watch_change_survives_a_racing_take() {
                $run(|| {
                    let watch = Arc::new(WatchState::new());
                    assert!(watch.take_change());
                    let published = watch.clone();
                    let worker = thread::spawn(move || published.changed(|| {}));
                    let racing = watch.take_change();
                    worker.join().unwrap();
                    let remaining = watch.take_change();
                    assert_ne!(racing, remaining, "one notification must be consumed once");
                    assert!(!watch.take_change());
                });
            }

            #[test]
            fn initd_signal_words_remain_independent() {
                $run(|| {
                    use crate::lane_initd_custody::$variant::initd_child_signals::ChildSignals;
                    let signals = ChildSignals::new();
                    let (exit, spawn) = (signals.exit_epoch(), signals.spawn_epoch());
                    signals.announce_spawn(|_| {});
                    assert_eq!(signals.exit_epoch(), exit);
                    signals.wait_spawn(spawn, 1, |_, _, _| panic!("changed spawn epoch must not park"));
                    signals.publish_exit(|_| {});
                    signals.wait_exit(exit, 1, |_, _, _| panic!("changed exit epoch must not park"));
                });
            }

            #[test]
            fn initd_watch_and_exit_are_reconciled_across_reenrollment() {
                $run(|| {
                    let hub = Arc::new(ChildHub::new());
                    let watch = Arc::new(WatchState::new());
                    assert!(watch.take_change());
                    let parked = Arc::new(Mutex::new((false, false)));
                    let producer_hub = hub.clone();
                    let producer_watch = watch.clone();
                    let producer_parked = parked.clone();
                    let producer = thread::spawn(move || {
                        // A late EAGAIN forces a fresh registration; success
                        // always triggers reconciliation, even after a wake.
                        assert_eq!(receive_action(true, false), ReceiveAction::ReRegister { backoff: false });
                        assert_eq!(receive_action(false, true), ReceiveAction::ReRegister { backoff: true });
                        assert_eq!(receive_action(true, true), ReceiveAction::Notify);
                        producer_watch.changed(|| producer_hub.note_supervisor_change_with(|_| {
                            let mut state = producer_parked.lock().unwrap();
                            if state.0 { state.1 = true; }
                        }));
                        producer_hub.reap_once_with(|| Wait4::Exited { pid: 7, status: 256 }, |_| {
                            let mut state = producer_parked.lock().unwrap();
                            if state.0 { state.1 = true; }
                        }, |_, _, _| panic!("exit must not park reaper"));
                    });
                    let (epoch, first) = hub.begin_pass();
                    hub.wait_for_exit_with(epoch, Duration::from_secs(1), |word, expected, _| {
                        let mut state = parked.lock().unwrap();
                        if word.load(Ordering::Acquire) == expected { state.0 = true; }
                    });
                    producer.join().unwrap();
                    let state = parked.lock().unwrap();
                    let (last_epoch, second) = hub.begin_pass();
                    assert!(!state.0 || state.1 || last_epoch == epoch, "published change stranded a parked supervisor");
                    drop(state);

                    assert_eq!([first, second].concat(), vec![(7, 256)]);
                    assert!(hub.begin_pass().1.is_empty());
                    assert!(watch.take_change());
                    assert!(!watch.take_change());
                });
            }
        }
    };
}
initd_custody!(loom_initd, lv, loom, crate::ring3_concurrency::loom_run);
initd_custody!(shuttle_initd, sv, shuttle, crate::ring3_concurrency::shuttle_run);
