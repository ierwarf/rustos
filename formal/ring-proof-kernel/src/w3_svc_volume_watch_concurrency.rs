//! Production vfsd volume_watch startup, endpoint publication, and WatchStack
//! custody proofs (`services/vfsd/src/volume_watch_state.rs`).

macro_rules! w3_svc_volume_watch_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr, $cell:ty, $new_cell:expr, $read:expr, $write:expr) => {
        mod $module {
            use crate::$source::w3_svc_volume_watch::{StartAttempt, WatchLauncher};
            use $tool::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            struct TrackedCell($cell);
            unsafe impl Sync for TrackedCell {}

            #[test]
            fn w3_svc_volume_watch_concurrent_start_preserves_single_stack_and_endpoint() {
                $run(|| {
                    let launcher = Arc::new(WatchLauncher::new());
                    let endpoint_state = Arc::new(TrackedCell(($new_cell)(0)));
                    let watch_stack = Arc::new(TrackedCell(($new_cell)(0)));
                    let created_count = Arc::new(AtomicUsize::new(0));
                    let spawned_count = Arc::new(AtomicUsize::new(0));

                    let start_once = |id: usize,
                                      launcher: Arc<WatchLauncher>,
                                      ep_state: Arc<TrackedCell>,
                                      stack: Arc<TrackedCell>,
                                      created: Arc<AtomicUsize>,
                                      spawned: Arc<AtomicUsize>| {
                        launcher.ensure_started(
                            || {
                                let n = created.fetch_add(1, Ordering::Relaxed) + 1;
                                ($write)(&ep_state.0, 0xBEEF);
                                Ok(n as u64)
                            },
                            |ep| {
                                // Exclusive custody of WATCH_STACK: any concurrent spawn
                                // triggers Loom's UnsafeCell data-race detector.
                                ($write)(&stack.0, id);
                                assert_eq!(ep, 1, "spawn observed wrong endpoint");
                                assert_eq!(
                                    spawned.fetch_add(1, Ordering::Relaxed),
                                    0,
                                    "watcher spawned twice on single WatchStack"
                                );
                                Ok(())
                            },
                        )
                    };

                    let l1 = launcher.clone();
                    let e1 = endpoint_state.clone();
                    let s1 = watch_stack.clone();
                    let c1 = created_count.clone();
                    let sp1 = spawned_count.clone();
                    let t1 = thread::spawn(move || start_once(1, l1, e1, s1, c1, sp1));

                    let l2 = launcher.clone();
                    let e2 = endpoint_state.clone();
                    let s2 = watch_stack.clone();
                    let c2 = created_count.clone();
                    let sp2 = spawned_count.clone();
                    let t2 = thread::spawn(move || start_once(2, l2, e2, s2, c2, sp2));

                    // Concurrent signaler checks endpoint initialization visibility.
                    if let Some(ep) = launcher.signal_endpoint() {
                        assert_eq!(ep, 1);
                        assert_eq!(
                            ($read)(&endpoint_state.0),
                            0xBEEF,
                            "signal_endpoint observed non-zero handle before endpoint init was visible"
                        );
                    }

                    let r1 = t1.join().unwrap();
                    let r2 = t2.join().unwrap();
                    let started_wins = usize::from(matches!(r1, StartAttempt::Started(1)))
                        + usize::from(matches!(r2, StartAttempt::Started(1)));
                    assert_eq!(started_wins, 1, "exactly one caller must win startup: {r1:?} / {r2:?}");
                    assert_eq!(created_count.load(Ordering::Relaxed), 1, "endpoint created more than once");
                    assert_eq!(spawned_count.load(Ordering::Relaxed), 1, "watcher spawned more than once");
                    assert_eq!(launcher.watcher_endpoint(), 1);
                    assert_eq!(($read)(&endpoint_state.0), 0xBEEF);
                });
            }

            #[test]
            fn w3_svc_volume_watch_retry_after_spawn_failure_reuses_endpoint() {
                $run(|| {
                    let launcher = Arc::new(WatchLauncher::new());
                    let endpoint_state = Arc::new(TrackedCell(($new_cell)(0)));
                    let watch_stack = Arc::new(TrackedCell(($new_cell)(0)));
                    let created_count = Arc::new(AtomicUsize::new(0));
                    let fail_first_spawn = Arc::new(AtomicBool::new(true));
                    let spawned_ok = Arc::new(AtomicUsize::new(0));

                    let attempt = |tag: usize,
                                   launcher: &WatchLauncher,
                                   ep_state: &TrackedCell,
                                   stack: &TrackedCell,
                                   created: &AtomicUsize,
                                   fail_first: &AtomicBool,
                                   spawned_ok: &AtomicUsize| {
                        launcher.ensure_started(
                            || {
                                let n = created.fetch_add(1, Ordering::Relaxed) + 1;
                                ($write)(&ep_state.0, 0xCAFE);
                                Ok(n as u64)
                            },
                            |ep| {
                                ($write)(&stack.0, tag);
                                assert_eq!(ep, 1, "retry must reuse the first published endpoint");
                                if fail_first.swap(false, Ordering::Relaxed) {
                                    Err(38)
                                } else {
                                    assert_eq!(spawned_ok.fetch_add(1, Ordering::Relaxed), 0);
                                    Ok(())
                                }
                            },
                        )
                    };

                    let l1 = launcher.clone();
                    let e1 = endpoint_state.clone();
                    let s1 = watch_stack.clone();
                    let c1 = created_count.clone();
                    let f1 = fail_first_spawn.clone();
                    let sp1 = spawned_ok.clone();
                    let t1 = thread::spawn(move || attempt(1, &l1, &e1, &s1, &c1, &f1, &sp1));

                    let l2 = launcher.clone();
                    let e2 = endpoint_state.clone();
                    let s2 = watch_stack.clone();
                    let c2 = created_count.clone();
                    let f2 = fail_first_spawn.clone();
                    let sp2 = spawned_ok.clone();
                    let t2 = thread::spawn(move || attempt(2, &l2, &e2, &s2, &c2, &f2, &sp2));

                    if let Some(ep) = launcher.signal_endpoint() {
                        assert_eq!(ep, 1);
                        assert_eq!(($read)(&endpoint_state.0), 0xCAFE);
                    }

                    let r1 = t1.join().unwrap();
                    let r2 = t2.join().unwrap();
                    // If both threads raced while the first was failing, one may have seen
                    // AlreadyStarted; do one final retry to ensure recovery completes cleanly.
                    let r3 = attempt(
                        3,
                        &launcher,
                        &endpoint_state,
                        &watch_stack,
                        &created_count,
                        &fail_first_spawn,
                        &spawned_ok,
                    );
                    let starts = [r1, r2, r3]
                        .into_iter()
                        .filter(|r| matches!(r, StartAttempt::Started(1)))
                        .count();
                    assert_eq!(starts, 1, "watcher must start once after retry: {r1:?}, {r2:?}, {r3:?}");
                    assert_eq!(
                        created_count.load(Ordering::Relaxed),
                        1,
                        "retry must never create a second endpoint"
                    );
                    assert_eq!(spawned_ok.load(Ordering::Relaxed), 1);
                    assert_eq!(launcher.watcher_endpoint(), 1);
                });
            }
        }
    };
}

w3_svc_volume_watch_cases!(
    loom_case,
    loom,
    loom_src,
    |f| {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(f);
    },
    loom::cell::UnsafeCell<usize>,
    |v| loom::cell::UnsafeCell::new(v),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v })
);
w3_svc_volume_watch_cases!(
    shuttle_case,
    shuttle,
    shuttle_src,
    |f| shuttle::check_random(f, 1500),
    shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed)
);
