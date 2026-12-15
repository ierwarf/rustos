//! Production GUI-DVM install/revoke/reject gate concurrency proofs
//! (`dvm_display/install_gate.rs`).

macro_rules! install_gate_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr, $cell:ty, $new:expr, $read:expr, $write:expr) => {
        mod $module {
            use crate::$source::w3_dvm_install_gate::{
                InstallClaim, SerializedCheck, is_active, mark_rejected, publish_installed,
                recheck_serialized, release_install_claim, revoke_and_unpublish,
                should_retry_install, try_claim_install,
            };
            use $tool::sync::Arc;
            use $tool::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            use $tool::thread;

            struct Geometry($cell);
            unsafe impl Sync for Geometry {}

            struct GateEnv {
                installing: AtomicBool,
                installed: AtomicBool,
                rejected: AtomicBool,
                revoked: AtomicBool,
                setup_count: AtomicUsize,
                geometry: Geometry,
            }

            fn new_env() -> Arc<GateEnv> {
                Arc::new(GateEnv {
                    installing: AtomicBool::new(false),
                    installed: AtomicBool::new(false),
                    rejected: AtomicBool::new(false),
                    revoked: AtomicBool::new(false),
                    setup_count: AtomicUsize::new(0),
                    geometry: Geometry(($new)(0)),
                })
            }

            fn run_try_install(env: &GateEnv, reject: bool) -> bool {
                match try_claim_install(
                    &env.installing,
                    &env.installed,
                    &env.rejected,
                    &env.revoked,
                ) {
                    InstallClaim::AlreadyInstalled(active) => active,
                    InstallClaim::Refused | InstallClaim::Busy => false,
                    InstallClaim::Claimed => {
                        let res = match recheck_serialized(
                            &env.installed,
                            &env.rejected,
                            &env.revoked,
                        ) {
                            SerializedCheck::AlreadyInstalled(active) => active,
                            SerializedCheck::Refused => false,
                            SerializedCheck::Proceed => {
                                if reject {
                                    mark_rejected(&env.rejected);
                                    false
                                } else {
                                    env.setup_count.fetch_add(1, Ordering::Relaxed);
                                    ($write)(&env.geometry.0, 1600);
                                    publish_installed(&env.installed, &env.revoked, || {
                                        env.installed.store(true, Ordering::Release);
                                    })
                                }
                            }
                        };
                        release_install_claim(&env.installing);
                        res
                    }
                }
            }

            #[test]
            fn w3_dvm_install_gate_prevents_double_install_and_publishes_geometry() {
                $run(|| {
                    let env = new_env();
                    let t1 = env.clone();
                    let t2 = env.clone();
                    let h1 = thread::spawn(move || run_try_install(&t1, false));
                    let h2 = thread::spawn(move || run_try_install(&t2, false));
                    // Concurrent reader checks is_active and reads geometry.
                    if is_active(&env.installed, &env.revoked) {
                        assert_eq!(
                            ($read)(&env.geometry.0),
                            1600,
                            "reader observed INSTALLED without published geometry"
                        );
                    }
                    let r1 = h1.join().unwrap();
                    let r2 = h2.join().unwrap();
                    // At least one installer succeeded, hardware setup ran EXACTLY ONCE.
                    assert!(r1 || r2);
                    assert_eq!(
                        env.setup_count.load(Ordering::Acquire),
                        1,
                        "double hardware installation occurred"
                    );
                    assert!(is_active(&env.installed, &env.revoked));
                    assert_eq!(($read)(&env.geometry.0), 1600);
                    // Subsequent install call returns true without re-running setup.
                    assert!(run_try_install(&env, false));
                    assert_eq!(env.setup_count.load(Ordering::Acquire), 1);
                });
            }

            #[test]
            fn w3_dvm_install_gate_rejection_is_sticky_across_concurrent_installers() {
                $run(|| {
                    let env = new_env();
                    let rejector = env.clone();
                    let h1 = thread::spawn(move || run_try_install(&rejector, true));
                    // Second caller tries to install after or concurrently with rejection.
                    let second = run_try_install(&env, false);
                    let first = h1.join().unwrap();
                    if env.setup_count.load(Ordering::Acquire) == 0 {
                        // Rejector won the first claim -> rejection is sticky and nobody installed.
                        assert!(!first);
                        assert!(!second);
                        assert!(env.rejected.load(Ordering::Acquire));
                        assert!(!env.installed.load(Ordering::Acquire));
                        assert!(!should_retry_install(&env.installed, &env.rejected, &env.revoked));
                        assert!(!run_try_install(&env, false));
                        assert_eq!(env.setup_count.load(Ordering::Acquire), 0);
                    } else {
                        // Installer won first; rejector saw AlreadyInstalled (or Busy) and did not double-install.
                        assert!(second);
                        assert_eq!(env.setup_count.load(Ordering::Acquire), 1);
                        assert!(!env.rejected.load(Ordering::Acquire));
                    }
                });
            }

            #[test]
            fn w3_dvm_install_gate_forbids_post_revoke_reinstall_and_admission() {
                $run(|| {
                    let env = new_env();
                    assert!(run_try_install(&env, false));
                    assert_eq!(env.setup_count.load(Ordering::Acquire), 1);

                    // Replacement framebuffer revokes and unpublishes INSTALLED=false.
                    let revoker = env.clone();
                    let h = thread::spawn(move || {
                        revoke_and_unpublish(&revoker.installed, &revoker.revoked);
                    });
                    // Concurrent caller retries install (like ensure_installed_before_present).
                    let retried = if should_retry_install(&env.installed, &env.rejected, &env.revoked) {
                        run_try_install(&env, false)
                    } else {
                        false
                    };
                    h.join().unwrap();

                    // After revoke_and_unpublish completes, setup_count MUST still be 1 (no re-install!)
                    // and neither try_install nor should_retry_install nor is_active may admit again.
                    assert!(!retried);
                    assert_eq!(
                        env.setup_count.load(Ordering::Acquire),
                        1,
                        "post-revoke re-install was admitted after INSTALLED cleared"
                    );
                    assert!(!is_active(&env.installed, &env.revoked));
                    assert!(!should_retry_install(&env.installed, &env.rejected, &env.revoked));
                    assert!(!run_try_install(&env, false));
                    assert_eq!(env.setup_count.load(Ordering::Acquire), 1);
                });
            }
        }
    };
}

install_gate_cases!(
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

install_gate_cases!(
    shuttle_case,
    shuttle,
    shuttle_src,
    |f| shuttle::check_random(f, 1000),
    shuttle::sync::atomic::AtomicUsize,
    |v| shuttle::sync::atomic::AtomicUsize::new(v),
    |c: &shuttle::sync::atomic::AtomicUsize| c.load(shuttle::sync::atomic::Ordering::Relaxed),
    |c: &shuttle::sync::atomic::AtomicUsize, v| c.store(v, shuttle::sync::atomic::Ordering::Relaxed)
);

mod shuttle_publish_revoke {
    use crate::shuttle_src::w3_dvm_install_gate::{
        is_active, publish_installed, revoke_and_unpublish,
    };
    use shuttle::sync::Arc;
    use shuttle::sync::atomic::{AtomicBool, Ordering};
    use shuttle::thread;

    /// Concurrent `publish_installed` vs `revoke_and_unpublish`: once revocation
    /// completes, `INSTALLED` cannot remain `true` while `publish_installed`
    /// claimed success, and `is_active` is always false at quiescence.
    #[test]
    fn w3_dvm_install_gate_publish_vs_revoke_never_leaves_revoked_installed() {
        shuttle::check_random(
            || {
                struct Gate {
                    installed: AtomicBool,
                    revoked: AtomicBool,
                }
                let gate = Arc::new(Gate {
                    installed: AtomicBool::new(false),
                    revoked: AtomicBool::new(false),
                });
                let revoker = gate.clone();
                let h = thread::spawn(move || {
                    revoke_and_unpublish(&revoker.installed, &revoker.revoked);
                });
                let published = publish_installed(&gate.installed, &gate.revoked, || {
                    gate.installed.store(true, Ordering::Release);
                });
                h.join().unwrap();

                // Revocation always ends with revoked == true and is_active == false.
                assert!(gate.revoked.load(Ordering::SeqCst));
                assert!(!is_active(&gate.installed, &gate.revoked));
                // If publish_installed returned true, revoke_and_unpublish's SeqCst
                // store of installed=false MUST have won (leaving installed == false);
                // if publish_installed ordered after revoke's installed=false, its
                // SeqCst fence + revoked load MUST have seen revoked == true and rolled
                // installed back to false (returning published == false)!
                assert!(
                    !gate.installed.load(Ordering::SeqCst),
                    "publish_installed overwrote revoke_and_unpublish and left INSTALLED=true (published={published})"
                );
            },
            2000,
        );
    }
}
