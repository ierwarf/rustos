//! Pair control boundary witnesses. The owner alone changes phase and partner;
//! the remote post runs only while that owner is quiescent. This restriction is
//! necessary for Shuttle's non-atomic `fetch_update` closure implementation.

macro_rules! pair_quiescent {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lfd_pair_control::{PairControl, FLAG_WAKE_PARTNER};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn pair_switch_refuses_posts_until_successor_is_published() {
                $run(|| {
                    let c = Arc::new(PairControl::new());
                    assert!(c.begin_prepare().is_some());
                    c.publish_partner(3, 7);
                    c.make_live();
                    assert!(c.begin_switch());
                    let remote = {
                        let c = c.clone();
                        thread::spawn(move || c.post_break_flags(3, 7, FLAG_WAKE_PARTNER))
                    };
                    assert!(!remote.join().unwrap());
                    c.end_switch(5, 11);
                    let remote = {
                        let c = c.clone();
                        thread::spawn(move || {
                            assert!(!c.post_break_flags(3, 7, FLAG_WAKE_PARTNER));
                            c.post_break_flags(5, 11, FLAG_WAKE_PARTNER)
                        })
                    };
                    assert!(remote.join().unwrap());
                    assert_ne!(c.begin_break().unwrap() & FLAG_WAKE_PARTNER, 0);
                    assert!(c.holds_partner(5, 11));
                });
            }

            #[test]
            fn pair_cancel_restores_old_partner_and_preserves_remote_wake() {
                $run(|| {
                    let c = Arc::new(PairControl::new());
                    assert!(c.begin_prepare().is_some());
                    c.publish_partner(3, 7);
                    c.make_live();
                    assert!(c.begin_switch());
                    c.cancel_switch();
                    let remote = {
                        let c = c.clone();
                        thread::spawn(move || c.post_break_flags(3, 7, FLAG_WAKE_PARTNER))
                    };
                    assert!(remote.join().unwrap());
                    assert!(!c.begin_switch());
                    assert_ne!(c.begin_break().unwrap() & FLAG_WAKE_PARTNER, 0);
                    assert!(c.holds_partner(3, 7));
                });
            }
        }
    };
}
pair_quiescent!(loom_sched_switch, lv, loom, crate::ring3_concurrency::loom_run);
pair_quiescent!(shuttle_sched_switch, sv, shuttle, crate::ring3_concurrency::shuttle_run);
