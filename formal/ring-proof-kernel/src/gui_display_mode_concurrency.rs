//! Loom and Shuttle proofs for the real userspace display mode word
//! (`io/gui/display_mode.rs`). Each presenter replays the present path in
//! `io/gui.rs`: `begin`, a present that succeeds or fails, then `finish` or
//! `abort` (the latter only for the claimant).

macro_rules! cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::gui_display_mode::{DisplayMode, BOOT_CONSOLE, USER_ACTIVE, USER_TRANSITION};
            use $tool::sync::Arc;
            use $tool::thread;

            /// One `present_userspace_frame_*` call; returns whether it activated the display.
            fn present(mode: &DisplayMode, succeeds: bool) -> bool {
                let claimed = mode.begin();
                if succeeds {
                    mode.finish()
                } else {
                    if claimed {
                        mode.abort();
                    }
                    false
                }
            }

            #[test]
            fn gui_display_mode_failed_claimant_cannot_roll_back_activation() {
                $run(|| {
                    let mode = Arc::new(DisplayMode::new());
                    let failing = mode.clone();
                    let handle = thread::spawn(move || present(&failing, false));
                    // The second presenter may lose the claim and still present successfully.
                    let activated = present(&mode, true);
                    handle.join().unwrap();
                    assert!(activated, "the successful present activated the display");
                    assert_eq!(mode.raw(), USER_ACTIVE, "a failed claimant rolled back an active display");
                    assert!(mode.is_active());
                });
            }

            #[test]
            fn gui_display_mode_has_one_claimant_and_one_activation_report() {
                $run(|| {
                    let mode = Arc::new(DisplayMode::new());
                    let other = mode.clone();
                    let handle = thread::spawn(move || (other.begin(), other.finish()));
                    let mine = (mode.begin(), mode.finish());
                    let theirs = handle.join().unwrap();
                    assert!(mine.0 as u8 + theirs.0 as u8 <= 1, "two presenters claimed the transition");
                    assert_eq!(mine.1 as u8 + theirs.1 as u8, 1, "activation reported {} times", mine.1 as u8 + theirs.1 as u8);
                    assert_eq!(mode.raw(), USER_ACTIVE);
                });
            }

            #[test]
            fn gui_display_mode_failed_sole_claimant_returns_to_boot_console() {
                $run(|| {
                    let mode = Arc::new(DisplayMode::new());
                    let observer = mode.clone();
                    let handle = thread::spawn(move || observer.raw());
                    assert!(mode.begin());
                    assert_eq!(mode.raw(), USER_TRANSITION);
                    assert!(!mode.begin(), "a second claim while the transition is open");
                    mode.abort();
                    let seen = handle.join().unwrap();
                    assert!(seen == BOOT_CONSOLE || seen == USER_TRANSITION);
                    assert_eq!(mode.raw(), BOOT_CONSOLE);
                    assert!(!mode.is_active());
                    assert!(mode.begin(), "the display can be claimed again after a failed present");
                });
            }
        }
    };
}
cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
cases!(shuttle_case, shuttle, shuttle_src, |f| shuttle::check_random(f, 1000));
