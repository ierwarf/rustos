//! Tests creator election and publication, not x86 volatile clock updates.
macro_rules! witness {
    ($name:ident, $tool:ident, $run:path) => {
        mod $name {
            use $tool::{sync::{Arc, atomic::{AtomicU32, Ordering}}, thread};
            include!(concat!(env!("OUT_DIR"), "/mods_", stringify!($tool), "_kuser_publication.rs"));
            use kuser_publication::PagePublication;

            fn check(page: &PagePublication) {
                if let Some(frame) = page.frame() {
                    match frame {
                        4096 => assert_eq!(page.wall_bias(), 0),
                        8192 => assert_eq!(page.wall_bias(), 33),
                        _ => panic!("observed a non-frame publication"),
                    }
                }
            }

            #[test]
            fn kuser_frame_and_wall_bias_are_from_one_creator() {
                $run(|| {
                    let page = Arc::new(PagePublication::new());
                    let remote = page.clone();
                    let first = thread::spawn(move || remote.publish(4096, 0));
                    let remote = page.clone();
                    let second = thread::spawn(move || remote.publish(8192, 33));
                    check(&page);
                    let first = first.join().unwrap();
                    assert_ne!(first, second.join().unwrap());
                    assert_eq!(page.frame(), Some(if first { 4096 } else { 8192 }));
                    check(&page);
                });
            }

            #[test]
            fn kuser_only_one_updater_owns_ready_frame() {
                $run(|| {
                    let page = Arc::new(PagePublication::new());
                    assert!(!page.try_refresh(|_, _| panic!("unpublished page was writable")));
                    assert!(page.publish(4096, 33));
                    let payload = Arc::new(AtomicU32::new(0));
                    let write = |frame, bias, payload: &AtomicU32| {
                        assert_eq!((frame, bias), (4096, 33));
                        // ORDERING: these stand in for fields protected entirely by KUSER writer custody.
                        let prior = payload.load(Ordering::Relaxed);
                        thread::yield_now();
                        payload.store(prior + 1, Ordering::Relaxed);
                    };
                    let remote_page = page.clone();
                    let remote_payload = payload.clone();
                    let remote = thread::spawn(move || remote_page.try_refresh(|f, b| write(f, b, &remote_payload)));
                    let local = page.try_refresh(|f, b| write(f, b, &payload));
                    let remote = remote.join().unwrap();
                    // ORDERING: both writer threads' completions precede this observation.
                    assert_eq!(payload.load(Ordering::Relaxed), u32::from(local) + u32::from(remote));
                });
            }
        }
    };
}
witness!(loom_case, loom, crate::ring3_concurrency::loom_run);
witness!(shuttle_case, shuttle, crate::ring3_concurrency::shuttle_run);
