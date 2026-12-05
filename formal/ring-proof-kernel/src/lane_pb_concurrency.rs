//! Real policy publication/read transitions; one writer and one IRQ-style reader.
macro_rules! policy_tests {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_pb::$variant::pb_pager_policy::{default_policy, PublishedAnonymousPolicy};
            use $tool::sync::Arc;
            use $tool::thread;

            #[test]
            fn pager_policy_fault_snapshot_is_not_torn() {
                $run(|| {
                    let slot = Arc::new(PublishedAnonymousPolicy::empty());
                    let mut first = default_policy();
                    first.fault_run_pages = 4;
                    first.huge_page_enabled = 0;
                    let mut second = first;
                    second.fault_run_pages = 1;
                    second.huge_page_enabled = 1;
                    assert!(slot.publish(first));
                    assert_eq!(slot.read(), Ok(Some(first)));
                    let writer_slot = slot.clone();
                    let writer = thread::spawn(move || assert!(writer_slot.publish(second)));
                    if let Ok(Some(observed)) = slot.read_fault() {
                        assert!(
                            (observed.fault_run_pages == 4 && observed.huge_page_enabled == 0)
                            || (observed.fault_run_pages == 1 && observed.huge_page_enabled == 1),
                            "mixed policy snapshot: {:?}", observed
                        );
                    }
                    writer.join().unwrap();
                    assert_eq!(slot.read(), Ok(Some(second)));
                });
            }

            #[test]
            fn pager_policy_full_snapshot_is_not_torn() {
                $run(|| {
                    let slot = Arc::new(PublishedAnonymousPolicy::empty());
                    let mut first = default_policy();
                    first.fault_run_pages = 4;
                    first.process_vma_ceiling = 1024;
                    first.demand_enabled = 0;
                    first.huge_page_enabled = 0;
                    first.wired_services.fill(0);
                    first.wired_services[0] = 1;
                    let mut second = first;
                    second.fault_run_pages = 1;
                    second.process_vma_ceiling = 2048;
                    second.demand_enabled = 1;
                    second.huge_page_enabled = 1;
                    second.wired_services[0] = 2;
                    assert!(slot.publish(first));
                    let writer_slot = slot.clone();
                    let writer = thread::spawn(move || assert!(writer_slot.publish(second)));
                    match slot.read() {
                        Ok(Some(policy)) => assert!(policy == first || policy == second),
                        Err(()) => {} // Bounded retry budget exhausted during replacement.
                        Ok(None) => panic!("an already published policy disappeared"),
                    }
                    writer.join().unwrap();
                    assert_eq!(slot.read(), Ok(Some(second)));
                });
            }
        }
    };
}
policy_tests!(loom_policy, lv, loom, crate::ring3_concurrency::loom_run);
policy_tests!(shuttle_policy, sv, shuttle, crate::ring3_concurrency::shuttle_run);
