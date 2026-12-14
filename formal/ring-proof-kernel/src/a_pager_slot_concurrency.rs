//! Source-linked `PublishedPagerVma` (kernel/ps/src/multitask/pager_vma/slot.rs):
//! the sequence publication a fault reader validates, the installer permit and
//! the fork hold. Writers are serialized by the process writer lock in
//! production, so each model has one writer thread. The drain wait bound is 2
//! spins (rule row) instead of the production wall-clock bound: a drain that
//! gives up returns `Unstable`, which every property here accepts.
macro_rules! pager_slot_model {
    ($module:ident, $variant:ident, $tool:ident, $run:path, $cell:ty) => {
        mod $module {
            use crate::lane_a_pager_slot::$variant::a_pager_slot::PublishedPagerVma;
            use crate::lane_a_pager_slot::$variant::PagerVmaError;
            use rustos_user_abi::pager::PagerVmRegionWire;
            use $tool::thread;

            /// Every payload field carries the tag, so a mixture of two
            /// publications cannot compare equal to either.
            pub(super) fn region(tag: u64) -> PagerVmRegionWire {
                let mut region = PagerVmRegionWire::default();
                region.start = 0x1000 * tag;
                region.end = 0x1000 * tag + 0x2000;
                region.object.object_type = tag as _;
                region.object.rights = tag as _;
                region.object.backing_service = tag as _;
                region.object.slot = tag as _;
                region.object.generation = tag as _;
                region.object.pager_epoch = tag as _;
                region.object.backing_generation = tag as _;
                region.object_offset = tag as _;
                region.prot = tag as _;
                region.sharing = tag as _;
                region.commit_state = tag as _;
                region.vma_generation = tag as _;
                region.process_handle = tag as _;
                region.process_generation = tag as _;
                region.mm_generation = tag as _;
                region.fault_endpoint.slot = tag as _;
                region.fault_endpoint.generation = tag as _;
                region.fault_endpoint.rights = tag as _;
                region
            }

            pub(super) fn slot_with(tag: u64) -> &'static PublishedPagerVma {
                let slot: &'static PublishedPagerVma = Box::leak(Box::new(PublishedPagerVma::empty()));
                slot.publish(Some(region(tag))).unwrap();
                slot
            }

            #[test]
            fn pager_slot_extent_prefilter_is_never_torn() {
                $run(|| {
                    let slot = slot_with(1);
                    let writer = thread::spawn(move || slot.publish(Some(region(2))).unwrap());
                    let (a, b) = (region(1), region(2));
                    if let Some(extent) = slot.stable_extent() {
                        assert!(
                            extent == (a.start, a.end) || extent == (b.start, b.end),
                            "mixed extent {extent:x?}"
                        );
                    }
                    writer.join().unwrap();
                    assert_eq!(slot.stable_extent(), Some((region(2).start, region(2).end)));
                });
            }

            #[test]
            fn pager_slot_fork_hold_readers_retry_never_see_a_hole() {
                $run(|| {
                    let slot = slot_with(1);
                    let holder = thread::spawn(move || {
                        let before = slot.begin_fork_hold(region(1)).unwrap();
                        slot.finish_fork_hold(before);
                    });
                    match slot.snapshot() {
                        Ok(Some(seen)) => assert_eq!(seen, region(1)),
                        Ok(None) => panic!("fork hold exposed an empty slot"),
                        Err(error) => assert_eq!(error, PagerVmaError::Unstable),
                    }
                    holder.join().unwrap();
                    assert_eq!(slot.snapshot(), Ok(Some(region(1))));
                });
            }

            /// Installer (exception time) against a writer that owns the leaf
            /// only after its drain succeeded.
            pub(super) fn installer_vs_writer(writer_op: fn(&'static PublishedPagerVma, &$cell)) {
                $run(move || {
                    let slot = slot_with(1);
                    let leaf: &'static $cell = Box::leak(Box::new(<$cell>::default()));
                    let writer = thread::spawn(move || writer_op(slot, leaf));
                    if let Ok(permit) = slot.try_acquire_fault_install(region(1)) {
                        leaf.touch();
                        drop(permit);
                    }
                    writer.join().unwrap();
                });
            }

            #[test]
            fn pager_slot_failed_recheck_releases_installer_before_reuse() {
                $run(|| {
                    let slot = slot_with(1);
                    let installer = thread::spawn(move || {
                        // Model a writer invalidating both snapshot attempts
                        // after the second sequence read already matched.
                        assert!(matches!(slot.try_acquire_fault_install_with_recheck(
                            region(1), || Err(PagerVmaError::Unstable),
                        ), Err(PagerVmaError::Unstable)));
                    });
                    installer.join().unwrap();
                    slot.publish(None).expect("failed recheck leaked its installer");
                    slot.publish(Some(region(2))).unwrap();
                    assert_eq!(slot.snapshot(), Ok(Some(region(2))));
                });
            }

            #[test]
            fn pager_slot_fork_hold_never_overlaps_an_installer_permit() {
                installer_vs_writer(|slot, leaf| {
                    if let Ok(before) = slot.begin_fork_hold(region(1)) {
                        leaf.touch();
                        slot.finish_fork_hold(before);
                    }
                });
            }
        }
    };
}

/// Loom: a tracked cell, so an access pair not ordered by the permit's
/// release/acquire is reported as a data race.
struct LoomLeaf(loom::cell::UnsafeCell<u64>);
impl LoomLeaf {
    fn default() -> Self {
        Self(loom::cell::UnsafeCell::new(0))
    }
    fn touch(&self) {
        self.0.with_mut(|value| unsafe { *value += 1 });
    }
}
/// Shuttle is sequentially consistent: detect overlap with a user count and a
/// yield inside the critical section.
struct ShuttleLeaf(shuttle::sync::atomic::AtomicU64);
impl ShuttleLeaf {
    fn default() -> Self {
        Self(shuttle::sync::atomic::AtomicU64::new(0))
    }
    fn touch(&self) {
        assert_eq!(self.0.fetch_add(1, shuttle::sync::atomic::Ordering::SeqCst), 0, "leaf accessed by an installer and a writer at once");
        shuttle::thread::yield_now();
        self.0.fetch_sub(1, shuttle::sync::atomic::Ordering::SeqCst);
    }
}

/// Tests whose Loom exploration is intractable: `publish` writes 21 Relaxed
/// payload fields and Loom branches on every stale value a concurrent reader
/// may load (2^21 read-from combinations per interleaving). The reader
/// protocol is proved on Loom through `stable_extent` (same sequence/fence
/// shape, two fields) and the fork-hold tests (no payload store); these run
/// the full 21-field snapshot and withdrawal under Shuttle's sequentially
/// consistent schedules.
mod shuttle_pager_slot_sc {
    use super::shuttle_pager_slot::{installer_vs_writer, region, slot_with};
    use crate::lane_a_pager_slot::sv::PagerVmaError;
    use shuttle::thread;

    #[test]
    fn pager_slot_snapshot_is_never_torn() {
        crate::ring3_concurrency::shuttle_run(|| {
            let slot = slot_with(1);
            let writer = thread::spawn(move || slot.publish(Some(region(2))).unwrap());
            match slot.snapshot() {
                Ok(Some(seen)) => assert!(seen == region(1) || seen == region(2), "mixed region {seen:?}"),
                Ok(None) => panic!("a published slot read as empty"),
                Err(error) => assert_eq!(error, PagerVmaError::Unstable),
            }
            writer.join().unwrap();
            assert_eq!(slot.snapshot(), Ok(Some(region(2))));
        });
    }

    #[test]
    fn pager_slot_withdrawal_never_overlaps_an_installer_permit() {
        installer_vs_writer(|slot, leaf| {
            if slot.publish(None).is_ok() {
                leaf.touch();
            }
        });
    }

}
pager_slot_model!(loom_pager_slot, lv, loom, crate::ring3_concurrency::loom_run, crate::a_pager_slot_concurrency::LoomLeaf);
pager_slot_model!(shuttle_pager_slot, sv, shuttle, crate::ring3_concurrency::shuttle_run, crate::a_pager_slot_concurrency::ShuttleLeaf);
