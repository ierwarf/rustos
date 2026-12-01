//! loom proofs of the frame-descriptor ledger (lane_lf agent c).
//!
//! The production `kernel/mm/src/memory/phys/frame_descriptor_ledger.rs` and its
//! `api`, `encoding` and `anon_run` children are compiled through the `lfc_fdl*`
//! rows (see ../../ring-proofs.d/lf_c.tsv): the static table is a `ProofTable`,
//! the charge groups are lane_lf's loom-only `charge` and `kmem_charge`, and the
//! huge run is two frames. Roots stay unbound to a charge group, so no charge
//! is consulted here; the charge paths are covered by the native `tests.rs`.
//!
//! Each model installs a fresh ledger and holds `FRAME_DESCRIPTORS.exclusive()`.
//! Every test goes through the public `api` surface, the same calls the page
//! table code makes, so the proofs run the shipped lock and CAS sequences.

#[cfg(test)]
mod loom_lfc_fdl {
    use crate::lane_lf::lv::lfc_fdl::{
        self as fdl, CowFrameKind, CowMappingRecord, DataClaim, DataLeafCensus, DataLeafRelease,
        FrameDescriptorLedger, FrameDescriptorRecord, TableClaim, FRAME_DESCRIPTORS,
    };
    use crate::ring3_concurrency::loom_run;
    use loom::thread;
    use std::vec::Vec;

    /// Frame addresses are page-aligned indexes into the descriptor array; frame
    /// zero is never a valid frame or root, so the array starts at index one.
    const ROOT_A: u64 = 0x1000;
    const ROOT_B: u64 = 0x2000;
    const ROOT_C: u64 = 0x3000;
    const FRAME: u64 = 0x4000;
    const FRAME_2: u64 = 0x5000;
    const FRAME_3: u64 = 0x6000;
    const TABLE_1: u64 = 0x4000;
    const TABLE_2: u64 = 0x5000;
    const VA_A: u64 = 0x10000;
    const VA_B: u64 = 0x20000;
    const VA_C: u64 = 0x30000;
    const PAGE: u64 = 0x1000;

    /// Installs a fresh ledger over `frames` descriptors and `records` COW
    /// mapping records, as boot does, for the model about to run. The arrays
    /// are leaked: the ProofTable keeps every installed table for the process.
    fn fresh(frames: usize, records: usize) {
        let descriptors: &'static mut [FrameDescriptorRecord] = Box::leak(
            (0..frames).map(|_| FrameDescriptorRecord::empty()).collect::<Vec<_>>().into_boxed_slice(),
        );
        let mappings: &'static mut [CowMappingRecord] = Box::leak(
            (0..records).map(|_| CowMappingRecord::empty()).collect::<Vec<_>>().into_boxed_slice(),
        );
        FRAME_DESCRIPTORS.install(FrameDescriptorLedger::empty());
        FRAME_DESCRIPTORS.table().install(
            descriptors.as_mut_ptr(),
            descriptors.len(),
            mappings.as_mut_ptr(),
            mappings.len(),
        );
    }

    fn register(roots: &[u64]) {
        for &root in roots {
            fdl::register_lazy_table_root(root);
        }
    }

    /// Asserts that `root` has no mapped and no shared leaf left.
    fn settled(root: u64) {
        assert_eq!(fdl::data_leaf_census(root), Some(DataLeafCensus::default()), "root {root:#x} kept leaves");
    }

    /// Two mappings of one anonymous shared frame end concurrently. Exactly one
    /// release returns the frame and the other only detaches its own mapping.
    /// Afterwards no mapping remains, both roots have settled their counts, and
    /// the frame is claimable again: it was returned once, not zero or twice.
    #[test]
    fn last_mapping_release_returns_the_frame_exactly_once() {
        let _serial = FRAME_DESCRIPTORS.exclusive();
        loom_run(|| {
            fresh(8, 4);
            register(&[ROOT_A, ROOT_B, ROOT_C]);
            assert_eq!(fdl::claim_data_leaf(ROOT_A, VA_A, FRAME), DataClaim::Claimed);
            fdl::publish_data_leaf(ROOT_A, VA_A, FRAME);
            let alias = fdl::prepare_shared_alias(ROOT_A, VA_A, ROOT_B, VA_B, FRAME, CowFrameKind::AnonymousFork, 0)
                .expect("the sole owner admits its first alias");
            fdl::publish_shared_alias(alias);

            let first = thread::spawn(|| fdl::release_data_leaf(ROOT_A, VA_A, FRAME));
            let second = thread::spawn(|| fdl::release_data_leaf(ROOT_B, VA_B, FRAME));
            let (first, second) = (first.join().unwrap(), second.join().unwrap());

            assert!(first.is_some() && second.is_some(), "a live mapping's release was lost: {first:?} {second:?}");
            let returned = [first, second]
                .iter()
                .filter(|outcome| **outcome == Some(DataLeafRelease::FrameReusable))
                .count();
            assert_eq!(returned, 1, "the frame is returned exactly once: {first:?} {second:?}");
            assert_eq!(fdl::release_data_leaf(ROOT_A, VA_A, FRAME), None, "a second release found a mapping");
            assert_eq!(fdl::release_data_leaf(ROOT_B, VA_B, FRAME), None, "a second release found a mapping");
            settled(ROOT_A);
            settled(ROOT_B);
            assert_eq!(fdl::claim_data_leaf(ROOT_C, VA_C, FRAME), DataClaim::Claimed, "the returned frame is claimable");
        });
    }

    /// The exclusive owner releases its mapping while another thread aliases the
    /// same frame to a new root. The alias is either refused, and then the owner's
    /// release returned the frame, or it is published, and then the release keeps
    /// the frame for the alias. The alias is never lost, and the frame is never
    /// returned while the alias still maps it.
    #[test]
    fn alias_publication_racing_the_owner_release_never_loses_the_alias() {
        let _serial = FRAME_DESCRIPTORS.exclusive();
        loom_run(|| {
            fresh(8, 4);
            register(&[ROOT_A, ROOT_C]);
            assert_eq!(fdl::claim_data_leaf(ROOT_A, VA_A, FRAME), DataClaim::Claimed);
            fdl::publish_data_leaf(ROOT_A, VA_A, FRAME);
            let alias = thread::spawn(|| {
                match fdl::prepare_shared_alias(ROOT_A, VA_A, ROOT_C, VA_C, FRAME, CowFrameKind::AnonymousFork, 0) {
                    Some(ticket) => {
                        fdl::publish_shared_alias(ticket);
                        true
                    }
                    None => false,
                }
            });
            let release = thread::spawn(|| fdl::release_data_leaf(ROOT_A, VA_A, FRAME));
            let aliased = alias.join().unwrap();
            let released = release.join().unwrap();
            if aliased {
                assert_eq!(released, Some(DataLeafRelease::FrameRetained), "the published alias keeps the frame");
                assert!(fdl::data_leaf_is_owned(ROOT_C, VA_C, FRAME), "the published alias lost its mapping");
                assert!(!fdl::data_leaf_is_owned(ROOT_A, VA_A, FRAME), "the released owner still maps the frame");
                assert_eq!(fdl::release_data_leaf(ROOT_C, VA_C, FRAME), Some(DataLeafRelease::FrameReusable));
            } else {
                assert_eq!(released, Some(DataLeafRelease::FrameReusable), "a refused alias left the frame unreturned");
                assert!(!fdl::data_leaf_is_owned(ROOT_C, VA_C, FRAME));
            }
            settled(ROOT_A);
            settled(ROOT_C);
        });
    }

    /// A sibling mapping aliases a shared frame while the other mapping is
    /// released. The sibling's alias is always admitted because its own mapping
    /// stays live, the release never returns a frame that still has two mappers,
    /// and the survivors keep the frame until the last one ends.
    #[test]
    fn sibling_alias_racing_owner_release_keeps_the_frame_live() {
        let _serial = FRAME_DESCRIPTORS.exclusive();
        loom_run(|| {
            fresh(8, 4);
            register(&[ROOT_A, ROOT_B, ROOT_C]);
            assert_eq!(fdl::claim_data_leaf(ROOT_A, VA_A, FRAME), DataClaim::Claimed);
            fdl::publish_data_leaf(ROOT_A, VA_A, FRAME);
            let alias = fdl::prepare_shared_alias(ROOT_A, VA_A, ROOT_B, VA_B, FRAME, CowFrameKind::AnonymousFork, 0)
                .expect("the sole owner admits its first alias");
            fdl::publish_shared_alias(alias);

            let sibling = thread::spawn(|| {
                match fdl::prepare_shared_alias(ROOT_B, VA_B, ROOT_C, VA_C, FRAME, CowFrameKind::AnonymousFork, 0) {
                    Some(ticket) => {
                        fdl::publish_shared_alias(ticket);
                        true
                    }
                    None => false,
                }
            });
            let release = thread::spawn(|| fdl::release_data_leaf(ROOT_A, VA_A, FRAME));
            let aliased = sibling.join().unwrap();
            let released = release.join().unwrap();
            assert!(aliased, "an alias from a live sibling mapping is always admitted");
            assert_eq!(released, Some(DataLeafRelease::FrameRetained), "two mappers remained; the frame is kept");
            assert!(!fdl::data_leaf_is_owned(ROOT_A, VA_A, FRAME));
            assert!(fdl::data_leaf_is_owned(ROOT_B, VA_B, FRAME), "the sibling lost its mapping");
            assert!(fdl::data_leaf_is_owned(ROOT_C, VA_C, FRAME), "the alias lost its mapping");
            assert_eq!(fdl::release_data_leaf(ROOT_B, VA_B, FRAME), Some(DataLeafRelease::FrameRetained));
            assert_eq!(fdl::release_data_leaf(ROOT_C, VA_C, FRAME), Some(DataLeafRelease::FrameReusable));
            settled(ROOT_A);
            settled(ROOT_B);
            settled(ROOT_C);
        });
    }

    /// Two lazy tables publish onto one root at once. Both are listed exactly
    /// once: the packed (count, head) word loses no push and duplicates none.
    #[test]
    fn concurrent_lazy_table_publications_are_all_listed() {
        let _serial = FRAME_DESCRIPTORS.exclusive();
        loom_run(|| {
            fresh(8, 4);
            register(&[ROOT_A]);
            assert_eq!(fdl::claim_lazy_table_record(ROOT_A, TABLE_1), TableClaim::Claimed);
            assert_eq!(fdl::claim_lazy_table_record(ROOT_A, TABLE_2), TableClaim::Claimed);
            let first = thread::spawn(|| fdl::publish_lazy_table_record(ROOT_A, TABLE_1));
            let second = thread::spawn(|| fdl::publish_lazy_table_record(ROOT_A, TABLE_2));
            first.join().unwrap();
            second.join().unwrap();
            assert_eq!(fdl::lazy_table_record_count(ROOT_A), 2, "a publication was lost");
            let mut popped = [
                fdl::pop_lazy_table_record(ROOT_A).expect("first published table"),
                fdl::pop_lazy_table_record(ROOT_A).expect("second published table"),
            ];
            popped.sort_unstable();
            assert_eq!(popped, [TABLE_1, TABLE_2]);
            assert_eq!(fdl::pop_lazy_table_record(ROOT_A), None);
            assert_eq!(fdl::lazy_table_record_count(ROOT_A), 0);
        });
    }

    /// Two roots race to claim one frame as a data leaf. The descriptor CAS
    /// elects exactly one owner; the loser changes nothing and the winner's
    /// publish and release return the frame exactly once.
    #[test]
    fn racing_claims_of_one_frame_elect_one_owner() {
        let _serial = FRAME_DESCRIPTORS.exclusive();
        loom_run(|| {
            fresh(8, 4);
            register(&[ROOT_A, ROOT_B]);
            let first = thread::spawn(|| fdl::claim_data_leaf(ROOT_A, VA_A, FRAME));
            let second = thread::spawn(|| fdl::claim_data_leaf(ROOT_B, VA_B, FRAME));
            let (first, second) = (first.join().unwrap(), second.join().unwrap());
            let (root, va, loser) = match (first, second) {
                (DataClaim::Claimed, DataClaim::Invalid) => (ROOT_A, VA_A, ROOT_B),
                (DataClaim::Invalid, DataClaim::Claimed) => (ROOT_B, VA_B, ROOT_A),
                other => panic!("exactly one claim must win: {other:?}"),
            };
            fdl::publish_data_leaf(root, va, FRAME);
            assert!(fdl::data_leaf_is_owned(root, va, FRAME));
            assert!(!fdl::data_leaf_is_owned(loser, if root == ROOT_A { VA_B } else { VA_A }, FRAME));
            assert_eq!(fdl::release_data_leaf(root, va, FRAME), Some(DataLeafRelease::FrameReusable));
            settled(root);
            settled(loser);
        });
    }

    /// Shared-mapping records are handed out from a lock-free free list of two.
    /// A stale pop (its head read before another thread popped and pushed the
    /// same record back) must not hand out a record that another thread still
    /// holds: the generation tag in the packed head is what rejects it. The
    /// first thread pops twice, so a stale pop that lands on the record the
    /// second thread holds is caught by the pool's own "popped record is free"
    /// assertion on that second pop.
    #[test]
    fn racing_mapping_claims_never_reuse_a_live_record() {
        let _serial = FRAME_DESCRIPTORS.exclusive();
        loom_run(|| {
            fresh(8, 2);
            let pool = FRAME_DESCRIPTORS.table();
            let first = thread::spawn(move || {
                let a = pool.claim_mapping(ROOT_A, VA_A);
                let b = pool.claim_mapping(ROOT_A, VA_B);
                (a, b)
            });
            let second = thread::spawn(move || {
                if let Some(id) = pool.claim_mapping(ROOT_B, VA_A) {
                    pool.release_mapping_record(id);
                }
            });
            let third = thread::spawn(move || pool.claim_mapping(ROOT_C, VA_A));
            let (a, b) = first.join().unwrap();
            second.join().unwrap();
            let third = third.join().unwrap();
            let mut held: Vec<u32> = [a, b, third].into_iter().flatten().collect();
            held.sort_unstable();
            assert!(held.windows(2).all(|pair| pair[0] != pair[1]), "a record was handed out twice: {held:?}");
        });
    }

    /// A two-frame huge run and a leaf claim of the run's second frame race. The
    /// run claims its frames in ascending order, so exactly one of the two wins.
    /// A losing run undoes the frame it claimed, leaving the first frame
    /// claimable, and the winner's publish and release settle exactly.
    #[test]
    fn a_huge_run_claim_racing_a_leaf_claim_is_all_or_nothing() {
        let _serial = FRAME_DESCRIPTORS.exclusive();
        loom_run(|| {
            fresh(8, 4);
            register(&[ROOT_A, ROOT_B, ROOT_C]);
            let run = thread::spawn(|| fdl::claim_data_leaf_run(ROOT_A, VA_A, FRAME, 2));
            let leaf = thread::spawn(|| fdl::claim_data_leaf(ROOT_B, VA_B, FRAME_2));
            let (run, leaf) = (run.join().unwrap(), leaf.join().unwrap());
            assert!(
                (run == DataClaim::Claimed) ^ (leaf == DataClaim::Claimed),
                "exactly one claim wins: run={run:?} leaf={leaf:?}"
            );
            if run == DataClaim::Claimed {
                fdl::publish_data_leaf_run(ROOT_A, VA_A, FRAME, 2);
                assert_eq!(fdl::release_data_leaf(ROOT_A, VA_A, FRAME), Some(DataLeafRelease::FrameReusable));
                assert_eq!(fdl::release_data_leaf(ROOT_A, VA_A + PAGE, FRAME_2), Some(DataLeafRelease::FrameReusable));
                settled(ROOT_A);
            } else {
                assert_eq!(fdl::claim_data_leaf(ROOT_C, VA_C, FRAME), DataClaim::Claimed, "the losing run left its first frame claimed");
                fdl::publish_data_leaf(ROOT_C, VA_C, FRAME);
                fdl::publish_data_leaf(ROOT_B, VA_B, FRAME_2);
                assert_eq!(fdl::release_data_leaf(ROOT_B, VA_B, FRAME_2), Some(DataLeafRelease::FrameReusable));
                assert_eq!(fdl::release_data_leaf(ROOT_C, VA_C, FRAME), Some(DataLeafRelease::FrameReusable));
                settled(ROOT_B);
                settled(ROOT_C);
            }
        });
    }
}
