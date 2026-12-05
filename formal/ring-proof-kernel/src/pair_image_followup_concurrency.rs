//! The payload is owner-only: remote CPUs access only PairControl, never the
//! cell. One modeled owner represents masked execution on a single CPU; this
//! does not model IRQ delivery, leases, runqueue transitions, or frame hardware.
use crate::lane_lf::lv::{
    self,
    lfd_pair_control::{FLAG_WAKE_PARTNER, PairControl},
    pair_image_followup::{PairImage, PairedMember},
};
use loom::{cell::UnsafeCell, sync::Arc, thread};

struct OwnerImage(UnsafeCell<PairImage>);
// The only cell access is in the modeled owner thread.
unsafe impl Sync for OwnerImage {}

fn member(slot: usize, generation: u64) -> PairedMember {
    PairedMember {
        slot,
        id: slot as u64 + 20,
        owner_generation: generation,
        view: lv::PublishedFrameView(slot as u64 + 30),
        arch: lv::ArchitectureState(slot as u64 + 40),
        saved_rsp: slot + 50,
        wait_reason: (1, slot as u64 + 60),
    }
}

#[test]
fn pair_image_cold_publish_switch_and_remote_break() {
    crate::ring3_concurrency::loom_run(|| {
        let ctrl = Arc::new(PairControl::new());
        let image = Arc::new(OwnerImage(UnsafeCell::new(PairImage::empty())));
        let owner = {
            let ctrl = ctrl.clone();
            let image = image.clone();
            thread::spawn(move || {
                let generation = ctrl.begin_prepare().unwrap();
                ctrl.publish_partner(3, 7);
                image.0.with_mut(|ptr| unsafe {
                    (*ptr).install(
                        generation,
                        [member(3, 7), member(5, 11)],
                        lv::StackPin(3),
                        lv::identity_execution::ExecutionPermit(3),
                        Some(lv::PlacementGrant(3)),
                    )
                });
                ctrl.make_live();
                if ctrl.begin_switch() {
                    image.0.with_mut(|ptr| unsafe {
                        (*ptr).switched(
                            member(5, 13),
                            member(3, 14),
                            lv::StackPin(5),
                            lv::identity_execution::ExecutionPermit(5),
                            Some(lv::PlacementGrant(5)),
                        )
                    });
                    ctrl.end_switch(5, 13);
                }
                let flags = ctrl.begin_break().unwrap();
                let (partner, pin, permit, placement) =
                    image.0.with_mut(|ptr| unsafe { (*ptr).take_partner() });
                ctrl.vacate();
                let partner = partner.unwrap();
                assert_eq!(pin.unwrap().0, partner.slot as u64);
                assert_eq!(permit.unwrap().0, partner.slot as u64);
                assert_eq!(placement.unwrap().0, partner.slot as u64);
                assert_eq!(partner.saved_rsp, partner.slot + 50);
                assert_eq!(partner.view.0, partner.slot as u64 + 30);
                (flags, partner.slot, partner.owner_generation)
            })
        };
        let remote = {
            let ctrl = ctrl.clone();
            thread::spawn(move || ctrl.post_break_flags(3, 7, FLAG_WAKE_PARTNER))
        };
        let posted = remote.join().unwrap();
        let (flags, slot, generation) = owner.join().unwrap();
        assert_eq!(posted, flags & FLAG_WAKE_PARTNER != 0);
        if posted {
            assert_eq!((slot, generation), (3, 7));
        } else {
            assert!((slot, generation) == (3, 7) || (slot, generation) == (5, 13));
        }
    });
}
