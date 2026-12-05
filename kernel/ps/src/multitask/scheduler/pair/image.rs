//! Owner-only paired payload; control publication is performed by the caller.
use super::{ArchitectureState, PlacementGrant, PublishedFrameView, StackPin, identity_execution};

#[derive(Clone, Copy)]
pub(super) struct PairedMember {
    pub(super) slot: usize,
    pub(super) id: u64,
    pub(super) owner_generation: u64,
    pub(super) view: PublishedFrameView,
    pub(super) arch: ArchitectureState,
    pub(super) saved_rsp: usize,
    pub(super) wait_reason: (u8, u64),
}

pub(super) struct PairImage {
    pub(super) pair_gen: u64,
    pub(super) active_idx: usize,
    pub(super) members: [Option<PairedMember>; 2],
    pub(super) partner_pin: Option<StackPin>,
    pub(super) partner_permit: Option<identity_execution::ExecutionPermit>,
    pub(super) partner_placement: Option<PlacementGrant>,
}

#[cfg(test)]
// SAFETY: under host tests, `PAIR_IMAGES` is protected by `IrqLeaf`, and
// `PlacementGrant`'s `!Send` marker only prevents migration across CPUs in real execution.
unsafe impl Send for PairImage {}

impl PairImage {
    pub(super) const fn empty() -> Self {
        Self {
            pair_gen: 0,
            active_idx: 0,
            members: [None, None],
            partner_pin: None,
            partner_permit: None,
            partner_placement: None,
        }
    }

    pub(super) fn install(
        &mut self,
        pair_gen: u64,
        members: [PairedMember; 2],
        pin: StackPin,
        permit: identity_execution::ExecutionPermit,
        placement: Option<PlacementGrant>,
    ) {
        self.pair_gen = pair_gen;
        self.active_idx = 1;
        self.members = [Some(members[0]), Some(members[1])];
        self.partner_pin = Some(pin);
        self.partner_permit = Some(permit);
        self.partner_placement = placement;
    }

    pub(super) fn switched(
        &mut self,
        active: PairedMember,
        partner: PairedMember,
        pin: StackPin,
        permit: identity_execution::ExecutionPermit,
        placement: Option<PlacementGrant>,
    ) {
        let active_idx = self.active_idx;
        let partner_idx = active_idx ^ 1;
        self.members[active_idx] = Some(active);
        self.members[partner_idx] = Some(partner);
        self.active_idx = partner_idx;
        self.partner_pin = Some(pin);
        self.partner_permit = Some(permit);
        self.partner_placement = placement;
    }

    pub(super) fn take_partner(
        &mut self,
    ) -> (
        Option<PairedMember>,
        Option<StackPin>,
        Option<identity_execution::ExecutionPermit>,
        Option<PlacementGrant>,
    ) {
        let partner = self.members[self.active_idx ^ 1].take();
        let pin = self.partner_pin.take();
        let permit = self.partner_permit.take();
        let placement = self.partner_placement.take();
        self.clear_metadata();
        (partner, pin, permit, placement)
    }

    pub(super) fn clear_metadata(&mut self) {
        self.pair_gen = 0;
        self.active_idx = 0;
        self.members = [None, None];
    }
}
