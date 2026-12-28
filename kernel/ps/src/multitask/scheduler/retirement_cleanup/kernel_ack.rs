// Per-row kernel revocation claim and ACK, called under the terminal leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum KernelState<E> {
    Vacant,
    Pending(E),
    Claimed(E),
    Complete,
}

impl<E: Copy + Eq> KernelState<E> {
    pub(super) fn is_claimable(&self, producer_present: bool) -> bool {
        !producer_present && matches!(self, Self::Pending(_))
    }

    pub(super) fn claim(&mut self, generation: u64, producer_present: bool) -> Option<(u64, E)> {
        if !self.is_claimable(producer_present) { return None; }
        let Self::Pending(effects) = *self else { return None; };
        *self = Self::Claimed(effects);
        Some((generation, effects))
    }

    pub(super) fn complete(&mut self, current_generation: u64, generation: u64, effects: E) -> bool {
        if current_generation != generation || *self != Self::Claimed(effects) { return false; }
        *self = Self::Complete;
        true
    }
}
