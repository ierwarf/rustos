//! Actual CPU execution-bank role transfers. The codec owns the opaque permit's
//! park/reconstruct contract; only the IRQ-excluded CPU may move bank words.
use super::units;
use core::sync::atomic::{AtomicUsize, Ordering};

pub(super) trait PermitCodec {
    type Permit;
    fn slot(permit: &Self::Permit) -> usize;
    fn park(permit: Self::Permit) -> usize;
    fn take(&self, encoded: usize) -> Option<Self::Permit>;
}

pub(super) struct Banks<C: PermitCodec> {
    pub(super) prepared: AtomicUsize,
    pub(super) current: AtomicUsize,
    pub(super) outgoing: AtomicUsize,
    codec: C,
}
impl<C: PermitCodec> Banks<C> {
    pub(super) const fn new(codec: C) -> Self {
        Self {
            prepared: AtomicUsize::new(0),
            current: AtomicUsize::new(0),
            outgoing: AtomicUsize::new(0),
            codec,
        }
    }
    // Only the IRQ-excluded owning CPU moves a permit between its own cells, so a
    // move is a load and a store, not a locked exchange; remote readers observe
    // membership with Acquire loads and the switch publication ends in a fence.
    pub(super) fn put(&self, cell: &AtomicUsize, pin: C::Permit) -> Option<C::Permit> {
        self.codec.take(units::bank_put(cell, C::park(pin)))
    }
    pub(super) fn take(&self, cell: &AtomicUsize) -> Option<C::Permit> {
        self.codec.take(units::bank_take(cell))
    }
    pub(super) fn initialize(&self, pin: C::Permit) {
        assert_eq!(self.current.load(Ordering::Acquire), 0);
        assert_eq!(self.prepared.load(Ordering::Acquire), 0);
        assert_eq!(self.outgoing.load(Ordering::Acquire), 0);
        assert!(self.put(&self.current, pin).is_none());
    }
    pub(super) fn publish(&self, from: usize, to: usize) {
        let incoming = self.take(&self.prepared);
        #[cfg(test)]
        if incoming.is_none() && self.current.load(Ordering::Acquire) == 0 {
            return;
        }
        assert_eq!(
            self.current.load(Ordering::Acquire),
            from + 1,
            "CPU execution lost original Current permit"
        );
        assert_eq!(
            self.outgoing.load(Ordering::Acquire),
            0,
            "execution transition overlaps prior RSP"
        );
        if from == to && incoming.is_none() {
            return;
        }
        let Some(incoming) = incoming else {
            panic!("current_identity::execution::bank_transfer: CPU return lacks captured execution admission");
        };
        assert_eq!(
            C::slot(&incoming),
            to,
            "CPU return spends foreign execution permit"
        );
        if from != to {
            let Some(outgoing) = self.take(&self.current) else {
                panic!("current_identity::execution::bank_transfer: current slot vanished during transfer ({from} -> {to})");
            };
            assert!(self.put(&self.outgoing, outgoing).is_none());
        }
        drop(self.put(&self.current, incoming));
    }
    #[cfg(test)]
    pub(super) fn commit(&self) {
        drop(self.take(&self.outgoing));
    }
}
