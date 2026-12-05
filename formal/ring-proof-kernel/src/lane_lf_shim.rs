// Items the lane_lf sources reach through their parent modules. Included once
// per variant. Singletons and handles are retargeted by registered rules.

// TEST-HARNESS: the generated frame descriptor API reaches phys::irq_safe.
// Match its non-boot branch: model CPU interleaving, not local IRQ delivery.
#[allow(dead_code)]
fn irq_safe<T>(f: impl FnOnce() -> T) -> T {
    f()
}

// PairImage's opaque resources carry model identities, not real leases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedFrameView(pub u64);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchitectureState(pub u64);
#[derive(Debug, PartialEq, Eq)]
pub struct StackPin(pub u64);
#[derive(Debug, PartialEq, Eq)]
pub struct PlacementGrant(pub u64);
pub mod identity_execution {
    #[derive(Debug, PartialEq, Eq)]
    pub struct ExecutionPermit(pub u64);
}
