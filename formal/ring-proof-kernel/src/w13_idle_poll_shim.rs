use crate::ProofTable;
use shuttle::sync::atomic::AtomicU64;

pub const MAX_TRACKED_CPUS: usize = 4;

#[repr(align(64))]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub struct IdlePollTable {
    pub mask: AtomicU64,
    pub budget: [CachePadded<w13_idle_poll::IdlePollState>; MAX_TRACKED_CPUS],
}

impl IdlePollTable {
    pub fn new() -> Self {
        Self {
            mask: AtomicU64::new(0),
            budget: core::array::from_fn(|_| CachePadded::new(w13_idle_poll::IdlePollState::new())),
        }
    }
}

pub static STATE: ProofTable<IdlePollTable> = ProofTable::new();
