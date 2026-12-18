extern crate alloc;
use std::sync::atomic::{AtomicUsize, Ordering};

const LINUX_EBUSY: i64 = 16;
const LINUX_EOVERFLOW: i64 = 75;
const WAITSET_MAX_OBSERVATIONS: usize = 513;
const WAITSET_PROVIDER_KERNEL: u16 = 1;
static KERNEL_OBSERVERS: AtomicUsize = AtomicUsize::new(0);
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderObservation { pub provider: u16, pub object_id: u64, pub generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitSetWaiter { pub task_id: u64, pub process_id: u64, pub observation: ProviderObservation, pub arm_nonce: u64 }
