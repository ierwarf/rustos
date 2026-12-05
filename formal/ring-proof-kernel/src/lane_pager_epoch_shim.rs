use tool::sync::atomic::AtomicU64;
pub use crate::ProofProcessHandle as ProcessHandle;
const MAX_PUBLICATION_SEQUENCE: u64 = u64::MAX - 3;
#[derive(Debug, PartialEq, Eq)]
pub enum PagerVmaError { Stale, Pressure, Unstable }
pub struct AtomicDir<T>(pub T);
impl AtomicDir<AtomicU64> {
    pub fn get(&self, index: usize) -> Option<&AtomicU64> {
        (index == 0).then_some(&self.0)
    }
    pub fn ensure(&self, index: usize, _: impl FnOnce() -> AtomicU64) -> bool { index == 0 }
}
