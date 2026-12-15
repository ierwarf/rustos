pub const MAX_PUBLICATION_SEQUENCE: u64 = u64::MAX - 3;
#[derive(Debug, PartialEq, Eq)]
pub enum PagerVmaError { Malformed, Overlap, Pressure, Stale, Unstable, Denied }
pub mod file_refs {
    pub fn replace(_: u64, _: u64, _: &rustos_user_abi::pager::PagerVmRegionWire) {}
}
