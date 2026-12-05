// Identity admission for a cache file with outstanding dirty pages.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct DirtyIdentity {
    pub generation: u64,
    pub dvm_generation: u64,
    pub proof_serial: u64,
}

pub(super) fn dirty_identity_allows_rebind(
    existing: DirtyIdentity,
    requested: DirtyIdentity,
    slots_match: bool,
) -> bool {
    existing == requested && slots_match && existing.proof_serial != 0
}
