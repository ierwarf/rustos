//! Kani harnesses for `libs/storage-core/src/file_io.rs`, the read-map range
//! arithmetic every FAT file read and executable snapshot goes through.
//! The map is built from untrusted filesystem layout (cluster chains), so its
//! offset/length arithmetic must hold for every `u64`, not just small files.
//! (The range-push arithmetic is checked exhaustively in
//! `svc_registry_exhaustive.rs`: `Vec` growth made a Kani harness intractable,
//! CBMC exceeded 25 GB.)
use crate::lane_r3::kv::svc_storage_file_io::{FileIdentity, FileReadMap};

/// A zero volume, object or generation never names a file.
#[kani::proof]
fn read_map_refuses_a_zero_identity() {
    let identity = FileIdentity { volume: kani::any(), object: kani::any(), generation: kani::any() };
    let result = FileReadMap::new(identity, kani::any(), kani::any(), 0);
    let zero = identity.volume == 0 || identity.object == 0 || identity.generation == 0;
    assert!(result.is_err() == zero);
    kani::cover!(zero);
    kani::cover!(!zero);
}
