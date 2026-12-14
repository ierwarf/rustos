// Items the stream-B pager sources reach through `super::`. Included once per variant.

// `compat/src/pager/geometry.rs` reaches the anonymous block sizes of kernel-mm
// (mirrored constants, see the `mirror` rows of `b_pager_geometry`).
pub mod mm_api {
    pub mod paging {
        pub const ANON_HUGE_BYTES: u64 = 2 * 1024 * 1024;
        pub const ANON_FOLIO_BYTES: u64 = 16 * 4096;
    }
}
