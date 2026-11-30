// Items the lane_mm2 sources reach through `super::`. Included once per variant.

// `phys/free_word_index.rs` reaches the bitmap view and geometry constants of
// `phys.rs`. The view is a mirrored copy (see the `mirror` rows of
// `mm2_free_word_index`); the index only ever loads and stores whole words.
pub const PAGE_SIZE: u64 = 4096;
pub const BITS_PER_WORD: usize = 64;
pub const DIRECT_MAP_PHYS_LIMIT: u64 = 512 * 1024 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct BitmapView {
    ptr: *const core::sync::atomic::AtomicU64,
    pub words: usize,
}

impl BitmapView {
    pub const EMPTY: Self = Self { ptr: core::ptr::null(), words: 0 };

    pub fn from_raw(ptr: *mut u64, words: usize) -> Self {
        Self { ptr: ptr.cast_const().cast::<core::sync::atomic::AtomicU64>(), words }
    }

    pub fn load_word(&self, index: usize) -> u64 {
        assert!(index < self.words, "frame bitmap word out of range");
        // SAFETY: tests hand `from_raw` live, aligned words that outlive the view.
        unsafe { &*self.ptr.add(index) }.load(core::sync::atomic::Ordering::Relaxed)
    }

    pub fn store_word(&self, index: usize, value: u64) {
        assert!(index < self.words, "frame bitmap word out of range");
        // SAFETY: as `load_word`.
        unsafe { &*self.ptr.add(index) }.store(value, core::sync::atomic::Ordering::Relaxed);
    }
}

// `frame_source/table.rs` reaches the frame-capability right bits: the real
// constants of the registered grant registry.
pub mod frame_capability {
    pub(crate) use crate::lane_mm::kv::mm_grant_registry::{
        FRAME_RIGHT_EXECUTE, FRAME_RIGHT_KNOWN, FRAME_RIGHT_READ, FRAME_RIGHT_WRITE,
    };
}

// `compat/src/pager/geometry.rs` reaches the anonymous block sizes of kernel-mm
// (mirrored constants, see the `mirror` rows of `mm2_pager_geometry`).
pub mod mm_api {
    pub mod paging {
        pub const ANON_HUGE_BYTES: u64 = 2 * 1024 * 1024;
        pub const ANON_FOLIO_BYTES: u64 = 16 * 4096;
    }
}
