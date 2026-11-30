//! The one `kernel_mm` item `endpoint_priority.rs` calls, as a counter the
//! proofs can read. Every other `kernel_mm` item is out of that file's reach.
#![no_std]

pub mod api {
    pub mod kmem_charge {
        use core::sync::atomic::{AtomicU64, Ordering};

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Class {
            IpcEndpoint,
        }

        pub static REFUNDED_BYTES: AtomicU64 = AtomicU64::new(0);

        pub fn uncharge(_class: Class, _group: usize, bytes: u64) {
            REFUNDED_BYTES.fetch_add(bytes, Ordering::Relaxed);
        }
    }
}
