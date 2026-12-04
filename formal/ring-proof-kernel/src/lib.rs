//! Kani, loom and shuttle proofs over the real Ring 3 / Ring 0 source files
//! named in `formal/ring-proofs.tsv`.
//!
//! - **Owner:** the ring-proof lane (`formal/run-ring-proofs.sh`). No production
//!   crate depends on this one.
//! - **Boundary:** `build.rs` copies each registered production file, applies
//!   only the registered mechanical rules, and this crate `#[path]`-includes
//!   the result. A proof therefore runs the shipped algorithm, not a mirror.
//! - **Forbidden:** a hand-written copy of a production state machine.
// TEST-HARNESS: the included production files export more than any one proof uses.
#![allow(dead_code, unused_imports)]

extern crate alloc;

/// Verbatim files, for Kani and for plain tests.
pub mod kani_src {
    include!(concat!(env!("OUT_DIR"), "/mods_kani_root.rs"));
}

/// The same files with `core::sync::atomic` replaced by loom's.
#[cfg(test)]
pub mod loom_src {
    include!(concat!(env!("OUT_DIR"), "/mods_loom_root.rs"));
}

/// The same files with `core::sync::atomic` replaced by shuttle's.
#[cfg(test)]
pub mod shuttle_src {
    include!(concat!(env!("OUT_DIR"), "/mods_shuttle_root.rs"));
}

/// `kernel-ipc-runtime`'s `ipc` module as far as `endpoint_priority.rs`
/// reaches through `super::`. Each item is checked against the production file
/// by a `mirror` row in the registry.
pub mod ipc {
    pub const MAX_ENDPOINT_PENDING_MESSAGES: usize = 64;
    pub const MAX_ENDPOINT_TRANSFER_HANDLES: usize = 16;
    pub const MAX_ENDPOINT_WAITERS: usize = 64;
    pub const MAX_ENDPOINT_INLINE_MESSAGE_BYTES: usize = rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum EndpointOwner {
        Task(u64),
        Process(u64),
    }

    include!(concat!(env!("OUT_DIR"), "/mods_kani_ipc.rs"));

    #[cfg(test)]
    mod ring0_ipc_concurrency {
        include!("ring0_ipc_concurrency.rs");
    }

    #[cfg(test)]
    mod ring0_ipc_exhaustive {
        include!("ring0_ipc_exhaustive.rs");
    }
}

/// `kernel-mm`'s `memory` module as far as `charge.rs` and `kmem_charge.rs`
/// reach through `super::`: `charge` is the real file (group count lowered by a
/// registered rule), `kmem_charge` reads its constants.
pub mod memory {
    include!(concat!(env!("OUT_DIR"), "/mods_kani_mm.rs"));
}

#[cfg(test)]
#[macro_use]
mod ring3_concurrency;

#[cfg(test)]
mod ring3_exhaustive;

#[cfg(kani)]
mod kani_proofs;

/// A lane is a group of sources a parallel proof effort owns: its sources use
/// `group = <lane>` in the registry, `lane_<lane>_shim.rs` supplies whatever
/// `super::` items they reach (it is included once per variant, with `tool`
/// aliasing the variant's `sync`/`hint` crate), and the lane's proofs live in
/// `lane_<lane>_{kani,concurrency,exhaustive}.rs`.
macro_rules! lane {
    ($lane:ident, $shim:literal) => {
        pub mod $lane {
            /// Verbatim files, for Kani and plain tests.
            pub mod kv {
                pub use core as tool;
                include!($shim);
                include!(concat!(env!("OUT_DIR"), "/mods_kani_", stringify!($lane), ".rs"));
            }
            #[cfg(test)]
            pub mod lv {
                pub use loom as tool;
                include!($shim);
                include!(concat!(env!("OUT_DIR"), "/mods_loom_", stringify!($lane), ".rs"));
            }
            #[cfg(test)]
            pub mod sv {
                pub use shuttle as tool;
                include!($shim);
                include!(concat!(env!("OUT_DIR"), "/mods_shuttle_", stringify!($lane), ".rs"));
            }
        }
    };
}
lane!(lane_ps, "lane_ps_shim.rs");
lane!(lane_mm, "lane_mm_shim.rs");
lane!(lane_ipc, "lane_ipc_shim.rs");
lane!(lane_r3, "lane_r3_shim.rs");

#[cfg(test)]
mod lane_ps_concurrency;
#[cfg(test)]
mod lane_ps_exhaustive;
#[cfg(kani)]
mod lane_ps_kani;
#[cfg(test)]
mod lane_mm_concurrency;
#[cfg(test)]
mod lane_mm_exhaustive;
#[cfg(kani)]
mod lane_mm_kani;
#[cfg(test)]
mod lane_ipc_concurrency;
#[cfg(test)]
mod lane_ipc_exhaustive;
#[cfg(kani)]
mod lane_ipc_kani;
#[cfg(test)]
mod lane_r3_concurrency;
#[cfg(test)]
mod lane_r3_exhaustive;
#[cfg(kani)]
mod lane_r3_kani;
lane!(lane_ps2, "lane_ps2_shim.rs");
lane!(lane_mm2, "lane_mm2_shim.rs");
lane!(lane_ipc2, "lane_ipc2_shim.rs");
lane!(lane_sb, "lane_sb_shim.rs");
lane!(lane_p1, "lane_p1_shim.rs");
lane!(lane_p2, "lane_p2_shim.rs");
lane!(lane_p3, "lane_p3_shim.rs");
lane!(lane_ui, "lane_ui_shim.rs");
#[cfg(test)]
mod lane_ui_concurrency;
#[cfg(test)]
mod lane_ps2_concurrency;
#[cfg(test)]
mod terminal_exit_handoff_concurrency;
#[cfg(test)]
mod lane_ps2_exhaustive;
#[cfg(kani)]
mod lane_ps2_kani;
#[cfg(test)]
mod lane_mm2_concurrency;
#[cfg(test)]
mod lane_mm2_exhaustive;
#[cfg(kani)]
mod lane_mm2_kani;
#[cfg(test)]
mod lane_ipc2_concurrency;
#[cfg(test)]
mod lane_ipc2_exhaustive;
#[cfg(kani)]
mod lane_ipc2_kani;
#[cfg(test)]
mod lane_sb_concurrency;
#[cfg(test)]
mod lane_sb_exhaustive;
#[cfg(kani)]
mod lane_sb_kani;
#[cfg(test)]
mod lane_p1_concurrency;
#[cfg(test)]
mod lane_p1_exhaustive;
#[cfg(kani)]
mod lane_p1_kani;
#[cfg(test)]
mod lane_p2_concurrency;
#[cfg(test)]
mod lane_p2_exhaustive;
#[cfg(kani)]
mod lane_p2_kani;
#[cfg(test)]
mod lane_p3_concurrency;
#[cfg(test)]
mod lane_p3_exhaustive;
#[cfg(kani)]
mod lane_p3_kani;
lane!(lane_lf, "lane_lf_shim.rs");
#[cfg(test)]
mod lane_lf_concurrency;

// A production singleton (`static GROUPS: [Group; N]`) cannot hold loom or shuttle
// atomics: neither tool's atomics are `const`, and a static would carry state
// from one explored execution into the next. A registered rule retargets such a
// static to a `ProofTable`; every model installs a fresh table before it spawns
// a thread and the leaked table is never reused by a later execution.
/// Model-scoped stand-in for a production `static` table.
pub struct ProofTable<T: 'static> {
    current: std::sync::Mutex<Option<&'static T>>,
    serial: std::sync::Mutex<()>,
}

impl<T: 'static> ProofTable<T> {
    pub const fn new() -> Self {
        Self { current: std::sync::Mutex::new(None), serial: std::sync::Mutex::new(()) }
    }

    /// Tests that share one table must not overlap: hold this across the model.
    pub fn exclusive(&self) -> std::sync::MutexGuard<'_, ()> {
        self.serial.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Installs the table of the execution about to run.
    pub fn install(&self, table: T) {
        let leaked: &'static T = Box::leak(Box::new(table));
        *self.current.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(leaked);
    }

    pub fn table(&self) -> &'static T {
        self.current
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .expect("a proof installs the table before it runs the protocol")
    }
}

/// Stand-in for `kernel-ps`'s `ProcessHandle` (slot index plus generation).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProofProcessHandle {
    index: usize,
    generation: u32,
}

impl ProofProcessHandle {
    pub const fn new(index: usize, generation: u32) -> Self {
        Self { index, generation }
    }
    pub const fn index(&self) -> usize {
        self.index
    }
    pub const fn generation(&self) -> u32 {
        self.generation
    }
}
#[cfg(test)]
mod lane_lf_a_concurrency;
#[cfg(test)]
mod lane_lf_b_concurrency;
#[cfg(test)]
mod lane_lf_c_concurrency;
#[cfg(test)]
mod lane_lf_d_concurrency;
#[cfg(test)]
mod lane_lf_e_concurrency;
