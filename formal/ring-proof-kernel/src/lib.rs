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
// The Loom/Shuttle DVM waiter lane retains the production fallible Box allocation.
#![cfg_attr(test, feature(allocator_api))]
// Kani's pinned toolchain predates stabilization of MaybeUninit slice helpers used by dirty_cache.rs.
#![cfg_attr(kani, feature(maybe_uninit_slice, maybe_uninit_write_slice))]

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
    pub const KERNEL_NOTIFY_MAX_WAITERS: usize = 4;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum EndpointOwner {
        Task(u64),
        Process(u64),
        KernelNotify { process_id: u64 },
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
mod lane_service_queue_wait_concurrency;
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

#[cfg(test)]
lane!(lane_dvm, "lane_dvm_shim.rs");
#[cfg(test)]
lane!(lane_dvm_network_tx, "lane_dvm_network_tx_shim.rs");
lane!(lane_cp, "lane_cp_shim.rs");
#[cfg(test)]
lane!(lane_device_buffer_custody, "device_buffer_custody_shim.rs");
#[cfg(test)]
lane!(lane_gpu_pool_lease, "gpu_pool_lease_shim.rs");
lane!(lane_hal_cpu, "lane_hal_cpu_shim.rs");
#[cfg(kani)]
mod d_policy_kani;
lane!(lane_hal_sync, "lane_hal_sync_shim.rs");
lane!(lane_io_wait, "lane_io_wait_shim.rs");
lane!(lane_net_storage, "lane_net_storage_shim.rs");
lane!(lane_pb, "lane_pb_shim.rs");
lane!(lane_pager_epoch, "lane_pager_epoch_shim.rs");
lane!(lane_runtime_wake, "lane_runtime_wake_shim.rs");
lane!(lane_vfs_sessions_audit, "lane_vfs_sessions_audit_shim.rs");
lane!(lane_ps_retry_reply, "lane_ps_retry_reply_shim.rs");
lane!(lane_waitset, "lane_waitset_shim.rs");

#[cfg(test)]
mod lane_simd {
    pub mod lv {
        pub use loom::cell::UnsafeCell;
        #[derive(Clone, Copy)]
        pub struct SimdState(pub u64);
        impl SimdState {
            pub fn new() -> Self {
                Self(0)
            }
        }
        pub fn compiler_barrier() {
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        include!(concat!(env!("OUT_DIR"), "/mods_loom_lane_simd.rs"));
    }
}

// Keep the mailbox source intact while substituting the scheduler's mutex.
pub mod lane_lifecycle_svc {
    pub mod kv {
        pub use spin::Mutex;
        include!(concat!(env!("OUT_DIR"), "/mods_kani_lane_lifecycle_svc.rs"));
    }
    macro_rules! model_variant {
        ($name:ident, $tool:ident, $mods:literal) => {
            #[cfg(test)]
            pub mod $name {
                pub struct Mutex<T>($tool::sync::Mutex<T>);
                impl<T> Mutex<T> {
                    pub fn new(value: T) -> Self {
                        Self($tool::sync::Mutex::new(value))
                    }
                    pub fn lock(&self) -> $tool::sync::MutexGuard<'_, T> {
                        self.0.lock().unwrap()
                    }
                }
                include!(concat!(env!("OUT_DIR"), $mods));
            }
        };
    }
    model_variant!(lv, loom, "/mods_loom_lane_lifecycle_svc.rs");
    model_variant!(sv, shuttle, "/mods_shuttle_lane_lifecycle_svc.rs");
}

#[cfg(test)]
mod affinity_audit_concurrency;
#[cfg(test)]
mod display_waiters_concurrency;
#[cfg(test)]
mod execution_custody_concurrency;
#[cfg(test)]
mod execution_bank_transfer_concurrency;
#[cfg(test)]
mod lane_dvm_concurrency;
#[cfg(test)]
mod lane_hal_sync_concurrency;
#[cfg(test)]
mod lane_lifecycle_svc_concurrency;
#[cfg(test)]
mod lane_net_storage_concurrency;
#[cfg(test)]
mod lane_pb_concurrency;
#[cfg(test)]
mod lane_sched_identity_concurrency;
#[cfg(test)]
mod lane_sched_policy_concurrency;
#[cfg(test)]
mod lane_ui_snapshot_concurrency;
#[cfg(test)]
mod lane_vfs_concurrency;
#[cfg(test)]
mod mm_alloc_concurrency;
#[cfg(test)]
mod runtime_lifetime_concurrency;
#[cfg(test)]
mod sched_switch_concurrency;
#[cfg(test)]
mod sched_wake_concurrency;
#[cfg(test)]
mod lane_cp_concurrency;
#[cfg(test)]
mod lane_io_wait_concurrency;
#[cfg(test)]
mod lane_ps_retry_reply_concurrency;
#[cfg(test)]
mod lane_simd_concurrency;
#[cfg(test)]
mod pair_image_followup_concurrency;
#[cfg(test)]
mod vfs_bulk_lifetime_concurrency;
#[cfg(test)]
mod snapshot_handoff_concurrency;
#[cfg(test)]
mod lane_waitset_audit_concurrency;
#[cfg(test)]
mod b_waitset_epoch_concurrency;
#[cfg(test)]
mod netd_immediate_concurrency;
#[cfg(test)]
mod netd_socket_options_concurrency;
#[cfg(test)]
mod lane_hal_cpu_concurrency;
#[cfg(test)]
mod lane_pager_epoch_concurrency;
#[cfg(test)]
mod lane_runtime_wake_concurrency;
#[cfg(test)]
mod lane_vfs_sessions_audit_concurrency;
#[cfg(test)]
mod retirement_ack_concurrency;
#[cfg(test)]
mod heartbeat_start_concurrency;
#[cfg(test)]
mod device_buffer_custody_concurrency;
#[cfg(test)]
mod gpu_pool_lease_concurrency;
#[cfg(test)]
mod dvm_network_tx_concurrency;
#[cfg(test)]
mod allocator_upper_concurrency;
#[cfg(test)]
mod lane_pager_grant_claim_concurrency;

#[cfg(test)]
mod lane_wake_retry_audit {
    pub mod lv {
        pub(crate) use crate::lane_ps2::lv::{
            Leaf, ps2_irq_pool_cell::{SlabPool, SlabQueue},
            ps2_ownership::{RunOwnerState, RunOwnerWord, WakeWaitCustody},
        };
        include!(concat!(env!("OUT_DIR"), "/mods_loom_lane_wake_retry_audit.rs"));
    }
    pub mod sv {
        pub(crate) use crate::lane_ps::sv::ps_irq_pool::{SlabPool, SlabQueue};
        pub(crate) use crate::lane_ps2::sv::{
            Leaf, ps2_ownership::{RunOwnerState, RunOwnerWord, WakeWaitCustody},
        };
        include!(concat!(env!("OUT_DIR"), "/mods_shuttle_lane_wake_retry_audit.rs"));
    }
}
#[cfg(test)]
mod wake_retry_queue_audit_concurrency;
#[cfg(test)]
mod remote_mailbox_concurrency;
#[cfg(test)]
mod win32_apc_concurrency;
#[cfg(test)]
mod kuser_publication_concurrency;
#[cfg(test)]
mod process_identity_word_concurrency;
#[cfg(test)]
mod runtimed_exit_custody_concurrency;
#[cfg(test)]
mod dvm_input_mapping_concurrency;
#[cfg(test)]
mod dvm_display_gpu_slot_concurrency;
#[cfg(test)]
mod dvm_display_gui_slot_concurrency;
#[cfg(kani)]
mod dvm_cursor_kani;
#[cfg(test)]
mod gui_display_mode_concurrency;
#[cfg(test)]
mod syscalld_file_map_concurrency;
#[cfg(test)]
mod turn_park_audit_concurrency;
#[cfg(test)]
mod turn_park_shuttle_audit_concurrency;
#[cfg(test)]
mod netd_local_poll_batch_concurrency;
#[cfg(test)]
mod provider_billing_concurrency;
#[cfg(test)]
mod execution_interval_concurrency;

#[cfg(test)]
mod process_cpu_time_concurrency;

#[cfg(test)]
pub mod lane_initd_custody {
    pub mod lv {
        pub struct Mutex<T>(loom::sync::Mutex<loom::cell::UnsafeCell<T>>);
        pub struct Guard<'a, T> {
            ptr: loom::cell::MutPtr<T>,
            _guard: loom::sync::MutexGuard<'a, loom::cell::UnsafeCell<T>>,
        }
        impl<T> Mutex<T> {
            pub fn new(value: T) -> Self {
                Self(loom::sync::Mutex::new(loom::cell::UnsafeCell::new(value)))
            }
            pub fn lock(&self) -> Result<Guard<'_, T>, ()> {
                let guard = self.0.lock().unwrap();
                let ptr = guard.get_mut();
                Ok(Guard { ptr, _guard: guard })
            }
        }
        // The model mutex excludes other guards; the tracked pointer is
        // dropped before its mutex guard.
        impl<T> std::ops::Deref for Guard<'_, T> {
            type Target = T;
            fn deref(&self) -> &T { unsafe { self.ptr.deref() } }
        }
        impl<T> std::ops::DerefMut for Guard<'_, T> {
            fn deref_mut(&mut self) -> &mut T { unsafe { self.ptr.deref() } }
        }
        pub fn boot_line(_: &str) {}
        pub fn last_errno() -> i32 { 0 }
        include!(concat!(env!("OUT_DIR"), "/mods_loom_lane_initd_custody.rs"));
    }
    pub mod sv {
        pub use shuttle::sync::Mutex;
        pub fn boot_line(_: &str) {}
        pub fn last_errno() -> i32 { 0 }
        include!(concat!(env!("OUT_DIR"), "/mods_shuttle_lane_initd_custody.rs"));
    }
}
#[cfg(test)]
mod initd_custody_concurrency;
#[cfg(test)]
mod resident_custody_audit_concurrency;
#[cfg(test)]
mod resident_ack_concurrency;
#[cfg(test)]
mod pager_completion_custody_concurrency;
#[cfg(test)]
mod dvm_block_ticket_concurrency;
#[cfg(test)]
mod dvm_doorbell_concurrency;
#[cfg(test)]
mod dvm_gpu_rpc_concurrency;
#[cfg(test)]
mod phys_refill_concurrency;
#[cfg(test)]
mod phys_cache_custody_concurrency;
#[cfg(test)]
mod cow_mapping_growth_concurrency;
#[cfg(test)]
mod vfs_dirty_identity_concurrency;
lane!(lane_win32_stop, "lane_win32_stop_shim.rs");
#[cfg(kani)]
mod lane_win32_stop_kani;
#[cfg(test)]
mod lane_win32_stop_concurrency;
#[cfg(test)]
mod winsrv_publication_concurrency;
// Stream A: Ring0 process/scheduler lock-free state (formal/ring-proofs.d/a_*.tsv).
lane!(lane_a_pager_slot, "a_pager_slot_shim.rs");
#[cfg(test)]
mod a_pager_slot_concurrency;
#[cfg(kani)]
mod a_pager_slot_kani;
#[cfg(test)]
lane!(lane_a_handoff, "a_handoff_shim.rs");
#[cfg(test)]
mod a_handoff_exhaustive;
// Stream B: Ring0 memory/IPC/compat/io-manager witnesses (formal/ring-proofs.d/b_*.tsv).
lane!(lane_b_pager, "b_pager_shim.rs");
#[cfg(test)]
mod b_pager_shortage_concurrency;
lane!(lane_b_mmio, "b_mmio_shim.rs");
#[cfg(kani)]
mod b_mmio_kani;
// Stream C: Ring3 named-service witnesses (formal/ring-proofs.d/c_*.tsv).
#[cfg(test)]
mod c_storaged_concurrency;
#[cfg(test)]
mod c_runtimed_concurrency;
#[cfg(test)]
mod c_uiserver_concurrency;
#[cfg(test)]
mod dvm_gpu_watchdog_concurrency;
#[cfg(test)]
mod pager_file_denial_concurrency;
#[cfg(test)]
mod pagerd_worker_gate_concurrency;
lane!(lane_lockdep_graph, "lockdep_graph_shim.rs");
#[cfg(test)]
mod lockdep_graph_concurrency;
#[cfg(kani)]
mod lockdep_graph_kani;
#[cfg(test)]
mod ps_task_hint_way_concurrency;
#[cfg(test)]
mod ps_irq_deferred_ipi_concurrency;
#[cfg(test)]
mod ps_reaper_retired_map_concurrency;
#[cfg(test)]
mod compat_posix_lock_pids_concurrency;
#[cfg(test)]
mod compat_service_publication_concurrency;
#[cfg(test)]
mod compat_read_proof_live_concurrency;
#[cfg(test)]
mod compat_pager_control_request_concurrency;
#[cfg(test)]
mod compat_region_admission_concurrency;
#[cfg(test)]
mod svc_pipeline_concurrency;
#[cfg(test)]
mod svc_stage_slot_concurrency;
#[cfg(kani)]
mod svc_stage_slot_kani;
#[cfg(kani)]
mod svc_file_io_kani;
#[cfg(kani)]
mod svc_stream_cursor_kani;
#[cfg(test)]
mod svc_registry_exhaustive;

lane!(lane_mmstk, "lane_mmstk_shim.rs");
#[cfg(test)]
mod lane_mmstk_concurrency;
#[cfg(test)]
mod lane_mmstk_exhaustive;
#[cfg(kani)]
mod lane_mmstk_kani;
#[cfg(kani)]
mod kload_kani;
// kfs group: filesystem/socket/wire sequential-logic Kani proofs (formal/ring-proofs.d/kfs_*.tsv).
#[cfg(kani)]
mod kfs_kani;
#[cfg(kani)]
mod kfs_va_kani;
#[cfg(kani)]
mod kfs_tmpfs_kani;
#[cfg(kani)]
mod kfs_afd_kani;
#[cfg(test)]
mod ps_slot_census_concurrency;
#[cfg(test)]
mod hal_local_apic_concurrency;
#[cfg(test)]
mod hal_pvclock_seqlock_concurrency;
// w3_dvm
lane!(lane_w3_dvm_gpu, "w3_dvm_gpu_shim.rs");
#[cfg(test)]
mod w3_dvm_app_buffer_concurrency;
#[cfg(kani)]
mod w3_dvm_app_buffer_kani;
#[cfg(test)]
mod w3_dvm_install_gate_concurrency;
#[cfg(kani)]
mod w3_dvm_gpu_kani;
#[cfg(kani)]
mod w3_dvm_device_display_kani;

// w3_hal
#[cfg(test)]
mod w3_hal_clock_concurrency;
#[cfg(kani)]
mod w3_hal_clock_kani;
#[cfg(test)]
mod w3_hal_simd_concurrency;
#[cfg(kani)]
mod w3_hal_simd_kani;
#[cfg(test)]
mod w3_hal_address_concurrency;
#[cfg(kani)]
mod w3_hal_address_kani;
#[cfg(test)]
mod w3_hal_site_census_concurrency;
#[cfg(kani)]
mod w3_hal_site_census_kani;
#[cfg(kani)]
mod w3_hal_multiboot2_kani;

// w3_kern
#[cfg(test)]
pub mod w3_kern_cache {
    pub mod lv {
        pub use loom as tool;
        include!("w3_kern_cache_shim.rs");
        include!(concat!(env!("OUT_DIR"), "/mods_loom_w3_kern_cache.rs"));
    }
    pub mod sv {
        pub use shuttle as tool;
        include!("w3_kern_cache_shim.rs");
        include!(concat!(env!("OUT_DIR"), "/mods_shuttle_w3_kern_cache.rs"));
    }
}
#[cfg(test)]
mod w3_kern_cache_concurrency;
#[cfg(kani)]
mod w3_kern_cache_kani;
#[cfg(test)]
mod w3_kern_scheduling_context_concurrency;
#[cfg(kani)]
mod w3_kern_scheduling_context_kani;
#[cfg(test)]
pub mod w3_kern_pending {
    pub mod lv {
        pub use loom::cell::UnsafeCell as TrackedCell;
        include!(concat!(env!("OUT_DIR"), "/mods_loom_w3_kern_pending.rs"));
    }
    pub mod sv {
        pub struct TrackedCell<T>(core::cell::UnsafeCell<T>);
        impl<T> TrackedCell<T> {
            pub fn new(v: T) -> Self { Self(core::cell::UnsafeCell::new(v)) }
            pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R { f(self.0.get()) }
        }
        include!(concat!(env!("OUT_DIR"), "/mods_shuttle_w3_kern_pending.rs"));
    }
}
#[cfg(test)]
mod w3_kern_pending_slot_concurrency;
#[cfg(test)]
mod w3_kern_file_refs_concurrency;
#[cfg(kani)]
mod w3_kern_file_refs_kani;
#[cfg(kani)]
mod w3_kern_exec_sync_kani;
#[cfg(test)]
mod w3_arithmetic_exhaustive;
// w3_svc
#[cfg(test)]
mod w3_svc_display_policy_concurrency;
#[cfg(test)]
mod w3_svc_slow_lane_concurrency;
#[cfg(test)]
mod w3_svc_admission_concurrency;
#[cfg(test)]
mod w3_svc_volume_watch_concurrency;
#[cfg(kani)]
mod w3_svc_shared_frames_kani;
#[cfg(kani)]
mod w3_svc_civil_date_kani;
#[cfg(kani)]
mod w3_svc_canvas_geometry_kani;
#[cfg(kani)]
mod w3_svc_pe_runtime_kani;

// w13: Wave 13 concurrency proofs (formal/ring-proofs.d/w13_concurrency.tsv).
#[cfg(test)]
pub mod w13_idle_poll {
    pub mod sv {
        include!("w13_idle_poll_shim.rs");
        include!(concat!(env!("OUT_DIR"), "/mods_shuttle_w13_idle_poll.rs"));
    }
}
#[cfg(test)]
pub mod w13_vfs_attr {
    pub mod sv {
        include!("w13_vfs_attr_shim.rs");
        include!(concat!(env!("OUT_DIR"), "/mods_shuttle_w13_vfs_attr.rs"));
    }
}
#[cfg(test)]
mod w13_concurrency;

// w13_kani: Wave 13 Kani proofs (formal/ring-proofs.d/w13_kani.tsv).
#[cfg(kani)]
pub mod w13_kani_src {
    include!(concat!(env!("OUT_DIR"), "/mods_kani_w13_kani.rs"));
}
#[cfg(kani)]
pub mod w13_kani_vfs_attr {
    pub mod kv {
        include!("w13_kani_vfs_attr_shim.rs");
        include!(concat!(env!("OUT_DIR"), "/mods_kani_w13_kani_vfs_attr.rs"));
    }
}
#[cfg(kani)]
pub mod w13_kani_symlink {
    pub mod kv {
        include!("w13_kani_symlink_shim.rs");
        include!(concat!(env!("OUT_DIR"), "/mods_kani_w13_kani_symlink.rs"));
    }
}
#[cfg(kani)]
mod w13_kani;
