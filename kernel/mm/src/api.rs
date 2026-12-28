//! Public ring0 memory-substrate API.
//!
//! - **Owner:** `kernel-mm`; other kernel crates use this module rather than
//!   private paging/frame implementations.
//! - **Boundary:** Every exported range, mapping, user-copy backing, and MMIO
//!   operation preserves the private implementation's complete admission.
//! - **Lifecycle:** APIs make reservation, publication, protection, unmap, and
//!   reclaim ownership explicit.
//! - **Concurrency:** Callers must satisfy the documented process/IRQ/lock
//!   context; this facade adds no hidden blocking.
//! - **Failure:** Fallible operations return without partial publication.
//! - **Forbidden:** No raw guest pointer, policy decision, or cross-crate
//!   private-module reach-through.
//! - **Evidence:** `memory-map`, `kernel-memory-protection`,
//!   `physical-frame-lifecycle`, and `user-memory-access`.
use boot_protocol::BootInfo;
use core::alloc::Layout;
use x86_64::PhysAddr;

pub mod alloc {
    use super::Layout;

    pub use crate::memory::heap::KernelAllocator;

    pub fn init_heap() {
        crate::memory::heap::init_heap();
    }

    pub fn handle_alloc_error(layout: Layout) -> ! {
        crate::memory::heap::handle_alloc_error(layout)
    }
}

pub mod heap {
    pub use crate::memory::heap::*;
}

pub mod address_space {
    pub use crate::memory::address_space::{
        ActivationPin, ExecMemoryPolicy, ExecutionPin, RetirementOwner, UserTranslationMemo, ValidatedUserWrite,
        drain_retired_address_spaces,
    };
    pub use crate::memory::paging::{ProcessAddressSpace, current_user_leaf_is_eof_guard};
    pub use x86_64::structures::paging::PageTableFlags;

    pub fn debug_direct_map_flags_for_addr(addr: u64) -> Option<PageTableFlags> {
        crate::memory::kernel_vm::debug_direct_map_flags_for_addr(addr)
    }
}

pub mod boot {
    use super::BootInfo;

    pub fn capture_boot_cpu_cache_attributes() -> bool {
        crate::memory::kernel_vm::capture_boot_cpu_cache_attributes()
    }

    pub fn init_paging(boot_info_ptr: *const BootInfo) {
        crate::memory::paging::init(boot_info_ptr);
    }

    pub fn initialize_application_processor_cache_attributes() -> bool {
        crate::memory::kernel_vm::initialize_application_processor_cache_attributes()
    }

    pub fn init_phys(boot_info_ptr: *const BootInfo) {
        crate::memory::phys::init(boot_info_ptr);
    }

    pub fn paging_smoke_test() {
        crate::memory::paging::smoke_test();
    }
}

pub mod paging {
    pub use crate::memory::address_space::{
        GUARD_USER_LEAF, USER_INACCESSIBLE_LEAF, current_user_leaf_flags_at,
        try_clear_current_guard_leaf_at,
    };
    pub use crate::memory::paging::*;
}

pub mod frame_capability {
    pub use crate::memory::frame_capability::{
        FrameGrantBinding, FrameGrantError, MAX_PAGER_FRAME_GRANTS, PagerFaultRefillPass,
        MAX_PREALLOCATED_PAGER_FAULT_FRAMES, allocate_zeroed_frame, allocate_zeroed_frames_batch,
        cancel_frame_grant, pager_fault_frame_refill_requested, pager_fault_reserve_depth,
        preallocate_pager_fault_frames, replenish_pager_fault_frames,
        reserve_preallocated_zeroed_frame_grant, return_pager_fault_frame,
        service_pager_fault_frame_refill, take_frame_grant, take_pager_fault_frame,
    };
}

/// Immutable externally supplied page custody; caller authenticates the exact
/// provider owner and object identity. No I/O or replacement policy lives here.
pub mod frame_source {
    pub use crate::memory::frame_source::{
        FrameSourceError, FrameSourceKey, FrameSourceOwner, FrameSourcePin,
        MAX_FRAME_SOURCES, pin_frame_source, reclaim_frame_sources, retire_frame_source,
        retire_frame_sources_for_owner, supply_frame_source, supply_frame_source_owned,
    };
}

/// Hierarchical resident-page charge groups (see `memory::charge`).
pub mod charge {
    pub use crate::memory::charge::*;
}

/// Hierarchical kernel-object byte charge groups (see `memory::kmem_charge`).
pub mod kmem_charge {
    pub use crate::memory::kmem_charge::*;
}

pub mod phys {
    pub use crate::memory::phys::*;

    use super::PhysAddr;

    pub fn usable_bytes() -> u64 {
        crate::memory::phys::usable_bytes()
    }

    pub fn free_bytes() -> u64 {
        crate::memory::phys::free_bytes()
    }

    pub fn alloc_frame() -> Option<PhysAddr> {
        crate::memory::phys::alloc_frame()
    }

    pub fn free_frame(phys: PhysAddr) {
        crate::memory::phys::free_frame(phys);
    }

    pub fn free_frames_batch(frames: &[PhysAddr]) {
        crate::memory::phys::free_frames_batch(frames);
    }

    pub fn try_pop_zeroed_frame() -> Option<PhysAddr> {
        crate::memory::phys::try_pop_zeroed_frame()
    }

    pub fn try_pop_zeroed_frames_batch(out: &mut [PhysAddr]) -> usize {
        crate::memory::phys::try_pop_zeroed_frames_batch(out)
    }

    pub fn zero_pool_scrub_step(max_frames: usize) -> usize {
        crate::memory::phys::zero_pool_scrub_step(max_frames)
    }

    pub fn drain_zero_pool() -> usize {
        crate::memory::phys::drain_zero_pool()
    }

    pub fn zero_pool_stats() -> ZeroPoolStats {
        crate::memory::phys::zero_pool_stats()
    }

    pub fn try_pop_zeroed_huge_block() -> Option<PhysAddr> {
        crate::memory::phys::try_pop_zeroed_huge_block()
    }

    pub fn zero_huge_pool_scrub_step(max_blocks: usize) -> usize {
        crate::memory::phys::zero_huge_pool_scrub_step(max_blocks)
    }

    pub fn drain_zero_huge_pool() -> usize {
        crate::memory::phys::drain_zero_huge_pool()
    }

    pub fn zero_huge_pool_stats() -> ZeroPoolStats {
        crate::memory::phys::zero_huge_pool_stats()
    }
}

pub mod kernel_vm {
    pub use crate::memory::kernel_vm::*;
}

pub mod kernel_stack {
    pub use crate::memory::kernel_stack::*;
}

pub mod virt {
    pub use crate::lowlevel::address::kernel_image_addr;

    pub fn higher_half_addr(addr: u64) -> u64 {
        crate::lowlevel::address::higher_half_addr(addr)
    }
}

pub use address_space::{PageTableFlags, ProcessAddressSpace, debug_direct_map_flags_for_addr};
pub use alloc::{KernelAllocator, handle_alloc_error, init_heap};
pub use boot::{init_paging, init_phys, paging_smoke_test};
pub use phys::{alloc_frame, free_bytes, free_frame, usable_bytes};
pub use virt::{higher_half_addr, kernel_image_addr};
