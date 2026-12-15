pub use crate::memory::address_space::{
    ANON_FOLIO_BYTES, ANON_HUGE_BYTES, AddressSpaceError, CowWriteResult, ImmutableBacking, ProcessAddressSpace, USER_SPACE_BASE,
    USER_SPACE_END_EXCLUSIVE, UserRegion, ensure_current_fault_directory_at, ensure_current_fault_tables_at,
    current_user_leaf_is_eof_guard, map_current_prepared_cached_file_cow_at,
    map_current_prepared_pager_fault_frame_at,
    resolve_current_cow_write_at, try_map_current_anon_huge_at, try_map_current_prepared_anon_folio,
};
pub use crate::memory::kernel_vm::{KERNEL_PML4, KERNEL_VIRT_OFFSET, WRITE_COMBINE_BIT};

use x86_64::PhysAddr;
use x86_64::structures::paging::PageTableFlags;

pub fn init(boot_info_ptr: *const boot_protocol::BootInfo) {
    crate::memory::kernel_vm::init(boot_info_ptr);
}

pub fn kernel_root_phys() -> PhysAddr {
    crate::memory::kernel_vm::kernel_root_phys()
}

pub fn current_root_phys() -> PhysAddr {
    crate::memory::kernel_vm::current_root_phys()
}

pub fn load_address_space_phys(root_phys: PhysAddr) {
    crate::memory::kernel_vm::load_address_space_phys(root_phys);
}

pub fn higher_half_addr(addr: u64) -> u64 {
    crate::memory::kernel_vm::higher_half_addr(addr)
}

pub fn kernel_virtual_to_physical_addr(addr: u64) -> u64 {
    crate::memory::kernel_vm::kernel_virtual_to_physical_addr(addr)
}

pub fn direct_map_cache_flags_for_phys(phys_addr: u64) -> Option<PageTableFlags> {
    crate::memory::kernel_vm::direct_map_cache_flags_for_phys(phys_addr)
}

pub fn update_direct_map_range_flags(
    phys_addr: u64,
    size: usize,
    add_flags: PageTableFlags,
    remove_flags: PageTableFlags,
) -> bool {
    crate::memory::kernel_vm::update_direct_map_range_flags(
        phys_addr,
        size,
        add_flags,
        remove_flags,
    )
}

pub fn mark_direct_map_range_executable(phys_addr: u64, size: usize) -> bool {
    crate::memory::kernel_vm::mark_direct_map_range_executable(phys_addr, size)
}

pub fn mark_direct_map_range_writable_noexec(phys_addr: u64, size: usize) -> bool {
    crate::memory::kernel_vm::mark_direct_map_range_writable_noexec(phys_addr, size)
}

pub fn mark_direct_map_range_readonly_noexec(phys_addr: u64, size: usize) -> bool {
    crate::memory::kernel_vm::mark_direct_map_range_readonly_noexec(phys_addr, size)
}

pub fn map_mmio_range(phys_addr: u64, size: usize) -> Option<u64> {
    crate::memory::kernel_vm::map_mmio_range(phys_addr, size)
}

pub fn map_mmio_range_wc(phys_addr: u64, size: usize) -> Option<u64> {
    crate::memory::kernel_vm::map_mmio_range_wc(phys_addr, size)
}

pub fn map_shared_memory_range(phys_addr: u64, size: usize) -> Option<u64> {
    crate::memory::kernel_vm::map_shared_memory_range(phys_addr, size)
}

pub fn map_permanent_boot_mmio_uncached(phys_addr: u64, size: usize) -> Option<u64> {
    crate::memory::kernel_vm::map_permanent_boot_mmio_uncached(phys_addr, size)
}

pub fn unmap_mmio_range(virt_addr: u64, size: usize) -> bool {
    crate::memory::kernel_vm::unmap_mmio_range(virt_addr, size)
}

pub fn smoke_test() {
    crate::memory::address_space::smoke_test();
}
