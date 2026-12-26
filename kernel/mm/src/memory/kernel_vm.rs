//! Kernel image protection, direct-map permissions, and bounded MMIO windows.
//!
//! - **Owner:** `kernel-mm` owns active kernel page-table mutation.
//! - **Boundary:** Linker ranges and hardware MMIO apertures are admitted
//!   before mapping authority is published.
//! - **Lifecycle:** Reserve, map with final permissions, publish, unmap, and
//!   release; partial failure rolls back the complete window.
//! - **Concurrency:** Kernel mapping mutation is serialized and never blocks
//!   on a service while page-table state is half-applied.
//! - **Failure:** Noncanonical, overflowing, overlapping, W+X, and unknown
//!   unmap requests fail without changing unrelated entries.
//! - **Forbidden:** No permanent writable executable direct map or unbounded
//!   device mapping.
//! - **Evidence:** `kernel-memory-protection`.
use core::convert::TryFrom;
use core::ptr::{addr_of, addr_of_mut};
use core::slice;

use boot_protocol::BootInfo;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use object::LittleEndian;
use object::elf::{self as objelf, FileHeader64 as RawElfHeader, ProgramHeader64 as RawProgramHeader};
use x86_64::PhysAddr;
use x86_64::VirtAddr;
use x86_64::instructions::{interrupts, tlb};
use x86_64::registers::control::{Cr3, Cr3Flags};
use x86_64::registers::model_specific::{Efer, EferFlags};
use x86_64::structures::paging::page_table::PageTableEntry;
use x86_64::structures::paging::{PageTable, PageTableFlags, PhysFrame};

const ENTRIES_PER_TABLE: usize = 512;
const HUGE_2MIB: u64 = 2 * 1024 * 1024;
const PAGE_4KIB: u64 = 4096;
const DIRECT_MAP_UPDATE_BATCH_BYTES: u64 = HUGE_2MIB;
const KERNEL_PML4_SIZE_GB: usize = 512;
pub const DIRECT_MAP_PHYS_LIMIT: u64 = 512 * 1024 * 1024 * 1024;
const MAX_PAGE_BLOCK: u64 = DIRECT_MAP_PHYS_LIMIT / HUGE_2MIB;
const KERNEL_HIGHER_HALF_PML4_INDEX: usize = 256;
const MMIO_WINDOW_PML4_INDEX: usize = KERNEL_HIGHER_HALF_PML4_INDEX + 1;
// One page-directory is dedicated to high PCI apertures that cannot use the
// 512 GiB direct map.  Track its complete, bounded 1 GiB reach.  The old
// 16-entry/32 MiB budget was exactly consumed by the production GUI-DVM pool,
// making the next fixed input/network BAR impossible to map.
const MMIO_WINDOW_SLOTS: usize = ENTRIES_PER_TABLE;
const DIRECT_MAP_SPLIT_TABLES: usize = 128;
pub use crate::lowlevel::address::KERNEL_VIRT_OFFSET;
const MMIO_WINDOW_BASE: u64 = KERNEL_VIRT_OFFSET + (1_u64 << 39);
const MMIO_UNMAPPED_BLOCK: u64 = u64::MAX;
const SPLIT_BLOCK_UNMAPPED: u64 = u64::MAX;
const KERNEL_LOAD_BIAS_MIN: u64 = crate::lowlevel::address::KERNEL_IMAGE_PHYS_BASE;
const MAX_KERNEL_PHYSICAL_KASLR_SLIDE: u64 = 0x0020_0000;
const KERNEL_IMAGE_PML4_INDEX: usize = 258;
pub const KERNEL_STACK_PML4_INDEX: usize = 259;
pub const KERNEL_STACK_WINDOW_BASE: u64 =
    KERNEL_VIRT_OFFSET + ((KERNEL_STACK_PML4_INDEX - KERNEL_HIGHER_HALF_PML4_INDEX) as u64) * (1_u64 << 39);
pub const KERNEL_STACK_WINDOW_END: u64 = KERNEL_STACK_WINDOW_BASE + (1_u64 << 39);
const KERNEL_IMAGE_PT_COUNT: usize = 128;
const MAX_KERNEL_IMAGE_SIZE: u64 = KERNEL_IMAGE_PT_COUNT as u64 * HUGE_2MIB;
const ELF64_HEADER_SIZE: usize = 64;
const ELF64_PROGRAM_HEADER_SIZE: usize = 56;
const ELF64_DYNAMIC_ENTRY_SIZE: usize = 16;
const ELF64_RELA_ENTRY_SIZE: usize = 24;
const ELF_ENDIAN: LittleEndian = LittleEndian;
const DT_NULL: i64 = 0;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const R_X86_64_RELATIVE: u32 = 8;

// 2 MiB huge-page PDE uses bit 12 as the PAT selector bit. For 4 KiB PTEs the
// PAT selector lives at bit 7, so direct-map code must translate this abstract
// write-combine flag when it splits a huge mapping into leaf pages.
pub const WRITE_COMBINE_BIT: PageTableFlags = PageTableFlags::from_bits_retain(1 << 12);
const WRITE_COMBINE_PAGE_BIT: PageTableFlags = PageTableFlags::HUGE_PAGE;
const MMIO_UNCACHED_FLAGS: PageTableFlags = PageTableFlags::NO_CACHE;
const MMIO_WRITE_COMBINE_FLAGS: PageTableFlags = WRITE_COMBINE_BIT;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhysicalMappingCacheMode {
    WriteBack,
    Uncached,
    WriteCombine,
}

#[derive(Clone, Copy)]
struct MmioWindowSlot {
    phys_block: u64,
    /// First block of the mapping that owns this slot. An unmap must start at a
    /// head and end where the next slot is free or another head, so a caller's
    /// range can never release part of, or more than, one mapping.
    head: bool,
}

#[derive(Clone, Copy)]
struct DynamicSegmentInfo {
    addr: u64,
    size: usize,
}

#[derive(Clone, Copy)]
struct DynamicRelocationTable {
    addr: u64,
    size: usize,
}

impl MmioWindowSlot {
    const fn unmapped() -> Self {
        Self {
            phys_block: MMIO_UNMAPPED_BLOCK,
            head: false,
        }
    }

    fn is_unmapped(self) -> bool {
        self.phys_block == MMIO_UNMAPPED_BLOCK
    }
}

static STACK_PDP_PHYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn stack_pdp_phys() -> Option<PhysAddr> {
    // ORDERING: Acquire pairs with the Release store once PML4[KERNEL_STACK_PML4_INDEX] is initialized.
    let raw = STACK_PDP_PHYS.load(core::sync::atomic::Ordering::Acquire);
    (raw != 0).then(|| PhysAddr::new(raw))
}

pub static KERNEL_PML4: TrackedSpinLock<
    PML4<KERNEL_PML4_SIZE_GB>,
    { LockClass::KernelPageTable as u8 },
> = TrackedSpinLock::new(PML4 {
    pml4: PageTable::new(),
    pdp: PageTable::new(),
    pd: [const { PageTable::new() }; KERNEL_PML4_SIZE_GB],
    image_pdp: PageTable::new(),
    image_pd: [const { PageTable::new() }; 2],
    image_pt: [const { PageTable::new() }; KERNEL_IMAGE_PT_COUNT],
    stack_pdp: PageTable::new(),
    mmio_pdp: PageTable::new(),
    mmio_pd: PageTable::new(),
    mmio_blocks: [MmioWindowSlot::unmapped(); MMIO_WINDOW_SLOTS],
    split_pt: [const { PageTable::new() }; DIRECT_MAP_SPLIT_TABLES],
    split_blocks: [SPLIT_BLOCK_UNMAPPED; DIRECT_MAP_SPLIT_TABLES],
});
static DIRECT_MAP_UPDATE_SERIALIZER: TrackedSpinLock<(), { LockClass::DirectMapUpdate as u8 }> =
    TrackedSpinLock::new(());

#[repr(C)]
pub struct PML4<const SIZE_GB: usize> {
    pub(crate) pml4: PageTable,
    pdp: PageTable,
    pd: [PageTable; SIZE_GB],
    image_pdp: PageTable,
    image_pd: [PageTable; 2],
    image_pt: [PageTable; KERNEL_IMAGE_PT_COUNT],
    stack_pdp: PageTable,
    mmio_pdp: PageTable,
    mmio_pd: PageTable,
    mmio_blocks: [MmioWindowSlot; MMIO_WINDOW_SLOTS],
    split_pt: [PageTable; DIRECT_MAP_SPLIT_TABLES],
    split_blocks: [u64; DIRECT_MAP_SPLIT_TABLES],
}

impl<const SIZE_GB: usize> PML4<SIZE_GB> {
    pub fn init(&mut self, boot_info_ptr: *const BootInfo) {
        self.pml4 = PageTable::new();
        self.pdp = PageTable::new();
        self.pd = [const { PageTable::new() }; SIZE_GB];
        self.image_pdp.zero();
        for table in &mut self.image_pd {
            table.zero();
        }
        for table in &mut self.image_pt {
            table.zero();
        }
        self.stack_pdp.zero();
        self.mmio_pdp = PageTable::new();
        self.mmio_pd = PageTable::new();
        self.mmio_blocks = [MmioWindowSlot::unmapped(); MMIO_WINDOW_SLOTS];
        self.split_pt = [const { PageTable::new() }; DIRECT_MAP_SPLIT_TABLES];
        self.split_blocks = [SPLIT_BLOCK_UNMAPPED; DIRECT_MAP_SPLIT_TABLES];

        self.pml4.zero();
        self.pdp.zero();
        self.mmio_pdp.zero();
        self.mmio_pd.zero();
        for table in &mut self.split_pt {
            table.zero();
        }

        let table_flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        // Direct-map 2 MiB leaves (and split 4 KiB leaves derived in
        // `ensure_split_block_table`) are strictly supervisor-only
        // (`USER_PML4_INDEX = 1`), never freed, and mutated only under
        // `begin_global_mapping_mutation()` (which broadcasts
        // `flush_all_including_global()`). `pml4[0]` shares `self.pdp` only as
        // a supervisor-only early-boot/AP-trampoline alias (`GLOBAL` lives on
        // leaf PDEs, so splitting `pdp` alone would not exclude `pml4[0]`
        // without duplicating 2 MiB of `self.pd`).
        let huge_flags = table_flags
            | PageTableFlags::HUGE_PAGE
            | PageTableFlags::NO_EXECUTE
            | PageTableFlags::GLOBAL;

        let pdp_phys = PhysAddr::new(kernel_virtual_to_physical(addr_of_mut!(self.pdp) as u64));
        self.pml4[0].set_addr(pdp_phys, table_flags);
        self.pml4[KERNEL_HIGHER_HALF_PML4_INDEX].set_addr(pdp_phys, table_flags);
        let stack_pdp_phys = PhysAddr::new(kernel_virtual_to_physical(
            addr_of_mut!(self.stack_pdp) as u64
        ));
        self.pml4[KERNEL_STACK_PML4_INDEX].set_addr(stack_pdp_phys, table_flags);
        // ORDERING: Release publishes initialized kernel-stack PDP frame before `stack_pdp_phys()` reads it.
        STACK_PDP_PHYS.store(stack_pdp_phys.as_u64(), core::sync::atomic::Ordering::Release);
        let mmio_pdp_phys = PhysAddr::new(kernel_virtual_to_physical(
            addr_of_mut!(self.mmio_pdp) as u64
        ));
        let mmio_pd_phys =
            PhysAddr::new(kernel_virtual_to_physical(addr_of_mut!(self.mmio_pd) as u64));
        self.pml4[MMIO_WINDOW_PML4_INDEX].set_addr(mmio_pdp_phys, table_flags);
        self.mmio_pdp[0].set_addr(mmio_pd_phys, table_flags);

        for pdp_index in 0..SIZE_GB {
            self.pd[pdp_index].zero();

            let pd_phys = PhysAddr::new(kernel_virtual_to_physical(
                addr_of_mut!(self.pd[pdp_index]) as u64,
            ));
            self.pdp[pdp_index].set_addr(pd_phys, table_flags);

            let gib_base = (pdp_index as u64) << 30;
            for pd_index in 0..ENTRIES_PER_TABLE {
                let phys = PhysAddr::new(gib_base + (pd_index as u64) * HUGE_2MIB);
                self.pd[pdp_index][pd_index].set_addr(phys, huge_flags);
            }
        }
        if let Err(err) = self.map_randomized_kernel_image(boot_info_ptr) {
            panic!("randomized kernel image mapping failed: {err}");
        }
        if let Err(err) = self.protect_loaded_kernel_image(boot_info_ptr, false) {
            panic!("kernel image executable protections failed: {err}");
        }
    }

    fn map_randomized_kernel_image(
        &mut self,
        boot_info_ptr: *const BootInfo,
    ) -> Result<(), &'static str> {
        use crate::lowlevel::address::publish_kernel_image_mapping;
        let (physical_base, header) = find_loaded_kernel_image(boot_info_ptr)?;
        if physical_base != KERNEL_LOAD_BIAS_MIN || header.e_type.get(ELF_ENDIAN) != objelf::ET_DYN
        {
            return Err("KASLR requires the fixed-physical static PIE kernel");
        }
        let mut image_end = physical_base;
        for index in 0..header.e_phnum.get(ELF_ENDIAN) as usize {
            let ph = read_kernel_program_header(physical_base, &header, index)?;
            if ph.p_type.get(ELF_ENDIAN) == objelf::PT_LOAD {
                let start = segment_phys_addr(physical_base, objelf::ET_DYN, &ph)?;
                if start < physical_base {
                    return Err("kernel segment precedes image");
                }
                image_end = image_end.max(
                    start
                        .checked_add(ph.p_memsz.get(ELF_ENDIAN))
                        .ok_or("kernel image range overflow")?,
                );
            }
        }
        let image_size =
            align_up(image_end - physical_base, PAGE_4KIB).ok_or("kernel image size overflow")?;
        let slots = kernel_image_slot_count(image_size)
            .ok_or("kernel image exceeds bounded KASLR tables")?;
        let mut rng = nucleus_core::util::random::Random::new();
        let slot = rng.randint(0, slots as i64) as u64;
        let base =
            kernel_image_base_for_slot(image_size, slot).ok_or("invalid KASLR image slot")?;
        publish_kernel_image_mapping(base, image_size);
        let tables = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        self.pml4[KERNEL_IMAGE_PML4_INDEX].set_addr(
            PhysAddr::new(kernel_virtual_to_physical(addr_of!(self.image_pdp) as u64)),
            tables,
        );
        let first_gib = (base >> 30) & 511;
        for index in 0..header.e_phnum.get(ELF_ENDIAN) as usize {
            let ph = read_kernel_program_header(physical_base, &header, index)?;
            if ph.p_type.get(ELF_ENDIAN) != objelf::PT_LOAD || ph.p_memsz.get(ELF_ENDIAN) == 0 {
                continue;
            }
            let start = segment_phys_addr(physical_base, objelf::ET_DYN, &ph)?;
            let end = align_up(
                start
                    .checked_add(ph.p_memsz.get(ELF_ENDIAN))
                    .ok_or("kernel segment overflow")?,
                PAGE_4KIB,
            )
            .ok_or("kernel segment alignment overflow")?;
            let (add, remove) = kernel_segment_flag_delta(ph.p_flags.get(ELF_ENDIAN))?;
            // Strictly higher-half static image leaves are never aliased in
            // PML4[0] and never freed, so marking them GLOBAL preserves kernel
            // 4 KiB TLB entries across non-PCID CR3 switches (e.g. AMD Zen).
            let flags = (tables | PageTableFlags::NO_EXECUTE | PageTableFlags::GLOBAL | add) & !remove;
            for physical in (align_down(start, PAGE_4KIB)..end).step_by(PAGE_4KIB as usize) {
                let virtual_addr = base + physical - physical_base;
                let pdp_index = ((virtual_addr >> 30) & 511) as usize;
                let pd_slot = pdp_index - first_gib as usize;
                let pd_index = ((virtual_addr >> 21) & 511) as usize;
                let pt_slot = ((physical - physical_base) / HUGE_2MIB) as usize;
                let pt_index = ((physical >> 12) & 511) as usize;
                if pd_slot >= self.image_pd.len() || pt_slot >= self.image_pt.len() {
                    return Err("kernel image table budget exceeded");
                }
                self.image_pdp[pdp_index].set_addr(
                    PhysAddr::new(kernel_virtual_to_physical(
                        addr_of!(self.image_pd[pd_slot]) as u64
                    )),
                    tables,
                );
                self.image_pd[pd_slot][pd_index].set_addr(
                    PhysAddr::new(kernel_virtual_to_physical(
                        addr_of!(self.image_pt[pt_slot]) as u64
                    )),
                    tables,
                );
                if !self.image_pt[pt_slot][pt_index].is_unused() {
                    return Err("kernel PT_LOAD pages overlap");
                }
                self.image_pt[pt_slot][pt_index].set_addr(PhysAddr::new(physical), flags);
            }
        }
        Ok(())
    }

    fn find_free_mmio_slots(&self, block_count: usize) -> Option<usize> {
        if block_count == 0 || block_count > MMIO_WINDOW_SLOTS {
            return None;
        }

        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for (slot, mapping) in self.mmio_blocks.iter().enumerate() {
            if mapping.is_unmapped() {
                if run_len == 0 {
                    run_start = slot;
                }
                run_len += 1;
                if run_len == block_count {
                    return Some(run_start);
                }
            } else {
                run_len = 0;
            }
        }

        None
    }

    fn map_mmio_blocks(
        &mut self,
        phys_block_start: u64,
        block_count: usize,
        mmio_flags: PageTableFlags,
    ) -> Option<u64> {
        if block_count == 0 {
            return None;
        }

        let table_flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        // Both `map_physical_range_internal` and `unmap_mmio_range` hold
        // `begin_global_mapping_mutation()`, which broadcasts
        // `flush_all_including_global()` on completion.
        let huge_flags = table_flags
            | PageTableFlags::HUGE_PAGE
            | PageTableFlags::NO_EXECUTE
            | PageTableFlags::GLOBAL
            | mmio_flags;

        let slot_start = self.find_free_mmio_slots(block_count)?;
        for block_offset in 0..block_count {
            let slot = slot_start + block_offset;
            let phys_block = phys_block_start + block_offset as u64;
            self.mmio_blocks[slot] = MmioWindowSlot {
                phys_block,
                head: block_offset == 0,
            };
            self.mmio_pd[slot].set_addr(PhysAddr::new(phys_block * HUGE_2MIB), huge_flags);
            tlb::flush(VirtAddr::new(mmio_slot_base(slot)));
        }

        Some(mmio_slot_base(slot_start))
    }

    fn ensure_current_root_mmio_window_entry(&self) {
        let kernel_root_phys =
            PhysAddr::new(kernel_virtual_to_physical(addr_of!(self.pml4) as u64));
        let (current_root, _) = Cr3::read();
        if current_root.start_address() == kernel_root_phys {
            return;
        }

        let kernel_entry = &self.pml4[MMIO_WINDOW_PML4_INDEX];
        if kernel_entry.is_unused() {
            return;
        }

        // SAFETY: CR3 names this CPU's live root, so its frame cannot be retired while
        // loaded. Callers hold KERNEL_PML4 with IRQs off; only the kernel-half MMIO
        // window slot is rewritten, and only from the kernel PML4's own entry value.
        let current_root = unsafe { phys_to_table_mut(current_root.start_address()) };
        let current_entry = &mut current_root[MMIO_WINDOW_PML4_INDEX];
        if current_entry.addr() == kernel_entry.addr()
            && current_entry.flags() == kernel_entry.flags()
        {
            return;
        }

        current_entry.set_addr(kernel_entry.addr(), kernel_entry.flags());
    }

    fn unmap_mmio_blocks(&mut self, virt_base: u64, block_count: usize) -> bool {
        if block_count == 0 || virt_base < MMIO_WINDOW_BASE || !virt_base.is_multiple_of(HUGE_2MIB)
        {
            return false;
        }

        let slot_start = ((virt_base - MMIO_WINDOW_BASE) / HUGE_2MIB) as usize;
        if slot_start
            .checked_add(block_count)
            .is_none_or(|end| end > MMIO_WINDOW_SLOTS)
        {
            return false;
        }

        let slot_end = slot_start + block_count;
        if !self.mmio_blocks[slot_start].head
            || (slot_start + 1..slot_end).any(|slot| self.mmio_blocks[slot].head)
            || (slot_end < MMIO_WINDOW_SLOTS
                && !self.mmio_blocks[slot_end].is_unmapped()
                && !self.mmio_blocks[slot_end].head)
        {
            return false;
        }
        for slot in slot_start..slot_end {
            let mapping = self.mmio_blocks[slot];
            if mapping.is_unmapped()
                || (slot > slot_start
                    && mapping.phys_block != self.mmio_blocks[slot - 1].phys_block + 1)
            {
                return false;
            }
        }

        for slot in slot_start..slot_start + block_count {
            self.mmio_blocks[slot] = MmioWindowSlot::unmapped();
            self.mmio_pd[slot].set_unused();
            tlb::flush(VirtAddr::new(mmio_slot_base(slot)));
        }

        true
    }

    fn block_check(&self, page_block: u64) {
        if page_block >= MAX_PAGE_BLOCK {
            panic!("paging map error: block index out of range");
        }
    }

    fn pd_indices(&self, page_block: u64) -> (usize, usize) {
        self.block_check(page_block);
        (
            page_block as usize / ENTRIES_PER_TABLE,
            page_block as usize % ENTRIES_PER_TABLE,
        )
    }

    fn pd_entry_mut(&mut self, page_block: u64) -> &mut PageTableEntry {
        let (pdp_idx, pd_idx) = self.pd_indices(page_block);
        &mut self.pd[pdp_idx][pd_idx]
    }

    fn pd_entry_ref(&self, page_block: u64) -> &PageTableEntry {
        let (pdp_idx, pd_idx) = self.pd_indices(page_block);
        &self.pd[pdp_idx][pd_idx]
    }

    fn flush_block(virt_block: u64) {
        tlb::flush(VirtAddr::new(virt_block * HUGE_2MIB));
    }

    fn flush_direct_map_page(phys_addr: u64) {
        let page_base = align_down(phys_addr, PAGE_4KIB);
        tlb::flush(VirtAddr::new(page_base));
        tlb::flush(VirtAddr::new(higher_half_addr(page_base)));
    }

    fn flush_split_block(block_index: u64) {
        let phys_base = block_index * HUGE_2MIB;
        let mut page = phys_base;
        let end = phys_base + HUGE_2MIB;
        while page < end {
            Self::flush_direct_map_page(page);
            page += PAGE_4KIB;
        }
    }

    pub fn map(&mut self, virt_block: u64, phys_block: u64, flags: PageTableFlags) {
        self.block_check(virt_block);
        self.block_check(phys_block);

        let flags = flags | PageTableFlags::HUGE_PAGE;
        self.pd_entry_mut(virt_block)
            .set_addr(PhysAddr::new(phys_block * HUGE_2MIB), flags);
        Self::flush_block(virt_block);
    }

    pub fn add_flags(&mut self, virt_block: u64, flags: PageTableFlags) {
        let entry = self.pd_entry_mut(virt_block);
        let phys_block = entry.addr().as_u64() / HUGE_2MIB;
        let merged_flags = entry.flags() | flags;
        self.map(virt_block, phys_block, merged_flags);
    }

    fn find_split_slot(&self, page_block: u64) -> Option<usize> {
        self.split_blocks
            .iter()
            .position(|block| *block == page_block)
    }

    fn allocate_split_slot(&mut self, page_block: u64) -> Option<usize> {
        let slot = self
            .split_blocks
            .iter()
            .position(|block| *block == SPLIT_BLOCK_UNMAPPED)?;
        self.split_blocks[slot] = page_block;
        self.split_pt[slot].zero();
        Some(slot)
    }

    fn ensure_split_block_table(&mut self, page_block: u64) -> Option<&mut PageTable> {
        if let Some(slot) = self.find_split_slot(page_block) {
            return Some(&mut self.split_pt[slot]);
        }

        let (phys_base, leaf_flags) = {
            let entry = self.pd_entry_ref(page_block);
            if entry.is_unused() || !entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                return None;
            }
            (
                entry.addr().as_u64(),
                Self::direct_map_page_flags(entry.flags() & !PageTableFlags::HUGE_PAGE),
            )
        };

        let slot = self.allocate_split_slot(page_block)?;
        let table = &mut self.split_pt[slot];
        for page_index in 0..ENTRIES_PER_TABLE {
            let page_phys = phys_base + page_index as u64 * PAGE_4KIB;
            table[page_index].set_addr(PhysAddr::new(page_phys), leaf_flags);
        }

        let table_flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        let pt_phys = PhysAddr::new(kernel_virtual_to_physical(
            addr_of_mut!(self.split_pt[slot]) as u64,
        ));
        self.pd_entry_mut(page_block).set_addr(pt_phys, table_flags);
        Self::flush_split_block(page_block);
        Some(&mut self.split_pt[slot])
    }

    fn update_page_range_flags(
        &mut self,
        phys_start: u64,
        size: u64,
        add_flags: PageTableFlags,
        remove_flags: PageTableFlags,
    ) -> Result<(), &'static str> {
        if size == 0 {
            return Ok(());
        }

        let start = align_down(phys_start, PAGE_4KIB);
        let end = align_up(
            phys_start
                .checked_add(size)
                .ok_or("direct-map protection range overflow")?,
            PAGE_4KIB,
        )
        .ok_or("direct-map protection range overflow")?;
        if end > DIRECT_MAP_PHYS_LIMIT {
            return Err("direct-map protection range exceeds mapped physical limit");
        }

        let mut page_phys = start;
        while page_phys < end {
            let block_index = page_phys / HUGE_2MIB;
            let block_end = (block_index + 1) * HUGE_2MIB;
            if page_phys.is_multiple_of(HUGE_2MIB)
                && block_end <= end
                && self.find_split_slot(block_index).is_none()
            {
                let entry = self.pd_entry_mut(block_index);
                if !entry.is_unused() && entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                    let mut flags = entry.flags();
                    flags.remove(Self::direct_map_huge_flags(remove_flags));
                    flags |= Self::direct_map_huge_flags(add_flags) | PageTableFlags::HUGE_PAGE;
                    entry.set_addr(entry.addr(), flags);
                    Self::flush_block(block_index);
                    page_phys = block_end;
                    continue;
                }
            }

            let page_index = ((page_phys % HUGE_2MIB) / PAGE_4KIB) as usize;
            let table = self
                .ensure_split_block_table(block_index)
                .ok_or("direct-map split table budget exhausted")?;
            let entry = &mut table[page_index];
            let mut flags = entry.flags();
            flags.remove(Self::direct_map_page_flags(remove_flags));
            flags |= Self::direct_map_page_flags(add_flags);
            entry.set_addr(entry.addr(), flags);
            Self::flush_direct_map_page(page_phys);
            page_phys += PAGE_4KIB;
        }

        Ok(())
    }

    fn prepare_page_range_update(
        &mut self,
        phys_start: u64,
        size: u64,
    ) -> Result<(), &'static str> {
        if size == 0 {
            return Err("direct-map protection range is empty");
        }
        let start = align_down(phys_start, PAGE_4KIB);
        let end = align_up(
            phys_start
                .checked_add(size)
                .ok_or("direct-map protection range overflow")?,
            PAGE_4KIB,
        )
        .ok_or("direct-map protection range overflow")?;
        if end > DIRECT_MAP_PHYS_LIMIT || start >= end {
            return Err("direct-map protection range exceeds mapped physical limit");
        }

        let mut required_splits = 0usize;
        let mut cursor = start;
        while cursor < end {
            let block_index = cursor / HUGE_2MIB;
            let block_start = block_index * HUGE_2MIB;
            let block_end = block_start + HUGE_2MIB;
            let entry = self.pd_entry_ref(block_index);
            if entry.is_unused() {
                return Err("direct-map protection range contains an unmapped block");
            }
            let already_split = self.find_split_slot(block_index).is_some();
            if !already_split && !entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                return Err("direct-map leaf table has no owned split slot");
            }
            let covers_full_block = cursor == block_start && block_end <= end;
            if !covers_full_block && !already_split {
                required_splits = required_splits.saturating_add(1);
            }
            cursor = block_end.min(end);
        }
        let available_splits = self
            .split_blocks
            .iter()
            .filter(|block| **block == SPLIT_BLOCK_UNMAPPED)
            .count();
        if required_splits > available_splits {
            return Err("direct-map split table budget exhausted");
        }

        // Split only the partial boundary blocks before changing any requested
        // permission. A split preserves the effective flags of every leaf.
        // Once this phase succeeds, each bounded mutation batch is infallible;
        // callers can never observe a false return after partial permission
        // changes.
        cursor = start;
        while cursor < end {
            let block_index = cursor / HUGE_2MIB;
            let block_start = block_index * HUGE_2MIB;
            let block_end = block_start + HUGE_2MIB;
            let covers_full_block = cursor == block_start && block_end <= end;
            if !covers_full_block && self.find_split_slot(block_index).is_none() {
                self.ensure_split_block_table(block_index)
                    .ok_or("direct-map split preparation failed")?;
            }
            cursor = block_end.min(end);
        }
        Ok(())
    }

    fn direct_map_phys_flags(&self, phys_addr: u64) -> Option<PageTableFlags> {
        if phys_addr >= DIRECT_MAP_PHYS_LIMIT {
            return None;
        }

        let block_index = phys_addr / HUGE_2MIB;
        let entry = self.pd_entry_ref(block_index);
        if entry.is_unused() {
            return None;
        }
        if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Some(entry.flags());
        }

        let slot = self.find_split_slot(block_index)?;
        let page_index = ((phys_addr % HUGE_2MIB) / PAGE_4KIB) as usize;
        let page = &self.split_pt[slot][page_index];
        if page.is_unused() {
            return None;
        }
        Some(page.flags())
    }

    fn direct_map_phys_cache_flags(&self, phys_addr: u64) -> Option<PageTableFlags> {
        if phys_addr >= DIRECT_MAP_PHYS_LIMIT {
            return None;
        }

        let block_index = phys_addr / HUGE_2MIB;
        let entry = self.pd_entry_ref(block_index);
        if entry.is_unused() {
            return None;
        }
        if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
            return Some(
                entry.flags()
                    & (PageTableFlags::NO_CACHE
                        | PageTableFlags::WRITE_THROUGH
                        | WRITE_COMBINE_BIT),
            );
        }

        let slot = self.find_split_slot(block_index)?;
        let page_index = ((phys_addr % HUGE_2MIB) / PAGE_4KIB) as usize;
        let page = &self.split_pt[slot][page_index];
        if page.is_unused() {
            return None;
        }
        let mut normalized =
            page.flags() & (PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH);
        if page.flags().contains(WRITE_COMBINE_PAGE_BIT) {
            normalized |= WRITE_COMBINE_BIT;
        }
        Some(normalized)
    }

    fn direct_map_huge_flags(flags: PageTableFlags) -> PageTableFlags {
        flags
    }

    fn direct_map_page_flags(mut flags: PageTableFlags) -> PageTableFlags {
        if flags.contains(WRITE_COMBINE_BIT) {
            flags.remove(WRITE_COMBINE_BIT);
            flags |= WRITE_COMBINE_PAGE_BIT;
        }
        flags
    }

    fn protect_loaded_kernel_image(
        &mut self,
        boot_info_ptr: *const BootInfo,
        seal_aliases: bool,
    ) -> Result<(), &'static str> {
        let (load_bias, header) = find_loaded_kernel_image(boot_info_ptr)?;
        let elf_type = header.e_type.get(ELF_ENDIAN);
        let phoff = usize::try_from(header.e_phoff.get(ELF_ENDIAN))
            .map_err(|_| "kernel ELF program-header offset overflow")?;
        let phentsize = usize::from(header.e_phentsize.get(ELF_ENDIAN));
        let phnum = usize::from(header.e_phnum.get(ELF_ENDIAN));
        if phentsize != ELF64_PROGRAM_HEADER_SIZE || phnum == 0 {
            return Err("kernel ELF program headers are invalid");
        }

        for index in 0..phnum {
            let ph_phys: u64 = load_bias
                .checked_add(phoff as u64)
                .and_then(|value: u64| value.checked_add((index * phentsize) as u64))
                .ok_or("kernel ELF program-header address overflow")?;
            let ph = read_raw_program_header_at(ph_phys)?;
            if ph.p_type.get(ELF_ENDIAN) != objelf::PT_LOAD {
                continue;
            }

            let mem_size = ph.p_memsz.get(ELF_ENDIAN);
            if mem_size == 0 {
                continue;
            }

            let segment_start = segment_phys_addr(load_bias, elf_type, &ph)?;
            let segment_end = segment_start
                .checked_add(mem_size)
                .ok_or("kernel PT_LOAD range overflow")?;
            let program_flags = ph.p_flags.get(ELF_ENDIAN);
            // Low identity and direct-map aliases share leaves. Before the jump,
            // relocation-bearing read-only data stays writable; after it, every
            // fixed image alias is NX with its final data write permission.
            let alias_flags = kernel_alias_program_flags(program_flags, seal_aliases);
            let (add_flags, remove_flags) = kernel_segment_flag_delta(alias_flags)?;
            self.update_page_range_flags(
                segment_start,
                segment_end - segment_start,
                add_flags,
                remove_flags,
            )?;
            self.audit_kernel_segment_protection(index, segment_start, segment_end, alias_flags)?;
        }

        Ok(())
    }

    fn audit_kernel_segment_protection(
        &self,
        _index: usize,
        segment_start: u64,
        segment_end: u64,
        program_flags: u32,
    ) -> Result<(), &'static str> {
        let executable = (program_flags & objelf::PF_X) != 0;
        let writable = (program_flags & objelf::PF_W) != 0;
        for physical in
            (align_down(segment_start, PAGE_4KIB)..segment_end).step_by(PAGE_4KIB as usize)
        {
            let flags = self
                .direct_map_phys_flags(physical)
                .ok_or("kernel PT_LOAD page flags missing after protection")?;
            if executable {
                if flags.contains(PageTableFlags::NO_EXECUTE) {
                    return Err("kernel executable PT_LOAD page remained NX");
                }
                if flags.contains(PageTableFlags::WRITABLE) {
                    return Err("kernel executable PT_LOAD page remained writable");
                }
            } else {
                if !flags.contains(PageTableFlags::NO_EXECUTE) {
                    return Err("kernel non-executable PT_LOAD page is executable");
                }
                if writable && !flags.contains(PageTableFlags::WRITABLE) {
                    return Err("kernel writable PT_LOAD page is read-only");
                }
                if !writable && flags.contains(PageTableFlags::WRITABLE) {
                    return Err("kernel read-only PT_LOAD page remained writable");
                }
            }
        }

        Ok(())
    }

    /// # Safety
    ///
    /// The table must be a valid, active x86_64 PML4 frame and callers must
    /// ensure the switch cannot race with another address-space transition.
    pub unsafe fn load(&self) {
        let pml4_phys = PhysAddr::new(kernel_virtual_to_physical(addr_of!(self.pml4) as u64));
        let pml4_frame = PhysFrame::containing_address(pml4_phys);
        // SAFETY: contract of this `unsafe fn` (see `# Safety`): `self.pml4` is the
        // kernel's static PML4, whose frame is derived from its own address, and the
        // caller guarantees it is fully built and serializes the CR3 switch.
        unsafe {
            Cr3::write(pml4_frame, Cr3Flags::empty());
        }
    }
}

pub fn init(boot_info_ptr: *const BootInfo) {
    assert!(
        capture_boot_cpu_cache_attributes(),
        "BSP could not seal its x86 MTRR/PAT/cache baseline"
    );
    // SAFETY: BSP-only early boot with IRQs off (`without_interrupts`) before APs,
    // user roots or other CPUs exist, so the EFER write and CR3 switch cannot
    // race. `pml4.load()` installs the root `init` just built, which keeps the
    // low identity alias of the running continuation and adds the higher half.
    unsafe {
        interrupts::without_interrupts(|| {
            Efer::write(Efer::read() | EferFlags::NO_EXECUTE_ENABLE);
            crate::debug::boot_trace::println_fmt(format_args!("kernel: paging nxe enabled"));
            let mut pml4 = KERNEL_PML4.lock();
            crate::debug::boot_trace::println_fmt(format_args!("kernel: paging tables init begin"));
            pml4.init(boot_info_ptr);
            crate::debug::boot_trace::println_fmt(format_args!("kernel: paging tables init done"));
            // Install both aliases before changing GOT/vtable pointers. The
            // still-low continuation may call a rebased high function pointer.
            pml4.load();
            if let Err(err) = rebase_loaded_kernel_image_to_higher_half(boot_info_ptr) {
                panic!("kernel higher-half rebase failed: {err}");
            }
            crate::debug::boot_trace::println_fmt(format_args!(
                "kernel: paging higher-half rebase done"
            ));
            crate::debug::boot_trace::println_fmt(format_args!("kernel: paging root loaded"));
        });
    }
}

pub fn kernel_root_phys() -> PhysAddr {
    interrupts::without_interrupts(|| {
        let pml4 = KERNEL_PML4.lock();
        PhysAddr::new(kernel_virtual_to_physical(addr_of!(pml4.pml4) as u64))
    })
}

pub fn current_root_phys() -> PhysAddr {
    interrupts::without_interrupts(|| {
        let (frame, _) = Cr3::read();
        frame.start_address()
    })
}

pub fn load_address_space_phys(root_phys: PhysAddr) {
    kernel_hal::api::arch::tlb::activate_address_space(root_phys);
}

pub fn higher_half_addr(addr: u64) -> u64 {
    crate::lowlevel::address::higher_half_addr(addr)
}

pub fn kernel_virtual_to_physical_addr(addr: u64) -> u64 {
    kernel_virtual_to_physical(addr)
}

pub fn direct_map_cache_flags_for_phys(phys_addr: u64) -> Option<PageTableFlags> {
    interrupts::without_interrupts(|| {
        let pml4 = KERNEL_PML4.lock();
        pml4.direct_map_phys_cache_flags(phys_addr)
    })
}

pub fn update_direct_map_range_flags(
    phys_addr: u64,
    size: usize,
    add_flags: PageTableFlags,
    remove_flags: PageTableFlags,
) -> bool {
    update_direct_map_range_flags_batched(phys_addr, size, add_flags, remove_flags)
}

fn update_direct_map_range_flags_batched(
    phys_addr: u64,
    size: usize,
    add_flags: PageTableFlags,
    remove_flags: PageTableFlags,
) -> bool {
    let Some((mut cursor, end)) = direct_map_update_bounds(phys_addr, size) else {
        return false;
    };
    let _tlb_guard = kernel_hal::api::arch::tlb::begin_global_mapping_mutation();
    let _update_guard = DIRECT_MAP_UPDATE_SERIALIZER.lock();
    let prepared = interrupts::without_interrupts(|| {
        KERNEL_PML4
            .lock()
            .prepare_page_range_update(cursor, end - cursor)
            .is_ok()
    });
    if !prepared {
        return false;
    }

    while cursor < end {
        let chunk_end = cursor
            .saturating_add(DIRECT_MAP_UPDATE_BATCH_BYTES)
            .min(end);
        let chunk_size = (chunk_end - cursor) as usize;
        let updated = interrupts::without_interrupts(|| {
            let mut pml4 = KERNEL_PML4.lock();
            pml4.update_page_range_flags(cursor, chunk_size as u64, add_flags, remove_flags)
                .is_ok()
        });
        if !updated {
            panic!(
                "prepared direct-map permission transaction failed after mutation began: start={:#x} end={:#x}",
                phys_addr, end
            );
        }
        cursor = chunk_end;
    }
    true
}

pub fn mark_direct_map_range_executable(phys_addr: u64, size: usize) -> bool {
    update_direct_map_range_flags(
        phys_addr,
        size,
        PageTableFlags::empty(),
        PageTableFlags::NO_EXECUTE | PageTableFlags::WRITABLE,
    )
}

pub fn mark_direct_map_range_writable_noexec(phys_addr: u64, size: usize) -> bool {
    update_direct_map_range_flags(
        phys_addr,
        size,
        PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
        PageTableFlags::empty(),
    )
}

pub fn mark_direct_map_range_readonly_noexec(phys_addr: u64, size: usize) -> bool {
    update_direct_map_range_flags(
        phys_addr,
        size,
        PageTableFlags::NO_EXECUTE,
        PageTableFlags::WRITABLE,
    )
}

fn direct_map_update_bounds(phys_addr: u64, size: usize) -> Option<(u64, u64)> {
    if size == 0 {
        return None;
    }
    let start = align_down(phys_addr, PAGE_4KIB);
    let end = align_up(phys_addr.checked_add(size as u64)?, PAGE_4KIB)?;
    (end <= DIRECT_MAP_PHYS_LIMIT && start < end).then_some((start, end))
}

pub fn debug_direct_map_flags_for_addr(addr: u64) -> Option<PageTableFlags> {
    let phys_addr = kernel_virtual_to_physical(addr);
    interrupts::without_interrupts(|| {
        let pml4 = KERNEL_PML4.lock();
        pml4.direct_map_phys_flags(phys_addr)
    })
}

pub fn map_mmio_range(phys_addr: u64, size: usize) -> Option<u64> {
    map_physical_range_internal(phys_addr, size, PhysicalMappingCacheMode::Uncached)
}

pub fn map_mmio_range_wc(phys_addr: u64, size: usize) -> Option<u64> {
    map_physical_range_internal(phys_addr, size, PhysicalMappingCacheMode::WriteCombine)
}

/// Map an exact RAM-backed shared-memory aperture as coherent write-back data.
///
/// This is deliberately separate from the MMIO helpers: callers must first
/// authenticate that the PCI resource is ordinary prefetchable shared RAM,
/// never device registers. Atomic shared-memory protocols require one WB
/// memory type on every participant; WC is reserved for write-mostly payloads.
pub fn map_shared_memory_range(phys_addr: u64, size: usize) -> Option<u64> {
    map_physical_range_internal(phys_addr, size, PhysicalMappingCacheMode::WriteBack)
}

/// Permanently admit an early-boot device page through the existing direct map.
///
/// Dynamic driver mappings are owned by io-manager's cache-mode registry. The
/// local APIC is different: it is installed before io-manager exists and lives
/// for the entire boot. Retyping its direct-map leaf avoids creating a second
/// UC high-window alias beside the default WB direct map.
pub fn map_permanent_boot_mmio_uncached(phys_addr: u64, size: usize) -> Option<u64> {
    let end = phys_addr.checked_add(size as u64)?;
    if size == 0 || end > DIRECT_MAP_PHYS_LIMIT {
        return None;
    }
    if !update_direct_map_range_flags_batched(
        phys_addr,
        size,
        MMIO_UNCACHED_FLAGS,
        PageTableFlags::NO_CACHE | PageTableFlags::WRITE_THROUGH | WRITE_COMBINE_BIT,
    ) {
        return None;
    }
    Some(higher_half_addr(phys_addr))
}

/// Admit one high-window range against a physical-address ceiling.
///
/// Every caller reaches here with a device-derived address: a PCI BAR, an
/// ivshmem aperture, or a field a driver domain wrote. A range the CPU cannot
/// address must be rejected here, because the page-table entry built from it
/// would otherwise be constructed from an unencodable address and abort the
/// kernel on untrusted input.
const fn high_window_range_is_admissible(phys_addr: u64, size: usize, limit: u64) -> bool {
    size != 0
        && phys_addr >= DIRECT_MAP_PHYS_LIMIT
        && match phys_addr.checked_add(size as u64) {
            Some(end) => end <= limit,
            None => false,
        }
}

fn high_window_physical_range_is_admissible(phys_addr: u64, size: usize) -> bool {
    let limit = super::cache_attributes::max_physical_address();
    if high_window_range_is_admissible(phys_addr, size, limit) {
        return true;
    }
    if size != 0 && phys_addr >= DIRECT_MAP_PHYS_LIMIT {
        // Debugcon, not the text ring: a rejected device range is the only
        // record that a driver silently lost its aperture, and the acceptance
        // harness can read it.
        let mut line = alloc::format!(
            "kernel: mmio range rejected phys={phys_addr:#x} size={size:#x} limit={limit:#x}"
        );
        line.push('\n');
        crate::debug::write_debugcon_only_line(line.as_bytes());
    }
    false
}

pub fn unmap_mmio_range(virt_addr: u64, size: usize) -> bool {
    if size == 0 {
        return false;
    }

    let virt_base = virt_addr & !(HUGE_2MIB - 1);
    let offset = virt_addr - virt_base;
    let span = match offset.checked_add(size.saturating_sub(1) as u64) {
        Some(span) => span,
        None => return false,
    };
    let block_count = (span / HUGE_2MIB + 1) as usize;

    let _tlb_guard = kernel_hal::api::arch::tlb::begin_global_mapping_mutation();
    interrupts::without_interrupts(|| {
        let mut pml4 = KERNEL_PML4.lock();
        pml4.unmap_mmio_blocks(virt_base, block_count)
    })
}

pub(crate) unsafe fn phys_to_table_ref(phys: PhysAddr) -> &'static PageTable {
    // SAFETY: contract of this `unsafe fn`: `phys` names a live, 4 KiB-aligned
    // page-table frame in the direct map (`higher_half_addr`); `PageTable` is
    // exactly that 4 KiB layout. Aliasing is the caller's, as for `_mut` below.
    unsafe { &*(higher_half_addr(phys.as_u64()) as *const PageTable) }
}

pub(crate) unsafe fn phys_to_table_mut(phys: PhysAddr) -> &'static mut PageTable {
    // SAFETY: contract of this `unsafe fn`: `phys` names a live, 4 KiB-aligned
    // page-table frame in the direct map; the caller guarantees no other reference
    // to that table exists (mutation guard / fresh frame / KERNEL_PML4 lock).
    unsafe { &mut *(higher_half_addr(phys.as_u64()) as *mut PageTable) }
}

pub fn capture_boot_cpu_cache_attributes() -> bool {
    super::cache_attributes::capture_boot_cpu_cache_attributes()
}

pub fn initialize_application_processor_cache_attributes() -> bool {
    super::cache_attributes::initialize_application_processor_cache_attributes()
}

fn kernel_virtual_to_physical(addr: u64) -> u64 {
    crate::lowlevel::address::lower_half_addr(addr)
}

/// One-way BSP high-entry seal, before interrupts, APs, or user roots exist.
/// Low identity mappings remain for physical boot metadata and the AP trampoline,
/// but no fixed-address alias of kernel image text remains executable.
pub fn seal_kernel_image_aliases(boot_info_ptr: *const BootInfo) {
    let rip = kernel_hal::api::current_rip();
    let image = crate::lowlevel::address::kernel_image_addr(KERNEL_LOAD_BIAS_MIN);
    assert!(
        rip >= image && rip < image + MAX_KERNEL_IMAGE_SIZE,
        "kernel aliases may only be sealed from the randomized image"
    );
    interrupts::without_interrupts(|| {
        if let Err(err) = KERNEL_PML4
            .lock()
            .protect_loaded_kernel_image(boot_info_ptr, true)
        {
            panic!("fixed kernel image aliases could not be sealed NX: {err}");
        }
        tlb::flush_all();
    });
    #[cfg(rustos_lifecycle_trace)]
    crate::debug::println_fmt(format_args!("aslr: kernel base={:#x} pc={:#x}", image, rip));
}

fn kernel_image_slot_count(size: u64) -> Option<u64> {
    if size == 0 || size > MAX_KERNEL_IMAGE_SIZE {
        return None;
    }
    Some((crate::lowlevel::address::KERNEL_IMAGE_WINDOW_SIZE - size) / HUGE_2MIB + 1)
}

fn kernel_image_base_for_slot(size: u64, slot: u64) -> Option<u64> {
    if slot >= kernel_image_slot_count(size)? {
        return None;
    }
    Some(crate::lowlevel::address::KERNEL_IMAGE_WINDOW + slot * HUGE_2MIB)
}

fn read_kernel_program_header(
    physical_base: u64,
    header: &RawElfHeader<LittleEndian>,
    index: usize,
) -> Result<RawProgramHeader<LittleEndian>, &'static str> {
    if header.e_phentsize.get(ELF_ENDIAN) as usize != ELF64_PROGRAM_HEADER_SIZE {
        return Err("kernel ELF phentsize invalid");
    }
    let address = physical_base
        .checked_add(header.e_phoff.get(ELF_ENDIAN))
        .and_then(|value| value.checked_add((index * ELF64_PROGRAM_HEADER_SIZE) as u64))
        .ok_or("kernel ELF phdr overflow")?;
    read_raw_program_header_at(address)
}

fn align_down(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value & !(align - 1)
}

fn align_up(value: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    value
        .checked_add(align - 1)
        .map(|aligned| aligned & !(align - 1))
}

fn find_loaded_kernel_image(
    boot_info_ptr: *const BootInfo,
) -> Result<(u64, RawElfHeader<LittleEndian>), &'static str> {
    if let Some(load_bias) = loaded_kernel_load_bias_from_boot_info(boot_info_ptr) {
        let header = read_raw_elf_header_at(load_bias)?;
        if header.e_ident.magic == objelf::ELFMAG
            && header.e_ident.class == objelf::ELFCLASS64
            && header.e_ident.data == objelf::ELFDATA2LSB
            && header.e_version.get(ELF_ENDIAN) == objelf::EV_CURRENT as u32
            && header.e_machine.get(ELF_ENDIAN) == objelf::EM_X86_64
        {
            return Ok((load_bias, header));
        }
        return Err("boot info kernel image load bias does not point at a valid ELF header");
    }

    let scan_end = KERNEL_LOAD_BIAS_MIN
        .checked_add(MAX_KERNEL_PHYSICAL_KASLR_SLIDE)
        .ok_or("kernel ELF scan window overflow")?;

    let mut candidate = KERNEL_LOAD_BIAS_MIN;
    while candidate <= scan_end {
        let header = read_raw_elf_header_at(candidate)?;
        if header.e_ident.magic == objelf::ELFMAG
            && header.e_ident.class == objelf::ELFCLASS64
            && header.e_ident.data == objelf::ELFDATA2LSB
            && header.e_version.get(ELF_ENDIAN) == objelf::EV_CURRENT as u32
            && header.e_machine.get(ELF_ENDIAN) == objelf::EM_X86_64
        {
            return Ok((candidate, header));
        }
        candidate = candidate.saturating_add(PAGE_4KIB);
    }

    Err("loaded kernel ELF header not found in expected scan window")
}

fn loaded_kernel_load_bias_from_boot_info(boot_info_ptr: *const BootInfo) -> Option<u64> {
    // SAFETY: `boot_info_ptr` is the loader-handed BootInfo, identity-mapped and
    // aligned; `from_ptr` rejects null/misaligned values and validates the fields.
    // Early boot is single-CPU, so nothing mutates it while borrowed.
    let boot_info = unsafe { BootInfo::from_ptr(boot_info_ptr) }.ok()?;
    let image = boot_info.nucleus_image;
    image.is_present().then_some(image.load_bias)
}

fn read_raw_elf_header_at(phys_addr: u64) -> Result<RawElfHeader<LittleEndian>, &'static str> {
    // SAFETY: `phys_addr` is a candidate kernel-image base inside the loader's low
    // identity map (boot info bias, or a scan within the bounded KASLR window), so
    // the 64-byte range is readable; it is only read as bytes, never as a reference
    // to a typed value, and nothing writes the header concurrently.
    let bytes = unsafe { slice::from_raw_parts(phys_addr as *const u8, ELF64_HEADER_SIZE) };
    if bytes.len() < ELF64_HEADER_SIZE {
        return Err("kernel ELF header is truncated");
    }
    // SAFETY: `bytes` holds exactly `ELF64_HEADER_SIZE` readable bytes and the ELF
    // header is plain data valid for any bit pattern; `read_unaligned` makes no
    // alignment assumption about the physical address.
    Ok(unsafe { (bytes.as_ptr() as *const RawElfHeader<LittleEndian>).read_unaligned() })
}

fn read_raw_program_header_at(
    phys_addr: u64,
) -> Result<RawProgramHeader<LittleEndian>, &'static str> {
    // SAFETY: `phys_addr` is `load_bias + e_phoff + index * phentsize` inside the
    // loader-placed kernel image (identity-mapped), so the range is readable; it is
    // read as bytes only, and the image headers are never written afterwards.
    let bytes = unsafe { slice::from_raw_parts(phys_addr as *const u8, ELF64_PROGRAM_HEADER_SIZE) };
    if bytes.len() < ELF64_PROGRAM_HEADER_SIZE {
        return Err("kernel ELF program header is truncated");
    }
    // SAFETY: `bytes` holds exactly `ELF64_PROGRAM_HEADER_SIZE` readable bytes and
    // the program header is plain data valid for any bit pattern; unaligned read.
    Ok(unsafe { (bytes.as_ptr() as *const RawProgramHeader<LittleEndian>).read_unaligned() })
}

fn segment_phys_addr(
    load_bias: u64,
    elf_type: u16,
    program_header: &RawProgramHeader<LittleEndian>,
) -> Result<u64, &'static str> {
    if elf_type == objelf::ET_DYN {
        return load_bias
            .checked_sub(KERNEL_LOAD_BIAS_MIN)
            .and_then(|bias| bias.checked_add(program_header.p_vaddr.get(ELF_ENDIAN)))
            .ok_or("kernel PT_LOAD relocated address overflow");
    }

    let physical = program_header.p_paddr.get(ELF_ENDIAN);
    if physical != 0 {
        Ok(physical)
    } else {
        Ok(program_header.p_vaddr.get(ELF_ENDIAN))
    }
}

fn find_dynamic_segment(
    load_bias: u64,
    header: &RawElfHeader<LittleEndian>,
) -> Result<Option<DynamicSegmentInfo>, &'static str> {
    let elf_type = header.e_type.get(ELF_ENDIAN);
    let phoff = usize::try_from(header.e_phoff.get(ELF_ENDIAN))
        .map_err(|_| "kernel ELF dynamic phoff overflow")?;
    let phentsize = usize::from(header.e_phentsize.get(ELF_ENDIAN));
    let phnum = usize::from(header.e_phnum.get(ELF_ENDIAN));
    if phentsize != ELF64_PROGRAM_HEADER_SIZE {
        return Err("kernel ELF dynamic phentsize is invalid");
    }

    for index in 0..phnum {
        let ph_phys = load_bias
            .checked_add(phoff as u64)
            .and_then(|value| value.checked_add((index * phentsize) as u64))
            .ok_or("kernel ELF dynamic phdr address overflow")?;
        let ph = read_raw_program_header_at(ph_phys)?;
        if ph.p_type.get(ELF_ENDIAN) != objelf::PT_DYNAMIC {
            continue;
        }

        let addr = segment_phys_addr(load_bias, elf_type, &ph)?;
        let size = usize::try_from(ph.p_memsz.get(ELF_ENDIAN))
            .map_err(|_| "kernel ELF dynamic segment size overflow")?;
        if size == 0 {
            return Err("kernel ELF dynamic segment is empty");
        }
        return Ok(Some(DynamicSegmentInfo { addr, size }));
    }

    Ok(None)
}

fn parse_dynamic_relocation_table(
    header: &RawElfHeader<LittleEndian>,
    load_bias: u64,
    dynamic: DynamicSegmentInfo,
) -> Result<Option<DynamicRelocationTable>, &'static str> {
    let elf_type = header.e_type.get(ELF_ENDIAN);
    let entry_count = dynamic.size / ELF64_DYNAMIC_ENTRY_SIZE;
    let mut rela_addr = None;
    let mut rela_size = None;
    let mut rela_ent = None;

    for index in 0..entry_count {
        let entry_addr = dynamic
            .addr
            .checked_add((index * ELF64_DYNAMIC_ENTRY_SIZE) as u64)
            .ok_or("kernel ELF dynamic entry address overflow")?;
        let tag = read_i64_from_memory(entry_addr);
        let value = read_u64_from_memory(entry_addr + 8);
        match tag {
            DT_NULL => break,
            DT_RELA => {
                rela_addr = Some(if elf_type == objelf::ET_DYN {
                    load_bias
                        .checked_sub(KERNEL_LOAD_BIAS_MIN)
                        .and_then(|bias| bias.checked_add(value))
                        .ok_or("kernel ELF rela address overflow")?
                } else {
                    value
                });
            }
            DT_RELASZ => {
                rela_size =
                    Some(usize::try_from(value).map_err(|_| "kernel ELF rela size overflow")?);
            }
            DT_RELAENT => {
                rela_ent =
                    Some(usize::try_from(value).map_err(|_| "kernel ELF rela ent size overflow")?);
            }
            _ => {}
        }
    }

    let Some(addr) = rela_addr else {
        return Ok(None);
    };
    let Some(size) = rela_size else {
        return Ok(None);
    };
    if size == 0 {
        return Ok(None);
    }
    if rela_ent.unwrap_or(ELF64_RELA_ENTRY_SIZE) != ELF64_RELA_ENTRY_SIZE {
        return Err("kernel ELF rela entry size is unsupported");
    }
    if size % ELF64_RELA_ENTRY_SIZE != 0 {
        return Err("kernel ELF rela size is not aligned");
    }
    Ok(Some(DynamicRelocationTable { addr, size }))
}

fn rebase_loaded_kernel_image_to_higher_half(
    boot_info_ptr: *const BootInfo,
) -> Result<(), &'static str> {
    let (load_bias, header) = find_loaded_kernel_image(boot_info_ptr)?;
    if header.e_type.get(ELF_ENDIAN) != objelf::ET_DYN {
        return Err("KASLR kernel must be ET_DYN");
    }

    let Some(dynamic) = find_dynamic_segment(load_bias, &header)? else {
        return Err("kernel ELF PT_DYNAMIC segment not found");
    };
    let Some(relocations) = parse_dynamic_relocation_table(&header, load_bias, dynamic)? else {
        return Err("KASLR kernel requires relative relocations");
    };

    let high_bias = crate::lowlevel::address::kernel_image_addr(load_bias)
        .checked_sub(KERNEL_LOAD_BIAS_MIN)
        .ok_or("kernel image bias overflow")?;
    #[cfg(rustos_kcov)]
    nucleus_core::kcov::set_text_slide(high_bias);
    let rela_count = relocations.size / ELF64_RELA_ENTRY_SIZE;
    let mut applied = 0usize;
    for index in 0..rela_count {
        let entry_addr = relocations
            .addr
            .checked_add((index * ELF64_RELA_ENTRY_SIZE) as u64)
            .ok_or("kernel ELF rela entry overflow")?;
        let offset = read_u64_from_memory(entry_addr);
        let info = read_u64_from_memory(entry_addr + 8);
        let addend = read_i64_from_memory(entry_addr + 16);

        let target = load_bias
            .checked_sub(KERNEL_LOAD_BIAS_MIN)
            .and_then(|bias| bias.checked_add(offset))
            .ok_or("kernel ELF relocation target overflow")?;
        let rebased = kernel_relative_relocation_value(info, high_bias, addend)?;
        write_u64_to_memory(target, rebased);
        applied += 1;
    }

    crate::debug::boot_trace::println_fmt(format_args!(
        "kernel: rebased {} kernel relative relocations to higher half",
        applied
    ));
    Ok(())
}

fn kernel_relative_relocation_value(
    info: u64,
    bias: u64,
    addend: i64,
) -> Result<u64, &'static str> {
    if (info as u32) != R_X86_64_RELATIVE {
        return Err("kernel ELF contains unsupported relocation type");
    }
    if (info >> 32) != 0 {
        return Err("kernel ELF relative relocation references a symbol");
    }
    add_signed_u64(bias, addend).ok_or("kernel ELF relocation rebased value overflow")
}

fn kernel_alias_program_flags(program_flags: u32, sealed: bool) -> u32 {
    if sealed {
        program_flags & !objelf::PF_X
    } else if program_flags & objelf::PF_X == 0 {
        program_flags | objelf::PF_W
    } else {
        program_flags
    }
}

fn kernel_segment_flag_delta(
    program_flags: u32,
) -> Result<(PageTableFlags, PageTableFlags), &'static str> {
    let writable = (program_flags & objelf::PF_W) != 0;
    let executable = (program_flags & objelf::PF_X) != 0;
    if writable && executable {
        return Err("kernel PT_LOAD segment must not be writable and executable");
    }

    if executable {
        Ok((
            PageTableFlags::empty(),
            PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
        ))
    } else if writable {
        Ok((
            PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
            PageTableFlags::empty(),
        ))
    } else {
        Ok((PageTableFlags::NO_EXECUTE, PageTableFlags::WRITABLE))
    }
}

fn add_signed_u64(base: u64, offset: i64) -> Option<u64> {
    if offset >= 0 {
        base.checked_add(offset as u64)
    } else {
        base.checked_sub(offset.unsigned_abs())
    }
}

fn read_i64_from_memory(addr: u64) -> i64 {
    // SAFETY: `addr` is a dynamic/rela entry address inside the loader-placed,
    // trusted kernel image (checked arithmetic at callers), identity-mapped and
    // readable in the BSP early-boot window; unaligned read of plain data.
    unsafe { (addr as *const i64).read_unaligned() }
}

fn read_u64_from_memory(addr: u64) -> u64 {
    // SAFETY: same trusted-image dynamic/rela entry read as `read_i64_from_memory`.
    unsafe { (addr as *const u64).read_unaligned() }
}

fn write_u64_to_memory(addr: u64, value: u64) {
    // SAFETY: `addr` is a relative-relocation target (`load_bias - 2 MiB + r_offset`)
    // in the trusted kernel image's relocation-bearing data, which stays writable
    // and identity-mapped until the NX seal; BSP-only before other CPUs exist.
    unsafe { (addr as *mut u64).write_unaligned(value) }
}

fn mmio_slot_base(slot: usize) -> u64 {
    MMIO_WINDOW_BASE + slot as u64 * HUGE_2MIB
}

fn physical_mapping_cache_flags(cache_mode: PhysicalMappingCacheMode) -> PageTableFlags {
    match cache_mode {
        PhysicalMappingCacheMode::WriteBack => PageTableFlags::empty(),
        PhysicalMappingCacheMode::Uncached => MMIO_UNCACHED_FLAGS,
        PhysicalMappingCacheMode::WriteCombine => MMIO_WRITE_COMBINE_FLAGS,
    }
}

fn map_physical_range_internal(
    phys_addr: u64,
    size: usize,
    cache_mode: PhysicalMappingCacheMode,
) -> Option<u64> {
    // Physical memory below this boundary already has a direct-map alias.
    // Only the permanent boot-MMIO path or io-manager's cache registry may
    // retype it; a second high-window mapping would evade global cache-mode
    // ownership and could create a WB/UC/WC alias.
    if !high_window_physical_range_is_admissible(phys_addr, size) {
        return None;
    }

    let phys_block = phys_addr / HUGE_2MIB;
    let offset = phys_addr % HUGE_2MIB;
    let last = phys_addr.checked_add(size.saturating_sub(1) as u64)?;
    let last_block = last / HUGE_2MIB;
    let block_count = (last_block - phys_block + 1) as usize;
    let flags = physical_mapping_cache_flags(cache_mode);

    let _tlb_guard = kernel_hal::api::arch::tlb::begin_global_mapping_mutation();
    interrupts::without_interrupts(|| {
        let mut pml4 = KERNEL_PML4.lock();
        pml4.ensure_current_root_mmio_window_entry();
        pml4.map_mmio_blocks(phys_block, block_count, flags)
            .map(|virt_base| virt_base + offset)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_memory_mapping_is_write_back_not_mmio_or_write_combining() {
        assert_eq!(
            physical_mapping_cache_flags(PhysicalMappingCacheMode::WriteBack),
            PageTableFlags::empty()
        );
        assert_eq!(
            physical_mapping_cache_flags(PhysicalMappingCacheMode::Uncached),
            PageTableFlags::NO_CACHE
        );
        assert_eq!(
            physical_mapping_cache_flags(PhysicalMappingCacheMode::WriteCombine),
            WRITE_COMBINE_BIT
        );
    }

    #[test]
    fn high_window_never_aliases_a_direct_mapped_physical_range() {
        const LIMIT: u64 = 1 << 46;
        assert!(!high_window_range_is_admissible(
            DIRECT_MAP_PHYS_LIMIT - PAGE_4KIB,
            PAGE_4KIB as usize,
            LIMIT
        ));
        assert!(high_window_range_is_admissible(
            DIRECT_MAP_PHYS_LIMIT,
            PAGE_4KIB as usize,
            LIMIT
        ));
        assert!(!high_window_range_is_admissible(
            u64::MAX - PAGE_4KIB + 1,
            PAGE_4KIB as usize,
            LIMIT
        ));
    }

    #[test]
    fn a_device_range_above_the_addressable_ceiling_is_rejected_not_mapped() {
        const LIMIT: u64 = 1 << 46;
        // The exact last addressable page is still admissible.
        assert!(high_window_range_is_admissible(
            LIMIT - PAGE_4KIB,
            PAGE_4KIB as usize,
            LIMIT
        ));
        // One page past it is not, and neither is a range that only ends past
        // it. Both are what an unrestored BAR probe mask decodes to.
        assert!(!high_window_range_is_admissible(
            LIMIT,
            PAGE_4KIB as usize,
            LIMIT
        ));
        assert!(!high_window_range_is_admissible(
            LIMIT - PAGE_4KIB,
            2 * PAGE_4KIB as usize,
            LIMIT
        ));
        assert!(!high_window_range_is_admissible(
            0xffff_ffff_0000_0000,
            PAGE_4KIB as usize,
            LIMIT
        ));
    }

    #[test]
    fn direct_map_update_bounds_are_aligned_nonempty_and_nonwrapping() {
        assert_eq!(
            direct_map_update_bounds(0x2_001, 1),
            Some((0x2_000, 0x3_000))
        );
        assert_eq!(direct_map_update_bounds(0x2_000, 0), None);
        assert_eq!(direct_map_update_bounds(u64::MAX, 2), None);
        assert_eq!(direct_map_update_bounds(DIRECT_MAP_PHYS_LIMIT, 1), None);
        assert_eq!(
            direct_map_update_bounds(DIRECT_MAP_PHYS_LIMIT - 1, 1),
            Some((DIRECT_MAP_PHYS_LIMIT - PAGE_4KIB, DIRECT_MAP_PHYS_LIMIT))
        );
    }

    #[test]
    fn kernel_image_slots_are_aligned_bounded_and_cover_the_image_window() {
        use crate::lowlevel::address::{KERNEL_IMAGE_WINDOW, KERNEL_IMAGE_WINDOW_SIZE};
        for size in [
            PAGE_4KIB,
            HUGE_2MIB,
            37 * HUGE_2MIB + PAGE_4KIB,
            MAX_KERNEL_IMAGE_SIZE,
        ] {
            let count = kernel_image_slot_count(size).expect("admitted image size");
            assert!(count > (1 << 17));
            for slot in [0, 1, count / 2, count - 1] {
                let base = kernel_image_base_for_slot(size, slot).unwrap();
                assert_eq!(base % HUGE_2MIB, 0);
                assert_eq!((base >> 39) & 511, KERNEL_IMAGE_PML4_INDEX as u64);
                assert!(base >= KERNEL_IMAGE_WINDOW);
                assert!(base + size <= KERNEL_IMAGE_WINDOW + KERNEL_IMAGE_WINDOW_SIZE);
                assert!(((base + size - 1) >> 30) - (base >> 30) <= 1);
            }
            assert_eq!(kernel_image_base_for_slot(size, count), None);
        }
        assert_eq!(kernel_image_slot_count(0), None);
        assert_eq!(kernel_image_slot_count(MAX_KERNEL_IMAGE_SIZE + 1), None);
        assert_eq!(kernel_image_slot_count(u64::MAX), None);
    }

    #[test]
    fn kernel_static_pie_program_headers_use_link_base_not_header_physical_base_as_elf_bias() {
        // The ELF is linked at 2 MiB, not zero: its actual ELF load bias is
        // header_physical - 2 MiB. BootInfo still names the physical header.
        // SAFETY: unit test; `RawProgramHeader` is plain integer fields, so all-zero
        // bytes are a valid value.
        let mut ph: RawProgramHeader<LittleEndian> = unsafe { core::mem::zeroed() };
        ph.p_vaddr.set(ELF_ENDIAN, KERNEL_LOAD_BIAS_MIN + 0x123000);
        assert_eq!(
            segment_phys_addr(KERNEL_LOAD_BIAS_MIN, objelf::ET_DYN, &ph),
            Ok(0x323000)
        );
        assert_eq!(
            segment_phys_addr(KERNEL_LOAD_BIAS_MIN + HUGE_2MIB, objelf::ET_DYN, &ph),
            Ok(0x523000)
        );
        assert!(segment_phys_addr(KERNEL_LOAD_BIAS_MIN - 1, objelf::ET_DYN, &ph).is_err());
    }

    #[test]
    fn kernel_relative_relocations_rebase_code_and_data_and_reject_other_authority() {
        let base = crate::lowlevel::address::KERNEL_IMAGE_WINDOW + 173 * HUGE_2MIB;
        let bias = base - KERNEL_LOAD_BIAS_MIN;
        for addend in [
            KERNEL_LOAD_BIAS_MIN + 0x1000,
            KERNEL_LOAD_BIAS_MIN + 0x400000,
        ] {
            assert_eq!(
                kernel_relative_relocation_value(8, bias, addend as i64),
                Ok(base + addend - KERNEL_LOAD_BIAS_MIN)
            );
            assert_eq!(
                kernel_relative_relocation_value(8, 0, addend as i64),
                Ok(addend)
            );
        }
        assert!(kernel_relative_relocation_value(1, bias, 0).is_err());
        assert!(kernel_relative_relocation_value((1 << 32) | 8, bias, 0).is_err());
        assert!(kernel_relative_relocation_value(8, u64::MAX, 1).is_err());
        assert!(kernel_relative_relocation_value(8, 0, -1).is_err());
    }

    #[test]
    fn kernel_image_fixed_aliases_become_nx_and_keep_final_write_authority() {
        for flags in [
            objelf::PF_R | objelf::PF_X,
            objelf::PF_R,
            objelf::PF_R | objelf::PF_W,
        ] {
            let initial = kernel_alias_program_flags(flags, false);
            assert_eq!(initial & objelf::PF_X, flags & objelf::PF_X);
            if flags & objelf::PF_X == 0 {
                assert_ne!(initial & objelf::PF_W, 0);
            }
            let sealed = kernel_alias_program_flags(flags, true);
            assert_eq!(sealed & objelf::PF_X, 0);
            assert_eq!(sealed & objelf::PF_W, flags & objelf::PF_W);
            let (add, remove) = kernel_segment_flag_delta(sealed).unwrap();
            assert!(add.contains(PageTableFlags::NO_EXECUTE));
            assert_eq!(
                remove.contains(PageTableFlags::WRITABLE),
                flags & objelf::PF_W == 0
            );
        }
    }

    #[test]
    fn kernel_segment_protection_rejects_writable_executable_authority() {
        assert!(kernel_segment_flag_delta(objelf::PF_W | objelf::PF_X).is_err());

        let (exec_add, exec_remove) =
            kernel_segment_flag_delta(objelf::PF_X).expect("executable segment");
        assert!(!exec_add.contains(PageTableFlags::WRITABLE));
        assert!(exec_remove.contains(PageTableFlags::WRITABLE));
        assert!(exec_remove.contains(PageTableFlags::NO_EXECUTE));

        let (write_add, _) = kernel_segment_flag_delta(objelf::PF_W).expect("writable segment");
        assert!(write_add.contains(PageTableFlags::WRITABLE));
        assert!(write_add.contains(PageTableFlags::NO_EXECUTE));
    }
}
