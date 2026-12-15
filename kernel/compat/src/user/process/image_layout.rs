//! Pure address arithmetic for the in-kernel Linux ELF bootstrap loader.
//!
//! - **Owner:** `process::linux` calls these for every byte-derived `PT_LOAD`
//!   bounds computation, static-PIE bias choice, initial TLS layout and
//!   relocation target. The file depends only on `core` so the ring-proof lane
//!   (`formal/ring-proofs.d/kload_image_layout.tsv`) proves the shipped code.
//! - **Boundary:** every input is an untrusted ELF field; every result is
//!   either `None`/`Err` or lies inside `[user_base, user_end)`.
//! - **Forbidden:** unchecked `+`/`-`/`*` on ELF-derived values, and handing a
//!   non-canonical address to `VirtAddr::new` (it panics).

pub(super) const PAGE: u64 = 4096;
pub(super) const INITIAL_TLS_TCB_ALIGN: u64 = 16;
pub(super) const INITIAL_TLS_TCB_SIZE: u64 = 64;
pub(super) const INITIAL_TLS_DTV_SIZE: u64 = 32;

pub(super) fn align_down(value: u64, align: u64) -> u64 {
    debug_assert!(align.is_power_of_two());
    value & !(align - 1)
}

/// `None` on overflow or when `align` is not a power of two.
pub(super) fn align_up(value: u64, align: u64) -> Option<u64> {
    if !align.is_power_of_two() {
        return None;
    }
    value
        .checked_add(align - 1)
        .map(|aligned| aligned & !(align - 1))
}

/// Static-PIE slot count: 64 GiB of placement window split by `alignment`
/// (a power of two in `[PAGE, 1 GiB]`, so a bias keeps page congruence).
pub(super) fn static_pie_slots(alignment: u64) -> Option<u64> {
    if !alignment.is_power_of_two() || alignment < PAGE || alignment > (1 << 30) {
        return None;
    }
    Some((1_u64 << 36) / alignment)
}

/// Load bias placing the lowest `PT_LOAD` page `min_load_addr` at
/// `align_up(preferred_base, alignment) + slot * alignment` plus its offset
/// inside an `alignment` block. `slot` may equal the slot count.
pub(super) fn static_pie_load_bias(
    preferred_base: u64,
    min_load_addr: u64,
    alignment: u64,
    slot: u64,
) -> Option<u64> {
    let slots = static_pie_slots(alignment)?;
    if slot > slots {
        return None;
    }
    let base = align_up(preferred_base, alignment)
        .and_then(|base| base.checked_add(slot * alignment))
        .and_then(|base| base.checked_add(min_load_addr & (alignment - 1)))?;
    base.checked_sub(min_load_addr)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SegmentBounds {
    pub(super) addr: u64,
    pub(super) end: u64,
    pub(super) page_base: u64,
    pub(super) page_end: u64,
    pub(super) page_file_offset: usize,
    pub(super) page_file_end: usize,
}

/// `PT_LOAD` bounds. `vaddr`/`file_offset`/`file_size`/`mem_size` are the raw
/// program-header fields. `user_end` must be page aligned.
pub(super) fn segment_bounds(
    vaddr: u64,
    load_bias: u64,
    file_offset: u64,
    file_size: u64,
    mem_size: u64,
    image_len: usize,
    user_base: u64,
    user_end: u64,
) -> Result<SegmentBounds, &'static str> {
    let file_size = usize::try_from(file_size).map_err(|_| "segment file size out of range")?;
    let mem_size = usize::try_from(mem_size).map_err(|_| "segment memory size out of range")?;
    let file_offset =
        usize::try_from(file_offset).map_err(|_| "segment file offset out of range")?;
    if mem_size == 0 {
        return Err("PT_LOAD segment has zero memory size");
    }
    if file_size > mem_size {
        return Err("segment file size exceeds memory size");
    }
    let file_end = file_offset
        .checked_add(file_size)
        .ok_or("segment file bounds overflow")?;
    if file_end > image_len {
        return Err("segment file range is outside ELF image");
    }
    let addr = vaddr
        .checked_add(load_bias)
        .ok_or("segment address overflow")?;
    if !(user_base..user_end).contains(&addr) {
        return Err("segment address is outside the supported user range");
    }
    let end = addr
        .checked_add(mem_size as u64)
        .ok_or("segment address overflow")?;
    if end > user_end {
        return Err("segment address exceeds the supported user range");
    }
    let page_base = align_down(addr, PAGE);
    let page_end = align_up(end, PAGE).ok_or("segment page alignment overflow")?;
    let page_file_offset = usize::try_from(align_down(file_offset as u64, PAGE))
        .map_err(|_| "segment page file offset out of range")?;
    let page_file_end = if file_size == 0 {
        page_file_offset
    } else {
        file_end
    };
    Ok(SegmentBounds {
        addr,
        end,
        page_base,
        page_end,
        page_file_offset,
        page_file_end,
    })
}

/// Page-granular copy-in places file byte `offset` at `vaddr`, so congruence
/// modulo the page size is required even when p_align is 0/1.
pub(super) fn segment_vaddr_offset_congruent(vaddr: u64, offset: u64, align: u64) -> bool {
    let mask = core::cmp::max(align, PAGE) - 1;
    (vaddr ^ offset) & mask == 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TlsLayout {
    pub(super) align: u64,
    pub(super) mapping_base: u64,
    pub(super) mapping_size: u64,
    pub(super) tls_block_base: u64,
    pub(super) thread_pointer: u64,
    pub(super) tcb_base: u64,
    pub(super) dtv_base: u64,
}

/// Initial-exec TLS block, TCB and DTV placed after the loaded image.
/// `mem_size` is PT_TLS `p_memsz`; `align` is its (power of two) alignment.
pub(super) fn initial_tls_layout(
    mem_size: u64,
    align: u64,
    max_loaded_end: u64,
    user_end: u64,
) -> Option<TlsLayout> {
    let mapping_base = align_up(max_loaded_end, PAGE)?;
    let tls_align = align.max(1);
    let tls_block_size = align_up(mem_size, tls_align)?;
    let thread_pointer_align = core::cmp::max(tls_align, INITIAL_TLS_TCB_ALIGN);
    let tls_end_hint = mapping_base.checked_add(tls_block_size)?;
    let thread_pointer = align_up(tls_end_hint, thread_pointer_align)?;
    let tls_block_base = thread_pointer.checked_sub(tls_block_size)?;
    let tcb_base = thread_pointer;
    let dtv_base = tcb_base.checked_add(INITIAL_TLS_TCB_SIZE)?;
    let mapping_end_hint = dtv_base.checked_add(INITIAL_TLS_DTV_SIZE)?;
    let mapping_end = align_up(mapping_end_hint, PAGE)?;
    if mapping_end > user_end {
        return None;
    }
    Some(TlsLayout {
        align: tls_align,
        mapping_base,
        mapping_size: mapping_end - mapping_base,
        tls_block_base,
        thread_pointer,
        tcb_base,
        dtv_base,
    })
}

/// Address of an 8-byte static-PIE relocation write: the whole word must lie
/// in `[user_base, user_end)` (an out-of-range value would reach
/// `VirtAddr::new`, which panics on a non-canonical address).
pub(super) fn relocation_target(
    offset: u64,
    load_bias: u64,
    user_base: u64,
    user_end: u64,
) -> Option<u64> {
    let target = offset.checked_add(load_bias)?;
    let end = target.checked_add(8)?;
    if target < user_base || end > user_end {
        return None;
    }
    Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 1 << 39;
    const END: u64 = 2 << 39;

    #[test]
    fn relocation_target_rejects_noncanonical_and_straddling_words() {
        // Regression: `offset + bias` reached `VirtAddr::new`, which panics on a
        // non-canonical address, before any range check.
        assert_eq!(relocation_target(0x0000_8000_0000_0000, 0, BASE, END), None);
        assert_eq!(relocation_target(u64::MAX, 8, BASE, END), None);
        assert_eq!(relocation_target(END - 4, 0, BASE, END), None);
        assert_eq!(relocation_target(BASE - 8, 0, BASE, END), None);
        assert_eq!(relocation_target(END - 8, 0, BASE, END), Some(END - 8));
    }

    #[test]
    fn static_pie_bias_requires_a_page_multiple_alignment() {
        assert_eq!(static_pie_slots(0), None);
        assert_eq!(static_pie_slots(1), None);
        assert_eq!(static_pie_slots(PAGE), Some(1 << 24));
        assert_eq!(static_pie_slots(1 << 31), None);
        let bias = static_pie_load_bias(BASE, 0x40_0000, 1 << 21, 3).unwrap();
        assert_eq!(bias % (1 << 21), 0);
    }

    #[test]
    fn tls_layout_keeps_block_tcb_and_dtv_inside_the_mapping() {
        let l = initial_tls_layout(0x18, 8, 0x40_2123, END).unwrap();
        assert_eq!(l.mapping_base, 0x40_3000);
        assert_eq!(l.tls_block_base % 8, 0);
        assert_eq!(l.thread_pointer % INITIAL_TLS_TCB_ALIGN, 0);
        assert_eq!(l.mapping_size % PAGE, 0);
        assert!(initial_tls_layout(u64::MAX, 1, 0, END).is_none());
    }
}
