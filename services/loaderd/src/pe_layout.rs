//! Pure bounds arithmetic for the PE64 loader's section placement and export
//! table walk.
//!
//! - **Owner:** `pe_loader.rs` calls these before it slices the staged image;
//!   `rustos-image-admission` already admits the headers, this file bounds the
//!   per-section copy, the mapped page window and the export tables.  Only
//!   `core` is used so `formal/ring-proofs.d/kload_pe_layout.tsv` proves the
//!   shipped code.
//! - **Boundary:** every input is an untrusted header field.  Success means all
//!   derived ranges lie inside the `image_len` byte image.
//! - **Forbidden:** unchecked arithmetic on RVAs/counts, and a table walk that
//!   is not first proved to fit the image.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeLayoutError {
    /// The header describes an image the loader refuses (`ENOEXEC`).
    Malformed,
    /// An address computation overflowed (`EOVERFLOW`).
    Overflow,
}

const PAGE: u64 = 4096;

fn align_up_page(value: u64) -> Result<u64, PeLayoutError> {
    value
        .checked_add(PAGE - 1)
        .map(|v| v & !(PAGE - 1))
        .ok_or(PeLayoutError::Overflow)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionLayout {
    /// `[start, end)` of the image bytes read from the file, if any.
    pub copy: Option<(u64, u64)>,
    /// Page-aligned target address of the mapped window.
    pub target_page_base: u64,
    /// Length of the mapped window (page multiple).
    pub mem_len: u64,
    /// Offset of the window inside the image.
    pub image_offset: u64,
}

/// Placement of one section.  `None` for a section with no bytes.
/// `section_alignment` and `file_alignment` are the optional-header values.
#[allow(clippy::too_many_arguments)]
pub fn section_layout(
    virtual_size: u64,
    virtual_address: u64,
    raw_size: u64,
    raw_offset: u64,
    section_alignment: u64,
    file_alignment: u64,
    minimum_section_rva: u64,
    image_len: u64,
    load_base: u64,
) -> Result<Option<SectionLayout>, PeLayoutError> {
    let section_size = virtual_size.max(raw_size);
    if section_size == 0 {
        return Ok(None);
    }
    // An unaligned load base would leave `image_offset` (and the mapped
    // window) off the page grid of the staged image.
    if load_base % PAGE != 0 {
        return Err(PeLayoutError::Malformed);
    }
    if section_alignment == 0
        || file_alignment == 0
        || virtual_address < minimum_section_rva
        || virtual_address % section_alignment != 0
        || (raw_size != 0 && raw_offset % file_alignment != 0)
    {
        return Err(PeLayoutError::Malformed);
    }
    let section_end = virtual_address
        .checked_add(section_size)
        .ok_or(PeLayoutError::Overflow)?;
    if section_end > image_len {
        return Err(PeLayoutError::Malformed);
    }
    // `raw_size <= section_size`, so the copy end is bounded by `section_end`.
    let copy = if raw_size != 0 {
        let raw_end = virtual_address
            .checked_add(raw_size)
            .ok_or(PeLayoutError::Overflow)?;
        Some((virtual_address, raw_end))
    } else {
        None
    };
    let target_addr = load_base
        .checked_add(virtual_address)
        .ok_or(PeLayoutError::Overflow)?;
    let page_base = target_addr & !(PAGE - 1);
    let page_delta = target_addr - page_base;
    let mem_len = align_up_page(
        page_delta
            .checked_add(section_size)
            .ok_or(PeLayoutError::Overflow)?,
    )?;
    let image_offset = page_base
        .checked_sub(load_base)
        .ok_or(PeLayoutError::Overflow)?;
    Ok(Some(SectionLayout {
        copy,
        target_page_base: page_base,
        mem_len,
        image_offset,
    }))
}

/// Whether the three export tables (`count` entries of 4, 4 and 2 bytes) lie
/// inside an `image_len` byte image.  The name tables are only read when
/// `name_count != 0`.
pub fn export_tables_fit(
    address_of_functions: u32,
    function_count: u32,
    address_of_names: u32,
    name_count: u32,
    address_of_name_ordinals: u32,
    image_len: u64,
) -> bool {
    let functions_end = u64::from(address_of_functions) + u64::from(function_count) * 4;
    let names_end = u64::from(address_of_names) + u64::from(name_count) * 4;
    let ordinals_end = u64::from(address_of_name_ordinals) + u64::from(name_count) * 2;
    functions_end <= image_len
        && (name_count == 0 || (names_end <= image_len && ordinals_end <= image_len))
}

/// Whether `rva` falls in the export directory `[dir_rva, dir_rva + dir_size)`
/// (a forwarder string), `Err` when the directory range itself wraps.
pub fn export_is_forwarder(rva: u32, dir_rva: u32, dir_size: u32) -> Result<bool, PeLayoutError> {
    let end = dir_rva.checked_add(dir_size).ok_or(PeLayoutError::Overflow)?;
    Ok(rva >= dir_rva && rva < end)
}

/// Index of `ordinal` in a function table of `function_count` entries whose
/// first ordinal is `ordinal_base`.
pub fn export_ordinal_index(ordinal: u32, ordinal_base: u32, function_count: usize) -> Option<usize> {
    let index = usize::try_from(ordinal.checked_sub(ordinal_base)?).ok()?;
    (index < function_count).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_load_base_is_refused_not_mis_sliced() {
        // Regression witness: with a load base off the page grid the mapped
        // window started mid-page (`image_offset = va - base % 4096`).
        let r = section_layout(0x100, 0x1000, 0, 0, 0x1000, 0x200, 0x1000, 0x2000, 0x40_0123);
        assert_eq!(r, Err(PeLayoutError::Malformed));
        let ok = section_layout(0x100, 0x1000, 0, 0, 0x1000, 0x200, 0x1000, 0x2000, 0x40_0000);
        assert_eq!(
            ok,
            Ok(Some(SectionLayout {
                copy: None,
                target_page_base: 0x40_1000,
                mem_len: 0x1000,
                image_offset: 0x1000,
            }))
        );
    }

    #[test]
    fn export_tables_must_fit_and_ordinals_index_the_function_table() {
        assert!(export_tables_fit(0x100, 4, 0x200, 2, 0x300, 0x400));
        assert!(!export_tables_fit(u32::MAX, u32::MAX, 0, 0, 0, 1 << 32));
        assert!(!export_tables_fit(0x100, 4, 0x200, 2, 0x3ff, 0x400));
        assert_eq!(export_ordinal_index(5, 3, 4), Some(2));
        assert_eq!(export_ordinal_index(2, 3, 4), None);
        assert_eq!(export_ordinal_index(7, 3, 4), None);
        assert_eq!(export_is_forwarder(0x10, u32::MAX, 2), Err(PeLayoutError::Overflow));
    }
}
