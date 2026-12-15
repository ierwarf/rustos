//! Kani harnesses for the loader/address-space arithmetic extracted into core
//! only files: the kernel ELF bootstrap loader (`image_layout.rs`), the
//! external mapping range helpers (`mapping_range.rs`) and the PE64 section and
//! export-table bounds (`pe_layout.rs`).  Every harness runs the verbatim
//! production file on fully symbolic u64/u32 header fields.

const PAGE: u64 = 4096;

mod image_layout {
    use super::PAGE;
    use crate::kani_src::kload_image_layout::*;

    fn any_pow2(max_shift: u32) -> u64 {
        let shift: u32 = kani::any();
        kani::assume(shift <= max_shift);
        1_u64 << shift
    }

    #[kani::proof]
    fn kload_align_up_is_the_least_aligned_upper_bound() {
        let value: u64 = kani::any();
        let align: u64 = kani::any();
        let result = align_up(value, align);
        if !align.is_power_of_two() {
            assert!(result.is_none());
            return;
        }
        let exact = (value as u128 + align as u128 - 1) / align as u128 * align as u128;
        match result {
            Some(aligned) => {
                kani::cover!(aligned != value);
                assert!(aligned >= value);
                assert!(aligned & (align - 1) == 0);
                assert!(aligned - value < align);
                assert!(aligned as u128 == exact);
            }
            None => {
                kani::cover!(true);
                assert!(exact > u64::MAX as u128);
            }
        }
    }

    #[kani::proof]
    fn kload_segment_bounds_stay_in_user_range_and_image() {
        let vaddr: u64 = kani::any();
        let load_bias: u64 = kani::any();
        let file_offset: u64 = kani::any();
        let file_size: u64 = kani::any();
        let mem_size: u64 = kani::any();
        let image_len: usize = kani::any();
        let user_base: u64 = kani::any();
        let user_end: u64 = kani::any();
        // The kernel's user window is page aligned.
        kani::assume(user_base % PAGE == 0 && user_end % PAGE == 0 && user_base <= user_end);
        // validate_segment_alignment ran first and a page-aligned bias is chosen.
        kani::assume(load_bias % PAGE == 0);
        kani::assume(segment_vaddr_offset_congruent(vaddr, file_offset, 0));
        let result = segment_bounds(
            vaddr, load_bias, file_offset, file_size, mem_size, image_len, user_base, user_end,
        );
        kani::cover!(result.is_ok());
        if let Ok(b) = result {
            assert!(user_base <= b.addr && b.addr < b.end && b.end <= user_end);
            assert!(b.end - b.addr == mem_size);
            assert!(b.page_base <= b.addr && b.addr - b.page_base < PAGE);
            assert!(b.page_base % PAGE == 0 && b.page_end % PAGE == 0);
            assert!(b.end <= b.page_end && b.page_end <= user_end);
            assert!(b.page_base >= user_base);
            assert!(b.page_file_offset <= b.page_file_end);
            assert!(b.page_file_end <= image_len);
            assert!(b.page_file_offset % (PAGE as usize) == 0);
            // File byte `page_file_offset` lands on `page_base`.
            assert!((b.addr - b.page_base) as usize == file_offset as usize - b.page_file_offset);
            // The copied bytes fit inside the mapped pages.
            if b.page_file_end > b.page_file_offset {
                assert!(
                    (b.page_file_end - b.page_file_offset) as u64 <= b.page_end - b.page_base
                );
            }
        }
    }

    #[kani::proof]
    fn kload_static_pie_bias_is_aligned_and_inside_the_slot_window() {
        let preferred_base: u64 = kani::any();
        let min_load_addr: u64 = kani::any();
        kani::assume(min_load_addr % PAGE == 0);
        let alignment = any_pow2(40);
        let slot: u64 = kani::any();
        let result = static_pie_load_bias(preferred_base, min_load_addr, alignment, slot);
        if alignment > (1 << 30) || alignment < PAGE {
            assert!(result.is_none());
            return;
        }
        let slots = static_pie_slots(alignment).unwrap();
        assert!(slots >= 64 || alignment > (1 << 30));
        if let Some(bias) = result {
            kani::cover!(slot == slots);
            assert!(slot <= slots);
            let placed = min_load_addr as u128 + bias as u128;
            let align = alignment as u128;
            assert!(placed >= preferred_base as u128);
            assert!(placed < preferred_base as u128 + (slot as u128 + 2) * align);
            // Page and alignment congruence of the lowest segment survive.
            assert!(bias % alignment == 0);
            assert!(bias % PAGE == 0);
            assert!(placed <= u64::MAX as u128);
        }
    }

    #[kani::proof]
    fn kload_initial_tls_layout_is_ordered_aligned_and_inside_user_space() {
        let mem_size: u64 = kani::any();
        let align_raw = any_pow2(40);
        let align = if kani::any() { 0 } else { align_raw };
        let max_loaded_end: u64 = kani::any();
        let user_end: u64 = kani::any();
        kani::assume(user_end % PAGE == 0);
        let result = initial_tls_layout(mem_size, align, max_loaded_end, user_end);
        kani::cover!(result.is_some());
        if let Some(l) = result {
            let a = align.max(1);
            assert!(l.align == a);
            assert!(l.mapping_base % PAGE == 0 && l.mapping_base >= max_loaded_end);
            assert!(l.mapping_base <= l.tls_block_base);
            assert!(l.tls_block_base % a == 0);
            // The block holds the whole PT_TLS memory image below the TCB.
            assert!(l.tls_block_base as u128 + mem_size as u128 <= l.thread_pointer as u128);
            assert!(l.thread_pointer % a.max(INITIAL_TLS_TCB_ALIGN) == 0);
            assert!(l.tcb_base == l.thread_pointer);
            assert!(l.dtv_base == l.tcb_base + INITIAL_TLS_TCB_SIZE);
            let tail = l.dtv_base as u128 + INITIAL_TLS_DTV_SIZE as u128;
            assert!(tail <= l.mapping_base as u128 + l.mapping_size as u128);
            assert!(l.mapping_size % PAGE == 0);
            assert!(l.mapping_base as u128 + l.mapping_size as u128 <= user_end as u128);
        }
    }

    #[kani::proof]
    fn kload_relocation_target_word_is_inside_user_space() {
        let offset: u64 = kani::any();
        let load_bias: u64 = kani::any();
        let user_base: u64 = kani::any();
        let user_end: u64 = kani::any();
        match relocation_target(offset, load_bias, user_base, user_end) {
            Some(target) => {
                kani::cover!(true);
                assert!(target as u128 == offset as u128 + load_bias as u128);
                assert!(target >= user_base);
                assert!(target as u128 + 8 <= user_end as u128);
            }
            None => {
                kani::cover!(true);
                let target = offset as u128 + load_bias as u128;
                assert!(
                    target + 8 > user_end as u128
                        || target < user_base as u128
                        || target > u64::MAX as u128
                );
            }
        }
    }
}

mod mapping_range {
    use crate::kani_src::kload_mapping_range::*;

    #[kani::proof]
    fn kload_overlap_segment_is_exactly_the_intersection() {
        let ms: u64 = kani::any();
        let me: u64 = kani::any();
        let rs: u64 = kani::any();
        let re: u64 = kani::any();
        let x: u64 = kani::any();
        let in_both = x >= ms && x < me && x >= rs && x < re;
        match overlap_segment(ms, me, rs, re) {
            Some((s, e)) => {
                kani::cover!(in_both);
                assert!(s < e);
                assert!(ms <= s && e <= me && rs <= s && e <= re);
                assert!((x >= s && x < e) == in_both);
            }
            None => {
                kani::cover!(!in_both);
                assert!(!in_both);
            }
        }
        let len: u64 = kani::any();
        assert!(end_of(ms, len) >= ms);
    }

    #[kani::proof]
    fn kload_split_around_conserves_the_record_and_offsets() {
        let start: u64 = kani::any();
        let end: u64 = kani::any();
        let rs: u64 = kani::any();
        let re: u64 = kani::any();
        let x: u64 = kani::any();
        let in_record = x >= start && x < end;
        let in_cut = x >= rs && x < re;
        let Some(split) = split_around(start, end, rs, re) else {
            // Nothing overlaps: no point is in both.
            kani::cover!(true);
            assert!(!(in_record && in_cut));
            return;
        };
        kani::cover!(split.left_len.is_some() && split.right.is_some());
        let (mid_start, mid_len, mid_delta) = split.middle;
        assert!(start < end);
        assert!(mid_len > 0);
        let mid_end = mid_start as u128 + mid_len as u128;
        assert!(mid_end <= u64::MAX as u128);
        let in_left = match split.left_len {
            Some(len) => {
                assert!(len > 0 && rs > start && len == rs - start);
                (x as u128) >= start as u128 && (x as u128) < start as u128 + len as u128
            }
            None => {
                assert!(rs <= start);
                false
            }
        };
        let in_right = match split.right {
            Some((len, delta)) => {
                assert!(len > 0 && re < end && len == end - re);
                assert!(delta == re - start);
                (x as u128) >= re as u128 && (x as u128) < re as u128 + len as u128
            }
            None => {
                assert!(re >= end);
                false
            }
        };
        let in_mid = (x as u128) >= mid_start as u128 && (x as u128) < mid_end;
        // Partition of the record: exactly one piece holds every record point.
        let pieces = in_left as u8 + in_mid as u8 + in_right as u8;
        assert!(pieces <= 1);
        assert!((pieces == 1) == in_record);
        // The cut is the part of the record inside the request; the kept pieces
        // are the part outside it.
        assert!(in_mid == (in_record && in_cut));
        assert!((in_left || in_right) == (in_record && !in_cut));
        // Backing-offset advances never exceed the record length, so
        // `backing_offset + delta` cannot overflow when the record was admitted.
        assert!(mid_delta == mid_start - start);
        assert!(mid_delta < end - start);
        if let Some((len, delta)) = split.right {
            assert!(delta as u128 + len as u128 == (end - start) as u128);
        }
    }
}

mod pe_layout {
    use crate::kani_src::kload_pe_layout::*;

    #[kani::proof]
    fn kload_pe_section_layout_stays_inside_the_image() {
        let virtual_size: u64 = kani::any::<u32>() as u64;
        let virtual_address: u64 = kani::any::<u32>() as u64;
        let raw_size: u64 = kani::any::<u32>() as u64;
        let raw_offset: u64 = kani::any::<u32>() as u64;
        let load_base: u64 = kani::any();
        // Production admits section_alignment as a power of two >= 4096 and
        // file_alignment as a power of two in 512..=65536 that is
        // <= section_alignment; the image is a page multiple (<= 4 GiB + 4 KiB).
        let section_shift: u32 = kani::any();
        kani::assume((12..=31).contains(&section_shift));
        let file_shift: u32 = kani::any();
        kani::assume((9..=16).contains(&file_shift) && file_shift <= section_shift);
        let section_alignment = 1_u64 << section_shift;
        let file_alignment = 1_u64 << file_shift;
        let image_pages: u64 = kani::any();
        kani::assume(image_pages <= (1 << 20) + 1);
        let image_len = image_pages * 4096;
        let minimum_section_rva: u64 = kani::any::<u32>() as u64;
        let result = section_layout(
            virtual_size,
            virtual_address,
            raw_size,
            raw_offset,
            section_alignment,
            file_alignment,
            minimum_section_rva,
            image_len,
            load_base,
        );
        kani::cover!(matches!(&result, Ok(Some(l)) if l.copy.is_some()));
        if let Ok(Some(l)) = result {
            let section_size = virtual_size.max(raw_size);
            assert!(section_size > 0);
            assert!(virtual_address >= minimum_section_rva);
            assert!(virtual_address % section_alignment == 0);
            // The file copy is exactly the raw bytes, inside the image.
            if let Some((start, end)) = l.copy {
                assert!(start == virtual_address && end - start == raw_size);
                assert!(end <= image_len);
            } else {
                assert!(raw_size == 0);
            }
            // The mapped window covers the section and stays inside the image
            // the loader slices (`image[image_offset .. image_offset + mem_len]`).
            assert!(l.image_offset % 4096 == 0 && l.mem_len % 4096 == 0);
            assert!(l.target_page_base % 4096 == 0);
            assert!(l.target_page_base as u128 == load_base as u128 + l.image_offset as u128);
            assert!(l.image_offset <= virtual_address);
            assert!(virtual_address + section_size <= l.image_offset + l.mem_len);
            assert!(l.image_offset + l.mem_len <= image_len);
        }
    }

    #[kani::proof]
    fn kload_pe_export_tables_fit_is_exact() {
        let functions: u32 = kani::any();
        let function_count: u32 = kani::any();
        let names: u32 = kani::any();
        let name_count: u32 = kani::any();
        let ordinals: u32 = kani::any();
        let image_len: u64 = kani::any();
        let i: u32 = kani::any();
        let fit = export_tables_fit(functions, function_count, names, name_count, ordinals, image_len);
        let f_end = functions as u128 + function_count as u128 * 4;
        let n_end = names as u128 + name_count as u128 * 4;
        let o_end = ordinals as u128 + name_count as u128 * 2;
        let spec = f_end <= image_len as u128
            && (name_count == 0 || (n_end <= image_len as u128 && o_end <= image_len as u128));
        assert!(fit == spec);
        kani::cover!(fit && name_count != 0);
        kani::cover!(!fit);
        if fit && i < function_count {
            // Every function-table slot the loader reads is in range.
            assert!(functions as u128 + i as u128 * 4 + 4 <= image_len as u128);
        }
        if fit && i < name_count {
            assert!(names as u128 + i as u128 * 4 + 4 <= image_len as u128);
            assert!(ordinals as u128 + i as u128 * 2 + 2 <= image_len as u128);
        }
    }

    #[kani::proof]
    fn kload_pe_export_forwarder_and_ordinal_index_are_exact() {
        let rva: u32 = kani::any();
        let dir_rva: u32 = kani::any();
        let dir_size: u32 = kani::any();
        let end = dir_rva as u64 + dir_size as u64;
        match export_is_forwarder(rva, dir_rva, dir_size) {
            Ok(inside) => {
                kani::cover!(inside);
                assert!(end <= u32::MAX as u64);
                assert!(inside == (rva >= dir_rva && (rva as u64) < end));
            }
            Err(error) => {
                kani::cover!(true);
                assert!(error == PeLayoutError::Overflow && end > u32::MAX as u64);
            }
        }
        let ordinal: u32 = kani::any();
        let base: u32 = kani::any();
        let count: usize = kani::any();
        match export_ordinal_index(ordinal, base, count) {
            Some(index) => {
                kani::cover!(true);
                assert!(index < count);
                assert!(base as u64 + index as u64 == ordinal as u64);
            }
            None => {
                kani::cover!(ordinal >= base);
                assert!(ordinal < base || ((ordinal - base) as u64) >= count as u64);
            }
        }
    }
}
