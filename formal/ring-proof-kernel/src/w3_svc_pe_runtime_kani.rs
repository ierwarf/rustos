//! Kani harnesses over `services/loaderd/src/pe_runtime_bounds.rs`.

use crate::kani_src::w3_svc_pe_runtime::{
    map_data_chunk_plan, runtime_blob_window, rva_c_string_window, rva_import_name_rva,
    rva_u64_span, unicode_string_lengths, wine_process_params_alloc_size, wine_runtime_addresses,
    PAGE_BYTES, WINE_PARAMS_HEADER_BYTES,
};

#[kani::proof]
fn w3_svc_pe_runtime_blob_and_wine_layout_never_wrap_or_overlap() {
    let hint: u64 = kani::any();
    let blob_len: usize = kani::any();
    let max_blob_len: usize = 64 * 1024;

    match runtime_blob_window(hint, blob_len, max_blob_len) {
        Ok((base, size)) => {
            kani::cover!(blob_len > 0 && hint % PAGE_BYTES != 0);
            assert!(blob_len <= max_blob_len);
            assert!(base % PAGE_BYTES == 0);
            assert!(size % PAGE_BYTES == 0);
            assert!(base >= hint);
            assert!(size >= blob_len as u64);
            let end = base.checked_add(size);
            assert!(end.is_some());
            // Any byte offset inside the blob yields an in-window non-wrapping VA.
            let offset: usize = kani::any();
            kani::assume(offset < blob_len);
            let ptr = base.checked_add(offset as u64);
            assert!(ptr.is_some_and(|p| p >= base && p < end.unwrap()));

            if let Ok(wine) = wine_runtime_addresses(base, size) {
                kani::cover!(true);
                assert!(wine.peb_addr == end.unwrap());
                assert!(wine.peb_addr % PAGE_BYTES == 0);
                assert!(wine.teb_addr == wine.peb_addr + PAGE_BYTES);
                assert!(wine.kusd_addr == wine.teb_addr + 4 * PAGE_BYTES);
                // Guard page sits at kusd_addr + PAGE_BYTES before params_addr.
                assert!(wine.params_addr == wine.kusd_addr + 2 * PAGE_BYTES);
                assert!(wine.params_addr % PAGE_BYTES == 0);
            } else {
                kani::cover!(true);
            }
        }
        Err(_) => {
            kani::cover!(blob_len > max_blob_len);
            kani::cover!(blob_len <= max_blob_len && hint > u64::MAX - 2 * PAGE_BYTES);
        }
    }
}

#[kani::proof]
fn w3_svc_pe_runtime_unicode_string_and_params_alloc_never_truncate() {
    let unit_count: usize = kani::any();
    match unicode_string_lengths(unit_count) {
        Ok((byte_len, max_len)) => {
            kani::cover!(unit_count > 0);
            assert!(usize::from(byte_len) == unit_count * 2);
            assert!(usize::from(max_len) == unit_count * 2 + 2);
            assert!(max_len > byte_len);
        }
        Err(_) => {
            kani::cover!(unit_count == 32_767);
            kani::cover!(unit_count == 32_768);
            assert!(unit_count >= 32_767);
        }
    }

    let params_addr: u64 = kani::any();
    let cur_dir_len: usize = kani::any();
    let dll_path_len: usize = kani::any();
    let image_path_len: usize = kani::any();
    let cmd_line_len: usize = kani::any();
    let env_w_len: usize = kani::any();
    match wine_process_params_alloc_size(
        params_addr,
        cur_dir_len,
        dll_path_len,
        image_path_len,
        cmd_line_len,
        env_w_len,
    ) {
        Ok(alloc_size) => {
            kani::cover!(cmd_line_len > 0 && env_w_len > 0);
            assert!(alloc_size % PAGE_BYTES == 0);
            assert!(alloc_size <= u64::from(u32::MAX));
            assert!(params_addr.checked_add(alloc_size).is_some());
            // Worst-case layout: 1040 header + 4 strings each taking at most (len + 1) * 2
            // bytes (even after 2-byte alignment) + up to 7 bytes pad to 8-byte align + env_w_len.
            let worst_case = u128::from(WINE_PARAMS_HEADER_BYTES as u64)
                + (u128::from(cur_dir_len as u64) + 1) * 2
                + (u128::from(dll_path_len as u64) + 1) * 2
                + (u128::from(image_path_len as u64) + 1) * 2
                + (u128::from(cmd_line_len as u64) + 1) * 2
                + 7
                + u128::from(env_w_len as u64);
            assert!(u128::from(alloc_size) >= worst_case);
        }
        Err(_) => {
            kani::cover!(params_addr == u64::MAX);
            kani::cover!(env_w_len > u32::MAX as usize);
        }
    }
}

#[kani::proof]
fn w3_svc_pe_runtime_rva_windows_and_map_chunks_stay_in_bounds() {
    let image_len: usize = kani::any();
    let rva: u32 = kani::any();
    let max_bytes: usize = 4096;

    match rva_c_string_window(image_len, rva, max_bytes) {
        Some((start, end)) => {
            kani::cover!(end - start == max_bytes + 1);
            kani::cover!(end == image_len && end - start <= max_bytes);
            assert!(start == rva as usize);
            assert!(start < end);
            assert!(end <= image_len);
            assert!(end - start <= max_bytes + 1);
        }
        None => {
            kani::cover!(rva as usize >= image_len);
            assert!(rva as usize >= image_len);
        }
    }

    match rva_import_name_rva(image_len, rva) {
        Ok(name_rva) => {
            kani::cover!(true);
            assert!(name_rva == rva + 2);
            assert!((name_rva as usize) <= image_len);
        }
        Err(_) => {
            kani::cover!(rva == u32::MAX);
            kani::cover!((rva as usize) + 2 > image_len);
        }
    }

    match rva_u64_span(image_len, rva) {
        Some((start, end)) => {
            kani::cover!(true);
            assert!(start == rva as usize);
            assert!(end == start + 8);
            assert!(end <= image_len);
        }
        None => {
            kani::cover!(image_len < 8 || (rva as usize) > image_len - 8);
        }
    }

    let image_offset: u64 = kani::any();
    let target_addr: u64 = kani::any();
    let mem_len: u64 = kani::any();
    let cursor: u64 = kani::any();
    let payload_cap: u64 = 4096;
    match map_data_chunk_plan(image_len, image_offset, target_addr, mem_len, cursor, payload_cap) {
        Ok(plan) => {
            kani::cover!(plan.image_slice.is_some());
            kani::cover!(plan.image_slice.is_none());
            assert!(cursor < mem_len);
            assert!(plan.page_len > 0 && plan.page_len <= payload_cap);
            assert!(plan.page_span % PAGE_BYTES == 0);
            assert!(plan.page_span >= plan.page_len);
            assert!(plan.page_addr == target_addr + cursor);
            assert!(plan.next_cursor == cursor + plan.page_len);
            assert!(plan.next_cursor > cursor && plan.next_cursor <= mem_len);
            if let Some((s, e)) = plan.image_slice {
                assert!(s < e && e <= image_len);
                assert!((e - s) as u64 <= plan.page_len);
                assert!((e - s) as u64 <= payload_cap);
            }
        }
        Err(_) => {
            kani::cover!(cursor >= mem_len);
        }
    }
}
