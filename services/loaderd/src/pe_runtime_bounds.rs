//! Pure bounds and layout arithmetic for loaderd's Windows PE runtime blob,
//! Wine process-parameters builder, RVA readers/writers, and paged image
//! mapping (`services/loaderd/src/pe_runtime.rs`).
//!
//! - **Owner:** `pe_runtime.rs` calls these helpers before computing guest
//!   virtual addresses, encoding `UNICODE_STRING` lengths, slicing untrusted
//!   PE RVAs, or emitting broker page-map chunks.
//! - **Boundary:** `core` only; proved verbatim with Kani in
//!   `formal/ring-proofs.d/w3_svc_pe_runtime.tsv`.

pub const PAGE_BYTES: u64 = 4096;
pub const WINE_PARAMS_HEADER_BYTES: usize = 1040;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeRuntimeError {
    /// Input exceeds policy limit or violates structural bounds (`ENOEXEC`).
    Malformed,
    /// Arithmetic or virtual-address range overflowed (`EOVERFLOW`).
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WineRuntimeAddresses {
    pub peb_addr: u64,
    pub teb_addr: u64,
    pub kusd_addr: u64,
    pub params_addr: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapDataChunkPlan {
    pub page_len: u64,
    pub page_addr: u64,
    pub page_span: u64,
    pub image_slice: Option<(usize, usize)>,
    pub next_cursor: u64,
}

pub fn align_up_page(value: u64) -> Result<u64, PeRuntimeError> {
    value
        .checked_add(PAGE_BYTES - 1)
        .map(|v| v & !(PAGE_BYTES - 1))
        .ok_or(PeRuntimeError::Overflow)
}

/// Validates and aligns the runtime blob mapping `[runtime_base, runtime_base + runtime_size)`.
/// Guarantees `blob_len <= max_blob_len` and `runtime_base + runtime_size` does
/// not overflow `u64`, so every `offset < blob_len` produces a valid address.
pub fn runtime_blob_window(
    runtime_base_hint: u64,
    blob_len: usize,
    max_blob_len: usize,
) -> Result<(u64, u64), PeRuntimeError> {
    if blob_len > max_blob_len {
        return Err(PeRuntimeError::Malformed);
    }
    let runtime_base = align_up_page(runtime_base_hint)?;
    let blob_len_u64 = u64::try_from(blob_len).map_err(|_| PeRuntimeError::Overflow)?;
    let runtime_size = align_up_page(blob_len_u64)?;
    runtime_base
        .checked_add(runtime_size)
        .ok_or(PeRuntimeError::Overflow)?;
    Ok((runtime_base, runtime_size))
}

/// Computes the page-aligned Wine PEB / TEB / KUSER_SHARED_DATA / guard-page /
/// ProcessParameters addresses immediately following `[runtime_base, runtime_base + runtime_size)`.
pub fn wine_runtime_addresses(
    runtime_base: u64,
    runtime_size: u64,
) -> Result<WineRuntimeAddresses, PeRuntimeError> {
    if runtime_base % PAGE_BYTES != 0 || runtime_size % PAGE_BYTES != 0 {
        return Err(PeRuntimeError::Malformed);
    }
    let peb_addr = runtime_base
        .checked_add(runtime_size)
        .ok_or(PeRuntimeError::Overflow)?;
    let teb_addr = peb_addr
        .checked_add(PAGE_BYTES)
        .ok_or(PeRuntimeError::Overflow)?;
    let kusd_addr = teb_addr
        .checked_add(4 * PAGE_BYTES)
        .ok_or(PeRuntimeError::Overflow)?;
    // One page for KUSER_SHARED_DATA + one unmapped guard page before ProcessParameters.
    let params_addr = kusd_addr
        .checked_add(2 * PAGE_BYTES)
        .ok_or(PeRuntimeError::Overflow)?;
    Ok(WineRuntimeAddresses {
        peb_addr,
        teb_addr,
        kusd_addr,
        params_addr,
    })
}

/// Validates and computes `(Length, MaximumLength)` for a Windows
/// `UNICODE_STRING` with `unit_count` UTF-16 code units plus a trailing NUL,
/// refusing lengths that would silently truncate `u16`.
pub fn unicode_string_lengths(unit_count: usize) -> Result<(u16, u16), PeRuntimeError> {
    let byte_len_usize = unit_count
        .checked_mul(2)
        .ok_or(PeRuntimeError::Overflow)?;
    let byte_len = u16::try_from(byte_len_usize).map_err(|_| PeRuntimeError::Overflow)?;
    let max_len = byte_len.checked_add(2).ok_or(PeRuntimeError::Overflow)?;
    Ok((byte_len, max_len))
}

/// Computes the page-aligned `AllocationSize` for Wine's
/// `RTL_USER_PROCESS_PARAMETERS` buffer, guaranteeing `alloc_size <= u32::MAX`
/// (as stored in the 32-bit `AllocationSize` header field), non-overflowing
/// `[params_addr, params_addr + alloc_size)`, and sufficient room for the 4
/// 2-byte-aligned UTF-16 strings (each `<= str_len + 1` code units) plus the
/// 8-byte-aligned UTF-16 environment block.
pub fn wine_process_params_alloc_size(
    params_addr: u64,
    cur_dir_len: usize,
    dll_path_len: usize,
    image_path_len: usize,
    cmd_line_len: usize,
    env_w_len: usize,
) -> Result<u64, PeRuntimeError> {
    let str_sum = cur_dir_len
        .checked_add(dll_path_len)
        .and_then(|v| v.checked_add(image_path_len))
        .and_then(|v| v.checked_add(cmd_line_len))
        .and_then(|v| v.checked_add(8))
        .ok_or(PeRuntimeError::Overflow)?;
    let str_bytes = str_sum.checked_mul(2).ok_or(PeRuntimeError::Overflow)?;
    let needed = WINE_PARAMS_HEADER_BYTES
        .checked_add(str_bytes)
        .and_then(|v| v.checked_add(env_w_len))
        .and_then(|v| v.checked_add(16))
        .ok_or(PeRuntimeError::Overflow)?;
    let needed_u64 = u64::try_from(needed).map_err(|_| PeRuntimeError::Overflow)?;
    let alloc_size = align_up_page(needed_u64)?;
    if alloc_size > u64::from(u32::MAX) || usize::try_from(alloc_size).is_err() {
        return Err(PeRuntimeError::Overflow);
    }
    params_addr
        .checked_add(alloc_size)
        .ok_or(PeRuntimeError::Overflow)?;
    Ok(alloc_size)
}

/// Computes the bounded scan window `[start, end)` for `read_c_string_at_rva`.
pub fn rva_c_string_window(
    image_len: usize,
    rva: u32,
    max_bytes: usize,
) -> Option<(usize, usize)> {
    let start = usize::try_from(rva).ok()?;
    if start >= image_len {
        return None;
    }
    let limit = start
        .saturating_add(max_bytes)
        .saturating_add(1)
        .min(image_len);
    Some((start, limit))
}

/// Validates a PE import hint/name entry at `rva` (2-byte hint followed by NUL-terminated name)
/// and returns the RVA of the name string.
pub fn rva_import_name_rva(image_len: usize, rva: u32) -> Result<u32, PeRuntimeError> {
    let offset = usize::try_from(rva).map_err(|_| PeRuntimeError::Overflow)?;
    let end = offset.checked_add(2).ok_or(PeRuntimeError::Overflow)?;
    if end > image_len {
        return Err(PeRuntimeError::Malformed);
    }
    rva.checked_add(2).ok_or(PeRuntimeError::Overflow)
}

/// Computes the exact 8-byte slice `[offset, offset + 8)` for `write_u64_at_rva`.
pub fn rva_u64_span(image_len: usize, rva: u32) -> Option<(usize, usize)> {
    let offset = usize::try_from(rva).ok()?;
    let end = offset.checked_add(8)?;
    (end <= image_len).then_some((offset, end))
}

/// Plans one iteration of `map_data_pages_from_image` for `cursor < mem_len`.
pub fn map_data_chunk_plan(
    image_len: usize,
    image_offset: u64,
    target_addr: u64,
    mem_len: u64,
    cursor: u64,
    payload_cap: u64,
) -> Result<MapDataChunkPlan, PeRuntimeError> {
    if payload_cap == 0 || cursor >= mem_len {
        return Err(PeRuntimeError::Malformed);
    }
    let page_len = (mem_len - cursor).min(payload_cap);
    let source = image_offset
        .checked_add(cursor)
        .ok_or(PeRuntimeError::Overflow)?;
    let image_len_u64 = u64::try_from(image_len).map_err(|_| PeRuntimeError::Overflow)?;
    let image_slice = if source < image_len_u64 {
        let available = (image_len_u64 - source).min(page_len);
        let start = usize::try_from(source).map_err(|_| PeRuntimeError::Overflow)?;
        let end_u64 = source
            .checked_add(available)
            .ok_or(PeRuntimeError::Overflow)?;
        let end = usize::try_from(end_u64).map_err(|_| PeRuntimeError::Overflow)?;
        Some((start, end))
    } else {
        None
    };
    let page_addr = target_addr
        .checked_add(cursor)
        .ok_or(PeRuntimeError::Overflow)?;
    let page_span = align_up_page(page_len)?;
    let next_cursor = cursor
        .checked_add(page_len)
        .ok_or(PeRuntimeError::Overflow)?;
    Ok(MapDataChunkPlan {
        page_len,
        page_addr,
        page_span,
        image_slice,
        next_cursor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_blob_window_rejects_high_va_wrap() {
        assert_eq!(
            runtime_blob_window(u64::MAX - 0x1000, 0x2000, 64 * 1024),
            Err(PeRuntimeError::Overflow)
        );
        assert_eq!(
            runtime_blob_window(0x1000_0001, 65 * 1024, 64 * 1024),
            Err(PeRuntimeError::Malformed)
        );
        assert_eq!(
            runtime_blob_window(0x1000_0001, 100, 64 * 1024),
            Ok((0x1000_1000, 4096))
        );
    }

    #[test]
    fn unicode_string_lengths_rejects_u16_truncation() {
        assert_eq!(unicode_string_lengths(32_766), Ok((65_532, 65_534)));
        assert_eq!(unicode_string_lengths(32_767), Err(PeRuntimeError::Overflow));
        assert_eq!(unicode_string_lengths(32_768), Err(PeRuntimeError::Overflow));
    }
}
