//! Offset, length and quota arithmetic of vfsd's tmpfs data path.
//!
//! Core-only so `formal/ring-proofs.d/kfs_tmpfs_span.tsv` compiles this exact
//! file under Kani. `tmpfs.rs` owns the nodes, locks and frames; this file owns
//! the page walk, the read window, and the short-write quota plan of the
//! shared-frame (memfd-backed) path.

/// Bytes of one tmpfs page (`TMPFS_BLOCK_SIZE`).
pub const PAGE_BYTES: u64 = 4096;

/// Pages needed to hold `len` bytes.
pub const fn pages(len: u64) -> u64 {
    len.div_ceil(PAGE_BYTES)
}

/// One page-bounded step of a sequential walk over `[pos, pos + remaining)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageStep {
    /// Page index holding `pos`.
    pub idx: u64,
    /// Byte offset of `pos` inside that page.
    pub within: usize,
    /// Bytes this step covers: up to the page end, never past `remaining`.
    pub n: usize,
}

/// The page step at absolute offset `pos` with `remaining` bytes left.
pub fn page_step(pos: u64, remaining: usize) -> PageStep {
    let within = (pos % PAGE_BYTES) as usize;
    PageStep {
        idx: pos / PAGE_BYTES,
        within,
        n: (PAGE_BYTES as usize - within).min(remaining),
    }
}

/// Bytes a read of an `out_len` buffer at `offset` returns from a file of
/// `len` bytes: nothing at or past EOF, else up to EOF.
pub fn read_count(len: u64, offset: u64, out_len: usize) -> usize {
    if offset >= len {
        return 0;
    }
    (len - offset).min(out_len as u64) as usize
}

/// How much of a write to a shared-frame file may proceed under the quota.
///
/// `len` is the file length, `used` and `quota` the filesystem charge. Frames
/// exist exactly up to EOF, so growth beyond `len` is charged by whole pages:
/// the file may end no later than `pages(len) + (quota - used) / PAGE` pages.
/// Returns `(count, new_len)` or `None` when not even one byte fits.
pub fn shared_write_plan(
    len: u64,
    used: u64,
    quota: u64,
    offset: u64,
    data_len: usize,
) -> Option<(usize, u64)> {
    let spare_pages = quota.saturating_sub(used) / PAGE_BYTES;
    let max_end = pages(len).saturating_add(spare_pages).saturating_mul(PAGE_BYTES);
    let count = max_end.saturating_sub(offset).min(data_len as u64);
    if count == 0 {
        return None;
    }
    Some((count as usize, len.max(offset + count)))
}

/// The length a short frame write must shrink back to: `Some(landed)` when the
/// planned extension to `new_len` did not fully land (`written < count`), so
/// the unwritten tail would otherwise read back as zeros.
pub fn short_write_landed(old_len: u64, new_len: u64, offset: u64, written: usize) -> Option<u64> {
    let landed = old_len.max(offset + written as u64);
    (new_len > old_len && landed < new_len).then_some(landed)
}

/// First and last page touched by `fallocate(offset, len)`, for `len > 0` and
/// `offset + len` already checked not to overflow.
pub fn fallocate_pages(offset: u64, end: u64) -> (u64, u64) {
    (offset / PAGE_BYTES, (end - 1) / PAGE_BYTES)
}
