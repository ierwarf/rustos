//! Kani harnesses for the verbatim vfsd tmpfs span arithmetic
//! (`services/vfsd/src/tmpfs_span.rs`).

use crate::kani_src::kfs_tmpfs_span::{
    PAGE_BYTES, PageStep, fallocate_pages, page_step, pages, read_count, short_write_landed,
    shared_write_plan,
};

const MAX_FILE: u64 = i64::MAX as u64;
const PAGE: usize = PAGE_BYTES as usize;

#[kani::proof]
fn tmpfs_page_step_is_in_page_covers_progress_and_reconstructs_pos() {
    let pos: u64 = kani::any();
    let remaining: usize = kani::any();
    kani::assume(pos <= MAX_FILE && remaining > 0);
    let PageStep { idx, within, n } = page_step(pos, remaining);
    assert!(n >= 1 && n <= remaining);
    assert!(within < PAGE && within + n <= PAGE);
    assert!(idx as u128 * PAGE_BYTES as u128 + within as u128 == pos as u128);
    // Either the walk finishes, or the next step starts on a page boundary.
    kani::cover!(n == remaining && within != 0, "finishes mid-page");
    kani::cover!(n < remaining, "crosses a page");
    if n < remaining {
        assert!((pos + n as u64) % PAGE_BYTES == 0);
    }
}

#[kani::proof]
fn tmpfs_read_count_stays_inside_eof_and_buffer() {
    let len: u64 = kani::any();
    let offset: u64 = kani::any();
    let out_len: usize = kani::any();
    kani::assume(len <= MAX_FILE);
    let count = read_count(len, offset, out_len);
    kani::cover!(offset >= len, "at or past EOF");
    kani::cover!(offset < len && count == out_len, "buffer-limited");
    kani::cover!(offset < len && (count as u64) < out_len as u64, "EOF-limited");
    assert!(count <= out_len);
    if offset >= len {
        assert!(count == 0);
    } else {
        assert!(offset as u128 + count as u128 <= len as u128);
        // Maximal: either the buffer is full or every byte before EOF is returned.
        assert!(count == out_len || offset + count as u64 == len);
    }
}

#[kani::proof]
fn tmpfs_shared_write_plan_never_exceeds_quota_or_request() {
    let len: u64 = kani::any();
    let used: u64 = kani::any();
    let quota: u64 = kani::any();
    let offset: u64 = kani::any();
    let data_len: usize = kani::any();
    // Production validates `offset + data.len() <= TMPFS_MAX_FILE_SIZE` first,
    // the file length never exceeds it, and charge never exceeds the quota.
    kani::assume(len <= MAX_FILE && used <= quota && data_len > 0);
    kani::assume(offset as u128 + data_len as u128 <= MAX_FILE as u128);
    match shared_write_plan(len, used, quota, offset, data_len) {
        None => {
            kani::cover!(true, "refused");
            // Refused only when not even the first byte fits the page quota.
            let spare = (quota - used) / PAGE_BYTES;
            assert!(offset as u128 >= (pages(len) as u128 + spare as u128) * PAGE_BYTES as u128);
        }
        Some((count, new_len)) => {
            assert!(count >= 1 && count <= data_len);
            let end = offset as u128 + count as u128;
            assert!(end <= MAX_FILE as u128);
            assert!(new_len >= len && new_len as u128 >= end);
            assert!(new_len as u128 == core::cmp::max(len as u128, end));
            // Charge of the growth fits what the quota has left.
            let grown = (pages(new_len) - pages(len)) as u128 * PAGE_BYTES as u128;
            assert!(used as u128 + grown <= quota as u128);
            kani::cover!(count < data_len, "cut by quota");
            kani::cover!(count == data_len && new_len > len, "full growing write");
            kani::cover!(count == data_len && new_len == len, "overwrite inside EOF");
            if count < data_len {
                // A cut write ends exactly on the last page the quota allows.
                assert!(end % PAGE_BYTES as u128 == 0);
            }
        }
    }
}

#[kani::proof]
fn tmpfs_short_write_landed_shrinks_only_between_old_and_planned_len() {
    let old_len: u64 = kani::any();
    let new_len: u64 = kani::any();
    let offset: u64 = kani::any();
    let written: usize = kani::any();
    kani::assume(old_len <= new_len && new_len <= MAX_FILE);
    // The frame write targets [offset, offset + count) with new_len >= offset + count.
    let count = new_len.saturating_sub(offset);
    kani::assume(offset <= new_len && (written as u64) <= count);
    match short_write_landed(old_len, new_len, offset, written) {
        Some(landed) => {
            kani::cover!(true, "shrinks back");
            assert!(landed >= old_len && landed < new_len);
            assert!(landed >= offset + written as u64);
        }
        None => {
            kani::cover!(new_len > old_len, "extension fully landed");
            // No shrink: either nothing grew or every planned byte up to new_len landed.
            assert!(new_len == old_len || old_len.max(offset + written as u64) == new_len);
        }
    }
}

#[kani::proof]
fn tmpfs_fallocate_pages_cover_exactly_the_range() {
    let offset: u64 = kani::any();
    let end: u64 = kani::any();
    kani::assume(offset < end && end <= MAX_FILE);
    let (first, last) = fallocate_pages(offset, end);
    kani::cover!(first == last, "single page");
    kani::cover!(first < last, "several pages");
    assert!(first <= last);
    assert!(first as u128 * PAGE_BYTES as u128 <= offset as u128);
    assert!((offset as u128) < (first as u128 + 1) * PAGE_BYTES as u128);
    assert!(last as u128 * PAGE_BYTES as u128 <= (end - 1) as u128);
    assert!(end as u128 <= (last as u128 + 1) * PAGE_BYTES as u128);
}
