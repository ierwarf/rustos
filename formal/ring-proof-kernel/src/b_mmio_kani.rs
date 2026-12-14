//! Kani proofs (stream B) of the device-mapping interval arithmetic. The
//! production file is compiled verbatim (`formal/ring-proofs.d/b_mmio.tsv`), so
//! each harness exercises the shipped function, not a model of it.

use crate::lane_b_mmio::kv::DIRECT_MAP_PHYS_LIMIT;
use crate::lane_b_mmio::kv::b_mmio_interval::*;

fn end_u128(start: u64, size: usize) -> u128 {
    start as u128 + size as u128
}

#[kani::proof]
fn byte_overlap_is_exact_interval_intersection() {
    let ls: u64 = kani::any();
    let lz: usize = kani::any();
    let rs: u64 = kani::any();
    let rz: usize = kani::any();
    let got = physical_ranges_overlap(ls, lz, rs, rz);
    assert_eq!(got, physical_ranges_overlap(rs, rz, ls, lz));
    let (le, re) = (end_u128(ls, lz), end_u128(rs, rz));
    let wraps = le > u64::MAX as u128 || re > u64::MAX as u128;
    let want = lz != 0 && rz != 0 && (wraps || ((ls as u128) < re && (rs as u128) < le));
    assert_eq!(got, want);
    kani::cover!(got && !wraps);
    kani::cover!(got && wraps);
    kani::cover!(!got && lz != 0 && rz != 0);
    kani::cover!(!got && (lz == 0 || rz == 0));
}

#[kani::proof]
fn page_overlap_reports_every_shared_alias_unit() {
    let ls: u64 = kani::any();
    let lz: usize = kani::any();
    let rs: u64 = kani::any();
    let rz: usize = kani::any();
    kani::assume(lz != 0 && rz != 0);
    let (le, re) = (end_u128(ls, lz), end_u128(rs, rz));
    kani::assume(le <= u64::MAX as u128 && re <= u64::MAX as u128);
    let pages = physical_pages_overlap(ls, lz, rs, rz);
    assert_eq!(pages, physical_pages_overlap(rs, rz, ls, lz));

    // A genuine byte overlap can never be missed by the wider page test.
    if physical_ranges_overlap(ls, lz, rs, rz) {
        assert!(pages);
    }

    // Any byte of each range that falls in one alias unit makes the pages overlap.
    let x: u64 = kani::any();
    let y: u64 = kani::any();
    kani::assume((x as u128) >= ls as u128 && (x as u128) < le);
    kani::assume((y as u128) >= rs as u128 && (y as u128) < re);
    let high = ls >= DIRECT_MAP_PHYS_LIMIT || rs >= DIRECT_MAP_PHYS_LIMIT;
    let unit: u64 = if high { WINDOW_PAGE_BYTES } else { PAGE_4KIB };
    if x / unit == y / unit {
        assert!(pages);
    }
    kani::cover!(pages && !physical_ranges_overlap(ls, lz, rs, rz));
    kani::cover!(!pages);
    kani::cover!(high && pages);
}

#[kani::proof]
fn direct_map_page_span_covers_the_range_tightly() {
    let start: u64 = kani::any();
    let size: usize = kani::any();
    let effective = (size as u128).max(1);
    let last = start as u128 + effective - 1;
    match direct_map_page_span(start, size) {
        Some((base, count)) => {
            assert!(last < DIRECT_MAP_PHYS_LIMIT as u128);
            assert_eq!(base % PAGE_4KIB, 0);
            assert!(base <= start);
            assert!(count >= 1);
            let end = base as u128 + count as u128 * PAGE_4KIB as u128;
            assert!(end >= last + 1);
            assert!(end - (last + 1) < PAGE_4KIB as u128);
            assert!(start as u128 - (base as u128) < PAGE_4KIB as u128);
            assert!(direct_map_interval_end(base, count) == Some(end as u64));
            kani::cover!(count > 1);
            kani::cover!(count == 1);
        }
        None => {
            assert!(last >= DIRECT_MAP_PHYS_LIMIT as u128);
            kani::cover!(size == 0);
            kani::cover!(size > 0);
        }
    }
}

#[kani::proof]
fn alignment_rounds_to_the_enclosing_power_of_two_boundary() {
    let value: u64 = kani::any();
    let shift: u32 = kani::any();
    kani::assume(shift < 64);
    let align = 1_u64 << shift;
    let down = align_down(value, align);
    assert!(down <= value);
    assert!(value - down < align);
    assert_eq!(down % align, 0);
    match align_up(value, align) {
        Some(up) => {
            assert!(up >= value);
            assert!(up - value < align);
            assert_eq!(up % align, 0);
            kani::cover!(up == value);
            kani::cover!(up > value);
        }
        None => {
            assert!(value as u128 + align as u128 - 1 > u64::MAX as u128);
            kani::cover!(align > 1);
        }
    }
}

type Entry = DirectMapOverrideInterval<u8>;

fn any_entry() -> Entry {
    Entry {
        phys_page_base: kani::any(),
        page_count: kani::any(),
        original_cache_flags: kani::any(),
    }
}

fn end_of(entry: &Entry) -> Option<u64> {
    direct_map_interval_end(entry.phys_page_base, entry.page_count)
}

/// Two stored intervals that the table invariant allows: representable, strictly
/// sorted by base and pairwise disjoint.
fn any_table() -> [Entry; 2] {
    let table = [any_entry(), any_entry()];
    let first_end = end_of(&table[0]);
    kani::assume(first_end.is_some() && end_of(&table[1]).is_some());
    kani::assume(table[0].phys_page_base < table[1].phys_page_base);
    kani::assume(first_end.unwrap() <= table[1].phys_page_base);
    table
}

#[kani::proof]
#[kani::unwind(5)]
fn override_insert_keeps_the_table_sorted_and_disjoint() {
    let table = any_table();
    let base: u64 = kani::any();
    let count: usize = kani::any();
    match direct_map_override_insert_index(&table, base, count) {
        Some(index) => {
            assert!(index <= 2);
            let new = Entry { phys_page_base: base, page_count: count, original_cache_flags: 0 };
            let mut merged = [table[0]; 3];
            let mut next = 0;
            for slot in 0..3 {
                if slot == index {
                    merged[slot] = new;
                } else {
                    merged[slot] = table[next];
                    next += 1;
                }
            }
            for pair in 0..2 {
                let end = end_of(&merged[pair]).unwrap();
                assert!(merged[pair].phys_page_base < merged[pair + 1].phys_page_base);
                assert!(end <= merged[pair + 1].phys_page_base);
            }
            assert!(end_of(&merged[2]).is_some());
            kani::cover!(index == 0);
            kani::cover!(index == 1);
            kani::cover!(index == 2);
        }
        None => {
            kani::cover!(true);
        }
    }

    // Completeness for ordinary requests: a non-empty interval that is disjoint from
    // both stored intervals is always admitted.
    kani::assume(count != 0 && table[0].page_count != 0 && table[1].page_count != 0);
    if let Some(end) = direct_map_interval_end(base, count) {
        let disjoint = table.iter().all(|entry| {
            end <= entry.phys_page_base || base >= end_of(entry).unwrap()
        });
        if disjoint {
            assert!(direct_map_override_insert_index(&table, base, count).is_some());
            kani::cover!(true);
        }
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn override_find_matches_only_the_exact_interval() {
    let table = any_table();
    let base: u64 = kani::any();
    let count: usize = kani::any();
    match find_direct_map_override(&table, base, count) {
        Some((index, entry)) => {
            assert!(count != 0);
            assert!(index < 2);
            assert!(entry == table[index]);
            assert_eq!(entry.phys_page_base, base);
            assert_eq!(entry.page_count, count);
            kani::cover!(index == 0);
            kani::cover!(index == 1);
        }
        None => {
            kani::cover!(count == 0);
            kani::cover!(count != 0);
        }
    }
}
