//! One-walk residency queries over a user page range.
//!
//! - **Owner:** `kernel-mm` owns page-table residency queries; callers decide
//!   what an occupied or missing range means for their policy.
//! - **Boundary:** Only a page-aligned range fully inside user space is
//!   admitted. A huge leaf at an upper level counts as mapped for its whole
//!   span, so an "unmapped" answer never races past an occupied span.
//! - **Lifecycle:** Read-only. Each table on the path is loaded once and its
//!   entries are scanned in place; a missing PML4/PDPT/PD entry answers for
//!   its whole span without descending.
//! - **Concurrency:** The caller serialises page-table mutation (process
//!   state lock or exclusive ownership of a not-yet-published image).
//! - **Failure:** Range validation errors are returned; the walk itself
//!   cannot fail.
//! - **Forbidden:** No per-page root-to-leaf re-walk, no mutation, no
//!   allocation.
//! - **Evidence:** `process-address-space`.

use x86_64::VirtAddr;
use x86_64::structures::paging::PageTableFlags;

use super::{
    AddressSpaceError, PAGE_4KIB_U64, ProcessAddressSpace, validate_user_page_range,
};
use crate::memory::kernel_vm;

/// What one table slot says about the span it covers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Slot<T> {
    Absent,
    Table(T),
    Leaf,
}

/// First page in `[start, end)` whose residency equals `want_mapped`.
///
/// `load(level, parent, index)` reads one slot at upper levels (`4..=2`, where
/// `parent` is `None` for PML4). Once level 1 (PT) is reached, `scan_pt` scans
/// up to `limit` contiguous entries starting at `start_index` and returns the
/// offset of the first matching entry.
pub(super) fn first_page_with_residency_batched<T: Copy>(
    start: u64,
    end: u64,
    want_mapped: bool,
    mut load: impl FnMut(u8, Option<T>, usize) -> Slot<T>,
    mut scan_pt: impl FnMut(T, usize, usize, bool) -> Option<usize>,
) -> Option<u64> {
    const SHIFTS: [u32; 4] = [39, 30, 21, 12];
    let mut cursor = start;
    while cursor < end {
        let mut parent = None;
        let mut uniform = None;
        let mut level = 4_u8;
        while level >= 2 {
            let shift = SHIFTS[(4 - level) as usize];
            let index = ((cursor >> shift) & 0x1ff) as usize;
            match load(level, parent, index) {
                Slot::Absent => uniform = Some((shift, false)),
                Slot::Leaf => uniform = Some((shift, true)),
                Slot::Table(next) => parent = Some(next),
            }
            if uniform.is_some() {
                break;
            }
            level -= 1;
        }
        if let Some((shift, mapped)) = uniform {
            if mapped == want_mapped {
                return Some(cursor);
            }
            cursor = ((cursor >> shift) + 1) << shift;
            continue;
        }
        let pt = parent.expect("level-1 walk resolved a page table");
        let index = ((cursor >> 12) & 0x1ff) as usize;
        let remaining_pages = ((end - cursor) / PAGE_4KIB_U64) as usize;
        let count = remaining_pages.min(512 - index);
        if let Some(hit) = scan_pt(pt, index, count, want_mapped) {
            return Some(cursor + hit as u64 * PAGE_4KIB_U64);
        }
        cursor += count as u64 * PAGE_4KIB_U64;
    }
    None
}

/// First offset in `words[start..start + count]` whose mapped state
/// (`word != 0`) equals `want_mapped`, scanning four `AtomicU64` entries per
/// branch so concurrent fault-time installers never cause a data race.
#[inline]
pub(super) fn first_pt_word_offset(
    words: &[core::sync::atomic::AtomicU64; 512],
    start: usize,
    count: usize,
    want_mapped: bool,
) -> Option<usize> {
    use core::sync::atomic::Ordering;
    let end = start + count;
    let mut i = start;
    if want_mapped {
        while i + 8 <= end {
            let w0 = words[i].load(Ordering::Relaxed);
            let w1 = words[i + 1].load(Ordering::Relaxed);
            let w2 = words[i + 2].load(Ordering::Relaxed);
            let w3 = words[i + 3].load(Ordering::Relaxed);
            let w4 = words[i + 4].load(Ordering::Relaxed);
            let w5 = words[i + 5].load(Ordering::Relaxed);
            let w6 = words[i + 6].load(Ordering::Relaxed);
            let w7 = words[i + 7].load(Ordering::Relaxed);
            if (w0 | w1 | w2 | w3 | w4 | w5 | w6 | w7) != 0 {
                let batch = [w0, w1, w2, w3, w4, w5, w6, w7];
                for (off, &w) in batch.iter().enumerate() {
                    if w != 0 {
                        return Some(i + off - start);
                    }
                }
            }
            i += 8;
        }
        while i < end {
            if words[i].load(Ordering::Relaxed) != 0 {
                return Some(i - start);
            }
            i += 1;
        }
    } else {
        while i + 8 <= end {
            let w0 = words[i].load(Ordering::Relaxed);
            let w1 = words[i + 1].load(Ordering::Relaxed);
            let w2 = words[i + 2].load(Ordering::Relaxed);
            let w3 = words[i + 3].load(Ordering::Relaxed);
            let w4 = words[i + 4].load(Ordering::Relaxed);
            let w5 = words[i + 5].load(Ordering::Relaxed);
            let w6 = words[i + 6].load(Ordering::Relaxed);
            let w7 = words[i + 7].load(Ordering::Relaxed);
            let all_mapped = (w0 != 0)
                & (w1 != 0)
                & (w2 != 0)
                & (w3 != 0)
                & (w4 != 0)
                & (w5 != 0)
                & (w6 != 0)
                & (w7 != 0);
            if !all_mapped {
                let batch = [w0, w1, w2, w3, w4, w5, w6, w7];
                for (off, &w) in batch.iter().enumerate() {
                    if w == 0 {
                        return Some(i + off - start);
                    }
                }
            }
            i += 8;
        }
        while i < end {
            if words[i].load(Ordering::Relaxed) == 0 {
                return Some(i - start);
            }
            i += 1;
        }
    }
    None
}

/// First page in `[start, end)` whose residency equals `want_mapped`.
///
/// `load(level, parent, index)` reads one slot; `level` is 4 (PML4, `parent`
/// is `None`) down to 1 (PT, where `Table` is treated as a leaf).
#[cfg(test)]
pub(super) fn first_page_with_residency<T: Copy>(
    start: u64,
    end: u64,
    want_mapped: bool,
    load: impl FnMut(u8, Option<T>, usize) -> Slot<T>,
) -> Option<u64> {
    let load = core::cell::RefCell::new(load);
    first_page_with_residency_batched(
        start,
        end,
        want_mapped,
        |level, parent, index| load.borrow_mut()(level, parent, index),
        |pt, index, count, want| {
            for offset in 0..count {
                let mapped = !matches!(load.borrow_mut()(1, Some(pt), index + offset), Slot::Absent);
                if mapped == want {
                    return Some(offset);
                }
            }
            None
        },
    )
}

/// Fill the vector in page-directory and page-table runs. The user range
/// is contained in one PML4 slot; its PDPT is resolved by the caller.
fn fill_page_residency<T: Copy>(
    mut page: u64,
    mut out: &mut [u8],
    mut read_pd: impl FnMut(usize) -> Option<T>,
    mut read_pde: impl FnMut(T, usize) -> Slot<T>,
    mut read_pt: impl FnMut(T, usize, &mut [u8]) -> bool,
) -> bool {
    const PT_MASK: usize = 511;
    const PD_SPAN_PAGES: usize = 512 * 512;
    let mut all_resident = true;
    while !out.is_empty() {
        let p3 = ((page >> 18) & 511) as usize;
        let to_next_pd = PD_SPAN_PAGES - (page as usize & (PD_SPAN_PAGES - 1));
        let pd_pages = out.len().min(to_next_pd);
        let (mut pd_out, rest) = out.split_at_mut(pd_pages);
        out = rest;
        let Some(pd) = read_pd(p3) else {
            pd_out.fill(0);
            all_resident = false;
            page += pd_pages as u64;
            continue;
        };
        while !pd_out.is_empty() {
            let p2 = ((page >> 9) & 511) as usize;
            let p1 = page as usize & PT_MASK;
            let count = pd_out.len().min(512 - p1);
            let (pt_out, rest) = pd_out.split_at_mut(count);
            pd_out = rest;
            match read_pde(pd, p2) {
                Slot::Absent => {
                    pt_out.fill(0);
                    all_resident = false;
                }
                Slot::Leaf => pt_out.fill(1),
                Slot::Table(pt) => all_resident &= read_pt(pt, p1, pt_out),
            }
            page += count as u64;
        }
    }
    all_resident
}

impl ProcessAddressSpace {
    /// Read the live translation status of each 4 KiB page into a 0/1 byte.
    /// The bool is true iff every output byte is 1. Unlike the structural
    /// occupancy queries below, this follows `translate_user`: malformed
    /// directory entries are absent and owned 2 MiB leaves cover their span.
    /// Inaccessible but retained nonzero 4 KiB leaves still count as resident.
    ///
    /// The caller must retain the process generation and serialize reclaim
    /// (e.g. by holding its process-state lock). A fault installer can only
    /// publish into absent slots. Acquire loads see the fully initialized
    /// table/huge leaf, and this is a sample, not a guarantee against faults
    /// that publish after the observed slot.
    pub fn fill_user_page_residency(
        &self,
        start: VirtAddr,
        out: &mut [u8],
    ) -> Result<bool, AddressSpaceError> {
        use super::pager_fault_mapping::{
            classify_user_table_entry, read_user_pt_entry_word, read_user_table_entry,
        };
        validate_user_page_range(start, out.len())?;
        let Some(pdpt) = read_user_table_entry(self.root_phys(), super::p4_index(start)).ok().flatten()
        else {
            out.fill(0);
            return Ok(false);
        };
        Ok(fill_page_residency(
            start.as_u64() / PAGE_4KIB_U64,
            out,
            |index| read_user_table_entry(pdpt, index).ok().flatten(),
            |pd, index| {
                // Use one acquire snapshot for both the type and address.
                let entry = read_user_pt_entry_word(pd, index);
                if entry & PageTableFlags::HUGE_PAGE.bits() != 0 {
                    if super::huge::decode_huge_leaf(entry).is_ok() {
                        Slot::Leaf
                    } else {
                        Slot::Absent
                    }
                } else {
                    classify_user_table_entry(entry)
                        .map_or(Slot::Absent, Slot::Table)
                }
            },
            |pt, index, out| {
                let ptr = kernel_vm::higher_half_addr(pt.as_u64()) as *const core::sync::atomic::AtomicU64;
                let mut all_resident = true;
                for (offset, byte) in out.iter_mut().enumerate() {
                    // SAFETY: `pt` is a live page-aligned table and `index + offset < 512`;
                    // `fill_page_residency` clamps `out.len()` to `512 - index`.
                    let entry = unsafe { (*ptr.add(index + offset)).load(core::sync::atomic::Ordering::Acquire) };
                    let resident = entry != 0;
                    *byte = u8::from(resident);
                    all_resident &= resident;
                }
                all_resident
            },
        ))
    }

    /// First mapped page in the range, or `None` when the whole range is free.
    pub fn first_mapped_user_page(
        &self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<Option<VirtAddr>, AddressSpaceError> {
        self.first_user_page_with_residency(start, page_count, true)
    }

    /// First unmapped page in the range, or `None` when the whole range is mapped.
    pub fn first_unmapped_user_page(
        &self,
        start: VirtAddr,
        page_count: usize,
    ) -> Result<Option<VirtAddr>, AddressSpaceError> {
        self.first_user_page_with_residency(start, page_count, false)
    }

    fn first_user_page_with_residency(
        &self,
        start: VirtAddr,
        page_count: usize,
        want_mapped: bool,
    ) -> Result<Option<VirtAddr>, AddressSpaceError> {
        validate_user_page_range(start, page_count)?;
        let end = start.as_u64() + page_count as u64 * PAGE_4KIB_U64;
        let root = self.root_table_ref();
        let found = first_page_with_residency_batched(
            start.as_u64(),
            end,
            want_mapped,
            |level, parent, index| {
                let table = match parent {
                    None => root,
                    // SAFETY: `parent` came from a present, non-huge entry of
                    // this address space's own table tree, which the caller
                    // keeps stable for the duration of the query.
                    Some(phys) => unsafe { kernel_vm::phys_to_table_ref(phys) },
                };
                let entry = &table[index];
                if entry.is_unused() {
                    Slot::Absent
                } else if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
                    Slot::Leaf
                } else {
                    let _ = level;
                    Slot::Table(entry.addr())
                }
            },
            |pt, index, count, want| {
                let ptr = kernel_vm::higher_half_addr(pt.as_u64())
                    as *const [core::sync::atomic::AtomicU64; 512];
                // SAFETY: `pt` is a live page-aligned level-1 page table kept
                // stable by the caller; `AtomicU64` matches concurrent fault
                // installers that publish absent->present entries atomically.
                let words = unsafe { &*ptr };
                first_pt_word_offset(words, index, count, want)
            },
        );
        Ok(found.map(VirtAddr::new))
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;

    use super::*;

    const PAGE: u64 = PAGE_4KIB_U64;

    /// Sparse fake tree: a set of mapped 4 KiB pages plus 2 MiB huge leaves.
    struct Fake {
        pages: BTreeSet<u64>,
        huge_2m: BTreeSet<u64>,
        loads: usize,
    }

    impl Fake {
        fn load(&mut self, level: u8, parent: Option<u64>, index: usize) -> Slot<u64> {
            self.loads += 1;
            // Table identity is the base address of the span it covers.
            let (base, span) = match level {
                4 => (0, 1_u64 << 48),
                3 => (parent.unwrap(), 1 << 39),
                2 => (parent.unwrap(), 1 << 30),
                _ => (parent.unwrap(), 1 << 21),
            };
            let child_span = span >> 9;
            let child = base + index as u64 * child_span;
            let any = |set: &BTreeSet<u64>| set.range(child..child + child_span).next().is_some();
            match level {
                1 => {
                    if self.pages.contains(&child) {
                        Slot::Leaf
                    } else {
                        Slot::Absent
                    }
                }
                2 if self.huge_2m.contains(&child) => Slot::Leaf,
                _ => {
                    if any(&self.pages) || any(&self.huge_2m) {
                        Slot::Table(child)
                    } else {
                        Slot::Absent
                    }
                }
            }
        }
    }

    fn naive(fake: &Fake, start: u64, end: u64, want: bool) -> Option<u64> {
        (start..end).step_by(PAGE as usize).find(|page| {
            let mapped = fake.pages.contains(page)
                || fake.huge_2m.iter().any(|h| (*h..*h + (1 << 21)).contains(page));
            mapped == want
        })
    }

    fn query(fake: &mut Fake, start: u64, end: u64, want: bool) -> Option<u64> {
        let mut loader = |l, p, i| fake.load(l, p, i);
        first_page_with_residency(start, end, want, &mut loader)
    }

    #[test]
    fn empty_stack_reserve_range_is_one_short_walk() {
        let mut fake = Fake { pages: BTreeSet::new(), huge_2m: BTreeSet::new(), loads: 0 };
        let start = 0x7fff_0000_0000_u64;
        assert_eq!(query(&mut fake, start, start + 256 * PAGE, true), None);
        assert!(fake.loads <= 3, "a missing PML4 slot answers for 512 GiB: {}", fake.loads);
    }

    #[test]
    fn dense_range_scans_each_table_once() {
        let mut fake = Fake { pages: BTreeSet::new(), huge_2m: BTreeSet::new(), loads: 0 };
        let start = 0x4000_0000_u64;
        // Keep the PT present but the scanned range empty.
        fake.pages.insert(start + 300 * PAGE);
        assert_eq!(query(&mut fake, start, start + 256 * PAGE, true), None);
        assert!(fake.loads <= 3 + 256, "walk loads: {}", fake.loads);
    }

    #[test]
    fn pt_word_scanner_matches_exact_offsets_across_chunk_boundaries() {
        use core::sync::atomic::{AtomicU64, Ordering};
        let empty: [AtomicU64; 512] = core::array::from_fn(|_| AtomicU64::new(0));
        assert_eq!(first_pt_word_offset(&empty, 3, 17, true), None);
        assert_eq!(first_pt_word_offset(&empty, 3, 17, false), Some(0));
        for target in [3_usize, 4, 6, 7, 18, 19, 511] {
            empty[target].store(0x1007, Ordering::Relaxed);
            let count = (512 - 3).min(target + 1);
            assert_eq!(first_pt_word_offset(&empty, 3, count, true), Some(target - 3));
            empty[target].store(0, Ordering::Relaxed);
        }
        let full: [AtomicU64; 512] = core::array::from_fn(|_| AtomicU64::new(0x1007));
        assert_eq!(first_pt_word_offset(&full, 5, 19, false), None);
        assert_eq!(first_pt_word_offset(&full, 5, 19, true), Some(0));
        for target in [5_usize, 6, 8, 9, 21, 23, 511] {
            full[target].store(0, Ordering::Relaxed);
            let count = (512 - 5).min(target + 1);
            assert_eq!(first_pt_word_offset(&full, 5, count, false), Some(target - 5));
            full[target].store(0x1007, Ordering::Relaxed);
        }
    }

    #[test]
    fn vector_scan_clips_huge_leaf_and_reuses_upper_entries() {
        use core::cell::Cell;
        let pd_reads = Cell::new(0);
        let pde_reads = Cell::new(0);
        let pte_reads = Cell::new(0);
        // Four bytes across the first PD boundary: two ordinary PTEs,
        // followed by two pages at the start of a huge leaf.
        let boundary = 512 * 512;
        let mut out = [99; 4];
        assert!(!fill_page_residency(
            boundary - 2,
            &mut out,
            |p3| {
                pd_reads.set(pd_reads.get() + 1);
                Some(p3)
            },
            |p3, p2| {
                pde_reads.set(pde_reads.get() + 1);
                match (p3, p2) {
                    (0, 511) => Slot::Table(5),
                    (1, 0) => Slot::Leaf,
                    other => panic!("unexpected directory {other:?}"),
                }
            },
            |pt, p1, out| {
                assert_eq!((pt, p1, out.len()), (5, 510, 2));
                pte_reads.set(pte_reads.get() + out.len());
                out.copy_from_slice(&[1, 0]);
                false
            },
        ));
        assert_eq!(out, [1, 0, 1, 1]);
        assert_eq!((pd_reads.get(), pde_reads.get(), pte_reads.get()), (2, 2, 2));
    }

    #[test]
    fn vector_scan_uses_one_pde_per_pt_and_never_searches_missing_pt() {
        let mut out = [99; 1025];
        let mut pde_reads = 0;
        let mut scanned = 0;
        let all = fill_page_residency(
            511,
            &mut out,
            |p3| {
                assert_eq!(p3, 0);
                Some(())
            },
            |(), p2| {
                pde_reads += 1;
                match p2 {
                    0 => Slot::Leaf,
                    1 => Slot::Absent,
                    2 => Slot::Table(()),
                    _ => panic!("unexpected extra PDE"),
                }
            },
            |(), p1, out| {
                assert_eq!((p1, out.len()), (0, 512));
                scanned += out.len();
                out.fill(1);
                true
            },
        );
        assert!(!all);
        assert_eq!(out[0], 1);
        assert_eq!(&out[1..513], &[0; 512]);
        assert_eq!(&out[513..], &[1; 512]);
        assert_eq!((pde_reads, scanned), (3, 512));
    }

    #[test]
    fn vector_scan_reports_all_present_across_mixed_pt_and_huge_leaf() {
        let mut out = [99; 4];
        assert!(fill_page_residency(
            510,
            &mut out,
            |p3| {
                assert_eq!(p3, 0);
                Some(())
            },
            |(), p2| match p2 {
                0 => Slot::Table(()),
                1 => Slot::Leaf,
                _ => panic!("unexpected PDE"),
            },
            |(), p1, out| {
                assert_eq!((p1, out.len()), (510, 2));
                out.fill(1);
                true
            },
        ));
        assert_eq!(out, [1, 1, 1, 1]);
    }

    #[test]
    fn vector_scan_missing_directory_fills_without_touching_lower_levels() {
        let mut out = [99; 4096];
        assert!(!fill_page_residency::<()>(
            0,
            &mut out,
            |_| None,
            |_, _| panic!("no PDE belongs to an absent PD"),
            |_, _, _| panic!("no PTE belongs to an absent PD"),
        ));
        assert_eq!(out, [0; 4096]);
    }

    #[test]
    fn matches_naive_scan_on_random_layouts() {
        let mut seed = 0x1234_5678_9abc_def1_u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..300 {
            let mut fake =
                Fake { pages: BTreeSet::new(), huge_2m: BTreeSet::new(), loads: 0 };
            let base = 0x4000_0000_u64 + (rnd() % 4) * (1 << 30);
            for _ in 0..(rnd() % 40) {
                fake.pages.insert(base + (rnd() % 3000) * PAGE);
            }
            if rnd() % 3 == 0 {
                fake.huge_2m.insert(base + (rnd() % 4) * (1 << 21));
            }
            let start = base + (rnd() % 1200) * PAGE;
            let end = start + (1 + rnd() % 1500) * PAGE;
            for want in [true, false] {
                let got = query(&mut fake, start, end, want);
                assert_eq!(got, naive(&fake, start, end, want), "want={want}");
            }
        }
    }
}
