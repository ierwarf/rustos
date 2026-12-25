//! Disjoint range relocation under the process/VMA writer. Plan only paired
//! PT spans containing a live source; the destination PTEs journal the moved
//! prefix. No borrowed mappings, topology changes or frame reuse during apply.
use super::*;

struct Span {
    source: PhysAddr,
    destination: Option<PhysAddr>,
    old: VirtAddr,
    new: VirtAddr,
    len: usize,
    done: usize,
}

/// Called after disjointness, range, destination vacancy, immutable backing
/// and huge-page checks. The VMA writer has drained both ranges' installers.
pub(super) fn move_owned(
    space: &mut ProcessAddressSpace,
    old: VirtAddr,
    new: VirtAddr,
    pages: usize,
) -> Result<usize, AddressSpaceError> {
    let root = space.root_phys();
    let mut spans = Vec::new();
    for_each_user_pt_chunk_in_range(
        root,
        old,
        pages,
        read_user_table_entry,
        |table, base, first, len| {
            // SAFETY: the caller pins the full scanned source PT. Hardware may
            // set A/D bits; preflight does not snapshot them for publication.
            let entries = unsafe { prepared_atomic_leaves(table, first, len) };
            let mut offset = 0;
            while offset < len {
                let from = page_addr(base, offset)?;
                let to = VirtAddr::new(new.as_u64() + (from.as_u64() - old.as_u64()));
                let count = (len - offset).min(ENTRIES_PER_TABLE - p1_index(to));
                let mut live = false;
                for (i, entry) in entries[offset..offset + count].iter().enumerate() {
                    // ORDERING: acquire the complete published source mapping.
                    let raw = entry.load(Ordering::Acquire);
                    if raw == 0 {
                        continue;
                    }
                    let va = from.as_u64() + i as u64 * PAGE_4KIB_U64;
                    let frame = raw & TABLE_ENTRY_ADDR_MASK;
                    validate_user_unmap_leaf(
                        PagerFaultLeaf {
                            virtual_address: va,
                            physical_address: frame,
                        },
                        PageTableFlags::from_bits_truncate(raw),
                        &[],
                        phys::data_leaf_is_owned(root.as_u64(), va, frame),
                    )?;
                    live = true;
                }
                if live {
                    spans
                        .try_reserve(1)
                        .map_err(|_| AddressSpaceError::OutOfFrames)?;
                    spans.push(Span {
                        source: table,
                        destination: None,
                        old: from,
                        new: to,
                        len: count,
                        done: 0,
                    });
                }
                offset += count;
            }
            Ok(())
        },
    )?;
    if spans.is_empty() {
        return Ok(0);
    }
    let mutation = begin_address_space_mutation(root);
    let mut dst_dirs = LeafTableCache::new();
    for span in &mut spans {
        span.destination = Some(dst_dirs.ensure(space, span.new.as_u64())?);
    }
    let mut moved = 0;
    for span in &mut spans {
        if let Err(error) = span.transfer(root.as_u64(), false, &mut moved) {
            for span in spans.iter_mut().rev().filter(|s| s.done != 0) {
                if let Err(rollback_error) = span.transfer(root.as_u64(), true, &mut moved) {
                    panic!(
                        "relocation rollback lost an exact moved leaf root={:#x} old={:#x} new={:#x} done={} error={rollback_error:?}",
                        root.as_u64(),
                        span.old.as_u64(),
                        span.new.as_u64(),
                        span.done
                    );
                }
            }
            assert_eq!(moved, 0);
            mutation.flush_for_reclaim();
            return Err(error);
        }
    }
    mutation.flush_for_reclaim();
    Ok(moved)
}

const REKEY_BATCH_MAX: usize = 128;

impl Span {
    fn transfer(
        &mut self,
        root: u64,
        undo: bool,
        moved: &mut usize,
    ) -> Result<(), AddressSpaceError> {
        let Some(destination_pt) = self.destination else {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        };
        // SAFETY: both prepared PTs remain pinned by the writer and mutation
        // guard. The slices are disjoint even when both ranges use one PT.
        let (source, destination) = unsafe {
            (
                prepared_atomic_leaves(self.source, p1_index(self.old), self.len),
                prepared_atomic_leaves(destination_pt, p1_index(self.new), self.len),
            )
        };
        let mut reqs = [phys::RekeyRequest {
            old_va: 0,
            new_va: 0,
            frame_phys: 0,
        }; REKEY_BATCH_MAX];
        let mut raws = [0u64; REKEY_BATCH_MAX];
        let mut indices = [0usize; REKEY_BATCH_MAX];

        if !undo {
            while self.done < self.len {
                let mut count = 0usize;
                let mut scan = self.done;
                while scan < self.len && count < REKEY_BATCH_MAX {
                    // ORDERING: Acquire observes preflighted presence; swap captures late A/D bits.
                    if source[scan].load(Ordering::Acquire) != 0 {
                        let raw = source[scan].swap(0, Ordering::AcqRel);
                        let offset = (scan as u64) * PAGE_4KIB_U64;
                        reqs[count] = phys::RekeyRequest {
                            old_va: self.old.as_u64() + offset,
                            new_va: self.new.as_u64() + offset,
                            frame_phys: raw & TABLE_ENTRY_ADDR_MASK,
                        };
                        raws[count] = raw;
                        indices[count] = scan;
                        count += 1;
                    }
                    scan += 1;
                }
                if count == 0 {
                    self.done = scan;
                    break;
                }
                if phys::rekey_data_leaf_run(root, &reqs[..count]).is_err() {
                    // `rekey_data_leaf_run` already rolled back every descriptor mutation.
                    for k in (0..count).rev() {
                        assert_eq!(
                            source[indices[k]].compare_exchange(
                                0,
                                raws[k],
                                Ordering::AcqRel,
                                Ordering::Acquire,
                            ),
                            Ok(0)
                        );
                    }
                    return Err(AddressSpaceError::InvalidFrameOwnership);
                }
                for k in 0..count {
                    let i = indices[k];
                    // ORDERING: dst is exclusively owned under the VMA writer withdrawal.
                    let installed = if destination[i].load(Ordering::Acquire) == 0 {
                        destination[i].store(raws[k], Ordering::Release);
                        true
                    } else {
                        false
                    };
                    if !installed {
                        // Roll back the unpublished suffix `k..count`; caller unwinds `0..self.done`.
                        let mut undo_reqs = [phys::RekeyRequest {
                            old_va: 0,
                            new_va: 0,
                            frame_phys: 0,
                        }; REKEY_BATCH_MAX];
                        let suffix = count - k;
                        for j in 0..suffix {
                            let src_req = reqs[count - 1 - j];
                            undo_reqs[j] = phys::RekeyRequest {
                                old_va: src_req.new_va,
                                new_va: src_req.old_va,
                                frame_phys: src_req.frame_phys,
                            };
                        }
                        assert!(
                            phys::rekey_data_leaf_run(root, &undo_reqs[..suffix]).is_ok(),
                            "relocation lost its new descriptor batch"
                        );
                        for m in (k..count).rev() {
                            assert_eq!(
                                source[indices[m]].compare_exchange(
                                    0,
                                    raws[m],
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                ),
                                Ok(0)
                            );
                        }
                        return Err(AddressSpaceError::AlreadyMapped);
                    }
                    *moved += 1;
                    self.done = i + 1;
                }
                self.done = scan;
            }
        } else {
            while self.done > 0 {
                let mut count = 0usize;
                let mut scan = self.done;
                while scan > 0 && count < REKEY_BATCH_MAX {
                    let i = scan - 1;
                    if destination[i].load(Ordering::Acquire) != 0 {
                        let raw = destination[i].swap(0, Ordering::AcqRel);
                        let offset = (i as u64) * PAGE_4KIB_U64;
                        reqs[count] = phys::RekeyRequest {
                            old_va: self.new.as_u64() + offset,
                            new_va: self.old.as_u64() + offset,
                            frame_phys: raw & TABLE_ENTRY_ADDR_MASK,
                        };
                        raws[count] = raw;
                        indices[count] = i;
                        count += 1;
                    }
                    scan = i;
                }
                if count == 0 {
                    self.done = scan;
                    break;
                }
                assert!(
                    phys::rekey_data_leaf_run(root, &reqs[..count]).is_ok(),
                    "relocation rollback lost an exact moved leaf"
                );
                for k in 0..count {
                    let i = indices[k];
                    assert_eq!(
                        source[i].compare_exchange(
                            0,
                            raws[k],
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ),
                        Ok(0)
                    );
                    *moved -= 1;
                }
                self.done = scan;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn transfer_one(
    src: &AtomicU64,
    dst: &AtomicU64,
    old: u64,
    new: u64,
    dst_exclusive: bool,
    rekey: impl Fn(u64, u64, u64) -> bool,
) -> Result<usize, AddressSpaceError> {
    // ORDERING: an absent source stays absent under the VMA writer. Acquire
    // observes preflighted presence; the exchange captures even late A/D bits.
    if src.load(Ordering::Acquire) == 0 {
        return Ok(0);
    }
    let raw = src.swap(0, Ordering::AcqRel);
    let frame = raw & TABLE_ENTRY_ADDR_MASK;
    let error = if !rekey(old, new, frame) {
        AddressSpaceError::InvalidFrameOwnership
    } else {
        // ORDERING: Under the process-state lock, VMA writer withdrawal, and
        // address-space mutation guard, no concurrent software writer can touch
        // `dst` and hardware never sets A/D on an absent PTE. Acquire still
        // refuses an unexpectedly occupied slot without overwriting it; Release
        // publishes the exact re-keyed mapping.
        let installed = if dst_exclusive {
            if dst.load(Ordering::Acquire) == 0 {
                dst.store(raw, Ordering::Release);
                true
            } else {
                false
            }
        } else {
            dst.compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        };
        if installed {
            return Ok(1);
        }
        assert!(rekey(new, old, frame), "relocation lost its new descriptor");
        AddressSpaceError::AlreadyMapped
    };
    // ORDERING: restore only into the exact vacant source after claim repair.
    assert_eq!(
        src.compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire),
        Ok(0)
    );
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn move_and_unwind_transfer_live_ad_and_preserve_sparse_holes() {
        for dst_exclusive in [false, true] {
            let flags = PageTableFlags::PRESENT
                | PageTableFlags::USER_ACCESSIBLE
                | ROOT_OWNED_USER_LEAF
                | COW_USER_LEAF
                | PageTableFlags::ACCESSED;
            let raw = 0x9000 | flags.bits();
            let src = AtomicU64::new(raw);
            let dst = AtomicU64::new(0);
            let key = Cell::new(0x1000);
            let rekey = |old, new, frame| {
                assert_eq!(key.replace(new), old);
                assert_eq!(frame, 0x9000);
                true
            };
            assert_eq!(
                transfer_one(&src, &dst, 0x1000, 0x2000, dst_exclusive, rekey),
                Ok(1)
            );
            assert_eq!(
                transfer_one(&src, &dst, 0x1000, 0x2000, dst_exclusive, rekey),
                Ok(0)
            );
            // ORDERING: simulate hardware setting D before a later rollback.
            dst.fetch_or(PageTableFlags::DIRTY.bits(), Ordering::Relaxed);
            assert_eq!(
                transfer_one(&dst, &src, 0x2000, 0x1000, dst_exclusive, rekey),
                Ok(1)
            );
            assert_eq!(src.into_inner(), raw | PageTableFlags::DIRTY.bits());
            assert_eq!(dst.into_inner(), 0);
            assert_eq!(key.get(), 0x1000);
        }
    }

    #[test]
    fn refusal_restores_source_and_claim_without_overwriting_a_competing_leaf() {
        for dst_exclusive in [false, true] {
            for conflict in [false, true] {
                let raw = 0x9000 | (PageTableFlags::PRESENT | ROOT_OWNED_USER_LEAF).bits();
                let src = AtomicU64::new(raw);
                let dst = AtomicU64::new(0xa001);
                let key = Cell::new(0x1000);
                let result = transfer_one(
                    &src,
                    &dst,
                    0x1000,
                    0x2000,
                    dst_exclusive,
                    |old, new, _| {
                        if !conflict {
                            return false;
                        }
                        assert_eq!(key.replace(new), old);
                        true
                    },
                );
                assert_eq!(
                    result,
                    Err(if conflict {
                        AddressSpaceError::AlreadyMapped
                    } else {
                        AddressSpaceError::InvalidFrameOwnership
                    })
                );
                assert_eq!(key.get(), 0x1000);
                assert_eq!(src.into_inner(), raw);
                assert_eq!(dst.into_inner(), 0xa001);
            }
        }
    }
}
