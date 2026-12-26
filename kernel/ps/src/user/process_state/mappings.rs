//! Non-ledger VMA backing records, overlap queries, splits, and Job metering.
//!
//! - **Owner:** `kernel-ps` tracks shared memfd, shared region, DMA-BUF, GPU
//!   pool, and fixed physical window custody records plus `Class::Vma` billing.
//! - **Boundary:** Holds are released only after PTE removal and TLB shootdown
//!   (or cold state retirement); disjoint ranges stay sorted in `BTreeMap`s.
//! - **Lifecycle:** Record on map, split/trim on partial unmap/protect, clone on
//!   fork only for inheritable shared mappings, and retire with the state.
//! - **Concurrency:** Serialized by the owning `ProcessStateLock`; overlap
//!   checks are `O(log M)` with zero allocation on disjoint queries.
//! - **Failure:** Offset overflow panics with context instead of dropping or
//!   aliasing custody; ambiguous futex keys return `AlreadyMapped`.
//! - **Forbidden:** No descriptor close as backing release and no silent
//!   custody loss during range split.
//! - **Evidence:** `memory-map`, `process_state::tests`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use kernel_ipc_runtime::api::KernelSharedRegionMappingHold;
use x86_64::VirtAddr;
use x86_64::structures::paging::PageTableFlags;

use super::UserProcessState;
use crate::memory::paging::{AddressSpaceError, ProcessAddressSpace};
use crate::user::mapping_range::{end_of, overlap_segment, split_around};
use crate::user::memfd::MemfdMappingHold;
use crate::user::memlock::MemlockLedger;

#[derive(Clone, Debug)]
pub struct SharedMemfdMapping {
    pub(super) start: u64,
    pub(super) len: u64,
    pub(super) backing_offset: u64,
    pub(super) page_flags: PageTableFlags,
    pub(super) hold: MemfdMappingHold,
}

/// One admitted app DMA-BUF mapping. The `Arc` lets a partial munmap keep the
/// remaining pieces' custody without a second admission; the capability's
/// mapping count drops only when the last piece is gone (after PTE removal and
/// TLB shootdown, or after retirement reclaim for teardown/exec).
#[derive(Clone, Debug)]
pub(super) struct DeviceBufferMapping {
    start: u64,
    len: u64,
    hold: alloc::sync::Arc<crate::user::handles::BufferMappingHold>,
}

impl DeviceBufferMapping {
    fn end(&self) -> u64 {
        end_of(self.start, self.len)
    }
}

/// One admitted GPU pool mapping. The `Arc` lets a partial munmap keep the
/// remaining pieces' custody; the lease's mapping count drops only when the
/// last piece is gone (after PTE removal and TLB shootdown, or after
/// retirement reclaim).
#[derive(Clone, Debug)]
pub(super) struct PoolMapping {
    start: u64,
    len: u64,
    hold: alloc::sync::Arc<crate::user::pool_lease::PoolMappingHold>,
}

impl PoolMapping {
    fn end(&self) -> u64 {
        end_of(self.start, self.len)
    }
}

#[derive(Clone, Debug)]
pub(super) struct SharedRegionMapping {
    start: u64,
    len: u64,
    backing_offset: u64,
    hold: KernelSharedRegionMappingHold,
}

/// Stable, generational identity of one shared futex word. Physical frames
/// are deliberately absent: remap, migration, and allocator reuse must not
/// change or alias the rendezvous identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedFutexBackingKey {
    Memfd { object_id: u64, byte_offset: u64 },
    SharedRegion { region_id: u64, byte_offset: u64 },
}

impl SharedMemfdMapping {
    fn end(&self) -> u64 {
        end_of(self.start, self.len)
    }
}

impl SharedRegionMapping {
    fn end(&self) -> u64 {
        end_of(self.start, self.len)
    }
}

/// Visits all disjoint `[k, end_of(k, v))` entries in `map` that overlap
/// `[start, end)` in ascending start-VA order in `O(log M + k)`.
fn overlapping_entries<'a, V>(
    map: &'a BTreeMap<u64, V>,
    start: u64,
    end: u64,
    end_of: impl Fn(u64, &V) -> u64,
) -> impl Iterator<Item = (u64, &'a V)> {
    let pred = if start < end {
        map.range(..start)
            .next_back()
            .filter(|&(&k, v)| end_of(k, v) > start)
            .map(|(&k, v)| (k, v))
    } else {
        None
    };
    let tail = if start < end {
        Some(map.range(start..end).map(|(&k, v)| (k, v)))
    } else {
        None
    };
    pred.into_iter().chain(tail.into_iter().flatten())
}

/// Returns whether any disjoint `[k, end_of(k, v))` entry in `map` overlaps
/// `[start, end)` in `O(log M)` with zero heap allocations.
fn has_overlapping_entry<V>(
    map: &BTreeMap<u64, V>,
    start: u64,
    end: u64,
    end_of: impl Fn(u64, &V) -> u64,
) -> bool {
    if start >= end {
        return false;
    }
    if let Some((&k, v)) = map.range(..start).next_back()
        && end_of(k, v) > start
    {
        return true;
    }
    map.range(start..end).next().is_some()
}

/// Collects only the start keys of entries in `map` overlapping `[start, end)`.
/// Allocates nothing when there is no overlap (`O(log M)`).
fn overlapping_keys<V>(
    map: &BTreeMap<u64, V>,
    start: u64,
    end: u64,
    end_of: impl Fn(u64, &V) -> u64,
) -> Vec<u64> {
    if !has_overlapping_entry(map, start, end, &end_of) {
        return Vec::new();
    }
    overlapping_entries(map, start, end, end_of)
        .map(|(k, _)| k)
        .collect()
}

impl UserProcessState {
    pub fn record_shared_memfd_mapping(
        &mut self,
        start: u64,
        len: u64,
        backing_offset: u64,
        page_flags: PageTableFlags,
        hold: MemfdMappingHold,
    ) {
        if len == 0 {
            return;
        }
        let end = end_of(start, len);
        self.release_shared_memfd_mappings_in_range(start, end);
        self.mm.shared_memfd_mappings.insert(
            start,
            SharedMemfdMapping {
                start,
                len,
                backing_offset,
                page_flags,
                hold,
            },
        );
        self.sync_mapping_kmem();
    }

    pub fn shared_memfd_object_ids_in_range(&self, start: u64, end: u64) -> Vec<u64> {
        let mut ids = Vec::new();
        for (_, mapping) in overlapping_entries(
            &self.mm.shared_memfd_mappings,
            start,
            end,
            |_, m| m.end(),
        ) {
            let id = mapping.hold.object_id();
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
        ids
    }

    pub fn shared_memfd_holds(&self) -> Vec<MemfdMappingHold> {
        let mut holds: Vec<MemfdMappingHold> = Vec::new();
        for mapping in self.mm.shared_memfd_mappings.values() {
            let id = mapping.hold.object_id();
            if !holds.iter().any(|h| h.object_id() == id) {
                holds.push(mapping.hold.clone());
            }
        }
        holds
    }

    pub fn reconcile_shared_memfd_mappings(
        &mut self,
        object_id: u64,
        frames: &[u64],
    ) -> Result<(), crate::memory::paging::AddressSpaceError> {
        let mut ranges = Vec::new();
        for mapping in self.mm.shared_memfd_mappings.values() {
            if mapping.hold.object_id() == object_id {
                ranges.push((
                    mapping.start,
                    mapping.len,
                    mapping.backing_offset,
                    mapping.page_flags,
                ));
            }
        }
        for (start, len, backing_offset, page_flags) in ranges {
            let page_count = (len as usize).div_ceil(4096);
            let start_page = (backing_offset as usize) / 4096;
            let available = if start_page < frames.len() {
                let end_page = frames.len().min(start_page.saturating_add(page_count));
                &frames[start_page..end_page]
            } else {
                &[]
            };
            self.mm.address_space.reconcile_external_user_pages(
                VirtAddr::new(start),
                available,
                page_count,
                page_flags,
            )?;
        }
        Ok(())
    }

    pub fn shared_memfd_overlap_segments(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        overlapping_entries(&self.mm.shared_memfd_mappings, start, end, |_, m| m.end())
            .filter_map(|(_, mapping)| overlap_segment(mapping.start, mapping.end(), start, end))
            .collect()
    }

    /// Whether any part of `[start, end)` is a shared memfd mapping that cannot
    /// be upgraded to writable (`O_RDONLY` fd or active `F_SEAL_WRITE` /
    /// `F_SEAL_FUTURE_WRITE`). Read-only checks only; commit via
    /// [`Self::prepare_shared_memfd_write_upgrade`].
    pub fn shared_memfd_range_forbids_write_upgrade(&self, start: u64, end: u64) -> bool {
        overlapping_entries(&self.mm.shared_memfd_mappings, start, end, |_, m| m.end())
            .any(|(_, mapping)| !mapping.hold.can_upgrade_to_writable())
    }

    /// Acquires writable `MemfdMappingHold`s for every overlapping read-only
    /// shared memfd entry in `[start, end)` atomically against write seals.
    /// Returns `None` if any overlapping mapping forbids write upgrade.
    pub fn prepare_shared_memfd_write_upgrade(
        &self,
        start: u64,
        end: u64,
    ) -> Option<Vec<(u64, MemfdMappingHold)>> {
        let mut upgraded = Vec::new();
        for (key, mapping) in
            overlapping_entries(&self.mm.shared_memfd_mappings, start, end, |_, m| m.end())
        {
            if !mapping.hold.is_writable() {
                let hold = mapping.hold.try_upgrade_to_writable().ok()?;
                upgraded.push((key, hold));
            }
        }
        Some(upgraded)
    }

    pub fn release_shared_memfd_mappings_in_range(&mut self, start: u64, end: u64) {
        let keys = overlapping_keys(&self.mm.shared_memfd_mappings, start, end, |_, m| m.end());
        if keys.is_empty() {
            return;
        }
        for key in keys {
            let Some(mapping) = self.mm.shared_memfd_mappings.remove(&key) else {
                continue;
            };
            let Some(split) = split_around(mapping.start, mapping.end(), start, end) else {
                self.mm.shared_memfd_mappings.insert(key, mapping);
                continue;
            };
            if let Some(left_len) = split.left_len {
                self.mm.shared_memfd_mappings.insert(
                    mapping.start,
                    SharedMemfdMapping {
                        start: mapping.start,
                        len: left_len,
                        backing_offset: mapping.backing_offset,
                        page_flags: mapping.page_flags,
                        hold: mapping.hold.clone(),
                    },
                );
            }
            if let Some((len, delta)) = split.right {
                self.mm.shared_memfd_mappings.insert(
                    end,
                    SharedMemfdMapping {
                        start: end,
                        len,
                        backing_offset: match mapping.backing_offset.checked_add(delta) {
                            Some(offset) => offset,
                            None => panic!(
                                "process_state::mappings: shared memfd split offset overflow (map_start={:#x}, backing_offset={:#x}, delta={:#x}, range={start:#x}..{end:#x})",
                                mapping.start, mapping.backing_offset, delta
                            ),
                        },
                        page_flags: mapping.page_flags,
                        hold: mapping.hold.clone(),
                    },
                );
            }
        }
        self.sync_mapping_kmem();
    }

    pub fn update_shared_memfd_page_flags_in_range(
        &mut self,
        start: u64,
        end: u64,
        page_flags: PageTableFlags,
    ) {
        self.update_shared_memfd_page_flags_with_upgrades(start, end, page_flags, Vec::new());
    }

    pub fn update_shared_memfd_page_flags_with_upgrades(
        &mut self,
        start: u64,
        end: u64,
        page_flags: PageTableFlags,
        mut upgraded: Vec<(u64, MemfdMappingHold)>,
    ) {
        let keys = overlapping_keys(&self.mm.shared_memfd_mappings, start, end, |_, m| m.end());
        if keys.is_empty() {
            return;
        }
        for key in keys {
            let Some(mapping) = self.mm.shared_memfd_mappings.remove(&key) else {
                continue;
            };
            let Some(split) = split_around(mapping.start, mapping.end(), start, end) else {
                self.mm.shared_memfd_mappings.insert(key, mapping);
                continue;
            };
            let mid_hold = upgraded
                .iter()
                .position(|(k, _)| *k == key)
                .map(|idx| upgraded.swap_remove(idx).1)
                .unwrap_or_else(|| mapping.hold.clone());
            if let Some(left_len) = split.left_len {
                self.mm.shared_memfd_mappings.insert(
                    mapping.start,
                    SharedMemfdMapping {
                        start: mapping.start,
                        len: left_len,
                        backing_offset: mapping.backing_offset,
                        page_flags: mapping.page_flags,
                        hold: mapping.hold.clone(),
                    },
                );
            }
            let (mid_start, mid_len, mid_delta) = split.middle;
            self.mm.shared_memfd_mappings.insert(
                mid_start,
                SharedMemfdMapping {
                    start: mid_start,
                    len: mid_len,
                    backing_offset: match mapping.backing_offset.checked_add(mid_delta) {
                        Some(offset) => offset,
                        None => panic!(
                            "process_state::mappings: shared memfd protect mid offset overflow (map_start={:#x}, backing_offset={:#x}, delta={:#x}, range={start:#x}..{end:#x})",
                            mapping.start, mapping.backing_offset, mid_delta
                        ),
                    },
                    page_flags,
                    hold: mid_hold,
                },
            );
            if let Some((len, delta)) = split.right {
                self.mm.shared_memfd_mappings.insert(
                    end,
                    SharedMemfdMapping {
                        start: end,
                        len,
                        backing_offset: match mapping.backing_offset.checked_add(delta) {
                            Some(offset) => offset,
                            None => panic!(
                                "process_state::mappings: shared memfd protect right offset overflow (map_start={:#x}, backing_offset={:#x}, delta={:#x}, range={start:#x}..{end:#x})",
                                mapping.start, mapping.backing_offset, delta
                            ),
                        },
                        page_flags: mapping.page_flags,
                        hold: mapping.hold.clone(),
                    },
                );
            }
        }
        self.sync_mapping_kmem();
    }

    pub fn record_shared_region_mapping(
        &mut self,
        start: u64,
        len: u64,
        hold: KernelSharedRegionMappingHold,
    ) {
        if len == 0 {
            return;
        }
        let end = end_of(start, len);
        self.release_shared_region_mappings_in_range(start, end);
        self.mm.shared_region_mappings.insert(
            start,
            SharedRegionMapping {
                start,
                len,
                backing_offset: 0,
                hold,
            },
        );
        self.sync_mapping_kmem();
    }

    /// Records custody for a mapping whose PTEs were just installed. The hold
    /// is released only by `release_device_buffer_mappings_in_range` after the
    /// unmap's TLB shootdown, or by retirement of this whole state.
    pub fn record_device_buffer_mapping(
        &mut self,
        start: u64,
        len: u64,
        hold: crate::user::handles::BufferMappingHold,
    ) {
        if len == 0 {
            return;
        }
        let end = end_of(start, len);
        self.release_device_buffer_mappings_in_range(start, end);
        self.mm.device_buffer_mappings.insert(
            start,
            DeviceBufferMapping {
                start,
                len,
                hold: alloc::sync::Arc::new(hold),
            },
        );
        self.sync_mapping_kmem();
    }

    /// Records custody for a pool mapping whose PTEs were just installed. The
    /// hold is released only by `release_pool_mappings_in_range` after the
    /// unmap's TLB shootdown, or by retirement of this whole state.
    pub fn record_pool_mapping(
        &mut self,
        start: u64,
        len: u64,
        hold: crate::user::pool_lease::PoolMappingHold,
    ) {
        if len == 0 {
            return;
        }
        let end = end_of(start, len);
        self.release_pool_mappings_in_range(start, end);
        self.mm.pool_mappings.insert(
            start,
            PoolMapping { start, len, hold: alloc::sync::Arc::new(hold) },
        );
        self.sync_mapping_kmem();
    }

    pub fn pool_overlap_segments(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        overlapping_entries(&self.mm.pool_mappings, start, end, |_, m| m.end())
            .filter_map(|(_, mapping)| overlap_segment(mapping.start, mapping.end(), start, end))
            .collect()
    }

    /// Every virtual range this process maps from `lease`, for forced revoke.
    pub fn pool_segments_for_lease(&self, lease: crate::user::pool_lease::LeaseId) -> Vec<(u64, u64)> {
        self.mm
            .pool_mappings
            .values()
            .filter(|mapping| mapping.hold.lease() == lease)
            .map(|mapping| (mapping.start, mapping.end()))
            .collect()
    }

    pub fn release_pool_mappings_in_range(&mut self, start: u64, end: u64) {
        let keys = overlapping_keys(&self.mm.pool_mappings, start, end, |_, m| m.end());
        if keys.is_empty() {
            return;
        }
        for key in keys {
            let Some(mapping) = self.mm.pool_mappings.remove(&key) else {
                continue;
            };
            let Some(split) = split_around(mapping.start, mapping.end(), start, end) else {
                self.mm.pool_mappings.insert(key, mapping);
                continue;
            };
            if let Some(left_len) = split.left_len {
                self.mm.pool_mappings.insert(
                    mapping.start,
                    PoolMapping { start: mapping.start, len: left_len, hold: mapping.hold.clone() },
                );
            }
            if let Some((len, _)) = split.right {
                self.mm.pool_mappings.insert(
                    end,
                    PoolMapping { start: end, len, hold: mapping.hold.clone() },
                );
            }
        }
        self.sync_mapping_kmem();
    }

    pub fn device_buffer_overlap_segments(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        overlapping_entries(&self.mm.device_buffer_mappings, start, end, |_, m| m.end())
            .filter_map(|(_, mapping)| overlap_segment(mapping.start, mapping.end(), start, end))
            .collect()
    }

    pub fn release_device_buffer_mappings_in_range(&mut self, start: u64, end: u64) {
        let keys = overlapping_keys(&self.mm.device_buffer_mappings, start, end, |_, m| m.end());
        if keys.is_empty() {
            return;
        }
        for key in keys {
            let Some(mapping) = self.mm.device_buffer_mappings.remove(&key) else {
                continue;
            };
            let Some(split) = split_around(mapping.start, mapping.end(), start, end) else {
                self.mm.device_buffer_mappings.insert(key, mapping);
                continue;
            };
            if let Some(left_len) = split.left_len {
                self.mm.device_buffer_mappings.insert(
                    mapping.start,
                    DeviceBufferMapping {
                        start: mapping.start,
                        len: left_len,
                        hold: mapping.hold.clone(),
                    },
                );
            }
            if let Some((len, _)) = split.right {
                self.mm.device_buffer_mappings.insert(
                    end,
                    DeviceBufferMapping { start: end, len, hold: mapping.hold.clone() },
                );
            }
        }
        self.sync_mapping_kmem();
    }

    pub fn record_external_physical_mapping(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let end = end_of(start, len);
        self.release_external_physical_mappings_in_range(start, end);
        self.mm.external_physical_mappings.insert(start, len);
        self.sync_mapping_kmem();
    }

    pub fn external_physical_overlap_segments(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        overlapping_entries(
            &self.mm.external_physical_mappings,
            start,
            end,
            |k, &len| end_of(k, len),
        )
        .filter_map(|(map_start, &map_len)| {
            overlap_segment(map_start, end_of(map_start, map_len), start, end)
        })
        .collect()
    }

    pub fn release_external_physical_mappings_in_range(&mut self, start: u64, end: u64) {
        let keys = overlapping_keys(
            &self.mm.external_physical_mappings,
            start,
            end,
            |k, &len| end_of(k, len),
        );
        if keys.is_empty() {
            return;
        }
        for key in keys {
            let Some(map_len) = self.mm.external_physical_mappings.remove(&key) else {
                continue;
            };
            let Some(split) = split_around(key, end_of(key, map_len), start, end) else {
                self.mm.external_physical_mappings.insert(key, map_len);
                continue;
            };
            if let Some(left_len) = split.left_len {
                self.mm.external_physical_mappings.insert(key, left_len);
            }
            if let Some((len, _)) = split.right {
                self.mm.external_physical_mappings.insert(end, len);
            }
        }
        self.sync_mapping_kmem();
    }

    pub fn shared_region_overlap_segments(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        overlapping_entries(&self.mm.shared_region_mappings, start, end, |_, m| m.end())
            .filter_map(|(_, mapping)| overlap_segment(mapping.start, mapping.end(), start, end))
            .collect()
    }

    pub fn release_shared_region_mappings_in_range(&mut self, start: u64, end: u64) {
        let keys = overlapping_keys(&self.mm.shared_region_mappings, start, end, |_, m| m.end());
        if keys.is_empty() {
            return;
        }
        for key in keys {
            let Some(mapping) = self.mm.shared_region_mappings.remove(&key) else {
                continue;
            };
            let Some(split) = split_around(mapping.start, mapping.end(), start, end) else {
                self.mm.shared_region_mappings.insert(key, mapping);
                continue;
            };
            if let Some(left_len) = split.left_len {
                self.mm.shared_region_mappings.insert(
                    mapping.start,
                    SharedRegionMapping {
                        start: mapping.start,
                        len: left_len,
                        backing_offset: mapping.backing_offset,
                        hold: mapping.hold.clone(),
                    },
                );
            }
            if let Some((len, delta)) = split.right {
                self.mm.shared_region_mappings.insert(
                    end,
                    SharedRegionMapping {
                        start: end,
                        len,
                        backing_offset: match mapping.backing_offset.checked_add(delta) {
                            Some(offset) => offset,
                            None => panic!(
                                "process_state::mappings: shared region split offset overflow (map_start={:#x}, backing_offset={:#x}, delta={:#x}, range={start:#x}..{end:#x})",
                                mapping.start, mapping.backing_offset, delta
                            ),
                        },
                        hold: mapping.hold.clone(),
                    },
                );
            }
        }
        self.sync_mapping_kmem();
    }

    fn mapping_kmem_total(&self) -> u64 {
        (self.mm.shared_memfd_mappings.len() * core::mem::size_of::<SharedMemfdMapping>()
            + self.mm.shared_region_mappings.len() * core::mem::size_of::<SharedRegionMapping>()
            + self.mm.device_buffer_mappings.len() * core::mem::size_of::<DeviceBufferMapping>()
            + self.mm.pool_mappings.len() * core::mem::size_of::<PoolMapping>()
            + self.mm.external_physical_mappings.len() * core::mem::size_of::<(u64, u64)>()
            + self.mm.address_space.immutable_mapping_metadata_bytes())
            as u64
    }

    /// Re-aims the Job charge at the lists' exact byte total. Callers run it
    /// after the list changed, so it cannot refuse: the new record already
    /// exists (admission was `admit_mapping_records`) and a split by unmap
    /// must not fail. A shrink refunds.
    pub fn sync_mapping_kmem(&mut self) {
        let total = self.mapping_kmem_total();
        self.mm.mapping_kmem.set_total_forced(total);
    }

    /// Pre-admit immutable private-image metadata splits, independently of
    /// shared mappings. The MM preflights its complete edit before PTE changes.
    pub fn admit_immutable_mapping_edit(&mut self, start: u64, end: u64) -> bool {
        let extra = self.mm.address_space.immutable_edit_headroom_bytes(start, end) as u64;
        self.mm.mapping_kmem.set_total(self.mapping_kmem_total().saturating_add(extra))
    }

    /// Independently reserve the replacement while the old root retains its meter.
    pub fn reserve_exec_mapping_kmem(&self, address_space: &ProcessAddressSpace)
        -> Option<kernel_mm::api::kmem_charge::SharedMeter>
    {
        self.mm.mapping_kmem.try_peer(address_space.immutable_mapping_metadata_bytes() as u64)
    }

    /// Bills the mapping lists to `group` (the Job's charge group); refused,
    /// charging nothing, when the budget cannot hold the records already
    /// present. A state binds once.
    pub fn bind_mapping_kmem(&mut self, group: usize) -> bool {
        let total = self.mapping_kmem_total();
        self.mm.mapping_kmem.bind(group, total)
    }

    /// Whether `extra` more shared-mapping records fit the Job's `Vma`
    /// budget. Called before the mapping is installed so a refusal leaves
    /// nothing to unwind.
    pub fn admit_mapping_records(&self, extra: usize) -> bool {
        let per_record = core::mem::size_of::<SharedMemfdMapping>()
            .max(core::mem::size_of::<SharedRegionMapping>());
        self.mm
            .mapping_kmem
            .would_admit(self.mapping_kmem_total() + (extra * per_record) as u64)
    }

    pub fn memlock(&self) -> &MemlockLedger {
        &self.mm.memlock
    }

    pub fn memlock_mut(&mut self) -> &mut MemlockLedger {
        &mut self.mm.memlock
    }

    /// Whether any part of `[start, end)` is mapped through a record this
    /// process owns outside the page-table/frame ledger (shared memfd or
    /// region, DMA-BUF, fixed physical window, display surface). Such backing
    /// is released by its own owner and has no leaf claim a relocation could
    /// re-key, so it must not be moved.
    pub fn has_external_backing_in(&self, start: u64, end: u64) -> bool {
        has_overlapping_entry(&self.mm.shared_memfd_mappings, start, end, |_, m| m.end())
            || has_overlapping_entry(&self.mm.shared_region_mappings, start, end, |_, m| m.end())
            || has_overlapping_entry(&self.mm.device_buffer_mappings, start, end, |_, m| m.end())
            || has_overlapping_entry(&self.mm.pool_mappings, start, end, |_, m| m.end())
            || has_overlapping_entry(
                &self.mm.external_physical_mappings,
                start,
                end,
                |k, &len| end_of(k, len),
            )
            || !self.handles().surface_overlap_segments(start, end).is_empty()
    }

    /// Whether `[start, end)` touches the ELF image, heap or stack areas whose
    /// labels `/proc/<pid>/maps` renders from `linux_memory_map`.
    pub fn overlaps_labelled_area(&self, start: u64, end: u64) -> bool {
        self.mm.linux_memory_map.as_ref().is_some_and(|map| {
            map.areas()
                .iter()
                .any(|area| start < area.end && area.start < end)
        })
    }

    #[cfg(test)]
    pub fn mapping_kmem_charged(&self) -> u64 {
        self.mm.mapping_kmem.charged()
    }

    /// Resolve a process-shared futex through retained VMA backing metadata.
    /// The process-state lock pins these holds for the complete resolution;
    /// object IDs/generations remain non-ABA after the returned value escapes.
    pub fn shared_futex_backing_key(
        &self,
        address: u64,
    ) -> Result<SharedFutexBackingKey, AddressSpaceError> {
        self.mm.address_space.validate_shared_futex_word(address)?;
        let word_end = address
            .checked_add(core::mem::size_of::<u32>() as u64)
            .ok_or(AddressSpaceError::AddressOverflow)?;
        let mut resolved = None;

        if let Some((_, mapping)) = self.mm.shared_memfd_mappings.range(..=address).next_back()
            && mapping.start <= address
            && word_end <= mapping.end()
        {
            let key = SharedFutexBackingKey::Memfd {
                object_id: mapping.hold.object_id(),
                byte_offset: mapping
                    .backing_offset
                    .checked_add(address - mapping.start)
                    .ok_or(AddressSpaceError::AddressOverflow)?,
            };
            if resolved.replace(key).is_some() {
                return Err(AddressSpaceError::AlreadyMapped);
            }
        }
        if let Some((_, mapping)) = self.mm.shared_region_mappings.range(..=address).next_back()
            && mapping.start <= address
            && word_end <= mapping.end()
        {
            let key = SharedFutexBackingKey::SharedRegion {
                region_id: mapping.hold.identity(),
                byte_offset: mapping
                    .backing_offset
                    .checked_add(address - mapping.start)
                    .ok_or(AddressSpaceError::AddressOverflow)?,
            };
            // Overlapping stable backings would make the rendezvous key
            // ambiguous. Refuse the wait/wake instead of panicking the
            // kernel on a process-visible mapping state.
            if resolved.replace(key).is_some() {
                return Err(AddressSpaceError::AlreadyMapped);
            }
        }
        resolved.ok_or(AddressSpaceError::NotMapped)
    }

}
