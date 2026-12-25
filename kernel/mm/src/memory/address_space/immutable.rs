//! Format-neutral private aliases of immutable, externally owned frames.
//! Backing custody belongs to the execution root, not a bootstrap/process box.
//! Callers prove immutability and serialize all mapping mutations. Write
//! upgrades copy before publication; no filesystem or ELF/PE policy lives here.
use super::*;
use alloc::sync::Arc;

/// Trusted immutable backing identity and the full resident cost retained by
/// one root lease, including pages not currently mapped by that root.
#[derive(Clone)]
pub struct ImmutableBacking {
    identity_type: core::any::TypeId,
    identity: u64,
    pub(super) pages: u64,
    _hold: Arc<dyn Send + Sync>,
}
impl ImmutableBacking {
    /// `identity` must uniquely identify the retained object within `T`, and
    /// `pages` must cover every resident page pinned by `hold` for its life.
    pub fn new<T: Send + Sync + 'static>(identity: u64, pages: u64, hold: Arc<T>) -> Self {
        Self { identity_type: core::any::TypeId::of::<T>(), identity, pages, _hold: hold }
    }
    pub(super) fn same_identity(&self, other: &Self) -> bool {
        self.identity_type == other.identity_type && self.identity == other.identity
    }
}

#[derive(Clone)]
pub(super) struct ImmutableMapping {
    pub(super) start: u64,
    pub(super) end: u64,
    backing: ImmutableBacking,
}
impl core::fmt::Debug for ImmutableMapping {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ImmutableMapping")
            .field("start", &self.start)
            .field("end", &self.end)
            .finish()
    }
}

fn without_range(
    mappings: &[ImmutableMapping],
    start: u64,
    end: u64,
) -> Result<Vec<ImmutableMapping>, AddressSpaceError> {
    let mut result = Vec::new();
    let intersects = mappings.iter().any(|m| start < m.end && end > m.start);
    result
        .try_reserve_exact(mappings.len().saturating_add(usize::from(intersects)))
        .map_err(|_| AddressSpaceError::OutOfFrames)?;
    for mapping in mappings {
        if end <= mapping.start || start >= mapping.end {
            result.push(mapping.clone());
        } else {
            if mapping.start < start {
                result.push(ImmutableMapping {
                    end: start,
                    ..mapping.clone()
                });
            }
            if mapping.end > end {
                result.push(ImmutableMapping {
                    start: end,
                    ..mapping.clone()
                });
            }
        }
    }
    Ok(result)
}

impl ProcessAddressSpace {
    /// Host-only metadata fixture; it must never be used for page-table access.
    #[cfg(all(debug_assertions, not(rustos_boot_image)))]
    pub fn add_immutable_metadata_for_tests(&mut self) {
        assert_eq!(self.pml4_frame_phys, 0);
        let backing = ImmutableBacking::new(1, 1, Arc::new(()));
        let Some(owner) = self.execution.as_mut() else {
            panic!("add_immutable_metadata_for_tests: missing test MM owner");
        };
        if let Err(error) = owner.retain_backing(backing.clone()) {
            panic!("add_immutable_metadata_for_tests: retain_backing failed: {error:?}");
        }
        self.immutable.push(ImmutableMapping {
            start: USER_SPACE_BASE,
            end: USER_SPACE_BASE + PAGE_4KIB_U64,
            backing,
        });
    }

    /// `backing` must retain every frame and guarantee immutable contents for
    /// its entire lifetime. Only trusted kernel backing objects call this API;
    /// user physical addresses are never authority. Private writes are copied.
    /// New immutable aliases are prepared only on an unpublished, unbound root;
    /// this ensures their resident and metadata costs are admitted at binding.
    pub fn map_immutable_user_pages_at(
        &mut self,
        start: VirtAddr,
        frames: &[u64],
        flags: PageTableFlags,
        backing: ImmutableBacking,
    ) -> Result<UserRegion, AddressSpaceError> {
        if flags.contains(PageTableFlags::WRITABLE) {
            return Err(AddressSpaceError::ProtectionViolation);
        }
        if backing.identity == 0 || backing.pages == 0 {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
        let owner = self
            .execution
            .as_mut()
            .ok_or(AddressSpaceError::InvalidFrameOwnership)?;
        if owner.backings_bound() {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
        validate_user_page_range(start, frames.len())?;
        self.immutable
            .try_reserve(1)
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        // Retain BEFORE any external PTE can exist, including failed-map paths.
        // Execution pins and ordinary Drop both retain this until cold reclaim.
        let added = owner.retain_backing(backing.clone())?;
        let region = match self.map_existing_user_pages_at(start, frames, flags) {
            Ok(region) => region,
            Err(error) => {
                if added {
                    let Some(owner) = self.execution.as_mut() else {
                        panic!("immutable mapping rollback lost live MM owner");
                    };
                    owner.cancel_backing(backing);
                }
                return Err(error);
            }
        };
        self.immutable.push(ImmutableMapping {
            start: start.as_u64(),
            end: region.end().as_u64(),
            backing,
        });
        Ok(region)
    }

    pub fn immutable_mapping_metadata_bytes(&self) -> usize {
        // Root custody conservatively retains one Arc per admitted segment
        // until retirement, even after the live range is unmapped/privatized.
        self.immutable.capacity() * core::mem::size_of::<ImmutableMapping>()
            + self
                .execution
                .as_ref()
                .map_or(0, |owner| owner.backing_metadata_bytes())
    }

    /// Worst-case live-record growth for a single partial protection/unmap.
    /// Root custody does not grow on edits; a split adds at most one record.
    pub fn immutable_edit_headroom_bytes(&self, start: u64, end: u64) -> usize {
        if !self
            .immutable
            .iter()
            .any(|m| start < m.end && end > m.start)
        {
            return 0;
        }
        self.immutable
            .len()
            .saturating_add(1)
            .saturating_sub(self.immutable.capacity())
            * core::mem::size_of::<ImmutableMapping>()
    }

    /// Whether any private-image alias record intersects `[start, end)`.
    pub fn immutable_overlaps(&self, start: u64, end: u64) -> bool {
        self.immutable
            .iter()
            .any(|m| start < m.end && end > m.start)
    }

    #[cfg(test)]
    pub(super) fn immutable_contains(&self, addr: u64) -> bool {
        self.immutable
            .iter()
            .any(|m| m.start <= addr && addr < m.end)
    }

    pub(super) fn immutable_unmap_plan(
        &self,
        start: u64,
        end: u64,
        external: &[(u64, u64)],
    ) -> Result<(Vec<(u64, u64)>, Vec<ImmutableMapping>), AddressSpaceError> {
        let mut segments = Vec::new();
        segments
            .try_reserve_exact(external.len().saturating_add(self.immutable.len()))
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        segments.extend_from_slice(external);
        segments.extend(
            self.immutable
                .iter()
                .filter(|m| start < m.end && end > m.start)
                .map(|m| (m.start, m.end)),
        );
        Ok((segments, without_range(&self.immutable, start, end)?))
    }

    pub(super) fn clone_immutable_mappings_into(
        &self,
        child: &mut Self,
    ) -> Result<(), AddressSpaceError> {
        if child
            .execution
            .as_ref()
            .ok_or(AddressSpaceError::InvalidFrameOwnership)?
            .backings_bound()
            || !child.immutable.is_empty()
        {
            return Err(AddressSpaceError::InvalidFrameOwnership);
        }
        child.immutable.try_reserve_exact(self.immutable.len())
            .map_err(|_| AddressSpaceError::ForkMetadataAllocation)?;
        let mut leaf_table = None;
        let mut child_dirs = LeafTableCache::new();
        let mut parent_leaf: Option<(u64, PhysAddr)> = None;
        let mut flags_memo: Option<(u64, PageTableFlags)> = None;
        let parent_root = self.root_phys();
        for mapping in &self.immutable {
            // Retain backing before the first child PTE. On any failure the
            // unpublished child drops as a unit; its root still owns every
            // partial alias and lease until page-table retirement completes.
            child
                .execution
                .as_mut()
                .ok_or(AddressSpaceError::InvalidFrameOwnership)?
                .retain_backing(mapping.backing.clone())
                .map_err(|error| match error {
                    AddressSpaceError::OutOfFrames => AddressSpaceError::ForkMetadataAllocation,
                    other => other,
                })?;
            for addr in (mapping.start..mapping.end).step_by(PAGE_4KIB) {
                let virt = VirtAddr::new(addr);
                let block = addr / ANON_HUGE_BYTES;
                let src_pt = match parent_leaf {
                    Some((previous, table)) if previous == block => table,
                    _ => {
                        let table = pager_fault_mapping::with_prepared_user_leaf_table(
                            parent_root,
                            virt,
                            Ok,
                        )?;
                        parent_leaf = Some((block, table));
                        table
                    }
                };
                let raw = pager_fault_mapping::read_user_pt_entry_word(src_pt, p1_index(virt));
                if raw & PageTableFlags::PRESENT.bits() == 0 {
                    return Err(AddressSpaceError::NotMapped);
                }
                let phys = PhysAddr::new(raw & 0x000f_ffff_ffff_f000);
                let raw_flags = raw & !0x000f_ffff_ffff_f000;
                let flags = match flags_memo {
                    Some((seen, normalized)) if seen == raw_flags => normalized,
                    _ => {
                        let observed = PageTableFlags::from_bits_truncate(raw_flags);
                        if observed.intersects(
                            PageTableFlags::WRITABLE | ROOT_OWNED_USER_LEAF | COW_USER_LEAF,
                        ) {
                            return Err(AddressSpaceError::InvalidFrameOwnership);
                        }
                        let normalized = normalize_user_page_flags(
                            observed.difference(PageTableFlags::ACCESSED | PageTableFlags::DIRTY),
                        )?;
                        flags_memo = Some((raw_flags, normalized));
                        normalized
                    }
                };
                let table = match leaf_table {
                    Some((previous, table)) if previous == block => table,
                    _ => {
                        let table = child_dirs.ensure(child, addr)?;
                        leaf_table = Some((block, table));
                        table
                    }
                };
                map_user_leaf_in_table(table, virt, phys, flags)?;
            }
            child.immutable.push(mapping.clone());
        }
        Ok(())
    }

    /// Stage ALL private copies/descriptors before rewriting any PTE. Source
    /// leases remain root-owned even after the replacement shootdown completes.
    pub(super) fn privatize_immutable_pages(
        &mut self,
        start: VirtAddr,
        pages: usize,
    ) -> Result<(), AddressSpaceError> {
        let end = page_addr(start, pages)?.as_u64();
        if !self
            .immutable
            .iter()
            .any(|m| start.as_u64() < m.end && end > m.start)
        {
            return Ok(());
        }
        let remaining = without_range(&self.immutable, start.as_u64(), end)?;
        let count: usize = self
            .immutable
            .iter()
            .map(|m| {
                (m.end.min(end).saturating_sub(m.start.max(start.as_u64())) / PAGE_4KIB_U64)
                    as usize
            })
            .sum();
        // The whole-span check avoids unnecessary staging. Each claim below
        // also reserves quota atomically; failed staging refunds all claims.
        if !phys::root_admits(self.pml4_frame_phys, count as u64) {
            return Err(AddressSpaceError::OutOfFrames);
        }
        let mut staged = StagedCopies {
            root: self.pml4_frame_phys,
            frames: Vec::new(),
        };
        staged
            .frames
            .try_reserve_exact(count)
            .map_err(|_| AddressSpaceError::OutOfFrames)?;
        let mut batch = PrivateFrameBatch::new();
        for mapping in &self.immutable {
            let mut addr = mapping.start.max(start.as_u64());
            let limit = mapping.end.min(end);
            while addr < limit {
                let virt = VirtAddr::new(addr);
                let (source, flags) = self
                    .translate_user_with_flags(virt)
                    .ok_or(AddressSpaceError::NotMapped)?;
                if flags.intersects(ROOT_OWNED_USER_LEAF | COW_USER_LEAF)
                    || phys::data_leaf_is_owned(self.pml4_frame_phys, addr, source.as_u64())
                {
                    return Err(AddressSpaceError::InvalidFrameOwnership);
                }
                let frame = batch.take(count - staged.frames.len())?;
                if let Err(error) = data_claim_result(phys::claim_data_leaf(self.pml4_frame_phys, addr, frame.as_u64())) {
                    phys::free_frame(frame);
                    return Err(error);
                }
                // SAFETY: source is pinned immutable backing; frame is a fresh
                // exclusively owned page and both direct-map spans are 4 KiB.
                unsafe {
                    ptr::copy_nonoverlapping(
                        higher_half_ptr(source),
                        higher_half_ptr(frame),
                        PAGE_4KIB,
                    );
                }
                staged.frames.push((virt, frame, flags));
                addr += PAGE_4KIB_U64;
            }
        }
        let mutation = begin_address_space_mutation(self.root_phys());
        for &(virt, frame, flags) in &staged.frames {
            // Serialized full-span preflight proved these tables and leaves;
            // no allocation or fallible authority lookup remains at commit.
            if let Err(error) = pager_fault_mapping::with_prepared_user_leaf_mut(
                self.root_phys(),
                virt,
                |entry| {
                    entry.set_addr(frame, flags | ROOT_OWNED_USER_LEAF);
                    Ok(())
                },
            ) {
                panic!(
                    "immutable replacement lost preflighted leaf root={:#x} va={:#x} frame={:#x} error={error:?}",
                    self.pml4_frame_phys,
                    virt.as_u64(),
                    frame.as_u64()
                );
            }
            phys::publish_data_leaf(self.pml4_frame_phys, virt.as_u64(), frame.as_u64());
        }
        staged.frames.clear(); // custody now belongs to the exact root ledger
        self.immutable = remaining;
        drop(mutation.flush_for_reclaim());
        Ok(())
    }
}

/// Owned but not yet charged or published. A failure while inspecting a later
/// source leaf returns the unused tail independently of the claimed copies.
struct PrivateFrameBatch {
    frames: [PhysAddr; FRAME_BATCH_CHUNK],
    available: usize,
}

impl PrivateFrameBatch {
    const fn new() -> Self {
        Self {
            frames: [PhysAddr::new(0); FRAME_BATCH_CHUNK],
            available: 0,
        }
    }

    fn take(&mut self, remaining: usize) -> Result<PhysAddr, AddressSpaceError> {
        if self.available == 0 {
            let want = remaining.min(FRAME_BATCH_CHUNK);
            self.available = phys::alloc_frames_batch_user(&mut self.frames[..want]);
            if self.available == 0 {
                return Err(AddressSpaceError::OutOfFrames);
            }
        }
        self.available -= 1;
        Ok(self.frames[self.available])
    }
}

impl Drop for PrivateFrameBatch {
    fn drop(&mut self) {
        if self.available != 0 {
            free_frame_buffer_tail(&self.frames[..self.available]);
        }
    }
}

struct StagedCopies {
    root: u64,
    frames: Vec<(VirtAddr, PhysAddr, PageTableFlags)>,
}
impl Drop for StagedCopies {
    fn drop(&mut self) {
        for &(virt, frame, _) in &self.frames {
            phys::cancel_data_leaf(self.root, virt.as_u64(), frame.as_u64());
            phys::free_frame(frame);
        }
    }
}

/// Exercise the actual PTE/descriptor/TLB paths in the existing boot smoke,
/// not just host-side range planners. The source is never mutated after share.
pub(super) fn smoke_test() {
    let start = VirtAddr::new(USER_SPACE_BASE);
    let mut source = match ProcessAddressSpace::new() {
        Ok(space) => space,
        Err(error) => panic!("immutable smoke: source root failed: {error:?}"),
    };
    if let Err(error) = source.map_zeroed_user_pages_at(start, 3, PageTableFlags::NO_EXECUTE) {
        panic!("immutable smoke: source pages failed: {error:?}");
    }
    if let Err(error) = source.initialize_user_bytes(start, b"immutable") {
        panic!("immutable smoke: source bytes failed: {error:?}");
    }
    let frames = (0..3)
        .map(|i| {
            let addr = match page_addr(start, i) {
                Ok(addr) => addr,
                Err(error) => panic!("immutable smoke: source page addr {i} failed: {error:?}"),
            };
            let Some(phys) = source.translate_user(addr) else {
                panic!("immutable smoke: source page {i} unmapped");
            };
            phys.as_u64()
        })
        .collect::<Vec<_>>();
    let backing = ImmutableBacking::new(1, 3, Arc::new(source));
    let mut parent = match ProcessAddressSpace::new() {
        Ok(space) => space,
        Err(error) => panic!("immutable smoke: parent root failed: {error:?}"),
    };
    if let Err(error) =
        parent.map_immutable_user_pages_at(start, &frames, PageTableFlags::NO_EXECUTE, backing.clone())
    {
        panic!("immutable smoke: immutable mapping failed: {error:?}");
    }
    assert!(parent.initialize_user_bytes(start, b"bad").is_err());
    // A budget smaller than the complete copy set must refuse without
    // changing any old PTE, byte, descriptor or charge.
    const GROUP: usize = crate::memory::charge::CHARGE_GROUPS - 2;
    crate::memory::charge::init_group(GROUP, None);
    crate::memory::kmem_charge::init_group(GROUP, None);
    assert!(parent.bind_job_charge(GROUP));
    crate::memory::charge::set_limit(GROUP, 4);
    assert_eq!(
        parent.protect_user_pages_at(
            start,
            3,
            PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE
        ),
        Err(AddressSpaceError::OutOfFrames)
    );
    assert_eq!(crate::memory::charge::usage(GROUP), 3);
    for (index, frame) in frames.iter().enumerate() {
        let addr = match page_addr(start, index) {
            Ok(addr) => addr,
            Err(error) => panic!("immutable smoke: check page addr {index} failed: {error:?}"),
        };
        let Some((actual, flags)) = parent.translate_user_with_flags(addr) else {
            panic!("immutable smoke: parent page {index} unmapped");
        };
        assert_eq!(actual.as_u64(), *frame);
        assert!(!flags.contains(PageTableFlags::WRITABLE));
    }
    crate::memory::charge::set_limit(GROUP, crate::memory::charge::UNLIMITED);
    let middle = match page_addr(start, 1) {
        Ok(addr) => addr,
        Err(error) => panic!("immutable smoke: middle page addr failed: {error:?}"),
    };
    if let Err(error) =
        parent.protect_user_pages_at(middle, 1, USER_INACCESSIBLE_LEAF | PageTableFlags::NO_EXECUTE)
    {
        panic!("immutable smoke: hide immutable page failed: {error:?}");
    }
    let mut hidden_bytes = [0u8; 1];
    assert!(parent.copy_from_user(middle, &mut hidden_bytes).is_err());
    let mut child = match parent.clone_user_space_cow(&[], &[]) {
        Ok(space) => space,
        Err(error) => panic!("immutable smoke: immutable fork failed: {error:?}"),
    };
    let Some(child_start_phys) = child.translate_user(start) else {
        panic!("immutable smoke: child start page unmapped");
    };
    assert_eq!(child_start_phys.as_u64(), frames[0]);
    assert_eq!(child.immutable.len(), 1, "different PTE protections do not duplicate backing custody records");
    assert!(child.copy_from_user(middle, &mut hidden_bytes).is_err());
    if let Err(error) = child.protect_user_pages_at(middle, 1, PageTableFlags::NO_EXECUTE) {
        panic!("immutable smoke: restore child access failed: {error:?}");
    }
    if let Err(error) = child.copy_from_user(middle, &mut hidden_bytes) {
        panic!("immutable smoke: restored child read failed: {error:?}");
    }
    assert!(parent.copy_from_user(middle, &mut hidden_bytes).is_err());
    if let Err(error) = parent.protect_user_pages_at(middle, 1, PageTableFlags::NO_EXECUTE) {
        panic!("immutable smoke: restore parent access failed: {error:?}");
    }
    if let Err(error) = parent.copy_from_user(middle, &mut hidden_bytes) {
        panic!("immutable smoke: restored parent read failed: {error:?}");
    }
    let last = match page_addr(start, 2) {
        Ok(addr) => addr,
        Err(error) => panic!("immutable smoke: last page addr failed: {error:?}"),
    };
    if let Err(error) =
        parent.protect_user_pages_at(last, 1, USER_INACCESSIBLE_LEAF | PageTableFlags::NO_EXECUTE)
    {
        panic!("immutable smoke: hide before unmap failed: {error:?}");
    }
    if let Err(error) =
        parent.protect_user_pages_at(start, 1, PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE)
    {
        panic!("immutable smoke: private write upgrade failed: {error:?}");
    }
    let Some(parent_start_phys) = parent.translate_user(start) else {
        panic!("immutable smoke: parent start page unmapped after upgrade");
    };
    assert_ne!(parent_start_phys.as_u64(), frames[0]);
    assert_eq!(crate::memory::charge::usage(GROUP), 4, "copy plus retained whole backing");
    if let Err(error) = parent.copy_into_user(start, b"private!!") {
        panic!("immutable smoke: private write failed: {error:?}");
    }
    let mut bytes = [0u8; 9];
    if let Err(error) = child.copy_from_user(start, &mut bytes) {
        panic!("immutable smoke: fork source read failed: {error:?}");
    }
    assert_eq!(&bytes, b"immutable");
    if let Err(error) = parent.unmap_present_user_pages_with_external_at(middle, 1, &[]) {
        panic!("immutable smoke: private partial unmap failed: {error:?}");
    }
    if let Err(error) = parent.map_zeroed_user_pages_at(middle, 1, PageTableFlags::NO_EXECUTE) {
        panic!("immutable smoke: reused hole failed: {error:?}");
    }
    if let Err(error) = parent.unmap_present_user_pages_with_external_at(start, 3, &[]) {
        panic!("immutable smoke: mixed owned/external unmap failed: {error:?}");
    }
    assert_eq!(crate::memory::charge::usage(GROUP), 3, "unmap cannot refund retained backing");
    drop(parent);
    drop(backing);
    if let Err(error) = child.copy_from_user(start, &mut bytes) {
        panic!("immutable smoke: child retains backing failed: {error:?}");
    }
    assert_eq!(&bytes, b"immutable");
    if let Err(error) =
        child.protect_user_pages_at(start, 3, PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE)
    {
        panic!("immutable smoke: child write upgrade failed: {error:?}");
    }
    if let Err(error) = child.copy_into_user(start, b"childcopy") {
        panic!("immutable smoke: child private write failed: {error:?}");
    }
    smoke_private_copy_batches();
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Memory,
        "immutable-private-mapping-smoke",
        3,
        4,
    );
}

/// Exercise refill and a short final batch across a real range write upgrade.
fn smoke_private_copy_batches() {
    const PAGES: usize = FRAME_BATCH_CHUNK + 1;
    let start = VirtAddr::new(USER_SPACE_BASE);
    let last = match page_addr(start, PAGES - 1) {
        Ok(addr) => addr,
        Err(error) => panic!("immutable smoke: invalid final page: {error:?}"),
    };
    let mut src = match ProcessAddressSpace::new() {
        Ok(space) => space,
        Err(error) => panic!("immutable smoke: batch source root failed: {error:?}"),
    };
    if let Err(error) = src.map_zeroed_user_pages_at(start, PAGES, PageTableFlags::NO_EXECUTE) {
        panic!("immutable smoke: batch source pages failed: {error:?}");
    }
    if let Err(error) = src.initialize_user_bytes(last, b"last") {
        panic!("immutable smoke: batch source bytes failed: {error:?}");
    }
    let frames = (0..PAGES)
        .map(|i| {
            let addr = match page_addr(start, i) {
                Ok(addr) => addr,
                Err(error) => {
                    panic!("immutable smoke: batch source page addr {i} failed: {error:?}")
                }
            };
            let Some(phys) = src.translate_user(addr) else {
                panic!("immutable smoke: batch source page {i} unmapped");
            };
            phys.as_u64()
        })
        .collect::<Vec<_>>();
    let mut dst = match ProcessAddressSpace::new() {
        Ok(space) => space,
        Err(error) => panic!("immutable smoke: batch destination root failed: {error:?}"),
    };
    if let Err(error) = dst.map_immutable_user_pages_at(
        start,
        &frames,
        PageTableFlags::NO_EXECUTE,
        ImmutableBacking::new(2, PAGES as u64, Arc::new(src)),
    ) {
        panic!("immutable smoke: batch immutable mapping failed: {error:?}");
    }
    if let Err(error) =
        dst.protect_user_pages_at(start, PAGES, PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE)
    {
        panic!("immutable smoke: batch private write upgrade failed: {error:?}");
    }
    for (i, source) in frames.iter().enumerate() {
        let addr = match page_addr(start, i) {
            Ok(addr) => addr,
            Err(error) => panic!("immutable smoke: batch dst page addr {i} failed: {error:?}"),
        };
        let Some(phys) = dst.translate_user(addr) else {
            panic!("immutable smoke: batch dst page {i} unmapped");
        };
        assert_ne!(phys.as_u64(), *source);
    }
    let mut observed = [0; 4];
    if let Err(error) = dst.copy_from_user(last, &mut observed) {
        panic!("immutable smoke: batch copy bytes failed: {error:?}");
    }
    assert_eq!(&observed, b"last");
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mapping(start: u64, end: u64) -> ImmutableMapping {
        ImmutableMapping {
            start,
            end,
            backing: ImmutableBacking::new(1, 1, Arc::new(())),
        }
    }
    #[test]
    fn private_range_removal_splits_without_releasing_the_backing() {
        let original = [mapping(0x1000, 0x9000), mapping(0xa000, 0xc000)];
        let backing = original[0].backing.clone();
        let result = without_range(&original, 0x3000, 0x6000).unwrap();
        assert_eq!(
            result.iter().map(|m| (m.start, m.end)).collect::<Vec<_>>(),
            [(0x1000, 0x3000), (0x6000, 0x9000), (0xa000, 0xc000)]
        );
        assert!(Arc::ptr_eq(&backing._hold, &result[0].backing._hold));
        assert!(Arc::ptr_eq(&backing._hold, &result[1].backing._hold));
        assert!(without_range(&original, 0, 0x10000).unwrap().is_empty());
    }
    #[test]
    fn immutable_ranges_are_half_open_and_do_not_claim_a_reused_hole() {
        let mut space = ProcessAddressSpace::empty_for_tests();
        space.immutable.push(mapping(0x1000, 0x5000));
        space.immutable = without_range(&space.immutable, 0x2000, 0x3000).unwrap();
        assert!(space.immutable_contains(0x1fff));
        assert!(!space.immutable_contains(0x2000));
        assert!(space.immutable_contains(0x3000));
        assert!(!space.immutable_contains(0x5000));
    }
}
