//! Process descriptor table and open-description capability lifetime.
//!
//! - **Owner:** `kernel-ps` owns descriptor slots; provider services own the
//!   referenced open descriptions.
//! - **Boundary:** User fd numbers are untrusted indices and never provider
//!   identities.
//! - **Lifecycle:** Install, dup/fork retain, close-on-exec filter, transfer,
//!   final close, and provider settlement preserve one exact reference count.
//! - **Concurrency:** Table mutation is process-serialized; provider callbacks
//!   and deferred settlement run after local mutation state is released.
//! - **Failure:** Capacity, stale token, transfer, and provider-restart errors
//!   leave the source descriptor and reference ledger consistent.
//! - **Forbidden:** No fabricated standard descriptors, close-as-success after
//!   lost settlement, or slot reuse before exact reference withdrawal.
//! - **Evidence:** `ipc-handle-transfer` and `vfs-open-description`.
use super::*;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

#[derive(Debug, Clone)]
pub struct HandleEntry {
    handle: KernelHandle,
    token: HandleToken,
    rights: HandleRights,
    fd_flags: u32,
    status_flags: u64,
}

impl HandleEntry {
    pub fn new(handle: KernelHandle, fd_flags: u32, status_flags: u64) -> Self {
        let status_flags = status_flags & STATUS_FLAG_MASK;
        let rights = handle.default_rights(status_flags);
        Self::new_with_rights(handle, rights, fd_flags, status_flags)
    }

    pub fn new_with_rights(
        handle: KernelHandle,
        rights: HandleRights,
        fd_flags: u32,
        status_flags: u64,
    ) -> Self {
        Self {
            token: handle.token(),
            handle,
            rights,
            fd_flags,
            status_flags: status_flags & STATUS_FLAG_MASK,
        }
    }

    pub fn handle(&self) -> &KernelHandle {
        &self.handle
    }

    pub fn handle_mut(&mut self) -> &mut KernelHandle {
        &mut self.handle
    }

    pub fn token(&self) -> HandleToken {
        self.token
    }

    pub fn rights(&self) -> HandleRights {
        self.rights
    }

    pub fn supports_transfer(&self) -> bool {
        // AF_INET has the same service-owned open-description lifetime as a
        // local socket.  Its first reference is created directly in the
        // transfer registry, so this table-level admission is the single
        // capability gate for both that publication and later fd transfer.
        self.handle.supports_descriptor_transfer(self.rights)
            || matches!(&self.handle, KernelHandle::InetSocket(_)) && self.rights.allows_transfer()
    }

    pub fn ipc_transfer_descriptor(
        &self,
        transfer_id: u64,
    ) -> Option<crate::ipc::KernelTransferredHandle> {
        (transfer_id != 0 && self.supports_transfer())
            .then(|| crate::ipc::KernelTransferredHandle::new(transfer_id, self.token, self.rights))
    }

    pub fn into_handle(self) -> KernelHandle {
        self.handle
    }

    pub fn fd_flags(&self) -> u32 {
        self.fd_flags
    }

    pub fn set_fd_flags(&mut self, fd_flags: u32) {
        self.fd_flags = fd_flags & FD_CLOEXEC;
    }

    pub fn status_flags(&self) -> u64 {
        self.status_flags
    }

    pub fn set_status_flags(&mut self, status_flags: u64) {
        // The access mode and `O_PATH` are fixed when the description opens.
        let fixed_bits = linux_abi::O_ACCMODE | linux_abi::O_PATH;
        let fixed = self.status_flags & fixed_bits;
        let mutable = status_flags & !fixed_bits;
        self.status_flags = fixed | (mutable & STATUS_FLAG_MASK);
    }
}

#[derive(Debug)]
pub struct TransferredHandleEntry {
    entry: Option<HandleEntry>,
}

impl TransferredHandleEntry {
    pub fn from_entry(entry: HandleEntry) -> Option<Self> {
        if !entry.supports_transfer() {
            return None;
        }
        if !acquire_entry_descriptor_reference(&entry) {
            return None;
        }
        Some(Self { entry: Some(entry) })
    }

    /// Wraps the first provider-owned descriptor reference for deferred IPC
    /// publication without acquiring a second provider reference.
    ///
    /// The caller must have just created the provider object with exactly one
    /// live reference and must either bind this entry to a reply or reclaim it
    /// before asking that provider to discard the object.  Ordinary fd export
    /// uses [`Self::from_entry`] instead because an already-installed source
    /// descriptor needs an additional reference while both entries coexist.
    pub fn from_initial_entry(entry: HandleEntry) -> Option<Self> {
        entry
            .supports_transfer()
            .then_some(Self { entry: Some(entry) })
    }

    pub fn entry(&self) -> &HandleEntry {
        let Some(entry) = self.entry.as_ref() else {
            panic!("user::handles::table: transferred handle entry was already consumed");
        };
        entry
    }

    pub fn ipc_descriptor(&self, transfer_id: u64) -> Option<crate::ipc::KernelTransferredHandle> {
        self.entry().ipc_transfer_descriptor(transfer_id)
    }

    pub fn into_entry(self) -> HandleEntry {
        let mut this = self;
        let Some(entry) = this.entry.take() else {
            panic!("user::handles::table: transferred handle entry was already consumed");
        };
        entry
    }
}

impl Drop for TransferredHandleEntry {
    fn drop(&mut self) {
        release_entry_and_purge_console_if_safe(self.entry.as_ref());
    }
}

/// Outcome of closing a single descriptor slot in [`HandleTable`].
#[derive(Debug)]
pub struct SingleHandleRelease {
    pub handle: KernelHandle,
    /// `Some(token)` iff this close performed the unique `1 -> 0` final release
    /// of a [`ConsoleHandle`] so callers can purge `WAITSET_PROVIDER_SESSIOND`
    /// epoll interests outside all locks.
    pub final_console_token: Option<u64>,
}

/// Outcome of closing one or more descriptor slots in [`HandleTable`].
#[derive(Debug, Default)]
pub struct HandleReleaseReport {
    pub closed: Vec<KernelHandle>,
    /// Console open-description tokens that reached their unique `1 -> 0` final
    /// release during this operation.
    pub final_consoles: Vec<u64>,
}

/// Result of probing for the lowest installable descriptor slot.
enum FreeSlot {
    Standard(usize),
    Dynamic(usize),
}

/// Bytes charged to the owning Job for one dynamic descriptor slot.
const SLOT_BYTES: u64 = core::mem::size_of::<Option<HandleEntry>>() as u64;

/// The Job charge group a table's dynamic slots are billed to, and the bytes
/// billed so far. A table is bound once, when its process is published into a
/// job, and refunds exactly `charged` when it is dropped.
#[derive(Clone, Copy)]
struct KmemBinding {
    group: usize,
    charged: u64,
}

pub struct HandleTable {
    standard: [Option<HandleEntry>; FIRST_DYNAMIC_FD as usize],
    entries: Vec<Option<HandleEntry>>,
    reserved: BTreeMap<u64, u64>,
    next_reservation_id: u64,
    kmem: Option<KmemBinding>,
    occupied_count: usize,
    lowest_free_hint: u64,
    may_have_display_surface: bool,
}

impl Clone for HandleTable {
    fn clone(&self) -> Self {
        // A slot whose descriptor reference can no longer be acquired (its
        // backing object was torn down under the parent) is left closed in the
        // child. Failing the whole fork with a panic would let one stale
        // descriptor take down the kernel, and keeping the entry would hand
        // the child an fd without the reference that must back it.
        let clone_slot = |slot: &Option<HandleEntry>| {
            slot.as_ref()
                .filter(|entry| acquire_entry_descriptor_reference(entry))
                .cloned()
        };
        let standard: [Option<HandleEntry>; FIRST_DYNAMIC_FD as usize] =
            core::array::from_fn(|index| clone_slot(&self.standard[index]));
        let entries: Vec<Option<HandleEntry>> = self.entries.iter().map(clone_slot).collect();
        let occupied_count = standard.iter().filter(|e| e.is_some()).count()
            + entries.iter().filter(|e| e.is_some()).count();
        let lowest_free_hint = standard
            .iter()
            .enumerate()
            .find_map(|(i, e)| e.is_none().then_some(i as u64))
            .or_else(|| {
                entries
                    .iter()
                    .enumerate()
                    .find_map(|(i, e)| e.is_none().then_some(FIRST_DYNAMIC_FD as u64 + i as u64))
            })
            .unwrap_or(FIRST_DYNAMIC_FD as u64 + entries.len() as u64);
        let may_have_display_surface = self.may_have_display_surface
            && standard
                .iter()
                .chain(entries.iter())
                .flatten()
                .any(|e| matches!(e.handle(), KernelHandle::DisplaySurface(_)));
        Self {
            standard,
            entries,
            // An in-flight receive transaction belongs to the calling
            // process only. Forked children must not inherit invisible slots.
            reserved: BTreeMap::new(),
            next_reservation_id: self.next_reservation_id,
            // A fork child is billed by its own publication into a job.
            kmem: None,
            occupied_count,
            lowest_free_hint,
            may_have_display_surface,
        }
    }
}

impl HandleTable {
    /// Clones a Ring0-backed `Pipe` or `Console` descriptor for child stdio inheritance
    /// during `NtCreateUserProcess`, acquiring its descriptor reference cleanly.
    pub fn clone_transferable_stdio_entry(&self, fd: u64) -> Option<HandleEntry> {
        let entry = self.get_entry(fd)?;
        if !matches!(
            entry.handle(),
            KernelHandle::Pipe(_) | KernelHandle::Console(_)
        ) {
            return None;
        }
        acquire_entry_descriptor_reference(entry).then(|| entry.clone())
    }

    /// Replaces standard descriptor `slot` (`0..3`) with `entry`, returning any
    /// previously installed entry for external reference drop.
    pub fn replace_standard_entry(&mut self, slot: usize, entry: HandleEntry) -> Option<HandleEntry> {
        if slot >= FIRST_DYNAMIC_FD as usize {
            return None;
        }
        if matches!(entry.handle(), KernelHandle::DisplaySurface(_)) {
            self.may_have_display_surface = true;
        }
        let prev = self.standard[slot].replace(entry);
        if prev.is_none() {
            self.occupied_count += 1;
        }
        prev
    }
}

impl HandleTable {
    pub fn new() -> Self {
        Self {
            standard: [
                Some(HandleEntry::new(
                    KernelHandle::Console(ConsoleHandle::new(ConsoleStreamKind::Input)),
                    0,
                    linux_abi::O_RDONLY,
                )),
                Some(HandleEntry::new(
                    KernelHandle::Console(ConsoleHandle::new(ConsoleStreamKind::Output)),
                    0,
                    linux_abi::O_WRONLY,
                )),
                Some(HandleEntry::new(
                    KernelHandle::Console(ConsoleHandle::new(ConsoleStreamKind::Error)),
                    0,
                    linux_abi::O_WRONLY,
                )),
            ],
            entries: Vec::new(),
            reserved: BTreeMap::new(),
            next_reservation_id: 1,
            kmem: None,
            occupied_count: FIRST_DYNAMIC_FD as usize,
            lowest_free_hint: FIRST_DYNAMIC_FD as u64,
            may_have_display_surface: false,
        }
    }

    /// Bills this table's dynamic slots, now and as it grows, to `group`
    /// (the Job's charge group). Refuses, charging nothing, when the Job's
    /// hierarchical handle-table limit cannot hold the slots already present.
    pub fn bind_kmem_group(&mut self, group: usize) -> bool {
        if self.kmem.is_some() {
            return false;
        }
        let bytes = (self.entries.len() as u64).saturating_mul(SLOT_BYTES);
        if !kernel_mm::api::kmem_charge::try_charge(
            kernel_mm::api::kmem_charge::Class::HandleTable,
            group,
            bytes,
        ) {
            return false;
        }
        self.kmem = Some(KmemBinding { group, charged: bytes });
        true
    }

    /// Bytes currently billed for dynamic slots (zero when unbound).
    #[cfg(test)]
    pub fn kmem_charged_bytes(&self) -> u64 {
        self.kmem.map_or(0, |binding| binding.charged)
    }

    /// Grows the dynamic slot vector to `new_len`, billing the new slots first
    /// so a refused charge leaves the table untouched.
    fn grow_entries(&mut self, new_len: usize) -> Option<()> {
        if new_len <= self.entries.len() {
            return Some(());
        }
        if let Some(binding) = self.kmem.as_mut() {
            let delta = ((new_len - self.entries.len()) as u64).saturating_mul(SLOT_BYTES);
            if !kernel_mm::api::kmem_charge::try_charge(
                kernel_mm::api::kmem_charge::Class::HandleTable,
                binding.group,
                delta,
            ) {
                return None;
            }
            binding.charged += delta;
        }
        self.entries.resize_with(new_len, || None);
        Some(())
    }

    pub fn install(&mut self, handle: KernelHandle) -> Option<u64> {
        self.install_with_open_flags(handle, 0)
    }

    pub fn install_with_open_flags(
        &mut self,
        handle: KernelHandle,
        open_flags: u64,
    ) -> Option<u64> {
        let fd_flags = if open_flags & linux_abi::O_CLOEXEC != 0 {
            FD_CLOEXEC
        } else {
            0
        };
        let status_flags = open_flags & STATUS_FLAG_MASK;
        self.install_entry(HandleEntry::new(handle, fd_flags, status_flags))
    }

    pub fn install_with_open_flags_and_rights(
        &mut self,
        handle: KernelHandle,
        open_flags: u64,
        rights: HandleRights,
    ) -> Option<u64> {
        let fd_flags = if open_flags & linux_abi::O_CLOEXEC != 0 {
            FD_CLOEXEC
        } else {
            0
        };
        let status_flags = open_flags & STATUS_FLAG_MASK;
        self.install_entry(HandleEntry::new_with_rights(
            handle,
            rights,
            fd_flags,
            status_flags,
        ))
    }

    pub fn install_entry(&mut self, entry: HandleEntry) -> Option<u64> {
        self.install_entry_min(entry, 0)
    }

    pub fn install_entry_min(&mut self, entry: HandleEntry, min_fd: u64) -> Option<u64> {
        self.place_entry_min(entry, min_fd).ok()
    }

    /// Places `entry` in the lowest free slot at or above `min_fd`. On refusal
    /// the entry is handed back untouched so a caller that owns a descriptor
    /// reference for it can withdraw that reference instead of leaking it.
    fn place_entry_min(&mut self, entry: HandleEntry, min_fd: u64) -> Result<u64, HandleEntry> {
        let Some(slot) = self.find_slot_min(min_fd) else {
            return Err(entry);
        };
        if matches!(entry.handle(), KernelHandle::DisplaySurface(_)) {
            self.may_have_display_surface = true;
        }
        let fd = match slot {
            FreeSlot::Standard(index) => {
                self.standard[index] = Some(entry);
                index as u64
            }
            FreeSlot::Dynamic(index) => {
                if self.grow_entries(index + 1).is_none() {
                    return Err(entry);
                }
                self.entries[index] = Some(entry);
                FIRST_DYNAMIC_FD as u64 + index as u64
            }
        };
        self.occupied_count += 1;
        if min_fd <= self.lowest_free_hint {
            self.lowest_free_hint = fd + 1;
        }
        Ok(fd)
    }

    fn find_slot_min(&self, min_fd: u64) -> Option<FreeSlot> {
        let start_fd = min_fd.max(self.lowest_free_hint);
        if start_fd > MAX_DYNAMIC_FD {
            return None;
        }
        if start_fd < FIRST_DYNAMIC_FD as u64 {
            let standard_start = usize::try_from(start_fd).ok()?;
            if let Some(index) = self
                .standard
                .iter()
                .enumerate()
                .skip(standard_start)
                .find_map(|(index, entry)| {
                    (entry.is_none() && !self.reserved.contains_key(&(index as u64))).then_some(index)
                })
            {
                return Some(FreeSlot::Standard(index));
            }
        }
        let start_index = dynamic_index(start_fd.max(FIRST_DYNAMIC_FD as u64))?;
        if let Some(index) =
            self.entries
                .iter()
                .enumerate()
                .skip(start_index)
                .find_map(|(index, entry)| {
                    let fd = FIRST_DYNAMIC_FD as u64 + index as u64;
                    (entry.is_none() && !self.reserved.contains_key(&fd)).then_some(index)
                })
        {
            return Some(FreeSlot::Dynamic(index));
        }

        let mut index = self.entries.len().max(start_index);
        while index < max_dynamic_entries() {
            let fd = FIRST_DYNAMIC_FD as u64 + index as u64;
            if !self.reserved.contains_key(&fd) {
                return Some(FreeSlot::Dynamic(index));
            }
            index = index.checked_add(1)?;
        }
        None
    }

    pub fn get(&self, fd: u64) -> Option<&KernelHandle> {
        Some(self.get_entry(fd)?.handle())
    }

    pub fn get_mut(&mut self, fd: u64) -> Option<&mut KernelHandle> {
        Some(self.get_entry_mut(fd)?.handle_mut())
    }

    pub fn get_entry(&self, fd: u64) -> Option<&HandleEntry> {
        if let Some(index) = standard_index(fd) {
            return self.standard.get(index)?.as_ref();
        }
        let index = dynamic_index(fd)?;
        self.entries.get(index)?.as_ref()
    }

    pub fn get_entry_mut(&mut self, fd: u64) -> Option<&mut HandleEntry> {
        let entry = if let Some(index) = standard_index(fd) {
            self.standard.get_mut(index)?.as_mut()?
        } else {
            let index = dynamic_index(fd)?;
            self.entries.get_mut(index)?.as_mut()?
        };
        self.may_have_display_surface = true;
        Some(entry)
    }

    pub fn is_reserved(&self, fd: u64) -> bool {
        self.reserved.contains_key(&fd)
    }

    #[cfg(test)]
    pub fn duplicate_for_transfer(&self, fd: u64) -> Option<TransferredHandleEntry> {
        TransferredHandleEntry::from_entry(self.get_entry(fd)?.clone())
    }

    pub fn install_transferred(&mut self, transferred: TransferredHandleEntry) -> Option<u64> {
        let entry = transferred.into_entry();
        match self.place_entry_min(entry, 0) {
            Ok(fd) => Some(fd),
            Err(entry) => {
                // `into_entry` disarmed the wrapper's drop-time withdrawal, so
                // a refused install must withdraw the acquired descriptor
                // reference here or it would leak for the object's lifetime.
                release_entry_and_purge_console_if_safe(Some(&entry));
                None
            }
        }
    }

    /// Reserves dynamic descriptor numbers without publishing handles through
    /// `get_entry`. This is the prepare phase for transactional IPC receive.
    pub fn reserve_slots(&mut self, count: usize) -> Option<(u64, Vec<u64>)> {
        self.reserve_slots_faultable(
            count,
            nucleus_core::util::fault_injection::should_fail("handle.reserve"),
        )
    }

    fn reserve_slots_faultable(
        &mut self,
        count: usize,
        injected_failure: bool,
    ) -> Option<(u64, Vec<u64>)> {
        if injected_failure {
            return None;
        }
        let total = (FIRST_DYNAMIC_FD as usize).saturating_add(max_dynamic_entries());
        let free = total
            .saturating_sub(self.occupied_count)
            .saturating_sub(self.reserved.len());
        if count > free {
            return None;
        }

        let reservation_id = self.allocate_reservation_id()?;
        let mut slots = Vec::with_capacity(count);
        for fd in self.lowest_free_hint..=MAX_DYNAMIC_FD {
            if slots.len() == count {
                break;
            }
            let occupied = self.get_entry(fd).is_some();
            if !occupied && !self.reserved.contains_key(&fd) {
                self.reserved.insert(fd, reservation_id);
                slots.push(fd);
            }
        }
        if slots.len() != count {
            for fd in &slots {
                self.reserved.remove(fd);
            }
            return None;
        }
        if let Some(&last_fd) = slots.last() {
            self.lowest_free_hint = last_fd + 1;
        }
        Some((reservation_id, slots))
    }

    fn allocate_reservation_id(&mut self) -> Option<u64> {
        for _ in 0..=self.reserved.len() {
            let candidate = self.next_reservation_id;
            self.next_reservation_id = self.next_reservation_id.wrapping_add(1).max(1);
            if candidate != 0 && !self.reserved.values().any(|&id| id == candidate) {
                return Some(candidate);
            }
        }
        None
    }

    pub fn cancel_reservations(&mut self, reservation_id: u64, slots: &[u64]) {
        for &fd in slots {
            if self.reserved.get(&fd) == Some(&reservation_id) {
                self.reserved.remove(&fd);
                self.lowest_free_hint = self.lowest_free_hint.min(fd);
            }
        }
    }

    /// Aperture bytes of the distinct app DMA-BUF allocations this table holds
    /// (duplicates of one allocation count once; revoked capabilities still
    /// count because their range stays unreusable until the descriptor closes).
    pub fn device_buffer_held_bytes(&self) -> u64 {
        let all = self.standard.iter().chain(self.entries.iter()).flatten();
        let mut total = 0_u64;
        let mut seen_inline = [None; 16];
        let mut seen_inline_len = 0_usize;
        let mut seen_overflow = Vec::new();
        for entry in all {
            let KernelHandle::DeviceBuffer(capability) = entry.handle() else { continue };
            let identity = capability.identity();
            if seen_inline[..seen_inline_len].iter().any(|seen| *seen == Some(identity))
                || seen_overflow.contains(&identity)
            {
                continue;
            }
            if seen_inline_len < seen_inline.len() {
                seen_inline[seen_inline_len] = Some(identity);
                seen_inline_len += 1;
            } else {
                seen_overflow.push(identity);
            }
            total = total.saturating_add(capability.len());
        }
        total
    }

    /// Prepare capacity before taking a service-publication lock. The reserved
    /// descriptor remains invisible until `commit_reserved_device_buffer`.
    pub fn prepare_reserved_device_buffer(&mut self, reservation_id: u64, fd: u64) -> bool {
        if self.reserved.get(&fd) != Some(&reservation_id) || self.get_entry(fd).is_some() {
            return false;
        }
        dynamic_index(fd).is_none_or(|index| self.ensure_entry_capacity(index).is_some())
    }

    /// Publish only a previously prepared reservation; this performs no
    /// allocation and must run under the exact live provider service lease.
    pub fn commit_reserved_device_buffer(&mut self, reservation_id: u64, fd: u64,
                                         capability: BufferCapability) -> bool {
        if self.reserved.get(&fd) != Some(&reservation_id) || self.get_entry(fd).is_some() {
            return false;
        }
        let entry = HandleEntry::new(KernelHandle::DeviceBuffer(capability), FD_CLOEXEC,
                                     linux_abi::O_RDWR);
        if let Some(index) = standard_index(fd) {
            self.reserved.remove(&fd);
            self.standard[index] = Some(entry);
            self.occupied_count += 1;
        } else if let Some(index) = dynamic_index(fd).filter(|index| *index < self.entries.len()) {
            self.reserved.remove(&fd);
            self.entries[index] = Some(entry);
            self.occupied_count += 1;
        } else {
            return false;
        }
        true
    }

    /// Publishes one newly minted Job descriptor after its result copyout.
    /// The exact reservation, not an fd guess, owns the invisible slot. No
    /// provider reference is acquired: a Job token does not pin a live job.
    pub fn commit_reserved_job(
        &mut self,
        reservation_id: u64,
        fd: u64,
        job: crate::multitask::JobId,
        rights: JobHandleRights,
    ) -> bool {
        if self.reserved.get(&fd) != Some(&reservation_id)
            || self.get_entry(fd).is_some()
            || job.handle_token().is_none()
        {
            return false;
        }
        if let Some(index) = dynamic_index(fd)
            && self.ensure_entry_capacity(index).is_none()
        {
            return false;
        }
        let entry = HandleEntry::new_with_rights(KernelHandle::Job(job), HandleRights::Job(rights), 0, 0);
        self.reserved.remove(&fd);
        if let Some(index) = standard_index(fd) {
            self.standard[index] = Some(entry);
        } else if let Some(index) = dynamic_index(fd) {
            self.entries[index] = Some(entry);
        } else {
            panic!("user::handles::table: invalid validated job descriptor fd={fd}");
        }
        self.occupied_count += 1;
        true
    }

    /// Atomically publishes every prepared transfer entry. On failure the
    /// caller retains all entries and can release their provider references.
    pub fn commit_reserved_transfers(
        &mut self,
        reservation_id: u64,
        slots: &[u64],
        entries: Vec<TransferredHandleEntry>,
    ) -> Result<(), Vec<TransferredHandleEntry>> {
        self.commit_reserved_transfers_faultable(
            reservation_id,
            slots,
            entries,
            nucleus_core::util::fault_injection::should_fail("handle.commit"),
        )
    }

    fn commit_reserved_transfers_faultable(
        &mut self,
        reservation_id: u64,
        slots: &[u64],
        entries: Vec<TransferredHandleEntry>,
        injected_failure: bool,
    ) -> Result<(), Vec<TransferredHandleEntry>> {
        if slots.len() != entries.len()
            || slots.iter().any(|&fd| {
                self.reserved.get(&fd) != Some(&reservation_id) || self.get_entry(fd).is_some()
            })
            || injected_failure
        {
            return Err(entries);
        }

        let max_index = slots.iter().filter_map(|&fd| dynamic_index(fd)).max();
        if let Some(max_index) = max_index
            && self.ensure_entry_capacity(max_index).is_none()
        {
            return Err(entries);
        }
        for (fd, transferred) in slots.iter().copied().zip(entries) {
            self.reserved.remove(&fd);
            let entry = transferred.into_entry();
            if matches!(entry.handle(), KernelHandle::DisplaySurface(_)) {
                self.may_have_display_surface = true;
            }
            if let Some(index) = standard_index(fd) {
                self.standard[index] = Some(entry);
            } else if let Some(index) = dynamic_index(fd) {
                self.entries[index] = Some(entry);
            } else {
                panic!("user::handles::table: invalid validated descriptor reservation fd={fd}");
            }
            self.occupied_count += 1;
        }
        Ok(())
    }

    pub fn display_surface_count(&self) -> usize {
        if !self.may_have_display_surface {
            return 0;
        }
        self.standard
            .iter()
            .chain(self.entries.iter())
            .flatten()
            .filter(|entry| matches!(entry.handle(), KernelHandle::DisplaySurface(_)))
            .count()
    }

    pub fn gpu_atlas_slot_in_use(&self, slot: u32) -> bool {
        self.standard
            .iter()
            .chain(self.entries.iter())
            .flatten()
            .any(|entry| {
                matches!(
                    entry.handle(),
                    KernelHandle::DisplaySurface(surface)
                        if surface.binding_slot() == Some(slot)
                )
            })
    }

    fn ensure_entry_capacity(&mut self, index: usize) -> Option<()> {
        let required = index.checked_add(1)?;
        if required > max_dynamic_entries() {
            return None;
        }
        self.grow_entries(required)
    }

    pub fn close(&mut self, fd: u64) -> Option<KernelHandle> {
        self.close_with_report(fd).map(|report| report.handle)
    }

    /// Closes `fd` and reports whether a [`ConsoleHandle`] hit its unique
    /// `1 -> 0` final release. Does not purge `EPOLL_REGISTRY` inline so
    /// callers can purge and publish wakes outside all locks.
    pub fn close_with_report(&mut self, fd: u64) -> Option<SingleHandleRelease> {
        let entry = if let Some(index) = standard_index(fd) {
            self.standard.get_mut(index)?.take()?
        } else {
            let index = dynamic_index(fd)?;
            self.entries.get_mut(index)?.take()?
        };
        self.occupied_count -= 1;
        if !self.reserved.contains_key(&fd) {
            self.lowest_free_hint = self.lowest_free_hint.min(fd);
        }
        let final_console_token = release_entry_descriptor_reference(Some(&entry));
        Some(SingleHandleRelease {
            handle: entry.into_handle(),
            final_console_token,
        })
    }

    pub fn close_cloexec(&mut self) -> Vec<KernelHandle> {
        self.close_cloexec_with_report().closed
    }

    /// Closes all `FD_CLOEXEC` entries and records every console token that hit
    /// its unique `1 -> 0` final release.
    pub fn close_cloexec_with_report(&mut self) -> HandleReleaseReport {
        // An exec boundary invalidates receive transactions prepared by the
        // old image. Reservation ids prevent stale commit into reused slots.
        if let Some(&min_reserved) = self.reserved.keys().next() {
            self.lowest_free_hint = self.lowest_free_hint.min(min_reserved);
        }
        self.reserved.clear();
        let mut report = HandleReleaseReport::default();
        for (fd, entry) in self
            .standard
            .iter_mut()
            .enumerate()
            .map(|(i, e)| (i as u64, e))
            .chain(
                self.entries
                    .iter_mut()
                    .enumerate()
                    .map(|(i, e)| (FIRST_DYNAMIC_FD as u64 + i as u64, e)),
            )
        {
            let Some(current) = entry.as_ref() else {
                continue;
            };
            if current.fd_flags() & FD_CLOEXEC == 0 {
                continue;
            }

            if let Some(entry) = entry.take() {
                self.occupied_count -= 1;
                self.lowest_free_hint = self.lowest_free_hint.min(fd);
                if let Some(token) = release_entry_descriptor_reference(Some(&entry)) {
                    report.final_consoles.push(token);
                }
                report.closed.push(entry.into_handle());
            }
        }
        report
    }

    pub fn close_all(&mut self) -> Vec<KernelHandle> {
        self.close_all_with_report().closed
    }

    /// Closes every slot and records every console token that hit its unique
    /// `1 -> 0` final release.
    pub fn close_all_with_report(&mut self) -> HandleReleaseReport {
        self.reserved.clear();
        self.occupied_count = 0;
        self.lowest_free_hint = 0;
        let mut report = HandleReleaseReport::default();
        for entry in self.standard.iter_mut().chain(self.entries.iter_mut()) {
            if let Some(entry) = entry.take() {
                if let Some(token) = release_entry_descriptor_reference(Some(&entry)) {
                    report.final_consoles.push(token);
                }
                report.closed.push(entry.into_handle());
            }
        }
        report
    }

    /// Stable descriptor snapshot for service-side open-description lifecycle
    /// accounting. Callers must release the process-table lock before doing
    /// IPC; the cloned handles are authority-free identifiers, not new fds.
    pub fn entries_snapshot(&self, cloexec_only: bool) -> Vec<(u64, HandleEntry)> {
        let mut snapshot = Vec::new();
        for (fd, entry) in self.standard.iter().enumerate().chain(
            self.entries
                .iter()
                .enumerate()
                .map(|(index, entry)| (FIRST_DYNAMIC_FD as usize + index, entry)),
        ) {
            let Some(entry) = entry.as_ref() else {
                continue;
            };
            if cloexec_only && entry.fd_flags() & FD_CLOEXEC == 0 {
                continue;
            }
            snapshot.push((fd as u64, entry.clone()));
        }
        snapshot
    }

    /// Descriptor numbers currently open, ascending. Reserved (in-flight
    /// receive) slots are not open descriptors and are excluded. This is the
    /// kernel-attested fd list behind `/proc/<pid>/fd`.
    pub fn fd_numbers(&self) -> Vec<u64> {
        let mut numbers = Vec::new();
        for (fd, entry) in self.standard.iter().enumerate() {
            if entry.is_some() {
                numbers.push(fd as u64);
            }
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.is_some() {
                numbers.push(FIRST_DYNAMIC_FD as u64 + index as u64);
            }
        }
        numbers
    }

    /// Number of descriptor slots the table has allocated (the always-present
    /// standard slots plus the dynamic slots grown so far). This is the real
    /// counter behind `FDSize` in `/proc/<pid>/status`.
    pub fn slot_capacity(&self) -> usize {
        self.standard.len() + self.entries.len()
    }

    pub fn duplicate_min(&mut self, fd: u64, min_fd: u64, close_on_exec: bool) -> Option<u64> {
        if min_fd > MAX_DYNAMIC_FD {
            return None;
        }
        let mut entry = self.get_entry(fd)?.clone();
        if matches!(entry.rights(), HandleRights::Job(rights) if !rights.contains(JobHandleRights::DUPLICATE)) {
            return None;
        }
        entry.set_fd_flags(if close_on_exec { FD_CLOEXEC } else { 0 });
        if !acquire_entry_descriptor_reference(&entry) {
            return None;
        }
        let installed = self.install_entry_min(entry, min_fd);
        if installed.is_none() {
            release_entry_and_purge_console_if_safe(self.get_entry(fd));
        }
        installed
    }

    #[cfg(test)]
    pub fn duplicate_exact(&mut self, fd: u64, new_fd: u64, close_on_exec: bool) -> Option<u64> {
        self.duplicate_exact_with_replaced(fd, new_fd, close_on_exec)
            .map(|(fd, _)| fd)
    }

    pub fn duplicate_exact_with_replaced(
        &mut self,
        fd: u64,
        new_fd: u64,
        close_on_exec: bool,
    ) -> Option<(u64, Option<KernelHandle>)> {
        self.duplicate_exact_with_report(fd, new_fd, close_on_exec)
            .map(|(new_fd, replaced)| (new_fd, replaced.map(|report| report.handle)))
    }

    /// Duplicates `fd` onto `new_fd`, returning any replaced handle together
    /// with its console final-release token when this replacement performed the
    /// unique `1 -> 0` release.
    pub fn duplicate_exact_with_report(
        &mut self,
        fd: u64,
        new_fd: u64,
        close_on_exec: bool,
    ) -> Option<(u64, Option<SingleHandleRelease>)> {
        if new_fd > MAX_DYNAMIC_FD {
            return None;
        }

        if fd == new_fd {
            let entry = self.get_entry_mut(fd)?;
            entry.set_fd_flags(if close_on_exec { FD_CLOEXEC } else { 0 });
            return Some((new_fd, None));
        }
        if self.reserved.contains_key(&new_fd) {
            return None;
        }
        let mut entry = self.get_entry(fd)?.clone();
        if matches!(entry.rights(), HandleRights::Job(rights) if !rights.contains(JobHandleRights::DUPLICATE)) {
            return None;
        }
        entry.set_fd_flags(if close_on_exec { FD_CLOEXEC } else { 0 });
        if !acquire_entry_descriptor_reference(&entry) {
            return None;
        }
        if matches!(entry.handle(), KernelHandle::DisplaySurface(_)) {
            self.may_have_display_surface = true;
        }
        if let Some(index) = standard_index(new_fd) {
            let replaced = self.standard[index].replace(entry);
            if replaced.is_none() {
                self.occupied_count += 1;
            }
            if new_fd == self.lowest_free_hint {
                self.lowest_free_hint = new_fd + 1;
            }
            let final_console_token = release_entry_descriptor_reference(replaced.as_ref());
            return Some((
                new_fd,
                replaced.map(|entry| SingleHandleRelease {
                    handle: entry.into_handle(),
                    final_console_token,
                }),
            ));
        }
        let index = dynamic_index(new_fd)?;
        if self.ensure_entry_capacity(index).is_none() {
            release_entry_and_purge_console_if_safe(Some(&entry));
            return None;
        }
        let replaced = self.entries[index].replace(entry);
        if replaced.is_none() {
            self.occupied_count += 1;
        }
        if new_fd == self.lowest_free_hint {
            self.lowest_free_hint = new_fd + 1;
        }
        let final_console_token = release_entry_descriptor_reference(replaced.as_ref());
        Some((
            new_fd,
            replaced.map(|entry| SingleHandleRelease {
                handle: entry.into_handle(),
                final_console_token,
            }),
        ))
    }

    pub fn clear_surface_mappings_in_range(&mut self, start: u64, len: u64) {
        let Some(end) = start.checked_add(len) else {
            return;
        };

        for entry in self.standard.iter_mut().chain(self.entries.iter_mut()) {
            let Some(entry) = entry.as_mut() else {
                continue;
            };
            let KernelHandle::DisplaySurface(surface) = entry.handle_mut() else {
                continue;
            };
            let Some(region) = surface.mapped_region() else {
                continue;
            };
            let region_start = region.start.as_u64();
            let region_end = region.end().as_u64();
            if start < region_end && end > region_start {
                surface.clear_mapping();
            }
        }
    }

    /// Clears surface mappings completely contained within `[start, end)` in
    /// one pass without allocating a temporary vector.
    pub fn clear_covered_surface_mappings(&mut self, start: u64, end: u64) {
        if start >= end || !self.may_have_display_surface {
            return;
        }
        let mut saw_surface = false;
        for entry in self.standard.iter_mut().chain(self.entries.iter_mut()) {
            let Some(entry) = entry.as_mut() else {
                continue;
            };
            let KernelHandle::DisplaySurface(surface) = entry.handle_mut() else {
                continue;
            };
            saw_surface = true;
            let Some(region) = surface.mapped_region() else {
                continue;
            };
            let region_start = region.start.as_u64();
            let region_end = region.end().as_u64();
            if region_start >= start && region_end <= end {
                surface.clear_mapping();
            }
        }
        if !saw_surface {
            self.may_have_display_surface = false;
        }
    }

    pub fn surface_overlap_segments(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut segments = Vec::new();
        if start >= end || !self.may_have_display_surface {
            return segments;
        }

        for entry in self.standard.iter().chain(self.entries.iter()) {
            let Some(entry) = entry.as_ref() else {
                continue;
            };
            let KernelHandle::DisplaySurface(surface) = entry.handle() else {
                continue;
            };
            let Some(region) = surface.mapped_region() else {
                continue;
            };
            let region_start = region.start.as_u64();
            let region_end = region.end().as_u64();
            let overlap_start = start.max(region_start);
            let overlap_end = end.min(region_end);
            if overlap_start < overlap_end {
                segments.push((overlap_start, overlap_end));
            }
        }

        segments
    }
}

impl Drop for HandleTable {
    fn drop(&mut self) {
        if let Some(binding) = self.kmem.take() {
            kernel_mm::api::kmem_charge::uncharge(
                kernel_mm::api::kmem_charge::Class::HandleTable,
                binding.group,
                binding.charged,
            );
        }
        for entry in self.standard.iter().chain(self.entries.iter()).flatten() {
            release_entry_and_purge_console_if_safe(Some(entry));
        }
    }
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}

fn dynamic_index(fd: u64) -> Option<usize> {
    fd.checked_sub(FIRST_DYNAMIC_FD as u64)
        .and_then(|value| usize::try_from(value).ok())
}

fn standard_index(fd: u64) -> Option<usize> {
    (fd < FIRST_DYNAMIC_FD as u64)
        .then(|| usize::try_from(fd).ok())
        .flatten()
}

const _: () = assert!(
    (MAX_DYNAMIC_FD - FIRST_DYNAMIC_FD as u64 + 1) <= usize::MAX as u64,
    "dynamic descriptor ceiling must fit usize"
);

const fn max_dynamic_entries() -> usize {
    (MAX_DYNAMIC_FD - FIRST_DYNAMIC_FD as u64 + 1) as usize
}

fn acquire_entry_descriptor_reference(entry: &HandleEntry) -> bool {
    match entry.handle() {
        // A console description already fully released must not be revived
        // (or panic the kernel); the caller refuses the dup/transfer/fork.
        KernelHandle::Console(console) => console.try_acquire_descriptor_reference(),
        KernelHandle::DisplaySurface(surface) => surface
            .shared_region()
            .is_none_or(crate::ipc::retain_shared_region_descriptor),
        _ => true,
    }
}

/// Releases one descriptor-table reference tracked by `HandleTable`.
///
/// Returns `Some(console_token)` iff this call performed the unique `1 -> 0`
/// final release of a [`ConsoleHandle`] so callers can purge
/// `WAITSET_PROVIDER_SESSIOND` epoll interests outside all locks.
fn release_entry_descriptor_reference(entry: Option<&HandleEntry>) -> Option<u64> {
    let entry = entry?;
    match entry.handle() {
        KernelHandle::Console(console) => {
            console
                .release_descriptor_reference()
                .then(|| console.token_id())
        }
        KernelHandle::DisplaySurface(surface) => {
            if let Some(region) = surface.shared_region() {
                crate::ipc::release_shared_region_descriptor(region);
            }
            None
        }
        _ => None,
    }
}

/// Terminal fallback for drop/error paths that have no caller to purge and
/// wake `WAITSET_PROVIDER_SESSIOND` waiters.
fn release_entry_and_purge_console_if_safe(entry: Option<&HandleEntry>) {
    if let Some(token) = release_entry_descriptor_reference(entry)
        && nucleus_core::util::lockdep::held_spin_lock_depth() == 0
    {
        let _ = crate::user::epoll::epoll_purge_object(
            rustos_user_abi::syscall::WAITSET_PROVIDER_SESSIOND,
            token,
        );
    }
}

#[cfg(test)]
#[path = "table/tests.rs"]
mod tests;
