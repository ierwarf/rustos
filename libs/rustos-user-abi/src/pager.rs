//! Canonical, ABI-neutral pager wire shared by Linux and Windows frontends.
//!
//! Policy lives in pagerd. Ring0 may create and consume one-shot tokens, map
//! frames, and flush TLBs, but must not infer a policy action from an integer
//! status or a textual label.

pub mod region_edit;

pub use region_edit::{
    PAGER_MAX_FRAME_GRANTS, PAGER_MAX_REGION_GROWTH_PER_PROTECT, PAGER_MAX_REGION_GROWTH_PER_UNMAP,
    PAGER_MIN_FULLY_TRACKED_PROCESSES, PAGER_PRESSURE_FAULT_FRAME_RESERVE_EMPTY,
    PAGER_PRESSURE_FAULT_SLOTS_FULL, PAGER_PRESSURE_GRANT_TABLE_FULL, PAGER_PRESSURE_KNOWN_MAX,
    PAGER_PRESSURE_REGION_SPLIT_NO_SLOT, PAGER_PRESSURE_REGION_TABLE_FULL,
    PAGER_PRESSURE_RELEASE_QUEUE_FULL, PAGER_PRESSURE_SEQUENCE_EXHAUSTED,
    PAGER_PRESSURE_UNSPECIFIED, PAGER_PRESSURE_VMA_SLOTS_FULL, PAGER_WIRED_FAULT_FRAMES,
    PagerRangeEdit, PagerRegionEdit, apply_region_edit, pager_pressure_name,
};

pub const PAGER_FAULT_ABI_VERSION: u16 = 3;
/// Anonymous policy evolves independently of the fault/reply rendezvous.
/// Version 4 consumes reserved policy storage for the explicit 2 MiB THP opt-in.
pub const PAGER_ANONYMOUS_POLICY_ABI_VERSION: u16 = 4;
pub const PAGER_PAGE_BYTES: u64 = 4096;

/// Upper bound on a 4 KiB fault-around run, including the faulting page.
///
/// The 64 KiB fallback bounds speculative zeroing when a huge page is disabled
/// or unavailable. Hardware 2 MiB anonymous pages have their own explicit
/// `PagerAnonymousPolicyWire::huge_page_enabled` policy; this limit continues
/// to bound the fault/reply wire and never encodes a huge-page request.
pub const PAGER_FAULT_RUN_PAGES_MAX: u32 = 16;

/// Fixed number of ring0 fault slots a token may name.
pub const PAGER_MAX_FAULT_SLOTS: usize = 128;

/// Hard directory ceiling on pager VMA slots ring0 keeps for one process.
///
/// Matches Linux's default `vm.max_map_count` (`65536`, power of two). Ring0
/// allocates per-process VMA slots and index nodes lazily in chunks on demand
/// rather than preallocating a fixed table of this size for every process.
/// Published here because a pager sizes its own region ceiling against it and
/// may narrow it via `PagerAnonymousPolicyWire::process_vma_ceiling`: one
/// process must not be able to wedge the pager for every other process.
pub const PAGER_MAX_VMAS_PER_PROCESS: usize = 65536;

/// Regions a pager tracks across all processes.
///
/// Ring0 releases a VMA slot when its range is unmapped and tells the pager, so
/// this bounds the live working set rather than every mapping a boot creates.
/// It is deliberately a multiple of `PAGER_MAX_VMAS_PER_PROCESS` so one process
/// filling its own slots still leaves room for others. Exhaustion must be an
/// explicit, observable admission refusal - never a silent downgrade to eager
/// mapping.
pub const PAGER_MAX_TRACKED_REGIONS: usize = 4 * PAGER_MAX_VMAS_PER_PROCESS;
/// Width of the slot component of a fault token.
pub const PAGER_FAULT_TOKEN_SLOT_BITS: u32 = 8;
/// Mask selecting the slot component of a fault token.
pub const PAGER_FAULT_TOKEN_SLOT_MASK: u64 = (1 << PAGER_FAULT_TOKEN_SLOT_BITS) - 1;
/// Highest generation a fault token may carry before its slot fails closed.
pub const PAGER_MAX_FAULT_TOKEN_GENERATION: u64 = u64::MAX >> PAGER_FAULT_TOKEN_SLOT_BITS;

/// Service ids one policy publication may keep wired.
pub const PAGER_MAX_WIRED_SERVICES: usize = 8;

/// MM broker operation that publishes `PagerAnonymousPolicyWire`.
///
/// It lives beside the payload it carries rather than with the other
/// `MM_BROKER_OP_*` constants because `syscall.rs` is over its recorded line
/// budget and registered for splitting; putting the op next to its wire type
/// is the reading that does not grow a file already marked for division.
///
/// Authority is the pager service endpoint, not syscalld's mapping-policy
/// capability: the two gates are disjoint, so neither service can perform the
/// other's operations.
pub const MM_BROKER_OP_SET_ANON_POLICY: u16 = 9;

/// Ring3-owned anonymous-mapping policy that ring0 reads locally.
///
/// Ring0 owns the per-fault mechanism - frame supply, PTE publication, TLB,
/// and the ownership ledgers. The arbitration decisions *above* that
/// mechanism - how much one fault may populate, how many demand-paged regions
/// a process may hold, and which services stay wired - are policy, and they
/// were ring0 constants only because the sole transport to ring3 was a
/// synchronous call on the fault path. That transport measured 5.7 ms p99 on
/// `mmap`, which retired the transport, not the ownership.
///
/// Publishing the decision instead of asking for it keeps the fault path
/// local: reading this costs what reading a constant costs, so ring3 can own
/// the policy without reintroducing a round trip. It is Zircon's split -
/// userspace sets the policy, the kernel enforces it - rather than seL4's,
/// which RustOS could not adopt anyway because it has an in-kernel frame
/// allocator.
///
/// Until a pager publishes one, ring0 applies its own compiled-in default,
/// which is exactly the constants this replaced.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerAnonymousPolicyWire {
    pub version: u16,
    pub reserved0: u16,
    /// Pages a 4 KiB anonymous fallback may populate, counting the faulting
    /// page. `1` disables fault-around independently of `huge_page_enabled`.
    ///
    /// A power of two, because ring0 tiles the region with blocks aligned to
    /// their own size the way Linux picks an mTHP folio. That alignment is
    /// what keeps a whole run inside the one page table the fault already
    /// published, so a non-power-of-two run would not merely be untidy - it
    /// could put the tail of a run in a table this fault never prepared.
    pub fault_run_pages: u32,
    /// Demand-paged regions one process may hold. It may narrow, never widen,
    /// `PAGER_MAX_VMAS_PER_PROCESS`, which is ring0's hard per-process VMA
    /// directory ceiling.
    pub process_vma_ceiling: u32,
    /// `0` admits nothing to demand paging: every anonymous range is wired,
    /// exactly as before demand paging existed.
    pub demand_enabled: u32,
    /// Service ids whose processes stay wired, packed from the front.
    pub wired_services: [u64; PAGER_MAX_WIRED_SERVICES],
    /// `1` permits a 2 MiB leaf for a write first touch in a fully covered,
    /// committed private anonymous block. Allocation failure falls back to
    /// `fault_run_pages`; read faults, shared/file memory and VMA fringes do not
    /// receive a speculative huge allocation. `0` disables this attempt.
    pub huge_page_enabled: u32,
    pub reserved1: u32,
    pub reserved2: u64,
}

impl PagerAnonymousPolicyWire {
    pub const fn is_canonical(self) -> bool {
        if self.version != PAGER_ANONYMOUS_POLICY_ABI_VERSION
            || self.reserved0 != 0
            || self.reserved1 != 0
            || self.reserved2 != 0
            || self.demand_enabled > 1
            || self.huge_page_enabled > 1
            || self.fault_run_pages == 0
            || self.fault_run_pages > PAGER_FAULT_RUN_PAGES_MAX
            || !self.fault_run_pages.is_power_of_two()
            || self.process_vma_ceiling == 0
            || self.process_vma_ceiling as usize > PAGER_MAX_VMAS_PER_PROCESS
        {
            return false;
        }
        // Packed from the front. A gap would let a truncated read drop a
        // wired service and silently admit it to demand paging.
        let mut index = 1;
        while index < PAGER_MAX_WIRED_SERVICES {
            if self.wired_services[index] != 0 && self.wired_services[index - 1] == 0 {
                return false;
            }
            index += 1;
        }
        true
    }

    /// Whether `service_id` is kept wired by this policy.
    pub const fn keeps_service_wired(self, service_id: u64) -> bool {
        if service_id == 0 {
            return false;
        }
        let mut index = 0;
        while index < PAGER_MAX_WIRED_SERVICES {
            if self.wired_services[index] == service_id {
                return true;
            }
            index += 1;
        }
        false
    }
}

/// Exact range whose pager-tracked protection ring0 has narrowed.
///
/// `mprotect` on part of a region splits it on ring0's side. Without this
/// notification pagerd keeps one region at the original protection and answers
/// faults in the narrowed span with the *old* rights, so the two replicas
/// disagree about what the process may do with a page.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerProtectRangeWire {
    pub version: u16,
    pub reserved0: u16,
    pub prot: u32,
    pub process_handle: u64,
    pub process_generation: u64,
    pub start: u64,
    pub end: u64,
    pub reserved1: [u64; 2],
}

impl PagerProtectRangeWire {
    pub const fn is_canonical(self) -> bool {
        self.version == PAGER_FAULT_ABI_VERSION
            && self.reserved0 == 0
            && self.reserved1[0] == 0
            && self.reserved1[1] == 0
            && self.prot != 0
            && self.prot & !VM_PROT_KNOWN == 0
            && !(self.prot & VM_PROT_WRITE != 0 && self.prot & VM_PROT_EXECUTE != 0)
            && self.process_handle != 0
            && self.process_generation != 0
            && self.start != 0
            && self.start < self.end
            && self.start & (PAGER_PAGE_BYTES - 1) == 0
            && self.end & (PAGER_PAGE_BYTES - 1) == 0
    }

    pub const fn edit(self) -> region_edit::PagerRangeEdit {
        region_edit::PagerRangeEdit::protect(self.start, self.end, self.prot)
    }
}

/// Exact range whose pager tracking ring0 is releasing.
///
/// The process identity is kernel-stamped, so a pager releases only what ring0
/// says has died; it never infers liveness from a PID alone.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerReleaseRangeWire {
    pub version: u16,
    pub reserved0: [u16; 3],
    pub process_handle: u64,
    pub process_generation: u64,
    pub start: u64,
    pub end: u64,
    pub reserved1: [u64; 2],
}

impl PagerReleaseRangeWire {
    pub const fn edit(self) -> region_edit::PagerRangeEdit {
        region_edit::PagerRangeEdit::unmap(self.start, self.end)
    }

    pub const fn is_canonical(self) -> bool {
        self.version == PAGER_FAULT_ABI_VERSION
            && self.reserved0[0] == 0
            && self.reserved0[1] == 0
            && self.reserved0[2] == 0
            && self.reserved1[0] == 0
            && self.reserved1[1] == 0
            && self.process_handle != 0
            && self.process_generation != 0
            && self.start != 0
            && self.start < self.end
            && self.start & (PAGER_PAGE_BYTES - 1) == 0
            && self.end & (PAGER_PAGE_BYTES - 1) == 0
    }
}

/// One-based slot index carried by a fault token, or `None` when malformed.
///
/// Ring0 mints `token = (generation << PAGER_FAULT_TOKEN_SLOT_BITS) | slot`
/// with a strictly increasing per-slot generation. Publishing that shape here
/// lets a pager reject a replayed or stale token by comparing generations per
/// slot, in fixed memory, instead of retaining every token it has ever seen -
/// a list that can only overflow and then fail every later fault.
pub const fn pager_fault_token_slot(token: u64) -> Option<usize> {
    let slot = token & PAGER_FAULT_TOKEN_SLOT_MASK;
    if slot == 0 || slot > PAGER_MAX_FAULT_SLOTS as u64 {
        return None;
    }
    Some(slot as usize)
}

/// Strictly increasing per-slot generation carried by a fault token.
pub const fn pager_fault_token_generation(token: u64) -> Option<u64> {
    let generation = token >> PAGER_FAULT_TOKEN_SLOT_BITS;
    if generation == 0 || generation > PAGER_MAX_FAULT_TOKEN_GENERATION {
        return None;
    }
    Some(generation)
}

pub const VM_OBJECT_ANONYMOUS: u16 = 1;
pub const VM_OBJECT_FILE_PRIVATE: u16 = 2;
pub const VM_OBJECT_FILE_SHARED: u16 = 3;
pub const VM_OBJECT_MEMFD: u16 = 4;
pub const VM_OBJECT_IMAGE_SECTION: u16 = 5;
pub const VM_OBJECT_DEVICE_PINNED: u16 = 6;

pub const VM_ACCESS_READ: u16 = 1 << 0;
pub const VM_ACCESS_WRITE: u16 = 1 << 1;
pub const VM_ACCESS_EXECUTE: u16 = 1 << 2;
pub const VM_ACCESS_KNOWN: u16 = VM_ACCESS_READ | VM_ACCESS_WRITE | VM_ACCESS_EXECUTE;

pub const VM_FAULT_PRESENT: u16 = 1 << 0;
pub const VM_FAULT_PROTECTION: u16 = 1 << 1;
pub const VM_FAULT_COW: u16 = 1 << 2;
pub const VM_FAULT_KNOWN: u16 = VM_FAULT_PRESENT | VM_FAULT_PROTECTION | VM_FAULT_COW;

pub const VM_PROT_READ: u32 = 1 << 0;
pub const VM_PROT_WRITE: u32 = 1 << 1;
pub const VM_PROT_EXECUTE: u32 = 1 << 2;
pub const VM_PROT_KNOWN: u32 = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;

pub const fn vm_prot_is_rwx(prot: u32) -> bool {
    prot & VM_PROT_WRITE != 0 && prot & VM_PROT_EXECUTE != 0
}

pub const PAGER_ACTION_MAP_ZEROED: u16 = 1;
pub const PAGER_ACTION_MAP_SHARED: u16 = 2;
pub const PAGER_ACTION_MAP_COW: u16 = 3;
pub const PAGER_ACTION_RETRY_AFTER: u16 = 4;
pub const PAGER_ACTION_DENY: u16 = 5;
pub const PAGER_ACTION_TERMINATE: u16 = 6;
pub const VM_SHARING_PRIVATE: u16 = 1;
pub const VM_SHARING_SHARED: u16 = 2;

/// Address space is reserved but has no committed backing authority.
pub const VM_COMMIT_RESERVED: u16 = 1;
/// Backing is committed; an admitted access may populate a missing leaf.
pub const VM_COMMIT_COMMITTED: u16 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerEndpointCapabilityWire {
    pub slot: u64,
    pub generation: u64,
    pub rights: u64,
}

impl PagerEndpointCapabilityWire {
    pub const fn has_authority(self) -> bool {
        self.slot != 0 && self.generation != 0 && self.rights != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerObjectIdentityWire {
    pub object_type: u16,
    pub reserved0: u16,
    pub rights: u32,
    pub backing_service: u64,
    pub slot: u64,
    pub generation: u64,
    pub pager_epoch: u64,
    pub backing_generation: u64,
}

impl PagerObjectIdentityWire {
    pub const fn is_canonical(self) -> bool {
        self.object_type >= VM_OBJECT_ANONYMOUS
            && self.object_type <= VM_OBJECT_DEVICE_PINNED
            && self.reserved0 == 0
            && self.rights & !VM_PROT_KNOWN == 0
            && (!vm_prot_is_rwx(self.rights)
                || (self.object_type == VM_OBJECT_ANONYMOUS && self.backing_service == 0))
    }

    pub const fn has_authority(self) -> bool {
        self.is_canonical()
            && (self.object_type == VM_OBJECT_ANONYMOUS || self.backing_service != 0)
            && self.slot != 0
            && self.generation != 0
            && self.pager_epoch != 0
            && self.backing_generation != 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerVmRegionWire {
    pub start: u64,
    pub end: u64,
    pub object: PagerObjectIdentityWire,
    pub object_offset: u64,
    pub prot: u32,
    pub sharing: u16,
    pub commit_state: u16,
    pub vma_generation: u64,
    pub process_handle: u64,
    pub process_generation: u64,
    pub mm_generation: u64,
    pub fault_endpoint: PagerEndpointCapabilityWire,
    pub reserved1: [u64; 2],
}

impl PagerVmRegionWire {
    pub const fn is_canonical(self) -> bool {
        self.start != 0
            && self.start < self.end
            && self.start & (PAGER_PAGE_BYTES - 1) == 0
            && self.end & (PAGER_PAGE_BYTES - 1) == 0
            && self.object_offset & (PAGER_PAGE_BYTES - 1) == 0
            && self.prot & !VM_PROT_KNOWN == 0
            && ((!vm_prot_is_rwx(self.prot) && !vm_prot_is_rwx(self.object.rights))
                || self.is_owned_private_anonymous())
            && (self.sharing == VM_SHARING_PRIVATE || self.sharing == VM_SHARING_SHARED)
            && (self.commit_state == VM_COMMIT_RESERVED || self.commit_state == VM_COMMIT_COMMITTED)
            && self.reserved1[0] == 0
            && self.reserved1[1] == 0
            && self.vma_generation != 0
            && self.process_handle != 0
            && self.process_generation != 0
            && self.mm_generation != 0
            && self.object.has_authority()
            && self.fault_endpoint.has_authority()
    }

    /// Shape only: kernel-ps must authorize the exact MM before publication.
    pub const fn is_owned_private_anonymous(self) -> bool {
        self.object.object_type == VM_OBJECT_ANONYMOUS
            && self.object.backing_service == 0
            && self.sharing == VM_SHARING_PRIVATE
    }

    pub const fn contains(self, address: u64) -> bool {
        address >= self.start && address < self.end
    }

    pub const fn is_committed(self) -> bool {
        self.commit_state == VM_COMMIT_COMMITTED
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerFaultRequestWire {
    pub version: u16,
    pub access: u16,
    pub fault_flags: u16,
    pub reserved0: u16,
    pub fault_token: u64,
    pub process_handle: u64,
    pub process_generation: u64,
    pub task_id: u64,
    pub task_generation: u64,
    pub mm_generation: u64,
    pub vma_generation: u64,
    pub virtual_address: u64,
    pub object_offset: u64,
    pub deadline_ns: u64,
    pub scheduling_domain: u64,
    pub charge_token: u64,
    pub object: PagerObjectIdentityWire,
    pub reserved1: [u64; 2],
}

impl PagerFaultRequestWire {
    pub const fn is_canonical(self) -> bool {
        self.version == PAGER_FAULT_ABI_VERSION
            && self.reserved0 == 0
            && self.reserved1[0] == 0
            && self.reserved1[1] == 0
            && self.access != 0
            && self.access & !VM_ACCESS_KNOWN == 0
            && self.access.count_ones() == 1
            && self.fault_flags & !VM_FAULT_KNOWN == 0
            && self.virtual_address & (PAGER_PAGE_BYTES - 1) == 0
            && self.object_offset & (PAGER_PAGE_BYTES - 1) == 0
            && self.fault_token != 0
            && self.process_handle != 0
            && self.process_generation != 0
            && self.task_id != 0
            && self.task_generation != 0
            && self.mm_generation != 0
            && self.vma_generation != 0
            && self.deadline_ns != 0
            && self.scheduling_domain != 0
            && self.charge_token != 0
            && self.object.has_authority()
    }
}

/// A kernel-dispatched anonymous fault together with its one-shot, pre-zeroed
/// frame capability.
///
/// The kernel creates this only after the fault slot has entered
/// `DispatchedToPager`.  `pagerd` may return the capability solely in a
/// `PAGER_ACTION_MAP_ZEROED` reply for this exact request; it is not a
/// physical address, reusable allocation right, or cache-frame authority.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerFaultDispatchWire {
    pub request: PagerFaultRequestWire,
    pub zeroed_frame_capability: u64,
    pub granted_frame_rights: u32,
    /// Pages ring0 is willing to populate for this fault, including the
    /// faulting page itself. Always at least 1.
    ///
    /// Ring0 computes this from the VMA's remaining extent and its own reserve;
    /// pagerd decides how many of them it actually wants
    /// ([`PagerFaultReplyWire::map_run_pages`]). Mechanism here, policy there.
    pub map_run_pages_offered: u32,
    pub reserved1: [u64; 2],
}

impl PagerFaultDispatchWire {
    pub const fn is_canonical(self) -> bool {
        self.request.is_canonical()
            && match self.request.object.object_type {
                VM_OBJECT_ANONYMOUS => self.zeroed_frame_capability != 0,
                VM_OBJECT_FILE_PRIVATE | VM_OBJECT_IMAGE_SECTION => {
                    self.zeroed_frame_capability == 0
                        && self.request.fault_flags == 0
                }
                _ => false,
            }
            && self.granted_frame_rights != 0
            && self.granted_frame_rights & !VM_PROT_KNOWN == 0
            && !(self.granted_frame_rights & VM_PROT_WRITE != 0
                && self.granted_frame_rights & VM_PROT_EXECUTE != 0)
            && self.granted_frame_rights & !self.request.object.rights == 0
            && self.map_run_pages_offered >= 1
            && self.map_run_pages_offered <= PAGER_FAULT_RUN_PAGES_MAX
            && self.reserved1[0] == 0
            && self.reserved1[1] == 0
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PagerFaultReplyWire {
    pub version: u16,
    pub action: u16,
    pub frame_rights: u32,
    pub fault_token: u64,
    pub process_generation: u64,
    pub task_generation: u64,
    pub mm_generation: u64,
    pub vma_generation: u64,
    pub pager_epoch: u64,
    pub frame_capability: u64,
    pub cache_generation: u64,
    pub source_generation: u64,
    pub replay_generation: u64,
    pub disposition: u64,
    /// Pages pagerd wants populated, including the faulting page.
    ///
    /// Never more than [`PagerFaultDispatchWire::map_run_pages_offered`]. Ring0
    /// treats every page past the first as best effort: the guaranteed frame is
    /// reserved at exception time, while the rest come from the wired reserve
    /// during reply handling, and a short reserve simply maps fewer. A fault is
    /// never failed for want of a *surplus* page.
    pub map_run_pages: u64,
    pub reserved0: u64,
}

impl PagerFaultReplyWire {
    pub const fn is_canonical_for(self, request: PagerFaultRequestWire) -> bool {
        if self.version != PAGER_FAULT_ABI_VERSION
            || self.reserved0 != 0
            || self.map_run_pages == 0
            || self.map_run_pages > PAGER_FAULT_RUN_PAGES_MAX as u64
            || self.fault_token != request.fault_token
            || self.process_generation != request.process_generation
            || self.task_generation != request.task_generation
            || self.mm_generation != request.mm_generation
            || self.vma_generation != request.vma_generation
            || self.pager_epoch != request.object.pager_epoch
            || self.frame_rights & !VM_PROT_KNOWN != 0
            || self.frame_rights & VM_PROT_WRITE != 0 && self.frame_rights & VM_PROT_EXECUTE != 0
        {
            return false;
        }
        match self.action {
            PAGER_ACTION_MAP_ZEROED => {
                request.object.object_type == VM_OBJECT_ANONYMOUS
                    && self.frame_capability != 0
                    && self.cache_generation == 0
                    && self.source_generation == 0
                    && self.replay_generation == 0
                    && self.disposition == 0
            }
            PAGER_ACTION_MAP_SHARED => {
                self.frame_capability != 0
                    && self.cache_generation != 0
                    && self.source_generation == 0
                    && self.replay_generation == 0
                    && self.disposition == 0
            }
            PAGER_ACTION_MAP_COW => {
                self.frame_capability != 0
                    && self.cache_generation == 0
                    && self.source_generation != 0
                    && self.replay_generation == 0
                    && self.disposition == 0
            }
            PAGER_ACTION_RETRY_AFTER => {
                self.frame_capability == 0
                    && self.frame_rights == 0
                    && self.replay_generation != 0
                    && self.disposition == 0
            }
            PAGER_ACTION_DENY | PAGER_ACTION_TERMINATE => {
                self.frame_capability == 0
                    && self.frame_rights == 0
                    && self.cache_generation == 0
                    && self.source_generation == 0
                    && self.replay_generation == 0
                    && self.disposition != 0
            }
            _ => false,
        }
    }

    /// Validates one immutable-source reply for a private file/section view.
    /// Source tokens name independently retained cache custody, not the
    /// anonymous one-shot reserve. No file run may fabricate adjacent pages.
    pub const fn is_canonical_file_for(self, dispatch: PagerFaultDispatchWire) -> bool {
        dispatch.is_canonical()
            && matches!(
                dispatch.request.object.object_type,
                VM_OBJECT_FILE_PRIVATE | VM_OBJECT_IMAGE_SECTION
            )
            && self.map_run_pages <= dispatch.map_run_pages_offered as u64
            && self.frame_rights != 0
            && self.frame_rights & !dispatch.granted_frame_rights == 0
            && self.frame_rights & dispatch.request.access as u32 == dispatch.request.access as u32
            && match self.action {
                PAGER_ACTION_MAP_SHARED => self.frame_rights & VM_PROT_WRITE == 0,
                PAGER_ACTION_MAP_COW => {
                    self.source_generation == dispatch.request.object.backing_generation
                }
                _ => false,
            }
            && self.is_canonical_for(dispatch.request)
    }

    /// Validates the stricter Phase-7 anonymous first-touch reply.
    ///
    /// A generic reply may later name a cache or COW frame, but the foundation
    /// path must consume the exact one-shot pre-zeroed grant supplied in the
    /// dispatch envelope and may only attenuate its rights.
    pub const fn is_canonical_zeroed_for(self, dispatch: PagerFaultDispatchWire) -> bool {
        dispatch.is_canonical()
            && self.action == PAGER_ACTION_MAP_ZEROED
            && self.frame_capability == dispatch.zeroed_frame_capability
            && self.frame_rights & !dispatch.granted_frame_rights == 0
            && self.map_run_pages <= dispatch.map_run_pages_offered as u64
            && self.is_canonical_for(dispatch.request)
    }
}

const _: () = assert!(core::mem::size_of::<PagerFaultRequestWire>() <= 256);
const _: () = assert!(core::mem::size_of::<PagerFaultDispatchWire>() <= 256);
const _: () = assert!(core::mem::size_of::<PagerFaultReplyWire>() <= 256);
const _: () = assert!(core::mem::size_of::<PagerAnonymousPolicyWire>() == 96);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_process_vma_ceiling_matches_linux_parity_power_of_two() {
        assert_eq!(PAGER_MAX_VMAS_PER_PROCESS, 65_536);
        assert!(PAGER_MAX_VMAS_PER_PROCESS.is_power_of_two());
        assert_eq!(PAGER_MAX_TRACKED_REGIONS, 4 * PAGER_MAX_VMAS_PER_PROCESS);
    }

    #[test]
    fn anonymous_policy_versions_huge_pages_without_widening_fault_runs() {
        let policy = PagerAnonymousPolicyWire {
            version: PAGER_ANONYMOUS_POLICY_ABI_VERSION,
            fault_run_pages: PAGER_FAULT_RUN_PAGES_MAX,
            process_vma_ceiling: PAGER_MAX_VMAS_PER_PROCESS as u32,
            demand_enabled: 1,
            huge_page_enabled: 1,
            ..Default::default()
        };
        assert!(policy.is_canonical());
        assert_eq!(core::mem::size_of::<PagerAnonymousPolicyWire>(), 96);
        assert_eq!(core::mem::offset_of!(PagerAnonymousPolicyWire, wired_services), 16);
        assert_eq!(core::mem::offset_of!(PagerAnonymousPolicyWire, huge_page_enabled), 80);
        assert!(PagerAnonymousPolicyWire { huge_page_enabled: 0, ..policy }.is_canonical());
        assert!(PagerAnonymousPolicyWire { fault_run_pages: 1, ..policy }.is_canonical());
        for invalid in [
            PagerAnonymousPolicyWire { version: PAGER_FAULT_ABI_VERSION, ..policy },
            PagerAnonymousPolicyWire { huge_page_enabled: 2, ..policy },
            PagerAnonymousPolicyWire { demand_enabled: 2, ..policy },
            PagerAnonymousPolicyWire { reserved0: 1, ..policy },
            PagerAnonymousPolicyWire { reserved1: 1, ..policy },
            PagerAnonymousPolicyWire { reserved2: 1, ..policy },
            PagerAnonymousPolicyWire { fault_run_pages: 512, ..policy },
        ] {
            assert!(!invalid.is_canonical());
        }
        // Fault requests retain their existing version and wire contract.
        assert_eq!(request().version, PAGER_FAULT_ABI_VERSION);
        assert!(request().is_canonical());
    }

    fn request() -> PagerFaultRequestWire {
        PagerFaultRequestWire {
            version: PAGER_FAULT_ABI_VERSION,
            access: VM_ACCESS_WRITE,
            fault_flags: 0,
            fault_token: 7,
            process_handle: 11,
            process_generation: 13,
            task_id: 17,
            task_generation: 19,
            mm_generation: 23,
            vma_generation: 29,
            virtual_address: 0x4000,
            object_offset: 0x8000,
            deadline_ns: 31,
            scheduling_domain: 37,
            charge_token: 41,
            object: PagerObjectIdentityWire {
                object_type: VM_OBJECT_ANONYMOUS,
                rights: VM_PROT_READ | VM_PROT_WRITE,
                slot: 43,
                generation: 47,
                pager_epoch: 53,
                backing_generation: 59,
                ..PagerObjectIdentityWire::default()
            },
            ..PagerFaultRequestWire::default()
        }
    }

    #[test]
    fn fault_wire_rejects_reserved_unknown_unaligned_and_wx_authority() {
        let valid = request();
        assert!(valid.is_canonical());
        let file_without_owner = PagerFaultRequestWire {
            object: PagerObjectIdentityWire {
                object_type: VM_OBJECT_FILE_PRIVATE,
                backing_service: 0,
                ..valid.object
            },
            ..valid
        };
        assert!(!file_without_owner.is_canonical());
        assert!(
            PagerFaultRequestWire {
                object: PagerObjectIdentityWire {
                    backing_service: 2,
                    ..file_without_owner.object
                },
                ..file_without_owner
            }
            .is_canonical()
        );
        assert!(PagerFaultRequestWire {
            object: PagerObjectIdentityWire { rights: VM_PROT_WRITE | VM_PROT_EXECUTE, object_type: VM_OBJECT_ANONYMOUS, backing_service: 0, ..valid.object },
            ..valid
        }.is_canonical());
        for invalid in [
            PagerFaultRequestWire {
                reserved0: 1,
                ..valid
            },
            PagerFaultRequestWire { access: 8, ..valid },
            PagerFaultRequestWire {
                virtual_address: 0x4001,
                ..valid
            },
            PagerFaultRequestWire {
                object: PagerObjectIdentityWire {
                    rights: VM_PROT_WRITE | VM_PROT_EXECUTE,
                    object_type: VM_OBJECT_FILE_PRIVATE,
                    backing_service: 2,
                    ..valid.object
                },
                ..valid
            },
        ] {
            assert!(!invalid.is_canonical());
        }
    }

    #[test]
    fn fault_reply_is_explicit_generation_exact_and_wx_closed() {
        let request = request();
        let dispatch = PagerFaultDispatchWire {
            request,
            zeroed_frame_capability: 61,
            granted_frame_rights: VM_PROT_READ | VM_PROT_WRITE,
            map_run_pages_offered: 1,
            ..PagerFaultDispatchWire::default()
        };
        assert!(dispatch.is_canonical());
        let reply = PagerFaultReplyWire {
            version: PAGER_FAULT_ABI_VERSION,
            action: PAGER_ACTION_MAP_ZEROED,
            frame_rights: VM_PROT_READ | VM_PROT_WRITE,
            fault_token: request.fault_token,
            process_generation: request.process_generation,
            task_generation: request.task_generation,
            mm_generation: request.mm_generation,
            vma_generation: request.vma_generation,
            pager_epoch: request.object.pager_epoch,
            frame_capability: 61,
            map_run_pages: 1,
            ..PagerFaultReplyWire::default()
        };
        assert!(reply.is_canonical_for(request));
        assert!(reply.is_canonical_zeroed_for(dispatch));
        assert!(
            !PagerFaultReplyWire {
                frame_capability: 71,
                ..reply
            }
            .is_canonical_zeroed_for(dispatch)
        );
        assert!(
            !PagerFaultReplyWire {
                frame_rights: VM_PROT_READ,
                ..reply
            }
            .is_canonical_zeroed_for(PagerFaultDispatchWire {
                granted_frame_rights: VM_PROT_WRITE,
                ..dispatch
            })
        );
        // A reply may never ask for a longer run than the dispatch offered.
        assert!(
            !PagerFaultReplyWire {
                map_run_pages: 2,
                ..reply
            }
            .is_canonical_zeroed_for(dispatch)
        );
        assert!(
            PagerFaultReplyWire {
                map_run_pages: 2,
                ..reply
            }
            .is_canonical_zeroed_for(PagerFaultDispatchWire {
                map_run_pages_offered: 2,
                ..dispatch
            })
        );
        assert!(
            !PagerFaultReplyWire {
                mm_generation: 67,
                ..reply
            }
            .is_canonical_for(request)
        );
        assert!(
            !PagerFaultReplyWire {
                frame_rights: VM_PROT_WRITE | VM_PROT_EXECUTE,
                ..reply
            }
            .is_canonical_for(request)
        );
    }
    #[test]
    fn file_dispatch_uses_source_custody_not_zero_reserve_or_adjacent_pages() {
        let request = PagerFaultRequestWire {
            object: PagerObjectIdentityWire {
                object_type: VM_OBJECT_FILE_PRIVATE,
                backing_service: 2,
                ..request().object
            },
            ..request()
        };
        let dispatch = PagerFaultDispatchWire {
            request,
            zeroed_frame_capability: 0,
            granted_frame_rights: VM_PROT_READ | VM_PROT_WRITE,
            map_run_pages_offered: 1,
            ..PagerFaultDispatchWire::default()
        };
        assert!(dispatch.is_canonical());
        assert!(
            !PagerFaultDispatchWire {
                zeroed_frame_capability: 61,
                ..dispatch
            }
            .is_canonical()
        );
        assert!(
            !PagerFaultDispatchWire {
                map_run_pages_offered: PAGER_FAULT_RUN_PAGES_MAX + 1,
                ..dispatch
            }
            .is_canonical()
        );
        let reply = PagerFaultReplyWire {
            version: PAGER_FAULT_ABI_VERSION,
            action: PAGER_ACTION_MAP_COW,
            frame_rights: VM_PROT_READ | VM_PROT_WRITE,
            fault_token: request.fault_token,
            process_generation: request.process_generation,
            task_generation: request.task_generation,
            mm_generation: request.mm_generation,
            vma_generation: request.vma_generation,
            pager_epoch: request.object.pager_epoch,
            frame_capability: 0x10001,
            source_generation: request.object.backing_generation,
            map_run_pages: 1,
            ..PagerFaultReplyWire::default()
        };
        assert!(reply.is_canonical_file_for(dispatch));
        for bad in [
            PagerFaultReplyWire {
                source_generation: reply.source_generation + 1,
                ..reply
            },
            PagerFaultReplyWire {
                mm_generation: reply.mm_generation + 1,
                ..reply
            },
            PagerFaultReplyWire {
                vma_generation: reply.vma_generation + 1,
                ..reply
            },
            PagerFaultReplyWire {
                pager_epoch: reply.pager_epoch + 1,
                ..reply
            },
            PagerFaultReplyWire {
                frame_capability: 0,
                ..reply
            },
            PagerFaultReplyWire {
                frame_rights: VM_PROT_READ,
                ..reply
            },
            PagerFaultReplyWire {
                map_run_pages: 2,
                ..reply
            },
            PagerFaultReplyWire {
                action: PAGER_ACTION_MAP_ZEROED,
                ..reply
            },
        ] {
            assert!(!bad.is_canonical_file_for(dispatch));
        }
        let read_dispatch = PagerFaultDispatchWire {
            request: PagerFaultRequestWire {
                access: VM_ACCESS_READ,
                ..request
            },
            granted_frame_rights: VM_PROT_READ,
            ..dispatch
        };
        // An object's wider envelope cannot undo a current VMA narrowing.
        assert!(!reply.is_canonical_file_for(read_dispatch));
        let shared = PagerFaultReplyWire {
            action: PAGER_ACTION_MAP_SHARED,
            frame_rights: VM_PROT_READ,
            cache_generation: 71,
            source_generation: 0,
            ..reply
        };
        assert!(shared.is_canonical_file_for(read_dispatch));
        assert!(
            !PagerFaultReplyWire {
                frame_rights: VM_PROT_READ | VM_PROT_WRITE,
                ..shared
            }
            .is_canonical_file_for(dispatch)
        );
        let shared_file = PagerFaultDispatchWire {
            request: PagerFaultRequestWire {
                object: PagerObjectIdentityWire {
                    object_type: VM_OBJECT_FILE_SHARED,
                    ..request.object
                },
                ..request
            },
            ..dispatch
        };
        assert!(!shared_file.is_canonical());
        assert!(!reply.is_canonical_file_for(shared_file));
    }
}

// Copy-out safety: no padding bytes (see `wire`).
crate::user_wire!(PagerAnonymousPolicyWire {
    version: u16,
    reserved0: u16,
    fault_run_pages: u32,
    process_vma_ceiling: u32,
    demand_enabled: u32,
    wired_services: [u64; PAGER_MAX_WIRED_SERVICES],
    huge_page_enabled: u32,
    reserved1: u32,
    reserved2: u64
});
crate::user_wire!(PagerFaultDispatchWire {
    request: PagerFaultRequestWire,
    zeroed_frame_capability: u64,
    granted_frame_rights: u32,
    map_run_pages_offered: u32,
    reserved1: [u64; 2]
});
crate::user_wire!(PagerFaultRequestWire {
    version: u16,
    access: u16,
    fault_flags: u16,
    reserved0: u16,
    fault_token: u64,
    process_handle: u64,
    process_generation: u64,
    task_id: u64,
    task_generation: u64,
    mm_generation: u64,
    vma_generation: u64,
    virtual_address: u64,
    object_offset: u64,
    deadline_ns: u64,
    scheduling_domain: u64,
    charge_token: u64,
    object: PagerObjectIdentityWire,
    reserved1: [u64; 2]
});
crate::user_wire!(PagerObjectIdentityWire {
    object_type: u16,
    reserved0: u16,
    rights: u32,
    backing_service: u64,
    slot: u64,
    generation: u64,
    pager_epoch: u64,
    backing_generation: u64
});
