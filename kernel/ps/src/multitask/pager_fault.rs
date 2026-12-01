//! Allocation-free, generation-bound custody for pager-managed user faults.
//!
//! - **Owner:** `kernel-ps` owns fixed fault-token custody and the scheduler
//!   owns the corresponding task block/wake transition; pagerd owns policy.
//! - **Boundary:** Exception entry supplies a fully stamped request and VMA
//!   endpoint capability. This module publishes neither process-state nor
//!   physical-frame authority to pagerd.
//! - **Lifecycle:** Reserve `FaultPending`, commit `BlockedOnPager`, claim one
//!   reply, then consume or cancel before the generation-bound slot is reused.
//! - **Concurrency:** Every slot is all-atomic. Release publication and paired
//!   Acquire snapshots make a writer/reply/cancel race select exactly one
//!   terminal authority without taking `ProcessStateLock`.
//! - **Failure:** Malformed requests, absent endpoint authority, pressure,
//!   stale generation, and invalid transitions fail closed without a wait.
//! - **Forbidden:** No allocator, `Vec`, service lookup, pathname lookup,
//!   `ProcessStateLock`, physical address, or reusable token in fault entry.
//! - **Evidence:** Focused unit tests plus `pager-fault-slot-lifecycle` TLC,
//!   spec mutations, and implementation mutations.

use core::sync::atomic::{AtomicU64, Ordering, fence};

use rustos_user_abi::pager::{
    PAGER_FAULT_ABI_VERSION, PagerEndpointCapabilityWire, PagerFaultRequestWire,
    PagerObjectIdentityWire,
};

/// The bounded number of simultaneous user faults that may wait on pagerd.
///
/// This is deliberately independent from endpoint queue capacity: a full
/// pager queue must fail the newly faulting task closed, rather than leave an
/// unbounded amount of task and frame authority resident in ring0.
// The token shape is ABI, not a kernel-private detail: pagerd needs it to keep
// exact per-slot replay state, so both sides read one definition.
pub const MAX_PAGER_FAULT_SLOTS: usize = rustos_user_abi::pager::PAGER_MAX_FAULT_SLOTS;

const SLOT_BITS: u32 = rustos_user_abi::pager::PAGER_FAULT_TOKEN_SLOT_BITS;
const SLOT_MASK: u64 = rustos_user_abi::pager::PAGER_FAULT_TOKEN_SLOT_MASK;
const MAX_SLOT_GENERATION: u64 = rustos_user_abi::pager::PAGER_MAX_FAULT_TOKEN_GENERATION;

const SLOT_FREE: u64 = 0;
const SLOT_INITIALIZING: u64 = 1;
const SLOT_FAULT_PENDING: u64 = 2;
const SLOT_BLOCKED_ON_PAGER: u64 = 3;
const SLOT_REPLY_CLAIMED: u64 = 4;
const SLOT_DISPATCHED_TO_PAGER: u64 = 5;
const SLOT_CANCEL_CLAIMED: u64 = 6;

// The slot word is `generation << STATE_BITS | state`. Every transition a token
// holder performs is one CAS on the whole word, so a token of an old generation
// can never move the state of the next generation: checking the generation in a
// separate load and then CASing only the state left a window in which a
// release, a reservation and a publication of the next generation fit.
const STATE_BITS: u32 = 8;
const STATE_MASK: u64 = (1 << STATE_BITS) - 1;
const _: () = assert!(MAX_SLOT_GENERATION < 1 << (64 - STATE_BITS));

const fn slot_word(generation: u64, state: u64) -> u64 {
    (generation << STATE_BITS) | state
}

const fn word_state(word: u64) -> u64 {
    word & STATE_MASK
}

const fn word_generation(word: u64) -> u64 {
    word >> STATE_BITS
}

/// The observable custody state of one pager fault token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagerFaultState {
    FaultPending,
    BlockedOnPager,
    DispatchedToPager,
    ReplyClaimed,
    CancelClaimed,
}

/// Why a pager-fault slot operation was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagerFaultSlotError {
    /// The request or endpoint cannot become an exact pager authority.
    Malformed,
    /// All fixed fault slots are live, or a slot generation is exhausted.
    Pressure,
    /// The token belongs to an old slot generation or was already consumed.
    Stale,
    /// The requested transition does not match the current custody state.
    Transition,
    /// The caller is not the pagerd worker that received this dispatch.
    Authority,
}

/// A copied, exact pager request plus the endpoint authority it is bound to.
///
/// `request.fault_token` is an opaque one-shot token.  `endpoint` is retained
/// separately because it is not part of the wire request and must be checked
/// against the VMA's pre-published endpoint before a kernel IPC is attempted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagerFaultReservation {
    pub token: u64,
    pub state: PagerFaultState,
    pub request: PagerFaultRequestWire,
    pub endpoint: PagerEndpointCapabilityWire,
    pub zeroed_frame_capability: u64,
    pub granted_frame_rights: u32,
    /// The exact pagerd worker that owns the one-shot dispatch, or zero until
    /// a normal-time generic IPC dispatcher has bound its reply handle.
    pub dispatch_owner_task_id: u64,
}

struct PagerFaultSlot {
    /// State is the publication word for all following Relaxed fields.
    state: AtomicU64,
    generation: AtomicU64,
    request_header: AtomicU64,
    process_handle: AtomicU64,
    process_generation: AtomicU64,
    task_id: AtomicU64,
    task_generation: AtomicU64,
    mm_generation: AtomicU64,
    vma_generation: AtomicU64,
    virtual_address: AtomicU64,
    object_offset: AtomicU64,
    deadline_ns: AtomicU64,
    scheduling_domain: AtomicU64,
    charge_token: AtomicU64,
    object_header: AtomicU64,
    backing_service: AtomicU64,
    object_slot: AtomicU64,
    object_generation: AtomicU64,
    pager_epoch: AtomicU64,
    backing_generation: AtomicU64,
    endpoint_slot: AtomicU64,
    endpoint_generation: AtomicU64,
    endpoint_rights: AtomicU64,
    zeroed_frame_capability: AtomicU64,
    granted_frame_rights: AtomicU64,
    dispatch_owner_task_id: AtomicU64,
}

impl PagerFaultSlot {
    const fn empty() -> Self {
        Self {
            state: AtomicU64::new(SLOT_FREE),
            generation: AtomicU64::new(0),
            request_header: AtomicU64::new(0),
            process_handle: AtomicU64::new(0),
            process_generation: AtomicU64::new(0),
            task_id: AtomicU64::new(0),
            task_generation: AtomicU64::new(0),
            mm_generation: AtomicU64::new(0),
            vma_generation: AtomicU64::new(0),
            virtual_address: AtomicU64::new(0),
            object_offset: AtomicU64::new(0),
            deadline_ns: AtomicU64::new(0),
            scheduling_domain: AtomicU64::new(0),
            charge_token: AtomicU64::new(0),
            object_header: AtomicU64::new(0),
            backing_service: AtomicU64::new(0),
            object_slot: AtomicU64::new(0),
            object_generation: AtomicU64::new(0),
            pager_epoch: AtomicU64::new(0),
            backing_generation: AtomicU64::new(0),
            endpoint_slot: AtomicU64::new(0),
            endpoint_generation: AtomicU64::new(0),
            endpoint_rights: AtomicU64::new(0),
            zeroed_frame_capability: AtomicU64::new(0),
            granted_frame_rights: AtomicU64::new(0),
            dispatch_owner_task_id: AtomicU64::new(0),
        }
    }

    fn write_request(
        &self,
        request: PagerFaultRequestWire,
        endpoint: PagerEndpointCapabilityWire,
        zeroed_frame_capability: u64,
        granted_frame_rights: u32,
    ) {
        self.request_header.store(
            u64::from(request.version)
                | (u64::from(request.access) << 16)
                | (u64::from(request.fault_flags) << 32),
            Ordering::Relaxed,
        );
        self.process_handle
            .store(request.process_handle, Ordering::Relaxed);
        self.process_generation
            .store(request.process_generation, Ordering::Relaxed);
        self.task_id.store(request.task_id, Ordering::Relaxed);
        self.task_generation
            .store(request.task_generation, Ordering::Relaxed);
        self.mm_generation
            .store(request.mm_generation, Ordering::Relaxed);
        self.vma_generation
            .store(request.vma_generation, Ordering::Relaxed);
        self.virtual_address
            .store(request.virtual_address, Ordering::Relaxed);
        self.object_offset
            .store(request.object_offset, Ordering::Relaxed);
        self.deadline_ns
            .store(request.deadline_ns, Ordering::Relaxed);
        self.scheduling_domain
            .store(request.scheduling_domain, Ordering::Relaxed);
        self.charge_token
            .store(request.charge_token, Ordering::Relaxed);
        self.object_header.store(
            u64::from(request.object.object_type) | (u64::from(request.object.rights) << 32),
            Ordering::Relaxed,
        );
        self.backing_service
            .store(request.object.backing_service, Ordering::Relaxed);
        self.object_slot
            .store(request.object.slot, Ordering::Relaxed);
        self.object_generation
            .store(request.object.generation, Ordering::Relaxed);
        self.pager_epoch
            .store(request.object.pager_epoch, Ordering::Relaxed);
        self.backing_generation
            .store(request.object.backing_generation, Ordering::Relaxed);
        self.endpoint_slot.store(endpoint.slot, Ordering::Relaxed);
        self.endpoint_generation
            .store(endpoint.generation, Ordering::Relaxed);
        self.endpoint_rights
            .store(endpoint.rights, Ordering::Relaxed);
        self.zeroed_frame_capability
            .store(zeroed_frame_capability, Ordering::Relaxed);
        self.granted_frame_rights
            .store(u64::from(granted_frame_rights), Ordering::Relaxed);
        self.dispatch_owner_task_id.store(0, Ordering::Relaxed);
    }

    fn read_reservation(&self, token: u64, state: PagerFaultState) -> PagerFaultReservation {
        let request_header = self.request_header.load(Ordering::Relaxed);
        let object_header = self.object_header.load(Ordering::Relaxed);
        PagerFaultReservation {
            token,
            state,
            request: PagerFaultRequestWire {
                version: request_header as u16,
                access: (request_header >> 16) as u16,
                fault_flags: (request_header >> 32) as u16,
                reserved0: 0,
                fault_token: token,
                process_handle: self.process_handle.load(Ordering::Relaxed),
                process_generation: self.process_generation.load(Ordering::Relaxed),
                task_id: self.task_id.load(Ordering::Relaxed),
                task_generation: self.task_generation.load(Ordering::Relaxed),
                mm_generation: self.mm_generation.load(Ordering::Relaxed),
                vma_generation: self.vma_generation.load(Ordering::Relaxed),
                virtual_address: self.virtual_address.load(Ordering::Relaxed),
                object_offset: self.object_offset.load(Ordering::Relaxed),
                deadline_ns: self.deadline_ns.load(Ordering::Relaxed),
                scheduling_domain: self.scheduling_domain.load(Ordering::Relaxed),
                charge_token: self.charge_token.load(Ordering::Relaxed),
                object: PagerObjectIdentityWire {
                    object_type: object_header as u16,
                    reserved0: 0,
                    rights: (object_header >> 32) as u32,
                    backing_service: self.backing_service.load(Ordering::Relaxed),
                    slot: self.object_slot.load(Ordering::Relaxed),
                    generation: self.object_generation.load(Ordering::Relaxed),
                    pager_epoch: self.pager_epoch.load(Ordering::Relaxed),
                    backing_generation: self.backing_generation.load(Ordering::Relaxed),
                },
                reserved1: [0; 2],
            },
            endpoint: PagerEndpointCapabilityWire {
                slot: self.endpoint_slot.load(Ordering::Relaxed),
                generation: self.endpoint_generation.load(Ordering::Relaxed),
                rights: self.endpoint_rights.load(Ordering::Relaxed),
            },
            zeroed_frame_capability: self.zeroed_frame_capability.load(Ordering::Relaxed),
            granted_frame_rights: self.granted_frame_rights.load(Ordering::Relaxed) as u32,
            dispatch_owner_task_id: self.dispatch_owner_task_id.load(Ordering::Relaxed),
        }
    }

    fn clear(&self) {
        self.request_header.store(0, Ordering::Relaxed);
        self.process_handle.store(0, Ordering::Relaxed);
        self.process_generation.store(0, Ordering::Relaxed);
        self.task_id.store(0, Ordering::Relaxed);
        self.task_generation.store(0, Ordering::Relaxed);
        self.mm_generation.store(0, Ordering::Relaxed);
        self.vma_generation.store(0, Ordering::Relaxed);
        self.virtual_address.store(0, Ordering::Relaxed);
        self.object_offset.store(0, Ordering::Relaxed);
        self.deadline_ns.store(0, Ordering::Relaxed);
        self.scheduling_domain.store(0, Ordering::Relaxed);
        self.charge_token.store(0, Ordering::Relaxed);
        self.object_header.store(0, Ordering::Relaxed);
        self.backing_service.store(0, Ordering::Relaxed);
        self.object_slot.store(0, Ordering::Relaxed);
        self.object_generation.store(0, Ordering::Relaxed);
        self.pager_epoch.store(0, Ordering::Relaxed);
        self.backing_generation.store(0, Ordering::Relaxed);
        self.endpoint_slot.store(0, Ordering::Relaxed);
        self.endpoint_generation.store(0, Ordering::Relaxed);
        self.endpoint_rights.store(0, Ordering::Relaxed);
        self.zeroed_frame_capability.store(0, Ordering::Relaxed);
        self.granted_frame_rights.store(0, Ordering::Relaxed);
        self.dispatch_owner_task_id.store(0, Ordering::Relaxed);
    }
}

struct PagerFaultTable {
    slots: [PagerFaultSlot; MAX_PAGER_FAULT_SLOTS],
}

impl PagerFaultTable {
    const fn new() -> Self {
        Self {
            slots: [const { PagerFaultSlot::empty() }; MAX_PAGER_FAULT_SLOTS],
        }
    }

    #[cfg(test)]
    fn reserve(
        &self,
        request: PagerFaultRequestWire,
        endpoint: PagerEndpointCapabilityWire,
    ) -> Result<PagerFaultReservation, PagerFaultSlotError> {
        self.reserve_with_dispatch_grant(request, endpoint, false, |_, _| Ok((0, 0)))
    }

    /// Constructs token-bound dispatch authority before FaultPending becomes
    /// observable. The callback runs only after the canonical token exists,
    /// while the slot is still private in Initializing.
    fn reserve_with_dispatch_grant<F>(
        &self,
        mut request: PagerFaultRequestWire,
        endpoint: PagerEndpointCapabilityWire,
        require_dispatch_grant: bool,
        grant_factory: F,
    ) -> Result<PagerFaultReservation, PagerFaultSlotError>
    where
        F: FnOnce(u64, &PagerFaultRequestWire) -> Result<(u64, u32), PagerFaultSlotError>,
    {
        if request.fault_token != 0
            || request.version != PAGER_FAULT_ABI_VERSION
            || !endpoint.has_authority()
        {
            return Err(PagerFaultSlotError::Malformed);
        }

        let Some((index, slot, generation)) = self.slots.iter().enumerate().find_map(|(index, slot)| {
            let observed = slot.state.load(Ordering::Relaxed);
            if word_state(observed) != SLOT_FREE {
                return None;
            }
            // An exhausted generation retires the slot: it is never claimed
            // again, so no usable token is ever published for it.
            let generation = word_generation(observed)
                .checked_add(1)
                .filter(|generation| *generation <= MAX_SLOT_GENERATION)?;
            // ORDERING: Acquire on success pairs with the Release store that
            // freed this slot, so the winning claimant observes the previous
            // reservation's teardown before it writes any payload of its own.
            slot.state
                .compare_exchange(
                    observed,
                    slot_word(generation, SLOT_INITIALIZING),
                    // ORDERING: see above; Acquire claims the freed slot.
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .ok()
                .map(|_| (index, slot, generation))
        }) else {
            return Err(PagerFaultSlotError::Pressure);
        };
        let slot_part = u64::try_from(index + 1).expect("pager fault slot index fits in u64");
        let token = (generation << SLOT_BITS) | slot_part;
        request.fault_token = token;
        if !request.is_canonical() {
            // ORDERING: a malformed request is rejected before publication;
            // Release frees the slot without exposing its stamped token.
            slot.state.store(slot_word(generation, SLOT_FREE), Ordering::Release);
            return Err(PagerFaultSlotError::Malformed);
        }

        let (zeroed_frame_capability, granted_frame_rights) = match grant_factory(token, &request) {
            Ok(grant) => grant,
            Err(error) => {
                // ORDERING: the grant factory failed, so Release returns the
                // slot before any frame authority becomes observable.
                slot.state.store(slot_word(generation, SLOT_FREE), Ordering::Release);
                return Err(error);
            }
        };
        let dispatch = rustos_user_abi::pager::PagerFaultDispatchWire {
            request,
            zeroed_frame_capability,
            granted_frame_rights,
            map_run_pages_offered: 1,
            reserved1: [0; 2],
        };
        if require_dispatch_grant && !dispatch.is_canonical() {
            // ORDERING: anonymous requests need their exact zeroed grant;
            // private files need no reserve frame and must carry none.
            // Release frees malformed authority before a dispatcher sees it.
            slot.state.store(slot_word(generation, SLOT_FREE), Ordering::Release);
            return Err(PagerFaultSlotError::Malformed);
        }

        slot.generation.store(generation, Ordering::Relaxed);
        slot.write_request(
            request,
            endpoint,
            zeroed_frame_capability,
            granted_frame_rights,
        );
        // ORDERING: the single Release publishes request, endpoint, and exact
        // token-bound frame grant as one indivisible dispatch reservation.
        slot.state.store(slot_word(generation, SLOT_FAULT_PENDING), Ordering::Release);
        Ok(PagerFaultReservation {
            token,
            state: PagerFaultState::FaultPending,
            request,
            endpoint,
            zeroed_frame_capability,
            granted_frame_rights,
            dispatch_owner_task_id: 0,
        })
    }

    fn snapshot(&self, token: u64) -> Result<PagerFaultReservation, PagerFaultSlotError> {
        let (slot, generation) = self.slot_for_token(token)?;
        // ORDERING: this Acquire pairs with the reservation Release before
        // loading Relaxed payload fields; no reply authority exists for an
        // initializing or freed slot.
        let before = slot.state.load(Ordering::Acquire);
        if word_generation(before) != generation {
            return Err(PagerFaultSlotError::Stale);
        }
        let state = decode_state(word_state(before)).ok_or(PagerFaultSlotError::Stale)?;
        let reservation = slot.read_reservation(token, state);
        // ORDERING: matching this second Acquire observation proves that a
        // consume/cancel transition did not invalidate the Relaxed fields while
        // this snapshot was assembled.
        let after = slot.state.load(Ordering::Acquire);
        (before == after)
            .then_some(reservation)
            .ok_or(PagerFaultSlotError::Stale)
    }

    fn mark_blocked(&self, token: u64) -> Result<(), PagerFaultSlotError> {
        let (slot, generation) = self.slot_for_token(token)?;
        // The CAS names the token's generation, so a recycled index cannot
        // turn an old fault token into authority over a new request.
        // ORDERING: the fused scheduler handoff invokes this AcqRel transition
        // after it has accepted the exact reply wait and before it releases the
        // CPU. A reply claimant therefore cannot observe BlockedOnPager first.
        // ORDERING: this AcqRel CAS is the one transition that publishes the
        // scheduler-coupled pager-blocked authority to a reply claimant.
        slot.state
            .compare_exchange(
                slot_word(generation, SLOT_FAULT_PENDING),
                slot_word(generation, SLOT_BLOCKED_ON_PAGER),
                // ORDERING: AcqRel commits the scheduler-coupled blocked
                // authority before either the faulting task or pagerd runs.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(|observed| word_error(observed, generation))
    }

    /// Claims one blocked fault for the pagerd rendezvous worker that will
    /// return the one-shot reply.  The owner stamp is part of the slot
    /// authority: a pagerd worker may only complete a dispatch it received.
    fn take_next_dispatchable_for_pager(
        &self,
        pager_task_id: u64,
        endpoint: PagerEndpointCapabilityWire,
    ) -> Option<PagerFaultReservation> {
        if pager_task_id == 0 || !endpoint.has_authority() {
            return None;
        }
        for (index, slot) in self.slots.iter().enumerate() {
            // ORDERING: Acquire observes the request published before the
            // fault owner committed its blocked state.
            let observed = slot.state.load(Ordering::Acquire);
            if word_state(observed) != SLOT_BLOCKED_ON_PAGER {
                continue;
            }
            if slot.endpoint_slot.load(Ordering::Relaxed) != endpoint.slot
                || slot.endpoint_generation.load(Ordering::Relaxed) != endpoint.generation
                || slot.endpoint_rights.load(Ordering::Relaxed) != endpoint.rights
            {
                continue;
            }
            // ORDERING: the state Acquire above publishes every fixed slot
            // field; the CAS below names the observed generation, so a slot
            // recycled since the endpoint check fails it.
            let generation = word_generation(observed);
            if generation == 0 {
                continue;
            }
            if slot
                .state
                .compare_exchange(
                    observed,
                    slot_word(generation, SLOT_DISPATCHED_TO_PAGER),
                    // ORDERING: the blocked fault's complete request becomes
                    // visible to exactly one pagerd worker before it receives
                    // the dispatch wire.
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                continue;
            }
            // ORDERING: Release binds the responder identity before the
            // syscall returns the wire to pagerd.  A reply path observes this
            // with Acquire before it may claim the slot.
            slot.dispatch_owner_task_id
                .store(pager_task_id, Ordering::Release);
            let slot_part = u64::try_from(index + 1).ok()?;
            let token = (generation << SLOT_BITS) | slot_part;
            return self.snapshot(token).ok();
        }
        None
    }

    fn claim_reply_from_pager(
        &self,
        token: u64,
        pager_task_id: u64,
    ) -> Result<PagerFaultReservation, PagerFaultSlotError> {
        if pager_task_id == 0 {
            return Err(PagerFaultSlotError::Authority);
        }
        let (slot, generation) = self.slot_for_token(token)?;
        // Check lifetime and state before ownership: a cancelled or recycled
        // token must never be misreported as a worker-authority violation.
        // ORDERING: Acquire observes dispatch publication before authority is
        // inspected and reply ownership is claimed, and distinguishes this live
        // generation from a slot that cancellation already released for reuse.
        let observed = slot.state.load(Ordering::Acquire);
        if word_generation(observed) != generation {
            return Err(PagerFaultSlotError::Stale);
        }
        if word_state(observed) != SLOT_DISPATCHED_TO_PAGER {
            return Err(state_error(word_state(observed)));
        }
        // ORDERING: an Acquire load pairs with the rendezvous dispatch stamp,
        // so an arbitrary pagerd worker cannot turn a guessed live token into
        // map authority.
        if slot.dispatch_owner_task_id.load(Ordering::Acquire) != pager_task_id {
            return Err(PagerFaultSlotError::Authority);
        }
        slot.state
            .compare_exchange(
                slot_word(generation, SLOT_DISPATCHED_TO_PAGER),
                slot_word(generation, SLOT_REPLY_CLAIMED),
                // ORDERING: AcqRel is the one-shot reply linearization point;
                // a failed Acquire reports the winning terminal transition.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|observed| word_error(observed, generation))?;
        self.snapshot(token)
    }

    /// Claims cancellation before any wake or frame revocation is published.
    ///
    /// The claim is deliberately non-terminal: payload identity remains live
    /// while the exact task wake and any associated authority rollback run.
    /// Only the claimant may subsequently release `CancelClaimed` to `Free`.
    fn claim_cancellation(
        &self,
        token: u64,
        expected: PagerFaultState,
    ) -> Result<PagerFaultReservation, PagerFaultSlotError> {
        if !matches!(
            expected,
            PagerFaultState::FaultPending
                | PagerFaultState::BlockedOnPager
                | PagerFaultState::DispatchedToPager
        ) {
            return Err(PagerFaultSlotError::Transition);
        }
        let (slot, generation) = self.slot_for_token(token)?;
        // The CAS names the token's generation, so a stale token cannot drive
        // the terminal transition of a newer reservation.
        slot.state
            .compare_exchange(
                slot_word(generation, encode_state(expected)),
                slot_word(generation, SLOT_CANCEL_CLAIMED),
                // ORDERING: AcqRel elects cancellation against dispatch and
                // reply claim before any wake can expose the terminal result.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|observed| word_error(observed, generation))?;
        self.snapshot(token)
    }

    fn release(&self, token: u64, expected: PagerFaultState) -> Result<(), PagerFaultSlotError> {
        let (slot, generation) = self.slot_for_token(token)?;
        // The CAS names the token's generation, so stale cancel/consume
        // authority cannot free the slot of a future generation.
        let expected = encode_state(expected);
        // ORDERING: this AcqRel CAS elects the consume/cancel winner before
        // clear() removes payload authority and releases the next generation.
        slot.state
            .compare_exchange(
                slot_word(generation, expected),
                slot_word(generation, SLOT_INITIALIZING),
                // ORDERING: AcqRel elects a terminal consume/cancel winner
                // before the Relaxed payload clear below.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|observed| word_error(observed, generation))?;
        slot.clear();
        // ORDERING: clear every Relaxed payload field before Free is released;
        // the next generation's reservation cannot inherit a prior fault's
        // endpoint, request, or frame authority.
        slot.state.store(slot_word(generation, SLOT_FREE), Ordering::Release);
        Ok(())
    }

    fn slot_for_token(&self, token: u64) -> Result<(&PagerFaultSlot, u64), PagerFaultSlotError> {
        let slot_part = token & SLOT_MASK;
        let generation = token >> SLOT_BITS;
        if token == 0 || slot_part == 0 || generation == 0 {
            return Err(PagerFaultSlotError::Stale);
        }
        let index = usize::try_from(slot_part - 1).map_err(|_| PagerFaultSlotError::Stale)?;
        let slot = self.slots.get(index).ok_or(PagerFaultSlotError::Stale)?;
        Ok((slot, generation))
    }
}

fn decode_state(raw: u64) -> Option<PagerFaultState> {
    match raw {
        SLOT_FAULT_PENDING => Some(PagerFaultState::FaultPending),
        SLOT_BLOCKED_ON_PAGER => Some(PagerFaultState::BlockedOnPager),
        SLOT_DISPATCHED_TO_PAGER => Some(PagerFaultState::DispatchedToPager),
        SLOT_REPLY_CLAIMED => Some(PagerFaultState::ReplyClaimed),
        SLOT_CANCEL_CLAIMED => Some(PagerFaultState::CancelClaimed),
        _ => None,
    }
}

const fn encode_state(state: PagerFaultState) -> u64 {
    match state {
        PagerFaultState::FaultPending => SLOT_FAULT_PENDING,
        PagerFaultState::BlockedOnPager => SLOT_BLOCKED_ON_PAGER,
        PagerFaultState::DispatchedToPager => SLOT_DISPATCHED_TO_PAGER,
        PagerFaultState::ReplyClaimed => SLOT_REPLY_CLAIMED,
        PagerFaultState::CancelClaimed => SLOT_CANCEL_CLAIMED,
    }
}

/// The error for a failed whole-word CAS: another generation is `Stale`, the
/// same generation in another state is judged by that state.
fn word_error(observed: u64, generation: u64) -> PagerFaultSlotError {
    if word_generation(observed) != generation {
        PagerFaultSlotError::Stale
    } else {
        state_error(word_state(observed))
    }
}

fn state_error(state: u64) -> PagerFaultSlotError {
    if state == SLOT_FREE || state == SLOT_INITIALIZING {
        PagerFaultSlotError::Stale
    } else {
        PagerFaultSlotError::Transition
    }
}

/// Bounded, all-atomic pagerd receive registrations.  Exception ingress may
/// consume one registration but never allocates, locks, or looks up a service
/// endpoint.  A worker that is already resolving a fault simply has no entry;
/// its next rendezvous wait drains the fixed fault slots directly.
struct PagerFaultWaiterTable {
    task_ids: [AtomicU64; MAX_PAGER_FAULT_SLOTS],
    endpoint_slots: [AtomicU64; MAX_PAGER_FAULT_SLOTS],
    endpoint_generations: [AtomicU64; MAX_PAGER_FAULT_SLOTS],
    endpoint_rights: [AtomicU64; MAX_PAGER_FAULT_SLOTS],
}

impl PagerFaultWaiterTable {
    const fn new() -> Self {
        Self {
            task_ids: [const { AtomicU64::new(0) }; MAX_PAGER_FAULT_SLOTS],
            endpoint_slots: [const { AtomicU64::new(0) }; MAX_PAGER_FAULT_SLOTS],
            endpoint_generations: [const { AtomicU64::new(0) }; MAX_PAGER_FAULT_SLOTS],
            endpoint_rights: [const { AtomicU64::new(0) }; MAX_PAGER_FAULT_SLOTS],
        }
    }

    fn register(&self, task_id: u64, endpoint: PagerEndpointCapabilityWire) -> bool {
        if task_id == 0 || !endpoint.has_authority() {
            return false;
        }
        for (index, slot) in self.task_ids.iter().enumerate() {
            // ORDERING: Acquire pairs with waiter publication so endpoint
            // identity fields can be read Relaxed from the claimed entry.
            if slot.load(Ordering::Acquire) == task_id {
                let registered = PagerEndpointCapabilityWire {
                    slot: self.endpoint_slots[index].load(Ordering::Relaxed),
                    generation: self.endpoint_generations[index].load(Ordering::Relaxed),
                    rights: self.endpoint_rights[index].load(Ordering::Relaxed),
                };
                if registered == endpoint {
                    return true;
                }
                return false;
            }
        }
        for (index, slot) in self.task_ids.iter().enumerate() {
            // `u64::MAX` is an internal initializing sentinel. Exception
            // ingress ignores it until endpoint authority has been published.
            // ORDERING: Acquire reserves an empty entry without consuming a
            // concurrently published waiter.
            if slot
                .compare_exchange(0, u64::MAX, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            self.endpoint_slots[index].store(endpoint.slot, Ordering::Relaxed);
            self.endpoint_generations[index].store(endpoint.generation, Ordering::Relaxed);
            self.endpoint_rights[index].store(endpoint.rights, Ordering::Relaxed);
            // ORDERING: Release publishes the complete endpoint identity to
            // exception ingress and later cancellation.
            slot.store(task_id, Ordering::Release);
            // ORDERING: store-buffering with `mark_blocked` then
            // `take_one_for_endpoint`. The caller re-checks for a dispatchable
            // fault after this returns; without a full fence that re-check may
            // read the pre-block state while the fault's waiter lookup still
            // reads the pre-registration table, so neither side wakes the
            // other and the fault sleeps until its deadline. Pairs with the
            // fence in `take_one_for_endpoint`.
            fence(Ordering::SeqCst);
            return true;
        }
        false
    }

    fn take_one_for_endpoint(&self, endpoint: PagerEndpointCapabilityWire) -> Option<u64> {
        if !endpoint.has_authority() {
            return None;
        }
        // ORDERING: pairs with the fence in `register`; the blocked-state CAS
        // that precedes this lookup must be ordered before the waiter loads.
        fence(Ordering::SeqCst);
        for (index, task_id) in self.task_ids.iter().enumerate() {
            // ORDERING: Acquire observes all endpoint fields published before
            // the task identity and ignores the initializing sentinel.
            let observed = task_id.load(Ordering::Acquire);
            if observed == 0 || observed == u64::MAX {
                continue;
            }
            let registered = PagerEndpointCapabilityWire {
                slot: self.endpoint_slots[index].load(Ordering::Relaxed),
                generation: self.endpoint_generations[index].load(Ordering::Relaxed),
                rights: self.endpoint_rights[index].load(Ordering::Relaxed),
            };
            if registered != endpoint {
                continue;
            }
            // ORDERING: AcqRel consumes exactly one published waiter; failure
            // Acquire observes the competing take or removal.
            if task_id
                .compare_exchange(observed, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(observed);
            }
        }
        None
    }

    fn remove(&self, task_id: u64) -> bool {
        if task_id == 0 {
            return false;
        }
        let mut removed = false;
        for slot in &self.task_ids {
            // ORDERING: AcqRel terminally revokes this worker's waiter while
            // failure Acquire observes a concurrent exact dispatch.
            if slot
                .compare_exchange(task_id, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                removed = true;
            }
        }
        removed
    }
}

static PAGER_FAULTS: PagerFaultTable = PagerFaultTable::new();
static PAGER_FAULT_WAITERS: PagerFaultWaiterTable = PagerFaultWaiterTable::new();

/// Reserve one fault together with the exact pre-zeroed frame grant that its
/// eventual pager dispatch may return. The grant callback executes before the
/// fault becomes visible to cancellation, dispatch, or reply paths.
pub fn reserve_pager_fault_with_dispatch_grant<F>(
    request: PagerFaultRequestWire,
    endpoint: PagerEndpointCapabilityWire,
    grant_factory: F,
) -> Result<PagerFaultReservation, PagerFaultSlotError>
where
    F: FnOnce(u64, &PagerFaultRequestWire) -> Result<(u64, u32), PagerFaultSlotError>,
{
    PAGER_FAULTS.reserve_with_dispatch_grant(request, endpoint, true, grant_factory)
}

/// Snapshot a still-live pager fault token for diagnostics or reply validation.
pub fn pager_fault_snapshot(token: u64) -> Result<PagerFaultReservation, PagerFaultSlotError> {
    PAGER_FAULTS.snapshot(token)
}

/// Commit the `FaultPending -> BlockedOnPager` ownership transition.
pub fn mark_pager_fault_blocked(token: u64) -> Result<(), PagerFaultSlotError> {
    PAGER_FAULTS.mark_blocked(token)
}

/// Registers one pagerd worker as ready to receive a fault rendezvous.
///
/// This runs in ordinary syscall context. Its counterpart is consumed by the
/// exception path through a fixed atomic table, never through endpoint lookup
/// or the generic IPC allocator.
pub fn register_pager_fault_waiter(task_id: u64, endpoint: PagerEndpointCapabilityWire) -> bool {
    PAGER_FAULT_WAITERS.register(task_id, endpoint)
}

/// Removes every stale receive registration for this pagerd worker.
pub fn unregister_pager_fault_waiter(task_id: u64) -> bool {
    PAGER_FAULT_WAITERS.remove(task_id)
}

/// Takes one waiting pagerd worker for this fault's exact endpoint authority.
/// This is bounded and all-atomic by construction.
pub fn take_pager_fault_waiter_for(token: u64) -> Option<u64> {
    let reservation = PAGER_FAULTS.snapshot(token).ok()?;
    PAGER_FAULT_WAITERS.take_one_for_endpoint(reservation.endpoint)
}

/// Returns one fixed pager-fault dispatch to the exact pagerd worker that
/// dequeued it. The returned token is bound to that worker for the reply.
pub fn take_next_pager_fault_for_rendezvous(
    pager_task_id: u64,
    endpoint: PagerEndpointCapabilityWire,
) -> Option<PagerFaultReservation> {
    PAGER_FAULTS.take_next_dispatchable_for_pager(pager_task_id, endpoint)
}

/// Claims an exact rendezvous reply after checking the dispatching pagerd
/// worker identity. This is deliberately separate from the generic IPC
/// completion claim so a reply capability cannot cross the two transports.
pub fn claim_pager_fault_reply_from_pager(
    token: u64,
    pager_task_id: u64,
) -> Result<PagerFaultReservation, PagerFaultSlotError> {
    PAGER_FAULTS.claim_reply_from_pager(token, pager_task_id)
}

/// Consume a reply claimant after its mapping transaction commits or rolls back.
pub fn consume_pager_fault_reply(token: u64) -> Result<(), PagerFaultSlotError> {
    PAGER_FAULTS.release(token, PagerFaultState::ReplyClaimed)
}

/// Cancel a fault whose pager dispatch, deadline, unmap, exec, or exit path won
/// the race.
///
/// Cancellation claims slot custody before waking the exact task. A reply that
/// already claimed the slot therefore prevents an early resume, while a block
/// commit racing this claim observes either the wake or `CancelClaimed` and
/// performs its local owner-word rollback. A dispatched cancellation also
/// revokes its token-bound scheduling-context donation before the donor wakes.
pub fn cancel_pager_fault(token: u64, state: PagerFaultState) -> Result<(), PagerFaultSlotError> {
    let claimed = PAGER_FAULTS.claim_cancellation(token, state)?;
    if state == PagerFaultState::DispatchedToPager {
        let _ = super::current::release_ipc_priority(token);
    }
    let _ = super::current::wake_task(claimed.request.task_id);
    PAGER_FAULTS.release(token, PagerFaultState::CancelClaimed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::pager::{
        PAGER_PAGE_BYTES, VM_ACCESS_READ, VM_OBJECT_ANONYMOUS, VM_PROT_READ,
    };

    fn request() -> PagerFaultRequestWire {
        PagerFaultRequestWire {
            version: PAGER_FAULT_ABI_VERSION,
            access: VM_ACCESS_READ,
            fault_flags: 0,
            reserved0: 0,
            fault_token: 0,
            process_handle: 7,
            process_generation: 11,
            task_id: 13,
            task_generation: 17,
            mm_generation: 19,
            vma_generation: 23,
            virtual_address: 0x4000,
            object_offset: 0,
            deadline_ns: 29,
            scheduling_domain: 31,
            charge_token: 37,
            object: PagerObjectIdentityWire {
                object_type: VM_OBJECT_ANONYMOUS,
                reserved0: 0,
                rights: VM_PROT_READ,
                backing_service: 0,
                slot: 41,
                generation: 43,
                pager_epoch: 47,
                backing_generation: 53,
            },
            reserved1: [0; 2],
        }
    }

    fn endpoint() -> PagerEndpointCapabilityWire {
        PagerEndpointCapabilityWire {
            slot: 59,
            generation: 61,
            rights: 1,
        }
    }

    #[test]
    fn private_file_dispatch_does_not_reserve_an_anonymous_frame() {
        let table = PagerFaultTable::new();
        let mut template = request();
        template.object.object_type = rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE;
        template.object.backing_service = 2;
        let reservation = table
            .reserve_with_dispatch_grant(template, endpoint(), true, |_, request| {
                Ok((0, request.object.rights))
            })
            .unwrap();
        assert_eq!(reservation.zeroed_frame_capability, 0);
        assert_ne!(reservation.granted_frame_rights, 0);
        table.mark_blocked(reservation.token).unwrap();
        let dispatched = table
            .take_next_dispatchable_for_pager(101, endpoint())
            .unwrap();
        assert_eq!(dispatched.token, reservation.token);
        assert!(
            table
                .claim_reply_from_pager(reservation.token, 103)
                .is_err()
        );
        assert!(table.claim_reply_from_pager(reservation.token, 101).is_ok());
        table
            .release(reservation.token, PagerFaultState::ReplyClaimed)
            .unwrap();
        assert!(table.snapshot(reservation.token).is_err());
        assert!(
            table
                .reserve_with_dispatch_grant(template, endpoint(), true, |_, request| Ok((
                    123,
                    request.object.rights
                )))
                .is_err()
        );
    }

    #[test]
    fn fault_slot_is_exact_and_consumed_once() {
        let table = PagerFaultTable::new();
        let reservation = table
            .reserve_with_dispatch_grant(request(), endpoint(), true, |token, request| {
                assert_ne!(token, 0);
                assert_eq!(request.fault_token, token);
                Ok((0xfeed, VM_PROT_READ))
            })
            .expect("reserve fault");
        assert_eq!(reservation.zeroed_frame_capability, 0xfeed);
        assert_eq!(reservation.granted_frame_rights, VM_PROT_READ);
        assert!(reservation.request.is_canonical());
        assert_eq!(reservation.state, PagerFaultState::FaultPending);
        assert_eq!(reservation.request.virtual_address % PAGER_PAGE_BYTES, 0);
        assert_eq!(
            table
                .snapshot(reservation.token)
                .expect("snapshot")
                .endpoint,
            endpoint()
        );

        table.mark_blocked(reservation.token).expect("block fault");
        let dispatched = table
            .take_next_dispatchable_for_pager(71, endpoint())
            .expect("dispatch exact blocked fault");
        assert_eq!(dispatched.token, reservation.token);
        assert_eq!(dispatched.state, PagerFaultState::DispatchedToPager);
        assert_eq!(dispatched.dispatch_owner_task_id, 71);
        assert_eq!(
            table.claim_reply_from_pager(reservation.token, 72),
            Err(PagerFaultSlotError::Authority)
        );
        let claimed = table
            .claim_reply_from_pager(reservation.token, 71)
            .expect("claim exact pager reply");
        assert_eq!(claimed.state, PagerFaultState::ReplyClaimed);
        assert_eq!(claimed.request, reservation.request);
        table
            .release(reservation.token, PagerFaultState::ReplyClaimed)
            .expect("consume fault");
        assert_eq!(
            table.snapshot(reservation.token),
            Err(PagerFaultSlotError::Stale)
        );
    }

    #[test]
    fn reused_slot_rejects_old_fault_token() {
        let table = PagerFaultTable::new();
        let old = table.reserve(request(), endpoint()).expect("first reserve");
        table
            .release(old.token, PagerFaultState::FaultPending)
            .expect("cancel first");
        let current = table
            .reserve(request(), endpoint())
            .expect("second reserve");
        assert_ne!(current.token, old.token);
        assert_eq!(
            table.mark_blocked(old.token),
            Err(PagerFaultSlotError::Stale)
        );
        assert!(table.mark_blocked(current.token).is_ok());
    }

    #[test]
    fn cancellation_wins_over_late_reply_claim() {
        let table = PagerFaultTable::new();
        let reservation = table.reserve(request(), endpoint()).expect("reserve fault");
        table.mark_blocked(reservation.token).expect("block fault");
        table
            .take_next_dispatchable_for_pager(71, endpoint())
            .expect("dispatch to exact pager worker");
        let cancelled = table
            .claim_cancellation(reservation.token, PagerFaultState::DispatchedToPager)
            .expect("claim cancellation");
        assert_eq!(cancelled.state, PagerFaultState::CancelClaimed);
        assert_eq!(
            table.claim_reply_from_pager(reservation.token, 71),
            Err(PagerFaultSlotError::Transition)
        );
        table
            .release(reservation.token, PagerFaultState::CancelClaimed)
            .expect("consume cancellation");
        assert_eq!(
            table.claim_reply_from_pager(reservation.token, 71),
            Err(PagerFaultSlotError::Stale)
        );
    }

    #[test]
    fn malformed_template_never_publishes_authority() {
        let table = PagerFaultTable::new();
        let mut malformed = request();
        malformed.virtual_address = 0x4001;
        assert_eq!(
            table.reserve(malformed, endpoint()),
            Err(PagerFaultSlotError::Malformed)
        );
        let mut no_authority = endpoint();
        no_authority.rights = 0;
        assert_eq!(
            table.reserve(request(), no_authority),
            Err(PagerFaultSlotError::Malformed)
        );
    }

    #[test]
    fn reply_cannot_claim_before_rendezvous_dispatch() {
        let table = PagerFaultTable::new();
        let reservation = table.reserve(request(), endpoint()).expect("reserve fault");
        table.mark_blocked(reservation.token).expect("block fault");
        assert_eq!(
            table.claim_reply_from_pager(reservation.token, 71),
            Err(PagerFaultSlotError::Transition)
        );
    }

    #[test]
    fn dispatch_never_takes_a_slot_before_its_task_has_blocked() {
        let table = PagerFaultTable::new();
        let reservation = table.reserve(request(), endpoint()).expect("reserve fault");
        // Still FaultPending: the faulting task has not yet committed its
        // block, so publishing this request to the pager would let a reply
        // race a task that is still running on its own stack.
        assert!(
            table
                .take_next_dispatchable_for_pager(7, endpoint())
                .is_none()
        );
        table
            .mark_blocked(reservation.token)
            .expect("commit the block");
        let wrong_endpoint = PagerEndpointCapabilityWire {
            generation: endpoint().generation + 1,
            ..endpoint()
        };
        assert!(
            table
                .take_next_dispatchable_for_pager(7, wrong_endpoint)
                .is_none()
        );
        let dispatched = table
            .take_next_dispatchable_for_pager(7, endpoint())
            .expect("a blocked fault is dispatchable");
        assert_eq!(dispatched.token, reservation.token);
        assert_eq!(dispatched.state, PagerFaultState::DispatchedToPager);
        // Exactly one endpoint-authorized pagerd worker may own a request.
        assert!(
            table
                .take_next_dispatchable_for_pager(8, endpoint())
                .is_none()
        );
    }
}
