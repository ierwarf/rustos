//! The 256-slot table behind the objectless register rendezvous.
//!
//! - **Owner:** `kernel-ipc-runtime`. `virtual_rendezvous.rs` owns the one
//!   `static` instance and the `ENDPOINTS` bridge; this file owns every slot
//!   transition, so the transitions run unchanged under the ring-proof model
//!   checkers (`formal/ring-proofs.d/ipc2.tsv`).
//! - **Boundary:** a token is a nonzero 40-bit generation (`bits[24..64]`), an
//!   8-bit slot index (`bits[16..24]`) and zero low 16 bits, which keeps it
//!   disjoint from `REPLIES` handles (low 16 bits are `slot + 1`).
//! - **Lifecycle:** `Idle -> RequestReady -> RequestTaken -> ResponseReady |
//!   ErrorReady -> Idle`. Retirement advances the generation and permanently
//!   retires the slot at generation wrap (`generation == 0`).
//! - **Concurrency:** one `IpcReply` slot lock per slot. The occupancy bitmap is
//!   a hint maintained under that lock (set on reserve, cleared on retire); a
//!   scanner re-validates under the slot lock. No operation holds two slot
//!   locks and none calls out while holding one: the `ENDPOINTS` step of a
//!   cancellation runs between two separate lock sections through the caller's
//!   `settle` closure.
//! - **Failure:** saturation (every slot occupied or retired) returns `None`
//!   from `try_reserve`; stale or foreign tokens fail with the typed error.
//! - **Forbidden:** reissuing a token value, a nonzero low-16-bit token, holding
//!   a slot lock across `settle`, trusting the bitmap without the slot lock.
//! - **Evidence:** `formal/ring-proofs.d/ipc2.tsv` (`ipc2-vr-*`),
//!   `virtual_rendezvous_tests`, `ipc-register-rendezvous/IpcRegisterRendezvous`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use nucleus_core::util::cache_padded::CachePadded;
use nucleus_core::util::lockdep::{LockClass, MAX_TRACKED_CPUS, TrackedSpinLock, current_cpu_index};

use super::{
    CancelledCall, CancelledCallDisposition, EndpointOwner, EndpointWakeSet, FastEndpointReceived,
    FastEndpointResponseTake, FastEndpointRollback, FastReplyCompletion, IpcError,
    KernelReplyHandle, ReplyCompletion, ReplySchedulingContextCustody,
};

/// Maximum payload carried by an objectless register rendezvous slot.
pub const VIRTUAL_MAX_BYTES: usize = rustos_user_abi::syscall::IPC_REGISTER_BYTES;
/// Number of cache-padded virtual rendezvous slots. Must remain <= 256 so the
/// index fits inside bits `[16..24]`.
pub const VIRTUAL_SLOT_COUNT: usize = 256;

const SLOT_SHIFT: u32 = 16;
const GEN_SHIFT: u32 = 24;
const SLOT_INDEX_MASK: u64 = 0xff;
const MAX_VIRTUAL_GENERATION: u64 = u64::MAX >> GEN_SHIFT;
const BITMAP_WORDS: usize = VIRTUAL_SLOT_COUNT / 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VirtualCallState {
    RequestReady,
    RequestTaken,
    ResponseReady,
    ErrorReady,
}

struct VirtualSlotData {
    occupied: bool,
    used: bool,
    generation: u64,
    endpoint_id: u64,
    receiver_owner: Option<EndpointOwner>,
    caller_process_id: u64,
    caller_task_id: u64,
    receiver_task_id: u64,
    receiver_request_capacity: usize,
    caller_response_capacity: usize,
    request_len: u8,
    response_len: u8,
    state: VirtualCallState,
    terminal_error: Option<IpcError>,
    scheduling_context: Option<ReplySchedulingContextCustody>,
    request: [u8; VIRTUAL_MAX_BYTES],
    response: [u8; VIRTUAL_MAX_BYTES],
}

impl VirtualSlotData {
    const fn new() -> Self {
        Self {
            occupied: false,
            used: false,
            generation: 1,
            endpoint_id: 0,
            receiver_owner: None,
            caller_process_id: 0,
            caller_task_id: 0,
            receiver_task_id: 0,
            receiver_request_capacity: 0,
            caller_response_capacity: 0,
            request_len: 0,
            response_len: 0,
            state: VirtualCallState::RequestReady,
            terminal_error: None,
            scheduling_context: None,
            request: [0; VIRTUAL_MAX_BYTES],
            response: [0; VIRTUAL_MAX_BYTES],
        }
    }

    #[inline]
    const fn token(&self, index: usize) -> u64 {
        (self.generation << GEN_SHIFT) | ((index as u64) << SLOT_SHIFT)
    }

    #[inline]
    fn retire_generation(&mut self) {
        self.generation = if self.generation == MAX_VIRTUAL_GENERATION {
            0
        } else {
            self.generation + 1
        };
    }
}

type SlotLock = CachePadded<TrackedSpinLock<VirtualSlotData, { LockClass::IpcReply as u8 }>>;

const fn new_slot() -> SlotLock {
    CachePadded::new(TrackedSpinLock::new(VirtualSlotData::new()))
}

pub struct VirtualTable {
    slots: [SlotLock; VIRTUAL_SLOT_COUNT],
    occupied: [AtomicU64; BITMAP_WORDS],
    hints: [CachePadded<AtomicUsize>; MAX_TRACKED_CPUS],
}

#[inline]
pub const fn is_virtual_reply_token(raw: u64) -> bool {
    raw != 0 && (raw & 0xffff) == 0 && (raw >> GEN_SHIFT) != 0
}

#[inline]
fn decode_token(raw: u64) -> Option<(usize, u64)> {
    if !is_virtual_reply_token(raw) {
        return None;
    }
    let index = ((raw >> SLOT_SHIFT) & SLOT_INDEX_MASK) as usize;
    let generation = raw >> GEN_SHIFT;
    Some((index, generation))
}

#[inline]
fn supports_virtual_fast_call(request_len: usize, response_capacity: usize) -> bool {
    request_len > 0 && request_len <= VIRTUAL_MAX_BYTES && response_capacity <= VIRTUAL_MAX_BYTES
}

impl VirtualTable {
    pub const fn new() -> Self {
        Self {
            slots: [const { new_slot() }; VIRTUAL_SLOT_COUNT],
            occupied: [const { AtomicU64::new(0) }; BITMAP_WORDS],
            hints: [const { CachePadded::new(AtomicUsize::new(0)) }; MAX_TRACKED_CPUS],
        }
    }

    #[inline]
    fn set_occupied_bit(&self, index: usize) {
        let word = index / 64;
        let bit = index % 64;
        // ORDERING: Release pairs with the Acquire bitmap scans of
        // `cancel_calls_for_task`/`fail_endpoints`; the scan still locks the slot.
        self.occupied[word].fetch_or(1_u64 << bit, Ordering::Release);
    }

    #[inline]
    fn clear_occupied_bit(&self, index: usize) {
        let word = index / 64;
        let bit = index % 64;
        // ORDERING: Release, same pairing as `set_occupied_bit`.
        self.occupied[word].fetch_and(!(1_u64 << bit), Ordering::Release);
    }

    /// Frees a finished slot: the generation advances (or the slot retires for
    /// good at wrap) and the bitmap bit clears, both under the slot lock.
    fn reset_retired(&self, slot: &mut VirtualSlotData, index: usize) {
        slot.occupied = false;
        slot.used = false;
        slot.scheduling_context = None;
        slot.terminal_error = None;
        slot.retire_generation();
        self.clear_occupied_bit(index);
    }

    /// Reserves an idle virtual rendezvous slot under `IpcEndpoint -> IpcReply`.
    /// Returns `None` if every virtual slot is occupied or permanently retired,
    /// letting the caller fall back seamlessly to `REPLIES`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_reserve(
        &self,
        endpoint_id: u64,
        receiver_owner: Option<EndpointOwner>,
        caller_process_id: u64,
        caller_task_id: u64,
        receiver_task_id: u64,
        receiver_request_capacity: usize,
        caller_response_capacity: usize,
        request: &[u8],
        scheduling_context: &mut Option<ReplySchedulingContextCustody>,
    ) -> Option<u64> {
        if !supports_virtual_fast_call(request.len(), caller_response_capacity) {
            return None;
        }
        let cpu = current_cpu_index() % MAX_TRACKED_CPUS;
        let hint = self.hints[cpu].load(Ordering::Relaxed) & (VIRTUAL_SLOT_COUNT - 1);
        let start_word = hint / 64;
        let start_bit = hint % 64;

        for word_offset in 0..BITMAP_WORDS {
            let word_idx = (start_word + word_offset) % BITMAP_WORDS;
            let occupied_word = self.occupied[word_idx].load(Ordering::Relaxed);
            let mut free_mask = !occupied_word;
            if word_offset == 0 && start_bit != 0 {
                free_mask = free_mask.rotate_right(start_bit as u32);
            }
            while free_mask != 0 {
                let tz = free_mask.trailing_zeros() as usize;
                let bit = if word_offset == 0 && start_bit != 0 {
                    (start_bit + tz) % 64
                } else {
                    tz
                };
                let idx = word_idx * 64 + bit;
                {
                    let mut slot = self.slots[idx].lock();
                    if !slot.occupied && slot.generation != 0 {
                        slot.occupied = true;
                        slot.used = false;
                        slot.endpoint_id = endpoint_id;
                        slot.receiver_owner = receiver_owner;
                        slot.caller_process_id = caller_process_id;
                        slot.caller_task_id = caller_task_id;
                        slot.receiver_task_id = receiver_task_id;
                        slot.receiver_request_capacity = receiver_request_capacity;
                        slot.caller_response_capacity = caller_response_capacity;
                        slot.request_len = request.len() as u8;
                        slot.response_len = 0;
                        slot.state = VirtualCallState::RequestReady;
                        slot.terminal_error = None;
                        slot.scheduling_context = scheduling_context.take();
                        slot.request[..request.len()].copy_from_slice(request);
                        self.set_occupied_bit(idx);
                        let token = slot.token(idx);
                        self.hints[cpu].store(
                            (idx + 1) & (VIRTUAL_SLOT_COUNT - 1),
                            Ordering::Relaxed,
                        );
                        return Some(token);
                    }
                }
                free_mask &= free_mask - 1;
            }
        }
        None
    }

    pub fn rollback(
        &self,
        endpoint_id: u64,
        reply_id: u64,
        caller_task_id: u64,
        receiver_task_id: u64,
    ) -> Result<(FastEndpointRollback, usize), IpcError> {
        let (idx, expected_gen) = decode_token(reply_id).ok_or(IpcError::InvalidHandle)?;
        let mut slot = self.slots[idx].lock();
        if !slot.occupied || slot.generation != expected_gen {
            return Err(IpcError::InvalidHandle);
        }
        if slot.used
            || slot.endpoint_id != endpoint_id
            || slot.caller_task_id != caller_task_id
            || slot.receiver_task_id != receiver_task_id
            || slot.state != VirtualCallState::RequestReady
        {
            return Err(IpcError::PermissionDenied);
        }
        let capacity = slot.receiver_request_capacity;
        let scheduling_context = slot.scheduling_context.take();
        self.reset_retired(&mut slot, idx);
        Ok((
            FastEndpointRollback {
                request_spill: None,
                receiver_task_id,
                scheduling_context,
            },
            capacity,
        ))
    }

    pub fn take_request<const N: usize>(
        &self,
        reply_id: u64,
        endpoint_id: u64,
        receiver_task_id: u64,
        request_capacity: usize,
    ) -> Result<Option<FastEndpointReceived<N>>, IpcError> {
        let (idx, expected_gen) = decode_token(reply_id).ok_or(IpcError::PermissionDenied)?;
        let mut slot = self.slots[idx].lock();
        if !slot.occupied
            || slot.generation != expected_gen
            || slot.endpoint_id != endpoint_id
            || slot.state != VirtualCallState::RequestReady
        {
            return Err(IpcError::InvalidHandle);
        }
        if slot.receiver_task_id != receiver_task_id {
            return Ok(None);
        }
        let req_len = usize::from(slot.request_len);
        if req_len > request_capacity || req_len > N {
            return Err(IpcError::BufferTooSmall);
        }
        let mut request = [0; N];
        request[..req_len].copy_from_slice(&slot.request[..req_len]);
        slot.state = VirtualCallState::RequestTaken;
        Ok(Some(FastEndpointReceived {
            reply: KernelReplyHandle::from_raw(reply_id),
            caller_process_id: slot.caller_process_id,
            caller_task_id: slot.caller_task_id,
            request_len: req_len,
            request,
            spill: None,
        }))
    }

    pub fn complete_reply(
        &self,
        reply_id: u64,
        receiver_task_id: u64,
        response: &[u8],
    ) -> Result<FastReplyCompletion, IpcError> {
        let (idx, expected_gen) = decode_token(reply_id).ok_or(IpcError::InvalidHandle)?;
        let mut slot = self.slots[idx].lock();
        if !slot.occupied || slot.generation != expected_gen {
            return Err(IpcError::InvalidHandle);
        }
        if slot.used {
            return Err(IpcError::InvalidArgument);
        }
        if slot.receiver_task_id != receiver_task_id || slot.state != VirtualCallState::RequestTaken
        {
            return Err(IpcError::PermissionDenied);
        }
        let terminal_error =
            (response.len() > slot.caller_response_capacity).then_some(IpcError::BufferTooSmall);
        if let Some(error) = terminal_error {
            slot.response_len = 0;
            slot.terminal_error = Some(error);
            slot.state = VirtualCallState::ErrorReady;
        } else {
            slot.response[..response.len()].copy_from_slice(response);
            slot.response_len = response.len() as u8;
            slot.state = VirtualCallState::ResponseReady;
        }
        slot.used = true;
        Ok(FastReplyCompletion {
            completion: ReplyCompletion {
                caller_task_id: slot.caller_task_id,
                scheduling_context: slot.scheduling_context.take(),
            },
            terminal_error,
        })
    }

    pub fn take_response<const N: usize>(
        &self,
        reply_id: u64,
        caller_task_id: u64,
    ) -> Result<FastEndpointResponseTake<N>, IpcError> {
        let (idx, expected_gen) = decode_token(reply_id).ok_or(IpcError::InvalidHandle)?;
        let mut slot = self.slots[idx].lock();
        if !slot.occupied || slot.generation != expected_gen {
            return Err(IpcError::InvalidHandle);
        }
        if slot.caller_task_id != caller_task_id {
            return Err(IpcError::PermissionDenied);
        }
        if slot.state == VirtualCallState::ErrorReady {
            let error = slot.terminal_error;
            return match error {
                Some(err) => {
                    self.reset_retired(&mut slot, idx);
                    Ok(FastEndpointResponseTake::Error(err))
                }
                None => Err(IpcError::InvalidHandle),
            };
        }
        if slot.state != VirtualCallState::ResponseReady {
            return Ok(FastEndpointResponseTake::Pending);
        }
        let len = usize::from(slot.response_len);
        if len > N {
            self.reset_retired(&mut slot, idx);
            return Err(IpcError::BufferTooSmall);
        }
        let mut response = [0; N];
        response[..len].copy_from_slice(&slot.response[..len]);
        self.reset_retired(&mut slot, idx);
        Ok(FastEndpointResponseTake::Response {
            response_len: len,
            response,
        })
    }

    pub fn fast_request_owned_by_receiver(&self, reply_id: u64, caller_task_id: u64) -> bool {
        let Some((idx, expected_gen)) = decode_token(reply_id) else {
            return false;
        };
        let slot = self.slots[idx].lock();
        slot.occupied
            && slot.generation == expected_gen
            && slot.caller_task_id == caller_task_id
            && slot.state != VirtualCallState::RequestReady
    }

    pub fn received_request_retains_custody(&self, reply_id: u64, caller_task_id: u64) -> bool {
        let Some((idx, expected_gen)) = decode_token(reply_id) else {
            return false;
        };
        let slot = self.slots[idx].lock();
        slot.occupied
            && slot.generation == expected_gen
            && slot.caller_task_id == caller_task_id
            && slot.state != VirtualCallState::RequestReady
            && !slot.used
            && slot
                .scheduling_context
                .is_some_and(|held| held.caller_task_id() == caller_task_id)
    }

    /// Confirms that a virtual rendezvous token already crossed its terminal
    /// reply transition (or retired) so a late caller-side bind cannot strand
    /// a `DONATION_LEDGER` entry.
    pub fn reply_custody_returned(&self, reply_id: u64, caller_task_id: u64) -> bool {
        let Some((idx, expected_gen)) = decode_token(reply_id) else {
            return false;
        };
        let slot = self.slots[idx].lock();
        !slot.occupied
            || slot.generation != expected_gen
            || (slot.caller_task_id == caller_task_id
                && slot.used
                && slot.scheduling_context.is_none())
    }

    pub fn endpoint_receiver_process_for_reply(&self, reply_id: u64) -> Option<u64> {
        let (idx, expected_gen) = decode_token(reply_id)?;
        let slot = self.slots[idx].lock();
        if !slot.occupied || slot.generation != expected_gen {
            return None;
        }
        match slot.receiver_owner {
            Some(EndpointOwner::Process(process_id)) => Some(process_id),
            Some(EndpointOwner::Task(_)) | None => None,
            Some(EndpointOwner::KernelNotify { .. }) => None,
        }
    }

    pub fn reply_diagnostic(&self, reply_id: u64) -> Option<(u64, u64, u64)> {
        let (idx, expected_gen) = decode_token(reply_id)?;
        let slot = self.slots[idx].lock();
        if !slot.occupied || slot.generation != expected_gen {
            return None;
        }
        let receiver = match slot.receiver_owner {
            Some(EndpointOwner::Process(id)) => id,
            Some(EndpointOwner::Task(id)) => id | (1 << 63),
            Some(EndpointOwner::KernelNotify { process_id }) => process_id | (1 << 62),
            None => 0,
        };
        let state_bits = match slot.state {
            VirtualCallState::RequestReady => 1 << 0,
            VirtualCallState::RequestTaken => 1 << 5,
            VirtualCallState::ResponseReady => (1 << 2) | (1 << 6),
            VirtualCallState::ErrorReady => (1 << 2) | (1 << 7),
        };
        let bits = (u64::from(slot.used) << 1) | (1 << 4) | state_bits;
        Some((slot.endpoint_id, receiver, bits))
    }

    #[cfg(test)]
    pub fn has_scheduling_context(&self, reply_id: u64) -> Result<bool, IpcError> {
        let (idx, expected_gen) = decode_token(reply_id).ok_or(IpcError::InvalidHandle)?;
        let slot = self.slots[idx].lock();
        if !slot.occupied || slot.generation != expected_gen {
            return Err(IpcError::InvalidHandle);
        }
        Ok(slot.scheduling_context.is_some())
    }

    /// Cancels the caller's virtual call. `settle(endpoint_id, reply_id)` runs
    /// between the two slot-lock sections (it takes `ENDPOINTS`) and reports
    /// whether it reclaimed the queued request from the endpoint.
    pub fn cancel_call(
        &self,
        reply_id: u64,
        caller_task_id: u64,
        settle: impl FnOnce(u64, u64) -> bool,
    ) -> Result<CancelledCall, IpcError> {
        let (idx, expected_gen) = decode_token(reply_id).ok_or(IpcError::InvalidHandle)?;
        let (endpoint_id, request_was_published) = {
            let slot = self.slots[idx].lock();
            if !slot.occupied || slot.generation != expected_gen {
                return Err(IpcError::InvalidHandle);
            }
            if slot.caller_task_id != caller_task_id {
                return Err(IpcError::InvalidArgument);
            }
            (
                slot.endpoint_id,
                slot.state == VirtualCallState::RequestReady,
            )
        };
        let was_queued = settle(endpoint_id, reply_id) && request_was_published;
        let mut slot = self.slots[idx].lock();
        if !slot.occupied || slot.generation != expected_gen {
            return Err(IpcError::InvalidHandle);
        }
        let scheduling_context = slot.scheduling_context.take();
        self.reset_retired(&mut slot, idx);
        Ok(CancelledCall {
            transfers: Vec::new(),
            disposition: if was_queued {
                CancelledCallDisposition::Queued
            } else {
                CancelledCallDisposition::InFlight
            },
            scheduling_context,
        })
    }

    pub fn cancel_calls_for_task(
        &self,
        task_id: u64,
        release_scheduling_context: &mut impl FnMut(KernelReplyHandle, ReplySchedulingContextCustody),
        settle: &mut impl FnMut(u64, u64) -> bool,
    ) -> usize {
        let mut cancelled = 0usize;
        for word_idx in 0..BITMAP_WORDS {
            // ORDERING: Acquire pairs with the Release bit updates; every
            // candidate is re-validated under its slot lock below.
            let mut word = self.occupied[word_idx].load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let idx = word_idx * 64 + bit;
                word &= word - 1;
                let candidate_reply = {
                    let slot = self.slots[idx].lock();
                    if slot.occupied && slot.caller_task_id == task_id {
                        Some(slot.token(idx))
                    } else {
                        None
                    }
                };
                let Some(reply_id) = candidate_reply else {
                    continue;
                };
                match self.cancel_call(reply_id, task_id, &mut *settle) {
                    Ok(call) => {
                        if let Some(custody) = call.scheduling_context {
                            release_scheduling_context(
                                KernelReplyHandle::from_raw(reply_id),
                                custody,
                            );
                        }
                        cancelled += 1;
                    }
                    Err(IpcError::InvalidHandle) => continue,
                    Err(error) => panic!(
                        "published task-owned virtual call cancellation failed task={task_id} reply={reply_id} error={error:?}"
                    ),
                }
            }
        }
        cancelled
    }

    pub fn occupied_count_estimate(&self) -> usize {
        self.occupied
            .iter()
            .map(|w| w.load(Ordering::Relaxed).count_ones() as usize)
            .sum()
    }

    pub fn fail_endpoints(
        &self,
        owned_contains: &impl Fn(u64) -> bool,
        err: IpcError,
        wake_set: &mut EndpointWakeSet,
    ) {
        for word_idx in 0..BITMAP_WORDS {
            // ORDERING: Acquire pairs with the Release bit updates; every
            // candidate is re-validated under its slot lock below.
            let mut word = self.occupied[word_idx].load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let idx = word_idx * 64 + bit;
                word &= word - 1;
                let mut slot = self.slots[idx].lock();
                if !slot.occupied || slot.used || !owned_contains(slot.endpoint_id) {
                    continue;
                }
                slot.state = VirtualCallState::ErrorReady;
                slot.terminal_error = Some(err);
                slot.used = true;
                wake_set.push_caller(slot.caller_task_id);
                if let Some(custody) = slot.scheduling_context.take() {
                    wake_set.push_scheduling_context(
                        KernelReplyHandle::from_raw(slot.token(idx)),
                        custody,
                    );
                }
            }
        }
    }

    #[cfg(test)]
    pub fn clear_all(&self) {
        for (idx, lock) in self.slots.iter().enumerate() {
            let mut slot = lock.lock();
            slot.occupied = false;
            slot.used = false;
            slot.generation = 1;
            slot.endpoint_id = 0;
            slot.receiver_owner = None;
            slot.caller_process_id = 0;
            slot.caller_task_id = 0;
            slot.receiver_task_id = 0;
            slot.receiver_request_capacity = 0;
            slot.caller_response_capacity = 0;
            slot.request_len = 0;
            slot.response_len = 0;
            slot.state = VirtualCallState::RequestReady;
            slot.terminal_error = None;
            slot.scheduling_context = None;
            self.clear_occupied_bit(idx);
        }
    }
}
