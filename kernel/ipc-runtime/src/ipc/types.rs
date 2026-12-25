//! Public IPC handle/identity/payload types, fast-call frame structures, and
//! scheduling-context custody tokens.
//!
//! - **Owner:** `kernel-ipc-runtime::ipc` owns object handle decoding, wire
//!   transfer ticket validation, and bounded inline/pooled/heap payload types.
//! - **Boundary:** Raw handle integers and transfer tickets are untrusted wire
//!   tuples; Rust enums, pointers, and internal descriptors never cross into
//!   Ring3.
//! - **Lifecycle:** `KernelEndpointHandle` and `KernelReplyHandle` carry
//!   generational slab identities; liveness is revalidated on every operation.
//! - **Concurrency:** Value types and `MaybeUninit` inline buffers; callers
//!   initialize prefixes only via `write_uninit_bytes` before reading via
//!   `copy_uninit_prefix`.
//! - **Failure:** Out-of-range identities, zero nonces, invalid owners, or
//!   untransferable rights fail closed returning `None` or `IpcError`.
//! - **Forbidden:** No pointer-bearing wire record, no PID-only owner identity,
//!   and no silent truncation of payloads.
//! - **Evidence:** `ipc-call`, `ipc-handle-transfer`, and
//!   `endpoint_and_reply_handles_decode_only_in_range_generational_identities`.

use alloc::vec::Vec;

use kernel_object::api::{
    handle::{HandleRights, HandleToken},
    identity::{ObjectIdentity, ObjectKind, ObjectOwner},
};

use super::payload_pool::PooledPayload;
use super::{
    MAX_ENDPOINT_OBJECTS, MAX_REPLY_OBJECTS, payload_pool, slab,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelSharedRegionHandle {
    raw: u64,
}

impl KernelSharedRegionHandle {
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }

    pub const fn raw(&self) -> u64 {
        self.raw
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelEndpointHandle {
    raw: u64,
}

impl KernelEndpointHandle {
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }

    pub fn from_identity(slot: u64, generation: u64) -> Option<Self> {
        let index = usize::try_from(slot.checked_sub(1)?).ok()?;
        if index >= MAX_ENDPOINT_OBJECTS || generation == 0 || generation > (u64::MAX >> 16) {
            return None;
        }
        let handle = Self {
            raw: (generation << 16) | slot,
        };
        let identity = handle.identity()?;
        (identity.slot() == slot && identity.generation() == generation).then_some(handle)
    }

    pub const fn raw(&self) -> u64 {
        self.raw
    }

    pub fn identity(&self) -> Option<ObjectIdentity> {
        let (slot, generation) = slab::identity_components::<MAX_ENDPOINT_OBJECTS>(self.raw)?;
        ObjectIdentity::new(ObjectOwner::Ipc, ObjectKind::Endpoint, slot, generation)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KernelReplyHandle {
    raw: u64,
}

impl KernelReplyHandle {
    pub const fn from_raw(raw: u64) -> Self {
        Self { raw }
    }

    pub const fn raw(&self) -> u64 {
        self.raw
    }

    pub fn identity(&self) -> Option<ObjectIdentity> {
        let (slot, generation) = slab::identity_components::<MAX_REPLY_OBJECTS>(self.raw)?;
        ObjectIdentity::new(ObjectOwner::Ipc, ObjectKind::Reply, slot, generation)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelTransferredHandle {
    transfer_id: u64,
    token: HandleToken,
    rights: HandleRights,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelTransferTicket {
    identity: ObjectIdentity,
    nonce: u64,
}

impl KernelTransferTicket {
    pub const fn new(transfer_id: u64, nonce: u64, batch_generation: u64) -> Option<Self> {
        let Some(identity) = ObjectIdentity::new(
            ObjectOwner::Ipc,
            ObjectKind::Transfer,
            transfer_id,
            batch_generation,
        ) else {
            return None;
        };
        if nonce == 0 {
            return None;
        }
        Some(Self { identity, nonce })
    }

    pub const fn transfer_id(self) -> u64 {
        self.identity.slot()
    }

    pub const fn nonce(self) -> u64 {
        self.nonce
    }

    pub const fn batch_generation(self) -> u64 {
        self.identity.generation()
    }

    pub const fn identity(self) -> ObjectIdentity {
        self.identity
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pub pid: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceIdentity {
    pub service_id: u64,
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelIdentity {
    pub channel_id: u64,
    pub generation: u64,
    pub receiver_side: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransferContext {
    pub source: ProcessIdentity,
    pub service: ServiceIdentity,
    pub channel: ChannelIdentity,
    pub stream_start: u64,
    pub stream_end: u64,
    pub intended_receiver: Option<ProcessIdentity>,
    pub receiver_open_description: u64,
}

pub type EndpointReceived = (KernelReplyHandle, Vec<u8>, Vec<KernelTransferredHandle>);
pub const IPC_QUEUED_INLINE_BYTES: usize = 16;

/// Compact payload carrier (`size_of == 24`, identical to `Vec<u8>`).
pub enum EndpointPayload {
    Inline {
        len: u8,
        bytes: [u8; IPC_QUEUED_INLINE_BYTES],
    },
    Pooled(PooledPayload),
    Heap(Vec<u8>),
}

const _: () = assert!(core::mem::size_of::<EndpointPayload>() <= 32);

impl Default for EndpointPayload {
    fn default() -> Self {
        Self::Inline {
            len: 0,
            bytes: [0; IPC_QUEUED_INLINE_BYTES],
        }
    }
}

impl Clone for EndpointPayload {
    fn clone(&self) -> Self {
        Self::try_from_slice(self.as_slice()).unwrap_or_else(|_| Self::Heap(self.as_slice().to_vec()))
    }
}

impl PartialEq for EndpointPayload {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for EndpointPayload {}

impl core::fmt::Debug for EndpointPayload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("EndpointPayload")
            .field(&self.as_slice())
            .finish()
    }
}

impl EndpointPayload {
    #[inline]
    pub const fn empty() -> Self {
        Self::Inline {
            len: 0,
            bytes: [0; IPC_QUEUED_INLINE_BYTES],
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => usize::from(*len),
            Self::Pooled(pooled) => pooled.len(),
            Self::Heap(vec) => vec.len(),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Self::Pooled(pooled) => pooled.as_slice(),
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    #[inline]
    pub fn from_inline(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > IPC_QUEUED_INLINE_BYTES {
            return None;
        }
        let mut buf = [0_u8; IPC_QUEUED_INLINE_BYTES];
        if !bytes.is_empty() {
            buf[..bytes.len()].copy_from_slice(bytes);
        }
        Some(Self::Inline {
            len: bytes.len() as u8,
            bytes: buf,
        })
    }

    #[inline]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        if bytes.is_empty() {
            Self::empty()
        } else {
            Self::Heap(bytes)
        }
    }

    #[inline]
    pub fn from_pooled(pooled: PooledPayload) -> Self {
        Self::Pooled(pooled)
    }

    pub fn try_from_slice(bytes: &[u8]) -> Result<Self, IpcError> {
        if let Some(inline) = Self::from_inline(bytes) {
            return Ok(inline);
        }
        if bytes.len() <= payload_pool::MAX_POOLED_BYTES {
            return PooledPayload::try_from_slice(bytes).map(Self::Pooled);
        }
        copy_endpoint_bytes(bytes).map(Self::Heap)
    }

    pub fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Inline { len, bytes } => {
                let len = usize::from(len);
                if len == 0 {
                    Vec::new()
                } else {
                    bytes[..len].to_vec()
                }
            }
            Self::Pooled(pooled) => pooled.into_vec(),
            Self::Heap(vec) => vec,
        }
    }
}

impl core::ops::Deref for EndpointPayload {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for EndpointPayload {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

pub(super) fn copy_endpoint_bytes(bytes: &[u8]) -> Result<Vec<u8>, IpcError> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len())
        .map_err(|_| IpcError::NoMemory)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

pub type EndpointReceivedWithSender = (
    KernelReplyHandle,
    Vec<u8>,
    Vec<KernelTransferredHandle>,
    u64,
);
pub type EndpointReceivedPayloadWithSender = (
    KernelReplyHandle,
    EndpointPayload,
    Vec<KernelTransferredHandle>,
    u64,
);
pub type EndpointResponseWithHandles = (Vec<u8>, Vec<KernelTransferredHandle>);

#[derive(Debug)]
pub struct EnqueuedCall {
    pub reply: KernelReplyHandle,
    pub receiver_to_wake: Option<super::ReceiverReservation>,
    pub receiver_owner_process: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointPayloadTake {
    Pending,
    Response((EndpointPayload, Vec<KernelTransferredHandle>)),
    Error {
        error: IpcError,
        discarded_request_handles: Vec<KernelTransferredHandle>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EndpointResponseTake {
    Pending,
    Response(EndpointResponseWithHandles),
    Error {
        error: IpcError,
        discarded_request_handles: Vec<KernelTransferredHandle>,
    },
}

impl KernelTransferredHandle {
    pub const fn new(transfer_id: u64, token: HandleToken, rights: HandleRights) -> Self {
        Self {
            transfer_id,
            token,
            rights,
        }
    }

    pub const fn transfer_id(self) -> u64 {
        self.transfer_id
    }

    pub const fn token(self) -> HandleToken {
        self.token
    }

    pub const fn rights(self) -> HandleRights {
        self.rights
    }

    pub const fn attenuate(self, rights: HandleRights) -> Option<Self> {
        if !self.rights.can_attenuate_to(rights) {
            return None;
        }
        Some(Self { rights, ..self })
    }

    pub const fn is_transferable(self) -> bool {
        self.transfer_id != 0 && self.rights.allows_transfer()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpcError {
    InvalidHandle,
    PermissionDenied,
    PeerClosed,
    BufferTooSmall,
    InvalidArgument,
    NoMemory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplySchedulingContextCustody {
    identity: ObjectIdentity,
    context_owner_task_id: u64,
    caller_task_id: u64,
}

impl ReplySchedulingContextCustody {
    pub fn new(identity: ObjectIdentity, caller_task_id: u64) -> Option<Self> {
        Self::new_with_owner(identity, caller_task_id, caller_task_id)
    }

    pub fn new_with_owner(
        identity: ObjectIdentity,
        context_owner_task_id: u64,
        caller_task_id: u64,
    ) -> Option<Self> {
        if identity.owner() != ObjectOwner::Ps
            || identity.kind() != ObjectKind::SchedulingContext
            || context_owner_task_id == 0
            || caller_task_id == 0
        {
            return None;
        }
        Some(Self {
            identity,
            context_owner_task_id,
            caller_task_id,
        })
    }

    pub const fn identity(self) -> ObjectIdentity {
        self.identity
    }

    pub const fn donor_task_id(self) -> u64 {
        self.caller_task_id
    }

    pub const fn context_owner_task_id(self) -> u64 {
        self.context_owner_task_id
    }

    pub const fn caller_task_id(self) -> u64 {
        self.caller_task_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplyCompletion {
    pub caller_task_id: u64,
    pub scheduling_context: Option<ReplySchedulingContextCustody>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplySchedulingContextReturn {
    pub reply: KernelReplyHandle,
    pub custody: ReplySchedulingContextCustody,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EndpointWakeSet {
    pub(super) callers: Vec<u64>,
    pub(super) receivers: Vec<u64>,
    pub(super) scheduling_contexts: Vec<ReplySchedulingContextReturn>,
}

impl EndpointWakeSet {
    pub(super) fn reserve_for_endpoint_teardown(&mut self, reply_bound: usize) {
        let bound = reply_bound.min(MAX_REPLY_OBJECTS);
        if bound != 0 {
            self.callers.reserve(bound);
            self.scheduling_contexts.reserve(bound);
        }
    }

    pub(super) fn push_caller(&mut self, task_id: u64) {
        if !self.callers.contains(&task_id) {
            self.callers.push(task_id);
        }
    }

    pub(super) fn push_receiver(&mut self, task_id: u64) {
        if !self.receivers.contains(&task_id) {
            self.receivers.push(task_id);
        }
    }

    pub(super) fn push_scheduling_context(
        &mut self,
        reply: KernelReplyHandle,
        custody: ReplySchedulingContextCustody,
    ) {
        self.scheduling_contexts
            .push(ReplySchedulingContextReturn { reply, custody });
    }

    pub fn callers(&self) -> &[u64] {
        &self.callers
    }

    pub fn receivers(&self) -> &[u64] {
        &self.receivers
    }

    pub fn scheduling_contexts(&self) -> impl Iterator<Item = ReplySchedulingContextReturn> + '_ {
        self.scheduling_contexts.iter().copied()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointOwner {
    Task(u64),
    Process(u64),
    KernelNotify { process_id: u64 },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EndpointEnqueueBindingFault {
    EndpointId,
    ReplyId,
}

pub const IPC_FAST_INLINE_BYTES: usize = 256;
pub const IPC_FAST_MAX_BYTES: usize = rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FastCallState {
    RequestReady,
    RequestTaken,
    ResponseReady,
    ErrorReady,
}

#[derive(Clone)]
pub(super) struct FastCallFrame {
    pub(super) endpoint_id: u64,
    pub(super) caller_process_id: u64,
    pub(super) caller_task_id: u64,
    pub(super) receiver_task_id: u64,
    pub(super) receiver_request_capacity: usize,
    pub(super) caller_response_capacity: usize,
    pub(super) request_len: usize,
    pub(super) response_len: usize,
    pub(super) state: FastCallState,
    pub(super) terminal_error: Option<IpcError>,
    pub(super) request: [core::mem::MaybeUninit<u8>; IPC_FAST_INLINE_BYTES],
    pub(super) response: [core::mem::MaybeUninit<u8>; IPC_FAST_INLINE_BYTES],
    pub(super) spill: Option<EndpointPayload>,
    pub(super) prepared_reply_handles: Option<Vec<KernelTransferredHandle>>,
}

#[inline]
pub(super) fn write_uninit_bytes(dst: &mut [core::mem::MaybeUninit<u8>], src: &[u8]) {
    assert!(src.len() <= dst.len());
    // SAFETY: `src` and `dst` are valid for `src.len()` non-overlapping bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr().cast::<u8>(), src.len());
    }
}

#[inline]
pub(super) fn copy_uninit_prefix(src: &[core::mem::MaybeUninit<u8>], len: usize, dst: &mut [u8]) {
    assert!(len <= src.len() && len <= dst.len());
    // SAFETY: callers maintain that `src[..len]` was initialized by `write_uninit_bytes`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr().cast::<u8>(), dst.as_mut_ptr(), len);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastEndpointReceived<const N: usize = IPC_FAST_INLINE_BYTES> {
    pub reply: KernelReplyHandle,
    pub caller_process_id: u64,
    pub caller_task_id: u64,
    pub request_len: usize,
    pub request: [u8; N],
    pub spill: Option<EndpointPayload>,
}

impl<const N: usize> FastEndpointReceived<N> {
    pub fn bytes(&self) -> &[u8] {
        match &self.spill {
            Some(spill) => spill,
            None => &self.request[..self.request_len],
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct FastEndpointRollback {
    pub request_spill: Option<EndpointPayload>,
    pub receiver_task_id: u64,
    pub scheduling_context: Option<ReplySchedulingContextCustody>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastReplyCompletion {
    pub completion: ReplyCompletion,
    pub terminal_error: Option<IpcError>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastEndpointResponseTake<const N: usize = IPC_FAST_INLINE_BYTES> {
    Pending,
    Response {
        response_len: usize,
        response: [u8; N],
    },
    Spilled(EndpointPayload),
    Error(IpcError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastEndpointResponseWithHandlesTake {
    Pending,
    Error {
        error: IpcError,
        handles: Vec<KernelTransferredHandle>,
    },
    Response {
        response_len: usize,
        response: [u8; IPC_FAST_INLINE_BYTES],
        spill: Option<EndpointPayload>,
        handles: Vec<KernelTransferredHandle>,
    },
}

pub(super) enum EndpointResponse {
    Data {
        bytes: EndpointPayload,
        attached_handles: Vec<KernelTransferredHandle>,
        prepared_handles: Option<Vec<KernelTransferredHandle>>,
    },
    Error(IpcError),
}

#[derive(Debug, Eq, PartialEq)]
pub struct PreparedReplyHandleBindError {
    pub error: IpcError,
    pub handles: Vec<KernelTransferredHandle>,
}

/// Borrowed bytes need a snapshot before locking. A moving payload is an
/// existing snapshot; only a committed spill may empty it.
pub enum FastBytes<'a> {
    Borrowed(&'a [u8]),
    Moving(&'a mut EndpointPayload),
}

impl FastBytes<'_> {
    pub(super) fn prepare_borrowed_spill(&self) -> Result<Option<EndpointPayload>, IpcError> {
        match self {
            Self::Borrowed(bytes) if bytes.len() > IPC_FAST_INLINE_BYTES => {
                EndpointPayload::try_from_slice(bytes).map(Some)
            }
            _ => Ok(None),
        }
    }

    pub(super) fn take_spill(
        &mut self,
        prepared: &mut Option<EndpointPayload>,
    ) -> Option<EndpointPayload> {
        match self {
            Self::Moving(bytes) if bytes.len() > IPC_FAST_INLINE_BYTES => {
                Some(core::mem::take(*bytes))
            }
            _ => prepared.take(),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Moving(bytes) => bytes.as_slice(),
        }
    }
}
