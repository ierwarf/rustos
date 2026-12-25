// Items the lane_ipc2 sources reach through `super::`. Included once per variant.
//
// `tool` is `core`, `loom` or `shuttle`. The lock, cache padding and CPU model
// are those of lane_ipc's shim (a spin lock built from the tool's atomics, one
// modelled CPU). The `ipc` value types below are the minimal shapes the
// virtual rendezvous table moves; `mirror` rows in ipc2.tsv pin the real ones.

pub enum LockClass {
    IpcReply = 1,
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
pub enum EndpointOwner {
    Task(u64),
    Process(u64),
    KernelNotify { process_id: u64 },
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplySchedulingContextCustody {
    caller_task_id: u64,
}

impl ReplySchedulingContextCustody {
    pub fn for_test(caller_task_id: u64) -> Self {
        Self { caller_task_id }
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

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EndpointWakeSet {
    pub callers: alloc::vec::Vec<u64>,
    pub contexts: alloc::vec::Vec<(KernelReplyHandle, ReplySchedulingContextCustody)>,
}

impl EndpointWakeSet {
    pub fn push_caller(&mut self, task_id: u64) {
        self.callers.push(task_id);
    }
    pub fn push_scheduling_context(
        &mut self,
        reply: KernelReplyHandle,
        custody: ReplySchedulingContextCustody,
    ) {
        self.contexts.push((reply, custody));
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FastEndpointReceived<const N: usize = 16> {
    pub reply: KernelReplyHandle,
    pub caller_process_id: u64,
    pub caller_task_id: u64,
    pub request_len: usize,
    pub request: [u8; N],
    pub spill: Option<alloc::vec::Vec<u8>>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FastEndpointRollback {
    // Virtual slots are inline-only; this is always None.
    pub request_spill: Option<alloc::vec::Vec<u8>>,
    pub receiver_task_id: u64,
    pub scheduling_context: Option<ReplySchedulingContextCustody>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastReplyCompletion {
    pub completion: ReplyCompletion,
    pub terminal_error: Option<IpcError>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FastEndpointResponseTake<const N: usize = 16> {
    Pending,
    Response { response_len: usize, response: [u8; N] },
    Spilled(alloc::vec::Vec<u8>),
    Error(IpcError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelledCallDisposition {
    Queued,
    InFlight,
}

#[derive(Debug)]
pub struct CancelledCall {
    pub transfers: alloc::vec::Vec<u64>,
    pub disposition: CancelledCallDisposition,
    pub scheduling_context: Option<ReplySchedulingContextCustody>,
}

pub const MAX_TRACKED_CPUS: usize = 2;

/// Every modelled CPU is CPU 0: all inserters share one placement cursor, the
/// most contended arrangement of the per-CPU hint.
pub fn current_cpu_index() -> usize {
    0
}

#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(T);

impl<T> CachePadded<T> {
    pub const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

pub struct TrackedSpinLock<T, const CLASS: u8> {
    locked: tool::sync::atomic::AtomicBool,
    value: core::cell::UnsafeCell<T>,
}

// SAFETY: `value` is only reached through a guard that holds `locked`.
unsafe impl<T: Send, const CLASS: u8> Sync for TrackedSpinLock<T, CLASS> {}
// SAFETY: moving the lock moves its value.
unsafe impl<T: Send, const CLASS: u8> Send for TrackedSpinLock<T, CLASS> {}

pub struct TrackedSpinGuard<'a, T, const CLASS: u8> {
    lock: &'a TrackedSpinLock<T, CLASS>,
}

impl<T, const CLASS: u8> TrackedSpinLock<T, CLASS> {
    pub fn new(value: T) -> Self {
        Self {
            locked: tool::sync::atomic::AtomicBool::new(false),
            value: core::cell::UnsafeCell::new(value),
        }
    }

    pub fn lock(&self) -> TrackedSpinGuard<'_, T, CLASS> {
        // A failed compare-exchange is a read; a failed `swap` would be a store
        // per spin and overflow loom's per-atomic history.
        while self
            .locked
            .compare_exchange(
                false,
                true,
                tool::sync::atomic::Ordering::Acquire,
                tool::sync::atomic::Ordering::Relaxed,
            )
            .is_err()
        {
            tool::hint::spin_loop();
        }
        TrackedSpinGuard { lock: self }
    }
}

impl<T, const CLASS: u8> core::ops::Deref for TrackedSpinGuard<'_, T, CLASS> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard holds the lock.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T, const CLASS: u8> core::ops::DerefMut for TrackedSpinGuard<'_, T, CLASS> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard holds the lock exclusively.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T, const CLASS: u8> Drop for TrackedSpinGuard<'_, T, CLASS> {
    fn drop(&mut self) {
        self.lock.locked.store(false, tool::sync::atomic::Ordering::Release);
    }
}
