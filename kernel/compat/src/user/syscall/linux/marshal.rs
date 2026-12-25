//! Common Linux syscall marshaling, user-copy, capability-gate, and service RPC helpers.
//!
//! - **Owner:** `kernel-compat` owns the syscall-frame ABI, user-pointer
//!   copyin/copyout error mapping, capability admission checks, and fixed-wire
//!   envelope decoding for Ring3 service brokers.
//! - **Boundary:** Every user pointer, length, and Ring3 service reply slice is
//!   untrusted until validated against exact size and alignment invariants.
//! - **Lifecycle:** Stateless per-call helpers; capability gates run before
//!   user-struct reads, and user buffers are validated before irreversible side
//!   effects or reply copyout.
//! - **Concurrency:** Helpers perform no internal locking and never hold a
//!   process-state guard across user copies or service IPC.
//! - **Failure:** Distinguishes buffer-pointer errno (`user_pointer_error_to_linux_errno`,
//!   returning `EFAULT`) from address-space mapping errno
//!   (`address_space_error_to_linux_errno`, returning `EINVAL` for range errors).
//! - **Forbidden:** Silently substituting `EINVAL` for `EFAULT` on buffer
//!   pointers, bypassing capability checks, or trusting unvalidated payload lengths.
//! - **Evidence:** Unit tests in `marshal::tests` and `kernel-compat` ABI tests.

use core::mem::size_of;
use core::slice;

use rustos_user_abi::syscall::{
    DevmgrdDeviceIoctlRequest, InputdIpcRequest, NETD_IPC_PAYLOAD_CAPACITY,
    NETD_IPC_REQUEST_HEADER_SIZE, NetdIpcRequest, ServiceCapability, DEVMGRD_IPC_ABI_VERSION,
    INPUTD_IPC_ABI_VERSION, NETD_IPC_ABI_VERSION,
};
use rustos_user_abi::wire::UserWire;

use super::*;

pub(super) type LinuxResult<T = u64> = Result<T, i64>;

/// Converts a `Result<u64, i64>` Linux syscall outcome into the raw register return value.
#[inline]
pub(super) fn linux_result(result: LinuxResult<u64>) -> u64 {
    match result {
        Ok(value) => value,
        Err(errno) => linux_errno(errno),
    }
}

/// Converts a `Result<(), i64>` Linux syscall outcome into `0` or a negative errno.
#[inline]
pub(super) fn linux_unit_result(result: LinuxResult<()>) -> u64 {
    match result {
        Ok(()) => 0,
        Err(errno) => linux_errno(errno),
    }
}

// ---------------------------------------------------------------------------
// User-memory helpers: buffer-pointer (`EFAULT`) vs address-space (`EINVAL`)
// ---------------------------------------------------------------------------

#[inline]
pub(super) fn read_user_struct<T: Copy + Default>(ptr: u64) -> LinuxResult<T> {
    usermem::read_current_user_struct::<T>(ptr).map_err(user_pointer_error_to_linux_errno)
}

#[inline]
pub(super) fn read_user_optional_struct<T: Copy + Default>(ptr: u64) -> LinuxResult<Option<T>> {
    if ptr == 0 {
        return Ok(None);
    }
    read_user_struct::<T>(ptr).map(Some)
}

#[inline]
pub(super) fn write_user_struct<T: UserWire>(ptr: u64, value: &T) -> LinuxResult<()> {
    usermem::write_current_user_struct(ptr, value).map_err(user_pointer_error_to_linux_errno)
}

#[inline]
pub(super) fn read_user_bytes(ptr: u64, dest: &mut [u8]) -> LinuxResult<()> {
    usermem::copy_from_current_user_exact(ptr, dest).map_err(user_pointer_error_to_linux_errno)
}

#[inline]
pub(super) fn write_user_bytes(ptr: u64, bytes: &[u8]) -> LinuxResult<()> {
    usermem::write_current_user_bytes(ptr, bytes).map_err(user_pointer_error_to_linux_errno)
}

#[inline]
pub(super) fn validate_user_write(ptr: u64, len: usize) -> LinuxResult<()> {
    usermem::validate_current_user_write_buffer(ptr, len)
        .map_err(user_pointer_error_to_linux_errno)
}

#[inline]
pub(super) fn validate_user_write_struct<T>(ptr: u64) -> LinuxResult<()> {
    validate_user_write(ptr, size_of::<T>())
}

#[inline]
pub(super) fn read_user_struct_as<T: Copy + Default>(ptr: u64) -> LinuxResult<T> {
    usermem::read_current_user_struct::<T>(ptr).map_err(address_space_error_to_linux_errno)
}

#[inline]
pub(super) fn write_user_struct_as<T: UserWire>(ptr: u64, value: &T) -> LinuxResult<()> {
    usermem::write_current_user_struct(ptr, value).map_err(address_space_error_to_linux_errno)
}

#[inline]
pub(super) fn direct_user_access_enabled() -> bool {
    usermem::direct_user_access_enabled()
}

#[inline]
pub(super) fn read_user_bytes_as(ptr: u64, dest: &mut [u8]) -> LinuxResult<()> {
    usermem::copy_from_current_user_exact(ptr, dest).map_err(address_space_error_to_linux_errno)
}

#[inline]
pub(super) fn read_user_bytes_uninit_as(
    ptr: u64,
    dest: &mut [core::mem::MaybeUninit<u8>],
) -> LinuxResult<()> {
    usermem::copy_from_current_user_uninit(ptr, dest).map_err(address_space_error_to_linux_errno)
}

#[inline]
pub(super) fn write_user_bytes_as(ptr: u64, bytes: &[u8]) -> LinuxResult<()> {
    usermem::write_current_user_bytes(ptr, bytes).map_err(address_space_error_to_linux_errno)
}

#[inline]
pub(super) fn validate_user_write_as(ptr: u64, len: usize) -> LinuxResult<()> {
    usermem::validate_current_user_write_buffer(ptr, len)
        .map_err(address_space_error_to_linux_errno)
}

// ---------------------------------------------------------------------------
// Capability & caller identity helpers
// ---------------------------------------------------------------------------

#[inline]
pub(super) fn require_service_capability(cap: ServiceCapability) -> LinuxResult<()> {
    if !ipc_ops::current_process_has_service_capability(cap) {
        return Err(LINUX_EPERM);
    }
    Ok(())
}

#[inline]
pub(super) fn require_any_service_capability(caps: &[ServiceCapability]) -> LinuxResult<()> {
    if !caps
        .iter()
        .copied()
        .any(ipc_ops::current_process_has_service_capability)
    {
        return Err(LINUX_EPERM);
    }
    Ok(())
}

/// Checks `cap` before reading the broker argument struct from user memory.
#[inline]
pub(super) fn require_capability_and_read_args<T: Copy + Default>(
    cap: ServiceCapability,
    args_ptr: u64,
) -> LinuxResult<T> {
    require_service_capability(cap)?;
    read_user_struct::<T>(args_ptr)
}

pub(super) fn require_capability_and_read_args_as<T: Copy + Default>(
    cap: ServiceCapability,
    args_ptr: u64,
) -> LinuxResult<T> {
    require_service_capability(cap)?;
    read_user_struct_as::<T>(args_ptr)
}

#[inline]
pub(super) fn current_user_pid() -> LinuxResult<u64> {
    multitask::current_user_process_id().ok_or(LINUX_ESRCH)
}

/// The same identity the queued IPC receiver attests. User log identity can
/// outlive visible process state during exit; a kernel fallback requires an
/// exact live task and never treats a missing user snapshot as authority.
pub(super) fn current_ipc_sender_ids() -> Option<(u64, u64)> {
    multitask::current_user_log_ids().filter(|(pid, tid)| *pid != 0 && *tid != 0).or_else(|| {
        multitask::current_task_id()
            .and_then(kernel_ps::api::snapshot::ipc_sender_ids_for_task)
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct CallerStamp {
    pub pid: u64,
    pub tid: u64,
    pub session_handle: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
}

impl CallerStamp {
    /// Captures the current user snapshot and process credentials for wire headers.
    pub(super) fn current() -> Self {
        let mut stamp = Self::current_ids_only();
        if let Some((uid, gid, euid, egid)) = super::syscalld_ops::current_linux_uid_gid_euid_egid()
        {
            stamp.uid = uid;
            stamp.gid = gid;
            stamp.euid = euid;
            stamp.egid = egid;
        } else if let Some(security) =
            multitask::with_current_process_credentials(|security| security)
        {
            stamp.uid = security.uid();
            stamp.gid = security.gid();
            stamp.euid = security.euid();
            stamp.egid = security.egid();
        }
        stamp
    }

    /// Captures `(pid, tid, session_handle)` without process credentials.
    /// Kernel maintenance uses PID zero and its exact live nonzero task ID.
    pub(super) fn current_ids_only() -> Self {
        Self::try_current_ids_only().unwrap_or_else(|_| {
            current_ipc_sender_ids().map(|(pid, tid)| Self { pid, tid, ..Self::default() })
                .unwrap_or_default()
        })
    }

    /// Captures `(pid, tid, session_handle)` or returns `LINUX_ESRCH` if no
    /// current user snapshot is published.
    pub(super) fn try_current_ids_only() -> LinuxResult<Self> {
        let snapshot = multitask::current_user_snapshot().ok_or(LINUX_ESRCH)?;
        Ok(Self {
            pid: snapshot.process_id(),
            tid: snapshot.thread_id(),
            session_handle: snapshot.console_session().raw(),
            ..Self::default()
        })
    }
}

// ---------------------------------------------------------------------------
// Fixed-size service wire & payload helpers
// ---------------------------------------------------------------------------

#[inline]
pub(super) fn wire_as_bytes<T>(value: &T) -> &[u8] {
    // SAFETY: `value` is live and immutably borrowed for the returned slice;
    // the exact object representation is read before the borrow ends.
    unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

pub(super) use wire_as_bytes as as_bytes;

#[inline]
pub(super) fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= size_of::<T>());
    // SAFETY: The assertion proves a complete `T` representation is readable;
    // unaligned reads have no pointer alignment requirement.
    unsafe { bytes.as_ptr().cast::<T>().read_unaligned() }
}

#[inline]
pub(super) fn check_ipc_status(status: i32) -> LinuxResult<()> {
    if status != 0 {
        let errno = i64::from(status.unsigned_abs());
        // A service-supplied status outside the Linux errno range would reach
        // userspace as `-errno` outside `-4095..=-1`, i.e. as a huge *success*
        // value (or, for `i32::MIN`, a plausible-looking length). It is a
        // protocol violation by the service, reported as `EPROTO`.
        if errno > MAX_LINUX_ERRNO {
            return Err(LINUX_EPROTO);
        }
        return Err(errno);
    }
    Ok(())
}

/// Largest value Linux userspace treats as an errno in a syscall return.
const MAX_LINUX_ERRNO: i64 = 4095;
/// `EPROTO`: the peer service violated the wire contract.
pub(super) const LINUX_EPROTO: i64 = 71;

#[inline]
pub(super) fn alloc_box_zeroed<T>() -> alloc::boxed::Box<T> {
    let layout = alloc::alloc::Layout::new::<T>();
    assert!(layout.size() > 0);
    // SAFETY: Caller uses POD / all-zero-valid storage and initializes required
    // non-zero header fields before exposing the value.
    let raw = unsafe { alloc::alloc::alloc_zeroed(layout) }.cast::<T>();
    if raw.is_null() {
        alloc::alloc::handle_alloc_error(layout);
    }
    // SAFETY: `raw` is non-null, aligned for `T`, zero-initialized, and uniquely owned.
    unsafe { alloc::boxed::Box::from_raw(raw) }
}

#[inline]
pub(super) fn decode_fixed_response<R: Copy>(bytes: &[u8]) -> LinuxResult<R> {
    if bytes.len() != size_of::<R>() {
        return Err(LINUX_EINVAL);
    }
    // SAFETY: The length check above proves a complete `R` representation is
    // readable, and `read_unaligned` has no alignment requirement.
    Ok(unsafe { bytes.as_ptr().cast::<R>().read_unaligned() })
}

#[inline]
pub(super) fn decode_fixed_response_boxed<R>(bytes: &[u8]) -> LinuxResult<alloc::boxed::Box<R>> {
    if bytes.len() != size_of::<R>() {
        return Err(LINUX_EINVAL);
    }
    let layout = alloc::alloc::Layout::new::<R>();
    assert!(layout.size() > 0);
    // SAFETY: `R` is a plain-old-data wire envelope matching `bytes.len()`.
    let raw = unsafe { alloc::alloc::alloc(layout) }.cast::<u8>();
    if raw.is_null() {
        alloc::alloc::handle_alloc_error(layout);
    }
    // SAFETY: `raw` points to a fresh unaliased allocation of `size_of::<R>()` bytes,
    // all initialized immediately from `bytes`.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), raw, size_of::<R>());
        Ok(alloc::boxed::Box::from_raw(raw.cast::<R>()))
    }
}

#[inline]
pub(super) fn exact_payload<'a>(
    payload: &'a [u8],
    payload_len: u32,
    expected: usize,
) -> LinuxResult<&'a [u8]> {
    let len = payload_len as usize;
    if len != expected || len > payload.len() {
        return Err(LINUX_EINVAL);
    }
    Ok(&payload[..len])
}

#[inline]
pub(super) fn decode_exact_payload<T: Copy>(payload: &[u8], payload_len: u32) -> LinuxResult<T> {
    let bytes = exact_payload(payload, payload_len, size_of::<T>())?;
    // SAFETY: `exact_payload` guarantees `bytes.len() == size_of::<T>()`, and
    // `read_unaligned` requires no pointer alignment.
    Ok(unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
}

#[inline]
pub(super) fn copy_exact_payload_to_user(
    out_ptr: u64,
    payload: &[u8],
    payload_len: u32,
    expected: usize,
) -> LinuxResult<()> {
    let slice = exact_payload(payload, payload_len, expected)?;
    write_user_bytes(out_ptr, slice)
}

#[inline]
pub(super) fn copy_exact_payload_to_user_as(
    out_ptr: u64,
    payload: &[u8],
    payload_len: u32,
    expected: usize,
) -> LinuxResult<()> {
    let slice = exact_payload(payload, payload_len, expected)?;
    write_user_bytes_as(out_ptr, slice)
}

#[inline]
pub(super) fn copy_struct_into_payload<T>(
    dst: &mut [u8],
    dst_len: &mut u32,
    value: &T,
) -> LinuxResult<()> {
    let bytes = wire_as_bytes(value);
    if bytes.len() > dst.len() {
        return Err(LINUX_EINVAL);
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    *dst_len = bytes.len() as u32;
    Ok(())
}

pub(super) fn call_fixed_service_rpc_boxed_with_log<Req, Resp>(
    service_id: u64,
    request: &Req,
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    log_slow: bool,
) -> LinuxResult<alloc::boxed::Box<Resp>> {
    let bytes = match timeout_ms {
        Some(timeout_ms) => ipc_ops::call_service_endpoint_with_class_deadline_with_log(
            service_id,
            wire_as_bytes(request),
            class,
            timeout_ms,
            log_slow,
        )?,
        None => ipc_ops::call_service_endpoint_with_class_with_log(
            service_id,
            wire_as_bytes(request),
            class,
            log_slow,
        )?,
    };
    decode_fixed_response_boxed::<Resp>(bytes.as_slice())
}

/// A fixed-size service RPC with explicit per-call `ReplyAuthority` and optional
/// timeout override capped by `class`.
pub(super) fn call_fixed_service_rpc_boxed_with_authority_and_log<Req, Resp>(
    service_id: u64,
    request: &Req,
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: Option<u64>,
    authority: ipc_ops::ReplyAuthority,
    log_slow: bool,
) -> LinuxResult<alloc::boxed::Box<Resp>> {
    let effective_timeout_ms = match timeout_ms {
        Some(timeout_ms) => class.cap_timeout_ms(timeout_ms),
        None => class.timeout_ms(),
    };
    let bytes = ipc_ops::call_service_endpoint_with_authority(
        service_id,
        wire_as_bytes(request),
        effective_timeout_ms,
        authority,
        log_slow,
    )?;
    decode_fixed_response_boxed::<Resp>(bytes.as_slice())
}

/// A fixed-size service RPC under one explicit remaining timeout whose reply
/// authority the call site chose (`Detachable` forces the queued transport so
/// the service may answer from an executor thread). The timeout is capped by
/// `class`, never extended.
pub(super) fn call_fixed_service_rpc_boxed_with_authority<Req, Resp>(
    service_id: u64,
    request: &Req,
    class: ipc_ops::ServiceIpcClass,
    timeout_ms: u64,
    authority: ipc_ops::ReplyAuthority,
) -> LinuxResult<alloc::boxed::Box<Resp>> {
    call_fixed_service_rpc_boxed_with_authority_and_log(
        service_id,
        request,
        class,
        Some(timeout_ms),
        authority,
        true,
    )
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct NetdRequestHeader {
    pub version: u16,
    pub op: u16,
    pub flags: u32,
    pub payload_len: u32,
    pub reserved1: u32,
    pub pid: u64,
    pub tid: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
    pub operation_hi: u64,
    pub operation_lo: u64,
    pub deadline_ns: u64,
    pub socket_token: u64,
    pub status_flags: u64,
}

const _: () = {
    assert!(size_of::<NetdRequestHeader>() == NETD_IPC_REQUEST_HEADER_SIZE);
    assert!(core::mem::offset_of!(NetdRequestHeader, payload_len) == core::mem::offset_of!(NetdIpcRequest, payload_len));
    assert!(core::mem::offset_of!(NetdRequestHeader, deadline_ns) == core::mem::offset_of!(NetdIpcRequest, deadline_ns));
    assert!(core::mem::offset_of!(NetdRequestHeader, status_flags) == core::mem::offset_of!(NetdIpcRequest, status_flags));
};

/// Stack-staged `NetdIpcRequest` wire builder that avoids allocating and
/// zeroing 32 KiB per RPC. Payloads up to `INLINE` bytes stay on the stack;
/// larger payloads allocate only `NETD_IPC_REQUEST_HEADER_SIZE + payload_len`.
#[repr(C)]
pub(super) struct NetdStagedRequest<const INLINE: usize = 512> {
    pub header: NetdRequestHeader,
    pub inline_payload: [u8; INLINE],
    overflow: Option<alloc::vec::Vec<u8>>,
}

const _: () = assert!(core::mem::offset_of!(NetdStagedRequest<512>, inline_payload) == NETD_IPC_REQUEST_HEADER_SIZE);

impl<const INLINE: usize> core::ops::Deref for NetdStagedRequest<INLINE> {
    type Target = NetdRequestHeader;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.header
    }
}

impl<const INLINE: usize> core::ops::DerefMut for NetdStagedRequest<INLINE> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.header
    }
}

impl<const INLINE: usize> NetdStagedRequest<INLINE> {
    pub(super) fn new_with_stamp(op: u16, stamp: CallerStamp) -> Self {
        Self {
            header: NetdRequestHeader {
                version: NETD_IPC_ABI_VERSION,
                op,
                pid: stamp.pid,
                tid: stamp.tid,
                uid: stamp.uid,
                gid: stamp.gid,
                euid: stamp.euid,
                egid: stamp.egid,
                ..NetdRequestHeader::default()
            },
            inline_payload: [0; INLINE],
            overflow: None,
        }
    }

    pub(super) fn new_kernel_maintenance(op: u16, task: u64, deadline_ns: u64) -> Self {
        Self {
            header: NetdRequestHeader {
                version: NETD_IPC_ABI_VERSION,
                op,
                pid: 0,
                tid: task,
                deadline_ns,
                ..NetdRequestHeader::default()
            },
            inline_payload: [0; INLINE],
            overflow: None,
        }
    }

    pub(super) fn payload_mut(&mut self, capacity: usize) -> LinuxResult<&mut [u8]> {
        if capacity > NETD_IPC_PAYLOAD_CAPACITY {
            return Err(LINUX_EMSGSIZE);
        }
        if capacity <= INLINE && self.overflow.is_none() {
            return Ok(&mut self.inline_payload[..capacity]);
        }
        let total = NETD_IPC_REQUEST_HEADER_SIZE
            .checked_add(capacity)
            .ok_or(LINUX_EINVAL)?;
        let mut buf = alloc::vec::Vec::new();
        buf.try_reserve_exact(total).map_err(|_| LINUX_ENOMEM)?;
        buf.resize(total, 0);
        let buf = self.overflow.insert(buf);
        buf.get_mut(NETD_IPC_REQUEST_HEADER_SIZE..)
            .ok_or(LINUX_EINVAL)
    }

    pub(super) fn write_payload(&mut self, bytes: &[u8]) -> LinuxResult<()> {
        let dst = self.payload_mut(bytes.len())?;
        dst.copy_from_slice(bytes);
        self.header.payload_len = bytes.len() as u32;
        Ok(())
    }

    pub(super) fn wire_bytes(&self) -> LinuxResult<&[u8]> {
        let payload_len = self.header.payload_len as usize;
        if payload_len > NETD_IPC_PAYLOAD_CAPACITY {
            return Err(LINUX_EINVAL);
        }
        let total = NETD_IPC_REQUEST_HEADER_SIZE
            .checked_add(payload_len)
            .ok_or(LINUX_EINVAL)?;
        if let Some(buf) = self.overflow.as_ref() {
            if total > buf.len() {
                return Err(LINUX_EINVAL);
            }
            // SAFETY: caller may have mutated `self.header` after filling
            // `overflow`, so refresh the header prefix in place via raw pointer?
            // No: sync header on borrow via `as_wire_bytes_mut` or keep header synced!
            return Ok(&buf[..total]);
        }
        if payload_len > INLINE {
            return Err(LINUX_EINVAL);
        }
        // SAFETY: `header` (112 B) and `inline_payload` (`INLINE` B) are contiguous
        // at offset 0 of `#[repr(C)] NetdStagedRequest`, verified by `offset_of!`.
        Ok(unsafe { slice::from_raw_parts(core::ptr::from_ref(self).cast::<u8>(), total) })
    }

    pub(super) fn sync_wire_bytes(&mut self) -> LinuxResult<&[u8]> {
        let payload_len = self.header.payload_len as usize;
        if payload_len > NETD_IPC_PAYLOAD_CAPACITY {
            return Err(LINUX_EINVAL);
        }
        let total = NETD_IPC_REQUEST_HEADER_SIZE
            .checked_add(payload_len)
            .ok_or(LINUX_EINVAL)?;
        if self.overflow.is_some() {
            let header_bytes = *wire_as_bytes(&self.header)
                .first_chunk::<NETD_IPC_REQUEST_HEADER_SIZE>()
                .ok_or(LINUX_EINVAL)?;
            let Some(buf) = self.overflow.as_mut() else {
                return Err(LINUX_EINVAL);
            };
            if total > buf.len() {
                return Err(LINUX_EINVAL);
            }
            buf[..NETD_IPC_REQUEST_HEADER_SIZE].copy_from_slice(&header_bytes);
            return Ok(&buf[..total]);
        }
        if payload_len > INLINE {
            return Err(LINUX_EINVAL);
        }
        Ok(unsafe { slice::from_raw_parts(core::ptr::from_ref(self).cast::<u8>(), total) })
    }
}

pub(super) fn new_netd_staged_request(op: u16) -> NetdStagedRequest {
    NetdStagedRequest::new_with_stamp(op, CallerStamp::current())
}

#[cfg(test)]
pub(super) fn new_netd_request(op: u16) -> alloc::boxed::Box<NetdIpcRequest> {
    let stamp = CallerStamp::current();
    let mut request = alloc_box_zeroed::<NetdIpcRequest>();
    request.version = NETD_IPC_ABI_VERSION;
    request.op = op;
    request.pid = stamp.pid;
    request.tid = stamp.tid;
    request.uid = stamp.uid;
    request.gid = stamp.gid;
    request.euid = stamp.euid;
    request.egid = stamp.egid;
    request
}

pub(super) fn new_devmgrd_ioctl_request(
    op: u16,
    fd: u64,
    request_number: u64,
    arg: u64,
) -> alloc::boxed::Box<DevmgrdDeviceIoctlRequest> {
    let stamp = CallerStamp::current();
    let mut request = alloc_box_zeroed::<DevmgrdDeviceIoctlRequest>();
    request.version = DEVMGRD_IPC_ABI_VERSION;
    request.op = op;
    request.fd = fd;
    request.request = request_number;
    request.arg = arg;
    request.pid = stamp.pid;
    request.tid = stamp.tid;
    request.session_handle = stamp.session_handle;
    request.uid = stamp.uid;
    request.gid = stamp.gid;
    request.euid = stamp.euid;
    request.egid = stamp.egid;
    request
}

pub(super) fn new_inputd_request(op: u16, access: u16) -> InputdIpcRequest {
    let stamp = CallerStamp::current_ids_only();
    InputdIpcRequest {
        version: INPUTD_IPC_ABI_VERSION,
        op,
        access,
        pid: stamp.pid,
        tid: stamp.tid,
        ..InputdIpcRequest::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_result_and_unit_result_encode_ok_and_errno() {
        assert_eq!(linux_result(Ok(42)), 42);
        assert_eq!(linux_result(Err(LINUX_EINVAL)), (-LINUX_EINVAL) as u64);
        assert_eq!(linux_unit_result(Ok(())), 0);
        assert_eq!(linux_unit_result(Err(LINUX_EPERM)), (-LINUX_EPERM) as u64);
    }

    #[test]
    fn check_ipc_status_maps_nonzero_status_to_positive_errno() {
        assert_eq!(check_ipc_status(0), Ok(()));
        assert_eq!(check_ipc_status(-22), Err(22));
        assert_eq!(check_ipc_status(13), Err(13));
        assert_eq!(check_ipc_status(-4095), Err(4095));
    }

    #[test]
    fn check_ipc_status_never_lets_an_out_of_range_status_masquerade_as_success() {
        for status in [4096, -4096, 5_000, i32::MAX, i32::MIN] {
            assert_eq!(check_ipc_status(status), Err(LINUX_EPROTO));
            // The syscall return for the mapped errno stays inside -4095..=-1.
            let ret = linux_errno(LINUX_EPROTO) as i64;
            assert!((-4095..=-1).contains(&ret));
        }
    }

    #[test]
    fn decode_fixed_response_rejects_short_or_oversized_buffers() {
        let val: u64 = 0x1122_3344_5566_7788;
        let bytes = val.to_le_bytes();
        assert_eq!(decode_fixed_response::<u64>(&bytes), Ok(val));
        assert_eq!(decode_fixed_response::<u64>(&bytes[..7]), Err(LINUX_EINVAL));
        let mut long = [0_u8; 9];
        long[..8].copy_from_slice(&bytes);
        assert_eq!(decode_fixed_response::<u64>(&long), Err(LINUX_EINVAL));
    }

    #[test]
    fn exact_payload_and_decode_reject_mismatched_or_overflowing_lengths() {
        let buf = [1_u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(exact_payload(&buf, 4, 4), Ok(&buf[..4]));
        assert_eq!(exact_payload(&buf, 3, 4), Err(LINUX_EINVAL));
        assert_eq!(exact_payload(&buf, 5, 4), Err(LINUX_EINVAL));
        assert_eq!(exact_payload(&buf[..3], 4, 4), Err(LINUX_EINVAL));

        assert_eq!(
            decode_exact_payload::<u32>(&buf, 4),
            Ok(u32::from_le_bytes([1, 2, 3, 4]))
        );
        assert_eq!(decode_exact_payload::<u32>(&buf, 8), Err(LINUX_EINVAL));
    }

    #[test]
    fn copy_struct_into_payload_checks_capacity() {
        let val: u64 = 0xdead_beef_cafe_babe;
        let mut dst = [0_u8; 8];
        let mut len = 0_u32;
        assert_eq!(copy_struct_into_payload(&mut dst, &mut len, &val), Ok(()));
        assert_eq!(len, 8);
        assert_eq!(dst, val.to_ne_bytes());

        let mut small = [0_u8; 4];
        let mut small_len = 0_u32;
        assert_eq!(
            copy_struct_into_payload(&mut small, &mut small_len, &val),
            Err(LINUX_EINVAL)
        );
        assert_eq!(small_len, 0);
    }
}
