#![no_std]
//!
//! - **Owner:** `pagerd` owns *pager-backed* fault policy - load ownership,
//!   COW, dirty writeback, eviction, and provider restart - after the kernel
//!   has admitted an exact pager capability and fixed one-shot fault custody.
//!   Anonymous first touch is no longer routed here: an anonymous page has no
//!   backing store and no external owner, so ring0 supplies it directly in the
//!   faulting task's own context (see `docs/ai/pager-protocol-contract.md` §0).
//!   Private file faults use the fixed rendezvous below. A cache miss asks
//!   VFS for the exact provider identity and original fault deadline; the
//!   boot-time immutable-library warmer runs on separate background threads.
//! - **Boundary:** Every protocol envelope, sender identity, VMA admission,
//!   dispatch request, opaque frame capability, and requested frame right is
//!   untrusted until the matching ABI contract accepts it.
//! - **Lifecycle:** Register one service endpoint, admit pager-owned VMAs,
//!   consume exact fault dispatches, and lose old authority on token,
//!   VMA, process, or service-epoch revocation.
//! - **Concurrency:** Fault-serving slots share one guarded policy state;
//!   each slot owns its I/O scratch. The policy lock is not held during VFS
//!   reads or while waiting for the next fault.
//! - **Failure:** Malformed envelopes, foreign senders, stale generations,
//!   non-demand/protection faults, and rights expansion return an explicit
//!   error without reusing a frame capability or fault token.
//! - **Forbidden:** No physical address, PID-only authority, generic request
//!   `arg0` frame grant, W+X frame right, or kernel-policy fallback.
//! - **Evidence:** `pager-fault-slot-lifecycle`,
//!   `pager-frame-grant-lifecycle`, pagerd unit tests, ABI tests, and
//!   `pager-fault-slot-lifecycle` TLA+ mutations.
#![no_main]

use core::mem::size_of;
#[cfg(not(test))]
use core::panic::PanicInfo;

#[cfg(not(test))]
use pagerd::library_custody::{self, Custody, Pressure, ReclaimHost};
#[cfg(not(test))]
use pagerd::library_warm::{self, ReadChunk, WarmHost};
use pagerd::{request_sender_is_authorized, PagerFaultError, PagerState};
use rustos_svc_runtime::{ipc, pager as pager_rendezvous};
use rustos_user_abi::pager::{
    pager_pressure_name, PagerAnonymousPolicyWire, PagerFaultDispatchWire, PagerProtectRangeWire,
    PagerReleaseRangeWire, PagerVmRegionWire, MM_BROKER_OP_SET_ANON_POLICY,
    PAGER_ANONYMOUS_POLICY_ABI_VERSION, PAGER_FAULT_RUN_PAGES_MAX, PAGER_MAX_VMAS_PER_PROCESS,
    PAGER_MAX_WIRED_SERVICES,
};
use rustos_user_abi::syscall::{
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, RustosMmBrokerArgs,
    COMMERCIAL_MAX_PAGERD_OP_BACKING_OBJECT, COMMERCIAL_MAX_PAGERD_OP_PROTECT_OBJECT,
    COMMERCIAL_MAX_PAGERD_OP_RELEASE_OBJECT, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_PAGERD, IPC_MAX_INLINE_BYTES, IPC_SERVICE_LINUX_SYSCALLD,
    IPC_SERVICE_PAGERD, IPC_SERVICE_ROOTD, IPC_SERVICE_STORAGED, IPC_SERVICE_VFSD,
    MM_BROKER_ABI_VERSION, SYS_RUSTOS_MM_BROKER,
};

rustos_svc_runtime::entry!(service_main);

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    rustos_svc_runtime::syscall::exit_group(101)
}

#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

fn service_main() {
    let endpoint = ipc::endpoint_create_with_limits(IPC_MAX_INLINE_BYTES as u64, 0);
    if endpoint < 0 || ipc::register_service_endpoint(IPC_SERVICE_PAGERD, endpoint as u64) < 0 {
        ipc::debug_line("pagerd: endpoint registration failed");
        return;
    }
    ipc::debug_line("pagerd: pager policy endpoint registered");
    // Independent thread: the receive loop (the IPC fast path) is untouched.
    if rustos_svc_runtime::heartbeat::spawn_thread(rustos_user_abi::syscall::IPC_SERVICE_PAGERD).is_err() {
        ipc::debug_line("pagerd: heartbeat thread unavailable");
    }
    // An endpoint object may be unregistered and reused. Its publication lease
    // epoch, not a per-process constant or endpoint handle, binds cache/fault
    // authority across service restart.
    let epoch = match pager_rendezvous::source_owner_epoch() {
        Ok(epoch) => epoch,
        Err(_) => {
            ipc::debug_line("pagerd: frame-source lease query failed");
            return;
        }
    };
    if !source_control_selfcheck(epoch) {
        ipc::debug_line("pagerd: frame-source-control selfcheck failed");
        return;
    }
    ipc::debug_line("pagerd: frame-source-control selfcheck passed");
    publish_anonymous_policy();
    #[cfg(not(test))]
    library_workers::init_shared(endpoint as u64, epoch);
    serve(endpoint as u64, 0);
}

/// Prove the live native supply/withdrawal route before accepting source-backed
/// work. This is a one-page capability/lifetime check, not file-pager readiness.
fn source_control_selfcheck(epoch: u64) -> bool {
    let key = rustos_user_abi::syscall::FrameSourceKeyWire {
        namespace: u64::MAX, object: 1, object_generation: epoch,
        content_generation: 1, page_offset: 0,
    };
    let token = match pager_rendezvous::source_supply(key, u64::from(rustos_user_abi::pager::VM_PROT_READ), b"source-control-check") {
        Ok(token) => token,
        Err(_) => return false,
    };
    pager_rendezvous::source_retire(token).is_ok()
        && pager_rendezvous::source_owner_epoch() == Ok(epoch)
}

/// Hands ring0 the anonymous-mapping policy this pager wants enforced.
///
/// These are arbitration decisions - how much one fault populates, how many
/// demand-paged regions a process may hold, which services stay wired - not
/// mechanism, so they belong here. They lived as ring0 constants only because
/// the sole transport was a synchronous call on the fault path, which measured
/// 5.7 ms p99 on `mmap`. Publication stays off the fault path: ring0 reads a
/// coherent sequence snapshot, and the sole IRQ-off reader falls back to its
/// compiled-in run length with THP disabled if an update remains unstable.
///
/// Published after the endpoint exists, because ring0 authorizes this by the
/// caller owning the pager service endpoint rather than by a PID. Ring0 keeps
/// its own default until this lands, so a failure here leaves the system on
/// that default rather than half-configured. Later pressure-policy updates use
/// the same sequence publication instead of mutating fields in place.
fn publish_anonymous_policy() {
    let mut wired_services = [0_u64; PAGER_MAX_WIRED_SERVICES];
    // The services the whole system starts through. Ring0 answers anonymous
    // faults itself now, so the recursive-fault cycle this list was built for
    // cannot form; it stays as a conservative hold on boot-time memory
    // behaviour, and it is this pager's call to keep or drop.
    wired_services[0] = IPC_SERVICE_PAGERD;
    wired_services[1] = IPC_SERVICE_ROOTD;
    wired_services[2] = IPC_SERVICE_VFSD;
    wired_services[3] = IPC_SERVICE_STORAGED;
    wired_services[4] = IPC_SERVICE_LINUX_SYSCALLD;
    let policy = PagerAnonymousPolicyWire {
        version: PAGER_ANONYMOUS_POLICY_ABI_VERSION,
        reserved0: 0,
        fault_run_pages: PAGER_FAULT_RUN_PAGES_MAX,
        process_vma_ceiling: PAGER_MAX_VMAS_PER_PROCESS as u32,
        demand_enabled: 1,
        wired_services,
        // Try one aligned 2 MiB private anonymous leaf on a write first touch;
        // fragmentation, quota or an existing PT keeps the 64 KiB/4 KiB path.
        huge_page_enabled: 1,
        reserved1: 0,
        reserved2: 0,
    };
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_SET_ANON_POLICY,
        addr: (&policy as *const PagerAnonymousPolicyWire) as u64,
        ..RustosMmBrokerArgs::default()
    };
    // SAFETY: the broker takes one pointer to a caller-owned `repr(C)` struct
    // and copies it out before returning; `args` and the `policy` it points at
    // both outlive this call, and ring0 validates every field before it can
    // become policy.
    let status = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_MM_BROKER,
            (&args as *const RustosMmBrokerArgs) as u64,
        )
    };
    if status < 0 {
        ipc::debug_line("pagerd: anonymous policy publication refused");
    } else {
        ipc::debug_line("pagerd: anonymous policy published");
    }
}

fn serve(endpoint: u64, worker_slot: usize) {
    const MAX_IPC_BATCH_PER_TURN: usize = 16;
    let mut dispatch = PagerFaultDispatchWire::default();
    loop {
        if worker_slot == 0 {
            // Retries until the kernel admits the heartbeat thread (procd may not
            // be up when pagerd starts); a single relaxed load once it is running.
            rustos_svc_runtime::heartbeat::ensure_thread(rustos_user_abi::syscall::IPC_SERVICE_PAGERD);
            #[cfg(not(test))]
            library_workers::ensure_started();
        }
        for _ in 0..MAX_IPC_BATCH_PER_TURN {
            let mut reply_cap = 0;
            let mut sender_pid = 0;
            let mut sender_tid = 0;
            let received = {
                #[cfg(not(test))]
                let mut scratch_guard = library_workers::borrow_control_scratch(worker_slot);
                #[cfg(not(test))]
                let buf = scratch_guard.as_bytes_mut();
                #[cfg(test)]
                let mut local = [0_u8; IPC_MAX_INLINE_BYTES];
                #[cfg(test)]
                let buf = &mut local[..];
                // SAFETY: `buf` is exclusively owned by `worker_slot` and live
                // for the synchronous receive; the kernel validates addresses.
                let n = unsafe {
                    ipc::try_recv_with_sender(
                        endpoint,
                        buf.as_mut_ptr(),
                        buf.len(),
                        &mut reply_cap,
                        &mut sender_pid,
                        &mut sender_tid,
                    )
                };
                if n < 0 {
                    break;
                }
                let response = library_workers::with_pager_state(|pager| {
                    handle_request(pager, n as usize, buf, sender_pid, sender_tid)
                });
                // SAFETY: `reply_cap` is the one-shot capability returned above.
                unsafe {
                    ipc::reply(
                        reply_cap,
                        (&response as *const CommercialMaxProtocolResponse).cast::<u8>(),
                        size_of::<CommercialMaxProtocolResponse>(),
                    );
                }
                n
            };
            if received < 0 {
                break;
            }
        }

        // The fixed rendezvous is also this passive server's blocking receive.
        // Generic endpoint arrival wakes it with EAGAIN, returning control to
        // the policy request loop without a polling timer.
        // SAFETY: `dispatch` is writable for the synchronous fixed-size copy.
        if unsafe { pager_rendezvous::fault_wait(&mut dispatch) } != 0 {
            continue;
        }
        #[cfg(not(test))]
        if dispatch.request.object.object_type == rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE {
            let reply = library_workers::resolve_file(dispatch, worker_slot);
            // SAFETY: one synchronous reply for this thread's exact dispatch.
            let _ = unsafe { pager_rendezvous::fault_reply(reply) };
            continue;
        }
        // A refused fault still has to be answered. The default reply is not
        // canonical for this dispatch, so ring0 rejects it, cancels the grant
        // and wakes the faulting task without a mapping - which the task sees
        // as a re-fault, not as a diagnosis. Name the cause here or the reason
        // a thread is looping on one address exists nowhere.
        let reply = library_workers::with_pager_state(|pager| {
            match pager.resolve_anonymous_first_touch(dispatch) {
                Ok(reply) => reply,
                Err(error) => {
                    report_refused_fault(error);
                    rustos_user_abi::pager::PagerFaultReplyWire { fault_token: dispatch.request.fault_token, ..Default::default() }
                }
            }
        });
        // Reply and wait stay two entries on purpose. Merging them into one
        // `ReplyRecv`-shaped call measured as no change on a single-threaded
        // first-touch probe, and it removed the only thing that interleaved
        // this loop's two arrival sources: returning to user mode. A pager
        // with faults continuously queued then never drained its generic
        // endpoint, the `mmap` admission calls that create new demand-paged
        // regions timed out, and the fault path went quiet for the rest of the
        // boot. Making control win the tie instead simply starved faults.
        // Since anonymous faults stopped arriving here at all, the merge has
        // no remaining benefit to weigh against that: do not reintroduce it.
        //
        // SAFETY: the fixed reply is copied synchronously and remains bound to
        // the dispatch received by this thread.
        let _ = unsafe { pager_rendezvous::fault_reply(reply) };
    }
}

fn handle_request(
    pager: &mut PagerState,
    received: usize,
    bytes: &[u8],
    sender_pid: u64,
    sender_tid: u64,
) -> CommercialMaxProtocolResponse {
    if received != size_of::<CommercialMaxProtocolRequest>() {
        return error_response(22);
    }
    let request = read_unaligned::<CommercialMaxProtocolRequest>(bytes);
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    if !request.has_valid_envelope()
        || !request_sender_is_authorized(&request, sender_pid, sender_tid)
        || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_PAGERD
        || request.header.service_id != IPC_SERVICE_PAGERD
        || request.path_len != 0
    {
        response.status = 13;
        return response;
    }
    let result: Result<Option<rustos_user_abi::pager::PagerFaultReplyWire>, PagerFaultError> =
        match request.header.op {
            COMMERCIAL_MAX_PAGERD_OP_BACKING_OBJECT => {
                decode_payload::<PagerVmRegionWire>(&request).and_then(|region| {
                    pager.admit_region(region)?;
                    Ok(None)
                })
            }
            COMMERCIAL_MAX_PAGERD_OP_RELEASE_OBJECT => {
                decode_payload::<PagerReleaseRangeWire>(&request).and_then(|release| {
                    pager.release_range(release)?;
                    Ok(None)
                })
            }
            COMMERCIAL_MAX_PAGERD_OP_PROTECT_OBJECT => {
                decode_payload::<PagerProtectRangeWire>(&request).and_then(|protect| {
                    pager.protect_range(protect)?;
                    Ok(None)
                })
            }
            // Anonymous demand faults use the worker-bound fixed rendezvous. A
            // generic endpoint request may not carry a frame capability or become
            // a fallback transport for the exception path.
            _ if request.header.op
                == rustos_user_abi::syscall::COMMERCIAL_MAX_PAGERD_OP_FAULT_RESOLVE =>
            {
                Err(PagerFaultError::NotManaged)
            }
            _ => Err(PagerFaultError::NotManaged),
        };
    match result {
        Ok(Some(reply)) => write_payload(&mut response, &reply),
        Ok(None) => {}
        Err(error) => {
            response.status = errno(error);
            // The caller has to know *which* bounded table refused, because a
            // full region table, a split with no free slot and a malformed
            // range all reach it as one status. `value1` carries that code so
            // the broker can retry a split refusal and only a split refusal.
            response.value1 = u64::from(error.pressure_code());
            if error.pressure_code() != rustos_user_abi::pager::PAGER_PRESSURE_UNSPECIFIED {
                ipc::debug_line(pager_pressure_name(error.pressure_code()));
            }
        }
    }
    response.value0 = pager.epoch();
    response
}

/// Names the cause of a fault this pager could not resolve.
///
/// One line per distinct cause, not per fault: a thread that re-faults on the
/// same refused address would otherwise turn its own diagnosis into the
/// machine's dominant cost, which is how an earlier per-event log became a
/// 30-second stall.
fn report_refused_fault(error: PagerFaultError) {
    use core::sync::atomic::{AtomicU8, Ordering};

    static REPORTED: AtomicU8 = AtomicU8::new(0);
    let bit = 1_u8 << refusal_index(error);
    if REPORTED.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
        return;
    }
    ipc::debug_line(match error {
        // A managed VMA whose region this pager does not hold is the exact
        // ring0/pagerd divergence the shared range-edit rule exists to prevent.
        PagerFaultError::NotManaged => "pagerd: fault refused, no region for a ring0-managed range",
        PagerFaultError::Stale => "pagerd: fault refused, stale epoch or replayed token",
        PagerFaultError::Malformed => "pagerd: fault refused, malformed dispatch",
        PagerFaultError::EpochExhausted => "pagerd: fault refused, epoch exhausted",
        PagerFaultError::Pressure(code) => pager_pressure_name(code),
    });
}

const fn refusal_index(error: PagerFaultError) -> u32 {
    match error {
        PagerFaultError::Malformed => 0,
        PagerFaultError::Stale => 1,
        PagerFaultError::NotManaged => 2,
        PagerFaultError::Pressure(_) => 3,
        PagerFaultError::EpochExhausted => 4,
    }
}

fn decode_payload<T: Copy>(request: &CommercialMaxProtocolRequest) -> Result<T, PagerFaultError> {
    if request.payload_len as usize != size_of::<T>() {
        return Err(PagerFaultError::Malformed);
    }
    Ok(read_unaligned(&request.payload))
}

fn write_payload<T: Copy>(response: &mut CommercialMaxProtocolResponse, value: &T) {
    let len = size_of::<T>();
    // SAFETY: `len = size_of::<T>()` bytes are read from `value`, and the callers
    // only pass the pager reply wire struct, whose size is const-asserted <= 256,
    // within the 4096-byte payload; `value` and `response.payload` are distinct
    // borrows, so they cannot overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(
            (value as *const T).cast::<u8>(),
            response.payload.as_mut_ptr(),
            len,
        );
    }
    response.payload_len = len as u32;
}

fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= size_of::<T>());
    // SAFETY: the assert above guarantees `size_of::<T>()` readable bytes;
    // `read_unaligned` places no alignment requirement, and `T: Copy` wire structs
    // are plain integers for which every bit pattern is valid.
    unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
}

fn error_response(status: i32) -> CommercialMaxProtocolResponse {
    CommercialMaxProtocolResponse {
        status,
        ..CommercialMaxProtocolResponse::default()
    }
}

const fn errno(error: PagerFaultError) -> i32 {
    match error {
        PagerFaultError::Malformed => 22,
        PagerFaultError::Stale => 116,
        PagerFaultError::NotManaged => 95,
        PagerFaultError::Pressure(_) => 11,
        PagerFaultError::EpochExhausted => 75,
    }
}

/// Runtime library workers and their exclusively-owned IPC scratch.
///
/// Cache warm-up is optional and never runs on a serve/fault thread.
/// An exact private-file fault can still use detached VFS I/O when the
/// warmer has not supplied a cached object. Host tests use the library
/// policies directly rather than creating these freestanding threads.
#[cfg(not(test))]
mod library_workers {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use rustos_user_abi::syscall::{
        LibraryIdentityWire, VfsIpcRequest, VfsIpcResponse,
        VFS_IPC_ABI_VERSION, VFS_IPC_OP_LIBRARY_READ, VFS_LIBRARY_READ_DETACHED_WARM,
        VFS_LIBRARY_READ_MAX_BYTES,
    };

    const SYS_GETPID: u64 = 39;
    const SYS_EXIT: u64 = 60;
    const SYS_GETTID: u64 = 186;
    const STACK_BYTES: usize = 64 * 1024;
    /// One library chunk read from vfsd is bulk data; this bound is shorter
    /// than `IPC_BULK_DATA_HARD_LIMIT_MS` so a stuck read frees the warm
    /// actor sooner (it only ever loses a performance hint).
    const CALL_LIMIT_MS: u64 = rustos_user_abi::timeouts::PAGER_LIBRARY_READ_CALL_LIMIT_MS;
    const _: () = assert!(CALL_LIMIT_MS <= rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS);
    const RETRY_MS: u64 = 250;
    const MAX_ATTEMPTS: u32 = 240;
    // timing(pace): while the cache is short of its high water (or the kernel's
    // latch is still low) and objects remain, retirement is retried at this
    // pace, because freed frames can lag the retire. Calm waits on the kernel edge.
    const RECLAIM_PACE_MS: u64 = 100;
    // timing(heartbeat): the longest an idle custodian parks; the kernel latches
    // its endpoint on every free-page edge, and this bound only re-reads the
    // counters and re-arms the (idempotent) subscription.
    const RECLAIM_BACKSTOP_MS: u64 = 30_000;

    #[repr(align(16))]
    // LAYOUT: the field is only addressed, never read, as the worker's stack.
    struct Stack(#[allow(dead_code)] [u8; STACK_BYTES]);
    struct WarmIo {
        request: VfsIpcRequest,
        response: VfsIpcResponse,
        chunk: [u8; VFS_LIBRARY_READ_MAX_BYTES],
    }
    impl WarmIo {
        // SAFETY: both wires contain only integer and byte-array fields.
        const EMPTY: Self = unsafe { core::mem::zeroed() };
    }
    struct Buffers {
        io: WarmIo,
        manifest: [u8; rustos_library_cache_policy::MAX_MANIFEST_BYTES],
        custody: Custody,
    }
    // The coordinator alone owns the manifest and custody across all retries.
    static STACK: rustos_svc_runtime::static_storage::ThreadStacks<1, STACK_BYTES> =
        rustos_svc_runtime::static_storage::ThreadStacks::new();
    static BUFFERS: rustos_svc_runtime::static_storage::SingleOwnerCell<Buffers> =
        rustos_svc_runtime::static_storage::SingleOwnerCell::new(Buffers {
            io: WarmIo::EMPTY,
            manifest: [0; rustos_library_cache_policy::MAX_MANIFEST_BYTES],
            custody: Custody::new(),
        });
    // A single optional helper, spawned only by the coordinator. Neither
    // thread borrows any fault stack, wire, or control scratch.
    static HELPER: library_warm::WarmLane = library_warm::WarmLane::new();
    static HELPER_STACK: rustos_svc_runtime::static_storage::ThreadStacks<1, STACK_BYTES> =
        rustos_svc_runtime::static_storage::ThreadStacks::new();
    static HELPER_IO: rustos_svc_runtime::static_storage::SingleOwnerCell<WarmIo> =
        rustos_svc_runtime::static_storage::SingleOwnerCell::new(WarmIo::EMPTY);
    static STARTED: AtomicBool = AtomicBool::new(false);
    static ATTEMPTS: AtomicU32 = AtomicU32::new(0);

    // Total concurrent fault-serving threads: main thread (slot 0) + 3 extra
    // worker threads (slots 1..=3). Each slot owns its FaultIo exclusively.
    pub(super) const EXTRA_FAULT_WORKERS: usize = pagerd::worker_gate::EXTRA_FAULT_WORKERS;
    pub(super) const FAULT_WORKER_SLOTS: usize = EXTRA_FAULT_WORKERS + 1;
    const FAULT_STACK_BYTES: usize = 32 * 1024;
    static FAULT_STACKS: rustos_svc_runtime::static_storage::ThreadStacks<
        EXTRA_FAULT_WORKERS,
        FAULT_STACK_BYTES,
    > = rustos_svc_runtime::static_storage::ThreadStacks::new();
    static WORKER_GATE: pagerd::worker_gate::WorkerPoolGate =
        pagerd::worker_gate::WorkerPoolGate::new();
    static PAGER_LOCK: pagerd::worker_gate::PagerStateLock =
        pagerd::worker_gate::PagerStateLock::new();
    static SHARED_PAGER: rustos_svc_runtime::static_storage::LockedCell<super::PagerState> =
        rustos_svc_runtime::static_storage::LockedCell::new(super::PagerState::new(0));

    fn park_pager_lock(word: &core::sync::atomic::AtomicU32, expected: u32) {
        // timing(park): bounded 1 s futex backstop matching `ParkMutex`.
        let timeout = rustos_svc_runtime::syscall::KTimespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        // SAFETY: `word` is static process memory and `timeout` lives across `SYS_FUTEX`.
        let status = unsafe {
            rustos_svc_runtime::syscall::futex_wait_private_timeout(
                word.as_ptr(),
                expected,
                &timeout,
            )
        };
        if !matches!(status, 0 | -11 | -4 | -110) {
            // timing(backoff): refused futex wait must not degenerate into a busy spin.
            rustos_svc_runtime::syscall::sleep_millis(1);
        }
    }

    fn wake_pager_lock(word: &core::sync::atomic::AtomicU32) {
        // SAFETY: `word` is static process memory aligned for private futex wake.
        let _ = unsafe { rustos_svc_runtime::syscall::futex_wake_private(word.as_ptr(), 1) };
    }

    pub(super) fn init_shared(endpoint: u64, epoch: u64) {
        PAGER_LOCK.with_lock_parked(park_pager_lock, wake_pager_lock, || {
            // SAFETY: serialized by `PAGER_LOCK`.
            unsafe {
                SHARED_PAGER.with_mut(|state| *state = super::PagerState::new(epoch));
            }
        });
        WORKER_GATE.publish_endpoint(endpoint);
    }

    pub(super) fn with_pager_state<R>(f: impl FnOnce(&mut super::PagerState) -> R) -> R {
        PAGER_LOCK.with_lock_parked(park_pager_lock, wake_pager_lock, || {
            // SAFETY: serialized by `PAGER_LOCK`.
            unsafe { SHARED_PAGER.with_mut(f) }
        })
    }

    pub(super) struct ControlScratchGuard(
        rustos_svc_runtime::static_storage::OwnerGuard<'static, FaultIo>,
    );

    impl ControlScratchGuard {
        pub(super) fn as_bytes_mut(&mut self) -> &mut [u8] {
            // SAFETY: `OwnerGuard` exclusively owns `FAULT_IO[slot]`, and
            // `response` is plain-old-data bytes unused during control drain.
            unsafe {
                core::slice::from_raw_parts_mut(
                    (&mut self.0.response as *mut VfsIpcResponse).cast::<u8>(),
                    size_of::<VfsIpcResponse>(),
                )
            }
        }
    }

    pub(super) fn borrow_control_scratch(slot: usize) -> ControlScratchGuard {
        let guard = FAULT_IO[slot]
            .try_borrow()
            .expect("pagerd: re-entrant borrow of FAULT_IO slot");
        ControlScratchGuard(guard)
    }

    extern "C" fn fault_worker_1() -> ! { fault_worker_entry(1) }
    extern "C" fn fault_worker_2() -> ! { fault_worker_entry(2) }
    extern "C" fn fault_worker_3() -> ! { fault_worker_entry(3) }

    fn fault_worker_entry(slot: usize) -> ! {
        let ep = WORKER_GATE.endpoint();
        super::serve(ep, slot);
        // timing(park): fault worker has exited its service loop and parks until process exit.
        loop { rustos_svc_runtime::syscall::sleep_millis(60_000); }
    }

    fn ensure_fault_workers() {
        #[cfg(target_arch = "x86_64")]
        {
            const ENTRIES: [extern "C" fn() -> !; EXTRA_FAULT_WORKERS] = [
                fault_worker_1,
                fault_worker_2,
                fault_worker_3,
            ];
            for idx in 0..EXTRA_FAULT_WORKERS {
                if !WORKER_GATE.try_claim_slot(idx) {
                    continue;
                }
                // SAFETY: `ThreadStacks::try_spawn_once` guarantees exclusive
                // lifetime ownership of `idx` (releasing only on spawn error).
                let spawned = FAULT_STACKS.try_spawn_once(idx, |top| unsafe {
                    rustos_svc_runtime::worker::spawn(top, ENTRIES[idx])
                });
                if spawned.is_err() {
                    WORKER_GATE.release_slot(idx);
                    break;
                }
            }
        }
    }

    /// Retried from the serve loop: `clone` answers ENOSYS until procd plans
    /// thread creation. One attempt per 32 calls, one relaxed load afterwards.
    pub(super) fn ensure_started() {
        if STARTED.load(Ordering::Relaxed) {
            if !WORKER_GATE.all_started_hint()
                && ATTEMPTS.fetch_add(1, Ordering::Relaxed) % 32 == 0
            {
                ensure_fault_workers();
            }
            return;
        }
        if ATTEMPTS.fetch_add(1, Ordering::Relaxed) % 32 != 0 {
            return;
        }
        ensure_fault_workers();
        #[cfg(target_arch = "x86_64")]
        {
            // ORDERING: AcqRel claims the single spawn; the failure Release below
            // republishes "not started" only after the spawn attempt returned.
            // SAFETY: the stack is a private static handed to exactly one thread
            // (guarded by the compare_exchange below) and never reused.
            if STARTED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
                return;
            }
            // SAFETY: `ThreadStacks::try_spawn_once` guarantees slot 0 is
            // permanently owned by the spawned coordinator thread.
            let spawned = STACK.try_spawn_once(0, |top| unsafe {
                rustos_svc_runtime::worker::spawn(top, entry)
            });
            if spawned.is_ok() {
                ipc::debug_line("pagerd: library warm thread spawned");
            }
            if let Err(errno) = spawned {
                // ORDERING: Release publishes the stack as unclaimed again.
                STARTED.store(false, Ordering::Release);
                // Name the first refusal; retries stay one per 32 receive-loop turns.
                static REPORTED: AtomicBool = AtomicBool::new(false);
                if !REPORTED.swap(true, Ordering::Relaxed) {
                    let digits = decimal(errno);
                    let mut line = [0_u8; 64];
                    let prefix = b"pagerd: library warm spawn refused errno=";
                    line[..prefix.len()].copy_from_slice(prefix);
                    line[prefix.len()..prefix.len() + digits.len()].copy_from_slice(&digits);
                    if let Ok(text) = core::str::from_utf8(&line[..prefix.len() + digits.len()]) {
                        ipc::debug_line(text);
                    }
                }
            }
        }
    }

    /// Fixed-capacity signed decimal for the give-up diagnostic (no allocator).
    fn decimal(value: i64) -> heapless_decimal::Decimal {
        heapless_decimal::Decimal::new(value)
    }

    mod heapless_decimal {
        pub struct Decimal {
            bytes: [u8; 21],
            start: usize,
        }
        impl Decimal {
            pub fn new(value: i64) -> Self {
                let mut bytes = [0_u8; 21];
                let mut at = bytes.len();
                let negative = value < 0;
                let mut magnitude = value.unsigned_abs();
                loop {
                    at -= 1;
                    bytes[at] = b'0' + (magnitude % 10) as u8;
                    magnitude /= 10;
                    if magnitude == 0 {
                        break;
                    }
                }
                if negative {
                    at -= 1;
                    bytes[at] = b'-';
                }
                Self { bytes, start: at }
            }
        }
        impl core::ops::Deref for Decimal {
            type Target = [u8];
            fn deref(&self) -> &[u8] {
                &self.bytes[self.start..]
            }
        }
    }

    fn exit_warm_thread() -> ! {
        // SAFETY: SYS_EXIT terminates only the calling thread. Its static
        // stack is never handed out again, even if exit were refused.
        unsafe { rustos_svc_runtime::syscall::syscall1(SYS_EXIT, 0) };
        loop {
            // timing(terminal): do not compete with fault workers after exit refusal.
            rustos_svc_runtime::syscall::sleep_millis(60_000);
        }
    }

    fn background_identity() -> Option<(u64, u64)> {
        use rustos_svc_runtime::syscall::syscall0;
        // SAFETY: pointer-free syscalls, changing only the caller's class.
        unsafe {
            if syscall0(rustos_user_abi::syscall::SYS_RUSTOS_SCHED_DEMOTE_SELF) != 0 {
                ipc::debug_line("pagerd: library warm demotion refused");
                return None;
            }
            let (pid, tid) = (syscall0(SYS_GETPID), syscall0(SYS_GETTID));
            (pid > 0 && tid > 0).then_some((pid as u64, tid as u64))
        }
    }

    extern "C" fn helper_entry() -> ! {
        let Some(io) = HELPER_IO.claim_once() else {
            ipc::debug_line("pagerd: library warm helper IO already claimed");
            exit_warm_thread();
        };
        let mut host = background_identity().map(|(pid, tid)| VfsHost {
            endpoint: 0,
            pid,
            tid,
            request: &mut io.request,
            response: &mut io.response,
            serial: 0,
        });
        HELPER.serve(host.as_mut(), &mut io.chunk, |host, endpoint| host.endpoint = endpoint);
        exit_warm_thread()
    }

    fn spawn_helper() -> Option<library_warm::WarmHelper<'static>> {
        #[cfg(target_arch = "x86_64")]
        if WORKER_GATE.all_started_hint() {
            // SAFETY: `ThreadStacks::try_spawn_once` exclusively owns slot 0
            // for `helper_entry`, which never returns.
            let spawned = HELPER_STACK.try_spawn_once(0, |top| unsafe {
                rustos_svc_runtime::worker::spawn(top, helper_entry)
            });
            if spawned.is_ok() {
                return HELPER.connect();
            }
        }
        None
    }

    extern "C" fn entry() -> ! {
        let Some(buffers) = BUFFERS.claim_once() else {
            ipc::debug_line("pagerd: library warm buffers already claimed");
            exit_warm_thread();
        };
        ipc::debug_bytes(b"pagerd: library warm thread started\n");
        let Some((pid, tid)) = background_identity() else {
            ipc::debug_line("pagerd: library warm background thread unavailable");
            exit_warm_thread();
        };
        let mut helper = spawn_helper();
        if helper.is_none() {
            ipc::debug_line("pagerd: library warm helper unavailable, warming serially");
        }
        let mut last_endpoint = 0_i64;
        let mut last_host_error = 0_i32;
        let mut settled = false;
        // Custody lives in `BUFFERS` (off the worker stack) and outlives retried
        // runs: an object sealed by an earlier, interrupted run stays tracked.
        let custody = &mut buffers.custody;
        let mut host = VfsHost {
            endpoint: 0,
            pid,
            tid,
            request: &mut buffers.io.request,
            response: &mut buffers.io.response,
            serial: 0,
        };
        // Preserve the former 60-second startup budget while parking on the
        // endpoint publication rather than probing it four times a second.
        let deadline = rustos_svc_runtime::syscall::monotonic_nanos()
            .saturating_add(RETRY_MS * u64::from(MAX_ATTEMPTS) * 1_000_000);
        for _ in 0..MAX_ATTEMPTS {
            let now = rustos_svc_runtime::syscall::monotonic_nanos();
            if now >= deadline { break; }
            let timeout_ms = ((deadline - now).saturating_add(999_999) / 1_000_000)
                .min(rustos_user_abi::syscall::IPC_WAIT_SERVICE_ENDPOINT_MAX_TIMEOUT_MS);
            let args = library_warm::vfs_endpoint_wait_args(timeout_ms);
            // SAFETY: the initialized request remains live for the synchronous syscall.
            let endpoint = unsafe { rustos_svc_runtime::syscall::syscall1(
                rustos_user_abi::syscall::SYS_RUSTOS_IPC_WAIT_SERVICE_ENDPOINT,
                (&args as *const _) as u64,
            ) };
            last_endpoint = endpoint;
            if endpoint == -110 { continue; } // The bounded wait reached its deadline.
            if endpoint <= 0 {
                // timing(backoff): failed admission is not a readiness observation.
                rustos_svc_runtime::syscall::sleep_millis(RETRY_MS);
                continue;
            }
            host.endpoint = endpoint as u64;
            let peer = helper.as_mut().map(|peer| (peer, host.endpoint));
            match library_warm::warm(
                &mut host, &mut buffers.manifest, &mut buffers.io.chunk, custody, peer,
            ) {
                Ok(report) => {
                    settled = true;
                    if report.sealed > 0 || report.present > 0 {
                        ipc::debug_line("pagerd: library cache warmed");
                        if report.refused > 0 {
                            // Rows are skipped one by one; name how many and
                            // the first cause so a partial cache is visible.
                            let (stage, code) = report
                                .first_refusal
                                .map_or((-1, 0), |skip| (skip.stage as i64, skip.code));
                            let mut line = [0_u8; 112];
                            let mut at = 0;
                            for part in [
                                &b"pagerd: library cache warm partial sealed="[..],
                                &decimal(i64::from(report.sealed))[..],
                                &b" refused="[..],
                                &decimal(i64::from(report.refused))[..],
                                &b" stage="[..],
                                &decimal(stage)[..],
                                &b" code="[..],
                                &decimal(code)[..],
                            ] {
                                let take = part.len().min(line.len() - at);
                                line[at..at + take].copy_from_slice(&part[..take]);
                                at += take;
                            }
                            if let Ok(text) = core::str::from_utf8(&line[..at]) {
                                ipc::debug_line(text);
                            }
                        }
                    } else {
                        // Name the first refused row once: stage is the
                        // `library_warm::Stage` ordinal, code its errno.
                        let (stage, code) = report
                            .first_refusal
                            .map_or((-1, 0), |skip| (skip.stage as i64, skip.code));
                        let mut line = [0_u8; 96];
                        let mut at = 0;
                        for part in [
                            &b"pagerd: library cache warm sealed nothing stage="[..],
                            &decimal(stage)[..],
                            &b" code="[..],
                            &decimal(code)[..],
                            &b" refused="[..],
                            &decimal(i64::from(report.refused))[..],
                        ] {
                            let take = part.len().min(line.len() - at);
                            line[at..at + take].copy_from_slice(&part[..take]);
                            at += take;
                        }
                        if let Ok(text) = core::str::from_utf8(&line[..at]) {
                            ipc::debug_line(text);
                        }
                    }
                    break;
                }
                Err(library_warm::WarmError::Manifest) => {
                    settled = true;
                    ipc::debug_line("pagerd: library cache manifest refused");
                    break;
                }
                Err(library_warm::WarmError::Host(errno)) => last_host_error = errno,
            }
            // timing(backoff): the ready endpoint could not complete the warm
            // pass; retry a failed attempt.
            rustos_svc_runtime::syscall::sleep_millis(RETRY_MS);
        }
        // Every admitted job has transferred its terminal result, even on error.
        drop(helper);
        if !settled {
            // Exhausted retries: never fail silently, name the last cause.
            let mut line = [0_u8; 96];
            let mut at = 0;
            for part in [
                &b"pagerd: library warm gave up vfsd-endpoint="[..],
                &decimal(last_endpoint)[..],
                &b" host-error="[..],
                &decimal(last_host_error as i64)[..],
            ] {
                let take = part.len().min(line.len() - at);
                line[at..at + take].copy_from_slice(&part[..take]);
                at += take;
            }
            if let Ok(text) = core::str::from_utf8(&line[..at]) {
                ipc::debug_line(text);
            }
        }
        // The process lives for the service. From here this thread is the
        // cache custodian: it gives warmed objects back, coldest first, when
        // the kernel reports memory pressure. Retirement is policy (here);
        // ring0 frees only frames no mapping or pin still holds.
        let mut lowest_free = u64::MAX;
        let mut announced = false;
        let wake = rustos_svc_runtime::notify_wait::NotifyWait::create().ok();
        if wake.is_none() {
            ipc::debug_line("pagerd: pressure wake endpoint unavailable, pacing reclaim");
        }
        let mut subscribed = false;
        let mut subscribe_reported = false;
        let mut rearm_at_ns = 0_u64;
        loop {
            let sampled = (KernelReclaim).pressure();
            // Armed from the first sample (it carries the reserve) and again once
            // per backstop interval; the kernel replaces an earlier registration.
            // Arming latches the endpoint (it is the ownership probe), so arming
            // on every turn made the wait below return at once and turned this
            // thread into a permanent busy loop.
            let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
            let armable = sampled
                .as_ref()
                .ok()
                .filter(|sample| sample.high_water() != 0)
                .filter(|_| !subscribed || now_ns >= rearm_at_ns);
            if let (Some(sample), Some(wake)) = (armable, wake.as_ref()) {
                match pager_rendezvous::library_pressure_subscribe(wake.endpoint(), sample.high_water()) {
                    Ok(()) => {
                        subscribed = true;
                        rearm_at_ns = now_ns.saturating_add(RECLAIM_BACKSTOP_MS * 1_000_000);
                    }
                    Err(errno) => {
                        subscribed = false;
                        if !core::mem::replace(&mut subscribe_reported, true) {
                            let _ = errno;
                            ipc::debug_line("pagerd: pressure subscription rejected, pacing reclaim");
                        }
                    }
                }
            }
            if let Ok(sample) = sampled {
                if !announced || sample.free_pages < lowest_free / 2 {
                    announced = true;
                    lowest_free = lowest_free.min(sample.free_pages);
                    let mut line = [0_u8; 128];
                    let mut at = 0;
                    for part in [
                        &b"pagerd: library custodian sample free="[..],
                        &decimal(sample.free_pages as i64)[..],
                        &b" min="[..],
                        &decimal(sample.min_free_pages as i64)[..],
                        &b" kept="[..],
                        &decimal(custody.objects() as i64)[..],
                    ] {
                        let take = part.len().min(line.len() - at);
                        line[at..at + take].copy_from_slice(&part[..take]);
                        at += take;
                    }
                    if let Ok(text) = core::str::from_utf8(&line[..at]) {
                        ipc::debug_line(text);
                    }
                }
                if let Some(done) =
                    library_custody::reclaim_with_pressure(custody, &mut KernelReclaim, sample)
                {
                    let mut line = [0_u8; 112];
                    let mut at = 0;
                    for part in [
                        &b"pagerd: library cache reclaimed objects="[..],
                        &decimal(i64::from(done.objects))[..],
                        &b" pages="[..],
                        &decimal(done.pages as i64)[..],
                        &b" free="[..],
                        &decimal(done.free_pages as i64)[..],
                        &b" kept="[..],
                        &decimal(custody.objects() as i64)[..],
                    ] {
                        let take = part.len().min(line.len() - at);
                        line[at..at + take].copy_from_slice(&part[..take]);
                        at += take;
                    }
                    if let Ok(text) = core::str::from_utf8(&line[..at]) {
                        ipc::debug_line(text);
                    }
                }
            }
            if custody.objects() == 0 {
                // Nothing held to reclaim; stop sampling until service teardown.
                loop {
                    // timing(park): no reclaimable objects remain; sleep until service teardown
                    rustos_svc_runtime::syscall::sleep_millis(60_000);
                }
            }
            // Calm and the kernel latch released: only an edge (or the backstop)
            // can change anything. Otherwise re-read at the reclaim pace.
            let engaged = match &sampled {
                Ok(sample) => sample.engaged(),
                Err(_) => true,
            };
            let wait_ms = if engaged || !subscribed { RECLAIM_PACE_MS } else { RECLAIM_BACKSTOP_MS };
            match wake.as_ref() {
                Some(wake) => wake.wait(wait_ms),
                // timing(backoff): no endpoint could be created; reclaim keeps its pace.
                None => rustos_svc_runtime::syscall::sleep_millis(wait_ms),
            }
        }
    }

    /// The kernel half of the retention pass: read-only counters and retire.
    struct KernelReclaim;
    impl ReclaimHost for KernelReclaim {
        fn pressure(&mut self) -> Result<Pressure, i64> {
            pager_rendezvous::library_pressure().map(|wire| Pressure {
                free_pages: wire.free_pages,
                min_free_pages: wire.min_free_pages,
                watermark_denials: wire.watermark_denials,
                kernel_low: wire.pressure_low != 0,
            })
        }
        fn retire(&mut self, object: u64) -> Result<(), i64> {
            pager_rendezvous::library_retire(object).map(|_| ())
        }
    }

    // Each fault-serving thread exclusively owns its own `FAULT_IO[slot]`.
    // Do not borrow the warm thread's buffers or put large VFS wires on stacks.
    struct FaultIo {
        request: VfsIpcRequest,
        response: VfsIpcResponse,
        endpoint: u64,
        serial: u64,
    }
    // SAFETY: all fields are integer-only wires, arrays or integers.
    static FAULT_IO: [rustos_svc_runtime::static_storage::OwnerSlot<FaultIo>; FAULT_WORKER_SLOTS] =
        [const { unsafe { rustos_svc_runtime::static_storage::OwnerSlot::new_zeroed() } };
            FAULT_WORKER_SLOTS];

    pub(super) fn resolve_file(dispatch: PagerFaultDispatchWire, worker_slot: usize) -> rustos_user_abi::pager::PagerFaultReplyWire {
        use rustos_user_abi::pager::*;
        let r = dispatch.request;
        let mut reply = PagerFaultReplyWire {
            version: PAGER_FAULT_ABI_VERSION, action: PAGER_ACTION_DENY,
            fault_token: r.fault_token, process_generation: r.process_generation,
            task_generation: r.task_generation, mm_generation: r.mm_generation,
            vma_generation: r.vma_generation, pager_epoch: r.object.pager_epoch,
            disposition: 1, map_run_pages: 1, ..Default::default()
        };
        if !dispatch.is_canonical() { return reply; }
        let run = dispatch.map_run_pages_offered.min((VFS_LIBRARY_READ_MAX_BYTES / 4096) as u32);
        match file_source(r, run, worker_slot) {
            Ok(token) if token != 0 => {
                reply.action = PAGER_ACTION_MAP_COW;
                reply.disposition = 0;
                reply.frame_capability = token;
                reply.frame_rights = dispatch.granted_frame_rights;
                reply.source_generation = r.object.backing_generation;
                reply.map_run_pages = u64::from(run);
            }
            Err(errno) => {
                reply.disposition = errno.unsigned_abs().max(1);
                if matches!(errno, -11 | -16 | -110) {
                    reply.action = PAGER_ACTION_RETRY_AFTER;
                    reply.disposition = 0;
                    reply.replay_generation = r.fault_token;
                }
            }
            _ => {}
        }
        reply
    }

    /// Cap concurrent cold VFS fault reads to at most half of the 4-worker pool
    /// so control operations (`BACKING_OBJECT`/`RELEASE_OBJECT`/`PROTECT_OBJECT`)
    /// and anonymous first-touch faults always retain dedicated worker capacity.
    const COLD_VFS_MAX_CONCURRENT: usize = 2;
    static COLD_VFS_IN_FLIGHT: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    struct ColdVfsPermit;

    impl ColdVfsPermit {
        fn try_acquire() -> Option<Self> {
            let mut cur = COLD_VFS_IN_FLIGHT.load(Ordering::Acquire);
            while cur < COLD_VFS_MAX_CONCURRENT {
                match COLD_VFS_IN_FLIGHT.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(Self),
                    Err(observed) => cur = observed,
                }
            }
            None
        }
    }

    impl Drop for ColdVfsPermit {
        fn drop(&mut self) {
            COLD_VFS_IN_FLIGHT.fetch_sub(1, Ordering::Release);
        }
    }

    fn file_source(r: rustos_user_abi::pager::PagerFaultRequestWire, run: u32, worker_slot: usize) -> Result<u64, i64> {
        use rustos_user_abi::syscall::{LibraryFaultReadWire, VFS_IPC_PATH_CAPACITY, IPC_SERVICE_VFSD};
        if rustos_svc_runtime::syscall::monotonic_nanos() >= r.deadline_ns {
            return Err(-110);
        }

        let mut plan = LibraryFaultReadWire { file: Default::default(), path_len: 0, path: [0; VFS_IPC_PATH_CAPACITY] };
        let hit = pager_rendezvous::library_fault_query(r.fault_token, &mut plan)?;
        if hit != 0 { return Ok(hit); }
        let _cold_vfs_permit = ColdVfsPermit::try_acquire().ok_or(-16_i64)?;
        let path = core::str::from_utf8(plan.path.get(..plan.path_len as usize).ok_or(-22_i64)?).map_err(|_| -22_i64)?;
        let want = (plan.file.len.checked_sub(r.object_offset).ok_or(-22_i64)?).min(u64::from(run) * 4096) as usize;
        if want == 0 || !plan.file.allows_demand_map() { return Err(-22); }
        let Some(mut io_guard) = FAULT_IO[worker_slot].try_borrow() else {
            return Err(-16);
        };
        let io = &mut *io_guard;
        // SAFETY: getpid/gettid have no pointer arguments.
        let (pid, tid) = unsafe { (rustos_svc_runtime::syscall::syscall0(SYS_GETPID), rustos_svc_runtime::syscall::syscall0(SYS_GETTID)) };
        if pid <= 0 || tid <= 0 { return Err(-3); }
        let mut host = VfsHost { endpoint: 0, pid: pid as u64, tid: tid as u64,
            request: &mut io.request, response: &mut io.response, serial: io.serial };
        // Prepare the wire once so retry preserves even the operation stamp.
        // Only cold LIBRARY_READ can pass through this read-only recovery path.
        host.prepare_read(path, r.object_offset, want, Some((r.deadline_ns, plan.file)))
            .map_err(|errno| -i64::from(errno))?;
        io.serial = host.serial;
        pagerd::cold_vfs_read::call_cold_vfs(
            &mut io.endpoint,
            r.deadline_ns,
            || ipc::lookup_service_endpoint(IPC_SERVICE_VFSD),
            || rustos_svc_runtime::syscall::try_monotonic_nanos().map_err(|_| 5),
            |endpoint, end| {
                debug_assert_eq!(host.request.arg2, end);
                host.endpoint = endpoint;
                host.call_prepared_read()
            },
        ).map_err(|errno| -i64::from(errno))?;
        // Keep the checked bytes in the exclusively-owned response through
        // the synchronous supply; no second worker-local staging copy.
        let (chunk, bytes) = library_warm::decode_vfs_read_reply(host.response, want)
            .map_err(|errno| -i64::from(errno))?;
        if !chunk.attested || chunk.identity != plan.file || chunk.file_len != plan.file.len || chunk.len != want {
            return Err(-5);
        }
        if rustos_svc_runtime::syscall::monotonic_nanos() >= r.deadline_ns {
            return Err(-110);
        }
        pager_rendezvous::library_fault_supply(
            r.fault_token,
            r.object_offset / 4096,
            plan.file,
            bytes,
        )
    }

    struct VfsHost<'a> {
        endpoint: u64,
        pid: u64,
        tid: u64,
        request: &'a mut VfsIpcRequest,
        response: &'a mut VfsIpcResponse,
        serial: u64,
    }

    impl VfsHost<'_> {
        fn prepare_read(
            &mut self,
            path: &str,
            offset: u64,
            wanted: usize,
            fault: Option<(u64, rustos_user_abi::syscall::VfsFileIdentityWire)>,
        ) -> Result<(), i32> {
            if path.len() > self.request.path.len() || wanted > VFS_LIBRARY_READ_MAX_BYTES {
                return Err(22);
            }
            self.serial += 1;
            self.request.version = VFS_IPC_ABI_VERSION;
            self.request.op = VFS_IPC_OP_LIBRARY_READ;
            self.request.flags = 0;
            self.request.pid = self.pid;
            self.request.tid = self.tid;
            self.request.session_handle = 0;
            self.request.uid = 0;
            self.request.gid = 0;
            self.request.euid = 0;
            self.request.egid = 0;
            self.request.fd = 0;
            self.request.dirfd = 0;
            self.request.remote_id = 0;
            self.request.arg0 = offset;
            self.request.arg1 = wanted as u64;
            self.request.arg2 = fault.map_or(0, |(end, _)| end);
            self.request.arg3 = 0;
            self.request.operation_hi = self.pid;
            self.request.operation_lo = self.serial;
            self.request.path_len = path.len() as u32;
            self.request.payload_len = 0;
            if let Some((_, identity)) = fault {
                let bytes = identity.to_bytes();
                self.request.payload[..bytes.len()].copy_from_slice(&bytes);
                self.request.payload_len = bytes.len() as u32;
            }
            self.request.path[..path.len()].copy_from_slice(path.as_bytes());
            Ok(())
        }

        fn call_prepared_read(&mut self) -> Result<(), pagerd::cold_vfs_read::CallError> {
            self.call_prepared_read_before(self.request.arg2)
        }

        fn call_prepared_read_before(&mut self, end: u64) -> Result<(), pagerd::cold_vfs_read::CallError> {
            use pagerd::cold_vfs_read::CallError;
            // The transport takes whole milliseconds; don't mint a new
            // millisecond if the fault budget is almost exhausted.
            let timeout_ms = if end == 0 {
                CALL_LIMIT_MS
            } else {
                let now = rustos_svc_runtime::syscall::try_monotonic_nanos()
                    .map_err(|_| CallError::Protocol(5))?;
                let remaining_ms = end.saturating_sub(now) / 1_000_000;
                if remaining_ms == 0 {
                    return Err(CallError::Protocol(110));
                }
                remaining_ms.min(CALL_LIMIT_MS)
            };
            let got = if self.request.arg2 != 0 {
                use rustos_user_abi::syscall::{IpcCallWithHandlesArgs, SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED};
                let mut fd_count = 0_u16;
                // The no-descriptor handle ABI explicitly chooses queued
                // authority. Bounded exact reads and immutable discovery
                // have separate VFS workers, not the receiving task.
                let args = IpcCallWithHandlesArgs {
                    endpoint: self.endpoint,
                    request_ptr: (self.request as *const VfsIpcRequest) as u64,
                    request_len: size_of::<VfsIpcRequest>() as u64,
                    reply_ptr: (self.response as *mut VfsIpcResponse) as u64,
                    reply_capacity: size_of::<VfsIpcResponse>() as u64,
                    recv_fd_count_ptr: (&mut fd_count as *mut u16) as u64,
                    ..IpcCallWithHandlesArgs::default()
                };
                // SAFETY: both buffers and fd_count are disjoint, exclusive and
                // live for the call; both descriptor capacities are zero.
                let got = unsafe {
                    rustos_svc_runtime::syscall::syscall2(
                        SYS_RUSTOS_IPC_CALL_WITH_HANDLES_BOUNDED,
                        (&args as *const IpcCallWithHandlesArgs) as u64,
                        timeout_ms,
                    )
                };
                if fd_count != 0 { return Err(CallError::Protocol(71)); }
                got
            } else {
                // SAFETY: both buffers are exclusive, fixed-size and outlive the call.
                unsafe {
                    ipc::call_bounded(
                        self.endpoint,
                        (self.request as *const VfsIpcRequest).cast::<u8>(),
                        size_of::<VfsIpcRequest>(),
                        (self.response as *mut VfsIpcResponse).cast::<u8>(),
                        size_of::<VfsIpcResponse>(),
                        timeout_ms,
                    )
                }
            };
            if got < 0 {
                return Err(CallError::Transport(got.unsigned_abs() as i32));
            }
            let got = got as usize;
            let header_bytes = rustos_user_abi::syscall::VFS_IPC_RESPONSE_HEADER_BYTES;
            let valid_exact = got >= header_bytes
                && self.response.payload_len as usize <= self.response.payload.len()
                && got == header_bytes + self.response.payload_len as usize
                && (self.response.status == 0 || self.response.payload_len == 0);
            if got != size_of::<VfsIpcResponse>() && !valid_exact {
                return Err(CallError::Protocol(71));
            }
            Ok(())
        }
    }

    impl WarmHost for VfsHost<'_> {
        fn read(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<ReadChunk, i32> {
            self.prepare_read(path, offset, out.len(), None)?;
            let now = rustos_svc_runtime::syscall::try_monotonic_nanos().map_err(|_| 5)?;
            let end = now.checked_add(CALL_LIMIT_MS * 1_000_000).ok_or(75)?;
            self.request.arg2 = end;
            self.request.arg3 = VFS_LIBRARY_READ_DETACHED_WARM;
            // Concurrent warm streams have independent serial counters.
            self.request.operation_hi = self.tid;
            self.call_prepared_read().map_err(pagerd::cold_vfs_read::CallError::errno)?;
            // Unsupported backings retain the original path semantics. A
            // timeout, restart, stale mount or partial read is never replayed
            // as a path-only read.
            if self.response.status == 95 {
                self.request.arg2 = 0;
                self.request.arg3 = 0;
                self.call_prepared_read_before(end).map_err(pagerd::cold_vfs_read::CallError::errno)?;
            }
            let (chunk, bytes) = library_warm::decode_vfs_read_reply(self.response, out.len())?;
            out[..chunk.len].copy_from_slice(bytes);
            Ok(chunk)
        }

        fn create(&mut self, identity: LibraryIdentityWire) -> Result<u64, i64> {
            pager_rendezvous::library_create(identity)
        }
        fn supply(&mut self, object: u64, page: u64, bytes: &[u8]) -> Result<(), i64> {
            pager_rendezvous::library_supply_page(object, page, bytes)
        }
        fn seal(&mut self, object: u64) -> Result<(), i64> {
            pager_rendezvous::library_seal(object)
        }
        fn retire(&mut self, object: u64) {
            let _ = pager_rendezvous::library_retire(object);
        }
    }
}
