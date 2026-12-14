//! Device namespace, open-rights, and ioctl-routing policy service.
//!
//! - **Owner:** `devmgrd` owns device discovery names and the device policy
//!   decision; `sessiond` and `uiserver` own their delegated policy classes.
//! - **Boundary:** IPC sender identity, envelopes, paths, device IDs, rights,
//!   ioctl numbers, nested replies, and delegated service epochs are untrusted.
//! - **Lifecycle:** Admit one request, delegate through a bounded worker when
//!   required, validate the exact reply, then commit through the kernel broker.
//! - **Concurrency:** The fixed worker pool and queue bound nested policy calls;
//!   receive progress never waits behind an unbounded delegated request.
//! - **Failure:** Queue saturation, owner loss, timeout, malformed reply, or
//!   broker rejection returns an explicit error without granting a handle.
//! - **Forbidden:** No caller-selected route, silent direct fallback, rights
//!   widening, guessed owner identity, or unbounded policy worker creation.
//! - **Evidence:** `commercial-envelope`, `service-call-authority`.
mod app_buffer;
mod render_policy;
use std::collections::HashMap;
use std::io::Write;
use std::mem::size_of;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustos_user_abi::syscall::{
    COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_EVENT_SUBSCRIBE, COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_MAP,
    COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_OPEN, COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_REGISTRY,
    COMMERCIAL_MAX_DEVMGRD_OP_IOCTL_AUTHORIZE, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION,
    COMMERCIAL_MAX_PROTOCOL_DEVMGRD, COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS,
    COMMERCIAL_MAX_PROTOCOL_SESSIOND, COMMERCIAL_MAX_PROTOCOL_UISERVER,
    COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE, COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS,
    COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH, COMMERCIAL_MAX_UISERVER_OP_DISPLAY_METADATA,
    COMMERCIAL_MAX_UISERVER_OP_PRESENT_POLICY, COMMERCIAL_MAX_UISERVER_OP_SURFACE_POLICY,
    CommercialMaxCapabilityLeaseWire, CommercialMaxProtocolDescriptorWire,
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, DEVMGRD_DEVICE_ACCESS_EVDEV,
    DEVMGRD_DEVICE_ACCESS_NATIVE, DEVMGRD_DEVICE_ID_CONSOLE, DEVMGRD_DEVICE_ID_DISPLAY,
    DEVMGRD_DEVICE_ID_INPUT, DEVMGRD_DEVICE_RIGHT_ADMIN, DEVMGRD_DEVICE_RIGHT_IOCTL,
    DEVMGRD_DEVICE_RIGHT_MAP, DEVMGRD_DEVICE_RIGHT_READ, DEVMGRD_DEVICE_RIGHT_TRANSFER,
    DEVMGRD_DEVICE_RIGHT_WRITE, DEVMGRD_IOCTL_LINUX_TTY_FIONREAD, DEVMGRD_IOCTL_LINUX_TTY_TCGETS,
    DEVMGRD_IOCTL_LINUX_TTY_TCSETS, DEVMGRD_IOCTL_LINUX_TTY_TCSETSF,
    DEVMGRD_IOCTL_LINUX_TTY_TCSETSW, DEVMGRD_IOCTL_ROUTE_DEVMGRD, DEVMGRD_IOCTL_ROUTE_DIRECT,
    DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT, DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY, DEVMGRD_IPC_ABI_VERSION,
    DEVMGRD_IPC_OP_IOCTL_AUTHORIZE, DEVMGRD_IPC_OP_IOCTL_ROUTE, DEVMGRD_IPC_OP_LOOKUP,
    DEVMGRD_IPC_OP_OPEN, DEVMGRD_IPC_OP_READDIR, DEVMGRD_MAX_DIR_ENTRIES, DEVMGRD_NAME_CAPACITY,
    DEVMGRD_NODE_KIND_DEVICE, DEVMGRD_NODE_KIND_DIR, DevmgrdDeviceIoctlRequest,
    DevmgrdDeviceIoctlResponse, DevmgrdDeviceOpenRequest, DevmgrdDeviceOpenResponse,
    DevmgrdIpcRequest, DevmgrdIpcResponse, DevmgrdNodeEntry, DevmgrdRenderPolicyRequest,
    DevmgrdRenderPolicyResponse, IPC_ABI_VERSION, IPC_MAX_INLINE_BYTES,
    IPC_SERVICE_DEVMGRD, IPC_SERVICE_SESSIOND, IPC_SERVICE_UISERVER, IpcReplyWithHandlesArgs,
    RustosDeviceIoctlBrokerArgs, RustosDeviceOpenBrokerArgs, RustosIpcValidateServiceOwnerArgs,
    SYS_RUSTOS_DEVICE_IOCTL_BROKER, SYS_RUSTOS_DEVICE_OPEN_BROKER, SYS_RUSTOS_IPC_CALL_BOUNDED,
    SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT,
    SYS_RUSTOS_IPC_RECV_WITH_SENDER, SYS_RUSTOS_IPC_REPLY, SYS_RUSTOS_IPC_REPLY_WITH_HANDLES,
    SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER, identity_is_exact_sender,
};

use rustos_user_abi::deadline::{AbsoluteDeadline, NANOS_PER_MILLI};

const RECV_BACKOFF: Duration = Duration::from_millis(10);
const SYS_GETPID: u64 = 39;
const SYS_GETTID: u64 = 186;
const SESSIOND_IOCTL_WORKERS: usize = 4;
const UISERVER_IOCTL_WORKERS: usize = 1;
const IOCTL_WORKER_QUEUE_CAPACITY: usize = 8;
// Include active calls as well as queued calls; each provider has its own quota.
const IOCTL_PER_CALLER_LIMIT: usize = 2;
const IOCTL_POLICY_BUDGET_MS: u64 = rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;

static REPLY_FAILURE_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();
static IOCTL_REPLY_FAILURE_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();

struct IoctlWork {
    reply_cap: u64,
    request: DevmgrdDeviceIoctlRequest,
    deadline: AbsoluteDeadline,
    _permit: IoctlPermit,
}

#[derive(Default)]
struct IoctlAdmission {
    callers: Mutex<HashMap<u64, usize>>,
}

struct IoctlPermit {
    admission: Arc<IoctlAdmission>,
    pid: u64,
}

impl IoctlAdmission {
    fn try_acquire(self: &Arc<Self>, pid: u64) -> Option<IoctlPermit> {
        let mut callers = self.callers.lock().unwrap_or_else(|e| e.into_inner());
        let count = callers.entry(pid).or_default();
        if *count >= IOCTL_PER_CALLER_LIMIT {
            return None;
        }
        *count += 1;
        Some(IoctlPermit { admission: Arc::clone(self), pid })
    }
}

impl Drop for IoctlPermit {
    fn drop(&mut self) {
        let mut callers = self.admission.callers.lock().unwrap_or_else(|e| e.into_inner());
        let count = callers.get_mut(&self.pid).expect("live ioctl permit");
        *count -= 1;
        if *count == 0 {
            callers.remove(&self.pid);
        }
    }
}

struct IoctlWorkers {
    senders: Vec<SyncSender<IoctlWork>>,
    next_worker: AtomicUsize,
    admission: Arc<IoctlAdmission>,
}

fn start_supervisor_heartbeat()->Result<(),std::io::Error>{
    // Exact-incarnation slow control. This independent worker does not own
    // service request locks, fd handles or a fast syscall path.
    thread::Builder::new().name("devmgrd-health".into())
        .spawn(||{
            let mut heartbeat=rustos_svc_runtime::heartbeat::Heartbeat::new(
                rustos_user_abi::syscall::IPC_SERVICE_DEVMGRD,
            );
            loop {
                let now=rustos_svc_runtime::syscall::monotonic_nanos();
                let _=heartbeat.poll(now);
                // timing(heartbeat): rootd health pulse cadence well inside 2s HEARTBEAT_INTERVAL_MS.
                thread::sleep(Duration::from_millis(1_000));
            }
        }).map(|_|())
}

fn main() {
    debug_line("devmgrd: service start");
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES as u64, 0);
    if endpoint < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "devmgrd: endpoint create failed errno={}",
            -endpoint
        );
        return;
    }
    // Registration publishes this service as callable, so everything a call
    // needs must already exist. Spawning the ioctl workers afterwards left a
    // window in which the endpoint was advertised but nothing could serve it,
    // and a caller bound by the 100 ms interactive deadline expired inside
    // that window. The caller then abandoned its reply capability, this
    // service's late reply was rejected, and the capability it carried was
    // never installed, which surfaced much later as a permission error.
    let worker_pools = start_ioctl_workers("sessiond", SESSIOND_IOCTL_WORKERS).and_then(|session| {
        start_ioctl_workers("uiserver", UISERVER_IOCTL_WORKERS).map(|display| (session, display))
    });
    let (sessiond_workers, uiserver_workers) = match worker_pools {
        Ok(workers) => workers,
        Err(errno) => {
            // A worker spawn failure previously panicked inside thread::spawn,
            // hiding the actual clone errno behind initd's ESRCH. No endpoint
            // has been registered yet; fail closed without partial admission.
            debug_line(&format!("devmgrd: fatal ioctl worker spawn failed errno={errno}"));
            return;
        }
    };
    // Separates a stall in thread creation from one in endpoint registration.
    debug_line("devmgrd: ioctl workers started");
    let app_buffers = match app_buffer::start() {
        Ok(worker) => worker,
        Err(errno) => {
            debug_line(&format!("devmgrd: fatal app-buffer worker spawn failed errno={errno}"));
            return;
        }
    };
    let render_policy = render_policy::RenderPolicyManager::new();
    let register =
        rustos_svc_runtime::ipc::register_service_endpoint(IPC_SERVICE_DEVMGRD, endpoint as u64);
    if register < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "devmgrd: endpoint register failed errno={}",
            -register
        );
        return;
    }

    debug_line("devmgrd: device policy endpoint registered");
    if let Err(error)=start_supervisor_heartbeat() {
        debug_line(&format!("devmgrd: heartbeat admission failed {error}"));
        return;
    }
    serve(
        endpoint as u64,
        &sessiond_workers,
        &uiserver_workers,
        &app_buffers,
        &render_policy,
    );
}

fn start_ioctl_workers(owner: &'static str, count: usize) -> Result<IoctlWorkers, i32> {
    let mut senders = Vec::with_capacity(count);
    let mut receivers = Vec::with_capacity(count);
    for _ in 0..count {
        let (sender, receiver) = mpsc::sync_channel::<IoctlWork>(IOCTL_WORKER_QUEUE_CAPACITY);
        senders.push(sender);
        receivers.push(receiver);
    }
    for (index, receiver) in receivers.into_iter().enumerate() {
        thread::Builder::new()
            .name(format!("devmgrd-{owner}-ioctl-{index}"))
            .spawn(move || ioctl_worker(owner, receiver))
            .map_err(|err| err.raw_os_error().unwrap_or(libc::EAGAIN))?;
    }
    Ok(IoctlWorkers {
        senders,
        next_worker: AtomicUsize::new(0),
        admission: Arc::default(),
    })
}

impl IoctlWorkers {
    fn try_send(&self, mut work: IoctlWork) -> Result<(), u64> {
        for _ in 0..self.senders.len() {
            let index = self.next_worker.fetch_add(1, Ordering::Relaxed) % self.senders.len();
            match self.senders[index].try_send(work) {
                Ok(()) => return Ok(()),
                Err(TrySendError::Full(returned) | TrySendError::Disconnected(returned)) => {
                    work = returned;
                }
            }
        }
        Err(work.reply_cap)
    }
}

fn ioctl_worker(owner: &'static str, receiver: Receiver<IoctlWork>) {
    while let Ok(work) = receiver.recv() {
        let reply = if policy_remaining(work.deadline).is_ok() {
            reply_device_ioctl(work.reply_cap, &work.request, Some(work.deadline))
        } else {
            reply_device_ioctl_status(work.reply_cap, libc::ETIMEDOUT)
        };
        if reply < 0 {
            IOCTL_REPLY_FAILURE_DIAGNOSTICS.record("devmgrd", owner, -reply);
        }
    }
}

const _: () = {
    let r = size_of::<DevmgrdRenderPolicyRequest>();
    assert!(r != size_of::<DevmgrdIpcRequest>());
    assert!(r != size_of::<DevmgrdDeviceOpenRequest>());
    assert!(r != size_of::<DevmgrdDeviceIoctlRequest>());
    assert!(r != size_of::<rustos_user_abi::syscall::DevmgrdAppBufferRequest>());
    assert!(r != size_of::<CommercialMaxProtocolRequest>());
};

fn serve(
    endpoint: u64,
    sessiond_workers: &IoctlWorkers,
    uiserver_workers: &IoctlWorkers,
    app_buffers: &app_buffer::Worker,
    render_policy: &render_policy::RenderPolicyManager,
) {
    // Every accepted request shape is checked against the exact received size
    // before decoding. Reuse the initialized receive area; bytes outside that
    // size are never part of a request, and queued work owns its copied value.
    let mut request = [0_u8; IPC_MAX_INLINE_BYTES];
    loop {
        let mut reply_cap = 0_u64;
        let mut sender_pid = 0_u64;
        let mut sender_tid = 0_u64;
        let received = syscall6(
            SYS_RUSTOS_IPC_RECV_WITH_SENDER,
            endpoint,
            request.as_mut_ptr() as u64,
            request.len() as u64,
            (&mut reply_cap as *mut u64) as u64,
            (&mut sender_pid as *mut u64) as u64,
            (&mut sender_tid as *mut u64) as u64,
        );
        if received < 0 {
            // timing(backoff): fresh receive after an endpoint error; fixed RECV_BACKOFF.
            thread::sleep(RECV_BACKOFF);
            continue;
        }
        // A zero-byte call still owns a live one-shot reply capability; only an
        // empty wake without one may be skipped. Otherwise it falls through to
        // the `EINVAL` arm below instead of stranding the caller until its
        // deadline.
        if empty_receive_without_reply(received, reply_cap) {
            // timing(backoff): an empty wake without a reply capability repeats only
            // on a misbehaving sender; fixed RECV_BACKOFF keeps it from spinning.
            thread::sleep(RECV_BACKOFF);
            continue;
        }

        let reply = match received as usize {
            size if size == size_of::<DevmgrdIpcRequest>() => {
                let request = read_unaligned::<DevmgrdIpcRequest>(&request);
                let response = dispatch_registry_request(&request);
                syscall3(
                    SYS_RUSTOS_IPC_REPLY,
                    reply_cap,
                    (&response as *const DevmgrdIpcResponse) as u64,
                    size_of::<DevmgrdIpcResponse>() as u64,
                )
            }
            size if size == size_of::<DevmgrdDeviceOpenRequest>() => {
                let request = read_unaligned::<DevmgrdDeviceOpenRequest>(&request);
                reply_device_open(reply_cap, &request, sender_pid, sender_tid)
            }
            size if size == size_of::<DevmgrdDeviceIoctlRequest>() => {
                let request = read_unaligned::<DevmgrdDeviceIoctlRequest>(&request);
                if request.pid == 18
                    && request.request == rustos_user_abi::device::DISPLAY_IOCTL_GET_INFO
                {
                    debug_line(format!("devmgrd: ui display get-info op={}", request.op).as_str());
                }
                if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
                    reply_device_ioctl_status(reply_cap, libc::EACCES)
                } else if let Some(workers) = match delegated_ioctl_lane(&request, |pid| {
                    process_owns_live_service(pid, IPC_SERVICE_UISERVER)
                }) {
                    Some(IoctlLane::Sessiond) => Some(sessiond_workers),
                    Some(IoctlLane::Uiserver) => Some(uiserver_workers),
                    None => None,
                } {
                    let deadline = AbsoluteDeadline::after(
                        rustos_svc_runtime::syscall::monotonic_nanos(),
                        IOCTL_POLICY_BUDGET_MS * NANOS_PER_MILLI,
                    );
                    if let Some(permit) = workers.admission.try_acquire(sender_pid) {
                        match workers.try_send(IoctlWork { reply_cap, request, deadline, _permit: permit }) {
                            Ok(()) => continue,
                            Err(reply_cap) => reply_device_ioctl_status(reply_cap, libc::EAGAIN),
                        }
                    } else {
                        // Refused before enqueue or any provider mutation.
                        reply_device_ioctl_status(reply_cap, libc::EAGAIN)
                    }
                } else {
                    reply_device_ioctl(reply_cap, &request, None)
                }
            }
            size if size == size_of::<rustos_user_abi::syscall::DevmgrdAppBufferRequest>() => {
                let request =
                    read_unaligned::<rustos_user_abi::syscall::DevmgrdAppBufferRequest>(&request);
                // The kernel stamped pid/tid; they must be the IPC sender.
                if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) {
                    reply_app_buffer_status(reply_cap, libc::EACCES)
                } else {
                    match app_buffers.try_send(app_buffer::Work { reply_cap, request }) {
                        Ok(()) => continue,
                        Err(reply_cap) => reply_app_buffer_status(reply_cap, libc::EAGAIN),
                    }
                }
            }
            size if size == size_of::<DevmgrdRenderPolicyRequest>() => {
                let request = read_unaligned::<DevmgrdRenderPolicyRequest>(&request);
                let response = render_policy.handle(
                    &request,
                    sender_pid,
                    sender_tid,
                    render_node_rights(),
                );
                syscall3(
                    SYS_RUSTOS_IPC_REPLY,
                    reply_cap,
                    (&response as *const DevmgrdRenderPolicyResponse) as u64,
                    size_of::<DevmgrdRenderPolicyResponse>() as u64,
                )
            }
            size if size == size_of::<CommercialMaxProtocolRequest>() => {
                let request = read_unaligned::<CommercialMaxProtocolRequest>(&request);
                reply_commercial_request(reply_cap, &request, sender_pid, sender_tid)
            }
            _ => {
                let response = DevmgrdIpcResponse {
                    status: libc::EINVAL,
                    ..DevmgrdIpcResponse::default()
                };
                syscall3(
                    SYS_RUSTOS_IPC_REPLY,
                    reply_cap,
                    (&response as *const DevmgrdIpcResponse) as u64,
                    size_of::<DevmgrdIpcResponse>() as u64,
                )
            }
        };
        if reply < 0 {
            REPLY_FAILURE_DIAGNOSTICS.record("devmgrd", "ipc", -reply);
        }
    }
}

fn empty_receive_without_reply(received: i64, reply_cap: u64) -> bool {
    received == 0 && reply_cap == 0
}

fn reply_app_buffer_status(reply_cap: u64, status: i32) -> i64 {
    let response = rustos_user_abi::syscall::DevmgrdAppBufferResponse {
        version: rustos_user_abi::syscall::APP_BUFFER_IPC_VERSION,
        status,
    };
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const rustos_user_abi::syscall::DevmgrdAppBufferResponse) as u64,
        size_of::<rustos_user_abi::syscall::DevmgrdAppBufferResponse>() as u64,
    )
}

fn reply_commercial_request(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> i64 {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = if !request.subject_is_exact_sender(sender_pid, sender_tid) {
        libc::EACCES
    } else {
        validate_commercial_request(request)
            .and_then(|_| dispatch_commercial_request(request, &mut response))
            .err()
            .unwrap_or(0)
    };
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    )
}

fn reply_device_ioctl(
    reply_cap: u64,
    request: &DevmgrdDeviceIoctlRequest,
    deadline: Option<AbsoluteDeadline>,
) -> i64 {
    if request.op == DEVMGRD_IPC_OP_IOCTL_ROUTE {
        return reply_ioctl_route(reply_cap, request);
    }
    let mut response = DevmgrdDeviceIoctlResponse {
        version: DEVMGRD_IPC_ABI_VERSION,
        op: DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
        ..DevmgrdDeviceIoctlResponse::default()
    };
    response.status = if let Some(IoctlPolicyOwner::Sessiond(op)) =
        ioctl_policy_owner(request.request)
    {
        if sessiond_executes_ioctl(request.request) {
            match deadline
                .ok_or(libc::EACCES)
                .and_then(|deadline| call_sessiond_ioctl(op, request, deadline))
            {
                Ok(session_response) => {
                    response.value = session_response.value0;
                    let payload_len = session_response.payload_len as usize;
                    if payload_len <= response.payload.len()
                        && payload_len <= session_response.payload.len()
                    {
                        response.payload_len = session_response.payload_len;
                        response.payload[..payload_len]
                            .copy_from_slice(&session_response.payload[..payload_len]);
                        0
                    } else {
                        libc::EINVAL
                    }
                }
                Err(errno) => {
                    if request.request == rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS {
                        debug_line(
                            format!("devmgrd: console set focus via sessiond failed errno={errno}")
                                .as_str(),
                        );
                    }
                    errno
                }
            }
        } else {
            authorize_and_broker_ioctl(request, &mut response, deadline)
        }
    } else {
        authorize_and_broker_ioctl(request, &mut response, deadline)
    };
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const DevmgrdDeviceIoctlResponse) as u64,
        size_of::<DevmgrdDeviceIoctlResponse>() as u64,
    )
}

fn reply_device_ioctl_status(reply_cap: u64, status: i32) -> i64 {
    let response = DevmgrdDeviceIoctlResponse {
        version: DEVMGRD_IPC_ABI_VERSION,
        op: DEVMGRD_IPC_OP_IOCTL_AUTHORIZE,
        status,
        ..DevmgrdDeviceIoctlResponse::default()
    };
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const DevmgrdDeviceIoctlResponse) as u64,
        size_of::<DevmgrdDeviceIoctlResponse>() as u64,
    )
}

fn reply_ioctl_route(reply_cap: u64, request: &DevmgrdDeviceIoctlRequest) -> i64 {
    let mut response = DevmgrdDeviceIoctlResponse {
        version: DEVMGRD_IPC_ABI_VERSION,
        op: DEVMGRD_IPC_OP_IOCTL_ROUTE,
        ..DevmgrdDeviceIoctlResponse::default()
    };
    response.status = match validate_ioctl_route_request(request) {
        Ok(()) => {
            response.value = ioctl_route(request.request);
            0
        }
        Err(errno) => errno,
    };
    syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const DevmgrdDeviceIoctlResponse) as u64,
        size_of::<DevmgrdDeviceIoctlResponse>() as u64,
    )
}

fn authorize_and_broker_ioctl(
    request: &DevmgrdDeviceIoctlRequest,
    response: &mut DevmgrdDeviceIoctlResponse,
    deadline: Option<AbsoluteDeadline>,
) -> i32 {
    match authorize_ioctl_request(request, deadline) {
        Ok(()) => {
            let args = RustosDeviceIoctlBrokerArgs {
                process_id: request.pid,
                fd: request.fd,
                request: request.request,
                arg: request.arg,
                reserved0: 0,
            };
            let result = syscall1(
                SYS_RUSTOS_DEVICE_IOCTL_BROKER,
                (&args as *const RustosDeviceIoctlBrokerArgs) as u64,
            );
            if result < 0 {
                (-result).try_into().unwrap_or(libc::EIO)
            } else {
                response.value = result as u64;
                0
            }
        }
        Err(errno) => errno,
    }
}

fn dispatch_registry_request(request: &DevmgrdIpcRequest) -> DevmgrdIpcResponse {
    let mut response = DevmgrdIpcResponse {
        op: request.op,
        ..DevmgrdIpcResponse::default()
    };
    response.status = match validate_registry_request(request) {
        Ok(path) => match request.op {
            DEVMGRD_IPC_OP_LOOKUP => lookup_device_node(path, &mut response),
            DEVMGRD_IPC_OP_READDIR => read_device_dir(path, &mut response),
            _ => libc::EINVAL,
        },
        Err(errno) => errno,
    };
    response
}

fn reply_device_open(
    reply_cap: u64,
    request: &DevmgrdDeviceOpenRequest,
    sender_pid: u64,
    sender_tid: u64,
) -> i64 {
    let mut response = DevmgrdDeviceOpenResponse {
        version: DEVMGRD_IPC_ABI_VERSION,
        op: DEVMGRD_IPC_OP_OPEN,
        ..DevmgrdDeviceOpenResponse::default()
    };
    let mut send_fd = -1_i64;
    response.status = match validate_device_open_request(request) {
        Ok(_) if !identity_is_exact_sender(request.pid, request.tid, sender_pid, sender_tid) => {
            libc::EACCES
        }
        Ok(policy) => {
            response.device_id = policy.device_id;
            response.access = policy.access;
            response.rights = policy.rights;
            let args = RustosDeviceOpenBrokerArgs {
                abi_version: DEVMGRD_IPC_ABI_VERSION,
                device_id: policy.device_id,
                access: policy.access,
                reserved0: 0,
                rights: policy.rights,
                open_flags: request.open_flags,
                reserved1: 0,
            };
            let result = syscall1(
                SYS_RUSTOS_DEVICE_OPEN_BROKER,
                (&args as *const RustosDeviceOpenBrokerArgs) as u64,
            );
            if result < 0 {
                (-result).try_into().unwrap_or(libc::EIO)
            } else {
                send_fd = result;
                0
            }
        }
        Err(errno) => errno,
    };
    if response.status != 0 {
        return syscall3(
            SYS_RUSTOS_IPC_REPLY,
            reply_cap,
            (&response as *const DevmgrdDeviceOpenResponse) as u64,
            size_of::<DevmgrdDeviceOpenResponse>() as u64,
        );
    }

    let send_fd_u64 = send_fd as u64;
    let args = IpcReplyWithHandlesArgs {
        reply_cap,
        response_ptr: (&response as *const DevmgrdDeviceOpenResponse) as u64,
        response_len: size_of::<DevmgrdDeviceOpenResponse>() as u64,
        send_fds_ptr: (&send_fd_u64 as *const u64) as u64,
        send_fd_count: 1,
        reserved0: 0,
        reserved1: 0,
    };
    let reply = syscall1(
        SYS_RUSTOS_IPC_REPLY_WITH_HANDLES,
        (&args as *const IpcReplyWithHandlesArgs) as u64,
    );
    if send_fd >= 0 {
        // SAFETY: `send_fd` is the still-owned sender copy returned by this
        // request. The IPC transfer duplicated authority; closing this exact
        // nonnegative descriptor cannot affect the received copy.
        unsafe {
            libc::close(send_fd as libc::c_int);
        }
    }
    reply
}

#[derive(Clone, Copy)]
struct DeviceOpenPolicy {
    device_id: u16,
    access: u16,
    rights: u64,
}

fn validate_device_open_request(
    request: &DevmgrdDeviceOpenRequest,
) -> Result<DeviceOpenPolicy, i32> {
    if request.version != DEVMGRD_IPC_ABI_VERSION
        || request.op != DEVMGRD_IPC_OP_OPEN
        || request.flags != 0
        || request.reserved0 != 0
        || request.pid == 0
        || request.tid == 0
    {
        return Err(libc::EINVAL);
    }
    let path = validate_open_path(request)?;
    device_open_policy(path, request.open_flags)
}

fn device_open_policy(path: &str, open_flags: u64) -> Result<DeviceOpenPolicy, i32> {
    let writable = open_flags & libc::O_ACCMODE as u64 != libc::O_RDONLY as u64;
    match path {
        "/dev/console0" => Ok(DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_CONSOLE,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: native_device_rights(),
        }),
        "/dev/display0" | "/dev/dri/card0" => Ok(DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_DISPLAY,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: native_device_rights(),
        }),
        "/dev/dri/renderD128" => Ok(DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_DISPLAY,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: render_node_rights(),
        }),
        "/dev/input0" if !writable => Ok(DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_INPUT,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: input_read_rights(),
        }),
        "/dev/input/event0" if !writable => Ok(DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_INPUT,
            access: DEVMGRD_DEVICE_ACCESS_EVDEV,
            rights: input_read_rights(),
        }),
        "/dev/input0" | "/dev/input/event0" => Err(libc::EACCES),
        _ => Err(libc::ENOENT),
    }
}

fn validate_open_path(request: &DevmgrdDeviceOpenRequest) -> Result<&str, i32> {
    let len = request.path_len as usize;
    if len == 0 || len > request.path.len() {
        return Err(libc::EINVAL);
    }
    std::str::from_utf8(&request.path[..len]).map_err(|_| libc::EINVAL)
}

fn native_device_rights() -> u64 {
    DEVMGRD_DEVICE_RIGHT_READ
        | DEVMGRD_DEVICE_RIGHT_WRITE
        | DEVMGRD_DEVICE_RIGHT_IOCTL
        | DEVMGRD_DEVICE_RIGHT_ADMIN
        | DEVMGRD_DEVICE_RIGHT_MAP
        | DEVMGRD_DEVICE_RIGHT_TRANSFER
}

fn render_node_rights() -> u64 {
    DEVMGRD_DEVICE_RIGHT_READ
        | DEVMGRD_DEVICE_RIGHT_WRITE
        | DEVMGRD_DEVICE_RIGHT_IOCTL
        | DEVMGRD_DEVICE_RIGHT_MAP
}

fn input_read_rights() -> u64 {
    DEVMGRD_DEVICE_RIGHT_READ | DEVMGRD_DEVICE_RIGHT_TRANSFER
}

fn authorize_ioctl_request(
    request: &DevmgrdDeviceIoctlRequest,
    deadline: Option<AbsoluteDeadline>,
) -> Result<(), i32> {
    if request.version != DEVMGRD_IPC_ABI_VERSION
        || request.op != DEVMGRD_IPC_OP_IOCTL_AUTHORIZE
        || request.flags != 0
        || request.payload_len as usize > request.payload.len()
        || request.reserved1 != 0
        || request.reserved0 != 0
        || request.pid == 0
        || request.tid == 0
    {
        return Err(libc::EINVAL);
    }
    match ioctl_policy_owner(request.request) {
        Some(IoctlPolicyOwner::Sessiond(_)) if sessiond_broker_commits_ioctl(request.request) => {
            Ok(())
        }
        Some(IoctlPolicyOwner::Sessiond(_)) => Err(libc::ENOTTY),
        Some(IoctlPolicyOwner::Uiserver(op)) => {
            // Uiserver is the sole display-policy owner. Re-entering its own
            // receive endpoint for metadata/atlas setup creates a synchronous
            // uiserver -> devmgrd -> uiserver dependency and can hold GPU
            // bootstrap behind an unrelated policy-worker scheduling turn.
            // The kernel-owned service registry is the authority: only the
            // exact current uiserver publication owner gets this delegated
            // self path; every other process still crosses the policy owner.
            if process_owns_live_service(request.pid, IPC_SERVICE_UISERVER) {
                Ok(())
            } else {
                authorize_uiserver_ioctl(op, request.request, deadline.ok_or(libc::EACCES)?)
            }
        }
        None => Err(libc::ENOTTY),
    }
}

fn process_owns_live_service(process_id: u64, service_id: u64) -> bool {
    let args = RustosIpcValidateServiceOwnerArgs {
        abi_version: IPC_ABI_VERSION,
        service_id,
        process_id,
        ..RustosIpcValidateServiceOwnerArgs::default()
    };
    syscall1(
        SYS_RUSTOS_IPC_VALIDATE_SERVICE_OWNER,
        (&args as *const RustosIpcValidateServiceOwnerArgs) as u64,
    ) == 0
}

fn validate_ioctl_route_request(request: &DevmgrdDeviceIoctlRequest) -> Result<(), i32> {
    if request.version != DEVMGRD_IPC_ABI_VERSION
        || request.op != DEVMGRD_IPC_OP_IOCTL_ROUTE
        || request.flags != 0
        || request.arg != 0
        || request.payload_len != 0
        || request.reserved1 != 0
        || request.reserved0 != 0
        || request.pid == 0
        || request.tid == 0
    {
        return Err(libc::EINVAL);
    }
    Ok(())
}

fn sessiond_executes_ioctl(request_number: u64) -> bool {
    matches!(
        request_number,
        rustos_user_abi::console::CONSOLE_IOCTL_GET_STATE
            | rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS
            | rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
            | rustos_user_abi::console::CONSOLE_IOCTL_SEND_INPUT_EVENT
            | rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS
    )
}

fn sessiond_broker_commits_ioctl(request_number: u64) -> bool {
    matches!(
        request_number,
        rustos_user_abi::console::CONSOLE_IOCTL_CREATE_SESSION
            | rustos_user_abi::console::CONSOLE_IOCTL_CLOSE_SESSION
            | rustos_user_abi::console::CONSOLE_IOCTL_BIND_CURRENT_SESSION
            | rustos_user_abi::console::CONSOLE_IOCTL_SET_SESSION_STATE
    )
}

fn call_sessiond_ioctl(
    op: u16,
    ioctl_request: &DevmgrdDeviceIoctlRequest,
    deadline: AbsoluteDeadline,
) -> Result<CommercialMaxProtocolResponse, i32> {
    if ioctl_request.version != DEVMGRD_IPC_ABI_VERSION
        || ioctl_request.op != DEVMGRD_IPC_OP_IOCTL_AUTHORIZE
        || ioctl_request.flags != 0
        || ioctl_request.payload_len as usize > ioctl_request.payload.len()
        || ioctl_request.reserved1 != 0
        || ioctl_request.reserved0 != 0
        || ioctl_request.pid == 0
        || ioctl_request.tid == 0
    {
        return Err(libc::EINVAL);
    }
    let endpoint = syscall1(SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, IPC_SERVICE_SESSIOND);
    if endpoint <= 0 {
        let errno = if endpoint < 0 {
            (-endpoint).try_into().unwrap_or(libc::EIO)
        } else {
            libc::ENOENT
        };
        if ioctl_request.request == rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS {
            debug_line(
                format!("devmgrd: sessiond lookup failed endpoint={endpoint} errno={errno}")
                    .as_str(),
            );
        }
        return Err(errno);
    }
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_SESSIOND;
    request.header.op = op;
    request.header.subject_pid = ioctl_request.pid;
    request.header.subject_tid = ioctl_request.tid;
    request.arg0 = ioctl_request.request;
    request.arg1 = ioctl_request.fd;
    request.arg2 = ioctl_request.session_handle;
    request.payload_len = ioctl_request.payload_len;
    let payload_len = ioctl_request.payload_len as usize;
    request.payload[..payload_len].copy_from_slice(&ioctl_request.payload[..payload_len]);

    let mut response = CommercialMaxProtocolResponse::default();
    let result = call_policy_endpoint(endpoint as u64, &request, &mut response, deadline);
    if result < 0 {
        let errno = (-result) as i32;
        if ioctl_request.request == rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS {
            debug_line(format!("devmgrd: sessiond call failed errno={errno}").as_str());
        }
        return Err(errno);
    }
    if result as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(&request)
    {
        return Err(libc::EINVAL);
    }
    if response.status == 0 {
        Ok(response)
    } else {
        Err(response.status)
    }
}

#[derive(Clone, Copy)]
enum IoctlPolicyOwner {
    Sessiond(u16),
    Uiserver(u16),
}

fn ioctl_policy_owner(request_number: u64) -> Option<IoctlPolicyOwner> {
    match request_number {
        rustos_user_abi::device::DISPLAY_IOCTL_GET_INFO
        | rustos_user_abi::device::DISPLAY_IOCTL_GPU_GET_INFO => Some(IoctlPolicyOwner::Uiserver(
            COMMERCIAL_MAX_UISERVER_OP_DISPLAY_METADATA,
        )),
        rustos_user_abi::device::DISPLAY_IOCTL_CREATE_SURFACE => Some(IoctlPolicyOwner::Uiserver(
            COMMERCIAL_MAX_UISERVER_OP_SURFACE_POLICY,
        )),
        request if ioctl_is_direct_hot_path(request) => Some(
            IoctlPolicyOwner::Uiserver(COMMERCIAL_MAX_UISERVER_OP_PRESENT_POLICY),
        ),
        rustos_user_abi::console::CONSOLE_IOCTL_GET_STATE
        | rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSIONS => Some(
            IoctlPolicyOwner::Sessiond(COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH),
        ),
        rustos_user_abi::console::CONSOLE_IOCTL_SET_FOCUS => Some(IoctlPolicyOwner::Sessiond(
            COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS,
        )),
        rustos_user_abi::console::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
        | rustos_user_abi::console::CONSOLE_IOCTL_SEND_INPUT_EVENT
        | rustos_user_abi::console::CONSOLE_IOCTL_CREATE_SESSION
        | rustos_user_abi::console::CONSOLE_IOCTL_CLOSE_SESSION
        | rustos_user_abi::console::CONSOLE_IOCTL_BIND_CURRENT_SESSION
        | rustos_user_abi::console::CONSOLE_IOCTL_SET_SESSION_STATE => Some(
            IoctlPolicyOwner::Sessiond(COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE),
        ),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IoctlLane {
    Sessiond,
    Uiserver,
}

/// Names only work that can wait on another service. Local route queries,
/// kernel-committed session operations, open and lookup stay on the receiver.
fn delegated_ioctl_lane(
    request: &DevmgrdDeviceIoctlRequest,
    owns_display_policy: impl FnOnce(u64) -> bool,
) -> Option<IoctlLane> {
    if request.op != DEVMGRD_IPC_OP_IOCTL_AUTHORIZE {
        return None;
    }
    match ioctl_policy_owner(request.request) {
        Some(IoctlPolicyOwner::Sessiond(_)) if sessiond_executes_ioctl(request.request) => {
            Some(IoctlLane::Sessiond)
        }
        // Keep the exact owner's self path off the queue. The display worker
        // may already be blocked waiting for this owner to answer.
        Some(IoctlPolicyOwner::Uiserver(_)) if !owns_display_policy(request.pid) => {
            Some(IoctlLane::Uiserver)
        }
        _ => None,
    }
}

fn ioctl_route(request_number: u64) -> u64 {
    if ioctl_requires_sessiond_tty_policy(request_number) {
        return DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY;
    }
    if ioctl_is_direct_hot_path(request_number) {
        return DEVMGRD_IOCTL_ROUTE_DIRECT;
    }
    if sessiond_broker_commits_ioctl(request_number) {
        return DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT;
    }
    match ioctl_policy_owner(request_number) {
        Some(_) => DEVMGRD_IOCTL_ROUTE_DEVMGRD,
        None => DEVMGRD_IOCTL_ROUTE_DIRECT,
    }
}

fn ioctl_requires_sessiond_tty_policy(request_number: u64) -> bool {
    matches!(
        request_number,
        DEVMGRD_IOCTL_LINUX_TTY_TCGETS
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETS
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETSW
            | DEVMGRD_IOCTL_LINUX_TTY_TCSETSF
            | DEVMGRD_IOCTL_LINUX_TTY_FIONREAD
    )
}

fn ioctl_is_direct_hot_path(request_number: u64) -> bool {
    rustos_user_abi::device::display_ioctl_is_present_path(request_number)
}

fn authorize_uiserver_ioctl(
    op: u16,
    request_number: u64,
    deadline: AbsoluteDeadline,
) -> Result<(), i32> {
    if request_number == rustos_user_abi::device::DISPLAY_IOCTL_GET_INFO {
        debug_line("devmgrd: uiserver display policy call begin");
    }
    let endpoint = syscall1(SYS_RUSTOS_IPC_LOOKUP_SERVICE_ENDPOINT, IPC_SERVICE_UISERVER);
    if endpoint <= 0 {
        return Err(libc::ENOSYS);
    }
    let mut request = CommercialMaxProtocolRequest::default();
    request.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    request.header.protocol = COMMERCIAL_MAX_PROTOCOL_UISERVER;
    request.header.op = op;
    stamp_current_subject(&mut request)?;
    request.arg0 = request_number;
    let mut response = CommercialMaxProtocolResponse::default();
    let result = call_policy_endpoint(endpoint as u64, &request, &mut response, deadline);
    if request_number == rustos_user_abi::device::DISPLAY_IOCTL_GET_INFO {
        debug_line("devmgrd: uiserver display policy call returned");
    }
    if result < 0 {
        return Err((-result) as i32);
    }
    if result as usize != size_of::<CommercialMaxProtocolResponse>()
        || !response.is_valid_envelope_for(&request)
    {
        return Err(libc::EINVAL);
    }
    if response.status == 0 {
        Ok(())
    } else {
        Err(response.status)
    }
}

fn call_policy_endpoint(
    endpoint: u64,
    request: &CommercialMaxProtocolRequest,
    response: &mut CommercialMaxProtocolResponse,
    deadline: AbsoluteDeadline,
) -> i64 {
    let Ok(timeout_ms) = policy_remaining(deadline) else {
        return -i64::from(libc::ETIMEDOUT);
    };
    // A delayed provider may not occupy a policy worker for the bulk-IO
    // deadline. Failure is terminal here, not a replay of unknown work.
    syscall6(
        SYS_RUSTOS_IPC_CALL_BOUNDED,
        endpoint,
        request as *const _ as u64,
        size_of::<CommercialMaxProtocolRequest>() as u64,
        response as *mut _ as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
        timeout_ms,
    )
}

fn policy_remaining(
    deadline: AbsoluteDeadline,
) -> Result<u64, rustos_user_abi::deadline::DeadlineExpired> {
    deadline.child_timeout_ms(
        rustos_svc_runtime::syscall::monotonic_nanos(),
        IOCTL_POLICY_BUDGET_MS,
    )
}

fn stamp_current_subject(request: &mut CommercialMaxProtocolRequest) -> Result<(), i32> {
    static CACHED_PID: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    thread_local! {
        static CACHED_TID: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    let pid = match CACHED_PID.get().copied() {
        Some(pid) => pid,
        None => {
            let pid = syscall0(SYS_GETPID);
            if pid <= 0 {
                return Err(libc::EIO);
            }
            let pid = pid as u64;
            let _ = CACHED_PID.set(pid);
            pid
        }
    };
    let tid = CACHED_TID.with(|cell| {
        let cached = cell.get();
        if cached != 0 {
            Ok(cached)
        } else {
            let tid = syscall0(SYS_GETTID);
            if tid <= 0 {
                Err(libc::EIO)
            } else {
                let tid = tid as u64;
                cell.set(tid);
                Ok(tid)
            }
        }
    })?;
    request.header.subject_pid = pid;
    request.header.subject_tid = tid;
    Ok(())
}

fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_DEVMGRD {
        return Err(libc::EINVAL);
    }
    match request.header.op {
        COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_REGISTRY
        | COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_OPEN
        | COMMERCIAL_MAX_DEVMGRD_OP_IOCTL_AUTHORIZE
        | COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_MAP
        | COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_EVENT_SUBSCRIBE => Ok(()),
        _ => Err(libc::EINVAL),
    }
}

fn dispatch_commercial_request(
    request: &CommercialMaxProtocolRequest,
    response: &mut CommercialMaxProtocolResponse,
) -> Result<(), i32> {
    match request.header.op {
        COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_REGISTRY => {
            fill_device_descriptors(response, DEVICE_DESCRIPTORS);
            Ok(())
        }
        COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_OPEN => {
            let path = commercial_request_path(request)?;
            let policy = device_open_policy(path, request.arg0)?;
            response.descriptor_count = 1;
            response.descriptors[0] = device_descriptor(path, policy);
            response.capability = device_capability(path, policy);
            response.value0 = policy.device_id as u64;
            response.value1 = policy.rights;
            Ok(())
        }
        COMMERCIAL_MAX_DEVMGRD_OP_IOCTL_AUTHORIZE => match ioctl_policy_owner(request.arg0) {
            Some(IoctlPolicyOwner::Sessiond(op)) => {
                response.value0 = request.arg0;
                response.value1 = op as u64;
                response.descriptor_count = 1;
                response.descriptors[0] = CommercialMaxProtocolDescriptorWire {
                    protocol: COMMERCIAL_MAX_PROTOCOL_SESSIOND,
                    op,
                    service_id: IPC_SERVICE_SESSIOND,
                    value0: request.arg0,
                    ..CommercialMaxProtocolDescriptorWire::default()
                };
                Ok(())
            }
            Some(IoctlPolicyOwner::Uiserver(op)) => {
                response.value0 = request.arg0;
                response.value1 = op as u64;
                response.descriptor_count = 1;
                response.descriptors[0] = CommercialMaxProtocolDescriptorWire {
                    protocol: COMMERCIAL_MAX_PROTOCOL_UISERVER,
                    op,
                    service_id: IPC_SERVICE_UISERVER,
                    value0: request.arg0,
                    ..CommercialMaxProtocolDescriptorWire::default()
                };
                Ok(())
            }
            None => Err(libc::ENOTTY),
        },
        COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_MAP => {
            fill_device_descriptors(response, DISPLAY_DEVICE_DESCRIPTORS);
            Ok(())
        }
        COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_EVENT_SUBSCRIBE => {
            fill_device_descriptors(response, INPUT_DEVICE_DESCRIPTORS);
            Ok(())
        }
        _ => Err(libc::EINVAL),
    }
}

fn commercial_request_path(request: &CommercialMaxProtocolRequest) -> Result<&str, i32> {
    let len = request.path_len as usize;
    if len == 0 || len > request.path.len() {
        return Err(libc::EINVAL);
    }
    std::str::from_utf8(&request.path[..len]).map_err(|_| libc::EINVAL)
}

fn validate_registry_request(request: &DevmgrdIpcRequest) -> Result<&str, i32> {
    if request.version != DEVMGRD_IPC_ABI_VERSION || request.flags != 0 || request.reserved0 != 0 {
        return Err(libc::EINVAL);
    }
    let len = request.path_len as usize;
    if len == 0 || len > request.path.len() {
        return Err(libc::EINVAL);
    }
    std::str::from_utf8(&request.path[..len]).map_err(|_| libc::EINVAL)
}

const DEVICE_DESCRIPTORS: &[(&str, DeviceOpenPolicy)] = &[
    (
        "/dev/console0",
        DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_CONSOLE,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: DEVMGRD_DEVICE_RIGHT_READ
                | DEVMGRD_DEVICE_RIGHT_WRITE
                | DEVMGRD_DEVICE_RIGHT_IOCTL
                | DEVMGRD_DEVICE_RIGHT_ADMIN
                | DEVMGRD_DEVICE_RIGHT_MAP
                | DEVMGRD_DEVICE_RIGHT_TRANSFER,
        },
    ),
    (
        "/dev/display0",
        DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_DISPLAY,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: DEVMGRD_DEVICE_RIGHT_READ
                | DEVMGRD_DEVICE_RIGHT_WRITE
                | DEVMGRD_DEVICE_RIGHT_IOCTL
                | DEVMGRD_DEVICE_RIGHT_ADMIN
                | DEVMGRD_DEVICE_RIGHT_MAP
                | DEVMGRD_DEVICE_RIGHT_TRANSFER,
        },
    ),
    (
        "/dev/dri/card0",
        DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_DISPLAY,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: DEVMGRD_DEVICE_RIGHT_READ
                | DEVMGRD_DEVICE_RIGHT_WRITE
                | DEVMGRD_DEVICE_RIGHT_IOCTL
                | DEVMGRD_DEVICE_RIGHT_ADMIN
                | DEVMGRD_DEVICE_RIGHT_MAP
                | DEVMGRD_DEVICE_RIGHT_TRANSFER,
        },
    ),
    (
        "/dev/dri/renderD128",
        DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_DISPLAY,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: DEVMGRD_DEVICE_RIGHT_READ
                | DEVMGRD_DEVICE_RIGHT_WRITE
                | DEVMGRD_DEVICE_RIGHT_IOCTL
                | DEVMGRD_DEVICE_RIGHT_MAP,
        },
    ),
    (
        "/dev/input0",
        DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_INPUT,
            access: DEVMGRD_DEVICE_ACCESS_NATIVE,
            rights: DEVMGRD_DEVICE_RIGHT_READ | DEVMGRD_DEVICE_RIGHT_TRANSFER,
        },
    ),
    (
        "/dev/input/event0",
        DeviceOpenPolicy {
            device_id: DEVMGRD_DEVICE_ID_INPUT,
            access: DEVMGRD_DEVICE_ACCESS_EVDEV,
            rights: DEVMGRD_DEVICE_RIGHT_READ | DEVMGRD_DEVICE_RIGHT_TRANSFER,
        },
    ),
];

const DISPLAY_DEVICE_DESCRIPTORS: &[(&str, DeviceOpenPolicy)] =
    &[DEVICE_DESCRIPTORS[1], DEVICE_DESCRIPTORS[2], DEVICE_DESCRIPTORS[3]];
const INPUT_DEVICE_DESCRIPTORS: &[(&str, DeviceOpenPolicy)] =
    &[DEVICE_DESCRIPTORS[4], DEVICE_DESCRIPTORS[5]];

fn fill_device_descriptors(
    response: &mut CommercialMaxProtocolResponse,
    descriptors: &[(&str, DeviceOpenPolicy)],
) {
    let count = descriptors
        .len()
        .min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    response.value0 = descriptors.len() as u64;
    for (index, (path, policy)) in descriptors.iter().take(count).enumerate() {
        response.descriptors[index] = device_descriptor(path, *policy);
    }
}

fn device_descriptor(path: &str, policy: DeviceOpenPolicy) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_DEVMGRD,
        op: COMMERCIAL_MAX_DEVMGRD_OP_DEVICE_OPEN,
        service_id: policy.device_id as u64,
        value0: policy.access as u64,
        value1: policy.rights,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    copy_label(
        path.as_bytes(),
        &mut descriptor.name,
        &mut descriptor.name_len,
    );
    descriptor
}

fn device_capability(path: &str, policy: DeviceOpenPolicy) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: policy.device_id as u64,
        service_id: IPC_SERVICE_DEVMGRD,
        generation: policy.access as u64,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    copy_label(
        path.as_bytes(),
        &mut capability.label,
        &mut capability.label_len,
    );
    capability
}

fn copy_label(src: &[u8], dest: &mut [u8], len: &mut u16) {
    let count = src.len().min(dest.len());
    dest[..count].copy_from_slice(&src[..count]);
    *len = count as u16;
}

fn lookup_device_node(path: &str, response: &mut DevmgrdIpcResponse) -> i32 {
    response.kind = match path {
        "/dev" | "/dev/input" | "/dev/dri" => DEVMGRD_NODE_KIND_DIR,
        "/dev/console0"
        | "/dev/display0"
        | "/dev/input0"
        | "/dev/input/event0"
        | "/dev/dri/card0"
        | "/dev/dri/renderD128"
        | "/dev/null"
        | "/dev/zero"
        | "/dev/full"
        | "/dev/urandom"
        | "/dev/random" => DEVMGRD_NODE_KIND_DEVICE,
        _ => return libc::ENOENT,
    };
    0
}

fn read_device_dir(path: &str, response: &mut DevmgrdIpcResponse) -> i32 {
    let entries: &[(&str, u16)] = match path {
        "/dev" => &[
            ("console0", DEVMGRD_NODE_KIND_DEVICE),
            ("display0", DEVMGRD_NODE_KIND_DEVICE),
            ("input0", DEVMGRD_NODE_KIND_DEVICE),
            ("null", DEVMGRD_NODE_KIND_DEVICE),
            ("zero", DEVMGRD_NODE_KIND_DEVICE),
            ("full", DEVMGRD_NODE_KIND_DEVICE),
            ("urandom", DEVMGRD_NODE_KIND_DEVICE),
            ("random", DEVMGRD_NODE_KIND_DEVICE),
            ("input", DEVMGRD_NODE_KIND_DIR),
            ("dri", DEVMGRD_NODE_KIND_DIR),
        ],
        "/dev/input" => &[("event0", DEVMGRD_NODE_KIND_DEVICE)],
        "/dev/dri" => &[
            ("card0", DEVMGRD_NODE_KIND_DEVICE),
            ("renderD128", DEVMGRD_NODE_KIND_DEVICE),
        ],
        _ => return libc::ENOENT,
    };
    if entries.len() > DEVMGRD_MAX_DIR_ENTRIES {
        return libc::EOVERFLOW;
    }
    for (index, (name, kind)) in entries.iter().enumerate() {
        let Some(entry) = encode_node_entry(name, *kind) else {
            return libc::EOVERFLOW;
        };
        response.entries[index] = entry;
    }
    response.entry_count = entries.len() as u32;
    response.kind = DEVMGRD_NODE_KIND_DIR;
    0
}

fn encode_node_entry(name: &str, kind: u16) -> Option<DevmgrdNodeEntry> {
    let bytes = name.as_bytes();
    if bytes.len() > DEVMGRD_NAME_CAPACITY {
        return None;
    }
    let mut entry = DevmgrdNodeEntry {
        name_len: bytes.len() as u16,
        kind,
        ..DevmgrdNodeEntry::default()
    };
    entry.name[..bytes.len()].copy_from_slice(bytes);
    Some(entry)
}

fn syscall0(number: u64) -> i64 {
    // SAFETY: Caller supplies a valid RustOS/Linux zero-argument syscall number.
    unsafe { rustos_svc_runtime::syscall::syscall0(number) }
}

fn syscall1(number: u64, arg0: u64) -> i64 {
    // SAFETY: The caller constructs `arg0` according to the selected RustOS
    // syscall ABI and retains any referenced storage through the call.
    unsafe { rustos_svc_runtime::syscall::syscall1(number, arg0) }
}

fn syscall3(number: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    // SAFETY: The caller owns the typed RustOS ABI envelope represented by
    // these three words and retains pointed-to storage until return.
    unsafe { rustos_svc_runtime::syscall::syscall3(number, arg0, arg1, arg2) }
}

fn syscall6(number: u64, arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    // SAFETY: The caller validates the six-word RustOS syscall contract and
    // keeps every referenced input/output object live for the synchronous call.
    unsafe { rustos_svc_runtime::syscall::syscall6(number, arg0, arg1, arg2, arg3, arg4, arg5) }
}

fn debug_line(message: &str) {
    let bytes = message.as_bytes();
    let len = bytes.len().min(1023);
    let mut line = [0_u8; 1024];
    line[..len].copy_from_slice(&bytes[..len]);
    line[len] = b'\n';
    rustos_svc_runtime::ipc::debug_bytes(&line[..len + 1]);
}

fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= size_of::<T>());
    // SAFETY: The length assertion covers one complete `T`; unaligned read
    // imposes no alignment precondition and `T: Copy` permits a bitwise value.
    unsafe { bytes.as_ptr().cast::<T>().read_unaligned() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_delegated_ioctls_enter_the_policy_queues() {
        use rustos_user_abi::{
            console::{CONSOLE_IOCTL_CREATE_SESSION, CONSOLE_IOCTL_GET_STATE},
            device::DISPLAY_IOCTL_GET_INFO,
        };
        let lane = |op, request, is_display_owner| {
            delegated_ioctl_lane(
                &DevmgrdDeviceIoctlRequest { op, request, ..Default::default() },
                |_| is_display_owner,
            )
        };
        let authorize = DEVMGRD_IPC_OP_IOCTL_AUTHORIZE;
        assert_eq!(lane(authorize, DISPLAY_IOCTL_GET_INFO, false), Some(IoctlLane::Uiserver));
        assert_eq!(lane(authorize, DISPLAY_IOCTL_GET_INFO, true), None);
        assert_eq!(lane(authorize, CONSOLE_IOCTL_GET_STATE, false), Some(IoctlLane::Sessiond));
        assert_eq!(lane(DEVMGRD_IPC_OP_IOCTL_ROUTE, DISPLAY_IOCTL_GET_INFO, false), None);
        assert_eq!(lane(authorize, CONSOLE_IOCTL_CREATE_SESSION, false), None);
    }

    #[test]
    fn delegated_admission_is_per_caller_and_released_on_drop() {
        let session = Arc::new(IoctlAdmission::default());
        let display = Arc::new(IoctlAdmission::default());
        let a = session.try_acquire(10).unwrap();
        let b = session.try_acquire(10).unwrap();
        assert!(session.try_acquire(10).is_none());
        let other = session.try_acquire(11).unwrap();
        let independent_provider = display.try_acquire(10).unwrap();
        drop(a);
        let replacement = session.try_acquire(10).unwrap();
        drop((b, other, independent_provider, replacement));
        assert!(session.callers.lock().unwrap().is_empty());
        assert!(display.callers.lock().unwrap().is_empty());
    }

    #[test]
    fn rejected_queue_work_releases_caller_permit() {
        let admission = Arc::new(IoctlAdmission::default());
        let (sender, receiver) = mpsc::sync_channel(1);
        let workers = IoctlWorkers {
            senders: vec![sender],
            next_worker: AtomicUsize::new(0),
            admission: Arc::clone(&admission),
        };
        let work = |reply_cap| IoctlWork {
            reply_cap,
            request: DevmgrdDeviceIoctlRequest::default(),
            deadline: AbsoluteDeadline::at(1),
            _permit: admission.try_acquire(10).unwrap(),
        };
        assert!(workers.try_send(work(1)).is_ok());
        assert_eq!(workers.try_send(work(2)), Err(2));
        // The full queue did not leak its rejected permit.
        assert!(admission.try_acquire(10).is_some());
        drop(receiver);
        assert_eq!(workers.try_send(work(3)), Err(3));
        assert!(admission.callers.lock().unwrap().is_empty());
    }

    #[test]
    fn empty_call_with_a_reply_capability_is_answered_not_dropped() {
        assert!(empty_receive_without_reply(0, 0));
        assert!(!empty_receive_without_reply(0, 7));
        assert!(!empty_receive_without_reply(8, 0));
    }

    #[test]
    fn render_node_and_descriptor_tables_enforce_least_privilege() {
        let render = device_open_policy("/dev/dri/renderD128", libc::O_RDWR as u64).unwrap();
        assert_eq!(render.rights, render_node_rights());
        assert_eq!(render.rights & (DEVMGRD_DEVICE_RIGHT_ADMIN | DEVMGRD_DEVICE_RIGHT_TRANSFER), 0);
        assert_eq!(
            DISPLAY_DEVICE_DESCRIPTORS.iter().map(|(path, _)| *path).collect::<Vec<_>>(),
            ["/dev/display0", "/dev/dri/card0", "/dev/dri/renderD128"]
        );
        assert_eq!(
            INPUT_DEVICE_DESCRIPTORS.iter().map(|(path, _)| *path).collect::<Vec<_>>(),
            ["/dev/input0", "/dev/input/event0"]
        );
    }
}

// Native ABI revision stamp (hint, not authority); see docs/architecture/evolution-rules.md.
rustos_user_abi::native_abi_note!();
