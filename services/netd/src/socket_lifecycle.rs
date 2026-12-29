//! Socket creation, close/retirement, bind/listen/connect/accept and broker publication for INET and netlink sockets.
//!
//! - **Owner:** `netd` owns socket identity and queue custody; the kernel broker owns the target process descriptor table.
//! - **Boundary:** request tokens, flags and accept channels are untrusted; publication binds the exact live reply and operation.
//! - **Lifecycle:** socket and accept are charged, published through a reply-bound record, then referenced until final close retires them.
//! - **Concurrency:** table mutation happens under the network-state mutex; rootd charges run on the lifecycle pool with no lock held.
//! - **Failure:** a rejected binding leaves discard with netd; an accepted-then-abandoned socket is handed to the kernel transfer-drop owner and never requeued.
//! - **Forbidden:** no direct target fd installation, no listener flag inheritance onto an accepted socket, no unbounded socket table.
//! - **Evidence:** `tests/packet_provider_state_tests.rs`, the accept flag cases in kernel `ipc_helpers/tests.rs` and the netd lifecycle mutants.

use super::*;

const ENTROPY_BATCH_WORDS: usize =
    rustos_user_abi::syscall::SYSCALL_OFFLOAD_PAYLOAD_CAPACITY / size_of::<u64>();
const _: () = assert!(
    ENTROPY_BATCH_WORDS * size_of::<u64>()
        == rustos_user_abi::syscall::SYSCALL_OFFLOAD_PAYLOAD_CAPACITY
);

/// Per-thread batch cache of kernel-CSPRNG `u64` socket tokens.
/// Refills up to 512 bytes (64 tokens) in a single `SYS_RUSTOS_ENTROPY_BROKER`
/// syscall, zeroing each slot immediately on consumption and wiping the
/// remainder on thread exit.
struct EntropyBatch {
    words: [u64; ENTROPY_BATCH_WORDS],
    next: usize,
    len: usize,
}

impl EntropyBatch {
    const fn new() -> Self {
        Self {
            words: [0; ENTROPY_BATCH_WORDS],
            next: 0,
            len: 0,
        }
    }

    fn refill(&mut self) -> Result<(), i32> {
        self.next = 0;
        self.len = 0;
        let cap = (ENTROPY_BATCH_WORDS * size_of::<u64>()) as u64;
        #[cfg(not(test))]
        let read = syscall2(
            SYS_RUSTOS_ENTROPY_BROKER,
            self.words.as_mut_ptr().cast::<u8>() as u64,
            cap,
        );
        // Host tests do not implement RustOS-private syscalls. Exercise the
        // same rejection/collision logic with the host CSPRNG, never a
        // deterministic fallback.
        #[cfg(test)]
        // SAFETY: the kernel writes at most `cap` bytes into the live local `self.words`.
        let read = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                self.words.as_mut_ptr().cast::<u8>(),
                cap as usize,
                0,
            )
        };
        if read < 0 {
            return Err(last_errno());
        }
        let words = (read as usize).min(ENTROPY_BATCH_WORDS * size_of::<u64>()) / size_of::<u64>();
        self.len = words;
        Ok(())
    }

    fn next_token(&mut self) -> Result<u64, i32> {
        for _ in 0..16 {
            if self.next >= self.len {
                self.refill()?;
            }
            if self.next < self.len {
                let idx = self.next;
                self.next += 1;
                let token = self.words[idx];
                // SAFETY: `idx < ENTROPY_BATCH_WORDS`; wipe consumed CSPRNG word immediately.
                unsafe {
                    core::ptr::write_volatile(&mut self.words[idx], 0);
                }
                if token != 0 {
                    return Ok(token);
                }
            }
        }
        Err(libc::EAGAIN)
    }
}

impl Drop for EntropyBatch {
    fn drop(&mut self) {
        for word in &mut self.words {
            // SAFETY: exclusive `&mut self` during Drop; wipe unconsumed entropy.
            unsafe {
                core::ptr::write_volatile(word, 0);
            }
        }
    }
}

thread_local! {
    static SOCKET_TOKEN_POOL: std::cell::RefCell<EntropyBatch> =
        const { std::cell::RefCell::new(EntropyBatch::new()) };
}

pub(super) fn mint_socket_token() -> Result<u64, i32> {
    SOCKET_TOKEN_POOL.with(|pool| pool.borrow_mut().next_token())
}

pub(super) fn handle_socket(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
) -> i32 {
    handle_socket_in(global_cluster(), request, response, reply_cap)
}

pub(super) fn handle_socket_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
) -> i32 {
    let domain = request.arg0;
    let socket_type = request.arg1;
    let base_type = socket_type & linux_abi::SOCK_TYPE_MASK;
    if domain == linux_abi::AF_INET || domain == linux_abi::AF_INET6 {
        if let Err(errno) = admit_inet_create(
            request,
            rustos_svc_runtime::syscall::monotonic_nanos,
            await_authenticated_packet_provider,
        ) {
            return errno;
        }
        socket_trace::stamp("provider");
        if !cluster.directory.inet_capacity_available() {
            return libc::ENFILE;
        }
        let token = match mint_socket_token() {
            Ok(token) => token,
            Err(errno) => return errno,
        };
        socket_trace::stamp("token");
        // Avoid building an unbound socket when the direct custody book is
        // already full; `begin_direct_charge` rechecks authoritatively before
        // the fused charge+publish broker call.
        if !provider_accounting::has_direct_capacity() {
            return libc::ENOSPC;
        }
        let initial_token = (request.arg2 != libc::IPPROTO_ICMP as u64
            && option_env!("RUSTOS_NETD_SEEDED_SOCKET_PUBLICATION") != Some("0")).then_some(token);
        let (result, initial_generation) = cluster.install_unpublished_inet_for(token, initial_token, |step| {
            socket_trace::stamp(["dir_wait", "shard_wait", "install", "settle", "dir_release", "signals"][step]);
        }, |dir, state| {
            if !dir.inet_capacity_available() {
                return Err(libc::ENFILE);
            }
            let stack_was_live = state.inet.is_some();
            let token_available = !dir.contains(token)
                && !cluster.pending_retires.contains(token)
                && state.token_available(token);
            let transport = start_inet_socket_provider_at(
                request,
                rustos_svc_runtime::syscall::monotonic_nanos(),
                token_available,
                || {
                    state
                        .inet_stack()
                        .map(|stack| inet_datagram::add_unbound_socket(stack, base_type, request.arg2))
                },
            )?;
            // An unbound UDP or closed TCP handle adds neither a packet nor
            // a deadline to an existing stack. Keep the initial stack wake,
            // ICMP, readiness publications and post-unlock routing intact.
            if stack_was_live && matches!(transport, InetTransport::Tcp(_) | InetTransport::Udp(_)) {
                state.suppress_local_work_wake();
            }
            dir.insert_inet_kind(token, 0, transport.is_datagram());
            state.inet_sockets.insert(
                token,
                InetSocket {
                    domain,
                    refs: 1,
                    options: SocketOptions::inet_default(),
                    transport,
                    listening: false,
                    local: None,
                    peer: None,
                    received: None,
                    errors: None,
                    connect_deadline: None,
                    connect_started: None,
                    connect_budget: None,
                    flow_keys: Vec::new(),
                    port_registered: false,
                },
            );
            Ok(())
        });
        if let Err(errno) = result {
            return errno;
        }
        // Fused Job charge + reply-bound socket publication in one broker call.
        // The shard guard owns any required worker signal.
        let status = prepare_socket_publication_charged(
            request, response, reply_cap, token, domain, 0, initial_generation,
        );
        socket_trace::stamp("publish");
        return status;
    }
    if let Err(errno) = netlink_socket_admission(domain, socket_type, request.arg2) {
        return errno;
    }
    if !cluster.directory.netlink_capacity_available() {
        return libc::ENFILE;
    }
    let token = match mint_socket_token() {
        Ok(token) => token,
        Err(errno) => return errno,
    };
    if let Err(errno) = provider_accounting::charge_before_publish(token, request.pid, request.deadline_ns) {
        return errno;
    }
    let result = cluster.directory.with_write_for(token, |dir| {
        let mut state = cluster.lock_shard(0);
        if !dir.netlink_capacity_available() {
            return Err(libc::ENFILE);
        }
        if dir.contains(token)
            || cluster.pending_retires.contains(token)
            || !state.token_available(token)
        {
            return Err(libc::EAGAIN);
        }
        dir.insert_netlink(token);
        state.netlink_sockets.insert(
            token,
            NetlinkSocket {
                refs: 1,
                options: SocketOptions::default(),
                state: netlink::NetlinkState::new(base_type, request.arg2),
            },
        );
        Ok(())
    });
    if let Err(errno) = result {
        let _ = provider_accounting::retire_final(token);
        return errno;
    }
    prepare_socket_publication(request, response, reply_cap, token, domain, 0, true)
}

/// `socketpair` is an `AF_UNIX` operation and `AF_UNIX` is kernel-local, so
/// netd owns no socket family that supports it.
pub(super) fn handle_socketpair(request: &NetdIpcRequest) -> i32 {
    if request.arg0 == linux_abi::AF_INET
        || request.arg0 == linux_abi::AF_INET6
        || request.arg0 == libc::AF_NETLINK as u64
    {
        libc::EOPNOTSUPP
    } else {
        libc::EAFNOSUPPORT
    }
}

/// `Err` leaves the reference unchanged so the exact CLOSE can be retried.
pub(super) fn handle_close(request: &NetdIpcRequest, response: &mut NetdIpcResponse) -> Result<i32, i32> {
    handle_close_in(global_cluster(), request, response)
}

pub(super) fn handle_close_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
) -> Result<i32, i32> {
    close_token_in(cluster, request.socket_token, &mut response.value)
}

fn run_retire_final(token: u64) -> Result<(), i32> {
    #[cfg(test)]
    if let Some(result) = take_test_retire_result(token) {
        return result;
    }
    provider_accounting::retire_final(token)
}

#[cfg(test)]
thread_local! {
    static TEST_RETIRE_HOOK: std::cell::RefCell<Option<Box<dyn FnMut(u64) -> Result<(), i32>>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn take_test_retire_result(token: u64) -> Option<Result<(), i32>> {
    TEST_RETIRE_HOOK.with(|hook| hook.borrow_mut().as_mut().map(|f| f(token)))
}

#[cfg(test)]
pub(super) struct TestRetireGuard;

#[cfg(test)]
impl TestRetireGuard {
    pub(super) fn install(hook: impl FnMut(u64) -> Result<(), i32> + 'static) -> Self {
        TEST_RETIRE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(hook));
        });
        Self
    }
}

#[cfg(test)]
impl Drop for TestRetireGuard {
    fn drop(&mut self) {
        TEST_RETIRE_HOOK.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

/// The scalar and pipelined protocols share one reference transition. No
/// synthetic 32 KiB request/response is needed per maintenance entry.
pub(super) fn close_token_in(
    cluster: &ShardCluster, token: u64, remaining: &mut u64,
) -> Result<i32, i32> {
    let Some(loc) = cluster.locate_socket(token) else {
        // Socket removal already freed directory capacity; retry only
        // provider retirement if a previous attempt failed transiently.
        return match cluster.pending_retires.claim_retry(token) {
            RetryClaim::Absent => Ok(libc::EBADF),
            RetryClaim::InFlight => Err(libc::EAGAIN),
            RetryClaim::Claimed => cluster.pending_retires.finish_retire(token, run_retire_final),
        };
    };
    match loc {
        SocketLocation::Inet(shard_id) => {
            // Fast path: non-final close (`refs > 1`) only decrements the
            // shard-local refcount and needs neither directory write nor port lock.
            if let Some(new_refs) = {
                let mut state = cluster.lock_shard(shard_id);
                let decremented = state.inet_sockets.get_mut(&token).and_then(|socket| {
                    if socket.refs > 1 {
                        socket.refs -= 1;
                        Some(socket.refs as u64)
                    } else {
                        None
                    }
                });
                if decremented.is_some() {
                    state.suppress_local_work_wake();
                }
                decremented
            } {
                *remaining = new_refs;
                return Ok(0);
            }
            let mut recycled = smallvec::SmallVec::<[tcp::Socket<'static>; 16]>::new();
            let mut detached_udp = None;
            let close_result = cluster.directory.with_write_for(token, |dir| {
                cluster.ports.with_lock(|ports| {
                    let mut state = cluster.lock_shard(shard_id);
                    // A directory lookup can precede a cross-shard handoff.
                    // Missing from this shard is not a committed removal:
                    // cancel the replay reservation and let the kernel retry.
                    let Some(socket) = state.inet_sockets.get(&token) else {
                        return Err(libc::EAGAIN);
                    };
                    if socket.refs > 1 {
                        let Some(socket) = state.inet_sockets.get_mut(&token) else {
                            return Err(libc::EAGAIN);
                        };
                        socket.refs -= 1;
                        *remaining = socket.refs as u64;
                        state.suppress_local_work_wake();
                        return Ok((
                            true,
                            smallvec::SmallVec::<[FlowKey; 8]>::new(),
                            None,
                            state.defer_notifications(),
                        ));
                    }
                    let immediate_abort = socket.options.linger.0 && socket.options.linger.1 == 0;
                    let transport = socket.transport;
                    // Empty TCP shells and wholly unused passive queues have
                    // neither FIN/RST nor a linger timer to service. Do not
                    // schedule a packet-owner turn just for their teardown.
                    let mut no_tcp_work = match (transport, state.inet.as_ref()) {
                        (InetTransport::Tcp(h), Some(stack)) if !socket.listening => {
                            let tcp = stack.sockets.get::<tcp::Socket>(h);
                            tcp.state() == tcp::State::Closed && tcp.send_capacity() == 0
                                && tcp.remote_endpoint().is_none()
                        }
                        _ => false,
                    };
                    if let InetTransport::Udp(handle) = transport {
                        let has_backing = state.inet.as_ref().is_some_and(|stack| {
                            stack.sockets.get::<udp::Socket>(handle).packet_send_capacity() != 0
                        });
                        // A shell cannot have queued writes or a bound route.
                        // Keep the conservative fence for any attached ring.
                        if has_backing || state.udp_rx.contains(token) {
                            state.with_paused_udp_tx(token, false, |state| {
                                if let Some(stack) = state.inet.as_mut() {
                                    let _ = stack.flush_stream_egress(smol_instant_at(StdInstant::now()));
                                }
                                state.udp_rx.retire(token)
                            })?;
                        }
                    }
                    let ShardState {
                        inet,
                        stream_tx,
                        udp_rx: _,
                        inet_sockets,
                        terminations,
                        local_flows,
                        retired_ports,
                        retired_flows,
                        ..
                    } = &mut *state;
                    let pending_tx = if let (false, Some(stack), InetTransport::Tcp(handle)) =
                        (immediate_abort, inet.as_mut(), transport)
                    {
                        stream_tx.fence_and_retire_for_close(
                            token,
                            stack.sockets.get_mut::<tcp::Socket>(handle),
                        )?
                    } else {
                        stream_tx.retire(token)?;
                        VecDeque::new()
                    };
                    let Some(mut socket) = inet_sockets.remove(&token) else {
                        return Err(libc::EAGAIN);
                    };
                    let mut owned_last_flows = smallvec::SmallVec::<[FlowKey; 4]>::new();
                    for fk in socket.flow_keys.drain(..) {
                        let removed_last = match local_flows.get_mut(&fk) {
                            Some(count) if *count > 1 => {
                                *count -= 1;
                                false
                            }
                            Some(_) => {
                                local_flows.remove(&fk);
                                true
                            }
                            None => true,
                        };
                        if removed_last {
                            if let Some(stack) = inet.as_mut() {
                                if let Some(dev) = stack.device.shard_mut() {
                                    dev.local_flows.remove(&fk);
                                }
                            }
                            owned_last_flows.push(fk);
                        }
                    }
                    // Keep the last observation until guard drop records the removal.
                    // Erasing it here turns the final close into an invisible None→None
                    // transition and strands clients waiting on the previous generation.
                    if let Some(stack) = inet.as_mut() {
                        if socket.listening {
                            if let Some(mut listener) = stack.listeners.remove(&token) {
                                let slots = listener.handles.len();
                                for handle in listener.handles.drain(..) {
                                    if let Some(socket) = stack.remove_listener_handle(handle, terminations) {
                                        recycled.push(socket);
                                    }
                                }
                                no_tcp_work = slots == recycled.len();
                            } else {
                                debug_line("netd: close missing listener queue");
                            }
                            if socket.port_registered {
                                ports.remove(PortOwnerKey::Socket(token));
                            }
                            retired_flows.extend(owned_last_flows);
                        } else {
                            // Datagram close has no FIN/TIME-WAIT owner. The
                            // ring fence above retired its last possible send.
                            let port_key = if !socket.port_registered {
                                None
                            } else if transport.is_datagram() {
                                ports.remove(PortOwnerKey::Socket(token));
                                None
                            } else {
                                ports.transfer_to_linger(token)
                            };
                            detached_udp = stack.remove_with_pending_tx(
                                socket.transport,
                                immediate_abort,
                                pending_tx,
                                terminations,
                                port_key,
                                owned_last_flows,
                                retired_ports,
                                retired_flows,
                            );
                        }
                        // The FIN or RST this owes the wire leaves on the owner's next
                        // turn: closing mutated state, so the guard drop publishes it.
                    } else {
                        if socket.port_registered {
                            ports.remove(PortOwnerKey::Socket(token));
                        }
                        retired_flows.extend(owned_last_flows);
                    }
                    // Drain retired_ports before `state` drops so ShardStateGuard's
                    // post-unlock drain never attempts to re-lock `ports`.
                    for key in retired_ports.drain(..) {
                        ports.remove(key);
                    }
                    let drained_flows: smallvec::SmallVec<[FlowKey; 8]> =
                        retired_flows.drain(..).collect();
                    let udp_resync_port = if matches!(transport, InetTransport::Udp(_)) {
                        socket
                            .local
                            .map(|local| local.port)
                            .filter(|&port| inet_datagram::has_udp_port(&state, port))
                    } else {
                        None
                    };
                    if (no_tcp_work || matches!(transport, InetTransport::Udp(_)))
                        && state
                            .inet
                            .as_ref()
                            .is_none_or(|s| !s.loopback_pending() && !s.device.tx_blocked())
                    {
                        state.suppress_local_work_wake();
                    }
                    dir.remove(token);
                    cluster.pending_retires.mark_in_flight(token);
                    Ok((false, drained_flows, udp_resync_port, state.defer_notifications()))
                })
            });
            let (still_live, drained_flows, udp_resync_port, signals) = close_result?;
            signals.finish(cluster);
            // Overflow can unmap MiBs; do not block directory users or
            // delay readiness publication while dropping excess buffers.
            for socket in recycled {
                inet_stack::tcp_stock::put_closed(socket);
            }
            if still_live {
                return Ok(0);
            }
            for fk in drained_flows {
                cluster.remove_flow_route(&fk);
            }
            if let Some(port) = udp_resync_port {
                let mut state = cluster.lock_shard(shard_id);
                state.suppress_local_work_wake();
                inet_datagram::sync_udp_port_routes(&mut state, port);
            }
            if let Some(socket) = detached_udp {
                inet_datagram::udp_stock::recycle_and_put(socket);
            }
            // Return Err on transient retire failure so ref_replay cancels
            // instead of caching a permanent non-zero complete=true errno.
            cluster.pending_retires.finish_retire(token, |token| {
                #[cfg(test)]
                if let Some(result) = take_test_retire_result(token) {
                    return result;
                }
                provider_accounting::retire_final(token)
            })
        }
        SocketLocation::Netlink => {
            let mut state = cluster.lock_shard(0);
            let Some(socket) = state.netlink_sockets.get_mut(&token) else {
                // Concurrent close may have retired the shard entry while the
                // directory still points here; let the caller retry cleanly.
                return Err(libc::EAGAIN);
            };
            if socket.refs > 1 {
                socket.refs -= 1;
                *remaining = socket.refs as u64;
                return Ok(0);
            }
            retire_netlink_socket(&mut state, token);
            drop(state);
            cluster.directory.with_write_for(token, |dir| {
                dir.remove(token);
                cluster.pending_retires.mark_in_flight(token);
            });
            cluster.pending_retires.finish_retire(token, |token| {
                #[cfg(test)]
                if let Some(result) = take_test_retire_result(token) {
                    return result;
                }
                provider_accounting::retire_final(token)
            })
        }
    }
}

/// Withdraws a netlink identity. The readiness publisher consumes the previous
/// observation and clears its generation when it stamps the final close.
pub(super) fn retire_netlink_socket(state: &mut NetState, token: u64) -> Option<NetlinkSocket> {
    state.netlink_sockets.remove(&token)
}

/// A TCP/UDP open description does not yield packet-provider authority.
/// Ordinary socket shape, Job debit, and exact reply custody still gate the
/// FD; actual external RX/TX still requires a live DVM lease. ICMP keeps the
/// existing eager-provider admission contract.
pub(super) fn admit_inet_create(
    request: &NetdIpcRequest,
    now_ns: impl FnOnce() -> u64,
    wait_for_icmp_provider: impl FnOnce(&NetdIpcRequest) -> Result<(), i32>,
) -> Result<(), i32> {
    if !rustos_user_abi::syscall::net_broker_inet_socket_shape_valid(
        request.arg0,
        request.arg1,
        request.arg2,
    ) {
        return Err(libc::EPROTONOSUPPORT);
    }
    if request.arg2 == libc::IPPROTO_ICMP as u64 {
        wait_for_icmp_provider(request)?;
    }
    request_deadline_remaining_ns_at(request, now_ns()).map(|_| ())
}

/// Performs the final under-lock admission immediately before smoltcp gains a
/// socket. The earlier provider wait and pre-mint checks avoid wasted work;
/// this check is the provider-start linearization point and uses the same
/// immutable request end rather than a refreshed relative timeout.
pub(super) fn start_inet_socket_provider_at<T>(
    request: &NetdIpcRequest,
    now_ns: u64,
    token_available: bool,
    start: impl FnOnce() -> Result<T, i32>,
) -> Result<T, i32> {
    request_deadline_remaining_ns_at(request, now_ns)?;
    if !token_available {
        return Err(libc::EAGAIN);
    }
    start()
}

pub(super) fn handle_bind(request: &NetdIpcRequest) -> i32 {
    handle_bind_in(global_cluster(), request)
}

pub(super) fn handle_bind_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    match loc {
        SocketLocation::Inet(shard_id) => {
            inet_datagram::bind_inet_request_in_cluster(cluster, shard_id, request)
        }
        SocketLocation::Netlink => netlink::handle_bind(request),
    }
}

/// Linux `socket(2)` admission for the netlink sockets netd owns in Ring3.
/// Unsupported *types* of a supported family are `ESOCKTNOSUPPORT`, not
/// `EAFNOSUPPORT`; `AF_UNIX` is kernel-local and is not a netd family.
pub(super) fn netlink_socket_admission(
    domain: u64,
    socket_type: u64,
    protocol: u64,
) -> Result<(), i32> {
    if domain != libc::AF_NETLINK as u64 {
        return Err(libc::EAFNOSUPPORT);
    }
    if socket_type & !(linux_abi::SOCK_TYPE_MASK | linux_abi::SOCK_NONBLOCK | linux_abi::SOCK_CLOEXEC)
        != 0
    {
        return Err(libc::EINVAL);
    }
    let base_type = socket_type & linux_abi::SOCK_TYPE_MASK;
    if base_type != libc::SOCK_RAW as u64 && base_type != libc::SOCK_DGRAM as u64 {
        return Err(libc::ESOCKTNOSUPPORT);
    }
    // netd implements NETLINK_ROUTE (0) and NETLINK_KOBJECT_UEVENT (15).
    if !netlink::is_supported_protocol(protocol) {
        return Err(libc::EPROTONOSUPPORT);
    }
    // The published shape is the kernel broker's admission predicate; the two
    // must agree or the publication would be refused after charging.
    if rustos_user_abi::syscall::net_broker_netlink_socket_shape_valid(domain, socket_type, protocol)
        || rustos_user_abi::syscall::net_broker_netlink_socket_shape_valid(domain, socket_type, 0)
    {
        Ok(())
    } else {
        Err(libc::EINVAL)
    }
}

pub(super) fn handle_listen(request: &NetdIpcRequest) -> i32 {
    handle_listen_in(global_cluster(), request)
}

pub(super) fn handle_listen_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    match cluster.locate_socket(request.socket_token) {
        Some(SocketLocation::Inet(_)) => {
            inet_tcp::listen_tcp_in_cluster(cluster, request.socket_token, request.arg1)
        }
        Some(SocketLocation::Netlink) => libc::EOPNOTSUPP,
        None => libc::EBADF,
    }
}

pub(super) fn handle_connect(request: &NetdIpcRequest) -> i32 {
    handle_connect_in(global_cluster(), request)
}

pub(super) fn handle_connect_in(cluster: &ShardCluster, request: &NetdIpcRequest) -> i32 {
    let Some((loc, kind)) = cluster.locate_socket_with_kind(request.socket_token) else {
        return libc::EBADF;
    };
    match loc {
        SocketLocation::Inet(shard_id) => {
            let is_datagram = match kind {
                Some(is_datagram) => is_datagram,
                None => {
                    let state = cluster.lock_shard_quiet(shard_id);
                    let Some(inet) = state.inet_sockets.get(&request.socket_token) else {
                        return libc::EBADF;
                    };
                    inet.transport.is_datagram()
                }
            };
            if is_datagram {
                inet_datagram::connect_in_cluster(cluster, request)
            } else {
                begin_inet_connect_in(cluster, request)
            }
        }
        SocketLocation::Netlink => {
            // The only netlink peer is the kernel (nl_pid 0): a no-op.
            netlink::handle_connect(request)
        }
    }
}

fn cleanup_rejected_accept(cluster: &ShardCluster, accepted_token: u64, target_shard: usize) {
    let drained_flows = cluster.directory.with_write_for(accepted_token, |dir| {
        cluster.ports.with_lock(|ports| {
            let mut state = cluster.lock_shard(target_shard);
            if let Some(removed) = state.inet_sockets.remove(&accepted_token) {
                for fk in &removed.flow_keys {
                    if state.remove_local_flow(fk) {
                        state.retired_flows.push(*fk);
                    }
                }
                if removed.port_registered {
                    ports.remove(PortOwnerKey::Socket(accepted_token));
                }
                let ShardState {
                    inet,
                    terminations,
                    ..
                } = &mut *state;
                if let Some(stack) = inet.as_mut() {
                    stack.remove(removed.transport, true, terminations);
                }
            }
            for key in state.retired_ports.drain(..) {
                ports.remove(key);
            }
            let flows: Vec<FlowKey> = state.retired_flows.drain(..).collect();
            dir.remove(accepted_token);
            flows
        })
    });
    for fk in drained_flows {
        cluster.remove_flow_route(&fk);
    }
}

pub(super) fn handle_accept(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
) -> i32 {
    handle_accept_in(global_cluster(), request, response, reply_cap)
}

pub(super) fn handle_accept_in(
    cluster: &ShardCluster,
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
) -> i32 {
    if request.arg3 & !(linux_abi::SOCK_NONBLOCK | linux_abi::SOCK_CLOEXEC) != 0 {
        return libc::EINVAL;
    }
    let Some(loc) = cluster.locate_socket(request.socket_token) else {
        return libc::EBADF;
    };
    let shard_id = match loc {
        SocketLocation::Inet(shard_id) => shard_id,
        SocketLocation::Netlink => return libc::EOPNOTSUPP,
    };
    let Some(accepted_domain) = ({
        let state = cluster.lock_shard_quiet(shard_id);
        state.inet_sockets.get(&request.socket_token).map(|s| s.domain)
    }) else {
        return libc::EBADF;
    };
    let accepted_token = match mint_socket_token() {
        Ok(token) => token,
        Err(errno) => return errno,
    };
    if cluster.pending_retires.contains(accepted_token) {
        return libc::EAGAIN;
    }
    let want_peer_addr = request.arg1 != 0 && request.arg2 != 0;
    let target_shard = match inet_tcp::pop_ready_tcp_accept_in_cluster(
        cluster,
        request.socket_token,
        accepted_token,
        response,
        want_peer_addr,
    ) {
        Ok(target) => target,
        Err(errno) => return errno,
    };
    if let Err(errno) = provider_accounting::charge_before_publish(accepted_token, request.pid, request.deadline_ns) {
        cleanup_rejected_accept(cluster, accepted_token, target_shard);
        return errno;
    }
    let pub_res = prepare_socket_publication(
        request,
        response,
        reply_cap,
        accepted_token,
        accepted_domain,
        linux_abi::SOCK_STREAM,
        false,
    );
    if pub_res != 0 {
        let _ = provider_accounting::retire_final(accepted_token);
        cleanup_rejected_accept(cluster, accepted_token, target_shard);
    }
    pub_res
}

/// Linux accept does not inherit the listener's open-description flags, but the
/// accepted socket has the listener's type (`accepted_type`).
pub(super) fn socket_publication_type(request: &NetdIpcRequest, accepted_type: u64) -> u64 {
    if request.op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT {
        accepted_type
            | (request.arg3 & (linux_abi::SOCK_NONBLOCK | linux_abi::SOCK_CLOEXEC))
    } else {
        request.arg1
    }
}


/// Publishes newly-created/accepted sockets only through the reply that
/// requested it.  Netd keeps the initial `refs = 1` until this succeeds; on a
/// rejection the broker has removed its invisible descriptor and this service
/// performs the single provider-side discard.
pub(super) fn prepare_socket_publication(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
    socket_token: u64,
    accepted_domain: u64,
    accepted_type: u64,
    discard_on_failure: bool,
) -> i32 {
    prepare_socket_publication_impl(
        request, response, reply_cap, socket_token, accepted_domain, accepted_type,
        discard_on_failure, None,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_socket_publication_impl(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
    socket_token: u64,
    accepted_domain: u64,
    accepted_type: u64,
    discard_on_failure: bool,
    initial_generation: Option<u64>,
) -> i32 {
    let discard = |token| {
        if discard_on_failure {
            discard_unpublished_socket_token(token)
        }
    };
    if reply_cap == 0 || socket_token == 0 {
        discard(socket_token);
        return libc::EINVAL;
    }
    let (operation, domain, protocol) = if request.op == SYSCALL_OFFLOAD_OP_LINUX_ACCEPT {
        // INET accept publishes via SOCKET shape with channel_id == 0 so
        // kernel net_broker_socket_publication_shape_valid admits AF_INET/AF_INET6.
        (SYSCALL_OFFLOAD_OP_LINUX_SOCKET as u64, accepted_domain, 0)
    } else {
        (request.op as u64, request.arg0, request.arg2)
    };
    let publication = NetBrokerPrepareSocketPublication {
        version: NET_BROKER_SOCKET_PUBLICATION_VERSION,
        reply_cap,
        caller_pid: request.pid,
        socket_token,
        operation,
        domain,
        socket_type: socket_publication_type(request, accepted_type),
        protocol,
        ..NetBrokerPrepareSocketPublication::default()
    };
    let args = RustosNetBrokerArgs {
        process_id: request.pid,
        op: if initial_generation.is_some() {
            rustos_user_abi::syscall::NET_BROKER_OP_PREPARE_SOCKET_SEEDED
        } else {
            NET_BROKER_OP_PREPARE_SOCKET_PUBLICATION
        },
        reserved0: 0,
        reserved1: 0,
        arg0: (&publication as *const NetBrokerPrepareSocketPublication) as u64,
        arg1: initial_generation.unwrap_or(0),
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    let prepared = settle_socket_publication_at(
        request,
        rustos_svc_runtime::syscall::monotonic_nanos(),
        socket_token,
        || {
            let result = syscall1(
                SYS_RUSTOS_NET_BROKER,
                (&args as *const RustosNetBrokerArgs) as u64,
            );
            if result < 0 {
                Err(last_errno())
            } else {
                Ok(())
            }
        },
        discard,
    );
    if let Err(errno) = prepared {
        return errno;
    }
    // The compat receiver verifies this token against the one transferred by
    // the kernel, then overwrites it with the fd it installed after a timely
    // reply take.  No numeric fd crosses this broker boundary.
    response.value = socket_token;
    0
}

/// Fuses direct client Job charging and reply-bound socket publication via
/// `NET_BROKER_OP_PREPARE_SOCKET_CHARGED`. On any failure the kernel rolls back
/// the Job charge, unbound transfer, and reserved ref, so `finish_direct_charge`
/// drops the pending `Charging` entry before `discard_unpublished_socket_token`
/// removes the local socket shell without issuing a refund.
#[allow(clippy::too_many_arguments)]
fn prepare_socket_publication_charged(
    request: &NetdIpcRequest,
    response: &mut NetdIpcResponse,
    reply_cap: u64,
    socket_token: u64,
    accepted_domain: u64,
    accepted_type: u64,
    initial_generation: Option<u64>,
) -> i32 {
    if reply_cap == 0 || socket_token == 0 || request.pid == 0 {
        discard_unpublished_socket_token(socket_token);
        return libc::EINVAL;
    }
    if let Err(errno) = request_deadline_remaining_ns_at(
        request,
        rustos_svc_runtime::syscall::monotonic_nanos(),
    ) {
        discard_unpublished_socket_token(socket_token);
        return errno;
    }
    if let Err(errno) = provider_accounting::begin_direct_charge(socket_token) {
        discard_unpublished_socket_token(socket_token);
        return errno;
    }
    socket_trace::stamp("job_prepare");
    let publication = NetBrokerPrepareSocketPublication {
        version: NET_BROKER_SOCKET_PUBLICATION_VERSION,
        reply_cap,
        caller_pid: request.pid,
        socket_token,
        operation: request.op as u64,
        domain: accepted_domain,
        socket_type: socket_publication_type(request, accepted_type),
        protocol: request.arg2,
        ..NetBrokerPrepareSocketPublication::default()
    };
    let args = RustosNetBrokerArgs {
        process_id: request.pid,
        op: rustos_user_abi::syscall::NET_BROKER_OP_PREPARE_SOCKET_CHARGED,
        reserved0: 0,
        reserved1: 0,
        arg0: (&publication as *const NetBrokerPrepareSocketPublication) as u64,
        arg1: initial_generation.unwrap_or(0),
        arg2: 0,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    let raw = syscall1(
        SYS_RUSTOS_NET_BROKER,
        (&args as *const RustosNetBrokerArgs) as u64,
    );
    socket_trace::stamp("job_rpc");
    let charge_result = if raw < 0 {
        Err(last_errno())
    } else if raw == 0 {
        Err(libc::EPROTO)
    } else {
        Ok(raw as u64)
    };
    if let Err(errno) = provider_accounting::finish_direct_charge(socket_token, charge_result) {
        discard_unpublished_socket_token(socket_token);
        return errno;
    }
    response.value = socket_token;
    0
}

/// Settles ownership after a prepared-reply bind attempt.  The prepare closure
/// owns no provider cleanup; its failure is the one point at which netd still
/// owns and must discard the unpublished initial reference.
pub(super) fn settle_socket_publication_at(
    request: &NetdIpcRequest,
    now_ns: u64,
    socket_token: u64,
    prepare: impl FnOnce() -> Result<(), i32>,
    discard: impl FnOnce(u64),
) -> Result<(), i32> {
    match request_deadline_remaining_ns_at(request, now_ns).and_then(|_| prepare()) {
        Ok(()) => Ok(()),
        Err(errno) => {
            // LIFECYCLE: The kernel reclaims only the non-visible descriptor
            // on a bind failure.  Exactly this transition closes netd's
            // original `refs = 1` provider ownership.
            discard(socket_token);
            Err(errno)
        }
    }
}

pub(super) fn discard_unpublished_socket_token(socket_token: u64) {
    if socket_token == 0 {
        return;
    }
    let request = NetdIpcRequest {
        socket_token,
        ..NetdIpcRequest::default()
    };
    let _ = handle_close(&request, &mut NetdIpcResponse::default());
}

#[cfg(test)]
mod token_batch_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn entropy_batch_refills_and_zeroes_consumed_words() {
        let mut batch = EntropyBatch::new();
        let mut seen = HashSet::new();
        for i in 0..(ENTROPY_BATCH_WORDS * 2 + 5) {
            let token = batch.next_token().expect("CSPRNG token");
            assert_ne!(token, 0);
            assert!(seen.insert(token), "duplicate token at iteration {i}");
            assert_eq!(batch.words[batch.next - 1], 0, "consumed slot must be wiped");
        }
    }
}
