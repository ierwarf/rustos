//! Because `poll_turn` drains the full available RX batch before running
//! `poll_egress`, disabling delayed ACK coalesces per-batch ACKs automatically
//! while avoiding a 2 ms timer stall on the trailing segment of a peer burst.
//! Stock of default-sized TCP sockets built off the request path.
//!
//! Each default socket owns 1.5 MiB of zeroed ring buffers; building one
//! costs about 50 us of memset. A backlog-8 `listen` used to build eight of
//! them under the shard lock (measured 255-460 us). The stock moves that work
//! to one background thread; an empty stock falls back to the synchronous
//! build, so the stock is an optimization and never an admission gate.
//!
//! - **Owner:** this module; **Concurrency:** one short mutex, never held
//!   across an allocation; **Failure:** a failed refill thread spawn leaves
//!   the synchronous path; **Forbidden:** handing out a socket that is not
//!   in the freshly built `Closed` state with default-sized buffers.
use super::*;
use std::sync::{Condvar, Mutex, OnceLock};

/// One typical backlog-8 (12 MiB) warmed off the request path. Keep
/// room for one more returned backlog burst without unmapping immediately.
// Keep two `NETD_REF_CLOSE_MAX` batches (8 each) ready so async final
// closes do not drain the stock into inline 1.5 MiB allocations; bounded
// socket-creation backpressure keeps pending closes within one batch.
pub(crate) const TARGET: usize = 16;
pub(crate) const MAX_STOCK: usize = 24;
const LOW_WATER: usize = TARGET / 2;

/// Thread creation crosses procd. Start before receiving socket requests,
/// not while holding the directory, port, or shard locks.
pub(in crate) fn start_refill() {
    let _ = stock();
}
/// Coalesce window before the background worker allocates replacement
/// sockets. Short-lived `listen(8)`/`close()` cycles return recycled
/// sockets well inside this window, avoiding 12 MiB alloc/zero/unmap churn.
// timing(coalesce): let short-lived listen/close cycles recycle before refilling.
// timing(pace): coalesce background refill across short-lived listen/close bursts before allocating 1.5 MiB sockets
const REFILL_COALESCE: Duration = Duration::from_millis(2);

struct StockState {
    ready: Vec<tcp::Socket<'static>>,
    urgent: bool,
}

struct Stock {
    state: Mutex<StockState>,
    refill: Condvar,
}

fn stock() -> &'static Stock {
    static STOCK: OnceLock<Stock> = OnceLock::new();
    static REFILL_STARTED: OnceLock<()> = OnceLock::new();
    let stock = STOCK.get_or_init(|| Stock {
        state: Mutex::new(StockState {
            ready: Vec::with_capacity(MAX_STOCK),
            urgent: false,
        }),
        refill: Condvar::new(),
    });
    // Spawn the worker outside `STOCK.get_or_init` so it never re-enters
    // initialization. The worker is optional: without it take builds inline.
    REFILL_STARTED.get_or_init(|| {
        let _ = thread::Builder::new()
            .name("netd-tcp-stock".into())
            .spawn(move || {
                if !demote_stock_refill_thread("tcp-stock") {
                    return;
                }
                let mut deadline: Option<StdInstant> = None;
                loop {
                    {
                        let mut state =
                            stock.state.lock().unwrap_or_else(PoisonError::into_inner);
                        loop {
                            if state.ready.len() >= TARGET {
                                state.urgent = false;
                                deadline = None;
                                state = stock
                                    .refill
                                    .wait(state)
                                    .unwrap_or_else(PoisonError::into_inner);
                                continue;
                            }
                            if state.urgent {
                                deadline = None;
                                break;
                            }
                            let now = StdInstant::now();
                            let target_time = *deadline.get_or_insert(now + REFILL_COALESCE);
                            if now >= target_time {
                                deadline = None;
                                break;
                            }
                            let (next, _) = stock
                                .refill
                                .wait_timeout(state, target_time.saturating_duration_since(now))
                                .unwrap_or_else(PoisonError::into_inner);
                            state = next;
                        }
                    }
                    let mut built = 0usize;
                    loop {
                        let is_urgent = {
                            let mut state =
                                stock.state.lock().unwrap_or_else(PoisonError::into_inner);
                            if state.ready.len() >= TARGET {
                                state.urgent = false;
                                break;
                            }
                            state.urgent
                        };
                        if built > 0 && !is_urgent {
                            // timing(pace): let active socket requests run between speculative stock allocations.
                            thread::yield_now();
                        }
                        let socket = new_tcp_socket(
                            INET_TCP_RX_BUFFER_CAPACITY,
                            INET_TCP_TX_BUFFER_CAPACITY,
                        );
                        built += 1;
                        let mut state =
                            stock.state.lock().unwrap_or_else(PoisonError::into_inner);
                        if state.ready.len() < MAX_STOCK {
                            state.ready.push(socket);
                        }
                        if state.ready.len() >= TARGET {
                            state.urgent = false;
                            break;
                        }
                    }
                }
            });
    });
    stock
}

/// Resets an untouched `Listen` socket back to the exact default `Closed`
/// configuration produced by `new_tcp_socket`.
pub(crate) fn recycle_unused_listener(socket: &mut tcp::Socket<'static>) {
    debug_assert_eq!(socket.state(), tcp::State::Listen);
    debug_assert!(socket.remote_endpoint().is_none());
    debug_assert_eq!(socket.recv_queue(), 0);
    debug_assert_eq!(socket.send_queue(), 0);
    socket.abort();
    socket.set_nagle_enabled(true);
    socket.set_keep_alive(None);
    socket.set_hop_limit(None);
    socket.set_ack_delay(None);
    socket.set_timeout(None);
}

/// Resets a detached TCP socket whose remote tuple is already gone and returns
/// it to the stock when its ring capacities match the default pool.
pub(crate) fn recycle_closed_and_put(mut socket: tcp::Socket<'static>) {
    if socket.remote_endpoint().is_some()
        || socket.recv_queue() != 0
        || socket.send_queue() != 0
        || socket.recv_capacity() != INET_TCP_RX_BUFFER_CAPACITY
        || socket.send_capacity() != INET_TCP_TX_BUFFER_CAPACITY
    {
        return;
    }
    socket.abort();
    socket.set_nagle_enabled(true);
    socket.set_keep_alive(None);
    socket.set_hop_limit(None);
    socket.set_ack_delay(None);
    socket.set_timeout(None);
    put_closed(socket);
}

/// Returns a freshly reset, default-sized `Closed` socket to the stock.
pub(in crate) fn put_closed(socket: tcp::Socket<'static>) {
    if socket.state() != tcp::State::Closed
        || socket.is_open()
        || socket.remote_endpoint().is_some()
        || socket.recv_queue() != 0
        || socket.send_queue() != 0
        || socket.recv_capacity() != INET_TCP_RX_BUFFER_CAPACITY
        || socket.send_capacity() != INET_TCP_TX_BUFFER_CAPACITY
    {
        return;
    }
    let stock = stock();
    let mut state = stock.state.lock().unwrap_or_else(PoisonError::into_inner);
    if state.ready.len() < MAX_STOCK {
        state.ready.push(socket);
    }
    if state.ready.len() >= TARGET {
        state.urgent = false;
    }
}

/// Non-allocating take of a default-sized `Closed` socket from the stock.
/// Signals the background refill worker on threshold crossing.
pub(in crate) fn try_take() -> Option<tcp::Socket<'static>> {
    let stock = stock();
    let mut state = stock.state.lock().unwrap_or_else(PoisonError::into_inner);
    let taken = state.ready.pop();
    // Hysteresis: an isolated listen/close cycles TARGET -> TARGET-1 -> TARGET.
    // Waking at TARGET-1 made every such call pay for a condvar wake even when
    // no allocation was necessary.
    if taken.is_none() {
        if !state.urgent {
            state.urgent = true;
            stock.refill.notify_one();
        }
    } else if state.ready.len() == LOW_WATER {
        stock.refill.notify_one();
    }
    taken
}

/// A default-sized `Closed` socket: stocked when available, built otherwise.
pub(in crate) fn take() -> tcp::Socket<'static> {
    try_take().unwrap_or_else(|| {
        new_tcp_socket(INET_TCP_RX_BUFFER_CAPACITY, INET_TCP_TX_BUFFER_CAPACITY)
    })
}
