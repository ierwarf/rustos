//! Stock of default-sized UDP sockets built off the request path.
//!
//! Each default UDP socket owns 336 KiB (208 KiB RX + 128 KiB TX) of zeroed
//! ring buffers. Without recycling, every `bind()` allocated and zeroed a
//! fresh pair under shard/ports locks and every `close()` dropped it.
//!
//! - **Owner:** this module; **Concurrency:** one short mutex, never held
//!   across allocation or zeroing; **Failure:** a failed refill thread spawn
//!   falls back to inline builds; **Isolation:** `udp::Socket` buffers are
//!   strictly internal to `netd` (never mapped into userspace), `close()`
//!   clears the bound endpoint and resets both RX and TX metadata/payload
//!   rings, `hop_limit` is reset to `None`, and `netd` only writes packets
//!   via `send_slice` (never `send_with`), so no stale datagram, metadata,
//!   or option can ever be observed across sockets or processes.
use super::*;
use std::sync::{Condvar, Mutex, OnceLock};

// Keep two `NETD_REF_CLOSE_MAX` batches (8 each) ready so async final
// closes do not drain the stock into inline 336 KiB allocations; bounded
// socket-creation backpressure keeps pending closes within one batch.
pub(crate) const TARGET: usize = 16;
pub(crate) const MAX_STOCK: usize = 24;
const LOW_WATER: usize = TARGET / 2;

/// Thread creation crosses procd. Start before receiving bind requests,
/// not while holding the directory, port and packet-owner locks.
pub(in crate) fn start_refill() {
    let _ = stock();
}
/// Coalesce window before the background worker allocates replacement
/// sockets. Short-lived `bind()`/`close()` cycles return recycled sockets
/// well inside this window, avoiding 336 KiB alloc/zero/free churn.
// timing(coalesce): let short-lived bind/close cycles recycle before refilling.
// timing(pace): coalesce background refill across short-lived bind/close bursts before allocating 336 KiB sockets
const REFILL_COALESCE: Duration = Duration::from_millis(2);

struct StockState {
    ready: Vec<udp::Socket<'static>>,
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
    // Spawn outside `STOCK.get_or_init` so the worker never re-enters
    // initialization. Optional: if spawning fails, `take()` builds inline.
    REFILL_STARTED.get_or_init(|| {
        let _ = thread::Builder::new()
            .name("netd-udp-stock".into())
            .spawn(move || {
                if !inet_stack::demote_stock_refill_thread("udp-stock") {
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
                    loop {
                        {
                            let mut state =
                                stock.state.lock().unwrap_or_else(PoisonError::into_inner);
                            if state.ready.len() >= TARGET {
                                state.urgent = false;
                                break;
                            }
                        }
                        let socket = new_default_udp_socket();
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

#[inline]
fn has_default_capacities(socket: &udp::Socket<'static>) -> bool {
    socket.packet_recv_capacity() == UDP_DEFAULT_RX_SLOTS
        && socket.payload_recv_capacity() == UDP_DEFAULT_RX_BYTES
        && socket.packet_send_capacity() == UDP_DEFAULT_TX_SLOTS
        && socket.payload_send_capacity() == UDP_DEFAULT_TX_BYTES
}

#[inline]
fn is_fresh_closed(socket: &udp::Socket<'static>) -> bool {
    has_default_capacities(socket)
        && !socket.is_open()
        && socket.endpoint() == smoltcp::wire::IpListenEndpoint::default()
        && !socket.can_recv()
        && socket.recv_queue() == 0
        && socket.send_queue() == 0
        && socket.hop_limit().is_none()
}

/// Resets a default-sized `udp::Socket` and returns it to the stock if
/// and only if it passes every freshness invariant. Non-default sockets
/// (unbound empty shells or custom `SO_RCVBUF`) are dropped immediately.
pub(in crate) fn recycle_and_put(mut socket: udp::Socket<'static>) {
    if !has_default_capacities(&socket) {
        return;
    }
    // Clear endpoint and reset both RX/TX payload & metadata rings.
    socket.close();
    socket.set_hop_limit(None);
    if !is_fresh_closed(&socket) {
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

/// Non-allocating take of a fresh default-sized closed UDP socket from
/// the stock. Signals the background refill worker on threshold crossing.
pub(crate) fn try_take() -> Option<udp::Socket<'static>> {
    let stock = stock();
    let mut state = stock.state.lock().unwrap_or_else(PoisonError::into_inner);
    let taken = state.ready.pop();
    // Hysteresis: an isolated bind/close cycles TARGET -> TARGET-1
    // -> TARGET. Waking at TARGET-1 made every such bind pay for
    // a condvar wake even if no allocation was necessary.
    if taken.is_none() && !state.urgent {
        state.urgent = true;
        stock.refill.notify_one();
    } else if state.ready.len() == LOW_WATER {
        stock.refill.notify_one();
    }
    taken
}

/// Takes a fresh default-sized closed UDP socket from the stock, falling
/// back to an inline build if the stock is empty.
pub(crate) fn take() -> udp::Socket<'static> {
    try_take().unwrap_or_else(new_default_udp_socket)
}
