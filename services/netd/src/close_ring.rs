//! Shared-memory SPSC close-reap worker (`netd-close-reap`) and maintenance
//! scheduling-domain entry helper.
//!
//! - **Owner:** `netd` owns the sealed `netd_close_ring::REGION_BYTES` mapping
//!   and the dedicated `netd-close-reap` consumer/producer thread; Ring 0
//!   `netd_refs` remains the authoritative custody table.
//! - **Boundary:** `SQ` entries are validated before touching `ref_replay_log()`
//!   or socket tables. `NETD_IPC_OP_REF_MAINTENANCE` stays active as fallback.
//! - **Lifecycle:** `init()` registers `(fd, notify_ep)` via
//!   `NET_BROKER_OP_CLOSE_RING_MAP` after `IPC_SERVICE_NETD` registration.
//! - **Concurrency:** Single kernel producer -> single `netd` consumer on `SQ`;
//!   single `netd` producer -> single kernel consumer on `CQ`. `ref_replay_log()`
//!   is never held across `close_token_in()`, broker syscalls, or parking.
//! - **Failure:** Opt-out or registration failure logs and falls back cleanly
//!   to `NETD_IPC_OP_REF_MAINTENANCE`. Full `CQ` applies bounded backoff so no
//!   completion is ever dropped. Transient `close_token_in()` errors cancel
//!   their uncommitted replay reservation and report `EAGAIN`.

use super::*;
use core::sync::atomic::Ordering;
use rustos_user_abi::netd_close_ring as wire;
use rustos_user_abi::syscall::{
    NET_BROKER_OP_CLOSE_RING_MAP, NET_BROKER_OP_CLOSE_RING_WAKE, NetdRefAckWire,
};
#[cfg(not(test))]
use rustos_user_abi::syscall::SYS_RUSTOS_SCHED_ENTER_MAINT_DOMAIN;
use std::sync::OnceLock;

/// Minimum nonzero inline request limit accepted by
/// `SYS_RUSTOS_IPC_ENDPOINT_CREATE_WITH_LIMITS` (`ipc_ops.rs` rejects `0`).
const NOTIFY_ENDPOINT_BYTES: usize = 16;

// timing(park): bound on a lost endpoint notification only; Ring 0 wakes
// `notify_ep` whenever `sq_publish()` observes `netd_waiter_armed != 0`.
const CLOSE_RING_IDLE_BACKSTOP_MS: u64 = 50;

// timing(backoff): brief pause when `close_cq` stays full past initial yields
// or if receiving on `notify_ep` fails unexpectedly.
const CQ_FULL_BACKOFF: Duration = Duration::from_millis(1);
// timing(backoff): yield briefly before sleeping when `close_cq` is temporarily full.
const CQ_FULL_YIELD_SPINS: usize = 16;

/// Soft burst budget before checking `cq_head` retirements and yielding back
/// to the loop header.
const CLOSE_BURST_BUDGET_NS: u64 =
    rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS * 1_000_000;

/// `(cq_seq, epoch, operation, socket_token)` awaiting implicit `cq_head` ACK.
type PendingReplayRetires = VecDeque<(u64, u64, u64, u64)>;

#[derive(Clone, Copy)]
struct CloseRing {
    base: *mut u8,
    notify_ep: u64,
}

// SAFETY: process-lifetime sealed `MAP_SHARED` mapping; `Header` cursors and
// flags are atomic, and only the single `netd-close-reap` thread accesses
// `SQ` consumer and `CQ` producer slots.
unsafe impl Send for CloseRing {}
unsafe impl Sync for CloseRing {}

impl CloseRing {
    fn header(&self) -> &wire::Header {
        // SAFETY: page-aligned mapping of `REGION_BYTES >= HEADER_BYTES`.
        unsafe { &*self.base.cast::<wire::Header>() }
    }

    fn sq_slot_ptr(&self, idx: usize) -> *const wire::SqEntry {
        debug_assert!(idx < wire::SLOTS);
        // SAFETY: `SQ_OFFSET + SLOTS * size_of::<SqEntry>() <= REGION_BYTES`.
        unsafe { self.base.add(wire::SQ_OFFSET).cast::<wire::SqEntry>().add(idx) }
    }

    fn cq_slot_ptr(&self, idx: usize) -> *mut wire::CqEntry {
        debug_assert!(idx < wire::SLOTS);
        // SAFETY: `CQ_OFFSET + SLOTS * size_of::<CqEntry>() <= REGION_BYTES`.
        unsafe { self.base.add(wire::CQ_OFFSET).cast::<wire::CqEntry>().add(idx) }
    }
}

static CLOSE_RING: OnceLock<CloseRing> = OnceLock::new();

/// Moves the calling `netd` maintenance thread into `NETD_MAINT_DOMAIN`
/// (`SYS_RUSTOS_SCHED_ENTER_MAINT_DOMAIN`). Refusal is logged and non-fatal so
/// older kernels and host tests continue safely.
pub(crate) fn enter_maint_domain(role: &str) -> bool {
    #[cfg(not(test))]
    {
        // SAFETY: pointer-free syscall that moves only the calling thread into
        // netd's manifest-authorized maintenance scheduling domain.
        let status = unsafe {
            rustos_svc_runtime::syscall::syscall0(SYS_RUSTOS_SCHED_ENTER_MAINT_DOMAIN)
        };
        if status != 0 {
            debug_line(&format!(
                "netd: role={role} maint domain entry refused status={status}"
            ));
            return false;
        }
    }
    let _ = role;
    true
}

pub(super) fn init() {
    if option_env!("RUSTOS_NETD_CLOSE_RING") == Some("0") {
        return;
    }
    let notify_res =
        rustos_svc_runtime::ipc::endpoint_create_with_limits(NOTIFY_ENDPOINT_BYTES as u64, 0);
    if notify_res <= 0 {
        debug_line(&format!(
            "netd: close ring endpoint unavailable status={notify_res}; retaining IPC"
        ));
        return;
    }
    let notify_ep = notify_res as u64;
    let Some(base) = packet_provider::alloc_sealed_memfd_mapping(
        c"netd-close-ring",
        wire::REGION_BYTES,
        |fd| {
            packet_provider::call_packet_broker(
                NET_BROKER_OP_CLOSE_RING_MAP,
                fd as u64,
                notify_ep,
            )
            .map(|_| ())
        },
    ) else {
        debug_line("netd: close ring unavailable; retaining IPC");
        return;
    };
    let ring = CloseRing { base, notify_ep };
    let _ = CLOSE_RING.set(ring);
    let cluster = global_cluster();
    match thread::Builder::new()
        .name("netd-close-reap".into())
        .spawn(move || close_reap_loop(ring, cluster))
    {
        Ok(_) => debug_line("netd: close ring registered"),
        Err(error) => debug_line(&format!(
            "netd: close reap worker unavailable error={error}; retaining IPC"
        )),
    }
}

fn sq_entry_valid(entry: &wire::SqEntry) -> bool {
    entry.op == SYSCALL_OFFLOAD_OP_LINUX_CLOSE
        && entry.socket_token != 0
        && entry.epoch != 0
        && entry.operation != 0
}

fn sq_entry_key(entry: &wire::SqEntry) -> NetdRefAckWire {
    NetdRefAckWire {
        operation_hi: entry.epoch,
        operation_lo: entry.operation,
        socket_token: entry.socket_token,
        op: SYSCALL_OFFLOAD_OP_LINUX_CLOSE,
        ..NetdRefAckWire::default()
    }
}

/// Processes one `SqEntry` and returns `(CqEntry, track_replay_on_cq)`.
/// Never holds `ref_replay_log()` across `close_token_in()`.
fn execute_sq_entry(
    entry: &wire::SqEntry,
    mut reserve: impl FnMut(&NetdRefAckWire) -> Result<RefReplayAction, i32>,
    mut close: impl FnMut(u64, &mut u64) -> Result<i32, i32>,
    mut settle: impl FnMut(&NetdRefAckWire, Result<(i32, u64), i32>),
) -> (wire::CqEntry, bool) {
    if !sq_entry_valid(entry) {
        return (
            wire::CqEntry {
                epoch: entry.epoch,
                operation: entry.operation,
                socket_token: entry.socket_token,
                status: libc::EINVAL,
                reserved: 0,
            },
            false,
        );
    }
    let key = sq_entry_key(entry);
    let (status, track_replay) = match reserve(&key) {
        Ok(RefReplayAction::Execute) => {
            let mut remaining = 0_u64;
            match close(entry.socket_token, &mut remaining) {
                Ok(status) => {
                    settle(&key, Ok((status, remaining)));
                    (status, true)
                }
                // Cancel uncommitted close so Ring 0 retries instead of
                // pinning a permanent non-zero complete=true replay record.
                Err(_) => {
                    settle(&key, Err(libc::EAGAIN));
                    (libc::EAGAIN, false)
                }
            }
        }
        Ok(RefReplayAction::Replay(status)) => (status, true),
        Err(errno) => (errno, false),
    };
    (
        wire::CqEntry {
            epoch: entry.epoch,
            operation: entry.operation,
            socket_token: entry.socket_token,
            status,
            reserved: 0,
        },
        track_replay,
    )
}

fn retire_acked_closes(
    hdr: &wire::Header,
    pending_retires: &mut PendingReplayRetires,
    last_retired_cq_head: &mut u64,
) {
    let cq_head = hdr.cq_head.load(Ordering::Acquire);
    if !pending_retires.is_empty() && cq_head != *last_retired_cq_head {
        ref_replay::retire_ring_closes(cq_head, pending_retires);
        *last_retired_cq_head = cq_head;
    }
}

fn publish_completion(
    ring: CloseRing,
    pending_retires: &mut PendingReplayRetires,
    last_retired_cq_head: &mut u64,
    entry: wire::CqEntry,
    track_replay: bool,
) {
    let hdr = ring.header();
    let mut spins = 0_usize;
    let mut sleep_ticks = 0_u32;
    loop {
        retire_acked_closes(hdr, pending_retires, last_retired_cq_head);
        if let Some((tail, idx)) = hdr.cq_push_slot() {
            // SAFETY: `cq_push_slot()` proved exclusive ownership of `idx`
            // until `cq_publish(tail)` releases it.
            unsafe {
                core::ptr::write(ring.cq_slot_ptr(idx), entry);
            }
            if track_replay {
                pending_retires.push_back((tail, entry.epoch, entry.operation, entry.socket_token));
            }
            if hdr.cq_publish(tail) {
                let _ = packet_provider::call_packet_broker(NET_BROKER_OP_CLOSE_RING_WAKE, 0, 0);
            }
            return;
        }
        if spins < CQ_FULL_YIELD_SPINS {
            spins += 1;
            // timing(backoff): yield while Ring 0 consumes a temporarily full `close_cq`.
            thread::yield_now();
        } else {
            // Periodically re-kick Ring 0 while `close_cq` stays full so a
            // missed wake edge cannot wedge the close-reap thread.
            if sleep_ticks % 16 == 0 {
                let _ = packet_provider::call_packet_broker(NET_BROKER_OP_CLOSE_RING_WAKE, 0, 0);
            }
            sleep_ticks = sleep_ticks.wrapping_add(1);
            // timing(backoff): pause while Ring 0 drains a temporarily full `close_cq`.
            thread::sleep(CQ_FULL_BACKOFF);
        }
    }
}

fn wait_for_sq(ring: CloseRing, scratch: &mut [u8; NOTIFY_ENDPOINT_BYTES]) {
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let args = IpcRecvWithSenderArgs {
        endpoint: ring.notify_ep,
        request_ptr: scratch.as_mut_ptr() as u64,
        request_capacity: scratch.len() as u64,
        reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
        sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
        sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
    };
    // timing(park): bounded fallback wait on `notify_ep` for `close_sq` arrivals.
    // SAFETY: `args`, `scratch`, and output scalars stay live until return.
    let status = unsafe {
        rustos_svc_runtime::syscall::syscall2(
            SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
            (&args as *const IpcRecvWithSenderArgs) as u64,
            CLOSE_RING_IDLE_BACKSTOP_MS,
        )
    };
    if status < 0 && status != -(libc::EAGAIN as i64) && status != -(libc::EINTR as i64) {
        // timing(backoff): avoid spinning if receiving on `notify_ep` fails persistently.
        thread::sleep(CQ_FULL_BACKOFF);
    }
}

fn close_reap_loop(ring: CloseRing, cluster: &'static ShardCluster) {
    enter_maint_domain("close-reap");
    let hdr = ring.header();
    let mut pending_retires = PendingReplayRetires::with_capacity(wire::SLOTS);
    let mut last_retired_cq_head = hdr.cq_head.load(Ordering::Acquire);
    let mut scratch = [0_u8; NOTIFY_ENDPOINT_BYTES];
    loop {
        let burst_start = rustos_svc_runtime::syscall::monotonic_nanos();
        let mut drained_any = false;
        let mut burst_hit = false;
        while let Some((head, idx)) = hdr.sq_pop_slot() {
            drained_any = true;
            // SAFETY: `sq_pop_slot()` acquired `sq_tail`; copy before
            // `sq_consume(head)` releases the slot back to Ring 0.
            let entry = unsafe { core::ptr::read(ring.sq_slot_ptr(idx)) };
            hdr.sq_consume(head);
            retire_acked_closes(hdr, &mut pending_retires, &mut last_retired_cq_head);
            let (completion, track_replay) = execute_sq_entry(
                &entry,
                ref_replay::reserve_ring_close,
                |token, remaining| socket_lifecycle::close_token_in(cluster, token, remaining),
                ref_replay::settle_ring_close,
            );
            publish_completion(
                ring,
                &mut pending_retires,
                &mut last_retired_cq_head,
                completion,
                track_replay,
            );
            if rustos_svc_runtime::syscall::monotonic_nanos().saturating_sub(burst_start)
                >= CLOSE_BURST_BUDGET_NS
            {
                burst_hit = true;
                break;
            }
        }
        retire_acked_closes(hdr, &mut pending_retires, &mut last_retired_cq_head);
        if burst_hit || drained_any {
            continue;
        }
        if hdr.arm_netd_waiter() {
            wait_for_sq(ring, &mut scratch);
            hdr.clear_netd_waiter();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sq(epoch: u64, operation: u64, socket_token: u64) -> wire::SqEntry {
        wire::SqEntry {
            epoch,
            operation,
            socket_token,
            op: SYSCALL_OFFLOAD_OP_LINUX_CLOSE,
            flags: 0,
            reserved: 0,
        }
    }

    #[test]
    fn ring_close_replays_settled_result_cancels_transient_err_and_retires_by_cq_head() {
        let log = core::cell::RefCell::new(HashMap::new());
        let mut pending = PendingReplayRetires::new();
        let mut calls = 0_usize;

        let e1 = sq(7, 1, 101);
        let (cq1, track1) = execute_sq_entry(
            &e1,
            |key| ref_replay::reserve_ring_close_in(&mut log.borrow_mut(), key),
            |token, rem| {
                assert_eq!(token, 101);
                calls += 1;
                *rem = 0;
                Ok(0)
            },
            |key, outcome| ref_replay::settle_ring_close_in(&mut log.borrow_mut(), key, outcome),
        );
        assert_eq!(cq1.status, 0);
        assert!(track1);
        pending.push_back((0, cq1.epoch, cq1.operation, cq1.socket_token));

        // Duplicate op replays cached result without invoking close again.
        let (cq1_dup, track1_dup) = execute_sq_entry(
            &e1,
            |key| ref_replay::reserve_ring_close_in(&mut log.borrow_mut(), key),
            |_, _| unreachable!("replayed close must not re-execute"),
            |key, outcome| ref_replay::settle_ring_close_in(&mut log.borrow_mut(), key, outcome),
        );
        assert_eq!(cq1_dup.status, 0);
        assert!(track1_dup);
        assert_eq!(calls, 1);

        // Transient error cancels uncommitted reservation and skips replay tracking.
        let e2 = sq(7, 2, 102);
        let (cq2, track2) = execute_sq_entry(
            &e2,
            |key| ref_replay::reserve_ring_close_in(&mut log.borrow_mut(), key),
            |_, _| Err(libc::EIO),
            |key, outcome| ref_replay::settle_ring_close_in(&mut log.borrow_mut(), key, outcome),
        );
        assert_eq!(cq2.status, libc::EAGAIN);
        assert!(!track2);
        assert!(!log.borrow().contains_key(&(0, 7, 2)));

        // Invalid entry never touches replay log or close.
        let mut bad = sq(7, 3, 0);
        bad.op = SYSCALL_OFFLOAD_OP_LINUX_CLOSE;
        let (cq_bad, track_bad) = execute_sq_entry(
            &bad,
            |_| unreachable!("invalid entry must not reserve"),
            |_, _| unreachable!("invalid entry must not close"),
            |_, _| unreachable!("invalid entry must not settle"),
        );
        assert_eq!(cq_bad.status, libc::EINVAL);
        assert!(!track_bad);

        // Implicit ACK: cq_head == 0 keeps seq 0; cq_head == 1 retires seq 0.
        ref_replay::retire_ring_closes_in(&mut log.borrow_mut(), 0, &mut pending);
        assert!(log.borrow().contains_key(&(0, 7, 1)));
        assert_eq!(pending.len(), 1);
        ref_replay::retire_ring_closes_in(&mut log.borrow_mut(), 1, &mut pending);
        assert!(log.borrow().is_empty());
        assert!(pending.is_empty());
    }

    #[test]
    fn retire_ring_closes_handles_wrapping_u64_sequences() {
        let mut log = HashMap::new();
        let key = sq_entry_key(&sq(9, 10, 200));
        assert!(matches!(
            ref_replay::reserve_ring_close_in(&mut log, &key),
            Ok(RefReplayAction::Execute)
        ));
        ref_replay::settle_ring_close_in(&mut log, &key, Ok((0, 0)));
        let mut pending = PendingReplayRetires::from([(u64::MAX, 9, 10, 200)]);
        ref_replay::retire_ring_closes_in(&mut log, u64::MAX, &mut pending);
        assert_eq!(pending.len(), 1);
        assert!(log.contains_key(&(0, 9, 10)));
        ref_replay::retire_ring_closes_in(&mut log, 0, &mut pending);
        assert!(pending.is_empty());
        assert!(log.is_empty());
    }
}
