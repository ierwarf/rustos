//! Snapshot levels while the shard still owns socket state. Wake notifications
//! remain post-unlock and use the established readiness generation protocol.
use super::*;
use rustos_user_abi::{netd_readiness as wire, syscall::NET_BROKER_OP_READINESS_MAP};
use std::sync::OnceLock;

struct Arena(*mut u8);

// SAFETY: process-lifetime size-sealed mapping. Payload words are atomic;
// writers to each deterministic slot are serialized by its stripe.
unsafe impl Send for Arena {}
unsafe impl Sync for Arena {}

static ARENA: OnceLock<Arena> = OnceLock::new();
static STRIPES: [Mutex<()>; 64] = [const { Mutex::new(()) }; 64];

pub(super) fn init() {
    // Compile-time A/B, affecting only this optional optimization.
    if option_env!("RUSTOS_NETD_READINESS_ARENA") == Some("0") {
        return;
    }
    let mapping = packet_provider::alloc_sealed_memfd_mapping(
        c"netd-readiness", wire::REGION_BYTES, |fd| {
            packet_provider::call_packet_broker(NET_BROKER_OP_READINESS_MAP, fd as u64, 0).map(|_| ())
        },
    );
    if let Some(base) = mapping {
        let _ = ARENA.set(Arena(base));
        debug_line("netd: immediate readiness arena registered");
    } else {
        debug_line("netd: immediate readiness arena unavailable; retaining IPC");
    }
}

pub(super) fn begin(shard: usize) {
    if let Some(arena) = ARENA.get() {
        // SAFETY: the permanently mapped first page contains the atomic header.
        unsafe { &*arena.0.cast::<wire::Header>() }.begin(shard);
    }
}

pub(super) fn end(shard: usize) {
    if let Some(arena) = ARENA.get() {
        // SAFETY: same pinned header and writer as begin.
        unsafe { &*arena.0.cast::<wire::Header>() }.end(shard);
    }
}

pub(super) fn publish(token: u64, generation: u64, bits: Option<u32>, shard: usize) {
    let Some(arena) = ARENA.get() else { return };
    let index = wire::index(token);
    let _writer = STRIPES[index % STRIPES.len()].lock().unwrap_or_else(|p| p.into_inner());
    // SAFETY: index is bounded and Slot divides the page size. The anonymous
    // memfd starts zeroed, a valid representation for all atomic fields.
    let slot = unsafe { &*arena.0.add(wire::HEADER_BYTES).cast::<wire::Slot>().add(index) };
    slot.store(token, bits.map(|bits| wire::Level {
        generation, bits: bits | (shard as u32) << wire::SHARD_SHIFT,
    }));
}
