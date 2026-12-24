//! Read-only to compat; authoritative options stay with the owning netd shard.
use super::*;
use rustos_user_abi::{netd_socket_options as wire, syscall::NET_BROKER_OP_SOCKET_OPTIONS_MAP};
use std::sync::OnceLock;

struct Arena(*mut u8);

// SAFETY: process-lifetime size-sealed mapping of atomic slots. Writers to
// each slot are serialized by its stripe, including collisions across shards.
unsafe impl Send for Arena {}
unsafe impl Sync for Arena {}

static ARENA: OnceLock<Arena> = OnceLock::new();
static STRIPES: [Mutex<()>; 64] = [const { Mutex::new(()) }; 64];

pub(super) fn init() {
    if option_env!("RUSTOS_NETD_SOCKET_OPTIONS_ARENA") == Some("0") {
        return;
    }
    let mapping = packet_provider::alloc_sealed_memfd_mapping(
        c"netd-socket-options",
        wire::REGION_BYTES,
        |fd| {
            packet_provider::call_packet_broker(NET_BROKER_OP_SOCKET_OPTIONS_MAP, fd as u64, 0)
                .map(|_| ())
        },
    );
    if let Some(base) = mapping {
        let _ = ARENA.set(Arena(base));
        debug_line("netd: socket options arena registered");
    }
}

/// Caller owns the socket shard. Removing before migration or retirement
/// invalidates that identity before its new shard (or incarnation) publishes.
pub(super) fn publish(token: u64, value: Option<i32>) {
    publish_bound(token, value, [0; 8]);
}

pub(super) fn publish_bound(token: u64, value: Option<i32>, name: [u8; 8]) {
    let Some(arena) = ARENA.get() else { return };
    let index = wire::index(token);
    let _writer = STRIPES[index % STRIPES.len()].lock().unwrap_or_else(|p| p.into_inner());
    // SAFETY: the sealed, permanently pinned region contains exactly SLOTS
    // aligned slots. Zero-filled pages are valid for all atomic words.
    let slot = unsafe { &*arena.0.cast::<wire::Slot>().add(index) };
    slot.store_bound(token, value, name);
}
