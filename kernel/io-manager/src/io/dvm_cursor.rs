//! Cursor and record-offset arithmetic for the DVM shared rings.
//!
//! - **Owner:** `dvm_block`, `dvm_gpu_rpc`, `dvm_network` and the input
//!   `dvm_ring` call these functions for every peer-written cursor they
//!   consume, so the exact arithmetic runs unchanged under the Kani harnesses
//!   (`formal/ring-proofs.d/dvm_cursor.tsv`).
//! - **Boundary:** every cursor and header word that comes from shared memory
//!   is written by the untrusted Linux DVM or L0 and may hold any value. These
//!   functions are total: they never overflow, divide by zero or return an
//!   offset outside the region, and they reject (`None`/`false`) instead of
//!   clamping a forged cursor.
//! - **Lifecycle:** pure functions; no state, no atomics. Callers load the
//!   cursor with the documented ordering and pass the copy they loaded.
//! - **Failure:** `None`/`false` means a protocol violation (revoke) or no
//!   space (back-pressure); the caller chooses which.
//! - **Forbidden:** subtracting or indexing with a cursor that has not passed
//!   one of these checks.

/// The input-ring cursor check found a generation disagreement.
pub(crate) const CURSOR_MISMATCH_GENERATION: u64 = 1 << 0;
/// The shared consumer cursor differs from the software cursor.
pub(crate) const CURSOR_MISMATCH_CONSUMER: u64 = 1 << 1;
/// The producer cursor is behind the consumer cursor.
pub(crate) const CURSOR_MISMATCH_PRODUCER_BEHIND: u64 = 1 << 2;
/// The producer is more than a full ring ahead of the consumer.
pub(crate) const CURSOR_MISMATCH_OUTSTANDING: u64 = 1 << 3;

/// Records between two monotonic 64-bit cursors, or `None` when the pair is
/// not a valid ring state (producer behind consumer, or more than `depth`
/// records outstanding).
pub(crate) const fn outstanding_u64(producer: u64, consumer: u64, depth: u64) -> Option<u64> {
    if producer < consumer {
        return None;
    }
    let outstanding = producer - consumer;
    if outstanding > depth {
        return None;
    }
    Some(outstanding)
}

/// Whether the producer may publish one more record: the consumer is not ahead
/// of the producer, fewer than `depth` records are outstanding, and the
/// producer cursor can still advance without wrapping.
pub(crate) const fn ring_has_space_u64(producer: u64, consumer: u64, depth: u64) -> bool {
    consumer <= producer && producer < u64::MAX && producer - consumer < depth
}

/// Records between two wrapping 32-bit cursors, or `None` when more than
/// `slots` appear outstanding (a forged or corrupt producer).
pub(crate) const fn outstanding_wrapping_u32(producer: u32, consumer: u32, slots: u32) -> Option<u32> {
    let outstanding = producer.wrapping_sub(consumer);
    if outstanding > slots {
        return None;
    }
    Some(outstanding)
}

/// Whether a wrapping 32-bit producer may publish one more record.
pub(crate) const fn ring_has_space_wrapping_u32(producer: u32, consumer: u32, slots: u32) -> bool {
    producer.wrapping_sub(consumer) < slots
}

/// Region offset of ring entry number `index` (already reduced modulo the ring
/// depth), or `None` when the entry would not lie wholly inside `region_bytes`
/// or the byte arithmetic would overflow.
pub(crate) const fn entry_span(
    ring_offset: u64,
    index: u64,
    entry_bytes: u64,
    region_bytes: u64,
) -> Option<u64> {
    let Some(span) = index.checked_mul(entry_bytes) else {
        return None;
    };
    let Some(start) = ring_offset.checked_add(span) else {
        return None;
    };
    let Some(end) = start.checked_add(entry_bytes) else {
        return None;
    };
    if end > region_bytes {
        return None;
    }
    Some(start)
}

/// Region offset of the ring entry `sequence` maps to, or `None` when the
/// entry would not lie wholly inside `region_bytes`. `depth` and `entry_bytes`
/// may come from a decoded peer header; zero or overflowing geometry is
/// refused rather than trapped.
pub(crate) const fn ring_entry_start(
    ring_offset: u64,
    sequence: u64,
    depth: u64,
    entry_bytes: u64,
    region_bytes: u64,
) -> Option<u64> {
    if depth == 0 {
        return None;
    }
    entry_span(ring_offset, sequence % depth, entry_bytes, region_bytes)
}

/// Number of records one input-ring drain turn may copy: bounded by what is
/// outstanding, the per-turn bound and the destination room.
pub(crate) const fn drain_count(outstanding: u64, per_turn: u64, room: u64) -> u64 {
    let mut count = outstanding;
    if per_turn < count {
        count = per_turn;
    }
    if room < count {
        count = room;
    }
    count
}

/// Which input-ring cursor/generation checks fail, as a bitmap (0 = valid).
/// `header_*` are the peer-written snapshot words; `generation` and `consumer`
/// are this CPU's lease generation and software cursor.
pub(crate) const fn input_cursor_mismatch(
    header_generation: u64,
    header_consumer: u64,
    header_producer: u64,
    generation: u64,
    consumer: u64,
    depth: u64,
) -> u64 {
    let mut mismatch = 0;
    if header_generation != generation {
        mismatch |= CURSOR_MISMATCH_GENERATION;
    }
    if header_consumer != consumer {
        mismatch |= CURSOR_MISMATCH_CONSUMER;
    }
    if header_producer < consumer {
        mismatch |= CURSOR_MISMATCH_PRODUCER_BEHIND;
    }
    if header_producer.saturating_sub(consumer) > depth {
        mismatch |= CURSOR_MISMATCH_OUTSTANDING;
    }
    mismatch
}
