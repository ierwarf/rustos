//! Shared-memory atomic control words, header decoding, and record snapshots
//! for the DVM input ring.
//!
//! - **Owner:** `kernel-io-manager::input::dvm_ring` owns the wire layout and
//!   acquire/release control-word discipline over the admitted aperture.
//! - **Boundary:** Every byte in the shared aperture is untrusted; control
//!   words are independent concurrent atomics and must never be read bytewise.
//! - **Lifecycle:** Validate alignment at install, snapshot headers with
//!   consumer-before-producer ordering, and copy each record once.
//! - **Concurrency:** Load `Acquire`, publish `Release`, RMW `AcqRel`/`Acquire`;
//!   no lock is held and no allocation occurs.
//! - **Failure:** Unpublished all-zero magic reports `Unpublished`; malformed
//!   headers record a field-level milestone and report `Invalid`.
//! - **Forbidden:** No non-atomic byte read of cursors/flags, no double-read of
//!   untrusted record slots, and no panic on flag updates.
//! - **Evidence:** `dvm-input-ingress` and `input_ring_control_words_are_atomic_and_ordered`.

use core::mem::{align_of, size_of};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use driver_domain_protocol::{
    DVM_HOST_SESSION_OBSERVATION_OFFSET, DVM_INPUT_RING_APERTURE_BYTES,
    DVM_INPUT_RING_CONSUMER_OFFSET, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET,
    DVM_INPUT_RING_FLAGS_OFFSET, DVM_INPUT_RING_HEADER_BYTES, DVM_INPUT_RING_PRODUCER_OFFSET,
    DVM_INPUT_RING_RECORD_BYTES, DVM_INPUT_RING_SLOT_COUNT, DvmInputRingHeader,
};

/// Every shared control word is addressed through `Atomic*::from_ptr`; the
/// encoded ring layout remains bytes-on-the-wire rather than a Rust struct.
pub(super) const fn input_ring_atomic_control_layout_is_valid() -> bool {
    DVM_HOST_SESSION_OBSERVATION_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_HOST_SESSION_OBSERVATION_OFFSET >= DvmInputRingHeader::encoded_len()
        && DVM_HOST_SESSION_OBSERVATION_OFFSET + size_of::<AtomicU64>()
            <= DVM_INPUT_RING_HEADER_BYTES as usize
        && DVM_INPUT_RING_FLAGS_OFFSET % align_of::<AtomicU32>() == 0
        && DVM_INPUT_RING_PRODUCER_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_CONSUMER_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET % align_of::<AtomicU64>() == 0
        && DVM_INPUT_RING_FLAGS_OFFSET + size_of::<u32>() <= DVM_INPUT_RING_PRODUCER_OFFSET
        && DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<u64>() <= DVM_INPUT_RING_CONSUMER_OFFSET
        && DVM_INPUT_RING_CONSUMER_OFFSET + size_of::<u64>()
            <= DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET
        && DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<u64>()
            <= DvmInputRingHeader::encoded_len()
        && size_of::<AtomicU32>() == size_of::<u32>()
        && size_of::<AtomicU64>() == size_of::<u64>()
}

const _: () = assert!(input_ring_atomic_control_layout_is_valid());

pub(super) const fn shared_control_load_order() -> Ordering {
    // ORDERING: the one load order for shared control words (flags, producer, consumer, wake generation).
    // Acquire pairs with L0's Release publication, so record bytes written before a producer commit are visible.
    Ordering::Acquire
}

pub(super) const fn shared_control_publish_order() -> Ordering {
    // ORDERING: the one store order for shared control words. Release makes this side's earlier record reads
    // and cursor retirement complete before L0's Acquire load of the word can let it reuse a slot.
    Ordering::Release
}

pub(super) const fn shared_control_update_order() -> Ordering {
    // ORDERING: read-modify-write order for the flags word and wake generation: acquire L0's latest state and release ours.
    Ordering::AcqRel
}

pub(super) const fn shared_control_update_failure_order() -> Ordering {
    // ORDERING: failure order of those CAS loops; only reloads the current word for the retry, nothing was stored.
    Ordering::Acquire
}

/// Why a header read did not yield a usable header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HeaderRejection {
    /// The aperture has not published its immutable prefix yet. Skip the turn.
    Unpublished,
    /// The header is present and wrong. Revoke.
    Invalid,
}

pub(super) fn read_header(mapped: *const u8) -> Result<DvmInputRingHeader, HeaderRejection> {
    let mut bytes = [0_u8; DvmInputRingHeader::encoded_len()];
    copy_immutable_header_bytes(mapped, &mut bytes);
    if header_is_unpublished(&bytes) {
        return Err(HeaderRejection::Unpublished);
    }
    // The mutable control words have independent atomic owners. Copying them
    // bytewise would be a non-atomic race with a valid cursor/ready update.
    write_control_words_to_header_bytes(mapped, &mut bytes);
    // Geometry is immutable for the boot, but the two cursors are independent
    // concurrent writers. Atomic consumer-before-producer loads preserve the
    // monotonic cursor invariant without a torn byte snapshot.
    let Some(header) = DvmInputRingHeader::decode(&bytes) else {
        report_invalid_header(mapped, &bytes);
        return Err(HeaderRejection::Invalid);
    };
    // Read the consumer first. `is_valid` requires `producer >= consumer`, and
    // the pair cannot be sampled atomically: L0 advances the producer while a
    // lifecycle retire on another CPU advances the consumer. Sampling the
    // producer first admits the window where the consumer moves past the
    // already-read producer, which `is_valid` cannot distinguish from a corrupt
    // header - and the caller answers a corrupt header by revoking the whole
    // transport.
    //
    // In this order the invariant holds by construction rather than by luck.
    // Both cursors advance monotonically, so a producer read strictly after a
    // consumer read is at least the producer value that bounded that consumer,
    // which is at least the consumer itself. The outstanding bound survives the
    // same way: L0 admits at most a full ring beyond whatever consumer it last
    // observed, and that observation cannot be newer than this one.
    if header.is_valid() {
        Ok(header)
    } else {
        report_invalid_header(mapped, &bytes);
        Err(HeaderRejection::Invalid)
    }
}

/// Whether the header is unpublished rather than corrupt.
///
/// The magic is written once by L0 when it creates the aperture and never
/// changes, so an all-zero magic is not a damaged header - it is a region whose
/// publication this read got in front of.
fn header_is_unpublished(bytes: &[u8]) -> bool {
    bytes.len() >= 8 && bytes[0..8].iter().all(|byte| *byte == 0)
}

/// Publishes which admission check rejected a header before the caller answers
/// by revoking the transport.
fn report_invalid_header(mapped: *const u8, bytes: &[u8]) {
    let flags = load_shared_flags(mapped);
    let generation = read_immutable_u64(mapped, 56);
    let region_bytes = u64::from_le_bytes(bytes[16..24].try_into().unwrap_or_default());
    let mut checks = 0_u64;
    let mut set = |ok: bool, bit: u32| {
        if !ok {
            checks |= 1 << bit;
        }
    };
    set(
        bytes[0..8] == driver_domain_protocol::DVM_INPUT_RING_MAGIC,
        0,
    );
    set(
        u32::from_le_bytes(bytes[8..12].try_into().unwrap_or_default())
            == driver_domain_protocol::DVM_INPUT_RING_VERSION,
        1,
    );
    set(
        u32::from_le_bytes(bytes[12..16].try_into().unwrap_or_default())
            == driver_domain_protocol::DVM_INPUT_RING_HEADER_BYTES,
        2,
    );
    set(
        u32::from_le_bytes(bytes[24..28].try_into().unwrap_or_default())
            == DVM_INPUT_RING_SLOT_COUNT,
        3,
    );
    set(
        u32::from_le_bytes(bytes[28..32].try_into().unwrap_or_default())
            == DVM_INPUT_RING_RECORD_BYTES as u32,
        4,
    );
    set(bytes[36..56].iter().all(|byte| *byte == 0), 5);
    set(
        region_bytes >= driver_domain_protocol::DVM_INPUT_RING_MIN_REGION_BYTES
            && region_bytes <= DVM_INPUT_RING_APERTURE_BYTES,
        6,
    );
    set(
        flags & !driver_domain_protocol::DVM_INPUT_RING_KNOWN_FLAGS == 0,
        7,
    );
    set(
        flags & driver_domain_protocol::DVM_INPUT_RING_FLAG_READY != 0,
        8,
    );
    set(generation != 0, 9);
    crate::debug::record_milestone(
        crate::debug::LogCategory::Input,
        "dvm-input-header-rejected",
        (u64::from(flags) << 32) | (generation & 0xffff_ffff),
        checks,
    );
}

pub(super) fn shared_control_words_are_aligned(base: *const u8) -> bool {
    let base = base as usize;
    base != 0
        && base
            .checked_add(DVM_INPUT_RING_FLAGS_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU32>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_PRODUCER_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_CONSUMER_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
        && base
            .checked_add(DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET)
            .is_some_and(|address| address % align_of::<AtomicU64>() == 0)
}

pub(super) fn load_shared_flags(base: *const u8) -> u32 {
    load_shared_u32(base, DVM_INPUT_RING_FLAGS_OFFSET)
}

fn load_shared_u32(base: *const u8, offset: usize) -> u32 {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU32`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU32::from_ptr(base.cast_mut().add(offset).cast::<u32>()) };
    u32::from_le(word.load(shared_control_load_order()))
}

pub(super) fn load_shared_u64(base: *const u8, offset: usize) -> u64 {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU64`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU64::from_ptr(base.cast_mut().add(offset).cast::<u64>()) };
    u64::from_le(word.load(shared_control_load_order()))
}

pub(super) fn store_shared_u64(base: *mut u8, offset: usize, value: u64, ordering: Ordering) {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU64`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU64::from_ptr(base.add(offset).cast::<u64>()) };
    word.store(value.to_le(), ordering);
}

pub(super) fn update_shared_flags(
    base: *mut u8,
    mut update: impl FnMut(u32) -> Option<u32>,
) -> Option<(u32, u32)> {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU32`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU32::from_ptr(base.add(DVM_INPUT_RING_FLAGS_OFFSET).cast::<u32>()) };
    let mut observed = word.load(shared_control_load_order());
    loop {
        let previous = u32::from_le(observed);
        let next = update(previous)?;
        match word.compare_exchange_weak(
            observed,
            next.to_le(),
            shared_control_update_order(),
            shared_control_update_failure_order(),
        ) {
            Ok(_) => return Some((previous, next)),
            Err(current) => observed = current,
        }
    }
}

pub(super) fn update_shared_flags_unconditional(
    base: *mut u8,
    mut update: impl FnMut(u32) -> u32,
) -> (u32, u32) {
    debug_assert!(shared_control_words_are_aligned(base));
    // SAFETY: install admits a page-aligned WB mapping and the checked fixed
    // offset is aligned for `AtomicU32`. This temporary reference names only
    // the atomic control word; all concurrent accesses use these atomic helpers.
    let word = unsafe { AtomicU32::from_ptr(base.add(DVM_INPUT_RING_FLAGS_OFFSET).cast::<u32>()) };
    let mut observed = word.load(shared_control_load_order());
    loop {
        let previous = u32::from_le(observed);
        let next = update(previous);
        match word.compare_exchange_weak(
            observed,
            next.to_le(),
            shared_control_update_order(),
            shared_control_update_failure_order(),
        ) {
            Ok(_) => return (previous, next),
            Err(current) => observed = current,
        }
    }
}

fn copy_immutable_header_bytes(mapped: *const u8, bytes: &mut [u8]) {
    for range in [
        0..DVM_INPUT_RING_FLAGS_OFFSET,
        DVM_INPUT_RING_FLAGS_OFFSET + size_of::<u32>()..DVM_INPUT_RING_PRODUCER_OFFSET,
        DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<u64>()..DVM_INPUT_RING_CONSUMER_OFFSET,
        DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<u64>()..bytes.len(),
    ] {
        for index in range {
            // SAFETY: `read_header` is called only for an admitted fixed-size
            // mapping, and these ranges exclude every concurrently mutable word.
            bytes[index] = unsafe { mapped.add(index).read_volatile() };
        }
    }
}

fn write_control_words_to_header_bytes(mapped: *const u8, bytes: &mut [u8]) {
    let flags = load_shared_flags(mapped);
    // ORDERING: consumer first, then producer, makes the monotonic ring bound
    // valid for this non-atomic composite snapshot.
    let consumer = load_shared_u64(mapped, DVM_INPUT_RING_CONSUMER_OFFSET);
    let producer = load_shared_u64(mapped, DVM_INPUT_RING_PRODUCER_OFFSET);
    let wake_generation = load_shared_u64(mapped, DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET);
    bytes[DVM_INPUT_RING_FLAGS_OFFSET..DVM_INPUT_RING_FLAGS_OFFSET + size_of::<u32>()]
        .copy_from_slice(&flags.to_le_bytes());
    bytes[DVM_INPUT_RING_PRODUCER_OFFSET..DVM_INPUT_RING_PRODUCER_OFFSET + size_of::<u64>()]
        .copy_from_slice(&producer.to_le_bytes());
    bytes[DVM_INPUT_RING_CONSUMER_OFFSET..DVM_INPUT_RING_CONSUMER_OFFSET + size_of::<u64>()]
        .copy_from_slice(&consumer.to_le_bytes());
    bytes[DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET
        ..DVM_INPUT_RING_CONSUMER_WAKE_GENERATION_OFFSET + size_of::<u64>()]
        .copy_from_slice(&wake_generation.to_le_bytes());
}

/// Copy one committed ring record out of shared memory exactly once.
///
/// Uses naturally aligned 8-byte volatile loads when the slot is 8-aligned
/// (the fixed layout guarantees it for a page-aligned aperture) and falls back
/// to byte loads otherwise. The copy is then the only view of the record; inputd
/// validates it, so a concurrent L0 rewrite cannot be observed twice.
///
/// # Safety
/// `base.add(offset)..+DVM_INPUT_RING_RECORD_BYTES` must lie inside a live
/// mapping that stays valid for the call.
pub(super) unsafe fn copy_record_volatile(
    base: *const u8,
    offset: usize,
) -> [u8; DVM_INPUT_RING_RECORD_BYTES] {
    let mut record = [0_u8; DVM_INPUT_RING_RECORD_BYTES];
    let start = base as usize + offset;
    if start % align_of::<u64>() == 0 && DVM_INPUT_RING_RECORD_BYTES % size_of::<u64>() == 0 {
        for (index, chunk) in record.chunks_exact_mut(size_of::<u64>()).enumerate() {
            // SAFETY: caller contract bounds the record; `start` is 8-aligned and each chunk advances by 8.
            let word = unsafe {
                base.add(offset + index * size_of::<u64>())
                    .cast::<u64>()
                    .read_volatile()
            };
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
    } else {
        for (index, byte) in record.iter_mut().enumerate() {
            // SAFETY: caller contract bounds the record.
            *byte = unsafe { base.add(offset + index).read_volatile() };
        }
    }
    record
}

fn read_immutable_u64(base: *const u8, offset: usize) -> u64 {
    let mut bytes = [0_u8; size_of::<u64>()];
    for (index, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: generation is immutable after L0 initializes the admitted
        // aperture; callers use this only for header diagnostics.
        *byte = unsafe { base.add(offset + index).read_volatile() };
    }
    u64::from_le_bytes(bytes)
}
