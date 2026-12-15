//! Pure core-only clocksource publication, cross-CPU TSC warp rendezvous, and
//! fixed-point counter conversion protocol.
//!
//! - **Owner:** `clock` owns the global clocksource statics and hardware reads;
//!   this module owns the atomic state machine and overflow-safe scaling math.
//! - **Boundary:** `core` only, so Loom, Shuttle, and Kani execute this exact
//!   source unchanged.
//! - **Concurrency:** `TscWarpRendezvous` packs `(epoch, phase, target_cpu)` in
//!   one `AtomicU64` so an AP claims an invitation at most once, cannot re-enter
//!   a closing rendezvous, and cannot corrupt a subsequent AP's window after a
//!   timeout. `SOURCE` Release-publishes counter rate/multiplier/base payloads
//!   before readers Acquire it.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

pub(super) const SOURCE_UNINITIALIZED: u8 = 0;
pub(super) const SOURCE_HPET: u8 = 1;
pub(super) const SOURCE_INVARIANT_TSC: u8 = 2;
pub(super) const SOURCE_KVM_PVCLOCK: u8 = 3;

pub(super) const FEMTOSECONDS_PER_SECOND: u128 = 1_000_000_000_000_000;
pub(super) const FEMTOSECONDS_PER_NANOSECOND: u128 = 1_000_000;
pub(super) const MIN_TSC_HZ: u64 = 1_000_000;
pub(super) const MAX_TSC_HZ: u64 = 10_000_000_000;
pub(super) const HPET_MAX_PERIOD_FS: u64 = 100_000_000;

/// Fixed-point scale for every counter-to-nanosecond conversion:
/// `nanos = (delta * mult) >> NANOS_SHIFT`.
pub const NANOS_SHIFT: u32 = 48;

/// QPC frequency every Windows process observes.
pub const QPC_FREQUENCY_HZ: u64 = 10_000_000;

pub(super) const TSC_SYNC_NO_CPU: u32 = u32::MAX;
const PHASE_IDLE: u64 = 0;
const PHASE_INVITED: u64 = 1;
const PHASE_RUNNING: u64 = 2;
const PHASE_CLOSING: u64 = 3;
const PHASE_SHIFT: u32 = 32;
const PHASE_MASK: u64 = 0x3;
const EPOCH_SHIFT: u32 = 34;
const EPOCH_MASK: u64 = (1_u64 << 30) - 1;
const INITIAL_RENDEZVOUS_STATE: u64 = TSC_SYNC_NO_CPU as u64;

#[inline]
const fn encode_state(epoch: u64, phase: u64, target_cpu: u32) -> u64 {
    ((epoch & EPOCH_MASK) << EPOCH_SHIFT)
        | ((phase & PHASE_MASK) << PHASE_SHIFT)
        | (target_cpu as u64)
}

#[inline]
const fn state_epoch(word: u64) -> u64 {
    (word >> EPOCH_SHIFT) & EPOCH_MASK
}

#[inline]
const fn state_phase(word: u64) -> u64 {
    (word >> PHASE_SHIFT) & PHASE_MASK
}

#[inline]
const fn state_target(word: u64) -> u32 {
    word as u32
}

/// Cross-CPU pairwise TSC warp rendezvous between the BSP and one target AP.
///
/// State transitions:
/// - BSP: `IDLE(e, NO_CPU)` -> `INVITED(e+1, target)` (Release, after resetting
///   `max_warp = 0` and `last = bsp_tsc_0`).
/// - AP: `INVITED(e', target)` -> `RUNNING(e', target)` (AcqRel one-shot CAS).
///   Runs at least one `step()` while `RUNNING`, then `CLOSING(e', target)` ->
///   `IDLE(e', NO_CPU)` (AcqRel, publishing every `max_warp`/`last` update).
/// - BSP: after window, `RUNNING(e', target)` -> `CLOSING(e', target)` (AcqRel),
///   waits for `IDLE(e', NO_CPU)` (Acquire), executes one final `step()` to catch
///   BSP-behind-AP warp even if the AP was preempted during the window, then
///   reads `max_warp`.
/// - Timeout on join: BSP attempts `INVITED -> IDLE` cancel CAS; if the AP won
///   the claim race first, BSP closes `RUNNING -> CLOSING` and waits for `IDLE`
///   before returning `None`. If an AP never leaves `CLOSING`, `state` stays
///   non-`IDLE` so later rendezvous fail closed instead of clobbering shared
///   fields.
pub(super) struct TscWarpRendezvous {
    state: AtomicU64,
    last: AtomicU64,
    max_warp: AtomicU64,
}

impl TscWarpRendezvous {
    pub(super) const fn new() -> Self {
        Self {
            state: AtomicU64::new(INITIAL_RENDEZVOUS_STATE),
            last: AtomicU64::new(0),
            max_warp: AtomicU64::new(0),
        }
    }

    /// One lock-free cross-CPU warp observation.
    ///
    /// `last` only ever advances, so it holds the largest timestamp any
    /// participating CPU has published so far. Observing a local timestamp
    /// below that published value proves this CPU's counter genuinely trails
    /// the peer's; a delay between the two reads can only make the local sample
    /// larger, so the test has no false positives.
    pub(super) fn step(&self, mut read_tsc: impl FnMut() -> u64) {
        // ORDERING: Acquire observes the peer's published sample before this
        // CPU takes the timestamp it will compare against.
        let published = self.last.load(Ordering::Acquire);
        let local = read_tsc();
        if local < published {
            self.max_warp
                .fetch_max(published - local, Ordering::Relaxed);
        }
        // ORDERING: AcqRel keeps the shared publication monotone and makes this
        // sample visible to the peer's next acquire load.
        self.last.fetch_max(local, Ordering::AcqRel);
    }

    /// Application-processor participation in one invited rendezvous.
    /// Returns `true` if this call claimed and completed a rendezvous.
    pub(super) fn participate(
        &self,
        logical_index: u32,
        mut read_tsc: impl FnMut() -> u64,
    ) -> bool {
        if logical_index == TSC_SYNC_NO_CPU {
            return false;
        }
        // ORDERING: Acquire pairs with the BSP's Release publication of
        // `PHASE_INVITED`, making the freshly initialized `last` and zeroed
        // `max_warp` visible before sampling.
        let current = self.state.load(Ordering::Acquire);
        if state_phase(current) != PHASE_INVITED || state_target(current) != logical_index {
            return false;
        }
        let epoch = state_epoch(current);
        let running = encode_state(epoch, PHASE_RUNNING, logical_index);
        // ORDERING: AcqRel claims this exact one-shot invitation so a late or
        // looping AP cannot enter a cancelled, closing, or subsequent window.
        if self
            .state
            .compare_exchange(current, running, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        // Always perform at least one sample after claiming RUNNING so a
        // hypervisor-preempted AP cannot exit with a false zero-warp without
        // ever sampling its TSC.
        loop {
            self.step(&mut read_tsc);
            // ORDERING: Acquire observes the BSP's transition to CLOSING.
            if self.state.load(Ordering::Acquire) != running {
                break;
            }
        }
        let closing = encode_state(epoch, PHASE_CLOSING, logical_index);
        let idle = encode_state(epoch, PHASE_IDLE, TSC_SYNC_NO_CPU);
        // ORDERING: AcqRel/Release publishes every `max_warp` and `last` update
        // made during the window before the BSP observes IDLE.
        let _ = self
            .state
            .compare_exchange(closing, idle, Ordering::AcqRel, Ordering::Acquire);
        true
    }

    /// Boot-processor side of the rendezvous with one exact AP.
    ///
    /// Returns `Some(max_warp_ticks)` only when the target AP cleanly joined,
    /// sampled, and exited; returns `None` on invalid index, uncleared prior
    /// state, or timeout (fail-closed).
    pub(super) fn measure_with(
        &self,
        logical_index: u32,
        mut read_tsc: impl FnMut() -> u64,
        mut wait_for: impl FnMut(&AtomicU64, u64) -> bool,
        mut run_window: impl FnMut(&Self, &mut dyn FnMut() -> u64),
    ) -> Option<u64> {
        if logical_index == TSC_SYNC_NO_CPU {
            return None;
        }
        // ORDERING: Acquire observes completion of any prior rendezvous. If a
        // previous timed-out AP never returned to IDLE, fail closed rather than
        // overwriting `last` / `max_warp` while it may still be sampling.
        let current = self.state.load(Ordering::Acquire);
        if state_phase(current) != PHASE_IDLE {
            return None;
        }
        let next_epoch = state_epoch(current).wrapping_add(1) & EPOCH_MASK;
        let invited = encode_state(next_epoch, PHASE_INVITED, logical_index);
        let running = encode_state(next_epoch, PHASE_RUNNING, logical_index);
        let closing = encode_state(next_epoch, PHASE_CLOSING, logical_index);
        let idle = encode_state(next_epoch, PHASE_IDLE, TSC_SYNC_NO_CPU);

        self.max_warp.store(0, Ordering::Relaxed);
        self.last.store(read_tsc(), Ordering::Relaxed);
        // ORDERING: Release publishes zeroed `max_warp` and initial `last`
        // before naming the target AP in PHASE_INVITED.
        if self
            .state
            .compare_exchange(current, invited, Ordering::Release, Ordering::Acquire)
            .is_err()
        {
            return None;
        }

        let joined = wait_for(&self.state, running);
        if !joined {
            // Atomically withdraw an unclaimed invitation. If the AP won the
            // claim race right at the timeout boundary, close its window and
            // wait for it to return to IDLE before reporting failure.
            if self
                .state
                .compare_exchange(invited, idle, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return None;
            }
            let _ = self
                .state
                .compare_exchange(running, closing, Ordering::AcqRel, Ordering::Acquire);
            let _ = wait_for(&self.state, idle);
            return None;
        }

        run_window(self, &mut read_tsc);
        // ORDERING: AcqRel closes the window for this exact epoch.
        let _ = self
            .state
            .compare_exchange(running, closing, Ordering::AcqRel, Ordering::Acquire);
        let left = wait_for(&self.state, idle);
        // ORDERING: Acquire pairs with the AP's Release transition to IDLE so
        // every `max_warp` and `last` update from the AP is visible here.
        if !left || self.state.load(Ordering::Acquire) != idle {
            return None;
        }
        // One final comparison against the AP's last published timestamp
        // catches BSP-behind-AP skew even if the AP ran its only sample after
        // the BSP's window elapsed.
        self.step(&mut read_tsc);
        Some(self.max_warp.load(Ordering::Relaxed))
    }

    // TEST-HARNESS: observe convergence after a simulated timeout without exposing the epoch.
    #[allow(dead_code)]
    pub(super) fn is_idle(&self) -> bool {
        state_phase(self.state.load(Ordering::Acquire)) == PHASE_IDLE
    }
}

/// Snapshot of the published invariant-TSC parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TscReadSnapshot {
    pub hz: u64,
    pub base: u64,
    pub mult: u64,
}

/// Publishes the invariant-TSC source after `tsc_hz` and `tsc_mult` were stored.
pub(super) fn publish_tsc_source(
    source: &AtomicU8,
    tsc_base_slot: &AtomicU64,
    tsc_base: u64,
) {
    tsc_base_slot.store(tsc_base, Ordering::Relaxed);
    // ORDERING: Release publishes TSC_HZ, TSC_NANOS_MULT and TSC_BASE
    // (all stored Relaxed before this call) to every reader that Acquires SOURCE.
    source.store(SOURCE_INVARIANT_TSC, Ordering::Release);
}

/// Publishes the HPET clocksource and its derived fixed-point multiplier.
#[allow(clippy::too_many_arguments)]
pub(super) fn publish_hpet_source(
    source: &AtomicU8,
    hpet_base_slot: &AtomicU64,
    hpet_period_slot: &AtomicU64,
    hpet_mult_slot: &AtomicU64,
    hpet_counter_slot: &AtomicU64,
    base: u64,
    period_fs: u64,
    counter: u64,
) {
    hpet_base_slot.store(base, Ordering::Relaxed);
    hpet_period_slot.store(period_fs, Ordering::Relaxed);
    hpet_mult_slot.store(nanos_mult_from_period_fs(period_fs), Ordering::Relaxed);
    hpet_counter_slot.store(counter, Ordering::Relaxed);
    // ORDERING: Release publishes the HPET base, period, multiplier and
    // base counter (all stored Relaxed above) to Acquire readers of SOURCE.
    source.store(SOURCE_HPET, Ordering::Release);
}

/// One-way promotion from HPET to invariant TSC after a zero-warp measurement.
pub(super) fn promote_hpet_to_tsc(
    source: &AtomicU8,
    tsc_hz_slot: &AtomicU64,
    tsc_base_slot: &AtomicU64,
    worst_warp_nanos: u64,
    continuation_nanos: impl FnOnce() -> u64,
    now_tsc: impl FnOnce() -> u64,
) -> Option<u64> {
    if worst_warp_nanos != 0 {
        return None;
    }
    // ORDERING: Acquire observes the calibrated rate and current source.
    let hz = tsc_hz_slot.load(Ordering::Acquire);
    if hz == 0 || source.load(Ordering::Acquire) != SOURCE_HPET {
        return None;
    }
    let continuation = continuation_nanos();
    let now = now_tsc();
    tsc_base_slot.store(
        now.saturating_sub(ticks_from_nanos(continuation, hz)),
        Ordering::Relaxed,
    );
    // ORDERING: Release publishes the new origin before the one-way source
    // switch that makes Acquire readers consume it.
    source
        .compare_exchange(
            SOURCE_HPET,
            SOURCE_INVARIANT_TSC,
            Ordering::Release,
            Ordering::Acquire,
        )
        .ok()
        .map(|_| hz)
}

/// Acquires the published invariant-TSC parameters if it is the active source.
pub(super) fn read_tsc_snapshot(
    source: &AtomicU8,
    tsc_hz_slot: &AtomicU64,
    tsc_mult_slot: &AtomicU64,
    tsc_base_slot: &AtomicU64,
) -> Option<TscReadSnapshot> {
    // ORDERING: Acquire pairs with the Release publication/promotion of SOURCE;
    // the payload loads below are ordered after it.
    if source.load(Ordering::Acquire) != SOURCE_INVARIANT_TSC {
        return None;
    }
    let hz = tsc_hz_slot.load(Ordering::Relaxed);
    if hz == 0 {
        return None;
    }
    let base = tsc_base_slot.load(Ordering::Relaxed);
    let mult = match tsc_mult_slot.load(Ordering::Relaxed) {
        0 => nanos_mult_from_hz(hz),
        mult => mult,
    };
    Some(TscReadSnapshot { hz, base, mult })
}

/// `1e9 / hz` in `NANOS_SHIFT` fixed point, rounded up.
///
/// Rounding up guarantees the truncated shift result is never below the exact
/// integer division across the admitted rate range.
pub(super) const fn nanos_mult_from_hz(hz: u64) -> u64 {
    let denom = if hz == 0 { 1 } else { hz } as u128;
    let raw = (1_000_000_000_u128 << NANOS_SHIFT).div_ceil(denom);
    if raw > u64::MAX as u128 {
        u64::MAX
    } else {
        raw as u64
    }
}

/// `period_fs / 1e6` in `NANOS_SHIFT` fixed point, rounded up for the same
/// reason as [`nanos_mult_from_hz`].
pub(super) const fn nanos_mult_from_period_fs(period_fs: u64) -> u64 {
    let raw = ((period_fs as u128) << NANOS_SHIFT).div_ceil(FEMTOSECONDS_PER_NANOSECOND);
    if raw > u64::MAX as u128 {
        u64::MAX
    } else {
        raw as u64
    }
}

/// One `mul` and one shift, where a division used to be a libcall.
#[inline]
pub const fn scale_by_nanos_mult(delta: u64, mult: u64) -> u64 {
    let scaled = ((delta as u128) * (mult as u128)) >> NANOS_SHIFT;
    if scaled > u64::MAX as u128 {
        u64::MAX
    } else {
        scaled as u64
    }
}

/// Converts nanoseconds to counter ticks at `hz`, saturating at `u64::MAX`.
pub(super) const fn ticks_from_nanos(nanos: u64, hz: u64) -> u64 {
    let ticks = (nanos as u128).saturating_mul(hz as u128) / 1_000_000_000;
    if ticks > u64::MAX as u128 {
        u64::MAX
    } else {
        ticks as u64
    }
}

/// Converts a raw warp observation in ticks to nanoseconds for admission.
/// Any non-zero tick observation rounds away from zero so a sub-nanosecond warp
/// can never pass the zero-warp admission gate.
pub(super) const fn warp_nanos_for_admission(warp_ticks: u64, hz: u64) -> u64 {
    if warp_ticks == 0 {
        0
    } else {
        let ns = scale_by_nanos_mult(warp_ticks, nanos_mult_from_hz(hz));
        if ns == 0 { 1 } else { ns }
    }
}

pub(super) const fn hpet_frequency_hz(period_fs: u64) -> u64 {
    if period_fs == 0 {
        0
    } else {
        let hz = FEMTOSECONDS_PER_SECOND / (period_fs as u128);
        if hz > u64::MAX as u128 {
            u64::MAX
        } else {
            hz as u64
        }
    }
}

/// Fallible fixed-point multiplier turning TSC ticks into 10 MHz QPC ticks
/// (`>> 64`). Returns `None` when `tsc_hz <= QPC_FREQUENCY_HZ` because the
/// ratio `QPC_FREQUENCY_HZ / tsc_hz >= 1` cannot be represented below `2^64`.
pub(super) const fn try_qpc_mult_from_hz(tsc_hz: u64) -> Option<u64> {
    if tsc_hz <= QPC_FREQUENCY_HZ {
        return None;
    }
    let raw = ((QPC_FREQUENCY_HZ as u128) << 64) / (tsc_hz as u128);
    if raw == 0 || raw > u64::MAX as u128 {
        None
    } else {
        Some(raw as u64)
    }
}

/// Fixed-point multiplier turning TSC ticks into 10 MHz ticks (`>> 64`).
/// Panics if `tsc_hz <= QPC_FREQUENCY_HZ` rather than silently truncating.
pub const fn qpc_mult_from_hz(tsc_hz: u64) -> u64 {
    match try_qpc_mult_from_hz(tsc_hz) {
        Some(mult) => mult,
        None => panic!("QPC >> 64 multiplier requires tsc_hz > QPC_FREQUENCY_HZ"),
    }
}

/// QPC ticks for a TSC delta under `mult`.
pub const fn qpc_ticks_from_delta(delta: u64, mult: u64) -> u64 {
    (((delta as u128) * (mult as u128)) >> 64) as u64
}

/// KVM pvclock nanosecond conversion from raw hypervisor snapshot fields.
pub(super) const fn pvclock_nanos_from_raw(
    system_time: u64,
    tsc_timestamp: u64,
    tsc_to_system_mul: u32,
    tsc_shift: i8,
    tsc: u64,
) -> u64 {
    let delta = tsc.saturating_sub(tsc_timestamp) as u128;
    let abs_shift = tsc_shift.unsigned_abs() as u32;
    let shift_mag = if abs_shift > 31 { 31 } else { abs_shift };
    let shifted = if tsc_shift >= 0 {
        delta << shift_mag
    } else {
        delta >> shift_mag
    };
    let offset_u128 = (shifted.saturating_mul(tsc_to_system_mul as u128)) >> 32;
    let offset = if offset_u128 > u64::MAX as u128 {
        u64::MAX
    } else {
        offset_u128 as u64
    };
    system_time.saturating_add(offset)
}

/// Derives TSC frequency in Hz from KVM pvclock `mul`/`shift` fields.
/// Rejects shifts that would lose high bits of `1e9 << (32 - tsc_shift)`.
pub(super) const fn pvclock_freq_from_raw(tsc_to_system_mul: u32, tsc_shift: i8) -> Option<u64> {
    if tsc_to_system_mul == 0 {
        return None;
    }
    let shift = 32_i32 - (tsc_shift as i32);
    // `1_000_000_000_u128.leading_zeros() == 98`; shifting by more loses MSBs.
    if shift > 98 {
        return None;
    }
    let numerator = if shift >= 0 {
        1_000_000_000_u128 << (shift as u32)
    } else {
        let rshift = (-shift) as u32;
        if rshift >= 128 {
            0
        } else {
            1_000_000_000_u128 >> rshift
        }
    };
    let raw = numerator / (tsc_to_system_mul as u128);
    if raw < MIN_TSC_HZ as u128 || raw > MAX_TSC_HZ as u128 {
        None
    } else {
        Some(raw as u64)
    }
}
