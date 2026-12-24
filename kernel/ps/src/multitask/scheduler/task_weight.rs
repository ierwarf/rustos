//! Scheduler adapters for per-slot fair-share weights.

// CFS-like fairness constants (mirrors Linux kernel/sched/fair.c).
// NICE_0_LOAD is the nominal weight; vruntime delta = elapsed * NICE_0_LOAD / weight.
// Smaller weight -> larger vruntime per real-time unit -> less CPU share.
pub(in crate::multitask) const NICE_0_LOAD: u32 = 1024;
pub(in crate::multitask) const MIN_LOAD_WEIGHT: u32 = 32;
pub(in crate::multitask) const MAX_LOAD_WEIGHT: u32 = 1_000_000;
pub(in crate::multitask) const SYSTEM_CLASS_WEIGHT_FLAG: u32 = 1 << 31;
pub(in crate::multitask) const LOAD_WEIGHT_MASK: u32 = !SYSTEM_CLASS_WEIGHT_FLAG;
pub(in crate::multitask) const INTERACTIVE_WEIGHT_CODE_FLAG: u16 = 1 << 15;

/// Weight codes count 1/1_193_182 s of requested weight. The unit is kept (it
/// was a timer divisor once) so every task's load weight, and each baseline
/// derived from one, is unchanged; nothing programs hardware with it.
const WEIGHT_CODE_HZ: u64 = 1_193_182;
const WEIGHT_CODE_MAX: u64 = u16::MAX as u64 >> 1;

/// The weight code of `micros` of requested weight, or `None` when it does not
/// fit the code's 15 value bits. The interactive flag is not applied here.
pub(in crate::multitask) fn weight_code_from_micros(micros: u64) -> Option<u16> {
    let code = WEIGHT_CODE_HZ.checked_mul(micros)? / 1_000_000;
    (1..=WEIGHT_CODE_MAX).contains(&code).then_some(code as u16)
}

/// Pure weight-code to load-weight conversion; not scheduling admission.
pub(super) fn weight_from_code(code: u16) -> u32 {
    let interactive = code & INTERACTIVE_WEIGHT_CODE_FLAG != 0;
    let raw = code & !INTERACTIVE_WEIGHT_CODE_FLAG;
    let scaled = (raw.max(1) as u32).saturating_mul(8);
    let load = scaled.clamp(MIN_LOAD_WEIGHT, MAX_LOAD_WEIGHT);
    load | if interactive {
        SYSTEM_CLASS_WEIGHT_FLAG
    } else {
        0
    }
}
/// Pure fairness arithmetic; callers supply independently owned interval time.
pub(super) fn weighted_vruntime_delta(elapsed_ns: u64, weight: u32) -> u64 {
    let w = (weight & LOAD_WEIGHT_MASK).clamp(MIN_LOAD_WEIGHT, MAX_LOAD_WEIGHT) as u64;
    // A high-weight task cannot erase a positive charge by splitting it
    // into sub-microsecond blocking intervals.
    elapsed_ns.saturating_mul(NICE_0_LOAD as u64).saturating_div(w).max(u64::from(elapsed_ns != 0))
}
