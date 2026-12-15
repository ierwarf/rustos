//! Prove fixed-point boundaries symbolically. The companion exhaustive test
//! checks all low and shifted u16 deltas at non-binary hardware rates too.
use crate::kani_src::w3_hal_clock::*;

#[kani::proof]
fn w3_hal_clock_nanos_mult_is_positive_and_never_below_division() {
    // Full-width delta, exact power-of-two conversion including saturation.
    let delta: u64 = kani::any();
    let mult = nanos_mult_from_hz(125_000_000);
    assert!(scale_by_nanos_mult(delta, mult) == delta.saturating_mul(8));
    assert!(scale_by_nanos_mult(delta, nanos_mult_from_hz(4_000_000_000)) == delta / 4);
    assert!(
        scale_by_nanos_mult(delta, nanos_mult_from_period_fs(64_000_000))
            == delta.saturating_mul(64)
    );
    kani::cover!(delta == u64::MAX);
    kani::cover!(delta == 1);

    // For the non-integral ratios check the exact rounding bracket. The
    // multiplier error is nonnegative and strictly less than one fixed-point unit.
    let choice: u8 = kani::any();
    kani::assume(choice < 6);
    let (num, den, factor) = match choice {
        0 => (1_000_000_000, MIN_TSC_HZ, nanos_mult_from_hz(MIN_TSC_HZ)),
        1 => (
            1_000_000_000,
            2_500_000_000,
            nanos_mult_from_hz(2_500_000_000),
        ),
        2 => (
            1_000_000_000,
            3_991_222_000,
            nanos_mult_from_hz(3_991_222_000),
        ),
        3 => (1_000_000_000, MAX_TSC_HZ, nanos_mult_from_hz(MAX_TSC_HZ)),
        4 => (69_841_279, 1_000_000, nanos_mult_from_period_fs(69_841_279)),
        _ => (
            HPET_MAX_PERIOD_FS,
            1_000_000,
            nanos_mult_from_period_fs(HPET_MAX_PERIOD_FS),
        ),
    };
    let target = u128::from(num) << NANOS_SHIFT;
    assert!(factor > 0 && factor < u64::MAX);
    assert!(u128::from(factor) * u128::from(den) >= target);
    assert!(u128::from(factor - 1) * u128::from(den) < target);
    kani::cover!(choice == 4);
}

#[kani::proof]
fn w3_hal_clock_scale_and_warp_admission_are_monotone() {
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    kani::assume(a <= b);
    let mult = nanos_mult_from_hz(500_000_000);
    assert!(scale_by_nanos_mult(a, mult) <= scale_by_nanos_mult(b, mult));
    assert!(scale_by_nanos_mult(u64::MAX, mult) == u64::MAX);
    let warp = warp_nanos_for_admission(a, 4_000_000_000);
    assert!((warp == 0) == (a == 0));
    assert!(warp == if a == 0 { 0 } else { (a / 4).max(1) });
    kani::cover!(a == 1 && warp == 1);
    kani::cover!(a < b && a > u64::MAX / 2);
    let nanos = u64::from(kani::any::<u8>()) * 1000;
    assert!(ticks_from_nanos(nanos, 2_500_000_000) == (nanos / 2) * 5);
}

#[kani::proof]
fn w3_hal_clock_qpc_and_pvclock_math_never_truncate_or_overflow() {
    let low_hz: u64 = kani::any();
    kani::assume(low_hz <= QPC_FREQUENCY_HZ);
    assert!(try_qpc_mult_from_hz(low_hz).is_none());
    kani::cover!(low_hz == QPC_FREQUENCY_HZ);
    let delta: u64 = kani::any();
    let mult = try_qpc_mult_from_hz(QPC_FREQUENCY_HZ * 256).unwrap();
    assert!(qpc_ticks_from_delta(delta, mult) == delta >> 8);
    let system_time: u64 = kani::any();
    let timestamp: u64 = kani::any();
    let tsc: u64 = kani::any();
    let shift: i8 = kani::any();
    let d = u128::from(tsc.saturating_sub(timestamp));
    let amount = shift.unsigned_abs().min(31);
    let adjusted = if shift < 0 { d >> amount } else { d << amount };
    macro_rules! check_mul {
        ($mul:expr, $div_shift:expr) => {{
            let offset = (adjusted >> $div_shift).min(u128::from(u64::MAX));
            let value = pvclock_nanos_from_raw(system_time, timestamp, $mul, shift, tsc);
            assert!(value == system_time.saturating_add(offset as u64));
            if let Some(hz) = pvclock_freq_from_raw($mul, shift) {
                assert!(32_i32 - i32::from(shift) <= 98);
                assert!(hz >= MIN_TSC_HZ && hz <= MAX_TSC_HZ);
                kani::cover!(true);
            }
        }};
    }
    check_mul!(1, 32_u32);
    check_mul!(1_u32 << 30, 2_u32);
    check_mul!(1_u32 << 31, 1_u32);
    assert!(pvclock_freq_from_raw(0, shift).is_none());
    assert!(pvclock_nanos_from_raw(system_time, timestamp, 0, shift, tsc) == system_time);
    kani::cover!(shift == i8::MIN);
    kani::cover!(shift > 31 && adjusted > u128::from(u64::MAX));
}
