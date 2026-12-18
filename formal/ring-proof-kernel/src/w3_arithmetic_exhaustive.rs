//! Complement the symbolic checks with finite-domain tests against wide references.
use crate::kani_src::{w3_hal_clock as clock, w3_kern_exec_sync as exec};

#[test]
fn w3_clock_exact_scaling_and_monotonicity() {
    for (num, den, mult) in [
        (
            1_000_000_000,
            clock::MIN_TSC_HZ,
            clock::nanos_mult_from_hz(clock::MIN_TSC_HZ),
        ),
        (
            1_000_000_000,
            2_500_000_000,
            clock::nanos_mult_from_hz(2_500_000_000),
        ),
        (
            1_000_000_000,
            3_991_222_000,
            clock::nanos_mult_from_hz(3_991_222_000),
        ),
        (
            1_000_000_000,
            clock::MAX_TSC_HZ,
            clock::nanos_mult_from_hz(clock::MAX_TSC_HZ),
        ),
        (
            69_841_279,
            1_000_000,
            clock::nanos_mult_from_period_fs(69_841_279),
        ),
        (
            clock::HPET_MAX_PERIOD_FS,
            1_000_000,
            clock::nanos_mult_from_period_fs(clock::HPET_MAX_PERIOD_FS),
        ),
    ] {
        for shift in [0, 32] {
            let mut prev = 0;
            for n in 0..=u16::MAX {
                let delta = u64::from(n) << shift;
                let exact = u128::from(delta) * u128::from(num) / u128::from(den);
                let scaled = clock::scale_by_nanos_mult(delta, mult);
                assert!((exact..=exact + 1).contains(&u128::from(scaled)));
                assert!(scaled >= prev);
                prev = scaled;
            }
        }
    }
    for hz in [
        clock::QPC_FREQUENCY_HZ + 1,
        1_000_000_000,
        2_500_000_000,
        clock::MAX_TSC_HZ,
    ] {
        let mult = clock::try_qpc_mult_from_hz(hz).unwrap();
        let mut prev = 0;
        for n in 0..=u16::MAX {
            let delta = u64::from(n) << 24;
            let ticks = clock::qpc_ticks_from_delta(delta, mult);
            assert!(ticks >= prev);
            assert_eq!(ticks, ((u128::from(delta) * u128::from(mult)) >> 64) as u64);
            prev = ticks;
            assert_eq!(
                clock::ticks_from_nanos(u64::from(n) * 1000, 2_500_000_000),
                u64::from(n) * 2500
            );
        }
    }
}

#[test]
fn w3_exec_sync_full_planner_and_sort() {
    for bits in 0..=u16::MAX {
        let spans: Vec<_> = (0..4)
            .map(|i| {
                let n = u64::from(bits) >> (4 * i);
                (n & 3, (n >> 2) & 3)
            })
            .collect();
        let merged = exec::merge(spans.clone());
        assert!(merged.iter().all(|&(s, e)| s < e));
        assert!(merged.windows(2).all(|w| w[0].1 < w[1].0));
        for x in 0..4 {
            assert_eq!(contains(&spans, x), contains(&merged, x));
        }
    }
    fn contains(spans: &[(u64, u64)], x: u64) -> bool {
        spans.iter().any(|&(s, e)| (s..e).contains(&x))
    }
    let known = [exec::Known {
        res_handle: 1,
        target: 0,
        bytes_per_element: None,
        tight_rgba_2d: 0,
    }];
    for mapped in [false, true] {
        let listed = [exec::Listed {
            res_handle: 1,
            bind: Some(0),
            size: 4,
            mapped,
        }];
        for a in 0..32_u32 {
            for b in 0..32_u32 {
                let mut bytes = Vec::new();
                for op in [a, b] {
                    let mut words = [0; 14];
                    words[0] = 43 | (13 << 16);
                    words[1] = 1;
                    words[9] = op & 3;
                    words[12] = (op >> 2) & 3;
                    words[13] = 1 + (op >> 4);
                    bytes.extend(words.into_iter().flat_map(u32::to_le_bytes));
                }
                for tail in [0, 1, 4] {
                    bytes.resize(112 + tail, 255);
                    let plan = exec::plan(&bytes, &listed, &known);
                    assert_eq!(plan.len(), 1);
                    for (read, spans) in [(false, &plan[0].upload), (true, &plan[0].readback)] {
                        assert!(spans.iter().all(|&(s, e)| s < e && e <= 4));
                        assert!(spans.windows(2).all(|w| w[0].1 < w[1].0));
                        for x in 0..4 {
                            let expected = [a, b].into_iter().any(|op| {
                                let start = (op >> 2) & 3;
                                (!read || op >= 16) && (start..start + (op & 3)).contains(&x)
                            });
                            assert_eq!(
                                contains(spans, u64::from(x)),
                                mapped && (tail != 0 || expected)
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn w3_exec_sync_strides_and_overflow() {
    let values = [0, 1, 2, 3, 4, 5, 6, 7, 8, 64, u32::MAX];
    for bpe in [1, 2, 4, 16, u32::MAX] {
        let tex = exec::Known {
            res_handle: 1,
            target: 2,
            bytes_per_element: Some(bpe),
            tight_rgba_2d: 0,
        };
        for w in values {
            for h in values {
                for d in values {
                    for stride in values {
                        for layer in values {
                            let expected = if w == 0 || h == 0 || d == 0 {
                                Some(0)
                            } else {
                                let width = u128::from(w) * u128::from(bpe);
                                let row = width.max(u128::from(stride));
                                let plane = (row * u128::from(h)).max(u128::from(layer));
                                // The planner also refuses an unrepresentable pitch for depth one.
                                if plane > u128::from(u64::MAX) {
                                    None
                                } else {
                                    u64::try_from(
                                        plane * u128::from(d - 1) + row * u128::from(h - 1) + width,
                                    )
                                    .ok()
                                }
                            };
                            assert_eq!(exec::copy_extent(&tex, stride, layer, w, h, d), expected);
                        }
                    }
                }
            }
        }
    }
}
