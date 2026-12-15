//! Production SIMD BSP one-time publication, AP compatibility validation, and
//! direct mode-reader concurrency proofs (`kernel/hal/src/arch/simd_profile.rs`).
macro_rules! w3_hal_simd_cases {
    ($module:ident, $tool:ident, $source:ident, $run:expr) => {
        mod $module {
            use crate::$source::w3_hal_simd::{
                ApCpuidPre, ApPreDecision, CPUID_EXT_FEATURE_AVX2, CPUID_EXT_FEATURE_AVX512F,
                CPUID_FEATURE_AVX, CPUID_FEATURE_XSAVE, CPUID_XGETBV1, CPUID_XSAVEOPT,
                RestoreDispatch, SIMD_MODE_XSAVE, SaveDispatch, SimdProfileError, SimdProfileTable,
                XFEATURE_AVX512, XFEATURE_BASE, XFEATURE_YMM, XsaveProfileConfig,
            };
            use $tool::sync::Arc;
            use $tool::thread;

            fn avx512_config() -> XsaveProfileConfig {
                XsaveProfileConfig {
                    xstate_mask: XFEATURE_BASE | XFEATURE_YMM | XFEATURE_AVX512,
                    required_bytes: 2688,
                    layout_fingerprint: 0xdead_beef_cafe_1234,
                    avx_enabled: true,
                    avx2_enabled: true,
                    xsaveopt_enabled: true,
                    xgetbv1_enabled: true,
                }
            }

            fn avx2_config() -> XsaveProfileConfig {
                XsaveProfileConfig {
                    xstate_mask: XFEATURE_BASE | XFEATURE_YMM,
                    required_bytes: 832,
                    layout_fingerprint: 0x1122_3344_5566_7788,
                    avx_enabled: true,
                    avx2_enabled: true,
                    xsaveopt_enabled: false,
                    xgetbv1_enabled: false,
                }
            }

            #[test]
            fn w3_hal_simd_profile_publish_never_exposes_torn_profile() {
                $run(|| {
                    let table = Arc::new(SimdProfileTable::new());
                    let bsp = table.clone();
                    let cfg = avx512_config();
                    let writer = thread::spawn(move || {
                        assert_eq!(bsp.try_publish_xsave(cfg), Ok(()));
                    });

                    let ap_cpuid = ApCpuidPre {
                        max_leaf: 0xD,
                        leaf1_ecx: CPUID_FEATURE_XSAVE | CPUID_FEATURE_AVX,
                        leaf7_ebx: CPUID_EXT_FEATURE_AVX2 | CPUID_EXT_FEATURE_AVX512F,
                        supported_xcr0: cfg.xstate_mask,
                        leafd1_eax: CPUID_XSAVEOPT | CPUID_XGETBV1,
                    };
                    match table.validate_ap_pre_xsetbv(ap_cpuid) {
                        Err(SimdProfileError::ProfileNotPublished) => {}
                        Ok(ApPreDecision::EnableXsave(published)) => {
                            assert_eq!(published.mode, SIMD_MODE_XSAVE);
                            assert_eq!(published.xstate_mask, cfg.xstate_mask);
                            assert_eq!(published.required_bytes, cfg.required_bytes);
                            assert_eq!(published.layout_fingerprint, cfg.layout_fingerprint);
                            assert!(published.avx_enabled);
                            assert!(published.avx2_enabled);
                            assert!(published.xsaveopt_enabled);
                            assert!(published.xgetbv1_enabled);
                            assert_eq!(
                                SimdProfileTable::validate_ap_post_xsetbv(
                                    &published,
                                    cfg.required_bytes,
                                    cfg.layout_fingerprint,
                                ),
                                Ok(())
                            );
                        }
                        other => panic!("AP observed torn or unexpected SIMD profile: {other:?}"),
                    }

                    writer.join().unwrap();
                    let final_profile = table.load_published().expect("published after join");
                    assert_eq!(final_profile.xstate_mask, cfg.xstate_mask);
                    assert_eq!(final_profile.required_bytes, cfg.required_bytes);
                });
            }

            #[test]
            fn w3_hal_simd_profile_single_publisher_prevents_overwrite() {
                $run(|| {
                    let table = Arc::new(SimdProfileTable::new());
                    let cfg1 = avx512_config();
                    let cfg2 = avx2_config();

                    let t1 = table.clone();
                    let p1 = thread::spawn(move || t1.try_publish_xsave(cfg1));
                    let t2 = table.clone();
                    let p2 = thread::spawn(move || t2.try_publish_xsave(cfg2));

                    if let Some(obs) = table.load_published() {
                        let matches_1 = obs.xstate_mask == cfg1.xstate_mask
                            && obs.required_bytes == cfg1.required_bytes
                            && obs.layout_fingerprint == cfg1.layout_fingerprint
                            && obs.xsaveopt_enabled == cfg1.xsaveopt_enabled;
                        let matches_2 = obs.xstate_mask == cfg2.xstate_mask
                            && obs.required_bytes == cfg2.required_bytes
                            && obs.layout_fingerprint == cfg2.layout_fingerprint
                            && obs.xsaveopt_enabled == cfg2.xsaveopt_enabled;
                        assert!(
                            matches_1 || matches_2,
                            "reader observed mixed/torn SIMD profile: {obs:?}"
                        );
                    }

                    let r1 = p1.join().unwrap();
                    let r2 = p2.join().unwrap();
                    match (r1, r2) {
                        (Ok(()), Err(SimdProfileError::AlreadyPublished)) => {
                            let p = table.load_published().unwrap();
                            assert_eq!(p.xstate_mask, cfg1.xstate_mask);
                            assert_eq!(p.required_bytes, cfg1.required_bytes);
                        }
                        (Err(SimdProfileError::AlreadyPublished), Ok(())) => {
                            let p = table.load_published().unwrap();
                            assert_eq!(p.xstate_mask, cfg2.xstate_mask);
                            assert_eq!(p.required_bytes, cfg2.required_bytes);
                        }
                        other => panic!("expected exactly one publisher to win: {other:?}"),
                    }
                });
            }

            #[test]
            fn w3_hal_simd_mode_direct_readers_observe_complete_xstate() {
                $run(|| {
                    let table = Arc::new(SimdProfileTable::new());
                    let cfg = avx512_config();
                    let bsp = table.clone();
                    let writer = thread::spawn(move || {
                        assert_eq!(bsp.try_publish_xsave(cfg), Ok(()));
                    });

                    match table.save_dispatch() {
                        SaveDispatch::Fxsave => {}
                        SaveDispatch::XsaveOpt(mask) => {
                            assert_eq!(mask, cfg.xstate_mask, "torn XSTATE_MASK on XSAVEOPT");
                        }
                        SaveDispatch::Xsave(mask) => {
                            panic!("direct reader saw XSAVE without published XSAVEOPT (mask={mask:#x})");
                        }
                    }
                    match table.restore_dispatch() {
                        RestoreDispatch::Fxrstor => {}
                        RestoreDispatch::Xrstor(mask) => {
                            assert_eq!(mask, cfg.xstate_mask, "torn XSTATE_MASK on XRSTOR");
                        }
                    }
                    let name = table.mode_name();
                    assert!(
                        name == "fxsave-sse" || name == "xsave-avx512",
                        "direct mode_name reader observed torn mode: {name}"
                    );

                    writer.join().unwrap();
                    assert_eq!(table.mode_name(), "xsave-avx512");
                });
            }
        }
    };
}

w3_hal_simd_cases!(loom_case, loom, loom_src, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
w3_hal_simd_cases!(shuttle_case, shuttle, shuttle_src, |f| {
    shuttle::check_random(f, 1000)
});
