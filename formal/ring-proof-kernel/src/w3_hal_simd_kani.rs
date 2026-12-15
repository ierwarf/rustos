//! Kani harnesses over verbatim SIMD XSTATE feature-mask selection and AP
//! profile validation (`kernel/hal/src/arch/simd_profile.rs`).

use crate::kani_src::w3_hal_simd::{
    ApCpuidPre, ApPreDecision, CPUID_EXT_FEATURE_AVX2, CPUID_EXT_FEATURE_AVX512F,
    CPUID_FEATURE_AVX, CPUID_FEATURE_XSAVE, CPUID_XGETBV1, CPUID_XSAVEOPT, FXSAVE_STATE_BYTES,
    SIMD_STATE_BYTES, SimdProfileError, SimdProfileTable, XFEATURE_ADMITTED, XFEATURE_AVX512,
    XFEATURE_BASE, XFEATURE_YMM, XsaveProfileConfig, try_select_xstate_mask,
};

/// For ANY symbolic `leaf1_ecx`, `leaf7_ebx`, and `supported` XCR0 bitmap:
/// - AVX-512 without full AVX+OPMASK+ZMM_HI256+HI16_ZMM support is rejected;
/// - `Ok(None)` occurs iff base x87+SSE XSTATE is unsupported (and no AVX512F);
/// - `Ok(Some(mask))` always includes base, never enables unrelated XSTATE bits,
///   is a subset of `supported`, keeps AVX-512 all-or-nothing, and implies YMM
///   whenever AVX-512 is enabled.
#[kani::proof]
fn w3_hal_simd_xstate_mask_invariants_for_any_cpuid() {
    let leaf1_ecx: u32 = kani::any();
    let leaf7_ebx: u32 = kani::any();
    let supported: u64 = kani::any();

    let has_base = (supported & XFEATURE_BASE) == XFEATURE_BASE;
    let has_avx =
        has_base && (leaf1_ecx & CPUID_FEATURE_AVX) != 0 && (supported & XFEATURE_YMM) != 0;
    let has_avx512 = (leaf7_ebx & CPUID_EXT_FEATURE_AVX512F) != 0;

    match try_select_xstate_mask(leaf1_ecx, leaf7_ebx, supported) {
        Err(SimdProfileError::Avx512WithoutXstate) => {
            assert!(has_avx512);
            assert!(!(has_avx && (supported & XFEATURE_AVX512) == XFEATURE_AVX512));
            kani::cover!(has_avx && (supported & XFEATURE_AVX512) != 0);
            kani::cover!(!has_base);
        }
        Err(_) => panic!("unexpected error variant from try_select_xstate_mask"),
        Ok(None) => {
            assert!(!has_base);
            assert!(!has_avx512);
            kani::cover!(true);
        }
        Ok(Some(mask)) => {
            assert!(has_base);
            assert!((mask & XFEATURE_BASE) == XFEATURE_BASE);
            assert!((mask & !XFEATURE_ADMITTED) == 0);
            assert!((mask & supported) == mask);
            let avx512_bits = mask & XFEATURE_AVX512;
            assert!(avx512_bits == 0 || avx512_bits == XFEATURE_AVX512);
            if avx512_bits == XFEATURE_AVX512 {
                assert!((mask & XFEATURE_YMM) == XFEATURE_YMM);
                assert!(has_avx512);
                kani::cover!(true);
            } else {
                assert!(!has_avx512);
                kani::cover!((mask & XFEATURE_YMM) == XFEATURE_YMM);
                kani::cover!(mask == XFEATURE_BASE);
            }
        }
    }
}

/// For ANY symbolic AP CPUID, XCR0, enabled byte count, and layout fingerprint,
/// AP validation enforces exact AVX512F agreement, all BSP-required features,
/// buffer bounds, and exact byte/layout match.
#[kani::proof]
#[kani::stub(
    core::sync::atomic::AtomicU8::compare_exchange,
    rustos_kani_stubs::cas_u8
)]
fn w3_hal_simd_ap_validation_rejects_every_incompatibility() {
    let table = SimdProfileTable::new();

    // Choose between FXSAVE, XSAVE-SSE, XSAVE-AVX2, and XSAVE-AVX512 BSP profiles.
    let profile_kind: u8 = kani::any();
    kani::assume(profile_kind < 4);
    let expected_bytes: usize = match profile_kind {
        0 => FXSAVE_STATE_BYTES,
        1 => 576,
        2 => 832,
        _ => 2688,
    };
    let expected_fp: u64 = match profile_kind {
        0 => 0,
        1 => 0x1111,
        2 => 0x2222,
        _ => 0x3333,
    };

    if profile_kind == 0 {
        assert!(table.try_publish_fxsave().is_ok());
    } else {
        let cfg = match profile_kind {
            1 => XsaveProfileConfig {
                xstate_mask: XFEATURE_BASE,
                required_bytes: expected_bytes,
                layout_fingerprint: expected_fp,
                avx_enabled: false,
                avx2_enabled: false,
                xsaveopt_enabled: false,
                xgetbv1_enabled: false,
            },
            2 => XsaveProfileConfig {
                xstate_mask: XFEATURE_BASE | XFEATURE_YMM,
                required_bytes: expected_bytes,
                layout_fingerprint: expected_fp,
                avx_enabled: true,
                avx2_enabled: true,
                xsaveopt_enabled: true,
                xgetbv1_enabled: false,
            },
            _ => XsaveProfileConfig {
                xstate_mask: XFEATURE_BASE | XFEATURE_YMM | XFEATURE_AVX512,
                required_bytes: expected_bytes,
                layout_fingerprint: expected_fp,
                avx_enabled: true,
                avx2_enabled: true,
                xsaveopt_enabled: true,
                xgetbv1_enabled: true,
            },
        };
        assert!(table.try_publish_xsave(cfg).is_ok());
    }

    let cpuid = ApCpuidPre {
        max_leaf: kani::any(),
        leaf1_ecx: kani::any(),
        leaf7_ebx: kani::any(),
        supported_xcr0: kani::any(),
        leafd1_eax: kani::any(),
    };
    let ap_avx512 = (cpuid.leaf7_ebx & CPUID_EXT_FEATURE_AVX512F) != 0;
    let bsp_avx512 = profile_kind == 3;

    match table.validate_ap_pre_xsetbv(cpuid) {
        Ok(ApPreDecision::Fxsave) => {
            assert!(profile_kind == 0);
            assert!(!ap_avx512);
            kani::cover!(true);
        }
        Ok(ApPreDecision::EnableXsave(published)) => {
            assert!(profile_kind != 0);
            assert!(ap_avx512 == bsp_avx512);
            assert!(cpuid.max_leaf >= 0xD);
            assert!((cpuid.leaf1_ecx & CPUID_FEATURE_XSAVE) != 0);
            assert!((cpuid.supported_xcr0 & published.xstate_mask) == published.xstate_mask);
            if published.avx_enabled {
                assert!((cpuid.leaf1_ecx & CPUID_FEATURE_AVX) != 0);
            }
            if published.avx2_enabled {
                assert!((cpuid.leaf7_ebx & CPUID_EXT_FEATURE_AVX2) != 0);
            }
            if published.xsaveopt_enabled {
                assert!((cpuid.leafd1_eax & CPUID_XSAVEOPT) != 0);
            }
            if published.xgetbv1_enabled {
                assert!((cpuid.leafd1_eax & CPUID_XGETBV1) != 0);
            }
            kani::cover!(profile_kind == 3);

            // Post-XSETBV validation over symbolic size and fingerprint.
            let ap_bytes: usize = kani::any();
            let ap_fp: u64 = kani::any();
            match SimdProfileTable::validate_ap_post_xsetbv(&published, ap_bytes, ap_fp) {
                Ok(()) => {
                    assert!(ap_bytes <= SIMD_STATE_BYTES);
                    assert!(ap_bytes == expected_bytes);
                    assert!(ap_fp == expected_fp);
                    kani::cover!(true);
                }
                Err(_) => {
                    assert!(
                        ap_bytes > SIMD_STATE_BYTES
                            || ap_bytes != expected_bytes
                            || ap_fp != expected_fp
                    );
                    kani::cover!(ap_bytes > SIMD_STATE_BYTES);
                    kani::cover!(ap_bytes == expected_bytes && ap_fp != expected_fp);
                }
            }
        }
        Err(_) => {
            kani::cover!(ap_avx512 != bsp_avx512);
            kani::cover!(profile_kind != 0 && cpuid.max_leaf < 0xD);
        }
    }
}
