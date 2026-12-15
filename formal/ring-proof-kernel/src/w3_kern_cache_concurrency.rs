//! Loom + Shuttle concurrency proofs over the production x86 cache-attribute
//! baseline capture and AP restore protocol (`kernel/mm/src/memory/cache_attributes.rs`).

macro_rules! cache_baseline_cases {
    ($module:ident, $tool:ident, $lane:ident, $run:expr) => {
        mod $module {
            use crate::w3_kern_cache::$lane::w3_kern_cache_baseline::{
                capture_boot_cpu_cache_attributes, initialize_application_processor_cache_attributes,
                pat_with_kernel_cache_contract, BASELINE_READY, BASELINE_REJECTED,
            };
            use crate::w3_kern_cache::$lane::{
                get_local_cpu, install_fresh_baseline, set_local_cpu, CpuRegs, BASELINE_STATE,
                BSP_FIXED_MTRRS, BSP_MTRR_CAP, BSP_MTRR_DEF_TYPE, BSP_PAT,
                BSP_VARIABLE_MTRR_BASES, BSP_VARIABLE_MTRR_MASKS,
            };
            use $tool::sync::atomic::Ordering;
            use $tool::thread;

            const BSP_CAP: u64 = 2 | (1 << 8);
            const BSP_DEF_TYPE: u64 = 0xc06;
            const BSP_INITIAL_PAT: u64 = 0x0007_0406_0007_0406;
            const BSP_FIXED: [u64; 2] = [0x0606_0606_0606_0606, 0x0505_0505_0505_0505];
            const BSP_VAR_BASE: [u64; 2] = [0x0000_0000_0000_0006, 0x0000_0000_8000_0000];
            const BSP_VAR_MASK: [u64; 2] = [0x0000_000f_8000_0800, 0x0000_000f_c000_0800];

            fn bsp_regs(def_type: u64, fixed0: u64, var_base0: u64) -> CpuRegs {
                CpuRegs {
                    cpuid1_edx: (1 << 12) | (1 << 16),
                    cr0: 0x0000_0011,
                    cr4: 0,
                    mtrr_cap: BSP_CAP,
                    mtrr_def_type: def_type,
                    pat: BSP_INITIAL_PAT,
                    fixed: [fixed0, BSP_FIXED[1]],
                    var_base: [var_base0, BSP_VAR_BASE[1]],
                    var_mask: BSP_VAR_MASK,
                    wbinvd_count: 0,
                    tlb_flush_count: 0,
                }
            }

            fn ap_reset_regs() -> CpuRegs {
                CpuRegs {
                    cpuid1_edx: (1 << 12) | (1 << 16),
                    cr0: (1 << 30) | 0x11,
                    cr4: 0,
                    mtrr_cap: BSP_CAP,
                    mtrr_def_type: 0,
                    pat: 0,
                    fixed: [0; 2],
                    var_base: [0; 2],
                    var_mask: [0; 2],
                    wbinvd_count: 0,
                    tlb_flush_count: 0,
                }
            }

            #[test]
            fn w3_kern_cache_bsp_capture_publishes_complete_baseline_to_ap() {
                let _guard = BASELINE_STATE.exclusive();
                $run(|| {
                    install_fresh_baseline();
                    let ap = thread::spawn(|| {
                        set_local_cpu(ap_reset_regs());
                        let ok = initialize_application_processor_cache_attributes();
                        (ok, get_local_cpu())
                    });
                    set_local_cpu(bsp_regs(BSP_DEF_TYPE, BSP_FIXED[0], BSP_VAR_BASE[0]));
                    assert!(capture_boot_cpu_cache_attributes());
                    let (ap_ok, ap_regs) = ap.join().unwrap();
                    let expected_pat = pat_with_kernel_cache_contract(BSP_INITIAL_PAT);
                    assert_eq!(BASELINE_STATE.load(Ordering::Acquire), BASELINE_READY);
                    if ap_ok {
                        assert_eq!(ap_regs.mtrr_cap, BSP_CAP);
                        assert_eq!(ap_regs.mtrr_def_type, BSP_DEF_TYPE);
                        assert_eq!(ap_regs.pat, expected_pat);
                        assert_eq!(ap_regs.fixed, BSP_FIXED);
                        assert_eq!(ap_regs.var_base, BSP_VAR_BASE);
                        assert_eq!(ap_regs.var_mask, BSP_VAR_MASK);
                        assert_eq!(ap_regs.cr0 & ((1 << 29) | (1 << 30)), 0);
                        assert_eq!(ap_regs.wbinvd_count, 2);
                        assert_eq!(ap_regs.tlb_flush_count, 2);
                    }
                });
            }

            #[test]
            fn w3_kern_cache_two_bsp_captures_admit_only_one_writer() {
                let _guard = BASELINE_STATE.exclusive();
                $run(|| {
                    install_fresh_baseline();
                    let other = thread::spawn(|| {
                        set_local_cpu(bsp_regs(0xc07, 0x1111_2222_3333_4444, 0x0000_0000_2000_0006));
                        capture_boot_cpu_cache_attributes()
                    });
                    set_local_cpu(bsp_regs(BSP_DEF_TYPE, BSP_FIXED[0], BSP_VAR_BASE[0]));
                    let first = capture_boot_cpu_cache_attributes();
                    let second = other.join().unwrap();
                    assert!(first ^ second, "exactly one BSP capture must succeed");
                    assert_eq!(BASELINE_STATE.load(Ordering::Acquire), BASELINE_READY);
                    assert_eq!(BSP_MTRR_CAP.load(Ordering::Relaxed), BSP_CAP);
                    assert_eq!(
                        BSP_PAT.load(Ordering::Relaxed),
                        pat_with_kernel_cache_contract(BSP_INITIAL_PAT)
                    );
                    if first {
                        assert_eq!(BSP_MTRR_DEF_TYPE.load(Ordering::Relaxed), BSP_DEF_TYPE);
                        assert_eq!(BSP_FIXED_MTRRS[0].load(Ordering::Relaxed), BSP_FIXED[0]);
                        assert_eq!(BSP_VARIABLE_MTRR_BASES[0].load(Ordering::Relaxed), BSP_VAR_BASE[0]);
                    } else {
                        assert_eq!(BSP_MTRR_DEF_TYPE.load(Ordering::Relaxed), 0xc07);
                        assert_eq!(BSP_FIXED_MTRRS[0].load(Ordering::Relaxed), 0x1111_2222_3333_4444);
                        assert_eq!(BSP_VARIABLE_MTRR_BASES[0].load(Ordering::Relaxed), 0x0000_0000_2000_0006);
                    }
                    assert_eq!(BSP_VARIABLE_MTRR_MASKS[0].load(Ordering::Relaxed), BSP_VAR_MASK[0]);
                });
            }

            #[test]
            fn w3_kern_cache_rejected_capture_is_terminal_for_ap_and_retry() {
                let _guard = BASELINE_STATE.exclusive();
                $run(|| {
                    install_fresh_baseline();
                    // First BSP fails closed because PAT slot 0 is UC instead of WB.
                    let mut bad_bsp = bsp_regs(BSP_DEF_TYPE, BSP_FIXED[0], BSP_VAR_BASE[0]);
                    bad_bsp.pat = 0x0007_0400_0007_0400;
                    set_local_cpu(bad_bsp);
                    assert!(!capture_boot_cpu_cache_attributes());
                    assert_eq!(BASELINE_STATE.load(Ordering::Acquire), BASELINE_REJECTED);

                    let ap = thread::spawn(|| {
                        set_local_cpu(ap_reset_regs());
                        initialize_application_processor_cache_attributes()
                    });
                    // A retry BSP with valid registers must also fail closed.
                    set_local_cpu(bsp_regs(BSP_DEF_TYPE, BSP_FIXED[0], BSP_VAR_BASE[0]));
                    let retry = capture_boot_cpu_cache_attributes();
                    let ap_ok = ap.join().unwrap();
                    assert!(!retry);
                    assert!(!ap_ok);
                    assert_eq!(BASELINE_STATE.load(Ordering::Acquire), BASELINE_REJECTED);
                });
            }
        }
    };
}

cache_baseline_cases!(loom_case, loom, lv, |f| {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(f);
});
cache_baseline_cases!(shuttle_case, shuttle, sv, |f| shuttle::check_random(f, 1000));
