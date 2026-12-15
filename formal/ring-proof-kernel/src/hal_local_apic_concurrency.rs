//! Loom and Shuttle proofs for `kernel/hal/src/arch/local_apic_state.rs`
//! (system-wide APIC mode CAS and the one-time MMIO binding).

macro_rules! hal_local_apic_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::hal_local_apic::{
                LOCAL_APIC_MODE_X2APIC, LOCAL_APIC_MODE_XAPIC, LocalApicMode, MmioBinding,
                mode_decision,
            };
            use $tool::sync::Arc;
            use $tool::thread;

            /// Every CPU capability pair `(supports_x2apic, firmware_enabled_x2apic)`
            /// that can occur: firmware-enabled implies the CPU supports it.
            const CAPS: [(bool, bool); 3] = [(false, false), (true, false), (true, true)];

            /// Two CPUs initializing concurrently: the word ends as exactly one
            /// CPU's choice, and each CPU's answer is the pure decision for
            /// that final mode (it follows the winner or fails closed).
            #[test]
            fn hal_local_apic_mode_is_one_system_wide_choice() {
                for a in CAPS {
                    for b in CAPS {
                        $run(move || {
                            let mode = Arc::new(LocalApicMode::new());
                            let ta = {
                                let mode = mode.clone();
                                thread::spawn(move || mode.select(a.0, a.1))
                            };
                            let tb = {
                                let mode = mode.clone();
                                thread::spawn(move || mode.select(b.0, b.1))
                            };
                            let (ra, rb) = (ta.join().unwrap(), tb.join().unwrap());
                            let chosen = mode.raw();
                            let want = |caps: (bool, bool)| {
                                if caps.0 || caps.1 { LOCAL_APIC_MODE_X2APIC } else { LOCAL_APIC_MODE_XAPIC }
                            };
                            assert!(chosen == want(a) || chosen == want(b));
                            assert_eq!(ra, mode_decision(chosen, a.0, a.1));
                            assert_eq!(rb, mode_decision(chosen, b.0, b.1));
                            assert_eq!(mode.is_x2apic(), chosen == LOCAL_APIC_MODE_X2APIC);
                            // The first CPU always succeeds; a conflicting second one refuses.
                            assert!(ra.is_some() || rb.is_some());
                        });
                    }
                }
            }

            /// Two CPUs binding the identical mapping both succeed, including
            /// when one runs between the other's claim and its publication.
            #[test]
            fn hal_local_apic_mmio_identical_binders_both_succeed() {
                $run(|| {
                    let binding = Arc::new(MmioBinding::new());
                    let workers: Vec<_> = (0..2)
                        .map(|_| {
                            let binding = binding.clone();
                            thread::spawn(move || binding.bind(0xfee0_0000, 0xffff_8000_dead_0000))
                        })
                        .collect();
                    for worker in workers {
                        assert!(worker.join().unwrap(), "identical APIC binding refused");
                    }
                    assert_eq!(binding.physical(), 0xfee0_0000);
                    assert_eq!(binding.virt(), 0xffff_8000_dead_0000);
                });
            }

            /// Conflicting requests: exactly one binding wins and the loser
            /// changes nothing, whether the pages or only the virtual address
            /// differ.
            #[test]
            fn hal_local_apic_mmio_conflicting_binders_admit_one() {
                for (pa, va, pb, vb) in [
                    (0x1000_u64, 0x10_0000_usize, 0x2000_u64, 0x20_0000_usize),
                    (0x1000, 0x10_0000, 0x1000, 0x20_0000),
                ] {
                    $run(move || {
                        let binding = Arc::new(MmioBinding::new());
                        let a = {
                            let binding = binding.clone();
                            thread::spawn(move || binding.bind(pa, va))
                        };
                        let b = {
                            let binding = binding.clone();
                            thread::spawn(move || binding.bind(pb, vb))
                        };
                        let (a, b) = (a.join().unwrap(), b.join().unwrap());
                        assert!(a != b, "both or neither binding admitted: {a} {b}");
                        let (wp, wv) = if a { (pa, va) } else { (pb, vb) };
                        assert_eq!((binding.physical(), binding.virt()), (wp, wv));
                    });
                }
            }

            /// A CPU that observes the published virtual address also observes
            /// the physical claim it was published after.
            #[test]
            fn hal_local_apic_mmio_virtual_publication_implies_physical_claim() {
                $run(|| {
                    let binding = Arc::new(MmioBinding::new());
                    let binder = {
                        let binding = binding.clone();
                        thread::spawn(move || binding.bind(0x3000, 0x30_0000))
                    };
                    let reader = {
                        let binding = binding.clone();
                        thread::spawn(move || {
                            if binding.virt() != 0 {
                                assert_eq!(binding.physical(), 0x3000);
                            }
                        })
                    };
                    assert!(binder.join().unwrap());
                    reader.join().unwrap();
                });
            }
        }
    };
}

hal_local_apic_tests!(loom_hal_local_apic, loom, loom_src, crate::ring3_concurrency::loom_run);
hal_local_apic_tests!(shuttle_hal_local_apic, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
