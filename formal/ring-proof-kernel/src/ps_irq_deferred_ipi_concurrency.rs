//! Loom and Shuttle proofs for `kernel/ps/src/multitask/irq/deferred_ipi.rs`.
//!
//! `request` models the target CPU's durable reschedule request word with a
//! Relaxed store, so the only publication edge between the request and the
//! notification bit is `defer`'s Release against the flusher's Acquire/AcqRel
//! claim. Production's request word is stronger; this isolates the claim.

macro_rules! ps_irq_deferred_ipi_tests {
    ($name:ident, $tool:ident, $src:ident, $run:path) => {
        mod $name {
            use crate::$src::ps_irq_deferred_ipi::{defer, flush};
            use $tool::sync::atomic::{AtomicU64, Ordering};
            use $tool::sync::Arc;
            use $tool::thread;

            const TARGET: usize = 1;

            struct Model {
                mask: AtomicU64,
                request: AtomicU64,
                sent: AtomicU64,
            }

            fn flush_on(model: &Model, cpu: usize) {
                flush(
                    &model.mask,
                    true,
                    cpu,
                    |_| Some(1),
                    |target| {
                        assert_eq!(target, TARGET);
                        (model.request.load(Ordering::Relaxed) != 0).then_some(1)
                    },
                    |target, generation, sequence| {
                        assert_eq!((target, generation, sequence), (TARGET, 1, 1));
                        model.sent.fetch_add(1, Ordering::Relaxed);
                    },
                );
            }

            #[test]
            fn deferred_target_ipi_never_loses_a_pending_request() {
                $run(|| {
                    let model = Arc::new(Model {
                        mask: AtomicU64::new(0),
                        request: AtomicU64::new(0),
                        sent: AtomicU64::new(0),
                    });
                    let other = {
                        let model = model.clone();
                        thread::spawn(move || flush_on(&model, 2))
                    };
                    let target = {
                        let model = model.clone();
                        thread::spawn(move || {
                            // The target CPU may consume its request at any time.
                            model.request.swap(0, Ordering::AcqRel);
                        })
                    };
                    // Publisher under a raw scheduler owner: request first, then defer,
                    // then its own unlock-time flush.
                    model.request.store(1, Ordering::Relaxed);
                    defer(&model.mask, TARGET);
                    flush_on(&model, 0);
                    other.join().unwrap();
                    target.join().unwrap();
                    // The consumer may have run before the publication; then the request
                    // is still pending and some flush must have notified it.
                    if model.request.load(Ordering::Relaxed) != 0 {
                        assert!(
                            model.sent.load(Ordering::Relaxed) >= 1,
                            "pending request without any notification"
                        );
                    }
                });
            }

            #[test]
            fn deferred_target_ipi_never_notifies_the_flushing_cpu() {
                $run(|| {
                    let model = Arc::new(Model {
                        mask: AtomicU64::new(0),
                        request: AtomicU64::new(1),
                        sent: AtomicU64::new(0),
                    });
                    let publisher = {
                        let model = model.clone();
                        thread::spawn(move || defer(&model.mask, TARGET))
                    };
                    flush_on(&model, TARGET);
                    publisher.join().unwrap();
                    flush_on(&model, TARGET);
                    assert_eq!(model.sent.load(Ordering::Relaxed), 0);
                    assert_eq!(model.mask.load(Ordering::Relaxed), 0);
                });
            }
        }
    };
}

ps_irq_deferred_ipi_tests!(loom_ps_irq_deferred_ipi, loom, loom_src, crate::ring3_concurrency::loom_run);
ps_irq_deferred_ipi_tests!(shuttle_ps_irq_deferred_ipi, shuttle, shuttle_src, crate::ring3_concurrency::shuttle_run);
