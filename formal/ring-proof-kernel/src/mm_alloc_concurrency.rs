//! Execution-reference payload handoff; the node is a harness stand-in for a root.

macro_rules! payload_handoff {
    ($module:ident, $tool:ident, $src:ident, $cell:ty, $new:expr, $write:expr, $read:expr, $run:path) => {
        mod $module {
            use crate::lane_mm::$src::mm_execution_refs::{Queue, Refs, Retired};
            use $tool::sync::{Arc, atomic::AtomicPtr};
            use $tool::thread;
            use core::ptr::NonNull;

            struct Node { refs: Refs, next: AtomicPtr<Node>, payload: $cell }
            // The test's reference protocol provides exclusive writer custody and
            // the cold consumer reads only after the last physical release.
            unsafe impl Sync for Node {}
            impl Retired for Node {
                fn link(&self) -> &AtomicPtr<Self> { &self.next }
                fn refs(&self) -> &Refs { &self.refs }
            }
            #[derive(Clone, Copy)]
            struct Handle(NonNull<Node>);
            unsafe impl Send for Handle {}
            impl Handle {
                fn node(&self) -> &Node { unsafe { self.0.as_ref() } }
                fn release(&self, q: &Queue<Node>) {
                    if self.node().refs.release() {
                        unsafe { q.push(self.0) };
                    }
                }
            }
            #[test]
            fn exec_payload_is_visible_to_concurrent_cold_reclaimer() {
                $run(|| {
                    let q = Arc::new(Queue::<Node>::new());
                    let h = Handle(NonNull::from(Box::leak(Box::new(Node {
                        refs: Refs::new(), next: AtomicPtr::new(core::ptr::null_mut()),
                        payload: ($new)(0),
                    }))));
                    assert!(h.node().refs.acquire());
                    let writer = {
                        let q = q.clone();
                        thread::spawn(move || {
                            ($write)(&h.node().payload, 37);
                            h.release(&q);
                        })
                    };
                    h.node().refs.seal();
                    h.release(&q);
                    let consumer = {
                        let q = q.clone();
                        thread::spawn(move || q.drain(1, |node| assert_eq!(($read)(&node.payload), 37)))
                    };
                    writer.join().unwrap();
                    let early = consumer.join().unwrap();
                    let late = q.drain(1, |node| assert_eq!(($read)(&node.payload), 37));
                    assert_eq!(early + late, 1);
                });
            }
        }
    }
}

payload_handoff!(loom_payload, loom, lv, loom::cell::UnsafeCell<usize>,
    loom::cell::UnsafeCell::new,
    |c: &loom::cell::UnsafeCell<usize>, v| c.with_mut(|p| unsafe { *p = v }),
    |c: &loom::cell::UnsafeCell<usize>| c.with(|p| unsafe { *p }),
    crate::lane_mm_concurrency::mm_loom_run);

// Shuttle does not expose Loom's tracked cell. This checks custody and values
// under its scheduler, not races or weak-memory visibility of the plain cell.
payload_handoff!(shuttle_payload, shuttle, sv, core::cell::UnsafeCell<usize>,
    core::cell::UnsafeCell::new,
    |c: &core::cell::UnsafeCell<usize>, v| unsafe { *c.get() = v },
    |c: &core::cell::UnsafeCell<usize>| unsafe { *c.get() },
    crate::ring3_concurrency::shuttle_run);
