//! The actual acquire/release bridge between a checked scalar and slot identity.
//! Table writer serialization, pointer pins, and exception entry are not modeled.
macro_rules! witness {
    ($name:ident, $tool:ident, $run:path) => {
        mod $name {
            use $tool::{sync::{Arc, atomic::AtomicU64}, thread};
            include!(concat!(env!("OUT_DIR"), "/mods_", stringify!($tool), "_process_identity_word.rs"));
            use process_identity_word::{publish, read_payload, store_payload};

            #[test]
            fn process_payload_never_crosses_slot_incarnation() {
                $run(|| {
                    struct Slot { identity: AtomicU64, payload: AtomicU64 }
                    let slot = Arc::new(Slot { identity: AtomicU64::new(0), payload: AtomicU64::new(0) });
                    publish(&slot.identity, (1 << 32) | 1, || store_payload(&slot.payload, 10));
                    let worker = slot.clone();
                    let worker = thread::spawn(move || {
                        publish(&worker.identity, (2 << 32) | 1, || store_payload(&worker.payload, 20));
                    });
                    assert!(matches!(read_payload(&slot.identity, &slot.payload, 1), None | Some(10)));
                    assert!(matches!(read_payload(&slot.identity, &slot.payload, 2), None | Some(20)));
                    worker.join().unwrap();
                    assert_eq!(read_payload(&slot.identity, &slot.payload, 1), None);
                    assert_eq!(read_payload(&slot.identity, &slot.payload, 2), Some(20));
                });
            }
        }
    };
}
witness!(loom_case, loom, crate::ring3_concurrency::loom_run);
witness!(shuttle_case, shuttle, crate::ring3_concurrency::shuttle_run);
