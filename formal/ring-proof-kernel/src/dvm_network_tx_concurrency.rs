//! Production TX cursor and lease transitions; Linux consumption and the
//! kernel's two locks are modeled. Loom tracks the entire payload access.
mod tracked {
    pub struct Loom(loom::cell::UnsafeCell<u32>);
    impl Loom {
        pub fn new() -> Self { Self(loom::cell::UnsafeCell::new(0)) }
        pub fn write(&self, value: u32) { self.0.with_mut(|p| unsafe { *p = value }); }
        pub fn read(&self) -> u32 { self.0.with(|p| unsafe { *p }) }
    }
    pub struct Shuttle(std::cell::UnsafeCell<u32>);
    unsafe impl Send for Shuttle {}
    unsafe impl Sync for Shuttle {}
    impl Shuttle {
        pub fn new() -> Self { Self(std::cell::UnsafeCell::new(0)) }
        pub fn write(&self, value: u32) { unsafe { *self.0.get() = value } }
        pub fn read(&self) -> u32 { unsafe { *self.0.get() } }
    }
}
macro_rules! tests {
    ($name:ident, $tool:ident, $variant:ident, $cell:ident, $run:path) => {
        mod $name {
            use $tool::{sync::{Arc, Mutex, atomic::{AtomicU32, Ordering}}, thread};
            use crate::lane_dvm_network_tx::$variant::{dvm_network_tx_ring::publish_batch, dvm_network_lease::TransportLease};
            use super::tracked::$cell as Cell;
            struct Shared { producer: AtomicU32, consumer: AtomicU32, payload: Cell, lease: Mutex<TransportLease> }
            #[test]
            fn dvm_network_tx_publication_and_failed_copy() {
                $run(|| {
                    let mut lease = TransportLease::inactive();
                    assert!(lease.activate(7));
                    let s = Arc::new(Shared { producer: AtomicU32::new(0), consumer: AtomicU32::new(0), payload: Cell::new(), lease: Mutex::new(lease) });
                    let writer = { let s = s.clone(); thread::spawn(move || {
                        let mut cursor = 0;
                        assert!(publish_batch(&s.consumer, &s.producer, &mut cursor, 1, 1, |_, _| { s.payload.write(17); Ok::<_, ()>(()) }).is_ok());
                    }) };
                    let reader = { let s = s.clone(); thread::spawn(move || {
                        if s.producer.load(Ordering::Acquire) == 1 {
                            assert_eq!(s.payload.read(), 17);
                        }
                    }) };
                    writer.join().unwrap();
                    reader.join().unwrap();
                    assert_eq!(s.producer.load(Ordering::Acquire), 1);
                    // A failed copy does not publish even a partially written slot.
                    s.consumer.store(1, Ordering::Release);
                    let mut cursor = 1;
                    assert!(publish_batch(&s.consumer, &s.producer, &mut cursor, 1, 1, |_, _| { s.payload.write(99); Err::<(), _>(()) }).is_err());
                    assert_eq!(cursor, 1);
                    assert_eq!(s.producer.load(Ordering::Acquire), 1);
                });
            }
            #[test]
            fn dvm_network_tx_custody_and_exact_revoke() {
                $run(|| {
                    let mut lease = TransportLease::inactive();
                    assert!(lease.activate(7));
                    let s = Arc::new(Shared { producer: AtomicU32::new(0), consumer: AtomicU32::new(0), payload: Cell::new(), lease: Mutex::new(lease) });
                    let mut initial = 0;
                    assert!(publish_batch(&s.consumer, &s.producer, &mut initial, 1, 1, |_, _| { s.payload.write(17); Ok::<_, ()>(()) }).is_ok());
                    let writer = { let s = s.clone(); thread::spawn(move || {
                        let lease = s.lease.lock().unwrap();
                        if !lease.is_active() { return false; }
                        let mut cursor = 1;
                        publish_batch(&s.consumer, &s.producer, &mut cursor, 1, 1, |_, _| { s.payload.write(23); Ok::<_, ()>(()) }).is_ok()
                    }) };
                    let reader = { let s = s.clone(); thread::spawn(move || {
                        assert_eq!(s.producer.load(Ordering::Acquire), 1);
                        assert_eq!(s.payload.read(), 17);
                        s.consumer.store(1, Ordering::Release);
                    }) };
                    { let mut lease = s.lease.lock().unwrap(); assert!(!lease.revoke_exact(8)); assert!(lease.revoke_exact(7)); }
                    let wrote = writer.join().unwrap();
                    reader.join().unwrap();
                    let lease = s.lease.lock().unwrap();
                    assert!(!lease.is_active());
                    assert_eq!(s.producer.load(Ordering::Acquire), if wrote { 2 } else { 1 });
                    if wrote { assert_eq!(s.payload.read(), 23); }

                });
            }
        }
    }
}
tests!(loom, loom, lv, Loom, crate::ring3_concurrency::loom_run);
tests!(shuttle, shuttle, sv, Shuttle, crate::ring3_concurrency::shuttle_run);
