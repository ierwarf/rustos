// Models the composition of the existing SPSC doorbell fence pair and the
// scheduler's armed -> blocked handshake. It does not model the APIC, IPC
// reply custody, or device-provided cursor validation.
fn check_ring_level_wait(tx_space: bool) {
    loom::model(move || {
        const RUNNING: usize = 0;
        const ARMED: usize = 1;
        const BLOCKED: usize = 2;
        // Model an empty RX ring or a full TX ring at a wrapping cursor.
        let cursor = Arc::new(AtomicUsize::new(u32::MAX as usize));
        let aperture_arm = Arc::new(AtomicBool::new(false));
        let task = Arc::new(AtomicUsize::new(RUNNING));
        let waiter = {
            let (cursor, aperture_arm, task) = (cursor.clone(), aperture_arm.clone(), task.clone());
            thread::spawn(move || {
                task.store(ARMED, Ordering::Release);
                aperture_arm.store(true, Ordering::Release);
                fence(Ordering::SeqCst);
                let peer = cursor.load(Ordering::Acquire) as u32;
                let ready = if tx_space {
                    63_u32.wrapping_sub(peer) < 64
                } else {
                    matches!(peer.wrapping_sub(u32::MAX), 1..=64)
                };
                if ready {
                    task.store(RUNNING, Ordering::Release);
                } else {
                    let _ = task.compare_exchange(ARMED, BLOCKED, Ordering::AcqRel, Ordering::Acquire);
                }
            })
        };
        let irq = {
            let (cursor, aperture_arm, task) = (cursor.clone(), aperture_arm.clone(), task.clone());
            thread::spawn(move || {
                cursor.store(0, Ordering::Release);
                fence(Ordering::SeqCst);
                if aperture_arm.load(Ordering::Acquire) && aperture_arm.swap(false, Ordering::AcqRel) {
                    task.swap(RUNNING, Ordering::AcqRel);
                }
            })
        };
        waiter.join().unwrap();
        irq.join().unwrap();
        assert_ne!(task.load(Ordering::Acquire), BLOCKED);
    });
}

#[test]
fn endpoint_rx_cannot_sleep_past_a_ring_publication() {
    check_ring_level_wait(false);
}

#[test]
fn endpoint_tx_space_cannot_sleep_past_a_tail_publication() {
    check_ring_level_wait(true);
}

// A revocation is not a ring record. Its event sequence must be observable
// even if the notifier took its holder snapshot before enrolment.
#[test]
fn endpoint_rx_cannot_sleep_past_a_lease_event() {
    loom::model(|| {
        let claimed = Arc::new(AtomicBool::new(false));
        let event = Arc::new(AtomicBool::new(false));
        let waiter = {
            let (claimed, event) = (claimed.clone(), event.clone());
            thread::spawn(move || {
                claimed.store(true, Ordering::Release);
                fence(Ordering::SeqCst);
                event.load(Ordering::Acquire)
            })
        };
        let revoke = thread::spawn(move || {
            event.store(true, Ordering::Release);
            fence(Ordering::SeqCst);
            claimed.load(Ordering::Acquire)
        });
        assert!(waiter.join().unwrap() | revoke.join().unwrap());
    });
}
