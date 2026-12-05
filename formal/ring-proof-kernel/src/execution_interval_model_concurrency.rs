mod execution_interval_model {
    use super::*;
    use transition::{ConsumedInterval, ExecutionInterval, IntervalCell};

    // The real pin's Context/Domain locks and reclamation are an external
    // boundary here. This fixture models a single admitted, non-Copy lease.
    struct State { closed: bool, leases: usize, charges: usize, reply: u64 }
    struct Lease { state: Arc<Mutex<State>>, payload: Arc<Payload>, reply: u64 }
    impl Lease {
        fn relabel(mut self, reply: u64) -> Self { self.reply = reply; self }
        fn charge(self, elapsed: u64) {
            assert_eq!(elapsed, 4500);
            self.payload.check();
            let mut s = self.state.lock().unwrap();
            assert_eq!(s.leases, 1);
            s.charges += 1;
            s.reply = self.reply;
        }
    }
    impl Drop for Lease {
        fn drop(&mut self) { self.state.lock().unwrap().leases -= 1; }
    }
    fn case() {
        let state = Arc::new(Mutex::new(State { closed: false, leases: 1, charges: 0, reply: 0 }));
        let payload = Arc::new(Payload::new());
        let worker = {
            let state = state.clone(); let payload = payload.clone();
            thread::spawn(move || {
                let pin = Lease { state, payload, reply: 0xaaa };
                let mut cell = IntervalCell { active: None, settled: None, current_borrowed: false };
                let mut incoming = Some(ExecutionInterval { slot: 60, task_id: 22, running_generation: 1,
                    start_ticks: 1, start_local_ns: 100, charge_from_ticks: 1,
                    charge_from_local_ns: 100, funding: Some(pin) });
                cell.install(&mut incoming);
                assert!(incoming.is_none());
                assert_eq!(cell.forward((60,22), (62,23,2), 2, Some(200), |_,_| panic!("clock"), |p| p.relabel(0xbbb)), 100);
                let ConsumedInterval::Active(interval) = cell.consume(62,23) else { panic!("lost lease") };
                assert_eq!(interval.charge_elapsed_ns(3, Some(4600), |_,_| panic!("clock")), 4500);
                let elapsed = interval.charge_elapsed_ns(3, Some(4600), |_,_| panic!("clock"));
                interval.funding.unwrap().charge(elapsed);
                assert!(matches!(cell.consume(62,23), ConsumedInterval::AlreadySettled));
                assert!(matches!(cell.consume(60,22), ConsumedInterval::Absent));
            })
        };
        let retire = {
            let state = state.clone(); let payload = payload.clone();
            thread::spawn(move || {
                let mut s = state.lock().unwrap();
                s.closed = true;
                if s.leases == 0 { payload.reclaim(); }
                else { assert_eq!(s.leases, 1); }
            })
        };
        worker.join().unwrap(); retire.join().unwrap();
        let s = state.lock().unwrap();
        assert!(s.closed); assert_eq!(s.leases, 0); assert_eq!(s.charges, 1); assert_eq!(s.reply, 0xbbb);
    }
    #[test]
    fn execution_interval_forward_retirement_settlement() { run(case); }

    #[test]
    fn execution_interval_rejects_foreign_and_borrowed_transitions() {
        {
            let mut cell = IntervalCell { active: None, settled: None, current_borrowed: false };
            let mut incoming = Some(ExecutionInterval::<()> { slot: 1, task_id: 2, running_generation: 3,
                start_ticks: 1, start_local_ns: 10, charge_from_ticks: 1, charge_from_local_ns: 10, funding: None });
            cell.install(&mut incoming);
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cell.consume(1, 9))).is_err());
            cell.current_borrowed = true;
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
                cell.forward((1,2), (3,4,5), 2, Some(20), |_,_| 0, |p| p))).is_err());
            cell.current_borrowed = false;
            assert!(matches!(cell.consume(1,2), ConsumedInterval::Active(_)));
        }
    }
}
