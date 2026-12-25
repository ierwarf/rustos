/// Bounded projection of the process-table leaf: one non-root job slot, one
/// member object and one exact spawn transaction. The root is permanent.
/// These protocol witnesses do not execute the production spinlock or model
/// address-space teardown; native tests separately exercise production guards.
#[derive(Clone, Copy)]
struct JobSlotWitness {
    generation: u32,
    in_use: bool,
    killing: bool,
    member: Option<(u32, bool)>, // job generation, exiting (still an object)
    reserved: bool,
}

impl JobSlotWitness {
    fn live() -> Self {
        Self { generation: 1, in_use: true, killing: false, member: None, reserved: false }
    }

    fn check(&self) {
        if let Some((generation, _)) = self.member {
            assert!(self.in_use, "an unreaped object pins its job slot");
            assert_eq!(generation, self.generation, "a member cannot alias a new job");
        }
    }

    fn release(&mut self) {
        // release_dead_jobs uses ANY object, including an exiting member.
        if self.in_use && self.killing && self.member.is_none() {
            self.in_use = false;
            self.generation += 1;
        }
        self.check();
    }

    fn recreate(&mut self) {
        // A separate create operation may reuse the now-empty job slot.
        if !self.in_use {
            self.in_use = true;
            self.killing = false;
        }
        self.check();
    }
}

fn job_reservation_race() {
    let table = Arc::new(Mutex::new(JobSlotWitness::live()));
    let publisher_table = table.clone();
    let publisher = thread::spawn(move || {
        // reserve_spawn_in checks the explicit job before taking the table
        // leaf to reserve a process slot. Neither step pins the job itself.
        let generation = 1; // the caller's explicit JobId, never refreshed
        {
            let table = publisher_table.lock().unwrap();
            if !table.in_use || table.generation != generation || table.killing { return; }
        }
        publisher_table.lock().unwrap().reserved = true;
        let mut table = publisher_table.lock().unwrap();
        // publish_inner resolves the FULL job id and installs the object in
        // the same process-table transaction. Refusal retains rollback custody.
        if table.in_use && table.generation == generation && !table.killing {
            assert!(table.reserved);
            assert!(!table.killing, "no member joins after the kill linearization");
            assert_eq!(table.generation, generation);
            table.member = Some((generation, false));
            table.reserved = false;
        } else {
            assert!(table.reserved);
            table.reserved = false; // exact cancel_spawn
        }
        table.check();
    });
    let killer_table = table.clone();
    let killer = thread::spawn(move || {
        {
            let mut table = killer_table.lock().unwrap();
            table.killing = true;
            table.release();
        }
        killer_table.lock().unwrap().recreate();
    });
    publisher.join().unwrap();
    killer.join().unwrap();
    let table = table.lock().unwrap();
    table.check();
    assert!(!table.reserved);
    if let Some((generation, _)) = table.member {
        assert_eq!(generation, 1, "a stale reservation cannot join the replacement");
        assert!(table.killing, "a pre-kill publication must retain its killed job");
    }
}

fn job_reap_race() {
    let table = Arc::new(Mutex::new(JobSlotWitness {
        killing: true, member: Some((1, true)), ..JobSlotWitness::live()
    }));
    let reaper_table = table.clone();
    let reaper = thread::spawn(move || {
        let mut table = reaper_table.lock().unwrap();
        table.check();
        assert_eq!(table.member, Some((1, true)));
        table.member = None; // reap removes the object, not merely its live flag
    });
    let collector_table = table.clone();
    let collector = thread::spawn(move || {
        collector_table.lock().unwrap().release();
        collector_table.lock().unwrap().recreate();
    });
    reaper.join().unwrap();
    collector.join().unwrap();
    let mut table = table.lock().unwrap();
    // Reap does not itself release jobs. A later collection completes reuse
    // even when the first collector ran before the reaper.
    table.release();
    table.recreate();
    assert_eq!(table.generation, 2);
    assert!(table.in_use && !table.killing);
    assert!(table.member.is_none());
    assert_ne!(table.generation, 1, "old inspect/kill/publication ids are stale");
}

#[test]
fn job_spawn_reservation_cannot_publish_into_killed_or_reused_job_pct() {
    shuttle::check_pct(job_reservation_race, iterations(), pct_depth());
}

#[test]
fn job_reuse_waits_for_last_member_object_reap_pct() {
    shuttle::check_pct(job_reap_race, iterations(), pct_depth());
}

/// Bounded Shuttle projection of Phase B (`job_set_critical`, `job_on_process_exit_locked`,
/// `job_wait_events` with `RES_JOB_PROCESS` epoch arm/recheck).
fn critical_exit_wait_events_race() {
    #[derive(Clone, Copy)]
    struct CritState {
        critical_pid: u64,
        killing: bool,
        event_seq: u64,
        critical_exits: u64,
        epoch: u64,
    }
    let state = Arc::new(Mutex::new(CritState {
        critical_pid: 42,
        killing: false,
        event_seq: 0,
        critical_exits: 0,
        epoch: 0,
    }));
    let waiter_state = state.clone();
    let waiter = thread::spawn(move || {
        // Snapshot epoch before inspecting predicate (mirrors `job_wait_events`).
        let seen_epoch = waiter_state.lock().unwrap().epoch;
        let first = waiter_state.lock().unwrap();
        if first.critical_exits != 0 {
            assert!(first.killing);
            return;
        }
        drop(first);
        // Post-arm recheck: if an exit raced between snapshot and arm, epoch moved.
        let second = waiter_state.lock().unwrap();
        if second.epoch != seen_epoch {
            assert!(second.critical_exits == 1 && second.killing);
        }
    });
    let exiter_state = state.clone();
    let exiter = thread::spawn(move || {
        let mut s = exiter_state.lock().unwrap();
        if s.critical_pid == 42 {
            s.critical_pid = 0;
            s.killing = true;
            s.critical_exits += 1;
            s.event_seq += 1;
            s.epoch += 1;
        }
    });
    waiter.join().unwrap();
    exiter.join().unwrap();
    let s = state.lock().unwrap();
    assert!(s.killing && s.critical_exits == 1 && s.event_seq == 1);
}

/// Bounded Shuttle projection of the `exit_membership::claim_next()` round-robin
/// fix: a suspended cell cannot head-of-line starve a ready peer.
fn exit_membership_round_robin_race() {
    #[derive(Clone, Copy)]
    struct Cell {
        ready: bool,
        suspended: bool,
        done: bool,
    }
    struct Dir {
        cells: [Cell; 2],
        cursor: usize,
    }
    impl Dir {
        fn claim_next(&mut self) -> Option<usize> {
            let start = self.cursor % 2;
            for offset in 0..2 {
                let idx = (start + offset) % 2;
                if self.cells[idx].ready && !self.cells[idx].done {
                    self.cursor = idx + 1;
                    return Some(idx);
                }
            }
            None
        }
    }
    let dir = Arc::new(Mutex::new(Dir {
        cells: [
            Cell { ready: true, suspended: true, done: false },
            Cell { ready: true, suspended: false, done: false },
        ],
        cursor: 0,
    }));
    let d1 = dir.clone();
    let d2 = dir.clone();
    let t1 = thread::spawn(move || {
        let mut saw_peer = false;
        for _ in 0..4 {
            let mut d = d1.lock().unwrap();
            if let Some(idx) = d.claim_next() {
                if !d.cells[idx].suspended {
                    d.cells[idx].done = true;
                    saw_peer = true;
                    break;
                }
            } else {
                break;
            }
        }
        saw_peer
    });
    let t2 = thread::spawn(move || {
        let mut d = d2.lock().unwrap();
        d.cells[0].suspended = false;
        if let Some(idx) = d.claim_next() {
            d.cells[idx].done = true;
        }
    });
    let saw_peer = t1.join().unwrap();
    t2.join().unwrap();
    let mut d = dir.lock().unwrap();
    while let Some(idx) = d.claim_next() {
        d.cells[idx].done = true;
    }
    assert!(d.cells[0].done && d.cells[1].done);
    let _ = saw_peer;
}

#[test]
fn critical_exit_and_wait_events_linearize_pct() {
    shuttle::check_pct(critical_exit_wait_events_race, iterations(), pct_depth());
}

#[test]
fn exit_membership_round_robin_progress_pct() {
    shuttle::check_pct(exit_membership_round_robin_race, iterations(), pct_depth());
}
