#[cfg(test)]
mod lane_resident_audit {
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::sync::Arc;
    pub mod return_architecture { pub type ArchitectureState = usize; }
    pub mod stack_resources {
        pub struct StackPin(pub usize);
        impl StackPin {
            pub fn into_raw(self) -> usize { self.0 }
            pub fn from_raw(raw: usize) -> Self { Self(raw) }
        }
    }
    pub struct ExecutionPermit(pub usize);
    impl ExecutionPermit {
        pub fn park(self) -> usize { let raw = self.0; core::mem::forget(self); raw }
        pub fn take(raw: usize) -> Option<Self> { (raw != 0).then_some(Self(raw)) }
    }
    impl Drop for ExecutionPermit {
        fn drop(&mut self) { TABLE.table().drops.fetch_add(1, Ordering::Relaxed); }
    }
    pub mod runqueue {
        pub(crate) use super::resident_audit_owner::RunOwnerState;
        pub fn owner_sequenced(slot: usize) -> super::resident_audit_owner::RunOwnerSnapshot { super::resident_audit_owner::owner_sequenced(slot) }
    }
    pub struct Task { pub resident: Box<resident_audit_cell::Cell>, pub owner: resident_audit_owner::RunOwnerWord, pub drops: AtomicUsize }
    static TABLE: crate::ProofTable<Task> = crate::ProofTable::new();
    pub mod task_table {
        use super::*;
        pub fn get(slot: usize) -> &'static Task { assert_eq!(slot, 0); TABLE.table() }
        pub fn allocated_slots() -> core::ops::Range<usize> { 0..1 }
        pub fn try_get(slot: usize) -> Option<&'static Task> { (slot == 0).then(|| TABLE.table()) }
    }
    include!(concat!(env!("OUT_DIR"), "/mods_loom_lane_resident_audit.rs"));

    #[test]
    fn resident_park_then_take_preserves_payload() {
        let _guard = TABLE.exclusive();
        loom::model(|| {
            TABLE.install(Task { resident: Box::new(resident_audit_cell::Cell::new()), owner: resident_audit_owner::RunOwnerWord::from_snapshot(resident_audit_owner::RunOwnerSnapshot::new(runqueue::RunOwnerState::Blocked, None, 1)), drops: AtomicUsize::new(0) });
            assert!(resident_audit_cell::park(0, 1, resident_audit_cell::Loans { pin: stack_resources::StackPin(11), permit: ExecutionPermit(12), saved_rsp: 13, arch: 14, cpu: 15 }));
            let loans = resident_audit_cell::take(0, 1).unwrap();
            assert_eq!((loans.pin.0, loans.permit.0, loans.saved_rsp, loans.arch, loans.cpu), (11, 12, 13, 14, 15));
            assert!(resident_audit_cell::take(0, 1).is_none());
            drop(loans);
            assert_eq!(TABLE.table().drops.load(Ordering::Relaxed), 1);
        });
    }

    #[test]
    fn resident_completed_park_take_races_eviction() {
        let _guard = TABLE.exclusive();
        loom::model(|| {
            TABLE.install(Task { resident: Box::new(resident_audit_cell::Cell::new()), owner: resident_audit_owner::RunOwnerWord::from_snapshot(resident_audit_owner::RunOwnerSnapshot::new(runqueue::RunOwnerState::Blocked, None, 1)), drops: AtomicUsize::new(0) });
            let loans = resident_audit_cell::Loans { pin: stack_resources::StackPin(11), permit: ExecutionPermit(12), saved_rsp: 13, arch: 14, cpu: 15 };
            assert!(resident_audit_cell::park(0, 1, loans));
            let got = Arc::new(AtomicUsize::new(0));
            let count = got.clone();
            let taker = loom::thread::spawn(move || {
                // Keep the completed-park custody until after the eviction hook.
                let owner = resident_audit_owner::owner(0);
                let loans = (owner.state == runqueue::RunOwnerState::Blocked).then(|| resident_audit_owner::transition(0, owner, resident_audit_owner::OwnerEvent::LaneClaim, Some(0))).and_then(Result::ok).map(|t| { t.into_duty().discharge(resident_audit_owner::DutyKind::ResidentTake); resident_audit_cell::take(0, 1).expect("lane owns published loans") });
                if let Some(ref x) = loans {
                    assert_eq!((x.pin.0, x.permit.0, x.saved_rsp, x.arch, x.cpu), (11, 12, 13, 14, 15));
                    count.fetch_add(1, Ordering::Relaxed);
                }
                loans
            });
            let evictor = loom::thread::spawn(|| {
                let owner = resident_audit_owner::owner(0);
                if owner.state == runqueue::RunOwnerState::Blocked {
                    if let Ok(t) = resident_audit_owner::transition(0, owner, resident_audit_owner::OwnerEvent::WakeLocal, Some(0)) { t.into_duty().discharge(resident_audit_owner::DutyKind::RunQueue); }
                }
            });
            let held = taker.join().unwrap();
            evictor.join().unwrap();
            assert!(!resident_audit_cell::occupied(0));
            assert!(got.load(Ordering::Relaxed) <= 1);
            assert_eq!(TABLE.table().drops.load(Ordering::Relaxed), usize::from(held.is_none()));
            drop(held);
            assert_eq!(TABLE.table().drops.load(Ordering::Relaxed), 1);
        });
    }
}

#[cfg(test)]
mod lane_resident_shuttle {
    use shuttle::sync::atomic::{AtomicUsize, Ordering};
    use shuttle::sync::Arc;
    pub mod return_architecture { pub type ArchitectureState = usize; }
    pub mod stack_resources {
        pub struct StackPin(pub usize);
        impl StackPin {
            pub fn into_raw(self) -> usize { self.0 }
            pub fn from_raw(raw: usize) -> Self { Self(raw) }
        }
    }
    pub struct ExecutionPermit(pub usize);
    impl ExecutionPermit {
        pub fn park(self) -> usize { let raw = self.0; core::mem::forget(self); raw }
        pub fn take(raw: usize) -> Option<Self> { (raw != 0).then_some(Self(raw)) }
    }
    impl Drop for ExecutionPermit {
        fn drop(&mut self) { TABLE.table().drops.fetch_add(1, Ordering::Relaxed); }
    }
    pub mod runqueue {
        pub(crate) use super::resident_shuttle_owner::RunOwnerState;
        pub fn owner_sequenced(slot: usize) -> super::resident_shuttle_owner::RunOwnerSnapshot { super::resident_shuttle_owner::owner_sequenced(slot) }
    }
    pub struct Task { pub resident: Box<resident_shuttle_cell::Cell>, pub owner: resident_shuttle_owner::RunOwnerWord, pub drops: AtomicUsize }
    static TABLE: crate::ProofTable<Task> = crate::ProofTable::new();
    pub mod task_table {
        use super::*;
        pub fn get(slot: usize) -> &'static Task { assert_eq!(slot, 0); TABLE.table() }
        pub fn allocated_slots() -> core::ops::Range<usize> { 0..1 }
        pub fn try_get(slot: usize) -> Option<&'static Task> { (slot == 0).then(|| TABLE.table()) }
    }
    include!(concat!(env!("OUT_DIR"), "/mods_shuttle_lane_resident_shuttle.rs"));

    #[test]
    fn resident_shuttle_completed_park_take_races_eviction() {
        let _guard = TABLE.exclusive();
        shuttle::check_random(|| {
            TABLE.install(Task { resident: Box::new(resident_shuttle_cell::Cell::new()), owner: resident_shuttle_owner::RunOwnerWord::from_snapshot(resident_shuttle_owner::RunOwnerSnapshot::new(runqueue::RunOwnerState::Blocked, None, 1)), drops: AtomicUsize::new(0) });
            let loans = resident_shuttle_cell::Loans { pin: stack_resources::StackPin(11), permit: ExecutionPermit(12), saved_rsp: 13, arch: 14, cpu: 15 };
            assert!(resident_shuttle_cell::park(0, 1, loans));
            let got = Arc::new(AtomicUsize::new(0));
            let count = got.clone();
            let taker = shuttle::thread::spawn(move || {
                // Keep the completed-park custody until after the eviction hook.
                let owner = resident_shuttle_owner::owner(0);
                let loans = (owner.state == runqueue::RunOwnerState::Blocked).then(|| resident_shuttle_owner::transition(0, owner, resident_shuttle_owner::OwnerEvent::LaneClaim, Some(0))).and_then(Result::ok).map(|t| { t.into_duty().discharge(resident_shuttle_owner::DutyKind::ResidentTake); resident_shuttle_cell::take(0, 1).expect("lane owns published loans") });
                if let Some(ref x) = loans {
                    assert_eq!((x.pin.0, x.permit.0, x.saved_rsp, x.arch, x.cpu), (11, 12, 13, 14, 15));
                    count.fetch_add(1, Ordering::Relaxed);
                }
                loans
            });
            let evictor = shuttle::thread::spawn(|| {
                let owner = resident_shuttle_owner::owner(0);
                if owner.state == runqueue::RunOwnerState::Blocked {
                    if let Ok(t) = resident_shuttle_owner::transition(0, owner, resident_shuttle_owner::OwnerEvent::WakeLocal, Some(0)) { t.into_duty().discharge(resident_shuttle_owner::DutyKind::RunQueue); }
                }
            });
            let held = taker.join().unwrap();
            evictor.join().unwrap();
            assert!(!resident_shuttle_cell::occupied(0));
            assert!(got.load(Ordering::Relaxed) <= 1);
            assert_eq!(TABLE.table().drops.load(Ordering::Relaxed), usize::from(held.is_none()));
            drop(held);
            assert_eq!(TABLE.table().drops.load(Ordering::Relaxed), 1);
        }, 1000);
    }
    #[test]
    fn resident_publication_races_wake() {
        let _guard = TABLE.exclusive();
        shuttle::check_random(|| {
            TABLE.install(Task { resident: Box::new(resident_shuttle_cell::Cell::new()), owner: resident_shuttle_owner::RunOwnerWord::from_snapshot(resident_shuttle_owner::RunOwnerSnapshot::new(runqueue::RunOwnerState::Blocked, None, 1)), drops: AtomicUsize::new(0) });
            let parker = shuttle::thread::spawn(|| {
                resident_shuttle_cell::park(0, 1, resident_shuttle_cell::Loans { pin: stack_resources::StackPin(11), permit: ExecutionPermit(12), saved_rsp: 13, arch: 14, cpu: 15 })
            });
            let waker = shuttle::thread::spawn(|| {
                let owner = resident_shuttle_owner::owner(0);
                let t = resident_shuttle_owner::transition(0, owner, resident_shuttle_owner::OwnerEvent::WakeLocal, Some(0)).unwrap();
                t.into_duty().discharge(resident_shuttle_owner::DutyKind::RunQueue);
            });
            parker.join().unwrap();
            waker.join().unwrap();
            assert!(!resident_shuttle_cell::occupied(0), "resident survives revoked owner");
            assert_eq!(TABLE.table().drops.load(Ordering::Relaxed), 1);
        }, 1000);
    }

}
