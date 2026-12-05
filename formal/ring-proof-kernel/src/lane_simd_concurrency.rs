//! The mutex is an assumed exclusive execution/lifecycle custody and admission
//! transaction, not a model of CPU banks, owner words or pin admission. SIMD
//! register assembly, IRQ masking and descriptor publication are outside scope.
use crate::lane_simd::lv::simd_payload::{SlotSimdState, access_has_custody, set_register_ipc};
use loom::sync::{Arc, Mutex};
use loom::thread;

#[test]
fn simd_payload_cpu_handoff_and_terminal_rebind() {
    loom::model(|| {
        assert!(access_has_custody(true, false, false));
        assert!(access_has_custody(false, true, true));
        assert!(!access_has_custody(false, true, false));
        assert!(!access_has_custody(false, false, true));
        let image = Arc::new(SlotSimdState::new());
        image.initialize(0);
        // The admitted CPU holds this through its entire access. Lifecycle
        // revocation changes the identity before permitting the new task.
        let admission = Arc::new(Mutex::new(0_u64));
        let a = image.clone();
        let gate = admission.clone();
        let old_cpu = thread::spawn(move || {
            let task = gate.lock().unwrap();
            if *task == 0 {
                a.with(|image| set_register_ipc(image, 0, true));
                a.bound(0, |state| state.0 = 17);
                a.with(|image| set_register_ipc(image, 0, false));
            }
        });
        let a = image.clone();
        let gate = admission.clone();
        let new_cpu = thread::spawn(move || {
            let mut task = gate.lock().unwrap();
            a.with(|image| set_register_ipc(image, 0, true));
            a.replace(0, false); // exec retains the binding and clears the marker
            a.bound(0, |state| assert_eq!(state.0, 0));
            a.with(|image| set_register_ipc(image, 0, true));
            a.replace(0, true); // terminal release permits reuse
            a.initialize(1);
            a.with(|image| set_register_ipc(image, 1, true));
            a.with(|image| set_register_ipc(image, 1, false));
            *task = 1;
            a.bound(1, |state| { assert_eq!(state.0, 0); state.0 = 29; });
        });
        old_cpu.join().unwrap();
        new_cpu.join().unwrap();
        assert_eq!(*admission.lock().unwrap(), 1);
        image.bound(1, |state| assert_eq!(state.0, 29));
    });
}
