//! Kani proofs for the Win32 per-thread stop/suspend/wake protocol.

use crate::lane_win32_stop::kv::win32_stop_protocol::{
    MAXIMUM_SUSPEND_COUNT, StopPhase, SuspendError, ThreadStopWord, WakeSuspensionDecision,
};

#[kani::proof]
#[kani::unwind(6)]
fn suspend_resume_preserves_bounds_and_phase_invariants() {
    let start_suspended: bool = kani::any();
    let word = if start_suspended {
        ThreadStopWord::new_suspended()
    } else {
        ThreadStopWord::new_running()
    };

    let steps: usize = kani::any();
    kani::assume(steps <= 4);
    for _ in 0..steps {
        let op: u8 = kani::any();
        match op % 4 {
            0 => {
                let prev = word.count();
                match word.suspend() {
                    Ok(out) => {
                        assert_eq!(out.previous_count, prev);
                        assert_eq!(out.new_count, prev + 1);
                        assert!(word.count() <= MAXIMUM_SUSPEND_COUNT);
                        assert_ne!(word.phase(), StopPhase::Active);
                    }
                    Err(SuspendError::CountExceeded) => assert_eq!(prev, MAXIMUM_SUSPEND_COUNT),
                    Err(SuspendError::Retired) => assert!(word.is_retired()),
                }
            }
            1 => {
                let prev = word.count();
                match word.resume() {
                    Ok(out) => {
                        assert_eq!(out.previous_count, prev);
                        if prev == 0 {
                            assert_eq!(out.new_count, 0);
                            assert!(!out.clear_suspended_gate);
                        } else {
                            assert_eq!(out.new_count, prev - 1);
                            if out.new_count == 0 {
                                assert_eq!(word.phase(), StopPhase::Active);
                                assert!(word.is_started());
                                assert!(!word.has_pending_wake());
                            }
                        }
                    }
                    Err(SuspendError::Retired) => assert!(word.is_retired()),
                    Err(SuspendError::CountExceeded) => unreachable!(),
                }
            }
            2 => {
                let marked = word.try_mark_stopped();
                if marked {
                    assert!(word.is_stopped());
                }
            }
            _ => {
                word.mark_retired();
                assert!(word.is_retired());
                assert!(!word.has_pending_wake());
            }
        }
    }

    kani::cover!(!start_suspended && word.count() > 0 && word.is_stopped());
    kani::cover!(start_suspended && word.is_started() && word.count() == 0);
    kani::cover!(word.is_retired());
}

/// The 128th suspension is refused and leaves the count at the maximum. The
/// loop runs `MAXIMUM_SUSPEND_COUNT` times, so the unwind bound is one past it.
#[kani::proof]
#[kani::unwind(130)]
fn suspend_count_saturates_at_the_maximum() {
    let word = ThreadStopWord::new_running();
    for _ in 0..MAXIMUM_SUSPEND_COUNT {
        assert!(word.suspend().is_ok());
    }
    assert_eq!(word.count(), MAXIMUM_SUSPEND_COUNT);
    assert!(matches!(word.suspend(), Err(SuspendError::CountExceeded)));
    assert_eq!(word.count(), MAXIMUM_SUSPEND_COUNT);
    kani::cover!(word.count() == MAXIMUM_SUSPEND_COUNT);
}

#[kani::proof]
#[kani::unwind(4)]
fn defer_wake_and_resume_linearize_cleanly() {
    let word = ThreadStopWord::new_running();
    let s1 = word.suspend().unwrap();
    assert!(s1.first_stop);
    let s2 = word.suspend().unwrap();
    assert!(!s2.first_stop);
    assert_eq!(word.count(), 2);

    assert_eq!(
        word.defer_wake_if_suspended(),
        WakeSuspensionDecision::DeferredWhileSuspended
    );
    assert!(word.has_pending_wake());

    let r1 = word.resume().unwrap();
    assert_eq!(r1.previous_count, 2);
    assert!(!r1.clear_suspended_gate);
    assert!(!r1.wake_deferred);

    let r2 = word.resume().unwrap();
    assert_eq!(r2.previous_count, 1);
    assert!(r2.clear_suspended_gate);
    assert!(r2.wake_deferred);
    assert_eq!(word.count(), 0);
    assert!(!word.has_pending_wake());
    assert_eq!(word.defer_wake_if_suspended(), WakeSuspensionDecision::EnqueueNow);

    kani::cover!(r2.wake_deferred);
}
