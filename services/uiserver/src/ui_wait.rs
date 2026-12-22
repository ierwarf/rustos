//! Main-loop wait ownership. All producers publish work before a coalescing
//! notification; neither a software kick nor a display IRQ completes a frame.
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Instant;

use crate::ui_wake::UiWakeEpoch;

#[cfg(rustos_ui_soft_wake)]
mod soft {
    use std::io;
    use std::time::Duration;

    use rustos_user_abi::syscall::{
        DISPLAY_UI_NOTIFY_KICK, DISPLAY_UI_NOTIFY_WAIT, DISPLAY_UI_WAIT_MAX_NANOS,
        SYS_RUSTOS_DISPLAY_UI_NOTIFY,
    };

    pub(super) fn kick() -> Result<(), i32> {
        notify(DISPLAY_UI_NOTIFY_KICK, 0, 0).and_then(|result| {
            if result == 0 {
                Ok(())
            } else {
                Err(libc::EPROTO)
            }
        })
    }

    pub(super) fn wait(observed: u64, timeout: Duration) -> Result<u64, i32> {
        let ns = timeout
            .as_nanos()
            .min(u128::from(DISPLAY_UI_WAIT_MAX_NANOS)) as u64;
        let epoch = notify(DISPLAY_UI_NOTIFY_WAIT, observed, ns)?;
        if epoch == 0 || epoch == observed {
            Err(libc::EPROTO)
        } else {
            Ok(epoch)
        }
    }

    fn notify(op: u64, observed: u64, timeout_ns: u64) -> Result<u64, i32> {
        // SAFETY: native syscall arguments are scalars and it does not read
        // or write caller memory. WAIT is bounded; KICK never blocks.
        let result = unsafe {
            libc::syscall(
                SYS_RUSTOS_DISPLAY_UI_NOTIFY as libc::c_long,
                op,
                observed,
                timeout_ns,
            )
        };
        if result < 0 {
            Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO))
        } else {
            Ok(result as u64)
        }
    }
}

#[derive(Clone)]
pub(crate) struct UiWakeSender {
    generation: Arc<UiWakeEpoch>,
    thread: thread::Thread,
    #[cfg(rustos_ui_soft_wake)]
    soft_arm: Option<Arc<crate::ui_wake::UiEventArm>>,
}

impl UiWakeSender {
    fn current() -> Self {
        Self {
            generation: Arc::new(UiWakeEpoch::new()),
            thread: thread::current(),
            #[cfg(rustos_ui_soft_wake)]
            soft_arm: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> (Self, Arc<UiWakeEpoch>) {
        let sender = Self::current();
        let generation = Arc::clone(&sender.generation);
        (sender, generation)
    }

    pub(crate) fn signal(&self) {
        #[cfg(rustos_ui_soft_wake)]
        if let Some(arm) = &self.soft_arm {
            self.generation.signal(|| {
                if arm.should_signal() {
                    match soft::kick() {
                        Ok(()) => {
                            use core::sync::atomic::{AtomicBool, Ordering};
                            static LOGGED_KICK: AtomicBool = AtomicBool::new(false);
                            // ORDERING: diagnostic gating only.
                            if !LOGGED_KICK.load(Ordering::Relaxed)
                                && !LOGGED_KICK.swap(true, Ordering::Relaxed)
                            {
                                crate::sys::debug_line("uiserver: composed software kick accepted");
                            }
                        }
                        Err(errno) => {
                            use core::sync::atomic::{AtomicBool, Ordering};
                            static LOGGED_KICK_ERR: AtomicBool = AtomicBool::new(false);
                            // ORDERING: diagnostic gating only.
                            if !LOGGED_KICK_ERR.load(Ordering::Relaxed)
                                && !LOGGED_KICK_ERR.swap(true, Ordering::Relaxed)
                            {
                                crate::sys::debug_line(&format!(
                                    "uiserver: composed software kick failed errno={errno}"
                                ));
                            }
                        }
                    }
                }
            });
            return;
        }
        self.generation.signal(|| self.thread.unpark());
    }
}

/// Some workers can start before the owner publishes its sender. Any work
/// they already published is observed by the first nonblocking receive.
static MAIN_LOOP_WAKER: OnceLock<UiWakeSender> = OnceLock::new();

pub(crate) fn publish_main_loop_waker(sender: UiWakeSender) {
    let _ = MAIN_LOOP_WAKER.set(sender);
}

pub(crate) fn wake_main_loop() {
    if let Some(sender) = MAIN_LOOP_WAKER.get() {
        sender.signal();
    }
}

pub(crate) struct UiWait {
    sender: UiWakeSender,
    observed_generation: u64,
    #[cfg(rustos_ui_soft_wake)]
    observed_hint_epoch: u64,
    #[cfg(rustos_ui_soft_wake)]
    hint_logged: bool,
}

impl UiWait {
    pub(crate) fn new() -> Self {
        Self {
            sender: UiWakeSender::current(),
            observed_generation: 0,
            #[cfg(rustos_ui_soft_wake)]
            observed_hint_epoch: 0,
            #[cfg(rustos_ui_soft_wake)]
            hint_logged: false,
        }
    }

    /// Select before cloning any senders. The only fresh kernel observation
    /// is this boot probe; every later wait uses the last returned hint.
    #[cfg(rustos_ui_soft_wake)]
    pub(crate) fn composed() -> Result<Self, i32> {
        let mut owner = Self::new();
        owner.observed_hint_epoch = soft::wait(0, std::time::Duration::ZERO)?;
        owner.sender.soft_arm = Some(Arc::new(crate::ui_wake::UiEventArm::new()));
        Ok(owner)
    }

    pub(crate) fn sender(&self) -> UiWakeSender {
        self.sender.clone()
    }

    pub(crate) fn wait_until(
        &mut self,
        deadline: Instant,
        mut trace: impl FnMut(UiWaitPhase),
    ) -> Result<(), i32> {
        let epoch = &self.sender.generation;
        trace(UiWaitPhase::CheckGeneration);
        if epoch.changed(&mut self.observed_generation) {
            return Ok(());
        }
        trace(UiWaitPhase::ComputeDeadline);
        if deadline <= Instant::now() {
            return Ok(());
        }
        #[cfg(rustos_ui_soft_wake)]
        if let Some(arm) = &self.sender.soft_arm {
            arm.arm();
            trace(UiWaitPhase::RecheckGeneration);
            if epoch.changed(&mut self.observed_generation) {
                arm.disarm();
                return Ok(());
            }
            trace(UiWaitPhase::Park);
            let remaining = deadline.saturating_duration_since(Instant::now());
            let result = if remaining.is_zero() {
                Ok(None)
            } else {
                // This is the prior observed kernel epoch, never a new
                // snapshot after the userspace recheck. A KICK that raced
                // into this interval therefore makes WAIT return immediately.
                soft::wait(self.observed_hint_epoch, remaining).map(Some)
            };
            arm.disarm();
            trace(UiWaitPhase::Returned);
            return match result {
                Ok(Some(epoch)) => {
                    self.observed_hint_epoch = epoch;
                    if !self.hint_logged {
                        self.hint_logged = true;
                        crate::sys::debug_line("uiserver: composed shared hint observed");
                    }
                    Ok(())
                }
                Ok(None) | Err(libc::ETIMEDOUT | libc::EINTR) => Ok(()),
                Err(errno) => Err(errno),
            };
        }
        trace(UiWaitPhase::RecheckGeneration);
        if epoch.changed(&mut self.observed_generation) {
            return Ok(());
        }
        // The std park token closes the gap between the final check and park.
        trace(UiWaitPhase::Park);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            thread::park_timeout(remaining);
        }
        trace(UiWaitPhase::Returned);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UiWaitPhase {
    CheckGeneration,
    ComputeDeadline,
    RecheckGeneration,
    Park,
    Returned,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn prequeued_wake_never_commits_a_timeout_sleep() {
        let mut waiter = UiWait::new();
        waiter.sender().signal();
        waiter
            .wait_until(Instant::now() + Duration::from_secs(1), |phase| {
                assert_ne!(phase, UiWaitPhase::Park);
            })
            .unwrap();
    }

    #[test]
    fn signal_after_final_recheck_supplies_the_real_park_token() {
        let mut waiter = UiWait::new();
        let sender = waiter.sender();
        let start = Instant::now();
        let mut at_park = false;
        waiter
            .wait_until(start + Duration::from_secs(1), |phase| {
                if phase == UiWaitPhase::Park {
                    at_park = true;
                    sender.signal();
                }
            })
            .unwrap();
        assert!(at_park);
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(sender.generation.snapshot(), 1);
    }

    #[test]
    fn coalesced_notification_tokens_still_advance_readiness_generation() {
        let (wake, generation) = UiWakeSender::for_test();
        wake.signal();
        wake.signal();
        assert_eq!(generation.snapshot(), 2);
    }
}
