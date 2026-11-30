//! Boot-volume readiness for uiserver's own file reads.
//!
//! - **Owner:** each consumer thread owns its `Watch` (one enrolled latch
//!   endpoint); vfsd owns the verdict.
//! - **Boundary:** a wake is never the verdict. `read_when_ready` reads only
//!   after vfsd's snapshot says the boot volume is mounted at `/` for the
//!   current provider generation, and re-reads the snapshot after a failed read
//!   to learn whether the volume was replaced under it.
//! - **Lifecycle:** wait for ready -> one read -> done, or (read failed and the
//!   epoch moved) wait for the next ready epoch and read again. A read that
//!   fails on an unchanged ready epoch is authoritative: the file is not there.
//! - **Failure:** the caller's deadline bounds the wait; a refused enrolment is
//!   reported, never retried on a timer.
//! - **Forbidden:** sleeping between reads of a file to find out whether the
//!   volume has appeared.

use std::time::Duration;

use rustos_svc_runtime::mount_ready::{Endpoint, Source, WaitError, Watch};

/// What one read of a boot-volume file concluded.
pub(crate) enum Attempt<T> {
    Done(T),
    /// The bytes were read and are wrong; no re-read can help.
    Terminal(String),
    /// The read failed. Only a volume replacement can change the answer.
    Unreadable(String),
}

/// Why `read_when_ready` ended without a value.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ReadFailure {
    /// The volume never became ready in time, or readiness was unavailable.
    Wait(String),
    /// The read failed on a ready volume whose epoch did not move.
    Unreadable(String),
    /// The bytes were read and are wrong.
    Terminal(String),
}

impl ReadFailure {
    pub(crate) fn message(&self) -> &str {
        match self {
            ReadFailure::Wait(m) | ReadFailure::Unreadable(m) | ReadFailure::Terminal(m) => m,
        }
    }
}

/// A watch on the production source, or the errno that refused it.
pub(crate) fn open() -> Result<Watch<Endpoint>, i32> {
    Endpoint::new().map(Watch::new)
}

fn wait_message(error: WaitError) -> String {
    match error {
        WaitError::Deadline => "boot volume was not ready before the deadline".to_string(),
        WaitError::Errno(errno) => {
            format!("boot-volume readiness unavailable errno={errno}")
        }
    }
}

/// Read once the boot volume is ready, within `budget` of now.
pub(crate) fn read_when_ready<S: Source, T>(
    watch: &mut Watch<S>,
    budget: Duration,
    mut attempt: impl FnMut() -> Attempt<T>,
) -> Result<T, ReadFailure> {
    let deadline_ns = watch.now_ns().saturating_add(budget.as_nanos() as u64);
    loop {
        let seen = watch.wait_root_ready(deadline_ns).map_err(|error| ReadFailure::Wait(wait_message(error)))?;
        match attempt() {
            Attempt::Done(value) => return Ok(value),
            Attempt::Terminal(message) => return Err(ReadFailure::Terminal(message)),
            Attempt::Unreadable(message) => match watch.snapshot() {
                Ok(after) if after.epoch != seen.epoch && watch.now_ns() < deadline_ns => {
                    // The volume was replaced while the read was in flight.
                }
                _ => return Err(ReadFailure::Unreadable(message)),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_svc_runtime::mount_ready::Snapshot;
    use std::collections::VecDeque;

    // `Snapshot` has a private `flags`; build ready/not-ready through its
    // public constructor with the ABI bit values.
    const ROOT: u64 = rustos_user_abi::syscall::VFS_MOUNT_READY_ROOT;

    struct Fake {
        script: VecDeque<Snapshot>,
        now: u64,
    }

    impl Fake {
        fn new(script: &[Snapshot]) -> Self {
            Self { script: script.iter().copied().collect(), now: 0 }
        }
    }

    impl Source for Fake {
        fn enrol(&mut self) -> Result<Snapshot, i32> {
            Ok(if self.script.len() > 1 { self.script.pop_front().unwrap() } else { *self.script.front().unwrap() })
        }
        fn park(&mut self, timeout_ms: u64) {
            self.now += timeout_ms * 1_000_000;
        }
        fn now_ns(&self) -> u64 {
            self.now
        }
    }

    fn ready(epoch: u64) -> Snapshot {
        Snapshot::new(epoch, ROOT, epoch)
    }

    fn not_ready(epoch: u64) -> Snapshot {
        Snapshot::new(epoch, 0, epoch)
    }

    #[test]
    fn nothing_is_read_until_the_volume_is_ready() {
        let mut watch = Watch::new(Fake::new(&[not_ready(1), not_ready(1), ready(2)]));
        let mut reads = 0;
        let result = read_when_ready(&mut watch, Duration::from_secs(60), || {
            reads += 1;
            Attempt::Done(reads)
        });
        assert_eq!(result, Ok(1), "exactly one read, after the ready epoch");
    }

    #[test]
    fn a_read_that_fails_on_an_unchanged_epoch_is_final() {
        let mut watch = Watch::new(Fake::new(&[ready(2)]));
        let mut reads = 0;
        let result: Result<(), ReadFailure> = read_when_ready(&mut watch, Duration::from_secs(60), || {
            reads += 1;
            Attempt::Unreadable("missing".into())
        });
        assert_eq!(result, Err(ReadFailure::Unreadable("missing".to_string())));
        assert_eq!(reads, 1, "no timer retries against a ready volume");
    }

    #[test]
    fn a_replacement_during_the_read_earns_exactly_one_fresh_read() {
        // ready(2) at the wait, ready(3) when re-checked after the failure, then
        // steady: the second read runs against the new epoch.
        let mut watch = Watch::new(Fake::new(&[ready(2), ready(3)]));
        let mut reads = 0;
        let result = read_when_ready(&mut watch, Duration::from_secs(60), || {
            reads += 1;
            if reads == 1 { Attempt::Unreadable("old mount".into()) } else { Attempt::Done(reads) }
        });
        assert_eq!(result, Ok(2));
    }

    #[test]
    fn a_volume_that_never_becomes_ready_ends_at_the_deadline() {
        let mut watch = Watch::new(Fake::new(&[not_ready(1)]));
        let result: Result<(), ReadFailure> =
            read_when_ready(&mut watch, Duration::from_secs(12), || panic!("must not read"));
        assert!(matches!(result, Err(ReadFailure::Wait(m)) if m.contains("before the deadline")));
    }

    #[test]
    fn terminal_content_errors_are_not_retried() {
        let mut watch = Watch::new(Fake::new(&[ready(2), ready(3)]));
        let result: Result<(), ReadFailure> =
            read_when_ready(&mut watch, Duration::from_secs(60), || Attempt::Terminal("bad font".into()));
        assert_eq!(result, Err(ReadFailure::Terminal("bad font".to_string())));
    }
}
