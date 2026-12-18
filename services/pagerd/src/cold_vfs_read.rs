//! Endpoint cache recovery for the pager's read-only, identity-bound cold
//! VFS call. The caller prepares the complete request once; this code may
//! repeat that same request only if the named service has a different handle.

const EAGAIN: i32 = 11;
const EIO: i32 = 5;
const ETIMEDOUT: i32 = 110;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallError {
    /// The IPC syscall failed, before the caller had a validated reply.
    Transport(i32),
    /// Local validation, clock, or reply framing. Never rebind for this.
    Protocol(i32),
}

impl CallError {
    pub const fn errno(self) -> i32 {
        match self {
            Self::Transport(errno) | Self::Protocol(errno) => errno,
        }
    }

    const fn may_name_stale_grant(self) -> bool {
        // ESRCH, EACCES, EINVAL, EPIPE, ESTALE. In particular, the kernel
        // returns EACCES if the old handle no longer grants service access.
        // This is only a hint: a fresh, different publication proves replacement.
        matches!(self, Self::Transport(3 | 13 | 22 | 32 | 116))
    }
}

fn lookup_endpoint(lookup: &mut impl FnMut() -> i64) -> Result<u64, i32> {
    match lookup() {
        endpoint if endpoint > 0 => Ok(endpoint as u64),
        // No current endpoint, or publication was revoked during lookup.
        0 | -2 | -3 | -11 | -19 | -32 | -38 | -116 => Err(EAGAIN),
        errno => Err(i32::try_from(errno.unsigned_abs()).unwrap_or(EIO)),
    }
}

fn check_end(deadline_ns: u64, now_ns: &mut impl FnMut() -> Result<u64, i32>) -> Result<(), i32> {
    if now_ns()? >= deadline_ns {
        return Err(ETIMEDOUT);
    }
    Ok(())
}

/// Send the already-prepared cold read. If an endpoint was lost, resolve the
/// named service once and replay only on a different nonzero handle. A normal
/// provider error is encoded in its reply and must not reach this recovery path.
pub fn call_cold_vfs(
    cached_endpoint: &mut u64,
    deadline_ns: u64,
    mut lookup: impl FnMut() -> i64,
    mut now_ns: impl FnMut() -> Result<u64, i32>,
    mut call: impl FnMut(u64, u64) -> Result<(), CallError>,
) -> Result<(), i32> {
    let cached = *cached_endpoint != 0;
    if !cached {
        check_end(deadline_ns, &mut now_ns)?;
        *cached_endpoint = lookup_endpoint(&mut lookup)?;
    }

    let endpoint = *cached_endpoint;
    match call(endpoint, deadline_ns) {
        Ok(()) => Ok(()),
        Err(error) if !error.may_name_stale_grant() => Err(error.errno()),
        Err(error) => {
            *cached_endpoint = 0;
            // A lookup done for this fault is already fresh. A race after it
            // must not trigger a second lookup or publish another request.
            if !cached {
                return Err(error.errno());
            }
            check_end(deadline_ns, &mut now_ns)?;
            let current = lookup_endpoint(&mut lookup)?;
            if current == endpoint {
                *cached_endpoint = endpoint;
                return Err(error.errno());
            }
            *cached_endpoint = current;
            check_end(deadline_ns, &mut now_ns)?;
            match call(current, deadline_ns) {
                Ok(()) => Ok(()),
                Err(error) => {
                    if error.may_name_stale_grant() {
                        *cached_endpoint = 0;
                    }
                    Err(error.errno())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use core::cell::Cell;

    #[test]
    fn stale_cached_grant_rebinds_once_under_the_unchanged_end() {
        let mut endpoint = 41;
        let mut calls = Vec::new();
        let lookups = Cell::new(0);
        assert_eq!(
            call_cold_vfs(
                &mut endpoint,
                100,
                || {
                    lookups.set(lookups.get() + 1);
                    73
                },
                || Ok(80),
                |ep, end| {
                    calls.push((ep, end));
                    if ep == 41 {
                        Err(CallError::Transport(13))
                    } else {
                        Ok(())
                    }
                }
            ),
            Ok(())
        );
        assert_eq!(calls, [(41, 100), (73, 100)]);
        assert_eq!(lookups.get(), 1);
        assert_eq!(endpoint, 73);
    }

    #[test]
    fn same_publication_keeps_its_original_refusal_without_replay() {
        let mut endpoint = 41;
        let mut calls = 0;
        assert_eq!(
            call_cold_vfs(
                &mut endpoint,
                100,
                || 41,
                || Ok(80),
                |_, _| {
                    calls += 1;
                    Err(CallError::Transport(13))
                }
            ),
            Err(13)
        );
        assert_eq!(endpoint, 41);
        assert_eq!(calls, 1);
    }

    #[test]
    fn deadline_during_lookup_prevents_the_replay() {
        let mut endpoint = 41;
        let now = Cell::new(80);
        let mut calls = 0;
        assert_eq!(
            call_cold_vfs(
                &mut endpoint,
                100,
                || {
                    now.set(100);
                    73
                },
                || Ok(now.get()),
                |ep, _| {
                    calls += 1;
                    assert_eq!(ep, 41);
                    Err(CallError::Transport(13))
                }
            ),
            Err(ETIMEDOUT)
        );
        assert_eq!(endpoint, 73);
        assert_eq!(calls, 1);
    }

    #[test]
    fn provider_absence_clears_cache_for_the_next_fault() {
        let mut endpoint = 41;
        assert_eq!(
            call_cold_vfs(
                &mut endpoint,
                100,
                || -2,
                || Ok(80),
                |_, _| { Err(CallError::Transport(13)) }
            ),
            Err(EAGAIN)
        );
        assert_eq!(endpoint, 0);
        assert_eq!(
            call_cold_vfs(
                &mut endpoint,
                120,
                || 73,
                || Ok(100),
                |ep, end| {
                    assert_eq!((ep, end), (73, 120));
                    Ok(())
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn stale_twice_clears_cache_but_never_triggers_a_second_lookup() {
        let mut endpoint = 41;
        let lookups = Cell::new(0);
        let mut calls = 0;
        assert_eq!(
            call_cold_vfs(
                &mut endpoint,
                100,
                || {
                    lookups.set(lookups.get() + 1);
                    73
                },
                || Ok(80),
                |_, _| {
                    calls += 1;
                    Err(CallError::Transport(32))
                }
            ),
            Err(32)
        );
        assert_eq!(lookups.get(), 1);
        assert_eq!(calls, 2);
        assert_eq!(endpoint, 0);
    }

    #[test]
    fn fresh_attempt_or_nonstale_failure_never_enters_recovery() {
        let mut endpoint = 0;
        let lookups = Cell::new(0);
        assert_eq!(
            call_cold_vfs(
                &mut endpoint,
                100,
                || {
                    lookups.set(lookups.get() + 1);
                    73
                },
                || Ok(80),
                |_, _| Err(CallError::Transport(13))
            ),
            Err(13)
        );
        assert_eq!(lookups.get(), 1);
        assert_eq!(endpoint, 0);

        for err in [
            CallError::Protocol(22),
            CallError::Transport(110),
            CallError::Transport(EAGAIN),
        ] {
            let mut endpoint = 41;
            assert_eq!(
                call_cold_vfs(
                    &mut endpoint,
                    100,
                    || panic!("no fresh lookup"),
                    || panic!("no extra clock"),
                    |_, _| Err(err)
                ),
                Err(err.errno())
            );
            assert_eq!(endpoint, 41);
        }
    }
}
