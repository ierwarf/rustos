//! File-map prepare/commit retry policy; broker calls remain at the boundary.
use super::{errno, LinuxSyscallOffloadResponse, MM_BROKER_STATUS_NOT_RESIDENT};

/// How many times a COMMIT that found its prepared range evicted re-prepares
/// before the waiting commit serves the mapping (a declined fill, or a range
/// that keeps being evicted under memory pressure, must still be mapped).
pub(super) const FILE_MAP_REPREPARE_LIMIT: usize = 2;

/// The PREPARE -> COMMIT driver of `handle_file_map`, separated from the broker
/// calls so its refusal and retry rules are testable.
///
/// - `prepare()` distinguishes a prepared range, a declined optimization,
///   and a terminal broker failure.
/// - `commit(no_storage_wait)` runs one COMMIT attempt.
/// - A no-wait commit answering `MM_BROKER_STATUS_NOT_RESIDENT` (the range was
///   evicted between PREPARE and COMMIT; it had no side effect) re-prepares at
///   most `FILE_MAP_REPREPARE_LIMIT` times, then commits with the waiting path.
/// - The caller's deadline is checked before every attempt: `Err(ETIMEDOUT)`.
pub(super) fn drive_file_map(
    deadline_ns: u64,
    mut now_ns: impl FnMut() -> u64,
    mut prepare: impl FnMut() -> Result<FileMapPreparation, i32>,
    mut commit: impl FnMut(bool) -> LinuxSyscallOffloadResponse,
) -> Result<LinuxSyscallOffloadResponse, i32> {
    let mut reprepares = 0;
    loop {
        if now_ns() >= deadline_ns {
            return Err(errno::ETIMEDOUT);
        }
        let prepared = if reprepares < FILE_MAP_REPREPARE_LIMIT {
            prepare()? == FileMapPreparation::Prepared
        } else {
            false
        };
        if now_ns() >= deadline_ns {
            return Err(errno::ETIMEDOUT);
        }
        let attempt = commit(prepared);
        if prepared && attempt.status == MM_BROKER_STATUS_NOT_RESIDENT {
            reprepares += 1;
            continue;
        }
        return Ok(attempt);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FileMapPreparation {
    Prepared,
    NotPrepared,
}

