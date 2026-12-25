//! Policy-driven desktop/service launch scheduling and retry backoff.
//!
//! - **Owner:** `runtimed` decides launch ordering, dependency gating, and volume-ready waits.
//! - **Boundary:** Launch outcomes and vfsd ready snapshots control retry vs permanent disable.
//! - **Lifecycle:** Select runnable entries, hand one to launch worker, reschedule on failure.
//! - **Concurrency:** Broker loop schedules; launch execution runs on worker threads.
//! - **Failure:** Permanent failures disable the entry; transient failures wait on edge or backoff.
//! - **Forbidden:** Polling when vfsd confirmed volume not ready or blocking the broker loop.
//! - **Evidence:** `runtimed::socket::tests`.

use std::collections::VecDeque;
use std::ffi::CString;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use crate::runtime_transactions::{Outcome, TransactionKey};
use runtime_control::protocol::{MAX_RUNTIME_TRANSACTION_WATCHERS, MAX_TRANSACTION_LIFETIME_NS, REQUEST_FLAG_QUERY};
use runtime_control::RuntimeRunningProgram;
use rustos_user_abi::syscall::IPC_SERVICE_UISERVER;

use crate::classes::SOCKET_REQUEST_BUDGET;
use crate::turn::{drain_budgeted, Served};
#[cfg(test)]
use crate::{running_programs_digest, MAX_RUNTIME_PROGRAMS};
use crate::{
    boot_line, op_carries_program_payload, LAUNCH_TARGET_NEW_SESSION,
    MAX_LAUNCH_RETRY_BACKOFF, MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK, MAX_RUNTIME_WATCHERS, OP_NOTIFY_READY,
    OP_REQUEST_LAUNCH_PATH, OP_REQUEST_TERMINATE, OP_SNAPSHOT_RUNNING_PROGRAMS,
    OP_WATCH_RUNNING_PROGRAMS, PROTOCOL_VERSION, READY_COMPONENT_UI_SERVER, RETRY_BACKOFF,
    RUNTIME_WATCH_MAX_WAIT_MS, SERVICE_REQUEST_TIMEOUT, STORAGE_NOT_READY_RETRY_BACKOFF,
    UI_SERVER_EXEC_PATH,
};
use crate::{BrokerState, LaunchEntry, RuntimeRequest, RuntimeResponse};

pub(crate) fn ensure_policy_launches(state: &mut BrokerState) -> bool {
    if !state.launches.has_capacity() || state.launch_entries.is_empty() {
        return false;
    }
    let now = Instant::now();
    let mut pending_service_launch = false;
    let mut pending_desktop_launch = false;
    let mut candidates = Vec::new();
    {
        let running_programs = state
            .running
            .values()
            .map(|program| program.desktop_file_id.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let running_packages = crate::catalog::running_packages(state);
        for (idx, entry) in state.launch_entries.iter().enumerate() {
            if state.launches.conflicts(&entry.package_id, &entry.desktop_file_id) {
                continue;
            }
            if state
                .permanent_launch_failures
                .contains_key(entry.desktop_file_id.as_str())
            {
                continue;
            }
            if state
                .retry_after
                .get(entry.desktop_file_id.as_str())
                .is_some_and(|deadline| now < *deadline)
            {
                continue;
            }
            if volume_wait_holds(&mut state.volume_waiting, entry.desktop_file_id.as_str()) {
                continue;
            }
            let already_satisfied = if entry.restart {
                running_packages.contains(entry.package_id.as_str())
            } else {
                running_programs.contains(entry.desktop_file_id.as_str())
                    || state.launched_once.contains(entry.package_id.as_str())
            };
            if already_satisfied {
                continue;
            }
            let deps_satisfied = entry.runtime_deps.iter().all(|dep| {
                running_packages.contains(dep.as_str())
                    || state.launched_once.contains(dep.as_str())
            });
            if !deps_satisfied {
                continue;
            }
            if entry.exec.starts_with("services/") {
                pending_service_launch = true;
            } else {
                pending_desktop_launch = true;
            }
            candidates.push(idx);
        }
    }
    if candidates.is_empty() {
        return false;
    }

    let mut attempts = 0usize;
    let mut launched_any = false;
    for idx in candidates {
        if attempts >= MAX_POLICY_LAUNCH_ATTEMPTS_PER_TICK {
            break;
        }
        let entry = &state.launch_entries[idx];
        let may_precede_ui_ready = launch_may_precede_ui_ready(entry);
        if pending_service_launch
            && !entry.exec.starts_with("services/")
            && !may_precede_ui_ready
            && (!state.ui_ready || !pending_desktop_launch)
        {
            continue;
        }
        if !state.ui_ready && !may_precede_ui_ready {
            continue;
        }
        if state.ui_ready
            && pending_desktop_launch
            && entry.exec.starts_with("services/")
            && entry.exec != UI_SERVER_EXEC_PATH
        {
            continue;
        }
        if !entry.exec.starts_with("services/") && !crate::spawn::loader_endpoint_ready() {
            let desktop_file_id = entry.desktop_file_id.clone();
            schedule_launch_retry(state, desktop_file_id.as_str(), libc::ENOSYS);
            continue;
        }

        attempts += 1;
        let entry = entry.clone();
        // Hand the launch to its worker rather than running it here. Every
        // console caller the loop owns - a keystroke, a parked read, the
        // compositor's parked graph wait - waits for this pass to end, and a
        // launch performed inline made that 149 ms.
        match crate::spawn::begin_tracked_launch(state, entry.clone()) {
            Ok(_) => {
                launched_any = true;
                // The launch has not finished; the terminal bookkeeping is
                // applied when the worker reports. `launched_once` is recorded
                // there too, so a launch that fails cannot mark its package as
                // already started.
                break;
            }
            Err(err) => {
                if crate::spawn::is_permanent_launch_failure(err) {
                    observability_client::warn!(
                        "runtimed",
                        service,
                        "launch {} ({}) disabled after permanent failure: errno={err}",
                        entry.desktop_file_id,
                        entry.exec
                    );
                    state
                        .permanent_launch_failures
                        .insert(entry.desktop_file_id.clone(), err);
                    state
                        .launch_failure_counts
                        .remove(entry.desktop_file_id.as_str());
                } else {
                    observability_client::error!(
                        "runtimed",
                        service,
                        "launch {} ({}) failed: errno={err}",
                        entry.desktop_file_id,
                        entry.exec
                    );
                    schedule_launch_retry(state, entry.desktop_file_id.as_str(), err);
                }
            }
        }
    }
    launched_any
}

pub(super) fn launch_may_precede_ui_ready(entry: &LaunchEntry) -> bool {
    entry.exec == UI_SERVER_EXEC_PATH
        || matches!(
            crate::kvm_smp_qualification::qualification_contract_for_launch(entry),
            Ok(Some(_))
        )
}

/// Whether `id` is still waiting for the boot volume. The wait ends when vfsd
/// publishes a ready verdict (the entry is released) and never by time.
pub(super) fn volume_wait_holds(waiting: &mut std::collections::BTreeSet<String>, id: &str) -> bool {
    if !waiting.contains(id) {
        return false;
    }
    if crate::volume_ready::root_ready() || !crate::volume_ready::feed_live() {
        // Ready, or the feed that parked it is gone: never strand the launch.
        waiting.remove(id);
        return false;
    }
    true
}

pub(super) fn launch_retry_backoff(errno: i32, consecutive_failures: u32) -> std::time::Duration {
    let base = if errno == libc::EAGAIN {
        STORAGE_NOT_READY_RETRY_BACKOFF
    } else {
        RETRY_BACKOFF
    };
    let exponent = consecutive_failures.saturating_sub(1).min(6);
    base.saturating_mul(1_u32 << exponent)
        .min(MAX_LAUNCH_RETRY_BACKOFF)
}

pub(crate) fn schedule_launch_retry(state: &mut BrokerState, desktop_file_id: &str, errno: i32) {
    schedule_launch_retry_after_dispatch(state, desktop_file_id, errno, None);
}

/// A failed launch's retry. `dispatch_epoch` is the boot-volume snapshot epoch
/// the launch was dispatched under, when the caller has one.
///
/// An `EAGAIN` is ambiguous on its own (loaderd also uses it for application
/// budget). vfsd's ready snapshot disambiguates it: while the volume is
/// confirmed not ready the launch waits for the ready edge with no timer; if
/// the volume became ready since dispatch the refusal is already stale and the
/// launch is eligible at once; only an `EAGAIN` the snapshot does not explain
/// keeps the exponential failure backoff.
pub(crate) fn schedule_launch_retry_after_dispatch(
    state: &mut BrokerState,
    desktop_file_id: &str,
    errno: i32,
    dispatch_epoch: Option<u64>,
) {
    if errno == libc::EAGAIN {
        if crate::volume_ready::confirmed_not_ready() {
            state.retry_after.remove(desktop_file_id);
            state.volume_waiting.insert(desktop_file_id.to_string());
            return;
        }
        if crate::volume_ready::root_ready()
            && dispatch_epoch.is_some_and(|epoch| epoch != crate::volume_ready::epoch())
        {
            state.retry_after.remove(desktop_file_id);
            return;
        }
    }
    let consecutive_failures = state
        .launch_failure_counts
        .entry(desktop_file_id.to_string())
        .and_modify(|count| *count = count.saturating_add(1))
        .or_insert(1);
    state.retry_after.insert(
        desktop_file_id.to_string(),
        Instant::now() + launch_retry_backoff(errno, *consecutive_failures),
    );
}

