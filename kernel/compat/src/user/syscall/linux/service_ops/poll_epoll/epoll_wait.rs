//! Linux `epoll_wait`/`epoll_pwait`/`epoll_pwait2` readiness scan and wait loop.
//!
//! - **Owner:** Compat owns wait-set check/register/recheck/arm/commit and event
//!   copyout; `kernel-ps` owns epoll snapshot/claim state and task blocking;
//!   provider services own readiness generations.
//! - **Boundary:** `maxevents`, output buffer writability, timeouts, provider
//!   epochs, and batched readiness replies are validated before publishing any
//!   event or arming any waiter.
//! - **Lifecycle:** Serve immediate ready-snapshot fast path when applicable,
//!   otherwise scan interests, register exact observations and inotify waiters,
//!   recheck when signal/inotify epochs advance, arm/verify/commit block, and
//!   disarm waiters and sleep timers on every exit.
//! - **Concurrency:** Epoch check bridges the gap between first scan and waiter
//!   registration so readiness changes crossing arm cannot be lost; edge and
//!   one-shot candidates are claimed atomically via `epoll_claim`.
//! - **Failure:** Provider revocation reports terminal `EPOLLERR|EPOLLHUP` once;
//!   transient `EPIPE` rescans under the original deadline; exiting sibling
//!   threads retire quietly instead of polluting failure telemetry.
//! - **Forbidden:** No losing readiness across arm, no claiming on nested
//!   `Peek`, no ignoring unmasked signals or deadlines, and no hiding earlier
//!   readiness behind a later provider timeout.
//! - **Evidence:** `waitset`, `input-delivery-lifecycle`, and
//!   `formal/concurrency-triangle.toml` (`waitset-arm`).
use super::*;

pub fn syscall_linux_epoll_pwait(
    frame: &mut SyscallFrame,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: i64,
    sigmask_ptr: u64,
    sigset_size: u64,
) -> u64 {
    wait_under_signal_mask(frame, sigmask_ptr, sigset_size, || {
        let deadline = (timeout_ms >= 0).then(|| deadline_from_ms(timeout_ms as u64));
        epoll_wait_until(epfd, events_ptr, maxevents, timeout_ms == 0, deadline)
    })
}

/// `epoll_pwait2`: `epoll_pwait` with a `timespec` timeout (`NULL` blocks).
/// Keep the same absolute nanosecond deadline across every scan and park.
pub fn syscall_linux_epoll_pwait2(
    frame: &mut SyscallFrame,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ptr: u64,
    sigmask_ptr: u64,
    sigset_size: u64,
) -> u64 {
    let (immediate, deadline) = match read_wait_deadline(timeout_ptr) {
        Ok(timeout) => timeout,
        Err(errno) => return complete_syscall_with_signals(frame, linux_errno(errno), None).0,
    };
    wait_under_signal_mask(frame, sigmask_ptr, sigset_size, || {
        epoll_wait_until(epfd, events_ptr, maxevents, immediate, deadline)
    })
}

/// Whether an `epoll_wait` error belongs to a live process (and should be
/// recorded and returned to userspace) rather than an exiting sibling racing
/// process teardown.
pub(super) fn should_report_epoll_wait_failure(process_exiting: bool) -> bool {
    !process_exiting
}

/// Names which `epoll_wait` exit produced an error: the same errno comes from
/// several scan, registration and block-commit sites.
pub(super) fn epoll_wait_failed(site: u64, errno: i64) -> i64 {
    if !should_report_epoll_wait_failure(super::super::super::process_termination::current_process_is_exiting()) {
        super::super::super::process_termination::retire_exiting_sibling_thread();
    }
    debug::record_milestone(debug::LogCategory::Compat, "epoll-wait-failed", site, errno.unsigned_abs());
    errno
}

pub(super) fn parse_epoll_maxevents(maxevents: u64) -> LinuxResult<usize> {
    // `maxevents` is a C `int`; the register's upper half is not ABI.
    let Ok(maxevents) = usize::try_from(maxevents as u32 as i32) else {
        return Err(LINUX_EINVAL);
    };
    // Linux's EP_MAX_EVENTS bound. Larger-than-interest-table counts are legal
    // (libuv passes 1024) and are served in full by clamping: one wait can
    // never report more than the table's interests.
    if maxevents == 0 || maxevents > i32::MAX as usize / EPOLL_EVENT_SIZE {
        return Err(LINUX_EINVAL);
    }
    Ok(maxevents.min(MAX_POLL_FDS))
}

pub fn syscall_linux_epoll_wait(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: i64,
) -> u64 {
    let deadline = (timeout_ms >= 0).then(|| deadline_from_ms(timeout_ms as u64));
    linux_result(epoll_wait_until(epfd, events_ptr, maxevents, timeout_ms == 0, deadline))
}

fn epoll_wait_until(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    immediate: bool,
    deadline_at: Option<Deadline>,
) -> LinuxResult<u64> {
    let maxevents = parse_epoll_maxevents(maxevents)?;
    validate_user_write(events_ptr, maxevents * EPOLL_EVENT_SIZE)?;
    let epoll = epoll_handle_or_errno(epfd)?;
    if immediate && let Some(result) = try_epoll_ready_now(epoll.token_id(), events_ptr, maxevents)?
    {
        return Ok(result);
    }
    loop {
        let signal_epoch_before = super::super::super::broker_ops::waitset_broker_ops::signal_epoch();
        let inotify_epoch_before = super::super::super::kernel_vfs::inotify::event_epoch();
        let gpu_fence_dynamic = kernel_ps::api::has_dynamic_sync_files();
        let gpu_fence_epoch_before = if gpu_fence_dynamic {
            kernel_io_manager::api::gpu_rpc::fence_irq_epoch()
        } else {
            0
        };
        let first = match collect_epoll_readiness(
            epoll.token_id(),
            maxevents,
            deadline_at,
            EpollScanMode::Consume,
            immediate,
        ) {
            Ok(state) => state,
            Err(LINUX_ETIMEDOUT) if deadline_at.is_some_and(|deadline| deadline.reached()) => {
                return Ok(0);
            }
            Err(LINUX_ETIMEDOUT) => {
                if current_wait_interrupted() {
                    return Err(LINUX_EINTR);
                }
                multitask::cond_resched();
                continue;
            }
            Err(errno) if transient_waitset_scan_error(errno) => {
                multitask::cond_resched();
                continue;
            }
            Err(errno) => return Err(epoll_wait_failed(1, errno)),
        };
        if !first.ready.is_empty() {
            return write_epoll_ready_events(events_ptr, &first.ready);
        }
        if immediate || deadline_at.is_some_and(|deadline| deadline.reached()) {
            return Ok(0);
        }
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }

        let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let arm = super::super::super::broker_ops::waitset_broker_ops::register_waitset_waiters(
            task_id,
            process_id,
            &first.observations,
        )
        .map_err(|errno| epoll_wait_failed(2, errno))?;
        let inotify_waiters = if super::super::super::kernel_vfs::inotify::has_instances() {
            let vfsd_epoch = waitset_provider_epoch(WAITSET_PROVIDER_VFSD).unwrap_or(0);
            super::super::super::kernel_vfs::inotify::WaiterGuard::register_vfsd_ids(
                task_id,
                vfsd_epoch,
                first
                    .observations
                    .iter()
                    .filter(|obs| obs.provider == WAITSET_PROVIDER_VFSD)
                    .map(|obs| obs.object_id),
            )
        } else {
            super::super::super::kernel_vfs::inotify::WaiterGuard::empty()
        };
        // Only arm the global 64-slot GPU fence IRQ table when this epoll set
        // actually observed a still-pending dynamic `sync_file`. Unrelated
        // waiters must neither exhaust `FENCE_WAITERS` (which pushes direct
        // fence waits onto the fallback timer) nor pin `CMP_DOORBELL_SUPPRESSED`
        // to 0. `gpu_fence_epoch_before` was sampled before `first`, so even a
        // `false -> true` transition of `has_dynamic_sync_files()` forces a
        // harmless rescan if any GPU RPC IRQ fired in between.
        let (gpu_fence_waiter, gpu_fence_saturated) = if first.has_pending_fence {
            kernel_io_manager::api::gpu_rpc::arm_fence_waiter(task_id)
        } else {
            (kernel_io_manager::api::gpu_rpc::FenceWaitGuard::empty(), false)
        };

        // If no waitset signal, tmpfs inotify event, or provider revocation
        // occurred between the epoch samples before `first` and the `SeqCst`
        // fence closing registration, the second readiness scan cannot
        // observe a newly ready object and can be skipped without losing wakeups.
        let armed_observations = if super::super::super::broker_ops::waitset_broker_ops::signal_epoch()
            == signal_epoch_before
            && super::super::super::kernel_vfs::inotify::event_epoch() == inotify_epoch_before
            && gpu_fence_waiter.still_matches(gpu_fence_epoch_before)
        {
            if deadline_at.is_some_and(|deadline| deadline.reached()) {
                super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                continue;
            }
            first.observations
        } else {
            let second = match collect_epoll_readiness(
                epoll.token_id(),
                maxevents,
                deadline_at,
                EpollScanMode::Consume,
                false,
            ) {
                Ok(state) => state,
                Err(LINUX_ETIMEDOUT) if deadline_at.is_some_and(|deadline| deadline.reached()) => {
                    super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    return Ok(0);
                }
                Err(LINUX_ETIMEDOUT) => {
                    super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    if current_wait_interrupted() {
                        return Err(LINUX_EINTR);
                    }
                    multitask::cond_resched();
                    continue;
                }
                Err(errno) if transient_waitset_scan_error(errno) => {
                    super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    multitask::cond_resched();
                    continue;
                }
                Err(errno) => {
                    super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    return Err(epoll_wait_failed(3, errno));
                }
            };
            if !second.ready.is_empty()
                || second.observations != first.observations
                || deadline_at.is_some_and(|deadline| deadline.reached())
            {
                super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                if !second.ready.is_empty() {
                    return write_epoll_ready_events(events_ptr, &second.ready);
                }
                continue;
            }
            second.observations
        };
        if !multitask::arm_block_current_task() {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            // A prior typed reply wake from the readiness scan can still own
            // this slot's pending wake phase on another CPU; yield and rescan
            // rather than turning a transient cross-CPU phase into EINVAL.
            if multitask::current_task_id() != Some(task_id) {
                return Err(epoll_wait_failed(4, LINUX_EINVAL));
            }
            multitask::cond_resched();
            continue;
        }
        if !waitset_arm_is_live(arm)
            || !inotify_waiters.still_matches()
            || !gpu_fence_waiter.still_matches(gpu_fence_epoch_before)
        {
            drop(gpu_fence_waiter);
            drop(inotify_waiters);
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if has_unmasked_pending_signal() {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            if current_wait_interrupted() {
                return Err(LINUX_EINTR);
            }
            continue;
        }
        let sleep_deadline = if gpu_fence_saturated {
            let fallback = deadline_from_nanos(250_000);
            Some(deadline_at.map_or(fallback, |d| d.min(fallback)))
        } else {
            deadline_at
        };
        if let Some(deadline) = effective_sleep_deadline(sleep_deadline, &armed_observations)
            && !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline)
        {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) => {}
            Some(false) => {}
            None => {
                acknowledge_epoll_wait_block(task_id);
                return Err(epoll_wait_failed(5, LINUX_EINVAL));
            }
        }
        acknowledge_epoll_wait_block(task_id);
        super::super::super::process_termination::retire_if_current_process_exiting();
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
    }
}

#[derive(Debug)]
pub(super) struct EpollReadinessState {
    pub(super) ready: Vec<(u32, u64)>,
    pub(super) observations: Vec<ProviderObservation>,
    pub(super) has_pending_fence: bool,
}

/// Whether a scan consumes edge-triggered and one-shot reports.
///
/// `epoll_wait` consumes: the events it returns are claimed in vfsd first, so
/// two waiters on one epoll object never both receive the same edge or the same
/// one-shot report. Nested readiness (`poll`/`epoll` on an epoll fd) only
/// peeks; it has to answer "would `epoll_wait` return something" without
/// stealing the report from the real waiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EpollScanMode {
    Consume,
    Peek,
}

/// One interest whose provider reported readiness the application asked for.
pub(super) struct EpollCandidate {
    pub(super) events: u32,
    pub(super) data: u64,
    pub(super) claim: WaitSetClaimWire,
    /// Edge-triggered or one-shot: the report must be claimed in vfsd.
    pub(super) gated: bool,
}

enum InterestScan {
    Skip,
    Netd,
    TimedOut,
    Ready { revents: u32, generation: u64 },
}

/// Provider-level event bits that satisfy the Linux event mask `events`.
pub(super) fn epoll_provider_events(events: u32) -> u32 {
    let mut provider = events & (linux_abi::EPOLLPRI | linux_abi::EPOLLRDHUP);
    if events & (linux_abi::EPOLLIN | linux_abi::EPOLLRDNORM) != 0 {
        provider |= linux_abi::EPOLLIN;
    }
    if events & (linux_abi::EPOLLOUT | linux_abi::EPOLLWRNORM) != 0 {
        provider |= linux_abi::EPOLLOUT;
    }
    provider
}

/// The stream ring carries a level and a wait-arm generation, not netd's
/// report generation for edge-triggered interests. Keep provider arbitration
/// for those interests, for one-shot claims and for urgent data.
pub(super) fn epoll_can_read_stream_level(events: u32) -> bool {
    events & (linux_abi::EPOLLET | linux_abi::EPOLLONESHOT | linux_abi::EPOLLPRI
        | linux_abi::EPOLLRDHUP) == 0
}

/// The bits `epoll_wait` reports for provider readiness `provider_revents`
/// against the registered mask `requested`. `EPOLLERR` and `EPOLLHUP` are
/// always reported; the normal-data aliases appear only if they were asked for.
pub(super) fn epoll_report_events(provider_revents: u32, requested: u32) -> u32 {
    let mut out = provider_revents
        & (linux_abi::EPOLLPRI | linux_abi::EPOLLRDHUP | linux_abi::EPOLLERR | linux_abi::EPOLLHUP)
        & (requested | linux_abi::EPOLLERR | linux_abi::EPOLLHUP);
    if provider_revents & linux_abi::EPOLLIN != 0 {
        out |= requested & (linux_abi::EPOLLIN | linux_abi::EPOLLRDNORM);
    }
    if provider_revents & linux_abi::EPOLLOUT != 0 {
        out |= requested & (linux_abi::EPOLLOUT | linux_abi::EPOLLWRNORM);
    }
    out
}

fn probe_notified_readiness(probe: multitask::EpollReadyProbe) -> u32 {
    let provider_events = kernel_ps::api::local_fd_readiness_of(probe.record.key.object_id)
        .map_or(linux_abi::EPOLLERR | linux_abi::EPOLLHUP, |level| level.events);
    epoll_report_events(provider_events, probe.record.events)
}

fn epoll_snapshot_errno(err: multitask::EpollError) -> i64 {
    if err == multitask::EpollError::NotFound {
        LINUX_EIO
    } else {
        epoll_error_to_linux_errno(err)
    }
}

/// For an immediate wait we need no waiter observations. A fully subscribed
/// set may consult only the reverse-wake candidates; the fast path does not
/// consume or expose ET, ONESHOT, nested-peek or provider state.
fn try_epoll_ready_now(
    token: u64,
    events_ptr: u64,
    maxevents: usize,
) -> LinuxResult<Option<u64>> {
    let Some(snapshot) = multitask::epoll_ready_snapshot(token)
        .map_err(epoll_snapshot_errno)?
    else {
        return Ok(None);
    };
    match snapshot.probes {
        multitask::EpollProbeBatch::Empty => Ok(Some(0)),
        multitask::EpollProbeBatch::One(probe) => {
            let events = probe_notified_readiness(probe);
            let negative = if events == 0 { core::slice::from_ref(&probe) } else { &[] };
            if !multitask::epoll_validate_ready_snapshot(token, snapshot.generation, negative)
                .map_err(epoll_snapshot_errno)?
            {
                return Ok(None);
            }
            if events == 0 {
                return Ok(Some(0));
            }
            write_epoll_ready_events(events_ptr, &[(events, probe.record.data)]).map(Some)
        }
        multitask::EpollProbeBatch::Many(mut probes) => {
            let mut ready = Vec::with_capacity(probes.len().min(maxevents));
            let mut negative = 0;
            for i in 0..probes.len() {
                let probe = probes[i];
                let events = probe_notified_readiness(probe);
                if events == 0 {
                    probes[negative] = probe;
                    negative += 1;
                } else {
                    ready.push((events, probe.record.data));
                    if ready.len() == maxevents { break; }
                }
            }
            if !multitask::epoll_validate_ready_snapshot(token, snapshot.generation, &probes[..negative])
                .map_err(epoll_snapshot_errno)?
            {
                return Ok(None);
            }
            write_epoll_ready_events(events_ptr, &ready).map(Some)
        }
    }
}

pub(super) fn collect_epoll_readiness(
    epoll_token: u64,
    maxevents: usize,
    deadline_at: Option<Deadline>,
    mode: EpollScanMode,
    immediate: bool,
) -> Result<EpollReadinessState, i64> {
    let (snapshot_generation, entries) =
        multitask::epoll_snapshot(epoll_token, WAITSET_MAX_INTERESTS).map_err(epoll_snapshot_errno)?;

    // Timeout zero cannot arm any waiter. Avoid allocating, sorting or
    // publishing observations even on the fallback provider scan.
    let mut observations = (!immediate).then(|| {
        let mut observations = WaitObservations::new(entries.len() + 1);
        observations.push(ProviderObservation {
            provider: WAITSET_PROVIDER_KERNEL,
            object_id: epoll_token,
            generation: snapshot_generation,
        });
        observations
    });
    let mut observe = |observation| {
        if let Some(observations) = &mut observations {
            observations.push(observation);
        }
    };
    let revoke_events = linux_abi::EPOLLERR | linux_abi::EPOLLHUP;
    let mut scans = Vec::with_capacity(entries.len());
    let mut console = ConsoleReadinessScan::default();
    let mut has_pending_fence = false;
    let mut netd_slots = Vec::new();
    let mut netd_queries = Vec::new();
    let mut vfs_keyed_slots = Vec::new();
    let mut vfs_keyed_queries = Vec::new();
    for (index, (record, report)) in entries.iter().enumerate() {
        if report.disabled {
            // A reported one-shot stays silent until EPOLL_CTL_MOD re-arms it,
            // and that mutation advances the epoll object's own generation.
            scans.push(InterestScan::Skip);
            continue;
        }
        // A provider restart advances its endpoint epoch. Report the interest
        // as ERR|HUP once for an edge-triggered consumer. A provider epoch
        // cannot be compared to a readiness generation; reserve a terminal
        // report newer than any live report until EPOLL_CTL_MOD rebinds it.
        let revoked = match waitset_provider_epoch(record.key.provider) {
            Ok(current_epoch) => current_epoch != record.provider_epoch,
            Err(errno) if provider_revoke_events(errno).is_some() => true,
            Err(errno) => return Err(errno),
        };
        if revoked {
            scans.push(InterestScan::Ready {
                revents: revoke_events,
                generation: u64::MAX,
            });
            continue;
        }
        let provider_events = epoll_provider_events(record.events);
        if record.key.provider == WAITSET_PROVIDER_NETD {
            let token = record.key.object_id;
            let level = if immediate && record.events & (linux_abi::EPOLLET | linux_abi::EPOLLONESHOT) == 0 {
                super::super::super::stream_tx::readiness::immediate_level(token, record.provider_epoch, provider_events)
            } else {
                None
            };
            if let Some((revents, generation)) = level {
                scans.push(InterestScan::Ready { revents, generation });
                continue; // No waiter will be armed with an immediate-only level.
            }
            if epoll_can_read_stream_level(record.events)
                && super::super::super::stream_tx::enabled()
                && let Some((revents, generation)) = super::super::super::stream_tx::epoll_ready_attached(
                    token, provider_events, record.provider_epoch,
                )
            {
                observe(ProviderObservation {
                    provider: WAITSET_PROVIDER_NETD,
                    object_id: token,
                    generation,
                });
                scans.push(InterestScan::Ready { revents, generation });
                continue;
            }
            netd_slots.push(index);
            netd_queries.push((record.key.object_id, provider_events));
            scans.push(InterestScan::Netd);
            continue;
        }
        if record.key.provider == WAITSET_PROVIDER_VFSD {
            vfs_keyed_slots.push(index);
            vfs_keyed_queries.push((
                record.key.target_fd as i32,
                provider_events,
                record.key.object_id,
            ));
            scans.push(InterestScan::Netd);
            continue;
        }
        let queried = (|| -> Result<(u32, u64), i64> {
            Ok(match record.key.provider {
                WAITSET_PROVIDER_INPUTD => {
                    let access =
                        super::super::super::broker_ops::waitset_broker_ops::input_open_description_access(
                            record.key.object_id,
                        )
                        .ok_or(LINUX_EBADF)?;
                    let (is_ready, generation) =
                        input_readiness_for_access(access, Some(record.provider_epoch))?;
                    observe(ProviderObservation {
                        provider: WAITSET_PROVIDER_INPUTD,
                        object_id: waitset_input_object_id(access),
                        generation,
                    });
                    let revents = if is_ready {
                        provider_events & (linux_abi::EPOLLIN | linux_abi::EPOLLPRI)
                    } else {
                        0
                    };
                    (revents, generation)
                }
                WAITSET_PROVIDER_SESSIOND => {
                    let stream = multitask::ConsoleHandle::stream_for_token(record.key.object_id)
                        .ok_or(LINUX_EBADF)?;
                    let session = multitask::current_console_session()
                        .ok_or(LINUX_EBADF)?
                        .raw();
                    let (is_ready, live, generation) =
                        console.sample(session, record.provider_epoch, deadline_at)?;
                    observe(ProviderObservation {
                        provider: WAITSET_PROVIDER_SESSIOND,
                        object_id: session,
                        generation,
                    });
                    (
                        console_ready_events(stream, live, is_ready, provider_events),
                        generation,
                    )
                }
                WAITSET_PROVIDER_KERNEL => match kernel_ps::api::local_fd_readiness_of(
                    record.key.object_id,
                ) {
                    Some(readiness) => {
                        has_pending_fence |= readiness.pending_fence;
                        observe(ProviderObservation {
                            provider: WAITSET_PROVIDER_KERNEL,
                            object_id: record.key.object_id,
                            generation: readiness.generation,
                        });
                        (readiness.events, readiness.edge_generation(provider_events))
                    }
                    // The object closed while an interest survived (a purge
                    // that has not landed yet): report it like a revoked
                    // provider so the waiter can drop the descriptor.
                    None => (revoke_events, 1),
                },
                _ => return Err(LINUX_EIO),
            })
        })();
        scans.push(match queried {
            Ok((revents, generation)) => InterestScan::Ready { revents, generation },
            Err(LINUX_ETIMEDOUT) => InterestScan::TimedOut,
            // A provider snapshot can observe retirement after the initial
            // epoch check. The old interest is still terminal.
            Err(LINUX_ENODEV) if matches!(record.key.provider, WAITSET_PROVIDER_INPUTD | WAITSET_PROVIDER_SESSIOND) => InterestScan::Ready {
                revents: revoke_events,
                generation: u64::MAX,
            },
            Err(errno) if provider_revoke_events(errno).is_some() => InterestScan::Ready {
                revents: revoke_events,
                generation: 1,
            },
            Err(errno) => {
                crate::debug::info!(
                    compat,
                    "epoll provider query failed: provider={} object={:#x} errno={}",
                    record.key.provider,
                    record.key.object_id,
                    errno
                );
                return Err(errno);
            }
        });
    }

    // Only interests not satisfied by an exact attached stream level need
    // netd. Batch those into a single exchange.
    if !netd_queries.is_empty() {
        match poll_netd_socket_batch(&netd_queries, waitset_provider_query_timeout_ms(deadline_at)) {
            Ok(outcomes) => {
                for (slot, ((token, _), outcome)) in
                    netd_slots.iter().zip(netd_queries.iter().zip(outcomes))
                {
                    scans[*slot] = match outcome {
                        Ok((revents, generation)) => {
                            observe(ProviderObservation {
                                provider: WAITSET_PROVIDER_NETD,
                                object_id: *token,
                                generation,
                            });
                            InterestScan::Ready { revents, generation }
                        }
                        Err(errno) if provider_revoke_events(errno).is_some() => {
                            InterestScan::Ready {
                                revents: revoke_events,
                                generation: 1,
                            }
                        }
                        Err(LINUX_ETIMEDOUT) => InterestScan::TimedOut,
                        Err(errno) => return Err(errno),
                    };
                }
            }
            Err(LINUX_ETIMEDOUT) => {
                for slot in &netd_slots {
                    scans[*slot] = InterestScan::TimedOut;
                }
            }
            Err(errno) if provider_revoke_events(errno).is_some() => {
                for slot in &netd_slots {
                    scans[*slot] = InterestScan::Ready {
                        revents: revoke_events,
                        generation: 1,
                    };
                }
            }
            Err(errno) => return Err(errno),
        }
    }

    if !vfs_keyed_queries.is_empty() {
        let vfsd_epoch = if super::super::super::kernel_vfs::inotify::has_instances() {
            waitset_provider_epoch(WAITSET_PROVIDER_VFSD).unwrap_or(0)
        } else {
            0
        };
        for (slot_chunk, query_chunk) in vfs_keyed_slots
            .chunks(rustos_user_abi::syscall::VFS_POLL_KEYED_BATCH_MAX)
            .zip(vfs_keyed_queries.chunks(rustos_user_abi::syscall::VFS_POLL_KEYED_BATCH_MAX))
        {
            match poll_vfs_keyed_batch(query_chunk, deadline_at) {
                Ok((outcomes, generation)) => {
                    for ((slot, &(_, provider_events, remote_id)), revents) in
                        slot_chunk.iter().zip(query_chunk.iter()).zip(outcomes)
                    {
                        let (local_bytes, local_gen) = local_inotify_state(vfsd_epoch, remote_id);
                        let revents = if local_bytes > 0 {
                            revents | (provider_events & linux_abi::EPOLLIN)
                        } else {
                            revents
                        };
                        let combined_gen = combine_inotify_generation(generation, local_gen);
                        observe(ProviderObservation {
                            provider: WAITSET_PROVIDER_VFSD,
                            object_id: remote_id,
                            generation: combined_gen,
                        });
                        scans[*slot] = InterestScan::Ready {
                            revents,
                            generation: combined_gen,
                        };
                    }
                }
                Err(LINUX_ETIMEDOUT) => {
                    for (slot, &(_, provider_events, remote_id)) in
                        slot_chunk.iter().zip(query_chunk.iter())
                    {
                        let (local_bytes, local_gen) = local_inotify_state(vfsd_epoch, remote_id);
                        let local_bits = if local_bytes > 0 {
                            provider_events & linux_abi::EPOLLIN
                        } else {
                            0
                        };
                        if local_bits != 0 {
                            let combined_gen = combine_inotify_generation(1, local_gen);
                            observe(ProviderObservation {
                                provider: WAITSET_PROVIDER_VFSD,
                                object_id: remote_id,
                                generation: combined_gen,
                            });
                            scans[*slot] = InterestScan::Ready {
                                revents: local_bits,
                                generation: combined_gen,
                            };
                        } else {
                            scans[*slot] = InterestScan::TimedOut;
                        }
                    }
                }
                Err(errno) if provider_revoke_events(errno).is_some() => {
                    for slot in slot_chunk {
                        scans[*slot] = InterestScan::Ready {
                            revents: revoke_events,
                            generation: 1,
                        };
                    }
                }
                Err(errno) => return Err(errno),
            }
        }
    }

    let mut provider_timed_out = false;
    let mut candidates = Vec::new();
    for ((record, report), scan) in entries.iter().zip(scans) {
        let (revents, generation) = match scan {
            InterestScan::Skip | InterestScan::Netd => continue,
            InterestScan::TimedOut => {
                provider_timed_out = true;
                continue;
            }
            InterestScan::Ready { revents, generation } => (revents, generation),
        };
        let reported = epoll_report_events(revents, record.events);
        if reported == 0 {
            continue;
        }
        let edge = record.events & linux_abi::EPOLLET != 0;
        let oneshot = record.events & linux_abi::EPOLLONESHOT != 0;
        // An edge was already reported when no newer provider generation exists.
        if edge && generation <= report.edge_generation {
            continue;
        }
        candidates.push(EpollCandidate {
            events: reported,
            data: record.data,
            claim: WaitSetClaimWire {
                provider: record.key.provider,
                target_fd: record.key.target_fd,
                object_id: record.key.object_id,
                generation,
                ..WaitSetClaimWire::default()
            },
            gated: edge || oneshot,
        });
    }

    let ready = select_epoll_events(epoll_token, snapshot_generation, &candidates, maxevents, mode)?;
    require_completed_provider_scan(provider_timed_out, !ready.is_empty())?;
    let observations = observations.map_or_else(Vec::new, |mut observations| {
        observations.normalize();
        // Each interest emits at most one observation. Including the
        // instance itself, the exact keys necessarily fit the arm cap.
        debug_assert!(!observations.overflowed);
        observations.entries
    });
    Ok(EpollReadinessState {
        ready,
        observations,
        has_pending_fence,
    })
}

/// Pick up to `maxevents` events in snapshot order. Level-triggered candidates
/// are taken as they are; edge-triggered and one-shot ones are claimed in the
/// kernel epoll registry first, and a candidate another waiter already claimed
/// is replaced by the next one so a lost race never turns a ready set into an
/// empty result.
pub(super) fn select_epoll_events(
    epoll_token: u64,
    snapshot_generation: u64,
    candidates: &[EpollCandidate],
    maxevents: usize,
    mode: EpollScanMode,
) -> Result<Vec<(u32, u64)>, i64> {
    let mut ready = Vec::with_capacity(candidates.len().min(maxevents));
    for candidate in candidates {
        if ready.len() >= maxevents {
            break;
        }
        if candidate.gated && mode == EpollScanMode::Consume {
            let key = multitask::EpollInterestKey {
                target_fd: candidate.claim.target_fd,
                provider: candidate.claim.provider,
                object_id: candidate.claim.object_id,
            };
            let won = multitask::epoll_claim(epoll_token, key, candidate.claim.generation, snapshot_generation)
                .map_err(epoll_error_to_linux_errno)?;
            if !won {
                continue;
            }
        }
        ready.push((candidate.events, candidate.data));
    }
    Ok(ready)
}

fn write_epoll_ready_events(events_ptr: u64, ready: &[(u32, u64)]) -> LinuxResult<u64> {
    for (slot, (events, data)) in ready.iter().copied().enumerate() {
        let entry_ptr = events_ptr
            .checked_add((slot * EPOLL_EVENT_SIZE) as u64)
            .ok_or(LINUX_EFAULT)?;
        write_linux_epoll_event(entry_ptr, events, data)
            .map_err(user_pointer_error_to_linux_errno)?;
    }
    Ok(ready.len() as u64)
}
