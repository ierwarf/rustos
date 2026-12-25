//! Memory pressure supervision, census thread, protected PIDs, and safe job kills.
//!
//! - **Owner:** `rootd` owns the root service-authority graph and policy.
//! - **Boundary:** Kernel-stamped sender identity, loader results, child exits,
//!   readiness claims, and checkpoint records are untrusted until exact lease
//!   and generation admission.
//! - **Lifecycle:** Seal bootstrap owner, supervise core and post-init leases,
//!   revoke on exit, reconcile checkpoints/health, and fail closed on root loss.
//! - **Concurrency:** No local policy/state lock is held across discovery or
//!   synchronous service IPC; nested loader calls use the static worker mailbox.
//! - **Failure:** Malformed requests, foreign reporters, stale generations, and
//!   exhausted restart budgets return explicit errors or terminate cleanly.
//! - **Forbidden:** No executable-path authority, PID-only lease, infinite
//!   wait, undeclared bootstrap dependency, or weaker fallback service.
//! - **Evidence:** `service-bootstrap`, `service-restart`,
//!   `post-init-service-authority`, and `root-authority`.

use super::*;

pub(super) fn supervise_memory_pressure(
    governor: &mut memory_governor::MemoryGovernor,
    application_limit_probe: &mut application_limit_probe::Probe,
    protected: &[u64],
    protected_overflow: bool,
    realm: Option<pressure_gate::Realm>,
) {
    let mut census = RustosRootdMemoryBrokerArgs {
        abi_version: ROOTD_MEMORY_BROKER_ABI_VERSION,
        ..RustosRootdMemoryBrokerArgs::default()
    };
    let status = syscall1(
        SYS_RUSTOS_ROOTD_MEMORY_BROKER,
        (&mut census as *mut RustosRootdMemoryBrokerArgs) as u64,
    );
    let mut line = [0_u8; 96];
    if status < 0 {
        // Blind: calm cannot be proven, so the thread stays on its pace.
        PRESSURE_GATE.publish_pass(None);
        if governor.first_report() {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: memory census rejected errno:",
                &[(-status) as u64],
            );
            debug_line(&line[..len]);
        }
        return;
    }
    if governor.first_report() {
        let len = memory_governor::format_line(
            &mut line,
            b"rootd: memory governor usable/free/min pages:",
            &[census.usable_pages, census.free_pages, census.min_free_pages],
        );
        debug_line(&line[..len]);
    }
    let now_ms = rustos_svc_runtime::syscall::monotonic_nanos() / 1_000_000;
    let rootd_pid = syscall0(SYS_GETPID) as u64;
    if option_env!("RUSTOS_ROOTD_APP_LIMIT_PROBE") == Some("1") {
        application_limit_probe.poll(&census, protected, protected_overflow);
    }
    let verdict = governor.assess_with_jobs(
        now_ms,
        &census,
        rootd_pid,
        |pid| victim_is_protected(pid, protected, realm),
        |job| !protected_overflow && job_kill_is_safe(job, protected) && job_below_realm(job, realm),
    );
    match verdict {
        memory_governor::Verdict::Idle | memory_governor::Verdict::Cooldown => {}
        memory_governor::Verdict::Settling {
            process_id,
            victims,
        } => {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom settling, no further victim until retired pid/victims/free/min:",
                &[process_id, victims, census.free_pages, census.min_free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Stuck { job, process_id } => {
            let result = if job != 0 {
                kill_job_by_id(job)
            } else {
                terminate_service_process(process_id).map_err(i64::from)
            };
            let len = memory_governor::format_line(
                &mut line,
                if result.is_ok() {
                    b"rootd: oom victim still listed, terminated again job/pid/free:"
                } else {
                    b"rootd: oom victim still listed, re-terminate rejected job/pid/free:"
                },
                &[job, process_id, census.free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Recovered { free_pages } => {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom recovered free/min:",
                &[free_pages, census.min_free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Settled { free_pages } => {
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom settled free/min:",
                &[free_pages, census.min_free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::NoVictim => {
            log_census_head(&census);
            let len = memory_governor::format_line(
                &mut line,
                b"rootd: oom no eligible victim free/min/denials:",
                &[census.free_pages, census.min_free_pages, census.watermark_denials],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::KillJob {
            job,
            process_id,
            private_pages,
        } => {
            log_census_head(&census);
            let result = kill_job_by_id(job);
            if result.is_err() {
                governor.kill_failed(now_ms);
            }
            let len = memory_governor::format_line(
                &mut line,
                if result.is_ok() {
                    b"rootd: oom killed job/pid/pages/free:"
                } else {
                    b"rootd: oom job kill rejected job/pid/pages/free:"
                },
                &[job, process_id, private_pages, census.free_pages],
            );
            debug_line(&line[..len]);
        }
        memory_governor::Verdict::Kill {
            process_id,
            private_pages,
        } => {
            log_census_head(&census);
            let result = terminate_service_process(process_id);
            if result.is_err() {
                governor.kill_failed(now_ms);
            }
            let len = memory_governor::format_line(
                &mut line,
                if result.is_ok() {
                    b"rootd: oom killed pid/pages/free:"
                } else {
                    b"rootd: oom kill rejected pid/pages/free:"
                },
                &[process_id, private_pages, census.free_pages],
            );
            debug_line(&line[..len]);
        }
    }
    // Engaged while the kernel holds the subscription low, free pages are at
    // or below the reserve, a kill is still settling, or the (env-gated) limit
    // probe is stepping through its own states. Read after the verdict so a
    // kill issued this pass keeps the next passes paced.
    let engaged = census.flags & rustos_user_abi::syscall::ROOTD_MEMORY_BROKER_REPLY_PRESSURE_LOW != 0
        || census.free_pages <= census.min_free_pages
        || governor.episode_open()
        || option_env!("RUSTOS_ROOTD_APP_LIMIT_PROBE") == Some("1");
    PRESSURE_GATE.publish_pass(Some((census.min_free_pages, engaged)));
}



/// Publishes the protected-pid snapshot, makes sure the dedicated pressure
/// thread exists, and runs the pass inline only while that thread is not
/// serving. Allocation-free and nonblocking.
pub(super) fn service_memory_pressure(leases: &[Lease], post_init_leases: &[PostInitLease], now_ns: u64) {
    publish_protected_pids(leases, post_init_leases);
    ensure_pressure_thread(now_ns);
    PRESSURE_GATE.inline_tick(now_ns, MEMORY_CENSUS_INTERVAL_NS, run_pressure_pass);
}

pub(super) fn publish_protected_pids(leases: &[Lease], post_init_leases: &[PostInitLease]) {
    let rootd_pid = syscall0(SYS_GETPID).max(0) as u64;
    // The realm id is read from the kernel on every publish, so a descriptor
    // number that was closed and reused can never carry a stale job id.
    let realm = leases
        .iter()
        .find(|lease| lease.service_id == IPC_SERVICE_LOADERD && lease.application_realm_configured)
        .and_then(|lease| lease.application_realm)
        .and_then(|handle| {
            jobs::info(handle)
                .ok()
                .map(|info| pressure_gate::Realm { handle, job: info.id })
        });
    PRESSURE_GATE.publish_protected(
        core::iter::once(rootd_pid)
            .chain(leases.iter().map(|lease| lease.pid))
            .chain(
                post_init_leases
                    .iter()
                    .flat_map(|lease| [lease.pid, lease.reporter_pid]),
            ),
        realm,
    );
}

/// One pressure pass. Only called through `PressureGate::run_due`, which
/// guarantees a single concurrent caller and therefore exclusive `PRESSURE_STATE`.
pub(super) fn run_pressure_pass() {
    let mut protected = [0_u64; pressure_gate::PROTECTED_PIDS_MAX];
    let Some(snapshot) = PRESSURE_GATE.read_protected(&mut protected) else {
        return;
    };
    // SAFETY: the gate admits one pass at a time and nothing else touches the state.
    let state = unsafe { &mut *PRESSURE_STATE.0.get() };
    let probe = state
        .probe
        .get_or_insert_with(application_limit_probe::Probe::default);
    supervise_memory_pressure(
        &mut state.governor,
        probe,
        &protected[..snapshot.len],
        snapshot.overflow,
        snapshot.realm,
    );
}

/// Starts the pressure thread, one `clone` attempt per call and at most every
/// 250 ms until it succeeds (the kernel refuses with ENOSYS before procd and
/// ENOMEM under pressure; the inline fallback covers that window).
#[cfg(not(test))]
pub(super) fn ensure_pressure_thread(now_ns: u64) {
    static NEXT_ATTEMPT_NS: AtomicU64 = AtomicU64::new(0);
    if PRESSURE_GATE.thread_started() || now_ns < NEXT_ATTEMPT_NS.load(Ordering::Relaxed) {
        return;
    }
    NEXT_ATTEMPT_NS.store(now_ns.saturating_add(250_000_000), Ordering::Relaxed);
    // SAFETY: private 16-aligned static stack used by exactly one thread (the
    // `thread_started` flag is set only after a successful clone and this
    // function is only called from the single supervisor context).
    let stack_top = unsafe {
        core::ptr::addr_of_mut!(PRESSURE_THREAD_STACK.0)
            .cast::<u8>()
            .add(PRESSURE_THREAD_STACK_BYTES) as u64
    };
    let flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    let result: i64;
    // SAFETY: same clone/stack contract as `spawn_loader_worker_thread`: the
    // child calls a `-> !` entry on the exclusive stack, only the parent
    // continues; rcx/r11 are declared clobbered.
    unsafe {
        asm!(
            "syscall",
            "test rax, rax",
            "jnz 2f",
            "call {entry}",
            "ud2",
            "2:",
            entry = sym pressure_thread_entry,
            inlateout("rax") SYS_CLONE as i64 => result,
            in("rdi") flags,
            in("rsi") stack_top,
            in("rdx") 0_u64,
            in("r10") 0_u64,
            in("r8") 0_u64,
            lateout("rcx") _,
            lateout("r11") _,
        );
    }
    if result > 0 {
        PRESSURE_GATE.mark_thread_started(now_ns);
        debug_line(b"rootd: memory pressure thread started\n");
    }
}

#[cfg(test)]
pub(super) fn ensure_pressure_thread(_now_ns: u64) {}

#[cfg(not(test))]
pub(super) extern "C" fn pressure_thread_entry() -> ! {
    let wake = rustos_svc_runtime::notify_wait::NotifyWait::create().ok();
    if wake.is_none() {
        debug_line(b"rootd: pressure wake endpoint unavailable, pacing census\n");
    }
    let mut subscribed = false;
    loop {
        let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
        // A skipped pass (the inline fallback holds the gate) proves nothing.
        let ran = PRESSURE_GATE.thread_step(now_ns, MEMORY_CENSUS_INTERVAL_NS, run_pressure_pass);
        // Armed after the first census reports the reserve. The kernel seeds its
        // low state from the live counters and latches this endpoint at once, so
        // the receive below returns and the next pass samples; every later
        // threshold edge (down, or up past the hysteresis band) latches it again.
        if let (false, Some(wake), threshold @ 1..) =
            (subscribed, wake.as_ref(), PRESSURE_GATE.threshold_pages())
        {
            subscribed = subscribe_pressure(wake.endpoint(), threshold);
        }
        let wait_ms = pressure_gate::wait_ms(
            !ran || PRESSURE_GATE.engaged(),
            subscribed,
            MEMORY_CENSUS_INTERVAL_NS / 1_000_000,
        );
        match wake.as_ref() {
            // timing(heartbeat): the kernel latches this endpoint on every free-page
            // edge, so an unengaged wait ends on the edge; the bound is the liveness
            // beat the supervisor watchdog reads. timing(pace): while pressure is
            // engaged the governor's settle windows need a pass every census interval.
            Some(wake) => wake.wait(wait_ms),
            // timing(backoff): no endpoint could be created; the census keeps its pace.
            None => rustos_svc_runtime::syscall::sleep_millis(wait_ms),
        }
    }
}

/// Registers `endpoint` with the kernel memory broker for free-page edges at
/// `threshold_pages`. Failure is reported once and leaves the thread paced.
#[cfg(not(test))]
pub(super) fn subscribe_pressure(endpoint: u64, threshold_pages: u64) -> bool {
    static REPORTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    let mut request = RustosRootdMemoryBrokerArgs {
        abi_version: ROOTD_MEMORY_BROKER_ABI_VERSION,
        flags: rustos_user_abi::syscall::ROOTD_MEMORY_BROKER_FLAG_SUBSCRIBE_PRESSURE,
        notify_endpoint: endpoint,
        threshold_pages,
        ..RustosRootdMemoryBrokerArgs::default()
    };
    let status = syscall1(
        SYS_RUSTOS_ROOTD_MEMORY_BROKER,
        (&mut request as *mut RustosRootdMemoryBrokerArgs) as u64,
    );
    if status >= 0 {
        debug_line(b"rootd: memory pressure subscription armed\n");
        return true;
    }
    if !REPORTED.swap(true, Ordering::Relaxed) {
        let mut line = [0_u8; 96];
        let len = memory_governor::format_line(
            &mut line,
            b"rootd: memory pressure subscription rejected errno:",
            &[(-status) as u64],
        );
        debug_line(&line[..len]);
    }
    false
}

/// A supervisor pass normally takes about the 10 ms idle poll. Anything past
/// this is the supervisor itself being starved or blocked, which is what turns
/// a memory shortage into dead core services: initd's five-second lease query
/// to rootd expires and rootd then retires every service initd reported.
pub(super) const SUPERVISOR_STALL_REPORT_NS: u64 = 500_000_000;

/// Logs a pass that started more than `SUPERVISOR_STALL_REPORT_NS` after the
/// previous one. Allocation-free; the line carries the gap in milliseconds.
pub(super) fn report_supervisor_stall(last_pass_ns: &mut u64, now_ns: u64) {
    let gap_ns = now_ns.saturating_sub(*last_pass_ns);
    *last_pass_ns = now_ns;
    if gap_ns < SUPERVISOR_STALL_REPORT_NS {
        return;
    }
    let mut line = [0_u8; 64];
    let len = memory_governor::format_line(
        &mut line,
        b"rootd: supervisor pass stalled gap_ms:",
        &[gap_ns / 1_000_000],
    );
    debug_line(&line[..len]);
}

/// Names the largest census entries next to a verdict so a wrong victim, or a
/// charge that cannot be real, is visible in the log: pid, parent, private,
/// shared and retained pages, job.
pub(super) fn log_census_head(census: &RustosRootdMemoryBrokerArgs) {
    let count = (census.entry_count as usize).min(census.entries.len()).min(4);
    for entry in &census.entries[..count] {
        let mut line = [0_u8; 128];
        let len = memory_governor::format_line(
            &mut line,
            b"rootd: oom census pid/parent/private/shared/retained/job:",
            &[
                entry.process_id,
                entry.parent_process_id,
                entry.private_pages,
                entry.shared_pages,
                entry.retained_pages,
                entry.job,
            ],
        );
        debug_line(&line[..len]);
    }
}

/// True only when `job` and everything below it contains none of `protected`.
/// The kernel answers per pid whether it lies within the opened subtree, so
/// descendants and ancestors are covered without rootd walking the tree. Any
/// answer other than "not in this subtree" refuses, including errors.
/// Never pick a process below its own or an ancestor's declared memory.min
/// reserve. This is slow OOM-policy IPC issued only by rootd during a pressure
/// episode, not a syscall, fault, TLB, scheduling or IPC fast path.
pub(super) fn process_inside_memory_min(pid: u64) -> bool {
    let Ok(mut id) = jobs::process_job(pid) else { return false };
    for _ in 0..=8 {
        let Ok(handle) = jobs::open_subtree(
            rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
            id,
            rustos_user_abi::syscall::JOB_RIGHT_INSPECT,
        ) else { return true };
        let qos = jobs::memory_qos_info(handle);
        let info = jobs::info(handle);
        jobs::close(handle);
        let (Ok(qos), Ok(info)) = (qos, info) else { return true };
        if qos.min_pages != 0 && id != rustos_user_abi::syscall::JOB_ID_ROOT {
            // A whole-process kill is not guaranteed to leave its Job above
            // the reserve; reject that candidate conservatively. The root
            // reservation covers the whole machine, not every individual
            // application in isolation.
            return true;
        }
        if info.parent == 0 {
            break;
        }
        id = info.parent;
    }
    false
}

/// Every service id the kernel registry can hold (`MAX_SERVICE_ENDPOINTS` is
/// 16 and id 0 is not a service). The kernel answers per id whether `pid`
/// currently owns that endpoint.
pub(super) const SERVICE_ID_FIRST: u64 = 1;
pub(super) const SERVICE_ID_LAST: u64 = 15;

/// True when the kernel's own registry names `pid` the owner of a live service
/// endpoint. Kernel-sourced, so a service spawned after the last published
/// snapshot (the supervisor may be parked on a stalled loaderd) is still seen.
pub(super) fn pid_owns_service_endpoint(pid: u64) -> bool {
    (SERVICE_ID_FIRST..=SERVICE_ID_LAST)
        .any(|service| rustos_svc_runtime::ipc::validate_service_owner(service, pid) >= 0)
}

/// Whether `pid` is provably inside the application realm. Anything else
/// (outside it, realm not published, a descriptor the kernel no longer
/// confirms, any error) is a service-class process and never a victim:
/// protection defaults to "critical" only for what is not proven an app.
pub(super) fn pid_is_application(pid: u64, realm: Option<pressure_gate::Realm>) -> bool {
    let Some(realm) = realm else { return false };
    // The published descriptor number must still name the published job.
    if !jobs::info(realm.handle).is_ok_and(|info| info.id == realm.job) {
        return false;
    }
    jobs::process_job_in(realm.handle, pid).is_ok()
}

/// The pressure pass's whole protection decision for one census entry. The
/// published pid list is only a hint; kernel facts decide.
pub(super) fn victim_is_protected(pid: u64, protected: &[u64], realm: Option<pressure_gate::Realm>) -> bool {
    protected.contains(&pid)
        || !pid_is_application(pid, realm)
        || pid_owns_service_endpoint(pid)
        || process_inside_memory_min(pid)
}

/// True when `job` is a strict descendant of the application realm, so a whole
/// job kill can never end the realm itself or a service job.
pub(super) fn job_below_realm(job: u64, realm: Option<pressure_gate::Realm>) -> bool {
    let Some(realm) = realm else { return false };
    if !jobs::info(realm.handle).is_ok_and(|info| info.id == realm.job) || job == realm.job {
        return false;
    }
    let mut id = job;
    for _ in 0..=8 {
        let Ok(handle) = jobs::open_subtree(
            rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
            id,
            rustos_user_abi::syscall::JOB_RIGHT_INSPECT,
        ) else {
            return false;
        };
        let info = jobs::info(handle);
        jobs::close(handle);
        let Ok(info) = info else { return false };
        if info.parent == realm.job {
            return true;
        }
        if info.parent == 0 {
            return false;
        }
        id = info.parent;
    }
    false
}

pub(super) fn job_kill_is_safe(job: u64, protected: &[u64]) -> bool {
    const ESRCH: i64 = 3;
    if job == rustos_user_abi::syscall::JOB_ID_ROOT {
        return false;
    }
    let Ok(handle) = jobs::open_subtree(
        rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
        job,
        rustos_user_abi::syscall::JOB_RIGHT_INSPECT,
    ) else {
        return false;
    };
    let memory = jobs::memory_qos_info(handle);
    let usage = jobs::info(handle).map(|info| info.usage_memory_pages);
    let safe = protected
        .iter()
        .all(|&pid| jobs::process_job_in(handle, pid) == Err(ESRCH))
        && memory.as_ref().is_ok_and(|qos| {
            qos.min_pages == 0
                && usage.is_ok()
        });
    jobs::close(handle);
    safe
}

/// Ends every process of `job`'s subtree. The kernel kills a bounded batch per
/// call and reports what remains, so repeat a few times; a job that still has
/// members afterwards is reported as busy and the next pass continues.
pub(super) fn kill_job_by_id(job: u64) -> Result<(), i64> {
    const BUSY: i64 = 11;
    const ESRCH: i64 = 3;
    let handle = jobs::open_subtree(
        rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD,
        job,
        rustos_user_abi::syscall::JOB_RIGHT_INSPECT | rustos_user_abi::syscall::JOB_RIGHT_KILL,
    )?;
    let mut result = Err(BUSY);
    for _ in 0..8 {
        match jobs::kill(handle) {
            Ok(0) | Err(ESRCH) => {
                result = Ok(());
                break;
            }
            Ok(_) => {}
            Err(errno) => {
                result = Err(errno);
                break;
            }
        }
    }
    jobs::close(handle);
    result
}

pub(super) fn terminate_service_process(pid: u64) -> Result<(), i32> {
    if pid == 0 {
        return Err(22);
    }
    let args = RustosRootdTerminateBrokerArgs {
        abi_version: ROOTD_TERMINATE_BROKER_ABI_VERSION,
        target_pid: pid,
        ..RustosRootdTerminateBrokerArgs::default()
    };
    let status = syscall1(
        SYS_RUSTOS_ROOTD_TERMINATE_BROKER,
        (&args as *const RustosRootdTerminateBrokerArgs) as u64,
    );
    if status >= 0 || status == -3 {
        // ESRCH means lifecycle observation raced the reclaim; it is already
        // unable to publish authority and can be cleared safely.
        return Ok(());
    }
    Err((-status) as i32)
}

