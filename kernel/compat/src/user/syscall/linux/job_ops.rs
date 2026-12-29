// RING3-MIGRATION-REFERENCE START: capability-broker exception: rootd owns job
// placement and kill policy. Ring0 keeps the job tree, group admission and the
// bounded group-kill mechanism.
//! `SYS_RUSTOS_JOB`: rights-scoped process groups.
//!
//! - **Owner:** `kernel-ps` owns jobs and descriptors; rootd owns placement policy.
//! - **Boundary:** `job_handle` is local; raw JobId outputs grant no authority.
//! - **Failure:** stale jobs are `ESRCH`, missing rights `EPERM`; root/self kills
//!   remain refused. Descriptor publication follows successful result copyout.
//! - **Lifecycle:** exact fd reservations and new child jobs roll back together.
//! - **Forbidden:** minting authority from an arbitrary PID or raw job identity.
use super::*;
use kernel_object::api::handle::{HandleRights, JobHandleRights};
use rustos_user_abi::syscall::{
    JOB_ABI_VERSION, JOB_CREATE_APPLICATION_REALM, JOB_CREATE_STRICT_CHILD, JOB_CRITICAL_CLEAR,
    JOB_EVENT_ALL, JOB_OP_CREATE_CHILD, JOB_OP_DUPLICATE_HANDLE, JOB_OP_GET_INFO, JOB_OP_KILL,
    JOB_OP_OPEN_SUBTREE, JOB_OP_PROCESS_JOB, JOB_OP_SET_CRITICAL, JOB_OP_SET_LIMITS,
    JOB_OP_WAIT_EVENTS, JOB_STATE_KILLING, JOB_STATE_LIVE, RustosJobArgs,
};

const KILL_PIDS_PER_ROUND: usize = 16;
const KILL_ROUNDS: usize = 8;

pub(super) fn job_error_errno(error: multitask::JobError) -> i64 {
    match error {
        multitask::JobError::Stale => LINUX_ESRCH,
        multitask::JobError::Killing => LINUX_EBUSY,
        multitask::JobError::TooDeep | multitask::JobError::Full => LINUX_EAGAIN,
        multitask::JobError::Root => LINUX_EPERM,
    }
}

fn job_args_are_valid(args: &RustosJobArgs) -> bool {
    // OPEN_SUBTREE alone takes a target id in `job`; for every other op it is
    // an output and must arrive zero.
    let job_field_ok = if args.op == JOB_OP_OPEN_SUBTREE { args.job != 0 } else { args.job == 0 };
    let outputs_zero = args.result_handle == 0
        && job_field_ok
        && args.parent_job == 0
        && args.state == 0
        && args.depth == 0
        && args.processes == 0
        && args.subtree_processes == 0
        && args.children == 0
        && args.kills == 0
        && args.remaining == 0
        && args.effective_processes == 0
        && args.effective_threads == 0
        && args.usage_processes == 0
        && args.usage_threads == 0
        && args.effective_memory_pages == 0
        && args.usage_memory_pages == 0;
    // The limit fields are SET_LIMITS inputs and GET_INFO outputs; WAIT_EVENTS
    // reuses limit_mask (event bits), limit_processes (timeout_ms), and
    // limit_threads (since_seq).
    let limits_ok = match args.op {
        JOB_OP_SET_LIMITS => multitask::LimitMask::from_bits(args.limit_mask).is_some(),
        JOB_OP_WAIT_EVENTS => {
            (args.limit_mask & !JOB_EVENT_ALL) == 0
                && args.limit_processes <= 60_000
                && args.limit_memory_pages == 0
        }
        _ => {
            args.limit_mask == 0
                && args.limit_processes == 0
                && args.limit_threads == 0
                && args.limit_memory_pages == 0
        }
    };
    let selector_ok = match args.op {
        JOB_OP_PROCESS_JOB => args.pid != 0,
        JOB_OP_SET_CRITICAL => args.pid != 0 || args.flags == JOB_CRITICAL_CLEAR,
        JOB_OP_GET_INFO | JOB_OP_CREATE_CHILD | JOB_OP_KILL | JOB_OP_DUPLICATE_HANDLE
        | JOB_OP_OPEN_SUBTREE | JOB_OP_SET_LIMITS | JOB_OP_WAIT_EVENTS => args.pid == 0,
        _ => false,
    };
    args.abi_version == JOB_ABI_VERSION
        && (args.flags == 0
            || (args.op == JOB_OP_CREATE_CHILD
                && matches!(args.flags, JOB_CREATE_APPLICATION_REALM | JOB_CREATE_STRICT_CHILD))
            || (args.op == JOB_OP_SET_CRITICAL && args.flags == JOB_CRITICAL_CLEAR))
        && args.reserved0 == 0
        && args.reserved1 == 0
        && limits_ok
        && (args.rights == 0 || matches!(args.op, JOB_OP_DUPLICATE_HANDLE | JOB_OP_OPEN_SUBTREE))
        && outputs_zero
        && selector_ok
}

fn required_job_right(op: u16) -> Result<JobHandleRights, i64> {
    match op {
        JOB_OP_GET_INFO | JOB_OP_PROCESS_JOB => Ok(JobHandleRights::INSPECT),
        JOB_OP_CREATE_CHILD => Ok(JobHandleRights::CREATE_JOB),
        JOB_OP_KILL => Ok(JobHandleRights::KILL),
        JOB_OP_DUPLICATE_HANDLE | JOB_OP_OPEN_SUBTREE => Ok(JobHandleRights::DUPLICATE),
        JOB_OP_SET_LIMITS => Ok(JobHandleRights::SET_LIMITS),
        JOB_OP_SET_CRITICAL => Ok(JobHandleRights::SET_CRITICAL),
        JOB_OP_WAIT_EVENTS => Ok(JobHandleRights::WAIT),
        _ => Err(LINUX_EINVAL),
    }
}

fn job_authority_from_entry(
    entry: &multitask::HandleEntry,
    op: u16,
) -> Result<(multitask::JobId, JobHandleRights), i64> {
    job_authority_with_right(entry, required_job_right(op)?)
}

pub(super) fn job_authority_with_right(
    entry: &multitask::HandleEntry,
    required: JobHandleRights,
) -> Result<(multitask::JobId, JobHandleRights), i64> {
    let (multitask::KernelHandle::Job(job), HandleRights::Job(rights)) =
        (entry.handle(), entry.rights())
    else {
        return Err(LINUX_EBADF);
    };
    if !rights.contains(required) {
        return Err(LINUX_EPERM);
    }
    Ok((*job, rights))
}

fn attenuated_job_rights(parent: JobHandleRights, mask: u32) -> Result<JobHandleRights, i64> {
    let requested = JobHandleRights::from_bits(mask).ok_or(LINUX_EINVAL)?;
    if !requested.is_subset_of(parent) {
        return Err(LINUX_EPERM);
    }
    Ok(requested)
}

/// One invisible descriptor slot. Copyout failure, admission refusal and a
/// failed publication cancel only this reservation and the unpublished child.
struct PendingJobHandle {
    owner: u64,
    reservation: u64,
    fd: u64,
    target: Option<(multitask::JobId, JobHandleRights)>,
    child: Option<multitask::JobId>,
    committed: bool,
}

impl PendingJobHandle {
    fn reserve(owner: u64) -> Result<Self, i64> {
        let (reservation, slots) = multitask::with_process_state_by_pid_mut(owner, |state| {
            state.handles_mut().reserve_slots(1)
        }).ok_or(LINUX_ESRCH)?.ok_or(LINUX_EMFILE)?;
        Ok(Self { owner, reservation, fd: slots[0], target: None, child: None, committed: false })
    }

    fn commit(&mut self) -> Result<(), i64> {
        let (job, rights) = self.target.ok_or(LINUX_EINVAL)?;
        if multitask::is_user_process_exiting(self.owner) {
            return Err(LINUX_ESRCH);
        }
        let committed = multitask::with_process_state_by_pid_mut(self.owner, |state| {
            state.handles_mut().commit_reserved_job(self.reservation, self.fd, job, rights)
        }).ok_or(LINUX_ESRCH)?;
        if !committed {
            return Err(LINUX_EBUSY);
        }
        self.committed = true;
        self.child = None;
        Ok(())
    }
}

impl Drop for PendingJobHandle {
    fn drop(&mut self) {
        if self.committed { return; }
        let _ = multitask::with_process_state_by_pid_mut(self.owner, |state| {
            state.handles_mut().cancel_reservations(self.reservation, &[self.fd]);
        });
        // Never nest the process state and process table locks.
        if let Some(child) = self.child.take() {
            let _ = multitask::job_kill_begin(child);
        }
    }
}

fn job_state_code(state: multitask::JobState) -> u32 {
    match state {
        multitask::JobState::Live => JOB_STATE_LIVE,
        multitask::JobState::Killing => JOB_STATE_KILLING,
    }
}

/// At most 128 single-finalizer terminations per call; repeat while remaining.
fn kill_job(job: multitask::JobId) -> Result<u64, i64> {
    if let Some(caller) = multitask::current_user_process_id() {
        if multitask::job_subtree_contains_process(job, caller) {
            return Err(LINUX_EPERM);
        }
    }
    multitask::job_kill_begin(job).map_err(job_error_errno)?;
    let mut pids = [0_u64; KILL_PIDS_PER_ROUND];
    for _ in 0..KILL_ROUNDS {
        let count = multitask::job_collect_members(job, &mut pids);
        if count == 0 { return Ok(0); }
        for &pid in &pids[..count] {
            // A job kill is the policy owner acting, so the ring0 memory-pressure
            // watchdog must see it and defer, exactly as for a process kill.
            if terminate_process_once_and_finalize(pid) {
                crate::oom_watchdog::note_rootd_termination();
            }
        }
    }
    let mut probe = [0_u64; KILL_PIDS_PER_ROUND];
    let live = multitask::job_collect_members(job, &mut probe);
    let mut remaining = live as u64;
    if live == probe.len() {
        if let Ok(info) = multitask::job_info(job) {
            remaining = remaining.max(info.subtree_processes);
        }
    }
    Ok(remaining)
}

fn run_job_op(args: &mut RustosJobArgs, caller: u64) -> Result<Option<PendingJobHandle>, i64> {
    let (job, rights) = multitask::with_process_state_by_pid(caller, |state| {
        state.handles().get_entry(args.job_handle).ok_or(LINUX_EBADF)
            .and_then(|entry| job_authority_from_entry(entry, args.op))
    }).ok_or(LINUX_ESRCH)??;
    // The descriptor retains a complete generation, not a job lifetime pin.
    // Validate liveness without walking the subtree on non-inspection ops.
    let _ = multitask::job_state(job).map_err(job_error_errno)?;
    match args.op {
        JOB_OP_GET_INFO => {
            let info = multitask::job_info(job).map_err(job_error_errno)?;
            args.job = job.to_raw();
            args.parent_job = info.parent.map_or(0, multitask::JobId::to_raw);
            args.state = job_state_code(info.state);
            args.depth = u32::from(info.depth);
            args.processes = info.processes;
            args.subtree_processes = info.subtree_processes;
            args.children = info.children;
            args.kills = info.kills;
            args.rights = rights.bits();
            args.limit_processes = info.limits.processes;
            args.limit_threads = info.limits.threads;
            args.effective_processes = info.effective.processes;
            args.effective_threads = info.effective.threads;
            args.usage_processes = info.usage_processes;
            args.usage_threads = info.usage_threads;
            args.limit_memory_pages = info.limits.memory_pages;
            args.effective_memory_pages = info.effective.memory_pages;
            args.usage_memory_pages = info.usage_memory_pages;
        }
        JOB_OP_SET_LIMITS => {
            let mask = multitask::LimitMask::from_bits(args.limit_mask).ok_or(LINUX_EINVAL)?;
            multitask::job_set_limits(
                job,
                mask,
                multitask::JobLimits {
                    processes: args.limit_processes,
                    threads: args.limit_threads,
                    memory_pages: args.limit_memory_pages,
                },
            )
            .map_err(job_error_errno)?;
            // Report the limits now in force, not the request.
            let info = multitask::job_info(job).map_err(job_error_errno)?;
            args.limit_processes = info.limits.processes;
            args.limit_threads = info.limits.threads;
            args.limit_memory_pages = info.limits.memory_pages;
            args.effective_processes = info.effective.processes;
            args.effective_threads = info.effective.threads;
            args.effective_memory_pages = info.effective.memory_pages;
            args.limit_mask = 0;
        }
        JOB_OP_CREATE_CHILD => {
            let application_realm = args.flags == JOB_CREATE_APPLICATION_REALM;
            if application_realm && (job != multitask::ROOT_JOB
                || args.job_handle != rustos_user_abi::syscall::JOB_BOOTSTRAP_ROOT_FD
                || !rights.contains(JobHandleRights::SET_POLICY)
                || !ipc_ops::process_owns_live_service_endpoint(caller, rustos_user_abi::syscall::IPC_SERVICE_ROOTD)) {
                return Err(LINUX_EPERM);
            }
            let mut pending = PendingJobHandle::reserve(caller)?;
            let child = match args.flags {
                JOB_CREATE_APPLICATION_REALM => multitask::job_create_application_realm(),
                JOB_CREATE_STRICT_CHILD => multitask::job_create_strict_child(job),
                _ => multitask::job_create_child(job),
            }
            .map_err(job_error_errno)?;
            pending.child = Some(child);
            pending.target = Some((child, rights));
            args.result_handle = pending.fd;
            args.job = child.to_raw();
            args.parent_job = job.to_raw();
            args.rights = rights.bits();
            return Ok(Some(pending));
        }
        JOB_OP_DUPLICATE_HANDLE => {
            let requested = attenuated_job_rights(rights, args.rights)?;
            let mut pending = PendingJobHandle::reserve(caller)?;
            pending.target = Some((job, requested));
            args.result_handle = pending.fd;
            args.job = job.to_raw();
            return Ok(Some(pending));
        }
        JOB_OP_OPEN_SUBTREE => {
            let target = multitask::JobId::from_raw(args.job);
            let requested = attenuated_job_rights(rights, args.rights)?;
            // A target outside the subtree, stale, or never existing all answer
            // the same, so a holder learns nothing about jobs it cannot reach.
            if !multitask::job_is_within(job, target) {
                return Err(LINUX_ESRCH);
            }
            let mut pending = PendingJobHandle::reserve(caller)?;
            pending.target = Some((target, requested));
            args.result_handle = pending.fd;
            return Ok(Some(pending));
        }
        JOB_OP_KILL => args.remaining = kill_job(job)?,
        JOB_OP_SET_CRITICAL => {
            let clear = args.flags == JOB_CRITICAL_CLEAR;
            multitask::job_set_critical(job, args.pid, clear).map_err(job_error_errno)?;
            args.job = job.to_raw();
        }
        JOB_OP_WAIT_EVENTS => {
            let mask = if args.limit_mask == 0 { JOB_EVENT_ALL } else { args.limit_mask };
            let ev = multitask::job_wait_events(job, mask, args.limit_threads, args.limit_processes)
                .map_err(job_error_errno)?;
            args.job = job.to_raw();
            args.state = ev.state;
            args.processes = u64::from(ev.events);
            args.kills = ev.event_seq;
            args.remaining = ev.process_exits;
            args.children = ev.empty_events;
            args.subtree_processes = ev.critical_exits;
            args.usage_memory_pages = ev.high_crossings;
            args.effective_memory_pages = ev.max_denials;
            args.limit_mask = 0;
            args.limit_processes = 0;
            args.limit_threads = 0;
        }
        JOB_OP_PROCESS_JOB => {
            if !multitask::job_subtree_contains_process(job, args.pid) {
                // Do not distinguish an absent PID from an out-of-scope one.
                return Err(LINUX_ESRCH);
            }
            // Inspection returns identity only, never a descriptor or authority.
            args.job = multitask::process_job(args.pid).ok_or(LINUX_ESRCH)?.to_raw();
        }
        _ => return Err(LINUX_EINVAL),
    }
    Ok(None)
}

pub(super) fn syscall_linux_rustos_job(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let mut args: RustosJobArgs = read_user_struct(args_ptr)?;
        if !job_args_are_valid(&args) {
            return Err(LINUX_EINVAL);
        }
        let caller = current_user_pid()?;
        validate_user_write_struct::<RustosJobArgs>(args_ptr)?;
        let mut pending = run_job_op(&mut args, caller)?;
        usermem::write_current_user_struct(args_ptr, &args)
            .map_err(user_pointer_error_to_linux_errno)?;
        if let Some(pending) = pending.as_mut() {
            pending.commit()?;
        }
        // The service's single receive loop commits its local grant ledger
        // before it can serve the next launch request. These are wake hints,
        // not evidence that a new grant is available.
        let loader_change = matches!(args.op, JOB_OP_KILL | JOB_OP_DUPLICATE_HANDLE)
            && (args.op != JOB_OP_KILL || args.remaining == 0)
            && ipc_ops::process_owns_live_service_endpoint(caller, linux_abi::IPC_SERVICE_LOADERD);
        let root_change = matches!(args.op, JOB_OP_KILL | JOB_OP_SET_LIMITS)
            && (args.op != JOB_OP_KILL || args.remaining == 0)
            && ipc_ops::process_owns_live_service_endpoint(caller, linux_abi::IPC_SERVICE_ROOTD);
        if loader_change || root_change {
            ipc_ops::notify_application_capacity_release();
        }
        Ok(())
    })())
}


/// Session charging is a separate slow syscall. The kernel stores no
/// component names, performs no policy IPC, and retains no user session IDs:
/// the authenticated rootd supervisor keeps the exact-token ledger.
fn job_session_args_valid(args: &rustos_user_abi::syscall::RustosJobSessionArgs) -> bool {
    use rustos_user_abi::syscall::*;
    let is_provider_op = matches!(
        args.op,
        JOB_SESSION_OP_PROVIDER_CHARGE | JOB_SESSION_OP_PROVIDER_RELEASE
    );
    if args.abi_version != JOB_SESSION_ABI_VERSION
        || args.flags != 0 || args.reserved != 0
        || (is_provider_op && args.job_handle != 0)
        || (!is_provider_op && args.job_handle == 0)
        || args.effective != 0 || args.usage != 0
    {
        return false;
    }
    match args.op {
        JOB_SESSION_OP_INSPECT => args.client_pid == 0 && args.job_id == 0
            && args.limit == 0 && args.provider_pid == 0 && args.token == 0,
        JOB_SESSION_OP_SET_LIMIT => args.client_pid == 0 && args.job_id == 0
            && args.provider_pid == 0 && args.token == 0,
        JOB_SESSION_OP_CHARGE => args.client_pid != 0 && args.job_id != 0
            && args.limit == 0 && args.provider_pid != 0 && args.token != 0,
        JOB_SESSION_OP_RELEASE => args.client_pid == 0 && args.limit == 0
            && args.provider_pid != 0 && args.token != 0,
        JOB_SESSION_OP_DRAIN => args.client_pid == 0 && args.job_id == 0
            && args.limit == 0 && args.token == 0,
        JOB_SESSION_OP_PROVIDER_CHARGE => args.client_pid != 0 && args.job_id == 0
            && args.limit == 0 && args.provider_pid == 0 && args.token == 0,
        JOB_SESSION_OP_PROVIDER_RELEASE => args.client_pid == 0 && args.limit == 0
            && args.provider_pid == 0 && args.token != 0,
        _ => false,
    }
}

fn authorize_direct_session_provider(caller: u64) -> Result<(), i64> {
    // Only `runtimed` uses kernel-direct session nonces here; `vfsd` shares
    // its provider PID with `rootd`'s `ProviderClient` checkpoint nonce
    // watermark and must not mix two independent nonce streams.
    if ipc_ops::live_service_endpoint_owner_and_epoch(
        rustos_user_abi::syscall::IPC_SERVICE_SESSION_RUNTIME,
    )
        .is_some_and(|(owner, _)| owner == caller)
    {
        Ok(())
    } else {
        Err(LINUX_EPERM)
    }
}

/// Per-boot monotonic nonce allocator for direct provider session charges.
/// Serializes only the fast `job_charge_client_session_token` call so
/// concurrent workers never trip `token <= owner.high_watermark`.
static PROVIDER_DIRECT_CHARGE_NONCE: nucleus_core::util::lockdep::TrackedSpinLock<
    u64,
    { nucleus_core::util::lockdep::LockClass::CompatDirectChargeNonce as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(0);

fn execute_job_session(
    args: &mut rustos_user_abi::syscall::RustosJobSessionArgs,
    caller: u64,
) -> Result<(), i64> {
    use rustos_user_abi::syscall::*;
    if matches!(args.op, JOB_SESSION_OP_PROVIDER_CHARGE | JOB_SESSION_OP_PROVIDER_RELEASE) {
        authorize_direct_session_provider(caller)?;
        match args.op {
            JOB_SESSION_OP_PROVIDER_CHARGE => {
                let job = multitask::process_job(args.client_pid).ok_or(LINUX_ESRCH)?;
                let mut nonce_guard = PROVIDER_DIRECT_CHARGE_NONCE.lock();
                let nonce = nonce_guard.checked_add(1).ok_or(LINUX_EOVERFLOW)?;
                let info = multitask::job_charge_client_session_token(
                    caller, nonce, args.client_pid, job,
                ).map_err(job_error_errno)?;
                *nonce_guard = nonce;
                args.provider_pid = caller;
                args.token = nonce;
                args.job_id = info.job.to_raw();
                args.limit = info.limit;
                args.effective = info.effective_limit;
                args.usage = info.usage;
            }
            JOB_SESSION_OP_PROVIDER_RELEASE => {
                let expected = (args.job_id != 0).then(|| multitask::JobId::from_raw(args.job_id));
                let info = multitask::job_release_client_session_token(
                    caller, args.token, expected,
                ).map_err(job_error_errno)?;
                args.provider_pid = caller;
                if let Some(info) = info {
                    args.job_id = info.job.to_raw();
                    args.limit = info.limit;
                    args.effective = info.effective_limit;
                    args.usage = info.usage;
                } else {
                    args.job_id = 0;
                    args.limit = 0;
                    args.effective = 0;
                    args.usage = 0;
                }
            }
            _ => unreachable!(),
        }
        args.client_pid = 0;
        return Ok(());
    }
    let required = match args.op {
        JOB_SESSION_OP_INSPECT => JobHandleRights::INSPECT,
        JOB_SESSION_OP_SET_LIMIT => JobHandleRights::SET_LIMITS,
        JOB_SESSION_OP_CHARGE | JOB_SESSION_OP_RELEASE | JOB_SESSION_OP_DRAIN =>
            JobHandleRights::ACCOUNT_SESSIONS,
        _ => return Err(LINUX_EINVAL),
    };
    let (authority, _) = multitask::with_process_state_by_pid(caller, |state| {
        state.handles().get_entry(args.job_handle)
            .ok_or(LINUX_EBADF)
            .and_then(|entry| job_authority_with_right(entry, required))
    }).ok_or(LINUX_ESRCH)??;
    if matches!(args.op,
        JOB_SESSION_OP_CHARGE | JOB_SESSION_OP_RELEASE | JOB_SESSION_OP_DRAIN
    ) && (authority != multitask::ROOT_JOB || args.job_handle != JOB_BOOTSTRAP_ROOT_FD) {
        return Err(LINUX_EPERM);
    }
    match args.op {
        JOB_SESSION_OP_INSPECT | JOB_SESSION_OP_SET_LIMIT => {
            let info = match args.op {
                JOB_SESSION_OP_INSPECT => multitask::job_session_info(authority),
                _ => multitask::job_set_session_limit(authority, args.limit),
            }.map_err(job_error_errno)?;
            args.job_id = info.job.to_raw();
            args.limit = info.limit;
            args.effective = info.effective_limit;
            args.usage = info.usage;
        }
        JOB_SESSION_OP_CHARGE => {
            let info = multitask::job_charge_client_session_token(
                args.provider_pid, args.token, args.client_pid,
                multitask::JobId::from_raw(args.job_id),
            ).map_err(job_error_errno)?;
            args.job_id = info.job.to_raw();
            args.limit = info.limit;
            args.effective = info.effective_limit;
            args.usage = info.usage;
        }
        JOB_SESSION_OP_RELEASE => {
            let expected = (args.job_id != 0).then(|| multitask::JobId::from_raw(args.job_id));
            let info = multitask::job_release_client_session_token(
                args.provider_pid, args.token, expected,
            ).map_err(job_error_errno)?;
            if let Some(info) = info {
                args.job_id = info.job.to_raw();
                args.limit = info.limit;
                args.effective = info.effective_limit;
                args.usage = info.usage;
            } else {
                args.job_id = 0;
                args.limit = 0;
                args.effective = 0;
                args.usage = 0;
            }
        }
        JOB_SESSION_OP_DRAIN => {
            args.usage = multitask::job_drain_client_session_tokens(
                (args.provider_pid != 0).then_some(args.provider_pid),
            ).map_err(job_error_errno)?;
        }
        _ => return Err(LINUX_EINVAL),
    }
    args.client_pid = 0;
    Ok(())
}

pub(super) fn syscall_linux_rustos_job_session(args_ptr: u64) -> u64 {
    use rustos_user_abi::syscall::RustosJobSessionArgs;
    linux_unit_result((|| {
        let mut args: RustosJobSessionArgs = read_user_struct(args_ptr)?;
        if !job_session_args_valid(&args) {
            return Err(LINUX_EINVAL);
        }
        let caller = current_user_pid()?;
        validate_user_write_struct::<RustosJobSessionArgs>(args_ptr)?;
        execute_job_session(&mut args, caller)?;
        // The kernel owns tokens and watermarks: repeating the same request
        // after ambiguous user copyout never doubles the charge or refund.
        write_user_struct(args_ptr, &args)
    })())
}



fn kmem_class_from_abi(id: u32) -> Option<kernel_mm::api::kmem_charge::Class> {
    use kernel_mm::api::kmem_charge::Class;
    use rustos_user_abi::syscall::*;
    Some(match id {
        JOB_KMEM_CLASS_HANDLE_TABLE => Class::HandleTable,
        JOB_KMEM_CLASS_IPC_ENDPOINT => Class::IpcEndpoint,
        JOB_KMEM_CLASS_PAGE_TABLE => Class::PageTable,
        JOB_KMEM_CLASS_THREAD => Class::Thread,
        JOB_KMEM_CLASS_VMA => Class::Vma,
        JOB_KMEM_CLASS_IPC_MESSAGE => Class::IpcMessage,
        JOB_KMEM_CLASS_DEVICE_BUFFER => Class::DeviceBuffer,
        JOB_KMEM_CLASS_LIBRARY_OBJECT => Class::LibraryObject,
        _ => return None,
    })
}

/// Rights-scoped boxed ProcessObject kmem budget. This is real accounting of
/// exactly one kernel allocation class; it must not be mistaken for a total
/// kernel-memory quota until other allocation/free owners are integrated.
/// The publication gate is within ProcessTable's Job lock, never IPC/TLB.
pub(super) fn syscall_linux_rustos_job_kmem(ptr: u64) -> u64 {
    use rustos_user_abi::syscall::*;
    linux_unit_result((|| {
        let mut args: RustosJobKmemArgs = read_user_struct(ptr)?;
        let class_op = matches!(args.op, JOB_KMEM_OP_INSPECT_CLASS | JOB_KMEM_OP_SET_CLASS_LIMIT);
        let is_total_class = class_op && args.flags == JOB_KMEM_CLASS_TOTAL;
        let flags_ok = if class_op {
            is_total_class || kmem_class_from_abi(args.flags).is_some()
        } else {
            args.flags == 0
        };
        if args.abi_version != JOB_KMEM_ABI_VERSION
            || args.job_handle == 0 || !flags_ok || args.reserved != 0
            || args.usage_process_object_bytes != 0 || args.object_size_bytes != 0
            || args.job != 0
            || !matches!(
                args.op,
                JOB_KMEM_OP_INSPECT | JOB_KMEM_OP_SET_LIMIT
                    | JOB_KMEM_OP_INSPECT_CLASS | JOB_KMEM_OP_SET_CLASS_LIMIT
            )
            || (matches!(args.op, JOB_KMEM_OP_INSPECT | JOB_KMEM_OP_INSPECT_CLASS)
                && args.process_object_max_bytes != 0)
        {
            return Err(LINUX_EINVAL);
        }
        validate_user_write_struct::<RustosJobKmemArgs>(ptr)?;
        let caller = current_user_pid()?;
        let right = if matches!(args.op, JOB_KMEM_OP_INSPECT | JOB_KMEM_OP_INSPECT_CLASS) {
            JobHandleRights::INSPECT
        } else {
            JobHandleRights::SET_LIMITS
        };
        let (job, _) = multitask::with_process_state_by_pid(caller, |state| {
            state.handles().get_entry(args.job_handle).ok_or(LINUX_EBADF)
                .and_then(|entry| job_authority_with_right(entry, right))
        })
        .ok_or(LINUX_ESRCH)??;
        if class_op {
            let (limit, usage) = if is_total_class {
                if args.op == JOB_KMEM_OP_INSPECT_CLASS {
                    multitask::job_kmem_total_info(job)
                } else {
                    multitask::job_set_kmem_total_limit(job, args.process_object_max_bytes)
                }
            } else {
                // `flags` was validated against the known class ids above.
                let class = kmem_class_from_abi(args.flags).ok_or(LINUX_EINVAL)?;
                if args.op == JOB_KMEM_OP_INSPECT_CLASS {
                    multitask::job_kmem_class_info(job, class)
                } else {
                    multitask::job_set_kmem_class_limit(job, class, args.process_object_max_bytes)
                }
            }
            .map_err(job_error_errno)?;
            args.job = job.to_raw();
            args.process_object_max_bytes = limit;
            args.usage_process_object_bytes = usage;
            return write_user_struct(ptr, &args);
        }
        let info = if args.op == JOB_KMEM_OP_INSPECT {
            multitask::job_kmem_info(job)
        } else {
            multitask::job_set_kmem_process_limit(job, args.process_object_max_bytes)
        }
        .map_err(job_error_errno)?;
        args.job = info.job.to_raw();
        args.process_object_max_bytes = info.process_object_limit_bytes;
        args.usage_process_object_bytes = info.usage_process_object_bytes;
        args.object_size_bytes = info.process_object_size;
        write_user_struct(ptr, &args)
    })())
}

/// Memory pressure policy is configured in the Job control path. Hard page
/// admission stays lock-free in kernel-mm; no kernel call to Ring3 happens
/// inside page fault, pager, futex, TLB or scheduler execution paths.
fn job_memory_qos_args_valid(args: &rustos_user_abi::syscall::RustosJobMemoryQosArgs) -> bool {
    use rustos_user_abi::syscall::*;
    if args.abi_version != JOB_MEMORY_QOS_ABI_VERSION
        || args.job_handle == 0
        || args.flags != 0
        || args.reserved != 0
        || args.effective_high_pages != 0
        || args.usage_pages != 0
        || args.high_crossings != 0
    {
        return false;
    }
    match args.op {
        JOB_MEMORY_QOS_OP_INSPECT => args.high_pages == 0 && args.min_pages == 0,
        JOB_MEMORY_QOS_OP_SET => true,
        _ => false,
    }
}

pub(super) fn syscall_linux_rustos_job_memory_qos(ptr: u64) -> u64 {
    use rustos_user_abi::syscall::*;
    linux_unit_result((|| {
        let mut args: RustosJobMemoryQosArgs = read_user_struct(ptr)?;
        if !job_memory_qos_args_valid(&args) {
            return Err(LINUX_EINVAL);
        }
        let caller = current_user_pid()?;
        validate_user_write_struct::<RustosJobMemoryQosArgs>(ptr)?;
        let right = if args.op == JOB_MEMORY_QOS_OP_INSPECT {
            JobHandleRights::INSPECT
        } else {
            JobHandleRights::SET_LIMITS
        };
        let (job, _) = multitask::with_process_state_by_pid(caller, |state| {
            state.handles().get_entry(args.job_handle)
                .ok_or(LINUX_EBADF)
                .and_then(|entry| job_authority_with_right(entry, right))
        })
        .ok_or(LINUX_ESRCH)??;
        let info = if args.op == JOB_MEMORY_QOS_OP_INSPECT {
            multitask::job_memory_qos(job)
        } else {
            multitask::job_set_memory_qos(job, args.high_pages, args.min_pages)
        }
        .map_err(job_error_errno)?;
        args.high_pages = info.high;
        args.min_pages = info.min;
        args.effective_high_pages = info.effective_high;
        args.usage_pages = info.usage;
        args.high_crossings = info.high_events;
        write_user_struct(ptr, &args)
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(op: u16) -> RustosJobArgs {
        RustosJobArgs { abi_version: JOB_ABI_VERSION, op, ..RustosJobArgs::default() }
    }

    #[test]
    fn a_job_request_is_exact_version_with_zero_flags_and_zero_outputs() {
        assert!(job_args_are_valid(&request(JOB_OP_GET_INFO)));
        for bad in [
            RustosJobArgs { abi_version: 0, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { abi_version: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { flags: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { reserved0: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { rights: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { result_handle: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { job: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { parent_job: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { pid: 1, ..request(JOB_OP_GET_INFO) },
            request(JOB_OP_PROCESS_JOB),
            request(u16::MAX),
            RustosJobArgs { state: 1, ..request(JOB_OP_GET_INFO) },
            RustosJobArgs { remaining: 1, ..request(JOB_OP_KILL) },
            RustosJobArgs { kills: 1, ..request(JOB_OP_KILL) },
        ] { assert!(!job_args_are_valid(&bad)); }
        assert!(job_args_are_valid(&RustosJobArgs { rights: 1, ..request(JOB_OP_DUPLICATE_HANDLE) }));
    }

    #[test]
    fn execution_memory_flags_are_create_only_and_exclusive() {
        let valid = |op, flags| job_args_are_valid(&RustosJobArgs { flags, ..request(op) });
        for flags in [JOB_CREATE_APPLICATION_REALM, JOB_CREATE_STRICT_CHILD] {
            assert!(valid(JOB_OP_CREATE_CHILD, flags));
            assert!(!valid(JOB_OP_GET_INFO, flags));
        }
        assert!(!valid(JOB_OP_CREATE_CHILD, JOB_CREATE_APPLICATION_REALM | JOB_CREATE_STRICT_CHILD));
        assert!(!valid(JOB_OP_CREATE_CHILD, 1 << 2));
    }

    #[test]
    fn job_operations_require_typed_operation_specific_rights() {
        let table = multitask::HandleTable::new();
        assert_eq!(job_authority_from_entry(table.get_entry(0).unwrap(), JOB_OP_GET_INFO), Err(LINUX_EBADF));
        let entry = multitask::HandleEntry::new_with_rights(
            multitask::KernelHandle::Job(multitask::ROOT_JOB),
            HandleRights::Job(JobHandleRights::INSPECT), 0, 0,
        );
        assert_eq!(job_authority_from_entry(&entry, JOB_OP_GET_INFO), Ok((multitask::ROOT_JOB, JobHandleRights::INSPECT)));
        assert!(job_authority_from_entry(&entry, JOB_OP_PROCESS_JOB).is_ok());
        for op in [JOB_OP_CREATE_CHILD, JOB_OP_KILL, JOB_OP_DUPLICATE_HANDLE] {
            assert_eq!(job_authority_from_entry(&entry, op), Err(LINUX_EPERM));
        }
        assert_eq!(job_authority_from_entry(&entry, u16::MAX), Err(LINUX_EINVAL));
    }

    #[test]
    fn job_inspection_and_publication_keep_their_source_boundary_guards() {
        // Source witness, not a native user-copy fault injection test.
        let source = include_str!("job_ops.rs").split("#[cfg(test)]").next().unwrap();
        let inspect = source.split_once("JOB_OP_PROCESS_JOB => {").unwrap().1;
        let guard = inspect.find("if !multitask::job_subtree_contains_process(job, args.pid)").unwrap();
        assert!(guard < inspect.find("multitask::process_job(args.pid)").unwrap());
        let syscall = source.split_once("pub(super) fn syscall_linux_rustos_job(").unwrap().1;
        let copyout = syscall.find("usermem::write_current_user_struct(args_ptr, &args)").unwrap();
        assert!(syscall.find("run_job_op(&mut args, caller)").unwrap() < copyout);
        assert!(copyout < syscall.find("pending.commit()").unwrap());
        let commit = source.split_once("fn commit(&mut self)").unwrap().1.split_once("impl Drop").unwrap().0;
        assert!(commit.contains("self.committed = true;"));
        assert!(commit.contains("self.child = None;"));
        let rollback = source.split_once("impl Drop for PendingJobHandle").unwrap().1
            .split_once("fn job_state_code").unwrap().0;
        assert!(rollback.find("cancel_reservations(self.reservation").unwrap()
            < rollback.find("multitask::job_kill_begin(child)").unwrap());
    }

    #[test]
    fn opening_a_subtree_job_names_a_target_and_needs_the_duplicate_right() {
        let open = RustosJobArgs { job: 7, rights: 1, ..request(JOB_OP_OPEN_SUBTREE) };
        assert!(job_args_are_valid(&open));
        assert!(!job_args_are_valid(&RustosJobArgs { job: 0, ..open }), "a target id is required");
        assert!(!job_args_are_valid(&RustosJobArgs { pid: 1, ..open }));
        // The target id is an input only for this op; every other op still
        // rejects a non-zero `job` as a stale output.
        assert!(!job_args_are_valid(&RustosJobArgs { job: 7, ..request(JOB_OP_KILL) }));
        assert_eq!(required_job_right(JOB_OP_OPEN_SUBTREE), Ok(JobHandleRights::DUPLICATE));
    }

    #[test]
    fn opening_a_subtree_job_checks_scope_before_reserving_and_never_widens_rights() {
        let source = include_str!("job_ops.rs").split("#[cfg(test)]").next().unwrap();
        let open = source.split_once("JOB_OP_OPEN_SUBTREE => {").unwrap().1
            .split_once("JOB_OP_KILL =>").unwrap().0;
        let attenuate = open.find("attenuated_job_rights(rights, args.rights)?").unwrap();
        let scope = open.find("multitask::job_is_within(job, target)").unwrap();
        let reserve = open.find("PendingJobHandle::reserve(caller)?").unwrap();
        assert!(attenuate < reserve && scope < reserve);
        assert!(open.contains("Err(LINUX_ESRCH)"), "out-of-scope targets must not be distinguishable");
    }

    #[test]
    fn set_limits_needs_the_set_limits_right_and_a_known_nonempty_mask() {
        assert_eq!(required_job_right(JOB_OP_SET_LIMITS), Ok(JobHandleRights::SET_LIMITS));
        let set = RustosJobArgs { limit_mask: 1, limit_processes: 4, ..request(JOB_OP_SET_LIMITS) };
        assert!(job_args_are_valid(&set));
        assert!(job_args_are_valid(&RustosJobArgs { limit_mask: 3, ..set }));
        assert!(job_args_are_valid(&RustosJobArgs { limit_mask: 4, limit_memory_pages: 9, ..set }));
        for bad in [
            RustosJobArgs { limit_mask: 0, ..set },
            RustosJobArgs { limit_mask: 1 << 3, ..set },
            RustosJobArgs { limit_mask: 1 << 31, ..set },
            RustosJobArgs { reserved1: 1, ..set },
            RustosJobArgs { effective_processes: 1, ..set },
            RustosJobArgs { usage_threads: 1, ..set },
            RustosJobArgs { effective_memory_pages: 1, ..set },
            RustosJobArgs { usage_memory_pages: 1, ..set },
            RustosJobArgs { pid: 1, ..set },
            RustosJobArgs { rights: 1, ..set },
        ] {
            assert!(!job_args_are_valid(&bad));
        }
    }

    #[test]
    fn limit_fields_are_zero_inputs_for_every_op_except_set_limits() {
        for op in [JOB_OP_GET_INFO, JOB_OP_CREATE_CHILD, JOB_OP_KILL, JOB_OP_DUPLICATE_HANDLE] {
            assert!(job_args_are_valid(&request(op)) || op == JOB_OP_DUPLICATE_HANDLE);
            for bad in [
                RustosJobArgs { limit_mask: 1, ..request(op) },
                RustosJobArgs { limit_processes: 1, ..request(op) },
                RustosJobArgs { limit_threads: 1, ..request(op) },
                RustosJobArgs { limit_memory_pages: 1, ..request(op) },
            ] {
                assert!(!job_args_are_valid(&bad), "op {op} must not accept limit inputs");
            }
        }
    }

    #[test]
    fn set_limits_reports_the_limits_in_force_after_validating_the_mask() {
        let source = include_str!("job_ops.rs").split("#[cfg(test)]").next().unwrap();
        let set = source.split_once("JOB_OP_SET_LIMITS => {").unwrap().1
            .split_once("JOB_OP_CREATE_CHILD =>").unwrap().0;
        let mask = set.find("LimitMask::from_bits(args.limit_mask)").unwrap();
        let apply = set.find("multitask::job_set_limits(").unwrap();
        let report = set.find("let info = multitask::job_info(job)").unwrap();
        assert!(mask < apply && apply < report, "validate, apply, then report what is now in force");
    }

    #[test]
    fn job_handle_duplication_cannot_widen_or_accept_unknown_rights() {
        let rights = JobHandleRights::INSPECT.union(JobHandleRights::DUPLICATE);
        assert_eq!(attenuated_job_rights(rights, JobHandleRights::INSPECT.bits()), Ok(JobHandleRights::INSPECT));
        assert_eq!(attenuated_job_rights(rights, JobHandleRights::KILL.bits()), Err(LINUX_EPERM));
        assert_eq!(attenuated_job_rights(rights, 1 << 11), Err(LINUX_EINVAL));
    }

    #[test]
    fn job_errors_map_to_distinct_errnos() {
        assert_eq!(job_error_errno(multitask::JobError::Stale), LINUX_ESRCH);
        assert_eq!(job_error_errno(multitask::JobError::Killing), LINUX_EBUSY);
        assert_eq!(job_error_errno(multitask::JobError::Full), LINUX_EAGAIN);
        assert_eq!(job_error_errno(multitask::JobError::Root), LINUX_EPERM);
    }

    #[test]
    fn job_states_have_stable_wire_codes() {
        assert_eq!(job_state_code(multitask::JobState::Live), JOB_STATE_LIVE);
        assert_eq!(job_state_code(multitask::JobState::Killing), JOB_STATE_KILLING);
    }

    #[test]
    fn the_root_job_wire_id_matches_the_kernel_root() {
        assert_eq!(multitask::ROOT_JOB.to_raw(), rustos_user_abi::syscall::JOB_ID_ROOT);
    }
}
// RING3-MIGRATION-REFERENCE END: rootd-owned job broker.
