//! Transactional loader and fork broker operations for Linux and Windows tasks.
//!
//! - **Owner:** Compat owns privileged process substrate brokerage;
//!   `loaderd`/`procd` own parsing and lifecycle policy.
//! - **Boundary:** User requests, service replies, executable mappings,
//!   initial registers, handles, and claimed process identities are untrusted.
//! - **Lifecycle:** Prepare a suspended target, bind the exact requester and
//!   loader epoch, stage mappings, commit once, activate, or retire/rollback.
//! - **Concurrency:** Broker sessions are generation-bound and never expose a
//!   partially initialized runnable task.
//! - **Failure:** Requester/service exit, restart, mapping failure, timeout,
//!   cancellation, and duplicate commit retire staged authority exactly once.
//! - **Forbidden:** No runnable-before-commit child, raw image parsing in
//!   ring0, pathname authority, or stale prepare-session reuse.
//! - **Evidence:** `deferred-process-activation`,
//!   `atomic-process-activation-batch`, `loader-request-authority`,
//!   `post-init-service-authority`, and `remote-file-map`.
use super::*;

mod activation_batch;
mod authority;
mod deferred_activation;
mod exec_broker;
mod fork;
mod fork_call;
mod image_mapping;
mod job_placement;
mod prepare_staging;
mod scheduling_context_grants;
mod validation;

pub(super) use activation_batch::syscall_linux_rustos_proc_activate_batch_broker;
pub(super) use exec_broker::{
    apply_pending_exec_transition, authorize_exec_ticket_for_current, cancel_exec_ticket_direct,
    syscall_linux_rustos_proc_authorize_exec_broker, syscall_linux_rustos_proc_cancel_exec_broker,
    syscall_linux_rustos_proc_exec_target_broker,
};
pub(super) use fork_call::ForkCall;
pub(super) use prepare_staging::{
    syscall_linux_rustos_proc_map_data_broker, syscall_linux_rustos_proc_map_file_batch_broker,
    syscall_linux_rustos_proc_map_file_broker, syscall_linux_rustos_proc_map_zeroed_broker,
    syscall_linux_rustos_proc_set_linux_runtime_broker,
    syscall_linux_rustos_proc_set_windows_runtime_broker,
};
pub(super) use validation::process_spawn_error_to_linux_errno;

use exec_broker::{
    cleanup_exec_state_for_process, cleanup_exec_state_for_thread, has_exec_ticket,
};
#[cfg(test)]
use exec_broker::{exec_prepare_ticket_matches, exec_refusal_errno};
use image_mapping::{
    address_space_from_mappings, exec_private_ranges, map_windows_kuser,
    prepare_linux_process_from_state, PinnedFileBacking,
};
#[cfg(test)]
use image_mapping::{
    executable_snapshot_is_immutable, immutable_file_prefix, validate_complete_file_copy,
    validate_file_mapping_len,
};
use validation::{
    current_process_can_load, current_process_can_policy, process_load_error_to_linux_errno,
    read_exec_vectors, read_user_text, requester_owns_live_spawn_role,
    user_registers_to_task_registers,
};
#[cfg(test)]
use validation::{linux_tls_fields_valid, user_span_in_window};

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use authority::{current_loader_process_id, prepare_owned_by};
use core::sync::atomic::{AtomicU64, Ordering};
use heapless::index_map::FnvIndexMap;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

use crate::user::handles::KernelHandle;
use crate::user::memfd::MemfdHandle;
use rustos_user_abi::syscall::{
    loader_service_role_allows_operation, RustosProcAbortBrokerArgs, RustosProcActivateBrokerArgs,
    RustosProcAuthorizeExecBrokerArgs, RustosProcCancelExecBrokerArgs, RustosProcCommitBrokerArgs,
    RustosProcExecTargetBrokerArgs, RustosProcForkBrokerArgs, RustosProcMapDataBrokerArgs,
    RustosProcMapFileBatchBrokerArgs, RustosProcMapFileBrokerArgs, RustosProcMapZeroedBrokerArgs,
    RustosProcPrepareBrokerArgs, RustosProcSetLinuxRuntimeBrokerArgs,
    RustosProcSetWindowsRuntimeBrokerArgs, RustosProcSignalQueueBrokerArgs,
    RustosProcValidateDeferredSpawnBrokerArgs, RustosUserRegisters, ServiceCapability,
    IPC_SERVICE_INITD, IPC_SERVICE_ROOTD, IPC_SERVICE_SESSIOND, LOADER_SPAWN_ARG_BYTES,
    LOADER_SPAWN_ENV_BYTES, LOADER_SPAWN_FLAG_DEFER_START, LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF,
    LOADER_SPAWN_MAX_ARG_COUNT, LOADER_SPAWN_MAX_ENV_COUNT, PROC_BROKER_ABI_VERSION,
    PROC_BROKER_BATCH_CAPACITY, PROC_BROKER_FORMAT_ELF64, PROC_BROKER_FORMAT_PE64,
    PROC_BROKER_LINUX_INTERP_PATH_CAPACITY, PROC_BROKER_MAP_EXEC, PROC_BROKER_MAP_PRIVATE,
    PROC_BROKER_MAP_READ, PROC_BROKER_MAP_WRITE, PROC_BROKER_PREPARE_FLAG_EXEC_TICKET,
    PROC_BROKER_USER_SPACE_BASE, PROC_BROKER_USER_SPACE_END_EXCLUSIVE,
};

const PAGE_SIZE: u64 = 4096;
const SPAWN_FLAG_LOGICAL_ADMIN: u64 = 1;
const MAX_PROC_PREPARES: usize = 128;
/// One entry per initialized 4 KiB page of a PE image (the loader coalesces
/// zero-fill runs), so this bounds the copied payload at 64 MiB per prepare;
/// a 31 MiB packed executable needs about 7,700 entries.
const MAX_MAPPINGS_PER_PREPARE: usize = 16384;
const MAX_DEFERRED_ACTIVATIONS: usize = 128;

static NEXT_PREPARE_HANDLE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
enum MappingEntry {
    File {
        backing: PinnedFileBacking,
        file_offset: u64,
        file_len: u64,
        target_addr: u64,
        mem_len: u64,
        flags: u64,
    },
    Zeroed {
        target_addr: u64,
        mem_len: u64,
        flags: u64,
    },
    Data {
        target_addr: u64,
        mem_len: u64,
        flags: u64,
        data_offset: u64,
        data: Vec<u8>,
    },
}

struct ProcPrepareState {
    owner_pid: u64,
    format: u16,
    stack_top: u64,
    exec_ticket: Option<u64>,
    /// Exact identity resolved from CREATE_PROCESS authority at prepare time.
    job: Option<multitask::JobId>,
    #[allow(
        clippy::vec_box,
        reason = "mapping entries may carry a page payload; stable indirection avoids copying page-sized records when the bounded vector grows"
    )]
    mappings: Vec<Box<MappingEntry>>,
    windows_runtime: Option<crate::user::process::WindowsProcessLoaderRuntime>,
    linux_runtime: Option<(crate::user::linux::LinuxProcessImageInfo, u64)>,
}

type ProcPrepareRegistry = FnvIndexMap<u64, ProcPrepareState, MAX_PROC_PREPARES>;
#[derive(Debug, Eq, PartialEq)]
struct DeferredActivationAuthority {
    owner: multitask::ProcessIdentity,
    target: multitask::ProcessIdentity,
    qualification_required: bool,
}

type DeferredActivationRegistry =
    FnvIndexMap<u64, DeferredActivationAuthority, MAX_DEFERRED_ACTIVATIONS>;

static PROC_PREPARES: TrackedSpinLock<
    ProcPrepareRegistry,
    { LockClass::ProcBrokerRegistry as u8 },
> = TrackedSpinLock::new(FnvIndexMap::new());
static DEFERRED_ACTIVATIONS: TrackedSpinLock<
    DeferredActivationRegistry,
    { LockClass::ProcBrokerRegistry as u8 },
> = TrackedSpinLock::new(FnvIndexMap::new());

pub(super) fn syscall_linux_rustos_scheduling_context_grant_broker(args_ptr: u64) -> u64 {
    scheduling_context_grants::grant(args_ptr)
}

pub(super) fn consume_direct_bootstrap_scheduling_context(
    requester_pid: u64,
    exec_path: &str,
) -> Result<rustos_user_abi::syscall::RustosSchedulingContextPolicy, i64> {
    scheduling_context_grants::consume_direct_bootstrap(requester_pid, exec_path)
}

/// Shared typed descriptor admission for rootd's pre-loader bootstrap and the
/// ordinary loader prepare transaction. Neither path can mint job authority.
pub(super) fn resolve_spawn_job_descriptor(
    owner: u64,
    descriptor: u64,
) -> Result<multitask::JobId, i64> {
    job_placement::resolve_descriptor(owner, descriptor)
}

fn current_loader_and_args<T: Copy + Default>(args_ptr: u64) -> LinuxResult<(u64, T)> {
    let loader_pid = current_loader_process_id().ok_or(LINUX_EPERM)?;
    let args = read_user_struct_as(args_ptr)?;
    Ok((loader_pid, args))
}

fn with_owned_prepare_mut<R>(
    prepare_handle: u64,
    loader_pid: u64,
    f: impl FnOnce(&mut ProcPrepareState) -> LinuxResult<R>,
) -> LinuxResult<R> {
    let mut prepares = PROC_PREPARES.lock();
    let state = prepares.get_mut(&prepare_handle).ok_or(LINUX_EINVAL)?;
    if !prepare_owned_by(state, loader_pid) {
        return Err(LINUX_EPERM);
    }
    f(state)
}

pub(super) fn syscall_linux_rustos_proc_prepare_broker(args_ptr: u64) -> u64 {
    linux_result((|| {
        let (loader_pid, args): (u64, RustosProcPrepareBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        if !job_placement::prepare_shape_valid(&args) {
            return Err(LINUX_EINVAL);
        }
        let job = job_placement::resolve_prepare_job(loader_pid, &args)?;
        let exec_ticket =
            (args.flags & PROC_BROKER_PREPARE_FLAG_EXEC_TICKET != 0).then_some(args.reserved0);
        if let Some(ticket) = exec_ticket
            && !has_exec_ticket(ticket)
        {
            return Err(LINUX_EPERM);
        }
        // The PROCESS_LOADER capability is the prepare authority. Loaderd already
        // completed image-format admission in ring3; a loaderd -> procd policy
        // call here can close a synchronous procd -> loaderd -> procd cycle when
        // an exec races an ordinary spawn.
        let owner_pid = loader_pid;
        {
            let prepares = PROC_PREPARES.lock();
            proc_prepare_publication_status(
                multitask::is_user_process_exiting(owner_pid),
                prepares.len(),
            )?;
        }
        // Allocate all pointer slots before publication. Mapping payloads are
        // individually allocated before taking the registry lock, so subsequent
        // append operations cannot enter the allocator while holding it.
        let mut mappings = Vec::new();
        mappings
            .try_reserve_exact(MAX_MAPPINGS_PER_PREPARE)
            .map_err(|_| LINUX_ENOMEM)?;
        let state = ProcPrepareState {
            owner_pid,
            format: args.format,
            stack_top: args.stack_top,
            exec_ticket,
            job,
            mappings,
            windows_runtime: None,
            linux_runtime: None,
        };
        let mut prepares = PROC_PREPARES.lock();
        proc_prepare_publication_status(
            multitask::is_user_process_exiting(owner_pid),
            prepares.len(),
        )?;
        let handle = allocate_prepare_handle(&prepares).ok_or(LINUX_EAGAIN)?;
        match prepares.insert(handle, state) {
            Ok(None) => {}
            Ok(Some(replaced)) => {
                drop(prepares);
                drop(replaced);
                return Err(LINUX_EAGAIN);
            }
            Err((_handle, rejected)) => {
                drop(prepares);
                drop(rejected);
                return Err(LINUX_EAGAIN);
            }
        }
        drop(prepares);
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "proc-prepare-published",
            handle,
            u64::from(args.format),
        );
        Ok(handle)
    })())
}

pub(super) fn syscall_linux_rustos_proc_commit_broker(args_ptr: u64) -> u64 {
    linux_result((|| {
        let (loader_pid, args): (u64, RustosProcCommitBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        const KNOWN_SPAWN_FLAGS: u64 = SPAWN_FLAG_LOGICAL_ADMIN
            | LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF as u64
            | LOADER_SPAWN_FLAG_DEFER_START as u64;
        if args.requester_pid == 0
            || args.prepare_handle == 0
            || args.flags & !KNOWN_SPAWN_FLAGS != 0
            || args.flags & LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF as u64 != 0
                && args.flags & LOADER_SPAWN_FLAG_DEFER_START as u64 != 0
        {
            return Err(LINUX_EINVAL);
        }
        if multitask::is_user_process_exiting(args.requester_pid) {
            return Err(LINUX_ESRCH);
        }
        if !requester_owns_live_spawn_role(args.requester_pid) {
            return Err(LINUX_EPERM);
        }
        let state = {
            let mut prepares = PROC_PREPARES.lock();
            match prepares.get(&args.prepare_handle) {
                None => return Err(LINUX_EINVAL),
                Some(s) if !prepare_owned_by(s, loader_pid) => return Err(LINUX_EPERM),
                Some(s) if s.exec_ticket.is_some() => return Err(LINUX_EPERM),
                _ => {}
            }
            prepares.remove(&args.prepare_handle).ok_or(LINUX_EINVAL)?
        };
        if !matches!(
            (
                state.format,
                state.linux_runtime.is_some(),
                state.windows_runtime.is_some(),
            ),
            (PROC_BROKER_FORMAT_ELF64, true, false) | (PROC_BROKER_FORMAT_PE64, false, true)
        ) {
            return Err(LINUX_EINVAL);
        }
        let vectors = read_exec_vectors(
            args.exec_path_ptr,
            args.exec_path_len,
            args.argv_ptr,
            args.envp_ptr,
        )?;
        let exec_path = vectors.exec_path;
        let scheduling_policy = scheduling_context_grants::consume(
            args.scheduling_context,
            args.requester_pid,
            exec_path.as_str(),
        )?;
        let qualification_required = false;
        let argv_refs = vectors.argv.iter().map(String::as_str).collect::<Vec<_>>();
        let env_refs = vectors.env.iter().map(String::as_str).collect::<Vec<_>>();
        let linux_launch = crate::user::linux::LinuxProcessLaunch {
            exec_path: &exec_path,
            argv: argv_refs.as_slice(),
            env: env_refs.as_slice(),
        };
        let job = job_placement::spawn_job(state.job, args.requester_pid)?;
        let spawn_transaction =
            crate::user::process::reserve_process_spawn_transaction_in(Some(job))
                .map_err(process_load_error_to_linux_errno)?;
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "proc-commit-address-space-begin",
            args.prepare_handle,
            state.mappings.len() as u64,
        );
        let mut address_space = address_space_from_mappings(&state.mappings, Some(job))?;
        if let Some(kuser) = state
            .windows_runtime
            .as_ref()
            .map(|loader| loader.runtime.kuser_shared_data_address)
            .filter(|address| *address != 0)
        {
            map_windows_kuser(&mut address_space, kuser)?;
        }
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "proc-commit-address-space-done",
            args.prepare_handle,
            state.mappings.len() as u64,
        );
        let session = if args.console_session == 0 {
            multitask::current_user_snapshot()
                .ok_or(LINUX_EINVAL)?
                .console_session()
        } else {
            crate::io::session::ConsoleSessionHandle::from_raw(args.console_session)
        };
        let logical_admin = args.flags & SPAWN_FLAG_LOGICAL_ADMIN != 0;
        let launch = crate::user::process::ProcessLaunchOptions {
            registers: crate::user::process::ProcessStartRegisters::new(),
            linux: linux_launch,
            console_session: session,
            logical_admin,
            root_job_authority: false,
        };
        let prepared = match state.format {
            PROC_BROKER_FORMAT_ELF64 => prepare_linux_process_from_state(
                &state.mappings,
                state.linux_runtime,
                state.stack_top,
                address_space,
                launch,
            )?,
            PROC_BROKER_FORMAT_PE64 => {
                let mut metadata = state.windows_runtime.ok_or(LINUX_EINVAL)?;
                metadata.runtime.ki_user_exception_dispatcher =
                    crate::user::syscall::windows::find_ntdll_export_in_address_space(
                        &metadata.runtime,
                        &address_space,
                        "KiUserExceptionDispatcher",
                    )
                    .unwrap_or(0);
                crate::user::process::prepare_windows_process_with_address_space(
                    metadata,
                    address_space,
                    launch,
                    state.stack_top,
                )
                .map_err(process_load_error_to_linux_errno)?
            }
            _ => return Err(LINUX_EINVAL),
        };
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "proc-commit-prepare-done",
            args.prepare_handle,
            state.format as u64,
        );
        let prepared = crate::user::process::bind_prepared_spawn(prepared, spawn_transaction);
        let spawn_fn: fn(
            crate::user::process::PreparedSpawnImage,
            u64,
            rustos_user_abi::syscall::RustosSchedulingContextPolicy,
        ) -> Result<
            crate::user::process::SpawnedProcess,
            crate::user::process::ProcessLoadError,
        > = if spawn_starts_suspended(state.format, args.flags) {
            crate::user::process::spawn_prepared_process_suspended_with_scheduling_context
        } else if args.flags & LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF as u64 != 0 {
            crate::user::process::spawn_prepared_process_with_scheduling_context
        } else {
            crate::user::process::spawn_prepared_process_for_loader_reply_with_scheduling_context
        };
        let spawned = spawn_fn(prepared, args.weight_micros, scheduling_policy)
            .map_err(process_load_error_to_linux_errno)?;
        let target_identity = multitask::live_user_process_identity_by_pid(spawned.pid);
        if state.format == PROC_BROKER_FORMAT_ELF64 {
            // Best effort: the resident private image pages become ordinary
            // VMAs so a later `fork` shares them copy-on-write.
            super::mm_broker_ops::publish_exec_image_regions(
                spawned.pid,
                &exec_private_ranges(&state.mappings, state.stack_top),
            );
        }
        if args.flags & LOADER_SPAWN_FLAG_DEFER_START as u64 != 0 {
            register_deferred_activation(
                args.requester_pid,
                spawned.pid,
                qualification_required,
            )?;
        } else if spawn_publishes_before_running(state.format) {
            // Regions are published above; only now may the child run, so its
            // own mprotect/munmap (ld.so RELRO) cannot precede the VMAs.
            activate_published_spawn(
                spawned.pid,
                args.flags & LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF as u64 != 0,
                multitask::activate_suspended_user_task,
                multitask::set_next_spawn_pick_hint,
                |pid| {
                    abort_or_terminate_spawn(target_identity, pid);
                },
            )?;
        }
        Ok(spawned.pid)
    })())
}

/// ELF64 images publish their exec image VMAs after the spawn, so the task must
/// not be runnable until that publication is done.
fn spawn_publishes_before_running(format: u16) -> bool {
    format == PROC_BROKER_FORMAT_ELF64
}

fn spawn_starts_suspended(format: u16, flags: u64) -> bool {
    flags & LOADER_SPAWN_FLAG_DEFER_START as u64 != 0 || spawn_publishes_before_running(format)
}

/// Starts a spawn that was created suspended and whose image regions are
/// published. A vanished target (killed meanwhile) is torn down exactly once
/// and reported as ESRCH.
fn activate_published_spawn(
    pid: u64,
    immediate_handoff: bool,
    activate: impl FnOnce(u64) -> bool,
    hint: impl FnOnce(u64),
    terminate: impl FnOnce(u64),
) -> Result<(), i64> {
    if !activate(pid) {
        terminate(pid);
        return Err(LINUX_ESRCH);
    }
    if immediate_handoff {
        hint(pid);
    }
    Ok(())
}

/// Aborts a still-suspended spawn target by exact identity, falling back to
/// `terminate_user_process` only if the exact same incarnation is still live
/// (e.g., it was concurrently activated before rollback ran).
fn abort_or_terminate_spawn(
    target_identity: Option<multitask::ProcessIdentity>,
    target_pid: u64,
) {
    let Some(identity) = target_identity else {
        return;
    };
    if !multitask::abort_suspended_user_process(identity)
        && multitask::live_user_process_identity_by_pid(target_pid) == Some(identity)
    {
        let _ = multitask::terminate_user_process(target_pid);
    }
}

/// Records the one authority that may later start a process created suspended:
/// its creator (`requester_pid`) and the exact target incarnation. Both the
/// loader path and the rootd bootstrap spawn register here, and both start the
/// process through `activate_deferred`, so there is one place that checks
/// "only the creator, only this incarnation, only once". On any failure the
/// still-suspended target is aborted, never left parked.
pub(in crate::user::syscall::linux) fn register_deferred_activation(
    requester_pid: u64,
    target_pid: u64,
    qualification_required: bool,
) -> Result<(), i64> {
    let Some(target) = multitask::live_user_process_identity_by_pid(target_pid) else {
        return Err(LINUX_ESRCH);
    };
    let terminate = || abort_or_terminate_spawn(Some(target), target_pid);
    let Some(owner) = multitask::live_user_process_identity_by_pid(requester_pid) else {
        terminate();
        return Err(LINUX_ESRCH);
    };
    let authority = DeferredActivationAuthority {
        owner,
        target,
        qualification_required,
    };
    let mut activations = DEFERRED_ACTIVATIONS.lock();
    if activations.len() >= MAX_DEFERRED_ACTIVATIONS || activations.contains_key(&target_pid) {
        drop(activations);
        terminate();
        return Err(LINUX_EAGAIN);
    }
    if activations.insert(target_pid, authority).is_err() {
        drop(activations);
        terminate();
        return Err(LINUX_EAGAIN);
    }
    drop(activations);
    // Close the requester-exit race on both sides of publication: cleanup
    // either observes the new entry, or this recheck consumes it and retires
    // the still-suspended target.
    if multitask::live_user_process_identity_by_pid(requester_pid) != Some(owner) {
        DEFERRED_ACTIVATIONS.lock().remove(&target_pid);
        terminate();
        return Err(LINUX_ESRCH);
    }
    Ok(())
}

pub(super) fn syscall_linux_rustos_proc_activate_broker(args_ptr: u64) -> u64 {
    // Rootd may exercise its own exact deferred grant without waiting on
    // loaderd, which may itself be waiting for rootd's policy receiver.
    let loader = current_process_can_load();
    let supervisor = if loader {
        None
    } else {
        ipc_ops::current_process_with_service_capability(ServiceCapability::RootSupervisor)
    };
    if !loader && supervisor.is_none() {
        return linux_errno(LINUX_EPERM);
    }
    let args: RustosProcActivateBrokerArgs = match read_user_struct_as(args_ptr) {
        Ok(args) => args,
        Err(errno) => return linux_errno(errno),
    };
    if args.abi_version != PROC_BROKER_ABI_VERSION
        || args.reserved0 != 0
        || args.flags != 0
        || args.target_pid == 0
        || args.requester_pid == 0
    {
        return linux_errno(LINUX_EINVAL);
    }
    if !activation_requester_allowed(loader, supervisor, args.requester_pid) {
        return linux_errno(LINUX_EPERM);
    }
    match activate_deferred(args.requester_pid, args.target_pid) {
        Ok(()) => 0,
        Err(errno) => linux_errno(errno),
    }
}

fn activation_requester_allowed(loader: bool, supervisor: Option<u64>, requester: u64) -> bool {
    loader || supervisor == Some(requester)
}

/// Starts a process that was created suspended and registered with
/// `register_deferred_activation`. `requester_pid` must be the creator and
/// `target_pid` the exact registered incarnation; the authority is consumed
/// once, atomically with the runnable publication.
pub(in crate::user::syscall::linux) fn activate_deferred(
    requester_pid: u64,
    target_pid: u64,
) -> Result<(), i64> {
    // Requester policy identity is not loaderd's identity. These observations
    // do not replace the original physical Cohort/readers retained by PS.
    let (owner, target) = match resolve_deferred_activation_identities(
        requester_pid,
        target_pid,
        multitask::live_user_process_identity_by_pid,
    ) {
        Ok(identities) => identities,
        Err(errno) => return Err(errno),
    };
    let mut qualification_armed = false;
    let mut callback_seen = false;
    let mut failure = LINUX_ESRCH;
    let activated = multitask::activate_suspended_user_tasks_with_commit(
        core::slice::from_ref(&target_pid),
        || {
            // Bounded permission transfer AFTER PS retains the original caller
            // and targets. Cleanup competes at this SAME registry leaf, not in
            // an unprotected gap between copied preflight and consumption.
            callback_seen = true;
            let mut activations = DEFERRED_ACTIVATIONS.lock();
            if !deferred_spawn_authority_matches(&activations, target_pid, owner, target) {
                failure = LINUX_EPERM;
                return None;
            }
            let Some(required) = activations
                .get(&target_pid)
                .map(|authority| authority.qualification_required)
            else {
                failure = LINUX_EPERM;
                return None;
            };
            qualification_armed =
                match super::smp_qualification_ops::prepare_smp_qualification_activation(
                    owner, target, required,
                ) {
                    Ok(armed) => armed,
                    Err(errno) => {
                        failure = errno;
                        return None;
                    }
                };
            let grant = deferred_activation::take_exact::<1, _, MAX_DEFERRED_ACTIVATIONS>(
                &mut activations,
                core::slice::from_ref(&target_pid),
                |_, authority| {
                    deferred_activation_identities_match(
                        &authority.owner,
                        &authority.target,
                        &owner,
                        &target,
                    )
                },
            );
            drop(activations);
            let Some(grant) = grant else {
                if qualification_armed {
                    super::smp_qualification_ops::abort_smp_qualification_activation(target);
                    qualification_armed = false;
                }
                failure = LINUX_EPERM;
                return None;
            };
            Some(grant)
        },
    );
    if !activated {
        // Registry/qualification refusal did not consume any authority.
        if callback_seen {
            return Err(failure);
        }
        // No runnable effect preceded refusal. Remove only OUR still-pending
        // original record; cleanup or another accepted activation may have won.
        let removed = {
            let mut activations = DEFERRED_ACTIVATIONS.lock();
            let removed =
                if deferred_spawn_authority_matches(&activations, target_pid, owner, target) {
                    activations.remove(&target_pid)
                } else {
                    None
                };
            drop(activations);
            removed
        };
        if qualification_armed {
            super::smp_qualification_ops::abort_smp_qualification_activation(target);
        }
        if removed.is_some() {
            abort_or_terminate_spawn(Some(target), target_pid);
        }
        return Err(failure);
    }
    // Permission was moved once, not copied; the SAME grant and original PS
    // Cohort survived all runnable publication. No registry raw lock crossed PS.
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "proc-activate-committed",
        target_pid,
        requester_pid,
    );
    Ok(())
}

pub(super) fn syscall_linux_rustos_proc_validate_deferred_spawn_broker(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let args: RustosProcValidateDeferredSpawnBrokerArgs =
            require_capability_and_read_args_as(ServiceCapability::RootSupervisor, args_ptr)?;
        if args.abi_version != PROC_BROKER_ABI_VERSION
            || args.reserved0 != 0
            || args.flags != 0
            || args.target_pid == 0
            || args.requester_pid == 0
        {
            return Err(LINUX_EINVAL);
        }
        let owner =
            multitask::live_user_process_identity_by_pid(args.requester_pid).ok_or(LINUX_ESRCH)?;
        let target =
            multitask::live_user_process_identity_by_pid(args.target_pid).ok_or(LINUX_ESRCH)?;
        if !deferred_spawn_authority_matches(
            &DEFERRED_ACTIVATIONS.lock(),
            args.target_pid,
            owner,
            target,
        ) {
            return Err(LINUX_EPERM);
        }
        Ok(())
    })())
}

pub(super) fn syscall_linux_rustos_proc_fork_broker(args_ptr: u64) -> u64 {
    fork::syscall_linux_rustos_proc_fork_broker(args_ptr)
}

#[cfg(test)]
fn valid_process_fork_plan_locally(args: &RustosProcForkBrokerArgs) -> bool {
    fork::valid_process_fork_plan_locally(args)
}

pub(super) fn syscall_linux_rustos_proc_signal_queue_broker(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        if !current_process_can_policy() {
            return Err(LINUX_EPERM);
        }
        let args: RustosProcSignalQueueBrokerArgs = read_user_struct_as(args_ptr)?;
        if args.abi_version != PROC_BROKER_ABI_VERSION
            || args.reserved0 != 0
            || args.signal > crate::user::linux::MAX_SIGNAL_NUMBER as u32
            || args.target_pid == 0
        {
            return Err(LINUX_EINVAL);
        }
        // `target_tid == 0` is process-directed (`kill`): any live member of the
        // thread group, so a retired leader does not hide its siblings.
        let queued = if args.target_tid == 0 {
            multitask::queue_linux_process_signal(args.target_pid, args.signal as u64)
        } else {
            multitask::queue_linux_signal(args.target_pid, args.target_tid, args.signal as u64)
        };
        // SIGKILL cannot wait for a recipient syscall boundary: a thread spinning
        // in user mode never reaches signal delivery. A process-directed SIGKILL
        // from another process ends the whole group through the same terminal path
        // rootd terminate uses, which also publishes the SIGKILL wait status.
        if matches!(queued, Ok(true))
            && args.target_tid == 0
            && args.signal == linux_abi::SIGKILL as u32
            && args.sender_pid != args.target_pid
        {
            terminate_process_once_and_finalize(args.target_pid);
            return Ok(());
        }
        match queued {
            Ok(true) => Ok(()),
            Ok(false) => {
                if let Some(target_abi) =
                    multitask::user_target_abi_if_alive(args.target_pid, args.target_tid)
                {
                    if args.signal == 0 {
                        return Ok(());
                    }
                    // abi(policy): a Windows process has no signal delivery; SIGKILL from another process terminates it
                    if target_abi == multitask::UserAbi::Windows
                        && args.sender_pid != args.target_pid
                        && args.signal == linux_abi::SIGKILL as u32
                    {
                        terminate_process_once_and_finalize(args.target_pid);
                        return Ok(());
                    }
                }
                Err(LINUX_ESRCH)
            }
            Err(()) => Err(LINUX_EAGAIN),
        }
    })())
}

pub(super) fn syscall_linux_rustos_proc_abort_broker(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let (loader_pid, args): (u64, RustosProcAbortBrokerArgs) =
            current_loader_and_args(args_ptr)?;
        if args.reserved0 != 0 {
            return Err(LINUX_EINVAL);
        }
        let mut prepares = PROC_PREPARES.lock();
        if let Some(state) = prepares.get(&args.prepare_handle)
            && !prepare_owned_by(state, loader_pid)
        {
            return Err(LINUX_EPERM);
        }
        let removed = prepares.remove(&args.prepare_handle);
        drop(prepares);
        drop(removed);
        Ok(())
    })())
}

/// Process-broker state is bounded and process-scoped. A loader that exits
/// between PREPARE and COMMIT cannot reach ABORT, and a target that exits after
/// procd authorization cannot consume a later exec ticket. Process teardown
/// therefore removes owner-bound prepares plus target-bound tickets and saved
/// register transitions before the process table retires that process.
pub(super) fn cleanup_proc_broker_state_for_process(process_id: u64) -> (usize, usize, usize) {
    // The process table has already linearized terminal teardown before this
    // cleanup entry. Revoke the generation-bound qualification first so a
    // reused PID cannot inherit an owner or target evidence grant.
    super::smp_qualification_ops::revoke_smp_qualification_for_process(process_id);
    scheduling_context_grants::revoke_for_process(process_id);
    fork_call::cancel_process(process_id, None);
    let mut deferred_targets = [None::<multitask::ProcessIdentity>; MAX_DEFERRED_ACTIVATIONS];
    let deferred_target_count = {
        let mut activations = DEFERRED_ACTIVATIONS.lock();
        let mut count = 0usize;
        for (target_pid, authority) in activations.iter() {
            if authority.owner.process_id() == process_id && *target_pid != process_id {
                deferred_targets[count] = Some(authority.target);
                count += 1;
            }
        }
        activations.retain(|target_pid, authority| {
            *target_pid != process_id
                && authority.owner.process_id() != process_id
                && authority.target.process_id() != process_id
        });
        drop(activations);
        count
    };
    for target in deferred_targets[..deferred_target_count]
        .iter()
        .copied()
        .flatten()
    {
        abort_or_terminate_spawn(Some(target), target.process_id());
    }
    // After the activation records are gone: an enrollment that raced this
    // cleanup is refused by the authority check, or removed here.
    super::proc_exit_watch::revoke_exit_watches_for_process(process_id);

    // ProcPrepareState owns heap allocations and pinned file references. Remove
    // one state at a time so its destructor never runs under the registry lock.
    let mut removed_prepares = 0usize;
    loop {
        let removed = {
            let mut prepares = PROC_PREPARES.lock();
            let key = prepares
                .iter()
                .find_map(|(key, state)| (state.owner_pid == process_id).then_some(*key));
            key.and_then(|key| prepares.remove(&key))
        };
        let Some(state) = removed else {
            break;
        };
        removed_prepares += 1;
        drop(state);
    }

    let (removed_tickets, removed_transitions) = cleanup_exec_state_for_process(process_id);
    (removed_prepares, removed_tickets, removed_transitions)
}

/// A non-final Linux thread exit, or a sibling retirement caused by exec,
/// leaves the process table alive but invalidates the exact TID binding of its
/// tickets and saved user-register handoff.
pub(super) fn cleanup_proc_broker_exec_state_for_thread(
    process_id: u64,
    thread_id: u64,
) -> (usize, usize) {
    fork_call::cancel_thread(process_id, thread_id);
    cleanup_exec_state_for_thread(process_id, thread_id)
}

fn allocate_prepare_handle(prepares: &ProcPrepareRegistry) -> Option<u64> {
    for _ in 0..MAX_PROC_PREPARES {
        let handle = allocate_nonwrapping_broker_identity(&NEXT_PREPARE_HANDLE)?;
        if !prepares.contains_key(&handle) {
            return Some(handle);
        }
    }
    None
}

fn proc_prepare_publication_status(owner_exiting: bool, pending: usize) -> Result<(), i64> {
    // procd authorization runs before the registry lock. Process teardown sets
    // the exit marker before taking this same lock for cleanup, so publication
    // must revalidate the marker here or it can recreate a prepare after the
    // final cleanup pass and permanently consume one of the bounded slots.
    if owner_exiting {
        return Err(LINUX_ESRCH);
    }
    if pending >= MAX_PROC_PREPARES {
        return Err(LINUX_EAGAIN);
    }
    Ok(())
}

fn resolve_deferred_activation_identities<I>(
    requester_pid: u64,
    target_pid: u64,
    mut resolve_live_identity: impl FnMut(u64) -> Option<I>,
) -> Result<(I, I), i64> {
    let Some(owner) = resolve_live_identity(requester_pid) else {
        return Err(LINUX_ESRCH);
    };
    let Some(target) = resolve_live_identity(target_pid) else {
        return Err(LINUX_ESRCH);
    };
    Ok((owner, target))
}

fn deferred_activation_identities_match<I: Eq>(
    stored_owner: &I,
    stored_target: &I,
    owner: &I,
    target: &I,
) -> bool {
    stored_owner == owner && stored_target == target
}

fn deferred_spawn_authority_matches(
    activations: &DeferredActivationRegistry,
    target_pid: u64,
    owner: multitask::ProcessIdentity,
    target: multitask::ProcessIdentity,
) -> bool {
    target_pid != 0
        && owner.process_id() != 0
        && target.process_id() == target_pid
        && activations.get(&target_pid).is_some_and(|authority| {
            deferred_activation_identities_match(
                &authority.owner,
                &authority.target,
                &owner,
                &target,
            )
        })
}

/// Linearize qualification binding with the deferred-child one-shot record.
/// The callback runs while ProcBrokerRegistry is retained, and may acquire
/// only the higher-ranked qualification binding lock. Therefore either bind
/// installs `BoundSuspended` before activation can consume the child, or
/// activation consumes the record first and a later bind fails closed.
pub(super) fn with_deferred_activation_authority_for_smp_bind<R>(
    target_pid: u64,
    owner: multitask::ProcessIdentity,
    target: multitask::ProcessIdentity,
    register: impl FnOnce() -> Result<R, i64>,
) -> Result<R, i64> {
    let mut activations = DEFERRED_ACTIVATIONS.lock();
    if !deferred_spawn_authority_matches(&activations, target_pid, owner, target) {
        return Err(LINUX_EPERM);
    }
    let result = register();
    if result.is_ok()
        && let Some(authority) = activations.get_mut(&target_pid)
    {
        authority.qualification_required = true;
    }
    // Keep the authority guard live until the registration has returned. This
    // is the bind-vs-activate serialization edge, not a best-effort lookup.
    let _still_bound = activations.get(&target_pid).is_some();
    drop(activations);
    result
}

/// Linearize an exit-watch enrollment with the deferred-child one-shot record,
/// exactly as the qualification bind does, but for any deferred child: the
/// caller must be the creator that holds the authority for this exact target
/// generation, and the authority must still be unconsumed (not yet activated).
pub(super) fn with_deferred_activation_authority_for_exit_watch<R>(
    target_pid: u64,
    owner: multitask::ProcessIdentity,
    target: multitask::ProcessIdentity,
    register: impl FnOnce() -> Result<R, i64>,
) -> Result<R, i64> {
    let activations = DEFERRED_ACTIVATIONS.lock();
    if !deferred_spawn_authority_matches(&activations, target_pid, owner, target) {
        return Err(LINUX_EPERM);
    }
    let result = register();
    drop(activations);
    result
}

fn allocate_nonwrapping_broker_identity(counter: &AtomicU64) -> Option<u64> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            (current != 0).then(|| current.checked_add(1)).flatten()
        })
        .ok()
}

#[cfg(test)]
mod tests;
