//! Rootd-authored, kernel-sealed scheduling-context launch grants.
//!
//! This bounded registry owns the one-shot token from rootd publication until
//! exact loader commit or requester/rootd retirement. A token never survives
//! epoch, process-generation, executable-path, or policy substitution.

use super::*;
use rustos_user_abi::syscall::{
    RustosSchedulingContextAuthority, RustosSchedulingContextGrantBrokerArgs,
    RustosSchedulingContextPolicy, SCHEDULING_CONTEXT_POLICY_ABI_VERSION,
    SCHEDULING_GRANT_FLAG_FROM_INSTALLED_POLICY, SCHEDULING_GRANT_FLAG_INSTALL_POLICY,
};

const MAX_SCHEDULING_CONTEXT_GRANTS: usize = 128;
const MAX_INSTALLED_SCHEDULING_POLICIES: usize = 32;

static NEXT_SCHEDULING_CONTEXT_GRANT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, Eq, PartialEq)]
struct InstalledPolicyEntry {
    exec_path: String,
    policy: RustosSchedulingContextPolicy,
}

struct InstalledSchedulingPolicyTable {
    rootd: Option<multitask::ProcessIdentity>,
    rootd_epoch: u64,
    default_policy: Option<RustosSchedulingContextPolicy>,
    entries: Vec<InstalledPolicyEntry>,
}

impl InstalledSchedulingPolicyTable {
    const fn empty() -> Self {
        Self {
            rootd: None,
            rootd_epoch: 0,
            default_policy: None,
            entries: Vec::new(),
        }
    }

    fn policy_for(&self, exec_path: &str) -> Option<RustosSchedulingContextPolicy> {
        let normalized = exec_path.strip_prefix('/').unwrap_or(exec_path);
        self.entries
            .iter()
            .find(|entry| entry.exec_path == normalized)
            .map(|entry| entry.policy)
            .or(self.default_policy)
    }
}

static INSTALLED_SCHEDULING_POLICIES: TrackedSpinLock<
    InstalledSchedulingPolicyTable,
    { LockClass::ProcBrokerRegistry as u8 },
> = TrackedSpinLock::new(InstalledSchedulingPolicyTable::empty());

#[derive(Clone, Debug, Eq, PartialEq)]
struct SchedulingContextGrant {
    rootd: multitask::ProcessIdentity,
    rootd_epoch: u64,
    requester: multitask::ProcessIdentity,
    exec_path: String,
    policy: RustosSchedulingContextPolicy,
}

type SchedulingContextGrantRegistry =
    FnvIndexMap<u64, SchedulingContextGrant, MAX_SCHEDULING_CONTEXT_GRANTS>;

static SCHEDULING_CONTEXT_GRANTS: TrackedSpinLock<
    SchedulingContextGrantRegistry,
    { LockClass::ProcBrokerRegistry as u8 },
> = TrackedSpinLock::new(FnvIndexMap::new());

pub(super) fn grant(args_ptr: u64) -> u64 {
    linux_result((|| {
        let mut args: RustosSchedulingContextGrantBrokerArgs = read_user_struct_as(args_ptr)?;
        if args.abi_version != SCHEDULING_CONTEXT_POLICY_ABI_VERSION || args.reserved0 != 0 {
            return Err(LINUX_EINVAL);
        }
        match args.flags {
            SCHEDULING_GRANT_FLAG_INSTALL_POLICY => install_policy_entry(&args),
            SCHEDULING_GRANT_FLAG_FROM_INSTALLED_POLICY => {
                let (token, policy) = grant_from_installed_policy(&args)?;
                args.policy = policy;
                write_user_struct(args_ptr, &args)?;
                Ok(token)
            }
            0 => grant_explicit_rootd(&args),
            _ => Err(LINUX_EINVAL),
        }
    })())
}

fn install_policy_entry(args: &RustosSchedulingContextGrantBrokerArgs) -> Result<u64, i64> {
    let rootd = multitask::current_user_process_identity().ok_or(LINUX_EPERM)?;
    let (rootd_owner, rootd_epoch) =
        ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_ROOTD).ok_or(LINUX_EPERM)?;
    if rootd.process_id() != rootd_owner || !args.policy.is_canonical() || args.requester_pid != 0 {
        return Err(LINUX_EPERM);
    }
    let normalized = if args.exec_path_len == 0 && args.exec_path_ptr == 0 {
        None
    } else {
        let raw = read_user_text(args.exec_path_ptr, args.exec_path_len)?;
        Some(String::from(raw.strip_prefix('/').unwrap_or(raw.as_str())))
    };
    // Pre-admit `USER_WORKLOAD_DOMAIN` in `kernel-ps` outside the policy table
    // lock so early bootstrap self-demotions (`vfsd`, `loaderd`, `runtimed`)
    // actually rebind to the 100%-share best-effort domain instead of staying
    // pinned on their parent service domain until the first app launches.
    if normalized.is_none()
        && args.policy.domain == rustos_user_abi::syscall::USER_WORKLOAD_DOMAIN
        && !multitask::pre_admit_user_workload_domain(
            crate::user::process::scheduling_context_admission(args.policy),
        )
    {
        return Err(LINUX_EINVAL);
    }
    if normalized.is_none()
        && args.policy.domain == rustos_user_abi::syscall::NETD_MAINT_DOMAIN
        && args.policy.criticality == 1
    {
        if !multitask::pre_admit_netd_maint_domain(
            crate::user::process::scheduling_context_admission(args.policy),
        ) {
            return Err(LINUX_EINVAL);
        }
        // Keep `USER_WORKLOAD_SCHEDULING_POLICY` as `table.default_policy` so
        // ordinary applications never inherit the netd maintenance domain.
        return Ok(0);
    }
    let mut table = INSTALLED_SCHEDULING_POLICIES.lock();
    if table.rootd != Some(rootd) || table.rootd_epoch != rootd_epoch {
        table.rootd = Some(rootd);
        table.rootd_epoch = rootd_epoch;
        table.default_policy = None;
        table.entries.clear();
    }
    match normalized {
        None => table.default_policy = Some(args.policy),
        Some(exec_path) => {
            if let Some(existing) = table.entries.iter_mut().find(|e| e.exec_path == exec_path) {
                existing.policy = args.policy;
            } else if table.entries.len() >= MAX_INSTALLED_SCHEDULING_POLICIES {
                return Err(LINUX_EAGAIN);
            } else {
                table.entries.push(InstalledPolicyEntry {
                    exec_path,
                    policy: args.policy,
                });
            }
        }
    }
    Ok(0)
}

fn grant_from_installed_policy(
    args: &RustosSchedulingContextGrantBrokerArgs,
) -> Result<(u64, RustosSchedulingContextPolicy), i64> {
    let caller = multitask::current_user_process_identity().ok_or(LINUX_EPERM)?;
    if args.requester_pid != caller.process_id() {
        return Err(LINUX_EPERM);
    }
    let is_authorized = ipc_ops::live_service_endpoint_owner_and_epoch(
        rustos_user_abi::syscall::IPC_SERVICE_SESSION_RUNTIME,
    )
    .is_some_and(|(owner, _)| owner == caller.process_id())
        || ipc_ops::live_service_endpoint_owner_and_epoch(
            rustos_user_abi::syscall::IPC_SERVICE_INITD,
        )
        .is_some_and(|(owner, _)| owner == caller.process_id());
    if !is_authorized {
        return Err(LINUX_EPERM);
    }
    let exec_path = read_user_text(args.exec_path_ptr, args.exec_path_len)?;
    let (rootd, rootd_epoch, policy) = {
        let table = INSTALLED_SCHEDULING_POLICIES.lock();
        let rootd = table.rootd.ok_or(LINUX_EPERM)?;
        let rootd_epoch = table.rootd_epoch;
        let policy = table.policy_for(&exec_path).ok_or(LINUX_EPERM)?;
        (rootd, rootd_epoch, policy)
    };
    let live_rootd = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_ROOTD);
    if live_rootd != Some((rootd.process_id(), rootd_epoch))
        || multitask::live_user_process_identity_by_pid(rootd.process_id()) != Some(rootd)
    {
        return Err(LINUX_EPERM);
    }
    let mut grants = SCHEDULING_CONTEXT_GRANTS.lock();
    if grants.len() >= MAX_SCHEDULING_CONTEXT_GRANTS {
        return Err(LINUX_EAGAIN);
    }
    let token = allocate_token(&grants).ok_or(LINUX_EOVERFLOW)?;
    grants
        .insert(
            token,
            SchedulingContextGrant {
                rootd,
                rootd_epoch,
                requester: caller,
                exec_path,
                policy,
            },
        )
        .map_err(|_| LINUX_EAGAIN)?;
    Ok((token, policy))
}

fn grant_explicit_rootd(args: &RustosSchedulingContextGrantBrokerArgs) -> Result<u64, i64> {
    let rootd = multitask::current_user_process_identity().ok_or(LINUX_EPERM)?;
    let (rootd_owner, rootd_epoch) =
        ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_ROOTD).ok_or(LINUX_EPERM)?;
    if rootd.process_id() != rootd_owner {
        return Err(LINUX_EPERM);
    }
    if args.requester_pid == 0 || !args.policy.is_canonical() {
        return Err(LINUX_EINVAL);
    }
    let requester =
        multitask::live_user_process_identity_by_pid(args.requester_pid).ok_or(LINUX_ESRCH)?;
    let exec_path = read_user_text(args.exec_path_ptr, args.exec_path_len)?;
    let mut grants = SCHEDULING_CONTEXT_GRANTS.lock();
    if grants.len() >= MAX_SCHEDULING_CONTEXT_GRANTS {
        return Err(LINUX_EAGAIN);
    }
    let token = allocate_token(&grants).ok_or(LINUX_EOVERFLOW)?;
    let grant = SchedulingContextGrant {
        rootd,
        rootd_epoch,
        requester,
        exec_path,
        policy: args.policy,
    };
    grants.insert(token, grant).map_err(|_| LINUX_EAGAIN)?;
    Ok(token)
}

pub(super) fn consume(
    authority: RustosSchedulingContextAuthority,
    requester_pid: u64,
    exec_path: &str,
) -> Result<RustosSchedulingContextPolicy, i64> {
    if authority.token == 0 || !authority.policy.is_canonical() {
        return Err(LINUX_EINVAL);
    }
    let grant = SCHEDULING_CONTEXT_GRANTS
        .lock()
        .remove(&authority.token)
        .ok_or(LINUX_EPERM)?;
    if grant.policy != authority.policy {
        return Err(LINUX_EPERM);
    }
    validate_consumed_grant(grant, requester_pid, exec_path)
}

pub(super) fn consume_direct_bootstrap(
    requester_pid: u64,
    exec_path: &str,
) -> Result<RustosSchedulingContextPolicy, i64> {
    let mut grants = SCHEDULING_CONTEXT_GRANTS.lock();
    let mut matched = grants.iter().filter_map(|(token, grant)| {
        (grant.requester.process_id() == requester_pid && grant.exec_path == exec_path)
            .then_some(*token)
    });
    let token = matched.next().ok_or(LINUX_EPERM)?;
    if matched.next().is_some() {
        return Err(LINUX_EBUSY);
    }
    let grant = grants.remove(&token).ok_or(LINUX_EPERM)?;
    drop(grants);
    validate_consumed_grant(grant, requester_pid, exec_path)
}

fn validate_consumed_grant(
    grant: SchedulingContextGrant,
    requester_pid: u64,
    exec_path: &str,
) -> Result<RustosSchedulingContextPolicy, i64> {
    let live_requester = multitask::live_user_process_identity_by_pid(requester_pid);
    let live_rootd = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_ROOTD);
    if live_requester != Some(grant.requester)
        || grant.requester.process_id() != requester_pid
        || live_rootd != Some((grant.rootd.process_id(), grant.rootd_epoch))
        || multitask::live_user_process_identity_by_pid(grant.rootd.process_id())
            != Some(grant.rootd)
        || grant.exec_path != exec_path
    {
        return Err(LINUX_EPERM);
    }
    Ok(grant.policy)
}

pub(super) fn revoke_for_process(process_id: u64) {
    SCHEDULING_CONTEXT_GRANTS.lock().retain(|_, grant| {
        grant.rootd.process_id() != process_id && grant.requester.process_id() != process_id
    });
}

fn allocate_token(grants: &SchedulingContextGrantRegistry) -> Option<u64> {
    for _ in 0..MAX_SCHEDULING_CONTEXT_GRANTS {
        let token = allocate_nonwrapping_broker_identity(&NEXT_SCHEDULING_CONTEXT_GRANT)?;
        if !grants.contains_key(&token) {
            return Some(token);
        }
    }
    None
}
