//! Owner: irreversible self-demotion and manifest-authorized maintenance-domain
//! rebinding under original physical Current/CPU custody.
//! Boundary: masked CPU -> Current bank -> Terminal50/Identity51/Resources53 loan.
//! Lifecycle: candidate -> original bank binding -> user check -> monotonic weight cap
//!            (for demotion) or `IPC_SERVICE_NETD` check (for `NETD_MAINT_DOMAIN`)
//!            -> domain rebind (without resetting usage).
//! Concurrency: no raw leaf spans class work; original bank and loan exclude reuse.
//! Failure: unmasked/foreign CPU, missing bank/binding or kernel context refuse;
//!          unavailable USER_WORKLOAD_DOMAIN leaves the base-class drop intact,
//!          while `enter_netd_maint_domain` fails closed if rebind cannot complete.
//! Forbidden: scalar Current as lifetime grant, base promotion, budget enlargement,
//!            usage reset, non-`netd` entry into `NETD_MAINT_DOMAIN`, or donation revocation.
//! Evidence: actual born Current resources; native CPU/IRQ entry remains modeled.
use super::{execution_interval, runqueue, scheduling_runtime, stack_resources, LOAD_WEIGHT_MASK, NICE_0_LOAD};
use crate::multitask::{cpu_local, current_identity as identity};
use kernel_object::api::identity::ObjectIdentity;
use nucleus_core::util::lockdep::DispatchPreemption;
use rustos_user_abi::syscall::{IPC_SERVICE_NETD, NETD_MAINT_DOMAIN, USER_WORKLOAD_DOMAIN};

pub(in crate::multitask) fn demote() -> bool {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    demote_with(&scope)
}

pub(in crate::multitask) fn enter_netd_maint_domain() -> bool {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    enter_netd_maint_domain_with(&scope)
}

fn admit_domain_policy(policy: super::super::SchedulingContextAdmission) -> bool {
    let policy = super::scheduling_context::SchedulingContextPolicy {
        budget_ns: policy.budget_ns,
        period_ns: policy.period_ns,
        refill_capacity: policy.refill_capacity,
        cpu_mask: policy.cpu_mask,
        criticality: policy.criticality,
        domain: policy.domain,
        policy_epoch: policy.policy_epoch,
        timeout_endpoint_cap: policy.timeout_endpoint_cap,
    };
    // Dropping the temporary `Admission` releases only the member count; the
    // initialized domain slot and per-CPU banks stay live for later rebinds
    // and launches.
    super::domain_admission::admit(policy).is_some()
}

/// Pre-admits the best-effort `USER_WORKLOAD_DOMAIN` in `DOMAIN_BUDGETS` before
/// bootstrap services call `SYS_RUSTOS_SCHED_DEMOTE_SELF`. Without this, early
/// self-demotion finds no user domain and silently leaves service threads on
/// their parent service domain until the first non-manifest app spawns.
pub(in crate::multitask) fn pre_admit_user_workload_domain(
    policy: super::super::SchedulingContextAdmission,
) -> bool {
    if policy.domain != USER_WORKLOAD_DOMAIN || policy.criticality != 0 {
        return false;
    }
    admit_domain_policy(policy)
}

/// Pre-admits the manifest-authorized `NETD_MAINT_DOMAIN` (criticality 1) in
/// `DOMAIN_BUDGETS` before `netd` maintenance threads call
/// `SYS_RUSTOS_SCHED_ENTER_MAINT_DOMAIN`.
pub(in crate::multitask) fn pre_admit_netd_maint_domain(
    policy: super::super::SchedulingContextAdmission,
) -> bool {
    if policy.domain != NETD_MAINT_DOMAIN
        || policy.criticality != 1
        || policy.budget_ns == 0
        || policy.budget_ns > policy.period_ns
    {
        return false;
    }
    admit_domain_policy(policy)
}

fn pin_current_user_context(
    scope: &DispatchPreemption<'_>,
) -> Option<(identity::execution::BindingPin, super::TaskContext)> {
    if !scope.is_masked() || scope.cpu() != nucleus_core::util::lockdep::current_cpu_index() {
        return None;
    }
    let slot = cpu_local::current_cpu_task_slot()?;
    if !stack_resources::cpu_leases::owns_current(scope.cpu(), slot) {
        return None;
    }
    let start = stack_resources::task_start::read(slot)?;
    // SAFETY: this SAME masked CPU and original physical Current bank outlive
    // the loan and class/domain update. The scalar slot/start are candidates only.
    let pin = unsafe { identity::execution::pin_current(scope.cpu(), slot, start.id) }?;
    let context = stack_resources::context::read(pin.slot())?;
    if !context.user_mode {
        return None;
    }
    Some((pin, context))
}

pub(super) fn demote_with(scope: &DispatchPreemption<'_>) -> bool {
    let Some((pin, context)) = pin_current_user_context(scope) else {
        return false;
    };
    // Irreversible base-class removal without increasing a low fair weight.
    // Reply-scoped effective class/funding remains owned by the original ledger.
    let weight = runqueue::weight::value(pin.slot());
    runqueue::weight::replace(pin.slot(), (weight & LOAD_WEIGHT_MASK).min(NICE_0_LOAD));
    let sc = context.scheduling_context;
    if sc.is_bound_to(pin.id()) && sc.policy().is_some_and(|policy| policy.criticality != 0) {
        let _ = rebind_own_domain(
            scope.cpu(),
            &pin,
            &context,
            scheduling_runtime::rebind_to_user_domain,
        );
    }
    true
}

pub(super) fn enter_netd_maint_domain_with(scope: &DispatchPreemption<'_>) -> bool {
    let Some((pin, context)) = pin_current_user_context(scope) else {
        return false;
    };
    let sc = context.scheduling_context;
    if !sc.is_bound_to(pin.id()) {
        return false;
    }
    let Some(policy) = sc.policy() else {
        return false;
    };
    if policy.domain == NETD_MAINT_DOMAIN && policy.criticality == 1 {
        return true;
    }
    if policy.domain != IPC_SERVICE_NETD || policy.criticality != 1 {
        return false;
    }
    // Preserve base System class so netd-close-reap and netd-session-refund
    // cannot be starved by CPU-bound user workloads.
    rebind_own_domain(
        scope.cpu(),
        &pin,
        &context,
        scheduling_runtime::rebind_to_netd_maint_domain,
    )
}

fn rebind_own_domain(
    cpu: usize,
    pin: &identity::execution::BindingPin,
    context: &super::TaskContext,
    rebind_fn: fn(
        usize,
        ObjectIdentity,
        usize,
        Option<&mut scheduling_runtime::FundingPin>,
    ) -> Option<scheduling_runtime::UserDomainRebind>,
) -> bool {
    let sc = context.scheduling_context;
    // Split accounting at the rebind boundary. Keep the original grant even
    // when this last debit exhausts it: a fresh dispatch would be refused.
    let rebound = execution_interval::with_own_funding_for_rebind(cpu, pin.slot(), pin.id(), |own| {
        rebind_fn(pin.slot(), sc.identity(), cpu, own)
    });
    let Some(rebound) = rebound else {
        return false;
    };
    assert!(stack_resources::context::rebind_scheduling_context(
        pin.slot(), pin.id(), sc.identity(), rebound.policy,
        rebound.domain_slot, rebound.domain_generation,
    ), "Current lost its bound scheduling context");
    assert!(identity::publish_pager_charge(pin.slot(), pin.id(), rebound.stamp),
        "Current lost its bound charge identity");
    true
}

#[cfg(test)]
mod tests;
