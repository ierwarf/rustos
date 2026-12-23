//! Owner: irreversible self-demotion under original physical Current/CPU custody.
//! Boundary: masked CPU -> Current bank -> Terminal50/Identity51/Resources53 loan.
//! Lifecycle: candidate -> original bank binding -> user check -> monotonic weight cap
//!            -> best-effort USER_WORKLOAD_DOMAIN rebind (without resetting usage).
//! Concurrency: no raw leaf spans class work; original bank and loan exclude reuse.
//! Failure: unmasked/foreign CPU, missing bank/binding or kernel context refuse;
//!          unavailable USER_WORKLOAD_DOMAIN leaves the base-class drop intact.
//! Forbidden: scalar Current as lifetime grant, base promotion, usage reset or
//!            donation revocation.
//! Evidence: actual born Current resources; native CPU/IRQ entry remains modeled.
use super::{execution_interval, runqueue, scheduling_runtime, stack_resources, LOAD_WEIGHT_MASK, NICE_0_LOAD};
use crate::multitask::{cpu_local, current_identity as identity};
use nucleus_core::util::lockdep::DispatchPreemption;

pub(in crate::multitask) fn demote() -> bool {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    demote_with(&scope)
}

/// Pre-admits the best-effort `USER_WORKLOAD_DOMAIN` in `DOMAIN_BUDGETS` before
/// bootstrap services call `SYS_RUSTOS_SCHED_DEMOTE_SELF`. Without this, early
/// self-demotion finds no user domain and silently leaves service threads on
/// their parent service domain until the first non-manifest app spawns.
pub(in crate::multitask) fn pre_admit_user_workload_domain(
    policy: super::super::SchedulingContextAdmission,
) -> bool {
    if policy.domain != rustos_user_abi::syscall::USER_WORKLOAD_DOMAIN || policy.criticality != 0 {
        return false;
    }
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
    // initialized domain slot and per-CPU banks stay live for demotions and
    // later app launches.
    super::domain_admission::admit(policy).is_some()
}

pub(super) fn demote_with(scope: &DispatchPreemption<'_>) -> bool {
    if !scope.is_masked() || scope.cpu() != nucleus_core::util::lockdep::current_cpu_index() {
        return false;
    }
    let Some(slot) = cpu_local::current_cpu_task_slot() else {
        return false;
    };
    if !stack_resources::cpu_leases::owns_current(scope.cpu(), slot) {
        return false;
    }
    let Some(start) = stack_resources::task_start::read(slot) else {
        return false;
    };
    // SAFETY: this SAME masked CPU and original physical Current bank outlive
    // the loan and weight effect. The scalar slot/start are candidates only.
    let Some(pin) = (unsafe { identity::execution::pin_current(scope.cpu(), slot, start.id) })
    else {
        return false;
    };
    let Some(context) = stack_resources::context::read(pin.slot()) else {
        return false;
    };
    if !context.user_mode {
        return false;
    }
    // Irreversible base-class removal without increasing a low fair weight.
    // Reply-scoped effective class/funding remains owned by the original ledger.
    let weight = runqueue::weight::value(pin.slot());
    runqueue::weight::replace(pin.slot(), (weight & LOAD_WEIGHT_MASK).min(NICE_0_LOAD));
    rebind_own_domain_to_user(scope.cpu(), &pin, &context);
    true
}

fn rebind_own_domain_to_user(
    cpu: usize,
    pin: &identity::execution::BindingPin,
    context: &super::TaskContext,
) {
    let sc = context.scheduling_context;
    if !sc.is_bound_to(pin.id()) || sc.policy().is_none_or(|policy| policy.criticality == 0) {
        return;
    }
    // Split accounting at the demotion boundary. Keep the original grant even
    // when this last debit exhausts it: a fresh dispatch would be refused.
    let rebound = execution_interval::with_own_funding_for_rebind(cpu, pin.slot(), pin.id(), |own| {
        scheduling_runtime::rebind_to_user_domain(pin.slot(), sc.identity(), cpu, own)
    });
    if let Some(rebound) = rebound {
        assert!(stack_resources::context::rebind_scheduling_context(
            pin.slot(), pin.id(), sc.identity(), rebound.policy,
            rebound.domain_slot, rebound.domain_generation,
        ), "Current lost its bound scheduling context");
        assert!(identity::publish_pager_charge(pin.slot(), pin.id(), rebound.stamp),
            "Current lost its bound charge identity");
    }
}

#[cfg(test)]
mod tests;
