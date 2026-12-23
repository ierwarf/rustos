//! Owner: physical Current self-demotion regression witnesses, not catalog arrays.
//! Boundary: original modeled masked entry and real bank/binding/weight/ledger.
//! Lifecycle: born resources -> exact loan -> cap -> original bank drop -> cleanup ACK.
//! Concurrency: canonical native namespace; no copied slot grants or actual hardware claim.
//! Failure: scope, scalar-only Current, kernel context, sealed/foreign identity refuse.
//! Forbidden: demotion increasing weight or revoking reply custody.
//! Evidence: same production class engine; IRQ and cleanup ACK explicitly modeled.
use super::super::{
    donation_ledger, donation_publication, root_creation, terminal_quarantine, thread_creation,
    TaskRetireReason, MIN_LOAD_WEIGHT, SYSTEM_CLASS_WEIGHT_FLAG,
};
use super::*;
use crate::user::abi::UserAbi;
const ID: u64 = 85900;
fn boot() -> super::super::UserTaskBootstrap {
    let mut boot = root_creation::tests::bootstrap(UserAbi::Linux);
    boot.entry = x86_64::VirtAddr::new(crate::memory::paging::USER_SPACE_BASE + 0x400000);
    boot.stack_pointer = x86_64::VirtAddr::new(crate::memory::paging::USER_SPACE_BASE + 0x700000);
    boot
}
fn root(current: bool, f: impl FnOnce(usize, super::super::process_table::ProcessHandle)) {
    root_creation::tests::exec_root(
        ID,
        current,
        boot(),
        f,
    );
}
fn scope() -> DispatchPreemption<'static> {
    let mut scope = DispatchPreemption::enter_model(0);
    scope.mask_irqs();
    scope
}
#[test]
fn actual_current_self_demotion_caps_base_weight_without_revoking_original_reply_class() {
    root(true, |slot, handle| {
        let donor = thread_creation::tests::active_sibling(
            slot,
            ID + 1,
            boot(),
        );
        let scope = scope();
        let refs = identity::execution::count(slot);
        runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | 4 * NICE_0_LOAD);
        assert!(demote_with(&scope));
        assert_eq!(runqueue::weight::value(slot), NICE_0_LOAD);
        assert!(!donation_publication::system_class_with(&scope, ID));
        assert_eq!(identity::execution::count(slot), refs);
        runqueue::weight::replace(donor, SYSTEM_CLASS_WEIGHT_FLAG | NICE_0_LOAD);
        assert!(donation_publication::bind_with(
            &scope,
            591,
            ID + 1,
            ID,
            true
        ));
        assert!(donation_publication::system_class_with(&scope, ID));
        runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | MIN_LOAD_WEIGHT);
        assert!(demote_with(&scope));
        assert_eq!(runqueue::weight::value(slot), MIN_LOAD_WEIGHT);
        assert!(donation_publication::system_class_with(&scope, ID));
        assert!(donation_ledger::release_reply(
            591,
            super::super::ipc_donation::DonationNamespace::IpcReply
        ));
        assert!(!donation_publication::system_class_with(&scope, ID));
        drop(scope);
        thread_creation::tests::release_born(donor, ID + 1, handle);
    });
}
#[test]
fn actual_self_demotion_refuses_unmasked_foreign_cpu_and_sealed_or_missing_identity() {
    root(true, |slot, _| {
        runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | 4 * NICE_0_LOAD);
        let weight = runqueue::weight::value(slot);
        let unmasked = DispatchPreemption::enter_model_with_enabled_irqs(0);
        assert!(!demote_with(&unmasked));
        assert_eq!(runqueue::weight::value(slot), weight);
        drop(unmasked);
        let foreign = DispatchPreemption::enter_model(1);
        assert!(!demote_with(&foreign));
        assert_eq!(runqueue::weight::value(slot), weight);
        drop(foreign);
        let scope = scope();
        let original = identity::read(slot).unwrap();
        identity::publish_metadata(slot, None);
        assert!(!demote_with(&scope));
        identity::publish_metadata(slot, Some(original));
        let stop =
            terminal_quarantine::begin(slot, Some(ID), TaskRetireReason::Exited, false).unwrap();
        assert!(!demote_with(&scope));
        assert_eq!(runqueue::weight::value(slot), weight);
        drop(stop);
    });
}
#[test]
fn actual_self_demotion_refuses_kernel_and_scalar_current_without_original_physical_bank() {
    root(false, |slot, _| {
        let scope = scope();
        assert!(!demote_with(&scope)); // actual physical kernel Current
        runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | 4 * NICE_0_LOAD);
        let weight = runqueue::weight::value(slot);
        let modeled_scalar = cpu_local::install_test_current_owner(0, slot);
        assert!(!stack_resources::cpu_leases::owns_current(0, slot));
        assert!(!demote_with(&scope));
        assert_eq!(runqueue::weight::value(slot), weight);
        drop(modeled_scalar);
    });
}

fn uiserver_policy() -> super::super::super::SchedulingContextAdmission {
    super::super::super::SchedulingContextAdmission {
        budget_ns: 6_000_000,
        period_ns: 10_000_000,
        refill_capacity: 8,
        cpu_mask: u64::MAX,
        criticality: 2,
        domain: rustos_user_abi::syscall::IPC_SERVICE_UISERVER,
        policy_epoch: 1,
        timeout_endpoint_cap: 0,
    }
}

fn user_domain_policy() -> super::super::scheduling_context::SchedulingContextPolicy {
    super::super::scheduling_context::SchedulingContextPolicy {
        budget_ns: 10_000_000,
        period_ns: 10_000_000,
        refill_capacity: 8,
        cpu_mask: u64::MAX,
        criticality: 0,
        domain: rustos_user_abi::syscall::USER_WORKLOAD_DOMAIN,
        policy_epoch: 1,
        timeout_endpoint_cap: 0,
    }
}

fn admit_user_domain() -> super::super::domain_admission::Admission {
    super::super::domain_admission::admit(user_domain_policy())
        .expect("admit best-effort USER_WORKLOAD_DOMAIN")
}

#[test]
fn actual_self_demotion_rebinds_helper_to_user_domain_preserving_parent_credit_and_usage() {
    root_creation::tests::exec_root_with_admission(
        ID,
        true,
        boot(),
        uiserver_policy(),
        |slot, handle| {
            let user_domain = admit_user_domain();
            let main_thread = thread_creation::tests::active_sibling(slot, ID + 1, boot());
            let initial_context = stack_resources::context::read(slot).unwrap();
            let ui_slot = initial_context.scheduling_context.domain_slot().unwrap();
            let ui_gen = initial_context.scheduling_context.domain_generation().unwrap();
            let ui_policy = initial_context.scheduling_context.policy().unwrap();
            let helper_stamp_before = identity::read_dispatch(slot).unwrap().pager_charge.unwrap();
            assert_eq!(helper_stamp_before.scheduling_domain, ui_policy.domain);
            let ui_initial =
                scheduling_runtime::domain_snapshot(ui_slot, ui_gen, ui_policy).unwrap();
            let helper_initial = initial_context.scheduling_context.runtime_snapshot().unwrap();

            // Spend 1 ms before self-demotion so both the helper's own context
            // and the parent's IPC_SERVICE_UISERVER bank have recorded usage.
            let pre_charge = scheduling_runtime::charge_published_stamp_pair(
                helper_stamp_before,
                0,
                1_000_000,
                1_000_000,
                0,
            )
            .expect("pre-demotion charge");
            assert_eq!(pre_charge.0.charged_ns, 1_000_000);
            let ui_before_demote =
                scheduling_runtime::domain_snapshot(ui_slot, ui_gen, ui_policy).unwrap();
            assert_eq!(ui_before_demote.consumed_ns, ui_initial.consumed_ns + 1_000_000);

            // Open the helper's own unborrowed executing FundingPin, matching a
            // real SYS_RUSTOS_SCHED_DEMOTE_SELF syscall entry.
            execution_interval::test_open_captured(slot, 10);
            let scope = scope();
            runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | 4 * NICE_0_LOAD);
            assert!(demote_with(&scope));

            // (d) Base class dropped and weight capped at NICE_0_LOAD.
            assert_eq!(runqueue::weight::value(slot), NICE_0_LOAD);
            assert!(!super::super::donation_publication::system_class_with(&scope, ID));

            // (a) Helper's stamp, context descriptor, and runtime moved to USER_WORKLOAD_DOMAIN.
            let helper_stamp_after = identity::read_dispatch(slot).unwrap().pager_charge.unwrap();
            assert_eq!(
                helper_stamp_after.scheduling_domain,
                rustos_user_abi::syscall::USER_WORKLOAD_DOMAIN
            );
            assert_eq!(helper_stamp_after.domain_generation, u64::from(user_domain.generation()));
            let rebound_context = stack_resources::context::read(slot).unwrap();
            assert_eq!(
                rebound_context.scheduling_context.domain_slot(),
                Some(user_domain.slot())
            );
            assert_eq!(
                rebound_context.scheduling_context.policy().unwrap().criticality,
                0
            );
            // Helper's consumed credit and remaining available credit were NOT reset.
            let helper_budget = rebound_context.scheduling_context.runtime_snapshot().unwrap();
            assert_eq!(helper_budget.consumed_ns, helper_initial.consumed_ns + 1_000_000);
            assert_eq!(helper_budget.available_ns, helper_initial.available_ns - 1_000_000);

            // Parent/main thread stayed on IPC_SERVICE_UISERVER.
            let main_stamp = identity::read_dispatch(main_thread).unwrap().pager_charge.unwrap();
            assert_eq!(
                main_stamp.scheduling_domain,
                rustos_user_abi::syscall::IPC_SERVICE_UISERVER
            );

            // Run the demoted helper for another 3 ms via its re-pinned interval.
            let execution_interval::ConsumedInterval::Active(interval) =
                execution_interval::consume(0, slot, ID)
            else {
                panic!("demoted helper lost its executing interval");
            };
            let (_, outcome) = interval.charge(4_000_000, 3_000_000).unwrap();
            assert_eq!(outcome.charged_ns, 3_000_000);

            // (b) Parent's IPC_SERVICE_UISERVER domain bank is completely untouched;
            //     only USER_WORKLOAD_DOMAIN absorbed the post-demotion 3 ms.
            let ui_after =
                scheduling_runtime::domain_snapshot(ui_slot, ui_gen, ui_policy).unwrap();
            assert_eq!(ui_after.consumed_ns, ui_before_demote.consumed_ns);
            assert_eq!(ui_after.available_ns, ui_before_demote.available_ns);
            let user_after = scheduling_runtime::domain_snapshot(
                user_domain.slot(),
                user_domain.generation(),
                user_domain_policy(),
            )
            .unwrap();
            assert_eq!(user_after.consumed_ns, 3_000_000);

            // A second charge before the old refill matures used to restore
            // full user credit, making this next pinned charge overflow.
            let remaining = rebound_context.scheduling_context.runtime_snapshot().unwrap();
            assert_eq!(remaining.available_ns, helper_initial.available_ns - 4_000_000);
            assert_eq!(remaining.pending_refill_ns, helper_initial.pending_refill_ns + 4_000_000);
            execution_interval::test_open_captured(slot, 11);
            let execution_interval::ConsumedInterval::Active(next) =
                execution_interval::consume(0, slot, ID)
            else {
                panic!("missing post-demotion interval");
            };
            assert_eq!(next.charge(15_000_000, 1_000_000).unwrap().1.charged_ns, 1_000_000);
            let after = rebound_context.scheduling_context.runtime_snapshot().unwrap();
            assert_eq!(after.available_ns, 5_000_000);
            assert_eq!(after.pending_refill_ns, 1_000_000);
            assert_eq!(after.consumed_ns, helper_initial.consumed_ns + 5_000_000);
            assert!(scheduling_runtime::pin_published_funding(helper_stamp_before, 0, ID, 0).is_none());

            drop(scope);
            thread_creation::tests::release_born(main_thread, ID + 1, handle);
            drop(user_domain);
        },
        root_creation::tests::release,
    );
}

#[test]
fn actual_self_demotion_preserves_active_reply_donation_stamp_until_release() {
    root_creation::tests::exec_root_with_admission(
        ID,
        true,
        boot(),
        uiserver_policy(),
        |slot, handle| {
            let user_domain = admit_user_domain();
            let donor = thread_creation::tests::active_sibling(slot, ID + 1, boot());
            let scope = scope();
            let donor_pub = identity::read_dispatch(donor).unwrap();
            let donor_stamp = donor_pub.pager_charge.unwrap();
            assert_eq!(
                donor_stamp.scheduling_domain,
                rustos_user_abi::syscall::IPC_SERVICE_UISERVER
            );

            runqueue::weight::replace(donor, SYSTEM_CLASS_WEIGHT_FLAG | NICE_0_LOAD);
            assert!(donation_publication::bind_with(&scope, 592, ID + 1, ID, true));
            assert!(donation_publication::system_class_with(&scope, ID));

            // Capture the borrowed donor funding pin on this CPU.
            execution_interval::test_open_captured(slot, 10);
            runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | 4 * NICE_0_LOAD);
            assert!(demote_with(&scope));

            // Base weight dropped and own stamp moved to USER_WORKLOAD_DOMAIN.
            assert_eq!(runqueue::weight::value(slot), NICE_0_LOAD);
            let own_after = identity::read_dispatch(slot).unwrap();
            assert_eq!(
                own_after.pager_charge.unwrap().scheduling_domain,
                rustos_user_abi::syscall::USER_WORKLOAD_DOMAIN
            );

            // Active reply donation STILL overrides effective class and charge stamp.
            assert!(donation_publication::system_class_with(&scope, ID));
            let borrowed = donation_ledger::borrowed_context_charge_token(slot)
                .map(|(owner_slot, _)| identity::read_dispatch(owner_slot));
            assert_eq!(
                super::super::local_dispatch::effective_charge_stamp(
                    own_after.pager_charge,
                    borrowed
                ),
                Some(Some(donor_stamp))
            );

            // Active borrowed FundingPin still charges donor's domain cleanly.
            let execution_interval::ConsumedInterval::Active(interval) =
                execution_interval::consume(0, slot, ID)
            else {
                panic!("borrowed interval lost during self-demotion");
            };
            let (charged_owner, outcome) = interval.charge(2_000_000, 1_000_000).unwrap();
            assert_eq!(charged_owner, ID + 1);
            assert_eq!(outcome.charged_ns, 1_000_000);
            let user_after_donor_run = scheduling_runtime::domain_snapshot(
                user_domain.slot(),
                user_domain.generation(),
                user_domain_policy(),
            )
            .unwrap();
            assert_eq!(user_after_donor_run.consumed_ns, 0);

            // Releasing the reply drops donation; effective stamp becomes USER_WORKLOAD_DOMAIN.
            assert!(donation_ledger::release_reply(
                592,
                super::super::ipc_donation::DonationNamespace::IpcReply
            ));
            assert!(!donation_publication::system_class_with(&scope, ID));
            let borrowed_after = donation_ledger::borrowed_context_charge_token(slot)
                .map(|(owner_slot, _)| identity::read_dispatch(owner_slot));
            assert_eq!(
                super::super::local_dispatch::effective_charge_stamp(
                    own_after.pager_charge,
                    borrowed_after
                ),
                Some(own_after.pager_charge)
            );

            drop(scope);
            thread_creation::tests::release_born(donor, ID + 1, handle);
            drop(user_domain);
        },
        root_creation::tests::release,
    );
}

#[test]
fn actual_self_demotion_drops_class_cleanly_when_user_domain_is_not_admitted() {
    root_creation::tests::exec_root_with_admission(
        ID,
        true,
        boot(),
        uiserver_policy(),
        |slot, _| {
            execution_interval::test_open_captured(slot, 10);
            let scope = scope();
            runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | 4 * NICE_0_LOAD);
            assert!(demote_with(&scope));
            assert_eq!(runqueue::weight::value(slot), NICE_0_LOAD);
            assert!(!donation_publication::system_class_with(&scope, ID));
            assert_eq!(
                identity::read_dispatch(slot)
                    .unwrap()
                    .pager_charge
                    .unwrap()
                    .scheduling_domain,
                rustos_user_abi::syscall::IPC_SERVICE_UISERVER
            );
            let execution_interval::ConsumedInterval::Active(interval) =
                execution_interval::consume(0, slot, ID)
            else {
                panic!("interval lost when USER_WORKLOAD_DOMAIN was absent");
            };
            let (_, outcome) = interval.charge(1_000_000, 500_000).unwrap();
            assert_eq!(outcome.charged_ns, 500_000);
            drop(scope);
        },
        root_creation::tests::release,
    );
}

#[test]
fn pre_admit_user_workload_domain_rejects_non_user_and_enables_early_demotion_rebind() {
    let p = user_domain_policy();
    let admission = crate::multitask::SchedulingContextAdmission {
        budget_ns: p.budget_ns,
        period_ns: p.period_ns,
        refill_capacity: p.refill_capacity,
        cpu_mask: p.cpu_mask,
        criticality: p.criticality,
        domain: p.domain,
        policy_epoch: p.policy_epoch,
        timeout_endpoint_cap: p.timeout_endpoint_cap,
    };
    assert!(!pre_admit_user_workload_domain(
        crate::multitask::SchedulingContextAdmission {
            domain: rustos_user_abi::syscall::IPC_SERVICE_VFSD,
            ..admission
        }
    ));
    assert!(!pre_admit_user_workload_domain(
        crate::multitask::SchedulingContextAdmission {
            criticality: 1,
            ..admission
        }
    ));
    root_creation::tests::exec_root_with_admission(
        ID,
        true,
        boot(),
        uiserver_policy(),
        |slot, _| {
            assert!(pre_admit_user_workload_domain(admission));
            // Idempotent when rootd reinstalls the same default policy.
            assert!(pre_admit_user_workload_domain(admission));
            execution_interval::test_open_captured(slot, 10);
            let scope = scope();
            runqueue::weight::replace(slot, SYSTEM_CLASS_WEIGHT_FLAG | 4 * NICE_0_LOAD);
            assert!(demote_with(&scope));
            assert_eq!(
                identity::read_dispatch(slot)
                    .unwrap()
                    .pager_charge
                    .unwrap()
                    .scheduling_domain,
                rustos_user_abi::syscall::USER_WORKLOAD_DOMAIN
            );
            let execution_interval::ConsumedInterval::Active(interval) =
                execution_interval::consume(0, slot, ID)
            else {
                panic!("interval lost during demotion into pre-admitted user domain");
            };
            drop(interval);
            drop(scope);
        },
        root_creation::tests::release,
    );
}
