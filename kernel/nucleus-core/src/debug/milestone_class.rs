//! How a milestone's loss is classified, and what that costs it.
//!
//! The acceptance harness reads some milestone frames as evidence and treats
//! their absence as a failure, while the per-dispatch measurements are
//! deliberately one-shot. Keeping that policy in one place is what lets the
//! emission path stay a single flow with one decision in it.
//!
//! - Owner: the debug sink owns bounded output attempts and deferred custody.
//! - Boundary: only exact acceptance names/families require sink delivery;
//!   classification grants no process or broker authority.
//! - Lifecycle: required records retain custody when immediate output contends.
//! - Concurrency: the serialized sink/deferred owner allocates output sequence;
//!   this pure selector neither waits nor acquires a lock.
//! - Failure: bounded queue exhaustion remains explicit loss, not proof success.
//! - Forbidden: no broad policy-marker prefix or one-shot scheduler promotion.
//! - Evidence: native exact-class tests and strict JobPolicy host acceptance;
//!   models do not prove physical output, queue capacity or arbitrary progress.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MilestoneOutputClass {
    BestEffort,
    BootTrace,
    Measurement,
    Required,
    QualificationCritical,
}

impl MilestoneOutputClass {
    /// Whether losing this milestone would invalidate acceptance evidence.
    pub(super) const fn must_reach_sink(self) -> bool {
        matches!(self, Self::Required | Self::QualificationCritical)
    }

    pub(super) const fn admits_debugcon(self, info_enabled: bool, boot_trace: bool) -> bool {
        match self {
            Self::BootTrace => boot_trace,
            _ => self.must_reach_sink() || info_enabled,
        }
    }

    pub(super) const fn output_attempts(self) -> usize {
        match self {
            Self::Required | Self::QualificationCritical => {
                super::REQUIRED_MILESTONE_OUTPUT_ATTEMPTS
            }
            Self::BestEffort | Self::BootTrace | Self::Measurement => 1,
        }
    }
}

pub(super) fn milestone_output_class(name: &str) -> MilestoneOutputClass {
    match name {
        "smp-qualification-ready"
        | "smp-qualification-start"
        | "smp-qualification-finish"
        | "smp-qualification-complete"
        | "hecs-registers"
        | "hecs-rsp-arrivals" => MilestoneOutputClass::QualificationCritical,
        // These timings describe intermediate steps, not proof of a usable
        // CPU. Keep them in the milestone ring without serializing every
        // AP's INIT/SIPI progress onto the default boot's critical path.
        "smp-init-assert-begin"
        | "smp-init-assert-complete"
        | "smp-init-deassert-complete"
        | "smp-init-settled"
        | "smp-first-sipi-complete"
        | "smp-second-sipi-complete"
        | "smp-startup-ipi-sent"
        | "smp-ap-rust-entry"
        | "smp-ap-tsc-warp"
        | "console-load-enter"
        | "console-load-allowed"
        | "console-read-begin"
        | "console-read-done"
        // Detailed IPC observations, demand paging/loader profiling and
        // census rows are not acceptance signals. Keep them in the local
        // milestone history and off the byte-at-a-time sink by default.
        | "ipc-fast-reply-wake-deferred"
        | "ipc-terminal-wake-not-waiting"
        | "pager-fault-around-pages"
        | "library-bind-mismatch"
        | "proc-image-bytes"
        | "fork-clone-leaves"
        | "frame-batch-alloc"
        | "frame-batch-free"
        | "pager-anon-fault-progress"
        | "pager-anon-folio-installed"
        | "phys-contig-scan"
        | "phys-scan-word-work"
        | "phys-frame-scan-total"
        | "phys-frame-scan-work"
        | "phys-cache-scan-total"
        | "phys-cache-scan-work"
        | "phys-run-scan-total"
        | "phys-run-scan-work" => MilestoneOutputClass::BootTrace,
        _ if name.starts_with("pager-anon-census-") => MilestoneOutputClass::BootTrace,
        _ if name.starts_with("kernel-scheduler-") => MilestoneOutputClass::Measurement,
        _ if name.starts_with("smp-")
            || name.starts_with("product-")
            || name.starts_with("sched-activation-")
            || name == "dvm-block-first-completion"
            || name == "dvm-block-transport-revoked"
            || name == "task-context-corrupted"
            || name == "linux-user-fault"
            || name == "linux-user-page-fault-address"
            || name == "kernel-stack-highwater"
            || name == "kernel-stack-guard-fault"
            || name == "fatal-init-load"
            || name == "fatal-init-spawn"
            || name == "pager-user-fault-vma-rejected"
            || name == "pager-user-anon-fault-refused"
            || name == "linux-thread-clone-rejected"
            || name == "linux-thread-clone-stage"
            || name == "linux-thread-stack-exhausted"
            || name == "linux-fork-stage"
            || name == "linux-fork-procd-refused"
            || name == "root-creation-refused"
            || name == "process-publish-refused"
            || name == "kmem-page-table-limit-smoke"
            || name == "job-policy-current-cache-checked"
            || name.starts_with("ipc-donation-")
            || name.starts_with("dvm-input-")
            || name.starts_with("app-dmabuf-") =>
        {
            MilestoneOutputClass::Required
        }
        _ => MilestoneOutputClass::BestEffort,
    }
}

pub(super) fn milestone_loss_snapshot(
    output_class: MilestoneOutputClass,
    milestones_dropped: u64,
    discarded_bytes: u64,
    qualification_milestones_dropped: u64,
    qualification_discarded_bytes: u64,
) -> (u64, u64) {
    match output_class {
        MilestoneOutputClass::QualificationCritical => (
            qualification_milestones_dropped,
            qualification_discarded_bytes,
        ),
        _ => (milestones_dropped, discarded_bytes),
    }
}

/// Milestones emitted once per process lifecycle step (spawn, exec prepare/map/
/// commit, activation, termination). A debugcon frame is a synchronous VM exit
/// (about 3.5 ms for one milestone line), so a fork or exec loop that wrote all
/// of them would measure the console. They always reach the bounded in-memory
/// ring; only a sample reaches the wire. Failure evidence is deliberately not in
/// this family.
pub(super) fn per_process_lifecycle(name: &str) -> bool {
    matches!(
        name,
        "spawn-user-process"
            | "spawn-user-process-state"
            | "retired-task-ipc-cancelled"
            | "pager-anon-reservation"
            | "proc-prepare-published"
            | "proc-map-file-batch"
            | "proc-linux-runtime-published"
            | "proc-commit-address-space-begin"
            | "proc-commit-address-space-done"
            | "proc-commit-prepare-done"
            | "proc-activate-batch-member"
            | "proc-activate-batch-committed"
            | "proc-activate-committed"
    ) || name.starts_with("lifecycle-")
}

/// Keep a small sample during boot too, instead of echoing every successful
/// process transition. The milestone history keeps the unsampled data; full
/// output is opt-in with boot tracing. Failure records are not sampled.
pub(super) const LIFECYCLE_EARLY_EMISSIONS: u64 = 16;

pub(super) const fn lifecycle_sample_admits(occurrence: u64) -> bool {
    occurrence <= LIFECYCLE_EARLY_EMISSIONS || occurrence.is_power_of_two()
}
