# Summary

[Documentation Home](index.md)

# Start

- [Getting Started](getting-started.md)
- [Execution Flow](execution-flow.md)

# Architecture

- [Microkernel Overview](architecture/microkernel-overview.md)
- [Userspace Services](architecture/services.md)
- [Userspace Compatibility](architecture/userspace-compat.md)
- [UI Server & Wayland](architecture/ui-server.md)
- [Ring3 Process Model](architecture/ring3-process-model.md)
- [Job Model and Resource Accounting](architecture/job-model.md)
- [TLB Shootdown Design](architecture/tlb-shootdown-design.md)
- [Structure Guide](structure.md)
- [Logging Guide](logging.md)
- [Fault Injection](fault-injection.md)

# OS Developer APIs

- [Kernel API](api/kernel.md)
- [xtask API](api/xtask.md)
- [Package Manifest API](api/package-manifest.md)
- [Runtime Control API](api/runtime-control.md)

# Guides

- [Add a Service](guides/add-service.md)
- [Add an App](guides/add-app.md)
- [Build Artifacts and Disk](guides/build-artifacts.md)

# Reference

- [Paths](reference/paths.md)
- [Environment Variables](reference/env.md)

# Validation

- [Ring 3 and non-core Ring 0 reliability batch](validation/ring3-reliability-batch.md)

# AI Agent Reference

- [AI Map](ai-map.md)
- [AI Agent Reference](ai/README.md)
- [Task Router](ai/task-router.md)
- [Session Handoff](ai/session-handoff.md)
- [Repo Map](ai/repo-map.md)
- [Commands](ai/commands.md)
- [Contracts](ai/contracts.md)
  - [ABI and Service Owners](ai/contracts-abi.md)
  - [Lifecycle Contract](ai/lifecycle-contract.md)
  - [Structural Ownership](ai/structural-ownership-design.md)
  - [SMP Contract](ai/smp-contract.md)
  - [Pager Contract](ai/pager-protocol-contract.md)
- [Performance & Hardening](ai/performance-hardening.md)
- [IPC & Syscall Cost](benchmarks/README.md)
- [Physical GPU Status](ai/physical-gpu-status.md)
- [Kernel API Map](ai/kernel-api-map.md)
- [Workflows](ai/workflows.md)
- [Large-file I/O and Filesystem Expansion Plan](ai/large-file-io-plan.md)
