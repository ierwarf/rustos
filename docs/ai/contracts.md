# AI Contracts — Index

Split into two focused files. Load only what the task needs.

- `contracts-infra.md` — package manifest, stage outputs, runtime control,
  kernel API, kernel build, fault injection, logging, docs.
- `contracts-abi.md` — kernel/userspace ABI, IPC service IDs, broker syscalls,
  handle transfer, service routing, display/scheduler contracts.
- `service-concurrency-contract.md` — rules for Ring3 services that wait on
  other services: work classes, reply authority, overload, deadlines, outcomes.
- `system-flows.md` — cross-owner lifecycle composition and the executable
  requirement/hazard/model/source/witness graph.
- `performance-hardening.md` — short runbook for evidence-driven boot/runtime
  bottleneck fixes and cleanup decisions.

When updating contracts: edit the file whose section owns the changed behavior.
If a high-risk change crosses owners, also update `system-flows.md` and
`formal/system-flows.tsv`.
