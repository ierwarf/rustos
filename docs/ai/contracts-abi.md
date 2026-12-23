# AI Contracts — Kernel/Service ABI

IPC service IDs, broker syscalls, handle transfer, and service routing. For package/stage/build/logging: `contracts-infra.md`.
Cross-owner composition is indexed by `system-flows.md` and
`formal/system-flows.tsv`; this file remains the detailed owner/wire contract.

Deadline propagation, mutation custody and provider recovery are composed in
[Timeout and recovery ownership](timeout-recovery.md), with links to each owner.
Object, process, and thread state machines and ownership live in the
[Lifecycle contract](lifecycle-contract.md).
The rules a Ring3 service follows while it waits on another service (work
classes, reply authority, overload refusal, outcome vocabulary, deadline
constants) are in the [service concurrency contract](service-concurrency-contract.md).

## Kernel/Userspace ABI Surface

See [Core ABI and service registry](abi/core.md#kerneluserspace-abi-surface).

## Boot Initial Task

See [Core ABI and service registry](abi/core.md#boot-initial-task).

## IPC Service Registry

See [Core ABI and service registry](abi/core.md#ipc-service-registry).

## Driver domain contract

See [Driver-domain wire and ownership contract](abi/driver-domain.md#driver-domain-contract).

## Handle Transfer

See [IPC transfer, wait and performance contracts](abi/ipc.md#handle-transfer).

## IPC Wait Discipline

See [IPC transfer, wait and performance contracts](abi/ipc.md#ipc-wait-discipline).

## IPC Performance Acceptance

See [IPC transfer, wait and performance contracts](abi/ipc.md#ipc-performance-acceptance).

## VFS Surface (`vfsd`)

See [VFS and storage contracts](abi/vfs-storage.md#vfs-surface-vfsd).

## Storage Surface (`storaged`)

See [VFS and storage contracts](abi/vfs-storage.md#storage-surface-storaged).

## Input Surface (`inputd`)

See [Input, console and device contracts](abi/input-console-device.md#input-surface-inputd).

## Console / TTY Surface (`runtimed` session policy)

See [Input, console and device contracts](abi/input-console-device.md#console--tty-surface-runtimed-session-policy).

## Device Surface (`devmgrd`)

See [Input, console and device contracts](abi/input-console-device.md#device-surface-devmgrd).

## Process Loader Surface (`loaderd`)

See [Loader and scheduling-context contracts](abi/loader-scheduling.md#process-loader-surface-loaderd).

### Process Broker Session

See [Loader and scheduling-context contracts](abi/loader-scheduling.md#process-broker-session).

## One process model for both personalities

A Linux ELF and a Windows PE are the same kind of process; they differ only in
the syscall ABI (`UserAbi`) and the personality's own platform. Process
credentials (`uid`, `gid`, `euid`, `egid`, saved ids, `logical_admin`) live in
one owner, `ProcessSecurityContext`; Linux `setuid`/`setres*id` write it
through `UserProcessState::set_ids`, and `LinuxPosixPolicy` holds only
rlimits, umask, nice and process-group/session ids. Before 2026-12-09 `setuid`
updated a second copy, so peer credentials, `/proc`, IPC stamps and the
`logical_admin` checks kept the pre-drop identity.

Every branch on `UserAbi::Linux`/`UserAbi::Windows` in production code is
tagged `// abi(<dispatch|identity|guard|policy>): <reason>` or listed in
`docs/ai/abi-branch-baseline.tsv`; `cargo xtask check` (`abi-branches`) fails on
a new untagged site. Prefer sharing the code to adding a branch.

## Scheduling-context accounting snapshot

See [Loader and scheduling-context contracts](abi/loader-scheduling.md#scheduling-context-accounting-snapshot).

## Network Surface (`netd`)

See [Network, process policy, display and scheduler contracts](abi/policy-display.md#network-surface-netd).

## Process Policy Surface (retired `procd`; Ring 0 + `syscalld`)

See [Network, process policy, display and scheduler contracts](abi/policy-display.md#process-policy-surface-retired-procd-ring-0--syscalld).

## Syscalld Residual Surface

See [Network, process policy, display and scheduler contracts](abi/policy-display.md#syscalld-residual-surface).

## Commercial-Max Protocol

See [Network, process policy, display and scheduler contracts](abi/policy-display.md#commercial-max-protocol).

## Display Surface

See [Network, process policy, display and scheduler contracts](abi/policy-display.md#display-surface).

## Scheduler

See [Network, process policy, display and scheduler contracts](abi/policy-display.md#scheduler).
