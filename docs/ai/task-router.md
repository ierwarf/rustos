# AI Task Router

Route table from task to owner doc.

## Source-work routing

For every implementation or review, apply [Safe maintenance](core-engineering-contract.md#safe-maintenance).
Choose readable, misuse-resistant interfaces that a future human or agent can
modify safely without reconstructing hidden assumptions.

Use `rg` for exact text and Serena for symbol/reference-aware navigation and
editing. Serena is preferred when it helps, but is not a mandatory gate. The
scope of a task is set by the requested goal and its real dependencies: read
and change every producer, consumer and call site that the goal touches, across
as many subsystems as that takes.

## Task routes

| User task | Read first | Then only if unresolved |
| --- | --- | --- |
| Resume prior work / prepare session handoff | `session-handoff.md` repository snapshot, never local authority | live goal + `git status --short` + `git log -1`, then one owner contract |
| Linux `pipe`/`eventfd` semantics, local fd kinds, `WAITSET_PROVIDER_KERNEL` | `abi/local-fd.md` | `kernel/ps/src/user/{pipe,eventfd,local_wait}.rs`, `service_ops/local_fd.rs`; probe `kvm-smoke --local-fd-probe` |
| VFS sequential read cursor ownership & checkpoint ABI redesign (Item 2.3) | `abi/vfs-cursor-checkpoint.md` | `abi/vfs-storage.md`, `services/vfsd/src/{state_storage.rs,state_checkpoint.rs,state_files.rs}`, `formal/vfs-open-description-recovery/VfsOpenDescriptionRecovery.tla` |
| Build/check issue | `.agents/skills/rustos-build/SKILL.md` or the failing diagnostic | search `commands.md` only if exact invocation remains unclear |
| Development-speed/tooling change | exact active hook/config | `commands.md` if a build invocation is part of the issue |
| Run/KVM/debug issue | `.agents/skills/rustos-kvm/SKILL.md` | exact KVM owner; bounded `build/kvm/` evidence after symptom is known |
| Physical GPU/VFIO continuation | `physical-gpu-status.md` | search the owning `contracts-abi.md` heading, then exact hostd/xtask/DVM owner |
| App GPU acceleration on real hardware: Chrome first, Linux GL/Vulkan, later Wine D3D | `chrome-gpu-amdgpu-tunnel-design.md` (physical), `chrome-gpu-rollout-plan.md`, `chrome-gpu-g0-evidence.md` | `chrome-gpu-acceleration-design.md`, `abi/app-dmabuf.md`, `abi/driver-domain.md`, `physical-gpu-status.md`, `abi/gpu-rpc.md` (render RPC channel to the DVM virgl worker) |
| Large-file I/O / future ext4 or NTFS support | `large-file-io-plan.md` (proposal, not implemented support) | owning sections of `abi/vfs-storage.md`, `abi/loader-scheduling.md`, and pager contract |
| Package/stage/registry | search the owning heading in `contracts-infra.md` | affected manifest and exact parser/stage range |
| Kernel API/change | `kernel-api-map.md` | relevant `kernel/*/src/api.rs`, then backing symbol |
| Kernel boot order | `kernel-api-map.md` | search the relevant `contracts-infra.md` heading, then exact boot symbol |
| SMP/AP/IPI/per-CPU/TLB | `smp-contract.md` | relevant API/infra contract and measured owner |
| Paging/page fault/pagerd/VMA | search the owning heading in `pager-protocol-contract.md` | exact pager/MM/compat/service symbol |
| Logging/fault injection | search the owning heading in `contracts-infra.md` | exact config/source owner; `commands.md` only if invocation detail matters |
| Runtime launch/session | search the owning heading in `contracts-infra.md` | live `IPC_SERVICE_SESSION_RUNTIME` endpoint: `services/runtimed/src/session.rs`; historical `IPC_SERVICE_SESSIOND` is a wire/source alias, not a binary |
| Windows NT syscalls (waits, user APCs, tokens, info classes, `nt-probe`) | `abi/win32-nt.md` | `kernel/compat/src/user/syscall/windows/{nt_dispatch,token,sync}.rs`, `apps/windows/nt-probe` |
| Windows window/message server (`winsrvd`, `wine_server_call`, Wine session shm) | `abi/winsrvd.md` (running service and known unfinished cases) | `abi/winui.md`, `vendor/wine/include/wine/server_protocol.h`, `kernel/compat/src/user/syscall/windows/sync/objects.rs` |
| UI/rendering | scoped search in `services/uiserver/src` | `repo-map.md` only if ownership is unclear |
| Performance optimization/profiling | `.agents/skills/rustos-performance-optimization/SKILL.md` | search `performance-hardening.md`, then measured owner and exact hot symbol |
| Service waits on another service / overload / timeout-retry / mutation outcome after a lost reply | `service-concurrency-contract.md` | owning per-service doc named in its work-class table; `timeout-recovery.md` for recovery ownership |
| IPC/syscall/scheduler cost | performance skill + exact benchmark symptom | search the synchronous-IPC section of `performance-hardening.md` and matching `docs/benchmarks/README.md` range |
| Hardening/security review | relevant section of `core-engineering-contract.md`, then highest-risk owner contract | add ABI/API/system-flow ranges only for crossed boundaries |
| Add or change an ABI/syscall/handle/protocol identifier, or kernel scope question | `../architecture/evolution-rules.md` | owning `abi/*.md` section and `libs/rustos-user-abi` constants |
| Ring0/ring3 ownership | search the owning heading in `contracts-abi.md` | exact broker/service/API owner |
| Object, process, or thread lifecycle / retired `procd` | [Lifecycle contract](lifecycle-contract.md) | `kernel/object/{handle,identity}.rs`, `kernel/ps/src/multitask/`, `services/syscalld/src/fork_lane.rs`, `services/loaderd/src/` |
| Ring 3 change across a service boundary | [Ring 3 change guide](ring3-change-guide.md) | canonical wire producer, receive owner, reply/commit custody and matching behavioral witness |
| Add service/app/driver | `workflows.md` | closest manifest/source and target files |
| Docs update | target doc | `docs/SUMMARY.md` only when navigation changes |
| Agent policy | `AGENTS.md` | exact active skill/hook/config |

## Working rules

- Explore until the owner, the contract and every dependent call site are
  known; there is no file-count or range limit.
- Do not patch runtime failures without evidence.
- `session-handoff.md` is a dated snapshot; verify its claims against the live
  goal, checkout, and `git status --short` before resuming.
- Search large contracts by owning heading instead of reading them from the top
  merely because the subsystem appears somewhere in the task.
