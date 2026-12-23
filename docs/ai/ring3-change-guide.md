# Ring 3 change guide

Start with the actual owner, not the historical endpoint name. For live boot services, the executable spelling and supervisor parent come from [service_catalog.rs](../../libs/rustos-component-model/src/service_catalog.rs). Its text and NUL-terminated paths share one declaration. Rootd overlays scheduling, routes and capabilities in its [manifest](../../services/rootd/src/service_manifest.rs). An allowed route is not proof that the caller currently owns a lease or waits synchronously.

| If the change touches… | Start here | Then check |
|---|---|---|
| Session policy endpoint 11 | `IPC_SERVICE_SESSION_RUNTIME`, published in [runtimed/session.rs](../../services/runtimed/src/session.rs) | `IPC_SERVICE_SESSIOND` is a historical ABI alias only. Automatic launches use the signed runtime catalog; the separate legacy client was retired. |
| VFS/PAGERD library reads | [wire decoder](../../libs/rustos-user-abi/src/syscall/vfs_library_read.rs), then the VFS receive owner | Full wire and nonzero deadline select queued custody. Exact cold faults and immutable warm discovery have separate VFS lanes. Warm publishes only after the pinned mount/source/proof still match; unsupported backings keep the legacy path within the caller's original deadline. |
| Executable snapshot and spawn | loaderd staging and exact launch lease, then mapping | Read-only FAT snapshot planning and final map validation run outside VFS_STORAGE; commit rechecks the exact mount/source/proof. Mutable planning retains its original gate. Only the exact caller's terminal transition takes a prepared image. |
| Fork / `execve` / retired `procd` | `services/syscalld/src/fork_lane.rs` (`PROCD_OP_FORK`), direct `loaderd` `LOADER_OP_EXEC_TARGET`, Ring 0 `kernel/ps` signals/`wait4` | Standalone `procd` (service ID 9) is retired; compat uses `ReplyAuthority::Detachable` for fork RPCs to `syscalld` and calls `loaderd` directly with a Ring 0 `exec_ticket` |
| UI input/screen timing | uiserver input, Wayland dispatch, then DVM display | App event delivery, RustOS UI dequeue, DVM fence/present and physical scanout are different endpoints |

## Match the check to the claim

- **Host behavioral test:** exercise the same decision function as production; fake transport or storage rather than rewriting the state machine. If the binary has `test = false`, a library test is not a boot test. Use `cargo xtask dev-plan` to find package/feature commands.
- **Formal source linkage:** a line/token anchor locates glue; it does not prove the branch is reachable, ordered on every path, or used by the signed service. Rust anchors ignore formatting/comments and cannot match code shown only inside a literal. They do not change the linked Herd test; the C anchors still use their original literal checker. Keep source-bound Loom/Shuttle and behavior cases for concurrent custody and retry.
- **Cross-service behavior:** check signed boot or explicit fault/restart scenarios at the real boundary. Dry-run validates inputs only. Record XML/test counts, boot markers, or the specific untested scenario instead of substituting a successful compile.
- **Before widening a patch:** follow both directions (result and cancellation/replacement), identify the exact generation, and keep the original absolute deadline. If the kernel only classifies or commits a capability, do not use that as a reason to move user policy into Ring 0.

