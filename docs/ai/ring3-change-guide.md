# Ring 3 change guide

Start with the actual owner, not the historical endpoint name. For live boot services, the executable spelling and supervisor parent come from [service_catalog.rs](../../libs/rustos-component-model/src/service_catalog.rs). Its text and NUL-terminated paths share one declaration. Rootd overlays scheduling, routes and capabilities in its [manifest](../../services/rootd/src/service_manifest.rs). An allowed route is not proof that the caller currently owns a lease or waits synchronously.

| If the change touches… | Start here | Then check |
|---|---|---|
| Session policy endpoint 11 | `IPC_SERVICE_SESSION_RUNTIME`, published in [runtimed/session.rs](../../services/runtimed/src/session.rs) | `IPC_SERVICE_SESSIOND` is the historical ABI alias; the [sessiond package](../../services/sessiond/RUSTOS.package.toml) is the optional legacy client, not the owner |
| VFS/PAGERD library reads | [wire decoder](../../libs/rustos-user-abi/src/syscall/vfs_library_read.rs), then the VFS receive owner | Exact wire length and cold deadline select reply transport; identity and expiry admission are separate; live file authorization stays with VFS/storage |
| Executable snapshot and spawn | loaderd staging and exact launch lease, then mapping | ELF main/interpreter are staged, PE registry/DLL snapshots are not all staged; only the exact caller's terminal transition takes a prepared image |
| Procd short/slow routing | procd dispatch, then the compat transport | “SHORT” is an execution class, not permission to use a receiver-bound reply. A pending fork inheritance can move it to another worker |
| UI input/screen timing | uiserver input, Wayland dispatch, then DVM display | App event delivery, RustOS UI dequeue, DVM fence/present and physical scanout are different endpoints |

## Match the check to the claim

- **Host behavioral test:** exercise the same decision function as production; fake transport or storage rather than rewriting the state machine. If the binary has `test = false`, a library test is not a boot test. Use `cargo xtask dev-plan` to find package/feature commands.
- **Formal source linkage:** a line/token anchor locates glue; it does not prove the branch is reachable, ordered on every path, or used by the signed service. Rust anchors ignore formatting/comments and cannot match code shown only inside a literal. They do not change the linked Herd test; the C anchors still use their original literal checker. Keep source-bound Loom/Shuttle and behavior cases for concurrent custody and retry.
- **Cross-service behavior:** check signed boot or explicit fault/restart scenarios at the real boundary. Dry-run validates inputs only. Record XML/test counts, boot markers, or the specific untested scenario instead of substituting a successful compile.
- **Before widening a patch:** follow both directions (result and cancellation/replacement), identify the exact generation, and keep the original absolute deadline. If the kernel only classifies or commits a capability, do not use that as a reason to move user policy into Ring 0.

