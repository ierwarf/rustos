# Service runtime bounded lifetime witnesses

These are bounded regression witnesses, not whole-runtime proofs. The shared
proof crate currently needs the baseline `irq_safe` shim repair to compile.
Run the schedulers serially (`--test-threads=1`): concurrent Loom/Shuttle tests
in one process emitted Shuttle execution-context panics despite reporting pass.
Loom uses preemption bound 3; Shuttle samples 3,000 schedules and models all
atomic orderings as SeqCst. Loom alone tracks plain payload accesses.

| Source | Evidence and remaining boundary |
| --- | --- |
| `allocator.rs` | The new Loom witness uses the actual `alloc_lock` with a tracked `UnsafeCell` held for the full access, but does **not** execute allocator metadata, alloc/free/realloc, mapped regions, or futex syscalls. Existing native `realloc_grows_and_shrinks_in_place_and_preserves_contents` exercises in-place growth/shrink, move, contents and coalescing; `randomized_realloc_alloc_free_keeps_heap_invariants_and_contents` checks real metadata and payloads over 20,000 single-thread operations. Concurrent actual allocator lifetime and mapping/growth remain unproved. |
| `alloc_lock.rs` | New tracked two-contender Loom test; sleep is a yielding retry, not the futex. Existing `r3-alloc-lock-mutex` checks the production lock and model futex under both schedulers. Actual compare-and-sleep, wake and syscall errors remain platform boundaries. |
| `completion_wait.rs` | The new Loom/Shuttle witness calls actual `slot_pool` transitions for reuse and uses atomic stand-ins for endpoint, grant mask, latch and result. It checks the handoff and a late latch interleaving under the explicit assumption that each notification is followed by a result read. It does **not** run `CompletionWait::acquire`, `Drop`, the pacer, provider, or real endpoint/grant/receive syscalls; it cannot establish their integration or eventual notification. Existing native tests cover bitmap exhaustion, reuse and Drop. |
| `slot_pool.rs` | New forced single-slot handoff and delayed model notification; existing `slot-last-claimant` and `slot-publication` test contention and publication under both schedulers. |
| `admission.rs` | No new witness. Existing class-limit proofs cover permit capacity, not concurrent registration/reporting. |
| `provider_client.rs` | No new witness; mutable session transitions rely on caller serialization. Endpoint cache, RPC retries, rootd idempotency and epoch integration remain unproved here. |
| `lifecycle.rs` | Existing `p2-drain-no-lost-event` targets production `drain_ack`, not the syscall mapping, queue copyout or consumer application. Native lifecycle tests cover sampled acknowledgment; no new witness here. |
| `heartbeat.rs` | No new witness. Mutable heartbeat state assumes serialized polling; actual RPC, exact-incarnation replay and supervisor behavior remain unproved here. |

No production defect was demonstrated by these witnesses. A stale notification
is only harmless if the caller actually rereads authoritative state and the
platform implements its advertised latched endpoint semantics. Those properties
need integration tests, not inference from this latch model.
