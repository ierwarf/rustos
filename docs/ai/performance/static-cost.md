# OS hot-path source costs

`cargo xtask cost-check` checks the reviewed Rust source boundaries in
[`static-costs.toml`](static-costs.toml). It does not compile the guest, boot a
VM, or estimate latency/FPS. The first inventory covers local dispatch, IPC
payloads, MM and TLB, VFS and billing, block admission, network rings and
streams, input, virtgpu, and NT completion ports. This is **not** coverage of
all code in those subsystems. The existing
[`check-performance-contracts.sh`](../../../formal/check-performance-contracts.sh)
continues to enforce separate source/ABI invariants.

```sh
mkdir -p build/cost-check
cargo xtask cost-check --report build/cost-check/current.json
cargo xtask cost-check --candidate build/cost-check/proposed.json
```

The optional files must be new. JSON reports carry the source SHA-256 of each
inventoried file, scope, effect, and call-site coordinates. A baseline candidate
never overwrites the checked-in baseline or suppresses a failing comparison.
Only approve its diff after reviewing the changed operation and the relevant
helpers. Tighten ceilings after removing cost; don't refresh unrelated scopes.
CI runs the check before compiling RustOS and `dev-plan` routes local changes
through it.

## Interpreting a budget

Each baseline vector lists, in order:

1. Source operation sites (both alternative branches count).
2. Sites nested in a loop or callback.
3. Sum of known local visits, counting ordinary sites once and multiplying
   nested literal ranges where possible.
4. Sites with an unknown repeat count. If this is nonzero the previous number
   is **partial**, not a bound for the whole operation.

Known effects are scoped **syntactic** call selectors, with exact receivers
preferred over general method names. Loops are checked as syntax, not inferred
from types or the compiler's optimization. For reviewed copy primitives, the
report includes their size expression and its unit (bytes or elements); a
literal and known local repeat bound also yield a numeric upper bound on that
site. A changed argument expression requires review, even when symbolic. A
symbolic expression's value and changes to its producer or constants are not
inferred. The report also includes opaque calls; adding a new unresolved
helper or moving an operation into a loop is not treated as zero cost. Macro
bodies are opaque with a fingerprint of their input tokens. A missing or
ambiguous source anchor fails the check.

Select the narrow owner that actually crosses a costly boundary. Inventory
both the admission wrapper and the costly helper when that relationship is
important. Do not assume a checked caller proves uninspected callee bodies or
other Rust/C/assembly paths. Opaque baselines are reviewed exclusions, not
proofs of cheapness. The checker cannot infer runtime call frequency, input
shape, contention, cache behavior, or compare Linux and RustOS wall time.
Follow a structural win with a controlled runtime measurement only when a
latency or throughput claim is needed; use ordinary smoke tests separately
for correctness.

## First structural changes

- Fused TCP adds an alternative copy from the writer into the peer RX ring.
  `net-stream-send` counts both copy sites syntactically, even though the
  direct and queued actions are mutually exclusive. `net-stream-fused-pump`
  separately accounts for the queued TX-to-RX copy and the unbounded-in-syntax
  retry loop. Each successful claim is bounded by queued TX bytes and free
  peer RX space; the inventory makes no bound on claim repetitions.
- NT IOCP packet operations were taking one global queue lock and scanning
  the port table to prune dead entries and find the target port. Port-owned
  queues remove both global scans and the global queue lock on post, remove,
  and depth query. Each operation acquires one local lock; the compat waiter
  scan is unchanged and has its own inventoried boundary.
- Immutable mapping write upgrades now draw fresh frames in bounded batches
  of at most 64, instead of drawing one frame per leaf. For a 65-page upgrade
  with full refills that is **65 → 2 allocator calls**. Per-leaf ownership
  validation, copying, quota charges and PTE publication still occur. Partial
  fills can require more refills; an error releases both the unused tail and
  the already claimed, unpublished copies.
- Virtgpu explicit transfers fill or consume transport slots directly; the
  retired `ShadowScratch::prefix` scope is replaced by `RenderFile::read_shadow`.
  EXECBUFFER still retains an exact upload snapshot for chunks that need
  preserving readback. Only this arm copies that snapshot into the slot;
  other uploads read shadow backing into the slot. The wrapper and backing
  read scopes describe the same read, not two copies. Fenced readback compares
  snapshots to avoid losing independent CPU writes. Read profiling locks once
  per read, write profiling once per published run, not once per batch.
  Explicit TRANSFER preserves its chunk order. `WAIT` has no shadow copy.

## Fenced virtgpu readback inventory

The inventory now follows the readback batch, its exact-length publication
and the virgl span planner rather than treating calls to those helpers as
free. EXECBUFFER has three phase accounting locks and may try to submit
behind unshared uploads without waiting for credit. The normal and failed
upload drains settle a pipelined submission on alternative paths; otherwise
there is one synchronous call. The two explicit fence releases are disjoint:
upload failure after successful submission, or a failed fence wait. These
sites are not two releases per fence. The RPC effects count fill/consume
and ordinary submit/finish sites separately, not complete round trips.
After the fence retires, each response is COPY-only;
one batch has at most four tickets. Additional slots are attempted without
waiting for credit while the batch holds outstanding responses. Every
issued ticket is settled even after an error. The per-reply comparison
and publication remain covered separately.

The shadow-stage loop count includes both the exact-overwrite and the
upload/preserve branches. They are mutually exclusive for a given object:
a mixed plan places overwrite ranges in both upload and preserving
readback, with no direct branch. The four source loop sites therefore
do not mean four traversals of a single object's ranges. Existing
pixel-checked measurements and their mixed latency changes are described
in [the GPU matrix](gpu-matrix.md); this inventory reconciliation changes
no kernel behavior and does not claim an additional speedup.
