# Ring3 component model — implementation and cutover ledger

**Status (2026-10-31): partial integration. The eight-stage migration is NOT
complete.** This document distinguishes shipped source changes, pure policy
models, and missing kernel/service enforcement. Do not advertise the new
library as replacing the existing rootd/Job/IPC authorities.

## Applied integration

- `rustos-component-model` is a no_std, no-unsafe, userspace-only library.
  It has generation-bound `ComponentId`, bounded `Graph`, hierarchical
  `JobCeiling`, single-use charge tickets, scoped capability offers,
  canonical-encoding IDL/field checks, restart policy, memory-pressure and
  client-funded session *policy*, health probes and update/rollback models.
  Each capability offer now carries a monotonic issuance epoch: withdrawn and
  subsequently reissued offers do not revive an earlier session. The
  `Sessions` policy charges exactly one session unit to its client and
  scavenges revoked-route charges without waiting for their TTL.
- `rootd::component_policy::preflight` runs **once before rootd endpoint
  publication**, checks the immutable bootstrap/post-init manifests, rejects
  duplicate service identities, invalid paths, malformed scheduling contexts
  and non-forward bootstrap dependency edges. It performs no kernel syscall.
- `rootd::component_policy::route_allowed` consumes the immutable
  `SERVICE_ROUTING_MANIFEST` of 19 directed lookup offers alongside
  bootstrap-dependency grants. Bootstrap preflight rejects unknown service
  identities, self-edges, duplicate offers and redundant bootstrap grants.
  An exhaustive old-versus-new authority-matrix test covers the current
  service inventory, including unknown principals. Rootd still binds exact
  sender identity and lease generations; the table grants **no** kernel
  handles and inserts no additional synchronous IPC.
- `rootd` requires each running service to have one unambiguous PID
  and checks post-init reporter ancestry before admitting UI service identity.
  A conflicting live lease is denied, including when an old exit report is
  delayed. Existing kernel-stamped sender identity is still authoritative.
- `rootd::ServiceCheckpointStore` grows records on demand rather than
  reserving all 32,768 slots during bootstrap; fallible record-vector and scan
  reservations return ENOMEM. B-tree index insertion retains the standard
  allocator-failure behavior. This is still an
  **in-memory** restart checkpoint, not durable crash storage.
- Ring3 IDL schemas are authored in `schemas/ring3/control.json` and
  converted deterministically to no_std Rust field definitions by
  `tools/ring3_idl_codegen.py`. CI rejects stale generated files.
  Several generated schemas now carry production control-plane operations;
  other schemas remain staging contracts, and the kernel checkpoint syscall
  and many service protocols still use `repr(C)` structures. See the live
  schema list below.
- `Graph::from_manifest` admits topologically sorted nested components
  one parent at a time before admitting each child. Its output is private
  until all exports and offers validate; malformed dependency indices
  fail closed. A dedicated nested-realm regression test covers activation,
  capability routing and descendant revocation.
- `rootd` service-role capabilities are now defined in one
  `SERVICE_ROLE_MANIFEST` with exactly 13 roles. Bootstrap rejects unknown,
  duplicate or overlapping service role definitions. Positive capability
  checks also bind the caller to an unambiguous live lease. Post-init reporter
  chains must end at the one live `initd` identity and reject duplicated
  ancestors. Rootd remains the authority: no kernel role or JobPolicy ABI
  was changed.
- `ServiceCheckpointStore` now supports nested parent-before-child
  checkpoint trees. Exact per-service keys cannot be silently reparented,
  ancestor tombstones mark their **entire descendant closure** atomically,
  and compaction removes only an exact, already-tombstoned subtree.
  Per-service storage has a 16384-record cap below the unchanged global
  32768-record ABI limit. A fallible, bounded bitmap keeps descendant
  selection independent of nesting depth; the control plane is still
  in-memory and is not persistent crash storage.
- Journaled COMPACT computes its exact descendant selection once before the
  journal append and applies that same selection afterward. Its commit phase
  compacts the record vector and rewrites survivor index values in place;
  it does not allocate a second selection bitmap after journaling. SCAN
  traverses each selected record once and retains canonical record order.
- `Builder::append_to` and checkpoint `append_framed` encode directly into a
  caller-owned buffer. All message limits and header offsets are relative to
  the new record, not earlier frames. Any returned error restores the exact
  prior prefix and length; already acquired capacity may remain for reuse.
  The existing standalone builder and checkpoint wire schemas are unchanged.
- The production `runtimed` console-session owner now limits live
  console sessions to 256, returns ENOSPC on resource saturation, refuses
  zero handles, and never wraps the externally visible u64 session identity.
  Both cooperative-worker and inline launch paths admit the console session
  before creating a child, and only advance the handle after success. This
  is a Ring3 *local quota*; it does not replace kernel Job charging or make
  the in-memory policy session ticket kernel-authoritative.
- A production **negative JobPolicy gate** now consults the live, exact
  kernel Job and effective ancestor ceiling before admitting checkpoint
  read/write/compaction and initd post-init reclaim operations. The gate
  denies stale descriptors, denied bits and failed kernel inspection without
  falling back to the legacy grant. It runs only on rootd slow control IPC;
  ordinary service lookup, syscall, scheduling, paging and TLB fast paths are
  untouched. Existing positive service-role and lease checks remain required.
- Post-init reporter ownership is now a **declarative parent edge** in
  `POST_INIT_MANIFEST`. Bootstrap rejects missing, forward and cyclic parents;
  live registration and transitive ancestry must resolve to the exact declared
  parent rather than a matching PID in any live service. The old per-service
  reporter switch was removed. This is a production authorization change,
  not merely a component-model simulation.
- On reporter exit **and** explicit initd lease reclamation, rootd prepares a
  bounded transitive post-init dependency closure before any kernel operation.
  Reclamation also traverses exited intermediate records. Every live descendant
  endpoint is revoked before initiating termination of any process; a failed
  production revoke/terminate request fail-closes rather than returning a
  partially successful lease cleanup. Regression tests cover nested trees,
  stale PIDs, cycles, unrelated leases, and revoked-before-terminate order.
- The no_std client-funded session policy now rotates its bounded expiry
  and component-revoke scans, so a one-session cleanup budget cannot
  perpetually favor low slot indices under churn. This is a policy-model
  change, not production kernel Job charging.
- The no_std client-funded session policy now retires exhausted generation
  slots while refunding their exact charge. A formerly occupied slot can never
  wrap its generation and revive an old SessionId. The live runtimed console
  graph generation likewise refuses rollover instead of reusing an old token.
- `rootd` and the component model have focused host tests; this work
  leaves the live fixed service registry and exact kernel lease owner intact.

## Eight-stage status

| Stage | Implemented source/evidence | Remaining work |
| --- | --- | --- |
| 1. Job lifecycle | Existing ring0 generational Job tree and typed descriptors (unchanged) | Hardware qualification, not reimplementation |
| 2. Accounting | Process/thread/page limits, ProcessObject and six separately charged kmem classes, memory.high threshold events, Job memory.min hierarchy and rootd OOM selection | Total kernel-byte accounting, high-event service reaction, broader runtime acceptance |
| 3. JobPolicy | Existing 256-bit kernel policy ceilings; production negative gating of checkpoint/reclaim controls by effective JobPolicy; live 13-role rootd authority manifest | Assign positive subject grants and dual-run cutover of legacy service-capability checks |
| 4. IDL/runtime | Generated-IDL production lease snapshot/reclaim, heartbeat, update, session, checkpoint, lease-report and slow-authorization protocols | Remaining production service protocols and outer commercial IPC envelope still require IDL/runtime cutover |
| 5. Components | New generation-bound Graph; live rootd manifest and 15-offer route validation, declarative ordered supervisor parent edges, exact live service PID collision/reporter-chain denial | Declarative activation, named kernel capability transfer and consolidated production supervisor ownership |
| 6. Session budgets | Kernel/rootd/runtimed console integration and netd/vfsd provider billing; per-application Job ceilings, replay-safe receipts, cancellation and provider-exit settlement | Surviving-session re-adoption after rootd restart, durable receipts and end-to-end acceptance |
| 7. Personality split | Existing `syscalld` (including `fork_lane.rs`)/`loaderd`/`vfsd` policy split preserved (standalone `procd` retired; signals/`wait4` in Ring 0) | Audit remaining **slow** ring0 ABI policies and cut over with measured cost; no hotpath moves |
| 8. Operability | New health probe, restart, event and update/rollback policy models; live bounded nested checkpoint tree, transitive exit/reclaim revocation and exact compaction | Actual persistent crash store, authenticated health reporter, image admission, restart transaction and KVM rollback |
 
The model must never be mistaken for a security boundary. A policy decision
does **not** mint a capability or authorize a syscall. Rootd and ring0 must
still check the exact live principal, typed descriptor, version and endpoint
generation. A session's user-space ticket is not kernel memory charging.

## Explicit ring0 / TLB exclusions

No TLB code is changed. **Do not migrate** these fast or atomic mechanisms
out of ring0: futex wait/wake/requeue and robust-list cleanup, local
clock_gettime/timer wait paths, getpid/gettid, scheduler yield/block and
thread substrate, syscall entry, usercopy, page faults, page-table commit,
TLB invalidation and exact-ACK reclaim. Preserve the existing bootstrap-local
ELF, initial address-space and emergency console exceptions. For mmap/brk
keep the existing syscalld-policy versus kernel-mm commit boundary.

Changes in the service control plane must not add a synchronous IPC round
trip to any of those paths, even if a component router becomes available.

## Verification and acceptance boundary

Focused CI executes:

```sh
python3 tools/ring3_idl_codegen.py --check
cargo fmt -p rustos-component-model -- --check
rustfmt --edition 2021 --check services/rootd/src/component_policy.rs
cargo test -p rustos-component-model --locked
cargo test -p rootd --features host-test --locked
```

These are compile and state-machine witnesses, not KVM boot, SMP scheduling,
formal-model or hardware stability evidence. Before a production cutover,
validate `cargo xtask check`, the applicable formal profiles, 1/2/4/8-vCPU
KVM smoke, service termination/restart storms, Job/frame leakage, and IPC
performance relative to the prior release.

Related contracts: [Ring3 roadmap](ring3-process-model.md),
[Job model](job-model.md),
[commercial gates](../ai/commercial-quality-gates.md).

### Production lease-snapshot IDL cutover (2026-10-31)

The initd/rootd post-init lease query is now an actual generated-IDL operation,
using schema opcode 517 inside rootd supervisor operation 15. Initd validates
an exact service identifier and unreused challenge in the canonical reply.
Rootd authenticates the current initd lease and rejects malformed or padded
requests. Scalar query operation 8 is retired without fallback. Other service
request types and the outer `CommercialMaxProtocol` transport are not yet
migrated, and no hotpath IPC was added.

### Exact post-init reclaim production IDL

The destructive initd-to-rootd reclaim RPC is now also generated-IDL: schema
opcode 518 inside rootd supervisor operation 16, replacing scalar operation 9.
Rootd authenticates the current initd lease and exact target PID, allocates
the IDL ACK before revoking any endpoint, then performs the same bounded
transitive descendant revocation and termination as before. The resulting ACK
must echo the exact service, PID and request challenge; no legacy fallback
is available. This does **not** implement durable recovery or global session
billing.

### Client-Job accounting rollout and legacy removal

Loaderd now installs a kernel Job session ceiling alongside every application
Job's existing process, thread and resident memory limits. Rootd settles every
client Job charge when a sessiond lifecycle exit is authenticated, not only
when a replacement sessiond later contacts it. Runtimed's old worker-missing
inline fallback was removed, so a failed worker does not synchronously block
the compositor's supervisor control loop. UI bootstrap still owns a separate
synchronous service-start contract and is not part of this cutover.

### Client-funded provider sessions (netd, vfsd)

Rootd ops 25-28 carry provider CHARGE / RELEASE / CANCEL / receipt-ACK as
canonical generated IDL schema 520 (`provider_session_accounting`, exact
172-byte frame; the earlier fixed 112-byte frame is rejected). The kernel
stamps the sender; rootd checks the live lease, the positive service grant and
the effective JobPolicy, then discovers the client Job by PID. netd charges
before publishing an `AF_INET`/`AF_INET6`/`AF_NETLINK` socket and funds queued
accepts only when they become public (`AF_UNIX` sockets are kernel-local and
charged directly to the client Job via `page_lease.rs`); vfsd charges each new open description
before its OPEN checkpoint and refunds at the final close tombstone. Duplicated
fds share one charge. A lost reply keeps the exact token; an ambiguous CHARGE
is fenced with CANCEL; terminal RELEASE/CANCEL receipts stay in a bounded
`ProviderClient` ACK outbox until rootd confirms, and rootd reclaims settled
tombstones under pressure while a per-owner nonce watermark keeps every spent
token unspendable. A restarted rootd drains the kernel token ledger at startup,
so surviving sessions are unbilled until they close (see the status ledger).

### Checkpoint MUTATE_BATCH (rootd op 30)

`arg0` = service id; payload = 1..=16 `[u16 len][IDL 521 record]` frames
(`SERVICE_CHECKPOINT_BATCH_MAX_RECORDS`, and at most the 4 KiB request payload).
One `WriteRecoveryCheckpoint` authorization covers the batch. Every frame is
decoded before the first record commits (malformed => `EINVAL`, nothing
applied). Records are then preflighted, journaled (one kernel
`checkpoint_journal::append` each, in request order) and applied strictly in
order, so each sees the DAG its predecessors left; the result is identical to N
single MUTATE calls. **Committed-prefix semantics**: on the first refused record
`k`, `status` is its errno and `value0` = `k` (records `0..k` are committed in
journal and DAG, `k..` untouched, even though `status != 0`); on success
`value0` = count and `value1` = exact-duplicate replays. There is no rollback of
the prefix, by design: it is the same state a crash between single calls leaves,
which vfsd already recovers (a staging parent without its final record is an
interrupted OPEN). A transport failure carries no prefix information; the exact
retry is idempotent by operation id. For that retry an older revision of a key
that a later record *of the same batch* already holds verbatim (OPEN staging vs
its final record) is skipped as superseded history; no other staleness is
excused. vfsd (`vfsd::checkpoint_batch`) uses it for OPEN (staging + path
chunks + final record in one IPC, falling back to several requests only when
the frames exceed the payload) and advances its acknowledged-record mirror by
exactly the reported prefix. Provider billing (ops 25-28) is a separate
authorization domain (exact kernel Job token, provider receipts) and is not
folded into checkpoint batches. vfsd caches the rootd endpoint (generational
handle, invalidated and retried once on transport failure) and its own PID.

Provider billing wire/transport (ops 25-28, 31). Op 31 `PROVIDER_RECEIPT_ACK_BATCH`
carries 1..=16 op-28 ACK frames (payload `n * 172` bytes, all args zero); one
`ChargeClientSession` authorization covers the batch, every frame is checked
exactly like an op-28 frame (provider service/PID/lease must equal the
kernel-stamped sender), a malformed or foreign frame fails the whole request
with nothing applied, and the reply carries `value1 = n` and a retired bitmask
in `value0` (a clear bit means rootd refused that receipt; the provider keeps
it queued). An ACK is compaction only: it never charges, refunds or moves the
nonce watermark. CHARGE/RELEASE/CANCEL stay one request per description and are
NOT folded into one another, into ACKs or into checkpoint batches: each needs
its own exact kernel Job-token authorization and its own committed receipt.
`provider_client::call_rootd` caches the rootd endpoint (generational handle)
and the process PID. A transport failure on a cached endpoint invalidates it and
is replayed once on a fresh lookup (never after a timeout). Replay is safe for
every op because rootd is idempotent by `(owner, token)`: a repeated CHARGE
returns the prior receipt or reconciles the same kernel token, a repeated
RELEASE/CANCEL of a Settled or absent token succeeds without a second refund,
and an ACK of an absent token succeeds.
Receipt ACKs are deferred (`ProviderClient::flush_ack_batches`): vfsd sends
nothing until 16 are queued, then one batched call (at most two per billing
operation), so steady state is 1 rootd IPC per open, 1 per close and 1/16
per close for compaction. Bound/invariant: unACKed receipts are rootd `Settled`
tombstones; there are at most 15 in steady state, at most `MAX_ACK_OUTBOX`
(4096) during a rootd outage, and rootd reclaims any Settled tombstone under
table pressure; the owner nonce watermark (not the tombstone) fences re-use of
a spent token, a restarted rootd treats an absent token as settled, and a
restarted vfsd's tombstones are dropped when rootd observes the old PID exit.
Deferral therefore cannot double-charge or leak. netd still drains one ACK per
call (`acknowledge_frame`); moving it to batches is netd-owner work.

### Generated-IDL control protocols

Live generated schemas: 514 heartbeat, 515 update approval, 517/518 post-init
lease snapshot/reclaim, 519 client-Job session accounting, 520 provider
session accounting, 521 service-checkpoint records (rootd ops MUTATE,
MUTATE_BATCH (op 30), COMPACT and SCAN; SCAN replies and MUTATE_BATCH requests
are length-prefixed IDL frames), 522 post-init
service lease report (the scalar form is refused), 523 slow-request
authorization (rootd op 29: may the calling service act for a personality and
namespace; decided by rootd's exact-incarnation `PersonalityPolicy`, consulted
by loaderd before every spawn, fail-closed). Their former scalar payloads are rejected. All other
service protocols are still `repr(C)` and migrate per producer/consumer pair.

### Library models with no production caller

`resource_ledger`, `quota`, `pressure*`, `capability_escrow`,
`supervision`, `rollout_plan`, `reconcile`, `routing`,
`realm`, `telemetry`, `namespace_policy`, `image_custody` and
`restart_transaction` compile and are
unit tested but are not imported by any service. A model record is not a Ring0
capability, a journal trait is not power-loss durability, and policy accounting
is not a kernel charge.

## Verified status

The per-stage wired / model-only / not-implemented table, the defects fixed
and the open risks are in
[Ring3 eight-stage status](../validation/ring3-8stage-status.md).
