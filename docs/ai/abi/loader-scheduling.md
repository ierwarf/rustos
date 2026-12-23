# Loader and scheduling-context contracts

[Contract index](../contracts-abi.md).

## Process Loader Surface (`loaderd`)

Standalone `procd` is retired. Fork RPCs (`PROCD_OP_FORK`, legacy
`PROCD_IPC_ABI_VERSION = 5`) use detachable reply authority and route to
`services/syscalld/src/fork_lane.rs`, carrying the kernel's absolute monotonic
cutoff whose relative budget can only shorten that cutoff. Loaderd parks up to 16 authenticated BEGIN requests with the original reply
capability, transferred placement descriptor, sender and absolute deadline while
its local two-slot image table is full. A release or the actual earliest lease
expiry resumes admission; an expired request has no effect. Saturation and
VFS snapshot refusals remain no-effect busy replies and use the existing retry
path. Transport errors or ambiguous acknowledgements never replay BEGIN. The
authenticated handle receive has a bounded variant that preserves the same
atomic descriptor copyout and returns EAGAIN on idle timeout.


Exact positioned reads used by loader admission advance through short positive
`pread64` results. A zero read before filling the destination is a truncated
image (`ENOEXEC`); an overflowing file offset is rejected. Header and section
validation still apply to the complete bounded input.

Application placement uses the separate 16-byte `LoaderJobRealmRequest` v1
(`LOADER_OP_CONFIGURE_JOB_REALM`, 5), defined in
`libs/rustos-user-abi/src/syscall/loader_job_realm.rs`. It requires an exact
kernel-stamped sender, the live rootd owner and exactly one transferred typed
Job descriptor. Rootd retains the realm outside all service subtrees and lends
only inspect/create-child/create-process/set-limits/kill/duplicate/transfer.
Loaderd retains an exact-right duplicate; retries of the same realm are
idempotent and a different live realm is refused. The realm envelope changes neither the spawn request (see ABI v5 below) nor the process
prepare v5 wire layout; an older loader refuses the new envelope
rather than silently inheriting a service job.

`services/rootd/src/loader_realm.rs` records realm custody before transfer,
keeps an independent descriptor before lending lease storage to its worker,
and runs configuration under the same cooperative supervisor as loader spawns.
This keeps rootd available for an earlier queued spawn's VFSD authorization.
After the worker joins, configuration rechecks the loader incarnation and lease.
`services/rootd/src/job_lease.rs` drains the application realm before retiring
the loader's service job. Partial/denied retirement retains custody.

Every spawn from the live SESSIOND owner (`runtimed`) receives a new child in
that realm with limits granted dynamically by `services/loaderd/src/application_grant.rs`
against the observed `SYS_RUSTOS_TASK_CAPACITY` and `sysinfo` memory before prepare.
Application children inherit the realm's JIT policy. The deferred launch of the
exact `/services/uiserver/uiserver.elf` image uses `JOB_CREATE_STRICT_CHILD`
instead: lifetime and limits are unchanged, but the MM is strict W^X from
spawn, as required to register a service endpoint. This attenuation is selected
by loaderd after sender authentication, not by request flags or the app.
An undeclared `ApplicationRequest` dimension takes the derived default (a quarter
of the application process/thread budgets and half of physical memory per process),
while an explicit catalog request (such as Chrome's declared counts) is granted
exactly or refused. A runtime-supplied placement descriptor is
refused. An unconfigured replacement returns `EAGAIN`, not a permanent launch
denial. `services/loaderd/src/application_jobs.rs` retains child authority
before fallible limit-setting, verifies the committed PID's exact JobId, and
retires failed prepares/commits/replies as a whole job. Application replies do
not enter fused receive until terminal-reply cleanup is settled. Collection
is demand-driven at the next loader request; it retains partial/denied kills,
retires descendants after the leader is reaped, and closes exactly once when
empty/stale. Rootd's ancestor authority covers loader failure. The requester
PID and record-before-activation barrier remain runtimed-owned; no job authority
is passed to the application. `RUSTOS_LOADERD_LIMIT_PROBE=1` selects a 32768-page
(128 MiB) test ceiling only for `/apps/oomhog/oomhog.elf`, without lowering
UI/service budgets or adding a default boot validation thread/probe.
A sealed live job-governor OOM proof and individual smoke passed; the 40-boot
cohort was 38/40 (exit 1, no matched control/rate claim). Strict app-limit refusal/drain now passed in a sealed SMP boot; the opt-in
cohort was 59/60 (exit 1: ipcbench end omitted once), without matched controls.

The opt-in application-limit proof additionally enables
`RUSTOS_ROOTD_APP_LIMIT_PROBE=1`. It reuses the existing rootd census and job
ABI v4 thread/page fields; it adds no syscall or default validation thread.
`services/rootd/src/application_limit_probe.rs` requires exact quota/accounting,
only the main thread left and physical headroom, rechecks service protection,
then retains custody until objects/pages drain. The host
`--oom-hog-job-limit` mode in `tools/xtask/src/kvm/application_limit.rs` requires
four distinct complete checksum-framed vector-14 worker faults and exact
placement/accounting/drain, and rejects physical OOM substitution. SIGSEGV is
the worker fault class, not the final process status after rootd cleanup.
The sealed strict SMP proof and 59/60 opt-in cohort observed this behavior;
the failed attempt remains a failure, not a discarded sample. Bounded
protocol/native witnesses do not prove complete C/MM/x86 execution or
production relaxed-atomic ordering. Normal-image restoration/smoke is pending.

- Runtime launches route through `loaderd` (`IPC_SERVICE_LOADERD`), not direct `SYS_RUSTOS_SPAWN_EXEC`.
- Loader preparation and commit brokers require `PROCESS_LOADER`. The single
  deferred activation broker also accepts the live root supervisor acting as
  the exact requester of its own pending spawn. Rootd records and binds the
  child before activating it directly; it no longer blocks its receiver on
  loaderd, which can call back into rootd for authorization. A foreign requester
  is refused and the original one-shot grant and publication barrier still
  apply. Realm provisioning continues to use the cooperative supervisor and
  a bounded boot-control call.
- `SYS_RUSTOS_PROC_PREPARE_BROKER` consumes loaderd's exact
  `PROCESS_LOADER` identity without any reverse IPC (standalone `procd` is retired). Loaderd already owns
  ELF/PE image admission; the broker owns only the bounded prepare-handle
  mechanism. The retired procd process-prepare query was a no-op format echo
  and could deadlock as `procd -> loaderd -> procd` when exec raced spawn.
- Loader request ABI v5 adds `application_request` (`ApplicationRequest`: processes,
  threads, pages per process; 24 bytes after `requester_pid`, all zero = derived
  defaults). Only an application `SPAWN_EXEC` may carry a non-zero request;
  service spawns and `EXEC_TARGET` with one are `EINVAL`. loaderd grants it
  exactly against `SYS_RUSTOS_TASK_CAPACITY` or refuses (`EINVAL` structural,
  `EAGAIN` transient, naming the limit in its debug line); see
  [Application Job request and grant](../../architecture/job-model.md#application-job-request-and-grant).
- `SYS_RUSTOS_PROC_EXIT_WATCH` (`0x5255_0074`, `RustosProcExitWatchArgs` v1;
  ops ENROLL/TAKE/CANCEL) gives the creator of a start-suspended child exact
  exit evidence without `wait4` parenthood. ENROLL requires that the caller
  still holds the one-shot deferred-activation authority for this exact target
  generation (the check and the registry insert share the activation registry
  leaf, so activation either consumed the authority first and ENROLL fails, or
  the watch exists before the child can run) and owns the notification
  endpoint; it returns the target's process generation. Both retirement paths
  (`finish_linux_process_termination`, `finalize_terminated_process`) reach
  `record_process_exit`, which, after queueing the policy-service lifecycle
  events, stores `(pid, generation, wait status)` for the exact generation
  under the watch registry lock, drops it, and only then notifies the
  watcher's endpoint (`notify_endpoint`, latched). TAKE copies up to 16
  records and removes exactly the copied ones after a successful copy-out;
  CANCEL withdraws a watch the creator retired itself; the watcher's own
  retirement drops its watches after its deferred-activation records are
  removed. Table capacity is 128 (EAGAIN), a second watch of one pid is EEXIST.
  runtimed enrolls before `bind`/activation in both launch paths and refuses
  to activate an unwatched child. A record whose generation differs from its
  ledger entry is dropped. RustOS allocates process IDs from the checked,
  nonrecycling task-ID sequence; process-slot reuse still changes generation.
  Ordinary broker turns take at most one batch and immediately requeue a full
  batch, even if all its records were stale. Runtimed retains the exact watch
  across cleanup, including a successful SIGKILL send: only exact terminal
  evidence settles that watched child and releases its admitted or possibly
  admitted console charge. An unconfirmed launch is not retried automatically.
  A refused notify leaves the record in place and falls back only to the
  broker's audited liveness backstop.
- runtimed owns one running map and a lazily derived wire projection for
  snapshot/watch replies. Mutations invalidate it; unchanged turns reuse the
  exact reply bytes and existing protocol digest. The cache is not a second
  lifecycle ledger and does not change watch leases or console graph edges.
- Loader request ABI v6 adds `completion_endpoint`, a notification-only
  endpoint the requester owns. The BEGIN-only `COMPLETION_AT_LOADER` transport
  flag opts into two hops: vfsd wakes the loader receiver for each completed
  snapshot; loaderd wakes the requester only after publishing READY or terminal
  error for the whole PREPARE. With the flag clear or no vfsd notifier grant on
  the loader endpoint, loaderd forwards the requester endpoint straight to
  vfsd for legacy stage-by-stage polling. The client library grants both
  producers through `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY_ALLOW` for this fallback.
  POLL_WORK and CANCEL_WORK carry neither field. The v6 layout is unchanged;
  neither field is process-placement or commit authority.
- Loader request ABI v4 requires `requester_pid` to equal the kernel-stamped
  IPC sender. Process broker ABI v3 carries that identity into deferred
  commit: ring0 binds the suspended target PID to the exact requester in a
  bounded registry. ACTIVATE consumes that pair once; foreign callers and
  replays fail, loaderd restart cannot transfer or erase the authority, and
  requester exit revokes the entry and retires the still-suspended target.
- `LoaderActivateBatchRequest` v1 / `LOADER_OP_ACTIVATE_BATCH` carries one
  requester and 1..=8 unique nonzero target PIDs; the unused fixed-array tail
  and every reserved field are zero. Loaderd rebinds the requester to the
  kernel-stamped sender before invoking
  `SYS_RUSTOS_PROC_ACTIVATE_BATCH_BROKER`. Ring0 captures the original Current,
  exact suspended binding Cohort and frame readers with no raw registry guard.
  After full capability/frame preflight, one bounded registry callback validates
  the whole batch and moves its original non-Copy grants out exactly once.
  The registry leaf ends before any runnable effect; those SAME grants and
  original Current/Cohort/frame loans survive the final publication ACK. A
  refusal consumes nothing; requester cleanup wins only before grant transfer.
  No identity/resource/policy leaf spans that callback.
  Task effects precede one group admission Release. A concurrent terminal stop
  wins without revival, including hidden metadata. For a multi-target batch
  admitted into available atomic-cohort priority custody, kernel-ps gives those
  surviving members FIFO first turns before the synchronous loader reply resumes;
  competing priority saturation degrades to ordinary spawn custody, not panic.
  Later single spawns cannot extend that prefix, so reply delay remains ABI
  bounded. Any validation failure before authority consumption changes no member.
  Lost exact binding/suspension or impossible post-effect mismatch is ring0
  corruption; desired terminal stop is not corruption. Concurrent task-affinity
  replacement shares the Identity51 cohort leaf and refuses before masks/epoch,
  returning the existing MissingTask error; there is no new wire/errno enum.
- `SYS_RUSTOS_SPAWN_EXEC` is restricted to `rootd` spawning the fixed bootstrap allowlist (`syscalld`, `pagerd`, `vfsd`, `loaderd`; `procd.elf` is retired and queued for removal from `bootstrap_spawn.rs` in Wave 2). It takes one pointer to the 40-byte `RustosBootstrapSpawnArgs` ABI v1 (exact version, zero reserved, only LOGICAL_ADMIN flag): path, console session, weight and a required caller-local Job descriptor with CREATE_PROCESS. Fd zero is valid; there is no missing-job/root fallback. The old ignored-argv/env six-register form is retired. The exact JobId/generation is reserved before image construction and revalidated at publication; only the executive can grant root Job authority. Rootd retains the supervisor descriptor and verifies returned membership before `rootd: direct job placement ok`. Fails closed for `initd`, generic apps, broad service restarts. rootd may use direct spawn only during fixed bootstrap + `loaderd` recovery; post-bootstrap restarts of other leases must call loaderd.
- Linux `execve` mints a Ring 0 `exec_ticket` (`proc_broker_ops::authorize_exec_ticket_for_current`), calls `loaderd` directly (`LOADER_OP_EXEC_TARGET`, `call_loaderd_exec_target`),
  and routes to `vfsd` (namespace resolution and immutable executable snapshot). Kernel
  process state carries no cwd copy. Compat forwards the raw path plus
  `AT_FDCWD`; loaderd's VFS executable-snapshot ABI v3 names the target PID,
  and vfsd resolves the path against that PID's authoritative cwd before it
  admits bulk I/O. Vfsd returns the canonical absolute path and the terminally
  sealed executable handle in one reply. Loaderd uses that returned path for
  process identity and never combines a cwd string itself. Trusted bootstrap
  and ordinary spawn requests have no live target PID; they use the explicit
  stage-root basis and vfsd resolves their relative package path from `/`.
  A live-target exec cannot select that basis and must use `AT_FDCWD`. If loader
  materialization fails, compat cancels the exec ticket directly via
  `cancel_exec_ticket_direct` (`SYS_RUSTOS_PROC_CANCEL_EXEC_BROKER`).
  *(Wave 1/2 completion contract: `execve` opts into `LOADER_SPAWN_FLAG_COMPLETION_AT_LOADER` + `completion_endpoint` on ABI v6 instead of 5 ms polling, and `snapshot_client.rs` advances ready `TicketState::Local` stages inline.)*
- An exec ticket binds one live, non-exiting Linux `(target_pid, target_tid)` pair. Cancel and exec-target validate that exact stored pair before consuming the ticket; a mismatched request must leave it live. The successful exec-target path publishes its register handoff before replacing the target image. Normal/signal process exit, a non-final target-thread exit, and sibling retirement caused by Linux exec remove stale ticket or handoff state.
  Exec detaches retired siblings from the process thread count immediately but
  keeps each scheduler slot quarantined with its exact runtime-cleanup stamp;
  it must never clear and reuse a sibling slot while futex, wait-set, or broker
  records can still name that thread.
- `loaderd` must attempt `ABORT_BROKER` after every rejected commit/exec-target call. Commit is normally terminal, but this closes early rejection paths (such as an already-pending target handoff) before they can retain a bounded prepare slot.
- **Do not move** executable-format, import/export, or DLL namespace policy back into the kernel.

### Process Broker Session

Start: `SYS_RUSTOS_PROC_PREPARE_BROKER` with `PROC_BROKER_ABI_VERSION` (v5), explicit format (`PROC_BROKER_FORMAT_ELF64` or `PROC_BROKER_FORMAT_PE64`), and a loader-selected `stack_top`. The top must be page-aligned and lie in the final GiB of the process window; the 1-MiB reservation retains its unmapped bottom guard page. Placement is immutable for that prepare handle, including exec replacement. Linux allocation authority ends below the actual guard (`LinuxProcessState::mapping_limit`); bootstrap fixed/nonfixed mmap and brk cannot populate it. MM broker `QUERY_LAYOUT.user_range_end` advertises this guarded allocation ceiling to syscalld, not the raw process-window end. Fork inherits the ceiling; exec replaces it. Successful exec publishes `LIFECYCLE_EVENT_EXEC` to syscalld before the blocked exec caller resumes. Syscalld drains it before the next request and drops only MM policy state, retaining credentials/umask, so a PID cache cannot reuse the old image's guard or brk layout. Lifecycle queue overflow discards the uncertain policy baseline as before. Ring0 validates placement and mapping collisions; loaderd owns normal-launch randomization policy. Only pre-loaderd bootstrap images draw their placements directly from boot-random. For job placement, `PROC_BROKER_PREPARE_FLAG_JOB_HANDLE` makes the new `job_handle` field a loader-local typed Job descriptor requiring `CREATE_PROCESS` (fd zero is valid). Loaderd receives it alongside kernel-stamped sender PID/TID, never as a guessed fd in request bytes. The kernel captures its full generation, rejecting a stale or killing job. Without this flag `job_handle` must be zero, and commit inherits the authenticated requester's job rather than loaderd's. `EXEC_TICKET` and job placement are mutually exclusive: exec and fork retain process membership. A received descriptor is closed after handling; process reservation/publication independently revalidate the captured job. Rootd's loader-backed lease retains the supervisor descriptor, transfers only an attenuated CREATE_PROCESS|TRANSFER duplicate, and verifies returned process membership before emitting `rootd: loader job placement ok`. Failed/lost attempts and exiting leases use bounded job retirement; supervisor authority is closed only once the attempt is empty. Boot-direct services use the separate versioned bootstrap block above; both paths share typed CREATE_PROCESS admission and the same generation-preserving reservation. Returned `prepare_handle` is owned by the loader process; supply to `SYS_RUSTOS_PROC_COMMIT_BROKER` or `_ABORT_BROKER`.

Prepare state is owner-bound and bounded. `COMMIT_BROKER` consumes the prepare
handle before its later launch validation, so both successful and rejected
commit attempts are terminal for that handle. Normal loader process exit and
signal-driven process exit must remove every still-uncommitted prepare state;
its pinned mapping metadata must not survive a crashed loader.

Mapping ops use `PROC_BROKER_MAP_{READ,WRITE,EXEC,PRIVATE}` flags and record non-overlapping page-aligned mappings:

- `SYS_RUSTOS_PROC_MAP_ZEROED_BROKER`
- `SYS_RUSTOS_PROC_MAP_DATA_BROKER`
- `SYS_RUSTOS_PROC_MAP_FILE_BROKER` + batch variant `_BATCH_BROKER` — **fd/cap-backed only**. Kernel resolves fd to pinned `KernelHandle` at registration; no path re-open at commit. Backing must be file-kind (`VfsFile`, `RemoteVfs(File)`, `Memfd`); directory/device/socket fd rejected with `EINVAL`/`EACCES`.

Before any mapping broker call, parsed ELF64 and PE64 regions cross the shared
`rustos-image-admission` gate. Every region must remain inside the single
process window, have a non-overflowing nonzero extent, not overlap another
region, and satisfy W^X. A PE section may be writable and executable (a
packer's unpack target): the plan then carries both rights and the Job's
execution-memory class decides when the broker commit maps it. The commit binds
that class to the address space before the first image page is mapped, so a
strict Job refuses the image (`EFAULT`) instead of the loader guessing its
class; ELF segments stay strictly W^X. A PE section's raw size need not be a
multiple of FileAlignment (Windows rounds it up); only the raw offset must be
aligned. The loader maps all-zero page runs with one zero-fill entry and copies
only initialized pages, so a prepare holds at most `MAX_MAPPINGS_PER_PREPARE`
(16384, i.e. 64 MiB of copied PE pages) entries. A main-image entry must fall inside an executable
region; only a PE DLL may explicitly use entry zero. The same crate parses the
bounded ELF64/PE64 layout bytes and validates PE64 base relocation and import
tables against an isolated image snapshot. Loaderd retains format policy and
exact file reads, while a short read in the process broker aborts rather than
committing a zero-filled file tail. The TLA+ models, source-level tests, and
`fuzz-host --target image-admission` are complementary gates.

**ELF:** loaderd emits `PT_LOAD` mappings for main image + `PT_INTERP` via `MAP_FILE_BROKER`. Each ET_DYN admission independently samples an aligned placement in a 64-GiB band (main starts near the process base; interpreter starts at +128 GiB). Load biases preserve every PT_LOAD alignment (supported up to 1 GiB), and admission remains bounded by the process window and non-overlap gate. Legacy ET_EXEC images retain their required fixed virtual addresses; they cannot gain image ASLR without being rebuilt as PIE. Foundation services, including rootd, are genuine zero-link-base static PIEs; the runtime performs GOT-free RELATIVE/RELA self-relocation before entering Rust. Pre-loaderd bootstrap loading applies the same kind of randomization with boot-random. Must use `SYS_RUSTOS_PROC_SET_LINUX_RUNTIME_BROKER` for minimal launch metadata (entry, phdr, phnum, phent, brk_start, interpreter_base) — **not** raw blob streaming via `SET_IMAGE_BLOB_BROKER`. Kernel derives launch state from this metadata and the pre-built address space.

**Native ABI stamp:** after ELF admission of the main executable, loaderd checks the `.note.rustos.abi` stamp through `admit_native_abi_stamp` (bounded `PT_NOTE` reads). Unstamped images are unchanged; an unsupported revision or malformed/duplicate note fails the spawn with `ENOEXEC`. The stamp is a compatibility hint only: it never selects a personality or feeds rootd policy. Format and lifecycle: `docs/ai/abi/core.md` ("Native ABI revision stamp").

The main ELF's admitted header, complete bounded program-header table, and
derived load bias form one immutable loaderd admission snapshot for that open
description. Segment mapping reuses it; it must not repeat the header/table
`pread` and validation cycle after prepare. Interpreter admission remains
independent because it owns a different open description and load bias.

Interpreter backing descriptors move into the final cleanup list rather than
being copied into a second owner. Metadata registration does not consume that
list; success and every error path retain the same one-time descriptor cleanup.

**PE64:** the main image's load base is independently randomized in the main-image band; rebased DLLs/runtime mappings follow it. Missing or stripped required relocations fail closed rather than reverting to a fixed base. PE validation, section materialization, base relocation, import/export resolution, staged system-DLL registry lookup, PEB/TEB/runtime blob construction all happen in loaderd before commit. The bounded section-header table is fetched with one `pread64`, not one policy/VFS roundtrip per section. PE64 commit includes `SYS_RUSTOS_PROC_SET_WINDOWS_RUNTIME_BROKER` after all `MAP_DATA_BROKER` ops and before `COMMIT_BROKER`. Kernel validates metadata + spawns the materialized address space but **must not** reintroduce PE import/export/system-DLL policy.

PE argument/environment views borrow the validated request strings for the
synchronous image build; this does not impose UTF-8 on ELF argument bytes.
Windows command-line quoting appends directly to one string. ANSI and UTF-16
environment blocks append directly to the final runtime blob, retain its
aggregate string-size bound, and always end with two NUL characters, including
an empty environment. UTF-16 range offsets survive later blob growth and are
also used by the Wine process-parameters path.

A prepared remote file mapping may use a larger internal copy buffer, but each
fallback read from vfsd is capped to the versioned VFS IPC payload.
Bootstrap-backed reads may fill the larger buffer directly. VFS IPC version 5
uses the maximum 64-KiB inline message with a fixed 40-byte response header and
the remaining 65,496 bytes as payload, so one kernel copy window requires at
most two bounded reads. The response layout and exact maximum size are source
assertions; a larger request is chunked instead of becoming an
executable-specific `EOVERFLOW`.

Commit (`COMMIT_BROKER`) builds the child address space from recorded mappings.
When a broker request supplies `console_session = 0`, the kernel inherits the
exact live caller (or target thread) session. Missing process/thread state is
`EINVAL`; it must never manufacture the privileged system session.
Loader ABI v4 separates primary-image staging from process construction.
SPAWN_EXEC/EXEC_TARGET begin a bounded work lease and return EINPROGRESS with a
nonwrapping ID. POLL_WORK/CANCEL_WORK require the exact kernel-stamped sender
PID/TID and original absolute deadline; no reply capability survives a turn.
Two receive-owner entries hold immutable request bytes, the exact prepare
state, and (for rootd) the MOVED attenuated received placement loan. Receive
custody is consumed once, including descriptor zero; the loop must not close a
transferred loan again. No fcntl duplication or extra Job rights are assumed.
An active VFS ticket is bound to the loader receiver; its terminal state holds
the resident sealed result until caller POLL, cancellation, or lease expiry.
The bounded receive includes the oldest expiry, so idle records retire without
another application request.

On readiness the receiver feeds the SAME owned canonical sealed snapshot
into the existing serial ELF/PE admission path. No pathname is reopened and
no parallel PE state is introduced. Final publication in the exact caller
POLL revalidates the original live role and absolute end instant. Runtimed
waits only on its existing launch worker, preserving the record-before-
activation barrier and control-loop responsiveness. Rootd/initd and direct `execve`
keep their existing 5 s whole-work budget; ordinary catalog work has an
explicit 180 s maximum lease and primary snapshot work at most 120 s. Each
wire call remains capped at 4 s. Interpreter and PE DLL/registry snapshot waits
are capped by the SAME parent end instant, not fresh full transaction leases.
An empty, delivered `EAGAIN` on begin means no loader work was admitted (for
example both snapshot slots are busy). Callers back off and retry begin within
the same deadline; concurrent Linux execs do not have to fail simply because
the two existing leases are in use. Transport errors and terminal poll results
are not retried. Work-ID exhaustion is terminal, not capacity pressure. Live
staging IDs are cancelled on caller exit with bounded cleanup grace; lost
terminal spawn replies retain application-job retirement/supervisor custody.

**Prepare stages (loaderd).** The BEGIN/POLL/CANCEL ticket stages the main
image and, for dynamic ELF, its interpreter, each through a thread-bound vfsd
job. In opted-in mode the stable loader receiver probes each waiting slot once
on a coalesced provider hint; its bounded receive also includes the stage
deadline and a 250 ms lost-hint backstop. The notification payload carries no
result. The readiness probe consumes VFS terminal state, validates the sealed
main object, begins interpreter staging if needed, then publishes one terminal
loader state and notifies the requester. All transitions are in place with
the same id, owner and absolute deadline. The byte counters remain monotone;
the interpreter stage only reports primary-image bytes. The caller's POLL reads
the published state; only a valid terminal POLL can consume the prepared
`StagedImage` and call `application_launch::spawn`. No main/interpreter storage
wait or VFS ticket remains in that commit turn.

The table has two records; a full table is the typed `LOADER_WORK_BUSY`
refusal with no effect. Cancel, expiry, caller exit and loader restart retire
the record by dropping its snapshots, ticket, and placement loan. Lost reply
cleanup remains attached to the same turn that committed. Stage counters
distinguish occupancy, BUSY, and pending VFS probes. The direct-wake
compatibility path still advances a stage on application POLL. Client waits
keep the 250 ms liveness backstop and fall back to 5 ms cadence if wake
registration is unavailable or repeatedly misses. Admission is separate:
a BUSY begin still retries with 5–50 ms backoff. BUSY can come from the loader
table or the vfsd snapshot begin; neither registers an availability waiter.
Not converted: PE import/DLL snapshots, `probe_image`/`stage_release_file`,
and the rootd personality gate still wait inside the turn that needs them.

VALIDATE_IMAGE is a separate trusted rootd/sessiond operation: it stages and
validates the actual sealed object (including bounded full-content readback),
returns format/length with PID -1, and NEVER prepares/maps/commits/activates a
process. The opt-in `RUSTOS_RUNTIME_IMAGE_PROBE` uses this production work
protocol from a background runtimed thread after WayClick activation; ordinary
images add neither the probe thread nor browser autostart. The separate
`RUSTOS_RUNTIME_MAPPING_PROBE=/absolute/image` build opt-in instead exercises
the production scheduling-authority and deferred-spawn path on that background
thread, then terminates the still-suspended child without activation. It emits
`image-mapping-probe committed-and-terminated ... activated=0` only after both
operations succeed; failed termination retains the child in runtimed's existing
cleanup-retry custody. This proves image construction, not dynamic-loader or
application execution, physical reclamation, or end-to-end application launch.
Never leave either diagnostic option enabled in the final ordinary image.

The 2026-11-12 1-vCPU mapping-probe acceptance for Chrome snapshot SHA-256
`fa67e06a5bcd0525739996fb8e3ecff449039e6165c15ea7968d3935e59e829e`
matched the host bundle's 306,789,704 bytes. Chrome plus interpreter mappings
aliased 293,171,200 file bytes and copied 13,841,838 (95.491% less file-byte
copying than the original all-copy path). This is not a matched startup-timing
benchmark: the initial VFS snapshot still took 58.5 seconds, repeated `.so` IPC
is not solved by image sharing, and browser code was never activated. Evidence
is `build/goal-401795-evidence/mapping-probe-{debugcon.log,summary.json}`. The
ordinary signed image was subsequently rebuilt with both probe variables unset
and passed 4-vCPU smoke with 50% host CPU pressure and live input ingress;
that unsealed smoke is not formal PR-gate evidence.

After staging, image reads and nested policy IPC remain ordinary preemption/
block points, but loaderd must not insert voluntary scheduler yields between mapping,
runtime-metadata publication, and commit while retaining that reply. Such
yields neither release ownership nor improve correctness and can expand a
bounded launch by whole scheduler fairness windows under concurrent System
services. The idle/failed receive loop may still yield because it owns no
caller transaction.
By default, commit-broker spawns do not request immediate deferred reschedule so
`loaderd` can reply to its caller before the spawned child runs startup policy.
Supervisors (`rootd` for initd, `initd` for post-init services, and `runtimed`
for every catalog launch) set `LOADER_SPAWN_FLAG_DEFER_START`. `runtimed`
records ordinary app ownership before `LOADER_OP_ACTIVATE`; endpoint-owning
services also complete lease admission before activation and are then confirmed
through the exact-PID endpoint wait syscall. Activation is single-use, fails
closed for an unknown, exited, already-running, or non-suspended PID, and
publishes one spawn-specific scheduler handoff only after this supervisor
commit point. Each asynchronous runtimed launch has its own record-ACK channel;
late acknowledgement of a timed-out child cannot authorize the next launch.
Every terminal result retains the created PID so exact launch bookkeeping can
be retired without deleting a record owned by another launch.

Rootd supervises replacement core-service endpoint readiness after bootstrap
as well as during it, at the same 250 ms monotonic cadence. Control traffic
cannot consume extra readiness polls. Initd retains its 32-failure budget for
each executable across successful replacements; creation or endpoint publication
alone does not establish sustained health or reset the budget. Only a replacement
that then stays up for 60 s (`INITD_LAUNCH_HEALTHY_RESET`) starts a fresh budget
when it exits, so exhaustion means consecutive short-lived incarnations rather
than 32 exits over initd's whole uptime.

Initd batches only siblings whose declared dependency/barrier state is already
satisfied. Pending independent children remain suspended while their exact
rootd leases are reported; before a consumer waits on those children, initd
atomically activates the pending cohort. Netd/devmgrd/inputd therefore publish
as one cohort before their endpoint barrier, and runtimed/storaged may publish
together only after that barrier. Batch membership remains initd policy;
ring0 accepts only the fixed atomic mechanism. The scheduler enqueues every
member in the existing allocation-free spawn FIFO before loaderd replies, so a
later child launch cannot overwrite or jump ahead of an earlier sibling.

`LOADER_SPAWN_FLAG_IMMEDIATE_HANDOFF` remains an ABI option for a child with a
pre-admitted ownership contract; it is not valid for normal supervised service
bootstrap.
Activation handoff uses a spawn-specific scheduler hint that is consumed before
both bounded reply wakeups and generic IPC reply hints, so unrelated traffic
cannot stretch a committed bootstrap. The spawn broker must set this hint
without requesting or taking a reschedule before returning to `loaderd`. Spawn
handoff is an explicit bootstrap transfer and may be consumed by the next
scheduler dispatch, including deferred syscall-exit dispatch; it may bypass the
generic IPC strict-class guard, otherwise a ready System-class task can
indefinitely defer a child-first handoff. A service that lacks a pre-admitted
lease must not use this direct bootstrap handoff. IPC enqueue/reply
completion wakes the receiver/caller and may set a direct pick hint for any
currently ready and
schedulable target; already-runnable service endpoints still need a handoff when
the caller queued work before the service re-entered receive. Synchronous IPC
enqueue only sets the receiver handoff hint; the caller must arm and re-poll its
reply wait before yielding so a fast service reply cannot race a not-yet-armed
waiter. Generic IPC hints are caller-local and the newest eligible receiver
replaces older generic hints, even across scheduling classes; stale high-class
service hints must not block the service that the current caller is waiting on.
A blocked caller's exact receiver handoff remains first because it is the
causal path needed to unblock that caller. Outside that blocked-call case, a
System continuation whose ready age reached the 2 ms recovery bound is
selected before an unrelated generic IPC hint. The hint remains pending for
the following dispatch. This ordering is required because loaderd can be
preempted inside a bounded commit substrate operation while carrying a
reply-scoped System donation; an unbounded stream of UI/network hints must not
strand that continuation inside the kernel.
A generic receiver hint is consumed when the server blocks or the scheduler
next selects work; it must not switch away from a live syscall continuation.

ELF file mappings cross the VFS/loader/process boundary only as one immutable
executable snapshot. Vfsd reads the admitted file once into a bounded private
memfd and applies
`F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL` before publishing it.
Relative executable paths are normalized by the vfsd endpoint receive owner
while it exclusively owns PID cwd state; the bulk snapshot worker receives
only the canonical absolute path. The terminal v3 POLL response binds that path to the
handle, byte count, and mount generation returned to loaderd. Every open owns
an independent descriptor through terminal reply completion, including failed
replies. A cache hit duplicates under storage ownership and captures that
entry's mount generation; later eviction, remount, or descriptor-number reuse
cannot retarget the pending reply. The current request's byte limit also applies
to hits. Concurrent same-path commits reuse the winning cache entry rather than
leaking its descriptor or double-counting cache bytes. A live-target relative
snapshot requires `AT_FDCWD`; PID zero uses only the explicit stage-root basis.
Other directory bases fail closed until an authenticated remote directory
handle is represented by the ABI.
Snapshot ABI v3 OPEN returns EINPROGRESS plus an owner-bound, nonwrapping job
ID; POLL returns confirmed private-sink progress or consumes the exact terminal
result. Neither operation retains its reply capability over bulk I/O. CANCEL
revokes publication; the worker acknowledges active cancellation at a bounded
window and reaps completed payloads even without further client traffic. The
kernel-stamped sender PID/TID and original absolute lease must match on every
continuation: polling never renews the lease. A late/abandoned completion is
discarded. Lost terminal replies close the owned descriptor; they never reopen
a path or replay a write. Control waits remain capped at 4 s, while an explicit
large-work lease is capped at 120 s (1-vCPU evidence collected 138,149,888 bytes
in 24 s). This is a bounded job lifetime, not a longer blocking call. Bootstrap
snapshot work remains capped at 4 s within its parent launch lease.

Two bounded session slots retain incomplete/ready objects. Worker queue
ownership remains IDLE→WRITING→READY→BUSY; cancellation does not reuse an active
slot before worker acknowledgement. Data reads use a detached checked FAT map
and shared device lease, not namespace ownership. Device waiters use the
embedding Ring3 sleep callback, not a priority-inverting busy spin; each device
owns its reply buffer, including overlapping old/new mount leases. On observing
the successful UI snapshot reply, each snapshot worker demotes before further
data work. After READY, the receive owner advances a process-private futex epoch and wakes
both workers. A worker observes the epoch **before** scanning READY slots and
compare-and-parks only after an empty scan, closing the scan/sleep wake race.
The notification grants no slot or reply authority. Timed waits retain the
previous 1 ms recovery timeout for a refused wake or a wrapped epoch; unsupported
waiter admission falls back to the bounded sleep, never a busy loop.
The kernel-stamped `product-executable-snapshot-sealed` milestone is reserved
for a DVM-volume read. Its checksummed `evidence_v=1` payload contains the
fixed Vfsd service identity, kernel-observed live Vfsd endpoint generation,
storaged block-provider generation, VFS mount generation, nonzero Vfsd
request identity, and SHA-256 of the terminally sealed bytes. Vfsd cannot
supply the service identity or endpoint generation, and a failed kernel stamp
fails the DVM snapshot open closed. A snapshot sourced from the signed early-system image emits only
`product-bootstrap-executable-snapshot-sealed` and cannot satisfy a product
storage-execution scenario.
Loaderd validates every `PT_LOAD` range against that same sealed file and
passes the snapshot plus original file offsets to the process broker; it does
not reopen the pathname or duplicate segment bytes. The snapshot is bounded to
512 MiB by shared Ring3 materialization policy; PE's separate 128-MiB
admission limit is unchanged. A 256-KiB transfer window and incremental SHA-256
replace the file-sized heap Vec. The 640-MiB service staging reservation counts
final frames, conservative frame-vector growth, mapping and scratch; the
sealed-image cache has its separate 64-MiB ceiling. The reservation follows the
owned result through reply/discard. It is not a pre-funded rootd Job grant:
physical/Job allocation can still return ENOMEM. The process broker continues
to reject live VFS handles and partially sealed memfds. Commit may allocate and copy page-table backing, but it must not issue
nested vfsd/storage IPC or re-read a mutable path after validation. Full pages
of a page-aligned, terminally sealed backing may instead be aliased read-only;
writable segments, unaligned file offsets, partial file pages and zero-fill
remain owned private pages. This is a format-neutral MM mechanism used for both
ELF and PE ranges, not kernel image parsing. The execution root retains each
backing lease **before** PTE publication, through failed prepare/spawn, fork,
exec replacement and final inactive-root reclamation. Custody is conservatively
held until root retirement even after partial unmap; only the bounded initial
image construction and its forks admit such leases. Private aliases never
become shared-futex identities. A write protection upgrade stages private
copies and exact owned-frame descriptors for the complete affected range before
any PTE replacement; allocation failure leaves old bytes/rights intact. Fork
reproduces external aliases with independent custody; unmap splits the live
range ledger only after its TLB barrier. Mapping metadata is charged to the
target Job, including split headroom and retained root custody. The
`proc-image-bytes` milestone reports aliased file bytes in arg0 and copied file
bytes in arg1 (neither is storage throughput). The existing MM boot smoke
exercises real alias/fork/private-upgrade/mixed-unmap behavior; host tests cover
boundary planning and pin-delayed backing destruction. This closes the
validation/commit content race, removes redundant storage reads, and keeps
service-owned storage policy out of ring0.

Linux private futex wait and wake require one complete aligned readable
word in the exact live address space. Neither operation writes the word or
breaks copy-on-write. A private wait's atomic comparison and waiter
publication share the waiter lock; a cold read retries the same absolute
deadline outside the locks and revalidates the mapping. This does not
change shared-backing identity or the write requirements of WAKE_OP.

Ordinary syscall entry captures the user's XMM registers before Rust runs.
The linked-image audit prohibits unbracketed wider SIMD and kernel FP
arithmetic. A wide section preserves YMM upper halves and, when enabled, the
additional ZMM/opmask components on the kernel stack. If a blocking syscall
yields, the scheduler's separate per-task SIMD slot saves the live kernel
continuation; it does not replace the syscall entry frame or the wide-section
snapshot. The [opt-in register IPC ABI](ipc.md) is the explicit exception to
preserving entering FP/vector data.

The separate local-socket completion path accepts a netd latency flag only
from the currently registered netd endpoint, only for the exact versioned
response length, and only for successful local data/event transfer or the one
armed nonblocking-receive drain. It queues only ready User tasks in a bounded,
deduplicated FIFO and requests a user-return reschedule edge. Unknown flags,
foreign endpoints, System targets, stale tasks, and malformed replies cannot
create scheduler authority. The quantum-end clockevent edge is an upper bound if the
normal user-return scheduler check is missed; no handoff preempts an arbitrary
kernel frame.

## Scheduling-context accounting snapshot

Rootd owns scheduling policy in its immutable bootstrap/post-init manifests.
Each launch grant is sealed to the live rootd endpoint epoch, exact requester
identity, executable path, and complete policy, then consumed once. The direct
pre-loaderd spawn path obeys the same rule; rootd itself is the sole explicit
boot exception and receives a fixed 4 ms/10 ms context before publication.
Production user-slot publication fails closed without an admitted context.
Deadline-critical domains additionally pass a conservative per-CPU utilization
test capped at 90%; Linux or Windows priority requests cannot widen this
temporal authority.

A wake candidate is not the final request consumer. If another same-process
worker actually dequeues a queued request, its receive transaction moves the
SAME retained reply funding and original trusted priority to that worker,
withdraws the old candidate's charge/boost, and leaves late sender hints
idempotent. It does not sample a replacement native context or widen policy.
The native witness uses actual runtime enqueue/dequeue plus original physical
participant/ledger loans; `IpcPriorityInheritance.RebindWorker` supplies the
corresponding abstract transition. This follows the caller-budget lifetime
principle of [seL4 MCS passive servers](https://docs.sel4.systems/Tutorials/mcs.html#passive-servers),
not seL4's specific scheduler policy or ABI.

A terminal synchronous reply may outlive its original scheduling-context
owner, including a nested passive-server reply after the root caller retires.
Slow and inline completion therefore accept either that exact original context
or an already-retired owner, just as cancellation does. A live owner's foreign
context still fails closed. Settlement never substitutes another context or
grants execution: the subsequent wake must match the immediate caller's exact
original typed reply wait, and an absent/retired caller is not revived.

`SYS_RUSTOS_SCHEDULING_CONTEXT_SNAPSHOT` is a read-only, versioned diagnostic
ABI (version 2). It copies the calling thread's executing identity and the exact effective
scheduling-context owner, object identity, admitted budget/period, bounded
refill state, exhaustion counters, and shared-domain ledger. During a nested
passive-server call, the executing task remains the server but the reported
context owner and both ledgers are the root caller's. A domain's
`budget/period` is a per-CPU share, matching deadline admission's per-CPU
utilization ceiling: the domain keeps one budget bank per logical CPU, and an
interval is admitted and charged against the bank of the CPU that runs it. The
snapshot reports the executing CPU's domain bank. A refill is dated one period
after the consumption it returns began, and contiguous consumption merges into
one refill that keeps the run's start; consumption after a gap merges at the
later point. Ordinary applications are granted budget equal to period, so a
continuous run is refilled exactly when it would exhaust and never idles a CPU
that has nothing else to run (System services still win by class). The syscall returns
`EAGAIN` when no admitted effective context exists and never grants mutation,
donation, endpoint, or scheduling authority. Context and domain runtime
milestones use distinct counter banks so domain billing is not double-counted
as client consumption. On exhaustion the same snapshot exposes the cumulative
consumed time, original budget/period, timeout endpoint token, and exact latest
reply identity. A missing or unresolved endpoint selects one bounded throttle
until the already-scheduled refill; the kernel records that terminal action
once and never retries handler delivery in the accounting path.

`ipcbench` carries two KVM-only public-ABI acceptance probes for this contract.
`scheduling_budget_exhaust_refill` runs one continuously runnable User context
across four admitted periods and emits a result only when the same object and
domain show consumption, exhaustion, refill, and the bounded missing-handler
timeout action. `ipc_nested_passive_server` sends one caller through two
receive-blocked server threads and emits a result only when both executing
server identities observe the root caller's exact context object/domain and
the caller regains that identity after both replies. An isolated `xtask bench`
run fails if its exact primary result is missing, duplicated, or skipped.
System-wide IPC phase totals are displayed but are not divided into these
semantic probes; their acceptance is the kernel-stamped snapshot invariant.

