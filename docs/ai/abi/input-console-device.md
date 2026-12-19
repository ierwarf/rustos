# Input, console and device contracts

[Contract index](../contracts-abi.md).

## Input Surface (`inputd`)

- Input ABI v7 uses an exact, single-use kernel permit for each bounded
  `INPUTD_IPC_OP_READ`. Inputd checks the PID and TID against the kernel-stamped
  sender. `SYS_RUSTOS_INPUT_READ_COMMIT_BROKER` is confined to the published
  InputPolicy owner and accepts only the original permit, descriptor token,
  access class, process/MM generation and provider incarnation while the
  deadline is live. The requester destination never travels on the service
  wire. The daemon stages under its queue guard; the broker copies out before
  inputd removes the staged prefix. The guard never spans service IPC or page
  population. A failed copy does not consume; only an exact resident span is
  copied. If it needs lazy population or COW, the caller prepares only that
  span in its own context and makes at most one fresh attempt.
- The reply is the 16-byte `InputdReadHeader` with the already-copied byte count;
  no event payload travels in the reply. An acknowledged empty queue returns
  `EAGAIN` for a nonblocking read. A blocking read parks interruptibly in the
  common wait set, pins the provider epoch and rechecks its exact open
  description before another attempt. A transport failure or timeout is not
  retried. If a nonempty copy already succeeded, the syscall reports that
  committed byte count even if the reply was lost. This is not durable event
  delivery across inputd failure or restart. Uiserver uses a nonblocking read
  after the level-triggered epoll event; its bounded handoff backpressures the
  reader rather than dropping the tail. Nonblocking native READ alone may use
  the ordinary receive-thread rendezvous with an available parked inputd
  receiver. The queued fallback shares that IPC deadline and exact provider
  epoch; inputd still holds the same permit and commits the same staged prefix
  before replying. Blocking and evdev READ and unrelated inputd operations
  retain the queued-only path.
- Inputd publishes queue-level changes after releasing its queue mutex. The
  endpoint registry starts each inputd incarnation with empty native and evdev
  levels and translates inputd's local generations to boot-monotonic broker
  revisions. Old publisher identities and out-of-order transitions cannot
  replace current state. A revoked epoll interest reports `ERR|HUP`; for edge
  mode it does so once and `EPOLL_CTL_MOD` explicitly rebinds it. Wait-set scans
  do not query STATS or use raw DVM work as application input readiness.
- When the userspace event queue is full, `inputd` sheds pointer samples,
  repeats, scroll, then presses. An obsolete duplicate release can be
  replaced, but a unique key/button release is retained rather than evicted
  for a lower-priority event. An event without an evdev representation does
  not hide a later readable event in the queue.
- Native reads stage the deque's two ordered slices without consuming them;
  evdev reads translate those slices into retained initialized scratch. Positive
  requests shorter than one record fail with `EINVAL`. A one-record evdev read
  retains the remaining records of its packet in a bounded suffix, which stays
  evdev-readable even when the native queue is empty. The two access classes
  consume one shared inputd queue, not independent per-open subscriptions.
  Wire padding and event order remain exact.
- After framing, CRC, epoch and sequence admission, an invalid event payload
  still consumes its transport sequence. Zero key codes and unsupported
  button bits are dropped without permanently rejecting subsequent valid
  records. Inputd delivers authenticated absolute device coordinates without
  a desktop-geometry mirror. Uiserver checks them against its current output
  bounds, including after recovery. An out-of-bounds position does not move
  the pointer, but independent wheel and button-state changes still arrive,
  including the release that ends a drag. Native and evdev device reads expose
  device coordinates regardless of desktop size. The private boot-only
  pointer-surface IPC and its diagnostic operation are retired.
- inputd owns a single System-class `inputd-dvm-ingress` worker. It waits in
  `SYS_RUSTOS_INPUT_WAIT_BROKER`, which arms before sleeping and rechecks raw
  producer/consumer cursors after registration; the MSI-X leaf only wakes that
  worker. Its dedicated kernel wake slot is separate from the finite generic
  application poll-waiter set, and a dead predecessor is reclaimed before an
  inputd restart may arm it. The worker alone calls gated
  `SYS_RUSTOS_INPUT_INGEST_BROKER`, drains at most
  `INPUTD_INGEST_MAX_EVENTS` generation-stamped raw records per turn, validates
  RDI1 framing/CRC/epoch/sequence in inputd, then yields before a recovery
  batch. Thus a stalled or absent application reader cannot fill the fixed DVM
  ring, while no periodic polling loop is introduced. inputd registers its
  exact task, publishes a monotonic consumer wake generation, and rechecks the
  producer cursor before sleeping. L0 samples that generation only after its
  release-ordered producer commit and rings MSI-X for each committed record
  (the wake may coalesce). The dedicated ingress owner is made runnable before
  generic admission waiters. An independent 25 ms kernel watchdog on the armed
  task provides an authoritative cursor recheck if the IRQ is lost; it is a
  recovery interval, not an upper bound on scheduler or UI latency.
- The RDI decoder is owned exclusively by the ingestion worker, not by the
  shared policy queue. Session start/end may require a bounded netd authority
  transition, but inputd releases the queue lock before service discovery or
  synchronous IPC. Events from a newly granted epoch are not published until
  that transition succeeds. A transient failure retains the decoded batch,
  decoder epoch and unacknowledged transition suffix for retry outside the
  mutex; later records are not drained past that one-shot marker. Expiry of the
  five-second authority deadline exits inputd fail-closed, and owner-exit
  cleanup withdraws readiness before a replacement may rearm.
- Inputd endpoint-owner exit withdraws the ring's separate policy-consumer
  lease in the same kernel cleanup turn. RustOS clears policy readiness before
  retiring old-owner records and publishes a reset barrier. A replacement
  inputd discards any commit that raced withdrawal, observes the reset, and
  only then rearms policy readiness; neither a dead process nor its records can
  remain the semantic consumer of a live transport.
- The input-ring arm handshake is two admissions, each observable by the other
  side and each with a named failure state (design: [`../ui-startup-readiness.md`](../ui-startup-readiness.md)):
  1. *Transport armed* (`RUSTOS_READY`): the kernel validated the aperture and
     armed the one MSI-X vector.
  2. *Policy consumer armed* (`POLICY_CONSUMER_READY`): set inside the first
     successful `SYS_RUSTOS_INPUT_WAIT_BROKER` call of a capability-checked
     inputd, i.e. the inputd ingestion worker's first wait **is** the arm
     request and the kernel flag is its acknowledgement.
  `SYS_RUSTOS_INPUT_WAIT_BROKER(admission_timeout_ns)` parks a not-yet-admitted
  worker on the kernel's admission-readiness epoch (snapshot, register,
  recheck; woken by aperture install, revoke quiescence, withdraw, a sticky
  rejection and a doorbell while no aperture is installed) instead of returning
  a retryable errno. `ETIMEDOUT` is the 30 s startup expiry, `ENODEV` a sticky
  aperture refusal, including an ivshmem-less bus (discovery finding zero
  candidates rejects immediately; a present device with an unpublished header
  stays retryable until the expiry). inputd logs `inputd: DVM ingress arm state=armed
  waited_ms=<ms>` or `state=failed errno=<e> [waited_ms=<ms> |
  permanent=true]` (a failed arm exits inputd so the supervisor sees it).
  Revocation also rings the L0 peer after clearing the ready flags, so a relay
  parked in a credit wait observes it at once. The L0 relay (`InputArmWatch` in
  `rustos-driver-domain-host`) probes the kernel MSI-X vector every 10 ms
  during bounded startup until a reverse eventfd edge proves QEMU installed
  peer 1. Broker admission alone is not that proof: early BAR0 writes may be
  dropped. The kernel acknowledges probes and signals fixed peer 1/vector 0
  after readiness changes and consumer cursor advancement. After proof the
  relay waits on that eventfd and broker liveness, rechecking the shared
  predicate after every wake; full-ring credit waits retain their 50 ms
  deadline. Startup expiry reports the missing admission and reverse proof,
  policy consumer losses, and observed generation, flags and cursors. Flags from another ring
  generation never arm a relay. A withdrawn consumer is re-admitted only by a
  replacement inputd, so a supervisor that tears down the input service during
  boot (see the `initd` fail-closed endpoint barrier in the design note) shows up
  as `policy_consumer_losses>=1`, not as a silent deadline.
- Inputd ABI v5 retires caller-driven `INPUTD_IPC_OP_DRAIN_INGEST` and the
  commercial INPUT_INGEST operation. `INPUTD_IPC_OP_STATS` (the kernel's poll
  recheck) and an authorized `INPUTD_IPC_OP_READ` observe only the
  service-owned policy queue and never advance the ring. The ingestion worker
  performs the broker copy and RDI decoding without holding the policy-queue
  mutex, then takes the mutex once per ordinary batch for bounded
  coalescing/publication. This prevents a hot reader
  from starving transport progress. The worker declares an ingestion handoff
  before taking the queue mutex; request threads that race it release rather
  than barge. Readers wait on the handoff predicate under its condition-variable
  mutex; ingress waits for the current payload owner on the queue mutex, then
  clears the handoff and wakes the readers while it owns the payload. The
  production `queue_handoff.rs` is checked by both Loom and Shuttle for ingress
  precedence and reader progress. Those models do not test the guest futex or
  scheduler's delivery of the notification.
  This closes the service-local priority inversion and makes the
  single-consumer claim true in implementation rather than merely by
  convention. Inputd reuses up to 32 KiB of read staging, replies with a fixed
  header and also uses fixed-size ingress scratch.
  The non-consuming `STATS` probe has a 16 ms IPC reply deadline, so a wedged
  inputd cannot freeze the UI poll loop behind the generic service timeout; a
  retry sees either unchanged ingress or the already-transferred policy record.
  The endpoint server still blocks in `SYS_RUSTOS_IPC_RECV` while idle.
- RustOS-native input polls and uiserver use readiness-then-read safely:
  the worker publishes a policy readiness generation after the empty-to-ready
  transition, and generic poll/epoll rechecks service policy after every
  generation wake before returning an event. The latency-sensitive uiserver
  reader registers every input open description in one epoll instance, blocks
  without a probe cadence, and enters the stateful authorized `READ` only after
  positive readiness. An endpoint revoke wakes the same wait as ERR/HUP and is
  fail-closed. The reader is demoted before its first wait, so empty input
  cannot create System-class polling traffic or canceled reply capabilities.
  Inputd's monotonic service-owned readiness generation therefore supplies the
  only empty-to-ready wake authority without moving policy or transport-
  consumer ownership out of inputd.
- Inputd is one provider of the common cross-service wait-set ABI. vfsd owns a
  bounded interest registry keyed by the target fd plus stable provider object
  identity, matching Linux's fd/open-description pair; the observed service
  epoch is mutable registration state, so an explicit MOD can rebind an
  existing interest after provider restart without creating an undeletable
  duplicate. Netd and inputd own readiness truth and monotonic generations. Compat
  performs check, bounded waiter registration, provider recheck while runnable,
  scheduler arm, exact waiter-presence recheck, commit, and a final
  authoritative provider recheck. It supplies finite/infinite
  timeout and signal-cancellation substrate but never inspects a
  service-private queue. Empty transient poll sets still use the same scheduler
  arm plus deadline/signal wake rather than spinning.
  A 16 ms internal provider-query timeout never becomes the Linux-visible
  application timeout: readiness already found elsewhere in the same scan is
  returned immediately, otherwise the scan retries until the caller's original
  deadline or an unmasked signal settles it.
- Wait interests follow open-description lifetime rather than reusable numeric
  descriptors. Socket and input service references are acquired by
  dup/fork/transfer and released by close/CLOEXEC/process exit. Epoll and remote
  VFS descriptor references are kernel-local: transient syscall snapshots do
  not count, zero cannot be resurrected, and only the initial create/open plus
  idempotent final retire/close crosses into vfsd. This removes a synchronous
  policy-service dependency from descriptor duplication while preserving the
  Linux rule that dup/fork share one open file description.
  Dup/fcntl snapshots one source handle token, acquires its provider reference,
  then revalidates that token under the fd-table lock before commit. Exact-fd
  replacement returns the handle actually retired at that linearization point,
  so concurrent close/reuse cannot redirect either acquisition or cleanup.
  IPC descriptor export likewise acquires the service-backed open-description
  reference before publication; successful installation adopts it, while
  cancellation or rejection moves it to the process substrate's bounded
  deferred-drop queue. That queue shares the 1,024-entry admission ceiling
  with live transfers, reserves that complete capacity before its spin lock is
  published, and preallocates drain output before locking. Task exit therefore
  cannot enter the allocator while holding the global deferred-drop lock.
  The dedicated `nucleus_service_cleanup_task` (separate from pure kernel
  `nucleus_housekeeping_task`) releases at most one deferred-transfer entry per
  turn through bounded provider cleanup and completes at most four exact
  retired-task cleanup records per turn. Individually bounded provider calls
  therefore cannot concatenate into an unbounded scheduler stall or block
  kernel thread materialization/reaping, while unacknowledged cleanup remains
  scheduler-owned and unreapable.
  Every remaining provider-side reference mutation carries a kernel-minted
  128-bit operation ID. Netd reserves a bounded replay slot before applying a
  mutation, replays the exact result, rejects operation-ID aliases, and retains
  completion until the kernel ACK. Compat retries the same operation ID and
  keeps unresolved mutation/ACK work in a bounded fail-closed reconciliation
  queue. Persistent `epoll` interest sets now live in Ring0 (`EpollHandle`,
  billed to the client Job; `vfsd` rejects legacy `VFS_POLL_QUERY_EPOLL_*`
  requests with `EOPNOTSUPP`); queue exhaustion is `ENOSPC`, never fabricated
  success or silent eviction.
  A provider restart advances endpoint authority, wakes matching waiters, and
  reports the affected interest as `ERR|HUP` instead of failing the aggregate
  wait or accepting a reused token. The stale epoch remains revoked until an
  explicit MOD rebinds it or DEL removes it; DEL validates only the stable
  fd/open-description key and remains available while the provider is down.
  `EPOLLET` and `EPOLLONESHOT` are supported on `EpollHandle`; unsupported
  flags are rejected rather than silently approximated.
  On vfsd restart, rootd returns the versioned opaque vfsd checkpoint only to
  the current authenticated vfsd lease. The replacement reconstructs its open
  descriptions before it creates or publishes its endpoint; malformed,
  duplicate, stale, or partial replay fails closed. Ring0 does not mirror
  service policy as a fallback.
  Crash-injection runtime evidence is still required before release acceptance.
  Ordinary remote VFS open descriptions now use the same restart boundary.
  Vfsd durably stages the parent and every normalized-path chunk before the
  live record binds kind, cursor, length/content identity, and mutable status
  flags to the kernel-minted capability. If the OPEN response remains
  uncertain, compat closes the exact proposed capability; vfsd can tombstone
  either a staging parent or the completed handle, so neither becomes an
  ownerless fallback object. Sequential read/getdents leaves a
  prepared cursor result until compat commits after successful user copyout or
  cancels on failure. Kernel fd lookup and temporary reference acquisition are
  one atomic close-exclusion step; dup/fork/transfer references remain
  kernel-owned. Final close preserves its exact tombstone across reply loss and
  service restart, and only a separate kernel visibility ACK authorizes exact-
  proof rootd compaction. A stale proof cannot erase a reused key. Source,
  focused tests, and `vfs-open-description-recovery` cover these invariants;
  current-image crash injection and long-churn runtime evidence remain release
  acceptance gates rather than being replaced by a path-reopen fallback.
- Standard input, output, and error descriptors are ordinary Arc-backed console
  open descriptions rather than numeric fd exceptions. Sessiond-backed output
  and error report `POLLOUT` only while their exact session remains live and
  report `POLLHUP` after revoke. An empty `O_NONBLOCK` console read returns
  `EAGAIN` from the first bounded sessiond reply and never re-enters the blocking
  retry loop. Session close is terminal for that session generation: stale
  read, write, TTY, and input-injection requests return `ENODEV` and cannot
  recreate service state or turn a HUP token live again.
  Console liveness counts only descriptor-table ownership: temporary syscall
  snapshots do not postpone the final-close purge or suppress its waiter wake.
- The current signed-image parallel KVM witness passed the five-second runtime
  terminal plus three consecutive WayClick callback, uiserver
  input/presentation, and DVM atomic-page-flip windows above 55 FPS. The
  accepted windows had no input drop, slow, error, or backlog. This is
  current-source virtio/DVM acceptance; physical-GPU admission remains a
  separate hardware evidence boundary documented in `physical-gpu-status.md`.
- KVM latency evidence records input arrival at uiserver queue consumption,
  before a GPU backpressure retry may leave the turn. The previous end-of-turn
  sample counted consumed input and cursor motion but skipped their timestamp
  on that retry, fabricating 100+ ms gaps. One-second profile rollover preserves
  the prior arrival timestamp so a real cross-window stall still fails closed.
  Inputd still emits its first decoded/published liveness markers; periodic
  transport turn splits require an inputd build with
  `RUSTOS_INPUTD_INGEST_PROFILE=1`. Default steady-state ingestion does not
  block on diagnostic debugcon output or read those phase timestamps.
- Inputd may coalesce adjacent relative DVM motion when both axes keep
  their direction. It preserves reversals because the compositor clamps each
  step, and it must not let a later absolute position erase a distinct earlier
  one before compositor bounds validation. Keyboard and pointer-button edges
  retain their order. Linux key translation and
  modifier/text state remain inputd policy; RustOS receives only bounded,
  authenticated relay records. Dedicated evdev `KEY_HANGEUL` (122) and
  `KEY_HANJA` (123) are real non-printing keys, not Alt/Ctrl aliases in the
  guest. `inputd` and `uiserver` share the evdev table so both edges survive
  the DVM-to-Wayland round trip. Existing native key numbers are unchanged.
- **Text input / input method (uiserver).** uiserver advertises
  `zwp_text_input_manager_v3` and is itself the input method; composition is
  an `Engine` (`wayland/text_input.rs`), so protocol routing is language
  neutral and a language is one engine (`wayland/hangul.rs` is dubeolsik
  Hangul). The engine names its toggle key (Hangul: evdev 122, consumed only
  for clients that bound text input, so a self-composing client such as the
  Win32 backend still receives it). While the engine is active and the focus
  client has text input enabled, the keys it takes are consumed (press and
  release) and sent as `preedit_string`/`commit_string`/`done`; any other key
  first commits the preedit, then reaches `wl_keyboard` unchanged. Focus loss
  commits before `leave`; `enable`/`disable` drop the engine state because the
  client already discarded its preedit. A key the engine consumes does not
  advance the announced modifier state. Because such a key never reaches the
  client, the compositor repeats it itself (the same 600 ms / 25 Hz as
  `wl_keyboard.repeat_info`; the newest press owns the repeat, release,
  focus loss or a disable stops it). Chrome needs `--enable-wayland-ime`
  (its default is off); `apps/chrome/RUSTOS.package.toml.example` sets it.
  Not covered: an out-of-process engine (`zwp_input_method_v2`) and non-Hangul
  engines; layouts without composition need the host XKB keymap forwarded to
  the guest (the compositor still serves one built-in US keymap).
- The authenticated DVM `SESSION_START` is a one-shot epoch authority record.
  If netd is not published or its bounded grant/revoke call fails, inputd owns
  the exact unacknowledged authority step and the untouched suffix of a
  fixed-size decoded batch. It waits for an absent peer's endpoint publication
  instead of polling the registry and retries a live peer's refusal outside
  the queue lock under the same five-second deadline. The worker queues preceding
  events and releases for the old epoch in order before IPC. Readers can
  consume that prefix while the peer is stalled; later events stay private
  until their exact ACK. A retry neither publishes those earlier events again
  nor repeats their reset. Timeout exits fail-closed. Do not clear the
  retained state and drain later records: L0 does not repeat an authenticated
  epoch marker, and netd still owns revocation of the live packet lease.
- The decoder emits typed local events and barriers rather than rebuilding an
  `InputIngressWire` and interpreting its kind/access flags again. The
  historical ABI layout is unchanged. Absolute positions are bounded complete
  reports and are not relative deltas. Native PS/2, raw HID reports, unknown
  frame types and noncanonical transport flags do not confer input authority.
- Ring0 performs only current-process user-copy of service-returned bytes.
- `SYS_RUSTOS_INPUT_STATS_BROKER` remains an explicit observability surface; the
  Linux read path does not query it.

## Console / TTY Surface (`runtimed` session policy)

- `runtimed::session::SessionRuntime` owns Linux-style line discipline for
  console-hosted programs: canonical edit buffer, echo, cursor edit keys,
  noncanonical byte translation, and termios state.
- `uiserver` forwards focused keyboard `InputEvent`s to
  `CONSOLE_IOCTL_SEND_INPUT_EVENT`; it must not implement shell line editing.
- `runtimed` interprets key meanings through `keyboard-core::KeyCode`, not
  duplicated numeric constants. `InputEvent.text` is the source of printable
  bytes; Enter/backspace/arrows use `KeyCode`.
- Session input/output rings copy their ordered slices in bounded batches.
  Output overflow retains the visible suffix while accounting for every input
  byte in the output generation. CRLF translation preserves existing CRLF and
  per-write boundaries; committing a canonical line or switching to raw mode
  retains the edit allocation without changing line discipline.
- Kernel TTY substrate remains a bootstrap/user-copy fallback only. Do not add
  new canonical editing or focus policy to ring0.
- The bootstrap TTY substrate uses the ABI's fixed
  `MAX_CONSOLE_SESSIONS` table. A non-system handle whose slot is outside that
  table is rejected without allocation, waiter publication, or fallback to the
  system console; raw handle bits may never resize ring0 state.

## Device Surface (`devmgrd`)

- `/dev` registry exposed to vfsd via `DevmgrdIpcRequest`/`Response`: `DEVMGRD_IPC_OP_LOOKUP`, `DEVMGRD_IPC_OP_READDIR`.
- vfsd may mirror only the explicit pre-devmgrd bootstrap nodes: `console0`, `display0`, `input0`, `input/event0`, `dri/card0`. **Do not reintroduce wildcard `/dev/*` success path.**
- After devmgrd registration, `/dev/...` file opens route through `devmgrd` `DEVMGRD_IPC_OP_OPEN` → `SYS_RUSTOS_DEVICE_OPEN_BROKER` → transferred device fd in reply. `/dev` directories stay vfsd-owned; devmgrd decides which device file paths exist.
- Device-open uses `DevmgrdDeviceOpenRequest`/`Response` with typed `DeviceId + access + rights`. Broker must install fd with the **exact reduced `DeviceHandleRights` chosen by devmgrd**, not default native-device rights. Broker must not infer policy from paths.
- `ioctl` route ownership lives in devmgrd: kernel compat asks `DEVMGRD_IPC_OP_IOCTL_ROUTE` and follows `DEVMGRD_IOCTL_ROUTE_DEVMGRD`, `DEVMGRD_IOCTL_ROUTE_SESSIOND_TTY`, `DEVMGRD_IOCTL_ROUTE_SESSIOND_COMMIT`, or `DEVMGRD_IOCTL_ROUTE_DIRECT`. Do not add new ioctl policy match tables to ring0.
- Policy-sensitive `ioctl` routes through devmgrd → `SYS_RUSTOS_DEVICE_IOCTL_BROKER` (gated by `DEVICE_POLICY`). Direct ioctl fallback allowed only pre-devmgrd. Hot data-path ioctls (display present) may stay direct broker calls to avoid per-frame policy IPC.
- For calls from the live SessionPolicy owner (`runtimed`) to its own native
  session lifecycle broker, Compat checks the four fixed commit opcodes with
  `console_ioctl_commits_session`, also used by devmgrd's route classifier.
  This path does not ask devmgrd to reclassify its operation. It still requires
  the runtime capability, its own process, and an ioctl-capable descriptor;
  ordinary caller authorization and dynamic display delegation are unchanged.
- An exact-sender ioctl that needs runtimed execution or uiserver authorization transfers its reply capability to that provider's bounded worker queue in devmgrd. Each provider admits at most two queued or active requests per authenticated sender PID; the permit remains held through the reply attempt and is released on failed enqueue or worker completion. A quota refusal occurs before delegation. Full queues return `EAGAIN`. One devmgrd admission budget covers both queue time and the nested IPC. The current ioctl envelope carries no original caller deadline, so this budget cannot enforce that deadline across the hop; ambiguous completions must not be replayed. The current uiserver owner takes its checked self path on the receiver so a worker already waiting on uiserver cannot block the owner from proceeding.

## DVM session observation and network fencing

The L0 relay now publishes a version-tagged, aligned one-word session
observation at byte 192 of the launch-owned input aperture. This is outside
the V2 cursor-header encoding. Linux DVM never maps this aperture. L0 releases
the active observation before publishing the ordered start record and
publishes exact closure independently of whether input cleanup has ring
credit. The kernel calls its existing aperture claim/revalidation and
exposes the versioned observation only through the current NetPolicy owner
on the packet broker. Zero means no usable observation. No cursor is advanced
and the mechanism never grants a network lease.

This is deliberately not yet the input/network cutover. A closed observation
only attests that L0 has retired the control session. It does not prove the
guest bridge has stopped draining the old TX ring (including work already
handed to the egress path) or that RX/shard queues can be reused. Retain
the ordered inputd-to-netd receipt until submission is fenced under the
packet lease and the exact old egress ownership is independently settled.
An already transmitted packet cannot be unsent. The new epoch may publish no
old pending work after the fence. Do not derive this authority from the
DVM-writable network header or skip the revocation step on replacement.
