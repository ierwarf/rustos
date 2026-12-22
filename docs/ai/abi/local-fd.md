# Kernel-local pipe, eventfd and timerfd

Modules: `kernel/ps/src/user/{pipe,eventfd,timerfd,local_wait}.rs` (objects),
`kernel/compat/src/user/syscall/linux/service_ops/local_fd.rs` (syscalls, blocking, user copy),
and `libs/rustos-user-abi/src/linux.rs` (Linux ABI).

## Owner decision

Kernel-local objects (like memfd), not a Ring3 service and not the
`vfsd` stream machinery. Evidence: the object is anonymous, has no name,
permission or path policy, so no policy lives in ring0; the data path is a
bounded buffer plus a counter. A Ring3 service would add an IPC round trip to
every read/write/wake (Chrome's message-loop wake is an eventfd write), and the
descriptor lifecycle (fork/exec/dup/close/exit) already has a generic
acquire/release mechanism (`ServiceHandleRef`) that these kinds plug into.
This deviates from the A1 note "pipe/eventfd are a shared-memory ring + waitset
in a ring-3 service"; revisit only if pipes need names (FIFOs) or policy.

## Semantics

- `pipe2` flags: `O_CLOEXEC`, `O_NONBLOCK`; `O_DIRECT` and unknown bits are
  `EINVAL`. Both fds are installed in one transaction; a copy-out fault rolls back.
- Capacity 64 KiB (`F_GETPIPE_SZ`). `F_SETPIPE_SZ` rounds up to a power of two
  pages, at most 64 KiB (above: `EPERM`), `EBUSY` if it would drop below the
  buffered bytes. Writes <= `PIPE_BUF` (4096) are atomic; larger writes may be partial.
- Read: data first, then EOF (0) once all writers closed; empty with writers is
  `EAGAIN`/block. Write: `EPIPE` + `SIGPIPE` (queued via `queue_linux_signal`,
  disposition decided at syscall return) when no reader; zero-length write never signals.
- Wrong-end read/write `EBADF`; `lseek`/`pread` `ESPIPE`; `fstat` `S_IFIFO`;
  `FIONREAD`, `FIONBIO`; other ioctls `ENOTTY`.
- `O_NONBLOCK` is stored on the open description (shared by dup/fork), per Linux.
- eventfd: 64-bit counter, `EFD_SEMAPHORE/CLOEXEC/NONBLOCK`; read needs >= 8
  bytes (`EINVAL`); write of `u64::MAX` is `EINVAL`; counter max `u64::MAX-1`,
  overflow blocks/`EAGAIN`. fstat reports an anon inode (not FIFO).
- Readiness: pipe read end `EPOLLIN` (data), `EPOLLHUP` (no writer); write end
  `EPOLLOUT` (free >= `PIPE_BUF`), `EPOLLERR` (no reader). eventfd `EPOLLIN` if
  counter > 0, `EPOLLOUT` if below max.
- `timerfd_create` supports monotonic, boottime and realtime clocks, with
  `TFD_CLOEXEC` and `TFD_NONBLOCK`. `timerfd_settime` supports relative and
  absolute one-shot or periodic timers; a zero initial value disarms the timer.
  A read returns an 8-byte expiration count, including elapsed intervals, or
  blocks/returns `EAGAIN`. Only `EPOLLIN` is advertised when expirations are
  pending. Readers and poll/epoll use the next deadline rather than a background
  timer thread. Absolute realtime deadlines are translated at `settime`;
  clock-set cancellation has no effect because userspace cannot step the clock.

## Mechanism

- Handle kinds `KernelHandle::{Pipe, EventFd, TimerFd}` (`HANDLE_KIND_PIPE=12`,
  `HANDLE_KIND_EVENTFD=13`, `HANDLE_KIND_TIMERFD=14`). A pipe can be passed via
  `SCM_RIGHTS`: the transfer retains the exact endpoint, its access mode, and
  an in-flight descriptor reference. Eventfd and timerfd are non-transferable.
- Descriptor references are explicit (`try_acquire`/`release`); the last release
  closes the end, wakes peers and unregisters from the `local_wait` registry
  (4096 slots, `LockClass::LocalFdObject`, leaf lock; raw sections are bounded,
  allocation-free, no wake or user copy inside).
- Waits use the waitset with `WAITSET_PROVIDER_KERNEL = 5`, keyed by object token and
  generation; epoll/poll read readiness straight from the registry. `wake_local_fd_object`
  skips the waiter slab when no KERNEL observer exists. Before scheduler commit,
  the registry match checks the exact task/process and observation multiset,
  including duplicate multiplicity; removal by a signal or revoke forces recheck.
- An immediate Linux `epoll_wait(0)` on an all-eligible level-triggered set
  uses a readiness-candidate queue. Eligibility is read interest on eventfd
  or a committed AF_UNIX stream; mixed sets, timers, other providers, gated
  ET/ONESHOT modes and blocking waits retain the existing scan and wait
  protocol. Polling an epoll FD for readiness retains its non-consuming
  query. Registering an epoll FD inside another epoll remains unsupported.
- The existing provider-object reverse index routes local wake notifications
  to candidate registrations even without sleeping tasks. ADD/MOD make an
  eligible interest a candidate before returning. Notifications neither read
  provider state nor allocate queue slots. A wait rechecks candidate levels
  outside the epoll lock; an old negative observation may only clear its
  unchanged publication. A registration change invalidates the snapshot.
  Persistent ready levels rotate, and DEL/final close remove the exact
  memberships. Queue storage is bounded by registered interests and charged
  by the epoll lease. If that optional charge or reserve fails, ADD/MOD
  still succeeds when the ordinary registration fits and waits scan.
- Memory: pipe pages are charged as resident pages to the creating Job's charge
  group (`kernel_mm::api::charge`), outside the guard; the buffer is freed when the
  reader closes. eventfd allocates nothing beyond the object. Fd count is bounded by
  the per-process fd cap; a global object cap comes from the registry size (`EMFILE`/`ENFILE`).
- Job charging by kind (`kernel/ps/src/user/page_lease.rs`, refund exactly once on drop): AF_UNIX
  sockets, eventfds and epoll instances bill 1 object page (epoll adds 1 page per 16 interests, so
  `EPOLL_CTL_ADD` can fail `ENOSPC`; the lease lives in the registry slot and is refunded by
  `epoll_retire`). `connect` is all-or-nothing: the client moves Unbound -> Connected first, a failed
  enqueue rolls it back and releases the accepted-side socket (and its charge), so no orphan
  accept-queue entry survives. A full listener backlog reports
  `PeerWouldBlock{listener token}`: a blocking connector sleeps on the listener's token and retries
  (listener `accept` and close publish the wake; close then yields ECONNREFUSED), `O_NONBLOCK`
  and an elapsed `SO_SNDTIMEO` give EAGAIN, a signal EINTR; each attempt rolls back its charge. Deliberately uncharged: `InetSocket` (a `Copy` token; the socket lives
  in netd), `RemoteVfs` (object lives in vfsd; the `path` is an `Arc<str>` shared by dup/fork/transfer
  clones) and `VfsDirectory` (no production constructor). Their fd-table slots are billed through the
  handle table's `kmem_charge::Class::HandleTable` binding, the only ring0 cost they add.
- Connected AF_UNIX ends may keep one scratch allocation of at most 256 bytes
  per side as socket-object overhead. Larger consumed payloads are freed as
  their sender's queue charge is refunded, not retained as unbilled storage.
- AF_UNIX readiness follows `unix_poll`: a direction is shut by a local `shutdown` or by the peer's
  shutdown/close; `EPOLLIN|EPOLLRDHUP` when receive is shut, `EPOLLHUP` when both are, `EPOLLOUT`
  stays set while send is shut (the write fails at once). A full datagram receiver blocks the sender on
  the receiver's token (`UnixSocketError::PeerWouldBlock`).

## Read atomicity

`pipe` reads are copy-then-commit (`PipeShared::read_with`): bytes are peeked,
copied to the user buffer with no lock held, and consumed only if the copy
succeeds. A concurrent reader that consumed during the copy invalidates the
peek and the read restarts, so a fault never loses data and data is never
delivered twice. The compat path sizes scratch from queued bytes and samples
again after blocking wakeups, so sleeping on an empty pipe does not cap the
subsequent read to one byte.

## Known gaps

- (resolved) pipe reads are copy-then-commit: a copy-out fault consumes nothing.
- (resolved) eventfd keeps separate IN/OUT edge generations.
- Multi-iovec `writev` is not atomic. `readv` (19), `preadv`, and `preadv2` are dispatched (`dispatch_ext.rs` / `vfs_socket.rs`), though vectored multi-chunk reads still execute per-iovec rather than as a single scatter-gather provider RPC.
- No `splice`/`tee`, packet mode (`O_DIRECT`), or named FIFOs. See Mechanism above for pipe endpoint passing; eventfd passing is unsupported.
- Wake path scans the generic waiter slab while any KERNEL waiter exists.

## Validation

Host tests cover the object semantics. The opt-in `apps/localfdprobe` passed
all ten guest cases on 1 vCPU at `615b115c`, including an initially empty
blocking pipe woken by a multi-byte write. See the
[batch evidence](../../validation/ring3-reliability-batch.md). The local-fd
probe is not itself an SCM_RIGHTS test.

### Netd-owned levels for immediate epoll

Only a level-triggered, non-one-shot `epoll_wait(0)` can use the netd
readiness arena (`NET_BROKER_OP_READINESS_MAP`, size-sealed memfd). Netd
still owns protocol state. Compat accepts the region only from the exact
live NetPolicy service publication, pins its size-checked pages, and ignores
a region with a different endpoint epoch. No client gets this mapping or
a new way to register readiness.

Netd publishes the socket token, its generation, and the stack-owned level
under the shard state mutex. A shard's odd/even mutation revision brackets
the entire change, including transfers between stack queues and shared rings.
Compat reads a matching, coherent socket slot, samples the current TCP or
UDP ring under that ring's existing serialization, then revalidates both
revisions. An observed empty level is valid; a missing, collided, busy,
retired or inconsistent level is not. Cache collisions, listeners (whose
poll can replenish the backlog), and netlink (whose poll can refresh
interfaces) retain the provider query. Migration invalidates the old
snapshot before its new shard can publish. Blocking waits, edge-triggered
reports, one-shot claims and epoll peeks retain their original query/wake
contracts. The IPC timeout and socket permission checks do not change.

`RUSTOS_NETD_READINESS_ARENA=0` at build time disables the optimization
without changing the authoritative provider path. Slot collision consistency
and stack-to-ring transfer validation have source-backed Loom/Shuttle
witnesses in `formal/ring-proofs.d/netd_immediate.tsv`.

### INET receive-buffer and bound-name projection

An optional separate, size-sealed netd arena
(`NET_BROKER_OP_SOCKET_OPTIONS_MAP`) projects the effective `SO_RCVBUF`
value for TCP and UDP. The provider remains authoritative. Slot reuse is
exact-token serialized, including collisions, and per-slot versions never
wrap. Netd publishes on insertion and successful changes under the owning
shard lock, before the caller can observe success, and retires a slot before
migration or identity reuse. Compat pins the exact descriptor, then samples
only the live provider epoch. The scalar sample completes before user copy
and uses the same output-copy helper as IPC. A miss, malformed slot or stale
epoch retains the existing provider call. No other options, including the
consuming `SO_ERROR`, use the projection. Socket probes and policy are
unchanged. The formerly zero last word also holds the first eight bytes of
`struct sockaddr_in` after a successful netd `getsockname` on an immutable
concrete IPv4 TCP/UDP port binding. Zero, wildcard, IPv6 and route-dependent
names miss. The remaining eight bytes are zero. Replacement, migration,
retirement and option updates invalidate this hint. A closed TCP or unbound
UDP insertion into an existing stack needs no packet worker kick; initial
stack setup, routing and readiness publication retain their own signals.
Build with `RUSTOS_NETD_SOCKET_OPTIONS_ARENA=0` to compare the
provider path without changing the kernel ABI.

### Deferred INET backing

A newly admitted TCP or UDP socket has its normal typed provider identity
with a closed, bufferless smoltcp handle. Caller admission, operation
deadline, Job charge, descriptor publication and replay-safe final close
remain unchanged; the socket still counts against the existing limits. The
shape and ownership do not change when backing is attached. Logical TCP/UDP
creation (and local loopback) does not require an external DVM lease. Actual
wire RX/TX still requires the exact live lease at the packet broker;
cross-shard external frames retain their production generation through
handoff and are discarded if it is retired. Successful socket creation does
not imply outside reachability. ICMP retains its existing provider wait.

- UDP attaches its queues at bind (including connect/send autobind) under
  the owner lock, before publishing any route or UDP cursor ring. Before
  binding it is logically writable, and only the data path can materialize
  the queues. An explicit receive-buffer option is retained even when equal
  to the reported default; otherwise the existing physical default is used.
- TCP binds its address without assigning stream buffers. Active open and
  the initial listener take the configured buffers before starting smoltcp;
  listener refill, accept and migration of active streams retain their
  existing ownership and setup. Pre-activation option changes never create
  backing on their own.
- An unbacked UDP final close cannot owe a wire datagram. It need not flush
  other sockets' egress, while an attached UDP ring always uses the original
  retirement fence. Datagram final close removes the port directly (no
  TCP linger transfer), detaches the UDP backing under the shard guard,
  publishes readiness and route changes, then recycles or drops that backing
  outside the directory, port and shard locks. Reuse requires default
  capacities, a closed endpoint, empty queues and cleared hop limit.
  Start the optional UDP stock worker before serving binds, not beneath
  the ownership locks. Refill at half stock or on an urgent miss, not on
  the first checkout of every short-lived bind/close cycle.

Build with `RUSTOS_NETD_EAGER_INET_BACKING=1` for the eager reference. A
separate diagnostic image may set `RUSTOS_NETD_SOCKET_PHASE_PROFILE=1`;
per-64 admitted INET attempts are sampled, and requests that reach
publication emit provider/token/Job/install/publication intervals. Do not
mix traced measurements with untraced latency comparisons. The trace
(`services/netd/src/socket_trace.rs`) reports per-phase p50/p95/p99 every 256
creates plus any create over 1 ms, and bind/listen/close handler times.
Default-sized TCP sockets (1.5 MiB of zeroed rings) for `listen` backlog
spares and connect come from a background-refilled stock (`tcp_stock`); an
empty stock builds synchronously. The target is 16 sockets (24 MiB); the
return cap is 24 (36 MiB). A quiet shard snapshot sizes private scratch for
initial listen, never authorizes it. Materialize before the port/shard locks,
then recheck the live primary and options under those locks. Final close
remains asynchronous: only unused, reset default listeners return to stock,
after directory/port/shard unlock and readiness notification. TCP and UDP
refill wake on crossing below target or the first urgent miss. Readiness
batches keep up to two publications inline and spill in sorted token order;
there is no limit of two events, including on final close.

Ordinary socket creation charges the calling Job via the kernel-direct
NetPolicy broker before publication. The retained rootd accounting path
uses the full rootd accounting envelope by default. An optional
`RUSTOS_NETD_COMPACT_PROVIDER_RPC=1` build uses the compact rootd envelope
for standalone charge/release/cancel/receipt acknowledgments on matched
netd/rootd images. The canonical provider frame, exact sender, Job authority,
nonce and retry policy do not change. Rootd validates the same operation after
expanding the prefix. The client does not change wire forms after a
failed/possibly committed request. Keep this opt-in: the shorter envelope
improved the UDP socket median but regressed the p99 in a matched benchmark.

During INET creation, directory and shard state still become visible as one
transaction. The shard exit first captures readiness generations and drains
transport/retirement work in the original order. It delivers the captured
broker and worker notifications once, after the outer directory writer
releases, before the reply is made available. This holds on the error path
as well. The opt-in phase trace splits directory wait, shard wait, state
update, shard settlement, writer release, and notification time.

The entropy broker requires registered NetPolicy. After registration but
before releasing workers or serving requests, netd seeds ephemeral ports
and initializes all data stacks. No fixed seed substitutes for failure;
migration cannot fail stack setup after detaching a socket. If final CLOSE
finds a directory entry but no socket on the sampled shard, it cancels the
uncommitted replay reservation and returns EAGAIN, without refunding the
Job. Kernel maintenance retries the same operation after migration. An INET
close defers the captured readiness and work signals until the port and
directory locks are released. Dropping a nonfinal reference skips the worker
kick; final teardown still signals the owner and publishes the readiness edge.

Standalone provider accounting can coalesce supervision watch updates only
in rootd's bounded main pass that publishes again before waiting.
The synchronous Job transaction and its exact nonce/receipt reconciliation
do not change. Bootstrap and nested serving retain eager watch publication.
Build with `RUSTOS_ROOTD_EAGER_PROVIDER_WATCH=1` to compare the eager watch
on full-envelope provider calls.
