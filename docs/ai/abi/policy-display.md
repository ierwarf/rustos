# Network, process policy, display and scheduler contracts

[Contract index](../contracts-abi.md).

## Network Surface (`netd`)

Netd bootstrap does not invoke a NetPolicy-gated broker before it owns a live
endpoint. Rootd-authorized registration acquires the transport-publication
lease in sleepable context, then the registry mutation spinlock. Only after
revalidating the exact registrar, rootd epoch and empty publication slot does
it reset predecessor transport authority and publish the new endpoint. Packet
operations serialize on that lease, so no client can use a new owner with the
predecessor lease. Rejected registration leaves the active lease untouched;
the sleepable lease is never acquired under the registry spinlock. Every
packet/lease broker operation also captures the exact netd owner/publication
epoch and revalidates it after acquiring that same transport lock. A syscall
admitted by a predecessor before sleeping cannot grant, reset, revoke or
consume packets through the successor. The validation callback is bounded
registry observation, never a service call. This is mechanical
authority/lifetime coupling, not Ring0 network policy. Runtime
session grant/revoke remains inputd/netd policy and keeps its capability gate.

Routed Linux ops after bootstrap (for `AF_INET`, `AF_INET6`, and `AF_NETLINK` sockets; `AF_UNIX` and `socketpair(AF_UNIX, ...)` are kernel-local `UnixSocketHandle` objects — see [local-fd.md](local-fd.md)): `socket`, socket `dup`/`dup2`/`dup3`, socket `close`, socket `read`/`write`/`writev`, `bind`, `listen`, `accept`/`accept4`, `connect`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `getsockname`, `getpeername`, `setsockopt`, `getsockopt`, `shutdown`.

netd invokes gated `SYS_RUSTOS_NET_BROKER` with target pid. Net broker arg struct carries six 64-bit syscall arg slots. Kernel performs handle install and target user-memory validation/copy; `AF_INET`/`AF_INET6` TCP/UDP/ICMP and `AF_NETLINK` (`NETLINK_ROUTE`, `NETLINK_KOBJECT_UEVENT` including `SO_ATTACH_FILTER`) lifecycle, queues, and socket option policy belong to netd. `netd` rejects `AF_UNIX` and `socketpair`. Version-11 `NetdIpcRequest`/`Response` frames copy an exact 136/32-byte header plus only the actual bounded payload, rather than a fixed maximum-size buffer. Request offset 112 carries a mandatory nonzero absolute `CLOCK_MONOTONIC` deadline; the frames also carry `socket_token`, fd `status_flags`, and a bounded inline payload for this service-owned socket path.

### Shared-memory TCP stream ring

By default (`RUSTOS_NETD_STREAM_RING=0` disables it at build time), `netd` may
attach a sealed-`memfd` shared-memory stream ring (`STREAM_RING_REGION_BYTES`:
4 KiB `StreamRingHeader` + `512 KiB` RX ring + `512 KiB` TX ring across up to
`STREAM_RING_SLOTS = 16` slots) after an established TCP socket activates. TCP
and socket state remain in Ring 3 `netd`; the per-description slot is shared by
`dup`/`fork` aliases, pinned across Ring 0 copies, and fenced on synchronous
flagged/ancillary sends, `shutdown`, or close via `NET_BROKER_OP_STREAM_DETACH`.
For close or write shutdown, `netd` captures the remaining TX bytes after
PAUSE excludes the producer. Write shutdown closes TX admission but does not
retire RX or drop already-buffered bytes. It defers FIN until both the captured
tail and smoltcp's unacknowledged TX queue are empty (also in ring-disabled
builds): with smoltcp 0.13, a data-bearing FIN clipped by a scaled receive window
can otherwise deliver EOF before the last bytes. Close returns ring credit only
after RETIRE; if RETIRE fails, the captured bytes remain owned for retry without
committing a new shutdown. A prior shutdown's bytes precede any captured retry.

Only `NetPolicy` in the exact live `netd` publication (`epoch`) can map slots
(`NET_BROKER_OP_STREAM_SLOT_MAP` `0x8015`), attach/detach socket tokens
(`NET_BROKER_OP_STREAM_ATTACH` `0x8016`, `NET_BROKER_OP_STREAM_DETACH` `0x8017`),
or request Ring 0 waiter wakeups (`NET_BROKER_OP_STREAM_WAKE` `0x8018`). The
retired `NET_BROKER_OP_STREAM_TX_*` (`0x8012..0x8014`) opcodes are deleted. Ring 0
reads/writes direct-map pages of sealed memfds without holding the `NetdStreamTx`
spinlock across copies, heap work, or wakes, and retires stale slots on `netd`
restart/unpublication. `netd` owns all TX/RX checksum verification (using a
4-lane `u64`/`u32` SIMD accumulator) with asymmetric default TCP buffers
(`512 KiB` RX / `1024 KiB` TX).

**Local stream fusion.** When both ends of an established TCP connection are
this host's addresses, both are attached to stream slots, both stacks queue
nothing (no unsent, unacknowledged or unread byte), no loopback frame is in
flight and netd holds no TX suffix for either, netd fuses the two slots
(`NET_BROKER_OP_STREAM_FUSE` `0x801a`). Ring 0 then moves each end's TX ring
into the other end's RX ring itself: a writer whose TX ring is empty copies
straight into the peer RX ring; otherwise bytes enter the TX ring and are
pumped when the peer RX ring has room, including when the reader frees space.
netd neither drains a fused TX ring nor fills a fused RX ring, but keeps every
connection decision. Ring 0 refuses `DETACH` on a fused slot; netd unfuses
(`NET_BROKER_OP_STREAM_UNFUSE` `0x801b`) before any pause, retire, fence or
resume, and unfuse returns only once no Ring 0 transfer holds either end's
cursors (`libs/rustos-user-abi/src/stream_fuse.rs`, Loom/Shuttle
`p3-fuse-no-stranded-bytes`, `p3-fuse-unfuse-exclusion`). Leftover TX bytes
then take the stack path after the fused ones, and FIN/EOF/RST follow as for
an unfused ring. Because fused arrivals change no stack state, a fused
socket's readiness observation includes its Ring 0-moved cursors and every
readiness query re-observes it, so edge-triggered waiters see new bytes and
new space as new generations. Ring 0 tests empty-to-readable and full-to-writable
edges at transfer commit, not against the cursor snapshots from before the copy.

**RX IPC handoff (v11).** Compat opts in for supported `recvfrom` / `recvmsg`
that missed the fast path. If netd already attached the RX ring or attaches an
empty one during that request, it can return a successful, byte-free handoff
instead of parking a worker on the now-bypassed smoltcp queue. Compat validates
the negotiated flag and the empty reply, pins only the original socket token
for the ring attempt, and retries the original IPC at most once without the
handoff flag if detached or reset. The wire layout and relative ordering of
bytes are unchanged.

### Shared-memory UDP receive ring

Netd may attach a distinct sealed memfd after binding an INET UDP description.
The bounded arena has 32 slots. Each slot is a header page, 256 × 2048-byte RX
cells and 64 × 2048-byte TX cells (`udp_rx_ring::REGION_BYTES`, about 644 KiB per
attached socket) (`NET_BROKER_OP_UDP_RX_MAP`, `ATTACH`, `CONTROL`:
`0x801c..0x801e`). An unavailable slot leaves that socket on IPC. Each RX cell
carries a bounded length, encoded IPv4/IPv6 source address, and payload; the
cursors count records, so an empty datagram advances exactly one cell.

Datagram TX ring (2026-12-16). The `TxHeader` sits at `TX_HEADER_OFFSET` in the
header page: Ring 0 publishes `head` after writing a TX cell (`TX_META_BYTES`
metadata plus payload), netd releases `tail` after consuming it. `work_armed`
(netd armed on empty, Ring 0 takes and notifies the shard endpoint) and
`wait_armed` (Ring 0 armed on full, netd takes and wakes credit waiters) carry the
two wake directions. `TX_FLAG_POLICY`/`TX_FLAG_RETIRED` force the IPC path;
`UDP_TX_PAUSE`/`UDP_TX_RESUME` via `CONTROL` stop and restart the ring around
netd-side state changes. A full ring blocks a blocking sender (or the
`SO_SNDTIMEO` deadline falls back to IPC) and is `EAGAIN` for a nonblocking one.

Loopback fast path. `NET_BROKER_OP_UDP_LOCAL_ROUTE` (`0x8021`, `UdpLocalRouteWire`,
40 bytes) gives Ring 0 a socket's local/peer address and `UDP_LOCAL_FLAG_*`;
`UDP_RX_LOCAL_ON`/`OFF` admit a receiver. With an empty TX ring (keeps FIFO), a
loopback datagram whose receiver is an attached, admitted slot with RX space is
copied straight into that receiver's RX ring without netd. Otherwise it goes
through the TX ring and netd, which drops it when the receiver's RX ring is full
(as Linux does once `SO_RCVBUF` is exhausted). On one vCPU a 2000-datagram
`netprobe` burst loses a few percent this way; that is the receiver not running
between sends, not a lost wake.

Netd filters sources before publication. The kernel is the sole authority for
the consumer cursor, pins the socket and backing, copies unlocked, and releases
one cell only after a successful non-peek copy. `recvfrom`, `recvmsg`, and
read-only `poll` can bypass IPC for attached sockets; `recvmmsg` uses the same
receive path for each entry. Blocking receives on an empty ring retain netd's
existing deadlines. A ready receive supports short buffers and `MSG_TRUNC`
without fragmenting the record, and `MSG_PEEK` leaves the cell published.

When `IP_RECVERR` or `IPV6_RECVERR` is active, normal reads and polls go through
netd so pending ICMP errors retain precedence. They read the same FIFO via
FREEZE/THAW, never a second independent queue. A connected-peer change filters
queued cells under that exclusion. Close retires the token before reuse;
publication-epoch replacement leaves old copies pinned but unable to release
any successor's credits. Full rings stop staging without dequeuing more from
smoltcp; the owner refills after the consumer makes space. Atomic head/tail
publication and the refill credit arm use the same checked handoff rules as TCP.
Read-only `poll` arms against netd's readiness generation. Netd includes the
published UDP head in its observation even when another reader already drained
that batch, so it owes a wake without an extra per-datagram wake syscall.
`RUSTOS_NETD_UDP_RING=0` disables the path at build time on both sides.

`AF_UNIX` stream, seqpacket, and datagram sockets (including `SCM_RIGHTS`
and pathname bindings) live in Ring0 and bill their owning Job; see
[local-fd.md](local-fd.md). On vfsd paths, the namespace owner still decides
traversal and permissions, using one `MKNOD` for bind or one
`UNIX_SOCKET_LOOKUP` for connect/addressed sends. See the
[pathname socket contract](vfs-storage.md#chrome-compatibility-surfaces-tmpfs-procfs-locks-sockets).

The producer fixes that transaction end before payload preparation and reuses
it for every foreground retry. The kernel reply wait floors the same monotonic
nanosecond value into its RTC tick domain and takes the earlier of the wire end
and its already-admitted service-class end. Netd then tightens the request once
at admission to 16 ms for readiness, 100 ms for DVM session control, a 5 s
state-mutation lease for SOCKET/SOCKETPAIR/ACCEPT, and for deferred
reference CLOSE/ACK/ACK_BATCH the lesser of that 5 s ceiling and the
remainder of the 100 ms maintenance turn (`netd_refs::MAINTENANCE_TURN_MS`;
compat issues no foreground DUP),
or 30 s for bulk work. Queueing, worker dequeue, provider polling, and
retry may consume the stamped remainder but cannot mint another class budget.
An expired detached poll makes one terminal `ETIMEDOUT` reply attempt and
releases its slot; a reply consumed after the caller deadline is discarded,
including transferred descriptors, instead of reviving the completed call.

Normal descriptor DUP/fork/SCM_RIGHTS and epoll pins now share one locally
counted provider reference. Before initial reply binding, the broker reserves
one of 16384 fixed socket-custody slots; failure leaves the unpublished socket
owned by netd. Final release marks that slot for deferred CLOSE, then exact
ACK, without a second allocation or queue admission. A single kernel executor
spends one 100 ms absolute end on **one** epoch-bound `REF_MAINTENANCE`
RPC per turn. Up to 24 ACKs for previous turns precede up to eight new or
retried CLOSEs, never for the same token or operation. A successful CLOSE
moves its existing slot to the ACK lane for a subsequent turn. No IPC runs
under the registry lock. Uncertain attempts retain the same operation identity, rotate
behind other ready work, and back off from 8 ms to 1024 ms. ACKs have their own
lane, so one failed close cannot prevent reclaiming completed mutations.
The endpoint is captured under its publication epoch before IPC; replacement
netd instances never receive old close tokens. This transport bookkeeping
does not move socket/network policy out of netd.

Since v10, netd admits kernel maintenance only as kernel-attested `(pid=0,
tid=exact_live_kernel_task_id)` and only for CLOSE/ACK/ACK_BATCH or v12's
kernel-only REF_MAINTENANCE. Ordinary,
register and handle-bearing queued receive paths use the same exact task
identity. Missing, stale and incomplete identities stay `(0,0)` and are
rejected. The replay key includes the authenticated PID namespace together
with the operation pair, preventing user requests from colliding with or
acknowledging kernel cleanup. Kernel maintenance retains normal scheduling
context donation; it has no IPC admission bypass.

This deliberately combines three established microkernel properties without
copying their ABI: L4Re exposes absolute IPC timeouts and warns that a finite
receive timeout can leave a server holding a temporary reply capability;
seL4 MCS uses explicit one-shot reply objects to track reply authority and
scheduling-context donation; QNX ties synchronous send/receive/reply state to
priority inheritance. RustOS therefore keeps reply authority explicit and
one-shot, keeps scheduling donation bounded by that reply, and additionally
propagates one end instant through ring3 queues where a kernel-only relative
timeout cannot bound service-side resource ownership. See the official
[L4Re IPC documentation](https://l4re.org/doc/l4re_concepts_ipc.html),
[seL4 MCS documentation](https://docs.sel4.systems/Tutorials/mcs), and
[QNX message-passing documentation](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/ipc.html).

On multi-CPU boots `netd` shards the INET stack (`sharding`) across `Shard 0`
(Control/DVM ingress & TX/listeners/ARP/ND/ICMP/`AF_NETLINK`) and `1..N` data
shards (`N = clamp(cpu_count, 1, 8)`, collapsing to `Shard 0` when single-CPU),
with `request_worker_count(N)` IPC receivers (`1` on 1-shard, `clamp(N, 2, 4)`
on multi-shard), a global lock-ordered `SocketDirectory -> PortRegistry ->
FlowRouteTable -> at most one ShardState`, shared global `SlotPool`s for the
`16` stream and `32` UDP-RX ring slots, and dedicated per-shard stream/UDP-RX
wake endpoints (`NET_RECV_WAIT_STREAM_TX_ONLY`). On 1-CPU boots one receiver is
also the `Shard 0` stack owner, so a request and its packet work never cross a
thread. Accepted TCP loopback connections migrate onto the same canonical
4-tuple shard as the client so `fuse_local_streams` stays intra-shard. Blocking
INET send/recv/`recvmsg`/`sendmsg` and INET `POLL_SOCKET` waits are first
attempted once on the receiving worker; a request that can complete now (a
datagram fits, data or readiness is present) replies inline exactly like its
nonblocking twin. Only `EAGAIN` (or an empty poll mask) hands the request and its
reply capability to a separate fixed eight-worker pool, which samples the state
epoch and attempts again before it waits, so a change racing the hand-off is not
lost (Loom/Shuttle `p3-blocking-inline-handoff`). CONNECT always goes to the
pool: a second `connect` is not idempotent. Workers release the shard state lock
between event-driven retries; there is no thread-per-request fallback.

A request owes the stack owner a turn only when it can produce packets. UDP
and ICMP queries and receives only move a datagram (or an ICMP error) out of
the stack's queue and advertise no window, so they publish readiness but no
stack work; UDP sends, TCP window-opening receives, listeners and lazy stack
installation still do. A turn that leaves frames in the loopback queue (stream
egress or a reopened window's update after the stack pass) owes another turn
immediately instead of waiting for the idle backstop. Loopback TCP/UDP frames
skip checksum computation; ICMP frames keep it because ping sockets return
the header. Every `socket` and `accept` request travels with its
reply capability to a dedicated two-worker lifecycle pool (16 pending,
including executing work) for active/unavailable INET/NETLINK
providers: rootd CHARGE can block independently of packet-provider readiness.
The same pool owns the authenticated DVM-provider wait; bulk receives cannot
consume its workers. Full/unavailable admission returns `EAGAIN` before charge;
expired queued work replies once without entering the provider. Lifecycle work
is dispatched once, never retried as a new socket on `EAGAIN`. Netd
sources are split by responsibility (`service_loop`, `dispatch`, `blocking`,
`local_poll`, `ref_replay`, `socket_lifecycle`, `inet_tcp`,
`inet_stack`, `netlink`, `poll`, `socket_info`, `packet_provider`, `readiness`); shared
state types live in `main.rs`.

Every pending-request pool (blocking INET, lifecycle, deferred local poll) also
keeps a per-process ledger (`ClientSlots`, keyed by the request's `pid`): one
process may hold at most half the pool's slots, queued or executing, so a single
client cannot turn the whole pool into `EAGAIN` for everyone else. The share is
taken before the pool slot and released with it. This bounds admission, not
worker time; a worker held by a slow request is still freed only by that
request's own absolute deadline.

Socket funding and publication have distinct owners. Before the first rootd
CHARGE IPC, netd reserves one of 4096 accounting-custody slots, including its
eventual refund capacity. Exact CHARGE success is required before preparing any
public descriptor. No accounting or network-state lock crosses rootd IPC.
A lost/denied/malformed charge reply marks the reserved token for jobless
CANCEL using its original nonce, rather than generating another charge identity.
Known funding is released using the exact RELEASE frame. Close and failed
publication only mark custody locally; one separate refund worker retries
settlement and receipt ACKs without occupying RPC/lifecycle workers. Failed
refunds rotate without surrendering their slot; permanent rootd failure fills
the bounded book and denies new charges, never silently loses a refund.
Failed accept marks its charge for refund **before** requeueing; another accept
cannot fund that token (or change its client) until settlement removes custody.
Unfunded internal queued sockets retire without rootd IPC. A failed in-flight
accept whose listener has closed releases its queued ancillary tickets through
a bounded, deferred-drop NetPolicy broker, not an error reply that may never be
taken. Local broker failure terminates the incarnation instead of losing custody.
Netd keeps this custody in memory for its incarnation; after an authenticated kernel EXIT,
rootd's existing provider-owner retirement drains that incarnation's kernel
Job sessions. It never treats an RPC timeout as provider-death evidence.

All successful SOCKET/SOCKETPAIR/ACCEPT results now use version-2, 96-byte
`NetBrokerPrepareSocketPublication` records. The operation, initial token(s),
and accept channel are validated and bound to the exact live reply. The broker
never installs a target-process fd. Before binding succeeds netd owns discard;
a bind failure reclaims every invisible transfer and netd retires/refunds its
initial reference(s). After binding succeeds, reply cancellation/rejection,
caller exit, malformed decode, copyout failure, or expired publication hands
those references to kernel deferred transfer-drop CLOSE. A timely kernel reply
take validates tokens/flags/channel sides, reserves invisible fd slots, copies
socketpair/accept outputs, rechecks the same end, and atomically commits the
whole batch. Thus a delayed CHARGE or abandoned reply cannot leave an unseen fd
or an ownerless charge. Successful accept binding ends listener custody even
if the caller subsequently abandons; it must not requeue that transferred ref.
These cancellation tests are deterministic native witnesses, not live rootd
transport-fault or service-crash injection.

Deferred AF_UNIX poll waiters are serviced by serialized passes: a worker that
commits a state change and finds a pass running records a rerun request that
the running pass honours, so no commit can be missed by an in-flight pass that
already took the waiter queue. Table-wide ceilings (8192 AF_UNIX, 1024 INET
sockets, `ENFILE`) bound identity storage in addition to per-Job billing.
One shared 64 MiB AF_UNIX budget bounds outstanding payload plus aligned
ancillary bytes across all sockets, including queued/in-flight accepts.
Plain sends may take the available prefix; ancillary sends are all-or-nothing.
Receive (including discarded control) and recursive listener/final close release
exact queue custody under the state mutex. Read shutdown retains unread queues
and their budget until consumption/retirement. Exhaustion returns `EAGAIN` and
removes POLLOUT; entering/leaving exhaustion re-observes every Unix sender and
publishes changed generations, so unrelated consumers can wake blocked senders.
Dup/close replay results remain until an exact ACK or provider-incarnation
retirement. Age alone cannot prove that an uncertain mutation will not be
retried. Of the bounded 4096 replay entries, 64 are reserved from user
admission so a user backlog cannot consume all kernel-release capacity. A
32-byte `NetdRefAckWire` carries the operation pair, token and original op;
ACK_BATCH validates its entire bounded envelope before applying entries and
returns an independent status for each. REF_MAINTENANCE uses the same
32-byte keys (`arg0` total, `arg1` ACK prefix), all CLOSE, with a single
nonzero epoch. Validate the whole frame before retiring the first ACK.
Reserve each CLOSE against the same replay log under the original deadline;
drop the log before socket or Job work. Committed absence (`EBADF`) counts
as a confirmed CLOSE, never as an ACK. Cancel uncommitted reservations and
report `EAGAIN`. An unknown exact ACK is idempotent;
an incomplete or mismatching entry cannot prevent its valid neighbors from
retiring. A kernel-rejected reply (`EINVAL` from a
length-checked response) means the caller abandoned the call; it is counted
separately from real reply faults and the operation's effect is not rolled back.
The full INET readiness sweep is requested when a poll turn changed socket
state or captured an ICMP error, and otherwise at most every 20 ms to find
timer-only smoltcp transitions, instead of after every poll turn. Readiness
queries not satisfied by shared rings use batched per-socket generations and
recheck around the bounded wait token. The single request receiver also owns
INET stack turns. It parks at one bounded receive point for IPC, doorbells,
local work notifications, and the next protocol or deferred-poll deadline,
without holding the network state lock. Only classified polling-only
hardware uses the 10 ms RX cadence; doorbell mode retains a separate idle
receive backstop. A stack turn has a bounded packet budget. Every shared-stack
poll and cross-socket datagram/error staging participates in one tracked
network-state transaction. Socket-table mutations retain dirty identities.
Draining a TCP receive queue or filling its send queue also dirties that
socket, even when no packet was processed, so the next readable or writable
edge advances the generation. Shared INET advancement examines the resident INET set, as
smoltcp itself does; the packet budget is not a socket-count-independent CPU
bound. Changed readiness and its per-socket generation are recorded under the
same mutex, including error returns and final close. Poll replies flush those
records before reading their generation. Broker signals occur only after
unlock; strictly-newer generation matching tolerates out-of-order signals
from concurrent publishers. This lets new external packets wake an already
sleeping generic wait without moving network policy into ring0. A healthy
attached TCP ring can satisfy a complete, positive, ordinary level-triggered
`epoll` data mask directly. Empty or partial readiness, exceptional events,
edge/one-shot accounting, and sockets without a live ring stay with netd. The
byte ring cannot infer the TCP hangup state from the two half-close flags.
If netd's fallback sees an empty RX ring after userspace consumed the last
byte, it records that observation before returning the generation, so the
next byte produces a new wait-set event. `POLL_BATCH` evaluates the whole
batch under one state lock, refreshes the interface view at most once (when
there is a route subscriber), then settles all dirty readiness once before
serializing the result generations. The kernel peer can consume ring data or
TX credits during that evaluation, but only the locked producer can renew
those levels. Each result still has its own events and errno. A pure TCP or
unicast netlink snapshot does not post a stack-work notification on guard
release. Listener replenishment, datagram staging, route refresh and lazy
stack installation retain it; readiness-generation and armed stream wakes
are independent of that notification.

Final INET and netlink retirement leaves the previous readiness observation
intact until the state guard records the live-to-absent transition. That
publisher removes the observation/live generation and emits the final wake
exactly once; pre-clearing the observation would suppress close notification.
Full netlink sweeps walk the live table directly and separately visit retired
dirty tokens. Deferred local poll passes retain their deque allocation and
FIFO reattachment order. They leave the oldest detached deadline visible
until reattachment, including when a blocking executor owns the pass. Idle
receivers skip both the pass latch and the queue lock when reservations are
zero. Each enroller installs its reply and then uses an AcqRel zero-delta RMW
on the readiness revision: either the revision recheck observes the commit
or the commit's next pass sees a nonzero reservation. Detached replies
continue to hold reservations until terminal settlement. Loopback reception
moves the already-owned packet buffer into the smoltcp RxToken; external
transport receives continue to borrow their bounded initialized scratch.

The generic wait-set gives ordinary Linux applications a bounded aggregate wait
over Ring0-owned `EpollHandle` interests (backed by local-fd readiness tokens
plus netd/inputd/sessiond/vfsd readiness generations, exact provider epochs,
and monotonic deadlines). It deliberately leaves INET/NETLINK socket data and
namespace/options policy in netd and does not add a WayClick-specific route.
Wayland-server's existing backend epoll fd aggregates the changing client set;
uiserver duplicates that open description into a demoted readiness worker,
merges its single-capacity wake with the input reader's wake, and rearms only
after main-loop dispatch. A client commit can therefore wake the main loop
before its runtime deadline. Runtime/QEMU evidence remains a release gate;
source/model completion alone does not satisfy the 55 FPS gate.

### TCP connect and pending errors

An in-progress nonblocking TCP connect returns `EINPROGRESS`; a repeat while
it is still pending returns `EALREADY`. The first repeat that collects a
completed connect returns its result; a subsequent connect on an established
socket returns `EISCONN`. `SO_ERROR` can collect the pending connect outcome;
with no connect outcome pending it consumes an established TCP reset once,
and the corresponding `POLLERR` clears. Network-transport KVM smoke is not an
end-to-end test of these TCP edge cases; they have focused host regressions.

### IPv4 datagrams and external echo proof

- `netd` owns IPv4 TCP, UDP (`SOCK_DGRAM`, protocol 0/17), and unprivileged
  ICMP echo (`SOCK_DGRAM`, protocol 1). Raw sockets are not admitted. Kernel
  publication accepts only this closed type/protocol envelope and binds the
  initial provider reference to the exact timely reply; it does not parse DNS
  or generate IP/UDP/ICMP packets. Stack randomness, like socket capabilities,
  is seeded from the admitted entropy broker without a deterministic fallback.
- Netd v12 retains the 136/32-byte fixed request/response headers and the v7
  absolute-deadline discipline. Datagram `sendto`/`recvfrom` and
  `sendmsg`/`recvmsg` use a 16-byte envelope: four native-endian u32 fields
  (data length, control length, output flags, address length), followed by data,
  control and an optional copied 16-byte IPv4 sockaddr. Ancillary datagram
  sends are explicitly unsupported. No service dereferences a caller pointer.
- A syscall snapshots socket token, kind and flags together and retains that
  identity through payload preparation and copyout, rather than reclassifying
  a reusable numeric fd after IPC. Datagram `writev` sends one enveloped,
  atomic message, including an empty nonzero-iov message; stream `writev` may
  return a bounded prefix. `read(fd, ..., 0)` does not dequeue, whereas a
  zero-capacity `recvfrom` consumes one datagram. `MSG_PEEK`, `MSG_TRUNC`, and
  source-address truncation preserve Linux message semantics.
- UDP autobinds an ephemeral port; connected receives accept only that peer.
  Explicit UDP ports below 1024 are denied until an authoritative binding
  capability is supplied; kernel bootstrap UID stamps cannot substitute for
  syscalld-owned Linux credentials. Echo sockets allocate
  a unique local identifier, rewrite the checksum and identifier, and permit
  only Echo Request transmission and Echo Reply delivery. Foreign peer/type
  traffic is filtered before readiness publication. One bounded staged receive
  packet per socket supports non-consuming peek for UDP and ICMP.
- UDP `SOL_IP/IP_RECVERR` enables a bounded error queue, including when set
  before autobind. Ring3 Ethernet ingress validates destination MAC/IP, complete
  outer IPv4/ICMP lengths and checksums, then preserves original ICMP error
  bytes. Quoted local/peer endpoints and original fragmentation bits are
  checked before destination-unreachable/time-exceeded errors enter a socket's
  queue. Minimum quotations (original IP header plus eight UDP bytes) are
  admitted without demanding unquoted payload; original next-hop MTU is kept.
  The smoltcp ICMP socket re-emits/lossily reconstructs quotations and is not
  used for this error path. No application raw socket is exposed. `SO_ERROR`, normal I/O error delivery, `POLLERR`, and
  nonblocking `recvmsg(MSG_ERRQUEUE)` expose actual errors; the latter carries
  `sock_extended_err` plus offender address and quoted UDP payload. Kernel
  copyout admits only this typed, bounded control record, never SCM_RIGHTS.
  This is required by glibc 2.39's resolver, which aborts before sending DNS if
  `__res_enable_icmp` fails; returning fake setsockopt success is forbidden.
- This first deployment is IPv4 unicast on the existing QEMU-usernet route.
  IPv6, IP fragmentation, multicast, UDP reuse binding and full PMTU policy
  are not claimed. Fixed INET buffer resizing and enabling reuse explicitly
  fail rather than reporting an effect that did not occur. Payloads above the supported frame budget fail
  explicitly; they are not split into independent datagrams.
- `assets/image/etc/resolv.conf` configures libc's resolver for the current
  QEMU DNS gateway, `10.0.2.3`; DNS policy remains userspace. Other deployments
  must supply their own resolver/network configuration.
- `--exercise-network` remains an offline gateway plus consumed-ring proof.
  Opt-in `--exercise-google-ping` additionally requires guest libc resolution
  of `google.com` and a real Echo Reply matching address, assigned identifier,
  sequence, random payload and checksum. Host ping, TCP success, gateway-only
  traffic and unmatched replies cannot satisfy this gate. The private KVM
  contract's optional `google_ping` boolean requires `network_exercise=1`.

## Process Policy Surface (`procd`)

procd owns the policy IPC for Linux `execve`, `fork`/`clone`, and `wait4`. Ordinary Linux signal disposition, masks, alternate stack, and selection use kernel state; the Procd wire operations remain for compatibility. Procd applies fork and exec policy transfers on the request path, not through its retirement drain. A transient drain failure retains those records; explicit overflow still uses the established reset until exact retirement reconciliation is available. Procd IPC ABI v5 carries a caller-owned absolute deadline and retains v4's removal of the copied cwd payload from exec requests: the raw path and `AT_FDCWD` basis continue through loaderd to vfsd, which resolves them against the target PID's namespace. It retains v3's distinct default-stop disposition and exact coalesced SIGCHLD cause snapshot; ring0 rejects a stop signal mapped to termination, a non-stop signal mapped to stop, and every stale or out-of-mask cause selection.

`wait4` routes through procd for ownership validation; kernel still performs narrow process-table wait + status/rusage copyout. Pending blocking waits arm/register/recheck/commit a child rendezvous instead of polling. A consumed exit is logically unavailable even while physical reclamation is pinned; competing waiters are woken after consumption. `wait4` does not claim runtime cleanup tickets or run a global reclaim pass. Terminal publication kicks the dedicated kernel service-cleanup task after the exact row is claimable, and the exact cleanup ACK wakes pure housekeeping for physical reuse. Both workers recheck the kick after arming sleep; the maintenance timeout remains a fallback. `WNOHANG` returns zero only for a matching pending child, never for `ECHILD`. A status consumed by the parking recheck takes precedence over pending-signal `EINTR`; only an unsettled wait is interruptible. `WUNTRACED` consumes one exact `(signal << 8) | 0x7f` child stop state and `WCONTINUED` consumes `0xffff`; without the matching option the state remains pending. A default stop gates every Linux task in the process while preserving its ready/block state. SIGCONT resumes all of them before its own disposition or mask is considered, and SIGKILL also removes the stop gate before termination delivery. Transient membership/job-control contention returns `EAGAIN` before signal publication; a refused Current stop preserves its pending cause for retry rather than acknowledging an uncommitted stop. Stop, continue, and exit queue process-directed SIGCHLD with exact coalesced cause bits. A receiving thread transfers those causes to a live sibling before retirement. Procd applies `SA_NOCLDSTOP` only when no exit cause coalesced, while ring0 revalidates and removes only the selected snapshot so a cause queued during the policy round trip remains pending.

The `ps-kick-cleanup-*` Loom/Shuttle witnesses use the production `KickSlot` and pin the two late call edges, while modeling the retired-task row and scheduler arm/wake/commit. Removing either late edge permits progress only via the fallback timer in the model. This is not a joint hardware-scheduling or wall-time proof; native retirement tests exercise exact row publication/claim/ACK independently.

This wake contract is specific to cleanup. Thread creation publishes and wakes its creator, but the creator's 1 ms receipt wait still has a pre-arm window; its receipt poll takes a lock and must not be used as HAL's post-arm abort predicate. An exact lockless completion edge is a separate follow-up. Capacity-pressure retry remains bounded backoff, not an event wait.

### procd work classes and admission (R1-R9)

While procd waits on the kernel process broker or loaderd it still accepts its own short requests.
- **SHORT** (`rt_sigaction`, `rt_sigprocmask`, `sigaltstack`, `tgkill`, `select_signal`, `wait4` validation, commercial descriptors) is bounded and local. It normally runs on the single resident receive thread and is answered by it (fused reply+receive). The same request can be parked behind fork inheritance and answered by the fork owner, so compat uses `ReplyAuthority::Detachable` even for SHORT operations; they are not receive-thread rendezvous calls.
- **SLOW** (`fork`, `execve`, `execveat`; `rustos_user_abi::syscall::procd_op_is_slow`) can wait on the kernel broker or loaderd for seconds. Compat sends it `ReplyAuthority::Detachable` (queued transport). The receiver validates identity and shape, then moves `(request, reply capability, absolute deadline)` into the bounded SLOW queue (`SLOW_QUEUE_DEPTH` = 4 waiting jobs, a `ClassLimit` permit each) and returns to receive; it never executes a SLOW request and never replies to a queued one. At most `SLOW_EXECUTORS` = 4 transient executor threads (static 256 KiB stacks, zero resident, retired when the queue is empty) run jobs and each replies exactly once with `ipc::reply_detached`. A cancelled/expired capability is a typed `CallerGone` (counted, response dropped), never an error. A job whose budget ended while queued is dropped before any side effect (`PROCD_NOT_ACCEPTED_QUEUE_EXPIRED`).
- **Refusal**: a SLOW request that finds the queue full, and any request whose parent is mid-fork (child's signal inheritance not applied yet), is answered at once with `ProcdIpcResponse::status = PROCD_STATUS_NOT_ACCEPTED` (outside the errno range; reason in `action`: `SLOW_CLASS_FULL`, `INHERIT_PENDING`, `QUEUE_EXPIRED`; fork-completion epoch in `result`). This is `OperationPhase::NotAccepted`: no side effect, safe to resend. No receiver is ever parked on a precondition.
- **Caller**: `call_procd` (`ipc_helpers/procd_call.rs`) fixes one `AbsoluteDeadline` (`IPC_BOOT_CONTROL_HARD_LIMIT_MS`) at the first attempt, spends only the remaining time per attempt (`ProcdIpcRequest::budget_ms` carries it to procd, which bounds the loaderd exec deadline by it), and retries a refusal (yield twice, then 1/2/4/8 ms backoff clamped to the remaining budget; immediate when the fork epoch advanced). Only when the deadline ends does it fail closed with `EAGAIN`, so a refusal is never an application-visible errno and a real `EAGAIN` from the broker stays distinct.
- **Counters** (no per-request logging): the commercial `SIGNAL_POLICY` reply carries descriptors `slow-refused` (refused, max concurrent slow), `inherit-pending` (count, expired in queue) and `reply-gone` (caller gone, reply refused; non-zero refused means a call was not detachable).
- **Fork receipt**: `PROCD_OP_FORK.arg5` is an opaque, one-shot call cookie. The fork-only broker ABI (v6) receives the exact plan plus the detached job reply handle. It stages a suspended child, never a runnable one. `procd` completes signal inheritance before replying and forgets that policy on an undeliverable success. The caller consumes a matching success to activate, or withdraws its transaction and the prepared child. See the [fork contract](../fork-cow-contract.md). An **exec** reply cancelled after image replacement can still be `Unknown`; fork settlement does not roll back exec.

Kernel keeps only: user-copy, address-space replacement, scheduler mutation, pending-signal wakeup, Linux x86_64 `rt_sigframe`/`rt_sigreturn`.

Pure signal selection and alternate-stack queries do not create policy-cache
entries. When thread policy is absent, selection uses the current kernel-stamped
mask in the request. Exec preserves an existing cached mask while clearing
alternate-stack state; with no cached thread state it leaves the cache absent,
so a fabricated zero mask cannot shadow the mask that the kernel preserved.

- **Service process lifecycle:** runtimed's reap probe uses process-directed
  `kill(pid, 0)`, not leader-thread-directed `tgkill(pid, pid, 0)`.
  A retired leader with live sibling threads must not make an application
  look exited or refund its Job/session early. Failed-launch cleanup in
  runtimed and initd uses process-directed `kill(pid, SIGKILL)` with an
  explicit positive-PID guard, so sibling threads cannot survive cleanup.

## Syscalld Residual Surface

- Direct Linux memory management (`mmap`/`mprotect`/`munmap`/`brk`/`mremap`/`madvise`/`mincore` in `mm_direct_ops.rs`), VMA tracking, POSIX signals/masks/`rlimit`/`umask`/UID/GID/PGID/SID/priority/affinity, and `memfd_create` fast paths execute directly against per-process Ring-0 `kernel/ps` and `kernel/mm` state without per-syscall `syscalld` IPC round-trips, while preserving kernel `ProcessSecurityContext` boundaries (`set*id` does not elevate kernel process credentials) and Job memory accounting.
- `sched_yield` (`request_yield_reschedule` -> `yield_work_pending`) checks `yield_fair_competitor_ready` against `published_candidate_admission` so budget-refused or excluded queued tasks do not force an empty scheduler dispatch trip before resuming the caller.
- A cached MM policy lease takes the value while retaining its PID B-tree
  slot. The empty occupied slot denotes an outstanding lease and returns
  EAGAIN to a second acquisition; lease drop restores the value even on an
  error return. First-time layout query failures leave no placeholder.
  This remains a single-receive-owner design, not concurrent MM admission.
  Fully covered VMA protection updates change values in place; boundary
  splits, address-key changes, fork copies and exec invalidation retain their
  existing ownership rules.
- Per-process credentials + 10-resource `prlimit64` policy DB (`RLIMIT_STACK`, `RLIMIT_NOFILE`, `RLIMIT_AS`, `RLIMIT_DATA`, `RLIMIT_CORE`, `RLIMIT_NPROC`, `RLIMIT_MEMLOCK`, `RLIMIT_FSIZE`, `RLIMIT_CPU`, `RLIMIT_LOCKS`): source of truth for Linux-visible `get*id`, `set*id` (including `setres[ug]id` / `setre[ug]id`), `prlimit64`. Kernel process credentials = gated bootstrap/security primitive; **must not** be mutated by Linux `set*id`.
- Linux `nanosleep`, `clock_gettime`, and `clock_nanosleep` use local
  fixed-envelope validation in compat's timer substrate, not syscalld policy
  IPC or per-process cached grants. Clock IDs, timespec bounds, and
  `TIMER_ABSTIME` are validated before sleep/clock work. Syscalld operations
  51–53 are retired; this hot path must not acquire shared process state or
  synchronously call a policy service (see `core.md`). `ppoll` likewise
  validates its relative timespec locally before composing the wait.
- Linux `sched_getaffinity` and `sched_setaffinity` are versioned two-owner
  operations. Ring0 resolves the target TID inside the authenticated caller
  process, snapshots its effective task mask and the exact dense commercial
  `Online` mask, and stamps `(online bitmap, popcount, observation_version,
  target_process_id, effective_task_mask)` into the syscalld request. Syscalld
  admits the ABI shape and exact target owner; ring0 re-resolves and commits
  after the policy reply. `sched_getaffinity` returns exactly eight kernel mask
  bytes, while `sched_setaffinity` follows Linux semantics by intersecting the
  requested mask with Online and rejecting only an empty result. A short
  `cpusetsize`, forged owner, empty effective mask, stale version, count
  mismatch, or task mask outside Online fails closed. Returning the whole
  Online mask for a pinned thread or fabricating CPU zero is forbidden.
  After the Online intersection, ring0 refuses (`EINVAL`) rather than
  intersects a mask with a CPU outside the target's process mask or, for a
  task with a budgeted scheduling context, outside that context's `cpu_mask`:
  the scheduler cannot fund the task on such a CPU, so admitting it would
  leave the task runnable where it never runs. rootd's current manifests use
  an all-CPU `cpu_mask`, so this refusal is not reachable with them.
- Linux futex WAIT and WAIT_BITSET accept validated relative/absolute timeout
  timespecs and block on the RTC waiter substrate; timeout-bearing futex calls
  must not return `ENOSYS` or spin in libc retry loops. Any waiter table read by
  an IRQ handler must be mutated from process context with interrupts excluded
  while its spin lock is held.
- Linux `set_robust_list` accepts only the native 24-byte robust-list head and
  stores it in the exact thread state that retirement snapshots. Ordinary,
  fault, forced, and exec-sibling retirement all run the same bounded cleanup:
  signed futex offsets and user ranges are checked, at most 2048 entries plus
  `list_op_pending` are examined, PI-tagged entries remain explicitly
  unsupported, a word changes only while its TID bits still name the retiring
  thread, `FUTEX_WAITERS` is preserved, `FUTEX_OWNER_DIED` is installed, and
  one matching waiter is woken. The live implementation retains the exact
  process mapping and uses address-space-aware acquire-load plus bounded
  AcqRel atomic user-u32 compare-exchange; a BSP read/modify/write sequence is
  forbidden.
- `exit_group` and default fatal-signal termination retire every thread in the
  target process only after publishing the process-exiting state. New thread
  attachment and process-scoped authority admission must reject that state;
  teardown may then retire siblings and complete the exact deferred runtime
  cleanup without a publication window. It must fail every thread-owned IPC
  wait and endpoint before the current thread halts. Never revoke process
  service endpoints while sibling threads remain runnable. A targeted
  task termination marks the process exiting only when that task is its last
  live thread; non-final thread termination must preserve process authority.
- Uiserver opens input nonblocking and waits in the persistent epoll set;
  only a ready description is read, without a fallback STATS query. The source
  contract is [Input Surface](input-console-device.md#input-surface-inputd).
- `SYS_RUSTOS_SCHED_DEMOTE_SELF` is a narrow scheduler substrate for an
  already-running user thread to irreversibly surrender its inherited base
  System class and cap its permanent fair weight at `NICE_0_LOAD`. It takes no
  priority argument and cannot raise a lower weight. Live reply-scoped IPC
  inheritance remains independent until that exact reply's normal release.
  uiserver uses it for background and untrusted client-accept workers; failure
  terminates the UI process instead of letting those workers retain either
  System priority or the compositor's elevated CPU share.
- Linux `memfd_create`: policy validation in syscalld; kernel performs handle install + read/write/truncate/seal (current handles, user memory).
- Static-PIE policy services receive one kernel-mapped bootstrap heap, but its
  runtime allocator is reclaiming rather than bump-only. Every allocation owns
  an exact header-described span; `dealloc` returns that span to an
  address-ordered intrusive AVL index and adjacent spans coalesce. The index
  keeps the maximum free span per subtree, so ordinary aligned first-fit
  allocation skips fragmented runs that cannot satisfy the requested size.
  Neighbour lookup and coalescing do not rescan the heap. Additional anonymous
  regions remain mapped for the service generation to avoid pager re-entry,
  but are requested only after no reusable span fits. The bootstrap region is
  admitted once, a consumed allocation cookie cannot be released twice, and
  the allocator spin lock is released before the synchronous grow syscall.
  Therefore a syscalld/pager wait cannot make every other service thread spin
  behind the heap lock, and cumulative UI, IPC, and parsing traffic is bounded
  by peak live service memory rather than process lifetime traffic.
- `syscalld` owns the post-bootstrap Linux mapping cursor. A non-fixed
  `mmap(NULL, ...)` performs next-fit search from the cursor and, after reaching
  the user limit, wraps once to the first post-heap gap. `munmap` holes are
  reusable; a monotonically increasing hint is not allocation ownership and
  cannot by itself cause `ENOMEM`.
- `syscalld` classifies mmap flags and validates the backing descriptor into a
  closed mapping plan before any `MAP_FIXED` unmap. Invalid file/device/shared
  combinations return their Linux errno without deleting a live mapping.
- Kernel `mprotect` validates that every page in the requested span is a live
  4-KiB user mapping before changing the first leaf PTE. A hole or huge-page
  conflict rejects the whole request without leaving a partially protected
  range.
- User unmap preflights every leaf, frame-ownership entry, and the complete
  post-unmap region ledger before removing the first PTE. Metadata allocation
  failure is reported as `OutOfFrames`; it cannot abort mid-commit or leave
  page tables and the address-space region ledger describing different spans.
- An allocator failure, `fatal service endpoint not ready`, a failed
  `uiserver: readiness v1` record, watchdog, or scheduler-stall marker is a
  failed KVM health outcome and is retained in the
  bounded causal evidence. No interactive frozen window may remain classified
  as a healthy session merely because QEMU itself is still running.
- Windows syscall policy: `Win32SyscallOffloadRequest`/`Response` + `SYSCALL_OFFLOAD_OP_WIN32_*` range. Kernel dispatcher calls service policy first, validates ABI/status, and must fail closed with a non-success NTSTATUS on malformed or denied responses before performing only the narrow privileged action.
- Windows CPU affinity uses the documented current-process and current-thread
  pseudo handles in the first fixed single-group envelope.
  `GetProcessAffinityMask` returns the scheduler-owned process mask and exact
  Online system mask; `SetProcessAffinityMask` atomically updates every live
  thread in the current process; `SetThreadAffinityMask` returns the previous
  nonzero mask and rejects escape from the process mask; both refuse a mask
  outside a budgeted thread's scheduling-context `cpu_mask` (as for Linux
  `sched_setaffinity` above); and
  `GetCurrentProcessorNumber` returns the dense logical CPU that executes the
  syscall return path. The private ntdll transport normalizes NTSTATUS failures
  before kernelbase applies Win32 BOOL/zero/previous-mask semantics. Other
  process or thread handles return `ERROR_INVALID_HANDLE`; they are not
  silently treated as current.

## Commercial-Max Protocol

`rustos-user-abi::syscall::CommercialMaxProtocol*` reserves versioned protocol/op
ids for core services. Retired driverd values are permanent tombstones; they
do not admit a service, a module-loading path, or a future ABI reuse.

**Shared ABI scaffolding only** — ring0 exposes new privileged actions only when a narrow broker is implemented and capability-gated.

## Display Surface

- `device::DisplayInfo.flags`: `DISPLAY_INFO_FLAG_PRIMARY_PROVIDER` distinguishes a real primary provider from GRUB/firmware framebuffers (default = early console + panic output only).
- Firmware framebuffer data is diagnostic-only and is never a presentation
  fallback. The only accepted normal provider is the validated DVM aperture.
- Built-in framebuffer registration accepts only the DVM primary-provider flag;
  do not infer ownership from geometry or `display_info()` presence.
- A `wl_shm` pool fd is client-chosen and uiserver never maps it. Pool
  admission is metadata only (`fstat`: a regular file at least as long as the
  pool); FIFOs, sockets, ttys and devices, whose read can block for as long as a
  peer chooses, are refused with a protocol error. Pixels are obtained by
  `wl_surface.commit` as a non-blocking transaction (`wayland/commit.rs`): the
  UI thread plans the read, a bounded snapshot worker pool
  (`wayland/snapshot.rs`, at most 4 workers, one running job per client)
  `pread`s and converts it, and the UI thread applies the finished pixels on a
  later tick. No client fd is read on the compositor thread. Budgets: 16 jobs
  and 128 MiB in flight per client, 256 MiB overall, 12 s per job (over-budget
  or expired jobs fail the commit with `wl_shm.invalid_fd`); a retiring surface
  cancels its read. Commits that arrive while a read is in flight queue behind
  it and coalesce per surface (newest attachment wins, damage unions), so
  per-surface order is preserved. Snapshot jobs hold an `Arc<OwnedFd>`: a
  closed pool descriptor is never reused under a running `pread`.
- Display readiness is a two-stage observation. The bootstrap `display_get_info`
  snapshot must carry both primary-provider and DVM-scanout provenance; it may
  precede GPU-atlas creation. The later kernel-stamped
  `product-display-ready-owned-v1` milestone proves successful current-epoch GPU
  promotion. It is issued only by the current uiserver endpoint owner.
  Historical signed images have the older timeline event and must also supply
  the explicit active-contract diagnostic; the historical event alone is not
  owner evidence. Acceptance must require both bootstrap geometry and
  promotion, not the later GPU bit in the earlier immutable snapshot.
- Surface present = kernel fast path: copies validated shared-surface contents into active framebuffer + queues provider flush for bounded housekeeping. **Do not reintroduce synchronous virtio-gpu command waits into app syscall context** for normal uiserver presents.
- Display ioctl is an explicit two-phase transaction: provider discovery,
  aperture mapping, and any wait-capable setup run before acquiring process
  descriptor state; the commit phase reacquires and revalidates the exact fd,
  handle generation, request, and cache-only provider snapshot. No implicit
  transport discovery or mapping is permitted below that process-state lock.
- The KVM virtio-gpu path is Linux DVM DRM/KMS over the fixed display aperture.
  RustOS has no in-kernel virtio-gpu `.ko` path and must not regain a second
  display provider.
- If the DVM provider is unavailable, normal presentation fails closed. It
  must not synthesize a boot-framebuffer or direct-GPU fallback. During boot,
  `uiserver` treats only `EAGAIN`/`ENODEV` from display-info lookup as transient
  provider-publication ordering and retries them under the `Display`
  dependency's owned policy (25 ms to 250 ms backoff, 30 s budget); every other
  error is terminal and an exhausted budget is a published `readiness
  state=failed cause=display` followed by a nonzero exit.
- uiserver readiness is one typed state machine (`services/uiserver/src/startup.rs`,
  design in [`../ui-startup-readiness.md`](../ui-startup-readiness.md)). Six
  dependencies (`assets`, `display`, `input`, `wayland`, `runtime`, `gpu`) each
  own a retry policy and a total budget measured from the UI startup epoch,
  including `pending` dependencies whose worker never began; a retry cannot
  restart the budget. `assets` is optional (bundled fallback), the rest are
  required. The canonical, single source of truth is the
  line `uiserver: readiness v1 state=<starting|ready|degraded|failed> gen=<n>
  [cause=<dep> errno=<n>] assets=.. display=.. input=.. wayland=.. runtime=..
  gpu=..`, printed on every transition (`gen` strictly increases). Per
  dependency: `pending`, `attempting#<n>`, `backoff#<n>`, `ready`,
  `failed#<attempts>/errno<e>`. `Failed` is terminal and never contradicted by a
  late success. A required failure (including an attempt that never reported
  within its budget) makes the UI loop exit with that errno.
- The runtime link is a level, not an edge: a dedicated worker retries the
  `OP_NOTIFY_READY` until `runtimed` acknowledges it (runtime-control wire v3,
  see `../../api/runtime-control.md`) under the `runtime` policy, then runs the
  running-set watch. The compositor
  thread never waits on `runtimed`.
- A DVM-backed physical scanout is usable for normal desktop rendering but is
  not a trusted-attention display. The trusted-UI status endpoint fails closed
  until an independently attested scanout and input path are deployed; drawing
  an overlay in `uiserver` does not change that boundary.
- `uiserver` partial dirty rects should stay split unless merged union is nearly as small as separate areas. Over-coalescing disjoint topbar/taskbar/window updates → large framebuffer copies + delayed input feedback.

## Scheduler

- Linux CFS-like: fixed tick, nanosecond vruntime, weighted share, bounded sleeper credit. Weights affect vruntime only — **never reprogram hardware timer**.
- Timer IRQ hitting a user-task kernel frame: set deferred reschedule; **do not preempt arbitrary kernel frames**.
- Task weights = microsecond vruntime budgets (default 100 µs). `uiserver` gets a longer render/present slice, and latency-critical brokers it calls in-frame, especially `inputd`, must stay in the same order of weight so UI loops do not block behind input IPC. Runtime catalog metadata is not a realtime capability: `runtimed` pins only the exact UI executable to System weight and clamps every other launch below System admission before calling `loaderd`.
- The max-burst guard rotates to another ready peer within the current
  scheduling class even when the current task's weighted vruntime still wins.
  Separately, after two consecutive System dispatches, one ready User task must
  run before System selection resumes. Each ready User task also has a 2 ms
  age bound, so a single busy User task cannot consume every reserved turn.
  Authenticated User-only event handoffs use a deduplicated 16-entry FIFO and
  are capped at eight consecutive picks. These are the explicit recovery and
  application CPU reservations under DVM/UI load.
- Normal and voluntary-yield task selection each scan the fixed 256-slot table
  once and retain one minimum-vruntime candidate per class. Do not restore a
  separate full-table pass for each empty higher class: effective class
  resolution also walks live reply donations, so repeated scans multiply the
  timer-tick cost under User-only and recovery workloads.
- Strict admission for bootstrap syscall/VFS/loader/process/pager brokers comes
  only from `rootd`'s fixed manifest. Dynamic package metadata cannot set
  `TASK_WEIGHT_INTERACTIVE_FLAG`; admitted ready brokers are covered by the
  bounded System-class wait rail. Loaderd and vfsd surrender that base
  admission after the exact authenticated uiserver image transaction, and
  runtimed does so after uiserver bootstrap; later strict latency is
  reply-scoped priority donation, not a permanent bulk-I/O privilege. In the
  non-blocked selection lane, an overdue
  System continuation wins one turn before a generic IPC hint without
  discarding that hint; otherwise reply floods can defeat the stated wait
  bound even though each individual handoff is valid.
- Privileged loader requests use service roles, never caller-supplied PIDs.
  `SPAWN_EXEC` requires the current rootd, initd, or sessiond endpoint owner;
  `EXEC_TARGET` requires procd. Initd's endpoint is identity-only and has no
  receive surface. Loaderd checks on ingress and ring0 repeats the check at the
  final commit, after image loading, so role restart/revoke invalidates the
  request before flags, weight, console session, or target image can commit.
- Post-init readiness is not a PID announcement. Rootd requires the exact
  declared executable path and asks a rootd-only process broker to prove the
  still-unconsumed deferred-spawn `(target_pid, reporter_pid)` binding before
  publishing the lease. Capability registration then independently requires
  the reported PID to own its endpoint; reporter exit revokes descendants.
- A tracked spin lock must not be held across
  disk/filesystem/IPC/framebuffer-copy loops. Use `KernelWaitLock` or split the
  section; add `cond_resched` in long loops. Do not introduce subsystem-local
  raw-spin diagnostics in place of the shared lock-class graph.
- `KernelWaitLock` contention uses the scheduler's exact
  arm-publish-recheck-commit protocol. Publishing a waiter before an ordinary
  `block_current_task` is invalid on SMP: an unlock on another CPU can consume
  the only wake before the waiter becomes blocked. A racing or unrelated wake
  cancels the arm and removes the queue entry idempotently. The legacy direct
  `block_current_task` / `block_current_user_task` entry points are removed;
  bootstrap TTY and every other wait must use the same exact arm/commit
  lifecycle.
- The current SMP correctness substrate includes AP bring-up, a CPU-online
  state machine, CPU-local architectural/lockdep/current-task state,
  reschedule IPI, TLB shootdown, cross-CPU lifetime barriers, and translated
  atomic robust-futex cleanup. Independent per-CPU run queues, targeted
  reschedule IPIs, and bounded balancing now own dispatch; the global
  `Scheduler` catalog, guard, and consumers are deleted. Source deletion is
  not hardware or performance qualification. `RUSTOS_SMP_READINESS` remains a
  source-bound admission gate, not a release claim: multi-vCPU commercial
  acceptance remains closed until the full contract and 1/2/4/8-vCPU
  qualification matrix in `smp-contract.md` pass.
- Process-broker registries are fixed-capacity and allocation-free while
  locked. A prepare reserves its mapping-pointer capacity before publication;
  file/data/zero mappings are constructed before acquisition. Removing a
  prepare transfers it out of the registry before destroying pinned backing or
  heap state. Deferred VFS/netd queues advertise only their public capacity and
  retain one inaccessible slot for a concurrently popped item's exact retry,
  preventing both capacity off-by-one failure and retry loss.
- MMIO mapping publication, direct-map cache-mode override, reference update,
  and final unmap are serialized by one scheduler-aware transaction lock.
  Allocation and page-table range updates never run under the former raw
  spinlock plus whole-transaction IRQ exclusion; direct-map override entries
  remain physical-address ordered and reference increments cannot wrap.
- Kernel IPC endpoint, message, reply, and shared-region registries are
  independent fixed-capacity generational slabs. Handles encode a nonzero
  generation and slot index; removal advances the generation and permanently
  retires a slot rather than permitting ABA reuse after generation exhaustion.
  Endpoint queues reserve their complete admitted capacity before publication,
  and request/reply byte and handle storage is prepared with fallible reserve
  before an object slot lock is taken. Failed publication keeps ownership of
  that storage outside the slot guards so destruction cannot enter allocator
  metadata from the critical section. Ring0 retirement cancels each task-owned
  call separately and transfers its already-owned descriptor vector directly
  to the deferred-drop owner; it never builds an aggregate vector under IRQ
  exclusion. Slab slots are cache-line aligned so independent reply or region
  locks do not share their lock word.
- A display surface owns one shared-region descriptor reference. `dup`,
  descriptor transfer, and `fork` acquire distinct references; close, exec, and
  process teardown release them. Every successful VMA mapping owns a separate
  mapping hold, so closing the last descriptor cannot invalidate mapped pages.
  Partial unmap splits that hold with the surviving VMA pieces, and the last
  descriptor-or-mapping release removes the generational object and transfers
  its backing to a fixed-capacity reclaim queue. Housekeeping returns at most
  64 pages per turn; admission counts live plus queued objects, so delayed
  reclamation cannot overrun the queue or permit unbounded region creation.
  Failed slab publication and failed descriptor installation enter the same
  owned reclaim path.
- IPC slot locks have explicit runtime classes ordered
  `endpoint -> message -> reply`; region locks are independent leaves.
  `nucleus-core` records observed per-CPU class dependencies without
  allocation, rejects recursive acquisition and inverse dependency cycles,
  requires strict LIFO release, and bounds both IRQ-off and IRQ-on spinning.
  IDT interrupt entry additionally marks IRQ context before any tracked lock:
  a class first observed from IRQ context becomes IRQ-safe, a class first
  acquired in ordinary interrupt-enabled context becomes IRQ-unsafe, and the
  same class or a dependency path may not cross from IRQ-safe to IRQ-unsafe.
  `KernelWaitLock` classes share the same dependency graph through a
  fixed-capacity task-identity stack that survives a scheduler handoff.
  Inverse sleepable ordering is rejected. Blocking sleepable acquisition under
  raw state remains forbidden; a bounded raw leaf under sleepable ownership is
  learned as an ordinary dependency and rejected if it closes a cycle.
  Successful fail-fast external try-locks are tracked as raw leaves and cannot
  become a hidden blocking path.
  Lock-class stack mutation plus physical unlock is interrupt-atomic and an
  APIC ID outside the tracked CPU capacity is a direct diagnostic, never an
  aliased CPU slot.
- Boot service order separates UI-core liveness from mutable-volume readiness.
  `runtimed` waits on the foundation, `netd`, `devmgrd`, and `inputd`; it does
  not wait for `storaged`, because its signed early-system closure contains the
  first compositor and runtime registries. Applications, assets, and other
  mutable DVM-volume paths remain storage-gated by their owning policy flow.
