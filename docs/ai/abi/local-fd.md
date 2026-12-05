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
