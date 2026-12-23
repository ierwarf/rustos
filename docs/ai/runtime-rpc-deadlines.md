# Runtime-control RPC deadlines and mutation outcomes

`runtime-control` and `runtimed` jointly own the local `/run/runtimed.sock`
protocol. Version 3 uses a kernel-wide `CLOCK_MONOTONIC` nanosecond deadline
for every attempt; it is not a wall-clock timestamp or a cross-VM deadline.
The client uses one local absolute deadline for connect, request, response
header and body, including retries, partial progress, and syscall time. The
server also bounds incomplete frames from acceptance, validates the wire
deadline before dispatch, and does not park a watch past it.

Launch and terminate carry a stable transaction identity, original transaction
deadline, and the complete operation. The server authenticates each connection
using `SO_PEERCRED` and its existing live role check. A bounded table binds
identity to the peer PID and exact request fingerprint; the attempt deadline
and query flag are not part of that fingerprint. At most 128 records exist.
Full means `EBUSY`, not premature eviction. A transaction's original deadline
is bounded by its immutable identity-creation timestamp plus 180 seconds (`MAX_TRANSACTION_LIFETIME_NS`), not
by each new admission attempt. All replay metadata, including unknown outcomes,
is retained until that creation timestamp plus 180 seconds plus the 60-second
replay window. At that immutable horizon it may be reclaimed; the old identity
is then rejected as stale even if a caller supplies a later deadline. This
reclaims bounded metadata only: it does not cancel device work, assert rollback,
or release any separate in-flight worker/resource custody. Repeated unknown
outcomes therefore cannot permanently fill the table.

`RuntimeClient::launch_transaction` and `terminate_*_transaction` create a
caller-owned identity. Keep that object until its outcome is reconciled.
`submit_transaction` is called once; `query_transaction` only queries and has a
new bounded **attempt** deadline, not a new transaction lifetime. Both return
`MutationOutcome`: `Pending` covers queued and admitted, `Committed` confirms
completion, `Rejected` is a validated terminal rejection, and `Unknown` means
the outcome cannot be established. `Transport` means the reply was lost or
malformed, not a terminal rejection (mapping to the shared vocabulary below). Query the same identity after `Pending` or
`Transport`, with backoff bounded by `query_remaining`; never create a fresh
transaction merely because the reply was lost. Query ingress errors including
`ENOENT` are unknown, not proof that no side effect happened. The previous
one-shot mutation methods were removed because they discarded the identity on
ambiguous failure. `notify_ui_ready` is separately idempotent.

Sessiond retains one outstanding identity while reconciling. Unknown outcomes
or a committed launch absent from the bounded running snapshot disable automatic
launch of that package rather than spawning again. Uiserver retains its action
gate while reconciling and logs rejection or an unknown outcome; a later
explicit user action is a new intent, not an automatic transport retry.

The launch worker checks the deadline before spawning, after spawn, while
waiting for record acknowledgement, and before activation. It gives loaderd
the same or an earlier absolute deadline. A child created after cancellation
is retired rather than activated. Once activation has started its result may
be ambiguous; any error returned by the spawn boundary is also conservative
`EOWNERDEAD`, because that boundary does not distinguish pre-dispatch errors
from a lost loader reply. Ambiguous downstream failure or worker disconnect
records `EOWNERDEAD`, not a fabricated failure or success. Only the worker's terminal
success publishes a successful launch. Termination can be partly performed;
uncertain or partial failures record `EOWNERDEAD`. A failed response write does
not erase the recorded outcome.

The replay table is in memory. The high half of each identity is its monotonic
creation timestamp. Admission requires it to be after this server incarnation
started and no later than admission; a restarted server therefore rejects an
old identity with `ESTALE` rather than executing it again. The previous outcome
is not recoverable after restart, so `ESTALE` is not proof of failure. This
also rejects an identity created before a newly started server became ready.
Durable across-restart outcome recovery would require a persistent transaction
authority and downstream integration. Query visibility is limited to the
replay window and depends on the authenticated peer PID remaining a non-reused
process identity over that window.

## Outcome vocabulary

`MutationOutcome` is the wire-compatible client view; `OperationPhase`
(`rustos_user_abi::outcome`) is the shared four-phase answer. The wire did not
change. `MutationOutcome::phase()` is the single definition of the fold:

| `MutationOutcome` | `OperationPhase` | server status on the wire | next step |
|---|---|---|---|
| `Committed` | `Committed` | `0` | done; repeat returns the same record |
| `Pending` | `Prepared` (accepted, queued or running) | `-EINPROGRESS` (recorded, worker not started) / `-EALREADY` (running) | query the same identity |
| `Rejected(err)` | `NotAccepted` | any other negative status except `EOWNERDEAD`/`ESTALE` | no effect; see identity note |
| `Unknown(err)` | `Unknown` | `-EOWNERDEAD`, `-ESTALE`, or an op-0 query refusal | query; never assume rollback |
| `Transport(err)` | `Unknown` | no valid reply reached the client | query the same identity |

`Transport` describes the client's reply path, so it is `Unknown` until a query
answers. A query refused with `EBUSY` by admission (op 0) is `Transport`, not
`Unknown`: the server never read it, so the caller simply asks again. Every
other op-0 query refusal (`ENOENT`, `ETIMEDOUT`) stays `Unknown`.

**Identity reuse after `Rejected`.** `NotAccepted` describes the effect. An
`EBUSY` from the socket admission limits below happens before any replay
record exists, so the same identity is still fresh and may be resubmitted
inside its own remaining deadline. A refusal the broker recorded (including its
own `EBUSY` while a launch or termination is executing) is replayed verbatim for
that identity; a caller that wants another attempt creates a new transaction.

## Admission classes and limits

All constants live in `services/runtimed/src/classes.rs`. The class is chosen
by the ingress thread from the opcode and query flag alone.

| Class | Requests | Queue limit | Executes at once |
|---|---|---|---|
| accept | connections whose frame is incomplete | `ACCEPT_LIMIT` = 16 | n/a |
| launch | `OP_REQUEST_LAUNCH_PATH` (not a query) | `LAUNCH_QUEUE_LIMIT` = 4 | 1 (`launch_in_flight`) |
| terminate | `OP_REQUEST_TERMINATE` (not a query) | `TERMINATE_QUEUE_LIMIT` = 4 | 1 (`terminate_in_flight`) |
| query | snapshot, watch, ready, every transaction query, unknown ops | `QUERY_QUEUE_LIMIT` = 16 | n/a (local, bounded) |

A request holds its class slot from hand-over until the broker finishes
dispatching it (a parked watch holds only its socket, bounded separately by
`MAX_RUNTIME_WATCHERS`). At a limit the ingress thread writes a typed `EBUSY`
frame itself: cheap, no replay record, no broker wake, `NotAccepted`. Slow work
therefore can never displace short work: a replay query of a launch draws on the
query class even while the launch class is full. A second launch or
termination arriving at the broker while one executes is refused `EBUSY` before
any side effect. The 128-record replay table full is also `EBUSY`. A client that
is refused `EBUSY` retries inside its own deadline with backoff.

## One wait point and bounded turns

The broker has exactly one wait point, the bounded receive on its session
endpoint. Every event source ends it:

- an IPC request wakes the receive itself;
- the ingress thread (accept, framing, class admission) queues a complete
  request and then calls `SYS_RUSTOS_IPC_ENDPOINT_NOTIFY` (see
  `abi/ipc.md`); a half-sent frame or an idle socket costs no wake;
- every worker (launch progress including the custody `Spawned` record, the
  terminate worker, catalog, qualification and reaper reads) publishes its
  result on its own channel first and then notifies. Custody ACKs flow the other
  way over a rendezvous channel the worker blocks on, so they need no timer.

Timers exist only for deadlines the broker owns: retry backoffs, parked
console/graph/watch replies, and the child-exit probe. `next_idle_delay` folds
them in and caps the park at `IDLE_BACKSTOP` (1 s), a liveness ceiling that is
audited (`BackstopAudit` reports work found after a backstop-only expiry as a
lost wake) and never a cadence. The child-exit probe is the one remaining
timer-driven *discovery*: loader-spawned programs are not `wait4` children and
the kernel publishes no exit notification, so it is documented as a follow-up
(an exit subscription would remove it).

Each loop turn visits every source once with a constant budget
(`turn.rs`): session drain 32, socket requests `SOCKET_REQUEST_BUDGET` = 8,
launch progress records `LAUNCH_PROGRESS_BUDGET` = 8. A phase that spends its
budget reports `more`, and the loop takes another turn without parking, so a
burst on one source delays any other by at most one turn of constant work.

## Termination worker

`kill` is handled directly in Ring 0 (`kernel/ps` + `kernel/compat`; standalone `procd` is retired), but it still runs off the console broker loop so
it no longer runs on the broker loop (which is also the console endpoint's only
receiver). The terminate transaction is split like a launch:

1. **Admit (loop, never waits).** Validate the target against the live records
   and hand the pid list and absolute deadline to the terminate worker. The
   record becomes `Admitted`; the reply is `-EINPROGRESS`, i.e. `Pending`.
   Refusals before any signal: `EBUSY` (one termination running), `EAGAIN`
   (worker absent), `ESRCH` (untracked pid), `EINVAL`, `EOPNOTSUPP`,
   `ETIMEDOUT`.
2. **Kill (worker).** Signal each pid, stopping before a signal when the deadline
   has passed.
3. **Commit (loop).** On the wake, apply the original decisions to the live
   records: a vanished member's record is retired and its session refunded; a
   session's console is removed only when every kill landed; a deadline after at
   least one delivered signal, or any non-`ESRCH` kill failure, is `Unknown`
   (`EOWNERDEAD`); a deadline with nothing delivered is `ETIMEDOUT`. A worker
   that dies leaves the records untouched and the transaction `Unknown`.

## Nested deadlines

Nested service calls spend only what is left. The launch worker passes the
launch's absolute deadline to loaderd, to the lease report, to the endpoint wait
and to the rootd session charge; `session_accounting` recomputes the remaining
time per retry attempt via `bounded_timeout_ms` and refuses (`ETIMEDOUT`) once
it is spent rather than starting a call with a fresh budget. Only the cleanup
release path, which has no caller to be late for, keeps the fixed
`IPC_BOOT_CONTROL_HARD_LIMIT_MS` per attempt.
