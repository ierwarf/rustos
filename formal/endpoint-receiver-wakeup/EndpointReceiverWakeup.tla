----------------------- MODULE EndpointReceiverWakeup -----------------------
EXTENDS Naturals

(*******************************************************************************
Models the endpoint receive arm -> receive-or-wait -> block handshake,
including the standalone poll -> arm -> recheck path.

Concrete owners:
  * kernel/ipc-runtime/src/ipc/endpoint_receive.rs
    `receive_or_wait`: one guard consumes a request or publishes a waiter
  * kernel/ipc-runtime/src/ipc/mod.rs
    standalone receive and waiter registration wrappers
  * kernel/compat/src/user/syscall/linux/ipc_ops.rs
    blocking receive syscall loops
  * kernel/ps/src/multitask/scheduler.rs
    arm/commit/wake task transitions

The endpoint slot is the linearization owner for pending-message observation
and waiter publication. If a producer won the race and a message is already
pending, registration returns the fast-path result without publishing a
waiter. Otherwise a later producer may consume stale receiver authority, wake
a task that never blocked, and inject a false synchronous handoff.

Owner notification (`notify_endpoint`, SYS_RUSTOS_IPC_ENDPOINT_NOTIFY) adds one
latched bit to the same endpoint slot:
  * Notify (owner process only; any other caller is refused and latches
    nothing) sets the bit, coalescing repeats, and wakes a published receiver
    without popping it. The woken receiver withdraws its own waiter.
  * Only a *bounded* receive consumes the bit, as an early EAGAIN, and only
    after a queued request has been offered and none exists: the bit never
    hides a request. The consume is the same endpoint-slot decision that
    would otherwise publish the waiter, so a notification posted before the
    receiver parks is not lost and one posted after finds the waiter to wake.
  * An unbounded receive never consumes the bit.
  * An expired bounded receive clears the bit too (the receiver is already
    returning to its sources).
The request queue is a FIFO count here, so the bit cannot reorder it by
construction; the Rust witness checks the order against the real queue.
*******************************************************************************)

CONSTANTS MaxPending, MaxNotify

Running == "running"
Armed == "armed"
Blocked == "blocked"

VARIABLES pending, receiverState, waiterPublished, received

baseVars == <<pending, receiverState, waiterPublished, received>>

\* An exact fast-frame pin must not exclude a second authenticated worker
\* from queued work or waiter publication. Capacity refusal retains both the
\* queued request and caller-owned handle custody for retry/cancellation.
VARIABLES fastState, fastTakenBy, foreignResult, handleRequest, handleOwner
isolationVars == <<fastState, fastTakenBy, foreignResult, handleRequest, handleOwner>>
VARIABLES declaredCapacity, shapeCall, shapeQueuedHandles
shapeVars == <<declaredCapacity, shapeCall, shapeQueuedHandles>>

\* bounded: the receiver passes a deadline (fixed per run; TLC explores both).
\* notified: the endpoint's single latched notification bit.
\* notifyCalls/foreignCalls: accepted owner / refused foreign notifications.
\* rises: 0 -> 1 transitions of the latch; eagains: receives ended by it.
\* hiddenRequest: history bit, set if an EAGAIN was ever returned while a
\* request was queued.
VARIABLES bounded, notified, notifyCalls, foreignCalls, rises, eagains, hiddenRequest
notifyVars == <<bounded, notified, notifyCalls, foreignCalls, rises, eagains, hiddenRequest>>
vars == <<baseVars, isolationVars, shapeVars, notifyVars>>

Init ==
    /\ MaxPending \in Nat \ {0}
    /\ pending = 0
    /\ receiverState = Running
    /\ waiterPublished = FALSE
    /\ received = 0
    /\ fastState = "absent"
    /\ fastTakenBy = 0
    /\ foreignResult = "none"
    /\ handleRequest = "queued"
    /\ handleOwner = "caller"
    /\ declaredCapacity \in 0..1
    /\ shapeCall = "idle"
    /\ shapeQueuedHandles = 0
    /\ MaxNotify \in Nat
    /\ bounded \in BOOLEAN
    /\ notified = FALSE
    /\ notifyCalls = 0
    /\ foreignCalls = 0
    /\ rises = 0
    /\ eagains = 0
    /\ hiddenRequest = FALSE

Enqueue ==
    /\ pending + received < MaxPending
    /\ pending' = pending + 1
    /\ IF waiterPublished
          THEN /\ waiterPublished' = FALSE
               /\ receiverState' = Running
          ELSE /\ waiterPublished' = waiterPublished
               /\ receiverState' = receiverState
    /\ UNCHANGED received

Receive ==
    /\ receiverState = Running
    /\ pending > 0
    /\ pending' = pending - 1
    /\ received' = received + 1
    /\ UNCHANGED <<receiverState, waiterPublished>>

\* A bounded receive withdraws its own waiter every time it resumes (compat
\* `recv_with_sender_blocking_prepared_inner`), so it never re-arms with a
\* stale published waiter left by a timer or notification wake.
Arm ==
    /\ receiverState = Running
    /\ bounded => ~waiterPublished
    /\ receiverState' = Armed
    /\ UNCHANGED <<pending, waiterPublished, received>>

\* A producer queued after the initial poll but before endpoint-slot
\* registration. The receiver re-polls without retaining wake authority.
RegisterWithPending ==
    /\ receiverState = Armed
    /\ pending > 0
    /\ receiverState' = Running
    /\ waiterPublished' = FALSE
    /\ UNCHANGED <<pending, received>>

\* Atomic composition of RegisterWithPending and Receive: the combined
\* endpoint transaction consumes the request; compat then cancels its arm.
ReceiveArmed ==
    /\ receiverState = Armed
    /\ pending > 0
    /\ pending' = pending - 1
    /\ received' = received + 1
    /\ receiverState' = Running
    /\ waiterPublished' = FALSE

\* receive_or_wait takes a latched notification instead of registering, so a
\* bounded receiver never parks behind a set bit.
RegisterWaiter ==
    /\ receiverState = Armed
    /\ pending = 0
    /\ ~(bounded /\ notified)
    /\ waiterPublished' = TRUE
    /\ UNCHANGED <<pending, receiverState, received>>

CommitBlock ==
    /\ receiverState = Armed
    /\ waiterPublished
    /\ pending = 0
    /\ receiverState' = Blocked
    /\ UNCHANGED <<pending, waiterPublished, received>>

Terminal ==
    /\ received = MaxPending
    /\ UNCHANGED baseVars

\* The receiver's own withdrawal of a waiter that a wake left published.
Withdraw ==
    /\ receiverState = Running
    /\ waiterPublished
    /\ waiterPublished' = FALSE
    /\ UNCHANGED <<pending, receiverState, received>>

\* Owner notification: latch (coalescing) and wake the published receiver
\* without popping it. Task-scope wake on an arming or parked receiver ends
\* the arm, exactly like a sender wake.
Notify ==
    /\ notifyCalls < MaxNotify
    /\ notifyCalls' = notifyCalls + 1
    /\ notified' = TRUE
    /\ rises' = IF notified THEN rises ELSE rises + 1
    /\ receiverState' = IF waiterPublished THEN Running ELSE receiverState
    /\ UNCHANGED <<pending, waiterPublished, received, bounded, foreignCalls, eagains, hiddenRequest>>

\* Any caller other than the owning process: refused under the slot guard,
\* no latch, no wake.
ForeignNotify ==
    /\ foreignCalls < 1
    /\ foreignCalls' = foreignCalls + 1
    /\ UNCHANGED <<baseVars, bounded, notified, notifyCalls, rises, eagains, hiddenRequest>>

\* Bounded receive finds no request and takes the latch: EAGAIN, no waiter.
ConsumeNotify ==
    /\ bounded
    /\ receiverState = Armed
    /\ ~waiterPublished
    /\ pending = 0
    /\ notified
    /\ notified' = FALSE
    /\ eagains' = eagains + 1
    /\ hiddenRequest' = (hiddenRequest \/ pending > 0)
    /\ receiverState' = Running
    /\ UNCHANGED <<pending, waiterPublished, received, bounded, notifyCalls, foreignCalls, rises>>

\* Deadline already passed when the bounded receive finds nothing: EAGAIN, and
\* a latched bit is cleared with it.
ExpireBounded ==
    /\ bounded
    /\ receiverState = Armed
    /\ ~waiterPublished
    /\ pending = 0
    /\ receiverState' = Running
    /\ notified' = FALSE
    /\ eagains' = IF notified THEN eagains + 1 ELSE eagains
    /\ UNCHANGED <<pending, waiterPublished, received, bounded, notifyCalls, foreignCalls, rises, hiddenRequest>>

PublishFast ==
    /\ fastState = "absent"
    /\ fastState' = "ready"
    /\ UNCHANGED <<fastTakenBy, foreignResult, handleRequest, handleOwner>>

ForeignReceive ==
    /\ fastState = "ready"
    /\ foreignResult = "none"
    /\ foreignResult' \in {"queued", "waiting"}
    /\ UNCHANGED <<fastState, fastTakenBy, handleRequest, handleOwner>>

ExactFastReceive ==
    /\ fastState = "ready"
    /\ fastState' = "taken"
    /\ fastTakenBy' = 1
    /\ UNCHANGED <<foreignResult, handleRequest, handleOwner>>

RefuseHandleCapacity ==
    /\ handleRequest = "queued"
    /\ handleRequest' = "refused"
    /\ UNCHANGED <<fastState, fastTakenBy, foreignResult, handleOwner>>

RetryWithHandleCapacity ==
    /\ handleRequest \in {"queued", "refused"}
    /\ handleRequest' = "taken"
    /\ handleOwner' = "receiver"
    /\ UNCHANGED <<fastState, fastTakenBy, foreignResult>>

CancelHandleRequest ==
    /\ handleRequest \in {"queued", "refused"}
    /\ handleRequest' = "cancelled"
    /\ UNCHANGED <<fastState, fastTakenBy, foreignResult, handleOwner>>

TryDeclaredShape ==
    /\ shapeCall = "idle"
    /\ shapeCall' = IF declaredCapacity = 0 THEN "rejected" ELSE "admitted"
    /\ shapeQueuedHandles' = IF declaredCapacity = 0 THEN 0 ELSE 1
    /\ UNCHANGED declaredCapacity

LegitimateByteCall ==
    /\ shapeCall \in {"rejected", "admitted"}
    /\ shapeCall' = "byte-delivered"
    /\ shapeQueuedHandles' = 0
    /\ UNCHANGED declaredCapacity

Next ==
    \/ /\ (Enqueue \/ Receive \/ Arm \/ RegisterWithPending \/ ReceiveArmed
             \/ RegisterWaiter \/ CommitBlock \/ Withdraw \/ Terminal)
       /\ UNCHANGED <<isolationVars, shapeVars, notifyVars>>
    \/ /\ (Notify \/ ForeignNotify \/ ConsumeNotify \/ ExpireBounded)
       /\ UNCHANGED <<isolationVars, shapeVars>>
    \/ /\ (PublishFast \/ ForeignReceive \/ ExactFastReceive
             \/ RefuseHandleCapacity \/ RetryWithHandleCapacity \/ CancelHandleRequest)
       /\ UNCHANGED <<baseVars, shapeVars, notifyVars>>
    \/ /\ (TryDeclaredShape \/ LegitimateByteCall)
       /\ UNCHANGED <<baseVars, isolationVars, notifyVars>>

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ pending \in 0..MaxPending
    /\ receiverState \in {Running, Armed, Blocked}
    /\ waiterPublished \in BOOLEAN
    /\ received \in 0..MaxPending
    /\ fastState \in {"absent", "ready", "taken"}
    /\ fastTakenBy \in {0, 1}
    /\ foreignResult \in {"none", "queued", "waiting"}
    /\ handleRequest \in {"queued", "refused", "taken", "cancelled"}
    /\ handleOwner \in {"caller", "receiver"}
    /\ declaredCapacity \in 0..1
    /\ shapeCall \in {"idle", "rejected", "admitted", "byte-delivered"}
    /\ shapeQueuedHandles \in 0..1
    /\ bounded \in BOOLEAN
    /\ notified \in BOOLEAN
    /\ notifyCalls \in 0..MaxNotify
    /\ foreignCalls \in 0..1
    /\ rises \in 0..MaxNotify
    /\ eagains \in 0..MaxNotify
    /\ hiddenRequest \in BOOLEAN

DeclaredShapeBoundsAdmission == shapeQueuedHandles <= declaredCapacity
RejectedShapePublishesNoHandles == shapeCall = "rejected" => shapeQueuedHandles = 0

OnlyExactReceiverTakesFast ==
    (fastState = "taken") <=> (fastTakenBy = 1)

HandleRefusalRetainsRequestAndCustody ==
    handleRequest \in {"queued", "refused", "cancelled"} => handleOwner = "caller"

AcceptedHandlesHaveOneReceiver ==
    (handleRequest = "taken") <=> (handleOwner = "receiver")

PendingFastPathRetainsNoWaiter ==
    pending > 0 => ~waiterPublished

BlockedReceiverOwnsExactWaiter ==
    receiverState = Blocked => waiterPublished /\ pending = 0

PublishedWaiterNeedsEmptyQueue ==
    waiterPublished => pending = 0

\* n notifications raise the latch at most n times and each rise ends at most
\* one bounded receive: eagains + (latch still set) = rises <= notifyCalls. A
\* refused foreign call, an unbounded receive, or a double consume breaks it.
NotificationsCoalesceToOneEagainPerRise ==
    /\ eagains + (IF notified THEN 1 ELSE 0) = rises
    /\ rises <= notifyCalls

\* Only a bounded receive may return the notification's EAGAIN, and an
\* unbounded receiver leaves the latch exactly as the owner set it.
UnboundedReceiveNeverConsumesNotification ==
    ~bounded => /\ eagains = 0
                /\ notified = (rises > 0)

\* A request queued when the bounded receive decided is never answered with
\* the notification's EAGAIN: the request is offered first.
QueuedRequestIsNeverHiddenByNotification == ~hiddenRequest

\* No lost wake: a latched bit never coexists with a bounded receiver that is
\* still arming or parked on a published waiter. Notify woke it, or the
\* receive consumed the bit instead of publishing.
NoLostNotifyWake ==
    (bounded /\ notified /\ waiterPublished) => receiverState = Running

=============================================================================
