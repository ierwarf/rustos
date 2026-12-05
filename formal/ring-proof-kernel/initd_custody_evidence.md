# Initd child and watch bounded witness

`initd-watch-exit-custody` uses the production `ChildHub` queue, consume,
epochs and wake transitions, and the production watch flag and receive
classification. The production syscall boundary is replaced by callbacks; the
model serializes compare-and-park and wake with a mutex, and never calls a real
futex. Loom's queue mutex shim wraps the actual Vec in a tracked UnsafeCell and
holds its mutable access for the lock guard's lifetime; Shuttle uses its mutex.
The model races a successful watch reconciliation and terminal wait4 result
against a supervisor pass, and checks queue delivery once and an armed wake.
It checks early notification, expiry and failure classifications. Loom uses
preemption bound 3 and Shuttle 3000 random schedules.

The IPC receive, actual subscription/re-registration loop, syscall behavior,
rootd restart, wait4 kernel custody, timeout progress, epoch wrap and multiple
passes are not modeled. The test invokes successful reconciliation directly;
it does not execute the listener's register call. Negative wait4 outcomes are
covered by a host unit test. The combined queue witness takes the flag only after producer join. The
separate `initd-watch-racing-take` witness races one publication with one
consume and then drains any remainder after join. It reproduces the earlier
Loom-only failure (both takes false) with the original plain atomic store;
Shuttle passed that variant. With publication and consumption on the same
RMW chain (`fetch_or(true, Release)` / `swap(false, AcqRel)`), both backends
pass. This is bounded evidence for the revised latch, not corroboration of
an on-target failure of the old code or an IPC registration proof.

The p1 child-signals source registry remains pointed at the unchanged epoch
implementation. Existing source guards and mutation witnesses were not
retargeted; new mutations should target queue-push-before-epoch, epoch-before-
consume, changed-before-wake, and unconditional reconciliation after each
successful registration, including late EAGAIN and failed receive paths.

A local negative control changed the production watch publication store from
`true` to `false`; both model tests failed at the post-join flag assertion.
The original source was restored immediately after the run. This checks the
flag assertion is live, not the sensitivity of queue and wake assertions.
