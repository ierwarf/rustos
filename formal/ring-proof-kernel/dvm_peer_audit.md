# GUI-DVM peer/install ordering audit

Scope: `kernel/io-manager/src/io/dvm_display/{peer,installation}.rs` at
b5cfb041. These are source-derived candidate schedules, not reproduced attacks
or proof that a guest can arrange the required timing. No new proof claims are
registered: the current peer/install routines cannot be included in the
atomic-only harness without also modelling their MMIO, interrupts, lifecycle,
backend-lock and call-site admission. In particular, testing a copied Boolean
state machine would not prove the production protocol.

## Stale readiness versus reset or revoke

`drain_dvm_control` takes `GUI_DVM_CONTROL_DRAIN` only after handling offline.
Its readiness path reads `GUI_DVM_EXPECTED_INVITATION`, validates the shared
prime against `GPU_CONTEXT_EPOCH`, and then stores prime fields and
`GUI_DVM_PEER_READY=true`, followed by the shared confirmation. It holds neither
`GPU_EPOCH_RESET_LOCK` nor a `GPU_LIFECYCLE` epoch claim across that sequence.
The offline path uses the reset lock but not the control-drain guard. The
permanent `revoke_transport` path also clears readiness and invitation without
the control-drain guard. Thus, under ordinary sequential consistency, a drainer
can validate an old prime, pause, allow an offline reset or revoke to clear
readiness, and then publish its old readiness/confirmation. A reset may also
change the epoch between validation and publication. `CONTROL_DRAIN` only
excludes another control-record owner; it does not exclude these writers.

Offline can be processed by a second normal-context call after the IRQ leaf
sets its pending bit; display ioctl preflight calls `gpu_atlas_info`, which
calls `drain_dvm_control` even without an installed check. Permanent revoke has
other call sites, including GPU query/submit and presentation. A revoked flag
makes the snapshot reject readiness if observed, but does not repair the stale
confirmation, and offline reset is intended to reactivate rather than leave the
flag set. This is not evidence of a forged GPU completion or of actual guest
reachability: record, timing, consumer checks and DVM behavior remain to be
established.

## Installation versus offline processing

A defensive pre-publication gate in `drain_dvm_control` now returns before
consuming either pending bit when `INSTALLED` is false. The native regression
checks that both bits survive such a call. This prevents a first-install drain
from entering the Detached lifecycle before the initial publication; it does
not establish that an IRQ is promptly serviced after publication, or exclude a
drainer that already observed an older installation before provider replacement.
No concurrency proof of installation, replacement, or pending-edge delivery is
claimed.

Before that gate, `try_install_serialized` unmasked the vectors before installation completed;
`gui_dvm_offline_interrupt` may set the offline pending bit. A concurrent ioctl
preflight can enter `drain_dvm_control` without waiting for `INSTALLING` or
`INSTALLED`. If that drain executes while the lifecycle is Detached,
`request_drain` cannot transition it, `finish_drain` returns `None`, and reset
pending is rearmed. Installation subsequently activates the initial epoch and
publishes the initial invitation. The installer does not service that pending
reset before publishing `INSTALLED`; later normal processing must retry it. If
the drain instead intersects activation, activation can fail and the install
assertion can fire. Whether either ordering is reachable on a booted system
depends on IRQ delivery and ioctl/device availability during installation; no
runtime witness is claimed. `INSTALLING` serializes installers, not drainers. The gate removes this
particular first-install entry to the drainer but is not an installation or
provider-replacement transaction lock.

## Design and verification boundary

A complete fix must make prime validation **and its readiness/confirmation
commit** conditional on the same live installation and exact epoch as the
reset/revoke transaction, including writes to shared control records. A bare
post-validation flag/epoch recheck still has a check-to-store race. Installation
and event draining must also agree on what an offline event before initial
activation means, without clearing a real IRQ edge. Audit `signal_gui_dvm`,
slot release/ack and provider replacement together: extending only the reset
lock around the control drainer risks self-deadlock when malformed records call
`revoke_transport`, and `on_framebuffer_installed` runs under the backend lock
and explicitly must not acquire the reset guard. IRQ handlers cannot wait.
Any proposed synchronization needs an explicit lock order and nonblocking
backend/IRQ path, and must preserve the lifecycle's claim/drain discipline.

After the synchronization design is integrated, extract or otherwise include
the actual production admission/commit seam in Loom and Shuttle, with tracked
payload or synchronization for the shared confirmation. Cover stale
validation versus both reset and revoke, pre-publication offline versus
installation, and no lost pending IRQ; distinguish Loom's SeqCst limitations
from Shuttle's SC schedule exploration. Native and KVM tests should separately
exercise actual MMIO, IRQ timing, and provider replacement. Existing lifecycle
proofs establish properties of the lifecycle word, not these unclaimed peer
writes.
