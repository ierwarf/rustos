# Polling ownership: netd, inputd and uiserver

## Event paths

- netd's refund worker snapshots `RefundWake` before inspecting the accounting
  book. Producers publish the refund or ACK under the accounting lock, drop
  that lock, then advance the wake epoch. An empty book parks indefinitely;
  failed work has a bounded exponential retry. The actual epoch implementation
  in `services/netd/src/refund_wake.rs` runs against loom and shuttle mutexes
  and condvars in `p3-refund-publication` (no timer to hide a lost wake).
- uiserver no longer gates runtime or console work on a 16 ms idle tick. Input,
  Wayland, console, runtime sync, launcher, UI assets, background and GPU-init
  workers publish before waking the compositor. An early producer before
  waker installation is read during the initial loop turn. The idle wait uses
  the nearest owned deadline, plus a 250 ms health/summary backstop. Console
  queue saturation uses blocking send after waking the owner. Startup expiry
  and frame/animation pacing are clocks, not readiness notifications.
- Receive and input-read failures use capped backoff. Ordinary syscalls block;
  a failed receive is not a normal progress source.

## Remaining producer edges

| Wait | Missing contract |
| --- | --- |
| netd control invitation/revocation and readiness on mapped polling transport | An authenticated DVM generation-change/receive edge that is latched across waiter admission; distinct from ordinary packet readiness. |
| inputd waits for initial DVM aperture admission | Broker readiness-change event; transport ingestion wait covers already admitted apertures. |
| uiserver GPU fences | Display provider completion wait that matches the exact epoch and fence; present/frame pacing remains timer driven. |
| uiserver transaction and launch-capacity retries | Runtimed must provide bounded exact-transaction terminal notification (not a running-set digest) and distinguish capacity refusal from transient transport failures. |
| uiserver acceptance files, boot-volume asset reads, pointer-surface discovery | File change, volume-ready and surface/service admission producers are not wired to these clients. |

These waits are not claimed converted. Replace each timer only once the
producer and consumer are connected and can reconcile publication before
registration, teardown, and provider replacement.
