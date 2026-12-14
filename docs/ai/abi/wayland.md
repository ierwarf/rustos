# Wayland compositor extension status

`uiserver` owns Wayland protocol and clipboard policy in Ring 3. Linux DMA-BUF
client-buffer import (`zwp_linux_dmabuf_v1`) is specified in
`docs/ai/abi/app-dmabuf.md`, including its format limits and unverified items.

The display DVM's DMA-BUF path exports fixed compositor-owned atlas slots, not
client buffers. A client-buffer route needs an authenticated cross-domain
buffer capability, format/modifier discovery, producer synchronization, buffer
lifetime and revocation contracts, and integration with compositor rendering.
No advertised format is safe to assume until that design is implemented and
verified.

The readiness worker observes the backend epoll fd with `poll(POLLIN)`;
only the UI owner calls the backend's `epoll_wait` to consume client events.
The UI claims one backend readiness edge before socket dispatch and re-arms
only the edge that turn actually used. The acceptor schedules a continuation
if its bounded per-turn drain leaves admitted streams. Blocked outgoing bytes
and FDs retain a writable interest only while their socket returns `EAGAIN`;
a writable-only event retries that output and does not authorize input
reads. An idle client need not send another request to receive a buffered reply.
An idle or backpressured compositor turn cannot create a frame callback permit.
After display activation, the independent 15 ms clock still serves pending
callbacks during a stall without generating a catch-up burst. A live,
unminimized surface may request its first callback before attaching a buffer;
callback work is separate from drawable damage, and an empty rectangle does
not suppress it. A committed virgl PRIME buffer counts as surface content for
output entry, activation, and idle inhibition even without a CPU pixel cache.
The host tests cover the pre-attach wire callback and a real one-shot epoll
registration that remains available after the worker's observation.

Each snapshot worker can service one client at a time. Pool growth accounts for
distinct runnable clients and already notified/starting workers, up to four.
The UI includes the oldest snapshot deadline in its wait; the worker must
publish a completion before that deadline or report expiry. A timed-out read
retains its worker, FD and budget until the underlying operation actually returns.

Surface viewport, buffer transform and scale state is captured at commit; viewport
changes use a compositor-owned copy retained past buffer release. Native 1:1
mapping reuses the original pixels and integer 1:1 crops copy texels verbatim.
Other mappings use the pixel-centred, viewport-clamped bilinear filter on
premultiplied channels. Partial damage for an integer upscale includes the
filter footprint beyond the damaged texels; it must match a full remap. Clipboard
selection is restricted to the focused client and recent input serials; stale
offers are invalidated on selection replacement or keyboard focus changes.
The selection event precedes keyboard enter for a newly focused client.
Surfaces default to client-side decorations. Decoration mode changes are
configured with the corresponding xdg-surface serial and take effect after
acknowledgement and commit. Toplevel destruction retires the window, clears
its focus, and abandons outstanding commits. A new toplevel on the surviving
`wl_surface` keeps the compositor identity and placement but starts with a
fresh title, decoration preference, maximize state and configure sequence.

Drag-and-drop tracks pointer grabs, offers, actions, drop and finish in the UI
service, including null-source drags and an icon surface. Every live recipient
data device receives enter, motion and leave, with separate negotiation state
per offer. The compositor selects exactly one eligible recipient at drop,
preferring v3 offers and then stable device-creation order. Only that recipient
receives drop; other offers are invalidated. Source feedback follows the current
eligible winner, so incompatible offers cannot erase another offer's action.
Version 3 offers require an accepted MIME type and a compatible selected action.
As specified by `wayland.xml`, version 1/2 accept is feedback rather than a
success gate; legacy targets use implicit copy when compatible. Only the winner
can resolve ask or finish. For an ask drop, the final source action is sent
immediately before successful completion, after any further transfer requests.
A legacy winner retains receive access until offer
destruction or client disconnect, which serves as its completion signal because
those versions have no finish request. Releasing a device does not retire its
already-dropped offer. Focus changes and source destruction invalidate affected
offers. A device whose offer cannot be allocated is not entered. Further
protocol and real-client testing remains necessary.

`xdg_toplevel.move` is supported for an authenticated pointer grab, but
client-requested interactive resize is not implemented. This limitation prevents
claiming complete client-side window-management support.

## Protocol work budget

Owner: `services/uiserver/src/wayland/dispatch_budget.rs`; mechanism:
`vendor/wayland-backend` (see its `RUSTOS-PATCH.md`).

Upstream `dispatch_single_client` drains a client until `WouldBlock`, so no
client-count cap bounds UI time. The compositor therefore dispatches through
the patched backend's `dispatch_single_client_limited` and `ready_clients`:

- **Unit.** One decoded wire message (a request on any object). Bytes are not
  bounded separately: the backend decodes a message only when it dispatches it.
- **Limits** (named constants, `dispatch_budget.rs`): `MAX_WAYLAND_REQUESTS_PER_TURN
  = 64` across all clients per `WaylandCompositor::tick`;
  `MAX_WAYLAND_REQUESTS_PER_SLICE = 16` per client visit, so a quiet client
  behind a chatty one is served inside the same turn.
- **Ready-only selection.** A turn visits only clients the backend poll set
  reports readable (queried non-consumingly, level-triggered) plus requeued
  clients. Idle clients are not probed. If the readiness query fails, every
  client is a candidate for that turn (counted in `wl_ready_fail`).
- **Requeue.** A slice that ended on the limit leaves the client in the requeue
  set: its remaining requests are in the backend's in-memory buffer, which the
  poll fd never reports. `has_pending_protocol_input` stays true while the set
  is non-empty and the turn signals the UI wake generation, so the next idle
  wait returns immediately. A client that is ready but not visited because the
  turn budget ran out needs no requeue: the backend re-reports it after
  `rearm_readiness`.
- **Fairness.** The client ring is the persistent round-robin cursor; a client
  cut off by the budget is first in line next turn, otherwise the last served
  goes to the back.
- **Order.** Requests are never lost or reordered within a client; a limited
  stop resumes at the next undelivered message.
- **Turn boundary.** Each turn returns to the UI loop, which processes input
  first and renders/presents after Wayland, so input and presentation run
  between slices. Flushing, commit completion and frame callbacks stay on the
  existing readiness/permit edges; no timer discovers readiness.
- **Failure.** A client whose slice fails with anything but `WouldBlock` is
  removed from the ring and requeue set and cleaned up by the caller.

Profile fields (appended to the `uiserver profile:` line, one-second window):
`wl_turns` (turns that visited a client), `wl_req` (requests), `wl_req_max_turn`
(never above 64), `wl_slices`, `wl_exh` (slices ended by the limit), `wl_empty`
(visits that found nothing), `wl_deferred_max`, `wl_requeued_max`,
`wl_ready_max`, `wl_ready_fail`, `wl_turn_max_us` (longest time in dispatch),
and `its_n`/`its_avg_us`/`its_max_us` (input consumption to the display submit
it caused, every armed input, not only slow ones).
