# UI snapshot cancellation: bounded evidence

The retiring-surface path formerly cancelled a snapshot and immediately sent
`wl_buffer.release` even if the worker was still inside its uninterruptible
read. A live client may legally reuse that buffer upon release, so this was an
ordering counterexample: worker starts pread; UI retires surface, cancels and
sends release; client rewrites buffer; pread returns. It also applies to an
imported app DMA-BUF. This counterexample follows from the code; it was not
observed against a real DMA-BUF or constructed as an exploit.

The cancellation and release handoff now share the worker's queue mutex. A
queued/already-finished job returns the buffer immediately; a running job keeps
it in `SnapshotReleases` until the read returns, then wakes the UI to send it.
A permanently stuck read retains the release indefinitely, as required to avoid
a false release. Existing job/byte budgets bound running jobs; this does not
make stuck reads cancellable. A disconnected client may make the eventual event
irrelevant, but its backing fd remains held by the worker's `SnapshotSpec`.

`ui_snapshot_cancel_waits_for_running_read` runs the production queue and
release tracker under a modeled service mutex on Loom and Shuttle. Its tracked
payload mutex represents read completion and checks both lock-order outcomes;
it is not a model of actual pread, fd revocation, client mutation, event
transport, or the complete Wayland dispatch loop. `ui_snapshot_release_is_returned_once_on_finish_or_cancel` checks an unrelated finish cannot consume an
immediate release. Native `abandoned_running_snapshot_defers_buffer_release_until_finish`
uses a real server resource and service cancellation path, but simulates the
worker's finish rather than performing IPC. Loom uses the existing preemption
bound 3; Shuttle samples the existing 3000 schedules. Neither establishes
liveness if a read never returns. No mutation or KVM run was performed.

## Named-file coverage and remaining needs

- `wayland/snapshot.rs`: queue/finish/cancel handoff bounded above; real worker,
  timeout, notification and FD read integration still require native/KVM runs.
- `wayland/commit.rs`: abandonment release is connected to the service and late
  completion is ignored when the flight is absent; full protocol lifecycle and
  same-buffer multiple attachments are not proved by this harness.
- `wayland/dmabuf.rs`: imports share the deferred release path; actual kernel
  capability revoke/restart and multi-client DMA visibility remain unverified.
- `wayland.rs`: existing `ui-wayland-rearm` exercises production readiness edge,
  not full dispatch or disconnect.
- `input_loop.rs`: existing `ui-main-park` models generation and park tokens;
  actual OS input and wake plumbing remain outside it.
- `runtime_sync.rs`: existing retry unit/mutation registrations do not prove
  transport delivery or provider restart; no new witness here.
- `gpu_runtime.rs`: registered submit rollback and lifecycle tests are not
  exercised in this batch; real hardware/epoch completion needs integration.
- `wayland/shm.rs`: existing native pool/FD lifetime test passed; it does not
  verify a live blocking kernel pread against concurrent disconnect.
- `wayland/state.rs`: release flushing and disconnect paths remain outside the
  scheduler witness and need protocol integration tests.
- `wayland/windows.rs`: retirement is the original premature-release caller;
  a complete live protocol retirement/revival witness remains needed.
- `wayland/subsurface.rs`: retirement caller not independently witnessed; nested
  surface lifetime and synchronized commits remain integration needs.
- `wayland/data_device.rs`: no new concurrency witness; clipboard/drag payload
  custody and client disconnect need independent end-to-end coverage.

The queue was extracted without changing its admission policy. Four existing
implementation-mutation registry paths were retargeted to that source. The
baseline `lane_lf_shim.rs` change is the parent-supplied IRQ validation patch,
not UI work, and must be deduplicated when integrating.
