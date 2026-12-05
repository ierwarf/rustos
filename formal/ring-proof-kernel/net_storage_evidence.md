# Net/storage bounded evidence

`net-storage-readiness-enrol` runs the production `Book` transitions under a
model mutex: a single publication racing enrolment is either returned in the
sample or selects the enrolled endpoint for notification. The proof checks
notification *selection*, not IPC acceptance, delivery, scheduling or an
unbounded liveness guarantee. `net-storage-stale-refusal` races refusal cleanup
of endpoint 41 against enrolment of endpoint 42 and checks that 42 remains
selected. It does not establish that a refusal of the same numeric endpoint
cannot remove a later enrolment; the production contract relies on subscriber
re-enrolment after its audit deadline. Neither witness covers sequence wrap,
multiple supervisor writers, real mutex poisoning or process restart.
`net-storage-readiness-recovery` races enrolment against a revoke and
same-generation republish: each transition is either included in the sampled
sequence or selects the endpoint. The model mutex tracks accesses to the actual `Book` payload. The model bounds
are Loom's three preemptions and Shuttle's 3,000 random schedules.

The existing `p3` models and `p2-read-pump-idle-wake` are source-based but
model their service environments. Per named file, the coverage and remaining
integration needs are:

- `netd/stream_tx.rs`: `p3-tx-generation` covers the separate TX staging
  generation, not this shared stream ring. Kernel/netd payload ownership, cursor
  ordering and detach need a paired shared-memory witness with tracked bytes.
- `netd/local_poll.rs`: `p3-local-poll-enrolment` models enrolment and rerun
  using production revision and serialized pass, not the actual queue/reply
  implementation; expiry, poison, IPC and slot release need integration tests.
- `netd/blocking.rs`: `p3-worker-custody` and `r3-pending-bound` cover the
  worker queue and slot bound, not request deadlines, per-client reservations,
  syscall execution or terminal reply delivery.
- `netd/readiness.rs`: `p3-readiness-broadcast` covers the underlying epoch
  wake, not socket predicates, guard publication or real IPC delivery.
- `netd/provider_accounting.rs`: `p3-refund-publication` covers the wake
  epoch, not the provider ledger, rootd IPC, retries or ACK custody.
- `netd/ref_replay.rs`: existing native tests exercise replay and ACK identity;
  the actual dispatcher/ledger race and authenticated IPC are not modelled here.
- `netd/packet_provider.rs`: epoch wake and TX generation have separate p3
  witnesses; authenticated provider discovery, timeout and mapping are not
  modelled here.
- `netd/inet_tcp.rs`: readiness wake is separately covered; smoltcp state,
  peer traffic, TCP close/reset and real socket state are not modelled here.
- `storaged/read_engine.rs`: `p2-read-pump-idle-wake` exercises production
  submission/wait helpers, not actual engine windows, transport completion,
  cache data, cancellation or provider generation transitions.
- `storaged/readiness_subscription.rs`: new Book races cover the selected
  transitions; actual endpoint notifications, concurrent re-enrolment with the
  *same* endpoint, periodic audit and real supervisor ordering remain outside.
- `storaged/block.rs`: the read pump helper is covered separately, but block
  quarantine, DVM transport, completion and durability are not modelled here.
- `devmgrd/app_buffer.rs`: no new witness; worker queue, reap wake, broker,
  teardown and DMA-buffer payload custody need integration-level evidence.

No production correctness defect was established by these witnesses. The
readiness book extraction is a behavior-preserving test seam, not an ordering
repair. Run the focused tests serially: running both Shuttle tests concurrently
in the Rust test harness emitted `ExecutionState ... NotSet` task panic logs
while reporting success; the serial run emitted none. The independent proof
crate also requires the baseline `lane_lf_shim.rs` irq shim patch to compile.
