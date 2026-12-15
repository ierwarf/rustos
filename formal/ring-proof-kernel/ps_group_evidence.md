# kernel-ps lock-free publication proofs (task hint way, deferred IPI, reaper bitmap)

Rows: `formal/ring-proofs.d/ps_task_hint_way.tsv`, `ps_irq_deferred_ipi.tsv`,
`ps_reaper_retired_map.tsv`; RC11 pairs `ps-task-hint-way-seqlock` and
`ps-irq-deferred-ipi` in `formal/concurrency-triangle.toml`.

- `task_directory/hint_way.rs` (extracted from `task_directory.rs`). The old writer
  stored the odd sequence with Release and then the payload with Relaxed stores: a
  Release store orders earlier accesses only, so a reader could pair an old even
  sequence with a new payload word (Loom: `torn pair (1, 20)` with the fence removed).
  Several CPUs call `record` for one way concurrently, so two writers could also
  publish one id with the other's slot under a valid even sequence. The writer now
  claims the way with an Acquire CAS to an odd value, issues a Release fence, writes
  the payload and publishes the even value; a writer that finds the way held drops its
  update (the hint is optional and revalidated by every caller).
- `irq/deferred_ipi.rs` (extracted from `irq.rs`): Release `defer` against the
  AcqRel claim in `flush`. A Relaxed `defer` lets the claiming flusher miss the
  request and drop the IPI (Loom). Shuttle is SC-only so it checks the exact-target
  and local-target decisions, not the ordering.
- `scheduler/reaper/retired_map.rs` (extracted from `reaper.rs`): SeqCst bottom-up
  set against clear with Dekker re-check at the leaf and L0 level. Shuttle only
  (Loom weakens SeqCst). Slots 0/1 (shared leaf word), 0/64 (shared L0 word) and
  4096 (second root bit) are modelled; the model uses 65 leaf and 2 L0 words.

Follow-up coverage: `w3_kern_file_refs.tsv` exercises the pin bitmap and transfer
operations on per-model tables, not the global static or registry lock. Public
single-slot acquisition returns `None` for an invalid index; `lazy_view` must
propagate failure instead of admitting a view without its pin. `ps_slot_census.tsv`
checks fresh-slot uniqueness and active-bit/count transitions, not a linearizable
snapshot of the task table.

Not covered: `locality.rs` and `run_authority.rs` (Relaxed
diagnostic counters), `process_state_lock.rs` (owner metadata is diagnostic; the lock
word and wait pairing are already `ps_process_state_word` / `ps2_state_wait`).
