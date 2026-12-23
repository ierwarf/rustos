# svc2 evidence: vfsd stage refusal, netd TX cursor

Registry rows: `formal/ring-proofs.d/svc_stage_slot.tsv` (new `svc-stage-unfit-done`),
`svc_pipeline.tsv` (new `svc-pipeline-refused-helper`), `svc2_stream_cursor.tsv`.

## vfsd stage thread whose demotion fails
`bulk_lanes::stage_entry` used `demote_current_thread_or_exit`, which ends the thread
with `SYS_EXIT 134` after RUNNING was claimed: DONE was never stored (`join` waits
for ever, the snapshot caller hangs) and the static stack stayed BUSY. Now the
stage thread runs `stage_slot::run_stage`: claim, `fit` (demotion), task with the
verdict, DONE on every path. An unfit thread runs the task as
`StageStart::Refused`; the pipeline marks that stage `*_refused` and the caller
drives it inline (flag set before the event bump, so the caller cannot park on a
stale sample). Witnesses: Kani `stage_run_always_reaches_done_even_when_unfit`,
Loom+Shuttle `svc_pipeline_refused_helper_hands_its_stage_back`, native
`refused_helpers_hand_their_stages_back_to_the_caller` (hangs if the hand-back is
dropped).

## netd TX ring cursor
`drain_slot_tx`, `unfuse`-time `capture_paused_tx` and the pause drain turned
`tx_head.wrapping_sub(tx_tail)` (up to 4 GiB) into a slice length
(`from_raw_parts` past the mapping) and a `reserve_exact` size. The distance is
now `stream_cursor::pending` (clamped to the ring) and `split` clamps the length,
so both spans stay inside the ring. Kani proves both for every `u32` cursor and
every power-of-two ring up to 16 MiB. Native tests
`corrupt_tx_cursor_*` SIGSEGV on the unclamped code.

## Historical: retired procd executor pool
The following witnesses and their litmus pairs retired with the standalone
service. They do not cover the new syscalld pool. `executor_gate.rs` held the retire-versus-enqueue Dekker pairing (Loom/Shuttle
`procd-executor-no-stranded-job`, reservation cap, refusal) and the herd7 pair
`procd-executor-retire`. The failure path of `ensure` returned the reservation
without the fence the retire path has; a producer that read the transient
reservation returns "staffed", and the caller's unstarted-job refusal could then
miss its job under RC11 (the mutant litmus shows the outcome). The fence was
added. x86-TSO already orders this; Loom/Shuttle cannot see the missing fence.
