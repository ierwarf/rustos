# GPU-DVM atlas slot evidence

Source: `kernel/io-manager/src/io/dvm_display/gpu_slot.rs` (extracted from
`dvm_display.rs`, `peer.rs`, `installation.rs`; production calls it, no copy).
Registry: `formal/ring-proofs.d/dvm_display_gpu_slot.tsv`. Harness:
`src/dvm_display_gpu_slot_concurrency.rs`. RC11 pairs
`dvm-display-gpu-slot-publish` / `dvm-display-gpu-slot-release`.

## What is proved

- `GpuSlot` runs unchanged under Loom (preemption bound 3) and Shuttle (1000
  schedules). A tracked cell stands for the shared command-slot payload.
- Publication: a retirer whose claim CAS observes SUBMITTED sees the complete
  staged capability words (generation, sequence, context id/epoch, submit value)
  and the payload, never a mix.
- Reuse: a submitter that claims FREE sees cleared words and payload, and a
  stale retirer cannot wipe the new submission. FREE is reachable only through
  the single retirer.
- Two completion queriers retire a SUBMITTED slot at most once, and the loser
  leaves the slot SUBMITTED (no leaked WRITING claim).
- Reset (clear words, wipe payload, FREE) runs only after `finish_drain`, i.e.
  after every submit/query lifecycle claim dropped, and leaves a cleared FREE slot.

## Mutations (all killed)

`release` store Release->Relaxed (reuse test, Loom); `publish_submitted`
AcqRel->Relaxed (publication + reset tests, Loom); `claim_retire` busy ->
Claimed (single-retirer tests, both tools); `clear_capability` made a no-op
(publication, reset and reuse tests, both tools).

## Not proved

- Loom weakens SeqCst, so the reset test admits lifecycle claims before the
  threads start; Shuttle admits dynamically. The claim-vs-drain Dekker pair is
  the `transport_lifecycle` / `sb.tsv` lane's, not repeated here.
- The `dvm-display-gpu-completion-body` herd7 pair checks x86 store/load order,
  not the DVM device or compiler. Prime-hold custody (`GPU_SLOT_PRIME_HOLDS`)
  and doorbell/invitation stores remain outside `GpuSlot`.
- GUI snapshot slots, app-buffer admission/retirement, installation/revocation
  and cursor arithmetic have separate rows in `dvm_display_gui_slot.tsv`,
  `w3_dvm_app_buffer.tsv`, `w3_dvm_install_gate.tsv` and `dvm_cursor.tsv`.
  They do not prove device record copies, the entire control-drain readiness
  protocol, or end-to-end block/network delivery.
