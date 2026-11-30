# MM2 completion evidence

## What runs against production

- `mm2-free-index-*` exercises the indexed allocator queries, checking them and
  their read bounds against a bit-by-bit bitmap scan. The bounded tests cover
  all six-value palette transitions in three central words, plus every step
  of 900 seeded changes across two summary word boundaries. Kani checks the
  run predicates independently for arbitrary pairs of words. The bitmap view
  used by the proof crate is a source-anchored shim; allocator locking and the
  per-CPU caches are outside these proofs.
- The production `kernel-mm` ledger test checks quota rejection, conflicting
  descriptor preservation, exact rollback and full retry/cancel at every
  conflict offset of 1-, 2-, 16- and 512-page runs (531 offsets). It then checks
  that charged publication and independent release conserve the census and
  quota at each size. It uses the real descriptor and charge code. This is host test
  evidence, not a proof of page-table publication or concurrent teardown.
- `mm2-pager-huge` and `mm2-pager-folio` check both acceptance and refusal for
  arbitrary wire fields, using wider arithmetic as the non-wrapping VMA
  containment oracle. The folio geometry now refuses a non-page-aligned fault
  address, matching the downstream mapper. These proofs assume the region
  comes from the held install permit. They do not prove VMA reader/writer
  exclusion, TLB sequencing, or the concurrent shortage-episode statics.
- `mm2-heap-hash` checks the production table/shard geometry for all 64-bit
  hash values, without a multiplier stub or reduced non-test capacity. The
  exhaustive heap tracker still has four live slots and two quarantine slots.
  Frame-source lifetime schedules use small tables and bounded loom/shuttle
  exploration; Kani treats the source pin/codec harnesses as sequential.
- Grant checks now vary each binding component independently and race two
  actual publishers. The pool adds a refill-to-reservation race where joining
  the producer cannot accidentally publish the census before the consumer.

## Validation and replay

Use `CARGO_TARGET_DIR=/home/hongii2/rustos/target/agent-mm2` for Cargo. The
mutation runner `python3 formal/ring-proof-kernel/lane_mm2_mutations.py` copies
registered sources and proof files to a disposable workspace. It keeps the
base proof lanes plus mm2 (not unrelated, incomplete round-2 lanes), checks a
passing unmutated baseline for every filter, and requires one exact source
anchor per replacement. It checks a per-mutant marker in the generated
proof input: reusing the same Cargo target across scratch roots otherwise
allowed stale build-script artifacts. It restores the copy after each probe.
Only a failed assertion/test counts as a kill, not a missing anchor,
compilation failure or loom branch-limit error. A survivor is reported, not
treated as a kill. No production request-lease path was edited.

Use `--prepare-only --work-dir <empty-directory-outside-the-checkout>` to keep
an unmutated isolated workspace, then run `cargo test --locked -q lane_mm2_`
and `cargo kani -Z stubbing --harness 'lane_mm2_kani::<name>' --output-format terse`
from its `formal/ring-proof-kernel`. The final clean copy passed all 25 mm2
runtime proof tests. Nine mm2 Kani harnesses verified, with all final cover
checks satisfied. The pin-saturation harness uses the repository's
Kani weak-CAS stub. The production host tests passed: `kernel-mm` 215,
`kernel-compat` 577, and existing `kernel-ps` `pager_vma::tests::` 34. For host
runs omit `RUSTFLAGS='--cfg rustos_boot_image'`; with that flag the compat
suite hit SIGSEGV at `pager_rendezvous_wire_binds_exact_fault_subject_and_ticket`.

The overlay-wide ring checker is blocked by an unrelated `p2_class_limit`
source with no proof. The Rust source-contract checker reports six unrelated
stale documentation paths; the shared mutation registry and SMP source
checker also report pre-existing PS anchors. Static source conformance stops
at the unrelated PS IRQ-mask check in `runqueue/wait/epoch.rs`. The isolated
ring checker accepts the mm/mm2 registry and retained base lanes. No shared
registry was edited. No boot, KVM, whole-overlay PR gate or hardware test was
run.

The overlay's pre-existing heap extraction needs one integration retarget:
`formal/check-performance-contracts.sh:466–468` still selects `heap.rs` and
matches private `fn record_alloc(` / `fn begin_dealloc(` endpoints. Select
`kernel/mm/src/memory/heap/tracker.rs` and the `pub(super) fn` endpoints instead.
A temporary script copy with just those retargets passed the heap check, then
stopped at the same unrelated PS IRQ-mask failure.

## Grant arithmetic negative controls (separate Kani copy)

Both `lane_mm_kani` grant harnesses passed on the unmutated copy: the handle
codec had all 4 covers satisfied, and the slot word had its one cover satisfied.
Applying one change at a time to the copied frame-capability `registry.rs`
and forcing the copy's build script to rerun gave these assertion failures:

| Harness | Copy-only change | Result |
| --- | --- | --- |
| `grant_handle_codec_is_an_exact_inverse` | Make `decode_handle` return `Some` instead of testing the table bound. | 2 of 73 checks failed (exit 1). |
| `grant_slot_word_keeps_generation_and_state_apart` | Omit the state from `slot_word`. | 1 of 2 checks failed (exit 1). |

## Runtime mutation results

The unmutated isolated filters passed: lease 10, grants 12, pool 8,
free index 2, heap tracker 1, and frame sources 17 tests. Killed means that
at least one named test failed after confirming the copied mutant was
retargeted. See the runner's per-case output for exact test names and counts.

| Family | Killed | Survived |
| --- | --- | --- |
| Lease | L3, L11 (both killed by `lease_recycled_slot_never_crosses_incarnations`) | L9 |
| Runtime grants | G1–G7 | — |
| Fault pool | P1–P4 | P5, P6 |
| Free-run index | I1, I2, I4 | I3 |
| Heap tracker | H1–H4 | — |
| Frame sources | F1–F5, F7–F10 | F6 |

29 of 34 runtime controls were killed. The two additional Kani controls
above both failed their target assertions. F5 was detected by loom, not
shuttle. F2/F3 use focused witnesses so broken pins do not abort the test
process during unwind.

L9 changes the preliminary acquire, not the later SeqCst validation before
reading the target. P5 and P6 weaken different publications individually;
the bounded models did not distinguish either from the original. They do
not model physical page contents or justify weakening production orderings.
I3 suppresses an early exit on a non-edge update; the oracle checks query
read bounds and results, not the extra work performed by that update. F6
weakens the pin-reference decrement; tests track slot custody but do not
observe earlier installers' writes through reclamation.
