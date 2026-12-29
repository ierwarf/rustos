# Anonymous mremap

`PERF_GAP_PROBE=mremap` runs the same ELF on RustOS and Linux. It compares
8 KiB, 512 KiB and 16 MiB, pages initially untouched or written, with either
a free adjacent range or an occupied neighbor that forces relocation.
Allocation, first touch and page-pattern verification are outside the timed
syscall. Each valid row has 128 measured calls after eight warmups. An errno
or incomplete row is not a timing. Validation checks all old page patterns,
zero-filled growth, write access, and the resulting address.

Pilot, Cloud Hypervisor 8 vCPUs: with resident 16 MiB forced to move, p50,
p99 and maximum were 195.576/335.027/422.901 µs on RustOS and
24.827/45.836/48.391 µs on Linux. With untouched 16 MiB the corresponding
p99s were 15.229 and 3.517 µs. A single matched pair is not evidence of
repeatable worst-case scheduling. RustOS relocates leaves and frame claims
rather than copying their contents. Linux can also transfer suitably
aligned subtrees in one operation ([v6.12 page table movement](https://github.com/torvalds/linux/blob/v6.12/mm/mremap.c)).
Subtree transfer cannot simply bypass RustOS's exact virtual-address-keyed
frame ownership or its TLB reclamation barrier.

## Current PT-span mover

Use `python3 tools/bench/summarize-mremap.py OUT` after a complete
`3 8` Cloud Hypervisor run. This checks every expected exit, guest receipt
and all 12 ordered cases, not just the first pair. The earlier paired snapshot (`docs/benchmarks/cow-2026-12-20.md`)
was removed 2026-12-29 (see git history); keep the distinction between in-place and resident moves.
The following experiments predate this implementation.

## Three paired boots: table-walk cache experiment

At 16 MiB resident forced relocation, the p50/p99/worst-call values in µs
were 197.660/392.074/474.508 (reference RustOS), 155.330/345.857/414.686
(candidate), and 24.806/38.341/168.315 (Linux). p50 and p99 are medians
of per-boot values; max is the largest of all measured calls. Candidate
and reference used identical signed userspace, storage, probe and VMM;
only the signed kernel changed. Both native relocation witnesses passed.

The candidate caches source/destination page tables per 2 MiB block and
retains frame-claim checks, rollback and the shootdown. It was not selected
as a default: for untouched 16 MiB relocation p99 was 17.002→20.028 µs
and max 19.847→53.290 µs; some in-place tails also moved. The small
resident win does not close the Linux gap or establish tail safety.

`PERF_GAP_PROBE=mremap-crowded` uses the same timed workload with 128
unrelated alternating-permission VMAs held throughout. It tests
range-query scaling independently of resident PTE movement. Three
pairs put the untouched 8 KiB in-place p50/p99 at 6.472/6.752 µs before
a bounded overlap query, 1.744/3.036 µs after it, and 1.463/2.635 µs
on Linux. The largest resident 512 KiB move in that candidate grew
from 99.527 µs to 1.019 ms despite better p99; this is not a claim of
uniform tail improvement.

## Fallible snapshot follow-up

The private range-snapshot extension replaces normal allocation in the
range visitor and old-gap list with checked growth; failures return
ENOMEM before the operations requiring the prepared list. Three
successful same-ELF B/R/Linux boots per arm validated every one of the
12 cases (128 samples each), with only the private signed kernel changed.
For a 16 MiB resident move, RustOS p99/max were 421.318/2,443.631 µs
before, 367.146/641.710 µs after, and 48.110/61.345 µs on Linux.
Do not pool with the previous range-only or PTE-lookup trial. Three small
mapping maxima increased, including 8 KiB resident move max
16.140→31.258 µs. The candidate was not applied.
