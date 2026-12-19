# Anonymous protection and discard

`PERF_GAP_PROBE=mm-protect` runs the same ELF on each guest, pinned to
CPU 1 of the matched 8-vCPU Cloud Hypervisor topology. It times the
raw permission-narrow, permission-restore and `MADV_DONTNEED` calls
separately on 64 KiB, 1 MiB and 16 MiB private anonymous mappings.
Each has untouched, every-16th-page write, and every-page write cases.
Each of the 27 cases has 128 samples after four warmups. The byte checks
and initial writes are outside the timing span. The fixture verifies
that a read-only transition preserves data, restored writes work,
discarded data becomes zero, and both neighboring pages stay intact.
It does not attempt an expected-fault write through read-only memory.

`tools/bench/summarize-mm-protect.py OUTPUT` requires complete, successful
boots (three per arm by default), takes the median of per-boot p50/p99,
and retains the worst maximum. The stride describes explicit stores,
not the number of resident pages. A pager may also install untouched
neighbors; compare actual residency before attributing a difference to
PTE traversal or frame reclamation.

On the baseline signed RustOS/Linux comparison, 16 MiB with one write
per 16 pages took 302.837/7997.281 µs (p99/max) to discard on RustOS and
49.052/91.851 µs on Linux. With every page touched, the same call took
253.504/1629.007 µs and 473.657/1142.318 µs respectively. The sparse
comparison must therefore be diagnosed separately from dense throughput.

A follow-up residency diagnostic found 4,094/4,096 resident RustOS
pages after 256 first writes versus 256 resident Linux pages for the
same mapping shape. The explicit Linux comparison kernel had
`CONFIG_TRANSPARENT_HUGEPAGE` disabled. Its default three diagnostic
rows completed, but it refused the optional `MADV_NOHUGEPAGE` arm with
EINVAL. Do not interpret the current sparse timing gap as raw revoke
throughput with matched backing counts.

## Disable huge-page publication: bounded experiment

Three matched 8-vCPU RustOS reference/candidate and Linux boots completed.
The only altered early-system payload was pagerd's compiled policy; all
other 25-entry archive contents were verified against their expected hashes.
The candidate turned off huge-page publication without changing the
ordinary small-page fault-around width.

With a store every 16 pages in 16 MiB, discard p99/maximum fell from
489.947/1173.886 to 387.105/434.272 µs; Linux measured 34.685/38.111 µs.
Dense read-only protection maximum rose from 48.751 to 231.523 µs, and
untouched 16 MiB discard maximum rose from 7.815 to 43.382 µs.
The global disable was not adopted. The experiment does not establish
how many base pages the small-page fault-around policy published in the
candidate; residency is diagnosed separately.
