# 2026-12-19 overnight performance investigation

These are measurements from identified developer images, not a claim about
public releases. Unless a row says otherwise, the comparator was the same
64-bit ELF in both guests, on 8-vCPU Cloud Hypervisor on one host. A candidate
is separate from the working tree until explicitly listed as applied. Three
boot results use the median of per-boot p99s and the worst maximum, not the
median of maxima. Device emulation and host scheduling are part of the
observed wall time. Input injection to completion is not a measured physical
keyboard-to-photon latency.

## Working-tree changes validated so far

| Area | Change | Evidence |
| --- | --- | --- |
| [Kernel-local poll](../../tools/bench/poll-local.md) | Pin small descriptor batches under one state lock; test readiness outside it; require valid `revents` copyout. Netd routing stays separate. | 3 matched boots each: 512 dispersed/empty entries p99 117.499→40.947 µs, max 8,093.841→189.214 µs; Linux 16.641/18.555 µs. One ready/dirty condition had a worse max. All 742 compat tests passed. |
| Completion IPC | Remove the process-wide fallback switch inferred from wait duration; keep bounded hints and authoritative result RPCs. | 76 svc-runtime tests, loader release check, 8 completion-pool and 20 lane-P2 concurrency tests, six exhaustive lane-P2 cases. No claimed exec speedup. |
| Fork/VMA custody | Validate exact live caller and actual VMA owner under one process-state lock, including borrowed vfork MM. | 2 vfork, 38 VMA, 7 fork compat tests; 24 static checks; actual negative controls for both omitted checks killed. |
| Pager reserve | Scrub an unpublished fault frame before returning to the zeroed reserve, including cancelled grants. | Native scrub ordering, actual grant-claim/cancel Loom and Shuttle, and scrub bypass negative control. |
| VMA discard custody and PTE removal | Reuse the VMA range hold during discard. Withdraw only the exact physical frame and role seen at preflight; invalidate the TLB before reclaiming the successfully removed prefix. | 39 VMA and 9 compat tests for custody, 4 Loom/Shuttle cases and one negative control; 241 MM tests and 2 killed mutants for PTE removal. The separate table-lookup cache was not applied. |
| GPU benchmark evidence and CI gate | Record max separately from p99; inventory the committed virgl span, transfer and fenced publication paths explicitly. | Four parser tests, real old-log replay, 30 reviewed source scopes passed. An extra transfer injected into the fenced batch was rejected. No rendering change implied. |
| UI console focus | Keep changes within the real console grid; avoid rebuilding unrelated pixels. | Native 1080p focus p99 1.558→0.630 ms, max 1.593→0.823 ms. This is not input-to-display latency. |
| Win32 notifications | Exact-key notification lookup rather than scanning unrelated waiters. | Native match p99 271→201 ns, max 5,440→4,468 ns; miss 191→41 ns, max 4,579→4,148 ns. |
| Process CPU accounting | Carry exact retired and joined thread time into process accounting. | Matched 20 ms worker: process CPU time RustOS 20.106 ms / Linux 20.105 ms; previously RustOS 0.066 ms. |
| Private futex ABI | Use readable, not necessarily writable, memory for a private WAIT expectation read. | Signed same-guest RustOS/Linux matching EAGAIN and timeout cases; PROT_NONE still EFAULT. Not an across-workload speed claim. |
| Fork CPU affinity | Carry the calling thread's actual CPU mask and placement start through child publication; never look it up via a bootstrap hint. | Signed matched guest replay: exact masks and first observed CPU in 256/256 RustOS and 256/256 Linux children (128 leader, 128 nonleader); baseline masks 0/256. Three scoped mutations killed. This does not fix the independent pre-reservation refusal in the COW case. |
| Raw Linux wait ABI | Match timeout copyback and interrupted poll readiness semantics while retaining the current deadline policy. | Exact signed RustOS and Linux arms agreed on read-only and writable timeout cases, interrupted remaining time, cleared poll revents, and unchanged epoll timeout. The baseline in the ABI-only cohort failed before the benchmark at a graphics fence; raw baseline mismatches were independently reproduced in the prior signed comparison. No latency improvement is inferred. |
| D-Bus candidate routing | Resolve in the current bus namespace by exact unique-name key instead of traversing peers. | Native 128th-name p99/max 712/8,205→111/671 ns. First-name maximum and missing-name maximum worsened in the microbenchmark; no guest speedup inferred. |

## Findings that guide the next candidate

- [Fork/COW](../../tools/bench/cow-fork.md): the v3 16 MiB resident
  sweep measured RustOS p99/max 113.317/132.462 ms versus Linux
  8.368/8.591 ms in one pair. Separately, 590 of 768 RustOS children were
  first observed off CPU 1, versus 0 on Linux. Revision 3 pinned only
  children first observed off CPU 1; it did not prove a one-CPU mask
  throughout every sweep. Revision 4 always pins and verifies that mask.
  The old timings are not pooled with v4. One v3 experimental child
  failed a combined CPU/time invariant; a diagnostic now separates the
  scheduler CPU from monotonicity of the thread clock.
  One signed v4 A/B/Linux trial completed with 768 verified masks in
  each arm. Keeping the wired reserve first and removing only redundant
  fallback initialization changed resident 16 MiB p99/max from
  136.901/144.384 to 120.864/169.400 ms; Linux was 8.343/8.439 ms.
  The candidate was not applied. First placement still differed from
  CPU 1 in 566 of 768 baseline children; Linux had none.
- [Sparse MM](../../tools/bench/mm-protect.md): with 256 explicit writes
  into 16 MiB, RustOS `MADV_DONTNEED` p99/max 302.837 µs/7.997 ms
  versus 49.052 µs/91.851 µs. The residency probe observed 4,094 versus
  256 pages; this comparison kernel had THP disabled. The dense case
  instead favored RustOS p99 (253.504 vs. 473.657 µs).
  In a separate three-boot policy experiment, disabling huge-page
  publication reduced sparse discard p99/max 489.947/1,173.886→
  387.105/434.272 µs (Linux 34.685/38.111 µs). Dense read-only protection
  max worsened 48.751→231.523 µs. The global disable was not applied.
- [Exec](../../tools/bench/launch-entry.md): the 132-sample phase join
  finds several independent waits. Of 46 measured calls past 2 ms, 17
  were dominated before loader entry, 14 between prepared image and
  final caller POLL, 11 after final POLL, and four in main or interpreter
  snapshot waits. The separately verified pre-exec-to-entry cohort measured
  RustOS p99/max 15.641/16.155 ms versus Linux 0.809/0.855 ms. This is not
  a Chrome launch workload.
- UI: the fresh signed 128-event phase trace joined four events to
  measured slow scene turns. The 40.870 ms rebuild had 21.460 ms desktop
  preparation and 9.912 ms window preparation. Residency samples from two
  atlas areas were already resident; no blanket prefault was adopted.
  The fused opaque-copy prototype improved host p99 8.123→3.431 ms and
  max 8.952→4.275 ms for full 2880×1800 updates with identical pixels
  and row damage. Guest-level input benefit is not implied.
- MM unmap table-cache prototype: the 16 MiB untouched discard improved,
  but dense discard max rose from 2.251 ms to 25.729 ms across the matched
  cohort. The cache was excluded; only the separately verified withdrawal
  correctness change was applied.
- [GPU matrix](../ai/performance/gpu-matrix.md): three matched signed
  RustOS boots per arm and three native Radeon runs. For 1024² read,
  p99/max changed 4.668/7.212→2.540/3.432 ms, versus native
  0.388/0.670 ms. The 1024² copy maximum rose 0.506→1.038 ms and
  the 512² upload maximum also rose; the GPU candidate was withheld.
- GPU ioctl staging: the typed upload/overwrite candidate passed 26
  focused native tests and both signed kernel-only GPU smoke arms passed
  all 13 render-node checks. That candidate used the old source-cost
  inventory and was not applied. The inventory for the committed kernel
  now passes locally; this is separate from the unpromoted staging change
  and does not certify a candidate's latency or costs.
- Return scheduling: two matched timer cohorts and a separately valid
  candidate-only trace show the duplicate return scheduling no longer
  dominates the late samples. 250 µs sleep p99 improved in both matched
  pairs (307.894→87.201 and 2,135.573→29.513 µs); 1 ms sleep max worsened
  in one pair (172.804→2,853.158 µs). One control did not reach the probe,
  and a replacement candidate exited on a benchmark validation check.
  The separate diagnostic ELF completed all three arms, but 1 ms sleep
  overshoot p99 was 94.408→9,903.608 µs (Linux 71.454 µs).
  Do not pool the ELFs or promote the candidate.
- [Wait timespec](../../tools/bench/wait-timespec.md): private precise
  deadlines put one-empty-pipe 50 µs ppoll at p99 97.422 µs vs. baseline
  1056.937 µs, Linux 117.240 µs. Some long maxima worsened; precision
  and the scheduler tail remain independent checks.

## Additional matched and rejected cases

- [Mapping relocation](../../tools/bench/mremap.md): a signed private
  range-snapshot candidate reduced resident 16 MiB move p99/max from
  436.596/8,098.741 µs to 330.328/429.052 µs; Linux was
  44.644/64.631 µs. Neither that experiment nor the isolated lookup-cache
  variant establishes Linux parity or an adopted final implementation.
  The fallible range-snapshot variant completed all nine exact boots
  (three each B/R/Linux, 12 cases of 128 samples per boot). Resident 16 MiB
  move p99/max improved 421.318/2,443.631→367.146/641.710 µs; Linux was
  48.110/61.345 µs. The median per-boot p99 fell in all 12 cases, but three maxima
  rose: 8 KiB untouched in-place 24.727→26.850 µs, 8 KiB resident move
  16.140→31.258 µs, and 512 KiB resident in-place 25.007→29.014 µs.
  The signed pair differs only in the kernel payload and this is not an
  adoption of the snapshot or a statement about unchanged current paths.
- [FAT fsync isolation](../../tools/bench/vfs-fsync-tail.md): dedicated
  completion let the same-volume open finish with p99/max
  15.722/275.550→3.934/6.380 ms during an fsync. Idle fsync p99
  rose from 5.767 to 16.944 ms, so the policy was not enabled.
- [Netd poll](../../tools/bench/netd-poll-batch.md): a later diagnostic
  completed all six attempts without mismatched readiness. In that
  diagnostic, 512 ready descriptors' p99/max changed
  297.426/984.662→259.746/343.402 µs. The original failure (one wrong
  outcome out of 1,024) was not reproduced or proven fixed. This is a
  deliberately forced provider path, not a claim about every socket.
- [Unix ancillary handles](../../tools/bench/unix-rights.md): one matched
  sequence-packet case with 32 descriptors completed with exact descriptor
  order, close-on-exec flags and verified payload; receive p99 was
  2.304 µs on RustOS and 7.675 µs on Linux. The no-rights stream case did
  not show the same advantage.
- Bench completion: the collector requires one exact successful exit
  of perfmore and the staged executable, not only successful VM boot.
  It correctly rejects both failed COW v3 logs on archive replay.
  Revision 4 is reported only against matching revision 4 runs.

## Boundaries

At 08:55:29 KST the final local PR profile sealed 45 artifacts (confirmed
against the exact tree by a second digest check). It included 33 TLA+
models, 742 separate kernel compatibility tests, 928 registered Ring 0/3
tests, the Loom/Shuttle/herd7 triangle, 84 Linux ABI comparisons with no
divergences, and 242/242 selected implementation mutations killed
(3 executed, 239 exact-evidence reuses; 1,654 rows outside PR scope).
The prior 08:43 run executed 88 of those controls before the final cleanup
and ordering-annotation changes. The optional VM runtime trace was stale
and was not counted. The four PTE ordering annotations are documented
in source; the closing source contract check reported no ordering warning.
No claims of a 1 ms input p99, across-the-board Linux parity, or
production push follow from these tests.

## Closeout rechecks

- The fourth epoll comparison reproduced same-CPU improvements but also
  showed cross-CPU 0→1 p99/max rising from 21.540/3,991.968 µs to
  280.004/5,979.636 µs. The ordering candidate was not applied.
- The exact waitset cleanup candidate passed 743 compat and 17 concurrency
  tests and killed the stale-cleanup mutant. In the repeated 512-way
  empty poll, its p99/max were 39.674/125.926 µs versus reference
  35.587/49.853 µs. The earlier run also regressed. It was not applied.
- The opaque desktop candidate passed the isolated native byte/damage
  checks and the signed early-service comparison. The strict VM control
  exported 128 successful completion and handoff samples, but not the
  corresponding 128-detail terminator. It was excluded before comparing
  guest candidate performance. Five earlier accepted same-candidate runs
  had input-consume to DVM completion median per-boot p99 29.906 ms and
  worst max 347.164 ms. Neither cohort proves physical input-to-display
  p99 or the requested 1 ms target.

- In the fresh 16 MiB residency-only pair, 16 page writes populated
  3,612 pages on the reference, 252 with huge-page publication disabled,
  and 16 on Linux. For 256 writes, the RustOS arms both had 4,094 pages
  versus 256 on Linux. Huge publication explains part of the amplification,
  not all of it. This comparison alone does not distinguish the remaining
  folio or fault-publication effects.

## Checkout disk footprint

One read-only measurement during the investigation: about 191 GiB in
`build/`, 49 GiB in `target/`, and 58 GiB under `driver-domains/`
(about 30 GiB in ignored `driver-domains/linux/out/` and 28 GiB in
`driver-domains/linux/out-sim/`). The regenerable Rust
`target/debug/incremental/` cache alone was about 25 GiB. `.git/`
occupied 183 MiB. The current tracked-file set totals 412.87 MiB of logical
file contents, of which 362.88 MiB is `vendor/`. These are different
measurements (allocated directory blocks versus tracked logical bytes).
Local cleanup should target closed, regenerable outputs, not Git history.
Signed images and benchmark receipts are not interchangeable with compiler
incremental caches; do not blanket-remove these directories.

The default cleanup script previously treated an entire mixed
evidence/cache directory as a cache. An isolated negative fixture proved
it erased both ABI and Shuttle summaries and a Shuttle result. The updated
script targets the Wine prefix and the Shuttle compiler target instead,
checks for QEMU and Cloud Hypervisor when considering old VM scratch, and
refuses symlink-redirected paths. The temporary fixture exercises dry-run,
deletion when idle, and preservation of evidence and active VM scratch.
The broad cleanup command was not run against this checkout.
