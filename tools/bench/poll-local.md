# Local poll baseline

`PERF_GAP_PROBE=poll-local` runs one identical ELF on RustOS and Linux. It
tests 1, 32 and 512 entries, with an empty or readable nonblocking pipe, and
already-correct or deliberately stale caller `revents`. Each timing row
contains 1,024 completed calls after 32 warmups. The probe checks all
`fd/events/revents` fields after each call, with no synchronous provider IPC.
The original cases repeat one pipe to isolate local lookups and
copyout; the current corpus also includes 32 distinct pipes. These
cases do not exercise netd waits.

The separate control passes a readable, non-writable array for an empty
zero-timeout poll. Upstream Linux writes the `revents` field even when no
descriptor is ready, and does not copy the input `fd` or `events` back
([Linux v6.12.27 implementation](https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux-stable.git/+/refs/tags/v6.12.27/fs/select.c#1018)).
The initial Cloud Hypervisor 8-vCPU pair recorded Linux `EFAULT`, RustOS
success. A strict fix check must preserve valid output and reproduce the Linux
fault through the real syscall; this fixture does not cover interruption.

For that initial boot pair, 512 empty entries with zeroed `revents` had
Linux p50/p99/max of 11.682/18.204/24.446 µs and RustOS
73.647/4,064.464/8,076.799 µs. Single-ready-entry medians were both below
1 µs. These are wall-duration samples including any host/guest scheduling.
Do not infer that the p99 gap is per-FD computation. Compare several matched
boots before adopting a performance change, retaining every admitted maximum.

## Bounded descriptor snapshot

In the v2 corpus, the final four cases distribute 512 pollfd entries over
32 distinct pipes, in addition to the single-pipe cases above. The v2
checker requires the read-only fixture to return EFAULT. This does not
assert copyout on an interrupted call.

With three counterbalanced 8-vCPU runs, the dispersed, empty, clean case
had median p50/p99 and worst call of 72.064/117.499/8093.841 µs with the
previous snapshot path, 30.266/40.947/189.214 µs with batches of at most
16 descriptors, and 11.672/16.641/18.555 µs on Linux. The candidate only
batches kernel-local lookups and releases the process-state lock before
sampling readiness; provider entries keep their original route. Linux is
still faster on large sets. Single-entry results did not improve
consistently; the dispersed ready/dirty worst call rose 144.049→168.024 µs
while its p99 fell 86.712→40.777 µs.

The bounded descriptor snapshot is the working-tree path. The separate
registry-batch follow-up stayed off-tree: dispersed empty p99 fell
37.831→35.456 µs in its cohort, but dispersed ready/clean worst latency
rose 66.985→173.715 µs.
