# Absolute timer deadline probe

`PERF_GAP_PROBE=timer-deadline` compares blocking absolute
`clock_nanosleep` and one-shot absolute `timerfd` on the same 8-vCPU Cloud
Hypervisor Linux/RustOS topology, with one exact executable pinned to guest
CPU 1. Timed delays are 50, 250 and 1000 µs. Each row uses 512 actual
completions in counterbalanced blocks, with per-block warmups discarded.
A deadline passed before arm return is counted rather than silently removed.

Overshoot is the observed return time minus the requested deadline; the
separate `timerfd` arm time excludes the wait. Default requested timer slack
is printed. Linux sleep may have nonzero slack, so sleep results must not be
read as equal-slack kernel comparisons. Timerfd measures the complete block
and wake path, not the timer interrupt in isolation. Both summaries report
p50, p95, p99 and the actual largest call; the three-pair aggregate preserves
the largest call even when its boot p99 is small.

See the upstream [timerfd interface](https://man7.org/linux/man-pages/man2/timerfd_create.2.html).

## Phase attribution (diagnostic builds only)

Three matched boot pairs completed 3072 samples per arm per boot. A private
RustOS kernel joined user-requested deadlines to its first due observation,
wake publication and first physical claim. Absolute deadlines with no exact
match were not assigned a cause. One 1 ms timerfd returned 9.124 ms late,
with 9.116 ms between publication and claim; the first due observation
was only 2.415 µs after its deadline. A 50 µs sleep returned 7.510 ms late,
with 7.502 ms after physical claim and 1.166 µs before due observation.
A physical claim is not yet a return to userspace; this last interval may
include kernel continuation and a later dispatch. Neither sample supports
attributing its millisecond-scale delay to the timer expiring late.
