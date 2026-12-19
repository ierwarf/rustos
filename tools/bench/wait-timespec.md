# Raw wait timespec precision

`PERF_GAP_PROBE=wait-timespec` compares ppoll with no FDs or one empty
pipe, and epoll_pwait2 with that pipe registered. It tests 0, 50, 250
and 1000 µs, with 128 samples per case pinned to CPU 1. The probe
rejects an early return, invalid ready/timeout behavior, wrong epoll
data, or a malformed timespec returning anything other than EINVAL.
No signal or remaining-time writeback behavior is asserted.

Use the 8-vCPU Cloud Hypervisor configuration and explicit SMP Linux
kernel. The summary requires successful guest/application exits and a
full corpus. `summarize-wait-timespec.py OUTPUT --reference --boots 3`
uses medians of the per-boot p50/p99 and retains the largest measured
call, not the median of maxima. Linux's scheduler and timer slack are
part of its measured syscall path.

The private kernel comparison that removed upward millisecond rounding
put the 50 µs one-pipe ppoll p99 at 97.422 µs versus 1056.937 on the
reference and 117.240 on Linux. For epoll_pwait2 the same figures were
88.546, 1048.472 and 117.039. Maxima still differed: a 1 ms no-FD
ppoll reached 29.585 ms in the candidate. Accuracy and tail behavior
must therefore be evaluated separately.
