# Fork and process startup latency

The same ELF runs in both guests and compares an ordinary fork-only child
with a fork followed by exec of identical file bytes. It independently
reports fork return, child application entry, notification transport, and
reap. Child identity is proven by an inherited pipe and a per-iteration
token; a failed exec, receipt, or exit is not timed as a successful launch.
The initial staging copy is outside the timed sample. The first exec of a
staged file is separately reported; this is not a cold system boot.

The `launch-entry` variant stages in `/tmp`. The first comparison observed
`EOPNOTSUPP` on RustOS when the executable snapshot provider rejected the
mutable POSIX mount. Linux times in that run do not form a paired RustOS
result. The `launch-entry-fat` variant stages in the private writable FAT
app directory on both guests. This includes actual ELF/runtime initialization
for this program but not Chrome or a game launch end to end.

Version 2 also separates pre-exec timestamp to app entry from the original
fork-start to entry metric. The former includes a bounded userspace timestamp
encoding, loader work and runtime initialization; it excludes fork and the
child's initial descriptor close. In one matched 8-vCPU FAT pair, that span's
p99 was 15.641 ms on RustOS and 0.809 ms on Linux; maxima were 16.155 and
0.855 ms. The first pre-exec-to-entry interval was 8.158 vs 0.384 ms. These
are specific to this ELF and storage fixture; they are not Chrome timings.
