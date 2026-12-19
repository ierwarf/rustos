# Local Unix message and descriptor transfer

`PERF_GAP_PROBE=unix-rights` runs one ELF on RustOS and Linux. It measures
sendmsg and recvmsg separately through a same-thread, nonempty AF_UNIX
connection, with STREAM or SEQPACKET and 0, 1, 8, or 32 pipe descriptors.
The no-rights control has 1-byte and 128-byte payloads. Each of 20 rows
has 1,024 timed samples after 32 warmups. Receipts check payload, descriptor
count, flags and CLOEXEC on all calls; verified additional test messages
check actual pipe identity and descriptor order. Descriptor close and
control validation are excluded from the timing.

In the first comparable 8-vCPU boot pair, SEQPACKET receive with 32
descriptors had p50/p99/max 2.154/2.304/11.803 µs on RustOS and
5.019/7.675/31.669 on Linux. The ordinary stream 1-byte receive had similar
p99s of 1.583 and 1.502 µs, but maxima of 107.922 and 11.451 µs. No
cross-process, blocking wait, remote provider, or Chrome result is implied.
