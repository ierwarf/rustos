# UDP POLL_BATCH across four guest CPUs

The same x86-64 ELF uses ordinary Linux `SYS_poll` on RustOS and Linux.
It binds 16 fresh nonblocking UDP sockets to an exact loopback port schedule,
then validates 2/16/64/512 observations, including duplicate descriptors,
write readiness, datagrams, and empty reads. Each row has 32 warmups and 1,024
samples; every return count and `revents` is checked. A payload drain verifies
the datagrams; a separate 8 ms quiet poll checks no spurious events and at
least 7.5 ms elapsed. Outcomes with wrong masks or incomplete samples remain
in the raw evidence but are not accepted. There is no timed storage I/O.

On RustOS the probe reports four online CPUs, the same sysconf basis netd uses
to configure four shard owners. For fresh UDP sockets, bind migrates to shard
`1 + FNV1a(port.to_be_bytes()) % 3` before attaching its RX ring; the parser
checks the full greedy port sequence, including shards 1–3. `POLLPRI` is outside
the UDP attached ring's supported masks, so the kernel routes these INET
descriptors to the netd provider. Two or more entries go to
`NETD_IPC_OP_POLL_BATCH` (0x8006); only single-socket setup can use POLL_ONE.
The source witnesses are [netd topology](../../services/netd/src/sharding.rs),
[UDP bind migration](../../services/netd/src/inet_datagram.rs),
[UDP ring mask gate](../../kernel/compat/src/user/syscall/linux/stream_tx/udp.rs),
[poll routing](../../kernel/compat/src/user/syscall/linux/service_ops/poll_epoll.rs)
and [provider wire construction](../../kernel/compat/src/user/syscall/linux/service_ops/vfs_socket.rs).
This establishes the selected route and bind fixture, not runtime telemetry
for each command. Optional `--diagnostics` with a separately profiled signed image
reports only existing expiry witnesses tied to the test process. Zero sampled
expiries is not proof of zero timeouts. An empty zero-time poll can return zero
after an expired provider scan, and profile timings are a different cohort.

## One steady candidate and its Linux reference

From the repository root, use a fresh short output name (`build/pb4-c1` here).
The runner takes `build/perf-gap-kvm.lock` itself (or an existing shared lock
selected with `PERF_GAP_NIGHT_LOCK`); do not wrap it in a second lock. A busy lock returns 75 before compilation. Do not run while
another host workload is likely to disturb the result.

```sh
cd ~/rustos
img=$(cat build/overnight-2026-12-19/pager-refill-image.path)
PERF_GAP_PROBE=netd-poll-batch PERF_GAP_LINUX_VMM=qemu \
  bash tools/bench/run-perf-gap.sh build/pb4-c1 "$img" - 1 4
```

The run executes Linux first, then RustOS. Linux is a diskless four-vCPU
QEMU/KVM guest with the same ELF and the selected RustOS image's dynamic
loader and libc. PID1 mounts proc, raises loopback, verifies affinity is
exactly four CPUs, and records exact child success. Linux application online
count must also be four. Linux boots the existing DVM Linux kernel: its
*Cloud Hypervisor* topology is known to report one CPU despite a larger
configured count, so it is not an SMP control. For a same-VMM run set
`PERF_GAP_LINUX_VMM=ch` and `PERF_GAP_LINUX_KERNEL` to an independently
verified x2APIC-enabled benchmark Linux kernel. PID1 and the probe still
require four actual CPUs; the kernel and VMM digests accompany the result.
The QEMU comparison is directional across VMMs, and even a same-VMM run
keeps different Linux and RustOS boot workloads.

RustOS uses the chosen signed image, four vCPUs, 6144 MiB guest RAM, and the
standard GUI/DVM network recipe. Its default DVM memory is 2048 MiB for this
runner. The runner preserves the signed image's complete C: overlay including
WayClick and installs only the probe package. An explicit private scratch
disk is created from the signed image for each RustOS boot. Linux neither
creates nor attaches that disk. Neither run uses the default writable RustOS
disk nor rewrites the signed boot images. Short paths avoid the Unix socket
path limit. The RustOS wrapper must succeed and the installed probe and
WayClick must match byte-for-byte when extracted from C:, in addition to a
valid fresh result transcript. Runner exits, samples, validation and raw
logs are retained for both sides. Check available disk space before booting.

## Isolated RustOS netd A/B (later)

Build a separate signed reference and candidate from isolated source snapshots.
Use the same surrounding kernel, services, DVM, signed-image ABI, and C:
overlay; record the exact old/new netd ELF hashes. Never revert the live
working tree to build the reference. The currently archived overnight
readiness, lifecycle, input, and pager images all have the same netd ELF,
so comparing any two of those does not isolate the handler change.

```sh
PERF_GAP_PROBE=netd-poll-batch PERF_GAP_SIDES=rustos \
  PERF_GAP_REFERENCE_IMAGES="$old_signed_image" \
  bash tools/bench/run-perf-gap.sh build/pb4-ab "$new_signed_image" - 1 4
```

The runner rejects identical netd ELFs or mismatched libc, VMM, and C:
overlays. For A/B repeat at most three boots per arm if needed; even-numbered
pairs reverse order. Keep each boot separate, retain failures as evidence,
and report p50/p99/max and count at or above 1 ms for each mask and size.
