# VFS open tail during an unrelated fsync

This measures a case not covered by the isolated disk throughput and namespace
suites: an `openat` on an existing, warmed file while an independent thread
does 64 KiB positional writes and `fsync` on a preallocated regular file on the
same volume. The append/extension/rename and shared-mapping contracts are not
part of this workload.

Each run measures 160 warm opens without test-writer load (half before and half
after the mixed phase), 160 alone write/fsync cycles, and 160 mixed cycles on
eight reused 64 KiB offsets. The foreground times only the open; it closes the
FD outside that timer. The writer's `pwrite` and `fsync` have separate timers.
The mixed phase has one write and one open per round: the writer publishes a
user-space marker immediately before invoking fsync, then the foreground tries
one open. The raw nanosecond timestamps cross-check how many opens actually
began inside the observed fsync call window. This bracket includes dispatch
and scheduling, not just device work. Report all mixed opens and the observed
overlap subset separately; a subset with fewer than 100 samples does not
support a useful p99 comparison. Neither success nor `fsync` timing proves
power-loss durability. The probe validates all byte patterns before declaring
a run complete.

## Same-ELF paired guests

Use the existing signed-image and seed requirements in [perf-gap.md](perf-gap.md).
Do not use the live writable VM disk. The runner makes one private sparse
copy (or a reflink) and requires free space for the seed's allocated extents
plus 256 MiB headroom. Fixtures use under 1 MiB and are deleted after the run.
Run under the same host conditions with the same guest CPU count:

```sh
SIGNED=build/<signed-image-directory>
SEED=build/kvm/rustos-os.img
PERF_GAP_PROBE=vfs-fsync-tail HOLD=45 bash tools/bench/run-perf-gap.sh \
    build/vfs-fsync-tail-paired "$SIGNED" "$SEED" 3 8
python3 tools/bench/summarize-vfs-fsync-tail.py build/vfs-fsync-tail-paired
```

Use `PERF_GAP_SIDES=linux` or `rustos` to schedule one side independently;
record matching ELF hashes before comparing. Reuse the same data-disk
layout, but these guest paths are not identical (RustOS uses the DVM storage
provider, while Linux uses the direct guest block interface). This is not a
physical-passthrough comparison. A RustOS debug log without a verified clean
probe exit, a Linux init log without a clean child exit, or a partial/incorrect
sample sequence makes the run inadmissible.

## Cross-namespace control

Run this as a separate cohort and retain the original same-volume outputs:

```sh
PERF_GAP_PROBE=vfs-fsync-tail-cross-namespace HOLD=45 bash tools/bench/run-perf-gap.sh \
    build/vfs-fsync-tail-cross-namespace "$SIGNED" "$SEED" 3 8
python3 tools/bench/summarize-vfs-fsync-tail.py build/vfs-fsync-tail-cross-namespace
```

The writer still overwrites and fsyncs the preallocated C: FAT32 file. The
timed foreground instead opens a warmed sentinel at an **absolute**
`/dev/shm/…/sentinel` path; Linux init mounts a dedicated tmpfs there.
The run verifies the data in both sentinel files and the writer's file, and
requires filesystem magic for FAT and tmpfs. The summary refuses mixed
profile tags and still requires clean probe and guest runner exits.

> **Status note:** After unifying `/dev/shm` under Ring 0 `kernel_vfs::tmpfs`
> (eliminating the previous split-brain between absolute `/dev/shm` and
> `dirfd`-relative `/dev/shm`), absolute `/dev/shm/…/sentinel` opens on
> RustOS now stay in Ring 0 and **no longer enter `vfsd`**. RustOS currently
> mounts no other writable `vfsd`-owned tmpfs (`/tmp`, `/dev/shm`, and `/run`
> are all owned by `kernel_vfs::tmpfs`, while `/partitions` is only a
> 64 KiB / 32-inode `0o755` drive-letter carrier). Until a dedicated
> `vfsd`-owned namespace is chosen for this probe, treat any new RustOS
> `vfs-fsync-tail-cross-namespace` run as a Ring-0 tmpfs check rather than a
> `vfsd` receive-turn isolation test. The Dec 19 baseline below predates the
> `/dev/shm` unification.

If the cross-namespace opens still track the end of FAT fsync, physical
same-disk contention alone cannot explain that coupling. A clean result here
does not distinguish the same-volume's in-memory FAT lock from deeper media
contention. Neither result proves the exact stage time inside vfsd.

## Native Linux smoke (not a paired comparison)

Use a private directory on the filesystem to inspect, not a data directory
during typical activity:

```sh
mkdir -p build/vfs-fsync-tail-host
cc -O2 -Wall -Wextra -Werror -pthread tools/bench/vfs-fsync-tail-probe.c \
    -o build/vfs-fsync-tail-host/probe
build/vfs-fsync-tail-host/probe --host build/vfs-fsync-tail-host \
    > build/vfs-fsync-tail-host/native.samples
python3 tools/bench/summarize-vfs-fsync-tail.py \
    --host-log build/vfs-fsync-tail-host/native.samples
```

## Dec 19: same-volume baseline and isolation control

With the same ELF and scratch FAT32 layout, three runs per side passed
workload and boot acceptance. Both launches requested 8 vCPUs, but the same
Linux Cloud Hypervisor runner later reported only one online processor;
these are not topology-matched scores. The original per-cohort mixed-open
p99 medians were 11.041 us on Linux and 15.325 ms on 8-vCPU RustOS. On RustOS the per-boot
p99s ranged from 9.824 to 196.640 ms. Of 478 opens observed starting
inside the RustOS fsync bracket, 452 returned within 100 us after fsync
returned. On Linux, all 480 overlapping opens returned before fsync did.
This shows foreground queueing behind the sync; it does not separate
VFS writeback, storaged admission, scheduling, and the DVM device barrier.

Linux FAT also waits for the device after its FAT metadata writeback
([Linux FAT fsync source](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/%2B/161ab30da6899f31f8128cec7c833e99fa4d06d2/fs/fat/file.c)).
Do not replace that durability edge with an earlier acknowledgement.
The cross-namespace profile changes only the foreground fixture to a
verified tmpfs on a separate volume. It tests whether even operations
that need no FAT media wait behind the same RustOS VFS receive turn.
