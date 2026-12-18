# RustOS/Linux performance-gap suite

Run from a development checkout with KVM, the ordinary xtask development
artifacts and verified DVM kernel, plus a **prebuilt signed RustOS image** with
its `image/` and `artifacts/` directories. The seed OS disk must have the
RustOS development GPT layout, with its FAT32 data volume at entry 2. Use a new
output directory below `build/` and allow space for one private copy of the
seed. For example:

```sh
bash tools/bench/run-perf-gap.sh \
    build/perf-gap-example build/signed-image build/os-seed.img 3 8
python3 tools/bench/summarize-perf-gap.py build/perf-gap-example
```

The runner does not rebuild either OS or use the live VM's writable disk.
It boots the same Cloud Hypervisor on both sides with the same boot CPU count
and RAM allocation, and alternates ordering. The RustOS desktop and Linux
driver domain are up; the Linux control runs only the initramfs and benchmark.
Linux uses a tmpfs mount at `/tmp`. Both sides see the scratch FAT volume, but
the product I/O paths differ (Linux virtio-blk versus RustOS through its
driver domain). Results are about that topology, not physical passthrough.

The same ELF is copied into each guest; Linux loads the runtime glibc and
dynamic loader from the signed-image staging tree. Latencies are wall-clock
monotonic nanoseconds. Setup and input/output verification are outside the
timed section except where they are expressly part of the case (e.g. create
and deliver an inotify event). The reported p50/p95/p99 are computed per boot;
the summary compares the median of the boot p50s, not pooled iterations.

- Namespace: repeated missing-name lookup, create+close+unlink, rename,
  directory creation event via inotify, and complete enumeration of 16/256
  named entries with 1/16 KiB user buffers. The per-sweep timer sums only
  getdents64 calls, including EOF; the result verifies every filename once.
  The number of syscalls per sweep is recorded independently.
- Network: new unbound IPv4 UDP/TCP sockets, final descriptor close, the
  compound create/close workload, complete UDP bind and TCP listen lifecycles,
  and bound-socket name/receive-buffer
  queries. The separate socket and close samples come from their own
  create/close repetition, not a subtraction of quantiles. A successful
  foreground close is not proof of provider-side retirement time.
- Memory: populated anonymous memory at 4 KiB, 1 and 16 MiB; read-only
  mprotect (reset outside timing), mincore with all residency bits checked,
  and MADV_DONTNEED with zero first bytes verified on refault.
- Random: blocking-flags-zero getrandom with exact returned byte counts from
  32 B through 64 KiB; this is not a randomness-quality test. getpid is a
  rough low-cost timing reference, not a calibration factor.

The final untimed contract checks verify SO_RCVBUF updates through a dup'd
descriptor, partial copy size and default value after reopen, plus mincore
on untouched and touched anonymous pages, retained PROT_NONE and a true
unmapped hole. Fault-around may populate pages adjoining the touched page;
that is not a failure. The final child exits nonzero if any of these checks
fails.

`PERF_GAP_SIDES=rustos` or `linux` runs just one cohort (use the same source
and compare the recorded ELF hashes). For a separate RustOS-only load check,
set `PERF_GAP_SIDES=rustos PERF_GAP_RUSTOS_PRESSURE=50`; do not mix those
samples into unloaded Linux/RustOS comparisons.

An errno or incorrect result is reported separately, never as fast success.
Check the two guest exit status sets, accepted run count and the raw logs.
This is a diagnostic suite, not a CI timing gate.

For an interleaved candidate/reference run, set
`PERF_GAP_REFERENCE_IMAGES=build/previous-signed-image`. The runner checks
matching runtime libraries and VMM, uses the same probe and scratch disk,
and alternates the order of the two RustOS arms for each replicate.
Run `python3 tools/bench/compare-perf-gap-paired.py OUTPUT` to require
three complete boots per arm and compare actual timings. Linux is included
unless `PERF_GAP_SIDES=rustos` is set. The crowded FAT rename case warms a
directory with 256 unrelated long names; setup and post-rename filename and
payload validation are not timed.
