# netd socket lifecycle: phase attribution (2026-12-20)

Diagnostic evidence, not a seal. Local files: `build/verify/perf1220-netd/`
(`prof3`, `prof4`, `exp1` runs; `mkimg.sh`, `runpg.sh`). 8 vCPU Cloud
Hypervisor, RustOS side only, one boot per image, host shared with other
agents. The images were built from the shared tree including other agents'
uncommitted edits. Traced images (`RUSTOS_NETD_SOCKET_PHASE_PROFILE=1`) are
compared only with traced images.

Reproduce: `PERF_GAP_SIDES=rustos PERF_GAP_PROBE=socket-phases
PERF_GAP_EXACT_REAP=1 tools/bench/run-perf-gap.sh OUT IMAGES SEED 1 8`
(`socket-phases` is `perf-gap-probe.c` built with `-DGAP_NET_ONLY=1`; it adds
`*_bind`, `tcp_listen`, `*_close_bound|listening`).

## Where `socket()` goes (p50 per phase, µs, 256-create windows)

| Phase | p50 | Note |
|---|---:|---|
| kernel send -> RPC worker enqueue | 16 | one cross-CPU wake |
| handoff to lifecycle worker | 15 | second wake; only exists because the charge blocks |
| provider admission + token mint | 4 | |
| **Job charge (netd -> rootd -> kernel -> back)** | **47** | two wakes + rootd's two syscalls |
| directory/shard install + signals | 4 | not the 30 µs once attributed to "install" |
| prepare publication (broker) | 4 | |
| reply (wakes the app) | 9 | |
| total in netd | ~105 | app-observed p50 ~110-125 |

Tails: p99 ms comes from `job_rpc` (rootd busy, 1-4.5 ms), `handoff`
(lifecycle workers parked behind one such RPC) and `job_lane` (14 ms once).
Install/publish stay below 100 µs at p99.

## Experiment upper bound

With the rootd charge skipped and the create run inline on the RPC worker
(experiment only, removed): UDP/TCP `socket()` p50 125/142 -> 41/41 µs, p99
2.3/0.7 ms -> 0.10/0.28 ms. So the remaining create cost after removing the
rootd round trip is two wakes plus ~10 µs of work.

## bind / listen

`bind` handler 16-33 µs (+ IPC), `close` handler 15-28 µs. **`listen`
handler 255-540 µs**: 7 spare backlog sockets at ~55 µs each plus ~50 µs for
the primary, all `vec![0; 1.5 MiB]` memsets under the shard lock.
`tcp_stock` (inet_stack.rs) builds those sockets on a background thread.
Its effect is **not measured** (no KVM run after the change).

## Not done

* Replace the rootd Job charge with a kernel-side charge by the provider
  (see the final report): needs a new `jobs.rs` entry that assigns the
  per-provider token, broker ops, a rewrite of `provider_accounting.rs` and
  its formal contracts/mutants (`formal/implementation-mutations.tsv`,
  `contracts.toml`, `tools/ring3_provider_source_audit.py`).
* Run the charge-free create inline on the RPC worker (removes one wake).
* TCP loopback throughput.
