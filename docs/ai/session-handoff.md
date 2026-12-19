# Session Handoff

Dated resume head for genuinely open, disconnected, or unverified work.
Completed sessions and historical benchmarks prior to 2026-12-16 live in `git log`
(e.g. `git show HEAD:docs/ai/session-handoff.md`). Resume from
`git status --short`, `git log -1`, and [task router](task-router.md).

## GUI wake regression and input stutter, 2026-12-19

- Preserve the unified soft-hint wake experiment, with the existing GPU
  listener still the default. The retired eventfd design is not the experiment.
  Same signed kernel, netd and hardware profile; producer wake-cost profiling off.
- At 8 vCPU, A→B completion p99/max (ms) for four exact 128-frame pairs:
  37.163/44.408 → 13.613/13.724; 38.712/49.666 → 124.567/126.971;
  491.675/634.961 → 51.270/59.742; 343.503/347.886 → 46.226/49.391.
- The benchmark CLI caps at 8 vCPU. At 16, the signed KVM smoke entry point
  used the same GUI probe/markers; CPUs 0–15 reported online in all four
  boots. Completion p99/max (ms): 58.776/60.652 → 34.459/35.543, and
  56.437/62.175 → 60.684/63.320. Handoff p99 regressed in both pairs
  (82.190 → 106.418, 49.756 → 103.098 ms). Keep the opt-in, not a default
  promotion. The worst stalls are not exclusive to the new software hint.
- Exact baseline `RG-A3` tail: frame 30 (input 13) spent 485.274 ms after
  submit, with a matching DVM render interval of 484.589 ms. Frame 31
  (input 14, max 634.961 ms) started 166 us after frame 30 completion was
  observed; 476.493 of 476.659 ms before work overlapped frame 30 in flight.
  Frame 31 had its own 156.751-ms DVM render interval. This is not a physical
  scanout result or evidence of equivalent GPU execution time.
- `tools/bench/summarize-input-tail.py --show-tail --require-dvm --include-handoff`
  joins p99 and max to exact receipts. `RG-A4`, `Q16B1` and `Q16A2` had
  complete primary frame/handoff cohorts and missing auxiliary DVM receipts;
  do not summarize a partial DVM phase distribution.
- Raw private cohorts are under `build/r3p/evidence/` (`RG-*`, `Q16*`).

## DVM GPU execution and pointer ownership

- The CPU-to-GPU pipeline is a separate bottleneck from RustOS wake signaling.
  In the 16-vCPU signed fence lab, with the same opt-in uiserver in both
  arms, a host fence took 111.128 ms: 111.046 ms in command/fence creation,
  44 us to the callback and 37 us from callback to the used reply. Another
  took 85.416 ms, including 85.047 ms before the callback and 8 us after it.
  These are host-local operations, not cross-clock frame IDs.
- Async virgl callbacks expose a distinct backend head-of-line problem:
  ready fence 624 waited 29.230 ms before the used reply in `Y16B1` while the
  same owner drained later control commands. Async alone was not adopted:
  both paired completion tails worsened (19.025/19.198 → 23.854/30.938 ms
  and 49.369/54.946 → 61.896/63.832 ms). A completion-first experiment
  helped both pairs but retained a 276-ms maximum; this is not a stutter fix.
- With Linux fbdev off in the virtual DVM only, `fb0` disappeared and the
  measured slow `TRANSFER_TO_HOST_2D` records (>5 ms) fell from 8 and 20
  per control boot to zero; DVM KMS and serial remained live. Primary frame
  completion p99/max (ms) was 53.839/64.643 → 111.309/130.705 and
  131.000/185.647 → 49.734/118.601. One legacy handoff batch had missing
  IDs; these are independently valid primary timings, not handoff results.
  Removing that console work alone did not reliably fix the input tail.
- [Fuchsia Flatland](https://fuchsia.dev/fuchsia-src/concepts/ui/scenic/flatland/timeline)
  separates submission permission, acquire readiness, resource release and
  actual presentation. [QNX Screen composition](https://www.qnx.com/developers/docs/6.6.0_anm11_wf10/com.qnx.doc.screen/topic/manual/cscreen_composition.html)
  uses independent hardware planes when present, and [VirtIO GPU](https://docs.oasis-open.org/virtio/virtio/v1.3/virtio-v1.3.html)
  defines a cursor queue separate from slow control commands. In this tree,
  `process_cursor_queue` acknowledges cursor operations without presenting
  them. Do not claim a fast cursor plane or mark a scene fence complete
  to keep pointer movement responsive. RustOS currently bakes the pointer
  into the composited scene. A real independent cursor path needs a live
  provider capability and exact display-generation ownership, a move-only
  mailbox, verified backend support, and a legacy single-cursor fallback.
  This is an inference for RustOS, not evidence that those designs fix our
  host render fence. A cursor-plane fix would not hide application redraw
  latency, which still needs a bounded render/present scheduler.
- Bounded GPU control turns (`RUSTOS_CH_GPU_BOUNDED_CONTROL=1`) poll fences
  and publish ready replies before self-kicking the rest of the queue.
  At most 8 commands or 500 us of admission between polls; a non-preemptible
  virgl call itself may run longer. Never release a fence early. This is an
  opt-in Cloud Hypervisor source change, independent of uiserver's opt-in.
  In two crossed, same-binary 16-vCPU A/Bs (`K16*`), GUI completion p99/max
  (ms) was 127.837/157.391 → 42.641/45.308 and
  109.864/167.740 → 33.837/37.029. Handoff p99 was mixed
  (94.419 → 73.810 and 44.394 → 85.333 ms); no default promotion.
- Both K16 candidate p99/max frames in the first B boot (seq 113, 116)
  were found by the DVM's 20-ms safety rescan. Their DVM render receipts
  were just 1.363/1.414 ms, but RustOS submit-to-completion took
  23.151/23.245 ms. Identify host eventfd send, MSI injection and guest UIO
  delivery for these exact sequences before claiming an interrupt loss
  location; a rescan proves the wait path, not where the signal became late.
- The frozen acceptance exporter now handles `EAGAIN` with a batch deadline
  and never emits a successful END after an unadmitted frame/handoff record.
  All four K16 launches had exact 128 primary, 128 receipt, and 128 handoff
  rows; the production logging path is unchanged. Uiserver tests: 430 passed.
- Private raw cohorts: `build/r3p/evidence/{F16*,Y16*,U16*}`. Host GL command
  wall versus thread-CPU timings do not distinguish runqueue latency from
  blocking inside the host driver; tracefs access was denied to the user.

## Ring 3 follow-up: exact launch retirement, detached warm reads and UI wait

- The read-only FAT warm-discovery lane is separately bounded from demand
  faults. It carries the original end and an exact mounted source lease;
  unsupported providers may use the old route, lease/mount races and
  deadlines may not. Immutable snapshot map construction and map currency
  checks no longer wait for media while holding the VFS namespace. Mutable
  first-path setup stays in its old lane; a file-map generation alone does
  not fence rename, truncate or dirty overlays.
- Watched app cancellation now retains the exact PID+generation observation
  and outstanding session charge until a terminal TAKE. A successful kill
  request is not exit evidence; it stops retries, not accounting. Refused
  kills keep bounded retirement custody and unresolved launches remain
  Unknown, not a second start. Runtime launch activation is still serial;
  live/running publication and charge semantics must be separated from
  speculative preparation before widening it.
- The GPU experiment reuses the existing GPU waiter for software hints. It
  does not consume completions or change display FD semantics. The existing
  listener remains the default. The opt-in comparison must show both
  producer rails exercised and validated frame completions; compare p99 and
  maximum before deciding whether to promote.
- L0 publishes a versioned read-only observation in the RustOS-only input
  aperture; it is observable through the live netd broker without consuming
  input, and closes even if the input ring has no credit. This is not a
  network fence. In particular a previously posted TX can still be owned
  by the Linux relay; its writable tail is not L0 authority. The legacy
  inputd transition ACK remains mandatory. Do not enable independent input
  across a DVM handover until the old egress owner and outstanding queue
  are demonstrably stopped or drained and no old netd staged packet can
  republish under the next host lease. Current CH/passt has no independent
  network-fence receipt: input-control reconnect keeps the live VMM, and
  even the DVM-restart fixture reuses the network aperture. The DVM TX
  consumer cursor reports AF_PACKET acceptance, not host output drain.
  Prefer an L0-owned network-only quiesce/rebind, with an exact retired
  backend-incarnation receipt and fresh queues. Do not reset storage or
  display or reopen the old virtio queue under a new passt process.
- Private integration: 16 vCPU DVM abrupt restart passed, with checksum
  receipts for CPU 0–15 and netd's observed `open(1) → closed(1) → open(2)`.
  This exercises the L0 observation, not an egress fence or independence
  from the legacy ACK. Static source conformance and targeted host proofs
  passed; no full PR seal is implied.
- The eventfd/combined-wait A/B used 8 vCPU and exact 128-sample cohorts.
  Valid legacy consume-to-completion p99/max (ms): A1 81.017/90.300,
  A2 16.844/17.208, A3 117.822/125.186. Valid candidate: B1 21.713/95.542,
  B3 39.875/46.023. B2 was rejected (handoff IDs 14 and 15 absent);
  do not pool its completion subset. B1's ready-to-dequeue p99/max got
  worse relative to A1 (72.398/76.548 → 84.263/108.927 ms). That private
  syscall is retired; do not promote it.
- The lower-overhead replacement reused the IRQ waiter for an authorized
  software hint and removed the eventfd/general waitset. C1/D1 (100 exact
  samples) reduced input-producer wake-call p50/p99/max from
  10.480/283.531/897.449 to 6.542/110.707/113.973 us. D2 also reported 100
  rows (6.041/62.046/92.493 us); C2's separate wake-call series was
  incomplete and is not a second paired producer result.
- Four strict 128-frame collections passed. Legacy-to-candidate
  consume-to-completion p99/max moved 90.203/125.463 → 339.718/344.521 ms
  in the first pair and 38.842/51.118 → 60.657/62.528 ms with the order
  reversed. Kernels and netd hashes matched; the signed UI payload
  differed by the opt-in flag. The slowest D1 sample retained exact receipt
  (generation 1, epoch/sequence 29): 344.521 ms total, 238.986 ms after
  submit, including 235.889 ms reported by the DVM render stage. That is
  not raw GPU execution time or evidence that the wake call caused it.
  The candidate is still opt-in; prove the tail and revoke/restart before
  considering promotion. Static source, scoped kernel tests and
  12 source-backed UI Loom/Shuttle tests passed.
- Private build, source checks and benchmark evidence: `build/r3p/evidence/`.
  No default image change, stage promotion, commit or push.

## Ring 3 role consolidation (2026-12-19)

- The old sessiond launcher is not the authority behind endpoint 11. The work
  removes that duplicate process only after checking the signed staging
  catalog relationship; runtimed remains the single automatic-launch owner.
- Keep separate policy owners and capabilities. Rootd and initd share loader
  wire construction, not supervision or placement. Initd now sends spawn to
  the endpoint it actually observed, instead of discarding the live lookup
  and consulting the one cached for activation. Common path canonicalization
  does not rewrite argv[0] or renew the absolute deadline.
- Runtimed resolves immediately admitted launch metadata once. Queued launches
  reauthorize against the current catalog and their original deadline. Unknown
  automatic/KVM launches no longer resubmit. The private qualification marker
  is not read for unrelated desktop IDs.
- VFS validates the detached mount/provider/source before and after bulk I/O;
  tracked FAT map admission stays under the device, not the namespace lock.
  Snapshot source construction drops the namespace guard before taking the
  FAT device lock. Positive early-image file admission carries the length
  across chunks. Storaged reuses pre-flush geometry but keeps the post-flush
  generation check. Initial path-based warm discovery and the required late
  snapshot/cache validation still exist.
- Inputd retains the exact next session step and unobserved suffix, with no
  queue lock across network acknowledgment. Missing netd waits on its live
  endpoint publication within the original lease. The receipt remains
  mandatory. Native console commits from the runtime's exact policy role no
  longer query devmgrd for their four fixed operation numbers; foreign
  processes and dynamic device routes keep their checks. UI wait ownership is
  independent of input dispatch. Winsrvd does not schedule a repeated poll
  for a timer message that is already published.
- Outstanding design gates: do not parallelize runtimed launches while exact
  PID-generation cleanup and refund are unresolved; do not drop the inputd
  to netd ACK until L0 and the packet broker can fence the previous transport
  incarnation independently; do not remove the GPU wake relay until the UI
  owner's wait can observe both FD readiness and native producer wakeups.
  These are authority or liveness boundaries, not optional round trips.
- Verified: private signed build and absence of the standalone launcher in
  its staged image. KVM 1/16 vCPU on one 4 GiB RustOS + 1 GiB DVM configuration,
  both exit 0; verified all actual CPU IDs, display, DVM synthetic keyboard
  and pointer ingress, gateway network round-trip, storage, six-second hold,
  and launched waitprobe 21/21 each. Targeted host tests, 10 UI Loom/Shuttle
  witnesses, herd7 ordering check with negative control, source conformance,
  timeout and formal registry checks passed. No new full PR seal, comparative
  performance run, physical-input verification, commit, push or default image
  change. Raw receipts: `build/ring3-roles-2026-12-19/`; the log-specific KVM
  subdirectories are recorded there. Only the two closed private test disks
  were removed; signed inputs and logs were retained.

## INET creation and FAT rename second pass (2026-12-18)

- Moved netd create wakeups after the socket-directory writer and deduplicated the Shard 0 worker notification. Kept post-shard transport/retirement order. Rootd exact charge uses one lookup and defers duplicate watch publication only in its bounded main poll. Authorization, custody, and synchronous replies are unchanged. Compact rootd wire remains opt-in.
- FAT packs an equal-slot name rewrite and trusts only a complete ASCII index for destination/alias absence. Mixed or ambiguous names use bounded authoritative first-match resolution. Fixed a multibyte-leading filename panic. Global dirty drain and existing FAT flush remain.
- Identical ELF, three accepted boots per arm: UDP create p99 20.08→10.01 ms, p50 153.2→163.0 µs; TCP socket p50 110.0→107.6 µs (no convincing improvement), listen lifecycle p50 rose in this cohort. FAT rename with 256 neighboring LFNs p50 298.5→26.1 µs, small rename 25.2→21.6. Trace separates directory/shard wait (~0.2 µs each), post-lock signals (~14–18 µs), Job RPC (~29–39 µs). Remaining socket work is those IPC/wake stages, not a demonstrated contended writer.
- Report and raw paths: `build/gap-rem/summary.md`; final profile-off signed image `build/gap-rem-img`. Latest signed pressure pair accepted. 1-vCPU candidate DVM exchange passed twice, one download timed out, UDP bursts vary; no bandwidth regression or improvement attribution. Stage unchanged, no commit/push/full PR seal.

## Six performance-gap paths (2026-12-18)

- Isolated patch changes UDP/TCP backing materialization and batches terminal provider receipt ACKs; Job charge, admission, and prepared FD publication remain authoritative. TCP/UDP SO_RCVBUF uses a separate size-sealed exact-epoch read-only projection. Netd phase measurements are opt-in with `RUSTOS_NETD_SOCKET_PHASE_PROFILE=1`.
- mincore walks page-table ranges; tmpfs uses stable per-entry cookies with a sleepable per-description cursor across copy-out. FAT reuses same-parent authorization and equal-span regular-file name slots, while retaining the global dirty drain because live path aliases do not prove physical write ownership.
- Evidence and reproducible methodology: `tools/bench/perf-gap.md`, `build/gap-opt/`. Separate signed candidate under `build/gap-opt-img/`; existing staged changes, default images, and live guest remain untouched. Full PR qualification is separate from focused host/KVM checks.

- Matched full-envelope, 8 vCPU, three boots per cohort: UDP/TCP socket 165.1/135.0 → 154.1/109.6 µs; TCP SO_RCVBUF 20.478 → 0.451 µs, mincore 16 MiB 21.05 → 2.254 µs, tmpfs 256 at 1 KiB 210.673 → 7.365 µs, FAT32 rename 37.55 → 24.375 µs. Compact accounting is opt-in: UDP p50 improved to 128.1 µs but p99 grew from 13.4 to 30.0 ms. Dedicated trace confirmed Job RPC and shard install as the principal sampled phases. Final default signed KVM boot and byte-level network smoke evidence recorded in the report.

## Netd timeout-zero epoll readiness (2026-12-18)

- Local patch: exact-epoch shared netd levels for zero-timeout level-triggered INET interests, with slot and shard validation around live ring cursors. Retain IPC for unknown/busy/unsupported levels, blocking/ET/one-shot and listener/netlink. Reset consumption invalidates POLLERR. The live VM and normal boot images were left alone.
- Separate signed image, 8-vCPU KVM, two accepted boots before/after and two Linux-KVM controls: single-socket p50 7.905–12.132 -> 0.662–1.533 us; 32 idle UDP watches 36.368–37.821 -> 4.539–8.315 us (Linux 0.280 us). Largest residual gap is the full interest scan. Unit, Loom/Shuttle and 1-vCPU loopback/DVM TCP smoke passed. Evidence: `build/netd-epoll-2026-12-18/summary.md`. No Chrome remeasurement, full formal PR seal, commit or push.

- 50% host CPU pressure: the control probe had one unexpected empty UDP result and five sampled 1 ms netd expiries; the candidate probe passed with no logged netd expiry. One boot per variant, not an all-workload liveness guarantee.

## Radeon 780M GPU matrix / fenced readback (2026-12-18)

- Added identical Linux-host/radeonsi and RustOS/virgl GLES2 tests for clear, CPU upload, texture copy and read at 64²/512²/1024², with 100 latency samples, pixel checks and strict per-cohort reporting. Repro: [GPU matrix](performance/gpu-matrix.md); raw evidence: `build/gpu-matrix/`.
- Post-fence EXECBUFFER readback queues at most four COPY-only chunks. Additional requests never wait for transport capacity; pending requests settle in order even on error. Rejected persistent bounce-cache variant (inconsistent benefit). No new protocol operation, zero-copy claim, or change to the prior atlas path.
- Same 780M, 8-vCPU KVM, three native Linux runs and six boots per RustOS build: 4 MiB read p50 1.622 -> 1.413 ms and p99 3.658 -> 2.293 ms; native 0.331/0.535 ms. Final 4 MiB upload 1.149 ms vs Linux 0.156 ms (p50); GPU texture copy 0.219 vs 0.120 ms. The other cases are not uniform wins: some tails increased. 25 compat, 15 transport and 5 xtask tests passed, and twelve comparable KVM runs completed. No commit or push.

## Atlas transport and staged texture upload (2026-12-18)

- Confirm the exact non-PMM virtio-pmem range before exposing coherent WB atlas mappings. The initial full snapshot is built in the selected shared slot, and subsequent exact-predecessor frames can patch a retired canonical slot directly. Rotation rebases a private snapshot using bounded damage history; rejection invalidates any edited slot identity. No frame writes into an in-flight slot.
- DVM staged GLES keeps a monotonic initialized row prefix bounded by validated source-0 UVs plus a sampling halo. Skip damage outside that prefix and initialize newly sampled rows from the immutable slot even if the new batch has only metadata damage. The initial wire snapshot, backend classification and output fence protocol are unchanged.
- Host Radeon 780M, OpenGL timer query, 3008x4160 RGBA8, 20 warmups/100 copies and destination pixel check: device-local copy p50 0.655 ms, p95 0.720 ms, p99 0.731 ms. This does not include submission, guest upload, composition or scanout.
- Matched 8-vCPU / 6 GiB RustOS + 1 GiB DVM KVM `core_gui` boots, 128 input samples per boot: prior separate CPU full copy 44.583–57.847 ms (median 49.104); final three had `copy_us=0 direct_atlas=1`. First RustOS submit moved from median 57.360 ms (53.933–71.223) to 23.334 ms (13.065–83.481); first shared-slot initialization dominated one remaining tail. First staged upload fell from 47.74 MiB by old source contract to 24.54–32.15 MiB measured, with 13–30 ms-order staged CPU upload-call latency (the three final samples 20.865 / 15.433 / 29.057 ms). Final input-to-observed-DVM completion p99 ranged 17.845–95.922 ms; no stable input tail or physical scanout claim.
- `cargo test -p uiserver`: 421 passed, 1 ignored. RustOS build, DVM package verification, performance source checks and DVM upload self-test passed. Three final KVM runs completed all input samples. Verified a 2880x1800 nonblank multicolor virtual scanout, virgl render/readback self-test, and guest fresh-process / DVM abrupt-exit recovery. Final self-test negotiated `blob=0 host_visible=0`; the virtual DVM path still stages GPU textures. No GPU unbind, VFIO hardware requalification, full formal PR seal, commit, or push. Raw evidence and standalone host measurement source: `build/atlas-perf/`.

## uiserver composition and input latency (2026-12-18)

- Moved the stable glass-rail blur onto the existing wallpaper-preparation worker, reused it only for matching clipped geometry and blur radius, and preserved the uncached fallback and pixel rounding. Added guarded AVX2 non-temporal copies for large aligned write-combined atlas rows (SSE2 fallback). The initial full-atlas protocol requirement is unchanged.
- Radeon 780M, patched Cloud Hypervisor/KVM, 8 vCPU, 6 GiB RustOS / 1 GiB DVM, WayClick plus DVM relay and input. Three boots per build: first atlas submit median 82.360 -> 57.590 ms; its scene preparation 32.685 -> 11.082 ms. Isolated copy times overlap, so no independent copy speedup is claimed. Steady uiserver FPS remains ~66 with 15 ms pacing; render, WayClick and DVM relay gates passed, but the overall GUI proof timed out on its cursor-input gate both before and after.
- In separate core_gui regressions with 16 warmups and 128 input-to-DVM-completion samples per run, both controls and both candidates completed with zero sample failures. Per-run p50: 11.003 / 6.091 -> 10.798 / 9.441 ms; p99: 321.822 / 72.683 -> 103.523 / 23.084 ms. Variation is high and no frame-budget guarantee follows. In a slow control sample, submit-to-completion alone took 313.743 ms while uiserver consumed 0.046 ms CPU; split DVM publication, render fence and present completion before tuning pacing. No physical scanout or multi-window saturation qualification. Raw logs: `build/uiserver-perf.PteJAe/`.
- `cargo test -p uiserver`: 420 passed, 1 ignored. `cargo xtask build` and `git diff --check` passed. No commit or push.

## Heavy WebGL fill shader (2026-12-18)

- Kept the 1024², 48-term GLSL reference and added a finite sine-sum specialization in the Mesa probe and offline Chrome page (`?shader`). The phase uses a near-zero limit and falls back to the original accumulation near the `fract` discontinuity. This is workload-specific, not a driver rewrite of shaders.
- Two fully checked Radeon 780M Mesa virgl runs (8 vCPU, 6 GiB, same CH, 12 warmups / 48 timed draws per variant): draw + `glFinish` p50 1.027 / 1.045 ms reference versus 0.400 / 0.399 ms specialized; p95 1.444 / 1.177 versus 0.629 / 0.566 ms. Both variants' 1024² pixel buffers agreed within one 8-bit red code on seven phases; the remaining channels matched exactly. This is offscreen wall latency, not the historical 52 FPS Chrome presentation measurement.
- Chrome page JavaScript syntax was checked, but no end-to-end Chrome run or FPS improvement is claimed. No kernel, DVM fence protocol, or GPU driver change in the shader batch.

## WebGL / virgl readback (2026-12-18)

- Packed base-level 2D RGBA/BGRA readback into otherwise untouched staging now downloads the exact span after its fence, without first uploading it. Unknown, padded, and mixed-use backing retains the upload/delta path.
- Same GA403UM Radeon 780M, 8 vCPU, 6 GiB, patched Cloud Hypervisor and Mesa virgl (1024² RGBA, 12 warmups, 64 timed reads per run): baseline p50 20.176 / 19.032 ms, p95 26.654 / 26.433 ms; candidate p50 1.825 / 1.778 ms, p95 3.103 / 3.043 ms. Both candidate runs passed byte checks and the full Mesa virgl KVM smoke. The standalone Mesa profile now stages pinned GLVND EGL without requiring Chrome.
- The Chrome WebGL workload is available in the offline test page, but the unmodified control Chrome hit an instruction-fetch page fault (pager-user-fault-vma-rejected, then SIGSEGV) before reaching the page. The previous Chrome 37 ms result is historical; the Mesa numbers are not a new Chrome or host result. No commit or push.

## Current Batch Status (2026-12-16)

- **Done & verified in this batch (uncommitted on workspace):**
  - Partition layout (`/partitions/C`, `/partitions/D`): moved 24 non-system Ring 3 app/probe packages from P0 to `C:`, keeping only `apps/mesavirgl` and `apps/smpqual` on P0; `kvm-smoke` defaults to writable `C:` disk; Chrome icon fix in `uiserver`.
  - Formal / contract hygiene & process-group signals: `formal/check-rust-source-contracts.py` `.toml.example` path regex fix; `kill(0, sig)` & `kill(-pgid, sig)` in `kernel/ps` + `kernel/compat` (`waitprobe` 21/21 pass @ 8v KVM; `winlat` 14/14 pass @ 8v KVM); `docs/ai/performance/wait-latency.md` updated.
  - TCP/UDP optimization & stability batch (`docs/ai/performance/network-turn-plan.md` §7):
    - **Phase 3 (DVM TX GSO):** BAR2 tail GSO pool (`15 x 64 KiB`), `NET_BROKER_OP_PACKET_TX_CAPS`, `TxStaging` TCPv4 coalescing, and `rustos-dvm-net` TX `PACKET_VNET_HDR` + fallback (Linux DVM `rebuild-net` + `verify-dvm` passed; live CH+`passt` NIC reports `ggso=0 gtso=0 gsg=0`; the relay no longer gates on `ggso`, so the DVM kernel segments the 64 KiB hand-offs in software (`tx_gso=1 segmentation=software`, `tx_gso frames=129` for the 8 MiB `dvm_tcp` upload; 1 vCPU upload median ~108 -> ~88 ms over 5 runs each, 4 vCPU `tcp=ok udp=ok`)).
    - **Phase 4 (`netd` bounded IPC & UDP TX):** per-call `ReceiveThread` authority, zero 32 KiB per-RPC heap allocs, 16 B `VirtualTable` compact rail (`NETD_COMPACT_OP_POLL_ONE` / `UDP_TX_SLOT`), `NET_REGISTER_*` spill receive with `ParkedNetWait` `RX_WAITER` custody, and synchronous compact UDP `sendto` fast path.
    - **Phase 5 (`netd` multicore stack sharding):** `ShardCluster` (`Shard 0` control/DVM/listeners/ARP/ND/Netlink + canonical 4-tuple data shards), per-shard `TcpTermination`/`StreamTx`/`UdpRx` + `SlotPool`, post-unlock cross-shard loopback & external TX drain, and multi-worker `netd-rpc-*`.
    - **Edges & 16-vCPU diagnostics:** `STREAM_RING_SLOTS` `16 -> 64`, unfused-ring `EPOLLET` `ring_progress` fix, post-attach `SO_RCVTIMEO`/`SO_SNDTIMEO` `retire_and_drain` + `blocking.rs` deadline, post-attach `MSG_WAITALL` FIFO assembly across `rx_ring` + `smoltcp`, `apps/netprobe/netprobe.c` `tcp_edges` suite, and `kernel/hal/src/arch/tlb_shootdown.rs` monotonic retry + `tlb-pv-flush-cap` + enriched timeout diagnostics.
    - Verified via `kvm-smoke --net-bench --dvm-net-bench` on **1 vCPU** (`tcp=ok udp=ok`, `dvm_tcp verified=1`), **4 vCPU** (`tcp_stream=332 MiB/s`, `tcp_stream_blocking=408 MiB/s`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`), and **16 vCPU** (`tcp_stream=383 MiB/s`, `tcp_stream_blocking=309 MiB/s`, `gaps_ge_900us=0`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`, zero `tlb-ack-liveness-timeout`).
- **Ring 0 VFS attribute/path caches + extra-disk clean cache (uncommitted, this session):**
  - `fstat`/`fstatfs`/`statx(fd)`/`SEEK_END` per-description cache and a 256-slot path-reply cache (`stat`/`statx`/`access`/`readlink`/path `statfs`), gated by vfsd grants (`VFS_OPEN_AUX_ATTR_CACHE`, `VFS_REPLY_FLAG_PATH_CACHEABLE` in the renamed `VfsIpcResponse::reply_flags`) and per-volume coherence generations (`service_ops/vfs_attr_coherence.rs`, `vfs_path_cache.rs`). vfsd's C:-only path fast paths now cover every mounted lettered drive. Disks behind the OS disk now use the Ring 0 clean file-page cache clean-only (`MountEntry::dirty_cache`). Contract: `docs/ai/abi/vfs-storage.md`; numbers: `docs/ai/performance/os-vs-linux-2026-12-16.md`.
  - `apps/ipcbench` `core_state` sparse-mapping SIGSEGV fix now rechecked on the exact signed-image ELF in three Linux KVM boots; all emitted the terminal child marker. Raw cohorts: `build/overnight-2026-12-19/linux/`.
  - Verified: `cargo xtask check`, focused `cargo test` (kernel-compat, kernel-ps, vfsd, rustos-user-abi, ipcbench, xtask core_paths), 1-vCPU `kvm-smoke` with net/DVM bench, core suites 1 vCPU (seek suite coherence check on C:), and `kvm-smoke --ipcbench-probe core_seek --disk <64M FAT32>` (coherence on C: and D:). `formal/verify-all.sh --profile pr` sealed (after fixing two stale `formal/implementation-mutations.tsv` anchors left by `06cc97d5`: `ipc-reply-bound-post-take-expiry-bypass` -> `2/2`, `sendmsg-oversize-rejects-instead-of-short-write` -> `5/5`), and 8-vCPU `kvm-smoke` with net/DVM bench passed. Not verified: a populated extra disk, cache hit counts on extra disks, the `core_state` Linux-guest rerun. `install_prepared_netd_socket_response_view` (occurrence 1/2) has no mutation witness.
- **Disk write gap (2026-12-16, after commit `6418c89b`):** an overlapped vfsd->storaged write pool measured slower (1 vCPU A/B, 2 runs each, very noisy host) and was reverted; see `docs/ai/performance/os-vs-linux-2026-12-16.md` "시도 2". Kept: storaged writes wait (<= 2 s) for a DVM ring slot instead of failing `EAGAIN` when read-ahead fills the ring and the write has nothing in flight. Next: stage timestamps for the ~0.45 ms per-64 KiB round trip.
- **agy batch completed by Claude (2026-12-16, uncommitted):** UDP datagram TX ring + loopback direct delivery (`NET_BROKER_OP_UDP_LOCAL_ROUTE`), vfsd/storaged 2 MiB shared write stage (`REGISTER_WRITE_STAGE`, `STAGED_FLAG`; `RUSTOS_VFS_INLINE_WRITES` A/B toggle), fork inherited-VMA batch publish, procd executor linger, per-CPU deferred reschedule IPI masks, wake preemption check against the target CPU. Claude added: batch-publish atomicity test, procd/storaged timing tags, ring-proof mirror rules for the UDP layout assert (`formal/ring-proofs.d/p3.tsv`), the stale `thread-creation-row-leaves-housekeeping-unkicked` anchor, ABI docs. Numbers: `docs/ai/performance/os-vs-linux-2026-12-16.md` "개선 3". Open: small-copy disk phase 200–224 ms (inconclusive vs host noise); `wake_to_run_futex` 8-vCPU p99 rose in one run; 1-vCPU loopback UDP bursts can drop a few percent (Linux-faithful). `procd` tests need `cargo test -p procd --features host-test`.
- **Unverified / gate status:**
  - PR profile sealed for the current working tree (2026-12-16, this session).

## Open / Disconnected Items

### Chrome / YouTube & App GPU

- **Live YouTube scanout corruption (`chrome-youtube` triage, unresolved):** live YouTube watch-page corruption (`dvm-gpu-screendump.sock` shows garbled tiles/polygon in guest scanout; no GPU/DVM errors logged) has not been replayed or bisected; prime suspect `virtgpu_render` `sync_shadow` concurrent shadow-BO pull/push.
- **Chrome 4K60 frame drops (`chrome-4k-perf`):** 8/16-vCPU offline 4K60 VP9 playback remains at `~34` DVM flips/s with `~217-219/480` drops (vs near-zero host drops); needs Chromium begin-frame -> decode -> swap ACK -> Wayland present timeline.
- **Chrome `--use-angle=swiftshader` crash:** GPU process exited early (`exit_code=4`) with a user fault + `Stale` VMA (`0xc408600000` in pid 194 tid 202); not root-caused yet.
- **App GPU hardware acceleration (`gpud` / native DRM, disconnected):** `gpud` service, multi-slot DVM ring + VMM config, kernel render-node/ioctl/`sync_file`/blob mapping, `uiserver` dmabuf v4 + explicit sync, `DeviceBuffer` write-fence, Wine Vulkan + ELF loading, `loaderd` GPU Job class, physical `S0b` hang-injection, generic `amdgpu_render.rs` proxy (blocked on real amdgpu hardware), and 4-vCPU `--gpu-pool-probe` `loaderd` `application-thread-budget` launch-order race remain open.

### Performance / Network / Wait / KakaoTalk

- **RustOS vs Linux full bench (2026-12-16, [os-vs-linux-2026-12-16.md](performance/os-vs-linux-2026-12-16.md)):** fd/path metadata syscalls were 9-16x slower and are now ~1.0-2.5x with the Ring 0 caches; `open`/`close`/`flock` remain 6-17x (one vfsd round trip, not cacheable). `exit_retire_to_reap` regressed ~2.3x vs the 2026-10-22 table (0.35M -> 0.80M cycles, cause not found). Fork/exit/exec 3-6x, pipe/socket latency 1.6-1.9x, FAT32 seq write+fsync 0.17x, UDP RR ~6-7x; `core_state` Linux guest crashes (`child-status=11`) and the xtask ratio table was refused by the 3% CPUID anchor gate, so ratios there are hand-computed from raw p50.

- **Network gaps (`docs/ai/performance/network-turn-plan.md`):**
  - **DVM TX GSO on hardware TSO:** GSO is live over `passt` with kernel software segmentation; hardware TSO over a physical/vhost-TSO-capable NIC (or an opt-in `tap` backend with `offload_tso=on`, which needs host `sudo`/`CAP_NET_ADMIN` and is not implemented) has not been measured.
  - **UDP RR latency & saturation:** loopback `udp_rr` p50 (`83-132 us` vs host `20-24 us`), physical NIC / external WAN saturation throughput, multi-flow scaling benchmarks, `MSG_WAITALL`/timeout changes after stream attach on extended stress, and suspected ET-epoll race on unfused rings under concurrent load remain to be profiled further.
- **Wait/latency structural bounds (`docs/ai/performance/wait-latency.md`):**
  - Linux `clock_gettime` ~0.48 us/call (no vDSO `AT_SYSINFO_EHDR`), Win32 64 KiB file I/O ~24 us (Ring 3 `vfsd` IPC boundary), 8v cross-CPU futex/event wake ~28-40 us, `kill(-1, sig)` `ENOSYS`, `setitimer`/`getitimer` absent, Win32 process-termination killed threads reporting tid 0.
- **KakaoTalk & Win32 UI open items:**
  - Startup disk I/O attribution after the early burst (~94k `storaged` reads) and online post-login / 2 s NT wait behavior; `x2.0` DPI text clarity on KakaoTalk main window; interactive resize/maximize with configure inset; `NtSetInformationToken`, `NtNotifyChange*`.
