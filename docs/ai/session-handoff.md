# Session Handoff

Dated resume head for genuinely open, disconnected, or unverified work.
Completed sessions and historical benchmarks prior to 2026-12-16 live in `git log`
(e.g. `git show HEAD:docs/ai/session-handoff.md`). Resume from
`git status --short`, `git log -1`, and [task router](task-router.md).

## Current Batch Status (2026-12-16)

- **Done & verified in this batch (uncommitted on workspace):**
  - Partition layout (`/partitions/C`, `/partitions/D`): moved 24 non-system Ring 3 app/probe packages from P0 to `C:`, keeping only `apps/mesavirgl` and `apps/smpqual` on P0; `kvm-smoke` defaults to writable `C:` disk; Chrome icon fix in `uiserver`.
  - Formal / contract hygiene & process-group signals: `formal/check-rust-source-contracts.py` `.toml.example` path regex fix; `kill(0, sig)` & `kill(-pgid, sig)` in `kernel/ps` + `kernel/compat` (`waitprobe` 21/21 pass @ 8v KVM; `winlat` 14/14 pass @ 8v KVM); `docs/ai/performance/wait-latency.md` updated.
  - TCP/UDP optimization & stability batch (`docs/ai/performance/network-turn-plan.md` §7):
    - **Phase 3 (DVM TX GSO):** BAR2 tail GSO pool (`15 x 64 KiB`), `NET_BROKER_OP_PACKET_TX_CAPS`, `TxStaging` TCPv4 coalescing, and `rustos-dvm-net` TX `PACKET_VNET_HDR` + fallback (Linux DVM `rebuild-net` + `verify-dvm` passed; live CH+`passt` NIC reports `ggso=0 gtso=0 gsg=0`, so runtime safely uses normal frames while GSO paths are verified by Rust/C tests).
    - **Phase 4 (`netd` bounded IPC & UDP TX):** per-call `ReceiveThread` authority, zero 32 KiB per-RPC heap allocs, 16 B `VirtualTable` compact rail (`NETD_COMPACT_OP_POLL_ONE` / `UDP_TX_SLOT`), `NET_REGISTER_*` spill receive with `ParkedNetWait` `RX_WAITER` custody, and synchronous compact UDP `sendto` fast path.
    - **Phase 5 (`netd` multicore stack sharding):** `ShardCluster` (`Shard 0` control/DVM/listeners/ARP/ND/Netlink + canonical 4-tuple data shards), per-shard `TcpTermination`/`StreamTx`/`UdpRx` + `SlotPool`, post-unlock cross-shard loopback & external TX drain, and multi-worker `netd-rpc-*`.
    - **Edges & 16-vCPU diagnostics:** `STREAM_RING_SLOTS` `16 -> 64`, unfused-ring `EPOLLET` `ring_progress` fix, post-attach `SO_RCVTIMEO`/`SO_SNDTIMEO` `retire_and_drain` + `blocking.rs` deadline, post-attach `MSG_WAITALL` FIFO assembly across `rx_ring` + `smoltcp`, `apps/netprobe/netprobe.c` `tcp_edges` suite, and `kernel/hal/src/arch/tlb_shootdown.rs` monotonic retry + `tlb-pv-flush-cap` + enriched timeout diagnostics.
    - Verified via `kvm-smoke --net-bench --dvm-net-bench` on **1 vCPU** (`tcp=ok udp=ok`, `dvm_tcp verified=1`), **4 vCPU** (`tcp_stream=332 MiB/s`, `tcp_stream_blocking=408 MiB/s`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`), and **16 vCPU** (`tcp_stream=383 MiB/s`, `tcp_stream_blocking=309 MiB/s`, `gaps_ge_900us=0`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`, zero `tlb-ack-liveness-timeout`).
- **Unverified / gate status:**
  - `formal/verify-all.sh --profile pr` has **not** been re-run to seal the current working tree (earlier 2026-12-15 PR seal is stale against modified files).

## Open / Disconnected Items

### Chrome / YouTube & App GPU

- **Live YouTube scanout corruption (`chrome-youtube` triage, unresolved):** live YouTube watch-page corruption (`dvm-gpu-screendump.sock` shows garbled tiles/polygon in guest scanout; no GPU/DVM errors logged) has not been replayed or bisected; prime suspect `virtgpu_render` `sync_shadow` concurrent shadow-BO pull/push.
- **Chrome 4K60 frame drops (`chrome-4k-perf`):** 8/16-vCPU offline 4K60 VP9 playback remains at `~34` DVM flips/s with `~217-219/480` drops (vs near-zero host drops); needs Chromium begin-frame -> decode -> swap ACK -> Wayland present timeline.
- **Chrome `--use-angle=swiftshader` crash:** GPU process exited early (`exit_code=4`) with a user fault + `Stale` VMA (`0xc408600000` in pid 194 tid 202); not root-caused yet.
- **App GPU hardware acceleration (`gpud` / native DRM, disconnected):** `gpud` service, multi-slot DVM ring + VMM config, kernel render-node/ioctl/`sync_file`/blob mapping, `uiserver` dmabuf v4 + explicit sync, `DeviceBuffer` write-fence, Wine Vulkan + ELF loading, `loaderd` GPU Job class, physical `S0b` hang-injection, generic `amdgpu_render.rs` proxy (blocked on real amdgpu hardware), and 4-vCPU `--gpu-pool-probe` `loaderd` `application-thread-budget` launch-order race remain open.

### Performance / Network / Wait / KakaoTalk

- **Network gaps (`docs/ai/performance/network-turn-plan.md`):**
  - **DVM TX GSO over live NIC:** current Cloud Hypervisor + `passt` vhost-user NIC exposes `ggso=0 gtso=0 gsg=0`, so live end-to-end TX GSO coalescence over a physical/vhost-TSO-capable NIC has not been measured yet.
  - **UDP RR latency & saturation:** loopback `udp_rr` p50 (`83-132 us` vs host `20-24 us`), physical NIC / external WAN saturation throughput, multi-flow scaling benchmarks, `MSG_WAITALL`/timeout changes after stream attach on extended stress, and suspected ET-epoll race on unfused rings under concurrent load remain to be profiled further.
- **Wait/latency structural bounds (`docs/ai/performance/wait-latency.md`):**
  - Linux `clock_gettime` ~0.48 us/call (no vDSO `AT_SYSINFO_EHDR`), Win32 64 KiB file I/O ~24 us (Ring 3 `vfsd` IPC boundary), 8v cross-CPU futex/event wake ~28-40 us, `kill(-1, sig)` `ENOSYS`, `setitimer`/`getitimer` absent, Win32 process-termination killed threads reporting tid 0.
- **KakaoTalk & Win32 UI open items:**
  - Startup disk I/O attribution after the early burst (~94k `storaged` reads) and online post-login / 2 s NT wait behavior; `x2.0` DPI text clarity on KakaoTalk main window; interactive resize/maximize with configure inset; `NtSetInformationToken`, `NtNotifyChange*`.
