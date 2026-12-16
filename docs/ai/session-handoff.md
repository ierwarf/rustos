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
    - **Phase 3 (DVM TX GSO):** BAR2 tail GSO pool (`15 x 64 KiB`), `NET_BROKER_OP_PACKET_TX_CAPS`, `TxStaging` TCPv4 coalescing, and `rustos-dvm-net` TX `PACKET_VNET_HDR` + fallback (Linux DVM `rebuild-net` + `verify-dvm` passed; live CH+`passt` NIC reports `ggso=0 gtso=0 gsg=0`; the relay no longer gates on `ggso`, so the DVM kernel segments the 64 KiB hand-offs in software (`tx_gso=1 segmentation=software`, `tx_gso frames=129` for the 8 MiB `dvm_tcp` upload; 1 vCPU upload median ~108 -> ~88 ms over 5 runs each, 4 vCPU `tcp=ok udp=ok`)).
    - **Phase 4 (`netd` bounded IPC & UDP TX):** per-call `ReceiveThread` authority, zero 32 KiB per-RPC heap allocs, 16 B `VirtualTable` compact rail (`NETD_COMPACT_OP_POLL_ONE` / `UDP_TX_SLOT`), `NET_REGISTER_*` spill receive with `ParkedNetWait` `RX_WAITER` custody, and synchronous compact UDP `sendto` fast path.
    - **Phase 5 (`netd` multicore stack sharding):** `ShardCluster` (`Shard 0` control/DVM/listeners/ARP/ND/Netlink + canonical 4-tuple data shards), per-shard `TcpTermination`/`StreamTx`/`UdpRx` + `SlotPool`, post-unlock cross-shard loopback & external TX drain, and multi-worker `netd-rpc-*`.
    - **Edges & 16-vCPU diagnostics:** `STREAM_RING_SLOTS` `16 -> 64`, unfused-ring `EPOLLET` `ring_progress` fix, post-attach `SO_RCVTIMEO`/`SO_SNDTIMEO` `retire_and_drain` + `blocking.rs` deadline, post-attach `MSG_WAITALL` FIFO assembly across `rx_ring` + `smoltcp`, `apps/netprobe/netprobe.c` `tcp_edges` suite, and `kernel/hal/src/arch/tlb_shootdown.rs` monotonic retry + `tlb-pv-flush-cap` + enriched timeout diagnostics.
    - Verified via `kvm-smoke --net-bench --dvm-net-bench` on **1 vCPU** (`tcp=ok udp=ok`, `dvm_tcp verified=1`), **4 vCPU** (`tcp_stream=332 MiB/s`, `tcp_stream_blocking=408 MiB/s`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`), and **16 vCPU** (`tcp_stream=383 MiB/s`, `tcp_stream_blocking=309 MiB/s`, `gaps_ge_900us=0`, `udp_burst=2000/2000`, `tcp=ok udp=ok`, `dvm_tcp verified=1`, zero `tlb-ack-liveness-timeout`).
- **Ring 0 VFS attribute/path caches + extra-disk clean cache (uncommitted, this session):**
  - `fstat`/`fstatfs`/`statx(fd)`/`SEEK_END` per-description cache and a 256-slot path-reply cache (`stat`/`statx`/`access`/`readlink`/path `statfs`), gated by vfsd grants (`VFS_OPEN_AUX_ATTR_CACHE`, `VFS_REPLY_FLAG_PATH_CACHEABLE` in the renamed `VfsIpcResponse::reply_flags`) and per-volume coherence generations (`service_ops/vfs_attr_coherence.rs`, `vfs_path_cache.rs`). vfsd's C:-only path fast paths now cover every mounted lettered drive. Disks behind the OS disk now use the Ring 0 clean file-page cache clean-only (`MountEntry::dirty_cache`). Contract: `docs/ai/abi/vfs-storage.md`; numbers: `docs/ai/performance/os-vs-linux-2026-12-16.md`.
  - `apps/ipcbench` `core_state` Linux-guest SIGSEGV fixed (sparse-mapping transition reordered); not re-run in the Linux guest yet.
  - Verified: `cargo xtask check`, focused `cargo test` (kernel-compat, kernel-ps, vfsd, rustos-user-abi, ipcbench, xtask core_paths), 1-vCPU `kvm-smoke` with net/DVM bench, core suites 1 vCPU (seek suite coherence check on C:), and `kvm-smoke --ipcbench-probe core_seek --disk <64M FAT32>` (coherence on C: and D:). `formal/verify-all.sh --profile pr` sealed (after fixing two stale `formal/implementation-mutations.tsv` anchors left by `06cc97d5`: `ipc-reply-bound-post-take-expiry-bypass` -> `2/2`, `sendmsg-oversize-rejects-instead-of-short-write` -> `5/5`), and 8-vCPU `kvm-smoke` with net/DVM bench passed. Not verified: a populated extra disk, cache hit counts on extra disks, the `core_state` Linux-guest rerun. `install_prepared_netd_socket_response_view` (occurrence 1/2) has no mutation witness.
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
