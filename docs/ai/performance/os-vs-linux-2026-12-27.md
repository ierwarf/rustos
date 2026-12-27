# RustOS 대 Linux 전체 벤치 (2026-12-27)

최신 빌드(제로카피 전용 디스플레이 `DISPLAY_RELAY_SCHEMA=3`, 부분 손상 합성 `EGL_EXT_buffer_age` + `scene_delta`, 적응형 4ms 도어벨 rescan, Cloud Hypervisor 55.0 `SUBMIT_3D` scratch 재사용/`250·500µs` fallback timer, 4-vCPU x2APIC DVM, `dvm_gpu_rpc` `BO_UNSHARE` headroom 수정) 기준으로 측정 누락·노후 스위트를 전부 재측정했다.

- 원시 로그: `build/verify/bench-2026-12-27/`
- 호스트 상태: `scaling_governor=powersave` / `energy_performance_preference=power`
- Linux 비교 커널/시드: `build/linux-bench/{bzImage,seed.img}` (이전 `build/verify/sweep1220/`에서 이동)
- `formal/verify-all.sh --profile pr`: 미봉인(unsealed).

## 1. `perf-gap` (8 vCPU, Cloud Hypervisor 55.0, 각 3회)

**`getpid_control` 클럭 일치: Linux `0.331 µs`, RustOS `0.330 µs` (`1.00×`).**

| 항목 | Linux p50 µs | RustOS p50 µs | R/L | Linux / RustOS median p99 µs |
|---|---:|---:|---:|---:|
| `udp_bind` | 0.732 | 9.377 | **12.81×** | 1.203 / 43.321 |
| `udp_socket` | 1.022 | 9.618 | **9.41×** | 3.727 / 30.036 |
| `tcp_listen` | 0.781 | 7.093 | **9.08×** | 1.173 / 40.406 |
| `tcp_socket` | 1.182 | 10.269 | **8.69×** | 3.567 / 34.965 |
| `tcp_bind` | 0.852 | 6.712 | **7.88×** | 1.313 / 33.633 |
| `udp_socket_bind_close` | 2.896 | 21.811 | **7.53×** | 11.391 / 186.248 |
| `tcp_socket_listen_close` | 4.539 | 26.068 | **5.74×** | 11.752 / 319.718 |
| `udp_socket_close` | 2.185 | 11.512 | **5.27×** | 6.372 / 52.649 |
| `fat_create_close_unlink` | 8.887 | 46.407 | **5.22×** | 17.713 / 69.089 |
| `fat_inotify_create_delivery` | 6.502 | 28.403 | **4.37×** | 16.421 / 58.519 |
| `tcp_socket_close` | 2.685 | 10.710 | **3.99×** | 5.059 / 55.715 |
| `fat_rename` | 6.643 | 17.312 | **2.61×** | 16.761 / 28.774 |
| `fat_negative_stat_hot` | 0.721 | 1.713 | **2.38×** | 0.741 / 2.034 |
| `mprotect_ro_4K` | 1.183 | 1.923 | 1.63× | 2.014 / 2.435 |
| `discard_resident_4K` | 1.032 | 1.543 | 1.50× | 1.132 / 2.555 |
| `udp_close_bound` | 1.152 | 1.663 | 1.44× | 1.372 / 9.648 |
| `udp_close_unbound` | 1.182 | 1.543 | 1.31× | 1.342 / 7.764 |
| `tcp_get_rcvbuf` / `udp_get_rcvbuf` | 0.471 | 0.551 | 1.17× | 0.481 / 0.871·0.561 |
| `tcp_getsockname` / `udp_getsockname` | 0.491 / 0.511 | 0.541 | 1.10× / 1.06× | 0.491·0.521 / 0.601·0.662 |
| `tcp_close_unbound` / `tcp_close_listening` | 1.513 / 1.663 | 1.563 / 1.683 | 1.03× / 1.01× | 1.633·1.913 / 6.282·7.104 |
| `fat_getdents_16_1024` / `16_16384` | 7.124 / 7.003 | 7.114 / 7.104 | 1.00× / 1.01× | 22.9·14.6 / 7.9·18.3 |
| `fat_getdents_256_1024` / `256_16384` | 98.055 / 87.965 | 73.017 / 12.403 | **0.74× / 0.14×** | 112·100 / 175·21 |
| `fat_rename_lfn_256` | 434.793 | 38.061 | **0.09×** | 466.1 / 110.1 |
| `random_4096` / `16384` / `65536` | 9.187 / 35.276 / 139.962 | 3.326 / 12.453 / 48.892 | **0.36× / 0.35× / 0.35×** | — |
| `tmp_*` 전체 | 0.96–35.06 | 0.79–9.81 | **0.14×–0.82×** | — |
| `mincore_*` / `discard_resident_1024K+` | 0.68–369.5 | 0.45–181.7 | **0.47×–0.66×** | — |

전체 48개 항목 중 **35개가 `≤ 1.63×`**, **26개가 `0.09×–1.06×`**(Linux 동급 또는 최대 11배 우위).

## 2. `core_*` 10개 스위트 (총 182개 매칭 항목)

CPUID 앵커 편차 ~4.0% (`RustOS=4120`, `Linux=3960` — `xtask`의 3% 자동 비율 게이트 초과로 원시 사이클 기준 기재).

- **`≤ 1.05×` Linux (동급/우위):** **136 / 182 (74.7%)**
- **`1.05× – 2.0×`:** **32 / 182 (17.6%)**
- **`> 2.0×`:** **14 / 182 (7.7%)**

| 항목 (`> 2.0×` 전체) | 스위트 | RustOS p50 cyc | Linux p50 cyc | 배율 | R / L p99 cyc |
|---|---|---:|---:|---:|---:|
| `abi_flock` | `abi` | 27,640 | 1,880 | **14.70×** | 28,960 / 1,880 |
| `abi_open` | `abi` | 45,320 | 3,560 | **12.73×** | 48,760 / 3,680 |
| `syscall_openat` | `syscalls` | 44,600 | 3,600 | **12.39×** | 47,520 / 3,680 |
| `chrome_close` | `chrome` | 22,760 | 1,880 | **12.11×** | 24,720 / 1,920 |
| `abi_close` | `abi` | 23,040 | 2,040 | **11.29×** | 24,800 / 2,120 |
| `spawn_activation_to_first_turn` | `lifecycle` | 863,760 | 202,280 | **4.27×** | 995,520 / 226,640 |
| `fork_exit_wait` | `lifecycle` | 832,720 | 254,760 | **3.27×** | 1,159,000 / 257,840 |
| `thread_clone_exit_join` | `lifecycle` | 201,120 | 66,520 | **3.02×** | 222,840 / 82,840 |
| `fork_exec_exit_wait` | `lifecycle` | 5,344,720 | 1,848,360 | **2.89×** | 7,465,200 / 2,027,840 |
| `exec_replace_single_thread` | `lifecycle` | 4,480,960 | 1,552,120 | **2.89×** | 6,410,840 / 1,644,720 |
| `smp_balance_futex` (8 vCPU) | `scheduler` | 19,240 | 7,120 | **2.70×** | 65,520 / 49,880 |
| `fork_cow_private_write` | `lifecycle` | 1,067,680 | 399,640 | **2.67×** | 1,329,520 / 406,760 |
| `chrome_readlink_nonsymlink` | `chrome` | 5,960 | 2,400 | **2.48×** | 6,280 / 2,440 |
| `abi_statfs` | `abi` | 5,880 | 2,760 | **2.13×** | 6,240 / 2,800 |

2026-12-16 대비 주요 개선:
- `exit_retire_to_reap`: `5.8×` → **`1.16×`** (802,920 → 161,480 cyc)
- `fork_exit_wait`: `5.8×` → **`3.27×`**
- `fork_cow_private_write`: `4.3×` → **`2.67×`**
- `abi_fstat`: `13.8×` → **`1.95×`**
- `seek_end`: `16.2×` → **`1.91×`**
- `chrome_statx_fd`: `12.1×` → **`1.15×`**
- `smp_balance_futex` p99 (8 vCPU): `15.2M` → **`65.5k`** cyc
- `wake_to_run_futex` p99 (8 vCPU): **`35.8k`** cyc (Linux `51.4k`보다 빠름)

## 3. GLES2 GPU 매트릭스 (`virgl` vs 호스트 AMD Radeon 780M Linux, 각 1회)

| op | edge | Linux p50 (ms) | RustOS p50 (ms) | p50 배율 (`tail1223` 대비) |
|---|---:|---:|---:|---:|
| `upload` | 64 | 0.009 | 0.207 | **22.03×** (이전 33.07×) |
| `upload` | 512 | 0.048 | 0.371 | **7.73×** (이전 9.56×) |
| `upload` | 1024 | 0.166 | 0.939 | **5.67×** (이전 9.46×) |
| `clear` | 64 / 512 / 1024 | 0.064 / 0.060 / 0.081 | 0.313 / 0.313 / 0.255 | **4.86× / 5.26× / 3.14×** |
| `read` | 64 / 512 / 1024 | 0.052 / 0.136 / 0.378 | 0.222 / 0.369 / 1.160 | **4.26× / 2.71× / 3.07×** (이전 7.27/4.65/5.90×) |
| `copy` | 64 / 512 / 1024 | 0.056 / 0.071 / 0.126 | 0.190 / 0.207 / 0.274 | **3.37× / 2.94× / 2.18×** |

디스플레이 합성기(`--min-ui-fps 50` / `round9`): 부분 손상 합성으로 `repair_pixels` `5,184,000 → 9,991` (519배 감소), `gpu-frame render_us` `1,900~2,700 → 520~660 µs`, `pageflip_latency_us_avg` `439~538 µs`, 66.7 FPS 고정.

## 4. 네트워크 `netprobe` (RustOS 1·8 vCPU vs 호스트 Linux)

| 항목 | 호스트 Linux | RustOS 1 vCPU | RustOS 8 vCPU |
|---|---:|---:|---:|
| `tcp_stream` MiB/s | 512 | 150 (`max_gap=16.7ms`) | **352** (`gaps_ge_900us=1`, `max_gap=1.0ms`) |
| `tcp_stream_blocking` MiB/s | 541 | 196 | **302** (`gaps_ge_900us=1`, `max_gap=2.8ms`) |
| `tcp_rr` p50 / p99 µs | 17 / 54 | 13 / 62 | **14 / 45** |
| `udp_rr` p50 / p99 µs | 15 / 54 | 15 / 48 | **13 / 50** |
| `udp_burst` (2000개) | 962 수신 (12.6ms) | **2000/2000** (66.3ms) | 1651 수신 (3.0ms) |
| `dvm_tcp` (8 MiB 실제 DVM) | — | up 94.9ms / down 47.8ms | up 84.6ms / down 55.5ms |

## 5. 디스크 FAT32 (1 vCPU, 동일 Cloud Hypervisor 55.0, 단일 샘플 주의)

| 지표 | Linux (CH 55.0) | RustOS (CH 55.0) | R/L |
|---|---:|---:|---:|
| `First read` MiB/s | 418.6 | 179.4 | 0.43× (**2.33× 느림**) |
| `Repeat read` MiB/s | 6,658 | 9,536 | **1.43× 빠름** |
| `Seq write+fsync` MiB/s | 442.7 | 270.1 | 0.61× (**1.64× 느림**) |
| `Rand read` IOPS (p99 µs) | 825k (1.71) | 631k (2.63) | 0.76× (1.31× 느림) |
| `Rand write` IOPS (p99 µs) | 385k (6.25) | 426k (3.95) | **1.11× 빠름** |
| `Rand write+fsync` IOPS | 42,728 | 27,119 | 0.63× (**1.58× 느림**) |

> [!WARNING]
> **발견된 이슈 2건:**
> 1. `diskbench` RustOS 1회차(`small-copy` 단계)가 `diskbench: FAIL stage=read errno=11` (`EAGAIN`)으로 종료했습니다. 위 RustOS 디스크 수치는 `small-copy` 직전 3개 측정치(단일 샘플)입니다.
> 2. `tools/bench/run-disk-bench.sh`의 `linux` 모드가 사용하는 `qemu-system-x86_64` (11.1.4) + `-machine q35` 조합이 시리얼 무출력으로 hang되었습니다(`CONFIG_X86_X2APIC=y` 추가 전 `sweep1220/bzImage`도 동일). 동일 VMM인 Cloud Hypervisor 55.0(`image_type=raw,direct=on`)에서는 0.44초에 정상 완료됩니다.
