# RustOS 대 Linux 전체 벤치 (2026-12-16)

동일 호스트(16 CPU, KVM)에서 `core_*` 스위트(같은 ELF를 RustOS와 최소 토폴로지 Linux KVM
게스트에서 실행), FAT32 디스크 스위트, `netprobe`(호스트 Linux 대 RustOS 게스트)를 한 번씩
수집했다. 방법은 [벤치 묶음](../../benchmarks/core-path-bundle.md),
[디스크 스위트](../commands.md#fat32-disk-benchmark-suite), `docs/ai/commands.md`의
`--net-bench` 항목을 따른다.

## 신뢰 범위

- **xtask 비율표는 거부됐다.** CPUID p50 앵커가 Linux와 3%를 넘게 어긋났다(1 vCPU: RustOS
  4080–4120 대 Linux 3920, 약 4–5%; 8 vCPU: 5280 대 3960). 아래 비율은 로그의 원시 p50을 직접
  나눈 값이며 앵커 편차(1 vCPU 1.04–1.05)를 포함한다. 10배 이상의 격차에는 영향이 없지만 1.1–1.3배
  구간은 구분되지 않는다.
- Linux 게스트는 데스크톱이 없는 최소 토폴로지다. RustOS 측은 실제 데스크톱이 떠 있으므로 p99/tail은
  동등 비교가 아니고, p50만 비교 근거로 쓴다.
- 8 vCPU(`core_scheduler`)는 앵커가 1.33배 어긋나 비율을 주장하지 않는다. `core_state`는 Linux
  게스트의 PID1 child가 `child-status=11`(SIGSEGV)로 죽어 비교가 없다(RustOS 단독 수치만 있음).
  `core_gui`는 Linux 비교 대상이 아니다.
- 각 항목 1회 측정이다(디스크는 3회, 네트워크 호스트는 3회). 반복 A/B 없이 개선·악화를 주장하지 않는다.

## 크게 뒤처지는 영역 (p50, 1 vCPU)

| 영역 | 항목 | RustOS | Linux | 배율 |
|---|---|---|---|---|
| fd/경로 파일 syscall | `abi_flock` | 30,800 | 1,880 | 16.4x |
| | `seek_end` | 22,680 | 1,400 | 16.2x |
| | `abi_fstat` / `abi_fstatfs` | 23,240 / 22,560 | 1,680 | 13.8x / 13.4x |
| | `chrome_statx_fd`, `chrome_close`, `abi_close` | 22,280 / 22,400 / 22,800 | 1,840 / 1,960 / 2,160 | 10.6–12.1x |
| | `abi_open`, `syscall_openat` | 37,600 / 37,840 | 3,720 / 3,840 | 9.9–10.1x |
| | `abi_stat`, `abi_lstat`, `syscall_stat`, `chrome_statx_path` | 26,000–27,000 | 2,800–3,000 | 8.8–9.2x |
| 프로세스 수명 | `fork_exit_wait` (p99/p50 = 11) | 1,537,960 | 265,600 | 5.8x |
| | `exit_retire_to_reap` (p99/p50 = 21) | 802,920 | 139,240 | 5.8x |
| | `spawn_activation_to_first_turn` | 972,320 | 216,720 | 4.5x |
| | `fork_cow_private_write` | 1,698,920 | 395,600 | 4.3x |
| | `fork_exec_exit_wait`, `exec_replace_single_thread` | 5.9M, 4.0M | 2.0M, 1.6M | 3.0x, 2.6x |
| | `thread_clone_exit_join` | 211,320 | 80,880 | 2.6x |
| 파이프/소켓 지연 | `pipe_latency_1b`, `socket_latency_1b` | 33,760 / 31,280 | 17,880 / 19,120 | 1.9x / 1.6x |
| | `pipe_transfer_4k`, `socket_transfer_4k` | 36,560 / 36,960 | 22,480 / 24,560 | 1.6x / 1.5x |

사이클 단위는 invariant TSC 틱이다. 반대로 ring0가 직접 답하는 syscall(`getuid`, `getppid`,
`rt_sigaction`, `pread64`, memfd read/write, 페이지 폴트 등)은 Linux의 0.65–0.9배로 같거나 빠르다.
`file_read_1m`/`file_write_1m`도 RustOS가 빠르지만(129k 대 216k, 180k 대 307k) 두 게스트의 파일 백엔드가
같지 않아 동등 비교로 쓰지 않는다.

## 스토리지 (FAT32, 1 vCPU, 각 3회 평균)

| 지표 | Linux | RustOS | RustOS/Linux |
|---|---|---|---|
| 첫 순차 읽기 MiB/s | 772 | 390 | 0.50x |
| 순차 쓰기 + fsync MiB/s | 626 | 104 | 0.17x |
| 랜덤 쓰기 + fsync IOPS | 45,694 | 16,255 | 0.36x |
| 랜덤 읽기 IOPS | 940,509 | 720,846 | 0.77x |
| 반복 읽기 / 랜덤 쓰기 / 소형 복사 | 9453 MiB/s / 539k / 9.1k files/s | 9299 / 533k / 12.6k | 0.98x / 0.99x / 1.38x |

## 네트워크 (`netprobe` 127.0.0.1, 호스트 Linux 대 RustOS 게스트)

| 항목 | 호스트 Linux | RustOS 1 vCPU | RustOS 4 vCPU |
|---|---|---|---|
| `tcp_stream` MiB/s | 837 | 372 | 186 |
| `tcp_stream_blocking` MiB/s | 910 | 254 | 391 |
| `tcp_rr` p50 / p99 µs | 14 / 34 | 23 / 402 | 37 / 4389 |
| `udp_rr` p50 µs | 14 | 94 | 85 |
| `udp_burst` 2000 datagram 송신 ms | 8.1 | 76.6 | 53.5 |

호스트는 베어메탈 프로세스이고 RustOS는 KVM 게스트라 격차의 일부는 가상화 비용이다. `tcp_stream`은 실행마다
186–372 MiB/s로 흔들린다.

## 8 vCPU 꼬리

`core_scheduler`: `smp_balance_futex` p50은 Linux와 같지만(54k 대 58k) RustOS는 p99 15.2M 사이클, 최대
31M, 1M 초과 88개(10M 초과 44개), mean 547k 대 58k(9.4x)다. `core_state` 8 vCPU에서는
`state_thread_ipc`/`state_mmap_ipc`의 최대가 7–11M 사이클이다. 이 구간 p50 비교는 앵커 편차로 무효다.

## 해석 (가설; 소스로 확인한 것은 아님)

- fd/경로 파일 syscall의 약 22k 사이클은 같은 8 vCPU 실행의 순수 IPC 왕복(`state_before_ipc` p50 16,920,
  `state_fork_ipc` 12,880)과 같은 크기다. Ring3 `syscalld`/`vfsd` 왕복 한 번이 그대로 드러난 값으로 보인다.
  같은 스위트에서 `seek_end_mutable`/`seek_end_immutable`(1,080–1,120)은 빠르고 일반 파일의 `seek_end`만 22,680이므로,
  열린 fd의 크기·메타데이터를 ring0가 갖고 있으면 `fstat`/`lseek(SEEK_END)`/`fstatfs`는 IPC를 건너뛸 수
  있을 가능성이 있다. `open`/`stat`류(경로 해석)는 vfsd 정책이라 IPC 자체는 남는다.
- Chrome 스위트(`core_chrome`)가 같은 경로를 쓰므로 Chrome/KakaoTalk 시작 지연과 같은 원인으로 연결될 수 있다.
- 순차 쓰기 + fsync가 가장 크게 느린 스토리지 항목이며, 읽기 경로 격차보다 쓰기/flush 경로를 먼저 봐야 한다.
- UDP/TCP는 round trip과 burst에서 격차가 크다(`udp_rr` 6–7x, `udp_burst` 7–9x). `network-turn-plan.md` §7과 같은 결론이다.

## 개선 1: Ring 0 속성·경로 메타데이터 캐시 (같은 날)

원인은 C:(`/partitions/*`, vfsd FAT)의 파일 메타데이터 syscall이 매번 vfsd 왕복(약 20k 사이클)을
탄다는 점이었다. 같은 날 앱 24개가 P0(ring0 KernelVfs)에서 C:로 옮겨져 이 비용이 실제 앱 경로에도
나타났다. 구현은 [vfs-storage 계약](../abi/vfs-storage.md)의 "Ring 0 attribute and path-metadata
caches" 항목에 있다. 설계는 FUSE의 변경 지점 무효화(`FUSE_NOTIFY_INVAL_*`,
`fuse_invalidate_attr_mask`)와 클러스터 FS의 디렉터리 세대 기반 음수 엔트리 검증을 따르되,
타임아웃 없이 세대로만 유효성을 정하고 세대 단위는 볼륨으로 잡았다. open은 NFS close-to-open처럼
항상 provider에 묻는다.

측정 조건: 이번 실행의 호스트는 CPUID 앵커 6760–6800(앞 표의 4080)으로 약 1.66배 느렸다. 아래
"보정"은 RustOS 값을 앵커 비율로 나눈 뒤 Linux와 비교한 값이다(1회 측정).

| 항목 | 이전 p50 | 이후 p50 | 이후/이전 | 보정 후 Linux 대비 |
|---|---:|---:|---:|---:|
| `abi_fstat` | 23,240 | 5,400 | 0.23 | 1.9x |
| `abi_fstatfs` | 22,560 | 2,720 | 0.12 | 1.0x |
| `abi_stat` / `abi_lstat` | 26,720 / 26,920 | 6,800 / 6,720 | 0.25 | 1.4x |
| `abi_faccessat` / `abi_access` | 26,080 / 25,880 | 5,520 / 9,240 | 0.21 / 0.36 | 1.3x / 2.2x |
| `abi_statfs` | 26,000 | 7,640 | 0.29 | 1.6x |
| `seek_end` | 22,680 | 3,960 | 0.17 | 1.7x |
| `chrome_statx_fd` | 22,280 | 3,240 | 0.15 | 1.1x |
| `chrome_statx_path` / `_missing` | 26,960 / 26,800 | 11,200 / 10,920 | 0.42 / 0.41 | 2.3x / 1.6x |
| `chrome_readlink_nonsymlink` | 26,520 | 10,200 | 0.38 | 2.5x |
| `syscall_stat` | 26,360 | 10,440 | 0.40 | 2.1x |

남은 것: `open`/`close`(보정 6–12x)와 `flock`(17x)은 캐시 대상이 아니다(기술자 생성·해제와 잠금은
provider 상태). 이 셋을 줄이려면 vfsd 왕복 자체를 줄이거나 기술자·잠금 소유를 옮기는 구조 변경이
필요하다. 프로세스 수명, 스토리지 쓰기+fsync, UDP는 이번 배치에서 손대지 않았다.

추가 디스크: OS 디스크 뒤에 붙은 디스크(`--disk`)의 볼륨도 ring0 clean 파일 페이지 캐시를 쓴다
(읽기 전용 바인딩). 64 MiB FAT32 디스크를 D:로 붙인 `kvm-smoke --ipcbench-probe core_seek --disk`
부팅에서 C:와 D: 모두 일관성 검사를 통과했다(캐시 적중 수는 별도로 세지 않았다).
