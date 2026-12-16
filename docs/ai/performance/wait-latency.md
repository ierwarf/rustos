# 대기/깨우기 지연 (타이머·블로킹 wakeup·시그널·Win32)

2026-12-14 측정. `core_*` 묶음(`docs/benchmarks/core-path-bundle.md`)은 0 길이
`nanosleep`, 빈 `epoll_wait(0)`, `kill(pid, 0)`, 준비된 데이터 읽기만 재고, futex는
"wake → 첫 turn"만 잰다. 실제 길이의 sleep/timeout 정밀도, 스레드·프로세스 간
블로킹 왕복, 시그널 전달, Win32(PE) 경로는 어떤 벤치에도 없었다. 이 문서가
그 측정 인터페이스와 첫 결과를 소유한다. 성능 목표 달성 주장이 아니다.

## 프로브와 재현

- `apps/waitprobe/waitprobe.c` (Linux ELF, 21 케이스). 타이머 케이스는 요청 시각을
  넘긴 **초과분**, 왕복 케이스는 전체 왕복을 ns로 보고한다. 조기 기상은 `early=`로
  세고 케이스를 실패시킨다. 케이스별 30 s 워치독(`FAIL stage=watchdog`).
- `apps/windows/win-latency-probe/main.c` (mingw PE, 14 케이스, Wine ntdll 경로).
  같은 형식(`winlat: case=...`), 30 s 워치독, 50 ms 넘는 스레드 생성 반복은
  `winlat: slow ...`로 어느 호출이 멈췄는지 남긴다.

```sh
cargo xtask kvm-smoke --rustos-vcpus 1 --launch-desktop waitprobe.desktop --expect 'waitprobe: done' --timeout 180
cargo xtask kvm-smoke --rustos-vcpus 8 --launch-desktop waitprobe.desktop --expect 'waitprobe: done' --timeout 180
cargo xtask kvm-smoke --rustos-vcpus 1 --launch-desktop win-latency-probe.desktop --expect 'winlat: done' --timeout 180
cargo xtask kvm-smoke --rustos-vcpus 8 --launch-desktop win-latency-probe.desktop --expect 'winlat: done' --timeout 180
# 결과: build/kvm/rustos-debugcon.log 의 `waitprobe:` / `winlat:` 줄

# 호스트 비교 (같은 소스): 1 CPU = taskset -c 2, 8 CPU = taskset -c 2-9
gcc -O2 -pthread apps/waitprobe/waitprobe.c -o /tmp/waitprobe
taskset -c 2 /tmp/waitprobe stdout slack1
x86_64-w64-mingw32-gcc -O2 -municode apps/windows/win-latency-probe/main.c -o /tmp/winlat.exe
WINEPREFIX=<scratch> WINEDEBUG=-all taskset -c 2 wine /tmp/winlat.exe
```

`slack1`은 호스트에서만 `PR_SET_TIMERSLACK=1ns`를 건다. 기본 50 µs timer slack은
정책이지 clockevent 정밀도가 아니므로 비교에서 뺐다(기본값 결과는 모든 timeout
p50 ≈ 55 µs). 호스트 Linux 7.2 네이티브는 RustOS 게스트와 달리 VM exit가 없으므로
비율은 "같은 기계의 네이티브 대비"이지 Linux KVM 게스트 대비가 아니다. 호스트
Wine 11.20은 `/dev/ntsync` 사용 가능 상태이며 Windows 네이티브 기준이 아니다.
RustOS의 `clock_gettime`은 호출당 ~0.45 µs(호스트 vDSO ~0.04 µs)이므로 모든
RustOS 표본에 타임스탬프 1–2회분이 더해져 있다.

## 결과 (p50 / p99, µs; 수정 반영 후)

Linux (`waitprobe`). "1v 수정 전"은 `rt_sigtimedwait` 수정 전 같은 날 실행이다.

| case | RustOS 1v 수정 전 | RustOS 1v | host 1cpu | RustOS 8v | host 8cpu |
|---|---:|---:|---:|---:|---:|
| clock_gettime | 0.5 / 0.5 | 0.4 / 0.7 | 0.0 / 0.0 | 0.5 / 0.6 | 0.1 / 0.1 |
| nanosleep_1us | 4.0 / 81.0 | 53.9 / 78.1 | 14.7 / 17.3 | 4.7 / 86.7 | 15.0 / 16.9 |
| nanosleep_50us | 13.0 / 81.3 | 13.0 / 97.5 | 5.2 / 13.9 | 28.8 / 80.0 | 5.3 / 17.1 |
| nanosleep_1ms | 17.4 / 121.5 | 17.3 / 188.7 | 5.6 / 11.0 | 28.4 / 136.2 | 9.2 / 532.2 |
| nanosleep_10ms | 127.0 / 897.7 | 145.7 / 508.8 | 175.9 / 692.0 | 83.8 / 265.2 | 77.8 / 590.5 |
| clock_nanosleep_abs_1ms | 28.9 / 757.5 | 16.8 / 349.5 | 5.6 / 469.3 | 38.5 / 159.6 | 5.3 / 281.5 |
| poll_timeout_1ms | 26.4 / 255.9 | 18.2 / 241.3 | 6.4 / 10.4 | 35.9 / 143.8 | 6.8 / 373.1 |
| epoll_wait_timeout_1ms | 35.3 / 558.8 | 20.4 / 133.5 | 6.4 / 11.1 | 37.8 / 136.1 | 6.4 / 14.1 |
| futex_wait_timeout_1ms | 32.1 / 181.5 | 20.2 / 626.2 | 5.7 / 15.1 | 20.4 / 123.9 | 5.6 / 16.5 |
| timerfd_periodic_1ms | 24.0 / 158.9 | 18.1 / 126.9 | 5.4 / 10.9 | 31.2 / 122.9 | 5.6 / 86.1 |
| futex_pingpong_threads | 21.2 / 58.7 | 11.9 / 50.2 | 8.6 / 10.8 | 39.1 / 100.6 | 8.3 / 15.9 |
| condvar_pingpong_threads | 26.1 / 101.8 | 25.8 / 79.2 | 15.1 / 21.1 | 29.0 / 60.7 | 9.5 / 16.0 |
| eventfd_epoll_pingpong_threads | 15.7 / 44.4 | 14.9 / 38.9 | 14.8 / 20.1 | 26.4 / 68.6 | 11.8 / 20.4 |
| pipe_pingpong_processes | 12.9 / 40.0 | 13.6 / 35.8 | 11.8 / 16.2 | 20.9 / 47.5 | 9.8 / 18.2 |
| unix_poll_pingpong_processes | 23.3 / 46.4 | 24.4 / 62.4 | 15.3 / 20.2 | 18.6 / 32.2 | 15.2 / 28.0 |
| signal_self_to_handler | 1.4 / 2.1 | 1.4 / 3.9 | 2.2 / 2.5 | 1.2 / 3.1 | 2.4 / 2.8 |
| signal_self_roundtrip | 2.0 / 3.1 | 2.1 / 4.6 | 3.3 / 3.7 | 1.7 / 3.7 | 3.6 / 4.6 |
| signal_sigwait_pingpong_threads | **1020 / 1472** | 9.4 / 15.0 | 10.3 / 13.7 | 24.6 / 42.3 | 11.8 / 23.0 |
| signal_kill_pingpong_processes | **1019 / 1231** | 10.4 / 17.9 | 9.5 / 12.8 | 25.0 / 50.5 | 10.7 / 18.3 |
| signal_interrupts_blocking_read | 8.4 / 17.5 | 5.5 / 15.9 | 9.5 / 13.3 | 17.9 / 78.3 | 10.5 / 59.1 |

Win32 (`win-latency-probe`). "8v 수정 전"은 `thread_create_join`에서 10 s 정지가
반복되어 워치독으로 끝났다(이후 케이스 없음).

| case | RustOS 1v | host Wine 1cpu | RustOS 8v 수정 전 | RustOS 8v | host Wine 8cpu |
|---|---:|---:|---:|---:|---:|
| qpc | 0.1 / 0.2 | 0.1 / 0.1 | 0.3 / 0.5 | 0.3 / 0.6 | 0.1 / 0.1 |
| sleep_0 | 0.7 / 0.8 | 1.6 / 588 | 0.6 / 1.0 | 0.6 / 0.7 | 1.6 / 2.3 |
| sleep_1ms | 38.8 / 189 | 60.6 / 2980 | 30.6 / 787 | 30.7 / 133 | 59.4 / 101 |
| sleep_10ms | 91.2 / 1035 | 64.3 / 84.7 | 81.2 / 230 | 69.9 / 463 | 108 / 181 |
| wait_event_timeout_1ms | 19.8 / 208 | 6.6 / 42.7 | 35.1 / 171 | 33.2 / 121 | 7.6 / 101 |
| waitable_timer_periodic_1ms | 21.6 / 620 | 0.0 / 83.8 | 43.4 / 165 | 41.3 / 142 | 0.0 / 153 |
| event_pingpong_threads | 13.5 / 59.4 | 11.0 / 24.7 | 30.7 / 112 | 30.2 / 196 | 10.3 / 21.7 |
| srw_condvar_pingpong_threads | 20.7 / 56.4 | 10.5 / 28.3 | 30.2 / 124 | 29.2 / 203 | 10.4 / 16.8 |
| thread_create_join | 286 / 751 | 451 / 980 | **10 s 정지** | 356 / 1306 | 342 / 538 |
| event_pingpong_processes | 15.9 / 52.5 | 12.3 / 39.9 | — | 28.4 / 59.4 | 10.3 / 17.0 |
| process_create_wait | 8826 / 16431 | 12555 / 14472 | — | 9389 / 15338 | 14643 / 17053 |
| file_write_64k | 20.4 / 44.7 | 4.6 / 16.1 | — | 18.0 / 43.2 | 7.5 / 27.5 |
| file_read_64k | 16.7 / 448 | 3.9 / 23.9 | — | 17.1 / 79.4 | 6.3 / 7.9 |
| file_open_close | 21.1 / 52.8 | 44.2 / 120 | — | 21.1 / 61.5 | 69.1 / 161 |

호스트 Wine의 `waitable_timer` p50 0은 이미 지난 주기를 모아서 깨어난 경우를 0으로
자른 값이고, 1 CPU의 `sleep_1ms early=7`은 Wine 자체의 조기 기상이다.

## 발견과 수정

1. **`rt_sigtimedwait`가 1 ms 폴링** (`process_ext_ops.rs`, `rtc::sleep(1)` 루프).
   대기 시그널은 마스크된 상태라 큐잉이 대상을 깨우지 않았다(`signals.rs`는
   `signal_mask & bit == 0`일 때만 wake). 수정: 스레드 상태에 `sigwait_set`을 두고
   큐잉은 `mask 해제 || sigwait_set 포함`이면 깨운다(`queue_wakes`). 대기는
   `sleep_nanos_unless_with_post_arm`의 arm→재확인으로 lost wake를 막는다. 첫 수정은
   원하는 시그널을 `post_arm`에만 넣어 sleep 루프가 deadline까지 회전했다(`abort`도
   필요) — 그 상태의 실행은 워치독으로 끝났다. 결과 1v 1,020 → 9.4 µs (108배),
   프로세스 간 kill 왕복 1,019 → 10.4 µs. 8v는 24.6 / 25.0 µs(호스트 대비 ~2.1–2.3배).
2. **Win32 스레드/프로세스 종료 대기의 lost wake (SMP)**. `NtTerminateThread`/
   `NtTerminateProcess`는 태스크가 은퇴하기 *전에* `notify_task_exited`를 부르고,
   대기 측은 생존 여부를 대기자 테이블 락 *밖에서* 샘플했다. 통지 이후·은퇴 이전에
   대기를 시작한 스레드는 "살아 있음"을 보고 타임아웃까지 잤다. 8v에서
   `WaitForSingleObject(thread, 10000)`이 정확히 10 s 뒤 `WAIT_OBJECT_0`을 반환(재현 2회,
   300회 중 3회 이상). INFINITE 대기라면 영구 정지다. 수정: `notify_task_exited`가 같은
   임계구역에서 `announced_exits` 링(64)에 기록하고 수집하며, 대기 probe는 그 락
   아래에서 기록을 신호로 센다. 이어서 드러난 2차 결함: 대기가 은퇴 전에 끝나면
   `GetExitCodeThread/Process`가 `STILL_ACTIVE(259)`를 돌려줬다 → 기록된 종료 코드를
   생존 여부보다 우선하게 했다. 수정 후 8v 14/14, `thread_create_join` p50 356 µs.
3. 부수: `kvm-smoke --launch-desktop`의 사전 검사가 파일 존재만 봤다. runtimed는
   `NoDisplay`/`Hidden`/`startup!=none` 항목을 카탈로그에 넣지 않으므로 부팅 후
   `unknown-desktop-id`로만 드러났다 → 사전 검사가 같은 규칙으로 거부한다.

## 후속 실측: 짧은 대기와 시그널 경합 (2026-12-14)

[실행별 원본 행과 실패 기록](../../benchmarks/evidence/wait-latency-2026-12-14/recheck/README.md).
위와 같은 `kvm-smoke`를 `--timeout 90`과 정확한 종료 조건 `--expect 'waitprobe: done cases=21 failed=0'`(2026-12-14 원본은 20 케이스)
또는 `--expect 'winlat: done cases=14 failed=0'`로 실행했다. `P` 부하는
`--host-cpu-pressure 50`(허용된 호스트 16코어 중 8코어)이다. 아래는 개별 부팅의
p50 / p99(µs)이고 sleep은 초과분이다. `bw`는 시그널 단계에서 실패한 대조군이라
완료한 행만 인용한다. `hw1`, `hw1b`, `hw`, `hwp`는 모두 20/20, 조기 기상 0이다.

| case | bw 8v 이전 | hw1 1v | hw1b 1v | hw 8v | hwp 8v 부하 |
|---|---:|---:|---:|---:|---:|
| nanosleep_1us | 0.953 / 72.037 | 0.953 / 1.073 | 0.964 / 1.023 | 0.593 / 1.134 | 0.353 / 0.724 |
| nanosleep_1ms | 38.3 / 567.0 | 17.0 / 151.9 | 20.5 / 47.1 | 21.4 / 253.4 | 23.3 / 130.0 |
| futex_pingpong_threads | 30.0 / 78.8 | 13.5 / 58.2 | 12.2 / 35.2 | 28.5 / 84.4 | 27.3 / 53.9 |
| signal_kill_pingpong_processes | ESRCH | 10.5 / 19.3 | 10.5 / 25.4 | 24.9 / 46.7 | 26.0 / 77.2 |
| signal_interrupts_blocking_read | watchdog | 5.7 / 11.7 | 5.7 / 41.2 | 18.0 / 102.3 | 21.9 / 63.1 |

- 새 sleeper의 첫 clockevent 하한은 2 µs이고, 처리 후에도 밀린 항목과 장치
  병합은 50 µs를 유지한다. 등록과 BSP 재설정은 쌍을 이룬 fence로 순서를 정한다.
  Linux nanosleep은 남은 시간이 2 µs 이하면 시그널 확인 후 최대 64번만 시계를
  확인한다. 초과 시 정상 arm 경로를 쓰며 idle `hlt`는 폴링하지 않는다.
- pending bit를 확정한 뒤 즉시 wake가 거절돼도 동일 wait에 대한 재시도 등록에
  성공했거나 같은 살아 있는 대상이 더 이상 대기하지 않으면 ESRCH가 아니다.
  원래 `bw`에서 kill은 errno=3, 다음 EINTR 케이스는 watchdog으로 종료됐다.
  부하 중 `fwp`에서 200 µs 지연만으로는 읽기 진입을 보장하지 못했다. 최종
  프로브는 reader가 직전 상태를 게시한 뒤 다른 syscall 없이 read에 진입하고,
  송신자는 `/proc/self/task/<tid>/stat`를 매번 다시 열어 `S`를 확인한 뒤부터
  잰다. 신호를 보낸 이후의 timeout을 버리거나 재시도하지 않는다. 이 케이스는
  측정 전 동기화가 달라 수정 전과 속도를 직접 비교하지 않는다.
- `gw`의 8v 1 µs p99도 1.094 µs였으나 1 ms 초과분 p50은 42.0 µs였다.
  1 ms 이상, futex 꼬리나 Win32 전반의 개선을 주장하지 않는다. Win32는
  1v `fwin`, 8v `gwin`, 8v 부하 `hwinP` 모두 14/14. 8v `file_read_64k` p50은
  24.7 → 15.5 µs였지만 `thread_create_join` p99는 1.340 → 3.508 ms로 나빠졌다.

## 최초 측정에서 남은 병목 (원인은 가설, 짧은 대기는 위 후속 실측 참조)

- **타이머/timeout 꼬리**: p50 초과분 17–38 µs(호스트 slack1 5–9 µs, 3–7배), p99는
  120–630 µs(호스트 10–15 µs, 10–50배). `nanosleep_1us`가 실행마다 4 µs 또는 54 µs로
  양봉(1v에서 p50이 두 값 사이를 오감) — 짧은 deadline의 arm/clockevent 경로 차이로
  추정. 8v에서 timeout이 1v보다 느림(BSP clockevent가 AP의 sleeper를 IPI로 깨우는
  구조로 추정, `rtc.rs` `next_service_nanos` 주석). 다음 단계: sleeper 만료→runnable→
  user 복귀를 구간별 stamp.
- **SMP 스레드 간 깨우기**: 8v futex 왕복 39 µs(호스트 8.3, 4.7배), Win32 event/SRW
  29–30 µs(호스트 Wine 10 µs, 3배). 1v에서는 1.0–2.0배이므로 원격 wake(IPI/
  mailbox/idle 탈출) 비용이 지배적이라는 가설. `core_scheduler` futex wake→turn과
  함께 분해할 것.
- **`clock_gettime` ~0.45 µs/호출** (호스트 vDSO 0.03–0.06 µs, ~10배): 모든 이벤트
  루프 타임스탬프에 붙는다. Linux ELF 런타임에 vDSO(`AT_SYSINFO_EHDR`)가
  없어 매 호출이 커널 syscall을 탄다(구현 범위 미포함).
- Win32 파일 64 KiB read/write ~24 µs(2026-12-16 8v 실측 `file_write_64k` 24.2 µs,
  `file_read_64k` 24.7 µs; 호스트 Wine 4–8 µs). `NtReadFile`/`NtWriteFile`은 이미
  정적 허용(`Win32OffloadPolicy::Static`)으로 Ring 3 `syscalld`를 우회해 직접
  `kernel_vfs_*`를 호출하며, 남은 비용은 마이크로커널 Ring 3 `vfsd` IPC 경계다.
  open/close(25.7 µs)와 스레드·프로세스 생성(`thread_create_join` 236.2 µs,
  `process_create_wait` 7,125.6 µs)은 호스트 Wine보다 빠르다.
- 미측정: blocking 소켓(netd)·대량 파일 I/O·Win32 GUI 메시지 루프. 이 프로브의
  p99는 다른 서비스의 debugcon/호스트 노이즈를 그대로 포함하며 반복 실행 분포는
  아직 없다(케이스당 1–2회 실행).

## 후속 점검 및 프로세스 그룹 시그널 (2026-12-16)

- `kill(0, sig)` 및 `kill(-pgid, sig)` 프로세스 그룹 시그널 전달을 `kernel/ps`
  (`for_each_visible_process`)와 `kernel/compat` (`kill_process_group`)에 구현했고,
  `apps/waitprobe/waitprobe.c`에 `signal_kill_process_group` 케이스(`setpgid(0, 0)` +
  `kill(0)` + 부모 `kill(-child)` + `reap`)를 추가했다(`kill(-1)` 전체 브로드캐스트는
  범위 밖 `ENOSYS` 유지).
- 8-vCPU KVM 실측: `waitprobe` 21/21 통과 (`nanosleep_1us` `p50=1.034 µs / p99=1.074 µs`로
  양봉 재현 없음, `clock_gettime` `p50=0.480 µs`, `futex_pingpong_threads` `p50=28.34 µs`,
  `signal_kill_pingpong_processes` `p50=24.89 µs`, `signal_kill_process_group` `145.37 µs`),
  `winlat` 14/14 통과(`qpc` 500 ns, `sleep_0` 600 ns, `event_pingpong_threads` 29.7 µs,
  `srw_condvar_pingpong_threads` 28.9 µs, `waitable_timer_periodic_1ms` 29.9 µs `missed=0`).
