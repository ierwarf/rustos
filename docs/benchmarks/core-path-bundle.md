# 코어 외 경로 벤치 묶음 (구축 중)

전체 목표/남은 검증은 [진행표](core-paths-progress.md)에 유지한다. 이 문서는
측정 인터페이스이지 최적화 완료 선언이 아니다. 코어 IPC 자체는 최적화 대상에서
제외하며 상태 변화 이후 IPC 비용이 영구 증가하는지는 계속 검사한다.

## 실행

```sh
cargo xtask bench --suite core_syscalls --rustos-vcpus 1
cargo xtask bench --suite core_chrome --rustos-vcpus 1
cargo xtask bench --suite core_abi --rustos-vcpus 1
cargo xtask bench --suite core_seek --rustos-vcpus 1
cargo xtask bench --suite core_memory --rustos-vcpus 1
cargo xtask bench --suite core_lifecycle --rustos-vcpus 1
cargo xtask bench --suite core_data --rustos-vcpus 1
cargo xtask bench --suite core_socket_buffered --rustos-vcpus 1
cargo xtask bench --suite core_readiness --rustos-vcpus 8
cargo xtask bench --suite core_readiness_placement --rustos-vcpus 8
cargo xtask bench --suite core_scheduler --rustos-vcpus 8
cargo xtask bench --suite core_state --rustos-vcpus 8
cargo xtask bench --suite core_gui --rustos-vcpus 8

# 같은 ELF, 같은 호스트에서 별도 Linux KVM 게스트 실행
# 8 vCPU 비교 시 필수: export PERF_GAP_LINUX_KERNEL=/absolute/path/to/x2apic/bzImage
cargo xtask bench --suite core_syscalls --linux-guest --rustos-vcpus 1
# 위 명령이 출력한 guest.log 경로 사용
cargo xtask bench --suite core_syscalls --rustos-vcpus 1 \
  --linux-baseline build/bench-linux/<private-run>/guest.log
```

`--suite`는 `--isolate-probe`의 별칭이다. 각 묶음은 1/8 vCPU를 별도로
실행한다. 기존 단일 프로브와 shipping IPC 최대값 게이트의 시간 제한은
변하지 않는다. **여러 경로 수집 전용** 묶음만 120초로 제한되며, 이 시간 안의
UI 준비를 제품 부팅 예산 통과로 해석하지 않는다.

벤치 빌드는 기존 signed xtask 경로를 사용한다. RustOS 원시 로그·실제 app/kernel/UI
ELF·DVM serial 로그·소스 해시·토폴로지·프로파일 플래그는 `build/bench-core/`의 고유 private
디렉터리에 남긴다. 실행 중 소스나 ELF 변경, linked/staged 불일치는 거부한다.
Linux 수집기는 기존 DVM 커널 또는 `PERF_GAP_LINUX_KERNEL`의 비교 커널을
읽고 별도 initramfs를 생성한다. DVM rootfs나 서비스를 수정하지 않는다.
동일 app ELF, glibc 라이브러리, PID1, 커널 해시, VMM 명령과 원시 로그는
`build/bench-linux/`에 남긴다. 1 vCPU 또는 비교 커널 지정 시 RustOS와
같은 Cloud Hypervisor 바이너리로 실행한다. 8 vCPU에서는 x2APIC 지원
커널을 지정해야 한다. 미지정 시 기존 Q35/KVM 수집은 진단 전용이며
비율표에 쓰지 않는다. Linux의 초기 RAM은 2 GiB다. 최소 토폴로지이므로 RustOS의
살아 있는 데스크톱 부하까지 동일하다는 주장은 하지 않는다.

비율표는 동일 호스트 boot ID, VMM SHA-256, app ELF, suite, vCPU 수와 CPUID p50의 3% 이내
일치를 요구한다. 또한 runner exit=0, timeout 없음, 시작 전 PID1의 정확한
CPU 마스크 확인, end 뒤의 정확한 PID1 성공 기록, 원시 로그와 메타데이터
해시를 포함하는 source/ELF-bound collection seal이 필요하다. 실패한 아카이브를 나중에
비교 기준선으로 되살리지 않는다. 정규화/이상치 삭제는 하지 않는다. 과거 기준선이나 한 쌍의
비율만으로 개선을 주장하지 않고, 변경별 토글·재빌드·동시간대 ABAB가 별도로
필요하다. Linux 부팅/GUI의 동등 워크로드는 아직 이 수집기의 범위가 아니다.

## 전체 Linux ABI 커버리지

`core_abi`는 앱 소유 FD·메모리·프로세스의 대표 시나리오만 호출한다. raw syscall을
직접 재므로 libc fallback/vDSO는 포함하지 않는다. 파일/시그널/스케줄러 조회,
준비된 pipe/epoll, memfd I/O, 새 FD 생성 등은 설정·정리와 검증을 타이밍 밖에 둔다.
추가 시나리오는 전용 `/tmp` 디렉터리의 파일 생성·이름 변경·삭제·타임스탬프,
memfd 조작, 연결된 AF_UNIX 메시지와 nonblocking abstract UNIX 연결, 신호 0의
자기 프로세스 검사 및 같은 affinity/priority/robust-list 값의 재설정을 포함한다.
memfd의 `fsync`/`fdatasync`는 실제 디스크 durability 측정이 아니다.
`abi_close`는 별도 실행파일 FD를 미리 열고 최종 참조의 raw `close`만 잰다.
타이밍 밖에서 `F_GETFD`가 `EBADF`인지 검증한다. `file_open_close`와 달리
경로 조회나 OPEN의 비용을 포함하지 않는다.
동일한 2,000 warmup + 2,000 samples를 요구한다. 이 묶음만 이름별 `abi-errno-N`,
`abi-fixture`, `abi-semantics` 결과를 허용하며, 완전성은 정확히 한 결과가 있다는
뜻이지 모든 시나리오가 성공했다는 뜻이 아니다. 실패한 연산은 p50/p99를 내지 않는다.

`tools/bench/syscall-coverage.py --table <Linux 소스의 arch/x86/entry/syscalls/syscall_64.tbl>
--runs <suite 실행 로그 디렉터리> [--chrome-trace <strace>]`로 64/common 번호 전체를
측정·전용 시나리오 필요·의도적으로 제외·legacy로 나눠 렌더링한다. 각 디렉터리는
`<suite>.linux.log`, `<suite>.rustos.log`에서 원래 xtask 아카이브를 참조한다. 같은
호스트 boot, 소스, ELF 및 vCPU 묶음만 같이 표시한다. 일반 묶음에서 실패한 일부
행은 진단용이며 Linux 비교 통과나 최적화 완료를 뜻하지 않는다. 호스트/장치 상태를
바꾸는 호출을 임의 인자로 일괄 실행하지 않는다. 커널 기능 지원 판단이나 실제 Chrome
시작 시간을 이 표가 대체하지 않는다.

### 부팅 이미지 INFO 캐시 A/B

`vfsd`는 불변 부팅 이미지의 `INFO` 성공/확정 `ENOENT`만 최대 128개의 정확한
경로 키로 캐시한다. broker 오류는 캐시하지 않는다. 일반 mount 메타데이터, 권한,
파일 데이터와 open/close checkpoint·회계는 바꾸지 않는다. `core_chrome`의 경로
`statx`/`access`와 `core_syscalls`의 `openat`을 검증한다. `RUSTOS_VFS_EARLY_INFO_UNCACHED=1`
빌드는 비교용으로 INFO 캐시만 끈다. 설정·미설정을 번갈아 실행하고, 같은 부팅에서
수집한 Linux 기준의 원시값은 별도로 보관한다.

`RUSTOS_VFS_CONTROL_PROFILE=1`은 64회당 한 번 `vfsd` 요청 처리·rootd 왕복과
rootd의 응답·감독 상태 게시 시간을 기록한다. 서로 다른 표본의 분위수를 차감하지
않으며 Linux 비율/IPC 최대값 게이트에서 거부한다. `RUSTOS_ROOTD_EAGER_CHECKPOINT_WATCH=1`
은 일반 rootd 체크포인트 처리의 이전 방식(요청마다 watch 게시)을 비교하기 위한
빌드 옵션이다. 둘 다 미설정인 결과가 기본 빌드 결과다.

## 프로브 의미

- `core_syscalls`: getuid, 8-byte memfd read/write, ELF openat/stat,
  pipe2 생성, 빈 epoll wait(0 timeout), waiter 없는 private futex wake.
  epoll/futex의 빈 상태를 실제 대기/깨우기 비용으로 인용하지 않는다.
- `core_chrome`: [실제 Chrome 시작 추적](../ai/chrome-gap-fs-net.md#actual-host-trace-evidence)에서 고른 Linux ABI 마이크로벤치.
  실행 파일 `statx` (경로 성공, 의도한 `ENOENT`, FD+`AT_EMPTY_PATH`), `access(F_OK)`,
  일반 파일 `readlink`의 의도한 `EINVAL`, 실행 파일 FD `close`, raw `getpid/gettid`,
  미리 readable인 level-triggered FD `epoll_wait(0)`, 연결된 AF_UNIX seqpacket의
  64-byte `recvmsg(MSG_DONTWAIT)` / `sendto(MSG_NOSIGNAL)`. 메시지마다 payload와
  잘림 여부를 검사한다. blocking wait, FD 전달, 브라우저 지연은 측정하지 않는다.
  `core_syscalls`, `core_memory`, `core_scheduler`로 read/write, VM 조작, futex를 보완한다.
- `core_seek`: 실행 파일의 `SEEK_SET` 0과 실제 4–8 KiB 위치 변경, `SEEK_CUR`
  조회와 위치 변경, provider `SEEK_END`. 측정 전에 dup, pread/read, 잘못된
  위치와 `O_PATH` 결과를 검증한다. `RUSTOS_VFS_REMOTE_SEEK=1`을 RustOS 빌드에
  설정하면 같은 probe에서 로컬 위치 조작과 EOF 쿼리 최적화를 끄고 기존 경로를
  비교한다. `RUSTOS_VFS_DURABLE_SEEK_END=1`은 EOF 쿼리 최적화만 끈다.
  `seek_end_immutable`은 양쪽에 서명 이미지와 동일한 initd ELF를 두고
  `RUSTOS_VFS_QUERY_IMMUTABLE_EOF=1`로 불변 EOF 경로만 비교한다.
  `seek_end_mutable`은 별도 FD의 `pwrite` 확장과 `ftruncate` 축소를 번갈아 수행하고,
  변경 뒤 실제 위치와 반환값을 검증한다. 파일 변경 자체는 계측 범위 밖이다.
  `seek_directory_page`는 한 레코드가 들어가는 `getdents64`를 재고, 타이밍 밖에서
  dup으로 위치 공유, 되감기 및 RustOS 복사 실패 뒤 위치 보존을 검사한다.
  `RUSTOS_VFS_LEGACY_DIRECTORY_AND_TMPFS_CURSOR=1`로 이전 체크포인트 경로를 비교한다.
- `core_memory`: 4 KiB mmap 예약, resident munmap, RW→R mprotect,
  익명 페이지 첫 쓰기 fault, **fork 밖에서 준비하고 child의 첫 store만 재는**
  `cow_first_write`. COW는 parent/child의 서로 다른 값과 child stamp를 검증한다.
- `core_lifecycle`: 기존 fork+wait, fork+exec+wait, thread+join,
  exec 교체, child first-turn, exit→wait 반환, 전체 fork+COW 검증 트랜잭션.
  기존 이름 `exit_retire_to_reap`은 child가 memfd에 stamp를 쓰기 직전부터
  parent가 종료 상태를 받은 wait 반환까지다. 실제 커널 슬롯·MM 회수를 재지 않는다.
  `fork_cow_private_write`와 COW 첫 store의 시간을 혼동하지 않는다.
- `core_data`: `/tmp`의 warm-cache regular-file 4K/64K/1M read/write,
  같은 파일 open+close, 128개 4 KiB 파일의 batch open+close,
  1-byte pipe/socket 왕복 ACK, 4K/64K/1M pipe/socket transfer+ACK.
  short read/write는 반복하여 지정 크기 전체를 전달한다. 모든 write는 이전과
  다른 payload를 사용하고 readback/consumer가 전체 bytes를 검사한다.
  저장장치 durability나 cold-cache 디스크 처리량은 측정하지 않는다.
  소켓은 AF_UNIX stream이다. 별도 AF_UNIX ACK 채널과 consumer 검증 비용도
  transfer 시간에 포함된다.
- `core_socket_buffered`: 같은 프로세스의 AF_UNIX stream socketpair에 4 KiB 또는
  32 KiB를 미리 쓴 후 전체 read만 측정한다. 8회 warmup, 128회 sample이며
  매번 다른 payload의 모든 바이트를 검증한다. 이미 준비된 데이터의 읽기이며
  blocking wakeup이나 양방향 transfer 성능을 뜻하지 않는다.
- `core_scheduler`: sched_yield, 실제 kernel waiter를 깨우는 private futex의
  wake→첫 계측 사용자 turn, 8-worker 동시 깨우기. wake 결과가 정확히 1이
  아니면 전체 프로브를 실패시키며 빠른 early wake를 샘플로 바꾸지 않는다.
  CPUID APIC 관찰은 end stamp **이후**여서 latency에 VM exit를 추가하지 않는다.
  별도 진단 `--isolate-probe smp_balance_futex_trace`는 같은 8-worker 케이스에서
  `FUTEX_WAKE` 반환 시각도 찍어 호출 구간과 반환 이후 구간을 구분한다. 반환 전
  실행된 worker의 반환 이후 대기는 0으로 표시한다. 이 추가 타임스탬프가 있는
  실행은 기존 latency gate의 대체가 아니다.
  관찰 직전 migration은 가능하므로 stamp와 CPU가 원자적으로 짝지어졌다고
  주장하지 않는다. histogram 합은 전체 timed sample 수와 반드시 일치한다.
- `core_state`: before 및 fork/exec/exit/signal/mmap/thread 후 null+실제 fused IPC.
  fork 단계는 child exit+wait를 포함하고, 별도 exit 단계는 nonzero terminal status의
  reap도 검증한다. 비교 전 child/thread를 정리해 runnable 부하를 늘리는 시험과
  영구 상태세 시험을 구별한다. Linux에는 RustOS IPC를 에뮬레이트하지 않는다.

`core_readiness`는 미리 읽을 수 있게 채운 fd의 조회가 아니라, 비어 있는
nonblocking pipe를 지속 등록한 epoll과 별도 writer의 새 readiness를 잰다.
warmup 32회 뒤 연속 1,024회, writer의 8-byte write 직전부터 epoll 반환
직후까지 같은 guest의 ordered TSC interval이다. 두 스레드는 고정 CPU에
pin하지 않는다. 각 표본은 빈 epoll, 정확한 EPOLLIN token과 순번 payload,
증가 시점을 검증한다. 제어 handshake·200 µs 대기·읽기/검증은 구간 밖이다.
200 µs는 waiter에게 park 기회를 줄 뿐 매번 이미 커널에서 잠들었다는 증거는
아니다. 해당 조건이나 물리 입력·inputd의 provider 신호를 재현했다는 주장도
아니다. 1/8 vCPU Linux 게스트에는 같은 app ELF와 같은 시나리오를 사용하며
기존 CPUID/아카이브 gate를 통과한 비교만 인정한다. p50/p99/max는 원시 로그에
함께 기록하고 느린 표본을 제외하지 않는다.

`core_readiness_placement`는 8-vCPU 게스트에서 같은 측정을 reader/writer
0/0, 0/1, 1/0 세 배치로 각각 1,024번 수행한다. 먼저 정확한 affinity mask가
왕복하는지 검증하고 양 스레드에서 구간 전후의 Linux `getcpu` 결과도 확인한다.
게스트 vCPU만 고정하며 호스트 물리 코어 고정이나 epoll park 완료를 뜻하지 않는다.
기존 unpinned 결과와 합치지 않으며 독립 부팅에서 CPUID 보정 기준이 어긋나면 비율은
제시하지 않는다.

`core_gui`는 별도 UI 측정이다. 기존 private KVM probe selector와 acceptance
profile을 함께 주입하고 DVM의 bounded uinput/evdev 부하를 켠다. GUI 측정과
IPC 최대값 게이트·Linux syscall 기준선을 혼합하지 않는다. 현재 Linux GUI
비교 경로는 없으며 다른 Linux 결과로 대체하지 않는다.

이 실행은 별도의 **RustOS epoll 반환→UI 스레드 dequeue** 분포도 필수로
수집한다. 입력 reader의 첫 8개 FIFO 이벤트는 warmup이고 이후 연속 128개를
나노초로 기록한다. 세부 분포는 epoll→read 시작, populated READ 호출
(inputd 서비스 비용 포함), read 반환→큐 publish 시도, publish 시도→UI
dequeue다. 마지막 구간은 큐가 꽉 찼을 때의 송신자 대기까지 포함한다.
기존 큐와 wire 레코드는 그대로 두고 별도의 고정 크기 sidecar만 사용한다.
렌더·handoff 수집이 모두 끝난 후에만 내보내며, 어느 한 쪽 표본이 누락되거나
순서·합계가 틀리면 수집 실패다. 보고되는 handoff p99 1 ms 미만 여부는
입력 장치→inputd, epoll 반환 전 대기, 앱 dispatch, GPU 또는 물리 scanout의
지연을 보증하지 않는다. 두 분포는 개별 이벤트↔프레임 1:1이 아니므로
서로의 p99를 더하지 않는다.

동결한 프레임 및 handoff 레코드는 각각 단일 debug admission으로 내보낸다.
미수락(`EAGAIN`)만 배치의 제한 시간 안에 재시도하고, 부분 수락이나 누락은
성공 END로 보고하지 않는다. 디버그 전송 대기는 측정에 포함하지 않는다.
보조 DVM receipt까지 필요한 원인 분석은
`tools/bench/summarize-input-tail.py --show-tail --require-dvm --include-handoff LOG`으로
p99와 최대 프레임을 정확한 frame identity에 연결한다. 직전 **입력 프레임**의
in-flight 구간과의 겹침을 같은 RustOS 시계에서만 계산하며, 겹침이 대기의
원인을 단독 증명하지는 않는다. DVM 시계값을 RustOS 시각에서 빼지 않는다.

실험용 Cloud Hypervisor 빌드는 `RUSTOS_CH_GPU_BOUNDED_CONTROL=1`에서
virtio-gpu 제어 큐를 최대 8개 명령 또는 500 µs 단위로 다시 넘겨준다. 한 명령
실행 중에는 선점하지 않으며 완료 fence 검증은 동일하다. 최종 used queue와
인터럽트를 공개한 뒤 남은 명령을 스스로 깨운다. uiserver 통합 깨우기 옵션과
독립이고 기본 GPU 동작을 바꾸지 않는다.

UI의 **cursor가 실제 변한 input drain**에서 시작해, 그 이후 최신 cursor scene을
포함한 accepted GPU frame의 render/present receipts를 모두 검증한 직후까지
잰다. warmup 16개 input-bearing frame의 completion을 받은 뒤 128개 frame의
전체 samples를 모은다. backpressure 중 여러 drain은 한 frame으로 coalesce될 수
있으며 가장 오래된 소비 시각, 마지막 소비 시각, drain/event 수와 최신 좌표를
보존한다. 중간 cursor 위치가 모두 화면에 표시됐다고 주장하지 않는다.

측정값은 monotonic microseconds이며 consume→submit과 submit→observed-completion으로
분해한다. v2는 프레임 간격과 제출 슬롯 확인을 통과한 **성공 시도**의 작업 시작,
복사 시작, ioctl 시작도 기록한다. 소비→작업 시작에는 앞선 루프 작업과 대기가
섞여 있고, 실패한 제출 시도의 비용도 이 앞 구간에 남는다. 작업 시작→제출의
wall 구간에는 선점·호스트 지연 등이 남으므로, 별도로 같은 UI 스레드의
`CLOCK_THREAD_CPUTIME_ID` 차이를 기록한다. 이는 UI 스레드에 청구된 CPU 시간만
나타내며 GPU 실행이나 다른 스레드의 작업은 포함하지 않는다. CPU 시계 실패나
역전·누락된 표본은 수집 실패다. `UI CPU 1ms target`은 반올림하지 않은 나노초로
p99와 최대값을 검사하고 1 ms를 넘은 표본 수도 출력한다. 별도 p99/p50 품질표의
`FAIL`과는 다른 기준이다. `k`의 비트 0–6은 dirty scene, rebuild, 포인터 텍스처,
Wayland, 콘솔, dock, 시계 패치를 나타내며 `px`는 슬롯 재구성의 복사 픽셀 수다.
completion polling 지연도 포함한다. slot/provider generation/content epoch는
실제 pending GPU frame에 붙이며 첫 frame의 동기 retirement 이전에 등록한다. CPU ioctl 반환, submission, key echo, physical scanout/photon 시간과
혼동하지 않는다. 취소·역전·중복 receipt, provider 변경, input drop/error,
잘린/누락된 row·sentinel은 수집 실패다. 고정 배열에 기록하고 128개 completion
후 동결한 뒤에만 이 벤치의 출력/포맷팅을 수행한다. 다른 서비스의 기존 로그
간섭은 그대로 raw 지연에 포함된다. 별도 ipcbench 하드웨어 기준은 CPUID
50,000개와 ALU·atomic chain 각각 10,000개의 정확한 결과를 요구한다. 이 세
프로브는 isolate settle 후에 수집하므로 GUI 구간 전체의 host 안정성을 단독
증명하지 않는다.

일반 `cargo xtask bench`에도 상태 회귀 rail이 항상 포함된다. 모든 checkpoint와 20,000개씩의 IPC split이
존재해야 한다. null은 uaccess preflight의 fork/mmap/thread **이전**에 저장한
warm pristine 분포를, IPC는 before 분포를 기준으로 p50이 1.5배 이하여야 한다.
preflight 자체가 baseline을 부풀려 이후 상태세를 가리는 것도 거부한다.
이는 경로 전체의 p99 목표와 별개다. p99/p50 품질표는 raw 실패를 그대로 표시하며
수집 성공을 성능 목표 달성으로 바꾸지 않는다.

primitive는 2,000 warmup + 2,000 samples, bulk는 8 + 128, COW 첫 store는
8 + 128이다. 1-byte latency는 primitive 횟수를 쓴다. yield/CPUID/stamp는 기존
50,000 samples, IPC checkpoint는 기존 2,000 warmup + 20,000 samples를 유지한다.
8-worker balance는 8 warmup rounds + 256 measured rounds(2,048 samples)다.
`core_state`는 각 전체 IPC checkpoint 후 null syscall 분포를 진단용으로
재수집한다(`state-null-recheck`). 이 출력은 primary persistent-state rail의
샘플이나 합격 기준을 대체하지 않는다. 출력은 bounded partial-admission을
처리하며 미수락 suffix만 yield/retry한다. 재시도는 측정 구간 밖이고,
소진 시 수집 실패이지 합격/샘플 누락 허용이 아니다.
정확한 lifecycle 횟수는 기존 함수와 공유 host 계약으로 검증한다.

ipcbench의 모든 TSC stamp는 `LFENCE; RDTSC; LFENCE`이며 비용을 빼지 않는다.
`core_gui`는 RustOS monotonic Instant를 사용하며 TSC ticks로 위장하지 않는다. RustOS 스레드 간 handoff 차이는
같은 monotonic clock에서만 계산하고 DVM 시각과 섞지 않는다. setup, allocation,
검증 및 teardown은 해당 연산 이름이 포함하는 경우를 제외하면 timed interval 밖이다.
묶음의 앱 출력은 전부 수집 후 내보낸다. 다른 서비스의 debugcon/IRQ/host 지연은
raw 꼬리에 남는다. ENOSYS·오류·short transcript·skip은 저렴한 성공 샘플이 아니라
**미지원/불완전 측정**이고, 묶음 전체의 collection COMPLETE를 거부한다.

## 아직 필요한 0단계 증거

- 모든 묶음의 실제 RustOS/Linux 1·8 vCPU 실행 및 비율표.
- 서비스별 boot와 GUI 입력→실제 프레임 완료의 반복 분포, 동등 Linux GUI 기준.
- shipping/프로파일 분리, ordered-TSC 비용 분해 및 ABAB 자동 기록.
- pipe2 미지원 등 드러난 coverage gap의 구현/소유권 결정과 후속 재측정.

새 ABI나 서비스 구조를 도입해야 하는 경우에만 설계 결정을 사용자에게 확인한다.
