# RustOS 네트워크 개선 계획: 스택 턴과 소켓 요청의 경쟁부터 줄인다

상태: **구조 변경 적용, 성능 검증 일부 완료**. 단일 `netd` 소유자 안에서 수신과
송신 스캔을 배치 경계로 분리했다. 소켓 송신 요청을 한 번 앞당기는 후보는 기본
slirp에서 이득이 없어 제거했다. 수치와 미검증 범위는
[세션 기록](https://github.com/ierwarf/rustos/blob/e4d211bc4ca6c1af96774ea247a32a2a4dc60c67/docs/ai/session-handoff.md#network-speed-split-packet-processing-2026-12-02)에 있다.
패킷·타이머·소켓 정책은 계속 Ring 3 `netd`가 소유한다. 커널은 IPC/깨움과
권한·수명 관리, Linux DVM은 장치/링 전달을 맡는다.

## 우선순위

| 순서 | 작업 | 이유 / 다음 단계로 넘어가는 조건 |
| --- | --- | --- |
| 0 | 비교 기준을 고정한다 | 로그, 부팅 순서, 백엔드와 코어 배치가 결과를 바꾼다. |
| 1 | `netd`의 스택 턴과 소켓 요청을 유한하게 교대한다 | 기본 slirp 업로드에서 확인한 가장 큰 대기는 다음 IPC 수신 **전**이다. |
| 2 | 짧은 지연 ACK를 검증한다 | passt에서는 10 ms 정체의 인과관계가 확인됐다. 기본 slirp에는 같은 변경이 이득이 아니었다. |
| 3 | passt의 업로드 재전송을 분리한다 | 약 1초 꼬리의 손실 위치를 찾기 전에는 기본 백엔드를 바꾸지 않는다. |
| 4 | 필요하면 TCP 스트림용 공유 데이터 경로를 만든다 | 교대 개선 뒤에도 동기 요청이 병목일 때만 새로운 ABI와 수명 관리 비용을 부담한다. |

pas​st가 필수 배포 대상이면 2·3의 검증을 1과 병행할 수 있다. 단, 처음부터 변경을
합쳐 벤치하지 않는다. ACK 정책과 요청 교대가 각각 무엇을 바꿨는지 먼저 판별한다.

## 0. 기준 및 승인 기준

- 같은 호스트·서버·MTU·DVM 이미지와 vCPU 수에서 4 MiB 업/다운과 1 KiB 지연을 잰다.
  링/IPC 진단 출력은 측정 구간 밖으로 보낸다. 비교는 우선 1 vCPU로 하고, 후보가
  남으면 4 vCPU, 단일 스트림과 여러 스트림, 양방향 동시 전송에서 반복한다.
- A/B 순서는 교차 배치하고 처음에는 최소 3쌍의 독립 부팅을 사용한다. 같은 부팅의
  반복은 독립 부팅처럼 세지 않는다. 중앙값뿐 아니라 부팅별 값, 지연 꼬리, 실패와
  TCP 재전송을 남긴다. 1초 꼬리를 판단할 때는 후보당 최소 100개 이상의 흐름을
  모으고, 미관측을 안전 증명으로 보지 않는다.
- 기록할 값: `send`의 netd 수신 전 대기 p50/p95, 턴의 wall/CPU, 호출 수와 실제 바이트,
  전송 구간별 ACK 수·ACK 지연·재전송, RX/TX 링 점유와 거절 수. 작은 소켓 요청
  p95와 FIN/RST/타이머/준비성의 정확성은 가드레일이다.
- **초기 합격 목표**(측정치 아님): 1단계는 기본 slirp 4 MiB 업로드 중앙값을 15% 이상,
  `send` 수신 전 p95를 25% 이상 줄인다. 2단계는 passt에서 10 ms 반복 공백을
  없애고 즉시 ACK 실험과 비슷한 다운로드를 내면서 ACK 수를 그보다 줄인다. 보호
  코호트에는 재현되는 5% 초과 퇴행, 새로운 타임아웃·손실·기아를 허용하지 않는다.

## 1. 한 스택 소유자 안에서 요청과 패킷을 교대

`services/netd/src/service_loop.rs`의 현재 루프에는 전부 소비한 스택 턴 사이에
nonblocking receive가 있지만, 요청이 올 때 이미 시작된 턴까지 줄여 주지는 않는다.
실제 기본 slirp `send` 64개에서 동기 IPC wall의 73%가 netd가 다음 수신을 하기 전이고,
그 구간의 99%가 앞선 스택 턴과 겹쳤다. 요청 처리→응답 발행은 중앙값 1.6 µs였다.
64→16 프레임으로 상한만 낮춘 앞선 A/B는 이득을 입증하지 못했다.

1. 기존 RX 도어벨/IPC 대기를 유지한다. 기준 대비 **배치 경계에서 IPC에 기회를 주는
   후보**를 먼저 실험한다. 여러 배치를 연속 소화하기 전에 이미 대기 중인 요청에
   유한한 수신 기회를 주고, 요청을 한 묶음 처리한 뒤에는 RX/TX와 프로토콜 타이머를
   반드시 진행한다. 매 프레임이나 유휴 상태에서 IPC를 폴링하지 않는다.
2. 첫 후보는 기존 `NET_BROKER_BATCH_MAX_FRAMES`의 배치 경계를 활용한다. TX에 공간이
   있고 기한이 임박한 RX/타이머에 밀리지 않는 스트림 송신부터 평가한다. 요청 FIFO를
   건너뛰지 않고, 먼저 소비해야 하는 RX/FIN/RST 상태나 오류는 앞선 의무로 남긴다.
   스택 작업이 남으면 재진입 의무를 보존하고, 큐가 비면 기존 합성 대기로 잔다.
3. 준비성 전이/부분 송신/`EAGAIN`/half-close/동시 close·poll을 검증한다. RX 연속
   입력 중 IPC가 굶거나, IPC 폭주 중 재전송·ACK 타이머가 굶으면 후보를 내린다.
   새 원자적 arm/recheck가 필요하다면 기존 wake 계약을 깨지 않는 모델/테스트를 붙인다.

참고: [Linux NAPI 처리 예산](https://docs.kernel.org/networking/napi.html#datapath-api)은
소유권을 가진 poll 작업을 제한된 양으로 진행하고 남은 일을 별도로 계속한다. 여기서
가져올 것은 **유한한 작업 단위와 재진입 규칙**이지, Linux의 Ring 0 정책이 아니다.

## 2. ACK 지연을 별도 정책으로 검증

pas​st에서 smoltcp의 10 ms 지연 ACK만 끈 진단 A/B는 221.17→49.33 ms였고 반복
10 ms 공백이 사라졌다. slirp는 33.59→37.08 ms로 같은 이득이 없었다.

- smoltcp의 [소켓별 `set_ack_delay`](https://docs.rs/smoltcp/0.13.0/smoltcp/socket/tcp/struct.Socket.html#method.set_ack_delay)로
  **10 ms / 2 ms / 즉시 ACK(진단 대조군)**를 비교했다. 2 ms에서 passt 반복
  정체가 사라졌고 즉시 ACK 대비 ACK 수가 적었다. 1 ms 이하 조정은 하지 않는다.
  새 주기적 폴링 없이 기존 가장 이른 프로토콜 기한을 사용한다.
- 고정 단축으로 ACK 수나 CPU가 늘면, 짧은 버스트의 끝·수신 여유 재개처럼 수신 측에서
  관측 가능한 조건에만 빠른 ACK를 적용할 가치가 있는지 검토한다. 처음부터 TCP
  내부를 포크하거나 백엔드 이름으로 TCP 동작을 하드코딩하지 않는다.
- [RFC 5681 §4.2](https://www.rfc-editor.org/rfc/rfc5681.html#section-4.2)의 매 두 번째
  full-size 세그먼트 ACK 권고와 최대 지연 제약, 손실 복구 시 ACK 동작을 보존한다.
  [Linux `TCP_QUICKACK`](https://man7.org/linux/man-pages/man7/tcp.7.html)도 영구
  모드가 아닌 일시적 전환이다. 현재 2 ms 정책의 검증 범위는 로컬 전송이다.
  WAN 지연·손실 및 양방향 다중 플로우는 별도 검증이 필요하다.

## 3. passt 업로드 1초 꼬리: 두 원인을 분리해 수정

TX 링 포화로 `netd`가 미수락 프레임을 버리는 문제는 TX 공간 통지와 FIFO 보존으로
수정했다. 그 뒤 남은 정체는 별개였다. 재전송의 시작 번호만 찾으면 첫 프레임을 놓친다.
바이트 구간을 대조한 11건은 모두 첫 프레임이 링크에 있었고, `passt`가 호스트 TCP
소켓에 일부만 써서 세그먼트 중간까지만 ACK했다. ACK 두 개만으로는 `netd`의 빠른
재전송을 촉발하지 못하므로 약 1초 타이머가 만료됐다.

[선택형 passt 도구](../../../tools/kvm-passt/README.md)는 실제 호스트 송신 큐 크레딧까지
반영해 창을 광고한다. TCP 타이머나 링 크기를 바꾸지 않는다. 검증은 로컬 stream
모드에 한정하며, 기본 slirp와 vhost-user 모드는 변경하지 않는다.

## 4. 잔여 병목: 소켓 바이트 전송과 동기 IPC 왕복을 분리

1 GB 로컬 대조에서 Linux 게스트도 slirp 업로드에 5.05초가 들었고, RustOS는
6.28초였다. 반면 다운로드는 Linux 1.24초, RustOS 4.07초로 게스트 내부 경로의
격차가 크다. RustOS는 1 GB 업로드에서 `send()`를 약 11만 번, 다운로드에서
`recv()`를 약 6만 번 호출했다. 시계 syscall을 빼도 대기가 첫 RX 브로커 호출로
옮겨갔으므로, 부수 비용 감소를 동기 요청 왕복 감소로 간주하지 않는다.

`connect`/옵션/상태/수명은 IPC로 유지하고, TCP 바이트 이동만 제한된 공유 큐와
credit으로 분리한다. [Fuchsia StreamSocket](https://fuchsia.dev/reference/fidl/fuchsia.posix.socket#StreamSocketDescribeResponse)의
제어 인터페이스와 소켓 핸들 분리, [Linux AF_XDP](https://docs.kernel.org/networking/af_xdp.html#rings)의
SPSC 소유권 및 필요 시 깨움이 참고다. AF_XDP를 애플리케이션 TCP ABI로 가져오거나
DVM의 raw 링을 앱에 노출하자는 뜻은 아니다.

- 첫 후보는 사용자 매핑 대신 kernel-owned FIFO로 동기 응답만 분리한다. 동일
  open description의 `dup`/`fork`/fd 전달은 같은 FIFO를 쓰고, 커널이 커밋을
  직렬화한다. [FIFO 실험 기록](https://github.com/ierwarf/rustos/blob/e4d211bc4ca6c1af96774ea247a32a2a4dc60c67/docs/ai/session-handoff.md#network-speed-reply-free-tcp-send-experiment-2026-12-03)에
  선택형 이미지와 기존 IPC의 비교가 있다. 추가 복사는 제거하지 않았다.
- 짧은 송수신, `O_NONBLOCK`, EOF/RST, `poll`/`epoll`, half-close 및 종료와 revoke
  경합을 기존 동작과 대조한다. 데이터 경로를 분리하더라도 netd가 TCP 정책을 계속
  집행한다. 새 경로가 실제 왕복과 복사를 줄였는지는 호출·바이트·CPU로 검증한다.
- 호출당 32 KiB 확대, 요청 worker 증설, 전역 즉시 ACK, GRO/TSO나 링 확대부터
  하지 않는다. 각각이 해당 구간을 줄인다는 용량/드롭/CPU 증거가 먼저다.

## 5. 2026-12-14 로컬(127.0.0.1) 경로 측정과 수정

`--net-bench`(`docs/ai/commands.md`)로 TCP/UDP 로컬 경로를 잰다. 결과와 미검증 범위는
[세션 기록](https://github.com/ierwarf/rustos/blob/e4d211bc4ca6c1af96774ea247a32a2a4dc60c67/docs/ai/session-handoff.md#tcpudp-local-path-lost-loopback-wake-and-udp-round-trips-2026-12-14)에 있다.

- TCP: 스택 패스 **뒤의** 송신(스트림 TX 배출, 창이 다시 열린 뒤의 갱신)이 루프백 큐에
  남긴 세그먼트를 소유자가 "남은 일"로 보지 않아 100 ms 유휴 백스톱까지 잤다. 루프백
  큐가 비지 않았으면 곧바로 다음 턴을 소유한다. 1 vCPU 16 MiB 스트림 42 → 약 400 MiB/s.
- UDP: blocking 요청을 수신 스레드에서 한 번 먼저 시도하고, `EAGAIN`일 때만 worker로
  넘긴다(worker는 epoch를 먼저 읽고 다시 시도한 뒤 기다린다). UDP/ICMP 조회·수신은 패킷을
  만들지 않으므로 소유자 턴을 요구하지 않는다.
- 남은 병목: netd 호출 하나가 20–40 µs이고 poll 기반 UDP 왕복에 약 10번이 든다. 일반
  `IPC_REPLY` + bounded 수신이라 resident IPC lane을 타지 않는다. 다음 후보는 TCP 스트림
  링과 같은 UDP 데이터그램 링, 또는 lane이 받는 bounded netd 수신이다(새 ABI 결정 필요).

## 6. 네이티브 비교 후속: 단계별 완료 조건

- **1 — TCP 로컬 융합.** 바이트 패턴을 검사하는 16 MiB `poll`/blocking 경로와 FIN 이후
  EOF를 모두 통과해야 한다. 이번 수정은 `SHUT_WR`의 RX 보존, 마지막 데이터 ACK 이후
  FIN, attach와 IPC 수신 사이의 byte-free handoff, 융합 복사 완료 시점의 wake 판정을
  포함한다. 반쪽 종료 정확성과 처리량/지연은 별도로 판정한다.
- **2 — UDP 데이터그램 수신 링.** bound UDP 소켓에만 고정 크기 레코드 링을 붙인다.
  0바이트 데이터그램, 주소를 포함한 `recvmsg`, `MSG_PEEK`/`MSG_TRUNC`, 배치 수신은
  같은 소비 커서를 쓴다. 오류 큐가 활성화됐을 때는 netd가 그 커서를 잠시 가져와
  ICMP 오류 우선순위를 유지하고, 재연결 시 이미 큐에 든 레코드도 새 피어로 필터링한다.
  `sendto`/`sendmsg`의 동기 라우팅·오류는 netd에 남는다. 빈 수신과 읽기 poll의 IPC
  제거와 전체 UDP 왕복 개선은 별도로 판정한다.
- **3 — DVM 대형 세그먼트.** 현 BAR 슬롯은 2048 B, 프레임은 1514 B 고정이며 DVM relay는
  AF_PACKET으로 일반 프레임을 냈다 받는다. 단순히 MTU나 슬롯을 늘려서는 TSO가 되지 않는다.
  `--dvm-net-bench`는 호스트 루프백 피어와 DVM을 경유하는 8 MiB 양방향 TCP 기준선을
  분리한다. 이 기준선에 프레임 수와 CPU 측정을 붙인 뒤, 협상된 세션 기능으로만 GSO
  descriptor를 허용한다. Linux DVM 6.12의 AF_PACKET은 `PACKET_VNET_HDR` 송신을
  지원하지만, 현재 relay는 이를 켜지 않는다. 첫 후보는 협상된 TX 전용 묶음 레코드와
  순차 TCP 세그먼트 병합이다. 레코드 전체의 크기·세그먼트 수·체크섬 오프셋을 검증하고
  수락/회수도 전체 단위로 한다. 미지원 피어와 RX는 기존 프레임 경로를 유지한다.
- **4 — netd bounded IPC.** 현재 direct resident register rail은 16 B이고 netd 요청
  헤더만 136 B다. syscall 번호만 허용 목록에 더하면 RPC가 resident rail을 타는 것이 아니다.
  메모리형 continuation을 별도 설계하거나, 고정 슬롯 ID를 쓰는 별도 소형 제어 메시지를
  설계한다. 양쪽 모두 요청/응답 custody와 DVM/stream/deadline 동시 wake를 보존해야 한다.
  작은 readiness RPC의 p50/p99와 lane admission 원인을 전후 비교한다.
- **5 — 멀티코어 스택.** 현재 stack owner와 `NetState` 락을 공유하는 worker 증설은
  스택 분할이 아니다. 여러 동시 flow로 단일 소유자가 병목인지 먼저 확인한다. 첫 분할은
  ingress 분배와 연결별 고정 소유권을 분리하고, listen/accept·ephemeral 포트·ARP/ND·ICMP와
  DVM lease 교체는 단일 명시적 소유권을 유지한다. 1/다수 vCPU에서 동일 flow workload의
  합산 처리량과 flow별 p99, 공정성, 종료/재연결 정확성까지 비교한다.

## 7. 2026-12-16 통합 구현 및 실측 (Phase 3–5 + 잔여 엣지)

- **Phase 3 (DVM TX GSO 오프로드):** BAR2 후단(`15 × 64 KiB` 풀), `NET_BROKER_OP_PACKET_TX_CAPS`, `TxStaging` 순차 IPv4 TCP 세그먼트 병합, `rustos-dvm-net` TX 전용 `PACKET_VNET_HDR` 경로와 비지원 피어 폴백(`tx_caps=0`)을 구현했다. Cloud Hypervisor + `passt` vhost-user NIC는 `ggso=0 gtso=0 gsg=0`을 노출하지만, vnet-header 소켓의 GSO 프레임은 NIC에 TSO가 없으면 Linux가 `validate_xmit_skb`에서 소프트웨어로 분할하므로 `ggso`로 게이트하지 않는다(`tx_gso=1 segmentation=software`). 이 경우 DVM 안의 커널이 64 KiB를 `1514 B` 프레임으로 쪼개 `passt`로 보내며, 쪼개기 비용은 DVM vCPU가 부담하고 RustOS 쪽은 슬롯·링 처리와 IPC 횟수만 준다. `--dvm-net-bench` 8 MiB 업로드가 GSO 프레임 129개(`tx_gso frames=129`, 8 MiB / 64 KiB)로 나갔고 양방향 검증은 통과했다. GSO 병합·검증·오류 거부는 단위/C 테스트로도 검증했다.
- **Phase 4 (`netd` bounded IPC·UDP 송신):** `ReceiveThread` 호출 분류, 64 KiB 힙 할당 제거(`NetdStagedRequest`), 16 B `VirtualTable` 콤팩트 레일(`NETD_COMPACT_OP_POLL_ONE` / `UDP_TX_SLOT`), `NET_REGISTER_*` 스필 수신과 `ParkedNetWait`(`RX_WAITER` 수명 이전), blocking/nonblocking 소형 UDP `sendto` 콤팩트 슬롯 경로(`EAGAIN` 시 기존 blocking 폴백)를 적용했다.
- **Phase 5 (멀티코어 스택 샤딩):** `ShardCluster`(`Shard 0` 제어·DVM·리스터·ARP/ND/Netlink 단독 소유 + 대칭 4-tuple 고정 데이터 샤드), `TcpTermination` 샤드 분리, post-unlock 교차 샤드 루프백·외부 TX 배출, 공유 `SlotPool` 및 다중 요청 worker(`netd-rpc-*`)를 적용했다.
- **잔여 엣지·안정성 수정:** `STREAM_RING_SLOTS` `16 → 64`, 비융합 링 `EPOLLET` 세대 갱신 누락(`ring_progress`), attach 이후 `SO_RCVTIMEO`/`SO_SNDTIMEO` 링 회수(`retire_and_drain` + `blocking.rs` I/O 데드라인), attach 이후 `MSG_WAITALL` 순서 보존(`rx_ring` prefix + `smoltcp` tail), `tlb_shootdown.rs` `retry_after` 진행 및 `tlb-pv-flush-cap` 진단 추가 (`offered=true pv_tlb_flush=true`).
- **KVM 실측 (`--net-bench --dvm-net-bench`, idle 호스트):**
  - 1 vCPU: `tcp_stream` `162 MiB/s`, `tcp_stream_blocking` `100 MiB/s`, `tcp_rr p50=14 µs`, `tcp_edges ok`, `udp_call` `377/500 ns`, `udp_rr p50=83 µs` (`mean=150 µs`), `udp_burst 757/2000`, `dvm_tcp` `upload 101.4 ms / download 52.0 ms`.
  - 4 vCPU: `tcp_stream` `332 MiB/s`, `tcp_stream_blocking` `408 MiB/s`, `tcp_rr p50=43 µs`, `tcp_edges ok`, `udp_call` `492/470 ns`, `udp_rr p50=88 µs` (`mean=110 µs`), `udp_burst 2000/2000`, `dvm_tcp` `upload 105.1 ms / download 77.1 ms`.
  - 16 vCPU: `tcp_stream` `383 MiB/s` (`gaps_ge_900us=0`), `tcp_stream_blocking` `309 MiB/s` (`gaps_ge_900us=0`), `tcp_rr p50=25 µs` (`p99=55 µs`), `tcp_edges ok`, `udp_call` `487/450 ns`, `udp_rr p50=132 µs`, `udp_burst 2000/2000`, `dvm_tcp` `upload 87.6 ms / download 57.0 ms` (`tlb-ack-liveness-timeout` 미발생).
- **`passt` 소프트웨어 GSO A/B (1 vCPU, 5회씩):** `dvm_tcp` upload 중앙값 약 `108 ms`(`82–183`) → 약 `88 ms`(`81–96`); download는 변경과 무관하고 양쪽 모두 `50–180 ms`로 흩어진다. 4 vCPU 1회: upload `82 ms`, `tcp=ok udp=ok`, `udp_burst 2000/2000`. 개선은 크지 않고 표본이 작으므로 편차 감소 정도로 읽는다.
- **남은 격차:** 물리/vhost-TSO NIC에서의 하드웨어 TSO 실측, 비융합 링 ET-epoll 경합 외 다중 플로우 부하 분포, 호스트 루프백 대비 UDP RR(`83–132 µs` vs 호스트 `20–24 µs`) 격차, 물리 NIC/WAN 검증, PR 게이트 봉인.
