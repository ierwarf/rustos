# 앱 GPU 가속, 물리 하드웨어: DVM 소유 GPU 메모리 + amdgpu render-node 터널 (A2안)

상태: **설계안(2026-12-13 개정 2). 코드는 읽고 확인했지만 이 문서의 어떤 동작도
부팅이나 측정으로 검증하지 않았다.** 물리 `1002:1900`은 아직 앱 렌더링으로 부팅된
적이 없다([physical-gpu-status](physical-gpu-status.md), [G0 증거](chrome-gpu-g0-evidence.md)).
가상(virtio-gpu/virgl) 결과는 이 설계의 근거가 아니라 **재사용할 부품의 증거**로만 쓴다.

[rollout plan](chrome-gpu-rollout-plan.md)의 "native-context/Venus backing 게이트"는
물리 경로에서 **이 문서의 게이트로 대체**한다. 가상 레인의 virgl 경로는 그대로 둔다.

개정 이력: 개정 1은 "RustOS가 공유 aperture에서 BO를 할당하고 DVM이 amdgpu에 foreign
dma-buf로 import"하는 안(A1)이었다. 코드를 다시 읽고 **GPU 메모리를 DVM이 소유하는
안(A2)이 더 낫다고 판단해 교체**했다. 이유는 2절.

## 1. 결정

- VMM 전용 기술(virgl, Venus, virtio-gpu native context)은 쓰지 않는다. DVM은
  **드라이버 호환 전용**이다. DVM에는 `amdgpu`와 그것을 여는 최소 중개자만 둔다.
- 경계는 **DRM 커널 UAPI(ioctl)** 다. Mesa(UMD)는 RustOS 앱 안에서 수정 없이 돌고,
  `/dev/dri/renderD128`의 amdgpu ioctl을 RustOS가 DVM의 실제 `amdgpu` render fd로 전달한다.
- **GPU가 접근하는 모든 메모리의 할당·배치·이동·해제는 DVM의 amdgpu가 소유한다.**
  RustOS는 GPU에 메모리를 주지 않는다. RustOS는 (a) 객체를 핸들로 가리키고,
  (b) CPU가 필요한 BO의 페이지를 **리스(lease) 아래에서 앱 주소공간에 매핑**하고,
  (c) 한도를 과금·강제한다.
- CPU 공유는 **BO별 지연 공유**다. 앱이 `GEM_MMAP`/`mmap`할 때만 그 BO의 페이지를
  DVM이 고정(pin)하고 RustOS에 알린다. 매핑하지 않는 BO(렌더 타깃, 텍스처)는
  VRAM, 타일링, 압축을 포함해 amdgpu의 기본 동작 그대로다.
- 공유되는 페이지는 DVM 전체 RAM이 아니라 **GPU 풀**에서만 나오게 한다. 풀은
  호스트 소유 파일 하나이고, DVM에서는 별도 NUMA 노드의 시스템 RAM으로 온라인되며,
  RustOS에서는 읽기/쓰기 윈도우로 보인다(4.1). 이것이 불가능하면 대안 R(4.1)을 쓴다.
- 앱 렌더링(GPU 경로)은 기존 앱 버퍼 broker, `BufferPool`, aperture 크기 문제와
  **무관해진다.** 그것들은 CPU가 만든 버퍼를 표시하는 소프트웨어 경로에만 남는다.

## 2. 왜 A1(RustOS 소유 aperture)을 버렸나

| 항목 | A1: RustOS 할당 + foreign import | A2: DVM 할당 + 지연 공유 |
| --- | --- | --- |
| BO 종류 | amdgpu가 foreign sg BO를 **GTT 고정, 선형**으로만 다룬다(이동, VRAM, 타일, 압축 불가) | 모든 BO가 amdgpu 네이티브. VRAM, 타일, DCC, 이동 그대로 |
| 표시 | aperture 버퍼는 선형이라 DCC/modifier 이득이 없고 CPU 스냅샷 경로를 GPU 직접 샘플링으로 바꿔야 한다 | 렌더 타깃은 DVM 내부 PRIME으로 릴레이가 같은 amdgpu에서 import. 제로카피, modifier 확장 가능 |
| BO 생성 비용 | 생성마다 RustOS 할당 + export + PRIME import 왕복 | `GEM_CREATE`는 단순 전달. 공유 비용은 `mmap`한 BO에만 |
| 물리 위험 | amdgpu가 `ZONE_DEVICE` 외부 dma-buf를 import하고 IOMMUFD 매핑으로 GPU DMA가 되는지 **물리에서만** 확인 가능 | GPU는 DVM 자기 RAM만 접근하는 **일반 패스스루 경로**다. 남는 미지수(RustOS가 풀 윈도우를 일관되게 읽고 쓰는지)는 **GPU 없이 가상 레인에서** 시험된다 |
| 할당기 | RustOS 풀 + amdgpu 두 개. 단편화, 고정 크기, 메모리 압박 불일치 | amdgpu(TTM) 하나 |
| 정책 | 한도, 과금, 회수가 RustOS | **그대로 RustOS** (생성 시 요청 크기로 과금, 4.4) |

A2의 대가는 격리 모양이 바뀌는 것이다. A1에서는 앱이 매핑하는 메모리가 구조적으로
DVM 커널과 분리돼 있었다. A2에서는 앱 매핑이 DVM이 관리하는 페이지를 가리키므로
**리스 프로토콜의 정확성이 격리의 일부**다. 풀(4.1)로 범위를 제한하고, DVM 재시작
장벽(4.5)을 필수 요구로 둔 이유다.

## 3. 구조와 소유권

```
App (Chrome GPU 프로세스, 수정 없는 Mesa radeonsi / RADV, libdrm_amdgpu)
  /dev/dri/renderD128 : amdgpu ioctl
        |
Ring0 compat  RenderNode::Amdgpu  (기계적 처리만)
   - ioctl 설명자 표로 bounded copy, 핸들/세대 테이블
   - 과금, 사용자 매핑(리스 보유), 펜스 타임라인
        |  RSDVMGR1 (op 추가)          ^ MSI-X 완료/펜스 신호
DVM 워커 (context마다 amdgpu render fd = context마다 GPUVM)
   - 허용 목록 재검증, 의미 규칙(4.3), CS 후 펜스 감시, BO 공유 요청
        |                     |
   amdgpu (KMD)        rustos_dvm_gpu_share (새 소형 모듈): dma-buf 정적 importer
        |                     = pin + 페이지 목록 + 리스 해제
   물리 iGPU (디스플레이 릴레이와 같은 장치)        |
                         GPU 풀: 호스트 파일 -> DVM NUMA 노드 RAM / RustOS 윈도우
```

| 항목 | 소유자 |
| --- | --- |
| open 허용, 한도 grant, strike/quarantine | `devmgrd` + `gpu-policy` (변경 없음) |
| ioctl 설명자 표, 포인터 복사, 핸들, 과금, 사용자 매핑, 리스, 펜스 타임라인 | Ring0 compat |
| amdgpu fd, GPUVM, 배치/이동/해제, 암묵 동기화(`dma_resv`), 펜스 감시, 페이지 pin | DVM |
| 풀 파일 생성, 윈도우 매핑, 재시작 장벽 | `xtask`/hostd + Ring0 윈도우 검증 |
| Wayland import, 표시, `wl_buffer.release` | `uiserver` |

Ring0는 GFX/PM4/셰이더를 해석하지 않는다. amdgpu GFX 링은 커널이 명령 스트림을 파싱하지
않으므로 DVM도 IB가 놓인 BO를 가리킬 뿐이다. 격리 단위는 열린 DRM 파일(= GPUVM) 하나다.

## 4. 메모리 모델

### 4.1 GPU 풀과 윈도우

- **풀(권장 P)**: 호스트 tmpfs 파일 하나(IOMMUFD가 write-pin할 수 있는 backing).
  RustOS에는 기존 aperture와 같은 방식의 **고정 윈도우**(`pmem_config`의 정확한 base/size
  검증, WB)로 보인다. DVM에는 **같은 파일을 backing으로 하는 VMM 메모리 존이 별도 NUMA 노드의
  시스템 RAM**으로 보이게 한다(SRAT는 VMM이 만든다). 현재 DVM 커널 fragment에는 DAX/NVDIMM이
  없고 기존 윈도우는 고정 GPA 범위를 모듈이 `memremap_pages`하는 방식이므로 `dax kmem` 경로는
  쓰지 않는다. 대신 GPU의 NUMA 노드를 그 노드로 지정(PCI 세그먼트의 NUMA 노드 또는
  `set_dev_node`)해 amdgpu의 TTM 풀이 그 노드에서 페이지를 받게 한다. VMM의 NUMA/파일 존
  지원과 DVM 커널의 `CONFIG_NUMA`는 확인하지 않았다([A0v 설계](chrome-gpu-a0v-pool-window.md) S0).
  VMM 지원이 없으면 `MEMORY_HOTPLUG`(이미 켜져 있음)로 고정 GPA 범위를 모듈이
  `add_memory_driver_managed`해 온라인하는 대안이 있으나 노드 조향은 따로 해결해야 한다.
  기존 512 MiB aperture/BufferPool과 **별개 영역**이며 GPU 풀은 따로 만든다.
- **대안 R**: NUMA 조향이 불가능하면 DVM의 **전체 RAM**을 호스트 공유 파일로 backing하고
  그 전체를 RustOS 윈도우로 연다. 구현은 가장 단순하지만 앱 매핑이 DVM 커널 메모리와
  같은 영역에 있다. 4.4/4.5의 리스와 장벽이 격리를 전부 책임지므로 P가 안 될 때만 쓴다.
- 풀 크기는 GTT 수요로 정한다. 호스트 RAM은 30 GiB, 이 GPU의 VRAM(UMA)은 512 MiB,
  GTT 한도는 약 16 GB다(sysfs 확인). 처음 값은 2~4 GiB로 가정하고 A2 측정 후 정한다.
  풀은 write-pin되므로 호스트에서는 고정 비용이다.
- RustOS는 윈도우를 **신뢰하지 않는 데이터 메모리**로 다룬다. 윈도우에 속한 프레임만
  매핑하고, DVM이 알려주는 모든 extent는 윈도우 안에 있는지 검증한다.

### 4.2 공유 절차 (`GEM_MMAP`/`mmap`)

1. 앱이 `GEM_MMAP`을 부르면 Ring0는 BO 크기를 알고 있으므로 RPC `BO_SHARE(handle)`을 보낸다.
2. 워커가 amdgpu에서 BO를 dma-buf로 export하고 `rustos_dvm_gpu_share`에 attach한다.
   **정적 importer**이므로 amdgpu는 BO를 GTT로 옮기고 고정한다(VRAM에 있던 BO는 이 시점에
   GTT로 이동한다. 이 APU에서는 같은 DRAM이므로 비용이 작을 것으로 예상하지만 측정하지 않았다).
   모듈이 sg 테이블에서 **페이지 extent 목록**과 캐시 속성(WB/WC)을 읽어 워커에 돌려준다.
3. 워커는 목록을 힙 슬롯에 써서 응답한다(`share_id`, 세대, 캐시 속성, extent들).
   extent는 슬롯 하나를 넘으면 나눠 보낸다.
4. Ring0는 각 extent가 **풀 윈도우 안**, 페이지 정렬, 겹침 없음, 합계 == BO 크기임을
   검증하고, 프레임 목록과 매핑 hold로 앱 VMA를 만든다. 기존 `map_buffer_object`가 이미
   `(Vec<u64> frames, hold)`를 돌려주는 모양이므로 그 반환 자리에 들어간다.
5. 앱 `munmap`/`GEM_CLOSE`/프로세스 종료 시 Ring0가 먼저 **TLB 동기 해제**를 끝낸 뒤에만
   `BO_UNSHARE(share_id)`를 보낸다. DVM 모듈은 그때 unpin한다.

### 4.3 DVM 워커의 의미 규칙

- 공유될 BO의 `AMDGPU_GEM_CREATE_CPU_GTT_USWC`는 **생성 시 제거**해 WB 캐시 일관 페이지로 만든다
  (x86에서 GPU snoop + CPU WB). 앱이 이미 WC로 만든 BO는 응답에 속성을 실어 Ring0가
  `cache_attributes`로 같은 속성으로 매핑하고, 알 수 없는 속성이면 거부한다. 같은 물리 페이지를
  양쪽에서 다른 속성으로 매핑하지 않는다.
- 새 BO가 이전 소유자의 데이터를 노출하지 않는지는 amdgpu/TTM의 기본 clear 동작에 의존한다.
  GTT 시스템 페이지에서 이것이 항상 성립하는지는 확인하지 않았다 (A-1에서 검증, 불성립이면
  워커가 공유 직전 clear).
- `AMDGPU_GEM_USERPTR`는 거부한다. RustOS 가상 주소는 DVM에서 의미가 없다.
- `AMDGPU_INFO`의 메모리 크기는 grant 한도로 cap해 Mesa가 자기 캐시를 과대 크기로 잡지 않게 한다.

### 4.4 과금과 한도

정책은 RustOS에 있다. `GEM_CREATE`의 요청 크기를 Ring0가 `max_gpu_bytes`/
`max_buffer_objects`에 대해 **전달하기 전에** 확인·과금하고, 공유(pin)는
`max_visible_bytes`에 대해 과금한다. 실제 해제는 DVM 응답으로 확인한 뒤 환불한다.
워커도 CONTEXT_CREATE로 받은 같은 한도를 강제한다(이중 방어). 고정된 풀 페이지는
DVM이 다른 용도로 쓸 수 없으므로 `max_visible_bytes` 합이 풀 크기를 넘지 않게 devmgrd가
grant를 발행한다.

### 4.5 회수와 재시작 장벽 (필수 요구)

- **방향 불변식**: 리스가 살아 있는 동안 DVM은 그 페이지를 해제·재사용하지 못한다(pin).
  리스는 RustOS가 매핑을 TLB 동기로 끝낸 뒤에만 반납한다. 반대로 앱이 죽었는데 DVM이
  응답하지 않아도 RustOS는 매핑을 먼저 지우므로 앱이 DVM 메모리에 접근할 수 없다.
- **RustOS 재시작/크래시**: DVM 모듈은 공유 헤더의 RustOS epoch가 바뀌면 이전 epoch의 모든
  리스를 unpin한다.
- **DVM 재시작/크래시(가장 위험)**: provider generation이 바뀌면 Ring0는 **모든 풀 매핑을
  zap하고 TLB 동기 해제를 끝낸 뒤에만** 새 generation을 ready로 받는다. 이 장벽 없이 DVM이
  같은 풀 파일로 다시 부팅하면 stale 매핑이 새 DVM 메모리를 가리켜 **앱이 DVM 메모리를
  쓸 수 있다.** 호스트(hostd/xtask)는 RustOS의 "윈도우 비어 있음" 확인 전에 새 DVM을
  시작하지 않는다. 이 수명주기는 현재 `session-handoff`에서도 미해결로 적혀 있으므로
  이 설계의 선행 요구다.

## 5. ioctl 표면

원칙: **허용 목록**, 목록에 없으면 `ENOTTY`/`EINVAL`.

**생성형 마샬러**: Ring0가 amdgpu 구조체를 직접 파싱하면 벤더 코드가 Ring0에 쌓인다.
대신 Ring0는 **데이터 표**(ioctl 번호, 고정 크기, 포인터 필드 오프셋, 길이 출처, 원소 크기,
방향)만 해석하는 일반 마샬러를 둔다. 표는 서명된 벤더 프로필의 일부다. Ring0가 의미를 아는
ioctl은 과금/매핑/펜스/수명에 필요한 소수뿐이다(`GEM_CREATE`의 크기, `GEM_MMAP`, `CS`의 펜스
식별, `WAIT_CS`, `GEM_CLOSE`, PRIME). 나머지 의미 검증은 워커가 한다.

정확한 목록과 필드는 **시작 전에 Chrome이 이 GPU에서 실제로 부르는 ioctl을 추적해 확정**한다
(A-1). 아래는 코드와 amdgpu UAPI 이름에 근거한 초안이다.

| ioctl | 처리 | 비고 |
| --- | --- | --- |
| `DRM_IOCTL_VERSION`, `GET_CAP` | 워커 값 전달 | 현재 `virtio_gpu` 문자열이 하드코딩돼 있다(`virtgpu_render.rs` `DRIVER_NAME`). libdrm_amdgpu는 `amdgpu` 이름과 버전을 요구 |
| `AMDGPU_INFO` | 허용 서브쿼리만 | 출력 포인터 마샬링. 레지스터 읽기류 거부 |
| `AMDGPU_CTX` | 전달 | context 수 한도 |
| `AMDGPU_GEM_CREATE` | 과금 후 전달 | 4.3 규칙. `USERPTR` 거부 |
| `AMDGPU_GEM_MMAP` | 4.2 공유 후 가짜 offset 반환 | |
| `AMDGPU_GEM_VA`, `BO_LIST`, `CS` | 전달 (핸들은 워커 fd의 GEM 핸들 그대로) | CS는 비동기. 6절 |
| `AMDGPU_WAIT_CS`, `WAIT_FENCES`, `GEM_WAIT_IDLE` | RustOS 로컬 대기 (6절) | 직렬화된 RPC로 두지 않는다 |
| `AMDGPU_GEM_METADATA`, `GEM_OP`, `VM`, `FENCE_TO_HANDLE` | 전달 | 타일링 메타데이터는 DVM 내부 PRIME에 필요 |
| `DRM_IOCTL_PRIME_*`, `GEM_CLOSE` | 7절 | |
| `DRM_IOCTL_SYNCOBJ_*` | 1단계에서 광고하지 않음 (`DRM_CAP_SYNCOBJ`=0) | Mesa가 amdgpu fence 경로로 되돌아가는지 A-1 추적에서 확인 |
| KMS, master, `AMDGPU_SCHED`, 디버그류 | **거부** | |

## 6. 제출, 펜스, 대기

현재 전송 규칙은 "render fd는 ioctl 전체를 직렬화"이고 `WAIT`은 블로킹 RPC다. Chrome GPU
프로세스는 한 fd를 여러 스레드가 쓴다. 대기가 다른 스레드의 제출을 막으면 안 된다.

- `CS`는 RPC 한 번으로 제출하고 `(ctx, ip, ring, seq)`를 돌려준다. 워커는 응답을 **먼저
  게시한 뒤** watcher를 건다(기존 EXECBUFFER 규칙: 감시 슬롯 사전 예약, 없으면 `ENOBUFS`로 ioctl
  전에 실패, 제출 후 동기 대기 폴백 없음).
- 완료는 `FENCE_SIGNAL(ticket)`로 올라온다. Ring0는 `(ctx, ip, ring)`별 신호된 최대 seq를
  유지하고 `WAIT_CS`/`WAIT_FENCES`는 그 값에 대한 **RustOS 로컬 대기**다. 타임아웃은 GPU 정지의
  증거가 아니라는 기존 규칙을 유지한다.
- `GEM_WAIT_IDLE`은 BO의 마지막 `(ring, seq)`를 기록해 같은 방식으로 처리한다. 다른 DRM 파일과
  공유한 BO는 별도 비직렬 RPC 레인으로 보낸다(미해결).
- **암묵 동기화는 DVM 안에서 일어난다.** 렌더 타깃을 PRIME export해 릴레이가 같은 amdgpu에서
  import하면 `dma_resv`가 렌더 후 샘플링 순서를 보존한다. 명시적 syncobj 프로토콜 없이 시작할 수
  있을지는 A3에서 확인한다.

## 7. 표시

- 렌더 타깃은 `GEM_MMAP`하지 않으면 공유되지 않는다. `PRIME_HANDLE_TO_FD`는 DVM의 amdgpu
  PRIME export id를 가리키는 RustOS 캡을 만들고, 릴레이는 같은 DVM 커널에서 import한다.
  현재 `VirtgpuPrime`(provider generation + export id, `gpu-rpc-prime.sock`, `GPU_SUBMIT_EXT`)
  과 같은 모양이므로 이름을 `DvmPrime`류로 일반화한다. 생산자 `virtgpu_prime.rs`, 소비자
  compat PRIME ioctl, `uiserver`, `rustos-dvm-display`, 프로토콜 PRIME op를 함께 바꾼다.
- **1단계는 LINEAR만.** `uiserver`는 이미 `MODIFIER_LINEAR` 단일 평면만 광고하고(`dmabuf.rs`)
  Chrome은 광고된 modifier로 할당한다. 타일/DCC는 광고 modifier, 평면 정보, `GPU_SUBMIT_EXT`
  source의 modifier 필드(현재 `gpu.rs`에 없음)를 추가하는 별도 단계이며 A2안에서는
  제약 없이 열려 있다.

## 8. 실패와 회수

- 앱 종료: 매핑 zap(TLB 동기) -> `BO_UNSHARE` -> amdgpu fd close(GPUVM 해체, BO 해제). 순서
  중 **타임아웃이나 워커 사망은 GPU 정지나 해제의 증거가 아니다**.
- DVM/워커 재시작: 4.5의 장벽. 앱에는 device-lost를 준다. 활성 context의 무중단 복구는 하지 않는다.
- **GPU hang -> amdgpu 리셋은 디스플레이와 같은 장치에 영향을 준다.** 물리 레인은 resetless
  (콜드부트당 1회)이므로 앱 hang이 전체 리셋으로 번지면 호스트 재부팅 전까지 화면이 없을 수
  있다. 이 설계가 제거하지 않는 구조적 위험이다. 완화: 제출률/inflight 한도(grant), strike ->
  quarantine, 허용된 Chrome GPU 프로세스에만 render open 허용. 부족하면 앱용과 디스플레이용
  GPU를 분리하는 하드웨어 선택이 필요하며 사용자 결정이다.

## 9. 바꿔야 할 파일 (생산자와 소비자 함께)

| 영역 | 파일 | 변경 |
| --- | --- | --- |
| 프로토콜 | `libs/driver-domain-protocol/src/gpu_rpc.rs` (+C 사본, xtask `validate_dvm_gpu_rpc_contract`) | `BO_SHARE`/`BO_UNSHARE`, amdgpu op 계열, backend 광고, 버전 증가 |
| Ring0 compat | `render_node.rs`, 새 `amdgpu_render.rs`, 새 일반 마샬러 | `RenderNode::Amdgpu`, 설명자 표, 과금, 리스, 펜스 타임라인, `map_buffer`가 풀 프레임 반환 |
| Ring0 윈도우 | `kernel/io-manager/src/io/dvm_display/pmem_config.rs`를 일반화한 새 윈도우 검증 | 풀 base/size 정확 검증, extent 검증, 세대 장벽 |
| DVM 커널/모듈 | 새 `rustos_dvm_gpu_share.c`, DVM 커널 config(NUMA, `verify-kernel-config.sh` 요구 추가), PCI quirk | 정적 importer, 리스, epoch 감시 |
| DVM 워커 | `rustos-dvm-gpu-rpc.c` | amdgpu 재생, 4.3 규칙, 공유 요청 |
| 호스트 | `tools/xtask/src/kvm/layout.rs`, `guest.rs`, hostd | 풀 파일, DVM 장치 구성, 재시작 장벽, DVM RAM 크기 |
| vfsd | `services/vfsd/src/sys_render.rs` | amdgpu 신원 (구조 동일) |
| 사용자 공간 | `apps/mesavirgl`, `tools/agent/build-mesa-virgl.py` | 현재 **LLVM 없는 virgl 전용 Mesa**다. radeonsi/RADV 번들 필요. radeonsi의 LLVM 의존은 Mesa 26.1.2에서 확인 |
| 표시 | `uiserver/src/wayland/dmabuf.rs`, `gpu.rs`, `rustos-dvm-display.c`, `virtgpu_prime.rs` | 7절 |
| 정리 | virgl shadow/`TRANSFER_*` | 가상 전용으로 격리, 물리 경로에서 사용하지 않음 |
| 변경 없음 | `BufferPool`, 앱 버퍼 broker, 기존 512 MiB aperture, `rustos_dvm_ivshmem_uio.c` exporter | CPU 소프트웨어 경로에만 남음 |

## 10. 게이트와 중단 조건

"통과"는 부팅 실행의 내용 비교와 정확한 펜스로 판정하고 모델/가상 결과로 물리를 대체하지 않는다.
물리 실행은 콜드부트당 1회 제약([physical-gpu-status](physical-gpu-status.md))을 따른다.

| 게이트 | 내용 | 통과 | 실패 시 |
| --- | --- | --- | --- |
| **A-1 추적** | 호스트에서(변경 없음) Chrome과 작은 GLES/Vulkan 앱이 이 GPU에 부르는 ioctl, domain/flags, BO 크기 분포, syncobj 사용을 추적 | 허용 목록과 설명자 표 확정, 드라이버(radeonsi vs RADV)와 LLVM 필요 여부 결정, 새 BO clear 동작 확인 | 범위를 Chrome 한 경로로 축소 |
| **A0v 풀 윈도우 (가상, GPU 없음)** — [상세 설계](chrome-gpu-a0v-pool-window.md) | DVM에서 풀을 온라인하고 임의 시스템 페이지 dma-buf(`udmabuf` 등)를 정적 importer로 pin, extent를 RustOS가 검증해 매핑. 양방향 CPU 내용 비교, unpin 후 재사용, RustOS 재시작/DVM 재시작 장벽 | 양방향 일치, stale 매핑 접근 불가, 재시작 후 풀 정리 | 풀(P) 실패 시 R로. 장벽 구현 불가면 **A2 전체 중단** |
| **A0p 물리 조향** | 물리 DVM에서 amdgpu GTT 할당이 풀 노드에서 나오는지, 정적 importer attach의 pin/이동, GPU 쓰기 -> RustOS 읽기와 반대 방향 4 KiB 비교, 정확한 펜스 | 일치 + 모든 extent가 풀 안 | 조향 불가면 R. 캐시 불일치면 4.3 규칙 조정 |
| **A1 단일 BO 수명** | `GEM_CREATE`/`MMAP`/`VA`/`CS`/`WAIT_CS`/`CLOSE`, 다중 BO, 앱 종료, DVM 재시작 | 누수 없음, device-lost | 회수 규칙 수정 |
| **A2 표시** | 렌더 타깃을 DVM 내부 PRIME으로 스캔아웃, 펜스 acquire/release | 정확한 픽셀, stale 프레임 없음 | 암묵 동기화 가정이 틀리면 syncobj 구현 |
| **A3 Chrome** | 비샌드박스 GPU 프로세스로 합성/래스터/WebGL2 | `--disable-gpu` 없이 하드웨어 GL로 초기화, SwiftShader 폴백은 실패 | |
| 이후 | modifier/DCC, 샌드박스 GPU 자식, syncobj, 성능/리셋 증거 | 별도 합격 항목 | |

## 11. 미해결 (확인하지 않은 것)

1. (소스 확인함) 6.12.94 TTM은 `dev_to_node(dev)`로 풀 노드를 정하고 order-0 할당은 `__GFP_THISNODE`가
   없어 노드 고갈 시 다른 노드로 폴백할 수 있다. 폴백하면 Ring0가 풀 밖 extent를 거부하고 앱은
   `ENOMEM`을 받는다. 실제 amdgpu 동작(물리)은 A0p에서 확인한다.
2. 정적 importer attach가 BO를 GTT로 옮기고 고정하는 동작과 sg 테이블에서 안정적으로 페이지
   프레임을 얻는 방법(이 커널 버전의 정확한 API).
3. WB/WC 속성과 snoop의 실제 일관성.
4. 공유 BO의 `GEM_WAIT_IDLE` 비직렬 레인의 정확한 모양.
5. Mesa radeonsi의 LLVM 의존. RADV(ACO)는 LLVM이 필요 없지만 Chrome의 Vulkan 경로가 기본이 아니다.
6. DVM RAM 크기(현재 물리 2 GiB 고정 프로필, 가상 1 GiB)와 풀 크기의 관계, 풀 write-pin 비용.
7. 동시 앱의 공정성/우선순위. 1단계는 grant의 제출률 한도만 쓴다.
8. 장기: 풀 대신 호스트가 BO 단위로 DVM 페이지를 RustOS에 동적으로 매핑하는 방식은 최소 권한에는
   더 좋지만 VMM 지원이 필요하고 페이지 단위 호출이 비싸다. 지금은 쓰지 않는다.

## 12. 참고 (외부, 이번 세션에서 다시 읽지 않음)

선례: WSL2 `/dev/dxg`(게스트 UMD + 호스트 KMD 호출 전달), Fuchsia Magma(클라이언트 벤더 드라이버 +
특권 시스템 드라이버). 세부는 이 저장소의 코드에서 도출했고 두 설계에서 가져온 것이 아니다.

## 13. 구현 상태와 참고 구현 반영 (2026-12-27 갱신)

- **1+2단계 병목 제거 완료(가상 레인 검증 완료, 물리 `vfio-pci` 미변경):**
  - **`amdgpu` + `syncobj` UAPI 확대:** `GEM_CREATE`(USWC 허용), `GEM_MMAP`, `GEM_CLOSE`, `CTX`, `GEM_VA`, pointer-free `CS`, `WAIT_CS`, allowlist `INFO`(`ACCEL_WORKING`/`HW_IP_INFO`/`FW_VERSION`/`DEV_INFO`/`MEMORY`, 레지스터 읽기 거부), `SYNCOBJ_{CREATE,DESTROY,WAIT,RESET,SIGNAL}`(flat inline handle-list 마샬링, 사용자 포인터 미전달). `SYNCOBJ_{HANDLE_TO_FD,FD_TO_HANDLE}`는 `EOPNOTSUPP`.
  - **Per-context 독립 SPSC 링 + 배치 제출:** `RSDVMGR1` 64 MiB aperture 미사용 tail(`0x0310_0000..0x0390_0000`)에 컨텍스트당 128 KiB 슬롯(`256 × 128 B` req/cmp, inline payload `<= 88 B / 96 B`) 배치. `FLAG_CTX_RINGS`, `OP_CTX_RING_ATTACH/DETACH`, Dekker doorbell suppression, 배치 cursor/doorbell, 전역 `STATE.lock()` 우회.
  - **`USWC` (Write-Combining) 단일 PAT:** `rustos_dvm_gpu_share.c`에서 live extent 중첩 시 상충 `WB`/`WC`를 `-EBUSY`로 거부하고 `cache`를 `pool_lease` → `RenderMapping::write_combine` → `kernel-mm::map_existing_user_pages_at_write_combine`까지 전파.
  - **세분화 락 & 버퍼 재사용:** `RenderFile::busy` 제거(대기와 제출 병렬화), DVM `pool_mode` 비블로킹 inline fast path, `BO_SHARE` extent 스크래치 버퍼 재사용(양측).
  - **검증:** 호스트 단위 테스트 통과(`driver-domain-protocol` 67/67, `pool_lease` 12/12, `dvm_gpu_rpc` 21/21, `amdgpu_render` 5/5, `virtgpu_render` 29/29, `xtask -- gpu_pool_probe` 16/16), DVM 프로덕션(`out`, 50 modules) 및 시뮬레이터(`out-sim`, 51 modules) 재빌드, `--mesa-virgl-probe` 회귀 통과, 라이브 KVM `--gpu-pool-probe` **`P1..P8` 전체 통과** (`done phases=8 ok=8 failures=0`, `P8`: `cache=wc cs_seq=1 working=1 syncobj=ok`).
- **별도 dGPU 설계 문서:** 호스트 NVIDIA RTX 5060 Max-Q (`01:00.0`, `10de:2d59`, `renderD129`) 경로는 [chrome-gpu-nvidia-tunnel-design.md](chrome-gpu-nvidia-tunnel-design.md) 참고.
- 참고 구현(Genode, ChromeOS) 조사 반영은 [A0v 설계](chrome-gpu-a0v-pool-window.md) 4절과 8절. 과금 시점은 `GEM_CREATE` 선과금 + `GEM_MMAP` 가시 바이트 추가 과금.
