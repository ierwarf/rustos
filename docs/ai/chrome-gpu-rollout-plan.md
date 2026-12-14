# Chrome 하드웨어 GPU 가속 도입 계획

상태: **현재 검증은 virtio-gpu 전용. DVM의 virgl GPU fence와 staging 경로는
KVM에서 확인했으며 RustOS용 앱 render node는 미구현이다. Chrome 기본 플래그와
물리 GPU 바인딩은 그대로다.**
**물리 하드웨어 경로(2026-12-13 설계안):** native-context/Venus 백킹 게이트 대신
[amdgpu render-node 터널 설계](chrome-gpu-amdgpu-tunnel-design.md)(DVM 소유 GPU 메모리)의 게이트 A-1~A3를 따른다.
가상(virgl) 레인은 이 문서의 기존 내용을 유지한다.

이 문서는 [기존 GPU 플랫폼 설계](chrome-gpu-acceleration-design.md)의
백엔드 순서와 출시 기준을 갱신한다. 기존 `gpu_context` wire와 `gpu-policy`
구현은 시작점이지, 활성화된 기기나 확정된 public ABI가 아니다.
G0의 현재 실측 결과와 가상 경로의 한계는 [backing 검증 결과](chrome-gpu-g0-evidence.md)를 참조한다.

## 목표와 결정

첫 제품 목표는 **RustOS에서 실행하는 수정 없는 Linux Chrome의 GPU 합성·래스터화와 WebGL2**다.
WebGPU(Dawn), VA-API 영상 가속, Wine/DXVK, 다른 GPU, 멀티 GPU 및 직접 스캔아웃은
별도 합격 항목이다. Chrome의 GPU 프로세스 생성, 소프트웨어 Vulkan, 또는 이미 동작하는
**uiserver 자체 GPU 합성**만으로는 브라우저 가속을 합격 처리하지 않는다.

- **고정할 경계:** 앱에는 Linux DRM render node/PRIME/syncobj/sync_file 및
  Wayland DMA-BUF/동기화 ABI를 제공한다. 표준 virtgpu UAPI와 capset 의미를
  따르되 RustOS↔DVM에서 virtio-pci 큐를 쓰는지, 기존 공유 링을 쓰는지,
  GPU용 메모리를 누가 backing하는지는 내부 구현이다. `/dev/dri/renderD128`은
  예시이며 앱이 libdrm을 통해 실제 render node를 열어야 한다. Chrome 전용
  GPU ioctl, sysfs 가짜 장치, KMS/master 노출은 금지한다.
- **격리와 소유:** `devmgrd`는 open 권한, Ring0는 자격 확인·bounded copy·fd/VM/
  fence·회수, `gpud`는 권한·할당량·스케줄링·실패 정책, DVM worker는 upstream
  그래픽 백엔드와 DRM render fd, `uiserver`는 Wayland import·표시·retire를 소유한다.
  DVM의 KMS/master는 기존 디스플레이 릴레이에 남는다. 셰이더/벤더 명령은 Ring0에서
  해석하지 않는다. 격리 단위는 **승인된 GPU 클라이언트 세션과 DRM 파일**이다.
  여러 Vulkan 컨텍스트나 큐가 한 세션에 속할 수 있고, 프로세스 수를 API로 고정하지 않는다.
- **첫 후보 (가상 전용):** 현재 VMM의 virtio-gpu/virgl로 Chrome의 첫 GLES 경로를
  목표로 한다. DVM의 기존 virtio-gpu render node에 RustOS aperture fd를 직접
  PRIME import하는 방법은 실제 두 fd 모두 `ENODEV`로 거부됐다. direct PRIME을
  전제로 하지 않는다. 제품의 Linux UAPI는 바꾸지 않고 렌더러가 소유하는
  virtio 리소스와 발표용 선형 aperture를 분리한다. native-context와 Venus는
  이번 검증 범위 밖이며 제품 기능으로 광고하지 않는다.
- **출시 정책:** GPU는 우선 승인된 **Chrome GPU 서비스에만 opt-in**, renderer나
  임의의 서명된 앱에 자동으로 주지 않는다. 앱의 실행 파일 이름이나 `--type=gpu`
  문자열은 권한이 아니다. 신뢰할 수 있는 실행·브로커 경계가 아직 GPU 자식을
  구분하지 못하면 샌드박스된 제품 모드에 켜지 않는다. GPU 가속 미지원은 분명히
  표시하고, 사용자가 명시적으로 선택할 수 있는 CPU 모드는 별도로 유지한다.
  가속 수용 시험에서는 CPU fallback과 GPU 프로세스 재시작을 성공으로 처리하지 않는다.

## 지금과 upstream 자료가 말하는 것

| 확인한 사실 | 계획에 미치는 영향 |
| --- | --- |
| (2026-12-11 갱신: 예제 런처에서 `--disable-gpu`는 제거됐고 `--no-sandbox`는 남아 있다. 근거와 미검증 항목은 session-handoff.) 이전 기록: Chrome 예제 런처는 `--disable-gpu --no-sandbox`를 사용했다. 소프트웨어 GPU 프로세스 실험에서 기록된 `Stale` VMA 실패는 아직 원인 확정이 아니다. | 실사용 가속 프로필과 격리된 로컬 시험 프로필을 분리한다. 당시 실패를 JIT 또는 `mremap`으로 단정하거나 이를 이유로 W^X를 완화하지 않는다. 해당 기능의 일부는 이미 구현돼 있다. |
| DVM은 Linux `6.12.94`이고, 기본 설정에 Mesa EGL/GLES와 radeonsi/virgl은 있으나 앱용 Vulkan worker가 연결되지 않았다. `uiserver`는 linux-dmabuf v3를 광고하며 현재 앱 DMA-BUF는 선형 단일 평면 스냅샷 경로다. | 오늘 제거할 플래그 한 개로 해결할 수 없다. 버전, libdrm/GBM/ICD, PRIME, 표시 프로토콜은 각각 시험한다. |
| [OASIS Virtio 1.3 §5.7](https://docs.oasis-open.org/virtio/virtio/v1.3/virtio-v1.3.html)에는 blob/context-init/host-visible 공유 영역이 별도 협상 기능으로 정의돼 있다. [QEMU virtio-gpu 표](https://www.qemu.org/docs/master/system/devices/virtio/virtio-gpu.html)는 해당 upstream 구성의 AMD native context에 Linux **호스트 6.13+ / 게스트 6.14+**, virglrenderer **1.1.0+**, Mesa **25.0+**를 명시한다. | 이 표는 QEMU/표준 Linux 게스트 구성의 요건이다. RustOS와 Linux DVM의 역할에 두 커널 버전을 그대로 대입하지 않는다. DVM 자체 AMDGPU ioctl·export/import 요건과 L0 메모리 매핑 요건을 따로 추적한다. 커널 업그레이드는 해당 경계에서 필요함을 재현한 뒤에만 한다. |
| [Mesa Venus 문서](https://docs.mesa3d.org/drivers/venus.html)는 `HOST_VISIBLE`/host blob, mmap 가능한 DMA-BUF, 그리고 Vulkan 외부 메모리·modifier·동기화 기능의 가정을 명시한다. [Linux virtgpu UAPI](https://github.com/torvalds/linux/blob/v6.12/include/uapi/drm/virtgpu_drm.h)에는 가변 길이 EXECBUFFER와 개별 blob/map/wait/capset 요청이 있다. | 고정 aperture에 물리 주소 하나를 넘기거나 `GET_CAPS`가 성공하는 것만으로는 실제 렌더링이 불가능하다. Venus도 backing 검증을 우회하지 못한다. 실제 호출과 해당 버전의 struct/errno를 Linux에서 대조한다. |
| [Linux DRM render nodes](https://docs.kernel.org/gpu/drm-uapi.html#render-nodes)는 렌더링과 KMS/특권 ioctl을 구분한다. [Linux DMA-BUF](https://docs.kernel.org/driver-api/dma-buf.html)는 `dma_fence`/`dma_resv`와 CPU-access 동기화를 구분한다. | dma-buf fd, GPU job 완료, CPU/GPU 캐시 가시성, Wayland release, scanout 완료는 서로 다른 계약이다. 하나의 bool·한 개의 마지막 fence로 대체하지 않는다. |
| upstream Wayland [linux-dmabuf](https://gitlab.freedesktop.org/wayland/wayland-protocols/-/blob/main/stable/linux-dmabuf/linux-dmabuf-v1.xml)는 main device 및 format/modifier feedback을, [linux-drm-syncobj](https://gitlab.freedesktop.org/wayland/wayland-protocols/-/blob/main/staging/linux-drm-syncobj/linux-drm-syncobj-v1.xml)는 surface commit별 acquire/release 지점을 정의한다. [Chromium Ozone](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/ozone_overview.md), [Linux sandbox](https://chromium.googlesource.com/chromium/src/+/HEAD/sandbox/linux/README.md), [SwiftShader](https://chromium.googlesource.com/chromium/src/+/HEAD/docs/gpu/swiftshader.md)는 각각 플랫폼·격리·소프트웨어 경로를 명시한다. | 실제 Chrome/ANGLE/Mesa 버전으로 어떤 Wayland 기능과 Linux sandbox 메커니즘을 요구하는지 확인한다. 지원하지 않는 modifier나 sync 계약을 광고하지 않는다. `--enable-unsafe-swiftshader`, `--disable-gpu-sandbox`, `--ignore-gpu-blocklist`를 제품 해법으로 쓰지 않는다. |

위 링크의 본문을 웹에서 읽어 교차 확인했다. 문서의 upstream 기능은 이 저장소에서
실행 검증한 결과가 아니다. crosvm의 [virtio GPU 구현](https://github.com/google/crosvm/blob/main/devices/src/virtio/gpu/virtio_gpu.rs)의
fence/resource 분리는 참고하되 그 VMM의 메모리 공유 방식까지 동작한다고 가정하지 않는다.

## 갈아엎지 않기 위한 내부 계약

1. **객체·권한과 backing 분리.** 리소스 키는 provider epoch, DRM 파일 세션,
   객체 세대 및 rights와 묶는다. 제출은 검증된 리소스 참조를 완료까지 보유하고,
   PRIME fd/CPU mapping/합성 read/KMS scanout은 각자 hold를 갖는다. backing은
   `GPU-only`, `CPU-visible`, `presentable`의 요구 사항으로 선택한다. 이 범주는
   서로 배타적이지 않다. 기존 512 MiB 선형 표면 aperture는 한 backing 구현일 뿐,
   renderer의 모든 CPU-visible blob, 최종 VRAM 정책, 장치 간 공유 ABI가 아니다.
2. **메모리 경로를 먼저 증명.** 고정 공유 메모리는 실제 DVM exporter/importer가
   지원하는 buffer 종류에서만 사용한다. 임의의 DVM GTT/VRAM 페이지 또는 Linux
   fd는 다른 VM에서 그대로 쓸 수 없다. 공유 풀 방식이 upstream backend와 맞지
   않으면 **VMM 관리 shareable backing/mapper**를 별도 설계한다. RW/WC/캐시,
   승인된 물리 범위 및 크기, IOMMU pin, CPU 매핑/TLB, provider 재시작/회수까지
   계약을 갖추기 전에는 제품 코드에 지원을 표기하지 않는다. 둘 중 어느 구현을
   택해도 Chrome UAPI와 `gpud` 권한 계약은 그대로 둔다.
3. **최소 기능만 협상.** queue 수, 상한, format/modifier, sync 방식, backend/ABI
   버전을 실제 검증된 교집합으로 결정한다. 현재 128바이트 레코드는 제어 envelope로
   재사용 가능하지만, `MAP`/unmap, 다양한 blob, 반환되는 동기화 fd, imported 리소스는
   검증 뒤 필요한 확장을 버전 협상한다. 장시간 유지할 public ABI로 지금 고정하지 않는다.
   페이지와 GPU bytes, 티켓·ring bytes, 피어가 정지했을 때의 quarantine까지 Job에 부과한다.
4. **명확한 완료와 회수.** 링은 bounded credits와 제출/완료 분리. 정확한
   `(provider epoch, session, ring, sequence)`로 검증하고 stale completion은 무시한다.
   timeout/worker 종료는 실패와 장치 상실을 통지할 뿐 **GPU 완료나 unpin 증거가 아니다**.
   provider가 최종 접근 종료를 증명하고 CPU 매핑이 회수된 다음에야 backing을 scrub/reuse한다.
   `uiserver`는 acquire 실패 시 읽지 않고, 실제 마지막 read/scanout 이후에만 release한다.
   GPU 전체 reset이 필요한 물리 프로필은 모니터와 세션이 함께 영향을 받을 수 있다는
   사실을 정책에 반영한다. worker 분리는 KMS 권한 분리이지 GPU hang 격리 보증이 아니다.

## 구현 순서 및 통과 기준

| Gate | 작업 | 통과 기준 / 실패 시 중단점 |
| --- | --- | --- |
| **G0 – 참조와 backing 실험** | 동일 Chrome 패키지를 샌드박스가 작동하는 Linux/Wayland 환경에서 기준 실행. Mesa/virglrenderer/Vulkan ICD/DVM kernel/L0 VMM의 버전과 native/Venus에 필요한 정확한 ioctl/extension을 묶는다. 작은 참조 프로그램으로 CPU-visible 제어 페이지, CPU write→GPU read, GPU write→CPU read, 그리고 export/import→재사용을 실제 예정 **RustOS↔DVM 경계**에서 확인한다. 동시에 `--app-dmabuf-probe`로 기존 표시용 선형 경로를 검증한다. | 폐기 가능한 최소 시험 도구로 `mmap` 성공뿐 아니라 양방향 내용 체크 및 정확한 fence 일치를 본다. close·revoke 후 stale 접근이 새 backing에 닿지 않는다. 현재 aperture로 못 하면 원인을 분리해 mapper를 설계한다. 이 증거 없이 DVM kernel/RAM, wire, Chrome manifest를 바꾸지 않는다. |
| **G1 – OS 경계와 복구** | `gpud`/devmgrd/compat render node·fd·GPU submit/completion ring을 연결한다. 소프트웨어 또는 모형 provider는 격리된 테스트 전용. Linux UAPI 대조 테스트와 세대·quota·fence 회수 모델을 만든다. Chrome GPU 프로세스에서 발생했던 VMA 문제는 syscall 결과와 정확한 매핑 수명으로 별도 재현한다. 재현 없이는 hardware path의 원인/차단으로 단정하지 않는다. | ioctl 구조체/errno 대조, close/dup/fork/SCM_RIGHTS·서비스 교체, 지연/중복/obsolete completion, worker 사망과 budget 거부가 기대대로 끝난다. Loom/Shuttle은 소유권, herd7은 두 피어의 실제 게시 순서와 약화 대조군을 검증한다. KVM은 transport 재시작/신호 경로를 별도 확인한다. |
| **G2 – 브라우저 전의 하드웨어** | 채택한 실제 백엔드로 headless Vulkan 장치/리소스 프로브, GLES/ANGLE 삼각형 및 Wayland import. 초기 표시는 검증된 선형 버퍼 또는 GPU→표시용 staging 복사로 허용하되 복사 종류와 횟수를 기록한다. Chrome가 고를 스택의 최소 동기화 경로를 검증하고, 준비되면 dmabuf feedback·syncobj를 광고한다. | 실제 AMD 엔진 submit/fence, 기대 픽셀, 정확한 fd·modifier·acquire/release가 같은 리소스/epoch를 가리킨다. 이 단계에서만 ‘GPU로 렌더링’ 주장 가능. CPU 스냅샷 임시 경로는 zero-copy 증거가 아니다. |
| **G3 – 로컬 Chrome opt-in** | 고정 Chrome 버전으로 네트워크가 실제로 막힌 서명 시험 프로필, 임시 사용자 데이터, 로컬 HTML 사용. OFF/ON A/B에서 hardware compositing, raster, WebGL2를 **각각** 판정한다. Chromium GPU/renderer 샌드박스와 render-node 권한 부여는 독립 테스트한다. | `chrome://gpu`/GPU 로그가 소프트웨어가 아닌 드라이버를 가리키고, Chrome 명의 GPU fence/엔진 카운터 및 독립 픽셀 비교가 일치한다. 반복 탭 생성/종료·GPU worker kill·context loss에서 성공 fence를 위조하지 않고 새 세션이 정상 표시된다. |
| **G4 – 출시와 성능 개선** | 정상 샌드박스 상태에서만 실사용 Chrome 설정에 반영. 4-vCPU 및 실제 물리 장치에서 같은 워크로드와 baseline으로 frame-time/p95, dropped frames, compositor starvation, backing 청구/peak/ring pressure를 기록한다. zero-copy가 가치 있으면 같은 객체 권한 계약의 DVM import 경로를 최적화한다. WebGPU/VA-API는 별개 플래그가 아닌 별개의 시험·정책으로 진행한다. | Chrome에서 hardware 판정이 반복 가능하고, 디스플레이 기준선을 해치지 않으며, 테스트용 unsafe 옵션 없이 동작한다. 전체 물리 GPU 리셋·격리 미검증 시 브라우저 한정 opt-in을 넘어 확대하지 않는다. |

G0의 물리 시험은 등록 AMD 프로필의 [resetless 운영 규칙](physical-gpu-status.md)을 따른다.
호스트 재부팅이나 장치 바인딩 변경 없이 가능한 테스트부터 한다. 의도적 GPU 고장 시험은
먼저 모형 provider에서 실행하며, 물리 장치에서는 사용자가 승인한 별도 복구 시험 없이는
실시하지 않는다. 단순한 데스크톱 성공 또는 가상 GPU 부팅이 물리 회수·latency 증거를 대체하지 않는다.

## 가상 전용 경로의 다음 구현 경계

1. 기존 DVM의 virtio-gpu/KMS는 표시 전용으로 유지한다. 별도 **앱 render 전용**
   virtio-gpu 프런트엔드에서 실제 capset과 바운드가 있는 resource/query/transfer/
   submit/fence를 먼저 완결한다. VMM 어댑터는 백엔드 후보이지 앱 ABI가 아니다.
   VMM이 안 쓰는 장치나 KMS 기능을 앱 DRM 노드에서 광고하지 않는다.
2. 승인된 Linux render fd에 upstream virgl Mesa가 호출하는 DRM 버전·GETPARAM·CAPS,
   GEM 자원/맵, bounded EXECBUFFER 및 정확한 fence를 연결한다. 정책은 `gpud`와
   `devmgrd`에 둔다. 실패·회수·stale 응답 차단이 없는 ioctl 성공 경로는 노출하지 않는다.
3. GPU 소유 이미지에서 표시용 선형 aperture로 staging하는 경로를 먼저 사용한다.
   GPUD 서버가 클라이언트 대신 임의의 GPU 명령을 만들어 실행하는 시험 결과나
   순수 DVM compositor fence를 앱이 제출한 fence로 간주하지 않는다.
4. 실제 Chrome GPU 서비스 가입과 샌드박스, 로컬 WebGL/합성 및 GPU 완료를 함께 검증한
   뒤 `--disable-gpu`를 제품에서 제거한다. 진단에 한해 네트워크 없는 private
   KVM 볼륨에서 다른 요구 사항이 충족되지 않은 상태의 Chrome도 실행할 수 있다.
