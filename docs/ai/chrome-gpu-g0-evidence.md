# Chrome GPU G0: backing 검증 결과

상태: **호스트 AMD 참조, 두 VM의 선형 DMA-BUF 표시, 실제 DVM export 두 개를
통한 4 KiB 교차 VM CPU 대조군을 검증. 물리 DVM GPU 모드는 구현했으나 미실행이며
G0 전체는 아직 미통과.**
[도입 계획](chrome-gpu-rollout-plan.md)의 단계 순서를 유지한다. Chrome 플래그, GPU
공개 ABI, DVM 커널/RAM, 물리 PCI 바인딩과 리셋 정책은 바꾸지 않았다.

| 구성/후보 | 실제 확인한 계약 | 아직 없는 증거 |
| --- | --- | --- |
| 호스트 AMD 참조: `65:00.0`, `1002:1900`, `renderD128`, Linux `7.2.11-arch1-1`, RADV `26.2.5-arch1.1` | AMD GTT BO 두 개를 별개 DMA-BUF로 export, RADV에서 import, 양쪽 fd CPU 매핑. 두 라운드 모두 CPU가 쓴 서로 다른 패턴을 Vulkan copy로 이동, 정확한 fence가 지난 다음 목적지의 4 KiB 전체를 비교. 참조용 GTT fd 두 개를 상속하는 방식도 통과했다. GPU copy 생략과 동일 fd 두 개 전달은 각각 거부됐다. | 같은 Linux 커널에서 한 참조다. DVM aperture, native-context winsys의 `HOST3D`, Venus, GPU reset 또는 다른 VM에서의 stale 매핑 거부를 검증한 것은 아니다. |
| RustOS↔Linux DVM 선형 앱 aperture: `kvm-smoke --rustos-vcpus 1 --timeout 90 --app-dmabuf-probe`, Linux DVM `6.12.94`, `virtio_gpu`/virgl 디스플레이 | `wayclick`의 할당을 devmgrd가 승인, DVM 드라이버가 실제 DMA-BUF fd로 export, `uiserver`가 Wayland import/스냅샷/표시 및 release. 위조 fd는 거부. export된 `0x0+0x197000`을 사용 후 같은 범위로 revoke, 일치하는 sequence의 ACK 후 scrub 확인. | 앱 버퍼는 CPU producer/스냅샷 경로다. DVM compositor가 별도로 GPU를 쓴 사실은 이 app DMA-BUF를 GPU가 읽고 썼다는 증거가 아니다. |
| **AMDGPU DRM native context** 후보 | 호스트에서 같은 물리 GPU의 RADV/DMA-BUF 참조가 성립. DVM은 `CONFIG_DRM_AMDGPU=m`, 우리 Linux exporter는 `dev_pagemap`의 PCI aperture 페이지를 coherent DMA attachment에 매핑한다. | 실제 physical-DVM render node가 해당 exporter의 페이지를 GPU 읽기·쓰기로 import할 수 있는지, Mesa native winsys가 이 backing을 CPU-visible blob과 제어 페이지로 쓸 수 있는지 미확인. 일반 GTT export 합격으로 대체할 수 없다. |
| **Venus** 후보 | [Mesa 요구 사항](https://docs.mesa3d.org/drivers/venus.html)에서 `HOST_VISIBLE` 및 확장 확인. | DVM 이중 VM 구조에서 Venus의 CPU-visible host blob 가정 및 필요 외부 메모리/동기화 지원 미확인. 현 검증 DVM 이미지에는 app용 RADV/Venus worker 연결이 없다. |

## 네이티브 전환 준비: RadeonSI 피치 및 Linux 펜스

- 기존 32×32/128-byte 피치의 LINEAR 가져오기가 `1002:1900` 호스트 참조에서
  `EGL_BAD_ALLOC`으로 실패했다. 같은 GPU, 같은 worker 코드, 같은 GTT 페이지를
  64×16/256-byte 피치로 가져오니 두 개의 DMA-BUF 사이에서 역할을 바꿔
  두 번 복사했고 매번 4096바이트가 일치했다. WayClick과 DVM worker가 이 피치와
  별도 제어 페이지를 함께 사용하며 RustOS는 실제 할당 피치도 확인한다.
- 물리 모드는 렌더 노드의 AMD PCI ID와 `amdgpu` 드라이버를 대조한다.
  GPU blit 후 `EGL_ANDROID_native_fence_sync`의 Linux fd를 기다리고
  `SYNC_IOC_FILE_INFO`에서 성공과 실제 fence 수를 확인하기 전에는 COMPLETE를
  게시하지 않는다. 실패하면 GPU 참조를 유지하여 성공 회수로 처리하지 않는다.
  `xtask`는 정확히 하나의 완료 증거가 복사 증거보다 앞서고, 그 뒤에 양쪽
  stale mmap 거부가 나오는 것을 요구한다. 새 피치로 서명된 DVM을 다시 빌드했고
  1-vCPU CPU/virtio-staged 대조군과 검증기 단위 테스트 10개를 통과했다.
  CPU/가상 GPU 대조군은 물리 증거가 아니다.
- 위 호스트 시험은 일반 AMD GTT BO를 사용한 **동일 커널** 대조군이다.
  RustOS↔L0↔물리 DVM aperture의 writable DMA, CPU 가시성, 또는 앱 native
  DRM 명령 전달을 증명하지 않는다. 이 호스트의 `65:00.0`은 현재 `amdgpu`가
  보유하며 `/dev/iommu`가 없다. live unbind/reset/reboot나 임의의 하드웨어
  변경은 하지 않았다. 재현 가능한 참조는 `tools/agent/native-amd-backing-reference.c`다.
  Intel 장치 및 Mesa Iris용 컴파일러 의존성(libclc, mesa_clc/vtn_bindgen2와
  적절한 SPIR-V 도구)은 이 환경에서 별도로 준비해야 한다.
- **컷오버:** 승인된 cold-boot 물리 DVM에서 backing 시험으로 실제 DMA 읽기·쓰기를
  먼저 검증한다. 선형 픽셀 두 페이지의 합격이 일반 GEM 배치·매핑·회수의 합격을
  뜻하지는 않는다. 다음 단계는 공통 렌더 노드의 드라이버별 요청 변환, CPU-visible
  BO의 공유 수명, 실제 Linux 완료/오류를 가져오는 비동기 fence, 합성기 보유를
  연결해 네이티브 Chrome 출력을 별도로 검증하는 것이다. 물리 프로필에서만 앱
  virgl을 우회한다. 일반 Cloud Hypervisor의 앱 virgl과 표시 전용 virtio는 유지한다.
- backing worker의 DMA-BUF fd 수신은 CPU 픽셀 준비를 뜻하지 않는다. worker는 최종
  destination-ready를 acquire하기 전에는 source-ready나 픽셀에 접근하지 않는다.
  Loom/Shuttle과 herd7의 CPU 대조군은 두 publication 경로를 확인하며, GPU DMA의
  가시성은 승인된 물리 실행으로 따로 증명해야 한다.

## 최신 앱 렌더링 결과 (Claude 세션 인계 이후)

이전 render-node 부재 결과는 아래에 보존한다. 현재는 `--dvm-gpu-rpc`의 앱용
`renderD128`과 Mesa/virgl을 사용한다. `--chrome-gpu-launch-probe`는 네트워크 없는
KVM에서 Chrome의 WebGL2 VBO 삼각형을 8회 제출하고 fence와 정확한 픽셀을 확인한다.
1-vCPU 실행과 4-vCPU 진단 반복(4/4)이 통과했다. 호스트 오류 검사를 켠 다른 반복은
`0x1205 / SUBMIT_3D`와 Chrome 결과 누락으로 일부 실패했다. 앞선 오류 로그의 진짜
호스트 컨텍스트는 Chrome이 아니라 DVM의 디스플레이 릴레이 또는 GPU health probe였다.
원인 수정, 샌드박스, PRIME 표시 경로는 아직 미완료다. 결과 분류와 로그는
[세션 인계](https://github.com/ierwarf/rustos/blob/e4d211bc4ca6c1af96774ea247a32a2a4dc60c67/docs/ai/session-handoff.md#chrome-gpu-webgl-draw-and-transport-custody-audit-2026-12-11)를 참조한다.

## Virtio-gpu 전용 결과

`cargo xtask kvm-smoke --rustos-vcpus 1 --timeout 60 --app-dmabuf-virtio-gpu`
(Cloud Hypervisor v55 RustOS patch, Linux DVM 6.12.94, Mesa 26.1.2)에서
DVM `virtio_gpu`의 virgl renderer가 AMD Radeon 780M을 보고했다. 실제 aperture
export 두 개를 `DRM_IOCTL_PRIME_FD_TO_HANDLE`로 열려 했으나 둘 다 `ENODEV`였다.
이는 현재 Linux `virtgpu_gem_prime_import_sg_table()` 구현과 일치하며, upstream
[현재 virtgpu PRIME](https://github.com/torvalds/linux/blob/master/drivers/gpu/drm/virtio/virtgpu_prime.c)도
resource blob 없이 또는 virgl 3D가 켜진 foreign import를 제한한다. DVM 커널을
올리는 것만으로 virgl PRIME이 해결된다고 가정하지 않는다.

같은 실행에서 실제 두 FD의 픽셀을 **서로 다른 GPU 소유 텍스처**에 upload하고,
GLES blit에서 정확한 fence를 기다린 뒤 CPU readback했다. RustOS에서 4 KiB 전체를
검증했고 두 export의 최종 revoke ACK, scrub, stale mmap 거부까지 통과했다. 이
경로는 복사 기반이며 Chrome 명의 GPU 제출, 앱 render node, direct PRIME 또는
제로카피를 입증하지 않는다. 호스트 장치 전달, 바인딩 변경, 재부팅은 하지 않았다.

`cargo xtask kvm-smoke --rustos-vcpus 1 --timeout 55 --chrome-gpu-launch-probe`는
네트워크 장치 없이 private 프로필에서만 Chrome 157.0.8103.38을 `--disable-gpu`
없이 실행했다. 실제 로컬 페이지 `Chrome GPU probe false - Google Chrome`의
1712×1248 픽셀이 `uiserver`에 도달했고 브라우저는 15초 hold를 통과했다. 하지만
`Failed to find drm render node path` 뒤 GPU 프로세스 초기화 종료가 두 번 기록됐고
`getContext('webgl2')`는 실패했다. CPU로 그린 페이지가 보인다고 가속이 된 것은
아니다. 기본 Chrome 런처의 `--disable-gpu`는 그대로다.

1차 앱 경계의 최소 호출 집합은 DVM에 들어간 Mesa 26.1.2의
`src/gallium/winsys/virgl/drm/virgl_drm_winsys.c`에서 대조했다. 실제 render node는
`GETPARAM`/`GET_CAPS`/`CONTEXT_INIT`, GEM 자원 생성·정보·close·map,
`TRANSFER_TO_HOST`/`TRANSFER_FROM_HOST`, `EXECBUFFER`/`WAIT`와 지원하는 PRIME/동기화
계약을 제공해야 한다. 이 VMM의 GPU 장치는 virgl/VIRGL2, context-init과 resource
UUID를 광고하지만 RESOURCE_BLOB은 광고하지 않는다. Vulkan/Venus나 외부 PRIME을
지원한다고 해서 기존 KMS 호환 `card`의 이름을 바꾸어 노출하면 안 된다.

## 실제 aperture의 교차 VM 프로브

`--app-dmabuf-probe`의 기존 Wayland 시험 뒤, WayClick은 8 KiB export 두 개를
별도로 할당한다. 첫 페이지는 64×16 ARGB8888 픽셀, 둘째 페이지는 비공개 CPU
handoff용이다. 아래의 초기 실행은 이전 32×32/128-byte 피치로 측정했다. RustOS가 원본 패턴과 목적지의 반전 sentinel을 저장하고 각 역할을
release store로 게시한다. DVM display relay는 **시험용 커널 cmdline에서만** 이
쌍을 골라 로컬 DMA-BUF fd 두 개를 전용 worker에 상속한다. guest fd 번호, KMS
master, UIO 제어 fd를 넘기지 않는다. 이 handoff는 제품 ABI가 아니다.

- **가상 KVM (실측):** DVM CPU가 두 DMA-BUF 사이에서 4 KiB를 복사했다. RustOS가
  모든 바이트를 확인했다. DVM에서 revoke된 각 기존 fd로 새 `mmap`을 시도해
  `ESTALE`을 확인했고, xtask는 export 두 범위가 겹치지 않으며 각각의 revoke
  sequence에 성공 ACK와 같은 범위 scrub이 뒤따르는지를 확인했다. 최종 실행의
  두 범위는 `0x32e000+0x2000`, `0x0+0x2000`이다. 기존 Wayland/위조 fd 검증도
  같은 실행에서 통과했다. 이 결과는 앱 GPU 증거가 아니다.
- **물리 DVM (미실행):** AMD `1002:1900`의 `amdgpu` render node와 RadeonSI EGL을
  사용한다. 두 픽셀 페이지를 각각 LINEAR EGLImage로 import해 GLES framebuffer
  blit을 제출한다. 직접 CPU 픽셀 매핑/복사 경로는 없으며 GPU fence와 DMA-BUF CPU
  동기화가 성공한 뒤에만 완료를 게시한다. fence를 확인하지 못하면 worker가
  참조를 유지하므로 최종 revoke ACK를 성공으로 처리할 수 없다. xtask는 물리
  모드에서 CPU 대조군 기록을 거부한다.

`cargo xtask verify-dvm`, 1-vCPU KVM 실행 및 WayClick/xtask 집중 테스트를 확인했다.
이 실험은 GLES 이미지의 import를 보는 backing 선별 시험이다. 성공해도
RADV/Venus의 CPU-visible blob, `HOST3D`, 재할당 실측, 또는 Chrome의 GPU 가속을
보증하지 않는다. 현재 제품용 app RADV/Venus worker는 연결되지 않았다.

## 기존 표시 경로의 시험 공백

첫 KVM은 `wayclick`이 Wayland DMA-BUF global을 받은 시점에 디스플레이 제공자가 아직
준비되지 않아 `ENODEV`로 종료했다. 이미 할당하고 공개하지 못한 같은 범위가 그때
먼저 scrub되는 로그도 관찰됐다. 이제 **서명된 비공개 시험 계약으로 활성화된 프로브만**
초기 `ENODEV`를 5초 예산 안에서 재시도한다. 다른 오류, 기한 초과, 또는 위조 fd import는
실패이며 `wl_shm`으로 바꾸지 않는다. 평상시 WayClick의 동작에는 재시도를 추가하지 않았다.
xtask는 본문에 마커가 있느냐가 아니라 **export → 동일 sequence ACK → 사용 및 release →
동일 범위 revoke → 새 revoke sequence의 ACK → 같은 범위 scrub** 순서를 요구한다.
예전 순서대로 일찍 scrub한 로그나 다른 버퍼의 ACK는 성공 증거가 될 수 없다.
다른 실행에서 이 경로와 backing 복사가 끝났는데도 중복 Wayland 진단 두 줄이
유실되어 타임아웃됐다. 성공 판정은 compositor snapshot/release, 실제 위조 fd
거절, 세 Wayland 결과를 관찰한 클라이언트의 최종 마커에 의존하도록 수정했고
최종 1-vCPU 재검증이 종료 코드 0으로 통과했다.

## 재현과 다음 물리 검증

`tools/agent/gpu-backing-probe.c`는 빌드 이미지에 들어가지 않는 Linux 참고 도구다.
Vulkan headers, loader, libdrm 및 `libdrm_amdgpu`가 필요하다. 현 호스트에서는 설치 대신
서명 검증한 Arch RADV 패키지를 `target/chrome-gpu-g0/`에만 풀었다. Mesa 헤더는
이미 체크아웃 아래에 있는 Buildroot 소스(26.1.2)를 사용했다. RADV 패키지 SHA-256:
`c2b312b912bca64db27ceb2cd624926025bc482c4d7ba133b0f80e64c4c72a38`.

```sh
cc -O2 -std=c11 -Wall -Wextra -Werror \
  $(pkg-config --cflags vulkan libdrm_amdgpu libdrm) \
  tools/agent/gpu-backing-probe.c -o target/chrome-gpu-g0/gpu-backing-probe \
  $(pkg-config --libs vulkan libdrm_amdgpu libdrm)
# 필요하면 위 cc에 -I<검증된 Vulkan headers 경로> 추가.
# RADV가 시스템에 없으면 시험 프로세스에만 VK_DRIVER_FILES / LD_LIBRARY_PATH 지정.
timeout 15 target/chrome-gpu-g0/gpu-backing-probe /dev/dri/by-path/pci-0000:65:00.0-render
cargo xtask kvm-smoke --rustos-vcpus 1 --timeout 90 --app-dmabuf-probe
```

새 RadeonSI/실제 sync_file 대조군은 아래처럼 실행한다. 이 도구는 동일 커널에서
두 개의 AMD GTT 버퍼를 사용하며 실제 DVM worker의 물리 분기를 컴파일한다.

```sh
mkdir -p build/native-gpu-cutover
cc -O2 -std=c11 -Wall -Wextra -Werror \
  $(pkg-config --cflags libdrm libdrm_amdgpu egl gbm glesv2) \
  tools/agent/native-amd-backing-reference.c -o build/native-gpu-cutover/amd-backing-reference \
  $(pkg-config --libs libdrm libdrm_amdgpu egl gbm glesv2)
timeout --kill-after=3 12 build/native-gpu-cutover/amd-backing-reference
```

기존 Vulkan 참조 프로브는 지정한 render node와 Vulkan의 실제 DRM major/minor를 대조하고 RADV가 아니면
거부한다. 선택 인수 `SOURCE_FD DESTINATION_FD`는 같은 Linux 프로세스로 전달받은
서로 다른 **1 페이지 DMA-BUF**를 받는다. 호출자가 기존 writer/GPU 이용을 배제하고
두 범위가 서로 겹치지 않음을 보증해야 한다. 숫자 fd를 다른 VM에 그대로 전달한다는
뜻이 아니다. 도구의 `local_release=done`도 최종 export 참조 회수나 TLB/IOMMU
정리까지 보증하지 않는다.

**다음 물리 검증:** 승인된 cold-boot resetless 프로필에서만 물리 DVM으로 같은
`--app-dmabuf-probe`를 실행한다. 현재의 가상 KVM 성공으로 물리 시험을 대체하지
않는다. 물리 GPU가 실제로 양쪽 fd를 읽고 썼는지, fence 후 RustOS의 바이트 비교 및 같은
범위의 revoke ACK/scrub/stale 거부까지 통과하는지 확인한다. 이 경로가 맞지 않으면
[계획의 backing 분리](chrome-gpu-rollout-plan.md#갈아엎지-않기-위한-내부-계약)로
돌아가고 `HOST3D` 광고나 Chrome 제품 설정은 열지 않는다.

현재 호스트의 AMD PCI 기능은 `amdgpu`가 사용 중이다. 물리 DVM 결과를 얻기 위해
사용 중인 장치를 live unbind/reset하거나 호스트를 재부팅하지 않았다. 해당 시험은 별도
승인과 [resetless 프로필 규칙](physical-gpu-status.md)이 필요하다.
