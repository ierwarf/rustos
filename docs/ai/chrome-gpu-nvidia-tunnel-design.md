# 앱 GPU 가속, 호스트 dGPU 별도 경로: NVIDIA RTX 5060 (`01:00.0`, `renderD129`) 설계

상태: **설계안(2026-12-27). 호스트 GPU 바인딩(`vfio-pci`)은 일절 변경하지 않았으며, 이 문서의 어떤 동작도 패스스루 부팅으로 검증하지 않았다.**

이 문서는 AMD Radeon 780M iGPU([amdgpu A2 설계](chrome-gpu-amdgpu-tunnel-design.md))와 **별도 경로**로 호스트의 NVIDIA dGPU를 RustOS 앱 가속에 연결하는 설계를 기록한다.

## 1. 확인된 호스트 하드웨어

2026-12-27 읽기 전용 `lspci` / `/sys/bus/pci/devices` 확인 결과:

| 장치 | BDF | PCI ID | 호스트 드라이버 | IOMMU 그룹 | 멤버 | 비고 |
| --- | --- | --- | --- | --- | --- | --- |
| AMD HawkPoint1 / Radeon 780M | `0000:65:00.0` | `1002:1900` (rev `bb`) | `amdgpu` | `18` | `65:00.0` | 호스트 데스크톱 표시(`renderD128`) |
| NVIDIA GB206M / GeForce RTX 5060 Max-Q / Mobile | `0000:01:00.0` | `10de:2d59` (rev `a1`) | `nvidia` | `14` | `01:00.0`, `01:00.1` (HDA 오디오) | 보조 dGPU(`renderD129`), 호스트 Vulkan ICD(`/usr/share/vulkan/icd.d/nvidia_icd.json`) |

핵심 장점: `01:00.0`은 호스트 데스크톱을 구동하는 `65:00.0`과 **완전히 분리된 IOMMU 그룹(14)**에 속한다. 패스스루 시 호스트 화면을 잃지 않으며, `01:00.0`과 `01:00.1`을 함께 DVM에 넘길 수 있다.

## 2. 드라이버 스택 선택지 비교

| 항목 | A안: DVM 내 `nouveau` + RustOS 내 `NVK`/Mesa | B안: DVM 내 독점 `nvidia`/`nvidia-drm` 터널 | C안: 호스트 `virglrenderer` Venus/Vulkan (`nvidia_icd.json`) |
| --- | --- | --- | --- |
| UAPI 경계 | 표준 DRM ioctl (`DRM_IOCTL_NOUVEAU_*`, `DRM_IOCTL_SYNCOBJ_*`, `PRIME_*`) | 비표준 대량 ioctl (`_IOC_TYPE 'F'`), 폐쇄형 사용자공간 의존 | `VIRGL_RENDERER_RENDER_SERVER` + Venus (virtio-gpu) |
| GSP 펌웨어 | Blackwell(`GB206`)은 오픈 `nouveau`에서도 NVIDIA GSP 펌웨어 필수 | 독점 GSP-RM 포함 | 호스트 드라이버 사용 |
| `pool_mode` 재사용 | **높음** — TTM/GTT 시스템 페이지 할당, `dma_buf` 정적 importer(`rustos_dvm_gpu_share.c`), `USWC` 매핑, per-context SPSC 링 그대로 재사용 | 낮음 — `nvidia_drm`은 TTM 기반이 아니며 독점 UMD(`libcuda`/`libGLX_nvidia`)와 강결합 | 별도 VMM 경로 (Vulkan 전용; GL은 Zink 필요) |
| 성능/기능 성숙도 | Blackwell(`GB206M`) `nouveau`/`NVK` 성숙도 확인 필요(클럭/전력/영상 디코딩) | 최고 | 높음(Vulkan), GL은 Zink 오버헤드 |
| 격리 | DVM 커널 안 `nouveau` 격리, Ring0는 유한 UAPI 테이블만 전달 | 비표준 ioctl 표면이 크고 감사 비용 과다 | 호스트 렌더 서버 프로세스 격리 |

**권장:**
- **네이티브 패스스루(A2 계열)**를 RTX 5060에 적용한다면 **A안(`nouveau` + `NVK` + 기존 `pool_mode` 리스/SPSC 전송)**을 1차 설계로 삼는다. B안(독점 `nvidia.ko` ioctl 터널)은 UAPI 안정성과 감사 가능성 때문에 권장하지 않는다.
- 단, **현재 호스트의 `vfio-pci` 바인딩을 건드리지 않고** 즉시 RTX 5060의 실성능을 활용하려면 C안(호스트 `nvidia_icd.json` 기반 `VIRGL_RENDERER_RENDER_SERVER` + Venus + Zink)이 별도의 단기 대안이다.

## 3. 메모리 모델 (`BAR1`, VRAM, `SYSMEM`, `USWC`)

`amdgpu` A2 설계와 동일한 **DVM 소유 + BO별 지연 공유(리스)** 모델을 유지한다.

- **VRAM (렌더 타깃/텍스처/셰이더):** DVM의 `nouveau`가 소유. RustOS가 `mmap`하지 않는 BO는 `BO_SHARE` 대상이 아니므로 VRAM에서 벗어나지 않는다.
- **`SYSMEM` / GTT (CPU 공유 BO):** `rustos_dvm_gpu_share.c`의 정적 `dma-buf` importer로 핀하고, 풀 윈도우([chrome-gpu-a0v-pool-window](chrome-gpu-a0v-pool-window.md)) 안의 물리 페이지만 extent로 RustOS에 보고한다.
- **`USWC` (Write-Combining):** GPU 업로드/커맨드 링/스테이징 버퍼는 `DVM_GPU_POOL_CACHE_WC`로 보고한다. RustOS는 `kernel-mm`의 `map_existing_user_pages_at_write_combine`(x86 `IA32_PAT` slot 4 = `WC`)으로 매핑하며, **`rustos_dvm_gpu_share.c`는 동일 PFN에 대해 WB와 WC가 혼재되지 않도록 단일 캐시 타입을 강제**한다.
- **`BAR1`:** dGPU는 VRAM을 CPU가 직접 보기 위해 `BAR1`을 사용한다. 패스스루 시 Cloud Hypervisor/QEMU가 `01:00.0`의 BAR을 DVM에 매핑하므로 `BAR1`은 **DVM 내부에만** 남는다. VRAM 직접 매핑을 RustOS에 노출하지 않고, CPU 가시 BO는 1단계에서 `SYSMEM`/`GTT` 풀 페이지로만 제한한다(성능 병목이 확인될 때만 별도 `BAR1` 고정 윈도우 리스를 검토).

## 4. 전송 및 동기화 (`RSDVMGR1` per-context SPSC 링 + `syncobj`)

RTX 5060 경로는 `amdgpu`와 **동일한 전송 계층**을 공유한다:

1. **Per-context 독립 SPSC 링 + 배치 제출:** 컨텍스트(열린 DRM fd)당 128 KiB 슬롯(`4 KiB` 헤더 + `256 × 128 B` 요청 링 + `256 × 128 B` 완료 링)을 `RSDVMGR1` 64 MiB aperture의 미사용 tail(`0x0310_0000 .. 0x0390_0000`)에 배치한다.
2. **인라인 페이로드:** `<= 88 B` 요청 / `<= 96 B` 응답은 1 MiB 힙 슬롯 할당과 전역 `STATE.lock()` 없이 128 B 링 레코드에 직접 실어 보낸다.
3. **배치 도어벨:** 여러 요청을 기록한 뒤 `req_producer`를 한 번만 Release 갱신하고, `req_doorbell_suppressed == 0`일 때만 MMIO 도어벨을 1회 울린다.
4. **동기화:** `NVK`(Vulkan)는 명시적 `syncobj` 타임라인을 필수로 요구한다. `DRM_IOCTL_SYNCOBJ_{CREATE,DESTROY,WAIT,RESET,SIGNAL}` 표면과 포인터 없는 flat handle-list 마샬링을 공유한다. `WAIT` 계열은 `RenderFile` 전역 `busy` 락을 잡지 않고 비직렬 레인으로 실행해 다른 스레드의 제출을 막지 않는다.

## 5. 보안 및 격리 경계

| 항목 | AMD `65:00.0` (`amdgpu`) | NVIDIA `01:00.0` (`nouveau`) |
| --- | --- | --- |
| 호스트 데스크톱 영향 | 리셋 시 호스트 화면 소실 위험 | **없음** (호스트는 `65:00.0` 사용) |
| IOMMU 격리 | 단독 그룹 `18` | 그룹 `14` (`01:00.0` + `01:00.1`) |
| GPU hang 복구 | 디스플레이와 같은 장치 공유 | 별도 DVM에서 `01:00.0` 단독 리셋(FLR 지원 여부 N0에서 확인) |
| 리스 장벽 | `WINDOW_QUIESCENT` + `RUSTOS_EPOCH` | 동일 |
| `USWC` 단일 PAT 규칙 | 동일 물리 페이지에 WB/WC 혼재 금지 | 동일 |

## 6. 단계별 브링업 게이트 (호스트 `vfio-pci` 변경 없음 원칙)

1. **N0 (읽기 전용 확인):** 호스트에서 `01:00.0` FLR 지원 여부, `BAR0`/`BAR1` 크기, 노트북 dGPU RTD3/전원 상태, 대상 커널의 `nouveau` `GB206` GSP 펌웨어 지원 여부 확인.
2. **N1 (가상 공통 계층 검증):** 현재 작업 범위. `amdgpu` UAPI/SPSC 링/`USWC` 단일 PAT/`BO_SHARE` 버퍼 재사용을 `rustos_gpu_pool_sim` 가상 레인에서 검증.
3. **N2 (사용자 승인 후 패스스루):** 명시적 승인 하에 `01:00.0`/`01:00.1`을 `vfio-pci`에 바인딩하고 전용 DVM에 `nouveau` + GSP 펌웨어로 부팅, `GPU_POOL` 윈도우 조향 및 `SYSMEM` 양방향 비교 확인.
4. **N3 (`NVK` 단일 앱):** `DRM_IOCTL_NOUVEAU_*` 허용 목록과 flat 마샬러를 추가하고 `syncobj` 타임라인으로 Vulkan 삼각형/컴퓨트 셰이더 검증.
5. **N4 (표시 연동):** DVM 내부 PRIME export/import(`nouveau` → 표시 장치) 또는 호스트 합성기 연동 및 프레임 지연 측정.

## 7. 미해결 사항

- 대상 DVM 커널(`6.12.94`)의 `GB206M` (`10de:2d59`) `nouveau` + GSP 펌웨어 지원 범위 및 클럭/전력 관리 상태.
- `01:00.0`의 PCIe FLR 및 DVM 재부팅 시 리셋 안정성.
- `BAR1`이 resizable인지 여부와 `SYSMEM` 경유 업로드 대비 실효 대역폭 차이.
- `DRM_IOCTL_NOUVEAU_EXEC` / `VM_BIND`의 정확한 포인터-프리 마샬링 구조.
