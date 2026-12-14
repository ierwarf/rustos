# A0v: 가상 레인 GPU 풀 윈도우 시험 설계

상태: **설계안(2026-12-13). 구현·부팅·측정 없음.** 상위 설계는
[amdgpu 터널 설계](chrome-gpu-amdgpu-tunnel-design.md) 4절과 10절이다. 이 문서는 그 게이트
A0v를 구현 가능한 단위로 쪼갠다. 코드 사실은 2026-12-13에 읽은 것이며 파일/심볼은 구현 전에 다시 확인한다.

## 1. 무엇을 판정하나

GPU 없이 가상 KVM 레인에서, **DVM이 소유한 페이지를 RustOS가 리스 아래에서 앱에 매핑하는 전체
수명주기**가 성립하는지를 본다. GPU DMA, amdgpu, 캐시 속성(WC), 성능은 범위 밖이다(A0p 이후).

| # | 질문 | 판정 방법 |
| --- | --- | --- |
| Q1 | RustOS 윈도우와 DVM CPU가 같은 페이지를 양방향으로 일관되게 읽고 쓰는가 | 내용 비교 + 교차 VM 원자 카운터 핑퐁 |
| Q2 | GPU 드라이버의 페이지 할당을 풀 노드로 조향할 수 있는가, 풀이 차면 어떻게 되는가 | 모든 BO의 PFN이 풀 안인지, 고갈 시 폴백 동작 기록 |
| Q3 | 정적 importer가 BO 페이지를 고정(pin)하고 extent를 안정적으로 내놓는가 | BO를 닫아도 리스 중에는 페이지가 재사용되지 않음 |
| Q4 | Ring0가 DVM이 보고한 extent를 신뢰하지 않고 검증한 뒤 매핑하는가 | 위조 extent 거부, 매핑 미생성 |
| Q5 | 해제 순서가 지켜지는가 (RustOS 매핑 TLB 동기 해제 -> DVM unpin) | 종료/munmap/fork 시나리오 |
| Q6 | **DVM generation 변경 시 RustOS가 앱 매핑을 강제 회수하고 그 뒤에야 새 generation을 받는가** | 오래된 매핑으로 독살 패턴을 읽지 못함 |

Q6이 가장 중요하다. 현재 코드에는 강제 회수 경로가 **없다**: 앱 버퍼 revoke는 새 매핑 admission만
닫고 기존 VMA가 `munmap`/종료로 풀릴 때까지 범위를 격리한다(`device_buffer.rs`의
`REVOKED`/`MAP_COUNT`). 풀 윈도우에서는 DVM이 앱 munmap을 기다려 줄 수 없으므로
강제 zap + TLB 동기 해제를 새로 만들어야 한다.

## 2. 시험 토폴로지

```
                 호스트 tmpfs 파일 pool.bin (A0v: 256 MiB)
                      |                         |
        RustOS VMM --pmem file=pool.bin,addr=GPA_W     DVM VMM 메모리 존(NUMA 노드 1, file=pool.bin, shared=on)
                      |                         |
RustOS: 풀 윈도우(고정 GPA, WB)        DVM: 노드 1 시스템 RAM
   Ring0 dvm_gpu_pool                      sim DRM 드라이버(TTM 대역) -> PRIME export
   RenderNode(amdgpu UAPI 부분집합)  <-RSDVMGR1->  워커 -> rustos_dvm_gpu_share(정적 importer)
   probe 앱 (ioctl 직접)                    (+ 시험 전용 verify/fill/poison op)
```

핵심 설계: **DVM 쪽 렌더 fd 뒤에 있는 드라이버만 sim이고, 그 위의 모든 것은 프로덕션 경로다.**
sim DRM 드라이버는 amdgpu의 `GEM_CREATE`/`GEM_MMAP`과 같은 ioctl 번호와 구조체 레이아웃(`amdgpu_drm.h`)
일부를 구현하고, 객체 페이지를 `alloc_pages_node(dev_to_node(dev), ...)`로 받는다(TTM 풀과 같은 호출
모양). 따라서 RustOS의 ioctl 설명자 표, 과금, 공유 RPC, 윈도우 검증, 매핑, 리스, 강제 회수, DVM의
importer와 워커는 A0p에서 sim을 실제 amdgpu로 바꿔도 **그대로** 쓴다. 프로덕션 이미지에는 sim이 들어가지 않는다.

## 3. 코드에서 확인한 제약과 그에 따른 설계

| 확인한 사실 | 근거 | 설계 반영 |
| --- | --- | --- |
| DVM 커널은 `MEMORY_HOTPLUG`/`ZONE_DEVICE`가 켜져 있고 DAX/NVDIMM/VIRTIO_PMEM은 fragment에 없다. `UDMABUF`, `DMABUF_MOVE_NOTIFY`, `DRM_AMDGPU_USERPTR`은 의도적으로 꺼져 있다 | `driver-domains/linux/board/linux.fragment` | importer는 정적 attach(move notify 불필요). `udmabuf`로 시험하지 않는다(켜면 안 된다). sim DRM이 exporter 역할 |
| DVM의 기존 윈도우는 고정 GPA 범위를 모듈이 `devm_request_mem_region` + `devm_memremap_pages`(MEMORY_DEVICE_GENERIC)한다 | `rustos_dvm_ivshmem_uio.c` | 풀은 이 방식이 아니라 VMM 메모리 존(부팅 RAM)으로 둔다. 기존 윈도우와 겹치지 않는 GPA를 정한다 |
| DVM 커널은 arch 기본 config를 쓰고 빌드 산출 `.config`에서 `CONFIG_NUMA=y`, `X86_64_ACPI_NUMA=y`, `ACPI_NUMA=y`, `MEMORY_HOTPLUG=y`, `MIGRATION=y`를 **확인했다**(`driver-domains/linux/out/buildroot-output/build/linux-6.12.94/.config`). fragment는 이를 명시하지 않으므로 `verify-kernel-config.sh`에 요구로 추가해야 의도가 고정된다. VMM xtask에는 `numa`/`memory-zone` 사용이 없다 | `linux.fragment`, 빌드 `.config`, `tools/xtask/src/kvm/*` | 커널 쪽 선행 조건은 충족. VMM 쪽 지원은 S0에서 확인. 불가능하면 `add_memory_driver_managed` 대안(노드 조향은 Q2 미판정) |
| TTM(6.12.94 소스 확인): `ttm_device_init`이 `nid = dev_to_node(dev)`로 풀 노드를 정하고 amdgpu가 `adev->dev`를 넘긴다. `ttm_pool_alloc_page`는 `alloc_pages_node(pool->nid, ..)`를 부르며 **`__GFP_THISNODE`는 order > 0에만 붙는다** | `drivers/gpu/drm/ttm/ttm_device.c`, `ttm_pool.c`, `amdgpu_ttm.c` | 노드 조향 메커니즘은 실재한다. 단 order-0 페이지는 풀 노드가 차면 **다른 노드로 폴백할 수 있다**. 따라서 Ring0의 extent 윈도우 검증이 필수 방어이고, `max_visible_bytes` 합은 풀 크기보다 충분히 작아야 하며, P2는 폴백을 관측값으로 기록한다 |
| RustOS는 aperture를 `virtio-pmem`(고정 GPA, `--pmem file,size,addr`)으로 받고 `pmem_config::has_exact_range`로 base/size를 정확히 검증한다. 검증 함수는 이미 범용 `(start, bytes)` 형태다 | `guest.rs`, `pmem_config.rs` | 풀 윈도우도 같은 방식. `pmem_config`는 앱 버퍼 전용 위치에서 공용 모듈로 옮긴다 |
| render node mmap은 `node.map_buffer(offset, len) -> (frames, hold)`를 부르고 `map_existing_user_pages_at(frames, flags)`로 매핑한 뒤 `record_shared_region_mapping(.., hold)`를 남긴다. **프레임이 안전한 범위인지 매핑 층은 검사하지 않는다** | `mm_broker_ops.rs` `broker_map_device_shared` | 윈도우 범위 검증은 `map_buffer` 안(= 새 Ring0 풀 모듈)에서 해야 한다. 매핑 층은 신뢰하지 않는 입력의 최종 관문이 아니다 |
| `shared_region_mappings`는 `KernelSharedRegionMappingHold`를 보유하고 **fork 시 복제**된다. 강제 unmap/zap API는 찾지 못했다 | `process_state.rs` | 홀드를 enum(공유 영역 / 풀 리스)로 일반화. 리스는 매핑 단위 참조 카운트. 회수는 프로세스 순회가 아니라 **풀 모듈의 홀더 레지스트리**(pid, mm generation, 주소, 길이)에서 시작 |
| RSDVMGR1은 provider generation을 DVM 워커가 `DVM_READY` 전에 증가시키고 Ring0가 그에 묶는다 | `gpu-rpc.md` | 장벽을 같은 지점에 건다: Ring0는 이전 generation의 풀 매핑 회수가 끝나기 전에는 새 generation의 ready를 받아들이지 않는다 |

## 4. 구성 요소와 파일

### 4.1 공용 프로토콜 (RustOS와 DVM이 같이 쓰는 계약) — 구현됨

`libs/driver-domain-protocol/src/gpu_pool.rs`, `gpu_rpc.rs`:

- 풀 기하: `DvmGpuPoolDescriptor`(32 B: RustOS 기준 `gpa`, `bytes`, DVM 기준 `dvm_gpa`, `node`), 헤더 오프셋 128.
  DVM이 `dvm_gpa`로 자기 물리주소를 윈도우 페이지로 환산해 보고하고, extent의 `pfn`은 **RustOS 주소공간**의 PFN이다.
  extent 레코드는 16 B(`pfn`, `pages`), 응답 payload로 힙 슬롯에 실린다.
- op: `DRM_IOCTL=15`(args[0]=ioctl 코드, payload/응답 = 평탄화된 구조체), `BO_SHARE=16`
  (args[0]=GEM 핸들, args[1]=바이트; 응답 results = share_id, 캐시, extent 수, 바이트), `BO_UNSHARE=17`
  (share_id, generation; 슬롯 없음), `POOL_RELEASE_GENERATION=18`(old generation; 슬롯 없음).
  `CONTEXT_CREATE`의 args[0]=`DVM_GPU_RPC_CONTEXT_NATIVE`(0)는 네이티브 render node 백엔드를 고른다.
- 플래그: `POOL_READY`(풀 게시됨, 이 플래그만으로도 `DVM_READY` 헤더가 유효: capset 없이 네이티브 전용 워커 가능),
  `POOL_SIM`(시험 이미지 전용).
- 헤더 단어: `WINDOW_QUIESCENT`(0x200, RustOS 기록) / `RUSTOS_EPOCH`(0x240, RustOS 부팅마다 다름). 설치 시 RustOS가
  QUIESCENT를 0으로 되돌리고 EPOCH를 쓴다.
- 순수 검증기 `validate_extent_bytes(window, bo_bytes, extent_bytes)`: 정렬, 윈도우 포함, 합계 == BO 크기, 최대 개수.
  상태가 없으므로 **다른 리스와의 페이지 중복은 Ring0 클레임 비트맵이 막는다**(아래).
- 시험 ioctl(`POOL_SIM`에서만): FILL / VERIFY / INFO / RESTART_WORKER / POISON_FREED / FAULT_INJECT
  (다음 `BO_SHARE` 응답을 위조: 풀 밖, 짧은 합계, 중복 페이지, 부풀린 개수).

### 4.2 RustOS Ring0 — 구현됨

위치가 초안과 다르다. 리스 상태기계는 프로세스 상태가 홀드를 소유하므로 `kernel/ps`에 둔다.

- `kernel/ps/src/user/pool_lease.rs`: `GpuPool`(윈도우, 페이지 클레임 비트맵, 리스 표, provider generation, 장벽),
  `PoolMappingHold`(drop 시 락 없이 매핑 수 감소), 호스트 단위 테스트 11개.
  - `claim()`이 `validate_extent_bytes`를 부른 뒤 모든 페이지를 한 번에(all-or-nothing) 클레임한다. 이미 클레임된
    페이지, 같은 보고 안의 중복 페이지, 같은 `share_id`는 거부하고 부분 비트를 되돌린다.
  - `observe_provider(generation)`: 세대가 바뀌거나 사라지면 이전 리스를 모두 `revoked`+`stale`로 표시한다. stale 리스가
    남아 있는 동안 `try_finish_barrier()`는 닫힌 채로 있다. 열리면 호출자가 `WINDOW_QUIESCENT`를 게시한다.
  - `take_reclaimable()`: 상태가 정확히 `REVOKED`(매핑 0)인 리스만 제거하고 클레임을 푼다. `BO_UNSHARE`는 이후에 큐로 보낸다.
    클레임을 먼저 풀어도 안전한 이유: DVM은 unpin한 페이지만 다시 보고할 수 있고, unpin은 UNSHARE 처리 뒤에 일어난다.
    UNSHARE가 큐 포화로 버려지면 DVM의 pin이 해당 generation 종료까지 새는 자원 문제일 뿐 RustOS 안전 문제가 아니다.
  - 락: `pool()`은 잎 락이다. 풀 락을 쥔 채 프로세스/스케줄러/채널 락을 잡지 않는다. 강제 회수는 holder 목록을 락 밖으로
    복사해 실행한다.
- `kernel/ps/src/user/process_state.rs`: `pool_mappings`(`Arc<PoolMappingHold>`; 부분 munmap은 조각마다 Arc를 공유), fork 비상속
  (device buffer와 같은 규칙), `has_external_backing_in`/외부 세그먼트 목록 포함, retirement 튜플에 포함.
- `kernel/io-manager/src/io/dvm_gpu_rpc.rs`: `dvm_ready`가 `POOL_READY`를 인정, 풀 설명자 읽기, `WINDOW_QUIESCENT`/`RUSTOS_EPOCH`
  게시, `BO_UNSHARE`/`POOL_RELEASE_GENERATION` 비차단 큐(`PENDING_PRIME_RELEASES`와 같은 패턴).
  `dvm_display::verify_gpu_pool_window`: 정확한 virtio-pmem 일치 + 디스플레이 atlas/앱 aperture와 비중첩.
- `kernel/compat/src/user/sysops/amdgpu_render.rs` + `render_node.rs`(`RenderNode::Amdgpu`, `RenderMapping`/`RenderMappingHold`):
  `GEM_CREATE`(과금 후 DVM에 요청, 핸들 중복은 provider 결함), `GEM_MMAP`(`BO_SHARE` -> 검증 -> 클레임 -> mmap 오프셋
  `핸들 << 28` 발급), `GEM_CLOSE`(새 매핑만 막고 기존 매핑은 유지). 그 외 ioctl은 `ENOTTY`(`GEM_USERPTR`, CS 포함).
  `mmap`은 DVM을 부르지 않으므로 프로세스 상태 락 아래에서도 안전하다.
- `kernel/compat/src/user/syscall/linux/mm_broker_ops.rs`: `unmap_user_range`(munmap과 강제 회수가 공유), `unmap_pool_holder`,
  render 매핑 분기가 풀 홀드를 기록. `pump()`는 하우스키핑(`boot.rs`)과 render ioctl 진입에서 호출된다.
- 강제 회수 순서(Genode `free_ram`과 같은 순서): 새 매핑 차단(REVOKED) -> 각 프로세스에서 TLB 동기 unmap(홀드는 그 뒤에 drop)
  -> 모든 stale 리스 제거 -> `WINDOW_QUIESCENT` 게시 -> `POOL_RELEASE_GENERATION`.

### 4.3 DVM

- `driver-domains/linux/board/linux.fragment`와 `scripts/verify-kernel-config.sh`: NUMA(+ACPI NUMA) 요구 추가.
  `UDMABUF`, `MOVE_NOTIFY`는 계속 끈다.
- `rustos_dvm_gpu_share.c` (신규, 프로덕션): misc 장치. `ATTACH(dmabuf_fd)` -> 정적 `dma_buf_attach` +
  `dma_buf_map_attachment`(pin) -> `sg_page` 순회로 PFN 런 목록 생성 -> **모든 페이지가 풀 범위 안**임을 확인하고
  아니면 거부 -> `share_id` 발급. `RELEASE(share_id)`, `RELEASE_GENERATION`.
  **리스는 모듈이 소유한다(워커 fd 소유가 아니다).** 워커가 죽어도 RustOS가 회수를 마치고 해제를 보낼 때까지
  pin은 유지된다. 반대로 unmap 확인 없이 해제하면 앱이 재사용된 DVM 페이지를 쓰게 된다.
- `rustos_gpu_pool_sim.c` (신규, **시험 전용 이미지에만**): 최소 DRM 드라이버. 객체 페이지는
  `alloc_pages_node(dev_to_node(dev), GFP_HIGHUSER | __GFP_ZERO, 0)`이고 PRIME export는
  `drm_prime_pages_to_sg`. 해제 시 페이지를 **독살 패턴으로 채운다**(재사용 감지). 풀 고갈 폴백 계측,
  `FILL`/`VERIFY`/`PFN_REPORT` 시험 ioctl. 프로덕션 패키징과의 분리는 `rustos-dvm-virtgpu-selftest`의
  시험 전용 패키징 방식을 따르되 정확한 게이팅은 구현 시 확인한다(`verify-dvm`이 프로덕션 이미지에
  sim 부재를 검사해야 한다).
- `rustos-dvm-gpu-rpc.c`: 새 op 처리, 시험 모드에서만 sim fd를 amdgpu 대역으로 허용(식별은 봉인된 헤더 신원),
  위조 extent 주입 op(시험 전용).

### 4.4 호스트

- `tools/xtask/src/kvm/layout.rs`: 풀 파일을 tmpfs에 생성(기존 `create_dma_pinnable_display_directory` 방식, 물리 레인의
  IOMMUFD write-pin 요구를 가상 레인에서도 미리 만족). 풀 GPA는 기존 픽셀 풀(128 MiB)과 앱 aperture(512 MiB) 뒤에
  겹치지 않게 `driver_domain_protocol`의 새 함수로 정한다.
- `tools/xtask/src/kvm/guest.rs`: RustOS에 `--pmem file=pool.bin,size,addr`, DVM에 NUMA 노드 1의 파일 backing 메모리 존.
  CH(`bins.vmm`) 옵션 이름은 S0에서 확인한다.
- `tools/xtask/src/kvm/gpu_pool_probe.rs` (신규): `app_dmabuf_probe.rs`와 같은 방식의 마커 검증기
  `validate_gpu_pool_probe_log`와 변이 단위 테스트(각 마커 제거, 순서 위반, 실패 마커). 옵션
  `--gpu-pool-probe`는 `options.rs`, `smoke_args.rs`, `help.rs`, `kvm.rs`의 include에 연결하고
  `--gui-dvm-surfaces --dvm-gpu-rpc`를 요구한다.

### 4.5 probe 앱

`apps/gpupoolprobe` (신규, 시험 프로필). 프로덕션 ioctl을 직접 호출한다. 마커 한 줄은 정확히 하나의 단계를
증명한다.

| 단계 | 동작 | 통과 |
| --- | --- | --- |
| P1 양방향 | BO 4 KiB, 64 KiB, 1 MiB, 홀수 페이지, 64 MiB 생성, `mmap`, 패턴 A 쓰기 -> DVM `VERIFY`, DVM `FILL` 패턴 B -> RustOS 비교 | 전 바이트 일치 |
| P1b 핑퐁 | BO 안의 카운터를 양쪽이 원자 연산으로 번갈아 10^5회 증가 | 손실/역행 0 |
| P2 조향 | sim이 보고한 모든 PFN이 풀 범위인지, 풀을 넘겨 할당해 폴백 동작을 기록 | 범위 내 100%, 폴백은 관측값으로 기록(가정하지 않음) |
| P3 pin | 공유 중 BO `GEM_CLOSE` -> sim이 객체를 해제해도 RustOS 매핑의 내용은 패턴 A 유지, `munmap`+해제 후에만 독살 | 독살 패턴을 읽지 않음 |
| P4 종료 | 매핑을 둔 채 프로세스 종료 | 리스 0, DVM unpin 확인 마커 |
| P5 fork | **상속하지 않는다**(device mapping은 fork에서 복제되지 않는 기존 규칙). 자식이 매핑에 접근하면 fault | 자식 접근이 fault, 부모 매핑은 유지 |
| P6 강제 회수 | 매핑을 둔 채 워커 kill(generation 증가) | 장벽 완료 후 접근이 SIGSEGV/SIGBUS(핸들러로 확인), 새 generation의 ready 이전에 DVM이 독살해도 독살 값을 읽지 못함 |
| P7 위조 | 시험 전용 op로 extent를 풀 밖, 겹침, 짧은 합계, 비정렬로 주입 | `EIO`/context lost, 매핑 미생성 |

## 5. 증거로 인정하지 않는 것

- 가상 레인 통과는 **GPU 일관성(snoop), IOMMU, 물리 DMA를 증명하지 않는다.** A0p의 일이다.
- 풀 크기 256 MiB는 병리적 단편화나 수 GiB 풀의 pin 비용을 보이지 않는다.
- RustOS 재시작과 DVM VM 전체 재시작은 이 레인에서 실행할 수 있는지 **확인하지 않았다**(현재 handoff도
  epoch 교체를 미해결로 적는다). P6은 워커 재시작(generation 증가)만 부팅으로 증명한다. VM 단위 재시작과
  RustOS epoch 감시는 리스 상태기계의 Loom/Shuttle 증명과 호스트 단위 테스트로만 덮고 그렇게 표기한다.
- 풀 앞부분에는 DVM 커널의 `struct page` 배열 등 비-BO 페이지가 있을 수 있다. RustOS는 윈도우 전체를
  읽을 수 있지만 매핑은 검증된 BO extent만 만든다. 풀의 비-BO 점유량은 측정 항목이다
  (`/sys/devices/system/node/node1/meminfo`).

## 6. 진행 순서

각 단계는 독립 검증이 가능하다. AGENTS.md의 검증 계층에 따라 S1~S5를 묶어 구현한 뒤 한 번에 검증한다.

| 단계 | 내용 | 검증 |
| --- | --- | --- |
| **S0 선행 확인 (완료, 2026-12-13)** | CH v55(`build/artifacts/cloud-hypervisor/55.0`)에서 `--memory size=0 --memory-zone id=ram0,size=1024M,shared=on id=gpupool,size=256M,file=/dev/shm/..,shared=on --numa ...`로 실제 DVM 커널(bzImage)을 부팅했다: SRAT에 Node 0 `[0x0-0x3fffffff]`, **Node 1 `[0x40000000-0x4fffffff]`**, `Initmem setup node 1`. 같은 파일을 다른 CH 인스턴스가 동시에 `--pmem file=..,addr=..`로 열어 부팅했고 두 VM 모두 오류 없이 올라왔으며 두 번째 VM에 virtio-pmem(1af4:105b)이 보였다. **미확인**: 두 VM 사이의 실제 데이터 일관성(호스트 MAP_SHARED 의미에 의존)과 RustOS 커널이 이 pmem을 `has_exact_range`로 인식하는지(S6). 확인 완료: DVM `CONFIG_NUMA`/`ACPI_NUMA`, TTM의 `dev_to_node` 사용과 order-0 폴백(3절) | VMM 소스/문서 읽기. 실패 시 4.4와 Q2 전략 수정 |
| S1 | `gpu_pool.rs`(프로토콜, 순수 검증기), 호스트 테스트 | `cargo test -p driver-domain-protocol` |
| S2 | `dvm_gpu_pool.rs`, 홀드 enum, 강제 회수, 리스 상태기계 Loom/Shuttle 증명(`docs/ai/ring-proofs.md` 지침) | 호스트 테스트, 증명 |
| S3 | DVM 커널 config, `rustos_dvm_gpu_share.c`, sim, 워커 op. **DVM 이미지 재빌드는 한 번만** | `verify-dvm`, 모듈 서명 |
| S4 | `amdgpu_render.rs` 부분집합과 render node 분기 | `cargo xtask check` |
| S5 | probe 앱, xtask 레인, 검증기와 변이 테스트 | 호스트 테스트 |
| S6 | `kvm-smoke --rustos-vcpus 1 --gpu-pool-probe`, 그다음 4 vCPU(강제 회수의 TLB 동기 해제는 SMP에서만 의미가 있다) | 로그 마커 전부, 실패 마커 없음 |

## 7. 중단 조건과 분기

- **P6 또는 강제 회수가 구현 불가/불안정**: A2 전체 중단. 앱 매핑이 DVM 메모리를 가리키는 구조에서
  DVM 재시작을 안전하게 처리할 수 없으면 격리를 보증할 수 없다. 이때는 풀이 호스트 소유이고 앱 버퍼가 amdgpu에
  foreign import되는 개정 1안(A1)이나 구조 변경을 다시 검토한다. 사용자 결정 사항이다.
- **Q2 조향 실패**(풀 밖 페이지가 섞임): 대안 R(DVM 전체 RAM 윈도우)로 같은 probe를 돌린다. 이 경우 P2는
  "풀 안"이 아니라 "윈도우 안"이고, 격리는 리스와 장벽에 전적으로 의존한다는 점을 결과에 명시한다.
- **(S0 결과: 지원함.)** 아래는 지원하지 않았을 경우의 분기였다. **S0에서 VMM이 NUMA 메모리 존을 지원하지 않음**: 하드 중단이 아니다. `add_memory_driver_managed` 대안으로
  P1, P3~P7을 진행하고 Q2는 미판정으로 남겨 A0p의 실제 amdgpu 조향 시험으로 넘긴다.

## 8. 참고 구현 조사 반영 (Genode GPU 멀티플렉서, ChromeOS crosvm)

소스를 읽은 결과와 설계에 반영한 항목. (UNVERIFIED 표기는 기억에 의존한 내용이다.)

- **Genode의 회수 순서**: `free_ram`은 cap을 무효화해 새 attach를 막고, region을 reserved로 두고 unmap한 뒤에야 물리 메모리를
  해제한다. 서버(우리의 DVM)가 free하거나 죽어도 core(우리의 RustOS)가 강제 unmap한다. 우리 설계(REVOKED -> TLB 동기 unmap ->
  장벽 -> 게시)가 같은 순서다. 반영한 규칙: unmap 후 **TLB 동기 완료 전에는 풀 페이지를 재사용하지 않는다**
  (홀드 drop이 post-unmap 콜백에서만 일어난다).
- **과금 시점**: Genode는 할당 전에 클라이언트가 기부한 quota를 점검한다. 초안은 mmap에서 과금했으나 대부분의 amdgpu BO는
  CPU mmap을 하지 않아 `GEM_CREATE` 반복으로 DVM 자원이 소진될 수 있었다. **`GEM_CREATE`에서 객체 수/바이트를 grant 한도로
  선과금**하고 `GEM_MMAP`은 가시 바이트를 별도로 과금한다. Job 단위 정산은 아직 없다(grant 한도만).
- **캐시 속성**: 속성은 BO 생성 플래그로 정해지고 mapper는 전달만 한다(minigbm/crosvm). A0v는 WB 하나만 허용하며 다른 값은
  거부한다(페이지당 메모리 타입 하나). USWC 요청 제거는 워커가 한다. A1 이후 WC 지원은 별도 설계가 필요하다.
- **VRAM/이동 BO**: APU의 VRAM 도메인은 풀 파일 페이지가 아니다. 풀 밖 페이지는 `BO_SHARE`에서 거부되므로 CPU mmap이 필요한
  BO는 GTT 도메인이어야 한다(워커가 강제). TTM 이동/evict와 pin의 상호작용은 A0p에서 실제 amdgpu로 확인한다.
- **ioctl 포워딩**: 포인터 인자를 DVM이 앱 주소로 해석하는 위험은 평탄화한 구조체만 보내고 `GEM_USERPTR`/CS를 거부하는 것으로
  막았다. CS는 후속 단계에서 인자별 깊은 복사를 설계해야 한다.
- **fd 격리**: 앱당 DVM render fd 1개(컨텍스트 1개)를 쓰고 컨텍스트 종료 시 DVM 측 close까지 보장한다(`CONTEXT_DESTROY`).
  amdgpu의 fd별 GPUVM 격리가 이 가정에 의존한다(UNVERIFIED).
- **ChromeOS 차이**: crosvm은 host-visible 영역의 안전을 구현에 맡기며 provider 사망 시 강제 회수를 하지 않는다(추론).
  우리는 강제 회수가 필요하다는 점이 다르다.
