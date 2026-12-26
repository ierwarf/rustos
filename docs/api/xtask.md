# xtask API

[English](#english) | [한국어](#korean)

<a id="english"></a>

## English

`cargo xtask` builds RustOS and runs KVM verification. The command surface
is defined in `tools/xtask/src/cli.rs`.

| Command | Purpose |
| --- | --- |
| `cargo xtask check` | Validate layering, manifests, targets, and workspace contracts. |
| `cargo xtask timeouts` | Inventory timeouts and polling in Ring 3 services; fail on an untagged site missing from `docs/ai/performance/timeout-baseline.tsv`. `--write` regenerates the baseline and inventory. |
| `cargo xtask abi-branches` | Check the ratchet on `UserAbi::Linux`/`UserAbi::Windows` branches in kernel and Ring 3 code; fail on a site that neither carries `// abi(<dispatch|identity|guard|policy>): <reason>` nor appears in `docs/ai/abi-branch-baseline.tsv`. `--write` regenerates the baseline. Part of `cargo xtask check`. |
| `cargo xtask build` | Build and stage the signed RustOS boot disk. |
| `cargo xtask build-kernel` | Build the nucleus only. |
| `cargo xtask build-user` | Build every current Rust ELF, C ABI app, Windows PE, and Windows DLL userspace artifact. |
| `cargo xtask stage` | Stage already-built artifacts into the boot image. |

When no staged input changed, `stage` returns on a metadata fingerprint (~0.2 s). Otherwise it restages the
image tree and rewrites `build/rustos-system.img` (system tree without `EFI/`) and `build/rustos-esp.img` in one pass: `fatfs` only formats the volume, and
`stage/fat_image.rs` lays out directories, both FATs and `FSInfo` from memory and copies each file's bytes
straight into its contiguous clusters (`copy_file_range`). The result is then mounted with `fatfs` and every
file's extents are compared with its source. A restage prints per-phase `stage: timing ...` lines; the boot
disk step is about 2 s for a 1 GiB image.

| `cargo xtask build-dvm` | Build and hash-verify the pinned Buildroot Linux DVM. |
| `cargo xtask verify-dvm` | Verify the pinned DVM artifact bundle and host-control contract hashes. |
| `cargo xtask kvm-smoke` | Concurrently boot the Linux DVM and RustOS through QEMU/KVM. |
| `cargo xtask selftest` / `fuzz-host` | Run host contract tests and deterministic parser fuzzing, including hostd launch plans. |
| `cargo xtask clean` | Reclaim build artifacts. `--stale <DAYS>` drops only aged compilation residue, `--scratch` drops the formal lanes' regenerable trees, `--dry-run` reports without deleting. Bare `clean` is the full wipe. |

`build-dvm` is a full Buildroot appliance build, not the default validation for
small RustOS changes. Reuse an already verified appliance. Before integration,
run `make -C driver-domains/linux build-plan`; it reports full-output or the
kernel/module, relay, and rootfs lanes without performing the build. When only
a DVM relay changed, run the matching cache-preserving target and re-verify:

```bash
make -C driver-domains/linux rebuild-agent   # control/input agent only
make -C driver-domains/linux rebuild-display # display relay only
make -C driver-domains/linux rebuild-net     # network relay only
cargo xtask verify-dvm
```

If `build-dvm` is interrupted or fails during compilation, rerun the same
command after correcting the error. Do not use `clean` or `distclean` unless
`build-plan` requires a full-output transition or the cache is proven corrupt.
After a completed build, `ccache-stats` reports cache use and `profile-build`
attributes elapsed time by package; neither is runtime evidence.

`kvm-smoke` defaults to a 120-second boot, readiness, and active proof budget.
Use `--timeout <seconds>` to select a value from 1 to 180; `--smp-iteration`
requires at most 30 seconds:

```bash
cargo xtask build
cargo xtask verify-dvm
cargo xtask kvm-smoke --expect 'runtimed: bootstrap ui done'
```

`cargo xtask kvm-smoke --help` is the authoritative option list. Beyond the
proof-selection flags above it carries opt-in lanes: `--exercise-input`,
`--exercise-network`, `--exercise-google-ping`, `--oom-hog*`,
`--job-policy-probe`, `--proc-stress`, `--local-fd-probe`, `--chrome-compat-probe`, `--release-stage-probe`,
`--ipcbench-probe <name>` (restrict the `ipcbench` harness to one probe),
`--expect-dvm <marker>` (extra Linux-DVM serial marker), `--min-ui-fps`,
`--recovery-probe`, `--smp-iteration`, `--storage-dvm-only` and `--repeat <n>`
(1..=64 boots reporting a pass rate). Probe lanes need the matching
`RUSTOS_*` build switches named in the help text and are off by default.
Option values cannot start with `--`; prefix such paths with `./`.

Runtime device requirements are listed in
[getting started](../getting-started.md#kvm-parallel-boot-smoke): QEMU,
read/write KVM/vhost-vsock, and the virtual display's exact AMDGPU render-node
admission. `--dry-run` does not launch guests or require runtime devices.
The runner writes runtime inputs and captures to `build/kvm/`:

- the ESP disk (`build/rustos-esp.img`) and the system disk (`build/rustos-system.img`), both attached read-only to the RustOS guest, plus a per-run or `--os-disk` OS disk (system partition rewritten from the system disk, `C:` preserved) for the storage DVM;
- RustOS debugcon and serial captures;
- Linux DVM serial and per-guest QEMU stderr captures.

The RustOS guest uses the repository-pinned OVMF through an explicit QEMU
firmware path. Its single bootstrap disk is the staged raw FAT image on an
emulated IDE controller.

`kvm-smoke` starts both guests and requires the selected RustOS milestones plus
the hash-bound `agent-v1-control` handshake. Optional exercise flags prove the
authenticated DVM input relay and bidirectional display/network shared-memory
rings; startup alone is not success.

`--gui-dvm-surfaces` now means the V3 control/pixel backing plus the private
three-slot GPU atlas transport over direct zero-copy DMA-BUF
(`DISPLAY_RELAY_SCHEMA=3`, `source-path=dmabuf zero-copy=1 staged-damage-copy=0`)
for both `virtio_gpu` (`virtual-direct` via `VIRTIO_GPU_F_RESOURCE_BLOB` +
`/dev/udmabuf` + `virgl_renderer_resource_import_blob`) and `amdgpu`
(`physical-direct`). The former `staged-copy` / `DISPLAY_RELAY_SCHEMA=2`
fallback has been removed, and virtual runs still cannot claim physical
hardware scanout certification. No retired CPU-frame or zero-atlas relay is
accepted as a fallback.

The explicitly non-commercial `--physical-gpu <BDF> --gpu-firmware <TABLE>`
variant replaces the virtual GPU with one already-bound VFIO function selected
through the sealed profile registry and disables QEMU networking. The current
registered profile is AMD `1002:1900`. Only the profile-neutral option names
above are supported. The runner never changes a driver binding or resets the
device. Readiness still requires a completed real `uiserver` scene submission,
DVM GPU rendering, DMA-BUF acquire, and physical atomic KMS page-flip; DRM
initialization or a test pattern is insufficient. QEMU 11.0 or newer, direct
IOMMUFD/VFIO access, and at least 4 GiB inherited memlock are required. Because
the resetless lane can leave the GPU dirty, it permits one launch per cold host
boot and is not commercial lifecycle, reset, revoke, recovery, or quantitative
performance evidence.

`--physical-usb <BDF>` is a non-commercial lab option with no sealed device
profile. It attaches one xHCI controller (PCI class `0x0c0330`) that is already
bound to `vfio-pci` and is the sole member of its IOMMU group to the DVM through
IOMMUFD, and it omits the virtual DVM keyboard and pointer so the DVM agent
relays a physical USB keyboard and pointer by evdev capability. It cannot be
combined with `--exercise-input`, `--min-ui-fps`, or `--storage-dvm-only`. The
runner never changes a driver binding or resets the controller; direct IOMMUFD
and VFIO device access and a large inherited memlock are required. It is not
commercial lifecycle, revoke, or recovery evidence.

`--min-ui-fps <fps>` patches only the private KVM disk to enable uiserver and
WayClick profiles. It requires consecutive render/input windows, balanced
WayClick commit/frame-callback/buffer-release progress whose exact aggregate
rate reaches the target, every constituent window reaches at least 80% of the
target, and no callback gap exceeds 50 ms. It also requires the requested DVM
relay windows when GUI-DVM surfaces are enabled.
It does not lower or infer one result from another. A timeout reports the
observed WayClick window count, commit/callback rate range, largest callback
gap, and largest redraw time directly in the error so diagnosis does not
require dumping the whole debug log. The observation includes non-one-second
startup windows; use their elapsed time to distinguish provider admission delay
from steady-state throughput rather than silently discarding either.
When the private GPU proof is enabled, readiness also requires the exact
priority-8 scheduler admission, 50/100 ms continuous-CPU limits, hard-limit
termination action, and observed restoration to normal policy. Missing or
forged scheduler fields fail the gate.

<a id="korean"></a>

## 한국어

`cargo xtask`는 RustOS를 빌드하고 KVM 검증을 실행합니다. command
surface는 `tools/xtask/src/cli.rs`에 있습니다.

| Command | 용도 |
| --- | --- |
| `cargo xtask check` | layering, manifest, target, workspace contract를 검증합니다. |
| `cargo xtask timeouts` | Ring 3 서비스의 timeout과 polling을 집계하고, `docs/ai/performance/timeout-baseline.tsv`에 없는 태그 없는 지점이 있으면 실패합니다. `--write`는 baseline과 inventory를 다시 생성합니다. |
| `cargo xtask abi-branches` | 커널과 Ring 3 코드에서 `UserAbi::Linux`/`UserAbi::Windows`로 분기하는 지점을 점검합니다. `// abi(<dispatch|identity|guard|policy>): <이유>` 태그가 없고 `docs/ai/abi-branch-baseline.tsv`에도 없으면 실패하며, `--write`는 baseline을 다시 생성합니다. `cargo xtask check`에 포함됩니다. |
| `cargo xtask build` | 서명된 RustOS boot disk를 빌드·stage합니다. |
| `cargo xtask build-kernel` | nucleus만 빌드합니다. |
| `cargo xtask build-user` | 현재 Rust ELF, C ABI app, Windows PE/DLL userspace artifact를 모두 빌드합니다. |
| `cargo xtask stage` | 기존 artifact를 boot image에 stage합니다. |

입력이 바뀌지 않았으면 `stage`는 메타데이터 fingerprint만 확인하고 끝납니다(~0.2초). 바뀌었으면 image tree를
다시 만들고 `build/rustos-system.img`(`EFI/` 없는 system tree)와 `build/rustos-esp.img`를 한 번에 씁니다. `fatfs`는 볼륨 포맷만 하고, `stage/fat_image.rs`가
디렉터리·두 FAT·`FSInfo`를 메모리에서 배치한 뒤 각 파일 바이트를 연속 클러스터에 `copy_file_range`로 직접
복사합니다. 결과는 `fatfs`로 다시 마운트해 모든 파일의 extent를 원본과 비교합니다. 재stage는 phase별
`stage: timing ...`을 출력하며, 1 GiB image의 boot disk 단계는 약 2초입니다.

| `cargo xtask build-dvm` | 고정된 Buildroot Linux DVM을 빌드하고 hash를 검증합니다. |
| `cargo xtask verify-dvm` | DVM artifact와 host-control contract hash를 검증합니다. |
| `cargo xtask kvm-smoke` | QEMU/KVM에서 Linux DVM과 RustOS를 병렬 부팅합니다. |
| `cargo xtask clean` | build artifact를 회수합니다. `--stale <DAYS>`는 오래된 컴파일 잔여물만, `--scratch`는 formal lane의 재생성 가능한 tree만 지우고 `--dry-run`은 삭제 없이 보고합니다. 인자 없는 `clean`은 전체 삭제입니다. |
| `cargo xtask selftest` / `fuzz-host` | host contract test와 hostd launch plan을 포함한 deterministic parser fuzz를 실행합니다. |

`build-dvm`은 Buildroot appliance 전체 빌드이므로 작은 RustOS 수정의 기본
검증 명령이 아닙니다. 검증된 appliance를 재사용하고, 통합 전에
`make -C driver-domains/linux build-plan`으로 전체 빌드 또는 kernel/module,
relay, rootfs 갱신 범위를 읽기 전용으로 확인합니다. DVM relay 자체가 바뀐
경우에만 `make -C driver-domains/linux rebuild-agent`,
`rebuild-display`, `rebuild-net` 중 해당 target을 실행한 뒤
`cargo xtask verify-dvm`으로 확인합니다.

`build-dvm`이 중단되거나 컴파일에 실패하면 원인을 고친 뒤 같은 명령을
재실행해 기존 output에서 이어갑니다. `build-plan`이 전체 전환을 요구하거나
cache 손상이 입증되지 않았다면 `clean`/`distclean`을 사용하지 않습니다.
성공 후 `ccache-stats`와 `profile-build`로 cache와 package별 시간을 확인할 수
있지만, 이 결과는 runtime 증거가 아닙니다.

`kvm-smoke`의 기본 부팅, readiness 및 active proof 시간 제한은 120초입니다.
`--timeout <seconds>`로 1~180초를 선택할 수 있으며, `--smp-iteration`은
최대 30초로 제한됩니다.

```bash
cargo xtask build
cargo xtask verify-dvm
cargo xtask kvm-smoke --expect 'runtimed: bootstrap ui done'
```

`cargo xtask kvm-smoke --help`가 옵션의 기준 목록입니다. 위의 proof 선택 flag 외에
선택적 lane으로 `--exercise-input`, `--exercise-network`,
`--exercise-google-ping`, `--oom-hog*`, `--job-policy-probe`, `--proc-stress`, `--local-fd-probe`, `--chrome-compat-probe`,
`--release-stage-probe`, `--ipcbench-probe <name>`(`ipcbench` harness를 한 probe로
제한), `--expect-dvm <marker>`(추가 Linux-DVM serial marker), `--min-ui-fps`,
`--recovery-probe`, `--smp-iteration`, `--storage-dvm-only`,
`--repeat <n>`(1~64회 부팅 후 통과율 보고)이 있습니다. probe lane은 help에 적힌
`RUSTOS_*` build 스위치가 필요하며 기본값은 꺼짐입니다. 옵션 값은 `--`로 시작할 수
없으므로 그런 경로는 `./`를 앞에 붙입니다.

실행 장치 조건은 [시작 안내](../getting-started.md#kvm-병렬-부팅-smoke)를 따릅니다:
QEMU, read/write KVM/vhost-vsock, 가상 display용 정확한 AMDGPU render-node
admission이 필요합니다. `--dry-run`은 guest를 실행하지 않고 실행 장치도 요구하지 않습니다. 생성 입력과 log는
`build/kvm/`에 기록됩니다. RustOS guest는 `build/rustos-esp.img`와 `build/rustos-system.img`를 읽기 전용으로 붙이고,
storage DVM은 OS disk(`--os-disk` 또는 run별 private image)를 사용하며, 저장소에 고정된 OVMF를 QEMU에 명시 경로로
연결합니다. bootstrap disk는 staged raw FAT image를 emulated IDE controller에
연결합니다.

`kvm-smoke`는 Linux DVM과 RustOS를 병렬 부팅하고 선택된 RustOS milestone과
hash-bound `agent-v1-control` handshake를 요구합니다. exercise option은 인증된
DVM input relay와 양방향 display/network shared-memory ring을 검증하며, 단순히
guest가 시작된 것만으로는 통과하지 않습니다.

`--gui-dvm-surfaces`는 V3 control/pixel backing과 private 3-slot GPU atlas
transport를 뜻하며, `virtio_gpu`(`virtual-direct`: `VIRTIO_GPU_F_RESOURCE_BLOB` +
`/dev/udmabuf` + `virgl_renderer_resource_import_blob`)와 `amdgpu`(`physical-direct`)
모두 `DISPLAY_RELAY_SCHEMA=3`, `source-path=dmabuf zero-copy=1 staged-damage-copy=0`
제로카피 경로만 사용합니다. 기존 `staged-copy` / `DISPLAY_RELAY_SCHEMA=2`
fallback은 제거되었으며, 가상 실행 결과는 물리 하드웨어 scanout 인증으로
간주하지 않습니다. 폐기한 CPU-frame/zero-atlas relay를 fallback으로 허용하지
않습니다.

명시적인 비상용 진단 옵션인 `--physical-gpu <BDF> --gpu-firmware <TABLE>`은
가상 GPU 대신 sealed profile registry가 선택한 이미 `vfio-pci`에 바인딩된 장치를
연결하고 QEMU 네트워크를 끕니다. 현재 등록된 profile은 AMD `1002:1900`이며
위의 profile-neutral 옵션만 지원합니다. 실행기는 드라이버 바인딩과
reset을 변경하지 않습니다. 통과하려면 실제 `uiserver` 장면 제출 완료, DVM GPU
렌더링, DMA-BUF acquire, 물리 atomic KMS page-flip이 모두 관측되어야 하며 DRM
초기화나 테스트 패턴만으로는 통과하지 않습니다. QEMU 11.0 이상, 직접 읽기/쓰기가
가능한 IOMMUFD/VFIO, 상속된 4 GiB 이상의 memlock이 필요합니다. resetless 경로는
GPU를 dirty 상태로 남길 수 있어 cold host boot마다 한 번만 실행하며, 상용
수명주기, reset, revoke, 복구 또는 정량 성능 증거가 아닙니다.

`--physical-usb <BDF>`는 sealed device profile이 없는 비상용 lab 옵션입니다.
이미 `vfio-pci`에 바인딩되어 있고 IOMMU group의 유일한 멤버인 xHCI 컨트롤러(PCI
class `0x0c0330`) 하나를 IOMMUFD로 DVM에 붙이고, 가상 DVM 키보드와 포인터를 빼서
DVM agent가 evdev capability로 물리 USB 키보드와 포인터를 relay하게 합니다.
`--exercise-input`, `--min-ui-fps`, `--storage-dvm-only`와 함께 쓸 수 없습니다.
실행기는 드라이버 바인딩과 reset을 변경하지 않으며, 직접 읽기/쓰기가 가능한
IOMMUFD/VFIO 장치 접근과 큰 상속 memlock이 필요합니다. 상용 수명주기, revoke,
복구 증거가 아닙니다.

`--min-ui-fps <fps>`는 private KVM disk에서만 uiserver와 WayClick profile을
활성화합니다. 연속 render/input window, 전체 구간의 정확한 commit/callback
rate가 목표 이상이고 각 window도 목표의 80% 이상이며 callback gap이 50 ms
이하이고 commit/frame-callback/buffer-release가 균형을 이룬 WayClick 증거,
GUI-DVM surface를 사용할 때 요청된 DVM relay window를 각각 요구합니다. 한 경로의 수치로
다른 경로의 실패를 대신 통과시키지 않습니다. timeout 오류에는 관측된
WayClick window 수, commit/callback rate 범위, 최대 callback gap과 최대
redraw 시간이 함께 표시됩니다. 이 관측에는 1초가 아닌 startup window도
포함되므로 elapsed time으로 provider admission 지연과 steady-state 성능을
구분하며, 어느 쪽도 숨기지 않습니다.
private GPU proof가 켜진 경우 priority 8 admission, 50/100 ms 연속 CPU 제한,
hard-limit 프로세스 종료 동작, normal policy 복귀 확인도 정확히 일치해야
readiness가 통과합니다. scheduler 필드가 없거나 위조되면 실패합니다.
