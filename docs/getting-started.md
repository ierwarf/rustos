# Getting Started

[English](#english) | [한국어](#korean)

<a id="english"></a>

## English

### Build prerequisites

Ubuntu/Debian baseline:

```bash
sudo apt update
sudo apt install -y rustup gcc nasm mingw-w64 grub-efi-amd64-bin grub-common gnupg libelf-dev

rustup show
rustup component add llvm-tools-preview
```

Run the Rust commands from the checkout so `rust-toolchain.toml` selects the
pinned toolchain, components, and targets; no global default change is needed.
`libelf-dev` is required only when building the Linux DVM. RustOS uses the
repository-pinned firmware at `vendor/firmware/ovmf/OVMF.fd`; set `OVMF_PATH`
only for a deliberate replacement.

### Build and validate

```bash
cargo xtask check
cargo xtask build
cargo xtask selftest
cargo xtask fuzz-host --target all
```

`build` stages a signed system disk at `build/rustos-system.img` (kernel, services and
apps) and a small ESP disk at `build/rustos-esp.img` (only `EFI/BOOT/BOOTX64.EFI`). With no
`RUSTOS_GRUB_*` configuration, xtask creates a local development key under
`build/dev-grub-gpg`. Release keys stay outside the repository.

### KVM parallel boot smoke

Runtime smoke requires `qemu-system-x86_64`, read/write access to `/dev/kvm`
and `/dev/vhost-vsock`, and, for the ordinary virtual display, exactly one
accessible `/dev/dri/renderD*` node owned by the `amdgpu` driver (PCI vendor
`0x1002`). Intel/NVIDIA render nodes do not satisfy this admission contract.
`--dry-run` prepares inputs without these runtime device-admission checks.

```bash
cargo xtask build-dvm
cargo xtask kvm-smoke --expect 'runtimed: bootstrap ui done'
```

`build-dvm` produces a pinned Buildroot Linux driver-domain appliance and
`verify-dvm` checks its self-contained schema-9 artifact bundle, including the
co-located source lock and host-control contract. Stage a production bundle to
a fresh trusted path with `make -C driver-domains/linux stage-release
DEST=/trusted/new/path`; this does not rebuild the DVM.
`kvm-smoke` creates a private disk under `build/kvm/`, launches Linux DVM and
RustOS concurrently, requires the RustOS readiness marker plus the validated
host-to-DVM control probe, then stops only the QEMU children it created. It
preserves their debugcon, serial, and stderr captures for inspection.

The DVM advertises a hash-bound `agent-v1-control` handshake. The optional
`--exercise-input` self-test writes a bounded DVM uinput device, consumes it
through the ordinary evdev relay, and requires keyboard and pointer ingress
markers from `inputd`. It does not inject input through QMP or the DVM virtio
keyboard. Separate bounded DVM display, Ethernet, and read-only block relays
are exercised by explicit KVM options (see [xtask API](api/xtask.md)). This
virtual smoke is not proof of physical host-keyboard capture, hardware passthrough,
production driver lifecycle, or data durability. To exercise pipes and eventfd
inside the guest, run `cargo xtask kvm-smoke --timeout 75 --rustos-vcpus 1
--local-fd-probe --dvm-block-shmem`. See the
[dated validation record](validation/ring3-reliability-batch.md) for results and limits.

<a id="korean"></a>

## 한국어

### 빌드 준비

Ubuntu/Debian 기준:

```bash
sudo apt update
sudo apt install -y rustup gcc nasm mingw-w64 grub-efi-amd64-bin grub-common gnupg libelf-dev

rustup show
rustup component add llvm-tools-preview
```

Rust 명령은 checkout에서 실행하세요. `rust-toolchain.toml`이 고정된 toolchain,
component, target을 선택하므로 global default를 바꿀 필요가 없습니다.
`libelf-dev`는 Linux DVM 빌드에만 필요합니다. RustOS는
`vendor/firmware/ovmf/OVMF.fd`의 고정 firmware를 사용합니다. `OVMF_PATH`는
의도적으로 교체할 때만 지정하세요.

### 빌드와 검증

```bash
cargo xtask check
cargo xtask build
cargo xtask selftest
cargo xtask fuzz-host --target all
```

`build`는 서명된 system disk `build/rustos-system.img`(커널·서비스·앱)와 작은 ESP disk
`build/rustos-esp.img`(`EFI/BOOT/BOOTX64.EFI`만)를 만듭니다.
`RUSTOS_GRUB_*`가 없으면 xtask는 `build/dev-grub-gpg`에 개발용 키를 만듭니다.
release key는 repository 밖에 둡니다.

### KVM 병렬 부팅 smoke

실제 smoke에는 `qemu-system-x86_64`, read/write `/dev/kvm` 및
`/dev/vhost-vsock` 접근이 필요합니다. 기본 가상 display에는 `amdgpu` driver
소유(PCI vendor `0x1002`)의 접근 가능한 `/dev/dri/renderD*` node가 정확히
하나 있어야 합니다. Intel/NVIDIA node는 이 조건을 충족하지 않습니다.
`--dry-run`은 이 실행 시점 장치 admission 없이 입력만 준비합니다.

```bash
cargo xtask build-dvm
cargo xtask kvm-smoke --expect 'runtimed: bootstrap ui done'
```

`build-dvm`은 고정된 Buildroot Linux driver-domain appliance를 만들고,
`verify-dvm`은 같은 디렉터리에 함께 있는 source lock과 host-control contract를
포함한 자기완결 schema-9 artifact bundle을 검증합니다. 운영 bundle은
`make -C driver-domains/linux stage-release DEST=/trusted/new/path`로 새 신뢰
경로에 배치하며, 이 명령은 DVM을 다시 빌드하지 않습니다.
`kvm-smoke`는 `build/kvm/`에 private disk를 만들고 Linux DVM과 RustOS를 병렬로
부팅합니다. RustOS readiness marker와 검증된 host-to-DVM control probe를
요구하며 자신이 만든 QEMU child만 종료합니다. debugcon, serial, stderr capture는
분석용으로 유지합니다.

DVM은 해시로 검증되는 `agent-v1-control` handshake를 제공합니다. 선택적
`--exercise-input` self-test는 DVM uinput device에 제한된 입력을 쓰고 일반
evdev relay로 소비하며 `inputd`의 keyboard 및 pointer ingress marker를 요구합니다.
QMP나 DVM virtio keyboard로 입력을 주입하지 않습니다. 화면·Ethernet·읽기 전용
블록 relay는 별도 KVM 옵션으로 검증하며(참고: [xtask API](api/xtask.md)),
이 가상 smoke가 물리 host keyboard capture, 하드웨어 passthrough, 상용
드라이버 lifecycle 또는 데이터 내구성을 증명하지는 않습니다. 게스트의 파이프·eventfd는
`cargo xtask kvm-smoke --timeout 75 --rustos-vcpus 1 --local-fd-probe --dvm-block-shmem`으로
확인할 수 있습니다. 결과와 한계는 [검증 기록](validation/ring3-reliability-batch.md#korean)을
참고하세요.
