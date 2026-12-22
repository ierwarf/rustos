# Disk layout redesign: ESP disk + OS disk + per-partition drive letters

Status: implemented 2026-12-11 (owner contracts: `abi/vfs-storage.md` "Drive-letter namespace",
`execution-flow.md` "Disk Topology", `commands.md`). Deviations from the plan below: the RustOS VM
boots the read-only `build/rustos-system.img` artifact instead of opening the OS disk (Cloud
Hypervisor's advisory image lock rejects one file opened writable by the DVM and read-only by
the RustOS VM); a default run without `--os-disk` gets a per-run OS disk. Written by
the Chrome-speed session.

## Goal (user's words, condensed)

Drive letters follow partitions exactly like Windows; a partition without a
letter stays without one. Boot like a real PC: a small UEFI FAT32 disk (ESP,
never lettered) and the real OS on another disk. The disk that holds the OS is
`C:`. The user must not be able to change the system partition by accident.

## Decisions (all confirmed by the user)

1. **ESP disk** (new, no letter): GPT, one small FAT32 partition holding only
   `EFI/BOOT/BOOTX64.EFI`. Never mounted by vfsd, never given a letter.
2. **OS disk**: GPT with two partitions.
   - P0 **system partition**, FAT32, hidden (no letter), mounted read-only as
     POSIX `/`: `nucleus.elf`, `nucleus.elf.sig`, `system/boot/early-system.img`,
     `services/`, `apps/`, `etc/`, `lib64/` (everything in `build/image` except
     `EFI/`). xtask rewrites it every run (the system tree is refreshed per run;
     user data is never touched).
   - P1 **`C:`**, FAT32, the ordinary writable user volume (Users, Program Files,
     downloads, Windows profile). `/data` stays an alias of the whole of `C:`.
   Rejected: "system = C:, data = D:" because Windows programs and installers
   assume a large user-writable `C:` (`C:\Users`, `C:\Program Files`, the 200 MB
   free-space check KakaoTalk makes) and `drive_c` is the profile root.
3. **Letters** are assigned per partition and persisted by partition GUID
   (Windows MountedDevices style). A partition that fails to mount keeps its
   reserved letter unassigned (ENOENT, reported); it never shifts later letters.
   Persist where: a small file on `C:` (system partition is read-only, ESP is not
   in the block aperture), for example `/data/.rustos/drive-letters`.
   Identity key: GPT partition GUID; for a disk without GPT use the FAT volume
   serial. `C:` is not looked up in the map: it is the OS disk's second
   partition.
4. **xtask flags**: `--os-disk <path>` (the OS disk, owns `C:`) and `--disk
   <path>` repeated (further disks, in attach order, up to the existing limit).
   The ESP disk is created and attached by xtask automatically, always first.
   `--data-disk` and `--extra-disk` are removed (no compatibility layer).
5. **Existing images are discarded**: `~/.local/share/rustos-disks/c.img` and
   `d.img` are the old format; no migration code.
6. F5 (`.vscode/launch.json`) is updated to the new flags.

## Findings about the current code (verified by reading, 2026-12-11)

- Today `--data-disk` is one GPT disk: P0 = the whole boot image including
  `EFI/BOOT/BOOTX64.EFI` (read-only, mounted as `/`), P1 = data (4 GiB,
  `/data`, aliased as `/drives/c`). `--extra-disk` files are whole disks, each
  partition gets the next letter in disk order (`mount_extra_disk`,
  `extra_partition_letter`). P0 is rewritten from the fresh boot image every run
  and P1 is carried over byte for byte
  (`stage::write_gpt_boot_plus_data_image`, `tools/xtask/src/kvm/layout.rs`).
- The RustOS VM boots UEFI from `layout.runtime_disk` (a private per-run copy of
  `config.boot_disk_image`, `kvm/guest.rs`, `kvm/layout.rs:78`), while the Linux
  storage DVM gets a different file (`disk` = the data disk, or a private copy)
  plus the extra disks as virtio-blk, with the signed disk table in the block
  aperture (`append_dvm_writable_virtual_storage`, `create_writable_dvm_block_aperture`).
  Private contracts (registry overrides, early-system image read back for the
  aperture) are written into `runtime_disk`'s FAT (`kvm/layout.rs` ~l.798, 1071+).
- GRUB's embedded config already does `search --file --set=root /nucleus.elf`
  then `multiboot2 ($root)/nucleus.elf` + `module2 ($root)/system/boot/early-system.img`
  (`tools/xtask/src/build/mod.rs` ~l.550). It searches every disk, so the
  kernel and early-system image can live on another disk than BOOTX64.EFI with
  no GRUB change.
- The kernel has no native storage driver: early boot is the signed Multiboot2
  `early-system.img` module (formal model `formal/early-system-admission`).
  After boot the storage DVM admits the disk and `vfsd` mounts it
  (`services/vfsd/src/mount_table.rs`, `drive_letters.rs`).
- `storage_core::PartitionInfo` only has `start_lba` and `block_count`; GUIDs and
  type GUIDs are not parsed (`libs/storage-core/src/lib.rs`, `detect_gpt_partitions`).
- The user has staged, uncommitted drive-letter work (kernel
  `windows/drive_map.rs`, `nt_dispatch.rs`, `registry.rs`, ...). Read it before
  touching letters; do not revert it.

## Milestones

1. xtask: build the ESP disk and the OS disk (system partition without `EFI/`,
   plus `C:`), `--os-disk`/`--disk`, remove `--data-disk`/`--extra-disk`
   (cli.rs, kvm/smoke_args.rs, kvm/options.rs, kvm/layout.rs, kvm/help.rs, tests,
   chrome_probe.rs, docs/ai/commands.md, launch.json). Default runs without
   `--os-disk` use an ephemeral OS disk in the run directory so every boot has
   the same shape.
2. RustOS VM attaches ESP disk first and the OS disk second (read-only, GRUB
   only reads P0 which only xtask writes); the storage DVM gets the OS disk
   writable plus the extra disks. Move the private-contract writes to the OS
   disk's system partition. Check that two VMs opening one file is safe (P0 is
   never written at runtime; confirm no write-back through the DVM to P0).
3. storage-core: parse GPT partition GUID (and keep type GUID); vfsd: per
   partition letters keyed by GUID, persisted file, tests (new disk, moved disk,
   failed mount keeps its letter, map file missing/corrupt/read-only).
4. Verify: `cargo xtask check`, focused `cargo test -p xtask -p storage-core -p vfsd`,
   a 1-vCPU `kvm-smoke` boot, then a two-boot persistence check of a letter.
   Update `docs/ai/abi/vfs-storage.md`, `docs/execution-flow.md`, `docs/ai/commands.md`
   and the formal mapping if `early-system-admission` source paths change.

## Risks / things to watch

- FAT32 caps a file at 4 GiB (`C:` downloads such as large ISOs). Not part of this
  change; mention it in the docs.
- Two VMs with the OS disk file open (RustOS read-only, DVM writable): confirm no
  host page-cache or cache-mode surprise (`cache=` options in `dvm_storage_device_arg`).
- `needs_private_contracts` and the aperture's signed disk table assume one boot
  disk file; keep the signature coverage identical.
- Windows `drive_map.rs` probes `/drives/<x>` and always reports `C:`; keep it
  consistent with persisted letters.
- Chrome's examples omit `--user-data-dir` so its profile lives at
  `$XDG_CONFIG_HOME/google-chrome` (`/partitions/C/config/google-chrome` when
  `C:` is writable). FAT32 now supports persistent symlinks (`SYSTEM`-attributed
  `!<symlink>\0<target>` files in `libs/storage-fat`), so `SingletonLock`,
  `SingletonSocket` and `SingletonCookie` persist and are replaced cleanly
  across reboots (verified across two consecutive KVM boots on 2026-12-22).
  Even UID 0 expands data-drive symlinks; `lstat` and `readlink` leave the
  final link intact. A child mutation invalidates directory listings, not
  the FAT parent's zero-length, path-derived directory identity. Removing or
  renaming the directory itself still invalidates its whole cached subtree.
  A complete unfiltered listing of at most 4 KiB may retain its encoded
  getdents page inside the same LRU entry (256 slots). Only a rewind with
  enough destination space and no overlays, hidden drive or pending unlink
  may reuse it. Other cursors seek ordered backing positions, not indices;
  neither EOF nor packed bytes can outlive listing invalidation. A backing
  cookie at or beyond the live listing's final position proves EOF before
  scanning mounts: overlay cookies all precede the backing range.

## Real hardware: the host layer is separate (added after the user asked)

Everything above is the layout the **RustOS guest** sees. On a real PC the
current plan (memory `real-hardware-boot-plan`, 2026-10-27; its QEMU/OVMF wording is stale, xtask drives Cloud Hypervisor with `CLOUDHV.fd` today) is a Linux/KVM host
(L0, Cloud Hypervisor, not QEMU) that runs RustOS and the Linux storage/display/net DVMs as guests, so the
physical disk also needs a host layer that this redesign does not create:

- a physical ESP + host system partition (host kernel, initramfs, Cloud Hypervisor, `hostd`, the `CLOUDHV.fd` UEFI firmware),
- the signed DVM kernels/rootfs artifacts (today they are plain host files that
  xtask hands to Cloud Hypervisor),
- the RustOS ESP disk and OS disk as guest block devices: image files or raw
  partitions on the physical disk, attached to the RustOS VM / storage DVM exactly
  as xtask attaches them now.

Consequences for this change: keep the guest layout independent of how a disk is
backed (treat `--os-disk`/`--disk` as opaque block devices, no assumption that
they are regular files beyond what xtask already needs), and do not put host or
DVM artifacts into the guest ESP or the system partition. The host layer
(partition map, boot chain, update path) is a separate design the user has not
decided; do not start it here.
