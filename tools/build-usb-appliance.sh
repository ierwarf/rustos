#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Rootless builder for the standalone bootable RustOS GPT raw USB appliance image
# (`build/usb-appliance/rustos-usb.img`). Requires no sudo, no loop mounts, and
# no host Linux distribution on the USB stick.

set -euo pipefail

ROOT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
OUT_DIR=${USB_APPLIANCE_OUT:-"$ROOT_DIR/build/usb-appliance"}
IMG_PATH="$OUT_DIR/rustos-usb.img"
L0_KERNEL="$OUT_DIR/l0-bzImage"
L0_INITRAMFS="$OUT_DIR/l0-initramfs.cpio.zst"
WORK_DIR="$OUT_DIR/staging"

DVM_ARTIFACTS="$ROOT_DIR/driver-domains/linux/out/artifacts"
CH_DIR="$ROOT_DIR/build/artifacts/cloud-hypervisor/55.0"
CH_BIN="$CH_DIR/cloud-hypervisor"
CH_FW="$CH_DIR/CLOUDHV.fd"
BUSYBOX_BIN="$ROOT_DIR/driver-domains/linux/out/buildroot-output/target/bin/busybox"
MUSL_LOADER="$ROOT_DIR/driver-domains/linux/out/buildroot-output/target/lib/ld-musl-x86_64.so.1"
XTASK_BIN="$ROOT_DIR/target/release/xtask"
HOSTD_BIN="$ROOT_DIR/target/release/rustos-hostd"
RUSTOS_PROFILE=${RUSTOS_PROFILE:-default}
if [ "$RUSTOS_PROFILE" = "default" ]; then
    PROFILE_BUILD_DIR="$ROOT_DIR/build"
else
    PROFILE_BUILD_DIR="$ROOT_DIR/build/profiles/$RUSTOS_PROFILE"
fi
ESP_IMG="$PROFILE_BUILD_DIR/rustos-esp.img"
SYS_IMG="$PROFILE_BUILD_DIR/rustos-system.img"
DATA_IMG_DIR="$PROFILE_BUILD_DIR/data-image"
EPOCH_KEY="$ROOT_DIR/build/dev-storage-epoch-ed25519.key"
USB_OS_DISK=${USB_OS_DISK:-"$HOME/.local/share/rustos-disks/os.img"}
echo "build-usb-appliance: using RUSTOS_PROFILE=$RUSTOS_PROFILE ($PROFILE_BUILD_DIR)"

for req in \
    "$L0_KERNEL" \
    "$CH_BIN" \
    "$CH_FW" \
    "$BUSYBOX_BIN" \
    "$MUSL_LOADER" \
    "$XTASK_BIN" \
    "$HOSTD_BIN" \
    "$ESP_IMG" \
    "$SYS_IMG" \
    "$DATA_IMG_DIR" \
    "$EPOCH_KEY" \
    "$DVM_ARTIFACTS/rustos-linux-dvm-x86_64.bzImage" \
    "$DVM_ARTIFACTS/rustos-linux-dvm-x86_64.rootfs.cpio.zst" \
    "$DVM_ARTIFACTS/rustos-linux-dvm-x86_64.manifest"; do
    test -e "$req" || {
        echo "build-usb-appliance: missing required input: $req" >&2
        exit 1
    }
done

for tool in gcc grub-mkstandalone mke2fs zstd cpio ldd sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "build-usb-appliance: missing host tool: $tool" >&2
        exit 1
    }
done

rm -rf "$WORK_DIR"
mkdir -p \
    "$WORK_DIR/initramfs/bin" \
    "$WORK_DIR/initramfs/sbin" \
    "$WORK_DIR/initramfs/lib" \
    "$WORK_DIR/initramfs/lib64" \
    "$WORK_DIR/initramfs/usr/lib" \
    "$WORK_DIR/initramfs/usr/share/cloud-hypervisor" \
    "$WORK_DIR/initramfs/proc" \
    "$WORK_DIR/initramfs/sys" \
    "$WORK_DIR/initramfs/dev" \
    "$WORK_DIR/initramfs/run" \
    "$WORK_DIR/initramfs/tmp" \
    "$WORK_DIR/initramfs/mnt/l0" \
    "$WORK_DIR/initramfs/mnt/data" \
    "$WORK_DIR/esp/EFI/BOOT" \
    "$WORK_DIR/esp/boot" \
    "$WORK_DIR/l0-root/driver-domains/linux/out/artifacts" \
    "$WORK_DIR/l0-root/config" \
    "$WORK_DIR/l0-root/build" \
    "$WORK_DIR/data-root/logs"

echo "=== 1. Building minimal L0 initramfs ==="
cp -L "$BUSYBOX_BIN" "$WORK_DIR/initramfs/bin/busybox"
chmod 0755 "$WORK_DIR/initramfs/bin/busybox"
cp -L "$MUSL_LOADER" "$WORK_DIR/initramfs/lib/ld-musl-x86_64.so.1"
chmod 0755 "$WORK_DIR/initramfs/lib/ld-musl-x86_64.so.1"

while IFS= read -r applet; do
    case "$applet" in
        ''|init|linuxrc|busybox|zstd) continue ;;
    esac
    ln -sf busybox "$WORK_DIR/initramfs/bin/$applet"
done < <("$MUSL_LOADER" "$BUSYBOX_BIN" --list)

gcc -O2 -Wall -Wextra -Werror \
    "$ROOT_DIR/tools/usb-appliance/pci-prep.c" \
    -o "$WORK_DIR/initramfs/bin/pci-prep"
chmod 0755 "$WORK_DIR/initramfs/bin/pci-prep"

cp -L "$CH_BIN" "$WORK_DIR/initramfs/bin/cloud-hypervisor"
cp -L "$CH_FW" "$WORK_DIR/initramfs/usr/share/cloud-hypervisor/CLOUDHV.fd"
cp -L "$XTASK_BIN" "$WORK_DIR/initramfs/bin/xtask"
cp -L "$HOSTD_BIN" "$WORK_DIR/initramfs/bin/rustos-hostd"
cp -L "$(command -v zstd)" "$WORK_DIR/initramfs/bin/zstd"
chmod 0755 \
    "$WORK_DIR/initramfs/bin/cloud-hypervisor" \
    "$WORK_DIR/initramfs/bin/xtask" \
    "$WORK_DIR/initramfs/bin/rustos-hostd" \
    "$WORK_DIR/initramfs/bin/zstd"

collect_shared_libs() {
    local bin=$1
    ldd "$bin" 2>/dev/null | awk '
        /=> \// { print $3 }
        /^	\/lib/ { print $1 }
        /^	\/usr\/lib/ { print $1 }
    ' | sort -u | while IFS= read -r lib; do
        test -e "$lib" || continue
        local dest="$WORK_DIR/initramfs$lib"
        mkdir -p "$(dirname "$dest")"
        cp -L "$lib" "$dest"
        chmod 0755 "$dest"
    done
}

for bin in \
    "$WORK_DIR/initramfs/bin/pci-prep" \
    "$WORK_DIR/initramfs/bin/cloud-hypervisor" \
    "$WORK_DIR/initramfs/bin/xtask" \
    "$WORK_DIR/initramfs/bin/rustos-hostd" \
    "$WORK_DIR/initramfs/bin/zstd"; do
    collect_shared_libs "$bin"
done

# Ensure glibc dynamic linker is reachable at both /lib64 and /usr/lib.
if [ -f /lib64/ld-linux-x86-64.so.2 ]; then
    cp -L /lib64/ld-linux-x86-64.so.2 "$WORK_DIR/initramfs/lib64/ld-linux-x86-64.so.2"
    chmod 0755 "$WORK_DIR/initramfs/lib64/ld-linux-x86-64.so.2"
fi

cp "$ROOT_DIR/tools/usb-appliance/init" "$WORK_DIR/initramfs/init"
chmod 0755 "$WORK_DIR/initramfs/init"

(
    cd "$WORK_DIR/initramfs"
    find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --quiet \
        | zstd -f -T0 -9 -q -o "$L0_INITRAMFS"
)
ls -lh "$L0_INITRAMFS"

echo "=== 2. Building standalone UEFI GRUB2 bootloader ==="
grub-mkstandalone \
    --format=x86_64-efi \
    --output="$WORK_DIR/esp/EFI/BOOT/BOOTX64.EFI" \
    --locales="" \
    --fonts="" \
    --modules="part_gpt fat ext2 search search_fs_file linux all_video efi_gop serial terminal normal echo test" \
    "boot/grub/grub.cfg=$ROOT_DIR/tools/usb-appliance/grub.cfg"

cp -L "$L0_KERNEL" "$WORK_DIR/esp/boot/l0-bzImage"
cp -L "$L0_INITRAMFS" "$WORK_DIR/esp/boot/l0-initramfs.cpio.zst"

echo "=== 3. Staging RUSTOS_L0 ext4 payload partition ==="
mkdir -p \
    "$WORK_DIR/l0-root/driver-domains/linux/board/overlay/usr/share/rustos-dvm" \
    "$WORK_DIR/l0-root/formal"
cp -a "$DVM_ARTIFACTS/." "$WORK_DIR/l0-root/driver-domains/linux/out/artifacts/"
cp -L "$ROOT_DIR/driver-domains/linux/sources.lock" "$WORK_DIR/l0-root/driver-domains/linux/sources.lock"
cp -L "$ROOT_DIR/driver-domains/linux/board/overlay/usr/share/rustos-dvm/control-plane-v1.env" \
    "$WORK_DIR/l0-root/driver-domains/linux/board/overlay/usr/share/rustos-dvm/control-plane-v1.env"
cp -L "$ROOT_DIR"/formal/*.toml "$ROOT_DIR"/formal/*.tsv "$ROOT_DIR"/formal/*.txt "$WORK_DIR/l0-root/formal/" 2>/dev/null || true
cp -a "$ROOT_DIR/config/." "$WORK_DIR/l0-root/config/"
cp -L "$ESP_IMG" "$WORK_DIR/l0-root/build/rustos-esp.img"
cp -a "$DATA_IMG_DIR" "$WORK_DIR/l0-root/build/data-image"
cp -L "$EPOCH_KEY" "$WORK_DIR/l0-root/build/dev-storage-epoch-ed25519.key"
chmod 0600 "$WORK_DIR/l0-root/build/dev-storage-epoch-ed25519.key"

echo "Compressing rustos-system.img -> rustos-system.img.zst..."
zstd -f -T0 -6 -q -o "$WORK_DIR/l0-root/build/rustos-system.img.zst" "$SYS_IMG"
ls -lh "$WORK_DIR/l0-root/build/rustos-system.img.zst"

if [ "$USB_OS_DISK" != "none" ] && [ -r "$USB_OS_DISK" ]; then
    OS_BYTES=$(stat -c '%s' "$USB_OS_DISK")
    # Product OS disk: 1 MiB GPT + 4096 MiB P0 (system) + 4096 MiB P1 (C:) + 33 sectors backup GPT = 8591000064 bytes.
    if [ "$OS_BYTES" -eq 8591000064 ]; then
        echo "Streaming C: drive from $USB_OS_DISK (read-only, P0 zeroed) -> rustos-os-template.img.zst..."
        (
            dd if="$USB_OS_DISK" bs=1M count=1 status=none
            dd if=/dev/zero bs=1M count=4096 status=none
            dd if="$USB_OS_DISK" bs=1M skip=4097 status=none
        ) | zstd -f -T0 -3 -q -o "$WORK_DIR/l0-root/build/rustos-os-template.img.zst"
        ls -lh "$WORK_DIR/l0-root/build/rustos-os-template.img.zst"
    else
        echo "warning: skipping $USB_OS_DISK (unexpected size $OS_BYTES != 8591000064)" >&2
    fi
fi

L0_USED_MIB=$(du -sm "$WORK_DIR/l0-root" | awk '{print $1}')
L0_PART_MIB=$(( ((L0_USED_MIB + 192 + 63) / 64) * 64 ))
L0_EXT4="$WORK_DIR/rustos-l0.ext4"
truncate -s "${L0_PART_MIB}M" "$L0_EXT4"
mke2fs -q -t ext4 -E root_owner=0:0 -L RUSTOS_L0 -d "$WORK_DIR/l0-root" "$L0_EXT4"

echo "=== 4. Staging RUSTOS_DATA persistence partition ==="
cat >"$WORK_DIR/data-root/wifi.conf.example" <<'EOF'
# Rename this file to wifi.conf (in this RUSTOS_DATA partition root) to enable
# automatic Wi-Fi association (WPA/WPA2-PSK via wpa_supplicant + DHCP + NAT).
ctrl_interface=/run/wpa_supplicant
update_config=0
network={
    ssid="YOUR_WIFI_SSID"
    psk="YOUR_WIFI_PASSWORD"
}
EOF
cat >"$WORK_DIR/data-root/README.txt" <<'EOF'
RustOS Standalone Bare-Metal USB Appliance (RUSTOS_DATA)
- Boot logs are saved under /logs/
- Persistent writable OS disk (C:) is stored at /rustos-os.img when booted in default mode
- Optional Wi-Fi credentials: rename wifi.conf.example to wifi.conf
EOF

echo "=== 5. Assembling rootless GPT raw USB image ==="
"$XTASK_BIN" build-usb-gpt \
    --output "$IMG_PATH" \
    --esp-dir "$WORK_DIR/esp" \
    --esp-mib 512 \
    --l0-ext4 "$L0_EXT4" \
    --data-dir "$WORK_DIR/data-root" \
    --data-mib 512

sha256sum "$IMG_PATH" > "$IMG_PATH.sha256"
rm -rf "$WORK_DIR"
ls -lh "$IMG_PATH" "$IMG_PATH.sha256"
cat "$IMG_PATH.sha256"
