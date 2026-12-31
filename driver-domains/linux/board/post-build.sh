#!/usr/bin/env bash
# SPDX-License-Identifier: MIT

set -euo pipefail

target_dir=${1:?usage: post-build.sh TARGET_DIR}
board_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
profile="$board_dir/amdgpu-firmware-1002-1900.txt"
firmware_dir="$target_dir/lib/firmware/amdgpu"
declare -A allowed=()

test -d "$firmware_dir" || {
    echo "rustos-linux-dvm: missing AMDGPU firmware directory" >&2
    exit 1
}

while IFS= read -r name; do
    case "$name" in
        ''|/*|*/*|.*) echo "rustos-linux-dvm: invalid AMDGPU firmware profile entry: $name" >&2; exit 1 ;;
    esac
    allowed["$name"]=1
done <"$profile"

while IFS= read -r -d '' path; do
    name=${path##*/}
    if test -d "$path"; then
        echo "rustos-linux-dvm: unexpected AMDGPU firmware subdirectory: $name" >&2
        exit 1
    fi
    if ! test -v 'allowed[$name]'; then
        rm -f -- "$path"
    fi
done < <(find "$firmware_dir" -mindepth 1 -maxdepth 1 -print0)

printf 'rustos-linux-dvm: pruned AMDGPU firmware to %s sealed file(s)\n' "${#allowed[@]}"

# Cloud Hypervisor boots the external bzImage directly via --kernel; keeping a
# second copy inside the initramfs wastes ~9 MiB of guest tmpfs RAM.
rm -f -- "$target_dir/boot/bzImage"

# Prune superseded historical iwlwifi API revisions so every supported Intel
# Wi-Fi 5/6/6E/7 family keeps its exact Linux 6.12 ucode + PNVM while keeping
# uncompressed rootfs well inside the 1024 MiB DVM initramfs tmpfs budget.
if test -d "$target_dir/lib/firmware/intel/iwlwifi"; then
    find "$target_dir/lib/firmware/intel/iwlwifi" -maxdepth 1 -type f \
        ! -name 'iwlwifi-9000-pu-b0-jf-b0-46.ucode' \
        ! -name 'iwlwifi-9260-th-b0-jf-b0-46.ucode' \
        ! -name 'iwlwifi-Qu*-77.ucode' \
        ! -name 'iwlwifi-so-a0-jf-b0-77.ucode' \
        ! -name 'iwlwifi-so-a0-gf-a0-89.ucode' \
        ! -name 'iwlwifi-ty-a0-gf-a0-89.ucode' \
        ! -name 'iwlwifi-gl-c0-fm-c0-98.ucode' \
        ! -name '*.pnvm' \
        -delete
    # Remove dangling top-level iwlwifi symlinks pointing to pruned revisions.
    find "$target_dir/lib/firmware" -maxdepth 1 -type l -name 'iwlwifi-*' ! -exec test -e {} \; -delete
fi

# Keep only the exact rtw89 firmware blobs requested by Linux 6.12.94 modules
# (rtw8852be, rtw8852ce, rtw8922ae).
if test -d "$target_dir/lib/firmware/rtw89"; then
    find "$target_dir/lib/firmware/rtw89" -maxdepth 1 -type f \
        ! -name 'rtw8852b_fw-1.bin' \
        ! -name 'rtw8852c_fw-1.bin' \
        ! -name 'rtw8922a_fw-1.bin' \
        -delete
fi
