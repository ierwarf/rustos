#!/usr/bin/env bash
# Build the pinned Cloud Hypervisor VMM + RustOS virtio-gpu/input/doorbell/pmem
# patches and host GTK3/EGL display viewer (`rustos-ch-display`).
set -euo pipefail

if [[ $# -gt 1 || ($# -eq 1 && $1 != --display-only) ]]; then
    printf 'Usage: %s [--display-only]\n' "$0" >&2
    exit 2
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
version=55.0
firmware_release=ch-97eeb7b09
source_sha=20cdf2d0cc5ff73d35ee978dab352563ccac78f83d14c686e204c07497771208
firmware_sha=dc2fc8f0e43b96712d9fccc52a3a590769606412b3e1bc911d217addd3bef624
patch_file="$root/tools/cloud-hypervisor/v55.0-rustos.patch"
display_src="$root/tools/rustos-ch-display.c"
out="$root/build/artifacts/cloud-hypervisor/$version"
source_tar="$out/cloud-hypervisor-v$version.tar.xz"
firmware="$out/CLOUDHV.fd"
target="$root/target/cloud-hypervisor-$version"
mkdir -p "$out"
# Serialize publication and scratch use; the lock covers the entire build,
# including the final atomic rename, and is released automatically on exit.
exec {build_lock}>"$out/.build.lock"
if ! flock -n "$build_lock"; then
    printf '%s\n' 'another Cloud Hypervisor build is already running' >&2
    exit 1
fi

fetch_verified() {
    local target=$1 sha=$2 url=$3 tmp
    if [[ -f "$target" ]] && printf '%s  %s\n' "$sha" "$target" | sha256sum -c --status; then
        return
    fi
    tmp=$(mktemp "$out/.download.XXXXXXXX")
    if ! curl --fail --location --silent --show-error --retry 2 --connect-timeout 15 --max-time 300 -o "$tmp" "$url" \
        || ! printf '%s  %s\n' "$sha" "$tmp" | sha256sum -c --status; then
        rm -f -- "$tmp"
        printf 'Cloud Hypervisor download or SHA-256 verification failed: %s\n' "$url" >&2
        return 1
    fi
    mv -f -- "$tmp" "$target"
}

build_display() {
    local output=$1 flags
    local display_cflags_libs=()
    flags=$(pkg-config --cflags --libs gtk+-3.0 epoxy egl glesv2)
    read -r -a display_cflags_libs <<< "$flags"
    "${CC:-gcc}" -O2 -Wall -Wextra -Werror -o "$output" "$display_src" \
        "${display_cflags_libs[@]}" -lm
    chmod 0755 "$output"
}

if [[ ${1:-} == --display-only ]]; then
    staging=$(mktemp -d "$out/.display.XXXXXXXX")
    trap 'rm -rf -- "$staging"' EXIT
    build_display "$staging/rustos-ch-display"
    mv -f -- "$staging/rustos-ch-display" "$out/rustos-ch-display"
    printf 'Display viewer: %s\n' "$out/rustos-ch-display"
    exit 0
fi

fetch_verified "$source_tar" "$source_sha" \
    "https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/v$version/cloud-hypervisor-v$version.tar.xz"
fetch_verified "$firmware" "$firmware_sha" \
    "https://github.com/cloud-hypervisor/edk2/releases/download/$firmware_release/CLOUDHV.fd"

# Build from a newly extracted tree each invocation: a locally edited source
# directory must never silently inherit the pinned archive's identity.
staging=$(mktemp -d "$out/.source.XXXXXXXX")
trap 'rm -rf -- "$staging"' EXIT
mkdir "$staging/src"
tar -xJf "$source_tar" -C "$staging/src" --strip-components=1
patch -d "$staging/src" -p1 --batch --forward < "$patch_file"
patch -d "$staging/src" -p1 --batch --forward < "$root/tools/cloud-hypervisor/debugcon-page.patch"
patch -d "$staging/src" -p1 --batch --forward < "$root/tools/cloud-hypervisor/iommufd-pmem-dma.patch"
patch -d "$staging/src" -p1 --batch --forward < "$root/tools/cloud-hypervisor/acpi-vfct-table.patch"
patch -d "$staging/src" -p1 --batch --forward < "$root/tools/cloud-hypervisor/memory-zone-addr.patch"
(
    cd "$staging/src"
    CARGO_TARGET_DIR="$target" cargo +1.96.0 build --locked --offline --release \
        -p cloud-hypervisor --features fw_cfg,ivshmem,gpu
)
install -m 0755 "$target/release/cloud-hypervisor" "$staging/cloud-hypervisor"

build_display "$staging/rustos-ch-display"

mv -f -- "$staging/cloud-hypervisor" "$out/cloud-hypervisor"
mv -f -- "$staging/rustos-ch-display" "$out/rustos-ch-display"
printf 'Cloud Hypervisor %s ready: %s\nDisplay viewer: %s\nFirmware: %s\n' \
    "$version" "$out/cloud-hypervisor" "$out/rustos-ch-display" "$firmware"
