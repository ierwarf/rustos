#!/usr/bin/env bash
# Reclaim regenerable build caches, and refuse to touch anything expensive.
#
# The distinction this script exists to hold is not "generated vs source" -
# almost everything large here is generated. It is "cheap to regenerate vs
# not". `driver-domains/linux/out/buildroot-output` is 26 GiB of generated
# files and deleting it costs a multi-hour DVM toolchain rebuild that also
# fails `verify-dvm` and every KVM run until it finishes. That tree is
# protected here by name, permanently, because a disk-pressure reflex is
# exactly when someone would remove it.
set -euo pipefail

repo_root="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
cd "$repo_root"

usage() {
    cat <<'EOF'
Usage: tools/reclaim-build-space.sh [--dry-run] [--aggressive]

  (default)      Formal-lane cargo target caches and captured perf data.
  --aggressive   Also the host cargo target directory. Costs a full host
                 rebuild; refuses to run while a cargo process is active.
  --dry-run      Report sizes and exit without deleting.

Never removed, at any level: driver-domains/linux/out* (Buildroot toolchain,
sysroot, download cache, or simulation build), build/image,
build/rustos-system.img, build/rustos-esp.img, or formal evidence summaries.

EOF
}

dry_run=0
aggressive=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) dry_run=1 ;;
        --aggressive) aggressive=1 ;;
        -h|--help) usage; exit 0 ;;
        *) printf 'unknown argument: %s\n' "$arg" >&2; usage >&2; exit 2 ;;
    esac
done

# Every entry is a cargo target directory or a capture file that the lane
# regenerates on its next run. Evidence summaries live beside them and are
# deliberately absent from this list.
cheap_targets=(
    "build/formal/sanitizers/target-address"
    "build/formal/sanitizers/target-address-buildstd-v1"
    "build/formal/sanitizers/target-thread"
    "build/formal/sanitizers/target-thread-buildstd-v1"
    "build/formal/abi-differential/wine-prefix"
    "build/formal/shuttle/target"
    "formal/loom-proof-kernel/target"
    "formal/shuttle-proof-kernel/target"
    "formal/fuzz/target"
    "build/perf"
    "target/miri"
    "target/kani"
)

size_of() {
    [[ -e "$1" ]] || { printf '0\n'; return; }
    du -sk "$1" 2>/dev/null | cut -f1
}

human() {
    numfmt --to=iec --suffix=B --from-unit=1024 "$1" 2>/dev/null || printf '%sK\n' "$1"
}

reclaimed_kb=0
remove() {
    local path="$1"
    [[ -e "$path" ]] || return 0
    # A symlink on an ancestor changes what rm would delete, even if the
    # last path component itself is a real directory.
    if [[ "$(realpath -e -- "$path")" != "$repo_root/$path" ]]; then
        printf 'refusing redirected cache path: %s\n' "$path" >&2
        return 0
    fi
    # A lane's target directory is only reclaimable while that lane is idle.
    if [[ "$path" == build/formal/* ]] \
        && pgrep -f 'formal/run-.*\.(py|sh)' >/dev/null 2>&1; then
        printf 'skipping active formal lane cache: %s\n' "$path" >&2
        return 0
    fi
    # VM scratch and copied bench images may still have live readers. Linux
    # truncates process names to 15 characters, including cloud-hypervisor.
    case "$path" in
        build/kvm/*|build/kv100.*|build/bench-core/*)
            if pgrep -x 'qemu-system.*|cloud-hyperviso|cloud-hypervisor' >/dev/null 2>&1; then
                if [[ "${kvm_skip_reported:-0}" -eq 0 ]]; then
                    printf 'skipping VM scratch while a VMM is running (first: %s)\n' "$path" >&2
                    kvm_skip_reported=1
                fi
                return 0
            fi
            ;;
    esac
    # Refuse anything under the protected tree even if a future edit adds it.
    case "$path" in
        driver-domains/linux/out*|build/image*|build/rustos-system.img|build/rustos-esp.img)
            printf 'refusing protected path: %s\n' "$path" >&2
            return 0
            ;;
    esac
    local kb
    kb="$(size_of "$path")"
    reclaimed_kb=$((reclaimed_kb + kb))
    if [[ "$dry_run" -eq 1 ]]; then
        printf '  would remove %-56s %s\n' "$path" "$(human "$kb")"
    else
        rm -rf -- "$path"
        printf '  removed      %-56s %s\n' "$path" "$(human "$kb")"
    fi
}

printf 'reclaimable formal-lane caches:\n'
for path in "${cheap_targets[@]}"; do
    remove "$path"
done
# Reclaim all implementation-mutation worker target shards (target and target-*).
while IFS= read -r -d '' shard_target; do
    remove "${shard_target#./}"
done < <(find ./build/formal/implementation-mutations -maxdepth 1 -type d \( -name 'target' -o -name 'target-*' \) -print0 2>/dev/null)
# Orphaned comparison temp trees and stale KVM diagnostics / bench copies.
while IFS= read -r -d '' scratch_path; do
    remove "${scratch_path#./}"
done < <(find ./build -maxdepth 1 -name 'kv100.*' -print0 2>/dev/null)
for path in \
    "build/kvm/dvm-display.pmem" \
    "build/kvm/dvm-display.ivshmem" \
    "build/kvm/rustos-qemu-int.log" \
    "build/kvm/rustos-guest.perf.data"
do
    remove "$path"
done
while IFS= read -r -d '' kvm_scratch; do
    remove "${kvm_scratch#./}"
done < <(find ./build/kvm -maxdepth 1 \( -name 'failure-snapshot-*.log' -o -name 'perf-*.data' -o -name 'physical-amdgpu-*' -o -name 'physical-gpu-launch-*' \) -print0 2>/dev/null)
# Captured profiles are re-recorded by the run that wants them.
while IFS= read -r -d '' capture; do
    remove "${capture#./}"
done < <(find ./build -maxdepth 1 -name 'perf*.data' -print0 2>/dev/null)

# Prune aged incremental compiler sessions (>1 day old) and old bench-core copies
# without disturbing compiled dependency `.rlib`s or an active build.
if ! pgrep -x cargo >/dev/null 2>&1 && ! pgrep -x rustc >/dev/null 2>&1; then
    while IFS= read -r -d '' stale_inc; do
        remove "${stale_inc#./}"
    done < <(find ./target -maxdepth 4 -path '*/debug/incremental/*' -mindepth 4 -mtime +0 -print0 2>/dev/null)
fi
while IFS= read -r -d '' old_bench; do
    remove "${old_bench#./}"
done < <(find ./build/bench-core -maxdepth 1 -mindepth 1 -mtime +0 -print0 2>/dev/null)

if [[ "$aggressive" -eq 1 ]]; then
    if pgrep -x cargo >/dev/null 2>&1 || pgrep -x rustc >/dev/null 2>&1; then
        printf 'refusing --aggressive: a cargo or rustc process is running\n' >&2
        exit 1
    fi
    printf 'host cargo target directory:\n'
    remove "target/debug"
    remove "target/x86_64-unknown-linux-gnu"
fi

printf 'reclaimed %s\n' "$(human "$reclaimed_kb")"
df -h . | tail -1
