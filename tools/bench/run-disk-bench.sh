#!/usr/bin/env bash
# Run from the repository root after cargo xtask build. Use a new output dir
# for each cohort; keep the seed image read-only after running `seed`.
set -euo pipefail
mode=${1:?usage: run-disk-bench.sh seed\|rustos\|linux DIR [SEED_IMAGE]}
out=${2:?missing output directory}
seed=${3:-}
if [[ $mode != seed ]]; then
    test -f "${seed:?missing seed image}"
fi
mkdir "$out"
out=$(realpath "$out")
disk="$out/disk.img"
if [[ $mode != seed ]]; then
    cp --reflink=auto --sparse=always "$seed" "$disk"
    chmod u+w "$disk"
fi
case "$mode" in
    seed|rustos)
        marker='diskbench: verified'
        if [[ $mode == seed ]]; then marker='diskbench: seeded'; fi
        # kvm-smoke owns the shared build/kvm layout. Run cohorts serially.
        touch "$out/start"
        status=0
        cargo xtask kvm-smoke --no-build --timeout 120 --rustos-vcpus 1 \
            --gui-dvm-surfaces --data-disk "$disk" --launch-desktop diskbench.desktop \
            --expect "$marker" >"$out/kvm.log" 2>&1 || status=$?
        test build/kvm/rustos-debugcon.log -nt "$out/start"
        cp build/kvm/{rustos-debugcon.log,linux-dvm-serial.log} "$out/"
        log="$out/rustos-debugcon.log"
        [[ $status == 0 ]] || { tail -n 12 "$out/kvm.log" >&2; exit "$status"; }
        if [[ $mode == seed ]]; then chmod a-w "$disk"; fi
        ;;
    linux)
        dvm=driver-domains/linux/out/artifacts/rustos-linux-dvm-x86_64
        mkdir "$out/initrd"
        cc -std=c11 -O2 -Wall -Wextra -Werror -static -DDISKBENCH_LINUX_INIT \
            apps/diskbench/diskbench.c -o "$out/initrd/init"
        (cd "$out/initrd" && printf 'init\n' | cpio --quiet -o -H newc | gzip -1) >"$out/initrd.gz"
        log="$out/linux-serial.log"
        timeout 120 "${KVM_QEMU_BIN:-qemu-system-x86_64}" -enable-kvm -cpu host \
            -machine q35,sata=off -smp 1 -m 512M -display none -serial stdio -monitor none -no-reboot \
            -kernel "$dvm.bzImage" -initrd "$out/initrd.gz" \
            -append 'console=ttyS0 quiet loglevel=3 panic=1' -nic none \
            -drive "file=$disk,format=raw,if=none,id=disk,cache=none,aio=threads" \
            -device virtio-blk-pci,drive=disk,logical_block_size=512,physical_block_size=512 \
            >"$log" 2>&1
        grep -qFx 'diskbench: linux exit=0' <(tr -d '\r' <"$log")
        marker='diskbench: verified'
        ;;
    *) echo "unknown mode: $mode" >&2; exit 2;;
esac
if grep -qF 'diskbench: FAIL' "$log"; then grep -F 'diskbench: FAIL' "$log" >&2; exit 1; fi
if [[ $mode != seed ]]; then
    # The consoles frame the same probe record differently. Strip only their
    # framing, then require one complete result, not a partially written line.
    sed -e 's/\r$//' -e 's/^user-debug payload=//' -e 's/\\n$//' "$log" >"$out/records.log"
    positive='[1-9][0-9]*'
    patterns=(
        "result bytes=16777216 chunk=131072 cold_ns=$positive warm_ns=$positive write_ns=$positive fsync_ns=$positive"
        "random-read ops=512 block=4096 io_ns=$positive p99_ns=$positive fsync_ns=0"
        "random-write ops=512 block=4096 io_ns=$positive p99_ns=$positive fsync_ns=$positive"
        "small-copy files=1024 bytes=1966080 io_ns=$positive"
    )
    for pattern in "${patterns[@]}"; do
        count=$(grep -Ec "^diskbench: $pattern\$" "$out/records.log" || true)
        if [[ $count != 1 ]]; then
            echo "expected one complete diskbench ${pattern%% *} result in $log" >&2
            exit 1
        fi
        grep -E "^diskbench: $pattern\$" "$out/records.log"
    done >"$out/sample.txt"
    grep -qx 'diskbench: mmap-coherent' "$out/records.log"
    rm -- "$out/records.log"
fi
grep -F -m1 "$marker" "$log"
# Only the seed is reused. Leave room for repeated cohorts without filling /home.
if [[ $mode != seed ]]; then rm -- "$disk"; fi
if [[ -f $out/sample.txt ]]; then grep . "$out/sample.txt"; fi
