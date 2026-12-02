#!/usr/bin/env bash
# Explicit backend override for the virtual DVM only; RustOS and physical NICs
# keep their normal QEMU arguments. No TCP/UDP port forwarding is enabled.
set -euo pipefail
args=("$@")
for i in "${!args[@]}"; do
    (( i > 0 )) || continue
    [[ ${args[i-1]} == -netdev && ${args[i]} == user,id=dvm-net ]] || continue
    here=$(cd -- "$(dirname -- "$0")" && pwd -P)
    root=$(cd -- "$here/../.." && pwd -P)
    bin="$root/build/kvm-passt/passt"
    if [[ $bin == *,* || ! -f $bin || ! -x $bin ]]; then
        printf 'kvm-passt: expected executable absolute passt path without commas; run %s/build.sh first\n' "$here" >&2
        exit 1
    fi
    args[i]="passt,id=dvm-net,path=$bin,address=10.0.2.15,netmask=24,gateway=10.0.2.2,map-host-loopback=10.0.2.2,ipv6=off,tcp-ports=none,udp-ports=none,quiet=off"
    break
done
exec qemu-system-x86_64 "${args[@]}"
