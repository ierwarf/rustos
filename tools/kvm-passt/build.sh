#!/usr/bin/env bash
# Build the opt-in KVM backend locally. Do not modify the upstream checkout.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
root=$(cd -- "$here/../.." && pwd -P)
source=${1:?usage: tools/kvm-passt/build.sh PASST_SOURCE_CHECKOUT}
revision=cba357068dc586e7540971eb40bb56c5e62c4de1
if [[ $(git -C "$source" rev-parse HEAD) != "$revision" ]]; then
    printf 'kvm-passt: check out upstream passt %s before building\n' "$revision" >&2
    exit 1
fi
out="$root/build/kvm-passt"
mkdir -p -- "$out"
work=$(mktemp -d "$out/.build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
git -C "$source" archive --format=tar "$revision" | tar -xf - -C "$work"
patch --batch --fuzz=0 -d "$work" -p1 < "$here/send-queue-credit.patch"
make -C "$work" VERSION=2026_10_02.cba3570.rustos-credit passt
install -m 0755 "$work/passt" "$work/backend"
mv -fT -- "$work/backend" "$out/passt"
printf '%s\n' "$out/passt"
