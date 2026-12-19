#!/usr/bin/env bash
# Build only a private C: overlay; no repo writes, image rebuild, or VM launch.
set -euo pipefail
umask 077
exe="$(realpath -e "${1:?PE path required}")"
out="$(realpath -m "${2:?new result directory required}")"
base="$(realpath -e "${3:?signed candidate data-image directory required}")"
wayclick=apps/wayclick/wayclick.elf
test -f "$base/$wayclick"
mkdir -- "$out"
mkdir -- "$out/data"
cp -a -- "$base/." "$out/data/"
cmp "$base/$wayclick" "$out/data/$wayclick"
sha256sum "$out/data/$wayclick" | cut -d ' ' -f1 > "$out/wayclick.sha256"
app="$out/data/apps/winmsg-probe"
test ! -e "$app"
mkdir -p -- "$app" "$out/runtime/kvm"
install -m 600 -- "$exe" "$app/winmsg-probe.exe"
sha256sum "$app/winmsg-probe.exe" | cut -d ' ' -f1 > "$out/pe.sha256"
{
    printf '%s\t' 'desktop_id=winmsg-probe.desktop' 'package_id=winmsg-probe' 'startup=none' \
        'display_name=Win32 message handoff probe' 'exec=/partitions/C/apps/winmsg-probe/winmsg-probe.exe' \
        'weight=100' 'logical_admin=0' 'console_hosted=0' 'terminal=0' 'args=' 'env=' 'deps=' \
        'autostart_enabled=0' 'hidden=0' 'no_display=0' 'request_processes=0' 'request_threads=0'
    printf '%s\n' 'request_memory_pages=0'
} > "$app/app.tsv"
