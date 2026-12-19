#!/usr/bin/env bash
# One host Wine run. Caller serializes this with all VM/benchmark activity.
set -euo pipefail
umask 077
exe="$(realpath -e "${1:?PE path required}")"
out="$(realpath -m "${2:?new result directory required}")"
cpus="${3:?CPU list required}"
[[ "$cpus" =~ ^[0-9,-]+$ ]]
if ps -e -o comm= | grep -E '^(cloud-hypervisor?|qemu-system[a-zA-Z0-9._-]*)$'; then
    echo 'VM process present; refusing host Wine sample' >&2
    exit 2
fi
mkdir -- "$out"
mkdir -- "$out/wine-prefix" "$out/home" "$out/cache" "$out/config" "$out/share" "$out/xdg-runtime"
export WINEPREFIX="$out/wine-prefix" HOME="$out/home" XDG_CACHE_HOME="$out/cache"
export XDG_CONFIG_HOME="$out/config" XDG_DATA_HOME="$out/share" XDG_RUNTIME_DIR="$out/xdg-runtime" WINEDEBUG=-all
export WINEDLLOVERRIDES='winemenubuilder.exe=d;mscoree,mshtml=d'
# No real window is needed; do not register or display anything in the
# user's session. Restrict server affinity as well as the benchmark client.
unset DISPLAY WAYLAND_DISPLAY WINELOADER WINESERVER WINEARCH
cleanup() {
    [[ -d "$WINEPREFIX" && -O "$WINEPREFIX" && "$WINEPREFIX" == "$out/wine-prefix" ]] || return 0
    timeout 10 taskset -c "$cpus" wineserver -k >/dev/null 2>&1 || true
}
trap cleanup EXIT
sha256sum "$exe" | cut -d ' ' -f1 > "$out/pe.sha256"
{ uname -sr; wine --version; printf 'affinity=%s\n' "$cpus"; } > "$out/environment.txt"
boot_rc=0
timeout 90 taskset -c "$cpus" wine wineboot -u > "$out/prefix.log" 2>&1 || boot_rc=$?
printf '%s\n' "$boot_rc" > "$out/prefix.exit"
if ((boot_rc != 0)); then
    printf 'isolated wineboot exited %d; benchmark not run\n' "$boot_rc" >&2
    exit "$boot_rc"
fi
# Startup of the prefix and Wine server is outside the timed loop.
rc=0
timeout 60 taskset -c "$cpus" wine "$exe" --host "Z:${out}/winmsg.trace" </dev/null > "$out/app.log" 2>"$out/stderr.log" || rc=$?
echo "$rc" > "$out/exit"
exit "$rc"
