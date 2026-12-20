#!/usr/bin/env bash
# Exercise both VM arm exit checks with synthetic process receipts.
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -r -- "$out"' EXIT
eval "$(sed -n '/^linux() {$/,/^}$/p' run-perf-gap.sh)"
n=8 linux_vmm=ch vmm=unexecuted kernel=fixture probe=cow-fork
linux_ch_disk=()
timeout() { return "$native_rc"; }  # Never boots a guest.
case_run() {
    local label="$1"; native_rc="$2"; local expected="$3"; local transcript="$4"
    run_failed=0
    printf '%s' "$transcript" >"$out/L-$label.serial.log"
    linux "$label"
    [[ $(<"$out/L-$label.exit") == "$expected" ]]
    if [[ $expected == 0 ]]; then [[ $run_failed == 0 ]]; else [[ $run_failed == 1 ]]; fi
}
case_run good       0   0   $'gap-linux: affinity-cpus=8\r\ncow-fork: end cases=24\r\ngap-linux: child-status=0\r\n'
case_run empty      0   92  $'gap-linux: affinity-cpus=8\ngap-linux: child-status=0\n'
case_run app_fail   0   92  $'gap-linux: affinity-cpus=8\ngap-linux: child-status=512\n'
case_run duplicate  0   92  $'gap-linux: affinity-cpus=8\ngap-linux: child-status=0\ngap-linux: child-status=0\n'
case_run missing    0   92  $'gap-linux: affinity-cpus=8\n'
case_run cpu_wrong  0   91  $'gap-linux: affinity-cpus=4\ngap-linux: child-status=0\n'
case_run timeout    124 124 $'gap-linux: affinity-cpus=8\ngap-linux: child-status=0\n'


eval "$(sed -n '/^rustos_probe_reap() {$/,/^}$/p' run-perf-gap.sh)"
good='user-debug payload=runtimed: reaped child pid=162 status=0x0 (exit(0)) desktop_id=perfmore.desktop exec=/partitions/C/apps/perfmore/perfmore.elf'
bad='user-debug payload=runtimed: reaped child pid=162 status=0x400 (exit(4)) desktop_id=perfmore.desktop exec=/partitions/C/apps/perfmore/perfmore.elf'
printf '%s\n' "$good" > "$out/R-good.debug.log"
printf '%s\n' "$bad" > "$out/R-bad.debug.log"
printf '%s\n' "$good" "$good" > "$out/R-double.debug.log"
printf '%s\n' "$bad" "$good" > "$out/R-restart.debug.log"
printf '%s\n' "${good/perfmore.desktop/perfmore.desktop.backup}" > "$out/R-wrong-id.debug.log"
rustos_probe_reap "$out/R-good.debug.log"
for invalid in bad double restart wrong-id missing; do
    if rustos_probe_reap "$out/R-$invalid.debug.log"; then
        echo "accepted invalid RustOS result: $invalid" >&2
        exit 1
    fi
done
