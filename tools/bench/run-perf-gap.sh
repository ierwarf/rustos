#!/usr/bin/env bash
# Offline guest-to-guest comparison. An existing signed RustOS image and DVM are
# required; neither is rebuilt. All writes target the output folder/scratch disk.
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
out="$(realpath -m "${1:?output directory required}")"
images="$(realpath "${2:?isolated signed RustOS image folder required}")"
seed="$(realpath "${3:?seed RustOS OS disk required}")"
runs="${4:-3}"
n="${5:-8}"
sides="${PERF_GAP_SIDES:-both}"
[[ "$sides" == both || "$sides" == rustos || "$sides" == linux ]]
reference=""
if [[ -n "${PERF_GAP_REFERENCE_IMAGES:-}" ]]; then
    [[ "$sides" != linux ]]
    reference="$(realpath "$PERF_GAP_REFERENCE_IMAGES")"
    [[ "$reference" != "$images" ]]
    for f in lib64/ld-linux-x86-64.so.2 lib/x86_64-linux-gnu/libc.so.6; do
        cmp "$images/image/$f" "$reference/image/$f"
    done
    cmp "$images/artifacts/cloud-hypervisor/55.0/cloud-hypervisor" \
        "$reference/artifacts/cloud-hypervisor/55.0/cloud-hypervisor"
fi
pressure=()
if [[ -n "${PERF_GAP_RUSTOS_PRESSURE:-}" ]]; then
    [[ "$sides" == rustos ]]
    pressure=(--host-cpu-pressure "$PERF_GAP_RUSTOS_PRESSURE")
fi
[[ "$out" = "$root"/build/* && ! -e "$out" && "$runs" =~ ^[1-9][0-9]*$ && "$n" =~ ^[1-9][0-9]*$ ]]
mkdir -p "$out/data/apps/perfmore" "$out/fat-helper" "$out/runtime/kvm"
app="$out/data/apps/perfmore"
disk="$out/scratch.img"
trap 'flock -n "$out/runtime/kvm/launch.lock" rm -- "$disk" || echo "Scratch retained: $disk"' EXIT
cp --reflink=auto --sparse=always "$seed" "$disk"
git status --porcelain=v1 > "$out/git-before.txt"
git diff --cached --binary | sha256sum > "$out/index-before.sha256"
git rev-parse HEAD > "$out/commit.txt"
cc -O2 -Wall -Wextra -Werror tools/bench/perf-gap-probe.c -o "$app/perfmore.elf"
sha256sum "$app/perfmore.elf" > "$out/elf.sha256"
cp tools/bench/perf-gap-probe.c "$out/probe.c"
{
    printf '%s\t' 'desktop_id=perfmore.desktop' 'package_id=perfmore' 'startup=none' \
        'display_name=RustOS Linux performance gap probe' 'exec=/partitions/C/apps/perfmore/perfmore.elf' \
        'weight=100' 'logical_admin=0' 'console_hosted=0' 'terminal=0' 'args=' 'env=' 'deps=' \
        'autostart_enabled=0' 'hidden=0' 'no_display=0' 'request_processes=0' 'request_threads=0'
    printf '%s\n' 'request_memory_pages=0'
} > "$app/app.tsv"
cat > "$out/linux-init.c" <<'C'
#include <errno.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    if(mount("devtmpfs","/dev","devtmpfs",0,NULL)) {perror("devtmpfs");goto stop;}
    if(mount("tmpfs","/tmp","tmpfs",0,NULL)) {perror("tmpfs");goto stop;}
    for(int i=0;i<150&&access("/dev/vda2",F_OK);i++)usleep(20000);
    if(mount("/dev/vda2","/partitions/C","vfat",0,NULL)){perror("mount C");goto stop;}
    if(mkdir("/partitions/C/apps",0755)&&errno!=EEXIST){perror("mkdir apps");goto stop;}
    if(mkdir("/partitions/C/apps/perfmore",0755)&&errno!=EEXIST){perror("mkdir perfmore");goto stop;}
    pid_t p=fork();
    if(!p){execl("/probe","/probe","linux",(char*)0);perror("exec probe");_exit(125);}
    int w=-1;
    if(p>0&&waitpid(p,&w,0)==p)printf("gap-linux: child-status=%d\n",w);
    if(umount("/partitions/C"))perror("umount C");
stop: fflush(stdout);reboot(RB_POWER_OFF);for(;;)pause();
}
C
cc -static -O2 "$out/linux-init.c" -o "$out/linux-init"
PYTHONDONTWRITEBYTECODE=1 python3 - "$root" "$out" "$images" <<'PY'
from pathlib import Path
import importlib.util, gzip, stat, sys
root,out,images=map(Path,sys.argv[1:])
spec=importlib.util.spec_from_file_location('runner',root/'tools/bench/run-linux-guest.py')
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
folders=['dev','tmp','partitions','partitions/C','lib64','lib','lib/x86_64-linux-gnu']
r=[(n,stat.S_IFDIR|0o755,b'',0,0) for n in folders]
r += [('dev/console',stat.S_IFCHR|0o600,b'',5,1),('init',stat.S_IFREG|0o755,(out/'linux-init').read_bytes(),0,0),
      ('probe',stat.S_IFREG|0o755,(out/'data/apps/perfmore/perfmore.elf').read_bytes(),0,0)]
for n in ('lib64/ld-linux-x86-64.so.2','lib/x86_64-linux-gnu/libc.so.6'):
    r.append((n,stat.S_IFREG|0o755,(images/'image'/n).read_bytes(),0,0))
(out/'linux-initrd.gz').write_bytes(gzip.compress(mod.archive(r),mtime=0))
PY
export BUILD_DIR="$out/runtime" DATA_IMAGE_DIR="$out/data"
export KVM_PASST_BIN="$root/build/kvm-passt/passt" RUSTOS_STORAGE_EPOCH_SIGNING_KEY="$root/build/dev-storage-epoch-ed25519.key"
export RUSTOS_AUTO_RECLAIM=0 KVM_RUSTOS_MEMORY_MIB=6144 KVM_DVM_MEMORY_MIB=2048
cat > "$out/fat-helper/Cargo.toml" <<TOML
[workspace]
[package]
name="read-perf-gap-fat"
version="0.1.0"
edition="2024"
[[bin]]
name="read-perf-gap-fat"
path="$root/tools/bench/read-perf-gap-fat.rs"
[dependencies]
fatfs={path="$root/vendor/rust-fatfs",default-features=false,features=["std","lfn"]}
TOML
cargo build --offline --manifest-path "$out/fat-helper/Cargo.toml" > "$out/fat-build.log" 2>&1
fat="$out/fat-helper/target/debug/read-perf-gap-fat"
vmm="$root/build/artifacts/cloud-hypervisor/55.0/cloud-hypervisor"
kernel="$root/driver-domains/linux/out/artifacts/rustos-linux-dvm-x86_64.bzImage"
rustos() {
    local i="$1" tag="${2:-R}" arm="${3:-$images}" rc=0
    mkdir -p "$out/runtime/kvm"
    "$fat" "$disk" clear
    rm -f "$BUILD_DIR/kvm/rustos-debugcon.log"
    IMAGE_DIR="$arm/image" ARTIFACT_DIR="$arm/artifacts" \
    SYSTEM_DISK_IMAGE="$arm/rustos-system.img" ESP_DISK_IMAGE="$arm/rustos-esp.img" \
      target/debug/xtask kvm-smoke --no-build --gui-dvm-surfaces --dvm-network-shmem --timeout 80 --rustos-vcpus "$n" "${pressure[@]}" --os-disk "$disk" --launch-desktop perfmore.desktop --hold-seconds "${HOLD:-22}" </dev/null > "$out/$tag-$i.kvm.log" 2>&1 || rc=$?
    echo "$rc" > "$out/$tag-$i.exit"
    if [[ -f "$BUILD_DIR/kvm/rustos-debugcon.log" ]]; then cp "$BUILD_DIR/kvm/rustos-debugcon.log" "$out/$tag-$i.debug.log"; fi
    "$fat" "$disk" > "$out/$tag-$i.samples" || true
    printf 'RustOS %s-%s exit=%s %s\n' "$tag" "$i" "$rc" "$(tail -1 "$out/$tag-$i.samples")"
}
linux() {
    local i="$1" rc=0
    timeout 65 "$vmm" --cpus "boot=$n,max=$n" --memory size=6144M \
        --kernel "$kernel" --initramfs "$out/linux-initrd.gz" --cmdline 'console=ttyS0 rdinit=/init panic=-1 quiet' \
        --console off --serial "file=$out/L-$i.serial.log" --disk "path=$disk,image_type=raw,sparse=off" </dev/null > "$out/L-$i.vmm.log" 2>&1 || rc=$?
    echo "$rc" > "$out/L-$i.exit"
    if [[ -f "$out/L-$i.serial.log" ]]; then sed -nE '/^gap(-info|-check)?: /s/\r$//p' "$out/L-$i.serial.log" > "$out/L-$i.samples"; fi
    printf 'Linux %s exit=%s %s\n' "$i" "$rc" "$(tail -1 "$out/L-$i.samples" 2>/dev/null || true)"
}
for ((i=1;i<=runs;i++)); do
    if [[ -n "$reference" ]]; then
        if ((i%2)); then rustos "$i" B "$reference"; rustos "$i"
        else rustos "$i"; rustos "$i" B "$reference"; fi
        if [[ "$sides" == both ]]; then linux "$i"; fi
    elif [[ "$sides" == rustos ]]; then rustos "$i"
    elif [[ "$sides" == linux ]]; then linux "$i"
    elif ((i%2)); then linux "$i"; rustos "$i"
    else rustos "$i"; linux "$i"; fi
done
git status --porcelain=v1 > "$out/git-after.txt"
git diff --cached --binary | sha256sum > "$out/index-after.sha256"
cmp "$out/index-before.sha256" "$out/index-after.sha256"
git diff --check
