#!/usr/bin/env bash
# Offline guest-to-guest comparison. An existing signed RustOS image and DVM are
# required; neither is rebuilt. All writes target the output folder/scratch disk.
set -euo pipefail
cd "$(dirname "$0")/../.."
root="$PWD"
out="$(realpath -m "${1:?output directory required}")"
images="$(realpath "${2:?isolated signed RustOS image folder required}")"
seed_arg="${3:?seed RustOS OS disk required (or - for netd-poll-batch)}"
runs="${4:-3}"
n="${5:-8}"
sides="${PERF_GAP_SIDES:-both}"
probe="${PERF_GAP_PROBE:-perf-gap}"
default_linux_vmm=ch
[[ "$probe" != netd-poll-batch ]] || default_linux_vmm=qemu
linux_vmm="${PERF_GAP_LINUX_VMM:-$default_linux_vmm}"
[[ "$linux_vmm" == ch || "$linux_vmm" == qemu ]]
[[ "$sides" == both || "$sides" == rustos || "$sides" == linux ]]
probe_flags=()
linux_disk=()
linux_ch_disk=()
block_flags=()
hold_default=22
exit_receipt_only="${PERF_GAP_EXACT_REAP:-0}"
[[ "$exit_receipt_only" == 0 || "$exit_receipt_only" == 1 ]]
run_failed=0
init_flags=()
case "$probe" in
    perf-gap) source=tools/bench/perf-gap-probe.c ;;
    socket-phases) source=tools/bench/perf-gap-probe.c; probe_flags=(-DGAP_NET_ONLY=1) ;;
    pager-first-touch) source=tools/bench/pager-first-touch-probe.c ;;
    poll-local) source=tools/bench/poll-local-probe.c ;;
    unix-rights) source=tools/bench/unix-rights-probe.c ;;
    mremap) source=tools/bench/mremap-probe.c; hold_default=50 ;;
    mm-protect) source=tools/bench/mm-protect-probe.c; hold_default=55 ;;
    mremap-crowded)
        source=tools/bench/mremap-probe.c; hold_default=50; probe_flags=(-DMREMAP_VMA_FILL=128)
        ;;
    cow-fork) source=tools/bench/cow-fork-probe.c; hold_default=70 ;;
    fork-handoff)
        source=tools/bench/fork-handoff-probe.c; hold_default=50; probe_flags=(-pthread)
        [[ "$linux_vmm" == ch && "$n" == 8 && "$runs" =~ ^(1|3)$ ]]
        ;;
    wait-timespec) source=tools/bench/wait-timespec-probe.c ;;
    launch-entry|launch-entry-fat)
        source=tools/bench/launch-entry-probe.c
        if [[ "$probe" == launch-entry-fat ]]; then probe_flags=(-DLAUNCH_ON_FAT=1); fi
        [[ "$sides" == both && "$linux_vmm" == ch && "$n" == 8 && "$runs" == 1 ]]
        [[ -f "${PERF_GAP_LINUX_KERNEL:-}" ]] || { echo 'explicit SMP comparator required' >&2; exit 2; }
        hold_default=40
        ;;
    timer-deadline)
        source=tools/bench/timer-deadline-probe.c
        [[ "$sides" == both && "$linux_vmm" == ch && "$n" == 8 && "$runs" =~ ^(1|3)$ ]]
        [[ -f "${PERF_GAP_LINUX_KERNEL:-}" ]] || { echo 'explicit SMP comparator required' >&2; exit 2; }
        ;;
    time-abi)
        source=tools/bench/time-abi-probe.c
        probe_flags=(-pthread)
        [[ "$sides" == both && "$linux_vmm" == ch && "$runs" == 1 && "$n" =~ ^(1|8)$ ]]
        if [[ "$n" == 8 && ! -f "${PERF_GAP_LINUX_KERNEL:-}" ]]; then
            echo '8-vCPU time-ABI probe requires the x2APIC comparator kernel' >&2
            exit 2
        fi
        ;;
    futex-leaf)
        source=tools/bench/futex-leaf-probe.c
        probe_flags=(-pthread)
        [[ "$sides" == both && "$linux_vmm" == ch && "$n" =~ ^(1|8)$ ]]
        if [[ "$n" == 8 && ! -f "${PERF_GAP_LINUX_KERNEL:-}" ]]; then
            echo '8-vCPU futex-leaf needs a Linux x2APIC comparator kernel' >&2
            exit 2
        fi
        ;;
    epoll-phase) source=tools/bench/epoll-phase-probe.c; probe_flags=(-pthread) ;;
    epoll-phase-yield) source=tools/bench/epoll-phase-probe.c; probe_flags=(-pthread -DEPOLL_PHASE_POST_WRITE_YIELD=1) ;;
    netd-poll-batch)
        source=tools/bench/netd-poll-batch-probe.c
        init_flags+=(-DNETD_POLL_BATCH=1)
        block_flags=(--dvm-block-shmem)
        hold_default=35
        ;;
    vfs-fsync-tail|vfs-fsync-tail-cross-namespace)
        source=tools/bench/vfs-fsync-tail-probe.c
        probe_flags=(-pthread)
        if [[ "$probe" == vfs-fsync-tail-cross-namespace ]]; then
            probe_flags+=(-DVFSTAIL_CROSS_NAMESPACE=1)
            init_flags+=(-DVFSTAIL_CROSS_NAMESPACE=1)
        fi
        ;;
    *) echo "Unknown PERF_GAP_PROBE: $probe" >&2; exit 2 ;;
esac
if [[ "$probe" == netd-poll-batch ]]; then
    [[ "$exit_receipt_only" == 0 ]] || {
        echo 'netd-poll-batch requires its explicit observation hold' >&2; exit 2;
    }
    # The canonical CH/DVM Linux image has no x2APIC support. An explicit
    # Linux comparator kernel is required for a same-VMM SMP run.
    if [[ "$linux_vmm" == ch && "$sides" != rustos && ! -f "${PERF_GAP_LINUX_KERNEL:-}" ]]; then
        echo 'Cloud Hypervisor SMP comparison requires an explicit Linux comparator kernel' >&2
        exit 2
    fi
    if [[ "$n" != 4 || "$seed_arg" != "-" ||
          "$runs" != [123] || "${#out}" -gt 60 || -n "${PERF_GAP_RUSTOS_PRESSURE:-}" ||
          ! "${HOLD:-35}" =~ ^[0-9]+$ ]] || (( HOLD_VALUE=10#${HOLD:-35}, HOLD_VALUE < 35 )); then
        echo 'netd-poll-batch needs 4 vCPUs, seed -, 1–3 boots, >=35s hold, steady host and short build/pb-* directory' >&2
        exit 2
    fi
    # Hold one lock from compilation through reading both private results.
    if [[ ${PERF_GAP_OWNER_LOCK_HELD:-0} != 1 ]]; then
        lock="${PERF_GAP_NIGHT_LOCK:-$root/build/perf-gap-kvm.lock}"
        mkdir -p "$root/build"
        [[ -z "${PERF_GAP_NIGHT_LOCK:-}" || -f "$lock" ]] ||
            { echo 'specified shared benchmark lock does not exist' >&2; exit 75; }
        exec flock -o -n "$lock" env PERF_GAP_OWNER_LOCK_HELD=1 bash "$0" "$@"
    fi
    test -f "$images/data-image/apps/wayclick/wayclick.elf"
    if [[ "$sides" != linux ]]; then
        free_bytes=$(df -B1 --output=avail "$root/build" | awk 'END {print $1}')
        if [[ ! "$free_bytes" =~ ^[0-9]+$ ]] || (( free_bytes < 20 * 1024 * 1024 * 1024 )); then
            echo "netd-poll-batch requires 20 GiB headroom for private RustOS media and logs" >&2
            exit 75
        fi
    fi
else
    seed="$(realpath "$seed_arg")"
    linux_disk=(-drive "if=virtio,format=raw,file=$out/scratch.img,cache=writeback")
    linux_ch_disk=(--disk "path=$out/scratch.img,image_type=raw,sparse=off")
fi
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
    [[ "$probe" != futex-leaf ]] || { echo 'futex-leaf expects one signed RustOS arm and Linux' >&2; exit 2; }
    if [[ "$probe" == netd-poll-batch ]]; then
        # Freeze the surrounding C: workload. Different netd hashes alone
        # do not prove that the rest of two signed system images is equal.
        diff -qr "$images/data-image" "$reference/data-image"
        if cmp -s "$images/image/services/netd/netd.elf" "$reference/image/services/netd/netd.elf"; then
            echo "runnable netd ELF did not change between the two RustOS arms" >&2
            exit 2
        fi
    fi
fi
pressure=()
if [[ -n "${PERF_GAP_RUSTOS_PRESSURE:-}" ]]; then
    [[ "$sides" == rustos ]]
    pressure=(--host-cpu-pressure "$PERF_GAP_RUSTOS_PRESSURE")
fi
[[ "$out" = "$root"/build/* && ! -e "$out" && "$runs" =~ ^[1-9][0-9]*$ && "$n" =~ ^[1-9][0-9]*$ ]]
mkdir -p "$out/data" "$out/fat-helper" "$out/runtime/kvm" "$out/runtime/artifacts"
ln -sfn "$root/build/artifacts/cloud-hypervisor" "$out/runtime/artifacts/cloud-hypervisor"
app="$out/data/apps/perfmore"
if [[ "$probe" == netd-poll-batch ]]; then
    cp -a "$images/data-image/." "$out/data/"
    cmp "$images/data-image/apps/wayclick/wayclick.elf" "$out/data/apps/wayclick/wayclick.elf"
    [[ ! -e "$app" ]]
    cat /proc/sys/kernel/random/boot_id > "$out/host-boot-id"
    for arm in "$images" "$reference"; do
        [[ -n "$arm" ]] || continue
        cmp "$arm/artifacts/services/netd/netd.elf" "$arm/image/services/netd/netd.elf"
        sha256sum "$arm/image/services/netd/netd.elf" "$arm/rustos-system.img" \
            "$arm/rustos-esp.img" "$arm/artifacts/cloud-hypervisor/55.0/cloud-hypervisor" \
            "$arm/image/lib64/ld-linux-x86-64.so.2" "$arm/image/lib/x86_64-linux-gnu/libc.so.6" \
            >> "$out/signed-inputs.sha256"
    done
fi
mkdir -p "$app"
disk="$out/scratch.img"
if [[ "$probe" == vfs-fsync-tail* ]]; then
    # Allow for a non-reflink copy of the seed's allocated extents, plus
    # 256 MiB scratch/log headroom. The workload itself owns under 1 MiB
    # of fixture data and never touches the original seed.
    seed_allocated=$(( $(stat -c '%b' "$seed") * 512 ))
    free_bytes=$(df -B1 --output=avail "$out" | awk 'END {print $1}')
    if [[ ! "$free_bytes" =~ ^[0-9]+$ ]] || (( free_bytes < seed_allocated + 256 * 1024 * 1024 )); then
        echo "Insufficient free space for one isolated sparse benchmark disk and logs" >&2
        exit 2
    fi
fi
trap 'flock -n "$out/runtime/kvm/launch.lock" rm -f -- "$disk" || echo "Scratch retained: $disk"' EXIT
if [[ "$probe" != netd-poll-batch ]]; then
    cp --reflink=auto --sparse=always "$seed" "$disk"
fi
git status --porcelain=v1 > "$out/git-before.txt"
git diff --cached --binary | sha256sum > "$out/index-before.sha256"
git rev-parse HEAD > "$out/commit.txt"
cc -O2 -Wall -Wextra -Werror "${probe_flags[@]}" "$source" -o "$app/perfmore.elf"
sha256sum "$app/perfmore.elf" > "$out/elf.sha256"
cp "$source" "$out/probe.c"
printf '%s\n' "$probe" > "$out/probe-kind.txt"
printf '%s\n' "$linux_vmm" > "$out/linux-vmm.txt"
printf '%s\n' "$n" > "$out/requested-cpus.txt"
if [[ "$probe" == cow-fork || "$probe" == fork-handoff || "$probe" == mremap || "$probe" == mremap-crowded ]]; then
    printf '%s\n' "$runs" > "$out/requested-runs.txt"
    printf '%s\n' "${reference:+B}" > "$out/reference-arm.txt"
fi
# The scratch C: app is unprivileged and must not request non-default
# resources in app.tsv; pthreads use the ordinary application budget.
{
    printf '%s\t' 'desktop_id=perfmore.desktop' 'package_id=perfmore' 'startup=none' \
        'display_name=RustOS Linux performance gap probe' 'exec=/partitions/C/apps/perfmore/perfmore.elf' \
        'weight=100' 'logical_admin=0' 'console_hosted=0' 'terminal=0' 'args=' 'env=' 'deps=' \
        'autostart_enabled=0' 'hidden=0' 'no_display=0' 'request_processes=0' 'request_threads=0'
    printf '%s\n' 'request_memory_pages=0'
} > "$app/app.tsv"
cat > "$out/linux-init.c" <<'C'
#define _GNU_SOURCE
#include <errno.h>
#ifdef NETD_POLL_BATCH
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#endif
#include <sched.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef NETD_POLL_BATCH
static int enable_loopback(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct ifreq iface = {.ifr_name = "lo"};
    int rc = ioctl(fd, SIOCGIFFLAGS, &iface);
    if (rc == 0) {
        iface.ifr_flags |= IFF_UP;
        rc = ioctl(fd, SIOCSIFFLAGS, &iface);
    }
    int error = errno;
    close(fd);
    errno = error;
    return rc;
}
#endif
int main(void) {
    cpu_set_t online;
    CPU_ZERO(&online);
    if (sched_getaffinity(0, sizeof(online), &online)) {perror("PID1 CPU affinity");goto stop;}
    printf("gap-linux: affinity-cpus=%d\n", CPU_COUNT(&online));
#ifdef NETD_POLL_BATCH
    if (CPU_COUNT(&online) != 4) goto stop;
    if(mount("proc","/proc","proc",0,NULL)) {perror("proc");goto stop;}
    if(enable_loopback()) {perror("loopback");goto stop;}
    puts("gap-linux: loopback-ready=1");
#else
    if(mount("devtmpfs","/dev","devtmpfs",0,NULL)) {perror("devtmpfs");goto stop;}
    if(mount("tmpfs","/tmp","tmpfs",0,NULL)) {perror("tmpfs");goto stop;}
#ifdef VFSTAIL_CROSS_NAMESPACE
    if (mkdir("/dev/shm", 01777) && errno != EEXIST) { perror("mkdir /dev/shm"); goto stop; }
    if (mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777,size=16M")) {
        perror("mount /dev/shm"); goto stop;
    }
#endif

    for(int i=0;i<150&&access("/dev/vda2",F_OK);i++)usleep(20000);
    if(mount("/dev/vda2","/partitions/C","vfat",0,NULL)){perror("mount C");goto stop;}
    if(mkdir("/partitions/C/apps",0755)&&errno!=EEXIST){perror("mkdir apps");goto stop;}
    if(mkdir("/partitions/C/apps/perfmore",0755)&&errno!=EEXIST){perror("mkdir perfmore");goto stop;}
#endif
    pid_t p=fork();
    if(!p){execl("/probe","/probe","linux",(char*)0);perror("exec probe");_exit(125);}
    int w=-1;
    if(p>0&&waitpid(p,&w,0)==p)printf("gap-linux: child-status=%d\n",w);
#ifndef NETD_POLL_BATCH
    if(umount("/partitions/C"))perror("umount C");
#endif
stop: fflush(stdout);reboot(RB_POWER_OFF);for(;;)pause();
}
C
cc -static -O2 "${init_flags[@]}" "$out/linux-init.c" -o "$out/linux-init"
PYTHONDONTWRITEBYTECODE=1 python3 - "$root" "$out" "$images" <<'PY'
from pathlib import Path
import importlib.util, gzip, stat, sys
root,out,images=map(Path,sys.argv[1:])
spec=importlib.util.spec_from_file_location('runner',root/'tools/bench/run-linux-guest.py')
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
folders=['dev','proc','tmp','partitions','partitions/C','lib64','lib','lib/x86_64-linux-gnu']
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
vmm="$images/artifacts/cloud-hypervisor/55.0/cloud-hypervisor"
kernel="$(realpath -e "${PERF_GAP_LINUX_KERNEL:-$root/driver-domains/linux/out/artifacts/rustos-linux-dvm-x86_64.bzImage}")"
if [[ "$probe" == futex-leaf ]]; then
    sha256sum "$kernel" "$vmm" "$images/rustos-system.img" "$images/rustos-esp.img" > "$out/futex-leaf-inputs.sha256"
fi
if [[ -f "$out/requested-runs.txt" && "$sides" == both ]]; then
    sha256sum "$kernel" "$vmm" "$images/rustos-system.img" "$images/rustos-esp.img" > "$out/mm-inputs.sha256"
    if [[ -n "$reference" ]]; then
        sha256sum "$reference/rustos-system.img" "$reference/rustos-esp.img" >> "$out/mm-inputs.sha256"
    fi
fi
if [[ "$probe" == netd-poll-batch && "$sides" != rustos ]]; then
    sha256sum "$kernel" > "$out/linux-kernel.sha256"
    "${PERF_GAP_QEMU_BIN:-qemu-system-x86_64}" --version > "$out/linux-vmm-version.txt"
fi
rustos_probe_reap() {
    local log="$1" status='runtimed: reaped child pid=[1-9][0-9]* status='
    local desktop=' desktop_id=perfmore[.]desktop([[:space:]]|[|]|$)'
    [[ -f "$log" ]] || return 1
    [[ $(grep -acE "$status"'.+'"$desktop" "$log" || true) == 1 &&
       $(grep -acE "$status"'0x0 [(]exit[(]0[)][)]'"$desktop" "$log" || true) == 1 ]]
}
rustos() {
    local i="$1" tag="${2:-R}" arm="${3:-$images}" rc=0
    local -a wait_flags=(--hold-seconds "${HOLD:-$hold_default}")
    if [[ "$exit_receipt_only" == 1 ]]; then
        wait_flags=(--expect 'status=0x0 (exit(0)) desktop_id=perfmore.desktop ')
    fi
    mkdir -p "$out/runtime/kvm"
    if [[ "$probe" == netd-poll-batch ]]; then
        # --os-disk creates a fresh standard writable C: at this private
        # path; the guest sees neither the host default nor prior boot data.
        rm -f -- "$disk"
    else
        "$fat" "$disk" clear
    fi
    rm -f "$BUILD_DIR/kvm/rustos-debugcon.log"
    IMAGE_DIR="$arm/image" ARTIFACT_DIR="$arm/artifacts" \
    SYSTEM_DISK_IMAGE="$arm/rustos-system.img" ESP_DISK_IMAGE="$arm/rustos-esp.img" \
      target/debug/xtask kvm-smoke --no-build --gui-dvm-surfaces --dvm-network-shmem "${block_flags[@]}" --timeout 80 --rustos-vcpus "$n" "${pressure[@]}" --os-disk "$disk" --launch-desktop perfmore.desktop "${wait_flags[@]}" </dev/null > "$out/$tag-$i.kvm.log" 2>&1 || rc=$?
    if [[ -f "$BUILD_DIR/kvm/rustos-debugcon.log" ]]; then cp "$BUILD_DIR/kvm/rustos-debugcon.log" "$out/$tag-$i.debug.log"; fi
    # VM readiness is not proof that the benchmark exited successfully.
    if ((rc == 0)) && ! rustos_probe_reap "$out/$tag-$i.debug.log"; then
        rc=92
    fi
    # KVM reuses live log names on the next boot. Retain only diagnostics
    # needed to distinguish a pre-launch display failure from an app failure.
    if ((rc != 0)); then
        local extra
        for extra in linux-dvm-serial.log linux-dvm-display.stderr.log rustos-serial.log; do
            if [[ -f "$BUILD_DIR/kvm/$extra" && ! -L "$BUILD_DIR/kvm/$extra" ]]; then
                cp "$BUILD_DIR/kvm/$extra" "$out/$tag-$i.$extra"
            fi
        done
    fi
    if ! "$fat" "$disk" > "$out/$tag-$i.samples" ||
       ! "$fat" "$disk" probe-elf | cmp - "$app/perfmore.elf"; then
        ((rc != 0)) || rc=92
    fi
    if [[ "$probe" == netd-poll-batch ]]; then
        if ! "$fat" "$disk" wayclick | cmp - "$out/data/apps/wayclick/wayclick.elf" ||
           ! python3 tools/bench/summarize-netd-poll-batch.py "$out/$tag-$i.samples" \
                 > "$out/$tag-$i.validation" 2>&1; then
            ((rc != 0)) || rc=92
        fi
    fi
    echo "$rc" > "$out/$tag-$i.exit"
    ((rc == 0)) || run_failed=1
    printf 'RustOS %s-%s exit=%s %s\n' "$tag" "$i" "$rc" "$(tail -1 "$out/$tag-$i.samples")"
}
linux() {
    local i="$1" rc=0
    if [[ "$linux_vmm" == qemu ]]; then
        timeout 65 "${PERF_GAP_QEMU_BIN:-qemu-system-x86_64}" -enable-kvm -machine q35 \
            -cpu host,+x2apic,+invtsc -smp "$n" -m 6144 \
            -kernel "$kernel" -initrd "$out/linux-initrd.gz" \
            -append 'console=ttyS0 rdinit=/init panic=-1 quiet' \
            -display none -monitor none -nodefaults -serial "file:$out/L-$i.serial.log" \
            "${linux_disk[@]}" \
            </dev/null > "$out/L-$i.vmm.log" 2>&1 || rc=$?
    else
        timeout 65 "$vmm" --cpus "boot=$n,max=$n" --memory size=6144M \
            --kernel "$kernel" --initramfs "$out/linux-initrd.gz" --cmdline 'console=ttyS0 rdinit=/init panic=-1 quiet' \
            --console off --serial "file=$out/L-$i.serial.log" "${linux_ch_disk[@]}" </dev/null > "$out/L-$i.vmm.log" 2>&1 || rc=$?
    fi
    if ((rc==0)); then
        count=$(tr -d '\r' <"$out/L-$i.serial.log" | grep -xc "gap-linux: affinity-cpus=$n" || true)
        if [[ "$count" != 1 ]]; then
            echo "Linux PID1 did not verify the exact $n-CPU affinity set ($linux_vmm)" >&2
            rc=91
        else
            count=$(tr -d '\r' <"$out/L-$i.serial.log" | grep -c '^gap-linux: child-status=' || true)
            if [[ "$count" != 1 ]] ||
               ! tr -d '\r' <"$out/L-$i.serial.log" | grep -x 'gap-linux: child-status=0' >/dev/null; then
                echo "Linux PID1 did not report one successful benchmark child ($linux_vmm)" >&2
                rc=92
            fi
        fi
    fi
    echo "$rc" > "$out/L-$i.exit"
    if [[ "$probe" == netd-poll-batch ]]; then
        if ! python3 tools/bench/summarize-netd-poll-batch.py "$out/L-$i.serial.log" --linux-child \
                 > "$out/L-$i.validation" 2>&1; then
            ((rc != 0)) || rc=92
            echo "$rc" > "$out/L-$i.exit"
        fi
        [[ ! -f "$out/L-$i.serial.log" ]] ||
            sed -nE '/^pollbatch: /s/\r$//p' "$out/L-$i.serial.log" > "$out/L-$i.samples"
    elif [[ "$probe" == epoll-phase* && -f "$out/L-$i.serial.log" ]]; then
        sed -nE '/^(BEGIN p2y? |END p2y? |block,placement,|[0-9]+,)/s/\r$//p' \
            "$out/L-$i.serial.log" > "$out/L-$i.samples"
    elif [[ "$probe" == launch-entry* && -f "$out/L-$i.serial.log" ]]; then
        sed -nE '/^launch-probe: /s/\r$//p' "$out/L-$i.serial.log" > "$out/L-$i.samples"
    elif [[ "$probe" == timer-deadline && -f "$out/L-$i.serial.log" ]]; then
        sed -nE '/^timer-deadline: /s/\r$//p' "$out/L-$i.serial.log" > "$out/L-$i.samples"
    elif [[ "$probe" == time-abi && -f "$out/L-$i.serial.log" ]]; then
        sed -nE '/^timeabi: /s/\r$//p' "$out/L-$i.serial.log" > "$out/L-$i.samples"
    elif [[ "$probe" == futex-leaf && -f "$out/L-$i.serial.log" ]]; then
        sed -nE '/^futexleaf: /s/\r$//p' "$out/L-$i.serial.log" > "$out/L-$i.samples"
    elif [[ -f "$out/L-$i.serial.log" ]]; then
        sed -nE '/^(gap(-info|-check)?|poll-local|wait-timespec|unix-rights|mm-protect|mremap-probe|cow-fork|cow-phase|fork-handoff): /s/\r$//p' "$out/L-$i.serial.log" > "$out/L-$i.samples"
    fi
    if ((rc == 0)) && [[ ! -s "$out/L-$i.samples" ]]; then
        echo 'Linux benchmark did not produce any sample records' >&2
        rc=92
        echo "$rc" > "$out/L-$i.exit"
    fi
    ((rc == 0)) || run_failed=1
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
if [[ "$probe" == futex-leaf ]]; then
    sha256sum -c "$out/futex-leaf-inputs.sha256"
    sha256sum -c "$out/elf.sha256"
    python3 tools/bench/summarize-futex-leaf.py "$out" --cpus "$n" --runs "$runs"
fi
if [[ "$probe" == netd-poll-batch ]]; then
    sha256sum -c "$out/signed-inputs.sha256"
    if [[ "$sides" != rustos ]]; then sha256sum -c "$out/linux-kernel.sha256"; fi
fi
if [[ -f "$out/mm-inputs.sha256" ]]; then
    sha256sum -c "$out/mm-inputs.sha256"
    sha256sum -c "$out/elf.sha256"
fi
# Always archive each attempted arm, but a successful VMM shutdown must
# never turn a failed application or missing result into a passing cohort.
((run_failed == 0))
