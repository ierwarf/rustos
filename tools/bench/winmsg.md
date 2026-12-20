# Win32 posted-message handoff

`winmsg-probe` times one outstanding `PostThreadMessageW(WM_APP+1)` to the
receiver's matching `GetMessageW` return, using QueryPerformanceCounter
inside the same Windows process. It does not create a window, send physical
input, wait for window drawing, or claim the receiver was parked on every
sample. The sender waits for an auto-reset acknowledgment after the receiver
timestamp and correctness checks. The sender's API duration is reported
separately, since receiver completion can precede sender reply. The first
256 transfers warm the path; 4,096 following transfers must be exact and in
order. No trace output occurs inside the measured loop.

The probe runs the 4,096-transfer measurement twice in one process: a `cold`
phase right after startup and a `warm` phase right after it. Before the first
phase it waits for the guest to go quiet (`quiesce`: 250 consecutive `Sleep(2)`
calls that each overshoot by less than 1 ms, 25 s limit). Without that wait the
1-vCPU p99 is dominated by whichever other task is still running at startup
(Wine page loading, storage read-ahead), not by the message path. After the
loops it prints `winmsg: quiesce ...`, one `winmsg: stat <phase> <metric>`
line per phase and metric, `winmsg: tails <phase> ...` with the count of
deliveries over 300 us, and up to 96 `winmsg: tail <phase> seq=...` rows. The
raw trace file and the analyzer keep reading the warm phase only, so the
analyzer contract is unchanged. The console lines are retried on `-EAGAIN`
because the debug sink drains at serial speed.

The same PE is built once for both legs. Its only launch-mode difference is
where it writes the trace and terminal markers. The complete raw trace is
written and flushed after measurement: fixed-width header, 4,096 QPC/sequence rows and
exact count plus checksum. The analyzer recomputes nearest-rank p50/p99/max,
checks both exits and exact payloads, and refuses differing PE SHA-256s.

## Build and host comparison

```sh
repo="$PWD"  # checkout; no product file changes for the recipes below
kit=$repo
mkdir -p "$repo/build/winmsg"
x86_64-w64-mingw32-gcc -fcf-protection=branch -fno-jump-tables -Os -s \
  -Wl,--image-base,0x400000 -Wall -Wextra -Werror -municode \
  "$kit/apps/windows/winmsg-probe/main.c" -o "$repo/build/winmsg/winmsg-probe.exe"
PYTHONDONTWRITEBYTECODE=1 python3 "$kit/tools/bench/test_summarize_winmsg.py"

# Run only when no VM/other benchmark is running; choose one permitted CPU,
# matching the first RustOS guest's 1 vCPU topology. WINEPREFIX/HOME/XDG dirs
# are freshly created in the result folder. The user's Wine prefix is untouched.
bash "$kit/tools/bench/run-winmsg-wine.sh" "$repo/build/winmsg/winmsg-probe.exe" "$repo/build/winmsg/wine-run-1" 2
python3 "$kit/tools/bench/summarize-winmsg.py" check wine "$repo/build/winmsg/wine-run-1"
```

The Wine CPU mask covers prefix warmup, wineserver and the app. Use a Linux
guest with Wine for virtualization-matched attribution, if one is later
available; the initial Linux/Wine baseline is a host measurement.

## Isolated signed RustOS guest, without package changes

Use the signed artifacts of the same existing product runner. Choose a
new result folder on a volume with room for the scratch OS disk and logs; keep the path short enough for KVM Unix sockets;
do not use the user's normal OS disk. Launch the guest and host legs serially.

```sh
out="$HOME/winmsg-rustos-run-1"  # new
images=/absolute/path/to/existing/signed/image-bundle
bash "$kit/tools/bench/stage-winmsg-rustos.sh" "$repo/build/winmsg/winmsg-probe.exe" "$out" "$images/data-image"

# These paths match tools/bench/run-perf-gap.sh. Explicit private --os-disk
# enables the C: catalog overlay without modifying the signed system image.
rc=0
BUILD_DIR="$out/runtime" DATA_IMAGE_DIR="$out/data" \
IMAGE_DIR="$images/image" ARTIFACT_DIR="$images/artifacts" \
SYSTEM_DISK_IMAGE="$images/rustos-system.img" ESP_DISK_IMAGE="$images/rustos-esp.img" \
KVM_PASST_BIN="$repo/build/kvm-passt/passt" \
RUSTOS_STORAGE_EPOCH_SIGNING_KEY="$repo/build/dev-storage-epoch-ed25519.key" \
RUSTOS_AUTO_RECLAIM=0 KVM_RUSTOS_MEMORY_MIB=6144 KVM_DVM_MEMORY_MIB=2048 \
"$repo/target/debug/xtask" kvm-smoke --no-build --gui-dvm-surfaces --dvm-network-shmem \
  --timeout 110 --rustos-vcpus 1 --os-disk "$out/scratch.img" \
  --launch-desktop winmsg-probe.desktop --expect 'winmsg: done v=1 n=4096' \
  --hold-seconds 10 </dev/null > "$out/runner.log" 2>&1 || rc=$?
printf '%s\n' "$rc" > "$out/exit"
cp "$out/runtime/kvm/rustos-debugcon.log" "$out/app.log"

# Build the small extractor in a private bench directory.
helper="$repo/build/winmsg/fat-helper"
mkdir -p "$helper"
cat >"$helper/Cargo.toml" <<TOML
[workspace]
[package]
name="read-perf-gap-fat"
version="0.1.0"
edition="2024"
[[bin]]
name="read-perf-gap-fat"
path="$repo/tools/bench/read-perf-gap-fat.rs"
[dependencies]
fatfs={path="$repo/vendor/rust-fatfs",default-features=false,features=["std","lfn"]}
TOML
cargo build --offline --manifest-path "$helper/Cargo.toml"

# Read back only after the VM exited. Compare the installed binaries as well.
fat="$repo/build/winmsg/fat-helper/target/debug/read-perf-gap-fat"
"$fat" "$out/scratch.img" pe | sha256sum | cut -d ' ' -f1 | cmp - "$out/pe.sha256"
"$fat" "$out/scratch.img" wayclick | sha256sum | cut -d ' ' -f1 | cmp - "$out/wayclick.sha256"
"$fat" "$out/scratch.img" trace > "$out/winmsg.trace"
python3 "$kit/tools/bench/summarize-winmsg.py" compare --rustos "$out" --wine "$repo/build/winmsg/wine-run-1"
```

The optional distribution package manifest uses the same compiler options as
the product MinGW builder; keep the exact binary by using the C: overlay above
for a paired comparison. A complete RustOS run must have the zero-exit record
for the exact desktop executable. Reject timeouts, drops, wrong payloads,
truncated runs, and failed process starts instead of filtering samples.

Interpretation: profile rather than optimize blindly if the RustOS primary
p99 reaches both twice Wine's p99 and a 50 µs absolute gap. A mixed-client
contention case, real GUI event dispatch, and end-to-end keyboard or display
latency are separate measurements and are not implemented by this case.

## Initial 1-vCPU diagnostic

One exact PE pair of 4,096 samples passed all guest/app exits and the FAT trace
readback. Delivery p50/p99/max were 17.8/32.9/44.7 us in host Wine and
18.9/2280.7/4057.2 us in the RustOS guest. This is not a hypervisor-matched
comparison. Of 49 guest deliveries over 1 ms, 35 shared a sender API interval
over 1 ms and 14 did not. Scheduling, service body and receiver queueing
remain to be separated before changing queue/wake policy.
