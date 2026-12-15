#!/usr/bin/env bash
# Kani, loom and shuttle over the real Ring 3 / Ring 0 sources in
# formal/ring-proofs.tsv. Cheap enough for every PR: loom/shuttle run in
# seconds, and every Kani harness runs in one parallel `cargo kani -j`
# invocation (one build, one thread per harness). A harness that does not verify
# there is re-run alone, so a state-space blowup or a load-induced timeout is
# judged and named per harness exactly as the old one-at-a-time loop did.
set -euo pipefail
repo_root="$(git rev-parse --show-toplevel)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
export PATH="$cargo_home/bin:$PATH"
cd "$repo_root"
artifact_dir="${RING_PROOFS_ARTIFACT_DIR:-$repo_root/build/formal/ring-proofs}"
mkdir -p "$artifact_dir"
python3 formal/check-ring-proofs.py
crate=formal/ring-proof-kernel
# Parallel test runs have emitted Shuttle execution-state diagnostics while
# returning success. Use the clean serial execution mode for gate evidence. It
# is one thread and the longest serial part of this lane, so it runs beside the
# Kani pool below (separate target directories, separate processes) and is
# judged when the pool is done.
(
    cargo test -q --manifest-path "$crate/Cargo.toml" --lib -- --list \
        >"$artifact_dir/compiled-tests.txt"
    python3 formal/check-ring-proofs.py --compiled "$artifact_dir/compiled-tests.txt"
    cargo test -q --manifest-path "$crate/Cargo.toml" --lib -- --test-threads=1
    # The list includes ignored tests; the execution must not skip any.
    if ! tail -n 3 "$artifact_dir/loom-shuttle.log" | rg -q '^test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;'; then
        echo 'ring-proofs: runtime suite did not execute every compiled test' >&2
        exit 1
    fi
) >"$artifact_dir/loom-shuttle.log" 2>&1 &
loom_shuttle_pid=$!
loom_shuttle_status=0
finish_loom_shuttle() {
    wait "$loom_shuttle_pid" || loom_shuttle_status=$?
    if [[ "$loom_shuttle_status" -ne 0 ]]; then
        tail -n 60 "$artifact_dir/loom-shuttle.log" >&2
        echo "ring-proofs: loom/shuttle failed" >&2
        exit 1
    fi
}
trap 'kill "$loom_shuttle_pid" 2>/dev/null || true' EXIT
command -v cargo-kani >/dev/null 2>&1 || { echo "missing cargo-kani; run: bash formal/setup-kani.sh" >&2; exit 2; }
version="$(awk -F= '$1 == "version" { print $2 }' formal/kani.lock)"
installed="$(cargo kani --version | awk 'NR == 1 { print $2 }')"
[[ "$installed" == "$version" ]] || { echo "cargo-kani $installed does not match pinned $version" >&2; exit 2; }
harnesses=()
while IFS=$'\t' read -r kind _ tool _ harness _; do
    [[ "$kind" == proof && "$tool" == kani ]] && harnesses+=("$harness")
done < <(cat formal/ring-proofs.tsv formal/ring-proofs.d/*.tsv)
filters=()
for harness in "${harnesses[@]}"; do
    filters+=(--harness "$harness")
done
kani_timeout="${RING_PROOFS_KANI_TIMEOUT:-180}"
# The solo re-run exists to separate a load-induced timeout from a real
# state-space blowup, so it gets a wider budget than the parallel pass: a
# harness that needs ~150 s alone (kmem_charge) must not fail it when the other
# PR lanes keep the host busy.
kani_solo_timeout="${RING_PROOFS_KANI_SOLO_TIMEOUT:-$(( kani_timeout * 3 ))}"
# The harnesses are CPU-bound CBMC runs; cap the pool so a shared machine keeps
# every harness inside its per-harness timeout.
kani_jobs="${RING_PROOFS_KANI_JOBS:-$(( $(nproc) > 12 ? 12 : $(nproc) ))}"
all_log="$artifact_dir/kani-all.log"
rm -f "$artifact_dir"/kani-failed.txt
(cd "$crate" && cargo kani -Z stubbing "${filters[@]}" --output-format terse \
    --harness-timeout "$kani_timeout" -Z unstable-options -j "$kani_jobs") >"$all_log" 2>&1 || true
python3 formal/check-kani-output.py "$all_log" "${harnesses[@]}" >"$artifact_dir/kani-failed.txt" || true
status=0
while read -r _ harness; do
    [[ -n "$harness" ]] || continue
    log="$artifact_dir/$harness.log"
    if ! (cd "$crate" && cargo kani -Z stubbing --harness "$harness" --output-format terse \
            --harness-timeout "$kani_solo_timeout" -Z unstable-options >"$log" 2>&1); then
        echo "ring-proofs: Kani failed: $harness (see $log)" >&2
        tail -n 12 "$log" >&2
        status=1
    elif ! rg -q '^VERIFICATION:- SUCCESSFUL( \(encountered one or more panics as expected\))?$' "$log" \
        || ! rg -q '\*\* [1-9][0-9]* of [1-9][0-9]* cover properties satisfied' "$log"; then
        echo "ring-proofs: Kani did not verify a reached cover: $harness (see $log)" >&2
        status=1
    fi
done <"$artifact_dir/kani-failed.txt"
finish_loom_shuttle
[[ "$status" -eq 0 ]] || exit 1
echo "ring-proofs: passed"
