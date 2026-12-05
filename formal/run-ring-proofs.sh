#!/usr/bin/env bash
# Kani, loom and shuttle over the real Ring 3 / Ring 0 sources in
# formal/ring-proofs.tsv. Cheap enough for every PR: loom/shuttle run in
# seconds, and the Kani harnesses run one at a time so a state-space blowup
# names its harness instead of taking the lane down.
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
# returning success. Use the clean serial execution mode for gate evidence.
if ! cargo test -q --manifest-path "$crate/Cargo.toml" -- --test-threads=1 >"$artifact_dir/loom-shuttle.log" 2>&1; then
    tail -n 60 "$artifact_dir/loom-shuttle.log" >&2
    echo "ring-proofs: loom/shuttle failed" >&2
    exit 1
fi
command -v cargo-kani >/dev/null 2>&1 || { echo "missing cargo-kani; run: bash formal/setup-kani.sh" >&2; exit 2; }
version="$(awk -F= '$1 == "version" { print $2 }' formal/kani.lock)"
installed="$(cargo kani --version | awk 'NR == 1 { print $2 }')"
[[ "$installed" == "$version" ]] || { echo "cargo-kani $installed does not match pinned $version" >&2; exit 2; }
status=0
while IFS=$'\t' read -r kind _ tool _ harness _; do
    [[ "$kind" == proof && "$tool" == kani ]] || continue
    log="$artifact_dir/$harness.log"
    if ! (cd "$crate" && cargo kani -Z stubbing --harness "$harness" --output-format terse \
            --harness-timeout "${RING_PROOFS_KANI_TIMEOUT:-180}" -Z unstable-options >"$log" 2>&1); then
        echo "ring-proofs: Kani failed: $harness (see $log)" >&2
        tail -n 12 "$log" >&2
        status=1
    elif ! rg -q '^VERIFICATION:- SUCCESSFUL( \(encountered one or more panics as expected\))?$' "$log" \
        || ! rg -q '\*\* [1-9][0-9]* of [1-9][0-9]* cover properties satisfied' "$log"; then
        echo "ring-proofs: Kani did not verify a reached cover: $harness (see $log)" >&2
        status=1
    fi
done < <(cat formal/ring-proofs.tsv formal/ring-proofs.d/*.tsv)
[[ "$status" -eq 0 ]] || exit 1
echo "ring-proofs: passed"
