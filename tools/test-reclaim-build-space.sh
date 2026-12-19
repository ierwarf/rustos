#!/usr/bin/env bash
# Run real deletion in a throwaway Git directory; never target this checkout.
set -euo pipefail
script=$(realpath "${1:-$(dirname "$0")/reclaim-build-space.sh}")
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
git -C "$fixture" init -q
cd "$fixture"
mkdir -p tools bin build/formal/{abi-differential/wine-prefix,shuttle/{target,results}} \
    build/{kvm,kv100.fixture,bench-core/aged} driver-domains/linux/{out,out-sim}
cp -- "$script" tools/reclaim-build-space.sh
cat > bin/pgrep <<'MOCK'
#!/usr/bin/env bash
if [[ "$1" == "-x" && "${FAKE_VMM:-}" =~ ^($2)$ ]]; then
    exit 0
fi
exit 1
MOCK
chmod +x bin/pgrep
export PATH="$fixture/bin:$PATH"
printf evidence > build/formal/abi-differential/summary.json
printf measurements > build/formal/abi-differential/linux-rustos.tsv
printf evidence > build/formal/shuttle/summary.json
printf receipt > build/formal/shuttle/results/example.json
touch build/formal/{abi-differential/wine-prefix,shuttle/target}/cache
touch build/{kvm/dvm-display.pmem,kv100.fixture/image,bench-core/aged/image}
touch -d '2 days ago' build/bench-core/aged
touch driver-domains/linux/{out,out-sim}/keep
mkdir -p keep-outside-cache/target-address
printf protected > keep-outside-cache/target-address/keep
ln -s ../../keep-outside-cache build/formal/sanitizers
bash tools/reclaim-build-space.sh --dry-run > dry.log
test -e build/formal/shuttle/target/cache
test -e build/kv100.fixture/image
for vm in cloud-hyperviso qemu-system-x86; do
    FAKE_VMM="$vm" bash tools/reclaim-build-space.sh > active.log 2>&1
    grep -q 'skipping VM scratch while a VMM is running' active.log
    grep -q 'refusing redirected cache path' active.log
    test -s keep-outside-cache/target-address/keep
    test -e build/kvm/dvm-display.pmem
    test -e build/kv100.fixture/image
    test -e build/bench-core/aged/image
done
for path in build/formal/{abi-differential,shuttle}/summary.json \
    build/formal/abi-differential/linux-rustos.tsv build/formal/shuttle/results/example.json \
    driver-domains/linux/{out,out-sim}/keep; do test -s "$path" || [[ "$path" == driver-domains/* && -e "$path" ]]; done
test ! -e build/formal/shuttle/target/cache
test ! -e build/formal/abi-differential/wine-prefix/cache
bash tools/reclaim-build-space.sh > idle.log
test ! -e build/kvm/dvm-display.pmem
test ! -e build/kv100.fixture/image
test ! -e build/bench-core/aged/image
printf 'cache cleanup fixture passed: dry-run, live QEMU and Cloud Hypervisor, idle, evidence and redirected targets preserved\n'
