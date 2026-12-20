"""Validate every boot of a matched 8-vCPU fork/COW cohort; never pool samples."""
from collections import Counter
from pathlib import Path
import re
from paired_mm import cohort, guest_rows, report
import sys

if not __debug__:
    raise SystemExit("This verifier requires Python assertions; disable -O/PYTHONOPTIMIZE")

CASES = [(size, resident) for size in (4096, 1048576, 16777216) for resident in range(2)]
KEYS = [(size, resident, m) for size, resident in CASES for m in range(4)]
PHASE = re.compile(
    r'cow-phase: bytes=(\d+) resident=([01]) idx=(\d+) fork_wall=(\d+) fork_cpu=(\d+) '
    r'child_entry=(\d+) sweep_wall=(\d+) sweep_cpu=(\d+) start=(\d+) end=(\d+) pid=(\d+) birth_cpu=(\d+)'
)
ROW = re.compile(r'cow-fork: bytes=(\d+) resident=([01]) metric=(\d) p50=(\d+) p99=(\d+) max=(\d+)')


def validate_boot(path):
    lines = guest_rows(path)
    rows = [s for s in lines if s.startswith('cow-fork:')]
    assert len(rows) == len(KEYS) + 2 and rows[-1] == 'cow-fork: end cases=24', path
    start = re.fullmatch(r'cow-fork: begin v=([134]) n=128 cpu=1', rows[0])
    assert start, path
    version = int(start[1])
    results = {}
    for row, key in zip(rows[1:-1], KEYS, strict=True):
        match = ROW.fullmatch(row)
        assert match, (path, row)
        size, resident, metric, p50, p99, worst = map(int, match.groups())
        assert (size, resident, metric) == key and 0 < p50 <= p99 <= worst, (path, row)
        results[key] = p50, p99, worst
    phases = []
    for line in lines:
        if line.startswith('cow-phase:'):
            match = PHASE.fullmatch(line)
            assert match, (path, line)
            phases.append(tuple(map(int, match.groups())))
    if version in (3, 4):
        assert [x[:3] for x in phases] == [(b, r, i) for b, r in CASES for i in range(128)], path
        assert len({x[10] for x in phases}) == len(phases), path
        assert all(x[10] > 0 and 0 <= x[11] < 8 and x[9] - x[8] == x[6] for x in phases), path
        for i, case in enumerate(CASES):
            # The first store (2) has no separate per-iteration column.
            for metric, column in [(0, 3), (1, 5), (3, 6)]:
                values = sorted(row[column] for row in phases[i*128:(i+1)*128])
                assert results[(*case, metric)] == (values[63], values[126], values[127]), (path, case, metric)
    else:
        assert not phases, path
    return version, results, Counter(x[11] for x in phases)


def summarize(root):
    arms, runs, names = cohort(root, {'cow-fork'})
    boots = {name: validate_boot(root / name) for name in names}
    versions = {row[0] for row in boots.values()}
    assert len(versions) == 1, 'unmatched measurement revisions'
    print(f'cow-fork v={versions.pop()} runs={runs}')
    for name, (_, _, cpus) in boots.items():
        if cpus:
            print(name, 'child birth CPU counts', dict(sorted(cpus.items())))
    report(arms, runs, {name: boot[1] for name, boot in boots.items()})


if __name__ == '__main__':
    summarize(Path(sys.argv[1]))
