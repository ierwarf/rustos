"""Reject failed, incomplete or unmatched mremap cohorts before printing ratios."""
from pathlib import Path
import re
import sys
from paired_mm import cohort, guest_rows, report


def validate_boot(path):
    rows = [x for x in guest_rows(path) if x.startswith('mremap-probe:')]
    assert len(rows) == 14 and rows[0] == 'mremap-probe: begin v=1' and rows[-1] == 'mremap-probe: end cases=12', path
    cases = [(n, m, r) for n in (8192, 524288, 16777216) for m in ('inplace', 'move') for r in (0, 1)]
    results = {}
    for (size, mode, resident), line in zip(cases, rows[1:-1], strict=True):
        prefix = f'mremap-probe: case old={size} mode={mode} resident={resident}'
        match = re.fullmatch(prefix + r' n=128 p50=(\d+) p99=(\d+) max=(\d+)', line)
        assert match, (path, line)
        values = tuple(map(int, match.groups()))
        assert 0 < values[0] <= values[1] <= values[2], (path, line)
        results[size, mode, resident] = values
    return results


if __name__ == '__main__':
    root = Path(sys.argv[1])
    arms, runs, names = cohort(root, {'mremap', 'mremap-crowded'})
    report(arms, runs, {name: validate_boot(root / name) for name in names})
