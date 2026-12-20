"""Require every leader/nonleader fork and both vfork completion paths."""
from pathlib import Path
import re
import sys
from paired_mm import cohort, guest_rows, report


def validate_boot(path):
    rows = [s for s in guest_rows(path) if s.startswith('fork-handoff:')]
    assert len(rows) == 258 and rows[0] == 'fork-handoff: begin v=1 n=128 warm=3', path
    assert rows[-1] == 'fork-handoff: end forks=256 vfork_exit=32 vfork_exec=32', path
    results = {}
    for sibling, role in enumerate(('leader', 'sibling')):
        samples = []
        for i in range(128):
            prefix = f'fork-handoff: sibling={sibling} cpu={sibling+1} i={i}'
            match = re.fullmatch(prefix + r' return=(\d+) wait=(\d+)', rows[1+sibling*128+i])
            assert match, (path, prefix)
            returned, waited = map(int, match.groups())
            assert 0 < returned <= waited, (path, prefix)
            samples.append((returned, waited))
        for phase, column in zip(('return', 'wait'), zip(*samples), strict=True):
            times = sorted(column)
            results[role, phase] = times[63], times[126], times[127]
    return results


if __name__ == '__main__':
    root = Path(sys.argv[1])
    arms, runs, names = cohort(root, {'fork-handoff'})
    report(arms, runs, {name: validate_boot(root / name) for name in names})
