"""Strict boot receipts and per-boot reductions for the 8-vCPU MM probes."""
from statistics import median
import re

if not __debug__:
    raise SystemExit('This verifier requires Python assertions; disable -O/PYTHONOPTIMIZE')


def guest_rows(path):
    assert path.with_suffix('.exit').read_text().strip() == '0', path
    if path.name.startswith('L-'):
        raw = path.with_suffix('.serial.log').read_text()
        for field, value in [('child-status', '0'), ('affinity-cpus', '8')]:
            prefix = 'gap-linux: ' + field + '='
            assert [s for s in raw.splitlines() if s.startswith(prefix)] == [prefix + value], path
    else:
        raw = path.with_suffix('.samples').read_text()
        debug = path.with_suffix('.debug.log').read_text(errors='replace')
        receipts = re.findall(r'runtimed: reaped child pid=[1-9]\d* status=([^\n]+?) desktop_id=perfmore\.desktop(?=\s|\||$)', debug)
        assert receipts == ['0x0 (exit(0))'], path
    return raw.splitlines()


def cohort(root, probes):
    assert (root / 'probe-kind.txt').read_text().strip() in probes
    assert (root / 'linux-vmm.txt').read_text().strip() == 'ch'
    assert (root / 'requested-cpus.txt').read_text().strip() == '8'
    runs = int((root / 'requested-runs.txt').read_text())
    reference = (root / 'reference-arm.txt').read_text().strip()
    assert runs > 0 and reference in ('', 'B')
    arms = ['L', 'B', 'R'] if reference else ['L', 'R']
    expected = {f'{side}-{i}' for side in arms for i in range(1, runs+1)}
    assert {p.stem for p in root.glob('*.exit')} == expected, 'incomplete or extra boot'
    return arms, runs, sorted(expected)


def report(arms, runs, boots):
    print('8 vCPU CH, ns; median boot p50/p99 and worst max; L=Linux B=control R=candidate')
    for key in boots['L-1']:
        fields = []
        for side in arms:
            rows = [boots[f'{side}-{i}'][key] for i in range(1, runs+1)]
            p50, p99, worst = zip(*rows)
            fields.append(f'{side}={(median(p50), median(p99), max(worst))} boots={rows}')
        print(key, *fields)
