"""The last attempted boot is as mandatory as the first one."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class PairedMM(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for key, value in [('requested-cpus', '8'), ('requested-runs', '2'),
                           ('probe-kind', 'mremap'), ('linux-vmm', 'ch'), ('reference-arm', 'B')]:
            (self.root / f'{key}.txt').write_text(value)
        rows = ['mremap-probe: begin v=1']
        for size in (8192, 524288, 16777216):
            for mode in ('inplace', 'move'):
                for resident in (0, 1):
                    rows.append(f'mremap-probe: case old={size} mode={mode} resident={resident} n=128 p50=10 p99=12 max=15')
        rows.append('mremap-probe: end cases=12')
        for i in (1, 2):
            data = '\n'.join(rows).replace('max=15', f'max={14+i}') + '\n'
            for arm in 'LBR':
                p = self.root / f'{arm}-{i}'
                p.with_suffix('.exit').write_text('0')
                if arm == 'L':
                    p.with_suffix('.serial.log').write_text('gap-linux: affinity-cpus=8\n' + data + 'gap-linux: child-status=0\n')
                else:
                    p.with_suffix('.samples').write_text(data)
                    p.with_suffix('.debug.log').write_text('runtimed: reaped child pid=7 status=0x0 (exit(0)) desktop_id=perfmore.desktop\n')

    def check_report(self, accepted):
        run = subprocess.run([sys.executable, Path(__file__).with_name('summarize-mremap.py'), self.root],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode == 0, accepted, run.stderr)
        if accepted:
            self.assertIn('B=(10.0, 12.0, 16)', run.stdout)
        else:
            self.assertEqual(run.stdout, '')

    def test_all_boots_required(self):
        self.check_report(True)
        (self.root / 'B-2.exit').unlink()
        self.check_report(False)

    def test_last_boot_failure_is_not_a_latency(self):
        path = self.root / 'R-2.samples'
        path.write_text(path.read_text().replace('n=128 p50=10 p99=12 max=16', 'error=12 completed=70', 1))
        self.check_report(False)

    def test_conflicting_status_or_cpu_count_refused(self):
        path = self.root / 'L-2.serial.log'
        text = path.read_text()
        path.write_text(text + 'gap-linux: child-status=3\n')
        self.check_report(False)
        path.write_text(text.replace('cpus=8', 'cpus=4'))
        self.check_report(False)

    def test_second_reap_refused(self):
        path = self.root / 'B-2.debug.log'
        path.write_text(path.read_text() * 2)
        self.check_report(False)


if __name__ == '__main__':
    unittest.main()
