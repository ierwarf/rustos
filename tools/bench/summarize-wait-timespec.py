"""Accept complete like-topology raw wait cohorts; report p50/p99/true max."""
import argparse
from collections import defaultdict
from pathlib import Path
from statistics import median
import re,sys
if not __debug__:
    raise SystemExit("This verifier requires Python assertions; disable -O/PYTHONOPTIMIZE")
parser=argparse.ArgumentParser()
parser.add_argument('output',type=Path)
parser.add_argument('--boots',type=int,choices=(1,3),default=1)
parser.add_argument('--reference',action='store_true')
args=parser.parse_args()
root=args.output
rounds=args.boots
arms=('B','R','L') if args.reference else ('R','L')
all_rows=defaultdict(list)
for b in range(1,rounds+1):
    for a in arms:
        name=root/f'{a}-{b}'
        assert name.with_suffix('.exit').read_text().strip()=='0'
        if a=='L':
            raw=name.with_suffix('.serial.log').read_text(errors='replace')
            assert raw.splitlines().count('gap-linux: child-status=0')==1
            assert raw.splitlines().count('gap-linux: affinity-cpus=8')==1
        else:
            raw=name.with_suffix('.samples').read_text()
            debug=name.with_suffix('.debug.log').read_text(errors='replace')
            assert len(re.findall(r'runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?:\s|\||$)',debug))==1
        lines=[l for l in raw.splitlines() if l.startswith('wait-timespec: ')]
        assert len(lines)==14 and lines[0]=='wait-timespec: begin v=1 cases=12 n=128 cpu=1'
        assert lines[-1]=='wait-timespec: end samples=1536'
        expected=[(m,d) for m in range(3) for d in (0,50000,250000,1000000)]
        for l,key in zip(lines[1:-1],expected,strict=True):
            row=re.fullmatch(r'wait-timespec: mode=(\d+) request=(\d+) p50=(\d+) p99=(\d+) max=(\d+)',l)
            assert row
            m,d,p50,p99,mx=map(int,row.groups())
            assert (m,d)==key and d<=p50<=p99<=mx
            all_rows[(m,d,a)].append((p50,p99,mx))
for m,d in expected:
    print(f'mode={m} request={d} median-p50/p99/worst-max ns:',
          {a:(median(v[0] for v in all_rows[m,d,a]),median(v[1] for v in all_rows[m,d,a]),max(v[2] for v in all_rows[m,d,a])) for a in arms})
