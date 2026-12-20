from collections import defaultdict
from pathlib import Path
from statistics import median
import argparse
import re

if not __debug__:
    raise SystemExit("This verifier requires Python assertions; disable -O/PYTHONOPTIMIZE")
cli = argparse.ArgumentParser(description="Compare accepted Unix socket ancillary-data timings.")
cli.add_argument("root", type=Path)
cli.add_argument("boots", type=int)
cli.add_argument("--reference", action="store_true", help="also require signed RustOS reference boots")
args = cli.parse_args()
if args.boots < 1:
    cli.error("boots must be positive")
root, boots = args.root, args.boots
sides = "BRL" if args.reference else "RL"
rows = defaultdict(list)
cases=[(kind,rights,bytes_,op) for kind in ("stream","seqpacket")
       for rights,bytes_ in ((0,1),(0,128),(1,1),(8,1),(32,1)) for op in ("send","recv")]
for i in range(1,boots+1):
    for side in sides:
        p=root/f"{side}-{i}"
        assert p.with_suffix(".exit").read_text().strip()=="0",p
        if side=="L":
            data=p.with_suffix(".serial.log").read_text()
            assert data.splitlines().count("gap-linux: child-status=0")==1,p
        else:
            data=p.with_suffix(".samples").read_text()
            log=p.with_suffix(".debug.log").read_text(errors="replace")
            assert len(re.findall(r"runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?=\s|\||$)",log))==1,p
        v=[x for x in data.splitlines() if x.startswith("unix-rights: ")]
        assert len(v)==22 and v[0]=="unix-rights: begin v=1" and v[-1]=="unix-rights: end cases=20",p
        for (kind,rights,bytes_,op),s in zip(cases,v[1:-1],strict=True):
            m=re.fullmatch(fr"unix-rights: case type={kind} rights={rights} bytes={bytes_} op={op} n=1024 p50=(\d+) p99=(\d+) max=(\d+)",s)
            assert m,(p,s)
            a,b,c=map(int,m.groups())
            assert 0<a<=b<=c,(p,s)
            rows[side,kind,rights,bytes_,op].append((a,b,c))
for case in cases:
    for side in sides:
        r=rows[(side,*case)]
        print(side,*case, f"p50/p99/max_us={median(x[0] for x in r)/1e3:.3f}/{median(x[1] for x in r)/1e3:.3f}/{max(x[2] for x in r)/1e3:.3f}",f"boots={boots}")
