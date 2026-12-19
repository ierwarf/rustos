"""Validate paired 128-sample anonymous fork and COW phases."""
from pathlib import Path
import re,sys
root=Path(sys.argv[1]); result={}; corpus=None
for side in ('L','R'):
    p=root/f'{side}-1'
    assert p.with_suffix('.exit').read_text().strip()=='0'
    if side=='L':
        raw=p.with_suffix('.serial.log').read_text()
        assert raw.splitlines().count('gap-linux: child-status=0')==1
        assert raw.splitlines().count('gap-linux: affinity-cpus=8')==1
    else:
        raw=p.with_suffix('.samples').read_text()
        debug=p.with_suffix('.debug.log').read_text(errors='replace')
        assert len(re.findall(r'runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?:\s|\||$)',debug))==1
    rows=[l for l in raw.splitlines() if l.startswith('cow-fork: ')]
    assert len(rows)==26 and rows[-1]=='cow-fork: end cases=24'
    start=re.fullmatch(r'cow-fork: begin v=([134]) n=128 cpu=1',rows[0])
    assert start,rows[0]
    version=int(start[1])
    assert corpus is None or corpus==version, "unmatched measurement revisions"
    corpus=version
    if version in (3,4):
        from collections import Counter
        phase=[]
        for text in raw.splitlines():
            if text.startswith('cow-phase: '):
                match=re.fullmatch(r'cow-phase: bytes=(\d+) resident=([01]) idx=(\d+) fork_wall=(\d+) fork_cpu=(\d+) child_entry=(\d+) sweep_wall=(\d+) sweep_cpu=(\d+) start=(\d+) end=(\d+) pid=(\d+) birth_cpu=(\d+)',text)
                assert match,text
                phase.append(tuple(map(int,match.groups())))
        shape=[(b,r,i) for b in (4096,1048576,16777216) for r in range(2) for i in range(128)]
        assert [x[:3] for x in phase]==shape
        assert len({x[10] for x in phase})==len(phase)
        assert all(x[10]>0 and 0<=x[11]<8 and x[9]-x[8]==x[6] for x in phase)
        print(side, 'child birth CPU counts', dict(sorted(Counter(x[11] for x in phase).items())))
    keys=[(b,r,m) for b in (4096,1048576,16777216) for r in range(2) for m in range(4)]
    for row,key in zip(rows[1:-1],keys,strict=True):
        v=re.fullmatch(r'cow-fork: bytes=(\d+) resident=([01]) metric=(\d) p50=(\d+) p99=(\d+) max=(\d+)',row)
        assert v,row
        b,r,m,p50,p99,mx=map(int,v.groups())
        assert (b,r,m)==key and 0<p50<=p99<=mx
        result[side,key]=(p50,p99,mx)
for k in keys:
    print(f'{k} p50/p99/max ns Linux={result["L",k]} RustOS={result["R",k]}')
