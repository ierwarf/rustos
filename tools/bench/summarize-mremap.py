from pathlib import Path
import re,sys
root=Path(sys.argv[1])
for side in "LR":
    p=root/f"{side}-1"
    assert p.with_suffix(".exit").read_text().strip()=="0",p
    if side=="L":
        data=p.with_suffix(".serial.log").read_text()
        assert data.splitlines().count("gap-linux: child-status=0")==1
    else:
        data=p.with_suffix(".samples").read_text()
        boot=p.with_suffix(".debug.log").read_text(errors="replace")
        assert len(re.findall(r"runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?=\s|\||$)",boot))==1
    rows=[x for x in data.splitlines() if x.startswith("mremap-probe: ")]
    assert len(rows)==14 and rows[0]=="mremap-probe: begin v=1" and rows[-1]=="mremap-probe: end cases=12",p
    cases=[(n,m,r) for n in (8192,524288,16777216) for m in ("inplace","move") for r in (0,1)]
    for (size,mode,resident),line in zip(cases,rows[1:-1],strict=True):
        prefix=f"mremap-probe: case old={size} mode={mode} resident={resident}"
        m=re.fullmatch(prefix+r" n=128 p50=(\d+) p99=(\d+) max=(\d+)",line)
        if m:
            values=list(map(int,m.groups()))
            assert 0<values[0]<=values[1]<=values[2],line
            print(side,size,mode,resident,"p50/p99/max_us =",*[round(x/1e3,3) for x in values])
            continue
        m=re.fullmatch(prefix+r" error=(\d+) completed=(\d+)",line)
        assert m and side=="R" and 0<=int(m[2])<128,line
        print(side,size,mode,resident,"not comparable, errno",m[1],"completed before failure",m[2])
