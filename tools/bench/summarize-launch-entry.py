from pathlib import Path
import re
import sys

if not __debug__:
    raise SystemExit("This verifier requires Python assertions; disable -O/PYTHONOPTIMIZE")
root=Path(sys.argv[1])
expected_bytes=(root/"data/apps/perfmore/perfmore.elf").stat().st_size
kind=(root/"probe-kind.txt").read_text().strip()
assert kind in ("launch-entry","launch-entry-fat")
fs="fat" if kind.endswith("-fat") else "tmpfs"
for side in "LR":
    base=root/(side+"-1")
    assert base.with_suffix(".exit").read_text().strip()=="0"
    if side=="L":
        rows=base.with_suffix(".serial.log").read_text(errors="replace").splitlines()
        for key in ["gap-linux: affinity-cpus=8","gap-linux: child-status=0"]:
            assert rows.count(key)==1,key
    else:
        info=base.with_suffix(".debug.log").read_text(errors="replace")
        assert len(re.findall(r"runtimed: reaped child pid=\d+ status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop(?:\s|\|)",info))==1
        rows=base.with_suffix(".samples").read_text(errors="replace").splitlines()
    rows=[r for r in rows if r.startswith("launch-probe: ")]
    assert len(rows) in (10,11) and rows[-1]=="launch-probe: end samples=256"
    version=1 if len(rows)==10 else 2
    suffix=r" first_exec_span_ns=(\d+)" if version==2 else ""
    head=re.fullmatch(rf"launch-probe: begin v={version} fs={fs} n=128 warm=4 bytes={expected_bytes} first_exec_ns=(\d+)" + suffix,rows[0])
    assert head and int(head[1])>0
    print(f"{side}: first launch from newly staged executable {int(head[1])/1e6:.4f}ms")
    order=[(a,b) for a in ("fork","exec") for b in ("fork-return","child-entry","receipt","reaped")]
    if version==2:
        assert 0<int(head[2])<=int(head[1])
        print(f"{side}: first pre-exec to app entry {int(head[2])/1e6:.4f}ms")
        order.append(("exec","exec-span"))
    for row,(a,b) in zip(rows[1:-1],order,strict=True):
        hit=re.fullmatch(rf"launch-probe: case mode={a} metric={b} p50=(\d+) p95=(\d+) p99=(\d+) max=(\d+)",row)
        assert hit, row
        units=list(map(int,hit.groups()))
        assert units==sorted(units) and units[0]>0
        print(f"{side} {a}/{b}: " + " / ".join(f"{t/1e3:.3f}" for t in units) + " us (p50/p95/p99/max)")
