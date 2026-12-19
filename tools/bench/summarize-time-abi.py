#!/usr/bin/env python3
"""Check one same-topology time-ABI pilot pair and report per-guest cycles/NS."""
from pathlib import Path
import sys

CLOCKS = "mono mono_raw mono_coarse real real_coarse boot thread_cpu proc_cpu".split()
CASES=[("control","stamp"),("control","pid")]
for index,name in enumerate(CLOCKS):
    CASES += [(name,m) for m in (("raw","libc") if index%2 else ("libc","raw"))]
KEYS = "p50 p95 p99 max".split()

def need(condition,message):
    if not condition:
        raise ValueError(message)

def row(line,expect):
    _, kind, *words = line.split()
    need(kind==expect,f"expected {expect}: {line}")
    result={}
    for word in words:
        key, val=word.split("=",1)
        need(key not in result,f"duplicate {key}")
        result[key]=val
    return result

def parse(data, cpus, require_accounting=False):
    lines=[line for line in data.splitlines() if line.startswith("timeabi: ")]
    need(len(lines)==len(CASES)+3,"missing/duplicate time ABI rows")
    h=row(lines[0],"begin")
    hz,lower,upper = (int(h[k]) for k in ("hz","hz_min","hz_max"))
    need(int(h["v"])==1 and int(h["cpus"])==cpus and int(h["cpu"])==(1 if cpus>1 else 0) and
         1000000<=lower<=hz<=upper<=lower+lower//20 and h["vdso"] in ("0","1"),
         "bad topology, calibration, or auxv marker")
    need(row(lines[-1],"end")=={"ok":"1"},"time ABI fixture did not succeed")
    results={}
    for line,expected in zip(lines[1:-2],CASES,strict=True):
        f=row(line,"case")
        values=[int(f[k]) for k in KEYS]
        need((f["name"],f["method"])==expected and
             values==sorted(values) and min(values)>0 and
             int(f["n"])==4096 and not int(f["errors"]) and not int(f["migrated"]),
             f"bad case {line}")
        results[expected]=values
    a={k:int(v) for k,v in row(lines[-2],"accounting").items()}
    need(a.keys()=={"worker_ns","thread_ns","process_ns","usage_ns","times_ticks","times_hz"} and
         min(a.values())>=0 and a["worker_ns"]>=20_000_000 and a["times_hz"]>0,
         "incomplete process CPU accounting fixture")
    tick_ns=1_000_000_000 // a["times_hz"]
    correct=(a["process_ns"]+100_000>=a["worker_ns"] and a["usage_ns"]+100_000>=a["worker_ns"]
             and (a["times_ticks"]+1)*tick_ns>=a["worker_ns"])
    if require_accounting:
        need(correct,"Linux CPU accounting lost the joined worker's observed execution")
    return h,results,a,correct

def main():
    d=Path(sys.argv[1])
    cpus=int(sys.argv[2]) if len(sys.argv)>2 else 8
    for side in "LR":
        p=d/f"{side}-1"
        need(p.with_suffix(".exit").read_text().strip()=="0",f"{side}: guest wrapper failed")
        if side=="L":
            lines=p.with_suffix(".serial.log").read_text(errors="replace").splitlines()
            for marker in ("gap-linux: child-status=0",f"gap-linux: affinity-cpus={cpus}"):
                need(lines.count(marker)==1,f"Linux missing exact marker {marker}")
        else:
            text=p.with_suffix(".debug.log").read_bytes()
            need(text.count(b"status=0x0 (exit(0)) desktop_id=perfmore.desktop ")==1,
                 "RustOS missing exact successful child")
        h, samples, accounting, correct=parse(p.with_suffix(".samples").read_text(),cpus,side=="L")
        print(f"{side}: pinned CPU {h['cpu']}, TSC {float(h['hz'])/1e9:.4f} GHz (guest estimate), ELF auxv vDSO={h['vdso']}")
        print(f"{side}: joined worker accounting={accounting}; includes worker across APIs={correct}")
        for (name, method), v in samples.items():
            ns=[(x*1e9)/int(h["hz"]) for x in v]
            print(f"{side} {name}/{method}: {v} TSC ticks; " +
                  "/".join(f"{x:.1f}" for x in ns) + " ns (p50/p95/p99/max, bracket included)")
    return 0

if __name__=="__main__":
    try:
        sys.exit(main())
    except (KeyError,OSError,ValueError) as error:
        sys.exit(str(error))
