#!/usr/bin/env python3
"""Validate first-touch probe transcripts without pooling VM boots."""
import argparse
from pathlib import Path
import re
from statistics import median

N = 4096
MODES = ("sparse4k", "sequential")
CASES = [(mode, phase) for mode in MODES for phase in ("cold", "warm")]
BEGIN = re.compile(r"gap-info: firsttouch: begin v=1 pid=([1-9][0-9]*) online=([1-9][0-9]*) pages=4096")
SETUP = re.compile(r"gap-info: firsttouch: setup case=(sparse4k|sequential) bytes=([0-9]+) setup_ns=([0-9]+)")
RESULT = re.compile(r"gap-info: firsttouch: case=([a-z0-9]+)-(cold|warm) n=4096 p50_ns=([0-9]+) p95_ns=([0-9]+) p99_ns=([0-9]+) max_ns=([0-9]+) ge_50us=([0-9]+) ge_1ms=([0-9]+) sweep_ns=([0-9]+)")
NT = re.compile(r"runtimed: reaped child pid=([1-9][0-9]*) status=0x0 \(exit\(0\)\) desktop_id=perfmore\.desktop")

def decode(payload, cpus):
    lines = payload.splitlines()
    if len(lines)!=10 or lines[0]!="gap: begin" or lines[-2:]!=["gap-info: firsttouch: end v=1 ok=1","gap: done"]:
        raise ValueError("incorrect first-touch markers or line count")
    start=BEGIN.fullmatch(lines[1])
    if not start or int(start[2])!=cpus:
        raise ValueError("reported CPU count differs from the benchmark target")
    summary={}
    for i,mode in enumerate(MODES):
        j=2+i*3
        shape=SETUP.fullmatch(lines[j])
        want=N*4096*(2 if mode=="sparse4k" else 1)
        if shape is None or shape[1]!=mode or int(shape[2])!=want or int(shape[3])<=0:
            raise ValueError("wrong first-touch geometry or setup time")
        for k,phase in enumerate(("cold","warm")):
            case=RESULT.fullmatch(lines[j+1+k])
            if case is None or case.groups()[:2]!=(mode,phase):
                raise ValueError("missing or reordered first-touch result")
            p50,p95,p99,maximum,g50,g1,sweep=map(int,case.groups()[2:])
            if not (0<=p50<=p95<=p99<=maximum<=sweep and 0<=g1<=g50<=N and sweep>0):
                raise ValueError("invalid distribution")
            for threshold,count in ((50_000,g50),(1_000_000,g1)):
                for percentile,value in ((50,p50),(95,p95),(99,p99),(100,maximum)):
                    rank=(percentile*N+99)//100
                    if (value>=threshold)!=(count>=N-rank+1):
                        raise ValueError("threshold counts disagree with quantiles")
            summary[(mode,phase)]=(p50,p95,p99,maximum,g50,g1,sweep)
    return start[1],summary

def collect(folder,side,cpus):
    accepted=[]
    for f in sorted(folder.glob(side+"-*.samples")):
        try:
            if f.with_suffix(".exit").read_text().strip()!="0":
                raise ValueError("nonzero VM runner exit")
            pid,data=decode(f.read_text(),cpus)
            suffix=".serial.log" if side=="L" else ".debug.log"
            log=f.with_suffix(suffix).read_text(errors="replace")
            if side=="L":
                if log.replace("\r","").splitlines().count("gap-linux: child-status=0")!=1:
                    raise ValueError("Linux child exit not verified")
            elif NT.findall(log).count(pid)!=1:
                raise ValueError("exact RustOS child exit not verified")
            print(f.stem,data)
            accepted.append(data)
        except (OSError,ValueError) as e:
            print("Rejected",f.name,str(e))
    return accepted

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root",type=Path)
    parser.add_argument("cpus",type=int,choices=[1,8])
    a=parser.parse_args()
    if (a.root/"probe-kind.txt").read_text().strip()!="pager-first-touch":
        parser.error("not a first-touch collection")
    groups={k:collect(a.root,l,a.cpus) for k,l in (("Linux","L"),("RustOS","R"),("RustOS reference","B"))}
    for name,runs in groups.items():
        if len(runs)<2:
            continue
        print(name,len(runs),"accepted runs; per-boot medians for p50/p99/max ns:")
        for ident in CASES:
            print(ident, *(int(median(run[ident][index] for run in runs)) for index in (0,2,3)))
    if not any(groups.values()):
        parser.error("no accepted runs")

if __name__=="__main__":
    main()
