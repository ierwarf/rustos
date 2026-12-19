"""Fail-closed display of same-guest nanosecond timestamp differences."""
import csv
import sys
from collections import defaultdict
from pathlib import Path

ORDER=(0,1,3,2,1,2,0,3,2,3,1,0,3,0,2,1)
PAIR=((0,0),(0,1),(1,0),(1,1))
BEGIN="BEGIN p2 clock=guest_clock_monotonic_syscall blocks=16 warmup_per_block=32 samples_per_block=256"
HEADER="block,placement,reader_cpu,writer_cpu,seq,before_wait_ns,before_write_ns,after_write_ns,after_wait_ns"
END="END p2 samples=4096"

def require(ok, why):
    if not ok:
        raise SystemExit(why)

def report(rows):
    durations=[sorted(r[3]-r[1] for r in rows), sorted(r[2]-r[1] for r in rows), sorted(r[3]-r[2] for r in rows)]
    def q(values):
        return "/".join(str(values[(len(values)*p+99)//100-1]) for p in (50,95,99,100))
    return (f"n={len(rows)} write_entry_to_event={q(durations[0])} writer_bracket={q(durations[1])} "
            f"signed_event_minus_write_return={q(durations[2])} reader_first={sum(v<0 for v in durations[2])} "
            f"writer_before_wait_bracket={sum(r[1]<=r[0] for r in rows)}")

require(len(sys.argv)==2,"usage: report.py <one complete guest log>")
lines=Path(sys.argv[1]).read_text().splitlines()
yield_mode=bool(lines) and lines[0]==BEGIN.replace("BEGIN p2 ","BEGIN p2y ")
if yield_mode:
    PAIR=((0,0),(0,0),(1,1),(1,1))
    BEGIN=BEGIN.replace("BEGIN p2 ","BEGIN p2y ")
    END=END.replace("END p2 ","END p2y ")
def placement(p):
    return f"reader/writer={PAIR[p]}"+(f" post-write-yield={p&1}" if yield_mode else "")
require(len(lines)==4099 and lines[0]==BEGIN and lines[1]==HEADER and lines[-1]==END,
        "missing, duplicate, malformed or truncated cohort")
by_pair=defaultdict(list)
by_block=defaultdict(list)
for index,line in enumerate(csv.reader(lines[2:-1])):
    require(len(line)==9,"malformed CSV row")
    block,p,reader,writer,seq,wi,bi,bo,wo=map(int,line)
    require(block==index//256 and seq==index%256 and p==ORDER[block]
            and (reader,writer)==PAIR[p],"bad placement/order/sample sequence")
    require(0<wi<=wo and 0<bi<=bo and bi<=wo,"invalid common-clock causal brackets")
    by_pair[p].append((wi,bi,bo,wo))
    by_block[block].append((wi,bi,bo,wo))

print("nanoseconds p50/p95/p99/max; signed cross-return is not runnable delay")
for p,pair in enumerate(PAIR):
    print(placement(p),report(by_pair[p]))
for block,p in enumerate(ORDER):
    print(f"block={block} position={block%4} {placement(p)}",report(by_block[block]))
