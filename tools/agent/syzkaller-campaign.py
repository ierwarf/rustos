#!/usr/bin/env python3
"""Persistent multi-epoch syzkaller campaign runner for RustOS KVM guests.

Runs bounded RustOS KVM + Linux DVM + syz-manager epochs while preserving each
lane's `corpus.db` across restarts, alternating clean epochs with runtime
`RUSTOS_FAULTS` fault-injection epochs, and capturing self-contained finding
bundles on crashes, panics, timeouts, or domain anomalies.

Note on syzkaller `type: "none"`:
  syz-manager sets `VMLess = true` and disables its built-in `reproLoop` when
  `type == "none"` (build/syzkaller/pkg/mgrconfig/load.go:224-226), and
  `cargo xtask kvm-smoke` serializes on `build/kvm/launch.lock`. This runner
  therefore runs one persistent VM campaign at a time, automatically restarts
  between epochs or after failures, and saves full logs + corpus snapshots +
  exact replay commands for every finding.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SYZ_ROOT = REPO_ROOT / "build" / "syzkaller"
SYZ_MANAGER = SYZ_ROOT / "bin" / "syz-manager"
DEFAULT_OS_DISK = SYZ_ROOT / "rustos-syz.img"
DEFAULT_CAMPAIGNS_DIR = SYZ_ROOT / "campaigns"
USER_OS_DISK = Path.home() / ".local" / "share" / "rustos-disks" / "os.img"

# Exact closed set from libs/rustos-fault-injection/src/lib.rs.
REGISTERED_FAULT_POINTS = frozenset({
    "alloc.frame",
    "block.flush",
    "block.read",
    "block.write",
    "display.present",
    "display.provider.register",
    "handle.commit",
    "handle.reserve",
    "ipc.endpoint.enqueue",
    "ipc.endpoint.reply",
    "kernel.stack.guard_fault",
    "process.spawn",
    "rootd.memory.census",
    "waitset.register",
})

FAULT_LOCATION_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")


@dataclass(frozen=True)
class LaneSpec:
    name: str
    config_path: Path
    pool_mode: str | None = None
    dvm_out: str | None = None
    fault_rules: tuple[str, ...] = ()
    fsck_oracle: bool = False


DEFAULT_LANES: dict[str, LaneSpec] = {
    "virtgpu-exec": LaneSpec(
        name="virtgpu-exec",
        config_path=SYZ_ROOT / "round52-virtgpu-exec.cfg",
        fault_rules=(
            "handle.reserve=rate:1;waitset.register=rate:6",
            "ipc.endpoint.enqueue=rate:2;ipc.endpoint.reply=rate:1",
            "display.present=drop-every:50;alloc.frame=rate:1",
        ),
    ),
    "amdgpu-pool": LaneSpec(
        name="amdgpu-pool",
        config_path=SYZ_ROOT / "round53-amdgpu-pool.cfg",
        pool_mode="sim",
        dvm_out="out-sim",
        fault_rules=(
            "handle.reserve=rate:1;handle.commit=rate:1",
            "waitset.register=rate:6;ipc.endpoint.reply=rate:1",
            "alloc.frame=rate:1;display.present=drop-every:50",
        ),
    ),
    "net-epoll": LaneSpec(
        name="net-epoll",
        config_path=SYZ_ROOT / "round54-net-epoll.cfg",
        fault_rules=(
            "ipc.endpoint.enqueue=rate:1;ipc.endpoint.reply=rate:1;waitset.register=rate:2",
            "handle.reserve=rate:1;process.spawn=rate:4",
        ),
    ),
    "fat-rw": LaneSpec(
        name="fat-rw",
        config_path=SYZ_ROOT / "round55-fat-rw.cfg",
        fsck_oracle=True,
        fault_rules=(
            "block.read=drop-every:200;block.write=drop-every:200;block.flush=drop-every:100",
            "handle.reserve=rate:1;block.write=rate:4",
        ),
    ),
    "linux-ext": LaneSpec(
        name="linux-ext",
        config_path=SYZ_ROOT / "round58-linux-extended.cfg",
        fsck_oracle=True,
        fault_rules=(
            "handle.reserve=rate:1;waitset.register=rate:6;process.spawn=rate:4",
            "ipc.endpoint.enqueue=rate:2;ipc.endpoint.reply=rate:1",
        ),
    ),
    "brokers": LaneSpec(
        name="brokers",
        config_path=SYZ_ROOT / "round59-brokers.cfg",
        fault_rules=(
            "handle.reserve=rate:1;handle.commit=rate:1;ipc.endpoint.reply=rate:1",
            "waitset.register=rate:6;process.spawn=rate:4;rootd.memory.census=rate:10",
        ),
    ),
    "ext-syscalls": LaneSpec(
        name="ext-syscalls",
        config_path=SYZ_ROOT / "round60-ext-syscalls.cfg",
        fault_rules=(
            "handle.reserve=rate:1;waitset.register=rate:6",
            "ipc.endpoint.enqueue=rate:2;ipc.endpoint.reply=rate:1",
        ),
    ),
    "inet-netlink": LaneSpec(
        name="inet-netlink",
        config_path=SYZ_ROOT / "round61-inet-netlink.cfg",
        fault_rules=(
            "ipc.endpoint.enqueue=rate:1;ipc.endpoint.reply=rate:1;waitset.register=rate:4",
            "handle.reserve=rate:1;process.spawn=rate:4",
        ),
    ),
    "unrestricted": LaneSpec(
        name="unrestricted",
        config_path=SYZ_ROOT / "round62-unrestricted.cfg",
        fsck_oracle=True,
        fault_rules=(
            "handle.reserve=rate:1;waitset.register=rate:6;process.spawn=rate:4",
            "ipc.endpoint.enqueue=rate:2;ipc.endpoint.reply=rate:1;alloc.frame=rate:1",
        ),
    ),
    "threads-signals": LaneSpec(
        name="threads-signals",
        config_path=SYZ_ROOT / "round63-threads-signals.cfg",
        fault_rules=(
            "process.spawn=rate:4;handle.reserve=rate:1;waitset.register=rate:4",
            "alloc.frame=rate:1;ipc.endpoint.reply=rate:1;rootd.memory.census=rate:10",
        ),
    ),
}

CRITICAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("kernel_panic", re.compile(r"(?i)\bkernel panic\b|\bpanicked at\b|!PANIC\b")),
    ("heap_corruption", re.compile(r"(?i)heap corruption|WriteAfterFree|TailCanaryOverwritten|SlackOverwritten")),
    ("debug_oracle_assert", re.compile(r"(?i)debug-oracle:.*(?:>|panic|fail|mismatch)")),
    ("quiesce_or_group_exit_timeout", re.compile(r"sibling-quiesce-timeout|process-teardown-skipped-quiesce-timeout|group exit timed out")),
    ("tlb_ack_liveness_timeout", re.compile(r"tlb-ack-liveness-timeout")),
    ("lockdep_invariant", re.compile(r"lockdep invariant|lock order inversion|spin_budget")),
    ("deadlock_or_hang", re.compile(r"(?i)deadlock detected|soft lockup|hung task")),
    ("oops_or_bug", re.compile(r"\bOops:|\bBUG:")),
    ("double_or_triple_fault", re.compile(r"(?i)\b(double|triple) fault\b")),
    ("uiserver_panic", re.compile(r"(?i)uiserver.*panic")),
    ("signal_abort", re.compile(r"\bsignal\(6\)|\bexit\(6\)")),
    ("dvm_display_not_ready", re.compile(r"dvm-display-ready=false")),
)

WARN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("virtio_gpu_error", re.compile(r"virtio_gpu.*\*ERROR\*|response 0x1203")),
    ("storaged_bulk_unknown", re.compile(r"bulk write outcome unknown")),
    ("cpu_exception", re.compile(r"!EX:")),
    ("syzfail", re.compile(r"SYZFAIL:")),
    ("ntfuzz_error", re.compile(r"ntfuzz-err")),
)

EXEC_LINE_RE = re.compile(r"exec total=(\d+)")
CORPUS_LINE_RE = re.compile(r"corpus=(\d+)")
COVER_LINE_RE = re.compile(r"\bcov(?:er(?:age)?)?=(\d+)")
SIGNAL_LINE_RE = re.compile(r"signal=(\d+)")


def validate_fault_rule(spec: str) -> None:
    """Validate one `location=action` entry against RustOS's closed fault grammar."""
    spec = spec.strip()
    if not spec:
        raise ValueError("fault rule is empty")
    if "=" not in spec:
        raise ValueError(f"fault rule must be location=action: {spec!r}")
    location, action = spec.split("=", 1)
    location = location.strip()
    action = action.strip()
    if not location or not FAULT_LOCATION_RE.match(location):
        raise ValueError(f"invalid fault location: {location!r}")
    if location not in REGISTERED_FAULT_POINTS:
        raise ValueError(f"unknown fault point: {location!r}")
    if action in ("fail", "off"):
        return
    if action.startswith("drop-every:"):
        num = _parse_uint(action.removeprefix("drop-every:"), action)
        if num == 0:
            raise ValueError(f"drop-every requires N >= 1: {action!r}")
        return
    if action.startswith("fail-after:"):
        _parse_uint(action.removeprefix("fail-after:"), action)
        return
    if action.startswith("rate:"):
        num = _parse_uint(action.removeprefix("rate:"), action)
        if num > 1000:
            raise ValueError(f"rate permille must be in 0..=1000: {action!r}")
        return
    raise ValueError(f"unsupported fault action: {action!r}")


def _parse_uint(text: str, raw: str) -> int:
    if not text.isdigit():
        raise ValueError(f"invalid numeric argument in fault action: {raw!r}")
    return int(text)


def validate_fault_spec(spec: str) -> str:
    """Validate a semicolon-separated `RUSTOS_FAULTS` string and reject duplicates."""
    seen: set[str] = set()
    rules = [item.strip() for item in spec.split(";") if item.strip()]
    if not rules:
        raise ValueError("RUSTOS_FAULTS specification contains no rules")
    for rule in rules:
        validate_fault_rule(rule)
        location = rule.split("=", 1)[0].strip()
        if location in seen:
            raise ValueError(f"duplicate fault point {location!r} in {spec!r}")
        seen.add(location)
    return ";".join(rules)


def select_fault_rules(
    lane: LaneSpec,
    lane_epoch_index: int,
    fault_every: int,
    custom_faults: tuple[str, ...],
) -> str | None:
    """Return the `RUSTOS_FAULTS` string for this epoch, or None for clean fuzzing."""
    if fault_every <= 0:
        return None
    if lane_epoch_index % fault_every != (fault_every - 1):
        return None
    pool = custom_faults if custom_faults else lane.fault_rules
    if not pool:
        return None
    fault_slot = lane_epoch_index // fault_every
    return validate_fault_spec(pool[fault_slot % len(pool)])


def build_manager_config(
    base_cfg: dict[str, Any],
    workdir: Path,
    http_port: int,
    rpc_port: int,
    procs: int,
) -> dict[str, Any]:
    """Build a persistent `type: none` syz-manager config derived from `base_cfg`."""
    cfg = dict(base_cfg)
    cfg["workdir"] = str(workdir)
    cfg["http"] = f"127.0.0.1:{http_port}"
    cfg["rpc"] = f"127.0.0.1:{rpc_port}"
    cfg["type"] = "none"
    cfg["reproduce"] = False
    cfg["sandbox"] = "none"
    cfg["cover"] = True
    cfg["procs"] = procs
    return cfg


def build_kvm_env(
    base_env: dict[str, str],
    lane: LaneSpec,
    memory_mib: int,
    profile: str,
    fault_rules: str | None,
    run_dir: Path | None = None,
) -> dict[str, str]:
    """Construct the environment for `cargo xtask kvm-smoke --no-build`."""
    env = dict(base_env)
    env["RUSTOS_PROFILE"] = profile
    env["KVM_RUSTOS_MEMORY_MIB"] = str(memory_mib)
    if run_dir is not None:
        env["KVM_RUN_DIR"] = str(run_dir)
    if lane.dvm_out:
        env["RUSTOS_DVM_OUT"] = lane.dvm_out
    if lane.pool_mode:
        env["RUSTOS_DVM_GPU_POOL_MODE"] = lane.pool_mode
    if fault_rules:
        env["RUSTOS_FAULT_INJECTION"] = "1"
        env["RUSTOS_FAULTS"] = fault_rules
    else:
        env.pop("RUSTOS_FAULT_INJECTION", None)
        env.pop("RUSTOS_FAULTS", None)
    return env


def run_fat32_fsck_oracle(os_disk: Path, work_dir: Path) -> list[dict[str, str]]:
    """Run read-only `fsck.fat -n` over every FAT32 GPT partition in `os_disk`.

    Active only when the full-debug oracle gate is enabled (`profile == "fuzz"`).
    Copies each partition into a temporary file, checks it with `fsck.fat -n`,
    and unlinks the copy immediately so `os_disk` is never modified.
    """
    fsck = shutil.which("fsck.fat")
    if not fsck:
        return []
    findings: list[dict[str, str]] = []
    # Fixed RustOS GPT layout check: probe FAT32 BPB signatures via sfdisk/fdisk fallback.
    sfdisk = shutil.which("sfdisk")
    if not sfdisk:
        return []
    listed = subprocess.run(
        [sfdisk, "-d", str(os_disk)],
        capture_output=True,
        text=True,
        check=False,
    )
    if listed.returncode != 0:
        return []
    part_re = re.compile(r"start=\s*(\d+),\s*size=\s*(\d+)")
    for idx, line in enumerate(listed.stdout.splitlines(), start=1):
        m = part_re.search(line)
        if not m:
            continue
        start_sec, size_sec = int(m.group(1)), int(m.group(2))
        if size_sec == 0:
            continue
        with os_disk.open("rb") as f:
            f.seek(start_sec * 512)
            boot = f.read(512)
        if len(boot) < 90 or boot[82:90] != b"FAT32   ":
            continue
        tmp_part = work_dir / f".fsck-part{idx}.img"
        try:
            subprocess.run(
                [
                    "dd",
                    f"if={os_disk}",
                    f"of={tmp_part}",
                    "bs=1M",
                    f"skip={start_sec // 2048}",
                    f"count={(size_sec + 2047) // 2048}",
                    "conv=sparse",
                    "status=none",
                ],
                check=False,
                timeout=60,
            )
            checked = subprocess.run(
                [fsck, "-n", str(tmp_part)],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            if checked.returncode != 0:
                sample = (checked.stdout + "\n" + checked.stderr).strip().splitlines()[:3]
                findings.append({
                    "severity": "warn",
                    "kind": "fat32_fsck_issue",
                    "source": f"fsck.fat:part{idx}",
                    "sample": " | ".join(sample)[:240],
                })
        except (OSError, subprocess.TimeoutExpired) as exc:
            findings.append({
                "severity": "warn",
                "kind": "fat32_fsck_error",
                "source": f"fsck.fat:part{idx}",
                "sample": str(exc)[:240],
            })
        finally:
            tmp_part.unlink(missing_ok=True)
    return findings


def parse_debug_oracle_deltas(guest_log: str) -> dict[str, Any]:
    """Parse `debug-oracle:` snapshots emitted by full-debug kernels."""
    kv_re = re.compile(r"([a-z_]+)=(\d+)")
    snaps: list[dict[str, int]] = []
    for line in guest_log.splitlines():
        if "debug-oracle:" not in line:
            continue
        _, tail = line.split("debug-oracle:", 1)
        snap = {k: int(v) for k, v in kv_re.findall(tail)}
        if snap:
            snaps.append(snap)
    if not snaps:
        return {}
    first, last = snaps[0], snaps[-1]
    deltas = {
        k: last[k] - first[k]
        for k in ("heap_live", "heap_used", "phys_free", "tasks", "procs", "kmem_ht", "kmem_ep", "kmem_db")
        if k in first and k in last
    }
    return {"snapshots": len(snaps), "first": first, "last": last, "deltas": deltas}


def procs_for_vcpus(max_procs: int, vcpus: int | None) -> int:
    """Scale syzkaller executor procs to vCPUs so small guests don't trip fork limits."""
    if vcpus is None:
        return max_procs
    return min(max_procs, max(2, vcpus * 2))


def detect_exec_stall(syz_log_text: str, min_stuck_ticks: int = 4) -> dict[str, str] | None:
    """Report a stalled syz-manager run when `exec total` freezes for multiple 10s ticks."""
    counts = [int(m.group(1)) for line in syz_log_text.splitlines() if (m := EXEC_LINE_RE.search(line))]
    if len(counts) < min_stuck_ticks:
        return None
    tail = counts[-min_stuck_ticks:]
    if len(set(tail)) == 1 and tail[0] > 0:
        stuck = 0
        for value in reversed(counts):
            if value == tail[0]:
                stuck += 1
            else:
                break
        return {
            "severity": "warn",
            "kind": "syz_exec_stall",
            "source": "syz",
            "sample": f"exec total stuck at {tail[0]} for {stuck} consecutive manager ticks",
        }
    return None


def parse_vcpus_list(spec: str) -> tuple[int, ...]:
    values: list[int] = []
    for raw in spec.split(","):
        text = raw.strip()
        if not text:
            continue
        if not text.isdigit():
            raise ValueError(f"invalid vCPU count: {text!r}")
        count = int(text)
        if not (1 <= count <= 64):
            raise ValueError(f"vCPU count must be in 1..=64: {count}")
        values.append(count)
    if not values:
        raise ValueError("vcpus list is empty")
    return tuple(values)


def select_vcpus(vcpus_list: tuple[int, ...], lane_epoch_idx: int, fault_every: int) -> int:
    """Rotate vCPU counts across epochs without aliasing clean/fault runs."""
    stride = fault_every if fault_every > 1 else 1
    return vcpus_list[(lane_epoch_idx // stride) % len(vcpus_list)]


def build_kvm_command(
    os_disk: Path,
    epoch_seconds: int,
    timeout_seconds: int,
    vcpus: int | None = None,
) -> list[str]:
    cmd = [
        "cargo",
        "xtask",
        "kvm-smoke",
        "--no-build",
        "--dvm-gpu-rpc",
        "--exercise-network",
        "--dvm-network-shmem",
        "--allow-networked-gpu-rpc-lab",
        "--os-disk",
        str(os_disk),
        "--launch-desktop",
        "syzexec.desktop",
        "--hold-seconds",
        str(epoch_seconds),
        "--timeout",
        str(timeout_seconds),
    ]
    if vcpus is not None:
        cmd.extend(["--rustos-vcpus", str(vcpus)])
    return cmd


def parse_syz_metrics(syz_log_text: str) -> dict[str, int]:
    """Extract the latest manager summary counters from `syz-manager` output."""
    metrics = {"exec_total": 0, "corpus": 0, "cover": 0, "signal": 0}
    for line in syz_log_text.splitlines():
        if m := EXEC_LINE_RE.search(line):
            metrics["exec_total"] = int(m.group(1))
        if m := CORPUS_LINE_RE.search(line):
            metrics["corpus"] = int(m.group(1))
        if m := COVER_LINE_RE.search(line):
            metrics["cover"] = int(m.group(1))
        if m := SIGNAL_LINE_RE.search(line):
            metrics["signal"] = int(m.group(1))
    return metrics


def list_crash_entries(workdir: Path) -> set[str]:
    crashes_dir = workdir / "crashes"
    if not crashes_dir.is_dir():
        return set()
    return {
        str(path.relative_to(crashes_dir))
        for path in crashes_dir.rglob("*")
        if path.is_file()
    }


def scan_logs_for_findings(
    guest_log: str,
    dvm_log: str,
    syz_log: str,
    rc: int,
    new_crashes: list[str],
) -> list[dict[str, str]]:
    """Classify critical failures and anomalies across guest, DVM, and manager logs."""
    findings: list[dict[str, str]] = []
    if rc != 0:
        findings.append({
            "severity": "critical",
            "kind": "nonzero_exit",
            "source": "kvm-smoke",
            "sample": f"exit_code={rc}",
        })
    for rel in sorted(new_crashes):
        findings.append({
            "severity": "critical",
            "kind": "syz_crash_dir",
            "source": "workdir/crashes",
            "sample": rel,
        })
    for source, text in (("guest", guest_log), ("dvm", dvm_log), ("syz", syz_log)):
        seen_kinds: set[str] = set()
        for line in text.splitlines():
            for kind, pattern in CRITICAL_PATTERNS:
                if kind not in seen_kinds and pattern.search(line):
                    findings.append({
                        "severity": "critical",
                        "kind": kind,
                        "source": source,
                        "sample": line[:240],
                    })
                    seen_kinds.add(kind)
            for kind, pattern in WARN_PATTERNS:
                if kind not in seen_kinds and pattern.search(line):
                    findings.append({
                        "severity": "warn",
                        "kind": kind,
                        "source": source,
                        "sample": line[:240],
                    })
                    seen_kinds.add(kind)
    return findings


def stop_process_group(proc: subprocess.Popen[str], grace_seconds: float = 5.0) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=grace_seconds)


def format_replay_command(
    env: dict[str, str],
    lane: LaneSpec,
    cmd: list[str],
    fault_rules: str | None,
) -> str:
    parts = [
        f"RUSTOS_PROFILE={env['RUSTOS_PROFILE']}",
        f"KVM_RUSTOS_MEMORY_MIB={env['KVM_RUSTOS_MEMORY_MIB']}",
    ]
    if lane.dvm_out:
        parts.append(f"RUSTOS_DVM_OUT={lane.dvm_out}")
    if lane.pool_mode:
        parts.append(f"RUSTOS_DVM_GPU_POOL_MODE={lane.pool_mode}")
    if fault_rules:
        parts.append("RUSTOS_FAULT_INJECTION=1")
        parts.append(f"RUSTOS_FAULTS='{fault_rules}'")
    return " ".join(parts + cmd)


def validate_os_disk(os_disk: Path) -> None:
    resolved = os_disk.expanduser().resolve()
    if resolved == USER_OS_DISK.resolve():
        raise ValueError(
            f"refusing to fuzz against user OS disk {resolved}; pass a dedicated copy such as {DEFAULT_OS_DISK}"
        )
    if not resolved.is_file():
        raise FileNotFoundError(f"os disk does not exist: {resolved}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run a persistent, fault-injection-rotating RustOS syzkaller campaign."
    )
    parser.add_argument("--campaign", required=True, help="Campaign name under build/syzkaller/campaigns/")
    parser.add_argument(
        "--lanes",
        default="virtgpu-exec,amdgpu-pool,net-epoll,fat-rw",
        help="Comma-separated lane names to rotate across",
    )
    parser.add_argument("--epochs", type=int, default=4, help="Total epochs to run (0 = run until --duration-minutes or --continuous)")
    parser.add_argument("--duration-minutes", type=float, default=0.0, help="Stop launching new epochs after this many minutes (0 = ignore)")
    parser.add_argument("--continuous", action="store_true", help="Run indefinitely until signal or --stop-on-critical")
    parser.add_argument("--vcpus-list", default="8", help="Comma-separated RustOS vCPU counts to rotate per lane (e.g. 1,2,4,8)")
    parser.add_argument("--epoch-seconds", type=int, default=120, help="Hold seconds per guest epoch")
    parser.add_argument("--timeout-margin", type=int, default=60, help="Extra seconds above epoch-seconds before kvm-smoke times out")
    parser.add_argument("--fault-every", type=int, default=2, help="Enable RUSTOS_FAULTS on every Nth epoch per lane (0 = disable)")
    parser.add_argument(
        "--fault-rule",
        action="append",
        default=[],
        help="Optional custom semicolon-separated RUSTOS_FAULTS rule set (repeatable)",
    )
    parser.add_argument("--procs", type=int, default=16, help="syz-manager procs value")
    parser.add_argument("--memory-mib", type=int, default=4096, help="KVM_RUSTOS_MEMORY_MIB")
    parser.add_argument("--profile", default="fuzz", help="RUSTOS_PROFILE (default: fuzz)")
    parser.add_argument("--http-port", type=int, default=56741, help="syz-manager HTTP port")
    parser.add_argument("--rpc-port", type=int, default=33333, help="syz-manager RPC port (must match guest syzexec)")
    parser.add_argument("--os-disk", type=Path, default=DEFAULT_OS_DISK, help="Dedicated writable syzkaller disk image")
    parser.add_argument("--corpus-seed", type=Path, default=None, help="Optional seed corpus.db copied only when a lane has no corpus.db yet")
    parser.add_argument("--stop-on-critical", action="store_true", help="Stop campaign after the first critical finding")
    parser.add_argument("--run-dir", type=Path, default=None, help="Optional isolated KVM_RUN_DIR (enables disjoint multi-VM runs)")
    parser.add_argument("--fsck-oracle", action="store_true", help="Run read-only fsck.fat -n after fat-rw epochs (auto-enabled for --profile fuzz)")
    parser.add_argument("--repro", type=Path, default=None, help="Replay a captured finding.json bundle N times (--repro-runs)")
    parser.add_argument("--repro-runs", type=int, default=3, help="Number of replay attempts for --repro")
    parser.add_argument("--dry-run", action="store_true", help="Print epoch plan and generated configs without launching VMs")
    return parser.parse_args(argv)


def run_repro_mode(finding_path: Path, runs: int, run_dir: Path | None) -> int:
    meta = json.loads(finding_path.read_text())
    replay_cmd = meta["replay_cmd"]
    cfg_path = Path(meta["syz_config"])
    reproduced = 0
    for i in range(max(1, runs)):
        env = dict(os.environ)
        if run_dir is not None:
            env["KVM_RUN_DIR"] = str(run_dir)
        syz_proc = subprocess.Popen(
            [str(SYZ_MANAGER), "-config", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            time.sleep(2.0)
            proc = subprocess.run(
                replay_cmd,
                shell=True,
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            if proc.returncode != 0:
                reproduced += 1
            print(f"[repro {i + 1}/{runs}] rc={proc.returncode} reproduced={reproduced}", flush=True)
        finally:
            stop_process_group(syz_proc)
    print(f"repro summary: {reproduced}/{max(1, runs)} reproduced for {finding_path}", flush=True)
    return 0 if reproduced > 0 else 1


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.repro is not None:
        return run_repro_mode(args.repro, args.repro_runs, args.run_dir)
    lane_names = [name.strip() for name in args.lanes.split(",") if name.strip()]
    if not lane_names:
        raise SystemExit("no lanes selected")
    lanes: list[LaneSpec] = []
    for name in lane_names:
        if name not in DEFAULT_LANES:
            raise SystemExit(f"unknown lane {name!r}; expected one of {sorted(DEFAULT_LANES)}")
        spec = DEFAULT_LANES[name]
        if not spec.config_path.is_file():
            raise SystemExit(f"lane config missing: {spec.config_path}")
        lanes.append(spec)

    custom_faults = tuple(validate_fault_spec(item) for item in args.fault_rule)
    for spec in lanes:
        for rule in spec.fault_rules:
            validate_fault_spec(rule)

    vcpus_list = parse_vcpus_list(args.vcpus_list)
    if args.epochs <= 0 and args.duration_minutes <= 0 and not args.continuous:
        raise SystemExit("specify --epochs > 0, --duration-minutes > 0, or --continuous")
    if args.epoch_seconds < 10:
        raise SystemExit("--epoch-seconds must be >= 10")
    if not args.dry_run:
        if not SYZ_MANAGER.is_file():
            raise SystemExit(f"syz-manager binary missing: {SYZ_MANAGER}")
        validate_os_disk(args.os_disk)

    campaign_dir = DEFAULT_CAMPAIGNS_DIR / args.campaign
    findings_dir = campaign_dir / "findings"
    summary_path = campaign_dir / "summary.json"
    campaign_dir.mkdir(parents=True, exist_ok=True)
    findings_dir.mkdir(parents=True, exist_ok=True)

    stop_requested = False

    def _handle_stop(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    deadline = (
        time.monotonic() + args.duration_minutes * 60.0
        if args.duration_minutes > 0
        else None
    )
    lane_counts = {lane.name: 0 for lane in lanes}
    history: list[dict[str, Any]] = []
    total_findings = {"critical": 0, "warn": 0}

    epoch = 0
    while not stop_requested:
        if args.epochs > 0 and epoch >= args.epochs:
            break
        if deadline is not None and time.monotonic() >= deadline:
            break

        lane = lanes[epoch % len(lanes)]
        lane_epoch_idx = lane_counts[lane.name]
        lane_counts[lane.name] += 1
        fault_rules = select_fault_rules(lane, lane_epoch_idx, args.fault_every, custom_faults)
        vcpus = select_vcpus(vcpus_list, lane_epoch_idx, args.fault_every)
        procs = procs_for_vcpus(args.procs, vcpus)

        lane_dir = campaign_dir / lane.name
        workdir = lane_dir / "workdir"
        logs_dir = lane_dir / "logs"
        snaps_dir = lane_dir / "snapshots"
        workdir.mkdir(parents=True, exist_ok=True)
        logs_dir.mkdir(parents=True, exist_ok=True)
        snaps_dir.mkdir(parents=True, exist_ok=True)

        corpus_db = workdir / "corpus.db"
        if args.corpus_seed and not corpus_db.exists():
            if not args.corpus_seed.is_file():
                raise SystemExit(f"corpus seed does not exist: {args.corpus_seed}")
            shutil.copy2(args.corpus_seed, corpus_db)

        base_cfg = json.loads(lane.config_path.read_text())
        run_cfg = build_manager_config(
            base_cfg=base_cfg,
            workdir=workdir,
            http_port=args.http_port,
            rpc_port=args.rpc_port,
            procs=procs,
        )
        cfg_path = lane_dir / "manager.cfg"
        cfg_path.write_text(json.dumps(run_cfg, indent=2) + "\n")

        timeout_seconds = args.epoch_seconds + args.timeout_margin
        if not (1 <= timeout_seconds <= 180):
            raise SystemExit(
                f"kvm-smoke timeout must be in 1..=180s, got {timeout_seconds}s "
                f"(epoch_seconds={args.epoch_seconds}, timeout_margin={args.timeout_margin})"
            )
        kvm_cmd = build_kvm_command(args.os_disk.resolve(), args.epoch_seconds, timeout_seconds, vcpus=vcpus)
        kvm_run_dir = args.run_dir.resolve() if args.run_dir else None
        kvm_env = build_kvm_env(
            os.environ, lane, args.memory_mib, args.profile, fault_rules, run_dir=kvm_run_dir
        )
        replay_cmd = format_replay_command(kvm_env, lane, kvm_cmd, fault_rules)

        tag = f"ep{epoch:04d}-{lane.name}-v{vcpus}-{'fault' if fault_rules else 'clean'}"
        if args.dry_run:
            print(f"[dry-run] {tag} workdir={workdir} faults={fault_rules or 'none'}")
            print(f"[dry-run]   syz: {SYZ_MANAGER} -config {cfg_path}")
            print(f"[dry-run]   kvm: {replay_cmd}")
            epoch += 1
            continue

        prior_crashes = list_crash_entries(workdir)
        syz_log_path = logs_dir / f"{tag}-syz.log"
        debugcon_log_path = logs_dir / f"{tag}-debugcon.log"
        guest_log_path = logs_dir / f"{tag}-guest.log"
        dvm_log_path = logs_dir / f"{tag}-dvm.log"

        started_at = datetime.now(timezone.utc).isoformat()
        kvm_start_ns = time.time_ns()
        t0 = time.monotonic()
        print(f"=== START {tag} secs={args.epoch_seconds} procs={procs} faults={fault_rules or 'none'} ===", flush=True)

        syz_log_file = syz_log_path.open("w")
        syz_proc = subprocess.Popen(
            [str(SYZ_MANAGER), "-config", str(cfg_path)],
            stdout=syz_log_file,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        rc = 0
        kvm_proc: subprocess.Popen[str] | None = None
        try:
            time.sleep(2.0)
            if syz_proc.poll() is not None:
                syz_log_file.flush()
                detail = syz_log_path.read_text(errors="replace").strip().splitlines()
                first = detail[-1] if detail else f"rc={syz_proc.returncode}"
                raise SystemExit(
                    f"syz-manager exited early for {tag} (rc={syz_proc.returncode}): {first[:240]}"
                )
            with debugcon_log_path.open("w") as dbg_file:
                kvm_proc = subprocess.Popen(
                    kvm_cmd,
                    cwd=str(REPO_ROOT),
                    env=kvm_env,
                    stdout=dbg_file,
                    stderr=subprocess.STDOUT,
                    text=True,
                    start_new_session=True,
                )
                try:
                    rc = kvm_proc.wait(timeout=timeout_seconds + 60)
                except subprocess.TimeoutExpired:
                    stop_process_group(kvm_proc)
                    rc = 124
        finally:
            if kvm_proc is not None:
                stop_process_group(kvm_proc)
            stop_process_group(syz_proc)
            syz_log_file.close()

        elapsed_s = round(time.monotonic() - t0, 2)
        src_kvm_dir = kvm_run_dir if kvm_run_dir else (REPO_ROOT / "build" / "kvm")
        for src_name, dst_path in (
            ("rustos-debugcon.log", guest_log_path),
            ("linux-dvm-serial.log", dvm_log_path),
        ):
            src = src_kvm_dir / src_name
            if src.is_file() and src.stat().st_mtime_ns >= kvm_start_ns:
                shutil.copy2(src, dst_path)

        corpus_bytes = corpus_db.stat().st_size if corpus_db.is_file() else 0
        if corpus_db.is_file():
            shutil.copy2(corpus_db, snaps_dir / f"{tag}-corpus.db")

        syz_text = syz_log_path.read_text(errors="replace") if syz_log_path.is_file() else ""
        guest_text = guest_log_path.read_text(errors="replace") if guest_log_path.is_file() else ""
        dvm_text = dvm_log_path.read_text(errors="replace") if dvm_log_path.is_file() else ""
        new_crashes = sorted(list_crash_entries(workdir) - prior_crashes)
        metrics = parse_syz_metrics(syz_text)
        findings = scan_logs_for_findings(guest_text, dvm_text, syz_text, rc, new_crashes)
        if stall := detect_exec_stall(syz_text):
            findings.append(stall)
        # Full-debug-only (Tier 3 / fuzz) FAT32 fsck oracle on writable FS lanes.
        if (args.fsck_oracle or args.profile == "fuzz") and lane.fsck_oracle:
            findings.extend(run_fat32_fsck_oracle(args.os_disk.resolve(), campaign_dir))
        oracle_summary = parse_debug_oracle_deltas(guest_text) if args.profile == "fuzz" else {}

        crit_count = sum(1 for f in findings if f["severity"] == "critical")
        warn_count = sum(1 for f in findings if f["severity"] == "warn")
        total_findings["critical"] += crit_count
        total_findings["warn"] += warn_count

        bundle_path: str | None = None
        if findings:
            bundle = findings_dir / tag
            bundle.mkdir(parents=True, exist_ok=True)
            for p in (cfg_path, syz_log_path, debugcon_log_path, guest_log_path, dvm_log_path):
                if p.is_file():
                    shutil.copy2(p, bundle / p.name)
            if corpus_db.is_file():
                shutil.copy2(corpus_db, bundle / "corpus.db")
            meta = {
                "tag": tag,
                "lane": lane.name,
                "vcpus": vcpus,
                "procs": procs,
                "rc": rc,
                "fault_rules": fault_rules,
                "findings": findings,
                "metrics": metrics,
                "replay_cmd": replay_cmd,
                "syz_config": str(cfg_path),
            }
            (bundle / "finding.json").write_text(json.dumps(meta, indent=2) + "\n")
            bundle_path = str(bundle)

        record = {
            "epoch": epoch,
            "tag": tag,
            "lane": lane.name,
            "vcpus": vcpus,
            "procs": procs,
            "started_at": started_at,
            "elapsed_s": elapsed_s,
            "rc": rc,
            "fault_rules": fault_rules,
            "corpus_bytes": corpus_bytes,
            "metrics": metrics,
            "oracle": oracle_summary,
            "critical_findings": crit_count,
            "warn_findings": warn_count,
            "findings": findings,
            "finding_bundle": bundle_path,
        }
        history.append(record)
        summary = {
            "campaign": args.campaign,
            "note": "type=none disables syz-manager's built-in reproLoop; findings capture full logs, corpus.db, manager.cfg, fault rules, and replay_cmd.",
            "total_epochs": len(history),
            "total_findings": total_findings,
            "epochs": history,
        }
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")

        print(
            f"=== END {tag} rc={rc} elapsed={elapsed_s}s exec={metrics['exec_total']} "
            f"corpus={metrics['corpus']} ({corpus_bytes}B) cover={metrics['cover']} "
            f"crit={crit_count} warn={warn_count} ===",
            flush=True,
        )
        if args.stop_on_critical and crit_count > 0:
            print(f"stopping on critical finding: {bundle_path}", flush=True)
            return 2
        epoch += 1

    if not args.dry_run:
        print(f"campaign summary written to {summary_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
