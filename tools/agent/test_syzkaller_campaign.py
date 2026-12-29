#!/usr/bin/env python3
"""Host-only unit tests for tools/agent/syzkaller-campaign.py."""

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "syzkaller_campaign", Path(__file__).with_name("syzkaller-campaign.py")
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class SyzkallerCampaignTests(unittest.TestCase):
    def test_validate_fault_spec_accepts_closed_points_and_rejects_bad_rules(self):
        self.assertEqual(
            mod.validate_fault_spec("alloc.frame=rate:2; block.flush=drop-every:100"),
            "alloc.frame=rate:2;block.flush=drop-every:100",
        )
        for bad in (
            "",
            "alloc.frame",
            "bogus.point=fail",
            "alloc.frame=rate:1001",
            "block.read=drop-every:0",
            "alloc.frame=fail;alloc.frame=off",
            "alloc.frame=maybe",
        ):
            with self.assertRaises(ValueError, msg=bad):
                mod.validate_fault_spec(bad)

    def test_select_fault_rules_alternates_and_rotates(self):
        lane = mod.DEFAULT_LANES["fat-rw"]
        self.assertIsNone(mod.select_fault_rules(lane, 0, 2, ()))
        self.assertEqual(mod.select_fault_rules(lane, 1, 2, ()), lane.fault_rules[0])
        self.assertIsNone(mod.select_fault_rules(lane, 2, 2, ()))
        self.assertEqual(mod.select_fault_rules(lane, 3, 2, ()), lane.fault_rules[1])
        self.assertIsNone(mod.select_fault_rules(lane, 1, 0, ()))

    def test_build_manager_config_keeps_persistent_workdir_and_vmless(self):
        base = {"enable_syscalls": ["read"], "workdir": "/tmp/old", "reproduce": True}
        wd = Path("/tmp/campaign/fat-rw/workdir")
        cfg = mod.build_manager_config(base, wd, 56741, 33333, 16)
        self.assertEqual(cfg["workdir"], str(wd))
        self.assertEqual(cfg["type"], "none")
        self.assertFalse(cfg["reproduce"])
        self.assertTrue(cfg["cover"])
        self.assertEqual(cfg["procs"], 16)
        self.assertEqual(cfg["enable_syscalls"], ["read"])

    def test_build_kvm_env_sets_sim_and_clears_stale_fault_vars(self):
        base = {
            "RUSTOS_FAULT_INJECTION": "1",
            "RUSTOS_FAULTS": "alloc.frame=fail",
        }
        lane = mod.DEFAULT_LANES["amdgpu-pool"]
        clean = mod.build_kvm_env(base, lane, 4096, "fuzz", None)
        self.assertEqual(clean["RUSTOS_DVM_OUT"], "out-sim")
        self.assertEqual(clean["RUSTOS_DVM_GPU_POOL_MODE"], "sim")
        self.assertNotIn("RUSTOS_FAULT_INJECTION", clean)
        self.assertNotIn("RUSTOS_FAULTS", clean)

        faulted = mod.build_kvm_env(base, lane, 4096, "fuzz", "handle.reserve=rate:2", run_dir=Path("/tmp/kvm-1"))
        self.assertEqual(faulted["RUSTOS_FAULT_INJECTION"], "1")
        self.assertEqual(faulted["RUSTOS_FAULTS"], "handle.reserve=rate:2")
        self.assertEqual(faulted["KVM_RUN_DIR"], "/tmp/kvm-1")

    def test_parse_debug_oracle_deltas(self):
        guest = (
            "debug-oracle: heap_live=100 heap_slots=4096 heap_used=1024 phys_free=9000 tasks=20 procs=10 kmem_ht=100 kmem_ep=50 kmem_db=200\n"
            "debug-oracle: heap_live=105 heap_slots=4096 heap_used=1100 phys_free=8900 tasks=21 procs=10 kmem_ht=108 kmem_ep=50 kmem_db=200\n"
        )
        summary = mod.parse_debug_oracle_deltas(guest)
        self.assertEqual(summary["snapshots"], 2)
        self.assertEqual(summary["deltas"]["heap_live"], 5)
        self.assertEqual(summary["deltas"]["phys_free"], -100)
        self.assertEqual(summary["deltas"]["kmem_ht"], 8)

    def test_parse_metrics_and_scan_findings(self):
        syz_log = "2026/12/28 VMs 1, executed 12, coverage=1234, signal=456, corpus=78, exec total=910\n"
        self.assertEqual(
            mod.parse_syz_metrics(syz_log),
            {"exec_total": 910, "corpus": 78, "cover": 1234, "signal": 456},
        )
        findings = mod.scan_logs_for_findings(
            guest_log="vfsd: storaged bulk write outcome unknown stage=ipc-call errno=22\n",
            dvm_log="[drm:virtio_gpu_dequeue_ctrl_func] *ERROR* response 0x1203 (command 0x106)\n",
            syz_log="Kernel panic - not syncing\n",
            rc=1,
            new_crashes=["deadbeef/description"],
        )
        kinds = {(f["severity"], f["kind"]) for f in findings}
        self.assertIn(("critical", "nonzero_exit"), kinds)
        self.assertIn(("critical", "syz_crash_dir"), kinds)
        self.assertIn(("critical", "kernel_panic"), kinds)
        self.assertIn(("warn", "virtio_gpu_error"), kinds)
        self.assertIn(("warn", "storaged_bulk_unknown"), kinds)

    def test_vcpus_rotation_and_hang_patterns(self):
        self.assertEqual(mod.parse_vcpus_list("1, 2, 4, 8"), (1, 2, 4, 8))
        for bad in ("", "0", "65", "abc"):
            with self.assertRaises(ValueError, msg=bad):
                mod.parse_vcpus_list(bad)
        seq = [mod.select_vcpus((1, 4, 8), i, 2) for i in range(6)]
        self.assertEqual(seq, [1, 1, 4, 4, 8, 8])
        cmd = mod.build_kvm_command(Path("/tmp/syz.img"), 60, 120, vcpus=1)
        self.assertIn("--rustos-vcpus", cmd)
        self.assertEqual(cmd[cmd.index("--rustos-vcpus") + 1], "1")
        findings = mod.scan_logs_for_findings(
            guest_log="name=sibling-quiesce-timeout pid=10\n",
            dvm_log="",
            syz_log="",
            rc=0,
            new_crashes=[],
        )
        self.assertTrue(
            any(f["severity"] == "critical" and f["kind"] == "quiesce_or_group_exit_timeout" for f in findings)
        )

        self.assertEqual(mod.procs_for_vcpus(16, 1), 2)
        self.assertEqual(mod.procs_for_vcpus(16, 2), 4)
        self.assertEqual(mod.procs_for_vcpus(16, 4), 8)
        self.assertEqual(mod.procs_for_vcpus(16, 8), 16)
        self.assertEqual(mod.procs_for_vcpus(16, None), 16)
        stalled_log = "\n".join(
            f"2026/12/29 13:3{i}:00 exec total={v}" for i, v in enumerate((100, 260, 260, 260, 260))
        )
        stall = mod.detect_exec_stall(stalled_log)
        self.assertIsNotNone(stall)
        self.assertEqual(stall["kind"], "syz_exec_stall")
        self.assertIn("260", stall["sample"])
        self.assertIsNone(mod.detect_exec_stall("exec total=10\nexec total=20\nexec total=30\nexec total=40\n"))

    def test_validate_os_disk_rejects_user_disk(self):
        with self.assertRaises(ValueError):
            mod.validate_os_disk(mod.USER_OS_DISK)
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "rustos-syz.img"
            disk.write_bytes(b"ok")
            mod.validate_os_disk(disk)


if __name__ == "__main__":
    unittest.main()
