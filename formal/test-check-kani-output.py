#!/usr/bin/env python3
"""Selftest for formal/check-kani-output.py: every way a parallel Kani log can be wrong."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "check_kani_output", Path(__file__).with_name("check-kani-output.py")
)
module = importlib.util.module_from_spec(SPEC)
sys.modules["check_kani_output"] = module
SPEC.loader.exec_module(module)

OK_BLOCK = (
    "Thread {t}: \nVERIFICATION RESULT:\n ** 0 of 9 failed\n\n"
    " ** {c} of {c} cover properties satisfied\n\n\nVERIFICATION:- SUCCESSFUL\n"
    "Verification Time: 1s\n\n"
)


def started(thread: int, name: str) -> str:
    return f"Thread {thread}: Checking harness {name}...\n"


class ParallelLogTests(unittest.TestCase):
    def test_interleaved_threads_are_attributed_to_their_own_harness(self):
        log = (
            started(0, "a::first") + started(1, "b::second")
            + OK_BLOCK.format(t=1, c=2)
            + started(1, "c::third")
            + OK_BLOCK.format(t=0, c=1)
            + OK_BLOCK.format(t=1, c=1)
        )
        self.assertEqual(module.check(log, ["first", "second", "third"]), [])

    def test_a_failed_verdict_names_only_its_harness(self):
        bad = (
            "Thread 1: \nVERIFICATION RESULT:\n ** 1 of 5 failed\n\n"
            " ** 0 of 1 cover properties satisfied\n\nVERIFICATION:- FAILED\n"
        )
        log = started(0, "a::good") + started(1, "b::bad") + OK_BLOCK.format(t=0, c=1) + bad
        self.assertEqual(module.check(log, ["good", "bad"]), ["bad"])

    def test_success_without_a_reached_cover_is_not_evidence(self):
        vacuous = (
            "Thread 0: \nVERIFICATION RESULT:\n ** 0 of 5 failed\n\n"
            " ** 0 of 1 cover properties satisfied\n\nVERIFICATION:- SUCCESSFUL\n"
        )
        self.assertEqual(module.check(started(0, "a::v") + vacuous, ["v"]), ["v"])

    def test_a_registered_harness_that_never_ran_fails(self):
        log = started(0, "a::only") + OK_BLOCK.format(t=0, c=1)
        self.assertEqual(module.check(log, ["only", "missing"]), ["missing"])

    def test_a_filter_matching_two_harnesses_needs_both(self):
        log = (
            started(0, "m::suspend_a") + OK_BLOCK.format(t=0, c=1)
            + started(0, "m::suspend_b") + "Thread 0: \nVERIFICATION:- FAILED\n"
        )
        self.assertEqual(module.check(log, ["suspend_"]), ["suspend_"])

    def test_an_expected_panic_verdict_is_accepted(self):
        block = (
            "Thread 0: \nVERIFICATION RESULT:\n ** 0 of 3 failed\n\n"
            " ** 1 of 1 cover properties satisfied\n\n"
            "VERIFICATION:- SUCCESSFUL (encountered one or more panics as expected)\n"
        )
        self.assertEqual(module.check(started(0, "a::p") + block, ["p"]), [])


if __name__ == "__main__":
    unittest.main()
