#!/usr/bin/env python3
"""Unit tests for formal/tla_ast.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tla_ast  # noqa: E402


SAMPLE_MODULE = """\
---------------- MODULE SampleModel ----------------
EXTENDS Naturals, Sequences

(* Top-level comment with (* nested block comment *) still ignored. *)
CONSTANTS Nodes, MaxVal

VARIABLES phase, owner, count

vars == <<phase, owner, count>>

LOCAL Helper(x) ==
    LET doubled == x + x
    IN doubled > 0

Init ==
    /\\ phase = "idle"
    /\\ owner = 0
    /\\ count = 0

Step(n) ==
    /\\ phase = "idle"
    /\\ IF n \\in Nodes
       THEN /\\ owner' = n
            /\\ count' = count + 1
       ELSE /\\ owner' = 0
            /\\ count' = count
    /\\ phase' = "done"
    /\\ UNCHANGED <<>>

Either ==
    \\/ phase = "idle"
    \\/ phase = "done"

THEOREM Safe == phase \\in {"idle", "done"}
ASSUME MaxVal > 0
====================================================
"""


class TlaAstTests(unittest.TestCase):
    def test_parses_module_header_and_top_level_definitions(self) -> None:
        mod = tla_ast.parse_module(SAMPLE_MODULE)
        self.assertEqual(mod.name, "SampleModel")
        names = [d.name for d in mod.definitions]
        self.assertIn("EXTENDS", names)
        self.assertIn("CONSTANTS", names)
        self.assertIn("VARIABLES", names)
        self.assertIn("Helper", names)
        self.assertTrue(mod.def_index["Helper"].is_local)
        self.assertIn("Init", names)
        self.assertIn("Step", names)
        self.assertIn("Either", names)
        self.assertIn("Safe", names)
        self.assertIn("ASSUME", names)
        # LET-local `doubled == ...` must not be promoted to a top-level definition.
        self.assertNotIn("doubled", names)

    def test_context_hash_survives_comments_nested_blocks_and_line_shifts(self) -> None:
        shifted = (
            "\n\n\\* 한글 주석 added at top\n"
            "(* outer (* inner (* deep *) *) comment *)\n"
            "---------------- MODULE SampleModel ----------------\n"
            "EXTENDS Naturals, Sequences\n"
            "CONSTANTS Nodes, MaxVal\n"
            "VARIABLES phase, owner, count\n"
            "Unrelated == 123\n"
            "vars == <<phase, owner, count>>\n"
            "Init ==\n"
            "  \\* comment inside Init\n"
            "  /\\   phase   =   \"idle\"  (* inline *)\n"
            "  /\\ owner = 0\n"
            "  /\\ count = 0\n"
            "====================================================\n"
        )
        h_orig = tla_ast.operator_context_sha256(SAMPLE_MODULE, "Init")
        h_shift = tla_ast.operator_context_sha256(shifted, "Init")
        self.assertEqual(h_orig, h_shift)

        sel = tla_ast.infer_selector(SAMPLE_MODULE, '    /\\ phase = "idle"', "1/2")
        self.assertEqual(sel["operator"], "Init")
        self.assertEqual(sel["kind"], "conjunct")
        self.assertEqual(sel["occurrence"], "1")
        resolved = tla_ast.resolve_selector(
            shifted, "Init", "conjunct", str(sel["match_tokens"]), "1"
        )
        self.assertEqual(resolved["context_sha256"], h_orig)
        self.assertEqual(resolved["matched_text"], '/\\   phase   =   "idle"')

    def test_infers_conjunct_disjunct_if_and_prime_assign_nodes(self) -> None:
        # `phase = "idle"` conjunct appears once inside Init and once inside Step (use exact raw string with indent).
        c_init = tla_ast.infer_selector(SAMPLE_MODULE, '/\\ owner = 0')
        self.assertEqual(c_init["operator"], "Init")
        self.assertEqual(c_init["kind"], "conjunct")
        self.assertEqual(c_init["occurrence"], "1")

        d_either = tla_ast.infer_selector(SAMPLE_MODULE, '\\/ phase = "done"')
        self.assertEqual(d_either["operator"], "Either")
        self.assertEqual(d_either["kind"], "disjunct")

        p_assign = tla_ast.infer_selector(SAMPLE_MODULE, 'phase\' = "done"')
        self.assertEqual(p_assign["operator"], "Step")
        self.assertEqual(p_assign["kind"], "prime_assign")

        p_unchanged = tla_ast.infer_selector(SAMPLE_MODULE, "UNCHANGED <<>>")
        self.assertEqual(p_unchanged["operator"], "Step")
        self.assertEqual(p_unchanged["kind"], "prime_assign")

        if_cond = tla_ast.infer_selector(SAMPLE_MODULE, "n \\in Nodes")
        self.assertEqual(if_cond["operator"], "Step")
        self.assertEqual(if_cond["kind"], "if_cond")

        if_then = tla_ast.infer_selector(
            SAMPLE_MODULE, "/\\ owner' = n\n            /\\ count' = count + 1"
        )
        self.assertEqual(if_then["operator"], "Step")
        self.assertEqual(if_then["kind"], "if_then")

        if_else = tla_ast.infer_selector(
            SAMPLE_MODULE, "/\\ owner' = 0\n            /\\ count' = count"
        )
        self.assertEqual(if_else["operator"], "Step")
        self.assertEqual(if_else["kind"], "if_else")

    def test_token_seq_fallback_and_replace_selector(self) -> None:
        sel = tla_ast.infer_selector(SAMPLE_MODULE, "count + 1")
        self.assertEqual(sel["operator"], "Step")
        self.assertEqual(sel["kind"], "token_seq")
        patched = tla_ast.replace_selector(SAMPLE_MODULE, sel, "count + 2")
        self.assertIn("count' = count + 2", patched)
        self.assertEqual(patched.count("count + 2"), 1)

    def test_rejects_comment_only_split_token_and_ambiguous_occurrence(self) -> None:
        with self.assertRaises(tla_ast.TlaAstError):
            tla_ast.infer_selector(SAMPLE_MODULE, "(* nested block comment *)")
        with self.assertRaises(tla_ast.TlaAstError):
            tla_ast.infer_selector(SAMPLE_MODULE, "pha")
        with self.assertRaises(tla_ast.TlaAstError):
            tla_ast.resolve_selector(SAMPLE_MODULE, "Step", "token_seq", "count", "1")
        with self.assertRaises(tla_ast.TlaAstError):
            tla_ast.resolve_selector(SAMPLE_MODULE, "Init", "conjunct", "/\\ owner = 0", "1/1")

    def test_multibyte_utf8_comments_preserve_exact_replace_offsets(self) -> None:
        src = (
            "---- MODULE Utf8 ----\n"
            "\\* 한글 🚀 주석\n"
            "Op ==\n"
            "  /\\ a' = 1\n"
            "  /\\ b' = 2\n"
            "====\n"
        )
        sel = tla_ast.infer_selector(src, "b' = 2")
        self.assertEqual(sel["matched_text"], "b' = 2")
        self.assertGreater(int(sel["start_byte"]), int(sel["start_char"]))
        patched = tla_ast.replace_selector(src, sel, "b' = 9")
        self.assertIn("b' = 9", patched)
        self.assertIn("한글 🚀 주석", patched)

    def test_parses_real_rustos_tla_specs_and_round_trips_sample_mutations(self) -> None:
        root = Path(__file__).resolve().parent.parent
        spec = (
            root
            / "formal/atomic-process-activation-batch/AtomicProcessActivationBatch.tla"
        ).read_text(encoding="utf-8")
        mod = tla_ast.parse_module(spec)
        self.assertEqual(mod.name, "AtomicProcessActivationBatch")
        sel = tla_ast.infer_selector(spec, "    /\\ TargetIdentityIsExact")
        self.assertEqual(sel["kind"], "conjunct")
        patched = tla_ast.replace_selector(spec, sel, "/\\ TRUE")
        self.assertNotEqual(patched, spec)
        self.assertIn("/\\ TRUE", patched)


if __name__ == "__main__":
    unittest.main()
