"""Tests for the golden evaluation tooling: committed synthetic cases, scoring and the prompts' precedent rule."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "golden"))

import baseline  # noqa: E402 - needs the sys.path entries above
import eot_eval  # noqa: E402 - needs the sys.path entries above
import verify_cases  # noqa: E402 - needs the sys.path entries above
from review_loop import workers  # noqa: E402 - needs the sys.path entries above


class CommittedCases(unittest.TestCase):
    def test_committed_synthetic_cases_match_what_build_sh_makes(self):
        lines = (ROOT / "golden/synthetic/cases.jsonl").read_text().splitlines()
        with tempfile.TemporaryDirectory() as tmp:
            root, built = verify_cases.build_synthetic(tmp)
            for case in map(json.loads, filter(str.strip, lines)):
                with self.subTest(case["id"]):
                    self.assertIsNone(verify_cases.check_synthetic(case, built, root))

    def test_insecure_neighbour_case_has_the_flaw_already_in_the_base(self):
        case = next(c for c in baseline.load_cases() if c["id"] == "security-insecure-neighbour")
        with tempfile.TemporaryDirectory() as tmp:
            root, _ = verify_cases.build_synthetic(tmp)
            old = subprocess.run(["git", "-C", str(root / "insecure-neighbour"), "show", f"{case['base']}:orders.py"],
                                 capture_output=True, text=True, check=True).stdout
        self.assertIn("f\"SELECT", old)


class Prompts(unittest.TestCase):
    def test_precedent_is_no_defence_for_finder_or_verifier(self):
        self.assertIn("that is no excuse", workers.render("find", INTENT="i", CHANGED_PATHS="p", LENSES="security",
                                                          KNOWN="", HINTS="", PERSONAL="", DIFF="d"))
        self.assertIn("Precedent is not a defence", workers.verify_prompt("rev-000000000000", {}, "d"))


EXPECT = {"path": "a.py", "start_line": 10, "end_line": 11, "cwe": ["CWE-89"], "summary": "SQL injection"}


def finding(start=10, path="a.py", status="blocking", **kw):
    return {"title": "t", "reasoning": "r", "status": status, "rule_class": None,
            "sites": [{"path": path, "start_line": start, "end_line": start}], **kw}


def scored(kind, expect, findings, judge=None):
    case = {"id": "c", "kind": kind, "expect": expect}
    result = {"wall": 1, "exit_code": 0, "record": {"findings": findings, "workers": []}}
    return eot_eval.score([case], {"c": result}, judge)


class RootCause(unittest.TestCase):
    def test_right_lines_wrong_cause_is_recall_on_lines_only(self):
        out = scored("security", [EXPECT], [finding(cwe="CWE-20")])
        self.assertEqual((out["recall_kept"], out["root_cause"]["recall_max"]), (1.0, 0.0))

    def test_cwe_or_rule_class_decides_without_a_judge(self):
        self.assertTrue(eot_eval.root_cause(EXPECT, finding(cwe="CWE-89")))
        self.assertTrue(eot_eval.root_cause({**EXPECT, "rule_class": "sast"}, finding(rule_class="sast")))

    def test_an_unrelated_cwe_is_not_a_match_on_rule_class_alone(self):
        expect, found = {**EXPECT, "rule_class": "sast"}, finding(rule_class="sast", cwe="CWE-20")
        self.assertIs(eot_eval.root_cause(expect, found), False)
        asked = []
        self.assertFalse(eot_eval.root_cause(expect, found, lambda e, f: bool(asked.append(f))))
        self.assertEqual(len(asked), 1)

    def test_judge_reads_the_finding_body(self):
        self.assertIn("unbound parameter", eot_eval.judge_prompt(EXPECT, finding(body="unbound parameter")))

    def test_nothing_comparable_is_unscored_not_found(self):
        out = scored("bug", [{**EXPECT, "cwe": []}], [finding()])
        self.assertEqual(out["root_cause"], {"matched": 0, "missed": 0, "unscored": 1, "recall_min": 0.0, "recall_max": 1.0})

    def test_discarded_finding_does_not_count(self):
        out = scored("security", [EXPECT], [finding(cwe="CWE-89", status="discarded")])
        self.assertEqual(out["root_cause"]["missed"], 1)

    def test_judge_sees_same_file_only_and_is_cached(self):
        calls = []

        def runner(argv, stdin, cwd, timeout, env):
            calls.append(stdin)
            out = json.dumps({"structured_output": {"reasoning": "r", "same_root_cause": True}})
            return subprocess.CompletedProcess(argv, 0, out, "")

        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "judge.json"
            judge = eot_eval.make_judge(("claude", "sonnet"), cache, runner)
            self.assertTrue(eot_eval.root_cause(EXPECT, finding(start=90), judge))
            self.assertFalse(eot_eval.root_cause(EXPECT, finding(path="b.py"), judge))
            self.assertTrue(eot_eval.make_judge(("claude", "sonnet"), cache, runner)(EXPECT, finding(start=90)))
        self.assertEqual(len(calls), 1)

    def test_failed_judge_does_not_count_a_finding_elsewhere_in_the_file(self):
        out = scored("security", [EXPECT], [finding(start=90)], lambda e, f: None)
        self.assertEqual(out["root_cause"]["recall_max"], 0.0)

    def test_headline_says_when_cases_dropped_out_of_the_score(self):
        cases = [{"id": i, "kind": "clean", "expect": []} for i in ("a", "b")]
        ok = {"wall": 1, "exit_code": 0, "record": {"findings": [], "workers": []}}
        out = eot_eval.score(cases, {"a": ok, "b": {"error": "timeout", "wall": 1}})
        self.assertIn("1 case(s) FAILED and are not scored", eot_eval.headline(out))

    def test_clean_control_false_positives_sit_beside_recall(self):
        out = scored("clean", [], [finding(), finding(status="advisory")])
        self.assertEqual((out["blocking_fp_per_clean_case"], out["clean_cases_blocked"]), (1.0, 1))
        self.assertIn("clean controls 1: 1.0 blocking FP per case", eot_eval.headline(out))


if __name__ == "__main__":
    unittest.main()
