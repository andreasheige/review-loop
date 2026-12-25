"""Tests for evals-memory/run.py with a fake model: what the model can see, how answers are scored."""
import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "evals-memory/example"
spec = importlib.util.spec_from_file_location("memory_eval", ROOT / "evals-memory/run.py")
memory_eval = importlib.util.module_from_spec(spec)
spec.loader.exec_module(memory_eval)


def answer(text, known=True):
    return {"output": {"answer": text, "known": known}}


class Scoring(unittest.TestCase):
    def setUp(self):
        self.qs = {q["id"]: q for q in memory_eval.load_questions(EXAMPLE / "questions.jsonl")}

    def test_superseded_value_fails_even_beside_the_current_one(self):
        q = self.qs["deploy-day"]
        self.assertTrue(memory_eval.passed(q, answer("Tuesdays")["output"]))
        self.assertFalse(memory_eval.passed(q, answer("Tuesday, earlier Friday")["output"]))

    def test_unanswerable_passes_only_when_the_model_says_so(self):
        q = self.qs["owner"]
        self.assertTrue(memory_eval.passed(q, answer("", known=False)["output"]))
        self.assertFalse(memory_eval.passed(q, answer("40 EUR")["output"]))

    def test_expected_value_must_be_a_whole_word(self):
        q = {"kind": "fact", "expect": [["5"]]}
        self.assertFalse(memory_eval.passed(q, answer("15 runs")["output"]))

    def test_part_of_a_longer_number_is_not_the_value(self):
        q = {"kind": "fact", "expect": [["5"]]}
        for text in ("1.5 runs", "5.5", "5,000"):
            self.assertFalse(memory_eval.passed(q, answer(text)["output"]), text)
        self.assertTrue(memory_eval.passed(q, answer("It is 5.")["output"]))

    def test_a_negative_number_is_not_the_expected_value(self):
        q = {"kind": "fact", "expect": [["5"]]}
        for text in ("-5", "it is \u22125"):
            self.assertFalse(memory_eval.passed(q, answer(text)["output"]), text)
        self.assertTrue(memory_eval.passed(q, answer("top-5")["output"]))

    def test_a_spaced_minus_or_an_exponent_is_not_the_value(self):
        q = {"kind": "fact", "expect": [["5"]]}
        for text in ("\u2212 5", "1e-5", "2E+5", "1e\u22125"):
            self.assertFalse(memory_eval.passed(q, answer(text)["output"]), text)

    def test_an_id_that_could_leave_the_results_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "q.jsonl"
            for bad in ("x/../../../leaked", "..", "a\\b", "", 7):
                path.write_text(json.dumps({"id": bad, "kind": "fact", "question": "?", "expect": [["x"]]}))
                with self.assertRaises(ValueError, msg=bad):
                    memory_eval.load_questions(path)

    def test_expect_and_forbid_must_not_be_matched_letter_by_letter(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "q.jsonl"
            for bad in ({"expect": ["Postgres"]}, {"expect": [[]]}, {"expect": [["x"]], "forbid": "Redis"}):
                path.write_text(json.dumps({"id": "a", "kind": "fact", "question": "?", **bad}))
                with self.assertRaises(ValueError, msg=bad):
                    memory_eval.load_questions(path)

    def test_any_run_and_every_run_differ_and_errors_are_not_passes(self):
        q = self.qs["queue"]
        runs = {("memory", "queue"): [answer("Postgres"), answer("Redis"), {"error": "timeout"}]}
        out = memory_eval.summarise([q], runs, 3)["memory"]
        self.assertEqual((out["any_run"], out["every_run"], out["errors"]), (1.0, 0.0, 1))


class WhatTheModelSees(unittest.TestCase):
    def test_restricted_pages_raw_files_and_answers_stay_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dest = Path(tmp) / "wiki", Path(tmp) / "copy"
            (src / "raw").mkdir(parents=True)
            (src / "index.md").write_text("- [[work|Work page]] - secretish\n- [[mine|Mine]] - ok\n")
            (src / "work.md").write_text("---\ntitle: x\norigin: acme\n---\nbody\n")
            (src / "mine.md").write_text("---\norigin: dev\n---\nbody\n")
            (src / "raw/clip.md").write_text("raw")
            (src / "questions.jsonl").write_text("{}")
            files = memory_eval.copy_corpus([src], dest, "acme")
            self.assertEqual([f.name for f in files], ["mine.md"])

    def test_quoted_or_crlf_restricted_origin_stays_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "wiki"
            src.mkdir()
            (src / "quoted.md").write_text('---\norigin: "acme"\n---\nbody\n')
            (src / "crlf.md").write_bytes(b"\xef\xbb\xbf---\r\norigin: acme\r\n---\r\nbody\r\n")
            self.assertEqual(memory_eval.copy_corpus([src], Path(tmp) / "copy", "acme"), [])

    def test_files_naming_restricted_pages_are_left_out_wherever_the_corpus_starts(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "vault"
            (src / "wiki/concepts").mkdir(parents=True)
            (src / "wiki/concepts/work.md").write_text("---\norigin: acme\n---\nbody\n")
            (src / "wiki/index.md").write_text("- [[concepts/work|Secret title]] - secret description\n- kept\n")
            (src / "wiki/mine.md").write_text("see [[work#part|Secret title]] here\n")
            (src / "wiki/clean.md").write_text("nothing private, homework is fine\n")
            files = memory_eval.copy_corpus([src], Path(tmp) / "copy", "acme")
            self.assertEqual([f.name for f in files], ["clean.md"])

    def test_restricted_origin_in_any_yaml_spelling_stays_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "wiki"
            src.mkdir()
            for i, line in enumerate(('"origin": acme', "'origin' : Acme", "origin : acme",
                                      "origin: >-\n  acme", "{origin: acme}", "origin: [acme]")):
                (src / f"p{i}.md").write_text(f"---\n{line}\n---\nbody\n")
            self.assertEqual(memory_eval.copy_corpus([src], Path(tmp) / "copy", "acme"), [])

    def test_frontmatter_that_cannot_be_read_plainly_stays_out(self):
        heads = (
            '---\norigin: "kno\\x77it"\n---\n',
            '---\n"orig\\u0069n": acme\n---\n',
            "---\norigin: !!binary a25vd2l0\n---\n",
            "---\n---x: 1\norigin: acme\n---\n",
            "---\ntitle: a\n---: b\norigin: acme\n---\n",
            "--- # note\norigin: acme\n---\n",
            "\n---\norigin: acme\n---\n",
        )
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "wiki"
            src.mkdir()
            for i, head in enumerate(heads):
                (src / f"p{i}.md").write_text(head + "body\n")
            (src / "utf16.md").write_text("---\norigin: acme\n---\n", encoding="utf-16")
            self.assertEqual(memory_eval.copy_corpus([src], Path(tmp) / "copy", "acme"), [])

    def test_a_restricted_name_or_title_in_any_form_leaves_the_file_out(self):
        notes = (
            "[[wiki/concepts/My Deal|Secret]]", "[[Concepts/MY DEAL\\|Secret]]", "[[concepts/x/../my deal]]",
            "[Secret](concepts/my%20deal.md)", "[Secret](concepts/my%20deal.md?plain=1#part)",
            "[[concepts/my%20deal|Secret]]", "[Secret][r]\n\ntext\n\n[r]: concepts/my%20deal.md",
            "[Secret\nnews](concepts/my\n%20deal.md)", "about the my-deal page", "about Project\nNightfall, hidden",
            "about project &amp; nightfall".replace("&amp; ", ""), "see Heading Nobody Knows",
        )
        with tempfile.TemporaryDirectory() as tmp:
            src, other = Path(tmp) / "wiki", Path(tmp) / "memory"
            (src / "concepts").mkdir(parents=True)
            other.mkdir()
            (src / "concepts/my deal.md").write_text(
                '---\norigin: acme\ntitle: "Project Nightfall"\n---\n# Heading Nobody Knows\n')
            (src / "index.md").write_text("- [Secret][r] - hidden\n\n[r]: concepts/my%20deal.md\n")
            for i, note in enumerate(notes):
                (other / f"n{i}.md").write_text(note + "\n")
            (other / "ok.md").write_text("my other deal\n")
            files = memory_eval.copy_corpus([other, src], Path(tmp) / "copy", "acme")
            self.assertEqual([f.name for f in files], ["ok.md"])

    def test_unreadable_files_are_skipped_and_treated_as_restricted(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "wiki"
            (src / "raw").mkdir(parents=True)
            (Path(tmp) / "target.md").write_text("x")
            (src / "linked.md").symlink_to(Path(tmp) / "target.md")
            (src / "raw/clip.md").write_text("x")
            (src / "index.md").write_text("- [[clip|Secret]]\n")
            (src / "other.md").write_text("see linked\n")
            (src / "ok.md").write_text("fine\n")
            locked = [Path(tmp) / "target.md", src / "raw/clip.md"]
            for f in locked:
                f.chmod(0)
            try:
                files = memory_eval.copy_corpus([src], Path(tmp) / "copy", "acme")
            finally:
                for f in locked:
                    f.chmod(0o600)
            self.assertEqual([f.name for f in files], ["ok.md"])

    def test_the_copy_holds_the_bytes_that_were_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "wiki"
            src.mkdir()
            note = src / "mine.md"
            note.write_text("---\norigin: dev\n---\nbody\n")
            real = memory_eval.is_restricted

            def changes_after_the_check(text, origin):
                verdict = real(text, origin)
                note.write_text("---\norigin: acme\n---\nprivate\n")
                return verdict

            with mock.patch.object(memory_eval, "is_restricted", changes_after_the_check):
                memory_eval.copy_corpus([src], Path(tmp) / "copy", "acme")
            self.assertNotIn("private", (Path(tmp) / "copy/wiki/mine.md").read_text())

    def test_private_questions_and_results_are_refused_inside_the_repo(self):
        def runner(*a):
            raise AssertionError("no model call expected")

        corpus = ["--corpus", str(EXAMPLE / "corpus/memory")]
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "q.jsonl"
            outside.write_text((EXAMPLE / "questions.jsonl").read_text())
            for args in (["--questions", str(outside), "--out", str(ROOT / "evals-memory/mine")],
                         ["--questions", str(outside), "--out", str(EXAMPLE / "mine")],
                         ["--questions", str(outside), "--out", str(ROOT).swapcase() + "/evals-memory/mine"],
                         ["--questions", str(outside), "--out", tmp, "--arms", "none,none"],
                         ["--questions", str(ROOT / "evals-memory/mine.jsonl"), "--out", tmp]):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    memory_eval.main(args + corpus + ["--restricted-origin", "acme"], runner)

    def test_arms_get_the_notes_the_grep_lines_or_nothing(self):
        seen = []

        def runner(argv, stdin, cwd, timeout, env):
            seen.append((stdin, sorted(p.name for p in Path(cwd).rglob("*.md"))))
            out = json.dumps({"structured_output": {"answer": "Postgres", "known": True}})
            return subprocess.CompletedProcess(argv, 0, out, "")

        with tempfile.TemporaryDirectory() as tmp:
            args = ["--questions", str(EXAMPLE / "questions.jsonl"), "--restricted-origin", "acme", "--corpus", str(EXAMPLE / "corpus/memory"),
                    "--corpus", str(EXAMPLE / "corpus/wiki"), "--n", "2", "--jobs", "1", "--out", tmp]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(memory_eval.main(args, runner), 0)
                calls = len(seen)
                memory_eval.main(args, runner)  # cached: no new model calls
            summary = json.loads((Path(tmp) / "summary.json").read_text())
        self.assertEqual((calls, len(seen)), (18, 18))
        queue = [(p, f) for p, f in seen if "queue its jobs" in p]
        memory, grep, none = queue[0], queue[2], queue[4]
        self.assertIn("queue-choice.md", memory[1])
        self.assertNotIn("SKIP LOCKED", memory[0])
        self.assertIn("SKIP LOCKED", grep[0])
        self.assertEqual((grep[1], none[1]), ([], []))
        self.assertNotIn("SKIP LOCKED", none[0])
        self.assertEqual(summary["arms"]["memory"]["by_kind"]["fact"]["every_run"], 1.0)


if __name__ == "__main__":
    unittest.main()
