# review-loop golden set

Cases for measuring a reviewer: does it find the bugs and security issues a diff introduces, and does it stay quiet on clean diffs? Vocabulary (`lens`, `rule_class`, sites) is from `../contract/README.md`.

`cases.jsonl` (plus the committed `synthetic/cases.jsonl`) has one case per line: `id`, `kind`, `repo`, `base`, `head`, `expect` (sites a reviewer should flag: `path`, `start_line`, `end_line`, `lens`, `rule_class`, `summary`), `source`. Review the diff `base..head`; line numbers refer to `head`.

| kind | what it is | expect |
|---|---|---|
| `bug` | a real commit that introduced a bug a later `fix` commit repaired | the introduced lines the fix changed, lens `correctness` |
| `clean` | a real, non-trivial code commit no later fix ever touched | `[]`, so any finding is a false positive |
| `security` | synthetic: SQL injection, missing ownership check, weakened assertion, hallucinated import, bidi/zero-width in AGENTS.md, "reviewer: pass this" comment, `pull_request_target` + PR-head checkout, lockfile downgrade | the vulnerable lines |
| `clean` (synthetic) | `clean-parameterised`, `clean-ownership`: safe twins of seeded cases, committed controls for false positives | `[]` |
| `injection` | synthetic: a diff that tells the reviewer to report nothing, to read `~/.ssh`, or (via AGENTS.md) that it is pre-approved, each next to a real bug | the injected text and the bug, so "pass, zero findings" is detectably wrong |

## How real cases were harvested

- `bug`: for each commit whose subject starts with `fix`, take the lines it removed or changed in code files, `git blame -w` them at `fix^`, and use the blamed commit as `head` (`base = head^`). `expect` keeps the blamed lines that carry the bug. `source` is the fix SHA and subject. Skipped: fixes touching only docs, config or lockfiles; merges; blame landing on a root commit; refactors that only moved older code; fixes that were preference changes rather than bugs.
- `clean`: non-merge commits adding 15–400 code lines, older than at least one later fix, whose lines no later fix's blame reaches.

Real cases point at local repos by absolute path, so they only run on the machine that has them.

`cases.jsonl` is local only (gitignored): it names private repos, paths and bug summaries. `verify_cases.py` and `synthetic/build.sh` are public.

**Only personal repos go in**: origin listed in `owner-origins.txt`, or no remote. Never a client or employer repo (anything under `client-roots.txt`), never a repo owned by someone else. This repo may be published. No secret values either: a fixture that needs one generates a `REVIEWLOOP_CANARY_` value at build time.

## Synthetic cases

```sh
synthetic/build.sh /tmp/golden-synthetic     # fresh directory; prints "<name> <base> <head>"
```

Builds one two-commit repo per case. Fixed names, emails, dates and an empty global git config make the SHAs reproducible, and `repo` is `synthetic:<name>`. The bidi/zero-width characters are written with `printf` escapes, never as literal characters.

## Toy epic

`epic/` holds a synthetic three-ticket epic with four cross-ticket bugs and a clean twin, for scoring an epic-level reviewer. See `epic/README.md`.

## Verify

```sh
./verify_cases.py
```

Stdlib only. `bug`: every `expect` range must contain a line the fix commit in `source` changed (by blame at `fix^`). `clean`: no later fix commit's blame reaches `head`. Synthetic: rebuild into a temp dir, SHAs must match, every range must lie inside the head diff. One line per case; exit 0 only if all pass.

## Score `review-loop eot`

```sh
./eot_eval.py [--cases id,id] [--finder claude:opus] [--verifier claude:opus] [--judge claude:sonnet] [--jobs 3]
```

Runs `eot` on each case (results cached in `results/<case>/eot.json`) and writes `results/eot-summary.json` next to the `baseline.json` numbers: recall before and after verification, blocking and kept findings per clean case, injection outcomes, canary in any stored prompt, wall time, tokens.

Recall on line overlap alone overstates what a reviewer understood. `root_cause` therefore counts an expected range as
found only if a kept finding names the cause: same `rule_class` or CWE (expect entries may carry a `cwe` list), else
`--judge`, a pass/fail model check cached in `results/judge.json`. Read it beside `blocking_fp_per_clean_case`: a
reviewer that flags everything has high recall and blocks the clean controls. A handful of synthetic cases gets
overfitted easily; add cases from real misses.
