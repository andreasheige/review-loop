# Memory and wiki retrieval eval

Does a model that can search your notes answer questions about them better than one that gets a plain grep, or
nothing? It also checks two traps: a **superseded** fact (the old value must not come back) and an **unanswerable**
question (it must say it does not know).

```sh
./run.py --questions example/questions.jsonl --corpus example/corpus/memory --corpus example/corpus/wiki --restricted-origin acme --n 1
```

Real use points `--questions` at a private file outside this repo and `--corpus` at the notes folders. Cost: questions
× arms × N model calls (25 × 3 × 5 = 375), so start with `--n 1`.

`questions.jsonl`, one per line:

| field | meaning |
|---|---|
| `id`, `question` | |
| `kind` | `fact`, `superseded` or `unanswerable` |
| `expect` | list of groups; the answer must contain one value of every group (whole words, any case). None for `unanswerable` |
| `forbid` | values that fail the answer, e.g. the superseded one |
| `source` | the note the answer comes from, for whoever maintains the file |

Read `every_run` beside `any_run`: a gap means the answer depends on luck. Scoring is string matching, so keep expected
values short and distinctive, and read the failed answers in `results/runs/` before blaming retrieval. Questions go
stale as notes change.

## What leaves the machine, and what never enters this repo

- The model searches a scratch copy of the `.md` files only, removed after the run. `raw/`, `dreams/`, unreadable
  files and pages marked `origin: <WORD>` (`--restricted-origin WORD`) are left out. So is **every note that names such a page** (file name, title or
  first heading, in any case or spelling of the separators), index files included: a restricted page with a common name
  therefore takes many notes with it, so check `notes_files` in `summary.json`. There is no YAML parser, so a page whose
  frontmatter has a backslash or a `!` tag counts as restricted too.
- Question files built from real notes, and results (they quote the notes), stay outside this repo; the runner
  refuses paths inside it. Only the fictional `example/` is committed.
