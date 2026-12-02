"""review-loop accept --pick: tick open findings in a checklist at the terminal and accept them in one go.

usage: review-loop accept --pick [--reason TEXT] [--expires YYYY-MM-DD] [--base REF]

Lists every finding still open on this branch, grouped by rule: a policy scan since --base (else the upstream the
gate compares with, else merge-base with the default branch), plus the newest eot/recheck record for HEAD.
Keys: ↑/↓ (j/k) move, space ticks one, g ticks its group, a ticks all, enter accepts the ticked, q quits. What you left unticked is listed again, until nothing is open or
you quit. The checklist and the confirmation read /dev/tty, so an agent's shell can't drive it; each ticked
finding is still its own accepts.jsonl row, with the same reason/expiry rules as `review-loop accept`.
"""
from __future__ import annotations

import os
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import accept, eot, scan
from .gitdiff import GitError, git

OPEN = {"hard", "proven", "blocking", "needs_human"}  # as gate.OPEN; not imported, gate imports this package's scan


def branch_base(top: str, base_ref: str | None) -> str:
    """Where the gate would compare from: --base if given, else the branch's upstream (what a push already sent),
    else merge-base with the default branch."""
    if not base_ref:
        up = git(top, "rev-parse", "--verify", "--quiet", "@{upstream}", check=False).stdout.decode().strip()
        if up and git(top, "merge-base", "--is-ancestor", up, "HEAD", check=False).returncode == 0:
            return up
    return git(top, "merge-base", base_ref or eot.default_base(top), "HEAD", check=False).stdout.decode().strip()


def open_findings(repo: str, base_ref: str | None = None) -> list[dict]:
    """Findings that would hold a push: open in a policy scan since branch_base, or in the newest record for HEAD."""
    top = git(repo, "rev-parse", "--show-toplevel").stdout.decode().strip()
    found: dict[str, dict] = {}
    base, head = branch_base(top, base_ref), git(top, "rev-parse", "HEAD").stdout.decode().strip()
    if base and base != head:
        for f in scan.run(top, staged=False, rng=f"{base}..HEAD", policy=True)["findings"]:
            if f["status"] in OPEN:
                found.setdefault(f["id"], f)
    common = Path(top, git(top, "rev-parse", "--git-common-dir").stdout.decode().strip())
    rounds = [r for r, _ in eot.records(common) if r["head"] == head]
    if rounds:
        newest = max(rounds, key=lambda r: (r.get("round", 1), r["created_at"]))
        for f in accept.apply(top, newest["findings"]):
            if f["status"] in OPEN:
                found.setdefault(f["id"], f)
    return list(found.values())


def group(f: dict) -> tuple:
    """(rule class, rule): "Assertion removed from <path>" is one group, not one per file."""
    ref = (f.get("evidence") or {}).get("ref") or ""
    return (f.get("rule_class") or "review", ref.split(":", 1)[1] if ":" in ref else f["title"])


def grouped(findings: list[dict]) -> list[dict]:
    """Findings ordered by group, then place, so a group sits together."""
    return sorted(findings, key=lambda f: (group(f), f["sites"][0]["path"], f["sites"][0]["start_line"]))


class Checklist:
    """The checklist's state and keys, apart from drawing it, so tests can drive it without a terminal."""

    def __init__(self, findings: list[dict]):
        self.items = grouped(findings)
        self.cursor = 0
        self.ticked: set[str] = set()

    def _toggle(self, ids: list[str]) -> None:
        if all(i in self.ticked for i in ids):
            self.ticked.difference_update(ids)
        else:
            self.ticked.update(ids)

    def key(self, k: str) -> str | None:
        """Apply one key; returns "done" (enter) or "quit" (q), else None."""
        if k in ("KEY_DOWN", "j"):
            self.cursor = min(self.cursor + 1, len(self.items) - 1)
        elif k in ("KEY_UP", "k"):
            self.cursor = max(self.cursor - 1, 0)
        elif k == "KEY_NPAGE":
            self.cursor = min(self.cursor + 10, len(self.items) - 1)
        elif k == "KEY_PPAGE":
            self.cursor = max(self.cursor - 10, 0)
        elif k == " " and self.items:
            self._toggle([self.items[self.cursor]["id"]])
        elif k == "g" and self.items:
            g = group(self.items[self.cursor])
            self._toggle([f["id"] for f in self.items if group(f) == g])
        elif k == "a":
            self._toggle([f["id"] for f in self.items])
        elif k in ("\n", "\r", "KEY_ENTER"):
            return "done"
        elif k in ("q", "\x1b"):
            return "quit"
        return None

    def lines(self) -> list[tuple[int, str]]:
        """(item index or -1 for a group header, text) in display order."""
        out, last, count, ticked = [], None, {}, {}
        for f in self.items:
            g = group(f)
            count[g] = count.get(g, 0) + 1
            ticked[g] = ticked.get(g, 0) + (f["id"] in self.ticked)
        for i, f in enumerate(self.items):
            g = group(f)
            if g != last:
                out.append((-1, f"── {g[0]}: {g[1]}  ({ticked[g]}/{count[g]} ticked)"))
                last = g
            s = f["sites"][0]
            box = "[x]" if f["id"] in self.ticked else "[ ]"
            out.append((i, f"  {box} {f['status']:<11} {s['path']}:{s['start_line']}  {f['title']}  {f['id']}"))
        return out


def curses_ui(state: Checklist) -> str:
    """Draw the checklist on /dev/tty (not stdin/stdout, which an agent may pipe) until enter or q."""
    import curses

    tty_in, tty_out = os.open("/dev/tty", os.O_RDONLY), os.open("/dev/tty", os.O_WRONLY)
    saved = os.dup(0), os.dup(1)
    os.dup2(tty_in, 0)
    os.dup2(tty_out, 1)
    try:
        def loop(scr):
            curses.curs_set(0)
            top = 0
            while True:
                scr.erase()
                h, w = scr.getmaxyx()
                rows = state.lines()
                at = next(n for n, (i, _) in enumerate(rows) if i == state.cursor) if state.items else 0
                body = h - 2
                top = min(max(top, at - body + 1), at) if body > 0 else 0
                head = (f" {len(state.ticked)}/{len(state.items)} ticked — space tick · g group · a all · "
                        f"enter accept ticked · q quit")
                scr.addnstr(0, 0, head, w - 1, curses.A_REVERSE)
                for y, (i, text) in enumerate(rows[top:top + body], start=1):
                    attr = curses.A_BOLD if i == -1 else (curses.A_STANDOUT if i == state.cursor else 0)
                    scr.addnstr(y, 0, text, w - 1, attr)
                scr.refresh()
                ch = scr.get_wch()
                k = curses.keyname(ch).decode() if isinstance(ch, int) else ch
                result = state.key(k)
                if result:
                    return result

        return curses.wrapper(loop)
    finally:
        os.dup2(saved[0], 0)
        os.dup2(saved[1], 1)
        for fd in (*saved, tty_in, tty_out):
            os.close(fd)


def ask_on_tty(question: str, path: str = "/dev/tty") -> str | None:
    try:
        with open(path, "w") as out, open(path) as inp:
            out.write(question)
            out.flush()
            return inp.readline().strip()
    except OSError:
        return None


def main(argv: list[str], ui=None, ask=None, confirm=None) -> int:
    from .stats import confirm_on_tty

    ap = scan.Parser(prog="review-loop accept", description=__doc__.splitlines()[0])
    ap.add_argument("--pick", action="store_true", required=True)
    ap.add_argument("--reason")
    ap.add_argument("--expires", metavar="YYYY-MM-DD")
    ap.add_argument("--base", help="base ref for the branch's scan (default as eot)")
    a = ap.parse_args(argv)
    ui, ask, confirm = ui or curses_ui, ask or ask_on_tty, confirm or confirm_on_tty

    def refuse(msg):
        sys.stderr.write(f"review-loop accept --pick: {msg}\n")
        return 3

    def valid_expiry(s: str) -> str | None:
        try:
            exp = date.fromisoformat(s)
        except ValueError:
            return None
        return s if date.today() <= exp <= date.today() + timedelta(days=accept.MAX_DAYS) else None

    if a.reason is not None and len(a.reason.strip()) < 10:
        return refuse("--reason needs at least 10 characters")
    if a.expires is not None and not valid_expiry(a.expires):
        return refuse(f"--expires must be YYYY-MM-DD, between today and {accept.MAX_DAYS} days ahead")
    accepted_total = 0
    while True:
        try:
            findings = open_findings(".", a.base)  # what was left unticked comes back, rescanned
        except GitError as e:
            return refuse(str(e))
        if not findings:
            print(f"review-loop accept --pick: nothing open; {accepted_total} accepted")
            return 0
        state = Checklist(findings)
        try:
            result = ui(state)
        except OSError:
            return refuse("needs a human at the terminal")
        ticked = [f for f in state.items if f["id"] in state.ticked]
        if result == "quit":
            print(f"review-loop accept --pick: quit; {accepted_total} accepted, {len(findings)} still open")
            return 0 if accepted_total else 1
        if not ticked:
            continue  # enter with nothing ticked: show the list again

        reason = a.reason or ask("Reason for accepting these (at least 10 characters): ") or ""
        if len(reason.strip()) < 10:
            sys.stderr.write("reason too short; nothing accepted, the list comes back\n")
            continue
        needs_expiry = any((f.get("rule_class") or "review") != "review" for f in ticked)
        expires = a.expires
        if needs_expiry and not expires:
            default = (date.today() + timedelta(days=14)).isoformat()
            expires = valid_expiry(ask(f"Expires (YYYY-MM-DD, at most {accept.MAX_DAYS} days) [{default}]: ") or default)
            if not expires:
                sys.stderr.write("invalid expiry; nothing accepted, the list comes back\n")
                continue
        classes = sorted({f.get("rule_class") or "review" for f in ticked})
        if not confirm(f"Accept {len(ticked)} finding(s) ({', '.join(classes)}) until {expires or 'revoked'}, "
                       f"because: {reason.strip()}?"):
            return refuse("not confirmed at the terminal; nothing accepted this round")
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rows = []
        for f in ticked:
            rc = f.get("rule_class") or "review"
            rows.append({"finding_id": f["id"], "rule_class": rc, "reason": reason.strip(),
                         "expires": expires if rc != "review" else a.expires, "accepted_at": now, "tty": True,
                         "batch": True})
        try:
            accept.append(".", rows)
        except (OSError, GitError) as e:
            return refuse(str(e))
        accepted_total += len(rows)
        print(f"review-loop accept --pick: accepted {len(rows)}")
