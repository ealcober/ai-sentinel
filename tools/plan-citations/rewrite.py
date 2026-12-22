#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
r"""Rewrite bare plan line citations into the form `verify-docs` checks.

A bare citation (the word *plan*, then a line number after a colon, in or out of
backticks) rots silently: the plan grows, the line moves, and the citation
starts pointing at another row. The anchored form, `` `TASK` row (`:N`) ``, names
the task as well, and `cargo xtask verify-docs` fails when line N stops naming
it. This tool turns every bare citation into that form (docs/22 point 15).

What a citation meant is **measured, not guessed**: the oldest commit that put
that exact citation into that file (`git log -S`) is when it was written, and
the plan *at that commit* gives the line the author was looking at. Not `git
blame`: blame names the last commit that touched the line, and a long line is
edited for other reasons long after its citation was written, by which time the
plan has moved. If that line is a task's **row** (`| \`F<n>.<AREA>.<nn>\` |`), the
citation becomes that task's row at its line today; a task merely mentioned on
the line is not what the citation meant. If it names none, the
citation becomes a section reference (`plan §<heading>`) without a line number,
because a section heading is the nearest stable thing that line belonged to.

Usage, from anywhere in the repository:

    python3 -I tools/plan-citations/rewrite.py            # rewrite, and print each change
    python3 -I tools/plan-citations/rewrite.py --dry-run  # print, change nothing

Exit codes: 0 done (or nothing to do), 1 a citation could not be resolved (it is
printed and left as it was), 2 not inside the repository.
"""

import re
import subprocess
import sys
from pathlib import Path

# The plan's path today and before it was numbered (`git log --follow`).
PLAN = "docs/01_phase5_implementation_plan.md"
PLAN_NAMES = (PLAN, "docs/PHASE5_IMPLEMENTATION_PLAN.md")
# "plan `:1360`" and "plan :1360". A line number after "plan" and a colon.
BARE = re.compile(r"plan `?:(\d{3,4})`?")
ROW = re.compile(r"^\| `?(F\d+\.[A-Z]+\.\d+)`? \|")
HEADING = re.compile(r"^#+\s+(.*)$")


def git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
    )


def plan_at(root, commit, cache):
    """The plan's lines at `commit`, under whichever name it had then."""
    if commit not in cache:
        cache[commit] = None
        for name in PLAN_NAMES:
            shown = git(root, "show", f"{commit}:{name}")
            if shown.returncode == 0:
                cache[commit] = shown.stdout.splitlines()
                break
    return cache[commit]


def introduced(root, path, citation):
    """The oldest commit that added `citation` to `path`; HEAD if none has yet.

    `--follow`, because the documents were renumbered by `git mv`.
    """
    out = git(root, "log", "--follow", "--format=%H", "-S", citation, "--", path)
    commits = out.stdout.split()
    return commits[-1] if commits else "HEAD"


def section_of(lines, index):
    """The nearest heading at or above `index`, as `§<number>` or its text."""
    for i in range(min(index, len(lines) - 1), -1, -1):
        found = HEADING.match(lines[i])
        if found:
            text = found.group(1).strip()
            number = re.match(r"(§?[0-9A-Z]+(?:\.[0-9]+)*)\b", text)
            return f"§{number.group(1).lstrip('§')}" if number else f"§“{text}”"
    return None


def main():
    dry = "--dry-run" in sys.argv[1:]
    top = git(Path.cwd(), "rev-parse", "--show-toplevel")
    if top.returncode != 0:
        print("rewrite: not inside the repository", file=sys.stderr)
        return 2
    root = Path(top.stdout.strip())
    today = (root / PLAN).read_text().splitlines()
    rows = {}
    for n, line in enumerate(today, 1):
        found = re.match(r"^\| `(F\d+\.[A-Z]+\.\d+)` \|", line)
        if found:
            rows.setdefault(found.group(1), n)

    cache = {}
    unresolved = 0
    files = sorted(
        p for p in (root / "docs").rglob("*.md")
        if "research" not in p.relative_to(root).parts and p.relative_to(root).as_posix() != PLAN
    )
    for path in files:
        rel = path.relative_to(root).as_posix()
        text = path.read_text().splitlines(keepends=True)
        changed = False
        for i, line in enumerate(text):
            if not BARE.search(line):
                continue
            def anchored(match):
                nonlocal unresolved
                n = int(match.group(1))
                commit = introduced(root, rel, match.group(0))
                lines = plan_at(root, commit, cache)
                if not lines or n > len(lines):
                    unresolved += 1
                    print(f"{rel}:{i + 1}: {match.group(0)} → UNRESOLVED (no plan at {commit})")
                    return match.group(0)
                task = ROW.match(lines[n - 1])
                if task and task.group(1) in rows:
                    new = f"`{task.group(1)}` row (`:{rows[task.group(1)]}`)"
                else:
                    section = section_of(lines, n - 1)
                    if not section:
                        unresolved += 1
                        print(f"{rel}:{i + 1}: {match.group(0)} → UNRESOLVED (no task, no heading)")
                        return match.group(0)
                    new = f"plan {section}"
                print(f"{rel}:{i + 1}: {match.group(0)} → {new}")
                return new

            rewritten = BARE.sub(anchored, line)
            if rewritten != line:
                text[i] = rewritten
                changed = True
        if changed and not dry:
            path.write_text("".join(text))
    return 1 if unresolved else 0


if __name__ == "__main__":
    sys.exit(main())
