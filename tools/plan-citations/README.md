# plan-citations

Rewrites **bare plan line citations** into the anchored form that `cargo xtask verify-docs` checks
(`docs/22` point 15).

A bare citation is the word *plan*, then a line number after a colon. It names nothing a check can
hold it to, so it rots silently as the plan grows. The anchored form, `` `F2.WS.02` row (`:1636`) ``,
names the task as well, and `verify-docs` fails when line 1636 stops naming `F2.WS.02`.
`verify-docs` also refuses any bare citation in `docs/`, `docs/ai/`, `docs/adr/` and `docs/design/`.
This tool is how the ones that exist are converted.

## How it decides

What a citation meant is measured, not guessed:

1. **When it was written.** It takes the oldest commit that added that exact citation string to
   that file (`git log --follow -S`). Not `git blame`, which names the last commit that touched the
   line: a long line is edited for other reasons long after its citation was written, by which
   time the plan has moved.
2. **What the plan said then.** It reads the plan at that commit, under the name it had then
   (`docs/PHASE5_IMPLEMENTATION_PLAN.md` before it was numbered), at the cited line.
3. **The rewrite.**
   - If that line is a task's **row** (`| \`F<n>.<AREA>.<nn>\` |`), the citation becomes that
     task's row at its line today.
   - A task only mentioned on the line is not what the citation meant.
   - If the line names no task, the citation becomes `plan §<nearest heading>`, without a line
     number.

**Read its output.** A citation that was already wrong when it was written is reproduced
faithfully, because the tool cannot know what its author meant. On its first run, four citations
said "the recording" while pointing at `F0.GATE.07`'s row. They were corrected by hand to
`F0.ASSET.02`, from their own sentences.

## Run

From anywhere in the repository:

```bash
python3 -I tools/plan-citations/rewrite.py --dry-run   # print every rewrite, change nothing
python3 -I tools/plan-citations/rewrite.py             # rewrite, and print every change
cargo xtask verify-docs                                # the anchored citations must resolve
```

`docs/research/` is skipped: it is the field material the plan was written from. The plan itself is
skipped too.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done, or nothing to do |
| 1 | A citation could not be resolved: printed with `UNRESOLVED` and left as it was |
| 2 | Not inside the repository |
