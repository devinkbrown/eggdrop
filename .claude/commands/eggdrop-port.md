---
description: Run one full eggdrop-zig porting slice end-to-end — scout, dispatch, review, integrate.
---

# /eggdrop-port — one porting slice, start to finish

## Usage

    /eggdrop-port <slice-name> <task description>

Example:

    /eggdrop-port x509-pki "port x509.zig, x509_verify.zig, x509_props.zig, ocsp.zig, sct.zig, crl.zig + their KATs"

## What this does

You (Claude, in the main session) run the full loop this project's `zig/fleet.sh`
was built for, end to end, without the user having to spell out every step:

1. **Scout first.** Dispatch `eggdrop-feature-checker` (if it exists yet — check
   `~/.claude/agents/eggdrop-feature-checker.md`; if it doesn't, skip this step
   and just grep `zig/src/` yourself for obvious overlap) against `<task
   description>`. If it comes back ALREADY-IMPLEMENTED, stop and report that —
   don't dispatch a redundant Codex worker. If PARTIALLY-IMPLEMENTED, narrow
   the task to the actual gap before continuing.

2. **Provision + dispatch.** Read `zig/MIGRATION.md` for current status/context
   if you haven't this session. Pick the right persona by task content: crypto/
   TLS/x509/OCSP/KX work → `--agent eggdrop-tls`; everything else Zig → `--agent
   eggdrop-zig-coder`. Then:

       cd /home/kain/eggdrop
       bash zig/fleet.sh new <slice-name>
       bash zig/fleet.sh dispatch <slice-name> --agent <agent> "<task description>"

   Keep the dispatch prompt to the task-specific delta only — `AGENTS.md`
   (auto-read in the worktree) already carries the standing house rules, so
   don't re-paste them.

3. **Wait for it.** Poll `bash zig/fleet.sh state <slice-name>` (a bounded loop
   or `ScheduleWakeup`, never a long blind sleep) until `done-ok`, `done-empty`,
   or `failed`. `done-empty`/`failed` → read `/tmp/eggdrop-codex-runs/<slice-name>.md`,
   diagnose, and report to the user rather than silently retrying.

4. **Independent adversarial review — never skip this.** Dispatch a FRESH
   instance of the same agent used to implement (Agent tool, not fleet.sh) to
   review `bash zig/fleet.sh land <slice-name>`'s actual patch. This is the
   real quality gate — `integrate`'s automated build-gate only proves it
   compiles and existing tests still pass, NOT that new code is correct or
   even wired into the test graph. Ask explicitly for a CONFIRMED-safe-to-merge
   verdict or a list of blocking issues with file:line.

5. **Integrate on CONFIRMED, stop on anything else.**

       bash zig/fleet.sh integrate <slice-name> [gate-step]

   Pick `gate-step` as the narrowest step that actually exercises the new code
   (`test-crypto` for crypto work, `test` otherwise — check `zig/build.zig` for
   what steps exist). Verify the resulting commit is sane (`git show --stat`).
   If the review found blocking issues, report them and do NOT integrate —
   either re-dispatch a fix in the same worktree or ask the user how to proceed.

6. **Clean up.** `bash zig/fleet.sh drop <slice-name>` once integrated (or once
   you've decided not to — never leave a dead worktree lying around).

7. **Update `zig/MIGRATION.md`'s status checklist** to reflect what landed, and
   give the user a concise summary: what was ported, what was reviewed and
   confirmed, what's next per the sequencing plan.

## Rules carried over from the fleet.sh header / MIGRATION.md

- Batch each slice into one coherent, well-scoped unit of work — not one
  function at a time, not the entire remaining TLS stack in one dispatch.
- Never trust a Codex diff unreviewed, no matter how green the gate. Never
  trust a "tests pass" claim without confirming the actual test count moved
  or the specific new test ran.
- The C tree (`src/`, `libop/`, meson) is out of scope for this command —
  it's the strangler-fig target being replaced, not a thing to edit here.
- If a task seems too large for one slice, say so and propose a split rather
  than dispatching an unreviewable mega-diff.
