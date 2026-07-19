---
name: eggdrop-port
description: Run one eggdrop-to-Zigdrop porting slice end to end — scout for existing work, dispatch a Codex worker via zig/fleet.sh, verify tests aren't vacuous, get an independent review, and integrate on a confirmed-safe verdict. Use when porting a chunk of orochi's Yoroi crypto/TLS stack, a C→Zig primitive, or any other zig/ tree work into the eggdrop Zig migration.
disable-model-invocation: true
---

# eggdrop-port

Dispatches, reviews, and integrates one porting slice for the eggdrop→Zig
migration (Zigdrop). Explicit-invoke only (`/eggdrop-port`) — this has real
side effects (spawns a Codex process that spends quota, merges code into
`master`), so it never fires on inference alone.

`zig/MIGRATION.md` is the source of truth for the plan, hard requirements,
and sequencing — read it if you haven't this session. This file is the
*procedure*, not the plan.

## Usage

    /eggdrop-port <slice-name> <task description>

## Procedure

1. **Scout first.** Dispatch `eggdrop-feature-checker` against the task
   description. ALREADY-IMPLEMENTED → stop, report it, don't dispatch.
   PARTIALLY-IMPLEMENTED → narrow the task to the actual gap.

2. **Provision + dispatch**, from the repo root:

       bash zig/fleet.sh new <slice-name>
       bash zig/fleet.sh dispatch <slice-name> --agent <agent> "<task delta only>"

   Persona: crypto/TLS/x509/OCSP/KX work → `eggdrop-tls`; everything else
   Zig → `eggdrop-zig-coder`. Keep the prompt to the task-specific delta —
   `AGENTS.md` (auto-read in the worktree) already carries house rules.

3. **Wait**, bounded poll or `ScheduleWakeup`, never a blind long sleep:

       bash zig/fleet.sh state <slice-name>   # running | done-ok | done-empty | failed

   `done-empty`/`failed` → read `/tmp/eggdrop-codex-runs/<slice-name>.md`,
   diagnose, report — don't silently retry.

4. **Independent review — see `references/review-checklist.md` for the full
   standing checklist** (reuse-not-reinvent, KAT-corruption verification,
   security-pillar checks). Read `bash zig/fleet.sh land <slice-name>`'s
   actual patch yourself, then dispatch a FRESH agent instance (same
   persona used to implement) for an adversarial review. `integrate`'s
   automated gate only proves it compiles and tests pass — not that the
   code is correct or even wired in. Never skip this step.

5. **Integrate on CONFIRMED, stop on anything else**:

       bash zig/fleet.sh integrate <slice-name> [gate-step]

   `gate-step` = narrowest step that exercises the new code (see
   `zig/build.zig` for what exists, e.g. `test-crypto`). Verify the commit
   with `git show --stat`. Review found issues → report them, do NOT
   integrate.

   **Timeout gotcha (hit live, tls-record slice):** the full `zig build
   test` gate grows slower as the suite grows (433 tests and rising) —
   `integrate`'s own gate call can outrun a tool's default ~2min timeout,
   which kills the whole command mid-gate, leaving the patch APPLIED but
   UNCOMMITTED (check `git log` vs `git status -- zig/` to tell). Pass an
   explicit longer timeout on the `integrate` call, or if it already timed
   out: don't re-run `integrate` (the patch is already applied, a second
   `git apply` will fail) — just re-run the gate command directly with a
   longer allowance, and if green, commit manually with a note explaining
   the gate was verified out-of-band.

6. **Clean up**: `bash zig/fleet.sh drop <slice-name>` once resolved either
   way — never leave a dead worktree lying around.

7. **Update `zig/MIGRATION.md`'s status checklist**, then give the user a
   concise summary: what landed, what was reviewed, what's next per the
   sequencing plan.

## Standing rules

- One coherent, well-scoped slice per dispatch — not one function at a
  time, not the entire remaining scope in one mega-diff.
- Never trust a Codex diff unreviewed, however green the gate.
- The C tree (`src/`, `libop/`, meson) is out of scope here — it's the
  strangler-fig target being replaced, not something to edit.
- If a task is too large for one slice, say so and propose a split.
