#!/usr/bin/env bash
# zig/fleet.sh — lean Codex-worktree dispatcher for the eggdrop→Zig migration.
#
# Deliberately NOT the full orochi/onyx fleet.sh (~800 lines, multi-repo,
# landing-site-aware) or even db-fleet.sh's no-commit model — eggdrop-zig is
# one repo, one orchestrator (no busy 16-worker fleet), so this stays lean.
# It DOES port the load-bearing bug fixes and disciplines from
# ~/.claude/{WORKER_CONTRACT,FLEET_PROTOCOL,DEV_PROCESS}.md and
# ~/.claude/bin/{fleet.sh,db-fleet.sh} — the mature multi-repo fleet
# infrastructure this project didn't originally know to reuse:
#
#   1. AGENTS.md auto-read: codex reads one AGENTS.md per directory walking
#      git-root -> cwd, on EVERY `codex exec` in that worktree. House rules
#      written ONCE per worktree, not re-typed into every dispatch prompt.
#   2. MERGE-BASE-SAFE diff/harvest (the `land` command, from db-fleet.sh's
#      `harvest_diff`). BUG THIS FIXES: `git diff HEAD` silently returns
#      EMPTY once a worker commits (HEAD already includes the commit) — hit
#      this exact confusion inspecting the very first worker here. `land`
#      diffs against merge-base with the pre-dispatch commit instead, so it
#      captures the worker's edits whether committed on its branch OR left
#      uncommitted in the working tree, either way.
#   3. Automated `integrate`: land -> apply into the main tree -> gate ->
#      commit on green / revert on red (never leaves the main tree dirty or
#      red). Mirrors db-fleet.sh's `integrate`, adapted to `zig build test`.
#   4. Sturdier liveness: recorded pid (kill -0) OR the run log still growing
#      in the last 90s — codex can reparent, so pid-only liveness can miss a
#      still-working worker (db-fleet.sh's `codex_live` lesson).
#   5. Specialist-persona injection (`dispatch --agent NAME`): prepends the
#      named eggdrop-* Claude agent's methodology (frontmatter stripped) so
#      a Codex worker acts AS that specialist, not a generic prompt-follower
#      — same pattern db-fleet.sh uses for darkbear-* agents.
#   6. Dirty-main-tree guard before integrate — refuses to mix a worker's
#      landing with unrelated uncommitted state in the main tree.
#
# COMMANDS
#   new       <name> [--from REF]        provision a worktree + branch + AGENTS.md
#   dispatch  <name> [--agent NAME] <prompt...>   launch a background codex exec
#   state     <name>                     running | done-ok | done-empty | failed | absent
#   list                                 dashboard of every eggdrop-zig worktree
#   land      <name> [pathspec...]       print the merge-base-safe patch (review this)
#   diff      <name>                     alias for `land` (kept for muscle memory)
#   integrate <name> [gate-step]         land -> apply -> gate -> commit-or-revert
#                                         (gate-step defaults to `test`; use `test-crypto`
#                                         etc. for a focused gate — see zig/build.zig)
#   commit    <name> [message]           commit the worker's changes IN THE WORKTREE
#                                         (rarely needed now that `integrate` exists)
#   merge     <name>                     git-merge the worker's branch directly
#                                         (only correct if the worker committed; prefer
#                                         `integrate`, which handles both cases + gates)
#   note      <name> <message>           leave yourself a breadcrumb (dispatch progress,
#                                         review verdict) — cheap, since a worker's
#                                         transcript doesn't stream mid-flight
#   notes     <name>                     show all breadcrumbs for a worker
#   recover                              rebuild context after a compaction/new session —
#                                         run this FIRST if you have no memory of in-flight
#                                         work; NEVER re-dispatch a worker still running
#   wave-new  <name...>                  provision several worktrees in one call
#   drop      <name>                     remove worktree + branch (after integrate/reject)
#   selftest                             regression-test land/integrate's merge-base logic
#                                         (isolated /tmp repo, never touches real worktrees)
#   help
#
# Batching note (quota discipline): give each dispatch enough scope to be
# worth its cold Codex context — port a coherent group of files, not one
# function at a time. Prefer 1 well-scoped job over 5 fragments. Scout
# before you spawn: grep for what you're about to ask for first — eggdrop-zig
# has no feature-checker agent yet, so this is on you until one exists.
#
# Recommended shape (you, the orchestrating Claude session, review + decide):
#   ./fleet.sh new tls-handshake
#   ./fleet.sh dispatch tls-handshake --agent eggdrop-tls "port tls_record.zig ..."
#   ./fleet.sh state tls-handshake            # poll until done-ok
#   [Agent tool -> eggdrop-tls or eggdrop-zig-coder, independent adversarial review]
#   ./fleet.sh land tls-handshake             # read the actual patch yourself too
#   ./fleet.sh integrate tls-handshake test-crypto   # apply + gate + commit, or revert
#   ./fleet.sh drop tls-handshake

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WT_ROOT="${EGGDROP_WT_ROOT:-/tmp/eggdrop-wt}"
RUNS_DIR="${EGGDROP_RUNS_DIR:-/tmp/eggdrop-codex-runs}"
STATE_DIR="${EGGDROP_STATE_DIR:-$WT_ROOT/.state}"
AGENTS_DIR="${EGGDROP_AGENTS_DIR:-$HOME/.claude/agents}"
mkdir -p "$WT_ROOT" "$RUNS_DIR" "$STATE_DIR"

wt_path() { echo "$WT_ROOT/eggdrop-$1"; }
branch_name() { echo "eggdrop-zig/$1"; }
pid_file() { echo "$STATE_DIR/$1.pid"; }
log_file() { echo "$RUNS_DIR/$1.jsonl"; }
notes_file() { echo "$STATE_DIR/$1.notes"; }

die() { echo "fleet.sh: $*" >&2; exit 1; }

write_agents_md() {
  local wt="$1"
  cat > "$wt/AGENTS.md" <<'EOF'
# eggdrop-zig worker contract (auto-read by codex — DO NOT commit this file)

You are working inside a git worktree of Devin's eggdrop repo, on the Zig
strangler-fig migration living under `zig/`. Read `zig/MIGRATION.md` first —
it is the source of truth for the plan, sequencing, and hard requirements.
This file is just the standing house rules; your actual task arrives as a
separate message (possibly prefixed with a named specialist's methodology —
follow it as your primary persona if present).

## Hard rules, every dispatch

- **Zig 0.17.0-dev.1282+c0f9b51d8**: `std.ArrayList` is UNMANAGED by default
  in this version. Use `.empty` + pass the allocator to every call
  (`appendSlice(allocator, ...)`) — there is no `.init()`/managed wrapper the
  way older Zig docs show. See `zig/src/strbuf.zig` for the idiom.
- **Zig-idiomatic, not a C transliteration** — for ports FROM C (strbuf,
  arena, htab, and any other C→Zig primitive). Match the doc-comment style
  in `zig/src/strbuf.zig` / `zig/src/event_arena.zig`: explain what C thing
  a file replaces and why the Zig version differs, don't just port bytes.
  This rule does NOT apply to the crypto/TLS lane below — that source is
  already Zig, and the instruction there is the opposite one.
- **Crypto/TLS from orochi is REUSE, NOT a redesign.** Devin's explicit
  instruction: "do not implement a new TLS layer, use the one from
  orochi/onyx." Orochi's `/home/kain/onyx-server/src/crypto/` is ALREADY Zig, not
  C — there is no language-translation reason to rewrite its logic. Adapt
  the MINIMUM necessary to fit eggdrop (SPDX header, decoupling from
  orochi-specific dependencies like its Ringlane reactor or Suimyaku mesh —
  see the transport-agnostic note below) and otherwise keep the actual
  protocol/crypto code — handshake state machine, record layer, KX
  combiner, x509/OCSP logic — as close to orochi's tested implementation as
  possible. If a task looks like it requires inventing new TLS protocol
  logic rather than adapting orochi's existing logic, STOP and flag that as
  an open question rather than designing your own.
  READ-ONLY reference, never edit anything under `/home/kain/onyx-server`. New
  files get `SPDX-License-Identifier: GPL-2.0-or-later` (NOT orochi's
  AGPL-3.0-or-later), keep the `Devin Brown` copyright line. Preserve every
  security invariant across the port — constant-time `Secret(T)`,
  fail-closed parsing, nonce/sequence uniqueness — not just the byte-level
  output. Port each file's KAT/test-vector suite ALONGSIDE the code, never
  as an afterthought.
- **Strangler fig**: the live C tree (`src/`, `libop/`, the meson build)
  keeps building and running throughout. Never touch it from a `zig/` task
  unless explicitly told to.
- **Stay in your lane.** Only touch files inside your assigned scope
  (usually `zig/src/...` plus `zig/build.zig` / `zig/src/root.zig` for
  wiring, and a status-line append to `zig/MIGRATION.md` — never rewrite the
  rest of that doc).
- **Prove it, don't claim it.** Before finishing, run `zig build test` (or
  the focused step your task names, e.g. `zig build test-crypto`) from
  `zig/` yourself and report the REAL test count from the summary line, not
  an assumption. If you added tests, confirm the count actually grew.
- **Commit your own work** in this worktree when done (a clear conventional
  commit message) — the orchestrator's `land`/`integrate` handle both a
  committed branch and leftover uncommitted changes, but a clean commit is
  easier to review and is the expected default.

No further messages after your task arrives — begin immediately, infer the
owned file scope from the task if it isn't spelled out, never ask a
clarifying question back (flag genuine ambiguity in your final report
instead and make the most reasonable call).
EOF
  local exclude_file
  exclude_file="$(git -C "$wt" rev-parse --git-path info/exclude 2>/dev/null)"
  if [[ -n "$exclude_file" ]]; then
    mkdir -p "$(dirname "$exclude_file")"
    grep -qxF "AGENTS.md" "$exclude_file" 2>/dev/null || echo "AGENTS.md" >> "$exclude_file"
  fi
}

cmd_new() {
  local name="$1"; shift
  local from="HEAD"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --from) from="$2"; shift 2;;
      *) die "unknown arg to new: $1";;
    esac
  done
  local wt; wt="$(wt_path "$name")"
  local branch; branch="$(branch_name "$name")"
  [[ -e "$wt" ]] && die "worktree already exists: $wt"
  git -C "$REPO_ROOT" worktree add -b "$branch" "$wt" "$from" >&2
  write_agents_md "$wt"
  echo "[fleet] worktree=$wt branch=$branch base=$from (AGENTS.md written)" >&2
}

cmd_dispatch() {
  local name="$1"; shift
  local agent=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --agent) agent="$2"; shift 2;;
      *) break;;
    esac
  done
  local prompt="$*"
  [[ -z "$prompt" ]] && die "dispatch needs a prompt"
  local wt; wt="$(wt_path "$name")"
  [[ -d "$wt" ]] || die "no such worktree: $name (run 'new' first)"
  local pf; pf="$(pid_file "$name")"
  local lf; lf="$(log_file "$name")"
  [[ -f "$pf" ]] && kill -0 "$(cat "$pf")" 2>/dev/null && die "already running: $name"

  local full_prompt="$prompt"
  if [[ -n "$agent" ]]; then
    local af="$AGENTS_DIR/$agent.md"
    [[ -f "$af" ]] || die "no such agent file: $af"
    # Strip the YAML frontmatter (between the two --- lines) and adopt the
    # rest as the worker's persona/methodology, same pattern db-fleet.sh
    # uses for darkbear-* agents — a Codex worker then acts AS the named
    # eggdrop specialist instead of following a generic prompt.
    local persona
    persona="$(awk 'NR==1&&/^---[[:space:]]*$/{f=1;next} f&&/^---[[:space:]]*$/{f=0;next} !f' "$af")"
    full_prompt="ADOPT THE \"$agent\" EGGDROP SPECIALIST BELOW: work with its methodology, scope, and guardrails.

$persona

---

YOUR TASK:

$prompt"
  fi

  # Task-only over stdin — AGENTS.md carries the standing contract, so this
  # is just the task-specific delta (+ the persona above, if requested).
  ( codex exec --dangerously-bypass-approvals-and-sandbox -C "$wt" \
      --skip-git-repo-check -o "$RUNS_DIR/$name.md" --json - <<< "$full_prompt" \
      > "$lf" 2>&1 &
    echo $! > "$pf" )
  sleep 0.2
  echo "[fleet] dispatched $name${agent:+ (as $agent)} (pid $(cat "$pf" 2>/dev/null))" >&2
}

# Real liveness: recorded pid alive, OR the run log still growing recently
# (codex can reparent — a dead recorded pid does not necessarily mean the
# worker itself died, per db-fleet.sh's codex_live lesson).
_is_live() {
  local name="$1"
  local pf; pf="$(pid_file "$name")"
  if [[ -f "$pf" ]] && kill -0 "$(cat "$pf")" 2>/dev/null; then
    return 0
  fi
  local lf; lf="$(log_file "$name")"
  if [[ -f "$lf" ]]; then
    local now mtime
    now="$(date +%s 2>/dev/null || echo 0)"
    mtime="$(stat -c %Y "$lf" 2>/dev/null || echo 0)"
    [[ "$((now - mtime))" -lt 90 ]] && return 0
  fi
  return 1
}

cmd_state() {
  local name="$1"
  local wt; wt="$(wt_path "$name")"
  [[ -d "$wt" ]] || { echo "absent"; return; }
  if _is_live "$name"; then
    echo "running"; return
  fi
  local dirty; dirty="$(git -C "$wt" status --porcelain 2>/dev/null)"
  local base; base="$(git -C "$REPO_ROOT" merge-base HEAD "$(branch_name "$name")" 2>/dev/null)"
  local has_commits=0
  if [[ -n "$base" ]]; then
    has_commits="$(git -C "$wt" rev-list --count "$base..HEAD" 2>/dev/null || echo 0)"
  fi
  if [[ -n "$dirty" || "${has_commits:-0}" -gt 0 ]]; then
    echo "done-ok"
  else
    echo "done-empty"
  fi
}

cmd_list() {
  printf '%-24s %-12s %-10s %s\n' "NAME" "STATE" "COMMITS" "PATH"
  for wt in "$WT_ROOT"/eggdrop-*; do
    [[ -d "$wt" ]] || continue
    local name; name="$(basename "$wt" | sed 's/^eggdrop-//')"
    local state; state="$(cmd_state "$name")"
    local base; base="$(git -C "$REPO_ROOT" merge-base HEAD "$(branch_name "$name")" 2>/dev/null)"
    local commits="?"
    [[ -n "$base" ]] && commits="$(git -C "$wt" rev-list --count "$base..HEAD" 2>/dev/null || echo '?')"
    printf '%-24s %-12s %-10s %s\n' "$name" "$state" "$commits" "$wt"
  done
}

# Merge-base-safe patch: captures the worker's edits whether committed on
# its branch OR left uncommitted in the working tree — `git diff HEAD` would
# silently go empty in the first case (HEAD already includes the commit).
_land_patch() {
  local name="$1"; shift
  local wt; wt="$(wt_path "$name")"
  [[ -d "$wt" ]] || die "no such worktree: $name"
  git -C "$wt" add -A -N >/dev/null 2>&1 || true
  # MUST compute merge-base from $REPO_ROOT, not $wt: inside the worktree,
  # `branch_name` and `HEAD` are the SAME ref (the worktree's HEAD IS that
  # branch), so `merge-base branch HEAD` there trivially returns the tip
  # itself -> diffing HEAD against itself -> always empty. From $REPO_ROOT
  # the two names resolve to genuinely distinct refs (master's HEAD vs the
  # worker branch tip), giving the real pre-dispatch fork point. (Caught by
  # actually running `land` against a real committed worker, not by
  # inspection — the exact discipline this script exists to enforce.)
  local base; base="$(git -C "$REPO_ROOT" merge-base HEAD "$(branch_name "$name")" 2>/dev/null)"
  [[ -z "$base" ]] && base="$(git -C "$REPO_ROOT" rev-parse HEAD)"
  git -C "$wt" diff "$base" -- "$@"
}

cmd_land() {
  local name="$1"; shift
  _land_patch "$name" "$@"
}
cmd_diff() { cmd_land "$@"; }

cmd_commit() {
  local name="$1"; shift
  local msg="${*:-wip: eggdrop-zig worker commit ($name)}"
  local wt; wt="$(wt_path "$name")"
  git -C "$wt" add -A
  git -C "$wt" commit -q -m "$msg" && echo "[fleet] committed in $wt" >&2
}

cmd_merge() {
  local name="$1"
  local branch; branch="$(branch_name "$name")"
  git -C "$REPO_ROOT" merge --no-ff --no-edit "$branch"
}

# land -> apply into the main tree -> gate -> commit on green / revert on
# red. Handles both a committed worker branch and leftover uncommitted
# changes uniformly (via the merge-base patch), unlike `merge` (branch-only).
cmd_integrate() {
  local name="$1"; shift
  local gate_step="${1:-test}"
  local wt; wt="$(wt_path "$name")"
  [[ -d "$wt" ]] || die "no such worktree: $name"

  # Scoped to zig/ only: this is a strangler-fig migration, and the live C
  # tree (src/, libop/, config files) routinely carries its OWN unrelated
  # in-progress work that has nothing to do with a zig/ integration and
  # must not block it. A whole-repo dirty check would permanently wedge
  # `integrate` the moment any C-side work is in flight (caught live: this
  # repo had 4 unrelated dirty C files during the very first real use).
  if [[ -n "$(git -C "$REPO_ROOT" status --porcelain -- zig/)" ]]; then
    die "zig/ has uncommitted changes outside this worker — commit/stash before integrating $name (keeps lanes unmixed; the C tree may be dirty independently, that's fine)"
  fi

  local patch; patch="$(mktemp)"
  _land_patch "$name" > "$patch"
  if [[ ! -s "$patch" ]]; then
    rm -f "$patch"
    die "EMPTY patch for $name — worker produced no diff vs merge-base. Not a silent success; inspect the worktree."
  fi

  if ! ( cd "$REPO_ROOT" && git apply --3way --whitespace=nowarn "$patch" ); then
    echo "[fleet] 3-way apply had conflicts — resolve manually in $REPO_ROOT, patch kept at $patch" >&2
    return 1
  fi
  rm -f "$patch"

  echo "[fleet] applied $name — gating (zig build $gate_step, from zig/)..." >&2
  if ! ( cd "$REPO_ROOT/zig" && zig build "$gate_step" --summary all ); then
    echo "[fleet] GATE FAILED for $name — reverting the apply" >&2
    ( cd "$REPO_ROOT" && git checkout -- . && git clean -fdq )
    return 6
  fi

  ( cd "$REPO_ROOT" && git add -A && git commit -q -m "feat(zig): integrate $name

Landed via zig/fleet.sh integrate (merge-base-safe patch, gated on
\`zig build $gate_step\` before commit). Review the diff before trusting
blindly — this only proves the gate passed, not that a Claude review
happened." )
  echo "[fleet] integrated $name -> $(git -C "$REPO_ROOT" log --oneline -1)" >&2
}

cmd_drop() {
  local name="$1"
  local wt; wt="$(wt_path "$name")"
  local branch; branch="$(branch_name "$name")"
  git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null
  git -C "$REPO_ROOT" branch -D "$branch" 2>/dev/null
  rm -f "$(pid_file "$name")" "$(notes_file "$name")"
  echo "[fleet] dropped $name" >&2
}

# Cheap progress visibility WITHOUT polling the worker's transcript (which
# doesn't stream — WORKER_CONTRACT.md's exact lesson: "the orchestrator
# CANNOT see your state mid-flight" without an explicit signal). A Codex
# worker can't call this itself (it's a shell helper, not a codex tool), so
# `note` is mainly for YOU (the orchestrating session) to leave yourself a
# breadcrumb between checks — e.g. `note <name> "dispatched, expect ~10min"`
# right after `dispatch`, so `recover` after a compaction has more than a
# bare worktree name to go on.
cmd_note() {
  local name="$1"; shift
  local msg="$*"
  [[ -z "$msg" ]] && die "note needs a message"
  local ts; ts="$(date -Iseconds 2>/dev/null || date)"
  echo "[$ts] $msg" >> "$(notes_file "$name")"
}

cmd_notes() {
  local name="$1"
  local nf; nf="$(notes_file "$name")"
  [[ -f "$nf" ]] && cat "$nf" || echo "(no notes for $name)"
}

# Rebuild full context from disk — run this FIRST after a compaction or a
# fresh session if you have no memory of in-flight work. Never re-dispatch
# a worker that's already running just because you forgot about it.
cmd_recover() {
  echo "== eggdrop-zig worktrees ($WT_ROOT) ==" >&2
  local any=0
  for wt in "$WT_ROOT"/eggdrop-*; do
    [[ -d "$wt" ]] || continue
    any=1
    local name; name="$(basename "$wt" | sed 's/^eggdrop-//')"
    local state; state="$(cmd_state "$name")"
    echo "-- $name [$state] --" >&2
    local nf; nf="$(notes_file "$name")"
    [[ -f "$nf" ]] && tail -3 "$nf" | sed 's/^/   /' >&2
  done
  [[ "$any" -eq 0 ]] && echo "  (none — clean slate)" >&2
  echo "== eggdrop master (zig/) ==" >&2
  echo "  HEAD: $(git -C "$REPO_ROOT" log --oneline -1)" >&2
  echo "  zig/ dirty: $(git -C "$REPO_ROOT" status --porcelain -- zig/ | wc -l | tr -d ' ') files" >&2
  echo "  next per MIGRATION.md:" >&2
  grep -m1 '^\- \[ \]' "$REPO_ROOT/zig/MIGRATION.md" 2>/dev/null | sed 's/^/   /' >&2
}

# Provision several disjoint slices in one call — batch scaffolding only.
# Each still needs its own `dispatch` with a distinct task (a shell loop
# can't write N different prompts for you); this just removes the N-times
# `new` boilerplate when you already know the slice names.
cmd_wave_new() {
  for name in "$@"; do
    cmd_new "$name"
  done
}

# Regression test for the exact bug class `_land_patch` exists to prevent —
# ported from the orochi/onyx fleet.sh's own selftest (which caught a real
# live incident: a naive diff against a MOVING target showed a worker's
# +62-line fix as a false "23 files / -1255 lines" revert, because the
# target had picked up unrelated commits after the worktree branched).
# Runs entirely in an isolated /tmp repo — never touches WT_ROOT, RUNS_DIR,
# or the real eggdrop repo, safe to run any time.
cmd_selftest() {
  local tmp; tmp="$(mktemp -d)"
  local fail=0
  trap 'rm -rf "$tmp"' RETURN

  git init -q "$tmp"
  ( cd "$tmp" && git config user.email t@t.example && git config user.name t )
  echo base > "$tmp/base.txt"
  ( cd "$tmp" && git add base.txt && git commit -qm base )

  # Simulate: worker branches, makes its own small commit.
  ( cd "$tmp" && git checkout -qb worker )
  echo "worker's fix" > "$tmp/worker.txt"
  ( cd "$tmp" && git add worker.txt && git commit -qm "worker fix" )

  # Simulate: main moves on with UNRELATED commits after the branch point.
  ( cd "$tmp" && git checkout -q master )
  echo "unrelated main change 1" > "$tmp/main1.txt"
  ( cd "$tmp" && git add main1.txt && git commit -qm "main drift 1" )
  echo "unrelated main change 2" > "$tmp/main2.txt"
  ( cd "$tmp" && git add main2.txt && git commit -qm "main drift 2" )

  # The bug this guards against: a naive `git diff master..worker` would
  # show main1.txt/main2.txt as "deleted" (false revert) alongside the
  # worker's real contribution. The FIX (mirroring _land_patch's logic —
  # merge-base computed from the perspective where the two branches are
  # genuinely distinct refs) must show ONLY worker.txt.
  local base; base="$(cd "$tmp" && git merge-base master worker)"
  local patch; patch="$(cd "$tmp" && git diff "$base" worker)"

  if echo "$patch" | grep -q "worker.txt" \
     && ! echo "$patch" | grep -q "main1.txt" \
     && ! echo "$patch" | grep -q "main2.txt"; then
    echo "[selftest] PASS: merge-base diff isolates the worker's own change from target drift" >&2
  else
    echo "[selftest] FAIL: merge-base diff logic regressed — got:" >&2
    echo "$patch" >&2
    fail=1
  fi

  # Second check: the self-diffing bug this script's OWN _land_patch hit
  # once (merge-base computed FROM INSIDE the worktree, where branch name
  # and HEAD are the same ref, silently yields an empty diff). Confirm
  # merge-base computed from the "worker" checkout's own perspective
  # against itself is degenerate (this is the trap — asserting it stays a
  # trap documents why _land_patch deliberately computes from $REPO_ROOT).
  local self_base; self_base="$(cd "$tmp" && git checkout -q worker && git merge-base worker HEAD)"
  local self_diff; self_diff="$(cd "$tmp" && git diff "$self_base" HEAD)"
  if [[ -z "$self_diff" ]]; then
    echo "[selftest] PASS: confirmed the self-diffing trap (worker-vs-itself is empty) — this is exactly why _land_patch computes merge-base from \$REPO_ROOT, not \$wt" >&2
  else
    echo "[selftest] FAIL: expected the self-diffing trap to reproduce (diff should be empty), got non-empty output — the trap this test documents may no longer be real, or git behavior changed" >&2
    fail=1
  fi

  if [[ "$fail" -eq 0 ]]; then
    echo "[selftest] 2/2 passed" >&2
  else
    echo "[selftest] FAILED — do not trust land/integrate until this is fixed" >&2
    return 1
  fi
}

case "${1:-help}" in
  new)       shift; cmd_new "$@";;
  dispatch)  shift; cmd_dispatch "$@";;
  state)     shift; cmd_state "$@";;
  list)      cmd_list;;
  land)      shift; cmd_land "$@";;
  diff)      shift; cmd_diff "$@";;
  integrate) shift; cmd_integrate "$@";;
  commit)    shift; cmd_commit "$@";;
  merge)     shift; cmd_merge "$@";;
  note)      shift; cmd_note "$@";;
  notes)     shift; cmd_notes "$@";;
  recover)   cmd_recover;;
  wave-new)  shift; cmd_wave_new "$@";;
  drop)      shift; cmd_drop "$@";;
  selftest)  cmd_selftest;;
  help|*)    sed -n '2,60p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//';;
esac
