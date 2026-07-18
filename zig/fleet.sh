#!/usr/bin/env bash
# zig/fleet.sh — lean Codex-worktree dispatcher for the eggdrop→Zig migration.
#
# Deliberately NOT the full orochi/onyx fleet.sh (783 lines, multi-repo,
# landing-site-aware). eggdrop-zig is one repo with a much smaller migration
# surface, so this stays small — but it carries the two fixes that actually
# matter, both learned the hard way on the orochi/onyx fleet:
#
#   1. AGENTS.md auto-read: codex reads one AGENTS.md per directory walking
#      git-root -> cwd, on EVERY `codex exec` in that worktree. Writing the
#      eggdrop-zig house rules there ONCE means every dispatch after `new`
#      is just the task-specific delta — not a re-typed multi-paragraph
#      context dump (that's what made the first crypto-foundation dispatch
#      prompt so expensive; this fixes it going forward).
#   2. Real liveness: never classify a worker via `pgrep -f <slug>` (matches
#      your OWN shell/grep invocation and reports a dead worker as alive).
#      Classify by a RECORDED pid (kill -0) plus the actual `git diff` state.
#
# COMMANDS
#   new     <name> [--from REF]      provision a worktree + branch + AGENTS.md
#   dispatch <name> <prompt...>      launch a background codex exec in it
#   state   <name>                   running | done-ok | done-empty | failed | absent
#   list                             dashboard of every eggdrop-zig worktree
#   diff    <name>                   show the worker's diff (tracked + untracked)
#   commit  <name> [message]         commit the worker's changes in the worktree
#   merge   <name>                   merge the worker's branch into eggdrop master
#                                     (run this ONLY after you've reviewed the diff —
#                                     this script never auto-merges, on purpose)
#   drop    <name>                   remove worktree + branch (after merge or reject)
#   help
#
# Batching note (quota discipline): give each dispatch enough scope to be
# worth its cold Codex context — port a coherent group of files, not one
# function at a time. Prefer 1 well-scoped job over 5 fragments.
#
# Workflow shape (you, the orchestrating Claude session, do steps 3-4):
#   ./fleet.sh new tls-handshake
#   ./fleet.sh dispatch tls-handshake "port tls_record.zig + tls_resumption.zig ..."
#   ./fleet.sh state tls-handshake        # poll until done-ok
#   [Agent tool -> eggdrop-tls or eggdrop-zig-coder, independent review]
#   ./fleet.sh diff tls-handshake         # spot-check yourself too
#   ./fleet.sh commit tls-handshake "..." # if the worker didn't commit
#   ./fleet.sh merge tls-handshake
#   ./fleet.sh drop tls-handshake

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WT_ROOT="${EGGDROP_WT_ROOT:-/tmp/eggdrop-wt}"
RUNS_DIR="${EGGDROP_RUNS_DIR:-/tmp/eggdrop-codex-runs}"
STATE_DIR="${EGGDROP_STATE_DIR:-$WT_ROOT/.state}"
mkdir -p "$WT_ROOT" "$RUNS_DIR" "$STATE_DIR"

wt_path() { echo "$WT_ROOT/eggdrop-$1"; }
branch_name() { echo "eggdrop-zig/$1"; }
pid_file() { echo "$STATE_DIR/$1.pid"; }
log_file() { echo "$RUNS_DIR/$1.jsonl"; }

die() { echo "fleet.sh: $*" >&2; exit 1; }

write_agents_md() {
  local wt="$1"
  cat > "$wt/AGENTS.md" <<'EOF'
# eggdrop-zig worker contract (auto-read by codex — DO NOT commit this file)

You are working inside a git worktree of Devin's eggdrop repo, on the Zig
strangler-fig migration living under `zig/`. Read `zig/MIGRATION.md` first —
it is the source of truth for the plan, sequencing, and hard requirements.
This file is just the standing house rules; your actual task arrives as a
separate message.

## Hard rules, every dispatch

- **Zig 0.17.0-dev.1282+c0f9b51d8**: `std.ArrayList` is UNMANAGED by default
  in this version. Use `.empty` + pass the allocator to every call
  (`appendSlice(allocator, ...)`) — there is no `.init()`/managed wrapper the
  way older Zig docs show. See `zig/src/strbuf.zig` for the idiom.
- **Zig-idiomatic, not a C transliteration.** Match the doc-comment style in
  `zig/src/strbuf.zig` / `zig/src/event_arena.zig`: explain what C thing a
  file replaces and why the Zig version differs, don't just port bytes.
- **Crypto/TLS ports from orochi** (`/home/kain/orochi/src/crypto/`, if your
  task touches this): READ-ONLY reference, never edit anything under
  `/home/kain/orochi`. New files get `SPDX-License-Identifier:
  GPL-2.0-or-later` (NOT orochi's AGPL-3.0-or-later), keep the `Devin Brown`
  copyright line. Preserve every security invariant across the port —
  constant-time `Secret(T)`, fail-closed parsing, nonce/sequence uniqueness —
  not just the byte-level output. Port each file's KAT/test-vector suite
  ALONGSIDE the code, never as an afterthought.
- **Strangler fig**: the live C tree (`src/`, `libop/`, the meson build)
  keeps building and running throughout. Never touch it from a `zig/` task
  unless explicitly told to.
- **Stay in your lane.** Only touch files inside your assigned scope
  (usually `zig/src/...` plus `zig/build.zig` / `zig/src/root.zig` for
  wiring, and a status-line append to `zig/MIGRATION.md` — never rewrite the
  rest of that doc).
- **Prove it, don't claim it.** Before finishing, run `zig build test` from
  `zig/` yourself and report the REAL test count from the summary line, not
  an assumption. If you added tests, confirm the count actually grew.
- **Commit your own work** in this worktree when done (a clear conventional
  commit message) so the orchestrator can review the commit, not a pile of
  uncommitted changes.

No further messages after your task arrives — begin immediately, infer the
owned file scope from the task if it isn't spelled out, never ask a
clarifying question back (flag genuine ambiguity in your final report
instead and make the most reasonable call).
EOF
  # Never let the worker accidentally commit its own contract file.
  # (A linked worktree's `.git` is a FILE, not a dir — resolve the real
  # common-dir's info/exclude via git itself rather than assuming the path.)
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
  local prompt="$*"
  [[ -z "$prompt" ]] && die "dispatch needs a prompt"
  local wt; wt="$(wt_path "$name")"
  [[ -d "$wt" ]] || die "no such worktree: $name (run 'new' first)"
  local pf; pf="$(pid_file "$name")"
  local lf; lf="$(log_file "$name")"
  [[ -f "$pf" ]] && kill -0 "$(cat "$pf")" 2>/dev/null && die "already running: $name"

  # Task-only over stdin — no contract-prepend truncation bug (that bug was
  # specific to an older double-write pattern; AGENTS.md replaces the
  # contract-prepend entirely here, so this is just the task text).
  ( codex exec --dangerously-bypass-approvals-and-sandbox -C "$wt" \
      --skip-git-repo-check -o "$RUNS_DIR/$name.md" --json - <<< "$prompt" \
      > "$lf" 2>&1 &
    echo $! > "$pf" )
  sleep 0.2
  echo "[fleet] dispatched $name (pid $(cat "$pf" 2>/dev/null))" >&2
}

cmd_state() {
  local name="$1"
  local wt; wt="$(wt_path "$name")"
  [[ -d "$wt" ]] || { echo "absent"; return; }
  local pf; pf="$(pid_file "$name")"
  if [[ -f "$pf" ]] && kill -0 "$(cat "$pf")" 2>/dev/null; then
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

cmd_diff() {
  local name="$1"
  local wt; wt="$(wt_path "$name")"
  git -C "$wt" --no-pager diff HEAD
  echo "--- untracked ---"
  git -C "$wt" status --porcelain | awk '/^\?\?/{print $2}'
}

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

cmd_drop() {
  local name="$1"
  local wt; wt="$(wt_path "$name")"
  local branch; branch="$(branch_name "$name")"
  git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null
  git -C "$REPO_ROOT" branch -D "$branch" 2>/dev/null
  rm -f "$(pid_file "$name")"
  echo "[fleet] dropped $name" >&2
}

case "${1:-help}" in
  new)      shift; cmd_new "$@";;
  dispatch) shift; cmd_dispatch "$@";;
  state)    shift; cmd_state "$@";;
  list)     cmd_list;;
  diff)     shift; cmd_diff "$@";;
  commit)   shift; cmd_commit "$@";;
  merge)    shift; cmd_merge "$@";;
  drop)     shift; cmd_drop "$@";;
  help|*)   sed -n '2,45p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//';;
esac
