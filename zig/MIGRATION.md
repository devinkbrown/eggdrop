# eggdrop → Zig migration

## Approach

Clean-room Zig core, not a line-by-line port. Behavior parity, not code parity.
The C tree keeps building and running throughout — this is a strangler fig, not
a branch cut. `zig/` grows alongside `src/` + `libop/` until it can replace them.

## Hard requirements

- **Tcl script compatibility.** Existing eggdrop Tcl scripts (binds, `putserv`,
  the whole Tcl API surface eggdrop scripts rely on) must keep working
  unmodified. The Zig core links against the same Tcl C API (`libtcl`) eggdrop
  already uses — Zig's C interop makes this direct (`@cImport` on `tcl.h`).
- **TOML config stays, reimplemented.** This fork already moved to
  `eggdrop.toml` (see `eggdrop-basic.toml`, `eggdrop-libera-perf.toml`) instead
  of the old `.conf` format. Keep that config surface; parse it with a Zig
  TOML implementation (`libop/src/toml.c` is the C reference for the schema,
  not code to link against).
- **Feature parity with this fork's additions**, not stock eggdrop: io_uring
  I/O, opssl TLS, async thread-pool socket read-ahead, DNS resolution cache,
  WebUI, IRCv3 batch/EXTBAN/SASL SCRAM, DCC transfer-rate/ETA, MOTD/banner
  caching. Check `git log --oneline` on the C tree for the full feature list
  before considering a module "ported" — losing a feature during rewrite is a
  regression, not a simplification.

## Sequencing (strangler fig)

1. **Zig-native primitives layer** (this step). Not a port of `libop` itself
   — `libop` is shared C infra used by other C projects (ophion, orochi) and
   stays untouched. Instead, build a small Zig equivalent of the primitives
   eggdrop's core actually needs (strbuf, arena, htab, event/reactor), using
   Zig idioms (`std.ArrayList`, `std.heap.ArenaAllocator`, error unions)
   rather than transliterating the C.
2. Core event loop / reactor in Zig, replacing `libop`'s io_uring wrapper for
   the eggdrop process specifically.
3. Config: TOML loader + the `Config`/`egg_config` struct shape, in Zig.
4. Tcl bridge: bind table, `putserv`/`putlog`/etc. Tcl commands, script
   loading — the part that must be bug-for-bug compatible with existing
   scripts.
5. IRC protocol core (parser, dispatch), then modules (`.mod/` → Zig modules)
   one at a time, leaf/low-traffic modules first.
6. Retire the meson C build once nothing depends on it.

## Build

`zig/build.zig` is a separate build graph from `meson.build` during the
transition — it does not yet touch `src/` or `libop/`. Run with:

    zig build test    # from zig/
    zig build          # produces zig-out/ artifacts as pieces come online

## Status

- [x] `zig/` skeleton + this doc
- [x] `strbuf` primitive ported (`zig/src/strbuf.zig`) — proof of pipeline
- [x] arena allocator wrapper (`zig/src/event_arena.zig`, wraps
      `std.heap.ArenaAllocator` — no need to hand-roll overflow blocks like
      `op_arena.h` does, Zig's stdlib arena already does that)
- [ ] event/reactor core
- [ ] TOML config loader
- [ ] Tcl C API bridge
- [ ] first IRC module ported
