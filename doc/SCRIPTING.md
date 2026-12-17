# Scripting Guide (Tcl 8.6 & Python 3.14)

Zigdrop unifies Tcl and Python execution behind a single `BotState` implementation (`zig/src/script/egg_api.zig`), exposing the full **247-command** API surface cleanly to both languages.

## Pure-Zig Tcl 8.6 Engine (`tcl.zig`, `tcl_egg.zig`)

No external `libtcl` package is required. The built-in interpreter implements:

- **Core Tcl 8.6 syntax**: Dodekalogue quoting/braces/command & variable substitution, `expr`, `proc` (defaults + `args`), `return`/`break`/`continue`/`catch`/`error`, `global`/`upvar`/`uplevel`, `rename`, `unset`, `incr`/`append`.
- **Namespaces & Traces**: `namespace eval`/`current`/`exists`/`children`/`delete`, `variable`, namespace-qualified procedures and variables (`$ns::var`, `$::ns::var`), and `trace` (`variable`, `add`, `remove`, `vdelete`).
- **Collections, Regex & Introspection**: `list`/`lindex`/`lrange`/`lappend`/`linsert`/`lreplace`/`lsearch`/`lsort`/`lreverse`/`lrepeat`/`lassign`, `string` subcommands, `format`/`scan`, `dict`, `array`, `regexp`/`regsub`, `switch`, `clock`, `file`, `info`, `package provide`/`require`/`vsatisfies` (with `package provide eggdrop 1.10.1` pre-registered).
- **File Channel I/O**: `open`, `close`, `gets`, `read`, `eof`, `flush`, `fconfigure`, and channel `puts`.
- **Eggdrop Extensions**: All bind types (`bind`/`unbind`), channels (`channel add|set|remove|get`, `setudef`), queues (`putserv`/`puthelp`/`putquick`/`putnow`/`putdcc`), userfile & hostmask APIs, timers (`timer`/`utimer`/`killtimer`/`killutimer`), and config globals (`nick`, `botnick`, `botname`, `owner`, `userfile`, `chanfile`, `help-path`, `text-path`, `mod-path`, `kick-method`, `modes-per-line`, `keep-nick`, `learn-users`, etc.).

### Included Script Collections

- [`scripts/`](../scripts/): Standard Eggdrop scripts (`alltools.tcl`, `action.fix.tcl`, `compat.tcl`, `dccwhois.tcl`, `cmd_resolve.tcl`, `getops.tcl`, `klined.tcl`, `notes2.tcl`, `perf_track.tcl`, `ques5.tcl`, `quotepong.tcl`, `sentinel.tcl`, `userinfo.tcl`) plus `eggtools.py` & `conf2toml.py`.
- [`scripts/eggheads/`](../scripts/eggheads/): Curated scripts fetched from `eggheads/autoscripts`.
- [`scripts/eggheads-site/`](../scripts/eggheads-site/): Community/official scripts fetched from `https://www.eggheads.org/scripts/` (scripts requiring external C Tcl extensions such as `http`/`tdom`/`tls` fail cleanly with `can't find package ...` when loaded).

## Embedded CPython 3.14 (`python.zig`, `scripts/eggtools.py`)

Build with `-Denable-python=true` to embed CPython 3.14:

```sh
cd zig && zig build -Denable-python=true
```

Features:
- Exposes all 247 commands via the `eggdrop` Python module and `eggdrop.tcl` cross-language invocation bridge (`py -> tcl` and `tcl -> py` `pysource`).
- [`scripts/eggtools.py`](../scripts/eggtools.py): Decorator-based bind helpers and ergonomic wrappers mirroring `alltools.tcl`.
- `.py` paths listed under `[scripts] load = [...]` in `.toml` (or sourced via `pysource` / `loadmodule python`) are automatically dispatched to the Python engine.
