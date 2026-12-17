# Scripting Guide (Tcl 9.1 + Tcl 8.x Compat & Python 3.14)

Zigdrop unifies Tcl and Python execution behind a single `BotState` implementation (`zig/src/script/egg_api.zig`), exposing the full **275-command** API surface cleanly to both languages across all **69 bind tables**.

## Pure-Zig Tcl 9.1 Engine (`tcl.zig`, `tcl_compat.zig`, `tcl_egg.zig`)

No external `libtcl` package is required. The built-in interpreter targets **Tcl 9.1 (`9.1.0`)** by default while automatically supporting legacy **Tcl 8.0–8.6** Eggdrop scripts through an isolated **Tcl 8.x Compatibility Layer**:

- **Tcl 9.1 & 9.0 Features**:
  - **Immutable Variables & Lambdas**: `const` (protected against `set`/`incr`/`unset`), `info consts`, `info commandtype`, `apply`, `tailcall`.
  - **Modern Lists & Functional Loops**: `lseq` (TIP #746 literal numeric ranges `to`, `..`, `by`, `count`), `lpop` (including nested path indexing), `lremove`, `ledit`, `lmap`, `lfilter` (TIP #735), and `lsort -stride` / `-index`.
  - **Unicode & Strings**: `unicode isvalid|normalize|codepoints|fromcodepoints` (`NFC`/`NFD`/`NFKC`/`NFKD`), `string insert`, `string cat`, `string is -strict -failindex dict|unicode|entier|...`.
  - **Numeric Syntax & C99 Math**: Digit-grouping underscores (`1_000_000`, `0xFF_FF`), explicit `0d`/`0o`/`0b`/`0x` prefixes, Tcl 9 decimal leading zeros (`010 == 10` at top level), plus C99 `expr` functions (`sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `sinh`, `cosh`, `tanh`, `exp`, `log`, `log10`, `log2`, `pow`, `hypot`, `fmod`, `isqrt`, `cbrt`, `trunc`, `isnan`, `isinf`, `isfinite`).
  - **File, Channel & Error Handling**: `readFile`, `writeFile`, `file home|tildeexpand|tempdir|normalize|split|isdirectory|size|mkdir|delete`, `chan configure|gets|read|puts|close|eof|flush|isbinary|names`, `encoding profiles|system|names|convertto|convertfrom` (`strict`, `replace`, `tcl8`), `try ... on|trap ... finally`, `throw`, `clock monotonic|microseconds|add ... weekdays`, `tcl::timer` (microsecond monotonic timer without colliding with Eggdrop's IRC `timer`), `timerate`, and `package vsatisfies` (TIP #268 range syntax such as `8.5-`).
  - **Core Dodekalogue, Dicts & Arrays**: Full quoting/substitution, `proc` (defaults + `args`), `global`/`upvar`/`uplevel`, `namespace`, `rename`, `switch`, `regexp`/`regsub`, `dict getdef|remove|unset|replace|merge|incr|append|lappend`, `array default get|set|exists|unset`, and bounded step budgets.

### Tcl 8.x Compatibility Layer (`tcl_compat.zig`, `tcl::compat`)

Legacy Eggdrop `.tcl` scripts written for Tcl 8.0–8.6 work alongside modern Tcl 9.1 scripts without polluting the global Tcl 9.1 environment:

- **Configurable `[tcl] compat_mode`** (or `tcl::compat mode <mode>`):
  - `auto` *(default)*: Runs top-level code as Tcl 9.1 (`9.1.0`) with Tcl 8 shims active. When a script is loaded via `source`, `detectScriptCompat` checks optional header pragmas (`# tcl-compat: tcl8|tcl9_strict|auto` / `# zigdrop-compat: ...`) and performs a two-pass quote/brace/nesting-aware scan (discovering forward-referenced user polyfill `proc`s, ignoring `#` comments and quoted strings, checking non-UTF-8 encoding, `package require Tcl 8.x` vs `9.x`, `trace variable`/`vdelete`, `string bytelength`, `case`, `tcl_precision`, trailing `nonewline`, `~` paths, `expr` leading-zero octals `0755` vs Tcl 9 `08`/`0d`/`0o`/numeric underscores without tripping on `$var1_2`, and Tcl 9.0/9.1 commands like `const`, `lseq`, `lpop`, `lfilter`, `unicode`, `readFile`) to automatically isolate pure Tcl 9 scripts in `tcl9_strict`, legacy scripts in `tcl8`, and hybrid/portable scripts in `auto` (with runtime `package require Tcl 8.x` also activating `tcl8` inside its scope). Procs defined inside a detected/scoped file lexically capture their script's compatibility flags so they keep working even when called later from top-level code or a different mode.
  - `tcl9_strict`: Enforces pure Tcl 9.1 semantics (`package require Tcl 8.5` fails, `-profile strict` rejects invalid UTF-8 on reads, automatic `~` expansion disabled, removed legacy forms like `case`, `string bytelength`, `trace variable`/`vdelete`, and trailing `nonewline` raise errors, and namespace reads do not fall back to globals).
  - `tcl8`: Global Tcl 8.6 (`8.6.18`) emulation across the whole interpreter (also available via `scripts/tcl8_compat.tcl`).
- **Runtime Inspection & Per-Block Helpers (`tcl::compat`)**:
  - `tcl::compat mode ?auto|tcl9_strict|tcl8?` — query or switch compatibility mode.
  - `tcl::compat detect ?-file? scriptOrPath` / `tcl::compat detected` — inspect static auto-detection `mode`, `reason`, `confidence` (`high`/`medium`/`default`), scores, and `encoding_profile` for any inline snippet or file, or list auto-detected modes for all sourced scripts.
  - `tcl::compat status` / `tcl::compat active` / `tcl::compat scripts` — inspect active flags and scripts that triggered scoped Tcl 8 compatibility.
  - `tcl::compat eval ?-version 8.6|9.1? script` and `tcl::compat source ?-version 8.6|9.1? fileName` — execute inline code or source files in an explicit version scope (`source -compat tcl8 ...` and `source -profile strict|replace|tcl8 ...` are also supported directly).
  - `tcl::compat enable|disable octal|tilde|io|commands|package|ns_fallback|version` — fine-grained per-feature toggles.

- **Eggdrop Extensions**: All bind types (`bind`/`unbind`), channels (`channel add|set|remove|get`, `setudef`), queues (`putserv`/`puthelp`/`putquick`/`putnow`/`putdcc`), userfile & hostmask APIs, timers (`timer`/`utimer`/`killtimer`/`killutimer`), `package provide eggdrop 1.10.1`, and config globals (`nick`, `botnick`, `botname`, `owner`, `userfile`, `chanfile`, `help-path`, `text-path`, `mod-path`, `kick-method`, `modes-per-line`, `keep-nick`, `learn-users`, etc.).

### Included Script Collections

- [`scripts/`](../scripts/): Standard Eggdrop scripts (`alltools.tcl`, `action.fix.tcl`, `compat.tcl`, `tcl8_compat.tcl`, `dccwhois.tcl`, `cmd_resolve.tcl`, `getops.tcl`, `klined.tcl`, `notes2.tcl`, `perf_track.tcl`, `ques5.tcl`, `quotepong.tcl`, `sentinel.tcl`, `userinfo.tcl`) plus `eggtools.py` & `conf2toml.py`.
- [`scripts/eggheads/`](../scripts/eggheads/): Curated scripts fetched from `eggheads/autoscripts`.
- [`scripts/eggheads-site/`](../scripts/eggheads-site/): Community/official scripts fetched from `https://www.eggheads.org/scripts/` (including Tcl 8.4/8.5 scripts such as `arbchanmodes.tcl` and `listmode.tcl` via the Tcl 8.x compatibility layer; scripts requiring external C Tcl extensions such as `http`/`tdom`/`tls` fail cleanly with `can't find package ...`).

## Embedded CPython 3.14 (`python.zig`, `scripts/eggtools.py`)

`zig build` automatically detects CPython 3.14 headers (`/usr/include/python3.14/Python.h`) and enables embedded Python when present (use `-Denable-python=false` for a zero-dependency binary, or `-Denable-python=true` to require it):

```sh
cd zig && zig build
```

Features:
- Exposes all 275 commands via the `eggdrop` Python module and `eggdrop.tcl` cross-language invocation bridge (`py -> tcl` and `tcl -> py` `pysource`).
- [`scripts/eggtools.py`](../scripts/eggtools.py): Decorator-based bind helpers and ergonomic wrappers mirroring `alltools.tcl`.
- `.py` paths listed under `[scripts] load = [...]` in `.toml` (or sourced via `pysource` / `loadmodule python`) are automatically dispatched to the Python engine.
