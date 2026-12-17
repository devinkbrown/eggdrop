# Zigdrop News & Changelog

## Zigdrop 1.10.1 (Pure-Zig Rewrite)

Major architectural milestone replacing the C/Meson/`libop`/`opssl` implementation with pure Zig while retaining 1:1 Eggdrop 1.10.1 feature and scripting parity:

- **Zero-C Core**: All core utilities (`flags`, `match`, `rfc1459`, `cidr`, `timers`, `logging`, `misc`, `reactor`), storage (`flat_file` + `wal_kv`), config parser (`config.zig` + `conf2toml`), IRCv3/IRCX/SASL client, DCC/Partyline/Telnet, Botnet/Share, WebUI HTTP/WebSocket server, and all 23 built-in modules implemented in pure Zig.
- **ArmorTLS Cryptographic Stack**: Pure-Zig TLS 1.3 & 1.2 (`zig/src/crypto/`), hybrid post-quantum key exchange (`X25519MLKEM768`, `X-Wing`), ECH/HPKE, OCSP/SCT/CRL, X.509 certificate verification and generation, and DNS-over-TLS.
- **Built-in Pure-Zig Tcl 9.1 Engine & Auto-Detected Tcl 8.x Compat Layer**: Full Tcl 9.1 (`9.1.0`) evaluation without `libtcl` (`const`, `lseq`, `lpop`, `lremove`, `ledit`, `lmap`, `lfilter`, `unicode`, `readFile`/`writeFile`, `try`/`throw`, `apply`, `tailcall`, UTF-8 string indexing, C99 math, `tcl::timer`) plus an automatic per-script Tcl 8.x (`8.6.18`) compatibility detector (`tcl_compat.zig`, `tcl::compat`, `[tcl] compat_mode = "auto|tcl9_strict|tcl8"`), verified against shipped scripts, `eggheads/autoscripts`, and `eggheads.org/scripts/` packages.
- **Optional CPython 3.14 Integration**: All 247 commands mirrored at 1:1 parity with Tcl, plus cross-bridge (`eggdrop.tcl`) enabled via `-Denable-python=true`.
- **Standalone C-ABI Compatibility SDK (`zig/compat/`)**: Drop-in compilation (`zig build modules`) and runtime `Function *global[0..342]` + `struct dcc_t` ABI parity for custom legacy C Eggdrop `.so` modules, with legacy C source and build infrastructure removed from the tree.
- **Unified Configuration & CLI**: `zigdrop --convert-conf`, `zigdrop --check-config`, and `zigdrop -w` interactive web setup wizard.
