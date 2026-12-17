# Upgrading & Migrating to Zigdrop

Back up your existing `.conf`/`.toml`, userfile, chanfile, and custom scripts/modules before migrating.

## Converting Legacy `.conf` to `.toml`

Zigdrop natively reads both legacy `.conf` and modern `.toml` files (auto-detected by extension and content). To convert an existing `.conf` to TOML:

```sh
./zig/zig-out/bin/zigdrop --convert-conf oldbot.conf newbot.toml
./zig/zig-out/bin/zigdrop --check-config newbot.toml
```

Common `.conf` -> `.toml` mappings:

| Legacy `.conf` (Tcl) | Modern `.toml` |
|----------------------|----------------|
| `set nick "MyBot"` | `[bot]` `nick = "MyBot"` |
| `set owner "MyNick"` | `[bot]` `owner = "MyNick"` |
| `server add irc.example.net +6697` | `[servers]` `list = ["irc.example.net:+6697"]` |
| `channel add #chan { +bitch }` | `[channels]` `list = ["#chan"]` + `[[chanset]]` |
| `loadmodule server` | `[modules]` `load = ["server"]` |
| `source scripts/alltools.tcl` | `[scripts]` `load = ["scripts/alltools.tcl"]` |
| `unbind dcc n simul *dcc:simul` | `[tcl]` `commands = ["unbind dcc n simul *dcc:simul"]` |

TOML keys use underscores (`mod_path`, `store_backend`, `botnet_nick`) where `.conf` uses hyphens (`mod-path`, `botnet-nick`).

## Storage Backend (`wal_kv` vs `flat_file`)

- `[paths] store_backend = "wal_kv"` (also accepts `"lmdb"` as an alias for config compatibility) uses Zigdrop's pure-Zig CRC32 WAL KV store (`wal_path`, defaulting to `zigdrop.wal`).
- `[paths] store_backend = "flat_file"` (or `"flat"`) reads and writes classic Eggdrop `#4v:` userfiles and dynamic chanfiles atomically via `<file>.tmp` -> `fsync` -> rename.

## Migrating Custom C Modules

Built-in Eggdrop modules (`server`, `irc`, `channels`, `blowfish`, `pbkdf2`, `ctcp`, `console`, `notes`, `seen`, `assoc`, `uptime`, `ident`, `woobie`, `msgcounter`, `compress`, `transfer`, `filesys`, `wire`, `share`, `dns`, `python`, `twitch`, `webui`) now run directly in pure Zig and do **not** need `.so` files.

For custom third-party C modules:

1. Copy your `.c` module source into `zig/modules/` (or pass `-Dmodule=/path/to/mod.c`).
2. Compile with `cd zig && zig build modules`.
3. Load `"<name>.so"` in `[modules] load = [...]` with `mod_path = "zig/zig-out/modules"`.

Existing `#include "src/mod/module.h"` or `#include "eggdrop/module.h"` modules compile without legacy Eggdrop headers or `libop`. See [doc/MODULES.md](doc/MODULES.md) for details.

## Upstream Eggdrop Differences

- `-n` keeps the bot in the foreground; `-t` enters terminal mode.
- TLS 1.2/1.3 is built directly into ArmorTLS (OpenSSL is no longer required).
- Tcl 9.1 and legacy Tcl 8.x scripts run via Zigdrop's built-in pure-Zig interpreter with automatic per-script compatibility detection — without installing `libtcl`.
