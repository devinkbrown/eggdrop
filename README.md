# Zigdrop (Eggdrop 1.10.1 in Pure Zig)

Zigdrop is a clean-slate Zig rewrite of the Eggdrop IRC bot with 1:1 behavioral parity across IRC, DCC/Partyline, Botnet userfile sharing, Tcl and Python scripting, WebUI management, and loadable custom C modules — without legacy C build systems (`autoconf`, `meson`, `libop`, `opssl`, `LMDB`, or external `libtcl`).

## Highlights

- **Zero-C Core & Pure-Zig TLS**: Native `epoll`/`kqueue`/Windows reactor and **ArmorTLS** (TLS 1.3 / 1.2, X25519MLKEM768 & X-Wing post-quantum key exchange, ECH/HPKE, OCSP/SCT/CRL, self-signed certs).
- **Pure-Zig Tcl 9.1 (with Tcl 8.x Compat Layer) + Optional CPython 3.14**: Implements modern Tcl 9.1 (`const`, `lseq`, `lpop`, `lremove`, `ledit`, `lmap`, `lfilter`, `unicode`, `readFile`/`writeFile`, `try`/`throw`, `apply`, `tailcall`, strict I/O profiles) alongside an automatic scoped Tcl 8.x compatibility layer for legacy `.tcl` scripts without `libtcl`, plus optional embedded CPython 3.14 (`-Denable-python=true`) with all 247 commands and `eggdrop.tcl` cross-bridge.
- **23 Built-in Pure-Zig Modules + C-ABI SDK**: All shipping Eggdrop modules live in pure Zig, plus a standalone header SDK (`zig/compat/include/`) and drop-in compiler (`zig build modules`) for custom/third-party C `.so` modules.
- **Unified Configuration**: Reads modern TOML (`eggdrop.toml`, `eggdrop-basic.toml`) and legacy `.conf` directly, validates with `--check-config`, converts `.conf` -> `.toml` via `--convert-conf`, and serves a browser setup wizard with `-w`.
- **Crash-Safe & Legacy Storage**: Pluggable WAL KV backend (`wal_kv`, replacing LMDB) alongside full `#4v:` flat-file userfile/chanfile compatibility (`flat_file`).

## Quick Start

```sh
cd zig
zig build

# Validate config
./zig-out/bin/zigdrop --check-config ../eggdrop-basic.toml

# Run in foreground (-n) and create userfile on first run (-m)
./zig-out/bin/zigdrop -n -m ../eggdrop-basic.toml
```

Or launch the browser setup wizard to generate a config interactively:

```sh
./zig-out/bin/zigdrop -w 8080 ../mybot.toml
```

Convert an existing legacy `.conf` file to modern TOML:

```sh
./zig-out/bin/zigdrop --convert-conf ../mybot.conf ../mybot.toml
```

## Repository Layout

| Path | Purpose |
|------|---------|
| [`zig/`](zig/) | Pure-Zig source (`zig/src/`), build graph (`zig/build.zig`), C-ABI SDK (`zig/compat/`), and drop-in C modules (`zig/modules/`) |
| [`doc/`](doc/) | Architecture, configuration, scripting, module SDK, TLS, WebUI, and botnet guides |
| [`scripts/`](scripts/) | Shipped Tcl/Python scripts (`scripts/eggtools.py`, `scripts/eggheads/`, `scripts/eggheads-site/`) |
| [`help/`](help/), [`language/`](language/), [`text/`](text/) | Partyline help files, localization tables, MOTD/banners |
| [`eggdrop.toml`](eggdrop.toml), [`eggdrop-basic.toml`](eggdrop-basic.toml) | Modern TOML configuration reference & starter template |
| [`eggdrop.conf`](eggdrop.conf), [`eggdrop-basic.conf`](eggdrop-basic.conf) | Legacy Tcl-style configuration references (directly supported) |

## Documentation

- [Installation & Build Guide](INSTALL.md)
- [Feature Overview](FEATURES.md)
- [Upgrading & Migration](UPGRADING.md)
- [Release Notes](NEWS.md)
- [Architecture](doc/ARCHITECTURE.md) · [Configuration](doc/CONFIGURATION.md) · [Scripting](doc/SCRIPTING.md) · [Modules & C SDK](doc/MODULES.md) · [ArmorTLS](doc/TLS.md) · [WebUI](doc/WEBUI.md) · [Botnet & DCC](doc/BOTNET_AND_DCC.md)

## License

GPL-2.0-or-later — see [`COPYING`](COPYING), [`AUTHORS`](AUTHORS), and [`THANKS`](THANKS).
