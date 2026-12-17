# Installing & Building Zigdrop

## Requirements

- **Zig 0.17.0+** (only required toolchain; bundles C compilation support for the C-ABI module SDK)
- **Optional**: Python 3.14 development headers (`/usr/include/python3.14` and `libpython3.14`) if building with `-Denable-python=true`

No `autoconf`, `make`, `meson`, `ninja`, `openssl`, `libtcl`, or `lmdb` packages are required.

## Building

From the `zig/` directory:

```sh
cd zig

# Build zigdrop binary (zig-out/bin/zigdrop) + drop-in C compat modules (zig-out/modules/*.so)
zig build

# Optimized ReleaseSafe build
zig build -Doptimize=ReleaseSafe

# Enable embedded CPython 3.14 scripting
zig build -Denable-python=true

# Compile only drop-in modules from zig/modules/ (or import an external C module)
zig build modules
zig build modules -Dmodule=/path/to/my_module.c
```

## Running the Test Suites

All test suites live inside `zig/build.zig`:

```sh
cd zig

# Fast subsystem suites
zig build test-script --summary all    # Bindings, egg_api, Pure-Zig Tcl 9.1 + Tcl 8.x compat + shipped/Eggheads scripts
zig build test-irc --summary all       # IRC/IRCv3/IRCX/SASL/queue/loopback mock-IRCd
zig build test-dcc --summary all       # DCC chat, partyline commands, telnet auth
zig build test-botnet --summary all    # Tandem botnet linking & userfile share
zig build test-webui --summary all     # WebUI HTTPS/HTTP REST API, WebSocket & web setup
zig build test-mod --summary all       # 23 built-in Zig modules + live C-ABI .so tests
zig build test-e2e --summary all       # Full ZigdropRuntime end-to-end tests
zig build test-python --summary all    # Embedded CPython 3.14 + eggdrop.tcl bridge

# Full core + crypto suites
zig build test-crypto --summary all    # ArmorTLS 1.3/1.2, PQ-KX, X.509/OCSP/SCT/CRL, Wycheproof
zig build test-core --summary all      # Core/net/store/config/script tests
```

## CLI Options

```sh
./zig/zig-out/bin/zigdrop --help
```

| Flag | Description |
|------|-------------|
| `-h`, `--help` | Show CLI usage and exit |
| `-v`, `--version` | Show version and enabled features (Python / C-ABI Compat) |
| `-n` | Stay in foreground instead of backgrounding |
| `-t` | Run interactively attached to terminal |
| `-c` | Periodically display channel stats |
| `-m` | Create userfile on startup |
| `-w`, `--web-setup [port] [out]` | Start browser setup wizard (defaults: `8080`, `eggdrop.toml`) |
| `--convert-conf <in> [out]` | Convert legacy Eggdrop `.conf` to `.toml` |
| `--check-config <path>` | Parse and validate `.toml` or `.conf` without connecting |

## First Run

```sh
cp eggdrop-basic.toml mybot.toml
$EDITOR mybot.toml
./zig/zig-out/bin/zigdrop --check-config mybot.toml
./zig/zig-out/bin/zigdrop -n -m mybot.toml
```

See [doc/CONFIGURATION.md](doc/CONFIGURATION.md) for all sections and options.
