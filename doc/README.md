# Zigdrop Documentation

Complete reference guides for running, configuring, scripting, and extending Zigdrop:

| Document | Topics Covered |
|----------|----------------|
| [ARCHITECTURE.md](ARCHITECTURE.md) | `zig/src/` subsystem layout, reactor, ArmorTLS, storage, runtime lifecycle |
| [CONFIGURATION.md](CONFIGURATION.md) | TOML sections, legacy `.conf` migration, CLI flags, `[[chanset]]`, storage backends |
| [SCRIPTING.md](SCRIPTING.md) | Pure-Zig Tcl 9.1 + auto-detected Tcl 8.x compat layer, `egg_api` (247 commands), CPython 3.14 & `eggdrop.tcl` bridge, binds, timers |
| [MODULES.md](MODULES.md) | All 23 built-in Zig modules + C-ABI Compatibility SDK (`zig/compat/`) & drop-in `zig build modules` |
| [TLS.md](TLS.md) | ArmorTLS 1.3/1.2, PQ hybrid KX, ECH/HPKE, certificate verification, OCSP/SCT/CRL, DoT |
| [WEBUI.md](WEBUI.md) | Embedded WebUI HTTPS/WebSocket server, REST `/api/*` endpoints, Auth, and Web Setup (`-w`) |
| [BOTNET_AND_DCC.md](BOTNET_AND_DCC.md) | DCC partyline, Telnet, botnet tandem protocol, and userfile sharing |

Root guides: [README](../README.md) · [INSTALL](../INSTALL.md) · [FEATURES](../FEATURES.md) · [UPGRADING](../UPGRADING.md) · [NEWS](../NEWS.md).
