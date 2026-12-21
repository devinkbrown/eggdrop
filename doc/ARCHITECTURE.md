# Zigdrop Architecture

Zigdrop (`zig/src/`) implements the complete Eggdrop runtime as a cohesive Zig codebase with zero dependencies on legacy C Eggdrop sources (`libop`, `opssl`, `LMDB`, or `libtcl`).

## Source Layout (`zig/src/`)

| Subsystem | Files | Responsibility |
|-----------|-------|----------------|
| Entry & Runtime | `main.zig`, `runtime.zig`, `root.zig` | CLI flags, daemon/signal loop, unified `ZigdropRuntime` coordinator |
| Substrate & Buffers | `substrate/`, `event_arena.zig`, `strbuf.zig` | Platform abstractions, timestamps, arena & growable string buffers |
| Protocol Codecs | `proto/` | Zero-copy/pure-Zig X.509/ASN.1, DNS wire, TOML parser, HTTP, EC/RSA PKCS, ECH/HPKE |
| ArmorTLS Crypto | `crypto/`, `crypto_root.zig` | TLS 1.3 & 1.2 client/server state machines, AEAD, P-256, X25519MLKEM768, X-Wing, OCSP/SCT/CRL |
| Core Primitives | `core/` (`flags.zig`, `match.zig`, `rfc1459.zig`, `cidr.zig`, `timers.zig`, `logging.zig`, `misc.zig`) | Global/bot/channel flag bitmasks, wildcard/CIDR/cron matching, IRC casemap, timers, multi-log writer |
| Networking & I/O | `net/` (`socket.zig`, `reactor.zig`, `worker_pool.zig`, `tls_stream.zig`, `dns.zig`) | Non-blocking TCP listeners/clients, `io_uring`/`epoll`/`kqueue` reactor, multithreaded worker pool, ArmorTLS stream w/ pre-handshake cipher & `ssl-verify-*` bitmask policies, async UDP/TCP/DoT resolver |
| Storage | `store/` (`backend.zig`, `userdb.zig`, `channels.zig`, `bans.zig`, `ignores.zig`) | Crash-safe CRC32 WAL KV store (`wal_kv`) and atomic `#4v:` flat-file store (`flat_file`) |
| Configuration | `config/` (`config.zig`, `conf2toml.zig`) | Native TOML loader, legacy `.conf` parser/converter, default synthesis, validation |
| Scripting Engine | `script/` (`tcl.zig`, `tcl_compat.zig`, `tcl_egg.zig`, `egg_api.zig`, `binds.zig`, `python.zig`) | Pure-Zig Tcl 9.1 interpreter w/ auto-detected Tcl 8.x compat, unified 275-command `BotState`, 69 bind tables, optional CPython 3.14 bridge |
| IRC Protocol | `irc/` (`parser.zig`, `sasl.zig`, `queue.zig`, `client.zig`) | IRCv3 tag/cap negotiation, IRCX extensions, SASL mechanisms, 4-tier anti-flood queues |
| DCC & Partyline | `dcc/` (`dcc.zig`, `cmds.zig`) | Telnet/DCC partyline state machine, user auth, `.who`/`.status`/`.console`/`.chpass` etc. |
| Botnet & Share | `botnet/` (`protocol.zig`, `share.zig`) | Tandem bot links, base64 botnet codecs, userfile delta & resync |
| WebUI & Setup | `webui/` (`webui.zig`, `websetup.zig`) | Embedded HTTP/HTTPS + WebSocket dashboard, REST API, and browser setup wizard |
| Modules & C-ABI SDK | `mod/` (`registry.zig`, `core_mods.zig`, `utility_mods.zig`, `compat.zig`) | 23 pure-Zig modules, dependency graph, hook bus, dynamic `.so` C-ABI `Function *global` bridge |

## Runtime Loop (`runtime.zig`)

`ZigdropRuntime.tick(now_ms)` / `tickWithTimeout(now_ms, poll_timeout_ms)` drives the reactor + multithreaded worker loop:
1. Polls non-blocking IRC, DCC listener/client, botnet, and WebUI sockets via `net.reactor.Reactor` and immediately drains `WorkerPool` background completions (async DNS/DoT resolutions, Tcl `dnslookup`, background flat-file atomic saves, uptime beacons).
2. Advances ArmorTLS handshakes (outbound mTLS client certs, server client-cert & `ssl-cert-auth` verification, `firewall` SOCKS4/5/telnet proxies) and drives live DCC `SEND`/`GET`/`RESUME`/`ACCEPT` file transfers.
3. Dispatches parsed IRC lines into bind tables (`raw`, `pub`, `pubm`, `msg`, `msgm`, `join`, `part`, `kick`, `mode`, `ctcp`, `ctcr`, `evnt`) and evaluates Tcl/Python callbacks.
4. Flushes `queue` lines (`now` -> `server` -> `help` -> `mode`) honoring rate/burst throttles.
5. Fires `core.timers` (`utimer`/`timer`), `mod.registry.HookBus` periodic hooks (`secondly`, `minutely`, `five_minutely`, `hourly`, `daily`), and WebUI WebSocket broadcasts.

## Build Targets (`zig/build.zig`)

- `zig build` -> `zig-out/bin/zigdrop` + `zig-out/modules/*.so`
- `zig build modules [-Dmodule=<path.c>]` -> compiles C-ABI modules from `zig/modules/` and `-Dmodule` arguments against `zig/compat/include/`
- Dedicated subsystem test steps: `test-core`, `test-crypto`, `test-script`, `test-python`, `test-irc`, `test-dcc`, `test-botnet`, `test-webui`, `test-mod`, `test-e2e`.
