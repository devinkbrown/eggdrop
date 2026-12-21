# Zigdrop Features

## Core IRC & Networking

- **Reactor, Worker Pool & Sockets**: Pure-Zig non-blocking socket layer (`io_uring`, `epoll`, `kqueue`, `poll`) paired with a multithreaded `WorkerPool` for background async DNS (`dnslookup`, DoT), periodic atomic state persistence, and immediate eventfd/self-pipe reactor wakeup, plus `firewall` proxy support (`SOCKS5`, `SOCKS4/4a`, Sun telnet passthru) and tokenized IRC output queues (`mode`, `server`, `help`, `now`).
- **IRCv3 & IRCX**: Full capability negotiation (`account-notify`, `account-tag`, `away-notify`, `cap-notify`, `chghost`, `echo-message`, `extended-join`, `invite-notify`, `message-tags`, `monitor`, `sasl`, `server-time`, `setname`, `userhost-in-names`, `WHOX`, `+typing`) plus IRCX (`CREATE`, `PROP`, `ACCESS`, `+q` owner).
- **SASL Authentication**: `PLAIN`, `EXTERNAL`, `SCRAM-SHA-256`, `SCRAM-SHA-512`, `ECDSA-NIST256P`, `ECDH-X25519`.
- **ArmorTLS 1.3 & 1.2 (Pure Zig)**: Zero-OpenSSL TLS stack with hybrid post-quantum key exchange (`X25519MLKEM768`, `X-Wing`), Encrypted ClientHello (ECH) & HPKE, OCSP stapling, SCT & CRL verification, X.509 self-signed certificate generation, outbound mTLS client certificates (`SASL EXTERNAL`, hub CertFP), server-side client certificate verification + `ssl-cert-auth` (`1`/`2`), pre-handshake `ssl-ciphers` negotiation filtering, granular Eggdrop `ssl-verify-*` bitmask policies, and DNS-over-TLS (`RFC 7858`).

## Scripting & Automation

- **Pure-Zig Tcl 9.1 Interpreter + Tcl 8.x Compatibility Layer**: Modern Tcl 9.1 (`9.1.0`) semantics (`const`, `lseq`, `lpop`, `lremove`, `ledit`, `lmap`, `lfilter`, `lsort -stride`, `dict getdef`, `array default`, `unicode`, `readFile`/`writeFile`, `file home|tildeexpand|tempdir`, `chan isbinary`, `encoding profiles`, `try`/`throw`, `apply`, `tailcall`, C99 math, `tcl::timer`) plus an isolated Tcl 8.x compatibility layer (`tcl::compat`, `package require Tcl 8.x` scoped detection, `[tcl] compat_mode = "auto|tcl9_strict|tcl8"`, `legacy_scripts`) and bounded step budget — zero external `libtcl` dependency.
- **Embedded CPython 3.14 (auto-detected by `zig build`, `-Denable-python=false` to opt out)**: 275 commands at 1:1 parity with Tcl, cross-language `eggdrop.tcl` bridge, and `scripts/eggtools.py`.
- **Unified Bind & Timer Engine**: Complete Eggdrop bind tables (`dcc`, `msg`, `msgm`, `pub`, `pubm`, `join`, `part`, `kick`, `mode`, `nick`, `raw`, `ctcp`, `ctcr`, `evnt`, `filt`, `chon`, `chof`, `chat`, `act`, `bcst`, `bot`, `link`, `disc`, `away`, `nkch`, `load`, `unld`, `time`, `cron`) plus `timer`/`utimer`.

## Modules & Legacy C Compatibility

- **23 Pure-Zig Built-in Modules**: `blowfish`, `pbkdf2`, `channels`, `server`, `irc`, `share`, `dns`, `python`, `twitch`, `webui`, `ctcp`, `console`, `notes`, `seen`, `assoc`, `uptime`, `ident`, `woobie`, `msgcounter`, `compress`, `transfer`, `filesys`, `wire`.
- **C-ABI Compatibility SDK (`zig/compat/`)**: Zero-legacy-dependency header SDK providing `Function *global[0..342]` dispatch, exact LP64 `struct dcc_t` layout parity, and drop-in `.so` compilation via `zig build modules`.

## Storage, Partyline, Botnet & WebUI

- **Dual Storage Backends**: Crash-safe CRC32-framed append-only WAL KV store (`wal_kv`) and full `#4v:` Eggdrop flat-file user/channel/ban/exempt/invite/ignore files (`flat_file`).
- **DCC Partyline & Telnet**: Interactive partyline commands, telnet IAC state machine, flood protection, console masks, and relay support.
- **Botnet & Userfile Share**: Tandem bot linking protocol (`upd`/`nlinked`/`unlinked`/`chat`/`chan`/`zapf`), base64 encoding, and userfile transfer.
- **WebUI**: Embedded HTTPS/HTTP dashboard, REST `/api/*` endpoints, WebSocket real-time streaming (`/ws`), token/Basic auth, and browser setup wizard (`-w`).
