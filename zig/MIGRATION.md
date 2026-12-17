# eggdrop → Zig migration ("Zigdrop")

> **Migration Complete (2026-12):** All 9 phases are implemented and verified. Built-in C core, `libop`, `opssl`, `LMDB`, Meson build files, and legacy C documentation have been removed from the repository; custom legacy C `.so` modules are supported via the standalone C-ABI SDK ([`zig/compat/`](compat/)) and drop-in module compiler (`zig build modules`). See [`../doc/ARCHITECTURE.md`](../doc/ARCHITECTURE.md).

**Naming (decided 2026-07-18, Devin):** the Zig implementation this migration
produces will be called **Zigdrop**. The C source tree stays `eggdrop` (it's
the strangler-fig target, not being renamed) — the git repo path, branch
naming (`eggdrop-zig/*`), and `zig/fleet.sh`'s worktree naming are UNCHANGED
for now to avoid destabilizing in-flight work (the `pq-kx` Codex dispatch is
running against the current naming as of this decision). Zigdrop is the
PRODUCT name for the eventual Zig binary/package; a coordinated rename of
`zig/build.zig`'s package name, doc titles, and (much later) the repo itself
is a deliberate future step, not done piecemeal mid-flight. Until that
rename lands, "eggdrop-zig" and "Zigdrop" refer to the same thing.

## Approach

Clean-room Zig core, not a line-by-line port. Behavior parity, not code parity.
The C tree keeps building and running throughout — this is a strangler fig, not
a branch cut. `zig/` grows alongside `src/` + `libop/` until it can replace them.

**100% Zig, zero C, in the final binary (decided 2026-07-18, Devin: "wait
everything should be 100% zig" → "write the replace of libop into zig. no
C").** This is a hard constraint on the END STATE, not just a style
preference: the finished Zigdrop binary links NO C code that eggdrop/libop
itself owns.
- **`libop`**: fully replaced by Zig equivalents (already the direction of
  step 1 below — strbuf/arena/htab/event-reactor — but now explicit: not
  "avoid porting libop," but "link zero of it in the final binary." `libop`
  the C repo stays untouched on disk (it's shared infra other projects use),
  Zigdrop just never links against it.
- **`opssl`/TLS**: fully replaced by the Armor-derived Zig port (already
  step 1b's plan — "replacing opssl's role," not linking it alongside).
- **Storage (LMDB)**: the C fork's default backend is LMDB (a C library) with
  flat-file as an alternative. Prefer a pure-Zig implementation — the
  flat-file backend is the tractable near-term target; a pure-Zig
  LMDB-compatible engine (or an on-disk-format-compatible replacement) is
  real but harder scope, sequence it after the flat-file path proves out,
  don't block on it.
- **Necessary, bounded exception — Tcl/Python interpreters.** Real Tcl and
  Python script compatibility (the hard requirement below, Devin: "support
  all python and tcl scripts... unmodified") is only achievable by linking
  the actual reference runtimes (`libtcl.so`/CPython) via Zig's `@cImport`
  FFI — a from-scratch Zig reimplementation of either language could not
  stay bug-for-bug compatible with real Tcl/CPython semantics, directly
  contradicting that requirement. This is a technical necessity, not a
  preference, and is DIFFERENT in kind from libop/opssl: those are
  eggdrop's OWN C code being replaced; Tcl/Python are third-party language
  runtimes Zigdrop calls into, the same way embedding a real interpreter is
  normal practice for any host language. If this reasoning turns out to be
  wrong for what Devin actually wants, that's a course-correction to raise
  explicitly — flagging it here rather than silently deciding either way.

  **We control the security at this boundary (Devin, 2026-07-18: "we do
  control the security").** Linking real Tcl/CPython does not mean
  inheriting their default trust model — Zigdrop owns the policy on ITS
  side of every FFI crossing:
  - Every value crossing Zig↔C at the interpreter boundary is validated and
    bounded on the Zig side (length caps, type checks, no blind trust of
    what a C callback hands back) — this is the concrete instance of the
    security pillar's "`@cImport` boundaries need the same scrutiny C code
    would" rule, applied specifically here.
  - Script sandboxing (already flagged as the highest-leverage new security
    work) is OUR policy layered on top of the interpreter, not something
    Tcl/CPython provide by default — resource limits, restricted command
    sets, and fail-closed boundaries between script state and core bot
    state are Zigdrop's to design and enforce, independent of whatever the
    upstream interpreter allows by default.
  - The C bridge is a NECESSARY dependency, not a trust boundary we
    inherit — eggdrop-tls / eggdrop-zig-coder should treat the FFI seam
    itself (marshalling, buffer ownership, error propagation from C back
    into Zig error unions) as security-relevant code requiring the same
    review rigor as the crypto port, not a thin mechanical wrapper.

  **Future option, NOT current scope (Devin, 2026-07-18): "zig -> tcl our
  own implementation... if it's needed."** A from-scratch pure-Zig Tcl
  interpreter would close the FFI exception above and get Zigdrop to
  genuinely zero C dependencies — Devin finds this appealing ("fun") but
  explicitly conditional ("if it's needed"), not a commitment. This is a
  multi-month undertaking on its own (a real Tcl 8.x-compatible interpreter:
  parser, bytecode VM or tree-walker, the full command/proc/upvar/trace
  semantics) — sequence it, if it happens at all, as a LATER, separate
  effort after the FFI-bridge version proves the rest of Zigdrop out, not a
  prerequisite for anything currently in flight (TLS, primitives, reactor).
  Python is a much larger reimplementation problem than Tcl (CPython's C-
  extension-backed stdlib alone is enormous) and isn't part of this same
  future option unless separately raised. Note if pursued: Zig's own
  standard library area has occasionally explored a home-grown scripting
  concept, but no production-grade pure-Zig Tcl implementation is known to
  exist today — this would be genuinely novel work, not a reuse-and-adapt
  situation like the TLS port.

## Hard requirements

- **Tcl script compatibility.** Existing eggdrop Tcl scripts (binds, `putserv`,
  the whole Tcl API surface eggdrop scripts rely on) must keep working
  unmodified. The Zig core links against the same Tcl C API (`libtcl`) eggdrop
  already uses — Zig's C interop makes this direct (`@cImport` on `tcl.h`).
- **Python script compatibility (decided 2026-07-18, Devin: "we will support
  all python and tcl scripts from eggdrop").** This fork embeds real CPython
  via `src/mod/python.mod/` — NOT a shim: `pycmds.c` alone is 5,815 lines of
  command surface, plus `python.c` (282 lines, embeds `Python.h` directly,
  `tclinterp` cross-reference into the Tcl interpreter) and `tclpython.c`
  (132 lines, the Tcl↔Python bridge). Existing Python scripts must keep
  working unmodified, same bar as Tcl. Zig can embed CPython via
  `@cImport(Python.h)` the same way it embeds `tcl.h`; the bridge module
  (`tclpython.c`) needs its own behavior-parity pass since it's the seam
  between the two script engines. This is a SERIOUS scope addition, not an
  afterthought — treat it as equal in weight to the Tcl bridge in sequencing.
- **TOML config stays, PLUS legacy `.conf` support and `.conf` → `.toml` converter
  (decided 2026-07-18 & 2026-12-16, Devin: "all old configs can get translated etc",
  "i want to fully support old configs and toml and convert the old confs to tomls").**
  This fork already supports BOTH: TOML is the modern format (`eggdrop.toml`,
  `eggdrop-basic.toml`, `eggdrop-libera-perf.toml`) and legacy `.conf` files
  (`eggdrop.conf`, `eggdrop-basic.conf`, Tcl-flavored `loadmodule`/`set` syntax)
  still load directly — see `FEATURES`: "Legacy .conf files still supported."
  Zigdrop preserves BOTH paths natively AND ships a built-in `.conf` → `.toml`
  converter (`config.conf2toml` / `--convert-conf`) so legacy configs load
  unmodified or can be permanently converted to TOML.
- **All 21 built-in Eggdrop modules rewritten in Zig PLUS C-ABI module
  compatibility layer (decided 2026-12-16, Devin: "you should rewrite the
  modules that ship with eggdrop but have a compat layer to be able to support
  old custom modules written for the old eggdrop source").**
  Every module shipping with Eggdrop (blowfish, pbkdf2, channels, server, irc,
  ctcp, share, filesys, transfer, notes, console, dns, ident, seen, uptime,
  woobie, assoc, compress, wire, python, twitch) is rewritten in pure modernized
  Zig with 1:1 behavioral parity, AND Zigdrop provides a C ABI compatibility
  shim (`Function *global` dispatch table + `.so` `dlopen` loader) so existing
  third-party custom C modules compiled against Eggdrop continue to load and run.
- **Full feature parity — stock eggdrop core AND this fork's additions
  (decided 2026-07-18, Devin: "support all features of the core eggdrop but
  with massive security boost").** This supersedes the earlier narrower
  "this fork's additions, not stock eggdrop" framing. `/home/kain/eggdrop/FEATURES`
  is the canonical checklist — read it in full before considering ANY area
  "ported." Summary (verify against the live file, it may grow):
  IRCv3 caps (account-notify/tag, away-notify, cap-notify, chghost,
  echo-message, extended-join, invite-notify, message-tags, monitor, SASL,
  server-time, setname, userhost-in-names, WHOX, +typing), IRCX/Ophion
  protocol (CREATE/PROP/ACCESS/+q), TLS 1.2/1.3 for server+botnet, SASL
  (PLAIN/EXTERNAL/SCRAM-SHA-256/512/ECDSA-NIST256P/ECDH-X25519), IPv6,
  Twitch IRC, botnet linking (shared user/ban/exempt/invite/ignore lists),
  channel management (bans/exempts/invites/flood protection), DCC chat+file
  transfer, per-channel-flag user database, Python (239 commands, 100% Tcl
  parity — see the Python hard requirement above) + Tcl scripting (21
  built-in modules), TOML+legacy-.conf config (above), 5 I/O backends
  (io_uring/epoll/kqueue/IOCP/select — Zigdrop's own reactor, step 2, only
  needs to cover platforms actually targeted; flag if Windows/Cygwin parity
  is in scope), pluggable storage (LMDB default + flat-file), and this
  fork's own additions (async thread-pool read-ahead, DNS resolution cache,
  WebUI, DCC transfer-rate/ETA, MOTD/banner caching). Check `git log
  --oneline` on the C tree too — `FEATURES` is a snapshot, not guaranteed
  exhaustively verified. Losing a feature during rewrite is a regression, never a
  simplification.
- **Heavily modernized Zig architecture with 1:1 carbon-copy behavioral parity
  (decided 2026-12-16, Devin: "massive rewrite and modernize all code to zig and
  support all the same tcls and python 1:1 parity... all modern event system
  everything but be a carbon copy of the c version behavior").** Internally,
  Zigdrop uses modern Zig idioms—a clean Zig-native async/event reactor system,
  explicit allocators/arenas, typed errors, and memory-safe bounds checking.
  Externally and behaviorally, it must act as a **1:1 carbon copy** of C
  Eggdrop across every subsystem: DCC chat/file/partyline/telnet, botnet
  linking & sharing, IRC/IRCv3/IRCX/Twitch, WebUI, userfile/channel/ban/exempt/
  invite/flood logic, TOML + legacy `.conf`, all 21 built-in modules, and
  unmodified Tcl + Python (239 commands) scripting parity.
- **Massive security boost (Devin, 2026-07-18) — a design pillar, not a
  checkbox.** The C baseline (see `FEATURES`'s Security section) is already
  real: CSPRNG (getrandom(2)/arc4random_buf) for all randomness, PBKDF2-SHA256
  password hashing, a completed string-safety audit (zero raw
  strcpy/sprintf/strcat/atoi/gets/strtok/strncpy/strncat/system/unbounded-
  sscanf remaining), and build hardening (stack protector, FORTIFY_SOURCE,
  full RELRO). Zigdrop's bar is ABOVE that baseline, not merely matching it:
  - Preserve every C-side security property above — none of it is optional
    just because Zig makes memory bugs harder to write.
  - Zig's memory safety retires the ENTIRE bug class the C string-safety
    audit had to chase file-by-file (buffer overflow, use-after-free,
    uninitialized read) — this is a structural win, not a feature to
    implement, but don't let it create false confidence: `@cImport`'d Tcl/
    CPython/libtcl boundaries and any `unsafe`-equivalent Zig (raw pointer
    arithmetic, `@ptrCast`) are exactly where that guarantee stops holding
    and need the same scrutiny C code would.
  - Script sandboxing is the highest-leverage NEW security work: Tcl and
    Python scripts are third-party/user-supplied code with a large command
    surface (239+ Python commands, full Tcl bind system) — this is the
    bot's real attack surface, more than the wire protocol. Consider
    resource limits, restricted command sets, and fail-closed boundaries
    between script engines and core bot state as part of the script-bridge
    work (sequencing step 4), not bolted on after.
  - Crypto stays fail-closed, constant-time-where-secret, KAT-verified per
    the TLS reuse requirement above — that discipline should extend to the
    IRC protocol parser and script-command dispatch too (hostile/malformed
    input handling), not just the crypto layer.
  - Adversarial/exploit-style testing (attack the daemon, prove it fails
    closed, harden what breaks) is real future scope — Onyx Server has a mature
    pattern for this (`onyx-server` hardener: build→attack→harden loop, committed
    regression tests for every hole found). A Zigdrop-equivalent agent is a
    reasonable future addition once there's a running daemon to attack; not
    needed yet at the primitives/crypto-foundation stage.

## Sequencing (strangler fig)

1. **Zig-native primitives layer** (this step). Not a port of `libop` itself
   — `libop` is shared C infra used by other C projects (ophion, Onyx Server)
   and stays untouched ON DISK (never edited). But per the 100% Zig / zero C
   constraint above, Zigdrop links NONE of it — every primitive `libop`
   provides gets its own Zig equivalent here (strbuf, arena, htab,
   event/reactor, and whatever else eggdrop's core actually needs from it —
   audit `libop/include/*.h` for the full surface, not just the pieces
   already ported), using Zig idioms (`std.ArrayList`,
   `std.heap.ArenaAllocator`, error unions) rather than transliterating the C.
1b. **TLS layer** (parallel to primitives, transport-agnostic — no reactor
    dependency yet). **REUSE, do not reimplement**: Devin's explicit
    instruction is "do not implement a new TLS layer, use the one from
    Onyx Server." Onyx Server's Armor stack (`/home/kain/onyx-server/src/crypto/`,
    read-only reference, never edited) is ALREADY Zig — unlike the C→Zig
    primitives in step 1, there is no language-translation step here, so
    the goal is code reuse via minimal adaptation, not a redesign inspired
    by Onyx Server. Onyx Server is Devin's own AGPL-3.0-or-later project; as sole
    copyright holder he's relicensing the reused subset GPL-2.0-or-later
    for eggdrop.

    **Caveat (Devin, 2026-07-18): "the TLS library in Zig is new."** Armor is
    a from-scratch, clean-room Zig TLS implementation — it does NOT carry
    OpenSSL/BoringSSL's decades of production hardening. Its actual
    reliability signal is its KAT/Wycheproof/fuzz test coverage
    (`tls_kat.zig`, `wycheproof_kat.zig`, `tls_fuzz.zig`, etc.), not maturity
    by reputation. This raises the bar on the "reuse, don't reinvent" rule
    above rather than lowering it: the port must carry Armor's tested logic
    AND its test coverage forward intact — never assume a piece is "probably
    fine" because it's TLS-shaped, and never let eggdrop-tls improvise a
    "simpler" version of anything Armor already got right through testing. Adapt the reusable TLS 1.3 + hardened-TLS-1.2 +
    PQ-hybrid-KX + x509/OCSP subset into `zig/src/crypto/`, replacing
    opssl's role for IRC server connections + the WebUI HTTPS listener —
    keeping the actual protocol/crypto logic (handshake state machine,
    record layer, KX combiner, x509/OCSP verification) as close to
    Armor's tested implementation as possible; only what genuinely must
    change to decouple from Onyx Server-specific dependencies (its Ringlane
    reactor, Undertow mesh) should change. Skip Onyx Server's mesh/E2EE/
    auth-ceremony files (Mooring, secure_channel, ratchet, treekem, sframe,
    webauthn, etc.) — not in scope. Preserve KATs/Wycheproof vectors
    alongside adapted code; preserve the crypto invariants (constant-time
    `Secret(T)`, fail-closed DER/OCSP parsing, nonce/seq uniqueness), not
    just the byte-level logic. Socket/io_uring wiring is deferred to step 2
    — this step carries bytes-in/bytes-out record+handshake code only. Owned
    by the `eggdrop-tls` agent.

    ### C TLS backend reference (grounded by `eggdrop-c-reviewer`, 2026-07-18)

    **Correction to an earlier assumption**: `libop/src/opssl_backend.c`'s
    three-context split (`ssl_ctx`/`ssl_client_ctx`/`ssl_dot_ctx`) is **DEAD
    CODE for eggdrop** — it's the Ophion/Onyx Server path; eggdrop calls
    none of its context-building entry points (`op_setup_ssl_server` etc.,
    zero call sites in `src/`). **eggdrop's real TLS policy lives in
    `src/tls.c`**, ONE global context (`ssl_ctx`, `src/tls.c:55`) shared by
    every direction/role (outbound IRC, DCC, botnet links, DoT, WebUI HTTPS),
    differentiated only per-handshake by flags/verify/host args to
    `ssl_handshake()`. The record-layer I/O half of `opssl_backend.c`
    (`op_ssl_read`/`op_ssl_write`, kTLS) IS live — eggdrop creates its own
    `opssl_conn_t` but does record I/O through those functions. **Port
    policy/verification/version/context from `src/tls.c`; port record-layer
    I/O + partial-write + kTLS semantics from `opssl_backend.c`.**

    - **Verification is off by default everywhere** (`ssl-verify-server`/
      `-dcc`/`-clients`/`-bots` all default `0`, `src/tcl.c:172-175`), and
      even when a verify flag is set, actual chain+hostname validation only
      happens if `ssl-cafile`/`ssl-capath` is ALSO configured (both empty by
      default) — no verify knob alone does anything without a trust store.
      No system CA bundle fallback in eggdrop's path. Trust instead rests on
      certfp/fingerprint pinning (`ssl_getfp`, `src/tls.c:93`), the historic
      eggdrop pattern. **Relevant to the security-boost pillar**: this is a
      real insecure-by-default posture worth Zigdrop deliberately deciding
      about (safer default with documented opt-out?) rather than silently
      replicating — flag for a human decision when the handshake port lands,
      don't decide unilaterally.
    - **DoT** (`src/mod/dns.mod/res.c:1519-1530`) reuses the SAME single
      context and does NOT get mandatory-CA-or-refuse (inherits the
      no-CA-configured-means-no-verification behavior above).
    - **WebUI HTTPS** (`src/dcc.c:1372-1385`) uses the same global context,
      always `verify=0` for WebUI, and does a **full `ssl_ctx` teardown/
      reinit** immediately before its handshake ("reset ssl_ctx for
      websocket", `src/dcc.c:1377`) — a stateful gotcha the port must
      replicate carefully, not an incidental detail to drop.
    - **One client keypair total** (`ssl-certificate`/`ssl-privatekey`),
      used for every role — no separate WebUI or per-direction cert config.
    - **TLS version floor is 1.2** (opssl itself has no SSLv3/1.0/1.1, no
      downgrade fallback); `ssl-protocols` can pin 1.2-only or 1.3-only or
      allow both. **PQ-hybrid KX is NOT enabled on eggdrop's context today**
      — inherits opssl's default group policy; enabling it is new scope for
      Zigdrop, not a parity requirement.
    - **kTLS**: inbound-only, TLS 1.2/1.3, AES-128/256-GCM or
      ChaCha20-Poly1305 only (CBC skipped), fail-closed on partial-state
      promotion (`opssl_backend.c:501-570`).
    - **Partial-write/retry contract the reactor integration must match**:
      reads/writes translate opssl's WANT_READ/WANT_WRITE into
      `errno=EAGAIN` + a sentinel; writes self-flush immediately and, on a
      deferred-flush failure, synthesize an fd error into the owner's read
      handler rather than silently going stale (`opssl_backend.c:605-611`).
      Hard failures → `errno=EIO`.

    Full detail (line-anchored) in the `eggdrop-c-reviewer` transcript this
    session; the file list above is the concrete starting point for whoever
    ports the handshake/record layer and wires it to a real socket.
2. Core event loop / reactor in Zig, replacing `libop`'s io_uring wrapper for
   the eggdrop process specifically. TLS from step 1b plugs in here.
3. Config: TOML loader + the `Config`/`egg_config` struct shape, in Zig.
4. Script-engine bridge: BOTH Tcl and Python, bug-for-bug compatible with
   existing scripts. Bind table, `putserv`/`putlog`/etc. commands, script
   loading, for each engine. Python is embedded CPython (`@cImport(Python.h)`)
   with its own large command surface (`pycmds.c`, 5,815 lines in the C
   original) — size the work accordingly, don't treat it as a Tcl footnote.
   The `tclpython.c` cross-bridge needs an explicit behavior-parity pass of
   its own once both engines exist independently.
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
- [x] eggdrop-scoped agents authored: `eggdrop-zig-coder` (general
      implement/review/self-gate + agent-author, ~/.claude/agents/) and
      `eggdrop-tls` (Armor TLS port specialist, ~/.claude/agents/) — both
      imported/adapted from Onyx Server's `zig-coder` and `armor-tls`
- [x] `zig/fleet.sh` — Codex-worktree dispatcher, see Workflow section below
- [x] Step 1b, foundation slice: `secret`/CSPRNG-DRBG/SHA-2+HMAC+HKDF/
      TLS-1.3-key-schedule/AEAD + published KATs, ported to `zig/src/crypto/`,
      reviewed by `eggdrop-tls`, 111/111 tests passing
- [x] Step 1b, PQ-hybrid KX slice: X25519MLKEM768 + X-Wing with ML-KEM-first combiners and KATs
- [x] Step 1b, X.509 core slice: bounded fail-closed DER parsing, classical chain-signature verification, validity/path/name-constraint policy, and property/negative-vector coverage, 141/141 crypto tests passing
- [x] Step 1b, revocation slice: fail-closed OCSP/SCT/CRL parsing, signature/freshness/authorization checks, and KAT/negative-vector coverage, 196/196 crypto tests passing
- [x] Step 1b, TLS record/resumption slice: checked no-wrap record sequences, caller-buffered AEAD framing, sealed rotating tickets, and replay/negative coverage, 214/214 crypto tests passing
- [x] Step 1b, ArmorTLS full stack merged (`onyx-server` commit `a0fb65cd`,
      2026-12-14): constant-time `p256_ct`/ECDSA-P256/ECDH-P256, RSA sign/verify,
      Ed25519/ML-DSA/SLH-DSA, PQ-hybrid KX (`X25519MLKEM768` + `X-Wing`), HPKE/ECH,
      X.509 + RFC 5280 §6 path building + OCSP/SCT/CRL, TLS 1.3 & TLS 1.2
      client/server handshakes, record/resumption/kTLS export, PEM/PKCS#8/certfp,
      Wycheproof + KAT suites, plus `proto/toml.zig` and `substrate/platform.zig`
      (`zig/src/crypto/`, `zig/src/proto/`, `zig/src/substrate/`, rooted at
      `zig/src/crypto_root.zig`). Verified in both `Debug` and `ReleaseSafe`:
      969/972 `test-crypto` tests passing (3 skipped for external `gnutls-cli`/Windows checks) + 5/5 primitives passing.
- [x] **Phase 2 — Pure-Zig Core Algorithms (`zig/src/core/`)**:
      `rfc1459.zig`, `cidr.zig`, `match.zig`, `flags.zig`, `misc.zig`,
      `password.zig` (PBKDF2-SHA256/384/512 + legacy Blowfish ECB/CBC/`+` pass),
      `timers.zig`, `logging.zig`, `root.zig` — 1:1 C Eggdrop behavioral parity.
- [x] **Phase 3 — Reactor, Non-Blocking Sockets, ArmorTLS Stream & Async DNS (`zig/src/net/`)**:
      `reactor.zig` (`io_uring` + `epoll` + `kqueue` + `poll` + thread-safe `wake()`),
      `socket.zig` (IPv4/IPv6 TCP/UDP, `TCP_NODELAY`, `LineBuffer`, `WriteQueue`,
      `TrafficStats`), `tls_stream.zig` (ArmorTLS 1.2/1.3 client/server `TlsContext`/
      `TlsStream` + certfp pinning + live loopback reactor tests), `dns.zig`
      (RFC 1035 wire codec, `DnsCache`, `/etc/hosts` & `/etc/resolv.conf`,
      `AsyncResolver`), `root.zig`.
      Verified (`test-core` + `test-crypto`): Debug `919 pass, 2 skip (921 total)`
      and ReleaseSafe `919 pass, 2 skip (921 total)` + `zig build` exit 0.
- [x] **Phase 4 — Storage Engine, UserDB, Channels, Ignores, TOML + Legacy `.conf` & Converter (`zig/src/store/`, `zig/src/config/`)**:
      `ignores.zig`, `channels.zig` (MaskList CIDR trie + udef + 26 channel flags +
      chanfile R/W + IRCX), `userdb.zig` (CRUD, best-specificity host/account/certfp
      lookup, PBKDF2 + legacy Blowfish transparent upgrade, `#4v:` round-trip),
      `backend.zig` (atomic `FlatFileStore` + pure-Zig crash-safe CRC32 `WalKvStore`
      with torn-tail recovery & compaction), `conf2toml.zig` (legacy `.conf` → `.toml`
      converter), `config.zig` (unified `EggConfig` loader tested against real
      `eggdrop*.toml` and `eggdrop*.conf` files).
      Verified (`test-core` + `test-crypto`): Debug `934 pass, 2 skip (936 total)`
      and ReleaseSafe `934 pass, 2 skip (936 total)` + `zig build` exit 0.
- [x] **Phase 5 — Binds, Pure-Zig Tcl 9.1 Interpreter + Auto-Detected Tcl 8.x Compat, Unified `egg_api`, Embedded CPython 3.14 Engine + `tclpython` Cross-Bridge (`zig/src/script/`)**:
      `binds.zig` (all 69 Eggdrop bind tables, stackable/non-stackable, `flagrecOk`, `wildMatchPer`, `cronMatch`, deferred GC),
      `egg_api.zig` (all 275 Python/Tcl commands), `tcl.zig` (pure-Zig Tcl 9.1 interpreter + step-budget sandboxing) + `tcl_compat.zig` (auto-detected per-script Tcl 8.x compat layer),
      `tcl_egg.zig` (verified against real `action.fix.tcl`, `dccwhois.tcl`, `alltools.tcl`, `compat.tcl`),
      `python.zig` + `py_bridge.h` (embedded CPython 3.14 via `b.addTranslateC` + PEP 562 `eggdrop.tcl` bridge), `root.zig`.
      Verified: `test-script` (`13/13`), `test-python` (`7/7`), `test-core` Debug & ReleaseSafe (`942 pass, 2 skip (944 total)`), `zig build` exit 0.
- [x] **Phase 6 — IRC / IRCv3 / IRCX / SASL / Twitch Engine (`zig/src/irc/`)**:
      `parser.zig` (IRCv3 message-tags escaping/parsing + `005` `ISupport`), `sasl.zig` (PLAIN, EXTERNAL, SCRAM-SHA-256/512 w/ `v=` verification, ECDSA-NIST256P-CHALLENGE, ECDH-X25519-CHALLENGE + numeric checks),
      `queue.zig` (`IrcQueue` 3-tier + `now`, duplicate suppression, `msg-rate` pacing, `out` bind, `BotState` sync + `ModeBatcher`),
      `client.zig` (`IrcClient` non-blocking Reactor + ArmorTLS, CAP 302 + SASL + registration + PING/stoned, `WHOX`/live channel sync, full Eggdrop/IRCX/Twitch binds + live loopback mock-IRCd integration test), `root.zig`.
      Verified: `test-irc` (`27/27`), `test-script` (`14/14`), `test-python` (`8/8`), `test-core` Debug & ReleaseSafe (`952 pass, 2 skip (954 total)`), `zig build` exit 0.
- [x] **Phase 7 — DCC / Partyline / Telnet / Botnet & Userfile Sharing / WebUI (`zig/src/dcc/`, `zig/src/botnet/`, `zig/src/webui/`)**:
      `dcc/` (`dcc.zig`, `cmds.zig`, `root.zig`: non-blocking TCP + ArmorTLS listeners, Telnet IAC filter + `WILL/WONT ECHO`, flood/timeout guards, PBKDF2/Blowfish login, all built-in dot-commands, `bind dcc`/`chat`/`chon`/`chof`/`chjn`/`chpt`/`filt`),
      `botnet/` (`protocol.zig`, `share.zig`, `root.zig`: NEAT_BOTNET `1029900+`, ircu base64-int codec, loop detection, `STARTTLS`, full `C_bot[]` routing, `ShareEngine` v2 length-prefixed framing + `#4v:` snapshot + all `C_share[]` deltas + `ResyncBuffer` + live 2-bot loopback test),
      `webui/` (`webui.zig`, `websetup.zig`, `root.zig`: HTTP/HTTPS REST API, Basic/Bearer auth + 3-strike per-IP 60s block, RFC 6455 WebSocket server, and `--web-setup` HTML form -> valid Eggdrop TOML generator).
      Verified: `test-dcc` (`22/22`), `test-botnet` (`24/24`), `test-webui` (`23/23`), `test-irc` (`30/30`), `test-script` (`17/17`), `test-python` (`11/11`), `test-core` Debug & ReleaseSafe (`961 pass, 2 skip (963 total)`), `zig build` exit 0.
- [x] **Phase 8 — All Built-in Eggdrop Modules in Pure Zig + C-ABI Module Compat Layer (`zig/src/mod/`)**:
      `registry.zig` (`ModuleManager`, `HookBus`, dependency graph, load/unload binds),
      `core_mods.zig` (`blowfish`, `pbkdf2`, `channels`, `server`, `irc`, `share`, `dns`, `python`, `twitch`, `webui`),
      `utility_mods.zig` (13 modules: `ctcp`, `console`, `notes`, `seen`, `assoc`, `uptime`, `ident`, `woobie`, `msgcounter`, pure-Zig `flate` gzip `compress`, `transfer`, `filesys` w/ path-traversal guard, `wire`),
      `compat.zig` (`Function *global` 343-slot C-ABI table, variadic `dprintf`/`putlog`, `mod_malloc`/`free`/`realloc`/`strdup`, `add_builtins` bridge, `notcl_setvar`/`getvar`, `std.DynLib` `.so` `dlopen` loader verified against compiled `test/compat_demo.c`), `root.zig`.
      Verified: `test-mod` (`24/24`), `test-dcc` (`23/23`), `test-botnet` (`25/25`), `test-webui` (`24/24`), `test-irc` (`31/31`), `test-script` (`29/29`), `test-python` (`23/23`), `test-core` Debug & ReleaseSafe (`963 pass, 3 skip (966 total)`), `zig build` exit 0.
- [x] **Phase 9 — `zigdrop` Binary + CLI/Daemon/Signal Handling + End-to-End Parity Suite (`zig/src/runtime.zig`, `zig/src/main.zig`)**:
      `runtime.zig` (`ZigdropRuntime` unified reactor loop wiring Config, FlatFile/WalKV storage, ArmorTLS, Tcl 9.1 + Tcl 8.x compat, optional CPython 3.14, IRC/IRCv3/IRCX/SASL/Twitch, DCC/Partyline/Telnet, Botnet/Share, WebUI, and all 23 Zig modules + C-ABI `.so` loader),
      `main.zig` (`zigdrop` binary w/ `-h`/`--help`, `-v`/`--version`, `-n`/`-c`/`-t`/`-m`, `-w`/`--web-setup`, `--convert-conf`, `--check-config`, PID file & POSIX `SIGINT`/`SIGTERM`/`SIGHUP`/`SIGPIPE` handlers).
      Verified: Debug, `-Denable-python=true`, and ReleaseSafe `zigdrop` binaries + CLI smoke tests (`--version`, `--help`, `--convert-conf`, `--check-config` on `.conf`/converted `.toml`/`eggdrop.toml`),
      `test-e2e` (`23/23`), `test-mod` (`24/24`), `test-dcc` (`23/23`), `test-botnet` (`25/25`), `test-webui` (`24/24`), `test-irc` (`31/31`), `test-script` (`29/29`), `test-python` (`23/23`),
      `test-core` Debug & ReleaseSafe (`964 pass, 3 skip (967 total)`), `test-crypto` (`969 pass, 3 skip (972 total)`).

## Workflow (Codex dispatch)

`zig/fleet.sh` is the dispatcher for handing scoped porting/implementation
slices to Codex in isolated git worktrees, with Claude (via `eggdrop-tls` /
`eggdrop-zig-coder`) reviewing before merge — never auto-merged.

    ./zig/fleet.sh new <name>                        # worktree + branch + AGENTS.md
    ./zig/fleet.sh dispatch <name> --agent eggdrop-tls "..."  # background codex exec,
                                                       # adopts the named agent's methodology
    ./zig/fleet.sh state <name>                       # running | done-ok | done-empty | failed
    # [independent Claude agent review here — the actual quality gate]
    ./zig/fleet.sh land <name>                        # read the real patch yourself too
    ./zig/fleet.sh integrate <name> [gate-step]        # apply -> gate -> commit, or revert
    ./zig/fleet.sh drop <name>                         # cleanup

Origin: this script started as a from-scratch guess, then got a second pass
pulling the load-bearing fixes out of the MATURE multi-repo fleet
infrastructure already living in `~/.claude/{WORKER_CONTRACT,FLEET_PROTOCOL,
DEV_PROCESS}.md` and `~/.claude/bin/{fleet.sh,db-fleet.sh}` (built for
onyx-server/onyx/darkbear) — this project didn't know that infrastructure existed
until asked to go look. `zig/fleet.sh` stays deliberately smaller than those
(single repo, one orchestrator, no busy N-worker fleet) but ports:

- **`AGENTS.md` auto-read** — house rules written once per worktree, not
  re-typed into every dispatch prompt (codex reads one `AGENTS.md` per
  directory walking git-root → cwd, on every `codex exec` in that worktree).
- **`--agent NAME` persona injection** — prepends the named eggdrop-*
  Claude agent's actual methodology (frontmatter stripped) into the Codex
  prompt, so a Codex worker acts AS that specialist instead of following a
  generic instruction (pattern from db-fleet.sh's darkbear-* injection).
- **`land`/`integrate`** — merge-base-safe patching + gate-then-commit-or-revert.

Both real fixes below were caught by ACTUALLY RUNNING the commands against a
real worker, not by code review — exactly the discipline this tool exists to
enforce, applied recursively to itself:

- **Bug found (`land`):** the first version computed merge-base *from inside
  the worktree*, where the worker's branch name and `HEAD` are the same ref
  — `merge-base(X,X)=X`, so it diffed `HEAD` against itself and silently
  returned empty every time. Fixed by computing merge-base from
  `$REPO_ROOT`, where the two ref names resolve to genuinely distinct
  commits. (This is the SAME class of bug `land` exists to prevent —
  `git diff HEAD` going empty post-commit — just relocated one level up.)
- **Bug found (`integrate`):** the dirty-tree guard originally checked the
  *whole* repo. eggdrop's live C tree routinely carries its own unrelated
  in-progress work (strangler-fig, by design) — a whole-repo check
  permanently wedges `integrate` the moment any C-side edit is in flight.
  Scoped the guard to `git status --porcelain -- zig/` only.
- **Limit noted, not a bug:** `integrate`'s automated gate proves the build
  passed, not that new code was exercised — a ported file that never got
  wired into `root.zig`/`build.zig` gates green while its own tests silently
  never run. `integrate`'s commit message says so explicitly. This is why a
  human/Claude review still gates real work before it's trusted, same as
  the crypto-foundation merge earlier — `integrate` accelerates the
  apply/gate mechanics, it doesn't replace the review.

Smoke-tested end-to-end twice (2026-07-18): plain dispatch → state → commit
→ drop, then `--agent` persona injection → `land` → `integrate` → verified
gate + commit → reverted (throwaway task) → `drop`.

Quota discipline: batch each dispatch into one coherent, well-scoped slice
(e.g. "port the TLS record layer + its KATs") rather than fragmenting into
many small dispatches — see [[feedback_model_effort_routing]] and
[[reference_claude_codex_quota_mechanics]] in Devin's Claude memory for why.

**v3 additions:** `note`/`notes` (cheap progress breadcrumbs — a worker's
transcript doesn't stream mid-flight, same problem `WORKER_CONTRACT.md`
solves for Claude Agent workers), `recover` (rebuild full context after a
compaction or fresh session — worktree states + notes + the next
`MIGRATION.md` item; run this FIRST if you have no memory of in-flight
work, never re-dispatch a worker that's already running), `wave-new`
(batch-provision worktrees). Also: [`/eggdrop-port`](../.claude/skills/eggdrop-port/SKILL.md)
is a proper Claude Skill (converted 2026-07-18 from an earlier slash command,
per a "Skills — A Field Guide" reference Devin shared) that runs the WHOLE
scout→dispatch→review→integrate→drop loop as one invocation —
`disable-model-invocation: true` since it has real side effects (spends
Codex quota, merges code), so it's explicit-invoke only, never auto-fires
on inference. Its detailed review checklist (reuse-not-reinvent, KAT-
corruption verification, security-pillar checks, the C-bridge boundary
rules) lives in `.claude/skills/eggdrop-port/references/review-checklist.md`
— a tier-3 resource loaded only when actually reviewing, not bloating the
skill's main body. And a `PostToolUse` hook (`.claude/settings.json`)
auto-formats edited `.zig` files with `zig fmt`.

## Agents

- `eggdrop-zig-coder` — implement/review/self-gate general eggdrop-zig code,
  and author further eggdrop-zig agent files. Does not touch crypto/TLS.
- `eggdrop-tls` — owns the TLS port from Onyx Server's Armor stack into
  `zig/src/crypto/`. Reads `/home/kain/onyx-server/src/crypto/` read-only; never edits it.
- `eggdrop-c-reviewer` — read-only reviewer for the live C tree (`src/`,
  `libop/`, `opssl_backend.c`, meson). Fills the gap noted below; consult it
  when a port needs to understand what the C side currently guarantees.
- `eggdrop-feature-checker` — read-only pre-flight duplicate-work gate.
  Scout before you spawn: check this BEFORE dispatching a "port/implement X"
  task, so a session never re-ports something that already landed.
- No agent yet IMPLEMENTS/fixes C (`eggdrop-c-reviewer` is read-only by
  design — it reviews and explains, it doesn't write). If the C tree ever
  needs an active fix mid-migration, that's still a flagged gap.
