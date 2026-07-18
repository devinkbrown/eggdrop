# Review checklist for eggdrop-port slices

Loaded on-demand from `SKILL.md` step 4. This is the accumulated, hard-won
checklist from real reviews on this migration (pq-kx, x509-core) — each item
here caught something real, not a hypothetical.

## Gate depth (standing constraint, ported from the orochi/onyx fleet's
## DEV_PROCESS.md §9: "Full count-verified suite before any commit that
## touches load-bearing code")

`test-crypto` (the focused step) is for fast iteration DURING review — it's
fine to run it repeatedly while checking a diff. But the FINAL gate before
`integrate` commits anything crypto/TLS/PKI/security-relevant MUST be the
full `zig build test`, not just `test-crypto`. Crypto is load-bearing by
definition; a focused-suite-only gate is exactly the "filtered suite hid it"
trap DEV_PROCESS.md's bottleneck table warns about. Non-load-bearing slices
(pure primitives with no security role) can gate on their focused step alone
— use judgment, but default to the full suite when in doubt.

## Reuse-not-reinvent (TLS/crypto slices)

Devin's explicit instruction: "do not implement a new TLS layer, use the one
from orochi/onyx." For any orochi-reuse slice:

- Read the actual ported diff against orochi's original file side by side.
  A close adaptation is correct; a redesign is not.
- **Watch for orochi-specific wrapping that must NOT be copied.** Real
  example: orochi's `kx.zig` contains a Tsumugi-mesh-specific HMAC combiner
  that is NOT what standard TLS needs — orochi's own `tls_client.zig`
  explicitly bypasses it and does raw concatenation instead (comment at
  `tls_client.zig:2074-2076`). A worker that blindly copied the Tsumugi
  combiner would have shipped a real TLS-interop bug. Before trusting any
  "port `X.zig`" task, check whether orochi's *own* TLS handshake code
  (`tls_client.zig`/`tls_server.zig`) calls the file being ported directly,
  or bypasses part of it for a generic/spec-compliant path. If the worker's
  diff diverges from a literal port, that divergence needs a documented
  reason (like the above), not just an assumption it's fine.

## KAT/test-vector rigor (Yoroi is new, not battle-tested by reputation)

Devin: "the TLS library in Zig is new." Its reliability signal is its test
coverage, not maturity — so PROVE the tests aren't vacuous, every time:

1. Run the claimed test command yourself; don't trust a worker's self-report
   of "N/N passed."
2. Deliberately corrupt ONE byte of one known-answer vector in the ported
   test file, re-run, confirm it goes RED (N-1/N).
3. Restore the file, re-run, confirm it's back to N/N GREEN.
4. Only a genuine red→green cycle counts as verified coverage — a test file
   that stays green after corruption means the assertion isn't actually
   checking what it claims to.

## Security-boost pillar

- SPDX headers: `GPL-2.0-or-later` (NOT orochi's `AGPL-3.0-or-later`),
  `Devin Brown` copyright line preserved.
- `orochi` untouched: `git -C /home/kain/orochi status --porcelain` clean.
- Constant-time comparisons preserved where the original had them (grep for
  `constantTimeEql`/`Secret(T)` usage, confirm it survived the port).
- Fail-closed parsing: malformed/oversized input rejects cleanly, doesn't
  panic or read out of bounds — especially for DER/ASN.1-adjacent parsing
  (x509, OCSP, SCT, CRL slices).
- Any hardening the worker ADDED beyond the original (e.g. explicit
  wipe-on-exit for transient key material) should be understood and
  explained, not just accepted — confirm it's genuinely stronger, not
  incidentally different behavior.

## Wiring (the "orphan file" footgun)

A ported `.zig` file that isn't re-exported from `zig/src/crypto/root.zig`
AND covered by a `build.zig` test step gates green while its own tests
NEVER RUN. Confirm:

- The new file(s) appear in `root.zig`'s `pub const` re-exports.
- Their `test {}` blocks are reachable via `refAllDecls` or an explicit
  `_ = @import(...)` in the test aggregation.
- The test COUNT actually grew by the expected amount — compare before/after
  `zig build test` summary numbers, don't just check "success."

## C-bridge boundary (Tcl/Python FFI work only)

"We control the security" — the FFI seam is Zigdrop's own security surface,
not inherited trust from the C library:

- Every value crossing Zig↔C at the interpreter boundary must be
  validated/bounded on the Zig side.
- Marshalling/buffer-ownership/error-propagation code at the FFI seam gets
  the same review rigor as crypto code — not treated as a thin wrapper.
