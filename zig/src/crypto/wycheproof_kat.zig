// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Adversarial ("Wycheproof-style") negative tests relevant to X.509.
//!
//! Unlike a positive KAT (which needs an INDEPENDENT known answer), every case
//! here is a REJECTION test — the correct outcome is simply "reject", so the
//! expected value is not something this same code computes. This slice carries
//! the degenerate ECDSA signature cases used by certificate verification; the
//! already-ported AEAD and KX suites keep their existing local negative tests.
const std = @import("std");

const ecdsa_p256 = @import("ecdsa_p256.zig");

const testing = std.testing;

// ── ECDSA P-256: a signature with r == 0 or s == 0 is outside [1, n-1] and MUST
//    NOT verify, for any key or message (a classic Wycheproof malleability/edge
//    case). ──

test "Wycheproof: ECDSA-P256 rejects zero r or s" {
    const kp = ecdsa_p256.KeyPair.generate(std.testing.io);
    const msg = "message under an adversarial signature";

    // r = 0, s = 0.
    try testing.expect(!ecdsa_p256.verify(ecdsa_p256.Signature.fromBytes(@as([64]u8, @splat(0))), msg, kp.public_key));

    // r = 0, s = 1.
    var r0s1 = @as([64]u8, @splat(0));
    r0s1[63] = 1;
    try testing.expect(!ecdsa_p256.verify(ecdsa_p256.Signature.fromBytes(r0s1), msg, kp.public_key));

    // r = 1, s = 0.
    var r1s0 = @as([64]u8, @splat(0));
    r1s0[31] = 1;
    try testing.expect(!ecdsa_p256.verify(ecdsa_p256.Signature.fromBytes(r1s0), msg, kp.public_key));
}
