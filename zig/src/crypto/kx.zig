// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! TLS key exchange for Eggdrop's pure-Zig replacement of opssl.
//!
//! This adapts Yoroi's X25519 and ML-KEM-768 key material to the
//! transport-independent TLS X25519MLKEM768 named group. Unlike Orochi's
//! Tsumugi-specific helper, TLS does not apply a private combiner here: the
//! 64-byte input to the TLS key schedule is exactly
//! ML-KEM shared secret || X25519 shared secret. Keeping that ordering in one
//! named function prevents a later handshake port from silently reversing it.
const std = @import("std");
const random = @import("random.zig");
const Secret = @import("secret.zig").Secret;

const StdX25519 = std.crypto.dh.X25519;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;

pub const PublicKey = [StdX25519.public_length]u8;
pub const SecretKey = Secret([StdX25519.secret_length]u8);
pub const SharedSecret = Secret([StdX25519.shared_length]u8);

pub const KeyExchangeError = error{
    LowOrderPoint,
};

/// X25519 key exchange with the all-zero shared-secret rejection required by
/// RFC 8446 and the X25519MLKEM768 specification.
pub const X25519Kx = struct {
    pub const public_len = StdX25519.public_length;
    pub const secret_len = StdX25519.secret_length;
    pub const shared_len = StdX25519.shared_length;
    pub const seed_len = StdX25519.seed_length;

    pub const KeyPair = struct {
        public_key: PublicKey,
        secret_key: SecretKey,

        pub fn wipe(self: *KeyPair) void {
            self.secret_key.wipe();
        }
    };

    /// Generate an ephemeral key pair from Eggdrop's fork-aware DRBG.
    pub fn generate(rng: *random.Drbg) !KeyPair {
        var seed = Secret([seed_len]u8).init(@splat(0));
        defer seed.wipe();
        try rng.fillSecret(&seed);
        return generateFromSeed(&seed.value);
    }

    pub fn generateDeterministic(seed_input: [seed_len]u8) !KeyPair {
        var seed = seed_input;
        defer secureZero(&seed);
        return generateFromSeed(&seed);
    }

    fn generateFromSeed(seed: *const [seed_len]u8) !KeyPair {
        var seed_copy = seed.*;
        defer secureZero(&seed_copy);
        var kp = try StdX25519.KeyPair.generateDeterministic(seed_copy);
        defer secureZero(&kp.secret_key);
        return .{
            .public_key = kp.public_key,
            .secret_key = SecretKey.init(kp.secret_key),
        };
    }

    pub fn sharedSecret(secret_key: *const SecretKey, peer_public_key: PublicKey) !SharedSecret {
        var sk = secret_key.declassify();
        defer secureZero(&sk);

        var raw = StdX25519.scalarmult(sk, peer_public_key) catch return error.LowOrderPoint;
        defer secureZero(&raw);
        try rejectAllZero(&raw);
        return SharedSecret.init(raw);
    }
};

/// TLS 1.3 X25519MLKEM768 key exchange (named group 0x11ec).
///
/// The client share is ML-KEM encapsulation key || X25519 public key; the
/// server share is ML-KEM ciphertext || X25519 public key; and the key-schedule
/// input is ML-KEM shared secret || X25519 shared secret. These orders are
/// historical, group-specific wire requirements rather than interchangeable
/// implementation choices.
pub const HybridKx = struct {
    pub const MlKem = MlKem768;
    pub const mlkem_public_len = MlKem.PublicKey.encoded_length;
    pub const mlkem_secret_len = MlKem.SecretKey.encoded_length;
    pub const mlkem_ciphertext_len = MlKem.ciphertext_length;
    pub const mlkem_shared_len = MlKem.shared_length;
    pub const seed_len = X25519Kx.seed_len + MlKem.seed_length;
    pub const encaps_seed_len = MlKem.encaps_seed_length;
    pub const shared_len = mlkem_shared_len + X25519Kx.shared_len;

    pub const TlsSharedSecret = Secret([shared_len]u8);

    pub const KeyPair = struct {
        x25519: X25519Kx.KeyPair,
        mlkem: MlKem.KeyPair,

        pub fn publicShare(self: *const KeyPair) PublicShare {
            return .{
                .mlkem_public_key = self.mlkem.public_key.toBytes(),
                .x25519_public_key = self.x25519.public_key,
            };
        }

        pub fn wipe(self: *KeyPair) void {
            self.x25519.wipe();
            secureZero(&self.mlkem.secret_key);
        }
    };

    pub const PublicShare = struct {
        mlkem_public_key: [mlkem_public_len]u8,
        x25519_public_key: PublicKey,
    };

    pub const EncapsulatedShare = struct {
        mlkem_ciphertext: [mlkem_ciphertext_len]u8,
        x25519_public_key: PublicKey,
    };

    pub const Encapsulation = struct {
        share: EncapsulatedShare,
        shared_secret: TlsSharedSecret,

        pub fn wipe(self: *Encapsulation) void {
            self.shared_secret.wipe();
        }
    };

    /// Generate both client-share components from Eggdrop's DRBG.
    pub fn generate(rng: *random.Drbg) !KeyPair {
        var seed = Secret([seed_len]u8).init(@splat(0));
        defer seed.wipe();
        try rng.fillSecret(&seed);
        return generateFromSeed(&seed.value);
    }

    pub fn generateDeterministic(seed_input: [seed_len]u8) !KeyPair {
        var seed = seed_input;
        defer secureZero(&seed);
        return generateFromSeed(&seed);
    }

    fn generateFromSeed(seed: *const [seed_len]u8) !KeyPair {
        comptime {
            if (seed_len != X25519Kx.seed_len + MlKem.seed_length) {
                @compileError("HybridKx deterministic seed layout must be X25519 seed || ML-KEM seed");
            }
        }

        var x25519_seed = seed[0..X25519Kx.seed_len].*;
        defer secureZero(&x25519_seed);
        var mlkem_seed = seed[X25519Kx.seed_len..].*;
        defer secureZero(&mlkem_seed);

        var x25519 = try X25519Kx.generateDeterministic(x25519_seed);
        defer x25519.wipe();
        var mlkem = try MlKem.KeyPair.generateDeterministic(mlkem_seed);
        defer secureZero(&mlkem.secret_key);
        return .{
            .x25519 = x25519,
            .mlkem = mlkem,
        };
    }

    /// Server-side encapsulation against the client's hybrid public share.
    pub fn encapsulate(
        local_x25519: *const X25519Kx.KeyPair,
        peer: PublicShare,
        rng: *random.Drbg,
    ) !Encapsulation {
        var seed = Secret([encaps_seed_len]u8).init(@splat(0));
        defer seed.wipe();
        try rng.fillSecret(&seed);
        return encapsulateDeterministic(local_x25519, peer, &seed.value);
    }

    pub fn encapsulateDeterministic(
        local_x25519: *const X25519Kx.KeyPair,
        peer: PublicShare,
        seed: *const [encaps_seed_len]u8,
    ) !Encapsulation {
        const pk = try MlKem.PublicKey.fromBytes(&peer.mlkem_public_key);
        var pq = pk.encapsDeterministic(seed);
        defer secureZero(&pq.shared_secret);

        var x_ss = try X25519Kx.sharedSecret(&local_x25519.secret_key, peer.x25519_public_key);
        defer x_ss.wipe();

        return .{
            .share = .{
                .mlkem_ciphertext = pq.ciphertext,
                .x25519_public_key = local_x25519.public_key,
            },
            .shared_secret = combineMlKemFirst(&pq.shared_secret, &x_ss),
        };
    }

    /// Client-side decapsulation of the server's hybrid share.
    pub fn decapsulate(local: *const KeyPair, peer: EncapsulatedShare) !TlsSharedSecret {
        var pq_ss = try local.mlkem.secret_key.decaps(&peer.mlkem_ciphertext);
        defer secureZero(&pq_ss);

        var x_ss = try X25519Kx.sharedSecret(&local.x25519.secret_key, peer.x25519_public_key);
        defer x_ss.wipe();

        return combineMlKemFirst(&pq_ss, &x_ss);
    }

    /// Build the exact 64-byte TLS key-schedule input required by
    /// X25519MLKEM768: ML-KEM first, then X25519, with no extra KDF.
    pub fn combineMlKemFirst(
        mlkem_shared_secret: *const [mlkem_shared_len]u8,
        x25519_shared_secret: *const SharedSecret,
    ) TlsSharedSecret {
        comptime {
            if (mlkem_shared_len != 32 or X25519Kx.shared_len != 32 or shared_len != 64) {
                @compileError("X25519MLKEM768 shared-secret layout changed");
            }
        }

        var out: [shared_len]u8 = undefined;
        defer secureZero(&out);
        @memcpy(out[0..mlkem_shared_len], mlkem_shared_secret);

        var x_bytes = x25519_shared_secret.declassify();
        defer secureZero(&x_bytes);
        @memcpy(out[mlkem_shared_len..], &x_bytes);
        return TlsSharedSecret.init(out);
    }
};

fn rejectAllZero(bytes: *const [StdX25519.shared_length]u8) KeyExchangeError!void {
    var acc: u8 = 0;
    for (bytes) |byte| acc |= byte;
    if (acc == 0) return error.LowOrderPoint;
}

fn secureZero(value: anytype) void {
    std.crypto.secureZero(u8, std.mem.asBytes(value));
}

fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "X25519 ECDH agreement" {
    var alice = try X25519Kx.generateDeterministic(hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177f3aa1c5b7987"));
    defer alice.wipe();
    var bob = try X25519Kx.generateDeterministic(hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
    defer bob.wipe();

    var alice_ss = try X25519Kx.sharedSecret(&alice.secret_key, bob.public_key);
    defer alice_ss.wipe();
    var bob_ss = try X25519Kx.sharedSecret(&bob.secret_key, alice.public_key);
    defer bob_ss.wipe();

    try std.testing.expect(alice_ss.constantTimeEql(&bob_ss));
}

test "X25519 all-zero shared secret is rejected" {
    var alice = try X25519Kx.generateDeterministic(hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177f3aa1c5b7987"));
    defer alice.wipe();

    try std.testing.expectError(
        error.LowOrderPoint,
        X25519Kx.sharedSecret(&alice.secret_key, @as(PublicKey, @splat(0))),
    );
}

test {
    std.testing.refAllDecls(@This());
}
