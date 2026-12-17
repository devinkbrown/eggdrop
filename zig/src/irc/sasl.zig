// SPDX-FileCopyrightText: 2026 Devin Brown <devin.kyle.brown@gmail.com>
// SPDX-License-Identifier: GPL-2.0-or-later

//! Pure-Zig IRCv3 SASL client authentication engine (`src/mod/server.mod/sasl.c` parity):
//! - PLAIN (RFC 4616, TLS-policy guard, 400-byte AUTHENTICATE chunking + `+`)
//! - EXTERNAL (TLS client certificate authentication)
//! - SCRAM-SHA-256 & SCRAM-SHA-512 (RFC 5802 / RFC 7677 + mandatory ServerSignature verification)
//! - ECDSA-NIST256P-CHALLENGE (constant-time P-256 signature using `../crypto/ecdsa_p256.zig`)
//! - ECDH-X25519-CHALLENGE (Atheme X25519 shared secret + HMAC-SHA256 challenge)

const std = @import("std");
const platform = @import("../substrate/platform.zig");
const ecdsa_p256 = @import("../crypto/ecdsa_p256.zig");

pub const Mechanism = enum {
    plain,
    external,
    scram_sha_256,
    scram_sha_512,
    ecdsa_nist256p_challenge,
    ecdh_x25519_challenge,

    pub fn wireName(self: Mechanism) []const u8 {
        return switch (self) {
            .plain => "PLAIN",
            .external => "EXTERNAL",
            .scram_sha_256 => "SCRAM-SHA-256",
            .scram_sha_512 => "SCRAM-SHA-512",
            .ecdsa_nist256p_challenge => "ECDSA-NIST256P-CHALLENGE",
            .ecdh_x25519_challenge => "ECDH-X25519-CHALLENGE",
        };
    }

    pub fn fromName(name: []const u8) ?Mechanism {
        const all = [_]Mechanism{
            .plain,
            .external,
            .scram_sha_256,
            .scram_sha_512,
            .ecdsa_nist256p_challenge,
            .ecdh_x25519_challenge,
        };
        for (all) |m| {
            if (std.ascii.eqlIgnoreCase(name, m.wireName())) return m;
        }
        return null;
    }
};

pub const SaslCredentials = struct {
    mechanism: Mechanism,
    username: []const u8 = "",
    password: []const u8 = "",
    ecdsa_secret: ?[32]u8 = null,
    x25519_secret: ?[32]u8 = null,
    require_tls_for_plain: bool = true,
};

pub const State = enum {
    idle,
    sent_mechanism,
    in_exchange,
    awaiting_result,
    authenticated,
    failed,
};

pub const SaslClient = struct {
    allocator: std.mem.Allocator,
    creds: SaslCredentials,
    state: State = .idle,
    scram_step: u8 = 0,
    client_nonce: [20]u8 = undefined,
    client_first_bare: []u8 = &.{},
    auth_message: std.ArrayList(u8) = .empty,
    server_sig_expected: [64]u8 = undefined,
    server_sig_len: usize = 0,
    rx_b64_buf: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator, creds: SaslCredentials) SaslClient {
        return .{
            .allocator = allocator,
            .creds = creds,
        };
    }

    pub fn deinit(self: *SaslClient) void {
        if (self.client_first_bare.len > 0) self.allocator.free(self.client_first_bare);
        self.auth_message.deinit(self.allocator);
        self.rx_b64_buf.deinit(self.allocator);
        std.crypto.secureZero(u8, &self.server_sig_expected);
    }

    pub fn begin(self: *SaslClient, is_tls: bool) ![]const u8 {
        if (self.creds.mechanism == .plain and self.creds.require_tls_for_plain and !is_tls) {
            self.state = .failed;
            return error.TlsRequiredForPlain;
        }
        self.state = .sent_mechanism;
        return self.creds.mechanism.wireName();
    }

    /// Encode raw AUTHENTICATE payload into 1 or more 400-byte IRC `AUTHENTICATE` lines
    /// per IRCv3 SASL spec (exact 400-byte chunks emit a final `AUTHENTICATE +` line).
    pub fn encodeAuthenticateLines(allocator: std.mem.Allocator, payload: []const u8) !std.ArrayList([]u8) {
        var lines: std.ArrayList([]u8) = .empty;
        errdefer {
            for (lines.items) |l| allocator.free(l);
            lines.deinit(allocator);
        }

        if (payload.len == 0) {
            try lines.append(allocator, try allocator.dupe(u8, "AUTHENTICATE +"));
            return lines;
        }

        const b64_len = std.base64.standard.Encoder.calcSize(payload.len);
        const b64 = try allocator.alloc(u8, b64_len);
        defer allocator.free(b64);
        _ = std.base64.standard.Encoder.encode(b64, payload);

        var off: usize = 0;
        while (off < b64.len) {
            const chunk_len = @min(400, b64.len - off);
            try lines.append(allocator, try std.fmt.allocPrint(allocator, "AUTHENTICATE {s}", .{b64[off .. off + chunk_len]}));
            off += chunk_len;
        }
        if (b64.len % 400 == 0) {
            try lines.append(allocator, try allocator.dupe(u8, "AUTHENTICATE +"));
        }
        return lines;
    }

    /// Feed server `AUTHENTICATE <chunk>` parameter; returns outgoing `AUTHENTICATE ...` lines when ready.
    pub fn onAuthenticateChunk(self: *SaslClient, chunk: []const u8) !?std.ArrayList([]u8) {
        if (!std.mem.eql(u8, chunk, "+")) {
            if (self.rx_b64_buf.items.len + chunk.len > 16384) return error.SaslMessageTooLarge;
            try self.rx_b64_buf.appendSlice(self.allocator, chunk);
            if (chunk.len == 400) {
                return null; // Wait for continuation chunk
            }
        }

        const raw_in = try self.decodeRxBuffer();
        defer {
            std.crypto.secureZero(u8, raw_in);
            self.allocator.free(raw_in);
        }
        return try self.stepResponse(raw_in);
    }

    fn decodeRxBuffer(self: *SaslClient) ![]u8 {
        defer self.rx_b64_buf.clearRetainingCapacity();
        if (self.rx_b64_buf.items.len == 0) return self.allocator.dupe(u8, "");
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(self.rx_b64_buf.items) catch return error.InvalidBase64;
        const out = try self.allocator.alloc(u8, dec_len);
        errdefer self.allocator.free(out);
        std.base64.standard.Decoder.decode(out, self.rx_b64_buf.items) catch return error.InvalidBase64;
        return out;
    }

    fn stepResponse(self: *SaslClient, challenge: []const u8) !std.ArrayList([]u8) {
        switch (self.creds.mechanism) {
            .external => {
                self.state = .awaiting_result;
                return encodeAuthenticateLines(self.allocator, "");
            },
            .plain => {
                // \0authcid\0password (or authzid\0authcid\0password)
                const msg = try std.fmt.allocPrint(self.allocator, "{s}\x00{s}\x00{s}", .{
                    self.creds.username, self.creds.username, self.creds.password,
                });
                defer {
                    std.crypto.secureZero(u8, msg);
                    self.allocator.free(msg);
                }
                self.state = .awaiting_result;
                return encodeAuthenticateLines(self.allocator, msg);
            },
            .ecdsa_nist256p_challenge => {
                if (self.scram_step == 0) {
                    self.scram_step = 1;
                    self.state = .in_exchange;
                    const msg = try std.fmt.allocPrint(self.allocator, "{s}\x00{s}", .{
                        self.creds.username, self.creds.username,
                    });
                    defer self.allocator.free(msg);
                    return encodeAuthenticateLines(self.allocator, msg);
                }
                const sk_bytes = self.creds.ecdsa_secret orelse return error.MissingEcdsaKey;
                const kp = try ecdsa_p256.keyPairFromSecretKey(.{ .bytes = sk_bytes });
                const sig = try ecdsa_p256.sign(challenge, kp);
                var der_buf: [80]u8 = undefined;
                const der = try ecdsa_p256.signatureToDer(sig, &der_buf);
                self.state = .awaiting_result;
                return encodeAuthenticateLines(self.allocator, der);
            },
            .ecdh_x25519_challenge => {
                if (challenge.len != 32) return error.InvalidChallengeLength;
                const priv = self.creds.x25519_secret orelse return error.MissingX25519Key;
                const pubkey = std.crypto.dh.X25519.recoverPublicKey(priv);
                var shared = std.crypto.dh.X25519.scalarmult(priv, challenge[0..32].*) catch return error.X25519Failed;
                defer std.crypto.secureZero(u8, &shared);

                var mac: [32]u8 = undefined;
                std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, challenge[0..32], &shared);
                var resp: [64]u8 = undefined;
                @memcpy(resp[0..32], &pubkey);
                @memcpy(resp[32..64], &mac);
                self.state = .awaiting_result;
                return encodeAuthenticateLines(self.allocator, &resp);
            },
            .scram_sha_256, .scram_sha_512 => {
                return self.stepScram(challenge);
            },
        }
    }

    fn stepScram(self: *SaslClient, server_msg: []const u8) !std.ArrayList([]u8) {
        if (self.scram_step == 0) {
            try validateSaslPrepAscii(self.creds.password);
            var raw_nonce: [15]u8 = undefined;
            platform.fillOsEntropy(&raw_nonce) catch return error.RandomFailed;
            _ = std.base64.standard.Encoder.encode(&self.client_nonce, &raw_nonce);

            if (self.client_first_bare.len > 0) self.allocator.free(self.client_first_bare);
            self.client_first_bare = try std.fmt.allocPrint(self.allocator, "n={s},r={s}", .{
                self.creds.username, self.client_nonce,
            });
            const c1 = try std.fmt.allocPrint(self.allocator, "n,,{s}", .{self.client_first_bare});
            defer self.allocator.free(c1);

            self.scram_step = 1;
            self.state = .in_exchange;
            return encodeAuthenticateLines(self.allocator, c1);
        }

        if (self.scram_step == 1) {
            // Parse server-first-message: r=<nonce>,s=<salt_b64>,i=<iterations>
            var s_nonce: ?[]const u8 = null;
            var s_salt_b64: ?[]const u8 = null;
            var s_iter: ?u32 = null;

            var it = std.mem.splitScalar(u8, server_msg, ',');
            while (it.next()) |attr| {
                if (attr.len < 2 or attr[1] != '=') continue;
                switch (attr[0]) {
                    'r' => s_nonce = attr[2..],
                    's' => s_salt_b64 = attr[2..],
                    'i' => s_iter = std.fmt.parseUnsigned(u32, attr[2..], 10) catch null,
                    'e' => return error.ServerError,
                    else => {},
                }
            }
            const full_nonce = s_nonce orelse return error.InvalidScramChallenge;
            if (!std.mem.startsWith(u8, full_nonce, &self.client_nonce) or full_nonce.len <= self.client_nonce.len) {
                return error.NonceMismatch;
            }
            const salt_b64 = s_salt_b64 orelse return error.InvalidScramChallenge;
            const iter = s_iter orelse return error.InvalidScramChallenge;
            if (iter < 1 or iter > 1_000_000) return error.InvalidIterations;

            const salt_len = std.base64.standard.Decoder.calcSizeForSlice(salt_b64) catch return error.InvalidBase64;
            const salt = try self.allocator.alloc(u8, salt_len);
            defer self.allocator.free(salt);
            std.base64.standard.Decoder.decode(salt, salt_b64) catch return error.InvalidBase64;

            const dlen: usize = if (self.creds.mechanism == .scram_sha_512) 64 else 32;
            var salted_pw: [64]u8 = undefined;
            defer std.crypto.secureZero(u8, &salted_pw);
            if (self.creds.mechanism == .scram_sha_512) {
                try std.crypto.pwhash.pbkdf2(salted_pw[0..64], self.creds.password, salt, iter, std.crypto.auth.hmac.sha2.HmacSha512);
            } else {
                try std.crypto.pwhash.pbkdf2(salted_pw[0..32], self.creds.password, salt, iter, std.crypto.auth.hmac.sha2.HmacSha256);
            }

            var client_key: [64]u8 = undefined;
            var server_key: [64]u8 = undefined;
            var stored_key: [64]u8 = undefined;
            var client_sig: [64]u8 = undefined;
            var client_proof: [64]u8 = undefined;
            defer {
                std.crypto.secureZero(u8, &client_key);
                std.crypto.secureZero(u8, &server_key);
                std.crypto.secureZero(u8, &stored_key);
                std.crypto.secureZero(u8, &client_sig);
                std.crypto.secureZero(u8, &client_proof);
            }

            const c_final_wo_proof = try std.fmt.allocPrint(self.allocator, "c=biws,r={s}", .{full_nonce});
            defer self.allocator.free(c_final_wo_proof);

            self.auth_message.clearRetainingCapacity();
            try self.auth_message.appendSlice(self.allocator, self.client_first_bare);
            try self.auth_message.append(self.allocator, ',');
            try self.auth_message.appendSlice(self.allocator, server_msg);
            try self.auth_message.append(self.allocator, ',');
            try self.auth_message.appendSlice(self.allocator, c_final_wo_proof);

            if (self.creds.mechanism == .scram_sha_512) {
                std.crypto.auth.hmac.sha2.HmacSha512.create(client_key[0..64], "Client Key", salted_pw[0..64]);
                std.crypto.auth.hmac.sha2.HmacSha512.create(server_key[0..64], "Server Key", salted_pw[0..64]);
                std.crypto.hash.sha2.Sha512.hash(client_key[0..64], stored_key[0..64], .{});
                std.crypto.auth.hmac.sha2.HmacSha512.create(client_sig[0..64], self.auth_message.items, stored_key[0..64]);
                std.crypto.auth.hmac.sha2.HmacSha512.create(self.server_sig_expected[0..64], self.auth_message.items, server_key[0..64]);
            } else {
                std.crypto.auth.hmac.sha2.HmacSha256.create(client_key[0..32], "Client Key", salted_pw[0..32]);
                std.crypto.auth.hmac.sha2.HmacSha256.create(server_key[0..32], "Server Key", salted_pw[0..32]);
                std.crypto.hash.sha2.Sha256.hash(client_key[0..32], stored_key[0..32], .{});
                std.crypto.auth.hmac.sha2.HmacSha256.create(client_sig[0..32], self.auth_message.items, stored_key[0..32]);
                std.crypto.auth.hmac.sha2.HmacSha256.create(self.server_sig_expected[0..32], self.auth_message.items, server_key[0..32]);
            }
            self.server_sig_len = dlen;

            for (0..dlen) |i| client_proof[i] = client_key[i] ^ client_sig[i];

            const proof_b64_len = std.base64.standard.Encoder.calcSize(dlen);
            const proof_b64 = try self.allocator.alloc(u8, proof_b64_len);
            defer self.allocator.free(proof_b64);
            _ = std.base64.standard.Encoder.encode(proof_b64, client_proof[0..dlen]);

            const c_final = try std.fmt.allocPrint(self.allocator, "{s},p={s}", .{ c_final_wo_proof, proof_b64 });
            defer self.allocator.free(c_final);

            self.scram_step = 2;
            self.state = .in_exchange;
            return encodeAuthenticateLines(self.allocator, c_final);
        }

        // Step 2: verify mandatory server-final-message `v=<server_sig_b64>`
        if (std.mem.startsWith(u8, server_msg, "e=")) {
            self.state = .failed;
            return error.ServerError;
        }
        if (!std.mem.startsWith(u8, server_msg, "v=")) {
            self.state = .failed;
            return error.MissingServerSignature;
        }
        const got_b64 = server_msg[2..];
        var got_sig: [64]u8 = undefined;
        const dec_len = std.base64.standard.Decoder.calcSizeForSlice(got_b64) catch return error.InvalidBase64;
        if (dec_len != self.server_sig_len) {
            self.state = .failed;
            return error.ServerSignatureMismatch;
        }
        std.base64.standard.Decoder.decode(got_sig[0..dec_len], got_b64) catch return error.InvalidBase64;
        var diff: u8 = 0;
        for (got_sig[0..dec_len], self.server_sig_expected[0..self.server_sig_len]) |a, b| diff |= a ^ b;
        if (diff != 0) {
            self.state = .failed;
            return error.ServerSignatureMismatch;
        }

        self.state = .authenticated;
        return encodeAuthenticateLines(self.allocator, "");
    }

    pub fn onNumericSuccess(self: *SaslClient) !void {
        switch (self.creds.mechanism) {
            .scram_sha_256, .scram_sha_512 => {
                if (self.state != .authenticated) {
                    self.state = .failed;
                    return error.MissingServerSignature;
                }
            },
            else => {
                if (self.state == .awaiting_result) {
                    self.state = .authenticated;
                }
            },
        }
    }

    pub fn onNumericFailure(self: *SaslClient) void {
        self.state = .failed;
    }
};

fn validateSaslPrepAscii(pw: []const u8) !void {
    for (pw) |c| {
        if (c < 0x20 or c == 0x7f) return error.ProhibitedPasswordCharacter;
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "SASL PLAIN requires TLS by default, encodes credentials, and chunks >400 base64 bytes" {
    const a = std.testing.allocator;
    var c_notls = SaslClient.init(a, .{
        .mechanism = .plain,
        .username = "alice",
        .password = "secret",
    });
    defer c_notls.deinit();
    try std.testing.expectError(error.TlsRequiredForPlain, c_notls.begin(false));

    var c = SaslClient.init(a, .{
        .mechanism = .plain,
        .username = "alice",
        .password = "secret",
    });
    defer c.deinit();
    try std.testing.expectEqualStrings("PLAIN", try c.begin(true));
    var lines = (try c.onAuthenticateChunk("+")).?;
    defer {
        for (lines.items) |l| a.free(l);
        lines.deinit(a);
    }
    try std.testing.expectEqualStrings("AUTHENTICATE YWxpY2UAYWxpY2UAc2VjcmV0", lines.items[0]);

    // Test 300 raw bytes -> 400 base64 chars -> 2 lines ending in `AUTHENTICATE +`
    var big: [300]u8 = @splat('A');
    var chunked = try SaslClient.encodeAuthenticateLines(a, &big);
    defer {
        for (chunked.items) |l| a.free(l);
        chunked.deinit(a);
    }
    try std.testing.expectEqual(@as(usize, 2), chunked.items.len);
    try std.testing.expectEqualStrings("AUTHENTICATE +", chunked.items[1]);
}

test "SASL SCRAM-SHA-256 and SCRAM-SHA-512 full handshake and forged server signature rejection" {
    const a = std.testing.allocator;
    inline for (.{ Mechanism.scram_sha_256, Mechanism.scram_sha_512 }) |mech| {
        var cli = SaslClient.init(a, .{
            .mechanism = mech,
            .username = "zigbot",
            .password = "correcthorsebatterystaple",
        });
        defer cli.deinit();
        _ = try cli.begin(true);

        // Step 0: client-first-message
        var c1_lines = (try cli.onAuthenticateChunk("+")).?;
        defer {
            for (c1_lines.items) |l| a.free(l);
            c1_lines.deinit(a);
        }
        const c1_b64 = c1_lines.items[0]["AUTHENTICATE ".len..];
        const c1_plain = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(c1_b64));
        defer a.free(c1_plain);
        try std.base64.standard.Decoder.decode(c1_plain, c1_b64);
        try std.testing.expect(std.mem.startsWith(u8, c1_plain, "n,,n=zigbot,r="));
        const client_nonce = c1_plain["n,,n=zigbot,r=".len..];

        // Simulated server-first-message
        const srv_salt = "0123456789abcdef";
        var srv_salt_b64: [32]u8 = undefined;
        const sb64 = std.base64.standard.Encoder.encode(&srv_salt_b64, srv_salt);
        const s1_plain = try std.fmt.allocPrint(a, "r={s}SERVERNONCE,s={s},i=128", .{ client_nonce, sb64 });
        defer a.free(s1_plain);
        const s1_b64 = try a.alloc(u8, std.base64.standard.Encoder.calcSize(s1_plain.len));
        defer a.free(s1_b64);
        _ = std.base64.standard.Encoder.encode(s1_b64, s1_plain);

        // Step 1: client-final-message
        var c2_lines = (try cli.onAuthenticateChunk(s1_b64)).?;
        defer {
            for (c2_lines.items) |l| a.free(l);
            c2_lines.deinit(a);
        }
        const c2_b64 = c2_lines.items[0]["AUTHENTICATE ".len..];
        const c2_plain = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(c2_b64));
        defer a.free(c2_plain);
        try std.base64.standard.Decoder.decode(c2_plain, c2_b64);
        try std.testing.expect(std.mem.indexOf(u8, c2_plain, ",p=") != null);

        // Compute valid ServerSignature from server side to test Step 2 acceptance
        const dlen: usize = if (mech == .scram_sha_512) 64 else 32;
        var salted: [64]u8 = undefined;
        var skey: [64]u8 = undefined;
        var ssig: [64]u8 = undefined;
        if (mech == .scram_sha_512) {
            try std.crypto.pwhash.pbkdf2(salted[0..64], "correcthorsebatterystaple", srv_salt, 128, std.crypto.auth.hmac.sha2.HmacSha512);
            std.crypto.auth.hmac.sha2.HmacSha512.create(skey[0..64], "Server Key", salted[0..64]);
            std.crypto.auth.hmac.sha2.HmacSha512.create(ssig[0..64], cli.auth_message.items, skey[0..64]);
        } else {
            try std.crypto.pwhash.pbkdf2(salted[0..32], "correcthorsebatterystaple", srv_salt, 128, std.crypto.auth.hmac.sha2.HmacSha256);
            std.crypto.auth.hmac.sha2.HmacSha256.create(skey[0..32], "Server Key", salted[0..32]);
            std.crypto.auth.hmac.sha2.HmacSha256.create(ssig[0..32], cli.auth_message.items, skey[0..32]);
        }

        // First test forged server signature -> MUST reject!
        var forged_sig = ssig;
        forged_sig[0] ^= 0xff;
        var fsig_b64_buf: [128]u8 = undefined;
        const fsig_b64 = std.base64.standard.Encoder.encode(&fsig_b64_buf, forged_sig[0..dlen]);
        const s2_forged = try std.fmt.allocPrint(a, "v={s}", .{fsig_b64});
        defer a.free(s2_forged);
        const s2_forged_b64 = try a.alloc(u8, std.base64.standard.Encoder.calcSize(s2_forged.len));
        defer a.free(s2_forged_b64);
        _ = std.base64.standard.Encoder.encode(s2_forged_b64, s2_forged);
        try std.testing.expectError(error.ServerSignatureMismatch, cli.onAuthenticateChunk(s2_forged_b64));

        // Reset step/state to test valid server signature
        cli.scram_step = 2;
        cli.state = .in_exchange;
        var sig_b64_buf: [128]u8 = undefined;
        const sig_b64 = std.base64.standard.Encoder.encode(&sig_b64_buf, ssig[0..dlen]);
        const s2_valid = try std.fmt.allocPrint(a, "v={s}", .{sig_b64});
        defer a.free(s2_valid);
        const s2_valid_b64 = try a.alloc(u8, std.base64.standard.Encoder.calcSize(s2_valid.len));
        defer a.free(s2_valid_b64);
        _ = std.base64.standard.Encoder.encode(s2_valid_b64, s2_valid);

        var c3_lines = (try cli.onAuthenticateChunk(s2_valid_b64)).?;
        defer {
            for (c3_lines.items) |l| a.free(l);
            c3_lines.deinit(a);
        }
        try std.testing.expectEqual(State.authenticated, cli.state);
        try std.testing.expectEqualStrings("AUTHENTICATE +", c3_lines.items[0]);
    }
}

test "SASL ECDSA-NIST256P-CHALLENGE and ECDH-X25519-CHALLENGE" {
    const a = std.testing.allocator;
    // 1. ECDSA-NIST256P-CHALLENGE
    const kp = try ecdsa_p256.generateDeterministic(@splat(0x33));
    var ec_cli = SaslClient.init(a, .{
        .mechanism = .ecdsa_nist256p_challenge,
        .username = "ecuser",
        .ecdsa_secret = kp.secret_key.bytes,
    });
    defer ec_cli.deinit();
    _ = try ec_cli.begin(true);

    var l0 = (try ec_cli.onAuthenticateChunk("+")).?;
    defer {
        for (l0.items) |l| a.free(l);
        l0.deinit(a);
    }

    const chal_b64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="; // 32 bytes
    var l1 = (try ec_cli.onAuthenticateChunk(chal_b64)).?;
    defer {
        for (l1.items) |l| a.free(l);
        l1.deinit(a);
    }
    const sig_b64 = l1.items[0]["AUTHENTICATE ".len..];
    const sig_der = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(sig_b64));
    defer a.free(sig_der);
    try std.base64.standard.Decoder.decode(sig_der, sig_b64);
    const parsed_sig = try ecdsa_p256.Signature.fromDer(sig_der);
    try std.testing.expect(ecdsa_p256.verify(parsed_sig, "0123456789abcdef0123456789abcdef", kp.public_key));

    // 2. ECDH-X25519-CHALLENGE
    const x_priv: [32]u8 = @splat(0x44);
    const srv_priv: [32]u8 = @splat(0x55);
    const srv_pub = std.crypto.dh.X25519.recoverPublicKey(srv_priv);
    var srv_pub_b64_buf: [64]u8 = undefined;
    const srv_pub_b64 = std.base64.standard.Encoder.encode(&srv_pub_b64_buf, &srv_pub);

    var x_cli = SaslClient.init(a, .{
        .mechanism = .ecdh_x25519_challenge,
        .username = "xuser",
        .x25519_secret = x_priv,
    });
    defer x_cli.deinit();
    _ = try x_cli.begin(true);

    var xl = (try x_cli.onAuthenticateChunk(srv_pub_b64)).?;
    defer {
        for (xl.items) |l| a.free(l);
        xl.deinit(a);
    }
    const xresp_b64 = xl.items[0]["AUTHENTICATE ".len..];
    const xresp = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(xresp_b64));
    defer a.free(xresp);
    try std.base64.standard.Decoder.decode(xresp, xresp_b64);
    try std.testing.expectEqual(@as(usize, 64), xresp.len);

    const shared_srv = try std.crypto.dh.X25519.scalarmult(srv_priv, xresp[0..32].*);
    var expected_mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&expected_mac, &srv_pub, &shared_srv);
    try std.testing.expectEqualSlices(u8, &expected_mac, xresp[32..64]);
}
